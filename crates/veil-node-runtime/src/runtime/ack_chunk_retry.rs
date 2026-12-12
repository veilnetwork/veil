//! Endpoint-owned acknowledged retries. Relay forwarding never uses this.

use std::future::poll_fn;
use std::sync::{Arc, Mutex, RwLock};
use std::task::Poll;
use std::time::{Duration, Instant};
use veil_dispatcher::{SenderIdentityLookup, pending_ack::PendingAckTracker};
use veil_proto::recipient::{InstanceTag, Recipient};
use veil_session::{SessionRegistry, SessionTxRegistry};
use veil_types::{FrameBroadcaster, NodeIdBytes};
use veil_util::{lock, rlock};

pub(super) struct PrivateRetryPaths {
    local_node_id: NodeIdBytes,
    sessions: Arc<Mutex<SessionRegistry>>,
    tx: Arc<RwLock<SessionTxRegistry>>,
    routes: Arc<RwLock<veil_routing::RouteCache>>,
    apps: Arc<veil_app::AppEndpointRegistry>,
    identities: SenderIdentityLookup,
}

impl PrivateRetryPaths {
    pub(super) fn for_runtime(runtime: &super::NodeRuntime) -> Option<Arc<Self>> {
        runtime.network_gate.as_ref()?;
        Some(Arc::new(Self {
            local_node_id: runtime.dispatcher.local_node_id,
            sessions: Arc::clone(&runtime.session_registry),
            tx: Arc::clone(&runtime.session_tx_registry),
            routes: Arc::clone(&runtime.routing.route_cache),
            apps: Arc::clone(&runtime.app_registry),
            identities: Arc::clone(&runtime.dispatcher.sender_identity_lookup),
        }))
    }

    pub(super) fn allows(&self, recipient: Recipient, hop: &NodeIdBytes) -> bool {
        if hop == &self.local_node_id || self.apps.is_peer_revoked(hop) {
            return false;
        }
        let pairing = lock!(self.sessions)
            .get_by_peer_id(&veil_cfg::NodeId::from(*hop))
            .and_then(|session| session.validated_sovereign_identity.as_ref())
            .map(|identity| (identity.node_id, identity.active_instance_id));
        if pairing.is_some_and(|(identity, _)| self.apps.is_peer_revoked(&identity)) {
            return false;
        }
        let is_recipient = *hop == recipient.node_id
            || pairing.is_some_and(|(identity, _)| identity == recipient.node_id);
        if !is_recipient {
            return true;
        }
        if let InstanceTag::Specific(expected) = recipient.instance_tag {
            let actual = pairing.map_or_else(
                || hop[..16].try_into().expect("16-byte instance prefix"),
                |(_, instance)| instance,
            );
            if actual != expected {
                return false;
            }
        }
        let lookup = rlock!(self.identities).clone();
        lookup.is_none_or(|lookup| {
            let identity = pairing.map_or(recipient.node_id, |(identity, _)| identity);
            lookup.application_device_allowed(&identity, hop)
        })
    }

    fn alternatives(
        &self,
        sender: &dyn FrameBroadcaster,
        recipient: Recipient,
        previous: NodeIdBytes,
        sealed: bool,
    ) -> Vec<NodeIdBytes> {
        const MAX_ALTERNATES: usize = 3;
        let previous_live = rlock!(self.tx).has_session(&previous);
        let lost_path = !previous_live || !self.allows(recipient, &previous);
        let candidates = if sealed && lost_path {
            let mut direct = lock!(self.sessions).resolve_recipient(&recipient);
            if !direct.contains(&recipient.node_id) {
                direct.push(recipient.node_id);
            }
            direct.extend(veil_ipc::live_source_relay_hops(
                &recipient.node_id,
                Some(&self.routes),
                sender,
            ));
            direct
        } else {
            rlock!(self.routes).lookup_all(&recipient.node_id)
        };

        let mut eligible = Vec::with_capacity(MAX_ALTERNATES);
        for hop in candidates {
            // Look up session proofs and revocations after releasing the TX guard.
            let live = rlock!(self.tx).has_session(&hop);
            if hop != previous && !eligible.contains(&hop) && live && self.allows(recipient, &hop) {
                eligible.push(hop);
                if eligible.len() == MAX_ALTERNATES {
                    break;
                }
            }
        }
        eligible
    }
}

/// Evaluate the fallback only after admission on the previous hop fails.
pub(super) fn retry_hops<'a>(
    previous: NodeIdBytes,
    cached: Option<NodeIdBytes>,
    private: Option<&'a PrivateRetryPaths>,
    sender: &'a dyn FrameBroadcaster,
    recipient: Recipient,
    sealed: bool,
) -> impl Iterator<Item = NodeIdBytes> + 'a {
    std::iter::once(previous).chain(
        std::iter::once_with(move || {
            if let Some(private) = private {
                private.alternatives(sender, recipient, previous, sealed)
            } else {
                cached.filter(|hop| *hop != previous).into_iter().collect()
            }
        })
        .flatten(),
    )
}

pub(super) struct ChunkRetry {
    pub content_id: [u8; 32],
    pub next_hop: [u8; 32],
    pub alternative_hop: Option<[u8; 32]>,
    pub frames: Arc<[Arc<[u8]>]>,
    pub attempt: u32,
    pub expires_at: Option<Instant>,
}

/// A single-frame retry is still this endpoint's authored data. Preserve its
/// source queue through scheduling without putting that classification on the
/// wire. Keep the existing nonblocking admission and next-attempt semantics.
pub(super) fn try_admit_single_retry(
    registry: &veil_session::SessionTxRegistry,
    hop: [u8; 32],
    frame: &[u8],
    attempt: u32,
    expires_at: Option<Instant>,
) -> bool {
    let Some(mut prepared) = super::prepare_ack_retransmit_frame(frame, hop, attempt) else {
        return false;
    };
    if let Some(deadline) = expires_at {
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.as_millis() == 0
            || !veil_proto::delivery::ForwardPayload::set_ordered_lifetime(&mut prepared, budget)
        {
            return false;
        }
    }
    registry.send_to(&hop, veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, prepared)
}

/// Wait for source credits with one admission deadline. A closed original hop
/// can retry the complete indexed batch on a different hop; a full queue waits
/// and an admission timeout never sprays a second copy. An authenticated ACK
/// or a recipient revocation cancels remaining pieces, including a blocked
/// source admission.
pub(super) async fn admit_chunk_retry(
    sender: &dyn FrameBroadcaster,
    tracker: &Mutex<PendingAckTracker>,
    retry: ChunkRetry,
    private: Option<&PrivateRetryPaths>,
    sealed: bool,
) -> Option<[u8; 32]> {
    let first = retry.frames.first()?.get(veil_proto::HEADER_SIZE..)?;
    let envelope = veil_proto::delivery::ForwardPayload::decode(first)
        .ok()?
        .envelope;
    let now = Instant::now();
    let deadline = retry.expires_at.unwrap_or(now + Duration::from_secs(30));
    if deadline <= now {
        return None;
    }
    let can_retry = || lock!(tracker).retry_is_current(&retry.content_id, retry.attempt);
    tokio::time::timeout_at(deadline.into(), async {
        for hop in retry_hops(
            retry.next_hop,
            retry.alternative_hop,
            private,
            sender,
            envelope.recipient,
            sealed,
        ) {
            let hop_allowed =
                || private.is_none_or(|policy| policy.allows(envelope.recipient, &hop));
            if !hop_allowed() {
                continue;
            }
            let mut complete = true;
            for frame in retry.frames.iter() {
                if !can_retry() {
                    return None;
                }
                let prepared = super::prepare_ack_retransmit_frame(frame, hop, retry.attempt)?;
                let mut admission = sender.send_reliable_to_before(&hop, prepared, deadline);
                let mut guarded = std::pin::pin!(poll_fn(|cx| {
                    // Capacity can become available before the next timer tick.
                    // Recheck before polling the future that can consume it.
                    if !can_retry() {
                        return Poll::Ready(None);
                    }
                    if !hop_allowed() {
                        return Poll::Ready(Some(false));
                    }
                    admission.as_mut().poll(cx).map(Some)
                }));
                let accepted = loop {
                    tokio::select! {
                        accepted = &mut guarded => { break accepted?; }
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {
                            if !can_retry() {
                                return None;
                            }
                            if !hop_allowed() {
                                break false;
                            }
                        }
                    }
                };
                if !accepted {
                    complete = false;
                    break;
                }
            }
            if complete {
                return Some(hop);
            }
        }
        None
    })
    .await
    .unwrap_or(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::RwLock;
    use veil_dispatcher::envelope_chunks::{AddChunkResult, EnvelopeChunkReassembler};
    use veil_proto::delivery::{ChunkedEnvelopePayload, DeliveryEnvelope, ForwardPayload};
    use veil_proto::family::{DeliveryMsg, FrameFamily};
    use veil_proto::{FrameHeader, HEADER_SIZE};

    #[tokio::test]
    async fn bounded_retry_burst_leaves_primary_and_transit_ahead_without_changing_e2e_bytes() {
        let data = b"acknowledged source message";
        let (ek, dk) = veil_e2e::generate_keypair();
        let mut payload = vec![veil_proto::E2E_MARKER];
        payload.extend(
            veil_e2e::encrypt(&ek, &[1; 32], &[2; 32], data)
                .unwrap()
                .encode(),
        );
        let hop = [9; 32];
        let mut registry = veil_session::SessionTxRegistry::with_capacity(64);
        let mut outbox = registry.register(hop);
        let mut originals = Vec::new();
        let mut queue = veil_session::priority_queue::PriorityQueue::with_default_weights();
        let mut saw_backpressure = false;
        let deadline = Instant::now() + Duration::from_secs(8);
        for n in 0..32u8 {
            let body = ForwardPayload {
                next_hop_node_id: [8; 32],
                envelope: DeliveryEnvelope {
                    recipient: veil_proto::recipient::Recipient::any([2; 32]),
                    sender_node_id: [1; 32],
                    src_app_id: [3; 32],
                    app_id: [4; 32],
                    endpoint_id: 5,
                    content_id: [n; 32],
                    created_at: veil_util::unix_secs_now_u64(),
                    ttl_secs: 30,
                    payload: payload.clone(),
                    trace_id: 0,
                    require_ack: true,
                },
                relay_hops: 0,
                delivery_attempt: Some(1),
                traffic_class: None,
            }
            .encode();
            let mut header =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            header.set_priority(veil_proto::priority::INTERACTIVE);
            header.body_len = body.len() as u32;
            let mut frame = veil_proto::codec::encode_header(&header).to_vec();
            frame.extend(body);
            if !try_admit_single_retry(&registry, hop, &frame, 2, Some(deadline)) {
                saw_backpressure = true;
                // Consume ingress before offering the retry again. This
                // fixture checks scheduling markers and E2E bytes; the real
                // scheduler's retained credit is covered in veil-session.
                let (lane, admitted) = outbox.try_recv().unwrap();
                queue.push(lane, admitted);
                assert!(try_admit_single_retry(
                    &registry,
                    hop,
                    &frame,
                    2,
                    Some(deadline)
                ));
            }
            originals.push(frame);
        }
        assert!(
            saw_backpressure,
            "authored retries must retain bounded ingress"
        );
        // The runner's WRR queue sees the real retry producer's local marker.
        // A burst of authored retries must not acquire the neutral FIFO's turn.
        while let Ok((lane, frame)) = outbox.try_recv() {
            queue.push(lane, frame);
        }
        assert!(registry.send_to(&hop, veil_proto::priority::INTERACTIVE, b"transit".to_vec()));
        assert!(registry.send_to(&hop, veil_proto::priority::REALTIME, b"primary".to_vec()));
        while let Ok((lane, frame)) = outbox.try_recv() {
            queue.push(lane, frame);
        }
        assert_eq!(&*queue.pop().unwrap(), b"primary");
        assert_eq!(&*queue.pop().unwrap(), b"transit");
        for original in &originals {
            let frame = queue.pop().unwrap();
            let mut expected = veil_proto::codec::decode_header(original).unwrap();
            expected.body_len = (frame.len() - HEADER_SIZE) as u32;
            assert_eq!(
                &frame[..HEADER_SIZE],
                &veil_proto::codec::encode_header(&expected)
            );
            let lifetime = ForwardPayload::frame_lifetime(&frame).unwrap();
            assert!(
                lifetime.remaining.is_some_and(|budget| {
                    !budget.is_zero() && budget <= Duration::from_secs(8)
                })
            );
            let forwarded = ForwardPayload::decode(&frame[HEADER_SIZE..]).unwrap();
            let old = ForwardPayload::decode(&original[HEADER_SIZE..]).unwrap();
            assert_eq!(forwarded.next_hop_node_id, hop);
            assert_eq!(forwarded.delivery_attempt, Some(2));
            assert_eq!(forwarded.envelope.encode(), old.envelope.encode());
            assert_eq!(forwarded.traffic_class, None);
            let encrypted =
                veil_proto::E2eEnvelope::decode(&forwarded.envelope.payload[1..]).unwrap();
            assert_eq!(
                veil_e2e::decrypt(&dk, &[1; 32], &[2; 32], &encrypted).unwrap(),
                data
            );
        }
        assert!(queue.is_empty(), "one frame per retry, with no duplicate");
        assert!(!try_admit_single_retry(
            &registry,
            hop,
            &originals[0],
            2,
            Some(Instant::now())
        ));
        assert!(!try_admit_single_retry(
            &registry,
            [10; 32],
            &originals[0],
            2,
            None,
        ));
        assert!(!try_admit_single_retry(&registry, hop, &[], 2, None));
        assert!(!try_admit_single_retry(
            &registry,
            hop,
            &originals[0],
            256,
            None
        ));
        assert!(outbox.try_recv().is_err());
    }

    fn sealed_batch() -> (ChunkRetry, Vec<u8>, Vec<u8>) {
        let data: Vec<_> = (0..20_000).map(|i| (i % 251) as u8).collect();
        let (ek, dk) = veil_e2e::generate_keypair();
        let mut payload = vec![veil_proto::E2E_MARKER];
        payload.extend(
            veil_e2e::encrypt(&ek, &[1; 32], &[2; 32], &data)
                .unwrap()
                .encode(),
        );
        let parts: Vec<_> = payload
            .chunks(veil_proto::budget::LOCAL_ENVELOPE_SEGMENT_DATA_BYTES)
            .collect();
        let frames = parts
            .iter()
            .enumerate()
            .map(|(i, part)| {
                let env = DeliveryEnvelope {
                    recipient: veil_proto::recipient::Recipient::any([2; 32]),
                    sender_node_id: [1; 32],
                    src_app_id: [3; 32],
                    app_id: [4; 32],
                    endpoint_id: 5,
                    content_id: [i as u8 + 10; 32],
                    created_at: veil_util::unix_secs_now_u64(),
                    ttl_secs: 30,
                    payload: ChunkedEnvelopePayload {
                        transfer_id: [6; 16],
                        chunk_index: i as u32,
                        chunk_count: parts.len() as u32,
                        total_size: payload.len() as u32,
                        orig_content_id: [7; 32],
                        require_ack: true,
                        data: part.to_vec(),
                    }
                    .encode(),
                    trace_id: 0,
                    require_ack: false,
                };
                let body = ForwardPayload {
                    next_hop_node_id: [8; 32],
                    envelope: env,
                    relay_hops: 0,
                    delivery_attempt: None,
                    traffic_class: None,
                }
                .encode();
                let mut header =
                    FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
                header.set_priority(veil_proto::priority::INTERACTIVE);
                header.body_len = body.len() as u32;
                let mut frame = veil_proto::codec::encode_header(&header).to_vec();
                frame.extend(body);
                Arc::<[u8]>::from(frame)
            })
            .collect::<Vec<_>>();
        (
            ChunkRetry {
                content_id: [7; 32],
                next_hop: [8; 32],
                alternative_hop: Some([9; 32]),
                frames: frames.into(),
                attempt: 1,
                expires_at: Some(Instant::now() + Duration::from_secs(30)),
            },
            data,
            dk.to_vec(),
        )
    }

    fn tracked(retry: &ChunkRetry) -> Mutex<PendingAckTracker> {
        let mut tracker = PendingAckTracker::new();
        assert!(tracker.register_batch(
            retry.content_id,
            retry.next_hop,
            [2; 32],
            [3; 32],
            [4; 32],
            retry.frames.iter().map(|f| f.to_vec()).collect()
        ));
        Mutex::new(tracker)
    }

    #[tokio::test]
    async fn private_retry_recovers_from_a_stale_cache_only_for_a_keyed_transfer() {
        let (retry, _, _) = sealed_batch();
        let original = retry.frames.clone();
        let tracker = tracked(&retry);
        let old = retry.next_hop;
        let destination = [2; 32];
        let revoked = [3; 32];
        let local = [4; 32];
        let backup = [11; 32];
        let tx = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut revoked_rx = veil_util::wlock!(tx).register(revoked);
        let mut local_rx = veil_util::wlock!(tx).register(local);
        let mut backup_rx = veil_util::wlock!(tx).register(backup);
        let mut routes = veil_routing::RouteCache::new(Duration::from_secs(60));
        routes.insert(destination, old, 1, 2);
        let policy = PrivateRetryPaths {
            local_node_id: local,
            sessions: Arc::new(Mutex::new(SessionRegistry::new())),
            tx: Arc::clone(&tx),
            routes: Arc::new(RwLock::new(routes)),
            apps: Arc::new(
                veil_app::AppEndpointRegistry::new()
                    .with_peer_revocation_check(move |peer| *peer == revoked),
            ),
            identities: Default::default(),
        };
        let sender = veil_session::glue::SessionTxBroadcaster::new(tx);
        assert_eq!(
            retry_hops(
                old,
                Some(old),
                Some(&policy),
                &sender,
                Recipient::any(destination),
                false
            )
            .collect::<Vec<_>>(),
            vec![old]
        );

        let receive = async {
            for original in original.iter() {
                let wrapped = backup_rx.recv().await.unwrap().1;
                let first = ForwardPayload::decode(&original[HEADER_SIZE..]).unwrap();
                let resent = ForwardPayload::decode(&wrapped[HEADER_SIZE..]).unwrap();
                assert_eq!(resent.next_hop_node_id, backup);
                assert_eq!(resent.envelope.recipient, first.envelope.recipient);
                assert_eq!(resent.envelope.payload, first.envelope.payload);
            }
        };
        let (accepted, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                admit_chunk_retry(&sender, &tracker, retry, Some(&policy), true),
                receive
            )
        })
        .await
        .unwrap();
        assert_eq!(accepted, Some(backup));
        assert!(revoked_rx.try_recv().is_err());
        assert!(local_rx.try_recv().is_err());
        assert!(backup_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn chunk_retry_waits_for_credit_keeps_primary_live_and_reassembles_partial_retry_once() {
        for original_live in [true, false] {
            let (retry, data, dk) = sealed_batch();
            let original = retry.frames.clone();
            let tracker = tracked(&retry);
            let hop = if original_live { [8; 32] } else { [9; 32] };
            let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::with_capacity(
                1,
            )));
            let mut outbox = registry.write().unwrap().register(hop);
            let sender = veil_session::glue::SessionTxBroadcaster::new(registry.clone());
            assert!(registry.read().unwrap().send_to(
                &hop,
                veil_proto::priority::BACKGROUND,
                vec![0]
            ));
            let mut admission = Box::pin(admit_chunk_retry(&sender, &tracker, retry, None, false));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut admission)
                    .await
                    .is_err(),
                "chunk retry must await source queue"
            );
            assert!(registry.try_write().is_ok());
            assert!(registry.read().unwrap().send_to(
                &hop,
                veil_proto::priority::REALTIME,
                vec![1]
            ));
            assert_eq!(&*outbox.recv().await.unwrap().1, [1]);
            assert_eq!(&*outbox.recv().await.unwrap().1, [0]);
            let mut received = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    tokio::select! {
                        result=&mut admission => {assert_eq!(result,Some(hop));break;}
                        frame=outbox.recv()=>{received.push(frame.unwrap());}
                    }
                }
            })
            .await
            .unwrap();
            while let Ok(frame) = outbox.try_recv() {
                received.push(frame);
            }
            assert_eq!(received.len(), original.len());
            let mut reassembler = EnvelopeChunkReassembler::new();
            // The receiver retained the prefix of the original failed attempt.
            let first = ForwardPayload::decode(&original[0][HEADER_SIZE..]).unwrap();
            let part = ChunkedEnvelopePayload::decode(&first.envelope.payload).unwrap();
            assert!(matches!(
                reassembler.add(&first.envelope, hop, part, veil_util::unix_secs_now_u64()),
                AddChunkResult::Pending
            ));
            let mut complete = None;
            for ((lane, frame), old) in received.iter().zip(original.iter()) {
                assert_eq!(*lane, veil_proto::priority::BACKGROUND);
                assert!(frame.len() + 16 + 40 <= 4096);
                assert_eq!(
                    veil_proto::codec::decode_header(frame).unwrap().priority(),
                    veil_proto::priority::INTERACTIVE
                );
                let f = ForwardPayload::decode(&frame[HEADER_SIZE..]).unwrap();
                let old = ForwardPayload::decode(&old[HEADER_SIZE..]).unwrap();
                assert_eq!(f.next_hop_node_id, hop);
                assert_ne!(f.envelope.content_id, old.envelope.content_id);
                assert_eq!(f.envelope.payload, old.envelope.payload);
                let chunk = ChunkedEnvelopePayload::decode(&f.envelope.payload).unwrap();
                match reassembler.add(
                    &f.envelope,
                    hop,
                    chunk.clone(),
                    veil_util::unix_secs_now_u64(),
                ) {
                    AddChunkResult::Pending => {}
                    AddChunkResult::Rejected("duplicate chunk") => {}
                    AddChunkResult::Complete(envelope) => {
                        assert!(complete.is_none());
                        complete = Some(envelope);
                    }
                    other => panic!("unexpected reassembly: {other:?}"),
                }
                let duplicate =
                    reassembler.add(&f.envelope, hop, chunk, veil_util::unix_secs_now_u64());
                assert!(
                    matches!(
                        duplicate,
                        AddChunkResult::Rejected("duplicate chunk")
                            | AddChunkResult::CompletedReplay(_)
                    ),
                    "duplicate must not redeliver: {duplicate:?}"
                );
            }
            let result = complete.unwrap();
            assert!(result.require_ack);
            assert_eq!(result.content_id, [7; 32]);
            let encrypted = veil_proto::E2eEnvelope::decode(&result.payload[1..]).unwrap();
            assert_eq!(
                veil_e2e::decrypt(&dk, &[1; 32], &[2; 32], &encrypted).unwrap(),
                data
            );
        }
    }

    #[tokio::test]
    async fn expired_chunk_retry_does_not_spend_source_capacity() {
        struct MustNotSend;
        impl FrameBroadcaster for MustNotSend {
            fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
                panic!("expired chunk must not send");
            }
            fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
            fn active_node_ids(&self) -> Vec<[u8; 32]> {
                vec![]
            }
        }
        let (mut retry, _, _) = sealed_batch();
        retry.expires_at = Some(Instant::now() - Duration::from_millis(1));
        let tracker = tracked(&retry);
        assert_eq!(
            admit_chunk_retry(&MustNotSend, &tracker, retry, None, false).await,
            None
        );
        assert_eq!(lock!(tracker).len(), 1, "expiry does not forge an ACK");
    }

    #[tokio::test]
    async fn authenticated_ack_cancels_blocked_chunk_admission_without_a_suffix_or_credit_leak() {
        let (retry, _, _) = sealed_batch();
        let tracker = tracked(&retry);
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::with_capacity(
            1,
        )));
        let mut outbox = registry.write().unwrap().register([8; 32]);
        let sender = veil_session::glue::SessionTxBroadcaster::new(registry.clone());
        assert!(registry.read().unwrap().send_to(
            &[8; 32],
            veil_proto::priority::BACKGROUND,
            vec![0]
        ));
        let mut admission = Box::pin(admit_chunk_retry(&sender, &tracker, retry, None, false));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut admission)
                .await
                .is_err()
        );
        lock!(tracker).ack(&[7; 32]);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), admission)
                .await
                .unwrap(),
            None
        );
        assert_eq!(&*outbox.recv().await.unwrap().1, [0]);
        assert!(outbox.try_recv().is_err());
        assert!(sender.send_reliable_to(&[8; 32], vec![2]).await);
        assert_eq!(&*outbox.recv().await.unwrap().1, [2]);
    }

    #[tokio::test]
    async fn revoked_recipient_cannot_consume_new_relay_capacity() {
        use futures::FutureExt;
        use std::sync::atomic::{AtomicBool, Ordering};

        let (retry, _, _) = sealed_batch();
        let revoked = Arc::new(AtomicBool::new(false));
        let check = Arc::clone(&revoked);
        let tracker = Mutex::new(
            tracked(&retry)
                .into_inner()
                .unwrap()
                .with_recipient_revocation_check(move |peer| {
                    *peer == [2; 32] && check.load(Ordering::Relaxed)
                }),
        );
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::with_capacity(
            1,
        )));
        let mut outbox = registry.write().unwrap().register([8; 32]);
        let sender = veil_session::glue::SessionTxBroadcaster::new(registry.clone());
        assert!(registry.read().unwrap().send_to(
            &[8; 32],
            veil_proto::priority::BACKGROUND,
            vec![0]
        ));
        let mut admission = Box::pin(admit_chunk_retry(&sender, &tracker, retry, None, false));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut admission)
                .await
                .is_err()
        );

        revoked.store(true, Ordering::Relaxed);
        assert_eq!(
            lock!(tracker).len(),
            1,
            "the timer has yet to remove the entry"
        );
        assert_eq!(&*outbox.recv().await.unwrap().1, [0]);
        assert_eq!(admission.now_or_never(), Some(None));
        assert!(outbox.try_recv().is_err());
        assert!(sender.send_reliable_to(&[8; 32], vec![2]).await);
        assert_eq!(&*outbox.recv().await.unwrap().1, [2]);
    }
}
