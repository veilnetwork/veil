//! Packetization of endpoint-owned envelopes. Never used by relay forwarding.

use rand_core::RngCore;
use veil_proto::delivery::{
    ChunkContentCommitment, ChunkedEnvelopePayload, DeliveryEnvelope, ForwardPayload,
};
use veil_proto::family::{DeliveryMsg, FrameFamily};
use veil_proto::{FrameHeader, codec};

/// Advice comes only from the origin's local registry. Preserve canonical
/// fallback for old adapters and large payloads: smaller pieces must never
/// make an otherwise valid transfer exceed the receiver's chunk limit.
pub(super) fn source_segment_bytes(reg: &dyn veil_types::FrameBroadcaster, bytes: usize) -> usize {
    let canonical = veil_proto::budget::LOCAL_ENVELOPE_SEGMENT_DATA_BYTES;
    match reg
        .local_source_segment_data_bytes()
        .filter(|hint| *hint > 0)
    {
        None => canonical,
        Some(hint) => hint
            .max(bytes.div_ceil(veil_proto::budget::MAX_TRANSFER_CHUNKS as usize))
            .min(canonical),
    }
}

pub(super) struct EnvelopeChunks<'a> {
    envelope: &'a DeliveryEnvelope,
    transfer_id: [u8; 16],
    require_ack: bool,
    segment_size: usize,
    chunk_count: u32,
    committed_id: Option<[u8; 32]>,
}

impl<'a> EnvelopeChunks<'a> {
    /// All first-hop copies of this envelope share one indexed transfer.
    /// Keep distinct carrier content ids so a relay that saw one copy can
    /// still forward another after its route has changed.
    pub(super) fn for_packetized_control(
        reg: &dyn veil_types::FrameBroadcaster,
        envelope: &'a DeliveryEnvelope,
    ) -> Option<Self> {
        let segment = source_segment_bytes(reg, envelope.payload.len());
        if envelope.require_ack
            || segment >= veil_proto::budget::LOCAL_ENVELOPE_SEGMENT_DATA_BYTES
            || envelope.payload.len() <= segment
        {
            return None;
        }
        Self::new(envelope, false, segment)
    }

    pub(super) fn new(
        envelope: &'a DeliveryEnvelope,
        require_ack: bool,
        segment_size: usize,
    ) -> Option<Self> {
        use veil_proto::budget::{MAX_REASSEMBLY_BYTES, MAX_TRANSFER_CHUNKS};
        if segment_size == 0 || envelope.payload.is_empty() {
            return None;
        }
        let count = envelope.payload.len().div_ceil(segment_size);
        if envelope.payload.len() > MAX_REASSEMBLY_BYTES || count > MAX_TRANSFER_CHUNKS as usize {
            return None;
        }
        let mut transfer_id = [0; 16];
        rand_core::OsRng.fill_bytes(&mut transfer_id);
        Some(Self {
            envelope,
            transfer_id,
            require_ack,
            segment_size,
            chunk_count: count as u32,
            committed_id: None,
        })
    }

    pub(super) fn with_content_commitment(mut self) -> Self {
        let mut commitment = ChunkContentCommitment::new(
            self.envelope,
            self.transfer_id,
            self.chunk_count,
            self.envelope.payload.len() as u32,
        );
        for data in self.envelope.payload.chunks(self.segment_size) {
            commitment.append(ChunkContentCommitment::leaf(data));
        }
        self.committed_id = Some(commitment.content_id());
        self
    }

    pub(super) fn content_id(&self) -> [u8; 32] {
        self.committed_id.unwrap_or(self.envelope.content_id)
    }

    pub(super) fn direct_app_frames(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.envelope
            .payload
            .chunks(self.segment_size)
            .enumerate()
            .map(move |(index, data)| {
                let body = veil_proto::app::AppSendPayload {
                    src_app_id: self.envelope.src_app_id,
                    app_id: self.envelope.app_id,
                    endpoint_id: self.envelope.endpoint_id,
                    data: veil_bufpool::pooled_shared_from_vec(self.chunk_payload(index, data)),
                }
                .encode();
                let mut header = FrameHeader::new(
                    FrameFamily::App as u8,
                    veil_proto::family::AppMsg::AppSendChunk as u16,
                );
                header.set_priority(veil_proto::priority::INTERACTIVE);
                header.body_len = body.len() as u32;
                let mut frame = codec::encode_header(&header).to_vec();
                frame.extend(body);
                frame
            })
    }

    fn chunk_header(&self, index: usize) -> [u8; ChunkedEnvelopePayload::HEADER_SIZE] {
        let chunk = ChunkedEnvelopePayload {
            transfer_id: self.transfer_id,
            chunk_index: index as u32,
            chunk_count: self.chunk_count,
            total_size: self.envelope.payload.len() as u32,
            orig_content_id: self.content_id(),
            require_ack: self.require_ack,
            data: Vec::new(),
        };
        chunk.encode_header(self.committed_id.is_some())
    }

    fn chunk_payload(&self, index: usize, data: &[u8]) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(ChunkedEnvelopePayload::HEADER_SIZE + data.len());
        encoded.extend_from_slice(&self.chunk_header(index));
        encoded.extend_from_slice(data);
        encoded
    }

    pub(super) fn frames_for(&self, next_hop: [u8; 32]) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.frames_for_transport(next_hop, false)
    }

    fn frames_for_transport(
        &self,
        next_hop: [u8; 32],
        neutral_datagram: bool,
    ) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.envelope
            .payload
            .chunks(self.segment_size)
            .enumerate()
            .map(move |(index, data)| {
                let mut content_id = [0; 32];
                rand_core::OsRng.fill_bytes(&mut content_id);
                let envelope = DeliveryEnvelope {
                    recipient: self.envelope.recipient,
                    sender_node_id: self.envelope.sender_node_id,
                    src_app_id: self.envelope.src_app_id,
                    app_id: self.envelope.app_id,
                    endpoint_id: self.envelope.endpoint_id,
                    content_id,
                    created_at: self.envelope.created_at,
                    ttl_secs: self.envelope.ttl_secs,
                    payload: Vec::new(),
                    trace_id: self.envelope.trace_id,
                    require_ack: false,
                };
                let forward = ForwardPayload {
                    next_hop_node_id: next_hop,
                    envelope,
                    relay_hops: 0,
                    delivery_attempt: None,
                    traffic_class: neutral_datagram.then_some(veil_proto::priority::INTERACTIVE),
                };
                let mut header =
                    FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
                header.set_priority(veil_proto::priority::INTERACTIVE);
                forward.encode_frame_with_chunk(header, &self.chunk_header(index), data)
            })
    }
}

/// During primary activity, a large authored control must not become one
/// multi-packet burst on each hop. Existing envelope chunks let the source
/// signaling pacer charge one packet at a time; the relay sees only the same
/// negotiated neutral datagram format. Idle/legacy paths retain whole frames.
/// Reassembly precedes E2E opening, preserving the original ciphertext/proof.
pub(super) async fn send_packetized_control(
    reg: &dyn veil_types::FrameBroadcaster,
    chunks: Option<&EnvelopeChunks<'_>>,
    hop: &[u8; 32],
    local_lane: u8,
    deadline: tokio::time::Instant,
) -> Option<bool> {
    if !reg.has_neutral_forward_datagram_transport(hop) {
        return None;
    }
    let chunks = chunks?;
    // Wait for ingress rather than dropping an unsent suffix on a full queue.
    // All copies share the caller's deadline; no registry lock spans the wait.
    Some(
        tokio::time::timeout_at(deadline, async {
            for frame in chunks.frames_for_transport(*hop, true) {
                // timeout_at may poll an immediately-ready future even after
                // expiry. A later fan-out hop must not enqueue stale copies.
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                let trace = crate::route_trace::OpaqueSource::sample(&frame, hop, true);
                let sent = reg.send_local_source_to(hop, local_lane, frame).await;
                if let Some(trace) = trace {
                    trace.finish(sent);
                }
                if !sent {
                    return false;
                }
            }
            true
        })
        .await
        .unwrap_or(false),
    )
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum DirectAdmission {
    Accepted,
    Missing,
    TimedOut,
    Rejected,
}

pub(super) const PUBLIC_CREDIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

fn trace_admission(rows: &std::sync::atomic::AtomicUsize) -> bool {
    static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRACE
        .get_or_init(|| std::env::var("VEIL_DIAG_DIRECT_ADMISSION").is_ok_and(|value| value == "1"))
        && rows.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < 20_000
}

pub(super) fn note_credit_fallback(relay: &DirectAdmission, retry: Option<&DirectAdmission>) {
    static ROWS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    if trace_admission(&ROWS) {
        log::info!(target: "veil::credit_fallback", "relay={relay:?} retry={retry:?}");
    }
}

/// Retain a small direct frame briefly when the existing source
/// credits are busy. Recheck admission before every poll that may queue it.
pub(super) async fn admit_direct_recoverable(
    ctx: &super::IpcSendContext,
    recipient: &[u8; 32],
    device: &[u8; 32],
    instance: [u8; 16],
    frame: Vec<u8>,
    deadline: tokio::time::Instant,
    ordinary_relay_fallback: bool,
) -> DirectAdmission {
    use std::task::Poll;
    let Some(reg) = ctx.session_tx_registry.as_deref() else {
        return DirectAdmission::Missing;
    };
    let admission = ctx.pnet_admission.as_deref();
    let private = ctx.app_registry.peer_revocations_enabled();
    if private && admission.is_none() {
        return DirectAdmission::Rejected;
    }
    let started = tokio::time::Instant::now();
    let short = started + std::time::Duration::from_millis(250);
    // Two neighbors share the paced DATA budget while media is active.
    // Leave room for another turn without changing the caller's lifetime,
    // the private-network cap, or the number of source credits.
    let deadline = deadline.min(if private {
        short
    } else {
        started + PUBLIC_CREDIT_WAIT
    });
    // Local stand diagnostics only. Keep the payload and peer identifiers out
    // of the record, and distinguish expiry before the first queue poll.
    static ROWS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let trace = trace_admission(&ROWS);
    let bytes = frame.len();
    let mut pending =
        reg.send_local_source_to(device, veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, frame);
    let mut waited_for_credit = false;
    let result = std::future::poll_fn(|cx| {
        if tokio::time::Instant::now() >= deadline {
            return Poll::Ready(DirectAdmission::TimedOut);
        }
        if ctx.app_registry.is_peer_revoked(device)
            || ctx.app_registry.is_peer_revoked(recipient)
            || !super::device_matches_identity(ctx, device, recipient)
        {
            return Poll::Ready(DirectAdmission::Rejected);
        }
        match super::session_proven_instance(ctx, device) {
            Some(current) if current == instance => {}
            Some(_) => return Poll::Ready(DirectAdmission::Rejected),
            None => return Poll::Ready(DirectAdmission::Missing),
        }
        if waited_for_credit && admission.is_some_and(|policy| !policy.admits(device)) {
            return Poll::Ready(DirectAdmission::Rejected);
        }
        waited_for_credit = true;
        pending.as_mut().poll(cx).map(|queued| {
            if queued {
                DirectAdmission::Accepted
            } else {
                DirectAdmission::Missing
            }
        })
    });
    // Give a live alternative its usual 250 ms fallback. If there is no
    // other first hop, keep polling the same reservation. Dropping this
    // future would put the frame at the back of the semaphore queue.
    tokio::pin!(result);
    let first = if ordinary_relay_fallback {
        short.min(deadline)
    } else {
        deadline
    };
    let has_alternative = || {
        reg.active_node_ids()
            .iter()
            .any(|hop| hop != recipient && hop != device && reg.has_active_session(hop))
    };
    let (outcome, budget_end) = match tokio::time::timeout_at(first, &mut result).await {
        Ok(outcome) => (outcome, deadline),
        Err(_) if first < deadline && !has_alternative() => (
            tokio::time::timeout_at(deadline, result)
                .await
                .unwrap_or(DirectAdmission::TimedOut),
            deadline,
        ),
        Err(_) => (DirectAdmission::TimedOut, first),
    };
    if trace {
        log::info!(
            target: "veil::direct_admission",
            "outcome={outcome:?} polled={waited_for_credit} bytes={bytes} budget_us={} elapsed_us={}",
            budget_end.saturating_duration_since(started).as_micros(),
            started.elapsed().as_micros(),
        );
    }
    outcome
}

/// The caller has already verified which device the ciphertext is keyed to.
/// Use existing Forward/chunk framing on that very session, not a third party.
/// Direct sends retain their existing source-admission reply semantics; they
/// do not acquire a new E2E ACK/retry protocol as a side effect of packetization.
pub(super) async fn admit_direct_sealed(
    ctx: &super::IpcSendContext,
    send: &veil_proto::AppIpcSendPayload,
    device: [u8; 32],
    sealed: &[u8],
    deadline: tokio::time::Instant,
) -> DirectAdmission {
    let Some(reg) = ctx.session_tx_registry.as_deref() else {
        return DirectAdmission::Missing;
    };
    let Some((_, instance)) = veil_e2e::payload_instances(sealed) else {
        return DirectAdmission::Rejected;
    };
    let pairing = ctx
        .session_instance_lookup
        .as_deref()
        .and_then(|lookup| lookup.session_pairing(&device));
    if device != send.dst_node_id
        && pairing.is_some_and(|pairing| pairing.identity != send.dst_node_id)
    {
        return DirectAdmission::Rejected;
    }
    let recipient = match pairing {
        Some(pairing) if pairing.instance == instance => {
            veil_proto::recipient::Recipient::specific(pairing.identity, instance)
        }
        Some(_) => return DirectAdmission::Missing,
        None => veil_proto::recipient::Recipient::any(device),
    };
    let Some(created_at) = ctx.envelope_timestamp(deadline, false).await else {
        return DirectAdmission::Rejected;
    };
    let mut content_id = [0; 32];
    rand_core::OsRng.fill_bytes(&mut content_id);
    let envelope = DeliveryEnvelope {
        recipient,
        sender_node_id: ctx.local_node_id,
        src_app_id: send.src_app_id,
        app_id: send.app_id,
        endpoint_id: send.endpoint_id,
        content_id,
        created_at,
        ttl_secs: 30,
        payload: sealed.to_vec(),
        trace_id: 0,
        require_ack: false,
    };
    let Some(chunks) = EnvelopeChunks::new(
        &envelope,
        false,
        source_segment_bytes(reg, envelope.payload.len()),
    ) else {
        return DirectAdmission::Rejected;
    };
    let deadline = deadline.min(
        tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(envelope.ttl_secs)),
    );
    let expires_at = deadline.into_std();
    match tokio::time::timeout_at(deadline, async {
        for frame in chunks.frames_for(device) {
            if !reg
                .send_reliable_to_before(&device, frame, expires_at)
                .await
            {
                return false;
            }
        }
        true
    })
    .await
    {
        Ok(true) => DirectAdmission::Accepted,
        Ok(false) if tokio::time::Instant::now() >= deadline => DirectAdmission::TimedOut,
        Ok(false) => DirectAdmission::Missing,
        Err(_) => DirectAdmission::TimedOut,
    }
}

/// Arbitrary application bytes use an explicit App family type. This path is
/// direct only; it never acquires encrypted-envelope semantics or relay authority.
pub(super) async fn admit_direct_plain(
    ctx: &super::IpcSendContext,
    send: &veil_proto::AppIpcSendPayload,
    device: [u8; 32],
    deadline: tokio::time::Instant,
) -> DirectAdmission {
    let Some(reg) = ctx.session_tx_registry.as_deref() else {
        return DirectAdmission::Missing;
    };
    let supports = || {
        ctx.session_instance_lookup
            .as_deref()
            .is_some_and(|lookup| lookup.supports_direct_app_chunks(&device))
    };
    if !supports() {
        return DirectAdmission::Missing;
    }
    let mut content_id = [0; 32];
    rand_core::OsRng.fill_bytes(&mut content_id);
    let envelope = DeliveryEnvelope {
        recipient: veil_proto::recipient::Recipient::any(send.dst_node_id),
        sender_node_id: ctx.local_node_id,
        src_app_id: send.src_app_id,
        app_id: send.app_id,
        endpoint_id: send.endpoint_id,
        content_id,
        created_at: 0,
        ttl_secs: 0,
        payload: send.data.to_vec(),
        trace_id: 0,
        require_ack: false,
    };
    let Some(chunks) = EnvelopeChunks::new(
        &envelope,
        false,
        source_segment_bytes(reg, envelope.payload.len()),
    ) else {
        return DirectAdmission::Rejected;
    };
    match tokio::time::timeout_at(deadline, async {
        for frame in chunks.direct_app_frames() {
            if device != send.dst_node_id
                && !super::device_matches_identity(ctx, &device, &send.dst_node_id)
            {
                return DirectAdmission::Rejected;
            }
            if !supports() || !reg.send_direct_app_chunk_to(&device, frame).await {
                return DirectAdmission::Missing;
            }
        }
        DirectAdmission::Accepted
    })
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => DirectAdmission::TimedOut,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, RwLock};

    #[test]
    fn forwarded_chunks_match_the_owned_encoding() {
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::specific([1; 32], [2; 16]),
            sender_node_id: [3; 32],
            src_app_id: [4; 32],
            app_id: [5; 32],
            endpoint_id: 7,
            content_id: [6; 32],
            created_at: 123,
            ttl_secs: 30,
            payload: vec![0xa5; 3601],
            trace_id: 456,
            require_ack: false,
        };
        for committed in [false, true] {
            let mut chunks = EnvelopeChunks::new(&envelope, committed, 3600).unwrap();
            if committed {
                chunks = chunks.with_content_commitment();
            }
            for neutral_datagram in [false, true] {
                for (index, frame) in chunks
                    .frames_for_transport([7; 32], neutral_datagram)
                    .enumerate()
                {
                    let body = &frame[veil_proto::header::HEADER_SIZE..];
                    let mut forward = ForwardPayload::decode(body).unwrap();
                    assert_eq!(forward.envelope.trace_id, envelope.trace_id);
                    assert_eq!(
                        forward.traffic_class,
                        neutral_datagram.then_some(veil_proto::priority::INTERACTIVE)
                    );
                    let data = envelope.payload.chunks(3600).nth(index).unwrap();
                    let chunk = ChunkedEnvelopePayload {
                        transfer_id: chunks.transfer_id,
                        chunk_index: index as u32,
                        chunk_count: 2,
                        total_size: 3601,
                        orig_content_id: chunks.content_id(),
                        require_ack: committed,
                        data: data.to_vec(),
                    };
                    forward.envelope.payload = if committed {
                        chunk.encode_committed()
                    } else {
                        chunk.encode()
                    };
                    assert_eq!(body, forward.encode());
                    let header = codec::decode_header(&frame).unwrap();
                    assert_eq!(header.body_len as usize, body.len());
                    assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn packetized_control_has_a_bounded_ingress_wait_and_keeps_acked_delivery() {
        struct HeldSource(std::sync::atomic::AtomicUsize);
        impl veil_types::FrameBroadcaster for HeldSource {
            fn local_source_segment_data_bytes(&self) -> Option<usize> {
                Some(768)
            }
            fn has_neutral_forward_datagram_transport(&self, _: &[u8; 32]) -> bool {
                true
            }
            fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
                panic!("no unbounded fallback")
            }
            fn send_local_source_to<'a>(
                &'a self,
                _: &'a [u8; 32],
                _: u8,
                _: Vec<u8>,
            ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>>
            {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Box::pin(std::future::pending())
            }
            fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
            fn active_node_ids(&self) -> Vec<[u8; 32]> {
                vec![]
            }
        }
        let mut envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any([1; 32]),
            sender_node_id: [2; 32],
            src_app_id: [3; 32],
            app_id: [4; 32],
            endpoint_id: 7,
            content_id: [5; 32],
            created_at: 123,
            ttl_secs: 30,
            payload: vec![0xa5; 3000],
            trace_id: 0,
            require_ack: true,
        };
        let lane = veil_proto::ipc::LOCAL_SIGNALING_LANE;
        let source = HeldSource(std::sync::atomic::AtomicUsize::new(0));
        assert_eq!(
            send_packetized_control(
                &source,
                EnvelopeChunks::for_packetized_control(&source, &envelope).as_ref(),
                &[6; 32],
                lane,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5)
            )
            .await,
            None
        );
        envelope.require_ack = false;
        let chunks = EnvelopeChunks::for_packetized_control(&source, &envelope);
        let began = tokio::time::Instant::now();
        assert_eq!(
            send_packetized_control(
                &source,
                chunks.as_ref(),
                &[6; 32],
                lane,
                tokio::time::Instant::now() + std::time::Duration::from_secs(5)
            )
            .await,
            Some(false)
        );
        assert_eq!(began.elapsed(), std::time::Duration::from_secs(5));
        assert_eq!(source.0.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            send_packetized_control(&source, chunks.as_ref(), &[6; 32], lane, began).await,
            Some(false)
        );
        assert_eq!(source.0.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn smaller_origin_chunks_preserve_wire_budget_and_large_transfer_bounds() {
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let source = veil_session::glue::SessionTxBroadcaster::new(registry.clone());
        assert_eq!(source_segment_bytes(&source, 12000), 3600);
        registry
            .read()
            .unwrap()
            .note_local_source_feedback(false, std::time::Instant::now());
        let bytes = vec![0xa5; 12000];
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any([1; 32]),
            sender_node_id: [2; 32],
            src_app_id: [3; 32],
            app_id: [4; 32],
            endpoint_id: 7,
            content_id: [5; 32],
            created_at: 123,
            ttl_secs: 30,
            payload: bytes.clone(),
            trace_id: 0,
            require_ack: false,
        };
        let chunks =
            EnvelopeChunks::new(&envelope, false, source_segment_bytes(&source, bytes.len()))
                .unwrap();
        let mut reassembled = Vec::new();
        for (index, frame) in chunks.frames_for([6; 32]).enumerate() {
            // Reserve the 16-byte hop AEAD tag: each new piece stays below a typical
            // datagram payload rather than sending a multi-packet burst.
            assert!(frame.len() + 16 <= 1200);
            let header = codec::decode_header(&frame).unwrap();
            assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
            let forward =
                ForwardPayload::decode(&frame[veil_proto::header::HEADER_SIZE..]).unwrap();
            assert_eq!(forward.traffic_class, None);
            let chunk = ChunkedEnvelopePayload::decode(&forward.envelope.payload).unwrap();
            assert_eq!(chunk.chunk_index, index as u32);
            reassembled.extend_from_slice(&chunk.data);
        }
        assert_eq!(reassembled, bytes);
        let largest = veil_proto::budget::LOCAL_ENVELOPE_SEGMENT_DATA_BYTES
            * veil_proto::budget::MAX_TRANSFER_CHUNKS as usize;
        let segment = source_segment_bytes(&source, largest);
        assert!(largest.div_ceil(segment) <= veil_proto::budget::MAX_TRANSFER_CHUNKS as usize);
        assert_eq!(segment, 3600);
    }
}
