//! E2E-protected relay fallback for proxy application streams.
//!
//! Proxy streams normally use a direct authenticated session. When the chosen
//! exit is not a direct neighbour, [`RoutedFrameBroadcaster`] wraps the raw APP
//! frame in the normal DHT-routed [`DeliveryEnvelope`]. The terminal node feeds
//! the decrypted frame back into the APP dispatcher with the envelope's
//! authenticated original sender, preserving the `(node_id, stream_id)` keys
//! used by APP_OPEN / APP_DATA / APP_RECEIPT / APP_CLOSE.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, RwLock},
};

use rand_core::RngCore;
use veil_app::AppMessage;
use veil_dispatcher::{DispatchResult, FrameDispatcher};
use veil_proto::{
    codec::{decode_header, encode_header},
    delivery::DeliveryEnvelope,
    family::{AppMsg, DeliveryMsg, FrameFamily},
    header::{FrameHeader, HEADER_SIZE},
};
use veil_session::{SessionTxRegistry, glue::SessionTxBroadcaster};
use veil_types::FrameBroadcaster;
use veil_util::{rlock, wlock};

/// Internal endpoint carrying an E2E-encrypted raw APP stream frame.
///
/// It is deliberately distinct from `EXIT_PROXY_APP_ID`: every node that may
/// initiate a proxy stream needs to receive routed receipts and return data,
/// even when that node is not itself configured as an exit.
pub const ROUTED_APP_FRAME_APP_ID: [u8; 32] = [0xEF; 32];
pub const ROUTED_APP_FRAME_ENDPOINT_ID: u32 = 0;

/// Maximum time a routed synchronous APP response waits for reverse-route/key
/// discovery. The originating connector has a longer APP_OPEN receipt timeout.
const RESPONSE_RETRY_ATTEMPTS: usize = 50;
const RESPONSE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
const MAX_PENDING_RESPONSES: usize = 256;

type RoutedFrames = Vec<([u8; 32], Vec<u8>)>;

fn build_routed_envelope(
    sender: [u8; 32],
    destination: [u8; 32],
    recipient_ek: &[u8],
    frame: &[u8],
    created_at: u64,
) -> Option<DeliveryEnvelope> {
    let (ciphertext, _ack_key) =
        veil_e2e::encrypt_with_ack(recipient_ek, &sender, &destination, frame).ok()?;
    let encoded_ciphertext = ciphertext.encode();
    let mut payload = Vec::with_capacity(1 + encoded_ciphertext.len());
    payload.push(veil_proto::E2E_MARKER);
    payload.extend_from_slice(&encoded_ciphertext);

    let mut nonce = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let mut content_hash = blake3::Hasher::new();
    content_hash.update(b"veil/proxy-routed-frame/v1");
    content_hash.update(&nonce);
    content_hash.update(&sender);
    content_hash.update(&destination);
    content_hash.update(&payload);

    Some(DeliveryEnvelope {
        recipient: veil_proto::recipient::Recipient::any(destination),
        sender_node_id: sender,
        src_app_id: ROUTED_APP_FRAME_APP_ID,
        app_id: ROUTED_APP_FRAME_APP_ID,
        endpoint_id: ROUTED_APP_FRAME_ENDPOINT_ID,
        content_id: *content_hash.finalize().as_bytes(),
        created_at,
        ttl_secs: 30,
        payload,
        trace_id: 0,
        require_ack: false,
    })
}

/// Direct-session broadcaster with an E2E DHT relay fallback.
pub struct RoutedFrameBroadcaster {
    direct: SessionTxBroadcaster,
    dispatcher: Arc<FrameDispatcher>,
    mlkem_ek_resolver: Arc<dyn veil_types::MlKemEkResolver>,
    pending_key_lookups: Arc<Mutex<HashSet<[u8; 32]>>>,
}

impl RoutedFrameBroadcaster {
    pub fn new(
        session_tx_registry: Arc<RwLock<SessionTxRegistry>>,
        dispatcher: Arc<FrameDispatcher>,
        mlkem_ek_resolver: Arc<dyn veil_types::MlKemEkResolver>,
    ) -> Self {
        Self {
            direct: SessionTxBroadcaster::new(session_tx_registry),
            dispatcher,
            mlkem_ek_resolver,
            pending_key_lookups: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    fn resolve_key_once(&self, destination: [u8; 32]) {
        {
            let mut pending = self
                .pending_key_lookups
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if !pending.insert(destination) {
                return;
            }
        }
        let resolver = Arc::clone(&self.mlkem_ek_resolver);
        let pending = Arc::clone(&self.pending_key_lookups);
        tokio::spawn(async move {
            if resolver.resolve_ek(destination).await.is_some() {
                log::info!(
                    "proxy.routed.key_resolved destination={}",
                    veil_util::hex_short(&destination),
                );
            } else {
                log::warn!(
                    "proxy.routed.key_resolution_failed destination={}",
                    veil_util::hex_short(&destination),
                );
            }
            pending
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .remove(&destination);
        });
    }

    fn signal_route_discovery(&self, destination: [u8; 32], priority: u8) {
        let tx = self
            .dispatcher
            .route_miss_tx
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .as_ref()
            .cloned();
        if let Some(tx) = tx {
            let _ = tx.try_send((destination, priority));
        }
    }

    fn prepare_routed(
        &self,
        destination: &[u8; 32],
        priority: u8,
        frame: &[u8],
    ) -> Option<RoutedFrames> {
        // This internal transport is intentionally limited to the APP family;
        // it must never become a generic bypass around family-specific relay
        // admission and abuse controls.
        let Ok(header) = decode_header(frame) else {
            log::warn!("proxy.routed.invalid_app_frame reason=header");
            return None;
        };
        if header.family != FrameFamily::App as u8
            || frame.len() != HEADER_SIZE.saturating_add(header.body_len as usize)
        {
            log::warn!("proxy.routed.invalid_app_frame reason=shape");
            return None;
        }

        // A routed proxy frame is never allowed to fall back to plaintext.
        // Route discovery responses populate this cache with the recipient's
        // signed ML-KEM key; until then the caller retries the APP_OPEN.
        let now_unix = veil_util::unix_secs_now_u64();
        let time = self.mlkem_ek_resolver.cached_certificate_time(now_unix)?;
        let recipient_ek = rlock!(self.dispatcher.crypto.peer_mlkem_keys)
            .get(destination)
            .filter(|(key, _)| {
                key.valid_until_unix.is_none() || self.dispatcher.crypto.publication_time.is_none()
            })
            .and_then(|(key, _)| key.usable_at(*time.end()).map(<[u8]>::to_vec));
        let recipient_ek =
            recipient_ek.or_else(|| self.mlkem_ek_resolver.resolve_ek_cached(*destination));
        let Some(recipient_ek) = recipient_ek else {
            // Route discovery carries the next hop, but it does not by itself
            // populate the recipient's verified ML-KEM key. Start the same DHT
            // identity/certificate walk used by IPC sends and let the caller's
            // bounded retry observe the write-through cache on completion.
            self.resolve_key_once(*destination);
            self.signal_route_discovery(*destination, priority);
            return None;
        };
        let envelope = build_routed_envelope(
            self.dispatcher.local_node_id,
            *destination,
            &recipient_ek,
            frame,
            *time.start(),
        )?;
        let envelope_bytes = envelope.encode();

        let mut hops = rlock!(self.dispatcher.route_cache).lookup_all(destination);
        if hops.is_empty() {
            self.signal_route_discovery(*destination, priority);
            return None;
        }
        // RouteCache normally returns the best path first. Avoid retrying the
        // final peer immediately after the direct send above already failed;
        // cached relay alternatives remain eligible.
        hops.retain(|hop| hop != destination);
        hops.dedup();
        if hops.is_empty() {
            self.signal_route_discovery(*destination, priority);
            return None;
        }
        Some(
            hops.into_iter()
                .map(|hop| (hop, routed_frame(hop, &envelope_bytes)))
                .collect(),
        )
    }

    fn send_routed(&self, destination: &[u8; 32], priority: u8, frame: Vec<u8>) -> bool {
        let Some(frames) = self.prepare_routed(destination, priority, &frame) else {
            return false;
        };
        for (hop, routed) in frames {
            if self.direct.send_to(&hop, priority, routed) {
                return true;
            }
            wlock!(self.dispatcher.route_cache).invalidate_hop(destination, &hop);
        }
        self.signal_route_discovery(*destination, priority);
        false
    }
}

impl FrameBroadcaster for RoutedFrameBroadcaster {
    fn local_datagram_channel_state(
        &self,
        peer_id: &[u8; 32],
        local_lane: u8,
    ) -> veil_types::LocalDatagramChannelState {
        self.direct
            .local_datagram_channel_state(peer_id, local_lane)
    }

    fn supports_local_datagram_preparation(&self) -> bool {
        self.direct.supports_local_datagram_preparation()
    }

    fn prepare_local_datagram_channel(
        &self,
        peer_id: &[u8; 32],
        local_lane: u8,
        refresh: bool,
    ) -> veil_types::LocalDatagramChannelState {
        // Preparation never discovers a new route or forwards a packet.
        self.direct
            .prepare_local_datagram_channel(peer_id, local_lane, refresh)
    }

    fn supports_local_lossy_work(&self) -> bool {
        self.direct.supports_local_lossy_work()
    }

    fn send_local_lossy_work(
        &self,
        peer_id: &[u8; 32],
        priority: u8,
        bytes: Vec<u8>,
        cell: veil_types::local_lossy_work::LocalLossyCell,
    ) -> bool {
        // The IPC origin already selected a physical first hop. Do not wrap
        // these cells in another envelope or lose their local admission token.
        self.direct
            .send_local_lossy_work(peer_id, priority, bytes, cell)
    }

    fn has_datagram_transport(&self, peer_id: &[u8; 32]) -> bool {
        self.direct.has_datagram_transport(peer_id)
    }

    fn has_neutral_forward_datagram_transport(&self, peer_id: &[u8; 32]) -> bool {
        self.direct.has_neutral_forward_datagram_transport(peer_id)
    }

    fn send_to(&self, peer_id: &[u8; 32], priority: u8, bytes: Vec<u8>) -> bool {
        if self.direct.send_to(peer_id, priority, bytes.clone()) {
            return true;
        }
        self.send_routed(peer_id, priority, bytes)
    }

    fn send_reliable_to<'a>(
        &'a self,
        destination: &'a [u8; 32],
        frame: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            // This is an endpoint's own proxy stream, never transit admission.
            // Clone before the await so a disappeared direct session can fall
            // back without replaying an already accepted prefix. No locks wait.
            if self
                .direct
                .send_reliable_to(destination, frame.clone())
                .await
            {
                return true;
            }
            let Some(frames) =
                self.prepare_routed(destination, veil_proto::priority::BACKGROUND, &frame)
            else {
                return false;
            };
            for (hop, routed) in frames {
                if self.direct.send_reliable_to(&hop, routed).await {
                    return true;
                }
                wlock!(self.dispatcher.route_cache).invalidate_hop(destination, &hop);
            }
            self.signal_route_discovery(*destination, veil_proto::priority::BACKGROUND);
            false
        })
    }

    fn send_to_all_with_priority(&self, priority: u8, bytes: Arc<[u8]>) {
        self.direct.send_to_all_with_priority(priority, bytes);
    }

    fn active_node_ids(&self) -> Vec<[u8; 32]> {
        self.direct.active_node_ids()
    }
}

fn routed_frame(hop: [u8; 32], envelope_bytes: &[u8]) -> Vec<u8> {
    let body_len = 32 + envelope_bytes.len() + 8 + 1;
    let mut header = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
    header.set_priority(veil_proto::priority::INTERACTIVE);
    header.body_len = body_len as u32;
    let mut frame = Vec::with_capacity(HEADER_SIZE + body_len);
    frame.extend_from_slice(&encode_header(&header));
    frame.extend_from_slice(&hop);
    frame.extend_from_slice(envelope_bytes);
    frame.extend_from_slice(&0u64.to_be_bytes());
    frame.push(0);
    frame
}

/// Spawn the endpoint that unwraps routed raw APP frames on every node.
pub fn spawn_routed_app_frame_endpoint(
    dispatcher: Arc<FrameDispatcher>,
    app_registry: Arc<veil_app::AppEndpointRegistry>,
    session_tx_registry: Arc<RwLock<SessionTxRegistry>>,
    mlkem_ek_resolver: Arc<dyn veil_types::MlKemEkResolver>,
    logger: Arc<veil_observability::NodeLogger>,
) -> tokio::task::JoinHandle<()> {
    let (endpoint_handle, mut receiver) =
        app_registry.register(ROUTED_APP_FRAME_APP_ID, ROUTED_APP_FRAME_ENDPOINT_ID, 512);
    let broadcaster = Arc::new(RoutedFrameBroadcaster::new(
        session_tx_registry,
        Arc::clone(&dispatcher),
        mlkem_ek_resolver,
    ));
    let response_slots = Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_RESPONSES));

    tokio::spawn(async move {
        let _endpoint_handle = endpoint_handle;
        while let Some(message) = receiver.recv().await {
            let AppMessage::Deliver {
                src_node_id,
                src_app_id,
                data,
                ..
            } = message
            else {
                continue;
            };
            if src_node_id == [0u8; 32] || src_app_id != ROUTED_APP_FRAME_APP_ID {
                continue;
            }
            let bytes: &[u8] = &data;
            let Ok(header) = decode_header(bytes) else {
                continue;
            };
            if header.family != FrameFamily::App as u8
                || bytes.len() != HEADER_SIZE.saturating_add(header.body_len as usize)
            {
                continue;
            }
            let Ok(message_type) = AppMsg::try_from(header.msg_type) else {
                continue;
            };
            if !matches!(
                message_type,
                AppMsg::AppOpen | AppMsg::AppData | AppMsg::AppClose | AppMsg::AppReceipt
            ) {
                continue;
            }

            let body = &bytes[HEADER_SIZE..];
            match dispatcher.dispatch_app(&header, body, src_node_id.into()) {
                DispatchResult::Response(response) => {
                    let Ok(slot) = Arc::clone(&response_slots).try_acquire_owned() else {
                        logger.warn(
                            "proxy.routed.response_overflow",
                            "too many pending routed APP responses",
                        );
                        continue;
                    };
                    let broadcaster = Arc::clone(&broadcaster);
                    tokio::spawn(async move {
                        let _slot = slot;
                        for _ in 0..RESPONSE_RETRY_ATTEMPTS {
                            if broadcaster.send_to(
                                &src_node_id,
                                veil_proto::header::priority::INTERACTIVE,
                                response.clone(),
                            ) {
                                return;
                            }
                            tokio::time::sleep(RESPONSE_RETRY_INTERVAL).await;
                        }
                    });
                }
                DispatchResult::Violation(reason) => logger.warn(
                    "proxy.routed.app_violation",
                    format!("peer={} {reason}", veil_util::hex_short(&src_node_id)),
                ),
                DispatchResult::RateLimited => logger.warn(
                    "proxy.routed.rate_limited",
                    format!("peer={}", veil_util::hex_short(&src_node_id)),
                ),
                _ => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_endpoint_is_distinct_from_exit_endpoint() {
        assert_ne!(ROUTED_APP_FRAME_APP_ID, veil_proxy::EXIT_PROXY_APP_ID);
        let payload = veil_proto::app::AppOpenPayload {
            app_id: veil_proxy::EXIT_PROXY_APP_ID,
            endpoint_id: veil_proxy::EXIT_PROXY_ENDPOINT_ID,
            flags: 0,
        };
        assert!(!payload.encode().is_empty());
    }

    struct NoResolver;
    impl veil_types::MlKemEkResolver for NoResolver {
        fn resolve_cert(
            &self,
            _: [u8; 32],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<veil_types::VerifiedPeerCert>> + Send + '_>,
        > {
            Box::pin(async { None })
        }
    }

    #[tokio::test]
    async fn proxy_source_backpressure_waits_without_invalidating_route_or_blocking_primary() {
        use std::time::Duration;
        for direct in [true, false] {
            let destination = [2; 32];
            let relay = [3; 32];
            let first = if direct { destination } else { relay };
            let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
            let mut outbox = registry.write().unwrap().register(first);
            let mut alternate = if direct {
                Some(registry.write().unwrap().register(relay))
            } else {
                None
            };
            let dispatcher = Arc::new(veil_dispatcher::make_test_dispatcher(
                veil_cfg::NodeRole::Core,
            ));
            let (ek, dk) = veil_e2e::generate_keypair();
            dispatcher.crypto.peer_mlkem_keys.write().unwrap().insert(
                destination,
                (
                    veil_e2e::PeerMlKemKey::signed_until(
                        ek.to_vec(),
                        veil_util::unix_secs_now_u64() + 60,
                    ),
                    std::time::Instant::now(),
                ),
            );
            dispatcher
                .route_cache
                .write()
                .unwrap()
                .insert(destination, relay, 1, 2);
            let sender = RoutedFrameBroadcaster::new(
                registry.clone(),
                dispatcher.clone(),
                Arc::new(NoResolver),
            );
            let body = veil_proto::app::AppDataPayload {
                app_id: veil_proxy::EXIT_PROXY_APP_ID,
                endpoint_id: 0,
                seq: 0,
                data: vec![7; 2500],
            }
            .encode();
            let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppData as u16);
            header.body_len = body.len() as u32;
            header.set_priority(veil_proto::priority::INTERACTIVE);
            let mut frame = encode_header(&header).to_vec();
            frame.extend(body);
            assert!(registry.read().unwrap().send_to(
                &first,
                veil_proto::priority::BACKGROUND,
                frame.clone()
            ));
            let mut pending = sender.send_reliable_to(&destination, frame.clone());
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut pending)
                    .await
                    .is_err(),
                "full source queue must wait, not route away or fail"
            );
            assert!(
                registry.try_write().is_ok(),
                "no registry lock across source wait"
            );
            assert_eq!(
                dispatcher
                    .route_cache
                    .read()
                    .unwrap()
                    .lookup_all(&destination),
                vec![relay]
            );
            let mut control = FrameHeader::new(
                FrameFamily::Control as u8,
                veil_proto::family::ControlMsg::Keepalive as u16,
            );
            control.set_priority(veil_proto::priority::INTERACTIVE);
            let control = encode_header(&control).to_vec();
            assert!(registry.read().unwrap().send_to(
                &first,
                veil_proto::priority::REALTIME,
                control.clone()
            ));
            assert_eq!(&*outbox.recv().await.unwrap().1, control);
            assert_eq!(&*outbox.recv().await.unwrap().1, frame);
            assert!(
                tokio::time::timeout(Duration::from_secs(1), pending)
                    .await
                    .unwrap()
            );
            let (lane, admitted) = outbox.recv().await.unwrap();
            assert_eq!(lane, veil_proto::priority::BACKGROUND);
            assert_eq!(
                decode_header(&admitted).unwrap().priority(),
                veil_proto::priority::INTERACTIVE
            );
            if direct {
                assert_eq!(&*admitted, frame);
                assert!(
                    alternate.as_mut().unwrap().try_recv().is_err(),
                    "no duplicate fallback while direct queue is full"
                );
            } else {
                let forwarded =
                    veil_proto::delivery::ForwardPayload::decode(&admitted[HEADER_SIZE..]).unwrap();
                let e2e =
                    veil_proto::E2eEnvelope::decode(&forwarded.envelope.payload[1..]).unwrap();
                assert_eq!(
                    veil_e2e::decrypt(&dk, &dispatcher.local_node_id, &destination, &e2e).unwrap(),
                    frame
                );
            }
        }
    }

    #[test]
    fn maximal_proxy_segment_keeps_encrypted_first_hop_in_one_4k_bucket() {
        let sender = [0x11; 32];
        let destination = [0x22; 32];
        let (ek, dk) = veil_e2e::generate_keypair();
        let body = veil_proto::app::AppDataPayload {
            app_id: veil_proxy::EXIT_PROXY_APP_ID,
            endpoint_id: veil_proxy::EXIT_PROXY_ENDPOINT_ID,
            seq: 0,
            data: vec![7; veil_proto::budget::LOCAL_PROXY_STREAM_SEGMENT_DATA_BYTES],
        }
        .encode();
        let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppData as u16);
        header.set_priority(veil_proto::priority::INTERACTIVE);
        header.body_len = body.len() as u32;
        header.stream_id = 42;
        let mut raw = encode_header(&header).to_vec();
        raw.extend(body);
        let envelope = build_routed_envelope(
            sender,
            destination,
            &ek,
            &raw,
            veil_util::unix_secs_now_u64(),
        )
        .unwrap();
        let frame = routed_frame([3; 32], &envelope.encode());
        // Hop AEAD (16) and enough space for an encrypted padding frame (40).
        assert!(
            frame.len() + 16 + 40 <= 4096,
            "oversized routed source segment: {}",
            frame.len()
        );
        assert_eq!(
            decode_header(&frame).unwrap().priority(),
            veil_proto::priority::INTERACTIVE
        );
        let encrypted = veil_proto::E2eEnvelope::decode(&envelope.payload[1..]).unwrap();
        assert_eq!(
            veil_e2e::decrypt(&dk, &sender, &destination, &encrypted).unwrap(),
            raw
        );
    }

    #[test]
    fn routed_proxy_frame_is_e2e_encrypted_and_preserves_sender() {
        let sender = [0x11; 32];
        let destination = [0x22; 32];
        let (recipient_ek, recipient_dk) = veil_e2e::generate_keypair();
        let app_payload = veil_proto::app::AppOpenPayload {
            app_id: veil_proxy::EXIT_PROXY_APP_ID,
            endpoint_id: veil_proxy::EXIT_PROXY_ENDPOINT_ID,
            flags: 0,
        }
        .encode();
        let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppOpen as u16);
        header.body_len = app_payload.len() as u32;
        header.stream_id = 7;
        let mut raw_frame = encode_header(&header).to_vec();
        raw_frame.extend_from_slice(&app_payload);

        let envelope = build_routed_envelope(
            sender,
            destination,
            &recipient_ek,
            &raw_frame,
            veil_util::unix_secs_now_u64(),
        )
        .unwrap();
        assert_eq!(envelope.sender_node_id, sender);
        assert_eq!(envelope.recipient_node_id(), destination);
        assert_eq!(envelope.app_id, ROUTED_APP_FRAME_APP_ID);
        assert_eq!(envelope.payload.first(), Some(&veil_proto::E2E_MARKER));
        assert!(
            !envelope
                .payload
                .windows(raw_frame.len())
                .any(|window| window == raw_frame),
            "raw proxy frame must not be visible in the relay envelope"
        );

        let encrypted = veil_proto::E2eEnvelope::decode(&envelope.payload[1..]).unwrap();
        let decrypted =
            veil_e2e::decrypt(&recipient_dk, &sender, &destination, &encrypted).unwrap();
        assert_eq!(decrypted, raw_frame);
    }
}
