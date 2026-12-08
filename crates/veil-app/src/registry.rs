//! Application endpoint registry.
//!
//! The `AppEndpointRegistry` multiplexes incoming application-plane messages
//! to registered local endpoints. Each endpoint is identified by an
//! `(app_id, endpoint_id)` pair and backed by a `tokio::sync::mpsc` channel.
//!
//! # Registration
//!
//! ```ignore
//! let (handle, rx) = registry.register(app_id, endpoint_id);
//! // use rx to receive AppDataPayload / AppSendPayload
//! // drop `handle` to deregister automatically
//! ```
//!
//! # Routing
//!
//! The runtime calls `route_data` or `route_send` when a matching frame
//! arrives from the network. Frames for unknown endpoints are silently
//! dropped (the caller should respond with a `AppClose{reason: REFUSED}` or
//! `AppReceipt{status: NOT_FOUND}` if a reply is warranted).

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use tokio::sync::{mpsc, watch};
use veil_util::lock;

use veil_discovery::{directory::AppEndpointEntry, service::DiscoveryService};
/// Re-exported so every consumer of [`AppMessage::Deliver`] can name the trust
/// level of `src_node_id` without depending on `veil-proto` directly.
pub use veil_proto::SenderProvenance;
use veil_proto::app::{AppDataPayload, AppRtDataPayload, AppSendPayload};

use crate::AppMetrics;

// ── EndpointKey ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EndpointKey {
    pub app_id: [u8; 32],
    pub endpoint_id: u32,
}

/// Result of admitting a message to a local application's current queue.
/// This is admission, not proof the recipient has consumed the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDeliveryOutcome {
    Accepted,
    Unavailable,
    Busy,
}

// ── EndpointSender ────────────────────────────────────────────────────────────

/// Messages that an endpoint can receive.
#[derive(Debug)]
pub enum AppMessage {
    Data(AppDataPayload),
    Send(AppSendPayload),
    /// IPC-layer delivery: veil datagram from `src_node_id` destined for
    /// this endpoint. Carries the fully-decoded data without re-encoding.
    /// d: pool-backed for chat_node-style high-throughput IPC.
    Deliver {
        src_node_id: [u8; 32],
        /// What the node KNOWS about `src_node_id` (X/V-01): whether it was
        /// authenticated by the carrying session / a signature / local origin,
        /// or is merely what the frame claimed. Consult this before treating
        /// `src_node_id` as an identity — see [`SenderProvenance`].
        provenance: SenderProvenance,
        /// The DEVICE that signed this message, when the delivery path proved
        /// one. `src_node_id` names an IDENTITY — a whole device family — and
        /// every device of that family authenticates as it, so a consumer
        /// keyed by "who asked" sees one key for all of them. Only the
        /// signed-delivery path can name the member device (the verified
        /// `sig_key_idx` subkey of the sender's IdentityDocument carries its
        /// device_id); every other path has no signature to name one with and
        /// passes `None`. In-process only — this never rides the wire.
        sender_device_id: Option<[u8; 32]>,
        /// The DEVICE this came from, when the carrying path proves one — for
        /// ANSWERING, never for authorization (that is `sender_device_id`'s
        /// job, and only a signature may fill it). A direct session proves its
        /// peer device in the handshake, so it can say which member of the
        /// family is waiting for the acknowledgement; without it every answer
        /// to a multi-device identity went to whichever sibling routing picked,
        /// and the device that sent kept re-sending. Unlike
        /// `sender_device_id`, this one DOES reach the IPC client
        /// ([`veil_proto::AppDeliverPayload::origin_device`]).
        origin_device: Option<[u8; 32]>,
        src_app_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: veil_bufpool::PooledShared,
        /// Reply handle (reply-channel): non-zero ⇒ the app may reply via it.
        reply_id: u64,
    },
    /// Real-time media frame (loss-tolerant, no window check).
    RtData {
        /// Authenticated node id from the session that carried the frame.
        src_node_id: [u8; 32],
        payload: AppRtDataPayload,
        /// Local terminal queue entry time; never encoded into IPC or network bytes.
        queued_at: std::time::Instant,
    },
    /// Epidemic flood broadcast received from the veil.
    EpidemicBroadcast {
        /// Original sender of the broadcast.
        origin: [u8; 32],
        /// Application-level payload.
        payload: Vec<u8>,
    },
    /// Permanent delivery failure: all retransmit attempts for `content_id`
    /// were exhausted without receiving a `DeliveryStatus(DELIVERED)` ACK.
    /// Sent to all endpoints registered under the originating app.
    DeliveryFailed {
        content_id: [u8; 32],
    },
    /// E2E delivery stage notification.
    /// Fired for each confirmed stage of the 5-stage receipt FSM:
    /// Accepted(0), Stored(2), Fetched(6), Delivered(1), AppAcked(7).
    /// Maps directly to `delivery_status::*` constants.
    DeliveryStage {
        content_id: [u8; 32],
        stage: u8,
    },
    /// A stream was opened to this endpoint by a remote/local IPC client.
    StreamOpen {
        stream_id: u32,
        src_node_id: [u8; 32],
        /// Identity proved by this opening session; transport replies still use src_node_id.
        src_identity: [u8; 32],
        /// What the node KNOWS about `src_node_id` — same contract as
        /// [`Self::Deliver`]'s field of the same name (X/V-01). A stream
        /// initiator reaches the app as a raw 32 bytes exactly like a datagram
        /// sender did, so it carries the same label.
        provenance: SenderProvenance,
        initial_window: u32,
        /// Owns the dispatcher slot for an authenticated network open.
        lease: Option<crate::streams::AppStreamLease>,
    },
    /// Incoming stream data segment.
    StreamData {
        stream_id: u32,
        /// Physical session peer for a remotely opened stream. Local IPC pairs have no peer.
        remote_peer: Option<[u8; 32]>,
        data: Vec<u8>,
    },
    /// Stream was closed by the other side.
    StreamClose {
        stream_id: u32,
        remote_peer: Option<[u8; 32]>,
    },
}

// ── AutoPublisher ─────────────────────────────────────────────────────────────

/// Wires the registry to a `DiscoveryService` so that every `register` call
/// automatically announces the endpoint.
#[derive(Clone)]
struct AutoPublisher {
    local_node_id: [u8; 32],
    discovery: Arc<DiscoveryService>,
    /// Endpoint TTL in seconds from now.
    ttl_secs: u64,
}

impl AutoPublisher {
    fn publish(&self, app_id: [u8; 32], endpoint_id: u32) {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let expires_at = now_secs.saturating_add(self.ttl_secs);
        let entry = AppEndpointEntry {
            node_id: self.local_node_id,
            app_id,
            endpoint_id,
            gateway_node_id: None,
            // audit U12: monotonic per (node_id, app_id, endpoint_id) so the
            // directory's anti-rollback guard is meaningful (was hardcoded 0,
            // leaving the guard latent). Wall-clock seconds advance across every
            // republish AND across restarts (a persisted counter would reset on
            // restart); same-second republishes share an epoch, which the
            // strict-`<` guard accepts as a TTL refresh. u32 holds unix-seconds
            // until 2106.
            epoch: now_secs as u32,
            expires_at,
            max_concurrent_streams: 0,
            protocol_version: 0,
            bandwidth_hint_kbps: 0,
        };
        // Best-effort — ignore errors (e.g., role NotAllowed on Leaf).
        let _ = self.discovery.announce_app_endpoint(entry);
    }
}

// ── AppEndpointRegistry ───────────────────────────────────────────────────────

/// In-process demultiplexer for application endpoints.
///
/// Clone-cheap: the inner map is behind an `Arc<Mutex<_>>`.
#[derive(Clone, Default)]
pub struct AppEndpointRegistry {
    inner: Arc<Mutex<RegistryInner>>,
    metrics: Option<std::sync::Arc<dyn AppMetrics>>,
    publisher: Option<Arc<AutoPublisher>>,
    peer_revocation_check: Option<Arc<PeerRevocationCheck>>,
    delivery_diagnostics: Arc<[AtomicU32; veil_proto::ipc::DELIVERY_DIAGNOSTIC_COUNT]>,
    ratchet_diagnostics: Arc<[AtomicU32; veil_proto::ipc::RATCHET_DIAGNOSTIC_COUNT]>,
}

type PeerRevocationCheck = dyn Fn(&[u8; 32]) -> bool + Send + Sync;

/// each endpoint registration is
/// stamped with a monotonically-increasing generation counter.
/// `EndpointHandle` records the generation it owns; on drop, the
/// handle removes its slot only if the current generation matches.
/// Without this, a re-register that overwrites the slot with a fresh
/// sender could be silently torn down by the original handle's
/// Drop, leaving the new owner's `register` call permanently orphaned.
type EndpointGen = u64;

#[derive(Debug)]
struct EndpointSlot {
    sender: mpsc::Sender<AppMessage>,
    generation: EndpointGen,
    delivery: watch::Sender<EndpointDeliveryStatus>,
}

/// Local endpoint queue outcomes. No addresses or message contents.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EndpointDeliveryStatus {
    pub refused: u32,
    pub reliable_refused: u32,
}

/// A queue slot reserved against one specific endpoint registration.
pub struct AppDeliveryPermit {
    key: EndpointKey,
    generation: EndpointGen,
    registry: Arc<Mutex<RegistryInner>>,
    permit: mpsc::OwnedPermit<AppMessage>,
}

#[derive(Debug, Default)]
struct RegistryInner {
    endpoints: HashMap<EndpointKey, EndpointSlot>,
    next_generation: EndpointGen,
    delivery_failures: DeliveryFailureJournal,
}

/// A process-local registry retains only one counter and cadence per failure
/// reason. Addresses of retired or absent applications cannot accumulate in
/// diagnostics across a long session. Keep the first reason immediately
/// visible, then summarize repeated refusals without per-frame warning I/O.
const DELIVERY_FAILURE_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum DeliveryFailureKind {
    Missing,
    Full,
    Closed,
}

impl DeliveryFailureKind {
    fn outcome(self) -> LocalDeliveryOutcome {
        match self {
            Self::Missing | Self::Closed => LocalDeliveryOutcome::Unavailable,
            Self::Full => LocalDeliveryOutcome::Busy,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Missing => "NO ENDPOINT",
            Self::Full => "channel full",
            Self::Closed => "channel closed",
        }
    }
}

#[derive(Debug, Default)]
struct DeliveryFailureBucket {
    total: u64,
    pending: u64,
    last_log: Option<Instant>,
}

#[derive(Debug, PartialEq, Eq)]
struct DeliveryFailureSample {
    total: u64,
    since_last: u64,
}

impl DeliveryFailureBucket {
    fn observe(&mut self, now: Instant) -> Option<DeliveryFailureSample> {
        self.total = self.total.saturating_add(1);
        self.pending = self.pending.saturating_add(1);
        if self
            .last_log
            .is_some_and(|last| now.saturating_duration_since(last) < DELIVERY_FAILURE_LOG_INTERVAL)
        {
            return None;
        }
        self.last_log = Some(now);
        Some(DeliveryFailureSample {
            total: self.total,
            since_last: std::mem::take(&mut self.pending),
        })
    }
}

#[derive(Debug, Default)]
struct DeliveryFailureJournal {
    missing: DeliveryFailureBucket,
    full: DeliveryFailureBucket,
    closed: DeliveryFailureBucket,
}

impl DeliveryFailureJournal {
    fn observe(
        &mut self,
        kind: DeliveryFailureKind,
        now: Instant,
    ) -> Option<DeliveryFailureSample> {
        let bucket = match kind {
            DeliveryFailureKind::Missing => &mut self.missing,
            DeliveryFailureKind::Full => &mut self.full,
            DeliveryFailureKind::Closed => &mut self.closed,
        };
        bucket.observe(now)
    }
}

impl AppEndpointRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fixed process-local counters; never keyed by an identity or message.
    pub fn note_delivery_stage(
        &self,
        stage: veil_proto::ipc::DeliveryDiagnosticStage,
        count: usize,
    ) {
        if count == 0 {
            return;
        }
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let _ = self.delivery_diagnostics[stage as usize].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |old| Some(old.saturating_add(count)),
        );
    }

    pub fn delivery_diagnostic_snapshot(
        &self,
    ) -> [u32; veil_proto::ipc::DELIVERY_DIAGNOSTIC_COUNT] {
        std::array::from_fn(|i| self.delivery_diagnostics[i].load(Ordering::Relaxed))
    }

    pub fn note_ratchet_stage(&self, stage: veil_proto::ipc::RatchetDiagnosticStage, count: usize) {
        if count == 0 {
            return;
        }
        let count = u32::try_from(count).unwrap_or(u32::MAX);
        let _ = self.ratchet_diagnostics[stage as usize].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |old| Some(old.saturating_add(count)),
        );
    }

    pub fn ratchet_diagnostic_snapshot(&self) -> [u32; veil_proto::ipc::RATCHET_DIAGNOSTIC_COUNT] {
        std::array::from_fn(|i| self.ratchet_diagnostics[i].load(Ordering::Relaxed))
    }

    /// Attach a `NodeMetrics` instance so that silent channel drops are counted.
    pub fn with_metrics(mut self, metrics: std::sync::Arc<dyn AppMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Install the private network's check for explicitly revoked peers.
    pub fn with_peer_revocation_check(
        mut self,
        check: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.peer_revocation_check = Some(Arc::new(check));
        self
    }

    /// Check a peer ID before routing an application datagram.
    pub fn is_peer_revoked(&self, peer: &[u8; 32]) -> bool {
        self.peer_revocation_check
            .as_ref()
            .is_some_and(|check| check(peer))
    }

    /// The runtime dispatches datagrams under a private-network policy.
    pub fn peer_revocations_enabled(&self) -> bool {
        self.peer_revocation_check.is_some()
    }

    /// Wire in auto-publish so every `register` / `try_register` call
    /// announces the endpoint to the discovery service.
    ///
    /// * `local_node_id` — this node's 32-byte identifier.
    /// * `discovery` — the discovery service to announce to.
    /// * `ttl_secs` — lifetime of the announced record in seconds.
    pub fn with_auto_publish(
        mut self,
        local_node_id: [u8; 32],
        discovery: Arc<DiscoveryService>,
        ttl_secs: u64,
    ) -> Self {
        self.publisher = Some(Arc::new(AutoPublisher {
            local_node_id,
            discovery,
            ttl_secs,
        }));
        self
    }

    /// Register an endpoint, **overwriting** any existing registration.
    ///
    /// Returns an `EndpointHandle` (RAII guard that deregisters on drop) and a
    /// `Receiver` for incoming messages. The `capacity` argument sets the
    /// mpsc channel buffer depth.
    ///
    /// **Warning:** if the key is already occupied, the old sender is replaced.
    /// The old `EndpointHandle::drop` will then remove the *new* sender.
    /// Prefer [`try_register`] for conflict-safe registration.
    pub fn register(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        capacity: usize,
    ) -> (EndpointHandle, mpsc::Receiver<AppMessage>) {
        let (tx, rx) = mpsc::channel(capacity);
        let (delivery, status) = watch::channel(EndpointDeliveryStatus::default());
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        let generation;
        {
            let mut inner = lock!(self.inner);
            // bump the generation
            // counter so this registration is unambiguously identified
            // for the matching `EndpointHandle::drop`. Old handles
            // racing with this re-register will see their generation
            // doesn't match the current slot and skip the removal —
            // closes the race where a delayed Drop tore down the new
            // owner's mailbox.
            inner.next_generation = inner.next_generation.saturating_add(1);
            generation = inner.next_generation;
            if inner.endpoints.contains_key(&key) {
                log::warn!(
                    "app_registry: overwriting existing endpoint app_id={} endpoint_id={} — \
                     prior handle's drop is now safely no-op (generation guard)",
                    veil_util::bytes_to_hex(&app_id[..4]),
                    endpoint_id,
                );
            }
            inner.endpoints.insert(
                key,
                EndpointSlot {
                    sender: tx,
                    generation,
                    delivery,
                },
            );
        }
        if let Some(pub_) = &self.publisher {
            pub_.publish(app_id, endpoint_id);
        }
        let handle = EndpointHandle {
            key,
            generation,
            registry: Arc::clone(&self.inner),
            status,
        };
        (handle, rx)
    }

    /// Try to register an endpoint.
    ///
    /// Returns `Err` if the key is already occupied by another sender.
    /// Unlike `register`, this is conflict-safe: it never overwrites an
    /// existing live registration.
    #[allow(clippy::result_unit_err)]
    pub fn try_register(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        capacity: usize,
    ) -> Result<(EndpointHandle, mpsc::Receiver<AppMessage>), ()> {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        let generation;
        {
            let mut inner = lock!(self.inner);
            // Check if the slot is occupied and the sender is still alive.
            if let Some(existing) = inner.endpoints.get(&key)
                && !existing.sender.is_closed()
            {
                return Err(());
                // Sender is closed (holder was dropped) — reclaim the slot.
            }
            inner.next_generation = inner.next_generation.saturating_add(1);
            generation = inner.next_generation;
            let (tx, rx) = mpsc::channel(capacity);
            let (delivery, status) = watch::channel(EndpointDeliveryStatus::default());
            inner.endpoints.insert(
                key,
                EndpointSlot {
                    sender: tx,
                    generation,
                    delivery,
                },
            );
            drop(inner);
            if let Some(pub_) = &self.publisher {
                pub_.publish(app_id, endpoint_id);
            }
            let handle = EndpointHandle {
                key,
                generation,
                registry: Arc::clone(&self.inner),
                status,
            };
            Ok((handle, rx))
        }
    }

    /// Route an `AppData` frame to the matching endpoint.
    ///
    /// Returns `true` if the endpoint was found and the message was queued.
    pub fn route_data(&self, payload: AppDataPayload) -> bool {
        let key = EndpointKey {
            app_id: payload.app_id,
            endpoint_id: payload.endpoint_id,
        };
        self.send_to(key, AppMessage::Data(payload))
    }

    /// Route an `AppRtData` real-time frame to the matching endpoint.
    ///
    /// Returns `true` if the endpoint was found and the message was queued.
    pub fn route_rt_data(&self, src_node_id: [u8; 32], payload: AppRtDataPayload) -> bool {
        let key = EndpointKey {
            app_id: payload.app_id,
            endpoint_id: payload.endpoint_id,
        };
        self.send_to(
            key,
            AppMessage::RtData {
                src_node_id,
                payload,
                queued_at: std::time::Instant::now(),
            },
        )
    }

    /// Route an `AppSend` datagram to the matching endpoint.
    ///
    /// Returns `true` if the endpoint was found and the message was queued.
    pub fn route_send(&self, payload: AppSendPayload) -> bool {
        let key = EndpointKey {
            app_id: payload.app_id,
            endpoint_id: payload.endpoint_id,
        };
        self.send_to(key, AppMessage::Send(payload))
    }

    /// Route an IPC-layer deliver message to the matching endpoint.
    ///
    /// Used by the IPC data plane when a local or remote app sends a datagram
    /// to an endpoint registered by an IPC client.
    ///
    /// `provenance` is NOT optional and has no default: whichever path is
    /// delivering must state, at the call site, what it actually knows about
    /// `src_node_id` (X/V-01 — a path that silently inherited "authenticated"
    /// is exactly how a spoofable claim reached apps as an identity). A new
    /// delivery path therefore cannot compile without making that decision.
    pub fn route_ipc_deliver(
        &self,
        src_node_id: [u8; 32],
        provenance: SenderProvenance,
        src_app_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: veil_bufpool::PooledShared,
    ) -> bool {
        // No reply path on the generic delivery path — and no signature
        // either, so there is no device to name.
        self.route_ipc_deliver_with_reply(
            src_node_id,
            provenance,
            None,
            None,
            src_app_id,
            app_id,
            endpoint_id,
            data,
            0,
        )
    }

    /// Send from a local IPC binding to another local endpoint, retaining
    /// the failure reason from the same locked queue-admission decision.
    /// No separate lookup: the endpoint may close or rebind concurrently.
    pub fn route_local_ipc_deliver(
        &self,
        src_node_id: [u8; 32],
        src_app_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: veil_bufpool::PooledShared,
    ) -> LocalDeliveryOutcome {
        self.try_send_to(
            EndpointKey {
                app_id,
                endpoint_id,
            },
            AppMessage::Deliver {
                src_node_id,
                provenance: SenderProvenance::LocalIpc,
                sender_device_id: None,
                origin_device: None,
                src_app_id,
                app_id,
                endpoint_id,
                data,
                reply_id: 0,
            },
        )
    }

    /// Like [`Self::route_ipc_deliver`], for a path that proved which DEVICE
    /// the frame came from (see `origin_device` on [`AppMessage::Deliver`]).
    #[allow(clippy::too_many_arguments)]
    pub fn route_ipc_deliver_from_device(
        &self,
        src_node_id: [u8; 32],
        provenance: SenderProvenance,
        origin_device: [u8; 32],
        src_app_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: veil_bufpool::PooledShared,
    ) -> bool {
        self.route_ipc_deliver_with_reply(
            src_node_id,
            provenance,
            None,
            Some(origin_device),
            src_app_id,
            app_id,
            endpoint_id,
            data,
            0,
        )
    }

    /// Like [`Self::route_ipc_deliver`] but carries a reply handle
    /// (reply-channel): non-zero `reply_id` ⇒ the recipient app may reply via
    /// it. Used by the authenticated-delivery task when the message embedded a
    /// one-time reply path.
    ///
    /// `sender_device_id` follows the same rule as `provenance`: only a path
    /// that VERIFIED a signature may pass `Some` — it is the device_id of the
    /// subkey that verified, nothing weaker (see [`AppMessage::Deliver`]).
    #[allow(clippy::too_many_arguments)]
    pub fn route_ipc_deliver_with_reply(
        &self,
        src_node_id: [u8; 32],
        provenance: SenderProvenance,
        sender_device_id: Option<[u8; 32]>,
        origin_device: Option<[u8; 32]>,
        src_app_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: veil_bufpool::PooledShared,
        reply_id: u64,
    ) -> bool {
        self.route_delivery(
            AppMessage::Deliver {
                src_node_id,
                provenance,
                sender_device_id,
                origin_device,
                src_app_id,
                app_id,
                endpoint_id,
                data,
                reply_id,
            },
            None,
        )
    }

    /// Reserve one local queue slot before opening a retryable ciphertext.
    pub fn reserve_delivery(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
    ) -> Option<AppDeliveryPermit> {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        let mut inner = lock!(self.inner);
        let reservation = match inner.endpoints.get(&key) {
            Some(slot) => match slot.sender.clone().try_reserve_owned() {
                Ok(permit) => Ok((slot.generation, permit)),
                Err(mpsc::error::TrySendError::Full(_)) => Err(DeliveryFailureKind::Full),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(DeliveryFailureKind::Closed),
            },
            None => Err(DeliveryFailureKind::Missing),
        };
        match reservation {
            Ok((generation, permit)) => Some(AppDeliveryPermit {
                key,
                generation,
                registry: Arc::clone(&self.inner),
                permit,
            }),
            Err(kind) => {
                let sample = inner.delivery_failures.observe(kind, Instant::now());
                drop(inner);
                self.report_delivery_failure(key, kind, sample);
                None
            }
        }
    }

    /// Admit a delivery event to the current endpoint. A reservation must
    /// still name the same live registration when the message is ready.
    pub fn route_delivery(
        &self,
        message: AppMessage,
        reservation: Option<AppDeliveryPermit>,
    ) -> bool {
        let AppMessage::Deliver {
            src_node_id,
            provenance,
            sender_device_id,
            origin_device,
            app_id,
            endpoint_id,
            ..
        } = &message
        else {
            return false;
        };
        if *provenance != SenderProvenance::LocalIpc
            && (self.is_peer_revoked(src_node_id)
                || sender_device_id.is_some_and(|device| self.is_peer_revoked(&device))
                || (reservation.is_some()
                    && origin_device.is_some_and(|device| self.is_peer_revoked(&device))))
        {
            return false;
        }
        let key = EndpointKey {
            app_id: *app_id,
            endpoint_id: *endpoint_id,
        };
        let Some(reservation) = reservation else {
            return self.send_to(key, message);
        };
        let inner = lock!(self.inner);
        if reservation.key != key
            || !Arc::ptr_eq(&reservation.registry, &self.inner)
            || !inner.endpoints.get(&key).is_some_and(|slot| {
                slot.generation == reservation.generation && !slot.sender.is_closed()
            })
        {
            return false;
        }
        drop(reservation.permit.send(message));
        true
    }

    /// Get a clone of the sender for an endpoint, if it exists and is live.
    ///
    /// Used by `IpcStreamTable` to hold a reference to the acceptor's channel
    /// without going through `route_*` every time.
    pub fn get_sender(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
    ) -> Option<mpsc::Sender<AppMessage>> {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        let inner = lock!(self.inner);
        inner
            .endpoints
            .get(&key)
            .filter(|slot| !slot.sender.is_closed())
            .map(|slot| slot.sender.clone())
    }

    fn send_to(&self, key: EndpointKey, msg: AppMessage) -> bool {
        self.try_send_to(key, msg) == LocalDeliveryOutcome::Accepted
    }

    fn try_send_to(&self, key: EndpointKey, msg: AppMessage) -> LocalDeliveryOutcome {
        let mut inner = lock!(self.inner);
        let reliable = matches!(
            &msg,
            AppMessage::StreamOpen { .. }
                | AppMessage::StreamData { .. }
                | AppMessage::StreamClose { .. }
        );
        let kind = match inner.endpoints.get(&key) {
            Some(slot) => {
                let kind = match slot.sender.try_send(msg) {
                    Ok(()) => return LocalDeliveryOutcome::Accepted,
                    Err(mpsc::error::TrySendError::Full(_)) => DeliveryFailureKind::Full,
                    Err(mpsc::error::TrySendError::Closed(_)) => DeliveryFailureKind::Closed,
                };
                slot.delivery.send_modify(|status| {
                    status.refused = status.refused.saturating_add(1);
                    if reliable {
                        status.reliable_refused = status.reliable_refused.saturating_add(1);
                    }
                });
                kind
            }
            None => DeliveryFailureKind::Missing,
        };
        let sample = inner.delivery_failures.observe(kind, Instant::now());
        drop(inner);
        self.report_delivery_failure(key, kind, sample);
        kind.outcome()
    }

    /// The counters record every refusal; only warning output is sampled.
    /// Run external metrics/log sinks after releasing the endpoint mutex:
    /// a slow log sink must not block unrelated registry operations.
    fn report_delivery_failure(
        &self,
        key: EndpointKey,
        kind: DeliveryFailureKind,
        sample: Option<DeliveryFailureSample>,
    ) {
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        self.note_delivery_stage(
            match kind {
                DeliveryFailureKind::Missing => Stage::EndpointMissing,
                DeliveryFailureKind::Full => Stage::EndpointFull,
                DeliveryFailureKind::Closed => Stage::EndpointClosed,
            },
            1,
        );
        if let Some(metrics) = &self.metrics {
            match kind {
                DeliveryFailureKind::Full => metrics.inc_app_msg_channel_full(),
                DeliveryFailureKind::Closed => metrics.inc_app_msg_channel_closed(),
                DeliveryFailureKind::Missing => {}
            }
        }
        if let Some(sample) = sample {
            log::warn!(
                "app_endpoint: {} — {} refused delivery attempt(s) since previous report, total={}; \
                 latest app_id={} endpoint_id={}",
                kind.label(),
                sample.since_last,
                sample.total,
                veil_util::bytes_to_hex(&key.app_id),
                key.endpoint_id,
            );
        }
    }

    /// Route an `APP_OPEN` acceptance event to a registered endpoint as
    /// `AppMessage::StreamOpen`.
    ///
    /// Called by the frame dispatcher when a remote peer successfully opens a
    /// stream to this node's app endpoint. The endpoint can then allocate a
    /// bridge and start exchanging stream data.
    ///
    /// `provenance` is required and has no default, for the same reason
    /// [`Self::route_ipc_deliver`]'s is: a future stream-open path must state
    /// what it knows about `src_node_id` instead of inheriting a trust level
    /// nobody re-examined.
    pub fn route_stream_open(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        src_node_id: [u8; 32],
        provenance: SenderProvenance,
        initial_window: u32,
    ) -> bool {
        self.route_stream_open_from_identity(
            app_id,
            endpoint_id,
            stream_id,
            src_node_id,
            src_node_id,
            provenance,
            initial_window,
        )
    }

    /// Keep a stream's physical return route separate from its proved owner.
    /// This is local endpoint metadata, never a peer-supplied stream field.
    #[allow(clippy::too_many_arguments)]
    pub fn route_stream_open_from_identity(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        src_node_id: [u8; 32],
        src_identity: [u8; 32],
        provenance: SenderProvenance,
        initial_window: u32,
    ) -> bool {
        self.route_stream_open_with_lease(
            app_id,
            endpoint_id,
            stream_id,
            src_node_id,
            src_identity,
            provenance,
            initial_window,
            None,
        )
    }

    /// Hand over a dispatcher slot together with the authenticated open.
    #[allow(clippy::too_many_arguments)]
    pub fn route_stream_open_with_lease(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        src_node_id: [u8; 32],
        src_identity: [u8; 32],
        provenance: SenderProvenance,
        initial_window: u32,
        lease: Option<crate::streams::AppStreamLease>,
    ) -> bool {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        self.send_to(
            key,
            AppMessage::StreamOpen {
                stream_id,
                src_node_id,
                src_identity,
                provenance,
                initial_window,
                lease,
            },
        )
    }

    /// Route an `APP_DATA` segment to a registered endpoint as
    /// `AppMessage::StreamData`, preserving the `stream_id` from the frame header.
    pub fn route_stream_data(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        remote_peer: [u8; 32],
        data: Vec<u8>,
    ) -> bool {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        self.send_to(
            key,
            AppMessage::StreamData {
                stream_id,
                remote_peer: Some(remote_peer),
                data,
            },
        )
    }

    /// Route an `APP_CLOSE` event to a registered endpoint as
    /// `AppMessage::StreamClose`.
    pub fn route_stream_close(
        &self,
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        remote_peer: [u8; 32],
    ) -> bool {
        let key = EndpointKey {
            app_id,
            endpoint_id,
        };
        self.send_to(
            key,
            AppMessage::StreamClose {
                stream_id,
                remote_peer: Some(remote_peer),
            },
        )
    }

    /// Deliver an epidemic broadcast to **all** registered endpoints.
    ///
    /// Each endpoint receives its own `AppMessage::EpidemicBroadcast` copy.
    /// Silently skips full or closed channels.
    pub fn broadcast_epidemic(&self, origin: [u8; 32], payload: Vec<u8>) {
        let inner = lock!(self.inner);
        for slot in inner.endpoints.values() {
            let _ = slot.sender.try_send(AppMessage::EpidemicBroadcast {
                origin,
                payload: payload.clone(),
            });
        }
    }

    /// Notify all endpoints registered under `src_app_id` that a message failed
    /// to deliver permanently.
    ///
    /// Silently skips full or closed channels — the sender application is
    /// responsible for correlating `content_id` values it owns.
    pub fn route_delivery_failed(&self, src_app_id: [u8; 32], content_id: [u8; 32]) {
        let inner = lock!(self.inner);
        for (key, slot) in &inner.endpoints {
            if key.app_id == src_app_id {
                let _ = slot
                    .sender
                    .try_send(AppMessage::DeliveryFailed { content_id });
            }
        }
    }

    /// Notify all endpoints registered under `src_app_id` of a delivery stage
    /// transition.
    ///
    /// `stage` is one of the `delivery_status::*` constants that participate
    /// in the E2E receipt FSM: ACCEPTED, QUEUED (Stored), FETCHED, DELIVERED
    /// APP_ACKED. Silently skips full or closed channels.
    pub fn route_delivery_stage(&self, src_app_id: [u8; 32], content_id: [u8; 32], stage: u8) {
        let inner = lock!(self.inner);
        for (key, slot) in &inner.endpoints {
            if key.app_id == src_app_id {
                let _ = slot
                    .sender
                    .try_send(AppMessage::DeliveryStage { content_id, stage });
            }
        }
    }

    /// Number of currently registered endpoints.
    pub fn len(&self) -> usize {
        lock!(self.inner).endpoints.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ── EndpointHandle ────────────────────────────────────────────────────────────

/// RAII guard that deregisters an endpoint when dropped.
#[derive(Debug)]
pub struct EndpointHandle {
    key: EndpointKey,
    /// generation this handle owns.
    /// `Drop` only removes the slot if it's still on this generation —
    /// a re-register that bumped the gen is left untouched.
    generation: EndpointGen,
    registry: Arc<Mutex<RegistryInner>>,
    status: watch::Receiver<EndpointDeliveryStatus>,
}

impl EndpointHandle {
    /// Returns the key identifying this endpoint.
    pub fn key(&self) -> EndpointKey {
        self.key
    }

    pub fn delivery_status(&self) -> watch::Receiver<EndpointDeliveryStatus> {
        self.status.clone()
    }
}

impl Drop for EndpointHandle {
    fn drop(&mut self) {
        let mut inner = lock!(self.registry);
        // remove only if our gen still matches.
        // If a `register` call has bumped the slot to a fresh gen, our Drop
        // would otherwise tear down an unrelated owner's mailbox.
        if let Some(slot) = inner.endpoints.get(&self.key)
            && slot.generation == self.generation
        {
            inner.endpoints.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_proto::app::{AppDataPayload, AppSendPayload};

    #[test]
    fn failure_journal_keeps_exact_totals_and_independent_warning_cadences() {
        let now = Instant::now();
        let mut journal = DeliveryFailureJournal::default();
        for kind in [
            DeliveryFailureKind::Missing,
            DeliveryFailureKind::Full,
            DeliveryFailureKind::Closed,
        ] {
            assert_eq!(
                journal.observe(kind, now),
                Some(DeliveryFailureSample {
                    total: 1,
                    since_last: 1,
                })
            );
            assert_eq!(journal.observe(kind, now + Duration::from_secs(1)), None);
            assert_eq!(journal.observe(kind, now + Duration::from_secs(2)), None);
            assert_eq!(
                journal.observe(kind, now + DELIVERY_FAILURE_LOG_INTERVAL),
                Some(DeliveryFailureSample {
                    total: 4,
                    since_last: 3
                })
            );
        }
        assert_eq!(journal.missing.total, 4);
        assert_eq!(journal.full.total, 4);
        assert_eq!(journal.closed.total, 4);
        assert_eq!(journal.full.pending, 0);
        // Counters are process-lifetime diagnostics, not ring indices.
        let mut long_lived = DeliveryFailureBucket {
            total: u64::MAX,
            pending: u64::MAX,
            last_log: None,
        };
        assert_eq!(
            long_lived.observe(now),
            Some(DeliveryFailureSample {
                total: u64::MAX,
                since_last: u64::MAX
            })
        );
    }

    #[test]
    fn delivery_refusals_keep_exact_metrics_and_report_outside_registry_lock() {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Metrics {
            registry: Arc<Mutex<RegistryInner>>,
            full: AtomicU64,
            closed: AtomicU64,
        }
        impl AppMetrics for Metrics {
            fn inc_app_msg_channel_full(&self) {
                assert!(self.registry.try_lock().is_ok());
                self.full.fetch_add(1, Ordering::Relaxed);
            }
            fn inc_app_msg_channel_closed(&self) {
                assert!(self.registry.try_lock().is_ok());
                self.closed.fetch_add(1, Ordering::Relaxed);
            }
        }
        let registry = AppEndpointRegistry::new();
        let metrics = Arc::new(Metrics {
            registry: Arc::clone(&registry.inner),
            full: AtomicU64::new(0),
            closed: AtomicU64::new(0),
        });
        let registry = registry.with_metrics(metrics.clone());
        let app = sample_app_id();
        let send = || {
            registry.route_local_ipc_deliver(
                [1; 32],
                [2; 32],
                app,
                1,
                veil_bufpool::pooled_shared_from_vec(b"normal message".to_vec()),
            )
        };
        assert_eq!(send(), LocalDeliveryOutcome::Unavailable);
        assert!(registry.reserve_delivery(app, 1).is_none());

        let (_handle, mut rx) = registry.register(app, 1, 1);
        assert_eq!(send(), LocalDeliveryOutcome::Accepted);
        assert_eq!(send(), LocalDeliveryOutcome::Busy);
        assert!(registry.reserve_delivery(app, 1).is_none());
        assert!(rx.try_recv().is_ok());
        assert!(registry.reserve_delivery(app, 1).is_some());
        assert_eq!(send(), LocalDeliveryOutcome::Accepted);
        assert!(rx.try_recv().is_ok());

        drop(rx);
        assert_eq!(send(), LocalDeliveryOutcome::Unavailable);
        assert!(registry.reserve_delivery(app, 1).is_none());
        assert_eq!(metrics.full.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.closed.load(Ordering::Relaxed), 2);
        let guard = registry.inner.lock().unwrap();
        assert_eq!(guard.delivery_failures.missing.total, 2);
        assert_eq!(guard.delivery_failures.full.total, 2);
        assert_eq!(guard.delivery_failures.closed.total, 2);
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        let counts = registry.delivery_diagnostic_snapshot();
        assert_eq!(counts[Stage::EndpointMissing as usize], 2);
        assert_eq!(counts[Stage::EndpointFull as usize], 2);
        assert_eq!(counts[Stage::EndpointClosed as usize], 2);
    }

    #[test]
    fn delivery_reservation_requires_the_same_endpoint_generation() {
        let registry = AppEndpointRegistry::new();
        let app_id = [0xB1; 32];
        let (_first, mut old_rx) = registry.register(app_id, 7, 1);
        let stale = registry.reserve_delivery(app_id, 7).unwrap();
        assert!(registry.reserve_delivery(app_id, 7).is_none());
        let (_current, mut new_rx) = registry.register(app_id, 7, 1);
        let deliver = || AppMessage::Deliver {
            src_node_id: [0xA1; 32],
            provenance: SenderProvenance::SessionPeer,
            sender_device_id: None,
            origin_device: None,
            src_app_id: [0; 32],
            app_id,
            endpoint_id: 7,
            data: veil_bufpool::pooled_shared_from_vec(vec![1]),
            reply_id: 0,
        };
        assert!(!registry.route_delivery(deliver(), Some(stale)));
        assert!(old_rx.try_recv().is_err());
        assert!(new_rx.try_recv().is_err());
        let current = registry.reserve_delivery(app_id, 7).unwrap();
        assert!(registry.route_delivery(deliver(), Some(current)));
        assert!(matches!(new_rx.try_recv(), Ok(AppMessage::Deliver { .. })));
    }

    fn sample_app_id() -> [u8; 32] {
        [0x55u8; 32]
    }

    #[test]
    fn private_datagram_delivery_checks_the_sender_and_verified_signing_device() {
        let revoked = [7; 32];
        let admitted = [8; 32];
        let app = sample_app_id();
        let registry =
            AppEndpointRegistry::new().with_peer_revocation_check(move |peer| *peer == revoked);
        let (_handle, mut rx) = registry.register(app, 1, 8);
        let deliver = |sender, device, provenance| {
            registry.route_ipc_deliver_with_reply(
                sender,
                provenance,
                device,
                None,
                [0; 32],
                app,
                1,
                veil_bufpool::pooled_shared_from_vec(b"private data".to_vec()),
                0,
            )
        };
        assert!(!deliver(revoked, None, SenderProvenance::Signed));
        assert!(!deliver(admitted, Some(revoked), SenderProvenance::Signed));
        assert!(deliver(admitted, None, SenderProvenance::Signed));
        assert!(deliver(revoked, None, SenderProvenance::LocalIpc));
        assert!(matches!(rx.try_recv(), Ok(AppMessage::Deliver { .. })));
        assert!(matches!(rx.try_recv(), Ok(AppMessage::Deliver { .. })));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn register_and_route_data() {
        let registry = AppEndpointRegistry::new();
        let app_id = sample_app_id();
        let (_handle, mut rx) = registry.register(app_id, 1, 8);

        let payload = AppDataPayload {
            app_id,
            endpoint_id: 1,
            seq: 1,
            data: b"hello".to_vec(),
        };
        let routed = registry.route_data(payload.clone());
        assert!(routed);

        let msg = rx.try_recv().expect("message should be available");
        if let AppMessage::Data(received) = msg {
            assert_eq!(received, payload);
        } else {
            panic!("expected AppMessage::Data");
        }
    }

    #[test]
    fn route_to_unknown_endpoint_returns_false() {
        let registry = AppEndpointRegistry::new();
        let payload = AppDataPayload {
            app_id: sample_app_id(),
            endpoint_id: 99,
            seq: 0,
            data: vec![],
        };
        assert!(!registry.route_data(payload));
    }

    #[test]
    fn deregister_on_handle_drop() {
        let registry = AppEndpointRegistry::new();
        let (handle, _rx) = registry.register(sample_app_id(), 2, 4);
        assert_eq!(registry.len(), 1);
        drop(handle);
        assert_eq!(registry.len(), 0);
    }

    #[test]
    fn two_endpoints_receive_independently() {
        let registry = AppEndpointRegistry::new();
        let app_id = sample_app_id();
        let (_h1, mut rx1) = registry.register(app_id, 1, 4);
        let (_h2, mut rx2) = registry.register(app_id, 2, 4);

        registry.route_data(AppDataPayload {
            app_id,
            endpoint_id: 1,
            seq: 0,
            data: b"ep1".to_vec(),
        });
        registry.route_data(AppDataPayload {
            app_id,
            endpoint_id: 2,
            seq: 0,
            data: b"ep2".to_vec(),
        });

        if let AppMessage::Data(d) = rx1.try_recv().unwrap() {
            assert_eq!(d.data, b"ep1");
        } else {
            panic!();
        }

        if let AppMessage::Data(d) = rx2.try_recv().unwrap() {
            assert_eq!(d.data, b"ep2");
        } else {
            panic!();
        }
    }

    #[test]
    fn route_send_delivers_datagram() {
        let registry = AppEndpointRegistry::new();
        let app_id = sample_app_id();
        let (_h, mut rx) = registry.register(app_id, 3, 4);

        let payload = AppSendPayload {
            src_app_id: [0u8; 32],
            app_id,
            endpoint_id: 3,
            data: veil_bufpool::pooled_shared_from_vec(b"datagram".to_vec()),
        };
        assert!(registry.route_send(payload.clone()));

        if let AppMessage::Send(received) = rx.try_recv().unwrap() {
            assert_eq!(received, payload);
        } else {
            panic!("expected AppMessage::Send");
        }
    }

    #[test]
    fn no_messages_for_wrong_app_id() {
        let registry = AppEndpointRegistry::new();
        let (_h, mut rx) = registry.register([0xAAu8; 32], 1, 4);

        // Route to a different app_id
        registry.route_data(AppDataPayload {
            app_id: [0xBBu8; 32],
            endpoint_id: 1,
            seq: 0,
            data: vec![],
        });

        assert!(
            rx.try_recv().is_err(),
            "should not receive message for different app_id"
        );
    }
}
