//! OVL1 session runner — post-handshake frame loop.
//!
//! After an OVL1 session is established (handshake complete, peer_id known)
//! `SessionRunner::run` takes over the stream and dispatches every incoming
//! frame through `FrameDispatcher`.
//!
//! Frame framing:
//! ```text
//! [24-byte FrameHeader] [body_len bytes body]
//! ```
//! After dispatch, if the dispatcher returns a `Response`, it is written back
//! to the stream immediately. Violations are logged and counted but do not
//! close the session by default; they are forwarded to `ViolationTracker`.

use std::sync::{Arc, Mutex};
use veil_util::{lock, rlock, wlock};

use tokio::{io::AsyncWriteExt, sync::mpsc};

use veil_abuse::{BanList, ViolationTracker};
use veil_crypto::{kex, session_cipher::SessionCipher, session_kdf};
use veil_observability::{NodeLogger, NodeMetrics};
use veil_proto::{
    budget::{MLKEM_REKEY_BYTES_THRESHOLD, MLKEM_REKEY_TIME_THRESHOLD_SECS},
    codec::{decode_header, decode_header_with_limit, encode_header},
    family::{AppMsg, ControlMsg, DeliveryMsg, DiscoveryMsg, FrameFamily, SessionMsg},
    header::FrameHeader,
    session::{MlKemRekeyEkPayload, RekeyPayload},
};
use veil_transport::BoxIoStream;
use veil_types::NodeIdBytes;

use crate::dispatcher_sink::DispatchResult;
use crate::outbox::OutboxRequest;
use crate::priority_queue::PriorityQueue;

/// Shared map from peer node-id to ephemeral ML-KEM decapsulation-key seed
/// (Phase 6 slice 6h).  Used by `SessionRunner` and
/// `CryptoContext`/`FrameDispatcher`.
///
/// # Memory hygiene
///
/// Values are `SensitiveBytesN<64>` — pages pinned via `mlock(2)` when
/// `RLIMIT_MEMLOCK` permits, fall back to `Zeroizing<Vec<u8>>` otherwise.
/// Closes the swap-to-disk vector for session-lifetime ephemeral PQ
/// secrets: if pages holding a DK seed land on disk during the
/// session, anyone with read access to the swap partition can decapsulate
/// any E2E ciphertext sent to this node within that session window.
///
/// Insertion takes a raw `[u8; 64]` (the output of
/// `veil_e2e::generate_keypair`) and wraps it via
/// `SensitiveBytesN::from_bytes`; reads use `.as_array()` to expose a
/// `&[u8; 64]` view to the ml-kem decap call.
pub type PerSessionMlKemDk = Arc<
    Mutex<
        std::collections::HashMap<
            NodeIdBytes,
            veil_util::sensitive_bytes::SensitiveBytesN<{ veil_e2e::DK_SEED_BYTES }>,
        >,
    >,
>;

// ── BudgetGuard ───────────────────────────────────────────────────────────────

/// RAII guard that decrements `pow_active_difficulty` when dropped.
///
/// Ensures the difficulty budget is always released — even if the enclosing
/// async task is cancelled or a future branch returns early — preventing a
/// permanent budget leak.
pub struct BudgetGuard {
    budget: Arc<std::sync::atomic::AtomicU64>,
    difficulty: u64,
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        // Audit batch 2026-05-24 (L1): `Release` ordering ensures the
        // decrement is globally visible BEFORE any subsequent budget
        // read (e.g. a hot-path `budget > 0` check on another thread).
        // `Relaxed` was sufficient under single-thread executor but
        // multi-thread runtime can observe stale-by-one values.
        self.budget
            .fetch_sub(self.difficulty, std::sync::atomic::Ordering::Release);
    }
}

// Slice 31: `AliasGuard` (now `SessionAliasGuard`) + its constructor
// moved to `session::session_alias_guard` for consistency with slices 22-30.
// See module-doc there for rationale.

// ── await_next_input ──────────────────────────────────────────────────────────

#[path = "ordered_reader.rs"]
pub mod ordered_reader;

/// Return type [`await_next_input`].
pub enum NextInput {
    /// Complete ordered frame, retaining its node-wide memory reservation.
    Frame(Box<ordered_reader::Frame>),
    ReadFailed(ordered_reader::ReadError),
    /// First byte of the next incoming frame.
    Byte(u8),
    /// A priority-tagged frame was received from the outbox.
    OutboxFrame(crate::frame_outbox::FrameEnvelope),
    /// The registered sender was removed while waiting on a silent wire.
    OutboxClosed,
    /// An RPC request arrived in the rpc_outbox while waiting.
    RpcRequest(OutboxRequest),
    /// A timer (keepalive or idle-check) fired — caller should loop back.
    Timer,
    /// A trusted local producer requested source-channel preparation.
    LocalDatagramWarm,
    /// a replacement `BoxIoStream` arrived on `swap_rx`. The
    /// main loop swaps `self.stream` and loops back, keeping ordered AEAD
    /// state and usable independently owned children intact.
    SwapStream(BoxIoStream),
    /// The retained independent transport factory closed after a byte-only swap.
    IndependentTransportClosed,
    /// The stream read side returned EOF or an I/O error while waiting for
    /// the first byte of the next frame.
    ReadClosed(String),
    /// The dedicated writer task exited, usually because the socket write
    /// half returned an error or stalled.
    WriterClosed,
    /// The writer freed the slots required by the pending ordered batch.
    WriterReady,
    Reliable(reliable_session::ReliableEvent),
    Auxiliary(auxiliary_records::Received),
}

/// Wait for the next interesting event:
///
/// a byte arriving on `stream` (first byte of a frame)
/// a frame becoming available in `outbox` (when `Some`)
/// a timer expiring at `sleep_until` (when `Some`), or
/// a replacement stream arriving on `swap_rx`.
///
/// Returns immediately with whichever event fires first. Uses
/// `std::future::pending` for absent sources so a single `tokio::select!`
/// handles all optional-combination cases without duplication.
#[allow(clippy::too_many_arguments)]
async fn await_next_input(
    read_half: &mut tokio::io::ReadHalf<BoxIoStream>,
    frame_reader: &mut ordered_reader::Reader,
    max_frame_body: u32,
    outbox: Option<&mut crate::FrameOutbox>,
    rpc_outbox: Option<&mut mpsc::Receiver<OutboxRequest>>,
    swap_rx: Option<&mut mpsc::Receiver<BoxIoStream>>,
    sleep_until: Option<tokio::time::Instant>,
    wire_tx: &mpsc::Sender<WireBlob>,
    local_datagram_status: Option<&crate::local_datagram_status::LocalDatagramStatus>,
    wire_capacity_needed: Option<usize>,
    reliable: Option<&reliable_session::ReliableSession>,
    retained_children: Option<&ParallelChannels>,
    auxiliary: Option<&ParallelChannels>,
) -> NextInput {
    use std::future::pending;
    tokio::select! {
        event = async { match auxiliary { Some(channels) => channels.next_auxiliary().await, None => pending().await } } => NextInput::Auxiliary(event),
        _ = async {
            match retained_children {
                Some(children) => children.transport_closed().await,
                None => pending().await,
            }
        } => NextInput::IndependentTransportClosed,
        event = async {
            match reliable { Some(pool) => pool.next().await, None => pending().await }
        } => NextInput::Reliable(event),
        result = async {
            match wire_capacity_needed {
                Some(count) => wire_tx.reserve_many(count).await,
                None => pending().await,
            }
        } => match result {
            // Release the reservation; the sole producer drains on the next pass.
            Ok(permits) => { drop(permits); NextInput::WriterReady },
            Err(_) => NextInput::WriterClosed,
        },
        _ = async {
            match local_datagram_status {
                Some(status) => status.notified().await,
                None => pending::<()>().await,
            }
        } => NextInput::LocalDatagramWarm,
        r = frame_reader.read(read_half, max_frame_body) => match r {
            Ok(frame) => NextInput::Frame(Box::new(frame)),
            Err(ordered_reader::ReadError::Closed(e)) => NextInput::ReadClosed(e),
            Err(e) => NextInput::ReadFailed(e),
        },
        frame = async {
            match outbox {
                Some(rx) => rx.recv_envelope().await,
                None     => pending::<Option<crate::frame_outbox::FrameEnvelope>>().await,
            }
        } => match frame {
            Some(frame) => NextInput::OutboxFrame(frame),
            None => NextInput::OutboxClosed,
        },
        Some(req) = async {
            match rpc_outbox {
                Some(rx) => rx.recv().await,
                None     => pending::<Option<OutboxRequest>>().await,
            }
        } => NextInput::RpcRequest(req),
        Some(new_stream) = async {
            match swap_rx {
                Some(rx) => rx.recv().await,
                None     => pending::<Option<BoxIoStream>>().await,
            }
        } => NextInput::SwapStream(new_stream),
        _ = async {
            match sleep_until {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None           => pending::<()>().await,
            }
        } => NextInput::Timer,
        // b: monitor writer task health. If the writer
        // task's `wire_rx` is dropped (writer exited on write error
        // or timeout), this future resolves immediately and the main
        // loop sees `Closed` on the next iteration — same teardown
        // path as a peer FIN on the read side. Without this arm
        // a runner with no pending outbound traffic would not notice
        // the writer dying (test scenario: one frame to send, write
        // fails immediately, writer exits, but main loop is parked
        // on `await_next_input` waiting for input that never comes).
        _ = wire_tx.closed() => NextInput::WriterClosed,
    }
}

/// Session-scoped state for the independently encrypted, loss-tolerant media
/// lane. It exists only after capability AND transport negotiation succeed.
const LOCAL_TRACE_SLOTS: usize = crate::LOCAL_SIGNALING_LANE as usize + 1;

struct RealtimeDatagramLane {
    sender: Option<Arc<Mutex<RealtimeSender>>>,
    local_reliable: Option<local_reliable_admission::LocalReliableAdmission>,
    source_activity: Arc<crate::local_source_activity::LocalSourceActivity>,
    primary_record_expired: u64,
    pressure_trace: [(u64, Option<std::time::Instant>); LOCAL_TRACE_SLOTS],
    recoverable_wait_trace: [Option<std::time::Instant>; 3],
    peer_rotates: bool,
    peer_circuit_datagrams: bool,
    peer_neutral_forwards: bool,
    parallel: Option<ParallelChannels>,
}

#[path = "channel_assignments.rs"]
mod channel_assignments;
#[path = "ordered_lanes.rs"]
mod ordered_lanes;
pub use ordered_lanes::ParallelOrderedOffer;

enum ParallelChannels {
    // Keep the runner's async state small regardless of transport. Each
    // session still owns exactly one bounded pool with the same drop lifetime.
    Quic(Box<parallel_lanes::ParallelSession>),
    Ordered(Box<ordered_lanes::OrderedSession>),
}
impl ParallelChannels {
    async fn transport_closed(&self) {
        match self {
            Self::Quic(session) => session.transport_closed().await,
            Self::Ordered(session) => session.transport_closed().await,
        }
    }
    fn note_reliable_frame(&self, canonical_full: bool) -> bool {
        match self {
            Self::Quic(s) => s.note_reliable_frame(canonical_full),
            Self::Ordered(s) => s.note_reliable_frame(canonical_full),
        }
    }
    fn reliable_delivery(&self) -> bool {
        match self {
            Self::Quic(s) => s.reliable_delivery(),
            Self::Ordered(s) => s.reliable_delivery(),
        }
    }
    async fn next_auxiliary(&self) -> auxiliary_records::Received {
        match self {
            Self::Quic(s) => s.next_auxiliary().await,
            Self::Ordered(_) => std::future::pending().await,
        }
    }
    fn has_auxiliary(&self) -> bool {
        matches!(self, Self::Quic(s) if s.has_auxiliary())
    }
    fn has_auxiliary_app_streams(&self) -> bool {
        matches!(self, Self::Quic(s) if s.has_auxiliary_app_streams())
    }
    fn network_control_source(&self) -> u8 {
        match self {
            Self::Quic(s) => s.network_control_source(),
            Self::Ordered(_) => crate::LOCAL_SIGNALING_LANE,
        }
    }
    fn auxiliary_sender(
        &mut self,
        priority: u8,
        activity: &crate::local_source_activity::LocalSourceActivity,
    ) -> Option<crate::reliable_frames::ReliableFrameHandle> {
        match self {
            Self::Quic(s) => s.auxiliary_sender(priority, activity),
            Self::Ordered(_) => None,
        }
    }
    fn reliable_direct_app(&self) -> bool {
        match self {
            Self::Quic(s) => s.reliable_direct_app(),
            Self::Ordered(s) => s.reliable_direct_app(),
        }
    }
    fn reliable(&self) -> Option<&reliable_session::ReliableSession> {
        match self {
            Self::Quic(s) => s.reliable(),
            Self::Ordered(s) => s.reliable(),
        }
    }
    fn rekey(&mut self, tx: &[u8; 32], rx: &[u8; 32], sid: [u8; 32]) {
        match self {
            Self::Quic(s) => s.rekey(tx, rx, sid),
            Self::Ordered(s) => s.rekey(tx, rx, sid),
        }
    }
    fn prepare(&mut self, priority: u8) {
        match self {
            Self::Quic(s) => {
                s.prepare(priority);
            }
            Self::Ordered(s) => s.prepare(),
        }
    }
    fn sender(
        &mut self,
        priority: u8,
        body: &[u8],
        kind: RealtimeLaneFrameKind,
        ingress: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> Option<Arc<Mutex<RealtimeSender>>> {
        match self {
            Self::Quic(s) => {
                let selected = s.prepare_frame_with_carrier(priority, body, kind, ingress)?;
                let sender = s.sender_arc(selected.physical);
                lock!(sender).sent_counter = Some((s.offer_diagnostics(), selected.counter));
                Some(sender)
            }
            Self::Ordered(s) => s.sender_with_carrier(priority, body, kind, ingress),
        }
    }
}

#[path = "lossy_transport.rs"]
mod lossy_transport;
use lossy_transport::{LossySendError, LossyTransportHandle};

#[cfg(test)]
#[path = "ordered_receiver_tests.rs"]
mod ordered_receiver_tests;
#[cfg(test)]
#[path = "reliable_session_tests.rs"]
mod reliable_session_tests;

struct RealtimeSender {
    source_cost_id: u64,
    handle: LossyTransportHandle,
    tx: crate::datagram_flows::SessionDatagramTx,
    max_datagram_size: usize,
    // A shared fallback can carry several source slots. Observe each slot
    // independently so its first send cannot hide a later producer's path.
    logged_send_kinds: [u8; LOCAL_TRACE_SLOTS],
    congestion_drops: u64,
    admission_trace: [(u64, u64, u64, u64, Option<std::time::Instant>); LOCAL_TRACE_SLOTS],
    admission_queue_max_us: [u64; LOCAL_TRACE_SLOTS],
    last_congestion_log: std::time::Instant,
    broken: bool,
    sent_counter: Option<(Arc<parallel_lanes::ParallelDiagnostics>, usize)>,
}

impl RealtimeSender {
    fn new(
        handle: impl Into<LossyTransportHandle>,
        tx: crate::datagram_flows::SessionDatagramTx,
    ) -> Self {
        let handle = handle.into();
        static NEXT_SOURCE_COST_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        let source_cost_id = NEXT_SOURCE_COST_ID
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |id| id.checked_add(1),
            )
            .expect("source carrier id exhausted");
        Self {
            source_cost_id,
            max_datagram_size: handle.max_size().unwrap_or(0),
            handle,
            tx,
            logged_send_kinds: [0; LOCAL_TRACE_SLOTS],
            congestion_drops: 0,
            admission_trace: [(0, 0, 0, 0, None); LOCAL_TRACE_SLOTS],
            admission_queue_max_us: [0; LOCAL_TRACE_SLOTS],
            last_congestion_log: std::time::Instant::now(),
            broken: false,
            sent_counter: None,
        }
    }

    fn trace_admission(
        &mut self,
        logger: &veil_observability::NodeLogger,
        peer: &NodeIdBytes,
        priority: u8,
        outcome: u8,
        independent: bool,
        queue: (usize, std::time::Instant),
    ) {
        if !crate::rt_trace::rt_trace_enabled() {
            return;
        }
        let Some(entry) = self.admission_trace.get_mut(usize::from(priority)) else {
            return;
        };
        let (available, queued_at) = queue;
        let max_age = &mut self.admission_queue_max_us[usize::from(priority)];
        *max_age = (*max_age).max(queued_at.elapsed().as_micros().min(u64::MAX as u128) as u64);
        match outcome {
            0 => entry.0 = entry.0.saturating_add(1),
            1 => entry.1 = entry.1.saturating_add(1),
            2 => entry.2 = entry.2.saturating_add(1),
            _ => entry.3 = entry.3.saturating_add(1),
        }
        let now = std::time::Instant::now();
        if entry
            .4
            .is_some_and(|last| now.duration_since(last).as_secs() < 1)
        {
            return;
        }
        logger.info(
            "session.rt_trace.datagram_admission",
            format!(
                "peer_id={} local_slot={priority} accepted={} buffer_drops={} bandwidth_drops={} capacity_deferrals={} queued_wire_bytes={} outbox_to_transport_max_us={max_age} independent={independent} {}",
                hex_short(peer), entry.0, entry.1, entry.2, entry.3,
                veil_transport::REALTIME_DATAGRAM_BUFFER_BYTES.saturating_sub(available),
                self.handle.path_trace(),
            ),
        );
        *entry = (0, 0, 0, 0, Some(now));
    }
}

impl RealtimeDatagramLane {
    /// Opt-in local wait evidence; no source role or scheduling hint is sent.
    fn trace_recoverable_wait(
        &mut self,
        logger: &veil_observability::NodeLogger,
        peer: &NodeIdBytes,
        gate: usize,
        queued_at: std::time::Instant,
        capacity: Option<(usize, usize)>,
    ) {
        if !crate::rt_trace::rt_trace_enabled() {
            return;
        }
        let Some(last) = self.recoverable_wait_trace.get_mut(gate) else {
            return;
        };
        let now = std::time::Instant::now();
        if last.is_some_and(|at| now.saturating_duration_since(at).as_secs() < 1) {
            return;
        }
        *last = Some(now);
        logger.info(
            "session.rt_trace.recoverable_wait",
            format!(
                "peer_id={} gate={} queued_ms={} needed_bytes={} available_bytes={} scope=endpoint",
                hex_short(peer),
                ["child_unavailable", "transport_capacity", "source_budget"][gate],
                now.saturating_duration_since(queued_at).as_millis(),
                capacity.map_or(0, |(needed, _)| needed),
                capacity.map_or(0, |(_, available)| available),
            ),
        );
    }

    /// Trusted local sources with negotiated children must never collapse
    /// back onto the parent's congestion budget or ordered writer. Forwarded
    /// INTERACTIVE traffic keeps ordinary compatibility; no wire role grants
    /// a remote producer this endpoint-only rule.
    fn requires_independent_source(
        &self,
        priority: u8,
        ingress: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> bool {
        self.parallel.is_some()
            && ingress.is_none()
            // Lifecycle controls retain canonical compatibility while their
            // generic child warms. Dropping the first offer/answer here would
            // delay call setup; subsequent controls use the ready child.
            && priority != crate::LOCAL_SIGNALING_LANE
            && crate::local_datagram_status::LOCAL_DATAGRAM_PRIORITIES.contains(&priority)
    }

    fn trace_source_pressure(
        &mut self,
        logger: &veil_observability::NodeLogger,
        peer: &NodeIdBytes,
        priority: u8,
    ) {
        if !crate::rt_trace::rt_trace_enabled() {
            return;
        }
        let Some((drops, last)) = self.pressure_trace.get_mut(usize::from(priority)) else {
            return;
        };
        *drops = drops.saturating_add(1);
        let now = std::time::Instant::now();
        if last.is_some_and(|last| now.duration_since(last).as_secs() < 1) {
            return;
        }
        logger.info(
            "session.rt_trace.local_source_pressure",
            format!(
                "peer_id={} local_slot={priority} drops={drops} scope=endpoint",
                hex_short(peer)
            ),
        );
        *drops = 0;
        *last = Some(now);
    }

    fn allow_secondary(&mut self, priority: u8, bytes: usize, now: std::time::Instant) -> bool {
        if let Some(feedback) = self.local_reliable.as_mut() {
            return feedback.allow_secondary(priority, bytes, now);
        }
        !matches!(
            priority,
            veil_proto::priority::BULK
                | veil_proto::priority::BACKGROUND
                | veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
        ) || self.source_activity.allow_secondary(bytes, now)
    }

    fn select_sender(
        &mut self,
        priority: u8,
        frame: &[u8],
        body: &[u8],
        kind: RealtimeLaneFrameKind,
        ingress: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> Option<(Arc<Mutex<RealtimeSender>>, bool)> {
        let ready = self
            .parallel
            .as_mut()
            .and_then(|parallel| parallel.sender(priority, body, kind, ingress));
        let now = std::time::Instant::now();
        if let Some(sender) = ready {
            if priority == veil_proto::priority::REALTIME {
                let sender = lock!(sender);
                if let Some(quic) = sender.handle.quic()
                    && let Some(feedback) = self.local_reliable.as_mut()
                {
                    feedback.observe_primary_path(quic, now);
                }
                if let LossyTransportHandle::Ordered(handle) = &sender.handle {
                    let progress = handle.progress();
                    if progress.expired_records > self.primary_record_expired
                        || progress
                            .active_record_age
                            .is_some_and(|age| age >= std::time::Duration::from_millis(150))
                    {
                        self.source_activity.note_primary_transport_pressure(now);
                    }
                    self.primary_record_expired = progress.expired_records;
                }
            }
            if let Some(feedback) = self.local_reliable.as_mut() {
                feedback.observe(priority, frame, now, true);
            }
            Some((sender, true))
        } else {
            if let Some(feedback) = self.local_reliable.as_mut() {
                feedback.observe(priority, frame, now, false);
            }
            if self.requires_independent_source(priority, ingress) {
                return None;
            }
            self.sender.as_ref().map(|sender| (sender.clone(), false))
        }
    }
}

#[path = "auxiliary_app_streams.rs"]
mod auxiliary_app_streams;
#[path = "auxiliary_records.rs"]
pub(super) mod auxiliary_records;
#[path = "parallel_lanes.rs"]
mod parallel_lanes;
#[path = "reliable_session.rs"]
pub mod reliable_session;
#[path = "reliable_streams.rs"]
mod reliable_streams;
#[path = "source_work_cost.rs"]
mod source_work_cost;
pub use parallel_lanes::{
    BoundOrderedChild, BoundReliableChild, ParallelDiagnostics, ParallelPeekOutcome,
    ParallelQuicOffer, ParallelRegistration, ParallelRegistry, RegisteredOrderedChannel,
    RegisteredReliableChannel,
};

const LOCAL_DATAGRAM_BACKLOG_BYTES: usize = 4 * 1024;

/// Leave room for a local latency-sensitive producer before admitting ordinary
/// throughput traffic. The choice is process-local; forwarded user packets at
/// a relay all have INTERACTIVE priority and receive identical treatment.
fn local_datagram_fits(priority: u8, wire_len: usize, available: usize) -> bool {
    // Local queue indices do not encode their priority: signaling uses a
    // separate FIFO, but must not be charged as bulk at transport admission.
    let priority = crate::priority_queue::service_priority(usize::from(priority));
    let reserve = if priority >= veil_proto::priority::BULK {
        crate::datagram_flows::MAX_FRAME_WIRE_BYTES
    } else {
        0
    };
    let fits = wire_len
        .checked_add(reserve)
        .is_some_and(|required| required <= available);
    if !fits || priority < veil_proto::priority::BULK {
        return fits;
    }
    // Reserving capacity alone still leaves a primary packet behind tens of
    // kilobytes already accepted by Quinn. Bound local throughput backlog to
    // 4 KiB, admitting one larger complete cell only when that queue is empty.
    // Relay user cells all use INTERACTIVE and never enter this endpoint rule.
    local_datagram_backlog_fits(wire_len, available)
}

/// Endpoint source deadlines include original local session ingress. The SDK's
/// pre-IPC deadline is not serialized by AppRtSend, so retain the queue's own
/// existing age limit for local secondary sources as well. Forwarded cells
/// have INTERACTIVE local class and do not opt in; no role goes on the wire.
fn local_datagram_expiry(
    envelope: &crate::frame_outbox::FrameEnvelope,
) -> Option<std::time::Instant> {
    let local_age = match envelope.frame.0 {
        veil_proto::priority::REALTIME => Some(crate::priority_queue::LOCAL_PRIMARY_MAX_AGE),
        veil_proto::priority::BULK | veil_proto::priority::BACKGROUND
            if envelope.carrier.is_none() =>
        {
            Some(crate::priority_queue::LOSSY_REALTIME_MAX_AGE)
        }
        _ => None,
    };
    let queued = local_age.map(|age| envelope.queued_at + age);
    match (queued, envelope.expires_at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A prepared primary sibling carries only this endpoint source, so it need
/// not preserve old shared-lane capacity for an already queued large cell.
/// Keep its admitted backlog fresh rather than filling all 64 KiB with audio.
fn local_primary_datagram_fits(wire_len: usize, available: usize) -> bool {
    wire_len <= available && local_datagram_backlog_fits(wire_len, available)
}

const LOCAL_DATAGRAM_CAPACITY_RETRY: std::time::Duration = std::time::Duration::from_millis(2);

fn independent_source_capacity_retry(
    envelope: &crate::frame_outbox::FrameEnvelope,
    independent: bool,
    now: std::time::Instant,
) -> bool {
    independent
        && envelope.carrier.is_none()
        && match envelope.frame.0 {
            // An occupied child can drain after several retry turns. Keep
            // primary frames in the existing bounded priority queue until their
            // original deadline, without increasing the transport backlog.
            veil_proto::priority::REALTIME => {
                local_datagram_expiry(envelope).is_some_and(|deadline| now < deadline)
            }
            veil_proto::priority::BULK | veil_proto::priority::BACKGROUND => true,
            _ => false,
        }
}

/// Retain the exact bounded local envelope while its own child queue drains.
/// It keeps its original age/deadline and any owned credit. Other sources can
/// run in this pass; retry on a timer without increasing the transport backlog.
fn defer_local_datagram(
    pq: &mut PriorityQueue,
    envelope: crate::frame_outbox::FrameEnvelope,
    waiting: &mut bool,
    retry_at: &mut Option<std::time::Instant>,
) {
    let next = std::time::Instant::now() + LOCAL_DATAGRAM_CAPACITY_RETRY;
    let retry = local_datagram_expiry(&envelope).map_or(next, |deadline| next.min(deadline));
    pq.restore_lossy_envelope(envelope);
    *waiting = true;
    *retry_at = Some(retry_at.map_or(retry, |old| old.min(retry)));
}

fn local_datagram_backlog_fits(wire_len: usize, available: usize) -> bool {
    let queued = veil_transport::REALTIME_DATAGRAM_BUFFER_BYTES.saturating_sub(available);
    queued
        .checked_add(wire_len)
        .is_some_and(|bytes| bytes <= wire_len.max(LOCAL_DATAGRAM_BACKLOG_BYTES))
}

#[cfg(test)]
#[path = "quic_backlog_tests.rs"]
mod quic_backlog_tests;

#[path = "local_primary_write.rs"]
mod local_primary_write;
#[path = "local_reliable_admission.rs"]
mod local_reliable_admission;

#[path = "local_source_stream_budget.rs"]
mod local_source_stream_budget;

/// Tokio join handles detach when dropped; receivers must instead be cancelled
/// with their owning carrier. Canonical receivers retire on a stream swap;
/// independently owned children survive it only within their parent authority
/// and the original session's configured transport lifetime.
struct RealtimeReceiverTask(tokio::task::JoinHandle<()>);

/// A session cancellation must also cancel its writer. A bare JoinHandle
/// detaches on drop, leaving the socket's WriteHalf and canonical transport
/// authority alive while a blocked write waits for its I/O timeout.
struct OwnedWriter(tokio::task::JoinHandle<()>);

impl Drop for OwnedWriter {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl std::future::Future for OwnedWriter {
    type Output = Result<(), tokio::task::JoinError>;
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0).poll(cx)
    }
}

impl Drop for RealtimeReceiverTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Session services retained by the independently running realtime receiver.
/// Keeping them together makes the task's ownership boundary explicit and
/// prevents its spawn helper from growing a parallel copy of `SessionRunner`'s
/// argument list as abuse handling and observability evolve.
#[derive(Clone)]
struct RealtimeReceiverContext {
    peer_id: NodeIdBytes,
    dispatcher: Arc<dyn crate::dispatcher_sink::DispatcherSink>,
    logger: Arc<NodeLogger>,
    metrics: Option<Arc<NodeMetrics>>,
    ban_list: Arc<Mutex<BanList>>,
    violation_tracker: Arc<Mutex<ViolationTracker>>,
    activity: Arc<crate::datagram_activity::AuthenticatedDatagramActivity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RealtimeLaneFrameKind {
    DirectApp,
    RelayForward,
    CircuitDatagram,
}

impl RealtimeLaneFrameKind {
    fn label(self) -> &'static str {
        match self {
            Self::DirectApp => "app_rt_data",
            Self::RelayForward => "relay_forward",
            Self::CircuitDatagram => "circuit_datagram",
        }
    }

    fn bit(self) -> u8 {
        match self {
            Self::DirectApp => 1,
            Self::RelayForward => 2,
            Self::CircuitDatagram => 4,
        }
    }
}

/// Accept one complete loss-tolerant frame. Besides direct `AppRtData`, the
/// lane admits the canonical, unacknowledged, short-TTL REALTIME
/// `Delivery::Forward` form and explicitly loss-tolerant `CircuitDatagram`.
/// Reliable circuit cells and every other frame stay on the ordered stream, so
/// unknown extensions and reliable traffic cannot silently acquire lossy
/// semantics or bypass its normal parser.
fn decode_realtime_lane_frame(frame: &[u8]) -> Option<(FrameHeader, &[u8], RealtimeLaneFrameKind)> {
    use veil_proto::header::HEADER_SIZE;
    if frame.len() < HEADER_SIZE || frame.len() > crate::realtime_datagram::MAX_REALTIME_FRAME {
        return None;
    }
    let header = decode_header_with_limit(
        &frame[..HEADER_SIZE],
        crate::realtime_datagram::MAX_REALTIME_FRAME as u32,
    )
    .ok()?;
    let expected_len = HEADER_SIZE.checked_add(header.body_len as usize)?;
    if header.header_len as usize != HEADER_SIZE || expected_len != frame.len() {
        return None;
    }
    let body = &frame[HEADER_SIZE..];
    let kind = if header.family == FrameFamily::App as u8
        && header.msg_type == AppMsg::AppRtData as u16
        && header.priority() == veil_proto::priority::REALTIME
    {
        RealtimeLaneFrameKind::DirectApp
    } else if header.family == FrameFamily::Delivery as u8
        && header.msg_type == DeliveryMsg::Forward as u16
        && veil_proto::delivery::ForwardPayload::is_realtime_datagram_eligible(body)
    {
        RealtimeLaneFrameKind::RelayForward
    } else if header.family == FrameFamily::RelayChain as u8
        && header.msg_type == veil_proto::family::RelayChainMsg::CircuitDatagram as u16
        && veil_anonymity::circuit_wire::CircuitDataPayload::validate(body).is_ok()
    {
        RealtimeLaneFrameKind::CircuitDatagram
    } else {
        return None;
    };
    Some((header, body, kind))
}

/// Transport capability only; no application role is inspected here.
fn datagram_lane_supports_frame(frame: &[u8], circuit: bool, neutral: bool) -> bool {
    decode_realtime_lane_frame(frame).is_some_and(|(_, body, kind)| {
        (kind != RealtimeLaneFrameKind::CircuitDatagram || circuit)
            && (kind != RealtimeLaneFrameKind::RelayForward
                || veil_proto::delivery::ForwardPayload::realtime_datagram_class(body)
                    != Some(veil_proto::priority::INTERACTIVE)
                || neutral)
    })
}

/// Once the ordinary pass exposes a new FIFO head, retry its negotiated
/// datagram transport before placing it on the canonical ordered carrier.
/// No head is skipped. With no ordinary progress, preserve the fallback for
/// a head already attempted by the preceding datagram pass.
fn retry_datagram_head(
    frame: &[u8],
    capabilities: Option<(bool, bool)>,
    ordinary_progress: bool,
) -> bool {
    ordinary_progress
        && capabilities
            .is_some_and(|(circuit, neutral)| datagram_lane_supports_frame(frame, circuit, neutral))
}

/// Source-only classification also covers the old ordered circuit discriminant.
/// Remote forwarding is excluded by its trusted local slot and return carrier.
fn local_primary_stream_frame(priority: u8, frame: &[u8]) -> bool {
    if priority != veil_proto::priority::REALTIME {
        return false;
    }
    if decode_realtime_lane_frame(frame).is_some() {
        return true;
    }
    let Some(header) = frame
        .get(..veil_proto::header::HEADER_SIZE)
        .and_then(|bytes| decode_header_with_limit(bytes, u32::MAX).ok())
    else {
        return false;
    };
    header.family == FrameFamily::RelayChain as u8
        && header.msg_type == veil_proto::family::RelayChainMsg::CircuitData as u16
        && frame.len() == veil_proto::header::HEADER_SIZE + header.body_len as usize
}

/// Circuit bodies have already passed `decode_realtime_lane_frame`. Separate
/// transit circuits' fragment/replay state while keeping every one in the same
/// INTERACTIVE queue. The per-link circuit id is already known to this hop;
/// only an authenticated random flow id appears in VDF1 on the wire.
fn local_datagram_flow(priority: u8, body: &[u8], kind: RealtimeLaneFrameKind) -> u64 {
    if priority == veil_proto::priority::INTERACTIVE
        && kind == RealtimeLaneFrameKind::CircuitDatagram
    {
        (1u64 << 32) | u64::from(u32::from_be_bytes(body[..4].try_into().unwrap()))
    } else {
        u64::from(priority)
    }
}

/// Stream fallback must be understood even by peers predating CircuitDatagram.
fn circuit_datagram_stream_fallback(
    frame: veil_bufpool::PooledShared,
) -> veil_bufpool::PooledShared {
    let Some((mut header, body, RealtimeLaneFrameKind::CircuitDatagram)) =
        decode_realtime_lane_frame(&frame)
    else {
        return frame;
    };
    header.msg_type = veil_proto::family::RelayChainMsg::CircuitData as u16;
    let mut bytes = encode_header(&header).to_vec();
    bytes.extend_from_slice(body);
    veil_bufpool::pooled_shared_from_vec(bytes)
}

/// Preserve lossy semantics even when the current transport has no QUIC
/// DATAGRAM lane. Canonical realtime frames get a small newest-wins budget in
/// the ordered-stream priority queue; control/keepalive frames retain normal
/// reliable FIFO behaviour.
///
/// Returns `true` when the frame took the lossy realtime lane — the caller
/// feeds this into `SessionTimers::note_realtime_activity` so an active
/// media flow arms the accelerated liveness cadence (mobility slice).
#[cfg(test)]
fn enqueue_outbox_frame(
    pq: &mut PriorityQueue,
    priority: u8,
    frame: veil_bufpool::PooledShared,
) -> bool {
    enqueue_outbox_envelope(pq, (priority, frame).into(), None)
}

fn enqueue_outbox_envelope(
    pq: &mut PriorityQueue,
    envelope: crate::frame_outbox::FrameEnvelope,
    source_activity: Option<&crate::local_source_activity::LocalSourceActivity>,
) -> bool {
    let lossy =
        envelope.local_work.is_some() || decode_realtime_lane_frame(&envelope.frame.1).is_some();
    // CircuitDatagram is downgraded before enqueueing for some legacy hops.
    // Its source-only local slot still identifies the low-latency producer;
    // forwarded CircuitData always arrives in the neutral INTERACTIVE slot.
    let legacy_circuit = envelope
        .frame
        .1
        .get(..veil_proto::header::HEADER_SIZE)
        .and_then(|bytes| decode_header_with_limit(bytes, u32::MAX).ok())
        .is_some_and(|header| {
            header.family == FrameFamily::RelayChain as u8
                && header.msg_type == veil_proto::family::RelayChainMsg::CircuitData as u16
        });
    if envelope.frame.0 == veil_proto::priority::REALTIME
        && envelope.carrier.is_none()
        && (lossy || legacy_circuit)
    {
        let now = std::time::Instant::now();
        pq.note_local_primary(now);
        if let Some(activity) = source_activity {
            activity.note(now);
        }
    }
    pq.push_envelope(envelope, lossy);
    lossy
}

/// A rekey handed to the realtime receiver: the session's new RX key and id.
///
/// A channel rather than a shared lock, because the alternative is taking one
/// per DATAGRAM on a media path to serve an event that happens once an hour.
///
/// A WATCH, because the receiver only ever needs the LATEST key. This was a
/// one-slot `mpsc` whose producer dropped the new rotation when the slot was
/// full, on the reasoning that the pending one superseded it. It is the other
/// way round: the pending one is stale, and the dropped one is what the
/// sender and the peer had already moved to — so the receiver applied a key
/// nobody was sending under. The grace window cannot cover that either, since
/// it retains RETIRED keys and the one missing is the new one. The lane stayed
/// deaf until the next rotation.
pub(crate) type RealtimeRekey = ([u8; 32], [u8; 32]);

/// Apply the newest rotation the watch holds, if it holds one.
///
/// Named and separate so it can be tested: the receiver itself only runs on a
/// live QUIC connection, and the property worth pinning — that a rotation
/// arriving before the previous one is applied WINS rather than being lost —
/// is about which key ends up in the cipher, not about datagram plumbing.
fn apply_pending_rekey(
    rx: &mut crate::datagram_flows::SessionDatagramRx,
    rekeys: &mut tokio::sync::watch::Receiver<Option<RealtimeRekey>>,
    now: std::time::Instant,
) {
    let latest = *rekeys.borrow_and_update();
    if let Some((rx_key, session_id)) = latest {
        rx.rekey(&rx_key, &session_id, now);
    }
}

fn spawn_realtime_receiver(
    handle: impl Into<LossyTransportHandle>,
    mut rx: crate::datagram_flows::SessionDatagramRx,
    mut rekeys: tokio::sync::watch::Receiver<Option<RealtimeRekey>>,
    context: RealtimeReceiverContext,
    carrier: Option<Arc<dyn veil_anonymity::circuit_carrier::DatagramCarrier>>,
) -> RealtimeReceiverTask {
    let handle = handle.into();
    RealtimeReceiverTask(tokio::spawn(async move {
        let RealtimeReceiverContext {
            peer_id,
            dispatcher,
            logger,
            metrics,
            ban_list,
            violation_tracker,
            activity,
        } = context;
        let mut logged_receive_kinds = 0u8;
        let mut trace = datagram_receive_trace::ReceiveTrace::new();
        let mut trace_tick = tokio::time::interval(std::time::Duration::from_secs(1));
        trace_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let tracing = crate::rt_trace::rt_trace_enabled();
            if !tracing {
                // A disabled interval is not polled; discard its old window.
                trace.take();
            }
            let datagram = match tokio::select! {
                // Biased so a rekey that is already waiting is applied before
                // the next datagram is opened: the other side switched keys
                // the moment it told us to, and one opened under the old key
                // afterwards is a drop for nothing.
                biased;
                Ok(()) = rekeys.changed() => {
                    // `changed` is cancel-safe, so losing this branch of the
                    // select never loses the rotation: the value stays in the
                    // watch until it is observed.
                    apply_pending_rekey(&mut rx, &mut rekeys, std::time::Instant::now());
                    continue;
                }
                _ = trace_tick.tick(), if tracing => {
                    let w = trace.take();
                    logger.info(
                        "session.rt_trace.datagram_receive",
                        format!(
                            "peer_id={} receiver={} datagrams={} fragments_pending={} decode_rejected={} ineligible={} dispatched={} rate_limited={} violations={} unexpected={} max_dispatch_us={} {}",
                            hex_short(&peer_id), trace.id, w.datagrams,
                            w.fragments_pending, w.decode_rejected, w.ineligible,
                            w.dispatched, w.rate_limited, w.violations, w.unexpected,
                            w.max_dispatch_us, handle.path_trace(),
                        ),
                    );
                    continue;
                }
                received = handle.recv() => received,
            } {
                Ok(datagram) => datagram,
                Err(error) => {
                    if tracing {
                        // A peer can have several live/retiring receivers. The
                        // peer alone does not identify which observed lane
                        // closed, nor whether its canonical session survived.
                        logger.info(
                            "session.rt_trace.datagram_receiver_closed",
                            format!(
                                "peer_id={} receiver={} error={error} {}",
                                hex_short(&peer_id),
                                trace.id,
                                handle.path_trace(),
                            ),
                        );
                    }
                    logger.debug(
                        "session.realtime_datagram.receiver_closed",
                        format!("peer_id={} error={error}", hex_short(&peer_id)),
                    );
                    return;
                }
            };
            if let Some(m) = &metrics {
                m.add_transport_bytes_rx(datagram.len() as u64);
            }
            if tracing {
                trace.window.datagrams += 1;
            }
            let frame = match rx.decode_datagram(&datagram, std::time::Instant::now()) {
                Ok(Some(frame)) => frame,
                Ok(None) => {
                    handle.trace_ordered_record(
                        veil_transport::ordered_record_trace::Stage::FragmentPending,
                        &datagram,
                    );
                    if tracing {
                        trace.window.fragments_pending += 1;
                    }
                    continue;
                }
                Err(_) => {
                    handle.trace_ordered_record(
                        veil_transport::ordered_record_trace::Stage::DecodeRejected,
                        &datagram,
                    );
                    if tracing {
                        trace.window.decode_rejected += 1;
                    }
                    continue;
                }
            };
            let Some((header, body, kind)) = decode_realtime_lane_frame(&frame) else {
                // Authenticated but not an exact eligible realtime frame. Keep
                // the lane lossy: discard it without tearing down the reliable
                // session or letting it bypass the normal parser.
                if tracing {
                    trace.window.ineligible += 1;
                }
                continue;
            };
            // Only a fully authenticated, replay-checked and eligible complete
            // frame proves liveness. Rejected fragments never reach this point.
            if let Some(child) = handle.ordered_trace_id() {
                crate::opaque_forward_trace::ordered_fragment(
                    crate::opaque_forward_trace::OrderedStage::AuthenticatedFrame,
                    None,
                    &peer_id,
                    &frame,
                    child,
                    &datagram,
                );
            }
            activity.note(
                tokio::time::Instant::now(),
                kind == RealtimeLaneFrameKind::DirectApp,
            );
            if logged_receive_kinds & kind.bit() == 0 {
                logged_receive_kinds |= kind.bit();
                logger.info(
                    "session.realtime_datagram.first_receive",
                    format!(
                        "peer_id={} kind={} frame_len={}",
                        hex_short(&peer_id),
                        kind.label(),
                        frame.len(),
                    ),
                );
            }
            let dispatch_started = tracing.then(std::time::Instant::now);
            let result = dispatcher.dispatch_with_carrier(
                &header,
                body,
                peer_id,
                carrier.as_ref().map(Arc::downgrade),
            );
            if let Some(started) = dispatch_started {
                trace.window.dispatched += 1;
                trace.window.max_dispatch_us = trace
                    .window
                    .max_dispatch_us
                    .max(started.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);
            }
            match result {
                DispatchResult::NoResponse => {}
                DispatchResult::RateLimited => {
                    if tracing {
                        trace.window.rate_limited += 1;
                    }
                }
                DispatchResult::Violation(reason) => {
                    if tracing {
                        trace.window.violations += 1;
                    }
                    logger.warn(
                        "session.realtime_datagram.violation",
                        format!("peer_id={} reason={reason}", hex_short(&peer_id)),
                    );
                    let mut bans = lock!(ban_list);
                    let mut tracker = lock!(violation_tracker);
                    tracker.record_with_log(
                        peer_id,
                        &mut bans,
                        &*logger as &dyn veil_abuse::AbuseLogger,
                    );
                }
                DispatchResult::Response(_)
                | DispatchResult::NotHandled
                | DispatchResult::SolvePow(_) => {
                    if tracing {
                        trace.window.unexpected += 1;
                    }
                    logger.warn(
                        "session.realtime_datagram.unexpected_dispatch_result",
                        format!("peer_id={}", hex_short(&peer_id)),
                    );
                }
            }
        }
    }))
}

#[path = "datagram_receive_trace.rs"]
mod datagram_receive_trace;

// ── SessionRunner ─────────────────────────────────────────────────────────────

/// Outcome from `decrypt_frame_body`: either the raw bytes are already
/// the plaintext (no-cipher path, rare — only handshake-leading
/// b bufpool: outcome from `decrypt_frame_body_in_place`. Allows
/// the caller to borrow plaintext directly from the input buffer in
/// the common case (no plaintext allocation).
///
/// The earlier `DecryptOutcome` enum + `decrypt_frame_body` heap-alloc
/// fallback were the rollback path for the `bufpool-plaintext` feature
/// flag; both removed after validation completed. If a rollback ever
/// needed restore from git history.
pub enum DecryptInPlaceOutcome {
    /// No cipher or empty body — caller uses the input slice as-is.
    Passthrough,
    /// In-place decrypt succeeded — input buffer now contains plaintext
    /// (length shrunk by `AEAD_OVERHEAD`). Zero-allocation success path.
    InPlace,
    /// Rekey-grace fallback fired — prev-cipher allocated a new plaintext
    /// buffer. Rare; only fires during the 30 s window post-rekey while
    /// the prev cipher remains armed in `RekeyRxGraceBuffer`.
    GracePlaintext(Vec<u8>),
}

/// Session cipher state — both directions plus the ML-KEM key material
/// that participates in hybrid-rekey re-derivation.
///
/// The two symmetric ciphers (ChaCha20-Poly1305) hold per-direction
/// nonce counters; on rekey they are replaced atomically with the
/// freshly-derived keys.  The ML-KEM entries — `peer_mlkem_keys` (peer's
/// public encapsulation cache) and `per_session_mlkem_dk` (this node's
/// ephemeral decapsulation seed) — feed the hybrid-rekey path that
/// mixes a post-quantum shared secret into the new symmetric keys.
///
/// All four are `Option` so test fixtures and minimal-runtime builds can
/// run without crypto (`None` everywhere = pure plaintext frames, used
/// by a handful of decode/encode unit tests).
pub struct CryptoState {
    /// AEAD cipher for outgoing frame bodies; `None` when encryption
    /// is not in use (handshake phase or no-crypto tests).
    pub tx_cipher: Option<SessionCipher>,
    /// AEAD cipher for incoming frame bodies; `None` when encryption
    /// is not in use.
    pub rx_cipher: Option<SessionCipher>,
    /// Peer ML-KEM-768 encapsulation-key cache.  When the peer sends a
    /// `MlKemRekeyEk` frame, the runner updates
    /// `peer_mlkem_keys[peer_id]` to the new encapsulation key so
    /// subsequent E2E messages to this peer use the rotated key.
    pub peer_mlkem_keys: Option<Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>>,
    /// Per-session ephemeral ML-KEM-768 decapsulation-key seed.  When
    /// we complete our own `MlKemRekeyEk` → `MlKemRekeyAck` exchange,
    /// `per_session_mlkem_dk[peer_id]` is updated to the new DK seed
    /// so the dispatcher uses it for decryption of incoming E2E
    /// messages from this peer.  Shared `Arc` with `CryptoContext`.
    pub per_session_mlkem_dk: Option<PerSessionMlKemDk>,
}

/// What a rekey completion needs to rotate the realtime lane: the sending half
/// it owns, and the channel to the receiving half that lives in its own task.
///
/// Passed as one argument because the two are useless apart — rotating the
/// sender without telling the receiver is the failure this whole capability
/// exists to avoid.
pub(crate) struct RealtimeRekeyTargets<'a> {
    lane: Option<&'a mut RealtimeDatagramLane>,
    receiver: Option<&'a tokio::sync::watch::Sender<Option<RealtimeRekey>>>,
}

/// A negotiated realtime DATAGRAM lane, with what the peer agreed to do with
/// it.
///
/// The flag travels WITH the handle rather than as a field of its own for the
/// reason the mobile signals one section down give: `SessionRunner` is built
/// by struct literal in dozens of places, and a new field touches all of them
/// while this touches only the places that actually offer a lane.
pub struct RealtimeLaneOffer {
    /// Authenticated permission to use the datagram carrier. A false value
    /// retains transport feedback for ordered compatibility without sending
    /// datagrams to a peer that never offered their decoder.
    pub peer_datagrams: bool,
    pub transport: RealtimeTransportOffer,
    /// Whether the peer re-derives the lane's key when the session rekeys.
    ///
    /// Both sides must, or the one that rotates leaves the other unable to
    /// open anything past the first rekey — which is why this is negotiated
    /// rather than assumed (report12 V-M12).
    pub peer_rotates: bool,
    /// The peer negotiated generic opaque channels with independent replay
    /// and fragment state. No local queue class is sent on the wire.
    pub peer_flows: bool,
    /// Explicitly negotiated generic loss-tolerant circuit-cell decoder.
    pub peer_circuit_datagrams: bool,
    /// Explicit decoding support for neutral forwarded datagrams. Without it
    /// these frames retain the ordinary ordered compatibility path.
    pub peer_neutral_forwards: bool,
    /// Explicit decoding support for a relative lifetime on Forward datagrams.
    pub peer_realtime_forward_lifetime: bool,
    pub parallel: Option<ParallelQuicOffer>,
}

/// The codec permission is separate from its physical transport. Ordered
/// children require their own explicitly authenticated marked capability.
#[derive(Clone)]
pub enum RealtimeTransportOffer {
    Quic(veil_transport::QuicDatagramHandle),
    Ordered(ParallelOrderedOffer),
}
impl RealtimeTransportOffer {
    fn quic(&self) -> Option<&veil_transport::QuicDatagramHandle> {
        match self {
            Self::Quic(handle) => Some(handle),
            Self::Ordered(_) => None,
        }
    }
}

/// Hot-standby transport-swap state for one session.
///
/// When the primary transport degrades (write errors past
/// `auto_trigger_after_write_errors`), the auto-swap controller spawns a
/// warm-probe task that dials an alt_uri and ships the new stream into
/// `swap_rx`.  The runner's main loop drains `swap_rx` between frames
/// and replaces `self.stream` while preserving AEAD state — a pure
/// transport-level handover, no OVL1 re-handshake.
///
/// All fields are `Option` so test fixtures and minimal-runtime builds
/// can leave hot-standby disabled without scaffolding.  Production
/// runtimes wire all four pieces.
pub struct HotStandbyState {
    /// Inbox for a replacement [`BoxIoStream`].  `None` disables auto-
    /// swap (the runner exits on the first transport error).
    pub swap_rx: Option<mpsc::Receiver<BoxIoStream>>,
    /// Per-runtime handoff registry — `HandoffInit` frames register a
    /// pending entry keyed by `session_id` so the accept-side warm-
    /// socket task can bind it after HMAC verification.  `None` leaves
    /// the runner handoff-oblivious (frames tolerated but ignored).
    pub handoff_registry: Option<std::sync::Arc<crate::handoff::HandoffRegistry>>,
    /// Per-runtime `session_id → HandoffAck waiter` map.  Initiators
    /// register before sending `HandoffInit`; the runner routes
    /// incoming `HandoffAck` frames to the matching waiter.  `None`
    /// drops late acks (peer falls back to registry-TTL timeout).
    pub handoff_ack_waiters: Option<std::sync::Arc<crate::handoff::HandoffAckWaiters>>,
    /// Auto-swap controller — spawned warm-probe + flap-damping.
    /// `None` disables the auto-trigger feature.
    pub controller: Option<std::sync::Arc<crate::hot_standby::HotStandbyController>>,
    /// Set by `register_swap_channel` so a rekey can re-file this
    /// session's row under its new `session_id`. `None` whenever nothing
    /// was registered — a bootstrap session, or a fixture that wired
    /// `swap_rx` by hand.
    pub swap_registry: Option<crate::handoff::SwapRegistryHandle>,
    /// Consecutive write-error count required to fire the controller.
    /// `0` disables the counter even when a `controller` is wired.
    /// Triggered AFTER a primary write fails — works for half-dead
    /// transport states (outbound blocked, inbound still reading; a
    /// common Windows Firewall scenario).  A proactive RTT-based
    /// trigger is a future enhancement.
    pub auto_trigger_after_write_errors: u32,
}

/// Decide whether the automatic hot-standby path should fire for `reason`.
///
/// Two gates:
///   * `[hot_standby] enabled` — the master switch.  (Historically this flag
///     was never read, so warm probes fired regardless of config.)
///   * `reason` — `primary_closed` means the primary's READ side hit EOF
///     (the peer closed / the transport died).  The first handoff frame
///     (`HandoffInit`) must still travel over that primary, so a swap can't
///     reach the gone peer: it only loses the race against the
///     `session_tx_registry` unregister and emits a misleading `swap_failed`
///     WARN, while the outbound reconnect path already recovers the session.
///     Every other auto reason stays eligible — in particular `writer_closed`
///     and the write-error reasons target the half-dead "outbound blocked,
///     inbound alive" case hot-standby is designed to rescue.
pub(crate) fn hot_standby_should_auto_fire(enabled: bool, reason: &str) -> bool {
    enabled && reason != "primary_closed"
}

/// Per-episode warm-probe swap-attempt ceiling for the M5 re-eval teardown.
pub(crate) const KEEPALIVE_SWAP_ATTEMPT_CEILING: u32 = 2;

/// Is this a pure liveness / cover frame that must NOT advance the
/// genuine-RX ticker? Keepalive (both the Control and legacy Session
/// variants), KeepaliveAck, and cover Padding carry no genuine work — a peer
/// that can only send us these while our keepalive-probes go unacked is the
/// one-directional TX-wedge the teardown must catch, whereas a peer flooding
/// us with DATA is a healthy loaded session the teardown must spare. Every
/// other frame family/type counts as genuine data.
#[must_use]
pub(crate) fn is_liveness_frame(family: u8, msg_type: u16) -> bool {
    use veil_proto::family::{ControlMsg, FrameFamily, SessionMsg};
    if family == FrameFamily::Control as u8 {
        msg_type == ControlMsg::Keepalive as u16 || msg_type == ControlMsg::KeepaliveAck as u16
    } else if family == FrameFamily::Session as u8 {
        msg_type == SessionMsg::Keepalive as u16 || msg_type == SessionMsg::Padding as u16
    } else if family == FrameFamily::Routing as u8 {
        msg_type == veil_proto::family::RoutingMsg::RoutePressure as u16
    } else {
        false
    }
}

/// Pure teardown decision for the re-evaluable keepalive-probe-timeout path.
/// Reaps ONLY when the probe ledger is stale AND no genuine inbound DATA
/// arrived within the window AND failover is exhausted (no warm probe OR the
/// swap-attempt ceiling is hit). `probe_timeout == 0` short-circuits to false
/// (keepalive-disabled sessions are never reaped). Inputs are only Durations
/// + scalars: no `SessionRunner`, no clock, no I/O.
///
/// `last_genuine_rx_age` is now gated on DATA frames only (see
/// [`is_liveness_frame`] and timers.rs), so `genuine_stale` is a HONEST
/// discriminator: it stays fresh under a bulk splice (healthy loaded session,
/// never reap) and goes stale when the peer can only exchange keepalives
/// (real one-directional wedge, reap + re-dial). A prior timer-based override
/// that reaped regardless of genuine-RX was REMOVED — it fired on a live
/// seed↔seed splice at `genuine_rx age 0ms` and collapsed every circuit on
/// that session (the phone→desktop serve "window", 2026-07-06).
#[must_use]
pub(crate) fn should_reeval_teardown(
    probe_age: std::time::Duration,
    probe_timeout: std::time::Duration,
    swap_attempts: u32,
    ceiling: u32,
    last_genuine_rx_age: std::time::Duration,
    hot_standby_ok: bool,
) -> bool {
    if probe_timeout.is_zero() {
        return false;
    }
    let probe_stale = probe_age >= probe_timeout;
    let genuine_stale = last_genuine_rx_age >= probe_timeout;
    let no_failover = !hot_standby_ok || swap_attempts >= ceiling;
    probe_stale && genuine_stale && no_failover
}

/// Session rekey trigger thresholds.
///
/// Either threshold firing alone triggers an X25519 ephemeral rekey:
/// `bytes_threshold` catches high-traffic sessions before nonce exhaustion
/// (2⁶⁴ frames before ChaCha20 wrap); `time_threshold_secs` catches
/// low-traffic but long-lived sessions before bytes alone would force it.
/// Sourced from `SessionConfig.rekey_bytes_threshold` / `rekey_time_
/// threshold_secs` at construction.
#[derive(Clone, Copy, Debug)]
pub struct RekeyConfig {
    /// Cumulative byte threshold (tx + rx) at which to initiate rekey.
    /// Default `REKEY_BYTES_THRESHOLD`.
    pub bytes_threshold: u64,
    /// Elapsed-seconds threshold at which to initiate rekey.
    /// Default `REKEY_TIME_THRESHOLD_SECS`.
    pub time_threshold_secs: u64,
}

/// Battery-aware keepalive configuration.
///
/// Mobile clients adapt their keepalive cadence to battery level so a
/// foregrounded session doesn't drain a phone at the same rate as a
/// desktop's continuous polling.  Two thresholds (low, medium) gate
/// multiplicative scale factors applied to `base_keepalive_interval`.
#[derive(Clone, Debug)]
pub struct MobileConfig {
    /// Base keepalive interval before any battery-based scaling.
    /// On construction this equals the runner's `keepalive_interval`;
    /// keeping it separate lets us recompute the effective interval on
    /// every battery-level change without losing the source value.
    pub base_keepalive_interval: std::time::Duration,
    /// Multiplier applied when battery < [`Self::battery_threshold_low`].
    /// Larger value = longer keepalive interval = more aggressive
    /// power saving.
    pub battery_keepalive_scale_low: f32,
    /// Multiplier applied when battery < [`Self::battery_threshold_medium`]
    /// but >= [`Self::battery_threshold_low`].
    pub battery_keepalive_scale_medium: f32,
    /// Battery percentage below which `scale_low` engages (default 20).
    pub battery_threshold_low: u8,
    /// Battery percentage below which `scale_medium` engages (default 50).
    pub battery_threshold_medium: u8,
}

/// Drives the post-handshake OVL1 message loop for one session.
pub struct SessionRunner {
    pub stream: BoxIoStream,
    /// QUIC DATAGRAM handle cloned from the same connection as `stream`.
    /// The runner uses it only for authenticated AppRtData; other transports
    /// and hot-swapped streams keep the established ordered fallback.
    pub quic_datagrams: Option<RealtimeLaneOffer>,
    pub peer_id: NodeIdBytes,
    pub dispatcher: Arc<dyn crate::dispatcher_sink::DispatcherSink>,
    pub logger: Arc<NodeLogger>,
    pub metrics: Option<Arc<NodeMetrics>>,
    pub ban_list: Arc<Mutex<BanList>>,
    pub violation_tracker: Arc<Mutex<ViolationTracker>>,
    /// Session cipher state: AEAD ciphers (tx + rx) plus ML-KEM key
    /// material that participates in hybrid-rekey re-derivation.
    pub crypto: CryptoState,
    /// Outbox — priority-tagged frames queued by the runtime to be sent to this
    /// peer. `None` if the runtime does not use the outbox mechanism.
    pub outbox: Option<crate::FrameOutbox>,
    /// RPC request outbox — carries pre-encoded frames with response oneshots.
    /// The runner writes each frame to the wire, then fulfils the oneshot
    /// when a matching `FIND_NODE_RESPONSE` arrives.
    pub rpc_outbox: Option<mpsc::Receiver<OutboxRequest>>,
    /// How often to send a Keepalive frame. Zero disables Keepalive emission;
    /// an independently configured idle timeout is still enforced.
    pub keepalive_interval: std::time::Duration,
    /// Close the session if no frame is received within this window.
    /// Zero disables the deadline; otherwise it is enforced independently of
    /// Keepalive emission.
    pub idle_timeout: std::time::Duration,
    /// Session identifier derived during the handshake; used as chaining salt
    /// when deriving new keys after a rekey. All-zero disables rekey.
    pub session_id: [u8; 32],
    /// This node's 32-byte BLAKE3 node ID — required for rekey KDF.
    pub local_node_id: NodeIdBytes,
    /// Maximum number of in-flight RPC response slots (default 256).
    pub max_pending_responses: usize,
    /// Expiry for in-flight RPC response slots (default 30 s).
    pub pending_response_ttl: std::time::Duration,
    /// Per-session maximum incoming frame body size (default 1 MiB, hard
    /// ceiling 16 MiB). Frames that claim a larger body are rejected
    /// immediately to prevent memory exhaustion.
    pub max_frame_body: u32,
    /// Session rekey trigger thresholds (bytes + time).
    pub rekey: RekeyConfig,
    /// WRR weights for the 4 outbound traffic classes `[RealTime=8, Interactive=4
    /// Bulk=2, Background=1]`. Sourced from `SessionConfig.qos_weights`.
    pub qos_weights: [u32; 4],
    /// Battery-aware keepalive configuration: base interval plus scale
    /// factors and thresholds for adaptive backoff on low-battery devices.
    pub mobile: MobileConfig,

    // the former `negotiated_caps` field was removed — single
    // protocol version, all features always on. Callers that used to query
    // `.chunking` etc. inline `true` directly.

    // ── session resumption ──────────────────────────────────────────
    /// Pre-encrypted `SESSION_TICKET` blob to send to the peer at session start.
    ///
    /// Set by the server-side runtime when `session_resumption` is negotiated;
    /// `None` for the client side and for sessions where resumption is not supported.
    /// The runner sends this frame immediately at the start of `run`, before
    /// entering the main dispatch loop.
    pub ticket_to_send: Option<Vec<u8>>,

    /// Shared storage for per-peer resumption tickets received during this session.
    ///
    /// When the peer sends a `SESSION_TICKET` frame, the runner stores the blob
    /// in `peer_tickets[peer_id]` so that the next reconnect can present it.
    /// `None` in tests and when resumption is disabled.
    #[allow(clippy::type_complexity)]
    pub peer_tickets: Option<
        Arc<Mutex<std::collections::HashMap<NodeIdBytes, veil_proto::session::ClientTicketEntry>>>,
    >,

    /// Raw session TX key, RX key, and session_id from the handshake (client side only).
    ///
    /// Populated for outbound (client-role) sessions so that when the peer sends a
    /// `SESSION_TICKET` frame, the runner can build a `ClientTicketEntry` that
    /// includes both the opaque blob AND the client's own restoration keys.
    /// `None` for inbound (server-role) sessions.
    pub raw_session_keys: Option<([u8; 32], [u8; 32], [u8; 32])>, // (tx_key, rx_key, session_id)

    /// Remote peer's base64-encoded public key from the original handshake.
    /// Stored in `ClientTicketEntry` so that fast-path resumption can
    /// reconstruct `OvlHandshakeResult.public_key` without re-exchanging IDENTITY.
    /// `None` for inbound (server-role) sessions.
    pub peer_public_key: Option<String>,
    /// Remote peer's nonce string from the original handshake.
    pub peer_nonce: Option<String>,

    /// Hot-standby transport-swap state: swap inbox, handoff registries,
    /// auto-trigger controller, and write-error threshold.
    pub hot_standby: HotStandbyState,

    /// **Primary transport URI** of this session (the URI the outbound
    /// connector dialed, or `None` if this is an inbound-accepted
    /// session where the local side doesn't know a dialable URI for
    /// the peer).
    ///
    /// Used by the rotation-deadline → hot-standby trigger path
    /// (Q.7 audit batch) to dial **the same URI again** for true
    /// zero-gap make-before-break when no separate `alt_uri` is
    /// configured.  Without this, rotation against a single-URI peer
    /// falls back to the legacy "close + reconnect" path (~1 s gap).
    ///
    /// Inbound sessions leave it `None` — the local side never
    /// initiates rotation from the accept side (the peer who dialed us
    /// is responsible for its own connection lifecycle); the field
    /// being absent simply makes `fire_hot_standby_trigger` fall back
    /// to the `alt_uri_for(peer_id)` lookup as before.
    pub primary_uri: Option<String>,
}

impl Drop for SessionRunner {
    /// Zeroize the plaintext copy of the session keys on drop. `SessionKeys`
    /// and `SessionCipher` are already `ZeroizeOnDrop`, but `raw_session_keys`
    /// is a separate plaintext copy of tx/rx (kept for handoff + ticket
    /// issuance) that was left to drop as raw bytes — recoverable from freed
    /// memory / swap / a core dump. Wipe tx/rx here (session_id is not secret).
    /// (audit cycle-2 MEDIUM: inconsistent key zeroization.)
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some((tx, rx, _session_id)) = self.raw_session_keys.as_mut() {
            tx.zeroize();
            rx.zeroize();
        }
    }
}

/// per-`write_all` deadline applied to the session's outbound
/// socket writes inside the dedicated writer task (see `spawn_writer_task`).
/// On a healthy edge a write completes in < 4 s at typical inter-VPS rates
/// (17-24 KB/s, ≤ 64 KB frames); 30 s gives an order of magnitude slack
/// for transient WAN spikes and TLS-record alignment delays while still
/// breaking through a half-broken peer's stuck send buffer within
/// keepalive cadence. When the writer task hits this deadline it exits;
/// its `wire_rx` then drops, the main loop's `wire_tx.try_send` starts
/// returning Err, and the session terminates cleanly via the existing
/// `on_primary_write_error` path — same self-healing behaviour as the
/// earlier band-aid, but now without ALSO blocking the read path.
pub const WRITE_PROGRESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long the reader waits for a frame body it has already reserved
/// memory for.
///
/// Slow-loris hardening: an authenticated peer that announces a
/// `body_len` and then stops sending must not pin a pool buffer and this
/// task indefinitely. 30 s is far above the 95th-percentile body-arrival
/// latency on any realistic link and bounds the worst-case memory
/// exposure per session.
pub const BODY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// How long the reader waits for room in the node-wide inbound body
/// budget before shedding the session.
///
/// Every holder of that budget is itself bounded by [`BODY_DEADLINE`],
/// so the budget always drains and this wait always resolves; the
/// deadline exists so saturation surfaces as a closed session rather
/// than an invisible stall. It is deliberately longer than
/// `BODY_DEADLINE` — a waiter should outlast one full turnover of the
/// holders ahead of it rather than give up while they are still
/// legitimately draining.
pub const BODY_BUDGET_DEADLINE: std::time::Duration = std::time::Duration::from_secs(45);

/// cap how many priority-queue frames the runner pushes to
/// the writer task per outer-loop iteration. Without this cap, a deep
/// pq fed by chat-node-style burst load monopolises the loop iteration
/// and delays the next `await_next_input` (so reads of incoming frames
/// are starved by our own outbound flushing). 16 frames per drain pass
/// is small enough that the read side gets air on every iteration but
/// large enough that latency-sensitive frames at the head of the queue
/// still flush promptly. Combined with the writer-task split below
/// this also caps the burst rate at which the wire channel fills —
/// prevents a single-iteration spike from monopolising channel slots
/// before the writer task drains them.
// Phase E22 (2026-05-22): bumped from 16 to 256 for high-throughput
// workloads (ogate-tunnel, bulk-transfer apps).  At 16 the priority-queue
// dropped 64K frames in 12 s during iperf through ogate — drain couldn't
// match enqueue rate.  256 absorbs typical 2 Gbps-per-peer bursts
// (~167K fps × 1.5 ms tokio-tick = ~250 frames) without overrun.  Worst-case
// burst latency: 256 × ~3 µs/frame = ~750 µs per drain pass, still
// well below the cover-traffic / keepalive scheduling granularity.
pub const PQ_DRAIN_FRAMES_PER_PASS: usize = 256;

/// Byte cap for one encrypted outbound batch (one contiguous wire blob).
/// The priority queue can only interleave BETWEEN blobs, so blob size is
/// the REALTIME preemption granularity: 64 KiB ≈ 50-100 ms of serialization
/// on a 5-10 Mbps relay/mobile uplink, versus seconds for the previous
/// unbounded 256-frame batch. Individual frames are never split — a frame
/// larger than the cap simply forms a blob of its own.
pub const ENCRYPTED_BATCH_BYTES_CAP: usize = 64 * 1024;

/// bounded capacity of the `wire_tx`/`wire_rx` channel that
/// connects the runner's main loop (read + dispatch) to the dedicated
/// writer task. With batches capped at [`ENCRYPTED_BATCH_BYTES_CAP`] this
/// bounds the post-priority-queue pipeline (where REALTIME can no longer
/// overtake) to ≈ 8 × 64 KiB = 512 KiB — tens of milliseconds on a fast
/// link and the kernel socket buffer still smooths the writer. The old
/// 256-blob depth existed for 2 Gbps ogate bursts, but queued megabytes
/// of committed-order bytes ahead of live call media; the priority queue
/// (which this channel drains from) is the right place for that backlog
/// to wait instead. When full, `try_send` returns Err — main loop drops
/// the frame with metric `inc_session_wire_dropped`; the writer catches
/// up and the queue refills. Critical: this NEVER blocks the main loop,
/// so reads always make progress.
///
/// The LAST stage of this pipeline is the kernel TCP send buffer, which
/// autotunes into the megabytes and silently un-bounded everything above
/// it (seconds of committed-order bytes below the reach of the priority
/// queue — the residual device-measured call-RTT-spike class). It is now
/// clamped at the transport layer (`clamp_uplink_sndbuf`, 256 KiB), so
/// the full post-priority bound is ≈ 512 KiB here + 256 KiB kernel.
pub const WIRE_CHANNEL_CAPACITY: usize = 8;

/// Classification is supplied only by local producers, never from wire priority.
struct WireBlob {
    bytes: veil_bufpool::PooledShared,
    control: bool,
    // Set only before encryption from trusted local primary metadata.
    primary_feedback: Option<local_primary_write::PrimaryWriteLease>,
}

impl From<veil_bufpool::PooledShared> for WireBlob {
    fn from(bytes: veil_bufpool::PooledShared) -> Self {
        Self {
            bytes,
            control: false,
            primary_feedback: None,
        }
    }
}

fn local_control_write(priority: u8, frame: &[u8]) -> bool {
    priority == crate::LOCAL_SIGNALING_LANE
        || (priority == veil_proto::priority::REALTIME
            && decode_realtime_lane_frame(frame).is_none())
}

#[derive(Default)]
struct WriterFeedback {
    source: Option<Arc<local_primary_write::PrimaryWriteState>>,
    relay_status: Option<Arc<crate::local_datagram_status::LocalDatagramStatus>>,
}

/// writer task — owns the `WriteHalf<BoxIoStream>` and
/// drains pre-encrypted/pre-coalesced wire bytes pushed onto it from
/// the runner's main loop. Each `write_all` is wrapped in a
/// [`WRITE_PROGRESS_TIMEOUT`] idle deadline, renewed by each successful
/// partial write; the final flush has the same bounded completion budget.
/// On expiry the task exits, its
/// `wire_rx` drops, and the runner sees `wire_tx.try_send` return Err
/// on its next push — at which point the main loop closes the session
/// via `on_primary_write_error`.
///
/// The task NEVER reads the socket, NEVER touches AEAD ciphers, and
/// holds only the write half, receiver and a local admission lease — so it cannot
/// wait on async work owned by the runner. In particular: the previous design's deadlock (writer blocked
/// on TCP send buffer because peer's recv buffer is full because peer
/// is itself blocked on its own send buffer because we haven't drained
/// our recv buffer because we are blocked on our writer) cannot form —
/// our reader is now in a separate task path that always drains.
async fn writer_task<B: Into<WireBlob>>(
    mut write_half: tokio::io::WriteHalf<BoxIoStream>,
    mut wire_rx: mpsc::Receiver<B>,
    admission: Option<Arc<local_reliable_admission::ReliableWriteAdmission>>,
    WriterFeedback {
        source,
        relay_status,
    }: WriterFeedback,
    metrics: Option<Arc<NodeMetrics>>,
    logger: Arc<NodeLogger>,
    peer_id_short: String,
) {
    let mut first_primary_written_logged = false;
    while let Some(blob) = wire_rx.recv().await {
        let blob = blob.into();
        let _control_write = if blob.control {
            admission.as_ref().and_then(|a| a.begin_control())
        } else {
            None
        };
        let bytes = blob.bytes;
        let wire_len = bytes.len();
        let write_started = std::time::Instant::now();
        let tracing = crate::rt_trace::rt_trace_enabled();
        let queued_behind = wire_rx.len();
        let pressure_before = source.as_ref().map_or(0, |s| s.observations());
        let result = {
            let _pending_relay_write = relay_status
                .as_ref()
                .filter(|_| !blob.control)
                .map(|status| status.begin_ordered_write(write_started));
            write_with_source_feedback(
                &mut write_half,
                &bytes,
                WRITE_PROGRESS_TIMEOUT,
                source.as_deref(),
            )
            .await
        };
        match result {
            Ok(Ok(())) => {
                if tracing {
                    let elapsed = write_started.elapsed();
                    // Endpoint-only receipt boundary: queue admission and a
                    // completed ordered write are different observations. This
                    // does not identify content to a remote peer or prove peer
                    // delivery. Log once per writer to include a lone probe.
                    if blob.primary_feedback.is_some() && !first_primary_written_logged {
                        first_primary_written_logged = true;
                        logger.info(
                            "session.rt_trace.first_primary_written",
                            format!(
                                "peer_id={peer_id_short} len={wire_len} elapsed_us={} queued_behind={queued_behind} scope=endpoint",
                                elapsed.as_micros(),
                            ),
                        );
                    }
                    if elapsed.as_millis() >= crate::rt_trace::SLOW_DISPATCH_MS {
                        logger.info(
                            "session.rt_trace.slow_wire_write",
                            format!(
                                "peer_id={peer_id_short} len={wire_len} elapsed_ms={} queued_behind={queued_behind} primary_source={} source_pressure_ticks={}",
                                elapsed.as_millis(),
                                blob.primary_feedback.is_some(),
                                source.as_ref().map_or(0,|s| s.observations()).saturating_sub(pressure_before),
                            ),
                        );
                    }
                }
            }
            Ok(Err(e)) => {
                // Underlying write failed — peer FIN, RST, etc. Exit.
                logger.warn(
                    "session.writer.write_error",
                    format!("peer_id={peer_id_short} len={wire_len} error={e}"),
                );
                // Shutdown may flush the same failed buffered transport and
                // block again. Drop its queue/write half now so retirement and
                // reconnect do not pay stop_writer's graceful drain allowance.
                return;
            }
            Err(timeout) => {
                if let Some(m) = &metrics {
                    m.inc_session_write_stalled();
                }
                logger.warn(
                    "session.writer.stalled",
                    format!(
                        "peer_id={peer_id_short} phase={} len={wire_len} written={} remaining={} elapsed_ms={} queued_behind={queued_behind} control={} primary_source={} idle_budget_ms={} — closing writer; main loop will see wire channel disconnect on next push",
                        timeout.phase,
                        timeout.written,
                        wire_len.saturating_sub(timeout.written),
                        write_started.elapsed().as_millis(),
                        blob.control,
                        blob.primary_feedback.is_some(),
                        WRITE_PROGRESS_TIMEOUT.as_millis(),
                    ),
                );
                // A timed-out flush is not a clean end-of-queue. In particular
                // obfs4 shutdown retries pending ciphertext; the session needs
                // a fresh authenticated connection instead of another drain.
                return;
            }
        }
    }
    // Only ordinary queue closure drains and shuts down gracefully. Terminal
    // write failures above release ownership without retrying failed I/O.
    let _ = write_half.shutdown().await;
}

/// Metadata for a local writer timeout. Accepted bytes are transport progress,
/// not peer delivery; no payload bytes or key material are retained here.
#[derive(Debug)]
struct WriteProgressTimeout {
    phase: &'static str,
    written: usize,
}

/// Preserve the complete ordered blob even when a small admission window
/// requires many RTTs. A progressing writer must not be treated as stalled.
#[cfg(test)]
async fn write_with_progress_timeout<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    idle: std::time::Duration,
) -> Result<std::io::Result<()>, WriteProgressTimeout> {
    write_with_source_feedback(writer, bytes, idle, None).await
}

/// A blocked stream publishes pressure while a trusted local primary is
/// waiting on that connection, including behind another committed blob. The
/// pinned partial write is never cancelled by a feedback tick;
/// ordering, ciphertext and the original idle-progress deadline are preserved.
async fn write_with_source_feedback<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    idle: std::time::Duration,
    source: Option<&local_primary_write::PrimaryWriteState>,
) -> Result<std::io::Result<()>, WriteProgressTimeout> {
    let mut written = 0;
    let interval = std::time::Duration::from_millis(150);
    // Partial progress renews the idle deadline, but cannot conceal the total
    // time a primary waits behind this blob on the same ordered connection.
    let mut pressure_due = tokio::time::Instant::now() + interval;
    while written < bytes.len() {
        let progress = with_write_source_feedback(
            writer.write(&bytes[written..]),
            source,
            &mut pressure_due,
            interval,
        );
        match tokio::time::timeout(idle, progress)
            .await
            .map_err(|_| WriteProgressTimeout {
                phase: "write",
                written,
            })? {
            Ok(0) => return Ok(Err(std::io::ErrorKind::WriteZero.into())),
            Ok(len) => written += len,
            Err(error) => return Ok(Err(error)),
        }
    }
    // AsyncWrite may accept plaintext into a framing buffer while the raw
    // socket is Pending (obfs4 does exactly this). Finish that frame now,
    // rather than leaving the final ciphertext until the next queued blob.
    // Flush exposes no partial-progress result, so it has its own bounded
    // completion deadline and keeps the same source lease/feedback alive.
    tokio::time::timeout(
        idle,
        with_write_source_feedback(writer.flush(), source, &mut pressure_due, interval),
    )
    .await
    .map_err(|_| WriteProgressTimeout {
        phase: "flush",
        written,
    })
}

async fn with_write_source_feedback<F: std::future::Future>(
    operation: F,
    source: Option<&local_primary_write::PrimaryWriteState>,
    pressure_due: &mut tokio::time::Instant,
    interval: std::time::Duration,
) -> F::Output {
    tokio::pin!(operation);
    let Some(source) = source else {
        return operation.await;
    };
    loop {
        if tokio::time::Instant::now() >= *pressure_due {
            source.observe_stalled(std::time::Instant::now());
            *pressure_due = tokio::time::Instant::now() + interval;
        }
        tokio::select! {
            biased;
            result = &mut operation => return result,
            _ = tokio::time::sleep_until(*pressure_due) => {
                source.observe_stalled(std::time::Instant::now());
                *pressure_due = tokio::time::Instant::now() + interval;
            }
        }
    }
}

#[cfg(test)]
#[path = "writer_progress_tests.rs"]
mod writer_progress_tests;

/// Spawn a writer task tied to one `WriteHalf<BoxIoStream>` + one
/// `wire_rx`. Returns the JoinHandle so the main loop can `await` it
/// at session teardown (or drop on hot-standby swap to release the
/// task's owned WriteHalf).
pub fn spawn_writer_task(
    write_half: tokio::io::WriteHalf<BoxIoStream>,
    wire_rx: mpsc::Receiver<veil_bufpool::PooledShared>,
    metrics: Option<Arc<NodeMetrics>>,
    logger: Arc<NodeLogger>,
    peer_id_short: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(writer_task(
        write_half,
        wire_rx,
        None,
        WriterFeedback::default(),
        metrics,
        logger,
        peer_id_short,
    ))
}

/// a "broken" sentinel `BoxIoStream` returned from
/// `std::mem::replace` when the runner takes ownership of the real
/// stream at startup. Never actually used for I/O — read/write paths
/// in the new design go through the split (`ReadHalf` / writer task).
/// On any I/O attempt this returns an immediate `BrokenPipe` error.
pub fn broken_stream_sentinel() -> BoxIoStream {
    let (a, b) = tokio::io::duplex(1);
    drop(b); // closes the pair; any read/write on `a` returns BrokenPipe.
    Box::new(a)
}

impl SessionRunner {
    /// push pre-encrypted wire bytes to the writer task.
    /// Returns `Ok` on success, `Err` if the channel is full
    /// (writer falling behind — we drop the frame with metric) or
    /// disconnected (writer task exited — session is over). Both error
    /// cases are caller-actionable: full → continue/drop, disconnected
    /// → caller invokes `on_primary_write_error` and exits.
    ///
    /// This is the SOLE way the runner pushes outbound bytes after the
    /// reader/writer split. It NEVER blocks the main
    /// loop — `try_send` is sync. Compare to the prior architecture
    /// where every `self.stream.write_all.await` could block the
    /// whole loop (read AND dispatch) for up to 30 s during the
    /// symmetric-deadlock window observed on testnet.
    fn push_wire(
        wire_tx: &mpsc::Sender<WireBlob>,
        bytes: veil_bufpool::PooledShared,
        metrics: &Option<Arc<NodeMetrics>>,
    ) -> Result<(), mpsc::error::TrySendError<WireBlob>> {
        Self::push_wire_classified(wire_tx, bytes, metrics, true, None)
    }

    fn push_wire_classified(
        wire_tx: &mpsc::Sender<WireBlob>,
        bytes: veil_bufpool::PooledShared,
        metrics: &Option<Arc<NodeMetrics>>,
        control: bool,
        primary_feedback: Option<local_primary_write::PrimaryWriteLease>,
    ) -> Result<(), mpsc::error::TrySendError<WireBlob>> {
        match wire_tx.try_send(WireBlob {
            bytes,
            control,
            primary_feedback,
        }) {
            Ok(()) => Ok(()),
            Err(e @ mpsc::error::TrySendError::Full(_)) => {
                if let Some(m) = metrics {
                    m.inc_session_wire_dropped();
                }
                Err(e)
            }
            Err(e @ mpsc::error::TrySendError::Closed(_)) => {
                // Writer task exited (timeout or peer FIN). Caller
                // closes session via on_primary_write_error.
                Err(e)
            }
        }
    }

    /// Emit the pre-encrypted SESSION_TICKET blob (if queued by the
    /// caller via `ticket_to_send`) before the main loop starts.
    ///
    /// Returns `Ok` if a ticket was sent successfully OR if no
    /// ticket was queued. Returns `Err` if a cipher or wire-
    /// channel error happened — caller must propagate the early-exit
    /// to match the original inline `return`.
    fn send_pending_session_ticket(
        &mut self,
        wire_tx: &mpsc::Sender<WireBlob>,
        write_error_count: &mut crate::write_error_tracker::WriteErrorTracker,
    ) -> Result<(), ()> {
        let Some(blob) = self.ticket_to_send.take() else {
            return Ok(());
        };
        let mut hdr = veil_proto::header::FrameHeader::new(
            veil_proto::family::FrameFamily::Session as u8,
            veil_proto::family::SessionMsg::Ticket as u16,
        );
        hdr.body_len = blob.len() as u32;
        let mut frame = encode_header(&hdr).to_vec();
        frame.extend_from_slice(&blob);
        let wire = if let Some(cipher) = self.crypto.tx_cipher.as_mut() {
            match apply_tx_cipher(&frame, cipher) {
                Some(enc) => enc,
                None => return Err(()),
            }
        } else {
            veil_bufpool::pooled_shared_from_vec(frame)
        };
        if Self::push_wire(wire_tx, wire, &self.metrics).is_err() {
            self.on_primary_write_error(write_error_count);
            return Err(());
        }
        Ok(())
    }

    /// Register session aliases (compact 8-byte handles for
    /// RouteAnnounceAliased / RouteWithdrawAliased gossip) and return
    /// a guard so the runner's `Drop` cleanup automatically
    /// unregisters.  Slice 31: delegates to
    /// [`crate::session_alias_guard::register_session_aliases_with_drop_guard`]
    /// — see there for full docs.
    fn register_session_aliases_with_drop_guard(
        &self,
    ) -> Option<crate::session_alias_guard::SessionAliasGuard> {
        crate::session_alias_guard::register_session_aliases_with_drop_guard(
            &self.dispatcher,
            &self.session_id,
            &self.local_node_id,
            &self.peer_id,
        )
    }

    /// stage (c): called when a write on the primary transport
    /// returns an I/O error. Advances the per-session consecutive-error
    /// counter and, when the threshold is reached, fires
    /// [`Self::fire_hot_standby_trigger`]. The probe's success depends
    /// on the transport being in a half-dead state at trigger time
    /// (writes refused but reads still OK — common with Windows Firewall
    /// outbound blocks). If the primary is fully dead, the probe's
    /// `HandoffInit` send fails cleanly and the session falls back to
    /// legacy reconnect-with-handshake.
    ///
    /// Slice 29: counter + threshold logic encapsulated in
    /// [`crate::write_error_tracker::WriteErrorTracker`].
    /// This method now just delegates + gives naming for the trigger
    /// reason string.
    fn on_primary_write_error(&self, tracker: &mut crate::write_error_tracker::WriteErrorTracker) {
        use crate::write_error_tracker::TriggerFire;
        if let TriggerFire::Yes = tracker.on_error() {
            let _ = self.fire_hot_standby_trigger("write_error_threshold");
        }
    }

    /// stage (c.2): proactive degradation signal. Fired when
    /// the runner notices it has been RX-stalled for a prolonged fraction
    /// of `idle_timeout` — i.e. peer hasn't sent ANY frame (including
    /// keepalives) for much longer than normal, indicating the primary
    /// transport is likely one-way-broken in both directions.
    ///
    /// Unlike `on_primary_write_error` this fires BEFORE a write actually
    /// fails — so the session is still carrying writes at the moment the
    /// warm-probe's `HandoffInit` goes out. The probe has the full
    /// remaining `1/3 · idle_timeout` window to complete its handshake
    /// before the session's idle timeout would close everything anyway.
    fn on_primary_rx_stall(&self) {
        let _ = self.fire_hot_standby_trigger("rx_stall");
    }

    /// Initiator-side `RekeyAck` frame handler.  Mirror of
    /// `handle_rekey_init_arm` but for the initiator path — we sent a
    /// `RekeyInit`, peer replied with their own ephemeral pubkey, now we
    /// derive new keys and switch ciphers.
    ///
    /// Like the responder helper, stashes the OLD `rx_cipher` into the
    /// shared `rx_cipher_prev` grace ring before swapping to NEW —
    /// without this, in-flight peer frames sealed with peer's OLD tx
    /// (sent BEFORE peer received our RekeyAck) cannot decrypt with our
    /// NEW rx and trigger `session.violation` → ban. The initiator-side
    /// asymmetry that used to exist here surfaced as a stall pattern
    /// under iperf-scale throughput (every byte-threshold-driven rekey
    /// was a race with in-flight frames).
    ///
    /// Returns [`ControlFlow::Break`] to tear the session down when the peer's
    /// rekey ephemeral is non-contributory (a downgrade-toward-known-secret
    /// attempt); [`ControlFlow::Continue`] on every normal path.
    fn handle_rekey_ack_arm(
        &mut self,
        body: &[u8],
        rekey: &mut crate::rekey_context::RekeyContext,
        rx_cipher_prev: &mut crate::rekey_rx_grace_buffer::RekeyRxGraceBuffer,
        realtime: RealtimeRekeyTargets<'_>,
    ) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;
        // Initiator path: peer confirmed the rekey, sent their pubkey.
        if rekey.is_awaiting_ack()
            && let Ok(payload) = RekeyPayload::decode(body)
        {
            // RTT measurement: tag elapsed since RekeyInit push so
            // operator can observe ack-arrival distribution and
            // verify — does it ever approach 30s grace?
            let init_to_ack_ms = rekey.last_rekey_at().elapsed().as_millis();
            // l: demoted to DEBUG. Aggregate rate visible via
            // `veil_rekey_ack_received_total` counter.
            self.logger.debug(
                "session.rekey.ack.rx",
                format!(
                    "peer_id={} gen={} init_to_ack_ms={}",
                    hex_short(&self.peer_id),
                    rekey.generation(),
                    init_to_ack_ms
                ),
            );
            if let Some(m) = &self.metrics {
                m.inc_rekey_ack_received();
            }
            let Some(keypair) = rekey.take_initiator_keypair() else {
                // FSM invariant violated: state changed between guard and take.
                // Treat as a no-op to avoid panicking the session.
                return ControlFlow::Continue(());
            };
            let shared = match kex::compute_shared_secret(keypair, &payload.ephemeral_pubkey) {
                Ok(s) => s,
                Err(e) => {
                    // Peer's rekey ephemeral was non-contributory — abort
                    // the rekey AND tear the session down: continuing with
                    // the existing keys against a peer that just tried to
                    // negotiate down to a known-secret is unsafe.
                    self.logger.warn(
                        "session.rekey.non_contributory",
                        format!("peer_id={} error={}", hex_short(&self.peer_id), e),
                    );
                    return ControlFlow::Break(());
                }
            };
            let new_keys = session_kdf::derive_rekey_keys(
                &shared,
                &self.session_id,
                &self.local_node_id,
                &self.peer_id,
            );
            // Stash the OLD rx_cipher into the grace ring before swapping.
            // Mirrors the responder-side stash in `handle_rekey_init_arm`.
            // Without this in-flight peer frames sealed with peer's OLD tx
            // (sent BEFORE peer's RekeyAck reached us) cannot decrypt with
            // NEW rx and trigger session.violation under iperf-scale load.
            if let Some(old) = self.crypto.rx_cipher.take() {
                let now = tokio::time::Instant::now();
                let outcome = rx_cipher_prev.push(old, now);
                if outcome.evicted_due_to_capacity {
                    if let Some(m) = &self.metrics {
                        m.inc_rekey_grace_cap_eviction();
                    }
                    self.logger.warn(
                        "session.rekey.grace.cap_evict",
                        format!(
                            "peer_id={} gen={} role=initiator cap={} — back-to-back rekeys outpaced 30s grace",
                            hex_short(&self.peer_id),
                            rekey.generation(),
                            rx_cipher_prev.capacity()
                        ),
                    );
                }
            }
            self.crypto.tx_cipher = Some(SessionCipher::new(&new_keys.tx_key, true));
            self.crypto.rx_cipher = Some(SessionCipher::new(&new_keys.rx_key, true));
            self.session_id = new_keys.session_id;
            // The swap registry filed this session under the id it had
            // when it registered, and the auto handoff looks it up by the
            // CURRENT id (report12 V-M11).
            if let Some(handle) = self.hot_standby.swap_registry.as_ref() {
                handle.rekey(self.session_id);
            }
            // And the realtime lane, whose key is otherwise the one thing in
            // a long-lived session that never moves (report12 V-M12). Only
            // when the peer rotates too: alone, we would be sending under a
            // key it cannot open.
            if let Some(lane) = realtime.lane
                && lane.peer_rotates
            {
                if let Some(sender) = lane.sender.as_ref() {
                    lock!(sender)
                        .tx
                        .rekey(&new_keys.tx_key, &new_keys.session_id);
                }
                if let Some(parallel) = lane.parallel.as_mut() {
                    parallel.rekey(&new_keys.tx_key, &new_keys.rx_key, new_keys.session_id);
                }
                if let Some(tx) = realtime.receiver {
                    // Overwrites any rotation the receiver has not applied
                    // yet, which is the point: that one is stale the moment
                    // this one exists. Never blocks the session loop, and
                    // never drops the key the peer is now sending under.
                    let _ = tx.send(Some((new_keys.rx_key, new_keys.session_id)));
                }
            }
            rekey.record_rekey_complete(tokio::time::Instant::now());
            // l: demoted to DEBUG.
            self.logger.debug(
                "session.rekey.complete",
                format!(
                    "peer_id={} gen={} role=initiator init_to_ack_ms={} grace_buffer_len={}",
                    hex_short(&self.peer_id),
                    rekey.generation(),
                    init_to_ack_ms,
                    rx_cipher_prev.len()
                ),
            );
        }
        ControlFlow::Continue(())
    }

    /// Handler for incoming `SessionMsg::RekeyKeptInit`. The peer (with
    /// lower node_id) is signaling that they kept their own init and dropped
    /// ours during a mutual-rekey-init collision — our pending init won't
    /// be ACK'd. Reset our state to `Idle` so we stop waiting, and push
    /// `last_rekey_at` to "now" so the time-threshold rekey trigger doesn't
    /// fire immediately again. This breaks the collision-loop pattern that
    /// would otherwise have both sides re-crossing the byte threshold in
    /// lockstep.
    fn handle_rekey_kept_init_arm(&mut self, rekey: &mut crate::rekey_context::RekeyContext) {
        if rekey.is_awaiting_ack() {
            rekey.reset_to_idle();
        }
        rekey.touch_last_rekey_at(tokio::time::Instant::now());
        if let Some(m) = &self.metrics {
            m.inc_rekey_kept_init_received();
        }
        self.logger.info(
            "session.rekey.collision.kept_init.rx",
            format!(
                "peer_id={} gen={} — peer signaled their init wins; resetting to Idle",
                hex_short(&self.peer_id),
                rekey.generation()
            ),
        );
    }

    /// PQ-rekey responder. Peer sent a fresh ML-KEM EK; we update our
    /// cache so future outgoing E2E messages to them are encapsulated
    /// under the new key, then reply with an empty `MlKemRekeyAck`.
    ///
    /// `ControlFlow::Break` is returned on cipher/wire-write failure
    /// (same session-fatal contract as the X25519 rekey path).
    fn handle_mlkem_rekey_ek_arm(
        &mut self,
        body: &[u8],
        wire_tx: &mpsc::Sender<WireBlob>,
        write_error_count: &mut crate::write_error_tracker::WriteErrorTracker,
    ) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;

        if let (Ok(payload), Some(cache)) = (
            MlKemRekeyEkPayload::decode(body),
            self.crypto.peer_mlkem_keys.as_ref(),
        ) {
            {
                let mut c = wlock!(cache);
                if c.len() >= veil_proto::budget::MAX_PEER_MLKEM_CACHE
                    && let Some(oldest) = c.iter().min_by_key(|(_, (_, ts))| *ts).map(|(id, _)| *id)
                {
                    c.remove(&oldest);
                }
                // A rekey on a live session: authenticated by the session
                // itself, carrying no certificate window of its own, so the
                // cache TTL is the whole of its life and it says so
                // (report20 V18-M12).
                c.insert(
                    self.peer_id,
                    (
                        veil_e2e::PeerMlKemKey::unattested(payload.encapsulation_key.to_vec()),
                        std::time::Instant::now(),
                    ),
                );
            }
            // Send MlKemRekeyAck (empty body).
            let mut ack_hdr =
                FrameHeader::new(FrameFamily::Session as u8, SessionMsg::MlKemRekeyAck as u16);
            ack_hdr.body_len = 0;
            let ack_frame = encode_header(&ack_hdr).to_vec();
            let wire_ack = if let Some(cipher) = self.crypto.tx_cipher.as_mut() {
                match apply_tx_cipher(&ack_frame, cipher) {
                    Some(enc) => enc,
                    None => return ControlFlow::Break(()),
                }
            } else {
                veil_bufpool::pooled_shared_from_vec(ack_frame)
            };
            if Self::push_wire(wire_tx, wire_ack, &self.metrics).is_err() {
                self.on_primary_write_error(write_error_count);
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// PQ-rekey initiator. Peer acknowledged our new EK; commit the
    /// pending DK seed so the dispatcher can decrypt future E2E
    /// messages encrypted with our new EK. FSM-invariant violations log
    /// a warning and no-op.
    fn handle_mlkem_rekey_ack_arm(
        &mut self,
        mlkem_rekey: &mut crate::mlkem_rekey_context::MlKemRekeyContext,
    ) {
        if mlkem_rekey.is_awaiting_ack()
            && let Some(dk_map) = self.crypto.per_session_mlkem_dk.as_ref()
        {
            let now = tokio::time::Instant::now();
            let Some(dk_seed) = mlkem_rekey.take_dk_seed_on_ack(now) else {
                // FSM invariant violated — state was changed between the
                // is_awaiting_ack check and take_dk_seed_on_ack. This should
                // never happen in a single-threaded session loop, but log
                // a warning so the anomaly is visible in production.
                self.logger.warn(
                    "session.mlkem_rekey_fsm_violation",
                    format!(
                        "peer_id={} MlKemRekeyAck received but state is not AwaitingAck",
                        hex_short(&self.peer_id)
                    ),
                );
                return;
            };
            // cap unbounded HashMap growth. Random
            // eviction is acceptable — a missed dk-cache entry forces the
            // next rekey to perform a full ML-KEM exchange.
            {
                use veil_proto::budget::MAX_PER_SESSION_MLKEM_DK;
                let mut g = lock!(dk_map);
                if g.len() >= MAX_PER_SESSION_MLKEM_DK
                    && !g.contains_key(&self.peer_id)
                    && let Some(k) = g.keys().next().copied()
                {
                    g.remove(&k);
                }
                // Phase 6 slice 6h — wrap the raw dk_seed in mlocked
                // SensitiveBytesN<64> storage before stash.  The source
                // [u8; 64] continues to live on the stack for one more
                // instruction; that stack copy is a brief tail-leak that
                // future slices can close through generate_keypair signature
                // changes (out of scope here).
                g.insert(
                    self.peer_id,
                    veil_util::sensitive_bytes::SensitiveBytesN::<
                        { veil_e2e::DK_SEED_BYTES },
                    >::from_bytes(dk_seed),
                );
            }
        }
    }

    /// Hot-standby `HandoffInit` handler. Peer announces it's about to
    /// swap to a warm transport; we stash the rx_key + nonce keyed on
    /// `(session_id, peer_id)` in the `HandoffRegistry` so that when
    /// the peer's warm socket arrives, we can verify the inbound HMAC
    /// and accept the swap. Then emit a `HandoffAck` on the primary
    /// AEAD session via the priority-queue flush (same pattern as
    /// `RekeyAck`).
    ///
    /// All failure paths (bad payload / no raw_session_keys / no
    /// registry) log a warning or record a violation and no-op back
    /// to the caller's `continue`. No frame is sent directly, so
    /// no session-fatal failure mode.
    fn handle_handoff_init_arm(
        &mut self,
        body: &[u8],
        pq: &mut crate::priority_queue::PriorityQueue,
    ) {
        let init = match veil_proto::session::HandoffInitPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                self.record_violation(&format!("bad HandoffInit: {e}"));
                return;
            }
        };
        // We need the receive-side AEAD key to hand to the registry —
        // this is the key that peer-side HMAC will be verifiable against
        // on the warm socket. For the handoff protocol, "rx_key" on
        // this side matches "tx_key" on the peer's side under OVL1 DH.
        let (_tx_key, rx_key, _session_id) = match self.raw_session_keys {
            Some(k) => k,
            None => {
                self.logger.warn(
                    "session.handoff.init.no_keys",
                    format!(
                        "peer_id={} dropping HandoffInit — raw session keys missing",
                        hex_short(&self.peer_id)
                    ),
                );
                return;
            }
        };
        if let Some(reg) = self.hot_standby.handoff_registry.as_ref() {
            reg.insert(self.session_id, self.peer_id.into(), init.nonce, rx_key);
            self.logger.info(
                "session.handoff.init.received",
                format!(
                    "peer_id={} stashed pending handoff",
                    hex_short(&self.peer_id)
                ),
            );
        } else {
            self.logger.warn(
                "session.handoff.init.no_registry",
                format!(
                    "peer_id={} runner has no registry — ignoring HandoffInit",
                    hex_short(&self.peer_id)
                ),
            );
            return;
        }
        // Emit HandoffAck on the priority queue (same flush pattern as
        // RekeyAck) so the initiator knows we are ready.
        let ack_body = veil_proto::session::HandoffAckPayload { nonce: init.nonce }.encode();
        let mut ack_hdr =
            FrameHeader::new(FrameFamily::Session as u8, SessionMsg::HandoffAck as u16);
        ack_hdr.body_len = ack_body.len() as u32;
        let mut ack_frame = encode_header(&ack_hdr).to_vec();
        ack_frame.extend_from_slice(&ack_body);
        pq.push(
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(ack_frame),
        );
    }

    /// b bufpool: decrypt-in-place AEAD decrypt path for a freshly-read frame body.
    ///
    /// Hot path: invokes `cipher.open_in_place(raw_body, &aad)` so the
    /// plaintext is written into the same pooled buffer that held the
    /// ciphertext — eliminates the `Vec::with_capacity(plaintext_len)`
    /// allocation that `cipher.open` would otherwise produce per frame.
    /// `raw_body.len` shrinks by `AEAD_OVERHEAD` (16 B) on success.
    ///
    /// Rekey-grace fallback: when current cipher
    /// fails AND `rx_cipher_prev` is non-empty, the buffer is now
    /// CORRUPTED by the failed in-place attempt — we cannot retry against
    /// the prev ciphers on the same buffer. To preserve correctness, the
    /// caller must hand us a pre-captured snapshot of the original
    /// ciphertext (see `decrypt_frame_body_in_place_with_snapshot`); we
    /// fall back to the heap-allocating [`SessionCipher::open`] on that
    /// snapshot. Snapshot is captured ONLY when prev-ciphers are armed
    /// (~ 30 s post-rekey window) — fast path skips the copy entirely.
    ///
    /// Outcomes:
    /// `Passthrough` — no cipher or empty body; raw_body is the plaintext
    /// `InPlace` — in-place decrypt succeeded; raw_body contains plaintext
    /// `GracePlaintext(Vec)` — fallback to prev cipher; plaintext allocated
    /// separately (rare, only during rekey grace)
    /// `ControlFlow::Break` — nonce overflow or decrypt-failed-without-
    /// grace; caller should tear down the session
    fn decrypt_frame_body_in_place(
        &mut self,
        raw_body: &mut Vec<u8>,
        header: &veil_proto::header::FrameHeader,
        rekey: &crate::rekey_context::RekeyContext,
        rx_cipher_prev: &mut crate::rekey_rx_grace_buffer::RekeyRxGraceBuffer,
    ) -> std::ops::ControlFlow<(), DecryptInPlaceOutcome> {
        use std::ops::ControlFlow;

        let Some(cipher) = self.crypto.rx_cipher.as_mut() else {
            return ControlFlow::Continue(DecryptInPlaceOutcome::Passthrough);
        };
        // cycle-7 M1: with a cipher present, even a zero-plaintext control frame
        // MUST carry its AEAD tag (sealed by `apply_tx_cipher`). A genuinely
        // empty body here is therefore UNAUTHENTICATED — a pre-M1 peer, or an
        // on-path forgery of Keepalive / RekeyKeptInit / MlKemRekeyAck /
        // Backpressure. Reject it (tear the session down) instead of passing it
        // through unverified. A sealed empty frame is NOT empty here: its body
        // is the 16-byte AEAD tag, so it flows to the open path below.
        if raw_body.is_empty() {
            log::warn!(
                "session.rx: empty-body frame received with cipher active — \
                 rejecting unauthenticated control frame (peer pre-M1 or forged)"
            );
            return ControlFlow::Break(());
        }
        // The whole header, re-encoded from what was decoded off the wire.
        // Every one of the 24 bytes is covered by a field, so this reproduces
        // the sender's bytes exactly (audit V-01).
        let aad = veil_proto::codec::frame_aad(header);
        let now = tokio::time::Instant::now();
        rx_cipher_prev.prune_expired(now);

        // Conditional snapshot: pay the buffer-copy cost only when rekey-grace
        // is armed (post-rekey 30 s window). Common case: prev_ciphers empty
        // → no snapshot → zero-copy fast path.
        let grace_snapshot = if !rx_cipher_prev.is_empty() {
            Some(raw_body.clone())
        } else {
            None
        };

        match cipher.open_in_place(raw_body, &aad) {
            Ok(()) => ControlFlow::Continue(DecryptInPlaceOutcome::InPlace),
            Err(veil_crypto::session_cipher::CipherError::NonceOverflow) => {
                self.logger.error(
                    "session.nonce_overflow",
                    format!(
                        "rx nonce counter exhausted peer_id={}",
                        hex_short(&self.peer_id)
                    ),
                );
                ControlFlow::Break(())
            }
            Err(_) => {
                let Some(snapshot) = grace_snapshot else {
                    // No grace armed — hard fail. Mirrors the original
                    // decrypt_frame_body error path verbatim.
                    self.logger.warn(
                        "session.decrypt_failed",
                        format!(
                            "peer_id={} gen={} grace_buffer_len=0 since_last_rekey_ms={}",
                            hex_short(&self.peer_id),
                            rekey.generation(),
                            rekey.last_rekey_at().elapsed().as_millis()
                        ),
                    );
                    if let Some(m) = &self.metrics {
                        m.inc_decrypt_failures();
                    }
                    self.record_violation("AEAD decryption failed");
                    return ControlFlow::Break(());
                };
                // Grace armed — try prev ciphers against snapshot (raw_body
                // is corrupted from the failed in-place attempt).
                let prev_match = rx_cipher_prev.try_open(&snapshot, &aad, now);
                match prev_match {
                    Some(hit) => {
                        if let Some(m) = &self.metrics {
                            m.inc_rekey_decrypt_fallback();
                        }
                        // j: demoted to DEBUG. Fallback decrypts
                        // fire ~1/sec under rekey churn; aggregate visibility via
                        // `veil_rekey_decrypt_fallback_total` counter.
                        self.logger.debug(
                            "session.decrypt.fallback",
                            format!(
                                "peer_id={} gen={} prev_slot={} prev_age_ms={} buffer_len={}",
                                hex_short(&self.peer_id),
                                rekey.generation(),
                                hit.slot_from_newest,
                                hit.age_ms,
                                rx_cipher_prev.len()
                            ),
                        );
                        ControlFlow::Continue(DecryptInPlaceOutcome::GracePlaintext(hit.plaintext))
                    }
                    None => {
                        self.logger.warn(
                            "session.decrypt_failed",
                            format!(
                                "peer_id={} gen={} grace_buffer_len={} since_last_rekey_ms={}",
                                hex_short(&self.peer_id),
                                rekey.generation(),
                                rx_cipher_prev.len(),
                                rekey.last_rekey_at().elapsed().as_millis()
                            ),
                        );
                        if let Some(m) = &self.metrics {
                            m.inc_decrypt_failures();
                        }
                        self.record_violation("AEAD decryption failed");
                        ControlFlow::Break(())
                    }
                }
            }
        }
    }

    /// Compute the `await_next_input` sleep deadline for the next
    /// iteration of the runner's main `select!`.  Combines up to seven
    /// independent timer sources:
    ///
    /// * **battery_keepalive** — always: 60s tick for re-sampling battery
    ///   level + mobile-bg-keepalive factor.
    /// * **idle_deadline** — when `timer_enabled` (idle-timeout enabled):
    ///   the cap-time after which we close a silent session.
    /// * **next_keepalive** — when `keepalive_enabled`: the time of our
    ///   next outgoing Keepalive frame.
    /// * **next_cover** — when `cover_enabled`: time
    ///   of our next discardable padding frame.
    /// * **stall_trigger_deadline** — when `idle_enabled` AND the trigger
    ///   hasn't already fired for this stall episode: 2/3 · idle_timeout
    ///   wake-up for the proactive rx-stall trigger.
    /// * **keepalive_probe_deadline** — when a probe is in flight: the
    ///   `pending_keepalive_ack_since + keepalive_probe_timeout` deadline
    ///   for the TX-health check.
    /// * **coalesce_until** — when outbound batching is engaged (
    ///   deferred): time when the batch window expires.
    ///
    /// Pure function on the supplied inputs — no `self` state read.
    /// Lifted out as a free associated fn rather than a method so the
    /// caller can pre-compute the inputs once and feed them in.
    #[allow(clippy::too_many_arguments)] // 7 independent timer sources; structs would obscure the contract
    #[allow(clippy::too_many_arguments)]
    fn compute_sleep_deadline(
        timers: &crate::timers::SessionTimers,
        battery_keepalive: &crate::battery_adjusted_keepalive::BatteryAdjustedKeepalive,
        timer_enabled: bool,
        keepalive_enabled: bool,
        keepalive_probe_trigger_fired: bool,
        keepalive_probe_timeout: std::time::Duration,
        pending_keepalive_ack_since: Option<tokio::time::Instant>,
        stall_trigger_fired: bool,
        coalesce_until: Option<tokio::time::Instant>,
        rotation_deadline: Option<tokio::time::Instant>,
    ) -> Option<tokio::time::Instant> {
        let bat = battery_keepalive.next_check();
        let timer_deadline = if timer_enabled {
            let idle_deadline = timers.idle_deadline();
            let mut kd = if timers.keepalive_enabled() {
                idle_deadline.min(timers.next_keepalive())
            } else {
                idle_deadline
            };
            // Cover-traffic deadline (anti-DPI). Always included when
            // cover_enabled — on fire we emit a Padding frame from the
            // timer branch.
            if timers.cover_enabled() {
                kd = kd.min(timers.next_cover());
            }
            // stage (c.2): wake to catch the rx-stall threshold
            // at 2/3 · idle_timeout. Only matters when we haven't
            // already fired the trigger for this stall episode.
            if timers.idle_enabled() && !stall_trigger_fired {
                kd = kd.min(timers.stall_trigger_deadline());
            }
            // stage (c.2.2): wake at the earliest keepalive-
            // probe timeout so the TX-health check actually fires.
            if keepalive_enabled
                && !keepalive_probe_trigger_fired
                && keepalive_probe_timeout > std::time::Duration::ZERO
                && let Some(t) = pending_keepalive_ack_since
            {
                kd = kd.min(t + keepalive_probe_timeout);
            }
            Some(kd.min(bat))
        } else {
            Some(bat)
        };
        // deferred : fold the coalesce deadline in so
        // the runner emerges from `await_next_input` exactly when the
        // batch window expires. Without this the runner would sit idle
        // (no input, no timer expiry) and deferred frames would only
        // flush when the next external event arrived — defeating the
        // bounded-latency contract.
        let with_coalesce = match (timer_deadline, coalesce_until) {
            (Some(s), Some(c)) => Some(s.min(c)),
            (None, Some(c)) => Some(c),
            (s, None) => s,
        };
        // **Q.7 audit batch**: fold the rotation deadline in too,
        // otherwise the `NextInput::Timer` arm never gets reached
        // in an idle session (keepalive=0, no app traffic) and the deadline
        // never fires.  Production sessions usually have non-zero
        // keepalive so the timer fires regularly, but idle / test
        // configurations need this explicit wake-up to make rotation
        // actually trigger.
        match (with_coalesce, rotation_deadline) {
            (Some(s), Some(r)) => Some(s.min(r)),
            (None, Some(r)) => Some(r),
            (s, None) => s,
        }
    }

    /// X25519 session-rekey threshold check. Fires when the session
    /// is encrypted, has a valid session_id, and no rekey is already
    /// in flight. Triggers (`RekeyTrigger`):
    /// * **byte threshold** — `rekey_bytes_threshold` accumulated TX+RX
    ///   bytes since the last rekey.
    /// * **time threshold** — `rekey_time_threshold_secs` elapsed
    ///   since the last rekey.
    /// * **nonce watermark** — either
    ///   cipher's frame counter approaches 2^64. Logged separately
    ///   so operators can distinguish proactive cipher-counter rekeys
    ///   from the regular byte/time-driven cadence.
    ///
    /// Emits a `SessionMsg::RekeyInit` on the priority queue at
    /// `INTERACTIVE` and transitions `rekey` to `AwaitingAck`.
    fn maybe_initiate_x25519_rekey(
        &mut self,
        rekey: &mut crate::rekey_context::RekeyContext,
        pq: &mut crate::priority_queue::PriorityQueue,
    ) {
        let now = tokio::time::Instant::now();
        // audit cycle-8 H7: if a prior RekeyInit was never answered (peer crash
        // / lost RekeyAck — there is no rekey retransmit), the FSM would sit in
        // AwaitingAck forever, blocking ALL future rekeys including the
        // nonce-exhaustion failsafe (gated on is_idle below). Time it out back to
        // Idle so a fresh init can fire.
        const REKEY_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
        if rekey.awaiting_ack_timed_out(now, REKEY_ACK_TIMEOUT) {
            self.logger.info(
                "session.rekey.ack_timeout",
                format!(
                    "peer_id={} — RekeyAck not received within {}s; resetting to allow re-init",
                    hex_short(&self.peer_id),
                    REKEY_ACK_TIMEOUT.as_secs()
                ),
            );
            rekey.reset_to_idle();
        }
        if !(self.crypto.tx_cipher.is_some() && self.session_id != [0u8; 32] && rekey.is_idle()) {
            return;
        }
        // defence-in-depth — also rekey when the nonce
        // counter approaches 2^64.
        const NONCE_REKEY_WATERMARK: u64 = 1u64 << 62;
        let nonce_pressure = self
            .crypto
            .tx_cipher
            .as_ref()
            .is_some_and(|c| c.frames_processed() >= NONCE_REKEY_WATERMARK)
            || self
                .crypto
                .rx_cipher
                .as_ref()
                .is_some_and(|c| c.frames_processed() >= NONCE_REKEY_WATERMARK);
        let Some(trigger) = rekey.should_initiate_rekey(now, nonce_pressure) else {
            return;
        };
        if matches!(trigger, crate::rekey_context::RekeyTrigger::NonceWatermark) {
            self.logger.info(
                "session.rekey.nonce_watermark",
                format!(
                    "peer_id={} — proactive rekey before nonce exhaustion",
                    hex_short(&self.peer_id)
                ),
            );
        }
        let kp = kex::generate_ephemeral();
        let pubkey = kp.public_key;
        let rekey_body = RekeyPayload {
            ephemeral_pubkey: pubkey,
        }
        .encode();
        let mut rekey_hdr =
            FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
        rekey_hdr.body_len = rekey_body.len() as u32;
        let mut rekey_frame = encode_header(&rekey_hdr).to_vec();
        rekey_frame.extend_from_slice(&rekey_body);
        let bytes_log = rekey.bytes_since_rekey();
        rekey.enter_awaiting_ack(kp, now);
        pq.push(
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(rekey_frame),
        );
        // 6.33 visibility: log the trigger reason so operators
        // can judge (a) byte vs time vs nonce-pressure mix.
        // l: demoted to DEBUG. `veil_rekey_init_sent_total`.
        self.logger.debug(
            "session.rekey.init.tx",
            format!(
                "peer_id={} gen={} trigger={} bytes_since_rekey={}",
                hex_short(&self.peer_id),
                rekey.generation(),
                trigger.as_log_str(),
                bytes_log
            ),
        );
        if let Some(m) = &self.metrics {
            m.inc_rekey_init_sent();
        }
    }

    /// ML-KEM E2E key rotation threshold check.  Only fires when E2E
    /// key infrastructure is fully wired (`per_session_mlkem_dk` +
    /// `peer_mlkem_keys` both Some) and no rotation is already in flight.
    /// Emits a `SessionMsg::MlKemRekeyEk` carrying the new
    /// encapsulation key and transitions `mlkem_rekey` to `AwaitingAck`.
    /// The peer's `RekeyAck` commit-on-receive path lives in
    /// `handle_mlkem_rekey_ack_arm`.
    fn maybe_initiate_mlkem_rekey(
        &mut self,
        mlkem_rekey: &mut crate::mlkem_rekey_context::MlKemRekeyContext,
        pq: &mut crate::priority_queue::PriorityQueue,
    ) {
        if !(self.crypto.per_session_mlkem_dk.is_some()
            && self.crypto.peer_mlkem_keys.is_some()
            && mlkem_rekey.is_idle()
            && mlkem_rekey.should_initiate_rekey(tokio::time::Instant::now()))
        {
            return;
        }
        let (ek, dk_seed) = veil_e2e::generate_keypair();
        let payload = MlKemRekeyEkPayload {
            encapsulation_key: ek,
        };
        let body = payload.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::MlKemRekeyEk as u16);
        hdr.body_len = body.len() as u32;
        let mut frame = encode_header(&hdr).to_vec();
        frame.extend_from_slice(&body);
        mlkem_rekey.enter_awaiting_ack(dk_seed);
        pq.push(
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(frame),
        );
    }

    /// Drain the per-session outbox channel into the priority queue.
    /// Called at the top of each `select!` iteration; pulls every
    /// queued frame from `outbox.try_recv` until `Empty`.
    ///
    /// Returns `Break` if the channel's `Sender` half has been
    /// dropped (— `SessionTxRegistry::unregister` from
    /// `ban_node` / `kill_session` / session close). The caller
    /// returns from `run` so the `SessionGuard` drops, the TCP
    /// connection FINs cleanly, and banned peers stop receiving frames.
    fn drain_outbox_into_pq(
        &self,
        outbox: &mut crate::FrameOutbox,
        pq: &mut crate::priority_queue::PriorityQueue,
        timers: &mut crate::timers::SessionTimers,
        ingress_trace: &mut crate::rt_trace::IngressTrace,
    ) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;
        use tokio::sync::mpsc::error::TryRecvError;
        let mut any_realtime = false;
        let tracing = crate::rt_trace::rt_trace_enabled();
        loop {
            match outbox.try_recv_envelope() {
                Ok(envelope) => {
                    if tracing {
                        ingress_trace.observe(envelope.frame.0, envelope.queued_at);
                    }
                    // chunking is always supported (single protocol version),
                    // so no CHUNK-flag gating is needed here.
                    any_realtime |=
                        enqueue_outbox_envelope(pq, envelope, Some(outbox.source_activity()));
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    log::info!(
                        "runner: outbox tx dropped — shutting down session to peer {:?}",
                        &self.peer_id[..4],
                    );
                    return ControlFlow::Break(());
                }
            }
        }
        if tracing {
            ingress_trace.report(&self.logger, &self.peer_id, pq.len());
        }
        if any_realtime {
            // Outbound media in flight — arm/refresh the accelerated
            // liveness cadence (P2P mobility slice).
            timers.note_realtime_activity(tokio::time::Instant::now());
        }
        ControlFlow::Continue(())
    }

    /// Drain the per-session RPC outbox into the priority queue,
    /// registering each request's response channel in `pending_responses`
    /// keyed by `request_id`.
    ///
    /// Cap + TTL eviction (`evict_expired` + `evict_oldest_if_at_capacity`)
    /// runs once per inserted request so the response table stays
    /// bounded under sustained RPC traffic. Trusted own requests retain a
    /// bounded admission credit and use the endpoint's separate network lane;
    /// the encoded wire header and forwarded peers' scheduling never change.
    fn drain_rpc_outbox_into_pq(
        &self,
        rpc_outbox: &mut mpsc::Receiver<crate::outbox::OutboxRequest>,
        pq: &mut crate::priority_queue::PriorityQueue,
        pending_responses: &mut crate::pending_response_table::PendingResponseTable,
    ) {
        while let Ok(req) = rpc_outbox.try_recv() {
            Self::queue_rpc_request(req, pq, pending_responses);
        }
    }

    fn queue_rpc_request(
        req: crate::outbox::OutboxRequest,
        pq: &mut crate::priority_queue::PriorityQueue,
        pending_responses: &mut crate::pending_response_table::PendingResponseTable,
    ) {
        let now = tokio::time::Instant::now();
        pending_responses.evict_expired(now);
        pending_responses.evict_oldest_if_at_capacity();
        pending_responses.insert(req.request_id, req.response_tx, now);
        pq.push_envelope(
            crate::frame_outbox::FrameEnvelope {
                frame: (
                    crate::LOCAL_NETWORK_CONTROL_LANE,
                    veil_bufpool::pooled_shared_from_vec(req.frame),
                ),
                carrier: None,
                queued_at: std::time::Instant::now(),
                expires_at: None,
                reliable_credit: Some(req.source_credit),
                signaling_pending: None,
                local_work: None,
            },
            false,
        );
    }

    /// Session-ticket store-on-receive. Server sent us an encrypted
    /// session-resumption ticket; we store the blob alongside our own
    /// session keys so the next reconnect can use the fast-path (blob
    /// → server, keys → restoration).  Caps `peer_tickets` at
    /// `MAX_PEER_TICKETS` to prevent unbounded growth — oldest entry
    /// (`min issued_at`) is evicted on insert when full.
    ///
    /// Silently no-ops if `peer_tickets` store is not configured OR
    /// the body length doesn't match `SESSION_TICKET_ENCRYPTED_SIZE`
    /// OR `raw_session_keys` is not available (we don't have the keys
    /// to pair with the ticket blob).
    fn handle_ticket_arm(&mut self, body: &[u8]) {
        if let (Some(store), Some((tx_key, rx_key, session_id))) =
            (self.peer_tickets.as_ref(), self.raw_session_keys)
            && body.len() == veil_proto::budget::SESSION_TICKET_ENCRYPTED_SIZE
        {
            let entry = veil_proto::session::ClientTicketEntry {
                blob: body.to_vec(),
                tx_key,
                rx_key,
                session_id,
                peer_public_key: self.peer_public_key.clone().unwrap_or_default(),
                peer_nonce: self.peer_nonce.clone().unwrap_or_default(),
                issued_at: std::time::Instant::now(),
            };
            let mut tickets = lock!(store);
            // cap peer_tickets at MAX_PEER_TICKETS to prevent
            // unbounded growth on long-running nodes. Evict the oldest
            // entry (min issued_at) when the map is full.
            if tickets.len() >= veil_proto::budget::MAX_PEER_TICKETS
                && let Some(oldest_id) = tickets
                    .iter()
                    .min_by_key(|(_, e)| e.issued_at)
                    .map(|(id, _)| *id)
            {
                tickets.remove(&oldest_id);
            }
            tickets.insert(self.peer_id, entry);
            log::info!(
                "resume.ticket.armed peer={} count={} — stored resume ticket from server",
                veil_util::hex_short(&self.peer_id),
                tickets.len(),
            );
        }
    }

    /// `TransportMigrationNotify` receiver-side handler.  Peer is
    /// announcing they've bound a new listener URI (ephemeral-port
    /// rotation, Phase 5b/5e) and want us to update our cache so future
    /// reconnects dial the new address.
    ///
    /// Path:
    /// 1. Decode the body.  Malformed → record violation, drop.
    /// 2. Sig-verify against the peer's handshake-attested pubkey, with the
    ///    announced `node_id` pinned to the one the handshake bound that
    ///    pubkey to; both must hold for the new URI to displace the cached
    ///    one.
    /// 3. Reject IF the announced `node_id` doesn't match our session's
    ///    `peer_id` — a valid sig for ANOTHER node is not authorization
    ///    to update this peer's cache entry.
    /// 4. Insert `(peer_id, new_transport)` into the DHT transport-cache.
    ///    Subsequent `ResolveTransport` lookups skip the round-trip and
    ///    return the announced URI directly.
    /// 5. Replay-window failures (issued_at skew > 5 min) silently drop
    ///    with a debug-level log — old captures replayed long after the
    ///    fact must not displace a live entry, but recording them as
    ///    abuse violations would surface false positives on clock-skewed
    ///    peers.
    pub fn handle_transport_migration_notify_arm(&mut self, body: &[u8]) {
        use veil_proto::session::{
            TransportMigrationNotifyPayload, verify_transport_migration_notify_bound,
        };
        let payload = match TransportMigrationNotifyPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                self.record_violation(&format!("bad TransportMigrationNotify: {e}"));
                return;
            }
        };

        // Announced node_id MUST match the session's peer_id.  Without
        // this check, a compromised-but-not-pwned peer could forward
        // someone else's signed notify to poison our cache for a third
        // party.  Self-only sender, no relay semantics.
        if payload.node_id != self.peer_id {
            self.record_violation("TransportMigrationNotify: node_id != session peer_id");
            return;
        }

        // Recover the peer's Ed25519 pubkey from the handshake-stored
        // base64 string.  `peer_public_key` is `None` for server-role
        // sessions where the handshake didn't carry a full pubkey
        // (older protocol versions); in that case there's nothing to
        // verify against, drop silently.
        let pubkey_b64 = match self.peer_public_key.as_ref() {
            Some(s) => s,
            None => {
                self.logger.debug(
                    "session.migration.notify.no_pubkey",
                    format!(
                        "peer_id={} skip (handshake carried no pubkey)",
                        hex_short(&self.peer_id),
                    ),
                );
                return;
            }
        };
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let pubkey_bytes = match STANDARD.decode(pubkey_b64.as_bytes()) {
            Ok(b) if b.len() == 32 => b,
            Ok(b) => {
                self.record_violation(&format!(
                    "TransportMigrationNotify: peer_pubkey len={} (need 32)",
                    b.len(),
                ));
                return;
            }
            Err(e) => {
                self.record_violation(&format!(
                    "TransportMigrationNotify: peer_pubkey base64: {e}",
                ));
                return;
            }
        };
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(&pubkey_bytes);

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Verified against the binding THIS SESSION established, not against
        // `BLAKE3(pubkey)`.
        //
        // The hash form is one identity per key, and a multi-device identity
        // is not that: a delegated device signs with its own key while
        // speaking for the identity's node_id, so its device address is never
        // that node_id and the hash form refuses it by construction. Under it,
        // every device but the one holding the master is unable to announce a
        // rotation and its peers go on dialling a URI it has left — silently,
        // since the reject is debug-only.
        //
        // `peer_id` is the right thing to demand instead because the handshake
        // has already refused any peer whose key neither hashes to its claimed
        // node_id NOR carried a verified delegation naming it, and both
        // `peer_id` and `peer_public_key` come out of that same handshake. The
        // `node_id != peer_id` check above still stands, so this remains a
        // statement about THIS peer's own cache entry and nothing else.
        if let Err(e) = verify_transport_migration_notify_bound(
            &payload,
            &pubkey,
            now_unix,
            Some(&self.peer_id),
        ) {
            // Replay-window failures are expected on clock-skewed peers
            // and shouldn't poison the violation tracker.  Treat ANY
            // verify failure as debug-only — a forged sig from a
            // genuinely hostile peer would still be caught by the
            // node_id self-binding above (since the attacker can't
            // produce a valid sig under the real peer's key).
            self.logger.debug(
                "session.migration.notify.verify_failed",
                format!("peer_id={} reason={e}", hex_short(&self.peer_id),),
            );
            return;
        }

        // Push the new URI into the cache, for AS LONG AS THE PEER SIGNED
        // FOR and no longer.
        //
        // `new_expiry_unix` is part of the verified payload and used to be
        // written to the log line below and nowhere else, so the entry got
        // the cache's flat one-hour TTL whatever the peer said. A node
        // rotating every two minutes signs an eight-minute life; holding it
        // an hour leaves this peer dialling a port that rotated away
        // fifty-two minutes ago (report9 V-05). The cache caps the other
        // direction on its own — a signed life longer than its TTL does not
        // extend it.
        {
            let cache = self.dispatcher.dht().transport_cache();
            let mut c = lock!(cache);
            let lifetime = payload.new_expiry_unix.saturating_sub(now_unix);
            if lifetime == 0 {
                // Signed, verified, and already over: the peer is telling us
                // this URI is spent. Caching it would be worse than having
                // nothing, and whatever is cached under this id is at least
                // as old, so it goes too.
                c.invalidate(&self.peer_id);
            } else {
                c.insert_for(
                    self.peer_id,
                    payload.new_transport.clone(),
                    std::time::Duration::from_secs(lifetime),
                );
            }
        }
        self.logger.info(
            "session.migration.notify.applied",
            format!(
                "peer_id={} new_transport={} new_expiry_unix={}",
                hex_short(&self.peer_id),
                payload.new_transport,
                payload.new_expiry_unix,
            ),
        );
    }

    /// PoW-Gated Rendezvous request handler — Slice 5b of the epic.
    /// Spawns a task that runs the controller's full 10-step
    /// orchestration (decode → verify → rate-limit → concurrent-slot
    /// → bind → sign-response).  On `Granted`, builds the
    /// `SessionMsg::EphemeralEndpointResponse` frame and pushes it back
    /// to the same peer through `session_tx_registry.send_to`.  On
    /// `Rejected`, silently drops (DoS-resistance — a bare rejection
    /// would still cost a CPU + bandwidth response).
    ///
    /// **Weak-upgrade pattern:** the dispatcher's strong Arc to the
    /// controller is replaced by a Weak ref so the
    /// `dispatcher → controller → binder → SessionRuntimeContext →
    /// dispatcher` strong-ref cycle doesn't leak on reload.  Each
    /// dispatch upgrades the Weak; if the strong Arc is gone (no
    /// stealth listener configured OR runtime shutting down), the
    /// dispatch silently drops.
    fn handle_rendezvous_request_arm(&self, body: &[u8]) {
        // Upgrade Weak → Arc.  If None, no stealth listener configured;
        // drop silently — DoS-resistant default.
        let controller = {
            let rdv = self.dispatcher.rendezvous_weak();
            let lock = match rdv.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            match lock.as_ref().and_then(|w| w.upgrade()) {
                Some(c) => c,
                None => {
                    self.logger.debug(
                        "rendezvous.request.no_controller",
                        format!(
                            "peer_id={} dropped (stealth listener not configured)",
                            hex_short(&self.peer_id),
                        ),
                    );
                    return;
                }
            }
        };

        // Hand the body to a task — handle_request is async (binder
        // does the actual bind).  Capture peer_id + session_tx_registry
        // ref for shipping the response back.
        let body_vec = body.to_vec();
        let session_tx = self.dispatcher.session_tx_registry();
        let peer_id = self.peer_id;
        let logger = Arc::clone(&self.logger);
        tokio::spawn(async move {
            use crate::rendezvous::{RejectReason, RequestOutcome};
            use veil_proto::{
                codec::encode_header,
                family::{FrameFamily, SessionMsg},
                header::{FrameHeader, HEADER_SIZE},
            };
            match controller.handle_request(&body_vec).await {
                RequestOutcome::Granted {
                    response_bytes,
                    port,
                    ..
                } => {
                    // Build SessionMsg::EphemeralEndpointResponse frame
                    // and push back on the same session.
                    let mut hdr = FrameHeader::new(
                        FrameFamily::Session as u8,
                        SessionMsg::EphemeralEndpointResponse as u16,
                    );
                    hdr.body_len = response_bytes.len() as u32;
                    let mut frame = Vec::with_capacity(HEADER_SIZE + response_bytes.len());
                    frame.extend_from_slice(&encode_header(&hdr));
                    frame.extend_from_slice(&response_bytes);
                    let Some(reg_arc) = session_tx else {
                        logger.warn(
                            "rendezvous.response.no_tx_registry",
                            format!(
                                "peer_id={} granted port={port} but session_tx_registry missing",
                                hex_short(&peer_id),
                            ),
                        );
                        return;
                    };
                    let reg = match reg_arc.read() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    // INTERACTIVE priority (matches DetachPayload / migration
                    // notify pattern).  send_to(peer_id, priority, bytes)
                    // returns true on enqueue success.
                    const INTERACTIVE: u8 = 1;
                    let ok = reg.send_to(&peer_id, INTERACTIVE, frame);
                    if ok {
                        logger.info(
                            "rendezvous.response.sent",
                            format!("peer_id={} new_port={port}", hex_short(&peer_id),),
                        );
                    } else {
                        logger.warn(
                            "rendezvous.response.send_failed",
                            format!(
                                "peer_id={} send_to returned false (queue full or peer gone)",
                                hex_short(&peer_id),
                            ),
                        );
                    }
                }
                RequestOutcome::Rejected(reason) => {
                    // Don't ship a rejection wire frame — DoS-resistance.
                    // Logging only.
                    let kind = match reason {
                        RejectReason::Decode(_) => "decode",
                        RejectReason::Verify(_) => "verify",
                        RejectReason::NotOurTarget => "not_our_target",
                        RejectReason::RateLimited => "rate_limited",
                        RejectReason::ConcurrencyExhausted => "concurrency_exhausted",
                        RejectReason::BindFailed(_) => "bind_failed",
                    };
                    logger.info(
                        "rendezvous.request.rejected",
                        format!("peer_id={} reason={kind}", hex_short(&peer_id),),
                    );
                }
            }
        });
    }

    /// `HandoffAck` receiver-side forwarder.  Initiator was waiting
    /// for a ready-to-swap signal from the peer; we received it, forward
    /// the nonce to the initiator's one-shot channel (registered in
    /// `handoff_ack_waiters` keyed by `session_id`).
    ///
    /// Missing-waiter case is silently logged at debug — the peer's
    /// pending handoff is already stashed, so any initiator
    /// retry will time out cleanly via the registry's TTL. Bad-payload
    /// path records a violation and no-ops.
    fn handle_handoff_ack_arm(&mut self, body: &[u8]) {
        let ack = match veil_proto::session::HandoffAckPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                self.record_violation(&format!("bad HandoffAck: {e}"));
                return;
            }
        };
        let delivered = self
            .hot_standby
            .handoff_ack_waiters
            .as_ref()
            .and_then(|w| w.get(&self.session_id))
            .map(|tx| tx.try_send(ack.nonce).is_ok())
            .unwrap_or(false);
        if delivered {
            self.logger.debug(
                "session.handoff.ack.forwarded",
                format!(
                    "peer_id={} nonce delivered to initiator",
                    hex_short(&self.peer_id)
                ),
            );
        } else {
            self.logger.debug(
                "session.handoff.ack.no_listener",
                format!(
                    "peer_id={} HandoffAck arrived with no waiter",
                    hex_short(&self.peer_id)
                ),
            );
        }
    }

    /// Responder-side `RekeyInit` frame handler.  Performs cipher
    /// manipulation + collision resolution + grace-buffer stashing.
    ///
    /// The **mutual-rekey-init collision resolver** matters: if both
    /// peers crossed the byte-threshold within RTT and each side
    /// simultaneously sent `RekeyInit` while still `AwaitingAck`,
    /// lexicographic node_id ordering chooses a single initiator
    /// (lower id wins).  Without this every collision ended in
    /// terminal AEAD-decrypt failure → session.violation → teardown.
    ///
    /// Returns:
    ///
    /// * `Continue` — caller should `continue` to the next select-loop iteration.
    /// * `Break` — caller should `return` from `run` (cipher /
    ///   wire-write error — session is unrecoverable).
    fn handle_rekey_init_arm(
        &mut self,
        body: &[u8],
        rekey: &mut crate::rekey_context::RekeyContext,
        rx_cipher_prev: &mut crate::rekey_rx_grace_buffer::RekeyRxGraceBuffer,
        realtime: RealtimeRekeyTargets<'_>,
        wire_tx: &mpsc::Sender<WireBlob>,
        write_error_count: &mut crate::write_error_tracker::WriteErrorTracker,
    ) -> std::ops::ControlFlow<()> {
        use std::ops::ControlFlow;

        // Responder path: peer sent us their new ephemeral pubkey.
        if self.crypto.tx_cipher.is_some()
            && self.crypto.rx_cipher.is_some()
            && let Ok(payload) = RekeyPayload::decode(body)
        {
            // l: demoted to DEBUG. `veil_rekey_init_received_total`.
            self.logger.debug(
                "session.rekey.init.rx",
                format!(
                    "peer_id={} gen={}",
                    hex_short(&self.peer_id),
                    rekey.generation()
                ),
            );
            if let Some(m) = &self.metrics {
                m.inc_rekey_init_received();
            }
            // Mutual rekey-init collision resolver — see method docstring
            // for the full incident write-up. Both peers run the same
            // comparison; lower lexicographic node_id keeps its initiator
            // role and drops the peer's init, higher node_id aborts own
            // init and falls through to the responder path below.
            if rekey.is_awaiting_ack() {
                if self.local_node_id < self.peer_id {
                    self.logger.info(
                        "session.rekey.collision.kept_init",
                        format!("peer_id={} gen={} local_node_id<peer_id — keeping own init, dropping peer's",
                            hex_short(&self.peer_id), rekey.generation()),
                    );
                    // Inform the peer that their init has been dropped and
                    // ours is the authoritative one. Without this signal
                    // peer's FSM is still in AwaitingAck (own init pending
                    // ACK that will never come) and under high-throughput
                    // both sides re-cross the byte threshold near-simul and
                    // collide again — leading to the rekey-storm pattern.
                    let kept_init_hdr = FrameHeader::new(
                        FrameFamily::Session as u8,
                        SessionMsg::RekeyKeptInit as u16,
                    );
                    let kept_init_frame = encode_header(&kept_init_hdr).to_vec();
                    // empty body, but `apply_tx_cipher` AEAD-seals it (cycle-7
                    // M1) so the empty frame still proves session-membership to
                    // the peer — the receiver tears down on an unauthenticated
                    // empty frame.
                    let wire_kept_init = {
                        let Some(cipher) = self.crypto.tx_cipher.as_mut() else {
                            return ControlFlow::Continue(());
                        };
                        match apply_tx_cipher(&kept_init_frame, cipher) {
                            Some(enc) => enc,
                            None => return ControlFlow::Continue(()),
                        }
                    };
                    if Self::push_wire(wire_tx, wire_kept_init, &self.metrics).is_err() {
                        self.on_primary_write_error(write_error_count);
                        return ControlFlow::Break(());
                    }
                    if let Some(m) = &self.metrics {
                        m.inc_rekey_kept_init_sent();
                    }
                    return ControlFlow::Continue(());
                }
                self.logger.info(
                    "session.rekey.collision.aborted_init",
                    format!("peer_id={} gen={} local_node_id>peer_id — aborting own init, accepting peer's",
                        hex_short(&self.peer_id), rekey.generation()),
                );
                rekey.reset_to_idle();
            }
            let our_kp = kex::generate_ephemeral();
            let our_pubkey = our_kp.public_key;
            let shared = match kex::compute_shared_secret(our_kp, &payload.ephemeral_pubkey) {
                Ok(s) => s,
                Err(e) => {
                    // Peer's rekey ephemeral was non-contributory — abort the
                    // rekey AND tear the session down (consistent with the
                    // initiator path): a peer negotiating toward a known secret
                    // is treated as a terminal violation, not silently ignored.
                    self.logger.warn(
                        "session.rekey.non_contributory",
                        format!("peer_id={} error={}", hex_short(&self.peer_id), e),
                    );
                    return std::ops::ControlFlow::Break(());
                }
            };
            let new_keys = session_kdf::derive_rekey_keys(
                &shared,
                &self.session_id,
                &self.local_node_id,
                &self.peer_id,
            );

            // Build RekeyAck and encrypt with the OLD tx_cipher, then
            // write directly to the stream to guarantee ordering.
            let ack_body = RekeyPayload {
                ephemeral_pubkey: our_pubkey,
            }
            .encode();
            let mut ack_hdr =
                FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyAck as u16);
            ack_hdr.body_len = ack_body.len() as u32;
            let mut ack_frame = encode_header(&ack_hdr).to_vec();
            ack_frame.extend_from_slice(&ack_body);

            let wire_ack = {
                let Some(cipher) = self.crypto.tx_cipher.as_mut() else {
                    return ControlFlow::Break(());
                };
                match apply_tx_cipher(&ack_frame, cipher) {
                    Some(enc) => enc,
                    None => return ControlFlow::Break(()),
                }
            };
            if Self::push_wire(wire_tx, wire_ack, &self.metrics).is_err() {
                self.on_primary_write_error(write_error_count);
                return ControlFlow::Break(());
            }
            // l: demoted to DEBUG. `veil_rekey_ack_sent_total`.
            self.logger.debug(
                "session.rekey.ack.tx",
                format!(
                    "peer_id={} gen={}",
                    hex_short(&self.peer_id),
                    rekey.generation()
                ),
            );
            if let Some(m) = &self.metrics {
                m.inc_rekey_ack_sent();
            }

            // 6.47-stash the OLD rx cipher as a
            // fallback for in-flight frames the initiator sent BEFORE it
            // received our RekeyAck (those are still encrypted with OLD
            // tx). Without this, the cluster develops transient decrypt-
            // failure storms at every rekey. Cap is `REKEY_RX_PREV_CAP`
            // (3) — back-to-back rekeys don't orphan gen-N-2 within the
            // 30s grace window.
            if let Some(old) = self.crypto.rx_cipher.take() {
                let now = tokio::time::Instant::now();
                let outcome = rx_cipher_prev.push(old, now);
                if outcome.evicted_due_to_capacity {
                    if let Some(m) = &self.metrics {
                        m.inc_rekey_grace_cap_eviction();
                    }
                    self.logger.warn(
                        "session.rekey.grace.cap_evict",
                        format!(
                            "peer_id={} gen={} cap={} — back-to-back rekeys outpaced 30s grace",
                            hex_short(&self.peer_id),
                            rekey.generation(),
                            rx_cipher_prev.capacity()
                        ),
                    );
                }
            }
            // Switch both ciphers to new keys.
            self.crypto.tx_cipher = Some(SessionCipher::new(&new_keys.tx_key, true));
            self.crypto.rx_cipher = Some(SessionCipher::new(&new_keys.rx_key, true));
            self.session_id = new_keys.session_id;
            // The swap registry filed this session under the id it had
            // when it registered, and the auto handoff looks it up by the
            // CURRENT id (report12 V-M11).
            if let Some(handle) = self.hot_standby.swap_registry.as_ref() {
                handle.rekey(self.session_id);
            }
            // And the realtime lane, whose key is otherwise the one thing in
            // a long-lived session that never moves (report12 V-M12). Only
            // when the peer rotates too: alone, we would be sending under a
            // key it cannot open.
            if let Some(lane) = realtime.lane
                && lane.peer_rotates
            {
                if let Some(sender) = lane.sender.as_ref() {
                    lock!(sender)
                        .tx
                        .rekey(&new_keys.tx_key, &new_keys.session_id);
                }
                if let Some(parallel) = lane.parallel.as_mut() {
                    parallel.rekey(&new_keys.tx_key, &new_keys.rx_key, new_keys.session_id);
                }
                if let Some(tx) = realtime.receiver {
                    // Overwrites any rotation the receiver has not applied
                    // yet, which is the point: that one is stale the moment
                    // this one exists. Never blocks the session loop, and
                    // never drops the key the peer is now sending under.
                    let _ = tx.send(Some((new_keys.rx_key, new_keys.session_id)));
                }
            }
            rekey.record_rekey_complete(tokio::time::Instant::now());
            // l: demoted to DEBUG.
            self.logger.debug(
                "session.rekey.complete",
                format!(
                    "peer_id={} gen={} role=responder grace_buffer_len={}",
                    hex_short(&self.peer_id),
                    rekey.generation(),
                    rx_cipher_prev.len()
                ),
            );
        }
        ControlFlow::Continue(())
    }

    /// Centralised trigger dispatch. Both `on_primary_write_error` and
    /// `on_primary_rx_stall` funnel through here so the controller sees
    /// a single call-site pattern and flap-damping is applied once per
    /// degradation event regardless of which signal raised it.
    ///
    /// Returns `true` iff a warm-probe task was spawned (controller is
    /// configured, `alt_uri` known, flap damping accepted).  Returns
    /// `false` for any "fire-and-forget would no-op" case — caller can
    /// use this signal to teardown the session, since the primary is
    /// known-degraded and no failover is possible (audit batch 2026-05-24
    /// M5: testnet hosts run without an `alt_uri` configured, so the
    /// `keepalive_probe_timeout` trigger fires once but `try_auto_trigger`
    /// returns `false`, the `OnceTrigger` prevents re-firing, and the
    /// session zombies forever — every `outbound_connector` reconnect
    /// collides with the stale `session_tx_registry` entry → permanent split).
    #[must_use]
    fn fire_hot_standby_trigger(&self, reason: &str) -> bool {
        let Some(ctrl) = self.hot_standby.controller.as_ref() else {
            return false;
        };
        // Honor the `[hot_standby] enabled` master switch and skip the
        // futile auto-swap on terminal-close reasons — see
        // `hot_standby_should_auto_fire`.
        if !hot_standby_should_auto_fire(ctrl.enabled(), reason) {
            return false;
        }
        let Some((tx_key, _, _)) = self.raw_session_keys else {
            return false;
        };
        self.logger.info(
            "session.hot_standby.trigger_raised",
            format!("peer_id={} reason={reason}", hex_short(&self.peer_id)),
        );
        // **Q.7 audit batch**: `rotation_deadline` is the only failure-
        // type reason that genuinely benefits from same-URI fallback —
        // the wire is still healthy, we just want fresh TCP+TLS bytes
        // on the line.  All other reasons (`write_error_threshold`,
        // `rx_stall`, `keepalive_probe_timeout`, `writer_closed`)
        // indicate the primary IS degraded, so same-
        // URI would just hit the same problem — keep them on the
        // alt_uri-only path to avoid wasted dials.
        if reason == "rotation_deadline"
            && let Some(primary_uri) = self.primary_uri.as_deref()
        {
            return ctrl.try_rotation_trigger(
                self.peer_id.into(),
                primary_uri,
                self.session_id,
                tx_key,
            );
        }
        // Fallback path for:
        //   * non-rotation reasons (`write_error_threshold`, `rx_stall`,
        //     `keepalive_probe_timeout`, `writer_closed`) — primary is
        //     degraded, only alt_uri makes sense.
        //   * rotation reason without primary_uri (inbound-accepted session).
        //     Server side doesn't initiate rotation in practice, but this
        //     branch keeps the safety property.
        ctrl.try_auto_trigger(self.peer_id.into(), self.session_id, tx_key)
    }

    // ── hot-standby handover ────────────────────────────────────────

    /// Attach a swap-inbox to this runner and return the sender. The
    /// controller task (warm-probe / trigger logic — b/c) pushes
    /// a replacement [`BoxIoStream`] into the sender; the runner's
    /// `run` loop picks it up at the next `await_next_input` tick and
    /// atomically replaces `self.stream` without touching the AEAD
    /// ciphers, `session_id`, or any other per-session state.
    ///
    /// Capacity 1 — only the most-recent pending swap matters; if a
    /// second warm transport becomes ready before the first is picked
    /// up, the controller can `try_send` again after a swap completes.
    ///
    /// Production caller: `register_swap_channel` (below) wraps this
    /// to also publish the sender into the runtime's `SessionSwapRegistry`
    /// so the accept-side `peek_and_dispatch` can route a HandoffAttach
    /// frame into the runner.
    pub fn with_swap_inbox(&mut self) -> mpsc::Sender<BoxIoStream> {
        let (tx, rx) = mpsc::channel(1);
        self.hot_standby.swap_rx = Some(rx);
        tx
    }

    /// stage (d) Task 4a: install a `swap_rx` on this runner and
    /// register the matching sender in `swap_registry` keyed by
    /// `session_id`. Returns a [`SwapRegistryGuard`] whose drop removes
    /// the entry — callers must hold the guard for the lifetime of the
    /// runner (typically by moving it into the task that runs
    /// `SessionRunner::run`).
    ///
    /// A session with `session_id == [0u8; 32]` (no OVL1 handshake yet
    /// e.g. bootstrap-only short-lived sessions) skips registration; the
    /// runner still gets a `swap_rx` but no accept-side path can reach it.
    pub fn register_swap_channel(
        &mut self,
        registry: &std::sync::Arc<crate::handoff::SessionSwapRegistry>,
    ) -> Option<crate::handoff::SwapRegistryGuard> {
        if self.session_id == [0u8; 32] {
            return None;
        }
        // B5: the swap registry also stashes the session's
        // TX key so the admin-driven warm probe can seal HandoffAttach
        // without another lookup. Sessions whose handshake path did
        // not populate `raw_session_keys` (pre-OVL1 sessions in tests)
        // register with an all-zero key — harmless because the probe
        // would still fail earlier at session_id lookup.
        let tx_key = self
            .raw_session_keys
            .map(|(t, _, _)| t)
            .unwrap_or([0u8; 32]);
        let tx = self.with_swap_inbox();
        let guard = registry.register(self.session_id, self.peer_id.into(), tx, tx_key);
        self.hot_standby.swap_registry = Some(guard.handle());
        Some(guard)
    }
}

/// Encrypt `frame` in-place using `cipher`.
///
/// Returns `Some(encrypted_frame)` on success, `None` on any cipher or
/// header-decode error. The caller decides the error action (`return` or
/// `break`) based on its loop context.
// ── mobile background-mode keepalive scaling ─────────────────
//
// Global signals (node-wide; one runtime per process) so all session
// runners pick them up without threading new fields through 22+
// construction sites. Toggled atomically by:
// * runtime startup / reload — sets MULTIPLIER from config.mobile.
// background_keepalive_multiplier.
// * AdminCommand::SetMobileBackgroundMode — flips MODE on / off
// in response to the GUI wrapper's onPause / onResume hook.
//
// Composes multiplicatively with the existing battery scaling
// — a backgrounded + low-battery session sees both
// factors. Hard-clamped at MAX so misconfig can't push keepalive
// past idle_timeout.
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

/// Global TLS-bucket-padding flag (Phase E23, 2026-05-22).  When `true`,
/// `coalesce_with_padding` pads each outbound frame to the nearest bucket
/// in `TLS_BUCKET_SIZES` ([1300, 4096, 16384]) — DPI hardening: TLS
/// records look like generic HTTPS traffic.  When `false`, frames go
/// out at their natural encrypted size without padding overhead.
///
/// Default **OFF** (changed from previous unconditional ON).  Testnet
/// iperf through ogate revealed unconditional padding inflated single-
/// stream wire traffic ~2.5× (1612 B → 4096 B bucket) and pinned the
/// veil daemon at 70 % single-thread CPU around ~110 Mbps even
/// though all explicit drop counters read ZERO.
///
/// Operators in adversarial-DPI environments flip this via
/// [`set_padding_enabled`] before the session-runner starts;
/// runtime config-wiring (`PaddingPolicy.mode = Adaptive|Full`)
/// belongs to a follow-up commit.
static PADDING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Toggle TLS-bucket frame padding on the outbound hot path.
pub fn set_padding_enabled(on: bool) {
    PADDING_ENABLED.store(on, Ordering::Relaxed);
}

/// `true` if TLS-bucket frame padding is currently enabled.  Surfaced
/// for diagnostic / admin-debug commands.
pub fn padding_enabled() -> bool {
    PADDING_ENABLED.load(Ordering::Relaxed)
}
/// Mobile lifecycle tier:
/// 0 = Foreground (UI active, normal cadence)
/// 1 = Active (background but UI alive — 2× longer keepalive)
/// 2 = LowPower (Doze / iOS BackgroundTask — full multiplier + route-probe paused)
/// Mirrors `veil_proto::MobileBackgroundMode` wire enum byte.
/// Test-only override for [`MLKEM_REKEY_BYTES_THRESHOLD`]; `0` means "use it".
///
/// A global rather than a field for the reason the section below already gives
/// for the mobile signals: `SessionRunner` is built by struct literal in
/// dozens of places, and threading a value through all of them to reach one
/// line is worse than a signal the whole process shares.
///
/// It exists because the threshold is 128 GiB. A test that drives a rekey by
/// CROSSING it has to move 128 GB through memory, and the one that did was
/// flaky for exactly that reason — its writes outran the runner, whose own
/// replies filled the return buffer nobody was draining, until the runner gave
/// up and the next write met a broken pipe. It passed or failed on how the
/// scheduler felt, which is a gate nobody can read.
static MLKEM_REKEY_BYTES_OVERRIDE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The ML-KEM rekey byte threshold this process is running with.
fn mlkem_rekey_bytes_threshold() -> u64 {
    match MLKEM_REKEY_BYTES_OVERRIDE.load(Ordering::Relaxed) {
        0 => MLKEM_REKEY_BYTES_THRESHOLD,
        n => n,
    }
}

/// Set the override. `0` restores [`MLKEM_REKEY_BYTES_THRESHOLD`].
///
/// Tests only, and they must serialise on it: it is process-wide, and every
/// runner started afterwards reads it.
pub fn set_mlkem_rekey_bytes_threshold(bytes: u64) {
    MLKEM_REKEY_BYTES_OVERRIDE.store(bytes, Ordering::Relaxed);
}

/// What [`set_mlkem_rekey_bytes_threshold`] last set, or `0`.
#[must_use]
pub fn mlkem_rekey_bytes_override() -> u64 {
    MLKEM_REKEY_BYTES_OVERRIDE.load(Ordering::Relaxed)
}

static MOBILE_BACKGROUND_TIER: std::sync::LazyLock<tokio::sync::watch::Sender<u8>> =
    std::sync::LazyLock::new(|| tokio::sync::watch::Sender::new(0));
static MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER: AtomicU32 = AtomicU32::new(1);

/// connection-rotation **maximum** lifetime (seconds). `0` means
/// rotation disabled (sessions live indefinitely subject only to
/// idle_timeout). Set from `cfg.transport.rotation.max_lifetime_secs`
/// at runtime startup + reload.
/// Same global-static pattern as the mobile background-mode signals
/// above — avoids threading a new field through 22+ SessionRunner
/// construction sites.
///
/// Paired with [`SESSION_MIN_AGE_SECS`] for range-based sampling.  When
/// rotation is enabled, each session draws a deadline uniformly from
/// the `[min, max]` window — see [`crate::rotation_deadline`] for why
/// a range (not a point with ±10 %) prevents per-fleet rotation-cadence
/// fingerprinting.
static SESSION_MAX_AGE_SECS: AtomicU64 = AtomicU64::new(0);

/// connection-rotation **minimum** lifetime (seconds). Paired with
/// [`SESSION_MAX_AGE_SECS`].  When `0`, the rotation-deadline computer
/// falls back to the legacy `±10 %` jitter around `SESSION_MAX_AGE_SECS`.
/// Set from `cfg.transport.rotation.min_lifetime_secs` at runtime
/// startup + reload.
///
/// Invariant maintained by the setter: if both are non-zero, `min ≤ max`.
static SESSION_MIN_AGE_SECS: AtomicU64 = AtomicU64::new(0);

/// Hard floor on session rotation interval — defends against
/// misconfig / malicious config push that would force rapid
/// reconnect storms. Mirrors the validation rule so even a
/// runtime call bypassing config-validate cannot push below.
pub const MIN_SESSION_MAX_AGE_SECS: u64 = 60;

/// Maximum allowed background multiplier. Mirror of
/// `MobileConfig::MAX_BACKGROUND_KEEPALIVE_MULTIPLIER` — kept here
/// as a hard clamp on the runtime side so even a runtime call
/// bypassing config validation cannot push past the ceiling.
pub const MAX_MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER: u32 = 120;

/// Hardcoded per-tier multiplier for the `Active` tier:
/// background-but-UI-alive sessions get 2× longer keepalive — modest
/// power savings without committing to the more aggressive LowPower
/// stretch (the user can switch back to foreground at any second).
pub const MOBILE_ACTIVE_TIER_MULTIPLIER: u32 = 2;

/// Set the mobile background-mode tier. Values:
/// `0` = Foreground (no scaling)
/// `1` = Active (2× keepalive)
/// `2` = LowPower (full configured multiplier + route-probe pause)
/// Out-of-range values clamp to `2` (most-conservative tier — fail
/// safely toward stretching keepalive rather than tight cadence).
pub fn set_mobile_background_tier(tier: u8) {
    let clamped = tier.min(2);
    MOBILE_BACKGROUND_TIER.send_if_modified(|current| {
        if *current == clamped {
            return false;
        }
        *current = clamped;
        true
    });
}

/// Subscribe to changes in the local mobile lifecycle tier.
pub fn subscribe_mobile_background_tier() -> tokio::sync::watch::Receiver<u8> {
    MOBILE_BACKGROUND_TIER.subscribe()
}

/// Legacy bool API — preserved for admin-command callers.
/// Maps `false` → Foreground (tier 0), `true` → LowPower (tier 2).
/// New code should use [`set_mobile_background_tier`] directly to access
/// the Active middle tier.
pub fn set_mobile_background_mode(enabled: bool) {
    set_mobile_background_tier(if enabled { 2 } else { 0 });
}

/// Set the mobile background-mode keepalive multiplier.
/// Clamps to `[1, MAX_MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER]`.
/// Called from runtime startup / reload with the value from
/// `cfg.mobile.background_keepalive_multiplier`. Used for the
/// LowPower tier; Active tier is hardcoded at
/// `MOBILE_ACTIVE_TIER_MULTIPLIER`.
pub fn set_mobile_background_keepalive_multiplier(multiplier: u32) {
    let clamped = multiplier.clamp(1, MAX_MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER);
    MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER.store(clamped, Ordering::Relaxed);
}

/// Read the current mobile background-mode tier.
/// Exposed for diagnostic snapshots
/// and tests. Production callers use this via `mobile_status_provider.rs`
/// to populate the IPC payload's `background_tier` byte.
pub fn current_mobile_background_tier() -> u8 {
    *MOBILE_BACKGROUND_TIER.borrow()
}

/// Resolved factor to apply to the keepalive interval right now.
/// Returns 1 (no scaling) when the feature is disabled (multiplier=1)
/// or when the tier is Foreground. Otherwise scales per tier:
/// * Active (tier 1) → `MOBILE_ACTIVE_TIER_MULTIPLIER` (= 2)
/// * LowPower (tier 2) → full configured multiplier
pub fn current_mobile_background_keepalive_factor() -> u32 {
    let multiplier = MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER.load(Ordering::Relaxed);
    if multiplier <= 1 {
        // Feature disabled — return 1× regardless of tier so default
        // (non-mobile) deployments never see scaling.
        return 1;
    }
    match current_mobile_background_tier() {
        0 => 1,
        1 => MOBILE_ACTIVE_TIER_MULTIPLIER,
        _ => multiplier,
    }
}

/// Whether the current tier should suppress non-essential background
/// work (route probes, PEX walks, DHT republish). True only on
/// `LowPower` — `Active` keeps maintenance running at stretched
/// keepalive cadence so the routing table stays warm.
pub fn should_suppress_background_maintenance() -> bool {
    current_mobile_background_tier() == 2
}

/// Read the configured background-keepalive multiplier.
/// Exposed for the diagnostic snapshot via `GetMobileStatus` IPC.
pub fn current_mobile_background_keepalive_multiplier() -> u32 {
    MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER.load(Ordering::Relaxed)
}

// ── deferred : outbound-frame batching ──────────────
//
// Cellular radio wakes once per TCP write. When battery is at-or-below
// `[mobile].low_battery_threshold_pct` and `[mobile].outbound_batch_window_ms`
// is set, the session runner defers the priority-queue drain pass while
// the queue head priority is BULK or BACKGROUND, up to `window_ms`
// since the previous flush. INTERACTIVE / REALTIME frames bypass the
// delay: they sit at queue head thanks to WRR ordering, so peek returns
// them and drain proceeds immediately.
//
// Two signals (battery threshold + window) are stored as process-global
// atomics — same pattern as `MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER`
// avoids threading mobile config through 22+ SessionRunner construction
// sites. Default `(threshold = DISABLED_SENTINEL, window = 0)` ⇒
// `current_outbound_batch_window` returns `None` and the runner's
// drain path stays identical to pre-slice baseline.

/// Sentinel for "battery awareness disabled" — mirrors
/// `veil_proto::ipc::MOBILE_LOW_BATTERY_THRESHOLD_DISABLED`.
pub const MOBILE_LOW_BATTERY_THRESHOLD_DISABLED: u8 = 255;

static MOBILE_LOW_BATTERY_THRESHOLD_PCT: AtomicU8 =
    AtomicU8::new(MOBILE_LOW_BATTERY_THRESHOLD_DISABLED);
static MOBILE_OUTBOUND_BATCH_WINDOW_MS: AtomicU32 = AtomicU32::new(0);

/// Mirror of `MobileConfig::MAX_OUTBOUND_BATCH_WINDOW_MS` — defended
/// at the global-signal layer so even a runtime call bypassing config
/// validation cannot stretch coalescing past 1 s (which would risk
/// stalling 1-second-cadence ROUTE_PROBE liveness).
pub const MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS: u32 = 1000;

/// Serialise tests that write the process-wide mobile globals.
///
/// The coalescing knobs are atomics shared by the whole process, so two tests
/// setting them in parallel would read each other's values and fail for a
/// reason that has nothing to do with what they assert.
#[cfg(test)]
pub(crate) fn tests_mobile_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Set the low-battery threshold. `None` disables every
/// battery-aware feature (route-probe throttle, maintenance throttle
/// outbound batching). Called from runtime startup + reload sites
/// alongside the existing `set_mobile_background_keepalive_multiplier`.
pub fn set_mobile_low_battery_threshold_pct(threshold: Option<u8>) {
    let v = threshold.unwrap_or(MOBILE_LOW_BATTERY_THRESHOLD_DISABLED);
    MOBILE_LOW_BATTERY_THRESHOLD_PCT.store(v, Ordering::Relaxed);
}

/// Whether the outbound-batch window applies regardless of battery.
/// Primed from `MobileConfig::outbound_batch_always` at runtime startup.
static MOBILE_OUTBOUND_BATCH_ALWAYS: AtomicBool = AtomicBool::new(false);

/// Set the battery-independent coalescing opt-in.
pub fn set_mobile_outbound_batch_always(always: bool) {
    MOBILE_OUTBOUND_BATCH_ALWAYS.store(always, Ordering::Relaxed);
}

/// Set the outbound-batch window in milliseconds.
/// `0` disables coalescing. Clamped to `MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS`.
pub fn set_mobile_outbound_batch_window_ms(ms: u32) {
    let clamped = ms.min(MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS);
    MOBILE_OUTBOUND_BATCH_WINDOW_MS.store(clamped, Ordering::Relaxed);
}

/// Resolved coalescing window for the given battery reading.
///
/// The window is off unless configured (`!= 0`). Once configured, the battery
/// threshold decides WHEN it applies:
///
/// * threshold configured ⇒ only while the battery is actually low (non-zero
///   and at-or-below it — `0` is the AC sentinel and never throttles). This is
///   the original radio-wake behaviour and is unchanged for configs that set
///   both.
/// * threshold NOT configured ⇒ off. That contract is deliberate and tested;
///   `outbound_batch_always` is the explicit opt-out from it, not this.
///
/// `outbound_batch_always` bypasses the battery question entirely. The window
/// was built as a radio-wake saver, but measurement made it a BYTE saver too.
/// On an idle phone, 23.08, one seed link over 599 s: 521 frames carrying
/// 190 B/s of bodies cost 413 B/s on the wire — **260 bytes of framing and
/// obfs4 padding per frame, roughly twice the payload it wrapped**. Those
/// frames cluster (30% of outbound gaps under 50 ms), so replaying the capture
/// through a 200 ms window merges 39% of them, and a 1 s window 53%. That is
/// worth having on mains power, and nothing about it depends on the battery.
///
/// Interactive frames still bypass entirely — the coalescer only engages when
/// every queued frame is non-interactive, so liveness probes are unaffected.
pub fn current_outbound_batch_window(battery_pct: u8) -> Option<std::time::Duration> {
    let ms = MOBILE_OUTBOUND_BATCH_WINDOW_MS.load(Ordering::Relaxed);
    if ms == 0 {
        return None;
    }
    if !MOBILE_OUTBOUND_BATCH_ALWAYS.load(Ordering::Relaxed) {
        let threshold = MOBILE_LOW_BATTERY_THRESHOLD_PCT.load(Ordering::Relaxed);
        if threshold == MOBILE_LOW_BATTERY_THRESHOLD_DISABLED {
            return None;
        }
        if battery_pct == 0 || battery_pct > threshold {
            return None;
        }
    }
    Some(std::time::Duration::from_millis(ms as u64))
}

/// Set the session-rotation **range** (seconds).  Each new session
/// draws a deadline uniformly from `[min, max]`.  Passing `(0, 0)`
/// disables rotation entirely.  Both values are clamped UP to
/// `MIN_SESSION_MAX_AGE_SECS` if non-zero (mirrors the validation
/// floor — defends against bypassed config push).  If `min > max`
/// after clamping, `min` is clamped down to `max`.
///
/// Called from runtime startup + reload with the resolved range from
/// `cfg.transport.rotation.{min,max}_lifetime_secs` (see
/// [`veil_cfg::TransportRotationConfig::resolved_range`]).
pub fn set_session_rotation_range(min_secs: u64, max_secs: u64) {
    let max_stored = if max_secs == 0 {
        0
    } else {
        max_secs.max(MIN_SESSION_MAX_AGE_SECS)
    };
    let min_stored = if min_secs == 0 {
        0
    } else {
        min_secs
            .max(MIN_SESSION_MAX_AGE_SECS)
            .min(max_stored.max(1))
    };
    // Order matters: store max first so a concurrent reader of
    // `current_session_rotation_range` never observes min > max
    // (it'd then clamp min to max and behave correctly).
    SESSION_MAX_AGE_SECS.store(max_stored, Ordering::Relaxed);
    SESSION_MIN_AGE_SECS.store(min_stored, Ordering::Relaxed);
}

/// Resolved session-rotation maximum interval right now. `0` =
/// rotation disabled.  Most callers want
/// [`current_session_rotation_range`] which returns both bounds.
pub fn current_session_max_age_secs() -> u64 {
    SESSION_MAX_AGE_SECS.load(Ordering::Relaxed)
}

/// **Test-only escape hatch** — set the rotation range without the
/// production-side floor clamp at [`MIN_SESSION_MAX_AGE_SECS`].
/// Integration tests need to exercise the deadline-fires-runner-closes
/// path in seconds, not minutes, but the production setter rightly
/// pushes sub-60 s values UP to defend against misconfig.  This bypass
/// preserves the production setter's invariants (production code does
/// NOT call this), but lets the test suite stage a 1-2 s rotation
/// window and verify the timer actually wakes the runner.
///
/// `#[doc(hidden)]` signals "internal API; not use in production code"
/// without needing the integration-test crate to live alongside `#[cfg(test)]`
/// (integration tests are external crates and can't see cfg-test items).
#[doc(hidden)]
pub fn set_session_rotation_range_unchecked_for_tests(min_secs: u64, max_secs: u64) {
    SESSION_MAX_AGE_SECS.store(max_secs, Ordering::Relaxed);
    SESSION_MIN_AGE_SECS.store(min_secs, Ordering::Relaxed);
}

/// Resolved `(min, max)` rotation range, or `(0, 0)` if disabled.
/// When `min == 0 && max > 0`, callers should treat this as legacy
/// single-value mode (point with ±10 % jitter); when both > 0,
/// callers sample uniformly from the closed interval.
pub fn current_session_rotation_range() -> (u64, u64) {
    let max = SESSION_MAX_AGE_SECS.load(Ordering::Relaxed);
    let min = SESSION_MIN_AGE_SECS.load(Ordering::Relaxed);
    // Defensive: if a concurrent setter writes out-of-order and we
    // see min > max, clamp.  Same reasoning as in `set_…_range`.
    if min > max && max > 0 {
        (max, max)
    } else {
        (min, max)
    }
}

/// randomise the keepalive interval by ±30% so that on-path DPI
/// cannot lock onto a periodic timing pattern. Each period draws a fresh
/// multiplier in `[0.7, 1.3]` uniformly, so the long-run mean equals the
/// configured base interval. A base of zero (keepalive disabled) returns
/// zero unchanged.
pub fn jitter_keepalive_interval(base: std::time::Duration) -> std::time::Duration {
    use rand_core::{OsRng, RngCore};
    if base.is_zero() {
        return base;
    }
    // Draw a u32 for uniform entropy, then map into [0.7, 1.3].
    let r = OsRng.next_u32() as f64 / u32::MAX as f64; // [0.0, 1.0]
    let scale = 0.7 + 0.6 * r; // [0.7, 1.3]
    let ms = (base.as_millis() as f64 * scale).round() as u64;
    std::time::Duration::from_millis(ms.max(1))
}

/// Returns the encrypted wire as a `PooledShared` — backing buffer
/// comes from the global pool and returns there on Drop after the wire
/// writer flushes to the socket. This closes the loop for the largest
/// outbound allocator (chat_node-style 60 KB frames): same buffer
/// recycles across hundreds of frames without touching the system
/// allocator. Callers send the `PooledShared` through `wire_tx`
///
pub fn apply_tx_cipher(
    frame: &[u8],
    cipher: &mut SessionCipher,
) -> Option<veil_bufpool::PooledShared> {
    use veil_crypto::session_cipher::CipherError;
    use veil_proto::header::HEADER_SIZE;
    if frame.len() < HEADER_SIZE {
        // Malformed sub-header frame (cannot decode a header to derive AAD).
        // Unreachable in practice — every frame carries a full header — but
        // guard the slice below. Wrap verbatim through a pool copy.
        return Some(veil_bufpool::pooled_shared_from_vec(frame.to_vec()));
    }
    // cycle-7 M1: a header-only frame (body_len == 0) is STILL sealed when a
    // cipher is present — the empty plaintext is AEAD'd to a 16-byte detached
    // tag (body_len becomes AEAD_OVERHEAD). Previously such frames
    // (Keepalive / KeepaliveAck / Backpressure / RekeyKeptInit / MlKemRekeyAck)
    // went out unauthenticated, so on a plaintext-TCP link an on-path attacker
    // could forge them to manipulate the rekey FSM / mask a dying transport.
    // The seal path below handles a zero-length plaintext slice correctly.
    //
    // WIRE COMPAT (flag-day): empty control frames grow by 16 bytes and a
    // pre-M1 peer's receiver rejects them (it expects no body). Roll out to all
    // nodes together — see `decrypt_frame_body_in_place`.
    let plaintext_body = &frame[HEADER_SIZE..];
    let h = decode_header(frame).ok()?;
    // i: encrypt directly into the pool buffer instead of
    // allocating a fresh `Vec<u8>` via `cipher.seal(...)`. At 15 k frames/sec
    // on a bootstrap that path produced ~900 MiB/sec of small-arena churn —
    // bypassing the bufpool entirely and pinning dirty pages in jemalloc faster
    // than `dirty_decay_ms=1000` could release them. The pool buffer holds
    // `[header | plaintext | tag]`; we encrypt the plaintext slice in-place
    // append the 16-byte detached tag, and patch the header's body_len.
    let plaintext_len = plaintext_body.len();
    let ct_total = plaintext_len + veil_crypto::session_cipher::AEAD_OVERHEAD;
    let mut out_hdr = h;
    out_hdr.body_len = ct_total as u32;
    // AAD is the FINAL header, so it has to be built here — after `body_len`
    // became the ciphertext length. Built from the earlier header it would not
    // match what the receiver computes from the bytes on the wire, and every
    // frame would fail to open (audit V-01).
    let aad = veil_proto::codec::frame_aad(&out_hdr);
    let mut out_pooled = veil_bufpool::global().acquire(HEADER_SIZE + ct_total);
    out_pooled
        .as_vec_mut()
        .extend_from_slice(&encode_header(&out_hdr));
    out_pooled.as_vec_mut().extend_from_slice(plaintext_body);
    // Encrypt the plaintext region of the pool buffer in place; on success
    // obtain the 16-byte tag to append. Bounds: we just wrote exactly
    // `plaintext_len` bytes after the header, so the slice is well-defined.
    let pt_start = HEADER_SIZE;
    let pt_end = HEADER_SIZE + plaintext_len;
    let tag =
        match cipher.seal_in_place_detached(&mut out_pooled.as_vec_mut()[pt_start..pt_end], &aad) {
            Ok(t) => t,
            Err(CipherError::NonceOverflow) => {
                log::error!("session.nonce_overflow: tx nonce counter exhausted — closing session");
                return None;
            }
            Err(_) => return None,
        };
    out_pooled.as_vec_mut().extend_from_slice(&tag);
    Some(out_pooled.into_shared())
}

/// Exact wire length after [`apply_tx_cipher`] seals one plaintext OVL1 frame.
fn encrypted_wire_len(frame_len: usize) -> Option<usize> {
    frame_len.checked_add(veil_crypto::session_cipher::AEAD_OVERHEAD)
}

// ── TLS record size padding ──────────────────────────────────────

/// Target wire sizes for coalesced (real + padding) writes. Chosen to match
/// the common HTTPS bucket sizes seen on the modern web: a single MSS
/// (≈1300 B), a small HTTP/2 page fragment (4 KB), and a TLS max record
/// (16 KB). A TLS 1.3 record of these lengths looks indistinguishable from
/// ordinary browser traffic to on-path DPI.
pub const TLS_BUCKET_SIZES: &[usize] = &[1300, 4096, 16384];

/// Minimum size of a padding frame: header + 1 body byte.
pub fn padding_frame_min_bytes() -> usize {
    veil_proto::header::HEADER_SIZE + 1
}

/// Cover-traffic emission interval (anti-DPI).
///
/// When a session has been silent for this long (no real frames pushed
/// to the priority queue), the runner emits a `SessionMsg::Padding`
/// frame — encrypted, dropped on the receiving side, but visible on the
/// wire as a TLS record of one of the bucket sizes. This breaks
/// "traffic-silence" fingerprinting by an on-path censor that uses
/// quiet periods to detect off-line peers, and stops a censor from
/// learning the user's activity pattern (which DPI can correlate with
/// other side-channels). Random ±25 % jitter on top so the cover-frame
/// cadence isn't itself a fingerprint.
///
/// Picked at 30 s — far below `idle_timeout` (90 s default) so cover
/// frames can't satisfy idle-keepalive accounting and trigger
/// false-positive "session healthy" signals; far above keepalive
/// jitter (~30 s) so cover frames don't compound with keepalive
/// bursts. Tuned for budget Android: 32 B padding × 1 frame / 30 s ×
/// (TLS bucket overhead = 1300 B) ≈ 43 B/s of background traffic per
/// peer, ≈ 300 B/s for a 7-peer mesh — negligible cost on cellular.
pub const COVER_TRAFFIC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Apply ±25 % uniform jitter to the cover-traffic interval so the
/// emission cadence isn't itself a tracer. Returns `Duration::ZERO`
/// when the base is zero (cover disabled).
pub fn jitter_cover_interval(base: std::time::Duration) -> std::time::Duration {
    if base.is_zero() {
        return std::time::Duration::ZERO;
    }
    use rand_core::{OsRng, RngCore};
    // Map the upper 24 bits of a u32 into [-0.25, +0.25] so jitter is
    // uniform. ((raw >> 8) - 2^23) / 2^25 = signed [-0.25, +0.25-ε].
    let raw = OsRng.next_u32();
    let signed = ((raw >> 8) as i64) - (1i64 << 23);
    let frac = signed as f64 / (1u64 << 25) as f64; // [-0.25, +0.25)
    let scaled = (base.as_secs_f64() * (1.0 + frac)).max(0.001);
    std::time::Duration::from_secs_f64(scaled)
}

/// Build an encrypted `SessionMsg::Padding` frame whose total wire length
/// (header + encrypted body + AEAD overhead) equals exactly `target` bytes.
/// Returns `None` when the target is too small to fit a valid padding frame
/// or when encryption fails.
pub fn build_padding_wire(
    target: usize,
    cipher: &mut SessionCipher,
) -> Option<veil_bufpool::PooledShared> {
    use veil_crypto::session_cipher::AEAD_OVERHEAD;
    use veil_proto::header::HEADER_SIZE;
    // Wire layout: HEADER_SIZE plaintext header || ciphertext (= body_len - AEAD_OVERHEAD plaintext + AEAD tag)
    // So plaintext body length = target - HEADER_SIZE - AEAD_OVERHEAD.
    let plaintext_body_len = target
        .checked_sub(HEADER_SIZE)?
        .checked_sub(AEAD_OVERHEAD)?;
    if plaintext_body_len == 0 || plaintext_body_len > u32::MAX as usize {
        return None;
    }
    let mut body = vec![0u8; plaintext_body_len];
    {
        use rand_core::{OsRng, RngCore};
        OsRng.fill_bytes(&mut body);
    }
    let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::Padding as u16);
    hdr.body_len = plaintext_body_len as u32;
    let mut frame = Vec::with_capacity(HEADER_SIZE + plaintext_body_len);
    frame.extend_from_slice(&encode_header(&hdr));
    frame.extend_from_slice(&body);
    apply_tx_cipher(&frame, cipher)
}

/// Pick the smallest bucket size that fits `wire_len` with enough slack for a
/// minimum-size padding frame. Returns `None` when the wire already exceeds
/// the largest bucket (no padding added — send as-is).
pub fn pick_tls_bucket(wire_len: usize) -> Option<usize> {
    let min_pad = padding_frame_min_bytes() + veil_crypto::session_cipher::AEAD_OVERHEAD;
    for &bucket in TLS_BUCKET_SIZES {
        // Either exactly fits (no padding needed) or has room for minimum padding.
        if wire_len == bucket {
            return Some(bucket);
        }
        if wire_len + min_pad <= bucket {
            return Some(bucket);
        }
    }
    None
}

/// Wire length after optional TLS-bucket padding, without advancing the cipher.
fn padded_wire_len(real_wire_len: usize) -> usize {
    if !padding_enabled() {
        return real_wire_len;
    }
    pick_tls_bucket(real_wire_len).unwrap_or(real_wire_len)
}

/// Coalesce a real encrypted wire with a padding frame sized so the combined
/// output equals the next TLS bucket. When `tx_cipher` is absent (pre-session
/// handshake), padding is globally disabled via [`set_padding_enabled`], or no
/// bucket fits, the wire is returned unchanged.
pub fn coalesce_with_padding(real_wire: &[u8], tx_cipher: Option<&mut SessionCipher>) -> Vec<u8> {
    let capacity = if tx_cipher.is_some() {
        padded_wire_len(real_wire.len())
    } else {
        real_wire.len()
    };
    let mut wire = Vec::with_capacity(capacity);
    wire.extend_from_slice(real_wire);
    append_wire_padding(&mut wire, tx_cipher);
    wire
}

fn append_wire_padding(wire: &mut Vec<u8>, tx_cipher: Option<&mut SessionCipher>) {
    if !padding_enabled() {
        return;
    }
    let Some(cipher) = tx_cipher else {
        return;
    };
    let Some(bucket) = pick_tls_bucket(wire.len()) else {
        return;
    };
    if wire.len() == bucket {
        return;
    }
    let pad_target = bucket - wire.len();
    let Some(pad_wire) = build_padding_wire(pad_target, cipher) else {
        return;
    };
    debug_assert_eq!(
        wire.len() + pad_wire.len(),
        bucket,
        "padding size calculation mismatch: real={}, pad={}, bucket={}",
        wire.len(),
        pad_wire.len(),
        bucket,
    );
    wire.extend_from_slice(&pad_wire);
}

impl SessionRunner {
    /// Read OVL1 frames from the stream, dispatch each one, and write
    /// responses back. Also drains the `outbox` — frames queued by the
    /// runtime (e.g. periodic ROUTE_PROBEs) are written directly to the peer.
    /// Returns when the stream is closed or an I/O error occurs.
    pub async fn run(&mut self) {
        // Keep the registry's handshake witness across in-place rekeys.
        let session_owner = self.session_id;
        let mut frame_reader = ordered_reader::Reader::default();
        // WRR priority queue for outgoing frames from the runtime outbox.
        // Weights are configurable via SessionConfig.qos_weights.
        let mut pq = if let Some(m) = &self.metrics {
            PriorityQueue::with_capacity_and_drop_counter(
                self.qos_weights,
                crate::priority_queue::DEFAULT_MAX_DEPTH,
                m.priority_queue_drops_counter(),
            )
        } else {
            PriorityQueue::new(self.qos_weights)
        };
        // Pending RPC responses: request_id → oneshot sender.
        // Bounded to max_pending_responses; entries older than
        // pending_response_ttl are evicted to prevent DoS via fake
        // request_ids.  See `pending_response_table.rs` for the
        // asymmetry between try_recv-drain and select-arm insert paths.
        let mut pending_responses = crate::pending_response_table::PendingResponseTable::new(
            self.max_pending_responses,
            self.pending_response_ttl,
        );

        // Take the outbox channels out of self so they are dropped when run exits
        // (any code path, including early returns). This closes the mpsc receiver
        // immediately after the session loop ends, so SessionTxRegistry::send_to
        // will see TrySendError::Closed instead of silently queuing frames into a
        // dead channel that nobody reads (ghost-session window).
        let mut outbox = self.outbox.take();
        let local_datagram_status = outbox
            .as_ref()
            .and_then(|outbox| outbox.local_datagram_status());
        let relay_status = local_datagram_status
            .as_ref()
            .filter(|_| self.dispatcher.observe_private_relay_pressure());
        let mut rpc_outbox = self.rpc_outbox.take();
        // hot-standby swap inbox, taken out for the same reason.
        let mut swap_rx = self.hot_standby.swap_rx.take();
        // Retain local transport feedback even when the peer cannot receive
        // datagrams. Carrier permission is authenticated independently below.
        // Raw direction keys are required because the ordered
        // session cipher's implicit nonce counter cannot safely be shared with
        // an unordered/lossy transport.
        let datagram_activity =
            Arc::new(crate::datagram_activity::AuthenticatedDatagramActivity::new());
        let mut realtime_receiver_task = None;
        // `None` when the peer did not advertise lane rotation: it keeps the
        // static key, so telling our receiver to move would strand it.
        let mut realtime_rekey_tx: Option<tokio::sync::watch::Sender<Option<RealtimeRekey>>> = None;
        let source_activity = outbox
            .as_ref()
            .map(|outbox| outbox.shared_source_activity())
            .unwrap_or_default();
        let reliable_source = source_activity.reliable_source();
        let offer = self.quic_datagrams.take();
        let peer_realtime_forward_lifetime = offer
            .as_ref()
            .is_some_and(|offer| offer.peer_realtime_forward_lifetime);
        let mut ordered_feedback =
            offer
                .as_ref()
                .and_then(|offer| offer.transport.quic())
                .map(|handle| {
                    local_reliable_admission::LocalReliableAdmission::for_source(
                        handle.clone(),
                        source_activity.clone(),
                    )
                });
        let mut realtime_lane = match (
            offer.filter(|offer| offer.peer_datagrams),
            self.raw_session_keys.as_ref(),
        ) {
            (Some(offer), Some((raw_tx_key, raw_rx_key, session_id))) => {
                let context = RealtimeReceiverContext {
                    peer_id: self.peer_id,
                    dispatcher: self.dispatcher.clone(),
                    logger: self.logger.clone(),
                    metrics: self.metrics.clone(),
                    ban_list: self.ban_list.clone(),
                    violation_tracker: self.violation_tracker.clone(),
                    activity: datagram_activity.clone(),
                };
                let status = outbox
                    .as_ref()
                    .filter(|_| offer.peer_circuit_datagrams)
                    .and_then(|outbox| outbox.local_datagram_status());
                match offer.transport {
                    RealtimeTransportOffer::Quic(handle)
                        if handle.max_size().is_some_and(|size| {
                            size >= if offer.peer_flows {
                                crate::datagram_flows::MIN_FLOW_DATAGRAM_SIZE
                            } else {
                                41
                            }
                        }) =>
                    {
                        let max_datagram_size = handle.max_size().unwrap();
                        let rx = crate::datagram_flows::SessionDatagramRx::new(
                            raw_rx_key,
                            session_id,
                            offer.peer_flows,
                        );
                        let (rekey_tx, rekey_rx) = tokio::sync::watch::channel(None);
                        realtime_rekey_tx = offer.peer_rotates.then_some(rekey_tx);
                        realtime_receiver_task = Some(spawn_realtime_receiver(
                            handle.clone(),
                            rx,
                            rekey_rx,
                            context.clone(),
                            None,
                        ));
                        self.logger.info("session.realtime_datagram.enabled", format!(
                            "peer_id={} transport=quic max_datagram_size={max_datagram_size} opaque_flows={} independent_available={} circuit_datagrams={}",
                            hex_short(&self.peer_id), offer.peer_flows, offer.parallel.is_some() && offer.peer_flows && offer.peer_rotates, offer.peer_circuit_datagrams));
                        Some(RealtimeDatagramLane {
                            pressure_trace: [(0, None); LOCAL_TRACE_SLOTS],
                            recoverable_wait_trace: [None; 3],
                            source_activity: source_activity.clone(),
                            primary_record_expired: 0,
                            local_reliable: Some(
                                local_reliable_admission::LocalReliableAdmission::for_source(
                                    handle.clone(),
                                    source_activity.clone(),
                                ),
                            ),
                            sender: Some(Arc::new(Mutex::new(RealtimeSender::new(
                                handle,
                                crate::datagram_flows::SessionDatagramTx::new(
                                    raw_tx_key,
                                    session_id,
                                    offer.peer_flows,
                                ),
                            )))),
                            peer_rotates: offer.peer_rotates,
                            peer_circuit_datagrams: offer.peer_circuit_datagrams,
                            peer_neutral_forwards: offer.peer_neutral_forwards,
                            parallel: offer
                                .parallel
                                .filter(|_| offer.peer_flows && offer.peer_rotates)
                                .map(|parallel| {
                                    ParallelChannels::Quic(Box::new(
                                        parallel_lanes::ParallelSession::new(
                                            parallel,
                                            raw_tx_key,
                                            raw_rx_key,
                                            *session_id,
                                            context,
                                            status,
                                        )
                                        .with_source_activity(source_activity.clone()),
                                    ))
                                }),
                        })
                    }
                    RealtimeTransportOffer::Ordered(parallel)
                        if offer.peer_flows && offer.peer_rotates =>
                    {
                        self.logger.info("session.realtime_datagram.enabled", format!(
                            "peer_id={} transport=ordered max_datagram_size={} opaque_flows=true independent_available=true circuit_datagrams={}",
                            hex_short(&self.peer_id), veil_transport::ordered_records::MAX_RECORD_BYTES, offer.peer_circuit_datagrams));
                        Some(RealtimeDatagramLane {
                            pressure_trace: [(0, None); LOCAL_TRACE_SLOTS],
                            recoverable_wait_trace: [None; 3],
                            source_activity: source_activity.clone(),
                            primary_record_expired: 0,
                            local_reliable: None,
                            sender: None,
                            peer_rotates: true,
                            peer_circuit_datagrams: offer.peer_circuit_datagrams,
                            peer_neutral_forwards: offer.peer_neutral_forwards,
                            parallel: Some(ParallelChannels::Ordered(Box::new(
                                ordered_lanes::OrderedSession::new(
                                    parallel,
                                    raw_tx_key,
                                    raw_rx_key,
                                    *session_id,
                                    context,
                                    status,
                                ),
                            ))),
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        };

        // The presence or absence of a local source lease is now known.
        if let Some(status) = &local_datagram_status {
            status.set_runner_starting(false);
        }

        if realtime_lane
            .as_ref()
            .and_then(|lane| lane.parallel.as_ref())
            .and_then(ParallelChannels::reliable)
            .is_some()
        {
            self.logger.info(
                "session.reliable_child.offered",
                format!(
                    "peer_id={} independent_available=true",
                    hex_short(&self.peer_id)
                ),
            );
        }

        let reliable_enabled = realtime_lane
            .as_ref()
            .and_then(|lane| lane.parallel.as_ref())
            .is_some_and(|parallel| {
                parallel.reliable().is_some() || parallel.has_auxiliary_app_streams()
            });
        let mut retained_children_after_swap = false;
        let mut reliable_streams = reliable_streams::ReliableStreams::new(
            reliable_enabled,
            self.dispatcher.clone(),
            self.peer_id,
        )
        .with_delivery(
            realtime_lane
                .as_ref()
                .and_then(|lane| lane.parallel.as_ref())
                .is_some_and(ParallelChannels::reliable_delivery),
        )
        .with_direct_app(
            realtime_lane
                .as_ref()
                .and_then(|lane| lane.parallel.as_ref())
                .is_some_and(ParallelChannels::reliable_direct_app),
        );
        let mut reliable_replies = reliable_streams::Replies::new();
        let mut auxiliary_apps = auxiliary_app_streams::AuxiliaryAppStreams::default();

        // Publish this runner's generic readiness and separately its negotiated
        // neutral Forward support. QUIC alone cannot carry a newer neutral
        // frame to a legacy decoder. No remote class is exposed.
        let mut _datagram_transport_lease = realtime_lane.as_ref().and_then(|lane| {
            outbox.as_ref().and_then(|outbox| {
                outbox.activate_datagram_transport_with_neutral_forwards(lane.peer_neutral_forwards)
            })
        });

        // ── b: reader/writer split ─────────────────────────────────
        // Architectural fix for the symmetric `write_all` deadlock (testnet
        // Instead of one task that interleaves reads and
        // writes on `self.stream` (which can park in `write_all` while
        // peer's recv buffer is full → kernel buffers fill on both sides
        // → cross-host deadlock), we split the stream and run the WRITE
        // half in a dedicated task fed by a bounded channel. The main
        // loop owns only the READ half and the channel sender — it
        // CANNOT block on a slow writer because `try_send` is sync.
        //
        // On hot-standby swap (`NextInput::SwapStream`) we drop the
        // current `wire_tx` (writer task exits when channel closes)
        // await the JoinHandle, then split + spawn anew with the
        // replacement transport.
        let stream = std::mem::replace(&mut self.stream, broken_stream_sentinel());
        let (mut read_half, write_half) = tokio::io::split(stream);
        let (mut wire_tx, wire_rx) = mpsc::channel::<WireBlob>(WIRE_CHANNEL_CAPACITY);
        let mut writer_source = outbox.as_ref().map(|outbox| {
            local_primary_write::PrimaryWriteState::new(outbox.shared_source_activity())
        });
        let mut writer_handle = OwnedWriter(tokio::spawn(writer_task(
            write_half,
            wire_rx,
            realtime_lane.as_ref().and_then(|lane| {
                lane.local_reliable
                    .as_ref()
                    .map(|feedback| feedback.writer_admission())
            }),
            WriterFeedback {
                source: writer_source.clone(),
                relay_status: relay_status.cloned(),
            },
            self.metrics.clone(),
            Arc::clone(&self.logger),
            hex_short(&self.peer_id),
        )));
        // stage (c): consecutive-error counter for
        // on_primary_write_error. Not reset on successful write — a
        // half-dead primary may flap between OK and err, and we want the
        // trigger to fire on cumulative failure within the session's life.
        // Slice 29: counter + threshold compare encapsulated in
        // `WriteErrorTracker`.  Threshold pulled from hot-standby config
        // — zero disables auto-trigger (default for sessions without a
        // hot-standby setup).
        let mut write_error_count = crate::write_error_tracker::WriteErrorTracker::new(
            self.hot_standby.auto_trigger_after_write_errors,
        );
        // OnceTrigger fires once per stall event — caller resets it
        // on any incoming frame so a subsequent stall can re-fire.
        let mut stall_trigger = crate::once_trigger::OnceTrigger::new();
        // Ledger of the OLDEST unacked outgoing Keepalive timestamp.
        // Armed when we send a Keepalive and no prior probe is pending;
        // cleared on incoming KeepaliveAck.  If
        // `now - oldest >= keepalive_probe_timeout` AND no ack has
        // arrived, the TX leg of the primary is considered broken and
        // we fire the hot-standby trigger.  Distinct from rx_stall:
        // rx_stall is masked by the peer's own keepalives flowing IN
        // while our keepalives fail to go OUT (Windows Firewall
        // half-block scenario).  `try_arm` preserves the oldest-armed
        // invariant — a keepalive sent while a probe is already in
        // flight does NOT advance the timestamp.
        let mut pending_keepalive_probe = crate::keepalive_emit::PendingKeepaliveProbe::new();
        let mut keepalive_probe_trigger = crate::once_trigger::OnceTrigger::new();
        // Per-episode warm-probe swap-attempt counter (M5 re-eval). Counts
        // warm-probe spawns since the FIRST keepalive-probe-timeout fire of the
        // current zombie episode. Reset to 0 on inbound KeepaliveAck (TX
        // confirmed) and on a completed SwapStream (TX re-established).
        let mut keepalive_swap_attempts: u32 = 0u32;
        let mut keepalive_last_probe_spawned = false;
        // Timeout = 1 × keepalive_interval. A healthy peer acks within
        // < 1 s on a LAN, so waiting one full interval for the ack is
        // already generous. Initial c.2.2 shipped with 2 ×
        // interval, but two-host Windows validation on a LAN showed
        // station's TCP giving up the RST at ~25-30s after the firewall
        // block, which beat the 2 × 10s = 20s probe by a few seconds
        // — we want the probe to fire EARLIER than the OS's TCP close
        // so HandoffInit can still travel on the live primary.
        //
        // Mobility slice: this is the BASE value. Every evaluation site
        // asks `timers.effective_keepalive_probe_timeout(base, now)` so
        // a session actively carrying realtime media detects a black-
        // holed path on the accelerated (≈5 s) deadline instead.
        let keepalive_probe_timeout = self.keepalive_interval;

        // ── Backpressure state ────────────────────────────────────
        // When the peer exceeds its rate limit, we send a Backpressure
        // control frame so the peer marks us as congested and
        // redistributes traffic.  Rate-limit drops NEVER escalate to
        // violations — a relay peer can't reduce forwarded traffic, so
        // banning it would worsen the situation.
        const BP_SIGNAL_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(1);
        let mut bp_signal = crate::backpressure_signal::BackpressureSignal::new(BP_SIGNAL_COOLDOWN);

        // ── session alias registration ────────────────────────────
        // AliasGuard unregisters both aliases when run exits via any
        // path (early return, panic, normal exit).
        let _alias_guard = self.register_session_aliases_with_drop_guard();

        // ── send SESSION_TICKET immediately after session attaches ─────
        if self
            .send_pending_session_ticket(&wire_tx, &mut write_error_count)
            .is_err()
        {
            Self::stop_writer(wire_tx, &mut writer_handle).await;
            return;
        }

        // ── Rekey state ───────────────────────────────────────────────────────
        let mut rekey = crate::rekey_context::RekeyContext::new(
            self.rekey.bytes_threshold,
            self.rekey.time_threshold_secs,
        );
        // hardening: after responder switches to NEW
        // rx_cipher on rekey, the OLD cipher must be retained briefly
        // so in-flight initiator frames sent BEFORE the initiator
        // received the RekeyAck (and thus still encrypted with OLD tx)
        // can be decrypted via fallback. Without this, the cluster
        // experiences a transient AEAD-failure storm at every rekey
        // (~21 rekeys per session at 18 MiB/s sustained traffic).
        // See TASKS.md incident note.
        //
        // (fix): grace is **time-based** rather
        // than frame-count-based. Frame-count grace exhausted faster
        // than RTT covers RekeyAck arrival under chat-node load —
        // 256 frames @ ~80-100 fps = ~3 s of cover, but cross-country
        // VPS RTT can spike past that during busy hours, leading to
        // sporadic decrypt-failure session teardowns (incident note
        // 30 s window adapts naturally to traffic rate
        // (high or idle) and comfortably covers any realistic
        // RekeyInit→RekeyAck round-trip. Memory cost: one extra
        // SessionCipher per session for ≤ 30 s — negligible.
        // keep a small ring of previous rx
        // ciphers so back-to-back rekeys (gen-N-1 already in grace
        // when gen-N rekey starts) do not orphan in-flight frames
        // encrypted with gen-N-2 and trigger a session-teardown
        // decrypt-failure storm.  `RekeyRxGraceBuffer` is a FIFO ring
        // with TTL prune + cap-evict + newest-first try-open.
        const REKEY_RX_PREV_CAP: usize = 16;
        const REKEY_RX_GRACE_DURATION: std::time::Duration = std::time::Duration::from_secs(30);
        let mut rx_cipher_prev = crate::rekey_rx_grace_buffer::RekeyRxGraceBuffer::new(
            REKEY_RX_PREV_CAP,
            REKEY_RX_GRACE_DURATION,
        );

        // ── ML-KEM rekey state ─────────────────────────────────────
        let mut mlkem_rekey = crate::mlkem_rekey_context::MlKemRekeyContext::new(
            mlkem_rekey_bytes_threshold(),
            MLKEM_REKEY_TIME_THRESHOLD_SECS,
        );

        // ── keepalive / idle-timeout state ───────────────────────────
        let keepalive_interval = self.keepalive_interval;
        let idle_timeout = self.idle_timeout;
        let keepalive_enabled = !keepalive_interval.is_zero();
        let idle_enabled = idle_timeout > std::time::Duration::ZERO;
        // rotation deadline is checked in the Timer arm
        // so timer must fire even when keepalive + idle_timeout are
        // both disabled (rare but happens in test fixtures + relay-
        // only configs). Without this, a keepalive-disabled session
        // with rotation configured would never rotate.
        // Note: session_rotation is computed below; we don't have it yet here
        // so re-read the global directly for the timer-enabled flag.
        let rotation_enabled = current_session_max_age_secs() > 0;
        // Cover-traffic only kicks in when keepalive is also enabled — a
        // keepalive-disabled session is short-lived and doesn't need
        // anti-DPI cover. Tied to `tx_cipher.is_some`: the padding
        // frame must be encrypted, so we cannot emit cover
        // before the handshake completes.
        let cover_enabled = keepalive_enabled;
        let timer_enabled = keepalive_enabled || idle_enabled || rotation_enabled || cover_enabled;
        // SessionTimers' read-only `last_rx` accessor enforces the
        // gate-Test-5 invariant: only `note_frame_received` /
        // `note_swap` can advance the ticker. See `timers.rs` doc.
        let mut timers = crate::timers::SessionTimers::new(keepalive_interval, idle_timeout);
        let cover_only_during_silence = self.dispatcher.cover_only_during_silence(&self.peer_id);

        // ── + 483.1: battery + background-factor adjusted keepalive ──
        const BATTERY_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
        let mut battery_keepalive =
            crate::battery_adjusted_keepalive::BatteryAdjustedKeepalive::new(
                self.mobile.base_keepalive_interval,
                self.mobile.battery_keepalive_scale_low as f64,
                self.mobile.battery_keepalive_scale_medium as f64,
                self.mobile.battery_threshold_low,
                self.mobile.battery_threshold_medium,
                BATTERY_CHECK_INTERVAL,
            );

        // deferred : outbound-batch coalescer holds the timestamp of
        // the last priority-queue drain pass + provides the "should
        // this drain be deferred?" check.  Slice 30 (architecture
        // backlog): logic encapsulated in
        // `crate::outbound_batch_coalescer::OutboundBatchCoalescer`.
        let mut outbound_coalescer = crate::outbound_batch_coalescer::OutboundBatchCoalescer::new(
            tokio::time::Instant::now(),
        );
        // Debug-only stopwatch for REALTIME frames waiting behind bytes that
        // have already crossed from the priority queue into the FIFO writer
        // channel. Keeping it here (rather than stamping frames on wire)
        // preserves the protocol and payload privacy while measuring the exact
        // scheduler boundary implicated by relay-video pauses.
        let mut realtime_writer_blocked_since: Option<std::time::Instant> = None;
        let mut independent_fifo_logged: Option<std::time::Instant> = None;
        let mut datagram_canonical_trace = (0u64, 0u64, 0u64, None::<std::time::Instant>);
        let mut datagram_boundary_trace = (0u64, None::<std::time::Instant>);
        let mut source_reliable_pressure_logged: Option<std::time::Instant> = None;
        let mut ingress_trace = crate::rt_trace::IngressTrace::default();
        let mut source_reliable_admitted_logged: Option<std::time::Instant> = None;
        let mut auxiliary_logged = [false; 3];
        let mut reliable_snapshot_logged: Option<std::time::Instant> = None;
        let mut ordered_primary_pressure_logged: Option<std::time::Instant> = None;
        let mut first_ordered_primary_admitted_logged = false;

        // connection-rotation deadline. Computed once
        // at session start from the global SESSION_MAX_AGE_SECS
        // (set from config); when reached, session closes
        // gracefully and the outbound connector reconnects (fresh
        // TCP+TLS handshake with the same Chrome ClientHello
        // fingerprint). Defeats the long-lived-connection DPI
        // signature that distinguishes veil-style sessions
        // from normal HTTPS browsing patterns.
        //
        // Per-session jitter (±10%) so a fleet of nodes doesn't
        // all rotate at the same wall-clock instant — would
        // produce a synchronized spike that's itself a
        // fingerprint. Jitter is computed once per session
        // (not per timer tick) so rotation cadence stays
        // predictable for a single session, just unpredictable
        // across the fleet.
        let mut session_rotation =
            crate::rotation_deadline::SessionRotationDeadline::compute(tokio::time::Instant::now());

        loop {
            // Partial ordered reads retain their cursor while outbox,
            // timer and independent-source work continues through this loop.
            let incoming_frame;
            loop {
                if let Some((progress, header)) = frame_reader.take_progress() {
                    timers.note_rx_activity(progress);
                    stall_trigger.clear();
                    if let Some((family, msg)) = header
                        && !is_liveness_frame(family, msg)
                    {
                        // Real body progress must keep an otherwise healthy
                        // large transfer alive while the scheduler continues.
                        timers.note_frame_received(progress);
                        if family == FrameFamily::App as u8 && msg == AppMsg::AppRtData as u16 {
                            timers.note_realtime_activity(progress);
                        }
                    }
                }
                let ingress_started = crate::rt_trace::stage_start();
                // Outbox drain returns `ControlFlow::Break` if the Sender
                // was dropped — that means run must exit.
                if let Some(ref mut outbox) = outbox
                    && let std::ops::ControlFlow::Break(()) =
                        self.drain_outbox_into_pq(outbox, &mut pq, &mut timers, &mut ingress_trace)
                {
                    if outbox.explicitly_retired() {
                        // Network-change/operator retirement means the old
                        // transport must go now. A blocked write must not add
                        // the normal drain grace before reconnect can proceed.
                        // Plain owner replacement keeps its graceful drain.
                        writer_handle.0.abort();
                    }
                    Self::stop_writer(wire_tx, &mut writer_handle).await;
                    return;
                }
                if let Some(ref mut rpc_outbox) = rpc_outbox {
                    self.drain_rpc_outbox_into_pq(rpc_outbox, &mut pq, &mut pending_responses);
                }
                datagram_activity.apply(&mut timers);
                crate::rt_trace::finish_stage(
                    ingress_started,
                    &self.logger,
                    &self.peer_id,
                    "ingress_drain",
                    pq.len(),
                );
                let maintenance_started = crate::rt_trace::stage_start();
                // ── keepalive / idle timeout checks ──────────────────
                if timer_enabled {
                    let now = tokio::time::Instant::now();
                    // Check idle timeout (when enabled).
                    if timers.idle_timeout_elapsed(now) {
                        self.logger.warn(
                            "session.idle_timeout",
                            format!("peer_id={}", hex_short(&self.peer_id)),
                        );
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                    // Hard liveness-ceiling backstop (M5 zombie reaper). When a
                    // keepalive-probe timeout fires the hot-standby trigger but the
                    // warm probe can't recover a vanished NAT'd peer, the probe's
                    // `note_swap` keeps refreshing `last_rx` so `idle_timeout` above
                    // never fires; the outbox rx stays alive
                    // (`SessionTxRegistry::has_session` ⇒ true) and EVERY reconnect
                    // from that peer is deduped (the observed 3000+/peer storm).
                    // The ceiling considers real peer data and responses to our
                    // own probes. Swaps and one-way keepalives alone cannot
                    // prevent the teardown that releases the tx for reconnect.
                    if timers.liveness_ceiling_elapsed(now) {
                        self.logger.warn(
                            "session.liveness_ceiling",
                            format!(
                                "peer_id={} — no peer data or probe reply past the liveness ceiling; \
                                 reaping zombie session to release its tx",
                                hex_short(&self.peer_id),
                            ),
                        );
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                    // stage (c.2): proactive rx-stall trigger.
                    // Fire when rx has been silent for 2/3 of idle_timeout —
                    // the configured idle window gives us the deadline
                    // budget; at 2/3 of it we still have 1/3 · idle_timeout
                    // left for the warm probe to complete its handshake
                    // before legacy close kicks in.
                    //
                    // Gated on `idle_enabled` alone — if the operator
                    // configured an idle timeout, they've agreed that
                    // silence past that point is degradation.
                    if timers.rx_stall_elapsed(now) && stall_trigger.try_fire() {
                        self.on_primary_rx_stall();
                    }
                    // Opportunistic grace-ring prune (audit batch 2026-05-21
                    // Phase E17): RekeyRxGraceBuffer::prune_expired runs
                    // only on decrypt attempts.  On a stuck rekey + silent
                    // peer (no inbound frames), old rx ciphers sit in the
                    // buffer for the full 30 s grace window unused.
                    // Cover-due tick fires every cover-interval (~30 s), so
                    // this is essentially "prune once per cover cycle" —
                    // zero hot-path cost, bounds worst-case retention.
                    rx_cipher_prev.prune_expired(now);

                    // Cover-traffic emission (anti-DPI): SessionMsg::Padding
                    // frame when the line has been silent for cover-interval.
                    if self.crypto.tx_cipher.is_some() && timers.cover_due_and_reschedule(now) {
                        pq.push(
                            veil_proto::priority::BACKGROUND,
                            crate::cover_traffic::build_cover_frame(),
                        );
                    }
                    // Enqueue a keepalive if the interval has elapsed.
                    // `PendingKeepaliveProbe::try_arm` preserves the
                    // oldest-armed timestamp on subsequent calls.
                    let keepalive_tick = timers.keepalive_due_and_reschedule(now);
                    if keepalive_tick {
                        let was_pending_set = crate::keepalive_emit::enqueue_probe(
                            &mut pq,
                            &mut pending_keepalive_probe,
                            now,
                        );
                        // Debug-level so production logs aren't spammed
                        // with a pair of lines per keepalive cycle. The
                        // user-visible signal is `trigger_raised
                        // reason=keepalive_probe_timeout` which fires
                        // only when something is actually wrong.
                        self.logger.debug(
                            "session.keepalive.sent",
                            format!(
                                "peer_id={} pending_was_set={}",
                                hex_short(&self.peer_id),
                                was_pending_set
                            ),
                        );
                    }
                    // stage (c.2.2): keepalive-probe timeout
                    // fires the hot-standby trigger when our keepalives
                    // have been going unacked for long enough to
                    // conclude the TX leg is broken.
                    //
                    // Audit batch 2026-05-24 (M5): when no warm-probe
                    // can be spawned (no controller, no `alt_uri`,
                    // flap-damped, …) the session is zombie-alive — TCP
                    // read loop keeps parking on `read_u8` (no EOF
                    // until OS keepalive ~11 min default), `outbox` rx
                    // stays alive so `SessionTxRegistry::has_session`
                    // reports `true`, and `outbound_connector` skips
                    // reconnect.  Symmetric-direction dedup (Phase E20)
                    // means the peer can't recover us either: its
                    // outbound is policy-rejected.  Net: permanent split
                    // until daemon restart (testnet node3 was stuck like
                    // this for 4h56m; first M5 fix gated on `controller.
                    // is_none()` alone and regressed within 30 min because
                    // testnet hot-standby IS wired but without an `alt_uri`).
                    // Fix: tear down whenever the trigger fires and the
                    // controller couldn't spawn a warm probe — that's
                    // the signal that no failover is available, and
                    // letting the session zombie indefinitely is strictly
                    // worse than forcing a fresh reconnect.
                    // Stage A: FIRST probe-timeout fire of the episode — arm the
                    // trigger, attempt the first warm-probe spawn, count it. Do
                    // NOT return here (re-eval below decides reap).
                    //
                    // Mobility slice: the probe deadline is evaluated through
                    // the realtime-aware effective value — an active media
                    // flow tightens it to ~5 s so a black-holed direct
                    // session is detected in seconds, not minutes.
                    let probe_timeout_now =
                        timers.effective_keepalive_probe_timeout(keepalive_probe_timeout, now);
                    let probe_fired_now = keepalive_enabled
                        && !keepalive_probe_trigger.has_fired()
                        && probe_timeout_now > std::time::Duration::ZERO
                        && pending_keepalive_probe
                            .oldest()
                            .is_some_and(|t| now.duration_since(t) >= probe_timeout_now)
                        && keepalive_probe_trigger.try_fire();
                    if probe_fired_now {
                        let spawned = self.fire_hot_standby_trigger("keepalive_probe_timeout");
                        keepalive_last_probe_spawned = spawned;
                        keepalive_swap_attempts = keepalive_swap_attempts.saturating_add(1);
                        self.logger.info(
                            "session.keepalive.probe_fired",
                            format!(
                                "peer_id={} warm_probe_spawned={spawned} attempt={keepalive_swap_attempts}",
                                hex_short(&self.peer_id),
                            ),
                        );
                    }
                    // Stage B: stale teardown is re-evaluated on loop progress,
                    // but retrying a warm probe requires a NEW keepalive tick.
                    // Genuine RX still protects a live peer even with missing
                    // ACKs; the two-attempt budget bounds trigger calls as well
                    // as failover. No-failover peers can be reaped immediately,
                    // without an extra base keepalive interval of delay.
                    if keepalive_enabled
                        && keepalive_probe_trigger.has_fired()
                        && probe_timeout_now > std::time::Duration::ZERO
                        && let Some(t) = pending_keepalive_probe.oldest()
                    {
                        let probe_age = now.duration_since(t);
                        if probe_age >= probe_timeout_now {
                            if keepalive_tick
                                && !probe_fired_now
                                && keepalive_swap_attempts < KEEPALIVE_SWAP_ATTEMPT_CEILING
                            {
                                keepalive_swap_attempts += 1;
                                keepalive_last_probe_spawned =
                                    self.fire_hot_standby_trigger("keepalive_probe_timeout");
                            }
                            let genuine_age = timers.genuine_rx_age(now);
                            if should_reeval_teardown(
                                probe_age,
                                probe_timeout_now,
                                keepalive_swap_attempts,
                                KEEPALIVE_SWAP_ATTEMPT_CEILING,
                                genuine_age,
                                keepalive_last_probe_spawned,
                            ) {
                                self.logger.info(
                                    "session.keepalive.timeout_close",
                                    format!(
                                        "peer_id={} — probe unacked {}ms, genuine_rx (data) stale {}ms, swap_attempts={} (ceiling {}); reaping zombie",
                                        hex_short(&self.peer_id),
                                        probe_age.as_millis(),
                                        genuine_age.as_millis(),
                                        keepalive_swap_attempts,
                                        KEEPALIVE_SWAP_ATTEMPT_CEILING,
                                    ),
                                );
                                // TX is already declared unusable, genuine RX
                                // is stale and no recovery remains. Draining
                                // this writer only delays the connector by its
                                // five-second graceful-stop budget. Cancel the
                                // owned writer and still join its teardown;
                                // ordinary/idle shutdown keeps the drain grace.
                                writer_handle.0.abort();
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        }
                    }
                }
                // A local receive-only producer can prepare its generic child
                // without sending large fixed-size probe cells while TLS warms.
                if let Some(status) = &local_datagram_status
                    && let Some(parallel) = realtime_lane
                        .as_mut()
                        .and_then(|lane| lane.parallel.as_mut())
                {
                    let pending = status.pending();
                    for (index, lane) in crate::local_datagram_status::LOCAL_SOURCE_PRIORITIES
                        .into_iter()
                        .enumerate()
                    {
                        let mask = 1 << index;
                        if pending & mask != 0 {
                            parallel.prepare(lane);
                        }
                    }
                }
                // Rekey-threshold checks — both no-op unless a fresh
                // rekey is needed (X25519 cipher rotation +
                // nonce-watermark, PQ E2E key rotation respectively).
                self.maybe_initiate_x25519_rekey(&mut rekey, &mut pq);
                self.maybe_initiate_mlkem_rekey(&mut mlkem_rekey, &mut pq);
                crate::rt_trace::finish_stage(
                    maintenance_started,
                    &self.logger,
                    &self.peer_id,
                    "maintenance",
                    pq.len(),
                );
                let datagram_started = crate::rt_trace::stage_start();
                // ── Step 2: flush priority queue to the wire ─────────────────
                // Preserve ordinary WRR/FIFO first. If a reliable head blocks
                // it, independently transported local sources may progress in
                // their own round. Relayed cells never use that local bypass.
                let mut source_pressure_retry: Option<std::time::Instant> = None;
                // Snapshot the last reliable-child refusal in this turn only.
                // A retry timer alone cannot distinguish a full child from
                // canonical-writer or other admission pressure. No work is
                // removed and no transport/cipher ownership changes here.
                let mut reliable_child_pressure = None;
                let mut datagram_waiting = [false; LOCAL_TRACE_SLOTS];
                let mut datagram_drained = 0usize;
                let mut disable_realtime_sender = false;
                if let Some(lane) = realtime_lane.as_mut() {
                    if let Some(feedback) = lane.local_reliable.as_mut() {
                        feedback.expire(std::time::Instant::now());
                    }
                    for _ in 0..PQ_DRAIN_FRAMES_PER_PASS {
                        let supported = |frame: &[u8]| {
                            datagram_lane_supports_frame(
                                frame,
                                lane.peer_circuit_datagrams,
                                lane.peer_neutral_forwards,
                            )
                        };
                        let signaling_wait = lane
                            .source_activity
                            .signaling_wait(std::time::Instant::now());
                        if let Some(retry) = signaling_wait {
                            source_pressure_retry =
                                Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                        }
                        let Some(mut envelope) = pq
                            .pop_admitted_envelope(|priority, frame, _, _| {
                                if (datagram_waiting
                                    .get(priority as usize)
                                    .copied()
                                    .unwrap_or(false)
                                    && supported(frame))
                                    || (priority == crate::LOCAL_SIGNALING_LANE
                                        && signaling_wait.is_some())
                                {
                                    crate::priority_queue::HeadAdmission::DeferSource
                                } else if supported(frame) {
                                    crate::priority_queue::HeadAdmission::Allow
                                } else {
                                    crate::priority_queue::HeadAdmission::FlushBatch
                                }
                            })
                            .or_else(|| {
                                pq.pop_local_datagram_lane_if(|priority, frame| {
                                    !datagram_waiting
                                        .get(priority as usize)
                                        .copied()
                                        .unwrap_or(false)
                                        && (priority != crate::LOCAL_SIGNALING_LANE
                                            || signaling_wait.is_none())
                                        && supported(frame)
                                })
                            })
                        else {
                            break;
                        };
                        if !envelope.prepare_forward_for_peer(
                            std::time::Instant::now(),
                            peer_realtime_forward_lifetime,
                        ) {
                            datagram_drained += 1;
                            continue;
                        }
                        let (outgoing_priority, ref outgoing) = envelope.frame;
                        let recoverable_data = outgoing_priority
                            == veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
                            && envelope.carrier.is_none()
                            && envelope.reliable_credit.is_some();
                        if local_datagram_expiry(&envelope)
                            .is_some_and(|deadline| deadline <= std::time::Instant::now())
                        {
                            crate::local_lossy_trace::cell(
                                "queue_expired",
                                outgoing_priority,
                                outgoing,
                            );
                            datagram_drained += 1;
                            continue;
                        }
                        // An installed circuit owns a local flow independently
                        // of its learned reverse transport. Prefer its ready
                        // child before reusing that return pipe, which may have
                        // been shared by several legacy/cold circuits.
                        let preferred_sender = envelope
                            .carrier
                            .as_ref()
                            .and_then(|w| w.upgrade())
                            .filter(|carrier| carrier.local_circuit_flow().is_some())
                            .and_then(|_| {
                                let (_, body, kind) = decode_realtime_lane_frame(outgoing)?;
                                lane.select_sender(
                                    outgoing_priority,
                                    outgoing,
                                    body,
                                    kind,
                                    envelope.carrier.as_ref(),
                                )
                                .filter(|(_, independent)| *independent)
                            });
                        if preferred_sender.is_none()
                            && let Some(carrier) = envelope
                                .carrier
                                .as_ref()
                                .and_then(|carrier| carrier.upgrade())
                        {
                            use veil_anonymity::circuit_carrier::CarrierSend;
                            let result =
                                carrier.try_send(&self.peer_id, outgoing, &mut |wire_bytes| {
                                    if !self.dispatcher.allow_outbound_bandwidth(wire_bytes) {
                                        return false;
                                    }
                                    crate::frame_diag::note_chunk_frame_at(
                                        "transport_selected",
                                        Some(&self.local_node_id),
                                        outgoing,
                                    );
                                    self.dispatcher.capture_outbound(self.peer_id, outgoing);
                                    true
                                });
                            match result {
                                CarrierSend::Sent { wire_bytes }
                                | CarrierSend::Dropped { wire_bytes } => {
                                    if wire_bytes > 0 {
                                        if let Some(m) = &self.metrics {
                                            m.add_transport_bytes_tx(wire_bytes);
                                        }
                                        rekey.record_bytes(wire_bytes);
                                        mlkem_rekey.record_bytes(wire_bytes);
                                    }
                                    datagram_drained += 1;
                                    continue;
                                }
                                CarrierSend::Unavailable => {}
                            }
                        }
                        let (_, body, lane_kind) = decode_realtime_lane_frame(outgoing)
                            .expect("realtime queue predicate accepted this frame");
                        let independent_source = lane.requires_independent_source(
                            outgoing_priority,
                            envelope.carrier.as_ref(),
                        );
                        let Some((sender, using_parallel)) = preferred_sender.or_else(|| {
                            lane.select_sender(
                                outgoing_priority,
                                outgoing,
                                body,
                                lane_kind,
                                envelope.carrier.as_ref(),
                            )
                        }) else {
                            if independent_source {
                                if recoverable_data {
                                    lane.trace_recoverable_wait(
                                        &self.logger,
                                        &self.peer_id,
                                        0,
                                        envelope.queued_at,
                                        None,
                                    );
                                    defer_local_datagram(
                                        &mut pq,
                                        envelope,
                                        &mut datagram_waiting
                                            [veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE as usize],
                                        &mut source_pressure_retry,
                                    );
                                    continue;
                                }
                                // Discard while the agreed child is unavailable;
                                // the next fresh packet may use a ready child.
                                crate::local_lossy_trace::cell(
                                    "child_unavailable",
                                    outgoing_priority,
                                    outgoing,
                                );
                                lane.trace_source_pressure(
                                    &self.logger,
                                    &self.peer_id,
                                    outgoing_priority,
                                );
                                datagram_drained += 1;
                                continue;
                            }
                            // Legacy and neutral compatibility traffic keeps
                            // ordinary ordered delivery when no sender is ready.
                            pq.restore_lossy_envelope(envelope);
                            break;
                        };
                        let signaling_source = lane.source_activity.clone();
                        let mut sender_state = lock!(sender);
                        if using_parallel
                            && envelope.carrier.is_none()
                            && crate::local_datagram_status::LOCAL_DATAGRAM_PRIORITIES
                                .contains(&outgoing_priority)
                            && let Some(quic) = sender_state.handle.quic()
                            && !lane.source_activity.couple_source(
                                quic,
                                outgoing_priority,
                                std::time::Instant::now(),
                            )
                        {
                            quic.close();
                            sender_state.broken = true;
                            datagram_drained += 1;
                            continue;
                        }
                        let max_datagram_size = sender_state.max_datagram_size;
                        let datagram_sizes = match sender_state
                            .tx
                            .frame_wire_sizes(outgoing.len(), max_datagram_size)
                        {
                            Ok(sizes) => sizes,
                            Err(error) => {
                                self.logger.debug(
                                    "session.realtime_datagram.encode_fallback",
                                    format!(
                                        "peer_id={} frame_len={} error={error}",
                                        hex_short(&self.peer_id),
                                        outgoing.len(),
                                    ),
                                );
                                if independent_source {
                                    datagram_drained += 1;
                                    continue;
                                }
                                pq.restore_lossy_envelope(envelope);
                                break;
                            }
                        };
                        let planned_wire_len = datagram_sizes.iter().sum::<usize>();
                        let planned_queue_charge = datagram_sizes
                            .iter()
                            .map(|bytes| sender_state.handle.queue_charge(*bytes))
                            .sum::<usize>();
                        let available = sender_state.handle.send_buffer_space();
                        let primary_fits = outgoing_priority != veil_proto::priority::REALTIME
                            || !using_parallel
                            || local_primary_datagram_fits(planned_queue_charge, available);
                        if !primary_fits
                            || !local_datagram_fits(
                                outgoing_priority,
                                planned_queue_charge,
                                available,
                            )
                        {
                            if independent_source_capacity_retry(
                                &envelope,
                                using_parallel && independent_source,
                                std::time::Instant::now(),
                            ) {
                                sender_state.trace_admission(
                                    &self.logger,
                                    &self.peer_id,
                                    outgoing_priority,
                                    3,
                                    using_parallel,
                                    (available, envelope.queued_at),
                                );
                                defer_local_datagram(
                                    &mut pq,
                                    envelope,
                                    &mut datagram_waiting[outgoing_priority as usize],
                                    &mut source_pressure_retry,
                                );
                                continue;
                            }
                            if recoverable_data {
                                lane.trace_recoverable_wait(
                                    &self.logger,
                                    &self.peer_id,
                                    1,
                                    envelope.queued_at,
                                    Some((planned_queue_charge, available)),
                                );
                                defer_local_datagram(
                                    &mut pq,
                                    envelope,
                                    &mut datagram_waiting
                                        [veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE as usize],
                                    &mut source_pressure_retry,
                                );
                                continue;
                            }
                            // Admit complete frames only. Local bulk bounds
                            // backlog and reserves a complete primary frame;
                            // independent primary also bounds its own backlog.
                            // Relayed cells use neutral capacity admission. Drop this
                            // loss-tolerant cell before sending any fragments.
                            crate::local_lossy_trace::cell(
                                "transport_capacity_drop",
                                outgoing_priority,
                                outgoing,
                            );
                            sender_state.trace_admission(
                                &self.logger,
                                &self.peer_id,
                                outgoing_priority,
                                1,
                                using_parallel,
                                (available, envelope.queued_at),
                            );
                            datagram_drained += 1;
                            continue;
                        }
                        // Charge endpoint producer credit only after transport
                        // capacity is ready. A capacity retry must not pay twice.
                        if !match envelope.local_work.as_ref() {
                            Some(work) => {
                                let attempted_at = std::time::Instant::now();
                                let ordered =
                                    matches!(sender_state.handle, LossyTransportHandle::Ordered(_));
                                let key = source_work_cost::key(
                                    &sender_state.tx,
                                    sender_state.source_cost_id,
                                    max_datagram_size,
                                    ordered,
                                );
                                let admitted = lane.source_activity.admit_lossy_work_planned(
                                    work,
                                    encrypted_wire_len(outgoing.len()).unwrap_or(usize::MAX),
                                    key,
                                    attempted_at,
                                    |envelope_bytes| {
                                        source_work_cost::cost(
                                            &sender_state.tx,
                                            envelope_bytes,
                                            max_datagram_size,
                                            ordered,
                                        )
                                    },
                                );
                                crate::local_lossy_trace::work_admission(
                                    work,
                                    outgoing_priority,
                                    outgoing,
                                    &admitted,
                                    attempted_at,
                                );
                                if admitted != veil_types::local_lossy_work::WorkAdmission::Admitted
                                {
                                    work.reject();
                                }
                                admitted == veil_types::local_lossy_work::WorkAdmission::Admitted
                            }
                            None => lane.allow_secondary(
                                outgoing_priority,
                                planned_wire_len.saturating_add(
                                    if matches!(
                                        sender_state.handle,
                                        LossyTransportHandle::Ordered(_)
                                    ) {
                                        2 * datagram_sizes.len()
                                    } else {
                                        0
                                    },
                                ),
                                std::time::Instant::now(),
                            ),
                        } {
                            if recoverable_data {
                                lane.trace_recoverable_wait(
                                    &self.logger,
                                    &self.peer_id,
                                    2,
                                    envelope.queued_at,
                                    Some((planned_queue_charge, available)),
                                );
                                defer_local_datagram(
                                    &mut pq,
                                    envelope,
                                    &mut datagram_waiting
                                        [veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE as usize],
                                    &mut source_pressure_retry,
                                );
                                continue;
                            }
                            // Source feedback only; neutral ChildCarrier traffic
                            // above and forwarded INTERACTIVE cells bypass this.
                            crate::local_lossy_trace::cell(
                                "budget_drop",
                                outgoing_priority,
                                outgoing,
                            );
                            lane.trace_source_pressure(
                                &self.logger,
                                &self.peer_id,
                                outgoing_priority,
                            );
                            datagram_drained += 1;
                            continue;
                        }
                        // Whole-work credit was paid once above. Release owned
                        // cells over their producer cadence without holding the
                        // IPC handler or blocking another source's queue.
                        if let Some(work) = envelope.local_work.as_ref() {
                            match work.release_at(std::time::Instant::now()) {
                                veil_types::local_lossy_work::WorkAdmission::Wait(until) => {
                                    pq.restore_lossy_envelope(envelope);
                                    datagram_waiting[outgoing_priority as usize] = true;
                                    source_pressure_retry = Some(
                                        source_pressure_retry.map_or(until, |old| old.min(until)),
                                    );
                                    continue;
                                }
                                veil_types::local_lossy_work::WorkAdmission::Rejected => {
                                    datagram_drained += 1;
                                    continue;
                                }
                                veil_types::local_lossy_work::WorkAdmission::Admitted => {}
                            }
                        }
                        crate::local_lossy_trace::cell("budget_admit", outgoing_priority, outgoing);
                        if outgoing_priority == crate::LOCAL_SIGNALING_LANE
                            && envelope.carrier.is_none()
                            && let Err(retry) = signaling_source
                                .admit_signaling(planned_wire_len, std::time::Instant::now())
                        {
                            // Retain this FIFO head. Other source classes and
                            // neutral transit continue through their own rounds.
                            pq.restore_lossy_envelope(envelope);
                            source_pressure_retry =
                                Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                            continue;
                        }
                        // Only now commit session counters/nonces. A source pacing
                        // wait above restores plaintext, never a half-sent frame.
                        let datagrams = match sender_state.tx.encode_frame(
                            local_datagram_flow(outgoing_priority, body, lane_kind),
                            outgoing,
                            max_datagram_size,
                        ) {
                            Ok(datagrams) => datagrams,
                            Err(error) => {
                                self.logger.debug(
                                    "session.realtime_datagram.encode_drop",
                                    format!("peer_id={} error={error}", hex_short(&self.peer_id)),
                                );
                                if independent_source {
                                    datagram_drained += 1;
                                    continue;
                                }
                                pq.restore_lossy_envelope(envelope);
                                break;
                            }
                        };
                        if !self.dispatcher.allow_outbound_bandwidth(planned_wire_len) {
                            sender_state.trace_admission(
                                &self.logger,
                                &self.peer_id,
                                outgoing_priority,
                                2,
                                using_parallel,
                                (available, envelope.queued_at),
                            );
                            datagram_drained += 1;
                            continue;
                        }
                        sender_state.trace_admission(
                            &self.logger,
                            &self.peer_id,
                            outgoing_priority,
                            0,
                            using_parallel,
                            (available, envelope.queued_at),
                        );
                        crate::frame_diag::note_chunk_frame_at(
                            "transport_selected",
                            Some(&self.local_node_id),
                            outgoing,
                        );
                        self.dispatcher.capture_outbound(self.peer_id, outgoing);
                        let mut sent_wire_len = 0usize;
                        let mut send_error = None;
                        // A complete frame's fragments share one deadline.
                        // Expiration never changes nonce/counter allocation.
                        let expires_at = local_datagram_expiry(&envelope);
                        let owned_camera = using_parallel
                            && independent_source
                            && outgoing_priority == veil_proto::priority::BULK
                            && envelope.carrier.is_none()
                            && envelope.local_work.is_some();
                        for datagram in &datagrams {
                            if let Some(child) = sender_state.handle.ordered_trace_id() {
                                crate::opaque_forward_trace::ordered_fragment(
                                    crate::opaque_forward_trace::OrderedStage::SendAttempt,
                                    Some(&self.local_node_id),
                                    &self.peer_id,
                                    outgoing,
                                    child,
                                    datagram,
                                );
                            }
                            if sender_state.handle.send_buffer_space()
                                < sender_state.handle.queue_charge(datagram.len())
                            {
                                sender_state.congestion_drops =
                                    sender_state.congestion_drops.saturating_add(1);
                                if sender_state.last_congestion_log.elapsed()
                                    >= std::time::Duration::from_secs(1)
                                {
                                    self.logger.debug(
                                        "session.realtime_datagram.stale_dropped",
                                        format!(
                                            "peer_id={} drops={} queue_cap_bytes={}",
                                            hex_short(&self.peer_id),
                                            sender_state.congestion_drops,
                                            veil_transport::REALTIME_DATAGRAM_BUFFER_BYTES,
                                        ),
                                    );
                                    sender_state.congestion_drops = 0;
                                    sender_state.last_congestion_log = std::time::Instant::now();
                                }
                            }
                            let sent = match expires_at {
                                Some(deadline) if owned_camera => sender_state
                                    .handle
                                    .send_owned_camera_before(datagram, deadline),
                                Some(deadline) => {
                                    sender_state.handle.send_before(datagram, deadline)
                                }
                                None => sender_state.handle.send(datagram),
                            };
                            match sent {
                                Ok(()) => sent_wire_len += datagram.len(),
                                Err(error) => {
                                    send_error = Some(error);
                                    break;
                                }
                            }
                        }
                        if sent_wire_len > 0 {
                            let sent = sent_wire_len as u64;
                            if let Some(m) = &self.metrics {
                                m.add_transport_bytes_tx(sent);
                            }
                            rekey.record_bytes(sent);
                            mlkem_rekey.record_bytes(sent);
                        }
                        if let Some(error) = send_error {
                            if error.is_temporary() {
                                // Expiry or a full bounded ordered queue drops
                                // this lossy frame, including unsent fragments.
                                // Keep the child alive; never replay the frame
                                // on the ordinary reliable stream.
                                datagram_drained += 1;
                                continue;
                            }
                            if matches!(error, LossySendError::TooLarge) {
                                let previous = sender_state.max_datagram_size;
                                if let Some(current) =
                                    sender_state.handle.max_size().filter(|size| *size > 40)
                                {
                                    sender_state.max_datagram_size = current;
                                    self.logger.debug(
                                        "session.realtime_datagram.mtu_refresh_drop",
                                        format!(
                                            "peer_id={} previous={} current={} sent_fragments_bytes={}",
                                            hex_short(&self.peer_id),
                                            previous,
                                            current,
                                            sent_wire_len,
                                        ),
                                    );
                                    // This frame may already be partially sent. It is
                                    // loss-tolerant, so discard it and encode the next
                                    // frame against the refreshed path ceiling instead
                                    // of duplicating it on the ordered stream.
                                    datagram_drained += 1;
                                    continue;
                                }
                            }
                            self.logger.debug(
                                "session.realtime_datagram.send_fallback",
                                format!(
                                    "peer_id={} sent_fragments_bytes={} error={error}",
                                    hex_short(&self.peer_id),
                                    sent_wire_len,
                                ),
                            );
                            // Quinn's non-blocking send only errors for a lost
                            // connection, disabled/unsupported DATAGRAMs, or a
                            // path-MTU shrink. Stop retrying every media frame;
                            // the independent receiver stays alive so the peer's
                            // opposite direction is not black-holed.
                            if using_parallel {
                                sender_state.broken = true;
                            } else {
                                disable_realtime_sender = true;
                            }
                            if independent_source {
                                datagram_drained += 1;
                                continue;
                            }
                            pq.restore_lossy_envelope(envelope);
                            break;
                        }
                        crate::local_lossy_trace::datagram_accepted(
                            outgoing_priority,
                            outgoing,
                            || {
                                sender_state
                                    .handle
                                    .quic()
                                    .map_or(0, |handle| handle.local_trace_id())
                            },
                        );
                        if let Some(logged) = sender_state
                            .logged_send_kinds
                            .get_mut(usize::from(outgoing_priority))
                            && *logged & lane_kind.bit() == 0
                        {
                            *logged |= lane_kind.bit();
                            self.logger.info(
                                "session.realtime_datagram.first_send",
                                format!(
                                    "peer_id={} kind={} fragments={} wire_bytes={sent_wire_len} local_slot={outgoing_priority} independent={using_parallel}",
                                    hex_short(&self.peer_id),
                                    lane_kind.label(),
                                    datagrams.len(),
                                ),
                            );
                        }
                        if let Some(work) = envelope.local_work.as_ref() {
                            crate::local_lossy_trace::work_release(
                                work,
                                outgoing_priority,
                                outgoing,
                                sent_wire_len,
                                sender_state
                                    .handle
                                    .quic()
                                    .map_or(0, |handle| handle.local_trace_id()),
                            );
                        }
                        if let Some((counter, channel)) = sender_state.sent_counter.as_ref() {
                            counter.note_sent(*channel);
                        }
                        datagram_drained += 1;
                    }
                }
                if disable_realtime_sender {
                    realtime_lane = None;
                    _datagram_transport_lease = None;
                }
                if let Some(source) = writer_source.as_ref() {
                    source.note_queued(
                        pq.local_primary_waiting_deadline(std::time::Instant::now(), |frame| {
                            local_primary_stream_frame(veil_proto::priority::REALTIME, frame)
                        }),
                    );
                }
                if crate::rt_trace::rt_trace_enabled() {
                    if realtime_lane
                        .as_ref()
                        .is_some_and(|lane| lane.parallel.is_some())
                        && let Some(age) = pq.independent_transit_behind_stream_head(|frame| {
                            realtime_lane.as_ref().is_some_and(|lane| {
                                datagram_lane_supports_frame(
                                    frame,
                                    lane.peer_circuit_datagrams,
                                    lane.peer_neutral_forwards,
                                )
                            })
                        })
                        && age.as_millis() >= crate::rt_trace::SLOW_DISPATCH_MS
                    {
                        let now = std::time::Instant::now();
                        if independent_fifo_logged.is_none_or(|last| {
                            now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                        }) {
                            independent_fifo_logged = Some(now);
                            let at_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_millis();
                            self.logger.info(
                                "session.rt_trace.independent_fifo_wait",
                                format!(
                                    "at_ms={at_ms} peer_id={} oldest_wait_ms={} pq_depth={} canonical_writer_capacity={}",
                                    hex_short(&self.peer_id),
                                    age.as_millis(),
                                    pq.len(),
                                    wire_tx.capacity()
                                ),
                            );
                        }
                    }
                    let realtime_blocked = pq.peek_priority()
                        == Some(veil_proto::priority::REALTIME)
                        && wire_tx.capacity() == 0;
                    if realtime_blocked {
                        realtime_writer_blocked_since.get_or_insert_with(std::time::Instant::now);
                    } else if let Some(started) = realtime_writer_blocked_since.take() {
                        let elapsed = started.elapsed();
                        if elapsed.as_millis() >= crate::rt_trace::SLOW_DISPATCH_MS {
                            self.logger.info(
                                "session.rt_trace.realtime_writer_blocked",
                                format!(
                                    "peer_id={} elapsed_ms={} pq_depth={} writer_capacity={}",
                                    hex_short(&self.peer_id),
                                    elapsed.as_millis(),
                                    pq.len(),
                                    wire_tx.capacity(),
                                ),
                            );
                        }
                    }
                } else {
                    realtime_writer_blocked_since = None;
                }
                // cap drained frames per pass so a deep pq doesn't
                // starve the read step (every iteration through this pass blocks
                // socket reads for the duration; if pq.len > 1000 that's
                // seconds of read-starvation under chat-node load, which is
                // exactly the window during which the deadlock above developed).
                //
                // deferred : when battery is below threshold
                // AND outbound-batch window is configured AND the queue head
                // priority is BULK or BACKGROUND (≥ 2), the runner defers
                // the drain pass until `last_drain_ts + window`. The drain
                // skip block is structured so that ALL existing logic stays
                // identical when the feature is disabled (default: window=0
                // ⇒ `current_outbound_batch_window` returns None ⇒
                // `coalesce_until` is None ⇒ `coalesce_active` is false ⇒
                // drain proceeds unconditionally as).
                crate::rt_trace::finish_stage(
                    datagram_started,
                    &self.logger,
                    &self.peer_id,
                    "datagram_drain",
                    pq.len(),
                );
                let ordered_started = crate::rt_trace::stage_start();
                let coalesce_window = current_outbound_batch_window(battery_keepalive.last_level());
                let now_for_drain = tokio::time::Instant::now();
                let coalescing_priority = pq.coalescing_priority();
                let coalesce_active = outbound_coalescer.is_coalescing(
                    now_for_drain,
                    coalesce_window,
                    coalescing_priority,
                );
                let coalesce_until =
                    outbound_coalescer.coalesce_deadline(coalesce_window, coalescing_priority);
                let mut drained_this_pass = datagram_drained;
                // Encrypt several already-queued OVL1 frames back-to-back and
                // add ONE padding frame for the whole group. Small circuit-data
                // frames are ~420 B on this layer, so this packs 3 into the
                // 1300-B bucket (or a larger ready burst into 4096/16384) instead
                // of spending a separate 1300-B bucket on every 300-B payload.
                // There is no waiting window here: only frames already in `pq`
                // are grouped, so interactive latency does not increase.
                const ENCRYPTED_BATCH_FRAMES: usize = PQ_DRAIN_FRAMES_PER_PASS;
                let encrypted_pass = self.crypto.tx_cipher.is_some();
                // On a stream-only transport, never weld a large run of
                // loss-tolerant media into one irrevocable wire blob. Two
                // frames per blob keeps the post-priority FIFO shallow while
                // retaining most TLS-padding efficiency. Bulk/interactive
                // traffic keeps the high-throughput batching path.
                let realtime_stream_fallback =
                    encrypted_pass && pq.peek_priority() == Some(veil_proto::priority::REALTIME);
                let drain_cap = if realtime_stream_fallback {
                    drained_this_pass.saturating_add(2)
                } else if encrypted_pass {
                    ENCRYPTED_BATCH_FRAMES
                } else {
                    PQ_DRAIN_FRAMES_PER_PASS
                };
                let mut encrypted_batch_frames = Vec::new();
                let mut encrypted_batch_wire_len = 0usize;
                let mut batch_has_local_source = false;
                let mut batch_has_local_primary = false;
                let mut batch_control = None;
                let now = std::time::Instant::now();
                let local_primary_active = pq.local_primary_active(now)
                    || outbox
                        .as_ref()
                        .is_some_and(|outbox| outbox.source_activity().active(now));
                let mut source_waiting_for_writer = false;
                let mut source_reliable_waiting = false;
                let reliable_ready = realtime_lane
                    .as_ref()
                    .and_then(|lane| lane.parallel.as_ref())
                    .and_then(ParallelChannels::reliable)
                    .and_then(|pool| pool.ready());
                let reliable_id = reliable_ready.as_ref().map(|ready| ready.id());
                if crate::rt_trace::rt_trace_enabled()
                    && reliable_snapshot_logged.is_none_or(|at| {
                        now.saturating_duration_since(at) >= std::time::Duration::from_millis(100)
                    })
                    && let Some(ready) = reliable_ready.as_ref()
                    && let Some((path, stats)) = ready.quic_snapshot()
                {
                    reliable_snapshot_logged = Some(now);
                    let handle = ready.handle();
                    let progress = handle.record_progress();
                    let at_unix_us = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_micros();
                    // The same opt-in local transport counters are available on
                    // transit nodes. No payload class is inferred or put on wire.
                    self.logger.info("session.rt_trace.reliable_state", format!(
                        "at_unix_us={at_unix_us} node_id={} peer_id={} connection_trace_id={path} actor_buffered_bytes={} record_buffered_bytes={} completed_records={} stream_retained_bytes={} stream_send_window_bytes={} in_flight_bytes={} rtt_us={} udp_socket_sent_bytes={} scope=local_transport",
                        hex_short(&self.local_node_id), hex_short(&self.peer_id),
                        handle.buffered_bytes(), progress.outgoing_buffered_bytes,
                        progress.completed_records, stats.stream_retained_bytes,
                        stats.stream_send_window_bytes, stats.in_flight_bytes,
                        stats.rtt_us, stats.udp_socket_sent_bytes,
                    ));
                }
                if crate::rt_trace::rt_trace_enabled() {
                    for (slot, actor_bytes, free_slots, progress) in
                        auxiliary_apps.trace_progress(now)
                    {
                        self.logger.info("session.rt_trace.auxiliary_app_state", format!(
                            "peer_id={} slot={slot} actor_buffered_bytes={actor_bytes} actor_free_slots={free_slots} record_buffered_bytes={} receive_buffered_bytes={} completed_records={} received_records={} completed_wire_bytes={} received_wire_bytes={} timed_writes={} write_time_us={} scope=local_transport",
                            hex_short(&self.peer_id), progress.outgoing_buffered_bytes,
                            progress.incoming_buffered_bytes, progress.completed_records,
                            progress.received_records, progress.completed_wire_bytes,
                            progress.received_wire_bytes, progress.timed_writes, progress.write_time_us,
                        ));
                    }
                }
                for id in auxiliary_apps.retired() {
                    reliable_streams.fail_child(id);
                }
                let (replies, pending) =
                    auxiliary_apps.flush(|bytes| self.dispatcher.allow_outbound_bandwidth(bytes));
                for (frame, bytes) in replies {
                    crate::frame_diag::note_chunk_frame_at(
                        "transport_selected",
                        Some(&self.local_node_id),
                        &frame,
                    );
                    self.dispatcher.capture_outbound(self.peer_id, &frame);
                    if let Some(metrics) = &self.metrics {
                        metrics.add_transport_bytes_tx(bytes as u64);
                    }
                    rekey.record_bytes(bytes as u64);
                    mlkem_rekey.record_bytes(bytes as u64);
                }
                if pending {
                    let retry = now + std::time::Duration::from_millis(10);
                    source_pressure_retry =
                        Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                }
                reliable_streams.reconcile_with(|id| {
                    Some(id) == reliable_id || auxiliary_apps.handle(id).is_some()
                });
                reliable_replies.reconcile(reliable_id);
                match self.flush_reliable_replies(
                    reliable_ready.as_deref(),
                    &mut reliable_replies,
                    &mut rekey,
                    &mut mlkem_rekey,
                ) {
                    Ok(Some(retry)) => {
                        source_pressure_retry =
                            Some(source_pressure_retry.map_or(retry, |old| old.min(retry)))
                    }
                    Ok(None) => {}
                    Err(child) => {
                        reliable_streams.fail_child(child);
                        if let Some(ready) =
                            reliable_ready.as_ref().filter(|ready| ready.id() == child)
                        {
                            ready.handle().close();
                        }
                        reliable_replies.reconcile(None);
                    }
                }
                let mut child_reservation = None;
                let mut selected_auxiliary = None;
                let mut selected_route = reliable_streams::Route::Canonical;
                let mut failed_child = None;
                while !coalesce_active
                    && drained_this_pass < drain_cap
                    // Real-time latency bound: one encrypted batch becomes one
                    // contiguous wire blob, and a frame queued after it waits
                    // for the WHOLE blob to serialize onto the socket. Without
                    // a byte cap a 256-frame pass could weld megabytes into a
                    // single blob and a REALTIME frame arriving a moment later
                    // ate seconds of head-of-line delay (device-measured call
                    // RTT spikes). Frames stay whole — the cap only decides
                    // where one blob ends and the next begins, so the priority
                    // queue can interleave between them.
                    && encrypted_batch_wire_len < ENCRYPTED_BATCH_BYTES_CAP
                    // Do not pop a frame unless the dedicated writer can accept
                    // it. Previously a full (but healthy) channel was treated as
                    // a write failure below and tore down the whole obfs4/TCP
                    // session during a short bulk burst.
                    && let Some(mut envelope) = pq.pop_admitted_envelope(|priority, frame, owned_reliable, local_work| {
                        use crate::priority_queue::HeadAdmission;
                        use crate::reliable_frames::FrameReservationError;
                        use reliable_streams::Route;
                        if datagram_waiting.get(priority as usize).copied().unwrap_or(false)
                            && realtime_lane.as_ref().is_some_and(|lane| datagram_lane_supports_frame(frame, lane.peer_circuit_datagrams, lane.peer_neutral_forwards))
                        {
                            return HeadAdmission::DeferSource;
                        }
                        if retry_datagram_head(
                            frame,
                            realtime_lane.as_ref().map(|lane| (lane.peer_circuit_datagrams, lane.peer_neutral_forwards)),
                            drained_this_pass > datagram_drained,
                        ) {
                            if crate::rt_trace::rt_trace_enabled() {
                                datagram_boundary_trace.0 = datagram_boundary_trace.0.saturating_add(1);
                                if datagram_boundary_trace.1.is_none_or(|last| {
                                    now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                                }) {
                                    datagram_boundary_trace.1 = Some(now);
                                    self.logger.info(
                                        "session.rt_trace.datagram_batch_boundary",
                                        format!("retries={}", datagram_boundary_trace.0),
                                    );
                                }
                            }
                            return HeadAdmission::FlushBatch;
                        }
                        let source_stream = owned_reliable && reliable_streams.unpinned_open(frame)
                            && realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref())
                                .is_some_and(ParallelChannels::has_auxiliary_app_streams);
                        let auxiliary = if (owned_reliable || priority == crate::LOCAL_NETWORK_CONTROL_LANE)
                            && auxiliary_records::outgoing_eligible(frame)
                            && realtime_lane.as_ref().and_then(|lane|lane.parallel.as_ref()).is_some_and(ParallelChannels::has_auxiliary)
                        { Some(if priority == crate::LOCAL_NETWORK_CONTROL_LANE {
                            realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref())
                                .expect("negotiated auxiliary channel").network_control_source()
                        } else { veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE }) } else { None };
                        let stream_child = if source_stream {
                            let handle = realtime_lane.as_mut().and_then(|lane|lane.parallel.as_mut())
                                .and_then(|parallel| parallel.auxiliary_sender(veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE, &source_activity));
                            match handle.and_then(|handle| auxiliary_apps.attach(handle).ok()) {
                                Some(id) => Some(id),
                                None => {
                                    let retry = now + std::time::Duration::from_millis(10);
                                    source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old|old.min(retry)));
                                    return HeadAdmission::DeferSource;
                                }
                            }
                        } else { None };
                        let route = if let Some(id) = stream_child { Route::Child(id) }
                            else if auxiliary.is_some() { Route::Canonical }
                            else { reliable_streams.route_with_local_class(frame, reliable_id, priority) };
                        let reservation = if let Some(source) = auxiliary {
                            let handle = realtime_lane.as_mut().and_then(|lane|lane.parallel.as_mut()).and_then(|parallel|parallel.auxiliary_sender(source, &source_activity));
                            let reserve = handle.as_ref().map(|handle|handle.try_reserve(frame));
                            match reserve {
                                Some(Ok(reservation)) => Some(reservation),
                                _ => {
                                    let retry = now + std::time::Duration::from_millis(10);
                                    source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old|old.min(retry)));
                                    return HeadAdmission::DeferSource;
                                }
                            }
                        } else { match route {
                            Route::Failed => { selected_route = route; return HeadAdmission::Allow; },
                            Route::Child(id) => {
                                let Some(handle) = auxiliary_apps.handle(id).or_else(|| reliable_ready.as_ref().filter(|ready| ready.id() == id).map(|ready|ready.handle())) else {
                                    failed_child = Some(id); selected_route = Route::Failed; return HeadAdmission::Allow;
                                };
                                match handle.try_reserve(frame) {
                                    Ok(reservation) => Some(reservation),
                                    Err(FrameReservationError::Full) => {
                                        if crate::rt_trace::rt_trace_enabled() {
                                            reliable_child_pressure = Some((
                                                handle.free_queue_slots(),
                                                handle.buffered_bytes(),
                                                handle.record_progress(),
                                            ));
                                        }
                                        let retry = now + std::time::Duration::from_millis(10);
                                        source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                                        return HeadAdmission::DeferSource;
                                    },
                                    Err(FrameReservationError::Closed) if auxiliary_apps.handle(id).is_some() => {
                                        // Retire this stream only after the reader's End marker;
                                        // completed RX records may still be ahead of it in FIFO.
                                        selected_route = Route::Failed;
                                        return HeadAdmission::Allow;
                                    },
                                    Err(_) => { failed_child = Some(id); selected_route = Route::Failed; return HeadAdmission::Allow; },
                                }
                            },
                            Route::Canonical if wire_tx.capacity() == 0 => return HeadAdmission::DeferSource,
                            Route::Canonical => None,
                        }};
                        let pending_blobs = wire_tx.max_capacity().saturating_sub(wire_tx.capacity());
                        source_waiting_for_writer |= reservation.is_none() && local_primary_active
                            && priority >= veil_proto::priority::BULK
                            && pending_blobs != 0;
                        // Once encrypted, ordered bytes cannot expire without
                        // breaking the cipher counter. Keep local primary in
                        // its freshness queue while one blob awaits the writer.
                        // Control and neutral transit retain ordinary admission.
                        if reservation.is_none()
                            && pending_blobs != 0
                            && local_primary_stream_frame(priority, frame)
                        {
                            source_waiting_for_writer = true;
                            return HeadAdmission::DeferSource;
                        }
                        // Do not let a control lease admit a coalesced file or
                        // neutral transit frame. The immutable ciphertext batch
                        // keeps one local classification through partial writes.
                        let control = local_control_write(priority, frame);
                        if reservation.is_none() && batch_control.is_some_and(|kind| kind != control) {
                            return HeadAdmission::FlushBatch;
                        }
                        if reservation.is_none() && !local_source_stream_budget::fits(
                            local_primary_active,
                            priority,
                            pending_blobs,
                            encrypted_batch_wire_len,
                            encrypted_wire_len(frame.len()).unwrap_or(usize::MAX),
                            batch_has_local_source,
                        ) {
                            return HeadAdmission::FlushBatch;
                        }
                        // Old peers may put local lossy secondary frames on
                        // the ordered carrier too. They share the endpoint's
                        // DATAGRAM probe allowance; neutral transit keeps its
                        // trusted INTERACTIVE slot and cannot enter this gate.
                        if !owned_reliable
                            && matches!(priority, veil_proto::priority::BULK | veil_proto::priority::BACKGROUND)
                            && (local_work.is_some() || decode_realtime_lane_frame(frame).is_some())
                            && let Some(outbox) = outbox.as_ref()
                            {
                            let bytes = encrypted_wire_len(frame.len()).unwrap_or(usize::MAX);
                            let admission = match local_work {
                                Some(work) => outbox.source_activity().admit_lossy_work(work, bytes, now),
                                None => match outbox.source_activity().admit_lossy_secondary(bytes, now) {
                                    Ok(()) => veil_types::local_lossy_work::WorkAdmission::Admitted,
                                    Err(until) => veil_types::local_lossy_work::WorkAdmission::Wait(until),
                                },
                            };
                            if let Some(work) = local_work {
                                crate::local_lossy_trace::work_admission(work, priority, frame, &admission, now);
                            }
                            let admission = match (admission, local_work) {
                                (veil_types::local_lossy_work::WorkAdmission::Admitted, Some(work)) => work.release_at(now),
                                (other, _) => other,
                            };
                            match admission {
                                veil_types::local_lossy_work::WorkAdmission::Wait(retry) => {
                                    source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                                    return HeadAdmission::DeferSource;
                                }
                                veil_types::local_lossy_work::WorkAdmission::Rejected => return HeadAdmission::Allow,
                                veil_types::local_lossy_work::WorkAdmission::Admitted => {}
                            }
                        }
                        if !owned_reliable
                            && matches!(priority, veil_proto::priority::BULK | veil_proto::priority::BACKGROUND)
                            && (local_work.is_some() || decode_realtime_lane_frame(frame).is_some())
                        {
                            crate::local_lossy_trace::cell("budget_admit", priority, frame);
                        }
                        if priority == crate::LOCAL_SIGNALING_LANE
                            && let Some(outbox) = outbox.as_ref()
                            && let Err(retry) = outbox.source_activity().admit_signaling(
                                encrypted_wire_len(frame.len()).unwrap_or(usize::MAX), now,
                            )
                        {
                            source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                            return HeadAdmission::DeferSource;
                        }
                        if priority == crate::LOCAL_NETWORK_CONTROL_LANE
                            && let Some(outbox) = outbox.as_ref()
                            && let Err(retry) = outbox.source_activity().admit_network_control(
                                encrypted_wire_len(frame.len()).unwrap_or(usize::MAX), now,
                            )
                        {
                            source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                            return HeadAdmission::DeferSource;
                        }
                        // Trusted local admission credits distinguish authored
                        // ordered streams from opaque transit. A remote header
                        // cannot select this endpoint-only pressure policy.
                        if priority != crate::LOCAL_NETWORK_CONTROL_LANE
                            && (owned_reliable || priority == veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE)
                            && outbox.is_some()
                        {
                            let wire_bytes = encrypted_wire_len(frame.len()).unwrap_or(usize::MAX);
                            if let Err(retry) = reliable_source.admit(wire_bytes, now) {
                                source_reliable_waiting = true;
                                source_pressure_retry = Some(source_pressure_retry.map_or(retry, |old| old.min(retry)));
                                return HeadAdmission::DeferSource;
                            }
                            // Endpoint-only trace of actual admission cost. No
                            // application role/content or remote scheduling hint.
                            if crate::rt_trace::rt_trace_enabled()
                                && source_reliable_admitted_logged.is_none_or(|last| {
                                    now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                                })
                            {
                                source_reliable_admitted_logged = Some(now);
                                self.logger.info(
                                    "session.rt_trace.source_reliable_admission",
                                    format!("peer_id={} wire_bytes={wire_bytes} pending_blobs={pending_blobs} primary_active={local_primary_active}", hex_short(&self.peer_id)),
                                );
                            }
                        }
                        selected_route = route;
                        selected_auxiliary = auxiliary;
                        child_reservation = reservation;
                        HeadAdmission::Allow
                    })
                {
                    drained_this_pass += 1;
                    if envelope.local_work.as_ref().is_some_and(|work| work.rejected()) {
                        crate::local_lossy_trace::cell("budget_drop", envelope.frame.0, &envelope.frame.1);
                        continue;
                    }
                    if selected_route == reliable_streams::Route::Failed {
                        if let Some(child) = failed_child.take() {
                            reliable_streams.fail_child(child);
                            auxiliary_apps.close(child);
                            if let Some(ready) = reliable_ready.as_ref().filter(|ready| ready.id() == child) { ready.handle().close(); }
                        }
                        continue;
                    }
                    if !envelope.prepare_forward_for_peer(
                        std::time::Instant::now(), peer_realtime_forward_lifetime,
                    ) {
                        child_reservation.take();
                        continue;
                    }
                    if let Some(reservation) = child_reservation.take() {
                        let plain = envelope.frame.1.clone();
                        reliable_streams.admitted(&plain, selected_route);
                        let bytes = plain.len() + veil_crypto::session_cipher::AEAD_OVERHEAD + 2;
                        let admitted = self.dispatcher.allow_outbound_bandwidth(bytes)
                            .then(|| reservation.commit(envelope));
                        let preserve_rx = matches!(admitted.as_ref(), Some(Err(crate::reliable_frames::FrameAdmissionError::Closed(_))))
                            && matches!(selected_route, reliable_streams::Route::Child(id) if auxiliary_apps.handle(id).is_some());
                        if !matches!(admitted, Some(Ok(_))) {
                            if !preserve_rx && let reliable_streams::Route::Child(child) = selected_route {
                                reliable_streams.fail_child(child);
                                auxiliary_apps.close(child);
                                if let Some(ready) = reliable_ready.as_ref().filter(|ready|ready.id()==child) { ready.handle().close(); }
                            }
                            continue;
                        }
                        if let Some(source) = selected_auxiliary {
                            let index = match source {
                                crate::LOCAL_NETWORK_CONTROL_LANE => 2,
                                crate::LOCAL_SIGNALING_LANE => 1,
                                _ => 0,
                            };
                            if !auxiliary_logged[index] {
                                auxiliary_logged[index] = true;
                                self.logger.info("session.source_record.first_send", format!("peer_id={} local_priority={source} scope=endpoint",hex_short(&self.peer_id)));
                            }
                        }
                        crate::frame_diag::note_chunk_frame_at(
                            "transport_selected",
                            Some(&self.local_node_id),
                            &plain,
                        );
                        self.dispatcher.capture_outbound(self.peer_id, &plain);
                        crate::frame_diag::note_metadata_at(&self.local_node_id, &self.peer_id, &plain, "child_admitted");
                        if let Some(parallel) = realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref())
                            && parallel.note_reliable_frame(wire_tx.capacity() == 0) {
                            self.logger.info("session.reliable_child.first_send",format!("peer_id={} wire_bytes={bytes}",hex_short(&self.peer_id)));
                        }
                        if let Some(m) = &self.metrics { m.add_transport_bytes_tx(bytes as u64); }
                        rekey.record_bytes(bytes as u64);
                        mlkem_rekey.record_bytes(bytes as u64);
                        continue;
                    }
                    if crate::rt_trace::rt_trace_enabled()
                        && realtime_lane.as_ref().is_some_and(|lane| {
                            datagram_lane_supports_frame(&envelope.frame.1, lane.peer_circuit_datagrams, lane.peer_neutral_forwards)
                        })
                    {
                        datagram_canonical_trace.0 = datagram_canonical_trace.0.saturating_add(1);
                        if drained_this_pass > datagram_drained + 1 {
                            datagram_canonical_trace.1 = datagram_canonical_trace.1.saturating_add(1);
                        }
                        let independent_ingress = envelope.carrier.as_ref()
                            .and_then(|carrier| carrier.upgrade())
                            .is_some_and(|carrier| carrier.local_ingress_flow().is_some());
                        let first_independent = independent_ingress && datagram_canonical_trace.2 == 0;
                        if independent_ingress {
                            datagram_canonical_trace.2 = datagram_canonical_trace.2.saturating_add(1);
                        }
                        if first_independent || datagram_canonical_trace.3.is_none_or(|last| {
                            now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                        }) {
                            datagram_canonical_trace.3 = Some(now);
                            self.logger.info(
                                "session.rt_trace.datagram_canonical_selection",
                                format!("eligible={} after_stream={} independent_ingress={}", datagram_canonical_trace.0, datagram_canonical_trace.1, datagram_canonical_trace.2),
                            );
                        }
                    }
                    reliable_streams.admitted(&envelope.frame.1, reliable_streams::Route::Canonical);
                    let local_primary = envelope.carrier.is_none()
                        && local_primary_stream_frame(envelope.frame.0, &envelope.frame.1);
                    batch_has_local_primary |= local_primary;
                    if local_primary
                        && crate::rt_trace::rt_trace_enabled()
                        && !first_ordered_primary_admitted_logged
                    {
                        first_ordered_primary_admitted_logged = true;
                        self.logger.info(
                            "session.rt_trace.first_ordered_primary_admitted",
                            format!(
                                "peer_id={} frame_bytes={} queued_us={} scope=endpoint",
                                hex_short(&self.peer_id),
                                envelope.frame.1.len(),
                                now.saturating_duration_since(envelope.queued_at).as_micros(),
                            ),
                        );
                    }
                    if local_primary
                        && let Some(feedback) = realtime_lane
                            .as_mut()
                            .and_then(|lane| lane.local_reliable.as_mut())
                            .or(ordered_feedback.as_mut())
                        && feedback.observe_ordered_primary(now)
                        && crate::rt_trace::rt_trace_enabled()
                        && ordered_primary_pressure_logged.is_none_or(|last| {
                            now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                        })
                    {
                        ordered_primary_pressure_logged = Some(now);
                        self.logger.info(
                            "session.rt_trace.ordered_primary_pressure",
                            format!("peer_id={} scope=endpoint", hex_short(&self.peer_id)),
                        );
                    }
                    batch_has_local_source |= envelope.frame.0 != veil_proto::priority::INTERACTIVE;
                    let control = local_control_write(envelope.frame.0, &envelope.frame.1);
                    batch_control = Some(control);
                    let outgoing = envelope.frame.1;
                    // A stream-only / old peer must see the old discriminant.
                    // Fallback is reliable for this hop; never reinterpret other
                    // CircuitData (files, probes, introductions) as lossy.
                    let outgoing = circuit_datagram_stream_fallback(outgoing);
                    // Capture the plaintext frame before any encryption.
                    crate::frame_diag::note_chunk_frame_at(
                        "transport_selected",
                        Some(&self.local_node_id),
                        &outgoing,
                    );
                    self.dispatcher.capture_outbound(self.peer_id, &outgoing);
                    if self.crypto.tx_cipher.is_some() {
                        let Some(next_len) = encrypted_wire_len(outgoing.len())
                            .and_then(|n| encrypted_batch_wire_len.checked_add(n))
                        else {
                            self.on_primary_write_error(&mut write_error_count);
                            Self::stop_writer(wire_tx, &mut writer_handle).await;
                            return;
                        };
                        encrypted_batch_wire_len = next_len;
                        encrypted_batch_frames.push(outgoing.clone());
                        // Keep each local primary envelope independently fresh
                        // until admission; an immutable batch cannot shed it.
                        if local_primary {
                            break;
                        }
                    } else {
                        // No encryption: convert Arc-backed bytes to owned Vec
                        // for the wire channel. Padding is not applied
                        // pre-handshake because the padding frame itself
                        // is an encrypted session frame.
                        let tx_len = outgoing.len() as u64;
                        // outgoing is already a PooledShared — pass through.
                        let metadata = crate::frame_diag::prepare_metadata(Some(&self.local_node_id), &self.peer_id, &outgoing, "writer_admitted");
                        match Self::push_wire_classified(
                            &wire_tx,
                            outgoing.clone(),
                            &self.metrics,
                            control,
                            local_primary
                                .then(|| writer_source.as_ref().map(|source| source.retain()))
                                .flatten(),
                        ) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => continue,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                self.on_primary_write_error(&mut write_error_count);
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        }
                        if let Some(metadata) = metadata { metadata.emit(); }
                        if let Some(m) = &self.metrics {
                            m.add_transport_bytes_tx(tx_len);
                        }
                        rekey.record_bytes(tx_len);
                        mlkem_rekey.record_bytes(tx_len);
                    }
                }
                if let Some(source) = writer_source.as_ref() {
                    source.note_queued(
                        pq.local_primary_waiting_deadline(std::time::Instant::now(), |frame| {
                            local_primary_stream_frame(veil_proto::priority::REALTIME, frame)
                        }),
                    );
                }
                if !encrypted_batch_frames.is_empty() {
                    // Check the operator bandwidth bucket BEFORE encrypting. A
                    // dropped encrypted frame burns the implicit AEAD nonce and
                    // permanently desynchronises the session.
                    let planned_wire_len = padded_wire_len(encrypted_batch_wire_len);
                    if !self.dispatcher.allow_outbound_bandwidth(planned_wire_len) {
                        continue;
                    }
                    let cipher = self
                        .crypto
                        .tx_cipher
                        .as_mut()
                        .expect("encrypted pass must retain its TX cipher");
                    let mut encrypted_batch = Vec::with_capacity(planned_wire_len);
                    for frame in &encrypted_batch_frames {
                        let enc = match apply_tx_cipher(frame, cipher) {
                            Some(enc) => enc,
                            None => {
                                // cipher/header error — close session
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        };
                        encrypted_batch.extend_from_slice(&enc);
                    }
                    // One standard HTTPS-sized bucket for the concatenated real
                    // frames. The receiver already parses consecutive encrypted
                    // OVL1 frames, then silently consumes the final padding frame.
                    append_wire_padding(&mut encrypted_batch, Some(cipher));
                    let tx_len = encrypted_batch.len() as u64;
                    let wire_pool = veil_bufpool::pooled_shared_from_vec(encrypted_batch);
                    if Self::push_wire_classified(
                        &wire_tx,
                        wire_pool,
                        &self.metrics,
                        batch_control == Some(true),
                        batch_has_local_primary
                            .then(|| writer_source.as_ref().map(|source| source.retain()))
                            .flatten(),
                    )
                    .is_err()
                    {
                        // Capacity was checked before popping/encrypting. A
                        // failure now therefore means the writer closed (or
                        // an invariant broke); encrypted frames cannot be
                        // dropped without desynchronising the session cipher.
                        self.on_primary_write_error(&mut write_error_count);
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                    for frame in &encrypted_batch_frames {
                        crate::frame_diag::note_metadata_at(
                            &self.local_node_id,
                            &self.peer_id,
                            frame,
                            "writer_admitted",
                        );
                    }
                    if cover_only_during_silence {
                        timers.note_cover_write(tokio::time::Instant::now());
                    }
                    if let Some(m) = &self.metrics {
                        m.add_transport_bytes_tx(tx_len);
                    }
                    rekey.record_bytes(tx_len);
                    mlkem_rekey.record_bytes(tx_len);
                }
                crate::rt_trace::finish_stage(
                    ordered_started,
                    &self.logger,
                    &self.peer_id,
                    "ordered_drain",
                    pq.len(),
                );
                // deferred : stamp the coalescer's last-drain time after a
                // successful drain pass (any frames emitted). Doing it
                // unconditionally would let the deadline creep forward
                // even on no-op iterations — caller would never get the
                // delay benefit because the deadline keeps getting pushed.
                if drained_this_pass > 0 {
                    outbound_coalescer.record_drain(tokio::time::Instant::now());
                }
                // A failed route, full writer, empty queue or neutral-only
                // pass cannot retain a local reliable turn and stall another
                // runner. Successful admission already consumed its turn.
                if !source_reliable_waiting {
                    reliable_source.cancel();
                }
                // `compute_sleep_deadline` folds up to 7 independent
                // timer sources (battery, idle, keepalive, cover, rx-
                // stall trigger, keepalive-probe timeout, coalesce
                // window).  See its docstring for the full matrix.
                let sleep_until = Self::compute_sleep_deadline(
                    &timers,
                    &battery_keepalive,
                    timer_enabled,
                    keepalive_enabled,
                    keepalive_probe_trigger.has_fired(),
                    // Mobility slice: wake at the realtime-accelerated probe
                    // deadline while media is flowing, base deadline otherwise.
                    timers.effective_keepalive_probe_timeout(
                        keepalive_probe_timeout,
                        tokio::time::Instant::now(),
                    ),
                    pending_keepalive_probe.oldest(),
                    stall_trigger.has_fired(),
                    coalesce_until,
                    session_rotation.deadline(),
                );
                if crate::rt_trace::rt_trace_enabled()
                    && let Some(retry) = source_pressure_retry
                    && source_reliable_pressure_logged.is_none_or(|last| {
                        now.saturating_duration_since(last) >= std::time::Duration::from_secs(1)
                    })
                {
                    source_reliable_pressure_logged = Some(now);
                    let child = reliable_child_pressure.map_or_else(
                        || "pressure_route=other".to_owned(),
                        |(slots, bytes, progress)| format!(
                            "pressure_route=child child_free_slots={slots} child_actor_bytes={bytes} child_record_bytes={} child_completed={} child_received={}",
                            progress.outgoing_buffered_bytes,
                            progress.completed_records,
                            progress.received_records,
                        ),
                    );
                    self.logger.info(
                        "session.rt_trace.local_reliable_pressure",
                        format!(
                            "peer_id={} pq_depth={} retry_ms={} heads=[{}] {child}",
                            hex_short(&self.peer_id),
                            pq.len(),
                            retry.saturating_duration_since(now).as_millis(),
                            pq.trace_heads()
                        ),
                    );
                }
                let sleep_until = source_pressure_retry.map_or(sleep_until, |retry| {
                    let retry = tokio::time::Instant::from_std(retry);
                    Some(sleep_until.map_or(retry, |other| other.min(retry)))
                });
                match await_next_input(
                    &mut read_half,
                    &mut frame_reader,
                    self.max_frame_body,
                    outbox.as_mut(),
                    rpc_outbox.as_mut(),
                    swap_rx.as_mut(),
                    sleep_until,
                    &wire_tx,
                    local_datagram_status.as_deref(),
                    if !pq.is_empty() && !coalesce_active
                        // An idle writer is already ready: polling it during
                        // a source pressure wait would spin until the deadline.
                        && (source_pressure_retry.is_none() || wire_tx.capacity() < wire_tx.max_capacity())
                    {
                        Some(if source_waiting_for_writer || source_pressure_retry.is_some() {
                            wire_tx.max_capacity()
                        } else {
                            1
                        })
                    } else {
                        None
                    },
                    realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref()).and_then(ParallelChannels::reliable).filter(|pool| pool.running()),
                    retained_children_after_swap.then(|| realtime_lane.as_ref()
                        .and_then(|lane| lane.parallel.as_ref())).flatten(),
                    realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref()),
                )
                .await
                {
                    NextInput::Auxiliary(event) => {
                        if !event.parent.is_active() { continue; }
                        if event.ended {
                            let id = event.handle.id();
                            auxiliary_apps.close(id);
                            reliable_streams.fail_child(id);
                            continue;
                        }
                        if reliable_streams::stream_record(&event.frame)
                            && realtime_lane.as_ref().and_then(|lane|lane.parallel.as_ref())
                                .is_some_and(ParallelChannels::has_auxiliary_app_streams)
                        {
                            let id = match auxiliary_apps.attach_received(event.handle.clone()) {
                                Ok(id) => id,
                                Err(reason) => { self.record_violation(reason); event.handle.close(); continue; }
                            };
                            let bytes = event.frame.len() + veil_crypto::session_cipher::AEAD_OVERHEAD + 2;
                            rekey.record_bytes(bytes as u64); mlkem_rekey.record_bytes(bytes as u64);
                            if self.dispatch_reliable_frame(id, &event.frame,
                                auxiliary_apps.replies(id).expect("attached channel"),
                                &mut reliable_streams, &mut timers)
                            {
                                auxiliary_apps.close(id);
                                reliable_streams.fail_child(id);
                            }
                            continue;
                        }
                        let valid = auxiliary_records::eligible(&event.frame)
                            && decode_header(&event.frame).is_ok_and(|h| h.body_len.saturating_add(veil_crypto::session_cipher::AEAD_OVERHEAD as u32) <= self.max_frame_body);
                        if !valid { self.record_violation("invalid auxiliary record"); event.handle.close(); continue; }
                        let header = decode_header(&event.frame).expect("validated record header");
                        timers.note_rx_activity(event.received_at);
                        if !is_liveness_frame(header.family, header.msg_type) { timers.note_frame_received(event.received_at); }
                        stall_trigger.clear();
                        let bytes = event.frame.len() + veil_crypto::session_cipher::AEAD_OVERHEAD + 2;
                        if let Some(metrics) = &self.metrics { metrics.add_transport_bytes_rx(bytes as u64); metrics.add_transport_bytes_rx_family(header.family, header.msg_type, bytes as u64); }
                        rekey.record_bytes(bytes as u64); mlkem_rekey.record_bytes(bytes as u64);
                        let body = &event.frame[veil_proto::header::HEADER_SIZE..];
                        if Self::consume_rpc_response(&header, body, &mut pending_responses) { continue; }
                        if header.family == FrameFamily::Control as u8 && header.msg_type == ControlMsg::KeepaliveAck as u16 {
                            if pending_keepalive_probe.is_armed() {
                                timers.note_keepalive_ack(event.received_at);
                            }
                            pending_keepalive_probe.clear(); keepalive_probe_trigger.clear();
                            keepalive_swap_attempts = 0; keepalive_last_probe_spawned = false;
                        }
                        match self.dispatcher.dispatch(&header, body, self.peer_id) {
                            DispatchResult::Response(response) => { enqueue_outbox_envelope(&mut pq,
                                auxiliary_records::response(response), outbox.as_ref().map(|o|o.source_activity())); },
                            DispatchResult::NoResponse => {},
                            DispatchResult::Violation(reason) => { self.record_violation(&reason); event.handle.close(); },
                            result => {
                                if self.process_dispatch_result(result, &wire_tx, &mut rekey, &mut mlkem_rekey, &mut bp_signal, &mut write_error_count) {
                                    Self::stop_writer(wire_tx, &mut writer_handle).await; return;
                                }
                            },
                        }
                        continue;
                    },
                    NextInput::Reliable(event) => {
                        match event {
                            reliable_session::ReliableEvent::Changed => {},
                            reliable_session::ReliableEvent::Stopped => reliable_streams.reconcile_with(|id| auxiliary_apps.handle(id).is_some()),
                            reliable_session::ReliableEvent::Frame { child, result } => {
                                let ready = realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref()).and_then(ParallelChannels::reliable).and_then(|pool| pool.ready());
                                let failed = match result {
                                    Ok(frame) => {
                                        stall_trigger.clear();
                                        rekey.record_bytes(frame.len() as u64);
                                        mlkem_rekey.record_bytes(frame.len() as u64);
                                        self.dispatch_reliable_frame(child, &frame, &mut reliable_replies, &mut reliable_streams, &mut timers)
                                    },
                                    Err(_) => true,
                                };
                                if failed {
                                    reliable_streams.fail_child(child);
                                    if let Some(ready) = ready.as_ref().filter(|ready| ready.id() == child) { ready.handle().close(); }
                                    if let Some(pool) = realtime_lane.as_ref().and_then(|lane| lane.parallel.as_ref()).and_then(ParallelChannels::reliable) { pool.acknowledge_failure(child); }
                                }
                            },
                        }
                        continue;
                    },
                    NextInput::Frame(frame) => {
                        incoming_frame = *frame;
                        break;
                    }
                    NextInput::Byte(_) => unreachable!("reader returns complete frames"),
                    NextInput::ReadFailed(error) => {
                        match error {
                            ordered_reader::ReadError::BadHeader(error) => {
                                self.logger.warn("session.bad_header", format!("peer_id={} error={error}", hex_short(&self.peer_id)));
                                self.record_violation("bad OVL1 header");
                            }
                            ordered_reader::ReadError::BodyBudget(length) => self.logger.warn(
                                "session.rx_body_budget_timeout", format!("peer_id={} body_len={length} — node-wide inbound body budget stayed exhausted; shedding this session", hex_short(&self.peer_id))),
                            ordered_reader::ReadError::BodyTimeout => self.record_violation("frame body read timeout (slow-loris)"),
                            ordered_reader::ReadError::Closed(_) => unreachable!(),
                        }
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                    NextInput::OutboxFrame(envelope) => {
                        if enqueue_outbox_envelope(
                            &mut pq,
                            envelope,
                            outbox.as_ref().map(|outbox| outbox.source_activity()),
                        ) {
                            // Outbound media in flight — arm/refresh the
                            // accelerated liveness cadence (mobility slice).
                            timers.note_realtime_activity(tokio::time::Instant::now());
                        }
                        continue;
                    }
                    NextInput::IndependentTransportClosed => {
                        // A byte-only handoff cannot supply a new independent
                        // factory. Reconnect with a fresh normal handshake,
                        // rather than black-holing sources or coupling them
                        // onto the replacement's ordered writer indefinitely.
                        self.logger.info("session.independent_transport_closed",
                            format!("peer_id={} reconnect required after canonical swap", hex_short(&self.peer_id)));
                        // This session needs fresh authentication. Waiting up
                        // to five seconds for a blocked canonical body to drain
                        // would also postpone recovery of independent audio.
                        drop(wire_tx);
                        writer_handle.0.abort();
                        let _ = (&mut writer_handle).await;
                        return;
                    }
                    NextInput::SwapStream(new_stream) => {
                        if frame_reader.has_partial_frame() {
                            // A partial encrypted frame cannot be discarded while
                            // preserving the ordered cipher's implicit nonce.
                            self.logger.warn("session.swap_partial_frame", "closing rather than carrying a partial frame onto a replacement stream");
                            Self::stop_writer(wire_tx, &mut writer_handle).await;
                            return;
                        }
                        // Only the canonical byte stream is being replaced.
                        // Retire its shared DATAGRAM sender/receiver and path
                        // feedback, but keep separately authenticated children.
                        // They own independent transports, nonce/replay state
                        // and reliable progress under this unchanged session.
                        // Reconstructing the pool here would both destroy that
                        // isolation and risk resetting state under existing keys.
                        let keep_children = realtime_lane.as_mut().is_some_and(|lane| {
                            lane.sender = None;
                            lane.local_reliable = None;
                            lane.parallel.is_some()
                        });
                        retained_children_after_swap = keep_children;
                        if !keep_children {
                            realtime_lane = None;
                            _datagram_transport_lease = None;
                        }
                        // No metadata for the replacement's shared carrier is
                        // available. Never reuse the old one or infer new rights.
                        ordered_feedback = None;
                        realtime_rekey_tx = None;
                        drop(realtime_receiver_task.take());
                        // Tear-down + re-spawn lifecycle is mechanical;
                        // rebind locals from the tuple result, reset
                        // timer + trigger, continue.
                        if let Some(source) = writer_source.as_ref() {
                            source.note_queued(None);
                        }
                        let new_source = outbox.as_ref().map(|outbox| {
                            local_primary_write::PrimaryWriteState::new(outbox.shared_source_activity())
                        });
                        let (new_read, new_tx, new_handle) = self
                            .swap_transport_plumbing(
                                new_stream,
                                wire_tx,
                                writer_handle,
                                new_source.clone(),
                                relay_status.cloned(),
                            )
                            .await;
                        read_half = new_read;
                        wire_tx = new_tx;
                        writer_handle = new_handle;
                        writer_source = new_source;
                        timers.note_swap(tokio::time::Instant::now());
                        // stage (c.2): the swap clears any prior
                        // rx-stall condition, so a subsequent stall can
                        // legitimately re-fire the trigger.
                        stall_trigger.clear();
                        // A make-before-break swap re-established TX on a fresh
                        // path, so the stale keepalive-probe ledger must reset —
                        // else should_reeval_teardown trips on the NEXT keepalive
                        // tick of the new transport (swap-reap race).
                        pending_keepalive_probe.clear();
                        keepalive_probe_trigger.clear();
                        keepalive_swap_attempts = 0;
                        keepalive_last_probe_spawned = false;
                        continue;
                    }
                    NextInput::RpcRequest(req) => {
                        Self::queue_rpc_request(req, &mut pq, &mut pending_responses);
                        continue;
                    }
                    // Re-enter the existing drain/EOF teardown at the top of
                    // the loop. Ignoring None here left network-change and
                    // operator disconnect waiting for an unrelated timer/RX.
                    NextInput::OutboxClosed
                    | NextInput::LocalDatagramWarm
                    | NextInput::WriterReady => continue,
                    // Timer fires for keepalive/idle checks; also evict stale RPC
                    // response slots so they don't accumulate during quiet periods
                    // when no new RPC requests arrive.
                    NextInput::Timer => {
                        let now = tokio::time::Instant::now();
                        // ── connection-rotation deadline ──────────
                        // Defeats long-lived-connection DPI fingerprint by
                        // forcing fresh TCP+TLS handshake every N minutes.
                        //
                        // **Phase 2 (Q.7 audit batch)**: prefer a hot-
                        // standby make-before-break swap if an `alt_uri`
                        // is registered for the peer.  This gives true
                        // zero-gap rotation — the new transport completes
                        // its OVL1 handshake AND the 3-frame handoff
                        // protocol fully BEFORE the old stream is dropped,
                        // so AEAD state + nonce counters survive intact and
                        // queued frames continue flowing through the
                        // same `SessionTxRegistry` sender.
                        //
                        // If hot-standby refuses (no alt_uri, flap
                        // damping triggered, or URI parse failed), fall
                        // back to the legacy graceful-close path: just
                        // return from `run` and let the outbound connector
                        // re-dial (≈1 s gap).  Either way DPI sees the
                        // old TCP close + a new TCP+TLS handshake — a
                        // pattern indistinguishable from a browser tab
                        // ending and a new one starting.  No "rotation
                        // goodbye" frame is sent — that would itself be
                        // a fingerprint.
                        if session_rotation.is_due(now) {
                            // Independent children can keep their original
                            // transport factory alive across a canonical-only
                            // swap. A privacy rotation must retire those old
                            // transports too. Until handoff carries a fresh
                            // typed factory, use the existing full reconnect
                            // path for sessions with children; never re-arm
                            // their original lifetime indefinitely.
                            let has_children = realtime_lane.as_ref()
                                .is_some_and(|lane| lane.parallel.is_some());
                            if !has_children && self.fire_hot_standby_trigger("rotation_deadline") {
                                // Make-before-break is now in flight in
                                // the background warm-probe task.  Re-
                                // arm the deadline so we don't re-fire
                                // before the swap completes (on success
                                // the runner sees `SwapStream` through
                                // `swap_rx` and rebinds the stream
                                // in-place — same session, new
                                // transport).  Picks a fresh random
                                // window from `[min, max]`.
                                session_rotation =
                                    crate::rotation_deadline::SessionRotationDeadline::compute(now);
                                continue;
                            }
                            // No alt_uri available (or flap-damped).
                            // Graceful close: just return from `run`.
                            // The caller cleans up.  Pre-Q.7 behaviour
                            // preserved bit-for-bit.
                            Self::stop_writer(wire_tx, &mut writer_handle).await;
                            return;
                        }
                        // Evict expired RPC slots so they don't
                        // accumulate during quiet periods.
                        pending_responses.evict_expired(now);
                        // ── + 483.1: keepalive recalculation ─────────
                        // Closure samples globals only when check is due.
                        if let Some(new_interval) = battery_keepalive.maybe_recompute(now, || {
                            (
                                veil_util::local_battery_level(),
                                current_mobile_background_keepalive_factor(),
                            )
                        }) {
                            timers.update_keepalive_interval(new_interval, now);
                        }
                        continue;
                    }
                    NextInput::ReadClosed(error) => {
                        // stage (c.2) enhancement: the primary
                        // transport's read side closed (peer FIN / RST
                        // / kernel reset). This is the terminal
                        // degradation signal on Windows firewall-block
                        // scenarios where the one-way-block causes the
                        // peer's TCP to retransmit until it gives up
                        // then close. The `rx_stall` threshold may
                        // have been masked by retransmission flood, so
                        // it never fired.
                        //
                        // Primary is at EOF. We deliberately do NOT attempt
                        // a hot-standby swap here: `HandoffInit` would have
                        // to travel over the now-dead primary, so the swap
                        // can only fail (see `hot_standby_should_auto_fire`).
                        // `run()` returns below and the outbound reconnect
                        // path recovers the session — log WHY it terminated.
                        self.logger.info(
                            "session.primary_closed",
                            format!(
                                "peer_id={} primary transport read side closed error={} — reconnect path will recover",
                                hex_short(&self.peer_id),
                                error,
                            ),
                        );
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                    NextInput::WriterClosed => {
                        // Writer task exited — outbound writes are failing.
                        // This is the half-dead "outbound blocked, inbound
                        // alive" case hot-standby targets, so still fire the
                        // trigger: it attempts a swap to an alt transport
                        // before the session closes below.
                        self.logger.info(
                            "session.writer_closed",
                            format!(
                                "peer_id={} primary transport writer task exited — closing session",
                                hex_short(&self.peer_id),
                            ),
                        );
                        let _ = self.fire_hot_standby_trigger("writer_closed");
                        Self::stop_writer(wire_tx, &mut writer_handle).await;
                        return;
                    }
                }
            }
            // Any inbound frame (data OR keepalive) proves the line is not
            // idle → advance last_rx. The GENUINE-liveness ticker is advanced
            // separately, only for DATA frames, once the header is decoded
            // below (see `is_liveness_frame`).
            timers.note_rx_activity(tokio::time::Instant::now());
            // stage (c.2): peer is responsive again, so a
            // future stall can re-fire the trigger.
            stall_trigger.clear();
            let ordered_reader::Frame {
                header,
                body: mut raw_body,
                body_budget: _body_budget,
                body_elapsed,
            } = incoming_frame;
            if crate::rt_trace::rt_trace_enabled() && body_elapsed.as_millis() >= 500 {
                self.logger.warn(
                    "session.rt_trace.slow_body_read",
                    format!(
                        "peer_id={} family={} msg={} body_len={} read_ms={}",
                        hex_short(&self.peer_id),
                        header.family,
                        header.msg_type,
                        header.body_len,
                        body_elapsed.as_millis()
                    ),
                );
            }
            // Genuine-liveness gate: a DATA-bearing frame (anything that is
            // NOT a keepalive / keepalive-ack / cover-padding) resets the
            // genuine-RX ticker the keepalive-probe teardown reaps on. A
            // received keepalive must NOT — otherwise a peer that can only
            // send us keepalives (our TX to it is wedged) looks identical to
            // a peer flooding us with data, and the teardown either never
            // fires or (with a timer band-aid) fires on the healthy loaded
            // session. See timers.rs module doc.
            if !is_liveness_frame(header.family, header.msg_type) {
                let now = tokio::time::Instant::now();
                timers.note_frame_received(now);
                // Inbound direct media (AppRtData) also arms the accelerated
                // liveness cadence: a receive-mostly call participant must
                // detect a black-holed path as fast as the sender does.
                // Deliberately matched by frame TYPE, not the 2-bit priority
                // class: `FrameHeader::new` leaves flags at 0, which decodes
                // as REALTIME, so a priority check would arm the accelerated
                // cadence for every default-flagged frame on every session.
                // Relay-Forward media is also excluded on RX: the relay
                // session's liveness is not the black-holed direct path this
                // acceleration exists to reap.
                if header.family == FrameFamily::App as u8
                    && header.msg_type == AppMsg::AppRtData as u16
                {
                    timers.note_realtime_activity(now);
                }
            }

            // ── Track bytes ──────────────────────────────────────────────────
            if let Some(m) = &self.metrics {
                let bytes = (veil_proto::header::HEADER_SIZE + raw_body.len()) as u64;
                m.add_transport_bytes_rx(bytes);
                // Same bytes, split by plane. The total alone cannot answer
                // "what is this node receiving" — and that question came up
                // with an idle client pulling two orders of magnitude more
                // than it sent while every application counter stayed flat.
                m.add_transport_bytes_rx_family(header.family, header.msg_type, bytes);
            }

            // Decrypt-in-place: plaintext is written into `raw_body`
            // (the pooled buffer that just held the ciphertext); zero
            // plaintext allocation on the common path.  Only the rare
            // rekey-grace fallback allocates (snapshotted copy of
            // original ciphertext, returned via `GracePlaintext`).
            let (body_owned, body_slice_from_raw): (Option<Vec<u8>>, bool) = {
                match self.decrypt_frame_body_in_place(
                    raw_body.as_vec_mut(),
                    &header,
                    &rekey,
                    &mut rx_cipher_prev,
                ) {
                    std::ops::ControlFlow::Continue(
                        crate::runner::DecryptInPlaceOutcome::InPlace,
                    )
                    | std::ops::ControlFlow::Continue(
                        crate::runner::DecryptInPlaceOutcome::Passthrough,
                    ) => (None, true),
                    std::ops::ControlFlow::Continue(
                        crate::runner::DecryptInPlaceOutcome::GracePlaintext(pt),
                    ) => (Some(pt), false),
                    std::ops::ControlFlow::Break(()) => break,
                }
            };
            let body: &[u8] = if let Some(ref pt) = body_owned {
                pt.as_slice()
            } else if body_slice_from_raw {
                &raw_body[..]
            } else {
                unreachable!("decrypt outcome state machine produced inconsistent slot");
            };
            if let Err(reason) =
                reliable_streams.incoming_parts(&header, body, reliable_streams::Route::Canonical)
            {
                self.record_violation(reason);
                continue;
            }

            // ── Track RX bytes for rekey thresholds ──────────────────────────
            let rx_bytes = (veil_proto::header::HEADER_SIZE + body.len()) as u64;
            rekey.record_bytes(rx_bytes);
            mlkem_rekey.record_bytes(rx_bytes);

            // ── Intercept session rekey frames ───────────────────────────────
            if header.family == FrameFamily::Session as u8 {
                match SessionMsg::try_from(header.msg_type) {
                    Ok(SessionMsg::RekeyInit) => {
                        // Responder-path cipher swap + collision
                        // resolver + grace-buffer stash. Break on
                        // cipher / wire-write errors that should tear
                        // down the session.
                        match self.handle_rekey_init_arm(
                            body,
                            &mut rekey,
                            &mut rx_cipher_prev,
                            RealtimeRekeyTargets {
                                lane: realtime_lane.as_mut(),
                                receiver: realtime_rekey_tx.as_ref(),
                            },
                            &wire_tx,
                            &mut write_error_count,
                        ) {
                            std::ops::ControlFlow::Continue(()) => continue,
                            std::ops::ControlFlow::Break(()) => {
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        }
                    }
                    Ok(SessionMsg::RekeyAck) => {
                        // Break tears the session down when the peer's rekey
                        // ephemeral is non-contributory (downgrade attempt).
                        match self.handle_rekey_ack_arm(
                            body,
                            &mut rekey,
                            &mut rx_cipher_prev,
                            RealtimeRekeyTargets {
                                lane: realtime_lane.as_mut(),
                                receiver: realtime_rekey_tx.as_ref(),
                            },
                        ) {
                            std::ops::ControlFlow::Continue(()) => continue,
                            std::ops::ControlFlow::Break(()) => {
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        }
                    }
                    Ok(SessionMsg::RekeyKeptInit) => {
                        // Peer (lower node_id) told us they kept their own
                        // init and dropped ours — our pending init won't be
                        // ACK'd. Reset our FSM to Idle and push last_rekey_at
                        // forward so we don't immediately re-cross the
                        // threshold and re-collide.
                        self.handle_rekey_kept_init_arm(&mut rekey);
                        continue;
                    }
                    Ok(SessionMsg::MlKemRekeyEk) => {
                        match self.handle_mlkem_rekey_ek_arm(body, &wire_tx, &mut write_error_count)
                        {
                            std::ops::ControlFlow::Continue(()) => continue,
                            std::ops::ControlFlow::Break(()) => {
                                Self::stop_writer(wire_tx, &mut writer_handle).await;
                                return;
                            }
                        }
                    }
                    Ok(SessionMsg::MlKemRekeyAck) => {
                        self.handle_mlkem_rekey_ack_arm(&mut mlkem_rekey);
                        continue;
                    }
                    Ok(SessionMsg::Ticket) => {
                        self.handle_ticket_arm(body);
                        continue;
                    }
                    // discardable padding frame — drop silently so
                    // the send-side coalescing of real+padding frames does not
                    // surface at the receiver. Body bytes are random and must
                    // never be parsed.
                    Ok(SessionMsg::Padding) => {
                        continue;
                    }
                    // stage (d) Task 3: hot-standby handoff protocol.
                    //
                    // HandoffInit — peer announces intent to migrate this
                    // session to a new underlying transport. We stash
                    // `(peer_id, nonce, rx_key)` in the shared handoff
                    // registry so the accept-side branch can bind
                    // an incoming warm socket's `HandoffAttach` back to
                    // this runner's `swap_rx`. Then echo the nonce in a
                    // `HandoffAck` so the peer knows the receiver side is
                    // ready.
                    Ok(SessionMsg::HandoffInit) => {
                        self.handle_handoff_init_arm(body, &mut pq);
                        continue;
                    }
                    // HandoffAck — initiator side receives peer's ready-to-swap
                    // signal. Forward the nonce to a waiting initiator task
                    // (warm-probe) via the one-shot channel it
                    // installed in `self.handoff_ack_tx` before sending
                    // `HandoffInit`. When no listener is set, the ack is
                    // silently logged — the peer side already stashed its
                    // pending handoff so this nonce is not lost; any retry
                    // from the initiator will time out cleanly via the
                    // registry's TTL.
                    Ok(SessionMsg::HandoffAck) => {
                        self.handle_handoff_ack_arm(body);
                        continue;
                    }
                    // HandoffAttach is the FIRST frame on a new warm socket
                    // not an in-session frame. Receiving it on an existing
                    // runner is protocol misuse — log + drop, no violation.
                    Ok(SessionMsg::HandoffAttach) => {
                        self.logger.warn(
                            "session.handoff.attach.misrouted",
                            format!("peer_id={} HandoffAttach on established session (must be new socket)",
                                hex_short(&self.peer_id)),
                        );
                        continue;
                    }
                    // Phase 5e: peer is informing us they've moved to a new
                    // transport URI (ephemeral-port rotation).  Decode +
                    // sig-verify the payload, then refresh the DHT
                    // transport-cache so subsequent reconnect attempts
                    // dial the new URI without a round-trip to the resolver.
                    Ok(SessionMsg::TransportMigrationNotify) => {
                        self.handle_transport_migration_notify_arm(body);
                        continue;
                    }
                    // Slice 5b of the PoW-Gated Rendezvous epic: requester
                    // is asking us to provision an ephemeral listener.
                    // Spawn a task that runs the controller; sends a
                    // signed response back on Granted, silently drops
                    // on Rejected (DoS-resistant).
                    Ok(SessionMsg::RequestEphemeralEndpoint) => {
                        self.handle_rendezvous_request_arm(body);
                        continue;
                    }
                    _ => {}
                }
            }

            // ── stage (c.2.2): acknowledge our TX leg is live ────────
            // KeepaliveAck arrives → peer received our Keepalive, so
            // the TX path is working. Clear the probe state and the
            // trigger-fired flag so a future stall can legitimately
            // re-fire. The dispatcher subsequently returns NoResponse
            // for KeepaliveAck, so this intercept is purely a side
            // channel for TX-health signalling.
            if header.family == FrameFamily::Control as u8
                && header.msg_type == ControlMsg::KeepaliveAck as u16
            {
                if pending_keepalive_probe.is_armed() {
                    timers.note_keepalive_ack(tokio::time::Instant::now());
                }
                self.logger.debug(
                    "session.keepalive.ack_received",
                    format!(
                        "peer_id={} pending_was_set={}",
                        hex_short(&self.peer_id),
                        pending_keepalive_probe.is_armed()
                    ),
                );
                pending_keepalive_probe.clear();
                keepalive_probe_trigger.clear();
                keepalive_swap_attempts = 0;
                keepalive_last_probe_spawned = false;
            }

            // ── Intercept RPC responses before general dispatch ───────────────
            //
            // (475.6): V1 `FindNodeResponse` removed —
            // the discovery walker uses `FindNodeV2Response` and
            // `ResolveTransportResponse` +.
            if Self::consume_rpc_response(&header, body, &mut pending_responses) {
                continue;
            }

            // ── Dispatch ─────────────────────────────────────────────────────
            // Dispatch runs SYNCHRONOUSLY on this loop: every millisecond a
            // handler spends here delays every frame queued behind this one
            // on the ordered stream — including REALTIME call media. The
            // rt_trace probe names slow handlers on a live stand (the
            // call-RTT-spike investigation); off = one relaxed load.
            let rt_trace_t0 = crate::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
            let rt_trace_body_len = body.len();
            let result = if header.family == FrameFamily::Routing as u8
                && header.msg_type == veil_proto::family::RoutingMsg::RoutePressure as u16
                && self.crypto.rx_cipher.is_some()
            {
                self.dispatcher
                    .dispatch_on_session(&header, body, self.peer_id, &session_owner)
            } else {
                self.dispatcher.dispatch(&header, body, self.peer_id)
            };
            // A node going down sends this before dropping its transports.
            // Gateway detach alone left its sender live until keepalive/EOF,
            // so a quick restart could have replies queued to the old runner.
            // Only the authenticated canonical session may end itself, and
            // only after normal dispatch accepted the notice. Ordinary detach
            // and migration retain their gateway-only semantics.
            if matches!(result, DispatchResult::NoResponse)
                && header.family == FrameFamily::Session as u8
                && header.msg_type == SessionMsg::Detach as u16
                && matches!(
                    veil_proto::session::DetachPayload::decode(body),
                    Ok(payload) if payload.reason == veil_proto::session::detach_reason::SHUTDOWN
                )
            {
                self.logger.info(
                    "session.peer_shutdown",
                    format!(
                        "peer_id={} — authenticated shutdown; retiring this session",
                        hex_short(&self.peer_id)
                    ),
                );
                break;
            }
            if let Some(t0) = rt_trace_t0 {
                let elapsed_ms = t0.elapsed().as_millis();
                if elapsed_ms >= crate::rt_trace::SLOW_DISPATCH_MS {
                    self.logger.warn(
                        "session.rt_trace.slow_dispatch",
                        format!(
                            "peer_id={} family={} msg={} len={rt_trace_body_len} \
                             elapsed_ms={elapsed_ms}",
                            hex_short(&self.peer_id),
                            header.family,
                            header.msg_type,
                        ),
                    );
                }
            }

            // `process_dispatch_result` returns `true` when the runner
            // loop should break (session close due to cipher error / fatal
            // write error).
            if self.process_dispatch_result(
                result,
                &wire_tx,
                &mut rekey,
                &mut mlkem_rekey,
                &mut bp_signal,
                &mut write_error_count,
            ) {
                break;
            }
        }
        // ── b: writer task teardown ──────────────────────────
        // Loop exited (peer FIN, write error, ban, etc.). Drop wire_tx
        // so the writer task's `wire_rx.recv.await` returns None on
        // its next iteration; writer cleanly drains any pending bytes
        // shuts down its WriteHalf, and the JoinHandle resolves. We
        // await it so the WriteHalf is fully closed (peer sees clean
        // FIN) before run returns and the session-glue layer drops
        // its frame of reference. Best-effort: timeout if writer has
        // its own pathology, since we don't want to leak run callers.
        Self::stop_writer(wire_tx, &mut writer_handle).await;
    }

    /// Close the wire channel and wait for the writer task, then make sure it
    /// is gone either way.
    ///
    /// Dropping `wire_tx` is what lets the writer drain what is queued, shut
    /// its write half and resolve, so the peer sees a clean FIN. The bound is
    /// there because a writer with its own pathology must not hold `run`'s
    /// caller; the abort is there because a bound that merely stops WAITING
    /// leaves the task running, which is the leak it was supposed to prevent.
    ///
    /// Called on every exit from the session loop — the ordinary one and each
    /// early return. Eleven of those returns used to skip it entirely, leaving
    /// the writer task and the socket write half alive with nobody holding a
    /// handle to them (report9 V-12).
    async fn stop_writer(wire_tx: mpsc::Sender<WireBlob>, writer_handle: &mut OwnedWriter) {
        drop(wire_tx);
        if tokio::time::timeout(std::time::Duration::from_secs(5), &mut *writer_handle)
            .await
            .is_err()
        {
            writer_handle.0.abort();
            let _ = (&mut *writer_handle).await;
        }
    }

    fn record_violation(&self, reason: &str) {
        self.logger.warn(
            "session.violation",
            format!("peer_id={} reason={reason}", hex_short(&self.peer_id)),
        );
        // Lock ordering: ban_list → violation_tracker (matches dispatcher convention).
        let mut ban_list = lock!(self.ban_list);
        let mut tracker = lock!(self.violation_tracker);
        tracker.record_with_log(
            self.peer_id,
            &mut ban_list,
            &*self.logger as &dyn veil_abuse::AbuseLogger,
        );
    }

    /// Epic 459 transport-swap plumbing.  Tears down the OLD writer
    /// task + channel and spawns a fresh one against the new transport,
    /// preserving ALL AEAD state (`tx_cipher` / `rx_cipher` /
    /// `session_id` stay on `self`).
    ///
    /// **Safety of the swap point**: caller (the `NextInput::SwapStream`
    /// arm in `run`) is **between frames** — no partial header has been
    /// consumed and the priority-queue flush has already completed.
    /// In-flight bytes cannot tear across transports.
    ///
    /// The peer's side must have already swapped its own stream at
    /// the matching protocol moment; cross-peer coordination is the
    /// responsibility of the controller (Epic 459 handoff FSM).
    ///
    /// Returns the new `(read_half, wire_tx, writer_handle)` tuple
    /// — caller rebinds its three locals.
    async fn swap_transport_plumbing(
        &self,
        new_stream: veil_transport::BoxIoStream,
        old_wire_tx: mpsc::Sender<WireBlob>,
        mut old_writer_handle: OwnedWriter,
        source: Option<Arc<local_primary_write::PrimaryWriteState>>,
        relay_status: Option<Arc<crate::local_datagram_status::LocalDatagramStatus>>,
    ) -> (
        tokio::io::ReadHalf<veil_transport::BoxIoStream>,
        mpsc::Sender<WireBlob>,
        OwnedWriter,
    ) {
        self.logger.info(
            "session.transport_swapped",
            format!(
                "peer_id={} session preserved across transport handover",
                hex_short(&self.peer_id)
            ),
        );
        // Drop wire_tx first → writer's `wire_rx.recv.await` returns
        // None → writer cleanly exits → JoinHandle resolves.
        Self::stop_writer(old_wire_tx, &mut old_writer_handle).await;
        let (new_read, new_write) = tokio::io::split(new_stream);
        let (new_tx, new_rx) = mpsc::channel::<WireBlob>(WIRE_CHANNEL_CAPACITY);
        let new_writer_handle = OwnedWriter(tokio::spawn(writer_task(
            new_write,
            new_rx,
            None,
            WriterFeedback {
                source,
                relay_status,
            },
            self.metrics.clone(),
            Arc::clone(&self.logger),
            hex_short(&self.peer_id),
        )));
        (new_read, new_tx, new_writer_handle)
    }

    /// Handle the six DispatchResult variants emitted by
    /// `FrameDispatcher::dispatch`.
    ///
    /// Returns `true` if the caller's run-loop should `break`
    /// (cipher error during response encryption, or push_wire fatal
    /// error).  Returns `false` otherwise — caller continues the loop.
    fn dispatch_reliable_frame(
        &mut self,
        child: [u8; 32],
        frame: &[u8],
        replies: &mut reliable_streams::Replies,
        streams: &mut reliable_streams::ReliableStreams,
        timers: &mut crate::timers::SessionTimers,
    ) -> bool {
        let Ok(h) = decode_header(frame) else {
            return true;
        };
        if h.body_len
            .saturating_add(veil_crypto::session_cipher::AEAD_OVERHEAD as u32)
            > self.max_frame_body
        {
            self.record_violation("reliable child frame exceeds session body limit");
            return true;
        }
        if let Err(reason) = streams.incoming(frame, reliable_streams::Route::Child(child)) {
            self.record_violation(reason);
            return true;
        }
        let now = tokio::time::Instant::now();
        timers.note_rx_activity(now);
        timers.note_frame_received(now);
        let bytes = (frame.len() + veil_crypto::session_cipher::AEAD_OVERHEAD + 2) as u64;
        if let Some(m) = &self.metrics {
            m.add_transport_bytes_rx(bytes);
            m.add_transport_bytes_rx_family(h.family, h.msg_type, bytes);
        }
        let dispatch_started = crate::rt_trace::stage_start();
        let result =
            self.dispatcher
                .dispatch(&h, &frame[veil_proto::header::HEADER_SIZE..], self.peer_id);
        if let Some(started) = dispatch_started {
            let elapsed_ms = started.elapsed().as_millis();
            if elapsed_ms >= crate::rt_trace::SLOW_DISPATCH_MS {
                self.logger.warn("session.rt_trace.slow_dispatch", format!(
                    "peer_id={} carrier=reliable family={} msg={} len={} elapsed_ms={elapsed_ms}",
                    hex_short(&self.peer_id), h.family, h.msg_type, h.body_len));
            }
        }
        match result {
            DispatchResult::Response(response) => {
                crate::frame_diag::note_metadata(&self.peer_id, &response, "child_response");
                // A slow IPC reader may make the dispatcher respond with Close.
                // Keep that close abortable until the remote receipt arrives.
                streams.admitted(&response, reliable_streams::Route::Child(child));
                if let Err(reason) = replies.push(child, response) {
                    self.record_violation(reason);
                    return true;
                }
                streams.dispatched(&h);
                false
            }
            DispatchResult::Violation(reason) => {
                self.record_violation(&reason);
                true
            }
            DispatchResult::RateLimited => true,
            DispatchResult::NoResponse => {
                streams.dispatched(&h);
                false
            }
            _ => true,
        }
    }

    /// Full writer admission is ordinary backpressure. A queued reply consumes
    /// no nonce or bandwidth until both queue/byte reservation and commit.
    fn flush_reliable_replies(
        &self,
        ready: Option<&reliable_session::ReliableReady>,
        replies: &mut reliable_streams::Replies,
        rekey: &mut crate::rekey_context::RekeyContext,
        mlkem_rekey: &mut crate::mlkem_rekey_context::MlKemRekeyContext,
    ) -> Result<Option<std::time::Instant>, [u8; 32]> {
        use crate::reliable_frames::FrameReservationError;
        while let Some((child, _)) = replies.front() {
            let Some(ready) = ready.filter(|ready| ready.id() == child) else {
                return Err(child);
            };
            let (frame, bytes) = match replies.try_flush(&ready.handle(), |bytes| {
                self.dispatcher.allow_outbound_bandwidth(bytes)
            }) {
                Ok(Some(sent)) => sent,
                Ok(None) => break,
                Err(FrameReservationError::Full) => {
                    return Ok(Some(
                        std::time::Instant::now() + std::time::Duration::from_millis(10),
                    ));
                }
                Err(_) => return Err(child),
            };
            crate::frame_diag::note_chunk_frame_at(
                "transport_selected",
                Some(&self.local_node_id),
                &frame,
            );
            crate::frame_diag::note_metadata_at(
                &self.local_node_id,
                &self.peer_id,
                &frame,
                "child_admitted",
            );
            self.dispatcher.capture_outbound(self.peer_id, &frame);
            if let Some(m) = &self.metrics {
                m.add_transport_bytes_tx(bytes as u64);
            }
            rekey.record_bytes(bytes as u64);
            mlkem_rekey.record_bytes(bytes as u64);
        }
        Ok(None)
    }

    /// Child records and the canonical stream share the same peer-scoped RPC
    /// table. Consuming a response must not depend on its physical carrier.
    fn consume_rpc_response(
        header: &FrameHeader,
        body: &[u8],
        pending: &mut crate::pending_response_table::PendingResponseTable,
    ) -> bool {
        if header.family == FrameFamily::Discovery as u8
            && matches!(
                DiscoveryMsg::try_from(header.msg_type),
                Ok(DiscoveryMsg::FindValueResponse
                    | DiscoveryMsg::FindNodeV2Response
                    | DiscoveryMsg::ResolveTransportResponse)
            )
            && let Some(tx) = pending.take(header.request_id)
        {
            let _ = tx.send(Some(body.to_vec()));
            true
        } else {
            false
        }
    }

    fn process_dispatch_result(
        &mut self,
        result: DispatchResult,
        wire_tx: &mpsc::Sender<WireBlob>,
        rekey: &mut crate::rekey_context::RekeyContext,
        mlkem_rekey: &mut crate::mlkem_rekey_context::MlKemRekeyContext,
        bp_signal: &mut crate::backpressure_signal::BackpressureSignal,
        write_error_count: &mut crate::write_error_tracker::WriteErrorTracker,
    ) -> bool {
        match result {
            DispatchResult::Response(resp_bytes) => {
                // Never advance the implicit AEAD nonce unless the encrypted
                // frame has a writer slot. Dropping after encryption permanently
                // desynchronises every later frame on this session.
                if wire_tx.capacity() == 0 {
                    return false;
                }
                let planned_wire_len = if self.crypto.tx_cipher.is_some() {
                    match encrypted_wire_len(resp_bytes.len()) {
                        Some(n) => n,
                        None => return true,
                    }
                } else {
                    resp_bytes.len()
                };
                // Apply bandwidth limiting before encryption for the same nonce
                // safety reason as the pq-drain path.
                if !self.dispatcher.allow_outbound_bandwidth(planned_wire_len) {
                    return false;
                }
                // Only locally generated session/control responses get the
                // bounded control budget. Remote header priority is ignored.
                let control = decode_header(&resp_bytes).is_ok_and(|h| {
                    h.family == FrameFamily::Session as u8 || h.family == FrameFamily::Control as u8
                });
                // Capture the plaintext response before any encryption.
                crate::frame_diag::note_metadata(&self.peer_id, &resp_bytes, "response_selected");
                crate::frame_diag::note_chunk_frame_at(
                    "transport_selected",
                    Some(&self.local_node_id),
                    &resp_bytes,
                );
                self.dispatcher.capture_outbound(self.peer_id, &resp_bytes);
                let metadata = crate::frame_diag::prepare_metadata(
                    Some(&self.local_node_id),
                    &self.peer_id,
                    &resp_bytes,
                    "response_admitted",
                );
                // Encrypt the response body if the session uses encryption.
                let wire_bytes = if let Some(cipher) = self.crypto.tx_cipher.as_mut() {
                    match apply_tx_cipher(&resp_bytes, cipher) {
                        Some(enc) => enc,
                        None => return true, // cipher/header error — close session
                    }
                } else {
                    veil_bufpool::pooled_shared_from_vec(resp_bytes)
                };

                let resp_len = wire_bytes.len() as u64;
                if let Some(m) = &self.metrics {
                    m.add_transport_bytes_tx(resp_len);
                }
                rekey.record_bytes(resp_len);
                mlkem_rekey.record_bytes(resp_len);
                if Self::push_wire_classified(wire_tx, wire_bytes, &self.metrics, control, None)
                    .is_err()
                {
                    self.on_primary_write_error(write_error_count);
                    return true;
                }
                if let Some(metadata) = metadata {
                    metadata.emit();
                }
            }
            DispatchResult::NoResponse => {}
            DispatchResult::Violation(reason) => {
                self.record_violation(&reason);
                // Do NOT close the session on a single violation —
                // the ban list will handle repeated offenders.
            }
            DispatchResult::RateLimited => {
                // Send a Backpressure signal at most once per cooldown.
                // Excess frames are silently dropped — no violation, no ban.
                log::debug!(
                    "LIMIT rate_limited: inbound frame DROPPED from peer {} \
                     (over capacity / relay congestion-shed)",
                    hex_short(&self.peer_id),
                );
                let now = std::time::Instant::now();
                if bp_signal.try_arm(now) {
                    // Backpressure is an expected congestion signal on busy
                    // streams.  Keep the signal itself, but do not WARN-flood
                    // embedded/mobile hosts; stdout/logcat backpressure can
                    // become the bottleneck under high-rate synthetic tests.
                    log::debug!(
                        "LIMIT rate_limited: backpressure ARMED -> peer {} \
                         — sustained inbound exceeds capacity",
                        hex_short(&self.peer_id),
                    );
                    // Fire-and-forget means "skip before encryption" when the
                    // writer is saturated — never seal then drop, which burns an
                    // implicit AEAD nonce and makes the peer close the session.
                    if wire_tx.capacity() == 0 {
                        return false;
                    }
                    let bp_hdr = veil_proto::header::FrameHeader::new(
                        veil_proto::family::FrameFamily::Control as u8,
                        veil_proto::family::ControlMsg::Backpressure as u16,
                    );
                    let bp_frame = veil_proto::codec::encode_header(&bp_hdr).to_vec();
                    let wire_bytes = if let Some(cipher) = self.crypto.tx_cipher.as_mut() {
                        match apply_tx_cipher(&bp_frame, cipher) {
                            Some(enc) => enc,
                            None => return true,
                        }
                    } else {
                        veil_bufpool::pooled_shared_from_vec(bp_frame)
                    };
                    // backpressure signal is fire-and-forget;
                    // a stalled write here is a strong indication
                    // the peer's recv buffer is itself full — ironic
                    // because that's the case the BP signal exists to
                    // mitigate.  Use the timeout-wrapped write so a
                    // stalled BP send doesn't pin the entire runner;
                    // metric increments either way (visible "BP signal
                    // skipped because peer was already saturated").
                    let _ = Self::push_wire(wire_tx, wire_bytes, &self.metrics);
                }
            }
            DispatchResult::NotHandled => {
                // Session-layer frames (e.g. handshake replay) are silently
                // ignored post-handshake.
            }
            DispatchResult::SolvePow(challenge) => {
                // Spawn a blocking task to solve the PoW puzzle, then route the
                // PowResponse back toward the acceptor.
                use veil_proto::{
                    budget::MAX_POW_ACTIVE_DIFFICULTY_SUM, family::RoutingMsg,
                    routing::PowResponsePayload,
                };
                use veil_routing::pow::solve_pow;
                // Inline helper: encode a FAMILY_ROUTING frame.
                // (Previously `crate::node::dispatcher::encode_routing_frame`;
                // inlined here to avoid veil-session→veilcore dep.)
                fn encode_routing_frame(msg: RoutingMsg, body: &[u8]) -> Vec<u8> {
                    use veil_proto::codec::encode_header;
                    use veil_proto::family::FrameFamily;
                    use veil_proto::header::{FrameHeader, HEADER_SIZE};
                    let mut hdr = FrameHeader::new(FrameFamily::Routing as u8, msg as u16);
                    hdr.body_len = body.len() as u32;
                    let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
                    out.extend_from_slice(&encode_header(&hdr));
                    out.extend_from_slice(body);
                    out
                }

                // Global cap on concurrent blocking solver tasks.
                let permit = match self.dispatcher.pow_solver_semaphore().try_acquire_owned() {
                    Ok(p) => p,
                    Err(_) => {
                        self.dispatcher.logger().warn(
                            "session.solve_pow",
                            "solver semaphore full — dropping challenge",
                        );
                        return false;
                    }
                };

                // Cap total difficulty in flight.  Safety: fetch_add
                // returns the *previous* value, so `prev + difficulty`
                // is the new value after the add.  This check is
                // correct even under concurrency: each thread atomically
                // reserves its slice of the budget and then immediately
                // verifies it didn't exceed the cap.
                let difficulty = u64::from(challenge.difficulty);
                let budget = self.dispatcher.pow_active_difficulty();
                let prev = budget.fetch_add(difficulty, std::sync::atomic::Ordering::Relaxed);
                if prev + difficulty > MAX_POW_ACTIVE_DIFFICULTY_SUM {
                    budget.fetch_sub(difficulty, std::sync::atomic::Ordering::Relaxed);
                    self.dispatcher.logger().warn(
                        "session.solve_pow",
                        format!(
                            "difficulty budget exceeded (in_flight={prev}, requested={difficulty}) — dropping challenge"
                        ),
                    );
                    return false;
                }
                // RAII guard — decrements budget on drop regardless of
                // how the task exits (early return, panic, cancellation).
                let budget_guard = BudgetGuard {
                    budget: Arc::clone(&budget),
                    difficulty,
                };

                let dispatcher = Arc::clone(&self.dispatcher);
                let sender_peer_id = self.peer_id;
                tokio::spawn(async move {
                    // permit released when task ends.
                    let _permit = permit;
                    let _budget_guard = budget_guard;
                    let rid = challenge.requester_node_id;
                    let cn = challenge.challenge_nonce;
                    let acceptor = challenge.acceptor_node_id;
                    let diff_u8 = challenge.difficulty;
                    let solution =
                        match tokio::task::spawn_blocking(move || solve_pow(&rid, &cn, diff_u8))
                            .await
                        {
                            Ok(s) => s,
                            Err(e) => {
                                dispatcher.logger().warn(
                                    "session.solve_pow",
                                    format!("spawn_blocking panicked: {e}"),
                                );
                                // do NOT send a zero-solution PowResponse —
                                // the acceptor would treat it as a Violation.
                                // Simply drop the challenge.
                                return;
                            }
                        };

                    let resp = PowResponsePayload {
                        requester_node_id: rid,
                        acceptor_node_id: acceptor,
                        challenge_nonce: cn,
                        solution_nonce: solution,
                    };
                    let frame = encode_routing_frame(RoutingMsg::PowResponse, &resp.encode());
                    if let Some(reg) = dispatcher.session_tx_registry() {
                        // DEADLOCK FIX (audit 2026-05-29): snapshot the
                        // route-cache fallback hop BEFORE taking the
                        // session_tx_registry write lock, matching the
                        // canonical route_cache→registry order in
                        // routing.rs.  Holding registry-write while
                        // acquiring route_cache-read (the prior order)
                        // could deadlock against a thread taking them in
                        // canonical order.
                        let next_hop = rlock!(dispatcher.route_cache()).lookup(&acceptor);
                        // Read lock: send_to/get_sender take &self (tx_registry's
                        // send-path contract), so concurrent PoW responses to
                        // different acceptors run in parallel. (audit cycle-8 F5.)
                        let guard = rlock!(reg);
                        // Try direct session to acceptor first; fall back
                        // via route cache then via the peer who sent
                        // us the challenge.
                        if !guard.send_to(
                            &acceptor,
                            veil_proto::header::priority::INTERACTIVE,
                            frame.clone(),
                        ) {
                            let dest = next_hop.unwrap_or(sender_peer_id);
                            guard.send_to(&dest, veil_proto::header::priority::INTERACTIVE, frame);
                        }
                    }
                });
            }
        }
        false
    }
}

use veil_util::hex_short;

// ── tests ─────────────────────────────────────────────────────────────────────
//
// NB: there is no separate `runner_tests.rs` file — an earlier comment here
// claimed the test module was extracted to a sibling file via `#[path]`, but no
// such file or attribute exists. Runner unit tests live inline in `#[cfg(test)]`
// modules in this file (e.g. `m1_empty_frame_aead_tests`) and in the
// `veil-session-integration-tests` crate.

#[cfg(test)]
#[path = "outbox_close_tests.rs"]
mod outbox_close_tests;

#[cfg(test)]
mod m1_empty_frame_aead_tests {
    use super::*;
    use veil_proto::header::HEADER_SIZE;

    /// cycle-7 M1: a header-only control frame (body_len == 0) MUST be
    /// AEAD-sealed when a cipher is present — it grows by exactly the AEAD tag
    /// and decodes/opens back to empty plaintext — rather than being returned
    /// verbatim and unauthenticated (the previous behaviour that let an on-path
    /// attacker forge Keepalive / RekeyKeptInit / MlKemRekeyAck on a
    /// plaintext-TCP link).
    #[test]
    fn empty_control_frame_is_sealed_not_passed_through() {
        const AEAD_OVERHEAD: usize = veil_crypto::session_cipher::AEAD_OVERHEAD;
        let key = [0x11u8; 32];
        let mut tx = SessionCipher::new(&key, true);

        // A header-only frame: full header, zero body.
        let hdr = FrameHeader::new(0u8, 0u16);
        let frame = encode_header(&hdr).to_vec();
        assert_eq!(frame.len(), HEADER_SIZE);

        let sealed = apply_tx_cipher(&frame, &mut tx).expect("empty frame must seal");
        let bytes = sealed.as_slice();
        assert_eq!(
            bytes.len(),
            HEADER_SIZE + AEAD_OVERHEAD,
            "empty control frame must carry a 16-byte AEAD tag, not pass through verbatim"
        );

        let out_hdr = decode_header(bytes).expect("decode sealed header");
        assert_eq!(
            out_hdr.body_len as usize, AEAD_OVERHEAD,
            "body_len must reflect the AEAD tag length"
        );

        // Round-trip: a peer cipher with the same key opens it to empty plaintext.
        let mut rx = SessionCipher::new(&key, true);
        let aad = veil_proto::codec::frame_aad(&out_hdr);
        let pt = rx
            .open(&bytes[HEADER_SIZE..], &aad)
            .expect("sealed empty frame must open");
        assert!(pt.is_empty(), "sealed empty frame opens to empty plaintext");
    }

    #[test]
    fn several_encrypted_frames_share_one_padding_bucket_and_stay_parseable() {
        let padding_was_enabled = padding_enabled();
        set_padding_enabled(true);
        let key = [0x22u8; 32];
        let mut tx = SessionCipher::new(&key, true);
        let bodies = [vec![0xA1; 300], vec![0xB2; 300], vec![0xC3; 300]];
        let mut wire = Vec::with_capacity(1300);

        for (i, body) in bodies.iter().enumerate() {
            let mut hdr = FrameHeader::new(FrameFamily::Control as u8, i as u16 + 1);
            hdr.body_len = body.len() as u32;
            let mut frame = encode_header(&hdr).to_vec();
            frame.extend_from_slice(body);
            let sealed = apply_tx_cipher(&frame, &mut tx).expect("seal real frame");
            wire.extend_from_slice(&sealed);
        }

        let allocated = wire.as_ptr();
        append_wire_padding(&mut wire, Some(&mut tx));
        assert_eq!(wire.as_ptr(), allocated);
        assert_eq!(wire.len(), 1300, "three small real frames share one bucket");

        let mut rx = SessionCipher::new(&key, true);
        let mut cursor = 0usize;
        let mut opened = Vec::new();
        while cursor < wire.len() {
            let hdr = decode_header(&wire[cursor..]).expect("decode concatenated header");
            let frame_len = HEADER_SIZE + hdr.body_len as usize;
            let body_start = cursor + HEADER_SIZE;
            let body_end = cursor + frame_len;
            let aad = veil_proto::codec::frame_aad(&hdr);
            let plaintext = rx
                .open(&wire[body_start..body_end], &aad)
                .expect("open concatenated frame in cipher order");
            opened.push((hdr.family, hdr.msg_type, plaintext));
            cursor = body_end;
        }

        assert_eq!(opened.len(), 4, "three real frames plus one padding frame");
        for (i, expected) in bodies.iter().enumerate() {
            assert_eq!(opened[i].2, *expected);
        }
        assert_eq!(opened[3].0, FrameFamily::Session as u8);
        assert_eq!(opened[3].1, SessionMsg::Padding as u16);
        set_padding_enabled(padding_was_enabled);
    }
}

#[cfg(test)]
mod realtime_lane_frame_tests {
    use super::*;

    #[test]
    fn local_primary_protects_own_background_on_other_links_but_not_transit_or_other_nodes() {
        use veil_proto::{
            family::RelayChainMsg,
            priority::{BACKGROUND, INTERACTIVE, REALTIME},
        };
        let mut registry = crate::SessionTxRegistry::new();
        let primary = registry.register([0xA1; 32]);
        let other_link = registry.register([0xB1; 32]);
        let mut other_node = crate::SessionTxRegistry::new();
        let unrelated = other_node.register([0xC1; 32]);
        let encoded = frame(
            FrameFamily::RelayChain,
            RelayChainMsg::CircuitData as u16,
            &[0x81; 200],
        );
        let mut pq = PriorityQueue::with_default_weights();
        enqueue_outbox_envelope(
            &mut pq,
            (
                INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(encoded.clone()),
            )
                .into(),
            Some(primary.source_activity()),
        );
        assert!(
            !other_link
                .source_activity()
                .active(std::time::Instant::now()),
            "transit cannot activate source policy"
        );
        enqueue_outbox_envelope(
            &mut pq,
            (REALTIME, veil_bufpool::pooled_shared_from_vec(encoded)).into(),
            Some(primary.source_activity()),
        );
        let now = std::time::Instant::now();
        assert!(other_link.source_activity().active(now));
        assert!(!unrelated.source_activity().active(now));
        assert!(!local_source_stream_budget::fits(
            other_link.source_activity().active(now),
            BACKGROUND,
            1,
            0,
            2000,
            false
        ));
        assert!(local_source_stream_budget::fits(
            other_link.source_activity().active(now),
            INTERACTIVE,
            7,
            0,
            60_000,
            false
        ));
        assert!(local_source_stream_budget::fits(
            unrelated.source_activity().active(now),
            BACKGROUND,
            7,
            0,
            60_000,
            false
        ));
        assert!(
            !other_link
                .source_activity()
                .active(now + std::time::Duration::from_secs(3))
        );
    }

    #[test]
    fn local_source_stream_budget_is_not_activated_by_neutral_transit() {
        use veil_proto::family::RelayChainMsg;
        let body = [0x81; 2048];
        for msg_type in [
            RelayChainMsg::CircuitData as u16,
            RelayChainMsg::CircuitDatagram as u16,
        ] {
            let encoded = frame(FrameFamily::RelayChain, msg_type, &body);
            let mut pq = PriorityQueue::with_default_weights();
            enqueue_outbox_frame(
                &mut pq,
                veil_proto::priority::INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(encoded),
            );
            assert!(!pq.local_primary_active(std::time::Instant::now()));
        }
        let mut pq = PriorityQueue::with_default_weights();
        enqueue_outbox_frame(
            &mut pq,
            veil_proto::priority::REALTIME,
            veil_bufpool::pooled_shared_from_vec(frame(
                FrameFamily::RelayChain,
                RelayChainMsg::CircuitData as u16,
                &body,
            )),
        );
        assert!(pq.local_primary_active(std::time::Instant::now()));
    }

    #[test]
    fn outgoing_expiry_keeps_original_local_primary_ingress_on_every_route() {
        use crate::frame_outbox::FrameEnvelope;
        let mut envelope = FrameEnvelope::from((
            veil_proto::priority::REALTIME,
            veil_bufpool::pooled_shared_from_vec(vec![1]),
        ));
        envelope.queued_at = std::time::Instant::now() - std::time::Duration::from_millis(150);
        let deadline = super::local_datagram_expiry(&envelope).unwrap();
        assert_eq!(
            deadline,
            envelope.queued_at + crate::priority_queue::LOCAL_PRIMARY_MAX_AGE
        );
        assert!(
            deadline.duration_since(std::time::Instant::now())
                <= std::time::Duration::from_millis(50)
        );
        // A relay sanitizes every user's local class to INTERACTIVE, even if
        // the claimed wire priority is REALTIME. Their common age is unchanged.
        envelope.frame.0 = veil_proto::priority::INTERACTIVE;
        assert!(super::local_datagram_expiry(&envelope).is_none());
    }

    #[test]
    fn outgoing_secondary_expiry_keeps_original_queue_age_without_sdk_deadline() {
        use crate::frame_outbox::FrameEnvelope;
        for priority in [veil_proto::priority::BULK, veil_proto::priority::BACKGROUND] {
            let mut envelope =
                FrameEnvelope::from((priority, veil_bufpool::pooled_shared_from_vec(vec![1])));
            envelope.queued_at -= std::time::Duration::from_millis(450);
            let deadline = envelope.queued_at + crate::priority_queue::LOSSY_REALTIME_MAX_AGE;
            assert_eq!(super::local_datagram_expiry(&envelope), Some(deadline));
            let earlier = std::time::Instant::now() + std::time::Duration::from_millis(10);
            envelope.expires_at = Some(earlier);
            assert_eq!(super::local_datagram_expiry(&envelope), Some(earlier));
            envelope.expires_at = Some(deadline + std::time::Duration::from_secs(1));
            assert_eq!(super::local_datagram_expiry(&envelope), Some(deadline));
        }
    }

    #[test]
    fn short_control_quic_expiry_keeps_admission_deadline_and_primary_cannot_extend_it() {
        use crate::frame_outbox::FrameEnvelope;
        let mut envelope = FrameEnvelope::from((
            crate::LOCAL_SIGNALING_LANE,
            veil_bufpool::pooled_shared_from_vec(vec![1]),
        ));
        let at = std::time::Instant::now() + std::time::Duration::from_millis(20);
        envelope.expires_at = Some(at);
        assert_eq!(super::local_datagram_expiry(&envelope), Some(at));
        envelope.frame.0 = veil_proto::priority::REALTIME;
        assert_eq!(super::local_datagram_expiry(&envelope), Some(at));
        envelope.expires_at = Some(at + std::time::Duration::from_secs(1));
        assert_eq!(
            super::local_datagram_expiry(&envelope),
            Some(envelope.queued_at + crate::priority_queue::LOCAL_PRIMARY_MAX_AGE)
        );
    }

    #[test]
    fn local_bulk_datagrams_cannot_consume_the_reserved_transport_space() {
        use veil_proto::priority::{BULK, INTERACTIVE, REALTIME};
        let reserve = crate::datagram_flows::MAX_FRAME_WIRE_BYTES;
        assert!(!super::local_datagram_fits(BULK, 1300, 4096));
        assert!(!super::local_datagram_fits(BULK, 1300, reserve + 1299));
        assert!(!super::local_datagram_fits(BULK, 1300, reserve + 1300));
        let capacity = veil_transport::REALTIME_DATAGRAM_BUFFER_BYTES;
        assert!(super::local_datagram_fits(BULK, 1300, capacity));
        assert!(super::local_datagram_fits(BULK, 1000, capacity - 3096));
        assert!(!super::local_datagram_fits(BULK, 1000, capacity - 3097));
        assert!(super::local_datagram_fits(BULK, reserve, capacity));
        assert!(!super::local_datagram_fits(BULK, reserve, capacity - 1));
        assert!(super::local_datagram_fits(
            INTERACTIVE,
            reserve,
            capacity - 1
        ));
        assert!(super::local_datagram_fits(REALTIME, 200, 4096));
        assert!(!super::local_datagram_fits(REALTIME, 200, 199));
        // Relayed user traffic has the same neutral queue class for every
        // application; it never receives the endpoint's content-dependent choice.
        assert!(super::local_datagram_fits(INTERACTIVE, 1300, 4096));
        assert!(!super::local_datagram_fits(INTERACTIVE, 1300, 1299));
        assert!(!super::local_datagram_fits(
            BULK,
            usize::MAX,
            usize::MAX - 1
        ));
    }
    #[test]
    fn signaling_uses_transport_space_already_reserved_from_bulk() {
        use veil_proto::ipc::{LOCAL_RECOVERABLE_DATA_LANE, LOCAL_SIGNALING_LANE};
        use veil_proto::priority::{BACKGROUND, BULK};

        let frame = 1200;
        let available = 4096;
        assert!(super::local_datagram_fits(
            LOCAL_SIGNALING_LANE,
            frame,
            available
        ));
        assert!(!super::local_datagram_fits(
            LOCAL_SIGNALING_LANE,
            frame,
            frame - 1
        ));
        for lane in [BULK, BACKGROUND, LOCAL_RECOVERABLE_DATA_LANE] {
            assert!(!super::local_datagram_fits(lane, frame, available));
        }
    }

    #[test]
    fn independent_primary_admission_bounds_stale_audio() {
        let capacity = veil_transport::REALTIME_DATAGRAM_BUFFER_BYTES;
        let maximum = crate::datagram_flows::MAX_FRAME_WIRE_BYTES;
        assert!(super::local_primary_datagram_fits(200, capacity - 3896));
        assert!(!super::local_primary_datagram_fits(200, capacity - 3897));
        assert!(super::local_primary_datagram_fits(maximum, capacity));
        assert!(!super::local_primary_datagram_fits(maximum, capacity - 1));
        assert!(!super::local_primary_datagram_fits(capacity + 1, capacity));
        // Shared/legacy paths still admit a complete primary behind a large
        // secondary cell; that compatibility reserve must not be narrowed.
        assert!(super::local_datagram_fits(
            veil_proto::priority::REALTIME,
            maximum,
            capacity - maximum,
        ));
    }

    #[tokio::test]
    async fn local_bulk_pressure_leaves_a_complete_primary_frame_in_quic() {
        use std::{
            sync::Arc,
            time::{Duration, Instant},
        };
        use tokio::io::AsyncWriteExt;
        use veil_proto::priority::{BULK, INTERACTIVE, REALTIME};
        use veil_transport::{
            context::TransportContext,
            quic::{PunchedQuicRole, promote_punched_quic},
        };
        let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let left_addr = left.local_addr().unwrap();
        let right_addr = right.local_addr().unwrap();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());
        let remote_ctx = Arc::clone(&ctx);
        let remote = tokio::spawn(async move {
            promote_punched_quic(right, left_addr, remote_ctx, PunchedQuicRole::Responder)
                .await
                .unwrap()
        });
        let connection = promote_punched_quic(left, right_addr, ctx, PunchedQuicRole::Initiator)
            .await
            .unwrap();
        let sender = connection.quic_datagrams().unwrap();
        let mut stream = connection.into_stream().unwrap();
        stream.write_all(b"veil").await.unwrap();
        let connection = remote.await.unwrap();
        let receiver = connection.quic_datagrams().unwrap();
        let _remote_stream = connection.into_stream().unwrap();
        let max_size = sender.max_size().unwrap();
        let frame = |fill| {
            let cell = veil_anonymity::circuit_wire::CircuitDataPayload {
                circuit_id: 42,
                seq: 1,
                ciphertext: vec![fill; veil_anonymity::circuit_data::CIRCUIT_PAYLOAD_BYTES],
            }
            .encode(veil_anonymity::circuit_data::CircuitCellBytes::legacy())
            .unwrap();
            let mut header = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                veil_proto::family::RelayChainMsg::CircuitDatagram as u16,
            );
            header.set_priority(INTERACTIVE);
            header.body_len = cell.len() as u32;
            let mut frame = encode_header(&header).to_vec();
            frame.extend_from_slice(&cell);
            frame
        };
        let bulk = frame(0xb2);
        let primary = frame(0xa0);
        let mut tx = crate::datagram_flows::SessionDatagramTx::new(&[7; 32], &[8; 32], true);
        let bulk_packets = tx.encode_frame(u64::from(BULK), &bulk, max_size).unwrap();
        let primary_packets = tx
            .encode_frame(u64::from(REALTIME), &primary, max_size)
            .unwrap();
        let bulk_wire: usize = bulk_packets.iter().map(Vec::len).sum();
        let primary_wire: usize = primary_packets.iter().map(Vec::len).sum();
        let mut bulk_frames = 0;
        // Current-thread runtime: no await in this admission burst, so the
        // QUIC driver cannot silently drain the queue while it is inspected.
        while super::local_datagram_fits(BULK, bulk_wire, sender.send_buffer_space()) {
            // Fresh sequences for every accepted cell, including on one flow.
            let packets = tx.encode_frame(u64::from(BULK), &bulk, max_size).unwrap();
            for packet in &packets {
                sender.send(packet).unwrap();
            }
            bulk_frames += 1;
            assert!(bulk_frames < 100);
        }
        assert!(bulk_frames > 0);
        assert!(
            sender.send_buffer_space() >= primary_wire,
            "bulk must leave room for all primary fragments, not just 4 KiB"
        );
        assert!(super::local_datagram_fits(
            REALTIME,
            primary_wire,
            sender.send_buffer_space()
        ));
        for packet in &primary_packets {
            sender.send(packet).unwrap();
        }
        let mut rx = crate::datagram_flows::SessionDatagramRx::new(&[7; 32], &[8; 32], true);
        let mut received_bulk = 0;
        let mut received_primary = false;
        tokio::time::timeout(Duration::from_secs(5), async {
            while received_bulk < bulk_frames || !received_primary {
                let packet = receiver.recv().await.unwrap();
                if let Some(frame) = rx.decode_datagram(&packet, Instant::now()).unwrap() {
                    if frame == primary {
                        received_primary = true;
                    } else {
                        assert_eq!(frame, bulk);
                        received_bulk += 1;
                    }
                }
            }
        })
        .await
        .unwrap();
    }

    use veil_proto::{
        delivery::{DeliveryEnvelope, FORWARD_REALTIME_MAX_PAYLOAD, ForwardPayload},
        recipient::Recipient,
    };

    fn frame(family: FrameFamily, msg_type: u16, body: &[u8]) -> Vec<u8> {
        let mut header = FrameHeader::new(family as u8, msg_type);
        header.body_len = body.len() as u32;
        let mut encoded = encode_header(&header).to_vec();
        encoded.extend_from_slice(body);
        encoded
    }

    fn relay_forward() -> ForwardPayload {
        ForwardPayload {
            next_hop_node_id: [2u8; 32],
            envelope: DeliveryEnvelope {
                recipient: Recipient::any([3u8; 32]),
                sender_node_id: [4u8; 32],
                src_app_id: [5u8; 32],
                app_id: [6u8; 32],
                endpoint_id: 7,
                content_id: [8u8; 32],
                created_at: 1,
                ttl_secs: 30,
                payload: vec![veil_proto::E2E_MARKER, 9, 10, 11],
                trace_id: 0,
                require_ack: false,
            },
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: Some(veil_proto::priority::REALTIME),
        }
    }

    #[test]
    fn negotiated_forward_lifetime_counts_queueing_and_restores_legacy_bytes() {
        use crate::frame_outbox::FrameEnvelope;
        use std::time::Duration;
        let body = ForwardPayload {
            traffic_class: Some(veil_proto::priority::INTERACTIVE),
            ..relay_forward()
        }
        .encode();
        let legacy = frame(FrameFamily::Delivery, DeliveryMsg::Forward as u16, &body);
        let mut envelope = FrameEnvelope::from((
            veil_proto::priority::REALTIME,
            veil_bufpool::pooled_shared_from_vec(legacy.clone()),
        ));
        let queued = envelope.queued_at;
        assert!(envelope.prepare_forward_for_peer(queued + Duration::from_secs(4), true));
        let timed = &envelope.frame.1;
        let lifetime = ForwardPayload::frame_lifetime(timed).unwrap();
        assert_eq!(lifetime.remaining, Some(Duration::from_secs(26)));
        assert!(datagram_lane_supports_frame(timed, true, true));
        assert!(!datagram_lane_supports_frame(timed, true, false));

        assert!(envelope.prepare_forward_for_peer(queued + Duration::from_secs(5), false));
        assert_eq!(&envelope.frame.1[..], &legacy);
        assert!(envelope.prepare_forward_for_peer(queued + Duration::from_secs(6), true));
        let lifetime = ForwardPayload::frame_lifetime(&envelope.frame.1).unwrap();
        assert_eq!(lifetime.remaining, Some(Duration::from_secs(24)));
        assert!(!envelope.prepare_forward_for_peer(queued + Duration::from_secs(30), true));
    }

    #[test]
    fn relayed_datagram_does_not_require_scheduling_priority() {
        let encoded = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &relay_forward().encode(),
        );
        for priority in 0..=3 {
            let mut header = decode_header(&encoded[..veil_proto::header::HEADER_SIZE]).unwrap();
            header.set_priority(priority);
            let mut neutral = encode_header(&header).to_vec();
            neutral.extend_from_slice(&encoded[veil_proto::header::HEADER_SIZE..]);
            assert!(decode_realtime_lane_frame(&neutral).is_some());
            let mut pq = PriorityQueue::with_default_weights();
            assert!(enqueue_outbox_frame(
                &mut pq,
                priority,
                veil_bufpool::pooled_shared_from_vec(neutral),
            ));
            assert_eq!(pq.peek_priority(), Some(priority));
            assert!(
                pq.pop_datagram_if(|bytes| decode_realtime_lane_frame(bytes).is_some())
                    .is_some()
            );
        }
    }

    #[test]
    fn newly_exposed_neutral_fifo_head_retries_its_datagram_transport() {
        use crate::priority_queue::HeadAdmission;
        use veil_proto::priority::INTERACTIVE;
        let ordinary = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &ForwardPayload {
                traffic_class: None,
                ..relay_forward()
            }
            .encode(),
        );
        let transit = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &ForwardPayload {
                traffic_class: Some(INTERACTIVE),
                ..relay_forward()
            }
            .encode(),
        );
        assert!(!datagram_lane_supports_frame(&ordinary, true, true));
        assert!(datagram_lane_supports_frame(&transit, true, true));
        let expected = ForwardPayload::decode(&ordinary[veil_proto::HEADER_SIZE..]).unwrap();
        let assert_ordinary = |bytes: &[u8]| {
            let lifetime = ForwardPayload::frame_lifetime(bytes).unwrap();
            assert!(lifetime.remaining.is_some_and(|budget| !budget.is_zero()));
            let delivered = ForwardPayload::decode(&bytes[veil_proto::HEADER_SIZE..]).unwrap();
            assert_eq!(delivered, expected);
        };
        for capabilities in [None, Some((true, false)), Some((true, true))] {
            let mut pq = PriorityQueue::with_default_weights();
            for bytes in [&ordinary, &transit, &ordinary] {
                enqueue_outbox_frame(
                    &mut pq,
                    INTERACTIVE,
                    veil_bufpool::pooled_shared_from_vec(bytes.clone()),
                );
            }
            // The first datagram pass cannot skip the ordinary FIFO head.
            assert!(
                pq.pop_datagram_if(|bytes| datagram_lane_supports_frame(bytes, true, true))
                    .is_none()
            );
            let mut ordinary_count = 0;
            while let Some(envelope) = pq.pop_admitted_envelope(|_, bytes, _, _| {
                if retry_datagram_head(bytes, capabilities, ordinary_count > 0) {
                    HeadAdmission::FlushBatch
                } else {
                    HeadAdmission::Allow
                }
            }) {
                if ordinary_count == 1 {
                    assert_eq!(&envelope.frame.1[..], &transit[..]);
                } else {
                    assert_ordinary(&envelope.frame.1);
                }
                ordinary_count += 1;
            }
            if capabilities == Some((true, true)) {
                assert_eq!(ordinary_count, 1);
                assert_eq!(pq.len(), 2);
                assert_eq!(
                    &pq.pop_datagram_if(|bytes| datagram_lane_supports_frame(bytes, true, true))
                        .unwrap()
                        .1[..],
                    &transit[..]
                );
                assert_ordinary(&pq.pop().unwrap());
            } else {
                // Legacy/unsupported transports keep the ordered compatibility
                // path and cannot spin forever on an unsupported FIFO head.
                assert_eq!(ordinary_count, 3);
            }
            assert!(pq.is_empty());
        }
        // If the preceding datagram attempt failed at this same head, retain
        // canonical compatibility instead of endlessly retrying the child.
        assert!(!retry_datagram_head(&transit, Some((true, true)), false));
    }

    #[test]
    fn neutral_circuits_have_independent_replay_and_fragment_state() {
        use veil_anonymity::{circuit_data::CircuitCellBytes, circuit_wire::CircuitDataPayload};
        use veil_proto::{
            family::RelayChainMsg,
            priority::{BULK, INTERACTIVE, REALTIME},
        };
        let cell = |circuit_id, size| {
            let body = CircuitDataPayload {
                circuit_id,
                seq: 7,
                ciphertext: vec![0x81; size],
            }
            .encode(CircuitCellBytes::new(size).unwrap())
            .unwrap();
            let mut header = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitDatagram as u16,
            );
            header.set_priority(INTERACTIVE);
            header.body_len = body.len() as u32;
            let mut frame = encode_header(&header).to_vec();
            frame.extend_from_slice(&body);
            frame
        };
        let selected = |frame: &[u8], priority| {
            let (header, body, kind) = decode_realtime_lane_frame(frame).unwrap();
            assert_eq!(header.priority(), INTERACTIVE);
            super::local_datagram_flow(priority, body, kind)
        };
        let delayed = cell(0, 1500);
        let other = cell(u32::MAX, 1024);
        assert_eq!(selected(&delayed, REALTIME), u64::from(REALTIME));
        assert_eq!(selected(&other, BULK), u64::from(BULK));
        let mut tx = crate::datagram_flows::SessionDatagramTx::new(&[7; 32], &[8; 32], true);
        let mut rx = crate::datagram_flows::SessionDatagramRx::new(&[7; 32], &[8; 32], true);
        let now = std::time::Instant::now();
        let pending = tx
            .encode_frame(selected(&delayed, INTERACTIVE), &delayed, 1200)
            .unwrap();
        assert_eq!(rx.decode_datagram(&pending[0], now).unwrap(), None);
        // Same neutral scheduling class, well beyond a shared replay window
        // and assembly quota. No local priority or application role is used.
        for _ in 0..4096 {
            let packets = tx
                .encode_frame(selected(&other, INTERACTIVE), &other, 1200)
                .unwrap();
            assert_eq!(
                rx.decode_datagram(&packets[0], now).unwrap(),
                Some(other.clone())
            );
        }
        for _ in 0..128 {
            let frame = cell(u32::MAX, 1500);
            let packets = tx
                .encode_frame(selected(&frame, INTERACTIVE), &frame, 1200)
                .unwrap();
            assert_eq!(rx.decode_datagram(&packets[0], now).unwrap(), None);
        }
        assert_eq!(rx.decode_datagram(&pending[1], now).unwrap(), Some(delayed));
        assert_eq!(
            rx.decode_datagram(&pending[0], now),
            Err(crate::realtime_datagram::RealtimeDatagramError::Replay)
        );
    }

    #[test]
    fn circuit_datagrams_are_generic_exact_and_reliable_cells_stay_ordered() {
        use veil_anonymity::{circuit_data::CircuitCellBytes, circuit_wire::CircuitDataPayload};
        use veil_proto::{family::RelayChainMsg, priority::INTERACTIVE};
        for size in [1024, 2048, 16384] {
            let cell = CircuitCellBytes::new(size).unwrap();
            let body = CircuitDataPayload {
                circuit_id: 42,
                seq: 7,
                ciphertext: vec![0x81; size],
            }
            .encode(cell)
            .unwrap();
            let mut header = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitDatagram as u16,
            );
            header.set_priority(INTERACTIVE);
            header.body_len = body.len() as u32;
            let mut bytes = encode_header(&header).to_vec();
            bytes.extend_from_slice(&body);
            let (_, decoded, kind) = decode_realtime_lane_frame(&bytes).unwrap();
            assert_eq!(kind, RealtimeLaneFrameKind::CircuitDatagram);
            assert_eq!(decoded, body);
            let mut pq = PriorityQueue::with_default_weights();
            assert!(enqueue_outbox_frame(
                &mut pq,
                INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(bytes.clone())
            ));
            let fallback =
                circuit_datagram_stream_fallback(veil_bufpool::pooled_shared_from_vec(bytes));
            let header = decode_header(&fallback[..veil_proto::header::HEADER_SIZE]).unwrap();
            assert_eq!(header.msg_type, RelayChainMsg::CircuitData as u16);
            assert_eq!(header.priority(), INTERACTIVE);
            assert_eq!(&fallback[veil_proto::header::HEADER_SIZE..], body);
            assert!(decode_realtime_lane_frame(&fallback).is_none());
            let reliable = frame(
                FrameFamily::RelayChain,
                RelayChainMsg::CircuitData as u16,
                &body,
            );
            assert!(!enqueue_outbox_frame(
                &mut pq,
                INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(reliable.clone())
            ));
            assert_eq!(
                circuit_datagram_stream_fallback(veil_bufpool::pooled_shared_from_vec(
                    reliable.clone()
                ))
                .as_ref(),
                reliable
            );
            for malformed in [&body[..body.len() - 1], &[0u8; 10][..]] {
                assert!(
                    decode_realtime_lane_frame(&frame(
                        FrameFamily::RelayChain,
                        RelayChainMsg::CircuitDatagram as u16,
                        malformed
                    ))
                    .is_none()
                );
            }
            let mut trailing = body.clone();
            trailing.push(0);
            assert!(
                decode_realtime_lane_frame(&frame(
                    FrameFamily::RelayChain,
                    RelayChainMsg::CircuitDatagram as u16,
                    &trailing
                ))
                .is_none()
            );
        }
    }

    #[test]
    fn accepts_one_exact_realtime_app_frame() {
        let encoded = frame(FrameFamily::App, AppMsg::AppRtData as u16, b"media");
        let (header, body, kind) = decode_realtime_lane_frame(&encoded).unwrap();
        assert_eq!(header.msg_type, AppMsg::AppRtData as u16);
        assert_eq!(body, b"media");
        assert_eq!(kind, RealtimeLaneFrameKind::DirectApp);
    }

    #[test]
    fn accepts_canonical_loss_tolerant_relay_forward() {
        let encoded = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &relay_forward().encode(),
        );
        let (header, _, kind) = decode_realtime_lane_frame(&encoded).unwrap();
        assert_eq!(header.msg_type, DeliveryMsg::Forward as u16);
        assert_eq!(kind, RealtimeLaneFrameKind::RelayForward);
    }

    #[test]
    fn compact_relay_media_fits_one_physical_quic_datagram() {
        const NEGOTIATED_DATAGRAM_SIZE: usize = 1382;
        const MEDIA_CELL_MAX: usize = 1000;
        const MEDIA_SEAL_OVERHEAD: usize = 4 + 8 + 8 + 16;

        let mut forward = relay_forward();
        forward.envelope.payload = vec![0u8; MEDIA_CELL_MAX + MEDIA_SEAL_OVERHEAD];
        forward.envelope.payload[..4].copy_from_slice(&veil_proto::ipc::RELAY_MEDIA_SEALED_MAGIC);
        let encoded = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &forward.encode(),
        );
        assert_eq!(encoded.len(), 1300, "wire budget changed unexpectedly");
        assert!(decode_realtime_lane_frame(&encoded).is_some());

        let mut tx = crate::realtime_datagram::RealtimeDatagramTx::new(&[1u8; 32], &[2u8; 32]);
        let datagrams = tx.encode_frame(&encoded, NEGOTIATED_DATAGRAM_SIZE).unwrap();
        assert_eq!(datagrams.len(), 1, "compact media must not fragment");
        assert_eq!(datagrams[0].len(), encoded.len() + 24 + 16);
        assert!(datagrams[0].len() <= NEGOTIATED_DATAGRAM_SIZE);
    }

    #[test]
    fn rejects_reliable_oversized_and_noncanonical_relay_forwards() {
        let mut forward = relay_forward();
        forward.envelope.require_ack = true;
        let reliable = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &forward.encode(),
        );
        assert!(decode_realtime_lane_frame(&reliable).is_none());

        forward = relay_forward();
        forward.envelope.payload = vec![0u8; FORWARD_REALTIME_MAX_PAYLOAD + 1];
        let oversized = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &forward.encode(),
        );
        assert!(decode_realtime_lane_frame(&oversized).is_none());

        forward = relay_forward();
        forward.traffic_class = None;
        let unmarked = frame(
            FrameFamily::Delivery,
            DeliveryMsg::Forward as u16,
            &forward.encode(),
        );
        assert!(decode_realtime_lane_frame(&unmarked).is_none());
    }

    #[test]
    fn rejects_other_families_trailing_frames_and_non_realtime_flags() {
        let control = frame(FrameFamily::Control, ControlMsg::Keepalive as u16, b"");
        assert!(decode_realtime_lane_frame(&control).is_none());

        let mut two = frame(FrameFamily::App, AppMsg::AppRtData as u16, b"one");
        two.extend_from_slice(&frame(FrameFamily::App, AppMsg::AppRtData as u16, b"two"));
        assert!(decode_realtime_lane_frame(&two).is_none());

        let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppRtData as u16);
        header.flags = veil_proto::priority::INTERACTIVE as u16;
        assert!(decode_realtime_lane_frame(&encode_header(&header)).is_none());
    }
}

#[cfg(test)]
mod reeval_teardown_tests {
    use super::*;
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(10);
    const CEILING: u32 = KEEPALIVE_SWAP_ATTEMPT_CEILING;

    /// (a) KeepaliveAck-before-2x: failover not exhausted → no teardown.
    #[test]
    fn ack_before_2x_no_teardown() {
        assert!(!should_reeval_teardown(
            TIMEOUT, // probe_age stale
            TIMEOUT, 1, // swap_attempts < ceiling (2)
            CEILING, TIMEOUT, // genuine stale
            true,    // hot_standby_ok
        ));
    }

    /// (b) Fresh genuine RX protects even with attempts past ceiling + no
    /// hot standby.
    #[test]
    fn fresh_genuine_rx_no_teardown() {
        assert!(!should_reeval_teardown(
            TIMEOUT,
            TIMEOUT,
            5,
            CEILING,
            TIMEOUT / 2, // genuine NOT stale
            false,
        ));
    }

    /// (c) THE core MUST-FIX #1 case: a multi-transport / learned-alt_uri
    /// relay keeps hot_standby_ok == true forever, yet the ceiling reaps the
    /// zombie once swap_attempts == ceiling.
    #[test]
    fn multi_transport_learned_alt_uri_reaps_at_ceiling() {
        assert!(should_reeval_teardown(
            TIMEOUT, TIMEOUT, CEILING, // == ceiling
            CEILING, TIMEOUT, // genuine stale
            true,    // hot_standby_ok STAYS true — ceiling overrides
        ));
    }

    /// (d) Probe not yet stale → no teardown.
    #[test]
    fn probe_not_stale_no_teardown() {
        assert!(!should_reeval_teardown(
            TIMEOUT / 2, // probe_age < timeout
            TIMEOUT,
            CEILING,
            CEILING,
            TIMEOUT,
            false,
        ));
    }

    /// (e) Zero probe_timeout (keepalive disabled) → never reap.
    #[test]
    fn zero_timeout_no_teardown() {
        assert!(!should_reeval_teardown(
            TIMEOUT,
            Duration::ZERO,
            CEILING,
            CEILING,
            TIMEOUT,
            false,
        ));
    }

    /// (f) Original M5 no-warm-probe case: no hot standby, first re-eval,
    /// both stale → reap immediately.
    #[test]
    fn no_failover_first_reeval() {
        assert!(should_reeval_teardown(
            TIMEOUT, TIMEOUT, 0, // swap_attempts 0
            CEILING, TIMEOUT, false, // no warm probe
        ));
    }

    /// (g) THE regression guard: a bulk-saturated healthy session — genuine
    /// DATA arriving right now (age 0) so `last_genuine_rx` is fresh — must
    /// NEVER be reaped, no matter how far behind its keepalive-ACK falls
    /// (probe unacked for many windows because the ACK is queued behind
    /// data). This is the live 2026-07-06 false-positive: a seed↔seed splice
    /// session reaped at `genuine_rx age 0ms`, collapsing every circuit on
    /// it. Data-gated genuine-RX + no timer override ⇒ no reap.
    #[test]
    fn loaded_session_fresh_data_rx_never_reaped() {
        assert!(!should_reeval_teardown(
            TIMEOUT * 10, // probe unacked for 10 windows — ack queued behind bulk
            TIMEOUT,
            CEILING,
            CEILING,
            Duration::ZERO, // genuine DATA flowing NOW
            false,
        ));
    }

    /// (h) One-directional TX wedge: the peer can only send us keepalives
    /// (which no longer advance the genuine ticker), so `last_genuine_rx`
    /// goes stale after one window even while `last_rx` stays fresh. With
    /// failover exhausted the session is reaped + re-dialed — task-1 wedge
    /// detection preserved WITHOUT the timer band-aid.
    #[test]
    fn keepalive_only_wedge_reaps_via_genuine_stale() {
        assert!(should_reeval_teardown(
            TIMEOUT, // probe stale (one window)
            TIMEOUT, CEILING, CEILING,
            TIMEOUT, // genuine DATA stale — peer sends only keepalives
            false,
        ));
    }

    /// The coalescing gate exists TWICE — here as primed atomics, and in
    /// `veil_cfg::MobileConfig::outbound_batch_window` as a method on the
    /// struct. Two copies of one policy is how a rule drifts from the thing it
    /// is supposed to describe, so hold them together across the whole matrix
    /// rather than trusting that both were edited.
    #[test]
    fn the_two_copies_of_the_coalescing_gate_agree() {
        let _g = tests_mobile_lock();
        for window in [None, Some(200u32)] {
            for always in [false, true] {
                for threshold in [None, Some(30u8)] {
                    for battery in [0u8, 20, 50, 100] {
                        let cfg = veil_cfg::MobileConfig {
                            low_battery_threshold_pct: threshold,
                            low_battery_multiplier: 4,
                            outbound_batch_window_ms: window,
                            outbound_batch_always: always,
                            ..Default::default()
                        };
                        set_mobile_low_battery_threshold_pct(threshold);
                        set_mobile_outbound_batch_window_ms(window.unwrap_or(0));
                        set_mobile_outbound_batch_always(always);
                        assert_eq!(
                            current_outbound_batch_window(battery),
                            cfg.outbound_batch_window(battery),
                            "window={window:?} always={always} threshold={threshold:?} battery={battery}"
                        );
                    }
                }
            }
        }
        set_mobile_outbound_batch_window_ms(0);
        set_mobile_low_battery_threshold_pct(None);
        set_mobile_outbound_batch_always(false);
    }

    /// The explicit opt-in must coalesce on mains, where the byte saving is,
    /// WITHOUT redefining the battery contract next to it.
    #[test]
    fn the_always_flag_coalesces_on_mains_and_leaves_the_battery_contract_alone() {
        let _g = tests_mobile_lock();
        // Contract that must NOT move: window set, no threshold, no flag ⇒ off.
        set_mobile_low_battery_threshold_pct(None);
        set_mobile_outbound_batch_window_ms(200);
        set_mobile_outbound_batch_always(false);
        assert_eq!(current_outbound_batch_window(100), None);
        assert_eq!(current_outbound_batch_window(0), None);

        set_mobile_outbound_batch_always(true);
        // 0 is the AC sentinel and 100 is a full battery — neither is "low",
        // and both must still coalesce now that no threshold is configured.
        for battery in [0u8, 100] {
            assert_eq!(
                current_outbound_batch_window(battery),
                Some(std::time::Duration::from_millis(200)),
                "battery={battery}"
            );
        }
        // With a threshold configured and the flag off, the old behaviour must
        // be untouched.
        set_mobile_outbound_batch_always(false);
        set_mobile_low_battery_threshold_pct(Some(30));
        assert_eq!(current_outbound_batch_window(100), None);
        assert_eq!(
            current_outbound_batch_window(20),
            Some(std::time::Duration::from_millis(200))
        );
        set_mobile_outbound_batch_window_ms(0);
        set_mobile_low_battery_threshold_pct(None);
    }
}

#[cfg(test)]
mod realtime_rekey_delivery_tests {
    use super::*;
    use crate::datagram_flows::SessionDatagramRx as RealtimeDatagramRx;
    use crate::realtime_datagram::RealtimeDatagramTx;
    use std::time::Instant;

    const S0: [u8; 32] = [0x01; 32];
    const K0: [u8; 32] = [0x02; 32];
    const SA: [u8; 32] = [0x0A; 32];
    const KA: [u8; 32] = [0xAA; 32];
    const SB: [u8; 32] = [0x0B; 32];
    const KB: [u8; 32] = [0xBB; 32];

    fn opened_by(rx: &mut RealtimeDatagramRx, sealed: &[Vec<u8>]) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut out = None;
        for datagram in sealed {
            if let Ok(Some(frame)) = rx.decode_datagram(datagram, now) {
                out = Some(frame);
            }
        }
        out
    }

    /// Two rotations before the receiver applies either: the LATEST wins.
    ///
    /// The receiver runs on a live QUIC connection, so what is driven here is
    /// the step it delegates to — which key ends up in the cipher — with the
    /// real ciphers on both sides.
    #[test]
    fn a_rotation_landing_before_the_previous_is_applied_wins() {
        let mut rx = RealtimeDatagramRx::new(&K0, &S0, false);
        let (rekeys_tx, mut rekeys_rx) = tokio::sync::watch::channel(None);

        // Both land while the receiver is busy with a datagram.
        rekeys_tx.send(Some((KA, SA))).unwrap();
        rekeys_tx.send(Some((KB, SB))).unwrap();

        apply_pending_rekey(&mut rx, &mut rekeys_rx, Instant::now());

        // The peer sends under the SECOND rotation, because that is the one
        // our own sending half moved to as well.
        let mut peer = RealtimeDatagramTx::new(&KB, &SB);
        let sealed = peer.encode_frame(b"after two rotations", 256).unwrap();

        assert_eq!(
            opened_by(&mut rx, &sealed).as_deref(),
            Some(&b"after two rotations"[..]),
            "the receiver is on a key the peer has already moved off, so every \
             datagram on the media lane is a drop until the next rotation"
        );
    }

    /// The comparison that gives the assertion above its meaning.
    ///
    /// The one-slot queue this replaced refused the second rotation and the
    /// producer discarded it, so the receiver applied the FIRST. This is what
    /// that costs, with the same two rotations and the same ciphers.
    #[test]
    fn applying_the_older_rotation_leaves_the_lane_deaf() {
        let mut rx = RealtimeDatagramRx::new(&K0, &S0, false);
        rx.rekey(&KA, &SA, Instant::now());

        let mut peer = RealtimeDatagramTx::new(&KB, &SB);
        let sealed = peer.encode_frame(b"after two rotations", 256).unwrap();

        assert!(
            opened_by(&mut rx, &sealed).is_none(),
            "if the older rotation could open the newer traffic there would be \
             nothing to fix, and the test above would prove nothing"
        );

        // Vacuity guard: the fixture is capable of opening SOMETHING, so the
        // negative above is about the key and not about a broken encoder.
        let mut right = RealtimeDatagramRx::new(&K0, &S0, false);
        right.rekey(&KB, &SB, Instant::now());
        assert_eq!(
            opened_by(&mut right, &sealed).as_deref(),
            Some(&b"after two rotations"[..]),
        );
    }

    /// The receiver is told through a watch, not a queue — by TYPE.
    ///
    /// A one-slot queue is what dropped the newer rotation. Pinned with the
    /// compiler rather than a source search: a text guard living in this file
    /// would contain the very literal it looks for.
    #[test]
    fn the_receiver_is_told_through_a_watch() {
        let (tx, _rx) = tokio::sync::watch::channel::<Option<RealtimeRekey>>(None);
        let _targets = RealtimeRekeyTargets {
            lane: None,
            receiver: Some(&tx),
        };
    }
}
