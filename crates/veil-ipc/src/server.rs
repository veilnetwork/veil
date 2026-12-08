//! IPC server: accepts local application connections over a Unix-domain
//! socket OR a TCP-loopback port, performs the APP_HELLO
//! handshake, and manages per-client state.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::frame_io::{
    encode_ipc_frame, read_frame, write_encoded_frame, write_frame_stream, write_frame_wh,
};
use crate::handlers::anycast::{
    handle_anycast_advertise, handle_anycast_report_failure, handle_anycast_resolve,
    handle_anycast_withdraw, handle_transport_hint_query,
};
use crate::handlers::bind::handle_bind;
use crate::handlers::mailbox::{handle_mailbox_ack, handle_mailbox_fetch, handle_mailbox_put};
use crate::handlers::mobile::{
    handle_network_changed, handle_set_mobile_background_mode, handle_set_push_envelope,
    handle_set_wake_hmac_envelope,
};
use crate::handlers::outbox::{handle_outbox_ack, handle_outbox_find_missing, handle_outbox_put};
use crate::handlers::queries::{
    handle_get_mobile_status, handle_get_node_identity, handle_get_peers, handle_join_bootstrap_uri,
};
use crate::handlers::send::{IpcSendContext, handle_rt_send};
use crate::handlers::stream::handle_stream_open;
#[cfg(windows)]
use crate::path::IPC_PIPE_FILENAME;
use crate::path::{IPC_PORT_FILENAME, IPC_TOKEN_FILENAME, IpcEndpoint};
use crate::transport::{self, IpcStream};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, watch};

use crate::IpcMetrics;
use crate::streams::IpcStreamTable;
use veil_abuse::rate_limiter::{RateLimiter, TokenBucket};
use veil_app::registry::{AppEndpointRegistry, AppMessage, EndpointHandle};
use veil_proto::{
    AppDeliverPayload, AppIpcHelloErrPayload, AppIpcHelloOkPayload, AppIpcHelloPayload,
    AppUnbindPayload, CLIENT_MAX_VERSION, CLIENT_MIN_VERSION, FrameFamily, FrameHeader,
    IPC_PROTOCOL_VERSION, LocalAppMsg, StreamClosePayload, StreamDataPayload, StreamWindowPayload,
    codec, ipc_hello_err, ipc_send_err,
};
use veil_types::FrameBroadcaster;

// ── IpcClientState ──────────────────────────────────────────────────────────

/// Per-connection state for an authenticated IPC client.
///
/// Holds endpoint RAII handles. When a receiver is added via `add_endpoint`
/// a forwarder task is spawned that converts `AppMessage` → `APP_DELIVER` frames
/// and pushes them to the shared `delivery_tx` channel. The main client loop
/// reads from `delivery_rx` and writes the frames to the IPC socket.
///
/// Dropping this struct drops all `EndpointHandle`s → auto-unbinds all endpoints.
/// Per-app socket files are also removed on drop.
///
/// token-bucket rate limit for
/// read-only IPC queries. 10 queries per second sustained, 30-token
/// burst — generous for any legitimate UI (e.g. peer-debug screen
/// polling once a second) but cuts an exfiltration loop down from
/// "as fast as the daemon can reply" to a survey rate.
const IPC_QUERY_REFILL_PER_SEC: f32 = 10.0;
const IPC_QUERY_BURST: u32 = 30;
/// audit cycle-6 (A9): per-client `MailboxPut` rate. More generous than the
/// read-query bucket — message delivery is the primary data path for offline
/// mailbox — but still caps a runaway local process. The backend's own
/// per-receiver limit (60/min) handles per-recipient fairness; this bounds the
/// aggregate per-CLIENT call rate so receiver-id rotation can't bypass it.
const IPC_PUT_REFILL_PER_SEC: f32 = 50.0;
const IPC_PUT_BURST: u32 = 200;

/// Per-client `MailboxAck` rate.
///
/// Acks used to share the read-query bucket (burst 30), and one fetch legally
/// returns up to `MAX_MAILBOX_FETCH_ENTRIES` — 256 — blobs, every one of which
/// the recipient must ack. So a recipient doing exactly what the protocol asks
/// ran out of tokens after about 29 of them, and the rest were answered
/// `removed=false`: the same word the daemon uses for "already gone" and "bad
/// cookie". The app reads that as nothing to do, stops asking, and the rows
/// stay — so the next fetch returns the same blobs, and the one after that.
///
/// The burst is therefore tied to the fetch cap: whatever one fetch is allowed
/// to hand out, the recipient is allowed to acknowledge. Refill matches the put
/// path, since ack is the far end of the same delivery.
const IPC_ACK_REFILL_PER_SEC: f32 = 50.0;
const IPC_ACK_BURST: u32 = veil_proto::ipc::MAX_MAILBOX_FETCH_ENTRIES as u32;

/// Byte-budgeted, clone-able sender for a client's veil→IPC delivery queue.
///
/// The underlying mpsc is bounded by frame COUNT (`DELIVERY_CHANNEL_CAP`), but a
/// single reassembled delivery can be many MiB (a relay-chunked transfer joins
/// up to `MAX_REASSEMBLY_BYTES` before the app reads it), so a full count-queue
/// could pin gigabytes against a slow / non-reading client. This wrapper also
/// caps total IN-FLIGHT BYTES: `try_send` refuses (reported as `Full`, i.e. the
/// frame is dropped + counted exactly like a count-full queue) once the queued
/// bytes would exceed `max_bytes`. The socket-writer drain decrements the shared
/// counter as each frame is pulled off the queue.
#[derive(Clone)]
pub(crate) struct DeliveryQueueTx {
    tx: mpsc::Sender<veil_bufpool::PooledShared>,
    inflight_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
    status: watch::Sender<DeliveryQueueStatus>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DeliveryQueueStatus {
    full: u32,
    closed: u32,
    registry_refused: u32,
    reliable_refused: u32,
}

impl DeliveryQueueStatus {
    fn event(self) -> veil_proto::EventPayload {
        let mut payload = vec![1];
        for count in [
            self.full,
            self.closed,
            self.registry_refused,
            self.reliable_refused,
        ] {
            payload.extend(count.to_be_bytes());
        }
        veil_proto::EventPayload {
            kind: veil_proto::event_kind::IPC_DELIVERY_STATUS,
            payload,
        }
    }
}

impl DeliveryQueueTx {
    /// Enqueue a frame, refusing once the per-client in-flight byte budget would
    /// be exceeded (returns `Full(frame)`, matching the count-cap behaviour).
    pub(crate) fn try_send(
        &self,
        frame: veil_bufpool::PooledShared,
    ) -> Result<(), mpsc::error::TrySendError<veil_bufpool::PooledShared>> {
        if self.status.borrow().reliable_refused != 0 {
            return Err(mpsc::error::TrySendError::Closed(frame));
        }
        let len = frame.len();
        // Reserve the byte budget with a CAS loop (no transient over-count), then
        // roll back if the bounded channel itself rejects the frame.
        let mut cur = self.inflight_bytes.load(Ordering::Acquire);
        loop {
            if cur.saturating_add(len) > self.max_bytes {
                self.note_refusal(&frame, false);
                return Err(mpsc::error::TrySendError::Full(frame));
            }
            match self.inflight_bytes.compare_exchange_weak(
                cur,
                cur + len,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        match self.tx.try_send(frame) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.inflight_bytes.fetch_sub(len, Ordering::AcqRel);
                let closed = matches!(&e, mpsc::error::TrySendError::Closed(_));
                self.note_refusal(
                    match &e {
                        mpsc::error::TrySendError::Closed(frame)
                        | mpsc::error::TrySendError::Full(frame) => frame,
                    },
                    closed,
                );
                Err(e)
            }
        }
    }
    fn note_refusal(&self, frame: &[u8], closed: bool) {
        let reliable = codec::decode_header(frame).ok().is_some_and(|hdr| {
            matches!(
                LocalAppMsg::try_from(hdr.msg_type),
                Ok(LocalAppMsg::StreamOpenInbound
                    | LocalAppMsg::StreamData
                    | LocalAppMsg::StreamClose
                    | LocalAppMsg::StreamWindow)
            )
        });
        self.status.send_modify(|s| {
            let counter = if closed { &mut s.closed } else { &mut s.full };
            *counter = counter.saturating_add(1);
            if reliable {
                s.reliable_refused = s.reliable_refused.saturating_add(1);
            }
        });
    }

    fn note_registry_refusal(&self, refused: u32, reliable: u32) {
        self.status.send_modify(|s| {
            s.registry_refused = s.registry_refused.saturating_add(refused);
            s.reliable_refused = s.reliable_refused.saturating_add(reliable);
        });
    }
}

/// Test-only: wrap a raw sender with an effectively-unbounded byte budget so
/// existing tests that build a bare `mpsc::channel` pass straight through the
/// `impl Into<DeliveryQueueTx>` parameters without each call site changing.
#[cfg(test)]
impl From<mpsc::Sender<veil_bufpool::PooledShared>> for DeliveryQueueTx {
    fn from(tx: mpsc::Sender<veil_bufpool::PooledShared>) -> Self {
        Self {
            tx,
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            max_bytes: usize::MAX,
            status: watch::channel(DeliveryQueueStatus::default()).0,
        }
    }
}

/// Create a byte-budgeted delivery queue: the clone-able sender, the receiver
/// the socket-writer loop drains, and the shared in-flight-bytes counter the
/// drain decrements (by each frame's length) after pulling a frame off.
fn delivery_queue(
    count_cap: usize,
    max_bytes: usize,
) -> (
    DeliveryQueueTx,
    mpsc::Receiver<veil_bufpool::PooledShared>,
    Arc<AtomicUsize>,
) {
    let (tx, rx) = mpsc::channel::<veil_bufpool::PooledShared>(count_cap);
    let inflight = Arc::new(AtomicUsize::new(0));
    (
        DeliveryQueueTx {
            tx,
            inflight_bytes: Arc::clone(&inflight),
            max_bytes,
            status: watch::channel(DeliveryQueueStatus::default()).0,
        },
        rx,
        inflight,
    )
}

/// Cap on concurrently spawned slow-handler tasks per IPC connection
/// (request-id concurrency, audit V). When exhausted the loop falls back to
/// INLINE handling — legacy head-of-line behaviour, never an error — so a
/// flooding client degrades itself, not the daemon.
pub(crate) const MAX_SPAWNED_HANDLERS_PER_CONNECTION: usize = 32;

/// Capacity of the per-connection reply channel that spawned handler tasks
/// hand finished frames back through. Must comfortably exceed
/// `MAX_SPAWNED_HANDLERS_PER_CONNECTION` (each task sends exactly one
/// message) so a completed task can always deliver and release its permit.
pub(crate) const REPLY_CHANNEL_CAP: usize = 64;

/// A message a spawned slow-handler task hands back to its connection loop.
/// The loop owns the socket write half and the per-connection state, so
/// spawned tasks never touch either directly.
pub(crate) enum LoopReply {
    /// A complete, ready-to-write reply frame (header echoes the request_id).
    Frame(Vec<u8>),
    /// A remote STREAM_OPEN completed: the loop must claim opener ownership
    /// for `ipc_stream_id` on its `IpcClientState` BEFORE writing `frame`
    /// (the client may reference the stream the moment it learns the id).
    ///
    /// `guard` carries the stream's teardown with the message. Between the
    /// remote's ACCEPTED and the loop claiming ownership the stream exists in
    /// the global table but belongs to nobody, so the disconnect sweep — which
    /// walks only CLAIMED ids — cannot see it; it would sit there holding a
    /// `MAX_TOTAL_STREAMS` slot, a parked bridge task and the peer's wire-side
    /// state until the idle reaper noticed, 300-360 s later. Ownership is
    /// transferred here so every way this message can fail to be acted on —
    /// `send` erroring, or the message sitting in the channel buffer when the
    /// loop exits — drops the guard and tears the stream down. Checking the
    /// `send` return code would close only the first of those.
    RemoteStreamOpened {
        ipc_stream_id: u32,
        frame: Vec<u8>,
        guard: RemoteStreamGuard,
    },
}

/// Teardown-on-drop for a reserved-but-not-yet-owned remote IPC stream.
///
/// Disarmed by [`Self::disarm`] the instant the connection loop claims
/// ownership; from then on the ordinary close paths (explicit `STREAM_CLOSE`,
/// or [`ClientStreamCleanup`] at disconnect) are responsible for it. Until
/// then, dropping it runs the same synchronous
/// [`close_owned_stream`] the explicit path uses.
pub(crate) struct RemoteStreamGuard {
    ipc_stream_id: u32,
    stream_table: IpcStreamTable,
    session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
    stream_bridge: Option<crate::bridge::IpcStreamBridge>,
    armed: bool,
}

impl RemoteStreamGuard {
    pub(crate) fn new(
        ipc_stream_id: u32,
        stream_table: IpcStreamTable,
        session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
        stream_bridge: Option<crate::bridge::IpcStreamBridge>,
    ) -> Self {
        Self {
            ipc_stream_id,
            stream_table,
            session_tx_registry,
            stream_bridge,
            armed: true,
        }
    }

    /// Ownership has been claimed — the stream now has an owner who will close
    /// it, so this guard must not.
    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for RemoteStreamGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        close_owned_stream(
            self.ipc_stream_id,
            &self.stream_table,
            self.session_tx_registry.as_deref(),
            self.stream_bridge.as_ref(),
        );
    }
}

/// Run a slow reply job either OFF-loop (spawned task; requires a non-zero
/// `request_id` so the id-keyed client can match the out-of-order reply, plus
/// a free permit) or inline as the legacy path. The job yields the reply
/// BODY for `msg_type`; framing echoes `request_id` in both branches.
async fn dispatch_reply_job<F>(
    wh: &mut transport::IpcWriteHalf,
    req_id: u32,
    msg_type: u16,
    spawn_sem: &Arc<tokio::sync::Semaphore>,
    reply_tx: &mpsc::Sender<LoopReply>,
    job: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = Vec<u8>> + Send + 'static,
{
    if req_id != 0
        && let Ok(permit) = Arc::clone(spawn_sem).try_acquire_owned()
    {
        let reply_tx = reply_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let body = job.await;
            let _ = reply_tx
                .send(LoopReply::Frame(crate::frame_io::encode_reply_frame_id(
                    msg_type, req_id, &body,
                )))
                .await;
        });
        Ok(())
    } else {
        let body = job.await;
        crate::frame_io::write_frame_wh_id(wh, FrameFamily::LocalApp as u8, msg_type, req_id, &body)
            .await
    }
}

/// Wire-routing for an acceptor-side stream whose opener is on a REMOTE node.
/// Lets the acceptor's outbound STREAM_DATA / STREAM_CLOSE be forwarded to the
/// opener's node as wire AppData / AppClose (the opener's node already has the
/// inbound bridge to deliver them to its IPC client).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct AcceptorRemoteRoute {
    /// The opener's node_id — destination for our outbound wire frames.
    opener_node_id: [u8; 32],
    wire_stream_id: u32,
    /// Bound endpoint's app_id (echoed in the wire AppData / AppClose).
    app_id: [u8; 32],
    /// Bound endpoint id.
    endpoint_id: u32,
}

struct OwnedAcceptorRoute {
    route: AcceptorRemoteRoute,
    _lease: Option<veil_app::streams::AppStreamLease>,
}

#[derive(Default)]
struct AcceptorRemoteRoutes {
    by_ipc: std::collections::HashMap<u32, OwnedAcceptorRoute>,
    by_wire: std::collections::HashMap<AcceptorRemoteRoute, u32>,
    next: u32,
}

impl AcceptorRemoteRoutes {
    fn open(
        &mut self,
        route: AcceptorRemoteRoute,
        lease: Option<veil_app::streams::AppStreamLease>,
    ) -> Option<u32> {
        if self.by_ipc.len() >= veil_proto::budget::MAX_TOTAL_STREAMS
            || self.by_wire.contains_key(&route)
        {
            return None;
        }
        // An opener picks its wire ID independently of other nodes. Allocate a
        // connection-local opaque handle in the half reserved for remote opens.
        loop {
            self.next = self.next.wrapping_add(1) | crate::streams::REMOTE_ACCEPTOR_ID_BIT;
            if let std::collections::hash_map::Entry::Vacant(entry) = self.by_ipc.entry(self.next) {
                entry.insert(OwnedAcceptorRoute {
                    route,
                    _lease: lease,
                });
                self.by_wire.insert(route, self.next);
                return Some(self.next);
            }
        }
    }

    fn remove(&mut self, ipc_id: u32) {
        if let Some(owned) = self.by_ipc.remove(&ipc_id) {
            self.by_wire.remove(&owned.route);
        }
    }
}

type SharedAcceptorRoutes = Arc<std::sync::Mutex<AcceptorRemoteRoutes>>;

pub struct IpcClientState {
    /// RAII guards paired with optional per-app socket paths.
    handles: Vec<(EndpointHandle, Option<PathBuf>)>,
    /// Sender side of the delivery channel (cloned per forwarder task).
    delivery_tx: DeliveryQueueTx,
    /// Metrics handle for IPC delivery and send admission.
    metrics: Option<Arc<dyn IpcMetrics>>,
    /// Local node identity, needed by forwarder to encode APP_DELIVER frames.
    node_id: [u8; 32],
    /// Per-connection random token issued in `APP_HELLO_OK`. Used to derive
    /// ephemeral `app_id`s that are unique to this connection.
    client_token: [u8; 16],
    /// Cumulative count of locally-originated streams opened over this
    /// IPC session. Capped at `MAX_IPC_STREAMS_PER_CLIENT` to prevent a
    /// single client from exhausting the global `MAX_TOTAL_STREAMS` quota
    ///. Counter does not decrement on close —
    /// budget resets only on reconnect. 256 is well above any reasonable
    /// app's needs while still bounding worst-case impact.
    streams_opened: u32,
    /// cumulative bind decode-failure count.
    /// A buggy or hostile local app spamming malformed `APP_BIND` frames
    /// previously consumed a full IPC-write per attempt with no upper
    /// bound — bounded here at `MAX_BIND_DECODE_FAILURES` for the
    /// connection's lifetime. Once exceeded, the IPC session is
    /// terminated by the caller (the handler returns an `io::Error`
    /// after writing the final `AppBindErr`).
    bind_decode_failures: u32,
    /// Streams this client opened (this client is the **opener / A side**).
    ///
    /// Populated by `handle_stream_open` after the daemon writes
    /// `STREAM_OPEN_OK` back to the SDK, cleared when this client sends
    /// `STREAM_CLOSE`.  Cross-client hijack is prevented downstream by
    /// checking that incoming `STREAM_DATA`/`STREAM_CLOSE`/`STREAM_WINDOW`
    /// frames reference a `stream_id` that is in either this set or
    /// `owned_streams_acceptor` — without such a check, any local IPC client
    /// could push bytes into / close another client's stream by simply
    /// guessing the `stream_id`.
    ///
    /// Behind `Arc<Mutex<_>>` (like the acceptor set below) so
    /// [`ClientStreamCleanup`] can own a handle to it and run the
    /// disconnect sweep from `Drop` — see that type for why the sweep cannot
    /// stay as trailing statements after the connection loop.
    owned_streams_opener: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    /// Streams this client is the acceptor (this client is the **B
    /// side**) of, populated by the per-endpoint forwarder task when it
    /// translates an `AppMessage::StreamOpen` into a `STREAM_OPEN_INBOUND`
    /// IPC frame, cleared when the matching `AppMessage::StreamClose`
    /// arrives.  Held behind `Arc<Mutex<_>>` because the forwarder runs
    /// in a separate task from the IPC read loop that updates
    /// `owned_streams_opener`.  Pre-fix the acceptor never claimed
    /// ownership at all, so every `STREAM_DATA` frame from the acceptor
    /// SDK was silently dropped by the server — turning a documented
    /// bidirectional stream into a one-way pipe (HIGH-1, audit batch
    /// 2026-05-23).
    owned_streams_acceptor: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    /// For acceptor streams whose OPENER lives on a REMOTE node, the wire route
    /// to send this client's outbound STREAM_DATA / STREAM_CLOSE back to the
    /// opener as wire AppData / AppClose. Populated by the per-endpoint
    /// forwarder alongside `owned_streams_acceptor` when the inbound open's
    /// `src_node_id` is NOT our own; empty for same-node (local) acceptor
    /// streams, which route through the local stream table. Without it a
    /// cross-node bidirectional stream is a one-way pipe — the acceptor's
    /// replies hit `route_data_from_b`'s local-only lookup and are silently
    /// dropped (the cross-node analogue of the same-node HIGH-1 fix above).
    owned_streams_acceptor_routes: SharedAcceptorRoutes,
    /// rolling token-bucket rate
    /// limiter for the cheap-but-info-leaky read-only IPC queries
    /// (GetPeers, GetNodeIdentity, GetMobileStatus, JoinBootstrapUri).
    /// Without it, a sandboxed-but-IPC-capable adversary process
    /// could spam GetPeers in a tight loop and exfiltrate a high-
    /// resolution peer-graph snapshot stream. Bucket fills at
    /// `IPC_QUERY_REFILL_PER_SEC` and caps at `IPC_QUERY_BURST`;
    /// `last_refill` ticks via `Instant::now`.
    query_tokens: f32,
    query_last_refill: std::time::Instant,
    /// audit cycle-6 (A9): dedicated per-client token bucket for `MailboxPut`.
    /// `handle_mailbox_fetch` is already gated by `allow_query`, but `MailboxPut`
    /// was not rate-limited per IPC client — a local adversarial process could
    /// spam `MailboxPut` across many distinct receiver_ids, driving the backend
    /// mutex + quota-scan path on every call (the backend's own limit is
    /// per-RECEIVER, so per-receiver-rotation bypasses it). Separate from the
    /// read-query bucket so bulk message delivery does not starve read queries
    /// and vice-versa. Fills at `IPC_PUT_REFILL_PER_SEC`, caps at `IPC_PUT_BURST`.
    put_tokens: f32,
    put_last_refill: std::time::Instant,
    ack_tokens: f32,
    ack_last_refill: std::time::Instant,
}

impl IpcClientState {
    fn new(
        delivery_tx: impl Into<DeliveryQueueTx>,
        node_id: [u8; 32],
        client_token: [u8; 16],
        metrics: Option<Arc<dyn IpcMetrics>>,
    ) -> Self {
        Self {
            handles: Vec::new(),
            delivery_tx: delivery_tx.into(),
            metrics,
            node_id,
            client_token,
            streams_opened: 0,
            bind_decode_failures: 0,
            owned_streams_opener: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            owned_streams_acceptor: Arc::new(std::sync::Mutex::new(
                std::collections::HashSet::new(),
            )),
            owned_streams_acceptor_routes: SharedAcceptorRoutes::default(),
            query_tokens: IPC_QUERY_BURST as f32,
            query_last_refill: std::time::Instant::now(),
            put_tokens: IPC_PUT_BURST as f32,
            put_last_refill: std::time::Instant::now(),
            ack_tokens: IPC_ACK_BURST as f32,
            ack_last_refill: std::time::Instant::now(),
        }
    }

    /// rate-limit a read-only IPC
    /// query (GetPeers / GetNodeIdentity / GetMobileStatus /
    /// JoinBootstrapUri). Returns `true` if the request is
    /// allowed; the caller then proceeds normally. Returns
    /// `false` if the bucket is empty; the caller MUST silently
    /// drop the request (no reply frame) so the rate limit isn't
    /// itself a probing oracle.
    pub(super) fn allow_query(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.query_last_refill).as_secs_f32();
        self.query_last_refill = now;
        self.query_tokens =
            (self.query_tokens + elapsed * IPC_QUERY_REFILL_PER_SEC).min(IPC_QUERY_BURST as f32);
        if self.query_tokens >= 1.0 {
            self.query_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Per-client token-bucket gate for `MailboxAck`. Sized against the fetch
    /// cap rather than the read-query rate — see [`IPC_ACK_BURST`] for what
    /// sharing the query bucket cost.
    pub(super) fn allow_ack(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.ack_last_refill).as_secs_f32();
        self.ack_last_refill = now;
        self.ack_tokens =
            (self.ack_tokens + elapsed * IPC_ACK_REFILL_PER_SEC).min(IPC_ACK_BURST as f32);
        if self.ack_tokens >= 1.0 {
            self.ack_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// audit cycle-6 (A9): per-client token-bucket gate for `MailboxPut`.
    /// Returns `true` if a put is allowed (consuming one token), `false` when
    /// the bucket is empty (the caller should reply `MailboxPutStatus::RateLimited`
    /// without touching the backend).
    pub(super) fn allow_put(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.put_last_refill).as_secs_f32();
        self.put_last_refill = now;
        self.put_tokens =
            (self.put_tokens + elapsed * IPC_PUT_REFILL_PER_SEC).min(IPC_PUT_BURST as f32);
        if self.put_tokens >= 1.0 {
            self.put_tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Claim a stream_id as **opener-side** (this client was the one that
    /// sent `STREAM_OPEN`).  Subsequent `STREAM_DATA`/`STREAM_CLOSE`/
    /// `STREAM_WINDOW` frames bearing the same id can then be authorised
    /// and routed via `route_data_from_a` (A → B direction).
    pub(super) fn claim_stream_opener(&mut self, stream_id: u32) {
        self.owned_streams_opener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(stream_id);
    }

    /// Returns true iff this client opened `stream_id`.
    pub(super) fn owns_stream_as_opener(&self, stream_id: u32) -> bool {
        self.owned_streams_opener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&stream_id)
    }

    /// Returns true iff this client is the acceptor (B side) of `stream_id`
    /// — i.e. the per-endpoint forwarder has translated a matching
    /// `AppMessage::StreamOpen` into a `STREAM_OPEN_INBOUND` frame on this
    /// connection.
    pub(super) fn owns_stream_as_acceptor(&self, stream_id: u32) -> bool {
        self.owned_streams_acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&stream_id)
    }

    /// Drop ownership when the stream closes from this client's side, so
    /// the HashSet doesn't grow unboundedly across long-running clients.
    /// Removes from both the opener and acceptor sets — a connection can
    /// only ever be one side of any given stream_id, and the lookup is
    /// O(1) anyway.
    pub(super) fn release_stream(&mut self, stream_id: u32) {
        self.owned_streams_opener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&stream_id);
        self.owned_streams_acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&stream_id);
        self.owned_streams_acceptor_routes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(stream_id);
    }

    /// For an acceptor stream whose opener is on a REMOTE node, the wire route
    /// to forward this client's outbound STREAM_DATA / STREAM_CLOSE back to the
    /// opener. `None` for same-node (local) acceptor streams, which route via
    /// the local stream table.
    pub(super) fn acceptor_remote_route(&self, stream_id: u32) -> Option<AcceptorRemoteRoute> {
        self.owned_streams_acceptor_routes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .by_ipc
            .get(&stream_id)
            .map(|entry| entry.route)
    }

    /// Clone the acceptor-side remote-route handle for a forwarder task (it
    /// records the route when translating a remote-opened `AppMessage::StreamOpen`).
    fn acceptor_routes_handle(&self) -> SharedAcceptorRoutes {
        Arc::clone(&self.owned_streams_acceptor_routes)
    }

    /// Snapshot of every stream id this client still owns (opener ∪ acceptor).
    /// Used at disconnect to close streams the client never explicitly closed:
    /// EOF / idle / write-error exits don't send `STREAM_CLOSE`, so without this
    /// a remote-bound stream leaks — its inbound bridge stays parked on
    /// `data_rx`, its table slot is held against `MAX_TOTAL_STREAMS`, and the
    /// peer keeps its wire-side state. Deduplicated via a set: a connection is
    /// normally only one side of a given id, but a loopback open could place the
    /// id in both sets and closing twice must not double-emit a wire `AppClose`.
    /// RAII form of the disconnect sweep. Hold the returned value for the
    /// lifetime of the connection loop; it closes every stream this client
    /// still owns when it drops, on EVERY exit path.
    pub(super) fn stream_cleanup_guard(
        &self,
        stream_table: Arc<IpcStreamTable>,
        session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
        stream_bridge: Option<crate::bridge::IpcStreamBridge>,
    ) -> ClientStreamCleanup {
        ClientStreamCleanup {
            opener: Arc::clone(&self.owned_streams_opener),
            acceptor: Arc::clone(&self.owned_streams_acceptor),
            acceptor_routes: Arc::clone(&self.owned_streams_acceptor_routes),
            stream_table,
            session_tx_registry,
            stream_bridge,
        }
    }

    /// Clone the acceptor-side ownership handle for a forwarder task.
    /// The per-endpoint `forward_endpoint` future updates this set when
    /// it translates `AppMessage::StreamOpen`/`StreamClose` into IPC
    /// frames, so the read loop on this connection can authorise
    /// outbound STREAM_DATA frames from the acceptor SDK.
    pub(crate) fn acceptor_streams_handle(
        &self,
    ) -> Arc<std::sync::Mutex<std::collections::HashSet<u32>>> {
        Arc::clone(&self.owned_streams_acceptor)
    }

    /// True when this client has reached its per-session stream-open quota.
    pub(super) fn stream_quota_exhausted(&self) -> bool {
        self.streams_opened as usize >= veil_proto::budget::MAX_IPC_STREAMS_PER_CLIENT
    }

    /// Record a successful local stream-open.
    pub(super) fn record_stream_opened(&mut self) {
        self.streams_opened = self.streams_opened.saturating_add(1);
    }

    /// Number of currently-bound endpoints on this connection.
    pub(crate) fn endpoint_count(&self) -> usize {
        self.handles.len()
    }

    /// Clone the shared delivery-tx channel — used by stream openers to
    /// register a new outbound stream against this client's frame writer.
    pub(crate) fn delivery_tx_clone(&self) -> DeliveryQueueTx {
        self.delivery_tx.clone()
    }

    /// Cumulative count of malformed-`APP_BIND` frames seen on this connection.
    pub(crate) fn bind_decode_failures(&self) -> u32 {
        self.bind_decode_failures
    }

    /// Increment the bind-decode-failure counter (saturating).
    pub(crate) fn record_bind_decode_failure(&mut self) {
        self.bind_decode_failures = self.bind_decode_failures.saturating_add(1);
    }

    /// Register a new endpoint and spawn a forwarder task for its receiver.
    ///
    /// `socket_path` is the per-app socket file created by (if any);
    /// it will be removed when the endpoint is unbound or the client disconnects.
    pub(crate) fn add_endpoint(
        &mut self,
        handle: EndpointHandle,
        rx: mpsc::Receiver<AppMessage>,
        socket_path: Option<PathBuf>,
    ) {
        // Capture the endpoint's (app_id, endpoint_id) identity so the
        // forwarder can label inbound-stream notifications  the
        // correct routing key.  Without this the SDK would not know which
        // bound `AppHandle` to dispatch the inbound notification to.
        let endpoint_app_id = handle.key().app_id;
        let endpoint_id = handle.key().endpoint_id;
        let status = handle.delivery_status();
        self.handles.push((handle, socket_path));
        let tx = self.delivery_tx.clone();
        let node_id = self.node_id;
        let metrics = self.metrics.clone();
        let acceptor_streams = self.acceptor_streams_handle();
        let acceptor_routes = self.acceptor_routes_handle();
        tokio::spawn(async move {
            forward_endpoint(
                rx,
                tx,
                node_id,
                endpoint_app_id,
                endpoint_id,
                metrics,
                acceptor_streams,
                acceptor_routes,
                Some(status),
            )
            .await;
        });
    }

    /// Returns `true` if `app_id` is registered by this client.
    fn has_app_id(&self, app_id: &[u8; 32]) -> bool {
        self.handles.iter().any(|(h, _)| h.key().app_id == *app_id)
    }

    /// Short hex prefixes of every app_id bound on THIS connection —
    /// diagnostic payload for the SPOOFED_SRC reject log.
    fn bound_app_id_prefixes(&self) -> Vec<String> {
        self.handles
            .iter()
            .map(|(h, _)| {
                h.key().app_id[..8]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            })
            .collect()
    }

    /// Remove an endpoint by `(app_id, endpoint_id)`. The RAII handle is
    /// dropped → endpoint deregistered → forwarder task exits when its rx closes.
    /// If a per-app socket file was created, it is also removed.
    fn remove_endpoint(&mut self, app_id: &[u8; 32], endpoint_id: u32) -> bool {
        if let Some(pos) = self.handles.iter().position(|(h, _)| {
            let k = h.key();
            k.app_id == *app_id && k.endpoint_id == endpoint_id
        }) {
            let (_, socket_path) = self.handles.remove(pos);
            if let Some(path) = socket_path {
                let _ = std::fs::remove_file(&path);
            }
            true
        } else {
            false
        }
    }
}

impl Drop for IpcClientState {
    fn drop(&mut self) {
        // Remove any per-app socket files that were not explicitly unbound.
        for (_, socket_path) in &self.handles {
            if let Some(path) = socket_path {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

fn resolve_acceptor_id(
    routes: &SharedAcceptorRoutes,
    app_id: [u8; 32],
    endpoint_id: u32,
    wire_stream_id: u32,
    remote_peer: Option<[u8; 32]>,
    close: bool,
) -> Option<u32> {
    let Some(opener_node_id) = remote_peer else {
        return Some(wire_stream_id);
    };
    let route = AcceptorRemoteRoute {
        opener_node_id,
        wire_stream_id,
        app_id,
        endpoint_id,
    };
    let mut routes = routes.lock().unwrap_or_else(|p| p.into_inner());
    let id = *routes.by_wire.get(&route)?;
    if close {
        routes.remove(id);
    }
    Some(id)
}

/// Forward endpoint messages to the owning IPC connection.
#[allow(clippy::too_many_arguments)]
async fn forward_endpoint(
    mut rx: mpsc::Receiver<AppMessage>,
    tx: impl Into<DeliveryQueueTx>,
    local_node_id: [u8; 32],
    endpoint_app_id: [u8; 32],
    endpoint_id: u32,
    metrics: Option<Arc<dyn IpcMetrics>>,
    // Audit batch 2026-05-24 (M2): `std::sync::Mutex` (NOT tokio::sync)
    // is correct here — critical sections are pure-sync `.insert()` /
    // `.remove()`, no `.await` between lock-acquire and lock-release.
    // Workspace clippy lint `await_holding_lock = "deny"` enforces this
    // invariant compile-time.  Do NOT add an `.await` inside any
    // [lock-acquire] block here.
    acceptor_streams: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    // Same lock discipline as `acceptor_streams` above (pure-sync insert/remove).
    acceptor_routes: SharedAcceptorRoutes,
    mut endpoint_status: Option<watch::Receiver<veil_app::registry::EndpointDeliveryStatus>>,
) {
    let tx = tx.into();
    let mut previous = veil_app::registry::EndpointDeliveryStatus::default();
    loop {
        let next = tokio::select! {
            biased;
            changed = async {
                match endpoint_status.as_mut() {
                    Some(status) => status.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_err() {
                    endpoint_status = None;
                } else if let Some(status) = endpoint_status.as_mut() {
                    let current = *status.borrow_and_update();
                    tx.note_registry_refusal(
                        current.refused.saturating_sub(previous.refused),
                        current.reliable_refused.saturating_sub(previous.reliable_refused),
                    );
                    previous = current;
                    if current.reliable_refused != 0 { break; }
                }
                continue;
            }
            msg = rx.recv() => msg,
        };
        let Some(msg) = next else {
            break;
        };
        let mut remote_open = None;
        let frame = match msg {
            AppMessage::Send(p) => {
                let deliver = AppDeliverPayload {
                    src_node_id: local_node_id,
                    // Never left this node.
                    provenance: veil_proto::SenderProvenance::LocalIpc,
                    src_app_id: p.src_app_id,
                    app_id: p.app_id,
                    endpoint_id: p.endpoint_id,
                    data: p.data,
                    reply_id: 0,
                    origin_device: None,
                };
                encode_ipc_frame(LocalAppMsg::AppDeliver as u16, &deliver.encode())
            }
            AppMessage::Deliver {
                src_node_id,
                provenance,
                // Relay-internal (mailbox box authorization) — AppDeliverPayload
                // has no field for it, deliberately: no wire change.
                sender_device_id: _,
                // Which device to answer: this one does ride to the client.
                origin_device,
                src_app_id,
                app_id,
                endpoint_id,
                data,
                reply_id,
            } => {
                crate::route_trace::observe_local_delivery(
                    crate::route_trace::LocalDeliveryStage::DaemonEncode,
                    &data,
                );
                let deliver = AppDeliverPayload {
                    src_node_id,
                    // Carried through verbatim from whichever delivery path
                    // produced this message — the node decided it there, at the
                    // only place that knows (X/V-01).
                    provenance,
                    src_app_id,
                    app_id,
                    endpoint_id,
                    data,
                    reply_id,
                    origin_device,
                };
                encode_ipc_frame(LocalAppMsg::AppDeliver as u16, &deliver.encode())
            }
            AppMessage::Data(p) => {
                // Bridge: AppDataPayload still carries Vec (stream path not horizontal-pool yet).
                let deliver = AppDeliverPayload {
                    src_node_id: local_node_id,
                    // Never left this node.
                    provenance: veil_proto::SenderProvenance::LocalIpc,
                    src_app_id: [0u8; 32], // AppDataPayload is an older path without src_app_id
                    app_id: p.app_id,
                    endpoint_id: p.endpoint_id,
                    data: veil_bufpool::pooled_shared_from_vec(p.data),
                    reply_id: 0,
                    origin_device: None,
                };
                encode_ipc_frame(LocalAppMsg::AppDeliver as u16, &deliver.encode())
            }
            AppMessage::StreamOpen {
                stream_id,
                src_node_id,
                src_identity,
                provenance,
                initial_window,
                lease,
            } => {
                // Notify the bound app that a remote peer opened a stream to
                // it.  Uses the dedicated `StreamOpenInbound` variant
                // (Phase 6.51 follow-up) — historically this was incorrectly
                // emitted as `StreamOpenOk` which collided  the
                // reply-to-outbound semantic and caused SDK clients to
                // silently drop inbound streams.
                //
                let stream_id = if src_node_id == local_node_id {
                    stream_id
                } else {
                    let route = AcceptorRemoteRoute {
                        opener_node_id: src_node_id,
                        wire_stream_id: stream_id,
                        app_id: endpoint_app_id,
                        endpoint_id,
                    };
                    let Some(id) = acceptor_routes
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .open(route, lease)
                    else {
                        continue;
                    };
                    remote_open = Some(id);
                    id
                };
                // Commit ownership and the reverse route before the SDK can
                // reply to the inbound notification on this connection.
                acceptor_streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(stream_id);
                let payload = veil_proto::StreamOpenInboundPayload {
                    stream_id,
                    app_id: endpoint_app_id,
                    endpoint_id,
                    // The application's allow-list names identities. Its
                    // stream object still returns bytes through the physical
                    // opener route recorded above, including on multi-device peers.
                    src_node_id: if provenance.is_authenticated() {
                        src_identity
                    } else {
                        src_node_id
                    },
                    initial_window,
                    // Carried through verbatim from whichever open path produced
                    // this message — decided there, at the only place that
                    // knows (X/V-01).
                    provenance,
                };
                encode_ipc_frame(LocalAppMsg::StreamOpenInbound as u16, &payload.encode())
            }
            AppMessage::StreamData {
                stream_id,
                remote_peer,
                data,
            } => {
                let Some(stream_id) = resolve_acceptor_id(
                    &acceptor_routes,
                    endpoint_app_id,
                    endpoint_id,
                    stream_id,
                    remote_peer,
                    false,
                ) else {
                    continue;
                };
                let payload = StreamDataPayload { stream_id, data };
                encode_ipc_frame(LocalAppMsg::StreamData as u16, &payload.encode())
            }
            AppMessage::StreamClose {
                stream_id,
                remote_peer,
            } => {
                let Some(stream_id) = resolve_acceptor_id(
                    &acceptor_routes,
                    endpoint_app_id,
                    endpoint_id,
                    stream_id,
                    remote_peer,
                    true,
                ) else {
                    continue;
                };
                acceptor_streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&stream_id);
                let payload = StreamClosePayload { stream_id };
                encode_ipc_frame(LocalAppMsg::StreamClose as u16, &payload.encode())
            }
            AppMessage::RtData {
                src_node_id,
                payload,
                queued_at,
            } => {
                crate::route_trace::observe_local_delivery_at(
                    crate::route_trace::LocalDeliveryStage::DaemonQueued,
                    &payload.payload,
                    queued_at,
                );
                crate::route_trace::observe_local_delivery(
                    crate::route_trace::LocalDeliveryStage::DaemonEncode,
                    &payload.payload,
                );
                // Deliver through the existing SDK datagram event so clients
                // receive the authenticated session source. RTP already owns
                // its sequence/timestamp metadata; the app needs the raw RTP
                // bytes plus trusted node/app identity, not a second RT API.
                let deliver = AppDeliverPayload {
                    src_node_id,
                    // `RtData.src_node_id` is documented as the authenticated
                    // node id of the session that carried the media frame.
                    provenance: veil_proto::SenderProvenance::SessionPeer,
                    src_app_id: payload.src_app_id,
                    app_id: payload.app_id,
                    endpoint_id: payload.endpoint_id,
                    data: veil_bufpool::pooled_shared_from_vec(payload.payload),
                    reply_id: 0,
                    origin_device: None,
                };
                encode_ipc_frame(LocalAppMsg::AppDeliver as u16, &deliver.encode())
            }
            // epidemic broadcasts are not forwarded via the per-endpoint
            // IPC stream (they arrive through the registry's broadcast_epidemic path
            // which fans out to all endpoints separately). Skip here.
            AppMessage::EpidemicBroadcast { .. } => continue,
            // permanent delivery failure — notify the app so it
            // can surface a send-failed event to the user. Payload = content_id.
            AppMessage::DeliveryFailed { content_id } => {
                encode_ipc_frame(LocalAppMsg::AppSendFailed as u16, &content_id)
            }
            // E2E delivery stage notification — notify the app of each
            // confirmed stage in the 5-stage receipt FSM. Payload: content_id[32] || stage[1].
            AppMessage::DeliveryStage { content_id, stage } => {
                let mut buf = [0u8; 33];
                buf[..32].copy_from_slice(&content_id);
                buf[32] = stage;
                encode_ipc_frame(LocalAppMsg::DeliveryStage as u16, &buf)
            }
        };

        // Bounded delivery: drop frame silently on backpressure, count it.
        if let Err(error) = tx.try_send(frame) {
            if let Some(id) = remote_open {
                // The app never received this handle. Release its wire slot.
                acceptor_streams
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&id);
                acceptor_routes
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(id);
            }
            if matches!(error, mpsc::error::TrySendError::Closed(_)) {
                break;
            }
            if let Some(ref m) = metrics {
                m.inc_ipc_delivery_drops();
            }
            if tx.status.borrow().reliable_refused != 0 {
                break;
            }
        }
    }
}

/// Shared pending recursive-query map.
type PendingRecursiveMap =
    Arc<Mutex<std::collections::HashMap<[u8; 16], veil_dispatcher_state::PendingRecursive>>>;

/// Unlink the bound pathname even when the runtime aborts the server task.
#[cfg(unix)]
struct UnixSocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl UnixSocketPath {
    fn new(path: PathBuf) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let metadata = path.symlink_metadata()?;
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

#[cfg(unix)]
impl Drop for UnixSocketPath {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        // Another listener may have reused the pathname in the meantime.
        if self.path.symlink_metadata().is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

// ── IpcServer ───────────────────────────────────────────────────────────────

/// IPC server that listens on a Unix-domain socket OR a TCP-loopback port
/// for local application connections.
pub struct IpcServer {
    /// Bind target — Unix-domain socket or TCP-loopback.
    endpoint: IpcEndpoint,
    shutdown_rx: watch::Receiver<bool>,
    /// Shared endpoint registry — passed to each client handler.
    app_registry: Arc<AppEndpointRegistry>,
    /// Shared stream table — tracks active IPC streams.
    stream_table: Arc<IpcStreamTable>,
    /// Node identity — used to derive `app_id = BLAKE3(node_id || ns || name)`.
    node_id: [u8; 32],
    /// The id every app endpoint's `app_id` is derived from.
    ///
    /// SEPARATE from `node_id`, which is this node's identity toward its LOCAL
    /// clients — the FFI looks its embedded services up by that value, and
    /// changing it made `veil_ratchet_list` fail with "embedded node services
    /// unavailable for this handle" and the node shut down behind it (measured
    /// 2026-09-19, and the reason this is two fields rather than one).
    ///
    /// This one is an ADDRESS ON THE WIRE: a peer derives the same `app_id` from
    /// the address it holds for us, which is the sovereign identity. Deriving our
    /// half from the device left the two halves of one formula on different
    /// inputs, so no frame a peer sent ever matched an endpoint.
    bind_node_id: [u8; 32],
    /// Maximum APP_SEND frames per second per client (0 = unlimited).
    max_send_rate: u32,
    /// Session outbox registry — used to route datagrams to remote peers.
    session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
    /// Cross-node IPC stream-forwarding bridge (veil_stream_rx + pending
    /// receipts + shared wire stream-id counter). `None` keeps the remote
    /// `STREAM_OPEN` path returning `REMOTE_NOT_IMPLEMENTED`.
    stream_bridge: Option<crate::bridge::IpcStreamBridge>,
    /// Route cache — used for multi-hop relay when there is no direct session.
    route_cache: Option<Arc<RwLock<veil_routing::RouteCache>>>,
    /// Notified by the dispatcher whenever a new `RouteResponse` arrives and
    /// a route is inserted into `route_cache`. Used by `handle_ipc_send` to
    /// implement reactive route discovery (wait up to 500 ms, then retry).
    route_updated: Option<Arc<tokio::sync::Notify>>,
    /// ML-KEM-768 encapsulation-key cache: `peer_id → (ek_bytes, cached_at)`.
    /// When present and the recipient's key is cached, relay-path payloads are
    /// E2E-encrypted before being wrapped in a `DeliveryEnvelope`.
    peer_mlkem_keys: Option<Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>>,
    /// Cold-start ML-KEM-EK resolver — Epic 486.1 slice 3 (audit batch
    /// 2026-05-23).  When `Some(...)` AND the cache lookup misses in
    /// `handle_ipc_send`, the handler invokes the resolver to fetch +
    /// verify + cache the recipient's EK from the DHT.  `None`
    /// preserves the legacy "no key → NO_E2E_KEY error" semantics
    /// exactly (used by tests + setup without full NodeRuntime).
    mlkem_ek_resolver: Option<Arc<dyn veil_types::MlKemEkResolver>>,
    /// Which DEVICE the live session to a peer identity terminates at
    /// (defect №35) — lets the ratchet seal resolve the cert for that device
    /// instead of the resolver's registry-tie accident. `None` (tests /
    /// minimal setups) keeps the singular resolve exactly.
    session_instance_lookup: Option<Arc<dyn veil_types::SessionInstanceLookup>>,
    /// One-to-one ratchet conversations, shared with the frame dispatcher.
    /// `None` on a node with no sovereign device identity, and in fixtures
    /// without a full runtime; both keep the pre-existing ML-KEM behaviour.
    ratchet: Option<veil_e2e::RatchetRuntime>,
    /// Authenticated anonymous (onion/rendezvous) sender for the
    /// `anonymous_authenticated` send flag. `None` (tests / minimal setups)
    /// makes that flag fail with `NO_RENDEZVOUS`.
    anon_onion_sender: Option<Arc<dyn veil_types::AnonOnionSender>>,
    /// Optional live-capture broadcast channel (shared with FrameDispatcher).
    /// When set, the IPC server emits plaintext capture events before E2E encryption.
    capture_tx: Option<
        Arc<Mutex<Option<tokio::sync::broadcast::Sender<veil_dispatcher_state::CaptureEvent>>>>,
    >,
    /// Fraction of outgoing APP_SEND frames that get a sampled `trace_id`.
    /// 0.0 = off, 1.0 = all.
    trace_sample_rate: f64,
    /// Pending-ACK tracker: shared with the dispatcher and the
    /// background tick task so that retransmits use the same routing path.
    pending_ack: Option<Arc<Mutex<veil_pending_ack::PendingAckTracker>>>,
    /// Pending recursive-query map: shared with the dispatcher so
    /// IPC initiators can register a oneshot, send a `RecursiveQuery`, and
    /// await the parsed `RecursiveResponse` (which has already updated
    /// `route_cache` / local DHT by the time the oneshot fires).
    pending_recursive: Option<PendingRecursiveMap>,
    /// Optional directory for per-app_id sockets.
    ///
    /// When set, a non-ephemeral APP_BIND creates `{app_socket_dir}/{hex(app_id)}.sock`
    /// with `chmod 0600`. The socket file is removed when the endpoint is unbound.
    app_socket_dir: Option<PathBuf>,
    /// Metrics handle — used to count dropped IPC delivery frames.
    metrics: Option<Arc<dyn IpcMetrics>>,
    /// Anycast service — resolves service tags to candidate node_ids.
    anycast_service: Option<Arc<veil_anycast::AnycastService>>,
    /// Transport-hint registry — answers `TransportHintQuery`
    /// with the locally-observed connect success rates per scheme.
    hint_registry: Option<Arc<veil_transport::hint_registry::TransportHintRegistry>>,
    /// Mobile event sink — receives background-mode
    /// toggles and network-state changes from connected apps.
    mobile_event_sink: Option<Arc<dyn crate::MobileEventSink>>,
    /// Daemon's signing-key wire byte and raw bytes. When
    /// set, `LocalAppMsg::GetNodeIdentity` returns these alongside the
    /// `node_id` already known to the server; otherwise the handler
    /// responds with an empty `public_key` so the client can still
    /// learn the `node_id`. Optional so unit-test fixtures don't have
    /// to fabricate a real pubkey.
    local_identity_algo: u8,
    local_identity_pubkey: Vec<u8>,
    ///.4 P0: the daemon's relay-side X25519
    /// public key that apps must seal push-envelopes against. `None`
    /// means the daemon is not relay-capable (operator did not enable
    /// `anonymity.relay_capable`). Returned to apps via
    /// `NodeIdentityPayload.relay_x25519_pubkey`.
    local_relay_x25519_pubkey: Option<[u8; 32]>,
    /// Peer-list provider — answers `LocalAppMsg::GetPeers`
    /// with a snapshot of currently-active sessions. Without it, the
    /// handler responds with an empty list so apps can detect "feature
    /// not wired" cleanly.
    peer_list_provider: Option<Arc<dyn crate::PeerListProvider>>,
    /// P-Net status provider — answers `LocalAppMsg::PnetStatusQuery`
    /// by surfacing the daemon's per-session MembershipCert verification
    /// result.  Apps (ogate / oproxy / SDK) use this to gate their
    /// admission on the daemon's already-verified cert instead of
    /// keeping a separate static `allowed_node_ids` list.  Without it,
    /// the handler replies `admitted=false / has_cert=false` so strict-
    /// p_net apps fall back to their secondary admission path.
    pnet_status_queries: Option<Arc<crate::handlers::queries::PnetStatusQueries>>,
    /// Listen-transports provider — answers
    /// `LocalAppMsg::ListenTransportsQuery` with the dispatcher's current
    /// listener URI snapshot (wildcards rewritten to the observed external
    /// IP after a NAT probe).  Without it, the handler replies with an
    /// empty list so apps can detect "feature not wired" cleanly.
    listen_transports_provider: Option<Arc<dyn crate::ListenTransportsProvider>>,
    /// Hole-punch driver — answers `LocalAppMsg::AttemptHolePunch`
    /// (explicit call-path hole punch, real-P2P Stage B) by running one
    /// bounded punch attempt on the runtime's NAT orchestration.
    /// Without it, the handler replies the explicit `UNSUPPORTED`
    /// status so apps can detect "feature not wired" cleanly.
    hole_punch_driver: Option<Arc<dyn crate::HolePunchDriver>>,
    /// Bootstrap-URI join sink — handles
    /// `LocalAppMsg::JoinBootstrapUri` requests by decoding the URI
    /// and registering the resulting peer. Without it, the handler
    /// replies with status `INTERNAL_ERROR` + "feature not wired".
    bootstrap_join_sink: Option<Arc<dyn crate::BootstrapJoinSink>>,
    /// Mobile-status provider — answers
    /// `LocalAppMsg::GetMobileStatus` with battery + tier + factor
    /// snapshot. Without it, replies with a default zero-state payload
    /// (apps see "feature off / no battery info" cleanly).
    mobile_status_provider: Option<Arc<dyn crate::MobileStatusProvider>>,
    /// Push-event bus. When set, every connected IPC
    /// client subscribes once at handshake-finish time and receives
    /// `LocalAppMsg::Event` frames whenever the runtime publishes.
    /// Without it, no events are pushed (SDK callers see an empty
    /// receiver — feature off, no protocol error).
    event_bus: Option<Arc<crate::EventBus>>,
    /// audit M6: bounded set of permits gating concurrent IPC
    /// clients. Without it a local user spawning thousands of socket
    /// connections each pre-allocates up to 16 MiB on HELLO body read
    /// → multi-GiB transient memory. At cap, new connections drop
    /// immediately (no queue — queue would itself be unbounded).
    client_semaphore: Arc<tokio::sync::Semaphore>,
    /// Slots for clients that have not yet completed the handshake (V-06).
    preauth_semaphore: Arc<tokio::sync::Semaphore>,
    ///.2: hook the IPC handler calls when an app sets/clears
    /// a sealed push envelope on a rendezvous-publisher entry. When `None`
    /// the handler responds with status `NoMatchingRendezvous` (feature off
    /// gracefully). Wired by the daemon so apps can register FCM/APNs
    /// tokens via a single `LocalAppMsg::SetPushEnvelope` IPC frame.
    push_envelope_sink: Option<Arc<dyn crate::PushEnvelopeSink>>,
    ///.4 P2: mailbox backend (offline store-and-forward).
    /// When `None` the IPC handlers reply with `NotMailboxRelay` (put) or
    /// empty list (fetch) / `removed = 0` (ack) — feature off gracefully.
    /// Wired by the daemon if the operator opted into mailbox role.
    mailbox_backend: Option<Arc<dyn crate::MailboxBackend>>,
    /// Offline seal/open (node-side E2E crypto for store-and-forward). When
    /// `None`, `MailboxSeal`/`MailboxOpen` reply `Failed`. Wired by the daemon.
    mailbox_crypto_sink: Option<Arc<dyn crate::MailboxCryptoSink>>,
    ///.4 P4: outbox backend (sender-side peer-sync store).
    /// When `None` the IPC handlers reply with empty list / removed=0 /
    /// stored=false — feature off gracefully.
    outbox_backend: Option<Arc<dyn crate::OutboxBackend>>,
    ///.4 P5c: rendezvous-replica resolver. When `None`
    /// the IPC handler replies with empty list (apps see "no replica
    /// found" — same as DHT miss).
    rendezvous_resolver: Option<Arc<dyn crate::RendezvousReplicaResolver>>,
    /// Resolves a node's relay X25519 KEM key by node_id over the DHT
    /// (`LocalAppMsg::LookupRelayKey`). When `None`, the handler replies with
    /// no key (apps see "unresolved" — same as a DHT miss).
    relay_key_resolver: Option<Arc<dyn veil_types::RelayKeyResolver>>,
    /// Epic 489.7 generator side: hook the IPC handler calls when an
    /// app sends `LocalAppMsg::CreateBootstrapInvite`.  When `None`
    /// the handler replies with status `INTERNAL_ERROR` + "feature not
    /// wired" so consumer apps can detect missing daemon support
    /// cleanly (same pattern as the other sinks).
    bootstrap_invite_create_sink: Option<Arc<dyn crate::BootstrapInviteCreateSink>>,
    /// Epic 489.8 multi-device pairing: Source side ceremony adapter.
    /// Manages a single in-flight ceremony state per daemon instance.
    pair_source_sink: Option<Arc<dyn crate::PairSourceSink>>,
    /// Epic 489.8 multi-device pairing: Target side ceremony adapter.
    pair_target_sink: Option<Arc<dyn crate::PairTargetSink>>,
}

/// Maximum concurrent IPC client connections held by the server.
/// Sized for realistic deployment: a single phone/desktop has < 10 apps using
/// veil simultaneously; 256 leaves slack for test harnesses and edge cases
/// like a browser extension with many tabs each holding a separate handle.
pub const MAX_IPC_CONCURRENT_CLIENTS: usize = 256;

/// Concurrent IPC clients that have not yet completed the handshake (V-06).
///
/// Much smaller than [`MAX_IPC_CONCURRENT_CLIENTS`] because it bounds a
/// different thing: not "how many apps may be connected" but "how many may be
/// mid-handshake". A real client presents itself immediately, so a slot is
/// held for a round trip. Exhausting this pool costs an attacker nothing and
/// now buys them nothing either — the authenticated pool is untouched.
pub const MAX_IPC_PREAUTH_CLIENTS: usize = 16;

/// Bound the additional process-wide memory exposure even when many local
/// clients ask for the wider window. Each permit reserves at most 14 MiB
/// above the previous per-client limit (256 * (64 KiB - 8 KiB)). Ordinary
/// clients remain usable with the legacy credit when all grants are held.
const MAX_WIDE_STREAM_CREDIT_CLIENTS: usize = 8;
fn wide_stream_credit_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(MAX_WIDE_STREAM_CREDIT_CLIENTS))
}

/// Inter-session idle timeout for an established IPC connection (audit U3).
///
/// If NO traffic flows in EITHER direction — no client→daemon frame AND no
/// daemon→client delivery/event — for this long, the connection is closed so
/// its [`MAX_IPC_CONCURRENT_CLIENTS`] semaphore permit is released. This bounds
/// a post-HELLO slow-loris: a local process can otherwise complete the cheap
/// fixed-size HELLO on 256 connections, then go silent and pin every permit
/// forever (the only pre-existing read timeouts are the 5 s HELLO timeout and
/// the per-frame body deadline, neither of which fires between frames).
///
/// Generous on purpose: ANY real activity in either direction resets it (a
/// receiving client is kept alive by the deliveries it gets), so a legitimately
/// active connection is never dropped — only one that is fully silent both ways
/// ages out, and the SDK reconnects transparently.
pub const IPC_SESSION_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);

impl IpcServer {
    /// Create a new IPC server bound to the given `endpoint`.
    pub fn new(
        endpoint: IpcEndpoint,
        shutdown_rx: watch::Receiver<bool>,
        app_registry: Arc<AppEndpointRegistry>,
        node_id: [u8; 32],
    ) -> Self {
        Self {
            endpoint,
            shutdown_rx,
            app_registry,
            stream_table: Arc::new(IpcStreamTable::new()),
            node_id,
            // Defaults to `node_id`, because for a node with no sovereign
            // document the two ARE the same value.
            bind_node_id: node_id,
            // IPC APP_SEND rate cap. 1000 fps × MTU 65 KB = ~520 Mbps —
            // exactly the testnet ceiling we observed on ogate iperf.
            // For tunnel-style high-throughput apps (ogate) 1000 fps is
            // way too low; raised to a high ceiling that still prevents
            // runaway floods (`0` would disable entirely). Operators
            // chasing higher throughput tune this via `with_max_send_rate()`.
            max_send_rate: 1_000_000,
            session_tx_registry: None,
            stream_bridge: None,
            route_cache: None,
            route_updated: None,
            peer_mlkem_keys: None,
            mlkem_ek_resolver: None,
            session_instance_lookup: None,
            ratchet: None,
            anon_onion_sender: None,
            capture_tx: None,
            trace_sample_rate: 0.01,
            pending_ack: None,
            pending_recursive: None,
            app_socket_dir: None,
            metrics: None,
            anycast_service: None,
            hint_registry: None,
            mobile_event_sink: None,
            local_identity_algo: 0,
            local_identity_pubkey: Vec::new(),
            local_relay_x25519_pubkey: None,
            peer_list_provider: None,
            pnet_status_queries: None,
            listen_transports_provider: None,
            hole_punch_driver: None,
            bootstrap_join_sink: None,
            mobile_status_provider: None,
            event_bus: None,
            client_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_IPC_CONCURRENT_CLIENTS)),
            preauth_semaphore: Arc::new(tokio::sync::Semaphore::new(MAX_IPC_PREAUTH_CLIENTS)),
            push_envelope_sink: None,
            mailbox_backend: None,
            mailbox_crypto_sink: None,
            outbox_backend: None,
            rendezvous_resolver: None,
            relay_key_resolver: None,
            bootstrap_invite_create_sink: None,
            pair_source_sink: None,
            pair_target_sink: None,
        }
    }

    /// Attach the Source-side multi-device pairing sink (Epic 489.8).
    /// Derive app endpoint ids from `id` instead of this node's own node id.
    ///
    /// For a sovereign install that is the IDENTITY: peers address us by it, so
    /// our listener has to be derived from it too. Left unset, app ids keep
    /// coming from the node id, which is right for a node with no document.
    pub fn with_bind_node_id(mut self, id: [u8; 32]) -> Self {
        self.bind_node_id = id;
        self
    }

    pub fn with_pair_source_sink(mut self, sink: Arc<dyn crate::PairSourceSink>) -> Self {
        self.pair_source_sink = Some(sink);
        self
    }

    /// Attach the Target-side multi-device pairing sink (Epic 489.8).
    pub fn with_pair_target_sink(mut self, sink: Arc<dyn crate::PairTargetSink>) -> Self {
        self.pair_target_sink = Some(sink);
        self
    }

    /// Attach a bootstrap-invite-create sink (Epic 489.7 generator
    /// side).  When set, `LocalAppMsg::CreateBootstrapInvite` is
    /// dispatched to the sink, which assembles the daemon's own
    /// invite URI.  Without it, the handler replies with status
    /// `INTERNAL_ERROR` + "feature not wired".
    pub fn with_bootstrap_invite_create_sink(
        mut self,
        sink: Arc<dyn crate::BootstrapInviteCreateSink>,
    ) -> Self {
        self.bootstrap_invite_create_sink = Some(sink);
        self
    }

    ///.2: wire the runtime's push-envelope sink so apps
    /// can register sealed FCM/APNs tokens via IPC.
    pub fn with_push_envelope_sink(mut self, sink: Arc<dyn crate::PushEnvelopeSink>) -> Self {
        self.push_envelope_sink = Some(sink);
        self
    }

    ///.4 P2: wire the mailbox backend so apps can put
    /// fetch, and ack offline-delivery blobs via IPC. Without this
    /// `MailboxPut` returns `NotMailboxRelay`, `MailboxFetch` returns
    /// an empty list, and `MailboxAck` returns `removed = 0`.
    pub fn with_mailbox_backend(mut self, backend: Arc<dyn crate::MailboxBackend>) -> Self {
        self.mailbox_backend = Some(backend);
        self
    }

    /// Wire the offline seal/open crypto sink (node-side E2E for store-and-
    /// forward delivery). Without this, `MailboxSeal`/`MailboxOpen` reply
    /// `Failed`.
    pub fn with_mailbox_crypto_sink(mut self, sink: Arc<dyn crate::MailboxCryptoSink>) -> Self {
        self.mailbox_crypto_sink = Some(sink);
        self
    }

    ///.4 P4: wire the outbox backend so apps can
    /// record / look up / ack pending peer-sync entries via IPC.
    pub fn with_outbox_backend(mut self, backend: Arc<dyn crate::OutboxBackend>) -> Self {
        self.outbox_backend = Some(backend);
        self
    }

    ///.4 P5c: wire the rendezvous-replica resolver so
    /// apps can find K candidate mailbox-relays for a receiver via
    /// IPC `LookupRendezvousReplicas`. Without it, the handler
    /// always returns an empty list.
    pub fn with_rendezvous_resolver(
        mut self,
        resolver: Arc<dyn crate::RendezvousReplicaResolver>,
    ) -> Self {
        self.rendezvous_resolver = Some(resolver);
        self
    }

    /// Wire the relay-key resolver so apps can resolve a node's relay X25519
    /// KEM key by node_id via IPC `LookupRelayKey`. Without it, the handler
    /// always replies "unresolved".
    pub fn with_relay_key_resolver(
        mut self,
        resolver: Arc<dyn veil_types::RelayKeyResolver>,
    ) -> Self {
        self.relay_key_resolver = Some(resolver);
        self
    }

    /// Enable per-app_id socket mode.
    ///
    /// After this call, non-ephemeral `APP_BIND` requests will create a
    /// dedicated Unix socket at `{dir}/{hex(app_id)}.sock` with `0600` permissions.
    pub fn with_app_socket_dir(mut self, dir: PathBuf) -> Self {
        self.app_socket_dir = Some(dir);
        self
    }

    /// Override the per-client APP_SEND rate limit (messages/second).
    pub fn with_max_send_rate(mut self, rate: u32) -> Self {
        self.max_send_rate = rate;
        self
    }

    /// Attach the session outbox registry so that remote IPC sends are forwarded
    /// over the active OVL1 session to the destination peer.
    pub fn with_session_tx_registry(mut self, reg: Arc<dyn FrameBroadcaster>) -> Self {
        self.session_tx_registry = Some(reg);
        self
    }

    /// Attach the cross-node stream-forwarding bridge so `STREAM_OPEN` to a
    /// remote `dst_node_id` bridges onto the wire `AppOpen`/`AppData`/`AppClose`
    /// machinery instead of returning `REMOTE_NOT_IMPLEMENTED`.
    pub fn with_stream_bridge(mut self, bridge: crate::bridge::IpcStreamBridge) -> Self {
        self.stream_bridge = Some(bridge);
        self
    }

    /// Attach the route cache so that APP_SEND frames can be relayed via a
    /// next-hop when no direct session exists.
    pub fn with_route_cache(mut self, cache: Arc<RwLock<veil_routing::RouteCache>>) -> Self {
        self.route_cache = Some(cache);
        self
    }

    /// Attach the route-updated notifier so that `handle_ipc_send` can wait
    /// for reactive route discovery.
    pub fn with_route_updated(mut self, notify: Arc<tokio::sync::Notify>) -> Self {
        self.route_updated = Some(notify);
        self
    }

    /// Attach the peer ML-KEM key cache for E2E encryption on relay-path sends
    ///. Only the *recipient's* encapsulation key is needed here;
    /// the local decapsulation key is only used in `FrameDispatcher` for
    /// decrypting *incoming* envelopes.
    pub fn with_e2e_keys(
        mut self,
        peer_mlkem_keys: Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>,
    ) -> Self {
        self.peer_mlkem_keys = Some(peer_mlkem_keys);
        self
    }

    /// Attach the cold-start ML-KEM-EK resolver.  When the `with_e2e_keys`
    /// cache misses for a target node_id, the IPC send-handler invokes
    /// this resolver to fetch the recipient's EK from the DHT (instance
    /// registry walk + cert chain verification) and cache it on success.
    /// Without the resolver, cache misses surface as `NO_E2E_KEY` errors
    /// (legacy behaviour preserved).  Epic 486.1 slice 3, audit batch
    /// 2026-05-23.
    pub fn with_mlkem_ek_resolver(
        mut self,
        resolver: Arc<dyn veil_types::MlKemEkResolver>,
    ) -> Self {
        self.mlkem_ek_resolver = Some(resolver);
        self
    }

    /// Attach the session-instance lookup, so a session-backed ratchet seal
    /// can resolve the recipient's cert for the DEVICE the session actually
    /// terminates at (defect №35). Without it the seal keys to whichever
    /// registry row the singular resolve's zero-valued freshness tie hands
    /// back — exact for single-instance peers, 1-in-N for a family.
    #[must_use]
    pub fn with_session_instance_lookup(
        mut self,
        lookup: Arc<dyn veil_types::SessionInstanceLookup>,
    ) -> Self {
        self.session_instance_lookup = Some(lookup);
        self
    }

    /// Attach the shared ratchet conversations, so one-to-one sends can run
    /// key agreement instead of a bare encapsulation to a published key.
    #[must_use]
    pub fn with_ratchet(mut self, ratchet: veil_e2e::RatchetRuntime) -> Self {
        self.ratchet = Some(ratchet);
        self
    }

    /// Attach the authenticated anonymous (onion/rendezvous) sender used by the
    /// `anonymous_authenticated` send flag.
    pub fn with_anon_onion_sender(mut self, sender: Arc<dyn veil_types::AnonOnionSender>) -> Self {
        self.anon_onion_sender = Some(sender);
        self
    }

    /// Attach the live-capture broadcast channel so the IPC server can emit
    /// plaintext capture events for outbound E2E-encrypted frames.
    pub fn with_capture_tx(
        mut self,
        capture_tx: Arc<
            Mutex<Option<tokio::sync::broadcast::Sender<veil_dispatcher_state::CaptureEvent>>>,
        >,
    ) -> Self {
        self.capture_tx = Some(capture_tx);
        self
    }

    /// Set the trace sampling rate. Default: 0.01 (1 %).
    pub fn with_trace_sample_rate(mut self, rate: f64) -> Self {
        self.trace_sample_rate = rate.clamp(0.0, 1.0);
        self
    }

    /// Attach the metrics handle for delivery-drop counting.
    pub fn with_metrics(mut self, metrics: Arc<dyn IpcMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Attach the pending-ACK tracker.
    pub fn with_pending_ack(
        mut self,
        tracker: Arc<Mutex<veil_pending_ack::PendingAckTracker>>,
    ) -> Self {
        self.pending_ack = Some(tracker);
        self
    }

    /// Attach the pending recursive-query map shared with the
    /// dispatcher, enabling IPC reactive discovery to await parsed responses.
    pub fn with_pending_recursive(mut self, map: PendingRecursiveMap) -> Self {
        self.pending_recursive = Some(map);
        self
    }

    /// Attach the anycast service for service-tag resolution.
    pub fn with_anycast_service(mut self, svc: Arc<veil_anycast::AnycastService>) -> Self {
        self.anycast_service = Some(svc);
        self
    }

    /// Attach the transport-hint registry so `TransportHintQuery`
    /// returns ranked schemes from the registry's live observations.
    pub fn with_hint_registry(
        mut self,
        registry: Arc<veil_transport::hint_registry::TransportHintRegistry>,
    ) -> Self {
        self.hint_registry = Some(registry);
        self
    }

    /// Attach the mobile event sink. When set, the
    /// IPC dispatcher routes `SetMobileBackgroundMode` and `NetworkChanged`
    /// payloads to the sink; without it, those messages are silently
    /// ignored (caller-friendly default for non-mobile deployments).
    pub fn with_mobile_event_sink(mut self, sink: Arc<dyn crate::MobileEventSink>) -> Self {
        self.mobile_event_sink = Some(sink);
        self
    }

    /// Attach the daemon's signing-key wire byte + raw public-key bytes
    /// so `LocalAppMsg::GetNodeIdentity` can return them.
    /// When unset, the handler returns an empty `public_key` (still
    /// valid wire format — clients learn `node_id` only).
    pub fn with_local_identity(mut self, algo: u8, public_key: Vec<u8>) -> Self {
        self.local_identity_algo = algo;
        self.local_identity_pubkey = public_key;
        self
    }

    ///.4 P0: wire the relay-side X25519
    /// public key that apps must seal push-envelopes against. Returned
    /// alongside the signing pubkey via `NodeIdentityPayload`. `None`
    /// (the default) means the daemon is not relay-capable, and apps
    /// must pick a different relay for push-envelope sealing.
    pub fn with_relay_x25519_pubkey(mut self, pubkey: [u8; 32]) -> Self {
        self.local_relay_x25519_pubkey = Some(pubkey);
        self
    }

    /// Attach a peer-list provider. When set
    /// `LocalAppMsg::GetPeers` snapshots active sessions via the
    /// provider and replies with `PeersList`. Without it, the reply is
    /// always empty.
    pub fn with_peer_list_provider(mut self, provider: Arc<dyn crate::PeerListProvider>) -> Self {
        self.peer_list_provider = Some(provider);
        self
    }

    /// Attach a P-Net status provider. When set
    /// `LocalAppMsg::PnetStatusQuery` is routed to the provider and the
    /// reply carries verified MembershipCert state.  Without it, the
    /// reply is always `admitted=false / has_cert=false` so apps in
    /// strict p_net mode reject and fall back to their secondary path.
    pub fn with_pnet_status_provider(
        mut self,
        provider: Arc<dyn crate::PnetStatusProvider>,
    ) -> Self {
        self.pnet_status_queries = Some(Arc::new(
            crate::handlers::queries::PnetStatusQueries::new(provider),
        ));
        self
    }

    /// Attach a listen-transports provider. When set
    /// `LocalAppMsg::ListenTransportsQuery` is routed to the provider and
    /// the reply carries the daemon's current listener URIs. Without it,
    /// the reply is an empty list.
    pub fn with_listen_transports_provider(
        mut self,
        provider: Arc<dyn crate::ListenTransportsProvider>,
    ) -> Self {
        self.listen_transports_provider = Some(provider);
        self
    }

    /// Attach a hole-punch driver. When set
    /// `LocalAppMsg::AttemptHolePunch` is dispatched to the driver for
    /// one bounded explicit punch attempt (real-P2P Stage B call path).
    /// Without it, the reply is the explicit `UNSUPPORTED` status so
    /// apps can detect "feature not wired" cleanly.
    pub fn with_hole_punch_driver(mut self, driver: Arc<dyn crate::HolePunchDriver>) -> Self {
        self.hole_punch_driver = Some(driver);
        self
    }

    /// Attach a bootstrap-join sink. When set
    /// `LocalAppMsg::JoinBootstrapUri` is dispatched to the sink for
    /// URI decode + verify + peer registration. Without it, the
    /// handler replies with status `INTERNAL_ERROR` so apps can detect
    /// "feature not wired" cleanly.
    pub fn with_bootstrap_join_sink(mut self, sink: Arc<dyn crate::BootstrapJoinSink>) -> Self {
        self.bootstrap_join_sink = Some(sink);
        self
    }

    /// Attach a mobile-status provider. When set
    /// `LocalAppMsg::GetMobileStatus` snapshots the daemon's current
    /// mobile/battery state via the provider. Without it, replies
    /// with a default zero-state payload — apps see the feature as off
    /// rather than a protocol error.
    pub fn with_mobile_status_provider(
        mut self,
        provider: Arc<dyn crate::MobileStatusProvider>,
    ) -> Self {
        self.mobile_status_provider = Some(provider);
        self
    }

    /// Attach a push-event bus. Every IPC client subscribes
    /// once at connect time and receives a copy of every `EventPayload`
    /// the runtime publishes as a `LocalAppMsg::Event` frame. Without
    /// it, no push events are emitted — SDK consumers see an empty
    /// receiver, which lets the runtime stay event-source-agnostic
    /// (the bus binds publishers to subscribers).
    pub fn with_event_bus(mut self, bus: Arc<crate::EventBus>) -> Self {
        self.event_bus = Some(bus);
        self
    }

    /// Run the accept loop. Dispatches on the configured backend:
    /// `IpcEndpoint::Unix(path)` — atomic socket recreation via `bind ⇒
    /// chmod ⇒ rename` (race fix preserved).
    /// `IpcEndpoint::Tcp { bind_addr, runtime_dir }` — bind TCP listener
    /// write `ipc.port` + `ipc.token` sidecars to `runtime_dir` so clients
    /// can authenticate.
    pub async fn run(&mut self) -> std::io::Result<()> {
        match self.endpoint.clone() {
            IpcEndpoint::Unix(path) => self.run_unix(path).await,
            IpcEndpoint::Tcp {
                bind_addr,
                runtime_dir,
            } => self.run_tcp(bind_addr, runtime_dir).await,
            #[cfg(windows)]
            IpcEndpoint::NamedPipe {
                pipe_name,
                runtime_dir,
            } => self.run_named_pipe(pipe_name, runtime_dir).await,
            #[cfg(not(windows))]
            IpcEndpoint::NamedPipe { .. } => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "NamedPipe IPC endpoint is only supported on Windows",
            )),
        }
    }

    async fn run_unix(&mut self, socket_path: PathBuf) -> std::io::Result<()> {
        // atomic socket recreation. See git history for full
        // rationale; in short we bind to a `.tmp` path, chmod 0600 *then*
        // rename — eliminating the TOCTOU window between remove+bind that a
        // naive flow exposes.
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp_path = socket_path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp_path);
        let listener = transport::bind_unix(&tmp_path)?;
        #[cfg(unix)]
        let mut owned_path = UnixSocketPath::new(tmp_path.clone())?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&tmp_path, perms)?;
        }
        std::fs::rename(&tmp_path, &socket_path)?;
        #[cfg(unix)]
        {
            owned_path.path = socket_path.clone();
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&socket_path, perms)?;
        }

        self.accept_loop(&listener).await;

        #[cfg(not(unix))]
        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }

    async fn run_tcp(
        &mut self,
        bind_addr: std::net::SocketAddr,
        runtime_dir: PathBuf,
    ) -> std::io::Result<()> {
        // Owner-only (0o700 / owner-SID-only DACL): this directory is where
        // `ipc.token` lands, and the bearer token in it is the whole gate on
        // the TCP-loopback and named-pipe backends.
        veil_util::create_dir_owner_only(&runtime_dir)?;
        let (listener, local_addr, token) = transport::bind_tcp(bind_addr).await?;
        // write port + token through atomic
        // `OpenOptions::mode(0o600).create(true)` helpers (in
        // `veil-local-transport`) instead of a `std::fs::write` +
        // post-chmod sequence. The old sequence had a TOCTOU window
        // between create-with-default-umask (often 0o644) and the
        // chmod to 0o600 — any local process on the same uid range
        // could scrape the token off disk during that millisecond.
        // The helper also zeroizes the hex copy of the token on drop.
        transport::write_port_file(&runtime_dir.join(IPC_PORT_FILENAME), local_addr.port()).await?;
        transport::write_token_file(&runtime_dir.join(IPC_TOKEN_FILENAME), &token).await?;

        self.accept_loop(&listener).await;

        let _ = std::fs::remove_file(runtime_dir.join(IPC_PORT_FILENAME));
        let _ = std::fs::remove_file(runtime_dir.join(IPC_TOKEN_FILENAME));
        Ok(())
    }

    /// Windows NamedPipe backend. Mirrors `run_tcp` but binds
    /// the underlying `LocalListener::NamedPipe` and writes `ipc.pipe` (the
    /// pipe name) instead of `ipc.port` (a number) as the discovery sidecar.
    /// The per-accept work in `accept_loop` is identical — every backend
    /// produces the same `LocalStream` shape.
    #[cfg(windows)]
    async fn run_named_pipe(
        &mut self,
        pipe_name: String,
        runtime_dir: PathBuf,
    ) -> std::io::Result<()> {
        // Owner-only (0o700 / owner-SID-only DACL): this directory is where
        // `ipc.token` lands, and the bearer token in it is the whole gate on
        // the TCP-loopback and named-pipe backends.
        veil_util::create_dir_owner_only(&runtime_dir)?;
        let (listener, actual_name, token) = veil_local_transport::bind_named_pipe(&pipe_name)?;
        // route the token write through
        // `write_token_file` for hex-buffer zeroize parity with the
        // TCP backend. On Windows the `mode(0o600)` is a no-op (NTFS
        // ACLs would need a separate mechanism —), but
        // the runtime-dir ACL inherited on `create_dir_all` already
        // restricts to the local user. The pipe-name sidecar is non-
        // secret discovery data; plain write is fine.
        std::fs::write(runtime_dir.join(IPC_PIPE_FILENAME), actual_name.as_bytes())?;
        transport::write_token_file(&runtime_dir.join(IPC_TOKEN_FILENAME), &token).await?;

        self.accept_loop(&listener).await;

        let _ = std::fs::remove_file(runtime_dir.join(IPC_PIPE_FILENAME));
        let _ = std::fs::remove_file(runtime_dir.join(IPC_TOKEN_FILENAME));
        Ok(())
    }

    /// Shared accept loop — used by both Unix and TCP backends. Each
    /// `IpcStream` is dispatched to a per-connection task; the per-connection
    /// state is cloned out of `&self` once per accept so the spawned task is
    /// fully `'static`.
    async fn accept_loop(&mut self, listener: &transport::IpcListener) {
        let mut shutdown_rx = self.shutdown_rx.clone();

        // A2 glue: periodic stream-idle reaper. The
        // primitive shipped in `IpcStreamTable` (commit `6a1588b`) exposed
        // `reap_stale(idle_timeout) -> Vec<u32>`; this is the caller-side
        // wiring that makes it actually fire. Without a periodic invocation
        // a stream that broke without a CLOSE frame would sit in the table
        // forever, holding the per-stream watermarks and (more importantly)
        // the slot's window-update buffer. Slow-reader DoS protected.
        //
        // 60 s tick is a compromise: shorter would burn CPU on no-op
        // sweeps; longer leaves orphaned streams alive past the
        // `DEFAULT_STREAM_IDLE_TIMEOUT = 5 min` window long enough to
        // matter under sustained orphan-rate. Reaper exits when the
        // shutdown signal fires.
        let reaper_streams = Arc::clone(&self.stream_table);
        let reaper_broadcaster = self.session_tx_registry.clone();
        let reaper_bridge = self.stream_bridge.clone();
        let mut reaper_shutdown = self.shutdown_rx.clone();
        let reaper_handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    changed = reaper_shutdown.changed() => {
                        if changed.is_ok() && *reaper_shutdown.borrow() { break; }
                    }
                    _ = tick.tick() => {
                        let _evicted = reaper_streams
                            .reap_stale(crate::streams::DEFAULT_STREAM_IDLE_TIMEOUT);
                        // Eviction count not surfaced here intentionally
                        // — operators noticing high stream churn should
                        // look at IPC metrics, not parse log lines.

                        // Companion sweep for remote-bound streams (the sibling
                        // map `reap_stale` does not touch). For each evicted
                        // remote stream, tell the peer to release its wire-side
                        // state and drop the inbound bridge registration so the
                        // parked per-stream bridge task observes its `data_rx`
                        // close and exits.
                        for target in reaper_streams
                            .reap_stale_remote(crate::streams::DEFAULT_STREAM_IDLE_TIMEOUT)
                        {
                            teardown_remote_target(
                                &target,
                                reaper_broadcaster.as_deref(),
                                reaper_bridge.as_ref(),
                            );
                        }
                    }
                }
            }
        });

        let result = self.accept_loop_inner(listener, &mut shutdown_rx).await;

        // Reaper task exits on its own when shutdown_rx fires; reach in
        // and await its completion so it doesn't leak past `run`'s scope.
        let _ = reaper_handle.await;

        result
    }

    /// Inner accept loop split out from [`Self::accept_loop`] so the
    /// outer wrapper can spawn a parallel reaper task without duplicating
    /// the shutdown / accept select logic.
    async fn accept_loop_inner(
        &mut self,
        listener: &transport::IpcListener,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                // biased: on shutdown, don't accept a new client that races
                // the signal — pick the shutdown branch first.
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_ok() && *shutdown_rx.borrow() { break; }
                }
                accepted = listener.accept_raw() => {
                    // slow-loris fix: `accept_raw` returns
                    // immediately after kernel TCP-accept, without awaiting
                    // the 32-byte token handshake. The handshake (which
                    // can stall up to TOKEN_READ_TIMEOUT=3s on a malicious
                    // client) runs inside the spawned task below, so the
                    // accept loop is never blocked by stragglers.
                    if let Ok((pending, peer_info)) = accepted {
                        // audit U9: enforce the per-connection peer-uid match as
                        // a kernel-level secondary gate, mirroring the admin
                        // plane (admin.rs). On Unix this rejects a cross-user
                        // connection (SO_PEERCRED / getpeereid) even if the
                        // socket's 0o600 mode were ever loosened or the socket
                        // sat in a sticky world-writable dir; on TCP / named-pipe
                        // backends `uid_matches_local` is always true, so this is
                        // a no-op there. The IPC plane carries powerful ops
                        // (send-as-node, GetPeers, bootstrap joins), so it should
                        // not rely on the on-disk socket mode alone.
                        if !peer_info.uid_matches_local {
                            drop(pending);
                            continue;
                        }
                        // audit M6: cap concurrent IPC clients.
                        // Without semaphore a local user can spawn thousands of
                        // unix-socket connections, each pre-allocating up to
                        // 16 MiB on HELLO body read → multi-GiB transient OOM.
                        // try_acquire_owned drops the new connection if cap
                        // reached (queue would itself be unbounded).
                        //
                        // audit V-06: that cap is for AUTHENTICATED clients and
                        // is taken after the handshake. Taken before, a series
                        // of connections that never say anything held the whole
                        // pool for the handshake timeout and locked out every
                        // legitimate app. Unauthenticated arrivals are charged
                        // to a separate, much smaller pool they can exhaust
                        // without touching the real one.
                        let preauth_permit = match self
                            .preauth_semaphore
                            .clone()
                            .try_acquire_owned()
                        {
                            Ok(p) => p,
                            Err(_) => {
                                drop(pending);
                                continue;
                            }
                        };
                        let main_semaphore = Arc::clone(&self.client_semaphore);
                        let registry = Arc::clone(&self.app_registry);
                        let streams = Arc::clone(&self.stream_table);
                        let node_id = self.node_id;
                        let bind_node_id = self.bind_node_id;
                        let max_rate = self.max_send_rate;
                        let tx_reg = self.session_tx_registry.clone();
                        let stream_bridge = self.stream_bridge.clone();
                        let route_cache = self.route_cache.clone();
                        let route_updated = self.route_updated.clone();
                        let peer_mlkem_keys = self.peer_mlkem_keys.clone();
                        let mlkem_ek_resolver = self.mlkem_ek_resolver.clone();
                        let session_instance_lookup = self.session_instance_lookup.clone();
                        let ratchet = self.ratchet.clone();
                        let anon_onion_sender = self.anon_onion_sender.clone();
                        let capture_tx = self.capture_tx.clone();
                        let trace_sample_rate = self.trace_sample_rate;
                        let pending_ack = self.pending_ack.clone();
                        let pending_recursive = self.pending_recursive.clone();
                        let app_socket_dir = self.app_socket_dir.clone();
                        let metrics = self.metrics.clone();
                        let anycast_service = self.anycast_service.clone();
                        let hint_registry = self.hint_registry.clone();
                        let mobile_event_sink = self.mobile_event_sink.clone();
                        let local_identity_algo = self.local_identity_algo;
                        let local_identity_pubkey = self.local_identity_pubkey.clone();
                        let local_relay_x25519_pubkey = self.local_relay_x25519_pubkey;
                        let peer_list_provider = self.peer_list_provider.clone();
                        let pnet_status_queries = self.pnet_status_queries.clone();
                        let listen_transports_provider = self.listen_transports_provider.clone();
                        let hole_punch_driver = self.hole_punch_driver.clone();
                        let bootstrap_join_sink = self.bootstrap_join_sink.clone();
                        let mobile_status_provider = self.mobile_status_provider.clone();
                        let event_bus = self.event_bus.clone();
                        let push_envelope_sink = self.push_envelope_sink.clone();
                        let mailbox_backend = self.mailbox_backend.clone();
                        let mailbox_crypto_sink = self.mailbox_crypto_sink.clone();
                        let outbox_backend = self.outbox_backend.clone();
                        let rendezvous_resolver = self.rendezvous_resolver.clone();
                        let relay_key_resolver = self.relay_key_resolver.clone();
                        let bootstrap_invite_create_sink =
                            self.bootstrap_invite_create_sink.clone();
                        let pair_source_sink = self.pair_source_sink.clone();
                        let pair_target_sink = self.pair_target_sink.clone();
                        // A client task that outlives its server is a client
                        // task nobody can stop: it holds the registry, the
                        // sinks and its permit for the life of the process,
                        // and `run` returning says nothing about it (report9
                        // V-13). The accept loop had this signal all along;
                        // the clients it spawned did not.
                        let mut client_shutdown = self.shutdown_rx.clone();
                        tokio::spawn(async move {
                            let client = async move {
                            // The pre-auth permit covers the handshake only,
                            // and is handed back the moment the client proves
                            // itself — a slow-but-legitimate app must not sit
                            // in a pre-auth slot for its whole session.
                            let preauth_permit = preauth_permit;
                            // complete the token-handshake step
                            // here (off the accept loop). Failures (timeout
                            // mismatch, EOF) drop the connection silently —
                            // typical for a probe or misconfigured client.
                            let stream = match pending.verify().await {
                                Ok(s) => s,
                                Err(_) => return,
                            };
                            // Authenticated. Now charge the real pool (M6),
                            // held for the lifetime of the client task.
                            let Ok(permit) = main_semaphore.try_acquire_owned() else {
                                return;
                            };
                            drop(preauth_permit);
                            let _permit = permit;
                            // Surface errors that ended the client task so
                            // operators can diagnose IPC disconnects without
                            // strace. Tracing is wired in at log-level WARN
                            // by the daemon binary.
                            if let Err(e) = handle_ipc_client(stream, registry, streams, node_id, bind_node_id, max_rate, tx_reg, route_cache, route_updated, peer_mlkem_keys, mlkem_ek_resolver, session_instance_lookup, ratchet, anon_onion_sender, capture_tx, trace_sample_rate, pending_ack, pending_recursive, app_socket_dir, metrics, anycast_service, hint_registry, mobile_event_sink, local_identity_algo, local_identity_pubkey, local_relay_x25519_pubkey, peer_list_provider, bootstrap_join_sink, mobile_status_provider, event_bus, push_envelope_sink, mailbox_backend, mailbox_crypto_sink, outbox_backend, rendezvous_resolver, relay_key_resolver, bootstrap_invite_create_sink, pair_source_sink, pair_target_sink, pnet_status_queries, listen_transports_provider, hole_punch_driver, stream_bridge).await {
                                eprintln!("[veil-ipc] client disconnected: {e} (kind={:?})", e.kind());
                            }
                            };
                            // Dropped, not aborted: cancelling at an await
                            // boundary is what releases the socket, the
                            // permit and every Arc this client holds, and it
                            // happens between frames rather than inside one.
                            if *client_shutdown.borrow() {
                                return;
                            }
                            tokio::pin!(client);
                            loop {
                                tokio::select! {
                                    () = &mut client => return,
                                    changed = client_shutdown.changed() => {
                                        if changed.is_err() || *client_shutdown.borrow() {
                                            return;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    }
}

// ── Per-client handler ──────────────────────────────────────────────────────

/// Aborts the wrapped task when dropped.
///
/// Used for the per-connection read-half task so it is torn down on EVERY exit
/// path of `handle_ipc_client` — including `?` error propagation out of a frame
/// handler (e.g. a handler hitting its decode-failure cap) — not only the
/// `select!`-loop `break`. The previous explicit `read_task.abort()` after the
/// loop was bypassed on those error-exit paths, leaking the read task parked in
/// `read_frame` and holding the socket read-half fd open (audit M4, completing
/// U3).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Emit the wire `AppClose` to the peer and drop the inbound bridge
/// registration for a remote-bound stream whose table entry has **already**
/// been removed (by `close_remote` / `reap_stale_remote`). Freeing the peer's
/// wire-side state + removing `veil_stream_rx` lets the parked per-stream
/// bridge task observe its `data_rx` close and wind down.
fn teardown_remote_target(
    target: &crate::streams::RemoteStreamTarget,
    session_tx_registry: Option<&dyn FrameBroadcaster>,
    stream_bridge: Option<&crate::bridge::IpcStreamBridge>,
) {
    if let Some(b) = session_tx_registry {
        crate::handlers::stream::send_app_close(
            b,
            &target.dst_node_id,
            target.wire_stream_id,
            target.app_id,
            target.endpoint_id,
        );
    }
    if let Some(bridge) = stream_bridge {
        bridge
            .veil_stream_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(target.dst_node_id, target.wire_stream_id));
    }
}

/// Tear down one IPC stream the client owns, mirroring the `STREAM_CLOSE`
/// read-loop arm so explicit-close and implicit (disconnect) teardown stay
/// identical. Remote-bound → wire `AppClose` + bridge teardown; local pair →
/// notify both endpoints. Idempotent: a second call for an already-closed id is
/// a no-op (`close_remote` returns `None`, `close` early-returns).
fn close_owned_stream(
    stream_id: u32,
    stream_table: &IpcStreamTable,
    session_tx_registry: Option<&dyn FrameBroadcaster>,
    stream_bridge: Option<&crate::bridge::IpcStreamBridge>,
) {
    if let Some(target) = stream_table.close_remote(stream_id) {
        teardown_remote_target(&target, session_tx_registry, stream_bridge);
    } else {
        stream_table.close(stream_id);
    }
}

/// Snapshot of every stream id a client owns (opener ∪ acceptor), deduplicated
/// — a loopback open can place the same id in both sets and closing twice must
/// not double-emit a wire `AppClose`.
fn owned_stream_ids_of(
    opener: &std::sync::Mutex<std::collections::HashSet<u32>>,
    acceptor: &std::sync::Mutex<std::collections::HashSet<u32>>,
) -> Vec<u32> {
    let mut ids: std::collections::HashSet<u32> = opener
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .copied()
        .collect();
    ids.extend(
        acceptor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .copied(),
    );
    ids.into_iter().collect()
}

/// Closes every stream a departing IPC client still owns, when it drops.
///
/// This sweep used to be trailing statements after the connection loop, which
/// meant it ran only on the `break`-driven exits. Every `?` in the frame
/// dispatcher — `handle_stream_open(...).await?` among ~40 others — returns
/// straight out of `handle_ipc_client` and skipped it entirely, so a client
/// that vanished while a handler was mid-write leaked ALL of its streams,
/// correctly-claimed ones included: each keeps a `MAX_TOTAL_STREAMS` slot, a
/// bridge task parked on `data_rx`, and wire-side state on the peer, until the
/// idle reaper eventually notices. As a `Drop` it runs on every path there is,
/// including a panic unwinding out of the loop.
///
/// Declared AFTER `IpcClientState` so it drops BEFORE it — the endpoints must
/// still be registered while the sweep notifies them.
pub(crate) struct ClientStreamCleanup {
    opener: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    acceptor: Arc<std::sync::Mutex<std::collections::HashSet<u32>>>,
    acceptor_routes: SharedAcceptorRoutes,
    stream_table: Arc<IpcStreamTable>,
    session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
    stream_bridge: Option<crate::bridge::IpcStreamBridge>,
}

impl Drop for ClientStreamCleanup {
    fn drop(&mut self) {
        // EOF / idle / write-error / `?` exits never send STREAM_CLOSE, so
        // without this a remote-bound stream leaks: its inbound bridge stays
        // parked on `data_rx`, its slot is held against MAX_TOTAL_STREAMS, and
        // the peer keeps wire-side state. Local pairs notify both endpoints;
        // remotes emit a wire `AppClose` + drop the bridge registration (see
        // `close_owned_stream`). Idempotent, so it is harmless for streams the
        // client already closed explicitly.
        for stream_id in owned_stream_ids_of(&self.opener, &self.acceptor) {
            // Acceptor of a REMOTE-opened stream: notify the opener's node so
            // it doesn't leak its wire-side stream (`close_owned_stream` only
            // covers opener-side remote routes + local pairs). Mirrors the
            // explicit-close path.
            let route = self
                .acceptor_routes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .by_ipc
                .get(&stream_id)
                .map(|entry| entry.route);
            if let Some(route) = route
                && let Some(b) = self.session_tx_registry.as_deref()
            {
                crate::handlers::stream::send_app_close(
                    b,
                    &route.opener_node_id,
                    route.wire_stream_id,
                    route.app_id,
                    route.endpoint_id,
                );
            }
            close_owned_stream(
                stream_id,
                &self.stream_table,
                self.session_tx_registry.as_deref(),
                self.stream_bridge.as_ref(),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_ipc_client(
    mut stream: IpcStream,
    app_registry: Arc<AppEndpointRegistry>,
    stream_table: Arc<IpcStreamTable>,
    node_id: [u8; 32],
    // See `IpcServer::bind_node_id` — the ADDRESS half, not the local one.
    bind_node_id: [u8; 32],
    max_send_rate: u32,
    session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
    route_cache: Option<Arc<RwLock<veil_routing::RouteCache>>>,
    route_updated: Option<Arc<tokio::sync::Notify>>,
    peer_mlkem_keys: Option<Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>>,
    mlkem_ek_resolver: Option<Arc<dyn veil_types::MlKemEkResolver>>,
    session_instance_lookup: Option<Arc<dyn veil_types::SessionInstanceLookup>>,
    ratchet: Option<veil_e2e::RatchetRuntime>,
    anon_onion_sender: Option<Arc<dyn veil_types::AnonOnionSender>>,
    capture_tx: Option<
        Arc<Mutex<Option<tokio::sync::broadcast::Sender<veil_dispatcher_state::CaptureEvent>>>>,
    >,
    trace_sample_rate: f64,
    pending_ack: Option<Arc<Mutex<veil_pending_ack::PendingAckTracker>>>,
    pending_recursive: Option<PendingRecursiveMap>,
    app_socket_dir: Option<PathBuf>,
    metrics: Option<Arc<dyn IpcMetrics>>,
    anycast_service: Option<Arc<veil_anycast::AnycastService>>,
    hint_registry: Option<Arc<veil_transport::hint_registry::TransportHintRegistry>>,
    mobile_event_sink: Option<Arc<dyn crate::MobileEventSink>>,
    local_identity_algo: u8,
    local_identity_pubkey: Vec<u8>,
    local_relay_x25519_pubkey: Option<[u8; 32]>,
    peer_list_provider: Option<Arc<dyn crate::PeerListProvider>>,
    bootstrap_join_sink: Option<Arc<dyn crate::BootstrapJoinSink>>,
    mobile_status_provider: Option<Arc<dyn crate::MobileStatusProvider>>,
    event_bus: Option<Arc<crate::EventBus>>,
    push_envelope_sink: Option<Arc<dyn crate::PushEnvelopeSink>>,
    mailbox_backend: Option<Arc<dyn crate::MailboxBackend>>,
    mailbox_crypto_sink: Option<Arc<dyn crate::MailboxCryptoSink>>,
    outbox_backend: Option<Arc<dyn crate::OutboxBackend>>,
    rendezvous_resolver: Option<Arc<dyn crate::RendezvousReplicaResolver>>,
    relay_key_resolver: Option<Arc<dyn veil_types::RelayKeyResolver>>,
    bootstrap_invite_create_sink: Option<Arc<dyn crate::BootstrapInviteCreateSink>>,
    pair_source_sink: Option<Arc<dyn crate::PairSourceSink>>,
    pair_target_sink: Option<Arc<dyn crate::PairTargetSink>>,
    pnet_status_queries: Option<Arc<crate::handlers::queries::PnetStatusQueries>>,
    listen_transports_provider: Option<Arc<dyn crate::ListenTransportsProvider>>,
    hole_punch_driver: Option<Arc<dyn crate::HolePunchDriver>>,
    stream_bridge: Option<crate::bridge::IpcStreamBridge>,
) -> std::io::Result<()> {
    // ── Step 1: read APP_HELLO ──────────────────────────────────────────
    // Bound the entire pre-handshake read by a 5-second timeout AND
    // assert exact `body_len == AppIpcHelloPayload::WIRE_SIZE` so a
    // local attacker (compromised user-side process, sandbox escape)
    // cannot force a 16 MiB pre-allocation per connection × N
    // connections to exhaust daemon RAM before version negotiation.
    // HELLO payload is fixed 6 bytes; anything else is a bug or attack.
    const HELLO_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    let hello = tokio::time::timeout(HELLO_READ_TIMEOUT, async {
        let mut hdr_buf = [0u8; veil_proto::HEADER_SIZE];
        stream.read_exact(&mut hdr_buf).await?;
        let header = codec::decode_header(&hdr_buf)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        if header.family != FrameFamily::LocalApp as u8
            || header.msg_type != LocalAppMsg::AppHello as u16
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "expected APP_HELLO",
            ));
        }
        // exact-size guard. decode_header bounds
        // body_len by MAX_FRAME_BODY (16 MiB); we tighten to the actual
        // payload size before allocating.
        if header.body_len as usize != AppIpcHelloPayload::WIRE_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "APP_HELLO body_len must be {} (got {})",
                    AppIpcHelloPayload::WIRE_SIZE,
                    header.body_len,
                ),
            ));
        }
        let mut body = [0u8; AppIpcHelloPayload::WIRE_SIZE];
        stream.read_exact(&mut body).await?;
        AppIpcHelloPayload::decode(&body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
    })
    .await
    .map_err(|_elapsed| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "APP_HELLO read timed out (5s) — client did not handshake",
        )
    })??;

    // ── Step 2: version check ───────────────────────────────────────────
    if hello.version < CLIENT_MIN_VERSION || hello.version > CLIENT_MAX_VERSION {
        let err = AppIpcHelloErrPayload {
            error_code: ipc_hello_err::VERSION_MISMATCH,
            detail: format!(
                "server accepts versions {}-{}, client requested {}",
                CLIENT_MIN_VERSION, CLIENT_MAX_VERSION, hello.version
            )
            .into_bytes(),
        };
        write_frame_stream(
            &mut stream,
            FrameFamily::LocalApp as u8,
            LocalAppMsg::AppHelloErr as u16,
            &err.encode(),
        )
        .await?;
        return Ok(());
    }

    // ── Step 3: reply APP_HELLO_OK ──────────────────────────────────────
    let client_token = generate_client_token();
    let ok = AppIpcHelloOkPayload {
        version: IPC_PROTOCOL_VERSION,
        client_token,
    };
    let stream_write_credit = hello.flags & veil_proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT != 0;
    // Hold the reservation until this entire IPC client retires, including
    // all error paths. A denied optional grant is not a failed connection.
    let wide_stream_credit =
        if stream_write_credit && hello.flags & veil_proto::ipc::IPC_CAP_STREAM_WRITE_WINDOW != 0 {
            wide_stream_credit_slots().try_acquire().ok()
        } else {
            None
        };
    let stream_write_window = if wide_stream_credit.is_some() {
        veil_proto::ipc::IPC_STREAM_WRITE_WIDE_WINDOW
    } else {
        veil_proto::ipc::IPC_STREAM_WRITE_WINDOW
    };
    let local_source_feedback = hello.flags & veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK != 0
        && session_tx_registry
            .as_ref()
            .is_some_and(|r| r.supports_local_source_feedback());
    let local_source_growth_hold = local_source_feedback
        && hello.flags & veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD != 0
        && session_tx_registry
            .as_ref()
            .is_some_and(|r| r.supports_local_source_growth_hold());
    let local_source_recovery_probe = local_source_feedback
        && hello.flags & veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE != 0
        && session_tx_registry
            .as_ref()
            .is_some_and(|r| r.supports_local_source_recovery_probe());
    let pnet_admission_batch = hello.flags & veil_proto::ipc::IPC_CAP_PNET_ADMISSION_BATCH != 0
        && pnet_status_queries.is_some();
    let mut hello_header =
        FrameHeader::new(FrameFamily::LocalApp as u8, LocalAppMsg::AppHelloOk as u16);
    hello_header.body_len = AppIpcHelloOkPayload::WIRE_SIZE as u32;
    let mut authority = None;
    if hello.flags & veil_proto::ipc::IPC_CAP_PNET_AUTHORITY != 0 {
        authority = pnet_status_queries
            .as_ref()
            .and_then(|queries| queries.authority())
            .filter(|authority| authority.is_current(veil_util::unix_secs_now_u64()));
        if authority.is_some() {
            hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_PNET_AUTHORITY;
            hello_header.body_len += veil_proto::ipc::PnetAuthority::WIRE_SIZE as u32;
        }
    }
    if pnet_admission_batch {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_PNET_ADMISSION_BATCH;
    }
    let pnet_member_verification = authority.is_some()
        && hello.flags & veil_proto::ipc::IPC_CAP_PNET_MEMBER_VERIFICATION != 0
        && pnet_status_queries
            .as_ref()
            .is_some_and(|queries| queries.supports_member_verification());
    if pnet_member_verification {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_PNET_MEMBER_VERIFICATION;
    }
    if stream_write_credit {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_STREAM_WRITE_CREDIT;
    }
    if wide_stream_credit.is_some() {
        hello_header.body_len += veil_proto::ipc::IPC_STREAM_WRITE_WINDOW_SUFFIX_SIZE as u32;
    }
    if local_source_feedback {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_FEEDBACK;
    }
    if local_source_growth_hold {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_GROWTH_HOLD;
    }
    if local_source_recovery_probe {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_RECOVERY_PROBE;
    }
    let local_lossy_work = hello.flags & veil_proto::ipc::IPC_CAP_LOCAL_LOSSY_WORK != 0
        && session_tx_registry
            .as_ref()
            .is_some_and(|reg| reg.supports_local_lossy_work());
    if local_lossy_work {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_LOCAL_LOSSY_WORK;
    }
    let local_datagram_preparation =
        hello.flags & veil_proto::ipc::IPC_CAP_LOCAL_DATAGRAM_PREPARATION != 0
            && session_tx_registry
                .as_ref()
                .is_some_and(|reg| reg.supports_local_datagram_preparation());
    if local_datagram_preparation {
        hello_header.flags |= veil_proto::ipc::IPC_HELLO_OK_LOCAL_DATAGRAM_PREPARATION;
    }

    let mut hello_frame =
        Vec::with_capacity(veil_proto::HEADER_SIZE + hello_header.body_len as usize);
    hello_frame.extend_from_slice(&codec::encode_header(&hello_header));
    hello_frame.extend_from_slice(&ok.encode());
    if let Some(authority) = authority {
        hello_frame.extend_from_slice(&authority.encode());
    }
    if wide_stream_credit.is_some() {
        hello_frame.extend_from_slice(&veil_proto::ipc::stream_write_window_suffix(
            stream_write_window,
        ));
    }
    write_encoded_frame(&mut stream, &hello_frame).await?;

    // ── Step 4: split socket + bidirectional message loop ───────────────
    let (mut rh, mut wh) = stream.into_split();
    let (delivery_tx, mut delivery_rx, delivery_inflight) = delivery_queue(
        veil_proto::budget::DELIVERY_CHANNEL_CAP,
        veil_proto::budget::MAX_DELIVERY_INFLIGHT_BYTES,
    );
    let mut delivery_status = delivery_tx.status.subscribe();
    let mut fatal_delivery = delivery_tx.status.subscribe();
    let mut delivery_diagnostic_at = None;
    let mut client_state = IpcClientState::new(delivery_tx, node_id, client_token, metrics);
    let mut rate_limiter: Option<TokenBucket> = if max_send_rate > 0 {
        Some(TokenBucket::new(max_send_rate as f64, max_send_rate as f64))
    } else {
        None
    };

    // The read side must stay cancellation-safe across `select!` cycles.
    // `read_frame` calls `read_exact` twice (header + body), neither of
    // which is cancel-safe — when `select!` cancels a partially-read
    // frame because the other arm fires, bytes have already been
    // consumed from the socket but the framing state is lost. Next
    // poll tries to decode a fresh header from continuation bytes
    // garbage results, the loop eventually exits silently with
    // Ok, and the IPC client churns at high traffic.
    //
    // Fix: read frames in a dedicated task and forward them through an
    // mpsc channel. Channel recv IS cancel-safe, so the main loop's
    // select! never throws away in-flight bytes.
    let (frame_tx, mut frame_rx) = mpsc::channel::<(FrameHeader, veil_bufpool::Pooled)>(64);
    // Wrapped in `AbortOnDrop` so the read-half task is aborted on every exit
    // path of this function (loop break AND `?` error propagation), not just
    // the post-loop teardown — see `AbortOnDrop` (audit M4, completing U3).
    let _read_task = AbortOnDrop(tokio::spawn(async move {
        loop {
            match read_frame(&mut rh).await {
                Ok(f) => {
                    if frame_tx.send(f).await.is_err() {
                        return; // main loop is gone — quit.
                    }
                }
                Err(_) => return, // peer hung up or framing error.
            }
        }
    }));

    // Replies from spawned slow-handler tasks (request-id concurrency). The
    // tasks compute the reply and hand the finished frame back here; only
    // this loop writes to `wh`, so frames never interleave. mpsc recv is
    // cancel-safe. The semaphore bounds concurrent spawns per connection;
    // on exhaustion handlers fall back to inline (legacy) processing.
    let (reply_tx, mut reply_rx) = mpsc::channel::<LoopReply>(REPLY_CHANNEL_CAP);
    let spawn_sem = Arc::new(tokio::sync::Semaphore::new(
        MAX_SPAWNED_HANDLERS_PER_CONNECTION,
    ));
    // Entered before `spawn_sem`, so one slow destination cannot hold the
    // whole pool (see `send_gates`).
    let destination_gates = Arc::new(crate::send_gates::DestinationGates::default());
    // Includes jobs waiting at destination gates. The execution semaphore
    // alone cannot bound bodies retained by tasks that have not entered it.
    let queued_sends = Arc::new(tokio::sync::Semaphore::new(128));
    static SEND_BYTES: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    let send_bytes =
        SEND_BYTES.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(64 * 1024 * 1024)));
    let connection_send_bytes = Arc::new(tokio::sync::Semaphore::new(
        crate::send_gates::CONNECTION_SEND_BYTES,
    ));
    let mut lossy_cadence = crate::lossy_source_cadence::SourceCadence::default();

    // Push-event subscription. Subscribe once per IPC
    // client; broadcast::Receiver::recv is cancel-safe so it composes
    // cleanly with the existing select!. When the bus is unset we
    // park on a never-ready future so the arm contributes nothing to
    // wakeups — same pattern veil-types uses for optional inputs.
    let mut event_rx: Option<tokio::sync::broadcast::Receiver<veil_proto::EventPayload>> =
        event_bus.as_ref().map(|bus| bus.subscribe());

    // Close any streams this client still owns but never explicitly closed, on
    // EVERY exit path of this function — the `break`s below AND the `?` on any
    // of the ~40 handler calls in the dispatcher. Declared here (after
    // `client_state`, so it drops before it, while the endpoints it notifies
    // are still registered) rather than run as trailing statements, which the
    // `?` paths skipped entirely. See [`ClientStreamCleanup`].
    let _stream_cleanup = client_state.stream_cleanup_guard(
        Arc::clone(&stream_table),
        session_tx_registry.clone(),
        stream_bridge.clone(),
    );

    // Bidirectional idle timeout (audit U3): reset on any activity in either
    // direction; fires only when the connection is fully silent both ways for
    // IPC_SESSION_IDLE_TIMEOUT, at which point we close it to release the M6
    // semaphore permit (post-HELLO slow-loris defence).
    let idle = tokio::time::sleep(IPC_SESSION_IDLE_TIMEOUT);
    tokio::pin!(idle);
    let bump = || tokio::time::Instant::now() + IPC_SESSION_IDLE_TIMEOUT;

    let mut remote_writes =
        crate::remote_stream_writer::RemoteStreamWriter::with_window(stream_write_window);
    loop {
        tokio::select! {
            // Each stream retains its own admission in `remote_writes`;
            // network backpressure holds neither independent streams nor the
            // IPC read loop (media/control requests keep flowing).
            done = remote_writes.next(session_tx_registry.clone()), if stream_write_credit => {
                idle.as_mut().reset(bump());
                if done.sent && !done.close {
                    write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                        LocalAppMsg::StreamWindow as u16,
                        &StreamWindowPayload { stream_id: done.id, increment: done.charge }.encode(),
                    ).await?;
                } else {
                    if let Some(target) = stream_table.close_remote(done.id) {
                        teardown_remote_target(&target, None, stream_bridge.as_ref());
                    } else if !done.sent && let Some(b) = session_tx_registry.as_deref() {
                        crate::handlers::stream::send_app_close(b, &done.route.peer,
                            done.route.wire_id, done.route.app, done.route.endpoint);
                    }
                    client_state.release_stream(done.id);
                    if !done.sent {
                        log::warn!("direct_stream_close cause=network_admission_failed");
                        write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                            LocalAppMsg::StreamClose as u16,
                            &StreamClosePayload { stream_id: done.id }.encode(),
                        ).await?;
                    }
                }
            }
            // A reliable fragment or terminal control that cannot be handed
            // off makes this IPC connection unusable. Retire it explicitly;
            // never continue presenting the truncated stream as healthy.
            terminal = async {
                fatal_delivery.wait_for(|s| s.reliable_refused != 0).await.map(|s| *s)
            } => {
                let Ok(snapshot) = terminal else { break; };
                let event = snapshot.event();
                write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                    LocalAppMsg::Event as u16, &event.encode()).await?;
                break;
            }
            changed = delivery_status.changed(), if delivery_diagnostic_at.is_none() => {
                if changed.is_ok() {
                    delivery_diagnostic_at = Some(tokio::time::Instant::now() + std::time::Duration::from_secs(1));
                }
            }
            _ = async {
                if let Some(at) = delivery_diagnostic_at { tokio::time::sleep_until(at).await; }
            }, if delivery_diagnostic_at.is_some() => {
                delivery_diagnostic_at = None;
                let snapshot = *delivery_status.borrow_and_update();
                let event = snapshot.event();
                write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                    LocalAppMsg::Event as u16, &event.encode()).await?;
            }
            // Incoming veil → IPC delivery
            Some(frame_bytes) = delivery_rx.recv(), if delivery_status.borrow().reliable_refused == 0 => {
                // Release the in-flight byte budget reserved at enqueue as soon
                // as the frame leaves the queue for the socket.
                delivery_inflight.fetch_sub(frame_bytes.len(), Ordering::AcqRel);
                if stream_write_credit
                    && let Ok(header) = codec::decode_header(&frame_bytes)
                    && header.msg_type == LocalAppMsg::StreamClose as u16
                    && let Ok(close) = StreamClosePayload::decode(&frame_bytes[veil_proto::HEADER_SIZE..])
                {
                    remote_writes.cancel(close.stream_id);
                }
                idle.as_mut().reset(bump());
                write_encoded_frame(&mut wh, &frame_bytes).await?;
            }

            // Finished reply from a spawned slow-handler task → socket.
            Some(reply) = reply_rx.recv() => {
                idle.as_mut().reset(bump());
                let frame = match reply {
                    LoopReply::Frame(frame) => frame,
                    LoopReply::RemoteStreamOpened { ipc_stream_id, frame, guard } => {
                        // Claim ownership BEFORE the client learns the stream
                        // id from the ok-frame below; quota was reserved at
                        // spawn time (see handle_stream_open).
                        client_state.claim_stream_opener(ipc_stream_id);
                        // Owned now, so `_stream_cleanup` covers it from here
                        // on and the in-flight guard must stand down. Disarm
                        // strictly AFTER the claim: the guard is the only
                        // thing holding this stream in the meantime.
                        guard.disarm();
                        frame
                    }
                };
                write_encoded_frame(&mut wh, &frame).await?;
            }

            // Push event → IPC client.
            //
            // The arm's branch future blocks on the broadcast receiver if a
            // bus is wired, otherwise on `pending` which never resolves.
            // RecvError::Lagged signals that this slow consumer fell behind
            // the bus capacity. Tell the client to refresh while keeping
            // the connection alive. RecvError::Closed only fires
            // when every Sender has dropped; treat that as "bus gone for
            // good" and stop polling that arm.
            event_recv = async {
                match event_rx.as_mut() {
                    Some(rx) => rx.recv().await.map(Some),
                    None => std::future::pending::<Result<Option<veil_proto::EventPayload>, tokio::sync::broadcast::error::RecvError>>().await,
                }
            } => {
                let event = match event_recv {
                    Ok(event) => event,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        eprintln!(
                            "[veil-ipc] event subscriber lagged, dropped {n} events"
                        );
                        Some(veil_proto::EventPayload {
                            kind: veil_proto::event_kind::EVENTS_LAGGED,
                            payload: Vec::new(),
                        })
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        // Bus shut down; drop our handle so the arm becomes
                        // pending forever and we don't spin on closed-rx.
                        event_rx = None;
                        None
                    }
                };
                if let Some(mut event) = event {
                    // Diagnostic snapshots must not keep otherwise idle local
                    // connections alive or change the existing idle policy.
                    if !matches!(event.kind, veil_proto::event_kind::DELIVERY_DIAGNOSTIC |
                        veil_proto::event_kind::RATCHET_DIAGNOSTIC) {
                        idle.as_mut().reset(bump());
                    }
                    if event.kind == veil_proto::event_kind::PNET_MEMBER_REVOKED
                        && !pnet_member_verification
                    {
                        continue;
                    }
                    if hello.flags & veil_proto::ipc::IPC_CAP_PNET_SESSION_HINTS == 0 {
                        match event.kind {
                            veil_proto::event_kind::PNET_SESSION_ENDED => continue,
                            veil_proto::event_kind::PNET_SESSION_ADMITTED => {
                                event.kind = veil_proto::event_kind::SESSION_ADMITTED;
                                event.payload.clear();
                            }
                            _ => {}
                        }
                    }
                    write_frame_wh(
                        &mut wh,
                        FrameFamily::LocalApp as u8,
                        LocalAppMsg::Event as u16,
                        &event.encode(),
                    ).await?;
                }
            }

            // Incoming frame from IPC client (now arrives via channel — cancel-safe)
            maybe_frame = frame_rx.recv() => {
                idle.as_mut().reset(bump());
                let (hdr, body) = match maybe_frame {
                    Some(f) => f,
                    None => break,
                };

                if hdr.family != FrameFamily::LocalApp as u8 {
                    continue;
                }

                // Request-correlation id (0 = legacy client). Non-zero lets
                // the seconds-class arcs below spawn off-loop and reply out
                // of order — the id-stamping client matches replies by id.
                // A legacy client stamps 0 and stays strictly inline +
                // in-order, so the rollout needs no capability handshake.
                let req_id = hdr.request_id;

                // One client's requests are served STRICTLY IN ORDER here, and
                // some arms wait on the network (a key resolve walks the DHT).
                // While one does, every later request on this connection waits
                // with it — which is how a `node_identity` that does nothing
                // but copy bytes can time out. Say which request held the loop,
                // and only when it held it long enough to matter.
                struct LoopSpan(std::time::Instant, u16);
                impl Drop for LoopSpan {
                    fn drop(&mut self) {
                        let ms = self.0.elapsed().as_millis();
                        if ms >= 200 {
                            log::warn!(
                                "ipc read loop HELD {}ms by request type {}",
                                ms,
                                self.1
                            );
                        }
                    }
                }
                let _loop_span = LoopSpan(std::time::Instant::now(), hdr.msg_type);

                match LocalAppMsg::try_from(hdr.msg_type) {
                    Ok(LocalAppMsg::AppBind) => {
                        {
                            let token = client_state.client_token;
                            handle_bind(&mut wh, &body, &mut client_state, &app_registry, crate::handlers::bind::BindNames { identity: &bind_node_id, device: &node_id }, &token, app_socket_dir.as_deref()).await?;
                        }
                    }
                    Ok(LocalAppMsg::AppUnbind) => {
                        if let Ok(u) = AppUnbindPayload::decode(&body) {
                            client_state.remove_endpoint(&u.app_id, u.endpoint_id);
                        }
                    }
                    Ok(LocalAppMsg::AppIpcSend | LocalAppMsg::AppIpcLossyBatch) => {
                        let batch = if hdr.msg_type == LocalAppMsg::AppIpcLossyBatch as u16 {
                            if !local_lossy_work || !matches!(veil_proto::ipc::ipc_local_source_lane(&hdr), veil_proto::priority::BULK | veil_proto::priority::BACKGROUND) { continue; }
                            let Some(batch) = veil_proto::ipc_lossy_batch::LocalLossyBatchPayload::decode(&body) else { continue; };
                            let sizes = batch.cells.iter().map(Vec::len).collect::<Vec<_>>();
                            let key = crate::lossy_source_cadence::Key {
                                destination: batch.destination,
                                source_app: batch.source_app,
                                destination_app: batch.destination_app,
                                endpoint: batch.endpoint,
                                lane: veil_proto::ipc::ipc_local_source_lane(&hdr),
                            };
                            Some((batch.into_sends(), sizes, key))
                        } else { None };

                        if let Some((bodies, _, _)) = &batch {
                            for body in bodies { crate::route_trace::sealed_local_sample("daemon_read", veil_proto::ipc::ipc_local_source_lane(&hdr), body); }
                        } else {
                            crate::route_trace::sealed_local_sample("daemon_read", veil_proto::ipc::ipc_local_source_lane(&hdr), &body);
                        }
                        // validate src_app_id belongs to this client.
                        // src_app_id is at bytes [32..64] of the wire payload.
                        let src_app_id_valid = if body.len() >= 64 {
                            let mut id = [0u8; 32];
                            id.copy_from_slice(&body[32..64]);
                            client_state.has_app_id(&id)
                        } else {
                            false // malformed — handle_ipc_send will drop it anyway
                        };
                        if !src_app_id_valid {
                            crate::route_trace::sealed_local_sample(
                                "source_refused", veil_proto::ipc::ipc_local_source_lane(&hdr), &body,
                            );
                            let frame = crate::frame_io::encode_send_error(0, ipc_send_err::SPOOFED_SRC);
                            write_encoded_frame(&mut wh, &frame).await?;
                        } else {
                            let source_received_at = std::time::Instant::now();
                            let local_priority = veil_proto::ipc::ipc_local_source_lane(&hdr);
                            // The rate check stays ON the loop — it is a
                            // counter, and refusing has to be immediate.
                            let send_count = batch.as_ref().map_or(1, |(bodies, _, _)| bodies.len());
                            let mut limited = false;
                            // A grouped request must not multiply the local
                            // client's existing per-cell send quota.
                            for _ in 0..send_count {
                                if crate::handlers::send::rate_limited(&mut wh, &mut rate_limiter).await? {
                                    limited = true;
                                    break;
                                }
                            }
                            if !limited {
                                // Everything after it goes OFF the loop. A send
                                // waits on a key resolve that walks the DHT
                                // (measured: 3.5 s per send, 43 times in one
                                // file transfer), and while it did, every later
                                // request on this connection waited with it —
                                // `node_identity` and `pnet_status` expired and
                                // the host's ratchet sat DEGRADED.
                                //
                                // Concurrency stays bounded by the same permit
                                // pool, but the WAIT for a permit happens in the
                                // task, never here: the loop must not be able to
                                // queue behind a send under any load.
                                // Moved, not copied: the loop is done with
                                // this buffer once the send owns it.
                                let retained = body.len().saturating_add(batch.as_ref()
                                    .map_or(0, |(bodies, _, _)| bodies.iter().map(Vec::len).sum()));
                                let admission = crate::send_gates::admit_queued_send(
                                    &queued_sends, send_bytes, &connection_send_bytes, retained);
                                let admission = match admission {
                                    Ok(admission) => admission,
                                    Err(limit) => {
                                        if let Some(metrics) = &client_state.metrics {
                                            metrics.inc_ipc_send_admission_rejected(limit);
                                        }
                                        let frame = crate::frame_io::encode_send_error(
                                            hdr.request_id, ipc_send_err::SERVER_BUSY,
                                        );
                                        write_encoded_frame(&mut wh, &frame).await?;
                                        continue;
                                    }
                                };
                                // The spawned handler owns its context. Clone it only
                                // after the request has passed the rate and queue limits.
                                let mut ctx = IpcSendContext {
                                    pnet_admission: if local_priority == veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
                                        && app_registry.peer_revocations_enabled()
                                    {
                                        pnet_status_queries.clone()
                                    } else {
                                        None
                                    },
                                    source_received_at,
                                    local_work: None,
                                    local_priority,
                                    app_registry:        Arc::clone(&app_registry),
                                    local_node_id:       node_id,
                                    session_tx_registry: session_tx_registry.clone(),
                                    route_cache:         route_cache.clone(),
                                    route_updated:       route_updated.clone(),
                                    peer_mlkem_keys:     peer_mlkem_keys.clone(),
                                    mlkem_ek_resolver:   mlkem_ek_resolver.clone(),
                                    session_instance_lookup: session_instance_lookup.clone(),
                                    ratchet:             ratchet.clone(),
                                    anon_onion_sender:   anon_onion_sender.clone(),
                                    capture_tx:          capture_tx.clone(),
                                    pending_recursive:   pending_recursive.clone(),
                                    trace_sample_rate,
                                    pending_ack:         pending_ack.clone(),
                                };
                                let body_owned = body;
                                // Only an authenticated, rate-accepted local source may
                                // influence cadence. Expiry begins before any destination
                                // or global handler wait and is never renewed by retries.
                                let batch_owned = batch.map(|(bodies, sizes, key)| {
                                    let schedule = lossy_cadence.observe(key, ctx.source_received_at, sizes.len());
                                    let work = veil_types::local_lossy_work::LocalLossyWork::new_paced(
                                        sizes, schedule.span,
                                        ctx.source_received_at + schedule.max_age,
                                    ).expect("decoded local work bounds");
                                    (bodies, work)
                                });
                                let reply_tx = reply_tx.clone();
                                let sem = Arc::clone(&spawn_sem);
                                let gates = Arc::clone(&destination_gates);
                                tokio::spawn(async move {
                                    let _admission = admission;
                                    // The destination's own turn first, holding
                                    // no pool slot while it waits. A body that
                                    // does not decode takes no turn: the handler
                                    // drops it without sending anything.
                                    let (bodies, work) = match batch_owned {
                                        Some((bodies, work)) => (bodies.into_iter().map(veil_bufpool::pooled_shared_from_vec).collect::<Vec<_>>(), Some(work)),
                                        None => (vec![body_owned.into_shared()], None),
                                    };
                                    let decoded = veil_proto::AppIpcSendPayload::decode(&bodies[0]);
                                    let flags = bodies[0]
                                        .get(veil_proto::AppIpcSendPayload::FLAGS_RANGE)
                                        .and_then(|bytes| bytes.try_into().ok())
                                        .map(u32::from_be_bytes)
                                        .unwrap_or_default();
                                    let bounded_flag = veil_proto::ipc::IPC_SEND_FLAG_LOCAL_BOUNDED_RELIABLE;
                                    let relay_retry_flag = veil_proto::ipc::IPC_SEND_FLAG_LOCAL_RETRY_VIA_RELAY;
                                    let deadline = if flags & (bounded_flag | relay_retry_flag) != 0 {
                                        // The host owns retries. Exclude reply blocks, peer ACKs,
                                        // source batches and any change to the ordinary wire path.
                                        if flags & !relay_retry_flag != bounded_flag || work.is_some() ||
                                            !decoded.as_ref().is_ok_and(|send| send.data.len()
                                                <= veil_proto::ipc::LOCAL_BOUNDED_RELIABLE_MAX_BYTES)
                                        {
                                            return;
                                        }
                                        Some(tokio::time::Instant::from_std(ctx.source_received_at)
                                            + veil_proto::ipc::LOCAL_BOUNDED_RELIABLE_MAX_AGE)
                                    } else {
                                        None
                                    };
                                    let destination = decoded.ok().map(|send| send.dst_node_id);
                                    crate::send_gates::run_send_job(&gates, sem, destination, deadline, async move {
                                        let mut sink = crate::handlers::send::SendReply::Offloop(reply_tx);
                                        for (index, body) in bodies.iter().enumerate() {
                                            ctx.local_work = work.as_ref().and_then(|work| work.cell(index));
                                            if let Err(e) = crate::handlers::send::handle_ipc_send(&mut sink, body, &ctx).await {
                                                if let Some(cell) = &ctx.local_work { cell.reject(); }
                                                log::warn!("ipc send job ended: {e}");
                                                break;
                                            }
                                        }
                                    }).await;
                                });
                            } else {
                                crate::route_trace::sealed_local_sample(
                                    "rate_refused", local_priority, &body,
                                );
                            }
                        }
                    }
                    Ok(LocalAppMsg::StreamOpen) => {
                        handle_stream_open(
                            &mut wh, &body, req_id, &mut client_state, &app_registry,
                            &stream_table, &node_id,
                            session_tx_registry.clone(), stream_bridge.as_ref(),
                            &spawn_sem, &reply_tx,
                        ).await?;
                    }
                    Ok(LocalAppMsg::StreamData) => {
                        if let Ok(p) = StreamDataPayload::decode(&body) {
                            let source_charge = p.data.len().checked_add(veil_proto::ipc::IPC_STREAM_WRITE_OVERHEAD as usize)
                                .and_then(|n| u32::try_from(n).ok()).unwrap_or(u32::MAX);
                            if stream_write_credit {
                                let route = if client_state.owns_stream_as_opener(p.stream_id) {
                                    stream_table.remote_route(p.stream_id).map(|t| crate::remote_stream_writer::Route {
                                        peer: t.dst_node_id, wire_id: t.wire_stream_id, app: t.app_id, endpoint: t.endpoint_id,
                                    })
                                } else if client_state.owns_stream_as_acceptor(p.stream_id) {
                                    client_state.acceptor_remote_route(p.stream_id).map(|r| crate::remote_stream_writer::Route {
                                        peer: r.opener_node_id, wire_id: r.wire_stream_id, app: r.app_id, endpoint: r.endpoint_id,
                                    })
                                } else { None };
                                if let Some(route) = route {
                                    if !remote_writes.data(p.stream_id, route, p.data) {
                                        log::warn!("direct_stream_close cause=ipc_write_credit_rejected");
                                        // Invalid credit/closed-stream writes cannot grow the
                                        // queue or block another application's IPC messages.
                                        remote_writes.cancel(p.stream_id);
                                        if let Some(b) = session_tx_registry.as_deref() {
                                            crate::handlers::stream::send_app_close(b, &route.peer,
                                                route.wire_id, route.app, route.endpoint);
                                        }
                                        close_owned_stream(p.stream_id, &stream_table, None, stream_bridge.as_ref());
                                        client_state.release_stream(p.stream_id);
                                        write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                                            LocalAppMsg::StreamClose as u16,
                                            &StreamClosePayload { stream_id: p.stream_id }.encode(),
                                        ).await?;
                                    }
                                    continue;
                                }
                            }

                            // Route based on the client's role on this
                            // stream.  Opener (A) → forward to B endpoint;
                            // acceptor (B) → forward to A delivery channel.
                            // Cross-client hijack is closed by the
                            // ownership check itself: a frame from a
                            // client that is neither opener nor acceptor
                            // of `stream_id` is silently dropped.  Pre-fix
                            // only opener ownership was tracked, so every
                            // acceptor STREAM_DATA frame was dropped — the
                            // root cause of the "bidirectional stream that
                            // is actually one-way" bug (HIGH-1, audit
                            // batch 2026-05-23).
                            if client_state.owns_stream_as_opener(p.stream_id) {
                                if let Some(target) = stream_table.remote_route(p.stream_id) {
                                    // Remote-bound stream: forward as a wire
                                    // AppData frame to the destination node.
                                    // Session-level transport applies the
                                    // backpressure.
                                    let sent = if let Some(b) = session_tx_registry.as_deref() {
                                        crate::handlers::stream::send_app_data(
                                            b,
                                            &target.dst_node_id,
                                            target.wire_stream_id,
                                            target.app_id,
                                            target.endpoint_id,
                                            p.data,
                                        ).await
                                    } else {
                                        false
                                    };
                                    if !sent {
                                        // No live session to the destination: the
                                        // bytes cannot be delivered. Surface this
                                        // as a close instead of silently dropping
                                        // (the old behaviour) — drop the inbound
                                        // bridge registration so the parked
                                        // per-stream bridge task wakes, removes the
                                        // table entry and notifies this client with
                                        // STREAM_CLOSE (the same way a
                                        // remote-initiated close propagates). The
                                        // wire AppClose is pointless with no
                                        // session, so it is skipped.
                                        if let Some(bridge) = stream_bridge.as_ref() {
                                            bridge
                                                .veil_stream_rx
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .remove(&(
                                                    target.dst_node_id,
                                                    target.wire_stream_id,
                                                ));
                                        } else {
                                            // No bridge wired (should not happen for
                                            // a remote-bound stream): free the slot
                                            // directly.
                                            stream_table.close_remote(p.stream_id);
                                        }
                                        client_state.release_stream(p.stream_id);
                                    }
                                } else {
                                    let outcome = stream_table.route_data_from_a(p.stream_id, p.data);
                                    if matches!(
                                        outcome,
                                        crate::streams::RouteOutcome::PeerBackpressure
                                            | crate::streams::RouteOutcome::WindowExhausted
                                    ) {
                                        // `PeerBackpressure`: B's endpoint mpsc
                                        // returned `Full` (the route helper restores
                                        // the window before returning, so we are NOT
                                        // double-counting).
                                        //
                                        // `WindowExhausted` (cycle-7 H3): A overran
                                        // the send window the acceptor advertised.
                                        // The SDK never emits `STREAM_WINDOW` credit
                                        // refreshes, so the A→B budget only ever
                                        // shrinks; previously this arm ignored the
                                        // outcome and every further frame was
                                        // SILENTLY dropped while the stream stayed
                                        // open — breaking the reliable-stream
                                        // contract. Close so the loss surfaces as
                                        // EOF to A instead of vanishing.
                                        stream_table.close(p.stream_id);
                                        client_state.release_stream(p.stream_id);
                                    }
                                }
                            } else if client_state.owns_stream_as_acceptor(p.stream_id) {
                                if let Some(route) =
                                    client_state.acceptor_remote_route(p.stream_id)
                                {
                                    // Opener is on a REMOTE node: forward the reply
                                    // as a wire AppData frame to it (its node holds
                                    // the inbound bridge that delivers to its IPC
                                    // client). The SDK sees only the local handle.
                                    let sent = if let Some(b) = session_tx_registry.as_deref() {
                                        crate::handlers::stream::send_app_data(
                                            b,
                                            &route.opener_node_id,
                                            route.wire_stream_id,
                                            route.app_id,
                                            route.endpoint_id,
                                            p.data,
                                        ).await
                                    } else {
                                        false
                                    };
                                    if !sent {
                                        // Remote inbound streams do not have a
                                        // local-pair table entry. Closing only
                                        // that table would never notify this SDK.
                                        if let Some(b) = session_tx_registry.as_deref() {
                                            crate::handlers::stream::send_app_close(
                                                b, &route.opener_node_id, route.wire_stream_id,
                                                route.app_id, route.endpoint_id,
                                            );
                                        }
                                        stream_table.close(p.stream_id);
                                        client_state.release_stream(p.stream_id);
                                        write_frame_wh(
                                            &mut wh, FrameFamily::LocalApp as u8,
                                            LocalAppMsg::StreamClose as u16,
                                            &StreamClosePayload { stream_id: p.stream_id }.encode(),
                                        ).await?;
                                    }
                                } else {
                                    let outcome =
                                        stream_table.route_data_from_b(p.stream_id, p.data);
                                    if matches!(
                                        outcome,
                                        crate::streams::RouteOutcome::PeerBackpressure
                                    ) {
                                        stream_table.close(p.stream_id);
                                        client_state.release_stream(p.stream_id);
                                    }
                                }
                            }
                            if stream_write_credit && (client_state.owns_stream_as_opener(p.stream_id)
                                || client_state.owns_stream_as_acceptor(p.stream_id)) {
                                write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                                    LocalAppMsg::StreamWindow as u16,
                                    &StreamWindowPayload { stream_id: p.stream_id, increment: source_charge }.encode(),
                                ).await?;
                            }
                            // else: silent drop (cross-client hijack attempt).
                        }
                    }
                    Ok(LocalAppMsg::StreamClose) => {
                        if let Ok(p) = StreamClosePayload::decode(&body)
                            && (client_state.owns_stream_as_opener(p.stream_id)
                                || client_state.owns_stream_as_acceptor(p.stream_id))
                        {
                            if stream_write_credit {
                                let route = stream_table.remote_route(p.stream_id).map(|t| crate::remote_stream_writer::Route {
                                    peer: t.dst_node_id, wire_id: t.wire_stream_id, app: t.app_id, endpoint: t.endpoint_id,
                                }).or_else(|| client_state.acceptor_remote_route(p.stream_id).map(|r| crate::remote_stream_writer::Route {
                                    peer: r.opener_node_id, wire_id: r.wire_stream_id, app: r.app_id, endpoint: r.endpoint_id,
                                }));
                                if let Some(route) = route {
                                    // Keep ownership and the wire lease until ordered close
                                    // completes, so new opens cannot reuse a queued stream id.
                                    if !remote_writes.close(p.stream_id, route) {
                                        remote_writes.cancel(p.stream_id);
                                        close_owned_stream(p.stream_id, &stream_table,
                                            session_tx_registry.as_deref(), stream_bridge.as_ref());
                                        client_state.release_stream(p.stream_id);
                                        write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                                            LocalAppMsg::StreamClose as u16,
                                            &StreamClosePayload { stream_id: p.stream_id }.encode(),
                                        ).await?;
                                    }
                                    continue;
                                }
                            }

                            // Acceptor of a REMOTE-opened stream: send the wire
                            // `AppClose` to the opener's node. `close_owned_stream`
                            // only knows OPENER-side remote routes (via the stream
                            // table); acceptor-side routes live on the client state,
                            // so without this the opener never learns the acceptor
                            // closed and leaks its wire-side stream. Read the route
                            // BEFORE `release_stream` drops it.
                            if let Some(route) = client_state.acceptor_remote_route(p.stream_id)
                                && let Some(b) = session_tx_registry.as_deref()
                            {
                                crate::handlers::stream::send_app_close_wait(
                                    b,
                                    &route.opener_node_id,
                                    route.wire_stream_id,
                                    route.app_id,
                                    route.endpoint_id,
                                ).await;
                            }
                            // Graceful remote opener close shares the same
                            // reliable source credit/lane as its preceding data.
                            if let Some(target) = stream_table.close_remote(p.stream_id) {
                                if let Some(b) = session_tx_registry.as_deref() {
                                    crate::handlers::stream::send_app_close_wait(
                                        b, &target.dst_node_id, target.wire_stream_id,
                                        target.app_id, target.endpoint_id,
                                    ).await;
                                }
                                teardown_remote_target(&target, None, stream_bridge.as_ref());
                            }
                            // Ownership is checked above, so a guessed stream_id
                            // cannot close another client's (or another peer's)
                            // stream. `close_owned_stream` handles remote (wire
                            // `AppClose` + bridge teardown) vs local (notify both
                            // endpoints) — shared with the disconnect cleanup so
                            // explicit and implicit close behave identically.
                            close_owned_stream(
                                p.stream_id,
                                &stream_table,
                                session_tx_registry.as_deref(),
                                stream_bridge.as_ref(),
                            );
                            client_state.release_stream(p.stream_id);
                        }
                    }
                    Ok(LocalAppMsg::StreamWindow) => {
                        // STREAM_WINDOW from the acceptor (B) restores
                        // A's send-side budget; the opener cannot legally
                        // emit a window update (it has no "budget on the
                        // other side" to refresh).  Reject frames from
                        // opener clients so so that a compromised opener
                        // cannot inflate a stream's A→B credit beyond what
                        // the acceptor has actually committed to read.
                        if let Ok(p) = StreamWindowPayload::decode(&body)
                            && client_state.owns_stream_as_acceptor(p.stream_id) {
                                stream_table.window_update_from_b(p.stream_id, p.increment);
                            }
                    }
                    Ok(LocalAppMsg::AppRtSend) => {
                        crate::route_trace::sealed_rt_local_sample(
                            "daemon_read", hdr.priority(), &body,
                        );
                        // src_app_id is at bytes [32..64] of the wire payload (same offset as AppIpcSend).
                        let src_app_id_valid = if body.len() >= 64 {
                            let mut id = [0u8; 32];
                            id.copy_from_slice(&body[32..64]);
                            client_state.has_app_id(&id)
                        } else {
                            false
                        };
                        if !src_app_id_valid {
                            crate::route_trace::sealed_rt_local_sample(
                                "source_refused", hdr.priority(), &body,
                            );
                            let frame = crate::frame_io::encode_send_error(0, ipc_send_err::SPOOFED_SRC);
                            write_encoded_frame(&mut wh, &frame).await?;
                        } else {
                            handle_rt_send(
                                &mut wh,
                                &body,
                                session_tx_registry.as_deref(),
                                client_state.metrics.as_deref(),
                                &mut rate_limiter,
                                hdr.priority(),
                                hdr.flags & veil_proto::ipc::IPC_HEADER_SHORT_DATAGRAM != 0,
                                session_instance_lookup.as_deref(),
                            ).await?;
                        }
                    }
                    Ok(LocalAppMsg::PrepareLocalDatagram) => {
                        let allowed = client_state.allow_query();
                        let state = crate::handlers::source_preparation::prepare(
                            &body, local_datagram_preparation && allowed,
                            |id| client_state.has_app_id(id),
                            session_tx_registry.as_deref(), route_cache.as_deref(),
                        );
                        let reply = if allowed { state as u8 } else { 3 };
                        write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                            LocalAppMsg::PrepareLocalDatagramResult as u16, &[reply]).await?;
                    }
                    Ok(LocalAppMsg::LocalSourceGrowthHold) => {
                        crate::handlers::source_feedback::handle_local_source_growth_hold(
                            &body, local_source_growth_hold,
                            |id| client_state.has_app_id(id), session_tx_registry.as_deref(),
                            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64).unwrap_or(0),
                            std::time::Instant::now(),
                        );
                    }
                    Ok(LocalAppMsg::LocalSourceFeedback) => {
                        crate::handlers::source_feedback::handle_local_source_feedback(
                            &body, local_source_feedback, local_source_recovery_probe,
                            |id| client_state.has_app_id(id),
                            session_tx_registry.as_deref(),
                            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis() as u64).unwrap_or(0),
                            std::time::Instant::now(),
                        );
                    }
                    Ok(LocalAppMsg::AnycastResolve) => {
                        handle_anycast_resolve(&mut wh, &body, anycast_service.as_ref()).await?;
                    }
                    Ok(LocalAppMsg::AnycastAdvertise) => {
                        handle_anycast_advertise(&body, anycast_service.as_ref());
                    }
                    Ok(LocalAppMsg::AnycastWithdraw) => {
                        handle_anycast_withdraw(&body, anycast_service.as_ref());
                    }
                    Ok(LocalAppMsg::AnycastReportFailure) => {
                        handle_anycast_report_failure(&body, anycast_service.as_ref());
                    }
                    Ok(LocalAppMsg::RegisterOnionService) => {
                        use veil_proto::ipc::{RegisterOnionServicePayload, ipc_send_err};
                        // 0 = ok; else an ipc_send_err. Onion-service hosting goes
                        // through the same anon_onion_sender capability. Rate-limit
                        // (diff-audit D2): like the regular send path, gate the
                        // expensive circuit-build / DHT-publish work behind the
                        // per-connection token bucket.
                        let status: u16 = if rate_limiter.as_mut().is_some_and(|rl| !rl.allow()) {
                            ipc_send_err::RATE_LIMITED
                        } else if let Ok(p) = RegisterOnionServicePayload::decode(&body) {
                            match anon_onion_sender.as_deref() {
                                Some(s) => {
                                    match s.register_onion_service(p.hop_count as usize).await {
                                        Ok(()) => 0,
                                        Err(veil_types::AnonOnionSendError::NoRelays) => {
                                            ipc_send_err::NO_ROUTE
                                        }
                                        Err(veil_types::AnonOnionSendError::NoIdentity) => {
                                            ipc_send_err::NO_IDENTITY
                                        }
                                        Err(_) => ipc_send_err::NO_RENDEZVOUS,
                                    }
                                }
                                None => ipc_send_err::NO_RENDEZVOUS,
                            }
                        } else {
                            ipc_send_err::INVALID_FLAGS
                        };
                        let mut hdr = FrameHeader::new(
                            FrameFamily::LocalApp as u8,
                            LocalAppMsg::RegisterOnionServiceResult as u16,
                        );
                        hdr.body_len = 2;
                        let mut frame = codec::encode_header(&hdr).to_vec();
                        frame.extend_from_slice(&status.to_be_bytes());
                        write_encoded_frame(&mut wh, &frame).await?;
                    }
                    Ok(LocalAppMsg::RegisterRendezvousPublisher) => {
                        use veil_proto::ipc::{RegisterRendezvousPublisherPayload, ipc_send_err};
                        // Register a plain (sovereign-signed) rendezvous publisher
                        // advertising the relay's KEM key — mailbox-by-discovery.
                        // Rate-limit (D2): like the other register paths, gate the
                        // entry write behind the per-connection token bucket.
                        let status: u16 = if rate_limiter.as_mut().is_some_and(|rl| !rl.allow()) {
                            ipc_send_err::RATE_LIMITED
                        } else if let Ok(p) = RegisterRendezvousPublisherPayload::decode(&body) {
                            match anon_onion_sender.as_deref() {
                                Some(s) => {
                                    // A node publishes a bounded number of
                                    // ads. Registering past that used to
                                    // answer 0 and never publish, so the
                                    // caller believed its mailbox was
                                    // discoverable (report17 V17-M6).
                                    if s.register_rendezvous_publisher(
                                        p.rendezvous_node_id,
                                        p.auth_cookie,
                                        p.validity_window_secs,
                                        p.relay_kem_algo,
                                        p.relay_kem_pk,
                                        p.relay_kem_valid_until_unix,
                                    ) {
                                        0
                                    } else {
                                        ipc_send_err::RENDEZVOUS_SLOTS_FULL
                                    }
                                }
                                None => ipc_send_err::NO_RENDEZVOUS,
                            }
                        } else {
                            ipc_send_err::INVALID_FLAGS
                        };
                        let mut hdr = FrameHeader::new(
                            FrameFamily::LocalApp as u8,
                            LocalAppMsg::RegisterRendezvousPublisherResult as u16,
                        );
                        hdr.body_len = 2;
                        let mut frame = codec::encode_header(&hdr).to_vec();
                        frame.extend_from_slice(&status.to_be_bytes());
                        write_encoded_frame(&mut wh, &frame).await?;
                    }
                    Ok(LocalAppMsg::SendToOnionService) => {
                        use veil_proto::ipc::{SendToOnionServicePayload, ipc_send_err};
                        // 0 = ok; else an ipc_send_err. Resolving + sending to an
                        // onion service goes through the same anon_onion_sender.
                        // Rate-limit (D2) + src_app_id ownership (D1): match the old
                        // AppIpcSend path's protections, which the standalone arms
                        // previously skipped (diff-audit). Validation stays INLINE
                        // (reads per-connection state); the 5-15 s resolve+send is
                        // a seconds-class arc (audit V) and runs via
                        // dispatch_reply_job — spawned off-loop when req_id != 0.
                        let verdict: Result<SendToOnionServicePayload, u16> =
                            if rate_limiter.as_mut().is_some_and(|rl| !rl.allow()) {
                                Err(ipc_send_err::RATE_LIMITED)
                            } else if let Ok(p) = SendToOnionServicePayload::decode(&body) {
                                // Only the anonymous variant delivers src_app_id as
                                // the sender's app identity, so only it needs the
                                // ownership check; the authenticated variant signs
                                // with the sovereign identity and carries no app-id
                                // claim.
                                if p.anonymous && !client_state.has_app_id(&p.src_app_id) {
                                    Err(ipc_send_err::SPOOFED_SRC)
                                } else {
                                    Ok(p)
                                }
                            } else {
                                Err(ipc_send_err::INVALID_FLAGS)
                            };
                        match verdict {
                            Err(status) => {
                                crate::frame_io::write_frame_wh_id(
                                    &mut wh,
                                    FrameFamily::LocalApp as u8,
                                    LocalAppMsg::SendToOnionServiceResult as u16,
                                    req_id,
                                    &status.to_be_bytes(),
                                )
                                .await?;
                            }
                            Ok(p) => {
                                let sender = anon_onion_sender.clone();
                                dispatch_reply_job(
                                    &mut wh,
                                    req_id,
                                    LocalAppMsg::SendToOnionServiceResult as u16,
                                    &spawn_sem,
                                    &reply_tx,
                                    async move {
                                        crate::handlers::send::send_to_onion_service_status(
                                            sender, p,
                                        )
                                        .await
                                        .to_be_bytes()
                                        .to_vec()
                                    },
                                )
                                .await?;
                            }
                        }
                    }
                    Ok(LocalAppMsg::SendAnonymousDirect) => {
                        use veil_proto::ipc::{SendAnonymousDirectPayload, ipc_send_err};
                        // 0 = ok; else an ipc_send_err. Direct sender-anonymous
                        // onion send to a known peer (no rendezvous).
                        // Rate-limit (D2) + src_app_id ownership (D1).
                        let status: u16 = if rate_limiter.as_mut().is_some_and(|rl| !rl.allow()) {
                            ipc_send_err::RATE_LIMITED
                        } else if let Ok(p) = SendAnonymousDirectPayload::decode(&body) {
                            // src_app_id is delivered as the sender's app identity;
                            // it must belong to this client.
                            if !client_state.has_app_id(&p.src_app_id) {
                                // Diagnostic for the live SPOOFED_SRC class: name
                                // the claimed src and what this connection has
                                // actually bound (prefixes only) — the reject is
                                // otherwise a black-box status 4 at the app.
                                log::info!(
                                    "veil-ipc: SendAnonymousDirect SPOOFED_SRC \
                                     src_app_id={} bound=[{}]",
                                    p.src_app_id[..8]
                                        .iter()
                                        .map(|b| format!("{b:02x}"))
                                        .collect::<String>(),
                                    client_state.bound_app_id_prefixes().join(","),
                                );
                                ipc_send_err::SPOOFED_SRC
                            } else {
                                match anon_onion_sender.as_deref() {
                                    Some(s) => {
                                        match s
                                            .send_anonymous_direct(
                                                p.target_node_id,
                                                p.target_x25519_pk,
                                                p.target_app_id,
                                                p.target_endpoint_id,
                                                p.src_app_id,
                                                &p.data,
                                                p.hop_count as usize,
                                            )
                                            .await
                                        {
                                            Ok(()) => 0,
                                            Err(veil_types::AnonOnionSendError::NoRelays) => {
                                                ipc_send_err::NO_ROUTE
                                            }
                                            Err(
                                                veil_types::AnonOnionSendError::PayloadTooLarge,
                                            ) => ipc_send_err::PAYLOAD_TOO_LARGE,
                                            Err(_) => ipc_send_err::NO_ROUTE,
                                        }
                                    }
                                    None => ipc_send_err::NO_ROUTE,
                                }
                            }
                        } else {
                            ipc_send_err::INVALID_FLAGS
                        };
                        let mut hdr = FrameHeader::new(
                            FrameFamily::LocalApp as u8,
                            LocalAppMsg::SendAnonymousDirectResult as u16,
                        );
                        hdr.body_len = 2;
                        let mut frame = codec::encode_header(&hdr).to_vec();
                        frame.extend_from_slice(&status.to_be_bytes());
                        write_encoded_frame(&mut wh, &frame).await?;
                    }
                    Ok(LocalAppMsg::SendAuthenticatedDirectWithReply) => {
                        use veil_proto::ipc::{
                            SendAuthenticatedDirectWithReplyPayload, ipc_send_err,
                        };
                        // 0 = ok; else an ipc_send_err. AUTHENTICATED, KEM-key-
                        // given sender-anonymous send to a known relay (NO ad
                        // resolve) — the mailbox FETCH and ACK. A non-zero
                        // reply_endpoint_id attaches a one-time reply block,
                        // delivered back to (src_app_id, reply_endpoint_id) on
                        // this client; 0 attaches none and builds no reply
                        // circuit. src_app_id is still validated either way —
                        // it is the sender's app identity, not just the reply
                        // address.
                        // Rate-limit (D2) + src_app_id ownership (D1) stay INLINE
                        // (per-connection state); the ~5 s relay leg is the worst
                        // seconds-class arc of audit V and runs via
                        // dispatch_reply_job — spawned off-loop when req_id != 0.
                        let verdict: Result<SendAuthenticatedDirectWithReplyPayload, u16> =
                            if rate_limiter.as_mut().is_some_and(|rl| !rl.allow()) {
                                Err(ipc_send_err::RATE_LIMITED)
                            } else if let Ok(p) =
                                SendAuthenticatedDirectWithReplyPayload::decode(&body)
                            {
                                // src_app_id is the sender's app identity AND the
                                // app the reply lands at; it must belong to this
                                // client.
                                if !client_state.has_app_id(&p.src_app_id) {
                                    Err(ipc_send_err::SPOOFED_SRC)
                                } else {
                                    Ok(p)
                                }
                            } else {
                                Err(ipc_send_err::INVALID_FLAGS)
                            };
                        match verdict {
                            Err(status) => {
                                crate::frame_io::write_frame_wh_id(
                                    &mut wh,
                                    FrameFamily::LocalApp as u8,
                                    LocalAppMsg::SendAuthenticatedDirectWithReplyResult as u16,
                                    req_id,
                                    &status.to_be_bytes(),
                                )
                                .await?;
                            }
                            Ok(p) => {
                                let sender = anon_onion_sender.clone();
                                dispatch_reply_job(
                                    &mut wh,
                                    req_id,
                                    LocalAppMsg::SendAuthenticatedDirectWithReplyResult as u16,
                                    &spawn_sem,
                                    &reply_tx,
                                    async move {
                                        crate::handlers::send::send_authenticated_direct_with_reply_status(
                                            sender, p,
                                        )
                                        .await
                                        .to_be_bytes()
                                        .to_vec()
                                    },
                                )
                                .await?;
                            }
                        }
                    }
                    Ok(LocalAppMsg::TransportHintQuery) => {
                        handle_transport_hint_query(&mut wh, hint_registry.as_ref()).await?;
                    }
                    Ok(LocalAppMsg::SetMobileBackgroundMode) => {
                        handle_set_mobile_background_mode(&body, mobile_event_sink.as_ref());
                    }
                    Ok(LocalAppMsg::NetworkChanged) => {
                        handle_network_changed(&body, mobile_event_sink.as_ref());
                    }
                    Ok(LocalAppMsg::SetPushEnvelope) => {
                        handle_set_push_envelope(&mut wh, &body, push_envelope_sink.as_ref())
                            .await?;
                    }
                    Ok(LocalAppMsg::SetWakeHmacEnvelope) => {
                        handle_set_wake_hmac_envelope(
                            &mut wh,
                            &body,
                            push_envelope_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::MailboxPut) => {
                        handle_mailbox_put(
                            &mut wh,
                            &body,
                            &mut client_state,
                            mailbox_backend.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::MailboxFetch) => {
                        handle_mailbox_fetch(
                            &mut wh,
                            &body,
                            &mut client_state,
                            mailbox_backend.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::MailboxAck) => {
                        handle_mailbox_ack(
                            &mut wh,
                            &body,
                            &mut client_state,
                            mailbox_backend.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::MailboxSeal) => {
                        // Seconds-class arc (audit V): seal does a DHT cert
                        // resolve. Decode inline (silent drop on malformed,
                        // as before), run the resolve+crypto off-loop when
                        // req_id != 0.
                        if let Ok(req) = veil_proto::MailboxSealPayload::decode(&body) {
                            let sink = mailbox_crypto_sink.clone();
                            dispatch_reply_job(
                                &mut wh,
                                req_id,
                                LocalAppMsg::MailboxSealOk as u16,
                                &spawn_sem,
                                &reply_tx,
                                async move {
                                    crate::handlers::mailbox::mailbox_seal_reply_body(sink, req)
                                        .await
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(LocalAppMsg::MailboxOpen) => {
                        // Seconds-class arc (audit V): open may resolve the
                        // sender's cert. Same spawn pattern as MailboxSeal.
                        if let Ok(req) = veil_proto::MailboxOpenPayload::decode(&body) {
                            let sink = mailbox_crypto_sink.clone();
                            dispatch_reply_job(
                                &mut wh,
                                req_id,
                                LocalAppMsg::MailboxOpenOk as u16,
                                &spawn_sem,
                                &reply_tx,
                                async move {
                                    crate::handlers::mailbox::mailbox_open_reply_body(sink, req)
                                        .await
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(LocalAppMsg::OutboxPut) => {
                        handle_outbox_put(
                            &mut wh,
                            &body,
                            &mut client_state,
                            outbox_backend.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::OutboxFindMissing) => {
                        handle_outbox_find_missing(
                            &mut wh,
                            &body,
                            &mut client_state,
                            outbox_backend.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::OutboxAck) => {
                        handle_outbox_ack(&mut wh, &body, &mut client_state, outbox_backend.as_ref())
                            .await?;
                    }
                    Ok(LocalAppMsg::LookupRendezvousReplicas) => {
                        // Seconds-class arc (audit V): a cold DHT resolve takes
                        // ~3.5 s. Rate limit + decode stay inline (silent drop,
                        // same as the legacy handler); the resolve runs
                        // off-loop when req_id != 0.
                        if client_state.allow_query()
                            && let Ok(req) =
                                veil_proto::LookupRendezvousReplicasPayload::decode(&body)
                        {
                            let resolver = rendezvous_resolver.clone();
                            dispatch_reply_job(
                                &mut wh,
                                req_id,
                                LocalAppMsg::LookupRendezvousReplicasResp as u16,
                                &spawn_sem,
                                &reply_tx,
                                async move {
                                    crate::handlers::queries::lookup_rendezvous_replicas_reply_body(
                                        resolver, req,
                                    )
                                    .await
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(LocalAppMsg::LookupRelayKey) => {
                        // Seconds-class arc (audit V): DHT walk, 3-9 s cold.
                        // Same pattern as LookupRendezvousReplicas.
                        if client_state.allow_query()
                            && let Ok(req) = veil_proto::LookupRelayKeyPayload::decode(&body)
                        {
                            let resolver = relay_key_resolver.clone();
                            dispatch_reply_job(
                                &mut wh,
                                req_id,
                                LocalAppMsg::LookupRelayKeyResp as u16,
                                &spawn_sem,
                                &reply_tx,
                                async move {
                                    crate::handlers::queries::lookup_relay_key_reply_body(
                                        resolver, req,
                                    )
                                    .await
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(LocalAppMsg::GetNodeIdentity) => {
                        handle_get_node_identity(
                            &mut wh,
                            &mut client_state,
                            node_id,
                            local_identity_algo,
                            &local_identity_pubkey,
                            local_relay_x25519_pubkey,
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::GetPeers) => {
                        handle_get_peers(&mut wh, &mut client_state, peer_list_provider.as_ref(), hdr.request_id)
                            .await?;
                    }
                    Ok(LocalAppMsg::PnetStatusQuery) => {
                        crate::handlers::queries::handle_pnet_status_query(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pnet_status_queries.as_deref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PnetAdmissionBatchQuery) if pnet_admission_batch => {
                        if let Some(queries) = &pnet_status_queries {
                            queries.queue_admission_batch(
                                hdr.request_id, &body, &mut client_state, &spawn_sem, &reply_tx,
                            );
                        }
                    }
                    Ok(LocalAppMsg::VerifyPnetMember) if pnet_member_verification => {
                        if let Some(queries) = &pnet_status_queries {
                            queries.queue_member_verification(
                                hdr.request_id, &body, &mut client_state, &spawn_sem, &reply_tx,
                            );
                        }
                    }
                    Ok(LocalAppMsg::ListenTransportsQuery) => {
                        crate::handlers::queries::handle_listen_transports_query(
                            &mut wh,
                            &mut client_state,
                            listen_transports_provider.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::AttemptHolePunch) => {
                        // Seconds-class arc (real-P2P Stage B): one explicit
                        // punch attempt holds its full budget
                        // (HOLE_PUNCH_ATTEMPT_BUDGET_MS). Rate limit + body
                        // validation stay inline (silent drop, same as the
                        // other query-class messages); the attempt runs
                        // off-loop when req_id != 0 so it cannot HOL-block
                        // the connection.
                        if client_state.allow_query()
                            && let Ok(peer_node_id) = <[u8; 32]>::try_from(&body[..])
                        {
                            let driver = hole_punch_driver.clone();
                            dispatch_reply_job(
                                &mut wh,
                                req_id,
                                LocalAppMsg::AttemptHolePunchResult as u16,
                                &spawn_sem,
                                &reply_tx,
                                async move {
                                    crate::handlers::queries::attempt_hole_punch_reply_body(
                                        driver,
                                        peer_node_id,
                                    )
                                    .await
                                },
                            )
                            .await?;
                        }
                    }
                    Ok(LocalAppMsg::GetMobileStatus) => {
                        handle_get_mobile_status(
                            &mut wh,
                            &mut client_state,
                            mobile_status_provider.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::JoinBootstrapUri) => {
                        handle_join_bootstrap_uri(
                            &mut wh,
                            &body,
                            &mut client_state,
                            bootstrap_join_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::CreateBootstrapInvite) => {
                        crate::handlers::queries::handle_create_bootstrap_invite(
                            &mut wh,
                            &body,
                            &mut client_state,
                            bootstrap_invite_create_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairSourceCreateInvite) => {
                        crate::handlers::queries::handle_pair_source_create_invite(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_source_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairSourceHandleHello) => {
                        crate::handlers::queries::handle_pair_source_handle_hello(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_source_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairSourceHandleConfirm) => {
                        crate::handlers::queries::handle_pair_source_handle_confirm(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_source_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairTargetConsumeUri) => {
                        crate::handlers::queries::handle_pair_target_consume_uri(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_target_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairTargetHandleCert) => {
                        crate::handlers::queries::handle_pair_target_handle_cert(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_target_sink.as_ref(),
                        )
                        .await?;
                    }
                    Ok(LocalAppMsg::PairTargetBuildConfirm) => {
                        crate::handlers::queries::handle_pair_target_build_confirm(
                            &mut wh,
                            &body,
                            &mut client_state,
                            pair_target_sink.as_ref(),
                        )
                        .await?;
                    }
                    _ => {}
                }
            }

            // No traffic in EITHER direction for the idle window — close the
            // connection so its M6 semaphore permit is released (audit U3).
            () = &mut idle => {
                let event = veil_proto::EventPayload {
                    kind: veil_proto::event_kind::IPC_IDLE_END,
                    payload: Vec::new(),
                };
                write_frame_wh(&mut wh, FrameFamily::LocalApp as u8,
                    LocalAppMsg::Event as u16, &event.encode()).await?;
                break;
            }
        }
    }

    // The read-half task (parked in `read_frame` awaiting the next client
    // frame) is aborted by the `_read_task` `AbortOnDrop` guard as this function
    // returns — on this `break`-driven path AND on any earlier `?` error-exit,
    // so a lingering read half never keeps the socket fd open (audit M4 / U3).

    // `_stream_cleanup` (declared before the loop) closes any streams this
    // client still owns but never explicitly closed. It fires from `Drop`, so
    // unlike the trailing loop it replaced it also covers the `?` error-exits
    // out of the frame dispatcher.
    //
    // client_state dropped here → all handles dropped → endpoints unregistered
    Ok(())
}

/// Generate a cryptographically random 16-byte client token.
///
/// The token is fed into BLAKE3 to derive the ephemeral `app_id` for this
/// client connection. Using `OsRng` (getrandom) prevents a local adversary
/// from predicting another process's app_id via time + PID enumeration.
fn generate_client_token() -> [u8; 16] {
    use rand_core::{OsRng, RngCore};
    let mut token = [0u8; 16];
    OsRng.fill_bytes(&mut token);
    token
}

// ── Tests ───────────────────────────────────────────────────────────────────

// Test bodies live in sibling files to keep this module focused on production
// code.  Unix tests use UnixStream / Permissions::mode (gated behind
// `cfg(unix)`); TCP backend tests are platform-agnostic and run cleanly via
// `--ignored` or on the dedicated Windows CI job.
#[cfg(all(test, unix))]
#[path = "server_tests_unix.rs"]
mod tests;

#[cfg(test)]
#[path = "server_tests_tcp.rs"]
mod tcp_backend_tests;

#[cfg(test)]
mod put_rate_limit_tests {
    use super::*;

    #[test]
    fn reliable_local_queue_refusal_marks_terminal_without_raising_limits() {
        let (tx, _rx, _) = delivery_queue(1, 4096);
        let datagram = || encode_ipc_frame(LocalAppMsg::AppDeliver as u16, &[]);
        assert!(tx.try_send(datagram()).is_ok());
        assert!(tx.try_send(datagram()).is_err());
        assert_eq!(tx.status.borrow().reliable_refused, 0);
        let close = StreamClosePayload { stream_id: 1 };
        assert!(
            tx.try_send(encode_ipc_frame(
                LocalAppMsg::StreamClose as u16,
                &close.encode()
            ))
            .is_err()
        );
        assert_eq!(tx.status.borrow().full, 2);
        assert_eq!(tx.status.borrow().reliable_refused, 1);
    }

    /// M-4: the delivery queue enforces a BYTE budget independent of the frame
    /// count cap — a slow/non-reading client cannot pin more than `max_bytes`,
    /// and draining a frame frees its bytes for the next enqueue.
    #[test]
    fn delivery_queue_byte_budget_binds_before_count() {
        // Generous count cap (100), tight byte budget (100 bytes).
        let (tx, mut rx, inflight) = delivery_queue(100, 100);
        let frame = || veil_bufpool::pooled_shared_from_vec(vec![0u8; 40]);
        assert!(tx.try_send(frame()).is_ok()); // 40 in flight
        assert!(tx.try_send(frame()).is_ok()); // 80 in flight
        // 80 + 40 = 120 > 100 → refused as Full even though only 2/100 slots used.
        assert!(matches!(
            tx.try_send(frame()),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        assert_eq!(inflight.load(Ordering::Acquire), 80);
        // Drain one frame the way the socket-writer loop does → frees 40 bytes.
        let got = rx.try_recv().expect("a frame is queued");
        inflight.fetch_sub(got.len(), Ordering::AcqRel);
        assert_eq!(inflight.load(Ordering::Acquire), 40);
        // Budget is available again.
        assert!(tx.try_send(frame()).is_ok());
        assert_eq!(inflight.load(Ordering::Acquire), 80);
    }

    /// A recipient must be able to acknowledge a whole fetch.
    ///
    /// Acks shared the read-query bucket (burst 30) while one fetch hands out
    /// up to `MAX_MAILBOX_FETCH_ENTRIES` blobs, every one of which the
    /// recipient is required to ack. So the ordinary act of clearing a batch
    /// ran dry after about 29, and the remaining acks were answered
    /// `removed=false` — the same word as "already gone" and "bad cookie". The
    /// app reads that as nothing to do and stops asking, while the rows are
    /// still there, so the next fetch returns the same blobs again.
    #[test]
    fn a_whole_fetch_can_be_acknowledged_in_one_burst() {
        let (tx, _rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
        let mut st = IpcClientState::new(tx, [0u8; 32], [0u8; 16], None);

        let mut allowed = 0usize;
        for _ in 0..veil_proto::ipc::MAX_MAILBOX_FETCH_ENTRIES {
            if st.allow_ack() {
                allowed += 1;
            }
        }
        assert_eq!(
            allowed,
            veil_proto::ipc::MAX_MAILBOX_FETCH_ENTRIES,
            "every blob one fetch may return has to be acknowledgeable",
        );

        // Still bounded: a runaway local process does not get an open door.
        assert!(
            !st.allow_ack(),
            "past the burst the ack path must still be limited",
        );

        // And it is its own bucket — clearing a mailbox must not cost the UI
        // its ability to read anything else.
        assert!(
            st.allow_query(),
            "read-query bucket must be unaffected by acks",
        );
    }

    /// audit cycle-6 (A9): the per-client MailboxPut bucket allows up to
    /// `IPC_PUT_BURST` immediate puts, then denies until it refills — separate
    /// from the read-query bucket.
    #[test]
    fn allow_put_exhausts_burst_then_denies() {
        let (tx, _rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
        let mut st = IpcClientState::new(tx, [0u8; 32], [0u8; 16], None);

        // Drain the full burst.
        let mut allowed = 0u32;
        for _ in 0..IPC_PUT_BURST {
            if st.allow_put() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, IPC_PUT_BURST, "full burst must be admitted");
        // Next put (no time elapsed → no refill) must be denied.
        assert!(!st.allow_put(), "put past the burst must be rate-limited");
        // The read-query bucket is independent and still full.
        assert!(
            st.allow_query(),
            "read-query bucket must be unaffected by puts"
        );
    }
}

#[cfg(all(test, unix))]
mod remote_stream_open_tests {
    use super::*;
    use crate::bridge::IpcStreamBridge;
    use crate::handlers::stream::handle_stream_open;
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicU32;
    use tokio::net::UnixStream;
    use veil_proto::app::receipt_status;
    use veil_proto::{StreamOpenPayload, family::AppMsg};

    #[tokio::test]
    async fn dropped_ipc_open_releases_the_wire_slot() {
        let peer = [2; 32];
        let app = [3; 32];
        let table = veil_app::AppStreamTable::new();
        let lease = table.open_for_endpoint(peer, 7, app, 1).unwrap();
        let (endpoint, rx) = mpsc::channel(1);
        endpoint
            .try_send(AppMessage::StreamOpen {
                stream_id: 7,
                src_node_id: peer,
                src_identity: peer,
                provenance: veil_proto::SenderProvenance::SessionPeer,
                initial_window: veil_app::APP_STREAM_INITIAL_WINDOW,
                lease: Some(lease),
            })
            .unwrap();
        drop(endpoint);
        let (delivery, _receiver, _) = delivery_queue(1, 4096);
        delivery
            .try_send(veil_bufpool::pooled_shared_from_vec(vec![0]))
            .unwrap();
        let owned = Arc::new(StdMutex::new(std::collections::HashSet::new()));
        let routes = Arc::new(StdMutex::new(AcceptorRemoteRoutes::default()));
        forward_endpoint(
            rx,
            delivery,
            [1; 32],
            app,
            1,
            None,
            Arc::clone(&owned),
            routes,
            None,
        )
        .await;
        assert!(table.is_empty());
        assert!(owned.lock().unwrap().is_empty());
    }

    /// FrameBroadcaster that records every `send_to` so the test can inspect the
    /// `AppOpen` (and verify nothing else) the handler emits.
    #[derive(Default)]
    struct CapturingBroadcaster {
        sent: StdMutex<Vec<([u8; 32], Vec<u8>)>>,
    }
    impl veil_types::FrameBroadcaster for CapturingBroadcaster {
        fn send_to(&self, peer_id: &[u8; 32], _priority: u8, bytes: Vec<u8>) -> bool {
            self.sent.lock().unwrap().push((*peer_id, bytes));
            true
        }
        fn send_to_all_with_priority(&self, _priority: u8, _bytes: Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }

    fn fresh_bridge() -> IpcStreamBridge {
        IpcStreamBridge {
            veil_stream_rx: Arc::new(StdMutex::new(HashMap::new())),
            pending_receipts: Arc::new(StdMutex::new(HashMap::new())),
            // Start at 1 so the first wire stream-id is deterministically 1.
            wire_stream_counter: Arc::new(AtomicU32::new(1)),
        }
    }

    /// Drive a remote `STREAM_OPEN` through `handle_stream_open` with a mock
    /// broadcaster, completing the receipt for wire stream-id 1 with `status`.
    /// Returns the table + bridge + broadcaster for side-effect assertions.
    /// `_client` is returned (kept alive) so the reply write does not break-pipe.
    async fn run_open(
        status: u8,
    ) -> (
        IpcStreamTable,
        IpcStreamBridge,
        Arc<CapturingBroadcaster>,
        UnixStream,
    ) {
        run_open_on(IpcStreamTable::new(), status).await
    }

    /// As [`run_open`], but driving a caller-supplied table so a test can
    /// pre-fill it to capacity and exercise the post-accept `open_remote`-fails
    /// path (the remote already ACCEPTED, but we can't reserve a local id).
    async fn run_open_on(
        table: IpcStreamTable,
        status: u8,
    ) -> (
        IpcStreamTable,
        IpcStreamBridge,
        Arc<CapturingBroadcaster>,
        UnixStream,
    ) {
        let src = [0u8; 32];
        let dst = [9u8; 32];
        let bridge = fresh_bridge();
        let bc = Arc::new(CapturingBroadcaster::default());
        let registry = Arc::new(AppEndpointRegistry::new());
        let (delivery_tx, _delivery_rx) = mpsc::channel(8);
        let body = StreamOpenPayload {
            dst_node_id: dst,
            app_id: [5u8; 32],
            endpoint_id: 7,
            initial_window: 1024,
        }
        .encode();
        let (client, server) = UnixStream::pair().unwrap();
        let (_rh, wh) = veil_local_transport::LocalStream::Unix(server).into_split();

        let st_task = table.clone();
        let br_task = bridge.clone();
        let bc_task = Arc::clone(&bc);
        let task = tokio::spawn(async move {
            let mut cs = IpcClientState::new(delivery_tx, src, [0u8; 16], None);
            let mut wh = wh;
            // req_id = 0 → legacy inline path (the spawn path is covered by
            // the request-id concurrency tests in server_tests_unix).
            let spawn_sem = Arc::new(tokio::sync::Semaphore::new(
                MAX_SPAWNED_HANDLERS_PER_CONNECTION,
            ));
            let (reply_tx, _reply_rx) = mpsc::channel::<LoopReply>(REPLY_CHANNEL_CAP);
            handle_stream_open(
                &mut wh,
                &body,
                0,
                &mut cs,
                &registry,
                &st_task,
                &src,
                Some(bc_task as Arc<dyn veil_types::FrameBroadcaster>),
                Some(&br_task),
                &spawn_sem,
                &reply_tx,
            )
            .await
            .unwrap();
        });

        // Complete the receipt for wire_stream_id == 1 once the handler has
        // registered it (no fixed sleep — yield until it appears).
        for _ in 0..10_000 {
            if let Some(tx) = bridge.pending_receipts.lock().unwrap().remove(&(dst, 1)) {
                let _ = tx.send(status);
                break;
            }
            tokio::task::yield_now().await;
        }
        task.await.unwrap();
        (table, bridge, bc, client)
    }

    #[tokio::test]
    async fn remote_open_accepted_registers_stream_and_sends_app_open() {
        let (table, bridge, bc, _client) = run_open(receipt_status::ACCEPTED).await;

        assert_eq!(table.len(), 1, "accepted open should register one stream");
        assert!(
            bridge
                .veil_stream_rx
                .lock()
                .unwrap()
                .contains_key(&([9u8; 32], 1)),
            "inbound bridge channel must stay registered after accept"
        );

        let sent = bc.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "exactly one AppOpen frame");
        assert_eq!(sent[0].0, [9u8; 32], "AppOpen must target dst_node_id");
        let hdr = veil_proto::codec::decode_header(&sent[0].1).unwrap();
        assert_eq!(hdr.msg_type, AppMsg::AppOpen as u16);
        assert_eq!(hdr.stream_id, 1, "AppOpen carries the allocated wire id");
    }

    #[tokio::test]
    async fn remote_open_rejected_cleans_up_registrations() {
        // A non-ACCEPTED status takes the rejection path (no 5 s timeout wait).
        let (table, bridge, bc, _client) = run_open(7).await;

        assert_eq!(table.len(), 0, "rejected open must not register a stream");
        assert!(
            bridge.veil_stream_rx.lock().unwrap().is_empty(),
            "inbound bridge channel must be deregistered on reject"
        );
        assert!(
            bridge.pending_receipts.lock().unwrap().is_empty(),
            "receipt waiter must be removed on reject"
        );
        assert_eq!(
            bc.sent.lock().unwrap().len(),
            1,
            "the AppOpen attempt still went out"
        );
    }

    /// Regression (audit 2026-06-03): when the remote has already ACCEPTED but
    /// the local table is at capacity (`open_remote` returns `None`), the daemon
    /// must send a wire `AppClose` to the peer so it does not leak the accepted
    /// half — on top of cleaning up its own registrations and replying
    /// `CAPACITY_REACHED` to the client.
    #[tokio::test]
    async fn remote_open_accepted_but_local_capacity_fail_sends_app_close() {
        // Pre-fill the table to capacity so the post-accept open_remote fails.
        let table = IpcStreamTable::new();
        for i in 0..veil_proto::budget::MAX_TOTAL_STREAMS as u32 {
            table
                .open_remote([0xCCu8; 32], i, [0u8; 32], 1)
                .expect("fill to capacity");
        }
        assert_eq!(table.len(), veil_proto::budget::MAX_TOTAL_STREAMS);

        let (table, bridge, bc, _client) = run_open_on(table, receipt_status::ACCEPTED).await;

        // No new stream reserved (still exactly at capacity); our own
        // registrations were cleaned up.
        assert_eq!(
            table.len(),
            veil_proto::budget::MAX_TOTAL_STREAMS,
            "capacity-fail must not add a stream"
        );
        assert!(
            bridge.veil_stream_rx.lock().unwrap().is_empty(),
            "inbound bridge channel must be deregistered on capacity-fail"
        );
        assert!(
            bridge.pending_receipts.lock().unwrap().is_empty(),
            "receipt waiter must be removed on capacity-fail"
        );

        // The peer that ACCEPTED must have received an AppClose (freeing its
        // wire-side state) — bc captured [AppOpen, AppClose] to dst [9u8; 32].
        let sent = bc.sent.lock().unwrap();
        let mut saw_open = false;
        let mut saw_close = false;
        for (peer, bytes) in sent.iter() {
            assert_eq!(*peer, [9u8; 32], "frames target the dst node");
            let hdr = veil_proto::codec::decode_header(bytes).unwrap();
            if hdr.msg_type == AppMsg::AppOpen as u16 {
                saw_open = true;
            }
            if hdr.msg_type == AppMsg::AppClose as u16 {
                saw_close = true;
            }
        }
        assert!(saw_open, "AppOpen still went out");
        assert!(
            saw_close,
            "capacity-fail after accept must AppClose the peer"
        );
    }

    /// `close_owned_stream` for a remote-bound stream — the per-stream teardown
    /// the disconnect-cleanup loop runs for every stream a vanishing client
    /// still owned — must: remove the table entry, emit a wire `AppClose` to the
    /// peer (freeing its wire-side state), and drop the inbound bridge
    /// registration so the parked bridge task winds down.
    #[test]
    fn close_owned_stream_remote_tears_down_table_bridge_and_appcloses_peer() {
        let table = IpcStreamTable::new();
        let bridge = fresh_bridge();
        let bc = Arc::new(CapturingBroadcaster::default());
        let dst = [9u8; 32];
        let wire_id = 1u32;

        let ipc_id = table
            .open_remote(dst, wire_id, [5u8; 32], 7)
            .expect("open_remote");
        let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
        bridge
            .veil_stream_rx
            .lock()
            .unwrap()
            .insert((dst, wire_id), data_tx);
        assert_eq!(table.len(), 1);

        super::close_owned_stream(
            ipc_id,
            &table,
            Some(&*bc as &dyn veil_types::FrameBroadcaster),
            Some(&bridge),
        );

        assert_eq!(table.len(), 0, "remote table entry must be removed");
        assert!(
            bridge.veil_stream_rx.lock().unwrap().is_empty(),
            "inbound bridge registration must be dropped"
        );
        let sent = bc.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "exactly one wire AppClose to the peer");
        assert_eq!(sent[0].0, dst, "AppClose targets the remote node");
        let hdr = veil_proto::codec::decode_header(&sent[0].1).unwrap();
        assert_eq!(hdr.msg_type, AppMsg::AppClose as u16);
        assert_eq!(
            hdr.stream_id, wire_id,
            "AppClose carries the wire stream id"
        );
    }

    // ── audit V-04: the window between the remote's ACCEPTED and the loop
    //    claiming ownership ────────────────────────────────────────────────
    //
    // In that window the stream is reserved in the global table but belongs to
    // nobody, and the disconnect sweep walks only CLAIMED ids — so nothing
    // sees it. Two ways the claim never happens: the reply `send` fails, or it
    // succeeds and the reply sits in the channel buffer when the loop exits.
    // Checking the `send` return code would cover only the first, which is why
    // the teardown travels WITH the message as a guard instead.

    /// Poll `cond` up to ~3 s. Returns its final value, so a caller asserts on
    /// it and gets a clean failure rather than a hang when the fix is absent.
    async fn eventually(mut cond: impl FnMut() -> bool) -> bool {
        for _ in 0..3000 {
            if cond() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        cond()
    }

    /// Drive a remote `STREAM_OPEN` through the SPAWNED (request-id
    /// concurrency) path — the one that hands the reply back through
    /// `LoopReply` — and give the caller the reply receiver so it can decide
    /// what befalls the `RemoteStreamOpened` message.
    ///
    /// `kill_reply_rx_first` drops the receiver before the spawned task can
    /// send (trigger a: `send` errors); otherwise the receiver is returned
    /// alive and the message lands in its buffer (trigger b).
    async fn run_spawned_open(
        kill_reply_rx_first: bool,
    ) -> (
        IpcStreamTable,
        IpcStreamBridge,
        Arc<CapturingBroadcaster>,
        UnixStream,
        Option<mpsc::Receiver<LoopReply>>,
    ) {
        let src = [0u8; 32];
        let dst = [9u8; 32];
        let table = IpcStreamTable::new();
        let bridge = fresh_bridge();
        let bc = Arc::new(CapturingBroadcaster::default());
        let registry = Arc::new(AppEndpointRegistry::new());
        let (delivery_tx, _delivery_rx) = mpsc::channel(8);
        let body = StreamOpenPayload {
            dst_node_id: dst,
            app_id: [5u8; 32],
            endpoint_id: 7,
            initial_window: 1024,
        }
        .encode();
        let (client, server) = UnixStream::pair().unwrap();
        let (_rh, wh) = veil_local_transport::LocalStream::Unix(server).into_split();

        let (reply_tx, reply_rx) = mpsc::channel::<LoopReply>(REPLY_CHANNEL_CAP);
        let reply_rx = if kill_reply_rx_first {
            drop(reply_rx);
            None
        } else {
            Some(reply_rx)
        };

        let mut cs = IpcClientState::new(delivery_tx, src, [0u8; 16], None);
        let mut wh = wh;
        let spawn_sem = Arc::new(tokio::sync::Semaphore::new(
            MAX_SPAWNED_HANDLERS_PER_CONNECTION,
        ));
        // req_id != 0 + a free permit → the OFF-loop path. This returns as soon
        // as the worker is spawned; the open itself happens on that worker.
        handle_stream_open(
            &mut wh,
            &body,
            42,
            &mut cs,
            &registry,
            &table,
            &src,
            Some(Arc::clone(&bc) as Arc<dyn veil_types::FrameBroadcaster>),
            Some(&bridge),
            &spawn_sem,
            &reply_tx,
        )
        .await
        .unwrap();

        // ACCEPT the open, the way the peer's AppReceipt would.
        for _ in 0..10_000 {
            if let Some(tx) = bridge.pending_receipts.lock().unwrap().remove(&(dst, 1)) {
                let _ = tx.send(receipt_status::ACCEPTED);
                break;
            }
            tokio::task::yield_now().await;
        }
        // Wait for the spawned worker to finish: it holds a semaphore permit
        // for exactly its lifetime, so a full permit count is the completion
        // signal. Without this the assertions would race the worker.
        assert!(
            eventually(|| spawn_sem.available_permits() == MAX_SPAWNED_HANDLERS_PER_CONNECTION)
                .await,
            "the spawned stream-open worker never finished"
        );
        drop(reply_tx);
        (table, bridge, bc, client, reply_rx)
    }

    /// Trigger (a): the reply `send` fails because the connection loop is
    /// already gone. The stream the remote ACCEPTED must not survive as an
    /// orphan — nobody would ever close it, and the idle reaper is 300-360 s
    /// away.
    #[tokio::test]
    async fn v04_accepted_stream_is_torn_down_when_the_reply_cannot_be_sent() {
        let (table, bridge, bc, _client, _rx) = run_spawned_open(true).await;

        assert!(
            eventually(|| table.is_empty()).await,
            "an ACCEPTED stream whose reply could not be delivered stayed in \
             the table with no owner: it holds a MAX_TOTAL_STREAMS slot, a \
             parked bridge task and the peer's wire-side state"
        );
        assert!(
            bridge.veil_stream_rx.lock().unwrap().is_empty(),
            "the inbound bridge registration must be dropped too"
        );
        let saw_close = bc.sent.lock().unwrap().iter().any(|(_, bytes)| {
            veil_proto::codec::decode_header(bytes).unwrap().msg_type == AppMsg::AppClose as u16
        });
        assert!(
            saw_close,
            "the peer that ACCEPTED must be told to release its half"
        );
    }

    /// Trigger (b): the `send` SUCCEEDS, then the loop exits before reading the
    /// reply. This is the trigger a `send`-return-code check cannot see — the
    /// send reported success — and the reason the teardown rides with the
    /// message instead.
    #[tokio::test]
    async fn v04_accepted_stream_is_torn_down_when_the_reply_is_never_read() {
        let (table, bridge, bc, _client, reply_rx) = run_spawned_open(false).await;
        let reply_rx = reply_rx.expect("receiver kept alive");

        // The reply really did get through — otherwise this test would be
        // silently re-testing trigger (a).
        assert_eq!(reply_rx.len(), 1, "the reply must be buffered, not lost");
        assert_eq!(table.len(), 1, "and the stream is live while it is queued");

        // The connection loop exits without draining: buffered messages drop.
        drop(reply_rx);

        assert!(
            eventually(|| table.is_empty()).await,
            "a reply that was delivered but never acted on left the stream \
             orphaned"
        );
        assert!(bridge.veil_stream_rx.lock().unwrap().is_empty());
        let saw_close = bc.sent.lock().unwrap().iter().any(|(_, bytes)| {
            veil_proto::codec::decode_header(bytes).unwrap().msg_type == AppMsg::AppClose as u16
        });
        assert!(saw_close, "the peer must be told to release its half");
    }

    /// CONTROL: when the loop DOES act on the reply — claim ownership, then
    /// disarm — the stream survives. Without this the two tests above would
    /// pass just as well if the guard tore every stream down unconditionally.
    #[tokio::test]
    async fn v04_control_claimed_stream_survives_the_guard() {
        let (table, bridge, bc, _client, reply_rx) = run_spawned_open(false).await;
        let mut reply_rx = reply_rx.expect("receiver kept alive");

        let (tx, _rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
        let mut cs = IpcClientState::new(tx, [0u8; 32], [0u8; 16], None);
        match reply_rx.try_recv().expect("the reply is queued") {
            LoopReply::RemoteStreamOpened {
                ipc_stream_id,
                frame: _,
                guard,
            } => {
                cs.claim_stream_opener(ipc_stream_id);
                guard.disarm();
                assert!(cs.owns_stream_as_opener(ipc_stream_id));
            }
            LoopReply::Frame(_) => panic!("expected RemoteStreamOpened"),
        }
        drop(reply_rx);

        // Nothing should tear it down now — give the disarmed guard's drop a
        // chance to misbehave before asserting.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(
            table.len(),
            1,
            "a stream whose ownership WAS claimed must not be torn down"
        );
        assert!(!bridge.veil_stream_rx.lock().unwrap().is_empty());
        let saw_close = bc.sent.lock().unwrap().iter().any(|(_, bytes)| {
            veil_proto::codec::decode_header(bytes).unwrap().msg_type == AppMsg::AppClose as u16
        });
        assert!(!saw_close, "no AppClose for a stream that is still in use");
    }

    /// The disconnect sweep is now a `Drop` guard, so it runs on the `?`
    /// error-exits out of the frame dispatcher too — not only the `break`s.
    /// Pre-fix a client that vanished mid-handler leaked EVERY stream it
    /// owned, correctly-claimed ones included.
    #[test]
    fn v04_cleanup_guard_closes_every_owned_stream_when_it_drops() {
        let table = Arc::new(IpcStreamTable::new());
        let bridge = fresh_bridge();
        let bc = Arc::new(CapturingBroadcaster::default());
        let dst = [9u8; 32];

        let (tx, _rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
        let mut cs = IpcClientState::new(tx, [0u8; 32], [0u8; 16], None);
        for wire_id in 1..=3u32 {
            let ipc_id = table
                .open_remote(dst, wire_id, [5u8; 32], 7)
                .expect("open_remote");
            let (data_tx, _data_rx) = mpsc::channel::<Vec<u8>>(1);
            bridge
                .veil_stream_rx
                .lock()
                .unwrap()
                .insert((dst, wire_id), data_tx);
            cs.claim_stream_opener(ipc_id);
        }
        assert_eq!(table.len(), 3);

        let guard = cs.stream_cleanup_guard(
            Arc::clone(&table),
            Some(Arc::clone(&bc) as Arc<dyn veil_types::FrameBroadcaster>),
            Some(bridge.clone()),
        );
        // Simulates `handle_ipc_client` returning — by `?` or by `break`, the
        // guard cannot tell the difference, which is the whole point.
        drop(guard);

        assert_eq!(
            table.len(),
            0,
            "every stream the departing client owned must be closed"
        );
        assert!(
            bridge.veil_stream_rx.lock().unwrap().is_empty(),
            "every inbound bridge registration must be dropped"
        );
        assert_eq!(
            bc.sent.lock().unwrap().len(),
            3,
            "each remote peer must get an AppClose"
        );
    }
}
