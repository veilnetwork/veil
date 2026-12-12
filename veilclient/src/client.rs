//! Core IPC connection management.

use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, broadcast, mpsc, watch};

use veil_ipc::transport::{self, IpcReadHalf, IpcStream};
use veilcore::proto::{
    AppBindOkPayload, AppBindPayload, AppIpcHelloOkPayload, AppIpcHelloPayload, FrameFamily,
    FrameHeader, IPC_PROTOCOL_VERSION, LocalAppMsg, codec, ipc_bind_flags,
};

use crate::error::ClientError;
use crate::handle::AppHandle;

/// safe-default: hard upper-bound on RPC reply wait.
/// Each request method wraps the oneshot `rx.await` in
/// `tokio::time::timeout(DEFAULT_REQUEST_TIMEOUT...)`; expiry
/// surfaces as `ClientError::Protocol("timeout waiting for...")`
/// instead of a UI hang. 5 s is generous for local IPC; per-call
/// override is a future API addition if operators need it.
pub(crate) const DEFAULT_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Longer budget for the DHT-resolve-backed RPCs (mailbox_seal,
/// lookup_rendezvous_replicas): resolving a recipient's rendezvous ad does
/// concurrent recursive DHT walks (~3.5s each on a cold/tiny routing table) plus
/// signature verification, which races the 5s default and surfaces as a spurious
/// reply timeout — driving the outbox to retry (duplicate live deliveries) and
/// briefly block the UI. 12s clears the worst-case resolve with margin.
const DHT_RESOLVE_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);
const EVENT_QUEUE_CAPACITY: usize = 1024;

/// Helper for the common `tokio::oneshot::Receiver<T>` await pattern
/// used by all RPC-shaped client methods. Folds three error cases
/// into a single `ClientError`:
/// * timeout → `Protocol("timeout waiting for {what}")`
/// * sender dropped → `ConnectionClosed`
/// * value received → `Ok(value)`
pub(crate) async fn await_rpc_reply<T>(
    rx: tokio::sync::oneshot::Receiver<T>,
    what: &str,
) -> Result<T, ClientError> {
    match tokio::time::timeout(DEFAULT_REQUEST_TIMEOUT, rx).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(_)) => Err(ClientError::ConnectionClosed),
        Err(_) => Err(ClientError::Protocol(format!("timeout waiting for {what}"))),
    }
}

/// Remove abandoned senders (receiver dropped) from a pending RPC queue.
///
/// Without this, a caller-side timeout leaves the `oneshot::Sender` in the
/// FIFO even after the receiver is gone. Eventually `len() >= MAX_PENDING_OPS`
/// and legitimate callers get spuriously rejected. Run at every queue.push_back
/// site before the cap check.
pub(crate) fn prune_closed<T>(
    queue: &mut std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<T>)>,
) {
    queue.retain(|(_, tx)| !tx.is_closed());
}

/// Take the waiter a reply belongs to from an id-keyed pending queue.
///
/// Every request now stamps `FrameHeader.request_id` (non-zero) and enqueues
/// `(request_id, waiter)`. A node that echoes the id (request-id capable)
/// gets exact correlation — replies may arrive OUT OF ORDER once the node
/// spawns slow handlers off its per-connection loop. A legacy node echoes
/// `request_id = 0`; it also answers strictly in order, so FIFO pop remains
/// the correct match there (same skip-closed semantics as [`pop_next_open`]).
///
/// An id'd reply with no matching waiter (caller timed out and was pruned)
/// is discarded — exactly-once, never delivered to a stranger.
pub(crate) fn take_pending<T>(
    queue: &mut std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<T>)>,
    request_id: u32,
) -> Option<tokio::sync::oneshot::Sender<T>> {
    if request_id != 0 {
        let pos = queue.iter().position(|(id, _)| *id == request_id)?;
        let (_, tx) = queue.remove(pos)?;
        return (!tx.is_closed()).then_some(tx);
    }
    while let Some((_, tx)) = queue.pop_front() {
        if !tx.is_closed() {
            return Some(tx);
        }
    }
    None
}

/// FIFO-slot variant for replies whose LEGACY match is positional
/// consume-in-slot (StreamOpen: a timed-out waiter's late reply must be
/// consumed-and-discarded in its slot, never skipped onto the next live
/// waiter — see the audit note below). With a non-zero echoed id the match
/// is exact and the slot discipline is irrelevant.
pub(crate) fn take_pending_slot<T>(
    queue: &mut std::collections::VecDeque<(u32, T)>,
    request_id: u32,
) -> Option<T> {
    if request_id != 0 {
        let pos = queue.iter().position(|(id, _)| *id == request_id)?;
        return queue.remove(pos).map(|(_, t)| t);
    }
    queue.pop_front().map(|(_, t)| t)
}

// audit cycle-6 (P3 review): the former `pop_next_open_stream` (skip-closed) and
// `prune_closed_stream` helpers were removed. Skipping/removing an abandoned
// stream-open slot mis-aligns FIFO reply matching: StreamOpen has no correlation
// id, so the daemon's in-order reply IS the match — a timed-out waiter's late
// reply must be consumed-and-discarded in its FIFO slot (see the StreamOpenOk/
// StreamOpenErr handlers), not skipped onto a different live waiter (which would
// connect that caller to the wrong destination).

/// Shared write half: pushes encoded frames to a dedicated writer task so
/// `AppSender::send` does not block on a per-socket mutex (Phase E25).
#[derive(Clone)]
pub(crate) struct SharedWriter {
    tx: mpsc::Sender<IpcWriterFrame>,
    /// Monotonic request-id source for request/response correlation
    /// (`FrameHeader.request_id`). Non-zero by construction — zero is the
    /// legacy "no id" marker on the wire.
    next_request_id: std::sync::Arc<std::sync::atomic::AtomicU32>,
    receive_ended: Arc<std::sync::atomic::AtomicBool>,
    stream_credits: Option<SharedStreamCredits>,
    stream_credit_window: u32,
    local_source_feedback: bool,
    local_source_recovery_probe: bool,
    local_source_growth_hold: bool,
    local_lossy_work: bool,
    local_datagram_preparation: bool,
}

type SharedStreamCredits =
    Arc<std::sync::Mutex<std::collections::HashMap<u32, Arc<crate::stream::StreamWriteCredit>>>>;

pub(crate) const FRAME_TX_CAPACITY: usize = 1024;

/// Local producer deadline only: not encoded into IPC or network bytes.
/// Reliable requests have no deadline and retain the existing FIFO semantics.
#[derive(Debug)]
pub(crate) struct IpcWriterFrame {
    bytes: Vec<u8>,
    deadline: Option<tokio::time::Instant>,
    // Process-local diagnostics only; never serialized into IPC/network bytes.
    prewrite_expirations: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl From<Vec<u8>> for IpcWriterFrame {
    fn from(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            deadline: None,
            prewrite_expirations: None,
        }
    }
}

impl std::ops::Deref for IpcWriterFrame {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

/// Number of uninit bytes a caller must reserve at the FRONT of a
/// `Vec<u8>` before calling [`AppSender::send_prepared`]. Equal to
/// `FrameHeader (24) + AppIpcSendPayload::FIXED_SIZE (108)`.  Exposed
/// here so the ogate TUN reader can request exactly this much headroom
/// and avoid copying the data into a fresh frame buffer downstream.
pub const APP_IPC_SEND_PREFIX_BYTES: usize = 24 + 108;

impl SharedWriter {
    pub(crate) fn new(tx: mpsc::Sender<IpcWriterFrame>) -> Self {
        Self {
            tx,
            next_request_id: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1)),
            receive_ended: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            stream_credits: None,
            stream_credit_window: veil_proto::ipc::IPC_STREAM_WRITE_WINDOW,
            local_source_feedback: false,
            local_source_recovery_probe: false,
            local_source_growth_hold: false,
            local_lossy_work: false,
            local_datagram_preparation: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_stream_credit(self, enabled: bool) -> Self {
        self.with_stream_credit_window(enabled.then_some(veil_proto::ipc::IPC_STREAM_WRITE_WINDOW))
    }

    pub(crate) fn with_stream_credit_window(mut self, window: Option<u32>) -> Self {
        if let Some(window) = window {
            self.stream_credit_window = window;
            self.stream_credits = Some(Arc::new(std::sync::Mutex::new(
                std::collections::HashMap::new(),
            )));
        }
        self
    }

    pub(crate) fn with_local_lossy_work(mut self, enabled: bool) -> Self {
        self.local_lossy_work = enabled;
        self
    }

    fn with_local_datagram_preparation(mut self, enabled: bool) -> Self {
        self.local_datagram_preparation = enabled;
        self
    }
    pub(crate) fn supports_local_lossy_work(&self) -> bool {
        self.local_lossy_work
    }

    pub(crate) async fn write_local_lossy_batch(
        &self,
        lane: u8,
        batch: veil_proto::ipc_lossy_batch::LocalLossyBatchPayload,
        deadline: tokio::time::Instant,
        expirations: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) -> Result<bool, ClientError> {
        let body = batch
            .encode()
            .ok_or_else(|| ClientError::Protocol("invalid local source work bounds".to_owned()))?;
        let mut header = FrameHeader::new(
            FrameFamily::LocalApp as u8,
            LocalAppMsg::AppIpcLossyBatch as u16,
        );
        veil_proto::ipc::set_ipc_local_source_lane(&mut header, lane, true);
        header.body_len = body.len() as u32;
        let mut bytes = codec::encode_header(&header).to_vec();
        bytes.extend_from_slice(&body);
        self.enqueue(bytes, Some(deadline), expirations).await
    }

    pub(crate) fn with_local_source_feedback(mut self, enabled: bool) -> Self {
        self.local_source_feedback = enabled;
        self
    }

    pub(crate) fn supports_local_source_feedback(&self) -> bool {
        self.local_source_feedback
    }

    fn with_local_source_recovery_probe(mut self, enabled: bool) -> Self {
        self.local_source_recovery_probe = enabled;
        self
    }

    pub(crate) fn supports_local_source_recovery_probe(&self) -> bool {
        self.local_source_recovery_probe
    }

    pub(crate) fn with_local_source_growth_hold(mut self, enabled: bool) -> Self {
        self.local_source_growth_hold = enabled;
        self
    }
    pub(crate) fn supports_local_source_growth_hold(&self) -> bool {
        self.local_source_growth_hold
    }

    pub(crate) fn register_stream_credit(
        &self,
        id: u32,
    ) -> Option<Arc<crate::stream::StreamWriteCredit>> {
        let credits = self.stream_credits.as_ref()?;
        let credit = Arc::new(crate::stream::StreamWriteCredit::new(
            self.stream_credit_window,
        ));
        let old = credits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, credit.clone());
        if let Some(old) = old {
            old.close();
        }
        Some(credit)
    }

    pub(crate) fn unregister_stream_credit(
        &self,
        id: u32,
        own: &Arc<crate::stream::StreamWriteCredit>,
    ) {
        if let Some(credits) = &self.stream_credits {
            let mut credits = credits.lock().unwrap_or_else(|e| e.into_inner());
            if credits
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, own))
            {
                credits.remove(&id);
            }
        }
        own.close();
    }

    pub(crate) fn refund_stream_credit(&self, id: u32, bytes: u32) {
        if let Some(credits) = &self.stream_credits {
            let credit = credits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&id)
                .cloned();
            if let Some(credit) = credit {
                credit.refund(bytes);
            }
        }
    }

    pub(crate) fn close_stream_credit(&self, id: u32) {
        if let Some(credits) = &self.stream_credits {
            let credit = credits
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id);
            if let Some(credit) = credit {
                credit.close();
            }
        }
    }

    fn close_all_stream_credits(&self) {
        if let Some(credits) = &self.stream_credits {
            for (_, credit) in credits.lock().unwrap_or_else(|e| e.into_inner()).drain() {
                credit.close();
            }
        }
    }

    pub(crate) fn receive_ended(&self) -> bool {
        self.receive_ended
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn retire_receive(&self) {
        self.receive_ended
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Allocate the next request-correlation id. Wraps, never returns 0
    /// (0 = legacy "no id" on the wire).
    pub(crate) fn alloc_request_id(&self) -> u32 {
        loop {
            let id = self
                .next_request_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }

    pub(crate) async fn write_frame(&self, msg_type: u16, body: &[u8]) -> Result<(), ClientError> {
        self.write_frame_on_local_lane(0, msg_type, body).await
    }

    /// Scheduling metadata for the local daemon only. Its network encoder
    /// creates a fresh header; this priority must not escape to relay peers.
    pub(crate) async fn write_frame_on_local_lane(
        &self,
        local_priority: u8,
        msg_type: u16,
        body: &[u8],
    ) -> Result<(), ClientError> {
        self.write_frame_on_local_lane_with_deadline(local_priority, msg_type, body, None)
            .await
            .map(|_| ())
    }

    pub(crate) async fn write_frame_on_local_lane_with_deadline(
        &self,
        local_priority: u8,
        msg_type: u16,
        body: &[u8],
        deadline: Option<tokio::time::Instant>,
    ) -> Result<bool, ClientError> {
        self.write_frame_on_local_lane_with_deadline_flags(
            local_priority,
            msg_type,
            body,
            deadline,
            0,
        )
        .await
    }

    pub(crate) async fn write_frame_on_local_lane_with_deadline_flags(
        &self,
        local_priority: u8,
        msg_type: u16,
        body: &[u8],
        deadline: Option<tokio::time::Instant>,
        local_flags: u16,
    ) -> Result<bool, ClientError> {
        let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, msg_type);
        hdr.body_len = body.len() as u32;
        hdr.flags |= local_flags;
        hdr.set_priority(local_priority.min(3));
        let mut frame = codec::encode_header(&hdr).to_vec();
        frame.extend_from_slice(body);
        self.enqueue(frame, deadline, None).await
    }

    /// Cancel only the capacity reservation. Once queued, the writer either
    /// drops an expired whole frame or finishes its already-started write.
    async fn enqueue(
        &self,
        bytes: Vec<u8>,
        deadline: Option<tokio::time::Instant>,
        prewrite_expirations: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) -> Result<bool, ClientError> {
        if self.receive_ended() {
            return Err(ClientError::ConnectionClosed);
        }
        if let Some(at) = deadline {
            if tokio::time::Instant::now() >= at {
                return Ok(false);
            }
            let permit = match tokio::time::timeout_at(at, self.tx.reserve()).await {
                Err(_) => return Ok(false),
                Ok(result) => result.map_err(|_| ClientError::ConnectionClosed)?,
            };
            if tokio::time::Instant::now() >= at {
                return Ok(false);
            }
            permit.send(IpcWriterFrame {
                bytes,
                deadline,
                prewrite_expirations,
            });
        } else {
            self.tx
                .send(bytes.into())
                .await
                .map_err(|_| ClientError::ConnectionClosed)?;
        }
        Ok(true)
    }

    /// Request variant: stamps `request_id` into the frame header so the
    /// reply can be matched exactly (see [`take_pending`]).
    pub(crate) async fn write_request_frame(
        &self,
        msg_type: u16,
        request_id: u32,
        body: &[u8],
    ) -> Result<(), ClientError> {
        if self.receive_ended() {
            return Err(ClientError::ConnectionClosed);
        }
        let frame = encode_frame_with_id(msg_type, request_id, body);
        self.tx
            .send(frame.into())
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }

    /// Non-blocking frame send for sync contexts (e.g. `AsyncRead::poll_read`
    /// emitting STREAM_WINDOW credit, which cannot await). Returns `true` if the
    /// frame was queued; `false` if the channel is full or closed — the caller
    /// keeps the pending amount and retries on a later poll, so no credit is
    /// lost.
    pub(crate) fn try_send_frame(&self, msg_type: u16, body: &[u8]) -> bool {
        if self.receive_ended() {
            return false;
        }
        self.tx
            .try_send(encode_frame(msg_type, body).into())
            .is_ok()
    }

    /// Zero-data-copy variant: caller supplies a `Vec<u8>` that already
    /// has [`APP_IPC_SEND_PREFIX_BYTES`] initialized bytes reserved at the
    /// FRONT, followed by the IP packet (or other datagram payload).
    /// This method fills the prefix region in-place with FrameHeader +
    /// AppIpcSendPayload fixed fields, then moves the whole `buf` to the
    /// writer task.  No memcpy of the payload bytes whatsoever.
    ///
    /// Used by ogate's solo-ship hot path where the TUN reader allocates
    /// the buffer with the prefix reserved (see. `Reader::read_packet_with_prefix`).
    pub(crate) async fn send_prepared_app_ipc_send(
        &self,
        mut buf: Vec<u8>,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        recoverable: bool,
    ) -> Result<(), ClientError> {
        use veil_proto::header::HEADER_SIZE;
        const FIXED_SIZE: usize = 32 + 32 + 32 + 4 + 4 + 4; // matches AppIpcSendPayload::FIXED_SIZE
        debug_assert!(
            buf.len() >= APP_IPC_SEND_PREFIX_BYTES,
            "send_prepared_app_ipc_send: buf shorter than reserved prefix",
        );
        let data_len = buf.len() - APP_IPC_SEND_PREFIX_BYTES;
        let body_len = FIXED_SIZE + data_len;

        // FrameHeader at [0..HEADER_SIZE].
        let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, LocalAppMsg::AppIpcSend as u16);
        hdr.body_len = body_len as u32;
        if recoverable {
            veil_proto::ipc::set_ipc_local_source_lane(
                &mut hdr,
                veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE,
                true,
            );
        }
        buf[..HEADER_SIZE].copy_from_slice(&codec::encode_header(&hdr));

        // AppIpcSendPayload fixed fields at [HEADER_SIZE..APP_IPC_SEND_PREFIX_BYTES].
        let mut p = HEADER_SIZE;
        buf[p..p + 32].copy_from_slice(dst_node_id);
        p += 32;
        buf[p..p + 32].copy_from_slice(src_app_id);
        p += 32;
        buf[p..p + 32].copy_from_slice(dst_app_id);
        p += 32;
        buf[p..p + 4].copy_from_slice(&endpoint_id.to_be_bytes());
        p += 4;
        buf[p..p + 4].fill(0);
        p += 4;
        buf[p..p + 4].copy_from_slice(&(data_len as u32).to_be_bytes());

        self.tx
            .send(buf.into())
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }

    /// Hot-path encoder for `APP_IPC_SEND` that builds the IPC frame
    /// (FrameHeader + AppIpcSendPayload fixed fields + data) in a
    /// single buffer, one allocation, one copy of `data`.
    ///
    /// Pre-patch the call chain was:
    /// 1. `AppIpcSendPayload::encode()` → fresh `Vec` of FIXED_SIZE +
    ///    data.len(); memcpy of data.
    /// 2. `SharedWriter::write_frame()` → `encode_frame()` builds
    ///    yet another fresh `Vec` of HEADER_SIZE + body.len(); ANOTHER
    ///    memcpy of the same data.
    ///
    /// On ogate egress hot path (16 K-sized IP packets) those two redundant
    /// memcopies showed up in local-bench profiles.  Single-buffer
    /// encode skips the second copy entirely.
    pub(crate) async fn write_app_ipc_send_owned(
        &self,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        flags: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        // Ordinary app data is authored here, unlike opaque transit entering
        // a session's neutral INTERACTIVE queue. Retain that distinction up to
        // source admission so a burst of small messages cannot bypass audio
        // pressure just because it needs no envelope fragmentation.
        // Legacy media/control still selects its established daemon path.
        let source_data = flags
            & (veil_proto::ipc::IPC_SEND_FLAG_RELAY_REALTIME
                | veil_proto::ipc::IPC_SEND_FLAG_RELAY_CONTROL_COMPAT)
            == 0;
        self.write_app_ipc_send_with_queue_hint_owned(
            if source_data {
                veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
            } else {
                0
            },
            source_data,
            dst_node_id,
            src_app_id,
            dst_app_id,
            endpoint_id,
            flags,
            data,
            None,
            None,
        )
        .await
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_app_ipc_send_on_local_lane_owned(
        &self,
        local_priority: u8,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        flags: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        self.write_app_ipc_send_with_queue_hint_owned(
            local_priority,
            true,
            dst_node_id,
            src_app_id,
            dst_app_id,
            endpoint_id,
            flags,
            data,
            None,
            None,
        )
        .await
        .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_app_ipc_send_on_local_lane_before_owned(
        &self,
        local_priority: u8,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        flags: u32,
        data: &[u8],
        deadline: tokio::time::Instant,
        prewrite_expirations: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) -> Result<bool, ClientError> {
        self.write_app_ipc_send_with_queue_hint_owned(
            local_priority,
            true,
            dst_node_id,
            src_app_id,
            dst_app_id,
            endpoint_id,
            flags,
            data,
            Some(deadline),
            prewrite_expirations,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn write_app_ipc_send_with_queue_hint_owned(
        &self,
        local_priority: u8,
        explicit: bool,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        flags: u32,
        data: &[u8],
        deadline: Option<tokio::time::Instant>,
        prewrite_expirations: Option<Arc<std::sync::atomic::AtomicU64>>,
    ) -> Result<bool, ClientError> {
        use veil_proto::header::HEADER_SIZE;
        const FIXED_SIZE: usize = 32 + 32 + 32 + 4 + 4 + 4; // matches AppIpcSendPayload::FIXED_SIZE
        let body_len = FIXED_SIZE + data.len();
        let total = HEADER_SIZE + body_len;
        let mut frame = Vec::with_capacity(total);

        // FrameHeader.
        let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, LocalAppMsg::AppIpcSend as u16);
        hdr.body_len = body_len as u32;
        veil_proto::ipc::set_ipc_local_source_lane(&mut hdr, local_priority, explicit);
        frame.extend_from_slice(&codec::encode_header(&hdr));

        // AppIpcSendPayload fixed fields.
        frame.extend_from_slice(dst_node_id);
        frame.extend_from_slice(src_app_id);
        frame.extend_from_slice(dst_app_id);
        frame.extend_from_slice(&endpoint_id.to_be_bytes());
        frame.extend_from_slice(&flags.to_be_bytes());
        frame.extend_from_slice(&(data.len() as u32).to_be_bytes());

        // Data.
        frame.extend_from_slice(data);

        debug_assert_eq!(frame.len(), total, "single-buffer encode size mismatch");

        self.enqueue(frame, deadline, prewrite_expirations).await
    }

    /// Reply-channel-aware `APP_IPC_SEND` encoder: like
    /// [`Self::write_app_ipc_send_owned`] but also appends the two trailing
    /// reply fields (`reply_id`, `reply_endpoint_id`) the daemon reads after the
    /// data. Used by the expect-reply and is-reply send paths, which are not the
    /// ogate hot path, so the extra 12 trailing bytes are immaterial.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn write_app_ipc_send_reply_aware(
        &self,
        dst_node_id: &[u8; 32],
        src_app_id: &[u8; 32],
        dst_app_id: &[u8; 32],
        endpoint_id: u32,
        flags: u32,
        reply_id: u64,
        reply_endpoint_id: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        use veil_proto::header::HEADER_SIZE;
        const FIXED_SIZE: usize = 32 + 32 + 32 + 4 + 4 + 4; // matches AppIpcSendPayload::FIXED_SIZE
        const TRAILER: usize = 8 + 4; // reply_id + reply_endpoint_id
        let body_len = FIXED_SIZE + data.len() + TRAILER;
        let total = HEADER_SIZE + body_len;
        let mut frame = Vec::with_capacity(total);

        let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, LocalAppMsg::AppIpcSend as u16);
        hdr.body_len = body_len as u32;
        veil_proto::ipc::set_ipc_local_source_lane(
            &mut hdr,
            veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE,
            true,
        );
        frame.extend_from_slice(&codec::encode_header(&hdr));

        // AppIpcSendPayload fixed fields.
        frame.extend_from_slice(dst_node_id);
        frame.extend_from_slice(src_app_id);
        frame.extend_from_slice(dst_app_id);
        frame.extend_from_slice(&endpoint_id.to_be_bytes());
        frame.extend_from_slice(&flags.to_be_bytes());
        frame.extend_from_slice(&(data.len() as u32).to_be_bytes());

        // Data, then the trailing reply fields.
        frame.extend_from_slice(data);
        frame.extend_from_slice(&reply_id.to_be_bytes());
        frame.extend_from_slice(&reply_endpoint_id.to_be_bytes());

        debug_assert_eq!(frame.len(), total, "reply-aware encode size mismatch");

        self.tx
            .send(frame.into())
            .await
            .map_err(|_| ClientError::ConnectionClosed)
    }

    /// A [`PollSender`](tokio_util::sync::PollSender) over a clone of the
    /// writer channel, for the `AsyncWrite::poll_*` paths.
    ///
    /// `PollSender::poll_reserve` registers the task waker with the bounded
    /// mpsc channel, so a writer blocked on a full channel is woken exactly
    /// once when capacity frees — replacing the previous `try_send` +
    /// `cx.waker().wake_by_ref()` busy-spin that re-polled continuously under
    /// backpressure.
    pub(crate) fn poll_sender(&self) -> tokio_util::sync::PollSender<IpcWriterFrame> {
        tokio_util::sync::PollSender::new(self.tx.clone())
    }
}

/// Encode a LocalApp-family frame (header + body) into a single buffer
/// ready to enqueue to the writer task.
pub(crate) fn encode_frame(msg_type: u16, body: &[u8]) -> Vec<u8> {
    encode_frame_with_id(msg_type, 0, body)
}

pub(crate) fn encode_frame_with_id(msg_type: u16, request_id: u32, body: &[u8]) -> Vec<u8> {
    let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, msg_type);
    hdr.body_len = body.len() as u32;
    hdr.request_id = request_id;
    let header_bytes = codec::encode_header(&hdr);
    let mut frame = Vec::with_capacity(header_bytes.len() + body.len());
    frame.extend_from_slice(&header_bytes);
    frame.extend_from_slice(body);
    frame
}

/// How long one frame may take to reach the local node before the writer
/// gives up on the connection.
///
/// There was no deadline at all, and `write_all` on a peer that has stopped
/// reading never returns: the task and its socket stayed alive for the life of
/// the process, long after the client and every handle had gone (report9
/// V-14). The task cannot simply be aborted when the client drops — the write
/// half is shared with every `AppHandle`, and some of them outlive it — so the
/// bound belongs on the write.
///
/// Thirty seconds bounds a peer that is WEDGED, not one that is slow: this is
/// a Unix socket to a node in the same session, and a local node that has not
/// drained one frame in half a minute is not going to.
pub(crate) const WRITE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// Generic over the write half so the deadline above can be tested against a
/// writer that never completes — the real one needs a peer that has stopped
/// reading AND a full kernel buffer, which is not something a test can stage
/// portably.
pub(crate) async fn run_writer_task<W: tokio::io::AsyncWrite + Unpin>(
    wh: W,
    rx: mpsc::Receiver<IpcWriterFrame>,
) {
    run_writer_task_with_batching(wh, rx, cfg!(windows)).await
}

/// Only bounded reliable STREAM_DATA frames may share a local write. Other
/// frames, particularly deadline-bearing media or requests, are barriers.
/// The bytes are still independent IPC frames, not a new wire protocol.
fn can_batch_stream_data(frame: &IpcWriterFrame) -> bool {
    const BATCH_FRAME_LIMIT: usize = 4096;
    frame.deadline.is_none()
        && frame.prewrite_expirations.is_none()
        && frame.len() <= BATCH_FRAME_LIMIT
        && codec::decode_header(frame).is_ok_and(|header| {
            header.family == FrameFamily::LocalApp as u8
                && header.msg_type == LocalAppMsg::StreamData as u16
                && header.body_len as usize + veil_proto::HEADER_SIZE == frame.len()
        })
}

async fn run_writer_task_with_batching<W: tokio::io::AsyncWrite + Unpin>(
    mut wh: W,
    mut rx: mpsc::Receiver<IpcWriterFrame>,
    batch_stream_data: bool,
) {
    /// Cap on frames drained in one batch — at most 64 KiB of bounded local
    /// stream frames, with no timer, new queue or waiting for a full batch.
    const DRAIN_CAP: usize = 16;

    while let Some(first) = rx.recv().await {
        // Drain any frames that are already sitting in the channel — pure
        // `try_recv` peek-ahead, no await between recv()s.  This avoids
        // a recv()→write→recv()→write ping-pong when the egress task is
        // bursty (e.g. ogate has just shipped multiple back-to-back batch
        // envelopes), turning N awaits into 1 + N − 1 cheap try_recv calls.
        let mut frames = Vec::with_capacity(DRAIN_CAP);
        frames.push(first);
        while frames.len() < DRAIN_CAP {
            match rx.try_recv() {
                Ok(more) => frames.push(more),
                Err(_) => break,
            }
        }
        let mut failed = false;
        let mut frames = frames.into_iter().peekable();
        while let Some(f) = frames.next() {
            // Windows Named Pipes can only retain one outstanding write.
            // Submit an already-queued run of stream frames together rather
            // than requiring an I/O completion for every individual frame.
            // Never cross a control/deadline barrier, or await more frames.
            if batch_stream_data
                && can_batch_stream_data(&f)
                && frames.peek().is_some_and(can_batch_stream_data)
            {
                let mut batch = f.bytes;
                while frames.peek().is_some_and(can_batch_stream_data) {
                    // The preceding peek is from this same iterator.
                    batch.extend_from_slice(&frames.next().unwrap().bytes);
                }
                // These are solely STREAM_DATA, not the sealed send/RT
                // frames whose individual writer events are traced below.
                // A partial/error/timeout closes IPC exactly as for one
                // frame; retrying a suffix would corrupt the ordered stream.
                if !matches!(
                    tokio::time::timeout(WRITE_DEADLINE, wh.write_all(&batch)).await,
                    Ok(Ok(()))
                ) {
                    failed = true;
                    break;
                }
                continue;
            }
            if f.deadline
                .is_some_and(|at| tokio::time::Instant::now() >= at)
            {
                veil_ipc::route_trace::sealed_local_frame_sample("writer_expired", &f);
                if let Some(counter) = &f.prewrite_expirations {
                    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                continue;
            }
            // Do not apply the producer deadline to an in-progress write:
            // cancellation after a partial header/body would corrupt IPC.
            match tokio::time::timeout(WRITE_DEADLINE, wh.write_all(&f)).await {
                Ok(Ok(())) => {
                    veil_ipc::route_trace::sealed_local_frame_sample("socket_written", &f);
                }
                // Either the socket errored or the peer stopped reading. Both
                // mean this connection is finished; holding the task open on
                // the second is what leaked it.
                Ok(Err(_)) | Err(_) => {
                    veil_ipc::route_trace::sealed_local_frame_sample("socket_failed", &f);
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            break;
        }
    }
    // Bounded for the same reason: a wedged peer must not hold the task here
    // either, one line short of releasing the socket.
    let _ = tokio::time::timeout(WRITE_DEADLINE, wh.shutdown()).await;
}

/// Connected client session with the local veil node.
///
/// Created by [`VeilClient::connect`]. The underlying Unix-domain socket
/// is split into a shared write half (used by all [`AppHandle`]s) and a read
/// half that is drained by an internal dispatcher task.
/// One in-flight `LookupRelayKey`: the request it answers, and where to put
/// the verified key together with the moment it stops being the relay's.
pub type PendingRelayKey = (u32, tokio::sync::oneshot::Sender<Option<([u8; 32], u64)>>);

type PendingPnetAdmissionBatch = (
    u32,
    tokio::sync::oneshot::Sender<Result<Vec<crate::PnetAdmission>, ClientError>>,
);
type PendingPnetMemberVerification = (
    u32,
    tokio::sync::oneshot::Sender<Result<veil_proto::ipc::PnetMemberVerification, ClientError>>,
);

pub struct VeilClient {
    pnet_admission_batch: bool,
    pnet_member_verification: bool,
    pnet_authority: Option<crate::PnetAuthority>,
    /// Shared write half — cloned by each `AppHandle`.
    pub(crate) writer: SharedWriter,
    /// Dispatch table: `endpoint_id` → message sender.
    pub(crate) dispatch: Arc<Mutex<DispatchTable>>,
    /// Authentication token returned by the node in the HELLO_OK response.
    pub client_token: [u8; 16],
    pnet_status_reader: Option<watch::Sender<()>>,
    /// Handle to the dispatch reader task. Explicit stop on
    /// `VeilClient` drop lets the reader retire its channels before
    /// exiting rather than leaving split endpoints waiting forever.
    /// Without it, on `VeilClient::drop`, the
    /// reader stays alive until its blocking `read_frame_raw` returns
    /// an error from the OS — typically immediate, but in pathological
    /// cases (kernel-level buffering on a non-Linux host) the task
    /// could hold an `Arc<Mutex<DispatchTable>>` reference for an
    /// arbitrary window.
    reader_task: Option<tokio::task::JoinHandle<()>>,
    reader_stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for VeilClient {
    fn drop(&mut self) {
        self.writer.retire_receive();
        self.writer.close_all_stream_credits();
        // Let the reader retire its dispatch channels, even when a split
        // endpoint still holds the dispatch table. A local close preserves
        // the existing writer's opportunity to finish queued writes.
        if let Some(stop) = self.reader_stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Connection-local datagram accounting, never a delivery receipt or a peer
/// identifier. Counters are cumulative for one SDK connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiveStatus {
    pub arrived: u32,
    pub enqueued: u32,
    pub full: u32,
    pub receiver_closed: u32,
    pub endpoint_missing: u32,
    pub malformed: u32,
    /// 0 running; 1 EOF; 2 I/O; 3 protocol; 4 writer stopped; 5 local close;
    /// 6 local reliable control queue unavailable; 7 idle policy;
    /// 8 daemon reliable delivery refusal.
    pub end_reason: u8,
}

/// Per-endpoint message dispatch table.
type PendingStreamOpen = (
    tokio::sync::oneshot::Sender<Result<u32, ClientError>>,
    mpsc::Sender<StreamEvent>,
);

pub(crate) struct DispatchTable {
    pub endpoints: std::collections::HashMap<u32, mpsc::Sender<crate::handle::IncomingMessage>>,
    pub streams: std::collections::HashMap<u32, StreamIngress>,
    /// Per-endpoint inbound-stream queues (Phase 6.51).  Keyed by
    /// `endpoint_id` — the IPC's `StreamOpenInboundPayload` carries both
    /// `app_id` AND `endpoint_id`, but we route on `endpoint_id` alone (cheap
    /// u32 lookup). Correctness relies on `endpoint_id` being unique per
    /// connection; `bind_with_flags` enforces that by rejecting a duplicate
    /// endpoint_id (audit L-19/L-20). `app_id` is NOT compared on the routing
    /// path. Removed in every endpoint-cleanup path alongside `endpoints`
    /// (audit L-18).
    pub inbound_streams:
        std::collections::HashMap<u32, mpsc::Sender<crate::handle::IncomingStream>>,
    pub pending_binds: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<Result<veilcore::proto::AppBindOkPayload, ClientError>>,
    )>,
    pub pending_stream_opens: std::collections::VecDeque<(u32, PendingStreamOpen)>,
    /// pending oneshot replies for `GetNodeIdentity`.
    /// FIFO — apps making concurrent identity queries get matched in order.
    pub pending_node_identity:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<NodeIdentity>)>,
    /// pending oneshot replies for `GetPeers`.
    pub pending_peers_list:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<Vec<PeerEntry>>)>,
    /// S2.A: pending oneshot replies for `PnetStatusQuery`.
    pub pending_pnet_status:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PnetStatus>)>,
    pending_pnet_admission_batches: std::collections::VecDeque<PendingPnetAdmissionBatch>,
    pending_pnet_member_verifications: std::collections::VecDeque<PendingPnetMemberVerification>,
    pub pending_local_preparation: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<Option<veil_proto::ipc::LocalDatagramChannelState>>,
    )>,
    /// pending oneshot replies for `ListenTransportsQuery` (real-P2P
    /// epic, Stage B: external-address candidates for endpoint exchange).
    pub pending_listen_transports:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<Vec<String>>)>,
    /// pending oneshot replies for `AttemptHolePunch` (real-P2P epic,
    /// Stage B: explicit call-path punch). Carries the raw
    /// `hole_punch_status` wire byte.
    pub pending_attempt_hole_punch:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u8>)>,
    /// pending oneshot replies for `JoinBootstrapUri`.
    pub pending_bootstrap_join:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<JoinBootstrapResult>)>,
    /// pending oneshot replies for `CreateBootstrapInvite` (Epic 489.7
    /// generator side).
    pub pending_create_invite: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<CreateBootstrapInviteReply>,
    )>,
    /// Offline-mailbox seal replies (`MailboxSealOk`).
    pub pending_mailbox_seal: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<veilcore::proto::MailboxSealResultPayload>,
    )>,
    /// Offline-mailbox open replies (`MailboxOpenOk`).
    pub pending_mailbox_open: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<veilcore::proto::MailboxOpenResultPayload>,
    )>,
    /// Epic 489.8 multi-device pairing — Source side replies.
    pub pending_pair_source_create:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairCreateInviteReply>)>,
    pub pending_pair_source_hello:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairOobReply>)>,
    pub pending_pair_source_confirm:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairStatusReply>)>,
    /// Epic 489.8 multi-device pairing — Target side replies.
    pub pending_pair_target_consume:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairFrameReply>)>,
    pub pending_pair_target_cert:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairOobReply>)>,
    pub pending_pair_target_confirm:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<PairFrameReply>)>,
    /// pending oneshot replies for `GetMobileStatus`.
    pub pending_mobile_status:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<MobileStatus>)>,
    ///.2: pending oneshot replies for `SetPushEnvelope`.
    pub pending_set_push_envelope: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<veilcore::proto::SetPushEnvelopeStatus>,
    )>,
    /// Epic 489.10 slice 4.3.4: pending oneshot replies for
    /// `SetWakeHmacEnvelope`.  Same dispatch pattern as the push
    /// envelope queue.
    pub pending_set_wake_hmac_envelope: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<veilcore::proto::SetWakeHmacEnvelopeStatus>,
    )>,
    /// Pending oneshot replies for `RegisterOnionService` (2-byte status; 0=ok).
    pub pending_register_onion_service:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u16>)>,
    /// Pending oneshot replies for `RegisterRendezvousPublisher` (2-byte status; 0=ok).
    pub pending_register_rendezvous_publisher:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u16>)>,
    /// Pending oneshot replies for `SendToOnionService` (2-byte status; 0=ok).
    pub pending_send_to_onion_service:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u16>)>,
    /// Pending oneshot replies for `SendAnonymousDirect` (2-byte status; 0=ok).
    pub pending_send_anonymous_direct:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u16>)>,
    /// Pending oneshot replies for `SendAuthenticatedDirectWithReply` (the
    /// KEM-key-given mailbox FETCH; 2-byte status; 0=ok).
    pub pending_send_authenticated_direct_with_reply:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u16>)>,
    ///.4 P2: pending oneshot replies for `MailboxPut`.
    pub pending_mailbox_put:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<MailboxPutReply>)>,
    ///.4 P2: pending oneshot replies for `MailboxFetch`.
    pub pending_mailbox_fetch:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<Vec<MailboxBlobInfo>>)>,
    ///.4 P2: pending oneshot replies for `MailboxAck`.
    pub pending_mailbox_ack: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<bool>)>,
    ///.4 P4: pending oneshot replies for `OutboxPut`.
    pub pending_outbox_put: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<bool>)>,
    ///.4 P4: pending oneshot replies for `OutboxFindMissing`.
    pub pending_outbox_find_missing:
        std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<Vec<OutboxEntryInfo>>)>,
    ///.4 P4: pending oneshot replies for `OutboxAck`.
    pub pending_outbox_ack: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<bool>)>,
    ///.4 P5c: pending oneshot replies for `LookupRendezvousReplicas`.
    pub pending_lookup_replicas: std::collections::VecDeque<(
        u32,
        tokio::sync::oneshot::Sender<Vec<RendezvousReplicaInfo>>,
    )>,
    /// Pending oneshot replies for `LookupRelayKey` (relay X25519 by node_id).
    pub pending_lookup_relay_key: std::collections::VecDeque<PendingRelayKey>,
    /// push event sink. When set by [`VeilClient::events`]
    /// every incoming `LocalAppMsg::Event` is decoded and forwarded
    /// here. Single-subscriber by design — the Flutter UI fans the
    /// stream out itself if multiple widgets need it. Replaced (not
    /// merged) on a second `events` call so re-subscribing after a
    /// receiver drop just works.
    event_sink: Option<EventSink>,
    receive_status: watch::Sender<ReceiveStatus>,
}

enum EventSink {
    Queue(mpsc::Sender<VeilEvent>),
    Broadcast(broadcast::Sender<VeilEvent>),
}

/// Per-endpoint IncomingMessage queue depth. When full the dispatcher
/// drops new datagrams (matching the daemon's drop-on-overflow semantics
/// for session_outbox / tx_registry). Sized to absorb short bursts
/// while preventing unbounded memory growth when the application thread
/// can't keep up with delivery.
pub(crate) const ENDPOINT_QUEUE_CAP: usize = 256;

/// Cap on the per-stream `StreamEvent` queue (Data / Close events the
/// SDK forwards from the daemon to a bound `VeilStream`).
///
/// **Why bounded:** pre-fix this was `mpsc::unbounded_channel`, with the
/// rationale that the daemon's STREAM_DATA window cap (server-side
/// `route_data_from_a` checks `window_a_to_b`) would throttle A→B.
/// That argument breaks for the B→A direction (no window enforcement in
/// `route_data_from_b`) and for opener-requested huge initial windows
/// — a hostile or buggy peer could flood inbound STREAM_DATA frames
/// faster than the SDK consumer reads, pinning unbounded memory on
/// the budget-Android target the project optimises for.
///
/// 256 covers a full STREAM_INITIAL_WINDOW worth of small frames plus
/// substantial headroom; consumers that fall behind get a stream
/// closure (visible via `recv()` → None → EOF in `VeilStream`),
/// matching the server-side backpressure-close pattern shipped in
/// `route_data_from_a` / `route_data_from_b`.
pub(crate) const STREAM_EVENT_QUEUE_CAP: usize = 256;

/// Cap on the per-endpoint inbound-stream notification queue
/// (`IncomingStream` items emitted on `StreamOpenInbound` IPC frames).
///
/// **Why bounded:** matches the daemon-side `MAX_IPC_STREAMS_PER_CLIENT`
/// (256, see. `veil_proto::budget`).  Pre-fix the SDK queue was
/// unbounded, so a malicious peer firing the maximum allowed inbound
/// opens against a bound endpoint that did not call `accept_stream`
/// could allocate 256 `VeilStream` objects (each with its own
/// data-channel mpsc + writer Arc + state) — bounded RAM, but a
/// non-trivial wedge on cheap hardware.  At cap, additional inbound
/// notifications are dropped client-side; daemon's own cap takes over
/// then reject future opens.
pub(crate) const INBOUND_STREAM_QUEUE_CAP: usize = 256;

/// Events that can be routed to an active `VeilStream`.
pub(crate) enum StreamEvent {
    Data(StreamDataBatch),
    Close,
}

/// Pack adjacent short wire fragments into the same pending event. Keep the
/// existing number of queue slots and the normal 2 KiB SDK frame's byte bound:
/// a small fragment must not spend an entire slot by itself. Larger legacy
/// frames retain their existing one-frame allocation. No reader-task await
/// or extra pending queue is introduced.
const STREAM_INGRESS_BATCH_BYTES: usize = 2 * 1024;
type BatchBytes = std::sync::Mutex<Option<Vec<u8>>>;

pub(crate) struct StreamDataBatch(Arc<BatchBytes>);

impl StreamDataBatch {
    fn new(data: Vec<u8>) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(data))))
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .unwrap_or_default()
    }
}

#[cfg(test)]
impl StreamEvent {
    pub(crate) fn data(data: Vec<u8>) -> Self {
        Self::Data(StreamDataBatch::new(data))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum StreamIngressError {
    Full,
    Closed,
}

pub(crate) struct StreamIngress {
    sender: mpsc::Sender<StreamEvent>,
    // Weak only: the bounded queue/consumer owns all pending payload bytes.
    // A consumer takes the Vec under the same short lock, so an append cannot
    // race its read or resurrect an already-consumed event.
    tail: Option<std::sync::Weak<BatchBytes>>,
}

impl StreamIngress {
    fn new(sender: mpsc::Sender<StreamEvent>) -> Self {
        Self { sender, tail: None }
    }

    fn push_data(&mut self, data: Vec<u8>) -> Result<(), StreamIngressError> {
        if data.is_empty() {
            return Ok(());
        }
        if self.sender.is_closed() {
            return Err(StreamIngressError::Closed);
        }
        let mut consumed = 0;
        if let Some(tail) = self.tail.as_ref().and_then(|tail| tail.upgrade()) {
            let mut slot = tail.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(bytes) = slot.as_mut() {
                consumed = data
                    .len()
                    .min(STREAM_INGRESS_BATCH_BYTES.saturating_sub(bytes.len()));
                bytes.extend_from_slice(&data[..consumed]);
                if consumed == data.len() {
                    return Ok(());
                }
            }
        }
        let remaining = data.len() - consumed;
        let bytes = if consumed == 0 && remaining >= STREAM_INGRESS_BATCH_BYTES {
            data
        } else {
            let mut bytes = Vec::with_capacity(remaining.max(STREAM_INGRESS_BATCH_BYTES));
            bytes.extend_from_slice(&data[consumed..]);
            bytes
        };
        let batch = StreamDataBatch::new(bytes);
        let tail = (remaining < STREAM_INGRESS_BATCH_BYTES).then(|| Arc::downgrade(&batch.0));
        match self.sender.try_send(StreamEvent::Data(batch)) {
            Ok(()) => {
                self.tail = tail;
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => Err(StreamIngressError::Full),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(StreamIngressError::Closed),
        }
    }

    fn try_send_close(self) {
        let _ = self.sender.try_send(StreamEvent::Close);
    }
}

/// Maximum pending bind/stream-open requests before new ones are rejected.
pub(crate) const MAX_PENDING_OPS: usize = 256;

/// audit cycle-6 (P3): hard cap on how long `open_stream` waits for the
/// daemon's `StreamOpenOk`/`StreamOpenErr` reply. A stream open may involve
/// remote routing / session setup, so this is more generous than
/// `DEFAULT_REQUEST_TIMEOUT` (matching `BIND_TIMEOUT_DEFAULT`'s philosophy).
/// Without it, a daemon that accepted the StreamOpen frame but never replies
/// (alive but wedged) left the caller awaiting forever.
pub(crate) const STREAM_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// followup: hard cap on how long [`VeilClient::bind`]
/// (and its named/flagged variants) waits for the daemon's
/// `AppBindOk` / `AppBindErr` reply before erroring out.
///
/// **Why bounded:** previously the bind await was unbounded — a bug in
/// the daemon (e.g. routing layer still initializing right after a
/// `systemctl restart veil`) could leave the client task wedged
/// forever with no observable error to systemd's watchdog. Reproduced
/// sporadically on testnet's node1 / node5 post-deploy:
/// banner printed (bind succeeded earlier) → first send hung > 6 min
/// → service shown as `active` indefinitely.
///
/// 30 s is comfortably longer than the daemon's typical readiness
/// window (~ a few hundred ms cold-start) and shorter than systemd's
/// default `WatchdogSec=` so a hard-failed bind triggers a normal
/// service restart cycle rather than systemd's last-resort kill-9.
pub(crate) const BIND_TIMEOUT_DEFAULT: std::time::Duration = std::time::Duration::from_secs(30);

impl DispatchTable {
    fn dispatch_event(&mut self, event: VeilEvent) {
        let closed = match &self.event_sink {
            Some(EventSink::Queue(tx)) => matches!(
                tx.try_send(event),
                Err(mpsc::error::TrySendError::Closed(_))
            ),
            Some(EventSink::Broadcast(tx)) => tx.send(event).is_err(),
            None => false,
        };
        if closed {
            self.event_sink = None;
        }
    }

    fn dispatch_datagram(
        &self,
        endpoint_id: u32,
        message: impl FnOnce() -> crate::handle::IncomingMessage,
    ) {
        let outcome = match self.endpoints.get(&endpoint_id) {
            Some(tx) => match tx.try_reserve() {
                Ok(permit) => {
                    permit.send(message());
                    0
                }
                Err(mpsc::error::TrySendError::Full(_)) => 1,
                Err(mpsc::error::TrySendError::Closed(_)) => 2,
            },
            None => 3,
        };
        self.receive_status.send_modify(|s| {
            s.arrived = s.arrived.saturating_add(1);
            let count = match outcome {
                0 => &mut s.enqueued,
                1 => &mut s.full,
                2 => &mut s.receiver_closed,
                _ => &mut s.endpoint_missing,
            };
            *count = count.saturating_add(1);
        });
    }

    pub(crate) fn ensure_receive_open(&self) -> Result<(), ClientError> {
        if self.receive_status.borrow().end_reason != 0 {
            Err(ClientError::ConnectionClosed)
        } else {
            Ok(())
        }
    }

    fn finish_receive(&mut self, reason: u8) {
        let status = self.receive_status.clone();
        status.send_modify(|s| s.end_reason = reason);
        // Retire every channel and pending RPC atomically, not just binds
        // and stream opens. Preserve the watch and its terminal snapshot.
        let mut retired = std::mem::replace(self, Self::new());
        self.receive_status = status;
        while let Some((_, (tx, _data_tx))) = retired.pending_stream_opens.pop_front() {
            let _ = tx.send(Err(ClientError::ConnectionClosed));
        }
        drop(retired);
    }

    pub(crate) fn new() -> Self {
        Self {
            endpoints: Default::default(),
            streams: Default::default(),
            inbound_streams: Default::default(),
            pending_binds: std::collections::VecDeque::new(),
            pending_stream_opens: std::collections::VecDeque::new(),
            pending_node_identity: std::collections::VecDeque::new(),
            pending_peers_list: std::collections::VecDeque::new(),
            pending_pnet_status: std::collections::VecDeque::new(),
            pending_pnet_admission_batches: std::collections::VecDeque::new(),
            pending_pnet_member_verifications: std::collections::VecDeque::new(),
            pending_local_preparation: std::collections::VecDeque::new(),
            pending_listen_transports: std::collections::VecDeque::new(),
            pending_attempt_hole_punch: std::collections::VecDeque::new(),
            pending_bootstrap_join: std::collections::VecDeque::new(),
            pending_create_invite: std::collections::VecDeque::new(),
            pending_mailbox_seal: std::collections::VecDeque::new(),
            pending_mailbox_open: std::collections::VecDeque::new(),
            pending_pair_source_create: std::collections::VecDeque::new(),
            pending_pair_source_hello: std::collections::VecDeque::new(),
            pending_pair_source_confirm: std::collections::VecDeque::new(),
            pending_pair_target_consume: std::collections::VecDeque::new(),
            pending_pair_target_cert: std::collections::VecDeque::new(),
            pending_pair_target_confirm: std::collections::VecDeque::new(),
            pending_mobile_status: std::collections::VecDeque::new(),
            pending_set_push_envelope: std::collections::VecDeque::new(),
            pending_set_wake_hmac_envelope: std::collections::VecDeque::new(),
            pending_register_onion_service: std::collections::VecDeque::new(),
            pending_register_rendezvous_publisher: std::collections::VecDeque::new(),
            pending_send_to_onion_service: std::collections::VecDeque::new(),
            pending_send_anonymous_direct: std::collections::VecDeque::new(),
            pending_send_authenticated_direct_with_reply: std::collections::VecDeque::new(),
            pending_mailbox_put: std::collections::VecDeque::new(),
            pending_mailbox_fetch: std::collections::VecDeque::new(),
            pending_mailbox_ack: std::collections::VecDeque::new(),
            pending_outbox_put: std::collections::VecDeque::new(),
            pending_outbox_find_missing: std::collections::VecDeque::new(),
            pending_outbox_ack: std::collections::VecDeque::new(),
            pending_lookup_replicas: std::collections::VecDeque::new(),
            pending_lookup_relay_key: std::collections::VecDeque::new(),
            event_sink: None,
            receive_status: watch::channel(ReceiveStatus::default()).0,
        }
    }
}

impl VeilClient {
    /// Connect to the veil node's IPC socket and perform the APP_HELLO
    /// handshake.
    ///
    /// # Backend discovery
    ///
    /// `socket_path` is treated as an *anchor*: if its parent directory
    /// contains `ipc.port` + `ipc.token` sidecars, the client connects via
    /// TCP-loopback with token authentication. Otherwise it falls back to
    /// the legacy Unix-socket flow (path is the actual socket file).
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Handshake`] if the node rejects the connection
    /// (e.g. protocol version mismatch or the node is shutting down).
    pub async fn connect(socket_path: impl AsRef<Path>) -> Result<Self, ClientError> {
        Self::connect_inner(socket_path.as_ref(), 0).await
    }

    /// Connect and request the local daemon's active private-network authority.
    /// Older or public daemons can still connect without returning a witness.
    pub async fn connect_with_pnet_authority(
        socket_path: impl AsRef<Path>,
    ) -> Result<Self, ClientError> {
        Self::connect_inner(
            socket_path.as_ref(),
            veil_proto::ipc::IPC_CAP_PNET_AUTHORITY
                | veil_proto::ipc::IPC_CAP_PNET_MEMBER_VERIFICATION,
        )
        .await
    }

    /// Connect for local P-Net reconciliation and request targeted session
    /// hints. Older daemons can connect and send the generic session event.
    pub async fn connect_for_pnet_status(
        socket_path: impl AsRef<Path>,
        request_authority: bool,
    ) -> Result<Self, ClientError> {
        let mut flags = veil_proto::ipc::IPC_CAP_PNET_SESSION_HINTS;
        if request_authority {
            flags |= veil_proto::ipc::IPC_CAP_PNET_AUTHORITY
                | veil_proto::ipc::IPC_CAP_PNET_MEMBER_VERIFICATION;
        }
        Self::connect_inner(socket_path.as_ref(), flags).await
    }

    pub fn pnet_authority(&self) -> Option<crate::PnetAuthority> {
        self.pnet_authority
    }

    async fn connect_inner(socket_path: &Path, extra_flags: u32) -> Result<Self, ClientError> {
        // hello-handshake timeout. Without this, a daemon
        // that accepted the connection but failed to register a Hello
        // handler (e.g. silent IPC server bind-failure path) leaves the
        // client read-blocked forever. 5 s is generous enough for any
        // legitimate slow start (cold daemon, page faults) while turning
        // a hung daemon into a clean diagnosable error.
        const HELLO_TIMEOUT_SECS: u64 = 5;
        let timeout = std::time::Duration::from_secs(HELLO_TIMEOUT_SECS);

        let mut stream = tokio::time::timeout(timeout, connect_ipc_any(socket_path))
            .await
            .map_err(|_| {
                ClientError::Protocol(format!(
                    "IPC connect timed out after {HELLO_TIMEOUT_SECS}s — daemon not listening?",
                ))
            })??;

        // ── Send APP_HELLO ────────────────────────────────────────────────
        let hello = AppIpcHelloPayload {
            version: IPC_PROTOCOL_VERSION,
            flags: veilcore::proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT
                | veilcore::proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK
                | veilcore::proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD
                | veilcore::proto::ipc::IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE
                | veilcore::proto::ipc::IPC_CAP_LOCAL_LOSSY_WORK
                | veilcore::proto::ipc::IPC_CAP_LOCAL_DATAGRAM_PREPARATION
                | veil_proto::ipc::IPC_CAP_PNET_ADMISSION_BATCH
                | (if cfg!(windows) {
                    veil_proto::ipc::IPC_CAP_STREAM_WRITE_WINDOW
                } else {
                    0
                })
                | extra_flags,
        };
        tokio::time::timeout(
            timeout,
            write_frame_raw(
                &mut stream,
                FrameFamily::LocalApp as u8,
                LocalAppMsg::AppHello as u16,
                &hello.encode(),
            ),
        )
        .await
        .map_err(|_| {
            ClientError::Protocol(format!(
                "IPC AppHello write timed out after {HELLO_TIMEOUT_SECS}s",
            ))
        })??;

        // ── Read APP_HELLO_OK / APP_HELLO_ERR ────────────────────────────
        let (hdr, body) = tokio::time::timeout(timeout, read_frame_raw(&mut stream))
            .await
            .map_err(|_| {
                ClientError::Protocol(format!(
                    "IPC AppHelloOk read timed out after {HELLO_TIMEOUT_SECS}s — daemon \
                 accepted connection but did not respond; check daemon `ipc.run.exit_err` log",
                ))
            })??;
        if hdr.msg_type == LocalAppMsg::AppHelloErr as u16 {
            use veilcore::proto::AppIpcHelloErrPayload;
            let err = AppIpcHelloErrPayload::decode(&body)
                .map_err(|e| ClientError::Protocol(e.to_string()))?;
            return Err(ClientError::Handshake {
                code: err.error_code,
                detail: String::from_utf8_lossy(&err.detail).into_owned(),
            });
        }
        if hdr.msg_type != LocalAppMsg::AppHelloOk as u16 {
            return Err(ClientError::Protocol(format!(
                "expected APP_HELLO_OK, got msg_type={}",
                hdr.msg_type
            )));
        }
        let ok = AppIpcHelloOkPayload::decode(&body)
            .map_err(|e| ClientError::Protocol(e.to_string()))?;
        let pnet_authority = if extra_flags & veil_proto::ipc::IPC_CAP_PNET_AUTHORITY != 0
            && hdr.flags & veil_proto::ipc::IPC_HELLO_OK_PNET_AUTHORITY != 0
        {
            let authority = body
                .get(
                    AppIpcHelloOkPayload::WIRE_SIZE
                        ..AppIpcHelloOkPayload::WIRE_SIZE + crate::PnetAuthority::WIRE_SIZE,
                )
                .and_then(crate::PnetAuthority::decode)
                .ok_or_else(|| ClientError::Protocol("invalid P-Net authority trailer".into()))?;
            Some(authority)
        } else {
            None
        };

        // ── Split socket ─────────────────────────────────────────────────
        let (rh, wh) = stream.into_split();
        let (frame_tx, frame_rx) = mpsc::channel::<IpcWriterFrame>(FRAME_TX_CAPACITY);
        let writer_task_handle = tokio::spawn(run_writer_task(wh, frame_rx));
        let writer = SharedWriter::new(frame_tx)
            .with_stream_credit_window(veil_proto::ipc::negotiated_stream_write_window(
                hello.flags,
                hdr.flags,
                &body,
            ))
            .with_local_source_feedback(
                hdr.flags & veilcore::proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_FEEDBACK != 0,
            )
            .with_local_source_recovery_probe(
                hdr.flags & veilcore::proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_RECOVERY_PROBE != 0,
            )
            .with_local_source_growth_hold(
                hdr.flags & veilcore::proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_GROWTH_HOLD != 0,
            )
            .with_local_lossy_work(
                hdr.flags & veilcore::proto::ipc::IPC_HELLO_OK_LOCAL_LOSSY_WORK != 0,
            )
            .with_local_datagram_preparation(
                hdr.flags & veilcore::proto::ipc::IPC_HELLO_OK_LOCAL_DATAGRAM_PREPARATION != 0,
            );
        let dispatch = Arc::new(Mutex::new(DispatchTable::new()));

        // ── Spawn reader task ────────────────────────────────────────────
        // Pass the writer into reader_task so it can construct `VeilStream`s
        // on inbound-stream notifications (Phase 6.51).
        let dispatch_clone = Arc::clone(&dispatch);
        let writer_clone = writer.clone();
        let (pnet_status_reader, reader_lifetime) =
            (extra_flags & veil_proto::ipc::IPC_CAP_PNET_SESSION_HINTS != 0)
                .then(|| watch::channel(()))
                .unzip();
        let (reader_stop, stop_rx) = tokio::sync::oneshot::channel();
        let reader_task_handle = tokio::spawn(async move {
            let _reader_lifetime = reader_lifetime;
            let reason = reader_task(rh, dispatch_clone, writer_clone, stop_rx).await;
            if reason != 5 {
                writer_task_handle.abort();
                let _ = writer_task_handle.await;
            }
        });

        Ok(Self {
            writer,
            dispatch,
            client_token: ok.client_token,
            pnet_admission_batch: hdr.flags & veil_proto::ipc::IPC_HELLO_OK_PNET_ADMISSION_BATCH
                != 0,
            pnet_member_verification: pnet_authority.is_some()
                && extra_flags & veil_proto::ipc::IPC_CAP_PNET_MEMBER_VERIFICATION != 0
                && hdr.flags & veil_proto::ipc::IPC_HELLO_OK_PNET_MEMBER_VERIFICATION != 0,
            pnet_authority,
            pnet_status_reader,
            reader_task: Some(reader_task_handle),
            reader_stop: Some(reader_stop),
        })
    }

    /// Wait for either half of the local IPC connection to stop.
    ///
    /// This also works when split application handles keep their dispatch
    /// channels alive. Cancelling the wait leaves the connection in place.
    pub async fn wait_disconnected(&mut self) {
        if let Some(reader) = self.reader_task.as_mut() {
            tokio::select! {
                _ = reader => self.reader_task = None,
                _ = self.writer.tx.closed() => {},
            }
        }
    }

    /// Return a future that completes when either half of a P-Net status
    /// connection stops. It can run alongside borrowed admission requests.
    /// Available on clients opened with [`Self::connect_for_pnet_status`].
    pub fn pnet_status_disconnected(&self) -> Option<impl std::future::Future<Output = ()> + '_> {
        let reader = self.pnet_status_reader.as_ref()?;
        Some(async move {
            tokio::select! {
                _ = reader.closed() => {},
                _ = self.writer.tx.closed() => {},
            }
        })
    }

    /// Whether either half of the local IPC connection has stopped.
    pub fn is_disconnected(&self) -> bool {
        self.reader_task
            .as_ref()
            .is_none_or(|reader| reader.is_finished())
            || self.writer.tx.is_closed()
            || self
                .pnet_status_reader
                .as_ref()
                .is_some_and(watch::Sender::is_closed)
    }

    /// Bind a local application endpoint and return an [`AppHandle`].
    ///
    /// Bind an endpoint in **ephemeral** mode (default for most applications).
    ///
    /// The node mixes the per-connection `client_token` into `app_id` derivation
    /// so multiple processes using the same `(namespace, name, endpoint_id)` each
    /// receive a distinct address. The address is only valid for the lifetime of
    /// this connection; reconnecting produces a new `app_id`.
    ///
    /// Use [`bind_named`](Self::bind_named) for well-known services that need a
    /// stable, persistent address across restarts.
    pub async fn bind(
        &self,
        namespace: &str,
        name: &str,
        endpoint_id: u32,
    ) -> Result<AppHandle, ClientError> {
        self.bind_with_flags(namespace, name, endpoint_id, ipc_bind_flags::EPHEMERAL)
            .await
    }

    /// Bind an endpoint in **named** mode.
    ///
    /// `app_id = BLAKE3(node_id || namespace || name)` — deterministic and stable
    /// across reconnects. Only one client on a node can hold a given
    /// `(namespace, name, endpoint_id)` at a time; a second attempt returns
    /// `ClientError::Bind` with error code `ipc_bind_err::ALREADY_BOUND`.
    ///
    /// Use this for background services that expose a well-known address.
    /// For apps that may run as multiple instances, prefer [`bind`](Self::bind).
    pub async fn bind_named(
        &self,
        namespace: &str,
        name: &str,
        endpoint_id: u32,
    ) -> Result<AppHandle, ClientError> {
        self.bind_with_flags(namespace, name, endpoint_id, 0).await
    }

    /// Bind a stable secret capability alias whose app id is independent of
    /// this node's sovereign identity. [name] must carry high entropy.
    pub async fn bind_capability(
        &self,
        namespace: &str,
        name: &str,
        endpoint_id: u32,
    ) -> Result<AppHandle, ClientError> {
        self.bind_with_flags(namespace, name, endpoint_id, ipc_bind_flags::CAPABILITY)
            .await
    }

    /// Bind a well-known persistent endpoint under this node's DEVICE id
    /// instead of the sovereign identity it publishes.
    ///
    /// For a node with no sovereign document the two ids are the same value
    /// and this is [`Self::bind_named`] by another name. For one that HAS
    /// adopted a document it is the only way to be addressable by a sibling
    /// device: an identity is shared by every device of one person, so a frame
    /// meant for one of them cannot be addressed to it.
    ///
    /// Bind this BESIDE the identity endpoint, not instead of it — a contact
    /// still holds the identity address and nothing about that path changes.
    pub async fn bind_device_scoped(
        &self,
        namespace: &str,
        name: &str,
        endpoint_id: u32,
    ) -> Result<AppHandle, ClientError> {
        self.bind_with_flags(namespace, name, endpoint_id, ipc_bind_flags::DEVICE_SCOPED)
            .await
    }

    async fn bind_with_flags(
        &self,
        namespace: &str,
        name: &str,
        endpoint_id: u32,
        flags: u16,
    ) -> Result<AppHandle, ClientError> {
        let bind = AppBindPayload {
            endpoint_id,
            flags,
            namespace: namespace.as_bytes().to_vec(),
            name: name.as_bytes().to_vec(),
        };

        // Register BOTH the endpoint channel AND the bind-response
        // oneshot BEFORE writing APP_BIND. A fast local-IPC daemon can
        // deliver APP_BIND_OK before the reader task could route it to
        // a not-yet-registered waiter, leaving the bind call to time
        // out. Single atomic critical section over both dispatch-table
        // mutations closes the race.
        let (tx, rx) = mpsc::channel(ENDPOINT_QUEUE_CAP);
        // Inbound-stream notification channel (Phase 6.51).  Bounded to
        // `INBOUND_STREAM_QUEUE_CAP` (= daemon's `MAX_IPC_STREAMS_PER_CLIENT`)
        // so a malicious peer firing the maximum-allowed inbound opens against
        // an endpoint that never `accept_stream`s does not pin unbounded SDK
        // memory.  Audit batch 2026-05-23.
        let (inbound_streams_tx, inbound_streams_rx) =
            mpsc::channel::<crate::handle::IncomingStream>(INBOUND_STREAM_QUEUE_CAP);
        use tokio::sync::oneshot;
        let (bind_tx, bind_rx) = oneshot::channel::<Result<AppBindOkPayload, ClientError>>();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_binds);
            if d.pending_binds.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(
                    "too many pending bind requests".into(),
                ));
            }
            // Audit L-19: the dispatch tables route inbound AppDeliver /
            // StreamOpenInbound on `endpoint_id` alone, but the daemon keys
            // endpoints on (app_id, endpoint_id). Two binds on this connection
            // with the SAME endpoint_id (different app_ids) both succeed on the
            // daemon, but the second `insert` here would silently overwrite the
            // first's delivery channel → the first endpoint stops receiving with
            // no error. Reject the colliding bind loudly instead (endpoint_id
            // must be unique per connection — the SDK's local routing key).
            if d.endpoints.contains_key(&endpoint_id) {
                return Err(ClientError::Protocol(format!(
                    "endpoint_id {endpoint_id} is already bound on this connection"
                )));
            }
            d.endpoints.insert(endpoint_id, tx);
            // Per-endpoint inbound-stream queue keyed by endpoint_id
            // (matches StreamOpenInboundPayload routing fields).
            d.inbound_streams.insert(endpoint_id, inbound_streams_tx);
            d.pending_binds.push_back((request_id, bind_tx));
        }

        // Send APP_BIND. If the write fails, clean up both dispatch-table
        // entries we just registered — otherwise stale endpoint mapping +
        // dangling oneshot stay in the table.
        if let Err(e) = self
            .writer
            .write_request_frame(LocalAppMsg::AppBind as u16, request_id, &bind.encode())
            .await
        {
            let mut d = self.dispatch.lock().await;
            d.endpoints.remove(&endpoint_id);
            d.inbound_streams.remove(&endpoint_id); // audit L-18
            let _ = d.pending_binds.pop_back();
            return Err(e);
        }

        // Bound the bind await — an unbounded one wedges the client
        // task if the daemon never sends AppBindOk (e.g. routing layer
        // still initializing after a fresh `systemctl restart veil`).
        // Hard timeout surfaces this as a recoverable error so callers
        // can retry / rely on `systemd Restart=`.
        let result = match tokio::time::timeout(BIND_TIMEOUT_DEFAULT, bind_rx).await {
            Ok(Ok(Ok(ok))) => ok,
            Ok(Ok(Err(e))) => {
                // Clean up stale endpoint on protocol-level error.
                {
                    let mut d = self.dispatch.lock().await;
                    d.endpoints.remove(&endpoint_id);
                    d.inbound_streams.remove(&endpoint_id); // audit L-18
                }
                return Err(e);
            }
            Ok(Err(_recv)) => {
                // oneshot dropped — daemon close OR reader task exited.
                {
                    let mut d = self.dispatch.lock().await;
                    d.endpoints.remove(&endpoint_id);
                    d.inbound_streams.remove(&endpoint_id); // audit L-18
                }
                return Err(ClientError::ConnectionClosed);
            }
            Err(_elapsed) => {
                // Prune abandoned entries (this caller's `tx` is closed
                // because `rx` was dropped on timeout). The pop_front from
                // the legacy code popped a blind FIFO head, which could
                // remove the wrong tx if multiple binds raced; `prune_closed`
                // picks exactly the closed entries — i.e. ours + any other
                // abandoned ones. Dispatcher-side `pop_next_open` also
                // skips closed entries, so this is defence in depth.
                let mut d = self.dispatch.lock().await;
                prune_closed(&mut d.pending_binds);
                d.endpoints.remove(&endpoint_id);
                d.inbound_streams.remove(&endpoint_id); // audit L-18
                return Err(ClientError::Protocol(format!(
                    "bind timeout — daemon did not reply within {}s",
                    BIND_TIMEOUT_DEFAULT.as_secs(),
                )));
            }
        };

        Ok(AppHandle::new(
            result.app_id,
            result.endpoint_id,
            self.writer.clone(),
            Arc::clone(&self.dispatch),
            rx,
            inbound_streams_rx,
        ))
    }

    /// Tell the daemon what mobile-lifecycle tier this app is in.
    ///
    /// Daemon scales keepalive cadence so sessions survive OS-level Doze /
    /// iOS background-task suspension. Fire-and-forget: no reply frame.
    pub async fn set_mobile_background_mode(
        &self,
        mode: veilcore::proto::MobileBackgroundMode,
    ) -> Result<(), ClientError> {
        let payload = veilcore::proto::SetMobileBackgroundModePayload { mode };
        self.writer
            .write_frame(
                LocalAppMsg::SetMobileBackgroundMode as u16,
                &payload.encode(),
            )
            .await
    }

    /// Register a sealed FCM/APNs push-token envelope on a rendezvous-publisher
    /// entry. The envelope must be already
    /// sealed via `veil_anonymity::push_envelope::seal_push_envelope`
    /// before passing here — the daemon never sees the underlying token.
    /// Empty `envelope` clears the registration.
    ///
    /// Returns `SetPushEnvelopeStatus`: OK / NoMatchingRendezvous / EnvelopeTooLarge.
    pub async fn set_push_envelope(
        &self,
        rendezvous_node_id: [u8; 32],
        auth_cookie: [u8; 16],
        envelope: Vec<u8>,
    ) -> Result<veilcore::proto::SetPushEnvelopeStatus, ClientError> {
        if envelope.len() > veilcore::proto::MAX_PUSH_ENVELOPE_BYTES {
            return Ok(veilcore::proto::SetPushEnvelopeStatus::EnvelopeTooLarge);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_set_push_envelope);
            if d.pending_set_push_envelope.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "set_push_envelope queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_set_push_envelope.push_back((request_id, tx));
        }
        let payload = veilcore::proto::SetPushEnvelopePayload {
            rendezvous_node_id,
            auth_cookie,
            envelope,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::SetPushEnvelope as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for SetPushEnvelopeOk".into(),
            )),
        }
    }

    /// Update the sealed wake-HMAC envelope on a rendezvous-publisher
    /// entry (Epic 489.10 slice 4.3.4 — analog to
    /// [`Self::set_push_envelope`]).  Empty `envelope` clears the
    /// registration (HMAC opt-out fallback).
    ///
    /// Returns `SetWakeHmacEnvelopeStatus`: OK / NoMatchingRendezvous /
    /// EnvelopeTooLarge.
    pub async fn set_wake_hmac_envelope(
        &self,
        rendezvous_node_id: [u8; 32],
        auth_cookie: [u8; 16],
        envelope: Vec<u8>,
    ) -> Result<veilcore::proto::SetWakeHmacEnvelopeStatus, ClientError> {
        if envelope.len() > veilcore::proto::MAX_WAKE_HMAC_ENVELOPE_BYTES {
            return Ok(veilcore::proto::SetWakeHmacEnvelopeStatus::EnvelopeTooLarge);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_set_wake_hmac_envelope);
            if d.pending_set_wake_hmac_envelope.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "set_wake_hmac_envelope queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_set_wake_hmac_envelope.push_back((request_id, tx));
        }
        let payload = veilcore::proto::SetWakeHmacEnvelopePayload {
            rendezvous_node_id,
            auth_cookie,
            envelope,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::SetWakeHmacEnvelope as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for SetWakeHmacEnvelopeOk".into(),
            )),
        }
    }

    /// Register this node as a LOCATION-anonymous (onion) service: the daemon
    /// picks relays, builds an onion circuit to a rendezvous relay (so it never
    /// learns this node's location), and publishes the ad so clients can reach
    /// this node by its identity. `hop_count` is clamped to ≥ 2 by the daemon.
    /// `Ok(())` once the daemon accepts; a non-zero daemon status maps to an
    /// error (e.g. no relays available yet — retry later).
    pub async fn register_onion_service(&self, hop_count: u32) -> Result<(), ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_register_onion_service);
            if d.pending_register_onion_service.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "register_onion_service queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_register_onion_service.push_back((request_id, tx));
        }
        let payload = veilcore::proto::RegisterOnionServicePayload { hop_count };
        self.writer
            .write_request_frame(
                LocalAppMsg::RegisterOnionService as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(ClientError::Protocol(format!(
                "register_onion_service rejected by daemon (status {code})"
            ))),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for RegisterOnionServiceResult".into(),
            )),
        }
    }

    /// Register a PLAIN rendezvous-publisher entry (mailbox-by-discovery): the
    /// daemon's maintenance tick signs + publishes a v5 `RendezvousAd` under
    /// THIS node's real id at `rendezvous_node_id`'s rendezvous slot, advertising
    /// the relay's KEM key (`relay_kem_algo` / `relay_kem_pk`, `algo = 0`
    /// X25519) so a sender resolving the ad can anonymously deposit a mailbox
    /// PUT at the relay. Replaces any existing entry with the same
    /// `(rendezvous_node_id, auth_cookie)`. Pass an empty `relay_kem_pk` to
    /// advertise no key. `Ok(())` once the daemon records the entry.
    ///
    /// `relay_kem_valid_until_unix` is what [`Self::lookup_relay_x25519`]
    /// returned beside the key: the daemon clips the ad's own validity to it,
    /// so a key resolved shortly before its expiry is not advertised for the
    /// month afterwards (report17 V17-M1). `0` means "not known", and the ad
    /// then runs on its own window alone.
    pub async fn register_rendezvous_publisher(
        &self,
        rendezvous_node_id: [u8; 32],
        auth_cookie: [u8; 16],
        validity_window_secs: u64,
        relay_kem_algo: u8,
        relay_kem_pk: Vec<u8>,
        relay_kem_valid_until_unix: u64,
    ) -> Result<(), ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_register_rendezvous_publisher);
            if d.pending_register_rendezvous_publisher.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "register_rendezvous_publisher queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_register_rendezvous_publisher
                .push_back((request_id, tx));
        }
        let payload = veilcore::proto::RegisterRendezvousPublisherPayload {
            rendezvous_node_id,
            auth_cookie,
            validity_window_secs,
            relay_kem_algo,
            relay_kem_pk,
            relay_kem_valid_until_unix,
        };
        // Encoded BEFORE the frame is written, and its refusal is the caller's
        // answer: an oversized key used to be learned about from the daemon,
        // as a late typed error, after this side had already queued a pending
        // op for a request it could not send correctly.
        let body = payload
            .encode()
            .map_err(|e| ClientError::Protocol(format!("register_rendezvous_publisher: {e}")))?;
        self.writer
            .write_request_frame(
                LocalAppMsg::RegisterRendezvousPublisher as u16,
                request_id,
                &body,
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(ClientError::Protocol(format!(
                "register_rendezvous_publisher rejected by daemon (status {code})"
            ))),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for RegisterRendezvousPublisherResult".into(),
            )),
        }
    }

    /// Send `data` to a LOCATION-anonymous (onion) service addressed by its
    /// Ed25519 IDENTITY key (a `.onion`-like handle), NOT its node_id. The daemon
    /// resolves the service's unlinkable per-period blinded descriptor, decrypts
    /// it (we know the identity), and routes the message over an onion circuit.
    /// `hop_count` is clamped to ≥ 2 by the daemon. `Ok(())` once the daemon hands
    /// the cell to the first hop (fire-and-forget — NOT delivery-confirmed); a
    /// non-zero status maps to an error (e.g. no resolvable descriptor — the
    /// service is offline or hasn't published).
    pub async fn send_to_onion_service(
        &self,
        service_identity_vk: [u8; 32],
        target_app_id: [u8; 32],
        target_endpoint_id: u32,
        hop_count: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_send_to_onion_service);
            if d.pending_send_to_onion_service.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "send_to_onion_service queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_send_to_onion_service.push_back((request_id, tx));
        }
        let payload = veilcore::proto::SendToOnionServicePayload {
            service_identity_vk,
            target_app_id,
            target_endpoint_id,
            hop_count,
            anonymous: false,
            src_app_id: [0u8; 32],
            data: data.to_vec(),
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::SendToOnionService as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(ClientError::Protocol(format!(
                "send_to_onion_service rejected by daemon (status {code})"
            ))),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for SendToOnionServiceResult".into(),
            )),
        }
    }

    /// Like [`Self::send_to_onion_service`] but UNAUTHENTICATED: the service
    /// receives `src_node_id = [0; 32]` and never learns who sent the message —
    /// combined with the unlinkable descriptor resolution, neither the relays, the
    /// rendezvous relay, nor the service learn the sender's location or identity.
    /// `src_app_id` rides inside the sealed payload for the service's app-level
    /// routing only (no node identity). No sovereign identity is required.
    pub async fn send_to_onion_service_anonymous(
        &self,
        service_identity_vk: [u8; 32],
        target_app_id: [u8; 32],
        target_endpoint_id: u32,
        src_app_id: [u8; 32],
        hop_count: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_send_to_onion_service);
            if d.pending_send_to_onion_service.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "send_to_onion_service queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_send_to_onion_service.push_back((request_id, tx));
        }
        let payload = veilcore::proto::SendToOnionServicePayload {
            service_identity_vk,
            target_app_id,
            target_endpoint_id,
            hop_count,
            anonymous: true,
            src_app_id,
            data: data.to_vec(),
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::SendToOnionService as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(ClientError::Protocol(format!(
                "send_to_onion_service_anonymous rejected by daemon (status {code})"
            ))),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for SendToOnionServiceResult".into(),
            )),
        }
    }

    /// DIRECT (non-rendezvous) sender-anonymous send to a KNOWN peer addressed by
    /// its `(target_node_id, target_x25519_pk)`. The source-routed onion hides our
    /// location from every relay; the receiver sees `src_node_id = [0;32]` (never
    /// learns who sent it). For reaching a peer whose transport node_id +
    /// anonymity x25519 you already know — NOT a location-anonymous service (use
    /// [`Self::send_to_onion_service`] for those). `hop_count` is clamped to ≥ 1 by
    /// the daemon. Fire-and-forget (no end-to-end ack).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_anonymous_direct(
        &self,
        target_node_id: [u8; 32],
        target_x25519_pk: [u8; 32],
        target_app_id: [u8; 32],
        target_endpoint_id: u32,
        src_app_id: [u8; 32],
        hop_count: u32,
        data: &[u8],
    ) -> Result<(), ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_send_anonymous_direct);
            if d.pending_send_anonymous_direct.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "send_anonymous_direct queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_send_anonymous_direct.push_back((request_id, tx));
        }
        let payload = veilcore::proto::SendAnonymousDirectPayload {
            target_node_id,
            target_x25519_pk,
            target_app_id,
            src_app_id,
            target_endpoint_id,
            hop_count,
            data: data.to_vec(),
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::SendAnonymousDirect as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(10), rx).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(code)) => Err(ClientError::Protocol(format!(
                "send_anonymous_direct rejected by daemon (status {code})"
            ))),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for SendAnonymousDirectResult".into(),
            )),
        }
    }

    /// Deposit an encrypted blob in the daemon's mailbox for an offline
    /// receiver. No `auth_cookie`
    /// required — anyone can put; the per-receiver quota and rate
    /// limit at the mailbox layer gate this call.
    ///
    /// `push_envelope` (optional, P3) is the sealed FCM/APNs token
    /// the sender obtained from receiver's `RendezvousAd` in DHT.
    /// When supplied and storage returns `Stored`, the relay fires a
    /// wake-push to the receiver after this call returns. Pass
    /// `None` (or empty) when the receiver doesn't register push
    /// (e.g. desktop client — relay only stores).
    ///
    /// Returns the put outcome (Stored / Duplicate / quota / rate-
    /// limited / not-mailbox-relay). `evicted` is the count of older
    /// blobs the relay had to evict to fit (only nonzero on
    /// `Stored` when the global quota was the binding constraint).
    #[allow(clippy::too_many_arguments)]
    pub async fn mailbox_put(
        &self,
        receiver_id: [u8; 32],
        content_id: [u8; 32],
        sender_id: [u8; 32],
        blob: Vec<u8>,
        push_envelope: Option<Vec<u8>>,
        // optional receiver-signed mailbox
        // capability token, typically obtained from
        // [`Self::lookup_rendezvous_replicas`] which surfaces it on
        // [`veil_ipc::ResolvedReplica::capability_token`]. Pass
        // `None` for relays running with the default
        // `require_capability_token = false` (legacy permissive mode).
        capability_token: Option<Vec<u8>>,
        // Epic 489.10 slice 4.3.4 follow-up — sealed wake-HMAC envelope
        // copy-paste'd from the receiver's RendezvousAd `wake_hmac_envelope`
        // field.  Forwarded to the relay so it can mint a receiver-
        // verifiable HMAC tag when dispatching the wake push.  `None`
        // = sender did not propagate (legacy, or receiver did not
        // register for HMAC); relay falls back to unauthenticated wake.
        wake_hmac_envelope: Option<Vec<u8>>,
    ) -> Result<MailboxPutReply, ClientError> {
        if blob.len() > veilcore::proto::MAX_MAILBOX_BLOB_BYTES {
            return Ok(MailboxPutReply {
                status: veilcore::proto::MailboxPutStatus::QuotaGlobalExceeded,
                evicted: 0,
            });
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mailbox_put);
            if d.pending_mailbox_put.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mailbox_put queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mailbox_put.push_back((request_id, tx));
        }
        let payload = veilcore::proto::MailboxPutPayload {
            receiver_id,
            content_id,
            sender_id,
            blob,
            push_envelope,
            capability_token,
            wake_hmac_envelope,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::MailboxPut as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for MailboxPutOk".into(),
            )),
        }
    }

    /// Fetch all blobs currently pending for `receiver_id`. `auth_cookie`
    /// must match one of the receiver's registered rendezvous-publisher
    /// entries; mismatch returns an empty list (cookie is not a probing
    /// oracle). Caller must call [`Self::mailbox_ack`] for each blob
    /// after end-to-end receipt confirmation.
    pub async fn mailbox_fetch(
        &self,
        receiver_id: [u8; 32],
        auth_cookie: [u8; 16],
    ) -> Result<Vec<MailboxBlobInfo>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mailbox_fetch);
            if d.pending_mailbox_fetch.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mailbox_fetch queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mailbox_fetch.push_back((request_id, tx));
        }
        let payload = veilcore::proto::MailboxFetchPayload {
            receiver_id,
            auth_cookie,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::MailboxFetch as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(blobs)) => Ok(blobs),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for MailboxFetchResp".into(),
            )),
        }
    }

    /// Acknowledge end-to-end receipt of a blob. Daemon deletes the
    /// blob and frees its quota slice. `auth_cookie` is verified the same way
    /// as [`Self::mailbox_fetch`].
    ///
    /// `true` means the row was removed by THIS call. `false` does not mean
    /// "already done": the daemon answers it for a repeat ack, for a cookie
    /// that does not verify, for a content id it has no row for, and when the
    /// caller is past its ack rate — deliberately indistinguishable, so the
    /// answer is not a probe for what a mailbox holds. This doc used to name
    /// only the first of those, and a caller that reads `false` as "nothing
    /// left to do" stops asking about rows that are still there.
    ///
    /// So: treat `false` as "not confirmed", not as "confirmed already". The
    /// next fetch is what says whether the blob is really gone.
    pub async fn mailbox_ack(
        &self,
        receiver_id: [u8; 32],
        content_id: [u8; 32],
        auth_cookie: [u8; 16],
    ) -> Result<bool, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mailbox_ack);
            if d.pending_mailbox_ack.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mailbox_ack queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mailbox_ack.push_back((request_id, tx));
        }
        let payload = veilcore::proto::MailboxAckPayload {
            receiver_id,
            content_id,
            auth_cookie,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::MailboxAck as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(removed)) => Ok(removed),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for MailboxAckOk".into(),
            )),
        }
    }

    /// Record a freshly-sent message in the daemon's sender-side
    /// outbox for later peer-sync retransmission.
    /// Returns `true` if stored, `false` if no outbox configured.
    pub async fn outbox_put(
        &self,
        receiver_id: [u8; 32],
        content_id: [u8; 32],
        blob: Vec<u8>,
    ) -> Result<bool, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_outbox_put);
            if d.pending_outbox_put.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "outbox_put queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_outbox_put.push_back((request_id, tx));
        }
        let payload = veilcore::proto::OutboxPutPayload {
            receiver_id,
            content_id,
            blob,
        };
        self.writer
            .write_request_frame(LocalAppMsg::OutboxPut as u16, request_id, &payload.encode())
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(stored)) => Ok(stored),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for OutboxPutOk".into(),
            )),
        }
    }

    /// Find pending outbox entries for `receiver_id` deposited
    /// at-or-after `since` and not present in `bloom_bytes` (encoded
    /// `BloomFilter`). Used when the receiver shipped its received-
    /// content_id Bloom in a peer-sync request: app feeds the bloom
    /// here, gets back the missing entries, and retransmits them
    /// directly.
    pub async fn outbox_find_missing(
        &self,
        receiver_id: [u8; 32],
        since: u64,
        bloom: Vec<u8>,
    ) -> Result<Vec<OutboxEntryInfo>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_outbox_find_missing);
            if d.pending_outbox_find_missing.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "outbox_find_missing queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_outbox_find_missing.push_back((request_id, tx));
        }
        let payload = veilcore::proto::OutboxFindMissingPayload {
            receiver_id,
            since,
            bloom,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::OutboxFindMissing as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(entries)) => Ok(entries),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for OutboxFindMissingResp".into(),
            )),
        }
    }

    /// Drop an outbox entry after end-to-end direct ack from the
    /// receiver. Idempotent. Returns `true` if removed, `false` if
    /// not present.
    pub async fn outbox_ack(
        &self,
        receiver_id: [u8; 32],
        content_id: [u8; 32],
    ) -> Result<bool, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_outbox_ack);
            if d.pending_outbox_ack.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "outbox_ack queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_outbox_ack.push_back((request_id, tx));
        }
        let payload = veilcore::proto::OutboxAckPayload {
            receiver_id,
            content_id,
        };
        self.writer
            .write_request_frame(LocalAppMsg::OutboxAck as u16, request_id, &payload.encode())
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(removed)) => Ok(removed),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for OutboxAckOk".into(),
            )),
        }
    }

    /// Look up candidate mailbox-relays for `receiver_id` (
    /// T1.4 P5c —). Daemon resolves receiver's
    /// RendezvousAd from local DHT cache, verifies signature +
    /// freshness, returns up to `max_replicas` candidates the sender
    /// can fan-out mailbox puts to.
    ///
    /// `max_replicas == 0` means "all up to the daemon's cap"
    /// (currently `MAX_RENDEZVOUS_REPLICAS = 8`, though single-key
    /// publication today returns at most 1).
    ///
    /// Empty `Vec` ≠ permanent error — DHT cache may not yet have
    /// the receiver's ad. Caller can retry after a direct-delivery
    /// probe (which populates cache as a side effect).
    pub async fn lookup_rendezvous_replicas(
        &self,
        receiver_id: [u8; 32],
        max_replicas: u8,
    ) -> Result<Vec<RendezvousReplicaInfo>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_lookup_replicas);
            if d.pending_lookup_replicas.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "lookup_rendezvous_replicas queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_lookup_replicas.push_back((request_id, tx));
        }
        let payload = veilcore::proto::LookupRendezvousReplicasPayload {
            receiver_id,
            max_replicas,
        };
        self.writer
            .write_request_frame(
                LocalAppMsg::LookupRendezvousReplicas as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(DHT_RESOLVE_REQUEST_TIMEOUT, rx).await {
            Ok(Ok(entries)) => Ok(entries),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for LookupRendezvousReplicasResp".into(),
            )),
        }
    }

    /// Resolve a node's relay X25519 KEM public key by `node_id` over the DHT.
    ///
    /// The daemon fetches + verifies the node's signed `RelayKeyRecord` against
    /// its `IdentityDocument`. Returns `Ok(Some(pk))` with the verified 32-byte
    /// key AND the moment it stops being that relay's, or `Ok(None)` if
    /// unresolved (DHT miss / no record / verification failed —
    /// indistinguishable by design). Lets a receiver advertise an always-on
    /// third-party relay as its mailbox host knowing only its node_id.
    ///
    /// The stamp comes back because the ad built from this key may be valid
    /// for thirty days while the key is not: pass it to
    /// [`Self::register_rendezvous_publisher`] so the ad is clipped to it
    /// (report17 V17-M1). A daemon that predates the stamp reports `0`.
    pub async fn lookup_relay_x25519(
        &self,
        node_id: [u8; 32],
    ) -> Result<Option<([u8; 32], u64)>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_lookup_relay_key);
            if d.pending_lookup_relay_key.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "lookup_relay_x25519 queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_lookup_relay_key.push_back((request_id, tx));
        }
        let payload = veilcore::proto::LookupRelayKeyPayload { node_id };
        self.writer
            .write_request_frame(
                LocalAppMsg::LookupRelayKey as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        match tokio::time::timeout(std::time::Duration::from_secs(5), rx).await {
            Ok(Ok(pk)) => Ok(pk),
            Ok(Err(_)) => Err(ClientError::Protocol("daemon dropped reply".into())),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for LookupRelayKeyResp".into(),
            )),
        }
    }

    /// Notify the daemon that the local network attachment changed.
    ///
    /// Daemon eagerly retries gateway connect attempts, so the user-facing
    /// reconnect-after-Wi-Fi-flip latency drops from keepalive-timeout
    /// (~30 s) to sub-second. The notification itself has no reply frame, so
    /// an inline identity query on the same FIFO connection acts as a dispatch
    /// barrier. Success means the daemon processed the notification, not that
    /// its peer connections have already recovered.
    ///
    /// Pass `mtu_hint = 0` if unknown (the wire-level "use default" value).
    pub async fn notify_network_changed(
        &self,
        kind: veilcore::proto::NetworkKind,
        mtu_hint: u16,
    ) -> Result<(), ClientError> {
        let payload = veilcore::proto::NetworkChangedPayload { kind, mtu_hint };
        self.writer
            .write_frame(LocalAppMsg::NetworkChanged as u16, &payload.encode())
            .await?;
        // A temporary FFI client can be closed as soon as this returns. Queue
        // admission alone is unsafe: dropping its RuntimeBundle cancels the
        // writer before the notification necessarily reaches the socket.
        // Both handlers run inline in the daemon's connection loop, so the
        // existing bounded RPC witnesses dispatch without a new wire message
        // or a sleep. Do not replace it with a local enqueue/flush witness.
        self.node_identity().await.map(|_| ())
    }

    /// Query the daemon for its own identity.
    ///
    /// Returns the daemon's `node_id` (32 bytes, derived from its signing
    /// pubkey), the signature algorithm in use (wire byte), and the raw
    /// public-key bytes. Useful for Flutter / Swift / Kotlin UIs that
    /// need to show the user "you are: 0xABC…" without scraping the
    /// `VEIL_LOCAL_NODE_ID` env var.
    pub async fn node_identity(&self) -> Result<NodeIdentity, ClientError> {
        // Register a oneshot for the reply BEFORE sending the request — the
        // reader task may dispatch the reply before our `send_frame` future
        // even returns.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            // cap pending requests so a hung
            // daemon (no replies arriving) doesn't grow this queue
            // unboundedly and exhaust the host's heap.
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_node_identity);
            if d.pending_node_identity.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "node_identity queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_node_identity.push_back((request_id, tx));
        }

        // Send the empty-body request.
        self.writer
            .write_request_frame(LocalAppMsg::GetNodeIdentity as u16, request_id, &[])
            .await?;

        // Wait for the reader task to deliver the reply (bounded;
        // see DEFAULT_REQUEST_TIMEOUT for rationale).
        await_rpc_reply(rx, "node_identity reply").await
    }

    /// Snapshot the daemon's currently-active peer sessions.
    ///
    /// Returns a list of peers with their `node_id`, transport URI
    /// state (active / connecting / closed), and direction (inbound /
    /// outbound). Hard-capped at
    /// `veilcore::proto::MAX_PEERS_LIST_ENTRIES = 256` — daemons
    /// running heavily-loaded relays trim before encoding.
    ///
    /// Useful for Flutter UI that displays a "connected to N peers"
    /// indicator or peer-debug screen, without admin-token round-trip.
    pub async fn peers(&self) -> Result<Vec<PeerEntry>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            // cap pending requests against a
            // hung daemon (see `node_identity` for the same guard).
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_peers_list);
            if d.pending_peers_list.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "peers queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_peers_list.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(LocalAppMsg::GetPeers as u16, request_id, &[])
            .await?;
        await_rpc_reply(rx, "peers reply").await
    }

    /// Query the daemon's P-Net admission status for a peer.
    ///
    /// Returns a snapshot of: whether the daemon has an active session
    /// to the peer (`admitted`) and whether a valid `MembershipCert` was
    /// presented at handshake-time (`has_cert`).  Apps in strict-p_net
    /// admission mode reject when either flag is false.
    ///
    /// Example:
    /// ```ignore
    /// let status = client.peer_pnet_status(&peer_node_id).await?;
    /// if status.admitted && status.has_cert {
    ///     // peer admitted into the private network — accept their stream
    /// } else {
    ///     // reject — daemon hasn't verified a cert for this peer
    /// }
    /// ```
    pub async fn peer_pnet_status(
        &self,
        peer_node_id: &[u8; 32],
    ) -> Result<PnetStatus, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pnet_status);
            if d.pending_pnet_status.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pnet_status queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_pnet_status.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PnetStatusQuery as u16,
                request_id,
                peer_node_id,
            )
            .await?;
        await_rpc_reply(rx, "pnet_status reply").await
    }

    /// Whether this IPC connection negotiated private admission batches.
    pub fn supports_pnet_admission_batch(&self) -> bool {
        self.pnet_admission_batch
    }

    /// Whether the local daemon negotiated verification of presented P-Net
    /// certificates on this authority-aware connection.
    pub fn supports_pnet_member_verification(&self) -> bool {
        self.pnet_member_verification
    }

    /// Verify an owner-signed membership certificate against the current
    /// daemon's trust root and bans. `None` means rejected, and `Some(0)`
    /// represents non-expiring membership. Route admission requires a
    /// separate proof of identity and liveness.
    pub async fn verify_pnet_member(
        &self,
        member_node_id: &[u8; 32],
        certificate: &[u8],
    ) -> Result<Option<u64>, ClientError> {
        if !self.supports_pnet_member_verification() {
            return Err(ClientError::Protocol(
                "P-Net certificate verification was not negotiated".into(),
            ));
        }
        if certificate.is_empty()
            || certificate.len() > veil_proto::budget::MAX_MEMBERSHIP_CERT_SIZE
        {
            return Err(ClientError::Protocol(
                "invalid P-Net certificate size".into(),
            ));
        }
        let request_id = self.writer.alloc_request_id();
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut dispatch = self.dispatch.lock().await;
            dispatch.ensure_receive_open()?;
            let pending = &mut dispatch.pending_pnet_member_verifications;
            prune_closed(pending);
            if pending.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(
                    "P-Net certificate query queue is full".into(),
                ));
            }
            pending.push_back((request_id, tx));
        }
        let mut body = Vec::with_capacity(member_node_id.len() + certificate.len());
        body.extend_from_slice(member_node_id);
        body.extend_from_slice(certificate);
        self.writer
            .write_request_frame(LocalAppMsg::VerifyPnetMember as u16, request_id, &body)
            .await?;
        let reply = await_rpc_reply(rx, "P-Net certificate verification reply").await??;
        if &reply.member_node_id != member_node_id {
            return Err(ClientError::Protocol(
                "P-Net certificate reply did not match member".into(),
            ));
        }
        Ok(reply.valid_until_unix)
    }

    /// Check private admissions in order for a bounded list of explicit peer IDs.
    /// Results carry only membership admission and expiry. Legacy nodes can
    /// still be queried with [`Self::peer_pnet_status`].
    pub async fn peer_pnet_admissions(
        &self,
        peers: &[[u8; 32]],
    ) -> Result<Vec<crate::PnetAdmission>, ClientError> {
        if !self.supports_pnet_admission_batch() {
            return Err(ClientError::Protocol(
                "P-Net admission batches were not negotiated".into(),
            ));
        }
        if peers.is_empty() || peers.len() > crate::PNET_ADMISSION_BATCH_MAX_PEERS {
            return Err(ClientError::Protocol(
                "invalid P-Net admission batch size".into(),
            ));
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut dispatch = self.dispatch.lock().await;
            dispatch.ensure_receive_open()?;
            let pending = &mut dispatch.pending_pnet_admission_batches;
            prune_closed(pending);
            if pending.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(
                    "P-Net admission batch queue is full".into(),
                ));
            }
            pending.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PnetAdmissionBatchQuery as u16,
                request_id,
                peers.as_flattened(),
            )
            .await?;
        let reply = await_rpc_reply(rx, "P-Net admission batch reply").await??;
        if reply.len() != peers.len()
            || reply
                .iter()
                .zip(peers)
                .any(|(entry, peer)| &entry.peer_node_id != peer)
        {
            return Err(ClientError::Protocol(
                "P-Net admission batch did not match the request".into(),
            ));
        }
        Ok(reply)
    }

    /// Prepare an owned local producer without sending application data.
    /// None means the node's local query quota asks the caller to retry.
    /// Unsupported also covers legacy nodes/links; it must not imply readiness.
    pub async fn prepare_local_datagram_channel(
        &self,
        source_app_id: [u8; 32],
        peer_node_id: [u8; 32],
        local_lane: u8,
        relayed: bool,
    ) -> Result<Option<veil_proto::ipc::LocalDatagramChannelState>, ClientError> {
        self.local_datagram_preparation(source_app_id, peer_node_id, local_lane, relayed, true)
            .await
    }

    /// Poll a prior preparation without invalidating its readiness again.
    pub async fn local_datagram_channel_state(
        &self,
        source_app_id: [u8; 32],
        peer_node_id: [u8; 32],
        local_lane: u8,
        relayed: bool,
    ) -> Result<Option<veil_proto::ipc::LocalDatagramChannelState>, ClientError> {
        self.local_datagram_preparation(source_app_id, peer_node_id, local_lane, relayed, false)
            .await
    }

    async fn local_datagram_preparation(
        &self,
        source_app_id: [u8; 32],
        peer_node_id: [u8; 32],
        local_lane: u8,
        relayed: bool,
        refresh: bool,
    ) -> Result<Option<veil_proto::ipc::LocalDatagramChannelState>, ClientError> {
        if !self.writer.local_datagram_preparation {
            return Ok(Some(
                veil_proto::ipc::LocalDatagramChannelState::Unsupported,
            ));
        }
        let payload = veilcore::proto::ipc::PrepareLocalDatagramPayload {
            source_app_id,
            peer_node_id,
            local_lane,
            relayed,
            refresh,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_local_preparation);
            if d.pending_local_preparation.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(
                    "local preparation queue at cap".into(),
                ));
            }
            d.pending_local_preparation.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PrepareLocalDatagram as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "local datagram preparation reply").await
    }

    /// Snapshot the daemon's current listener URIs.
    ///
    /// After a server-reflexive NAT probe the daemon rewrites wildcard
    /// listener hosts (`0.0.0.0`) to the observed external IP, so this is
    /// how an app learns its own external `ip:port` candidates for
    /// direct-endpoint exchange (real-P2P epic, Stage B). Returns an empty
    /// list on daemons without the provider wired.
    pub async fn listen_transports(&self) -> Result<Vec<String>, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_listen_transports);
            if d.pending_listen_transports.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "listen_transports queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_listen_transports.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(LocalAppMsg::ListenTransportsQuery as u16, request_id, &[])
            .await?;
        await_rpc_reply(rx, "listen_transports reply").await
    }

    /// Run one explicit, bounded UDP hole-punch attempt toward a
    /// registered peer (real-P2P epic, Stage B: punch in the call path).
    ///
    /// The daemon drives its full orchestration — reflector mapping
    /// discovery, coordinator signaling, token-authenticated simultaneous
    /// punch, same-socket QUIC promotion, normal session registration —
    /// under one wall-clock budget
    /// (`veilcore::proto::budget::HOLE_PUNCH_ATTEMPT_BUDGET_MS`, 5 s).
    /// Returns the raw `veilcore::proto::hole_punch_status` byte:
    /// `CONNECTED` means a live direct session now exists (and
    /// `peer_pnet_status().admitted` flips the standard way); every other
    /// value names the exact stage that ended the attempt. Repeat calls
    /// are idempotent and concurrent calls for the same peer join the
    /// in-flight attempt daemon-side.
    pub async fn attempt_hole_punch(&self, peer_node_id: &[u8; 32]) -> Result<u8, ClientError> {
        // Daemon-side budget is 5 s; allow queueing + serialization slack
        // so a full-budget attempt still reports its real outcome instead
        // of racing the client-side timer.
        const HOLE_PUNCH_REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_attempt_hole_punch);
            if d.pending_attempt_hole_punch.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "attempt_hole_punch queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_attempt_hole_punch.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::AttemptHolePunch as u16,
                request_id,
                peer_node_id,
            )
            .await?;
        match tokio::time::timeout(HOLE_PUNCH_REQUEST_TIMEOUT, rx).await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(_)) => Err(ClientError::ConnectionClosed),
            Err(_) => Err(ClientError::Protocol(
                "timeout waiting for attempt_hole_punch reply".into(),
            )),
        }
    }

    /// Snapshot the daemon's current mobile/battery state.
    ///
    /// Returns the current background tier (Foreground/Active/LowPower)
    /// battery percentage (0-100; 100 = AC or unknown), configured
    /// keepalive + low-battery multipliers, and the EFFECTIVE factors
    /// being applied right now. Useful for Flutter UI that displays
    /// "Power-saving mode active" badges or helps the user diagnose
    /// "why is my keepalive 30 min?" without operator-level admin access.
    pub async fn mobile_status(&self) -> Result<MobileStatus, ClientError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            // cap pending requests against a
            // hung daemon (see `node_identity` for the same guard).
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mobile_status);
            if d.pending_mobile_status.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mobile_status queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mobile_status.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(LocalAppMsg::GetMobileStatus as u16, request_id, &[])
            .await?;
        await_rpc_reply(rx, "mobile_status reply").await
    }

    /// Decode a bootstrap-invite URI and register the resulting peer for
    /// outbound dial. The daemon owns the decode +
    /// verification pipeline (plain / encrypted / signed-invite); the
    /// app only forwards bytes. Closes the deep-link onboarding gap
    /// for Flutter / Swift / Kotlin apps that previously had to either
    /// re-implement decode in the host language or shell out to
    /// `veil-cli bootstrap join` (impossible from sandboxed mobile).
    ///
    /// `password` is required for `veil:pair?…` (encrypted) URIs
    /// and rejected for plain / signed. `expected_issuer_pk` is required
    /// for `veil:signed-invite?…` URIs (the signature is only useful
    /// when verified against an OOB-known pubkey) and rejected for plain /
    /// encrypted.
    pub async fn join_bootstrap_uri(
        &self,
        uri: &str,
        password: Option<&str>,
        expected_issuer_pk: Option<&str>,
    ) -> Result<JoinBootstrapResult, ClientError> {
        let payload = veilcore::proto::JoinBootstrapPayload {
            uri: uri.to_string(),
            password: password.map(String::from),
            expected_issuer_pk: expected_issuer_pk.map(String::from),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            // cap pending requests against a
            // hung daemon (see `node_identity` for the same guard).
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_bootstrap_join);
            if d.pending_bootstrap_join.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "join_bootstrap queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_bootstrap_join.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::JoinBootstrapUri as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "join_bootstrap_uri reply").await
    }

    /// Ask the daemon to assemble a bootstrap-invite URI from its own
    /// `[identity]` + first `[[listen]]` advertise (Epic 489.7 generator
    /// side).  Returns the canonical URI on success; structured error
    /// codes on missing config / bad password / daemon internal failure.
    ///
    /// `password = Some(pw)` emits an encrypted `veil:pair?…` envelope
    /// — receiver must supply the same passphrase on consume.  Empty
    /// password is rejected with `BadPassword` so the UI can re-prompt
    /// rather than emitting an envelope encrypted under a trivial key.
    pub async fn create_bootstrap_invite(
        &self,
        password: Option<&str>,
    ) -> Result<CreateBootstrapInviteReply, ClientError> {
        let payload = veilcore::proto::CreateBootstrapInvitePayload {
            password: password.map(String::from),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_create_invite);
            if d.pending_create_invite.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "create_invite queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_create_invite.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::CreateBootstrapInvite as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "create_bootstrap_invite reply").await
    }

    // ── Offline-mailbox seal/open (node-side E2E crypto) ───────────────

    /// Seal `data` for `recipient`'s `(app_id, endpoint_id)` into an offline
    /// mailbox blob (the node signs an auth-deliver + fan-out-encrypts to the
    /// recipient's DHT-resolved cert). Returns the blob to `mailbox_put`.
    pub async fn mailbox_seal(
        &self,
        recipient: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, ClientError> {
        let payload = veilcore::proto::MailboxSealPayload {
            recipient_node_id: recipient,
            app_id,
            endpoint_id,
            data,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mailbox_seal);
            if d.pending_mailbox_seal.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mailbox_seal queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mailbox_seal.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::MailboxSeal as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        let reply = match tokio::time::timeout(DHT_RESOLVE_REQUEST_TIMEOUT, rx).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(_)) => return Err(ClientError::ConnectionClosed),
            Err(_) => {
                return Err(ClientError::Protocol(
                    "timeout waiting for mailbox_seal reply".into(),
                ));
            }
        };
        match reply.status {
            veilcore::proto::MailboxCryptoStatus::Ok => Ok(reply.blob),
            other => Err(ClientError::Protocol(format!(
                "mailbox_seal failed: {other:?}"
            ))),
        }
    }

    /// Open + verify a fetched mailbox `blob` claimed to be from `sender`,
    /// decrypting under our current cert version `our_cert_version`. Returns the
    /// verified `(app_id, endpoint_id, data)`.
    /// Open + verify a fetched mailbox blob. The sender is RECOVERED from the
    /// blob's sidecar by the node (the anonymous deposit carries no usable wire
    /// sender) and returned, crypto-verified, as the first tuple element
    /// `(sender_node_id, app_id, endpoint_id, data)`.
    pub async fn mailbox_open(
        &self,
        blob: Vec<u8>,
        our_cert_version: u64,
    ) -> Result<([u8; 32], [u8; 32], u32, Vec<u8>), ClientError> {
        let payload = veilcore::proto::MailboxOpenPayload {
            our_cert_version,
            blob,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_mailbox_open);
            if d.pending_mailbox_open.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "mailbox_open queue at cap ({MAX_PENDING_OPS}); daemon may be hung"
                )));
            }
            d.pending_mailbox_open.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::MailboxOpen as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        let reply = await_rpc_reply(rx, "mailbox_open reply").await?;
        match reply.status {
            veilcore::proto::MailboxCryptoStatus::Ok => Ok((
                reply.sender_node_id,
                reply.app_id,
                reply.endpoint_id,
                reply.data,
            )),
            other => Err(ClientError::Protocol(format!(
                "mailbox_open failed: {other:?}"
            ))),
        }
    }

    // ── Multi-device pairing (Epic 489.8) ─────────────────────────────

    /// Source-side: generate a pair-invite URI + initialize ceremony.
    /// Daemon stashes state, returns URI to QR-render.
    pub async fn pair_source_create_invite(
        &self,
        master_password: Option<&str>,
    ) -> Result<PairCreateInviteReply, ClientError> {
        let payload = veilcore::proto::PairSourceCreateInvitePayload {
            master_password: master_password.map(String::from),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_source_create);
            if d.pending_pair_source_create.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_source_create queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_source_create.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairSourceCreateInvite as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_source_create_invite reply").await
    }

    /// Source-side: process Hello bytes from Target, returns Cert +
    /// 6-digit OOB code.
    pub async fn pair_source_handle_hello(
        &self,
        hello_bytes: Vec<u8>,
    ) -> Result<PairOobReply, ClientError> {
        let payload = veilcore::proto::PairCeremonyFramePayload { bytes: hello_bytes };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_source_hello);
            if d.pending_pair_source_hello.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_source_hello queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_source_hello.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairSourceHandleHello as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_source_handle_hello reply").await
    }

    /// Source-side: process Confirm bytes — finalizes the ceremony,
    /// persists the new IdentityDocument with appended IdentityKey.
    pub async fn pair_source_handle_confirm(
        &self,
        confirm_bytes: Vec<u8>,
    ) -> Result<PairStatusReply, ClientError> {
        let payload = veilcore::proto::PairCeremonyFramePayload {
            bytes: confirm_bytes,
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_source_confirm);
            if d.pending_pair_source_confirm.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_source_confirm queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_source_confirm.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairSourceHandleConfirm as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_source_handle_confirm reply").await
    }

    /// Target-side: consume scanned URI, generate Hello bytes.
    pub async fn pair_target_consume_uri(&self, uri: &str) -> Result<PairFrameReply, ClientError> {
        self.pair_target_consume_uri_labeled(uri, None).await
    }

    /// Target-side consume with an optional human display label for the
    /// newly-paired device (Phase 4); `None` falls back to the daemon default.
    pub async fn pair_target_consume_uri_labeled(
        &self,
        uri: &str,
        instance_label: Option<&str>,
    ) -> Result<PairFrameReply, ClientError> {
        let payload = veilcore::proto::PairTargetConsumeUriPayload {
            uri: uri.to_string(),
            instance_label: instance_label.map(|s| s.to_string()),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_target_consume);
            if d.pending_pair_target_consume.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_target_consume queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_target_consume.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairTargetConsumeUri as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_target_consume_uri reply").await
    }

    /// Target-side: process Cert bytes, returns 6-digit OOB code.
    pub async fn pair_target_handle_cert(
        &self,
        cert_bytes: Vec<u8>,
    ) -> Result<PairOobReply, ClientError> {
        let payload = veilcore::proto::PairCeremonyFramePayload { bytes: cert_bytes };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_target_cert);
            if d.pending_pair_target_cert.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_target_cert queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_target_cert.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairTargetHandleCert as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_target_handle_cert reply").await
    }

    /// Target-side: emit Confirm bytes based on user's OOB-compare
    /// decision.  `confirmed = true` also persists the new identity
    /// document to disk.
    pub async fn pair_target_build_confirm(
        &self,
        confirmed: bool,
    ) -> Result<PairFrameReply, ClientError> {
        let payload = veilcore::proto::PairTargetBuildConfirmPayload { confirmed };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let request_id = self.writer.alloc_request_id();
        {
            let mut d = self.dispatch.lock().await;
            d.ensure_receive_open()?;
            prune_closed(&mut d.pending_pair_target_confirm);
            if d.pending_pair_target_confirm.len() >= MAX_PENDING_OPS {
                return Err(ClientError::Protocol(format!(
                    "pair_target_confirm queue at cap ({MAX_PENDING_OPS})"
                )));
            }
            d.pending_pair_target_confirm.push_back((request_id, tx));
        }
        self.writer
            .write_request_frame(
                LocalAppMsg::PairTargetBuildConfirm as u16,
                request_id,
                &payload.encode(),
            )
            .await?;
        await_rpc_reply(rx, "pair_target_build_confirm reply").await
    }

    /// Subscribe to the daemon's push event stream.
    ///
    /// Returns a bounded receiver (capacity 1024 — see "Bounded" note
    /// below) that yields one [`VeilEvent`]
    /// per `LocalAppMsg::Event` frame the daemon emits over this IPC
    /// connection. Used by Flutter / native UIs to drive reactive
    /// state updates without polling — matters on budget Android where
    /// every wakeup costs battery.
    ///
    /// Single-subscriber semantics: calling `events` a second time
    /// replaces the previous sink. Drop the receiver to stop receiving
    /// events; the daemon keeps publishing on the bus regardless of
    /// subscribers.
    ///
    /// Bounded to 1024 events: events are tiny (≤ 4 KiB each) and rare
    /// (state transitions, not data flow), so 1024 is a generous buffer
    /// for transient consumer stalls — but bounded prevents unbounded
    /// memory growth if the consumer hangs entirely.
    ///
    /// The dispatcher drops new events while the channel is full.
    pub async fn events(&self) -> mpsc::Receiver<VeilEvent> {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let mut d = self.dispatch.lock().await;
        if d.receive_status.borrow().end_reason == 0 {
            d.event_sink = Some(EventSink::Queue(tx));
        }
        rx
    }

    /// Subscribe with notification of local queue overflow.
    ///
    /// As with [Self::events], this replaces an existing subscription.
    /// A slow receiver gets `RecvError::Lagged` and can then read the
    /// retained events. A daemon-side gap is reported as an
    /// `EVENTS_LAGGED` event by daemons that send it.
    pub async fn events_with_lag(&self) -> broadcast::Receiver<VeilEvent> {
        let (tx, rx) = broadcast::channel(EVENT_QUEUE_CAPACITY);
        let mut d = self.dispatch.lock().await;
        if d.receive_status.borrow().end_reason == 0 {
            d.event_sink = Some(EventSink::Broadcast(tx));
        }
        rx
    }
    /// Latest connection-local receive counters, including reader termination.
    /// A watch retains the last exact snapshot instead of queueing each frame.
    pub async fn receive_status(&self) -> watch::Receiver<ReceiveStatus> {
        self.dispatch.lock().await.receive_status.subscribe()
    }
}

/// One push event delivered by the daemon over the IPC stream
///. Mirrors [`veil_proto::EventPayload`] but lives
/// in the SDK so consumers don't need a direct dep on the wire crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VeilEvent {
    /// Event kind byte — see `veil_proto::event_kind` constants.
    /// Unknown kinds are still delivered (forward-compat); apps should
    /// treat unrecognised kinds as a no-op rather than crashing.
    pub kind: u8,
    /// Per-kind opaque bytes. Layout depends on `kind` (see
    /// `veil_proto::event_kind` module docs for known shapes).
    pub payload: Vec<u8>,
}

/// Snapshot returned by [`VeilClient::mobile_status`] — UI-friendly
/// wrapper over `veil_proto::MobileStatusPayload`. All fields are
/// scalar wire bytes; apps interpret the sentinels themselves
/// (`battery_level_pct == 100` could mean "literal 100%" or "AC / unknown"
/// see proto module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MobileStatus {
    /// Current background tier: 0=Foreground / 1=Active / 2=LowPower.
    pub background_tier: u8,
    /// Configured `mobile.background_keepalive_multiplier`.
    pub background_keepalive_multiplier: u32,
    /// Effective background-keepalive factor RIGHT NOW.
    pub background_keepalive_factor: u32,
    /// Battery reading 0-100 (100 = AC / unknown).
    pub battery_level_pct: u8,
    /// Configured threshold for route-probe throttling (255 = disabled).
    pub low_battery_threshold_pct: u8,
    /// Configured route-probe multiplier on low-battery.
    pub low_battery_multiplier: u32,
    /// Effective route-probe factor RIGHT NOW.
    pub battery_route_probe_factor: u32,
}

/// Result [`VeilClient::join_bootstrap_uri`] — UI-friendly wrapper
/// over `veil_proto::JoinBootstrapResultPayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinBootstrapResult {
    /// Wire-byte status — see `veil_proto::join_status` constants
    /// (OK / ALREADY_REGISTERED / INVALID_URI / PASSWORD_REQUIRED /
    /// PASSWORD_WRONG / SIGNATURE_INVALID / INTERNAL_ERROR).
    pub status: u8,
    /// Decoded peer's `node_id` on success / ALREADY_REGISTERED;
    /// zero-filled otherwise.
    pub peer_node_id: [u8; 32],
    /// Human-readable detail (best-effort UTF-8; lossy on the SDK side
    /// for forward-compat with future status codes that ship non-UTF-8
    /// debug data).
    pub detail: String,
}

/// Reply [`VeilClient::pair_source_create_invite`] (Epic 489.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCreateInviteReply {
    /// Wire-byte status — see `veil_proto::pair_source_status`.
    pub status: u8,
    /// Pairing URI to QR-encode + show to target user.  Empty on error.
    pub uri: String,
    /// Human-readable detail.
    pub detail: String,
}

/// Reply for `handle_hello` / `handle_cert` paths — carries OOB code +
/// opaque ceremony bytes (Cert on Source.handle_hello; empty on
/// Target.handle_cert).  Epic 489.8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairOobReply {
    pub status: u8,
    /// 6-digit ASCII OOB code (zero-filled on non-OK).
    pub oob_code: [u8; 6],
    /// Cert bytes (Source.handle_hello) or empty (Target.handle_cert).
    pub response_bytes: Vec<u8>,
    pub detail: String,
}

/// Status-only reply (Source.handle_confirm).  Epic 489.8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairStatusReply {
    pub status: u8,
    pub detail: String,
}

/// Reply carrying status + opaque bytes.  Used by
/// `target_consume_uri` (Hello bytes) and `target_build_confirm`
/// (Confirm bytes).  Epic 489.8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairFrameReply {
    pub status: u8,
    pub bytes: Vec<u8>,
    pub detail: String,
}

/// Reply [`VeilClient::create_bootstrap_invite`] (Epic 489.7
/// generator side) — UI-friendly wrapper over
/// `veil_proto::CreateBootstrapInviteResultPayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateBootstrapInviteReply {
    /// Wire-byte status — see `veil_proto::create_invite_status`
    /// constants (OK / NOT_CONFIGURED / BAD_PASSWORD / INTERNAL_ERROR).
    pub status: u8,
    /// Encoded invite URI on success; empty on error.
    pub uri: String,
    /// Human-readable detail (best-effort UTF-8 from a fallible decode
    /// of the bytes the daemon sent; lossy if future status codes
    /// ship non-UTF-8 debug data).
    pub detail: String,
}

/// One entry [`VeilClient::peers`] — UI-friendly wrapper over
/// `veil_proto::PeersListEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEntry {
    /// Peer's `node_id`.
    pub node_id: [u8; 32],
    /// Wire-byte session state — see `veil_proto::peer_state` constants.
    pub state: u8,
    /// Wire-byte direction — see `veil_proto::peer_direction` constants.
    pub direction: u8,
    /// Transport URI (e.g. `tcp://1.2.3.4:5555`).
    pub transport: String,
    /// Capability flags the peer advertised in its handshake
    /// (`veil_proto::session::cap_flags`); `None` when the daemon does not
    /// know them. Unknown is not "none": a caller filtering on a flag should
    /// keep a peer whose flags are unknown.
    pub caps: Option<u8>,
}

/// Reply returned by [`VeilClient::mailbox_put`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxPutReply {
    /// Outcome of the put.
    pub status: veilcore::proto::MailboxPutStatus,
    /// Number of older blobs evicted to make room. Only nonzero on
    /// `Stored` when the global quota was the binding constraint.
    pub evicted: u32,
}

/// One verified replica candidate returned by
/// [`VeilClient::lookup_rendezvous_replicas`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousReplicaInfo {
    /// Relay's `node_id`. Sender targets this for `MailboxPut` over
    /// the veil app-message channel using `MAILBOX_APP_ID`.
    pub relay_node_id: [u8; 32],
    /// Unix-seconds when the receiver's RendezvousAd expires. Stale
    /// after this; sender should re-lookup.
    pub valid_until_unix: u64,
    /// Sealed FCM/APNs envelope to attach to the put. May be empty
    /// (receiver did not register push — relay only stores).
    pub push_envelope: Vec<u8>,
    /// receiver-signed mailbox capability
    /// token to forward in [`VeilClient::mailbox_put`]. Empty when
    /// the receiver did not mint one (legacy senders / hybrid identities
    /// / pre-slice-2 daemons / relays running with the default
    /// `require_capability_token = false`).
    pub capability_token: Vec<u8>,
    /// Sealed `WakeHmacKey` envelope (Epic 489.10 slice 2b) copied verbatim
    /// from the receiver's resolved `RendezvousAd.wake_hmac_envelope`. Forward
    /// it as the `wake_hmac_envelope` argument to
    /// [`VeilClient::mailbox_put`] so the relay can mint a receiver-
    /// verifiable wake-HMAC tag. Empty when the receiver did not register for
    /// wake-HMAC (legacy receivers / pre-slice-2b daemons); pass `None` to
    /// `mailbox_put` in that case and the relay falls back to an
    /// unauthenticated wake.
    pub wake_hmac_envelope: Vec<u8>,
    /// KEM algorithm tag for [`Self::rendezvous_kem_pk`] (`0` = X25519).
    pub rendezvous_kem_algo: u8,
    /// The relay's KEM public key from the resolved v5 `RendezvousAd` — the
    /// seal target the sender passes as `target_x25519_pk` to
    /// [`VeilClient::send_anonymous_direct`] to anonymously deposit a
    /// `MailboxPut` at this relay. Empty for pre-v5 ads / no advertised key
    /// (the sender then falls back to the live rendezvous path).
    pub rendezvous_kem_pk: Vec<u8>,
}

/// One outbox entry returned by [`VeilClient::outbox_find_missing`]
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntryInfo {
    /// Caller-chosen content id.
    pub content_id: [u8; 32],
    /// Unix-seconds deposit timestamp.
    pub deposited_at: u64,
    /// Encrypted blob the sender wants to retransmit.
    pub blob: Vec<u8>,
}

/// One blob returned by [`VeilClient::mailbox_fetch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxBlobInfo {
    /// Sender's `node_id` (recorded by the relay at put-time).
    pub sender_id: [u8; 32],
    /// Caller-chosen content id (used for ack and dedup).
    pub content_id: [u8; 32],
    /// Unix-seconds deposit timestamp.
    pub deposited_at: u64,
    /// Encrypted payload (caller decrypts with end-to-end key).
    pub blob: Vec<u8>,
}

/// Peer P-Net admission status returned by
/// [`VeilClient::peer_pnet_status`].  Surfaces whether the daemon
/// has an active session to the queried peer and (when P-Net is enabled)
/// the verified MembershipCert details.
///
/// Use by app-layer admission gates (ogate / oproxy) to delegate cert
/// verification to the daemon instead of maintaining their own static
/// `allowed_node_ids` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnetStatus {
    /// `true` ⇒ daemon has an active veil session to this peer.
    pub admitted: bool,
    /// `true` ⇒ daemon verified a MembershipCert for this peer at
    /// handshake time.  `false` when daemon is in public mode or
    /// the session predates cert verification.
    pub has_cert: bool,
    /// Cert admin flag (only meaningful when `has_cert == true`).
    pub admin: bool,
    /// Cert expiry. `0` ⇒ sentinel "no expiry"; otherwise unix seconds.
    /// Meaningful only when `has_cert == true`.
    pub valid_until_unix: u64,
    /// Cert's network_id (zeros when `has_cert == false`).
    pub network_id: [u8; 32],
    /// Echoes the queried peer_node_id for correlation in pipelined IPC.
    pub peer_node_id: [u8; 32],
}

/// Daemon identity returned by [`VeilClient::node_identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentity {
    /// Daemon's `node_id = BLAKE3(public_key)`.
    pub node_id: [u8; 32],
    /// Signature-algorithm wire byte (matches `veil_types::SignatureAlgorithm::wire_byte`).
    pub algo: u8,
    /// Raw signing public-key bytes (length depends on `algo`: Ed25519 = 32 B
    /// Falcon-512 ≈ 897 B). May be empty if the daemon couldn't decode its
    /// own pubkey at IPC-server startup — in that case the `node_id` is
    /// still authoritative.
    pub public_key: Vec<u8>,
    ///.4 P0: the daemon's relay-side X25519
    /// public key. Apps that want to seal a push-envelope (FCM/APNs
    /// token) for this relay use this exact key with
    /// `veilclient::push_envelope::seal` (or the equivalent in
    /// veil-anonymity). `None` means the daemon is not relay-
    /// capable — apps must pick a different relay for sealing. Old
    /// daemons (pre-T1.4) also report `None` because they don't
    /// populate the optional trailer.
    pub relay_x25519_pubkey: Option<[u8; 32]>,
}

// ── Reader task ───────────────────────────────────────────────────────────────

fn decode_pnet_admission_batch(body: &[u8]) -> Result<Vec<crate::PnetAdmission>, ClientError> {
    use crate::{PNET_ADMISSION_BATCH_MAX_PEERS, PnetAdmission};
    let (entries, remainder) = body.as_chunks::<{ PnetAdmission::WIRE_SIZE }>();
    if !remainder.is_empty() || entries.is_empty() || entries.len() > PNET_ADMISSION_BATCH_MAX_PEERS
    {
        return Err(ClientError::Protocol(
            "invalid P-Net admission response size".into(),
        ));
    }
    entries
        .iter()
        .map(|entry| {
            PnetAdmission::decode(entry).ok_or_else(|| {
                ClientError::Protocol("invalid P-Net admission response entry".into())
            })
        })
        .collect()
}

async fn reader_task(
    mut rh: IpcReadHalf,
    dispatch: Arc<Mutex<DispatchTable>>,
    writer: SharedWriter,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> u8 {
    let end_reason = loop {
        // Cancelling a partial frame read is safe only here: either other
        // branch retires the entire connection, never resumes parsing.
        let read = tokio::select! {
            result = read_frame_rh(&mut rh) => result,
            _ = writer.tx.closed() => break 4,
            _ = &mut stop => break 5,
        };
        let (hdr, body) = match read {
            Ok(f) => f,
            Err(ClientError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => break 1,
            Err(ClientError::Protocol(_)) => break 3,
            Err(_) => break 2,
        };

        let msg_type = match LocalAppMsg::try_from(hdr.msg_type) {
            Ok(m) => m,
            Err(_) => continue,
        };

        match msg_type {
            LocalAppMsg::AppBindOk => {
                if let Ok(ok) = AppBindOkPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_binds, hdr.request_id) {
                        let _ = tx.send(Ok(ok));
                    }
                }
            }
            LocalAppMsg::AppBindErr => {
                use veilcore::proto::AppBindErrPayload;
                if let Ok(err) = AppBindErrPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_binds, hdr.request_id) {
                        let _ = tx.send(Err(ClientError::Bind {
                            code: err.error_code,
                            detail: String::from_utf8_lossy(&err.detail).into_owned(),
                        }));
                    }
                }
            }
            LocalAppMsg::AppDeliver => {
                use veilcore::proto::AppDeliverPayload;
                if let Ok(p) = AppDeliverPayload::decode(&body) {
                    veil_ipc::route_trace::observe_local_delivery(
                        veil_ipc::route_trace::LocalDeliveryStage::SdkRead,
                        &p.data,
                    );
                    let d = dispatch.lock().await;
                    // Keep the bounded drop-on-overflow semantics, but account
                    // for every result rather than calling refusal a handoff.
                    d.dispatch_datagram(p.endpoint_id, || crate::handle::IncomingMessage {
                        src_node_id: p.src_node_id,
                        // X/V-01: the trust level the daemon decided for
                        // `src_node_id` rides the last wire byte. Dropping
                        // it here is what left the SDK — and every app
                        // above it — unable to tell a contact's message
                        // from a stranger's frame that named the contact.
                        // Unknown byte values already decoded to `Claimed`.
                        provenance: p.provenance,
                        src_app_id: p.src_app_id,
                        // d: wire payload is `PooledShared` (refcounted
                        // pool buffer); SDK boundary copies into owned `Vec<u8>`
                        // so user-side ownership is unambiguous. The pool slot
                        // returns when `p` drops at end of this arm.
                        data: p.data.to_vec(),
                        reply_id: p.reply_id,
                        src_device: p.origin_device,
                    });
                } else {
                    let d = dispatch.lock().await;
                    d.receive_status.send_modify(|s| {
                        s.arrived = s.arrived.saturating_add(1);
                        s.malformed = s.malformed.saturating_add(1);
                    });
                }
            }
            LocalAppMsg::StreamOpenOk => {
                use veilcore::proto::StreamOpenOkPayload;
                if let Ok(ok) = StreamOpenOkPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    // audit cycle-6 (P3 review): consume EXACTLY the front waiter
                    // (FIFO). StreamOpen replies have no correlation id, so the
                    // daemon's reply order = request order is the only matching
                    // mechanism. If the front waiter abandoned (timed out via
                    // STREAM_OPEN_TIMEOUT, or was cancelled — its oneshot is
                    // closed), DISCARD this reply rather than skipping the slot
                    // and mis-delivering it to a different live waiter (which
                    // would connect that caller to the WRONG destination). The
                    // daemon GCs the orphaned stream via its own idle timeout.
                    let admitted = if let Some((tx, data_tx)) =
                        take_pending_slot(&mut d.pending_stream_opens, hdr.request_id)
                    {
                        if tx.is_closed() {
                            false
                        } else {
                            d.streams.insert(ok.stream_id, StreamIngress::new(data_tx));
                            if tx.send(Ok(ok.stream_id)).is_ok() {
                                true
                            } else {
                                d.streams.remove(&ok.stream_id);
                                false
                            }
                        }
                    } else {
                        // A duplicate reply for a stream that was already
                        // admitted must not close its live registration.
                        d.streams.contains_key(&ok.stream_id)
                    };
                    drop(d);
                    if !admitted {
                        let close = veilcore::proto::StreamClosePayload {
                            stream_id: ok.stream_id,
                        };
                        if !writer.try_send_frame(LocalAppMsg::StreamClose as u16, &close.encode())
                        {
                            break 6;
                        }
                    }
                }
            }
            LocalAppMsg::StreamOpenInbound => {
                // Phase 6.51: inbound-stream notification from daemon.
                // Build the data-channel pair, register the stream-id,
                // wrap as VeilStream, and hand off to the bound
                // endpoint's accept_stream queue.
                use veilcore::proto::StreamOpenInboundPayload;
                if let Ok(p) = StreamOpenInboundPayload::decode(&body) {
                    let (data_tx, data_rx) = mpsc::channel::<StreamEvent>(STREAM_EVENT_QUEUE_CAP);
                    let mut d = dispatch.lock().await;
                    // Find the bound endpoint's inbound-stream queue.
                    if let Some(q) = d.inbound_streams.get(&p.endpoint_id).cloned() {
                        d.streams.insert(p.stream_id, StreamIngress::new(data_tx));
                        drop(d); // release lock before sending.
                        // Acceptor (B) side: credits STREAM_WINDOW so the daemon
                        // refills the A→B flow-control window (diff-audit H5).
                        let veil_stream = crate::stream::VeilStream::new_acceptor(
                            p.stream_id,
                            writer.clone(),
                            data_rx,
                        );
                        let incoming = crate::handle::IncomingStream {
                            stream: veil_stream,
                            src_node_id: p.src_node_id,
                            // Same contract as the datagram path above.
                            provenance: p.provenance,
                        };
                        // `try_send` (not `send().await`) so a slow
                        // `accept_stream` consumer cannot block the
                        // reader task that drives EVERY stream on this
                        // IPC connection.  On `Full`/`Closed` the
                        // notification cannot be delivered — audit cycle-8:
                        // we MUST then undo the `d.streams.insert` above
                        // (else the stream-id is orphaned client-side until
                        // the daemon idle-times-it-out) AND proactively send
                        // a StreamClose so the daemon tears down its side now
                        // instead of waiting for that timeout.
                        if q.try_send(incoming).is_err() {
                            dispatch.lock().await.streams.remove(&p.stream_id);
                            let close = veilcore::proto::StreamClosePayload {
                                stream_id: p.stream_id,
                            };
                            if !writer
                                .try_send_frame(LocalAppMsg::StreamClose as u16, &close.encode())
                            {
                                break 6;
                            }
                        }
                    } else {
                        drop(d);
                        let close = veilcore::proto::StreamClosePayload {
                            stream_id: p.stream_id,
                        };
                        if !writer.try_send_frame(LocalAppMsg::StreamClose as u16, &close.encode())
                        {
                            break 6;
                        }
                    }
                }
            }
            LocalAppMsg::StreamOpenErr => {
                use veilcore::proto::StreamOpenErrPayload;
                if let Ok(err) = StreamOpenErrPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    // audit cycle-6 (P3 review): consume the front waiter (FIFO);
                    // if it abandoned (closed), discard the error rather than
                    // mis-delivering it to a different live waiter (see
                    // StreamOpenOk above).
                    if let Some((tx, _data_tx)) =
                        take_pending_slot(&mut d.pending_stream_opens, hdr.request_id)
                        && !tx.is_closed()
                    {
                        let _ = tx.send(Err(ClientError::StreamOpen {
                            code: err.error_code,
                        }));
                    }
                }
            }
            LocalAppMsg::StreamWindow => {
                if let Ok(p) = veilcore::proto::StreamWindowPayload::decode(&body) {
                    writer.refund_stream_credit(p.stream_id, p.increment);
                }
            }
            LocalAppMsg::StreamData => {
                use veilcore::proto::StreamDataPayload;
                if let Ok(p) = StreamDataPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    let stream_id = p.stream_id;
                    let mut close_stream = false;
                    if let Some(tx) = d.streams.get_mut(&stream_id) {
                        // `try_send` (not `.await`) so a slow consumer
                        // on ONE stream cannot stall the global reader
                        // task (and every other stream on this IPC
                        // connection).  On `Full` the consumer is
                        // demonstrably falling behind the daemon's
                        // delivery rate — close the stream so the
                        // consumer surfaces EOF (`recv()` → None) and
                        // any further frames on the wire get sent a
                        // STREAM_CLOSE by the daemon.
                        if let Err(StreamIngressError::Full) = tx.push_data(p.data) {
                            close_stream = true;
                        }
                        // `Closed` variant = consumer already dropped
                        // VeilStream; nothing to do (next STREAM_CLOSE
                        // from daemon will clean the table entry).
                    }
                    if close_stream {
                        // Identifier-free reason: retain bounded per-stream
                        // backpressure without hiding its effect on delivery.
                        log::warn!("direct_stream_close cause=sdk_receive_queue_full");
                        writer.close_stream_credit(stream_id);
                        d.streams.remove(&stream_id);
                        // Sender drop here makes the consumer's `recv()`
                        // return None on the next poll = EOF, matching
                        // the StreamEvent::Close handling in stream.rs.
                    }
                }
            }
            LocalAppMsg::StreamClose => {
                use veilcore::proto::StreamClosePayload;
                if let Ok(p) = StreamClosePayload::decode(&body) {
                    writer.close_stream_credit(p.stream_id);
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = d.streams.remove(&p.stream_id) {
                        // `try_send`: on a full queue we simply drop
                        // the Close event — the sender goes out of
                        // scope after `remove`, so the consumer sees
                        // `recv()` → None which the stream-reader
                        // already maps to EOF (see. stream.rs:104).
                        tx.try_send_close();
                    }
                }
            }
            LocalAppMsg::NodeIdentity => {
                // deliver to oldest pending oneshot. Malformed
                // payloads silently drop the waiter (caller's await
                // resolves with ConnectionClosed) — daemon shouldn't be
                // sending bad replies, so this is a defensive escape hatch
                // not a normal path.
                use veilcore::proto::NodeIdentityPayload;
                if let Ok(p) = NodeIdentityPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_node_identity, hdr.request_id) {
                        let _ = tx.send(NodeIdentity {
                            node_id: p.node_id,
                            algo: p.algo,
                            public_key: p.public_key,
                            relay_x25519_pubkey: p.relay_x25519_pubkey,
                        });
                    }
                }
            }
            LocalAppMsg::PeersList => {
                use veilcore::proto::PeersListPayload;
                if let Ok(p) = PeersListPayload::decode(&body) {
                    let entries: Vec<PeerEntry> = p
                        .peers
                        .into_iter()
                        .map(|e| PeerEntry {
                            node_id: e.node_id,
                            state: e.state,
                            direction: e.direction,
                            // Best-effort UTF-8 decode of transport URI. Lossy
                            // fallback handles a wire bug where the daemon
                            // emits invalid bytes — UI sees `…` placeholder
                            // for that one peer rather than failing the
                            // whole list.
                            transport: String::from_utf8_lossy(&e.transport).into_owned(),
                            caps: e.caps,
                        })
                        .collect();
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_peers_list, hdr.request_id) {
                        let _ = tx.send(entries);
                    }
                }
            }
            LocalAppMsg::PrepareLocalDatagramResult => {
                use veil_proto::ipc::LocalDatagramChannelState as State;
                let reply = match body.as_slice() {
                    [0] => Some(Some(State::Unsupported)),
                    [1] => Some(Some(State::Warming)),
                    [2] => Some(Some(State::Ready)),
                    [3] => Some(None), // bounded local query quota
                    _ => None,
                };
                if let Some(reply) = reply {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_local_preparation, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PnetStatusResult => {
                use veilcore::proto::PnetStatusResultPayload;
                if let Ok(p) = PnetStatusResultPayload::decode(&body) {
                    let status = PnetStatus {
                        admitted: p.admitted,
                        has_cert: p.has_cert,
                        admin: p.admin,
                        valid_until_unix: p.valid_until_unix,
                        network_id: p.network_id,
                        peer_node_id: p.peer_node_id,
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_pnet_status, hdr.request_id) {
                        let _ = tx.send(status);
                    }
                }
            }
            LocalAppMsg::PnetAdmissionBatchResult
                if hdr.family == FrameFamily::LocalApp as u8 && hdr.request_id != 0 =>
            {
                let waiter = {
                    let mut dispatch = dispatch.lock().await;
                    take_pending(&mut dispatch.pending_pnet_admission_batches, hdr.request_id)
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(decode_pnet_admission_batch(&body));
                }
            }
            LocalAppMsg::VerifyPnetMemberResult
                if hdr.family == FrameFamily::LocalApp as u8 && hdr.request_id != 0 =>
            {
                let waiter = {
                    let mut dispatch = dispatch.lock().await;
                    take_pending(
                        &mut dispatch.pending_pnet_member_verifications,
                        hdr.request_id,
                    )
                };
                if let Some(tx) = waiter {
                    let reply =
                        veil_proto::ipc::PnetMemberVerification::decode(&body).ok_or_else(|| {
                            ClientError::Protocol("invalid P-Net certificate reply".into())
                        });
                    let _ = tx.send(reply);
                }
            }
            LocalAppMsg::ListenTransportsResult => {
                use veilcore::proto::ListenTransportsResultPayload;
                if let Ok(p) = ListenTransportsResultPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_listen_transports, hdr.request_id)
                    {
                        let _ = tx.send(p.uris);
                    }
                }
            }
            LocalAppMsg::AttemptHolePunchResult => {
                use veilcore::proto::AttemptHolePunchResultPayload;
                if let Ok(p) = AttemptHolePunchResultPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_attempt_hole_punch, hdr.request_id)
                    {
                        let _ = tx.send(p.status);
                    }
                }
            }
            LocalAppMsg::SetPushEnvelopeOk => {
                //.2: 1-byte status response.
                if !body.is_empty()
                    && let Ok(status) = veilcore::proto::SetPushEnvelopeStatus::from_wire(body[0])
                {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_set_push_envelope, hdr.request_id)
                    {
                        let _ = tx.send(status);
                    }
                }
            }
            LocalAppMsg::SetWakeHmacEnvelopeOk => {
                // slice 4.3.4: 1-byte status response (analog to SetPushEnvelopeOk).
                if !body.is_empty()
                    && let Ok(status) =
                        veilcore::proto::SetWakeHmacEnvelopeStatus::from_wire(body[0])
                {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_set_wake_hmac_envelope, hdr.request_id)
                    {
                        let _ = tx.send(status);
                    }
                }
            }
            LocalAppMsg::RegisterOnionServiceResult if body.len() >= 2 => {
                let status = u16::from_be_bytes([body[0], body[1]]);
                let mut d = dispatch.lock().await;
                if let Some(tx) =
                    take_pending(&mut d.pending_register_onion_service, hdr.request_id)
                {
                    let _ = tx.send(status);
                }
            }
            LocalAppMsg::RegisterRendezvousPublisherResult if body.len() >= 2 => {
                let status = u16::from_be_bytes([body[0], body[1]]);
                let mut d = dispatch.lock().await;
                if let Some(tx) =
                    take_pending(&mut d.pending_register_rendezvous_publisher, hdr.request_id)
                {
                    let _ = tx.send(status);
                }
            }
            LocalAppMsg::SendToOnionServiceResult if body.len() >= 2 => {
                let status = u16::from_be_bytes([body[0], body[1]]);
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(&mut d.pending_send_to_onion_service, hdr.request_id)
                {
                    let _ = tx.send(status);
                }
            }
            LocalAppMsg::SendAnonymousDirectResult if body.len() >= 2 => {
                let status = u16::from_be_bytes([body[0], body[1]]);
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(&mut d.pending_send_anonymous_direct, hdr.request_id)
                {
                    let _ = tx.send(status);
                }
            }
            LocalAppMsg::SendAuthenticatedDirectWithReplyResult if body.len() >= 2 => {
                let status = u16::from_be_bytes([body[0], body[1]]);
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(
                    &mut d.pending_send_authenticated_direct_with_reply,
                    hdr.request_id,
                ) {
                    let _ = tx.send(status);
                }
            }
            LocalAppMsg::MailboxPutOk => {
                use veilcore::proto::MailboxPutOkPayload;
                if let Ok(p) = MailboxPutOkPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_mailbox_put, hdr.request_id) {
                        let _ = tx.send(MailboxPutReply {
                            status: p.status,
                            evicted: p.evicted,
                        });
                    }
                }
            }
            LocalAppMsg::MailboxFetchResp => {
                use veilcore::proto::MailboxFetchRespPayload;
                if let Ok(p) = MailboxFetchRespPayload::decode(&body) {
                    let blobs: Vec<MailboxBlobInfo> = p
                        .blobs
                        .into_iter()
                        .map(|b| MailboxBlobInfo {
                            sender_id: b.sender_id,
                            content_id: b.content_id,
                            deposited_at: b.deposited_at,
                            blob: b.blob,
                        })
                        .collect();
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_mailbox_fetch, hdr.request_id) {
                        let _ = tx.send(blobs);
                    }
                }
            }
            LocalAppMsg::MailboxAckOk if !body.is_empty() => {
                let removed = body[0] != 0;
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(&mut d.pending_mailbox_ack, hdr.request_id) {
                    let _ = tx.send(removed);
                }
            }
            LocalAppMsg::OutboxPutOk if !body.is_empty() => {
                let stored = body[0] != 0;
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(&mut d.pending_outbox_put, hdr.request_id) {
                    let _ = tx.send(stored);
                }
            }
            LocalAppMsg::OutboxFindMissingResp => {
                use veilcore::proto::OutboxFindMissingRespPayload;
                if let Ok(p) = OutboxFindMissingRespPayload::decode(&body) {
                    let entries: Vec<OutboxEntryInfo> = p
                        .entries
                        .into_iter()
                        .map(|e| OutboxEntryInfo {
                            content_id: e.content_id,
                            deposited_at: e.deposited_at,
                            blob: e.blob,
                        })
                        .collect();
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_outbox_find_missing, hdr.request_id)
                    {
                        let _ = tx.send(entries);
                    }
                }
            }
            LocalAppMsg::OutboxAckOk if !body.is_empty() => {
                let removed = body[0] != 0;
                let mut d = dispatch.lock().await;
                if let Some(tx) = take_pending(&mut d.pending_outbox_ack, hdr.request_id) {
                    let _ = tx.send(removed);
                }
            }
            LocalAppMsg::LookupRendezvousReplicasResp => {
                use veilcore::proto::LookupRendezvousReplicasRespPayload;
                if let Ok(p) = LookupRendezvousReplicasRespPayload::decode(&body) {
                    let entries: Vec<RendezvousReplicaInfo> = p
                        .entries
                        .into_iter()
                        .map(|e| RendezvousReplicaInfo {
                            relay_node_id: e.relay_node_id,
                            valid_until_unix: e.valid_until_unix,
                            push_envelope: e.push_envelope,
                            capability_token: e.capability_token,
                            wake_hmac_envelope: e.wake_hmac_envelope,
                            rendezvous_kem_algo: e.rendezvous_kem_algo,
                            rendezvous_kem_pk: e.rendezvous_kem_pk,
                        })
                        .collect();
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_lookup_replicas, hdr.request_id) {
                        let _ = tx.send(entries);
                    }
                }
            }
            LocalAppMsg::LookupRelayKeyResp => {
                use veilcore::proto::LookupRelayKeyRespPayload;
                if let Ok(p) = LookupRelayKeyRespPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_lookup_relay_key, hdr.request_id)
                    {
                        let _ = tx.send(p.relay_x25519.map(|pk| (pk, p.valid_until_unix)));
                    }
                }
            }
            LocalAppMsg::MobileStatus => {
                use veilcore::proto::MobileStatusPayload;
                if let Ok(p) = MobileStatusPayload::decode(&body) {
                    let status = MobileStatus {
                        background_tier: p.background_tier,
                        background_keepalive_multiplier: p.background_keepalive_multiplier,
                        background_keepalive_factor: p.background_keepalive_factor,
                        battery_level_pct: p.battery_level_pct,
                        low_battery_threshold_pct: p.low_battery_threshold_pct,
                        low_battery_multiplier: p.low_battery_multiplier,
                        battery_route_probe_factor: p.battery_route_probe_factor,
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_mobile_status, hdr.request_id) {
                        let _ = tx.send(status);
                    }
                }
            }
            LocalAppMsg::JoinBootstrapResult => {
                use veilcore::proto::JoinBootstrapResultPayload;
                if let Ok(p) = JoinBootstrapResultPayload::decode(&body) {
                    let result = JoinBootstrapResult {
                        status: p.status,
                        peer_node_id: p.peer_node_id,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_bootstrap_join, hdr.request_id) {
                        let _ = tx.send(result);
                    }
                }
            }
            LocalAppMsg::CreateBootstrapInviteResult => {
                use veilcore::proto::CreateBootstrapInviteResultPayload;
                if let Ok(p) = CreateBootstrapInviteResultPayload::decode(&body) {
                    let reply = CreateBootstrapInviteReply {
                        status: p.status,
                        uri: p.uri,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_create_invite, hdr.request_id) {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::MailboxSealOk => {
                if let Ok(p) = veilcore::proto::MailboxSealResultPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_mailbox_seal, hdr.request_id) {
                        let _ = tx.send(p);
                    }
                }
            }
            LocalAppMsg::MailboxOpenOk => {
                if let Ok(p) = veilcore::proto::MailboxOpenResultPayload::decode(&body) {
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_mailbox_open, hdr.request_id) {
                        let _ = tx.send(p);
                    }
                }
            }
            LocalAppMsg::PairSourceCreateInviteResult => {
                use veilcore::proto::PairSourceCreateInviteResultPayload;
                if let Ok(p) = PairSourceCreateInviteResultPayload::decode(&body) {
                    let reply = PairCreateInviteReply {
                        status: p.status,
                        uri: p.uri,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_pair_source_create, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PairSourceHandleHelloResult => {
                use veilcore::proto::PairCeremonyOobResultPayload;
                if let Ok(p) = PairCeremonyOobResultPayload::decode(&body) {
                    let reply = PairOobReply {
                        status: p.status,
                        oob_code: p.oob_code,
                        response_bytes: p.response_bytes,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_pair_source_hello, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PairSourceHandleConfirmResult => {
                use veilcore::proto::PairStatusResultPayload;
                if let Ok(p) = PairStatusResultPayload::decode(&body) {
                    let reply = PairStatusReply {
                        status: p.status,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_pair_source_confirm, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PairTargetConsumeUriResult => {
                use veilcore::proto::PairCeremonyFrameResultPayload;
                if let Ok(p) = PairCeremonyFrameResultPayload::decode(&body) {
                    let reply = PairFrameReply {
                        status: p.status,
                        bytes: p.bytes,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_pair_target_consume, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PairTargetHandleCertResult => {
                use veilcore::proto::PairCeremonyOobResultPayload;
                if let Ok(p) = PairCeremonyOobResultPayload::decode(&body) {
                    let reply = PairOobReply {
                        status: p.status,
                        oob_code: p.oob_code,
                        response_bytes: p.response_bytes,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) = take_pending(&mut d.pending_pair_target_cert, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::PairTargetBuildConfirmResult => {
                use veilcore::proto::PairCeremonyFrameResultPayload;
                if let Ok(p) = PairCeremonyFrameResultPayload::decode(&body) {
                    let reply = PairFrameReply {
                        status: p.status,
                        bytes: p.bytes,
                        detail: String::from_utf8_lossy(&p.detail).into_owned(),
                    };
                    let mut d = dispatch.lock().await;
                    if let Some(tx) =
                        take_pending(&mut d.pending_pair_target_confirm, hdr.request_id)
                    {
                        let _ = tx.send(reply);
                    }
                }
            }
            LocalAppMsg::Event => {
                // forward to the single subscriber if any.
                // No subscriber == events silently dropped, which is the
                // expected behaviour: the daemon doesn't know whether
                // any given client cares, so it always publishes.
                use veilcore::proto::EventPayload;
                if let Ok(p) = EventPayload::decode(&body) {
                    if p.kind == veilcore::proto::event_kind::IPC_IDLE_END && p.payload.is_empty() {
                        break 7;
                    }
                    let fatal_delivery = p.kind == veilcore::proto::event_kind::IPC_DELIVERY_STATUS
                        && p.payload.len() == 17
                        && p.payload[0] == 1
                        && p.payload[13..17] != [0; 4];
                    let event = VeilEvent {
                        kind: p.kind,
                        payload: p.payload,
                    };
                    dispatch.lock().await.dispatch_event(event);
                    if fatal_delivery {
                        break 8;
                    }
                }
            }
            LocalAppMsg::AppSendFailed => {
                // diff-audit L7: the daemon reports an async send failure (no
                // route / terminal NACK) for a fire-and-forget send that already
                // returned success. Surface it to the event sink as an
                // ANON_SEND_FAILED event instead of silently dropping it. The
                // payload is the daemon's error body (u16 code, optionally
                // followed by correlation data), not a bare content_id. Local
                // admission failures and loss-tolerant batch refusals carry
                // only the code; they cannot identify individual network cells.
                let event = VeilEvent {
                    kind: veilcore::proto::event_kind::ANON_SEND_FAILED,
                    payload: body.to_vec(),
                };
                dispatch.lock().await.dispatch_event(event);
            }
            _ => {}
        }
    };

    writer.retire_receive();
    writer.close_all_stream_credits();
    dispatch.lock().await.finish_receive(end_reason);
    end_reason
}

// ── Frame I/O helpers ─────────────────────────────────────────────────────────

/// Hard upper-bound on how long a frame BODY may take to arrive after its
/// header was read. Mirrors the daemon-side `BODY_READ_DEADLINE` in
/// `veil-ipc::frame_io`: without it a fake/compromised daemon could announce a
/// body of up to `MAX_FRAME_BODY` (16 MiB) and then never send it, pinning the
/// SDK's reader task and the allocated buffer indefinitely. Only the body is
/// bounded — the header read is left unbounded because an idle connection
/// legitimately waits (possibly minutes) for the next frame.
const IPC_BODY_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

pub(crate) async fn read_frame_raw(
    stream: &mut IpcStream,
) -> Result<(FrameHeader, Vec<u8>), ClientError> {
    let mut hdr_buf = [0u8; veilcore::proto::HEADER_SIZE];
    stream.read_exact(&mut hdr_buf).await?;
    let hdr = codec::decode_header(&hdr_buf).map_err(|e| ClientError::Protocol(e.to_string()))?;
    if hdr.body_len > veilcore::proto::codec::MAX_FRAME_BODY {
        return Err(ClientError::Protocol(format!(
            "frame body_len {} exceeds limit {}",
            hdr.body_len,
            veilcore::proto::codec::MAX_FRAME_BODY,
        )));
    }
    let mut body = vec![0u8; hdr.body_len as usize];
    if !body.is_empty() {
        match tokio::time::timeout(IPC_BODY_READ_DEADLINE, stream.read_exact(&mut body)).await {
            Ok(io_result) => {
                io_result?;
            }
            Err(_elapsed) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "IPC frame body read timeout after {}s (header announced {} body bytes)",
                        IPC_BODY_READ_DEADLINE.as_secs(),
                        hdr.body_len,
                    ),
                )
                .into());
            }
        }
    }
    Ok((hdr, body))
}

pub(crate) async fn read_frame_rh(
    rh: &mut IpcReadHalf,
) -> Result<(FrameHeader, Vec<u8>), ClientError> {
    let mut hdr_buf = [0u8; veilcore::proto::HEADER_SIZE];
    rh.read_exact(&mut hdr_buf).await?;
    let hdr = codec::decode_header(&hdr_buf).map_err(|e| ClientError::Protocol(e.to_string()))?;
    if hdr.body_len > veilcore::proto::codec::MAX_FRAME_BODY {
        return Err(ClientError::Protocol(format!(
            "frame body_len {} exceeds limit {}",
            hdr.body_len,
            veilcore::proto::codec::MAX_FRAME_BODY,
        )));
    }
    let mut body = vec![0u8; hdr.body_len as usize];
    if !body.is_empty() {
        match tokio::time::timeout(IPC_BODY_READ_DEADLINE, rh.read_exact(&mut body)).await {
            Ok(io_result) => {
                io_result?;
            }
            Err(_elapsed) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!(
                        "IPC frame body read timeout after {}s (header announced {} body bytes)",
                        IPC_BODY_READ_DEADLINE.as_secs(),
                        hdr.body_len,
                    ),
                )
                .into());
            }
        }
    }
    Ok((hdr, body))
}

pub(crate) async fn write_frame_raw(
    stream: &mut IpcStream,
    family: u8,
    msg_type: u16,
    body: &[u8],
) -> Result<(), ClientError> {
    let mut hdr = FrameHeader::new(family, msg_type);
    hdr.body_len = body.len() as u32;
    stream.write_all(&codec::encode_header(&hdr)).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    Ok(())
}

/// Connect to the IPC server at `anchor` using whichever backend the node
/// is currently bound to.
///
/// Probe order:
/// 1. If `anchor`'s parent dir contains both `ipc.port` and `ipc.token`
///    treat as TCP-loopback: read the port + 32-byte token, connect to
///    `127.0.0.1:port`, send the token as the first frame.
/// 2. Otherwise treat `anchor` as the Unix-socket path directly.
///
/// This is the same heuristic the admin client uses for its own backends —
/// keeps app code working unchanged when the operator switches Unix↔TCP.
pub async fn connect_ipc_any(anchor: &Path) -> Result<IpcStream, ClientError> {
    use veil_ipc::path::{IPC_PORT_FILENAME, IPC_TOKEN_FILENAME};
    if let Some(parent) = anchor.parent() {
        let port_path = parent.join(IPC_PORT_FILENAME);
        let token_path = parent.join(IPC_TOKEN_FILENAME);
        if port_path.exists() && token_path.exists() {
            let port_str = tokio::fs::read_to_string(&port_path)
                .await
                .map_err(ClientError::Io)?;
            let port: u16 = port_str.trim().parse().map_err(|e| {
                ClientError::Protocol(format!(
                    "ipc.port at {} contains invalid port: {e}",
                    port_path.display()
                ))
            })?;
            let token_hex = tokio::fs::read_to_string(&token_path)
                .await
                .map_err(ClientError::Io)?;
            let token = transport::IpcToken::from_hex(token_hex.trim()).map_err(ClientError::Io)?;
            let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().map_err(|e| {
                ClientError::Protocol(format!("ipc.port → invalid SocketAddr: {e}"))
            })?;
            return transport::connect_tcp(addr, &token)
                .await
                .map_err(ClientError::Io);
        }

        // NamedPipe probe (Windows). When `ipc.pipe` + `ipc.token`
        // are present, the server is on a NamedPipe; read the pipe name from
        // the sidecar, then connect.
        #[cfg(windows)]
        {
            use veil_ipc::path::IPC_PIPE_FILENAME;
            let pipe_path = parent.join(IPC_PIPE_FILENAME);
            if pipe_path.exists() && token_path.exists() {
                let pipe_name = tokio::fs::read_to_string(&pipe_path)
                    .await
                    .map_err(ClientError::Io)?;
                let token_hex = tokio::fs::read_to_string(&token_path)
                    .await
                    .map_err(ClientError::Io)?;
                let token =
                    transport::IpcToken::from_hex(token_hex.trim()).map_err(ClientError::Io)?;
                return transport::connect_named_pipe(pipe_name.trim(), &token)
                    .await
                    .map_err(ClientError::Io);
            }
        }
    }
    transport::connect_unix(anchor)
        .await
        .map_err(ClientError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn terminal_dispatch_releases_pending_rpc_and_preserves_status() {
        let mut dispatch = DispatchTable::new();
        let status = dispatch.receive_status.subscribe();
        let (tx, rx) = tokio::sync::oneshot::channel();
        dispatch.pending_peers_list.push_back((1, tx));
        let (tx, seal) = tokio::sync::oneshot::channel();
        dispatch.pending_mailbox_seal.push_back((2, tx));
        dispatch.finish_receive(1);
        assert!(rx.await.is_err());
        assert!(seal.await.is_err());
        assert!(matches!(
            dispatch.ensure_receive_open(),
            Err(ClientError::ConnectionClosed)
        ));
        assert_eq!(status.borrow().end_reason, 1);
        assert_eq!(dispatch.receive_status.borrow().end_reason, 1);
    }

    #[tokio::test]
    async fn local_receive_accounting_keeps_every_queue_outcome() {
        let mut dispatch = DispatchTable::new();
        let (tx, mut rx) = mpsc::channel(1);
        dispatch.endpoints.insert(1, tx);
        let message = || crate::handle::IncomingMessage {
            src_node_id: [0; 32],
            provenance: veil_proto::SenderProvenance::LocalIpc,
            src_app_id: [0; 32],
            data: Vec::new(),
            reply_id: 0,
            src_device: None,
        };
        dispatch.dispatch_datagram(1, message);
        dispatch.dispatch_datagram(1, || panic!("full queue must not copy payload"));
        assert!(rx.recv().await.is_some());
        drop(rx);
        dispatch.dispatch_datagram(1, message);
        dispatch.dispatch_datagram(2, message);
        assert_eq!(
            *dispatch.receive_status.borrow(),
            ReceiveStatus {
                arrived: 4,
                enqueued: 1,
                full: 1,
                receiver_closed: 1,
                endpoint_missing: 1,
                malformed: 0,
                end_reason: 0,
            }
        );

        let (tx, mut rx) = mpsc::channel(1);
        dispatch.endpoints.insert(3, tx);
        dispatch.dispatch_datagram(3, message);
        dispatch.finish_receive(1);
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_none());
        assert_eq!(dispatch.receive_status.borrow().end_reason, 1);
        assert_eq!(dispatch.receive_status.borrow().enqueued, 2);
    }

    #[tokio::test]
    async fn event_subscriptions_keep_their_overflow_behavior() {
        let (tx, _outgoing) = mpsc::channel(1);
        let client = VeilClient {
            writer: SharedWriter::new(tx),
            dispatch: Arc::new(Mutex::new(DispatchTable::new())),
            client_token: [0; 16],
            reader_task: None,
            reader_stop: None,
            pnet_admission_batch: false,
            pnet_member_verification: false,
            pnet_authority: None,
            pnet_status_reader: None,
        };
        let event = |index: usize| VeilEvent {
            kind: veil_proto::event_kind::SESSIONS_CHANGED,
            payload: u16::try_from(index).unwrap().to_be_bytes().to_vec(),
        };
        let mut queue = client.events().await;
        {
            let mut dispatch = client.dispatch.lock().await;
            for index in 0..=EVENT_QUEUE_CAPACITY {
                dispatch.dispatch_event(event(index));
            }
        }
        for index in 0..EVENT_QUEUE_CAPACITY {
            assert_eq!(queue.try_recv().unwrap(), event(index));
        }
        assert_eq!(queue.try_recv(), Err(mpsc::error::TryRecvError::Empty));

        let mut events = client.events_with_lag().await;
        assert!(queue.recv().await.is_none());
        {
            let mut dispatch = client.dispatch.lock().await;
            for index in 0..=EVENT_QUEUE_CAPACITY {
                dispatch.dispatch_event(event(index));
            }
        }
        assert_eq!(
            events.recv().await,
            Err(broadcast::error::RecvError::Lagged(1))
        );
        for index in 1..=EVENT_QUEUE_CAPACITY {
            assert_eq!(events.try_recv().unwrap(), event(index));
        }
        client.dispatch.lock().await.dispatch_event(event(0));
        assert_eq!(events.recv().await.unwrap(), event(0));
    }

    #[tokio::test]
    async fn pnet_admission_batch_rejects_response_for_other_peers() {
        let (tx, mut outgoing) = mpsc::channel(1);
        let client = VeilClient {
            writer: SharedWriter::new(tx),
            dispatch: Arc::new(Mutex::new(DispatchTable::new())),
            client_token: [0; 16],
            reader_task: None,
            reader_stop: None,
            pnet_admission_batch: true,
            pnet_member_verification: false,
            pnet_authority: None,
            pnet_status_reader: None,
        };
        let peers = [[1; 32], [2; 32]];
        let respond = async {
            let frame = outgoing.recv().await.unwrap();
            let header = codec::decode_header(&frame).unwrap();
            assert_eq!(header.msg_type, LocalAppMsg::PnetAdmissionBatchQuery as u16);
            assert_ne!(header.request_id, 0);
            assert_eq!(&frame[veil_proto::HEADER_SIZE..], peers.as_flattened());
            let mut dispatch = client.dispatch.lock().await;
            let reply = take_pending(
                &mut dispatch.pending_pnet_admission_batches,
                header.request_id,
            )
            .unwrap();
            let entries = [peers[1], peers[0]]
                .map(|peer_node_id| crate::PnetAdmission {
                    peer_node_id,
                    valid_until_unix: Some(0),
                })
                .to_vec();
            reply.send(Ok(entries)).unwrap();
        };
        let (result, ()) = tokio::join!(client.peer_pnet_admissions(&peers), respond);
        assert!(matches!(result, Err(ClientError::Protocol(_))));
    }

    #[test]
    fn invalid_pnet_admission_records_fail_as_a_batch() {
        let mut reply = crate::PnetAdmission {
            peer_node_id: [3; 32],
            valid_until_unix: Some(123),
        }
        .encode();
        assert_eq!(
            decode_pnet_admission_batch(&reply).unwrap()[0].valid_until_unix,
            Some(123)
        );
        assert!(decode_pnet_admission_batch(&reply[..40]).is_err());
        reply[32] = 2;
        assert!(decode_pnet_admission_batch(&reply).is_err());
    }

    #[tokio::test]
    async fn prepared_recoverable_matches_the_ordinary_send_encoder() {
        let (tx, mut rx) = mpsc::channel(2);
        let writer = SharedWriter::new(tx);
        let data = b"tunnel batch";
        let mut prefixed = vec![0; APP_IPC_SEND_PREFIX_BYTES];
        prefixed.extend_from_slice(data);
        let buffer = prefixed.as_ptr();
        writer
            .send_prepared_app_ipc_send(prefixed, &[1; 32], &[2; 32], &[3; 32], 13, true)
            .await
            .unwrap();
        writer
            .write_app_ipc_send_owned(&[1; 32], &[2; 32], &[3; 32], 13, 0, data)
            .await
            .unwrap();
        let prepared = rx.recv().await.unwrap().bytes;
        assert_eq!(prepared.as_ptr(), buffer);
        assert_eq!(prepared, rx.recv().await.unwrap().bytes);
    }

    #[tokio::test]
    async fn local_lane_encoding_keeps_the_application_body_unchanged() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let writer = super::SharedWriter::new(tx);
        let data = b"opaque sealed payload";
        for flags in [
            0,
            veil_proto::ipc::IPC_SEND_FLAG_REQUIRE_ACK,
            veil_proto::ipc::IPC_SEND_FLAG_ANONYMOUS_AUTHENTICATED,
            veil_proto::ipc::IPC_SEND_FLAG_RELAY_CONTROL_COMPAT,
            veil_proto::ipc::IPC_SEND_FLAG_RELAY_REALTIME
                | veil_proto::ipc::IPC_SEND_FLAG_RELAY_MEDIA_SEALED,
        ] {
            writer
                .write_app_ipc_send_owned(&[1; 32], &[2; 32], &[3; 32], 13, flags, data)
                .await
                .unwrap();
            let legacy = rx.recv().await.unwrap().bytes;
            let legacy_header = veil_proto::codec::decode_header(&legacy).unwrap();
            let source_data = flags
                & (veil_proto::ipc::IPC_SEND_FLAG_RELAY_REALTIME
                    | veil_proto::ipc::IPC_SEND_FLAG_RELAY_CONTROL_COMPAT)
                == 0;
            assert_eq!(
                veil_proto::ipc::ipc_local_source_lane(&legacy_header),
                if source_data {
                    veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
                } else {
                    veil_proto::priority::INTERACTIVE
                },
                "ordinary authored data keeps its origin; controls/media keep their legacy path"
            );
            if !source_data {
                assert_eq!(legacy_header.flags, 0);
            }
            let payload =
                veil_proto::AppIpcSendPayload::decode(&legacy[veil_proto::HEADER_SIZE..]).unwrap();
            assert_eq!(&*payload.data, data);
            assert_eq!(
                payload.require_ack,
                flags & veil_proto::ipc::IPC_SEND_FLAG_REQUIRE_ACK != 0
            );
            for lane in [0, 2, 3, veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE] {
                writer
                    .write_app_ipc_send_on_local_lane_owned(
                        lane, &[1; 32], &[2; 32], &[3; 32], 13, flags, data,
                    )
                    .await
                    .unwrap();
                let mut explicit = rx.recv().await.unwrap().bytes;
                let header = veil_proto::codec::decode_header(&explicit).unwrap();
                assert_eq!(veil_proto::ipc::ipc_local_source_lane(&header), lane);
                explicit[..veil_proto::HEADER_SIZE]
                    .copy_from_slice(&veil_proto::codec::encode_header(&legacy_header));
                assert_eq!(
                    explicit, legacy,
                    "only the local header differs; sealing and anonymous flags survive"
                );
            }
        }
    }

    #[tokio::test]
    async fn reply_aware_app_data_retains_origin_and_reply_fields() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let writer = super::SharedWriter::new(tx);
        for flags in [
            veil_proto::ipc::IPC_SEND_FLAG_IS_REPLY,
            veil_proto::ipc::IPC_SEND_FLAG_ANONYMOUS_AUTHENTICATED
                | veil_proto::ipc::IPC_SEND_FLAG_EXPECT_REPLY,
        ] {
            writer
                .write_app_ipc_send_reply_aware(
                    &[1; 32],
                    &[2; 32],
                    &[3; 32],
                    13,
                    flags,
                    987,
                    42,
                    b"reply bytes",
                )
                .await
                .unwrap();
            let bytes = rx.recv().await.unwrap().bytes;
            let header = veil_proto::codec::decode_header(&bytes).unwrap();
            assert_eq!(
                veil_proto::ipc::ipc_local_source_lane(&header),
                veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE
            );
            let payload =
                veil_proto::AppIpcSendPayload::decode(&bytes[veil_proto::HEADER_SIZE..]).unwrap();
            assert_eq!(&*payload.data, b"reply bytes");
            assert_eq!(payload.reply_id, 987);
            assert_eq!(payload.reply_endpoint_id, 42);
        }
    }

    /// A write half that accepts nothing, ever — a peer that has stopped
    /// reading with its buffer full.
    struct StalledWriter;

    impl tokio::io::AsyncWrite for StalledWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// The writer must give up on a peer that has stopped reading.
    ///
    /// `write_all` had no deadline, so the task and its socket stayed alive
    /// for the life of the process — long after the client and every handle
    /// were gone (report9 V-14). Aborting the task on client drop is NOT the
    /// fix: the write half is shared with `AppHandle`s that outlive it.
    ///
    /// Paused clock, so this costs no wall time and still exercises the real
    /// deadline rather than a shortened one.
    #[tokio::test(start_paused = true)]
    async fn the_writer_gives_up_on_a_peer_that_stopped_reading() {
        let (tx, rx) = mpsc::channel::<IpcWriterFrame>(4);
        let task = tokio::spawn(run_writer_task(StalledWriter, rx));
        tx.send(vec![1, 2, 3].into()).await.expect("queued");
        // Held open on purpose: the task must end because the WRITE gave up,
        // not because the channel closed.
        let finished = tokio::time::timeout(WRITE_DEADLINE * 3, task).await;
        assert!(
            finished.is_ok(),
            "the writer is still holding the socket for a peer that will \
             never read it"
        );
        drop(tx);
    }

    /// And a writer whose peer reads keeps going — a deadline that fired on
    /// everything would pass the test above and break every send.
    #[tokio::test(start_paused = true)]
    async fn a_writer_whose_peer_reads_keeps_serving() {
        let (tx, rx) = mpsc::channel::<IpcWriterFrame>(4);
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(run_writer_task(client, rx));
        tx.send(vec![7, 7, 7].into()).await.expect("queued");
        let mut got = [0u8; 3];
        tokio::io::AsyncReadExt::read_exact(&mut server, &mut got)
            .await
            .expect("the frame must arrive");
        assert_eq!(got, [7, 7, 7]);
        drop(tx);
        tokio::time::timeout(WRITE_DEADLINE, task)
            .await
            .expect("the task ends when its channel closes")
            .expect("no panic");
    }

    /// Record each native write invocation, not merely the final byte stream,
    /// to distinguish coalescing from the older drain-with-separate-writes.
    struct RecordingWriter {
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        // Optional first-write prefix followed by I/O error.
        fail_after: Option<usize>,
        shut_down: Arc<std::sync::atomic::AtomicBool>,
    }

    impl tokio::io::AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            let count = match self.fail_after {
                Some(0) => {
                    return std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
                }
                Some(n) => {
                    let n = n.min(buf.len());
                    self.fail_after = Some(self.fail_after.unwrap() - n);
                    n
                }
                None => buf.len(),
            };
            self.writes.lock().unwrap().push(buf[..count].to_vec());
            std::task::Poll::Ready(Ok(count))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.shut_down
                .store(true, std::sync::atomic::Ordering::Relaxed);
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn stream_writer_frame(byte: u8) -> IpcWriterFrame {
        encode_frame(
            LocalAppMsg::StreamData as u16,
            &veil_proto::StreamDataPayload {
                stream_id: 7,
                data: vec![byte; 2048],
            }
            .encode(),
        )
        .into()
    }

    #[tokio::test(start_paused = true)]
    async fn writer_batches_only_adjacent_stream_frames_without_crossing_barriers() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shut_down = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel(64);
        let mut expected = Vec::new();
        for i in 0..20 {
            let f = stream_writer_frame(i);
            expected.push(f.bytes.clone());
            tx.send(f).await.unwrap();
        }
        let control: IpcWriterFrame = encode_frame(
            LocalAppMsg::StreamClose as u16,
            &veil_proto::StreamClosePayload { stream_id: 7 }.encode(),
        )
        .into();
        expected.push(control.bytes.clone());
        tx.send(control).await.unwrap();
        let f = stream_writer_frame(21);
        expected.push(f.bytes.clone());
        tx.send(f).await.unwrap();
        // Even an otherwise eligible stream frame with a deadline is a
        // barrier. Verify that the expired frame is not written in the batch.
        let counter = Arc::new(AtomicU64::new(0));
        let mut expired = stream_writer_frame(22);
        expired.deadline = Some(tokio::time::Instant::now());
        expired.prewrite_expirations = Some(counter.clone());
        tx.send(expired).await.unwrap();
        for i in [23, 24] {
            let f = stream_writer_frame(i);
            expected.push(f.bytes.clone());
            tx.send(f).await.unwrap();
        }
        drop(tx);
        run_writer_task_with_batching(
            RecordingWriter {
                writes: writes.clone(),
                fail_after: None,
                shut_down: shut_down.clone(),
            },
            rx,
            true,
        )
        .await;
        let got = writes.lock().unwrap();
        assert_eq!(got.concat(), expected.concat());
        assert_eq!(
            got.as_slice(),
            [
                expected[..16].concat(),
                expected[16..20].concat(),
                expected[20].clone(),
                expected[21].clone(),
                expected[22..24].concat(),
            ]
        );
        assert!(got.iter().all(|b| b.len() <= 64 * 1024));
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        assert!(shut_down.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn writer_batch_partial_failure_retires_connection_without_retrying() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let shut_down = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel(8);
        let f = stream_writer_frame(1);
        let expected_prefix = f.bytes[..31].to_vec();
        tx.send(f).await.unwrap();
        tx.send(stream_writer_frame(2)).await.unwrap();
        tx.send(stream_writer_frame(3)).await.unwrap();
        drop(tx);
        run_writer_task_with_batching(
            RecordingWriter {
                writes: writes.clone(),
                fail_after: Some(31),
                shut_down: shut_down.clone(),
            },
            rx,
            true,
        )
        .await;
        assert_eq!(*writes.lock().unwrap(), vec![expected_prefix]);
        assert!(shut_down.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn writer_batch_timeout_retires_connection() {
        let (tx, rx) = mpsc::channel(4);
        tx.send(stream_writer_frame(1)).await.unwrap();
        tx.send(stream_writer_frame(2)).await.unwrap();
        let task = tokio::spawn(run_writer_task_with_batching(StalledWriter, rx, true));
        tokio::time::timeout(WRITE_DEADLINE * 3, task)
            .await
            .expect("a stalled batch must not retain the connection")
            .unwrap();
        assert!(tx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn writer_does_not_wait_to_fill_a_batch() {
        let (tx, rx) = mpsc::channel(4);
        let (client, mut server) = tokio::io::duplex(8192);
        let task = tokio::spawn(run_writer_task_with_batching(client, rx, true));
        let f = stream_writer_frame(1);
        let expected = f.bytes.clone();
        tx.send(f).await.unwrap();
        let mut got = vec![0; expected.len()];
        tokio::time::timeout(
            std::time::Duration::from_millis(10),
            tokio::io::AsyncReadExt::read_exact(&mut server, &mut got),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(got, expected);
        drop(tx);
        task.await.unwrap();
    }

    #[test]
    fn stream_ingress_packs_small_fragments_without_expanding_slots() {
        let (tx, mut rx) = mpsc::channel(2);
        let mut ingress = StreamIngress::new(tx);
        let expected: Vec<_> = (0..2 * STREAM_INGRESS_BATCH_BYTES)
            .map(|i| (i % 251) as u8)
            .collect();

        // The old one-event-per-fragment queue would close on byte 3.
        for byte in &expected {
            assert_eq!(ingress.push_data(vec![*byte]), Ok(()));
        }
        assert_eq!(ingress.push_data(vec![9]), Err(StreamIngressError::Full));

        let mut actual = Vec::new();
        for _ in 0..2 {
            let StreamEvent::Data(batch) = rx.try_recv().unwrap() else {
                panic!("unexpected close");
            };
            let bytes = batch.into_bytes();
            assert_eq!(bytes.len(), STREAM_INGRESS_BATCH_BYTES);
            actual.extend(bytes);
        }
        assert_eq!(actual, expected);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[test]
    fn stream_ingress_tail_taken_by_reader_is_not_reused() {
        let (tx, mut rx) = mpsc::channel(2);
        let mut ingress = StreamIngress::new(tx);
        assert_eq!(ingress.push_data(vec![1, 2]), Ok(()));
        let StreamEvent::Data(first) = rx.try_recv().unwrap() else {
            panic!("unexpected close");
        };
        // While an event is still owned by the reader, an append is safe
        // and serialised with take(); after take it must use a fresh event.
        assert_eq!(ingress.push_data(vec![3]), Ok(()));
        assert_eq!(first.into_bytes(), vec![1, 2, 3]);
        assert_eq!(ingress.push_data(vec![4, 5]), Ok(()));
        ingress.try_send_close();
        let StreamEvent::Data(second) = rx.try_recv().unwrap() else {
            panic!("unexpected close");
        };
        assert_eq!(second.into_bytes(), vec![4, 5]);
        assert!(matches!(rx.try_recv(), Ok(StreamEvent::Close)));
    }

    #[test]
    fn stream_ingress_preserves_large_legacy_frame_order_and_ignores_empty() {
        let (tx, mut rx) = mpsc::channel(2);
        let mut ingress = StreamIngress::new(tx);
        assert_eq!(ingress.push_data(Vec::new()), Ok(()));
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let prefix = vec![7; 13];
        let large = vec![8; 4 * STREAM_INGRESS_BATCH_BYTES];
        assert_eq!(ingress.push_data(prefix.clone()), Ok(()));
        assert_eq!(ingress.push_data(large.clone()), Ok(()));
        let mut actual = Vec::new();
        for _ in 0..2 {
            let StreamEvent::Data(batch) = rx.try_recv().unwrap() else {
                panic!("unexpected close");
            };
            actual.extend(batch.into_bytes());
        }
        let mut expected = prefix;
        expected.extend(large);
        assert_eq!(actual, expected);
        drop(rx);
        assert_eq!(ingress.push_data(vec![9]), Err(StreamIngressError::Closed));
    }

    /// audit cycle-6 (P3 review): consume-one FIFO matching must NOT misroute a
    /// reply. With queue [abandoned_A, live_B], the FIRST StreamOpenOk (which by
    /// FIFO belongs to A) must be discarded — NOT delivered to B — and B's own
    /// (second) reply must then reach B. This replicates the StreamOpenOk
    /// handler's pop_front + is_closed-discard logic.
    #[test]
    fn consume_one_discards_abandoned_reply_does_not_misroute() {
        let mut q: std::collections::VecDeque<PendingStreamOpen> =
            std::collections::VecDeque::new();

        // Front waiter A abandoned (timed out / cancelled): drop its receiver.
        let (tx_a, rx_a) = tokio::sync::oneshot::channel::<Result<u32, ClientError>>();
        let (data_tx_a, _data_rx_a) = mpsc::channel::<StreamEvent>(STREAM_EVENT_QUEUE_CAP);
        drop(rx_a);
        q.push_back((tx_a, data_tx_a));

        // Live waiter B.
        let (tx_b, mut rx_b) = tokio::sync::oneshot::channel::<Result<u32, ClientError>>();
        let (data_tx_b, _data_rx_b) = mpsc::channel::<StreamEvent>(STREAM_EVENT_QUEUE_CAP);
        q.push_back((tx_b, data_tx_b));

        // Reply #1 (FIFO → A's): pop front, A is closed → discard.
        let (tx, _data_tx) = q.pop_front().expect("front A");
        assert!(tx.is_closed(), "A abandoned");
        // (handler would discard here — do nothing)

        // B must NOT have received A's reply (no misroute).
        assert!(
            matches!(
                rx_b.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "B must not be mis-delivered A's reply",
        );

        // Reply #2 (FIFO → B's): pop front, B is live → deliver stream_id 100.
        let (tx, _data_tx) = q.pop_front().expect("front B");
        assert!(!tx.is_closed(), "B live");
        let _ = tx.send(Ok(100));

        assert_eq!(
            rx_b.try_recv().unwrap().unwrap(),
            100,
            "B gets its OWN reply"
        );
        assert!(q.is_empty());
    }

    /// request_id rollout: a node that echoes the id may answer OUT OF ORDER
    /// (it spawns slow handlers). `take_pending` must route each reply to its
    /// own waiter by id, never positionally.
    #[test]
    fn take_pending_matches_by_id_out_of_order() {
        let mut q: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u32>)> =
            std::collections::VecDeque::new();
        let (tx_slow, rx_slow) = tokio::sync::oneshot::channel::<u32>();
        let (tx_fast, rx_fast) = tokio::sync::oneshot::channel::<u32>();
        q.push_back((7, tx_slow)); // enqueued first (slow), id 7
        q.push_back((8, tx_fast)); // enqueued second (fast), id 8

        // The fast reply (id 8) arrives FIRST — must reach the fast waiter,
        // NOT the front-of-queue slow one.
        let tx = take_pending(&mut q, 8).expect("id 8 present");
        let _ = tx.send(88);
        assert_eq!(rx_fast.blocking_recv().unwrap(), 88);
        assert_eq!(q.len(), 1, "only the slow waiter remains");

        // Then the slow reply (id 7).
        let tx = take_pending(&mut q, 7).expect("id 7 present");
        let _ = tx.send(77);
        assert_eq!(rx_slow.blocking_recv().unwrap(), 77);
        assert!(q.is_empty());
    }

    /// Backward compatibility: a legacy node echoes request_id = 0. `take_pending`
    /// must fall back to FIFO so an unchanged node keeps working unmodified.
    #[test]
    fn take_pending_zero_id_is_fifo() {
        let mut q: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u32>)> =
            std::collections::VecDeque::new();
        let (tx_a, rx_a) = tokio::sync::oneshot::channel::<u32>();
        let (tx_b, _rx_b) = tokio::sync::oneshot::channel::<u32>();
        q.push_back((1, tx_a));
        q.push_back((2, tx_b));

        // id 0 → pop the front waiter regardless of id.
        let tx = take_pending(&mut q, 0).expect("front");
        let _ = tx.send(11);
        assert_eq!(rx_a.blocking_recv().unwrap(), 11);
        assert_eq!(q.len(), 1);
    }

    /// A reply whose waiter already timed out (receiver dropped) must be
    /// discarded exactly-once by id — never handed to a different live caller.
    #[test]
    fn take_pending_discards_abandoned_waiter() {
        let mut q: std::collections::VecDeque<(u32, tokio::sync::oneshot::Sender<u32>)> =
            std::collections::VecDeque::new();
        let (tx_dead, rx_dead) = tokio::sync::oneshot::channel::<u32>();
        let (tx_live, _rx_live) = tokio::sync::oneshot::channel::<u32>();
        q.push_back((5, tx_dead));
        q.push_back((6, tx_live));
        drop(rx_dead); // caller for id 5 gave up

        // The id-5 reply lands: waiter is closed → take_pending returns None
        // (discarded), the live id-6 waiter is untouched.
        assert!(
            take_pending(&mut q, 5).is_none(),
            "abandoned id 5 discarded"
        );
        assert_eq!(q.len(), 1, "live id 6 still queued");
        assert!(take_pending(&mut q, 6).is_some(), "id 6 intact");
    }
}
