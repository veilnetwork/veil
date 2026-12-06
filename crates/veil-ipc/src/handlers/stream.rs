//! `STREAM_OPEN` handler — open a new reliable bidirectional byte stream
//! to a local app endpoint.
//!
//! Stages: per-client open-quota gate → decode `StreamOpenPayload` →
//! resolve target `(app_id, endpoint_id)` to the receiving endpoint's
//! sender → reserve a `stream_id` in the global `IpcStreamTable` → claim
//! ownership on this connection (so cross-client hijack via a guessed
//! `stream_id` is impossible) → reply `STREAM_OPEN_OK` with initial window.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use veil_app::registry::AppEndpointRegistry;
use veil_proto::{
    FrameFamily, LocalAppMsg, STREAM_INITIAL_WINDOW, StreamOpenErrPayload, StreamOpenOkPayload,
    StreamOpenPayload,
    app::{AppClosePayload, AppDataPayload, AppOpenPayload, close_reason, receipt_status},
    codec::encode_header,
    family::AppMsg,
    header::{FrameHeader, priority},
    stream_open_err,
};
use veil_types::FrameBroadcaster;

use crate::bridge::{IpcStreamBridge, VeilStreamRxMap};
use crate::server::IpcClientState;
use crate::streams::{IpcStreamTable, encode_stream_close, encode_stream_data};
use crate::transport::IpcWriteHalf;

/// How long `handle_stream_open_remote` waits for the remote node's
/// `AppReceipt` after sending `AppOpen` before giving up. Mirrors
/// `VeilConnector`'s `OPEN_RECEIPT_TIMEOUT`.
const OPEN_RECEIPT_TIMEOUT: Duration = Duration::from_secs(5);

/// How many wire-stream ids an open will try before giving up.
///
/// Only ever exceeds one after the `u32` counter has wrapped and landed on a
/// run of ids still live for the same peer. Sixty-four consecutive collisions
/// means the node holds at least that many concurrent streams to one peer in
/// exactly that region of the id space — at which point refusing is far better
/// than displacing one of them.
const WIRE_ID_PROBES: u32 = 64;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_stream_open(
    wh: &mut IpcWriteHalf,
    body: &[u8],
    req_id: u32,
    client_state: &mut IpcClientState,
    app_registry: &AppEndpointRegistry,
    stream_table: &IpcStreamTable,
    src_node_id: &[u8; 32],
    session_tx_registry: Option<Arc<dyn FrameBroadcaster>>,
    stream_bridge: Option<&IpcStreamBridge>,
    spawn_sem: &Arc<tokio::sync::Semaphore>,
    reply_tx: &mpsc::Sender<crate::server::LoopReply>,
) -> std::io::Result<()> {
    // `req_id` echo discipline: StreamOpenOk/Err replies for one connection
    // may come from BOTH the inline path (local opens) and spawned tasks
    // (remote opens). The id-stamping client matches replies by id, so when
    // `req_id != 0` EVERY reply — inline or spawned, ok or err — must echo
    // it; a single id-less reply would fall back to positional FIFO and could
    // be matched to the wrong waiter. Legacy clients stamp 0 and everything
    // stays inline + in-order.

    // Per-client stream-open quota: refuse new opens once the cumulative
    // count for this IPC session reaches the cap, even if the global
    // `MAX_TOTAL_STREAMS` still has room.  Without this check a single
    // misbehaving local app can exhaust the global pool and starve every
    // other client on the same node.
    if client_state.stream_quota_exhausted() {
        return reply_stream_open_err(wh, req_id, stream_open_err::CAPACITY_REACHED).await;
    }

    let p = match StreamOpenPayload::decode(body) {
        Ok(p) => p,
        Err(_) => {
            return reply_stream_open_err(wh, req_id, stream_open_err::NOT_FOUND).await;
        }
    };

    // Cross-node STREAM_OPEN: `dst_node_id` is a remote peer. Implemented via
    // the wire AppOpen/AppData/AppClose machinery + a per-stream bridge task —
    // see `open_remote_stream` (the path mirrors
    // `veil_proxy::VeilConnector`, which has used the same building blocks
    // for the proxy surfaces since Epic 33). Plan + history:
    // `docs/en/PLAN_IPC_STREAM_FORWARDING.md` (Phases 2-4, 2026-06-03).
    if p.dst_node_id != *src_node_id {
        // Cross-node STREAM_OPEN. When the daemon has wired the stream bridge
        // (the shared veil_stream_rx / pending_receipts tables + the wire
        // stream-id counter) AND a session-tx broadcaster is available, forward
        // the open onto the wire `AppOpen`/`AppData`/`AppClose` machinery.
        // Otherwise (tests / setups without a full NodeRuntime) surface the
        // documented `REMOTE_NOT_IMPLEMENTED` so callers get a clean error
        // rather than a hang.
        return match (session_tx_registry, stream_bridge) {
            (Some(broadcaster), Some(bridge)) => {
                // Remote opens await the peer's AppReceipt (up to 5 s) — the
                // seconds-class arc of audit V. With a non-zero req_id and a
                // free spawn slot, run it off-loop so it can't freeze the
                // connection; ownership claiming (which needs `&mut
                // client_state`) is carried back to the loop via
                // `LoopReply::RemoteStreamOpened`.
                if req_id != 0
                    && let Ok(permit) = Arc::clone(spawn_sem).try_acquire_owned()
                {
                    // Reserve the per-session quota at REQUEST time: N spawned
                    // opens in flight may not overshoot the cap. Failed
                    // attempts consume quota (conservative; the cap only
                    // guards pool exhaustion).
                    client_state.record_stream_opened();
                    let delivery_tx = client_state.delivery_tx_clone();
                    let stream_table = stream_table.clone();
                    let bridge = bridge.clone();
                    let reply_tx = reply_tx.clone();
                    let local_node_id = *src_node_id;
                    tokio::spawn(async move {
                        let _permit = permit;
                        let msg = match open_remote_stream(
                            &p,
                            &local_node_id,
                            delivery_tx,
                            &stream_table,
                            Arc::clone(&broadcaster),
                            &bridge,
                        )
                        .await
                        {
                            Ok(ipc_stream_id) => {
                                let ok = StreamOpenOkPayload {
                                    stream_id: ipc_stream_id,
                                    initial_window: STREAM_INITIAL_WINDOW,
                                };
                                crate::server::LoopReply::RemoteStreamOpened {
                                    ipc_stream_id,
                                    frame: crate::frame_io::encode_reply_frame_id(
                                        LocalAppMsg::StreamOpenOk as u16,
                                        req_id,
                                        &ok.encode(),
                                    ),
                                    // The remote has ACCEPTED and the table slot
                                    // is reserved, but nothing OWNS the stream
                                    // until the loop claims it — and the
                                    // disconnect sweep only walks claimed ids.
                                    // Ship the teardown with the message so
                                    // every way the message can go unacted-on
                                    // (send error, or still buffered when the
                                    // loop exits) closes the stream instead of
                                    // orphaning it for 300-360 s. See
                                    // `RemoteStreamGuard`.
                                    guard: crate::server::RemoteStreamGuard::new(
                                        ipc_stream_id,
                                        stream_table.clone(),
                                        Some(broadcaster),
                                        Some(bridge.clone()),
                                    ),
                                }
                            }
                            Err(code) => crate::server::LoopReply::Frame(
                                crate::frame_io::encode_reply_frame_id(
                                    LocalAppMsg::StreamOpenErr as u16,
                                    req_id,
                                    &StreamOpenErrPayload { error_code: code }.encode(),
                                ),
                            ),
                        };
                        // Deliberately not checking the return code: the error
                        // case drops `msg`, and dropping the guard inside it is
                        // exactly the teardown. Checking would cover only this
                        // one of the two ways the reply can be lost.
                        let _ = reply_tx.send(msg).await;
                    });
                    Ok(())
                } else {
                    handle_stream_open_remote(
                        wh,
                        req_id,
                        &p,
                        src_node_id,
                        client_state,
                        stream_table,
                        broadcaster,
                        bridge,
                    )
                    .await
                }
            }
            _ => reply_stream_open_err(wh, req_id, stream_open_err::REMOTE_NOT_IMPLEMENTED).await,
        };
    }

    let b_tx = match app_registry.get_sender(p.app_id, p.endpoint_id) {
        Some(tx) => tx,
        None => {
            return reply_stream_open_err(wh, req_id, stream_open_err::NOT_FOUND).await;
        }
    };

    let Some(stream_id) = stream_table.open_local(
        client_state.delivery_tx_clone(),
        b_tx,
        *src_node_id,
        p.initial_window,
    ) else {
        return reply_stream_open_err(wh, req_id, stream_open_err::CAPACITY_REACHED).await;
    };
    client_state.record_stream_opened();
    // Claim opener-side ownership so cross-client hijack via a known /
    // guessed `stream_id` is prevented downstream.  The acceptor side
    // claims its own ownership separately inside the per-endpoint
    // forwarder when it translates `AppMessage::StreamOpen` into a
    // `STREAM_OPEN_INBOUND` IPC frame.
    client_state.claim_stream_opener(stream_id);

    let ok = StreamOpenOkPayload {
        stream_id,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    crate::frame_io::write_frame_wh_id(
        wh,
        FrameFamily::LocalApp as u8,
        LocalAppMsg::StreamOpenOk as u16,
        req_id,
        &ok.encode(),
    )
    .await
}

// ── Cross-node (remote) STREAM_OPEN ───────────────────────────────────────────

/// Open a stream to an endpoint on a **remote** node by bridging the IPC
/// `STREAM_OPEN` onto the wire `AppOpen`/`AppData`/`AppClose` machinery — the
/// same path `veil_proxy::VeilConnector` uses for the proxy surfaces.
///
/// Flow: allocate a wire stream-id from the shared counter → register the
/// inbound-data channel + receipt waiter → send `AppOpen` → await `AppReceipt`
/// (5 s) → on ACCEPTED, reserve the IPC stream-id, spawn the inbound bridge
/// task, and reply `STREAM_OPEN_OK`. Every failure path deregisters the bridge
/// tables and replies a distinct `STREAM_OPEN_ERR` code (never a silent hang).
async fn handle_stream_open_remote(
    wh: &mut IpcWriteHalf,
    req_id: u32,
    p: &StreamOpenPayload,
    local_node_id: &[u8; 32],
    client_state: &mut IpcClientState,
    stream_table: &IpcStreamTable,
    broadcaster: Arc<dyn FrameBroadcaster>,
    bridge: &IpcStreamBridge,
) -> std::io::Result<()> {
    let delivery_tx = client_state.delivery_tx_clone();
    match open_remote_stream(
        p,
        local_node_id,
        delivery_tx,
        stream_table,
        broadcaster,
        bridge,
    )
    .await
    {
        Ok(ipc_stream_id) => {
            client_state.record_stream_opened();
            client_state.claim_stream_opener(ipc_stream_id);
            let ok = StreamOpenOkPayload {
                stream_id: ipc_stream_id,
                initial_window: STREAM_INITIAL_WINDOW,
            };
            crate::frame_io::write_frame_wh_id(
                wh,
                FrameFamily::LocalApp as u8,
                LocalAppMsg::StreamOpenOk as u16,
                req_id,
                &ok.encode(),
            )
            .await
        }
        Err(code) => reply_stream_open_err(wh, req_id, code).await,
    }
}

/// Resolve only through the verified live-session index. Explicit device
/// targets and legacy identity-keyed sessions retain their exact route.
fn stream_session_peer(broadcaster: &dyn FrameBroadcaster, dst: [u8; 32]) -> [u8; 32] {
    let devices = broadcaster.devices_of(&dst);
    if devices.is_empty() {
        return dst;
    }
    let active = broadcaster.active_node_ids();
    if active.contains(&dst) {
        return dst;
    }
    devices
        .into_iter()
        .filter(|peer| *peer != [0; 32] && active.contains(peer))
        .min()
        .unwrap_or(dst)
}

/// Core of the cross-node open — everything except the per-connection pieces
/// (ownership claim + reply write), so it can run either inline on the
/// connection loop or in a spawned task (request-id concurrency). On success
/// the inbound bridge task is already running and the IPC stream-id is
/// reserved; the CALLER must claim opener ownership before the client learns
/// the id. On failure every registration is rolled back and the
/// `stream_open_err` code is returned.
async fn open_remote_stream(
    p: &StreamOpenPayload,
    local_node_id: &[u8; 32],
    delivery_tx: crate::server::DeliveryQueueTx,
    stream_table: &IpcStreamTable,
    broadcaster: Arc<dyn FrameBroadcaster>,
    bridge: &IpcStreamBridge,
) -> Result<u32, u16> {
    // Bind identity-addressed streams to ONE verified live device before
    // registering receipts or data. Fan-out would mix independent endpoints.
    let dst = stream_session_peer(broadcaster.as_ref(), p.dst_node_id);
    // Take an id that is FREE for this destination.
    //
    // The counter is shared by every local stream surface, and the wire
    // number belongs to the opener's half of this verified device pair.
    // The sequence wraps after two billion opens; the key includes
    // the node id, so a wrap can only collide with a stream to the SAME peer —
    // but `insert` replaces, so that collision silently stole a live stream's
    // receipt waiter and inbound route, and the two owners need not be the
    // same local app (report9 V-19). Probing costs one map lookup per open and
    // is only ever more than one after a wrap.
    let mut allocated = None;
    for _ in 0..WIRE_ID_PROBES {
        let candidate =
            veil_proto::app::next_app_stream_id(&bridge.wire_stream_counter, local_node_id, &dst);
        let receipt_taken = bridge
            .pending_receipts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(dst, candidate));
        if receipt_taken {
            continue;
        }
        let route_taken = bridge
            .veil_stream_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&(dst, candidate));
        if route_taken {
            continue;
        }
        allocated = Some(candidate);
        break;
    }
    // Every probed id is in use for this peer. Refusing is the honest answer:
    // the alternative is displacing a stream that is still running.
    let Some(wire_stream_id) = allocated else {
        return Err(stream_open_err::CAPACITY_REACHED);
    };

    // Register the receipt waiter + inbound data channel BEFORE sending AppOpen
    // so a fast remote cannot reply before we are listening.
    let (receipt_tx, receipt_rx) = oneshot::channel::<u8>();
    bridge
        .pending_receipts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((dst, wire_stream_id), receipt_tx);
    let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(veil_proto::budget::PROXY_STREAM_CHANNEL_CAP);
    bridge
        .veil_stream_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert((dst, wire_stream_id), data_tx);

    // Send AppOpen to the remote node.
    if !send_app_open(
        broadcaster.as_ref(),
        &dst,
        wire_stream_id,
        p.app_id,
        p.endpoint_id,
    )
    .await
    {
        deregister_wire_stream(bridge, &dst, wire_stream_id);
        return Err(stream_open_err::NO_SESSION);
    }

    // Await the open receipt.
    let status = match tokio::time::timeout(OPEN_RECEIPT_TIMEOUT, receipt_rx).await {
        Ok(Ok(status)) => status,
        // Timeout, or the dispatcher dropped the waiter without a status.
        Ok(Err(_)) | Err(_) => {
            deregister_wire_stream(bridge, &dst, wire_stream_id);
            return Err(stream_open_err::REMOTE_TIMEOUT);
        }
    };
    if status != receipt_status::ACCEPTED {
        deregister_wire_stream(bridge, &dst, wire_stream_id);
        return Err(stream_open_err::REFUSED);
    }

    // Accepted — reserve the IPC-facing stream-id + outbound route.
    let Some(ipc_stream_id) =
        stream_table.open_remote(dst, wire_stream_id, p.app_id, p.endpoint_id)
    else {
        // The remote already ACCEPTED (it holds wire-side stream state), but we
        // cannot reserve a local IPC stream-id (table at capacity). Tell the
        // remote to release its half before tearing down our registrations,
        // otherwise it leaks the accepted stream until its own idle reaper.
        send_app_close(
            broadcaster.as_ref(),
            &dst,
            wire_stream_id,
            p.app_id,
            p.endpoint_id,
        );
        deregister_wire_stream(bridge, &dst, wire_stream_id);
        return Err(stream_open_err::CAPACITY_REACHED);
    };

    // Spawn the inbound bridge: remote AppData (routed by the dispatcher into
    // `data_rx`) → IPC STREAM_DATA frames pushed to this client's delivery
    // channel; tears down + emits STREAM_CLOSE when the remote side closes.
    tokio::spawn(run_remote_stream_bridge(
        data_rx,
        delivery_tx,
        ipc_stream_id,
        dst,
        wire_stream_id,
        p.app_id,
        p.endpoint_id,
        Arc::clone(&bridge.veil_stream_rx),
        stream_table.clone(),
        Arc::clone(&broadcaster),
    ));

    Ok(ipc_stream_id)
}

/// Inbound pump for a remote-bound stream: forwards bytes the dispatcher routes
/// into `data_rx` to the IPC client as `STREAM_DATA` frames. Exits when the
/// remote closes (the dispatcher drops the sender) or the client's delivery
/// channel is gone, cleaning up the bridge tables and — if it was the first to
/// close the stream — notifying the client with a `STREAM_CLOSE`.
// Threads the per-stream identity (dst/wire/app/endpoint) plus the broadcaster
// needed to emit a wire AppClose on local-backpressure teardown; splitting into
// a struct would obscure the plain spawn call site for no real benefit.
#[allow(clippy::too_many_arguments)]
async fn run_remote_stream_bridge(
    mut data_rx: mpsc::Receiver<Vec<u8>>,
    delivery_tx: impl Into<crate::server::DeliveryQueueTx>,
    ipc_stream_id: u32,
    dst_node_id: [u8; 32],
    wire_stream_id: u32,
    app_id: [u8; 32],
    endpoint_id: u32,
    veil_stream_rx: VeilStreamRxMap,
    stream_table: IpcStreamTable,
    broadcaster: Arc<dyn FrameBroadcaster>,
) {
    let delivery_tx = delivery_tx.into();
    let mut local_backpressure = false;
    while let Some(data) = data_rx.recv().await {
        let frame = encode_stream_data(ipc_stream_id, &data);
        if let Err(error) = delivery_tx.try_send(frame) {
            // The client cannot consume this frame. Do not include a stream
            // id, address or frame bytes in the reason recorded by the node.
            let cause = match error {
                mpsc::error::TrySendError::Full(_) => "ipc_delivery_queue_full",
                mpsc::error::TrySendError::Closed(_) => "ipc_delivery_receiver_gone",
            };
            log::warn!("direct_stream_close cause={cause}");
            local_backpressure = true;
            break;
        }
    }
    // `data_rx` closed: the dispatcher dropped the sender on inbound AppClose
    // (remote-initiated close) or we broke out on local backpressure. Remove our
    // registration and, if WE are the side that closes the table entry first
    // (i.e. the local STREAM_CLOSE arm has not already removed it), notify the
    // client.
    veil_stream_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(dst_node_id, wire_stream_id));
    if stream_table.close_remote(ipc_stream_id).is_some() {
        let _ = delivery_tx.try_send(encode_stream_close(ipc_stream_id));
    }
    // If we tore the stream down because the LOCAL client stopped reading
    // (backpressure), the remote peer's wire-side stream is still OPEN — it never
    // saw an AppClose. Send one now so the peer releases its half immediately
    // instead of leaking the wire stream until its own idle reaper fires.
    // (When `data_rx` simply closed, the remote already initiated the close, so
    // no AppClose is owed — mirrors the capacity-reached path above.)
    if local_backpressure {
        send_app_close(
            broadcaster.as_ref(),
            &dst_node_id,
            wire_stream_id,
            app_id,
            endpoint_id,
        );
    }
}

/// Reply a `STREAM_OPEN_ERR` with `code`.
async fn reply_stream_open_err(
    wh: &mut IpcWriteHalf,
    req_id: u32,
    code: u16,
) -> std::io::Result<()> {
    let err = StreamOpenErrPayload { error_code: code };
    crate::frame_io::write_frame_wh_id(
        wh,
        FrameFamily::LocalApp as u8,
        LocalAppMsg::StreamOpenErr as u16,
        req_id,
        &err.encode(),
    )
    .await
}

/// Drop the receipt waiter + inbound-data registration for a wire stream that
/// failed to open (so a rejected/timed-out open leaks nothing).
fn deregister_wire_stream(bridge: &IpcStreamBridge, dst: &[u8; 32], wire_stream_id: u32) {
    bridge
        .pending_receipts
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(*dst, wire_stream_id));
    bridge
        .veil_stream_rx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&(*dst, wire_stream_id));
}

// ── Wire-frame encoders (shared with the server dispatch loop) ─────────────────

/// Encode + send an `AppOpen` frame on `wire_stream_id`. Returns `false` if
/// there is no session to `dst` (the send was dropped).
pub(crate) async fn send_app_open(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    app_id: [u8; 32],
    endpoint_id: u32,
) -> bool {
    let body = AppOpenPayload {
        app_id,
        endpoint_id,
        flags: 0,
    }
    .encode();
    send_app_frame_wait(broadcaster, dst, wire_stream_id, AppMsg::AppOpen, &body).await
}

/// Packetize a reliable byte-stream write before committing it to the session.
/// Segment boundaries are not byte-stream message boundaries. Keep one write
/// deadline and ordering; a partial failed write closes the stream at caller.
pub(crate) async fn send_app_data(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    app_id: [u8; 32],
    endpoint_id: u32,
    data: Vec<u8>,
) -> bool {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut offset = 0;
        loop {
            let end = data
                .len()
                .min(offset + veil_proto::budget::LOCAL_STREAM_SEGMENT_DATA_BYTES);
            let body = AppDataPayload {
                app_id,
                endpoint_id,
                seq: 0, // ordering is maintained by the underlying session transport
                data: data[offset..end].to_vec(),
            }
            .encode();
            if !send_app_frame_wait(broadcaster, dst, wire_stream_id, AppMsg::AppData, &body).await
            {
                return false;
            }
            offset = end;
            if offset == data.len() {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// Encode + send an `AppClose` frame on `wire_stream_id`.
pub(crate) fn send_app_close(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    app_id: [u8; 32],
    endpoint_id: u32,
) -> bool {
    let body = AppClosePayload {
        app_id,
        endpoint_id,
        reason: close_reason::NORMAL,
    }
    .encode();
    send_app_frame(broadcaster, dst, wire_stream_id, AppMsg::AppClose, &body)
}

pub(crate) async fn send_app_close_wait(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    app_id: [u8; 32],
    endpoint_id: u32,
) -> bool {
    let body = AppClosePayload {
        app_id,
        endpoint_id,
        reason: close_reason::NORMAL,
    }
    .encode();
    send_app_frame_wait(broadcaster, dst, wire_stream_id, AppMsg::AppClose, &body).await
}

async fn send_app_frame_wait(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    msg: AppMsg,
    body: &[u8],
) -> bool {
    let frame = app_frame(wire_stream_id, msg, body);
    // Bound an unresponsive source session; false is surfaced as stream close.
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        broadcaster.send_reliable_to(dst, frame),
    )
    .await
    .unwrap_or(false)
}

/// Build the `[header || body]` wire frame for an App-family message on
/// `wire_stream_id`. Reliable byte streams use the endpoint's background source
/// lane, while the wire header stays neutral. Open/data/close MUST share a lane:
/// a faster close would overtake data still waiting in the source queue.
fn send_app_frame(
    broadcaster: &dyn FrameBroadcaster,
    dst: &[u8; 32],
    wire_stream_id: u32,
    msg: AppMsg,
    body: &[u8],
) -> bool {
    broadcaster.send_to(
        dst,
        priority::BACKGROUND,
        app_frame(wire_stream_id, msg, body),
    )
}

fn app_frame(wire_stream_id: u32, msg: AppMsg, body: &[u8]) -> Vec<u8> {
    let mut hdr = FrameHeader::new(FrameFamily::App as u8, msg as u16);
    hdr.body_len = body.len() as u32;
    hdr.stream_id = wire_stream_id;
    hdr.set_priority(priority::INTERACTIVE);
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(body);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_proto::{StreamClosePayload, StreamDataPayload, header::HEADER_SIZE};

    #[tokio::test]
    async fn segmented_stream_write_reports_partial_failure_without_resending_prefix() {
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };
        #[derive(Default)]
        struct Source {
            attempts: AtomicUsize,
            accepted: Mutex<Vec<Vec<u8>>>,
        }
        impl FrameBroadcaster for Source {
            fn send_to(&self, _: &[u8; 32], _: u8, frame: Vec<u8>) -> bool {
                if self.attempts.fetch_add(1, Ordering::SeqCst) == 1 {
                    return false;
                }
                self.accepted.lock().unwrap().push(frame);
                true
            }
            fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
            fn active_node_ids(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
        }
        let source = Source::default();
        let bytes: Vec<u8> = (0..8000).map(|n| (n % 251) as u8).collect();
        assert!(!send_app_data(&source, &[9; 32], 41, [7; 32], 5, bytes.clone()).await);
        assert_eq!(source.attempts.load(Ordering::SeqCst), 2);
        {
            let accepted = source.accepted.lock().unwrap();
            assert_eq!(accepted.len(), 1);
            let segment = AppDataPayload::decode(&accepted[0][HEADER_SIZE..]).unwrap();
            assert_eq!(segment.data, bytes[..segment.data.len()]);
            assert!(
                segment.data.len() < bytes.len(),
                "whole write was accepted as one frame"
            );
        }
        // Keep the historical empty-write behavior without a zero-progress loop.
        let empty = Source::default();
        assert!(send_app_data(&empty, &[9; 32], 41, [7; 32], 5, Vec::new()).await);
        assert_eq!(empty.attempts.load(Ordering::SeqCst), 1);
        assert!(
            AppDataPayload::decode(&empty.accepted.lock().unwrap()[0][HEADER_SIZE..])
                .unwrap()
                .data
                .is_empty()
        );
    }

    #[tokio::test]
    async fn reliable_stream_lifecycle_uses_one_local_lane_and_neutral_wire_headers() {
        use std::sync::Mutex;
        use veil_session::priority_queue::PriorityQueue;

        #[derive(Default)]
        struct Source(Mutex<Vec<(u8, Vec<u8>)>>);
        impl FrameBroadcaster for Source {
            fn send_to(&self, _: &[u8; 32], lane: u8, frame: Vec<u8>) -> bool {
                self.0.lock().unwrap().push((lane, frame));
                true
            }
            fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
            fn active_node_ids(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
        }
        let source = Source::default();
        let dst = [9; 32];
        let app = [7; 32];
        assert!(send_app_open(&source, &dst, 41, app, 5).await);
        let payload: Vec<_> = (0..33 * 2048 + 19).map(|n| (n % 251) as u8).collect();
        // One large IPC write must be packetized by the actual producer.
        assert!(send_app_data(&source, &dst, 41, app, 5, payload.clone()).await);
        assert!(send_app_close(&source, &dst, 41, app, 5));

        let mut queue = PriorityQueue::with_default_weights();
        for (lane, frame) in source.0.into_inner().unwrap() {
            let header = veil_proto::codec::decode_header(&frame).unwrap();
            assert_eq!(
                lane,
                priority::BACKGROUND,
                "a stream frame escaped the source budget"
            );
            assert_eq!(
                header.priority(),
                priority::INTERACTIVE,
                "local lane leaked onto the wire"
            );
            assert_eq!(header.stream_id, 41);
            if header.msg_type == AppMsg::AppData as u16 {
                // Include the session AEAD tag. No encrypted segment may
                // consume the old 60-KiB ordered writer exception.
                assert!(frame.len() + 16 <= 4096, "oversized source segment");
            }
            queue.push(lane, veil_bufpool::pooled_shared_from_vec(frame));
        }
        // A new local primary may pass all queued stream bytes. Afterwards the
        // entire open/data/close lifecycle must still be in its original order.
        queue.push(
            priority::REALTIME,
            veil_bufpool::pooled_shared_from_vec(vec![0xEE]),
        );
        assert_eq!(&*queue.pop().unwrap(), &[0xEE]);
        let mut opened = false;
        let mut closed = false;
        let mut bytes = Vec::new();
        while let Some(frame) = queue.pop() {
            let header = veil_proto::codec::decode_header(&frame).unwrap();
            let body = &frame[HEADER_SIZE..];
            match AppMsg::try_from(header.msg_type).unwrap() {
                AppMsg::AppOpen => {
                    assert!(!opened && !closed);
                    assert_eq!(AppOpenPayload::decode(body).unwrap().app_id, app);
                    opened = true;
                }
                AppMsg::AppData => {
                    assert!(opened && !closed);
                    let data = AppDataPayload::decode(body).unwrap();
                    assert_eq!(data.app_id, app);
                    assert_eq!(data.endpoint_id, 5);
                    bytes.extend(data.data);
                }
                AppMsg::AppClose => {
                    assert!(opened && !closed);
                    closed = true;
                }
                _ => panic!("unexpected stream frame"),
            }
        }
        assert!(opened && closed);
        assert_eq!(bytes, payload, "loss, duplication or close overtaking data");
    }

    #[tokio::test]
    async fn identity_stream_binds_one_live_device_and_matches_its_receipt_and_data() {
        use std::sync::{Mutex, atomic::AtomicU32};
        const IDENTITY: [u8; 32] = [9; 32];
        const LIVE: [u8; 32] = [3; 32];
        const OTHER: [u8; 32] = [4; 32];
        const STALE: [u8; 32] = [1; 32];
        struct Source {
            bridge: IpcStreamBridge,
            sent: Mutex<Vec<([u8; 32], Vec<u8>)>>,
        }
        impl FrameBroadcaster for Source {
            fn devices_of(&self, identity: &[u8; 32]) -> Vec<[u8; 32]> {
                if identity == &IDENTITY {
                    vec![OTHER, STALE, LIVE]
                } else {
                    vec![]
                }
            }
            fn active_node_ids(&self) -> Vec<[u8; 32]> {
                vec![LIVE, OTHER]
            }
            fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {
                panic!("a byte stream must never fan out")
            }
            fn send_to(&self, peer: &[u8; 32], _: u8, frame: Vec<u8>) -> bool {
                let header = veil_proto::codec::decode_header(&frame).unwrap();
                self.sent.lock().unwrap().push((*peer, frame));
                if *peer != LIVE {
                    return false;
                }
                if header.msg_type == AppMsg::AppOpen as u16 {
                    assert!(
                        self.bridge
                            .pending_receipts
                            .lock()
                            .unwrap()
                            .remove(&(OTHER, header.stream_id))
                            .is_none()
                    );
                    self.bridge
                        .pending_receipts
                        .lock()
                        .unwrap()
                        .remove(&(LIVE, header.stream_id))
                        .unwrap()
                        .send(receipt_status::ACCEPTED)
                        .unwrap();
                    self.bridge
                        .veil_stream_rx
                        .lock()
                        .unwrap()
                        .get(&(LIVE, header.stream_id))
                        .unwrap()
                        .try_send(b"device-bound".to_vec())
                        .unwrap();
                }
                true
            }
        }
        let bridge = IpcStreamBridge {
            veil_stream_rx: Arc::new(Mutex::new(std::collections::HashMap::new())),
            pending_receipts: Arc::new(Mutex::new(std::collections::HashMap::new())),
            wire_stream_counter: Arc::new(AtomicU32::new(40)),
        };
        let source = Arc::new(Source {
            bridge: bridge.clone(),
            sent: Mutex::new(vec![]),
        });
        assert_eq!(stream_session_peer(source.as_ref(), OTHER), OTHER);
        assert_eq!(stream_session_peer(source.as_ref(), [8; 32]), [8; 32]);
        let table = IpcStreamTable::new();
        let app = [7; 32];
        let p = StreamOpenPayload {
            dst_node_id: IDENTITY,
            app_id: app,
            endpoint_id: 5,
            initial_window: STREAM_INITIAL_WINDOW,
        };
        let (tx, mut rx) = mpsc::channel::<veil_bufpool::PooledShared>(8);
        let ipc_id = open_remote_stream(
            &p,
            &[1; 32],
            tx.into(),
            &table,
            source.clone() as Arc<dyn FrameBroadcaster>,
            &bridge,
        )
        .await
        .unwrap();
        let route = table.remote_route(ipc_id).unwrap();
        assert_eq!(route.dst_node_id, LIVE);
        assert_eq!(route.app_id, app);
        let frame = rx.recv().await.unwrap();
        let (msg, body) = parse_local_frame(&frame);
        assert_eq!(msg, LocalAppMsg::StreamData as u16);
        assert_eq!(
            StreamDataPayload::decode(&body).unwrap().data,
            b"device-bound"
        );
        assert!(
            send_app_data(
                source.as_ref(),
                &route.dst_node_id,
                route.wire_stream_id,
                route.app_id,
                route.endpoint_id,
                b"request".to_vec()
            )
            .await
        );
        bridge
            .veil_stream_rx
            .lock()
            .unwrap()
            .remove(&(LIVE, route.wire_stream_id));
        let frame = rx.recv().await.unwrap();
        assert_eq!(parse_local_frame(&frame).0, LocalAppMsg::StreamClose as u16);
        assert!(table.remote_route(ipc_id).is_none());
        let sent = source.sent.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(sent.iter().all(|(peer, _)| *peer == LIVE));
        let open = AppOpenPayload::decode(&sent[0].1[HEADER_SIZE..]).unwrap();
        assert_eq!(open.app_id, app);
    }

    /// Test `FrameBroadcaster` that captures every `(peer, frame)` sent so a
    /// test can assert e.g. that a wire `AppClose` went out on teardown.
    #[derive(Default)]
    struct CapturingBroadcaster {
        sent: std::sync::Mutex<Vec<([u8; 32], Vec<u8>)>>,
    }
    impl FrameBroadcaster for CapturingBroadcaster {
        fn send_to(&self, peer_id: &[u8; 32], _priority: u8, bytes: Vec<u8>) -> bool {
            self.sent.lock().unwrap().push((*peer_id, bytes));
            true
        }
        fn send_to_all_with_priority(&self, _priority: u8, _bytes: std::sync::Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }

    /// Decode a LocalApp IPC frame into `(msg_type, body)`.
    fn parse_local_frame(frame: &[u8]) -> (u16, Vec<u8>) {
        let hdr = veil_proto::codec::decode_header(frame).expect("decode header");
        (hdr.msg_type, frame[HEADER_SIZE..].to_vec())
    }

    /// The inbound bridge forwards remote `AppData` as IPC `STREAM_DATA` frames
    /// and, when the remote closes (the dispatcher drops the sender so `data_rx`
    /// ends), emits a final `STREAM_CLOSE` and removes the remote-stream entry.
    #[tokio::test]
    async fn remote_bridge_pumps_inbound_then_closes_and_cleans_up() {
        let table = IpcStreamTable::new();
        let dst = [3u8; 32];
        let wire_id = 77u32;
        let ipc_id = table.open_remote(dst, wire_id, [1u8; 32], 9).unwrap();

        // Bridge tables, registered the way `handle_stream_open_remote` does.
        let osr: VeilStreamRxMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(8);
        osr.lock().unwrap().insert((dst, wire_id), data_tx.clone());
        let (delivery_tx, mut delivery_rx) = mpsc::channel::<veil_bufpool::PooledShared>(8);

        let handle = tokio::spawn(run_remote_stream_bridge(
            data_rx,
            delivery_tx,
            ipc_id,
            dst,
            wire_id,
            [1u8; 32],
            9,
            Arc::clone(&osr),
            table.clone(),
            Arc::new(CapturingBroadcaster::default()) as Arc<dyn FrameBroadcaster>,
        ));

        // Inbound remote bytes → a STREAM_DATA frame addressed to `ipc_id`.
        data_tx.send(b"hello".to_vec()).await.unwrap();
        let frame = delivery_rx.recv().await.expect("stream data frame");
        let (msg, body) = parse_local_frame(frame.as_ref());
        assert_eq!(msg, LocalAppMsg::StreamData as u16);
        let data = StreamDataPayload::decode(&body).unwrap();
        assert_eq!(data.stream_id, ipc_id);
        assert_eq!(data.data, b"hello");

        // Remote close: drop BOTH senders (the original + the map's clone) so
        // `data_rx` ends and the bridge tears the stream down.
        drop(data_tx);
        osr.lock().unwrap().remove(&(dst, wire_id));
        let frame = delivery_rx.recv().await.expect("stream close frame");
        let (msg, body) = parse_local_frame(frame.as_ref());
        assert_eq!(msg, LocalAppMsg::StreamClose as u16);
        assert_eq!(StreamClosePayload::decode(&body).unwrap().stream_id, ipc_id);

        handle.await.unwrap();
        assert!(
            table.remote_route(ipc_id).is_none(),
            "remote entry must be cleaned up after close"
        );
    }

    /// M-2 (audit): when the LOCAL client stops reading and its delivery channel
    /// fills, the bridge must send a wire `AppClose` to the remote peer so it
    /// releases its half immediately — not just close the local side and leak
    /// the remote wire-stream until its idle reaper.
    #[tokio::test]
    async fn remote_bridge_backpressure_sends_wire_app_close() {
        let table = IpcStreamTable::new();
        let dst = [4u8; 32];
        let wire_id = 88u32;
        let app_id = [7u8; 32];
        let endpoint_id = 5u32;
        let ipc_id = table
            .open_remote(dst, wire_id, app_id, endpoint_id)
            .unwrap();
        let osr: VeilStreamRxMap =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(8);
        osr.lock().unwrap().insert((dst, wire_id), data_tx.clone());
        // Delivery channel cap 1 that we never drain (rx held so it's FULL, not
        // closed): the 2nd inbound frame can't be delivered → backpressure.
        let (delivery_tx, _delivery_rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
        let bc = Arc::new(CapturingBroadcaster::default());
        let handle = tokio::spawn(run_remote_stream_bridge(
            data_rx,
            delivery_tx,
            ipc_id,
            dst,
            wire_id,
            app_id,
            endpoint_id,
            Arc::clone(&osr),
            table.clone(),
            Arc::clone(&bc) as Arc<dyn FrameBroadcaster>,
        ));
        data_tx.send(b"a".to_vec()).await.unwrap(); // fills the cap-1 delivery
        data_tx.send(b"b".to_vec()).await.unwrap(); // can't be delivered
        drop(data_tx);
        handle.await.unwrap();

        let sent = bc.sent.lock().unwrap();
        assert_eq!(
            sent.len(),
            1,
            "exactly one wire frame (the AppClose) on backpressure teardown"
        );
        let (peer, frame) = &sent[0];
        assert_eq!(peer, &dst, "AppClose must target the remote peer");
        let hdr = veil_proto::codec::decode_header(frame).expect("decode wire header");
        assert_eq!(
            hdr.msg_type,
            AppMsg::AppClose as u16,
            "teardown frame must be an AppClose"
        );
    }
}
