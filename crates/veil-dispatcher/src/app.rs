use super::{DispatchResult, FrameDispatcher, encode_response};
use tokio::sync::mpsc;
use veil_cfg::NodeId;
use veil_proto::{
    app::{
        AppClosePayload, AppDataPayload, AppOpenPayload, AppReceiptPayload, AppRtDataPayload,
        AppSendPayload, AppWindowUpdatePayload, receipt_status,
    },
    family::{AppMsg, FrameFamily},
    header::FrameHeader,
};
use veil_util::lock;

/// Whether a ratchet frame that would not open should earn its sender an
/// "unopenable" reply — the one signal that makes it drop its side and key a
/// fresh conversation.
///
/// `SenderKeyChanged` also needs a fresh agreement: the old chain can still
/// decrypt, but its key is absent from current certificate evidence. Passing
/// that plaintext up as a claim would acknowledge data the app must reject.
///
/// Each variant here is a sender sealing into something this end does not
/// hold (see the call sites for the history of the first three).
/// `Ratchet(_)` joined them for the prologue that fails its key agreement: it
/// was sealed to a device key this end no longer has. A device that joined an
/// identity restarts under it and derives new keys, while its source goes on
/// sealing first messages to the key it had before — measured on the stand as
/// `ratchet: authentication failed` on every frame, the source told nothing,
/// the new device never admitted into its own family. A failed prologue is
/// not evidence against a session (starting over is what a prologue is for),
/// but it is exactly the case where the sender has to hear that its keys are
/// stale. Rate-limited per peer like the rest, and no new lever for a forger:
/// a bare frame already earns a `NoSession` reply.
pub(crate) fn ratchet_failure_warrants_reply(e: &veil_e2e::RatchetSpliceError) -> bool {
    // Ordinary retransmission is not evidence of lost state. A reset reply
    // would discard the sender's healthy chain and make in-flight frames fail.
    if e.is_unavailable_message_key() {
        return false;
    }
    matches!(
        e,
        veil_e2e::RatchetSpliceError::WedgedConversationDropped
            | veil_e2e::RatchetSpliceError::NotForThisDevice
            | veil_e2e::RatchetSpliceError::NoSession
            | veil_e2e::RatchetSpliceError::SenderKeyChanged
            | veil_e2e::RatchetSpliceError::Ratchet(_)
    )
}

/// The least time between two `delivery.decrypt_failed` lines for one sender.
pub(crate) const DECRYPT_FAILURE_LOG_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(60);

/// The least time between two `AppSendUnopenable` replies to one peer.
pub(crate) const UNOPENABLE_REPLY_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(10);

const MAX_FAILURE_SENDERS: usize = 1024;

impl FrameDispatcher {
    /// Whether `peer` may be told `AppSendUnopenable` now, recording it if so.
    pub(crate) fn unopenable_reply_due(&self, peer: [u8; 32]) -> bool {
        self.unopenable_reply_due_at(peer, std::time::Instant::now())
    }

    fn unopenable_reply_due_at(&self, peer: [u8; 32], now: std::time::Instant) -> bool {
        let mut replied = self
            .unopenable_replied
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(at) = replied.get(&peer)
            && now.duration_since(*at) < UNOPENABLE_REPLY_INTERVAL
        {
            return false;
        }
        // Bounded: entries past the interval carry no information.
        if !replied.contains_key(&peer) && replied.len() >= MAX_FAILURE_SENDERS {
            replied.retain(|_, at| now.duration_since(*at) < UNOPENABLE_REPLY_INTERVAL);
            if replied.len() >= MAX_FAILURE_SENDERS {
                return false;
            }
        }
        replied.insert(peer, now);
        true
    }

    /// Count a delivery that did not open, and say so — at most once a minute
    /// per sender, with how many failed since the last line.
    ///
    /// This used to be a metric and nothing else, so a sender sealing to a key
    /// this node no longer holds was invisible from both ends: on the stand a
    /// newly linked device dropped 111 frames of its source device that way,
    /// the source's log said each was sent, and nothing anywhere named the
    /// device, the sender or the reason. Rate-limited because the sender is
    /// whoever the envelope CLAIMS, and a flood of forged claims must not turn
    /// into a flood of lines.
    pub(crate) fn note_decrypt_failure(&self, sender: [u8; 32], what: &str) {
        self.note_decrypt_failure_at(sender, what, std::time::Instant::now());
    }

    fn note_decrypt_failure_at(&self, sender: [u8; 32], what: &str, now: std::time::Instant) {
        if let Some(m) = &self.metrics {
            m.inc_decrypt_failures();
        }
        let mut log = self
            .decrypt_failure_log
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !log.contains_key(&sender) && log.len() >= MAX_FAILURE_SENDERS {
            log.retain(|_, (at, _)| now.duration_since(*at) < DECRYPT_FAILURE_LOG_INTERVAL);
            if log.len() >= MAX_FAILURE_SENDERS {
                // Claimed sender labels are free to vary. Preserve the global
                // bound and known senders' aggregates; the metric above still
                // counts refusals whose labels cannot get a log slot.
                return;
            }
        }
        let entry = log.entry(sender).or_insert((
            now.checked_sub(DECRYPT_FAILURE_LOG_INTERVAL).unwrap_or(now),
            0,
        ));
        entry.1 = entry.1.saturating_add(1);
        if now.duration_since(entry.0) < DECRYPT_FAILURE_LOG_INTERVAL {
            return;
        }
        let count = entry.1;
        *entry = (now, 0);
        drop(log);
        self.logger.info(
            "delivery.decrypt_failed",
            format!(
                "sender={} could not be opened ({what}); {count} such since the last line",
                veil_util::hex_short(&sender),
            ),
        );
    }

    pub(crate) fn revalidate_peer_certificate(&self, sender: &[u8; 32]) {
        self.revalidate_peer_instance(sender, None);
    }

    pub(crate) fn receive_certificate_time(
        &self,
        local_unix: u64,
    ) -> Option<veil_identity::publication_time::PublicationTimeInterval> {
        match &self.crypto.publication_time {
            Some(source) => source.cached_or_request(),
            None => Some(local_unix.into()),
        }
    }

    pub(crate) fn revalidate_peer_instance(&self, sender: &[u8; 32], instance: Option<[u8; 16]>) {
        let check = self
            .peer_cert_revalidate
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(check) = check {
            check(sender, instance);
        }
    }

    pub(crate) fn handle_restart_challenge(&self, challenge: &[u8]) {
        use veil_proto::ipc::RatchetDiagnosticStage as Stage;
        self.app_registry
            .note_ratchet_stage(Stage::FeedbackArrived, 1);
        if self
            .crypto
            .ratchet
            .as_ref()
            .is_some_and(|r| r.store.accept_restart_challenge(challenge))
        {
            self.app_registry
                .note_ratchet_stage(Stage::FeedbackApplied, 1);
            self.logger.info(
                "app.ratchet.restart_challenge",
                "verified challenge for next sealed retry",
            );
        } else {
            self.app_registry
                .note_ratchet_stage(Stage::FeedbackSuppressed, 1);
        }
    }

    /// Request bounded certificate verification, never authorize from a claim.
    pub(crate) fn warm_ratchet_sender(&self, sender: [u8; 32], payload: &[u8]) {
        let Some((instance, _)) = veil_e2e::payload_instances(payload) else {
            return;
        };
        let warm = self
            .peer_cert_warm
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        if let Some(warm) = warm {
            warm(sender, instance);
        }
    }

    pub fn dispatch_app(
        &self,
        header: &FrameHeader,
        body: &[u8],
        node_id: NodeId,
    ) -> DispatchResult {
        // WHO THIS FRAME IS FROM, as the application knows them.
        //
        // `node_id` is the SESSION peer, and on a sovereign install that is the
        // DEVICE key the handshake proved. Everything above this line addresses
        // a CONTACT, and a contact is an identity: the ratchet keys its
        // conversations by `(my device, peer IDENTITY)` and carries the peer's
        // device in the payload header instead, and the app was told an address
        // its user has never seen.
        //
        // Passing the device meant `peer_devices()` found no published keys and
        // the conversation lookup found no conversation, so every sealed frame
        // that arrived over a DIRECT session was dropped — measured on the
        // stand 2026-09-19 as `app.ratchet.open_failed … published peer key
        // known: false, stored conversation authenticated: None`, while the
        // same messages arrived fine through the relay path that had the
        // identity all along.
        //
        // Falls back to the session peer exactly as `node_id_for_peer`
        // documents: a legacy peer proves no identity and IS its own address.
        let sender = sovereign_sender_of(self.session_registry.as_deref(), &node_id);
        // All node roles can receive App frames for local endpoint delivery.
        // Role restrictions apply to relay/DHT participation, not to receiving
        // messages addressed to this node's own registered app endpoints.
        let msg = match AppMsg::try_from(header.msg_type) {
            Ok(m) => m,
            Err(_) => {
                return DispatchResult::Violation(format!(
                    "unknown app msg_type {}",
                    header.msg_type
                ));
            }
        };

        if sender != *node_id.as_bytes()
            && matches!(
                msg,
                AppMsg::AppSend | AppMsg::AppSendChunk | AppMsg::AppRtData | AppMsg::AppOpen
            )
        {
            let Some(time) = self.receive_certificate_time(veil_identity::certificate_clock::now())
            else {
                return DispatchResult::NoResponse;
            };
            let instance = self.session_registry.as_deref().and_then(|reg| {
                lock!(reg)
                    .get_by_peer_id(&node_id)
                    .and_then(|entry| entry.validated_sovereign_identity.as_ref())
                    .map(|identity| identity.active_instance_id)
            });
            self.revalidate_peer_certificate(&sender);
            let authorized = instance.is_some_and(|instance| {
                self.crypto
                    .ratchet
                    .as_ref()
                    .and_then(|ratchet| ratchet.peer_devices(&sender))
                    .is_some_and(|keys| {
                        keys.proves_instance_device_during(
                            &instance,
                            node_id.as_bytes(),
                            &(time.earliest_unix..=time.latest_unix),
                        )
                    })
            });
            if !authorized {
                if let Some(instance) = instance {
                    let warm = self
                        .peer_cert_warm
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    if let Some(warm) = warm {
                        warm(sender, instance);
                    }
                }
                // These ingress forms expose only session evidence. Do not
                // turn a stale handshake delegation into application identity
                // authority. Reliable logical sends retry after verification.
                return DispatchResult::NoResponse;
            }
        }
        match msg {
            AppMsg::AppData => {
                let payload = match AppDataPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppData: {e}")),
                };
                // Locally-initiated veil streams (SOCKS `VeilConnector` or
                // the IPC remote-stream bridge) register their inbound channel
                // ONLY in `veil_stream_rx` and deliberately hold no
                // `AppStreamTable` entry — their flow control is the channel's own
                // backpressure. Route to that channel FIRST, *before* the
                // receive-window check below: that check governs only
                // APP_OPEN-tracked streams and (returning `false` for an unknown
                // stream) would otherwise reject this legitimate inbound data as a
                // window violation, silently breaking the stream's return path.
                {
                    let mut map = self
                        .veil_stream_rx
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    let map_key = (*node_id.as_bytes(), header.stream_id);
                    if let Some(tx) = map.get(&map_key) {
                        match tx.try_send(payload.data) {
                            Ok(()) => return DispatchResult::NoResponse,
                            // Channel full (local SOCKS5/IPC client too slow) or
                            // receiver gone: stop routing AND tell the remote peer
                            // — the data source — to close its half, so it does not
                            // hold the stream open until its own idle reaper fires.
                            // Everything the wire AppClose needs is in hand: dst =
                            // `node_id` (this frame's source), `header.stream_id`,
                            // and `app_id`/`endpoint_id` from the payload. (Pre-fix
                            // we only dropped the local entry, leaving the remote
                            // half-open until timeout — audit M-3.)
                            Err(error) => {
                                let cause = match error {
                                    mpsc::error::TrySendError::Full(_) => "wire_ingress_queue_full",
                                    mpsc::error::TrySendError::Closed(_) => {
                                        "wire_ingress_receiver_gone"
                                    }
                                };
                                log::warn!("direct_stream_close cause={cause}");
                                map.remove(&map_key);
                                drop(map);
                                let close = AppClosePayload {
                                    app_id: payload.app_id,
                                    endpoint_id: payload.endpoint_id,
                                    reason: veil_proto::app::close_reason::NORMAL,
                                };
                                return DispatchResult::Response(encode_response(
                                    header,
                                    FrameFamily::App as u8,
                                    AppMsg::AppClose as u16,
                                    &close.encode(),
                                ));
                            }
                        }
                    }
                }
                // Remotely-opened (APP_OPEN-tracked) stream: enforce the receive
                // window before delivering to the local endpoint.
                let byte_count = payload.data.len() as u32;
                match self.stream_table.receive_data(
                    node_id.as_bytes(),
                    header.stream_id,
                    byte_count,
                ) {
                    veil_app::streams::DataReceiveResult::Accepted => {}
                    veil_app::streams::DataReceiveResult::WindowExceeded => {
                        return DispatchResult::Violation(
                            "APP_DATA exceeds receive window".to_owned(),
                        );
                    }
                    veil_app::streams::DataReceiveResult::UnknownStream => {
                        // A local close/backpressure teardown can remove the
                        // bridge before already-admitted peer data arrives.
                        // Reject those bytes on this stream, without retiring
                        // its carrier and escalating into a peer-wide ban that
                        // also silences independent live datagrams.
                        let close = AppClosePayload {
                            app_id: payload.app_id,
                            endpoint_id: payload.endpoint_id,
                            reason: veil_proto::app::close_reason::NORMAL,
                        };
                        return DispatchResult::Response(encode_response(
                            header,
                            FrameFamily::App as u8,
                            AppMsg::AppClose as u16,
                            &close.encode(),
                        ));
                    }
                }
                if let Some(stream) = self.stream_table.get(node_id.as_bytes(), header.stream_id)
                    && stream.app_id == payload.app_id
                    && stream.endpoint_id == payload.endpoint_id
                    && !self.app_registry.route_stream_data(
                        stream.app_id,
                        stream.endpoint_id,
                        header.stream_id,
                        *node_id.as_bytes(),
                        payload.data,
                    )
                {
                    log::warn!("direct_stream_data_not_delivered cause=endpoint_unavailable");
                    self.stream_table
                        .close(node_id.as_bytes(), header.stream_id);
                    let close = AppClosePayload {
                        app_id: payload.app_id,
                        endpoint_id: payload.endpoint_id,
                        reason: veil_proto::app::close_reason::NORMAL,
                    };
                    return DispatchResult::Response(encode_response(
                        header,
                        FrameFamily::App as u8,
                        AppMsg::AppClose as u16,
                        &close.encode(),
                    ));
                }
                DispatchResult::NoResponse
            }
            AppMsg::AppSendChunk => {
                let payload = match AppSendPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppSendChunk: {e}")),
                };
                let chunk =
                    match veil_proto::delivery::ChunkedEnvelopePayload::decode(&payload.data) {
                        Ok(chunk) if !chunk.require_ack => chunk,
                        Ok(_) => {
                            return DispatchResult::Violation(
                                "direct app chunk requests delivery ACK".into(),
                            );
                        }
                        Err(e) => {
                            return DispatchResult::Violation(format!("bad direct app chunk: {e}"));
                        }
                    };
                let envelope = veil_proto::delivery::DeliveryEnvelope {
                    recipient: veil_proto::recipient::Recipient::any(self.local_node_id),
                    sender_node_id: *node_id.as_bytes(),
                    src_app_id: payload.src_app_id,
                    app_id: payload.app_id,
                    endpoint_id: payload.endpoint_id,
                    content_id: chunk.orig_content_id,
                    created_at: 0,
                    ttl_secs: 0,
                    payload: Vec::new(),
                    trace_id: 0,
                    require_ack: false,
                };
                let result = lock!(self.chunk_reassembler).add_direct_app(
                    &envelope,
                    *node_id.as_bytes(),
                    chunk,
                );
                if let crate::envelope_chunks::AddChunkResult::Complete(message) = result {
                    self.app_registry.route_ipc_deliver_from_device(
                        sender,
                        veil_app::registry::SenderProvenance::SessionPeer,
                        *node_id.as_bytes(),
                        message.src_app_id,
                        message.app_id,
                        message.endpoint_id,
                        veil_bufpool::pooled_shared_from_vec(message.payload),
                    );
                }
                DispatchResult::NoResponse
            }
            AppMsg::AppSend => {
                let payload = match AppSendPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppSend: {e}")),
                };
                if payload.app_id == veil_proto::e2e::RATCHET_RESTART_APP_ID {
                    self.handle_restart_challenge(&payload.data);
                    return DispatchResult::NoResponse;
                }
                // Use the session node_id as src_node_id so the recipient can
                // reply correctly. That id came from the authenticated OVL1
                // session this frame arrived on, not from the frame body, so
                // it is a real identity — the one case that earns
                // `SessionPeer` outright.
                // And the session peer is the DEVICE, which is who waits for
                // the answer (see `origin_device`).
                self.app_registry.route_ipc_deliver_from_device(
                    sender,
                    veil_app::registry::SenderProvenance::SessionPeer,
                    *node_id.as_bytes(),
                    payload.src_app_id,
                    payload.app_id,
                    payload.endpoint_id,
                    payload.data,
                );
                DispatchResult::NoResponse
            }

            // The same datagram, with the ratchet under it.
            //
            // This is the branch that matters for anyone actually online. An
            // ordinary `AppSend` over a direct session carries NO end-to-end
            // sealing at all: the session's own hop cipher is the only thing
            // protecting it, so the payload is in the clear the moment it
            // leaves that one link, and the sender is only as good as the
            // session peer id. Most one-to-one traffic goes this way, so
            // ratcheting only the relay path would have ratcheted the minority.
            AppMsg::AppSendSealed => {
                let payload = match AppSendPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppSendSealed: {e}")),
                };
                let Some(ratchet) = &self.crypto.ratchet else {
                    // No device identity: nothing could have been keyed to us.
                    //
                    // This returned in silence, and silence here is indistinguishable
                    // from delivery: the sender's `veil_send` had already returned OK
                    // (the IPC write to ITS node succeeded), so a node in this state
                    // drops every direct frame ever addressed to it while both ends
                    // report success. Measured 0 of 86 delivered across every payload
                    // size before this line said anything at all.
                    self.logger.warn(
                        "app.ratchet.absent",
                        format!(
                            "sealed app frame from {} DROPPED — this node has no ratchet, \
                             so no direct-session frame can ever be opened",
                            veil_util::bytes_to_hex(&node_id.as_bytes()[..4])
                        ),
                    );
                    return DispatchResult::NoResponse;
                };
                let now_unix = veil_identity::certificate_clock::now();
                let Some(time) = self.receive_certificate_time(now_unix) else {
                    return DispatchResult::NoResponse;
                };
                self.revalidate_peer_instance(
                    &sender,
                    veil_e2e::payload_instances(&payload.data).map(|(instance, _)| instance),
                );
                match ratchet.open_payload_during(
                    &sender,
                    &payload.data,
                    now_unix,
                    &(time.earliest_unix..=time.latest_unix),
                ) {
                    Ok(opened) => {
                        // The session identifies its physical peer. A cached
                        // delegation from its handshake cannot authorize an
                        // identity rebind after a receiver restart/revocation.
                        if !opened.authenticated {
                            self.warm_ratchet_sender(sender, &payload.data);
                        }
                        let provenance = if opened.authenticated {
                            veil_app::registry::SenderProvenance::Signed
                        } else if sender == *node_id.as_bytes() {
                            veil_app::registry::SenderProvenance::SessionPeer
                        } else {
                            veil_app::registry::SenderProvenance::Claimed
                        };
                        // The session peer is the device that sealed it and
                        // is waiting for the answer (see `origin_device`).
                        self.app_registry.route_ipc_deliver_from_device(
                            sender,
                            provenance,
                            *node_id.as_bytes(),
                            payload.src_app_id,
                            payload.app_id,
                            payload.endpoint_id,
                            veil_bufpool::pooled_shared_from_vec(opened.plaintext),
                        );
                    }
                    Err(e) => {
                        // A retained unproven chain cannot accept a replacement
                        // prologue until the sender's current key is verified.
                        // Waiting for a successful open to warm that key would
                        // leave both sides retrying this refusal indefinitely.
                        if matches!(&e, veil_e2e::RatchetSpliceError::PrologueRefused(_)) {
                            self.warm_ratchet_sender(sender, &payload.data);
                        }
                        // Not a violation: a conversation the host has not
                        // restored yet looks exactly like this, and so does a
                        // frame for another of our devices.
                        //
                        // Not a violation, but not nothing either — at debug level
                        // this was invisible on any normally-configured node, and a
                        // peer whose every direct frame fails to open looks exactly
                        // like a peer sending nothing. Warn: the sender believes it
                        // delivered, and only this side knows otherwise.
                        // Whether we hold the peer's PUBLISHED device key decides
                        // whether an inbound prologue may displace a stale entry
                        // (`proves_authorship` in veil-e2e's `open`). That map is
                        // filled as a side effect of resolving a peer's certificate
                        // to SEND to them, so a node that has only ever received
                        // from this peer holds nothing — and then no prologue can
                        // ever replace the entry that keeps refusing. Log it beside
                        // the error: the two together say which of those it is.
                        self.logger.warn(
                            "app.ratchet.open_failed",
                            format!(
                                "sealed app frame from {} DROPPED — {e} \
                                 (published peer key known: {}, stored conversation \
                                 authenticated: {:?})",
                                veil_util::bytes_to_hex(&sender[..4]),
                                ratchet.published_ik(&sender).is_some(),
                                ratchet.peer_entry_authenticated(&sender),
                            ) + &format!(
                                " kind={} we-hold ratchet_pk={} ek={}",
                                payload.data.get(2).copied().unwrap_or(255),
                                // Compare against the `advertises ratchet_pk=`
                                // in this node's own publish line: a peer seals
                                // to what was PUBLISHED, and can only be
                                // answered with what is still HELD.
                                veil_util::bytes_to_hex(
                                    &self.crypto.mlkem_keys.current_ratchet_pk()[..4]
                                ),
                                veil_util::bytes_to_hex(&self.crypto.mlkem_keys.current_ek()[..4]),
                            ) + &format!(
                                " ratchet-ring pk={} ek={}",
                                // The ring the RATCHET actually opens with, as
                                // opposed to the one the node publishes from.
                                // They are the same Arc at startup and nothing
                                // re-points the ratchet's when the identity is
                                // promoted, so a difference here means peers
                                // seal to a key this node cannot decapsulate.
                                veil_util::bytes_to_hex(
                                    &ratchet
                                        .identity()
                                        .map(|i| i.seed_ring.current_ratchet_pk())
                                        .unwrap_or([0u8; 32])[..4]
                                ),
                                veil_util::bytes_to_hex(
                                    &ratchet
                                        .identity()
                                        .map(|i| i.seed_ring.current_ek())
                                        .unwrap_or([0u8; veil_e2e::EK_BYTES])[..4]
                                ),
                            ) + &match veil_e2e::payload_instances(&payload.data) {
                                // WHOSE frame it was. "Another instance" alone
                                // cannot tell a sibling device's frame from one
                                // keyed to a stale instance of this device.
                                Some((from, to)) => format!(
                                    " sealed-for={} from-instance={} we-are={}",
                                    veil_util::bytes_to_hex(&to[..4]),
                                    veil_util::bytes_to_hex(&from[..4]),
                                    veil_util::bytes_to_hex(
                                        &ratchet
                                            .identity()
                                            .map(|i| i.local_instance_id)
                                            .unwrap_or([0u8; 16])[..4]
                                    ),
                                ),
                                None => String::new(),
                            },
                        );
                        // The conversation was given up, and the peer does not
                        // know: nothing on a send path reports that a frame did
                        // not open, so without this it keeps sending on a
                        // session no longer at this end and the pair never
                        // recovers. Tell it to start over.
                        //
                        // `NotForThisDevice` earns the same reply (defect №35):
                        // the frame was keyed to a SIBLING device of ours,
                        // because the sender's cert row and its session named
                        // "which device of the family" independently — the row
                        // by an all-zero last_seen tie (whichever the iterator
                        // ended on, cached 30 min), the session by whichever
                        // device rendezvous resolved. Four times out of five in
                        // a five-device family those disagree, and a frame on a
                        // direct session terminates HERE, so it is always the
                        // mismatch and never a sibling's legitimate mail. In
                        // silence the sender re-sends its prologue every ~9 s
                        // forever; this reply makes it drop the conversation
                        // AND the cached row, and the re-key resolves for the
                        // device its session actually ends at.
                        //
                        // `NoSession` earns it too. It is what every frame of
                        // the OLD conversation gets once this side has given
                        // it up — the common case after an outage — and in
                        // silence the sender keeps sealing into a chain nobody
                        // holds, never starting over (owner's decision 1a,
                        // 2026-09-23). Rate-limited per peer, see
                        // `unopenable_replied`.
                        if matches!(e, veil_e2e::RatchetSpliceError::PrologueRefused(_))
                            && let Some(challenge) =
                                ratchet.store.restart_challenge(sender, &payload.data)
                            && self.unopenable_reply_due(sender)
                        {
                            self.app_registry.note_ratchet_stage(
                                veil_proto::ipc::RatchetDiagnosticStage::FeedbackAttempted,
                                1,
                            );
                            let body = AppSendPayload {
                                src_app_id: [0; 32],
                                app_id: veil_proto::e2e::RATCHET_RESTART_APP_ID,
                                endpoint_id: 0,
                                data: veil_bufpool::pooled_shared_from_vec(challenge),
                            }
                            .encode();
                            return DispatchResult::Response(crate::encode_response(
                                header,
                                FrameFamily::App as u8,
                                AppMsg::AppSend as u16,
                                &body,
                            ));
                        }
                        if ratchet_failure_warrants_reply(&e) && self.unopenable_reply_due(sender) {
                            return DispatchResult::Response(crate::encode_response(
                                header,
                                veil_proto::family::FrameFamily::App as u8,
                                AppMsg::AppSendUnopenable as u16,
                                &[],
                            ));
                        }
                    }
                }
                DispatchResult::NoResponse
            }

            // The peer could not open what we sealed for it. Drop our side of
            // the conversation so the next thing we seal starts a fresh key
            // agreement; the peer has already dropped its own.
            //
            // Unauthenticated by construction, and it does not need to be: a
            // false one costs one extra prologue, a true one ignored costs the
            // conversation for good.
            AppMsg::AppSendUnopenable => {
                if let Some(ratchet) = &self.crypto.ratchet {
                    // The OVL1 peer identifies the physical endpoint. A
                    // sovereign alias must not turn its reset into a reset
                    // of every other device sharing that identity.
                    let dropped = ratchet.forget_peer_device(&sender, node_id.as_bytes());
                    self.logger.warn(
                        "app.ratchet.peer_cannot_open",
                        format!(
                            "{} cannot open our sealed frames — dropped {dropped} \
                             conversation(s); the next send re-keys",
                            veil_util::bytes_to_hex(&node_id.as_bytes()[..4])
                        ),
                    );
                }
                // The conversation is not the only thing keyed to the wrong
                // place: the verified-cert cache that keyed it still holds the
                // same row for up to 30 minutes, and a re-key that re-reads it
                // re-seals to the same device the peer just refused (defect
                // №35). Drop the peer's cached rows so the re-key re-resolves
                // — and, when its session names an instance, resolves for THAT
                // device.
                let invalidate = self
                    .peer_cert_invalidate
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .clone();
                if let Some(invalidate) = invalidate {
                    invalidate(node_id.as_bytes());
                }
                DispatchResult::NoResponse
            }

            AppMsg::AppOpen => {
                let payload = match AppOpenPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppOpen: {e}")),
                };
                let stream_id = header.stream_id;
                let status = if let Ok(lease) = self.stream_table.open_for_endpoint(
                    *node_id.as_bytes(),
                    stream_id,
                    payload.app_id,
                    payload.endpoint_id,
                ) && self.app_registry.route_stream_open_with_lease(
                    payload.app_id,
                    payload.endpoint_id,
                    stream_id,
                    // Replies use the authenticated physical opener. Applications
                    // still receive its session-proved identity for policy.
                    *node_id.as_bytes(),
                    sender,
                    veil_app::registry::SenderProvenance::SessionPeer,
                    veil_app::APP_STREAM_INITIAL_WINDOW,
                    Some(lease),
                ) {
                    receipt_status::ACCEPTED
                } else {
                    receipt_status::REJECTED
                };
                let receipt = AppReceiptPayload {
                    app_id: payload.app_id,
                    endpoint_id: payload.endpoint_id,
                    seq: 0,
                    status,
                };
                DispatchResult::Response(encode_response(
                    header,
                    FrameFamily::App as u8,
                    veil_proto::family::AppMsg::AppReceipt as u16,
                    &receipt.encode(),
                ))
            }

            AppMsg::AppClose => {
                let payload = match AppClosePayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppClose: {e}")),
                };
                if let Some(stream) = self.stream_table.get(node_id.as_bytes(), header.stream_id) {
                    if stream.app_id != payload.app_id || stream.endpoint_id != payload.endpoint_id
                    {
                        return DispatchResult::NoResponse;
                    }
                    if self
                        .stream_table
                        .close(node_id.as_bytes(), header.stream_id)
                    {
                        self.app_registry.route_stream_close(
                            stream.app_id,
                            stream.endpoint_id,
                            header.stream_id,
                            *node_id.as_bytes(),
                        );
                    }
                }
                // A locally-initiated veil/IPC stream (VeilConnector or the
                // IPC remote-stream bridge) registers its inbound channel in
                // `veil_stream_rx`. Drop it on remote close so the bridge
                // task's `data_rx` ends and it can tear down + notify its client;
                // otherwise the inbound channel leaks until the session drops.
                self.veil_stream_rx
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&(*node_id.as_bytes(), header.stream_id));
                // Send ACCEPTED receipt to acknowledge the close.
                let receipt = AppReceiptPayload {
                    app_id: payload.app_id,
                    endpoint_id: payload.endpoint_id,
                    seq: 0,
                    status: receipt_status::ACCEPTED,
                };
                DispatchResult::Response(encode_response(
                    header,
                    FrameFamily::App as u8,
                    veil_proto::family::AppMsg::AppReceipt as u16,
                    &receipt.encode(),
                ))
            }

            AppMsg::AppReceipt => {
                // Receipts from the remote side: route to a pending VeilConnector
                // waiter if one is registered for this stream_id; otherwise drop.
                match AppReceiptPayload::decode(body) {
                    Ok(receipt) => {
                        // Key by (source peer, stream_id): the receipt's sender
                        // is the peer we opened the stream to, matching the
                        // (node_id, wire_stream_id) key the opener registered.
                        // Prevents a receipt from resolving a different peer's
                        // waiter that shares a wire_stream_id (possible only if
                        // the shared u32 counter wrapped — now excluded).
                        if let Some(tx) = self
                            .pending_stream_receipts
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .remove(&(*node_id.as_bytes(), header.stream_id))
                        {
                            let _ = tx.send(receipt.status);
                        }
                        DispatchResult::NoResponse
                    }
                    Err(e) => DispatchResult::Violation(format!("bad AppReceipt: {e}")),
                }
            }

            AppMsg::AppWindowUpdate => {
                let payload = match AppWindowUpdatePayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => {
                        return DispatchResult::Violation(format!("bad AppWindowUpdate: {e}"));
                    }
                };
                self.stream_table.apply_window_update(
                    node_id.as_bytes(),
                    payload.stream_id,
                    payload.increment,
                );
                DispatchResult::NoResponse
            }

            AppMsg::AppRtData => {
                let payload = match AppRtDataPayload::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad AppRtData: {e}")),
                };
                // No window check — real-time frames are loss-tolerant.
                if let Some(m) = &self.metrics {
                    m.inc_rt_frames_rx();
                    m.check_and_count_rt_seq_gap(&payload.app_id, payload.endpoint_id, payload.seq);
                }
                let is_xveil_signal = payload.payload_type == u32::from_be_bytes(*b"XVSG");
                let endpoint_id = payload.endpoint_id;
                let app_prefix = veil_util::bytes_to_hex(&payload.app_id[..4]);
                let payload_len = payload.payload.len();
                // THE SENDER, same as both branches above — and this is the
                // one that carries call signalling.
                //
                // The app registers its realtime endpoint under the CONTACT,
                // and a contact is an identity. Routing by the session peer
                // handed the registry a DEVICE id it had never seen, so every
                // `XVSG` frame was received, counted, and dropped: measured on
                // the stand 2026-09-19 as `app.rt_control.route peer=8313f2f7
                // … routed=false` while the callee sat in `active tr=p2p` and
                // the caller stayed in `dialing` until it gave up. The offer
                // survived only because it also travels the message path.
                let routed = self.app_registry.route_rt_data(sender, payload);
                if is_xveil_signal {
                    log::info!(
                        "app.rt_control.route peer={} app={} endpoint_id={} bytes={} routed={}",
                        veil_util::bytes_to_hex(&sender[..4]),
                        app_prefix,
                        endpoint_id,
                        payload_len,
                        routed,
                    );
                }
                DispatchResult::NoResponse
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use veil_app::registry::{AppMessage, SenderProvenance};
    use veil_proto::app::AppOpenPayload;
    use veil_proto::family::{AppMsg, FrameFamily};
    use veil_proto::header::FrameHeader;

    #[test]
    fn decrypt_failure_log_aggregates_repeats_until_the_interval_expires() {
        use std::time::{Instant, SystemTime, UNIX_EPOCH};
        use veil_types::{LogFormat, LogLevel, LogsConfig};

        struct LogFile(std::path::PathBuf);
        impl Drop for LogFile {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let file = LogFile(std::env::temp_dir().join(format!(
            "veil-decrypt-failures-{}-{}.log",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        )));
        let mut dispatcher = super::super::make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.logger = veil_observability::NodeLogger::from_parts(
            LogsConfig::File,
            Some(&file.0),
            LogLevel::Info,
            LogFormat::Text,
        )
        .unwrap()
        .into();
        let now = Instant::now();
        dispatcher.note_decrypt_failure_at([1; 32], "first", now);
        dispatcher.note_decrypt_failure_at([2; 32], "other peer", now);
        for _ in 0..100 {
            dispatcher.note_decrypt_failure_at(
                [1; 32],
                "repeated replay",
                now + std::time::Duration::from_secs(1),
            );
        }
        dispatcher.note_decrypt_failure_at(
            [1; 32],
            "before boundary",
            now + super::DECRYPT_FAILURE_LOG_INTERVAL - std::time::Duration::from_nanos(1),
        );
        let lines = std::fs::read_to_string(&file.0).unwrap();
        assert_eq!(
            lines.lines().count(),
            2,
            "known sender must not flood the log"
        );
        dispatcher.note_decrypt_failure_at(
            [1; 32],
            "at boundary",
            now + super::DECRYPT_FAILURE_LOG_INTERVAL,
        );
        let lines = std::fs::read_to_string(&file.0).unwrap();
        assert_eq!(lines.lines().count(), 3);
        assert!(
            lines
                .lines()
                .last()
                .unwrap()
                .contains("102 such since the last line")
        );
        assert!(lines.lines().last().unwrap().contains("at boundary"));
    }

    #[test]
    fn failure_sender_flood_keeps_logs_and_reset_replies_bounded_then_recovers() {
        let mut dispatcher = super::super::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let metrics = Arc::new(veil_observability::NodeMetrics::new());
        dispatcher.metrics = Some(metrics.clone());
        dispatcher.logger = Arc::new(veil_observability::NodeLogger::new_noop());
        let now = std::time::Instant::now();
        for index in 0..super::MAX_FAILURE_SENDERS {
            let mut sender = [0; 32];
            sender[..8].copy_from_slice(&(index as u64).to_be_bytes());
            dispatcher.note_decrypt_failure_at(sender, "refused", now);
            assert!(dispatcher.unopenable_reply_due_at(sender, now));
        }
        for tag in 1..=200u8 {
            let sender = [tag; 32];
            dispatcher.note_decrypt_failure_at(sender, "varying claimed sender", now);
            assert!(!dispatcher.unopenable_reply_due_at(sender, now));
        }
        assert_eq!(
            dispatcher.decrypt_failure_log.lock().unwrap().len(),
            super::MAX_FAILURE_SENDERS
        );
        assert_eq!(
            dispatcher.unopenable_replied.lock().unwrap().len(),
            super::MAX_FAILURE_SENDERS
        );
        // Existing senders retain their aggregate despite new-label pressure.
        dispatcher.note_decrypt_failure_at([0; 32], "known sender", now);
        assert_eq!(
            dispatcher.decrypt_failure_log.lock().unwrap()[&[0; 32]].1,
            1
        );
        let later = now + super::DECRYPT_FAILURE_LOG_INTERVAL;
        dispatcher.note_decrypt_failure_at([255; 32], "new after expiry", later);
        assert!(dispatcher.unopenable_reply_due_at([255; 32], later));
        assert_eq!(dispatcher.decrypt_failure_log.lock().unwrap().len(), 1);
        assert_eq!(dispatcher.unopenable_replied.lock().unwrap().len(), 1);
        assert_eq!(
            metrics.snapshot().decrypt_failures_total,
            super::MAX_FAILURE_SENDERS as u64 + 202,
            "all crypto refusals count, including labels denied a log slot"
        );
    }

    pub(super) fn ratchet_runtime(
        node_id: [u8; 32],
        instance: [u8; 16],
    ) -> veil_e2e::RatchetRuntime {
        let (ek, dk) = veil_e2e::generate_keypair();
        veil_e2e::RatchetRuntime {
            store: Arc::new(veil_e2e::RatchetStore::new()),
            seed_ring: Arc::new(std::sync::RwLock::new(Arc::new(
                veil_e2e::MlKemSeedRing::new(0, dk, ek),
            ))),
            local_node_id: Arc::new(std::sync::RwLock::new(node_id)),
            local_instance_id: Arc::new(std::sync::RwLock::new(Some(instance))),
            peer_ratchet_keys: Arc::new(std::sync::RwLock::new(
                veil_e2e::PeerRatchetKeyCache::new(),
            )),
        }
    }

    /// Defect №35, the recipient's half. A direct-session frame keyed to a
    /// SIBLING device of ours is always the sender's cert-row/session
    /// mismatch — the session terminates here, so no sibling's legitimate
    /// mail can arrive on it — and in silence the sender re-sends its
    /// prologue every ~9 s forever. It must earn the same `AppSendUnopenable`
    /// reply a dropped wedged conversation earns.
    #[test]
    fn a_frame_keyed_to_a_sibling_device_earns_the_unopenable_reply() {
        let us = [0xBBu8; 32];
        let sender_id = [0xAAu8; 32];

        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let our_rt = ratchet_runtime(us, [0x0B; 16]);
        let our_ring = Arc::clone(&our_rt.seed_ring.read().expect("ring"));
        disp.crypto = Arc::new(crate::CryptoContext {
            ratchet: Some(our_rt),
            ..(*disp.crypto).clone()
        });

        // The sender seals to our identity's published keys but names our
        // sibling — the two independent answers to "which device of the
        // family" (its cached cert row's tie accident vs. the device its
        // session actually reached) disagreeing, as they do 4/5 of the time
        // in a five-device family.
        let sender_rt = ratchet_runtime(sender_id, [0x0A; 16]);
        let ek = our_ring.current_ek();
        let ratchet_pk = our_ring.current_ratchet_pk();
        let (sealed, _ack_key) = sender_rt
            .seal_for(
                veil_e2e::PeerRatchetKeys {
                    node_id: &us,
                    instance_id: &[0x0C; 16], // a sibling, not our [0x0B; 16]
                    mlkem_ek: &ek,
                    ratchet_pk: &ratchet_pk,
                    authorized_until_unix: u64::MAX,
                },
                b"keyed to the wrong device",
                veil_util::unix_secs_now_u64(),
            )
            .expect("seal");

        let body = veil_proto::app::AppSendPayload {
            src_app_id: [0x11; 32],
            app_id: [0x22; 32],
            endpoint_id: 7,
            data: veil_bufpool::pooled_shared_from_vec(sealed),
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendSealed as u16);
        hdr.body_len = body.len() as u32;

        let crate::DispatchResult::Response(reply) = disp.dispatch(&hdr, &body, sender_id) else {
            panic!("a sibling-keyed frame must answer the sender, not drop in silence");
        };
        let reply_hdr = veil_proto::codec::decode_header(&reply).expect("reply header");
        assert_eq!(
            reply_hdr.msg_type,
            AppMsg::AppSendUnopenable as u16,
            "the reply that makes the sender re-key instead of retrying forever"
        );
    }

    /// A first message sealed to keys this device no longer holds — its source
    /// still sealing to the key a newly joined device had before it restarted
    /// under the identity — must tell the sender, or it seals into nothing
    /// forever. Measured on the stand as `ratchet: authentication failed` on
    /// every frame and a device never admitted into its own family.
    #[test]
    fn a_prologue_sealed_to_keys_we_no_longer_hold_earns_the_unopenable_reply() {
        let us = [0xBBu8; 32];
        let sender_id = [0xAAu8; 32];
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.crypto = Arc::new(crate::CryptoContext {
            ratchet: Some(ratchet_runtime(us, [0x0B; 16])),
            ..(*disp.crypto).clone()
        });
        // Our device, our instance — but the keys of the ring we had before.
        let stale = ratchet_runtime(us, [0x0B; 16]);
        let stale_ring = Arc::clone(&stale.seed_ring.read().expect("ring"));
        let sender_rt = ratchet_runtime(sender_id, [0x0A; 16]);
        let (ek, ratchet_pk) = (stale_ring.current_ek(), stale_ring.current_ratchet_pk());
        let (sealed, _ack_key) = sender_rt
            .seal_for(
                veil_e2e::PeerRatchetKeys {
                    node_id: &us,
                    instance_id: &[0x0B; 16],
                    mlkem_ek: &ek,
                    ratchet_pk: &ratchet_pk,
                    authorized_until_unix: u64::MAX,
                },
                b"sealed to yesterday's keys",
                veil_util::unix_secs_now_u64(),
            )
            .expect("seal");
        let body = veil_proto::app::AppSendPayload {
            src_app_id: [0x11; 32],
            app_id: [0x22; 32],
            endpoint_id: 7,
            data: veil_bufpool::pooled_shared_from_vec(sealed),
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendSealed as u16);
        hdr.body_len = body.len() as u32;

        let crate::DispatchResult::Response(reply) = disp.dispatch(&hdr, &body, sender_id) else {
            panic!("a prologue to stale keys must answer the sender, not drop in silence");
        };
        assert_eq!(
            veil_proto::codec::decode_header(&reply)
                .expect("hdr")
                .msg_type,
            AppMsg::AppSendUnopenable as u16,
        );
    }

    /// A frame over a direct session reaches the app naming the DEVICE it
    /// came from — the session peer, which the handshake proved — beside the
    /// sender. That is who waits for the acknowledgement: answering the
    /// identity instead let routing pick a sibling, and the device that sent
    /// kept re-sending into a flood of misrouted acks.
    #[test]
    fn a_direct_frame_names_the_device_it_came_from() {
        let device = [0xD7u8; 32];
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (_handle, mut rx) = disp.app_registry.register([0x22; 32], 7, 4);
        let body = veil_proto::app::AppSendPayload {
            src_app_id: [0x11; 32],
            app_id: [0x22; 32],
            endpoint_id: 7,
            data: veil_bufpool::pooled_shared_from_vec(b"hi".to_vec()),
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSend as u16);
        hdr.body_len = body.len() as u32;
        disp.dispatch(&hdr, &body, device);
        match rx.try_recv() {
            Ok(veil_app::registry::AppMessage::Deliver { origin_device, .. }) => {
                assert_eq!(origin_device, Some(device));
            }
            other => panic!("expected a Deliver, got {other:?}"),
        }
    }

    /// A frame of a conversation we no longer hold — what every frame of the
    /// old conversation gets once this side has given it up — earns the same
    /// reply, so the sender starts over instead of sealing into a chain nobody
    /// holds. Once per interval per peer: the frames it had in flight keep
    /// coming, and answering each would kill the conversation it just began.
    #[test]
    fn a_frame_for_a_conversation_we_do_not_hold_earns_one_unopenable_reply() {
        let us = [0xBBu8; 32];
        let sender_id = [0xAAu8; 32];
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.crypto = Arc::new(crate::CryptoContext {
            ratchet: Some(ratchet_runtime(us, [0x0B; 16])),
            ..(*disp.crypto).clone()
        });

        // marker ‖ version ‖ kind=FRAME ‖ sender_instance ‖ OUR instance ‖ body
        let mut sealed = vec![veil_proto::RATCHET_E2E_MARKER, 1, 1];
        sealed.extend_from_slice(&[0x0A; 16]);
        sealed.extend_from_slice(&[0x0B; 16]);
        sealed.extend_from_slice(&[0x5A; 64]);
        let frame = |data: Vec<u8>| {
            let body = veil_proto::app::AppSendPayload {
                src_app_id: [0x11; 32],
                app_id: [0x22; 32],
                endpoint_id: 7,
                data: veil_bufpool::pooled_shared_from_vec(data),
            }
            .encode();
            let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendSealed as u16);
            hdr.body_len = body.len() as u32;
            (hdr, body)
        };

        let (hdr, body) = frame(sealed.clone());
        let crate::DispatchResult::Response(reply) = disp.dispatch(&hdr, &body, sender_id) else {
            panic!("a frame for a dropped conversation must tell the sender to start over");
        };
        assert_eq!(
            veil_proto::codec::decode_header(&reply)
                .expect("hdr")
                .msg_type,
            AppMsg::AppSendUnopenable as u16,
        );
        let (hdr, body) = frame(sealed.clone());
        assert!(
            matches!(
                disp.dispatch(&hdr, &body, sender_id),
                crate::DispatchResult::NoResponse
            ),
            "the second in-flight frame must not be answered again at once",
        );
        let (hdr, body) = frame(sealed);
        assert!(
            matches!(
                disp.dispatch(&hdr, &body, [0xCCu8; 32]),
                crate::DispatchResult::Response(_)
            ),
            "the limit is per peer, not global",
        );
    }

    /// The sender-side half of the same feedback: an inbound
    /// `AppSendUnopenable` must invalidate the peer's cached certificate rows
    /// (via the runtime-wired hook), or the re-key it triggers re-reads the
    /// 30-minute cache and re-seals to the very row the peer just refused.
    #[test]
    fn an_unopenable_reply_drops_the_peers_cached_certs() {
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let hits: Arc<std::sync::Mutex<Vec<[u8; 32]>>> = Arc::default();
        {
            let hits = Arc::clone(&hits);
            *disp
                .peer_cert_invalidate
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(move |peer: &[u8; 32]| {
                hits.lock().unwrap_or_else(|p| p.into_inner()).push(*peer);
            }));
        }

        let peer = [0xAAu8; 32];
        let hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendUnopenable as u16);
        disp.dispatch(&hdr, &[], peer);

        assert_eq!(
            hits.lock().unwrap_or_else(|p| p.into_inner()).as_slice(),
            &[peer],
            "exactly the refusing peer's rows, nobody else's"
        );
    }

    /// X/V-01, the stream half. A byte-stream initiator reaches the app as the
    /// same raw 32 bytes a datagram sender did, so it carries a trust level
    /// too — and this is the one path that can legitimately claim
    /// `SessionPeer`, because the id comes from the authenticated OVL1 session
    /// the `APP_OPEN` arrived on rather than from anything in the frame body.
    ///
    /// Asserted on the message the ENDPOINT receives, not on the argument
    /// passed to `route_stream_open`: what matters is what the app is told.
    #[test]
    fn app_open_labels_the_initiator_as_the_authenticated_session_peer() {
        let opener = [0xAAu8; 32];
        let app_id = [0xCCu8; 32];
        let endpoint_id = 0xC0DE;

        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (_handle, mut rx) = disp.app_registry.register(app_id, endpoint_id, 16);

        let body = AppOpenPayload {
            app_id,
            endpoint_id,
            flags: 0,
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppOpen as u16);
        hdr.body_len = body.len() as u32;
        hdr.stream_id = 9;
        disp.dispatch(&hdr, &body, opener);

        match rx.try_recv() {
            Ok(AppMessage::StreamOpen {
                src_node_id,
                provenance,
                ..
            }) => {
                assert_eq!(src_node_id, opener);
                assert_eq!(
                    provenance,
                    SenderProvenance::SessionPeer,
                    "the opener IS the authenticated session peer — the app \
                     must be told that, not left to assume it",
                );
                assert!(provenance.is_authenticated());
            }
            other => panic!("expected a StreamOpen, got {other:?}"),
        }
    }
}

/// The address an APPLICATION knows this session's peer by.
///
/// Split out of `dispatch_app` so the choice can be exercised without standing
/// up a dispatcher, a ratchet and a live session: it is one decision — which of
/// a peer's TWO names to hand upward — and it is the decision that was wrong.
///
/// Returns the peer's sovereign identity when the OVL1 handshake proved one,
/// and the session peer itself otherwise. The fallback is the contract
/// `SessionRegistry::node_id_for_peer` states: a legacy peer proves no identity
/// and IS its own address.
pub(crate) fn sovereign_sender_of(
    session_registry: Option<&std::sync::Mutex<veil_session::SessionRegistry>>,
    peer: &NodeId,
) -> [u8; 32] {
    session_registry
        .and_then(|reg| lock!(reg).node_id_for_peer(peer))
        .unwrap_or(*peer.as_bytes())
}

#[cfg(test)]
mod sender_identity_tests {
    use super::*;
    use std::sync::Mutex;
    use veil_proto::session::{
        AttachPayload, CapabilitiesPayload, IdentityPayload, cap_flags, role_bits,
    };

    const DEVICE: [u8; 32] = [0x01u8; 32];
    const IDENTITY: [u8; 32] = [0x56u8; 32];

    /// The defect: the app was handed the DEVICE, so the ratchet looked its
    /// conversation up under an address the user has never seen.
    #[test]
    fn a_proved_peer_is_named_by_its_identity() {
        let reg = Mutex::new(registry_with(Some(IDENTITY)));
        assert_eq!(
            sovereign_sender_of(Some(&reg), &NodeId::from(DEVICE)),
            IDENTITY,
            "a peer that PROVED an identity must be named by it",
        );
    }

    /// A legacy peer proves nothing and IS its own address — the fallback
    /// `node_id_for_peer` documents. Silently renaming it would break every
    /// pre-sovereign conversation.
    #[test]
    fn an_unproved_peer_stays_its_own_address() {
        let reg = Mutex::new(registry_with(None));
        assert_eq!(
            sovereign_sender_of(Some(&reg), &NodeId::from(DEVICE)),
            DEVICE,
            "without a proof the peer is its own name",
        );
    }

    /// A dispatcher built without a session registry (test wiring, sovereign
    /// routing bypassed) must keep the behaviour it had, not lose the sender.
    #[test]
    fn without_a_registry_the_peer_is_its_own_address() {
        assert_eq!(
            sovereign_sender_of(None, &NodeId::from(DEVICE)),
            DEVICE,
            "no registry must not mean no sender",
        );
    }

    #[test]
    fn sealed_identity_rebind_requires_current_device_evidence_and_requests_it() {
        use std::sync::Arc;
        let us = [0xBB; 32];
        let instance = [0xCC; 16];
        let sender = super::tests::ratchet_runtime(IDENTITY, instance);
        let receiver = super::tests::ratchet_runtime(us, [0x0B; 16]);
        let ring = Arc::clone(&receiver.seed_ring.read().unwrap());
        let keys = Arc::clone(&receiver.peer_ratchet_keys);
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.crypto = Arc::new(crate::CryptoContext {
            ratchet: Some(receiver),
            ..(*disp.crypto).clone()
        });
        disp.session_registry = Some(Arc::new(Mutex::new(registry_with(Some(IDENTITY)))));
        let (app, endpoint) = ([0xBC; 32], 9);
        let (_handle, mut rx) = disp.app_registry.register(app, endpoint, 16);
        let warmed = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&warmed);
        *disp.peer_cert_warm.lock().unwrap() = Some(Arc::new(move |peer, instance| {
            captured.lock().unwrap().push((peer, instance));
        }));
        for verified in [false, true] {
            if verified {
                let pk = sender.seed_ring.read().unwrap().current_ratchet_pk();
                keys.write()
                    .unwrap()
                    .entry(IDENTITY)
                    .or_default()
                    .remember_with_device(instance, pk, u64::MAX, Some(DEVICE));
            }
            let ek = ring.current_ek();
            let pk = ring.current_ratchet_pk();
            let sealed = sender
                .seal_for(
                    veil_e2e::PeerRatchetKeys {
                        node_id: &us,
                        instance_id: &[0x0B; 16],
                        mlkem_ek: &ek,
                        ratchet_pk: &pk,
                        authorized_until_unix: u64::MAX,
                    },
                    b"sealed device claim",
                    veil_util::unix_secs_now_u64(),
                )
                .unwrap()
                .0;
            let body = AppSendPayload {
                src_app_id: app,
                app_id: app,
                endpoint_id: endpoint,
                data: veil_bufpool::pooled_shared_from_vec(sealed),
            }
            .encode();
            let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendSealed as u16);
            header.body_len = body.len() as u32;
            disp.dispatch(&header, &body, DEVICE);
            match rx.try_recv().expect("ciphertext remains readable") {
                veil_app::registry::AppMessage::Deliver {
                    src_node_id,
                    provenance,
                    data,
                    ..
                } => {
                    assert_eq!(src_node_id, IDENTITY);
                    assert_eq!(data.as_ref(), b"sealed device claim");
                    assert_eq!(
                        provenance,
                        if verified {
                            veil_proto::SenderProvenance::Signed
                        } else {
                            veil_proto::SenderProvenance::Claimed
                        }
                    );
                }
                other => panic!("expected delivery, got {other:?}"),
            }
        }
        assert_eq!(*warmed.lock().unwrap(), vec![(IDENTITY, instance)]);
    }

    #[test]
    fn an_old_session_delegation_cannot_open_an_identity_stream_without_current_evidence() {
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.session_registry = Some(std::sync::Arc::new(Mutex::new(registry_with(Some(
            IDENTITY,
        )))));
        let app_id = [0xCC; 32];
        let (_handle, mut rx) = disp.app_registry.register(app_id, 9, 16);
        let warmed = std::sync::Arc::new(Mutex::new(Vec::new()));
        let captured = std::sync::Arc::clone(&warmed);
        *disp.peer_cert_warm.lock().unwrap() = Some(std::sync::Arc::new(move |peer, instance| {
            captured.lock().unwrap().push((peer, instance));
        }));
        let body = AppOpenPayload {
            app_id,
            endpoint_id: 9,
            flags: 0,
        }
        .encode();
        let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppOpen as u16);
        header.body_len = body.len() as u32;
        header.stream_id = 41;
        disp.dispatch(&header, &body, DEVICE);
        assert!(
            rx.try_recv().is_err(),
            "the endpoint must not see an unconfirmed identity"
        );
        assert_eq!(*warmed.lock().unwrap(), vec![(IDENTITY, [0xCC; 16])]);
    }

    #[test]
    fn stream_open_keeps_device_route_and_proved_identity_separate() {
        for identity in [Some(IDENTITY), None] {
            let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
            disp.session_registry = Some(std::sync::Arc::new(Mutex::new(registry_with(identity))));
            if identity.is_some() {
                let runtime = super::tests::ratchet_runtime([0xBB; 32], [0x0B; 16]);
                runtime
                    .peer_ratchet_keys
                    .write()
                    .unwrap()
                    .entry(IDENTITY)
                    .or_default()
                    .remember_with_device([0xCC; 16], [0x11; 32], u64::MAX, Some(DEVICE));
                disp.crypto = std::sync::Arc::new(crate::CryptoContext {
                    ratchet: Some(runtime),
                    ..(*disp.crypto).clone()
                });
            }
            let app_id = [0xCC; 32];
            let (_handle, mut rx) = disp.app_registry.register(app_id, 9, 16);
            let body = AppOpenPayload {
                app_id,
                endpoint_id: 9,
                flags: 0,
            }
            .encode();
            let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppOpen as u16);
            header.body_len = body.len() as u32;
            header.stream_id = 41;
            disp.dispatch(&header, &body, DEVICE);
            match rx.try_recv().unwrap() {
                veil_app::registry::AppMessage::StreamOpen {
                    src_node_id,
                    src_identity,
                    provenance,
                    ..
                } => {
                    assert_eq!(
                        src_node_id, DEVICE,
                        "replies need the original device route"
                    );
                    assert_eq!(src_identity, identity.unwrap_or(DEVICE));
                    assert_eq!(provenance, veil_proto::SenderProvenance::SessionPeer);
                }
                other => panic!("expected stream open, got {other:?}"),
            }
        }
    }

    fn registry_with(sovereign: Option<[u8; 32]>) -> veil_session::SessionRegistry {
        let mut reg = veil_session::SessionRegistry::new();
        reg.insert(veil_session::SessionEntry {
            session_id: [0x77; 32],
            remote_node_id: DEVICE,
            remote_identity: IdentityPayload {
                algo: 1,
                public_key: DEVICE.to_vec(),
                nonce: b"nonce".to_vec(),
                node_id: DEVICE,
                mlkem_pubkey: None,
            },
            remote_capabilities: CapabilitiesPayload {
                extra_flags2: 0,
                extra_flags3: 0,
                roles_supported: role_bits::CORE,
                flags: cap_flags::CAN_RELAY,
                extra_flags: 0,
                discovery_mode: 0,
            },
            remote_attach: AttachPayload {
                role: 3,
                realm_id: 0,
                attach_epoch: 1,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: veil_session::RemoteRole::Core,
            validated_sovereign_identity: sovereign.map(|node_id| {
                veil_identity::verify::ValidatedIdentity {
                    node_id,
                    master_algo: 0,
                    master_pubkey: vec![0xEE; 32],
                    active_identity_pubkey: vec![0xFF; 32],
                    active_identity_algo: 0,
                    active_key_idx: 0,
                    active_device_id: DEVICE,
                    active_instance_id: [0xCC; 16],
                }
            }),
        });
        reg
    }
}
