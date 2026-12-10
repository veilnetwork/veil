//! Anonymity-cell relay handler.
//!
//! Wires [`crate::node::anonymity`] primitives into the
//! dispatcher's `FrameFamily::RelayChain` slot. Replaces the
//! stub that was returning `Violation` for all
//! RelayChain frames pending an ECDH-based rewrite — 's
//! `cell` + `onion` + `circuit` + `packet` modules ARE that rewrite.
//!
//! # Per-frame flow
//!
//! 1. Decode the frame body as a 512-byte
//!    [`veil_anonymity::cell::CELL_SIZE`] cell — anything
//!    else is a wire-format violation (operator misconfiguration or
//!    deliberate poisoning) and the handler returns `Violation`.
//!
//! 2. Peel one layer using the local node's
//!    `anonymity_x25519_sk` via
//!    [`veil_anonymity::packet::peel_anonymous_cell`].
//!    AEAD failure → `Violation` (likely tampered envelope or
//!    a frame intended for a different relay).
//!
//! 3. On [`CellPeelResult::Forward`]: locate the next-hop session
//!    in `session_tx_registry`, send the inner cell as a fresh
//!    `RelayChain::Hop` frame. If no session exists for the next
//!    hop the cell is dropped — anonymity layer doesn't surface
//!    "next hop offline" to the sender (which would leak path
//!    structure).
//!
//! 4. On [`CellPeelResult::Final`]: this node is the final
//!    destination. The payload's 1-byte kind tag routes it:
//!    `APP_DELIVER` is delivered to the local per-app inbox, and
//!    `INTRODUCE` is forwarded through the rendezvous-relay flow.
//!    (Earlier revisions only logged + metered the receipt; delivery
//!    is now wired — see the `CellPeelResult::Final` arm below.)
//!
//! # Why "drop on next-hop-down" is the right choice
//!
//! Tor handles relay-down by tearing down the circuit and surfacing
//! to the sender so it can rebuild. This cell-relay path has no
//! per-circuit teardown signal of its own (the separate
//! CircuitBuild/CircuitData state machine does; this older onion-cell
//! path does not), so the alternative is "send an error back through
//! the inbound path". But that error message would leak the position of the
//! failing hop to the sender's previous-hop observer, which is the
//! exact correlation attack the cell+onion+packet machinery is
//! designed to prevent. Silent drop is the safer v1 default; the
//! sender will retry with a fresh circuit when it notices the
//! lack of response at the application layer.

use veil_cfg::NodeId;
#[cfg(test)]
use veil_types::NodeIdBytes;
use veil_util::{lock, wlock};
// `Arc` referenced only from #[cfg(test)] paths in this file;
// cfg-gating the import avoids unused-import warning in non-test builds.
#[cfg(test)]
use std::sync::Arc;
use std::sync::{Mutex as StdMutex, OnceLock};

use super::{AuthDeliverInbound, DispatchResult, FrameDispatcher};
use veil_anonymity::{
    cell::CELL_SIZE,
    packet::{CellPeelResult, peel_anonymous_cell},
    rendezvous::{
        ForwardIntroducePayload, IntroducePayload, RegisterRendezvousPayload, RendezvousSubscriber,
        UnregisterRendezvousPayload, final_hop_kind,
    },
};
use veil_proto::{
    AppDeliverPayload,
    family::{FrameFamily, RelayChainMsg},
    header::FrameHeader,
};

/// Process-local elapsed seconds for circuit lifecycle timestamps.
fn circuit_now_tick() -> u64 {
    veil_anonymity::circuit_clock::now_secs()
}

#[derive(Default)]
struct CircuitDataDiag {
    rx: u64,
    fwd_relay_ok: u64,
    fwd_relay_fail: u64,
    fwd_terminus: u64,
    fwd_terminus_heartbeat: u64,
    splice_hit: u64,
    splice_miss: u64,
    splice_ok: u64,
    splice_fail: u64,
    ret_relay_ok: u64,
    ret_relay_fail: u64,
    send_missing: u64,
    send_full: u64,
    send_closed: u64,
    origin_open_ok: u64,
    origin_open_err: u64,
    origin_stream_ok: u64,
    origin_stream_full: u64,
    origin_stream_missing: u64,
    // A return cell that opened on one of OUR origin circuits but is NOT in
    // `stream_recv` — i.e. a sealed introduce/reply (mailbox path), NOT a
    // stream data cell. This is the EXPECTED path for reply circuits (built
    // without a stream_recv sink); counting it as `origin_stream_missing`
    // conflated normal mailbox traffic with a genuinely dropped stream sink
    // and made `ok:0 missing:N` look like a stream failure when the node was
    // only ever receiving introduce/reply cells.
    origin_introduce: u64,
    unknown: u64,
    last_logged_rx: u64,
    last_log: Option<std::time::Instant>,
}

static CIRCUIT_DATA_DIAG: OnceLock<StdMutex<CircuitDataDiag>> = OnceLock::new();

fn circuit_data_diag(update: impl FnOnce(&mut CircuitDataDiag)) {
    let mut diag = CIRCUIT_DATA_DIAG
        .get_or_init(|| StdMutex::new(CircuitDataDiag::default()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    update(&mut diag);
    if diag.rx == diag.last_logged_rx {
        return;
    }
    let now = std::time::Instant::now();
    if diag
        .last_log
        .is_some_and(|last| now.duration_since(last) < std::time::Duration::from_secs(2))
    {
        return;
    }
    diag.last_log = Some(now);
    diag.last_logged_rx = diag.rx;
    log::info!(
        "onion-stream.circuit-data rx={} fwd_relay={}/{} fwd_terminus={} hb={} \
         splice_hit={} splice_miss={} splice_send={}/{} ret_relay={}/{} \
         send_err=missing:{} full:{} closed:{} \
         origin_open={}/{} origin_stream=ok:{} full:{} missing:{} introduce:{} unknown={}",
        diag.rx,
        diag.fwd_relay_ok,
        diag.fwd_relay_fail,
        diag.fwd_terminus,
        diag.fwd_terminus_heartbeat,
        diag.splice_hit,
        diag.splice_miss,
        diag.splice_ok,
        diag.splice_fail,
        diag.ret_relay_ok,
        diag.ret_relay_fail,
        diag.send_missing,
        diag.send_full,
        diag.send_closed,
        diag.origin_open_ok,
        diag.origin_open_err,
        diag.origin_stream_ok,
        diag.origin_stream_full,
        diag.origin_stream_missing,
        diag.origin_introduce,
        diag.unknown,
    );
}

/// Outcome of attempting to forward an introduce down a return circuit.
/// Lets the caller tell a genuinely-unknown cookie apart from a known cookie
/// whose cell was simply not (re)sent.
enum CircuitIntroduceForward {
    /// A fresh introduce cell was framed and sent down the circuit.
    Forwarded,
    /// The cookie maps to a known circuit subscription, but no cell was sent —
    /// a replay we already forwarded, or a transient drop (cell oversize /
    /// return-seq exhausted / encode failure). The cookie WAS known.
    KnownButDropped,
    /// No circuit-backed subscription exists for this cookie.
    NotCircuit,
}

impl FrameDispatcher {
    /// Handle one inbound `FrameFamily::RelayChain` frame. See
    /// module docs for the per-frame flow.
    pub fn dispatch_relay_chain(
        &self,
        header: &FrameHeader,
        body: &[u8],
        node_id: NodeId,
    ) -> DispatchResult {
        self.dispatch_relay_chain_with_carrier(header, body, node_id, None)
    }

    pub(crate) fn dispatch_relay_chain_with_carrier(
        &self,
        header: &FrameHeader,
        body: &[u8],
        node_id: NodeId,
        carrier: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        // Format checks first (cheap, leak-free). Crypto-key check
        // last (its outcome is the one that could leak relay-capability
        // to a sender probe).
        let msg = match RelayChainMsg::try_from(header.msg_type) {
            Ok(m) => m,
            Err(_) => {
                return DispatchResult::Violation(format!(
                    "RelayChain: unknown msg_type {}",
                    header.msg_type,
                ));
            }
        };

        // Branch on msg_type before the cell-size check: only Hop
        // frames carry 512 B onion cells; Register / Unregister /
        // ForwardIntroduce are plain control frames over an
        // established OVL1 session.
        match msg {
            RelayChainMsg::Hop => {} // fall-through to cell processing below
            RelayChainMsg::RegisterRendezvous => {
                return self.handle_register_rendezvous(body, node_id);
            }
            RelayChainMsg::UnregisterRendezvous => {
                return self.handle_unregister_rendezvous(body, node_id);
            }
            RelayChainMsg::RegisterMailboxCookie => {
                return self.handle_register_mailbox_cookie(body, node_id);
            }
            RelayChainMsg::ForwardIntroduce => return self.handle_forward_introduce(body, node_id),
            // Stateful return circuits (onion-registration epic). Control frames
            // over an established session (NOT fixed CELL_SIZE), so return before
            // the Hop cell-size check below.
            RelayChainMsg::CircuitBuild => return self.handle_circuit_build(body, node_id),
            RelayChainMsg::CircuitData | RelayChainMsg::CircuitDatagram => {
                return self.handle_circuit_data(body, node_id, msg, carrier);
            }
            RelayChainMsg::CircuitKeepalive => {
                return self.handle_circuit_keepalive(body, node_id);
            }
            RelayChainMsg::CircuitTeardown => return self.handle_circuit_teardown(body, node_id),
            RelayChainMsg::CircuitBuilt => return self.handle_circuit_built(body, node_id),
        }

        if body.len() != CELL_SIZE {
            return DispatchResult::Violation(format!(
                "RelayChain::Hop body must be exactly {CELL_SIZE} B; got {}",
                body.len(),
            ));
        }
        // peel_anonymous_cell takes &[u8; CELL_SIZE] — promote.
        let cell: &[u8; CELL_SIZE] = body
            .try_into()
            .expect("body length verified to equal CELL_SIZE");

        // The handler runs only when the operator opted in to being
        // an anonymity relay (`[anonymity].relay_capable = true`)
        // AND the runtime threaded the SK into the dispatcher. When
        // the SK is missing we have no key to peel cells with — drop
        // silently, as if we'd never received the frame, since
        // returning Violation would leak "this node is not a relay"
        // to a sender probing for relay-capable peers.
        let Some(ref sk) = self.anonymity_x25519_sk else {
            // D5: counter for "operator forgot relay_capable=true"
            // vs "active probing for relay-capable peers" — surfacing via
            // metric is what makes this actionable; the log line alone gets
            // lost in volume on a busy bootstrap node.
            if let Some(m) = &self.metrics {
                m.inc_dropped_relay_frames();
            }
            self.logger.info(
                "anonymity.relay_chain.dropped",
                format!(
                    "received RelayChain frame from peer_id={peer_hex} but \
                     local node has no anonymity_x25519_sk (relay_capable=false?)",
                    peer_hex = veil_util::hex_str(node_id.as_bytes())
                ),
            );
            return DispatchResult::NoResponse;
        };

        match peel_anonymous_cell(cell, sk) {
            Ok(CellPeelResult::Forward {
                next_hop,
                outbound_cell,
            }) => {
                // Forward to next_hop's session, if we have one — but ONLY if
                // this node opted in to carrying others' circuits. A
                // `receive_anonymous`-only node owns the SK (to unseal its own
                // forwarded introduces + accept Final cells) yet must never
                // relay for strangers; it silently drops Forward cells (same
                // anti-leak policy — surfacing "I won't relay" would reveal the
                // node's capability to a probe).
                if self.anonymity_relay_capable {
                    self.forward_anonymous_cell(&next_hop, &outbound_cell[..]);
                }
                DispatchResult::NoResponse
            }
            Ok(CellPeelResult::Final { payload }) => {
                // tag-byte routing. Payload starts with a
                // 1-byte kind selector that tells us whether to
                // deliver locally (APP_DELIVER) or to forward
                // through the rendezvous-relay flow (INTRODUCE).
                if payload.is_empty() {
                    self.logger.info(
                        "anonymity.relay_chain.final.empty",
                        "Final-hop payload is empty (no kind tag); dropped",
                    );
                    return DispatchResult::NoResponse;
                }
                let kind = payload[0];
                let body = &payload[1..];
                match kind {
                    final_hop_kind::APP_DELIVER => self.handle_final_app_deliver(body),
                    final_hop_kind::APP_DELIVER_AUTH => self.handle_final_auth_deliver(body),
                    final_hop_kind::INTRODUCE => self.handle_final_introduce(body),
                    other => {
                        self.logger.info(
                            "anonymity.relay_chain.final.unknown_kind",
                            format!(
                                "Final-hop payload kind=0x{other:02x} not recognised; \
                                 {} B dropped",
                                body.len(),
                            ),
                        );
                        DispatchResult::NoResponse
                    }
                }
            }
            Err(e) => {
                // AEAD verification failed. Most likely: cell wasn't
                // intended for us (we're the wrong relay), or the
                // envelope was tampered with. Either way, silent drop.
                self.logger.info(
                    "anonymity.relay_chain.peel_failed",
                    format!(
                        "from peer_id={}: {e}",
                        veil_util::hex_str(node_id.as_bytes()),
                    ),
                );
                DispatchResult::NoResponse
            }
        }
    }

    /// Final-hop kind=APP_DELIVER: decode AppDeliverPayload and route
    /// to the addressed local endpoint via app_registry.
    /// behaviour, now triggered by explicit kind tag.
    fn handle_final_app_deliver(&self, body: &[u8]) -> DispatchResult {
        let p = match AppDeliverPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                self.logger.info(
                    "anonymity.relay_chain.final.decode_failed",
                    format!("AppDeliverPayload decode failed ({} B): {e}", body.len(),),
                );
                return DispatchResult::NoResponse;
            }
        };
        let data_len = p.data.len();
        let endpoint_id = p.endpoint_id;
        // `src_node_id` here is whatever the onion payload wrote — the plain
        // (unauthenticated) rendezvous kind. Nothing verifies it, by design:
        // this is the anonymous path. Hand it over labelled as a claim rather
        // than closing the path (X/V-01).
        let delivered = self.app_registry.route_ipc_deliver(
            p.src_node_id,
            veil_app::registry::SenderProvenance::Claimed,
            p.src_app_id,
            p.app_id,
            endpoint_id,
            p.data,
        );
        if delivered {
            self.logger.info(
                "anonymity.relay_chain.final.delivered",
                format!(
                    "delivered {data_len} B to local app endpoint \
                     (endpoint_id={endpoint_id})",
                ),
            );
        } else {
            self.logger.info(
                "anonymity.relay_chain.final.unbound",
                format!("no app bound to endpoint_id={endpoint_id}; {data_len} B dropped",),
            );
        }
        DispatchResult::NoResponse
    }

    /// Final-hop kind=APP_DELIVER_AUTH: an authenticated anonymous delivery
    /// (Epic 482 v1). Decode the `AuthAppDeliver` and hand it to the
    /// runtime-owned async verify+deliver task via `auth_deliver_tx`. This
    /// dispatcher is SYNC and has no identity resolver, while verification
    /// needs an async DHT resolve of the sender's identity document — so the
    /// crypto + replay check + final delivery all happen off-thread in the
    /// runtime task. Here we only decode (cheap, leak-free) and enqueue.
    ///
    /// `auth_deliver_tx` is `None` on dispatchers the runtime never wired
    /// (test harnesses) → the cell is dropped, same silent-drop policy as an
    /// unbound endpoint. A full channel also drops (best-effort; the sender
    /// learns from an app-layer timeout, never a synchronous error — which
    /// would leak first-hop reachability).
    fn handle_final_auth_deliver(&self, body: &[u8]) -> DispatchResult {
        match veil_proto::AuthAppDeliver::decode(body) {
            Ok(auth) => self.enqueue_auth_deliver(AuthDeliverInbound::Full(Box::new(auth))),
            Err(e) => self.logger.info(
                "anonymity.relay_chain.auth.decode_failed",
                format!("AuthAppDeliver decode failed ({} B): {e}", body.len()),
            ),
        }
        DispatchResult::NoResponse
    }

    /// Hand one inbound authenticated delivery (whole message or fragment) to
    /// the runtime-owned async verify+deliver task via `auth_deliver_tx`. The
    /// dispatcher is SYNC and has no identity resolver, while verification needs
    /// an async DHT resolve — so resolve + verify + replay + (reassembly +)
    /// delivery all happen off-thread. `auth_deliver_tx` is `None` on
    /// dispatchers the runtime never wired (test harnesses) → silent drop, same
    /// policy as an unbound endpoint. A full channel also drops (best-effort;
    /// the sender learns from an app-layer timeout, never a synchronous error —
    /// which would leak reachability).
    pub(crate) fn enqueue_auth_deliver(&self, inbound: AuthDeliverInbound) {
        self.try_enqueue_auth_deliver(inbound);
    }

    pub(crate) fn try_enqueue_auth_deliver(&self, inbound: AuthDeliverInbound) -> bool {
        let Some(tx) = lock!(self.auth_deliver_tx).as_ref().cloned() else {
            self.logger.info(
                "anonymity.relay_chain.auth.unwired",
                "authenticated delivery received but no verify task wired; dropped",
            );
            return false;
        };
        if let Err(e) = tx.try_send(inbound) {
            self.logger.info(
                "anonymity.relay_chain.auth.enqueue_dropped",
                format!("auth-deliver verify queue unavailable; dropped: {e}"),
            );
            return false;
        }
        true
    }

    /// Final-hop kind=INTRODUCE: this node is a rendezvous; look up
    /// the cookie's subscriber and forward the ciphertext over their
    /// established OVL1 session.
    fn handle_final_introduce(&self, body: &[u8]) -> DispatchResult {
        let intro = match IntroducePayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                self.logger.info(
                    "anonymity.relay_chain.introduce.decode_failed",
                    format!("IntroducePayload decode ({} B): {e}", body.len()),
                );
                return DispatchResult::NoResponse;
            }
        };
        // OBSERVABILITY (log-only): name the introduce's ARRIVAL at the
        // terminus so any drop further down this function can be correlated
        // with it. The cookie is truncated to a 4-byte prefix — enough to
        // diff against a registration, short enough not to hand a log-watcher
        // the full (public but subscriber-linkable) value.
        self.logger.debug(
            "anonymity.relay_chain.introduce.arrived",
            format!(
                "introduce at terminus: receiver={} cookie[..4]={} ct={} B",
                veil_util::hex_short(&intro.receiver_node_id),
                veil_util::hex_str(&intro.auth_cookie[..4]),
                intro.ciphertext.len(),
            ),
        );
        let Some(reg) = &self.rendezvous_registry else {
            self.logger.info(
                "anonymity.relay_chain.introduce.no_registry",
                "no rendezvous registry — node is not acting as a rendezvous",
            );
            return DispatchResult::NoResponse;
        };
        // Look up by (receiver_node_id, cookie). The registry is
        // namespaced by the registrant's authenticated peer_node_id, so
        // this resolves only the genuine receiver's entry — a squatter
        // who registered the same (public) cookie under a different
        // identity is keyed elsewhere and never matched here. This also
        // makes the old explicit `receiver_node_id == peer_node_id`
        // check structurally guaranteed: the resolved subscriber's
        // peer_node_id IS `intro.receiver_node_id`.
        let subscriber = match reg.lookup(&intro.receiver_node_id, &intro.auth_cookie) {
            Some(s) => s,
            None => {
                // No session-backed subscriber. Try a circuit-backed
                // (onion-registered) subscription, keyed by cookie ALONE — for a
                // LOCATION-anonymous service R forwards the introduce DOWN the
                // receiver's return circuit instead of over a direct session.
                match self.try_forward_introduce_via_circuit(&intro) {
                    #[allow(unused_variables)]
                    disposition @ (CircuitIntroduceForward::Forwarded
                    | CircuitIntroduceForward::KnownButDropped) => {
                        // Cookie was a known circuit subscription — either
                        // forwarded, or deliberately dropped (replay / cell
                        // budget / seq-exhausted). NOT an unknown cookie, so
                        // don't emit the cookie_unknown signal.
                        // INSTRUMENT (`relay-trace` feature, OFF in prod): both
                        // outcomes are otherwise silent, so a trace diff can't
                        // tell "delivered down the circuit" from "known cookie
                        // but cell dropped". Log the disposition + cookie.
                        #[cfg(feature = "relay-trace")]
                        {
                            let cf_cookie: String = intro
                                .auth_cookie
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            let (sig, msg) = match disposition {
                                CircuitIntroduceForward::Forwarded => (
                                    "anonymity.relay_chain.introduce.circuit_forwarded",
                                    "forwarded down the return circuit",
                                ),
                                _ => (
                                    "anonymity.relay_chain.introduce.known_but_dropped",
                                    "known circuit cookie; cell dropped (replay/budget/seq)",
                                ),
                            };
                            self.logger.info(
                                sig,
                                format!(
                                    "{msg}: receiver={} cookie={}",
                                    veil_util::hex_short(&intro.receiver_node_id),
                                    cf_cookie,
                                ),
                            );
                        }
                        return DispatchResult::NoResponse;
                    }
                    CircuitIntroduceForward::NotCircuit => {
                        // No entry for this (receiver, cookie) in either the
                        // session OR the circuit registry. Silent drop:
                        // surfacing this would leak "this rendezvous serves
                        // cookie X / Y" to sender probes — exactly what the
                        // auth_cookie cipher-shape is designed to hide.
                        // INSTRUMENT (`relay-trace` feature, OFF in prod): log the
                        // introduce's (receiver, cookie) so it can be diffed
                        // against the register.ok keys. The default build keeps the
                        // opaque message (surfacing the cookie would leak "this
                        // rendezvous serves cookie X" to sender probes).
                        #[cfg(feature = "relay-trace")]
                        {
                            let cu_cookie: String = intro
                                .auth_cookie
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect();
                            self.logger.info(
                                "anonymity.relay_chain.introduce.cookie_unknown",
                                format!(
                                    "no subscriber for receiver={} cookie={}; dropped",
                                    veil_util::hex_short(&intro.receiver_node_id),
                                    cu_cookie,
                                ),
                            );
                        }
                        // OBSERVABILITY (log-only): a 4-byte cookie prefix +
                        // registry occupancy — enough to tell "registration
                        // expired/evicted" from "never registered here"
                        // without logging the full linkable cookie.
                        #[cfg(not(feature = "relay-trace"))]
                        self.logger.info(
                            "anonymity.relay_chain.introduce.cookie_unknown",
                            format!(
                                "no subscriber for receiver={} cookie[..4]={} \
                                 (session_subs={} circuit_subs={}); dropped",
                                veil_util::hex_short(&intro.receiver_node_id),
                                veil_util::hex_str(&intro.auth_cookie[..4]),
                                reg.len(),
                                self.circuit_rendezvous.as_ref().map_or(0, |r| r.len()),
                            ),
                        );
                        return DispatchResult::NoResponse;
                    }
                }
            }
        };
        // Forward the ciphertext over the subscriber's OVL1 session.
        let forward = ForwardIntroducePayload {
            ciphertext: intro.ciphertext,
        };
        let body_bytes = match forward.encode() {
            Ok(b) => b,
            Err(_) => {
                // OBSERVABILITY (log-only): this was a fully silent drop of a
                // KNOWN-subscriber introduce (oversize ForwardIntroduce).
                self.logger.info(
                    "anonymity.relay_chain.introduce.session_encode_failed",
                    format!(
                        "ForwardIntroduce encode failed (ct={} B); introduce dropped",
                        forward.ciphertext.len(),
                    ),
                );
                return DispatchResult::NoResponse; // oversize (cap'd anyway)
            }
        };
        // subscriber.peer_node_id is the raw [u8; 32] from the
        // veil-anonymity crate — convert to NodeId at the boundary.
        let target = NodeId::from(subscriber.peer_node_id);
        // INSTRUMENT (`relay-trace` feature, OFF in prod): the session-forward
        // path is otherwise SILENT, so a live plain/session introduce delivery
        // left no log (only the circuit path logged introduce.forwarded) — making
        // "forwarded=0" misleading.
        #[cfg(feature = "relay-trace")]
        {
            let sf_cookie: String = intro
                .auth_cookie
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            self.logger.info(
                "anonymity.relay_chain.introduce.session_forwarded",
                format!(
                    "forwarded to receiver={} cookie={}",
                    veil_util::hex_short(&subscriber.peer_node_id),
                    sf_cookie,
                ),
            );
        }
        let sent = self.send_relay_chain_msg(&target, RelayChainMsg::ForwardIntroduce, &body_bytes);
        // OBSERVABILITY (log-only): session-forward outcome. sent=false is the
        // drop point (send.peer_unreachable, just logged, names the send error).
        self.logger.debug(
            "anonymity.relay_chain.introduce.session_forward",
            format!(
                "sent={sent} receiver={} bytes={}",
                veil_util::hex_short(&subscriber.peer_node_id),
                body_bytes.len(),
            ),
        );
        DispatchResult::NoResponse
    }

    /// Receiver → relay: register a PRIVATE mailbox fetch cookie, keyed by the
    /// authenticated session source (`node_id`) — so a node can only register
    /// its own. Stored in the mailbox-specific registry (NOT the rendezvous one),
    /// which the mailbox bridge consults to authorize fetch/ack. Fire-and-forget
    /// (no reply); the receiver re-registers each epoch.
    fn handle_register_mailbox_cookie(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        use veil_anonymity::mailbox_cookie_registry::RegisterMailboxCookiePayload;
        let req = match RegisterMailboxCookiePayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                return DispatchResult::Violation(format!("RegisterMailboxCookie decode: {e}"));
            }
        };
        let Some(reg) = &self.mailbox_cookie_registry else {
            // Node is not a mailbox relay — anti-leak silent drop (a Violation
            // would identify "this node won't serve as a mailbox" to a prober).
            return DispatchResult::NoResponse;
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut w) = reg.write() {
            w.register(*node_id.as_bytes(), req.cookie, now);
            self.logger.info(
                "mailbox.cookie.register.ok",
                format!(
                    "registered mailbox fetch-cookie from peer={}",
                    veil_util::hex_short(node_id.as_bytes())
                ),
            );
        }
        DispatchResult::NoResponse
    }

    /// Receiver → rendezvous: register a cookie. Idempotent on
    /// same-subscriber repeat. Rejects on cookie collision (different
    /// peer holds it) and on registry-full.
    fn handle_register_rendezvous(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        let req = match RegisterRendezvousPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                return DispatchResult::Violation(format!("Register decode: {e}"));
            }
        };
        let Some(reg) = &self.rendezvous_registry else {
            // Node not configured as rendezvous — anti-leak silent drop
            // (returning Violation would identify "this node will not
            // serve as rendezvous" to anyone probing).
            return DispatchResult::NoResponse;
        };
        let now = veil_anonymity::circuit_clock::now_secs();
        let subscriber = RendezvousSubscriber {
            // veil-anonymity stores peer_node_id as raw [u8; 32]
            // (it's an external crate that doesn't know about
            // `cfg::NodeId`). Convert at the crate boundary.
            peer_node_id: *node_id.as_bytes(),
            receiver_x25519_pk: req.receiver_x25519_pk,
            registered_at_tick: now,
        };
        // The address this peer ANSWERS FOR, when it is not the one it
        // connected as. A device connects under its own transport id; its
        // contacts know it by the IDENTITY address, so an introduce names the
        // identity and finds nothing keyed under the device. The proof is
        // already here — the handshake validated the peer's sovereign binding
        // and the session carries it — so this asks rather than takes anything
        // on trust, and a peer with no sovereign identity is unaffected.
        let answers_for = self
            .session_registry
            .as_ref()
            .and_then(|reg| {
                let g = reg.lock().unwrap_or_else(|p| p.into_inner());
                // BY PEER ID, which is what a registration arrives under. The
                // by-identity index is keyed by the sovereign address and
                // misses a lookup made with the transport id — the session is
                // there, under the other key.
                g.node_id_for_peer(&node_id)
            })
            .filter(|identity| identity != node_id.as_bytes());
        if let Some(identity) = answers_for {
            // Keyed under the identity, but still ROUTED to this device: the
            // subscriber's peer_node_id is the session the introduce is
            // forwarded over, and an identity is not a session.
            match reg.register_as(identity, req.auth_cookie, subscriber.clone()) {
                Ok(()) => {}
                Err(e) => {
                    // The device registration below is what the node had
                    // before this existed, so a refusal here costs nothing
                    // that was working — log and carry on rather than deny
                    // the peer its own slot.
                    self.logger.info(
                        "anonymity.relay_chain.register.identity_refused",
                        format!(
                            "cookie from peer={} could not also be keyed under \
                             its identity {}: {e:?}",
                            veil_util::hex_short(node_id.as_bytes()),
                            veil_util::hex_short(&identity),
                        ),
                    );
                }
            }
        }
        match reg.register(req.auth_cookie, subscriber) {
            Ok(()) => {
                // INSTRUMENT (`relay-trace` feature, OFF in prod): include the
                // cookie so a register.ok can be diffed against an introduce's
                // cookie_unknown. Default build omits it (a registered cookie is a
                // subscriber-linkable value).
                #[cfg(feature = "relay-trace")]
                {
                    let reg_cookie: String =
                        req.auth_cookie.iter().map(|b| format!("{b:02x}")).collect();
                    self.logger.info(
                        "anonymity.relay_chain.register.ok",
                        format!(
                            "registered cookie={} from peer={}; total registrations={}",
                            reg_cookie,
                            veil_util::hex_short(node_id.as_bytes()),
                            reg.len(),
                        ),
                    );
                }
                #[cfg(not(feature = "relay-trace"))]
                self.logger.info(
                    "anonymity.relay_chain.register.ok",
                    format!(
                        "registered cookie from peer={}; total registrations={}",
                        veil_util::hex_short(node_id.as_bytes()),
                        reg.len(),
                    ),
                );
            }
            Err(e) => {
                self.logger.warn(
                    "anonymity.relay_chain.register.rejected",
                    format!(
                        "from peer={}: {e}",
                        veil_util::hex_short(node_id.as_bytes()),
                    ),
                );
            }
        }
        DispatchResult::NoResponse
    }

    /// Receiver → rendezvous: drop a previously-registered cookie.
    fn handle_unregister_rendezvous(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        let req = match UnregisterRendezvousPayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                return DispatchResult::Violation(format!("Unregister decode: {e}"));
            }
        };
        let Some(reg) = &self.rendezvous_registry else {
            return DispatchResult::NoResponse;
        };
        let removed = reg.unregister(&req.auth_cookie, node_id.as_bytes());
        self.logger.info(
            "anonymity.relay_chain.unregister",
            format!(
                "peer={} requested unregister; removed={removed}",
                veil_util::hex_short(node_id.as_bytes()),
            ),
        );
        DispatchResult::NoResponse
    }

    /// Rendezvous → receiver: forwarded Introduce ciphertext arrived;
    /// decrypt with our anonymity_x25519_sk and route the inner
    /// AppDeliverPayload via app_registry.
    fn handle_forward_introduce(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        let p = match ForwardIntroducePayload::decode(body) {
            Ok(p) => p,
            Err(e) => {
                return DispatchResult::Violation(format!("ForwardIntroduce decode: {e}"));
            }
        };
        // Session-forwarded: arrived via our RENDEZVOUS registration, not one
        // of our reply circuits.
        self.process_introduce_ciphertext(&p.ciphertext, node_id.as_bytes(), false)
    }

    /// Decrypt a sealed introduce ciphertext (replay-protected) with our
    /// anonymity key and dispatch the inner final-hop payload (APP_DELIVER /
    /// APP_DELIVER_AUTH). Shared by the SESSION forward path
    /// ([`Self::handle_forward_introduce`]) and the CIRCUIT origin-receive path
    /// (a return cell the originator opened — b5b). `via_reply_circuit` is true
    /// only on the latter when the opened circuit is one of OUR ephemeral reply
    /// circuits (see [`AuthDeliverInbound::Fragment`]).
    fn process_introduce_ciphertext(
        &self,
        ciphertext: &[u8],
        peer: &[u8; 32],
        via_reply_circuit: bool,
    ) -> DispatchResult {
        let Some(ref sk) = self.anonymity_x25519_sk else {
            // Not configured for anonymity — silent drop (anti-leak).
            self.logger.info(
                "anonymity.relay_chain.forward.no_sk",
                "received forwarded introduce but no anonymity_x25519_sk wired",
            );
            return DispatchResult::NoResponse;
        };
        // replay-protected decrypt. A captured
        // ciphertext re-submitted to this dispatcher is rejected at
        // the cache lookup BEFORE the AEAD verify, so a replay flood
        // costs only a HashMap lookup per packet.
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let plaintext = match veil_anonymity::rendezvous::decrypt_introduce_checked(
            ciphertext,
            sk,
            &self.introduce_replay_cache,
            now_unix,
        ) {
            Ok(pt) => pt,
            Err(veil_anonymity::rendezvous::RendezvousError::Replay) => {
                // Captured-and-replayed Introduce. Silent drop —
                // logging would be a timing oracle confirming "this
                // node decrypted that ciphertext successfully once".
                // Replay-detection counter would land here if a
                // future SOC dashboard requires it; current rate-
                // limit + abuse tracker covers operator visibility.
                // OBSERVABILITY (DEBUG only — the prod default stays silent,
                // so the timing-oracle stance above stands): a LIVE introduce
                // swallowed here (e.g. the same sealed bytes already came via
                // another leg) was otherwise invisible.
                self.logger.debug(
                    "anonymity.relay_chain.forward.replay_dropped",
                    format!(
                        "sealed introduce dropped as replay (from peer={}, \
                         via_reply={via_reply_circuit})",
                        veil_util::hex_short(peer),
                    ),
                );
                return DispatchResult::NoResponse;
            }
            Err(_) => {
                // AEAD failed — most likely sender encrypted to a
                // different x25519 key (stale ad) or random poison.
                // Silent drop.
                self.logger.info(
                    "anonymity.relay_chain.forward.decrypt_failed",
                    format!(
                        "decrypt failed for forward from peer={}",
                        veil_util::hex_short(peer),
                    ),
                );
                return DispatchResult::NoResponse;
            }
        };
        // The decrypted plaintext is tagged with a `final_hop_kind` so the
        // receiver can tell a plain delivery from an authenticated one. Plain
        // rendezvous sends `APP_DELIVER`; the authenticated path sends
        // `APP_DELIVER_AUTH` fragments (reassembled + verified by the runtime
        // task — the recipient learns the VERIFIED sender).
        let Some((&kind, inner)) = plaintext.split_first() else {
            self.logger.info(
                "anonymity.relay_chain.forward.empty",
                "decrypted rendezvous plaintext is empty; dropped",
            );
            return DispatchResult::NoResponse;
        };
        match kind {
            final_hop_kind::APP_DELIVER => {
                let app_deliver = match AppDeliverPayload::decode(inner) {
                    Ok(p) => p,
                    Err(e) => {
                        self.logger.info(
                            "anonymity.relay_chain.forward.payload_decode_failed",
                            format!("AppDeliverPayload decode: {e}"),
                        );
                        return DispatchResult::NoResponse;
                    }
                };
                let data_len = app_deliver.data.len();
                let endpoint_id = app_deliver.endpoint_id;
                // Plain rendezvous kind — the sender is anonymous by design and
                // `src_node_id` is an unverified claim (the verified flow is
                // APP_DELIVER_AUTH, below).
                let delivered = self.app_registry.route_ipc_deliver(
                    app_deliver.src_node_id,
                    veil_app::registry::SenderProvenance::Claimed,
                    app_deliver.src_app_id,
                    app_deliver.app_id,
                    endpoint_id,
                    app_deliver.data,
                );
                if delivered {
                    self.logger.info(
                        "anonymity.relay_chain.forward.delivered",
                        format!(
                            "delivered {data_len} B via rendezvous to endpoint_id={endpoint_id}"
                        ),
                    );
                } else {
                    self.logger.info(
                        "anonymity.relay_chain.forward.unbound",
                        format!("no app bound to endpoint_id={endpoint_id}; {data_len} B dropped"),
                    );
                }
            }
            final_hop_kind::APP_DELIVER_AUTH => {
                // A fragment of a signed AuthAppDeliver — hand to the runtime
                // task to reassemble + verify + deliver with the VERIFIED sender.
                match veil_proto::AuthDeliverFragment::decode(inner) {
                    Ok(frag) => self.enqueue_auth_deliver(AuthDeliverInbound::Fragment {
                        frag,
                        via_reply_circuit,
                    }),
                    Err(e) => self.logger.info(
                        "anonymity.relay_chain.forward.auth_decode_failed",
                        format!("AuthDeliverFragment decode: {e}"),
                    ),
                }
            }
            final_hop_kind::APP_DELIVER_FRAGMENT => {
                match veil_proto::AuthDeliverFragment::decode(inner) {
                    Ok(frag) => {
                        self.enqueue_auth_deliver(AuthDeliverInbound::AnonymousFragment { frag })
                    }
                    Err(e) => self.logger.info(
                        "anonymity.relay_chain.forward.anonymous_fragment_decode_failed",
                        format!("anonymous AppDeliver fragment decode: {e}"),
                    ),
                }
            }
            other => self.logger.info(
                "anonymity.relay_chain.forward.unknown_kind",
                format!("rendezvous plaintext kind=0x{other:02x} not recognised; dropped"),
            ),
        }
        DispatchResult::NoResponse
    }

    // ── Stateful return circuits (onion-registration epic) ─────────────
    //
    // NOTE: circuit data cells are currently variable-size (each hop's AEAD tag
    // grows/shrinks the layered ciphertext), which leaks hop position to a
    // passive observer. Fixed-size cell padding (482.7 §4 — the cell layer
    // provides the fixed envelope) is a follow-up; tracked as a b6 refinement.

    /// `RelayChainMsg::CircuitBuild`: peel one setup layer, install the per-hop
    /// state, then forward the inner setup to the next hop (or, at the terminus,
    /// surface the piggy-backed payload). `node_id` is the authenticated sender
    /// = this hop's `prev_link`.
    fn handle_circuit_build(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        let (Some(sk), Some(table)) = (&self.anonymity_x25519_sk, &self.circuit_table) else {
            // Not circuit-capable — anti-leak silent drop (a Violation would
            // confirm relay-capability to a prober).
            return DispatchResult::NoResponse;
        };
        let peeled = match veil_anonymity::circuit_setup::peel_circuit_setup(body, sk) {
            Ok(p) => p,
            Err(_) => return DispatchResult::NoResponse, // bad/foreign setup — drop
        };
        let now = circuit_now_tick();
        let prev_link = *node_id.as_bytes();
        match peeled {
            veil_anonymity::circuit_setup::SetupPeelResult::Forward {
                install,
                next_hop,
                inner,
            } => {
                // Somebody else's circuit, carried on this node's hourly budget
                // for other people's work (report12 V-M8). `RelayCircuit` was
                // in the enum and its label and nowhere else, so relaying was
                // the one service that cost the meter nothing at all — on a
                // phone, where serving others is most of the bill.
                //
                // Refused at ADMISSION only. A circuit already carrying traffic
                // is left alone: cutting one mid-conversation would take down
                // somebody's live path over an accounting decision, and the
                // per-link caps already bound how many can exist at once. What
                // a spent budget stops is taking on MORE.
                //
                // The setup body is what can be measured here; the frames this
                // circuit will forward are charged as they pass, below.
                // Declined silently, like every other refusal on this path — a
                // Violation would confirm relay-capability to a prober.
                if !self.abuse.service_budget.try_serve(
                    crate::service_budget::ServiceKind::RelayCircuit,
                    body.len() as u64,
                ) {
                    return DispatchResult::NoResponse;
                }
                if let Err(e) = table.install(&install, prev_link, Some(next_hop), now) {
                    // OBSERVABILITY (log-only): a refused install was FULLY
                    // silent — the setup is dropped, the originator sees only a
                    // missing CircuitBuilt ACK, and the sender goes on to hand
                    // out a cookie this relay never bound (surfacing later as
                    // introduce.cookie_unknown at the terminus). On a small
                    // topology the per-link buckets (64 slots × 300 s idle
                    // hold, one circuit per SEND over 2 links) sat permanently
                    // full, so this refusal was the COMMON case, not the edge —
                    // it must leave exactly one line. Wire behaviour unchanged
                    // (anti-leak: still no Violation response).
                    self.logger.info(
                        "anonymity.circuit.install_refused",
                        format!(
                            "circuit install refused ({e:?}) at middle hop: \
                             prev={} bucket={}/{} table={}; setup dropped",
                            veil_util::hex_short(&prev_link),
                            table.link_occupancy(&prev_link),
                            veil_anonymity::circuit_table::MAX_CIRCUITS_PER_LINK,
                            table.len(),
                        ),
                    );
                    return DispatchResult::NoResponse; // cap/duplicate — drop
                }
                self.send_relay_chain_msg(
                    &NodeId::from(next_hop),
                    RelayChainMsg::CircuitBuild,
                    &inner,
                );
            }
            veil_anonymity::circuit_setup::SetupPeelResult::Terminus { install, payload } => {
                let circuit = match table.install(&install, prev_link, None, now) {
                    Ok(c) => c,
                    Err(e) => {
                        // OBSERVABILITY (log-only): the terminus twin of the
                        // middle-hop line above — THE refusal that killed
                        // rendezvous registrations on small topologies. The
                        // piggy-backed cookie registration is never processed,
                        // so the sender's peer introduces at a cookie this
                        // relay never bound → cookie_unknown. One line per
                        // refusal; wire stays silent (anti-leak).
                        self.logger.info(
                            "anonymity.circuit.install_refused",
                            format!(
                                "circuit install refused ({e:?}) at terminus: \
                                 prev={} bucket={}/{} table={}; registration \
                                 payload dropped unprocessed",
                                veil_util::hex_short(&prev_link),
                                table.link_occupancy(&prev_link),
                                veil_anonymity::circuit_table::MAX_CIRCUITS_PER_LINK,
                                table.len(),
                            ),
                        );
                        return DispatchResult::NoResponse;
                    }
                };
                let circuit_id_in = circuit.circuit_id_in;

                // diff-audit B1: the `CircuitBuilt` ACK must mean "this circuit is
                // USABLE for its role", not merely "transport reached the
                // terminus". The originator marks the circuit CONFIRMED on this
                // ACK and FREEZES that path; if the piggy-backed cookie
                // registration was rejected (squat / stale-epoch / malformed /
                // registry full), the onion service is dark even though the path
                // is up. So for a circuit that carries a rendezvous registration,
                // emit the ACK ONLY AFTER the cookie→circuit binding succeeds — a
                // failed registration leaves the originator UNconfirmed, so its
                // maintenance tick re-selects a fresh path instead of freezing a
                // service that can't be reached. A circuit with no registration
                // payload (or arriving where no registry is configured) is a pure
                // transport circuit and is ACK'd immediately, as before.
                //
                // R never learns the receiver's node_id (cookie-keyed,
                // first-wins). A failed registration leaves the bare circuit
                // installed (idle-GC'd) — anti-leak silent.
                let usable = match (
                    self.circuit_rendezvous.as_ref(),
                    veil_anonymity::circuit_register::CircuitRegisterPayload::decode(&payload),
                ) {
                    (Some(reg), Some(p)) => match reg.register(&p, circuit, now) {
                        Ok(()) => {
                            // INSTRUMENT (`relay-trace` feature, OFF in prod): the
                            // circuit path is the anonymous receiver's registration,
                            // so a cookie_unknown diff needs its cookie too. Default
                            // build keeps the cookie out of the log (linkable value).
                            #[cfg(feature = "relay-trace")]
                            {
                                let cr_cookie: String =
                                    p.cookie.iter().map(|b| format!("{b:02x}")).collect();
                                self.logger.info(
                                    "anonymity.circuit.registered",
                                    format!(
                                        "circuit-rendezvous registration bound cookie={cr_cookie} epoch={} to a return circuit",
                                        p.epoch,
                                    ),
                                );
                            }
                            #[cfg(not(feature = "relay-trace"))]
                            self.logger.info(
                                "anonymity.circuit.registered",
                                "circuit-rendezvous registration bound a cookie to a return circuit",
                            );
                            true
                        }
                        Err(e) => {
                            #[cfg(feature = "relay-trace")]
                            {
                                let cr_cookie: String =
                                    p.cookie.iter().map(|b| format!("{b:02x}")).collect();
                                self.logger.info(
                                    "anonymity.circuit.register_rejected",
                                    format!(
                                        "circuit registration rejected: {e:?} cookie={cr_cookie} epoch={} — not ACKing",
                                        p.epoch,
                                    ),
                                );
                            }
                            #[cfg(not(feature = "relay-trace"))]
                            self.logger.info(
                                "anonymity.circuit.register_rejected",
                                format!("circuit registration rejected: {e:?} — not ACKing"),
                            );
                            false
                        }
                    },
                    // No registry here, or the payload is not a registration:
                    // pure transport circuit — confirm transport reachability.
                    _ => true,
                };

                if usable {
                    // Prove to the originator that the ACK came from the
                    // terminus and not from a hop in between: only the two of
                    // us hold this circuit's terminus key (it arrived sealed
                    // to our X25519 key inside the setup envelope).
                    let ack = veil_anonymity::circuit_wire::CircuitBuiltPayload {
                        circuit_id: circuit_id_in,
                        token: veil_anonymity::circuit_wire::circuit_built_token(
                            &install.circuit_key,
                        ),
                    };
                    self.send_relay_chain_msg(
                        &NodeId::from(prev_link),
                        RelayChainMsg::CircuitBuilt,
                        &ack.encode(),
                    );
                }
            }
        }
        DispatchResult::NoResponse
    }

    /// `RelayChainMsg::CircuitData`: re-tag + relay a data cell. A cell matching
    /// the FORWARD index (arrived from `prev_link`) is unwrapped one layer and
    /// passed toward the terminus; a cell matching the BACKWARD index (arrived
    /// from `next_link`) gets ANOTHER layer and is passed toward the originator.
    fn handle_circuit_data(
        &self,
        body: &[u8],
        node_id: NodeId,
        transport: RelayChainMsg,
        carrier: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        use veil_anonymity::circuit_data::{Direction, apply_layer, read_payload};
        use veil_anonymity::circuit_register::COOKIE_LEN;
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        let cell = match CircuitDataPayload::decode(body) {
            Ok(c) => c,
            Err(_) => {
                // OBSERVABILITY (log-only): demux failure — malformed cell.
                self.logger.debug(
                    "anonymity.circuit.data_decode_failed",
                    format!(
                        "CircuitData decode failed ({} B) from peer={}; dropped",
                        body.len(),
                        veil_util::hex_short(node_id.as_bytes()),
                    ),
                );
                return DispatchResult::NoResponse;
            }
        };
        circuit_data_diag(|d| d.rx = d.rx.saturating_add(1));
        let link = *node_id.as_bytes();
        let now = circuit_now_tick();

        // Relay paths — only if this node carries others' circuits (a receive-
        // only service has no relay table but still ORIGINATES below). Layers are
        // length-preserving XOR (2a) — cells are FIXED-SIZE on every link; the
        // relay can't authenticate (no per-layer tag), so the replay window is
        // seq-only and end-to-end integrity is the inner introduce's own AEAD.
        if let Some(table) = &self.circuit_table {
            // FORWARD cell: arrived from prev_link tagged circuit_id_in.
            if let Some(state) = table.lookup_forward(&link, cell.circuit_id) {
                // The circuit is known now, so its size can finally be checked
                // (decode could not: the id that names the circuit lives inside
                // the header). A cell of any other size is not one of this
                // circuit's — refuse it rather than relay a distinguishable
                // quantum onward.
                if cell.expect_cell(state.cell_bytes).is_err() {
                    self.logger.debug(
                        "anonymity.circuit.wrong_cell_size",
                        format!(
                            "forward cell {} B != circuit's {} B: circuit_id={}; dropped",
                            cell.ciphertext.len(),
                            state.cell_bytes.get(),
                            cell.circuit_id,
                        ),
                    );
                    return DispatchResult::NoResponse;
                }
                if !state
                    .replay_fwd
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .accept(cell.seq)
                {
                    // OBSERVABILITY (log-only): a forward cell silently eaten
                    // by the replay window.
                    self.logger.debug(
                        "anonymity.circuit.replay_fwd_dropped",
                        format!(
                            "forward cell replay/too-old: circuit_id={} seq={}",
                            cell.circuit_id, cell.seq,
                        ),
                    );
                    return DispatchResult::NoResponse; // replay / too-old
                }
                if transport == RelayChainMsg::CircuitDatagram {
                    state.observe_carrier(true, cell.seq, carrier);
                }
                state.touch(now);
                let mut buf = cell.ciphertext.clone();
                apply_layer(&state.circuit_key, Direction::Forward, cell.seq, &mut buf);
                match state.next_link {
                    Some(nl) => {
                        let out = CircuitDataPayload {
                            circuit_id: state.circuit_id_out,
                            seq: cell.seq,
                            ciphertext: buf,
                        };
                        if let Ok(b) = out.encode(state.cell_bytes) {
                            // What relaying actually costs, charged as it is
                            // spent (report12 V-M8). Recorded rather than
                            // asked: this circuit was admitted at build time,
                            // and cutting it here would take down a live path
                            // over accounting. The balance goes into debt and
                            // the next BUILD waits for it — which is the lever,
                            // and the same shape the FindValue reconciliation
                            // uses one module over.
                            self.abuse.service_budget.note_served(
                                crate::service_budget::ServiceKind::RelayCircuit,
                                b.len() as u64,
                            );
                            let sent = self.send_relay_chain_msg_on_carrier(
                                &NodeId::from(nl),
                                transport,
                                &b,
                                Some(state.outbound_carrier(true)),
                            );
                            circuit_data_diag(|d| {
                                if sent {
                                    d.fwd_relay_ok = d.fwd_relay_ok.saturating_add(1);
                                } else {
                                    d.fwd_relay_fail = d.fwd_relay_fail.saturating_add(1);
                                }
                            });
                        }
                    }
                    None => {
                        // Terminus. onion-stream R-SPLICE: a framed payload of
                        // `[target_cookie 16][stream bytes]` whose cookie is a
                        // circuit-registered rendezvous cookie is forwarded down
                        // THAT receiver's circuit as a RETURN cell — the bulk
                        // bidirectional splice (like try_forward_introduce_via_circuit
                        // but no signature/dedup; the byte-stream layer above gives
                        // reliability + ordering). Anything else is a plain terminus
                        // delivery (logged). Forward-terminus CircuitData carries no
                        // other traffic today, so this overload is safe.
                        circuit_data_diag(|d| d.fwd_terminus = d.fwd_terminus.saturating_add(1));
                        let payload = read_payload(&buf);
                        // Receiver keepalive: a heartbeat cell sent UP its own
                        // inbound circuit to keep the path's TCP sessions warm.
                        // It carries no data — absorb it silently (do NOT log it
                        // as terminus_data, and never try to splice it).
                        if let Some(p) = &payload
                            && veil_anonymity::circuit_data::is_heartbeat(p)
                        {
                            circuit_data_diag(|d| {
                                d.fwd_terminus_heartbeat =
                                    d.fwd_terminus_heartbeat.saturating_add(1)
                            });
                            return DispatchResult::NoResponse;
                        }
                        let mut spliced = false;
                        if let Some(p) = &payload
                            && p.len() >= COOKIE_LEN
                            && let Some(reg) = &self.circuit_rendezvous
                        {
                            let mut cookie = [0u8; COOKIE_LEN];
                            cookie.copy_from_slice(&p[..COOKIE_LEN]);
                            if let Some(circuit) = reg.lookup(&cookie) {
                                circuit_data_diag(|d| {
                                    d.splice_hit = d.splice_hit.saturating_add(1)
                                });
                                spliced =
                                    self.splice_stream_cell(&circuit, &p[COOKIE_LEN..], transport);
                            } else {
                                circuit_data_diag(|d| {
                                    d.splice_miss = d.splice_miss.saturating_add(1);
                                });
                                // OBSERVABILITY (log-only): per-event line for
                                // the splice_miss counter — the leading 16 B
                                // did not resolve as a registered cookie, so
                                // the cell falls through to terminus_data.
                                self.logger.debug(
                                    "anonymity.circuit.splice_miss",
                                    format!(
                                        "terminus cell cookie[..4]={} not in \
                                         circuit-rendezvous registry ({} B)",
                                        veil_util::hex_str(&cookie[..4]),
                                        p.len(),
                                    ),
                                );
                            }
                        }
                        if !spliced && let Some(p) = &payload {
                            self.logger.info(
                                "anonymity.circuit.terminus_data",
                                format!("circuit terminus rx {} B", p.len()),
                            );
                        }
                        if payload.is_none() {
                            // OBSERVABILITY (log-only): an unframeable terminus
                            // cell previously died with no counter AND no line.
                            self.logger.debug(
                                "anonymity.circuit.terminus_unframed",
                                format!(
                                    "terminus cell payload unframeable: \
                                     circuit_id={} seq={} ({} B); dropped",
                                    cell.circuit_id,
                                    cell.seq,
                                    buf.len(),
                                ),
                            );
                        }
                    }
                }
                return DispatchResult::NoResponse;
            }

            // RETURN cell: arrived from next_link tagged circuit_id_out. This relay
            // applies its layer and passes toward the originator (prev_link).
            if let Some(state) = table.lookup_backward(&link, cell.circuit_id) {
                if cell.expect_cell(state.cell_bytes).is_err() {
                    self.logger.debug(
                        "anonymity.circuit.wrong_cell_size",
                        format!(
                            "return cell {} B != circuit's {} B: circuit_id={}; dropped",
                            cell.ciphertext.len(),
                            state.cell_bytes.get(),
                            cell.circuit_id,
                        ),
                    );
                    return DispatchResult::NoResponse;
                }
                if !state
                    .replay_ret
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .accept(cell.seq)
                {
                    // OBSERVABILITY (log-only): a return cell (possibly a
                    // forwarded introduce in transit) eaten by the replay
                    // window at a middle hop.
                    self.logger.debug(
                        "anonymity.circuit.replay_ret_dropped",
                        format!(
                            "return cell replay/too-old: circuit_id={} seq={}",
                            cell.circuit_id, cell.seq,
                        ),
                    );
                    return DispatchResult::NoResponse;
                }
                if transport == RelayChainMsg::CircuitDatagram {
                    state.observe_carrier(false, cell.seq, carrier);
                }
                state.touch(now);
                let trace = veil_anonymity::circuit_trace::peer(&state.prev_link)
                    .map(|observation| (observation, std::time::Instant::now()));
                let mut buf = cell.ciphertext.clone();
                apply_layer(&state.circuit_key, Direction::Return, cell.seq, &mut buf);
                let out = CircuitDataPayload {
                    circuit_id: state.circuit_id_in,
                    seq: cell.seq,
                    ciphertext: buf,
                };
                if let Ok(b) = out.encode(state.cell_bytes) {
                    // Billed exactly like the forward direction above, and for
                    // the same reason: this relay spent the bytes either way.
                    // Only the forward leg was charged, so a circuit whose
                    // traffic is mostly a DOWNLOAD — the common shape, since a
                    // request is small and its answer is not — ran almost free
                    // and never met the fairness lever the budget exists to be
                    // (report14 V14-M2). Recorded rather than asked, as above:
                    // the circuit was admitted at build time, and the balance
                    // going into debt is what the next BUILD waits for.
                    self.abuse.service_budget.note_served(
                        crate::service_budget::ServiceKind::RelayCircuit,
                        b.len() as u64,
                    );
                    let sent = self.send_relay_chain_msg_on_carrier(
                        &NodeId::from(state.prev_link),
                        transport,
                        &b,
                        Some(state.outbound_carrier(false)),
                    );
                    if let Some((observation, started)) = trace {
                        self.logger.info(
                            "anonymity.circuit.trace.return",
                            format!(
                                "event={} link={} in_cid={} out_cid={} seq={} accepted={sent} local_us={}",
                                observation.event, observation.token, cell.circuit_id,
                                state.circuit_id_in, cell.seq, started.elapsed().as_micros(),
                            ),
                        );
                    }
                    circuit_data_diag(|d| {
                        if sent {
                            d.ret_relay_ok = d.ret_relay_ok.saturating_add(1);
                        } else {
                            d.ret_relay_fail = d.ret_relay_fail.saturating_add(1);
                        }
                    });
                }
                return DispatchResult::NoResponse;
            }
        } // end relay-table paths

        // ORIGIN cell: this node BUILT the circuit (it is the receiver). The
        // return cell arrives from the first hop tagged our origin circuit_id;
        // open ALL accreted layers to recover the introduce R forwarded down the
        // circuit, then decrypt + deliver it (the same path as a session-
        // forwarded introduce). R never learned our location.
        if let Some(origin) = self
            .circuit_origin
            .as_ref()
            .and_then(|t| t.lookup(&link, cell.circuit_id))
        {
            if cell.expect_cell(origin.cell_bytes).is_err() {
                self.logger.debug(
                    "anonymity.circuit.wrong_cell_size",
                    format!(
                        "origin cell {} B != circuit's {} B: circuit_id={}; dropped",
                        cell.ciphertext.len(),
                        origin.cell_bytes.get(),
                        cell.circuit_id,
                    ),
                );
                return DispatchResult::NoResponse;
            }
            return match origin.open_return(cell.seq, &cell.ciphertext) {
                Ok(opened) => {
                    circuit_data_diag(|d| d.origin_open_ok = d.origin_open_ok.saturating_add(1));
                    // Only a cell that OPENED counts: it is what starts a reply
                    // circuit's served linger, after which we tear it down.
                    origin.mark_returned(circuit_now_tick());
                    // onion-stream Phase 1c: a return cell on a REGISTERED stream
                    // circuit is delivered to its channel; any other id is a sealed
                    // introduce R forwarded down the circuit (path unchanged — no
                    // circuit is registered in `stream_recv` for introduce traffic).
                    if let Ok(map) = self.stream_recv.lock()
                        && let Some(tx) = map.get(&cell.circuit_id)
                    {
                        match tx.try_send(opened) {
                            Ok(()) => circuit_data_diag(|d| {
                                d.origin_stream_ok = d.origin_stream_ok.saturating_add(1);
                            }),
                            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => {
                                circuit_data_diag(|d| {
                                    d.origin_stream_full = d.origin_stream_full.saturating_add(1);
                                });
                                // OBSERVABILITY (log-only): counted-but-silent.
                                self.logger.debug(
                                    "anonymity.circuit.stream_sink_full",
                                    format!(
                                        "stream sink full: circuit_id={} seq={} \
                                         ({} B dropped)",
                                        cell.circuit_id,
                                        cell.seq,
                                        v.len(),
                                    ),
                                );
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => {
                                // TRUE stream failure: the sink WAS registered
                                // for this circuit but its receiver (feed task)
                                // has been dropped while the sender entry lingers
                                // — a genuinely dead stream circuit.
                                circuit_data_diag(|d| {
                                    d.origin_stream_missing =
                                        d.origin_stream_missing.saturating_add(1);
                                });
                                // OBSERVABILITY (log-only): counted-but-silent.
                                self.logger.debug(
                                    "anonymity.circuit.stream_sink_closed",
                                    format!(
                                        "stream sink closed (feed task gone): \
                                         circuit_id={} seq={} ({} B dropped)",
                                        cell.circuit_id,
                                        cell.seq,
                                        v.len(),
                                    ),
                                );
                            }
                        }
                        return DispatchResult::NoResponse;
                    }
                    // NOT registered in `stream_recv`: this circuit is a reply/
                    // introduce circuit (built without a stream sink), so the
                    // opened bytes are a sealed introduce, not a stream data
                    // cell. Count it separately — it is NOT a dropped stream
                    // sink. (A genuinely closed stream sink is `Closed` above.)
                    circuit_data_diag(|d| {
                        d.origin_introduce = d.origin_introduce.saturating_add(1);
                    });
                    // OBSERVABILITY (log-only): the return-circuit introduce
                    // demux, BEFORE auth processing — pairs with the terminus's
                    // introduce.circuit_forwarded on the other end.
                    self.logger.debug(
                        "anonymity.circuit.origin_introduce",
                        format!(
                            "return-circuit introduce opened: {} B circuit_id={} \
                             seq={} reply={}",
                            opened.len(),
                            cell.circuit_id,
                            cell.seq,
                            origin.is_reply,
                        ),
                    );
                    // A return cell on OUR circuit: if this circuit is one of
                    // our ephemeral REPLY circuits, the payload is the peer
                    // answering something we sent live (me→R proof).
                    self.process_introduce_ciphertext(&opened, &link, origin.is_reply)
                }
                Err(_) => {
                    circuit_data_diag(|d| {
                        d.origin_open_err = d.origin_open_err.saturating_add(1);
                    });
                    // OBSERVABILITY (log-only): demux failure on OUR circuit —
                    // a return layer failed AEAD (key/seq mismatch).
                    self.logger.debug(
                        "anonymity.circuit.origin_open_failed",
                        format!(
                            "return-cell open failed (layer AEAD): circuit_id={} \
                             seq={} from peer={}",
                            cell.circuit_id,
                            cell.seq,
                            veil_util::hex_short(&link),
                        ),
                    );
                    DispatchResult::NoResponse // a layer failed AEAD — drop
                }
            };
        }

        // Unknown circuit — anti-leak silent drop.
        circuit_data_diag(|d| d.unknown = d.unknown.saturating_add(1));
        // OBSERVABILITY (log-only): per-event line for the `unknown` counter.
        // What lands here is a RelayChain::CircuitData cell matching NO
        // forward/backward relay entry and NO origin circuit — e.g. a
        // forwarded introduce whose return circuit already expired on this
        // hop (idle-GC'd / torn down / node restarted).
        self.logger.debug(
            "anonymity.circuit.data_unknown_circuit",
            format!(
                "RelayChain::CircuitData for unknown circuit_id={} seq={} \
                 from peer={} ({} B); no forward/backward/origin match — dropped",
                cell.circuit_id,
                cell.seq,
                veil_util::hex_short(&link),
                cell.ciphertext.len(),
            ),
        );
        DispatchResult::NoResponse
    }

    /// `RelayChainMsg::CircuitBuilt` (diff-audit Δ2-d): the terminus's
    /// establishment ACK, travelling RETURN-ward toward the originator. An
    /// intermediate hop re-tags + forwards it (mirroring the return data path);
    /// the originator marks its origin circuit CONFIRMED.
    fn handle_circuit_built(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        use veil_anonymity::circuit_wire::CircuitBuiltPayload;
        let p = match CircuitBuiltPayload::decode(body) {
            Ok(p) => p,
            Err(_) => return DispatchResult::NoResponse,
        };
        let link = *node_id.as_bytes();

        // Intermediate hop: the ACK arrived from next_link tagged circuit_id_out
        // → forward toward the originator (prev_link), re-tagged circuit_id_in.
        if let Some(table) = &self.circuit_table
            && let Some(state) = table.lookup_backward(&link, p.circuit_id)
        {
            // Re-tag the id for the previous link and pass the terminus's
            // token through untouched — we could not produce a valid one and
            // must not be able to substitute our own.
            let out = CircuitBuiltPayload {
                circuit_id: state.circuit_id_in,
                token: p.token,
            };
            self.send_relay_chain_msg(
                &NodeId::from(state.prev_link),
                RelayChainMsg::CircuitBuilt,
                &out.encode(),
            );
            return DispatchResult::NoResponse;
        }

        // Originator: this node BUILT the circuit (return cells arrive from the
        // first hop tagged our origin circuit_id) → mark it CONFIRMED so the
        // maintenance tick keeps this (proven-live) path instead of re-selecting.
        if let Some(origin) = self
            .circuit_origin
            .as_ref()
            .and_then(|t| t.lookup(&link, p.circuit_id))
        {
            // Confirm ONLY on a token derived from the terminus hop key. The
            // ACK arrives from the first hop, which knows the circuit id we
            // match on and could otherwise mint this message itself — freezing
            // us onto a path it never actually built.
            let Some(terminus_key) = origin.circuit_keys.last() else {
                return DispatchResult::NoResponse;
            };
            let expected = veil_anonymity::circuit_wire::circuit_built_token(terminus_key);
            if !veil_anonymity::circuit_wire::circuit_built_token_matches(&expected, &p.token) {
                // Anti-leak: say nothing on the wire. A hop that tried this
                // learns only that nothing happened.
                self.logger.warn(
                    "anonymity.circuit.built_token_invalid",
                    "CircuitBuilt ACK failed the terminus proof — a hop short of \
                     the terminus tried to confirm this circuit; ignoring",
                );
                return DispatchResult::NoResponse;
            }
            origin.mark_confirmed();
            self.logger.info(
                "anonymity.circuit.confirmed",
                "origin circuit confirmed by terminus CircuitBuilt ACK",
            );
        }
        DispatchResult::NoResponse
    }

    fn handle_circuit_keepalive(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        use veil_anonymity::circuit_wire::CircuitKeepalivePayload;
        if let (Some(table), Some(keepalive)) =
            (&self.circuit_table, CircuitKeepalivePayload::decode(body))
            && let Some(state) = table.lookup_forward(node_id.as_bytes(), keepalive.circuit_id)
            && state.next_link.is_none()
            && state.registered_cookie().is_some()
            && keepalive.verify(&state.circuit_key)
            && state
                .replay_fwd
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .accept(keepalive.seq)
        {
            state.touch(circuit_now_tick());
        }
        DispatchResult::NoResponse
    }

    /// `RelayChainMsg::CircuitTeardown`: drop the matched circuit state and
    /// propagate the teardown to the OTHER neighbour so the whole path is freed.
    fn handle_circuit_teardown(&self, body: &[u8], node_id: NodeId) -> DispatchResult {
        use veil_anonymity::circuit_wire::CircuitTeardownPayload;
        let Some(table) = &self.circuit_table else {
            return DispatchResult::NoResponse;
        };
        let p = match CircuitTeardownPayload::decode(body) {
            Ok(p) => p,
            Err(_) => return DispatchResult::NoResponse,
        };
        let link = *node_id.as_bytes();

        // Teardown from prev_link → propagate forward to next_link.
        if let Some(state) = table.lookup_forward(&link, p.circuit_id) {
            let next = state.next_link;
            let cid_out = state.circuit_id_out;
            // Evict only this circuit's subscription. A delayed teardown from
            // an older path must not erase a newer registration of the cookie.
            if next.is_none()
                && let (Some(reg), Some(cookie)) =
                    (&self.circuit_rendezvous, state.registered_cookie())
            {
                reg.remove_if_current(&cookie, &state);
            }
            table.remove(&link, p.circuit_id);
            if let Some(nl) = next {
                let tp = CircuitTeardownPayload {
                    circuit_id: cid_out,
                };
                self.send_relay_chain_msg(
                    &NodeId::from(nl),
                    RelayChainMsg::CircuitTeardown,
                    &tp.encode(),
                );
            }
            return DispatchResult::NoResponse;
        }

        // Teardown from next_link → propagate back to prev_link.
        if let Some(state) = table.lookup_backward(&link, p.circuit_id) {
            let prev = state.prev_link;
            let cid_in = state.circuit_id_in;
            table.remove(&state.prev_link, state.circuit_id_in);
            let tp = CircuitTeardownPayload { circuit_id: cid_in };
            self.send_relay_chain_msg(
                &NodeId::from(prev),
                RelayChainMsg::CircuitTeardown,
                &tp.encode(),
            );
            return DispatchResult::NoResponse;
        }

        DispatchResult::NoResponse
    }

    /// If `intro.auth_cookie` is bound to a circuit-backed (onion-registered)
    /// subscription, seal the introduce ciphertext as the FIRST return layer and
    /// send it down that circuit toward the receiver. Returns `true` if handled.
    /// R is the circuit terminus, so it originates the return seq + seals one
    /// layer; intermediate hops add their layers, the receiver opens all N.
    /// Attempt to forward an introduce down a receiver's return circuit.
    /// Result distinguishes "cookie unknown to the circuit registry" from
    /// "cookie known but cell not (re)sent", so the caller logs an unknown
    /// cookie only when the cookie really is unrecognised — a duplicate or a
    /// transient send-drop is NOT an unknown cookie.
    fn try_forward_introduce_via_circuit(
        &self,
        intro: &veil_anonymity::rendezvous::IntroducePayload,
    ) -> CircuitIntroduceForward {
        use veil_anonymity::circuit_data::{Direction, apply_layer, wrap_payload};
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        let Some(reg) = &self.circuit_rendezvous else {
            return CircuitIntroduceForward::NotCircuit;
        };
        let Some(circuit) = reg.lookup(&intro.auth_cookie) else {
            return CircuitIntroduceForward::NotCircuit;
        };
        // Δ2-g1: drop a byte-identical replayed introduce before it consumes
        // circuit bandwidth. Fingerprint the (public cookie ‖ sealed ciphertext);
        // the ciphertext is AEAD so an on-path attacker can't mutate it to dodge
        // the fingerprint. (Duplicate DELIVERY is already blocked downstream by
        // the receiver's introduce replay cache; this closes the amplification.)
        let fp: [u8; 32] = {
            let mut h = blake3::Hasher::new();
            h.update(&intro.auth_cookie);
            h.update(&intro.ciphertext);
            *h.finalize().as_bytes()
        };
        if lock!(self.circuit_introduce_seen).check_and_insert(fp) {
            // Already forwarded this exact introduce recently. The cookie WAS
            // known — caller must not mislabel it as an unknown cookie.
            // OBSERVABILITY (log-only): this dedup drop was silent in the
            // default build — the ONE line naming it.
            self.logger.info(
                "anonymity.relay_chain.introduce.circuit_replay_dropped",
                format!(
                    "duplicate introduce for cookie[..4]={} already forwarded \
                     recently; dropped",
                    veil_util::hex_str(&intro.auth_cookie[..4]),
                ),
            );
            return CircuitIntroduceForward::KnownButDropped;
        }
        // Frame the introduce into a FIXED-SIZE cell, then apply R's (terminus)
        // return layer; intermediate hops add theirs, the originator peels all.
        let mut buf = match wrap_payload(&intro.ciphertext, circuit.cell_bytes) {
            Ok(b) => b,
            // introduce larger than one cell — drop, but the cookie was known.
            Err(_) => {
                self.logger.info(
                    "anonymity.relay_chain.introduce.circuit_oversize",
                    format!(
                        "introduce ct={} B exceeds one return cell; dropped \
                         (cookie[..4]={})",
                        intro.ciphertext.len(),
                        veil_util::hex_str(&intro.auth_cookie[..4]),
                    ),
                );
                return CircuitIntroduceForward::KnownButDropped;
            }
        };
        // D5: refuse to send if the return-seq space is exhausted (would reuse
        // keystream). Drop the cell; the circuit idle-GCs and is rebuilt fresh.
        let Some(seq) = circuit.alloc_return_seq() else {
            self.logger.info(
                "anonymity.relay_chain.introduce.circuit_seq_exhausted",
                format!(
                    "return-seq space exhausted on circuit_id={}; introduce \
                     dropped (cookie[..4]={}; circuit awaits idle-GC + rebuild)",
                    circuit.circuit_id_in,
                    veil_util::hex_str(&intro.auth_cookie[..4]),
                ),
            );
            return CircuitIntroduceForward::KnownButDropped;
        };
        apply_layer(&circuit.circuit_key, Direction::Return, seq, &mut buf);
        let cell = CircuitDataPayload {
            circuit_id: circuit.circuit_id_in,
            seq,
            ciphertext: buf,
        };
        match cell.encode(circuit.cell_bytes) {
            Ok(body) => {
                let sent = self.send_relay_chain_msg(
                    &NodeId::from(circuit.prev_link),
                    RelayChainMsg::CircuitData,
                    &body,
                );
                // OBSERVABILITY (log-only): the forward attempt + its send
                // result. Return value is unchanged (`Forwarded` either way —
                // as before); on sent=false the introduce IS dropped and
                // send.peer_unreachable (just logged) names the session error.
                if sent {
                    // The cell just sent down this circuit IS the reply
                    // travelling to the reply-circuit originator — for a
                    // one-shot reply binding (one built per chat send /
                    // mailbox FETCH poll) the relay's job is now done, yet
                    // nothing ever tears it down: it would squat its 64-slot
                    // per-link bucket for the full 300 s idle TTL, which on a
                    // 2-link topology is exactly what starved new
                    // registrations. Mark it SERVED so the table can reclaim
                    // the slot under install pressure after a linger grace —
                    // not an immediate teardown, because (a) a sliced FETCH
                    // response / fragmented reply is several introduces down
                    // ONE binding (each forward re-arms the grace), and (b) a
                    // long-lived hosted-service registration is
                    // indistinguishable on the wire; even if one IS reclaimed
                    // under pressure, the rendezvous registry keeps its own
                    // Arc to this state and return-forwarding never consults
                    // the table, so its introduces keep flowing.
                    circuit.mark_served(circuit_now_tick());
                    self.logger.debug(
                        "anonymity.relay_chain.introduce.circuit_forwarded",
                        format!(
                            "introduce sent down return circuit: circuit_id={} \
                             seq={seq} cell={} B next={} cookie[..4]={}",
                            circuit.circuit_id_in,
                            body.len(),
                            veil_util::hex_short(&circuit.prev_link),
                            veil_util::hex_str(&intro.auth_cookie[..4]),
                        ),
                    );
                } else {
                    self.logger.info(
                        "anonymity.relay_chain.introduce.circuit_send_failed",
                        format!(
                            "return-circuit send failed: circuit_id={} next={} \
                             cookie[..4]={}; introduce dropped",
                            circuit.circuit_id_in,
                            veil_util::hex_short(&circuit.prev_link),
                            veil_util::hex_str(&intro.auth_cookie[..4]),
                        ),
                    );
                }
                CircuitIntroduceForward::Forwarded
            }
            // Oversize (too many return hops for the cell cap) — drop; the cell
            // budget is a known b6 refinement. Cookie was known.
            Err(_) => {
                self.logger.info(
                    "anonymity.relay_chain.introduce.circuit_encode_failed",
                    format!(
                        "CircuitData encode failed for circuit_id={}; introduce \
                         dropped (cookie[..4]={})",
                        circuit.circuit_id_in,
                        veil_util::hex_str(&intro.auth_cookie[..4]),
                    ),
                );
                CircuitIntroduceForward::KnownButDropped
            }
        }
    }

    /// onion-stream R-SPLICE: forward `bytes` down an already-registered receiver
    /// circuit as a RETURN cell — the bulk-data analogue of
    /// `try_forward_introduce_via_circuit` (no signature, no dedup; the byte-stream
    /// engine above provides reliability + ordering). The receiver opens it via
    /// `OriginCircuit::open_return` → its `stream_recv` channel (Phase 1c).
    fn splice_stream_cell(
        &self,
        circuit: &veil_anonymity::circuit_table::CircuitState,
        bytes: &[u8],
        transport: RelayChainMsg,
    ) -> bool {
        use veil_anonymity::circuit_data::{Direction, apply_layer, wrap_payload};
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        // Match only an operator-selected opaque prefix. No stream/media parser
        // lives here; the same fixed-size cell and scheduling policy are used.
        let trace = veil_anonymity::circuit_trace::selected(bytes);
        let mut buf = match wrap_payload(bytes, circuit.cell_bytes) {
            Ok(b) => b,
            Err(_) => {
                circuit_data_diag(|d| d.splice_fail = d.splice_fail.saturating_add(1));
                return false; // larger than one cell — drop (stream MSS keeps small)
            }
        };
        let Some(seq) = circuit.alloc_return_seq() else {
            circuit_data_diag(|d| d.splice_fail = d.splice_fail.saturating_add(1));
            return false; // return-seq exhausted — drop; the circuit idle-GCs + rebuilds
        };
        apply_layer(&circuit.circuit_key, Direction::Return, seq, &mut buf);
        let cell = CircuitDataPayload {
            circuit_id: circuit.circuit_id_in,
            seq,
            ciphertext: buf,
        };
        if let Ok(body) = cell.encode(circuit.cell_bytes) {
            let sent = self.send_relay_chain_msg_on_carrier(
                &NodeId::from(circuit.prev_link),
                transport,
                &body,
                Some(circuit.outbound_carrier(false)),
            );
            if let Some(observation) = trace {
                self.logger.info(
                    "anonymity.circuit.trace.splice",
                    format!(
                        "event={} token={} prefix={} out_cid={} seq={} accepted={sent}",
                        observation.event,
                        observation.token,
                        observation.prefix,
                        circuit.circuit_id_in,
                        seq,
                    ),
                );
            }
            circuit_data_diag(|d| {
                if sent {
                    d.splice_ok = d.splice_ok.saturating_add(1);
                } else {
                    d.splice_fail = d.splice_fail.saturating_add(1);
                }
            });
            return sent;
        }
        circuit_data_diag(|d| d.splice_fail = d.splice_fail.saturating_add(1));
        false
    }

    /// Send a `RelayChain::<msg>` frame with the given body bytes to
    /// the named peer's session. Used by the rendezvous-relay
    /// state machine for receiver↔rendezvous control frames AND
    /// for forwarding cells / introduces.
    fn send_relay_chain_msg(&self, node_id: &NodeId, msg: RelayChainMsg, body: &[u8]) -> bool {
        self.send_relay_chain_msg_on_carrier(node_id, msg, body, None)
    }

    fn send_relay_chain_msg_on_carrier(
        &self,
        node_id: &NodeId,
        msg: RelayChainMsg,
        body: &[u8],
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> bool {
        use veil_proto::codec::encode_header;
        let Some(ref reg) = self.session_tx_registry else {
            self.logger.info(
                "anonymity.relay_chain.send.no_registry",
                "session_tx_registry not wired; cannot send",
            );
            return false;
        };
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, msg as u16);
        hdr.body_len = body.len() as u32;
        hdr.set_priority(veil_proto::priority::INTERACTIVE);
        let mut frame = encode_header(&hdr).to_vec();
        frame.extend_from_slice(body);
        let guard = wlock!(reg);
        let sent = if msg == RelayChainMsg::CircuitDatagram {
            match carrier {
                Some(carrier) => {
                    guard.send_to_on_carrier_result(node_id.as_bytes(), frame, carrier)
                }
                None => guard.send_to_result(
                    node_id.as_bytes(),
                    veil_proto::priority::INTERACTIVE,
                    frame,
                ),
            }
        } else {
            guard.send_to_result(node_id.as_bytes(), veil_proto::priority::INTERACTIVE, frame)
        };
        drop(guard); // diagnostic file refresh/logging must not hold the TX registry
        if matches!(
            msg,
            RelayChainMsg::CircuitData | RelayChainMsg::CircuitDatagram
        ) && let Some(observation) = veil_anonymity::circuit_trace::peer(node_id.as_bytes())
            && veil_anonymity::circuit_wire::CircuitDataPayload::validate(body).is_ok()
        {
            // Header only: no ciphertext copy or inspection. This line and the
            // return mapping share (out_cid, seq) on this explicitly scoped link.
            self.logger.info(
                "anonymity.circuit.trace.egress",
                format!(
                    "event={} link={} out_cid={} seq={} result={:?}",
                    observation.event,
                    observation.token,
                    u32::from_be_bytes(body[..4].try_into().unwrap()),
                    u32::from_be_bytes(body[4..8].try_into().unwrap()),
                    sent,
                ),
            );
        }
        if let Err(err) = sent {
            circuit_data_diag(|d| match err {
                veil_session::SendToError::Missing => {
                    d.send_missing = d.send_missing.saturating_add(1);
                }
                veil_session::SendToError::Full => {
                    d.send_full = d.send_full.saturating_add(1);
                }
                veil_session::SendToError::Closed => {
                    d.send_closed = d.send_closed.saturating_add(1);
                }
            });
            self.logger.info(
                "anonymity.relay_chain.send.peer_unreachable",
                format!(
                    "peer={} send failed ({err:?}); dropped",
                    veil_util::hex_short(node_id.as_bytes()),
                ),
            );
            return false;
        }
        true
    }

    /// Forward `outbound_cell` to `next_hop` as a fresh
    /// `RelayChain::Hop` frame. Drops silently when no session
    /// exists for the next hop — see module docs for why.
    fn forward_anonymous_cell(&self, next_hop: &[u8; 32], outbound_cell: &[u8]) {
        use veil_proto::codec::encode_header;
        let Some(ref reg) = self.session_tx_registry else {
            self.logger.info(
                "anonymity.relay_chain.no_registry",
                "session_tx_registry not wired; cannot forward",
            );
            return;
        };
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = outbound_cell.len() as u32;
        hdr.set_priority(veil_proto::priority::INTERACTIVE);
        let mut frame = encode_header(&hdr).to_vec();
        frame.extend_from_slice(outbound_cell);
        let guard = wlock!(reg);
        if !guard.send_to(next_hop, veil_proto::priority::INTERACTIVE, frame) {
            // Next hop has no live session. Don't retry, don't
            // surface to caller, don't log the next_hop bytes
            // (which would leak the path structure to a verbose-
            // log-watcher).
            self.logger.info(
                "anonymity.relay_chain.next_hop_unreachable",
                "no live session for next hop; cell dropped silently",
            );
        }
    }
}

#[cfg(all(test, unix, feature = "circuit-trace"))]
#[path = "anonymity/cell_trace_tests.rs"]
mod cell_trace_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use veil_anonymity::{cell::pack, circuit::Hop, packet::build_anonymous_cell};
    use x25519_dalek::{PublicKey, StaticSecret};

    fn fresh_hop(id_byte: u8) -> (StaticSecret, Hop) {
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        let mut node_id = [0u8; 32];
        node_id[0] = id_byte;
        (
            sk,
            Hop {
                node_id,
                pubkey: pk,
            },
        )
    }

    /// Sanity wrap: builds a 1-hop cell, peels with the matching key.
    /// Verifies our test fixtures + the underlying crypto agree.
    #[tokio::test]
    async fn epic482_7_test_fixture_sanity_check() {
        let (sk1, hop1) = fresh_hop(0xAA);
        let payload = b"check fixture";
        let cell = build_anonymous_cell(payload, &[hop1]).unwrap();
        match peel_anonymous_cell(&cell, &sk1).unwrap() {
            CellPeelResult::Final { payload: p } => assert_eq!(p.as_slice(), payload),
            _ => panic!("1-hop must yield Final"),
        }
    }

    /// Wrong-size body (not `CELL_SIZE`) must be rejected as Violation.
    #[test]
    fn epic482_7_dispatch_rejects_non_cell_size_body() {
        let dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = 100;
        let body = vec![0u8; 100]; // wrong size
        let result = dispatcher.dispatch_relay_chain(&hdr, &body, NodeId::from([0x11u8; 32]));
        match result {
            DispatchResult::Violation(msg) => {
                assert!(
                    msg.contains(&CELL_SIZE.to_string()),
                    "violation must name the expected cell size: {msg}"
                );
            }
            other => panic!("expected Violation, got {other:?}"),
        }
    }

    /// Unknown msg_type must be rejected as Violation.
    #[test]
    fn epic482_7_dispatch_rejects_unknown_msg_type() {
        let dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, 99); // unknown msg type
        hdr.body_len = CELL_SIZE as u32;
        let body = vec![0u8; CELL_SIZE];
        let result = dispatcher.dispatch_relay_chain(&hdr, &body, NodeId::from([0x11u8; 32]));
        match result {
            DispatchResult::Violation(msg) => {
                assert!(msg.contains("unknown msg_type"));
            }
            other => panic!("expected Violation, got {other:?}"),
        }
    }

    /// When `anonymity_x25519_sk = None` (relay not enabled), the
    /// handler drops silently with NoResponse. Critical: must NOT
    /// return Violation, which would leak "this node is not a
    /// relay" to a sender probing for relay-capable peers.
    #[test]
    fn epic482_7_dispatch_drops_silently_when_sk_missing() {
        let dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        // for_test sets anonymity_x25519_sk = None.
        assert!(dispatcher.anonymity_x25519_sk.is_none());

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let cell = pack(b"x").unwrap();
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "missing sk must yield silent NoResponse, NOT Violation \
             (would leak relay-capability status to a sender probe)"
        );
    }

    /// Cell peel failure (e.g. cell intended for a different relay)
    /// must drop silently — same argument as above: returning Violation
    /// would leak whether this node is the intended hop.
    #[test]
    fn epic482_7_dispatch_drops_silently_on_peel_aead_failure() {
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        // Wire an SK so the handler doesn't take the no-SK fast path.
        let local_sk = StaticSecret::random();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // Build a cell intended for SOMEONE ELSE. Our local SK can't
        // decrypt it.
        let (_other_sk, other_hop) = fresh_hop(0xBB);
        let cell = build_anonymous_cell(b"data", &[other_hop]).unwrap();

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "AEAD failure must yield silent NoResponse, NOT Violation \
             (would leak 'wrong recipient' to a sender probe)"
        );
    }

    /// When this node IS the final hop for a 1-hop circuit AND the
    /// payload decodes as an AppDeliverPayload addressed to a bound
    /// endpoint, the handler delivers through `AppEndpointRegistry` —
    /// closes (now with tag-byte routing).
    #[tokio::test]
    async fn epic482_7_dispatch_delivers_final_hop_payload_to_app() {
        use veil_anonymity::rendezvous::final_hop_kind;
        use veil_proto::AppDeliverPayload;
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // Bind a local endpoint so route_ipc_deliver finds a target.
        let app_id = [0xAB; 32];
        let endpoint_id = 7u32;
        let (_handle, mut rx) = dispatcher.app_registry.register(app_id, endpoint_id, 16);

        // Sender wraps payload as AppDeliverPayload before onion-encrypting.
        let inner_data = b"hello-anon".to_vec();
        let deliver = AppDeliverPayload {
            src_node_id: [0u8; 32], // anonymity: never reveals sender's node_id
            src_app_id: [0xCD; 32],
            app_id,
            endpoint_id,
            data: veil_bufpool::pooled_shared_from_vec(inner_data.clone()),
            reply_id: 0,
            provenance: veil_proto::SenderProvenance::Claimed,
            origin_device: None,
        };
        // Final-hop payload now starts with a kind tag.
        let mut onion_payload = vec![final_hop_kind::APP_DELIVER];
        onion_payload.extend_from_slice(&deliver.encode());

        // Build a cell where local node IS the destination.
        let mut node_id = [0u8; 32];
        node_id[0] = 0xCC;
        let me_as_hop = Hop {
            node_id,
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&onion_payload, &[me_as_hop]).unwrap();

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "Final hop accept must yield NoResponse: got {result:?}"
        );

        // App should now have received the message on its registered channel.
        let msg = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("recv timed out — message not delivered to app")
            .expect("channel closed");
        match msg {
            veil_app::registry::AppMessage::Deliver {
                src_node_id,
                src_app_id,
                data,
                ..
            } => {
                assert_eq!(
                    src_node_id, [0u8; 32],
                    "anonymity: src_node_id must be zeros"
                );
                assert_eq!(src_app_id, [0xCD; 32]);
                assert_eq!(data.as_ref(), inner_data.as_slice());
            }
            other => panic!("expected AppMessage::Deliver, got {other:?}"),
        }
    }

    /// Final-hop payload that IS tagged APP_DELIVER but carries
    /// malformed AppDeliverPayload bytes must silently drop — same
    /// anti-leak logic as on AEAD failure.
    #[test]
    fn epic482_7_dispatch_drops_silently_on_malformed_app_deliver() {
        use veil_anonymity::rendezvous::final_hop_kind;
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // Tag = APP_DELIVER but body is too short for a real
        // AppDeliverPayload — should silent-drop on decode error.
        let mut onion_payload = vec![final_hop_kind::APP_DELIVER];
        onion_payload.extend_from_slice(b"garbage");
        let mut node_id = [0u8; 32];
        node_id[0] = 0xCC;
        let me_as_hop = Hop {
            node_id,
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&onion_payload, &[me_as_hop]).unwrap();

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "malformed AppDeliverPayload must silent-drop: got {result:?}"
        );
    }

    /// An `APP_DELIVER_AUTH` final-hop cell decodes the `AuthAppDeliver` and
    /// hands it to the runtime verify task over `auth_deliver_tx`. The crypto
    /// verification + replay check are async (need a DHT identity resolve) and
    /// live in the runtime task; here we assert the sync dispatcher's hand-off.
    #[tokio::test]
    async fn auth_deliver_final_hop_enqueues_to_verify_task() {
        use veil_anonymity::rendezvous::final_hop_kind;
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // Wire a verify-task channel in place of the real runtime task.
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        *veil_util::lock!(dispatcher.auth_deliver_tx) = Some(tx);

        let auth = veil_proto::AuthAppDeliver {
            version: veil_proto::AuthAppDeliver::VERSION,
            sender_node_id: [0x5A; 32],
            sig_key_idx: 0,
            timestamp: 1_700_000_000,
            nonce: 42,
            dst_node_id: [0xCC; 32],
            app_id: [0xAB; 32],
            endpoint_id: 7,
            data: b"authed-hello".to_vec(),
            reply_blocks: Vec::new(),
            signature: vec![0u8; 64],
        };
        let mut onion_payload = vec![final_hop_kind::APP_DELIVER_AUTH];
        onion_payload.extend_from_slice(&auth.encode());

        let me_as_hop = Hop {
            node_id: [0xCC; 32],
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&onion_payload, &[me_as_hop]).unwrap();
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "auth final-hop accept must yield NoResponse: got {result:?}"
        );

        let got = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("auth deliver was not enqueued to the verify task")
            .expect("verify-task channel closed");
        // The direct onion final-hop enqueues a whole message.
        let auth = match got {
            crate::AuthDeliverInbound::Full(a) => a,
            crate::AuthDeliverInbound::Fragment { .. } => panic!("expected Full, got Fragment"),
            crate::AuthDeliverInbound::AnonymousFragment { .. } => {
                panic!("expected Full, got AnonymousFragment")
            }
        };
        assert_eq!(auth.sender_node_id, [0x5A; 32]);
        assert_eq!(auth.nonce, 42);
        assert_eq!(auth.endpoint_id, 7);
        assert_eq!(auth.data, b"authed-hello");
    }

    /// With no verify task wired (`auth_deliver_tx = None`, the default on test
    /// dispatchers), an `APP_DELIVER_AUTH` cell is silently dropped — same
    /// anti-leak policy as an unbound endpoint, and crucially it must not panic
    /// on the unset channel.
    #[tokio::test]
    async fn auth_deliver_final_hop_drops_when_verify_task_unwired() {
        use veil_anonymity::rendezvous::final_hop_kind;
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        let auth = veil_proto::AuthAppDeliver {
            version: veil_proto::AuthAppDeliver::VERSION,
            sender_node_id: [0x5A; 32],
            sig_key_idx: 0,
            timestamp: 1_700_000_000,
            nonce: 1,
            dst_node_id: [0xCC; 32],
            app_id: [0xAB; 32],
            endpoint_id: 7,
            data: b"x".to_vec(),
            reply_blocks: Vec::new(),
            signature: vec![0u8; 64],
        };
        let mut onion_payload = vec![final_hop_kind::APP_DELIVER_AUTH];
        onion_payload.extend_from_slice(&auth.encode());
        let me_as_hop = Hop {
            node_id: [0xCC; 32],
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&onion_payload, &[me_as_hop]).unwrap();
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "unwired auth final-hop must silent-drop: got {result:?}"
        );
    }

    // ── Slices 2-4: rendezvous-relay dispatcher coverage ─────────────────────

    /// Register frame with valid payload + active registry inserts an
    /// entry; subsequent lookup returns the subscriber.
    #[test]
    fn epic482_5_dispatch_register_inserts_into_registry() {
        use veil_anonymity::rendezvous::{RegisterRendezvousPayload, RendezvousRegistry};
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let registry = Arc::new(RendezvousRegistry::default());
        dispatcher.rendezvous_registry = Some(Arc::clone(&registry));

        let req = RegisterRendezvousPayload {
            receiver_x25519_pk: [0xAB; 32],
            auth_cookie: [0xCD; 16],
        };
        let body = req.encode();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::RegisterRendezvous as u16,
        );
        hdr.body_len = body.len() as u32;

        let node_id_bytes: NodeIdBytes = [0xEE; 32];
        let node_id: NodeId = node_id_bytes.into();
        let before = veil_anonymity::circuit_clock::now_secs();
        let result = dispatcher.dispatch_relay_chain(&hdr, &body, node_id);
        let after = veil_anonymity::circuit_clock::now_secs();
        assert!(matches!(result, DispatchResult::NoResponse));
        // Registry is namespaced by the authenticated session
        // peer_node_id — look up under it.
        let sub = registry
            .lookup(&node_id_bytes, &req.auth_cookie)
            .expect("registered");
        assert_eq!(sub.peer_node_id, node_id_bytes);
        assert_eq!(sub.receiver_x25519_pk, req.receiver_x25519_pk);
        // The real dispatcher and ordinary cleanup use the same local clock.
        assert!((before..=after).contains(&sub.registered_at_tick));
        let ttl = veil_anonymity::rendezvous::DEFAULT_RENDEZVOUS_REGISTRY_TTL_SECS;
        assert_eq!(registry.evict_expired(sub.registered_at_tick + ttl, ttl), 0);
        assert_eq!(
            registry.evict_expired(sub.registered_at_tick + ttl + 1, ttl),
            1
        );
    }

    /// Register to node without registry (not configured as rendezvous)
    /// silently drops — anti-leak.
    #[test]
    fn epic482_5_dispatch_register_no_registry_silent_drop() {
        use veil_anonymity::rendezvous::RegisterRendezvousPayload;
        let dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        assert!(dispatcher.rendezvous_registry.is_none());

        let req = RegisterRendezvousPayload {
            receiver_x25519_pk: [0xAB; 32],
            auth_cookie: [0xCD; 16],
        };
        let body = req.encode();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::RegisterRendezvous as u16,
        );
        hdr.body_len = body.len() as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &body, NodeId::from([0xEE; 32]));
        assert!(matches!(result, DispatchResult::NoResponse));
    }

    /// Forward frame with no anonymity SK silent-drops (anti-leak).
    #[test]
    fn epic482_5_dispatch_forward_no_sk_silent_drop() {
        use veil_anonymity::rendezvous::ForwardIntroducePayload;
        let dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        assert!(dispatcher.anonymity_x25519_sk.is_none());

        let p = ForwardIntroducePayload {
            ciphertext: vec![0u8; 60],
        };
        let body = p.encode().unwrap();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::ForwardIntroduce as u16,
        );
        hdr.body_len = body.len() as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &body, NodeId::from([0xEE; 32]));
        assert!(matches!(result, DispatchResult::NoResponse));
    }

    /// A rendezvous-forwarded anonymous fragment is decrypted and handed to
    /// the runtime's bounded reassembler without acquiring sender identity.
    #[tokio::test]
    async fn anonymous_fragment_forward_enqueues_without_attribution() {
        use veil_anonymity::rendezvous::{
            ForwardIntroducePayload, encrypt_introduce, final_hop_kind,
        };

        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        *veil_util::lock!(dispatcher.auth_deliver_tx) = Some(tx);

        let fragment = veil_proto::AuthDeliverFragment {
            msg_id: [0xA5; 16],
            frag_count: 2,
            frag_idx: 1,
            chunk: b"opaque-app-deliver-tail".to_vec(),
        };
        let mut plaintext = vec![final_hop_kind::APP_DELIVER_FRAGMENT];
        plaintext.extend_from_slice(&fragment.encode());
        let ciphertext = encrypt_introduce(&plaintext, &local_pk).unwrap();
        let body = ForwardIntroducePayload { ciphertext }.encode().unwrap();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::ForwardIntroduce as u16,
        );
        hdr.body_len = body.len() as u32;

        let result = dispatcher.dispatch_relay_chain(&hdr, &body, NodeId::from([0xEE; 32]));
        assert!(matches!(result, DispatchResult::NoResponse));
        let got = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("anonymous fragment was not enqueued")
            .expect("runtime channel closed");
        match got {
            crate::AuthDeliverInbound::AnonymousFragment { frag } => {
                assert_eq!(frag.msg_id, fragment.msg_id);
                assert_eq!(frag.frag_count, 2);
                assert_eq!(frag.frag_idx, 1);
                assert_eq!(frag.chunk, fragment.chunk);
            }
            other => panic!("expected AnonymousFragment, got {other:?}"),
        }
    }

    /// report12 V-M8: `RelayCircuit` was in the enum and its label and nowhere
    /// else, so carrying somebody else's circuit cost the service meter
    /// nothing at all — on a phone, where serving others is most of the bill.
    ///
    /// Two properties together, because either alone would be the wrong fix: a
    /// Relaying costs the same bytes in both directions, and only one of them
    /// was billed.
    ///
    /// `note_served` sat on the FORWARD leg alone. The common shape of a
    /// circuit is a small request and a large answer, so almost all of what a
    /// relay actually spends travels the RETURN leg — and a download-heavy
    /// circuit therefore ran nearly free, never meeting the fairness lever the
    /// service budget exists to be (report14 V14-M2).
    #[test]
    fn a_relayed_cell_is_billed_in_both_directions() {
        a_relayed_cell_is_billed_with_transport(RelayChainMsg::CircuitData);
    }

    #[test]
    fn circuit_datagrams_retag_both_ways_with_equal_scheduling_and_cost() {
        a_relayed_cell_is_billed_with_transport(RelayChainMsg::CircuitDatagram);
    }

    #[test]
    fn relay_carrier_is_learned_only_after_known_cell_and_replay_admission() {
        use std::sync::{Arc, Weak};
        use veil_anonymity::circuit_carrier::{CarrierSend, DatagramCarrier};
        use veil_anonymity::{
            circuit_data::CircuitCellBytes, circuit_setup::CircuitInstall,
            circuit_table::CircuitTable, circuit_wire::CircuitDataPayload,
        };
        struct QueueOnly;
        impl DatagramCarrier for QueueOnly {
            fn try_send(
                &self,
                _: &[u8; 32],
                _: &[u8],
                _: &mut dyn FnMut(usize) -> bool,
            ) -> CarrierSend {
                panic!("dispatch must enqueue into the ordinary FIFO")
            }
        }
        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let table = Arc::new(CircuitTable::new());
        let cell_bytes = CircuitCellBytes::new(4096).unwrap();
        let prev = [0xAA; 32];
        let next = [0xBB; 32];
        let state = table
            .install(
                &CircuitInstall {
                    circuit_id_in: 42,
                    circuit_id_out: 43,
                    circuit_key: [7; 32],
                    cell_bytes,
                },
                prev,
                Some(next),
                0,
            )
            .unwrap();
        d.circuit_table = Some(table);
        let mut tx_registry = veil_session::SessionTxRegistry::new();
        let mut next_rx = tx_registry.register(next);
        let mut prev_rx = tx_registry.register(prev);
        d.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(tx_registry)));
        let a: Arc<dyn DatagramCarrier> = Arc::new(QueueOnly);
        let b: Arc<dyn DatagramCarrier> = Arc::new(QueueOnly);
        let a_weak = Arc::downgrade(&a);
        let b_weak = Arc::downgrade(&b);
        let dispatch = |cid, seq, size, msg, peer, carrier| {
            let body = CircuitDataPayload {
                circuit_id: cid,
                seq,
                ciphertext: vec![0; size],
            }
            .encode(CircuitCellBytes::new(size).unwrap())
            .unwrap();
            let mut header = FrameHeader::new(FrameFamily::RelayChain as u8, msg as u16);
            header.body_len = body.len() as u32;
            d.dispatch_relay_chain_with_carrier(&header, &body, NodeId::from(peer), carrier)
        };
        dispatch(
            42,
            10,
            4096,
            RelayChainMsg::CircuitDatagram,
            prev,
            Some(&a_weak),
        );
        assert!(Weak::ptr_eq(
            &state.destination_carrier(false).unwrap(),
            &a_weak
        ));
        dispatch(
            42,
            10,
            4096,
            RelayChainMsg::CircuitDatagram,
            prev,
            Some(&b_weak),
        ); // replay
        dispatch(
            42,
            11,
            2048,
            RelayChainMsg::CircuitDatagram,
            prev,
            Some(&b_weak),
        ); // wrong size
        dispatch(
            999,
            11,
            4096,
            RelayChainMsg::CircuitDatagram,
            prev,
            Some(&b_weak),
        ); // unknown
        dispatch(
            42,
            9,
            4096,
            RelayChainMsg::CircuitDatagram,
            prev,
            Some(&b_weak),
        ); // admitted, older
        dispatch(42, 12, 4096, RelayChainMsg::CircuitData, prev, None); // control must not erase
        assert!(Weak::ptr_eq(
            &state.destination_carrier(false).unwrap(),
            &a_weak
        ));
        dispatch(
            43,
            1,
            4096,
            RelayChainMsg::CircuitDatagram,
            next,
            Some(&b_weak),
        );
        assert!(Weak::ptr_eq(
            &state.destination_carrier(true).unwrap(),
            &b_weak
        ));
        // Forwarded cells are queued, with the same neutral wire/queue class
        // even when a weak ingress route exists. No callback ran above.
        let returned = prev_rx.try_recv().unwrap();
        assert_eq!(returned.0, veil_proto::priority::INTERACTIVE);
        assert_eq!(
            veil_proto::codec::decode_header(&returned.1)
                .unwrap()
                .priority(),
            veil_proto::priority::INTERACTIVE
        );
        assert!(next_rx.try_recv().is_ok());
        dispatch(42, 13, 4096, RelayChainMsg::CircuitDatagram, prev, None);
        assert!(state.destination_carrier(false).is_none());
    }

    fn a_relayed_cell_is_billed_with_transport(transport: RelayChainMsg) {
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_anonymity::circuit_wire::CircuitDataPayload;

        // Leaf, not Core: a Core budget is UNMETERED and would record nothing.
        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Leaf);
        assert!(
            !d.abuse.service_budget.is_unmetered(),
            "an unmetered budget records nothing, so nothing below is tested"
        );
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));

        // Two hops, so this node RELAYS rather than terminating: a terminus
        // circuit ends here and is our own inbound traffic, which is not what
        // the service budget is about.
        let next_id = [0xABu8; 32];
        let mut tx_registry = veil_session::SessionTxRegistry::new();
        let mut next_rx = tx_registry.register(next_id);
        let mut prev_rx = tx_registry.register([0xEE; 32]);
        d.session_tx_registry = Some(std::sync::Arc::new(std::sync::RwLock::new(tx_registry)));
        let cell_bytes = veil_anonymity::circuit_data::CircuitCellBytes::legacy();
        let setup = build_circuit_setup(
            &[
                CircuitSetupHop {
                    node_id: [0u8; 32],
                    pubkey: pk,
                    circuit_id_in: 42,
                    circuit_id_out: 1042,
                    circuit_key: [7u8; 32],
                },
                CircuitSetupHop {
                    node_id: next_id,
                    pubkey: PublicKey::from(&StaticSecret::random()).to_bytes(),
                    circuit_id_in: 9,
                    circuit_id_out: 0,
                    circuit_key: [8u8; 32],
                },
            ],
            cell_bytes,
            b"",
        )
        .unwrap();

        let frame = |msg: RelayChainMsg, body: &[u8]| {
            let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, msg as u16);
            hdr.body_len = body.len() as u32;
            hdr
        };
        let prev = NodeId::from([0xEEu8; 32]);
        d.dispatch_relay_chain(&frame(RelayChainMsg::CircuitBuild, &setup), &setup, prev);
        assert_eq!(
            d.circuit_table.as_ref().unwrap().len(),
            1,
            "the fixture failed to install a relay"
        );

        while next_rx.try_recv().is_ok() {}
        let assert_relayed = |frame: &veil_bufpool::PooledShared, priority, cid| {
            let header = veil_proto::codec::decode_header_with_limit(
                &frame[..veil_proto::header::HEADER_SIZE],
                65536,
            )
            .unwrap();
            assert_eq!(priority, veil_proto::priority::INTERACTIVE);
            assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
            assert_eq!(header.msg_type, transport as u16);
            let cell =
                CircuitDataPayload::decode(&frame[veil_proto::header::HEADER_SIZE..]).unwrap();
            assert_eq!(cell.circuit_id, cid);
            assert_eq!(cell.seq, 1);
        };
        let cell = |circuit_id: u32| {
            CircuitDataPayload {
                circuit_id,
                seq: 1,
                ciphertext: vec![0u8; cell_bytes.get()],
            }
            .encode(cell_bytes)
            .expect("encode")
        };

        // FORWARD: arrives from prev tagged circuit_id_in.
        let (before, _, _) = d.abuse.service_budget.totals();
        let fwd = cell(42);
        d.dispatch_relay_chain(&frame(transport, &fwd), &fwd, prev);
        let (priority, forwarded) = next_rx.try_recv().expect("forward relay frame");
        assert_relayed(&forwarded, priority, 1042);
        d.dispatch_relay_chain(&frame(transport, &fwd), &fwd, prev);
        assert!(
            next_rx.try_recv().is_err(),
            "forward replay must not be relayed twice"
        );
        let (after_forward, _, _) = d.abuse.service_budget.totals();
        assert!(
            after_forward > before,
            "the forward leg is the half that was already billed; if it is not \
             billed either, this test is about the fixture"
        );

        // RETURN: arrives from next tagged circuit_id_out. Same relay, same
        // bytes, same cost.
        let ret = cell(1042);
        d.dispatch_relay_chain(&frame(transport, &ret), &ret, NodeId::from(next_id));
        let (priority, returned) = prev_rx.try_recv().expect("return relay frame");
        assert_relayed(&returned, priority, 42);
        d.dispatch_relay_chain(&frame(transport, &ret), &ret, NodeId::from(next_id));
        assert!(
            prev_rx.try_recv().is_err(),
            "return replay must not be relayed twice"
        );
        let (after_return, _, _) = d.abuse.service_budget.totals();
        assert!(
            after_return > after_forward,
            "the return leg carries the answer — the bulk of a real circuit — \
             and spends this relay's bandwidth exactly as the request did"
        );
        assert_eq!(
            after_return - after_forward,
            after_forward - before,
            "one cell is one cell whichever way it travels"
        );
    }

    /// spent budget must refuse a NEW circuit, and must NOT cut one already
    /// carrying traffic. Cutting a live circuit takes down somebody's path
    /// over an accounting decision.
    #[test]
    fn a_spent_budget_refuses_a_new_relay_but_keeps_carrying_the_live_one() {
        use crate::service_budget::ServiceKind;
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;

        // Leaf, not Core: a Core budget is UNMETERED, so the drain below would
        // never end. The circuit capability is wired by hand either way.
        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Leaf);
        assert!(
            !d.abuse.service_budget.is_unmetered(),
            "an unmetered budget cannot be spent, so nothing below is tested"
        );
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));

        // Two hops: this node forwards to the second, which is the relaying
        // case — a terminus circuit ends HERE and is our own inbound traffic.
        let relayed = |id_in: u32| {
            build_circuit_setup(
                &[
                    CircuitSetupHop {
                        node_id: [0u8; 32],
                        pubkey: pk,
                        circuit_id_in: id_in,
                        circuit_id_out: id_in + 1000,
                        circuit_key: [7u8; 32],
                    },
                    CircuitSetupHop {
                        node_id: [0xAB; 32],
                        pubkey: PublicKey::from(&StaticSecret::random()).to_bytes(),
                        circuit_id_in: 9,
                        circuit_id_out: 0,
                        circuit_key: [8u8; 32],
                    },
                ],
                veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                b"",
            )
            .unwrap()
        };
        let build_frame = |env: &[u8]| {
            let mut hdr = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitBuild as u16,
            );
            hdr.body_len = env.len() as u32;
            hdr
        };

        // One circuit admitted while there is budget.
        let first = relayed(42);
        let prev = NodeId::from([0xEE; 32]);
        d.dispatch_relay_chain(&build_frame(&first), &first, prev);
        let table = d.circuit_table.as_ref().unwrap();
        assert_eq!(table.len(), 1, "the fixture failed to install a relay");
        let (served_before, _, _) = d.abuse.service_budget.totals();
        assert!(
            served_before > 0,
            "admitting a relay must cost the meter something"
        );

        // Drain the hour the way real traffic would — coarsely first, then a
        // byte at a time. A coarse drain alone stops as soon as the REMAINDER
        // is smaller than the step, and what it leaves behind (~130 KB here)
        // is more than enough to admit another circuit, so the test would
        // pass against the defect.
        let hourly = d.abuse.service_budget.bytes_per_hour();
        while d
            .abuse
            .service_budget
            .try_serve(ServiceKind::Lookup, hourly / 64)
        {}
        while d.abuse.service_budget.try_serve(ServiceKind::Lookup, 1) {}
        assert!(
            !d.abuse
                .service_budget
                .try_serve(ServiceKind::RelayCircuit, 1),
            "the budget is not actually spent, so nothing below is tested"
        );

        // A NEW circuit is refused: nothing installed, and silently — a
        // Violation would confirm relay-capability to a prober.
        let second = relayed(77);
        let result = d.dispatch_relay_chain(&build_frame(&second), &second, prev);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "a refused relay must stay silent, got {result:?}"
        );
        assert_eq!(
            d.circuit_table.as_ref().unwrap().len(),
            1,
            "the spent budget must refuse the second circuit"
        );

        // The one already installed is untouched. Its own teardown still
        // works, which is the shape of "still ours to carry".
        assert!(
            d.circuit_table
                .as_ref()
                .unwrap()
                .lookup_forward(&[0xEE; 32], 42)
                .is_some(),
            "the live circuit was cut by an accounting decision"
        );
    }

    /// CircuitBuild at the terminus installs circuit state keyed by
    /// (prev_link, circuit_id_in); a CircuitTeardown frees it.
    #[test]
    fn circuit_build_installs_terminus_then_teardown_frees() {
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_anonymity::circuit_wire::CircuitTeardownPayload;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));

        // 1-hop circuit → this node is the terminus (next_hop sentinel).
        let hop = CircuitSetupHop {
            node_id: [0u8; 32],
            pubkey: pk,
            circuit_id_in: 42,
            circuit_id_out: 0,
            circuit_key: [7u8; 32],
        };
        let env = build_circuit_setup(
            &[hop],
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            b"reg-payload",
        )
        .unwrap();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        hdr.body_len = env.len() as u32;
        let prev = NodeId::from([0xEE; 32]);
        assert!(matches!(
            d.dispatch_relay_chain(&hdr, &env, prev),
            DispatchResult::NoResponse
        ));

        let table = d.circuit_table.as_ref().unwrap();
        assert_eq!(table.len(), 1, "terminus circuit installed");
        assert!(table.lookup_forward(&[0xEE; 32], 42).is_some());

        // Teardown from the same prev_link frees it.
        let tp = CircuitTeardownPayload { circuit_id: 42 };
        let tbody = tp.encode();
        let mut thdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitTeardown as u16,
        );
        thdr.body_len = tbody.len() as u32;
        d.dispatch_relay_chain(&thdr, &tbody, prev);
        assert!(
            d.circuit_table.as_ref().unwrap().is_empty(),
            "teardown freed the circuit"
        );
    }

    /// A terminus CircuitBuild whose setup payload is a signed circuit
    /// registration binds the cookie → circuit in the circuit-rendezvous
    /// registry (R never sees the receiver's node_id).
    #[test]
    fn circuit_build_terminus_registers_cookie() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use veil_anonymity::circuit_register::{CircuitRegisterPayload, CircuitRendezvousRegistry};
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_crypto::{generate_keypair, sign_message};
        use veil_types::SignatureAlgorithm;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));
        d.circuit_rendezvous = Some(std::sync::Arc::new(CircuitRendezvousRegistry::new()));

        // Signed registration for the one cookie this key may claim.
        let kp = generate_keypair(SignatureAlgorithm::Ed25519);
        let reg_pk: [u8; 32] = STANDARD.decode(&kp.public_key).unwrap().try_into().unwrap();
        let cookie = veil_anonymity::circuit_register::cookie_for_reg_pk(&reg_pk);
        let epoch = 1u64;
        let msg = CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, epoch);
        let sig = sign_message(
            SignatureAlgorithm::Ed25519,
            &kp.public_key,
            &kp.private_key,
            &msg,
        )
        .unwrap();
        let reg = CircuitRegisterPayload {
            cookie,
            reg_pk,
            epoch,
            signature: sig,
        };

        // 1-hop circuit (this node is terminus); registration as terminus payload.
        let hop = CircuitSetupHop {
            node_id: [0u8; 32],
            pubkey: pk,
            circuit_id_in: 77,
            circuit_id_out: 0,
            circuit_key: [3u8; 32],
        };
        let env = build_circuit_setup(
            &[hop],
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            &reg.encode(),
        )
        .unwrap();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        hdr.body_len = env.len() as u32;
        d.dispatch_relay_chain(&hdr, &env, NodeId::from([0xEE; 32]));

        // Cookie is now bound to the installed circuit.
        assert!(
            d.circuit_rendezvous
                .as_ref()
                .unwrap()
                .lookup(&cookie)
                .is_some(),
            "terminus registration bound the cookie to its return circuit"
        );

        // Tearing the circuit down evicts the subscription eagerly (b2d) — no
        // waiting for the registry TTL.
        use veil_anonymity::circuit_wire::CircuitTeardownPayload;
        let tp = CircuitTeardownPayload { circuit_id: 77 };
        let tbody = tp.encode();
        let mut thdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitTeardown as u16,
        );
        thdr.body_len = tbody.len() as u32;
        d.dispatch_relay_chain(&thdr, &tbody, NodeId::from([0xEE; 32]));
        assert!(
            d.circuit_rendezvous
                .as_ref()
                .unwrap()
                .lookup(&cookie)
                .is_none(),
            "teardown evicted the circuit-rendezvous subscription"
        );
    }

    #[test]
    fn receiver_heartbeat_keeps_its_registered_circuit_reachable_past_ttl() {
        assert_receiver_heartbeat_keeps_circuit(false);
    }

    #[test]
    fn compact_receiver_heartbeat_renews_only_the_owners_circuit_and_rejects_replay() {
        assert_receiver_heartbeat_keeps_circuit(true);
    }

    fn assert_receiver_heartbeat_keeps_circuit(compact: bool) {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use veil_anonymity::circuit_data::{
            CIRCUIT_HEARTBEAT_MAGIC, CircuitCellBytes, Direction, apply_layer, wrap_payload,
        };
        use veil_anonymity::circuit_register::{
            CircuitRegisterPayload, CircuitRendezvousRegistry, DEFAULT_SUBSCRIPTION_TTL_SECS,
            cookie_for_reg_pk,
        };
        use veil_anonymity::circuit_setup::CircuitInstall;
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        use veil_crypto::{generate_keypair, sign_message};
        use veil_types::SignatureAlgorithm;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let table = std::sync::Arc::new(CircuitTable::new());
        let registry = std::sync::Arc::new(CircuitRendezvousRegistry::new());
        d.circuit_table = Some(table.clone());
        d.circuit_rendezvous = Some(registry.clone());
        let now = super::circuit_now_tick();
        let old = now - DEFAULT_SUBSCRIPTION_TTL_SECS - 1;
        let prev = [0xEE; 32];
        let state = table
            .install(
                &CircuitInstall {
                    circuit_id_in: 77,
                    circuit_id_out: 0,
                    circuit_key: [7; 32],
                    cell_bytes: CircuitCellBytes::legacy(),
                },
                prev,
                None,
                old,
            )
            .unwrap();
        let kp = generate_keypair(SignatureAlgorithm::Ed25519);
        let reg_pk = STANDARD.decode(&kp.public_key).unwrap().try_into().unwrap();
        let cookie = cookie_for_reg_pk(&reg_pk);
        let registration = CircuitRegisterPayload {
            cookie,
            reg_pk,
            epoch: 1,
            signature: sign_message(
                SignatureAlgorithm::Ed25519,
                &kp.public_key,
                &kp.private_key,
                &CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, 1),
            )
            .unwrap(),
        };
        registry
            .register(&registration, state.clone(), old)
            .unwrap();

        let (kind, body) = if compact {
            use veil_anonymity::circuit_wire::CircuitKeepalivePayload;
            (
                RelayChainMsg::CircuitKeepalive,
                CircuitKeepalivePayload::encode(77, 1, &state.circuit_key).to_vec(),
            )
        } else {
            let mut ciphertext = wrap_payload(CIRCUIT_HEARTBEAT_MAGIC, state.cell_bytes).unwrap();
            apply_layer(&state.circuit_key, Direction::Forward, 1, &mut ciphertext);
            let body = CircuitDataPayload {
                circuit_id: 77,
                seq: 1,
                ciphertext,
            }
            .encode(state.cell_bytes)
            .unwrap();
            (RelayChainMsg::CircuitData, body)
        };
        let mut header = FrameHeader::new(FrameFamily::RelayChain as u8, kind as u16);
        header.body_len = body.len() as u32;
        if compact {
            let mut forged = body.clone();
            forged[8] ^= 1;
            d.dispatch_relay_chain(&header, &forged, NodeId::from(prev));
            d.dispatch_relay_chain(&header, &body, NodeId::from([0x33; 32]));
            assert_eq!(*state.last_seen_tick.lock().unwrap(), old);
        }
        d.dispatch_relay_chain(&header, &body, NodeId::from(prev));
        assert_eq!(table.gc(now), 0, "the owning circuit is still live");
        assert_eq!(registry.gc(now), 0, "its receive binding must also survive");
        assert!(std::sync::Arc::ptr_eq(
            &registry.lookup(&cookie).unwrap(),
            &state
        ));

        // Model the last valid activity aging out. Replaying that heartbeat
        // cannot refresh either clock; stale registrations still expire.
        state.touch(old);
        d.dispatch_relay_chain(&header, &body, NodeId::from(prev));
        assert_eq!(registry.gc(now), 1);
        assert_eq!(registry.link_occupancy(&prev), 0);
    }

    /// diff-audit B1: the terminus emits a `CircuitBuilt` ACK only when the
    /// circuit is USABLE for its role. For a registration-carrying circuit that
    /// means the cookie→circuit binding must SUCCEED first; a rejected
    /// registration (here: a corrupted signature → `BadSignature`) must NOT
    /// produce an ACK, so the originator stays unconfirmed and re-selects a
    /// fresh path instead of freezing a service that R cannot route to.
    #[test]
    fn circuit_build_failed_registration_does_not_ack_b1() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use veil_anonymity::circuit_register::{CircuitRegisterPayload, CircuitRendezvousRegistry};
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_crypto::{generate_keypair, sign_message};
        use veil_session::tx_registry::SessionTxRegistry;
        use veil_types::SignatureAlgorithm;

        // Returns (cookie_bound, ack_sent) for a build whose terminus payload is
        // a registration with an optionally-corrupted signature.
        let run = |corrupt_sig: bool| -> (bool, bool) {
            let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
            let sk = StaticSecret::random();
            let pk = PublicKey::from(&sk).to_bytes();
            d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
            d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));
            d.circuit_rendezvous = Some(std::sync::Arc::new(CircuitRendezvousRegistry::new()));

            // The ACK target is `prev_link` = the node the build arrived from.
            let prev = [0xEE; 32];
            let mut reg_tx = SessionTxRegistry::new();
            let mut rx = reg_tx.register(NodeId::from(prev));
            d.session_tx_registry = Some(std::sync::Arc::new(std::sync::RwLock::new(reg_tx)));

            let kp = generate_keypair(SignatureAlgorithm::Ed25519);
            let reg_pk: [u8; 32] = STANDARD.decode(&kp.public_key).unwrap().try_into().unwrap();
            // The cookie is the one this registration key may claim; a
            // free-form cookie is refused before the signature is even the
            // question (VL-01 anti-squat binding).
            let cookie = veil_anonymity::circuit_register::cookie_for_reg_pk(&reg_pk);
            let epoch = 1u64;
            let msg = CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, epoch);
            let mut sig = sign_message(
                SignatureAlgorithm::Ed25519,
                &kp.public_key,
                &kp.private_key,
                &msg,
            )
            .unwrap();
            if corrupt_sig {
                sig[0] ^= 0xFF; // break the registration self-signature
            }
            let regp = CircuitRegisterPayload {
                cookie,
                reg_pk,
                epoch,
                signature: sig,
            };

            let hop = CircuitSetupHop {
                node_id: [0u8; 32],
                pubkey: pk,
                circuit_id_in: 78,
                circuit_id_out: 0,
                circuit_key: [3u8; 32],
            };
            let env = build_circuit_setup(
                &[hop],
                veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                &regp.encode(),
            )
            .unwrap();
            let mut hdr = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitBuild as u16,
            );
            hdr.body_len = env.len() as u32;
            d.dispatch_relay_chain(&hdr, &env, NodeId::from(prev));

            let bound = d
                .circuit_rendezvous
                .as_ref()
                .unwrap()
                .lookup(&cookie)
                .is_some();
            let acked = rx.try_recv().is_ok();
            (bound, acked)
        };

        // Positive control: a valid registration binds the cookie AND ACKs.
        let (bound_ok, acked_ok) = run(false);
        assert!(bound_ok, "valid registration must bind the cookie");
        assert!(acked_ok, "a usable (registered) circuit must be ACK'd");

        // Regression: a rejected registration binds NOTHING and emits NO ACK.
        let (bound_bad, acked_bad) = run(true);
        assert!(!bound_bad, "rejected registration must not bind the cookie");
        assert!(
            !acked_bad,
            "B1: a rejected registration must NOT emit a CircuitBuilt ACK",
        );
    }

    /// Origin-receive: a return CircuitData that matches a circuit THIS node
    /// built is opened across all layers, decrypted, and delivered to the bound
    /// app — the full receiver side of an onion-registered service.
    #[tokio::test]
    async fn circuit_origin_return_opens_decrypts_and_delivers() {
        use veil_anonymity::circuit_data::{Direction, apply_layer, wrap_payload};
        use veil_anonymity::circuit_origin::{OriginCircuit, OriginCircuitTable};
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        use veil_anonymity::rendezvous::{encrypt_introduce, final_hop_kind};
        use veil_proto::AppDeliverPayload;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(local_sk));
        d.circuit_origin = Some(std::sync::Arc::new(OriginCircuitTable::new()));

        // Bind the receiving endpoint.
        let app_id = [0xAB; 32];
        let endpoint_id = 7u32;
        let (_h, mut rx) = d.app_registry.register(app_id, endpoint_id, 16);

        // 1-hop origin circuit: terminus R is the first (and only) hop. We craft
        // the return cell R would produce, so a placeholder R id + key suffice.
        let r_id = [0x9C; 32];
        let r_key = [0x33u8; 32];
        let origin_cid = 555u32;
        d.circuit_origin
            .as_ref()
            .unwrap()
            .insert(std::sync::Arc::new(OriginCircuit {
                cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                circuit_keys: vec![r_key],
                first_hop: r_id,
                origin_circuit_id: origin_cid,
                created_tick: 0,
                last_sent_tick: Default::default(),
                confirmed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                is_reply: false,
                last_return_tick: std::sync::Arc::default(),
            }));

        // The sealed introduce the sender produced (sealed to OUR anonymity key).
        let payload = b"anon-service-hello".to_vec();
        let deliver = AppDeliverPayload {
            src_node_id: [0u8; 32],
            src_app_id: [0xCD; 32],
            app_id,
            endpoint_id,
            data: veil_bufpool::pooled_shared_from_vec(payload.clone()),
            reply_id: 0,
            provenance: veil_proto::SenderProvenance::Claimed,
            origin_device: None,
        };
        let mut introduce_plain = vec![final_hop_kind::APP_DELIVER];
        introduce_plain.extend_from_slice(&deliver.encode());
        let introduce_ct = encrypt_introduce(&introduce_plain, &local_pk).unwrap();

        // R frames it into a fixed-size cell + applies its return layer.
        let seq = 1u32;
        let mut buf = wrap_payload(
            &introduce_ct,
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
        )
        .unwrap();
        apply_layer(&r_key, Direction::Return, seq, &mut buf);
        let cell = CircuitDataPayload {
            circuit_id: origin_cid,
            seq,
            ciphertext: buf,
        };
        let body = cell
            .encode(veil_anonymity::circuit_data::CircuitCellBytes::legacy())
            .unwrap();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitData as u16,
        );
        hdr.body_len = body.len() as u32;
        d.dispatch_relay_chain(&hdr, &body, NodeId::from(r_id));

        // The introduce was opened across the circuit, decrypted, and delivered.
        let msg = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("origin-receive did not deliver in 500ms")
            .expect("channel closed");
        match msg {
            veil_app::registry::AppMessage::Deliver {
                src_node_id, data, ..
            } => {
                assert_eq!(src_node_id, [0u8; 32], "anonymity: src_node_id zeros");
                assert_eq!(data.as_ref(), payload.as_slice());
            }
            other => panic!("expected Deliver, got {other:?}"),
        }
        // The opened return cell is what starts a reply circuit's served
        // linger — without the stamp its originator would keep it for the
        // full unserved lifetime.
        let origin = d
            .circuit_origin
            .as_ref()
            .unwrap()
            .lookup(&r_id, origin_cid)
            .unwrap();
        assert_ne!(
            origin
                .last_return_tick
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    /// onion-stream Phase 1c: a return `CircuitData` on a circuit registered in
    /// `stream_recv` is delivered to its BYTE-STREAM channel (not the introduce
    /// path). Proves the recv-hook end of the stateful-circuit data plane.
    #[tokio::test]
    async fn circuit_return_routes_to_stream_recv() {
        circuit_return_routes_to_stream_recv_with_transport(RelayChainMsg::CircuitData).await;
    }

    #[tokio::test]
    async fn circuit_return_routes_to_stream_recv_datagram() {
        circuit_return_routes_to_stream_recv_with_transport(RelayChainMsg::CircuitDatagram).await;
    }

    async fn circuit_return_routes_to_stream_recv_with_transport(transport: RelayChainMsg) {
        use veil_anonymity::circuit_data::{Direction, apply_layer, wrap_payload};
        use veil_anonymity::circuit_origin::{OriginCircuit, OriginCircuitTable};
        use veil_anonymity::circuit_wire::CircuitDataPayload;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        d.circuit_origin = Some(std::sync::Arc::new(OriginCircuitTable::new()));

        // A circuit THIS node originated, R the 1-hop terminus (placeholder key —
        // we craft the exact return cell R would emit).
        let r_id = [0x9C; 32];
        let r_key = [0x44u8; 32];
        let origin_cid = 4242u32;
        d.circuit_origin
            .as_ref()
            .unwrap()
            .insert(std::sync::Arc::new(OriginCircuit {
                cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                circuit_keys: vec![r_key],
                first_hop: r_id,
                origin_circuit_id: origin_cid,
                created_tick: 0,
                last_sent_tick: Default::default(),
                confirmed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                is_reply: false,
                last_return_tick: std::sync::Arc::default(),
            }));

        // Register a byte-stream sink for this circuit (what open_data_circuit does).
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        d.stream_recv.lock().unwrap().insert(origin_cid, tx);

        // R frames the stream bytes into a fixed cell + applies its return layer.
        let stream_bytes = b"onion-stream cell payload".to_vec();
        let seq = 1u32;
        let mut buf = wrap_payload(
            &stream_bytes,
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
        )
        .unwrap();
        apply_layer(&r_key, Direction::Return, seq, &mut buf);
        let cell = CircuitDataPayload {
            circuit_id: origin_cid,
            seq,
            ciphertext: buf,
        };
        let body = cell
            .encode(veil_anonymity::circuit_data::CircuitCellBytes::legacy())
            .unwrap();
        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, transport as u16);
        hdr.body_len = body.len() as u32;
        d.dispatch_relay_chain(&hdr, &body, NodeId::from(r_id));

        // Delivered to the STREAM channel (opened across the circuit), NOT the
        // introduce path.
        let got = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("stream cell not delivered in 500ms")
            .expect("channel closed");
        assert_eq!(
            got, stream_bytes,
            "stream_recv must receive the opened return-cell bytes"
        );
    }

    /// A cell that is not THIS circuit's size is refused, even though it is a
    /// perfectly well-formed cell of the size the whole network used to use.
    ///
    /// This is the decision the per-circuit size exists to make: the size is
    /// uniform *within* a circuit, so the hop that sees every cell learns
    /// nothing from length — and a cell of another size is, by definition, not
    /// one of this circuit's.
    ///
    /// The test asserts BOTH halves, because asserting only the refusal would
    /// also pass on a circuit that is simply broken: the same circuit accepts a
    /// correctly-sized cell right afterwards.
    ///
    /// Break-check: drop the `expect_cell` guard in the origin branch of
    /// `handle_circuit_data` and the first half goes red.
    #[tokio::test]
    async fn a_cell_of_another_size_is_not_this_circuits() {
        use veil_anonymity::circuit_data::{
            CircuitCellBytes, Direction, apply_layer, wrap_payload,
        };
        use veil_anonymity::circuit_origin::{OriginCircuit, OriginCircuitTable};
        use veil_anonymity::circuit_wire::CircuitDataPayload;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        d.circuit_origin = Some(std::sync::Arc::new(OriginCircuitTable::new()));

        let r_id = [0x9C; 32];
        let r_key = [0x44u8; 32];
        let origin_cid = 4243u32;
        let ours = CircuitCellBytes::new(4096).unwrap();
        d.circuit_origin
            .as_ref()
            .unwrap()
            .insert(std::sync::Arc::new(OriginCircuit {
                cell_bytes: ours,
                circuit_keys: vec![r_key],
                first_hop: r_id,
                origin_circuit_id: origin_cid,
                created_tick: 0,
                last_sent_tick: Default::default(),
                confirmed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                is_reply: false,
                last_return_tick: std::sync::Arc::default(),
            }));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
        d.stream_recv.lock().unwrap().insert(origin_cid, tx);

        let feed = |d: &FrameDispatcher, size: CircuitCellBytes, seq: u32, bytes: &[u8]| {
            let mut buf = wrap_payload(bytes, size).unwrap();
            apply_layer(&r_key, Direction::Return, seq, &mut buf);
            let body = CircuitDataPayload {
                circuit_id: origin_cid,
                seq,
                ciphertext: buf,
            }
            .encode(size)
            .unwrap();
            let mut hdr = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitData as u16,
            );
            hdr.body_len = body.len() as u32;
            d.dispatch_relay_chain(&hdr, &body, NodeId::from(r_id));
        };

        // A valid 16384-byte cell — the old network-wide size — on a circuit
        // that negotiated 4096. Nothing must reach the stream.
        feed(&d, CircuitCellBytes::legacy(), 1, b"wrong-sized");
        assert!(
            rx.try_recv().is_err(),
            "a cell of another size must not be delivered"
        );

        // The same circuit, its own size: delivered. So the refusal above was
        // about the size, not about a dead circuit.
        feed(&d, ours, 2, b"right-sized");
        let got = tokio::time::timeout(std::time::Duration::from_millis(500), rx.recv())
            .await
            .expect("correctly-sized cell not delivered in 500ms")
            .expect("channel closed");
        assert_eq!(got, b"right-sized".to_vec());
    }

    /// R-SPLICE end-to-end (the core of the pinned-circuit stream): a FORWARD
    /// CircuitData arriving at a terminus, framed `[target_cookie 16][bytes]`
    /// whose cookie is circuit-registered, is forwarded down THAT receiver's
    /// circuit as a RETURN cell carrying EXACTLY those bytes — no sign/verify, no
    /// dedup. This is the splice the throughput path depends on (sender→R→receiver),
    /// distinct from the signed-introduce flow. Keys are READ from the installed
    /// circuits (not assumed) so the test is robust to key derivation.
    #[tokio::test]
    async fn circuit_forward_splices_to_registered_cookie_return() {
        circuit_forward_splices_to_registered_cookie_return_with_transport(
            RelayChainMsg::CircuitData,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn circuit_forward_splices_to_registered_cookie_return_datagram() {
        circuit_forward_splices_to_registered_cookie_return_with_transport(
            RelayChainMsg::CircuitDatagram,
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn stale_circuit_teardown_preserves_refreshed_receiver_and_delivery() {
        for transport in [RelayChainMsg::CircuitData, RelayChainMsg::CircuitDatagram] {
            circuit_forward_splices_to_registered_cookie_return_with_transport(transport, true)
                .await;
        }
    }

    async fn circuit_forward_splices_to_registered_cookie_return_with_transport(
        transport: RelayChainMsg,
        refresh_receiver: bool,
    ) {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use veil_anonymity::circuit_data::{Direction, apply_layer, read_payload, wrap_payload};
        use veil_anonymity::circuit_register::{CircuitRegisterPayload, CircuitRendezvousRegistry};
        use veil_anonymity::circuit_setup::{CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::CircuitTable;
        use veil_anonymity::circuit_wire::CircuitDataPayload;
        use veil_crypto::{generate_keypair, sign_message};
        use veil_session::tx_registry::SessionTxRegistry;
        use veil_types::SignatureAlgorithm;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        d.circuit_table = Some(std::sync::Arc::new(CircuitTable::new()));
        d.circuit_rendezvous = Some(std::sync::Arc::new(CircuitRendezvousRegistry::new()));

        // Capture frames R emits toward the RECEIVER's hop (the spliced return).
        let mut recv_hop = [0xEE; 32];
        let send_hop = [0xDD; 32];
        let mut reg_tx = SessionTxRegistry::new();
        let mut recv_rx = reg_tx.register(NodeId::from(recv_hop));
        let _send_rx = reg_tx.register(NodeId::from(send_hop)); // drain any sender-side ACK
        d.session_tx_registry = Some(std::sync::Arc::new(std::sync::RwLock::new(reg_tx)));

        // (1) RECEIVER's circuit at R: a terminus build whose payload registers a
        //     cookie, arriving from recv_hop → binds cookie → this return circuit.
        let recv_cid = 77u32;
        let kp = generate_keypair(SignatureAlgorithm::Ed25519);
        let reg_pk: [u8; 32] = STANDARD.decode(&kp.public_key).unwrap().try_into().unwrap();
        let cookie = veil_anonymity::circuit_register::cookie_for_reg_pk(&reg_pk);
        let epoch = 1u64;
        let msg = CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, epoch);
        let sig = sign_message(
            SignatureAlgorithm::Ed25519,
            &kp.public_key,
            &kp.private_key,
            &msg,
        )
        .unwrap();
        let regp = CircuitRegisterPayload {
            cookie,
            reg_pk,
            epoch,
            signature: sig,
        };
        let rhop = CircuitSetupHop {
            node_id: [0u8; 32],
            pubkey: pk,
            circuit_id_in: recv_cid,
            circuit_id_out: 0,
            circuit_key: [3u8; 32],
        };
        let renv = build_circuit_setup(
            &[rhop],
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            &regp.encode(),
        )
        .unwrap();
        let mut rhdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        rhdr.body_len = renv.len() as u32;
        d.dispatch_relay_chain(&rhdr, &renv, NodeId::from(recv_hop));
        assert!(
            d.circuit_rendezvous
                .as_ref()
                .unwrap()
                .lookup(&cookie)
                .is_some(),
            "receiver cookie bound to its return circuit"
        );
        let _ = recv_rx.try_recv(); // drain the CircuitBuilt ACK toward recv_hop

        if refresh_receiver {
            // A newer signed registration moves the SAME cookie to another
            // path. Circuit ids are link-local: reuse the number on a different
            // neighbour so comparing the id alone cannot satisfy this test.
            let old_hop = recv_hop;
            recv_hop = [0xCC; 32];
            recv_rx = d
                .session_tx_registry
                .as_ref()
                .unwrap()
                .write()
                .unwrap()
                .register(NodeId::from(recv_hop));
            let epoch = epoch + 1;
            let refreshed = CircuitRegisterPayload {
                cookie,
                reg_pk,
                epoch,
                signature: sign_message(
                    SignatureAlgorithm::Ed25519,
                    &kp.public_key,
                    &kp.private_key,
                    &CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, epoch),
                )
                .unwrap(),
            };
            let hop = CircuitSetupHop {
                node_id: [0u8; 32],
                pubkey: pk,
                circuit_id_in: recv_cid,
                circuit_id_out: 0,
                circuit_key: [4u8; 32],
            };
            let env = build_circuit_setup(
                &[hop],
                veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                &refreshed.encode(),
            )
            .unwrap();
            rhdr.body_len = env.len() as u32;
            d.dispatch_relay_chain(&rhdr, &env, NodeId::from(recv_hop));
            recv_rx
                .try_recv()
                .expect("refreshed registration confirmed");

            // The old path closes AFTER the new one is confirmed. Its teardown
            // must free that path without erasing the replacement subscription.
            let body = veil_anonymity::circuit_wire::CircuitTeardownPayload {
                circuit_id: recv_cid,
            }
            .encode();
            let mut header = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitTeardown as u16,
            );
            header.body_len = body.len() as u32;
            d.dispatch_relay_chain(&header, &body, NodeId::from(old_hop));
            assert!(
                d.circuit_table
                    .as_ref()
                    .unwrap()
                    .lookup_forward(&old_hop, recv_cid)
                    .is_none(),
                "old circuit itself was freed"
            );
        }

        // (2) SENDER's circuit at R: a plain terminus build arriving from send_hop.
        let send_cid = 42u32;
        let shop = CircuitSetupHop {
            node_id: [0u8; 32],
            pubkey: pk,
            circuit_id_in: send_cid,
            circuit_id_out: 0,
            circuit_key: [7u8; 32],
        };
        let senv = build_circuit_setup(
            &[shop],
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            b"no-reg",
        )
        .unwrap();
        let mut shdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        shdr.body_len = senv.len() as u32;
        d.dispatch_relay_chain(&shdr, &senv, NodeId::from(send_hop));

        // Read the INSTALLED keys (build may derive, so don't assume the setup key).
        let table = d.circuit_table.as_ref().unwrap();
        let send_key = table
            .lookup_forward(&send_hop, send_cid)
            .unwrap()
            .circuit_key;
        let recv_key = table
            .lookup_forward(&recv_hop, recv_cid)
            .unwrap()
            .circuit_key;

        // (3) FORWARD CircuitData on the sender's circuit, framed `[cookie][bytes]`
        //     and encrypted with the sender circuit's forward layer (R XORs back).
        let post_cookie = b"[sender-node-32B..]+stream cell".to_vec();
        let mut framed = Vec::with_capacity(16 + post_cookie.len());
        framed.extend_from_slice(&cookie);
        framed.extend_from_slice(&post_cookie);
        let fseq = 1u32;
        let mut fbuf = wrap_payload(
            &framed,
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
        )
        .unwrap();
        apply_layer(&send_key, Direction::Forward, fseq, &mut fbuf);
        let fwd = CircuitDataPayload {
            circuit_id: send_cid,
            seq: fseq,
            ciphertext: fbuf,
        };
        let fbody = fwd
            .encode(veil_anonymity::circuit_data::CircuitCellBytes::legacy())
            .unwrap();
        let mut fhdr = FrameHeader::new(FrameFamily::RelayChain as u8, transport as u16);
        fhdr.body_len = fbody.len() as u32;
        d.dispatch_relay_chain(&fhdr, &fbody, NodeId::from(send_hop));

        // (4) R spliced a RETURN cell toward the receiver hop on recv_cid. Decode,
        //     peel the receiver circuit's return layer, unwrap → exactly the bytes.
        let (prio, frame) = recv_rx
            .try_recv()
            .expect("splice must emit a return cell toward the receiver hop");
        assert_eq!(prio, veil_proto::priority::INTERACTIVE);
        let header = veil_proto::codec::decode_header_with_limit(
            &frame[..veil_proto::header::HEADER_SIZE],
            65536,
        )
        .unwrap();
        assert_eq!(header.msg_type, transport as u16);
        assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
        let ret = CircuitDataPayload::decode(&frame[veil_proto::header::HEADER_SIZE..])
            .expect("decode spliced return CircuitData");
        assert_eq!(
            ret.circuit_id, recv_cid,
            "return cell rides the receiver's circuit_id_in"
        );
        let mut rbuf = ret.ciphertext.clone();
        apply_layer(&recv_key, Direction::Return, ret.seq, &mut rbuf);
        let got = read_payload(&rbuf).expect("unwrap the spliced payload");
        assert_eq!(
            got, post_cookie,
            "splice forwarded EXACTLY the post-cookie bytes"
        );
    }

    /// Admission-funnel relief, dispatcher end: an introduce forwarded down a
    /// circuit-registered reply binding marks that binding SERVED (the wiring
    /// the table's install-pressure reclaim keys on); a SECOND slice still
    /// forwards (served ≠ torn down — sliced replies ride one binding); once
    /// the linger grace elapses the served slot yields to a new install under
    /// bucket pressure; and the cookie STILL resolves + forwards afterwards —
    /// the rendezvous registry holds its own Arc, so reclaiming the table slot
    /// never cuts a late slice.
    #[test]
    fn forwarded_introduce_marks_binding_served_and_slot_yields_under_pressure() {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        use veil_anonymity::circuit_register::{CircuitRegisterPayload, CircuitRendezvousRegistry};
        use veil_anonymity::circuit_setup::{CircuitInstall, CircuitSetupHop, build_circuit_setup};
        use veil_anonymity::circuit_table::{CircuitTable, SERVED_LINGER_SECS};
        use veil_crypto::{generate_keypair, sign_message};
        use veil_session::tx_registry::SessionTxRegistry;
        use veil_types::SignatureAlgorithm;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        d.anonymity_x25519_sk = Some(std::sync::Arc::new(sk));
        // Bucket cap 1: the reply binding owns the whole bucket, so the later
        // install only lands if the served slot is actually reclaimed.
        let table = std::sync::Arc::new(CircuitTable::with_params(10_000, 1, 300));
        d.circuit_table = Some(std::sync::Arc::clone(&table));
        d.circuit_rendezvous = Some(std::sync::Arc::new(CircuitRendezvousRegistry::new()));

        let recv_hop = [0xEE; 32];
        let mut reg_tx = SessionTxRegistry::new();
        let mut recv_rx = reg_tx.register(NodeId::from(recv_hop));
        d.session_tx_registry = Some(std::sync::Arc::new(std::sync::RwLock::new(reg_tx)));

        // Reply binding at R: terminus build carrying a signed registration.
        let recv_cid = 77u32;
        let kp = generate_keypair(SignatureAlgorithm::Ed25519);
        let reg_pk: [u8; 32] = STANDARD.decode(&kp.public_key).unwrap().try_into().unwrap();
        let cookie = veil_anonymity::circuit_register::cookie_for_reg_pk(&reg_pk);
        let epoch = 1u64;
        let msg = CircuitRegisterPayload::signing_bytes(&cookie, &reg_pk, epoch);
        let sig = sign_message(
            SignatureAlgorithm::Ed25519,
            &kp.public_key,
            &kp.private_key,
            &msg,
        )
        .unwrap();
        let regp = CircuitRegisterPayload {
            cookie,
            reg_pk,
            epoch,
            signature: sig,
        };
        let rhop = CircuitSetupHop {
            node_id: [0u8; 32],
            pubkey: pk,
            circuit_id_in: recv_cid,
            circuit_id_out: 0,
            circuit_key: [3u8; 32],
        };
        let renv = build_circuit_setup(
            &[rhop],
            veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            &regp.encode(),
        )
        .unwrap();
        let mut rhdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        rhdr.body_len = renv.len() as u32;
        d.dispatch_relay_chain(&rhdr, &renv, NodeId::from(recv_hop));
        let _ = recv_rx.try_recv(); // drain the CircuitBuilt ACK

        let state = table
            .lookup_forward(&recv_hop, recv_cid)
            .expect("binding installed");
        assert_eq!(state.last_served_tick(), 0, "not served before any forward");

        // Slice 1: a forwarded introduce marks the binding served.
        let intro1 = IntroducePayload {
            receiver_node_id: [0xAB; 32],
            auth_cookie: cookie,
            ciphertext: b"reply-slice-1".to_vec(),
        };
        assert!(matches!(
            d.try_forward_introduce_via_circuit(&intro1),
            CircuitIntroduceForward::Forwarded
        ));
        let served1 = state.last_served_tick();
        assert!(
            served1 > 0,
            "forwarded introduce must mark the binding served"
        );
        recv_rx.try_recv().expect("slice 1 sent down the circuit");

        // Slice 2 (distinct bytes dodge the replay fingerprint): the binding is
        // NOT torn down by being served — multi-slice replies keep flowing —
        // and the forward re-arms the served clock.
        let intro2 = IntroducePayload {
            ciphertext: b"reply-slice-2".to_vec(),
            ..intro1.clone()
        };
        assert!(matches!(
            d.try_forward_introduce_via_circuit(&intro2),
            CircuitIntroduceForward::Forwarded
        ));
        recv_rx.try_recv().expect("slice 2 sent down the circuit");
        assert!(
            state.last_served_tick() >= served1,
            "forward re-arms the clock"
        );

        // Under bucket pressure after the linger grace, the served slot yields
        // (time injected at the table API — the dispatcher install path passes
        // wall-clock `now` the same way).
        let pressure = CircuitInstall {
            cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
            circuit_id_in: recv_cid + 1,
            circuit_id_out: 0,
            circuit_key: [9u8; 32],
        };
        table
            .install(
                &pressure,
                recv_hop,
                None,
                state.last_served_tick() + SERVED_LINGER_SECS,
            )
            .expect("served slot must yield to a new install under pressure");
        assert!(
            table.lookup_forward(&recv_hop, recv_cid).is_none(),
            "served binding's table slot reclaimed"
        );

        // The registry kept its own Arc: a LATE slice still resolves the cookie
        // and still forwards down the reply path after the slot was reclaimed.
        let intro3 = IntroducePayload {
            ciphertext: b"reply-slice-3-late".to_vec(),
            ..intro1
        };
        assert!(matches!(
            d.try_forward_introduce_via_circuit(&intro3),
            CircuitIntroduceForward::Forwarded
        ));
        recv_rx
            .try_recv()
            .expect("late slice still rides the reply path after slot reclaim");
    }

    /// diff-audit Δ2-d: a `CircuitBuilt` ACK arriving from the first hop, tagged
    /// with our origin circuit id, marks that origin circuit CONFIRMED.
    #[test]
    fn circuit_built_ack_confirms_origin_circuit_delta2d() {
        use veil_anonymity::circuit_origin::{OriginCircuit, OriginCircuitTable};
        use veil_anonymity::circuit_wire::CircuitBuiltPayload;

        let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        d.circuit_origin = Some(std::sync::Arc::new(OriginCircuitTable::new()));

        let r_id = [0x9C; 32];
        let origin_cid = 555u32;
        let confirmed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        d.circuit_origin
            .as_ref()
            .unwrap()
            .insert(std::sync::Arc::new(OriginCircuit {
                cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                circuit_keys: vec![[0x33u8; 32]],
                first_hop: r_id,
                origin_circuit_id: origin_cid,
                created_tick: 0,
                last_sent_tick: Default::default(),
                confirmed: std::sync::Arc::clone(&confirmed),
                is_reply: false,
                last_return_tick: std::sync::Arc::default(),
            }));
        assert!(!confirmed.load(std::sync::atomic::Ordering::Relaxed));

        // The terminus ACK arrives from the first hop tagged our origin id,
        // carrying the token only the terminus hop key can produce.
        let body = CircuitBuiltPayload {
            circuit_id: origin_cid,
            token: veil_anonymity::circuit_wire::circuit_built_token(&[0x33u8; 32]),
        }
        .encode();
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuilt as u16,
        );
        hdr.body_len = body.len() as u32;
        d.dispatch_relay_chain(&hdr, &body, NodeId::from(r_id));

        assert!(
            confirmed.load(std::sync::atomic::Ordering::Relaxed),
            "CircuitBuilt ACK must confirm the origin circuit",
        );
    }

    /// VL-01: the ACK arrives FROM the first hop, which knows the circuit id
    /// the originator matches on. Without the terminus proof it could mint this
    /// message itself and freeze the originator onto a path it never built —
    /// a black hole that looks healthy. A token it cannot derive must not
    /// confirm anything.
    #[test]
    fn circuit_built_ack_without_the_terminus_token_does_not_confirm() {
        use veil_anonymity::circuit_origin::{OriginCircuit, OriginCircuitTable};
        use veil_anonymity::circuit_wire::CircuitBuiltPayload;

        let terminus_key = [0x33u8; 32];
        let origin_cid = 555u32;
        let r_id = [0x9C; 32];

        // Everything a malicious first hop could plausibly put in the field:
        // zeroes, its own guess, and the raw key it does not have anyway.
        let forged_tokens: [[u8; 32]; 3] = [
            [0u8; 32],
            [0xAB; 32],
            veil_anonymity::circuit_wire::circuit_built_token(&[0x34u8; 32]),
        ];

        for forged in forged_tokens {
            let mut d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
            d.circuit_origin = Some(std::sync::Arc::new(OriginCircuitTable::new()));
            let confirmed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            d.circuit_origin
                .as_ref()
                .unwrap()
                .insert(std::sync::Arc::new(OriginCircuit {
                    cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
                    circuit_keys: vec![terminus_key],
                    first_hop: r_id,
                    origin_circuit_id: origin_cid,
                    created_tick: 0,
                    last_sent_tick: Default::default(),
                    confirmed: std::sync::Arc::clone(&confirmed),
                    is_reply: false,
                    last_return_tick: std::sync::Arc::default(),
                }));

            let body = CircuitBuiltPayload {
                circuit_id: origin_cid,
                token: forged,
            }
            .encode();
            let mut hdr = FrameHeader::new(
                FrameFamily::RelayChain as u8,
                RelayChainMsg::CircuitBuilt as u16,
            );
            hdr.body_len = body.len() as u32;
            d.dispatch_relay_chain(&hdr, &body, NodeId::from(r_id));

            assert!(
                !confirmed.load(std::sync::atomic::Ordering::Relaxed),
                "a forged CircuitBuilt token must never confirm the circuit",
            );
        }
    }

    /// A non-circuit-capable node (no SK / table) silently drops CircuitBuild.
    #[test]
    fn circuit_build_no_capability_silent_drop() {
        let d = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        assert!(d.circuit_table.is_none());
        let mut hdr = FrameHeader::new(
            FrameFamily::RelayChain as u8,
            RelayChainMsg::CircuitBuild as u16,
        );
        hdr.body_len = 8;
        assert!(matches!(
            d.dispatch_relay_chain(&hdr, &[0u8; 8], NodeId::from([0xEE; 32])),
            DispatchResult::NoResponse
        ));
    }

    /// End-to-end through-the-rendezvous: sender encrypts a payload
    /// to receiver_x25519_pk wrapped as IntroducePayload, dispatcher
    /// (rendezvous role) receives it, decodes IntroducePayload, looks
    /// up cookie → forwarder, and attempts to forward. Forward will
    /// silent-drop here because no live session to the subscriber, but
    /// the lookup path itself runs.
    #[test]
    fn epic482_5_dispatch_introduce_routes_via_cookie() {
        use veil_anonymity::rendezvous::{
            IntroducePayload, RendezvousRegistry, RendezvousSubscriber, encrypt_introduce,
            final_hop_kind,
        };
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // Register a subscriber under a known cookie. The subscriber
        // session is fictional here (no real OVL1 session in test
        // dispatcher), so the eventual forward is a silent drop, but
        // the cookie lookup must succeed.
        let registry = Arc::new(RendezvousRegistry::default());
        let auth_cookie = [0xCC; 16];
        let receiver_node_id = [0x11; 32];
        let receiver_x25519_pk = [0x22; 32]; // dummy (sender encrypts to THIS)
        registry
            .register(
                auth_cookie,
                RendezvousSubscriber {
                    peer_node_id: receiver_node_id,
                    receiver_x25519_pk,
                    registered_at_tick: 1_700_000_000,
                },
            )
            .unwrap();
        dispatcher.rendezvous_registry = Some(Arc::clone(&registry));

        // Sender encrypts the inner payload to receiver_x25519_pk and
        // wraps in IntroducePayload + final-hop tag.
        let inner = b"e2e-payload";
        let ciphertext = encrypt_introduce(inner, &receiver_x25519_pk).unwrap();
        let intro = IntroducePayload {
            receiver_node_id,
            auth_cookie,
            ciphertext,
        };
        let mut payload_with_tag = vec![final_hop_kind::INTRODUCE];
        payload_with_tag.extend_from_slice(&intro.encode().unwrap());

        // Build a 1-hop circuit where local node IS the rendezvous.
        let mut node_id = [0u8; 32];
        node_id[0] = 0xCC;
        let me_as_hop = Hop {
            node_id,
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&payload_with_tag, &[me_as_hop]).unwrap();

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0xEE; 32]));
        assert!(matches!(result, DispatchResult::NoResponse));
        // Registry still has the entry (forwarding doesn't unregister).
        assert_eq!(registry.len(), 1);
    }

    /// MUST-FIX-1: a `receive_anonymous`-only node owns an anonymity SK (to
    /// unseal its own forwarded introduces) but `anonymity_relay_capable =
    /// false`, so it must NOT forward OTHERS' onion cells. The Forward arm is
    /// gated on the relay flag, not SK presence. With the flag set it forwards.
    #[test]
    fn forward_arm_gated_on_relay_capable() {
        use veil_session::tx_registry::SessionTxRegistry;
        let (me_sk, me_hop) = fresh_hop(0xAA);
        let (_next_sk, next_hop) = fresh_hop(0xBB);
        let next_node_id = next_hop.node_id;
        // 2-hop cell: this node (hop0) forwards to next_hop (hop1).
        let cell = build_anonymous_cell(b"inner onion payload", &[me_hop, next_hop]).unwrap();
        let me_sk_bytes = me_sk.to_bytes();

        let run = |relay_capable: bool| -> bool {
            let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
            dispatcher.anonymity_x25519_sk = Some(Arc::new(StaticSecret::from(me_sk_bytes)));
            dispatcher.anonymity_relay_capable = relay_capable;
            let mut reg = SessionTxRegistry::new();
            let mut rx = reg.register(NodeId::from(next_node_id));
            dispatcher.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(reg)));

            let mut hdr =
                FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
            hdr.body_len = CELL_SIZE as u32;
            let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0xEE; 32]));
            assert!(matches!(result, DispatchResult::NoResponse));
            rx.try_recv().is_ok()
        };

        assert!(run(true), "relay_capable node must forward the cell");
        assert!(
            !run(false),
            "receive-only node must NOT forward others' circuits",
        );
    }

    /// Final-hop with valid AppDeliverPayload but no bound app endpoint
    /// silently drops too — matches direct-delivery unbound semantics.
    #[test]
    fn epic482_7_dispatch_drops_silently_on_unbound_endpoint() {
        use veil_anonymity::rendezvous::final_hop_kind;
        use veil_proto::AppDeliverPayload;
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_sk = StaticSecret::random();
        let local_pk = PublicKey::from(&local_sk).to_bytes();
        dispatcher.anonymity_x25519_sk = Some(Arc::new(local_sk));

        // No endpoint bound — route_ipc_deliver will return false.
        let deliver = AppDeliverPayload {
            src_node_id: [0u8; 32],
            src_app_id: [0xCD; 32],
            app_id: [0xAB; 32],
            endpoint_id: 7,
            data: veil_bufpool::pooled_shared_from_vec(b"never-arrives".to_vec()),
            reply_id: 0,
            provenance: veil_proto::SenderProvenance::Claimed,
            origin_device: None,
        };
        let mut onion_payload = vec![final_hop_kind::APP_DELIVER];
        onion_payload.extend_from_slice(&deliver.encode());
        let mut node_id = [0u8; 32];
        node_id[0] = 0xCC;
        let me_as_hop = Hop {
            node_id,
            pubkey: local_pk,
        };
        let cell = build_anonymous_cell(&onion_payload, &[me_as_hop]).unwrap();

        let mut hdr = FrameHeader::new(FrameFamily::RelayChain as u8, RelayChainMsg::Hop as u16);
        hdr.body_len = CELL_SIZE as u32;
        let result = dispatcher.dispatch_relay_chain(&hdr, &cell[..], NodeId::from([0x11u8; 32]));
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "unbound endpoint must silent-drop: got {result:?}"
        );
    }
}
