use super::{
    DispatchResult, FrameDispatcher, TerminalDeliveryAck,
    relay_delivery_ack::{ForwardAck, receipt_mac},
};
use crate::chunk_receipt::ChunkReceiptBinding;
use veil_app::registry::SenderProvenance;
use veil_cfg::NodeId;
use veil_identity::publication_time::PublicationTimeInterval;
use veil_proto::{
    codec::encode_header,
    delivery::{
        DeliveryEnvelope, DeliveryStatusPayload, EnvelopeLifetime, ForwardPayload,
        RecursiveRelayPayload, delivery_status,
    },
    family::{DeliveryMsg, FrameFamily},
    header::FrameHeader,
};
use veil_types::NodeIdBytes;
use veil_util::{lock, rlock, wlock};

/// All forward paths retain the incoming carrier and the same elapsed deadline.
#[derive(Clone, Copy, Default)]
struct ForwardIngress<'a> {
    carrier: Option<&'a veil_anonymity::circuit_carrier::Carrier>,
    deadline: Option<std::time::Instant>,
}

fn delivery_status_frame(status: &DeliveryStatusPayload) -> Vec<u8> {
    let mut header = FrameHeader::new(
        FrameFamily::Delivery as u8,
        DeliveryMsg::DeliveryStatus as u16,
    );
    header.body_len = DeliveryStatusPayload::WIRE_SIZE as u32;
    veil_proto::codec::encode_frame(&header, &status.encode())
}

/// Sample each gateway choice independently, including retries of the
/// same trace on a system with frozen or pre-epoch wall time.
pub fn rand_seed_for_pick(trace_id: u64) -> u64 {
    trace_id ^ rand::random::<u64>()
}

/// Decide what this node actually KNOWS about the `sender_node_id` a frame
/// claims, at the moment that frame is about to be delivered terminally.
///
/// This is THE sender-binding gate for the delivery plane (X/V-01). It lives
/// here, on the terminal path, because that is where the claim turns into an
/// identity in front of an application — the relay path never sees the
/// decision it was previously (and only) making.
///
/// The single origin proof the delivery plane has is transport-level: the OVL1
/// session that handed us this frame is authenticated, so a claimed sender
/// equal to that session's peer id is the peer speaking for itself. Everything
/// else is a claim:
///
/// * a frame that reached us through one or more relays — the last hop can
///   write any `sender_node_id` it likes into the envelope;
/// * a meta-E2E envelope — anonymous BY DESIGN. Its inner sender is encrypted
///   but not authenticated (ML-KEM seals to our published EK: confidentiality,
///   never origin), so anyone who knows that EK can name anyone. This path
///   must keep working; it must simply never be mistaken for an authenticated
///   one.
///
/// Deliberately takes NO `relay_hops`. That field is an ordinary u8 written by
/// whoever sent the frame — the previous gate ran only `if relay_hops == 0`,
/// so an attacker skipped the whole check by stamping `relay_hops = 1`. The
/// decision here rests on the authenticated peer id of the session the frame
/// arrived on, which the attacker cannot choose.
pub(crate) fn terminal_sender_provenance(
    claimed_sender: &[u8; 32],
    peer_id: NodeId,
    anonymous: bool,
) -> SenderProvenance {
    if anonymous {
        return SenderProvenance::Claimed;
    }
    if claimed_sender == peer_id.as_bytes() {
        SenderProvenance::SessionPeer
    } else {
        SenderProvenance::Claimed
    }
}

/// One decrypted terminal payload, plus the two things the caller has to know
/// about it that the bytes alone do not say.
pub(crate) struct DecryptedForward {
    /// The application payload.
    pub(crate) payload: Vec<u8>,
    /// Per-message DELIVERED-ACK MAC key; all-zero when the path has none.
    pub(crate) ack_key: [u8; 32],
    /// Whether the payload proved who sent it.
    ///
    /// True for exactly one branch — the ratchet. Everything else establishes
    /// confidentiality and stops there: an ML-KEM envelope seals to our
    /// published key, so anyone who read that key can produce one naming
    /// anyone.
    pub(crate) sender_proven: bool,
    pub(crate) sender_device_id: Option<[u8; 32]>,
    /// Who the application is told the payload is from, when that is not the
    /// envelope's sender: the IDENTITY a relayed device's ratchet frame was
    /// sealed under. The envelope keeps the device, which is where
    /// acknowledgements and routes have to go.
    pub(crate) app_sender: Option<[u8; 32]>,
}

enum TerminalAdmission {
    Complete,
    RetryWhenReady,
}

impl DecryptedForward {
    /// A payload whose sender is a claim as far as the ciphertext is concerned.
    /// The caller may still know something about it from the transport.
    fn unproven(payload: Vec<u8>, ack_key: [u8; 32]) -> Self {
        Self {
            payload,
            ack_key,
            sender_proven: false,
            sender_device_id: None,
            app_sender: None,
        }
    }
}

/// Encode the Forward trailer shared by direct-sovereign, route-cache and
/// gateway forwarding. Keeping the optional delivery-attempt and traffic-
/// class extensions here preserves retries while removing sender-selected
/// priority before another relay (including a legacy relay) sees the frame.
fn forward_suffix(payload: &ForwardPayload, relay_hops_out: u8) -> Vec<u8> {
    let mut suffix = Vec::with_capacity(
        9 + usize::from(payload.delivery_attempt.is_some()) * 2
            + usize::from(payload.traffic_class.is_some()) * 2,
    );
    suffix.extend_from_slice(&payload.envelope.trace_id.to_be_bytes());
    suffix.push(relay_hops_out);
    if let Some(attempt) = payload.delivery_attempt {
        suffix.push(veil_proto::delivery::FORWARD_DELIVERY_ATTEMPT_MARKER);
        suffix.push(attempt);
    }
    if matches!(
        payload.traffic_class,
        Some(veil_proto::priority::REALTIME | veil_proto::priority::INTERACTIVE)
    ) {
        suffix.push(veil_proto::delivery::FORWARD_TRAFFIC_CLASS_MARKER);
        suffix.push(veil_proto::priority::INTERACTIVE);
    }
    suffix
}

/// Per-candidate routing attributes captured once at relay-forward
/// time so the scoring loop doesn't re-acquire `rtt_table` / `peer_
/// vivaldi` locks for every candidate.  Stored parallel to the
/// `candidates: Vec<[u8; 32]>` array (`hop_attrs[i]` describes
/// `candidates[i]`).
///
/// Lifted from a local-scope struct inside `relay_forward` so helper
/// methods (`gather_relay_candidates`, future scoring extraction) can
/// take and return it without inheriting the function's local type.
/// Tuple returned by [`FrameDispatcher::gather_relay_candidates`]:
/// `(candidates, hop_attrs, hops_with_scores)` — three parallel vectors
/// indexed by relay-hop position.
pub type RelayCandidates = (Vec<[u8; 32]>, Vec<HopAttrs>, Vec<([u8; 32], u32)>);

#[derive(Copy, Clone)]
pub struct HopAttrs {
    /// Hop-count from the route_cache entry (1 = direct peer, 2+ = relay chain).
    pub hop_count: u8,
    /// EWMA-smoothed round-trip time in ms; `u32::MAX` if no probe data.
    pub rtt_ms: u32,
    /// Congestion byte (0-255) reported by the peer in keepalive frames.
    pub congestion: u8,
    /// RTT-probe confidence (0.0 - 1.0).  Stale probes decay to 0 and
    /// fall back to Vivaldi distance.
    pub confidence: f64,
    /// Battery percentage (0 = AC / unknown / not reported).
    pub battery: u8,
    /// MAD-based jitter (ms).  High jitter penalises real-time traffic.
    pub jitter_ms: f64,
    /// `BandwidthClass` discriminant.  Narrow class penalises BULK traffic.
    pub bandwidth_class: u8,
    /// Relay success EMA (0.0 - 1.0).  Used to penalise unreliable relays
    /// once `relay_attempts >= relay_reputation_min_attempts`.
    pub relay_success_ema: f32,
    /// Cumulative relay attempt count (gates reputation penalty).
    pub relay_attempts: u32,
}

impl FrameDispatcher {
    fn forward_ack(
        &self,
        payload: &ForwardPayload,
        peer: NodeId,
        carrier: Option<&veil_anonymity::circuit_carrier::Carrier>,
    ) -> Option<ForwardAck> {
        if self.relay_delivery_acks.is_some() && carrier.is_none() {
            ForwardAck::from_forward(payload, *peer.as_bytes())
        } else {
            None
        }
    }

    fn send_forward_on_ingress(
        &self,
        registry: &veil_session::SessionTxRegistry,
        peer: &NodeIdBytes,
        priority: u8,
        mut frame: Vec<u8>,
        ingress: ForwardIngress<'_>,
        ack: Option<ForwardAck>,
    ) -> Result<(), veil_session::SendToError> {
        let ForwardIngress { carrier, deadline } = ingress;
        if let Some(deadline) = deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.as_millis() == 0
                || !ForwardPayload::set_forward_lifetime(&mut frame, remaining)
            {
                return Err(veil_session::SendToError::Full);
            }
        }
        if let Some(carrier) = carrier {
            return registry.send_to_on_carrier_result(peer, frame, carrier.clone());
        }
        if let (Some(routes), Some(ack)) = (&self.relay_delivery_acks, ack)
            && &ack.previous != peer
        {
            // A fast receipt cannot race ahead of recording successful admission.
            // Both directions lock the TX registry before the receipt routes.
            let mut routes = lock!(routes);
            registry.send_to_result(peer, priority, frame)?;
            if let Some(mac) = routes.record_admission(*peer, ack) {
                let status = DeliveryStatusPayload {
                    content_id: ack.content_id,
                    status: delivery_status::RELAYED_DELIVERED,
                    mac,
                };
                routes.return_ack(
                    ack.content_id,
                    *peer,
                    mac,
                    veil_util::unix_secs_now_u64(),
                    |route| self.enqueue_relay_delivery_ack(registry, route, &status),
                );
            }
            return Ok(());
        }
        registry.send_to_result(peer, priority, frame)
    }

    fn is_local_delivery_recipient(&self, recipient: &veil_proto::recipient::Recipient) -> bool {
        use veil_proto::recipient::InstanceTag;
        let sovereign = self.local_recipient.as_ref().and_then(|current| current());
        if recipient.node_id != self.local_node_id
            && sovereign.as_ref().map(|r| r.node_id) != Some(recipient.node_id)
        {
            return false;
        }
        match recipient.instance_tag {
            InstanceTag::Any | InstanceTag::All => true,
            InstanceTag::Specific(instance) => {
                sovereign.is_some_and(|r| r.instance_tag == InstanceTag::Specific(instance))
            }
        }
    }

    /// resolve a sovereign [`Recipient`](veil_proto::recipient::Recipient)
    /// (`node_id` + `InstanceTag`) into the transport-level
    /// peer_ids the dispatcher should forward to, via the wired
    /// `SessionRegistry`.
    ///
    /// Return-value semantics:
    /// `None` — no `SessionRegistry` is wired (test dispatcher or
    /// pre-462 build). Caller falls back to legacy `node_id`
    /// routing via the `route_cache`.
    /// `Some(vec![])` — `SessionRegistry` is wired but reports no
    /// live session for this `node_id` + `InstanceTag`
    /// combination. Caller falls back to `route_cache` / mailbox.
    /// `Some(vec![peer_id...])` — live sessions exist; the
    /// dispatcher fans out to each `peer_id` via the existing
    /// `session_tx_registry` send paths.
    ///
    /// Currently exercised only by unit tests; the `relay_forward`
    /// integration that calls this at frame-forward time is the
    /// remaining runtime plumbing step.
    pub fn resolve_sovereign_delivery_targets(
        &self,
        recipient: &veil_proto::recipient::Recipient,
    ) -> Option<Vec<[u8; 32]>> {
        let reg = self.session_registry.as_ref()?;
        Some(lock!(reg).resolve_recipient(recipient))
    }

    /// attempt to forward `payload` directly over a live
    /// sovereign session, bypassing `route_cache` scoring. Called
    /// from `relay_forward` before the legacy multi-hop path.
    ///
    /// Returns `true` iff the envelope was successfully handed off to
    /// at least one live sovereign session (after split-horizon +
    /// self-loop filtering). Returns `false` on:
    /// No `session_registry` wired (test dispatcher / legacy build).
    /// No `session_tx_registry` wired (no outbound send path).
    /// `resolve_recipient` returned empty (identity offline, legacy
    /// peer, or recipient not sovereign).
    /// All resolved peers were filtered out (sent to us by
    /// ourselves or by the sender — split-horizon).
    /// Every attempted `send_to` failed (session queue full).
    ///
    /// In any `false` case the caller (`relay_forward`) falls through
    /// to the scored `route_cache` relay path unchanged — so this
    /// helper is purely additive. It never changes the outcome of
    /// a frame that the legacy path would have handled; it only
    /// shortens delivery when a direct authenticated session exists.
    #[cfg(test)]
    fn try_sovereign_direct_forward(
        &self,
        payload: &ForwardPayload,
        sender_peer_id: NodeId,
        traffic_class: u8,
        relay_hops_out: u8,
    ) -> bool {
        self.try_sovereign_direct_forward_with_carrier(
            payload,
            sender_peer_id,
            traffic_class,
            relay_hops_out,
            ForwardIngress::default(),
            false,
        )
    }

    fn try_sovereign_direct_forward_with_carrier(
        &self,
        payload: &ForwardPayload,
        sender_peer_id: NodeId,
        traffic_class: u8,
        relay_hops_out: u8,
        ingress: ForwardIngress<'_>,
        private_ordered: bool,
    ) -> bool {
        let Some(targets) = self.resolve_sovereign_delivery_targets(&payload.envelope.recipient)
        else {
            return false;
        };
        if targets.is_empty() {
            return false;
        }
        let Some(reg) = &self.session_tx_registry else {
            return false;
        };

        // Build the forward body once — identical structure to
        // `relay_forward`'s `make_fwd_frame` closure (
        // single-allocation pattern). The only per-target difference
        // is the 32-byte `next_hop_node_id` prefix.
        let envelope_bytes = payload.envelope.encode();
        let suffix = forward_suffix(payload, relay_hops_out);
        let body_len = 32 + envelope_bytes.len() + suffix.len();
        let total_wire_len = veil_proto::header::HEADER_SIZE + body_len;

        let ack = self.forward_ack(payload, sender_peer_id, ingress.carrier);
        let reg_guard = rlock!(reg);
        for target in targets {
            // Split-horizon + self-loop filtering (mirrors the same
            // predicate relay_forward applies to route_cache hops).
            if &target == sender_peer_id.as_bytes() || target == self.local_node_id {
                continue;
            }

            let mut fwd_hdr =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            fwd_hdr.set_priority(veil_proto::priority::INTERACTIVE);
            fwd_hdr.body_len = body_len as u32;
            let mut frame = Vec::with_capacity(total_wire_len);
            frame.extend_from_slice(&encode_header(&fwd_hdr));
            frame.extend_from_slice(&target);
            frame.extend_from_slice(&envelope_bytes);
            frame.extend_from_slice(&suffix);

            if self
                .send_forward_on_ingress(&reg_guard, &target, traffic_class, frame, ingress, ack)
                .is_ok()
            {
                if private_ordered && reg_guard.relay_pressured(&target, true, None) == Some(true) {
                    self.send_route_pressure(
                        &reg_guard,
                        sender_peer_id.as_bytes(),
                        payload.envelope.recipient_node_id(),
                    );
                }
                return true;
            }
        }
        false
    }

    pub fn dispatch_delivery(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeId,
    ) -> DispatchResult {
        self.dispatch_delivery_with_carrier(header, body, peer_id, None)
    }

    pub(crate) fn dispatch_delivery_with_carrier(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeId,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        let msg = match DeliveryMsg::try_from(header.msg_type) {
            Ok(m) => m,
            Err(_) => {
                return DispatchResult::Violation(format!(
                    "unknown delivery msg_type {}",
                    header.msg_type
                ));
            }
        };

        match msg {
            DeliveryMsg::Forward => self.handle_delivery_forward(header, body, peer_id, carrier),
            DeliveryMsg::DeliveryStatus => {
                self.handle_delivery_status(body, peer_id, carrier.is_none())
            }
            DeliveryMsg::ChunkManifest => self.handle_chunk_manifest(body),
            DeliveryMsg::Chunk => self.handle_chunk(body, peer_id),
            DeliveryMsg::Transit => self.handle_transit(body, peer_id),

            // ── DHT-routed recursive relay ─────────────────────────
            DeliveryMsg::RecursiveRelay => self.handle_recursive_relay(body, peer_id),

            // ── Source-routed relay (audit batch 2026-05-23) ───────
            DeliveryMsg::RelayPath => self.handle_relay_path(body, peer_id),
        }
    }

    /// Handle a source-routed relay frame.  Either forward to the next
    /// node listed in `path` OR deliver the inner payload locally if
    /// we are the terminal hop.  Drops on:
    /// - malformed wire bytes,
    /// - `path[next_hop] != local_node_id` (mis-routed),
    /// - no session to the next-recipient (chain broken).
    ///
    /// The inner payload, at the terminal hop, is dispatched as a
    /// regular `AppDeliver` frame (sender-side wraps an `AppDeliverPayload`
    /// inside `inner`) so the existing app-registry routing path
    /// delivers to the bound endpoint.
    fn handle_relay_path(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        use veil_proto::app::AppSendPayload;
        use veil_proto::codec::encode_header;
        use veil_proto::delivery::RelayPathPayload;
        use veil_proto::family::FrameFamily;
        use veil_proto::header::{FrameHeader, priority};

        let mut payload = match RelayPathPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RelayPath: {e}")),
        };
        if payload
            .path
            .last()
            .is_some_and(|recipient| self.app_registry.is_peer_revoked(recipient))
        {
            return DispatchResult::NoResponse;
        }

        // Defence-in-depth: verify the recipient slot really points at us.
        let current = match payload.current_recipient() {
            Some(id) => *id,
            None => {
                return DispatchResult::Violation(
                    "RelayPath: next_hop out of range (decode-time guard failed)".into(),
                );
            }
        };
        if current != self.local_node_id {
            return DispatchResult::Violation(format!(
                "RelayPath: path[next_hop] != local_node_id (next_hop slot {:?} != self {:?})",
                &current[..4],
                &self.local_node_id[..4],
            ));
        }

        // Terminal hop: decode the inner as `AppSendPayload` and hand off
        // to the app registry just like an incoming `AppSend` from a direct
        // session.  `src_node_id` becomes the last-hop peer (best effort;
        // proper originator preservation needs a wire-format extension
        // that carries the originator separately).
        if payload.is_terminal() {
            match AppSendPayload::decode(&payload.inner) {
                Ok(send) => {
                    self.logger.info(
                        "relay_path.terminal",
                        format!(
                            "from={} hops={} endpoint_id={} data_len={}",
                            veil_util::hex_short(peer_id.as_bytes()),
                            payload.path.len(),
                            send.endpoint_id,
                            send.data.len(),
                        ),
                    );
                    // Terminal replay guard (M-1): RelayPath's AppSendPayload
                    // carries no content_id, so dedup on a hash of the inner
                    // (distinct 0xFD key-domain vs Forward/Transit/Recursive).
                    // A replayed source-routed frame is dropped; legitimate
                    // single delivery (incl. the 64-node chain) still passes.
                    let mut dedup_key: [u8; 32] = *blake3::hash(&payload.inner).as_bytes();
                    dedup_key[0] = 0xFD;
                    if lock!(self.forward_seen_set).check_and_insert(dedup_key) {
                        return DispatchResult::NoResponse;
                    }
                    // `src_node_id` here IS the authenticated last hop (see the
                    // note above — RelayPath carries no originator field), so
                    // the id handed to the app is exactly the session peer.
                    self.app_registry.route_ipc_deliver(
                        *peer_id.as_bytes(),
                        SenderProvenance::SessionPeer,
                        send.src_app_id,
                        send.app_id,
                        send.endpoint_id,
                        send.data,
                    );
                    return DispatchResult::NoResponse;
                }
                Err(e) => {
                    return DispatchResult::Violation(format!(
                        "RelayPath terminal: inner is not a valid AppSend: {e}"
                    ));
                }
            }
        }

        // Forward to the next node in the path.  Increment next_hop, re-encode,
        // send through whatever session exists to next_recipient.  If no
        // session — drop (the sender's path is broken; no point flooding).
        let next_id = match payload.next_recipient() {
            Some(id) => *id,
            None => {
                return DispatchResult::Violation(
                    "RelayPath: terminal-check + next_recipient disagree".into(),
                );
            }
        };
        let new_hop_index = payload.next_hop.saturating_add(1);
        let total_hops = payload.path.len();
        payload.next_hop = new_hop_index;
        let body_out = payload.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::RelayPath as u16);
        hdr.body_len = body_out.len() as u32;
        hdr.set_priority(priority::INTERACTIVE);
        let mut frame = encode_header(&hdr).to_vec();
        frame.extend_from_slice(&body_out);

        let sent = match &self.session_tx_registry {
            Some(reg) => veil_util::rlock!(reg).send_to(&next_id, priority::INTERACTIVE, frame),
            None => false,
        };
        if sent {
            self.logger.info(
                "relay_path.forward",
                format!(
                    "from={} next={} hop={}/{}",
                    veil_util::hex_short(peer_id.as_bytes()),
                    veil_util::hex_short(&next_id),
                    new_hop_index,
                    total_hops,
                ),
            );
        } else {
            self.logger.warn(
                "relay_path.chain_broken",
                format!(
                    "from={} next={} hop={}/{} (no session to next hop)",
                    veil_util::hex_short(peer_id.as_bytes()),
                    veil_util::hex_short(&next_id),
                    new_hop_index,
                    total_hops,
                ),
            );
            // Chain broken at this hop.  We have no way to signal the
            // sender (RelayPath is unidirectional by design).
            if let Some(m) = &self.metrics {
                m.inc_route_miss();
            }
        }
        DispatchResult::NoResponse
    }

    // ── Relay-forward path ───────────────────────────────────────────────────

    /// Relay a `DELIVERY_FORWARD` frame that is **not** addressed to this node.
    ///
    /// Performs TTL expiry check, content_id dedup, RTT-sorted next-hop
    /// selection, and mailbox fallback — in that order.
    /// gate a FORWARD frame against all pre-routing invariants.
    ///
    /// Extracted from `relay_forward`. Runs (in order): congestion
    /// backpressure, a self-declared-hop-0 sanity check (defence-in-depth
    /// only — see the note at that block; the load-bearing sender gate is
    /// [`terminal_sender_provenance`] on the terminal path), hop-limit,
    /// Bounded hops and content-id dedup after lifetime admission.
    ///
    /// Returns `Ok(relay_hops_out)` — the incremented hop counter the
    /// caller should stamp on its outgoing frame — or `Err(result)` with
    /// the exact `DispatchResult` variant to return to the dispatch
    /// loop (Violation / RateLimited / NoResponse).
    #[allow(clippy::result_large_err)]
    fn check_relay_preconditions(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        lossy_retry: bool,
        deadline: &mut Option<std::time::Instant>,
    ) -> std::result::Result<(u8, bool), DispatchResult> {
        // backpressure — drop FORWARD when local congestion exceeds threshold.
        // score_u8 > 200 ≈ 78% load → reject transit traffic to protect local node.
        if let Some(ref cm) = self.congestion_monitor
            && cm.score_u8() > 200
        {
            log::warn!(
                "LIMIT rate_limited(congestion_shed): relay load {}/255 (>200 ≈ 78%) \
                 — dropping FORWARD from peer {}",
                cm.score_u8(),
                veil_util::hex_short(peer_id.as_bytes()),
            );
            if let Some(m) = &self.metrics {
                m.inc_rate_limit_drops();
            }
            return Err(DispatchResult::RateLimited);
        }

        // Sanity check on a SELF-DECLARED hop counter, and nothing more.
        //
        // `relay_hops` is an ordinary wire byte the sender writes; a peer that
        // wants to skip this block simply stamps `relay_hops = 1`. So this
        // catches only a careless liar, and it is NOT what protects the
        // recipient — that is `terminal_sender_provenance`, on the terminal
        // path, where the claim actually turns into an identity (X/V-01). Kept
        // as cheap defence-in-depth: an origin may name its transport device
        // or the identity proved by that device's current session handshake.
        // Ratchet sealing binds the latter into its authenticated data. A
        // contact row, DHT claim or another device's proof grants no authority
        // here; without a verified session binding only the device is allowed.
        let is_meta_e2e = payload.envelope.payload.first() == Some(&veil_proto::META_E2E_MARKER);
        if payload.relay_hops == 0 {
            if is_meta_e2e {
                // Meta-E2E: outer sender must be zeroed — the real identity is
                // inside the ciphertext. A non-zero sender_node_id here is a
                // spoofing attempt to bypass sender verification.
                if payload.envelope.sender_node_id != [0u8; 32] {
                    return Err(DispatchResult::Violation(format!(
                        "DELIVERY_FORWARD: meta-E2E at hop=0 with non-zero sender_node_id {} from peer {}",
                        veil_util::hex_short(&payload.envelope.sender_node_id),
                        veil_util::hex_short(peer_id.as_bytes()),
                    )));
                }
            } else if &payload.envelope.sender_node_id != peer_id.as_bytes()
                && payload.envelope.sender_node_id
                    != crate::app::sovereign_sender_of(self.session_registry.as_deref(), &peer_id)
            {
                return Err(DispatchResult::Violation(format!(
                    "DELIVERY_FORWARD: sender_node_id {} does not match authenticated peer {} (relay_hops=0)",
                    veil_util::hex_short(&payload.envelope.sender_node_id),
                    veil_util::hex_short(peer_id.as_bytes()),
                )));
            }
        }

        // hop-limit check — drop frames that have already traversed
        // MAX_RELAY_HOPS relay nodes (terminates multi-node routing loops
        // that slip past content_id dedup or split-horizon).
        if payload.relay_hops >= veil_proto::budget::MAX_RELAY_HOPS {
            return Err(DispatchResult::Violation(format!(
                "DELIVERY_FORWARD: relay_hops {} >= MAX_RELAY_HOPS ({})",
                payload.relay_hops,
                veil_proto::budget::MAX_RELAY_HOPS,
            )));
        }
        let relay_hops_out = payload.relay_hops.saturating_add(1);

        // Forward dedup. Legacy frames get one relay pass per terminal
        // content_id. New acknowledged frames carry a bounded delivery-attempt
        // ordinal, so a downstream loss can traverse the same first relay on
        // attempts 2/3 without weakening loop suppression inside one attempt.
        // The domain-separated attempt keys live in the floodable relay cache;
        // terminal replay safety remains keyed on the original content_id.
        {
            let content_id = payload.envelope.content_id;
            if content_id == [0u8; 32] {
                return Err(DispatchResult::Violation(
                    "DELIVERY_FORWARD: zero content_id not allowed on relay path".to_owned(),
                ));
            }
            let duplicate = if let Some(attempt) = payload.delivery_attempt {
                if !payload.envelope.require_ack
                    || attempt == 0
                    || u32::from(attempt) > veil_proto::budget::MAX_DELIVERY_ATTEMPTS
                {
                    return Err(DispatchResult::Violation(
                        "DELIVERY_FORWARD: invalid delivery_attempt".to_owned(),
                    ));
                }
                // Reserve the legacy key too. Its duplicate result is ignored
                // for numbered attempts, but a relay cannot strip the extension
                // later and gain an additional unnumbered forwarding pass.
                let _ = lock!(self.forward_seen_content).check_and_insert(content_id);
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"veil/forward-delivery-attempt/v1");
                hasher.update(&content_id);
                hasher.update(&[attempt]);
                lock!(self.forward_seen_set).check_and_insert(*hasher.finalize().as_bytes())
            } else {
                lock!(self.forward_seen_content).check_and_insert(content_id)
            };
            if duplicate {
                if lossy_retry
                    && let Some(permit) = lock!(self.lossy_forward_retries).0.get_mut(&content_id)
                    && let Some(previous) = permit
                    && &previous.ingress != peer_id.as_bytes()
                    && previous.envelope_hash == blake3::hash(&payload.envelope.encode())
                {
                    if let Some(first) = previous.deadline {
                        *deadline = Some(deadline.map_or(first, |until| until.min(first)));
                    }
                    // Consume before attempting admission. A second refusal
                    // cannot reopen the retry, even from a different neighbor.
                    *permit = None;
                    return Ok((relay_hops_out, false));
                }
                return Err(DispatchResult::NoResponse);
            }
        }

        Ok((relay_hops_out, lossy_retry))
    }

    /// Collect and rank relay-hop candidates for `dst`, excluding `peer_id`
    /// (split-horizon) and `local_node_id` (self-loop guard), and filtering out
    /// peers that did not advertise `CAN_RELAY`.
    ///
    /// Returns three parallel vectors:
    /// - `candidates[i]` — hop `node_id`
    /// - `hop_attrs[i]` — routing attributes captured from RTT table
    /// - `hops_with_scores` — `(hop, score)` pairs from route_cache (used
    ///   downstream for ECMP flow-pinning hash input)
    ///
    /// All read locks are acquired and released inside the helper; no guards
    /// are held across the return.
    pub fn gather_relay_candidates(&self, dst: NodeIdBytes, peer_id: NodeId) -> RelayCandidates {
        // Acquire route_cache (Mutex), collect candidates with scores + hop counts.
        // Split-horizon: drop the sending peer and self.
        let mut raw: Vec<([u8; 32], u32, u8)> = rlock!(self.route_cache)
            .lookup_all_with_scores_and_hops(&dst)
            .into_iter()
            .filter(|(h, _, _)| h != peer_id.as_bytes() && *h != self.local_node_id)
            .collect();
        // Apply CAN_RELAY cap-flag filter under a separate RwLock read guard.
        // Peers with no entry (unknown caps) are allowed through conservatively.
        {
            let cap = self
                .crypto
                .peer_cap_flags
                .read()
                .unwrap_or_else(|p| p.into_inner());
            raw.retain(|(h, _, _)| {
                cap.get(h)
                    .map(|f| f & veil_proto::session::cap_flags::CAN_RELAY != 0)
                    .unwrap_or(true)
            });
        }
        let hops_with_scores: Vec<([u8; 32], u32)> = raw.iter().map(|(h, s, _)| (*h, *s)).collect();
        // Parallel vec: hop_count for each candidate (same order as raw).
        let raw_hop_counts: Vec<u8> = raw.iter().map(|(_, _, c)| *c).collect();
        let candidates: Vec<[u8; 32]> = raw.into_iter().map(|(h, _, _)| h).collect();
        if !candidates.is_empty()
            && let Some(m) = &self.metrics
        {
            m.inc_route_cache_hits();
        }
        // Per-hop routing attributes — one Vec instead of 5 HashMaps.
        // Index-based lookup avoids HashMap overhead for the typical
        // 1-5 candidate case. rtt_lock is acquired and released here so
        // the caller can then take peer_vivaldi without lock-order risk.
        let hop_attrs: Vec<HopAttrs> = {
            let rtt_lock = self.control_plane.rtt_table();
            let rtt = lock!(rtt_lock);
            // Use rtt_smoothed (EWMA-filtered) for routing decisions;
            // raw rtt_ms is retained in RttProbe for diagnostics.
            // Confidence decays linearly as the probe ages — fresh probes
            // get weight 1.0; stale probes get 0.0 (treated as unknown).
            candidates
                .iter()
                .enumerate()
                .map(|(i, hop)| {
                    let (
                        rtt_ms,
                        congestion,
                        confidence,
                        battery,
                        jitter_ms,
                        bandwidth_class,
                        relay_success_ema,
                        relay_attempts,
                    ) = rtt
                        .get_with_confidence(hop)
                        .map(|(p, conf)| {
                            (
                                p.rtt_smoothed,
                                p.congestion,
                                conf,
                                p.battery_level,
                                p.jitter_ms(),
                                p.bandwidth_class,
                                p.relay_success_ema,
                                p.relay_attempts,
                            )
                        })
                        .unwrap_or((u32::MAX, 0, 0.0, 0, 0.0, 0, 1.0, 0));
                    HopAttrs {
                        hop_count: raw_hop_counts[i],
                        rtt_ms,
                        congestion,
                        confidence,
                        battery,
                        jitter_ms,
                        bandwidth_class,
                        relay_success_ema,
                        relay_attempts,
                    }
                })
                .collect()
        }; // rtt_lock released here — before peer_vivaldi is acquired

        (candidates, hop_attrs, hops_with_scores)
    }

    /// Apply ECMP flow-pinning: identify the equal-cost group inside
    /// `candidates` (using raw cache scores from `hops_with_scores` and the
    /// dispatcher's `ecmp_score_band`), order it so the per-flow pinned hop is
    /// first, the rest of the group follows, and worse-cost candidates trail.
    /// Returns the group size; `0` means no pinning (no scores or singleton).
    ///
    /// Does **not** assume any incoming order: the ECMP members are gathered by
    /// identity and ordered DETERMINISTICALLY (by node_id) before the per-flow
    /// hash picks one, so the same `(sender, dst)` flow pins the same hop every
    /// time regardless of the upstream weighted-random shuffle — that is the
    /// point of flow-pinning (no per-frame path flapping / reordering). Worse-
    /// cost candidates keep their incoming (shuffled) order as fallback.
    ///
    /// `candidates` and `hop_attrs` are permuted **together** so callers that
    /// index them in parallel (e.g. RTT metrics on the chosen hop) stay
    /// consistent.
    pub fn apply_ecmp_pinning(
        &self,
        candidates: &mut [[u8; 32]],
        hop_attrs: &mut [HopAttrs],
        hops_with_scores: &[([u8; 32], u32)],
        sender_node_id: NodeIdBytes,
        dst: NodeIdBytes,
    ) -> usize {
        if hops_with_scores.is_empty() {
            return 0;
        }
        let best_score = hops_with_scores
            .iter()
            .map(|(_, s)| *s)
            .min()
            .unwrap_or(u32::MAX);
        let threshold = best_score as f64 * (1.0 + self.ecmp_score_band);
        let ecmp_set: std::collections::HashSet<[u8; 32]> = hops_with_scores
            .iter()
            .filter(|(_, s)| *s as f64 <= threshold)
            .map(|(h, _)| *h)
            .collect();

        // ECMP-member candidate indices, ordered DETERMINISTICALLY by node_id
        // (independent of the per-frame weighted shuffle) so flow-pinning is
        // stable across frames.
        let mut member_idx: Vec<usize> = (0..candidates.len())
            .filter(|&i| ecmp_set.contains(&candidates[i]))
            .collect();
        let group_len = member_idx.len();
        if group_len < 2 {
            return 0;
        }
        member_idx.sort_unstable_by(|&a, &b| candidates[a].cmp(&candidates[b]));

        // Flow-pinning hash: XOR sender and destination node-ids, mix with
        // FNV-1a → a stable per-flow index into the deterministic group order.
        let mut xored = [0u8; 32];
        for i in 0..32 {
            xored[i] = sender_node_id[i] ^ dst[i];
        }
        const FNV_OFFSET: u64 = 14695981039346656037;
        const FNV_PRIME: u64 = 1099511628211;
        let hash = xored.iter().fold(FNV_OFFSET, |acc, &b| {
            acc.wrapping_mul(FNV_PRIME) ^ (b as u64)
        });
        let pin_idx = (hash as usize) % group_len;
        member_idx.rotate_left(pin_idx);

        // Final order: pinned ECMP group first (deterministic), then the
        // remaining worse-cost candidates in their incoming order. Permute both
        // parallel arrays the same way.
        let order: Vec<usize> = member_idx
            .iter()
            .copied()
            .chain((0..candidates.len()).filter(|&i| !ecmp_set.contains(&candidates[i])))
            .collect();
        let new_candidates: Vec<[u8; 32]> = order.iter().map(|&i| candidates[i]).collect();
        let new_attrs: Vec<HopAttrs> = order.iter().map(|&i| hop_attrs[i]).collect();
        candidates.copy_from_slice(&new_candidates);
        hop_attrs.copy_from_slice(&new_attrs);
        group_len
    }

    /// Score candidates via the weighted-random Efraimidis-Spirakis
    /// reservoir-sampling shuffle so multiple senders don't synchronise on
    /// the same "best" hop under load.
    ///
    /// `effective_score = (rtt_ms + 1 + jitter_penalty) × (1 + 2×cong/255)
    ///                    × (1 + 0.1×hop_count) × (1 + battery_penalty)
    ///                    × (1 + bw_penalty) × relay_reputation_penalty`
    /// `weight = confidence / effective_score`
    ///
    /// Stale probes (confidence → 0) sort last; otherwise candidates are
    /// permuted with probability proportional to their weight.  The mutation
    /// is in-place — `candidates` and `hop_attrs` are reshuffled together
    /// preserving their parallel indexing.
    pub fn score_and_shuffle_candidates(
        &self,
        candidates: &mut Vec<[u8; 32]>,
        hop_attrs: &mut Vec<HopAttrs>,
        traffic_class: u8,
    ) {
        let local_viv = self.local_vivaldi.as_ref().map(|v| lock!(v).clone());
        let peer_viv = rlock!(self.peer_vivaldi);

        // Capture config snapshots so the inner closures don't borrow `self`.
        let bat_thresh_low = self.battery_threshold_low;
        let bat_thresh_medium = self.battery_threshold_medium;
        let bat_penalty_low = self.battery_penalty_low;
        let bat_penalty_medium = self.battery_penalty_medium;
        let jitter_weight_base = self.jitter_penalty_weight;
        let jitter_thresh = self.jitter_threshold_ms as f64;
        let narrow_bw_penalty = self.narrow_bandwidth_bulk_penalty;
        let is_realtime = traffic_class == veil_proto::header::TrafficClass::RealTime as u8;
        let is_bulk_or_bg = traffic_class == veil_proto::header::TrafficClass::Bulk as u8
            || traffic_class == veil_proto::header::TrafficClass::Background as u8;
        let narrow_class = veil_routing::probe::BandwidthClass::Narrow as u8;
        let relay_rep_min_attempts = self.relay_reputation_min_attempts;
        let relay_rep_threshold = self.relay_reputation_threshold;
        let relay_rep_penalty = self.relay_reputation_penalty;

        let effective_score = |i: usize, hop_attrs: &[HopAttrs], candidates: &[[u8; 32]]| -> f64 {
            let a = &hop_attrs[i];
            let hop = &candidates[i];
            let rtt = if a.rtt_ms != u32::MAX {
                a.rtt_ms as f64
            } else if let (Some(lv), Some((rv, _))) = (&local_viv, peer_viv.get(hop)) {
                lv.distance_estimate(rv)
            } else {
                u32::MAX as f64
            };
            let cong_norm = a.congestion as f64 / 255.0;
            let hops = a.hop_count as f64;
            let bat_penalty = if a.battery == 0 {
                0.0 // AC power or unknown — no penalty
            } else if a.battery <= bat_thresh_low {
                bat_penalty_low
            } else if a.battery <= bat_thresh_medium {
                bat_penalty_medium
            } else {
                0.0
            };
            let jitter_weight = if is_realtime {
                jitter_weight_base * 2.0
            } else {
                jitter_weight_base
            };
            let jitter_penalty = jitter_weight * (a.jitter_ms - jitter_thresh).max(0.0);
            let bw_penalty = if is_bulk_or_bg && a.bandwidth_class == narrow_class {
                narrow_bw_penalty
            } else {
                0.0
            };
            let rep_penalty = if a.relay_attempts >= relay_rep_min_attempts
                && a.relay_success_ema < relay_rep_threshold
            {
                relay_rep_penalty
            } else {
                1.0
            };
            (rtt + 1.0 + jitter_penalty)
                * (1.0 + 2.0 * cong_norm)
                * (1.0 + 0.1 * hops)
                * (1.0 + bat_penalty)
                * (1.0 + bw_penalty)
                * rep_penalty
        };

        if candidates.len() > 1 {
            // Efraimidis-Spirakis weighted reservoir sample: each candidate
            // gets key k = u^(1/w), sort descending → bias to high-weight
            // entries without deterministically picking the best one.
            use rand_core::{OsRng, RngCore};
            let mut keyed: Vec<(f64, usize)> = (0..candidates.len())
                .map(|i| {
                    let conf = hop_attrs[i].confidence;
                    let weight = if conf <= 0.0 {
                        0.0
                    } else {
                        conf / effective_score(i, hop_attrs, candidates)
                    };
                    let key = if weight <= 0.0 {
                        0.0 // stale / unknown → always sort last
                    } else {
                        let u = (OsRng.next_u64() as f64 + 1.0) / (u64::MAX as f64 + 1.0);
                        u.powf(1.0 / weight)
                    };
                    (key, i)
                })
                .collect();
            keyed.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            *hop_attrs = keyed.iter().map(|(_, src)| hop_attrs[*src]).collect();
            *candidates = keyed.iter().map(|(_, src)| candidates[*src]).collect();
        }
        // Single candidate: nothing to shuffle.
    }

    /// Gateway fallback: route a forward through an internet-capable gateway
    /// peer when the direct/route_cache path failed. Returns `true` if the
    /// frame was successfully queued on a gateway session.
    ///
    /// Selection precedence (matches the inline policy that used to live in
    /// `relay_forward`):
    ///   1. `prefer_internet_gateway` → always pick best internet GW.
    ///   2. `exit_diversification` → weighted-random over top-K.
    ///   3. default → deterministic best.
    ///
    /// split-horizon: drops the gateway candidate if it equals the recipient
    /// (`fwd_dst`) or the upstream peer (`peer_id`).
    pub fn try_forward_via_gateway(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        fwd_dst: NodeIdBytes,
        relay_hops_out: u8,
        traffic_class: u8,
    ) -> bool {
        self.try_forward_via_gateway_with_carrier(
            payload,
            peer_id,
            fwd_dst,
            relay_hops_out,
            traffic_class,
            ForwardIngress::default(),
        )
    }

    fn try_forward_via_gateway_with_carrier(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        fwd_dst: NodeIdBytes,
        relay_hops_out: u8,
        traffic_class: u8,
        ingress: ForwardIngress<'_>,
    ) -> bool {
        let (Some(gl), Some(reg)) = (&self.gateway_list, &self.session_tx_registry) else {
            return false;
        };
        let gw_node_id: Option<[u8; 32]> = {
            let active: std::collections::HashSet<[u8; 32]> = {
                let r = rlock!(reg);
                r.active_node_ids()
            };
            let gl_guard = lock!(gl);
            if self.prefer_internet_gateway {
                gl_guard
                    .preferred_internet_gateway(&active)
                    .map(|e| e.node_id)
            } else if self.exit_diversification {
                let rand_u64 = rand_seed_for_pick(payload.envelope.trace_id);
                gl_guard
                    .pick_weighted(&active, self.exit_diversification_top_k as usize, rand_u64)
                    .map(|e| e.node_id)
            } else {
                gl_guard.preferred(&active).map(|e| e.node_id)
            }
        };
        let Some(gw) = gw_node_id else {
            return false;
        };
        if gw == fwd_dst || &gw == peer_id.as_bytes() {
            return false;
        }
        let envelope_bytes = payload.envelope.encode();
        let gw_suffix = forward_suffix(payload, relay_hops_out);
        let body_len = 32 + envelope_bytes.len() + gw_suffix.len();
        let mut fwd_hdr = veil_proto::header::FrameHeader::new(
            veil_proto::family::FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );
        fwd_hdr.set_priority(veil_proto::priority::INTERACTIVE);
        fwd_hdr.body_len = body_len as u32;
        let mut frame = Vec::with_capacity(veil_proto::header::HEADER_SIZE + body_len);
        frame.extend_from_slice(&veil_proto::codec::encode_header(&fwd_hdr));
        frame.extend_from_slice(&gw);
        frame.extend_from_slice(&envelope_bytes);
        frame.extend_from_slice(&gw_suffix);
        let ack = self.forward_ack(payload, peer_id, ingress.carrier);
        self.send_forward_on_ingress(&rlock!(reg), &gw, traffic_class, frame, ingress, ack)
            .is_ok()
    }

    /// DHT recursive-relay fallback: when neither route_cache nor a gateway
    /// can reach the recipient, find the DHT-closest nodes to `fwd_dst` and
    /// Wrap the forward in a `RecursiveRelayPayload` and try the live
    /// candidates in distance order. Returns `true` on local queue admission.
    pub fn try_recursive_relay_via_dht(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        fwd_dst: NodeIdBytes,
    ) -> bool {
        self.try_recursive_relay_with_ingress(payload, peer_id, fwd_dst, None, None)
    }

    pub(crate) fn try_recursive_relay_with_ingress(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        fwd_dst: NodeIdBytes,
        ingress_registration: Option<u64>,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        let Some(reg) = &self.session_tx_registry else {
            return false;
        };
        let live_peers = rlock!(reg).active_node_ids();
        let closest = self.dht.find_closest_nodes_matching(&fwd_dst, 3, |next| {
            next != peer_id.as_bytes() && *next != self.local_node_id && live_peers.contains(next)
        });
        let reg_guard = rlock!(reg);
        if let Some(registration) = ingress_registration
            && reg_guard.live_registration(peer_id.as_bytes()) != Some(registration)
        {
            return false;
        }
        let mut frame = None;
        for next in &closest {
            if !reg_guard.has_session(next) {
                continue;
            }
            let frame = frame.get_or_insert_with(|| {
                let qid = self
                    .announce_seq
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                encode_recursive_relay_frame(
                    &RecursiveRelayPayload {
                        dst_node_id: fwd_dst,
                        originator_pseudonym: RecursiveRelayPayload::make_pseudonym(
                            &self.local_node_id,
                            qid,
                        ),
                        query_id: qid,
                        hop_count: veil_proto::budget::MAX_RECURSIVE_RELAY_HOPS,
                        payload: payload.encode(),
                    },
                    deadline,
                )
            });
            let Some(frame) = frame else {
                return false;
            };
            if reg_guard.send_to_arc(
                next,
                veil_proto::header::priority::INTERACTIVE,
                frame.clone(),
            ) {
                if let Some(m) = &self.metrics {
                    m.inc_recursive_relay_initiated();
                }
                return true;
            }
            if let Some(m) = &self.metrics {
                m.inc_send_to_failed();
            }
        }
        false
    }

    /// Answer a relayed ratchet frame that did not open, back through the
    /// relay that brought it.
    ///
    /// The reply is a signed [`veil_proto::AuthAppDeliver`] to
    /// [`veil_proto::RATCHET_UNOPENABLE_APP_ID`]: a relay names nobody, so an
    /// unsigned reply would let anyone keep any pair re-keying. `via` is the
    /// session the frame came in on, which just carried traffic from the
    /// sender's side and is the likeliest way back; it forwards the reply
    /// like any other envelope. Best-effort: no signer, no identity or no
    /// session to `via` means no reply, the state before this existed.
    pub(crate) fn send_relayed_unopenable(&self, peer: [u8; 32], via: NodeId) {
        use veil_proto::ipc::RatchetDiagnosticStage as Stage;
        self.app_registry
            .note_ratchet_stage(Stage::FeedbackAttempted, 1);
        let signer = self
            .unopenable_signer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some(signer) = signer else {
            self.app_registry
                .note_ratchet_stage(Stage::FeedbackSignUnavailable, 1);
            return;
        };
        let Some(time) = self.receive_certificate_time(veil_identity::certificate_clock::now())
        else {
            self.app_registry
                .note_ratchet_stage(Stage::FeedbackSignUnavailable, 1);
            return;
        };
        let Some(auth) = signer(&peer, time.earliest_unix) else {
            self.app_registry
                .note_ratchet_stage(Stage::FeedbackSignUnavailable, 1);
            return;
        };
        self.send_recovery(
            peer,
            via,
            veil_proto::RATCHET_UNOPENABLE_APP_ID,
            auth.encode(),
            time.earliest_unix,
        );
    }

    fn send_recovery(
        &self,
        peer: [u8; 32],
        via: NodeId,
        app_id: [u8; 32],
        payload: Vec<u8>,
        created_at: u64,
    ) {
        use veil_proto::ipc::RatchetDiagnosticStage as Stage;
        let mut candidates = vec![peer];
        candidates.extend(rlock!(self.route_cache).lookup_all(&peer));
        let sent = self.session_tx_registry.as_ref().is_some_and(|reg| {
            let guard = rlock!(reg);
            let send = |hop: &[u8; 32]| {
                guard.send_to(
                    hop,
                    veil_proto::header::priority::INTERACTIVE,
                    recovery_frame(
                        self.local_node_id,
                        peer,
                        *hop,
                        app_id,
                        payload.clone(),
                        created_at,
                    ),
                )
            };
            if send(via.as_bytes()) {
                return true;
            }
            // A local refusal on the inbound session does not mean the signed
            // reply has reached anybody. Try at most one other already-live
            // route; no extra copy after an acceptance, no discovery work,
            // no new signature or change to the feedback rate limit.
            candidates
                .iter()
                .find(|hop| {
                    *hop != via.as_bytes() && **hop != self.local_node_id && guard.has_session(hop)
                })
                .is_some_and(send)
        });
        self.app_registry.note_ratchet_stage(
            if sent {
                Stage::FeedbackAdmitted
            } else {
                Stage::FeedbackAdmissionFailed
            },
            1,
        );
        self.logger.info(
            "delivery.ratchet.unopenable_reply",
            format!(
                "authenticated recovery reply for {}; initial hop {}, admitted={sent}",
                veil_util::bytes_to_hex(&peer[..4]),
                veil_util::bytes_to_hex(&via.as_bytes()[..4]),
            ),
        );
    }

    /// Hand a relayed "cannot open" reply to the runtime verify task. Only one
    /// whose SIGNED addressee is also the reserved one: the outer `app_id` is
    /// the sender's claim, and this must not become a side door delivering
    /// other signed messages to apps.
    fn enqueue_relayed_unopenable(&self, payload: &[u8]) {
        match veil_proto::AuthAppDeliver::decode(payload) {
            Ok(auth) if auth.app_id == veil_proto::RATCHET_UNOPENABLE_APP_ID => {
                use veil_proto::ipc::RatchetDiagnosticStage as Stage;
                self.app_registry
                    .note_ratchet_stage(Stage::FeedbackArrived, 1);
                if !self.try_enqueue_auth_deliver(crate::AuthDeliverInbound::Full(Box::new(auth))) {
                    self.app_registry
                        .note_ratchet_stage(Stage::FeedbackQueueRefused, 1);
                }
            }
            Ok(_) => self.logger.info(
                "delivery.ratchet.unopenable_reply_mislabelled",
                "relayed unopenable reply signed for another addressee; dropped",
            ),
            Err(e) => self.logger.info(
                "delivery.ratchet.unopenable_reply_bad",
                format!("relayed unopenable reply does not decode: {e}"),
            ),
        }
    }

    pub fn relay_forward(
        &self,
        payload: ForwardPayload,
        peer_id: NodeId,
        traffic_class: u8,
    ) -> DispatchResult {
        let envelope = &payload.envelope;
        if let Err(result) = self.forward_lifetime(envelope.created_at, envelope.ttl_secs) {
            return result;
        }
        self.relay_forward_with_carrier(payload, peer_id, traffic_class, None, false, None)
    }

    fn relay_forward_with_carrier(
        &self,
        payload: ForwardPayload,
        peer_id: NodeId,
        traffic_class: u8,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
        lossy_retry: bool,
        mut deadline: Option<std::time::Instant>,
    ) -> DispatchResult {
        if self
            .app_registry
            .is_peer_revoked(&payload.envelope.recipient_node_id())
        {
            return DispatchResult::NoResponse;
        }
        let (relay_hops_out, may_retry) =
            match self.check_relay_preconditions(&payload, peer_id, lossy_retry, &mut deadline) {
                Ok(pass) => pass,
                Err(result) => return result,
            };
        let admitted = self.admit_relay_forward(
            &payload,
            peer_id,
            traffic_class,
            ForwardIngress {
                carrier: carrier.as_ref(),
                deadline,
            },
            relay_hops_out,
            !lossy_retry,
        );
        self.app_registry.note_delivery_stage(
            if admitted {
                veil_proto::ipc::DeliveryDiagnosticStage::RelayAdmitted
            } else {
                veil_proto::ipc::DeliveryDiagnosticStage::RelayRefused
            },
            1,
        );
        if !admitted && may_retry {
            let envelope_hash = blake3::hash(&payload.envelope.encode());
            lock!(self.lossy_forward_retries).0.insert(
                payload.envelope.content_id,
                Some(crate::LossyForwardRetry {
                    ingress: *peer_id.as_bytes(),
                    envelope_hash,
                    deadline,
                }),
            );
        }
        DispatchResult::NoResponse
    }

    fn admit_relay_forward(
        &self,
        payload: &ForwardPayload,
        peer_id: NodeId,
        traffic_class: u8,
        ingress: ForwardIngress<'_>,
        relay_hops_out: u8,
        ordered: bool,
    ) -> bool {
        let ForwardIngress { carrier, deadline } = ingress;
        let private_ordered =
            ordered && carrier.is_none() && self.app_registry.peer_revocations_enabled();
        // sovereign fast-path. If a live, authenticated
        // session exists to the recipient's identity, forward directly
        // via that session — a 1-hop authenticated session is always
        // preferable to a multi-hop route_cache relay. Falls through
        // to the scored route_cache path when no sovereign session is
        // available (legacy peer, identity offline, or no registry
        // wired in this build).
        if self.try_sovereign_direct_forward_with_carrier(
            payload,
            peer_id,
            traffic_class,
            relay_hops_out,
            ingress,
            private_ordered,
        ) {
            return true;
        }

        // Intermediate relay — forward the envelope intact so that
        // sender_node_id is preserved through the full relay chain.
        let fwd_dst = payload.envelope.recipient_node_id();
        let sender_node_id = payload.envelope.sender_node_id();
        let mut missing_downstream = false;
        if let Some(reg) = &self.session_tx_registry {
            let dst = fwd_dst;

            // Collect and rank candidates BEFORE acquiring reg_guard.
            // All read-only lookups (route_cache, rtt) happen inside the helper
            // so reg_guard is held only for the minimal `send_to` window,
            // avoiding nested lock-ordering hazards. peer_vivaldi is acquired
            // separately inside `score_and_shuffle_candidates` for scoring.
            let (mut candidates, mut hop_attrs, hops_with_scores) =
                self.gather_relay_candidates(dst, peer_id);
            self.score_and_shuffle_candidates(&mut candidates, &mut hop_attrs, traffic_class);

            // ECMP flow pinning — identify the equal-cost group and rotate the
            // candidate prefix so the flow-pinned path comes first. Provides
            // deterministic per-flow path selection while leaving the order
            // outside the group unchanged.
            let ecmp_group_len = self.apply_ecmp_pinning(
                &mut candidates,
                &mut hop_attrs,
                &hops_with_scores,
                sender_node_id,
                dst,
            );

            // Pre-encode the envelope once; each hop attempt only differs in the
            // 32-byte `next_hop_node_id` prefix, so we avoid re-serialising the
            // (potentially large) envelope body for every candidate.
            //
            // 191/415.7: build the trailing suffix (trace_id + relay_hops)
            // once. tightened `ForwardPayload::decode` to require the
            // fixed 9-byte suffix unconditionally, so we must always emit both
            // fields — including `trace_id == 0` — or the receiver will reject
            // the frame with "bad Forward: buffer too short".
            let envelope_bytes = payload.envelope.encode();
            let suffix = forward_suffix(payload, relay_hops_out);
            let body_len = 32 + envelope_bytes.len() + suffix.len();
            let total_wire_len = veil_proto::header::HEADER_SIZE
                + body_len
                + if deadline.is_some() {
                    veil_proto::delivery::FORWARD_LIFETIME_SUFFIX_LEN
                } else {
                    0
                };
            let make_fwd_frame = |hop: NodeIdBytes| -> Vec<u8> {
                let mut fwd_hdr =
                    FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
                fwd_hdr.set_priority(veil_proto::priority::INTERACTIVE);
                fwd_hdr.body_len = body_len as u32;
                // single allocation sized for the whole wire frame.
                // The previous `encode_header(...).to_vec` pattern allocated
                // HEADER_SIZE bytes, then extend_from_slice would reallocate
                // once `body_len` exceeded the initial capacity — up to 2-3
                // allocations per frame. With_capacity + extend runs in one.
                let mut frame = Vec::with_capacity(total_wire_len);
                frame.extend_from_slice(&encode_header(&fwd_hdr));
                frame.extend_from_slice(&hop);
                frame.extend_from_slice(&envelope_bytes);
                frame.extend_from_slice(&suffix);
                frame
            };

            // ── Acquire reg_guard only for the send window ────────────────────
            let ack = self.forward_ack(payload, peer_id, carrier);
            let reg_guard = rlock!(reg);

            // Forward to a directly connected recipient with the same neutral
            // scheduling class as any other relay hop.
            let direct = self.send_forward_on_ingress(
                &reg_guard,
                &dst,
                traffic_class,
                make_fwd_frame(dst),
                ingress,
                ack,
            );
            if direct.is_ok() {
                if private_ordered && reg_guard.relay_pressured(&dst, true, None) == Some(true) {
                    self.send_route_pressure(&reg_guard, peer_id.as_bytes(), dst);
                }
                return true;
            }

            let mut failed_hops = Vec::new();
            let mut try_hop = |hop| {
                let frame = make_fwd_frame(hop);
                match self.send_forward_on_ingress(
                    &reg_guard,
                    &hop,
                    traffic_class,
                    frame,
                    ingress,
                    ack,
                ) {
                    Ok(()) => true,
                    Err(error) => {
                        failed_hops.push((hop, error));
                        false
                    }
                }
            };
            // Only acquire the cache lock after releasing reg_guard.
            // Full queues keep their live routes for subsequent frames.
            let invalidate_unavailable =
                |failures: Vec<(NodeIdBytes, veil_session::SendToError)>| {
                    let mut unavailable = failures
                        .into_iter()
                        .filter(|(_, error)| {
                            matches!(
                                error,
                                veil_session::SendToError::Missing
                                    | veil_session::SendToError::Closed
                            )
                        })
                        .peekable();
                    if unavailable.peek().is_some() {
                        let mut cache = wlock!(self.route_cache);
                        for (hop, _) in unavailable {
                            cache.invalidate_hop(&dst, &hop);
                        }
                    }
                };

            // ── multi-path delivery ──────────────────────────────────
            // When enabled and the frame priority is latency-sensitive (≤ min_priority)
            // send on the top-N candidates simultaneously. The receiver deduplicates
            // via `ForwardSeenSet` (content_id check) so duplicates are harmless.
            if self.multi_path_enabled
                && traffic_class <= self.multi_path_min_priority
                && candidates.len() >= 2
            {
                let n = (self.max_parallel_paths as usize).min(candidates.len());
                let mut sent = 0;
                for &hop in candidates.iter().take(n) {
                    if try_hop(hop) {
                        sent += 1;
                    }
                }
                if sent != 0 {
                    drop(reg_guard);
                    if let Some(m) = &self.metrics {
                        m.inc_multi_path_sends(sent);
                    }
                    // Record relay attempt for each hop we successfully sent to.
                    {
                        let rtt_lock = self.control_plane.rtt_table();
                        let mut rtt = lock!(rtt_lock);
                        for &hop in candidates.iter().take(n) {
                            if !failed_hops.iter().any(|(failed, _)| *failed == hop) {
                                rtt.record_relay_attempt(hop);
                            }
                        }
                    }
                    invalidate_unavailable(failed_hops);
                    return true;
                }
                // All multi-path sends failed — fall through to single-hop logic.
            }

            // ── redundant send ────────────────────────────────────
            // When `redundant_send` is enabled and the ECMP group has ≥2 members
            // send the frame on ALL ECMP paths simultaneously. This trades
            // bandwidth for improved delivery reliability.
            if self.redundant_send && ecmp_group_len >= 2 {
                let mut any_sent = false;
                for &hop in candidates.iter().take(ecmp_group_len) {
                    any_sent |= try_hop(hop);
                }
                if any_sent {
                    drop(reg_guard);
                    invalidate_unavailable(failed_hops);
                    return true;
                }
                // All ECMP paths failed — fall through to the linear scan below
                // which will also attempt any non-ECMP candidates.
            }

            // Save the successfully chosen hop so we can record the relay attempt
            // AFTER releasing reg_guard (lock ordering: rtt_table must not be
            // acquired while session_tx_registry is held).
            let mut sent_hop: Option<[u8; 32]> = None;
            let order = if carrier.is_none() && self.app_registry.peer_revocations_enabled() {
                reg_guard.relay_order(
                    &candidates,
                    ordered,
                    private_ordered.then_some(&dst),
                    total_wire_len,
                )
            } else {
                veil_types::RelayOrder::default()
            };
            let mut paced_trial_sent = false;
            for idx in order.indices(candidates.len()) {
                let hop = candidates[idx];
                if try_hop(hop) {
                    // record RTT of the selected route (pre-snapshotted above).
                    let rtt_ms = hop_attrs[idx].rtt_ms;
                    if let Some(m) = &self.metrics
                        && rtt_ms != u32::MAX
                    {
                        m.record_route_selection_rtt(rtt_ms);
                    }
                    // log trace info for sampled frames.
                    let trace_id = payload.envelope.trace_id;
                    if trace_id != 0 {
                        let rtt = if rtt_ms != u32::MAX { rtt_ms } else { 0 };
                        let ts_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        log::debug!(
                            "delivery.trace trace_id={:#018x} from_peer={} to_peer={} hop_rtt_ms={} timestamp_ms={}",
                            trace_id,
                            veil_util::hex_str(peer_id.as_bytes()),
                            veil_util::hex_str(&hop),
                            rtt,
                            ts_ms,
                        );
                        lock!(self.trace_buffer).push(crate::TraceHopRecord {
                            trace_id,
                            from_peer: *peer_id.as_bytes(),
                            to_peer: hop,
                            hop_rtt_ms: rtt,
                            timestamp_ms: ts_ms,
                        });
                    }
                    sent_hop = Some(hop);
                    paced_trial_sent = order.is_trial(idx);
                    break;
                }
            }
            if private_ordered {
                let pressured = if let Some(hop) = sent_hop {
                    !paced_trial_sent && reg_guard.relay_notice_pressured(&hop, &dst)
                } else {
                    use veil_session::SendToError::Full;
                    let queue_full =
                        direct == Err(Full) || failed_hops.iter().any(|(_, error)| *error == Full);
                    missing_downstream = !queue_full && !reg_guard.has_session(&dst);
                    queue_full
                };
                if pressured {
                    self.send_route_pressure(&reg_guard, peer_id.as_bytes(), dst);
                }
            }
            drop(reg_guard);
            invalidate_unavailable(failed_hops);

            if let Some(relay_hop) = sent_hop {
                // record relay attempt for reputation scoring.
                // Acquired after reg_guard is released to respect lock ordering.
                lock!(self.control_plane.rtt_table()).record_relay_attempt(relay_hop);
                return true;
            }
        }

        // Before declaring a route-miss, try forwarding via a
        // Gateway that has internet access. This handles the case where the
        // destination is a global-veil node that is not in the local route
        // cache but reachable through any connected gateway.
        if self.try_forward_via_gateway_with_carrier(
            payload,
            peer_id,
            fwd_dst,
            relay_hops_out,
            traffic_class,
            ingress,
        ) {
            return true;
        }

        // A previous hop may still have us cached for this destination even
        // though our own downstream path disappeared. Tell just that hop,
        // which already knows the destination. A full queue is not a route
        // failure, including a live sovereign recipient with a full queue.
        let missing_downstream = missing_downstream
            && !self
                .resolve_sovereign_delivery_targets(&payload.envelope.recipient)
                .is_some_and(|targets| {
                    targets
                        .iter()
                        .any(|target| *target != self.local_node_id && target != peer_id.as_bytes())
                });
        if missing_downstream {
            self.withdraw_private_route_from(fwd_dst, *peer_id.as_bytes());
        }

        // Use the existing bounded signed discovery service. When it can
        // take the lookup, keep the first eligible private forward until a
        // signed response arrives or the short hold expires.
        let route_miss = lock!(self.route_miss_tx).clone();
        let held = route_miss.is_some_and(|tx| {
            if missing_downstream
                && self.hold_private_forward(
                    payload,
                    peer_id,
                    relay_hops_out,
                    traffic_class,
                    &tx,
                    deadline,
                )
            {
                return true;
            }
            let _ = tx.try_send((fwd_dst, traffic_class));
            false
        });
        if let Some(m) = &self.metrics {
            m.inc_route_miss();
        }

        held || self.try_recursive_relay_with_ingress(payload, peer_id, fwd_dst, None, deadline)
    }

    /// Build and fire a `DeliveryStatus(DELIVERED)` frame toward `sender`.
    ///
    /// Best-effort: if we cannot route to the sender right now, the sender
    /// will time out and retransmit; the terminal-delivery `content_id` dedup
    /// in `terminal_deliver` drops the duplicate at
    /// the recipient, so a retransmit re-delivers at most once per TTL window.
    fn send_delivery_ack(
        &self,
        sender: NodeIdBytes,
        content_id: [u8; 32],
        ack_key: [u8; 32],
        reverse_peer: Option<NodeIdBytes>,
    ) {
        if self.app_registry.is_peer_revoked(&sender) {
            return;
        }
        let frame = |relayed| {
            delivery_status_frame(&DeliveryStatusPayload {
                content_id,
                status: if relayed {
                    delivery_status::RELAYED_DELIVERED
                } else {
                    delivery_status::DELIVERED
                },
                mac: *receipt_mac(&ack_key, &content_id, relayed).as_bytes(),
            })
        };

        if let Some(reg) = &self.session_tx_registry {
            let guard = rlock!(reg);
            let priority = veil_proto::priority::INTERACTIVE;
            if let Some(previous) = reverse_peer
                && ack_key != [0; 32]
                && previous != sender
                && !self.app_registry.is_peer_revoked(&previous)
            {
                if !guard.has_session(&sender) || !guard.send_to(&sender, priority, frame(false)) {
                    guard.send_to(&previous, priority, frame(true));
                }
            } else {
                guard.send_to(&sender, priority, frame(false));
            }
        }
    }

    /// 178/190/200.A path: DELIVERY_FORWARD — either terminally
    /// deliver the envelope to the local app registry (after optional E2E
    /// decryption) or relay toward the recipient via `relay_forward`.
    fn handle_delivery_forward(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeId,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        self.app_registry
            .note_delivery_stage(Stage::ForwardReceived, 1);
        // cheap TTL pre-check before full decode — drops stale
        // envelopes without the 1 MiB envelope-payload clone that `decode`
        // would perform.
        veil_session::frame_diag::note_chunk_body("receive", Some(&self.local_node_id), body);
        let received_at = std::time::Instant::now();
        let fields = match ForwardPayload::wire_lifetime(body) {
            Ok(time) => time,
            Err(error) => return DispatchResult::Violation(format!("bad Forward: {error}")),
        };
        let lifetime = match fields.remaining {
            Some(remaining) if !remaining.is_zero() => remaining,
            Some(_) => {
                self.app_registry
                    .note_delivery_stage(Stage::ForwardExpired, 1);
                return DispatchResult::NoResponse;
            }
            None => match self.forward_lifetime(fields.created_at, fields.ttl_secs) {
                Ok(lifetime) => lifetime,
                Err(result) => return result,
            },
        };
        let deadline = if fields.remaining.is_some() || fields.realtime {
            received_at.checked_add(lifetime)
        } else {
            None
        };

        let payload = match ForwardPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad Forward: {e}")),
        };

        // Reject envelopes with unset node ids (meta-E2E and chunk-envelope
        // wrappers are the exceptions — an anonymous chunked send carries a
        // zero sender on each chunk and a meta-E2E payload only after reassembly).
        if payload.envelope.sender_node_id == [0u8; 32]
            && payload.envelope.payload.first() != Some(&veil_proto::META_E2E_MARKER)
            && payload.envelope.payload.first()
                != Some(&veil_proto::delivery::CHUNKED_ENVELOPE_MARKER)
        {
            return DispatchResult::Violation("Forward: zero sender_node_id".into());
        }
        if payload.envelope.recipient_node_id() == [0u8; 32] {
            return DispatchResult::Violation("Forward: zero recipient_node_id".into());
        }

        if self.is_local_delivery_recipient(&payload.envelope.recipient) {
            let lifetime = deadline.map_or(lifetime, |deadline| {
                deadline.saturating_duration_since(std::time::Instant::now())
            });
            if deadline.is_some() && lifetime.is_zero() {
                self.app_registry
                    .note_delivery_stage(Stage::ForwardExpired, 1);
                return DispatchResult::NoResponse;
            }
            let reverse_peer = (carrier.is_none() && self.relay_delivery_acks.is_some())
                .then_some(*peer_id.as_bytes());
            if payload.envelope.payload.first()
                == Some(&veil_proto::delivery::CHUNKED_ENVELOPE_MARKER)
            {
                self.handle_chunk_envelope(payload.envelope, peer_id, reverse_peer, lifetime);
            } else {
                self.terminal_deliver(payload.envelope, peer_id, reverse_peer, None);
            }
            return DispatchResult::NoResponse;
        }

        // Neither the header nor the sender's legacy transport hint grants
        // relay priority. All forwarded user traffic uses one queue class;
        // loss-tolerant datagram eligibility is a separate transport decision.
        let _ = header;
        let traffic_class = payload.relay_traffic_class();
        let lossy_retry = ForwardPayload::is_realtime_datagram_eligible(body);
        self.relay_forward_with_carrier(
            payload,
            peer_id,
            traffic_class,
            carrier,
            lossy_retry,
            deadline,
        )
    }

    /// Convert the legacy wire lifetime to a local budget before reserving
    /// relay, dedup or reassembly state. Calendar skew alone earns no strike.
    #[allow(clippy::result_large_err)]
    pub(crate) fn forward_lifetime(
        &self,
        created_at: u64,
        ttl_secs: u32,
    ) -> Result<std::time::Duration, DispatchResult> {
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        let time = self
            .receive_certificate_time(veil_identity::certificate_clock::now())
            .ok_or(DispatchResult::NoResponse)?;
        let lifetime = EnvelopeLifetime::from_wire_time(
            created_at,
            ttl_secs,
            time.earliest_unix,
            time.latest_unix,
        );
        match lifetime {
            EnvelopeLifetime::Live(remaining) => Ok(remaining),
            EnvelopeLifetime::Invalid => Err(DispatchResult::Violation(
                "Forward: invalid lifetime".into(),
            )),
            EnvelopeLifetime::Future => {
                self.app_registry
                    .note_delivery_stage(Stage::ForwardExpired, 1);
                Err(DispatchResult::NoResponse)
            }
            EnvelopeLifetime::Expired => {
                self.app_registry
                    .note_delivery_stage(Stage::ForwardExpired, 1);
                if veil_session::rt_trace::rt_trace_enabled() {
                    use std::sync::atomic::{AtomicU64, Ordering};
                    static EXPIRED: AtomicU64 = AtomicU64::new(0);
                    let count = EXPIRED.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                    if count.is_power_of_two() {
                        log::info!(
                            "delivery.rt_trace.forward_expired count={count} age_secs={} ttl_secs={ttl_secs}",
                            time.latest_unix.saturating_sub(created_at),
                        );
                    }
                }
                Err(DispatchResult::NoResponse)
            }
        }
    }

    /// Deliver an ordinary or reassembled envelope that passed ingress.
    fn terminal_deliver(
        &self,
        envelope: DeliveryEnvelope,
        peer_id: NodeId,
        reverse_peer: Option<NodeIdBytes>,
        chunk_receipt: Option<&ChunkReceiptBinding>,
    ) -> TerminalAdmission {
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        self.app_registry
            .note_delivery_stage(Stage::TerminalReceived, 1);

        // Terminal replay guard: the same envelope can arrive here twice (a
        // captured-frame replay, or a multi-path delivery race). The relay
        // path already dedups on `content_id` (see `check_relay_preconditions`);
        // mirror it on the terminal path so the app sees each `content_id` at
        // most once within the TTL window. A zero `content_id` is an unset
        // sentinel — never dedup it (that would collapse every zero-id frame
        // into one); just deliver.
        let content_id = envelope.content_id;
        let first_byte = envelope.payload.first().copied();
        let authorization_time = if first_byte == Some(veil_proto::RATCHET_E2E_MARKER) {
            let Some(time) = self.receive_certificate_time(veil_identity::certificate_clock::now())
            else {
                // Leave both the content ID and the receive chain eligible for
                // retransmission once the configured time quorum is available.
                self.app_registry
                    .note_delivery_stage(Stage::TerminalAdmissionDeferred, 1);
                return TerminalAdmission::RetryWhenReady;
            };
            Some(time)
        } else {
            None
        };
        let require_admission = reverse_peer.is_some()
            && envelope.require_ack
            && matches!(
                first_byte,
                Some(veil_proto::E2E_MARKER | veil_proto::RATCHET_E2E_MARKER)
            );
        let already_delivering = require_admission
            && content_id != [0; 32]
            && lock!(self.forward_seen_content).contains_live(&content_id);
        let reservation = if require_admission && !already_delivering {
            // Reserve before touching the ratchet. A postponed message stays
            // decryptable on retry and leaves no plaintext in a pending queue.
            let Some(slot) = self
                .app_registry
                .reserve_delivery(envelope.app_id, envelope.endpoint_id)
            else {
                self.app_registry
                    .note_delivery_stage(Stage::TerminalAdmissionDeferred, 1);
                return TerminalAdmission::RetryWhenReady;
            };
            Some(slot)
        } else {
            None
        };
        if already_delivering
            || (content_id != [0u8; 32]
                && lock!(self.forward_seen_content).check_and_insert(content_id))
        {
            // Duplicate terminal arrival (audit cycle-8 H8): a retransmit because
            // our original DELIVERED ACK was lost (the retransmit window 15 s is
            // inside the 60 s dedup window), or a replay. The app already saw
            // this content_id, so do NOT re-deliver — but if the original
            // required an ACK, re-emit it from the replay cache so the
            // originator can recover a lost ACK (no re-decrypt; cheap +
            // replay-safe). Without this the originator burns all retransmits and
            // reports AppSendFailed for a message that WAS delivered, and the
            // loss_tracker is poisoned against a healthy hop.
            let replay = lock!(self.terminal_ack_replay).get(&content_id).map(|ack| {
                let previous = reverse_peer.filter(|_| {
                    envelope.require_ack
                        && ack.sender == envelope.sender_node_id()
                        && ack.envelope_hash == Some(blake3::hash(&envelope.payload))
                });
                (ack.sender, ack.key, previous)
            });
            if let Some((sender, key, previous)) = replay {
                self.send_delivery_ack(sender, content_id, key, previous);
            }
            return TerminalAdmission::Complete;
        }
        // A signed "cannot open" reply is for the ratchet, never for an app.
        // Only the runtime can check its signature (it needs the replier's
        // identity document), so it goes to the verify task and nowhere else.
        if envelope.app_id == veil_proto::e2e::RATCHET_RESTART_APP_ID {
            self.handle_restart_challenge(&envelope.payload);
            return TerminalAdmission::Complete;
        }
        if envelope.app_id == veil_proto::RATCHET_UNOPENABLE_APP_ID {
            self.enqueue_relayed_unopenable(&envelope.payload);
            return TerminalAdmission::Complete;
        }

        // Every decapsulation seed this envelope could legitimately be sealed
        // to, in descending likelihood: the per-session ephemeral seed
        // negotiated with this sender, then our current long-term mailbox seed,
        // then the retired ones still inside their overlap window.
        //
        // The per-session seed used to REPLACE the long-term one rather than
        // precede it, which quietly meant a peer we happened to hold an
        // ephemeral seed for could not reach us with anything sealed to our
        // published EK — an offline blob deposited before the session opened,
        // say. Ordering instead of replacing costs nothing on the hot path (the
        // first candidate wins) and only ever widens what opens.
        //
        // Phase 6 slice 6h: per-session DK seeds are SensitiveBytesN<64>, not
        // Copy, so `.as_array()` is dereferenced to lift a `[u8; 64]` off the
        // mlocked storage. The copies live in a `Zeroizing` vec that is wiped
        // when this call returns.
        let dk_seeds = {
            let session_seed = {
                let map = lock!(self.crypto.per_session_mlkem_dk);
                map.get(&envelope.sender_node_id).map(|s| *s.as_array())
            };
            let mut seeds = self.crypto.mlkem_keys.decrypt_seeds();
            if let Some(s) = session_seed {
                seeds.insert(0, s);
            }
            seeds
        };

        // Fields that may be overridden by meta-E2E decryption.
        let mut deliver_sender_node_id = envelope.sender_node_id;
        let mut deliver_src_app_id = envelope.src_app_id;
        let mut deliver_app_id = envelope.app_id;
        let mut deliver_endpoint_id = envelope.endpoint_id;

        let Some(decrypted) = self.decrypt_forward_payload(
            first_byte,
            &dk_seeds,
            &envelope,
            &mut deliver_sender_node_id,
            &mut deliver_src_app_id,
            &mut deliver_app_id,
            &mut deliver_endpoint_id,
            peer_id,
            authorization_time,
        ) else {
            self.app_registry
                .note_delivery_stage(Stage::TerminalOpenRefused, 1);
            return TerminalAdmission::Complete; // decrypt failure is counted in the opener.
        };
        let decrypted_app_sender = decrypted.app_sender;
        let sender = decrypted_app_sender.unwrap_or(deliver_sender_node_id);
        if self.app_registry.is_peer_revoked(&sender)
            || decrypted
                .sender_device_id
                .is_some_and(|device| self.app_registry.is_peer_revoked(&device))
        {
            return TerminalAdmission::Complete;
        }
        let (app_payload, ack_key) = (decrypted.payload, decrypted.ack_key);

        // What do we actually know about the sender we are about to name to the
        // app? Two independent things can make it more than a claim, and they
        // answer different questions:
        //
        // * the frame arrived on an authenticated session whose peer id equals
        //   the claim — the peer is speaking for itself. This is what the
        //   delivery plane has always had, and it says nothing once a relay is
        //   in the middle.
        // * the payload opened under a ratchet session — the sender is proven
        //   by the ciphertext itself, and however many relays it crossed does
        //   not matter. This is the case `SenderProvenance::Signed` was
        //   reserved for and never used.
        let is_meta_e2e = first_byte == Some(veil_proto::META_E2E_MARKER);
        let transport_provenance =
            terminal_sender_provenance(&deliver_sender_node_id, peer_id, is_meta_e2e);
        let provenance = if decrypted.sender_proven {
            SenderProvenance::Signed
        } else if decrypted_app_sender.is_some_and(|identity| identity != deliver_sender_node_id) {
            // A live session proves its physical peer, not that a historical
            // ratchet context still delegates that device to this identity.
            // Never upgrade an unproven identity rebind via SessionPeer.
            SenderProvenance::Claimed
        } else {
            transport_provenance
        };
        crate::auth_trace::terminal(first_byte, provenance);

        // Cache reverse route: sender → peer_id (direct hop). ONLY once the
        // sender is authenticated.
        //
        // The comment that used to sit here claimed this was already the case.
        // It was not: the whole binding check lived in `check_relay_preconditions`,
        // which only ever runs on the RELAY path — a Forward addressed to us
        // goes straight to `terminal_deliver` and never touches it. So
        // any peer could hand us a frame naming any third party and have us
        // record `third_party → that peer`, redirecting our later traffic for
        // that node id through it (X/V-01; the meta-E2E half of the reasoning,
        // audit cycle-4 M2, was sound — it just was not the only anonymous
        // case). `is_authenticated()` now decides, so the two agree.
        //
        // Consequence, deliberately accepted: a relayed frame teaches us
        // nothing about how to reach its sender. It cannot — nothing in the
        // frame proves who sent it, and a route learned from an unprovable
        // claim is a route an attacker chooses. Reverse routing for such
        // senders falls back to DHT / mailbox discovery.
        //
        // Deliberately the TRANSPORT verdict, not the one the app is told. A
        // ratchet frame proves who WROTE it; it proves nothing about the relay
        // that handed it over, and that relay is what would go in the cache.
        // Any peer on the path can forward a genuine frame, so trusting the
        // ratchet here would hand route selection back to whoever relayed —
        // the same hole, re-opened through the new door.
        if transport_provenance.is_authenticated()
            && deliver_sender_node_id != self.local_node_id
            && deliver_sender_node_id != [0u8; 32]
        {
            wlock!(self.route_cache).insert(deliver_sender_node_id, *peer_id.as_bytes(), 1_000, 1);
        }

        // Ratchet provenance proves the identity, not the outer envelope's
        // device hint. Only the opened key's verified certificate can name the
        // device to an IPC consumer that uses that pair for authorization.
        // Without current certificate evidence, omit the device rather than
        // teaching the app an attacker-selected device/identity association.
        let delivered = self.app_registry.route_delivery(
            veil_app::registry::AppMessage::Deliver {
                src_node_id: sender,
                provenance,
                sender_device_id: None,
                origin_device: decrypted.sender_device_id,
                src_app_id: deliver_src_app_id,
                app_id: deliver_app_id,
                endpoint_id: deliver_endpoint_id,
                data: veil_bufpool::pooled_shared_from_vec(app_payload),
                reply_id: 0,
            },
            reservation,
        );

        self.app_registry.note_delivery_stage(
            if delivered {
                Stage::TerminalAppAccepted
            } else {
                Stage::TerminalAppRefused
            },
            1,
        );

        // send E2E delivery ACK back to the original sender, MAC'd with the
        // per-message ACK key (C-09) so a relay cannot forge it.
        if envelope.require_ack && (delivered || !require_admission) {
            let reverse_peer = reverse_peer.filter(|_| ack_key != [0; 32]);
            // Cache before sending so a fast retry can reuse the same evidence.
            if content_id != [0; 32] {
                lock!(self.terminal_ack_replay).insert(
                    content_id,
                    TerminalDeliveryAck {
                        sender: deliver_sender_node_id,
                        key: ack_key,
                        reverse_peer,
                        envelope_hash: reverse_peer.map(|_| blake3::hash(&envelope.payload)),
                        chunk_receipt: reverse_peer.and_then(|_| chunk_receipt.cloned()),
                    },
                );
            }
            self.send_delivery_ack(deliver_sender_node_id, content_id, ack_key, reverse_peer);
        }
        TerminalAdmission::Complete
    }

    /// Accumulate one relay-chunked envelope. Each chunk is an ordinary Forward
    /// envelope whose payload is a [`ChunkedEnvelopePayload`]; the bounded
    /// reassembler joins them by `transfer_id`, and on completion we re-enter
    /// [`Self::terminal_deliver`] with the reconstructed ORIGINAL envelope so the
    /// standard E2E-decrypt + addressed-delivery + ACK path runs unchanged.
    fn handle_chunk_envelope(
        &self,
        envelope: DeliveryEnvelope,
        peer_id: NodeId,
        reverse_peer: Option<NodeIdBytes>,
        lifetime: std::time::Duration,
    ) {
        use crate::envelope_chunks::AddChunkResult;
        use veil_proto::delivery::ChunkedEnvelopePayload;
        let chunk = match ChunkedEnvelopePayload::decode(&envelope.payload) {
            Ok(c) => c,
            Err(e) => {
                self.logger
                    .warn("chunk.bad_envelope", format!("decode failed: {e}"));
                return;
            }
        };
        let transfer_id = chunk.transfer_id;
        let (result, receipt) = lock!(self.chunk_reassembler).add_forward(
            &envelope,
            *peer_id.as_bytes(),
            chunk,
            lifetime,
            reverse_peer.is_some(),
        );
        match result {
            AddChunkResult::Complete(reassembled) => {
                if let Some(m) = &self.metrics {
                    m.inc_chunks_reassembled();
                }
                self.logger.info(
                    "chunk.reassembly_complete",
                    format!(
                        "content_id={} size={}",
                        veil_util::hex_short(&reassembled.content_id),
                        reassembled.payload.len(),
                    ),
                );
                // Re-enter terminal delivery; the reassembled payload is no
                // longer chunk-marked, so it takes the normal decrypt+deliver path.
                if let TerminalAdmission::RetryWhenReady =
                    self.terminal_deliver(*reassembled, peer_id, reverse_peer, receipt.as_ref())
                    && let Some(binding) = receipt
                {
                    lock!(self.chunk_reassembler).reopen_deferred(transfer_id, &binding);
                }
            }
            AddChunkResult::CompletedReplay(orig_content_id) => {
                let replay = lock!(self.terminal_ack_replay)
                    .get(&orig_content_id)
                    .map(|ack| {
                        let previous = reverse_peer.filter(|peer| {
                            ack.sender == envelope.sender_node_id()
                                && (Some(*peer) == ack.reverse_peer
                                    || ack
                                        .chunk_receipt
                                        .as_ref()
                                        .zip(receipt.as_ref())
                                        .is_some_and(|(saved, observed)| saved.matches(observed)))
                        });
                        (ack.sender, ack.key, previous)
                    });
                if let Some((sender, key, previous)) = replay {
                    self.send_delivery_ack(sender, orig_content_id, key, previous);
                }
            }
            AddChunkResult::Pending => {}
            AddChunkResult::Rejected(reason) => {
                // LIMIT-prefixed so any quota/limit drop is greppable in debug
                // (per-sender / global reassembly quotas, metadata mismatch, …).
                self.logger.warn(
                    "chunk.rejected",
                    format!("LIMIT chunk_reassembly: {reason}"),
                );
            }
        }
    }

    /// The peer a relayed ratchet frame was sealed by, as the ratchet names
    /// it: the sender's IDENTITY.
    ///
    /// A relayed envelope names the sending DEVICE — its transport id, which is
    /// where acknowledgements and routes go — while the ratchet binds both
    /// ends' identities into every conversation (`pqxdh` peers). The two are
    /// the same value only for a device that boots on its master key. For any
    /// other device every relayed ratchet frame was opened under the wrong
    /// initiator and failed: measured on the stand as `ratchet: authentication
    /// failed` on each frame a source sent a newly linked sibling, the sibling
    /// unable ever to join its own family. The direct path maps the session
    /// peer the same way (`sovereign_sender_of`).
    ///
    /// Asked in order: a live session that proved the device's identity, then
    /// our OWN document for a sibling of ours. Anything else is keyed as it
    /// always was.
    pub(crate) fn ratchet_peer_of(&self, sender: [u8; 32]) -> [u8; 32] {
        let via_session = crate::app::sovereign_sender_of(
            self.session_registry.as_deref(),
            &NodeId::from(sender),
        );
        if via_session != sender {
            return via_session;
        }
        let lookup = self
            .sender_identity_lookup
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        lookup
            .and_then(|l| l.own_device_pairing(&sender))
            .map_or(sender, |pairing| pairing.identity)
    }

    /// Decrypt the forward payload based on its leading marker byte. Returns
    /// `None` on decrypt failure (metric is incremented internally). For
    /// meta-E2E, updates the sender/app/endpoint out-params with the values
    /// recovered from the ciphertext.
    #[allow(clippy::too_many_arguments)]
    /// Decrypt under the first of `dk_seeds` that works.
    ///
    /// The ratchet branch takes none of them: a ratchet frame is opened by a
    /// session key, and the seeds only come into it inside
    /// [`veil_e2e::ratchet::open`], which reaches the same ring itself.
    ///
    /// ML-KEM decapsulation does not report a wrong key — implicit rejection
    /// hands back a different shared secret — so a candidate that is not the one
    /// the sender used surfaces as an AEAD failure and we move on. A message
    /// sealed to our current key therefore costs exactly one attempt; the extra
    /// attempts are spent only on a message that was going to fail anyway. The
    /// failure metric is incremented ONCE, after every candidate is exhausted,
    /// not per candidate — otherwise adding a retired seed to the ring would
    /// multiply the operator's decrypt-failure rate with no change in behaviour.
    pub(crate) fn decrypt_forward_payload(
        &self,
        first_byte: Option<u8>,
        dk_seeds: &[[u8; veil_e2e::DK_SEED_BYTES]],
        envelope: &DeliveryEnvelope,
        deliver_sender_node_id: &mut [u8; 32],
        deliver_src_app_id: &mut [u8; 32],
        deliver_app_id: &mut [u8; 32],
        deliver_endpoint_id: &mut u32,
        // The session this envelope came in on — the relay that brought it,
        // and so the way back to its sender when it will not open.
        arrived_from: NodeId,
        authorization_time: Option<PublicationTimeInterval>,
    ) -> Option<DecryptedForward> {
        // RATCHET_E2E_MARKER (0xE5): the hybrid ratchet — the only inbound
        // payload that carries its own proof of who wrote it. Tested first
        // because it is the only branch whose success means something the
        // others cannot: the two below establish confidentiality and stop.
        if first_byte == Some(veil_proto::RATCHET_E2E_MARKER) {
            use veil_proto::ipc::RatchetDiagnosticStage as Stage;
            let time = authorization_time?;
            let time = time.earliest_unix..=time.latest_unix;
            let Some(ratchet) = &self.crypto.ratchet else {
                self.app_registry
                    .note_ratchet_stage(Stage::NoLocalInstance, 1);
                // No device identity, so no peer can have keyed a conversation
                // to us and this cannot be for us.
                if let Some(m) = &self.metrics {
                    m.inc_decrypt_failures();
                }
                return None;
            };
            // BEFORE the expensive part, for senders nobody has proven.
            //
            // Opening a prologue tries a PQXDH accept against every
            // still-usable mailbox secret — a decapsulation each — and all of
            // that is paid before anything about the sender is known. The
            // per-peer cap on unproven conversations is keyed by the node id
            // the SENDER claims, which costs an attacker nothing to vary: each
            // fresh claim brought its own allowance, so the work scaled with
            // claims rather than with peers (report14 V14-M5).
            //
            // A peer this node has PROVEN never comes out of this pot: an
            // established conversation must not be rate-limited by a defence
            // against strangers, and proving one is exactly what an attacker
            // varying claimed ids cannot do.
            // The identity the sender sealed under — see [`Self::ratchet_peer_of`].
            let known_peer = self.ratchet_peer_of(envelope.sender_node_id);
            let ratchet_peer = if known_peer != envelope.sender_node_id {
                known_peer
            } else {
                ratchet
                    .peer_identity_for_payload_during(&envelope.payload, &time)
                    .unwrap_or(known_peer)
            };
            let proven = ratchet
                .peer_entry_authenticated(&ratchet_peer)
                .unwrap_or(false);
            if !proven {
                let admitted = {
                    let mut bucket = self
                        .abuse
                        .unproven_ratchet_open_budget
                        .lock()
                        .unwrap_or_else(|p| p.into_inner());
                    bucket.allow_at(std::time::Instant::now())
                };
                if !admitted {
                    self.app_registry
                        .note_ratchet_stage(Stage::OpenBudgetRefused, 1);
                    self.logger.debug(
                        "delivery.ratchet.unproven_budget",
                        "refused a ratchet open from an unproven sender: the \
                         node-wide budget for first contacts is spent",
                    );
                    if let Some(m) = &self.metrics {
                        m.inc_decrypt_failures();
                    }
                    return None;
                }
            }
            let now_unix = veil_util::unix_secs_now_u64();
            self.revalidate_peer_instance(
                &ratchet_peer,
                veil_e2e::payload_instances(&envelope.payload).map(|(instance, _)| instance),
            );
            match ratchet.open_payload_during(&ratchet_peer, &envelope.payload, now_unix, &time) {
                Ok(opened) => {
                    // A newly linked sending device is not necessarily in our
                    // verified-key cache. Previously only an outbound send to
                    // that exact instance populated it; ordinary retries then
                    // decrypted forever as Claimed and the app correctly
                    // refused them. Ask for the signed device certificate,
                    // without trusting this ciphertext's claimed identity.
                    if !opened.authenticated {
                        self.warm_ratchet_sender(ratchet_peer, &envelope.payload);
                    }
                    return Some(DecryptedForward {
                        payload: opened.plaintext,
                        ack_key: opened.ack_key,
                        sender_proven: opened.authenticated,
                        sender_device_id: opened.sender_device_id,
                        app_sender: (ratchet_peer != envelope.sender_node_id)
                            .then_some(ratchet_peer),
                    });
                }
                Err(e) => {
                    self.app_registry
                        .note_ratchet_stage(e.diagnostic_open_stage(), 1);
                    if matches!(&e, veil_e2e::RatchetSpliceError::PrologueRefused(_)) {
                        self.app_registry
                            .note_ratchet_stage(Stage::PrologueRefused, 1);
                        self.warm_ratchet_sender(ratchet_peer, &envelope.payload);
                        if let Some(challenge) = ratchet
                            .store
                            .restart_challenge(ratchet_peer, &envelope.payload)
                            && self.unopenable_reply_due(envelope.sender_node_id)
                        {
                            self.app_registry
                                .note_ratchet_stage(Stage::FeedbackAttempted, 1);
                            self.send_recovery(
                                envelope.sender_node_id,
                                arrived_from,
                                veil_proto::e2e::RATCHET_RESTART_APP_ID,
                                challenge,
                                now_unix,
                            );
                        }
                    }
                    // Not a peer protocol violation: a conversation whose state
                    // the host has not restored yet, or a device of ours the
                    // frame was not addressed to, look exactly like this.
                    self.note_decrypt_failure(
                        envelope.sender_node_id,
                        &format!(
                            "ratchet kind={}: {e}",
                            envelope.payload.get(2).copied().unwrap_or(255)
                        ),
                    );
                    // The same three failures that earn a direct-session
                    // sender `AppSendUnopenable` (see `dispatch_app`). A
                    // relayed sender used to hear nothing at all, and kept
                    // sealing into a conversation this side no longer holds
                    // (owner's decision 3a, 2026-09-23).
                    if crate::app::ratchet_failure_warrants_reply(&e) {
                        if self.unopenable_reply_due(envelope.sender_node_id) {
                            self.send_relayed_unopenable(envelope.sender_node_id, arrived_from);
                        } else {
                            self.app_registry
                                .note_ratchet_stage(Stage::FeedbackSuppressed, 1);
                        }
                    }
                    return None;
                }
            }
        }
        // META_E2E_MARKER (0xE3): onion — sender identity is inside ciphertext.
        if first_byte == Some(veil_proto::META_E2E_MARKER) {
            for dk_seed in dk_seeds {
                let Ok((snd, src_app, app, eid, plain)) = veil_e2e::meta_decrypt(
                    dk_seed,
                    &envelope.recipient_node_id(),
                    &envelope.payload,
                ) else {
                    continue;
                };
                *deliver_sender_node_id = snd;
                *deliver_src_app_id = src_app;
                *deliver_app_id = app;
                *deliver_endpoint_id = eid;
                // meta-E2E: no ACK key wired on this path yet — DELIVERED
                // for an anonymous message clears the pending entry but
                // earns no reputation (C-09 scoping; full meta-E2E ACK auth
                // is a follow-up).
                return Some(DecryptedForward::unproven(plain, [0u8; 32]));
            }
            self.note_decrypt_failure(
                envelope.sender_node_id,
                "meta-E2E: no mailbox key of ours opens it",
            );
            return None;
        }
        // E2E_MARKER (0xE2): standard E2E — sender in outer envelope.
        if first_byte == Some(veil_proto::E2E_MARKER) {
            let envelope_bytes = &envelope.payload[1..];
            let e2e_env = match veil_proto::E2eEnvelope::decode(envelope_bytes) {
                Ok(e) => e,
                Err(_) => {
                    if let Some(m) = &self.metrics {
                        m.inc_decrypt_failures();
                    }
                    return None;
                }
            };
            for dk_seed in dk_seeds {
                // C-09: the per-message ACK key flows out so the recipient can
                // MAC `content_id` in the DELIVERED frame.
                if let Ok((plain, ack_key)) = veil_e2e::decrypt_with_ack(
                    dk_seed,
                    &envelope.sender_node_id,
                    &envelope.recipient_node_id(),
                    &e2e_env,
                ) {
                    return Some(DecryptedForward::unproven(plain, ack_key));
                }
            }
            // Drop — decrypt failure is not a peer protocol violation
            // (e.g. a sender still using an EK we retired past its window), but
            // count it so operators can detect misconfiguration or active
            // key-mismatch attacks.
            self.note_decrypt_failure(
                envelope.sender_node_id,
                "E2E: no mailbox key of ours opens it — sealed to a key we do not hold",
            );
            return None;
        }
        // No E2E marker — plaintext envelope (legitimate inter-app traffic).
        // No ACK key (non-E2E): DELIVERED clears the entry but earns no reputation.
        Some(DecryptedForward::unproven(
            envelope.payload.clone(),
            [0u8; 32],
        ))
    }

    fn handle_delivery_status(
        &self,
        body: &[u8],
        peer: NodeId,
        ordinary_session: bool,
    ) -> DispatchResult {
        let Ok(status) = DeliveryStatusPayload::decode(body) else {
            return DispatchResult::NoResponse;
        };
        let private = self.relay_delivery_acks.is_some();
        let relayed = status.status == delivery_status::RELAYED_DELIVERED;
        if relayed {
            if !private || !ordinary_session || body.len() != DeliveryStatusPayload::WIRE_SIZE {
                return DispatchResult::NoResponse;
            }
        } else if status.status != delivery_status::DELIVERED {
            return DispatchResult::NoResponse;
        }

        let peer_id = *peer.as_bytes();
        let peer_identity = if private {
            crate::app::sovereign_sender_of(self.session_registry.as_deref(), &peer)
        } else {
            peer_id
        };
        if private
            && (self.app_registry.is_peer_revoked(&peer_id)
                || self.app_registry.is_peer_revoked(&peer_identity))
        {
            return DispatchResult::NoResponse;
        }

        let (hop, src_app_id, authenticated) = {
            let mut pending = lock!(self.pending_ack);
            let Some((_, _, key)) = pending.peek_ack_info(&status.content_id) else {
                drop(pending);
                if relayed {
                    self.return_relay_delivery_ack(&status, peer_id);
                }
                return DispatchResult::NoResponse;
            };
            let authenticated = key != [0; 32];
            // Relayed receipts use a separate MAC domain so a wire-status
            // rewrite cannot turn them into a legacy direct confirmation.
            if (relayed && !authenticated)
                || (authenticated
                    && receipt_mac(&key, &status.content_id, relayed)
                        != blake3::Hash::from(status.mac))
            {
                return DispatchResult::NoResponse;
            }
            if private
                && let Some(recipient) = pending.recipient(&status.content_id)
                && (self.app_registry.is_peer_revoked(&recipient)
                    || (!authenticated && recipient != peer_id && recipient != peer_identity))
            {
                return DispatchResult::NoResponse;
            }
            // Verify and consume under one lock. A duplicate receipt cannot
            // clear a newer registration or credit the relay twice.
            let Some((hop, src_app_id)) = pending.ack_and_get_info(&status.content_id) else {
                return DispatchResult::NoResponse;
            };
            (hop, src_app_id, authenticated)
        };

        // A valid delayed ACK may come back along an earlier attempt's path.
        // Only give P-Net relay credit when it arrived via the tracked hop.
        if authenticated && (!private || hop == peer_id || hop == peer_identity) {
            lock!(self.control_plane.rtt_table()).record_relay_success(hop);
            self.loss_tracker.record_success(hop);
            if let Some(ref rep) = self.reputation {
                let identity_for_rep = self
                    .session_registry
                    .as_ref()
                    .and_then(|sr| lock!(sr).node_id_for_peer(&hop.into()))
                    .unwrap_or(hop);
                lock!(rep).record_relay_success(identity_for_rep.into());
            }
        }
        self.app_registry.route_delivery_stage(
            src_app_id,
            status.content_id,
            delivery_status::DELIVERED,
        );
        DispatchResult::NoResponse
    }

    fn return_relay_delivery_ack(
        &self,
        status: &veil_proto::delivery::DeliveryStatusPayload,
        peer: NodeIdBytes,
    ) {
        let (Some(routes), Some(registry)) = (&self.relay_delivery_acks, &self.session_tx_registry)
        else {
            return;
        };
        let registry = rlock!(registry);
        lock!(routes).return_ack(
            status.content_id,
            peer,
            status.mac,
            veil_util::unix_secs_now_u64(),
            |route| self.enqueue_relay_delivery_ack(&registry, route, status),
        );
    }

    fn enqueue_relay_delivery_ack(
        &self,
        registry: &veil_session::SessionTxRegistry,
        route: &ForwardAck,
        status: &DeliveryStatusPayload,
    ) -> bool {
        !route.is_revoked(&self.app_registry)
            && registry.send_to(
                &route.previous,
                veil_proto::priority::INTERACTIVE,
                delivery_status_frame(status),
            )
    }

    /// 289: register the reassembly manifest for an upcoming chunk set.
    // Legacy direct-chunk frames (`DeliveryMsg::ChunkManifest` / `Chunk`) are
    // obsolete. Large payloads now ride the relay-preserving chunk-envelope path
    // (`handle_chunk_envelope`), where each chunk is an ordinary relayable
    // Forward envelope reassembled into the original addressed envelope. These
    // frame types are no longer emitted by this codebase. Drop them (no peer
    // penalty, for version-skew tolerance) rather than the old
    // reassemble-then-`broadcast_epidemic` behaviour, which flattened an
    // addressed message into an unauthenticated epidemic broadcast to every
    // local app endpoint (that vector is closed here).
    fn handle_chunk_manifest(&self, _body: &[u8]) -> DispatchResult {
        self.logger.warn(
            "chunk.obsolete_frame",
            "dropped obsolete ChunkManifest frame",
        );
        DispatchResult::NoResponse
    }

    fn handle_chunk(&self, _body: &[u8], _peer_id: NodeId) -> DispatchResult {
        self.logger
            .warn("chunk.obsolete_frame", "dropped obsolete Chunk frame");
        DispatchResult::NoResponse
    }

    /// stateless transit relay — deliver locally if addressed to us
    /// otherwise forward along the route_cache next-hop with split-horizon
    /// and self-loop guards plus content-hash dedup.
    fn handle_transit(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        use veil_proto::delivery::TransitFramePayload;
        let tf = match TransitFramePayload::decode(body) {
            Ok(f) => f,
            Err(e) => return DispatchResult::Violation(format!("bad Transit: {e}")),
        };

        // Destination: unwrap the E2E-encrypted envelope and deliver locally.
        if tf.dst_node_id == self.local_node_id {
            // Terminal replay guard: dedup before delivering, using the same
            // 8-byte content_hash → 32-byte key (0xFF marker at byte 8) as the
            // forward path below, so a replayed/duplicated terminal frame is
            // dropped. An all-zero content_hash is treated as unset (no dedup).
            if tf.content_hash != [0u8; 8] {
                let mut dedup_key = [0u8; 32];
                dedup_key[..8].copy_from_slice(&tf.content_hash);
                dedup_key[8] = 0xFF;
                if lock!(self.forward_seen_set).check_and_insert(dedup_key) {
                    return DispatchResult::NoResponse;
                }
            }
            if let Ok((envelope, _)) = veil_proto::delivery::DeliveryEnvelope::decode(&tf.payload)
                && envelope.recipient_node_id() == self.local_node_id
            {
                // Same gate as the Forward terminal path (X/V-01): a transit
                // frame is relayed by construction, so its `sender_node_id` is
                // only ever an identity when the frame came straight from that
                // sender's own session. Nothing here decrypts or verifies it.
                let provenance = terminal_sender_provenance(
                    &envelope.sender_node_id,
                    peer_id,
                    envelope.payload.first() == Some(&veil_proto::META_E2E_MARKER),
                );
                self.app_registry.route_ipc_deliver(
                    envelope.sender_node_id,
                    provenance,
                    envelope.src_app_id,
                    envelope.app_id,
                    envelope.endpoint_id,
                    veil_bufpool::pooled_shared_from_vec(envelope.payload),
                );
            }
            return DispatchResult::NoResponse;
        }
        if tf.ttl == 0 || self.app_registry.is_peer_revoked(&tf.dst_node_id) {
            return DispatchResult::NoResponse;
        }

        // Dedup by content_hash (8-byte → 32-byte key with 0xFF marker byte
        // to avoid collision with real content_ids in the shared ExpiryCache).
        let mut dedup_key = [0u8; 32];
        dedup_key[..8].copy_from_slice(&tf.content_hash);
        dedup_key[8] = 0xFF;
        if lock!(self.forward_seen_set).check_and_insert(dedup_key) {
            return DispatchResult::NoResponse;
        }

        // Split-horizon + self-loop guard before forwarding.
        //
        // Audit batch 2026-05-24 (M3): bind the looked-up hop to a local
        // immediately so the rlock guard is dropped BEFORE we acquire
        // the session_tx_registry wlock.  Rust temporary semantics
        // already drop it at end of statement, but binding makes the
        // intent explicit and survives refactors (e.g. if `lookup()`
        // were to return `&NodeId` instead of `NodeId`).  Lock-asymmetry
        // concern: route_cache is read hot-path frequently; holding a
        // reader across an unrelated wlock would let many writers
        // pile up on the registry — sequential locking avoids the
        // hazard entirely.
        let hop = {
            let cache = rlock!(self.route_cache);
            match cache.lookup(&tf.dst_node_id) {
                Some(h) => h,
                None => return DispatchResult::NoResponse,
            }
            // `cache` (rlock guard) dropped here.
        };
        if &hop == peer_id.as_bytes() || hop == self.local_node_id {
            return DispatchResult::NoResponse;
        }
        let Some(reg) = &self.session_tx_registry else {
            return DispatchResult::NoResponse;
        };

        let fwd = TransitFramePayload {
            ttl: tf.ttl - 1,
            ..tf
        };
        let fwd_bytes = fwd.encode();
        let mut fwd_hdr = veil_proto::header::FrameHeader::new(
            veil_proto::family::FrameFamily::Delivery as u8,
            DeliveryMsg::Transit as u16,
        );
        fwd_hdr.body_len = fwd_bytes.len() as u32;
        // single-allocation frame assembly.
        let frame = veil_proto::codec::encode_frame(&fwd_hdr, &fwd_bytes);
        // count transit-frame forward failures — previously
        // silently dropped, hiding link degradation.
        let sent = rlock!(reg).send_to(&hop, veil_proto::header::priority::INTERACTIVE, frame);
        if !sent && let Some(m) = &self.metrics {
            m.inc_send_to_failed();
        }
        DispatchResult::NoResponse
    }

    /// DHT-routed recursive relay — four-way decision:
    /// (a) terminal delivery if we're the destination; (b) direct forward
    /// if we have a session to the destination; (c) hop-limit exhausted
    /// → mailbox fallback; (d) greedy forward to Kademlia closest.
    fn handle_recursive_relay(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let received_at = std::time::Instant::now();
        let rr = match RecursiveRelayPayload::decode(body) {
            Ok(f) => f,
            Err(e) => return DispatchResult::Violation(format!("bad RecursiveRelay: {e}")),
        };
        if self.app_registry.is_peer_revoked(&rr.dst_node_id) {
            return DispatchResult::NoResponse;
        }

        let relative = match ForwardPayload::wire_lifetime(&rr.payload) {
            Ok(fields) => fields.remaining,
            Err(error) => {
                return DispatchResult::Violation(format!("bad RecursiveRelay Forward: {error}"));
            }
        };
        if relative.is_some_and(|remaining| remaining.is_zero()) {
            return DispatchResult::NoResponse;
        }
        let deadline = relative.and_then(|remaining| received_at.checked_add(remaining));

        // 439.2 / 461.8: dedup by (query_id, dst_node_id
        // originator_pseudonym) to prevent amplification loops. Including
        // the pseudonym blocks the "dedup poisoning" attack where an
        // attacker replays a victim's `(query_id, dst)` pair to suppress
        // the victim's legitimate queries inside the TTL window. Uses
        // BLAKE3 hash XORed with marker 0xFE in byte 0 to stay disjoint
        // from content_id and TransitFrame dedup keys in the shared
        // ExpiryCache.
        {
            let mut hash_input = [0u8; 68]; // 4 (qid) + 32 (dst) + 32 (pseudonym)
            hash_input[..4].copy_from_slice(&rr.query_id.to_be_bytes());
            hash_input[4..36].copy_from_slice(&rr.dst_node_id);
            hash_input[36..68].copy_from_slice(&rr.originator_pseudonym);
            let mut dedup_key: [u8; 32] = *blake3::hash(&hash_input).as_bytes();
            dedup_key[0] ^= 0xFE; // marker to avoid collision with other dedup domains
            if lock!(self.forward_seen_set).check_and_insert(dedup_key) {
                return DispatchResult::NoResponse;
            }
        }

        // (a) Destination reached — unwrap inner ForwardPayload and deliver.
        if rr.dst_node_id == self.local_node_id {
            if let Ok(fwd) = veil_proto::delivery::ForwardPayload::decode(&rr.payload) {
                // Same gate as the Forward terminal path (X/V-01). A recursive
                // relay is DHT-routed through arbitrary intermediates, so the
                // inner envelope's `sender_node_id` is an identity only in the
                // degenerate case where the originator handed it to us itself.
                if let Some(deadline) = deadline {
                    let budget = deadline.saturating_duration_since(std::time::Instant::now());
                    if budget.is_zero()
                        || !self.is_local_delivery_recipient(&fwd.envelope.recipient)
                    {
                        return DispatchResult::NoResponse;
                    }
                    if fwd.envelope.payload.first()
                        == Some(&veil_proto::delivery::CHUNKED_ENVELOPE_MARKER)
                    {
                        self.handle_chunk_envelope(fwd.envelope, peer_id, None, budget);
                    } else {
                        self.terminal_deliver(fwd.envelope, peer_id, None, None);
                    }
                } else {
                    let provenance = terminal_sender_provenance(
                        &fwd.envelope.sender_node_id,
                        peer_id,
                        fwd.envelope.payload.first() == Some(&veil_proto::META_E2E_MARKER),
                    );
                    self.app_registry.route_ipc_deliver(
                        fwd.envelope.sender_node_id,
                        provenance,
                        fwd.envelope.src_app_id,
                        fwd.envelope.app_id,
                        fwd.envelope.endpoint_id,
                        veil_bufpool::pooled_shared_from_vec(fwd.envelope.payload),
                    );
                }
            }
            // Reverse path: originator → peer we received from.
            wlock!(self.route_cache).insert(
                rr.originator_pseudonym,
                *peer_id.as_bytes(),
                1_000,
                rr.hop_count,
            );
            if let Some(m) = &self.metrics {
                m.inc_recursive_relay_delivered();
            }
            return DispatchResult::NoResponse;
        }

        // (b) Direct-session forward: we already have a session to the dst.
        if let Some(reg) = &self.session_tx_registry
            && rlock!(reg).get_sender(&rr.dst_node_id).is_some()
        {
            let mut fwd_hdr = veil_proto::header::FrameHeader::new(
                veil_proto::family::FrameFamily::Delivery as u8,
                DeliveryMsg::Forward as u16,
            );
            fwd_hdr.set_priority(veil_proto::priority::INTERACTIVE);
            fwd_hdr.body_len = rr.payload.len() as u32;
            // single-allocation frame assembly.
            let mut frame = veil_proto::codec::encode_frame(&fwd_hdr, &rr.payload);
            if !ForwardPayload::mark_forwarded(&mut frame) {
                return DispatchResult::NoResponse;
            }
            if let Some(deadline) = deadline {
                let budget = deadline.saturating_duration_since(std::time::Instant::now());
                if budget.as_millis() == 0
                    || !ForwardPayload::set_forward_lifetime(&mut frame, budget)
                {
                    return DispatchResult::NoResponse;
                }
            }
            let queued = rlock!(reg).send_to(
                &rr.dst_node_id,
                veil_proto::header::priority::INTERACTIVE,
                frame,
            );
            if queued {
                wlock!(self.route_cache).insert(
                    rr.originator_pseudonym,
                    *peer_id.as_bytes(),
                    1_000,
                    rr.hop_count,
                );
                if let Some(m) = &self.metrics {
                    m.inc_recursive_relay_delivered();
                }
                return DispatchResult::NoResponse;
            }
            if let Some(m) = &self.metrics {
                m.inc_send_to_failed();
            }
        }

        // (c) Hop limit exhausted — : mailbox fallback removed
        // frame is silently dropped. Async-delivery semantics belong to
        // the application layer now.
        if rr.hop_count == 0 {
            return DispatchResult::NoResponse;
        }

        // (d) Greedy forward to closest reachable Kademlia contact.
        if self.forward_rr_to_closest(&rr, peer_id, deadline) {
            return DispatchResult::NoResponse;
        }

        // (e) No reachable closer node — : drop (was mailbox fallback).
        DispatchResult::NoResponse
    }

    /// Attempt a greedy single-hop forward of a `RecursiveRelayPayload` to
    /// the closest eligible Kademlia contact that admits the frame. Candidates
    /// must have a live session and earned transit reputation.
    fn forward_rr_to_closest(
        &self,
        rr: &RecursiveRelayPayload,
        peer_id: NodeId,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        let reg = match &self.session_tx_registry {
            Some(r) => r,
            None => return false,
        };
        let live_peers = rlock!(reg).active_node_ids();
        let closest = self
            .dht
            .find_closest_nodes_matching(&rr.dst_node_id, 3, |next| {
                next != peer_id.as_bytes()
                    && *next != self.local_node_id
                    && *next != rr.dst_node_id
                    && live_peers.contains(next)
            });
        let reg_guard = rlock!(reg);
        let mut frame = None;
        for next in &closest {
            // skip peers without transit reputation.
            if let Some(ref rep) = self.reputation
                && !lock!(rep).can_transit(&(*next).into())
            {
                continue;
            }
            if !reg_guard.has_session(next) {
                continue;
            }

            let frame = frame.get_or_insert_with(|| {
                encode_recursive_relay_frame(
                    &RecursiveRelayPayload {
                        hop_count: rr.hop_count - 1,
                        ..rr.clone()
                    },
                    deadline,
                )
            });
            let Some(frame) = frame else {
                return false;
            };
            if !reg_guard.send_to_arc(
                next,
                veil_proto::header::priority::INTERACTIVE,
                frame.clone(),
            ) {
                if let Some(m) = &self.metrics {
                    m.inc_send_to_failed();
                }
                continue;
            }
            if let Some(m) = &self.metrics {
                m.inc_recursive_relay_forwarded();
            }
            // the reputation credit was previously fired here
            // right after `send_to` placed the frame in the session buffer —
            // that means a peer with a stuck TCP could farm reputation
            // without ever actually delivering. For DELIVERY_FORWARD the
            // credit is now ACK-gated in the DELIVERED handler; recursive
            // relay has no per-hop ACK, so we drop the signal here entirely
            // rather than leave an unverified credit path.
            return true;
        }
        false
    }
}

fn encode_recursive_relay_frame(
    rr: &RecursiveRelayPayload,
    deadline: Option<std::time::Instant>,
) -> Option<veil_bufpool::PooledShared> {
    let body = rr.encode();
    let mut header = FrameHeader::new(
        FrameFamily::Delivery as u8,
        DeliveryMsg::RecursiveRelay as u16,
    );
    header.body_len = body.len() as u32;
    let mut frame = veil_proto::codec::encode_frame(&header, &body);
    if let Some(deadline) = deadline {
        let budget = deadline.saturating_duration_since(std::time::Instant::now());
        if budget.as_millis() == 0 || !ForwardPayload::set_forward_lifetime(&mut frame, budget) {
            return None;
        }
    }
    Some(veil_bufpool::pooled_shared_from_vec(frame))
}

/// The Forward frame carrying a signed "cannot open" reply to `peer`, handed
/// to `next_hop` for relaying. An ordinary unsealed envelope: the signature
/// inside is the whole of its authenticity, and the reserved `app_id` outside
/// is only what lets the recipient route it without opening anything.
#[cfg(test)]
pub(crate) fn relayed_unopenable_frame(
    local_node_id: [u8; 32],
    peer: [u8; 32],
    next_hop: [u8; 32],
    auth: &veil_proto::AuthAppDeliver,
    created_at: u64,
) -> Vec<u8> {
    recovery_frame(
        local_node_id,
        peer,
        next_hop,
        veil_proto::RATCHET_UNOPENABLE_APP_ID,
        auth.encode(),
        created_at,
    )
}

fn recovery_frame(
    local_node_id: [u8; 32],
    peer: [u8; 32],
    next_hop: [u8; 32],
    app_id: [u8; 32],
    payload: Vec<u8>,
    created_at: u64,
) -> Vec<u8> {
    use rand_core::RngCore;
    let mut content_id = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut content_id);
    let body = ForwardPayload {
        next_hop_node_id: next_hop,
        envelope: DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(peer),
            sender_node_id: local_node_id,
            src_app_id: [0u8; 32],
            app_id,
            endpoint_id: 0,
            content_id,
            created_at,
            ttl_secs: 30,
            payload,
            trace_id: 0,
            require_ack: false,
        },
        relay_hops: 0,
        delivery_attempt: None,
        traffic_class: None,
    }
    .encode();
    let mut hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
    hdr.set_priority(veil_proto::priority::INTERACTIVE);
    hdr.body_len = body.len() as u32;
    veil_proto::codec::encode_frame(&hdr, &body)
}

#[cfg(test)]
mod tests {
    use super::HopAttrs;
    use veil_cfg::NodeId;
    use veil_util::rlock;

    #[test]
    fn partial_shared_link_returns_the_original_keyed_receipt_after_failover() {
        use crate::{CryptoContext, FrameDispatcher, make_test_dispatcher};
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{
            ChunkContentCommitment, ChunkedEnvelopePayload, DeliveryEnvelope,
            DeliveryStatusPayload, ForwardPayload,
        };
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        let (source, destination, app) = ([1; 32], [2; 32], [3; 32]);
        let (shared, previous, alternate, other) = ([4; 32], [5; 32], [6; 32], [7; 32]);
        let mut relay = make_test_dispatcher(veil_cfg::NodeRole::Core);
        relay.local_node_id = shared;
        relay.relay_delivery_acks = Some(Default::default());
        let routes = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let prior_rx = wlock!(routes).register(previous);
        let mut onward_rx = wlock!(routes).register(destination);
        let mut alternate_rx = wlock!(routes).register(alternate);
        relay.session_tx_registry = Some(routes);

        let mut terminal = make_test_dispatcher(veil_cfg::NodeRole::Core);
        terminal.local_node_id = destination;
        terminal.relay_delivery_acks = Some(Default::default());
        let routes = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut receipt_rx = wlock!(routes).register(shared);
        terminal.session_tx_registry = Some(routes);
        let (_endpoint, mut delivered) = terminal.app_registry.register(app, 1, 8);

        let (ek, dk) = veil_e2e::generate_keypair();
        let plaintext = vec![0x3A; 4096];
        let (ciphertext, ack_key) =
            veil_e2e::encrypt_with_ack(&ek, &source, &destination, &plaintext).unwrap();
        terminal.crypto = Arc::new(CryptoContext {
            mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(0, dk, ek)),
            ..(*terminal.crypto).clone()
        });
        let mut sealed = vec![veil_proto::E2E_MARKER];
        sealed.extend(ciphertext.encode());
        let transfer_id = [8; 16];
        let envelope = DeliveryEnvelope {
            recipient: Recipient::any(destination),
            sender_node_id: source,
            src_app_id: [9; 32],
            app_id: app,
            endpoint_id: 1,
            content_id: [0; 32],
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 30,
            payload: Vec::new(),
            trace_id: 0,
            require_ack: false,
        };
        let parts = sealed.chunks(2000).collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        let mut commitment =
            ChunkContentCommitment::new(&envelope, transfer_id, 3, sealed.len() as u32);
        for part in &parts {
            commitment.append(ChunkContentCommitment::leaf(part));
        }
        let content_id = commitment.content_id();
        let send = |dispatcher: &FrameDispatcher, peer, index: usize, carrier_id| {
            let payload = ChunkedEnvelopePayload {
                transfer_id,
                chunk_index: index as u32,
                chunk_count: 3,
                total_size: sealed.len() as u32,
                orig_content_id: content_id,
                require_ack: true,
                data: parts[index].to_vec(),
            }
            .encode_committed();
            let body = ForwardPayload {
                next_hop_node_id: dispatcher.local_node_id,
                envelope: DeliveryEnvelope {
                    payload,
                    content_id: [carrier_id; 32],
                    ..envelope.clone()
                },
                relay_hops: 1,
                delivery_attempt: None,
                traffic_class: None,
            }
            .encode();
            let mut header =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            header.body_len = body.len() as u32;
            dispatcher.dispatch(&header, &body, peer);
        };
        let dispatch_wire = |dispatcher: &FrameDispatcher, peer, frame: &[u8]| {
            dispatcher.dispatch(
                &veil_proto::codec::decode_header(frame).unwrap(),
                &frame[HEADER_SIZE..],
                peer,
            );
        };

        // The shared relay only forwarded the tail on the original pass.
        send(&terminal, other, 0, 10);
        send(&terminal, other, 1, 11);
        send(&relay, previous, 2, 12);
        dispatch_wire(&terminal, shared, &onward_rx.try_recv().unwrap().1);
        assert!(
            matches!(delivered.try_recv(), Ok(veil_app::registry::AppMessage::Deliver { data, .. }) if *data == plaintext)
        );
        let initial_receipt = receipt_rx.try_recv().unwrap().1;
        drop(prior_rx);
        dispatch_wire(&relay, destination, &initial_receipt);
        assert!(alternate_rx.try_recv().is_err());

        for index in 0..3 {
            send(&relay, alternate, index, 20 + index as u8);
            dispatch_wire(&terminal, shared, &onward_rx.try_recv().unwrap().1);
        }
        // Leave fresh receipts in the terminal queue. Only the stored
        // authenticated downstream response can reach the new upstream here.
        let returned = alternate_rx.try_recv().unwrap().1;
        assert_eq!(&*returned, &*initial_receipt);
        let receipt = DeliveryStatusPayload::decode(&returned[HEADER_SIZE..]).unwrap();
        assert_eq!(receipt.content_id, content_id);
        assert_eq!(
            receipt.mac,
            *crate::relay_delivery_ack::receipt_mac(&ack_key, &content_id, true).as_bytes()
        );
        assert!(delivered.try_recv().is_err());
    }

    #[test]
    fn completed_chunks_return_an_ack_on_a_new_path_only_after_matching_the_tag() {
        use crate::{CryptoContext, make_test_dispatcher};
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{
            ChunkedEnvelopePayload, DeliveryEnvelope, DeliveryStatusPayload, ForwardPayload,
            delivery_status,
        };
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        let (sender, destination, app, content) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let (old_hop, new_hop, other_hop) = ([5; 32], [6; 32], [7; 32]);
        let mut dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.local_node_id = destination;
        dispatcher.relay_delivery_acks = Some(Default::default());
        let registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut old_rx = wlock!(registry).register(old_hop);
        let mut new_rx = wlock!(registry).register(new_hop);
        let mut other_rx = wlock!(registry).register(other_hop);
        dispatcher.session_tx_registry = Some(registry);
        let (_app, mut deliveries) = dispatcher.app_registry.register(app, 1, 8);

        let (ek, dk) = veil_e2e::generate_keypair();
        let plain = vec![0xA9; 4096];
        let (encoded, key) =
            veil_e2e::encrypt_with_ack(&ek, &sender, &destination, &plain).unwrap();
        dispatcher.crypto = Arc::new(CryptoContext {
            mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(0, dk, ek)),
            ..(*dispatcher.crypto).clone()
        });
        let mut sealed = vec![veil_proto::E2E_MARKER];
        sealed.extend(encoded.encode());
        let boundary = sealed.len() - 5;
        sealed.extend([0; 16]); // Legacy E2E may carry trailing padding past the tag.
        let chunks = [&sealed[..boundary], &sealed[boundary..]];
        let now = veil_util::unix_secs_now_u64();
        let send = |peer, transfer, index: usize, bytes: &[u8], endpoint_id| {
            let chunk = ChunkedEnvelopePayload {
                transfer_id: [transfer; 16],
                chunk_index: index as u32,
                chunk_count: 2,
                total_size: sealed.len() as u32,
                orig_content_id: content,
                require_ack: true,
                data: bytes.to_vec(),
            };
            let body = ForwardPayload {
                next_hop_node_id: destination,
                envelope: DeliveryEnvelope {
                    recipient: Recipient::any(destination),
                    sender_node_id: sender,
                    src_app_id: [9; 32],
                    app_id: app,
                    endpoint_id,
                    content_id: [0x20 + index as u8; 32],
                    created_at: now,
                    ttl_secs: 30,
                    payload: chunk.encode(),
                    trace_id: 0,
                    require_ack: false,
                },
                relay_hops: 1,
                delivery_attempt: None,
                traffic_class: None,
            }
            .encode();
            let mut header =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            header.body_len = body.len() as u32;
            dispatcher.dispatch(&header, &body, peer);
        };
        send(old_hop, 1, 0, chunks[0], 1);
        send(old_hop, 1, 1, chunks[1], 1);
        assert!(
            matches!(deliveries.try_recv(), Ok(veil_app::registry::AppMessage::Deliver { data, .. }) if *data == plain)
        );
        let original = old_rx.try_recv().unwrap().1;
        let receipt = DeliveryStatusPayload::decode(&original[HEADER_SIZE..]).unwrap();
        assert_eq!(receipt.status, delivery_status::RELAYED_DELIVERED);
        assert_eq!(receipt.content_id, content);
        assert_eq!(
            receipt.mac,
            *crate::relay_delivery_ack::receipt_mac(&key, &content, true).as_bytes()
        );

        send(new_hop, 1, 0, chunks[0], 1);
        send(other_hop, 1, 1, chunks[1], 1);
        send(new_hop, 1, 1, chunks[1], 2);
        assert!(new_rx.try_recv().is_err());
        assert!(other_rx.try_recv().is_err());
        let mut altered = chunks[1].to_vec();
        altered[0] ^= 1;
        send(new_hop, 1, 1, &altered, 1);
        assert!(new_rx.try_recv().is_err());

        // Reassembly alone cannot mint a proof for an older receipt's ID.
        send(other_hop, 2, 0, chunks[0], 1);
        send(other_hop, 2, 1, &altered, 1);
        send(new_hop, 2, 0, chunks[0], 1);
        send(new_hop, 2, 1, &altered, 1);
        assert!(new_rx.try_recv().is_err());
        assert!(other_rx.try_recv().is_err());

        send(new_hop, 1, 1, chunks[1], 1);
        send(new_hop, 1, 0, chunks[0], 1);
        assert_eq!(&*new_rx.try_recv().unwrap().1, &*original);
        assert!(deliveries.try_recv().is_err());
    }

    #[test]
    fn private_relay_ack_follows_the_admitted_neighbor_and_rearms_on_retry() {
        use crate::make_test_dispatcher;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{
            DeliveryEnvelope, DeliveryStatusPayload, ForwardPayload, delivery_status,
        };
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        const SENDER: [u8; 32] = [0xA1; 32];
        const DST: [u8; 32] = [0xB1; 32];
        const CONTENT: [u8; 32] = [0xC1; 32];
        const HOP: [u8; 32] = [0xD1; 32];
        const OTHER: [u8; 32] = [0xD2; 32];
        let mut dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.local_node_id = [0xDD; 32];
        dispatcher.relay_delivery_acks = Some(Default::default());
        let revoked = Arc::new(AtomicBool::new(false));
        let check = Arc::clone(&revoked);
        dispatcher.app_registry = Arc::new(
            veil_app::AppEndpointRegistry::new().with_peer_revocation_check(move |peer| {
                peer == &DST && check.load(Ordering::Relaxed)
            }),
        );
        let registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut upstream = wlock!(registry).register(SENDER);
        let mut downstream = wlock!(registry).register(HOP);
        let _other = wlock!(registry).register(OTHER);
        dispatcher.session_tx_registry = Some(registry);
        wlock!(dispatcher.route_cache).insert(DST, HOP, 100, 2);

        let mut forward = ForwardPayload {
            next_hop_node_id: dispatcher.local_node_id,
            envelope: DeliveryEnvelope {
                recipient: Recipient::any(DST),
                sender_node_id: SENDER,
                src_app_id: [0xA2; 32],
                app_id: [0xB2; 32],
                endpoint_id: 1,
                content_id: CONTENT,
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: vec![veil_proto::E2E_MARKER, 1],
                trace_id: 0,
                require_ack: true,
            },
            relay_hops: 0,
            delivery_attempt: Some(1),
            traffic_class: None,
        };
        let send_forward = |forward: &ForwardPayload| {
            let body = forward.encode();
            let mut header =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            header.body_len = body.len() as u32;
            dispatcher.dispatch(&header, &body, SENDER);
        };
        let ack = DeliveryStatusPayload {
            content_id: CONTENT,
            status: delivery_status::RELAYED_DELIVERED,
            mac: [9; 32],
        }
        .encode();
        let send_ack = |peer| {
            let mut header = FrameHeader::new(
                FrameFamily::Delivery as u8,
                DeliveryMsg::DeliveryStatus as u16,
            );
            header.body_len = ack.len() as u32;
            dispatcher.dispatch(&header, &ack, peer);
        };
        send_ack(HOP);
        assert!(upstream.try_recv().is_err());
        send_forward(&forward);
        assert!(downstream.try_recv().is_ok());
        send_ack(OTHER);
        assert!(upstream.try_recv().is_err());
        send_ack(HOP);
        assert_eq!(&upstream.try_recv().unwrap().1[HEADER_SIZE..], &ack);
        send_ack(HOP);
        assert!(upstream.try_recv().is_err());

        forward.delivery_attempt = Some(2);
        send_forward(&forward);
        assert!(downstream.try_recv().is_ok());
        revoked.store(true, Ordering::Relaxed);
        send_ack(HOP);
        assert!(upstream.try_recv().is_err());
        revoked.store(false, Ordering::Relaxed);
        send_ack(HOP);
        assert_eq!(&upstream.try_recv().unwrap().1[HEADER_SIZE..], &ack);
    }

    #[test]
    fn private_origin_accepts_a_keyed_receipt_once_and_limits_legacy_receipts_to_the_recipient() {
        use crate::make_test_dispatcher;
        use std::sync::Arc;
        use veil_app::registry::AppMessage;
        use veil_proto::delivery::{DeliveryStatusPayload, delivery_status};
        use veil_util::lock;

        let mut dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.relay_delivery_acks = Some(Default::default());
        let hop = [5; 32];
        let recipient = [6; 32];
        let app_id = [7; 32];
        let content_id = [8; 32];
        let key = [9; 32];
        let (_app, mut notices) = dispatcher.app_registry.register(app_id, 1, 8);
        let register = |key| {
            assert!(lock!(dispatcher.pending_ack).register(
                content_id,
                hop,
                recipient,
                app_id,
                key,
                Arc::<[u8]>::from([1u8; 8]),
            ))
        };
        let receipt = |peer, status, mac| {
            let wire = DeliveryStatusPayload {
                content_id,
                status,
                mac,
            }
            .encode();
            dispatcher.handle_delivery_status(&wire, NodeId::from(peer), true);
        };

        register(key);
        let relayed = delivery_status::RELAYED_DELIVERED;
        let direct = delivery_status::DELIVERED;
        let mac = *crate::relay_delivery_ack::receipt_mac(&key, &content_id, true).as_bytes();
        receipt(hop, relayed, [0; 32]);
        receipt(hop, direct, mac);
        assert!(notices.try_recv().is_err());
        receipt(hop, relayed, mac);
        assert!(
            matches!(notices.try_recv(), Ok(AppMessage::DeliveryStage { content_id: id, stage: delivery_status::DELIVERED }) if id == content_id)
        );
        receipt(hop, relayed, mac);
        assert!(notices.try_recv().is_err());

        register([0; 32]);
        receipt(recipient, relayed, [0; 32]);
        receipt(hop, direct, [0; 32]);
        assert!(notices.try_recv().is_err());
        receipt(recipient, direct, [0; 32]);
        assert!(matches!(
            notices.try_recv(),
            Ok(AppMessage::DeliveryStage { .. })
        ));
    }

    #[test]
    fn private_route_miss_retracts_the_stale_hop_without_touching_a_live_alternative() {
        use crate::DispatchResult;
        use std::sync::{Arc, RwLock, atomic::Ordering};
        use veil_proto::{
            codec::decode_header,
            delivery::{DeliveryEnvelope, ForwardPayload},
            header::HEADER_SIZE,
            recipient::Recipient,
        };
        use veil_session::SessionTxRegistry;
        use veil_util::{lock, wlock};

        let mut relay = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        relay.app_registry =
            Arc::new(veil_app::AppEndpointRegistry::new().with_peer_revocation_check(|_| false));
        let key = ed25519_dalek::SigningKey::from_bytes(&[61; 32]);
        let public_key = key.verifying_key().to_bytes();
        Arc::get_mut(&mut relay.crypto).unwrap().local_signing_key = Some(Arc::new(key));
        relay.announce_seq.store(10, Ordering::Relaxed);
        let local = relay.local_node_id;
        let upstream = [62; 32];
        let alternate = [63; 32];
        let dst = [64; 32];
        let mut tx = SessionTxRegistry::with_capacity(8);
        let mut from_relay = tx.register(upstream);
        let mut unrelated = tx.register(alternate);
        let tx = Arc::new(RwLock::new(tx));
        relay.session_tx_registry = Some(Arc::clone(&tx));
        // The only remaining entry points back to the ingress, and cannot
        // carry this frame without a routing loop.
        wlock!(relay.route_cache).insert(dst, upstream, 10_000, 2);
        let forward = ForwardPayload {
            next_hop_node_id: local,
            envelope: DeliveryEnvelope {
                recipient: Recipient::any(dst),
                sender_node_id: upstream,
                src_app_id: [65; 32],
                app_id: [66; 32],
                endpoint_id: 0,
                content_id: [67; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: vec![0x21; 64],
                trace_id: 0,
                require_ack: false,
            },
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let priority = veil_proto::priority::INTERACTIVE;

        // A registered downstream queue may be too full to accept the
        // frame. In that case leave the upstream cache alone.
        wlock!(relay.route_cache).insert(dst, alternate, 20_000, 3);
        while rlock!(tx).send_to(&alternate, priority, vec![7]) {}
        assert!(!relay.admit_relay_forward(
            &forward,
            upstream.into(),
            priority,
            super::ForwardIngress::default(),
            1,
            true,
        ));
        assert!(from_relay.try_recv().is_err());
        while unrelated.try_recv().is_ok() {}
        wlock!(relay.route_cache).invalidate_hop(&dst, &alternate);

        assert!(!relay.admit_relay_forward(
            &forward,
            upstream.into(),
            priority,
            super::ForwardIngress::default(),
            1,
            true,
        ));
        let (_, frame) = from_relay.try_recv().expect("scoped route withdrawal");
        assert!(
            unrelated.try_recv().is_err(),
            "no other neighbour is notified"
        );

        // The ordinary receiver validates the signed withdrawal and keeps
        // all of its other paths. It need not implement the new sender logic.
        let mut receiver = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        receiver.local_node_id = upstream;
        let mut reverse_tx = SessionTxRegistry::new();
        let mut outgoing = reverse_tx.register(alternate);
        receiver.session_tx_registry = Some(Arc::new(RwLock::new(reverse_tx)));
        lock!(receiver.crypto.peer_pubkeys).insert_lru(local, (0, public_key.to_vec()), 32);
        let mut cache = wlock!(receiver.route_cache);
        cache.insert(dst, local, 10_000, 2);
        cache.insert(dst, alternate, 20_000, 3);
        drop(cache);
        let header = decode_header(&frame).unwrap();
        assert!(matches!(
            receiver.dispatch_routing(&header, &frame[HEADER_SIZE..], local.into()),
            DispatchResult::NoResponse
        ));
        assert_eq!(
            rlock!(receiver.route_cache).lookup_all(&dst),
            vec![alternate]
        );
        assert!(
            outgoing.try_recv().is_err(),
            "the withdrawal stops at one hop"
        );
    }

    #[test]
    fn upstream_pressure_requires_authenticated_ingress_and_an_existing_route() {
        use std::sync::{Arc, RwLock};
        use veil_proto::family::{FrameFamily, RoutingMsg};
        use veil_proto::header::FrameHeader;
        use veil_session::dispatcher_sink::DispatcherSink;
        use veil_util::wlock;

        let (peer, alternate, dst) = ([1; 32], [2; 32], [3; 32]);
        let owner = [11; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut peer_rx = registry.register_owned(peer, owner);
        let mut alternate_rx = registry.register(alternate);
        registry.enable_route_pressure_owned(&peer, &owner);
        let registry = Arc::new(RwLock::new(registry));
        let mut relay = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        relay.app_registry =
            Arc::new(veil_app::AppEndpointRegistry::new().with_peer_revocation_check(|_| false));
        relay.session_tx_registry = Some(Arc::clone(&registry));

        let mut header =
            FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RoutePressure as u16);
        header.body_len = dst.len() as u32;
        let hops = [peer, alternate];
        let selection = || rlock!(registry).unpressured_relay_alternative(&hops, true, Some(&dst));
        DispatcherSink::dispatch_on_session(&relay, &header, &dst, peer, &owner);
        assert_eq!(selection(), None);
        wlock!(relay.route_cache).insert(dst, peer, 100, 2);
        wlock!(relay.route_cache).insert(dst, alternate, 200, 2);
        relay.dispatch(&header, &dst, peer);
        DispatcherSink::dispatch_on_session(&relay, &header, &dst, peer, &[12; 32]);
        DispatcherSink::dispatch_on_session(&relay, &header, &dst[..31], peer, &owner);
        assert_eq!(selection(), None);
        DispatcherSink::dispatch_on_session(&relay, &header, &dst, peer, &owner);
        assert_eq!(selection(), Some(1));
        assert_eq!(rlock!(relay.route_cache).lookup_all(&dst), hops);
        assert!(peer_rx.try_recv().is_err());
        assert!(alternate_rx.try_recv().is_err());
    }

    #[test]
    fn private_forward_uses_a_clear_relay_before_the_preferred_queue_is_full() {
        use crate::make_test_dispatcher;
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::header::{HEADER_SIZE, priority::INTERACTIVE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        const SENDER: [u8; 32] = [0xA1; 32];
        const DST: [u8; 32] = [0xC1; 32];
        const A: [u8; 32] = [0xD1; 32];
        const B: [u8; 32] = [0xD2; 32];
        let mut dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.app_registry =
            Arc::new(veil_app::AppEndpointRegistry::new().with_peer_revocation_check(|_| false));
        dispatcher.local_node_id = [0xDD; 32];
        dispatcher.multi_path_enabled = false;
        dispatcher.redundant_send = false;
        let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(8)));
        let a = wlock!(registry).register(A);
        let b = wlock!(registry).register(B);
        dispatcher.session_tx_registry = Some(registry.clone());
        {
            let mut cache = wlock!(dispatcher.route_cache);
            cache.insert(DST, A, 100, 2);
            cache.insert(DST, B, 100, 2);
        }
        let sender = SENDER.into();
        let (mut hops, mut attrs, scores) = dispatcher.gather_relay_candidates(DST, sender);
        assert_eq!(
            dispatcher.apply_ecmp_pinning(&mut hops, &mut attrs, &scores, SENDER, DST),
            2
        );
        let (preferred, mut busy, mut clear) = if hops[0] == A { (A, a, b) } else { (B, b, a) };
        for _ in 0..6 {
            assert!(rlock!(registry).send_to(&preferred, INTERACTIVE, vec![7]));
        }
        let forward = |id| {
            dispatcher.relay_forward(
                ForwardPayload {
                    next_hop_node_id: dispatcher.local_node_id,
                    envelope: DeliveryEnvelope {
                        recipient: Recipient::any(DST),
                        sender_node_id: SENDER,
                        src_app_id: [0xA2; 32],
                        app_id: [0xA3; 32],
                        endpoint_id: 0,
                        content_id: [id; 32],
                        created_at: veil_util::unix_secs_now_u64(),
                        ttl_secs: 30,
                        payload: vec![0x21; 64],
                        trace_id: 0,
                        require_ack: false,
                    },
                    relay_hops: 0,
                    delivery_attempt: None,
                    traffic_class: Some(INTERACTIVE),
                },
                sender,
                INTERACTIVE,
            );
        };
        let content_id = |frame: veil_session::PriorityFrame| {
            ForwardPayload::decode(&frame.1[HEADER_SIZE..])
                .unwrap()
                .envelope
                .content_id
        };

        forward(1);
        assert_eq!(content_id(clear.try_recv().unwrap()), [1; 32]);
        for _ in 0..3 {
            assert_eq!(&*busy.try_recv().unwrap().1, &[7]);
        }
        forward(2);
        assert_eq!(content_id(clear.try_recv().unwrap()), [2; 32]);
        for _ in 0..3 {
            assert_eq!(&*busy.try_recv().unwrap().1, &[7]);
        }
        forward(3);
        assert_eq!(content_id(busy.try_recv().unwrap()), [3; 32]);
        assert!(clear.try_recv().is_err());
        assert_eq!(rlock!(dispatcher.route_cache).lookup_all(&DST), [A, B]);
    }

    #[test]
    fn forwarding_keeps_full_queues_in_the_route_cache_and_checks_revocation() {
        use crate::{DispatchResult, make_test_dispatcher};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE, priority::INTERACTIVE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        const SENDER: [u8; 32] = [0xA1; 32];
        const DST: [u8; 32] = [0xC1; 32];
        const HOP_A: [u8; 32] = [0xD1; 32];
        const HOP_B: [u8; 32] = [0xD2; 32];
        for (multi_path, redundant) in [(false, false), (true, false), (false, true)] {
            let mut dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
            let revoked = Arc::new(AtomicBool::new(false));
            let check = Arc::clone(&revoked);
            dispatcher.app_registry = Arc::new(
                veil_app::AppEndpointRegistry::new().with_peer_revocation_check(move |peer| {
                    peer == &DST && check.load(Ordering::Relaxed)
                }),
            );
            dispatcher.local_node_id = [0xDD; 32];
            dispatcher.multi_path_enabled = multi_path;
            dispatcher.multi_path_min_priority = INTERACTIVE;
            dispatcher.max_parallel_paths = 2;
            dispatcher.redundant_send = redundant;
            let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
            let mut a = wlock!(registry).register(HOP_A);
            let mut b = wlock!(registry).register(HOP_B);
            dispatcher.session_tx_registry = Some(registry.clone());
            {
                let mut cache = wlock!(dispatcher.route_cache);
                cache.insert(DST, HOP_A, 100, 2);
                cache.insert(DST, HOP_B, 100, 2);
            }
            let send = |content| {
                let forward = ForwardPayload {
                    next_hop_node_id: dispatcher.local_node_id,
                    envelope: DeliveryEnvelope {
                        recipient: Recipient::any(DST),
                        sender_node_id: SENDER,
                        src_app_id: [0xA2; 32],
                        app_id: [0xA3; 32],
                        endpoint_id: 0,
                        content_id: [content; 32],
                        created_at: veil_util::unix_secs_now_u64(),
                        ttl_secs: 30,
                        payload: vec![0x21; 64],
                        trace_id: 0,
                        require_ack: false,
                    },
                    relay_hops: 0,
                    delivery_attempt: None,
                    traffic_class: Some(INTERACTIVE),
                };
                let body = forward.encode();
                let mut header =
                    FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
                header.body_len = body.len() as u32;
                assert!(matches!(
                    dispatcher.dispatch(&header, &body, SENDER),
                    DispatchResult::NoResponse
                ));
            };
            let fill = || assert!(rlock!(registry).send_to(&HOP_A, INTERACTIVE, vec![7]));
            fill();
            let single = !multi_path && !redundant;
            if single {
                assert!(rlock!(registry).send_to(&HOP_B, INTERACTIVE, vec![8]));
            }
            send(1);
            assert_eq!(&*a.try_recv().unwrap().1, &[7]);
            let (_, routed) = b.try_recv().unwrap();
            if single {
                assert_eq!(&*routed, &[8]);
            } else {
                assert_eq!(
                    ForwardPayload::decode(&routed[HEADER_SIZE..])
                        .unwrap()
                        .envelope
                        .content_id,
                    [1; 32]
                );
            }
            assert_eq!(
                rlock!(dispatcher.route_cache).lookup_all(&DST),
                [HOP_A, HOP_B]
            );

            drop(b);
            fill();
            send(2);
            assert_eq!(&*a.try_recv().unwrap().1, &[7]);
            assert_eq!(rlock!(dispatcher.route_cache).lookup_all(&DST), [HOP_A]);

            send(3);
            let (lane, routed) = a
                .try_recv()
                .expect("drained cached hop carries the next frame");
            assert_eq!(lane, INTERACTIVE);
            let decoded = ForwardPayload::decode(&routed[HEADER_SIZE..]).unwrap();
            assert_eq!(decoded.next_hop_node_id, HOP_A);
            assert_eq!(decoded.envelope.content_id, [3; 32]);
            revoked.store(true, Ordering::Relaxed);
            send(4);
            assert!(a.try_recv().is_err());
        }
    }

    #[test]
    fn lossy_forward_accepts_one_alternate_copy_after_local_refusal() {
        use std::sync::{Arc, RwLock};
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE, priority::INTERACTIVE};
        use veil_proto::recipient::Recipient;
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        let primary_ingress = [0xA1; 32];
        let alternate_ingress = [0xA2; 32];
        let destination = [0xB1; 32];
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.local_node_id = [0xC1; 32];
        let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
        let mut output = wlock!(registry).register(destination);
        dispatcher.session_tx_registry = Some(Arc::clone(&registry));
        let forward = ForwardPayload {
            next_hop_node_id: dispatcher.local_node_id,
            envelope: DeliveryEnvelope {
                recipient: Recipient::any(destination),
                sender_node_id: [0xD1; 32],
                src_app_id: [0xD2; 32],
                app_id: [0xD3; 32],
                endpoint_id: 1,
                content_id: [0xD4; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: vec![7; 64],
                trace_id: 0,
                require_ack: false,
            },
            relay_hops: 1,
            delivery_attempt: None,
            traffic_class: Some(INTERACTIVE),
        };
        let dispatch_at = |packet: &ForwardPayload, ingress, relative_secs: Option<u64>| {
            let body = packet.encode();
            let mut header =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            header.body_len = body.len() as u32;
            let mut frame = veil_proto::codec::encode_frame(&header, &body);
            if let Some(seconds) = relative_secs {
                assert!(ForwardPayload::set_forward_lifetime(
                    &mut frame,
                    std::time::Duration::from_secs(seconds),
                ));
            }
            let (header, body) = frame.split_at(HEADER_SIZE);
            assert!(matches!(
                dispatcher.dispatch(
                    &veil_proto::codec::decode_header(header).unwrap(),
                    body,
                    ingress
                ),
                crate::DispatchResult::NoResponse
            ));
        };
        let dispatch = |packet: &ForwardPayload, ingress| dispatch_at(packet, ingress, None);
        let fill = || assert!(rlock!(registry).send_to(&destination, INTERACTIVE, vec![9]));
        let mut alternate = ForwardPayload {
            relay_hops: 2,
            ..forward.clone()
        };

        fill();
        dispatch_at(&forward, primary_ingress, Some(5));
        assert_eq!(&*output.try_recv().unwrap().1, &[9]);
        dispatch(&forward, primary_ingress);
        assert!(
            output.try_recv().is_err(),
            "the same ingress is still deduplicated"
        );
        alternate.envelope.payload[0] = 4;
        dispatch(&alternate, alternate_ingress);
        assert!(
            output.try_recv().is_err(),
            "the alternate must carry the original envelope"
        );
        alternate.envelope.payload[0] = 7;
        dispatch_at(&alternate, alternate_ingress, Some(30));
        let (lane, bytes) = output
            .try_recv()
            .expect("a later copy can use the drained queue");
        assert_eq!(lane, INTERACTIVE);
        let delivered = ForwardPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert_eq!(delivered.envelope.payload, forward.envelope.payload);
        assert_eq!(delivered.relay_hops, alternate.relay_hops + 1);
        let lifetime = ForwardPayload::frame_lifetime(&bytes).unwrap();
        assert!(
            lifetime
                .remaining
                .is_some_and(|budget| budget <= std::time::Duration::from_secs(5))
        );
        dispatch(&alternate, [0xA3; 32]);
        assert!(
            output.try_recv().is_err(),
            "admitted work is deduplicated across paths"
        );

        let mut next = forward.clone();
        next.envelope.content_id = [0xD5; 32];
        fill();
        dispatch(&next, primary_ingress);
        dispatch(&next, alternate_ingress);
        assert_eq!(&*output.try_recv().unwrap().1, &[9]);
        dispatch(&next, [0xA3; 32]);
        assert!(
            output.try_recv().is_err(),
            "a failed alternate spends the one retry"
        );

        next.envelope.content_id = [0xD6; 32];
        next.traffic_class = None;
        fill();
        dispatch(&next, primary_ingress);
        assert_eq!(&*output.try_recv().unwrap().1, &[9]);
        dispatch(&next, alternate_ingress);
        assert!(
            output.try_recv().is_err(),
            "ordered forwarding keeps the original rules"
        );
    }

    /// audit cycle-3 (M1): ECMP flow-pinning must be deterministic per flow
    /// regardless of the upstream weighted shuffle, keep the equal-cost group at
    /// the front, and permute `hop_attrs` in lockstep with `candidates`.
    #[test]
    fn ecmp_pinning_deterministic_group_front_attrs_parallel() {
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let mk = |rtt: u32| HopAttrs {
            hop_count: 1,
            rtt_ms: rtt,
            congestion: 0,
            confidence: 1.0,
            battery: 0,
            jitter_ms: 0.0,
            bandwidth_class: 0,
            relay_success_ema: 1.0,
            relay_attempts: 0,
        };
        let (h1, h2, h3, h4) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
        // h1/h2/h3 equal-cost (ECMP group); h4 far worse-cost (excluded).
        let scores = vec![(h1, 100u32), (h2, 100), (h3, 100), (h4, 1_000_000)];
        let (sender, dst) = ([9u8; 32], [8u8; 32]);
        // rtt encodes hop identity so we can check the parallel permutation.
        let rtt_of = |h: [u8; 32]| -> u32 {
            if h == h1 {
                11
            } else if h == h2 {
                22
            } else if h == h3 {
                33
            } else {
                44
            }
        };

        // Run A — one input order.
        let mut ca = vec![h1, h2, h3, h4];
        let mut aa = vec![mk(11), mk(22), mk(33), mk(44)];
        let g = disp.apply_ecmp_pinning(&mut ca, &mut aa, &scores, sender, dst);
        assert_eq!(g, 3, "three equal-cost members form the group");
        assert_eq!(ca[3], h4, "worse-cost hop trails the group");
        assert!(ca[..3].contains(&h1) && ca[..3].contains(&h2) && ca[..3].contains(&h3));
        assert_ne!(ca[0], h4, "primary hop is an ECMP member");
        for i in 0..ca.len() {
            assert_eq!(aa[i].rtt_ms, rtt_of(ca[i]), "attrs parallel at {i}");
        }

        // Run B — DIFFERENT input order (simulating the weighted shuffle), same flow.
        let mut cb = vec![h4, h3, h1, h2];
        let mut ab = vec![mk(44), mk(33), mk(11), mk(22)];
        disp.apply_ecmp_pinning(&mut cb, &mut ab, &scores, sender, dst);
        assert_eq!(
            ca[0], cb[0],
            "flow-pinned primary hop is identical across input orders (determinism)"
        );
        for i in 0..cb.len() {
            assert_eq!(ab[i].rtt_ms, rtt_of(cb[i]), "attrs parallel (B) at {i}");
        }
    }

    /// Standalone implementation of the effective_score formula so that tests
    /// can exercise jitter/bandwidth/reputation scoring without going through relay_forward.
    #[allow(clippy::too_many_arguments)]
    fn effective_score(
        rtt_ms: u32,
        jitter_ms: f64,
        congestion: u8,
        hop_count: u8,
        battery: u8,
        bandwidth_class: u8,
        traffic_class: u8,
        relay_success_ema: f32,
        relay_attempts: u32,
        jitter_penalty_weight: f64,
        jitter_threshold_ms: f64,
        narrow_bw_penalty: f64,
        bat_thresh_low: u8,
        bat_thresh_medium: u8,
        bat_penalty_low: f64,
        bat_penalty_medium: f64,
        relay_rep_min_attempts: u32,
        relay_rep_threshold: f32,
        relay_rep_penalty: f64,
    ) -> f64 {
        use veil_proto::header::TrafficClass;
        use veil_routing::probe::BandwidthClass;
        let rtt = rtt_ms as f64;
        let cong_norm = congestion as f64 / 255.0;
        let hops = hop_count as f64;
        let bat_penalty = if battery == 0 {
            0.0
        } else if battery <= bat_thresh_low {
            bat_penalty_low
        } else if battery <= bat_thresh_medium {
            bat_penalty_medium
        } else {
            0.0
        };
        let is_realtime = traffic_class == TrafficClass::RealTime as u8;
        let is_bulk_or_bg = traffic_class == TrafficClass::Bulk as u8
            || traffic_class == TrafficClass::Background as u8;
        let jitter_weight = if is_realtime {
            jitter_penalty_weight * 2.0
        } else {
            jitter_penalty_weight
        };
        let jitter_penalty = jitter_weight * (jitter_ms - jitter_threshold_ms).max(0.0);
        let bw_penalty = if is_bulk_or_bg && bandwidth_class == BandwidthClass::Narrow as u8 {
            narrow_bw_penalty
        } else {
            0.0
        };
        let rep_penalty = if relay_attempts >= relay_rep_min_attempts
            && relay_success_ema < relay_rep_threshold
        {
            relay_rep_penalty
        } else {
            1.0
        };
        (rtt + 1.0 + jitter_penalty)
            * (1.0 + 2.0 * cong_norm)
            * (1.0 + 0.1 * hops)
            * (1.0 + bat_penalty)
            * (1.0 + bw_penalty)
            * rep_penalty
    }

    /// Convenience wrapper using all-defaults for relay reputation params.
    fn score_with_defaults(
        rtt_ms: u32,
        jitter_ms: f64,
        bandwidth_class: u8,
        traffic_class: u8,
        relay_success_ema: f32,
        relay_attempts: u32,
    ) -> f64 {
        let d = veil_cfg::RoutingConfig::default();
        effective_score(
            rtt_ms,
            jitter_ms,
            0,
            0,
            0,
            bandwidth_class,
            traffic_class,
            relay_success_ema,
            relay_attempts,
            d.jitter_penalty_weight,
            d.jitter_threshold_ms as f64,
            d.narrow_bandwidth_bulk_penalty,
            d.battery_threshold_low,
            d.battery_threshold_medium,
            d.battery_penalty_low,
            d.battery_penalty_medium,
            d.relay_reputation_min_attempts,
            d.relay_reputation_threshold,
            d.relay_reputation_penalty,
        )
    }

    /// 216.5: High-jitter low-RTT path loses to low-jitter higher-RTT path at REALTIME priority.
    #[test]
    fn jitter_penalty_realtime_prefers_low_jitter() {
        let tc_rt = veil_proto::header::TrafficClass::RealTime as u8;
        let score_a = score_with_defaults(20, 30.0, 0, tc_rt, 1.0, 0); // RTT=20, jitter=30
        let score_b = score_with_defaults(25, 5.0, 0, tc_rt, 1.0, 0); // RTT=25, jitter=5
        assert!(
            score_b < score_a,
            "REALTIME: low-jitter RTT=25ms (score={score_b:.1}) must beat high-jitter RTT=20ms (score={score_a:.1})"
        );
    }

    /// 216.10: BULK traffic prefers WIDE bandwidth path over NARROW even when NARROW has lower RTT.
    #[test]
    fn narrow_bandwidth_penalty_bulk_prefers_wide() {
        use veil_routing::probe::BandwidthClass;
        let tc_bulk = veil_proto::header::TrafficClass::Bulk as u8;
        let score_wide = score_with_defaults(30, 0.0, BandwidthClass::Wide as u8, tc_bulk, 1.0, 0);
        let score_narrow =
            score_with_defaults(20, 0.0, BandwidthClass::Narrow as u8, tc_bulk, 1.0, 0);
        assert!(
            score_wide < score_narrow,
            "BULK: WIDE RTT=30ms (score={score_wide:.1}) must beat NARROW RTT=20ms (score={score_narrow:.1})"
        );
    }

    /// 219.4: ForwardSeenSet deduplicates a second arrival of the same content_id.
    ///
    /// Simulates what happens when two parallel paths both deliver the same frame
    /// to the same relay node: the second should be silently dropped.
    #[test]
    fn forward_seen_set_deduplicates_second_arrival() {
        use crate::ForwardSeenSet;
        use std::time::Duration;
        let mut seen = ForwardSeenSet::new(Duration::from_secs(60), 1024);
        let content_id = [0xAAu8; 32];
        // First arrival: not yet seen → should be inserted (returns false = new).
        assert!(
            !seen.check_and_insert(content_id),
            "first arrival must not be a duplicate"
        );
        // Second arrival: already seen → duplicate (returns true).
        assert!(
            seen.check_and_insert(content_id),
            "second arrival must be detected as duplicate"
        );
    }

    #[test]
    fn numbered_delivery_attempts_cross_a_relay_once_each_and_stay_bounded() {
        use crate::{DispatchResult, make_test_dispatcher};
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let peer = [0xA1; 32];
        let content_id = [0xC1; 32];
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any([0xB1; 32]),
            sender_node_id: peer,
            src_app_id: [0xA2; 32],
            app_id: [0xB2; 32],
            endpoint_id: 7,
            content_id,
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 60,
            payload: vec![1, 2, 3],
            trace_id: 0,
            require_ack: true,
        };
        let mut forward = ForwardPayload {
            next_hop_node_id: [0xD1; 32],
            envelope,
            relay_hops: 0,
            delivery_attempt: Some(1),
            traffic_class: None,
        };
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let peer = NodeId::from(peer);

        for attempt in 1..=veil_proto::budget::MAX_DELIVERY_ATTEMPTS as u8 {
            forward.delivery_attempt = Some(attempt);
            assert!(matches!(
                dispatcher.check_relay_preconditions(&forward, peer, false, &mut None),
                Ok((1, false))
            ));
            assert!(matches!(
                dispatcher.check_relay_preconditions(&forward, peer, false, &mut None),
                Err(DispatchResult::NoResponse)
            ));
        }

        forward.delivery_attempt =
            Some(u8::try_from(veil_proto::budget::MAX_DELIVERY_ATTEMPTS).unwrap() + 1);
        assert!(matches!(
            dispatcher.check_relay_preconditions(&forward, peer, false, &mut None),
            Err(DispatchResult::Violation(_))
        ));

        // Stripping the extension cannot buy an extra legacy forwarding pass.
        forward.delivery_attempt = None;
        assert!(matches!(
            dispatcher.check_relay_preconditions(&forward, peer, false, &mut None),
            Err(DispatchResult::NoResponse)
        ));

        // Attempt ordinals are meaningful only for ACK-tracked envelopes.
        forward.envelope.content_id = [0xC2; 32];
        forward.envelope.require_ack = false;
        forward.delivery_attempt = Some(1);
        assert!(matches!(
            dispatcher.check_relay_preconditions(&forward, peer, false, &mut None),
            Err(DispatchResult::Violation(_))
        ));
    }

    /// A transport hint survives re-encoding for datagram compatibility, but
    /// never changes relay scheduling priority, including at the final hop.
    #[test]
    fn relay_preserves_transport_hint_without_granting_priority() {
        use crate::DispatchResult;
        use crate::make_test_dispatcher;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;
        use veil_session::SessionTxRegistry;

        let sender_peer = [0xB1u8; 32];
        let dst = [0xC1u8; 32];

        let mut disp = make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = [0xDDu8; 32]; // we are an intermediate relay
        let tx = std::sync::Arc::new(std::sync::RwLock::new(SessionTxRegistry::new()));
        disp.session_tx_registry = Some(std::sync::Arc::clone(&tx));
        // Live direct session to the recipient — the exact path that used to
        // hardcode Interactive.
        let mut frame_rx = tx.write().unwrap().register(dst);

        let mk_frame = |content: u8, tc: Option<u8>| {
            let envelope = DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any(dst),
                sender_node_id: sender_peer,
                src_app_id: [0xA1u8; 32],
                app_id: [0xA2u8; 32],
                endpoint_id: 7,
                content_id: [content; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: vec![0x01; 64],
                trace_id: 0,
                require_ack: false,
            };
            let fwd = ForwardPayload {
                next_hop_node_id: dst,
                envelope,
                relay_hops: 0,
                delivery_attempt: None,
                traffic_class: tc,
            };
            let body = fwd.encode();
            let mut hdr =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            hdr.body_len = body.len() as u32;
            (hdr, body)
        };

        // Legacy REALTIME → neutral queue and neutral downstream transport hint.
        let (hdr, body) = mk_frame(0x51, Some(veil_proto::header::priority::REALTIME));
        let r = disp.dispatch(&hdr, &body, sender_peer);
        assert!(matches!(r, DispatchResult::NoResponse), "got {r:?}");
        let (priority, bytes) = frame_rx.try_recv().expect("relayed frame expected");
        assert_eq!(priority, veil_proto::header::priority::INTERACTIVE);
        assert_eq!(
            veil_proto::codec::decode_header(&bytes).unwrap().priority(),
            veil_proto::header::priority::INTERACTIVE, // neutral on legacy relays too
        );
        let relayed = ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..]).unwrap();
        assert_eq!(
            relayed.traffic_class,
            Some(veil_proto::header::priority::INTERACTIVE),
            "legacy priority must become a neutral transport hint",
        );

        // Unmarked legacy frame → INTERACTIVE, even though the frame header's
        // priority bits read 0 (= REALTIME) on every legacy sender.
        let (hdr, body) = mk_frame(0x52, None);
        assert!(matches!(
            disp.dispatch(&hdr, &body, sender_peer),
            DispatchResult::NoResponse
        ));
        let (priority, bytes) = frame_rx.try_recv().expect("relayed frame expected");
        assert_eq!(priority, veil_proto::header::priority::INTERACTIVE);
        let relayed = ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..]).unwrap();
        assert_eq!(relayed.traffic_class, None);

        for class in 1..=3 {
            let (hdr, body) = mk_frame(0x60 + class, Some(class));
            assert!(matches!(
                disp.dispatch(&hdr, &body, sender_peer),
                DispatchResult::NoResponse,
            ));
            let (priority, bytes) = frame_rx.try_recv().expect("relayed frame expected");
            assert_eq!(priority, veil_proto::header::priority::INTERACTIVE);
            assert_eq!(
                veil_proto::codec::decode_header(&bytes).unwrap().priority(),
                veil_proto::header::priority::INTERACTIVE, // neutral on legacy relays too
            );
            let relayed =
                ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..]).unwrap();
            assert_eq!(relayed.traffic_class, (class == 1).then_some(1));
        }
    }

    /// Terminal DELIVERY_FORWARD replay guard: two identical terminal Forward
    /// frames (same non-zero `content_id`) addressed to the local node must
    /// result in exactly ONE app delivery — the second is silently dropped by
    /// the content_id dedup at the start of `terminal_deliver`.
    #[test]
    fn terminal_forward_deduplicates_replayed_frame() {
        use crate::DispatchResult;
        use crate::make_test_dispatcher;
        use veil_app::registry::AppMessage;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let sender_id = [0xAAu8; 32];
        let recipient_id = [0xBBu8; 32];
        let dst_app_id = [0xCCu8; 32];
        let dst_endpoint_id = 0xC0DEu32;

        let mut disp = make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = recipient_id;

        // Register the destination endpoint so a terminal delivery lands in a
        // receiver we can drain. `_handle` must stay in scope (drop unregisters).
        let (_handle, mut endpoint_rx) =
            disp.app_registry.register(dst_app_id, dst_endpoint_id, 16);

        // Plaintext envelope (first payload byte must NOT be an E2E marker) with
        // a fresh timestamp (so the cheap TTL pre-check passes) and a non-zero
        // content_id (zero is the unset sentinel that bypasses dedup).
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(recipient_id),
            sender_node_id: sender_id,
            src_app_id: [0xA1u8; 32],
            app_id: dst_app_id,
            endpoint_id: dst_endpoint_id,
            content_id: [0x77u8; 32],
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 3600,
            payload: vec![0x01, 0x02, 0x03],
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: recipient_id,
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let body = fwd.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        hdr.body_len = body.len() as u32;

        // First arrival: delivered.
        let r1 = disp.dispatch(&hdr, &body, sender_id);
        assert!(
            matches!(r1, DispatchResult::NoResponse),
            "first terminal Forward must deliver (NoResponse), got {r1:?}",
        );
        // Replay (byte-identical): dropped by content_id dedup.
        let r2 = disp.dispatch(&hdr, &body, sender_id);
        assert!(
            matches!(r2, DispatchResult::NoResponse),
            "replayed terminal Forward must be silently dropped, got {r2:?}",
        );

        // Exactly one Deliver reached the endpoint.
        match endpoint_rx.try_recv() {
            Ok(AppMessage::Deliver {
                app_id,
                endpoint_id,
                data,
                ..
            }) => {
                assert_eq!(app_id, dst_app_id);
                assert_eq!(endpoint_id, dst_endpoint_id);
                assert_eq!(data.as_ref(), &[0x01, 0x02, 0x03]);
            }
            other => panic!("first arrival must enqueue exactly one Deliver, got {other:?}"),
        }
        assert!(
            endpoint_rx.try_recv().is_err(),
            "replayed terminal Forward must NOT produce a second delivery",
        );
    }

    #[test]
    fn sovereign_forward_delivers_to_identity_and_respects_instance_and_reload() {
        use std::sync::Arc;
        use veil_proto::recipient::Recipient;
        use veil_util::wlock;
        let identity = XV01_RECIPIENT;
        let device = [0xD1; 32];
        let instance = [0xD2; 16];
        let (mut disp, _handle, mut rx) = xv01_dispatcher();
        disp.local_node_id = device;
        let current = Arc::new(std::sync::RwLock::new(Some(Recipient::specific(
            identity, instance,
        ))));
        disp.local_recipient = Some(Arc::new({
            let current = Arc::clone(&current);
            move || *rlock!(current)
        }));
        let (ek, dk) = veil_e2e::generate_keypair();
        disp.crypto = Arc::new(crate::CryptoContext {
            mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(0, dk, ek)),
            ..(*disp.crypto).clone()
        });
        // The encryption binds the sovereign recipient, not the transport device.
        let sender = [0xA1; 32];
        let plain = b"identity-addressed call control";
        let sealed = veil_e2e::encrypt(&ek, &sender, &identity, plain).unwrap();
        let mut payload = vec![veil_proto::E2E_MARKER];
        payload.extend_from_slice(&sealed.encode());
        let (hdr, body) = xv01_terminal_frame(sender, 1, [0x81; 32], payload);
        disp.dispatch(&hdr, &body, [0xEE; 32]);
        assert_eq!(xv01_take_delivery(&mut rx).2, plain);
        disp.dispatch(&hdr, &body, [0xEE; 32]);
        assert!(
            rx.try_recv().is_err(),
            "relay duplicates must stay deduplicated"
        );
        assert!(disp.is_local_delivery_recipient(&Recipient::any(identity)));
        assert!(disp.is_local_delivery_recipient(&Recipient::all(identity)));
        assert!(disp.is_local_delivery_recipient(&Recipient::specific(identity, instance)));
        assert!(!disp.is_local_delivery_recipient(&Recipient::specific(identity, [0xD3; 16])));
        assert!(!disp.is_local_delivery_recipient(&Recipient::any([0xF1; 32])));
        // Promoting or changing the document updates the already-running dispatcher.
        *wlock!(current) = Some(Recipient::specific([0xF1; 32], [0xF2; 16]));
        assert!(!disp.is_local_delivery_recipient(&Recipient::any(identity)));
        assert!(disp.is_local_delivery_recipient(&Recipient::specific([0xF1; 32], [0xF2; 16])));
        assert!(disp.is_local_delivery_recipient(&Recipient::any(device)));
    }

    /// audit cycle-8 F9 — the replay-critical content_id dedup
    /// (`forward_seen_content`) must be isolated from the floodable relay
    /// domains (`forward_seen_set`): a flood that overflows the relay cache by
    /// far more than its capacity must NOT evict a recorded content_id and
    /// re-open the payload-replay window within the TTL.
    #[test]
    fn content_dedup_survives_relay_seen_set_flood() {
        use crate::make_test_dispatcher;
        use veil_util::lock;

        let disp = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let content_id = [0x77u8; 32];
        // Record a content_id in the isolated terminal cache (new → false).
        assert!(!lock!(disp.forward_seen_content).check_and_insert(content_id));

        // Flood the relay/loop-suppression cache well past its 10_000 test cap.
        for i in 0..20_000u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            k[31] = 0xFD; // floodable relay-path domain tag
            lock!(disp.forward_seen_set).check_and_insert(k);
        }

        // The content_id is still present → replayed payload would be dropped.
        assert!(
            lock!(disp.forward_seen_content).check_and_insert(content_id),
            "content_id must survive a relay-domain flood (F9 isolation)"
        );
    }

    /// H-B end-to-end: a payload larger than `MAX_ENVELOPE_PAYLOAD`, split into
    /// relay-chunked envelopes (as the IPC sender does), is reassembled at the
    /// destination and delivered ONCE to the addressed app endpoint with the
    /// full original bytes — i.e. `app_id`/`endpoint_id` and message integrity
    /// are preserved (the old path flattened this into a lossy epidemic broadcast).
    #[test]
    fn relay_chunked_envelope_reassembles_and_delivers_once() {
        use crate::make_test_dispatcher;
        use veil_app::registry::AppMessage;
        use veil_proto::budget::MAX_CHUNK_PAYLOAD;
        use veil_proto::delivery::{
            ChunkedEnvelopePayload, DeliveryEnvelope, ForwardPayload, MAX_ENVELOPE_PAYLOAD,
        };
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let sender_id = [0xAAu8; 32];
        let recipient_id = [0xBBu8; 32];
        let dst_app_id = [0xCCu8; 32];
        let dst_endpoint_id = 0xC0DEu32;

        let mut disp = make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = recipient_id;
        let (_handle, mut endpoint_rx) =
            disp.app_registry.register(dst_app_id, dst_endpoint_id, 16);

        // Original plaintext message just over the single-envelope limit so it
        // genuinely requires chunking. First byte must not be an E2E/chunk marker.
        let total = MAX_ENVELOPE_PAYLOAD + 50_000;
        let original: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
        assert!(original[0] < 0xE2);

        let pieces: Vec<&[u8]> = original.chunks(MAX_CHUNK_PAYLOAD).collect();
        let chunk_count = pieces.len() as u32;
        assert!(chunk_count > 1, "test must span multiple chunks");
        let transfer_id = [0x5Au8; 16];
        let orig_content_id = [0x77u8; 32];

        // Deliver every chunk-envelope as an ordinary terminal Forward (out of
        // order, to exercise index-based reassembly).
        let mut order: Vec<usize> = (0..pieces.len()).collect();
        order.rotate_left(1); // 1,2,...,0 — last chunk arrives last but not first

        for &i in &order {
            let wrapper = ChunkedEnvelopePayload {
                transfer_id,
                chunk_index: i as u32,
                chunk_count,
                total_size: total as u32,
                orig_content_id,
                require_ack: false,
                data: pieces[i].to_vec(),
            }
            .encode();
            let mut cid = [0u8; 32];
            cid[..8].copy_from_slice(&(i as u64).to_be_bytes());
            cid[8] = 1; // ensure non-zero, distinct per chunk
            let envelope = DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any(recipient_id),
                sender_node_id: sender_id,
                src_app_id: [0xA1u8; 32],
                app_id: dst_app_id,
                endpoint_id: dst_endpoint_id,
                content_id: cid,
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 3600,
                payload: wrapper,
                trace_id: 0,
                require_ack: false,
            };
            let body = ForwardPayload {
                next_hop_node_id: recipient_id,
                envelope,
                relay_hops: 0,
                delivery_attempt: None,
                traffic_class: None,
            }
            .encode();
            let mut hdr =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
            hdr.body_len = body.len() as u32;
            disp.dispatch(&hdr, &body, sender_id);
        }

        // Exactly one Deliver, carrying the full reassembled payload.
        match endpoint_rx.try_recv() {
            Ok(AppMessage::Deliver {
                app_id,
                endpoint_id,
                data,
                ..
            }) => {
                assert_eq!(app_id, dst_app_id);
                assert_eq!(endpoint_id, dst_endpoint_id);
                assert_eq!(data.as_ref().len(), total, "reassembled length mismatch");
                assert_eq!(
                    data.as_ref(),
                    original.as_slice(),
                    "reassembled bytes mismatch"
                );
            }
            other => panic!("expected one reassembled Deliver, got {other:?}"),
        }
        assert!(
            endpoint_rx.try_recv().is_err(),
            "chunked transfer must deliver exactly once",
        );
    }

    // ── X/V-01: sender binding, checked WHERE THE DECISION IS MADE ──────────
    //
    // The defect these cover was never a missing predicate — the binding check
    // existed, in `check_relay_preconditions`. It was that the terminal path
    // (a Forward addressed to US, i.e. the normal chat path) never calls it,
    // and that the one gate it did guard keyed off `relay_hops`, a byte the
    // sender writes. So every assertion below is made on the OUTCOME at the
    // endpoint: what the app was told about the sender, and what the route
    // cache learned. A test that only exercised the helper would pass against
    // the vulnerable build.

    const XV01_RECIPIENT: [u8; 32] = [0xBBu8; 32];
    const XV01_APP: [u8; 32] = [0xCCu8; 32];
    const XV01_ENDPOINT: u32 = 0xC0DE;

    /// A dispatcher that IS `XV01_RECIPIENT`, with the destination endpoint
    /// bound so terminal deliveries land somewhere we can drain.
    fn xv01_dispatcher() -> (
        crate::FrameDispatcher,
        veil_app::registry::EndpointHandle,
        tokio::sync::mpsc::Receiver<veil_app::registry::AppMessage>,
    ) {
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = XV01_RECIPIENT;
        let (handle, rx) = disp.app_registry.register(XV01_APP, XV01_ENDPOINT, 16);
        (disp, handle, rx)
    }

    /// One terminal `DELIVERY_FORWARD`: an envelope addressed to us that
    /// CLAIMS `claimed_sender` and stamps itself with `relay_hops`.
    fn xv01_terminal_frame(
        claimed_sender: [u8; 32],
        relay_hops: u8,
        content_id: [u8; 32],
        payload: Vec<u8>,
    ) -> (veil_proto::header::FrameHeader, Vec<u8>) {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(XV01_RECIPIENT),
            sender_node_id: claimed_sender,
            src_app_id: [0xA1u8; 32],
            app_id: XV01_APP,
            endpoint_id: XV01_ENDPOINT,
            content_id,
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 3600,
            payload,
            trace_id: 0,
            require_ack: false,
        };
        let body = ForwardPayload {
            next_hop_node_id: XV01_RECIPIENT,
            envelope,
            relay_hops,
            delivery_attempt: None,
            traffic_class: None,
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        hdr.body_len = body.len() as u32;
        (hdr, body)
    }

    /// Drain the single `Deliver` a terminal arrival must produce and return
    /// `(src_node_id, provenance, payload)`.
    fn xv01_take_delivery(
        rx: &mut tokio::sync::mpsc::Receiver<veil_app::registry::AppMessage>,
    ) -> ([u8; 32], veil_app::registry::SenderProvenance, Vec<u8>) {
        match rx.try_recv() {
            Ok(veil_app::registry::AppMessage::Deliver {
                src_node_id,
                provenance,
                data,
                ..
            }) => (src_node_id, provenance, data.as_ref().to_vec()),
            other => panic!("expected exactly one Deliver, got {other:?}"),
        }
    }

    /// X/V-01, the attack itself: any node on the network hands the victim a
    /// Forward naming one of the victim's accepted contacts. It must NOT reach
    /// the app as that contact's authenticated message, and it must NOT teach
    /// the route cache that the contact lives behind the attacker (which would
    /// route all of the victim's later traffic for that contact through them).
    #[test]
    fn spoofed_terminal_sender_is_not_authenticated_and_teaches_no_route() {
        use veil_app::registry::SenderProvenance;

        let contact = [0xAAu8; 32]; // a contact the victim already accepted
        let attacker = [0xEEu8; 32]; // any node; there is no peer allow-list

        let (disp, _handle, mut rx) = xv01_dispatcher();
        let (hdr, body) = xv01_terminal_frame(contact, 0, [0x71u8; 32], vec![0x01, 0x02, 0x03]);
        disp.dispatch(&hdr, &body, attacker);

        let (src, provenance, payload) = xv01_take_delivery(&mut rx);
        assert_eq!(src, contact, "the frame's claim is still what it claimed");
        assert_eq!(payload, vec![0x01, 0x02, 0x03]);
        assert_eq!(
            provenance,
            SenderProvenance::Claimed,
            "a sender the frame merely NAMED must reach the app as a claim, \
             not as an authenticated identity",
        );
        assert!(!provenance.is_authenticated());

        assert_eq!(
            rlock!(disp.route_cache).lookup(&contact),
            None,
            "an unauthenticated terminal frame must not teach a route to the \
             node it names (route-cache poisoning)",
        );
    }

    /// X/V-01 part two: `relay_hops` is attacker-chosen wire data. The old gate
    /// ran only `if relay_hops == 0`, so stamping `1` skipped it entirely. The
    /// decision must not consult that byte at all — same spoof, same verdict.
    #[test]
    fn relay_hops_cannot_launder_a_spoofed_terminal_sender() {
        use veil_app::registry::SenderProvenance;

        let contact = [0xAAu8; 32];
        let attacker = [0xEEu8; 32];

        for relay_hops in [1u8, 2, 7] {
            let (disp, _handle, mut rx) = xv01_dispatcher();
            let mut content_id = [0x72u8; 32];
            content_id[0] = relay_hops;
            let (hdr, body) = xv01_terminal_frame(contact, relay_hops, content_id, vec![0xFF]);
            disp.dispatch(&hdr, &body, attacker);

            let (src, provenance, _) = xv01_take_delivery(&mut rx);
            assert_eq!(src, contact);
            assert_eq!(
                provenance,
                SenderProvenance::Claimed,
                "relay_hops={relay_hops} must not launder a spoofed sender",
            );
            assert_eq!(
                rlock!(disp.route_cache).lookup(&contact),
                None,
                "relay_hops={relay_hops} must not unlock route learning either",
            );
        }
    }

    /// The other half: a legitimate sender talking to us over its own session
    /// must still arrive as an authenticated identity, and must still teach the
    /// reverse route. Without this, "no message is ever authenticated" would
    /// pass the two tests above.
    #[test]
    fn honest_terminal_delivery_stays_session_authenticated() {
        use veil_app::registry::SenderProvenance;

        let sender = [0xAAu8; 32];

        let (disp, _handle, mut rx) = xv01_dispatcher();
        let (hdr, body) = xv01_terminal_frame(sender, 0, [0x73u8; 32], vec![0x09, 0x08]);
        // The frame arrives over the session with `sender` itself.
        disp.dispatch(&hdr, &body, sender);

        let (src, provenance, payload) = xv01_take_delivery(&mut rx);
        assert_eq!(src, sender);
        assert_eq!(payload, vec![0x09, 0x08]);
        use veil_proto::ipc::DeliveryDiagnosticStage as Stage;
        let counts = disp.app_registry.delivery_diagnostic_snapshot();
        assert_eq!(counts[Stage::ForwardReceived as usize], 1);
        assert_eq!(counts[Stage::TerminalReceived as usize], 1);
        assert_eq!(counts[Stage::TerminalAppAccepted as usize], 1);
        assert_eq!(counts[Stage::TerminalOpenRefused as usize], 0);

        assert_eq!(
            provenance,
            SenderProvenance::SessionPeer,
            "a sender that IS the authenticated session peer must stay authenticated",
        );
        assert!(provenance.is_authenticated());
        assert_eq!(
            rlock!(disp.route_cache).lookup(&sender),
            Some(sender),
            "an authenticated sender must still teach its reverse route",
        );
    }

    /// The anonymous path must keep working — it is anonymous BY DESIGN and
    /// closing it was explicitly rejected. A meta-E2E envelope carries a zero
    /// outer sender and its real (unauthenticated) sender inside the
    /// ciphertext; it must decrypt, deliver the inner sender and payload, and
    /// be labelled a claim. Guards against "fixing" X/V-01 by demanding
    /// authentication everywhere, which would break anonymity outright.
    #[test]
    fn meta_e2e_terminal_delivery_still_works_and_stays_anonymous() {
        use veil_app::registry::SenderProvenance;

        let inner_sender = [0xAAu8; 32]; // named inside the ciphertext only
        let relay = [0xEEu8; 32]; // whoever handed us the frame

        let (mut disp, _handle, mut rx) = xv01_dispatcher();

        // Give the node a real ML-KEM keypair so meta-E2E actually decrypts.
        let (ek, dk) = veil_e2e::generate_keypair();
        disp.crypto = std::sync::Arc::new(crate::CryptoContext {
            mlkem_keys: std::sync::Arc::new(veil_e2e::MlKemSeedRing::new(0, dk, ek)),
            ..(*disp.crypto).clone()
        });

        let plaintext = b"anonymous but delivered".to_vec();
        let sealed = veil_e2e::meta_encrypt(
            &ek,
            &inner_sender,
            &[0xA1u8; 32],
            &XV01_APP,
            XV01_ENDPOINT,
            &XV01_RECIPIENT,
            &plaintext,
        )
        .expect("meta_encrypt");

        // Outer sender is ZERO — the inner one can only come from decryption.
        let (hdr, body) = xv01_terminal_frame([0u8; 32], 0, [0x74u8; 32], sealed);
        disp.dispatch(&hdr, &body, relay);

        let (src, provenance, payload) = xv01_take_delivery(&mut rx);
        assert_eq!(payload, plaintext, "the anonymous path must still deliver");
        assert_eq!(
            src, inner_sender,
            "the inner sender must survive decryption",
        );
        assert_eq!(
            provenance,
            SenderProvenance::Claimed,
            "meta-E2E names a sender it cannot prove — always a claim",
        );
        assert_eq!(
            rlock!(disp.route_cache).lookup(&inner_sender),
            None,
            "an anonymous sender must not teach a route",
        );
    }

    /// The two other terminal entry points reached the app registry with a raw
    /// `envelope.sender_node_id` and no gate of any kind. A transit frame is
    /// relayed by construction, so a claim that is not the session peer stays
    /// a claim there too.
    #[test]
    fn transit_terminal_delivery_labels_a_relayed_sender_as_a_claim() {
        use veil_app::registry::SenderProvenance;
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let contact = [0xAAu8; 32];
        let attacker = [0xEEu8; 32];

        let (disp, _handle, mut rx) = xv01_dispatcher();
        let envelope = veil_proto::delivery::DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(XV01_RECIPIENT),
            sender_node_id: contact,
            src_app_id: [0xA1u8; 32],
            app_id: XV01_APP,
            endpoint_id: XV01_ENDPOINT,
            content_id: [0x75u8; 32],
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 3600,
            payload: vec![0x11, 0x22],
            trace_id: 0,
            require_ack: false,
        };
        let inner = envelope.encode();
        let tf = veil_proto::delivery::TransitFramePayload {
            dst_node_id: XV01_RECIPIENT,
            src_node_id: contact,
            ttl: 10,
            content_hash: veil_proto::delivery::TransitFramePayload::compute_content_hash(&inner),
            payload: inner,
        };
        let body = tf.encode();
        let hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Transit as u16);
        disp.dispatch(&hdr, &body, attacker);

        let (src, provenance, payload) = xv01_take_delivery(&mut rx);
        assert_eq!(src, contact);
        assert_eq!(payload, vec![0x11, 0x22]);
        assert_eq!(
            provenance,
            SenderProvenance::Claimed,
            "a relayed transit sender must not reach the app as an identity",
        );
    }

    /// Same for the DHT-routed recursive relay: it is routed through arbitrary
    /// intermediates, so its inner `sender_node_id` is a claim unless the
    /// originator handed the frame to us itself.
    #[test]
    fn recursive_relay_terminal_delivery_labels_a_relayed_sender_as_a_claim() {
        use veil_app::registry::SenderProvenance;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload, RecursiveRelayPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let contact = [0xAAu8; 32];
        let attacker = [0xEEu8; 32];

        let (disp, _handle, mut rx) = xv01_dispatcher();
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(XV01_RECIPIENT),
            sender_node_id: contact,
            src_app_id: [0xA1u8; 32],
            app_id: XV01_APP,
            endpoint_id: XV01_ENDPOINT,
            content_id: [0x76u8; 32],
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 3600,
            payload: vec![0x33, 0x44],
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: XV01_RECIPIENT,
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let rr = RecursiveRelayPayload {
            dst_node_id: XV01_RECIPIENT,
            originator_pseudonym: RecursiveRelayPayload::make_pseudonym(&contact, 1),
            query_id: 1,
            hop_count: 5,
            payload: fwd.encode(),
        };
        let body = rr.encode();
        let hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::RecursiveRelay as u16,
        );
        disp.dispatch(&hdr, &body, attacker);

        let (src, provenance, payload) = xv01_take_delivery(&mut rx);
        assert_eq!(src, contact);
        assert_eq!(payload, vec![0x33, 0x44]);
        assert_eq!(
            provenance,
            SenderProvenance::Claimed,
            "a DHT-relayed sender must not reach the app as an identity",
        );
    }

    /// 221.8: Relay with low success rate (0.3) loses to a higher-RTT relay with high success rate (0.9).
    ///
    /// Candidate A: RTT=20ms, relay_success=0.3 (unreliable) → penalty applied → score ≈ 42.
    /// Candidate B: RTT=30ms, relay_success=0.9 (reliable) → no penalty → score ≈ 31.
    /// Expected: B is preferred (lower score).
    #[test]
    fn relay_reputation_penalty_prefers_reliable_relay() {
        let d = veil_cfg::RoutingConfig::default();
        let tc = veil_proto::header::TrafficClass::Interactive as u8;
        let min_a = d.relay_reputation_min_attempts;
        let score_a = score_with_defaults(20, 0.0, 0, tc, 0.3, min_a); // unreliable
        let score_b = score_with_defaults(30, 0.0, 0, tc, 0.9, min_a); // reliable
        assert!(
            score_b < score_a,
            "relay_success=0.9 RTT=30ms (score={score_b:.1}) must beat relay_success=0.3 RTT=20ms (score={score_a:.1})"
        );
    }

    // ── 272: Transit handler tests ──────────────────────────────────────────

    #[test]
    fn transit_frame_local_delivery() {
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let local_node_id = disp.local_node_id;

        let payload = b"E2E encrypted envelope data".to_vec();
        let tf = veil_proto::delivery::TransitFramePayload {
            dst_node_id: local_node_id,
            src_node_id: [0xAAu8; 32],
            ttl: 10,
            content_hash: veil_proto::delivery::TransitFramePayload::compute_content_hash(&payload),
            payload,
        };
        let body = tf.encode();
        let hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Transit as u16);
        let result = disp.dispatch(&hdr, &body, [0xBBu8; 32]);
        assert!(
            matches!(result, super::DispatchResult::NoResponse),
            "Transit to local node should deliver locally: {result:?}",
        );
    }

    #[test]
    fn transit_frame_ttl_zero_dropped() {
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);

        let tf = veil_proto::delivery::TransitFramePayload {
            dst_node_id: [0xCCu8; 32], // not local
            src_node_id: [0xAAu8; 32],
            ttl: 0, // expired
            content_hash: [0u8; 8],
            payload: vec![],
        };
        let body = tf.encode();
        let hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Transit as u16);
        let result = disp.dispatch(&hdr, &body, [0xBBu8; 32]);
        assert!(
            matches!(result, super::DispatchResult::NoResponse),
            "Transit with TTL=0 should be dropped: {result:?}",
        );
    }

    // ── RecursiveRelay dispatch test ─────────────────────────────

    /// Validate that a RecursiveRelay frame addressed to the local node is
    /// delivered (payload decoded, reverse route inserted).
    #[test]
    fn recursive_relay_local_delivery() {
        use veil_proto::{
            delivery::{DeliveryEnvelope, ForwardPayload, RecursiveRelayPayload},
            family::{DeliveryMsg, FrameFamily},
            header::FrameHeader,
        };

        let local_id = [0xAAu8; 32];
        let originator = [0xBBu8; 32];
        let peer = [0xCCu8; 32];

        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = local_id;

        // Build a RecursiveRelay frame addressed to local_id.
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(local_id),
            sender_node_id: originator,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x42u8; 32],
            created_at: 0,
            ttl_secs: 3600,
            payload: b"hello via DHT".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: local_id,
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let rr = RecursiveRelayPayload {
            dst_node_id: local_id,
            originator_pseudonym: RecursiveRelayPayload::make_pseudonym(&originator, 1),
            query_id: 1,
            hop_count: 5,
            payload: fwd.encode(),
        };
        let body = rr.encode();
        let hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::RecursiveRelay as u16,
        );
        let result = disp.dispatch(&hdr, &body, peer);
        assert!(
            matches!(result, super::DispatchResult::NoResponse),
            "local RecursiveRelay delivery should succeed: {result:?}",
        );
        // Reverse route: originator pseudonym should be reachable via peer.
        let pseudo = RecursiveRelayPayload::make_pseudonym(&originator, 1);
        let hop = rlock!(disp.route_cache).lookup(&pseudo);
        assert_eq!(
            hop,
            Some(peer),
            "reverse route pseudonym→peer should be cached"
        );
    }

    /// A cold private chain has live neighbors but no earned transit score.
    /// Keep the policy explicit: topology and local enqueue alone do not imply
    /// that RecursiveRelay may use the next neighbor. This mirrors the S4 stop
    /// in the six-server stand without weakening the production gate.
    #[test]
    fn recursive_relay_cold_neighbor_stops_until_transit_reputation_is_earned() {
        use std::sync::{Arc, Mutex, RwLock};
        use veil_proto::{
            delivery::{DeliveryEnvelope, ForwardPayload, RecursiveRelayPayload},
            family::{DeliveryMsg, FrameFamily},
            header::FrameHeader,
        };

        let next = [0x33; 32];
        let incoming = [0x55; 32];
        let target = [0xAA; 32];
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut outgoing = registry.write().unwrap().register(next);
        let reputation = Arc::new(Mutex::new(veil_reputation::ReputationTracker::new()));
        reputation.lock().unwrap().session_opened(next.into());
        let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        dispatcher.local_node_id = [0x44; 32];
        dispatcher.session_tx_registry = Some(registry);
        dispatcher.reputation = Some(Arc::clone(&reputation));
        for id in [next, incoming] {
            dispatcher
                .dht
                .add_contact_trusted(veil_dht::routing::Contact::new(
                    id,
                    "quic://192.0.2.1:18443",
                ));
        }
        let forward = ForwardPayload {
            next_hop_node_id: target,
            envelope: DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any(target),
                sender_node_id: [0x66; 32],
                src_app_id: [1; 32],
                app_id: [2; 32],
                endpoint_id: 3,
                content_id: [4; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: b"opaque stand payload".to_vec(),
                trace_id: 0,
                require_ack: false,
            },
            relay_hops: 1,
            delivery_attempt: None,
            traffic_class: None,
        };
        let mut recursive = RecursiveRelayPayload {
            dst_node_id: target,
            originator_pseudonym: [0x77; 32],
            query_id: 1,
            hop_count: 5,
            payload: forward.encode(),
        };
        let header = FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::RecursiveRelay as u16,
        );
        dispatcher.dispatch(&header, &recursive.encode(), incoming);
        assert!(
            outgoing.try_recv().is_err(),
            "cold peer must not bypass the transit gate"
        );

        // Positive control changes only the earned score and the replay ID.
        // No sleep, altered clock, disabled admission, or target session.
        for _ in 0..2000 {
            reputation.lock().unwrap().record_relay_success(next.into());
        }
        assert!(reputation.lock().unwrap().can_transit(&next.into()));
        recursive.query_id = 2;
        dispatcher.dispatch(&header, &recursive.encode(), incoming);
        let (_, bytes) = outgoing
            .try_recv()
            .expect("eligible neighbor receives the same payload");
        let sent = RecursiveRelayPayload::decode(&bytes[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(sent.payload, recursive.payload);
        assert_eq!(sent.hop_count, recursive.hop_count - 1);
        assert!(
            outgoing.try_recv().is_err(),
            "single-hop forwarding, without fan-out"
        );
    }

    #[test]
    fn recursive_relay_tries_another_live_queue_after_refusal() {
        use std::sync::{Arc, RwLock};
        use veil_proto::{
            delivery::{DeliveryEnvelope, ForwardPayload, RecursiveRelayPayload},
            family::{DeliveryMsg, FrameFamily},
            header::{FrameHeader, HEADER_SIZE, priority::INTERACTIVE},
            recipient::Recipient,
        };
        use veil_session::SessionTxRegistry;
        use veil_util::wlock;

        let target = [0xC0; 32];
        let offline = [[0xC1; 32], [0xC2; 32], [0xC3; 32]];
        let closest = [0xC4; 32];
        let alternate = [0xC5; 32];
        let incoming = [0x55; 32];
        let forward = ForwardPayload {
            next_hop_node_id: target,
            envelope: DeliveryEnvelope {
                recipient: Recipient::any(target),
                sender_node_id: incoming,
                src_app_id: [1; 32],
                app_id: [2; 32],
                endpoint_id: 3,
                content_id: [4; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 30,
                payload: b"stand payload".to_vec(),
                trace_id: 0,
                require_ack: false,
            },
            relay_hops: 1,
            delivery_attempt: None,
            traffic_class: None,
        };
        let mut recursive = RecursiveRelayPayload {
            dst_node_id: target,
            originator_pseudonym: [0x77; 32],
            query_id: 1,
            hop_count: 5,
            payload: forward.encode(),
        };
        let header = FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::RecursiveRelay as u16,
        );

        for path in ["origin", "greedy", "direct"] {
            let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
            let mut blocked = wlock!(registry).register(closest);
            let mut backup = wlock!(registry).register(alternate);
            let mut direct = (path == "direct").then(|| wlock!(registry).register(target));
            assert!(rlock!(registry).send_to(&closest, INTERACTIVE, vec![1]));
            if direct.is_some() {
                assert!(rlock!(registry).send_to(&target, INTERACTIVE, vec![2]));
            }
            let mut dispatcher = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
            dispatcher.local_node_id = [0x44; 32];
            dispatcher.session_tx_registry = Some(Arc::clone(&registry));
            for id in offline.into_iter().chain([closest, alternate]) {
                dispatcher
                    .dht
                    .add_contact_trusted(veil_dht::routing::Contact::new(
                        id,
                        "quic://192.0.2.1:18443",
                    ));
            }
            assert_eq!(dispatcher.dht.find_closest_nodes(&target, 3), offline);

            if path == "origin" {
                assert!(dispatcher.try_recursive_relay_via_dht(&forward, incoming.into(), target));
            } else {
                dispatcher.dispatch(&header, &recursive.encode(), incoming);
            }
            let (priority, frame) = backup
                .try_recv()
                .unwrap_or_else(|_| panic!("{path}: no fallback"));
            assert_eq!(priority, INTERACTIVE);
            let sent = RecursiveRelayPayload::decode(&frame[HEADER_SIZE..]).unwrap();
            assert_eq!(sent.dst_node_id, target);
            assert_eq!(sent.payload, recursive.payload);
            if path == "origin" {
                assert_eq!(sent.hop_count, veil_proto::budget::MAX_RECURSIVE_RELAY_HOPS);
                assert!(rlock!(registry).send_to(&alternate, INTERACTIVE, vec![3]));
                assert!(!dispatcher.try_recursive_relay_via_dht(&forward, incoming.into(), target));
                assert_eq!(&*backup.try_recv().unwrap().1, [3]);
            } else {
                assert_eq!(sent.query_id, recursive.query_id);
                assert_eq!(sent.originator_pseudonym, recursive.originator_pseudonym);
                assert_eq!(sent.hop_count, recursive.hop_count - 1);
                assert_eq!(
                    rlock!(dispatcher.route_cache).lookup(&recursive.originator_pseudonym),
                    None
                );
            }
            if let Some(direct) = &mut direct {
                recursive.query_id += 1;
                recursive.hop_count = 0;
                dispatcher.dispatch(&header, &recursive.encode(), incoming);
                assert_eq!(&*direct.try_recv().unwrap().1, [2]);
                assert!(direct.try_recv().is_err());
            }
            assert_eq!(&*blocked.try_recv().unwrap().1, [1]);
            assert!(blocked.try_recv().is_err());
            assert!(backup.try_recv().is_err());
        }
    }

    /// with mailbox removed, a RecursiveRelay frame with hop_count=0
    /// is silently dropped (was: spilled to mailbox for later delivery).
    #[test]
    fn recursive_relay_hop_exhausted_dropped() {
        use veil_proto::{
            delivery::{DeliveryEnvelope, ForwardPayload, RecursiveRelayPayload},
            family::{DeliveryMsg, FrameFamily},
            header::FrameHeader,
        };

        let dst = [0xDDu8; 32]; // not local
        let peer = [0xCCu8; 32];

        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);

        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(dst),
            sender_node_id: [0xBBu8; 32],
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x43u8; 32],
            created_at: 0,
            ttl_secs: 3600,
            payload: b"exhausted".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: dst,
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let rr = RecursiveRelayPayload {
            dst_node_id: dst,
            originator_pseudonym: RecursiveRelayPayload::make_pseudonym(&[0xBBu8; 32], 2),
            query_id: 2,
            hop_count: 0, // exhausted
            payload: fwd.encode(),
        };
        let body = rr.encode();
        let hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::RecursiveRelay as u16,
        );
        let result = disp.dispatch(&hdr, &body, peer);
        assert!(
            matches!(result, super::DispatchResult::NoResponse),
            "hop-exhausted RecursiveRelay should be silently dropped: {result:?}",
        );
    }

    // ── rand_seed_for_pick non-determinism ──────────────────────

    #[test]
    fn rand_seed_for_pick_changes_across_calls_with_same_trace_id() {
        // A retry can select a different gateway without waiting for a tick.
        let trace = 0xDEAD_BEEF_CAFE_BABEu64;
        let s1 = super::rand_seed_for_pick(trace);
        let s2 = super::rand_seed_for_pick(trace);
        assert_ne!(s1, s2, "seed must change across calls (got {s1} == {s2})");
    }

    #[test]
    fn rand_seed_for_pick_differs_per_trace_id() {
        let s1 = super::rand_seed_for_pick(0x1111_1111_1111_1111);
        let s2 = super::rand_seed_for_pick(0x2222_2222_2222_2222);
        assert_ne!(s1, s2);
    }

    // ── — resolve_sovereign_delivery_targets ──────────────────

    #[test]
    fn resolve_sovereign_targets_returns_none_without_registry() {
        // Test dispatcher has `session_registry: None` — sovereign
        // routing is not wired, helper reports `None` so callers
        // know to fall back to the legacy `route_cache` path.
        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let got = disp
            .resolve_sovereign_delivery_targets(&veil_proto::recipient::Recipient::any([0xAA; 32]));
        assert!(got.is_none());
    }

    #[test]
    fn resolve_sovereign_targets_hits_live_session() {
        // Wire a SessionRegistry containing a live sovereign session
        // then verify resolve_sovereign_delivery_targets finds it
        // for Any / Specific / All.
        use veil_identity::verify::ValidatedIdentity;
        use veil_proto::recipient::{InstanceTag, Recipient};
        use veil_proto::session::{cap_flags, role_bits};
        use veil_session::{SessionEntry, SessionRegistry};

        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let reg = std::sync::Arc::new(std::sync::Mutex::new(SessionRegistry::new()));
        disp.session_registry = Some(std::sync::Arc::clone(&reg));

        let node_id = [0x42u8; 32];
        let instance_id = [0x07u8; 16];
        let peer_id = [0xEEu8; 32];
        reg.lock().unwrap().insert(SessionEntry {
            session_id: [0x01; 32],
            remote_node_id: peer_id,
            remote_identity: veil_proto::session::IdentityPayload {
                algo: 0,
                public_key: vec![0u8; 32],
                nonce: b"n".to_vec(),
                node_id: peer_id,
                mlkem_pubkey: None,
            },
            remote_capabilities: veil_proto::session::CapabilitiesPayload {
                extra_flags2: 0,
                extra_flags3: 0,
                roles_supported: role_bits::CORE,
                flags: cap_flags::SUPPORTS_SOVEREIGN_IDENTITY,
                extra_flags: 0,
                discovery_mode: 0,
            },
            remote_attach: veil_proto::session::AttachPayload {
                role: 1,
                realm_id: 0,
                attach_epoch: 0,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: veil_session::RemoteRole::Core,
            validated_sovereign_identity: Some(ValidatedIdentity {
                node_id,
                master_algo: 0,
                master_pubkey: vec![0u8; 32],
                active_identity_pubkey: vec![0u8; 32],
                active_identity_algo: 0,
                active_key_idx: 0,
                active_device_id: {
                    let mut d = [0u8; 32];
                    d[..16].copy_from_slice(&instance_id);
                    d
                },
                active_instance_id: instance_id,
            }),
        });

        // Any — picks the one live instance.
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient::any(node_id)),
            Some(vec![peer_id])
        );
        // Specific — hits on exact match.
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient {
                node_id,
                instance_tag: InstanceTag::Specific(instance_id),
            }),
            Some(vec![peer_id])
        );
        // Specific — misses on wrong instance.
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient {
                node_id,
                instance_tag: InstanceTag::Specific([0xFF; 16]),
            }),
            Some(vec![])
        );
        // All — one entry.
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient::all(node_id)),
            Some(vec![peer_id])
        );
    }

    #[test]
    fn try_sovereign_direct_forward_uses_live_session() {
        // Wire both session_registry + session_tx_registry, seed one
        // sovereign session for identity Alice. A forward addressed to
        // Alice must be delivered directly via the live peer_id
        // bypassing (empty) route_cache. Returns `true`.
        use veil_identity::verify::ValidatedIdentity;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::recipient::Recipient;
        use veil_proto::session::{cap_flags, role_bits};
        use veil_session::SessionTxRegistry;
        use veil_session::{SessionEntry, SessionRegistry};

        let alice_id = [0xAAu8; 32];
        let alice_instance = [0x01u8; 16];
        let alice_peer = [0xEEu8; 32];
        let sender_peer = [0xBBu8; 32]; // who handed us this envelope

        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        // Real session_tx_registry so send_to has a queue to hit.
        let tx = std::sync::Arc::new(std::sync::RwLock::new(SessionTxRegistry::new()));
        disp.session_tx_registry = Some(std::sync::Arc::clone(&tx));
        let reg = std::sync::Arc::new(std::sync::Mutex::new(SessionRegistry::new()));
        disp.session_registry = Some(std::sync::Arc::clone(&reg));

        // Register a session outbox so send_to can actually place the frame.
        // `SessionTxRegistry::register` creates the channel internally and
        // returns the receiver.
        let mut frame_rx = tx.write().unwrap().register(alice_peer);

        // Seed the sovereign registry.
        reg.lock().unwrap().insert(SessionEntry {
            session_id: [0xAB; 32],
            remote_node_id: alice_peer,
            remote_identity: veil_proto::session::IdentityPayload {
                algo: 0,
                public_key: vec![0u8; 32],
                nonce: b"n".to_vec(),
                node_id: alice_peer,
                mlkem_pubkey: None,
            },
            remote_capabilities: veil_proto::session::CapabilitiesPayload {
                extra_flags2: 0,
                extra_flags3: 0,
                roles_supported: role_bits::CORE,
                flags: cap_flags::SUPPORTS_SOVEREIGN_IDENTITY,
                extra_flags: 0,
                discovery_mode: 0,
            },
            remote_attach: veil_proto::session::AttachPayload {
                role: 1,
                realm_id: 0,
                attach_epoch: 0,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: veil_session::RemoteRole::Core,
            validated_sovereign_identity: Some(ValidatedIdentity {
                node_id: alice_id,
                master_algo: 0,
                master_pubkey: vec![0u8; 32],
                active_identity_pubkey: vec![0u8; 32],
                active_identity_algo: 0,
                active_key_idx: 0,
                active_device_id: {
                    let mut d = [0u8; 32];
                    d[..16].copy_from_slice(&alice_instance);
                    d
                },
                active_instance_id: alice_instance,
            }),
        });

        // Build a forward addressed to Alice (Any instance).
        let envelope = DeliveryEnvelope {
            recipient: Recipient::any(alice_id),
            sender_node_id: sender_peer,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x42; 32],
            created_at: 0,
            ttl_secs: 3600,
            payload: b"hi alice".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: alice_id, // not meaningful for sovereign path
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };

        // Fire the fast-path directly.
        let sent = disp.try_sovereign_direct_forward(
            &fwd,
            NodeId::from(sender_peer),
            veil_proto::header::priority::INTERACTIVE,
            1,
        );
        assert!(sent, "sovereign fast-path should deliver directly");

        // A frame landed in Alice's outbox. PriorityFrame = (priority, bytes).
        let (priority, bytes) = frame_rx
            .try_recv()
            .expect("sovereign fast-path must have placed a frame in alice's outbox");
        assert_eq!(priority, veil_proto::header::priority::INTERACTIVE);
        assert!(!bytes.is_empty());
        // Frame is `header(24) || next_hop_node_id(32=alice_peer) || envelope || suffix(9)`.
        let hs = veil_proto::header::HEADER_SIZE;
        assert_eq!(
            &bytes[hs..hs + 32],
            &alice_peer[..],
            "frame's next_hop_node_id prefix must be alice_peer",
        );
    }

    #[test]
    fn try_sovereign_direct_forward_returns_false_without_registry() {
        // No session_registry wired → helper reports false without
        // touching session_tx_registry. Caller falls through to
        // legacy relay_forward.
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::recipient::Recipient;

        let disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let envelope = DeliveryEnvelope {
            recipient: Recipient::any([0xAA; 32]),
            sender_node_id: [0xBB; 32],
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x42; 32],
            created_at: 0,
            ttl_secs: 3600,
            payload: b"x".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: [0xCC; 32],
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        assert!(!disp.try_sovereign_direct_forward(
            &fwd,
            NodeId::from([0xBB; 32]),
            veil_proto::header::priority::INTERACTIVE,
            1,
        ));
    }

    #[test]
    fn try_sovereign_direct_forward_skips_self_and_sender() {
        // Split-horizon + self-loop: a resolved peer that equals the
        // sender_peer_id (split-horizon) or the local_node_id
        // (self-loop) MUST be skipped. When the only resolved peer
        // is filtered out, helper returns false.
        use veil_identity::verify::ValidatedIdentity;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::recipient::Recipient;
        use veil_proto::session::{cap_flags, role_bits};
        use veil_session::{SessionEntry, SessionRegistry};

        let sender_peer = [0xBBu8; 32];
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = [0xAAu8; 32];
        let reg = std::sync::Arc::new(std::sync::Mutex::new(SessionRegistry::new()));
        disp.session_registry = Some(std::sync::Arc::clone(&reg));

        // The only live session for `node_id` is via `sender_peer`
        // itself (split-horizon case). Helper must skip it.
        reg.lock().unwrap().insert(SessionEntry {
            session_id: [0x01; 32],
            remote_node_id: sender_peer,
            remote_identity: veil_proto::session::IdentityPayload {
                algo: 0,
                public_key: vec![0u8; 32],
                nonce: b"n".to_vec(),
                node_id: sender_peer,
                mlkem_pubkey: None,
            },
            remote_capabilities: veil_proto::session::CapabilitiesPayload {
                extra_flags2: 0,
                extra_flags3: 0,
                roles_supported: role_bits::CORE,
                flags: cap_flags::SUPPORTS_SOVEREIGN_IDENTITY,
                extra_flags: 0,
                discovery_mode: 0,
            },
            remote_attach: veil_proto::session::AttachPayload {
                role: 1,
                realm_id: 0,
                attach_epoch: 0,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: veil_session::RemoteRole::Core,
            validated_sovereign_identity: Some(ValidatedIdentity {
                node_id: [0x77; 32],
                master_algo: 0,
                master_pubkey: vec![0u8; 32],
                active_identity_pubkey: vec![0u8; 32],
                active_identity_algo: 0,
                active_key_idx: 0,
                active_device_id: [0x01; 32],
                active_instance_id: [0x01; 16],
            }),
        });

        let envelope = DeliveryEnvelope {
            recipient: Recipient::any([0x77; 32]),
            sender_node_id: sender_peer,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x42; 32],
            created_at: 0,
            ttl_secs: 3600,
            payload: b"x".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: [0xCC; 32],
            envelope,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        assert!(!disp.try_sovereign_direct_forward(
            &fwd,
            NodeId::from(sender_peer),
            veil_proto::header::priority::INTERACTIVE,
            1,
        ));
    }

    #[test]
    fn resolve_sovereign_targets_empty_when_identity_offline() {
        use veil_proto::recipient::Recipient;
        use veil_session::SessionRegistry;

        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        let reg = std::sync::Arc::new(std::sync::Mutex::new(SessionRegistry::new()));
        disp.session_registry = Some(std::sync::Arc::clone(&reg));

        // No entries → registry is wired but reports empty for every
        // tag variant. Caller falls back to mailbox / DHT paths.
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient::any([0xAA; 32])),
            Some(vec![])
        );
        assert_eq!(
            disp.resolve_sovereign_delivery_targets(&Recipient::all([0xAA; 32])),
            Some(vec![])
        );
    }

    /// Regression test for audit batch 2026-05-23: source-routed relay
    /// must walk a 63-hop path end-to-end (worst-case diameter of the
    /// 64-node testnet linear topology, where node-0 → node-63).
    ///
    /// Verifies:
    /// * every intermediate hop increments `next_hop` by exactly 1
    /// * `path` is never mutated in transit
    /// * `inner` survives 63 wire roundtrips byte-for-byte
    /// * terminal hop calls `route_ipc_deliver` and the registered
    ///   endpoint receives the original payload
    /// * neither `Violation` nor `chain_broken` occurs along the chain
    ///
    /// Uses a single dispatcher instance per hop (cheap) by rewriting
    /// `local_node_id` between iterations and feeding the forwarded
    /// frame back in as the next hop's input.
    #[test]
    fn relay_path_63_hops_end_to_end() {
        use crate::DispatchResult;
        use crate::make_test_dispatcher;
        use std::sync::{Arc, RwLock};
        use veil_app::registry::AppMessage;
        use veil_proto::app::AppSendPayload;
        use veil_proto::codec::decode_header;
        use veil_proto::delivery::{MAX_RELAY_PATH_HOPS, RelayPathPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::{FrameHeader, HEADER_SIZE, priority};
        use veil_session::SessionTxRegistry;

        let sender_id = [0u8; 32];

        // path[i] = byte-distinct id with i+1 in byte 0 (matches node-1..node-63).
        let mut path: Vec<[u8; 32]> = Vec::with_capacity(63);
        for i in 1u8..=63 {
            let mut id = [0u8; 32];
            id[0] = i;
            path.push(id);
        }
        assert_eq!(path.len(), 63);
        assert!(
            path.len() <= MAX_RELAY_PATH_HOPS,
            "test assumes path fits in MAX_RELAY_PATH_HOPS={MAX_RELAY_PATH_HOPS}"
        );

        // Original inner payload (identifiable byte pattern).
        let inner_data: Vec<u8> = b"node-0 to node-63".to_vec();
        let dst_app_id = [0xBBu8; 32];
        let dst_endpoint_id = 0xC0DEu32;
        let inner_send = AppSendPayload {
            src_app_id: [0xAAu8; 32],
            app_id: dst_app_id,
            endpoint_id: dst_endpoint_id,
            data: veil_bufpool::pooled_shared_from_vec(inner_data.clone()),
        };
        let inner_bytes = inner_send.encode();

        // Initial relay frame body — next_hop=0 (node-0 hands off to path[0]).
        let initial_relay = RelayPathPayload {
            path: path.clone(),
            next_hop: 0,
            inner: inner_bytes.clone(),
        };
        let mut current_body: Vec<u8> = initial_relay.encode();

        // Single dispatcher instance reused across hops.  Each hop mutates
        // `local_node_id` so handle_relay_path's path-matching check passes.
        let mut disp = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));

        // Register all 63 path entries upfront so forward sends never miss.
        let mut rxs: Vec<veil_session::FrameOutbox> = Vec::with_capacity(63);
        {
            let mut reg = tx_reg.write().unwrap();
            for id in &path {
                rxs.push(reg.register(*id));
            }
        }
        disp.session_tx_registry = Some(Arc::clone(&tx_reg));

        // Register an endpoint on the dispatcher's app_registry so the
        // terminal hop's `route_ipc_deliver` call lands in a receiver we
        // can drain. `_endpoint_handle` MUST stay in scope (drop unregisters).
        let (_endpoint_handle, mut endpoint_rx) =
            disp.app_registry.register(dst_app_id, dst_endpoint_id, 16);

        for i in 0..63usize {
            disp.local_node_id = path[i];

            let mut hdr =
                FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::RelayPath as u16);
            hdr.body_len = current_body.len() as u32;

            let result = disp.dispatch(&hdr, &current_body, sender_id);
            assert!(
                matches!(result, DispatchResult::NoResponse),
                "hop {i}: expected NoResponse, got {result:?}",
            );

            if i == 62 {
                // Terminal hop — endpoint must have received Deliver with
                // original byte-pattern intact.
                let msg = endpoint_rx
                    .try_recv()
                    .expect("terminal hop must enqueue Deliver");
                match msg {
                    AppMessage::Deliver {
                        app_id,
                        endpoint_id,
                        data,
                        ..
                    } => {
                        assert_eq!(app_id, dst_app_id);
                        assert_eq!(endpoint_id, dst_endpoint_id);
                        assert_eq!(
                            data.as_ref(),
                            inner_data.as_slice(),
                            "inner payload corrupted across 63 hops",
                        );
                    }
                    other => panic!("expected AppMessage::Deliver, got {other:?}"),
                }

                // Non-terminal receiver must NOT have received anything
                // (terminal calls route_ipc_deliver, not session_tx).
                assert!(
                    rxs[i].try_recv().is_err(),
                    "terminal hop must not forward via session_tx",
                );
            } else {
                // Intermediate hop — receiver for path[i+1] gets the
                // forwarded frame.
                let (prio, frame) = rxs[i + 1].try_recv().unwrap_or_else(|e| {
                    panic!("hop {i}: expected forward to rxs[{}], got {e:?}", i + 1)
                });
                assert_eq!(
                    prio,
                    priority::INTERACTIVE,
                    "hop {i}: forwarded frame must use INTERACTIVE priority"
                );

                // Strip 24-byte header; decode body as RelayPathPayload.
                assert!(
                    frame.len() > HEADER_SIZE,
                    "hop {i}: forwarded frame too short",
                );
                let new_hdr = decode_header(&frame[..HEADER_SIZE])
                    .expect("forwarded frame must carry a valid header");
                assert_eq!(new_hdr.family, FrameFamily::Delivery as u8);
                assert_eq!(new_hdr.msg_type, DeliveryMsg::RelayPath as u16);

                let body_slice = &frame[HEADER_SIZE..];
                let forwarded = RelayPathPayload::decode(body_slice)
                    .expect("forwarded body must decode as RelayPathPayload");
                assert_eq!(
                    forwarded.next_hop as usize,
                    i + 1,
                    "hop {i}: forwarded next_hop must equal i+1",
                );
                assert_eq!(
                    forwarded.path, path,
                    "hop {i}: path must not be mutated in transit",
                );
                assert_eq!(
                    forwarded.inner, inner_bytes,
                    "hop {i}: inner must be preserved byte-for-byte",
                );

                // Feed forwarded body back in as next hop's input.
                current_body = body_slice.to_vec();
            }
        }
    }
}

// ── The ratchet on the terminal path ─────────────────────────────────────────
//
// What these pin is the one thing the ratchet buys that the ML-KEM envelope
// never could: a message that says who wrote it, and keeps saying so however
// many relays it crossed. Everything else here — confidentiality, the ACK key,
// the seed ring — the old path already had in some form.

#[cfg(test)]
mod ratchet_terminal_tests {
    use super::*;
    use std::sync::{Arc, RwLock};
    use veil_app::registry::{AppMessage, SenderProvenance};

    const BOB: [u8; 32] = [0xB0u8; 32];
    const ALICE: [u8; 32] = [0xA0u8; 32];
    const RELAY: [u8; 32] = [0xEEu8; 32];
    const APP: [u8; 32] = [0xCCu8; 32];
    const ENDPOINT: u32 = 0xC0DE;

    /// One end of a conversation: a device identity, its published keys, and
    /// the conversation store the host would persist.
    struct Party {
        node_id: [u8; 32],
        instance_id: [u8; 16],
        ring: Arc<veil_e2e::MlKemSeedRing>,
        runtime: veil_e2e::RatchetRuntime,
    }

    fn party(node_id: [u8; 32], tag: u8) -> Party {
        let seed = [tag; veil_e2e::DK_SEED_BYTES];
        let (ek, _) = veil_e2e::keypair_from_dk_seed(&seed).expect("keypair");
        let ring = Arc::new(veil_e2e::MlKemSeedRing::new(0, seed, ek));
        let instance_id = [tag; 16];
        Party {
            node_id,
            instance_id,
            ring: Arc::clone(&ring),
            runtime: veil_e2e::RatchetRuntime {
                store: Arc::new(veil_e2e::RatchetStore::new()),
                seed_ring: std::sync::Arc::new(std::sync::RwLock::new(ring)),
                local_node_id: std::sync::Arc::new(std::sync::RwLock::new(node_id)),
                local_instance_id: Arc::new(RwLock::new(Some(instance_id))),
                peer_ratchet_keys: Arc::new(RwLock::new(veil_e2e::PeerRatchetKeyCache::new())),
            },
        }
    }

    /// Teach `who` the device key `peer` published — what the certificate
    /// resolver's write-through does in production.
    fn learn(who: &Party, peer: &Party) {
        wlock!(who.runtime.peer_ratchet_keys)
            .entry(peer.node_id)
            .or_default()
            .remember(peer.instance_id, peer.ring.current_ratchet_pk(), u64::MAX);
    }

    fn seal(from: &Party, to: &Party, plaintext: &[u8]) -> Vec<u8> {
        let (ek, pk) = (to.ring.current_ek(), to.ring.current_ratchet_pk());
        from.runtime
            .seal_for(
                veil_e2e::PeerRatchetKeys {
                    node_id: &to.node_id,
                    instance_id: &to.instance_id,
                    mlkem_ek: &ek,
                    ratchet_pk: &pk,
                    authorized_until_unix: u64::MAX,
                },
                plaintext,
                veil_util::unix_secs_now_u64(),
            )
            .expect("seal")
            .0
    }

    /// A dispatcher that IS `bob`, with the destination endpoint bound.
    fn dispatcher_for(
        bob: &Party,
    ) -> (
        crate::FrameDispatcher,
        veil_app::registry::EndpointHandle,
        tokio::sync::mpsc::Receiver<AppMessage>,
    ) {
        let mut disp = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        disp.local_node_id = bob.node_id;
        disp.crypto = Arc::new(crate::CryptoContext {
            mlkem_keys: Arc::clone(&bob.ring),
            ratchet: Some(bob.runtime.clone()),
            ..(*disp.crypto).clone()
        });
        let (handle, rx) = disp.app_registry.register(APP, ENDPOINT, 16);
        (disp, handle, rx)
    }

    /// A terminal `DELIVERY_FORWARD` for Bob, claiming Alice, carrying `payload`.
    fn forward_frame(
        content_id: [u8; 32],
        payload: Vec<u8>,
    ) -> (veil_proto::header::FrameHeader, Vec<u8>) {
        forward_frame_at(content_id, payload, veil_util::unix_secs_now_u64())
    }

    fn forward_frame_at(
        content_id: [u8; 32],
        payload: Vec<u8>,
        created_at: u64,
    ) -> (veil_proto::header::FrameHeader, Vec<u8>) {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        use veil_proto::header::FrameHeader;

        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(BOB),
            sender_node_id: ALICE,
            src_app_id: [0xA1u8; 32],
            app_id: APP,
            endpoint_id: ENDPOINT,
            content_id,
            created_at,
            ttl_secs: 3600,
            payload,
            trace_id: 0,
            require_ack: false,
        };
        let body = ForwardPayload {
            next_hop_node_id: BOB,
            envelope,
            relay_hops: 1,
            delivery_attempt: None,
            traffic_class: None,
        }
        .encode();
        let mut hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        hdr.body_len = body.len() as u32;
        (hdr, body)
    }

    fn take(
        rx: &mut tokio::sync::mpsc::Receiver<AppMessage>,
    ) -> Option<([u8; 32], SenderProvenance, Vec<u8>)> {
        match rx.try_recv() {
            Ok(AppMessage::Deliver {
                src_node_id,
                provenance,
                data,
                ..
            }) => Some((src_node_id, provenance, data.as_ref().to_vec())),
            Ok(other) => panic!("expected a Deliver, got {other:?}"),
            Err(_) => None,
        }
    }

    #[test]
    fn private_full_app_queue_leaves_single_and_chunked_ratchet_retries_openable() {
        use veil_proto::delivery::{ChunkContentCommitment, ChunkedEnvelopePayload};
        use veil_proto::header::HEADER_SIZE;
        use veil_session::SessionTxRegistry;

        for chunked in [false, true] {
            let (alice, bob) = (party(ALICE, 0xA1), party(BOB, 0xB1));
            learn(&bob, &alice);
            let plaintext = b"only acknowledge after application admission";
            let sealed = seal(&alice, &bob, plaintext);
            let (mut disp, endpoint, _) = dispatcher_for(&bob);
            drop(endpoint);
            disp.relay_delivery_acks = Some(Default::default());
            let sessions = Arc::new(RwLock::new(SessionTxRegistry::new()));
            let mut notices = wlock!(sessions).register(RELAY);
            disp.session_tx_registry = Some(sessions);
            let (_endpoint, mut app) = disp.app_registry.register(APP, ENDPOINT, 1);
            assert!(disp.app_registry.route_ipc_deliver_with_reply(
                ALICE,
                SenderProvenance::LocalIpc,
                None,
                None,
                [0; 32],
                APP,
                ENDPOINT,
                veil_bufpool::pooled_shared_from_vec(b"fill".to_vec()),
                0,
            ));

            let (template, body) = forward_frame([0x91; 32], sealed.clone());
            let mut forward = ForwardPayload::decode(&body).unwrap();
            let (id, frames) = if chunked {
                let transfer = [0x51; 16];
                let parts = sealed.chunks(sealed.len().div_ceil(2)).collect::<Vec<_>>();
                let mut commitment = ChunkContentCommitment::new(
                    &forward.envelope,
                    transfer,
                    2,
                    sealed.len() as u32,
                );
                for part in &parts {
                    commitment.append(ChunkContentCommitment::leaf(part));
                }
                let id = commitment.content_id();
                let frames = parts
                    .iter()
                    .enumerate()
                    .map(|(index, part)| {
                        forward.envelope.content_id = [index as u8 + 1; 32];
                        forward.envelope.payload = ChunkedEnvelopePayload {
                            transfer_id: transfer,
                            chunk_index: index as u32,
                            chunk_count: 2,
                            total_size: sealed.len() as u32,
                            orig_content_id: id,
                            require_ack: true,
                            data: part.to_vec(),
                        }
                        .encode_committed();
                        forward.encode()
                    })
                    .collect::<Vec<_>>();
                (id, frames)
            } else {
                forward.envelope.require_ack = true;
                (forward.envelope.content_id, vec![forward.encode()])
            };
            let dispatch = || {
                for frame in &frames {
                    let mut header = template.clone();
                    header.body_len = frame.len() as u32;
                    disp.dispatch(&header, frame, NodeId::from(RELAY));
                }
            };

            let version = bob.runtime.store.version();
            dispatch();
            assert_eq!(
                bob.runtime.store.version(),
                version,
                "a full app queue must not advance the ratchet"
            );
            assert!(notices.try_recv().is_err());
            assert_eq!(take(&mut app).unwrap().2, b"fill");

            dispatch();
            let original = notices.try_recv().unwrap().1;
            let ack = DeliveryStatusPayload::decode(&original[HEADER_SIZE..]).unwrap();
            assert_eq!(ack.content_id, id);
            assert_eq!(ack.status, delivery_status::RELAYED_DELIVERED);
            let after_delivery = bob.runtime.store.version();
            dispatch(); // replay the receipt even while the accepted delivery occupies the slot
            assert_eq!(&*notices.try_recv().unwrap().1, &*original);
            assert_eq!(bob.runtime.store.version(), after_delivery);
            assert_eq!(take(&mut app).unwrap().2, plaintext);
            assert!(take(&mut app).is_none());
        }
    }

    /// The whole point, on the relay path: a message that crossed a relay
    /// reaches the app as CRYPTOGRAPHICALLY AUTHENTICATED. Before this, the
    /// same message could only ever be `Claimed` — an ML-KEM envelope seals to
    /// a published key, so any node that read that key could have written it.
    #[test]
    fn a_relayed_ratchet_message_reaches_the_app_as_signed() {
        let (alice, bob) = (party(ALICE, 0xA1), party(BOB, 0xB1));
        learn(&bob, &alice);
        let payload = seal(&alice, &bob, b"authenticated over a relay");

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0x01u8; 32], payload);
        // Handed over by RELAY, which is not Alice — the case where the
        // transport knows nothing about who wrote this.
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));

        let (src, provenance, data) = take(&mut rx).expect("delivered");
        assert_eq!(src, ALICE);
        assert_eq!(data, b"authenticated over a relay");
        assert_eq!(
            provenance,
            SenderProvenance::Signed,
            "the ciphertext itself proves the sender, so the relay in the \
             middle is irrelevant to the verdict"
        );
        assert!(provenance.is_authenticated());
    }

    #[test]
    fn a_direct_device_session_cannot_authorize_an_unproven_identity_rebind() {
        const DEVICE: [u8; 32] = [0xAD; 32];
        struct HistoricalBinding;
        impl veil_types::SessionInstanceLookup for HistoricalBinding {
            fn session_instance(&self, _: &[u8; 32]) -> Option<[u8; 16]> {
                None
            }
            fn own_device_pairing(&self, device: &[u8; 32]) -> Option<veil_types::SessionPairing> {
                (*device == DEVICE).then_some(veil_types::SessionPairing {
                    identity: ALICE,
                    instance: [0xA3; 16],
                })
            }
        }
        let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
        let (disp, _h, mut rx) = dispatcher_for(&bob);
        *disp.sender_identity_lookup.write().unwrap() = Some(Arc::new(HistoricalBinding));
        for verified in [false, true] {
            if verified {
                learn(&bob, &alice);
            }
            let payload = seal(&alice, &bob, b"device claim");
            let (hdr, mut body) = forward_frame([if verified { 2 } else { 1 }; 32], payload);
            let at = body.windows(32).position(|w| w == ALICE).unwrap();
            body[at..at + 32].copy_from_slice(&DEVICE);
            disp.dispatch(&hdr, &body, NodeId::from(DEVICE));
            let (src, provenance, data) = take(&mut rx).expect("readable payload");
            assert_eq!(src, ALICE);
            assert_eq!(data, b"device claim");
            assert_eq!(
                provenance,
                if verified {
                    SenderProvenance::Signed
                } else {
                    SenderProvenance::Claimed
                }
            );
        }
    }

    /// A relayed envelope names the sending DEVICE; the ratchet was sealed
    /// under its IDENTITY. For a device that does not boot on its master key
    /// the two differ, and opening under the device failed every frame — a
    /// newly linked sibling never admitted into its own family. With the
    /// device mapped to the identity it opens, reaches the app under the
    /// identity, and stays `Signed`.
    #[test]
    fn a_relayed_frame_from_a_device_opens_under_its_identity() {
        const ALICE_DEVICE: [u8; 32] = [0xADu8; 32];
        struct Siblings;
        impl veil_types::SessionInstanceLookup for Siblings {
            fn session_instance(&self, _peer: &[u8; 32]) -> Option<[u8; 16]> {
                None
            }
            fn own_device_pairing(&self, device: &[u8; 32]) -> Option<veil_types::SessionPairing> {
                (*device == ALICE_DEVICE).then_some(veil_types::SessionPairing {
                    identity: ALICE,
                    instance: [0xA3; 16],
                })
            }
        }
        let open_with = |lookup: bool| {
            let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
            learn(&bob, &alice);
            bob.runtime
                .peer_ratchet_keys
                .write()
                .unwrap()
                .get_mut(&ALICE)
                .unwrap()
                .remember_with_device(
                    alice.instance_id,
                    alice.ring.current_ratchet_pk(),
                    u64::MAX,
                    Some(ALICE_DEVICE),
                );
            let payload = seal(&alice, &bob, b"from a sibling device");
            let (disp, _h, mut rx) = dispatcher_for(&bob);
            if lookup {
                *disp.sender_identity_lookup.write().unwrap() = Some(Arc::new(Siblings));
            }
            let (hdr, mut body) = forward_frame([0x05u8; 32], payload);
            // The envelope's sender, as a device relays it: its own id.
            let at = body
                .windows(32)
                .position(|w| w == ALICE)
                .expect("sender field in the envelope");
            body[at..at + 32].copy_from_slice(&ALICE_DEVICE);
            disp.dispatch(&hdr, &body, NodeId::from(RELAY));
            match rx.try_recv() {
                Ok(AppMessage::Deliver {
                    src_node_id,
                    provenance,
                    origin_device,
                    data,
                    ..
                }) => Some((
                    src_node_id,
                    provenance,
                    data.as_ref().to_vec(),
                    origin_device,
                )),
                Ok(other) => panic!("expected a Deliver, got {other:?}"),
                Err(_) => None,
            }
        };

        let (src, provenance, _, _) =
            open_with(false).expect("contact certificate maps relayed device");
        assert_eq!(src, ALICE);
        assert_eq!(provenance, SenderProvenance::Signed);
        let (src, provenance, data, origin_device) = open_with(true).expect("delivered");
        assert_eq!(
            src, ALICE,
            "the app is told the identity, as on a direct session"
        );
        assert_eq!(data, b"from a sibling device");
        assert_eq!(provenance, SenderProvenance::Signed);
        // ...and, as on a direct session, which device sent it: the device is
        // who holds whatever the message offers (a file's bytes).
        assert_eq!(origin_device, Some(ALICE_DEVICE));
    }

    #[test]
    fn relay_cannot_choose_an_authenticated_origin_device() {
        const VERIFIED: [u8; 32] = [0xD1; 32];
        const FORGED: [u8; 32] = [0xF1; 32];
        for certified in [false, true] {
            let (alice, bob) = (party(ALICE, 0xA8), party(BOB, 0xB8));
            learn(&bob, &alice);
            if certified {
                wlock!(bob.runtime.peer_ratchet_keys)
                    .get_mut(&ALICE)
                    .unwrap()
                    .remember_with_device(
                        alice.instance_id,
                        alice.ring.current_ratchet_pk(),
                        u64::MAX,
                        Some(VERIFIED),
                    );
            }
            let payload = seal(&alice, &bob, b"relay-rewritten outer device");
            let (disp, _h, mut rx) = dispatcher_for(&bob);
            let (hdr, body) = forward_frame([0x18; 32], payload);
            let mut forward = veil_proto::delivery::ForwardPayload::decode(&body).unwrap();
            forward.envelope.sender_node_id = FORGED;
            disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
            let AppMessage::Deliver {
                src_node_id,
                provenance,
                origin_device,
                data,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected delivery")
            };
            assert_eq!(src_node_id, ALICE);
            assert_eq!(provenance, SenderProvenance::Signed);
            assert_eq!(data.as_ref(), b"relay-rewritten outer device");
            assert_eq!(origin_device, certified.then_some(VERIFIED));
        }
    }

    #[test]
    fn relayed_sender_lookup_refuses_expired_and_ambiguous_certificates() {
        let (alice, bob) = (party(ALICE, 0xA7), party(BOB, 0xB7));
        let payload = seal(&alice, &bob, b"lookup is not authentication");
        let now = veil_util::unix_secs_now_u64();
        assert_eq!(bob.runtime.peer_identity_for_payload(&payload, now), None);
        learn(&bob, &alice);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&payload, now),
            Some(ALICE)
        );
        let mut cache = wlock!(bob.runtime.peer_ratchet_keys);
        cache
            .entry([0xFA; 32])
            .or_default()
            .remember(alice.instance_id, [0xFB; 32], now);
        drop(cache);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&payload, now),
            None,
            "ambiguous instance cannot pick an identity"
        );
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&payload, now + 1),
            Some(ALICE),
            "expired certificate cannot supply a mapping"
        );
        wlock!(bob.runtime.peer_ratchet_keys)
            .get_mut(&ALICE)
            .unwrap()
            .remember(alice.instance_id, alice.ring.current_ratchet_pk(), now);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&payload, now + 1),
            None
        );
    }

    /// A frame the identity sent under its own id names no separate device.
    #[test]
    fn a_relayed_frame_from_the_identity_itself_names_no_device() {
        let (alice, bob) = (party(ALICE, 0xA6), party(BOB, 0xB6));
        learn(&bob, &alice);
        let payload = seal(&alice, &bob, b"x");
        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0x06u8; 32], payload);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        match rx.try_recv() {
            Ok(AppMessage::Deliver {
                src_node_id,
                origin_device,
                ..
            }) => {
                assert_eq!(src_node_id, ALICE);
                assert_eq!(origin_device, None);
            }
            other => panic!("expected a Deliver, got {other:?}"),
        }
    }

    /// …and it still teaches no route. The ratchet proves who WROTE the
    /// message; it proves nothing about the relay that handed it over, and the
    /// relay is what would go in the cache. Any peer on the path can forward a
    /// genuine frame, so trusting the ratchet here would re-open X/V-01 through
    /// the new door.
    #[test]
    fn a_relayed_ratchet_message_teaches_no_route_to_its_sender() {
        let (alice, bob) = (party(ALICE, 0xA2), party(BOB, 0xB2));
        learn(&bob, &alice);
        let payload = seal(&alice, &bob, b"x");

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0x02u8; 32], payload);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));

        assert_eq!(
            take(&mut rx).expect("delivered").1,
            SenderProvenance::Signed
        );
        assert_eq!(
            rlock!(disp.route_cache).lookup(&ALICE),
            None,
            "a proven AUTHOR is not a proven ROUTE"
        );
    }

    #[test]
    fn a_cached_device_certificate_is_restored_before_the_first_direct_ratchet_open() {
        cached_certificate_open(true);
    }

    #[test]
    fn a_cached_device_certificate_is_restored_before_the_first_relay_ratchet_open() {
        cached_certificate_open(false);
    }

    fn cached_certificate_open(direct: bool) {
        const DEVICE: [u8; 32] = [0xAD; 32];
        let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
        // Separate bounded caches: the verified certificate is still local,
        // but its receive-key entry has been evicted. Model only that trusted
        // cache's write-through, not authorization from the packet's claim.
        assert!(rlock!(bob.runtime.peer_ratchet_keys).is_empty());
        let (mut disp, _endpoint, mut rx) = dispatcher_for(&bob);
        if direct {
            use veil_proto::session::{AttachPayload, CapabilitiesPayload, IdentityPayload};
            let mut sessions = veil_session::SessionRegistry::new();
            sessions.insert(veil_session::SessionEntry {
                session_id: [0x77; 32],
                remote_node_id: DEVICE,
                remote_identity: IdentityPayload {
                    algo: 1,
                    public_key: DEVICE.to_vec(),
                    nonce: vec![],
                    node_id: DEVICE,
                    mlkem_pubkey: None,
                },
                remote_capabilities: CapabilitiesPayload {
                    extra_flags2: 0,
                    extra_flags3: 0,
                    roles_supported: 1,
                    flags: 0,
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
                validated_sovereign_identity: Some(veil_identity::verify::ValidatedIdentity {
                    node_id: ALICE,
                    master_algo: 0,
                    master_pubkey: vec![0xEE; 32],
                    active_identity_pubkey: vec![0xFF; 32],
                    active_identity_algo: 0,
                    active_key_idx: 0,
                    active_device_id: DEVICE,
                    active_instance_id: alice.instance_id,
                }),
            });
            disp.session_registry = Some(Arc::new(std::sync::Mutex::new(sessions)));
        }
        let keys = Arc::clone(&bob.runtime.peer_ratchet_keys);
        let instance = alice.instance_id;
        let key = alice.ring.current_ratchet_pk();
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        *disp.peer_cert_revalidate.lock().unwrap() = Some(Arc::new(move |sender, named| {
            seen.lock().unwrap().push(named);
            if *sender == ALICE && named == Some(instance) {
                wlock!(keys)
                    .entry(ALICE)
                    .or_default()
                    .remember(instance, key, u64::MAX);
            }
        }));
        let payload = seal(&alice, &bob, b"first verified frame");
        let (header, body, hop) = if direct {
            let body = veil_proto::app::AppSendPayload {
                src_app_id: APP,
                app_id: APP,
                endpoint_id: ENDPOINT,
                data: veil_bufpool::pooled_shared_from_vec(payload),
            }
            .encode();
            let mut header = FrameHeader::new(
                FrameFamily::App as u8,
                veil_proto::family::AppMsg::AppSendSealed as u16,
            );
            header.body_len = body.len() as u32;
            (header, body, DEVICE)
        } else {
            let (header, body) = forward_frame([0x15; 32], payload);
            (header, body, RELAY)
        };
        disp.dispatch(&header, &body, NodeId::from(hop));
        let (sender, provenance, data) = take(&mut rx).expect("first frame delivered");
        assert_eq!(sender, ALICE);
        assert_eq!(data, b"first verified frame");
        assert_eq!(
            provenance,
            SenderProvenance::Signed,
            "a verified local certificate must be applied before consuming the message key"
        );
        assert_eq!(*calls.lock().unwrap(), vec![Some(instance)]);
    }

    /// The flag is load-bearing, not decorative: with the sender's certificate
    /// not yet resolved the message still arrives — it is genuine ciphertext
    /// addressed to this device — but the name on it is unconfirmed and must
    /// be reported as a claim.
    #[test]
    fn an_unresolved_sender_certificate_downgrades_the_verdict_not_the_delivery() {
        let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
        // Deliberately no learn: the ciphertext opens, but the sender's key
        // has not yet been verified. A lookup request grants nothing itself.
        let payload = seal(&alice, &bob, b"who am i");
        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let warmed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let requests = Arc::clone(&warmed);
        *disp.peer_cert_warm.lock().unwrap() = Some(Arc::new(move |peer, instance| {
            requests.lock().unwrap().push((peer, instance));
        }));
        let (hdr, body) = forward_frame([0x03u8; 32], payload);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        let (_src, provenance, data) = take(&mut rx).expect("delivered anyway");
        assert_eq!(data, b"who am i");
        assert_eq!(provenance, SenderProvenance::Claimed);
        assert_eq!(*warmed.lock().unwrap(), vec![(ALICE, alice.instance_id)]);

        // Model completion of the existing certificate verifier. Only after
        // it publishes the exact device key can a fresh retry become Signed.
        learn(&bob, &alice);
        let retry = seal(&alice, &bob, b"verified retry");
        let (hdr, body) = forward_frame([0x04u8; 32], retry);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        let (_src, provenance, data) = take(&mut rx).expect("verified retry delivered");
        assert_eq!(data, b"verified retry");
        assert_eq!(provenance, SenderProvenance::Signed);
        assert_eq!(
            warmed.lock().unwrap().len(),
            1,
            "verified traffic does no lookup"
        );
        assert_eq!(
            rlock!(disp.route_cache).lookup(&ALICE),
            None,
            "certificate verification does not bless the relay as a route"
        );
    }

    fn deliver_sealed(disp: &FrameDispatcher, direct: bool, id: u8, payload: Vec<u8>) {
        deliver_sealed_at(disp, direct, id, payload, veil_util::unix_secs_now_u64());
    }

    fn deliver_sealed_at(
        disp: &FrameDispatcher,
        direct: bool,
        id: u8,
        payload: Vec<u8>,
        created_at: u64,
    ) {
        if direct {
            let body = veil_proto::app::AppSendPayload {
                src_app_id: [0xA1; 32],
                app_id: APP,
                endpoint_id: ENDPOINT,
                data: veil_bufpool::pooled_shared_from_vec(payload),
            }
            .encode();
            let mut hdr = veil_proto::header::FrameHeader::new(
                veil_proto::family::FrameFamily::App as u8,
                veil_proto::family::AppMsg::AppSendSealed as u16,
            );
            hdr.body_len = body.len() as u32;
            disp.dispatch(&hdr, &body, NodeId::from(ALICE));
        } else {
            let (hdr, body) = forward_frame_at([id; 32], payload, created_at);
            disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        }
    }

    #[test]
    fn ordered_relative_envelope_crosses_relays_with_unrelated_calendars() {
        use std::time::Duration;

        let relay_two = [0xEF; 32];
        let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
        learn(&bob, &alice);
        let (terminal, _endpoint, mut deliveries) = dispatcher_for(&bob);
        let mut first = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        first.local_node_id = RELAY;
        let mut first_tx = veil_session::SessionTxRegistry::new();
        let mut first_egress = first_tx.register(relay_two);
        first.session_tx_registry = Some(Arc::new(RwLock::new(first_tx)));
        let mut second = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
        second.local_node_id = relay_two;
        let mut second_tx = veil_session::SessionTxRegistry::new();
        let mut second_egress = second_tx.register(BOB);
        second.session_tx_registry = Some(Arc::new(RwLock::new(second_tx)));
        wlock!(first.route_cache).insert(BOB, relay_two, 1, 1);

        let local = veil_util::unix_secs_now_u64();
        let year = 365 * 86_400;
        for (index, skew) in [120, 3_600, 86_400, year, 10 * year]
            .into_iter()
            .flat_map(|offset| [-offset, offset])
            .enumerate()
        {
            let stamp = local.checked_add_signed(skew).unwrap();
            let id = [0xE2 + index as u8; 32];
            let encrypted = seal(&alice, &bob, b"relative delivery");
            let (header, bytes) = forward_frame_at(id, encrypted, stamp);
            let mut expired = veil_proto::codec::encode_frame(&header, &bytes);
            assert!(ForwardPayload::set_ordered_lifetime(
                &mut expired,
                Duration::ZERO
            ));
            let (expired_header, body) = expired.split_at(veil_proto::HEADER_SIZE);
            first.dispatch(
                &veil_proto::codec::decode_header(expired_header).unwrap(),
                body,
                NodeId::from(ALICE),
            );
            assert!(first_egress.try_recv().is_err());

            let mut live = veil_proto::codec::encode_frame(&header, &bytes);
            assert!(ForwardPayload::set_ordered_lifetime(
                &mut live,
                Duration::from_secs(20)
            ));
            let (header, body) = live.split_at(veil_proto::HEADER_SIZE);
            first.dispatch(
                &veil_proto::codec::decode_header(header).unwrap(),
                body,
                NodeId::from(ALICE),
            );
            let (_, frame) = first_egress.try_recv().expect("first relay");
            let (header, body) = frame.split_at(veil_proto::HEADER_SIZE);
            second.dispatch(
                &veil_proto::codec::decode_header(header).unwrap(),
                body,
                NodeId::from(RELAY),
            );
            let (_, frame) = second_egress.try_recv().expect("second relay");
            let fields = ForwardPayload::frame_lifetime(&frame).unwrap();
            assert!(
                fields
                    .remaining
                    .is_some_and(|budget| budget < Duration::from_secs(20))
            );
            assert_eq!(fields.created_at, stamp);
            let (header, body) = frame.split_at(veil_proto::HEADER_SIZE);
            terminal.dispatch(
                &veil_proto::codec::decode_header(header).unwrap(),
                body,
                NodeId::from(relay_two),
            );
            let (_, provenance, message) = take(&mut deliveries).expect("terminal delivery");
            assert_eq!(provenance, SenderProvenance::Signed);
            assert_eq!(message, b"relative delivery");
        }

        let (_, payload) = forward_frame_at(
            [0xEC; 32],
            seal(&alice, &bob, b"recursive relative delivery"),
            local - (10 * year) as u64,
        );
        let rr = RecursiveRelayPayload {
            dst_node_id: BOB,
            originator_pseudonym: RecursiveRelayPayload::make_pseudonym(&ALICE, 1),
            query_id: 1,
            hop_count: 2,
            payload,
        };
        let frame = encode_recursive_relay_frame(
            &rr,
            Some(std::time::Instant::now() + Duration::from_secs(8)),
        )
        .unwrap();
        let (header, body) = frame.split_at(veil_proto::HEADER_SIZE);
        second.dispatch(
            &veil_proto::codec::decode_header(header).unwrap(),
            body,
            NodeId::from(RELAY),
        );
        let (_, frame) = second_egress.try_recv().expect("recursive direct handoff");
        let fields = ForwardPayload::frame_lifetime(&frame).unwrap();
        assert!(!fields.source);
        assert!(
            fields
                .remaining
                .is_some_and(|budget| budget < Duration::from_secs(8))
        );
        let (header, body) = frame.split_at(veil_proto::HEADER_SIZE);
        terminal.dispatch(
            &veil_proto::codec::decode_header(header).unwrap(),
            body,
            NodeId::from(relay_two),
        );
        let (_, provenance, message) = take(&mut deliveries).expect("recursive delivery");
        assert_eq!(provenance, SenderProvenance::Signed);
        assert_eq!(message, b"recursive relative delivery");
    }

    #[tokio::test]
    async fn incoming_ratchets_retry_after_witness_refresh_and_use_the_verified_calendar() {
        use veil_identity::publication_time_transport::{
            PublicationTimeSource, PublicationTimeWitness, answer_publication_time,
        };

        let local = veil_util::unix_secs_now_u64();
        let year = 365 * 24 * 60 * 60;
        let offsets = [120, 3600, 86_400, year, 10 * year];
        for direct in [true, false] {
            for trusted in offsets
                .into_iter()
                .flat_map(|offset| [local - offset, local + offset])
            {
                let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
                wlock!(bob.runtime.peer_ratchet_keys)
                    .entry(ALICE)
                    .or_default()
                    .remember_verified_device(
                        alice.instance_id,
                        alice.ring.current_ratchet_pk(),
                        trusted - 60..=trusted + 60,
                        Some(ALICE),
                    );
                let scope = [0xC4; 32];
                let mut witnesses = Vec::new();
                let mut servers = tokio::task::JoinSet::new();
                for index in 1..=3 {
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let key = ed25519_dalek::SigningKey::from_bytes(&[index; 32]);
                    witnesses.push(PublicationTimeWitness {
                        address: listener.local_addr().unwrap(),
                        public_key: key.verifying_key().to_bytes(),
                    });
                    servers.spawn(async move {
                        let (stream, _) = listener.accept().await.unwrap();
                        answer_publication_time(stream, &scope, &key, || Some((trusted, 0)))
                            .await
                            .unwrap();
                    });
                }
                let Ok(witnesses) = witnesses.try_into() else {
                    panic!("expected exactly three witnesses");
                };
                let source = Arc::new(PublicationTimeSource::new(scope, witnesses).unwrap());
                let (mut disp, _endpoint, mut rx) = dispatcher_for(&bob);
                Arc::make_mut(&mut disp.crypto).publication_time = Some(Arc::clone(&source));
                let payload = seal(&alice, &bob, b"cold receive");
                for _ in 0..4 {
                    deliver_sealed_at(&disp, direct, 0xE2, payload.clone(), trusted);
                }
                assert!(take(&mut rx).is_none());
                assert!(bob.runtime.store.is_empty());
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    while source.cached_interval().is_none() {
                        tokio::task::yield_now().await;
                    }
                    servers.shutdown().await;
                })
                .await
                .expect("receiving the frame starts the required witness refresh");

                // Retry the exact same ciphertext and content ID. A lost
                // witness sample must not spend any ratchet or dedup state.
                deliver_sealed_at(&disp, direct, 0xE2, payload, trusted);
                let (_, provenance, data) = take(&mut rx).expect("cold frame became deliverable");
                assert_eq!(provenance, SenderProvenance::Signed);
                assert_eq!(data, b"cold receive");

                let held = seal(&alice, &bob, b"held receive");
                if direct {
                    deliver_sealed(&disp, true, 0xE3, held);
                } else {
                    let mut relay = crate::make_test_dispatcher(veil_cfg::NodeRole::Core);
                    relay.local_node_id = RELAY;
                    Arc::make_mut(&mut relay.crypto).publication_time = Some(Arc::clone(&source));
                    let mut tx = veil_session::SessionTxRegistry::new();
                    let mut egress = tx.register(BOB);
                    relay.session_tx_registry = Some(Arc::new(RwLock::new(tx)));
                    for timestamp in [trusted - 3601, trusted + 301] {
                        let (header, bytes) = forward_frame_at([0xE3; 32], held.clone(), timestamp);
                        let result = relay.dispatch(&header, &bytes, NodeId::from(ALICE));
                        assert!(matches!(result, DispatchResult::NoResponse));
                        assert!(
                            egress.try_recv().is_err(),
                            "out-of-window envelope reached egress"
                        );
                    }
                    let (header, bytes) = forward_frame_at([0xE3; 32], held, trusted);
                    relay.dispatch(&header, &bytes, NodeId::from(ALICE));
                    let (_, frame) = egress.try_recv().expect("relay uses the verified calendar");
                    let header = veil_proto::codec::decode_header(&frame).unwrap();
                    disp.dispatch(
                        &header,
                        &frame[veil_proto::HEADER_SIZE..],
                        NodeId::from(RELAY),
                    );
                }
                let (_, provenance, data) = take(&mut rx).expect("held conversation still works");
                assert_eq!(provenance, SenderProvenance::Signed);
                assert_eq!(data, b"held receive");

                // Neither a future activation nor a past expiry can restore
                // provenance solely from the already established chain.
                for (id, validity) in [
                    (0xE4, trusted + 30..=trusted + 60),
                    (0xE5, trusted - 60..=trusted - 30),
                ] {
                    wlock!(bob.runtime.peer_ratchet_keys)
                        .get_mut(&ALICE)
                        .unwrap()
                        .remember_verified_device(
                            alice.instance_id,
                            alice.ring.current_ratchet_pk(),
                            validity,
                            Some(ALICE),
                        );
                    deliver_sealed_at(
                        &disp,
                        direct,
                        id,
                        seal(&alice, &bob, b"outside window"),
                        trusted,
                    );
                    let (_, provenance, _) = take(&mut rx).expect("only transport provenance");
                    assert_ne!(provenance, SenderProvenance::Signed);
                }
            }
        }
    }

    #[test]
    fn a_refused_unproven_prologue_requests_certificate_without_resetting_the_chain() {
        for direct in [false, true] {
            let (alice, bob) = (party(ALICE, 0xA3), party(BOB, 0xB3));
            let (disp, _handle, mut rx) = dispatcher_for(&bob);
            deliver_sealed(&disp, direct, 0x31, seal(&alice, &bob, b"old context"));
            assert_eq!(take(&mut rx).unwrap().2, b"old context");
            let restarted = party(ALICE, 0xA3);
            let payload = seal(&restarted, &bob, b"after restart");
            let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
            let captured = Arc::clone(&requests);
            *disp.peer_cert_warm.lock().unwrap() = Some(Arc::new(move |peer, instance| {
                captured.lock().unwrap().push((peer, instance));
            }));
            deliver_sealed(&disp, direct, 0x32, payload.clone());
            assert!(
                take(&mut rx).is_none(),
                "unknown authorship cannot replace a held chain"
            );
            assert_eq!(
                *requests.lock().unwrap(),
                vec![(ALICE, restarted.instance_id)]
            );
            assert_eq!(bob.runtime.peer_entry_authenticated(&ALICE), Some(false));
            learn(&bob, &restarted);
            deliver_sealed(&disp, direct, 0x33, payload);
            let (_, provenance, body) = take(&mut rx).expect("verified retry can recover");
            assert_eq!(provenance, SenderProvenance::Signed);
            assert_eq!(body, b"after restart");
            assert_eq!(requests.lock().unwrap().len(), 1);
        }
    }

    /// A frame that dropped its post-quantum leg is not delivered at all.
    /// Refused, never accepted with a classical-only derivation — which is the
    /// entire reason the leg is mandatory rather than negotiated.
    #[test]
    fn a_post_quantum_downgrade_is_not_delivered() {
        let (alice, bob) = (party(ALICE, 0xA4), party(BOB, 0xB4));
        learn(&bob, &alice);
        let good = seal(&alice, &bob, b"downgrade me");

        // Cut the ML-KEM encapsulation key out of the frame behind the
        // prologue and clear its presence flags.
        const PAYLOAD_HEADER: usize = 1 + 1 + 1 + 16 + 16;
        const FRAME_FIXED: usize = 2 + 1 + 1 + 32 + 4 + 4;
        const EK_LEN: usize = 1184;
        let frame_at = PAYLOAD_HEADER + veil_ratchet::PQXDH_PROLOGUE_LEN;
        let mut stripped = good[..frame_at + FRAME_FIXED].to_vec();
        stripped[frame_at + 3] = 0;
        stripped.extend_from_slice(&good[frame_at + FRAME_FIXED + EK_LEN..]);
        assert_ne!(stripped, good, "the probe must actually change the frame");

        let (disp, _h, mut rx) = dispatcher_for(&bob);

        // Refused for the RIGHT reason, asserted through the same handle the
        // dispatcher opens with. Non-delivery alone does not say this: the
        // encapsulation key also sits inside the frame's authenticated header,
        // so cutting it out breaks the tag as well — and a build that had
        // quietly made the post-quantum leg optional would still fail the tag
        // and still not deliver. A break-check probe that did exactly that
        // walked straight through the delivery assertion below.
        assert_eq!(
            bob.runtime
                .open_payload(&ALICE, &stripped, veil_util::unix_secs_now_u64())
                .unwrap_err(),
            veil_e2e::RatchetSpliceError::Ratchet(veil_ratchet::RatchetError::PqDowngrade),
            "the missing leg must be refused BEFORE the tag is ever reached"
        );

        let (hdr, body) = forward_frame([0x04u8; 32], stripped);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert!(
            take(&mut rx).is_none(),
            "a frame with no post-quantum leg must not reach the app"
        );

        // The unmangled one does, so the refusal was about the missing leg.
        let (hdr, body) = forward_frame([0x05u8; 32], good);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert_eq!(
            take(&mut rx).expect("delivered").2,
            b"downgrade me",
            "the genuine frame still opens"
        );
    }

    /// A flood of first contacts is bounded by a pot the flooder cannot widen.
    ///
    /// Opening a ratchet prologue costs a PQXDH accept against every
    /// still-usable mailbox secret, and that is paid before anything about the
    /// sender is proven. The per-peer cap on unproven conversations is keyed
    /// by the node id the SENDER claims, which costs nothing to vary — so each
    /// fresh claim brought its own allowance and the work scaled with claims
    /// rather than with peers (report14 V14-M5).
    ///
    /// Driven through `decrypt_forward_payload` rather than `dispatch`: the
    /// frame path in front of it has limiters of its own keyed by the RELAY,
    /// and a test that went through them would be measuring those instead.
    #[test]
    fn a_flood_of_unproven_senders_runs_out_of_budget() {
        let (alice, bob) = (party(ALICE, 0xA7), party(BOB, 0xB7));
        learn(&bob, &alice);
        let (disp, _h, _rx) = dispatcher_for(&bob);

        let open = |disp: &crate::FrameDispatcher, from: &Party, body: &[u8]| {
            let envelope = veil_proto::delivery::DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any(bob.node_id),
                sender_node_id: from.node_id,
                src_app_id: APP,
                app_id: APP,
                endpoint_id: ENDPOINT,
                content_id: [0u8; 32],
                created_at: veil_util::unix_secs_now_u64(),
                ttl_secs: 60,
                payload: body.to_vec(),
                trace_id: 0,
                require_ack: false,
            };
            let (mut s, mut sa, mut a, mut e) = ([0u8; 32], [0u8; 32], [0u8; 32], 0u32);
            disp.decrypt_forward_payload(
                body.first().copied(),
                &[],
                &envelope,
                &mut s,
                &mut sa,
                &mut a,
                &mut e,
                NodeId::from([0u8; 32]),
                Some(veil_util::unix_secs_now_u64().into()),
            )
        };

        // Alice first, while the pot is full: this is what makes her PROVEN,
        // and proven is the state the flood below must not be able to touch.
        let first = seal(&alice, &bob, b"first");
        assert!(
            open(&disp, &alice, &first).is_some(),
            "the fixture cannot even open an ordinary frame"
        );

        // The flood: well-formed frames from claimed senders nobody has
        // proven. They do not open — a stranger cannot seal to this node — and
        // that is the point: the cost this bounds is paid BY TRYING.
        let burst = veil_proto::budget::UNPROVEN_RATCHET_OPEN_BURST as usize;
        for i in 0..burst + 8 {
            let mut claimed = [0u8; 32];
            claimed[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let stranger = party(claimed, 0xC0u8.wrapping_add(i as u8));
            let body = seal(&stranger, &bob, b"hello");
            let _ = open(&disp, &stranger, &body);
        }

        // The pot is spent, which is what says the flood was charged for.
        {
            let mut bucket = disp
                .abuse
                .unproven_ratchet_open_budget
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            assert!(
                !bucket.allow_at(std::time::Instant::now()),
                "the strangers were not charged: the work scales with claimed \
                 ids, which is the finding"
            );
        }

        // And Alice still opens with the pot empty. A defence against
        // strangers that also stops an established conversation is not a
        // defence, it is the same denial with a different author.
        let second = seal(&alice, &bob, b"second");
        assert!(
            open(&disp, &alice, &second).is_some(),
            "a proven peer must not come out of the strangers' pot"
        );
    }

    /// The host's half of the contract: state goes out, the process restarts,
    /// state comes back, and the conversation carries on from where it was.
    /// Everything about this design rests on that round trip working — veil
    /// keeps nothing.
    #[test]
    fn a_conversation_survives_the_host_persisting_and_restoring_it() {
        let (alice, bob) = (party(ALICE, 0xA5), party(BOB, 0xB5));
        learn(&bob, &alice);

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0x06u8; 32], seal(&alice, &bob, b"first"));
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert_eq!(take(&mut rx).expect("delivered").2, b"first");

        // Bob answers, so Alice stops re-attaching the prologue and her next
        // message is a bare frame. Until that happens a wiped store simply
        // re-keys off the repeated prologue, which is the recovery the repeat
        // exists for and would hide the thing this test is about.
        let reply = seal(&bob, &alice, b"got it");
        alice
            .runtime
            .open_payload(&BOB, &reply, veil_util::unix_secs_now_u64())
            .expect("Alice opens Bob's reply");
        let bare = seal(&alice, &bob, b"second");
        assert_eq!(bare[2], 1, "a bare frame, no prologue to fall back on");

        // What the host would write out, and what it names.
        let dirty = bob.runtime.store.drain_dirty();
        assert_eq!(dirty.len(), 1, "exactly one conversation to persist");
        let key = dirty[0];
        let blob = bob.runtime.store.export(&key).expect("held");
        assert_eq!(key.peer_node_id, ALICE);
        assert_eq!(key.peer_instance_id, alice.instance_id);
        assert_eq!(key.local_instance_id, bob.instance_id);

        // The process goes away and comes back with an empty store.
        assert!(bob.runtime.store.forget(&key));
        assert!(bob.runtime.store.is_empty());
        let (hdr, body) = forward_frame([0x07u8; 32], bare.clone());
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert!(
            take(&mut rx).is_none(),
            "without its state the conversation cannot open — which is exactly \
             why the host must persist after every operation"
        );

        // Restored, the very same frame opens: the failed attempt consumed
        // nothing, because there was nothing to consume.
        bob.runtime
            .store
            .import(&key, &blob, veil_util::unix_secs_now_u64())
            .expect("restore");
        let (hdr, body) = forward_frame([0x08u8; 32], bare);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        let (_src, provenance, data) = take(&mut rx).expect("delivered after restore");
        assert_eq!(data, b"second");
        assert_eq!(
            provenance,
            SenderProvenance::Signed,
            "and it is still the same authenticated conversation"
        );

        // And it carries on from there rather than from the beginning.
        let (hdr, body) = forward_frame([0x09u8; 32], seal(&alice, &bob, b"third"));
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert_eq!(take(&mut rx).expect("delivered").2, b"third");
    }

    #[test]
    fn a_restored_relay_conversation_opens_before_device_certificates_are_resolved() {
        const PHYSICAL: [u8; 32] = [0xD7; 32];
        for certified in [false, true] {
            let (alice, bob) = (party(ALICE, 0xA7), party(BOB, 0xB7));
            if certified {
                learn(&bob, &alice);
            }
            let first = seal(&alice, &bob, b"before restart");
            bob.runtime
                .open_payload(&ALICE, &first, veil_util::unix_secs_now_u64())
                .unwrap();
            let answer = seal(&bob, &alice, b"answer");
            alice
                .runtime
                .open_payload(&BOB, &answer, veil_util::unix_secs_now_u64())
                .unwrap();
            let bare = seal(&alice, &bob, b"after restart");
            assert_eq!(bare[2], 1);
            let key = bob.runtime.store.keys()[0];
            let blob = bob.runtime.store.export(&key).unwrap();
            bob.runtime.store.forget(&key);
            bob.runtime
                .store
                .import(&key, &blob, veil_util::unix_secs_now_u64())
                .unwrap();
            wlock!(bob.runtime.peer_ratchet_keys).clear();
            let now = veil_util::unix_secs_now_u64();
            assert_eq!(
                bob.runtime.peer_identity_for_payload(&bare, now),
                Some(ALICE)
            );

            let (disp, _h, mut rx) = dispatcher_for(&bob);
            let (hdr, body) = forward_frame([0xDA; 32], bare.clone());
            let mut forward = veil_proto::delivery::ForwardPayload::decode(&body).unwrap();
            forward.envelope.sender_node_id = PHYSICAL;
            let good = forward.envelope.payload.clone();
            *forward.envelope.payload.last_mut().unwrap() ^= 1;
            disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
            assert!(
                take(&mut rx).is_none(),
                "the restored context cannot authenticate a forgery"
            );
            forward.envelope.payload = good;
            forward.envelope.content_id = [0xDC; 32];
            disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
            let AppMessage::Deliver {
                src_node_id,
                provenance,
                origin_device,
                data,
                ..
            } = rx
                .try_recv()
                .expect("resumed bare frame must open before certificate warmup")
            else {
                panic!("expected Deliver")
            };
            assert_eq!(src_node_id, ALICE);
            assert_eq!(data.as_ref(), b"after restart");
            // A stored conversation preserves decryption, not current authority.
            // The runtime verifier must resolve the sender after this restart.
            assert_eq!(provenance, SenderProvenance::Claimed);
            assert_eq!(
                origin_device, None,
                "neither the outer claim nor the context proves a device"
            );
            assert_eq!(rlock!(disp.route_cache).lookup(&ALICE), None);

            let mut ambiguous = key;
            ambiguous.peer_node_id = [0xDB; 32];
            bob.runtime.store.import(&ambiguous, &blob, now).unwrap();
            assert_eq!(bob.runtime.peer_identity_for_payload(&bare, now), None);
        }
    }

    #[test]
    fn a_restored_relay_opens_a_pending_prologue_without_granting_device_authority() {
        const PHYSICAL: [u8; 32] = [0xD8; 32];
        let (alice, bob) = (party(ALICE, 0xA8), party(BOB, 0xB8));
        learn(&bob, &alice);
        let first = seal(&alice, &bob, b"before receiver restart");
        bob.runtime
            .open_payload(&ALICE, &first, veil_util::unix_secs_now_u64())
            .unwrap();
        // Alice has not received an answer: her next frame still carries the
        // original prologue, even though Bob already holds this conversation.
        let pending = seal(&alice, &bob, b"pending prologue after restart");
        assert_eq!(pending[2], 0);
        let key = bob.runtime.store.keys()[0];
        let blob = bob.runtime.store.export(&key).unwrap();
        bob.runtime.store.forget(&key);
        bob.runtime
            .store
            .import(&key, &blob, veil_util::unix_secs_now_u64())
            .unwrap();
        wlock!(bob.runtime.peer_ratchet_keys).clear();

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0xDD; 32], pending.clone());
        let mut forward = veil_proto::delivery::ForwardPayload::decode(&body).unwrap();
        forward.envelope.sender_node_id = PHYSICAL;
        let good = forward.envelope.payload.clone();
        *forward.envelope.payload.last_mut().unwrap() ^= 1;
        disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
        assert!(
            take(&mut rx).is_none(),
            "a held context cannot authenticate a forgery"
        );
        assert_eq!(bob.runtime.store.export(&key).unwrap(), blob);
        assert!(
            lock!(disp.unopenable_replied).is_empty(),
            "a refused retained prologue must not reset the sender"
        );

        forward.envelope.payload = good;
        forward.envelope.content_id = [0xDE; 32];
        disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
        let AppMessage::Deliver {
            src_node_id,
            provenance,
            origin_device,
            data,
            ..
        } = rx
            .try_recv()
            .expect("the retained prologue must use its restored conversation")
        else {
            panic!("expected Deliver")
        };
        assert_eq!(src_node_id, ALICE);
        assert_eq!(provenance, SenderProvenance::Claimed);
        assert_eq!(data.as_ref(), b"pending prologue after restart");
        assert_eq!(
            origin_device, None,
            "a decryption context proves no physical device"
        );
        assert_eq!(rlock!(disp.route_cache).lookup(&ALICE), None);
        let held = bob.runtime.store.export(&key).unwrap();

        forward.envelope.content_id = [0xDF; 32];
        disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
        assert!(
            take(&mut rx).is_none(),
            "a distinct carrier cannot replay the prologue's frame"
        );
        assert_eq!(bob.runtime.store.export(&key).unwrap(), held);
        assert!(lock!(disp.unopenable_replied).is_empty());

        let now = veil_util::unix_secs_now_u64();
        // The retained context does not stand in for a resolved certificate:
        // even Alice's new, genuine prologue cannot replace the held chain
        // without its verified device key and the normal freshness checks.
        assert_eq!(alice.runtime.forget_peer(&BOB), 1);
        let fresh = seal(&alice, &bob, b"new unverified conversation");
        assert_eq!(fresh[2], 0);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&fresh, now),
            Some(ALICE)
        );
        forward.envelope.payload = fresh;
        forward.envelope.content_id = [0xE0; 32];
        disp.dispatch(&hdr, &forward.encode(), NodeId::from(RELAY));
        assert!(
            take(&mut rx).is_none(),
            "a context must not authorize a replacement prologue"
        );
        assert_eq!(bob.runtime.store.export(&key).unwrap(), held);
        assert!(lock!(disp.unopenable_replied).is_empty());

        let mut unsupported = pending.clone();
        unsupported[1] = 0xFF;
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&unsupported, now),
            None
        );
        unsupported = pending.clone();
        unsupported[2] = 0xFF;
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&unsupported, now),
            None
        );
        let mut wrong_recipient = pending.clone();
        wrong_recipient[19..35].fill(0xF0);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&wrong_recipient, now),
            None
        );

        let mut ambiguous = key;
        ambiguous.peer_node_id = [0xDB; 32];
        bob.runtime.store.import(&ambiguous, &held, now).unwrap();
        assert_eq!(bob.runtime.peer_identity_for_payload(&pending, now), None);
        bob.runtime.store.forget(&ambiguous);
        bob.runtime.store.forget(&key);
        assert_eq!(
            bob.runtime.peer_identity_for_payload(&pending, now),
            None,
            "no held context means no authority to start a conversation"
        );
    }

    /// The anonymous path is STANDARD traffic, not an attack, and gating it
    /// behind the ratchet would have broken it. A meta-E2E envelope must still
    /// open, and must still arrive anonymous — a named ratchet conversation is
    /// the one thing that path cannot become.
    #[test]
    fn the_anonymous_path_still_works_and_is_still_anonymous() {
        let bob = party(BOB, 0xB6);
        let ek = bob.ring.current_ek();
        let wire = veil_e2e::meta_encrypt(
            &ek,
            &ALICE,
            &[0xA1u8; 32],
            &APP,
            ENDPOINT,
            &BOB,
            b"anonymously yours",
        )
        .expect("meta_encrypt");

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        // Anonymity is the outer envelope's zeroed sender; the real one is
        // inside the ciphertext.
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::family::{DeliveryMsg, FrameFamily};
        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(BOB),
            sender_node_id: [0u8; 32],
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x09u8; 32],
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 3600,
            payload: wire,
            trace_id: 0,
            require_ack: false,
        };
        let body = ForwardPayload {
            next_hop_node_id: BOB,
            envelope,
            relay_hops: 1,
            delivery_attempt: None,
            traffic_class: None,
        }
        .encode();
        let mut hdr = veil_proto::header::FrameHeader::new(
            FrameFamily::Delivery as u8,
            DeliveryMsg::Forward as u16,
        );
        hdr.body_len = body.len() as u32;
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));

        let (src, provenance, data) = take(&mut rx).expect("the anonymous path must still deliver");
        assert_eq!(data, b"anonymously yours");
        assert_eq!(src, ALICE, "the inner sender is recovered as before");
        assert_eq!(
            provenance,
            SenderProvenance::Claimed,
            "and stays a claim: ML-KEM to a published key proves nothing about \
             origin, so anyone could have named Alice here"
        );
        assert!(
            bob.runtime.store.is_empty(),
            "an anonymous message must not open a named conversation"
        );
    }

    /// The direct-session path, which is where most one-to-one traffic goes.
    /// Positive assertion: an `APP_SEND_SEALED` from a live session peer opens
    /// through the ratchet and reaches the app as authenticated — not as the
    /// `SessionPeer` an unsealed `APP_SEND` over the same session would give.
    #[test]
    fn a_direct_session_message_goes_through_the_ratchet_and_is_signed() {
        use veil_proto::app::AppSendPayload;
        use veil_proto::family::{AppMsg, FrameFamily};

        let (alice, bob) = (party(ALICE, 0xA7), party(BOB, 0xB7));
        learn(&bob, &alice);
        let sealed = seal(&alice, &bob, b"over a live session");
        assert_eq!(
            sealed.first().copied(),
            Some(veil_proto::RATCHET_E2E_MARKER),
            "the direct path carries the same payload format as the relay path"
        );

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let payload = AppSendPayload {
            src_app_id: [0xA1u8; 32],
            app_id: APP,
            endpoint_id: ENDPOINT,
            data: veil_bufpool::pooled_shared_from_vec(sealed),
        }
        .encode();
        let mut hdr = veil_proto::header::FrameHeader::new(
            FrameFamily::App as u8,
            AppMsg::AppSendSealed as u16,
        );
        hdr.body_len = payload.len() as u32;
        disp.dispatch(&hdr, &payload, NodeId::from(ALICE));

        let (src, provenance, data) = take(&mut rx).expect("delivered");
        assert_eq!(src, ALICE);
        assert_eq!(data, b"over a live session");
        assert_eq!(
            provenance,
            SenderProvenance::Signed,
            "an unsealed APP_SEND over the same session would be SessionPeer; \
             this is strictly more, and it is the whole reason the direct \
             branch was changed"
        );
    }

    /// A node with no device identity keeps working. It published no ratchet
    /// key, so nothing can be keyed to it — but it must not choke on a frame
    /// that names it, and its ML-KEM paths must be untouched.
    #[test]
    fn a_node_without_a_device_identity_drops_a_ratchet_frame_and_survives() {
        let (alice, bob) = (party(ALICE, 0xA8), party(BOB, 0xB8));
        let payload = seal(&alice, &bob, b"nobody home");
        *wlock!(bob.runtime.local_instance_id) = None;

        let (disp, _h, mut rx) = dispatcher_for(&bob);
        let (hdr, body) = forward_frame([0x0Au8; 32], payload);
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert!(take(&mut rx).is_none());

        // And an ordinary plaintext envelope still lands.
        let (hdr, body) = forward_frame([0x0Bu8; 32], b"plain".to_vec());
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert_eq!(take(&mut rx).expect("delivered").2, b"plain");
    }

    /// What a test signer hands back: recognisable, and not a real signature —
    /// the dispatcher only carries it, the runtime is what verifies.
    fn fake_reply(peer: [u8; 32]) -> veil_proto::AuthAppDeliver {
        veil_proto::AuthAppDeliver {
            version: veil_proto::AuthAppDeliver::VERSION,
            sender_node_id: BOB,
            sig_key_idx: 0,
            timestamp: 1_700_000_000,
            nonce: 0x5151,
            dst_node_id: peer,
            app_id: veil_proto::RATCHET_UNOPENABLE_APP_ID,
            endpoint_id: 0,
            data: Vec::new(),
            reply_blocks: Vec::new(),
            signature: vec![0x51; 64],
        }
    }

    /// A bare ratchet frame from Alice for a conversation Bob does not hold.
    fn frame_for_no_conversation(bob: &Party) -> Vec<u8> {
        // marker ‖ version ‖ kind=FRAME ‖ sender_instance ‖ OUR instance ‖ body
        let mut sealed = vec![veil_proto::RATCHET_E2E_MARKER, 1, 1];
        sealed.extend_from_slice(&[0xA1; 16]);
        sealed.extend_from_slice(&bob.instance_id);
        sealed.extend_from_slice(&[0x5A; 64]);
        sealed
    }

    /// Decision 3a: a relayed sender used to hear NOTHING when its frame did
    /// not open, so it kept sealing into a conversation Bob no longer held.
    /// Now Bob answers — signed, since a relay names nobody — back through
    /// the relay the frame came in on, and once per interval per peer.
    #[test]
    fn a_relayed_frame_for_a_conversation_we_do_not_hold_is_answered_signed_through_its_relay() {
        use veil_proto::delivery::ForwardPayload;
        use veil_session::SessionTxRegistry;

        let bob = party(BOB, 0xB1);
        let (mut disp, _handle, mut rx) = dispatcher_for(&bob);
        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut relay_rx = reg.write().unwrap().register(RELAY);
        disp.session_tx_registry = Some(Arc::clone(&reg));
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let asked = Arc::clone(&asked);
            *disp.unopenable_signer.lock().unwrap() = Some(Arc::new(move |peer, timestamp| {
                asked.lock().unwrap().push(*peer);
                let mut reply = fake_reply(*peer);
                reply.timestamp = timestamp;
                Some(reply)
            }));
        }

        let (hdr, body) = forward_frame([0x01u8; 32], frame_for_no_conversation(&bob));
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));

        assert_eq!(
            *asked.lock().unwrap(),
            vec![ALICE],
            "signed for the claimed sender"
        );
        let (_, bytes) = relay_rx
            .try_recv()
            .expect("the reply goes back through the relay");
        let reply_hdr = veil_proto::codec::decode_header(&bytes).expect("header");
        assert_eq!(reply_hdr.family, FrameFamily::Delivery as u8);
        assert_eq!(reply_hdr.msg_type, DeliveryMsg::Forward as u16);
        let fwd = ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..])
            .expect("a Forward the relay can pass on");
        assert_eq!(fwd.next_hop_node_id, RELAY);
        assert_eq!(fwd.envelope.recipient_node_id(), ALICE);
        assert_eq!(fwd.envelope.sender_node_id, BOB);
        assert_eq!(fwd.envelope.app_id, veil_proto::RATCHET_UNOPENABLE_APP_ID);
        let carried =
            veil_proto::AuthAppDeliver::decode(&fwd.envelope.payload).expect("the signed reply");
        assert_eq!(carried.timestamp, fwd.envelope.created_at);
        assert_eq!(carried.signature, fake_reply(ALICE).signature);
        assert_eq!(carried.app_id, veil_proto::RATCHET_UNOPENABLE_APP_ID);
        assert!(take(&mut rx).is_none(), "nothing opened, nothing delivered");

        // The frames Alice had in flight keep coming; answering each would
        // kill the conversation she has only just re-keyed.
        let (hdr, body) = forward_frame([0x02u8; 32], frame_for_no_conversation(&bob));
        disp.dispatch(&hdr, &body, NodeId::from(RELAY));
        assert!(
            relay_rx.try_recv().is_err(),
            "one reply per interval per peer"
        );
        assert_eq!(asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn signed_recovery_uses_one_live_alternative_after_incoming_session_closes() {
        use veil_proto::delivery::ForwardPayload;
        use veil_proto::ipc::RatchetDiagnosticStage as Stage;
        use veil_session::SessionTxRegistry;

        let bob = party(BOB, 0xB1);
        let (mut disp, _handle, _rx) = dispatcher_for(&bob);
        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        // The relay that brought the original message is gone. A separate
        // route to the contact is already present.
        let alternate = [0xC7; 32];
        let mut alternate_rx = reg.write().unwrap().register(alternate);
        let mut other_rx = reg.write().unwrap().register([0xC8; 32]);
        disp.session_tx_registry = Some(Arc::clone(&reg));
        wlock!(disp.route_cache).insert(ALICE, alternate, 10, 1);
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        {
            let asked = Arc::clone(&asked);
            *disp.unopenable_signer.lock().unwrap() = Some(Arc::new(move |peer, _| {
                asked.lock().unwrap().push(*peer);
                Some(fake_reply(*peer))
            }));
        }
        disp.send_relayed_unopenable(ALICE, NodeId::from(RELAY));
        let (_, bytes) = alternate_rx.try_recv().expect("known alternate");
        let forwarded = ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..]).unwrap();
        assert_eq!(forwarded.next_hop_node_id, alternate);
        assert_eq!(forwarded.envelope.recipient_node_id(), ALICE);
        assert!(alternate_rx.try_recv().is_err());
        assert!(other_rx.try_recv().is_err());
        assert_eq!(*asked.lock().unwrap(), vec![ALICE]);
        let counts = disp.app_registry.ratchet_diagnostic_snapshot();
        assert_eq!(counts[Stage::FeedbackAttempted as usize], 1);
        assert_eq!(counts[Stage::FeedbackAdmitted as usize], 1);
        assert_eq!(counts[Stage::FeedbackAdmissionFailed as usize], 0);
    }

    #[test]
    fn restart_challenge_roundtrip_direct_and_relay() {
        use veil_proto::family::AppMsg;
        use veil_session::SessionTxRegistry;
        for direct in [true, false] {
            let (alice, bob) = (party(ALICE, 0x33), party(BOB, 0x44));
            learn(&alice, &bob);
            learn(&bob, &alice);
            let send = |from: &Party, when: u64| {
                from.runtime
                    .seal_for(
                        veil_e2e::PeerRatchetKeys {
                            node_id: &BOB,
                            instance_id: &bob.instance_id,
                            mlkem_ek: &bob.ring.current_ek(),
                            ratchet_pk: &bob.ring.current_ratchet_pk(),
                            authorized_until_unix: u64::MAX,
                        },
                        b"retry",
                        when,
                    )
                    .unwrap()
                    .0
            };
            let now = veil_util::unix_secs_now_u64();
            let original = send(&alice, now);
            bob.runtime.open_payload(&ALICE, &original, now).unwrap();
            let restarted = party(ALICE, 0x33);
            learn(&restarted, &bob);
            let (mut receiver, _h, mut inbox) = dispatcher_for(&bob);
            let (sender, _h2, mut other) = dispatcher_for(&restarted);
            let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
            let mut out = reg.write().unwrap().register(RELAY);
            receiver.session_tx_registry = Some(reg);
            let deliver = |data: Vec<u8>, id: u8| {
                if direct {
                    let body = veil_proto::app::AppSendPayload {
                        src_app_id: [0xA1; 32],
                        app_id: APP,
                        endpoint_id: ENDPOINT,
                        data: veil_bufpool::pooled_shared_from_vec(data),
                    }
                    .encode();
                    let mut hdr =
                        FrameHeader::new(FrameFamily::App as u8, AppMsg::AppSendSealed as u16);
                    hdr.body_len = body.len() as u32;
                    receiver.dispatch(&hdr, &body, NodeId::from(ALICE))
                } else {
                    let (h, b) = forward_frame([id; 32], data);
                    receiver.dispatch(&h, &b, NodeId::from(RELAY))
                }
            };
            let result = deliver(send(&restarted, now - 3600), 1);
            assert!(take(&mut inbox).is_none());
            let bytes = if direct {
                let DispatchResult::Response(bytes) = result else {
                    panic!("missing direct challenge")
                };
                bytes
            } else {
                out.try_recv()
                    .expect("missing relayed challenge")
                    .1
                    .to_vec()
            };
            let header = veil_proto::codec::decode_header(&bytes).unwrap();
            let body = &bytes[veil_proto::header::HEADER_SIZE..];
            // Forwarding overwrites only the next hop.
            if direct {
                assert_eq!(header.msg_type, AppMsg::AppSend as u16);
                sender.dispatch(&header, body, NodeId::from(BOB));
            } else {
                let mut fwd = ForwardPayload::decode(body).unwrap();
                assert_eq!(fwd.envelope.app_id, veil_proto::e2e::RATCHET_RESTART_APP_ID);
                fwd.next_hop_node_id = ALICE;
                sender.dispatch(&header, &fwd.encode(), NodeId::from(RELAY));
            }
            assert!(take(&mut other).is_none());
            let proof = send(&restarted, now - 3599);
            assert_eq!(proof[2], 2);
            deliver(proof.clone(), 2);
            assert_eq!(take(&mut inbox).unwrap().2, b"retry");
            deliver(proof, 3);
            assert!(take(&mut inbox).is_none());
            let receipt = seal(&bob, &restarted, b"ok");
            assert_eq!(
                restarted
                    .runtime
                    .open_payload(&BOB, &receipt, now)
                    .unwrap()
                    .plaintext,
                b"ok"
            );
        }
    }

    #[test]
    fn rotated_sender_key_requests_repair_without_delivery_or_ack() {
        use veil_proto::delivery::ForwardPayload;
        use veil_proto::family::AppMsg;
        use veil_session::SessionTxRegistry;
        for direct in [false, true] {
            let (alice, bob) = (party(ALICE, 0xA1), party(BOB, 0xB1));
            learn(&alice, &bob);
            learn(&bob, &alice);
            let now = veil_util::unix_secs_now_u64();
            let first = seal(&alice, &bob, b"first");
            bob.runtime.open_payload(&ALICE, &first, now).unwrap();
            let reply = seal(&bob, &alice, b"answer");
            alice.runtime.open_payload(&BOB, &reply, now).unwrap();
            // Simulate a cold resolver holding only a rotated certificate.
            wlock!(bob.runtime.peer_ratchet_keys).clear();
            wlock!(bob.runtime.peer_ratchet_keys)
                .entry(ALICE)
                .or_default()
                .remember(alice.instance_id, [0xF1; 32], u64::MAX);
            let key = bob.runtime.store.keys()[0];
            let before = bob.runtime.store.export(&key).unwrap();
            let (mut disp, _handle, mut app_rx) = dispatcher_for(&bob);
            let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
            let mut relay_rx = reg.write().unwrap().register(RELAY);
            disp.session_tx_registry = Some(reg);
            *disp.unopenable_signer.lock().unwrap() =
                Some(Arc::new(|peer, _| Some(fake_reply(*peer))));
            let sealed = seal(&alice, &bob, b"not silently acknowledged");
            if direct {
                let body = veil_proto::app::AppSendPayload {
                    src_app_id: [0xA1; 32],
                    app_id: APP,
                    endpoint_id: ENDPOINT,
                    data: veil_bufpool::pooled_shared_from_vec(sealed),
                }
                .encode();
                let mut header = veil_proto::header::FrameHeader::new(
                    FrameFamily::App as u8,
                    AppMsg::AppSendSealed as u16,
                );
                header.body_len = body.len() as u32;
                let response = disp.dispatch(&header, &body, NodeId::from(ALICE));
                let crate::DispatchResult::Response(bytes) = response else {
                    panic!("repair response required")
                };
                let header = veil_proto::codec::decode_header(&bytes).unwrap();
                assert_eq!(header.msg_type, AppMsg::AppSendUnopenable as u16);
                assert!(relay_rx.try_recv().is_err());
            } else {
                let (header, body) = forward_frame([0x31; 32], sealed);
                disp.dispatch(&header, &body, NodeId::from(RELAY));
                let (_, bytes) = relay_rx.try_recv().expect("signed repair through relay");
                let header = veil_proto::codec::decode_header(&bytes).unwrap();
                assert_eq!(header.msg_type, DeliveryMsg::Forward as u16);
                let forward =
                    ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..]).unwrap();
                assert_eq!(
                    forward.envelope.app_id,
                    veil_proto::RATCHET_UNOPENABLE_APP_ID
                );
                assert!(
                    relay_rx.try_recv().is_err(),
                    "no delivery ACK for rejected ciphertext"
                );
            }
            assert!(take(&mut app_rx).is_none());
            assert_eq!(
                bob.runtime.store.export(&key).unwrap().as_slice(),
                before.as_slice()
            );
        }
    }

    #[test]
    fn repeated_ratchet_payloads_neither_reset_nor_wedge_the_conversation() {
        use veil_session::SessionTxRegistry;
        fn dispatch_payload(
            disp: &FrameDispatcher,
            direct: bool,
            id: [u8; 32],
            payload: Vec<u8>,
        ) -> crate::DispatchResult {
            if direct {
                let body = veil_proto::app::AppSendPayload {
                    src_app_id: [0xA1; 32],
                    app_id: APP,
                    endpoint_id: ENDPOINT,
                    data: veil_bufpool::pooled_shared_from_vec(payload),
                }
                .encode();
                let mut hdr = veil_proto::header::FrameHeader::new(
                    veil_proto::family::FrameFamily::App as u8,
                    veil_proto::family::AppMsg::AppSendSealed as u16,
                );
                hdr.body_len = body.len() as u32;
                disp.dispatch(&hdr, &body, NodeId::from(ALICE))
            } else {
                let (hdr, body) = forward_frame(id, payload);
                disp.dispatch(&hdr, &body, NodeId::from(RELAY))
            }
        }
        for (direct, restore, certificates) in [
            (false, false, true),
            (true, false, true),
            (false, true, true),
            (true, true, true),
            (false, true, false),
            (true, true, false),
        ] {
            let (alice, bob) = (party(ALICE, 0xA7), party(BOB, 0xB7));
            learn(&bob, &alice);
            learn(&alice, &bob);
            let (mut disp, _handle, mut rx) = dispatcher_for(&bob);
            let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
            let mut relay_rx = reg.write().unwrap().register(RELAY);
            disp.session_tx_registry = Some(reg);
            let resets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let observed = Arc::clone(&resets);
            *disp.unopenable_signer.lock().unwrap() = Some(Arc::new(move |peer, _| {
                observed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Some(fake_reply(*peer))
            }));
            let prologue = seal(&alice, &bob, b"first");
            dispatch_payload(&disp, direct, [0x61; 32], prologue.clone());
            assert_eq!(take(&mut rx).unwrap().2, b"first");
            let answer = seal(&bob, &alice, b"answer");
            alice
                .runtime
                .open_payload(&BOB, &answer, veil_util::unix_secs_now_u64())
                .unwrap();
            let bare = seal(&alice, &bob, b"second");
            assert_eq!(bare[2], 1);
            dispatch_payload(&disp, direct, [0x62; 32], bare.clone());
            assert_eq!(take(&mut rx).unwrap().2, b"second");
            let key = bob.runtime.store.keys()[0];
            if restore {
                let blob = bob.runtime.store.export(&key).unwrap();
                bob.runtime
                    .store
                    .import(&key, &blob, veil_util::unix_secs_now_u64())
                    .unwrap();
                if !certificates {
                    bob.runtime.peer_ratchet_keys.write().unwrap().clear();
                }
            }
            let version = bob.runtime.store.version();
            let before = bob.runtime.store.export(&key).unwrap();
            for (index, replay) in [prologue, bare].iter().enumerate() {
                for i in 0..9 {
                    // Bypass carrier dedup, as alternate paths can do. The
                    // ratchet must still reject this plaintext without reset.
                    let result = dispatch_payload(
                        &disp,
                        direct,
                        [0x70 + index as u8 * 16 + i; 32],
                        replay.clone(),
                    );
                    assert!(take(&mut rx).is_none());
                    // V3 snapshots lack the accepted prologue. A replay can
                    // elicit a challenge, never a reset or a valid response.
                    let challenge = if direct {
                        assert!(relay_rx.try_recv().is_err());
                        match result {
                            DispatchResult::NoResponse => None,
                            DispatchResult::Response(bytes) => {
                                let hdr = veil_proto::codec::decode_header(&bytes).unwrap();
                                assert_eq!(
                                    hdr.msg_type,
                                    veil_proto::family::AppMsg::AppSend as u16
                                );
                                let msg = veil_proto::app::AppSendPayload::decode(
                                    &bytes[veil_proto::header::HEADER_SIZE..],
                                )
                                .unwrap();
                                assert_eq!(msg.app_id, veil_proto::e2e::RATCHET_RESTART_APP_ID);
                                Some(msg.data.to_vec())
                            }
                            _ => panic!("invalid response to replay"),
                        }
                    } else {
                        relay_rx.try_recv().ok().map(|(_, bytes)| {
                            let fwd =
                                ForwardPayload::decode(&bytes[veil_proto::header::HEADER_SIZE..])
                                    .unwrap();
                            assert_eq!(
                                fwd.envelope.app_id,
                                veil_proto::e2e::RATCHET_RESTART_APP_ID
                            );
                            fwd.envelope.payload
                        })
                    };
                    if let Some(wire) = challenge {
                        assert!(restore && certificates && index == 0 && i == 0);
                        assert!(!alice.runtime.store.accept_restart_challenge(&wire));
                    }
                }
            }
            assert_eq!(resets.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert_eq!(bob.runtime.store.version(), version);
            assert_eq!(*bob.runtime.store.export(&key).unwrap(), *before);
            let fresh = seal(&alice, &bob, b"still the same conversation");
            dispatch_payload(&disp, direct, [0x9A; 32], fresh);
            assert_eq!(take(&mut rx).unwrap().2, b"still the same conversation");
        }
    }

    /// The receiving half: a relayed reply is for the ratchet and only the
    /// runtime can check its signature, so it goes to the verify task and
    /// never to an app. The outer `app_id` is only the sender's claim — an
    /// envelope that says "reply" around a message signed for some app must
    /// not become a side door into that app.
    #[test]
    fn a_relayed_unopenable_reply_goes_to_the_verify_task_and_never_to_an_app() {
        let bob = party(BOB, 0xB1);
        let (disp, _handle, mut rx) = dispatcher_for(&bob);
        let (tx, mut verify_rx) = tokio::sync::mpsc::channel(4);
        *lock!(disp.auth_deliver_tx) = Some(tx);
        let deliver = |auth: &veil_proto::AuthAppDeliver| {
            // Built by the same function the replying side uses, from Alice.
            let bytes =
                relayed_unopenable_frame(ALICE, BOB, BOB, auth, veil_util::unix_secs_now_u64());
            let hdr = veil_proto::codec::decode_header(&bytes).expect("header");
            disp.dispatch(
                &hdr,
                &bytes[veil_proto::header::HEADER_SIZE..],
                NodeId::from(RELAY),
            );
        };

        deliver(&fake_reply(BOB));
        match verify_rx.try_recv() {
            Ok(crate::AuthDeliverInbound::Full(auth)) => {
                assert_eq!(auth.app_id, veil_proto::RATCHET_UNOPENABLE_APP_ID);
                assert_eq!(auth.nonce, 0x5151);
            }
            other => panic!("the reply must reach the verify task, got {other:?}"),
        }
        assert!(take(&mut rx).is_none(), "a reply is never an app message");

        let mut for_an_app = fake_reply(BOB);
        for_an_app.app_id = APP;
        deliver(&for_an_app);
        assert!(
            verify_rx.try_recv().is_err(),
            "a message signed for an app does not ride the reply lane",
        );
        assert!(take(&mut rx).is_none());
    }
}
