use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use veil_cfg::NodeId;
use veil_types::{NodeIdBytes, NodeRole};
use veil_util::{lock, rlock, wlock};

use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};

use super::{DispatchResult, FrameDispatcher, encode_routing_frame};
use veil_proto::{
    family::RoutingMsg,
    header::FrameHeader,
    routing::{
        PowAcceptPayload, PowChallengeContext, PowChallengePayload, PowResponsePayload,
        RecursiveQueryPayload, RecursiveResponsePayload, RouteAnnounceAliasedPayload,
        RouteAnnouncePayload, RouteRequestPayload, RouteResponsePayload,
        RouteWithdrawAliasedPayload, RouteWithdrawPayload, recursive_query_type,
    },
};
use veil_routing::discovery_paths::{ChallengeKey, ReplyTo, RequestKey};
use veil_session::{RouteUpdateAudience, RouteUpdateKind};

// ── Route-score constants ────────────────────────────────────────────────────
//
// Route score = (hop_count × HOP_SCORE_UNIT / reachability) × SCORE_MILLIUNIT_SCALE
//
// Lower score is better (RouteCache evicts highest-score entries).
//
// `HOP_SCORE_UNIT = 10` means each additional hop adds 10 score-points before
// reachability adjustment. The value is chosen so that a 1-hop route through
// a 50%-reachable peer (score ≈ 20 000) still beats a 3-hop route through a
// perfect peer (score = 30 000), but a flaky peer is penalised appropriately.
//
// `SCORE_MILLIUNIT_SCALE = 1000` converts the float result to an integer with
// three decimal digits of resolution, avoiding NaN / partial_cmp issues in
// RouteCache comparisons.
//
// `MAX_GOSSIP_HOPS = 7` is the TTL-decremented hop limit at which a gossip
// frame is *forwarded*. A value of 8 is accepted but not re-propagated
// limiting the gossip diameter to 8 relay hops (covers ~256-node fan-out
// with a branching factor of 2).
//
// `MIN_REACHABILITY = 0.01` prevents division by zero for unreachable peers
// and caps the score at `HOP_SCORE_UNIT × 8 × SCORE_MILLIUNIT_SCALE / 0.01 = 800 000`
// well inside u32::MAX (≈ 4.2 × 10⁹).
pub const HOP_SCORE_UNIT: f32 = 10.0;
pub const SCORE_MILLIUNIT_SCALE: f32 = 1_000.0;
pub const MIN_REACHABILITY: f32 = 0.01;
/// Minimum score for a relay announce from a direct peer (via_node_id == peer_id
/// hop_count > 1). Matches the score inserted by `handle_route_response` (20_000)
/// so that a direct relay-hop is never cheaper than a freshly-confirmed RouteResponse
/// for the same destination.
pub const MIN_DIRECT_RELAY_SCORE: u32 = 20_000;

/// Number of `NeighborOffer` hints emitted per peer-gossip exchange (on
/// session establish/drop and the periodic heartbeat). Small + bounded so the
/// exchange stays O(degree) regardless of routing-table size.
pub const PEER_GOSSIP_SAMPLE: usize = 8;

/// A forwarded announcement and the next hop that backed it.
pub struct ForwardedRoute {
    sent_at: Instant,
    hop_count: u8,
    next_hop: NodeIdBytes,
}

impl FrameDispatcher {
    pub(crate) fn serves_route_discovery(&self) -> bool {
        self.role != NodeRole::Leaf || self.dht_service
    }

    fn route_gossip_audience(&self) -> RouteUpdateAudience {
        if self.serves_route_discovery() {
            RouteUpdateAudience::FullFeedAndRequesters
        } else {
            RouteUpdateAudience::Requesters
        }
    }

    pub fn dispatch_routing(
        &self,
        _header: &FrameHeader,
        body: &[u8],
        peer_id: NodeId,
    ) -> DispatchResult {
        let msg = match RoutingMsg::try_from(_header.msg_type) {
            Ok(m) => m,
            Err(_) => {
                return DispatchResult::Violation(format!(
                    "unknown routing msg_type {}",
                    _header.msg_type
                ));
            }
        };
        match msg {
            RoutingMsg::RouteAnnounce => self.handle_route_announce(body, peer_id),
            RoutingMsg::RouteWithdraw => self.handle_route_withdraw(body, peer_id),
            RoutingMsg::RouteRequest => self.handle_route_request(body, peer_id),
            RoutingMsg::RouteResponse => self.handle_route_response(body, peer_id),
            RoutingMsg::PowChallenge => self.handle_pow_challenge(body, peer_id),
            RoutingMsg::PowResponse => self.handle_pow_response(body, peer_id),
            RoutingMsg::PowAccept => self.handle_pow_accept(body, peer_id),
            RoutingMsg::RouteAnnounceAliased => self.handle_route_announce_aliased(body, peer_id),
            RoutingMsg::RouteWithdrawAliased => self.handle_route_withdraw_aliased(body, peer_id),
            // 290: route discovery — handled by DiscoveryForwarder.
            RoutingMsg::RouteDiscover => {
                use veil_proto::routing::RouteDiscoveryPacket;
                use veil_routing::discovery_forwarder::{DiscoveryNeighbor, ForwardDecision};

                let pkt = match RouteDiscoveryPacket::decode(body) {
                    Ok(p) => p,
                    Err(e) => return DispatchResult::Violation(format!("bad RouteDiscover: {e}")),
                };

                // Build neighbor list from active sessions.
                let neighbors: Vec<DiscoveryNeighbor> =
                    if let Some(ref reg) = self.session_tx_registry {
                        wlock!(reg)
                            .active_node_ids()
                            .into_iter()
                            .filter(|id| id != peer_id.as_bytes())
                            .map(|id| DiscoveryNeighbor {
                                node_id: id,
                                role: veil_cfg::NodeRole::Core,
                            })
                            .collect()
                    } else {
                        vec![]
                    };

                let now_secs = veil_util::unix_secs_now_u64();
                let decision = lock!(self.discovery_forwarder).handle(
                    &pkt,
                    peer_id.as_bytes(),
                    &neighbors,
                    now_secs,
                );

                match decision {
                    ForwardDecision::Forward(next_hop) => {
                        // Re-encode with decremented TTL and forward.
                        let mut fwd_pkt = pkt;
                        fwd_pkt.ttl = fwd_pkt.ttl.saturating_sub(1);
                        let frame =
                            encode_routing_frame(RoutingMsg::RouteDiscover, &fwd_pkt.encode());
                        if let Some(ref reg) = self.session_tx_registry {
                            wlock!(reg).send_to(&next_hop, veil_proto::priority::BACKGROUND, frame);
                        }
                    }
                    ForwardDecision::Respond => {
                        // TTL reached 0 and we can accept connections — send offer back.
                        let transports = self.listen_transports_snapshot();
                        let offer = veil_proto::routing::RouteDiscoverOfferPayload {
                            responder_node_id: self.local_node_id,
                            transports,
                        };
                        let frame =
                            encode_routing_frame(RoutingMsg::RouteDiscoverOffer, &offer.encode());
                        if let Some(ref reg) = self.session_tx_registry {
                            wlock!(reg).send_to(
                                peer_id.as_bytes(),
                                veil_proto::priority::INTERACTIVE,
                                frame,
                            );
                        }
                    }
                    ForwardDecision::Drop(_) => {} // silently drop (rate-limited, invalid PoW, etc.)
                }
                DispatchResult::NoResponse
            }

            RoutingMsg::RouteDiscoverOffer => {
                // An offer from a remote node in response to our RouteDiscover.
                // Extract the responder's transport URIs and attempt to connect.
                use veil_proto::routing::RouteDiscoverOfferPayload;
                let offer = match RouteDiscoverOfferPayload::decode(body) {
                    Ok(o) => o,
                    Err(e) => {
                        return DispatchResult::Violation(format!("bad RouteDiscoverOffer: {e}"));
                    }
                };
                let redacted_transports: Vec<_> = offer
                    .transports
                    .iter()
                    .map(|t| veil_util::redact_addr_for_log(t).into_owned())
                    .collect();
                self.logger.info(
                    "route.discover_offer",
                    format!(
                        "responder={} transports={:?}",
                        veil_util::hex_short(&offer.responder_node_id),
                        redacted_transports,
                    ),
                );
                // Add the responder to the DHT routing table so future lookups
                // can reach it directly. : NeighborOffer bodies are
                // peer-controlled — route via the unverified pool so malicious
                // peers can't eclipse our view with forged (node_id, transport)
                // pairs. Promotion to the verified routing table happens only
                // after a real OVL1 handshake with this node_id succeeds.
                if let Some(transport) = offer.transports.first() {
                    // attribute to the sending peer so a
                    // Sybil source can't fill the pending pool with forged
                    // (node_id, transport) pairs.
                    self.dht.add_contact_unverified_from(
                        *peer_id.as_bytes(),
                        veil_dht::routing::Contact::new(offer.responder_node_id, transport),
                    );
                }
                DispatchResult::NoResponse
            }
            // recursive DHT routing
            RoutingMsg::RecursiveQuery => self.handle_recursive_query(body, peer_id),
            RoutingMsg::RecursiveResponse => self.handle_recursive_response(body, peer_id),
            RoutingMsg::RoutePressure => DispatchResult::NoResponse,
        }
    }

    pub(super) fn send_route_pressure(
        &self,
        reg: &veil_session::SessionTxRegistry,
        upstream: &NodeIdBytes,
        dst: NodeIdBytes,
    ) {
        if upstream != &dst
            && reg.reserve_route_pressure_notice(upstream, dst)
            && reg.send_to(
                upstream,
                veil_proto::priority::INTERACTIVE,
                encode_routing_frame(RoutingMsg::RoutePressure, &dst),
            )
        {
            log::debug!("pnet.route_pressure.sent");
        }
    }

    pub(super) fn handle_route_pressure(
        &self,
        body: &[u8],
        peer: NodeId,
        owner: &veil_session::tx_registry::SessionTxOwner,
    ) {
        let Ok(dst) = NodeIdBytes::try_from(body) else {
            return;
        };
        let peer = peer.as_bytes();
        if !self.app_registry.peer_revocations_enabled()
            || dst == self.local_node_id
            || &dst == peer
            || self.app_registry.is_peer_revoked(peer)
            || self.app_registry.is_peer_revoked(&dst)
            || !rlock!(self.route_cache).has_live_hop(&dst, peer)
        {
            return;
        }
        if let Some(reg) = &self.session_tx_registry
            && rlock!(reg).record_route_pressure(peer, owner, dst)
        {
            log::debug!("pnet.route_pressure.received");
        }
    }

    fn handle_route_announce(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        if let Some(m) = &self.metrics {
            m.inc_gossip_announces_rx();
        }
        let p = match RouteAnnouncePayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteAnnounce: {e}")),
        };
        // Timestamp freshness check.
        //
        // The timestamp is signed (included in `signable_bytes`) so it cannot
        // be altered by a relay. We still check it to prevent:
        // (a) Stale route injection: an old (expired) announcement gossipped
        // long after the original node went offline — the receiver has no
        // way to know the route is dead.
        // (b) Far-future timestamps: an attacker crafts a legitimate-looking
        // announcement with `timestamp = now + days`, making the route
        // appear "fresh" indefinitely.
        //
        // A generous age window (MAX_ROUTE_ANNOUNCE_AGE_SECS = 300 s) covers
        // worst-case gossip propagation latency (max_gossip_hops × per-hop RTT).
        {
            let now_ts = veil_util::unix_secs_now_u32();
            let age = now_ts.saturating_sub(p.timestamp);
            if age > veil_proto::budget::MAX_ROUTE_ANNOUNCE_AGE_SECS {
                return DispatchResult::NoResponse; // stale
            }
            let skew = p.timestamp.saturating_sub(now_ts);
            if skew > veil_proto::budget::MAX_ROUTE_ANNOUNCE_SKEW_SECS {
                return DispatchResult::NoResponse; // far-future timestamp
            }
        }
        // Dedup check (M3: namespaced by route-message kind).
        let already_seen = lock!(self.route_seen_set).check_and_insert(
            crate::RouteSeenSet::KIND_ANNOUNCE,
            p.origin_node_id,
            p.via_node_id,
            p.sequence,
        );
        if already_seen {
            return DispatchResult::NoResponse;
        }
        // NOTE (audit M6): the sequence-monotonicity guard is deliberately NOT
        // here. It mutates durable per-(origin, via) state, so it must run only
        // AFTER the via==peer and signature checks below — otherwise a forged
        // or unauthenticated frame could poison the counter before being
        // dropped. See the relocated block further down.
        // every forwarder in the gossip chain calls
        // `build_announce_forward`, which rewrites `via_node_id` to its own
        // id and re-signs. So on the wire `p.via_node_id` MUST equal the
        // transport-layer `peer_id` — any divergence is an attacker
        // spoofing the via-field to impersonate another relay. Rejecting
        // this case kills the "unknown origin gossip forward" Sybil path
        // without needing a wire-format change (the old `else` branch that
        // handled via!= peer is now dead by construction).
        if &p.via_node_id != peer_id.as_bytes() {
            if let Some(m) = &self.metrics {
                m.inc_unknown_origin_gossip_rejected();
            }
            return DispatchResult::Violation(
                "RouteAnnounce: via_node_id does not match transport sender".to_owned(),
            );
        }
        // verify the via-hop signer. Post-461.7 invariant
        // (`via_node_id == peer_id` checked above) means the signer is
        // always the directly-connected peer — we have their pubkey from
        // the handshake, so sig verification is reliable. The former
        // `else` branch that tried to verify gossip hops against
        // `origin_node_id`'s pubkey was dead code — relays re-sign with
        // their own key in `build_announce_forward`, so origin's
        // signature never reaches second-hop receivers.
        match self.check_routing_sig(peer_id.as_bytes(), &p.signable_bytes(), &p.signature) {
            SigResult::Valid => {}
            SigResult::UnknownKey => {
                // Key not yet cached — race between session registration
                // and first RouteAnnounce. Drop the frame silently; the
                // next periodic announce will succeed once the key is cached.
                return DispatchResult::NoResponse;
            }
            SigResult::Invalid => {
                return DispatchResult::Violation(
                    "RouteAnnounce: invalid signature from direct peer".to_owned(),
                );
            }
        }
        // a direct peer must never claim hop_count=0 for a foreign
        // origin. hop_count=0 means "I AM the origin", so if origin_node_id ≠
        // peer_id the frame is self-contradictory — a single peer identity
        // cannot both be the via-node and a different origin simultaneously.
        // hop_count=1 (and higher) are legitimate: they mean "the origin is 1+
        // hops away from me", which is normal relay advertising.
        if p.hop_count == 0 && &p.origin_node_id != peer_id.as_bytes() {
            return DispatchResult::Violation(
                "RouteAnnounce: direct peer claims hop_count=0 for a foreign origin".to_owned(),
            );
        }
        // Sequence-monotonicity guard (audit M6: relocated here, after the
        // via==peer + signature checks, and keyed by (origin, via)).
        //
        // After the RouteSeenSet TTL expires (~60 s) the same (origin, via, seq)
        // would pass the dedup check above, allowing replay of old gossip.
        // Tracking the highest sequence per (origin, via) rejects replays
        // indefinitely — a valid announce always carries a sequence strictly
        // greater than any previously accepted one for that (origin, via).
        // Running it only after authentication means a forged frame cannot
        // poison the counter; keying by (origin, via) bounds an
        // authenticated-but-malicious relay to suppressing only routes through
        // its own via, not every route to the origin.
        {
            let key = (p.origin_node_id, p.via_node_id);
            let mut seq_cache = lock!(self.route_origin_seq);
            let last = seq_cache.get(&key).copied().unwrap_or(0);
            if p.sequence <= last {
                return DispatchResult::NoResponse; // old or replayed sequence
            }
            // Evict the entry with the *lowest* known sequence number when the
            // cache is full. Evicting the lowest-seq entry is safest: it is the
            // most "stale" and the one most likely to be successfully replayed
            // if evicted. Evicting an arbitrary entry (HashMap iteration order)
            // would let an attacker fill the cache with Sybil keys and force
            // eviction of a real node's seq, re-opening a replay window.
            if !seq_cache.contains_key(&key)
                && seq_cache.len() >= veil_proto::budget::MAX_ROUTE_ORIGIN_SEQ_CACHE
                && let Some(evict) = seq_cache.iter().min_by_key(|(_, s)| *s).map(|(k, _)| *k)
            {
                seq_cache.remove(&evict);
            }
            seq_cache.insert(key, p.sequence);
        }
        // For direct relay announces (hop_count > 1, origin ≠ peer), clamp the
        // score floor to MIN_DIRECT_RELAY_SCORE so the RouteCache doesn't consider
        // a relay hop artificially better than a short multi-hop path confirmed by
        // a signed RouteResponse.
        // Update local RouteCache: dst=origin, next_hop=(=peer_id), score by hops.
        // penalise routes through unreliable neighbors by dividing
        // by their reachability fraction, inflating the score.
        // score = (hop_count × HOP_SCORE_UNIT / reachability) × SCORE_MILLIUNIT_SCALE
        // Cast to u32 truncates — acceptable because SCORE_MILLIUNIT_SCALE keeps
        // the sub-unit remainder < 1/1000 of a hop unit, which is negligible for
        // route comparison purposes.
        //
        // Post-461.7: `via_node_id == peer_id` is now an invariant (the
        // else branch that applied `INDIRECT_ROUTE_SCORE_MULT` was dead code
        // because relays always re-sign, making "indirect" announces
        // indistinguishable from direct ones on the wire). The relay-hop
        // clamp below still protects against a peer self-reporting a
        // spoofed low hop-count to hijack traffic.
        let base_score_f = p.hop_count as f32 * HOP_SCORE_UNIT;
        let reachability = lock!(self.neighbor_scorer)
            .reachability(&p.via_node_id)
            .max(MIN_REACHABILITY);
        let raw_score = (base_score_f / reachability * SCORE_MILLIUNIT_SCALE)
            .clamp(0.0, u32::MAX as f32) as u32;
        // The floor is a POLICY component and travels as one, so a later
        // rescore can put it back. It used to be folded into `score` and lost
        // there: a probe reply from this neighbour rescored the entry from hop
        // count and reachability alone, on the evidence that the NEIGHBOUR
        // answered — which was never what the floor was about (report24
        // V4-ROUTE-01).
        let policy_penalty = if &p.origin_node_id != peer_id.as_bytes() {
            // An announcement ABOUT SOMEBODY ELSE is a claim, whatever hop
            // count it carries, so it is clamped to MIN_DIRECT_RELAY_SCORE and
            // can never look cheaper than a RouteResponse we confirmed
            // ourselves (which scores 20_000).
            //
            // `hop_count > 1` used to be the condition, on the reading that
            // "one hop" means the peer is directly attached to the origin and
            // its lower score is therefore accurate. Nothing checks that. A
            // peer says which origin it is one hop from, so any peer with a
            // session could claim to be next to any node in the network, score
            // 10_000 against a confirmed route's 20_000, and take that node's
            // traffic through itself — not to read it, since the payload is
            // sealed end to end, but to see who talks to whom and to drop it
            // (report5b R5b-V-02).
            //
            // hop_count = 0 for a foreign origin is refused outright above:
            // that one is self-contradictory rather than merely unverifiable.
            //
            // ADDED to the floor rather than clamped to it, so honest relays
            // still rank against each other by how far they say the origin is.
            // A clamp collapses every claim onto one number, which would make
            // a three-hop relay look exactly as good as a one-hop one — the
            // old code had that flaw above hop_count 1, and simply widening
            // the clamp would have spread it to every announcement.
            //
            // The cache adds the two, so the entry's score is what it always
            // was; what is new is that it remembers which half is which.
            MIN_DIRECT_RELAY_SCORE
        } else {
            // The peer announcing ITSELF. Its signature, checked above, is
            // exactly the proof that claim needs.
            0
        };
        wlock!(self.route_cache).insert_scored(
            p.origin_node_id,
            p.via_node_id,
            raw_score,
            policy_penalty,
            p.hop_count,
            Vec::new(),
        );
        // Consumer leaves keep learned routes locally. Requesters can still
        // receive changes in the reachability of a directly attached peer.
        if (self.serves_route_discovery() || p.origin_node_id == p.via_node_id)
            && p.ttl > 0
            && p.hop_count < self.max_gossip_hops
            && self.forward_is_worth_it(p.origin_node_id, p.via_node_id, p.hop_count)
            && let Some(frame) = self.build_announce_forward(&p)
            && let Some(reg) = &self.session_tx_registry
        {
            // Skip BOTH the peer this arrived from and the node it is ABOUT.
            // Forwarding an announcement back to its origin tells that node how
            // to reach itself: it cannot use the route, and it pays for the
            // frame. Measured on a phone: 15 of the 105 announcements it
            // received in 15 minutes were about itself, all at hop_count 2 —
            // i.e. every one came through this forward. The three other announce
            // sites already exclude their subject; this one did not.
            rlock!(reg).send_route_gossip_except(
                &p.origin_node_id,
                &[*peer_id.as_bytes(), p.origin_node_id],
                self.route_gossip_audience(),
                RouteUpdateKind::Announcement,
                veil_proto::header::priority::BACKGROUND,
                veil_bufpool::pooled_shared_from_vec(frame),
            );
        }
        DispatchResult::NoResponse
    }

    fn handle_route_withdraw(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match RouteWithdrawPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteWithdraw: {e}")),
        };
        // Dedup check using same seen-set (seq=p.sequence, via=p.via_node_id),
        // namespaced under the WITHDRAW kind so it can't collide with an
        // announce of the same (origin, via, seq) (diff-audit M3).
        let already_seen = lock!(self.route_seen_set).check_and_insert(
            crate::RouteSeenSet::KIND_WITHDRAW,
            p.origin_node_id,
            p.via_node_id,
            p.sequence,
        );
        if already_seen {
            return DispatchResult::NoResponse;
        }
        // NOTE (audit M6): the sequence-monotonicity guard runs only after the
        // via==peer + signature checks below — see the relocated block.
        // enforce same via==peer invariant as RouteAnnounce.
        // See the matching comment in `handle_route_announce` — relays
        // re-sign with their own key, so `via_node_id!= peer_id` is a
        // spoofing attempt.
        if &p.via_node_id != peer_id.as_bytes() {
            if let Some(m) = &self.metrics {
                m.inc_unknown_origin_gossip_rejected();
            }
            return DispatchResult::Violation(
                "RouteWithdraw: via_node_id does not match transport sender".to_owned(),
            );
        }
        match self.check_routing_sig(peer_id.as_bytes(), &p.signable_bytes(), &p.signature) {
            SigResult::Valid => {}
            SigResult::UnknownKey => return DispatchResult::NoResponse,
            SigResult::Invalid => {
                return DispatchResult::Violation(
                    "RouteWithdraw: invalid signature from direct peer".to_owned(),
                );
            }
        }
        // Sequence-monotonicity guard (audit M6: relocated after the via==peer +
        // signature checks, keyed by (origin, via) to match RouteAnnounce).
        // Without it a replay after RouteSeenSet TTL could remove a valid live
        // route. Read-only — a withdraw does NOT advance the counter, so a
        // genuinely newer announce with the same sequence is still accepted;
        // only Announce updates the cache (it carries fresh route info).
        {
            let key = (p.origin_node_id, p.via_node_id);
            let seq_cache = lock!(self.route_origin_seq);
            let last = seq_cache.get(&key).copied().unwrap_or(0);
            if p.sequence <= last {
                return DispatchResult::NoResponse; // old or replayed sequence
            }
        }
        let removed = wlock!(self.route_cache).invalidate_hop(&p.origin_node_id, &p.via_node_id);
        // A downstream peer can still hold our last announcement after the
        // corresponding local cache entry was evicted. Withdraw it once and
        // let a replacement announcement through immediately.
        let withdrew_announcement = {
            let mut last = lock!(self.route_forward_last);
            if last
                .get(&p.origin_node_id)
                .is_some_and(|entry| entry.next_hop == p.via_node_id)
            {
                last.remove(&p.origin_node_id);
                true
            } else {
                false
            }
        };
        // Each forward has a new signer and sequence. Stop once it no longer
        // removes a route this node knows about. A consumer leaf can have
        // forwarded a directed response without announcing the route.
        if (removed || withdrew_announcement)
            && p.hop_count < self.max_gossip_hops
            && let Some(reg) = &self.session_tx_registry
        {
            // Losing an indirect path to a directly connected destination
            // does not withdraw our own route to that destination. Its
            // signed self-withdrawal still passes through below.
            let targets = rlock!(reg);
            let still_direct =
                p.origin_node_id != p.via_node_id && targets.has_session(&p.origin_node_id);
            if !still_direct && let Some(frame) = self.build_withdraw_forward(&p) {
                targets.send_route_gossip_except(
                    &p.origin_node_id,
                    &[*peer_id.as_bytes(), p.origin_node_id],
                    self.route_gossip_audience(),
                    RouteUpdateKind::Withdrawal,
                    veil_proto::header::priority::BACKGROUND,
                    veil_bufpool::pooled_shared_from_vec(frame),
                );
            }
        }
        DispatchResult::NoResponse
    }

    /// Retract only our own next hop, using a withdrawal that stops at ingress.
    pub(crate) fn withdraw_private_route_from(&self, dst: NodeIdBytes, ingress: NodeIdBytes) {
        if dst == self.local_node_id
            || dst == ingress
            || self.app_registry.is_peer_revoked(&ingress)
        {
            return;
        }
        let (Some(registry), Some(key)) =
            (&self.session_tx_registry, &self.crypto.local_signing_key)
        else {
            return;
        };
        if !rlock!(registry).has_session(&ingress)
            || !lock!(self.abuse.private_miss_withdraw_budget).allow_at(Instant::now())
        {
            return;
        }
        let mut withdrawal = RouteWithdrawPayload {
            origin_node_id: dst,
            via_node_id: self.local_node_id,
            sequence: self.announce_seq.fetch_add(1, Ordering::Relaxed),
            signature: [0u8; 64],
            // Every existing receiver treats this as exhausted gossip budget.
            hop_count: u8::MAX,
        };
        withdrawal.signature = key.sign(&withdrawal.signable_bytes()).to_bytes();
        rlock!(registry).send_to(
            &ingress,
            veil_proto::header::priority::INTERACTIVE,
            encode_routing_frame(RoutingMsg::RouteWithdraw, &withdrawal.encode()),
        );
    }

    /// Build a `RouteResponsePayload` describing this node, signed with the
    /// local Ed25519 key and including our ML-KEM EK. Honours
    /// `discovery_mode == IntroductionOnly` by clearing `transports` so the
    /// requester must reach us via `relay_ids`. Used by both the no-PoW
    /// fast path in `handle_route_request` and the deferred PoW-gated
    /// reply path in `handle_pow_response`.
    fn build_signed_route_response(
        &self,
        request_id: u32,
        requester_node_id: [u8; 32],
    ) -> RouteResponsePayload {
        let ed25519_pubkey = self
            .crypto
            .local_signing_key
            .as_ref()
            .map(|key| key.verifying_key().to_bytes().to_vec());
        let transports = if matches!(
            self.discovery_mode,
            veil_cfg::DiscoveryMode::IntroductionOnly,
        ) {
            Vec::new()
        } else {
            self.listen_transports_snapshot()
        };
        let mut response = RouteResponsePayload {
            target_node_id: self.local_node_id,
            requester_node_id,
            request_id,
            transports,
            relay_ids: self.relay_node_ids.clone(),
            mlkem_pubkey: Some(self.crypto.mlkem_keys.current_ek().to_vec()),
            signature: [0u8; 64],
            ed25519_pubkey,
            target_labels: self.target_labels.clone(),
        };
        if let Some(ref key) = self.crypto.local_signing_key {
            response.signature = key.sign(&response.signable_bytes()).to_bytes();
        }
        response
    }

    /// A supplied key proves only this transport node ID and signature. It
    /// does not install a sovereign identity, ratchet key, or authorization.
    fn routing_signature_with_key(
        &self,
        node: &[u8; 32],
        bytes: &[u8],
        signature: &[u8; 64],
        supplied: Option<&[u8]>,
    ) -> bool {
        match self.check_routing_sig(node, bytes, signature) {
            SigResult::Valid => true,
            SigResult::Invalid => false,
            SigResult::UnknownKey => {
                let Some(key) = supplied else {
                    return false;
                };
                if key.len() != 32 || blake3::hash(key).as_bytes() != node {
                    return false;
                }
                let Ok(raw): Result<[u8; 32], _> = key.try_into() else {
                    return false;
                };
                let Ok(key) = VerifyingKey::from_bytes(&raw) else {
                    return false;
                };
                key.verify(bytes, &Signature::from_bytes(signature)).is_ok()
            }
        }
    }

    fn send_discovery_reply(&self, peer: [u8; 32], msg: RoutingMsg, body: &[u8]) {
        if let Some(registry) = &self.session_tx_registry {
            rlock!(registry).send_to(
                &peer,
                veil_proto::priority::INTERACTIVE,
                encode_routing_frame(msg, body),
            );
        }
    }

    fn handle_route_request(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match RouteRequestPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteRequest: {e}")),
        };
        // Dedup: treat (target, requester, request_id) as the seen-key,
        // namespaced under the REQUEST kind (diff-audit M3). All three fields
        // are load-bearing — `RouteSeenSet` deliberately skips its via-collapsing
        // replay layer for REQUEST so the requester stays in the key.
        {
            let already_seen = lock!(self.route_seen_set).check_and_insert(
                crate::RouteSeenSet::KIND_REQUEST,
                p.target_node_id,
                p.requester_node_id,
                p.request_id,
            );
            if already_seen {
                return DispatchResult::NoResponse;
            }
        }
        if p.target_node_id == self.local_node_id {
            // ── Requester attribution ───────────────────────
            //
            // Checked HERE and only here. A relay does not hold the requester's
            // key — the request travels through nodes that have never met it —
            // so verifying en route would fail on honest traffic; and making it
            // mandatory anywhere would cut nodes without a sovereign identity
            // out of discovery altogether, which the project does not allow.
            //
            // Three outcomes:
            //   * verifies against a key we hold      → attributable, served;
            //   * a real signature that does NOT verify against a key we hold
            //                                         → forgery, violation;
            //   * no signature (or signer unknown to us)
            //                                         → unattributable, served
            //                                           out of the recipient's
            //                                           own bounded budget.
            let unsigned = p.signature == [0u8; 64];
            if !unsigned {
                match self.check_routing_sig(
                    &p.requester_node_id,
                    &p.signable_bytes(),
                    &p.signature,
                ) {
                    SigResult::Valid => {}
                    SigResult::Invalid => {
                        return DispatchResult::Violation(
                            "RouteRequest: invalid requester signature".to_owned(),
                        );
                    }
                    // We have never handshaked with the requester, so we cannot
                    // tell a good signature from a bad one. Treat as
                    // unattributable rather than guessing either way.
                    SigResult::UnknownKey => {
                        if !lock!(self.abuse.unsigned_route_request_budget).allow_at(Instant::now())
                        {
                            return DispatchResult::NoResponse;
                        }
                    }
                }
            } else if !lock!(self.abuse.unsigned_route_request_budget).allow_at(Instant::now()) {
                // Silently, not as a violation: an unsigned request is a
                // legitimate shape, and a distinguishable refusal would answer
                // "does this node exist" for free.
                return DispatchResult::NoResponse;
            }

            // ── Level 2: contacts-only discovery filter ─────
            // In `ContactsOnly` mode, silently drop probes from peers
            // we have no prior handshake with — no PowChallenge, no
            // RouteResponse. An attacker scanning random target_ids
            // learns nothing about whether the target exists.
            if matches!(self.discovery_mode, veil_cfg::DiscoveryMode::ContactsOnly) {
                let known = lock!(self.crypto.peer_pubkeys).contains_key(&p.requester_node_id);
                if !known {
                    return DispatchResult::NoResponse;
                }
            }

            // ── Level 1: PoW-gate transport disclosure ──────
            // When PoW is configured, defer the `RouteResponse` (which
            // carries our listen transports) until the requester has
            // returned a valid `PowResponse`. Without this gate, a single
            // unsigned `RouteRequest` extracted our transports for free —
            // letting an attacker probe arbitrary node_ids and de-anonymise
            // them. See `handle_pow_response` for the deferred reply path.
            if self.pow_difficulty > 0 {
                let request_key = RequestKey {
                    requester: p.requester_node_id,
                    target: p.target_node_id,
                    id: p.request_id,
                };
                if !lock!(self.discovery_paths).remember_request(
                    request_key,
                    ReplyTo::Peer(*peer_id.as_bytes()),
                    Instant::now(),
                ) {
                    return DispatchResult::NoResponse;
                }
                use rand_core::{OsRng, RngCore};
                let mut challenge_nonce = [0u8; 32];
                OsRng.fill_bytes(&mut challenge_nonce);
                let mut challenge = PowChallengePayload {
                    context: None,
                    requester_node_id: p.requester_node_id,
                    acceptor_node_id: self.local_node_id,
                    challenge_nonce,
                    difficulty: self.pow_difficulty,
                    signature: [0u8; 64],
                };
                if let Some(ref key) = self.crypto.local_signing_key {
                    challenge.context = Some(PowChallengeContext {
                        request_id: p.request_id,
                        ed25519_pubkey: key.verifying_key().to_bytes(),
                    });
                    challenge.signature = key.sign(&challenge.signable_bytes()).to_bytes();
                }
                {
                    use veil_proto::budget::{MAX_POW_PENDING, POW_CHALLENGE_TTL_SECS};
                    let ttl = Duration::from_secs(POW_CHALLENGE_TTL_SECS);
                    let now = Instant::now();
                    let mut map = lock!(self.pow_pending);
                    map.evict_stale(now, ttl);
                    map.evict_if_full(MAX_POW_PENDING);
                    map.insert(
                        challenge_nonce,
                        p.requester_node_id,
                        self.pow_difficulty,
                        p.request_id,
                        now,
                    );
                }
                // Return to the request's actual ingress, not an unrelated
                // cached route for its untrusted requester claim.
                self.send_discovery_reply(
                    *peer_id.as_bytes(),
                    RoutingMsg::PowChallenge,
                    &challenge.encode(),
                );
                // RouteResponse intentionally deferred — sent only after
                // PowResponse verifies in `handle_pow_response`.
                return DispatchResult::NoResponse;
            }

            // ── No-PoW path: legacy fast-reply with full RouteResponse. ───
            // Operator opted out of PoW gating (`abuse.pow_min_difficulty
            // = 0`); this is the original behaviour. In
            // `IntroductionOnly` mode we still strip `transports` so the
            // requester is forced through one of our `relay_ids`.
            return DispatchResult::Response(encode_routing_frame(
                RoutingMsg::RouteResponse,
                &self
                    .build_signed_route_response(p.request_id, p.requester_node_id)
                    .encode(),
            ));
        }
        // Forward if TTL allows.
        //
        // The hop budget is clamped on ingress. `ttl` is attacker-chosen and
        // cannot be authenticated — every forwarder decrements it, so no
        // signature can cover it — and the flooder only ever emits 7. Without
        // the clamp a single frame carrying `ttl = 255` bought 255 rounds of
        // fan-out-to-all-peers off one send. Clamping does not depend on
        // trusting anybody.
        let ttl = p.ttl.min(veil_proto::budget::MAX_ROUTE_REQUEST_TTL);
        if ttl > 0 {
            // A leaf that declined DHT service still routes to a connected
            // destination or along a route it already knows. Legacy peers can
            // still send it floods, but it must not amplify those into a new
            // search across all of its sessions.
            let directed_only = !self.serves_route_discovery();
            // Rate-limit fan-out: a peer that sends RouteRequests faster than
            // MAX_DHT_OPS_PER_PEER_PER_WINDOW cannot amplify traffic to all peers.
            // Audit batch 2026-05-24: emit Violation instead of silent drop so
            // persistent abuse escalates through violation_tracker to a ban; silent
            // drop alone leaves the attacker invisible to escalation logic.
            if !lock!(self.abuse.dht_quota).allow(*peer_id.as_bytes()) {
                return DispatchResult::Violation("RouteRequest DHT quota exceeded".to_string());
            }
            // And a cap on what this node emits IN TOTAL, whoever asked.
            //
            // The gate above is keyed by the peer the frame arrived from, so
            // it bounds each sender and not this node: forwarding costs a send
            // to every session held, and with n peers each pushing at their
            // own limit the fan-out is n times what any one of them was
            // allowed. Nothing on this path knows who the requester is — a
            // relay never learns that — so the only thing left to bound is our
            // own emission (report5b R5b-C-01).
            //
            // Dropped rather than charged: the peer that handed us this frame
            // is a courier, and it is not the reason the pot is empty. Its own
            // rate is already answered for by the per-peer gate above.
            if !lock!(self.abuse.route_request_forward_budget).allow_at(Instant::now()) {
                self.logger.warn(
                    "routing.route_request.forward_budget",
                    "the node-wide fan-out budget for relayed route requests \
                     is empty — not forwarding this one",
                );
                return DispatchResult::NoResponse;
            }
            let fwd = RouteRequestPayload { ttl: ttl - 1, ..p };
            let frame = encode_routing_frame(RoutingMsg::RouteRequest, &fwd.encode());
            if let Some(reg) = &self.session_tx_registry {
                let key = RequestKey {
                    requester: fwd.requester_node_id,
                    target: fwd.target_node_id,
                    id: fwd.request_id,
                };
                if !lock!(self.discovery_paths).remember_request(
                    key,
                    ReplyTo::Peer(*peer_id.as_bytes()),
                    Instant::now(),
                ) {
                    return DispatchResult::NoResponse;
                }
                let cached_hops = if fwd.ttl > 0 {
                    rlock!(self.route_cache).lookup_all(&fwd.target_node_id)
                } else {
                    Vec::new()
                };
                let registry = rlock!(reg);
                let priority = veil_proto::header::priority::BACKGROUND;
                if directed_only || fwd.ttl == 0 {
                    // A final hop cannot use a cached relay. Avoid bouncing
                    // a request back to its ingress even on a known route.
                    let next_hop = std::iter::once(fwd.target_node_id)
                        .chain(cached_hops.first().copied())
                        .find(|hop| {
                            hop != peer_id.as_bytes() && registry.get_sender(hop).is_some()
                        });
                    if let Some(hop) = next_hop {
                        registry.note_route_request(
                            peer_id.as_bytes(),
                            fwd.target_node_id,
                            directed_only,
                        );
                        registry.send_to(&hop, priority, frame);
                    }
                } else {
                    registry.note_route_request(peer_id.as_bytes(), fwd.target_node_id, false);
                    registry.forward_route_request(
                        peer_id.as_bytes(),
                        &fwd.target_node_id,
                        &cached_hops,
                        priority,
                        veil_bufpool::pooled_shared_from_vec(frame),
                    );
                }
            }
        }
        DispatchResult::NoResponse
    }

    fn handle_route_response(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match RouteResponsePayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteResponse: {e}")),
        };
        if p.requester_node_id == self.local_node_id {
            // Reject any RouteResponse whose signature is absent or
            // invalid. Previously the code accepted the first response from an
            // unknown node without verification (TOFU), allowing a relay to
            // substitute its own ML-KEM key and decrypt E2E traffic.
            //
            // Now: `sig_valid` is required for the response to be acted upon.
            //
            // For targets whose pubkey is already in `peer_pubkeys` (direct
            // peers), we verify against the cached key as before.
            //
            // For unknown targets (indirect / multi-hop peers), the response
            // may carry the target's Ed25519 verifying key in `ed25519_pubkey`.
            // We verify it by checking BLAKE3(pubkey) == target_node_id — a
            // relay cannot forge this because a hash pre-image attack is
            // infeasible. If the subsequent signature check passes, we trust
            // the ML-KEM key and cache both keys.
            let key_known = lock!(self.crypto.peer_pubkeys).contains_key(&p.target_node_id);
            let sig_valid = if key_known {
                // Fast path: use cached pubkey.
                self.check_routing_sig(&p.target_node_id, &p.signable_bytes(), &p.signature)
                    == SigResult::Valid
            } else if let Some(ref ek_bytes) = p.ed25519_pubkey
                && ek_bytes.len() == 32
            {
                // Unknown target with included pubkey: verify binding and sig.
                let node_id_from_pk: [u8; 32] = *blake3::hash(ek_bytes).as_bytes();
                if node_id_from_pk != p.target_node_id {
                    return DispatchResult::Violation(
                        "RouteResponse: ed25519_pubkey does not match target_node_id".to_owned(),
                    );
                }
                let Ok(arr): Result<[u8; 32], _> = ek_bytes.as_slice().try_into() else {
                    return DispatchResult::NoResponse;
                };
                let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&arr) else {
                    return DispatchResult::NoResponse;
                };
                let Ok(sig) = ed25519_dalek::Signature::from_slice(&p.signature) else {
                    return DispatchResult::NoResponse;
                };
                use ed25519_dalek::Verifier as _;
                let valid = vk.verify(&p.signable_bytes(), &sig).is_ok();
                if valid {
                    // Cache the pubkey for future use (e.g. RouteAnnounce verification).
                    // Oldest entry is evicted (FIFO-LRU) when the cache is full.
                    lock!(self.crypto.peer_pubkeys).insert_lru(
                        p.target_node_id,
                        (0u8, ek_bytes.clone()),
                        veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
                    );
                }
                valid
            } else {
                false
            };

            if !sig_valid {
                // Unknown target with no verifiable pubkey → drop silently.
                // Known target with bad sig → Violation.
                if key_known {
                    return DispatchResult::Violation(
                        "RouteResponse: invalid signature from known target".to_owned(),
                    );
                }
                return DispatchResult::NoResponse;
            }
            // rate-limit new route insertions per peer.
            // Each RouteResponse contributes one new destination. Without this
            // check an attacker can flood the RouteCache with sybil entries by
            // sending many RouteResponse frames with distinct target_node_ids.
            if !lock!(self.abuse.dht_contact_quota).allow(*peer_id.as_bytes()) {
                return DispatchResult::NoResponse;
            }
            // Cache the route: target is reachable via the peer who forwarded this.
            // b: persist the target's signed `target_labels` alongside
            // so `RouteCache::lookup_with_labels` can later filter cached routes
            // by capability tag. Empty labels are fine — they just match nothing
            // when a label-filter is requested.
            wlock!(self.route_cache).insert_labelled(
                p.target_node_id,
                *peer_id.as_bytes(),
                20_000,
                2,
                p.target_labels.clone(),
            );
            // Cache ML-KEM key only when signature is verified.
            if let Some(ref ek) = p.mlkem_pubkey
                && ek.len() == veil_e2e::EK_BYTES
            {
                // Signed by the target, but a `RouteResponse` carries no
                // certificate window — so this key is bounded by the cache
                // TTL and says so, rather than passing for one nobody has
                // put an end date on (report20 V18-M12).
                wlock!(self.crypto.peer_mlkem_keys).insert(
                    p.target_node_id,
                    (
                        veil_e2e::PeerMlKemKey::unattested(ek.clone()),
                        Instant::now(),
                    ),
                );
            }
            // A short-held private frame needs evidence of our own recent
            // request, in addition to the target signature verified above.
            if self.app_registry.peer_revocations_enabled() {
                let now = Instant::now();
                let request = RequestKey {
                    requester: p.requester_node_id,
                    target: p.target_node_id,
                    id: p.request_id,
                };
                let started = lock!(self.discovery_paths).local_request_started(request, now);
                if started.is_some_and(|at| {
                    now.saturating_duration_since(at)
                        < crate::private_forward_recovery::PRIVATE_FORWARD_WAIT
                }) {
                    self.resume_private_forward(p.target_node_id, peer_id);
                }
            }
            // Wake up any IPC send that is waiting for this route.
            self.route_updated.notify_waiters();
        } else {
            let track_full_feed_peer = !self.serves_route_discovery();
            let request = RequestKey {
                requester: p.requester_node_id,
                target: p.target_node_id,
                id: p.request_id,
            };
            let reply = lock!(self.discovery_paths).request_path(request, Instant::now());
            if let Some(ReplyTo::Peer(back)) = reply {
                if back == *peer_id.as_bytes()
                    || !lock!(self.abuse.dht_contact_quota).allow(*peer_id.as_bytes())
                {
                    return DispatchResult::NoResponse;
                }
                if !self.routing_signature_with_key(
                    &p.target_node_id,
                    &p.signable_bytes(),
                    &p.signature,
                    p.ed25519_pubkey.as_deref(),
                ) {
                    return self
                        .drop_relayed("RouteResponse: target signature not verifiable", peer_id);
                }
                // A signed response to this admitted request proves a route
                // through its incoming hop, just as at the requester. Never
                // learn requester claims or routes from unsigned replies.
                wlock!(self.route_cache).insert_labelled(
                    p.target_node_id,
                    *peer_id.as_bytes(),
                    20_000,
                    2,
                    p.target_labels.clone(),
                );
                self.route_updated.notify_waiters();
                if let Some(reg) = &self.session_tx_registry {
                    rlock!(reg).send_route_response_to(
                        &back,
                        p.target_node_id,
                        encode_routing_frame(RoutingMsg::RouteResponse, body),
                        track_full_feed_peer,
                    );
                }
                return DispatchResult::NoResponse;
            }
            // Route toward requester.
            let frame = encode_routing_frame(RoutingMsg::RouteResponse, &p.encode());
            if let Some(reg) = &self.session_tx_registry {
                // LOCK ORDER: snapshot route_cache fallback BEFORE wlock!(reg)
                // per canonical `route_cache → session_tx_registry`.
                let route_cache_fallback = rlock!(self.route_cache).lookup(&p.requester_node_id);
                let guard = wlock!(reg);
                // Try direct session to requester first.
                if !guard.send_route_response_to(
                    &p.requester_node_id,
                    p.target_node_id,
                    frame.clone(),
                    track_full_feed_peer,
                ) {
                    // Fallback: route via cache, excluding peer_id (split-horizon).
                    if let Some(hop) = route_cache_fallback
                        && &hop != peer_id.as_bytes()
                    {
                        guard.send_route_response_to(
                            &hop,
                            p.target_node_id,
                            frame,
                            track_full_feed_peer,
                        );
                    }
                }
            }
        }
        DispatchResult::NoResponse
    }

    /// A `PowChallenge`/`PowResponse` is RELAYED, so the peer that handed it
    /// over is a courier and not its author.
    ///
    /// A violation is charged to whoever delivered the frame, and five of them
    /// ban that peer. Everything the two handlers below can find wrong with a
    /// challenge — whose signature it carries, what difficulty it names, how
    /// many arrived — is chosen by a party several hops away, so charging the
    /// courier let a stranger pick which of our neighbours we would cut
    /// ourselves off from: name a victim as the requester in an unsigned
    /// `RouteRequest`, and the challenges come back through the victim's own
    /// relay until the victim bans it (report5b R5b-V-04).
    ///
    /// Dropped instead, and said in the log. The only thing a courier IS
    /// answerable for is handing us bytes that are not a frame, and that stays
    /// a violation: it decoded the frame itself before forwarding it.
    fn drop_relayed(&self, what: &str, peer_id: NodeId) -> DispatchResult {
        self.logger.warn(
            "routing.pow.dropped",
            format!(
                "{what} — dropped; the peer that carried it ({}) did not write it",
                veil_util::hex_short(peer_id.as_bytes()),
            ),
        );
        DispatchResult::NoResponse
    }

    fn handle_pow_challenge(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match PowChallengePayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad PowChallenge: {e}")),
        };
        if p.requester_node_id == self.local_node_id {
            // SEC-004a: Rate-limit PowChallenge per sender before any CPU work.
            if !lock!(self.abuse.pow_challenge_limiter).allow(*peer_id.as_bytes()) {
                // The limiter still does its job — this returns before any CPU
                // work — but it counts frames a relay CARRIED, and an attacker
                // chooses how many of those there are.
                return self.drop_relayed("PowChallenge: rate limit exceeded", peer_id);
            }
            // SEC-004c: Reject absurdly high difficulty values before any CPU work.
            // A malicious acceptor setting difficulty=255 would lock the solver
            // for 2^255 iterations — effectively a permanent denial-of-service.
            if p.difficulty > veil_proto::budget::MAX_POW_DIFFICULTY {
                // The ACCEPTOR chose this number.
                return self.drop_relayed(
                    &format!(
                        "PowChallenge: difficulty {} exceeds maximum {}",
                        p.difficulty,
                        veil_proto::budget::MAX_POW_DIFFICULTY,
                    ),
                    peer_id,
                );
            }
            // Verify the issuer before starting any solver. A new context
            // binds the query ID and issuer key, and additionally requires
            // a live locally-issued request. The key may be unknown to the
            // requester, but must hash to the requested transport node ID.
            // Legacy context-free challenges still require a cached key.
            // Neither failure is attributed to the relay that carried it.
            let context = p.context.as_ref();
            if let Some(context) = context {
                let request = RequestKey {
                    requester: p.requester_node_id,
                    target: p.acceptor_node_id,
                    id: context.request_id,
                };
                if lock!(self.discovery_paths).request_path(request, Instant::now())
                    != Some(ReplyTo::Local)
                {
                    return self
                        .drop_relayed("PowChallenge: no live local request witness", peer_id);
                }
            }
            if !self.routing_signature_with_key(
                &p.acceptor_node_id,
                &p.signable_bytes(),
                &p.signature,
                context.map(|c| c.ed25519_pubkey.as_slice()),
            ) {
                return self
                    .drop_relayed("PowChallenge: acceptor signature not verifiable", peer_id);
            }
            // Deduplicate challenge nonces to prevent replay flooding.
            // A single acceptor can issue the same nonce to hundreds of relays;
            // only solve it once per TTL window.
            if lock!(self.pow_challenge_seen).check_and_insert(p.challenge_nonce) {
                return DispatchResult::NoResponse;
            }
            // The challenge is addressed to us and passes auth — solve it.
            return DispatchResult::SolvePow(p);
        }
        if let Some(context) = &p.context {
            if !lock!(self.abuse.pow_challenge_limiter).allow(*peer_id.as_bytes()) {
                return DispatchResult::NoResponse;
            }
            if !self.routing_signature_with_key(
                &p.acceptor_node_id,
                &p.signable_bytes(),
                &p.signature,
                Some(&context.ed25519_pubkey),
            ) {
                return self
                    .drop_relayed("PowChallenge: transit signature not verifiable", peer_id);
            }
            let request = RequestKey {
                requester: p.requester_node_id,
                target: p.acceptor_node_id,
                id: context.request_id,
            };
            let key = ChallengeKey {
                requester: p.requester_node_id,
                acceptor: p.acceptor_node_id,
                nonce: p.challenge_nonce,
            };
            let path = lock!(self.discovery_paths).remember_challenge(
                key,
                request,
                *peer_id.as_bytes(),
                Instant::now(),
            );
            if let Some(path) = path
                && let ReplyTo::Peer(back) = path.reply
            {
                self.send_discovery_reply(back, RoutingMsg::PowChallenge, body);
            }
            return DispatchResult::NoResponse;
        }
        // Relay toward requester.
        let frame = encode_routing_frame(RoutingMsg::PowChallenge, body);
        if let Some(ref reg) = self.session_tx_registry {
            // LOCK ORDER: snapshot route_cache fallback BEFORE wlock!(reg).
            let route_cache_fallback = rlock!(self.route_cache).lookup(&p.requester_node_id);
            let guard = wlock!(reg);
            if !guard.send_to(
                &p.requester_node_id,
                veil_proto::header::priority::INTERACTIVE,
                frame.clone(),
            ) && let Some(hop) = route_cache_fallback
                && &hop != peer_id.as_bytes()
            {
                guard.send_to(&hop, veil_proto::header::priority::INTERACTIVE, frame);
            }
        }
        DispatchResult::NoResponse
    }

    fn handle_pow_response(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match PowResponsePayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad PowResponse: {e}")),
        };
        if p.acceptor_node_id == self.local_node_id {
            // We are the acceptor — look up and verify the challenge.
            let pending = lock!(self.pow_pending).remove(&p.challenge_nonce);
            let Some((expected_requester, difficulty, request_id)) = pending else {
                // Ordinary, not abusive: a challenge that timed out and was
                // dropped from `pow_pending` produces exactly this when the
                // solution finally arrives.
                return self.drop_relayed("PowResponse: unknown challenge nonce", peer_id);
            };
            if expected_requester != p.requester_node_id {
                return self.drop_relayed("PowResponse: requester_id mismatch", peer_id);
            }
            use veil_routing::pow::verify_pow;
            if !verify_pow(
                &p.requester_node_id,
                &p.challenge_nonce,
                &p.solution_nonce,
                difficulty,
            ) {
                // The requester computed this, and the frame was relayed.
                return self.drop_relayed("PowResponse: invalid PoW solution", peer_id);
            }

            // ── Level 1: deferred RouteResponse ──
            // The PoW solution proves the requester paid CPU cost for
            // discovery; only now do we disclose our listen transports
            // (or relay_ids in IntroductionOnly mode). `request_id`
            // is echoed from `pow_pending` so the requester can
            // correlate this RouteResponse with the original
            // RouteRequest.
            let response = self.build_signed_route_response(request_id, p.requester_node_id);
            let request = RequestKey {
                requester: p.requester_node_id,
                target: self.local_node_id,
                id: request_id,
            };
            let back = match lock!(self.discovery_paths).request_path(request, Instant::now()) {
                Some(ReplyTo::Peer(back)) => back,
                _ => *peer_id.as_bytes(),
            };
            self.send_discovery_reply(back, RoutingMsg::RouteResponse, &response.encode());

            // PoW accepted — also send PowAccept with first listen
            // transport for backward compatibility (signals "PoW
            // bootstrap complete; you may initiate session").
            // In IntroductionOnly mode we have no transport to
            // disclose, so PowAccept is skipped — the requester
            // uses the relay_ids carried in RouteResponse instead.
            let transport = if matches!(
                self.discovery_mode,
                veil_cfg::DiscoveryMode::IntroductionOnly,
            ) {
                None
            } else {
                self.listen_transports_snapshot()
                    .into_iter()
                    .find(|t| !t.is_empty())
            };
            if let Some(transport) = transport {
                let accept = PowAcceptPayload {
                    requester_node_id: p.requester_node_id,
                    challenge_nonce: p.challenge_nonce,
                    transport,
                };
                self.send_discovery_reply(back, RoutingMsg::PowAccept, &accept.encode());
            }
        } else {
            let key = ChallengeKey {
                requester: p.requester_node_id,
                acceptor: p.acceptor_node_id,
                nonce: p.challenge_nonce,
            };
            let path = lock!(self.discovery_paths).challenge_path(key, Instant::now());
            if let Some(path) = path {
                if path.reply == ReplyTo::Peer(*peer_id.as_bytes())
                    && path.issuer_hop != *peer_id.as_bytes()
                {
                    self.send_discovery_reply(path.issuer_hop, RoutingMsg::PowResponse, body);
                }
                return DispatchResult::NoResponse;
            }
            // Relay toward acceptor.
            let frame = encode_routing_frame(RoutingMsg::PowResponse, body);
            if let Some(ref reg) = self.session_tx_registry {
                // LOCK ORDER: snapshot route_cache fallback BEFORE wlock!(reg).
                let route_cache_fallback = rlock!(self.route_cache).lookup(&p.acceptor_node_id);
                let guard = wlock!(reg);
                if !guard.send_to(
                    &p.acceptor_node_id,
                    veil_proto::header::priority::INTERACTIVE,
                    frame.clone(),
                ) && let Some(hop) = route_cache_fallback
                    && &hop != peer_id.as_bytes()
                {
                    guard.send_to(&hop, veil_proto::header::priority::INTERACTIVE, frame);
                }
            }
        }
        DispatchResult::NoResponse
    }

    fn handle_pow_accept(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match PowAcceptPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad PowAccept: {e}")),
        };
        if p.requester_node_id == self.local_node_id {
            // We completed the PoW bootstrap — the acceptor's transport is available.
            self.logger.debug(
                "routing.pow_accept",
                format!(
                    "PoW bootstrap complete: acceptor transport={}",
                    veil_util::redact_addr_for_log(&p.transport),
                ),
            );
            self.route_updated.notify_waiters();
        } else {
            let path = lock!(self.discovery_paths).accept_path(
                p.requester_node_id,
                p.challenge_nonce,
                Instant::now(),
            );
            if let Some(path) = path {
                if path.issuer_hop == *peer_id.as_bytes()
                    && let ReplyTo::Peer(back) = path.reply
                {
                    self.send_discovery_reply(back, RoutingMsg::PowAccept, body);
                }
                return DispatchResult::NoResponse;
            }
            // Relay toward requester.
            let frame = encode_routing_frame(RoutingMsg::PowAccept, body);
            if let Some(ref reg) = self.session_tx_registry {
                // LOCK ORDER: snapshot route_cache fallback BEFORE wlock!(reg).
                let route_cache_fallback = rlock!(self.route_cache).lookup(&p.requester_node_id);
                let guard = wlock!(reg);
                if !guard.send_to(
                    &p.requester_node_id,
                    veil_proto::header::priority::INTERACTIVE,
                    frame.clone(),
                ) && let Some(hop) = route_cache_fallback
                    && &hop != peer_id.as_bytes()
                {
                    guard.send_to(&hop, veil_proto::header::priority::INTERACTIVE, frame);
                }
            }
        }
        DispatchResult::NoResponse
    }

    // ── Route gossip helpers ─────────────────────────────────────────────────

    /// Broadcast `ROUTE_ANNOUNCE(origin=new_peer, via=self, hop=1)` to all
    /// currently connected peers, and announce all current peers to `new_peer`.
    ///
    /// Called immediately after a new session is registered in `SessionTxRegistry`.
    /// Active peer-gossip: queue up to `limit` `NeighborOffer` hints (sampled
    /// from our DHT routing table, which carry transports) into `target`'s
    /// session. The offer path was otherwise dormant — nothing emitted it — so
    /// this is what makes neighbours cross-pollinate peer knowledge on session
    /// churn and the periodic heartbeat, and what lets a capacity-referred
    /// client learn freer nodes to dial. Best-effort; no-ops without a tx
    /// registry or contacts. The recipient routes the offers into its
    /// source-quota'd pending pool (see `handle_neighbor_offer`), so this
    /// cannot be used to eclipse its verified routing table.
    pub fn gossip_peer_sample_to(&self, target: &[u8; 32], limit: usize) {
        let Some(reg) = &self.session_tx_registry else {
            return;
        };
        let contacts = self.dht.routing_table_contacts();
        if contacts.is_empty() {
            return;
        }
        let guard = rlock!(reg);
        let mut sent = 0usize;
        for c in &contacts {
            if sent >= limit {
                break;
            }
            if &c.node_id == target || c.node_id == self.local_node_id || c.transport.is_empty() {
                continue;
            }
            if guard.send_neighbor_offer(target, c.node_id, &c.transport, || {
                let body = veil_proto::control::NeighborOfferPayload {
                    node_id: c.node_id,
                    addr: c.transport.as_bytes().to_vec(),
                    flags: 0,
                }
                .encode();
                let mut hdr = veil_proto::header::FrameHeader::new(
                    veil_proto::family::FrameFamily::Control as u8,
                    veil_proto::family::ControlMsg::NeighborOffer as u16,
                );
                hdr.body_len = body.len() as u32;
                veil_proto::codec::encode_frame(&hdr, &body)
            }) {
                sent += 1;
            }
        }
    }

    /// Gossip a fresh peer sample to every active session on the periodic
    /// exchange heartbeat.
    pub fn gossip_peer_sample_to_all(&self, limit: usize) {
        let Some(reg) = &self.session_tx_registry else {
            return;
        };
        let targets: Vec<[u8; 32]> = rlock!(reg).active_node_ids().into_iter().collect();
        for target in targets {
            self.gossip_peer_sample_to(&target, limit);
        }
    }

    pub fn on_session_opened(
        &self,
        new_peer: [u8; 32],
        observed_addr: Option<std::net::SocketAddr>,
        udp_reflector_port: Option<u16>,
        shared_udp_reflectors: &[std::net::SocketAddr],
    ) {
        if let Some(addr) = observed_addr {
            use veil_proto::budget::MAX_PEER_OBSERVED_ADDRS;
            let mut map = wlock!(self.peer_observed_addrs);
            // Entries are removed on session close, so this map tracks active
            // sessions; overflow is rare but reachable — active sessions CAN
            // exceed MAX_PEER_OBSERVED_ADDRS (1024) under capacity-referral
            // headroom (max_concurrent 1000 + referral_headroom). When full,
            // evict one entry so the newest peer's observed addr is always
            // recorded instead of being silently dropped (the old `< MAX`
            // gate). Best-effort NAT-hint cache, so arbitrary eviction is fine.
            // (audit: silent no-op at cap.)
            if map.len() >= MAX_PEER_OBSERVED_ADDRS && !map.contains_key(&new_peer) {
                let victim = map.keys().next().copied();
                if let Some(victim) = victim {
                    map.remove(&victim);
                }
            }
            map.insert(new_peer, addr);
        }
        let mut announced_reflectors = Vec::with_capacity(4);
        if let (Some(remote_addr), Some(port)) = (observed_addr, udp_reflector_port)
            && port != 0
        {
            announced_reflectors.push(std::net::SocketAddr::new(remote_addr.ip(), port));
        }
        for endpoint in shared_udp_reflectors.iter().copied() {
            if !announced_reflectors.contains(&endpoint) {
                announced_reflectors.push(endpoint);
            }
            if announced_reflectors.len() == 4 {
                break;
            }
        }
        if !announced_reflectors.is_empty() {
            use veil_proto::budget::MAX_PEER_OBSERVED_ADDRS;
            let mut reflectors = wlock!(self.peer_udp_reflectors);
            if reflectors.len() >= MAX_PEER_OBSERVED_ADDRS
                && !reflectors.contains_key(&new_peer)
                && let Some(victim) = reflectors.keys().next().copied()
            {
                reflectors.remove(&victim);
            }
            reflectors.insert(new_peer, announced_reflectors.clone());
            self.logger.info(
                "nat.udp_reflector.peer_discovered",
                format!(
                    "peer={} endpoints={:?}",
                    veil_util::hex_short(&new_peer),
                    announced_reflectors,
                ),
            );
        }
        let Some(ref reg_arc) = self.session_tx_registry else {
            return;
        };
        let Some(ref key) = self.crypto.local_signing_key else {
            return;
        };

        let now_ts = veil_util::unix_secs_now_u32();

        // 1. Announce the new route to its interested neighbors.
        {
            let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
            let mut p = RouteAnnouncePayload {
                origin_node_id: new_peer,
                via_node_id: self.local_node_id,
                hop_count: 1,
                ttl: 7,
                sequence: seq,
                timestamp: now_ts,
                signature: [0u8; 64],
            };
            let sig_bytes = key.sign(&p.signable_bytes()).to_bytes();
            p.signature = sig_bytes;
            let frame = encode_routing_frame(RoutingMsg::RouteAnnounce, &p.encode());
            rlock!(reg_arc).send_route_gossip_except(
                &new_peer,
                &[new_peer],
                self.route_gossip_audience(),
                RouteUpdateKind::Announcement,
                veil_proto::header::priority::BACKGROUND,
                veil_bufpool::pooled_shared_from_vec(frame),
            );
        }

        self.send_route_snapshot(reg_arc, new_peer, key, now_ts);

        // Update DHT routing table: new peer is now reachable via a direct
        // session. Use the TRUSTED insert — this peer just completed an OVL1
        // handshake, so it must bypass the per-bucket Eclipse rate limit (that
        // limit defends against unsolicited/gossip adds, not known-good
        // post-handshake peers). With the generic `add_contact`, several
        // handshakes completing in the same rate-limit window could silently
        // drop an authenticated peer from the table (see `insert_trusted`).
        self.dht
            .add_contact_trusted(veil_dht::routing::Contact::new(new_peer, ""));

        // update total and relay session counts in the congestion monitor.
        if let Some(cm) = &self.congestion_monitor {
            let total = wlock!(reg_arc).len();
            cm.set_total_sessions(total);
            // For core/relay nodes every session may carry relayed traffic.
            if matches!(self.role, veil_cfg::NodeRole::Core) {
                cm.set_relay_sessions(total);
            }
        }

        // 4. : removed eager MAILBOX_FETCH on session establishment
        // and the piggybacked SleepAdvertisement emission — both were
        // mailbox-subsystem features that no longer exist. Async-delivery
        // semantics belong to the application layer now.

        // 5. : event-driven push of locally-owned signed DHT
        // records. Without this, a new peer would wait up to
        // `dht.republish_interval_secs` (30 min default) before seeing our
        // AppEndpoint / AnnounceAttachment records — that delays cross-
        // node discovery unacceptably after short-lived reconnects.
        //
        // Strategy: iterate the local DHT store, inspect magic prefixes
        // and push records we're the *owner* (our node_id matches the
        // record's node_id). Replicated records (magic present but we're
        // not the owner) are skipped — the real owner will push them to
        // the new peer when *they* open a session.
        self.push_owned_dht_records(new_peer, reg_arc);

        // Peer-exchange on session ESTABLISH: hand the new neighbour a sample
        // of our known peers so it can widen its own dial set. Fires on both
        // sides of every new session (inbound + outbound), so the exchange is
        // mutual. Also the delivery path for capacity-referral: a node at the
        // session ceiling accepts a transient session, and this gives the
        // would-be client freer nodes to dial before that session closes.
        self.gossip_peer_sample_to(&new_peer, PEER_GOSSIP_SAMPLE);
    }

    fn send_route_snapshot(
        &self,
        registry: &std::sync::RwLock<veil_session::SessionTxRegistry>,
        target: NodeIdBytes,
        key: &ed25519_dalek::SigningKey,
        timestamp: u32,
    ) {
        // A non-serving leaf can still answer a directed lookup. Advertising
        // unsolicited paths through it also attracts traffic between relays
        // that could route independently.
        if !self.serves_route_discovery() {
            return;
        }
        let existing_peers = {
            let registry = rlock!(registry);
            if !registry.receives_route_gossip(&target) {
                return;
            }
            registry.active_node_ids()
        };
        // A path learned through the recipient would make the recipient
        // consider us as a backup route through itself.
        let indirect = rlock!(self.route_cache)
            .routes_for_gossip(|next_hop| *next_hop != target && existing_peers.contains(next_hop));
        let routes = existing_peers.iter().copied().map(|peer| (peer, 1)).chain(
            indirect
                .into_iter()
                .filter(|(dst, _)| !existing_peers.contains(dst))
                .map(|(dst, hops)| (dst, hops.saturating_add(1))),
        );
        for (origin, hops) in routes {
            if origin == target || origin == self.local_node_id {
                continue;
            }
            let mut announcement = RouteAnnouncePayload {
                origin_node_id: origin,
                via_node_id: self.local_node_id,
                hop_count: hops,
                ttl: 7,
                sequence: self.announce_seq.fetch_add(1, Ordering::Relaxed),
                timestamp,
                signature: [0u8; 64],
            };
            announcement.signature = key.sign(&announcement.signable_bytes()).to_bytes();
            let frame = encode_routing_frame(RoutingMsg::RouteAnnounce, &announcement.encode());
            let registry = rlock!(registry);
            if !registry.receives_route_gossip(&target) {
                return;
            }
            registry.send_to(&target, veil_proto::header::priority::INTERACTIVE, frame);
        }
    }

    /// scan local DHT store for owned signed records (magic "AP"
    /// for AppEndpointEntry, "AT" for AnnounceAttachmentPayload) and STORE
    /// each one on the freshly connected peer at `BACKGROUND` priority so
    /// routine traffic is never delayed.
    ///
    /// Streams key-by-key. This runs on every session open — including every
    /// INBOUND one, so a remote peer decides when it happens and how often —
    /// and `stored_entries()` would clone the whole store, RocksDB cold tier
    /// included, into RAM to find the handful of records we own. Two magic
    /// bytes decide the vast majority of them. `stored_key_ids()` +
    /// `peek_value()` keep at most one value resident and leave the cold tier
    /// on disk; `peek` is the non-promoting read, so walking every key does not
    /// churn the hot/cold boundary either. Same pattern as the republish driver
    /// and the ban-sync tick.
    fn push_owned_dht_records(
        &self,
        new_peer: [u8; 32],
        reg_arc: &std::sync::Arc<std::sync::RwLock<veil_session::SessionTxRegistry>>,
    ) {
        use veil_discovery::directory::{
            APP_ENDPOINT_DHT_MAGIC, ATTACHMENT_DHT_MAGIC, AppEndpointEntry,
            decode_and_verify_signed_attachment,
        };
        use veil_proto::{
            codec::encode_header,
            discovery::StorePayload,
            family::{DiscoveryMsg, FrameFamily},
            header::{FrameHeader, HEADER_SIZE, TrafficClass},
        };

        // A peer that advertised NO_DHT_SERVICE gets nothing pushed to it.
        //
        // This is the path the capability bit could not reach. Every filter for
        // it sits on candidate SELECTION — who to pick out of the routing table
        // as a store target, a walk hop, a referral — and nothing is selected
        // here: the peer connected, so it gets the dump. Measured on a leaf that
        // had asked not to serve and whose only three sessions were with seeds
        // that had already marked it `[no-dht-service]`: incoming STORE was
        // 3.7 KB/s, 80% of everything it received, 318 MB a day. Refusing the
        // records locally never touched that number, because the bytes cross
        // the network before any local decision is made.
        //
        // Unknown peers still get the push (`peer_serves_dht` answers `true`
        // for a node the table has not heard from): silence is not a refusal.
        if !self.dht.peer_serves_dht(&new_peer) {
            return;
        }

        let local_id = self.local_node_id;
        let keys = self.dht.stored_key_ids();
        let mut pushed = 0usize;
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut digest = blake3::Hasher::new();
        for key in keys {
            // The key may have been evicted between the key scan and here.
            let Some(value) = self.dht.peek_value(&key) else {
                continue;
            };
            // Only self-authenticating records are safe to propagate unsigned.
            let is_ap = value.get(..2) == Some(&APP_ENDPOINT_DHT_MAGIC[..]);
            let is_at = value.get(..2) == Some(&ATTACHMENT_DHT_MAGIC[..]);
            if !is_ap && !is_at {
                continue;
            }

            // Only push records we own — hence the decode-to-check. Verify
            // step is cheap and also protects us from pushing tampered data
            // we might have accepted earlier.
            let owned = if is_ap {
                AppEndpointEntry::decode_and_verify_signed_from_dht(&value)
                    .map(|e| e.node_id == local_id)
                    .unwrap_or(false)
            } else {
                decode_and_verify_signed_attachment(&value)
                    .map(|p| p.node_id == local_id)
                    .unwrap_or(false)
            };
            if !owned {
                continue;
            }

            // Build an unsigned STORE frame. The recipient will still verify
            // the inner signature via the magic-prefix branch of dispatcher
            // STORE acceptance.
            let payload = StorePayload::unsigned(key, value);
            let body = payload.encode();
            let mut hdr =
                FrameHeader::new(FrameFamily::Discovery as u8, DiscoveryMsg::Store as u16);
            hdr.body_len = body.len() as u32;
            hdr.set_priority(TrafficClass::Background as u8);
            let mut frame = Vec::with_capacity(HEADER_SIZE + body.len());
            frame.extend_from_slice(&encode_header(&hdr));
            frame.extend_from_slice(&body);
            // Collected rather than sent as we go: what to send has to be
            // known in full before we can ask whether it is anything new.
            digest.update(&key);
            digest.update(&(frame.len() as u32).to_be_bytes());
            frames.push(frame);
            pushed += 1;
        }

        // Nothing new for a peer that already has it.
        //
        // This runs on EVERY session open, inbound included, so how often it
        // happens is the remote side's decision, not ours: a phone on a bad
        // link reconnects and takes the same dump again. The window is the
        // republish interval, because that is how long the peer's copies live
        // without a refresh — inside it, re-sending an unchanged set tells the
        // peer nothing it does not already have.
        let fingerprint = u64::from_be_bytes(
            digest.finalize().as_bytes()[..8]
                .try_into()
                .expect("8 bytes of a 32-byte hash"),
        );
        let window = std::time::Duration::from_secs(self.dht.dht_config().republish_interval_secs);
        if pushed > 0 && !window.is_zero() {
            let now = Instant::now();
            let mut last = lock!(self.owned_push_last);
            if let Some(&(when, seen)) = last.get(&new_peer)
                && seen == fingerprint
                && now.duration_since(when) < window
            {
                if let Some(m) = &self.metrics {
                    m.inc_owned_push_suppressed();
                }
                return;
            }
            // Bounded like the other per-peer maps: evict the oldest, whose
            // copy on the far side is closest to expiring anyway.
            if last.len() >= veil_proto::budget::MAX_ROUTE_ORIGIN_SEQ_CACHE
                && !last.contains_key(&new_peer)
                && let Some(&oldest) = last
                    .iter()
                    .min_by_key(|(_, (when, _))| *when)
                    .map(|(k, _)| k)
            {
                last.remove(&oldest);
            }
            last.insert(new_peer, (now, fingerprint));
        }

        for frame in frames {
            wlock!(reg_arc).send_to(&new_peer, veil_proto::header::priority::BACKGROUND, frame);
        }
        if pushed > 0 {
            self.logger.info(
                "dht.owned_push",
                format!(
                    "peer_id={} records={}",
                    veil_util::hex_short(&new_peer),
                    pushed,
                ),
            );
        }
    }

    /// Withdraw `closed_peer` from the audience that learns routes through us.
    ///
    /// Called immediately before a session is unregistered from `SessionTxRegistry`.
    ///
    /// `was_referral` suppresses the post-close peer-sample re-gossip for
    /// transient capacity-referral sessions: those cycle every ~20 s under
    /// saturation and the referred client already received an on-open sample, so
    /// re-gossiping to all peers on every referral close is pure churn
    /// amplification with no re-knit value. Real (data) session closes pass
    /// `false` and still trigger the re-knit gossip.
    pub fn on_session_closed(&self, closed_peer: NodeId, was_referral: bool) {
        let closed_peer = *closed_peer.as_bytes();
        wlock!(self.peer_observed_addrs).remove(&closed_peer);
        wlock!(self.peer_udp_reflectors).remove(&closed_peer);
        // Release any relay tunnels where the closing peer was an endpoint.
        // Leaving stale entries would grow the map unboundedly over peer churn.
        lock!(self.relay_tunnels).retain(|_, (a, b)| *a != closed_peer && *b != closed_peer);
        // Audit L-7: drop the closing peer from the NeighborScorer reachability
        // map. It gains an entry per distinct ROUTE_REPLY sender and otherwise
        // has no eviction, so without this it grows one-per-peer over the
        // process lifetime. An absent peer scores the default 1.0, so this is safe.
        lock!(self.neighbor_scorer).remove(&closed_peer);

        // (deferred slice cleanup): drop every rendezvous-
        // subscription registered FROM this peer. Without this, when
        // a receiver's OVL1 session to the rendezvous closes — process
        // restart, network blip, peer revoke — their cookies stay in
        // RendezvousRegistry forever (until manual unregister or
        // process restart). Senders trying to deliver via that cookie
        // would have their Introduce silently forwarded to a dead
        // session, materializing as `send_to` failures and payload loss.
        // After this hook, stale subscriptions get reaped with the closing
        // session itself, eliminating the leak. No-op when this node
        // isn't running a rendezvous-registry (only relay-capable nodes
        // hold one).
        if let Some(ref reg) = self.rendezvous_registry {
            let dropped = reg.drop_subscriber(&closed_peer);
            if dropped > 0 {
                self.logger.info(
                    "rendezvous.subscriber.dropped",
                    format!(
                        "peer_id={} cookies_removed={}",
                        veil_util::hex_short(&closed_peer),
                        dropped,
                    ),
                );
            }
        }

        // fast path demotion. Routes via `closed_peer` were
        // valid until this exact moment; the periodic RTT-probe scoring
        // (every 5–120 s) won't notice the breakage for tens of seconds.
        // Multiplying the score by 4× immediately pushes them out of the
        // ECMP / multi-path band so alternative `next_hop`s win on the
        // very next `lookup_all`. The routes stay in the cache as
        // last-resort fallback in case nothing else works.
        wlock!(self.route_cache).demote_via(&closed_peer, 4.0);
        let Some(ref reg_arc) = self.session_tx_registry else {
            return;
        };
        let Some(ref key) = self.crypto.local_signing_key else {
            return;
        };

        let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
        let mut p = RouteWithdrawPayload {
            origin_node_id: closed_peer,
            via_node_id: self.local_node_id,
            sequence: seq,
            signature: [0u8; 64],
            hop_count: 0,
        };
        let sig_bytes = key.sign(&p.signable_bytes()).to_bytes();
        p.signature = sig_bytes;
        let frame = encode_routing_frame(RoutingMsg::RouteWithdraw, &p.encode());
        rlock!(reg_arc).send_route_gossip_except(
            &closed_peer,
            &[closed_peer],
            self.route_gossip_audience(),
            RouteUpdateKind::Withdrawal,
            veil_proto::header::priority::BACKGROUND,
            veil_bufpool::pooled_shared_from_vec(frame),
        );

        // Remove from our own RouteCache too.
        // Use invalidate_all_via so that every destination previously routed
        // through `closed_peer` is evicted immediately — the old call to
        // invalidate_hop(&closed_peer, &local_node_id) removed a nonexistent
        // entry (the node never routes through itself) and left all stale
        // via-closed_peer routes intact until their TTL expired (up to 60 s).
        wlock!(self.route_cache).invalidate_all_via(&closed_peer);

        // Update DHT routing table: this peer is no longer reachable.
        self.dht.remove_contact(&closed_peer);

        // update session counts after closing.
        if let Some(cm) = &self.congestion_monitor {
            let total = wlock!(reg_arc).len();
            cm.set_total_sessions(total);
            if matches!(self.role, veil_cfg::NodeRole::Core) {
                cm.set_relay_sessions(total);
            }
        }

        // replica quorum / fetch entries removed with the mailbox
        // subsystem; nothing per-peer to evict here.
        let _ = closed_peer;

        // Refresh discovery for the remaining mesh neighbors. Mobile clients
        // retain their own session and get samples on admission and the
        // periodic heartbeat, so other peers' disconnects need no sample.
        if !was_referral {
            let targets: Vec<_> = {
                let registry = rlock!(reg_arc);
                registry
                    .active_node_ids()
                    .into_iter()
                    .filter(|peer| registry.receives_route_gossip(peer))
                    .collect()
            };
            for target in targets {
                self.gossip_peer_sample_to(&target, PEER_GOSSIP_SAMPLE);
            }
        }
    }

    /// Re-announce each currently connected peer to its route audience.
    ///
    /// Called periodically (~30 s) so that `RouteCache` entries on remote nodes
    /// are refreshed before they expire (TTL = 120 s). Each connected peer is
    /// announced with `hop_count = 1, via = self`, signed fresh.
    pub fn refresh_all_routes(&self) {
        let Some(ref reg_arc) = self.session_tx_registry else {
            return;
        };
        let Some(ref key) = self.crypto.local_signing_key else {
            return;
        };

        let now_ts = veil_util::unix_secs_now_u32();

        let peers = wlock!(reg_arc).peer_ids();

        for peer in &peers {
            let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
            let mut p = RouteAnnouncePayload {
                origin_node_id: *peer,
                via_node_id: self.local_node_id,
                hop_count: 1,
                ttl: 7,
                sequence: seq,
                timestamp: now_ts,
                signature: [0u8; 64],
            };
            p.signature = key.sign(&p.signable_bytes()).to_bytes();
            let frame = encode_routing_frame(RoutingMsg::RouteAnnounce, &p.encode());
            rlock!(reg_arc).send_route_gossip_except(
                peer,
                &[*peer],
                self.route_gossip_audience(),
                RouteUpdateKind::Announcement,
                veil_proto::header::priority::BACKGROUND,
                veil_bufpool::pooled_shared_from_vec(frame),
            );
        }
    }

    /// Withdraw `local_node_id` from the routing tables of all connected peers.
    ///
    /// Called by when `CongestionMonitor::is_admitting` transitions
    /// to `false` — tells neighbours to stop routing traffic through this node.
    pub fn withdraw_self(&self, local_node_id: NodeId) {
        let Some(ref reg_arc) = self.session_tx_registry else {
            return;
        };
        let Some(ref key) = self.crypto.local_signing_key else {
            return;
        };
        let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
        let local_bytes = *local_node_id.as_bytes();
        let mut p = RouteWithdrawPayload {
            origin_node_id: local_bytes,
            via_node_id: local_bytes,
            sequence: seq,
            signature: [0u8; 64],
            hop_count: 0,
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        let frame = encode_routing_frame(RoutingMsg::RouteWithdraw, &p.encode());
        wlock!(reg_arc).send_to_all(veil_bufpool::pooled_shared_from_vec(frame));
    }

    /// Re-announce `local_node_id` to all connected peers with `hop_count = 0`.
    ///
    /// Called by when `CongestionMonitor::is_admitting` transitions
    /// back to `true` — re-registers this node as a viable relay in the network.
    pub fn reannounce_self(&self, local_node_id: NodeId) {
        let Some(ref reg_arc) = self.session_tx_registry else {
            return;
        };
        let Some(ref key) = self.crypto.local_signing_key else {
            return;
        };
        let now_ts = veil_util::unix_secs_now_u32();
        let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
        let local_bytes = *local_node_id.as_bytes();
        let mut p = RouteAnnouncePayload {
            origin_node_id: local_bytes,
            via_node_id: local_bytes,
            hop_count: 0,
            ttl: 7,
            sequence: seq,
            timestamp: now_ts,
            signature: [0u8; 64],
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        let frame = encode_routing_frame(RoutingMsg::RouteAnnounce, &p.encode());
        wlock!(reg_arc).send_to_all(veil_bufpool::pooled_shared_from_vec(frame));
    }

    /// Refresh route-cache scores for all entries that use `peer_id` as their
    /// next-hop, using the peer's current reachability from `NeighborScorer`.
    ///
    /// Called on every `ROUTE_REPLY` receipt (137.6): a successful reply is
    /// evidence of reachability, so the scorer is updated first and then the
    /// cache is re-sorted to reflect the new effective cost.
    pub fn update_scores_for_peer(&self, peer_id: NodeId) {
        // A successful ROUTE_REPLY = one successful probe.
        lock!(self.neighbor_scorer).record_probe(*peer_id.as_bytes(), true);
        let reachability = lock!(self.neighbor_scorer)
            .reachability(peer_id.as_bytes())
            .max(MIN_REACHABILITY);
        wlock!(self.route_cache).rescore_via(peer_id.as_bytes(), |hop_count| {
            let base = hop_count as f32 * HOP_SCORE_UNIT;
            (base / reachability * SCORE_MILLIUNIT_SCALE).clamp(0.0, u32::MAX as f32) as u32
        });
    }

    // ── Private routing helpers ──────────────────────────────────────────────

    /// Build a forwarded ROUTE_ANNOUNCE re-signed by the local node.
    /// Should we relay gossip about `origin` again, or is this a repeat?
    ///
    /// Forwarding rewrites `via_node_id` to this node, so everything we relay
    /// about one origin refreshes ONE entry on every downstream peer. Keeping
    /// that entry alive needs one relay per cache TTL; measured on a live
    /// testnet we were sending six, and forwarded announcements were 85% of
    /// all routing traffic. The directly-announced plane, by contrast, came
    /// out at 1.3 refreshes per TTL — correctly paced, and left alone.
    ///
    /// Three things pass immediately, because they are news and not repetition:
    ///
    /// * an origin we have never relayed (or have not relayed in a full
    ///   window, so downstream entries are near expiry);
    /// * a SHORTER path than the one we last relayed — holding an improvement
    ///   back would leave peers scoring a worse route until the window ends;
    /// * everything, if the route cache has no TTL to divide (`ZERO`), because
    ///   then nothing expires and the premise does not hold.
    ///
    /// The window is half the cache TTL, taken FROM the cache rather than
    /// written beside it: two refreshes per lifetime is the same margin the
    /// direct plane already has, and a constant here would starve the cache
    /// the day the TTL shrinks.
    ///
    /// `RouteWithdraw` is deliberately NOT throttled. A withdrawal is not a
    /// refresh — it is the one message whose delay is felt as a black hole.
    fn forward_is_worth_it(
        &self,
        origin: NodeIdBytes,
        next_hop: NodeIdBytes,
        hop_count: u8,
    ) -> bool {
        let ttl = rlock!(self.route_cache).ttl();
        if ttl.is_zero() {
            return true;
        }
        let window = ttl / 2;
        let now = Instant::now();
        let mut last = lock!(self.route_forward_last);
        match last.get(&origin) {
            Some(entry)
                if now.duration_since(entry.sent_at) < window && hop_count >= entry.hop_count =>
            {
                if let Some(m) = &self.metrics {
                    m.inc_gossip_forward_suppressed();
                }
                return false;
            }
            _ => {}
        }
        // Bounded the same way `route_origin_seq` is: evict the oldest, which
        // is also the entry whose downstream copy is closest to expiry anyway.
        if last.len() >= veil_proto::budget::MAX_ROUTE_ORIGIN_SEQ_CACHE
            && !last.contains_key(&origin)
            && let Some(&oldest) = last
                .iter()
                .min_by_key(|(_, entry)| entry.sent_at)
                .map(|(k, _)| k)
        {
            last.remove(&oldest);
        }
        last.insert(
            origin,
            ForwardedRoute {
                sent_at: now,
                hop_count,
                next_hop,
            },
        );
        true
    }

    fn build_announce_forward(&self, received: &RouteAnnouncePayload) -> Option<Vec<u8>> {
        let key = self.crypto.local_signing_key.as_ref()?;
        let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
        let now_ts = veil_util::unix_secs_now_u32();
        let mut p = RouteAnnouncePayload {
            origin_node_id: received.origin_node_id,
            via_node_id: self.local_node_id,
            hop_count: received.hop_count.saturating_add(1),
            ttl: received.ttl - 1,
            sequence: seq,
            timestamp: now_ts,
            signature: [0u8; 64],
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        Some(encode_routing_frame(RoutingMsg::RouteAnnounce, &p.encode()))
    }

    /// Build a forwarded ROUTE_WITHDRAW re-signed by the local node.
    fn build_withdraw_forward(&self, received: &RouteWithdrawPayload) -> Option<Vec<u8>> {
        let key = self.crypto.local_signing_key.as_ref()?;
        let seq = self.announce_seq.fetch_add(1, Ordering::Relaxed);
        let mut p = RouteWithdrawPayload {
            origin_node_id: received.origin_node_id,
            via_node_id: self.local_node_id,
            sequence: seq,
            signature: [0u8; 64],
            hop_count: received.hop_count.saturating_add(1),
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        Some(encode_routing_frame(RoutingMsg::RouteWithdraw, &p.encode()))
    }

    // ── Aliased gossip handlers ─────────────────────────────────

    fn handle_route_announce_aliased(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match RouteAnnounceAliasedPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteAnnounceAliased: {e}")),
        };
        // Resolve aliases → node_ids. Both aliases must be known.
        let origin_node_id = match self.resolve_alias(p.origin_alias) {
            Some(id) => id,
            None => {
                return DispatchResult::Violation(
                    "RouteAnnounceAliased: unknown origin alias".to_owned(),
                );
            }
        };
        let via_node_id = match self.resolve_alias(p.via_alias) {
            Some(id) => id,
            None => {
                return DispatchResult::Violation(
                    "RouteAnnounceAliased: unknown via alias".to_owned(),
                );
            }
        };
        // Reconstruct a full RouteAnnouncePayload and reuse existing handling logic.
        let full = RouteAnnouncePayload {
            origin_node_id,
            via_node_id,
            hop_count: p.hop_count,
            ttl: p.ttl,
            sequence: p.sequence,
            timestamp: p.timestamp,
            signature: p.signature,
        };
        let full_bytes = full.encode();
        self.handle_route_announce(&full_bytes, peer_id)
    }

    fn handle_route_withdraw_aliased(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let p = match RouteWithdrawAliasedPayload::decode(body) {
            Ok(p) => p,
            Err(e) => return DispatchResult::Violation(format!("bad RouteWithdrawAliased: {e}")),
        };
        let origin_node_id = match self.resolve_alias(p.origin_alias) {
            Some(id) => id,
            None => {
                return DispatchResult::Violation(
                    "RouteWithdrawAliased: unknown origin alias".to_owned(),
                );
            }
        };
        let via_node_id = match self.resolve_alias(p.via_alias) {
            Some(id) => id,
            None => {
                return DispatchResult::Violation(
                    "RouteWithdrawAliased: unknown via alias".to_owned(),
                );
            }
        };
        let full = RouteWithdrawPayload {
            origin_node_id,
            via_node_id,
            sequence: p.sequence,
            signature: p.signature,
            hop_count: p.hop_count,
        };
        let full_bytes = full.encode();
        self.handle_route_withdraw(&full_bytes, peer_id)
    }

    pub fn check_routing_sig(
        &self,
        peer_id: &NodeIdBytes,
        msg: &[u8],
        sig_bytes: &[u8; 64],
    ) -> SigResult {
        let cache = lock!(self.crypto.peer_pubkeys);
        let Some((algo_byte, pubkey_bytes)) = cache.get(peer_id) else {
            return SigResult::UnknownKey;
        };
        // Only ed25519 (algo_byte!= 2) is supported for routing sigs.
        if *algo_byte == 2 {
            self.logger.warn(
                "routing.sig_fail",
                format!(
                    "peer={} reason=falcon512_not_supported",
                    veil_util::hex_short(peer_id)
                ),
            );
            return SigResult::Invalid;
        }
        let Ok(pubkey_arr): Result<&[u8; 32], _> = pubkey_bytes.as_slice().try_into() else {
            self.logger.warn(
                "routing.sig_fail",
                format!(
                    "peer={} reason=bad_pubkey_len len={}",
                    veil_util::hex_short(peer_id),
                    pubkey_bytes.len()
                ),
            );
            return SigResult::Invalid;
        };
        let Ok(vk) = VerifyingKey::from_bytes(pubkey_arr) else {
            self.logger.warn(
                "routing.sig_fail",
                format!(
                    "peer={} reason=invalid_pubkey_bytes",
                    veil_util::hex_short(peer_id)
                ),
            );
            return SigResult::Invalid;
        };
        let Ok(sig) = Signature::from_slice(sig_bytes) else {
            self.logger.warn(
                "routing.sig_fail",
                format!(
                    "peer={} reason=invalid_sig_bytes",
                    veil_util::hex_short(peer_id)
                ),
            );
            return SigResult::Invalid;
        };
        if vk.verify(msg, &sig).is_ok() {
            SigResult::Valid
        } else {
            self.logger.warn(
                "routing.sig_fail",
                format!(
                    "peer={} reason=ed25519_verify_failed msg_len={}",
                    veil_util::hex_short(peer_id),
                    msg.len()
                ),
            );
            SigResult::Invalid
        }
    }

    // ── Recursive DHT routing ─────────────────────────────────────

    pub(crate) fn handle_recursive_query(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        // Loops and converging walk branches return IDs already processed by
        // this node. Discard those without debiting the quota for NEW work.
        // Only a read-only, fixed-size ID peek may precede admission: inserting
        // here would let an unadmitted unique-ID flood fill the dedup cache.
        // Unseen/malformed traffic still meets both budgets before decoding.
        if let Some(id) = body.get(..16) {
            let id: [u8; 16] = id.try_into().expect("fixed-size query ID slice");
            if lock!(self.recursive_query_seen).contains_live(&id) {
                if veil_session::rt_trace::rt_trace_enabled() {
                    static DUPLICATES: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(0);
                    let total = DUPLICATES.fetch_add(1, Ordering::Relaxed) + 1;
                    if total.is_power_of_two() {
                        log::info!(
                            "dht.query.duplicate_drop local={} peer={} process_duplicates={total} walk_tag={}",
                            veil_util::hex_short(&self.local_node_id),
                            veil_util::hex_short(peer_id.as_bytes()),
                            veil_util::bytes_to_hex(&blake3::hash(&id).as_bytes()[..8]),
                        );
                    }
                }
                return DispatchResult::NoResponse;
            }
        }
        // Per-peer rate limit BEFORE decode: a flood of malformed queries should
        // also be quenched. Distinct `query_id` values bypass the dedup below
        // but each one still costs sig-verify, lookup, and TTL-slot work — so
        // throttle the SOURCE of the queries, not just the deduplicated set.
        if !lock!(self.abuse.recursive_query_limiter).allow(*peer_id.as_bytes()) {
            // Sparse, operator-enabled correlation with the originating lookup.
            // No payload/nonce bytes, no protocol change, and no peer-state map.
            // Power-of-two samples bound logging even during a query flood.
            if veil_session::rt_trace::rt_trace_enabled() {
                static REFUSALS: std::sync::atomic::AtomicU64 =
                    std::sync::atomic::AtomicU64::new(0);
                let total = REFUSALS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                if total.is_power_of_two() {
                    let tag = blake3::hash(body);
                    log::info!(
                        "dht.query.rate_limit local={} peer={} process_refusals={total} qtag={} walk_tag={}",
                        veil_util::hex_short(&self.local_node_id),
                        veil_util::hex_short(peer_id.as_bytes()),
                        veil_util::bytes_to_hex(&tag.as_bytes()[..8]),
                        body.get(..16).map_or_else(
                            || "short".to_owned(),
                            |id| { veil_util::bytes_to_hex(&blake3::hash(id).as_bytes()[..8]) }
                        ),
                    );
                }
            }
            return DispatchResult::NoResponse;
        }
        // Being a hop of somebody else's walk, paid out of this node's hourly
        // budget for other people's work. Charged on the QUERY and not on the
        // response: declining here means we never become a hop, so the reply
        // leg never comes back through us either — and a response that DOES
        // arrive is then an answer to a question of our own, which is the
        // node's own need and must never be metered.
        if !self.abuse.service_budget.try_serve(
            crate::service_budget::ServiceKind::ForwardWalk,
            body.len() as u64,
        ) {
            return DispatchResult::NoResponse;
        }

        let q = match RecursiveQueryPayload::decode(body) {
            Ok(q) => q,
            Err(e) => return DispatchResult::Violation(format!("bad RecursiveQuery: {e}")),
        };

        // Operator-only lookup attribution. Unlike the ordinary NodeLogger,
        // this follows the live trace switch of an embedded/deferred node.
        // The tags contain no record bytes; they are still private metadata
        // and must not be included in the anonymous diagnostic export.
        let trace_tag = veil_session::rt_trace::rt_trace_enabled().then(|| {
            let digest = blake3::hash(body);
            veil_util::bytes_to_hex(&digest.as_bytes()[..8])
        });
        let (trace_target, trace_type, trace_ttl, trace_id) =
            (q.target_key, q.query_type, q.ttl, q.query_id);
        let trace_query = |outcome: &str, selected: usize, admitted: usize| {
            if let Some(tag) = &trace_tag {
                log::info!(
                    "dht.query.step local={} peer={} target={} qtag={tag} walk_tag={} type={} ttl={} outcome={outcome} selected={selected} admitted={admitted}",
                    veil_util::hex_short(&self.local_node_id),
                    veil_util::hex_short(peer_id.as_bytes()),
                    veil_util::hex_short(&trace_target),
                    veil_util::bytes_to_hex(&blake3::hash(&trace_id).as_bytes()[..8]),
                    trace_type,
                    trace_ttl,
                );
            }
        };

        // Dedup again after admission: concurrent first arrivals may both pass
        // the read-only peek. Exactly one may perform/forward the query.
        if lock!(self.recursive_query_seen).check_and_insert(q.query_id) {
            trace_query("duplicate", 0, 0);
            return DispatchResult::NoResponse;
        }

        // j: demoted to DEBUG. Recursive DHT queries fire
        // every routing fallback under chaos-ban-driven route_cache misses
        // (~10/sec on bootstrap). Aggregate visibility saved through
        // `veil_dht_lookup_total` / `veil_dht_fallback_*` counters.
        self.logger.debug(
            "recursive.query",
            format!(
                "type={} target={} from={} ttl={} reply_to={}",
                q.query_type,
                veil_util::hex_short(&q.target_key),
                veil_util::hex_short(peer_id.as_bytes()),
                q.ttl,
                veil_util::hex_short(&q.reply_to),
            ),
        );

        // build a RecursiveResponse signed with our long-term
        // Ed25519 key so the initiator can verify the responder identity.
        // Returns `None` when we have no signing key (unit-test dispatcher).
        let build_signed = |payload: Vec<u8>| -> Option<RecursiveResponsePayload> {
            use ed25519_dalek::Signer as _;
            let key = self.crypto.local_signing_key.as_ref()?;
            let pk_bytes: [u8; 32] = key.verifying_key().to_bytes();
            let mut signable = Vec::with_capacity(16 + payload.len());
            signable.extend_from_slice(&q.query_id);
            signable.extend_from_slice(&payload);
            let sig = key.sign(&signable).to_bytes();
            Some(RecursiveResponsePayload {
                query_id: q.query_id,
                payload,
                responder_pubkey: pk_bytes,
                signature: sig,
            })
        };
        let send_response = |resp: RecursiveResponsePayload| {
            let frame = encode_routing_frame(RoutingMsg::RecursiveResponse, &resp.encode());
            let Some(reg) = &self.session_tx_registry else {
                self.logger
                    .warn("recursive.response.no_registry", "no session_tx_registry");
                return;
            };
            let prio = veil_proto::header::priority::INTERACTIVE;
            // snapshot the route_cache lookup
            // BEFORE taking the registry lock. Canonical order
            // `route_cache → session_tx_registry`.
            let cached_hop = rlock!(self.route_cache).lookup(&q.reply_to);
            let guard = wlock!(reg);
            // 0. e: PREFER the immediate query sender (peer_id).
            // The query reached us through them, so they hold a
            // `recursive_reverse_path[query_id]` entry pointing at the
            // originator and will relay the response correctly. Pure
            // DHT-greedy by XOR distance picks "closest to reply_to" —
            // which in fragmented topologies often loops back to the
            // responder itself (e.g. responder picks neighbour A → A's
            // closest-to-reply_to is the responder again).
            if peer_id.as_bytes() != &self.local_node_id
                && guard.send_to(peer_id.as_bytes(), prio, frame.clone())
            {
                // l: demoted to DEBUG (high-freq under DHT fallback).
                self.logger.debug(
                    "recursive.response.sent",
                    format!(
                        "via=sender hop={} reply_to={}",
                        veil_util::hex_short(peer_id.as_bytes()),
                        veil_util::hex_short(&q.reply_to)
                    ),
                );
                return;
            }
            // 1. Direct session to originator — fast path.
            if guard.send_to(&q.reply_to, prio, frame.clone()) {
                // l: demoted to DEBUG (high-freq under DHT fallback).
                self.logger.debug(
                    "recursive.response.sent",
                    format!("via=direct reply_to={}", veil_util::hex_short(&q.reply_to)),
                );
                return;
            }
            // 2. Route-cache hop toward originator (snapshot taken above).
            if let Some(hop) = cached_hop
                && hop != self.local_node_id
                && &hop != peer_id.as_bytes()
                && guard.send_to(&hop, prio, frame.clone())
            {
                // l: demoted to DEBUG (high-freq under DHT fallback).
                self.logger.debug(
                    "recursive.response.sent",
                    format!(
                        "via=cache hop={} reply_to={}",
                        veil_util::hex_short(&hop),
                        veil_util::hex_short(&q.reply_to)
                    ),
                );
                return;
            }
            // 3. follow-up: DHT k-closest greedy. Excludes
            // both `local_node_id` (self) and `peer_id` (query sender —
            // see step 0 — they already saw the query and would loop).
            let closest = self.dht.find_closest_nodes(&q.reply_to, 4);
            let closest_count = closest.len();
            for next_hop in closest {
                if next_hop == self.local_node_id {
                    continue;
                }
                if &next_hop == peer_id.as_bytes() {
                    continue;
                }
                if guard.send_to(&next_hop, prio, frame.clone()) {
                    // l: demoted to DEBUG.
                    self.logger.debug(
                        "recursive.response.sent",
                        format!(
                            "via=dht hop={} reply_to={}",
                            veil_util::hex_short(&next_hop),
                            veil_util::hex_short(&q.reply_to)
                        ),
                    );
                    return;
                }
            }
            self.logger.warn(
                "recursive.response.dropped",
                format!(
                    "no path to reply_to={} (sender={} cache_hop={:?} dht_candidates={})",
                    veil_util::hex_short(&q.reply_to),
                    veil_util::hex_short(peer_id.as_bytes()),
                    cached_hop.map(|h| veil_util::hex_short(&h)),
                    closest_count
                ),
            );
        };

        // Try to answer locally.
        match q.query_type {
            recursive_query_type::FIND_VALUE => {
                if let Some(mut value) = self.dht.get_local(&q.target_key) {
                    trace_query("local_value", 0, 0);
                    if veil_proto::identity_document::document_matches_cache_query(
                        &value,
                        &q.query_id,
                        &q.payload,
                    ) {
                        // The querying node already has these bytes. An empty
                        // signed response completes this replica's query.
                        value.clear();
                    } else if value.get(..2)
                        == Some(&veil_crypto::space_discovery::SPACE_DISCOVERY_DHT_MAGIC[..])
                        || value.get(..2)
                            == Some(
                                &veil_crypto::space_discovery::SPACE_DISCOVERY_SAMPLES_MAGIC[..],
                            )
                    {
                        value = veil_crypto::space_discovery::space_discovery_sample_for_query(
                            &value, &q.payload,
                        )
                        .unwrap_or_default();
                    }
                    // l: demoted to DEBUG.
                    self.logger.debug(
                        "recursive.answer.local",
                        format!(
                            "type=FIND_VALUE target={}",
                            veil_util::hex_short(&q.target_key)
                        ),
                    );
                    if let Some(resp) = build_signed(value) {
                        send_response(resp);
                    }
                    return DispatchResult::NoResponse;
                }
            }
            recursive_query_type::FIND_NODE => {
                // If this node IS the target (or close), respond with K closest contacts.
                if q.target_key == self.local_node_id {
                    // filter to Public-only + half-cap, same as
                    // direct FIND_NODE. Internal routing (find_closest_nodes
                    // for next-hop selection on lines below) stays unfiltered.
                    let closest = self.dht.find_closest_public_node_ids(&q.target_key, 20);
                    // l: demoted to DEBUG.
                    self.logger.debug(
                        "recursive.answer.find_node",
                        format!(
                            "target=self contacts={} reply_to={}",
                            closest.len(),
                            veil_util::hex_short(&q.reply_to)
                        ),
                    );
                    let mut payload = Vec::with_capacity(closest.len() * 32);
                    for nid in &closest {
                        payload.extend_from_slice(nid);
                    }
                    if let Some(resp) = build_signed(payload) {
                        send_response(resp);
                    } else {
                        self.logger.warn(
                            "recursive.answer.no_signing_key",
                            "FIND_NODE response not built — no local_signing_key",
                        );
                    }
                    // regression repair: FIND_NODE alone carries no
                    // ML-KEM encapsulation key, so a multi-hop IPC_SEND to this
                    // node would fail with `NO_E2E_KEY` even after the route
                    // was learnt. Piggy-back a signed `RouteResponse` with our
                    // own `mlkem_pubkey` + `ed25519_pubkey` on every self-
                    // addressed FIND_NODE — the requester's existing
                    // `handle_route_response` path verifies the signature
                    // (known-pubkey fast path OR `BLAKE3(pubkey) == node_id`
                    // binding for unknown peers) and populates
                    // `peer_mlkem_keys` so E2E encryption works without a
                    // direct session.
                    if let Some(ref key) = self.crypto.local_signing_key {
                        use ed25519_dalek::Signer as _;
                        let ek_bytes = self.crypto.mlkem_keys.current_ek().to_vec();
                        let has_ek = ek_bytes.iter().any(|b| *b != 0);
                        if has_ek {
                            let request_id =
                                u32::from_be_bytes(q.query_id[..4].try_into().unwrap_or([0; 4]));
                            let mut route_resp = veil_proto::routing::RouteResponsePayload {
                                target_node_id: self.local_node_id,
                                requester_node_id: q.reply_to,
                                request_id,
                                transports: Vec::new(),
                                relay_ids: Vec::new(),
                                mlkem_pubkey: Some(ek_bytes),
                                signature: [0u8; 64],
                                ed25519_pubkey: Some(key.verifying_key().to_bytes().to_vec()),
                                target_labels: self.target_labels.clone(),
                            };
                            route_resp.signature =
                                key.sign(&route_resp.signable_bytes()).to_bytes();
                            let frame = encode_routing_frame(
                                RoutingMsg::RouteResponse,
                                &route_resp.encode(),
                            );
                            // f: piggy-back RouteResponse needs the
                            // same multi-hop fallback as send_response — direct
                            // and route_cache alone fail in fragmented topologies
                            // when the originator banned us. Without this
                            // chat works ONCE (some path stale-cached the key)
                            // and then falls into NO_E2E_KEY on every subsequent
                            // send because the piggy-back was never delivered.
                            // Same fallback chain: 0=via=sender (peer_id holds
                            // reverse_path), 1=direct, 2=route_cache, 3=DHT-greedy.
                            if let Some(reg) = &self.session_tx_registry {
                                let prio = veil_proto::header::priority::INTERACTIVE;
                                // snapshot
                                // the route_cache lookup BEFORE taking
                                // the registry lock — canonical order
                                // `route_cache → session_tx_registry`.
                                let cached_hop = rlock!(self.route_cache).lookup(&q.reply_to);
                                let guard = wlock!(reg);
                                let mut sent_via: Option<&'static str> = None;
                                if peer_id.as_bytes() != &self.local_node_id
                                    && guard.send_to(peer_id.as_bytes(), prio, frame.clone())
                                {
                                    sent_via = Some("sender");
                                } else if guard.send_to(&q.reply_to, prio, frame.clone()) {
                                    sent_via = Some("direct");
                                } else if let Some(hop) = cached_hop
                                    && hop != self.local_node_id
                                    && &hop != peer_id.as_bytes()
                                    && guard.send_to(&hop, prio, frame.clone())
                                {
                                    sent_via = Some("cache");
                                } else {
                                    let closest = self.dht.find_closest_nodes(&q.reply_to, 4);
                                    for next_hop in closest {
                                        if next_hop == self.local_node_id {
                                            continue;
                                        }
                                        if &next_hop == peer_id.as_bytes() {
                                            continue;
                                        }
                                        if guard.send_to(&next_hop, prio, frame.clone()) {
                                            sent_via = Some("dht");
                                            break;
                                        }
                                    }
                                }
                                if let Some(via) = sent_via {
                                    // l: demoted to DEBUG.
                                    self.logger.debug(
                                        "recursive.answer.piggyback_sent",
                                        format!(
                                            "via={via} reply_to={}",
                                            veil_util::hex_short(&q.reply_to)
                                        ),
                                    );
                                } else {
                                    self.logger.warn("recursive.answer.piggyback_dropped",
                                        format!("reply_to={} — RouteResponse with mlkem_pubkey not delivered",
                                            veil_util::hex_short(&q.reply_to)));
                                }
                            }
                        }
                    }
                    return DispatchResult::NoResponse;
                }
            }
            recursive_query_type::STORE => {
                // Reject oversized payloads before storing.
                if q.payload.len() > veil_proto::budget::MAX_DHT_VALUE_BYTES {
                    return DispatchResult::Violation(format!(
                        "RecursiveQuery STORE: payload too large ({} > {} bytes)",
                        q.payload.len(),
                        veil_proto::budget::MAX_DHT_VALUE_BYTES,
                    ));
                }
                // store if this node is in the K-closest
                // set for `target_key` (or *is* the target). Previously
                // only the single closest node stored the value, which
                // gave a single replica that vanished as soon as that
                // node went offline. K-closest replication means
                // up to `DHT_REPLICATION_K` independent peers each hold
                // a copy. Falls through to greedy forwarding if this
                // node is not in the set, so the publisher's STORE
                // eventually reaches the K-closest cluster regardless
                // of where it entered the network.
                //
                // fix: `find_closest_nodes` returns nodes
                // from the routing table, which by Kademlia convention
                // excludes self. The previous check
                // `closest.contains(&local_node_id)` therefore always
                // failed → no replicas were ever stored on receivers.
                // Correct semantics: the local node is "in the K
                // closest" iff EITHER the RT has fewer than K
                // candidates (we're trivially among the closest, since
                // RT-size + 1 ≤ K), OR our XOR distance to `target_key`
                // is strictly less than the K-th candidate's distance
                // (we'd displace it from the K-closest set if self were
                // a candidate).
                let k = veil_proto::budget::DHT_REPLICATION_K;
                let closest = self.dht.find_closest_nodes(&q.target_key, k);
                let xor_dist = |a: &[u8; 32]| -> [u8; 32] {
                    let mut out = [0u8; 32];
                    for i in 0..32 {
                        out[i] = a[i] ^ q.target_key[i];
                    }
                    out
                };
                // NB: no `closest.contains(&local_node_id)` term — per the
                // comment above, `find_closest_nodes` excludes self by Kademlia
                // convention, so that disjunct was always false (audit cleanup).
                let in_k_closest = closest.len() < k
                    || closest
                        .last()
                        .map(|furthest| xor_dist(&self.local_node_id) < xor_dist(furthest))
                        .unwrap_or(true);
                if in_k_closest || q.target_key == self.local_node_id {
                    // SECURITY: validate the payload against the magic-prefix
                    // authenticator policy BEFORE writing to the local DHT.
                    // The direct STORE path runs the same validation in
                    // dispatch_discovery; without this gate, a recursive
                    // STORE could write arbitrary (key, value) pairs into
                    // the local TieredStore, bypassing the signed-store
                    // ownership invariants.
                    // Nickname records ("NK") carry a replace-on-heavier
                    // conflict rule — route them through the dedicated gate
                    // (verify + displacement + canonical key + quota), same as
                    // the direct STORE arm. Strictly additive: every other
                    // record kind takes the unchanged path below.
                    if q.payload.get(..2) == Some(&veil_crypto::nickname::NICKNAME_DHT_MAGIC[..]) {
                        let origin = match self.nickname_store_gate(&q.target_key, &q.payload) {
                            Ok(origin) => origin,
                            Err(disposition) => return disposition,
                        };
                        // Conditional for the reason the direct arm is: the
                        // gate's read and this write were two lock sections,
                        // so the lighter of two valid records could land last
                        // and win (report27 V21).
                        let value = q.payload.clone();
                        if !self.dht.store_with_origin_if(
                            q.target_key,
                            value.clone(),
                            origin,
                            |current| {
                                matches!(
                                    veil_crypto::nickname::nickname_store_decision(
                                        current, &value,
                                    ),
                                    veil_crypto::nickname::StoreDecision::Accept
                                )
                            },
                        ) {
                            // Byte cap, or a heavier record got here first.
                            return DispatchResult::NoResponse;
                        }
                        if let Some(resp) = build_signed(vec![1]) {
                            send_response(resp);
                        }
                        return DispatchResult::NoResponse;
                    }
                    // Anycast service list: merged, not replaced — same
                    // reason as the direct STORE arm.
                    if veil_proto::anycast::is_anycast_blob(&q.payload) {
                        let (merged, origin) =
                            match self.anycast_store_gate(&q.target_key, &q.payload) {
                                Ok(pair) => pair,
                                Err(disposition) => return disposition,
                            };
                        if !self.dht.store_with_origin(q.target_key, merged, origin) {
                            return DispatchResult::NoResponse;
                        }
                        if let Some(resp) = build_signed(vec![1]) {
                            send_response(resp);
                        }
                        return DispatchResult::NoResponse;
                    }
                    if q.payload.get(..2)
                        == Some(&veil_crypto::space_discovery::SPACE_DISCOVERY_DHT_MAGIC[..])
                    {
                        let origin =
                            match self.space_discovery_store_gate(&q.target_key, &q.payload) {
                                Ok(origin) => origin,
                                Err(disposition) => return disposition,
                            };
                        if !self
                            .dht
                            .store_space_discovery_sample(q.target_key, &q.payload, origin)
                        {
                            return DispatchResult::NoResponse;
                        }
                        if let Some(resp) = build_signed(vec![1]) {
                            send_response(resp);
                        }
                        return DispatchResult::NoResponse;
                    }
                    // A STORE for a key we ALREADY hold is a TTL/content refresh
                    // (republication), not new-state growth — exempt it from the
                    // per-identity write quota so a node can keep its own
                    // self-authenticating records (rendezvous ad, relay key, …)
                    // alive at the K-closest. NEW keys still pay the quota.
                    let already_present = self.dht.get_local(&q.target_key).is_some();
                    let mut canonical = None;
                    let origin = match self.validate_store_value_capturing_key(
                        &q.payload,
                        already_present,
                        &mut canonical,
                    ) {
                        Ok(origin) => origin,
                        Err(violation) => return violation,
                    };
                    // audit cycle-7 (HIGH — DHT key-binding): same canonical-key
                    // binding as the direct STORE arm (dispatch_discovery). An
                    // owner-verified AP/AT/SB record may only be written under its
                    // own canonical key, never an attacker-chosen `q.target_key`,
                    // else a valid record of the attacker's identity poisons the
                    // victim key. `mirror_cache_key_ok` passes nc/id/ir/mc through
                    // (re-verified on the resolver read path).
                    // Uses the key the validation above already derived from the
                    // content it verified, so this costs a comparison, not a
                    // second verify of the same bytes.
                    if !self.canonical_key_binds(canonical, &q.payload, &q.target_key) {
                        return DispatchResult::Violation(
                            "Store: self-authenticating record stored under non-canonical DHT key"
                                .to_owned(),
                        );
                    }
                    // Audit N1: write through the per-origin-capped path, NOT
                    // store_local (which writes as ORIGIN_INTERNAL and is exempt
                    // from per_origin_max_bytes). A single signer can no longer
                    // flood the local store past its per-origin byte cap via the
                    // recursive plane — the same accounting the direct STORE path
                    // (handle_store) enforces.
                    if !self.store_discovery_value(q.target_key, q.payload.clone(), origin) {
                        // per-origin byte cap exceeded — drop silently
                        // (DoS-resistance: do not sign a failure response).
                        return DispatchResult::NoResponse;
                    }
                    if let Some(resp) = build_signed(vec![1]) {
                        send_response(resp);
                    }
                    return DispatchResult::NoResponse;
                }
            }
            veil_proto::routing::recursive_query_type::RENDEZVOUS_REQUEST => {
                // PoW-Gated Rendezvous request — Slice 6b of the epic.
                // Only act locally when `target_key == self.local_node_id`;
                // otherwise fall through to greedy forwarding so the request
                // reaches the actual target (we're a relay hop).
                if q.target_key == self.local_node_id {
                    if q.payload.starts_with(veil_identity::replica_lease::PROBE)
                        || q.payload.starts_with(veil_identity::replica_lease::GRANT)
                    {
                        if self.serves_route_discovery()
                            && q.reply_to == *peer_id.as_bytes()
                            && lock!(self.abuse.dht_quota).allow(*peer_id.as_bytes())
                            && let Some(reply) = self.holder_lease_reply(q.reply_to, &q.payload)
                            && let Some(resp) = build_signed(reply)
                        {
                            send_response(resp);
                        }
                        return DispatchResult::NoResponse;
                    }
                    // Upgrade the dispatcher's Weak ref to the controller.
                    // None ⇒ no stealth listener configured locally —
                    // request was misrouted; drop silently (don't sign a
                    // failure response: DoS-resistance).
                    let controller = {
                        let lock = match self.rendezvous_weak.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        lock.as_ref().and_then(|w| w.upgrade())
                    };
                    let Some(controller) = controller else {
                        self.logger.debug(
                            "rendezvous.recursive.no_controller",
                            format!(
                                "target=self reply_to={} dropped (no stealth listener)",
                                veil_util::hex_short(&q.reply_to),
                            ),
                        );
                        return DispatchResult::NoResponse;
                    };

                    // A probe never opens a listener. The ordinary admission
                    // budgets and the controller-presence check still apply.
                    if q.payload == veil_proto::rendezvous::CLOCK_PROBE {
                        if let Some(resp) = build_signed(veil_proto::rendezvous::clock_reply(
                            veil_util::unix_secs_now_u64(),
                        )) {
                            send_response(resp);
                        }
                        return DispatchResult::NoResponse;
                    }

                    // Spawn a task so the async controller call doesn't
                    // block the dispatch hot path.  send_response moves
                    // through the closure capture above.
                    let body = q.payload.clone();
                    let logger = Arc::clone(&self.logger);
                    let metrics = self.metrics.clone();
                    let query_id = q.query_id;
                    let reply_to = q.reply_to;
                    let local_signing_key = self.crypto.local_signing_key.clone();
                    let session_tx = self.session_tx_registry.clone();
                    let route_cache = Arc::clone(&self.route_cache);
                    let local_node_id = self.local_node_id;
                    let sender_peer_id: [u8; 32] = *peer_id.as_bytes();
                    tokio::spawn(async move {
                        use veil_session::rendezvous::{RejectReason, RequestOutcome};
                        let outcome = controller.handle_request(&body).await;
                        let response_bytes = match outcome {
                            RequestOutcome::Granted { response_bytes, .. } => response_bytes,
                            RequestOutcome::Rejected(reason) => {
                                let kind = match reason {
                                    RejectReason::Decode(_) => "decode",
                                    RejectReason::Verify(_) => "verify",
                                    RejectReason::NotOurTarget => "not_our_target",
                                    RejectReason::RateLimited => "rate_limited",
                                    RejectReason::ConcurrencyExhausted => "concurrency_exhausted",
                                    RejectReason::BindFailed(_) => "bind_failed",
                                };
                                logger.info(
                                    "rendezvous.recursive.rejected",
                                    format!(
                                        "reply_to={} reason={kind}",
                                        veil_util::hex_short(&reply_to),
                                    ),
                                );
                                // DoS-resistant: don't ship a rejection
                                // response.  Initiator times out.
                                return;
                            }
                        };
                        // Sign the recursive-response envelope with the local
                        // identity key.  Initiator validates
                        // `BLAKE3(responder_pubkey) == target_node_id`.
                        let Some(key) = local_signing_key.as_ref() else {
                            logger.warn(
                                "rendezvous.recursive.no_signing_key",
                                "cannot sign response — no local_signing_key",
                            );
                            return;
                        };
                        use ed25519_dalek::Signer as _;
                        let pk_bytes: [u8; 32] = key.verifying_key().to_bytes();
                        let mut signable = Vec::with_capacity(16 + response_bytes.len());
                        signable.extend_from_slice(&query_id);
                        signable.extend_from_slice(&response_bytes);
                        let sig = key.sign(&signable).to_bytes();
                        let resp = veil_proto::routing::RecursiveResponsePayload {
                            query_id,
                            payload: response_bytes,
                            responder_pubkey: pk_bytes,
                            signature: sig,
                        };
                        let frame = encode_routing_frame(
                            veil_proto::family::RoutingMsg::RecursiveResponse,
                            &resp.encode(),
                        );
                        // Reverse-path resolver: 0=sender, 1=direct,
                        // 2=route_cache hop.  Same as FIND_NODE arm.
                        let Some(reg) = session_tx else {
                            return;
                        };
                        let prio = veil_proto::header::priority::INTERACTIVE;
                        let cached_hop = rlock!(route_cache).lookup(&reply_to);
                        let guard = wlock!(reg);
                        if sender_peer_id != local_node_id
                            && guard.send_to(&sender_peer_id, prio, frame.clone())
                        {
                            logger.debug(
                                "rendezvous.recursive.response.sent",
                                format!(
                                    "via=sender hop={} reply_to={}",
                                    veil_util::hex_short(&sender_peer_id),
                                    veil_util::hex_short(&reply_to),
                                ),
                            );
                            return;
                        }
                        if guard.send_to(&reply_to, prio, frame.clone()) {
                            logger.debug(
                                "rendezvous.recursive.response.sent",
                                format!("via=direct reply_to={}", veil_util::hex_short(&reply_to),),
                            );
                            return;
                        }
                        if let Some(hop) = cached_hop
                            && hop != local_node_id
                            && hop != sender_peer_id
                            && guard.send_to(&hop, prio, frame.clone())
                        {
                            logger.debug(
                                "rendezvous.recursive.response.sent",
                                format!(
                                    "via=cache hop={} reply_to={}",
                                    veil_util::hex_short(&hop),
                                    veil_util::hex_short(&reply_to),
                                ),
                            );
                            return;
                        }
                        logger.warn(
                            "rendezvous.recursive.response.no_route",
                            format!(
                                "reply_to={} — granted but cannot route response",
                                veil_util::hex_short(&reply_to),
                            ),
                        );
                        // Metrics: successful grant is considered through
                        // controller's own counters; routing-failure
                        // here is a partial-success — counted via
                        // existing send_to_failed_total through the
                        // session_tx_registry's drop path.
                        let _ = metrics; // counters incremented in-controller
                    });
                    return DispatchResult::NoResponse;
                }
                // target_key ≠ local — fall through to greedy-forwarding.
            }
            _ => {
                return DispatchResult::Violation(format!(
                    "unknown recursive query_type {}",
                    q.query_type
                ));
            }
        }

        // Not answered locally — check whether there is a route to forward.
        if q.ttl == 0 {
            trace_query("ttl_exhausted", 0, 0);
            self.logger.warn(
                "recursive.ttl_exhausted",
                format!("target={}", veil_util::hex_short(&q.target_key)),
            );
            return DispatchResult::NoResponse;
        }

        // Rate-limit recursive forwards per source peer. Every
        // forwarded query fans out to top-2 closest contacts, so without
        // this an attacker spinning new query_ids at line rate amplifies
        // their bandwidth ~2× per recursive hop (up to TTL=20 deep).
        // RouteRequest forwarding (line 478) already has the same gate.
        if !lock!(self.abuse.dht_quota).allow(*peer_id.as_bytes()) {
            trace_query("forward_quota", 0, 0);
            self.logger.warn(
                "recursive.forward.rate_limited",
                format!(
                    "peer={} target={}",
                    veil_util::hex_short(peer_id.as_bytes()),
                    veil_util::hex_short(&q.target_key)
                ),
            );
            // Audit batch 2026-05-24: emit Violation so persistent abuse
            // escalates through violation_tracker to a ban.
            return DispatchResult::Violation("RecursiveQuery DHT quota exceeded".to_string());
        }

        let closest = if self.serves_route_discovery() {
            self.dht.find_closest_nodes(&q.target_key, 2)
        } else {
            // Match RouteRequest: a leaf can deliver a directed query to a
            // known destination without starting a DHT search for strangers.
            let mut directed = Vec::new();
            if matches!(
                q.query_type,
                recursive_query_type::FIND_NODE | recursive_query_type::RENDEZVOUS_REQUEST
            ) && let Some(reg) = &self.session_tx_registry
            {
                let cached_hops = if q.ttl > 1 {
                    rlock!(self.route_cache).lookup_all(&q.target_key)
                } else {
                    Vec::new()
                };
                let registry = rlock!(reg);
                directed.extend(
                    std::iter::once(q.target_key)
                        .chain(cached_hops)
                        .find(|hop| {
                            hop != peer_id.as_bytes()
                                && *hop != self.local_node_id
                                && registry.get_sender(hop).is_some()
                        }),
                );
            }
            if directed.is_empty() {
                trace_query("no_directed_route", 0, 0);
                return DispatchResult::NoResponse;
            }
            directed
        };

        // j: demoted to DEBUG (pairs with recursive.query above).
        self.logger.debug(
            "recursive.forward",
            format!(
                "target={} next_hops={} ttl={}",
                veil_util::hex_short(&q.target_key),
                closest.len(),
                q.ttl - 1
            ),
        );
        // follow-up: remember the originator so the eventual
        // RecursiveResponse can be relayed back along this path. Without
        // this, responders in fragmented topologies have no way to reach
        // `reply_to` (no direct session, route_cache wiped after bans)
        // and the response is silently dropped at the responder.
        {
            use std::time::{Duration, Instant};
            const REVERSE_PATH_TTL: Duration = Duration::from_secs(30);
            const REVERSE_PATH_CAP: usize = 4096;
            // Per-peer sub-quota (audit cycle-8): one forwarding peer may hold
            // at most this many live reverse-path entries, so it cannot evict
            // every other peer's entries by spraying distinct query_ids. 1/16
            // of the global cap — generous for honest multi-query peers.
            const REVERSE_PATH_PER_PEER_CAP: usize = REVERSE_PATH_CAP / 16;
            let this_peer = *peer_id.as_bytes();
            let mut path = lock!(self.recursive_reverse_path);
            // Cheap O(n) eviction on insert — bounded by REVERSE_PATH_CAP.
            let now = Instant::now();
            path.retain(|_, (_, _, t)| now.duration_since(*t) < REVERSE_PATH_TTL);
            let this_peer_count = path.values().filter(|(_, p, _)| *p == this_peer).count();
            if path.len() < REVERSE_PATH_CAP && this_peer_count < REVERSE_PATH_PER_PEER_CAP {
                path.insert(q.query_id, (q.reply_to, this_peer, now));
            }
        }
        let forwarded = RecursiveQueryPayload {
            ttl: q.ttl - 1,
            ..q
        };
        let frame = encode_routing_frame(RoutingMsg::RecursiveQuery, &forwarded.encode());

        let mut admitted = 0;
        if let Some(reg) = &self.session_tx_registry {
            let guard = wlock!(reg);
            // Forward to top-2 closest (parallel routing).
            for next_hop in &closest {
                if next_hop == peer_id.as_bytes() {
                    continue;
                } // split-horizon
                if *next_hop == self.local_node_id {
                    continue;
                }
                admitted += usize::from(guard.send_to(
                    next_hop,
                    veil_proto::header::priority::INTERACTIVE,
                    frame.clone(),
                ));
            }
        }
        trace_query("forward", closest.len(), admitted);

        DispatchResult::NoResponse
    }

    fn handle_recursive_response(&self, body: &[u8], peer_id: NodeId) -> DispatchResult {
        let resp = match RecursiveResponsePayload::decode(body) {
            Ok(r) => r,
            Err(e) => return DispatchResult::Violation(format!("bad RecursiveResponse: {e}")),
        };

        // verify the responder's authenticator before trusting the
        // payload. A passive relay that observed the `query_id` mid-flight
        // cannot forge this signature without the claimed responder's long-term
        // key. Two checks: (a) `BLAKE3(responder_pubkey)` binds the key to a
        // node_id; (b) Ed25519 signature covers `query_id || payload`.
        let claimed_responder_id: [u8; 32] = *blake3::hash(&resp.responder_pubkey).as_bytes();
        {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let vk = match VerifyingKey::from_bytes(&resp.responder_pubkey) {
                Ok(vk) => vk,
                Err(_) => {
                    self.logger.warn(
                        "recursive.response.bad_pubkey",
                        "malformed responder_pubkey",
                    );
                    return DispatchResult::NoResponse;
                }
            };
            let sig = Signature::from_bytes(&resp.signature);
            if vk.verify(&resp.signable_bytes(), &sig).is_err() {
                self.logger.warn(
                    "recursive.response.bad_sig",
                    format!(
                        "invalid signature from claimed responder={}",
                        veil_util::hex_short(&claimed_responder_id)
                    ),
                );
                return DispatchResult::NoResponse;
            }
        }

        // Correlate with the pending query, parse the payload according to the
        // original query_type, then signal the initiator.
        let pending = {
            let mut table = lock!(self.pending_recursive);
            // A nearby DHT replica cannot speak for the endpoint owner.
            // Leave the challenge pending for the real target.
            if let Some(p) = table.get(&resp.query_id)
                && p.query_type == recursive_query_type::RENDEZVOUS_REQUEST
                && p.target_key != claimed_responder_id
            {
                return DispatchResult::NoResponse;
            }
            table.remove(&resp.query_id)
        };
        if let Some(p) = pending {
            // follow-up: a valid signature only proves the responder
            // owns their long-term key — it does not prove they are close to
            // `target_key`. Without a proximity check an attacker with a
            // single valid PoW identity, observing `query_id` mid-flight
            // could forge a reply claiming their own node_id as "closest" and
            // get inserted into the initiator's route_cache (MITM vector).
            //
            // Require the responder to either BE the target or share at least
            // `REQUIRED_RESPONDER_PREFIX_BITS` with it — that is, XOR-distance
            // top bits must be zero. Attackers must now grind a pubkey whose
            // BLAKE3 hash matches the target's prefix (2^PREFIX_BITS extra
            // work per forged identity). Legitimate close nodes naturally
            // satisfy this.
            //
            // bumped 8 → 16 bits. At 8 bits an attacker only
            // needs 2^8 = 256 attempts per forged response (cheap). At 16
            // bits = 65 536 attempts, on top of the per-identity PoW.
            // 16 bits is still very loose — legitimate K=20 closest peers
            // share many more high bits with target_key on average.
            //
            // replaced the cfg-gated `const 16 / 0` flip with
            // an adaptive lookup against `dispatcher.adaptive_params`
            // recomputed every reload tick from
            // `estimate_network_size(routing_table_size, active_sessions)`
            // → `AdaptiveParams::from_network_size`. Formula
            // `min(16, max(0, ceil(log2(N)) - 4))` floors at 0 for small
            // networks (so a 100-node testnet's random-key recursive
            // lookups don't get rejected as "responder too far") and
            // saturates at 16 for N ≥ 2^20 (preserves the production
            // anti-amplification floor that set). See
            // `cfg/adaptive.rs::min_responder_prefix_bits` for the full
            // derivation.
            //
            // The `test-low-difficulty` feature is no longer consulted
            // here — for tests the formula naturally floors at 0 because
            // sim networks are small (the `Default::default` value
            // computed from `from_network_size(100)` already gives 3
            // bits, and `RwLock::default` initializes the dispatcher
            // field to), and the actual production gate kicks in
            // only after enough reload ticks have updated the dispatcher
            // params from the live routing table.
            let required_prefix_bits = self
                .adaptive_params
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .min_responder_prefix_bits;
            if claimed_responder_id != p.target_key {
                let xor = veil_dht::routing::xor_distance(&claimed_responder_id, &p.target_key);
                let mut lz = 0u32;
                for b in xor.iter() {
                    if *b == 0 {
                        lz += 8;
                    } else {
                        lz += b.leading_zeros();
                        break;
                    }
                }
                let too_far = lz < required_prefix_bits;
                if too_far {
                    self.logger.warn(
                        "recursive.response.far_responder",
                        format!(
                            "responder={} is too far from target={} (shared_bits={})",
                            veil_util::hex_short(&claimed_responder_id),
                            veil_util::hex_short(&p.target_key),
                            lz,
                        ),
                    );
                    // Re-insert the pending entry so a legitimate late
                    // response can still fulfil it — but only if the map
                    // is below `MAX_PENDING_RECURSIVE`. Without this cap
                    // an attacker who observes `query_id`s mid-flight can
                    // race forged-too-far responses against legitimate
                    // queries: every (remove + reinsert) pair lets one
                    // concurrent legitimate insert slip past the cap
                    // check at `runtime/mod.rs:try_recursive_get`, so the
                    // map can drift past the cap by N where N is the
                    // attacker's concurrent-response rate. Drop the
                    // re-insert when full; the originating future will
                    // time out and either retry or surface the failure.
                    use veil_proto::budget::MAX_PENDING_RECURSIVE;
                    let mut m = lock!(self.pending_recursive);
                    if p.tx.is_closed() {
                        return DispatchResult::NoResponse;
                    }
                    if m.len() < MAX_PENDING_RECURSIVE {
                        m.insert(resp.query_id, p);
                    } else {
                        self.logger.warn(
                            "recursive.response.reinsert_dropped",
                            format!("pending_recursive at cap {MAX_PENDING_RECURSIVE} — dropping re-insert for query_id"),
                        );
                    }
                    return DispatchResult::NoResponse;
                }
            }
            match p.query_type {
                recursive_query_type::FIND_NODE => {
                    // payload = concatenated 32-byte node_ids, closest to target_key.
                    // Insert each candidate as a next-hop for `target_key`.  The
                    // dedicated hop_count is unknown (recursive queries do not
                    // report per-candidate distance on the wire); we use 2 as a
                    // conservative default so direct RouteAnnounce(1-hop)
                    // learnings still outrank these inserts.
                    //
                    // SECURITY: gate the bulk insert through `dht_contact_quota`
                    // so a single attacker cannot inject up to 32 sybil hops
                    // per response (MAX_NODES_PER_RESPONSE), churning the
                    // 1024-slot route_cache in seconds.  Direct RouteResponse
                    // (line 661) already uses the same quota — symmetry.
                    if !lock!(self.abuse.dht_contact_quota).allow(*peer_id.as_bytes()) {
                        return DispatchResult::NoResponse;
                    }
                    const RECURSIVE_LEARNED_SCORE: u32 = 50_000;
                    const RECURSIVE_LEARNED_HOPS: u8 = 2;
                    let mut cache = wlock!(self.route_cache);
                    for chunk in resp.payload.chunks_exact(32) {
                        let mut hop = [0u8; 32];
                        hop.copy_from_slice(chunk);
                        if hop == [0u8; 32] {
                            continue;
                        }
                        cache.insert(
                            p.target_key,
                            hop,
                            RECURSIVE_LEARNED_SCORE,
                            RECURSIVE_LEARNED_HOPS,
                        );
                    }
                }
                recursive_query_type::FIND_VALUE
                    if !resp.payload.is_empty()
                        // SECURITY: the responder's `claimed_responder_id` is
                        // signature-verified above, but that only proves the
                        // *responder* signed `query_id || payload` — it does NOT
                        // bind the payload to `p.target_key`.  An attacker that
                        // observes a `query_id` can race the legitimate holder
                        // with a forged payload and poison our local DHT cache under
                        // an attacker-chosen key.  Apply the same magic-prefix
                        // authenticator gate that direct STORE uses so only
                        // self-authenticating record types are mirror-cached…
                        // …AND (audit cycle-6 A8) verify the record's CANONICAL
                        // DHT key equals `target_key` for derivable record types
                        // (AppEndpoint / Attachment / SignedBundle), closing the
                        // bind-to-target_key gap above: a valid record of the
                        // responder's OWN can no longer be cached under a victim's
                        // key. (Structurally-decoded nc/id/ir/mc keep prior
                        // behaviour; they are re-verified on the resolver path.)
                        // Both gates in one call so the key binding reuses the
                        // signature the authenticator gate just checked.
                        && self.mirror_cache_admissible(&resp.payload, &p.target_key)
                        // …AND for nickname records ("NK") apply the
                        // replace-on-heavier rule so a lighter (but valid)
                        // record in a response can never clobber a heavier
                        // incumbent in the local cache.
                        && self.nickname_mirror_ok(&p.target_key, &resp.payload)
                        // …AND apply the per-replica rendezvous sample rule for
                        // multi-writer public-Space discovery records.
                        && self.space_discovery_mirror_ok(&p.target_key, &resp.payload) =>
                {
                    // payload = raw value bytes; mirror into the local DHT so
                    // subsequent lookups resolve without another round-trip.
                    self.mirror_discovery_value(p.target_key, resp.payload.clone());
                }
                recursive_query_type::STORE => {
                    // payload = `[1]` on success; nothing to cache — just signal.
                }
                _ => {}
            }
            let _ = p.tx.send(resp.payload);
            // Originator processed — no need to relay back.
            self.route_updated.notify_waiters();
            return DispatchResult::NoResponse;
        }

        // follow-up: this node is an INTERMEDIATE forwarder
        // not the originator. Look up the reverse path recorded when we
        // forwarded the matching RecursiveQuery, and relay the response
        // toward `reply_to`. Three fallbacks: direct session, route_cache
        // hop, DHT k-closest greedy. Without this, responses generated
        // by deep peers in fragmented topologies never reach the originator.
        let reply_to_opt = lock!(self.recursive_reverse_path)
            .remove(&resp.query_id)
            .map(|(r, _, _)| r);
        if let Some(reply_to) = reply_to_opt {
            let frame = encode_routing_frame(RoutingMsg::RecursiveResponse, &resp.encode());
            if let Some(ref reg_arc) = self.session_tx_registry {
                // take `route_cache` BEFORE
                // `session_tx_registry` so the canonical lock order is
                // `route_cache → session_tx_registry`. The legacy
                // pattern took `reg_arc` then `route_cache` while
                // other dispatcher paths take `route_cache` then
                // `reg_arc` — opposing orders → potential deadlock.
                // Snapshot the cache lookup as a plain `Option<[u8;32]>`
                // so the read-guard drops before we take the registry
                // lock.
                let cached_hop = rlock!(self.route_cache).lookup(&reply_to);
                let guard = wlock!(reg_arc);
                let prio = veil_proto::header::priority::INTERACTIVE;
                // 1. Direct session to originator.
                if guard.send_to(&reply_to, prio, frame.clone()) {
                    // j: demoted to DEBUG (high-frequency under fallback).
                    self.logger.debug(
                        "recursive.response.relayed",
                        format!(
                            "via=direct reply_to={} responder={}",
                            veil_util::hex_short(&reply_to),
                            veil_util::hex_short(&claimed_responder_id)
                        ),
                    );
                    self.route_updated.notify_waiters();
                    return DispatchResult::NoResponse;
                }
                // 2. Route-cache next-hop (avoid sending back to the
                // immediate sender of the response — that's the way it
                // came from, sending back is a guaranteed loop).
                if let Some(hop) = cached_hop
                    && hop != self.local_node_id
                    && &hop != peer_id.as_bytes()
                    && guard.send_to(&hop, prio, frame.clone())
                {
                    // j: demoted to DEBUG (high-frequency under fallback).
                    self.logger.debug(
                        "recursive.response.relayed",
                        format!(
                            "via=cache hop={} reply_to={}",
                            veil_util::hex_short(&hop),
                            veil_util::hex_short(&reply_to)
                        ),
                    );
                    self.route_updated.notify_waiters();
                    return DispatchResult::NoResponse;
                }
                // 3. DHT k-closest greedy — exclude self AND peer_id
                // (split-horizon). Without the split-horizon, two
                // adjacent forwarders bounce the response between each
                // other when both consider the other "closest by XOR"
                // to the originator.
                let closest = self.dht.find_closest_nodes(&reply_to, 4);
                for next_hop in closest {
                    if next_hop == self.local_node_id {
                        continue;
                    }
                    if &next_hop == peer_id.as_bytes() {
                        continue;
                    }
                    if guard.send_to(&next_hop, prio, frame.clone()) {
                        // j: demoted to DEBUG.
                        self.logger.debug(
                            "recursive.response.relayed",
                            format!(
                                "via=dht hop={} reply_to={}",
                                veil_util::hex_short(&next_hop),
                                veil_util::hex_short(&reply_to)
                            ),
                        );
                        self.route_updated.notify_waiters();
                        return DispatchResult::NoResponse;
                    }
                }
                self.logger.warn(
                    "recursive.response.relay_dropped",
                    format!(
                        "no path back to reply_to={} — response from responder={} dropped",
                        veil_util::hex_short(&reply_to),
                        veil_util::hex_short(&claimed_responder_id),
                    ),
                );
            }
        } else {
            // Response arrived but neither for us nor a query we forwarded.
            // Could be: query_id reverse_path expired (>30s old), or
            // duplicate response after timeout, or cross-talk.
            // j: demoted to DEBUG. Orphan responses fire under
            // route-cache TTL expiry; high-volume under chaos-ban churn.
            self.logger.debug(
                "recursive.response.orphan",
                format!(
                    "query_id={} responder={} — no pending nor reverse_path",
                    veil_util::bytes_to_hex(&resp.query_id),
                    veil_util::hex_short(&claimed_responder_id),
                ),
            );
        }

        // Also notify route_updated for any IPC waiters that are polling on
        // the Notify instead of holding a oneshot.
        self.route_updated.notify_waiters();

        DispatchResult::NoResponse
    }
}

// ── SigResult ────────────────────────────────────────────────────────────────

/// Result [`FrameDispatcher::check_routing_sig`].
///
/// Using a 3-state result instead of `bool` lets callers distinguish "the key is
/// not yet cached" from "the signature is cryptographically wrong", which require
/// different responses: an unknown key on a gossip path is a soft miss (forward
/// but skip cache insertion), while a bad signature on a known key is a hard
/// protocol violation that should increment the peer's violation score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigResult {
    /// Signature is cryptographically valid.
    Valid,
    /// Key was found but the signature did not verify.
    Invalid,
    /// The peer's public key is not in the local cache.
    UnknownKey,
}

#[cfg(test)]
mod gossip_forward_throttle_tests {
    //! What the forward throttle must let through, and what it must stop.
    //!
    //! Measured on a live testnet before it existed: hop-1 announcements
    //! refreshed each downstream entry 1.3 times per route-cache TTL, which is
    //! exactly what keeping it alive needs; forwarded hop-2 announcements
    //! refreshed theirs 6.0 times and were 85% of all routing traffic.
    //! Forwarding rewrites `via` to this node, so everything relayed about one
    //! origin lands in ONE downstream cache slot — relaying it six times
    //! refreshes that one slot six times.

    use crate::{NodeRole, make_test_dispatcher};

    const ORIGIN: [u8; 32] = [0x42; 32];
    const OTHER: [u8; 32] = [0x43; 32];
    const NEXT_HOP: [u8; 32] = [0x44; 32];

    /// The first relay of an origin always goes out.
    #[test]
    fn news_about_an_unseen_origin_is_relayed() {
        let d = make_test_dispatcher(NodeRole::Core);
        assert!(
            d.forward_is_worth_it(ORIGIN, NEXT_HOP, 1),
            "an origin we have never relayed is news"
        );
    }

    /// The second relay of the same origin at the same distance is repetition.
    ///
    /// Break-check: delete the window check in `forward_is_worth_it` and this
    /// goes green on the second call.
    #[test]
    fn relaying_the_same_origin_again_inside_the_window_is_suppressed() {
        let d = make_test_dispatcher(NodeRole::Core);
        assert!(d.forward_is_worth_it(ORIGIN, NEXT_HOP, 1));
        assert!(
            !d.forward_is_worth_it(ORIGIN, NEXT_HOP, 1),
            "the downstream entry we just refreshed does not need refreshing again"
        );
        assert!(
            !d.forward_is_worth_it(ORIGIN, NEXT_HOP, 2),
            "a LONGER path is not news either"
        );
    }

    /// A shorter path is news, and must not wait out the window.
    ///
    /// Holding an improvement back leaves every downstream peer scoring a
    /// worse route until the window ends. Break-check: drop the
    /// `hop_count >= relayed_hops` clause and this fails.
    #[test]
    fn a_shorter_path_is_relayed_immediately() {
        let d = make_test_dispatcher(NodeRole::Core);
        assert!(d.forward_is_worth_it(ORIGIN, NEXT_HOP, 3));
        assert!(
            d.forward_is_worth_it(ORIGIN, NEXT_HOP, 2),
            "a shorter path to the same origin is news, not repetition"
        );
        assert!(
            d.forward_is_worth_it(ORIGIN, NEXT_HOP, 1),
            "and so is a shorter one again"
        );
    }

    /// The throttle is per origin: one origin's traffic must not silence
    /// another's. Keying it any wider would suppress real news.
    #[test]
    fn the_throttle_does_not_leak_between_origins() {
        let d = make_test_dispatcher(NodeRole::Core);
        assert!(d.forward_is_worth_it(ORIGIN, NEXT_HOP, 1));
        assert!(
            d.forward_is_worth_it(OTHER, NEXT_HOP, 1),
            "a different origin has its own downstream entry"
        );
    }
}

#[cfg(test)]
mod route_snapshot_tests {
    use super::*;
    use crate::{NodeRole, make_test_dispatcher};
    use ed25519_dalek::SigningKey;
    use veil_proto::{codec::decode_header, family::FrameFamily, header::HEADER_SIZE};

    #[test]
    fn new_session_only_receives_routes_through_other_live_peers() {
        let mut dispatcher = make_test_dispatcher(NodeRole::Leaf);
        Arc::get_mut(&mut dispatcher.crypto)
            .unwrap()
            .local_signing_key = Some(Arc::new(SigningKey::from_bytes(&[0x57; 32])));
        let recipient = [0x58; 32];
        let alternate = [0x59; 32];
        let closed = [0x5a; 32];
        let only_through_recipient = [0x5b; 32];
        let has_alternate = [0x5c; 32];
        let only_through_closed = [0x5d; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut received = registry.register(recipient);
        let _alternate_queue = registry.register(alternate);
        drop(registry.register(closed));
        dispatcher.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        {
            let mut cache = wlock!(dispatcher.route_cache);
            cache.insert(only_through_recipient, recipient, 100, 2);
            cache.insert(has_alternate, recipient, 100, 2);
            cache.insert(has_alternate, closed, 200, 3);
            cache.insert(has_alternate, alternate, 300, 4);
            cache.insert(only_through_closed, closed, 100, 1);
        }

        let mut snapshot = |dispatcher: &FrameDispatcher| {
            dispatcher.on_session_opened(recipient, None, None, &[]);
            let mut announced = Vec::new();
            while let Ok((_, frame)) = received.try_recv() {
                let header = decode_header(&frame[..HEADER_SIZE]).unwrap();
                if header.family == FrameFamily::Routing as u8
                    && header.msg_type == RoutingMsg::RouteAnnounce as u16
                {
                    let route = RouteAnnouncePayload::decode(&frame[HEADER_SIZE..]).unwrap();
                    announced.push((route.origin_node_id, route.hop_count));
                }
            }
            announced.sort_unstable();
            announced
        };
        assert_eq!(snapshot(&dispatcher), [(alternate, 1), (has_alternate, 5)]);
        dispatcher.dht_service = false;
        assert!(snapshot(&dispatcher).is_empty());
        assert_eq!(
            rlock!(dispatcher.route_cache).lookup(&has_alternate),
            Some(recipient)
        );
    }

    #[test]
    fn non_serving_leaf_updates_only_peers_using_a_neighbor_route() {
        let mut leaf = make_test_dispatcher(NodeRole::Leaf);
        leaf.dht_service = false;
        Arc::get_mut(&mut leaf.crypto).unwrap().local_signing_key =
            Some(Arc::new(SigningKey::from_bytes(&[0x57; 32])));
        let requester = [0x61; 32];
        let other = [0x62; 32];
        let target = [0x63; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut requested_frames = registry.register(requester);
        let mut unrelated_frames = registry.register(other);
        let mut target_frames = registry.register(target);
        registry.note_route_request(&requester, target, true);
        leaf.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));

        leaf.on_session_opened(target, None, None, &[]);
        leaf.refresh_all_routes();
        leaf.on_session_closed(target.into(), true);

        let (mut announcements, mut withdrawals) = (0, 0);
        while let Ok((_, frame)) = requested_frames.try_recv() {
            let header = decode_header(&frame[..HEADER_SIZE]).unwrap();
            if header.family != FrameFamily::Routing as u8 {
                continue;
            }
            match RoutingMsg::try_from(header.msg_type).unwrap() {
                RoutingMsg::RouteAnnounce => {
                    let announce = RouteAnnouncePayload::decode(&frame[HEADER_SIZE..]).unwrap();
                    assert_eq!(announce.origin_node_id, target);
                    announcements += 1;
                }
                RoutingMsg::RouteWithdraw => {
                    let withdraw = RouteWithdrawPayload::decode(&frame[HEADER_SIZE..]).unwrap();
                    assert_eq!(withdraw.origin_node_id, target);
                    withdrawals += 1;
                }
                unexpected => panic!("unexpected route frame: {unexpected:?}"),
            }
        }
        assert_eq!((announcements, withdrawals), (2, 1));
        for frames in [&mut unrelated_frames, &mut target_frames] {
            while let Ok((_, frame)) = frames.try_recv() {
                assert_ne!(
                    decode_header(&frame[..HEADER_SIZE]).unwrap().family,
                    FrameFamily::Routing as u8,
                );
            }
        }
    }

    #[test]
    fn non_serving_leaf_routes_known_destinations_without_flooding() {
        let mut leaf = make_test_dispatcher(NodeRole::Leaf);
        leaf.dht_service = false;
        leaf.pow_difficulty = 0;
        let ingress = [0x61; 32];
        let direct = [0x62; 32];
        let next_hop = [0x63; 32];
        let unrelated = [0x64; 32];
        let cached = [0x65; 32];
        let unknown = [0x66; 32];
        let loops_to_ingress = [0x67; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut ingress_frames = registry.register(ingress);
        let mut direct_frames = registry.register(direct);
        let mut next_hop_frames = registry.register(next_hop);
        let mut unrelated_frames = registry.register(unrelated);
        leaf.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        wlock!(leaf.route_cache).insert(cached, next_hop, 100, 2);
        wlock!(leaf.route_cache).insert(loops_to_ingress, ingress, 100, 2);
        let header = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let dispatch = |leaf: &FrameDispatcher, target, request_id, ttl| {
            let request = RouteRequestPayload {
                target_node_id: target,
                requester_node_id: ingress,
                request_id,
                ttl,
                signature: [0u8; 64],
            };
            leaf.dispatch_routing(&header, &request.encode(), ingress.into())
        };

        assert!(matches!(
            dispatch(&leaf, leaf.local_node_id, 1, 7),
            DispatchResult::Response(_)
        ));
        for (target, id, ttl) in [
            (direct, 2, 7),
            (cached, 3, 7),
            (cached, 4, 1),
            (unknown, 5, 7),
            (loops_to_ingress, 6, 7),
        ] {
            assert!(matches!(
                dispatch(&leaf, target, id, ttl),
                DispatchResult::NoResponse
            ));
        }
        for (frames, target, request_id) in [
            (&mut direct_frames, direct, 2),
            (&mut next_hop_frames, cached, 3),
        ] {
            let (_, frame) = frames
                .try_recv()
                .expect("known target must remain reachable");
            let forwarded = RouteRequestPayload::decode(&frame[HEADER_SIZE..]).unwrap();
            assert_eq!(
                (
                    forwarded.target_node_id,
                    forwarded.request_id,
                    forwarded.ttl
                ),
                (target, request_id, 6)
            );
            assert!(frames.try_recv().is_err());
        }
        assert!(ingress_frames.try_recv().is_err());
        assert!(unrelated_frames.try_recv().is_err());

        leaf.dht_service = true;
        assert!(matches!(
            dispatch(&leaf, unknown, 7, 7),
            DispatchResult::NoResponse
        ));
        assert!(unrelated_frames.try_recv().is_ok());
    }

    #[test]
    fn non_serving_leaf_only_forwards_recursive_queries_along_known_routes() {
        let mut leaf = make_test_dispatcher(NodeRole::Leaf);
        leaf.dht_service = false;
        let ingress = [0x61; 32];
        let direct = [0x62; 32];
        let next_hop = [0x63; 32];
        let unrelated = [0x64; 32];
        let cached = [0x65; 32];
        let unknown = [0x66; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut ingress_frames = registry.register(ingress);
        let mut direct_frames = registry.register(direct);
        let mut next_hop_frames = registry.register(next_hop);
        let mut unrelated_frames = registry.register(unrelated);
        leaf.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        wlock!(leaf.route_cache).insert(cached, next_hop, 100, 2);
        leaf.dht
            .add_contact_trusted(veil_dht::routing::Contact::new(
                unrelated,
                "tcp://192.0.2.1:18443",
            ));

        let dispatch = |leaf: &FrameDispatcher, target, id, ttl| {
            let query = RecursiveQueryPayload {
                query_id: [id; 16],
                target_key: target,
                reply_to: ingress,
                ttl,
                query_type: recursive_query_type::FIND_NODE,
                reply_port: 0,
                payload: Vec::new(),
            };
            assert!(matches!(
                leaf.handle_recursive_query(&query.encode(), ingress.into()),
                DispatchResult::NoResponse
            ));
        };
        dispatch(&leaf, direct, 1, 1);
        dispatch(&leaf, cached, 2, 7);
        dispatch(&leaf, cached, 3, 1);
        dispatch(&leaf, unknown, 4, 7);
        for (frames, target, id, ttl) in [
            (&mut direct_frames, direct, 1, 0),
            (&mut next_hop_frames, cached, 2, 6),
        ] {
            let (_, frame) = frames.try_recv().expect("forward along a known route");
            let query = RecursiveQueryPayload::decode(&frame[HEADER_SIZE..]).unwrap();
            assert_eq!(
                (query.target_key, query.query_id, query.ttl),
                (target, [id; 16], ttl)
            );
            assert!(frames.try_recv().is_err());
        }
        assert!(ingress_frames.try_recv().is_err());
        assert!(unrelated_frames.try_recv().is_err());

        leaf.dht_service = true;
        dispatch(&leaf, unknown, 5, 7);
        let (_, frame) = unrelated_frames.try_recv().expect("opted-in DHT forward");
        assert_eq!(
            RecursiveQueryPayload::decode(&frame[HEADER_SIZE..])
                .unwrap()
                .target_key,
            unknown,
        );
    }

    #[test]
    fn mobile_session_can_exchange_directed_routes_without_bulk_gossip() {
        let mut core = make_test_dispatcher(NodeRole::Core);
        core.pow_difficulty = 0;
        Arc::get_mut(&mut core.crypto).unwrap().local_signing_key =
            Some(Arc::new(SigningKey::from_bytes(&[0x60; 32])));
        let mobile = [0x61; 32];
        let legacy = [0x62; 32];
        let other = [0x63; 32];
        let mobile_owner = [0x64; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut mobile_frames = registry.register_owned(mobile, mobile_owner);
        let mut legacy_frames = registry.register(legacy);
        let other_frames = registry.register(other);
        assert!(registry.set_route_gossip_owned(&mobile, &mobile_owner, true, false));
        core.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        wlock!(core.route_cache).insert([0x65; 32], legacy, 100, 2);

        core.on_session_opened(mobile, None, None, &[]);
        core.on_session_opened(legacy, None, None, &[]);
        core.refresh_all_routes();
        core.dht
            .add_contact_trusted(veil_dht::routing::Contact::new(
                [0x65; 32],
                "tcp://192.0.2.1:18443",
            ));
        drop(other_frames);
        core.on_session_closed(other.into(), false);

        let drain_routes = |queue: &mut veil_session::FrameOutbox| {
            let mut frames = Vec::new();
            while let Ok((_, frame)) = queue.try_recv() {
                let header = decode_header(&frame[..HEADER_SIZE]).unwrap();
                if header.family == FrameFamily::Routing as u8 {
                    frames.push(RoutingMsg::try_from(header.msg_type).unwrap());
                }
            }
            frames
        };
        assert!(mobile_frames.try_recv().is_err());
        let ordinary = drain_routes(&mut legacy_frames);
        assert!(ordinary.contains(&RoutingMsg::RouteAnnounce));
        assert!(ordinary.contains(&RoutingMsg::RouteWithdraw));

        let header = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let unrelated = RouteRequestPayload {
            requester_node_id: legacy,
            target_node_id: [0x69; 32],
            request_id: 3,
            ttl: 7,
            signature: [0u8; 64],
        };
        assert!(matches!(
            core.dispatch_routing(&header, &unrelated.encode(), legacy.into()),
            DispatchResult::NoResponse
        ));
        assert!(mobile_frames.try_recv().is_err());
        wlock!(core.route_cache).insert(unrelated.target_node_id, mobile, 100, 2);
        let via_mobile = RouteRequestPayload {
            request_id: 4,
            ..unrelated
        };
        assert!(matches!(
            core.dispatch_routing(&header, &via_mobile.encode(), legacy.into()),
            DispatchResult::NoResponse
        ));
        assert_eq!(drain_routes(&mut mobile_frames), [RoutingMsg::RouteRequest]);

        let request = RouteRequestPayload {
            requester_node_id: legacy,
            target_node_id: mobile,
            request_id: 1,
            ttl: 7,
            signature: [0u8; 64],
        };
        assert!(matches!(
            core.dispatch_routing(&header, &request.encode(), legacy.into()),
            DispatchResult::NoResponse
        ));
        assert_eq!(drain_routes(&mut mobile_frames), [RoutingMsg::RouteRequest]);

        let own_request = RouteRequestPayload {
            requester_node_id: mobile,
            target_node_id: core.local_node_id,
            request_id: 2,
            ..request
        };
        let DispatchResult::Response(reply) =
            core.dispatch_routing(&header, &own_request.encode(), mobile.into())
        else {
            panic!("client route request must still receive a response");
        };
        let response = RouteResponsePayload::decode(&reply[HEADER_SIZE..]).unwrap();
        assert_eq!(response.requester_node_id, mobile);
        assert_eq!(response.target_node_id, core.local_node_id);

        core.reannounce_self(core.local_node_id.into());
        core.withdraw_self(core.local_node_id.into());
        assert_eq!(
            drain_routes(&mut mobile_frames),
            [RoutingMsg::RouteAnnounce, RoutingMsg::RouteWithdraw]
        );
        core.gossip_peer_sample_to_all(PEER_GOSSIP_SAMPLE);
        let (_, sample) = mobile_frames
            .try_recv()
            .expect("periodic sample still arrives");
        let header = decode_header(&sample[..HEADER_SIZE]).unwrap();
        assert_eq!(header.family, FrameFamily::Control as u8);
        assert_eq!(
            header.msg_type,
            veil_proto::family::ControlMsg::NeighborOffer as u16
        );
    }

    #[test]
    fn two_mobile_peers_can_find_each_other_through_a_core_without_gossip() {
        let mut core = make_test_dispatcher(NodeRole::Core);
        let core_key = Arc::new(SigningKey::from_bytes(&[0x68; 32]));
        let core_public = core_key.verifying_key().to_bytes();
        core.local_node_id = *blake3::hash(&core_public).as_bytes();
        Arc::get_mut(&mut core.crypto).unwrap().local_signing_key = Some(core_key);
        let mut caller = make_test_dispatcher(NodeRole::Leaf);
        caller.local_node_id = [0x66; 32];
        lock!(caller.crypto.peer_pubkeys).insert_lru(
            core.local_node_id,
            (0, core_public.to_vec()),
            64,
        );
        let mut callee = make_test_dispatcher(NodeRole::Leaf);
        let callee_key = Arc::new(SigningKey::from_bytes(&[0x67; 32]));
        callee.local_node_id = *blake3::hash(callee_key.verifying_key().as_bytes()).as_bytes();
        callee.pow_difficulty = 0;
        Arc::get_mut(&mut callee.crypto).unwrap().local_signing_key = Some(callee_key);

        let mut registry = veil_session::SessionTxRegistry::new();
        let mut caller_frames = registry.register_owned(caller.local_node_id, [1; 32]);
        let mut callee_frames = registry.register_owned(callee.local_node_id, [2; 32]);
        assert!(registry.set_route_gossip_owned(&caller.local_node_id, &[1; 32], true, false));
        assert!(registry.set_route_gossip_owned(&callee.local_node_id, &[2; 32], true, false));
        core.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        core.on_session_opened(caller.local_node_id, None, None, &[]);
        core.on_session_opened(callee.local_node_id, None, None, &[]);
        assert!(caller_frames.try_recv().is_err());
        assert!(callee_frames.try_recv().is_err());
        assert_eq!(
            rlock!(caller.route_cache).lookup(&callee.local_node_id),
            None
        );

        let request = RouteRequestPayload {
            requester_node_id: caller.local_node_id,
            target_node_id: callee.local_node_id,
            request_id: 1,
            ttl: 1,
            signature: [0; 64],
        };
        let header = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        assert!(matches!(
            core.dispatch_routing(&header, &request.encode(), caller.local_node_id.into()),
            DispatchResult::NoResponse
        ));
        let (_, request) = callee_frames
            .try_recv()
            .expect("callee receives route request");
        let DispatchResult::Response(response) = callee.dispatch_routing(
            &decode_header(&request[..HEADER_SIZE]).unwrap(),
            &request[HEADER_SIZE..],
            core.local_node_id.into(),
        ) else {
            panic!("callee must provide its signed route");
        };
        assert!(matches!(
            core.dispatch_routing(
                &decode_header(&response[..HEADER_SIZE]).unwrap(),
                &response[HEADER_SIZE..],
                callee.local_node_id.into(),
            ),
            DispatchResult::NoResponse
        ));
        let (_, response) = caller_frames
            .try_recv()
            .expect("core forwards response to caller");
        assert!(matches!(
            caller.dispatch_routing(
                &decode_header(&response[..HEADER_SIZE]).unwrap(),
                &response[HEADER_SIZE..],
                core.local_node_id.into(),
            ),
            DispatchResult::NoResponse
        ));
        assert_eq!(
            rlock!(caller.route_cache).lookup(&callee.local_node_id),
            Some(core.local_node_id)
        );

        drop(callee_frames);
        core.on_session_closed(callee.local_node_id.into(), true);
        let (_, withdrawal) = caller_frames
            .try_recv()
            .expect("caller gets route withdrawal");
        let withdrawal_header = decode_header(&withdrawal[..HEADER_SIZE]).unwrap();
        assert_eq!(withdrawal_header.msg_type, RoutingMsg::RouteWithdraw as u16);
        assert!(matches!(
            caller.dispatch_routing(
                &withdrawal_header,
                &withdrawal[HEADER_SIZE..],
                core.local_node_id.into(),
            ),
            DispatchResult::NoResponse
        ));
        assert_eq!(
            rlock!(caller.route_cache).lookup(&callee.local_node_id),
            None
        );
    }
}

#[cfg(test)]
mod route_withdrawal_tests {
    use super::*;
    use crate::{NodeRole, make_test_dispatcher};
    use ed25519_dalek::SigningKey;

    #[test]
    fn leaf_withdraws_indirect_routes_only_from_interested_peers() {
        let mut leaf = make_test_dispatcher(NodeRole::Leaf);
        leaf.dht_service = false;
        Arc::get_mut(&mut leaf.crypto).unwrap().local_signing_key =
            Some(Arc::new(SigningKey::from_bytes(&[0x56; 32])));
        let signer = SigningKey::from_bytes(&[0x57; 32]);
        let public = signer.verifying_key().to_bytes();
        let neighbor = *blake3::hash(&public).as_bytes();
        lock!(leaf.crypto.peer_pubkeys).insert_lru(neighbor, (0, public.to_vec()), 64);
        let destination = [0x58; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let _neighbor_frames = registry.register(neighbor);
        let mut other_frames = registry.register([0x59; 32]);
        let requester = [0x60; 32];
        let mut requester_frames = registry.register(requester);
        let registry = Arc::new(std::sync::RwLock::new(registry));
        leaf.session_tx_registry = Some(Arc::clone(&registry));

        for (origin, hop_count) in [(destination, 1), (neighbor, 0)] {
            if origin == neighbor {
                rlock!(registry).note_route_request(&requester, origin, true);
            }
            let mut announce = RouteAnnouncePayload {
                origin_node_id: origin,
                via_node_id: neighbor,
                hop_count,
                ttl: 7,
                sequence: 1,
                timestamp: veil_util::unix_secs_now_u32(),
                signature: [0; 64],
            };
            announce.signature = signer.sign(&announce.signable_bytes()).to_bytes();
            assert!(matches!(
                leaf.handle_route_announce(&announce.encode(), neighbor.into()),
                DispatchResult::NoResponse
            ));
            assert_eq!(rlock!(leaf.route_cache).lookup(&origin), Some(neighbor));
            assert!(other_frames.try_recv().is_err());
            assert_eq!(requester_frames.try_recv().is_ok(), origin == neighbor);

            if origin == destination {
                // This peer accepts a full feed, but only received this route
                // by way of a directed response.
                assert!(rlock!(registry).send_route_response_to(
                    &requester,
                    destination,
                    encode_routing_frame(RoutingMsg::RouteResponse, &[]),
                    true,
                ));
                assert!(requester_frames.try_recv().is_ok());
            }

            let mut withdraw = RouteWithdrawPayload {
                origin_node_id: origin,
                via_node_id: neighbor,
                sequence: 2,
                signature: [0; 64],
                hop_count,
            };
            withdraw.signature = signer.sign(&withdraw.signable_bytes()).to_bytes();
            assert!(matches!(
                leaf.handle_route_withdraw(&withdraw.encode(), neighbor.into()),
                DispatchResult::NoResponse
            ));
            assert_eq!(rlock!(leaf.route_cache).lookup(&origin), None);
            assert!(other_frames.try_recv().is_err());
            let (_, frame) = requester_frames.try_recv().expect("known route withdrawn");
            assert_eq!(
                RouteWithdrawPayload::decode(&frame[veil_proto::header::HEADER_SIZE..])
                    .unwrap()
                    .origin_node_id,
                origin,
            );
        }
    }

    #[test]
    fn a_withdrawal_only_propagates_when_it_changes_a_route() {
        let mut dispatcher = make_test_dispatcher(NodeRole::Leaf);
        Arc::get_mut(&mut dispatcher.crypto)
            .unwrap()
            .local_signing_key = Some(Arc::new(SigningKey::from_bytes(&[0x50; 32])));
        let sender = SigningKey::from_bytes(&[0x51; 32]);
        let sender_key = sender.verifying_key().to_bytes();
        let via = *blake3::hash(&sender_key).as_bytes();
        lock!(dispatcher.crypto.peer_pubkeys).insert_lru(via, (0, sender_key.to_vec()), 64);

        let origin = [0x52; 32];
        let observer = [0x53; 32];
        let alternate = [0x54; 32];
        let mut registry = veil_session::SessionTxRegistry::new();
        let mut observer_frames = registry.register(observer);
        let origin_frames = registry.register(origin);
        let _via_frames = registry.register(via);
        dispatcher.session_tx_registry = Some(Arc::new(std::sync::RwLock::new(registry)));
        let withdraw = |origin, sequence| {
            let mut payload = RouteWithdrawPayload {
                origin_node_id: origin,
                via_node_id: via,
                sequence,
                signature: [0u8; 64],
                hop_count: 1,
            };
            payload.signature = sender.sign(&payload.signable_bytes()).to_bytes();
            assert!(matches!(
                dispatcher.handle_route_withdraw(&payload.encode(), NodeId::from(via)),
                DispatchResult::NoResponse
            ));
        };

        wlock!(dispatcher.route_cache).insert(origin, via, 100, 1);
        wlock!(dispatcher.route_cache).insert(origin, alternate, 200, 2);
        withdraw(origin, 1);
        assert!(observer_frames.try_recv().is_err());
        assert_eq!(
            rlock!(dispatcher.route_cache).lookup_all(&origin),
            vec![alternate]
        );
        drop(origin_frames);
        wlock!(dispatcher.route_cache).insert(origin, via, 100, 1);
        withdraw(origin, 2);
        assert!(observer_frames.try_recv().is_ok());
        withdraw(origin, 3);
        assert!(observer_frames.try_recv().is_err());

        // The downstream cache may still have our announcement after our
        // own entry was evicted. Its withdrawal is also sent exactly once.
        let evicted = [0x55; 32];
        assert!(dispatcher.forward_is_worth_it(evicted, via, 2));
        withdraw(evicted, 4);
        assert!(observer_frames.try_recv().is_ok());
        withdraw(evicted, 5);
        assert!(observer_frames.try_recv().is_err());
        assert!(dispatcher.forward_is_worth_it(evicted, alternate, 2));

        // A directly connected peer can withdraw itself when overloaded.
        wlock!(dispatcher.route_cache).insert(via, via, 100, 0);
        withdraw(via, 6);
        assert!(observer_frames.try_recv().is_ok());
    }
}

#[cfg(test)]
mod push_owned_tests {
    //! direct unit tests [`FrameDispatcher::push_owned_dht_records`].
    //!
    //! Avoiding the sim network here because `net.connect` reloads the runtime
    //! (wiping the DHT), which would make an end-to-end test impossible to set
    //! up without racing the reload against the announce. Driving the method
    //! directly gives a deterministic signal.

    use ed25519_dalek::SigningKey;
    use std::sync::{Arc, RwLock};

    use veil_cfg::NodeId;
    use veil_dht::KademliaService;
    use veil_discovery::directory::{
        APP_ENDPOINT_DHT_MAGIC, ATTACHMENT_DHT_MAGIC, AppEndpointEntry, encode_signed_attachment,
    };
    use veil_session::SessionTxRegistry;
    use veil_types::NodeIdBytes;

    use crate::make_test_dispatcher;
    use veil_cfg::NodeRole;
    use veil_discovery::sign_announcement;
    use veil_proto::{
        codec::decode_header,
        discovery::{AnnounceAttachmentPayload, StorePayload, app_endpoint_key},
        family::{DiscoveryMsg, FrameFamily},
    };

    fn new_signer() -> (SigningKey, [u8; 32], [u8; 32]) {
        let sk = veil_crypto::generate_ed25519_signing_key();
        let pk = sk.verifying_key().to_bytes();
        let node_id: NodeIdBytes = *blake3::hash(&pk).as_bytes();
        (sk, pk, node_id)
    }

    /// A peer that asked not to serve gets nothing pushed to it.
    ///
    /// The bit had a filter on every candidate-selection path and none here,
    /// because nothing is selected: the peer connected, so it got the dump.
    /// Break-check: drop the `peer_serves_dht` guard in
    /// `push_owned_dht_records` and this goes green again on the STORE frame.
    #[test]
    fn a_peer_that_asked_not_to_serve_is_pushed_nothing() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        let value = entry.encode_for_dht_signed(&sk);
        disp.dht
            .handle_store(StorePayload::unsigned(key, value))
            .unwrap();

        let quiet: [u8; 32] = [0x22; 32];
        disp.dht
            .add_contact_trusted(veil_dht::routing::Contact::with_caps(
                quiet,
                "tcp://quiet",
                veil_types::DiscoveryMode::Public,
                false,
            ));

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx = reg.write().unwrap().register(quiet);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        Arc::new(disp).push_owned_dht_records(quiet, &reg);

        assert!(
            rx.try_recv().is_err(),
            "a peer advertising NO_DHT_SERVICE must receive no owned-record push"
        );
    }

    /// Silence is not a refusal: a peer the table has never heard from still
    /// gets the push, because it has not asked for anything.
    #[test]
    fn an_unknown_peer_is_still_pushed_to() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        let value = entry.encode_for_dht_signed(&sk);
        disp.dht
            .handle_store(StorePayload::unsigned(key, value))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let stranger: [u8; 32] = [0x33; 32];
        let mut rx = reg.write().unwrap().register(stranger);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        Arc::new(disp).push_owned_dht_records(stranger, &reg);

        assert!(
            rx.try_recv().is_ok(),
            "a peer we have never heard from has refused nothing"
        );
    }

    /// The same peer, reconnecting with nothing changed, is not dumped on again.
    ///
    /// This runs on EVERY session open, inbound included, so the remote side
    /// decides how often it happens: a phone on a bad link reconnects and used
    /// to take the identical dump every time. Break-check: remove the
    /// fingerprint gate in `push_owned_dht_records` and the second call sends
    /// again.
    #[test]
    fn an_unchanged_record_set_is_not_pushed_to_the_same_peer_twice() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        disp.dht
            .handle_store(StorePayload::unsigned(
                key,
                entry.encode_for_dht_signed(&sk),
            ))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x11; 32];
        let mut rx = reg.write().unwrap().register(peer);
        let disp = Arc::new(disp);

        Arc::clone(&disp).push_owned_dht_records(peer, &reg);
        assert!(
            rx.try_recv().is_ok(),
            "the first push must reach a peer that has nothing"
        );
        while rx.try_recv().is_ok() {}

        Arc::clone(&disp).push_owned_dht_records(peer, &reg);
        assert!(
            rx.try_recv().is_err(),
            "the same set, to the same peer, inside the republish window is \
             news to nobody"
        );
    }

    /// A CHANGED set goes out at once, whatever the window says.
    ///
    /// The gate is on repetition, not on the clock: a record the peer has
    /// never seen must not wait for a window to expire. Break-check: key the
    /// map by peer alone, ignoring the fingerprint, and this fails.
    #[test]
    fn a_changed_record_set_is_pushed_immediately() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let mut entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        disp.dht
            .handle_store(StorePayload::unsigned(
                key,
                entry.encode_for_dht_signed(&sk),
            ))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x11; 32];
        let mut rx = reg.write().unwrap().register(peer);
        let disp = Arc::new(disp);

        Arc::clone(&disp).push_owned_dht_records(peer, &reg);
        while rx.try_recv().is_ok() {}

        // A second record the peer has never seen.
        entry.endpoint_id = 8;
        let key2 = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        disp.dht
            .handle_store(StorePayload::unsigned(
                key2,
                entry.encode_for_dht_signed(&sk),
            ))
            .unwrap();

        Arc::clone(&disp).push_owned_dht_records(peer, &reg);
        assert!(
            rx.try_recv().is_ok(),
            "a set the peer has not seen must go out without waiting"
        );
    }

    /// One peer's push must not silence another's.
    #[test]
    fn the_push_memory_does_not_leak_between_peers() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        disp.dht
            .handle_store(StorePayload::unsigned(
                key,
                entry.encode_for_dht_signed(&sk),
            ))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let first: [u8; 32] = [0x11; 32];
        let second: [u8; 32] = [0x22; 32];
        let mut rx1 = reg.write().unwrap().register(first);
        let mut rx2 = reg.write().unwrap().register(second);
        let disp = Arc::new(disp);

        Arc::clone(&disp).push_owned_dht_records(first, &reg);
        assert!(rx1.try_recv().is_ok());
        Arc::clone(&disp).push_owned_dht_records(second, &reg);
        assert!(
            rx2.try_recv().is_ok(),
            "a peer that has never been pushed to must be pushed to"
        );
    }

    /// Signed AppEndpoint record owned by this node is pushed to the new peer.
    #[test]
    fn pushes_owned_app_endpoint_record() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0xA5u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        let value = entry.encode_for_dht_signed(&sk);
        disp.dht
            .handle_store(StorePayload::unsigned(key, value.clone()))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x11; 32];
        let mut rx = reg.write().unwrap().register(peer);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        Arc::new(disp).push_owned_dht_records(peer, &reg);

        let (_prio, frame) = rx.try_recv().expect("STORE frame must be delivered");
        let hdr = decode_header(&frame).expect("valid header");
        assert_eq!(hdr.family, FrameFamily::Discovery as u8);
        assert_eq!(hdr.msg_type, DiscoveryMsg::Store as u16);
        let body = &frame[veil_proto::header::HEADER_SIZE..];
        let sp = StorePayload::decode(body).expect("decode StorePayload");
        assert_eq!(sp.key, key);
        assert_eq!(&sp.value[..2], &APP_ENDPOINT_DHT_MAGIC[..]);
        assert_eq!(sp.value, value);
    }

    /// report6 V-H5: the session-open push must STREAM the store, not clone it.
    ///
    /// This runs on every session open, inbound ones included, so a remote peer
    /// chooses when it happens and how often. `stored_entries()` pulled every
    /// value — RocksDB cold tier and all — into RAM to find the handful of
    /// records we own, when two magic bytes reject most of them.
    ///
    /// Asserts the guard-rail counter on the expensive API, so the property is
    /// checked where the decision is made rather than inferred from the code.
    #[test]
    fn session_open_push_streams_instead_of_materializing_the_store() {
        let (sk, _pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        let dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));
        disp.dht = Arc::clone(&dht);

        // One record we own …
        let entry = AppEndpointEntry {
            node_id: local_id,
            app_id: [0x5Au8; 32],
            endpoint_id: 3,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 4,
            protocol_version: 1,
            bandwidth_hint_kbps: 64,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        let value = entry.encode_for_dht_signed(&sk);
        dht.handle_store(StorePayload::unsigned(key, value.clone()))
            .expect("store owned record");

        // … among a pile of replicated records that are none of our business,
        // which is what a real node's store is mostly made of.
        for i in 0..16u8 {
            let mut k = [0u8; 32];
            k[0] = 0xF0;
            k[1] = i;
            dht.handle_store(StorePayload::unsigned(k, vec![i; 512]))
                .expect("store foreign record");
        }

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x33; 32];
        let mut rx = reg.write().unwrap().register(peer);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        assert_eq!(
            dht.full_store_materializations(),
            0,
            "fixture setup itself must not materialize the store",
        );

        Arc::new(disp).push_owned_dht_records(peer, &reg);

        let (_prio, frame) = rx.try_recv().expect("the owned record is still pushed");
        let body = &frame[veil_proto::header::HEADER_SIZE..];
        let sp = StorePayload::decode(body).expect("decode StorePayload");
        assert_eq!(sp.key, key, "the pushed record must be the owned one");
        assert_eq!(sp.value, value);
        assert!(
            rx.try_recv().is_err(),
            "records we do not own must not be pushed",
        );

        assert_eq!(
            dht.full_store_materializations(),
            0,
            "a session-open push cloned the whole store into RAM — that is a \
             remotely triggered full materialization",
        );
    }

    /// Signed attachment record owned by this node is pushed to the new peer.
    #[test]
    fn pushes_owned_attachment_record() {
        let (sk, pk, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let mut payload = AnnounceAttachmentPayload {
            node_id: local_id,
            role: 1,
            realm_id: 0,
            epoch: 1,
            expires_at: u64::MAX / 2,
            gateways: vec![],
            seq_no: 1,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let pk_b64 = STANDARD.encode(pk);
        let sk_b64 = STANDARD.encode(sk.to_bytes());
        sign_announcement(
            &mut payload,
            veil_cfg::SignatureAlgorithm::Ed25519,
            &pk_b64,
            &sk_b64,
        )
        .expect("sign attachment");
        let value = encode_signed_attachment(&payload, veil_cfg::SignatureAlgorithm::Ed25519, &pk);
        let key: [u8; 32] = *blake3::hash(&local_id).as_bytes();
        disp.dht
            .handle_store(StorePayload::unsigned(key, value.clone()))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x22; 32];
        let mut rx = reg.write().unwrap().register(peer);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        Arc::new(disp).push_owned_dht_records(peer, &reg);

        let (_prio, frame) = rx.try_recv().expect("STORE frame must be delivered");
        let body = &frame[veil_proto::header::HEADER_SIZE..];
        let sp = StorePayload::decode(body).expect("decode StorePayload");
        assert_eq!(&sp.value[..2], &ATTACHMENT_DHT_MAGIC[..]);
        assert_eq!(sp.value, value);
    }

    /// Records this node does not own (a replica held for another node) must
    /// not be pushed: only the real owner should propagate on reconnect, else
    /// replicas could multiply across the network.
    #[test]
    fn skips_replicated_records_owned_by_others() {
        let (sk_other, _pk_other, other_id) = new_signer();
        let (_sk_local, _pk_local, local_id) = new_signer();
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;
        disp.dht = Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: true,
                ..Default::default()
            },
        ));

        let entry = AppEndpointEntry {
            node_id: other_id,
            app_id: [0xEEu8; 32],
            endpoint_id: 1,
            gateway_node_id: None,
            epoch: 1,
            expires_at: u64::MAX / 2,
            max_concurrent_streams: 1,
            protocol_version: 1,
            bandwidth_hint_kbps: 1,
        };
        let key = app_endpoint_key(&entry.node_id, &entry.app_id, entry.endpoint_id);
        let value = entry.encode_for_dht_signed(&sk_other);
        disp.dht
            .handle_store(StorePayload::unsigned(key, value))
            .unwrap();

        let reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let peer: [u8; 32] = [0x33; 32];
        let mut rx = reg.write().unwrap().register(peer);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        Arc::new(disp).push_owned_dht_records(peer, &reg);

        assert!(
            rx.try_recv().is_err(),
            "must not push records owned by a different node_id",
        );
    }

    #[test]
    fn recursive_document_reply_omits_only_exact_cached_bytes() {
        use crate::DispatchResult;
        use ed25519_dalek::Verifier as _;
        use veil_proto::{
            identity_document::document_cache_query,
            routing::{RecursiveQueryPayload, RecursiveResponsePayload, recursive_query_type},
        };

        let mut dispatcher = make_test_dispatcher(NodeRole::Core);
        let signer = Arc::new(SigningKey::from_bytes(&[0x57; 32]));
        Arc::get_mut(&mut dispatcher.crypto)
            .unwrap()
            .local_signing_key = Some(Arc::clone(&signer));
        let mut reg = SessionTxRegistry::new();
        let sender = [0x33; 32];
        let mut rx = reg.register(sender);
        dispatcher.session_tx_registry = Some(Arc::new(RwLock::new(reg)));
        let key = [0x34; 32];
        let known = b"ID\x01test document";
        let mut query = RecursiveQueryPayload {
            query_id: [1; 16],
            target_key: key,
            reply_to: sender,
            ttl: 5,
            query_type: recursive_query_type::FIND_VALUE,
            reply_port: 0,
            payload: vec![],
        };

        for (index, value, cached, expected) in [
            (1, known.as_slice(), None, known.as_slice()),
            (2, known, Some(known.as_slice()), b""),
            (
                3,
                b"ID\x01new document",
                Some(known.as_slice()),
                b"ID\x01new document",
            ),
            (
                4,
                b"other record",
                Some(b"other record".as_slice()),
                b"other record",
            ),
        ] {
            dispatcher.dht.store_local(key, value.to_vec());
            query.query_id = [index; 16];
            query.payload = cached
                .map(|bytes| document_cache_query(&query.query_id, &blake3::hash(bytes)))
                .unwrap_or_default();
            assert!(matches!(
                dispatcher.handle_recursive_query(&query.encode(), sender.into()),
                DispatchResult::NoResponse
            ));
            let (_, frame) = rx.try_recv().expect("recursive response");
            let reply =
                RecursiveResponsePayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            assert_eq!(reply.query_id, query.query_id);
            assert_eq!(&reply.payload, expected);
            signer
                .verifying_key()
                .verify(
                    &reply.signable_bytes(),
                    &ed25519_dalek::Signature::from_bytes(&reply.signature),
                )
                .unwrap();
        }
    }

    ///round 7 / : when `handle_recursive_response`
    /// rejects a too-far-from-target responder it re-inserts the
    /// pending entry so a legitimate late response can still fulfil it
    /// (routing.rs:1884). Pre-fix that re-insert had no cap check, so
    /// a concurrent legitimate insert sneaking in between the handler's
    /// `remove` (L1818) and re-insert could push `pending_recursive`
    /// past `MAX_PENDING_RECURSIVE`. Repeated forged-too-far responses
    /// against observed query_ids amplified the leak proportionally to
    /// the attacker's response rate. Post-fix: cap-check on re-insert.
    ///
    /// This test simulates the post-race state directly by manually
    /// loading the map to MAX+1 (one entry for our test query_id, MAX
    /// other entries simulating concurrent inserts that filled the gap)
    /// and verifies the handler's re-insert is dropped. Pre-fix the
    /// final size would be MAX+1; post-fix it's MAX.
    #[test]
    fn audit_round7_recursive_reinsert_respects_pending_cap() {
        use crate::DispatchResult;
        use ed25519_dalek::Signer;
        use veil_proto::budget::MAX_PENDING_RECURSIVE;
        use veil_proto::routing::{RecursiveResponsePayload, recursive_query_type};

        let disp = make_test_dispatcher(NodeRole::Core);
        // Force a tight proximity gate so any random pubkey is "too far".
        {
            let mut params = disp.adaptive_params.write().unwrap();
            params.min_responder_prefix_bits = 16;
        }

        // Far-from-target responder: pick a keypair whose BLAKE3(pk)
        // has a high bit different from `target_key`'s — guarantees
        // shared leading bits < 16.
        let target_key = [0xAAu8; 32];
        let (sk, pk_bytes) = loop {
            let sk = veil_crypto::generate_ed25519_signing_key();
            let pk: [u8; 32] = sk.verifying_key().to_bytes();
            let id: [u8; 32] = *blake3::hash(&pk).as_bytes();
            if (id[0] & 0x80) != (target_key[0] & 0x80) {
                break (sk, pk);
            }
        };

        let our_query_id: [u8; 16] = [0x77; 16];
        let (our_tx, _our_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

        // Pre-load the map with MAX entries simulating concurrent
        // inserts that filled the slot freed by the handler's remove
        // PLUS our query entry — total MAX+1. Without this manual
        // setup the race state can't be triggered deterministically.
        let mut keepalive = Vec::with_capacity(MAX_PENDING_RECURSIVE);
        {
            let mut m = disp.pending_recursive.lock().unwrap();
            for i in 0..MAX_PENDING_RECURSIVE {
                let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
                keepalive.push(rx); // keep tx alive (else `is_closed` reaper trims)
                let mut qid = [0u8; 16];
                qid[..8].copy_from_slice(&(i as u64).to_le_bytes());
                qid[15] = 0xff; // disambiguate from `our_query_id`
                m.insert(
                    qid,
                    crate::PendingRecursive {
                        target_key: [0u8; 32],
                        query_type: recursive_query_type::FIND_VALUE,
                        tx,
                    },
                );
            }
            m.insert(
                our_query_id,
                crate::PendingRecursive {
                    target_key,
                    query_type: recursive_query_type::FIND_VALUE,
                    tx: our_tx,
                },
            );
            assert_eq!(
                m.len(),
                MAX_PENDING_RECURSIVE + 1,
                "test setup: map at MAX+1 (race already won by attacker)"
            );
        }

        // Build a forged-too-far response with a valid Ed25519 sig.
        let mut resp = RecursiveResponsePayload {
            query_id: our_query_id,
            payload: vec![],
            responder_pubkey: pk_bytes,
            signature: [0u8; 64],
        };
        resp.signature = sk.sign(&resp.signable_bytes()).to_bytes();
        let body = resp.encode();

        let result = disp.handle_recursive_response(&body, NodeId::from([0xCCu8; 32]));
        assert!(matches!(result, DispatchResult::NoResponse));

        // Post-fix: handler removes our entry (MAX) then declines to
        // re-insert because the map is already at cap → final size MAX.
        // Pre-fix: re-insert succeeded, leaving the map at MAX+1.
        let final_len = disp.pending_recursive.lock().unwrap().len();
        assert_eq!(
            final_len,
            MAX_PENDING_RECURSIVE,
            "re-insert must respect the cap; pre-fix would leave {} = MAX+1",
            MAX_PENDING_RECURSIVE + 1
        );
    }
}

// ── Slice 8: PoW-Gated Rendezvous end-to-end integration ──────────

#[cfg(test)]
#[allow(clippy::type_complexity)] // test fixtures use Arc<Mutex<Vec<(String, [u8; 32])>>>
mod slice8_rendezvous_integration_tests {
    //! End-to-end integration tests for the PoW-Gated Rendezvous epic.
    //! Drives the full path through the wire bytes:
    //!
    //! 1. Initiator builds a signed PoW request (Slice 4)
    //! 2. Wraps it in a `RecursiveQuery` envelope (Slice 6c)
    //! 3. Dispatcher's `handle_recursive_query` arm processes (Slice 6b)
    //! 4. Controller does verify+rate-limit+concurrent+bind dispatch (Slice 3)
    //! 5. Recording binder captures (URI, PSK) (test-only — production
    //!    binder does the real `registry.bind` + accept-task spawn)
    //! 6. Controller signs the response (Slice 1)
    //! 7. Dispatcher arm packs the response in a `RecursiveResponse`
    //!    with outer envelope sig'd by the target's identity key
    //! 8. Sends back through `session_tx_registry.send_to(reply_to, ...)`
    //! 9. Initiator drains the mpsc receiver, decodes the frame,
    //!    parses + verifies the recursive response (Slice 6c client)
    //! 10. Asserts the recovered `EphemeralEndpoint` (URI + PSK + TTL)
    //!     matches what the binder recorded.

    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Duration;

    use ed25519_dalek::SigningKey;
    use veil_proto::routing::{
        RecursiveQueryPayload, RecursiveResponsePayload, recursive_query_type,
    };
    use veil_transport::on_demand::{OnDemandConfig, OnDemandLifecycle};

    use crate::{DispatchResult, FrameDispatcher, make_test_dispatcher};
    use veil_cfg::NodeId;
    use veil_cfg::NodeRole;
    use veil_proto::codec::decode_header;
    use veil_proto::family::{FrameFamily, RoutingMsg};
    use veil_proto::header::HEADER_SIZE;
    use veil_session::SessionTxRegistry;
    use veil_session::rendezvous::{BindClosure, RendezvousController, RendezvousPolicy};

    /// Recording binder — captures (uri, psk) and resolves immediately
    /// with Ok.  No real bind work.
    #[derive(Default)]
    struct RecordingBinder {
        calls: Arc<Mutex<Vec<(String, [u8; 32])>>>,
    }
    impl BindClosure for RecordingBinder {
        fn bind(
            &self,
            uri: String,
            psk: [u8; 32],
            _lifecycle: Arc<OnDemandLifecycle>,
        ) -> Pin<Box<dyn Future<Output = std::result::Result<(), String>> + Send + 'static>>
        {
            self.calls.lock().unwrap().push((uri, psk));
            Box::pin(async move { Ok(()) })
        }
    }

    /// Construct a FrameDispatcher with the target's identity wired into
    /// `crypto.local_signing_key`, a fresh `session_tx_registry`, and a
    /// rendezvous controller attached via `rendezvous_weak`.  Returns
    /// the strong Arc<Controller> separately so the test can keep it
    /// alive across the dispatch call.
    fn dispatcher_with_rendezvous(
        target_sk: SigningKey,
        target_node_id: [u8; 32],
        bind_calls: Arc<Mutex<Vec<(String, [u8; 32])>>>,
    ) -> (
        FrameDispatcher,
        Arc<RendezvousController>,
        Arc<RwLock<SessionTxRegistry>>,
    ) {
        let mut dispatcher = make_test_dispatcher(NodeRole::Core);
        // Install the target's identity into crypto (used to sign the
        // outer recursive-response envelope).
        let crypto = Arc::get_mut(&mut dispatcher.crypto)
            .expect("test dispatcher crypto must be uniquely held");
        crypto.local_signing_key = Some(Arc::new(target_sk.clone()));
        // Fix local_node_id to match the controller's expected target.
        dispatcher.local_node_id = target_node_id;

        // Wire a real session_tx_registry so the dispatcher can send
        // responses through it.
        let tx_registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        dispatcher.session_tx_registry = Some(Arc::clone(&tx_registry));

        // Build the controller with recording binder.
        let binder = Arc::new(RecordingBinder { calls: bind_calls });
        let policy = RendezvousPolicy {
            min_pow_difficulty: 8,
            rate_window: Duration::from_secs(60),
            rate_burst: 10,
            max_concurrent_slots: 4,
            slot_config: OnDemandConfig {
                host: "127.0.0.1".to_owned(),
                port_range: 30000..=60000,
                bind_retries: 64,
                ttl: Duration::from_secs(60),
                max_accepts: 1,
            },
            advertise_host: "stealth.example.com".to_owned(),
            scheme: "obfs4-tcp".to_owned(),
            extra_destinations: Vec::new(),
        };
        let controller =
            Arc::new(RendezvousController::new(policy, target_node_id, target_sk, binder).unwrap());
        {
            let mut weak_slot = dispatcher.rendezvous_weak.lock().unwrap();
            *weak_slot = Some(Arc::downgrade(&controller));
        }
        (dispatcher, controller, tx_registry)
    }

    #[tokio::test]
    async fn rendezvous_target_clock_only_accepts_current_owner_and_challenge() {
        use ed25519_dalek::Signer;
        use veil_proto::rendezvous::{CLOCK_PROBE, decode_clock_reply};
        let key = SigningKey::from_bytes(&[42; 32]);
        let target_key = *blake3::hash(&key.verifying_key().to_bytes()).as_bytes();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (server, _controller, registry) =
            dispatcher_with_rendezvous(key, target_key, calls.clone());
        let hop = [77; 32];
        let mut frames = registry.write().unwrap().register(hop);
        let client = make_test_dispatcher(NodeRole::Core);
        client
            .adaptive_params
            .write()
            .unwrap()
            .min_responder_prefix_bits = 0;
        let query_id = [63; 16];
        let (tx, rx) = tokio::sync::oneshot::channel();
        let query_type = recursive_query_type::RENDEZVOUS_REQUEST;
        client.pending_recursive.lock().unwrap().insert(
            query_id,
            crate::PendingRecursive {
                target_key,
                query_type,
                tx,
            },
        );
        let q = RecursiveQueryPayload {
            query_id,
            target_key,
            query_type,
            reply_to: client.local_node_id,
            ttl: 20,
            reply_port: 0,
            payload: CLOCK_PROBE.to_vec(),
        };
        let before = veil_util::unix_secs_now_u64();
        let _ = server.handle_recursive_query(&q.encode(), NodeId::from(hop));
        let frame = tokio::time::timeout(Duration::from_secs(2), frames.recv())
            .await
            .unwrap()
            .unwrap();
        let bytes: &[u8] = frame.1.as_ref();
        let body = &bytes[HEADER_SIZE..];
        let mut bad = RecursiveResponsePayload::decode(body).unwrap();
        let impostor = SigningKey::from_bytes(&[55; 32]);
        bad.responder_pubkey = impostor.verifying_key().to_bytes();
        bad.signature = impostor.sign(&bad.signable_bytes()).to_bytes();
        let _ = client.handle_recursive_response(&bad.encode(), NodeId::from(hop));
        assert!(
            client
                .pending_recursive
                .lock()
                .unwrap()
                .contains_key(&query_id)
        );
        let mut replay = RecursiveResponsePayload::decode(body).unwrap();
        replay.query_id[0] ^= 1;
        let _ = client.handle_recursive_response(&replay.encode(), NodeId::from(hop));
        let _ = client.handle_recursive_response(body, NodeId::from(hop));
        let received = tokio::time::timeout(Duration::from_secs(1), rx)
            .await
            .unwrap()
            .unwrap();
        let stamp = decode_clock_reply(&received).unwrap();
        assert!((before..=veil_util::unix_secs_now_u64()).contains(&stamp));
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(decode_clock_reply(&received[1..]), None);
    }

    /// Full end-to-end: signed request → dispatcher → controller → bind
    /// → signed response → wire → client parse + verify.
    #[tokio::test]
    async fn slice8_full_recursive_rendezvous_round_trip() {
        use veil_proto::rendezvous::{
            MIN_POW_DIFFICULTY, RequestEphemeralEndpointPayload, mine_pow_nonce,
            sign_request_ephemeral_endpoint,
        };
        // ── Identities ──────────────────────────────────────────
        let target_sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let target_pk = target_sk.verifying_key().to_bytes();
        let target_node_id = *blake3::hash(&target_pk).as_bytes();

        let requester_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let requester_pk = requester_sk.verifying_key().to_bytes();
        let requester_node_id = *blake3::hash(&requester_pk).as_bytes();

        // Sender peer_id — represents the "previous-hop" relay through
        // which the recursive query arrived.  Per the reverse-path
        // resolver, the response will be sent back to this peer first.
        let sender_peer_id = [0x77u8; 32];

        // ── Setup ───────────────────────────────────────────────
        let bind_calls: Arc<Mutex<Vec<(String, [u8; 32])>>> = Arc::new(Mutex::new(Vec::new()));
        let (dispatcher, _controller_keepalive, tx_registry) =
            dispatcher_with_rendezvous(target_sk.clone(), target_node_id, Arc::clone(&bind_calls));

        // Register both the sender peer (reverse-path first hop) and the
        // requester (reverse-path final destination) in session_tx_registry.
        let mut sender_rx = {
            let mut reg = tx_registry.write().unwrap();
            reg.register(sender_peer_id)
        };
        let mut requester_rx = {
            let mut reg = tx_registry.write().unwrap();
            reg.register(requester_node_id)
        };

        // ── Build initiator request (Slice 4 + Slice 1) ─────────
        let timestamp_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut draft = RequestEphemeralEndpointPayload {
            target_node_id,
            requester_pubkey: requester_pk,
            timestamp_unix,
            pow_difficulty: MIN_POW_DIFFICULTY,
            pow_nonce: 0,
            requester_sig: [0u8; 64],
        };
        mine_pow_nonce(&mut draft).unwrap();
        let signed = sign_request_ephemeral_endpoint(
            target_node_id,
            requester_pk,
            timestamp_unix,
            MIN_POW_DIFFICULTY,
            draft.pow_nonce,
            &requester_sk,
        );
        let request_bytes = signed.encode().to_vec();

        // Wrap in recursive envelope (Slice 6c).
        let query_id = [0xC0u8; 16];
        let recursive = RecursiveQueryPayload {
            query_id,
            target_key: target_node_id,
            reply_to: requester_node_id,
            ttl: 20,
            query_type: recursive_query_type::RENDEZVOUS_REQUEST,
            reply_port: 0,
            payload: request_bytes,
        };
        let recursive_bytes = recursive.encode();

        // ── Dispatch (Slice 6b arm) ─────────────────────────────
        let result =
            dispatcher.handle_recursive_query(&recursive_bytes, NodeId::from(sender_peer_id));
        assert!(matches!(result, DispatchResult::NoResponse));

        // The dispatcher's arm spawns a tokio task; give it air to
        // run + the controller's permit-watchdog task too.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // ── Reverse-path: sender_peer (priority 0 in the resolver) ─
        // Drain the sender peer's mpsc first — the arm sends to sender
        // before falling to direct/cache.  Once it succeeds at sender,
        // it returns.
        let frame_to_sender = tokio::time::timeout(Duration::from_secs(2), sender_rx.recv())
            .await
            .expect("sender_rx must receive the response within timeout")
            .expect("sender_rx channel closed");

        // requester_rx should NOT have received anything (sender path
        // won).
        assert!(
            requester_rx.try_recv().is_err(),
            "response must route through sender (reverse-path first hop), not direct to requester",
        );

        // ── Decode + verify (Slice 6c client) ───────────────────
        let bytes: &[u8] = frame_to_sender.1.as_ref();
        assert!(
            bytes.len() >= HEADER_SIZE,
            "frame must be at least HEADER_SIZE bytes",
        );
        let hdr = decode_header(&bytes[..HEADER_SIZE]).expect("response frame header must decode");
        assert_eq!(hdr.family, FrameFamily::Routing as u8);
        assert_eq!(hdr.msg_type, RoutingMsg::RecursiveResponse as u16);
        let body = &bytes[HEADER_SIZE..HEADER_SIZE + hdr.body_len as usize];
        let outer =
            RecursiveResponsePayload::decode(body).expect("recursive response body must decode");

        // Outer sig must be by the target's identity.
        assert_eq!(outer.query_id, query_id);
        assert_eq!(outer.responder_pubkey, target_pk);

        // Manual full verify mirroring the Slice 6c client primitive
        // (cannot import veilclient::rendezvous from veilcore —
        // would create a dep cycle).  Steps:
        //   1. query_id echo
        //   2. responder_pubkey == target_pk
        //   3. outer envelope sig verify
        //   4. inner sig + identity + TTL
        assert_eq!(outer.query_id, query_id);
        assert_eq!(outer.responder_pubkey, target_pk);
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let outer_vk = VerifyingKey::from_bytes(&outer.responder_pubkey).unwrap();
        let mut outer_signable = Vec::with_capacity(16 + outer.payload.len());
        outer_signable.extend_from_slice(&outer.query_id);
        outer_signable.extend_from_slice(&outer.payload);
        let outer_sig = Signature::from_bytes(&outer.signature);
        outer_vk
            .verify(&outer_signable, &outer_sig)
            .expect("outer envelope sig must verify under target identity");

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let inner =
            veil_proto::rendezvous::EphemeralEndpointResponsePayload::decode(&outer.payload)
                .expect("inner response must decode");
        veil_proto::rendezvous::verify_ephemeral_endpoint_response(
            &inner,
            &target_pk,
            &requester_pk,
            now_unix,
        )
        .expect("inner response must verify");
        let endpoint = (
            inner.transport_uri.clone(),
            inner.psk,
            inner.valid_until_unix,
        );

        // ── Assert binder captured the same URI + PSK ───────────
        let (recovered_uri, recovered_psk, recovered_valid_until) = endpoint;
        let calls = bind_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "binder must be called exactly once");
        let (recorded_uri, recorded_psk) = &calls[0];
        assert_eq!(*recorded_uri, recovered_uri);
        assert_eq!(*recorded_psk, recovered_psk);
        assert!(
            recovered_uri.starts_with("obfs4-tcp://stealth.example.com:"),
            "URI must use the configured advertise template, got: {recovered_uri}",
        );
        assert!(recovered_valid_until > now_unix);
    }

    /// Misrouted request (target_key ≠ local_node_id) must fall
    /// through to greedy-forwarding without invoking the controller.
    #[tokio::test]
    async fn slice8_misrouted_request_does_not_invoke_controller() {
        use veil_proto::rendezvous::{
            MIN_POW_DIFFICULTY, RequestEphemeralEndpointPayload, mine_pow_nonce,
            sign_request_ephemeral_endpoint,
        };
        let target_sk = SigningKey::from_bytes(&[0xAAu8; 32]);
        let target_pk = target_sk.verifying_key().to_bytes();
        let target_node_id = *blake3::hash(&target_pk).as_bytes();
        let requester_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
        let requester_pk = requester_sk.verifying_key().to_bytes();

        let bind_calls: Arc<Mutex<Vec<(String, [u8; 32])>>> = Arc::new(Mutex::new(Vec::new()));
        let (dispatcher, _ctrl, _tx) =
            dispatcher_with_rendezvous(target_sk, target_node_id, Arc::clone(&bind_calls));

        // Build a request addressed to a DIFFERENT target.
        let other_target = [0xFFu8; 32];
        let timestamp_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut draft = RequestEphemeralEndpointPayload {
            target_node_id: other_target,
            requester_pubkey: requester_pk,
            timestamp_unix,
            pow_difficulty: MIN_POW_DIFFICULTY,
            pow_nonce: 0,
            requester_sig: [0u8; 64],
        };
        mine_pow_nonce(&mut draft).unwrap();
        let signed = sign_request_ephemeral_endpoint(
            other_target,
            requester_pk,
            timestamp_unix,
            MIN_POW_DIFFICULTY,
            draft.pow_nonce,
            &requester_sk,
        );
        let recursive = RecursiveQueryPayload {
            query_id: [0xC0u8; 16],
            target_key: other_target, // NOT us
            reply_to: [0xC1u8; 32],
            ttl: 20,
            query_type: recursive_query_type::RENDEZVOUS_REQUEST,
            reply_port: 0,
            payload: signed.encode().to_vec(),
        };

        let _ = dispatcher.handle_recursive_query(&recursive.encode(), NodeId::from([0xD0u8; 32]));
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The binder must NOT have been called — controller's arm
        // only runs when `target_key == local_node_id`.
        let calls = bind_calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            0,
            "misrouted request must not trigger a bind (would fall through to forwarding)",
        );

        // Suppress unused warning.
        let _ = target_pk;
    }

    /// Request to self without a configured controller (rendezvous_weak
    /// resolves to None) must drop silently.  No bind, no response.
    #[tokio::test]
    async fn slice8_no_controller_drops_silently() {
        use veil_proto::rendezvous::{
            MIN_POW_DIFFICULTY, RequestEphemeralEndpointPayload, mine_pow_nonce,
            sign_request_ephemeral_endpoint,
        };
        // Build a dispatcher without attaching the controller.
        let target_sk = SigningKey::from_bytes(&[0xCCu8; 32]);
        let target_pk = target_sk.verifying_key().to_bytes();
        let target_node_id = *blake3::hash(&target_pk).as_bytes();
        let requester_sk = SigningKey::from_bytes(&[0xDDu8; 32]);
        let requester_pk = requester_sk.verifying_key().to_bytes();

        let mut dispatcher = make_test_dispatcher(NodeRole::Core);
        dispatcher.local_node_id = target_node_id;
        let tx_registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        dispatcher.session_tx_registry = Some(Arc::clone(&tx_registry));
        // NB: rendezvous_weak left at None (no controller installed).

        let mut sender_rx = {
            let mut reg = tx_registry.write().unwrap();
            reg.register([0x55u8; 32])
        };

        let timestamp_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut draft = RequestEphemeralEndpointPayload {
            target_node_id,
            requester_pubkey: requester_pk,
            timestamp_unix,
            pow_difficulty: MIN_POW_DIFFICULTY,
            pow_nonce: 0,
            requester_sig: [0u8; 64],
        };
        mine_pow_nonce(&mut draft).unwrap();
        let signed = sign_request_ephemeral_endpoint(
            target_node_id,
            requester_pk,
            timestamp_unix,
            MIN_POW_DIFFICULTY,
            draft.pow_nonce,
            &requester_sk,
        );
        let recursive = RecursiveQueryPayload {
            query_id: [0xC0u8; 16],
            target_key: target_node_id,
            reply_to: [0xC1u8; 32],
            ttl: 20,
            query_type: recursive_query_type::RENDEZVOUS_REQUEST,
            reply_port: 0,
            payload: signed.encode().to_vec(),
        };
        let _ = dispatcher.handle_recursive_query(&recursive.encode(), NodeId::from([0x55u8; 32]));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            sender_rx.try_recv().is_err(),
            "no-controller path must NOT ship a response",
        );
    }
}
