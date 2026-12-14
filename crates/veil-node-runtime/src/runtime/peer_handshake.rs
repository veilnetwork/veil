//! Peer-handshake plumbing: drive a raw transport stream through `OVL1`
//! handshake, install per-peer state into the session registry / caches,
//! and attach the surviving session to the runtime as an
//! [`AttachedDebugSession`][].
//!
//! Three entry points:
//!
//! - [`register_connection_session`][] — main async pipeline that
//!   handshakes a freshly-accepted (or freshly-dialed) transport stream,
//!   verifies expected-peer invariants when applicable, and yields an
//!   `AttachedDebugSession`.  Drives RAII slot tracking via `IpSlotGuard`
//!   and delegates teardown to `SessionGuard`.
//! - [`prepare_peer_handshake_state`][] / [`PendingPeerState::commit`][]
//!   — the derive-then-publish pair for one completed
//!   `OvlHandshakeResult`. `prepare` mutates nothing; `commit` writes the
//!   per-peer caches and is called only past the admission gates.
//! - [`peer_transport_context`][] — TLS-context fork-and-augment helper
//!   used at outbound dial time.
//!
//! Plus three small private helpers ([`verify_remote_peer_identity`],
//! [`match_configured_peer`], the [`PeerVerificationError`] enum) that
//! split out classification work from `register_connection_session`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use veil_util::{lock, rlock, wlock};

use tokio::io::AsyncWriteExt;

use crate::error::{NodeError, Result};
use crate::state::NodeState;
use crate::types::synthetic_peer_id::{APP_ADDED_BASE, HTTPS_SEEDS_BASE};
use crate::types::{
    LinkId, ListenerHandle, PeerConfigEntry, PeerId, PeerSource, SessionInfo, SessionSource,
    SessionState,
};
use veil_cfg;
use veil_routing::VivaldiCoord;
use veil_session::handshake::{OvlHandshakeResult, SovereignHandshakeCtx, perform_ovl1_handshake};
use veil_transport::{TransportConnection, TransportContext};

use veil_cfg::{DiscoveryMode, NodeId, NodeRole};
use veil_crypto::session_kdf::SessionKeys;
use veil_session::RemoteRole;

use super::ip_slot::{IpSlotGuard, check_and_reserve_ip_slot};
use super::uri_helpers::{uri_has_port_zero, uri_scheme};
use super::{AttachedDebugSession, SessionGuard, SessionRuntimeContext, lock_state, persistence};

/// Common remote peer identity gathered during the OVL1 handshake.
pub struct RemoteHandshakeInfo {
    pub node_id: NodeId,
    /// Base64-encoded public key (same encoding as `PeerConfigEntry.public_key`).
    pub public_key: String,
    pub nonce: String,
    /// Which signature algorithm the peer actually proved, as it appeared on
    /// the wire.
    ///
    /// Carried because everything downstream used to assume Ed25519 and write
    /// it down as fact. A Falcon or hybrid peer was then recorded under the
    /// wrong algorithm, and every later derivation from that row -- the node id
    /// the direction rule compares, what the cache says, what a promotion would
    /// read -- was derived from a lie this node told itself.
    ///
    /// `None` when the byte on the wire names an algorithm this build does not
    /// know: the handshake still proved a key, and refusing to guess is the
    /// point of the field.
    pub algo: Option<veil_cfg::SignatureAlgorithm>,
    /// Session keying material derived from the X25519/ML-KEM shared secret.
    pub session_keys: SessionKeys,
    /// Peer's last-known DHT discoverability preference extracted from
    /// `CapabilitiesPayload.discovery_mode`.
    pub remote_discovery_mode: DiscoveryMode,
    /// False when the peer advertised `NO_DHT_SERVICE`: keep the session,
    /// keep it resolvable, but never pick it as a DHT candidate.
    ///
    /// Meaningless unless [`Self::remote_caps_stated`] is true — a legacy resumed
    /// handshake synthesizes "serves" without asking the peer.
    pub remote_dht_service: bool,
    /// Whether [`Self::remote_discovery_mode`] and [`Self::remote_dht_service`]
    /// were STATED by the peer in this handshake, including an authenticated
    /// resume extension. False for legacy resumes without that extension.
    /// Callers that write these into shared state must leave the stored values
    /// alone when this is false — see `veil_dht::routing::Contact::caps_known`.
    pub remote_caps_stated: bool,
    /// Peer explicitly advertised the authenticated realtime DATAGRAM lane.
    /// False on legacy peers and resumes without authenticated capability metadata.
    pub supports_realtime_datagrams: bool,
    /// Whether the peer rotates the realtime lane's key at a session rekey.
    /// Both sides must, or the one that does leaves the other unable to open
    /// anything past the first rekey (report12 V-M12).
    pub supports_realtime_rekey: bool,
    /// Negotiated opaque datagram channels, with no application-role labels.
    pub supports_datagram_flows: bool,
    pub supports_circuit_datagrams: bool,
    pub supports_neutral_forward_datagrams: bool,
    pub supports_realtime_forward_lifetime: bool,
    pub supports_parallel_quic: bool,
    pub supports_shared_parallel_quic: bool,
    pub supports_duplex_parallel_quic: bool,
    pub supports_parallel_ordered: bool,
    pub supports_reliable_parallel: bool,
    pub supports_reliable_delivery: bool,
    pub supports_reliable_direct_app: bool,
    pub supports_auxiliary_records: bool,
    pub supports_auxiliary_app_streams: bool,
    pub supports_auxiliary_only: bool,
    /// Bounded UDP reflector port advertised by this authenticated peer.
    /// The runtime combines it with transport metadata only after all session
    /// admission gates pass.
    /// The IDENTITY this peer proved it belongs to, when the OVL1 sovereign
    /// proof-frame exchange ran (`SovereignHandshakeCtx` / `ValidatedIdentity`).
    ///
    /// DIFFERENT from [`Self::node_id`], and that difference is the whole
    /// reason this field exists. `node_id` is what the IDENTITY frame carried:
    /// `BLAKE3` of the key the handshake actually proved, which on a sovereign
    /// install is the DEVICE key. `sovereign_node_id` is `BLAKE3(master_pubkey)`
    /// — the address a contact knows, the one an endpoint invite names, and the
    /// one that survives both key rotation and a change of device.
    ///
    /// `None` means the exchange did not run: no sovereign material on one
    /// side, or a peer that does not advertise `SUPPORTS_SOVEREIGN_IDENTITY`.
    /// Recorded rather than inferred, so "the peer proved nothing" and "the
    /// peer proved a different identity" stay tellable apart.
    pub sovereign_node_id: Option<NodeId>,
    pub udp_reflector_port: Option<u16>,
    /// Public endpoints this peer relayed from other authenticated peers.
    pub shared_udp_reflectors: Vec<std::net::SocketAddr>,
}

/// Per-peer identity invariants asserted by outbound dialers — the peer
/// the operator configured to connect to (peer_id, public_key, node_id,
/// nonce).  Compared against the actual handshake result by
/// [`verify_remote_peer_identity`][].
#[derive(Clone)]
pub struct ExpectedPeerIdentity {
    pub peer_id: PeerId,
    pub public_key: String,
    pub node_id: NodeId,
    pub nonce: String,
    /// The row's address as it stood when this dial started.
    ///
    /// A `PeerId` is a local slot, and a slot outlives the row in it: an
    /// endpoint refresh rewrites the address, and an eviction plus a
    /// rediscovery can put a different peer entirely at the same number. A
    /// handshake that started before either then carried a verdict about a row
    /// that no longer exists — and the identity-mismatch path acted on it,
    /// deleting the refreshed row (report16 V16-M6). Carried so the verdict
    /// can be matched to the row it was actually about.
    pub row_transport_at_dial: String,
}

pub enum PeerVerificationError {
    IdentityMismatch(String),
    NonceMismatch,
}

/// Everything one completed OVL1 handshake wants to publish about its
/// peer, held until the session has cleared every admission gate.
///
/// ## Why this is not written straight through
///
/// Completing a handshake proves the peer holds the private key for the
/// `node_id` it claims. It does **not** mean we will keep the session:
/// the expected-peer check, the listener allowlist, the ban list, the
/// concurrency cap, directional dedup and the over-cap re-check all run
/// afterwards, and each can reject. Writing the per-peer caches at
/// handshake completion meant a peer that every one of those gates
/// rejected still got its pubkey, roles, cap-flags, ML-KEM key, battery,
/// Vivaldi coordinate, alt-URI and membership cert into node-wide state
/// — and, because each of those caches is capped, evicted an entry
/// belonging to a peer we *did* accept. An authenticated Sybil could not
/// forge another node's `node_id`, but it could handshake in a loop and
/// churn the caches of the nodes we actually talk to.
///
/// So the derivation is separated from the publish:
/// [`prepare_peer_handshake_state`] reads and computes, mutating
/// nothing; [`PendingPeerState::commit`] writes, and the caller invokes
/// it at exactly one point — past the last gate. A reject path simply
/// drops this value.
pub struct PendingPeerState {
    /// The registry entry, handed back by [`Self::commit`] so the caller
    /// registers it in the same post-admission step.
    entry: veil_session::SessionEntry,
    /// The sovereign binding to publish. `Some` only on the full-handshake
    /// path — the resumption path reads the cache (in `prepare`) but has
    /// nothing new to write.
    sovereign_to_cache: Option<veil_identity::verify::ValidatedIdentity>,
    /// Battery level from the ATTACH TLV.
    battery: Option<u8>,
    /// Raw Vivaldi triple as advertised; validated at commit time.
    vivaldi: Option<(f64, f64, f64)>,
    /// Transport URIs the peer advertised, for hot-standby alt-URI pickup.
    advertised_transports: Vec<String>,
    /// URI this session came in on, the alt-URI picker's reference point.
    primary_uri: String,
    /// Verified P-Net membership cert, for IPC status consumers.
    membership_cert: Option<veil_types::MembershipCert>,
    /// The address the peer says it saw us as (STUN-style discovery).
    observed_addr: Option<std::net::SocketAddr>,
}

/// Which of a peer's device bindings a RESUMED session is allowed to adopt.
///
/// A resumption skips the IdentityProof exchange, so nothing in the exchange
/// itself says which device answered. Every device of one identity connects
/// under that identity's `node_id` — that is precisely the shape the
/// delegation check in the handshake exists to permit — so "the binding for
/// this peer" names a FAMILY. Picking the wrong member is not cosmetic:
/// the session registry indexes the session under that device, and a
/// direct-session seal asks the session which device it is talking to, so a
/// wrong answer keys mail to a sibling and the recipient refuses it.
///
/// `resumed_instance` is the ticket's answer. `Some(non-zero)` addresses one
/// row exactly. Otherwise — the initiator half of a resumption, whose ticket
/// names IT to the responder rather than the responder to it, or a ticket
/// minted before tickets carried the instance — a binding is adopted only when
/// the identity has exactly ONE known device. With two, any pick is a coin
/// flip, and a session that claims no device is strictly better than one that
/// claims the wrong one.
pub(crate) fn binding_for_resumed_session(
    bindings: &std::collections::HashMap<
        ([u8; 32], [u8; 16]),
        veil_identity::verify::ValidatedIdentity,
    >,
    peer_id: [u8; 32],
    resumed_instance: Option<[u8; 16]>,
) -> Option<veil_identity::verify::ValidatedIdentity> {
    if let Some(instance) = resumed_instance
        && instance != [0u8; 16]
    {
        return bindings.get(&(peer_id, instance)).cloned();
    }
    let mut rows = bindings.iter().filter(|((id, _), _)| *id == peer_id);
    match (rows.next(), rows.next()) {
        (Some((_, only)), None) => Some(only.clone()),
        _ => None,
    }
}

/// Derive [`PendingPeerState`] from a completed OVL1 handshake **without
/// mutating any shared state**.
///
/// The one lock taken here is a read of `peer_sovereign_identities`, and
/// only on the resumption path, where the binding this session should
/// carry was recorded by an earlier full handshake.
///
/// Extracted from `register_connection_session`. Its counterpart is
/// [`PendingPeerState::commit`]; all work in both is synchronous — the
/// caller remains responsible for any `await` points.
#[must_use]
pub fn prepare_peer_handshake_state(
    runtime: &SessionRuntimeContext,
    r: &OvlHandshakeResult,
    primary_uri: &str,
) -> PendingPeerState {
    let peer_id = r.remote_identity_payload.node_id;
    // LOCK ORDER: canonical workspace-wide order (see session_guard.rs) is
    // `session_registry` (#3) → `peer_sovereign_identities` (#5).  The
    // SessionEntry needs the `validated` value computed from the sovereign
    // cache, and holding both locks simultaneously in inverted order would
    // create a deadlock cycle against code that takes them in canonical
    // order.
    //
    // The two are never held together: `validated` is resolved here, the
    // sovereign cache is written in `commit`, and `session_registry` is
    // written by the caller — three sequential critical sections. A reader
    // racing between them sees either old-registry + old-sovereign OR
    // new-registry + new-sovereign, never a cross-generation pair, because
    // the `validated` snapshot is captured here and applied throughout.
    let (validated, sovereign_to_cache) = match r.validated_sovereign_identity.clone() {
        // Full handshake completed — this binding is both what the session
        // carries and what the cache should learn for future resumptions.
        Some(v) => (Some(v.clone()), Some(v)),
        None if !r.resumed => (None, None),
        None => {
            // Resumption path — look up the binding an earlier full handshake
            // recorded.  Cached sovereign bindings from the resumption fast
            // path are trusted unconditionally; a compromised subkey is
            // mitigated by the document's short `valid_until_unix` window.
            // Read-only: nothing to publish back.
            //
            // WHICH binding is the whole question. Every device of one
            // identity connects under that identity's `node_id`, so "the
            // binding for this peer" names a FAMILY, not a device. The ticket
            // carries the device, and the responder half of a resumption reads
            // it straight off: the pair addresses one row exactly.
            let cached = binding_for_resumed_session(
                &lock!(runtime.identity.peer_sovereign_identities),
                peer_id,
                r.resumed_peer_instance_id,
            );
            (cached, None)
        }
    };

    PendingPeerState {
        entry: veil_session::SessionEntry {
            session_id: r.session_keys.session_id,
            remote_node_id: peer_id,
            remote_identity: r.remote_identity_payload.clone(),
            remote_capabilities: r.remote_capabilities.clone(),
            remote_attach: r.remote_attach.clone(),
            remote_role: r.remote_role,
            validated_sovereign_identity: validated,
        },
        sovereign_to_cache,
        battery: r.remote_battery,
        vivaldi: r.remote_vivaldi,
        advertised_transports: r.remote_advertised_transports.clone(),
        primary_uri: primary_uri.to_string(),
        membership_cert: r.verified_membership_cert.clone(),
        observed_addr: r.remote_observed_addr,
    }
}

impl PendingPeerState {
    /// Publish the per-peer caches (sovereign binding, pubkey, role bits,
    /// cap-flags, ML-KEM EK, battery, Vivaldi, hot-standby alt URI,
    /// membership cert) and hand back the [`veil_session::SessionEntry`]
    /// for the caller to register.
    ///
    /// **Call this only once every admission gate has passed.** Taking
    /// `self` by value is the enforcement: a reject path cannot have
    /// committed, because committing consumes the value it would have had
    /// to drop.
    ///
    /// The `SessionEntry` is returned rather than inserted so the caller
    /// keeps `session_registry` in its own critical section — see the
    /// lock-order note in [`prepare_peer_handshake_state`], and audit
    /// cycle-9 CRIT-6 for why the insert is post-admission at all.
    #[must_use]
    pub fn commit(self, runtime: &SessionRuntimeContext) -> veil_session::SessionEntry {
        let peer_id = self.entry.remote_node_id;
        // Publish the sovereign binding learned by a full handshake, so a
        // later resumption can key the peer by it.
        if let Some(v) = self.sovereign_to_cache {
            use veil_proto::budget::MAX_PEER_SOVEREIGN_IDENTITIES;
            // Keyed by (identity, device). A peer-keyed slot let each device of
            // a multi-device identity overwrite its siblings, and the loser's
            // next resumption then restored the winner's binding.
            let key = (peer_id, v.active_instance_id);
            let mut sovereign_g = lock!(runtime.identity.peer_sovereign_identities);
            // Cap unbounded HashMap growth. Random eviction (HashMap iter
            // is non-deterministic) is acceptable here — cache hit/miss
            // only affects the resumption fast-path; missed entries
            // trigger a full handshake.
            if sovereign_g.len() >= MAX_PEER_SOVEREIGN_IDENTITIES
                && !sovereign_g.contains_key(&key)
                && let Some(k) = sovereign_g.keys().next().copied()
            {
                sovereign_g.remove(&k);
            }
            sovereign_g.insert(key, v);
        }
        // Cache the peer's raw public key for signature verification.  Skip
        // if public_key is empty — this happens during session resumption
        // (fast-path reconnect via ticket) where the synthetic IdentityPayload
        // has no key.  Overwriting with empty would break routing-sig verify.
        if !self.entry.remote_identity.public_key.is_empty() {
            lock!(runtime.identity.peer_pubkeys).insert_lru(
                peer_id,
                (
                    self.entry.remote_identity.algo,
                    self.entry.remote_identity.public_key.clone(),
                ),
                veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
            );
        }
        // Cache peer's role bits.
        lock!(runtime.identity.peer_roles).insert_lru(
            peer_id,
            self.entry.remote_capabilities.roles_supported,
            veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
        );
        // Cache peer capability flags for relay filtering.
        {
            let mut flags_cache = runtime
                .dispatcher
                .crypto
                .peer_cap_flags
                .write()
                .unwrap_or_else(|p| p.into_inner());
            // Only evict when inserting a NEW peer (matches the sibling caches), so
            // an existing peer re-handshaking can't churn out a different live
            // peer's flags.
            if flags_cache.len() >= veil_proto::budget::MAX_PEER_PUBKEYS_CACHE
                && !flags_cache.contains_key(&peer_id)
                && let Some(evict_key) = flags_cache.keys().next().copied()
            {
                flags_cache.remove(&evict_key);
            }
            flags_cache.insert(peer_id, self.entry.remote_capabilities.flags);
        }
        // Cache the peer's ML-KEM-768 encapsulation key.  Enforce
        // `MAX_PEER_MLKEM_CACHE` hard-cap with oldest-entry LRU eviction to
        // prevent unbounded growth under peer-churn flood (TTL-only eviction
        // could let the map reach ~12 MiB with a 1-hour TTL).
        if let Some(ref ek) = self.entry.remote_identity.mlkem_pubkey {
            let mut cache = wlock!(runtime.identity.peer_mlkem_keys);
            if cache.len() >= veil_proto::budget::MAX_PEER_MLKEM_CACHE
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(id, _)| *id)
            {
                cache.remove(&oldest);
            }
            // No certificate window on an ATTACH key either — the TTL is the
            // whole of its life, and recording that keeps it apart from a key
            // an owner actually dated (report20 V18-M12).
            cache.insert(
                peer_id,
                (
                    veil_e2e::PeerMlKemKey::unattested(ek.clone()),
                    std::time::Instant::now(),
                ),
            );
        }
        // Update peer battery level from ATTACH TLV.
        if let Some(bat) = self.battery {
            lock!(runtime.rtt_table).update_battery(peer_id, bat);
        }
        // Store the peer's Vivaldi coordinate for RTT-aware routing.  Reject
        // non-finite coordinates — a malicious peer could send NaN/∞ to poison
        // the local Vivaldi estimate and corrupt routing.
        if let Some((vx, vy, vh)) = self.vivaldi {
            if vx.is_finite() && vy.is_finite() && vh.is_finite() && vh >= 0.0 {
                let now = std::time::Instant::now();
                let mut viv = wlock!(runtime.dispatcher.peer_vivaldi);
                // LRU eviction of the oldest-used entry.
                if viv.len() >= veil_proto::budget::MAX_PEER_VIVALDI_CACHE
                    && let Some(evict_key) = viv
                        .iter()
                        .min_by_key(|(_, (_, last_used))| *last_used)
                        .map(|(k, _)| *k)
                {
                    viv.remove(&evict_key);
                }
                viv.insert(
                    peer_id,
                    (
                        VivaldiCoord {
                            x: vx,
                            y: vy,
                            height: vh,
                            error: 1.0,
                        },
                        now,
                    ),
                );
            } else {
                log::warn!(
                    "peer {} sent non-finite Vivaldi coord ({vx}, {vy}, {vh}) — ignored",
                    veil_util::hex_short(&peer_id),
                );
            }
        }
        // Hot-standby: record an auto-discovered alt URI from the peer's
        // advertised-transports AttachPayload TLV.  Only used by `alt_uri_for`
        // when no operator-configured alt_uri exists — explicit config always
        // wins.
        if !self.advertised_transports.is_empty()
            && let Some(picked) = runtime.handoff.controller.auto_set_alt_uri_from_transports(
                peer_id.into(),
                &self.advertised_transports,
                &self.primary_uri,
            )
        {
            runtime.logger.debug(
                "session.hot_standby.alt_uri_auto_discovered",
                format!(
                    "peer={} picked={picked} primary_uri={}",
                    veil_util::hex_short(&peer_id),
                    self.primary_uri,
                ),
            );
        }
        // S2.A part 3: stash the verified MembershipCert (if any) so
        // PnetStatusProvider can surface it to IPC consumers (ogate / oproxy).
        // Hard-cap with arbitrary eviction (matching the sibling peer caches
        // above) so the map can't grow unbounded across the process lifetime —
        // it was previously never reclaimed, a slow leak on long-lived P-Net
        // relays. Best-effort status: evicting a still-live peer only drops it
        // from IPC status until its next handshake re-populates the entry.
        if let Some(cert) = self.membership_cert
            && let Ok(mut g) = runtime.verified_peer_certs.write()
        {
            if g.len() >= veil_proto::budget::MAX_VERIFIED_PEER_CERTS
                && !g.contains_key(&peer_id)
                && let Some(evict) = g.keys().next().copied()
            {
                g.remove(&evict);
            }
            g.insert(peer_id, cert);
        }
        // S3: surface the remote-side's observation of our public address
        // (STUN-style auto-IP-discovery).  Logged at info so operators
        // running behind NAT can copy-paste this into their `advertise = "..."`
        // config without external STUN.  `None` ⇒ peer is legacy / didn't
        // emit the TLV.
        if let Some(addr) = self.observed_addr {
            runtime.logger.info(
                "session.observed_addr",
                format!(
                    "peer={} reported our public address as {addr}",
                    veil_util::hex_short(&peer_id),
                ),
            );
        }

        self.entry
    }
}

pub async fn register_connection_session(
    runtime: SessionRuntimeContext,
    source: SessionSource,
    expected_peer: Option<ExpectedPeerIdentity>,
    listener_handle: Option<ListenerHandle>,
    session_state: SessionState,
    connection: Box<dyn TransportConnection>,
    // E20: force the directional-dedup bypass regardless of the bootstrap_only
    // heuristic below. Set by no-glare recovery dials (NAT-traversal / SOCKS
    // fallback) where the primary URI was unreachable and the peer is NOT
    // reciprocally dialing — so the canonical-direction session would never
    // materialise and the larger-node_id side would be wrongly stranded.
    bypass_directional_override: bool,
) -> Result<Option<AttachedDebugSession>> {
    let link_id = LinkId::new(runtime.next_link_id.fetch_add(1, Ordering::Relaxed));
    let peer = connection.peer_meta().clone();
    let transport = peer.uri.to_string();
    let remote_addr = peer.remote_addr.map(|addr| addr.to_string());
    let description = peer.description.clone();

    runtime.logger.debug(
        "handshake.start",
        format!("link_id={} source={}", link_id, source),
    );

    // Clone QUIC's DATAGRAM side channel before consuming the transport into
    // its primary byte stream. Non-QUIC transports return None and preserve
    // the ordered-stream-only behavior exactly.
    let quic_datagrams = connection.quic_datagrams();
    // Own the raw transport before any await, including prefix sniffing. A
    // verified handoff/parallel binding below explicitly adopts it; every
    // other cancellation/refusal closes this exact connection.
    let mut quic_owner = super::session_guard::CanonicalQuicOwner::new(quic_datagrams.clone());
    let parallel_quic = connection.parallel_quic();
    let parallel_ordered = connection.parallel_stream();
    let stream_binding = connection.stream_channel_binding();
    let mut stream = match connection.into_stream() {
        Ok(stream) => stream,
        Err(err) => {
            return Err(NodeError::Transport(err));
        }
    };

    // On inbound connections, peek the first 24 bytes before kicking off
    // the OVL1 handshake.  If they form a `SessionMsg::HandoffAttach`
    // header and the HMAC verifies against a pending handoff in
    // `handoff_registry`, this socket is the warm-standby continuation of
    // an existing session — we push it into the matching runner's
    // `swap_rx` and return without touching handshake.  Otherwise
    // `peek_and_dispatch` hands us back a `PrefixedStream` that replays
    // the peeked bytes so the handshake sees its normal input.
    if matches!(source, SessionSource::Inbound(_)) {
        use crate::runtime::handoff::{PeekOutcome, peek_and_dispatch};
        let peek_timeout_secs = veil_proto::budget::HANDSHAKE_TIMEOUT_SECS;
        match peek_and_dispatch(
            stream,
            &runtime.handoff.registry,
            &runtime.handoff.swap_registry,
            peek_timeout_secs,
        )
        .await
        {
            PeekOutcome::HandoffBound => {
                quic_owner.disarm_after_adoption();
                runtime.logger.info(
                    "session.handoff.accept_bound",
                    format!(
                        "link_id={} source={} bound to existing session via HandoffAttach",
                        link_id, source
                    ),
                );
                return Ok(None);
            }
            PeekOutcome::Handshake(new_stream) => {
                stream = new_stream;
            }
            PeekOutcome::Drop(reason) => {
                return Err(NodeError::Handshake(format!(
                    "handoff peek rejected connection: {reason}"
                )));
            }
        }
    }

    // Shared encrypted listeners dispatch generic siblings through a live parent.
    // No new peer, OVL1 handshake or canonical IP slot is created for a child.
    if matches!(source, SessionSource::Inbound(_)) {
        use veil_session::runner::ParallelPeekOutcome;
        match runtime
            .handoff
            .parallel
            .peek_and_dispatch_with_binding(stream, quic_datagrams.clone(), stream_binding)
            .await
        {
            ParallelPeekOutcome::Bound => {
                quic_owner.disarm_after_adoption();
                return Ok(None);
            }
            ParallelPeekOutcome::Handshake(new_stream) => stream = new_stream,
            ParallelPeekOutcome::Drop(reason) => {
                return Err(NodeError::Handshake(format!(
                    "parallel peek rejected connection: {reason}"
                )));
            }
        }
    }

    // Per-source-IP session limit — applies only to inbound connections.
    let source_ip: Option<std::net::IpAddr> = if matches!(source, SessionSource::Inbound(_)) {
        peer.remote_addr.map(|sa| sa.ip())
    } else {
        None
    };
    if let Some(ip) = source_ip
        && let Err(err) = check_and_reserve_ip_slot(&runtime, ip, link_id)
    {
        if let Some(handle) = &quic_datagrams {
            handle.close();
        }
        drop(stream);
        return Err(err);
    }

    // Arm the RAII guard so a future cancellation between
    // `check_and_reserve_ip_slot` and `SessionGuard` construction cannot
    // leak the slot.
    let mut _ip_slot_guard =
        source_ip.map(|ip| IpSlotGuard::arm(ip, Arc::clone(&runtime.sessions_per_ip)));

    // `pending_peer_state` is derived during the handshake but published —
    // per-peer caches and the `session_registry` entry alike — only after the
    // accept gates pass (audit cycle-9 CRIT-6, and the caches likewise).
    let (remote_identity, pending_peer_state, authenticated_resume_parent) = {
        let role = runtime.dispatcher.role;
        let mlkem_ek_bytes: Vec<u8> = runtime.identity.mlkem_keys.current_ek().to_vec();
        let capture_tx = Arc::clone(&runtime.dispatcher.capture_tx);
        let local_id: [u8; 32] = *runtime.identity.local_identity.node_id.as_bytes();
        // Metadata-only, operator-gated stage observations. A TX event means
        // write/flush completed locally; RX means a decoded frame reached this
        // hook, not that its identity/proof has already been authenticated.
        // Never log the body, its size, remote identity or transport address.
        let stage_started =
            veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
        let stage_logger = Arc::clone(&runtime.logger);
        if stage_started.is_some() {
            stage_logger.info(
                "handshake.stage.begin",
                format!("link_id={link_id} source={source}"),
            );
        }
        let hs_capture = move |inbound: bool,
                               family: u8,
                               msg_type: u16,
                               body: &[u8],
                               peer_id: [u8; 32]| {
            if let Some(started) = stage_started {
                stage_logger.info(
                        "handshake.stage.frame",
                        format!("link_id={link_id} rx={inbound} family={family} msg={msg_type} elapsed_ms={}", started.elapsed().as_millis()),
                    );
            }
            let guard = lock!(capture_tx);
            if let Some(ref tx) = *guard {
                let ts_us = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_micros() as u64;
                let ev = veil_dispatcher::CaptureEvent::new_truncated(
                    ts_us,
                    inbound,
                    peer_id,
                    local_id,
                    family,
                    msg_type,
                    body.len() as u32,
                    body,
                    false, // not e2e_plaintext
                );
                let _ = tx.send(ev);
            }
        };
        let known_remote_id: Option<[u8; 32]> = handshake_remote_id(source, expected_peer.as_ref());
        // Session-resumption fast-path. RE-ENABLED (audit cycle-2): the prior
        // CRITICAL — resumption restored the ORIGINAL session's tx/rx keys into a
        // counter-0 `SessionCipher`, repeating the original session's exact
        // (key, nonce) per frame — is now closed at the handshake layer.
        // Resumption derives FRESH keys via `veil_crypto::session_kdf::
        // derive_resume_keys` from the original keys + a per-resumption nonce
        // minted by EACH side (carried in the HELLO and the ATTACH trailer), so
        // every resumed session has unique keys even if one peer reuses its
        // nonce. A peer that sends a ticket WITHOUT a resume nonce is NOT resumed
        // (the handshake falls back to the full path), so the fix is atomic.
        //
        // Outbound: replay any stored ticket for this peer (the initiator mints
        // its own nonce internally). Inbound: offer the issuer so a presented
        // ticket can be verified (the responder mints + returns its nonce).
        // Fast resumption predates per-session capability persistence and
        // therefore synthesizes `remote_capabilities.flags = 0`. On QUIC that
        // would permanently hide the newly negotiated realtime DATAGRAM lane
        // after the first reconnect. Force the ordinary authenticated
        // capabilities exchange whenever this transport exposes DATAGRAMs;
        // TCP/obfs4/TLS keep their existing 1-RTT fast path unchanged. A future
        // versioned ticket can carry capability flags and remove this gate.
        // Tickets skip the device delegation proof. When using witnessed
        // time, re-check that proof on every newly admitted connection.
        let publication_time = runtime.identity.publication_time.as_deref();
        let sovereign_current = runtime.identity.sovereign_identity.get();
        let now_unix_secs = veil_identity::certificate_clock::now();
        let allow_fast_resumption = quic_datagrams.is_none()
            && publication_time.is_none()
            && sovereign_current.as_ref().is_none_or(|sov| {
                let doc = &sov.document;
                (doc.issued_at_unix..doc.valid_until_unix).contains(&now_unix_secs)
                    && doc
                        .identity_keys
                        .get(usize::from(sov.sig_key_idx))
                        .is_some_and(|key| {
                            (key.valid_from_unix..key.valid_until_unix).contains(&now_unix_secs)
                        })
            });
        let (resume_ticket, ticket_verifier) = match source {
            SessionSource::Outbound(_) => {
                let ticket = allow_fast_resumption
                    .then(|| {
                        known_remote_id
                            .and_then(|id| lock!(runtime.resumption.peer_tickets).get(&id).cloned())
                    })
                    .flatten();
                (ticket, None)
            }
            SessionSource::Inbound(_) => {
                let verifier =
                    allow_fast_resumption.then(|| Arc::clone(&runtime.resumption.ticket_issuer));
                (None, verifier)
            }
        };
        let hs_timeout = std::time::Duration::from_secs(veil_proto::budget::HANDSHAKE_TIMEOUT_SECS);
        // Read the CURRENT document from the shared cell (it advances when
        // the maintenance loop re-issues the delegation at half-validity);
        // the Arc binding keeps it alive for the borrow in the ctx below.
        let sovereign_ctx = sovereign_current.as_ref().map(|sov| SovereignHandshakeCtx {
            sovereign: sov.as_ref(),
            now_unix_secs,
            publication_time,
            local_mlkem_dk_seed: None,
        });
        let listener_advertisements: Vec<String> = {
            let state = lock_state(&runtime.state);
            state
                .listens
                .values()
                .filter(|l| l.active)
                .map(|l| {
                    if let Some(adv) = &l.advertise {
                        return adv.clone();
                    }
                    if let Some(addr) = &l.local_addr
                        && uri_has_port_zero(&l.transport)
                        && let Some(scheme) = uri_scheme(&l.transport)
                    {
                        return format!("{scheme}://{addr}");
                    }
                    l.transport.clone()
                })
                .collect()
        };
        let mut local_advertised_transports = Vec::with_capacity(8);
        let local_reflector_port = runtime
            .dispatcher
            .local_udp_reflector_port
            .load(std::sync::atomic::Ordering::Acquire);
        if let Some(advertisement) = veil_nat::udp_reflector_advertisement(local_reflector_port) {
            // The ATTACH transport list is capped at eight entries. Put the
            // service advertisement first so a many-listener Core cannot
            // accidentally trim it; TransportUri parsing deliberately skips
            // this reserved non-dial scheme in hot-standby selection.
            local_advertised_transports.push(advertisement);
        }
        // Share a small, de-duplicated sample learned from our other live
        // peers. This lets a reflector-only Core reach clients through their
        // normal bootstrap Core without putting its address in a seed bundle.
        // Only numeric public endpoints can be serialized by the helper.
        for endpoint in rlock!(runtime.dispatcher.peer_udp_reflectors)
            .values()
            .flatten()
            .copied()
        {
            let Some(advertisement) = veil_nat::udp_reflector_endpoint_advertisement(endpoint)
            else {
                continue;
            };
            if !local_advertised_transports.contains(&advertisement) {
                local_advertised_transports.push(advertisement);
            }
            if local_advertised_transports.len() == 4 {
                break;
            }
        }
        local_advertised_transports.extend(listener_advertisements);
        let discovery_mode = runtime.dispatcher.discovery_mode;
        let anonymity_relay_capable = runtime.anonymity.relay_capable;
        let dht_service = runtime.dispatcher.dht_service;
        let ban_list_arc = Arc::clone(&runtime.dispatcher.abuse.ban_list);
        let is_banned_fn = move |peer_id: [u8; 32]| -> bool {
            ban_list_arc
                .lock()
                .map(|g| g.is_banned(&peer_id))
                .unwrap_or(false)
        };
        // S3: peer's source SocketAddr (on the inbound side) drives the
        // outbound ATTACH frame's OBSERVED_ADDR_TLV — STUN-style auto-IP
        // discovery so remote learns its public address. Outbound side
        // doesn't emit (irrelevant: we initiated the dial and already know
        // our partner's address).
        let peer_observed_addr_for_attach = if matches!(source, SessionSource::Inbound(_)) {
            peer.remote_addr
        } else {
            None
        };
        let hs_result = tokio::time::timeout(
            hs_timeout,
            veil_transport::obfs4_tcp::with_outbound_session_open(
                matches!(source, SessionSource::Outbound(_)),
                perform_ovl1_handshake(
                    &mut stream,
                    &runtime.identity.local_identity,
                    role,
                    discovery_mode,
                    None,
                    Some(&mlkem_ek_bytes),
                    Some(&hs_capture),
                    known_remote_id,
                    resume_ticket,
                    ticket_verifier,
                    sovereign_ctx,
                    &local_advertised_transports,
                    anonymity_relay_capable,
                    dht_service,
                    Some(&is_banned_fn),
                    // P-Net Phase 2d: pass the loaded gate from
                    // SessionRuntimeContext. None when public-mode.
                    runtime.network_gate.as_deref(),
                    peer_observed_addr_for_attach,
                ),
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(veil_session::handshake::HandshakeError(format!(
                "handshake timed out after {}s (link_id={})",
                veil_proto::budget::HANDSHAKE_TIMEOUT_SECS,
                link_id,
            )))
        });
        if let Some(started) = stage_started {
            runtime.logger.info(
                "handshake.stage.end",
                format!(
                    "link_id={link_id} ok={} elapsed_ms={}",
                    hs_result.is_ok(),
                    started.elapsed().as_millis()
                ),
            );
            if let Some(handle) = &quic_datagrams {
                let stats = handle.path_stats();
                runtime.logger.info(
                    "handshake.stage.quic",
                    format!(
                        "link_id={link_id} udp_sent={} udp_received={} stream_sent={} stream_received={} acknowledgments={} lost={} pto={} in_flight={} retained={}",
                        stats.udp_sent, stats.udp_received, stats.stream_frames_sent,
                        stats.stream_frames_received, stats.acknowledgments_received,
                        stats.lost_packets, stats.pto_count, stats.in_flight_bytes,
                        stats.stream_retained_bytes,
                    ),
                );
            }
        }
        match hs_result {
            Ok(r) => {
                if !runtime.allowed_peer_algos.is_empty() {
                    let decoded = veil_cfg::SignatureAlgorithm::from_wire_byte(
                        r.remote_identity_payload.algo,
                    );
                    let accepted = decoded.is_some_and(|a| runtime.allowed_peer_algos.contains(&a));
                    if !accepted {
                        runtime.logger.warn(
                            "handshake.policy.algo_rejected",
                            format!(
                                "link_id={} peer_algo_byte=0x{:02x} decoded={:?} allow_list={:?}",
                                link_id,
                                r.remote_identity_payload.algo,
                                decoded,
                                runtime.allowed_peer_algos,
                            ),
                        );
                        let _ = stream.shutdown().await;
                        return Err(NodeError::Handshake(format!(
                            "peer algo {:?} (byte=0x{:02x}) not in operator allow-list {:?}",
                            decoded, r.remote_identity_payload.algo, runtime.allowed_peer_algos,
                        )));
                    }
                }
                // Derived only — nothing reaches a shared cache until
                // `commit` below the accept gates.
                let pending_peer_state = prepare_peer_handshake_state(&runtime, &r, &transport);
                // Read BEFORE the struct literal below moves fields out of `r`.
                let sovereign_node_id = r
                    .validated_sovereign_identity
                    .as_ref()
                    .map(|v| NodeId::from(v.node_id));
                let remote_discovery_mode = r.remote_capabilities.parse_discovery_mode();
                let remote_dht_service = r.remote_capabilities.dht_service();
                let mut udp_reflector_port = None;
                let mut shared_udp_reflectors = Vec::with_capacity(4);
                for advertisement in r
                    .remote_advertised_transports
                    .iter()
                    .filter_map(|value| veil_nat::parse_udp_reflector_advertisement(value))
                {
                    match advertisement {
                        veil_nat::UdpReflectorAdvertisement::PeerPort(port) => {
                            udp_reflector_port.get_or_insert(port);
                        }
                        veil_nat::UdpReflectorAdvertisement::Endpoint(endpoint) => {
                            if !shared_udp_reflectors.contains(&endpoint) {
                                shared_udp_reflectors.push(endpoint);
                            }
                            if shared_udp_reflectors.len() == 4 {
                                break;
                            }
                        }
                    }
                }
                (
                    RemoteHandshakeInfo {
                        node_id: r.node_id,
                        public_key: r.public_key,
                        nonce: r.nonce,
                        algo: veil_cfg::SignatureAlgorithm::from_wire_byte(
                            r.remote_identity_payload.algo,
                        ),
                        session_keys: r.session_keys,
                        remote_discovery_mode,
                        remote_dht_service,
                        remote_caps_stated: r.remote_caps_stated,
                        supports_realtime_datagrams: r
                            .remote_capabilities
                            .supports_realtime_datagrams(),
                        supports_realtime_rekey: r.remote_capabilities.supports_realtime_rekey(),
                        supports_datagram_flows: r.remote_capabilities.supports_datagram_flows(),
                        supports_circuit_datagrams: r
                            .remote_capabilities
                            .supports_circuit_datagrams(),
                        supports_neutral_forward_datagrams: r
                            .remote_capabilities
                            .supports_neutral_forward_datagrams(),
                        supports_realtime_forward_lifetime: r.remote_caps_stated
                            && r.remote_capabilities.supports_realtime_forward_lifetime(),
                        supports_parallel_quic: r.remote_capabilities.supports_parallel_quic(),
                        supports_shared_parallel_quic: r
                            .remote_capabilities
                            .supports_shared_parallel_quic(),
                        supports_duplex_parallel_quic: r
                            .remote_capabilities
                            .supports_duplex_parallel_quic(),
                        supports_parallel_ordered: r
                            .remote_capabilities
                            .supports_parallel_ordered(),
                        supports_reliable_parallel: r
                            .remote_capabilities
                            .supports_reliable_parallel(),
                        supports_reliable_delivery: r
                            .remote_capabilities
                            .supports_reliable_delivery(),
                        supports_reliable_direct_app: r
                            .remote_capabilities
                            .supports_reliable_direct_app(),
                        supports_auxiliary_records: r
                            .remote_capabilities
                            .supports_auxiliary_records(),
                        supports_auxiliary_app_streams: r
                            .remote_capabilities
                            .supports_auxiliary_app_streams(),
                        supports_auxiliary_only: r.remote_capabilities.supports_auxiliary_only(),
                        sovereign_node_id,
                        udp_reflector_port,
                        shared_udp_reflectors,
                    },
                    pending_peer_state,
                    r.authenticated_resume_parent,
                )
            }
            Err(err) => {
                runtime.logger.warn(
                    "handshake.failure",
                    format!("link_id={} source={} error={}", link_id, source, err),
                );
                if let Some(metrics) = &runtime.metrics {
                    metrics.inc_session_handshake_failures();
                }
                if matches!(source, SessionSource::Inbound(_))
                    && let Some(ip) = source_ip
                    && veil_abuse::scanner_shield::is_pre_protocol_garbage(&err.to_string())
                    && runtime.scanner_shield.record_garbage_failure(ip)
                {
                    runtime.logger.warn(
                        "scanner_shield.banned",
                        format!("ip={} reason=invalid_magic_threshold", ip),
                    );
                }
                let _ = stream.shutdown().await;
                return Err(err.into());
            }
        }
    };

    runtime.logger.debug(
        "handshake.success",
        format!(
            "link_id={} source={} node_id={}",
            link_id, source, remote_identity.node_id
        ),
    );

    if let Some(ref expected_peer) = expected_peer {
        match verify_remote_peer_identity(&remote_identity, expected_peer) {
            Ok(()) => {
                // NOT WRITTEN DOWN HERE, and that is the point.
                //
                // This used to record the proof, on the reading that nothing
                // outside the snapshot restore ever put anything into
                // `handshaked` — so a peer learned at a meeting point was
                // never persisted and every cold start walked the rendezvous
                // again. The reading was wrong: the insert further down this
                // same function has been there all along, and it is the one
                // whose return value decides whether to WRITE THE FILE.
                //
                // So this line did not add a proof, it consumed one. The set
                // already held the id by the time that insert ran, `insert`
                // returned false, `newly_proven` was false, and the first peer
                // this node reached was never written out — the precise
                // failure it was added to fix, moved one step later
                // (report24 RUNTIME-1).
                //
                // One decision, at the point that has the whole answer: after
                // the listener's allowlist has accepted the peer, which is
                // where "we actually reached them" becomes true.
            }
            Err(PeerVerificationError::IdentityMismatch(message)) => {
                // WHAT THE PEER PROVED, beside what we expected.
                //
                // Without this the message names two ids and neither of them
                // is the one that would settle the question: a sovereign
                // install proves its DEVICE key on the wire while an endpoint
                // invite names the IDENTITY, so a legitimate peer and an
                // impostor produce the same line. Saying whether a sovereign
                // proof arrived — and whose — is what tells them apart.
                runtime.logger.warn(
                    "peer.identity_mismatch",
                    format!(
                        "peer_id={} link_id={} source={} sovereign_proof={} error={}",
                        expected_peer.peer_id,
                        link_id,
                        source,
                        match remote_identity.sovereign_node_id {
                            Some(id) => format!("{id}"),
                            None => "absent".to_owned(),
                        },
                        message
                    ),
                );
                if let Some(metrics) = &runtime.metrics {
                    metrics.inc_outbound_connect_failures();
                }
                if remote_identity.node_id == runtime.identity.local_identity.node_id
                    && (APP_ADDED_BASE..HTTPS_SEEDS_BASE).contains(&expected_peer.peer_id.get())
                {
                    let _ = stream.shutdown().await;
                    return Err(NodeError::ContactEndpointIsLocal);
                }
                // A DISCOVERED record whose address now answers as a different
                // node is a fossil: that identity is not there any more, and no
                // number of retries will bring it back. It stays in the map
                // otherwise, so the reconnect scheduler dials it forever —
                // observed on a production seed, which had two records for one
                // transport (the node had been redeployed with a new identity)
                // and warned on every reconnect for days.
                //
                // Only what we learned OURSELVES. An operator's `[[peers]]`
                // line is not ours to delete: a stranger answering at a
                // configured address is a security signal, and the right
                // response there is exactly what happens now — refuse, shout,
                // and leave the operator's file alone. Bootstrap entries stay
                // too; they are the operator's list of ways in.
                let dropped_node_id = {
                    let mut state = lock_state(&runtime.state);
                    match state.peers.get(&expected_peer.peer_id) {
                        Some(entry) if identity_mismatch_removes_row(entry, expected_peer) => {
                            let node_id = *entry.node_id.as_bytes();
                            state.peers.remove(&expected_peer.peer_id);
                            // Out of the proof set as well, or the next
                            // snapshot writes it back the moment anything else
                            // re-adds the id.
                            state.handshaked.remove(&node_id);
                            Some(node_id)
                        }
                        _ => None,
                    }
                };
                if let Some(node_id) = dropped_node_id {
                    runtime.logger.info(
                        "peer.discovered_dropped",
                        format!(
                            "peer_id={} node_id={} reason=identity_mismatch — the \
                             address answers as someone else now",
                            expected_peer.peer_id,
                            node_id
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>()
                        ),
                    );
                    let config_path = runtime.config_path.clone();
                    let state_for_persist = Arc::clone(&runtime.state);
                    tokio::task::spawn_blocking(move || {
                        persistence::persist_discovered_peers(&state_for_persist, &config_path);
                    });
                }
                let _ = stream.shutdown().await;
                return Err(NodeError::Handshake(message));
            }
            Err(PeerVerificationError::NonceMismatch) => {
                let new_nonce = remote_identity.nonce.clone();
                runtime.logger.info(
                    "peer.nonce_updated",
                    format!(
                        "peer_id={} link_id={} source={} old={} new={}",
                        expected_peer.peer_id, link_id, source, expected_peer.nonce, new_nonce,
                    ),
                );
                // THE SAME ROW, OR NOTHING (report17 V17-L3). The slot may
                // hold a different peer by now — an endpoint refresh, or an
                // eviction and a rediscovery — and this used to write the
                // relearned nonce into whatever was there, handing one peer's
                // anti-sybil nonce to another. The identity-mismatch arm above
                // has carried this check since report16 V16-M6; the nonce arm
                // did not.
                let wrote_nonce = {
                    let mut state = lock_state(&runtime.state);
                    match state.peers.get_mut(&expected_peer.peer_id) {
                        Some(entry) if row_is_still_the_one_dialled(entry, expected_peer) => {
                            entry.nonce = new_nonce.clone();
                            true
                        }
                        _ => false,
                    }
                };
                if wrote_nonce {
                    let config_path = runtime.config_path.clone();
                    let peer_key_for_persist = expected_peer.public_key.clone();
                    let nonce_for_persist = new_nonce;
                    let state_for_persist = Arc::clone(&runtime.state);
                    tokio::task::spawn_blocking(move || {
                        // audit V-03/V-05: a relearned peer nonce is state we
                        // picked up off the wire, not policy the operator
                        // wrote, so it goes to the runtime-state sidecar. It
                        // used to be written back into `config.toml`, which
                        // invalidated the operator's signature and made the
                        // next enforced boot refuse to start. Keyed by public
                        // key, not `peer_id`: peer ids are positional and an
                        // operator reordering `[[peers]]` would otherwise hand
                        // this nonce to a different peer.
                        let _ = veil_cfg::runtime_state::record_peer_nonce(
                            &config_path,
                            &peer_key_for_persist,
                            &nonce_for_persist,
                        );
                        persistence::persist_discovered_peers(&state_for_persist, &config_path);
                    });
                } else {
                    // Not a refusal: the remote proved who it is and the
                    // session is fine. What cannot be done is filing its nonce
                    // against a row that belongs to somebody else, so the
                    // write and its persist are skipped and the handshake
                    // carries on.
                    runtime.logger.info(
                        "peer.nonce_stale_row",
                        format!(
                            "peer_id={} link_id={} — the slot holds a different row now, \
                             so the relearned nonce was not written",
                            expected_peer.peer_id, link_id,
                        ),
                    );
                }
            }
        }
    }

    let matched_peer_id = {
        let state = lock_state(&runtime.state);
        match source {
            SessionSource::Inbound(_) => match_configured_peer(&state, &remote_identity),
            SessionSource::Outbound(peer_id) => Some(peer_id),
        }
    };

    if let Some(peer_id) = matched_peer_id
        && matches!(source, SessionSource::Inbound(_))
    {
        runtime.logger.debug(
            "session.peer_matched",
            format!("link_id={} source={} peer_id={}", link_id, source, peer_id),
        );
    }

    // **Phase 4 allowlist check**: for inbound connections, if the
    // hitting listener has a non-empty `allowlist_node_ids` config, the
    // remote peer's node_id MUST be present.  Independent of PSK/TLS —
    // raises the bar even if those credentials leak.  Outbound
    // connections skip this check (we already validated identity through
    // configured `peer_pubkey`).
    if let (SessionSource::Inbound(_), Some(handle)) = (&source, listener_handle) {
        let remote_nid_hex: String = remote_identity
            .node_id
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let allowlist_check = {
            let state = lock_state(&runtime.state);
            state.listens.values().find_map(|entry| {
                if entry.listener_handle == Some(handle) {
                    Some(entry.allowlist_node_ids.clone())
                } else {
                    None
                }
            })
        };
        if let Some(allowlist) = allowlist_check
            && !allowlist.is_empty()
            && !allowlist
                .iter()
                .any(|hex| hex.eq_ignore_ascii_case(&remote_nid_hex))
        {
            let _ = stream.shutdown().await;
            runtime.logger.info(
                "session.allowlist_reject",
                format!(
                    "link_id={} listener_handle={} remote_node_id={} — not in listener allowlist",
                    link_id, handle, remote_nid_hex,
                ),
            );
            return Err(NodeError::Handshake(format!(
                "remote node {} not in listener {} allowlist — rejected link_id={}",
                remote_nid_hex, handle, link_id,
            )));
        }
    }

    // OVL1 is done and the listener's allowlist (if any) accepted this peer:
    // this is the moment we know the endpoint we hold for them actually
    // works. `persist_discovered_peers` writes only peers that reach this
    // line, so gossip we never dialled — or dialled and never reached —
    // stops being handed to the next cold start as a bootstrap candidate.
    let newly_proven = lock_state(&runtime.state)
        .handshaked
        .insert(*remote_identity.node_id.as_bytes());
    if newly_proven {
        // And write it out here. The only other caller on this path is the
        // nonce-relearn branch above, which fires rarely; without this a peer
        // we just reached would wait for the next peer-exchange round to be
        // recorded, and a node that gets little gossip — a phone — could keep
        // an empty cache and cold-start with nothing but the builtin seeds.
        // Guarded on `newly_proven` so a reconnect to a peer already in the
        // file does not rewrite it.
        let state_for_persist = Arc::clone(&runtime.state);
        let config_path = runtime.config_path.clone();
        tokio::task::spawn_blocking(move || {
            persistence::persist_discovered_peers(&state_for_persist, &config_path);
        });
    }

    // The receiving leaf chooses which unsolicited updates it wants. A
    // desktop leaf can generate the same gossip as a core, so honor this
    // preference on both without changing how either node answers a query.
    let peer_requests_reduced_gossip = pending_peer_state.entry.remote_role == RemoteRole::Leaf
        && remote_identity.remote_caps_stated
        && pending_peer_state
            .entry
            .remote_capabilities
            .requests_reduced_route_gossip();
    let local_mobile_leaf = cfg!(any(target_os = "android", target_os = "ios"))
        && runtime.dispatcher.role == NodeRole::Leaf
        && !runtime.dispatcher.dht_service;

    let (reserved_outbox_rx, referral_session) = {
        // Hard-reject only when even the referral headroom above the data cap
        // is full; otherwise accept (a session at/above max_concurrent is a
        // transient referral — the establish-time peer-gossip steers the
        // client to freer nodes rather than stranding it).
        let at_limit = {
            lock!(runtime.live_sessions).len()
                >= runtime
                    .defaults
                    .max_concurrent
                    .saturating_add(runtime.defaults.referral_headroom)
        };
        let remote_nid = *remote_identity.node_id.as_bytes();
        let session_owner = remote_identity.session_keys.session_id;
        if lock!(runtime.dispatcher.abuse.ban_list).is_banned(&remote_nid) {
            let _ = stream.shutdown().await;
            runtime.logger.debug(
                "session.banned",
                format!(
                    "link_id={} node_id={} — banned peer rejected",
                    link_id,
                    veil_util::hex_short(&remote_nid),
                ),
            );
            return Err(NodeError::Handshake(format!(
                "banned peer {} — rejected link_id={}",
                veil_util::hex_short(&remote_nid),
                link_id,
            )));
        }
        if at_limit {
            let _ = stream.shutdown().await;
            return Err(NodeError::Handshake(format!(
                "session limit reached ({} concurrent sessions); rejecting link_id={}",
                runtime.defaults.max_concurrent, link_id,
            )));
        }
        // Atomic cap+dup+reserve with deterministic direction policy.
        //
        // The legacy `try_register_unique` had a symmetric race: when both
        // peers A and B dialed each other simultaneously, both completed
        // handshake → both saw "duplicate" on inbound → both rejected →
        // BOTH sides killed their outbounds (peer closed our outbound
        // FROM ITS OWN inbound rejection).  Net: 0 sessions, immediate
        // reconnect storm.
        //
        // Phase E20 fix: `try_register_directional` enforces a deterministic
        // policy — for pair (A, B) with hex(A) < hex(B), the A→B connection
        // survives.  Smaller node accepts only its outbound; larger node
        // accepts only its inbound.  Both sides converge on the same
        // surviving TCP connection without an explicit negotiation step.
        let remote_nid = *remote_identity.node_id.as_bytes();
        let local_nid = *runtime.identity.local_identity.node_id.as_bytes();
        let new_is_outbound = matches!(source, SessionSource::Outbound(_));
        // Source of the matched peer record (if any). Drives BOTH the directional
        // bypass and reconnect-eviction eligibility below: Configured/Bootstrap is
        // the mutually-dialing mesh; Exchanged/Autodiscovered is a LEARNED peer we
        // may be unable to dial back (e.g. a NAT'd client behind symmetric NAT).
        let matched_source = matched_peer_id
            .and_then(|pid| lock_state(&runtime.state).peers.get(&pid).map(|e| e.source));
        // E20 directional-dedup is only sound when BOTH peers may dial each
        // other (real glare). Bypass it for one-sided connections, otherwise
        // the larger-node_id side is stranded at zero sessions:
        //   * outbound to a bootstrap — it has no prior knowledge of us and
        //     never dials back (observed: any node whose node_id sorted after
        //     every bootstrap node_id could never join the mesh);
        //   * inbound from a learned/no-record peer — we will never dial them,
        //     so no glare is possible. See `inbound_bypasses_directional`; the
        //     configured mesh (Configured/Bootstrap) still gets the tiebreak.
        let bypass_directional = bypass_directional_override
            || if new_is_outbound {
                matched_peer_id
                    .map(|pid| {
                        lock_state(&runtime.state)
                            .peers
                            .get(&pid)
                            .is_some_and(outbound_row_bypasses_directional)
                    })
                    .unwrap_or(false)
            } else {
                inbound_bypasses_directional(matched_source)
            };
        // A LEARNED inbound (a NAT'd client re-dialing) may EVICT a stale
        // same-node_id session instead of being deduped against it. The peer only
        // reconnects once ITS side abandoned the old link, so latest-wins is
        // correct AND immediately releases an M5 zombie's tx (otherwise every
        // reconnect is deduped until the liveness ceiling reaps it). Gated by the
        // SAME `inbound_bypasses_directional` classifier (6d390ef) that excludes
        // the mutually-dialing mesh, so this cannot reintroduce the seed-mesh
        // glare loop that the un-gated replace-on-dedup caused (reverted f053067).
        let evict_stale_on_dedup =
            !new_is_outbound && inbound_may_replace_live_session(matched_source);
        let reserved_outbox_rx = {
            let mut reg = runtime
                .session_tx_registry
                .write()
                .unwrap_or_else(|p| p.into_inner());
            // A revocation can arrive after the earlier handshake check.
            // Check again under the registry lock used to retire senders.
            if lock!(runtime.dispatcher.abuse.ban_list).is_banned(&remote_nid) {
                return Err(NodeError::Handshake(format!(
                    "banned peer {} — rejected link_id={}",
                    veil_util::hex_short(&remote_nid),
                    link_id,
                )));
            }
            // Independent discovery sources may have dialled before any of
            // them registered. Check the target under the same lock that
            // publishes the next sender. Learned fallback reconnects keep
            // this target, while explicit connections do not set one.
            if runtime.discovery_peer_target.is_some_and(|count| {
                super::discovery::mobile_fallback_target_met(
                    &reg,
                    &runtime.anonymity.recipient_registrations.borrow(),
                    count,
                    *runtime.mobile.discovery_economy.borrow(),
                )
            }) {
                return Err(NodeError::DiscoveryPeerTargetMet);
            }
            // A one-sided mobile Leaf is normally absent from a Core's dial
            // rows. Its old half-open link used to reject even an authenticated
            // resume until the reaper noticed it. The verified ticket may
            // replace ONLY its exact predecessor, not whichever session happens
            // to own the peer now. Scope this independently of learned-peer
            // eviction: mesh/scheduled rows and plain unknown handshakes keep
            // their existing first-wins policy.
            let resumed_predecessor = !new_is_outbound
                && unknown_leaf_resume_may_replace(
                    runtime.dispatcher.role,
                    pending_peer_state.entry.remote_role,
                    matched_source,
                )
                && authenticated_resume_parent
                    .as_ref()
                    .is_some_and(|parent| reg.owns_live_session(&remote_nid, parent));
            let evict_open = evict_stale_on_dedup || resumed_predecessor;
            let evicted_open = evict_open && reg.has_session(&remote_nid);
            let rx = reg.try_register_directional(
                remote_nid,
                &local_nid,
                new_is_outbound,
                bypass_directional,
                evict_open,
                session_owner,
            );
            if rx.is_some() {
                let entry = &pending_peer_state.entry;
                reg.set_direct_app_chunks_owned(
                    &remote_nid,
                    &session_owner,
                    entry.remote_capabilities.supports_direct_app_chunks(),
                );
                reg.set_route_gossip_owned(
                    &remote_nid,
                    &session_owner,
                    peer_requests_reduced_gossip,
                    remote_identity.remote_caps_stated
                        && entry.remote_capabilities.supports_reduced_route_gossip(),
                );
                reg.set_compact_circuit_keepalive_owned(
                    &remote_nid,
                    &session_owner,
                    remote_identity.remote_caps_stated
                        && entry
                            .remote_capabilities
                            .supports_compact_circuit_keepalive(),
                );
                if runtime.dispatcher.app_registry.peer_revocations_enabled()
                    && pending_peer_state
                        .entry
                        .remote_capabilities
                        .supports_pnet_route_pressure()
                {
                    reg.enable_route_pressure_owned(&remote_nid, &session_owner);
                }
            }
            if evicted_open && rx.is_some() {
                let (event, reason) = if resumed_predecessor {
                    (
                        "session.resume_replace",
                        "authenticated leaf resume replaced its exact predecessor",
                    )
                } else {
                    (
                        "session.reconnect_evict",
                        "learned inbound reconnect evicted a stale session's tx (fast M5-zombie clear)",
                    )
                };
                runtime.logger.info(
                    event,
                    format!("node_id={} — {reason}", veil_util::hex_short(&remote_nid),),
                );
            }
            rx
        };
        let reserved_outbox_rx = match reserved_outbox_rx {
            Some(rx) => rx,
            None => {
                let _ = stream.shutdown().await;
                let direction = if matches!(source, SessionSource::Outbound(_)) {
                    "outbound"
                } else {
                    "inbound"
                };
                runtime.logger.info(
                    "session.dedup",
                    format!(
                        "link_id={} node_id={} direction={} — duplicate session rejected",
                        link_id,
                        veil_util::hex_short(&remote_nid),
                        direction,
                    ),
                );
                return Err(NodeError::Handshake(format!(
                    "{DUPLICATE_SESSION} to node {} — rejected link_id={}",
                    veil_util::hex_short(&remote_nid),
                    link_id,
                )));
            }
        };
        // Authoritative cap check INSIDE the same critical section as the
        // insert. The early `at_limit` read above is only a fast-path: it and
        // the insert took the `live_sessions` lock separately, so N concurrent
        // handshakes could each observe room before any of them inserted and
        // collectively overshoot `max_concurrent`. Re-checking under the insert
        // lock closes that TOCTOU. The `!Send` guard must not span the reject
        // path's `.await`, so decide-and-insert under the lock, then handle the
        // over-limit branch (rollback + shutdown) after the lock scope closes.
        let inserted_count = {
            let mut sessions = lock!(runtime.live_sessions);
            if sessions.len()
                >= runtime
                    .defaults
                    .max_concurrent
                    .saturating_add(runtime.defaults.referral_headroom)
            {
                None
            } else {
                sessions.insert(
                    link_id,
                    SessionInfo {
                        link_id,
                        node_id: Some(remote_identity.node_id),
                        sovereign_node_id: remote_identity.sovereign_node_id,
                        nonce: Some(remote_identity.nonce.clone()),
                        matched_peer_id,
                        source,
                        listener_handle,
                        state: session_state,
                        transport,
                        remote_addr,
                        description,
                    },
                );
                Some(sessions.len())
            }
        };
        let new_count = match inserted_count {
            Some(n) => n,
            None => {
                // Over cap: roll back the directional reservation we took above
                // (we own it — `try_register_directional` returned `Some`).
                runtime
                    .session_tx_registry
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .unregister_owned(&remote_nid, &session_owner);
                let _ = stream.shutdown().await;
                return Err(NodeError::Handshake(format!(
                    "session limit reached ({} concurrent sessions); rejecting link_id={}",
                    runtime.defaults.max_concurrent, link_id,
                )));
            }
        };
        let count_u16 = new_count.min(u16::MAX as usize) as u16;
        runtime.event_bus.publish(veil_proto::EventPayload {
            kind: veil_proto::event_kind::SESSIONS_CHANGED,
            payload: count_u16.to_be_bytes().to_vec(),
        });
        // referral = accepted past the data cap (into the headroom only).
        (
            reserved_outbox_rx,
            new_count > runtime.defaults.max_concurrent,
        )
    };
    // All accept gates (identity-mismatch / allowlist / banned / at-limit /
    // dedup / over-cap) have passed — NOW publish everything this handshake
    // learned about the peer, and register the session in `session_registry`
    // (audit cycle-9 CRIT-6). Every reject path above this point drops
    // `pending_peer_state` without committing, so a rejected peer leaves no
    // trace in the per-peer caches and evicts nothing from them. The matching
    // SessionGuard below removes the registry entry on session end.
    let peer_node_id = remote_identity.node_id.as_bytes();
    let membership_expires = pending_peer_state
        .membership_cert
        .as_ref()
        .filter(|cert| cert.member_node_id == *peer_node_id)
        .map(|cert| cert.valid_until_unix);
    let session_entry = pending_peer_state.commit(&runtime);
    // Which DEVICE of the peer this session ends at, for the resumption ticket
    // the inbound spawner is about to mint. Read before the entry moves into
    // the registry.
    let peer_instance_id = session_entry
        .validated_sovereign_identity
        .as_ref()
        .map(|v| v.active_instance_id);
    lock!(runtime.session_registry).insert(session_entry);
    // The list count is published before the handshake is committed.
    // Publish usable session admission separately, after commitment and
    // while this exact owner still holds its open TX registration.
    if session_state == SessionState::Active && !referral_session {
        let registry = runtime
            .session_tx_registry
            .read()
            .unwrap_or_else(|p| p.into_inner());
        if registry.owns_live_session(
            remote_identity.node_id.as_bytes(),
            &remote_identity.session_keys.session_id,
        ) {
            let event = if membership_expires.is_some() {
                veil_proto::EventPayload {
                    kind: veil_proto::event_kind::PNET_SESSION_ADMITTED,
                    payload: peer_node_id.to_vec(),
                }
            } else {
                veil_proto::EventPayload {
                    kind: veil_proto::event_kind::SESSION_ADMITTED,
                    payload: Vec::new(),
                }
            };
            runtime.event_bus.publish(event);
        }
    }
    // A peer may reconnect just after a device was revoked. It missed the
    // reload-time notice and its warm certificate cache can still endorse the
    // removed device. Queue the CURRENT local document at session admission;
    // the receiver verifies and checkpoints
    // it through the ordinary discovery/authorization path. Rejected handshakes
    // above this point disclose nothing and enqueue nothing.
    if let Some(identity) = runtime.identity.sovereign_identity.get() {
        crate::identity_local::publisher_dht::notify_new_identity_verifier(
            &runtime.session_tx_registry,
            peer_node_id,
            &identity.document,
        );
        // Private peers commonly start exchanging tunnel traffic as soon as
        // the session is admitted. Supply the published key beside the
        // document so the receiver can resolve the exact instance locally.
        // Both records go through the receiver's existing DHT and cert checks.
        if runtime.network_gate.is_some()
            && session_state == SessionState::Active
            && !referral_session
            && let Some(expires) = membership_expires
            && let Some(ratchet) = runtime
                .dispatcher
                .crypto
                .ratchet
                .as_ref()
                .and_then(|runtime| runtime.identity())
            && let Some(frame) =
                crate::identity_local::publisher_dht::local_instance_certificate_notice(
                    &runtime.dispatcher.dht,
                    &identity,
                    &ratchet,
                    veil_util::unix_secs_now_u64(),
                )
        {
            let registry = rlock!(runtime.session_tx_registry);
            let bans = lock!(runtime.dispatcher.abuse.ban_list);
            if (expires == 0 || veil_util::unix_secs_now_u64() < expires)
                && !bans.is_banned(peer_node_id)
            {
                let _ = registry.send_to_owned_result(
                    peer_node_id,
                    &remote_identity.session_keys.session_id,
                    veil_proto::priority::INTERACTIVE,
                    frame,
                );
            }
        }
    }
    runtime.logger.info(
        "session.open",
        format!(
            "link_id={} source={} state={} node_id={}",
            link_id, source, session_state, remote_identity.node_id
        ),
    );
    // Local diagnosis of carrier availability versus authenticated peer
    // permission. A connection handle alone does not prove that auxiliary
    // channels can be opened; old peers must retain their ordered fallback.
    // This records no application role, priority, address or wire metadata.
    runtime.logger.info(
        "session.channels_offered",
        format!(
            "link_id={} caps_stated={} quic_available={} ordered_available={} peer_datagrams={} peer_flows={} peer_rotates={} peer_parallel_quic={} peer_shared_quic={} peer_duplex_quic={} peer_parallel_ordered={} peer_reliable_parallel={}",
            link_id,
            remote_identity.remote_caps_stated,
            quic_datagrams.is_some(),
            parallel_ordered.is_some(),
            remote_identity.supports_realtime_datagrams,
            remote_identity.supports_datagram_flows,
            remote_identity.supports_realtime_rekey,
            remote_identity.supports_parallel_quic,
            remote_identity.supports_shared_parallel_quic,
            remote_identity.supports_duplex_parallel_quic,
            remote_identity.supports_parallel_ordered,
            remote_identity.supports_reliable_parallel,
        ),
    );
    // Notify reputation tracker of session open, keyed on sovereign node_id.
    // The session was just registered above, so `node_id_for_peer` returns
    // `Some(...)` for sovereign peers; legacy peers fall back to peer_id.
    if let Some(ref rep) = runtime.dispatcher.reputation {
        let peer_id = *remote_identity.node_id.as_bytes();
        let identity_for_rep = lock!(runtime.session_registry)
            .node_id_for_peer(&peer_id.into())
            .unwrap_or(peer_id);
        lock!(rep).session_opened(identity_for_rep.into());
    }
    if let Some(metrics) = &runtime.metrics {
        metrics.inc_active_sessions();
        if matches!(source, SessionSource::Inbound(_)) {
            metrics.inc_inbound_sessions();
        }
    };

    // Extract session_id before moving session_keys into AttachedDebugSession.
    let session_id = remote_identity.session_keys.session_id;
    let session = AttachedDebugSession {
        link_id,
        source,
        stream,
        peer_public_key: remote_identity.public_key.clone(),
        peer_algo: remote_identity.algo,
        peer_nonce: remote_identity.nonce.clone(),
        // Keep local QUIC path feedback for ordered fallback too. Sending
        // into a side channel still requires authenticated peer permission.
        // Legacy fast resumes without authenticated capability metadata
        // preserve ordered-stream fallback; upgraded peers restate support.
        // The lane at all needs both sides to speak it; rotating its key needs
        // both sides again, separately — a peer can understand the lane and
        // still keep the handshake-derived key for the session's life
        // (report12 V-M12).
        quic_datagrams: quic_datagrams
            .map(|handle| veil_session::runner::RealtimeLaneOffer {
                peer_datagrams: remote_identity.supports_realtime_datagrams,
                transport: veil_session::runner::RealtimeTransportOffer::Quic(handle),
                peer_rotates: remote_identity.supports_realtime_rekey,
                peer_flows: remote_identity.supports_datagram_flows,
                peer_circuit_datagrams: remote_identity.supports_circuit_datagrams,
                peer_neutral_forwards: remote_identity.supports_neutral_forward_datagrams,
                peer_realtime_forward_lifetime: remote_identity.supports_realtime_forward_lifetime,
                parallel: parallel_quic
                    .filter(|handle| {
                        remote_identity.supports_parallel_quic
                            && (!handle.requires_shared_dispatch()
                                || remote_identity.supports_shared_parallel_quic)
                    })
                    .map(|handle| {
                        let offer = veil_session::runner::ParallelQuicOffer::new(handle)
                            .with_registry(Arc::clone(&runtime.handoff.parallel));
                        let offer = if remote_identity.supports_reliable_parallel
                            && remote_identity.supports_duplex_parallel_quic
                        {
                            offer.with_reliable()
                        } else {
                            offer
                        };
                        let offer = if remote_identity.supports_reliable_delivery {
                            offer.with_reliable_delivery()
                        } else {
                            offer
                        };
                        let offer = if remote_identity.supports_reliable_direct_app {
                            offer.with_reliable_direct_app()
                        } else {
                            offer
                        };
                        let offer = if remote_identity.supports_auxiliary_records {
                            offer.with_auxiliary_records()
                        } else {
                            offer
                        };
                        let offer = if remote_identity.supports_auxiliary_app_streams {
                            offer.with_auxiliary_app_streams()
                        } else {
                            offer
                        };
                        let offer = if remote_identity.supports_auxiliary_only {
                            offer.with_auxiliary_only()
                        } else {
                            offer
                        };
                        if remote_identity.supports_duplex_parallel_quic {
                            offer.with_duplex()
                        } else {
                            offer
                        }
                    }),
            })
            .or_else(|| {
                parallel_ordered
                    .filter(|_| remote_identity.supports_parallel_ordered)
                    .map(|handle| veil_session::runner::RealtimeLaneOffer {
                        peer_datagrams: true,
                        transport: veil_session::runner::RealtimeTransportOffer::Ordered({
                            let offer = veil_session::runner::ParallelOrderedOffer::new(
                                handle,
                                runtime.handoff.parallel.clone(),
                            );
                            let offer = if local_mobile_leaf || peer_requests_reduced_gossip {
                                offer.with_idle_pool()
                            } else {
                                offer
                            };
                            let offer = if remote_identity.supports_reliable_parallel {
                                offer.with_reliable()
                            } else {
                                offer
                            };
                            let offer = if remote_identity.supports_reliable_delivery {
                                offer.with_reliable_delivery()
                            } else {
                                offer
                            };
                            if remote_identity.supports_reliable_direct_app {
                                offer.with_reliable_direct_app()
                            } else {
                                offer
                            }
                        }),
                        peer_rotates: remote_identity.supports_realtime_rekey,
                        peer_flows: remote_identity.supports_datagram_flows,
                        peer_circuit_datagrams: remote_identity.supports_circuit_datagrams,
                        peer_neutral_forwards: remote_identity.supports_neutral_forward_datagrams,
                        peer_realtime_forward_lifetime: remote_identity
                            .supports_realtime_forward_lifetime,
                        parallel: None,
                    })
            }),
        metrics: runtime.metrics.clone(),
        peer_id: remote_identity.node_id,
        peer_instance_id,
        session_keys: remote_identity.session_keys,
        observed_addr: peer.remote_addr,
        udp_reflector_port: remote_identity.udp_reflector_port,
        shared_udp_reflectors: remote_identity.shared_udp_reflectors,
        public_key: remote_identity.public_key,
        nonce: remote_identity.nonce,
        remote_discovery_mode: remote_identity.remote_discovery_mode,
        remote_dht_service: remote_identity.remote_dht_service,
        remote_caps_stated: remote_identity.remote_caps_stated,
        // Transient when accepted past the data cap (into the headroom only).
        referral: referral_session,
        reserved_outbox_rx,
        _guard: SessionGuard::new(
            runtime.live_sessions,
            link_id,
            runtime.logger,
            runtime.metrics,
            session_id,
            runtime.session_registry,
            source_ip,
            runtime.sessions_per_ip,
            *remote_identity.node_id.as_bytes(),
            runtime.session_tx_registry.clone(),
            runtime.dispatcher.reputation.clone(),
            runtime.event_bus,
            Some(runtime.outbound_connector_refresh),
        )
        .with_pnet_session(
            membership_expires.is_some()
                && session_state == SessionState::Active
                && !referral_session,
        )
        .with_quic_owner(quic_owner),
    };
    // SessionGuard now owns the slot — disarm our IpSlotGuard so its
    // Drop is a no-op.  SessionGuard's Drop will decrement on session
    // close, exactly as before the RAII refactor.
    if let Some(g) = _ip_slot_guard.as_mut() {
        g.disarm();
    }
    Ok(Some(session))
}

pub fn verify_remote_peer_identity(
    remote_identity: &RemoteHandshakeInfo,
    expected_peer: &ExpectedPeerIdentity,
) -> std::result::Result<(), PeerVerificationError> {
    // A DEVICE OF THE IDENTITY WE ASKED FOR IS THE IDENTITY WE ASKED FOR.
    //
    // An app-added row is dialled from an endpoint invite, and that invite
    // names the IDENTITY — the address a contact actually knows. The OVL1
    // handshake proves the key it was configured with, which on a sovereign
    // install is the DEVICE key: `BLAKE3(master)` on one side,
    // `BLAKE3(device subkey)` on the other, never equal. Comparing those two
    // failed every direct dial between two sovereign installs, with the answer
    // sitting unread in the same handshake result — the sovereign proof-frame
    // exchange had already verified, cryptographically, which identity this
    // device belongs to (`SovereignHandshakeCtx` → `ValidatedIdentity`).
    // Measured on the stand 2026-09-19: LAN QUIC up in 0.48 s,
    // `sovereign_proof` equal to the expectation, session discarded anyway.
    //
    // THREE things are required, and none of them is "the raw check failed":
    //   * a proof actually arrived (`Some`) — absence proves nothing and must
    //     not be read as permission;
    //   * it names THIS expectation's node_id, not merely some identity;
    //   * the row is APP-ADDED. An operator's `[[peers]]` line names one key
    //     on purpose; a sibling device of that identity is not the key they
    //     wrote down, and widening their line is not ours to do. Same boundary
    //     the endpoint-refresh path already draws
    //     (`bootstrap_join.rs`: "app-added entries only").
    //
    // The nonce check below is skipped on this path for the same reason it is
    // skipped for beacon-discovered peers: the nonce is proof-of-work over the
    // DEVICE key, and the expectation carries the identity's (empty, on an
    // identity-only invite). The sovereign proof is the stronger statement.
    if expected_peer.peer_id.get() >= crate::bootstrap_join::APP_ADDED_PEER_ID_BASE
        && remote_identity.sovereign_node_id == Some(expected_peer.node_id)
    {
        return Ok(());
    }

    // When `public_key` is empty the peer was discovered dynamically
    // (e.g. via mesh beacon) and we perform node-id-only verification:
    // confirm that `blake3(handshake_public_key) == expected node_id`.
    // This is TOFU (trust on first use) — sufficient for autodiscovered
    // local-mesh gateways.
    if !expected_peer.public_key.is_empty()
        && remote_identity.public_key != expected_peer.public_key
    {
        return Err(PeerVerificationError::IdentityMismatch(format!(
            "peer identity mismatch for {}: expected configured public_key/node_id {}, got {}",
            expected_peer.peer_id, expected_peer.node_id, remote_identity.node_id
        )));
    }

    if remote_identity.node_id != expected_peer.node_id {
        return Err(PeerVerificationError::IdentityMismatch(format!(
            "peer identity mismatch for {}: expected node_id {}, got {}",
            expected_peer.peer_id, expected_peer.node_id, remote_identity.node_id
        )));
    }

    // Skip nonce check for dynamically-discovered peers (no nonce in beacon).
    if !expected_peer.nonce.is_empty() && remote_identity.nonce != expected_peer.nonce {
        return Err(PeerVerificationError::NonceMismatch);
    }

    Ok(())
}

pub fn match_configured_peer(
    state: &NodeState,
    remote_identity: &RemoteHandshakeInfo,
) -> Option<PeerId> {
    state
        .peers
        .values()
        .find(|peer| {
            peer.public_key == remote_identity.public_key || peer.node_id == remote_identity.node_id
        })
        .map(|peer| peer.peer_id)
}

/// Whether an INBOUND handshake should BYPASS the E20 directional glare
/// tiebreak (i.e. be accepted unconditionally instead of obeying the
/// smaller→larger canonical-direction rule).
///
/// `matched_source` is the `PeerSource` of our `state.peers` record for the
/// remote, or `None` if we have no record.
///
/// The directional convention deterministically picks ONE surviving direction
/// for a glaring pair without negotiation — but it only works when BOTH peers
/// can actually dial each other. That holds for the CONFIGURED mesh
/// (`Configured`/`Bootstrap` — mutual dialers). It does NOT hold for a
/// dynamically-learned peer (`Exchanged` via PEX, `Autodiscovered` via beacon):
/// such a peer may be undialable by us (e.g. a NAT'd client behind a symmetric
/// NAT). For it, the convention can assign "we keep the outbound to them" — a
/// direction that never materialises because our seed→peer dial dies in the NAT
/// — and then its inbound is rejected FOREVER (observed in prod: a NAT'd client
/// could never hold a session to its mailbox-relay seed; `session.open=0`,
/// endless `session.dedup direction=inbound` on an otherwise-empty registry).
/// So: bypass the tiebreak for a no-record or learned-source peer; keep it only
/// for the configured mutual-dial mesh.
pub fn inbound_bypasses_directional(matched_source: Option<PeerSource>) -> bool {
    !matches!(
        matched_source,
        Some(PeerSource::Configured) | Some(PeerSource::Bootstrap)
    )
}

/// The same question for an OUTBOUND dial: may the tiebreak decide this row,
/// or must this node dial it however the two ids sort?
///
/// THE TIEBREAK NEEDS TWO SIDES. It cancels one of two dials and relies on the
/// other side making the one it cancelled. A row the far side does not hold
/// has no other side, so the rule resolves to "wait for an inbound that cannot
/// come" and the larger-id node sits at zero sessions forever.
///
/// Measured on the production network (2026-09-14). A client whose node id was
/// `ff03c2cd…` met all three seeds at the rendezvous, proved every one of them,
/// and then dialled none: `3d3575c9`, `c6ace22e` and `c92b85df` all sort before
/// it. A control node at `827ba8f2…` held sessions to exactly the two seeds
/// above it and none to the one below — the ordering, and nothing else, decided
/// who could join. Roughly one client in five drew an id past every seed and
/// could never reach the network at all.
///
/// `bootstrap_only` used to carry this, and `dial_and_learn` clears it the
/// moment the handshake proves an identity — which is right for what that flag
/// otherwise means (a row worth keeping and persisting) and wrong for this.
/// Two different questions, so two different answers.
///
/// Exhaustive on purpose: a new source must say which it is rather than
/// inherit an answer.
pub fn outbound_ignores_directional(source: PeerSource) -> bool {
    match source {
        // A public index this node only READS. It announces nothing there —
        // the layer's log has `nostr.looked` and `nostr.met` and no third
        // line — so whoever we found cannot have found us, holds no row for
        // us, and will never dial. One-sided by construction.
        PeerSource::Rendezvous => true,
        // Learned, but mutually: both sides hear of each other the same way
        // and both dial, so the tiebreak has the second dial it exists to
        // cancel. A LAN row additionally carries `bootstrap_only`, which
        // exempts it anyway.
        PeerSource::Exchanged | PeerSource::Autodiscovered | PeerSource::Lan => false,
        // The operator's own mesh — the mutual-dial case the rule was
        // written for, and the dedup storm it was written against.
        PeerSource::Configured | PeerSource::Bootstrap => false,
        // Pinned by the CLIENT, and by the client alone. The relay holds no
        // row for it and has no reason to dial back, so the tiebreak has no
        // second dial to cancel and resolves to "wait for an inbound that
        // cannot come" — the same shape as `Rendezvous`, reached by a
        // different route, and the reason the pin's promised connection was
        // never made for a client whose id sorts after the relay's
        // (report27 V18).
        PeerSource::PinnedRelay => true,
    }
}

/// The whole of the exemption for one ROW, so the handshake and the reconnect
/// loop cannot answer it differently.
///
/// They did: the loop read `bootstrap_only` and so did the handshake, and when
/// only one of them learned about a second reason the other would have
/// cancelled the dial the first had just decided to make. One function, two
/// call sites, one answer.
pub fn outbound_row_bypasses_directional(entry: &PeerConfigEntry) -> bool {
    entry.bootstrap_only || outbound_ignores_directional(entry.source)
}

/// Whether THIS node makes the dial for this row — the decision the reconnect
/// loop acts on, in the place it can be tested.
///
/// `we_keep_outbound` is the tiebreak's answer (`ours < theirs`); the row says
/// whether the tiebreak gets to answer at all.
pub fn outbound_dial_is_ours(we_keep_outbound: bool, entry: &PeerConfigEntry) -> bool {
    we_keep_outbound || outbound_row_bypasses_directional(entry)
}

/// Whether an inbound connection may take the place of a session that is still
/// OPEN.
///
/// A SEPARATE QUESTION from the directional bypass, and it was not asked
/// separately. `evict_stale_on_dedup` was derived from
/// `inbound_bypasses_directional`, which is a negative list -- so every source
/// added after it was written inherited, silently, the right to evict a live
/// session. `PeerSource::Rendezvous` arrived that way.
///
/// The eviction exists for a real case: a learned peer whose old link died
/// without either side noticing reconnects, and refusing it would strand both
/// until a reaper notices. The registry calls the victim "open-but-likely-
/// zombie", and likely is the whole of the evidence -- nothing checks.
///
/// A rendezvous dial is not that case. It arrives on a schedule, and arriving
/// while we hold a healthy session is proof the peer did NOT abandon the old
/// connection. Granting it the eviction cost a working session every time:
/// the far side refuses its own duplicate and closes the socket, so the
/// newcomer that just displaced a live sender is dead on arrival, and both are
/// gone.
///
/// Exhaustive on purpose. A new source must say which of the two it wants
/// rather than inherit either.
pub fn inbound_may_replace_live_session(matched_source: Option<PeerSource>) -> bool {
    match matched_source {
        // A peer we learned of and dial mutually. Its reconnect is the case
        // this was built for.
        // A peer on this broadcast domain is the same case: we learned of it
        // and dial it mutually, so its reconnect is a reconnect.
        Some(PeerSource::Exchanged) | Some(PeerSource::Autodiscovered) | Some(PeerSource::Lan) => {
            true
        }
        // The operator's own rows: first-wins, and a reaper clears a zombie.
        Some(PeerSource::Configured) | Some(PeerSource::Bootstrap) => false,
        // Scheduled, not a reconnect. See above.
        Some(PeerSource::Rendezvous) => false,
        // A pin this node holds and the far side does not. An inbound
        // claiming to be it is not a reconnect of anything we dialled, and
        // this node is the only one with a reason to keep the link — so it is
        // not the far side's to end.
        Some(PeerSource::PinnedRelay) => false,
        // No row at all: a stranger has not earned the right to end a session
        // this node is holding.
        None => false,
    }
}

/// Only a no-row Leaf returning to a Core may use ticket-bound predecessor
/// replacement. Possession and exact TX ownership are checked separately at
/// admission under one write lock; this classifier grants nothing on its own.
fn unknown_leaf_resume_may_replace(
    local_role: NodeRole,
    remote_role: RemoteRole,
    matched_source: Option<PeerSource>,
) -> bool {
    matches!(
        (local_role, remote_role, matched_source),
        (NodeRole::Core, RemoteRole::Leaf, None)
    )
}

/// Whether an outbound dial to this row carries an expectation about who will
/// answer.
///
/// Yes for every row that names an identity, which is every row this node has
/// ever had until bootstrap layer 7: an operator's `[[peers]]` line, a seed, a
/// PEX entry, a mesh beacon. Checking the handshake against the claim is what
/// catches an address takeover, and none of that changes.
///
/// No in exactly one case: a [`PeerSource::Rendezvous`] row that has not
/// learned an identity yet. A public index gives an address and no claim, so
/// there is nothing to check — demanding a claim would mean inventing one,
/// which would then mismatch every time, or never dialling at all.
///
/// Note what this is NOT: it is not "rendezvous peers are unchecked". The
/// handshake still proves who answered; the caller writes its record from that
/// proof, and from then on the row has an identity and IS checked — including
/// on the next reconnect to the same address.
pub fn outbound_expects_an_identity(entry: &PeerConfigEntry) -> bool {
    !(matches!(entry.source, PeerSource::Rendezvous) && entry.public_key.is_empty())
}

/// Whether an identity mismatch should DROP our record of this peer.
///
/// A record we learned OURSELVES (`Exchanged` via PEX, `Autodiscovered` via
/// beacon) names a node at an address. When that address answers as somebody
/// else, the node it named is not there any more and no number of retries
/// brings it back — the record is a fossil, and the reconnect scheduler dials
/// it forever. Observed on a production seed: two records for one transport,
/// because the machine had been redeployed with a new identity, and a
/// `peer.identity_mismatch` warning on every reconnect for days.
///
/// An operator's `[[peers]]` line is NOT ours to delete. A stranger answering
/// at a configured address is a security signal — an address takeover, a
/// misdirected DNS name — and deleting the line would erase the evidence and
/// silently accept the new occupant at the next opportunity. Refuse, shout,
/// leave the file alone. `Bootstrap` is the operator's list of ways in and is
/// treated the same.
pub fn identity_mismatch_drops_record(source: PeerSource) -> bool {
    // EXHAUSTIVE, not `!matches!`. A negative list hands the right to delete
    // to every source added later, silently — and this one deletes rows.
    match source {
        // The operator's own lines. Refuse, shout, leave the file alone.
        // A pinned relay is one of them: `[[pinned_relays]]` is a file the
        // operator wrote, and a stranger answering at that address is the
        // same security signal, not a fossil to sweep.
        PeerSource::Configured | PeerSource::Bootstrap | PeerSource::PinnedRelay => false,
        // Ours: learned at runtime, and a fossil dialled forever otherwise.
        PeerSource::Exchanged
        | PeerSource::Autodiscovered
        | PeerSource::Rendezvous
        | PeerSource::Lan => true,
    }
}

/// Whether an identity mismatch should remove THIS row.
///
/// Two questions, and only the first used to be asked.
///
/// Is the record ours to delete — see [`identity_mismatch_drops_record`].
///
/// And is it still the record this handshake was about. A `PeerId` is a local
/// slot that outlives the row occupying it: between the dial and the verdict an
/// endpoint refresh can rewrite the address, or an eviction plus a rediscovery
/// can put a different peer at the same number. The verdict was applied to
/// whatever was at the slot when it arrived, so a stale handshake deleted a row
/// that had already been corrected — and the correction is exactly what would
/// have made the next dial work (report16 V16-M6).
///
/// The node id and the address at dial time are the fingerprint. Neither is
/// rewritten in place for a row that stayed the same thing.
/// Whether the row at this slot is still the one the dial went out to.
///
/// A `PeerId` is a local slot and a slot outlives the row in it: an endpoint
/// refresh rewrites the address, and an eviction plus a rediscovery can put a
/// different peer entirely at the same number. Every verdict a handshake
/// carries is about the row as it stood at dial time, so acting on it without
/// this check writes one peer's answer onto another's record.
pub fn row_is_still_the_one_dialled(
    entry: &PeerConfigEntry,
    expected: &ExpectedPeerIdentity,
) -> bool {
    // The key needs no separate comparison: a node id IS BLAKE3 of the peer's
    // public key, so two rows that agree on the id agree on the key.
    entry.node_id == expected.node_id && entry.transport == expected.row_transport_at_dial
}

pub fn identity_mismatch_removes_row(
    entry: &PeerConfigEntry,
    expected: &ExpectedPeerIdentity,
) -> bool {
    identity_mismatch_drops_record(entry.source) && row_is_still_the_one_dialled(entry, expected)
}

/// What `perform_ovl1_handshake` is told about the far side -- and, because
/// the same value decides it, WHICH SIDE OF THE PROTOCOL WE ARE.
///
/// `perform_ovl1_handshake` reads `inbound_side = known_remote_id.is_none()`:
/// the accepting side reads the peer's HELLO before writing its own, so a
/// prober that says nothing gets nothing back. That is a good rule and this
/// function exists because one value was carrying two unrelated facts.
///
/// Derived straight from `expected_peer`, it meant a dialler that does not
/// know who it is calling took the ACCEPTING side and waited -- while the real
/// accepting side, correctly, also waited. Both sides silent, ten seconds,
/// then `read OVL1 frame header: early eof`. It is invisible in a log: nobody
/// errors, nobody logs, the dial just does not happen.
///
/// That is every peer found at a meeting point, because a rendezvous hands
/// over an address and no identity. Layers 7 and 8 could find the network and
/// never join it; layer 6 worked only because a LAN announcement happens to
/// carry the peer's key.
///
/// So: WE DIALLED, WE WRITE FIRST -- known peer or not. The identity half is
/// unchanged, and deliberately so: `None` from `outbound_expects_an_identity`
/// still means "assert nothing about who answers", and the handshake still
/// proves who did.
pub fn handshake_remote_id(
    source: SessionSource,
    expected_peer: Option<&ExpectedPeerIdentity>,
) -> Option<[u8; 32]> {
    match source {
        // The zero id is what the handshake already uses internally for
        // "not known yet" (`known_remote_id.unwrap_or([0u8; 32])`), so this
        // claims nothing it does not know -- it only says who speaks first.
        SessionSource::Outbound(_) => {
            Some(expected_peer.map_or([0u8; 32], |ep| *ep.node_id.as_bytes()))
        }
        SessionSource::Inbound(_) => None,
    }
}

/// How a refused duplicate says so.
///
/// A CONTRACT, not a log line. A dial refused for this reason is not a failure
/// to retry: it is the answer "you already have a session with whoever is at
/// that address", and the rendezvous layer reads it that way -- without it,
/// the node redials the same peer at every pass forever, because the thing
/// that would teach it otherwise only happens on a dial that succeeds.
///
/// Shared so the producer and the reader cannot drift apart silently.
pub const DUPLICATE_SESSION: &str = "duplicate session";

pub fn peer_transport_context(
    base: &TransportContext,
    peer: &PeerConfigEntry,
) -> Result<TransportContext> {
    let mut ctx = base.clone();
    if let Some(path) = peer.tls_ca_cert.as_deref() {
        ctx = ctx.with_trusted_certificates_from_file(Path::new(path))?;
    }
    if let (Some(cert), Some(key)) = (peer.tls_cert.as_deref(), peer.tls_key.as_deref()) {
        ctx = ctx.with_client_identity_from_files(Path::new(cert), Path::new(key))?;
    }
    Ok(ctx)
}

#[cfg(test)]
mod who_writes_first_tests {
    use super::{ExpectedPeerIdentity, handshake_remote_id};
    use crate::types::{ListenId, PeerId, SessionSource};

    fn expected() -> ExpectedPeerIdentity {
        ExpectedPeerIdentity {
            peer_id: PeerId::new(1),
            public_key: "k".to_owned(),
            node_id: veil_cfg::NodeId::from([9u8; 32]),
            nonce: "n".to_owned(),
            row_transport_at_dial: "tcp://198.51.100.1:5556".to_owned(),
        }
    }

    #[test]
    fn a_dialler_writes_first_even_when_it_does_not_know_who_it_called() {
        // The whole meeting-point epic died here. `perform_ovl1_handshake`
        // reads `inbound_side = known_remote_id.is_none()`, so a `None` here
        // does not merely mean "expect nobody in particular" -- it means "wait
        // for them to speak". Both sides then wait, for exactly the handshake
        // timeout, and neither logs anything at all.
        let outbound = SessionSource::Outbound(PeerId::new(0x9200_0000));
        assert!(
            handshake_remote_id(outbound, None).is_some(),
            "a dial with no expected identity took the accepting side; both \
             ends now wait for the other and the handshake dies of timeout"
        );

        // Knowing the peer must still carry the peer through.
        assert_eq!(
            handshake_remote_id(outbound, Some(&expected())),
            Some([9u8; 32]),
            "the expected peer's node_id was dropped on the way to the handshake"
        );

        // ...and an unknown one claims nothing: the zero id is what the
        // handshake already means by "not known yet".
        assert_eq!(handshake_remote_id(outbound, None), Some([0u8; 32]));

        // The accepting side keeps the silent-server behaviour, which is a
        // DPI-resistance property and not an implementation detail: a prober
        // that sends no valid OVL1 frame must see zero bytes from us.
        let inbound = SessionSource::Inbound(ListenId::new(1));
        assert_eq!(
            handshake_remote_id(inbound, None),
            None,
            "the accepting side would write first and answer probers"
        );
        assert_eq!(
            handshake_remote_id(inbound, Some(&expected())),
            None,
            "an inbound session with an expectation still must not write first"
        );
    }
}

#[cfg(test)]
mod live_session_eviction_tests {
    use super::{
        inbound_bypasses_directional, inbound_may_replace_live_session,
        unknown_leaf_resume_may_replace,
    };
    use crate::types::PeerSource;

    #[test]
    fn ticket_predecessor_replacement_is_only_for_a_no_row_leaf_at_a_core() {
        use veil_cfg::NodeRole;
        use veil_session::RemoteRole;
        assert!(unknown_leaf_resume_may_replace(
            NodeRole::Core,
            RemoteRole::Leaf,
            None
        ));
        assert!(!unknown_leaf_resume_may_replace(
            NodeRole::Leaf,
            RemoteRole::Leaf,
            None
        ));
        assert!(!unknown_leaf_resume_may_replace(
            NodeRole::Core,
            RemoteRole::Core,
            None
        ));
        for source in [
            PeerSource::Configured,
            PeerSource::Bootstrap,
            PeerSource::Exchanged,
            PeerSource::Autodiscovered,
            PeerSource::Lan,
            PeerSource::Rendezvous,
            PeerSource::PinnedRelay,
        ] {
            assert!(!unknown_leaf_resume_may_replace(
                NodeRole::Core,
                RemoteRole::Leaf,
                Some(source)
            ));
        }
    }

    #[test]
    fn arriving_on_a_schedule_does_not_end_a_session_we_are_holding() {
        // `evict_stale_on_dedup` used to be derived from
        // `inbound_bypasses_directional`, a NEGATIVE list, so every source
        // added after it was written inherited the right to displace a live
        // session. `Rendezvous` arrived that way, and the cost was exact: the
        // far side refuses its own duplicate and closes the socket, so the
        // newcomer that just displaced a live sender is dead on arrival and
        // both connections are gone.
        assert!(
            !inbound_may_replace_live_session(Some(PeerSource::Rendezvous)),
            "a scheduled rendezvous dial may end a healthy session"
        );
        assert!(
            !inbound_may_replace_live_session(None),
            "a peer with no row may end a healthy session"
        );

        // The case it was built for still works: a learned peer whose old link
        // died silently reconnects, and refusing it would strand both ends.
        assert!(inbound_may_replace_live_session(Some(
            PeerSource::Exchanged
        )));
        assert!(inbound_may_replace_live_session(Some(
            PeerSource::Autodiscovered
        )));

        // And the two questions are genuinely different: the rendezvous still
        // bypasses the directional rule, because a first meeting has to be
        // able to land at all.
        assert!(
            inbound_bypasses_directional(Some(PeerSource::Rendezvous)),
            "the directional bypass was removed along with the eviction; a \
             first meeting can then never land"
        );
        assert!(!inbound_bypasses_directional(Some(PeerSource::Configured)));

        // Every variant is answered, so a new one cannot inherit either right.
        for s in [
            PeerSource::Configured,
            PeerSource::Bootstrap,
            PeerSource::Exchanged,
            PeerSource::Autodiscovered,
            PeerSource::Rendezvous,
        ] {
            let _ = inbound_may_replace_live_session(Some(s));
        }
    }
}

#[cfg(test)]
mod outbound_direction_tests {
    use super::{outbound_dial_is_ours, outbound_ignores_directional};
    use crate::types::{PeerConfigEntry, PeerId, PeerSource};

    fn row(source: PeerSource) -> PeerConfigEntry {
        PeerConfigEntry {
            peer_id: PeerId::new(0x9200_0000),
            node_id: veil_cfg::NodeId::from([0x3d; 32]),
            public_key: "AAAA".to_owned(),
            nonce: String::new(),
            transport: "obfs4-tcp://203.0.113.9:5556".to_owned(),
            algo: veil_cfg::SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            bootstrap_only: false,
            source,
        }
    }

    /// The regression, in one line.
    ///
    /// A client that met every seed at the rendezvous and proved every one of
    /// them dialled none of them, because its own node id happened to sort
    /// after all three. The row is a full peer by then -- `dial_and_learn`
    /// clears `bootstrap_only` the moment the handshake proves an identity --
    /// so the only exemption the loop had was gone, and the tiebreak handed
    /// the dial to a seed that has no row for us and never dials out.
    #[test]
    fn a_peer_met_at_a_public_index_is_dialled_from_the_far_side_too() {
        let met = row(PeerSource::Rendezvous);
        assert!(
            outbound_dial_is_ours(false, &met),
            "a rendezvous row must be dialled by the larger-id side too; \
             nobody on the other side holds a row to dial back on"
        );
    }

    /// And the rule it must not repeal.
    #[test]
    fn a_mutually_dialling_row_still_obeys_the_tiebreak() {
        for source in PeerSource::ALL {
            // The two ONE-SIDED sources, named rather than filtered through
            // the predicate under test: a walk that asks the classifier which
            // rows to skip agrees with itself whatever it answers. See
            // `exactly_these_sources_are_one_sided` for what pins the pair.
            if matches!(source, PeerSource::Rendezvous | PeerSource::PinnedRelay) {
                continue;
            }
            assert!(
                !outbound_dial_is_ours(false, &row(*source)),
                "{source:?} dials mutually, so the larger-id side must wait \
                 for the inbound rather than add a second dial to cancel"
            );
        }
    }

    #[test]
    fn the_side_that_sorts_first_always_dials() {
        for source in PeerSource::ALL {
            assert!(
                outbound_dial_is_ours(true, &row(*source)),
                "{source:?}: the tiebreak already chose us"
            );
        }
    }

    /// The exemption `bootstrap_only` used to be the whole of.
    #[test]
    fn a_bootstrap_row_keeps_the_exemption_it_always_had() {
        for source in PeerSource::ALL {
            let mut e = row(*source);
            e.bootstrap_only = true;
            assert!(
                outbound_dial_is_ours(false, &e),
                "{source:?}: a bootstrap-only row has never obeyed the tiebreak"
            );
        }
    }

    /// WHICH sources are one-sided, by name.
    ///
    /// The walks above skip the exempt ones, so on their own they say nothing
    /// about which those are — and the set is the whole of the rule. A source
    /// added to it is a row that stops obeying the tiebreak; a source removed
    /// is a peer that waits for a dial nobody will make, which is how a client
    /// lost a seed (report27 V18, and the rendezvous case before it).
    #[test]
    fn exactly_these_sources_are_one_sided() {
        let exempt: Vec<PeerSource> = PeerSource::ALL
            .iter()
            .copied()
            .filter(|s| outbound_ignores_directional(*s))
            .collect();
        assert_eq!(
            exempt,
            vec![PeerSource::Rendezvous, PeerSource::PinnedRelay],
            "the set of sources that ignore the dial tiebreak changed; each \
             one is a peer that either dials when it should wait or waits for \
             a dial that cannot come",
        );
    }

    /// The walk above is only worth running if the sources disagree.
    #[test]
    fn the_sources_do_not_all_answer_alike() {
        let exempt = PeerSource::ALL
            .iter()
            .filter(|s| outbound_ignores_directional(**s))
            .count();
        assert!(
            exempt > 0 && exempt < PeerSource::ALL.len(),
            "a classifier that answers the same for every source tests nothing; \
             {exempt} of {} are exempt",
            PeerSource::ALL.len()
        );
    }
}

#[cfg(test)]
mod identity_mismatch_drop_tests {
    use super::{
        ExpectedPeerIdentity, identity_mismatch_drops_record, identity_mismatch_removes_row,
        outbound_expects_an_identity, row_is_still_the_one_dialled,
    };
    use crate::types::{PeerConfigEntry, PeerId, PeerSource};

    const ADDR: &str = "tcp://10.0.0.7:5555";

    fn row(source: PeerSource, node: u8, transport: &str) -> PeerConfigEntry {
        PeerConfigEntry {
            peer_id: PeerId::new(7),
            node_id: veil_cfg::NodeId::from([node; 32]),
            public_key: String::new(),
            nonce: String::new(),
            transport: transport.to_owned(),
            algo: veil_cfg::SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            bootstrap_only: false,
            source,
        }
    }

    #[test]
    fn only_an_identity_less_rendezvous_row_dials_without_an_expectation() {
        // The change this guards let a dial go out with no expectation about
        // who would answer. That is right for exactly one row -- an address
        // from a public index, which carries no claim to check -- and wrong
        // for every other, where dropping the check would silently accept
        // whoever took the address over.
        //
        // Walks the sources rather than naming two, so a sixth added later
        // has to decide rather than inherit.
        let with_key = |source| {
            let mut e = row(source, 0xAA, "tcp://198.51.100.1:5555");
            e.public_key = "AAAA".to_owned();
            e
        };
        for source in PeerSource::ALL {
            assert!(
                outbound_expects_an_identity(&with_key(*source)),
                "{source} names an identity and the dial did not check it"
            );
        }

        // Without a key, only the rendezvous source is excused.
        for source in PeerSource::ALL {
            let bare = row(*source, 0xAA, "tcp://198.51.100.1:5555");
            assert_eq!(
                outbound_expects_an_identity(&bare),
                !matches!(source, PeerSource::Rendezvous),
                "{source} with no identity: wrong answer"
            );
        }

        // And a rendezvous row that HAS learned an identity is checked from
        // then on -- including on the next reconnect to the same address.
        assert!(
            outbound_expects_an_identity(&with_key(PeerSource::Rendezvous)),
            "a rendezvous peer stayed unchecked after its identity was proven"
        );
    }

    fn expectation(node: u8, transport: &str) -> ExpectedPeerIdentity {
        ExpectedPeerIdentity {
            peer_id: PeerId::new(7),
            public_key: String::new(),
            node_id: veil_cfg::NodeId::from([node; 32]),
            nonce: String::new(),
            row_transport_at_dial: transport.to_owned(),
        }
    }

    /// A verdict applies to the row it was about, and to no other.
    ///
    /// The removal looked the slot up by `PeerId` and deleted whatever was
    /// there. A `PeerId` is a local slot that outlives its occupant: an
    /// endpoint refresh rewrites the address, and an eviction plus a
    /// rediscovery can put a different peer at the same number. So a handshake
    /// that started before either came back and deleted the CORRECTED row —
    /// the one that would have made the next dial work (report16 V16-M6).
    #[test]
    fn a_stale_verdict_does_not_delete_the_row_that_replaced_it() {
        let expected = expectation(0xAA, ADDR);

        assert!(
            identity_mismatch_removes_row(&row(PeerSource::Exchanged, 0xAA, ADDR), &expected),
            "premise: the unchanged row is still removed"
        );

        assert!(
            !identity_mismatch_removes_row(
                &row(PeerSource::Exchanged, 0xAA, "tcp://10.0.0.9:5555"),
                &expected
            ),
            "the address was refreshed while this handshake was in flight, and \
             the refresh was deleted"
        );

        assert!(
            !identity_mismatch_removes_row(&row(PeerSource::Exchanged, 0xBB, ADDR), &expected),
            "the slot was reused by a different peer, and that peer was deleted"
        );
    }

    /// And the source rule still governs: a matching fingerprint does not make
    /// an operator's line deletable.
    #[test]
    fn a_matching_fingerprint_does_not_override_the_operators_line() {
        let expected = expectation(0xAA, ADDR);
        for source in [PeerSource::Configured, PeerSource::Bootstrap] {
            assert!(
                !identity_mismatch_removes_row(&row(source, 0xAA, ADDR), &expected),
                "{source} row deleted"
            );
        }
        for source in [PeerSource::Exchanged, PeerSource::Autodiscovered] {
            assert!(
                identity_mismatch_removes_row(&row(source, 0xAA, ADDR), &expected),
                "{source} row kept"
            );
        }
    }

    #[test]
    fn a_record_we_learned_ourselves_is_dropped() {
        // The address answers as someone else: the node this record names is
        // gone, and retrying it can never succeed.
        assert!(identity_mismatch_drops_record(PeerSource::Exchanged));
        assert!(identity_mismatch_drops_record(PeerSource::Autodiscovered));
    }

    #[test]
    fn the_operators_own_lines_are_never_deleted() {
        // A stranger at a configured address is a SIGNAL — an address
        // takeover, a misdirected name. Deleting the line would erase the
        // evidence and accept the new occupant at the next opportunity.
        assert!(!identity_mismatch_drops_record(PeerSource::Configured));
        assert!(!identity_mismatch_drops_record(PeerSource::Bootstrap));
    }

    #[test]
    fn the_two_answers_do_not_collapse() {
        // Vacuity guard: a predicate returning one answer for everything would
        // satisfy exactly one of the tests above and look fine in isolation.
        assert_ne!(
            identity_mismatch_drops_record(PeerSource::Exchanged),
            identity_mismatch_drops_record(PeerSource::Configured)
        );
    }

    /// The relearned nonce goes to the row it was learned from.
    ///
    /// The nonce arm looked the slot up by `PeerId` and wrote into whatever
    /// was there. The identity-mismatch arm beside it has checked the row
    /// since report16 V16-M6; this one did not, so a handshake that finished
    /// after an endpoint refresh — or after an eviction and a rediscovery put
    /// somebody else at the same slot — filed one peer's anti-sybil nonce
    /// against another peer's record (report17 V17-L3).
    #[test]
    fn a_relearned_nonce_is_only_written_to_the_row_it_came_from() {
        let expected = expectation(0xAA, ADDR);

        assert!(
            row_is_still_the_one_dialled(&row(PeerSource::Configured, 0xAA, ADDR), &expected),
            "premise: the unchanged row still takes the nonce"
        );
        assert!(
            !row_is_still_the_one_dialled(
                &row(PeerSource::Configured, 0xAA, "tcp://10.0.0.9:5555"),
                &expected
            ),
            "an endpoint refresh replaced the address; the nonce is about the old one"
        );
        assert!(
            !row_is_still_the_one_dialled(&row(PeerSource::Configured, 0xBB, ADDR), &expected),
            "a different peer occupies the slot now, and its nonce is not ours to set"
        );
    }

    /// And the nonce arm asks it.
    ///
    /// Structural: the write happens several awaits into a live handshake, so
    /// what is pinned here is that the slot lookup is guarded at all — an
    /// unguarded `get_mut` there is the defect.
    #[test]
    fn the_nonce_arm_checks_the_row_before_writing() {
        let src = include_str!("peer_handshake.rs");
        // Split so the needle exists in this file ONLY at the call site: a
        // whole literal here would be found in the assertion itself, and the
        // check would pass with the guard deleted.
        let needle = concat!(
            "Some(entry) if row_is_still",
            "_the_one_dialled(entry, expected_peer)"
        );
        assert!(
            src.contains(needle),
            "the relearned nonce is written into whatever occupies the slot"
        );
    }

    /// Unlike the removal, this one does not care WHERE the row came from.
    ///
    /// The drop refuses to touch an operator's `[[peers]]` line; a nonce is
    /// wire-learned state that every source keeps, so the only question here
    /// is whether the row is the same one.
    #[test]
    fn the_nonce_check_is_about_the_row_not_its_source() {
        let expected = expectation(0xAA, ADDR);
        for source in [
            PeerSource::Configured,
            PeerSource::Exchanged,
            PeerSource::Bootstrap,
        ] {
            assert!(
                row_is_still_the_one_dialled(&row(source, 0xAA, ADDR), &expected),
                "{source:?} row was refused its own relearned nonce"
            );
        }
    }
}

#[cfg(test)]
mod resumed_binding_tests {
    use super::binding_for_resumed_session;
    use std::collections::HashMap;
    use veil_identity::verify::ValidatedIdentity;

    const IDENTITY: [u8; 32] = [0xAA; 32];
    const LAPTOP: [u8; 16] = [0x01; 16];
    const PHONE: [u8; 16] = [0x02; 16];

    fn device(instance: [u8; 16]) -> ValidatedIdentity {
        ValidatedIdentity {
            node_id: IDENTITY,
            master_algo: 0,
            master_pubkey: vec![0xEE; 32],
            active_identity_pubkey: instance.to_vec(),
            active_identity_algo: 0,
            active_key_idx: 0,
            active_device_id: [instance[0]; 32],
            active_instance_id: instance,
        }
    }

    fn family() -> HashMap<([u8; 32], [u8; 16]), ValidatedIdentity> {
        HashMap::from([
            ((IDENTITY, LAPTOP), device(LAPTOP)),
            ((IDENTITY, PHONE), device(PHONE)),
        ])
    }

    /// THE DEFECT, in one assertion. Both devices of an identity hand out the
    /// SAME `node_id` in their HELLO, so a per-peer binding cache held one
    /// slot for the family and the later full handshake overwrote the earlier
    /// one. The laptop's resumption then restored the phone's binding, the
    /// registry indexed the session under the phone, and a direct-session seal
    /// keyed its mail to a device at the other end of the room. The ticket
    /// names the device; the lookup must use it.
    #[test]
    fn a_resumption_takes_the_binding_of_the_device_its_ticket_names() {
        let bindings = family();
        let picked = binding_for_resumed_session(&bindings, IDENTITY, Some(LAPTOP))
            .expect("the laptop's own binding");
        assert_eq!(picked.active_instance_id, LAPTOP);
        let picked = binding_for_resumed_session(&bindings, IDENTITY, Some(PHONE))
            .expect("the phone's own binding");
        assert_eq!(picked.active_instance_id, PHONE);
    }

    /// A ticket that names a device this node holds no binding for gets
    /// nothing — never a sibling's row as a consolation.
    #[test]
    fn a_named_device_we_do_not_know_yields_no_binding() {
        let mut bindings = family();
        bindings.remove(&(IDENTITY, PHONE));
        assert!(binding_for_resumed_session(&bindings, IDENTITY, Some(PHONE)).is_none());
    }

    /// No device named — the initiator half of a resumption, or a ticket
    /// minted before tickets carried the instance. One known device is
    /// unambiguous and may be adopted; a family may not, because any pick
    /// would be a coin flip.
    #[test]
    fn an_unnamed_device_is_adopted_only_when_the_identity_has_exactly_one() {
        let solo = HashMap::from([((IDENTITY, LAPTOP), device(LAPTOP))]);
        assert_eq!(
            binding_for_resumed_session(&solo, IDENTITY, None)
                .expect("the only device there is")
                .active_instance_id,
            LAPTOP,
        );
        assert!(
            binding_for_resumed_session(&family(), IDENTITY, None).is_none(),
            "with two devices and nothing naming one, no binding is the only honest answer"
        );
        assert!(
            binding_for_resumed_session(&family(), IDENTITY, Some([0u8; 16])).is_none(),
            "the all-zero sentinel means unspecified, not device zero"
        );
    }

    /// Another identity's rows are not candidates, however few of ours exist.
    #[test]
    fn a_different_identitys_devices_are_never_borrowed() {
        let bindings = HashMap::from([((IDENTITY, LAPTOP), device(LAPTOP))]);
        assert!(binding_for_resumed_session(&bindings, [0xBB; 32], None).is_none());
        assert!(binding_for_resumed_session(&bindings, [0xBB; 32], Some(LAPTOP)).is_none());
    }
}

#[cfg(test)]
mod bypass_tests {
    use super::inbound_bypasses_directional;
    use crate::types::PeerSource;

    #[test]
    fn inbound_bypass_keeps_directional_only_for_configured_mesh() {
        // No record of the peer → bypass (one-sided inbound, no glare).
        assert!(inbound_bypasses_directional(None));

        // Dynamically-learned peers (PEX / mesh beacon) — possibly NAT'd /
        // undialable → bypass so the convention can't strand them on an
        // unreachable canonical direction. This is the prod NAT'd-client fix.
        assert!(inbound_bypasses_directional(Some(PeerSource::Exchanged)));
        assert!(inbound_bypasses_directional(Some(
            PeerSource::Autodiscovered
        )));

        // The CONFIGURED mutual-dial mesh ([[peers]] / [[bootstrap_peers]])
        // still gets the deterministic E20 glare tiebreak — NOT bypassed —
        // so seed↔seed glare resolution stays intact.
        assert!(!inbound_bypasses_directional(Some(PeerSource::Configured)));
        assert!(!inbound_bypasses_directional(Some(PeerSource::Bootstrap)));
    }
}
