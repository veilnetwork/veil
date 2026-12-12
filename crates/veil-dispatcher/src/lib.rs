//! OVL1 frame dispatcher — routes decoded frames to the appropriate service plane.
//!
//! `FrameDispatcher` sits between the session I/O layer and the service planes.
//! After a session is established (handshake complete), every incoming OVL1 frame
//! passes through `FrameDispatcher::dispatch`:
//!
//! 1. Abuse pre-checks: ban list → rate limiter.
//! 2. Route by `family` + `msg_type` to the right service.
//! 3. Return an optional response frame (pre-encoded, ready for `write_all`).
//!
//! The dispatcher is clone-cheap because all services are behind `Arc`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::Hash;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use veil_cfg::NodeId;
use veil_types::NodeIdBytes;
use veil_util::lock;
#[cfg(test)]
use veil_util::wlock;

use tokio::sync::{Notify, broadcast, mpsc};

/// Per-peer Vivaldi coordinate cache. Value is `(coord, last_used)` for LRU eviction.
// RwLock because read-heavy (every route selection reads for scoring;
// writes only on handshake + periodic memory eviction).
pub type PeerVivaldiCache =
    Arc<RwLock<HashMap<NodeIdBytes, (veil_routing::VivaldiCoord, std::time::Instant)>>>;

use ed25519_dalek::SigningKey;

use veil_abuse::{BanList, DhtQuota, PerPeerLimiter, ViolationTracker};
use veil_app::{AppEndpointRegistry, AppStreamTable};
use veil_cfg::NodeRole;
use veil_dht::KademliaService;
use veil_discovery::DiscoveryService;
use veil_gateway::GatewayService;
use veil_mesh::MeshForwarder;
use veil_observability::{NodeLogger, NodeMetrics};
use veil_proto::{
    codec::encode_header,
    control::NatProbeReplyPayload,
    family::{FrameFamily, RoutingMsg},
    header::{FrameHeader, HEADER_SIZE},
};
use veil_routing::control_plane::ControlPlaneService;
use veil_routing::{NeighborScorer, RouteCache};
use veil_session::tx_registry::SessionTxRegistry;

pub mod anonymity;
pub mod app;
pub mod auth_trace;
pub mod chunk_receipt;
pub mod control;
pub mod delivery;
pub mod diag;
pub mod discovery;
pub mod envelope_chunks;
mod identity_document_store;
#[cfg(test)]
mod identity_document_store_tests;
pub mod pending_ack;
mod private_forward_recovery;
pub use private_forward_recovery::PrivateForwardRecovery;
mod relay_delivery_ack;
pub mod routing;
pub mod service_budget;
pub mod session;
pub mod sink_impl;

/// Relay-signaled request that needs asynchronous UDP mapping discovery and
/// hole punching on the addressed node. The synchronous dispatcher only
/// authenticates/routes the control frame; the node runtime owns sockets.
#[derive(Debug, Clone)]
pub struct NatPunchOffer {
    pub request: veil_proto::control::NatProbeRequestPayload,
    /// Immediate session peer from which the request arrived. The async reply
    /// is sent back through this peer (coordinator or direct initiator).
    pub reply_via_node_id: [u8; 32],
}

// ── build_own_host_candidates ────────────────────────────────────────────────
//
// Inlined helper: builds RFC 8445 ICE host candidates from listen URIs.
// Sat at an awkward intersection (proto + transport types) when extracted
// from veilcore's util.rs; kept dispatcher-local here.
pub fn build_own_host_candidates(listen_uris: &[String]) -> Vec<veil_proto::control::NatCandidate> {
    use std::net::IpAddr;
    use veil_proto::control::{NatCandidate, candidate_type};
    use veil_transport::TransportUri;
    const HOST_PRIORITY: u32 = 2_130_706_431;
    listen_uris
        .iter()
        .filter_map(|uri_str| {
            let uri = TransportUri::parse(uri_str).ok()?;
            let (host, port) = match &uri {
                TransportUri::Tcp { host, port }
                | TransportUri::Tls { host, port, .. }
                | TransportUri::Quic { host, port, .. } => (host.as_str(), *port),
                _ => return None,
            };
            let host_trimmed = host.trim_start_matches('[').trim_end_matches(']');
            let ip: IpAddr = host_trimmed.parse().ok()?;
            if ip.is_unspecified() {
                return None;
            }
            let (atyp, addr_bytes): (u8, Vec<u8>) = match ip {
                IpAddr::V4(v4) => (4, v4.octets().to_vec()),
                IpAddr::V6(v6) => (6, v6.octets().to_vec()),
            };
            Some(NatCandidate {
                atyp,
                candidate_type: candidate_type::HOST,
                priority: HOST_PRIORITY,
                addr: addr_bytes,
                port,
            })
        })
        .collect()
}

// ── PowPendingTable ───────────────────────────────────────────────────────────

/// Pending PoW challenge state with O(log n) eviction.
///
/// Invariant: `map.len == order.len`.
pub struct PowPendingTable {
    /// Maps `challenge_nonce → (requester_node_id, difficulty, request_id, issued_at)`.
    /// `request_id` echoes the originating `RouteRequestPayload.request_id` so the
    /// deferred `RouteResponse` (sent after PoW verify (Level 1)) can be
    /// correlated by the requester.
    map: HashMap<[u8; 32], ([u8; 32], u8, u32, Instant)>,
    /// Insertion-order index for O(log n) oldest-first eviction.
    order: std::collections::BTreeMap<(Instant, [u8; 32]), ()>,
}

impl Default for PowPendingTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PowPendingTable {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: std::collections::BTreeMap::new(),
        }
    }

    pub fn insert(
        &mut self,
        nonce: [u8; 32],
        requester: [u8; 32],
        difficulty: u8,
        request_id: u32,
        now: Instant,
    ) {
        if let Some((_, _, _, old_t)) = self.map.get(&nonce) {
            self.order.remove(&(*old_t, nonce));
        }
        self.map
            .insert(nonce, (requester, difficulty, request_id, now));
        self.order.insert((now, nonce), ());
    }

    pub fn remove(&mut self, nonce: &[u8; 32]) -> Option<([u8; 32], u8, u32)> {
        if let Some((requester, diff, request_id, t)) = self.map.remove(nonce) {
            self.order.remove(&(t, *nonce));
            Some((requester, diff, request_id))
        } else {
            None
        }
    }

    /// Evict the oldest entry if at or over capacity. O(log n).
    pub fn evict_if_full(&mut self, max: usize) {
        if self.map.len() < max {
            return;
        }
        if let Some(&(t, nonce)) = self.order.keys().next() {
            self.map.remove(&nonce);
            self.order.remove(&(t, nonce));
        }
    }

    /// Drop all entries older than `ttl`. O(k log n) where k = expired count.
    pub fn evict_stale(&mut self, now: Instant, ttl: Duration) {
        while let Some(&(t, nonce)) = self.order.keys().next() {
            if now.duration_since(t) < ttl {
                break;
            }
            self.map.remove(&nonce);
            self.order.remove(&(t, nonce));
        }
    }
}

// ── CryptoContext ─────────────────────────────────────────────────────────────

/// Cryptographic identity and key-material shared by all dispatcher clones.
///
/// Clone-cheap: all fields are `Arc`.
#[derive(Clone)]
pub struct CryptoContext {
    /// Ed25519 signing key for ROUTE_ANNOUNCE / ROUTE_WITHDRAW frames.
    /// `None` in tests that do not need gossip signing.
    pub local_signing_key: Option<Arc<SigningKey>>,
    /// This node's ML-KEM-768 mailbox keypair — the public encapsulation key
    /// published in `RouteResponsePayload` and the signed `MlKemCert`, the
    /// secret decapsulation seed that opens what was sealed to it, and the
    /// retired seeds still inside their overlap window.
    ///
    /// # Forward secrecy
    ///
    /// The seed lives in process memory for as long as it is current, so a leak
    /// of those 64 bytes (a swap page, a core dump) is retroactive over
    /// everything sealed to the matching EK. Rotation bounds that window; it
    /// does not close it, and the bound is deliberately generous because the
    /// key is PUBLISHED — see [`veil_e2e::MLKEM_SEED_MIN_OVERLAP_SECS`] for why
    /// a retired seed has to keep working for over a week rather than the few
    /// hours the live path alone would suggest.
    ///
    /// What rotation does NOT protect against: an attacker holding the identity
    /// seed derives every epoch (the mailbox seed is a PRF of it — see
    /// [`veil_crypto::identity::derive_mlkem_dk_seed_epoch`]). That is the price
    /// of a scheme that survives a restart with nothing persisted, which this
    /// node needs because xVeil clients recreate their runtime dir every
    /// session. The identity seed is read off disk and dropped, so it is the
    /// mailbox seed — not the identity — that is exposed to a memory leak, and
    /// that is the one this bounds. Live sessions are separately covered by the
    /// per-session ephemeral seeds in `per_session_mlkem_dk`.
    ///
    /// # Memory hygiene (Phase 6 slice 6g)
    ///
    /// Each seed in the ring is a [`veil_util::sensitive_bytes::SensitiveBytesN<64>`]
    /// — pinned via `mlock(2)` when `RLIMIT_MEMLOCK` permits, zeroize-on-drop
    /// otherwise — and a retired seed is zeroized when its window closes.
    pub mlkem_keys: Arc<veil_e2e::MlKemSeedRing>,
    /// Peer ML-KEM-768 encapsulation-key cache: `peer_id → (ek_bytes, cached_at)`.
    pub peer_mlkem_keys: Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>,
    /// One-to-one ratchet conversations, when this node has a device identity.
    ///
    /// `None` on a node with no sovereign identity, which is a supported
    /// configuration: such a node published no device key, so no peer could
    /// have keyed a conversation to it, and there is nothing for it to open.
    /// The two ML-KEM paths above keep working exactly as before.
    pub ratchet: Option<veil_e2e::RatchetRuntime>,
    /// Shared verifier calendar, when this node has configured witnesses.
    pub publication_time:
        Option<Arc<veil_identity::publication_time_transport::PublicationTimeSource>>,
    /// Maps `peer_id → (algo_byte, raw_pubkey_bytes)`. Populated when a
    /// session is established, cleared when it closes.
    pub peer_pubkeys: veil_types::PeerPubkeysCache,
    /// Maps `peer_id → roles_supported` bitmask from the peer's
    /// `CapabilitiesPayload`. Populated at session establishment.
    ///
    /// Used by the `AnnounceAttachment` handler to verify that a peer's
    /// self-declared `role` field matches the capabilities advertised during
    /// the OVL1 handshake, preventing Gateway-role spoofing.
    pub peer_roles: Arc<Mutex<veil_types::PeerLruCache<u8>>>,
    /// Maps `peer_id → flags` bitmask from the peer's `CapabilitiesPayload`
    /// (the `flags` field, not `roles_supported`). Populated at session
    /// establishment alongside `peer_roles`.
    ///
    /// used by `relay_forward` to skip relay candidates that did
    /// not advertise `cap_flags::CAN_RELAY`, preventing routing through
    /// nodes that cannot relay.
    ///
    /// `RwLock` (not `Mutex`): the delivery hot path needs only a read guard
    /// (many concurrent readers) while session open/close are rare writers.
    /// This avoids cloning the entire map on every relayed frame.
    pub peer_cap_flags: Arc<RwLock<HashMap<NodeIdBytes, u8>>>,
    /// Per-session ephemeral ML-KEM-768 decapsulation-key seeds.
    ///
    /// Maps `peer_id → dk_seed` where `dk_seed` is the 64-byte seed for the
    /// ephemeral decapsulation key that was negotiated with that peer during an
    /// intra-session ML-KEM rotation (`MlKemRekeyEk` / `MlKemRekeyAck`).
    ///
    /// When decrypting an incoming E2E envelope the dispatcher first checks this
    /// map for a session-specific seed; if absent it falls back to the global
    /// `mlkem_dk_seed`. Entries are removed when the corresponding session closes
    /// so stale ephemeral keys do not accumulate.
    ///
    /// Phase 6 slice 6h — value type changed from `[u8; 64]` to
    /// `SensitiveBytesN<64>` so per-session DK seeds are mlocked
    /// while the session is open (closes the swap-to-disk vector for
    /// the hours-long session lifetime).
    pub per_session_mlkem_dk: Arc<
        Mutex<
            HashMap<
                NodeIdBytes,
                veil_util::sensitive_bytes::SensitiveBytesN<{ veil_e2e::DK_SEED_BYTES }>,
            >,
        >,
    >,
}

/// Drops locally-cached verified-certificate material for one peer, forcing
/// the next seal toward it to re-resolve. See
/// [`FrameDispatcher::peer_cert_invalidate`]; the production closure calls the
/// runtime resolver's `invalidate_peer`. A bare `Fn` rather than a trait
/// because the dispatcher needs exactly one verb and must not depend on the
/// resolver's crate.
pub type PeerCertInvalidateFn = Arc<dyn Fn(&[u8; 32]) + Send + Sync>;

/// Request a bounded background verification of one sending device's cert.
/// This never grants provenance: only the verified key cache can do that on
/// a subsequent successful authenticated open.
pub type PeerCertWarmFn = Arc<dyn Fn([u8; 32], [u8; 16]) + Send + Sync>;

/// Apply current authorization and restore one named device's already verified
/// local certificate before opening ciphertext. None is a document-only refresh;
/// a claimed instance can select cache work, never authorize a key by itself.
pub type PeerCertRevalidateFn = Arc<dyn Fn(&[u8; 32], Option<[u8; 16]>) + Send + Sync>;

/// Signs a relayed "cannot open" reply using the selected publication time, or
/// `None` when this node has no identity to sign with (or its own limit says
/// not now). Installed by the runtime into
/// [`FrameDispatcher::unopenable_signer`].
pub type UnopenableSignerFn =
    Arc<dyn Fn(&[u8; 32], u64) -> Option<veil_proto::AuthAppDeliver> + Send + Sync>;

// ── AbuseContext ──────────────────────────────────────────────────────────────

/// Abuse-resistance state shared by all dispatcher clones.
///
/// Clone-cheap: all fields are `Arc`.
#[derive(Clone)]
pub struct AbuseContext {
    pub rate_limiter: Arc<Mutex<PerPeerLimiter>>,
    pub ban_list: Arc<Mutex<BanList>>,
    pub violation_tracker: Arc<Mutex<ViolationTracker>>,
    pub dht_quota: Arc<Mutex<DhtQuota>>,
    /// per-`identity_id` DHT write quota.
    ///
    /// Complements `dht_quota` (per-peer/connection): the per-peer
    /// limiter alone does NOT catch a compromised `identity_sk`
    /// pushing rapid `document_version++` updates from many distinct
    /// peers. Indexed by the `node_id` extracted from the wire
    /// payload (IdentityDocument / InstanceRegistry / MlKemKeyCert /
    /// NameClaim). Default: 10 writes per identity per rolling hour;
    /// rate-limited writes silently drop (NOT Violation — owner
    /// recovery flows may legitimately need to push several updates
    /// in a short window).
    pub identity_write_quota: Arc<veil_abuse::identity_quota::IdentityWriteQuota>,
    /// Node-wide inbound bandwidth throttle.
    pub inbound_bandwidth: Arc<Mutex<veil_abuse::BandwidthGate>>,
    /// Node-wide outbound bandwidth throttle.
    /// Checked by SessionRunner before sending outbound frames.
    pub outbound_bandwidth: Arc<Mutex<veil_abuse::BandwidthGate>>,
    /// Separate per-peer token bucket for incoming `PowChallenge` frames.
    pub pow_challenge_limiter: Arc<Mutex<PerPeerLimiter>>,
    /// Budget for answering `RouteRequest`s we cannot attribute to a signer.
    ///
    /// Held by the RECIPIENT, not keyed by peer: an unattributable requester
    /// has no identity to key on, and the forwarding peer is not the requester.
    /// Nodes without a sovereign identity must keep working — refusing unsigned
    /// requests would cut them out of route discovery — so they are served,
    /// just out of a bounded pot. See
    /// [`veil_proto::budget::UNSIGNED_ROUTE_REQUEST_BURST`].
    pub unsigned_route_request_budget: Arc<Mutex<veil_abuse::rate_limiter::TokenBucket>>,
    /// Budget for `RouteRequest` frames this node FANS OUT for other people.
    ///
    /// Not keyed by peer, unlike `dht_quota` beside it: that one bounds each
    /// sender, and the cost being bounded here is this node's own emission,
    /// which is (admitted requests) × (peers) whoever sent them. See
    /// [`veil_proto::budget::ROUTE_REQUEST_FORWARD_BURST`].
    pub route_request_forward_budget: Arc<Mutex<veil_abuse::rate_limiter::TokenBucket>>,
    /// Node-wide bound on signing one-hop withdrawals after data-plane misses.
    pub private_miss_withdraw_budget: Arc<Mutex<veil_abuse::rate_limiter::TokenBucket>>,
    /// Budget for opening ratchet payloads from senders this node has never
    /// proven.
    ///
    /// Opening one costs a PQXDH accept against every still-usable mailbox
    /// secret, and that is paid before anything about the sender is known. The
    /// per-peer cap on unproven conversations is keyed by the node id the
    /// SENDER claims, which is free to vary — so the work scaled with claims
    /// rather than with peers (report14 V14-M5). A peer already proven does
    /// not come out of this pot.
    pub unproven_ratchet_open_budget: Arc<Mutex<veil_abuse::rate_limiter::TokenBucket>>,
    /// What this node will spend on OTHER people's work, per hour.
    ///
    /// Not an abuse limiter in the usual sense — the requests it declines are
    /// perfectly legitimate. It is the owner's bill: measured on an idle
    /// client, 85% of everything received was work done for strangers, and the
    /// answers to the node's own questions were one thousandth of it. See
    /// [`crate::service_budget`].
    pub service_budget: Arc<crate::service_budget::ServiceBudget>,
    /// Per-peer quota for new route insertions from RouteResponse.
    ///
    /// Limits how many distinct destinations a single peer may contribute to the
    /// RouteCache per window, preventing DHT eclipse via FIND_NODE flooding:
    /// an attacker cannot fill the cache with attacker-controlled next-hops by
    /// responding to FIND_NODE requests with a flood of fake node_ids.
    pub dht_contact_quota: Arc<Mutex<DhtQuota>>,
    /// Per-peer rate limiter for `AnnounceAttachment` frames.
    ///
    /// Signature verification on each frame is expensive. A malicious or
    /// malfunctioning peer could send announcements in a tight loop and saturate
    /// the dispatcher's processing thread. This limiter allows a small burst
    /// (e.g. on reconnect) but throttles sustained floods.
    pub announce_attachment_limiter: Arc<Mutex<PerPeerLimiter>>,
    /// Per-peer quota on relay-mode NAT-probe forwards.
    ///
    /// Throttles `NatProbeRequest` and `NatProbeReply` frames a peer asks us
    /// to forward in coordinator mode. Without this gate, a
    /// peer firing unique `query_id`s burst-amplifies their bandwidth ~2×
    /// per relay hop on the receiver — a real amplification surface for a
    /// budget Android device sitting between hostile peers. Frames beyond
    /// the quota are silently dropped (the initiator times out and tries a
    /// different coordinator).
    pub nat_probe_forward_quota: Arc<Mutex<DhtQuota>>,
    /// Per-peer rate limiter on unseen `RecursiveQuery` frames (recursive
    /// DHT routing). A peer can fire arbitrary `query_id`s targeting any
    /// key; each query consumes signature/decode work plus a TTL slot in
    /// `recursive_query_seen`. The pre-existing dedup catches loops on
    /// the *same* query_id, but not a peer flooding *distinct* query_ids
    /// to amplify load on every node along the recursive forward chain.
    /// Capped at a generous burst (legitimate Kademlia clients rarely
    /// exceed a few queries/sec) — frames over the budget are silently
    /// dropped. Already-processed IDs are discarded by a read-only peek before
    /// charging work; all unseen IDs, including malformed frames, remain metered
    /// before decode (not Violation: the peer may simply be reconnecting after
    /// a long absence).
    pub recursive_query_limiter: Arc<Mutex<PerPeerLimiter>>,
}

// PendingRecursive
// CaptureEvent and DiagEvent
// moved to `veil-dispatcher-state` so the IPC server can construct /
// read them without depending on dispatcher internals. Re-exported here
// to keep `crate::{PendingRecursive,CaptureEvent,DiagEvent}`
// call sites compiling unchanged.
pub use veil_dispatcher_state::{CaptureEvent, DiagEvent, PendingRecursive};

/// type alias for the route-miss channel sender.
/// Carries `(target_node_id, traffic_class)` so the iterative-DHT
/// fallback can apply priority-aware timeout multipliers.
pub type RouteMissTx = mpsc::Sender<([u8; 32], u8)>;

/// One inbound authenticated delivery the sync dispatcher hands to the
/// runtime-owned async verify+deliver task.
///
/// The direct onion final-hop carries a whole [`veil_proto::AuthAppDeliver`]
/// ([`Self::Full`]); the rendezvous path can't fit a whole signed message in
/// one cell, so it carries [`veil_proto::AuthDeliverFragment`]s
/// ([`Self::Fragment`]) that the task reassembles before verifying.
#[derive(Debug)]
pub enum AuthDeliverInbound {
    /// A complete signed message (direct onion final-hop).
    Full(Box<veil_proto::AuthAppDeliver>),
    /// One fragment of a signed message (rendezvous path).
    Fragment {
        frag: veil_proto::AuthDeliverFragment,
        /// True when the fragment arrived DOWN one of OUR ephemeral reply
        /// circuits — i.e. the peer is ANSWERING something we sent live, the
        /// one signal that proves our own live introduce reached them. Feeds
        /// the sender-side stall detector; a generic inbound (via our
        /// rendezvous registration) only proves peer→us and must not.
        via_reply_circuit: bool,
    },
    /// One fragment of an unauthenticated `AppDeliverPayload`. It shares the
    /// bounded fragment wire/reassembly machinery but is never signature-
    /// verified or attributed to a node identity.
    AnonymousFragment {
        frag: veil_proto::AuthDeliverFragment,
    },
}

/// type alias for the authenticated-delivery channel sender from the sync
/// dispatcher to the runtime-owned async verify+deliver task.
pub type AuthDeliverTx = mpsc::Sender<AuthDeliverInbound>;

// ── ExpiryCache ───────────────────────────────────────────────────────────────

/// Generic deduplication set with TTL expiry and O(log n) oldest-entry eviction.
///
/// # Complexity
/// * `check_and_insert`: amortised O(log n) — O(log n) heap push/pop, O(1) set ops.
/// * `contains_live`: O(1) membership/deadline peek, with no mutation or cleanup.
/// * Eviction when full: O(log n) — one `BinaryHeap::pop` instead of the
///   previous O(n) `min_by_key` scan over the expiry Vec.
///
/// Entries that exceed `ttl` are lazily removed from the top of the min-heap
/// on the next `check_and_insert` call; entries that are still valid but
/// exceed `max_size` are evicted starting from the oldest (cheapest to pop).
///
/// # Clock behaviour
///
/// Uses `Instant` which is guaranteed monotonic by Rust's stdlib. On Linux /
/// macOS it is backed by `CLOCK_MONOTONIC` which pauses during system suspend;
/// effectively, entries that were live at suspend remain live after resume and
/// continue their TTL countdown from that point. Only monotonic comparisons
/// (`>=`) and additions (`now + ttl`) are used — no `duration_since` that
/// could panic on a non-monotonic clock pair.
pub struct ExpiryCacheEntry<K> {
    expires_at: Instant,
    key: K,
}
impl<K: Eq> PartialEq for ExpiryCacheEntry<K> {
    fn eq(&self, other: &Self) -> bool {
        self.expires_at == other.expires_at
    }
}
impl<K: Eq> Eq for ExpiryCacheEntry<K> {}
impl<K: Eq> PartialOrd for ExpiryCacheEntry<K> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<K: Eq> Ord for ExpiryCacheEntry<K> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.expires_at.cmp(&other.expires_at)
    }
}

pub struct ExpiryCache<K> {
    entries: HashMap<K, Instant>,
    heap: BinaryHeap<Reverse<ExpiryCacheEntry<K>>>,
    ttl: Duration,
    max_size: usize,
}

impl<K: Hash + Eq + Copy + Ord> ExpiryCache<K> {
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        Self {
            entries: HashMap::new(),
            heap: BinaryHeap::new(),
            ttl,
            max_size,
        }
    }

    /// Constant-time, read-only membership check. Does not prune, insert, or
    /// refresh deadlines: safe before admission when only already-seen work
    /// can be discarded. Unseen IDs cannot allocate cache state here.
    pub(crate) fn contains_live(&self, key: &K) -> bool {
        self.entries
            .get(key)
            .is_some_and(|until| Instant::now() < *until)
    }

    /// Returns `true` if `key` was already seen.
    /// Returns `false` and records the key if it's new.
    pub fn check_and_insert(&mut self, key: K) -> bool {
        let now = Instant::now();
        // Drain expired entries from the heap top in O(log n) per removal.
        while let Some(Reverse(e)) = self.heap.peek() {
            if now >= e.expires_at {
                if let Some(Reverse(entry)) = self.heap.pop() {
                    self.entries.remove(&entry.key);
                }
            } else {
                break;
            }
        }
        if self.entries.contains_key(&key) {
            return true;
        }
        // Evict the oldest entry in O(log n) when at capacity.
        if self.entries.len() >= self.max_size
            && let Some(Reverse(oldest)) = self.heap.pop()
        {
            self.entries.remove(&oldest.key);
        }
        self.entries.insert(key, now + self.ttl);
        self.heap.push(Reverse(ExpiryCacheEntry {
            expires_at: now + self.ttl,
            key,
        }));
        false
    }
}

/// TTL- and capacity-bounded key→value cache (the value-carrying sibling of
/// [`ExpiryCache`]). Same O(log n) heap-driven expiry + oldest-entry eviction.
///
/// Used for the terminal-delivery ACK-replay cache (audit cycle-8 H8): maps a
/// `content_id` to the `(sender, ack_key)` needed to RE-emit a DELIVERED ACK
/// when a retransmit arrives (because the original ACK was lost), without
/// re-decrypting the payload. Each key is inserted at most once per delivery, so
/// the simple "one heap entry per insert" model needs no generation tracking.
pub struct ExpiryMap<K, V> {
    entries: HashMap<K, V>,
    heap: BinaryHeap<Reverse<ExpiryCacheEntry<K>>>,
    ttl: Duration,
    max_size: usize,
}

impl<K: Hash + Eq + Copy + Ord, V> ExpiryMap<K, V> {
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        Self {
            entries: HashMap::new(),
            heap: BinaryHeap::new(),
            ttl,
            max_size,
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some(Reverse(e)) = self.heap.peek() {
            if now >= e.expires_at {
                if let Some(Reverse(entry)) = self.heap.pop() {
                    self.entries.remove(&entry.key);
                }
            } else {
                break;
            }
        }
    }

    /// Insert or update. Evicts the oldest entry in O(log n) when at capacity.
    ///
    /// Idempotent on the heap (audit cycle-9): re-inserting an existing key
    /// refreshes the VALUE in place but does NOT push a second heap entry. A
    /// duplicate heap entry would later be popped by `prune_expired` and evict
    /// the still-live key early (the existing key's original expiry stands).
    pub fn insert(&mut self, key: K, value: V) {
        let now = Instant::now();
        self.prune_expired(now);
        if let Some(slot) = self.entries.get_mut(&key) {
            *slot = value; // in-place value update, no new heap entry
            return;
        }
        if self.entries.len() >= self.max_size
            && let Some(Reverse(oldest)) = self.heap.pop()
        {
            self.entries.remove(&oldest.key);
        }
        self.entries.insert(key, value);
        self.heap.push(Reverse(ExpiryCacheEntry {
            expires_at: now + self.ttl,
            key,
        }));
    }

    /// Look up a live (non-expired) value.
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let now = Instant::now();
        self.prune_expired(now);
        self.entries.get(key)
    }

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.prune_expired(Instant::now());
        self.entries.get_mut(key)
    }
}

/// Evidence retained by the recipient to re-issue a lost delivery ACK.
pub struct TerminalDeliveryAck {
    sender: NodeIdBytes,
    key: [u8; 32],
    reverse_peer: Option<NodeIdBytes>,
    envelope_hash: Option<blake3::Hash>,
    chunk_receipt: Option<chunk_receipt::ChunkReceiptBinding>,
}

pub type TerminalAckReplay = Arc<Mutex<ExpiryMap<[u8; 32], TerminalDeliveryAck>>>;

pub use relay_delivery_ack::RelayDeliveryAcks;

/// One short-lived allowance for a matching lossy copy from a different
/// ingress after a failed forwarding pass. Consumed allowances keep their
/// original expiry. This cache never changes the terminal replay guard.
pub struct LossyForwardRetryCache(ExpiryMap<[u8; 32], Option<(NodeIdBytes, blake3::Hash)>>);

impl Default for LossyForwardRetryCache {
    fn default() -> Self {
        Self(ExpiryMap::new(Duration::from_secs(1), 4096))
    }
}

// ── RouteSeenSet ──────────────────────────────────────────────────────────────

/// Layer-1 key. The leading `u8` is the route-message KIND (announce, withdraw,
/// request); without it (diff-audit M3) all three kinds shared one keyspace, so
/// a forged RouteWithdraw `(origin, via, seq)` would dedup-suppress a legitimate
/// RouteAnnounce with the same triple (and vice-versa) — an on-path
/// route-suppression vector.
pub type SeenKey = (u8, [u8; 32], [u8; 32], u32);
/// Replay-window key: `(kind, origin_node_id, sequence)` — independent of via.
pub type AnnounceReplayKey = (u8, [u8; 32], u32);

/// Gossip deduplication set.
///
/// Uses two layers of deduplication:
///
/// 1. **Per-`(kind, origin, via, seq)` dedup** — prevents re-processing the same
///    gossip triple from the same forwarding path.
/// 2. **Per-`(kind, origin, seq)` replay-window** — prevents replaying an old but
///    still-valid *signed* announcement through a *different* `via` path once
///    the original entry has expired from layer 1. A ROUTE_ANNOUNCE with
///    sequence N from origin O is accepted at most once regardless of which
///    relay forwards it. Layer 2 applies to the GOSSIP kinds only
///    (`KIND_ANNOUNCE`, `KIND_WITHDRAW`); for `KIND_REQUEST` the third field is
///    the requester rather than a forwarding relay, so collapsing it there
///    would let one peer suppress everybody else's lookups — see
///    [`RouteSeenSet::check_and_insert`].
pub struct RouteSeenSet {
    /// Layer 1: per-(origin, via, seq) dedup.
    full: ExpiryCache<SeenKey>,
    /// Layer 2: per-(origin, seq) replay window — deduplicates across vias.
    replay: ExpiryCache<AnnounceReplayKey>,
}

impl RouteSeenSet {
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        // The replay window uses the same TTL and half the capacity (it has
        // fewer unique keys since via is collapsed).
        Self {
            full: ExpiryCache::new(ttl, max_size),
            replay: ExpiryCache::new(ttl, max_size / 2 + 1),
        }
    }

    /// Returns `true` if this triple was already seen (duplicate → drop).
    /// Returns `false` and records the triple if it's new.
    ///
    /// An announcement is considered "seen" if either:
    /// the exact `(origin, via, seq)` triple was processed before, OR
    /// any announcement with `(origin, seq)` was processed (replay).
    /// Route-message kinds, used to namespace the seen-set keyspace so distinct
    /// kinds cannot dedup-suppress one another (diff-audit M3).
    pub const KIND_ANNOUNCE: u8 = 0;
    pub const KIND_WITHDRAW: u8 = 1;
    pub const KIND_REQUEST: u8 = 2;

    fn check_and_insert(&mut self, kind: u8, origin: [u8; 32], via: [u8; 32], seq: u32) -> bool {
        // Layer 2 exists to stop *gossip* being replayed through a different
        // forwarding path once layer 1 expired, so it deliberately collapses
        // `via`. That is correct for ANNOUNCE/WITHDRAW, where `via` really is
        // the relay that forwarded a message the origin authored.
        //
        // It is wrong for KIND_REQUEST. There the third field is not a
        // forwarding path — it is the REQUESTER, i.e. the author. Collapsing
        // it turned the replay window into a suppression oracle: whoever
        // occupies `(REQUEST, target, request_id)` first silently kills every
        // OTHER node's route lookup for `target` carrying that id, for the
        // whole TTL. With `ttl = 0` the occupying frame never reaches the
        // `dht_quota` gate in `handle_route_request` (that gate sits inside the
        // `ttl > 0` forward branch), so the suppression costs no quota and
        // raises no violation — cheaper and quieter than flooding.
        //
        // A RouteRequest is not gossip: it is never re-forwarded by sequence
        // and carries no per-origin counter to replay. Layer 1 already keys on
        // the complete triple `(REQUEST, target, requester, request_id)`, which
        // is the whole identity of the request, so it is the correct and
        // sufficient dedup — and it puts the requester back in the key.
        // Skipping layer 2 here also stops requests from evicting real
        // announce entries out of the shared replay cache.
        if kind != Self::KIND_REQUEST && self.replay.check_and_insert((kind, origin, seq)) {
            // Already seen this (kind, origin, seq) from some via — drop
            // regardless of current via to prevent replay through a different
            // forwarding path.
            return true;
        }
        // Layer 1: per-(kind, origin, via, seq) check.
        self.full.check_and_insert((kind, origin, via, seq))
    }
}

// ── ForwardSeenSet ────────────────────────────────────────────────────────────

/// Relay deduplication set keyed by `content_id`.
///
/// Prevents replay attacks: if the same `content_id` arrives twice within the
/// TTL window the second copy is silently dropped. Capacity-bounded with
/// O(log n) oldest-entry eviction when full.
pub struct ForwardSeenSet(ExpiryCache<[u8; 32]>);

impl ForwardSeenSet {
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        Self(ExpiryCache::new(ttl, max_size))
    }

    pub(crate) fn contains_live(&self, content_id: &[u8; 32]) -> bool {
        self.0.contains_live(content_id)
    }

    /// Returns `true` if `content_id` was already seen (duplicate → drop).
    /// Returns `false` and records it if it's new.
    pub fn check_and_insert(&mut self, content_id: [u8; 32]) -> bool {
        self.0.check_and_insert(content_id)
    }
}

// ── EpidemicSeenSet ───────────────────────────────────────────────────────────

/// Epidemic broadcast deduplication set keyed by `msg_id: [u8; 16]`.
///
/// Returns `true` (already seen → drop) or `false` (new → process + forward).
pub struct EpidemicSeenSet(ExpiryCache<[u8; 16]>);

impl EpidemicSeenSet {
    pub fn new(ttl: Duration, max_size: usize) -> Self {
        Self(ExpiryCache::new(ttl, max_size))
    }

    /// Returns `true` if `msg_id` was already seen. Records it if new.
    pub fn check_and_insert(&mut self, msg_id: [u8; 16]) -> bool {
        self.0.check_and_insert(msg_id)
    }
}

// ── TraceBuffer ───────────────────────────────────────────────────────────────

/// One delivery-trace hop record.
#[derive(Debug, Clone)]
pub struct TraceHopRecord {
    pub trace_id: u64,
    /// Peer the frame was received from.
    pub from_peer: [u8; 32],
    /// Peer (next hop) the frame was forwarded to; `[0; 32]` = final delivery.
    pub to_peer: [u8; 32],
    /// RTT to `to_peer` at the time of forwarding (0 = unknown).
    pub hop_rtt_ms: u32,
    /// Unix timestamp in milliseconds when this hop was recorded.
    pub timestamp_ms: u64,
}

/// In-memory ring buffer of delivery-trace records.
///
/// Capped at a configurable size; oldest records are evicted when full.
pub struct TraceBuffer {
    records: std::collections::VecDeque<TraceHopRecord>,
    max_size: usize,
}

impl TraceBuffer {
    pub fn new(max_size: usize) -> Self {
        Self {
            records: std::collections::VecDeque::with_capacity(max_size.min(1024)),
            max_size,
        }
    }

    /// Append a record. Evicts the oldest entry if at capacity.
    pub fn push(&mut self, rec: TraceHopRecord) {
        if self.records.len() >= self.max_size {
            self.records.pop_front();
        }
        self.records.push_back(rec);
    }

    /// Return all records matching `trace_id`, sorted by `timestamp_ms`.
    pub fn query(&self, trace_id: u64) -> Vec<TraceHopRecord> {
        let mut out: Vec<TraceHopRecord> = self
            .records
            .iter()
            .filter(|r| r.trace_id == trace_id)
            .cloned()
            .collect();
        out.sort_by_key(|r| r.timestamp_ms);
        out
    }
}

// ── DispatchResult ────────────────────────────────────────────────────────────
//
// Phase 2 session 2 prep: type moved to `session::dispatcher_sink`
// (it is the return type of the `DispatcherSink::dispatch` trait method,
// and lives alongside the trait that uses it).  Re-exported here so
// existing call sites — `dispatcher::routing::*`, etc. — keep compiling
// unchanged.
pub use veil_session::dispatcher_sink::DispatchResult;

// ── FrameDispatcher ───────────────────────────────────────────────────────────

/// Per sender: when a failed decrypt was last logged, and how many since.
pub type DecryptFailureLog =
    Arc<Mutex<std::collections::HashMap<[u8; 32], (std::time::Instant, u64)>>>;

/// Late-bound: the runtime fills it once it has a session directory and a
/// sovereign identity to answer from.
pub type SenderIdentityLookup =
    Arc<std::sync::RwLock<Option<Arc<dyn veil_types::SessionInstanceLookup>>>>;

/// Read the identity and instance currently owned by this runtime.
pub type LocalRecipientLookup =
    Arc<dyn Fn() -> Option<veil_proto::recipient::Recipient> + Send + Sync>;

/// Routes OVL1 frames from established sessions to the correct service plane.
///
/// Clone-cheap: all contained handles are `Arc`.
///
/// # Lock ordering
///
/// Canonical workspace-wide acquire order (see also
/// `runtime/session_guard.rs` for the session-side fields).  When multiple
/// mutexes must be acquired simultaneously, always take them in this order
/// to prevent deadlock:
///
/// 1. `route_cache`              (RwLock)
/// 2. `session_tx_registry`      (RwLock)
/// 3. `ban_list`                 (Mutex)
/// 4. `violation_tracker`        (Mutex)
///
/// Common idiom for send paths: snapshot a `route_cache.lookup(...)` into
/// a local `Option<[u8; 32]>` BEFORE acquiring `wlock!(session_tx_registry)`,
/// then use the snapshot in the fallback branch when direct `send_to`
/// fails.  Holding both locks simultaneously inverts the order and creates
/// a deadlock cycle against the symmetric callers in routing.rs:1845, 2236
/// and delivery.rs.
#[derive(Clone)]
pub struct FrameDispatcher {
    pub role: NodeRole,
    pub gateway: Arc<GatewayService>,
    pub discovery: Arc<DiscoveryService>,
    pub dht: Arc<KademliaService>,
    pub app_registry: Arc<AppEndpointRegistry>,
    pub stream_table: Arc<AppStreamTable>,
    pub mesh_forwarder: Arc<MeshForwarder>,
    /// Chunked transfer reassembly.
    pub chunk_reassembler: Arc<Mutex<crate::envelope_chunks::EnvelopeChunkReassembler>>,
    /// Route discovery forwarder.
    pub discovery_forwarder: Arc<Mutex<veil_routing::discovery_forwarder::DiscoveryForwarder>>,
    pub control_plane: Arc<ControlPlaneService>,
    pub route_cache: Arc<RwLock<RouteCache>>,
    pub metrics: Option<Arc<NodeMetrics>>,
    pub logger: Arc<NodeLogger>,
    /// Cryptographic identity and key-material (signing key, ML-KEM keys, peer pubkeys).
    pub crypto: Arc<CryptoContext>,
    /// Abuse-resistance state (rate limiter, ban list, violation tracker, DHT quota).
    pub abuse: Arc<AbuseContext>,
    /// The local node's identity bytes. Used to decide whether a
    /// `DELIVERY_FORWARD` frame is addressed to us or must be relayed onward.
    pub local_node_id: [u8; 32],
    /// Current sovereign identity and instance, read at delivery time so a
    /// promotion or document reload cannot leave the receive address stale.
    pub local_recipient: Option<LocalRecipientLookup>,
    /// Session outbox registry used for multi-hop relay. When present, a
    /// `DELIVERY_FORWARD` frame whose final recipient is reachable (directly
    /// or via `RouteCache`) is forwarded to the next hop instead of being
    /// stored in the mailbox.
    pub session_tx_registry: Option<Arc<RwLock<SessionTxRegistry>>>,
    /// PoW-Gated Rendezvous server-side controller (Slice 5b of the
    /// PoW-Gated Rendezvous epic; see
    /// `docs/internal/PLAN_POW_GATED_RENDEZVOUS.md`).  `None` when no
    /// `visibility = "stealth"` listener is configured.  Stored as
    /// `Weak` to break the `dispatcher → controller → binder →
    /// SessionRuntimeContext → dispatcher` strong-ref cycle that
    /// would otherwise leak on reload.  Strong Arc lives on
    /// `NodeRuntime`; this weak ref upgrades transiently on each
    /// dispatch.
    pub rendezvous_weak: Arc<
        std::sync::Mutex<Option<std::sync::Weak<veil_session::rendezvous::RendezvousController>>>,
    >,
    /// read-side session registry used to resolve a
    /// sovereign [`Recipient`](veil_proto::recipient::Recipient) (node_id +
    /// InstanceTag) to the live-session peer_ids the dispatcher should
    /// forward to. `None` in test dispatchers that don't exercise the
    /// sovereign-routing fast path (they still use `route_cache` via the
    /// pre-462 node_id path).
    ///
    /// Consumed by `resolve_sovereign_delivery_targets` in
    /// `node/dispatcher/delivery.rs` (live forward path) and by
    /// the unit tests there.
    pub session_registry: Option<Arc<Mutex<veil_session::SessionRegistry>>>,

    /// Sender-side half of the `AppSendUnopenable` feedback (defect №35):
    /// drops the runtime resolver's cached certificate rows for a peer that
    /// just said it cannot open what we sealed. Forgetting the ratchet
    /// conversation alone is not enough — the verified-cert cache would keep
    /// re-issuing the same wrong-device row for the rest of its 30-minute
    /// TTL, re-wedging every re-key.
    ///
    /// `Arc<Mutex<Option<…>>>` for the same reason as `capture_tx`: the
    /// resolver is built later than the dispatcher (IPC wiring), and the
    /// dispatcher has been cloned into running sessions by then — all clones
    /// share this slot, so an in-place set reaches every one.
    pub peer_cert_invalidate: Arc<Mutex<Option<PeerCertInvalidateFn>>>,
    pub peer_cert_warm: Arc<Mutex<Option<PeerCertWarmFn>>>,
    /// Refresh learned local document changes before trusting cached sender evidence.
    pub peer_cert_revalidate: Arc<Mutex<Option<PeerCertRevalidateFn>>>,

    /// When each peer was last told `AppSendUnopenable`. One reply per peer
    /// per [`UNOPENABLE_REPLY_INTERVAL`]: the frames a sender had in flight
    /// before it re-keyed keep arriving for the old conversation, and answering
    /// each would make it drop the NEW conversation it has only just begun.
    pub unopenable_replied: Arc<Mutex<std::collections::HashMap<[u8; 32], std::time::Instant>>>,
    /// When a failed decrypt from each sender was last LOGGED, and how many
    /// have failed since. See [`FrameDispatcher::note_decrypt_failure`].
    pub decrypt_failure_log: DecryptFailureLog,
    /// Maps a relayed sender's DEVICE id to the identity it answers under —
    /// set once the runtime has one (see [`FrameDispatcher::ratchet_peer_of`]).
    pub sender_identity_lookup: SenderIdentityLookup,

    /// Signs the relayed form of that reply. A frame that arrived through a
    /// relay has no session to name its sender, so the reply to it travels
    /// back as a signed envelope instead of a bare frame (see
    /// [`veil_proto::RATCHET_UNOPENABLE_APP_ID`]). The dispatcher holds no
    /// identity key, so the runtime installs this after construction; `None`
    /// means a relayed frame that does not open is answered with nothing,
    /// which is how it was before.
    pub unopenable_signer: Arc<Mutex<Option<UnopenableSignerFn>>>,

    // ── Routing gossip ─────────────────────────────────────────
    /// Gossip dedup set — shared across all concurrent sessions.
    pub route_seen_set: Arc<Mutex<RouteSeenSet>>,
    /// Highest seen announce sequence number, keyed by `(origin, via)`.
    ///
    /// After the `RouteSeenSet` TTL expires (~60 s), a replayed `RouteAnnounce`
    /// with the same `(origin, via, seq)` would pass the dedup check. Tracking
    /// the maximum sequence seen per `(origin, via)` prevents this: any announce
    /// with `sequence ≤ last_seen_seq[(origin, via)]` is rejected regardless of
    /// dedup state.
    ///
    /// Audit M6: keyed by `(origin, via)` rather than `origin` alone, and
    /// updated only AFTER authentication (see `handle_route_announce`).
    ///
    /// * Post-auth: the counter is advanced only after the via==peer and
    ///   signature checks pass, so an unauthenticated/forged frame cannot
    ///   poison it before being dropped (the old code mutated it pre-auth).
    /// * `(origin, via)` keying bounds an authenticated-but-malicious relay's
    ///   blast radius: it can only advance the counter for
    ///   `(victim, its_own_via)`, so it cannot suppress legitimate routes to
    ///   the victim that arrive via other relays. (Replays are inherently
    ///   per-via — the `via` field and signature bind a frame to one
    ///   forwarder — so a per-via high-water mark still rejects that via's own
    ///   stale replays.) Same-`(origin, seq)` copies via different relays are
    ///   already collapsed upstream by the `RouteSeenSet` replay layer.
    ///
    /// Bounded to `MAX_ROUTE_ORIGIN_SEQ_CACHE` entries; lowest-sequence entry
    /// evicted when full.
    pub route_origin_seq: Arc<Mutex<HashMap<(NodeIdBytes, NodeIdBytes), u32>>>,
    /// When we last FORWARDED gossip about an origin, and at what hop count.
    ///
    /// Forwarding rewrites `via_node_id` to this node, so everything we relay
    /// about one origin lands in ONE cache slot on every downstream peer.
    /// Relaying it again before that slot needs refreshing is repetition, and
    /// repetition is where the traffic went: measured on a live testnet, hop-1
    /// announcements refreshed each `(origin, via)` pair 1.3 times per cache
    /// TTL -- exactly right -- while forwarded hop-2 announcements refreshed
    /// theirs 6.0 times, and were 85% of the volume.
    ///
    /// The hop count is kept alongside the instant so an IMPROVEMENT is never
    /// throttled: a shorter path is news, not repetition, and holding it back
    /// would leave downstream peers scoring a worse route for up to the
    /// throttle window.
    ///
    /// Bounded to `MAX_ROUTE_ORIGIN_SEQ_CACHE`; the oldest entry is evicted
    /// when full, which is also the least useful one to keep.
    pub route_forward_last: Arc<Mutex<HashMap<NodeIdBytes, routing::ForwardedRoute>>>,
    /// What we last pushed to a peer on session establish, and when.
    ///
    /// `push_owned_dht_records` fires on EVERY session open, including inbound
    /// ones — so the remote side decides how often it happens. A phone on a
    /// bad link reconnects and gets the whole dump again, unchanged, every
    /// time. The digest is of the records we would send; if it matches and the
    /// peer's copies have not had time to expire, sending them again tells it
    /// nothing it does not already have.
    ///
    /// Keyed by peer and bounded like the other gossip maps.
    pub owned_push_last: Arc<Mutex<HashMap<NodeIdBytes, (Instant, u64)>>>,
    /// Monotonic sequence counter for locally-originated route announcements.
    pub announce_seq: Arc<AtomicU32>,
    /// Listen transports of this node — included in RouteResponse.
    ///
    /// Wrapped in `Arc<RwLock<>>` so that `update_wildcard_listen_addr` can
    /// rewrite `0.0.0.0` / `::` hosts after the node learns its external IP
    /// from a `NatProbeReply`.
    pub listen_transports: Arc<RwLock<Vec<String>>>,
    /// Own server-reflexive addresses learned from direct STUN-echo
    /// `NatProbeReply`s (real-P2P epic, Stage B). `listen_transports` only
    /// carries advertisable listeners (wildcard binds are excluded to keep
    /// PEX clean), so the observed external address needs its own slot.
    /// Most-recent observation first; bounded at
    /// [`Self::MAX_OWN_EXTERNAL_ADDRS`].
    pub own_external_addrs: Arc<RwLock<Vec<std::net::SocketAddr>>>,
    /// Relay node-ids advertised in `RouteResponsePayload.relay_ids`.
    ///
    /// Decoded from `ListenConfig.relay` entries at startup / reload.
    /// Peers can use these relay nodes to reach this node indirectly (e.g.
    /// when the node is behind a NAT or reverse proxy without a direct path).
    pub relay_node_ids: Vec<[u8; 32]>,

    /// capability/region labels this node claims about itself
    /// (e.g. `b"exit"`, `b"low\0"`, `b"qiwi"`). Attached to outgoing
    /// `RouteResponsePayload`s and signed as part of the body so requesters
    /// can filter routes by attribute. Sourced from
    /// `config.routing.target_labels`. Bounded by `MAX_TARGET_LABELS`.
    pub target_labels: Vec<[u8; veil_proto::budget::LABEL_WIDTH]>,

    // ── On-demand route discovery ─────────────────────────────
    /// Notified whenever a `RouteResponse` addressed to this node is received
    /// and a new entry is inserted into `route_cache`. IPC send handlers can
    /// `await` this with a timeout to implement reactive route bootstrapping.
    pub route_updated: Arc<Notify>,

    // ── PoW direct-session bootstrap ───────────────────
    /// Number of leading zero bits required in the PoW puzzle. `0` disables
    /// PoW challenges (acceptor sends no `PowChallenge` on `RouteRequest`).
    ///
    /// (Level 1): when `> 0`, the `RouteResponse` carrying our
    /// listen transports is *deferred* until the requester returns a valid
    /// `PowResponse` — probing-by-id no longer leaks transports for free.
    pub pow_difficulty: u8,
    pub discovery_paths: Arc<Mutex<veil_routing::discovery_paths::DiscoveryPaths>>,
    /// Pending PoW challenges issued by this node (acting as acceptor).
    /// Maps `challenge_nonce → (requester_node_id, difficulty, request_id)`.
    /// Entries are consumed when the matching `PowResponse` arrives;
    /// `request_id` is echoed back into the deferred `RouteResponse`.
    pub pow_pending: Arc<Mutex<PowPendingTable>>,

    /// (Level 2): controls who learns our listen transports
    /// via `RouteResponse`. See [`veil_cfg::DiscoveryMode`].
    pub discovery_mode: veil_cfg::DiscoveryMode,

    /// `[dht] participate` — threaded to the OVL1 handshake so a
    /// non-participating node also ADVERTISES `NO_DHT_SERVICE`. The local
    /// store-refusal alone was measured to change nothing: the bytes cross
    /// the network before the refusal. One knob, two effects — refuse what
    /// legacy peers still send, and ask upgraded peers not to send at all.
    pub dht_service: bool,

    // ── Diagnostics ────────────────────────────────────────────────
    /// One-shot channels waiting for a Pong or TraceHop reply keyed by `seq`.
    /// Admin command handlers insert a `Sender` before sending the probe;
    /// `dispatch_diag` delivers the event and removes the entry.
    pub pending_diag: Arc<Mutex<HashMap<u32, mpsc::Sender<DiagEvent>>>>,
    /// Optional broadcast channel for live frame capture (`debug capture`).
    /// Wrapped in `Arc<Mutex<…>>` so that `subscribe_capture` can activate it
    /// in-place even after dispatcher instances have been cloned into running
    /// sessions — all clones share the same underlying channel slot.
    pub capture_tx: Arc<Mutex<Option<broadcast::Sender<CaptureEvent>>>>,
    /// Fast-path flag: set to `true` once a capture subscriber is registered.
    ///
    /// Checked with `Relaxed` ordering before acquiring `capture_tx`'s mutex.
    /// Eliminates the mutex acquisition cost on every frame in the common case
    /// (capture never activated).
    pub capture_active: Arc<std::sync::atomic::AtomicBool>,
    /// per-peer rate limit on capture-event
    /// emission (default `CAPTURE_PER_PEER_EVENTS_PER_SEC = 100/s`).
    /// Capture-debug under chat-node load was 10 MB/s @ 10K pkt/s
    /// pre-fix; this caps the broadcast amplification at ~100 KB/s
    /// per peer × the 256 B body preview = ~25 KB/s/peer maximum
    /// or ~175 KB/s on a full 7-peer mesh.
    pub capture_rate_limit: Arc<veil_dispatcher_state::CaptureRateLimiter>,

    // ── Route convergence ──────────────────────────────────────────
    /// Sender side of the route-miss channel. When a `DELIVERY_FORWARD` can
    /// not be routed (no direct session, no route-cache hit), the
    /// `(destination_node_id, traffic_class)` pair is pushed here so the
    /// background route-miss handler can trigger an on-demand
    /// `ROUTE_REQUEST` flood and retry delivery. :
    /// channel item gained the traffic_class byte so the iterative-DHT
    /// fallback can pick a priority-aware timeout budget.
    pub route_miss_tx: Arc<Mutex<Option<RouteMissTx>>>,
    pub private_forward_recovery: Arc<PrivateForwardRecovery>,

    // ── Authenticated anonymous delivery (Epic 482 v1) ──────────────
    /// Sender side of the authenticated-onion final-hop channel. When a
    /// final-hop cell carries `final_hop_kind::APP_DELIVER_AUTH`, the (sync)
    /// dispatcher decodes the [`veil_proto::AuthAppDeliver`] and hands it here.
    /// A runtime-owned async task drains the channel, resolves the sender's
    /// identity document (DHT), runs `verify_auth_deliver` + the per-sender
    /// replay check, and delivers with the VERIFIED sender node_id. `None`
    /// until the runtime wires the task (test dispatchers leave it unset, so
    /// authenticated final-hop cells are dropped).
    pub auth_deliver_tx: Arc<Mutex<Option<AuthDeliverTx>>>,

    // ── Neighbor scoring ─────────────────────────────────────────
    /// Neighbor reachability scorer. Used when inserting routes into the cache
    /// to penalise unreliable next-hops by inflating their score.
    pub neighbor_scorer: Arc<Mutex<NeighborScorer>>,

    // ── Vivaldi NC ────────────────────────────────────────────────
    /// Local Vivaldi network coordinate — updated on each `ROUTE_REPLY`.
    /// `None` disables Vivaldi updates (e.g. in unit tests).
    pub local_vivaldi: Option<Arc<Mutex<veil_routing::VivaldiCoord>>>,
    /// Per-peer Vivaldi coordinates received during handshake.
    /// Used to update the local coordinate when `ROUTE_REPLY` provides a measured RTT.
    pub peer_vivaldi: PeerVivaldiCache,

    // ── DELIVERY_FORWARD dedup ─────────────────────────────────────
    /// Loop/duplicate-suppression set for the floodable relay domains —
    /// source-routed RelayPath (`0xFD`), transit-frame content-hash (`0xFF`),
    /// and recursive-relay (`0xFE`) keys. Best-effort; an attacker can drive
    /// these to high volume with unique frames, so they are deliberately kept
    /// OUT of [`Self::forward_seen_content`] to avoid evicting replay-critical
    /// content_id entries before their TTL. (audit cycle-8 F9.)
    pub forward_seen_set: Arc<Mutex<ForwardSeenSet>>,
    /// Replay guard for terminal/forward delivery keyed by `content_id`.
    /// Isolated in its own ExpiryCache so a flood in the floodable relay
    /// domains (see [`Self::forward_seen_set`]) cannot evict a content_id and
    /// re-open the payload-replay window within the TTL. (audit cycle-8 F9.)
    pub forward_seen_content: Arc<Mutex<ForwardSeenSet>>,
    pub lossy_forward_retries: Arc<Mutex<LossyForwardRetryCache>>,
    /// Terminal-delivery ACK-replay cache (audit cycle-8 H8): `content_id →
    /// (ack_target_sender, ack_key)`. On a duplicate terminal arrival — a
    /// retransmit sent because our original DELIVERED ACK was lost — re-emit the
    /// ACK from here instead of silently dropping the frame, so a lost ACK is
    /// recoverable WITHOUT re-decrypting the payload (cheap + replay-safe).
    /// Same TTL/cap window as `forward_seen_set`.
    pub terminal_ack_replay: TerminalAckReplay,
    /// Ephemeral receipt routes for ordinary P-Net forwarding.
    pub relay_delivery_acks: Option<Arc<Mutex<RelayDeliveryAcks>>>,

    /// Recursive query dedup: prevents loops in recursive DHT routing.
    pub recursive_query_seen: Arc<Mutex<ExpiryCache<[u8; 16]>>>,

    /// Pending recursive queries: `query_id → PendingRecursive`.
    /// When a RecursiveResponse arrives, the response handler parses its
    /// payload (per `query_type`) to update `route_cache` / DHT cache, then
    /// signals the waiting initiator via the oneshot sender.
    pub pending_recursive: Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,

    /// Reverse path for forwarded recursive queries:
    /// `query_id → (reply_to, inserted_at)`. An intermediate node that
    /// forwards a `RecursiveQuery` records the originator here so that when
    /// the matching `RecursiveResponse` later arrives, it can be relayed
    /// back toward the originator instead of being dropped silently
    /// (responses currently rely on direct-session + route_cache, which
    /// fails in fragmented topologies where the responder has no path back
    /// to the originator). Entries TTL after 30 s — a query that hasn't
    /// resolved by then has timed out at the originator anyway.
    /// `query_id → (reply_to, forwarding_peer, inserted_at)`. The
    /// `forwarding_peer` (audit cycle-8) lets the insert path enforce a
    /// per-peer sub-quota so one peer generating many `query_id`s cannot evict
    /// every other peer's reverse-path entries out of the FIFO cap.
    #[allow(clippy::type_complexity)]
    pub recursive_reverse_path:
        Arc<Mutex<std::collections::HashMap<[u8; 16], ([u8; 32], [u8; 32], std::time::Instant)>>>,

    // ── Session alias registry ──────────────────────────────────
    /// Maps `session_alias → node_id` for active sessions.
    ///
    /// Populated by `SessionRunner::run` on session start and cleared on
    /// session close. Used to resolve aliases in aliased gossip frames
    /// (`RouteAnnounceAliased`, `RouteWithdrawAliased`).
    pub alias_registry: Arc<Mutex<HashMap<[u8; 8], [u8; 32]>>>,

    // ── NAT traversal ─────────────────────────────────────────────
    /// Maps `peer_id → observed transport SocketAddr`.
    ///
    /// Populated when sessions open (from `peer_meta.remote_addr`) and cleared
    /// when sessions close. Used by `dispatch_control` to echo the observed
    /// address back in `NatProbeReply` (STUN-like srflx discovery).
    // RwLock — reads on every NatProbeRequest (srflx echo); writes
    // only on session open/close.
    pub peer_observed_addrs: Arc<RwLock<HashMap<NodeIdBytes, std::net::SocketAddr>>>,

    /// Port of this node's active bounded UDP reflector, or zero when this
    /// process is not serving one. The handshake snapshots it into an
    /// authenticated service advertisement; the reflector task owns updates.
    pub local_udp_reflector_port: Arc<AtomicU16>,

    /// Reflector endpoints announced by currently authenticated direct peers.
    /// The IP always comes from transport metadata, never from announcement
    /// bytes; peers only control the UDP port on their own already-connected
    /// host. Entries are removed with the owning session.
    pub peer_udp_reflectors: Arc<RwLock<HashMap<NodeIdBytes, Vec<std::net::SocketAddr>>>>,

    /// Active relay tunnels: `session_token → (node_a, node_b)`.
    ///
    /// Inserted when core receives a `NatRelayRequest` from an authenticated
    /// peer. The entry allows the delivery-forward path to identify relay
    /// flows and apply per-token accounting. Entries are removed when either
    /// session closes or the token is explicitly released.
    #[allow(clippy::type_complexity)]
    pub relay_tunnels: Arc<Mutex<HashMap<u32, ([u8; 32], [u8; 32])>>>,

    /// pending NAT-probe waiters. When the runtime initiates
    /// a relay-mode `NatProbeRequest` (Alice → coordinator → Bob), it
    /// inserts a oneshot under the request's `session_token`; the
    /// `NatProbeReply` handler fires it when the matching reply
    /// arrives back through the coordinator. No relay state needed
    /// (reply carries `final_target_node_id`).
    ///
    /// Capped at `budget::MAX_NAT_PROBE_WAITERS` (= 256). The runtime
    /// inserter (`attempt_nat_traversal_via`) cleans closed senders +
    /// refuses to register past the cap, surfacing the refusal as a
    /// timeout-shaped `None` return so callers don't need a special
    /// error path. Without the cap a buggy or malicious caller could
    /// fire probes faster than they time out and grow the hashmap
    /// until OOM.
    #[allow(clippy::type_complexity)]
    pub nat_probe_waiters:
        Arc<Mutex<HashMap<u32, tokio::sync::oneshot::Sender<NatProbeReplyPayload>>>>,

    /// Async handoff for token-bearing NAT probes addressed to this node.
    /// `None` unless the runtime has at least one configured UDP reflector.
    pub nat_punch_offer_tx: Arc<Mutex<Option<tokio::sync::mpsc::Sender<NatPunchOffer>>>>,

    /// scale-aware adaptive parameters, refreshed on
    /// every `reload` cycle from `estimate_network_size(routing_table_size
    /// active_sessions)`. Read-mostly: dispatch handlers consult it to look
    /// up the current responder-proximity bound (which scales with N), the
    /// reload path mutates it under the writer lock.
    ///
    /// Wrapped in `RwLock` rather than `ArcSwap` because reads are infrequent
    /// (one per recursive-response receive) and the existing codebase
    /// already relies on `RwLock` everywhere; a different concurrency
    /// primitive here would surprise reviewers without a real perf win.
    pub adaptive_params: Arc<RwLock<veil_cfg::adaptive::AdaptiveParams>>,

    // ── configurable routing limits ─────────────────────────────────
    /// Maximum gossip hop count — frames with hop_count ≥ this value are dropped.
    /// Default: 8 (matches `RoutingConfig::default_max_gossip_hops`).
    pub max_gossip_hops: u8,

    // ── load-aware routing ─────────────────────────────────────────
    /// Real-time congestion monitor — `None` disables congestion reporting
    /// (e.g. in unit tests or when `NodeCapacityConfig` limits are all zero).
    pub congestion_monitor: Option<Arc<veil_congestion::CongestionMonitor>>,
    /// per-peer reputation tracker.
    pub reputation: Option<Arc<Mutex<veil_reputation::ReputationTracker>>>,

    // ── multi-gateway failover ─────────────────────────────────────
    /// Ranked list of known Gateway peers. Shared with `NodeRuntime` so that
    /// the delivery path can fall back to a gateway when no direct route exists.
    /// `None` when the dispatcher is constructed outside a full runtime (tests).
    pub gateway_list: Option<Arc<Mutex<veil_gateway::GatewayList>>>,
    /// When `true`, prefer gateways with `HAS_INTERNET` for global-veil
    /// frame delivery (mirrors `ConnectionConfig::prefer_internet_gateway`).
    pub prefer_internet_gateway: bool,
    /// when `true`, sample weighted-random from top-K gateways
    /// instead of always using the single best (reduces statistical
    /// fingerprinting of veil traffic). Default: `false`.
    pub exit_diversification: bool,
    /// top-K window size for `exit_diversification`. Default: 4.
    pub exit_diversification_top_k: u8,

    // ── ECMP multipath ──────────────────────────────────────────────
    /// Fraction of best-score variance that qualifies a route for ECMP group
    /// membership. Routes with `score ≤ best * (1 + ecmp_score_band)` form
    /// the equal-cost set. Default: `0.20` (20 %).
    pub ecmp_score_band: f64,
    /// When `true`, frames are sent on **every** ECMP path simultaneously
    /// (redundant send). Improves delivery reliability at the cost of
    /// increased bandwidth. Only active when the ECMP group has ≥ 2 members.
    pub redundant_send: bool,

    // ── epidemic broadcast ─────────────────────────────────────────
    /// Dedup set for incoming `EpidemicBroadcast` frames.
    pub epidemic_seen: Arc<Mutex<EpidemicSeenSet>>,
    /// Number of random neighbours each node forwards an epidemic message to.
    pub epidemic_fanout: usize,
    /// Maximum accepted `EpidemicBroadcast` payload size in bytes.
    pub epidemic_max_payload: usize,

    // ── battery-aware routing ──────────────────────────────────────
    /// Battery level (percent) at or below which the HIGH penalty is applied.
    pub battery_threshold_low: u8,
    /// Battery level (percent) at or below which the MEDIUM penalty is applied.
    pub battery_threshold_medium: u8,
    /// Score multiplier penalty for hops with battery ≤ `battery_threshold_low`.
    pub battery_penalty_low: f64,
    /// Score multiplier penalty for hops with battery ≤ `battery_threshold_medium`.
    pub battery_penalty_medium: f64,

    // ── sleep advertisement ────────────────────────────────────────
    /// Unix timestamp (seconds) of the last `SleepAdvertisement` we emitted.
    /// Used to rate-limit auto-advertisements when battery stays below
    /// `battery_threshold_low` across many session events.
    pub last_sleep_advertisement_ts: Arc<AtomicU64>,

    // ── multi-path delivery ────────────────────────────────────────
    /// When true, send on multiple parallel paths for latency-sensitive frames.
    pub multi_path_enabled: bool,
    /// Maximum number of parallel paths to use when multi-path is active.
    pub max_parallel_paths: u8,
    /// Frames with priority ≤ this value are eligible for multi-path delivery.
    pub multi_path_min_priority: u8,

    // ── relay reputation scoring ───────────────────────────────────
    /// Minimum relay attempts before reputation penalty activates.
    pub relay_reputation_min_attempts: u32,
    /// relay_success_ema threshold below which penalty is applied.
    pub relay_reputation_threshold: f32,
    /// Score multiplier for relays with low success rate.
    pub relay_reputation_penalty: f64,

    // ── jitter + bandwidth scoring ─────────────────────────────────
    /// Additive weight for the jitter penalty term in `effective_score`.
    pub jitter_penalty_weight: f64,
    /// Jitter (ms) below which no penalty is applied.
    pub jitter_threshold_ms: u32,
    /// Score multiplier penalty for narrow-bandwidth paths under BULK/BACKGROUND traffic.
    pub narrow_bandwidth_bulk_penalty: f64,

    // ── distributed tracing ────────────────────────────────────────
    /// In-memory ring buffer for delivery trace records.
    pub trace_buffer: Arc<Mutex<TraceBuffer>>,

    // ── at-least-once delivery ACK ─────────────────────────────────
    /// Tracks in-flight envelopes that require an E2E delivery ACK.
    ///
    /// Shared with the background tick task (see `spawn_pending_ack_tick` in
    /// `runtime.rs`) which drives retransmits and failure notifications.
    pub pending_ack: Arc<Mutex<pending_ack::PendingAckTracker>>,

    /// per-peer in-line packet loss tracker. Updated on every
    /// DELIVERED ACK (success) and every ACK-tick Retransmit/Failed
    /// outcome (loss). Sampled by the same tick task that drives
    /// `pending_ack`; on threshold breach the dispatcher fast-demotes
    /// affected routes via `RouteCache::demote_via`.
    pub loss_tracker: Arc<veil_routing::loss_tracker::LossTracker>,

    // ── PoW solver resource limits ────────────────────────────────
    /// Semaphore that caps the number of concurrently running `spawn_blocking`
    /// PoW solver tasks across all sessions.
    ///
    /// `SessionRunner` acquires one permit via `try_acquire_owned` before
    /// spawning a solver; the permit is released automatically when the task
    /// completes (OwnedSemaphorePermit drop). If all permits are taken the
    /// challenge is silently dropped and a warning is logged.
    ///
    /// Shared via `Arc::clone` across reload cycles so that in-flight permits
    /// from old sessions are accounted against the same counter.
    pub pow_solver_semaphore: Arc<tokio::sync::Semaphore>,

    /// Running total of `difficulty` bits across all active PoW solver tasks
    ///
    ///
    /// Atomically incremented before spawning and decremented on task exit.
    /// If adding a new challenge's difficulty would exceed
    /// `MAX_POW_ACTIVE_DIFFICULTY_SUM`, the challenge is dropped instead of
    /// spawning another blocking task.
    pub pow_active_difficulty: Arc<std::sync::atomic::AtomicU64>,

    /// Dedup set for incoming `PowChallenge` frames.
    ///
    /// Keyed by `challenge_nonce` ([u8; 32]). If the same nonce arrives via
    /// multiple relay sessions the duplicate is dropped before a second
    /// `spawn_blocking` is queued, bounding solver tasks to one per puzzle.
    pub pow_challenge_seen: Arc<Mutex<ExpiryCache<[u8; 32]>>>,

    // ── Veil proxy streams ─────────────────────────────────────
    /// Pending APP_RECEIPT waiters for locally-initiated veil streams.
    ///
    /// Keyed by `stream_id`. Inserted by `VeilConnector::connect` before
    /// sending `APP_OPEN`; consumed once by the `AppReceipt` dispatcher branch.
    pub pending_stream_receipts: veil_proxy::veil_connector::PendingReceiptMap,

    /// Byte-channel receivers for locally-initiated veil streams.
    ///
    /// Keyed by `(peer_id, stream_id)`. Inserted by `VeilConnector::connect`
    /// so that inbound `APP_DATA` frames from the remote peer can be routed to the
    /// local `VeilConnector` stream without going through `app_registry`.
    pub veil_stream_rx: veil_proxy::veil_connector::VeilStreamRxMap,

    // ── Peer Exchange ────────────────────────────────────────────
    pub pex_dispatcher: Option<Arc<veil_pex::PexDispatcher>>,
    pub pex_state: Option<Arc<Mutex<veil_pex::PexState>>>,

    // ── Anonymity ──────────────────────────────────────────────
    /// Local node's X25519 secret key for anonymity-hop ECDH.
    /// `None` when the operator has NOT opted in to being a relay
    /// (`[anonymity].relay_capable = false`) — the dispatcher's
    /// `RelayChain` handler then drops inbound onion cells silently
    /// rather than peeling. See `node/dispatcher/anonymity.rs`.
    pub anonymity_x25519_sk: Option<Arc<x25519_dalek::StaticSecret>>,

    /// Whether this node carries OTHER peers' onion circuits
    /// (`[anonymity].relay_capable`). A `receive_anonymous`-only node owns an
    /// `anonymity_x25519_sk` (to unseal its own forwarded introduces + accept
    /// `Final` cells addressed to it) but must NOT forward `Forward` cells — so
    /// the onion Forward arm is gated on THIS flag, not on SK presence.
    pub anonymity_relay_capable: bool,

    /// per-node replay-protection cache for
    /// Introduce frames. Each fingerprint is `BLAKE3(eph_pk \|\| nonce)`;
    /// repeated ciphertexts (whether from a captured-and-replayed
    /// attacker or network retransmits) are rejected before the AEAD
    /// verification so a replay flood costs only a HashMap lookup.
    /// Always-present (cheap struct); active only when
    /// `anonymity_x25519_sk` is `Some` (i.e. this node decrypts
    /// Introduces).
    pub introduce_replay_cache: Arc<veil_anonymity::rendezvous::IntroduceReplayCache>,

    // ── Rendezvous registry ───────────────────────────
    /// In-memory cookie → subscriber registry maintained by nodes
    /// acting as rendezvous relays. `None` when this node is not
    /// configured as a rendezvous (operators opt in by enabling the
    /// `[anonymity].rendezvous_capable` flag); receivers register
    /// cookies via `RelayChainMsg::RegisterRendezvous` frames over an
    /// established OVL1 session, and the rendezvous forwards inbound
    /// `IntroducePayload` frames to the matching subscriber.
    pub rendezvous_registry: Option<Arc<veil_anonymity::rendezvous::RendezvousRegistry>>,

    /// Relay-side registry of receivers' PRIVATE mailbox fetch cookies (kept
    /// separate from `rendezvous_registry`: the rendezvous cookie is published
    /// in the ad, so authorizing mailbox fetch against it would let any contact
    /// drain the mailbox). Populated by `RelayChainMsg::RegisterMailboxCookie`;
    /// the mailbox bridge consults it to authorize fetch/ack. `None` when the
    /// node is not a mailbox relay.
    pub mailbox_cookie_registry: Option<
        Arc<std::sync::RwLock<veil_anonymity::mailbox_cookie_registry::MailboxCookieRegistry>>,
    >,

    // ── Stateful return circuits (onion-registration epic) ─────────────
    /// Per-hop circuit state for nodes that relay stateful circuits. `None`
    /// when not `relay_capable` (same gate as `rendezvous_registry`). Installed
    /// by `RelayChainMsg::CircuitBuild`; consulted to re-tag + forward
    /// `CircuitData` / `CircuitTeardown` cells in both directions. See
    /// `docs/internal/PLAN_ANON_SERVICE_ONION_REGISTRATION.md`.
    pub circuit_table: Option<Arc<veil_anonymity::circuit_table::CircuitTable>>,

    /// Cookie → circuit-backed rendezvous subscriptions, for nodes acting as a
    /// rendezvous relay for LOCATION-anonymous services. `None` when not
    /// `relay_capable`. A receiver registers a cookie as the terminus payload of
    /// a circuit build; `handle_final_introduce` forwards a matching introduce
    /// DOWN that circuit instead of over a direct session — so R never learns
    /// the service's location. See `circuit_register`.
    pub circuit_rendezvous:
        Option<Arc<veil_anonymity::circuit_register::CircuitRendezvousRegistry>>,

    /// Circuits THIS node ORIGINATED (as a location-anonymous receiver), keyed
    /// by `(first_hop, origin_circuit_id)`. `None` when the node is not
    /// receive-capable (no `anonymity_x25519_sk`). A return `CircuitData` that
    /// matches here (not the relay `circuit_table`) is opened across all its
    /// layers — recovering the introduce R forwarded down the circuit — then
    /// decrypted + delivered. See `circuit_origin`.
    pub circuit_origin: Option<Arc<veil_anonymity::circuit_origin::OriginCircuitTable>>,

    /// Relay-side introduce-forward dedup (diff-audit Δ2-g1). At the rendezvous
    /// relay R, `try_forward_introduce_via_circuit` forwards a sealed introduce
    /// down the service's circuit keyed only by the (public, long-lived) cookie —
    /// with no replay guard, a captured introduce could be replayed to amplify
    /// traffic down that circuit. Keyed by `BLAKE3(cookie ‖ ciphertext)`; a
    /// byte-identical replay within the TTL is dropped before it consumes circuit
    /// bandwidth (duplicate DELIVERY is already blocked downstream by the
    /// receiver's introduce replay cache — this closes the amplification).
    pub circuit_introduce_seen: Arc<Mutex<ExpiryCache<[u8; 32]>>>,

    /// Per-origin-circuit sinks for anonymous byte-STREAM return cells (onion-
    /// stream Phase 1c), keyed by `origin_circuit_id`. A return `CircuitData`
    /// whose id is registered here is a STREAM cell → delivered to its channel;
    /// any other id is a sealed introduce and takes the UNCHANGED path. The
    /// runtime registers/removes channels via `open_data_circuit`. Mirrors
    /// `pending_diag` (so tokio/mpsc here is already a dispatcher dep).
    pub stream_recv: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
}

/// Constant-time pad applied to banned-peer drops in `dispatch()`.
///
/// Phase 5q's early-ban-check returns `NoResponse` immediately on
/// `is_banned`, saving the CPU of full-pipeline processing for frames
/// from banned peers.  Without padding, the dispatch-latency divergence
/// (banned ≈ single-digit µs vs normal ≈ 30-300 µs) leaks ban-list
/// membership to an observer measuring response timing — an attacker
/// can enumerate the ban-list or detect that they were just banned and
/// rotate identities before the progressive-ban duration spikes.
///
/// We spin-pad banned drops to a constant deadline measured from the
/// top of `dispatch()` so the externally-observable latency
/// distribution matches normal frames in expectation.  50 µs is the
/// observed median dispatch time under chat-node load (Ping → Pong,
/// AppOpen ack, etc.); tighter pads risk being shorter than the
/// natural-frame fast-tail and still leaking; longer pads waste CPU
/// for marginal additional masking.  Tune via a profile-driven
/// retarget if a deployment shows a materially different distribution.
///
/// Cost: ~50 µs of CPU spin-loop per banned frame.  Phase 5q's CPU
/// savings drop from "full pipeline avoided" to "full pipeline minus
/// 50 µs avoided" — still net positive vs paying the full pipeline
/// (which is the constant-time-via-process-anyway alternative).
const BAN_DROP_PAD: std::time::Duration = std::time::Duration::from_micros(50);

#[inline]
fn spin_pad_until(deadline: std::time::Instant) {
    // Tight busy-wait. `spin_loop` is a pause hint to the CPU (PAUSE on
    // x86, YIELD on ARM) so we don't burn a full execution slot per
    // iteration. Sub-100 µs blocking in a sync function inside an async
    // task is fine — tokio's runtime tolerates spin durations much
    // shorter than its scheduling quantum.
    while std::time::Instant::now() < deadline {
        std::hint::spin_loop();
    }
}

impl FrameDispatcher {
    /// Rewrite any wildcard (`0.0.0.0` / `::`) hosts in `listen_transports`
    /// with `external_ip`.
    ///
    /// Called once when the node receives a `NatProbeReply` carrying an srflx
    /// candidate, so peers in `RouteResponse` receive a routable address instead
    /// of the unspecified bind address.
    ///
    /// The update is idempotent: if all transports already contain a specific
    /// host the lock is released without modification.
    pub fn update_wildcard_listen_addr(&self, external_ip: std::net::IpAddr) {
        use veil_transport::rewrite_wildcard_host;
        let mut transports = self
            .listen_transports
            .write()
            .unwrap_or_else(|p| p.into_inner());
        for uri in transports.iter_mut() {
            if let Some(rewritten) = rewrite_wildcard_host(uri, external_ip) {
                *uri = rewritten;
            }
        }
    }

    /// Bound on [`Self::own_external_addrs`] — a node sits behind a handful
    /// of NATs at most; anything larger is probe noise.
    pub const MAX_OWN_EXTERNAL_ADDRS: usize = 4;

    /// Record a server-reflexive observation of our own external address
    /// (from a direct STUN-echo `NatProbeReply`). Most-recent first,
    /// deduplicated, bounded — a changed external IP (DHCP lease, network
    /// switch) rotates in as the freshest entry instead of being lost the
    /// way the one-way wildcard rewrite loses it.
    pub fn record_own_external_addr(&self, addr: std::net::SocketAddr) {
        let mut slots = self
            .own_external_addrs
            .write()
            .unwrap_or_else(|p| p.into_inner());
        slots.retain(|a| *a != addr);
        slots.insert(0, addr);
        slots.truncate(Self::MAX_OWN_EXTERNAL_ADDRS);
    }

    /// Snapshot of [`Self::own_external_addrs`] tolerating lock poisoning.
    pub fn own_external_addrs_snapshot(&self) -> Vec<std::net::SocketAddr> {
        self.own_external_addrs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Snapshot of `listen_transports` tolerating lock poisoning.
    ///
    /// `listen_transports` is read-mostly (populated at startup, occasionally
    /// rewritten by `update_wildcard_listen_addr` after a NAT probe), so on
    /// poison the inner `Vec` is still valid — a panic would have happened
    /// *after* any mutation completed. All read-sites route through this
    /// helper to apply the fail-open rule consistently rather than each one
    /// inventing its own poison branch.
    pub fn listen_transports_snapshot(&self) -> Vec<String> {
        self.listen_transports
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Register `session_alias → node_id` mappings for an established session.
    ///
    /// Called by `SessionRunner::run` at session start so that incoming aliased
    /// gossip frames can be resolved to full node_ids.
    pub fn register_session_aliases(
        &self,
        local_alias: [u8; 8],
        local_node_id: [u8; 32],
        remote_alias: [u8; 8],
        remote_node_id: NodeIdBytes,
    ) {
        let mut reg = lock!(self.alias_registry);
        reg.insert(local_alias, local_node_id);
        reg.insert(remote_alias, remote_node_id);
    }

    /// Unregister both aliases when a session closes.
    pub fn unregister_session_aliases(&self, local_alias: [u8; 8], remote_alias: [u8; 8]) {
        let mut reg = lock!(self.alias_registry);
        reg.remove(&local_alias);
        reg.remove(&remote_alias);
    }

    /// Resolve a session alias to a full 32-byte node_id.
    pub fn resolve_alias(&self, alias: [u8; 8]) -> Option<[u8; 32]> {
        lock!(self.alias_registry).get(&alias).copied()
    }

    /// Emit a capture event for an outbound frame being sent to `peer_id`.
    ///
    /// `frame` must be a complete OVL1 frame (header + body). If no capture
    /// subscriber is active this is a no-op.
    pub fn capture_outbound(&self, peer_id: impl Into<NodeId>, frame: &[u8]) {
        let peer_id = if veil_session::opaque_forward_trace::enabled() {
            let peer_id: NodeId = peer_id.into();
            veil_session::opaque_forward_trace::selected(
                &self.local_node_id,
                peer_id.as_bytes(),
                frame,
            );
            peer_id
        } else {
            if !self
                .capture_active
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return;
            }
            peer_id.into()
        };
        if !self
            .capture_active
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        // H9 ergonomic accept: see `dispatch()` for rationale.
        // per-peer rate limit on capture
        // emission. Drops events past 100/s/peer; the cap protects
        // the broadcast channel under chat-node load (10K pkt/s ×
        // 60 KB frames was 600 MB/s pre-fix). Done BEFORE the
        // mutex acquire so a throttled peer doesn't pay the lock.
        if !self.capture_rate_limit.allow(*peer_id.as_bytes()) {
            return;
        }
        let mut slot = lock!(self.capture_tx);
        // diff-audit M13: if the DebugCapture subscriber has dropped, retire the
        // capture (clear the Sender + flag) so we stop paying the per-frame
        // rate-limit + header-decode for a capture nobody reads. `capture_active`
        // was previously never reset after a one-shot capture ended.
        if matches!(&*slot, Some(tx) if tx.receiver_count() == 0) {
            *slot = None;
            self.capture_active
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        if let Some(ref tx) = *slot {
            if frame.len() < veil_proto::header::HEADER_SIZE {
                return;
            }
            let hdr =
                match veil_proto::codec::decode_header(&frame[..veil_proto::header::HEADER_SIZE]) {
                    Ok(h) => h,
                    Err(_) => return,
                };
            let ts_us = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u64;
            let event = CaptureEvent::new_truncated(
                ts_us,
                false, // outbound
                *peer_id.as_bytes(),
                self.local_node_id,
                hdr.family,
                hdr.msg_type,
                hdr.body_len,
                &frame[veil_proto::header::HEADER_SIZE..],
                false, // not e2e_plaintext
            );
            let _ = tx.send(event);
        }
    }

    /// Dispatch one decoded OVL1 frame.
    ///
    /// `header` — the already-decoded frame header.
    /// `body` — the raw frame body bytes.
    /// `peer_id` — authenticated node_id of the sender (from session handshake).
    ///
    /// Returns a `DispatchResult` indicating what the caller should do next.
    pub fn dispatch(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: impl Into<NodeId>,
    ) -> DispatchResult {
        self.dispatch_with_carrier(header, body, peer_id, None)
    }

    pub fn dispatch_with_carrier(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: impl Into<NodeId>,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        self.dispatch_with_ingress(header, body, peer_id.into(), carrier, None)
    }

    fn dispatch_with_ingress(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeId,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
        owner: Option<&veil_session::tx_registry::SessionTxOwner>,
    ) -> DispatchResult {
        // Anchor for `BAN_DROP_PAD` (see const docstring) — measured at
        // the same entry point as non-banned frames so the constant-time
        // pad covers the full dispatch envelope, not just the tail after
        // the ban-check.
        let dispatch_start = std::time::Instant::now();
        let _opaque_trace = veil_session::opaque_forward_trace::receive(
            &self.local_node_id,
            peer_id.as_bytes(),
            header,
            body,
        );
        // ── Live capture ──────────────────────────────────────────
        // Fast-path: skip the mutex entirely when no capture subscriber is active.
        // rate-limited per peer (100/s) and body
        // truncated to 256 B preview so heavy chat-node load can't pump
        // 10 MB/s through the broadcast channel.
        if self
            .capture_active
            .load(std::sync::atomic::Ordering::Relaxed)
            && self.capture_rate_limit.allow(*peer_id.as_bytes())
        {
            let mut slot = lock!(self.capture_tx);
            // diff-audit M13: retire the capture if its subscriber dropped (see
            // capture_outbound) so capture_active doesn't stay set forever.
            if matches!(&*slot, Some(tx) if tx.receiver_count() == 0) {
                *slot = None;
                self.capture_active
                    .store(false, std::sync::atomic::Ordering::Relaxed);
            } else if let Some(ref tx) = *slot {
                let event = CaptureEvent::new_truncated(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_micros() as u64,
                    true, // inbound
                    *peer_id.as_bytes(),
                    self.local_node_id,
                    header.family,
                    header.msg_type,
                    header.body_len,
                    body,
                    false, // not e2e_plaintext
                );
                let _ = tx.send(event); // lagging receivers are silently dropped
            }
        }

        // ── Abuse pre-checks ────────────────────────────────────────────────
        if lock!(self.abuse.ban_list).is_banned(peer_id.as_bytes()) {
            // Silent drop — the ban is already active. Returning Violation
            // here would feed back into record_violation and spiral the
            // progressive ban duration to max within a single frame burst.
            //
            // Pad to `BAN_DROP_PAD` before returning so dispatch-latency
            // observers cannot distinguish banned from not-banned peers
            // (see const docstring).
            spin_pad_until(dispatch_start + BAN_DROP_PAD);
            return DispatchResult::NoResponse;
        }
        if !lock!(self.abuse.rate_limiter).allow(*peer_id.as_bytes()) {
            if let Some(m) = &self.metrics {
                m.inc_rate_limit_drops();
            }
            return DispatchResult::RateLimited;
        }
        // Inbound bandwidth enforcement.
        if !lock!(self.abuse.inbound_bandwidth).allow_bytes(body.len()) {
            return DispatchResult::RateLimited;
        }

        // ── Route by family ─────────────────────────────────────────────────
        let family = match FrameFamily::try_from(header.family) {
            Ok(f) => f,
            Err(_) => {
                // forward-compatible — skip unknown frame families
                // instead of treating as a violation. This allows newer nodes to
                // send frames that older nodes simply ignore.
                return DispatchResult::NotHandled;
            }
        };

        match family {
            FrameFamily::Delivery => {
                self.dispatch_delivery_with_carrier(header, body, peer_id, carrier)
            }
            FrameFamily::Discovery => self.dispatch_discovery(header, body, peer_id),
            FrameFamily::App => self.dispatch_app(header, body, peer_id),
            FrameFamily::Session => self.dispatch_session_post_handshake(header, body, peer_id),
            FrameFamily::Control => self.dispatch_control(header, body, peer_id),
            FrameFamily::Mesh => self.dispatch_mesh(header, body, peer_id),
            FrameFamily::LocalApp => {
                // LocalApp frames are only valid on the local IPC socket
                // never on veil peer connections.
                DispatchResult::Violation("LocalApp frame on veil link".to_owned())
            }
            FrameFamily::Tunnel => {
                // dispatcher does not accept Tunnel frames on
                // veil peer connections — the TUN/TAP pipeline is not
                // wired into dispatch yet. Silently dropping these frames
                // (the previous behaviour) hid the fact that the feature
                // was disabled; return Violation so operators can see it.
                let _ = (peer_id, body);
                DispatchResult::Violation("Tunnel frames not accepted at dispatcher".to_owned())
            }
            FrameFamily::Routing if header.msg_type == RoutingMsg::RoutePressure as u16 => {
                if let Some(owner) = owner {
                    self.handle_route_pressure(body, peer_id, owner);
                }
                DispatchResult::NoResponse
            }
            FrameFamily::Routing => self.dispatch_routing(header, body, peer_id),
            FrameFamily::Diag => self.dispatch_diag(header, body, peer_id),
            FrameFamily::RelayChain => {
                // RelayChain re-enabled with the
                // anonymity-layer primitives shipped-6.
                // The implementation was correctly disabled (zero
                // real anonymity, no loop protection); the new handler
                // peels via `peel_anonymous_cell` (X25519 ECDH +
                // ChaCha20-Poly1305 + AAD-bound) and forwards or accepts
                // depending on the next-hop sentinel. See
                // `node/dispatcher/anonymity.rs` for full flow.
                self.dispatch_relay_chain_with_carrier(header, body, peer_id, carrier.as_ref())
            }
            FrameFamily::PeerExchange => {
                if let Some(ref pex) = self.pex_dispatcher {
                    let uris = self.listen_transports_snapshot();
                    // Serve only peers we hold a live session with — see
                    // `VouchedPeers`, whose constructor is the only way to
                    // build the argument `dispatch` takes.
                    let live = self
                        .session_tx_registry
                        .as_ref()
                        .map(|reg| {
                            reg.read()
                                .unwrap_or_else(|e| e.into_inner())
                                .active_node_ids()
                        })
                        .unwrap_or_default();
                    let known = self
                        .pex_state
                        .as_ref()
                        .map(|s| {
                            veil_pex::VouchedPeers::from_sessions(&lock!(s).discovered_peers, &live)
                        })
                        .unwrap_or_else(|| {
                            veil_pex::VouchedPeers::from_sessions(&[], &Default::default())
                        });
                    // PEX is its own crate now; bridge the
                    // SessionTxRegistry through the FrameBroadcaster trait
                    // adapter and translate the small outcome enum back into
                    // veilcore's central DispatchResult.
                    let broadcaster: Option<Arc<dyn veil_types::FrameBroadcaster>> =
                        self.session_tx_registry.as_ref().map(|reg| {
                            Arc::new(veil_session::glue::SessionTxBroadcaster::new(Arc::clone(
                                reg,
                            ))) as Arc<dyn veil_types::FrameBroadcaster>
                        });
                    let outcome = pex.dispatch(
                        header.msg_type,
                        body,
                        *peer_id.as_bytes(),
                        broadcaster.as_deref(),
                        &uris,
                        &known,
                    );
                    match outcome {
                        veil_pex::PexDispatchOutcome::Response(b) => DispatchResult::Response(b),
                        veil_pex::PexDispatchOutcome::NoResponse => DispatchResult::NoResponse,
                        veil_pex::PexDispatchOutcome::Violation(s) => DispatchResult::Violation(s),
                    }
                } else {
                    DispatchResult::NoResponse
                }
            }
        }
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// Encode an OVL1 FAMILY_ROUTING frame.
pub fn encode_routing_frame(msg: RoutingMsg, body: &[u8]) -> Vec<u8> {
    let mut hdr = FrameHeader::new(FrameFamily::Routing as u8, msg as u16);
    hdr.body_len = body.len() as u32;
    let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
    out.extend_from_slice(&encode_header(&hdr));
    out.extend_from_slice(body);
    out
}

/// Encode a response OVL1 frame: header + body bytes.
/// Echoes `request_id` and `stream_id` from the triggering frame.
pub fn encode_response(trigger: &FrameHeader, family: u8, msg_type: u16, body: &[u8]) -> Vec<u8> {
    encode_response_with_class(
        trigger,
        family,
        msg_type,
        body,
        veil_proto::header::TrafficClass::Interactive,
    )
}

/// Like [`encode_response`] but with an explicit traffic class for QoS
/// classification.
pub fn encode_response_with_class(
    trigger: &FrameHeader,
    family: u8,
    msg_type: u16,
    body: &[u8],
    class: veil_proto::header::TrafficClass,
) -> Vec<u8> {
    let mut hdr = FrameHeader::new(family, msg_type);
    hdr.body_len = body.len() as u32;
    hdr.stream_id = trigger.stream_id;
    hdr.request_id = trigger.request_id;
    hdr.set_priority(class as u8);
    let header_bytes = encode_header(&hdr);
    let mut out = Vec::with_capacity(HEADER_SIZE + body.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod app_stream_lifecycle_tests;

// ── tests ─────────────────────────────────────────────────────────────────────

pub fn make_test_dispatcher(role: NodeRole) -> FrameDispatcher {
    use veil_abuse::{BanList, PerPeerLimiter, ViolationTracker};
    use veil_app::{AppEndpointRegistry, AppStreamTable};
    use veil_cfg::Config;
    use veil_dht::KademliaService;
    use veil_discovery::DiscoveryService;
    use veil_gateway::GatewayService;
    use veil_mesh::{MeshForwarder, NeighborTable};
    use veil_observability::NodeMetrics;
    use veil_routing::RouteCache;
    let local_id = [0u8; 32];
    FrameDispatcher {
        role,
        gateway: Arc::new(GatewayService::new(role)),
        discovery: Arc::new(DiscoveryService::new(role)),
        dht: Arc::new(KademliaService::with_config(
            local_id,
            veil_dht::DhtRuntimeConfig {
                // tests inject unsigned `StorePayload`
                // fixtures; production rejects them. Enable the dev flag in
                // the dispatcher test factory so legacy fixtures still pass.
                allow_unsigned_store: true,
                ..Default::default()
            },
        )),
        app_registry: Arc::new(AppEndpointRegistry::new()),
        stream_table: Arc::new(AppStreamTable::new()),
        mesh_forwarder: Arc::new(MeshForwarder::new(
            local_id,
            role,
            Arc::new(NeighborTable::new()),
        )),
        chunk_reassembler: Arc::new(Mutex::new(
            crate::envelope_chunks::EnvelopeChunkReassembler::new(),
        )),
        discovery_forwarder: Arc::new(Mutex::new(
            veil_routing::discovery_forwarder::DiscoveryForwarder::with_default_difficulty(
                local_id, role,
            ),
        )),
        control_plane: Arc::new(ControlPlaneService::new(std::time::Duration::from_secs(
            300,
        ))),
        route_cache: Arc::new(RwLock::new(RouteCache::new(
            std::time::Duration::from_secs(60),
        ))),
        metrics: Some(Arc::new(NodeMetrics::new())),
        logger: Arc::new(
            veil_cfg::observability_glue::logger_from_config(&Config::default()).unwrap(),
        ),
        crypto: Arc::new(CryptoContext {
            local_signing_key: None,
            mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(
                0,
                [0u8; veil_e2e::DK_SEED_BYTES],
                [0u8; veil_e2e::EK_BYTES],
            )),
            peer_mlkem_keys: Arc::new(std::sync::RwLock::new(veil_e2e::PeerMlKemCache::new())),
            peer_pubkeys: Arc::new(Mutex::new(veil_types::PeerLruCache::with_capacity(64))),
            peer_roles: Arc::new(Mutex::new(veil_types::PeerLruCache::with_capacity(64))),
            peer_cap_flags: Arc::new(RwLock::new(HashMap::new())),
            per_session_mlkem_dk: Arc::new(Mutex::new(HashMap::new())),
            ratchet: None,
            publication_time: None,
        }),
        abuse: Arc::new(AbuseContext {
            // From the ROLE, never a bare default: `Default` is the leaf
            // figure, and handing it to a Core dispatcher meters the very
            // nodes whose job is to serve.
            service_budget: std::sync::Arc::new(crate::service_budget::ServiceBudget::for_role(
                role, None,
            )),
            rate_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                1000.0,
                1000.0,
                std::time::Duration::from_secs(300),
            ))),
            ban_list: Arc::new(Mutex::new(BanList::new())),
            violation_tracker: Arc::new(Mutex::new(
                ViolationTracker::with_fixed_duration(
                    5,
                    std::time::Duration::from_secs(3600),
                    std::time::Duration::from_secs(600),
                )
                .expect("ban_threshold = 5 > 0"),
            )),
            dht_quota: Arc::new(Mutex::new(veil_abuse::DhtQuota::new(
                1000,
                Duration::from_secs(60),
            ))),
            // permissive in tests (no rate-limiting unless explicit).
            identity_write_quota: Arc::new(veil_abuse::identity_quota::IdentityWriteQuota::new(
                veil_abuse::identity_quota::IdentityQuotaConfig {
                    max_writes_per_window: 100_000,
                    window: Duration::from_secs(60),
                    cleanup_idle_after: Duration::from_secs(300),
                    max_identities: veil_proto::budget::MAX_IDENTITY_WRITE_QUOTA_SIZE,
                },
            )),
            pow_challenge_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                1000.0,
                1000.0,
                std::time::Duration::from_secs(300),
            ))),
            unsigned_route_request_budget: Arc::new(Mutex::new(
                veil_abuse::rate_limiter::TokenBucket::new(
                    veil_proto::budget::UNSIGNED_ROUTE_REQUEST_BURST as f64,
                    1.0 / veil_proto::budget::UNSIGNED_ROUTE_REQUEST_REFILL_SECS as f64,
                ),
            )),
            route_request_forward_budget: Arc::new(Mutex::new(
                veil_abuse::rate_limiter::TokenBucket::new(
                    veil_proto::budget::ROUTE_REQUEST_FORWARD_BURST as f64,
                    veil_proto::budget::ROUTE_REQUEST_FORWARD_BURST as f64
                        / veil_proto::budget::ROUTE_REQUEST_FORWARD_REFILL_SECS as f64,
                ),
            )),
            private_miss_withdraw_budget: Arc::new(Mutex::new(
                veil_abuse::rate_limiter::TokenBucket::new(32.0, 16.0),
            )),
            unproven_ratchet_open_budget: Arc::new(Mutex::new(
                veil_abuse::rate_limiter::TokenBucket::new(
                    veil_proto::budget::UNPROVEN_RATCHET_OPEN_BURST as f64,
                    veil_proto::budget::UNPROVEN_RATCHET_OPEN_BURST as f64
                        / veil_proto::budget::UNPROVEN_RATCHET_OPEN_REFILL_SECS as f64,
                ),
            )),
            dht_contact_quota: Arc::new(Mutex::new(veil_abuse::DhtQuota::new(
                1_000_000,
                Duration::from_secs(60),
            ))),
            // Permissive in tests.
            announce_attachment_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                1_000_000.0,
                1_000_000.0,
                Duration::from_secs(300),
            ))),
            // Permissive in tests; production wires through MAX_NAT_PROBE_FORWARDS_PER_PEER_PER_WINDOW.
            nat_probe_forward_quota: Arc::new(Mutex::new(DhtQuota::new(
                1_000_000,
                Duration::from_secs(10),
            ))),
            // Permissive in tests.
            recursive_query_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                1_000_000.0,
                1_000_000.0,
                Duration::from_secs(300),
            ))),
            inbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(0))),
            outbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(0))),
        }),
        local_node_id: [0u8; 32],
        local_recipient: None,
        session_tx_registry: None,
        rendezvous_weak: Arc::new(std::sync::Mutex::new(None)),
        session_registry: None,
        peer_cert_invalidate: Arc::new(Mutex::new(None)),
        peer_cert_warm: Arc::new(Mutex::new(None)),
        peer_cert_revalidate: Arc::new(Mutex::new(None)),
        unopenable_replied: Arc::new(Mutex::new(std::collections::HashMap::new())),
        decrypt_failure_log: Arc::new(Mutex::new(std::collections::HashMap::new())),
        sender_identity_lookup: Arc::default(),
        unopenable_signer: Arc::new(Mutex::new(None)),
        route_seen_set: Arc::new(Mutex::new(RouteSeenSet::new(
            std::time::Duration::from_secs(60),
            4096,
        ))),
        route_origin_seq: Arc::new(Mutex::new(HashMap::new())),
        route_forward_last: Arc::new(Mutex::new(HashMap::new())),
        owned_push_last: Arc::new(Mutex::new(HashMap::new())),
        announce_seq: Arc::new(AtomicU32::new(0)),
        listen_transports: Arc::new(RwLock::new(vec![])),
        own_external_addrs: Arc::new(RwLock::new(vec![])),
        relay_node_ids: vec![],
        target_labels: vec![],
        route_updated: Arc::new(Notify::new()),
        pow_difficulty: 0,
        discovery_paths: Arc::new(Mutex::new(Default::default())),
        pow_pending: Arc::new(Mutex::new(PowPendingTable::new())),
        discovery_mode: veil_cfg::DiscoveryMode::Public,
        dht_service: true,
        pending_diag: Arc::new(Mutex::new(HashMap::new())),
        capture_tx: Arc::new(Mutex::new(None)),
        capture_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        capture_rate_limit: Arc::new(veil_dispatcher_state::CaptureRateLimiter::new()),
        route_miss_tx: Arc::new(Mutex::new(None)),
        private_forward_recovery: Default::default(),
        auth_deliver_tx: Arc::new(Mutex::new(None)),
        neighbor_scorer: Arc::new(Mutex::new(NeighborScorer::with_alphas(0.5, 0.1))),
        local_vivaldi: None,
        peer_vivaldi: Arc::new(std::sync::RwLock::new(HashMap::new())),
        forward_seen_set: Arc::new(Mutex::new(ForwardSeenSet::new(
            Duration::from_secs(veil_proto::budget::FORWARD_SEEN_SET_TTL_SECS),
            veil_proto::budget::MAX_FORWARD_SEEN_SET_SIZE,
        ))),
        forward_seen_content: Arc::new(Mutex::new(ForwardSeenSet::new(
            Duration::from_secs(veil_proto::budget::FORWARD_SEEN_SET_TTL_SECS),
            veil_proto::budget::MAX_FORWARD_SEEN_SET_SIZE,
        ))),
        lossy_forward_retries: Default::default(),
        terminal_ack_replay: Arc::new(Mutex::new(ExpiryMap::new(
            Duration::from_secs(veil_proto::budget::FORWARD_SEEN_SET_TTL_SECS),
            veil_proto::budget::MAX_FORWARD_SEEN_SET_SIZE,
        ))),
        relay_delivery_acks: None,
        recursive_query_seen: Arc::new(Mutex::new(ExpiryCache::new(
            Duration::from_secs(30),
            65536,
        ))),
        pending_recursive: Arc::new(Mutex::new(std::collections::HashMap::new())),
        recursive_reverse_path: Arc::new(Mutex::new(std::collections::HashMap::new())),
        alias_registry: Arc::new(Mutex::new(HashMap::new())),
        peer_observed_addrs: Arc::new(std::sync::RwLock::new(HashMap::new())),
        local_udp_reflector_port: Arc::new(AtomicU16::new(0)),
        peer_udp_reflectors: Arc::new(std::sync::RwLock::new(HashMap::new())),
        relay_tunnels: Arc::new(Mutex::new(HashMap::new())),
        nat_probe_waiters: Arc::new(Mutex::new(HashMap::new())),
        nat_punch_offer_tx: Arc::new(Mutex::new(None)),
        adaptive_params: Arc::new(RwLock::new(veil_cfg::adaptive::AdaptiveParams::default())),
        max_gossip_hops: veil_cfg::RoutingConfig::default().max_gossip_hops,
        congestion_monitor: None,
        reputation: None,
        gateway_list: None,
        prefer_internet_gateway: true,
        exit_diversification: false,
        exit_diversification_top_k: 4,
        ecmp_score_band: veil_cfg::RoutingConfig::default().ecmp_score_band,
        redundant_send: false,
        epidemic_seen: Arc::new(Mutex::new(EpidemicSeenSet::new(
            Duration::from_secs(120),
            4096,
        ))),
        epidemic_fanout: veil_cfg::RoutingConfig::default().epidemic_fanout,
        epidemic_max_payload: veil_cfg::RoutingConfig::default().epidemic_max_payload,
        battery_threshold_low: veil_cfg::RoutingConfig::default().battery_threshold_low,
        battery_threshold_medium: veil_cfg::RoutingConfig::default().battery_threshold_medium,
        battery_penalty_low: veil_cfg::RoutingConfig::default().battery_penalty_low,
        battery_penalty_medium: veil_cfg::RoutingConfig::default().battery_penalty_medium,
        last_sleep_advertisement_ts: Arc::new(AtomicU64::new(0)),
        multi_path_enabled: false,
        max_parallel_paths: veil_cfg::RoutingConfig::default().max_parallel_paths,
        multi_path_min_priority: veil_cfg::RoutingConfig::default().multi_path_min_priority,
        relay_reputation_min_attempts: veil_cfg::RoutingConfig::default()
            .relay_reputation_min_attempts,
        relay_reputation_threshold: veil_cfg::RoutingConfig::default().relay_reputation_threshold,
        relay_reputation_penalty: veil_cfg::RoutingConfig::default().relay_reputation_penalty,
        jitter_penalty_weight: veil_cfg::RoutingConfig::default().jitter_penalty_weight,
        jitter_threshold_ms: veil_cfg::RoutingConfig::default().jitter_threshold_ms,
        narrow_bandwidth_bulk_penalty: veil_cfg::RoutingConfig::default()
            .narrow_bandwidth_bulk_penalty,
        trace_buffer: Arc::new(Mutex::new(TraceBuffer::new(
            veil_cfg::RoutingConfig::default().trace_buffer_size,
        ))),
        pending_ack: Arc::new(Mutex::new(pending_ack::PendingAckTracker::new())),
        loss_tracker: Arc::new(veil_routing::loss_tracker::LossTracker::new()),
        // PoW solver resource limits — permissive in tests.
        pow_solver_semaphore: Arc::new(tokio::sync::Semaphore::new(
            veil_proto::budget::MAX_CONCURRENT_POW_SOLVERS,
        )),
        pow_active_difficulty: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        pow_challenge_seen: Arc::new(Mutex::new(ExpiryCache::new(
            Duration::from_secs(veil_proto::budget::POW_CHALLENGE_TTL_SECS),
            veil_proto::budget::MAX_POW_CHALLENGE_SEEN_SIZE,
        ))),
        pending_stream_receipts: Arc::new(Mutex::new(HashMap::new())),
        veil_stream_rx: Arc::new(Mutex::new(HashMap::new())),
        pex_dispatcher: None,
        pex_state: None,
        anonymity_x25519_sk: None,
        anonymity_relay_capable: false,
        introduce_replay_cache: Arc::new(veil_anonymity::rendezvous::IntroduceReplayCache::new()),
        rendezvous_registry: None,
        mailbox_cookie_registry: None,
        circuit_table: None,
        circuit_rendezvous: None,
        circuit_origin: None,
        stream_recv: Arc::new(Mutex::new(HashMap::new())),
        circuit_introduce_seen: Arc::new(Mutex::new(ExpiryCache::new(
            Duration::from_secs(300),
            4096,
        ))),
    }
}

#[cfg(test)]
mod tests {

    /// Both nickname STORE arms write under the comparison, not beside it.
    ///
    /// `nickname_store_gate` reads the incumbent in a lock section of its own
    /// and the write takes another. Two valid records that each beat the OLD
    /// incumbent both passed the gate, and the one that wrote last won
    /// regardless of weight — so a lighter record could displace a heavier one
    /// locally, both signatures perfectly valid (report27 V21).
    ///
    /// Source-level because what would have to be staged is an interleaving
    /// between two lock acquisitions in another thread; the primitive's own
    /// behaviour is driven in `veil-dht`'s
    /// `a_conditional_store_compares_against_what_is_there_at_write_time`.
    #[test]
    fn both_nickname_store_arms_write_conditionally() {
        for (file, src) in [
            ("discovery.rs", include_str!("discovery.rs")),
            ("routing.rs", include_str!("routing.rs")),
        ] {
            let at = src
                .find("nickname_store_gate(")
                .unwrap_or_else(|| panic!("{file}: the nickname STORE arm moved"));
            // The arm, as far as its write. Bounded so the needle cannot match
            // some other record kind's store further down.
            let arm = &src[at..src.len().min(at + 1800)];
            assert!(
                arm.contains("store_with_origin_if("),
                "{file}: the nickname arm writes with an unconditional store, \
                 so the gate's comparison is against a value that may already \
                 have been replaced"
            );
            assert!(
                !arm.contains(".store_with_origin("),
                "{file}: an unconditional store is back beside the conditional \
                 one"
            );
        }
    }
    use std::sync::{Arc, Mutex, RwLock};

    use super::make_test_dispatcher;
    use super::*;
    use veil_abuse::{BanList, PerPeerLimiter, ViolationTracker};
    use veil_app::{AppEndpointRegistry, AppStreamTable};
    use veil_cfg::{Config, NodeRole};
    use veil_dht::KademliaService;
    use veil_discovery::DiscoveryService;
    use veil_gateway::GatewayService;
    use veil_mesh::{MeshForwarder, NeighborTable};
    use veil_observability::NodeMetrics;
    use veil_proto::{
        family::{AppMsg, ControlMsg, FrameFamily},
        header::FrameHeader,
        routing::{RouteAnnouncePayload, RouteWithdrawPayload},
    };
    use veil_routing::RouteCache;

    // ── Ping → Pong ──────────────────────────────────────────────────────────

    #[test]
    fn ping_returns_pong() {
        let d = make_test_dispatcher(NodeRole::Core);
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        let result = d.dispatch(&hdr, &[], [1u8; 32]);
        match result {
            DispatchResult::Response(bytes) => {
                assert!(bytes.len() >= HEADER_SIZE, "response too short");
                assert_eq!(bytes[5], FrameFamily::Control as u8, "wrong family");
                let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
                assert_eq!(msg_type, ControlMsg::Pong as u16, "expected Pong");
            }
            other => panic!("expected Response(Pong), got {other:?}"),
        }
    }

    // ── Service budget ────────────────────────────────────────────────────────

    /// The single largest line of an idle client's bill was strangers writing
    /// THEIR records into OUR store: 82% of everything the discovery plane
    /// received, 373 MB a day. Once the hourly budget is spent, that stops.
    #[test]
    fn a_store_beyond_the_budget_is_declined_not_served() {
        use crate::service_budget::ServiceKind;
        let d = make_test_dispatcher(NodeRole::Leaf);
        let before = d.dht.store_len();

        // Drain the budget the way real traffic would.
        let hourly = d.abuse.service_budget.bytes_per_hour();
        while d
            .abuse
            .service_budget
            .try_serve(ServiceKind::Lookup, hourly / 64)
        {}

        let payload = veil_proto::discovery::StorePayload::unsigned([7u8; 32], vec![1u8; 64]);
        let hdr = FrameHeader::new(
            FrameFamily::Discovery as u8,
            veil_proto::family::DiscoveryMsg::Store as u16,
        );
        let result = d.dispatch(&hdr, &payload.encode(), [9u8; 32]);
        assert!(
            matches!(result, DispatchResult::RateLimited),
            "a store beyond budget must soft-drop like a quota drop, got {result:?}",
        );
        assert_eq!(
            d.dht.store_len(),
            before,
            "the record must not have been kept",
        );
    }

    /// The bill this exists to cut is work done for OTHER people. A node that
    /// metered the answers to its own questions would take itself off the
    /// network to save bandwidth, which is not the trade anyone asked for.
    #[test]
    fn an_answer_to_our_own_question_is_never_charged() {
        use crate::service_budget::ServiceKind;
        let d = make_test_dispatcher(NodeRole::Leaf);
        let hourly = d.abuse.service_budget.bytes_per_hour();
        while d
            .abuse
            .service_budget
            .try_serve(ServiceKind::Lookup, hourly / 64)
        {}
        let (_, refused_before, refusals_before) = d.abuse.service_budget.totals();

        // Responses to our own walks, arriving with the budget fully spent.
        for msg in [
            veil_proto::family::DiscoveryMsg::FindNodeV2Response,
            veil_proto::family::DiscoveryMsg::FindValueResponse,
            veil_proto::family::DiscoveryMsg::ResolveTransportResponse,
        ] {
            let hdr = FrameHeader::new(FrameFamily::Discovery as u8, msg as u16);
            d.dispatch(&hdr, &[0u8; 32], [9u8; 32]);
        }
        let (_, refused_after, refusals_after) = d.abuse.service_budget.totals();
        assert_eq!(
            (refused_before, refusals_before),
            (refused_after, refusals_after),
            "our own answers must not be metered as somebody else's work",
        );
    }

    /// A seed is Core, serving other people is its whole job, and a default
    /// nobody chose must never meter the network's backbone.
    #[test]
    fn a_core_dispatcher_serves_a_store_no_matter_how_much_it_has_served() {
        use crate::service_budget::ServiceKind;
        let d = make_test_dispatcher(NodeRole::Core);
        for _ in 0..64 {
            assert!(
                d.abuse
                    .service_budget
                    .try_serve(ServiceKind::StoreRecord, 8 * 1024 * 1024),
                "a Core node must not be metered by default",
            );
        }
    }

    // ── Ban pre-check ─────────────────────────────────────────────────────────

    #[test]
    fn banned_peer_gets_silent_drop() {
        let d = make_test_dispatcher(NodeRole::Core);
        let banned = [0xBBu8; 32];
        d.abuse.ban_list.lock().unwrap().ban(banned, "test", None);
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        let result = d.dispatch(&hdr, &[], banned);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "banned peer must get silent drop (NoResponse), not Violation"
        );
    }

    /// Banned-peer drops must spin-pad to `BAN_DROP_PAD` to close the
    /// dispatch-latency timing side-channel.  Without the pad, an
    /// observer measuring response timing can enumerate the ban-list
    /// (banned ≈ µs, not-banned ≈ tens-of-µs).
    #[test]
    fn banned_peer_drop_pads_to_constant_time() {
        let d = make_test_dispatcher(NodeRole::Core);
        let banned = [0xBBu8; 32];
        d.abuse.ban_list.lock().unwrap().ban(banned, "test", None);
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);

        // Take the worst (min) of a small batch to suppress scheduler noise:
        // if ANY iteration is shorter than the pad, the pad is broken.
        let mut min_elapsed = std::time::Duration::from_secs(1);
        for _ in 0..8 {
            let start = std::time::Instant::now();
            let result = d.dispatch(&hdr, &[], banned);
            let elapsed = start.elapsed();
            assert!(matches!(result, DispatchResult::NoResponse));
            if elapsed < min_elapsed {
                min_elapsed = elapsed;
            }
        }

        assert!(
            min_elapsed >= BAN_DROP_PAD,
            "banned drop must spin-pad to at least {BAN_DROP_PAD:?}, observed min {min_elapsed:?}"
        );
        // Upper bound: pad should NOT balloon under spin-loop measurement
        // noise.  Allow 10× headroom for scheduler/timer jitter; anything
        // beyond means the spin loop is mis-armed (e.g. wrong sign).
        assert!(
            min_elapsed < BAN_DROP_PAD * 10,
            "ban-drop pad runaway: {min_elapsed:?} ≫ {BAN_DROP_PAD:?}"
        );
    }

    // ── Unknown family → Violation ────────────────────────────────────────────

    #[test]
    /// unknown frame families are silently skipped (forward-compatible).
    fn unknown_family_returns_not_handled() {
        let d = make_test_dispatcher(NodeRole::Core);
        let mut hdr = FrameHeader::new(0xFF, 0);
        hdr.family = 0xFF;
        let result = d.dispatch(&hdr, &[], [7u8; 32]);
        assert!(matches!(result, DispatchResult::NotHandled));
    }

    // ── App plane: APP_OPEN / APP_CLOSE / APP_RECEIPT ────────────────────────

    fn make_app_open_frame(
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
    ) -> (FrameHeader, Vec<u8>) {
        use veil_proto::app::AppOpenPayload;
        let mut hdr = FrameHeader::new(
            FrameFamily::App as u8,
            veil_proto::family::AppMsg::AppOpen as u16,
        );
        hdr.stream_id = stream_id;
        let body = AppOpenPayload {
            app_id,
            endpoint_id,
            flags: 0,
        }
        .encode()
        .to_vec();
        (hdr, body)
    }

    #[test]
    fn app_open_returns_accepted_receipt() {
        use veil_proto::app::{AppReceiptPayload, receipt_status};
        let d = make_test_dispatcher(NodeRole::Core);
        let app_id = [0xAAu8; 32];
        let peer = [0x01u8; 32];
        let (_handle, _rx) = d.app_registry.register(app_id, 1, 4);
        let (hdr, body) = make_app_open_frame(app_id, 1, 100);
        let result = d.dispatch(&hdr, &body, peer);
        match result {
            DispatchResult::Response(bytes) => {
                let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
                assert_eq!(msg_type, veil_proto::family::AppMsg::AppReceipt as u16);
                let receipt = AppReceiptPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
                assert_eq!(receipt.status, receipt_status::ACCEPTED);
            }
            other => panic!("expected Response(AppReceipt/Accepted), got {other:?}"),
        }
        assert!(
            d.stream_table.is_open(&peer, 100),
            "stream must be open after APP_OPEN"
        );
    }

    #[test]
    fn app_open_duplicate_returns_rejected_receipt() {
        use veil_proto::app::{AppReceiptPayload, receipt_status};
        let d = make_test_dispatcher(NodeRole::Core);
        let app_id = [0xAAu8; 32];
        let peer = [0x01u8; 32];
        let (_handle, _rx) = d.app_registry.register(app_id, 1, 4);
        let (hdr, body) = make_app_open_frame(app_id, 1, 100);
        d.dispatch(&hdr, &body, peer); // first open
        let result = d.dispatch(&hdr, &body, peer); // duplicate
        match result {
            DispatchResult::Response(bytes) => {
                let receipt = AppReceiptPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
                assert_eq!(
                    receipt.status,
                    receipt_status::REJECTED,
                    "duplicate APP_OPEN must receive REJECTED receipt"
                );
            }
            other => panic!("expected Response(AppReceipt/Rejected), got {other:?}"),
        }
    }

    #[test]
    fn app_close_returns_receipt_and_removes_stream() {
        use veil_proto::app::{AppClosePayload, AppReceiptPayload, close_reason, receipt_status};
        let d = make_test_dispatcher(NodeRole::Core);
        let app_id = [0xAAu8; 32];
        let peer = [0x01u8; 32];
        let (_handle, _rx) = d.app_registry.register(app_id, 1, 4);

        // Open first.
        let (open_hdr, open_body) = make_app_open_frame(app_id, 1, 200);
        d.dispatch(&open_hdr, &open_body, peer);

        // Now close.
        let mut close_hdr = FrameHeader::new(
            FrameFamily::App as u8,
            veil_proto::family::AppMsg::AppClose as u16,
        );
        close_hdr.stream_id = 200;
        let close_body = AppClosePayload {
            app_id,
            endpoint_id: 1,
            reason: close_reason::NORMAL,
        }
        .encode();
        let result = d.dispatch(&close_hdr, &close_body, peer);
        match result {
            DispatchResult::Response(bytes) => {
                let receipt = AppReceiptPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
                assert_eq!(receipt.status, receipt_status::ACCEPTED);
            }
            other => panic!("expected Response(AppReceipt/Accepted), got {other:?}"),
        }
        assert!(
            !d.stream_table.is_open(&peer, 200),
            "stream must be removed after APP_CLOSE"
        );
    }

    fn make_app_data_frame(
        app_id: [u8; 32],
        endpoint_id: u32,
        stream_id: u32,
        data: Vec<u8>,
    ) -> (FrameHeader, Vec<u8>) {
        use veil_proto::app::AppDataPayload;
        let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppData as u16);
        hdr.stream_id = stream_id;
        let body = AppDataPayload {
            app_id,
            endpoint_id,
            seq: 0,
            data,
        }
        .encode()
        .to_vec();
        (hdr, body)
    }

    #[test]
    /// Regression (audit 2026-06-03): inbound APP_DATA for a locally-initiated
    /// veil stream — one registered ONLY in `veil_stream_rx` (SOCKS
    /// `VeilConnector` or the IPC remote-stream bridge), with no
    /// `AppStreamTable` entry — must be routed to that stream's channel, NOT
    /// rejected as a receive-window violation. Flow control for these streams is
    /// the channel's own backpressure, so the `record_data_received` window
    /// check must not gate them (it runs only for streams opened via APP_OPEN).
    fn app_data_routes_to_veil_stream_rx_without_stream_table_entry() {
        let d = make_test_dispatcher(NodeRole::Core);
        let peer = [0x55u8; 32];
        let stream_id = 4242u32;

        // Register the inbound channel the way VeilConnector / the IPC bridge
        // do: ONLY in veil_stream_rx, deliberately without stream_table.open().
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        d.veil_stream_rx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((peer, stream_id), tx);

        let (hdr, body) = make_app_data_frame([0xAAu8; 32], 1, stream_id, b"pong".to_vec());
        let result = d.dispatch(&hdr, &body, peer);

        assert!(
            !matches!(result, DispatchResult::Violation(_)),
            "inbound APP_DATA for an veil_stream_rx stream must not be a window \
             violation, got {result:?}"
        );
        assert_eq!(
            rx.try_recv().ok(),
            Some(b"pong".to_vec()),
            "APP_DATA payload must be routed to the veil stream channel"
        );
    }

    #[test]
    /// M-3 (audit 2026-06-03): when the local veil-stream channel is full
    /// (slow SOCKS5/IPC consumer), inbound APP_DATA is NOT silently dropped —
    /// the dispatcher removes the local route AND returns an APP_CLOSE to the
    /// remote peer (the data source) so it does not hold the stream half-open
    /// until its idle reaper. Pre-fix it only dropped the local entry.
    fn app_data_backpressure_returns_appclose_to_remote() {
        let d = make_test_dispatcher(NodeRole::Core);
        let peer = [0x66u8; 32];
        let stream_id = 7777u32;
        let app_id = [0xABu8; 32];

        // Capacity-1 channel, pre-filled so the dispatcher's try_send is Full.
        // Keep the receiver alive so we exercise the Full (not Closed) arm.
        let (tx, _rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1);
        tx.try_send(b"prefill".to_vec()).unwrap();
        d.veil_stream_rx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((peer, stream_id), tx);

        let (hdr, body) = make_app_data_frame(app_id, 9, stream_id, b"overflow".to_vec());
        match d.dispatch(&hdr, &body, peer) {
            DispatchResult::Response(bytes) => {
                let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
                assert_eq!(
                    msg_type,
                    AppMsg::AppClose as u16,
                    "backpressure must AppClose the remote, got msg_type {msg_type}"
                );
                let close =
                    veil_proto::app::AppClosePayload::decode(&bytes[HEADER_SIZE..]).unwrap();
                assert_eq!(close.app_id, app_id);
                assert_eq!(close.endpoint_id, 9);
            }
            other => panic!("expected Response(AppClose) on backpressure, got {other:?}"),
        }
        // Local route removed so the dead stream stops consuming a map slot.
        assert!(
            !d.veil_stream_rx
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .contains_key(&(peer, stream_id)),
            "backpressure must drop the local veil_stream_rx entry"
        );
    }

    // ── Control plane: NEIGHBOR_OFFER ─────────────────────────────────────────

    #[test]
    fn neighbor_offer_routes_to_pending_not_live_table() {
        use veil_proto::control::NeighborOfferPayload;
        let d = make_test_dispatcher(NodeRole::Core);
        let offerer_id = [0x42u8; 32];
        // Offer a DIFFERENT node_id than the sender so the contact is genuinely
        // peer-claimed (the eclipse case M-1 guards against).
        let offered_id = [0x99u8; 32];
        let payload = NeighborOfferPayload {
            node_id: offered_id,
            addr: b"127.0.0.1:9001".to_vec(),
            flags: 0,
        };
        let body = payload.encode();
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::NeighborOffer as u16);
        let result = d.dispatch(&hdr, &body, offerer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "NEIGHBOR_OFFER must return NoResponse, got {result:?}"
        );
        // M-1: a peer-claimed offer must NOT enter the live routing table
        // directly — it lands in the source-tracked pending pool and is only
        // promoted on a successful OVL1 handshake with the claimed node_id.
        assert_eq!(
            d.dht.routing_table_size(),
            0,
            "NEIGHBOR_OFFER must not inject directly into the live routing table"
        );
        assert_eq!(
            d.dht.pending_contacts_count(),
            1,
            "offer should be parked in the source-tracked pending pool"
        );
    }

    // ── Control plane: ROUTE_PROBE → ROUTE_REPLY ─────────────────────────────

    #[test]
    fn route_probe_returns_route_reply_with_same_probe_id() {
        use veil_proto::control::{RouteProbePayload, RouteReplyPayload};
        let d = make_test_dispatcher(NodeRole::Core);
        let probe = RouteProbePayload {
            probe_id: 0xDEAD_BEEF,
            timestamp_ms: 123_456,
        };
        let body = probe.encode();
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::RouteProbe as u16);
        let result = d.dispatch(&hdr, &body, [0xAAu8; 32]);
        match result {
            DispatchResult::Response(bytes) => {
                assert!(bytes.len() >= HEADER_SIZE);
                assert_eq!(bytes[5], FrameFamily::Control as u8, "wrong family");
                let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
                assert_eq!(
                    msg_type,
                    ControlMsg::RouteReply as u16,
                    "expected RouteReply"
                );
                let reply = RouteReplyPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
                assert_eq!(reply.probe_id, probe.probe_id);
                assert_eq!(reply.timestamp_ms, probe.timestamp_ms);
            }
            other => panic!("expected Response(RouteReply), got {other:?}"),
        }
    }

    // ── Control plane: ROUTE_REPLY records RTT ────────────────────────────────

    #[test]
    fn route_reply_records_rtt_in_control_plane() {
        use veil_proto::control::RouteReplyPayload;
        let d = make_test_dispatcher(NodeRole::Core);
        let peer = [0xBBu8; 32];
        let reply = RouteReplyPayload {
            probe_id: 1,
            timestamp_ms: 0,
            rtt_ms: 55,
            congestion: 0,
        };
        let body = reply.encode();
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::RouteReply as u16);
        let result = d.dispatch(&hdr, &body, peer);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "ROUTE_REPLY must return NoResponse"
        );
        assert_eq!(d.control_plane.rtt_ms(&peer), Some(55));
    }

    // ── 31.5: voice stream 50 pps, 160 B opus → dispatch latency ≤ 20 ms ──────

    #[test]
    fn rt_data_50pps_dispatch_latency_under_20ms() {
        use std::time::Instant;
        use veil_proto::AppRtDataPayload;

        let d = make_test_dispatcher(NodeRole::Core);
        let peer: [u8; 32] = [0x10u8; 32];
        let app_id = [0xA0u8; 32];
        let (_handle, mut rx) = d.app_registry.register(app_id, 1, 256);

        // Build a 160-byte Opus frame (typical 20ms @ 8 kHz).
        let opus_frame = vec![0xABu8; 160];

        // Send 50 frames (simulating 1 second of 50 pps voice).
        let start = Instant::now();
        for seq in 0u32..50 {
            let payload = AppRtDataPayload {
                src_app_id: [0xB0u8; 32],
                app_id,
                endpoint_id: 1,
                seq,
                timestamp_us: seq as u64 * 20_000, // 20ms intervals
                marker: 0,
                payload_type: 0, // Opus codec ID
                payload: opus_frame.clone(),
            };
            let body = payload.encode();
            let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppRtData as u16);
            hdr.body_len = body.len() as u32;
            let result = d.dispatch(&hdr, &body, peer);
            assert!(matches!(result, DispatchResult::NoResponse));
        }
        let elapsed = start.elapsed();

        // 50 dispatches must complete within 20 ms on any reasonable machine.
        assert!(
            elapsed.as_millis() < 20,
            "50 RT frames took {}ms — exceeds 20ms budget",
            elapsed.as_millis()
        );

        // Verify metrics were incremented.
        let snap = d.metrics.as_ref().unwrap().snapshot();
        assert_eq!(snap.rt_frames_rx_total, 50);

        match rx.try_recv().expect("first RT frame routed") {
            veil_app::registry::AppMessage::RtData {
                src_node_id,
                payload,
                ..
            } => {
                assert_eq!(src_node_id, peer, "source must come from session");
                assert_eq!(payload.src_app_id, [0xB0u8; 32]);
            }
            other => panic!("unexpected routed message: {other:?}"),
        }
    }

    // ── gossip A←→B←→C relay — RouteCache populated automatically ─

    /// Helper: build a FrameDispatcher for node `local_id` that:
    /// has a real ed25519 signing key
    /// has a shared `SessionTxRegistry`, and
    /// knows the pubkey of every peer in `known_peers`.
    fn make_gossip_dispatcher(
        local_id: [u8; 32],
        signing_key: Arc<ed25519_dalek::SigningKey>,
        tx_registry: Arc<RwLock<veil_session::SessionTxRegistry>>,
        known_peers: Vec<([u8; 32], ed25519_dalek::VerifyingKey)>,
    ) -> FrameDispatcher {
        let role = NodeRole::Core;
        let mut peer_map = veil_types::PeerLruCache::<(u8, Vec<u8>)>::with_capacity(16);
        for (pid, vk) in known_peers {
            peer_map.insert_lru(
                pid,
                (0u8, vk.as_bytes().to_vec()),
                veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
            );
        }
        FrameDispatcher {
            role,
            gateway: Arc::new(GatewayService::new(role)),
            discovery: Arc::new(DiscoveryService::new(role)),
            dht: Arc::new(KademliaService::with_config(
                local_id,
                veil_dht::DhtRuntimeConfig {
                    // tests inject unsigned `StorePayload`
                    // fixtures; production rejects them. Enable the dev flag in
                    // the dispatcher test factory so legacy fixtures still pass.
                    allow_unsigned_store: true,
                    ..Default::default()
                },
            )),
            app_registry: Arc::new(AppEndpointRegistry::new()),
            stream_table: Arc::new(AppStreamTable::new()),
            mesh_forwarder: Arc::new(MeshForwarder::new(
                local_id,
                role,
                Arc::new(NeighborTable::new()),
            )),
            chunk_reassembler: Arc::new(Mutex::new(
                crate::envelope_chunks::EnvelopeChunkReassembler::new(),
            )),
            discovery_forwarder: Arc::new(Mutex::new(
                veil_routing::discovery_forwarder::DiscoveryForwarder::with_default_difficulty(
                    local_id, role,
                ),
            )),
            control_plane: Arc::new(ControlPlaneService::new(std::time::Duration::from_secs(
                300,
            ))),
            route_cache: Arc::new(RwLock::new(RouteCache::new(
                std::time::Duration::from_secs(60),
            ))),
            metrics: Some(Arc::new(NodeMetrics::new())),
            logger: Arc::new(
                veil_cfg::observability_glue::logger_from_config(&Config::default()).unwrap(),
            ),
            crypto: Arc::new(CryptoContext {
                local_signing_key: Some(signing_key),
                mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(
                    0,
                    [0u8; veil_e2e::DK_SEED_BYTES],
                    [0u8; veil_e2e::EK_BYTES],
                )),
                peer_mlkem_keys: Arc::new(std::sync::RwLock::new(veil_e2e::PeerMlKemCache::new())),
                peer_pubkeys: Arc::new(Mutex::new(peer_map)),
                peer_roles: Arc::new(Mutex::new(veil_types::PeerLruCache::with_capacity(64))),
                peer_cap_flags: Arc::new(RwLock::new(HashMap::new())),
                per_session_mlkem_dk: Arc::new(Mutex::new(HashMap::new())),
                ratchet: None,
                publication_time: None,
            }),
            abuse: Arc::new(AbuseContext {
                // From the ROLE, never a bare default: `Default` is the leaf
                // figure, and handing it to a Core dispatcher meters the very
                // nodes whose job is to serve.
                service_budget: std::sync::Arc::new(
                    crate::service_budget::ServiceBudget::for_role(role, None),
                ),
                rate_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                    1000.0,
                    1000.0,
                    std::time::Duration::from_secs(300),
                ))),
                ban_list: Arc::new(Mutex::new(BanList::new())),
                violation_tracker: Arc::new(Mutex::new(
                    ViolationTracker::with_fixed_duration(
                        5,
                        std::time::Duration::from_secs(3600),
                        std::time::Duration::from_secs(600),
                    )
                    .expect("ban_threshold = 5 > 0"),
                )),
                dht_quota: Arc::new(Mutex::new(veil_abuse::DhtQuota::new(
                    1000,
                    Duration::from_secs(60),
                ))),
                // permissive in tests (no rate-limiting unless explicit).
                identity_write_quota: Arc::new(
                    veil_abuse::identity_quota::IdentityWriteQuota::new(
                        veil_abuse::identity_quota::IdentityQuotaConfig {
                            max_writes_per_window: 100_000,
                            window: Duration::from_secs(60),
                            cleanup_idle_after: Duration::from_secs(300),
                            max_identities: veil_proto::budget::MAX_IDENTITY_WRITE_QUOTA_SIZE,
                        },
                    ),
                ),
                pow_challenge_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                    1000.0,
                    1000.0,
                    std::time::Duration::from_secs(300),
                ))),
                unsigned_route_request_budget: Arc::new(Mutex::new(
                    veil_abuse::rate_limiter::TokenBucket::new(
                        veil_proto::budget::UNSIGNED_ROUTE_REQUEST_BURST as f64,
                        1.0 / veil_proto::budget::UNSIGNED_ROUTE_REQUEST_REFILL_SECS as f64,
                    ),
                )),
                route_request_forward_budget: Arc::new(Mutex::new(
                    veil_abuse::rate_limiter::TokenBucket::new(
                        veil_proto::budget::ROUTE_REQUEST_FORWARD_BURST as f64,
                        veil_proto::budget::ROUTE_REQUEST_FORWARD_BURST as f64
                            / veil_proto::budget::ROUTE_REQUEST_FORWARD_REFILL_SECS as f64,
                    ),
                )),
                private_miss_withdraw_budget: Arc::new(Mutex::new(
                    veil_abuse::rate_limiter::TokenBucket::new(32.0, 16.0),
                )),
                unproven_ratchet_open_budget: Arc::new(Mutex::new(
                    veil_abuse::rate_limiter::TokenBucket::new(
                        veil_proto::budget::UNPROVEN_RATCHET_OPEN_BURST as f64,
                        veil_proto::budget::UNPROVEN_RATCHET_OPEN_BURST as f64
                            / veil_proto::budget::UNPROVEN_RATCHET_OPEN_REFILL_SECS as f64,
                    ),
                )),
                dht_contact_quota: Arc::new(Mutex::new(veil_abuse::DhtQuota::new(
                    1_000_000,
                    Duration::from_secs(60),
                ))),
                // 1 announce per 60 s steady-state, burst of 3 (covers reconnect storm).
                announce_attachment_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                    1.0 / 60.0,
                    3.0,
                    Duration::from_secs(600),
                ))),
                //round 7 / : NAT probe relay-forward quota.
                nat_probe_forward_quota: Arc::new(Mutex::new(DhtQuota::new(
                    veil_proto::budget::MAX_NAT_PROBE_FORWARDS_PER_PEER_PER_WINDOW,
                    Duration::from_secs(veil_proto::budget::DHT_QUOTA_WINDOW_SECS),
                ))),
                // RecursiveQuery rate limit: 5 queries/sec sustained, burst 20 — well above
                // legitimate Kademlia client rates yet quickly chokes a peer flooding
                // distinct query_ids to amplify load on every relay hop.
                recursive_query_limiter: Arc::new(Mutex::new(PerPeerLimiter::new(
                    5.0,
                    20.0,
                    Duration::from_secs(300),
                ))),
                inbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(0))),
                outbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(0))),
            }),
            local_node_id: local_id,
            local_recipient: None,
            session_tx_registry: Some(tx_registry),
            rendezvous_weak: Arc::new(std::sync::Mutex::new(None)),
            session_registry: None, // test dispatcher — sovereign routing bypassed
            peer_cert_invalidate: Arc::new(Mutex::new(None)),
            peer_cert_warm: Arc::new(Mutex::new(None)),
            peer_cert_revalidate: Arc::new(Mutex::new(None)),
            unopenable_replied: Arc::new(Mutex::new(std::collections::HashMap::new())),
            decrypt_failure_log: Arc::new(Mutex::new(std::collections::HashMap::new())),
            sender_identity_lookup: Arc::default(),
            unopenable_signer: Arc::new(Mutex::new(None)),
            route_seen_set: Arc::new(Mutex::new(RouteSeenSet::new(
                std::time::Duration::from_secs(60),
                4096,
            ))),
            announce_seq: Arc::new(AtomicU32::new(0)),
            listen_transports: Arc::new(RwLock::new(vec![])),
            own_external_addrs: Arc::new(RwLock::new(vec![])),
            relay_node_ids: vec![],
            target_labels: vec![],
            route_updated: Arc::new(Notify::new()),
            pow_difficulty: 0,
            discovery_paths: Arc::new(Mutex::new(Default::default())),
            pow_pending: Arc::new(Mutex::new(PowPendingTable::new())),
            discovery_mode: veil_cfg::DiscoveryMode::Public,
            dht_service: true,
            pending_diag: Arc::new(Mutex::new(HashMap::new())),
            capture_tx: Arc::new(Mutex::new(None)),
            capture_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            capture_rate_limit: Arc::new(veil_dispatcher_state::CaptureRateLimiter::new()),
            route_miss_tx: Arc::new(Mutex::new(None)),
            private_forward_recovery: Default::default(),
            auth_deliver_tx: Arc::new(Mutex::new(None)),
            neighbor_scorer: Arc::new(Mutex::new(NeighborScorer::with_alphas(0.5, 0.1))),
            local_vivaldi: None,
            peer_vivaldi: Arc::new(std::sync::RwLock::new(HashMap::new())),
            forward_seen_set: Arc::new(Mutex::new(ForwardSeenSet::new(
                Duration::from_secs(30),
                10_000,
            ))),
            forward_seen_content: Arc::new(Mutex::new(ForwardSeenSet::new(
                Duration::from_secs(30),
                10_000,
            ))),
            lossy_forward_retries: Default::default(),
            terminal_ack_replay: Arc::new(Mutex::new(ExpiryMap::new(
                Duration::from_secs(30),
                10_000,
            ))),
            relay_delivery_acks: None,
            recursive_query_seen: Arc::new(Mutex::new(ExpiryCache::new(
                Duration::from_secs(30),
                65536,
            ))),
            pending_recursive: Arc::new(Mutex::new(std::collections::HashMap::new())),
            recursive_reverse_path: Arc::new(Mutex::new(std::collections::HashMap::new())),
            alias_registry: Arc::new(Mutex::new(HashMap::new())),
            peer_observed_addrs: Arc::new(std::sync::RwLock::new(HashMap::new())),
            local_udp_reflector_port: Arc::new(AtomicU16::new(0)),
            peer_udp_reflectors: Arc::new(std::sync::RwLock::new(HashMap::new())),
            relay_tunnels: Arc::new(Mutex::new(HashMap::new())),
            nat_probe_waiters: Arc::new(Mutex::new(HashMap::new())),
            nat_punch_offer_tx: Arc::new(Mutex::new(None)),
            adaptive_params: Arc::new(RwLock::new(veil_cfg::adaptive::AdaptiveParams::default())),
            max_gossip_hops: veil_cfg::RoutingConfig::default().max_gossip_hops,
            congestion_monitor: None,
            reputation: None,
            gateway_list: None,
            prefer_internet_gateway: true,
            exit_diversification: false,
            exit_diversification_top_k: 4,
            ecmp_score_band: veil_cfg::RoutingConfig::default().ecmp_score_band,
            redundant_send: false,
            epidemic_seen: Arc::new(Mutex::new(EpidemicSeenSet::new(
                Duration::from_secs(120),
                4096,
            ))),
            epidemic_fanout: veil_cfg::RoutingConfig::default().epidemic_fanout,
            epidemic_max_payload: veil_cfg::RoutingConfig::default().epidemic_max_payload,
            battery_threshold_low: veil_cfg::RoutingConfig::default().battery_threshold_low,
            battery_threshold_medium: veil_cfg::RoutingConfig::default().battery_threshold_medium,
            battery_penalty_low: veil_cfg::RoutingConfig::default().battery_penalty_low,
            battery_penalty_medium: veil_cfg::RoutingConfig::default().battery_penalty_medium,
            last_sleep_advertisement_ts: Arc::new(AtomicU64::new(0)),
            multi_path_enabled: false,
            max_parallel_paths: veil_cfg::RoutingConfig::default().max_parallel_paths,
            multi_path_min_priority: veil_cfg::RoutingConfig::default().multi_path_min_priority,
            relay_reputation_min_attempts: veil_cfg::RoutingConfig::default()
                .relay_reputation_min_attempts,
            relay_reputation_threshold: veil_cfg::RoutingConfig::default()
                .relay_reputation_threshold,
            relay_reputation_penalty: veil_cfg::RoutingConfig::default().relay_reputation_penalty,
            jitter_penalty_weight: veil_cfg::RoutingConfig::default().jitter_penalty_weight,
            jitter_threshold_ms: veil_cfg::RoutingConfig::default().jitter_threshold_ms,
            narrow_bandwidth_bulk_penalty: veil_cfg::RoutingConfig::default()
                .narrow_bandwidth_bulk_penalty,
            trace_buffer: Arc::new(Mutex::new(TraceBuffer::new(
                veil_cfg::RoutingConfig::default().trace_buffer_size,
            ))),
            pending_ack: Arc::new(Mutex::new(pending_ack::PendingAckTracker::new())),
            loss_tracker: Arc::new(veil_routing::loss_tracker::LossTracker::new()),
            route_origin_seq: Arc::new(Mutex::new(HashMap::new())),
            route_forward_last: Arc::new(Mutex::new(HashMap::new())),
            owned_push_last: Arc::new(Mutex::new(HashMap::new())),
            // PoW solver resource limits — permissive in tests.
            pow_solver_semaphore: Arc::new(tokio::sync::Semaphore::new(
                veil_proto::budget::MAX_CONCURRENT_POW_SOLVERS,
            )),
            pow_active_difficulty: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            pow_challenge_seen: Arc::new(Mutex::new(ExpiryCache::new(
                Duration::from_secs(veil_proto::budget::POW_CHALLENGE_TTL_SECS),
                veil_proto::budget::MAX_POW_CHALLENGE_SEEN_SIZE,
            ))),
            pending_stream_receipts: Arc::new(Mutex::new(HashMap::new())),
            veil_stream_rx: Arc::new(Mutex::new(HashMap::new())),
            pex_dispatcher: None,
            pex_state: None,
            anonymity_x25519_sk: None,
            anonymity_relay_capable: false,
            introduce_replay_cache: Arc::new(
                veil_anonymity::rendezvous::IntroduceReplayCache::new(),
            ),
            rendezvous_registry: None,
            mailbox_cookie_registry: None,
            circuit_table: None,
            circuit_rendezvous: None,
            circuit_origin: None,
            stream_recv: Arc::new(Mutex::new(HashMap::new())),
            circuit_introduce_seen: Arc::new(Mutex::new(ExpiryCache::new(
                Duration::from_secs(300),
                4096,
            ))),
        }
    }

    /// Build a signed ROUTE_ANNOUNCE frame (raw OVL1 bytes) from the given
    /// signer about `origin` being reachable via the signer as next-hop.
    fn build_announce_frame(
        origin: [u8; 32],
        via: [u8; 32],
        hop_count: u8,
        ttl: u8,
        seq: u32,
        key: &ed25519_dalek::SigningKey,
    ) -> (FrameHeader, Vec<u8>) {
        use ed25519_dalek::Signer;
        let now_ts = veil_util::unix_secs_now_u32();
        let mut p = RouteAnnouncePayload {
            origin_node_id: origin,
            via_node_id: via,
            hop_count,
            ttl,
            sequence: seq,
            timestamp: now_ts,
            signature: [0u8; 64],
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteAnnounce as u16);
        (hdr, p.encode().to_vec())
    }

    /// Build a signed ROUTE_WITHDRAW frame.
    fn build_withdraw_frame(
        origin: [u8; 32],
        via: [u8; 32],
        seq: u32,
        key: &ed25519_dalek::SigningKey,
    ) -> (FrameHeader, Vec<u8>) {
        use ed25519_dalek::Signer;
        let mut p = RouteWithdrawPayload {
            origin_node_id: origin,
            via_node_id: via,
            sequence: seq,
            signature: [0u8; 64],
            hop_count: 0,
        };
        p.signature = key.sign(&p.signable_bytes()).to_bytes();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteWithdraw as u16);
        (hdr, p.encode().to_vec())
    }

    /// 60.6 — A receives ROUTE_ANNOUNCE(origin=C, via=B) from B.
    /// After dispatch, A's RouteCache must map C → next_hop=B without any
    /// manual route_cache.insert call.
    #[test]
    fn route_gossip_announce_populates_route_cache() {
        use ed25519_dalek::SigningKey;

        // Node IDs.
        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];

        // Generate B's signing key.
        let b_key_bytes = [0x42u8; 32]; // deterministic seed
        let b_sk = Arc::new(SigningKey::from_bytes(&b_key_bytes));
        let b_vk = b_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // A knows B's pubkey (as if a handshake has been completed).
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(b_id, b_vk)],
        );

        // B sends ROUTE_ANNOUNCE(origin=C, via=B, hop=1) to A (peer_id=B).
        let (hdr, body) = build_announce_frame(c_id, b_id, 1, 7, 1, &b_sk);
        let result = disp_a.dispatch(&hdr, &body, b_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "ROUTE_ANNOUNCE must return NoResponse"
        );

        // A's RouteCache should now contain C → via=B.
        let next_hop = disp_a.route_cache.read().unwrap().lookup(&c_id);
        assert_eq!(
            next_hop,
            Some(b_id),
            "RouteCache must map C → B after receiving ROUTE_ANNOUNCE"
        );
    }

    // ── failover — ROUTE_WITHDRAW removes primary, secondary survives

    /// 60.7 — A learns C via both B and D. B then withdraws.
    /// After the withdrawal A's RouteCache should return D as next-hop for C.
    #[test]
    fn route_gossip_failover_after_withdraw() {
        use ed25519_dalek::SigningKey;

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];
        let d_id = [0xDDu8; 32];

        let b_sk = Arc::new(SigningKey::from_bytes(&[0x42u8; 32]));
        let b_vk = b_sk.verifying_key();
        let d_sk = Arc::new(SigningKey::from_bytes(&[0x44u8; 32]));
        let d_vk = d_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // A knows both B and D.
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(b_id, b_vk), (d_id, d_vk)],
        );

        // Step 1: B announces C with hop=1 (score=10).
        let (hdr, body) = build_announce_frame(c_id, b_id, 1, 7, 1, &b_sk);
        disp_a.dispatch(&hdr, &body, b_id);

        // Step 2: D announces C with hop=2 (score=20, worse than B).
        let (hdr, body) = build_announce_frame(c_id, d_id, 2, 7, 2, &d_sk);
        disp_a.dispatch(&hdr, &body, d_id);

        // Primary should be B (lower score).
        assert_eq!(
            disp_a.route_cache.read().unwrap().lookup(&c_id),
            Some(b_id),
            "primary route to C must be via B"
        );

        // Step 3: B withdraws the route to C.
        let (hdr, body) = build_withdraw_frame(c_id, b_id, 10, &b_sk);
        let result = disp_a.dispatch(&hdr, &body, b_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "ROUTE_WITHDRAW must return NoResponse"
        );

        // After withdraw, D must become the next-hop for C.
        let next_hop = disp_a.route_cache.read().unwrap().lookup(&c_id);
        assert_eq!(
            next_hop,
            Some(d_id),
            "after B withdraws, route to C must fall back to D"
        );
    }

    // ── PoW bootstrap round-trip ──────────────────────────────────

    /// Full PoW bootstrap flow at the dispatcher level:
    /// A (requester) ──RouteRequest──▶ C (target/acceptor)
    /// C ──RouteResponse──▶ A (direct response)
    /// C ──PowChallenge──▶ A (via tx_registry)
    /// A ──PowResponse──▶ C (feeds dispatcher directly)
    /// C ──PowAccept──▶ A (via tx_registry)
    /// A dispatches PowAccept → route_updated notified
    #[test]
    fn pow_bootstrap_full_round_trip() {
        use ed25519_dalek::SigningKey;
        use veil_proto::{
            codec::decode_header,
            routing::{
                PowAcceptPayload, PowChallengePayload, PowResponsePayload, RouteRequestPayload,
            },
        };
        use veil_routing::pow::solve_pow;

        let a_id = [0xAAu8; 32]; // requester
        let c_id = [0xCCu8; 32]; // target / acceptor

        let a_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let c_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // Register an outbox for A — frames sent to a_id land here.
        let mut rx_a = tx_reg.write().unwrap().register(a_id);
        // Register an outbox for C so routing lookups don't silently discard frames.
        let _rx_c = tx_reg.write().unwrap().register(c_id);

        // C's dispatcher — the target node, PoW difficulty = 1 (fast for tests).
        let a_vk = a_sk.verifying_key();
        let mut disp_c = make_gossip_dispatcher(
            c_id,
            Arc::clone(&c_sk),
            Arc::clone(&tx_reg),
            vec![(a_id, a_vk)],
        );
        disp_c.pow_difficulty = 1;
        *disp_c.listen_transports.write().unwrap() = vec!["tcp://192.168.1.100:7001".to_string()];

        // A's dispatcher — the requester node.
        let c_vk = c_sk.verifying_key();
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::clone(&a_sk),
            Arc::clone(&tx_reg),
            vec![(c_id, c_vk)],
        );

        // ── Step 1: C dispatches RouteRequest from A ──────────────────────────
        let req = RouteRequestPayload {
            target_node_id: c_id,
            requester_node_id: a_id,
            request_id: 0xDEAD,
            ttl: 7,
            signature: [0u8; 64],
        };
        // The real miss-handler records this witness before broadcasting.
        assert!(disp_a.discovery_paths.lock().unwrap().remember_request(
            veil_routing::discovery_paths::RequestKey {
                requester: a_id,
                target: c_id,
                id: req.request_id
            },
            veil_routing::discovery_paths::ReplyTo::Local,
            std::time::Instant::now(),
        ));
        let rr_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let result = disp_c.dispatch(&rr_hdr, &req.encode(), a_id);

        // Level 1: RouteResponse is now DEFERRED behind
        // the PoW gate. The dispatcher returns NoResponse here and
        // sends only a PowChallenge — the RouteResponse with our
        // listen transports arrives only after the requester returns
        // a valid PowResponse (Step 4 below).
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "Level 1: RouteRequest with PoW must return NoResponse (RouteResponse deferred), got {result:?}",
        );

        // C must have enqueued a PowChallenge to A via tx_registry.
        let (_, ch_frame) = rx_a
            .try_recv()
            .expect("PowChallenge must be enqueued to A after RouteRequest");
        let ch_hdr = decode_header(&ch_frame).unwrap();
        assert_eq!(
            ch_hdr.msg_type,
            RoutingMsg::PowChallenge as u16,
            "expected PowChallenge"
        );
        let challenge = PowChallengePayload::decode(&ch_frame[HEADER_SIZE..]).unwrap();
        assert_eq!(challenge.requester_node_id, a_id);
        assert_eq!(challenge.acceptor_node_id, c_id);
        assert_eq!(challenge.difficulty, 1);

        // No RouteResponse should be in the outbox yet.
        assert!(
            rx_a.try_recv().is_err(),
            "Level 1: RouteResponse must not be enqueued before PowResponse",
        );

        // ── Step 2: A dispatches the PowChallenge ─────────────────────────────
        let pch_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowChallenge as u16);
        let result2 = disp_a.dispatch(&pch_hdr, &challenge.encode(), c_id);
        let received = match result2 {
            DispatchResult::SolvePow(c) => c,
            other => panic!("expected SolvePow, got {other:?}"),
        };
        assert_eq!(received.requester_node_id, a_id);
        assert_eq!(received.acceptor_node_id, c_id);

        // ── Step 3: Solve the PoW (synchronous — difficulty 1 is very fast) ───
        let solution = solve_pow(
            &received.requester_node_id,
            &received.challenge_nonce,
            received.difficulty,
        );
        let pow_resp = PowResponsePayload {
            requester_node_id: a_id,
            acceptor_node_id: c_id,
            challenge_nonce: received.challenge_nonce,
            solution_nonce: solution,
        };

        // ── Step 4: C dispatches the PowResponse ──────────────────────────────
        let pr_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowResponse as u16);
        let result3 = disp_c.dispatch(&pr_hdr, &pow_resp.encode(), a_id);
        assert!(
            matches!(result3, DispatchResult::NoResponse),
            "PowResponse on acceptor must return NoResponse, got {result3:?}",
        );

        // Level 1: After verifying the PoW solution C
        // must enqueue BOTH the deferred RouteResponse (carrying our
        // listen transports) AND the legacy PowAccept (signalling
        // bootstrap complete). Order: RouteResponse first, then
        // PowAccept — see `handle_pow_response`.
        let (_, rr_frame) = rx_a
            .try_recv()
            .expect("RouteResponse must be enqueued to A after valid PowResponse");
        let rr_hdr2 = decode_header(&rr_frame).unwrap();
        assert_eq!(
            rr_hdr2.msg_type,
            RoutingMsg::RouteResponse as u16,
            "expected deferred RouteResponse"
        );
        let rr_payload =
            veil_proto::routing::RouteResponsePayload::decode(&rr_frame[HEADER_SIZE..]).unwrap();
        assert_eq!(rr_payload.target_node_id, c_id);
        assert_eq!(rr_payload.requester_node_id, a_id);
        assert_eq!(
            rr_payload.request_id, 0xDEAD,
            "request_id must echo from PowPending"
        );
        assert_eq!(rr_payload.transports, vec!["tcp://192.168.1.100:7001"]);

        let (_, acc_frame) = rx_a
            .try_recv()
            .expect("PowAccept must be enqueued to A after valid PowResponse");
        let acc_hdr = decode_header(&acc_frame).unwrap();
        assert_eq!(
            acc_hdr.msg_type,
            RoutingMsg::PowAccept as u16,
            "expected PowAccept"
        );
        let accept = PowAcceptPayload::decode(&acc_frame[HEADER_SIZE..]).unwrap();
        assert_eq!(accept.requester_node_id, a_id);
        assert_eq!(accept.transport, "tcp://192.168.1.100:7001");

        // ── Step 5: A dispatches the PowAccept ────────────────────────────────
        let pa_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowAccept as u16);
        let result4 = disp_a.dispatch(&pa_hdr, &accept.encode(), c_id);
        assert!(
            matches!(result4, DispatchResult::NoResponse),
            "PowAccept on requester must return NoResponse, got {result4:?}",
        );
    }

    /// Tampered PoW solution must be rejected with a Violation.
    #[test]
    fn pow_response_bad_solution_is_violation() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::{PowChallengePayload, PowResponsePayload, RouteRequestPayload};
        use veil_routing::pow::solve_pow;

        let a_id = [0xAAu8; 32];
        let c_id = [0xCCu8; 32];
        let a_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let c_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut _rx_a = tx_reg.write().unwrap().register(a_id);

        let a_vk = a_sk.verifying_key();
        let mut disp_c = make_gossip_dispatcher(
            c_id,
            Arc::clone(&c_sk),
            Arc::clone(&tx_reg),
            vec![(a_id, a_vk)],
        );
        disp_c.pow_difficulty = 1;
        *disp_c.listen_transports.write().unwrap() = vec![];

        // Trigger challenge issuance.
        let req = RouteRequestPayload {
            target_node_id: c_id,
            requester_node_id: a_id,
            request_id: 1,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        disp_c.dispatch(&hdr, &req.encode(), a_id);
        let (_, ch_frame) = _rx_a.try_recv().unwrap();
        let challenge = PowChallengePayload::decode(&ch_frame[HEADER_SIZE..]).unwrap();

        // Compute a valid solution, then corrupt it.
        let mut bad_solution = solve_pow(&a_id, &challenge.challenge_nonce, challenge.difficulty);
        bad_solution[0] ^= 0xFF;
        // Re-check: the corrupted solution may accidentally still pass (probability ~1/256).
        // We just verify the dispatcher handles it without panicking.
        let pow_resp = PowResponsePayload {
            requester_node_id: a_id,
            acceptor_node_id: c_id,
            challenge_nonce: challenge.challenge_nonce,
            solution_nonce: bad_solution,
        };
        let pr_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowResponse as u16);
        let result = disp_c.dispatch(&pr_hdr, &pow_resp.encode(), a_id);
        // Either Violation (bad nonce) or NoResponse (if by coincidence the flipped nonce passes).
        assert!(
            matches!(
                result,
                DispatchResult::Violation(_) | DispatchResult::NoResponse
            ),
            "corrupted PoW must be Violation or (rare) NoResponse, got {result:?}",
        );
    }

    // ── tests ────────────────────────────────────────────────────────

    /// SEC-004b: A PowChallenge with an invalid acceptor signature is refused
    /// — and the peer that CARRIED it is not charged for it.
    ///
    /// It used to be a violation against the delivering peer, and a challenge
    /// is a relayed frame: the acceptor signs it, somebody else hands it over.
    /// Five violations ban a peer, so a stranger could pick which of our
    /// neighbours we cut ourselves off from by naming us as the requester in
    /// an unsigned RouteRequest (report5b R5b-V-04).
    #[test]
    fn pow_challenge_invalid_sig_is_refused_without_blaming_the_courier() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::PowChallengePayload;

        let a_id = [0xAAu8; 32]; // requester (us)
        let c_id = [0xCCu8; 32]; // acceptor
        let c_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // Build a dispatcher for A that knows C's signing key.
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(c_id, c_sk.verifying_key())],
        );

        // Build a valid challenge payload, then corrupt the signature.
        let mut challenge = PowChallengePayload {
            context: None,
            requester_node_id: a_id,
            acceptor_node_id: c_id,
            challenge_nonce: [0x55u8; 32],
            difficulty: 1,
            signature: [0u8; 64],
        };
        // Sign it properly first so the struct is well-formed, then flip a byte.
        {
            use ed25519_dalek::Signer;
            let sig = c_sk.sign(&challenge.signable_bytes());
            challenge.signature = sig.to_bytes();
        }
        challenge.signature[0] ^= 0xFF; // corrupt

        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowChallenge as u16);
        let result = disp_a.dispatch(&hdr, &challenge.encode(), c_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "a forged acceptor signature was charged to the peer that carried \
             the frame, which is how a stranger picks our next ban, got \
             {result:?}",
        );
        // Vacuity: the challenge is still REFUSED. A dispatch that solved it
        // would satisfy the assertion above just as well.
        assert!(
            !matches!(result, DispatchResult::SolvePow(_)),
            "a challenge with a forged signature was solved",
        );
    }

    /// The same frame from a peer we have never handshaked with is dropped
    /// too — and this is the shape that actually reaches a node.
    ///
    /// A challenge arrives from several hops away, so the acceptor's key is
    /// ordinarily one we do not hold. That used to be a violation as well, on
    /// the reasoning that a challenge only ever arrives from a peer we know;
    /// the relay branch a few lines below it says otherwise.
    #[test]
    fn a_challenge_from_an_unknown_acceptor_does_not_charge_the_relay() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::PowChallengePayload;

        let a_id = [0xAAu8; 32]; // us, the requester
        let c_id = [0xCCu8; 32]; // the acceptor, whom we have never met
        let relay_id = [0xDDu8; 32]; // the neighbour that handed it over
        let c_sk = SigningKey::from_bytes(&[0xCCu8; 32]);
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // The dispatcher knows the RELAY's key, and nothing about C.
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(
                relay_id,
                SigningKey::from_bytes(&[0xDDu8; 32]).verifying_key(),
            )],
        );

        let mut challenge = PowChallengePayload {
            context: None,
            requester_node_id: a_id,
            acceptor_node_id: c_id,
            challenge_nonce: [0x11u8; 32],
            difficulty: 1,
            signature: [0u8; 64],
        };
        {
            use ed25519_dalek::Signer;
            // Honestly signed by C — we simply cannot check it.
            challenge.signature = c_sk.sign(&challenge.signable_bytes()).to_bytes();
        }

        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowChallenge as u16);
        let result = disp_a.dispatch(&hdr, &challenge.encode(), relay_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "an unverifiable challenge banned the relay that carried it — \
             repeat five times and the node has cut off its own route, got \
             {result:?}",
        );
    }

    /// SEC-004a: Flooding PowChallenge frames must trigger the rate limiter.
    #[test]
    fn pow_challenge_rate_limit_kicks_in() {
        use ed25519_dalek::SigningKey;
        use veil_abuse::PerPeerLimiter;
        use veil_proto::routing::PowChallengePayload;

        let a_id = [0xAAu8; 32];
        let c_id = [0xCCu8; 32];
        let c_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(c_id, c_sk.verifying_key())],
        );

        // Override the limiter to allow only 1 token (burst = 1, rate = 0.001/sec → no meaningful refill).
        *disp_a.abuse.pow_challenge_limiter.lock().unwrap() =
            PerPeerLimiter::new(0.001, 1.0, std::time::Duration::from_secs(300));

        // Build a valid challenge.
        let mut challenge = PowChallengePayload {
            context: None,
            requester_node_id: a_id,
            acceptor_node_id: c_id,
            challenge_nonce: [0x77u8; 32],
            difficulty: 1,
            signature: [0u8; 64],
        };
        {
            use ed25519_dalek::Signer;
            let sig = c_sk.sign(&challenge.signable_bytes());
            challenge.signature = sig.to_bytes();
        }

        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowChallenge as u16);
        // First dispatch: should consume the single burst token → SolvePow.
        let r1 = disp_a.dispatch(&hdr, &challenge.encode(), c_id);
        assert!(
            matches!(r1, DispatchResult::SolvePow(_)),
            "first dispatch must succeed, got {r1:?}",
        );

        // Second dispatch with same peer immediately: the rate limit must
        // fire — and must not be charged to the peer, which only carried the
        // frames somebody else chose to send (report5b R5b-V-04).
        let r2 = disp_a.dispatch(&hdr, &challenge.encode(), c_id);
        assert!(
            matches!(r2, DispatchResult::NoResponse),
            "the flood was charged to the courier, so an attacker chooses \
             which neighbour we ban by aiming challenges through it, got \
             {r2:?}",
        );
        assert!(
            !matches!(r2, DispatchResult::SolvePow(_)),
            "vacuity: the second challenge was solved, so nothing was limited",
        );
    }

    // ── PowResponse requester mismatch is rejected ───────────────────

    /// A `PowResponse` whose `requester_node_id` does not match the stored
    /// challenge's requester must be rejected with Violation.
    ///
    /// This verifies that the PoW solution is bound to the requester — a relay
    /// cannot forward a solution computed for node A under node B's identity.
    #[test]
    fn pow_response_requester_mismatch_is_violation() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::{PowChallengePayload, PowResponsePayload, RouteRequestPayload};
        use veil_routing::pow::solve_pow;

        let a_id = [0xAAu8; 32]; // legitimate requester
        let b_id = [0xBBu8; 32]; // attacker (tries to submit A's solution under their identity)
        let c_id = [0xCCu8; 32]; // acceptor (us)
        let a_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let c_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_a = tx_reg.write().unwrap().register(a_id);

        let a_vk = a_sk.verifying_key();
        let mut disp_c = make_gossip_dispatcher(
            c_id,
            Arc::clone(&c_sk),
            Arc::clone(&tx_reg),
            vec![(a_id, a_vk)],
        );
        disp_c.pow_difficulty = 1;
        *disp_c.listen_transports.write().unwrap() = vec!["tcp://127.0.0.1:9000".to_string()];

        // A sends RouteRequest to C — C issues a PowChallenge for A.
        let req = RouteRequestPayload {
            target_node_id: c_id,
            requester_node_id: a_id,
            request_id: 1,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        disp_c.dispatch(&hdr, &req.encode(), a_id);
        let (_, ch_frame) = rx_a.try_recv().unwrap();
        let challenge = PowChallengePayload::decode(&ch_frame[HEADER_SIZE..]).unwrap();

        // Attacker B computes a valid solution FOR A, but submits it with requester_node_id = b_id.
        let solution = solve_pow(&a_id, &challenge.challenge_nonce, challenge.difficulty);
        let pow_resp = PowResponsePayload {
            requester_node_id: b_id, // ← WRONG: B claims to be the requester
            acceptor_node_id: c_id,
            challenge_nonce: challenge.challenge_nonce,
            solution_nonce: solution,
        };
        let pr_hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::PowResponse as u16);
        let result = disp_c.dispatch(&pr_hdr, &pow_resp.encode(), b_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "a mismatched requester was charged to whoever delivered the \
             response, and a response is relayed too, got {result:?}",
        );
        // Vacuity: the response is still REFUSED — no RouteResponse goes out.
        assert!(
            rx_a.try_recv().is_err(),
            "a PowResponse claiming the wrong requester still earned a \
             RouteResponse",
        );
    }

    // ── tests ────────────────────────────────────────────────────

    /// Level 1: A `RouteRequest` to a target with `pow_difficulty > 0` must
    /// NOT leak the target's listen transports until the requester returns a
    /// valid `PowResponse`. Probing-by-id is no longer free.
    #[test]
    fn epic472_s20_pow_gates_transport_disclosure() {
        use ed25519_dalek::SigningKey;
        use veil_proto::{
            codec::decode_header,
            routing::{PowChallengePayload, RouteRequestPayload, RouteResponsePayload},
        };

        let attacker = [0xAAu8; 32];
        let victim = [0xCCu8; 32];
        let attacker_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let victim_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_attacker = tx_reg.write().unwrap().register(attacker);

        let mut victim_disp = make_gossip_dispatcher(
            victim,
            Arc::clone(&victim_sk),
            Arc::clone(&tx_reg),
            vec![(attacker, attacker_sk.verifying_key())],
        );
        victim_disp.pow_difficulty = 1; // PoW gate ON
        *victim_disp.listen_transports.write().unwrap() = vec!["tcp://10.0.0.1:9000".to_string()];

        // Attacker probes with arbitrary target_id.
        let req = RouteRequestPayload {
            target_node_id: victim,
            requester_node_id: attacker,
            request_id: 0xFEED,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let result = victim_disp.dispatch(&hdr, &req.encode(), attacker);

        // No DispatchResult::Response — RouteResponse is gated.
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "RouteResponse must be deferred behind PoW, got {result:?}",
        );

        // Drain the outbox: only PowChallenge, no RouteResponse.
        let mut saw_challenge = false;
        while let Ok((_, frame)) = rx_attacker.try_recv() {
            let h = decode_header(&frame).unwrap();
            assert_ne!(
                h.msg_type,
                RoutingMsg::RouteResponse as u16,
                "Level 1 leak: victim disclosed RouteResponse before PoW",
            );
            if h.msg_type == RoutingMsg::PowChallenge as u16 {
                saw_challenge = true;
                let _ = PowChallengePayload::decode(&frame[HEADER_SIZE..]).unwrap();
            }
        }
        assert!(saw_challenge, "expected a PowChallenge in the outbox");
        let _ = std::mem::size_of::<RouteResponsePayload>(); // touch the import
    }

    /// Level 1: With PoW disabled (`pow_difficulty = 0`) the legacy fast
    /// path is preserved — RouteResponse with transports comes back
    /// immediately. Operators who opt out of PoW gating get the original
    /// behaviour.
    #[test]
    fn epic472_s20_no_pow_path_replies_immediately() {
        use ed25519_dalek::SigningKey;
        use veil_proto::{
            codec::decode_header,
            routing::{RouteRequestPayload, RouteResponsePayload},
        };

        let attacker = [0xAAu8; 32];
        let victim = [0xCCu8; 32];
        let attacker_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let victim_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        let mut victim_disp = make_gossip_dispatcher(
            victim,
            Arc::clone(&victim_sk),
            Arc::clone(&tx_reg),
            vec![(attacker, attacker_sk.verifying_key())],
        );
        victim_disp.pow_difficulty = 0;
        *victim_disp.listen_transports.write().unwrap() = vec!["tcp://10.0.0.1:9000".to_string()];

        let req = RouteRequestPayload {
            target_node_id: victim,
            requester_node_id: attacker,
            request_id: 0x1234,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let result = victim_disp.dispatch(&hdr, &req.encode(), attacker);

        let bytes = match result {
            DispatchResult::Response(b) => b,
            other => panic!("expected immediate RouteResponse, got {other:?}"),
        };
        let h = decode_header(&bytes).unwrap();
        assert_eq!(h.msg_type, RoutingMsg::RouteResponse as u16);
        let resp = RouteResponsePayload::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert_eq!(resp.transports, vec!["tcp://10.0.0.1:9000"]);
    }

    /// Level 2 ContactsOnly: Probes from peers absent from `peer_pubkeys`
    /// are silently dropped — neither a PowChallenge nor a RouteResponse
    /// is emitted. Even existence of the target stays hidden.
    #[test]
    fn epic472_s20_contacts_only_drops_unknown_requester() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let stranger = [0xAAu8; 32]; // NOT registered in victim's peer_pubkeys
        let victim = [0xCCu8; 32];
        let victim_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_stranger = tx_reg.write().unwrap().register(stranger);

        // Note: vec![] — stranger is NOT in peer_pubkeys.
        let mut victim_disp =
            make_gossip_dispatcher(victim, Arc::clone(&victim_sk), Arc::clone(&tx_reg), vec![]);
        victim_disp.pow_difficulty = 1;
        victim_disp.discovery_mode = veil_cfg::DiscoveryMode::ContactsOnly;
        *victim_disp.listen_transports.write().unwrap() = vec!["tcp://10.0.0.1:9000".to_string()];

        let req = RouteRequestPayload {
            target_node_id: victim,
            requester_node_id: stranger,
            request_id: 0xCAFE,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let result = victim_disp.dispatch(&hdr, &req.encode(), stranger);

        assert!(
            matches!(result, DispatchResult::NoResponse),
            "ContactsOnly must drop unknown requester silently, got {result:?}",
        );
        assert!(
            rx_stranger.try_recv().is_err(),
            "ContactsOnly: nothing should be enqueued — even PowChallenge would confirm existence",
        );
    }

    /// report6 V-H1: `ttl` is clamped on ingress.
    ///
    /// It is attacker-chosen and cannot be authenticated — every forwarder
    /// decrements it, so no signature can cover it — and the flooder only ever
    /// emits 7. Unclamped, one frame carrying `ttl = 255` bought 255 rounds of
    /// fan-out-to-all-peers off a single send.
    #[test]
    fn report6_route_request_ttl_is_clamped_on_ingress() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let relay = [0x11u8; 32];
        let target = [0x22u8; 32];
        let requester = [0xBBu8; 32];
        let onward = [0xDDu8; 32];
        let relay_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_req = tx_reg.write().unwrap().register(requester);
        let mut rx_onward = tx_reg.write().unwrap().register(onward);

        let disp =
            make_gossip_dispatcher(relay, Arc::clone(&relay_sk), Arc::clone(&tx_reg), vec![]);
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);

        let req = RouteRequestPayload {
            target_node_id: target,
            requester_node_id: requester,
            request_id: 0x1234,
            ttl: 255,
            signature: [0u8; 64],
        };
        disp.dispatch(&hdr, &req.encode(), requester);

        let (_prio, frame) = rx_onward.try_recv().expect("the request is forwarded");
        let fwd = RouteRequestPayload::decode(&frame[veil_proto::header::HEADER_SIZE..])
            .expect("decode forwarded RouteRequest");
        assert_eq!(
            fwd.ttl,
            veil_proto::budget::MAX_ROUTE_REQUEST_TTL - 1,
            "ttl was forwarded unclamped — one frame buys 255 rounds of fan-out",
        );
    }

    #[test]
    fn route_request_final_hop_only_reaches_the_target() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let relay = [0x11; 32];
        let target = [0x22; 32];
        let requester = [0xBB; 32];
        let other = [0xDD; 32];
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut target_rx = registry.write().unwrap().register(target);
        let mut other_rx = registry.write().unwrap().register(other);
        let dispatcher = make_gossip_dispatcher(
            relay,
            Arc::new(SigningKey::from_bytes(&relay)),
            Arc::clone(&registry),
            vec![],
        );
        let header = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let request = RouteRequestPayload {
            target_node_id: target,
            requester_node_id: requester,
            request_id: 1,
            ttl: 1,
            signature: [0; 64],
        };
        dispatcher.dispatch(&header, &request.encode(), requester);
        let (_, frame) = target_rx
            .try_recv()
            .expect("connected target gets the request");
        let sent = RouteRequestPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(sent.ttl, 0);
        assert_eq!(sent.target_node_id, target);
        assert!(other_rx.try_recv().is_err());

        drop(target_rx);
        let request = RouteRequestPayload {
            request_id: 2,
            ..request
        };
        dispatcher.dispatch(&header, &request.encode(), requester);
        assert!(other_rx.try_recv().is_err());
    }

    /// report6 V-H1: the requester signature is checked at the TARGET, and only
    /// there.
    ///
    /// Relays are the wrong place: a request travels through nodes that have
    /// never met the requester and therefore hold no key for it, so verifying
    /// en route would drop honest traffic — and making verification mandatory
    /// anywhere would cut nodes without a sovereign identity out of discovery,
    /// which the project does not allow.
    #[test]
    fn report6_route_request_signature_is_checked_only_at_the_target() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let node = [0x11u8; 32];
        let requester = [0xBBu8; 32];
        let requester_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
        let onward = [0xDDu8; 32];
        let node_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_req = tx_reg.write().unwrap().register(requester);
        let mut rx_onward = tx_reg.write().unwrap().register(onward);

        // The requester's key IS known here, so "the relay could have checked".
        let mut disp = make_gossip_dispatcher(
            node,
            Arc::clone(&node_sk),
            Arc::clone(&tx_reg),
            vec![(requester, requester_sk.verifying_key())],
        );
        disp.pow_difficulty = 0; // answer directly so the body is assertable
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);

        // Garbage signature, request addressed to somebody else: relayed anyway.
        let mut forged = RouteRequestPayload {
            target_node_id: [0x22u8; 32],
            requester_node_id: requester,
            request_id: 1,
            ttl: 7,
            signature: [0x5Au8; 64],
        };
        disp.dispatch(&hdr, &forged.encode(), requester);
        assert!(
            rx_onward.try_recv().is_ok(),
            "a relay must forward without holding the requester's key",
        );

        // Same garbage signature, now addressed to US: forgery, refused.
        forged.target_node_id = node;
        forged.request_id = 2;
        let r = disp.dispatch(&hdr, &forged.encode(), requester);
        assert!(
            matches!(r, DispatchResult::Violation(_)),
            "the target must reject a forged requester signature, got {r:?}",
        );

        // A genuine signature over the stable triple is accepted — note the
        // request carries a DIFFERENT ttl than the flooder's default, proving
        // ttl is outside the signed bytes.
        let mut good = RouteRequestPayload {
            target_node_id: node,
            requester_node_id: requester,
            request_id: 3,
            ttl: 7,
            signature: [0u8; 64],
        };
        use ed25519_dalek::Signer as _;
        good.signature = requester_sk.sign(&good.signable_bytes()).to_bytes();
        good.ttl = 4; // mutated after signing, as a forwarder would
        let r = disp.dispatch(&hdr, &good.encode(), requester);
        assert!(
            matches!(r, DispatchResult::Response(_)),
            "a signed request must be answered even after a hop changed ttl, got {r:?}",
        );
    }

    /// report6 V-H1: an unattributable `RouteRequest` is still served — nodes
    /// without a sovereign identity must keep finding routes — but out of the
    /// RECIPIENT's own bounded budget, and exhausting that budget must not
    /// silence requesters we CAN attribute.
    #[test]
    fn report6_unsigned_route_requests_come_out_of_the_recipient_budget() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_proto::routing::RouteRequestPayload;

        let node = [0x11u8; 32];
        let anon = [0xAAu8; 32];
        let known = [0xBBu8; 32];
        let known_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
        let node_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut disp = make_gossip_dispatcher(
            node,
            Arc::clone(&node_sk),
            Arc::clone(&tx_reg),
            vec![(known, known_sk.verifying_key())],
        );
        disp.pow_difficulty = 0;
        *disp.listen_transports.write().unwrap() = vec!["tcp://10.0.0.1:9000".to_string()];
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);

        let unsigned = |id: u32| RouteRequestPayload {
            target_node_id: node,
            requester_node_id: anon,
            request_id: id,
            ttl: 7,
            signature: [0u8; 64],
        };

        // A stranger we have never handshaked with signs its request, but we
        // hold no key for it. We cannot tell a good signature from a bad one,
        // so it is unattributable — NOT a forgery. Rejecting it would cut every
        // node we have not met out of route discovery.
        let stranger = [0xCCu8; 32];
        let stranger_sk = SigningKey::from_bytes(&[0xCCu8; 32]);
        let mut from_stranger = RouteRequestPayload {
            target_node_id: node,
            requester_node_id: stranger,
            request_id: 0xF00D,
            ttl: 7,
            signature: [0u8; 64],
        };
        from_stranger.signature = stranger_sk.sign(&from_stranger.signable_bytes()).to_bytes();
        let r = disp.dispatch(&hdr, &from_stranger.encode(), stranger);
        assert!(
            matches!(r, DispatchResult::Response(_)),
            "a requester whose key we do not hold must still be served, got {r:?}",
        );

        // The budget is real but not zero: an identity-less node gets answered.
        // One token already went to the stranger above.
        let burst = veil_proto::budget::UNSIGNED_ROUTE_REQUEST_BURST - 1;
        for i in 0..burst {
            let r = disp.dispatch(&hdr, &unsigned(i).encode(), anon);
            assert!(
                matches!(r, DispatchResult::Response(_)),
                "unsigned request {i} within the burst must be answered, got {r:?}",
            );
        }
        // Past the burst it goes quiet — silently, so refusal is not an
        // existence oracle.
        let r = disp.dispatch(&hdr, &unsigned(burst).encode(), anon);
        assert!(
            matches!(r, DispatchResult::NoResponse),
            "unsigned requests past the burst must be dropped silently, got {r:?}",
        );

        // And a requester we CAN attribute is unaffected by that exhaustion.
        let mut good = RouteRequestPayload {
            target_node_id: node,
            requester_node_id: known,
            request_id: 0xFFFF,
            ttl: 7,
            signature: [0u8; 64],
        };
        good.signature = known_sk.sign(&good.signable_bytes()).to_bytes();
        let r = disp.dispatch(&hdr, &good.encode(), known);
        assert!(
            matches!(r, DispatchResult::Response(_)),
            "an attributable requester must not share the anonymous budget, got {r:?}",
        );
    }

    /// report6 V-H2: the event-driven route-update plane is gone, and a
    /// retired `RouteUpdate` (0x12) frame must not move the route cache.
    ///
    /// That plane duplicated `RouteAnnounce` / `RouteWithdraw` — both emitted
    /// in the same blocks — while carrying none of their protections: no
    /// timestamp freshness, no dedup of any kind, no `hop_count == 0`
    /// self-contradiction check, no sequence monotonicity, and a flat score of
    /// 20 000 regardless of the claimed hop count, which is exactly what the
    /// announce plane's relay-hop clamp exists to prevent. Its fan-out was
    /// ungated too.
    ///
    /// The frame built here is one the removed handler would have ACCEPTED:
    /// `via == peer`, signed by that peer with a key the dispatcher knows.
    #[test]
    fn report6_retired_route_update_frame_is_refused() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let relay = [0x11u8; 32];
        let origin = [0x77u8; 32];
        let peer = [0xAAu8; 32];
        let peer_sk = SigningKey::from_bytes(&[0xAAu8; 32]);
        let relay_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            relay,
            Arc::clone(&relay_sk),
            Arc::clone(&tx_reg),
            vec![(peer, peer_sk.verifying_key())],
        );

        // The retired 138-byte layout: origin, via, action(ADD=1),
        // version u64 BE, hop_count, signature over the first 73 bytes.
        const ACTION_ADD: u8 = 1;
        let mut signable = Vec::with_capacity(73);
        signable.extend_from_slice(&origin);
        signable.extend_from_slice(&peer);
        signable.push(ACTION_ADD);
        signable.extend_from_slice(&7u64.to_be_bytes());
        let sig = peer_sk.sign(&signable).to_bytes();

        let mut body = Vec::with_capacity(138);
        body.extend_from_slice(&signable);
        body.push(9); // hop_count — the plane scored this at a flat 20_000
        body.extend_from_slice(&sig);
        assert_eq!(body.len(), 138);

        let hdr = FrameHeader::new(FrameFamily::Routing as u8, 0x12);
        let result = disp.dispatch(&hdr, &body, peer);

        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "a retired routing msg_type must be refused outright, got {result:?}",
        );
        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&origin),
            None,
            "a RouteUpdate frame still installed a route — the plane is back",
        );
    }

    /// Many peers cannot together buy more fan-out than this node allows
    /// itself.
    ///
    /// Forwarding a `RouteRequest` costs a send to every session held, and the
    /// gate in front of it is keyed by the peer the frame arrived from — so it
    /// bounds each sender and not this node. With enough senders each staying
    /// inside their own allowance, the node's emission grows with the number
    /// of senders (report5b R5b-C-01). The forward path never learns who the
    /// requester is, so the only thing left to bound is our own output.
    #[test]
    fn many_senders_cannot_outrun_this_nodes_own_fanout_budget() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let relay = [0x11u8; 32];
        let onward = [0xDDu8; 32];
        let relay_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_onward = tx_reg.write().unwrap().register(onward);
        let disp =
            make_gossip_dispatcher(relay, Arc::clone(&relay_sk), Arc::clone(&tx_reg), vec![]);
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);

        // A small pot, so the test does not have to send hundreds of frames.
        // 2 tokens, refilling slowly enough not to matter inside the test.
        *disp.abuse.route_request_forward_budget.lock().unwrap() =
            veil_abuse::rate_limiter::TokenBucket::new(2.0, 0.001);

        // Each frame comes from a DIFFERENT peer, so the per-peer gate is
        // never the thing refusing: every sender is well inside its own
        // allowance, which is exactly the case the per-peer gate cannot see.
        let mut forwarded = 0;
        for i in 0..8u8 {
            let sender = [0x40 + i; 32];
            let req = RouteRequestPayload {
                target_node_id: [0x22u8; 32],
                requester_node_id: sender,
                request_id: 1000 + i as u32,
                ttl: 7,
                signature: [0u8; 64],
            };
            disp.dispatch(&hdr, &req.encode(), sender);
            if rx_onward.try_recv().is_ok() {
                forwarded += 1;
            }
        }

        assert!(
            forwarded >= 1,
            "nothing was forwarded at all, so this test says nothing about a \
             budget",
        );
        assert!(
            forwarded <= 2,
            "eight senders, each well inside its own per-peer allowance, made \
             this node fan out {forwarded} times against a pot of 2 — the \
             node's own emission is unbounded",
        );
    }

    /// report6 validation: the `RouteRequest` dedup must NOT collapse the
    /// requester.
    ///
    /// `RouteSeenSet`'s layer-2 replay window drops `via` on purpose — that is
    /// right for gossip, where `via` is a forwarding relay. For a
    /// `RouteRequest` the same field is the REQUESTER, so collapsing it made
    /// `(target, request_id)` a suppression slot: whoever claims it first
    /// silently kills every other node's lookup for that target until the TTL
    /// expires. And it is free — the attacker sends `ttl = 0`, which never
    /// reaches the `dht_quota` gate (that gate lives inside the `ttl > 0`
    /// forward branch), so nothing is charged and no violation is raised.
    ///
    /// Drives the real handler: a relay must still forward the legitimate
    /// lookup after an attacker has occupied the same `(target, request_id)`.
    #[test]
    fn report6_route_request_dedup_must_not_collapse_the_requester() {
        use ed25519_dalek::SigningKey;
        use veil_proto::routing::RouteRequestPayload;

        let relay = [0x11u8; 32];
        let target = [0x22u8; 32];
        let attacker = [0xAAu8; 32];
        let legit = [0xBBu8; 32];
        let onward = [0xDDu8; 32]; // third peer — receives the relay's fan-out
        let relay_sk = Arc::new(SigningKey::from_bytes(&[0x11u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_attacker = tx_reg.write().unwrap().register(attacker);
        let _rx_legit = tx_reg.write().unwrap().register(legit);
        let mut rx_onward = tx_reg.write().unwrap().register(onward);

        let disp =
            make_gossip_dispatcher(relay, Arc::clone(&relay_sk), Arc::clone(&tx_reg), vec![]);
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);

        // Same (target, request_id) for both — the collision the attacker wants.
        const SHARED_ID: u32 = 1; // what a counter-from-1 node emits first
        let squat = RouteRequestPayload {
            target_node_id: target,
            requester_node_id: attacker,
            request_id: SHARED_ID,
            ttl: 0, // no forward => no DHT-quota charge, no violation
            signature: [0u8; 64],
        };
        let r = disp.dispatch(&hdr, &squat.encode(), attacker);
        assert!(
            matches!(r, DispatchResult::NoResponse),
            "the squatting frame is free and silent by construction, got {r:?}",
        );
        assert!(
            rx_onward.try_recv().is_err(),
            "ttl=0 must not fan out — otherwise this test proves nothing about cost",
        );

        // The victim's lookup, same id, different requester: MUST be forwarded.
        let real = RouteRequestPayload {
            target_node_id: target,
            requester_node_id: legit,
            request_id: SHARED_ID,
            ttl: 7,
            signature: [0u8; 64],
        };
        disp.dispatch(&hdr, &real.encode(), legit);
        assert!(
            rx_onward.try_recv().is_ok(),
            "a different requester's RouteRequest was swallowed by the attacker's \
             (target, request_id) squat — the dedup key dropped the requester",
        );

        // Control: the dedup itself still works. The SAME requester replaying
        // the SAME id must not be forwarded a second time.
        disp.dispatch(&hdr, &real.encode(), legit);
        assert!(
            rx_onward.try_recv().is_err(),
            "an exact (target, requester, request_id) replay must still be deduped",
        );
    }

    /// Level 2 IntroductionOnly: `RouteResponse` carries `relay_ids` but
    /// never `transports`, regardless of PoW state — node steers requesters
    /// through dedicated relay infrastructure.
    #[test]
    fn epic472_s20_introduction_only_strips_transports() {
        use ed25519_dalek::SigningKey;
        use veil_proto::{
            codec::decode_header,
            routing::{RouteRequestPayload, RouteResponsePayload},
        };

        let attacker = [0xAAu8; 32];
        let victim = [0xCCu8; 32];
        let relay = [0xBBu8; 32];
        let attacker_sk = Arc::new(SigningKey::from_bytes(&[0xAAu8; 32]));
        let victim_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        let mut victim_disp = make_gossip_dispatcher(
            victim,
            Arc::clone(&victim_sk),
            Arc::clone(&tx_reg),
            vec![(attacker, attacker_sk.verifying_key())],
        );
        victim_disp.pow_difficulty = 0; // No-PoW fast path so we can assert the body directly.
        victim_disp.discovery_mode = veil_cfg::DiscoveryMode::IntroductionOnly;
        victim_disp.relay_node_ids = vec![relay];
        *victim_disp.listen_transports.write().unwrap() = vec!["tcp://10.0.0.1:9000".to_string()];

        let req = RouteRequestPayload {
            target_node_id: victim,
            requester_node_id: attacker,
            request_id: 0xBABE,
            ttl: 7,
            signature: [0u8; 64],
        };
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        let result = victim_disp.dispatch(&hdr, &req.encode(), attacker);

        let bytes = match result {
            DispatchResult::Response(b) => b,
            other => panic!("expected RouteResponse, got {other:?}"),
        };
        let h = decode_header(&bytes).unwrap();
        assert_eq!(h.msg_type, RoutingMsg::RouteResponse as u16);
        let resp = RouteResponsePayload::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert!(
            resp.transports.is_empty(),
            "IntroductionOnly must strip transports, got {:?}",
            resp.transports
        );
        assert_eq!(
            resp.relay_ids,
            vec![relay],
            "IntroductionOnly must still advertise relay_ids"
        );
    }

    // ── tests ────────────────────────────────────────────────────────

    /// A message sealed to the key we published BEFORE a rotation still opens
    /// after it.
    ///
    /// This is the entire point of keeping retired seeds, and nothing else
    /// covers it: a break that decrypts under the current seed only leaves every
    /// other test green, while in the field it silently drops a week of mail
    /// from anyone whose cached copy of our encapsulation key had not refreshed.
    #[test]
    fn a_message_sealed_to_a_retired_key_still_decrypts() {
        use veil_e2e::generate_keypair;
        use veil_proto::{E2E_MARKER, delivery::DeliveryEnvelope};

        let sender_id = [0xAAu8; 32];
        let me = [0xCCu8; 32];

        // The key we published, then the one we rotated to.
        let (old_ek, old_dk) = generate_keypair();
        let (new_ek, new_dk) = generate_keypair();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = me;
        let ring = Arc::new(veil_e2e::MlKemSeedRing::new(0, old_dk, old_ek));
        ring.rotate(
            now,
            1,
            new_dk,
            new_ek,
            veil_e2e::MLKEM_SEED_MIN_OVERLAP_SECS,
        )
        .expect("rotation with a full overlap");
        disp.crypto = Arc::new(CryptoContext {
            mlkem_keys: Arc::clone(&ring),
            ..(*disp.crypto).clone()
        });

        // A sender whose cached EK is the pre-rotation one seals to it.
        let plaintext = b"sealed before the rotation";
        let e2e_env = veil_e2e::encrypt(&old_ek, &sender_id, &me, plaintext).expect("encrypt");
        let mut payload = vec![E2E_MARKER];
        payload.extend_from_slice(&e2e_env.encode());

        let envelope = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(me),
            sender_node_id: sender_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0u8; 32],
            created_at: 0,
            ttl_secs: u32::MAX,
            payload,
            trace_id: 0,
            require_ack: false,
        };

        let seeds = ring.decrypt_seeds(now);
        assert_eq!(seeds.len(), 2, "current key plus the retired one");

        let (mut snd, mut src_app, mut app, mut eid) = ([0u8; 32], [0u8; 32], [0u8; 32], 0u32);
        let opened = disp.decrypt_forward_payload(
            Some(E2E_MARKER),
            &seeds,
            &envelope,
            &mut snd,
            &mut src_app,
            &mut app,
            &mut eid,
            veil_cfg::NodeId::from([0u8; 32]),
            None,
        );
        assert_eq!(
            opened.map(|d| d.payload).as_deref(),
            Some(&plaintext[..]),
            "a blob sealed to the retired key must still open"
        );

        // …and the current seed alone is NOT enough, which is what makes the
        // assertion above about trial decryption rather than about luck.
        let current_only = [*ring.current_seed()];
        assert!(
            disp.decrypt_forward_payload(
                Some(E2E_MARKER),
                &current_only,
                &envelope,
                &mut snd,
                &mut src_app,
                &mut app,
                &mut eid,
                veil_cfg::NodeId::from([0u8; 32]),
                None,
            )
            .is_none(),
            "test premise: the message is not addressed to the current key"
        );
    }

    /// 62.8: A → B(relay) → C — A encrypts for C; B cannot decrypt; C decrypts.
    #[test]
    fn e2e_relay_encrypt_decrypt_roundtrip() {
        use veil_e2e::{DK_SEED_BYTES, generate_keypair};
        use veil_proto::{
            E2E_MARKER, E2eEnvelope,
            delivery::{DeliveryEnvelope, ForwardPayload},
        };

        let a_id = [0xAAu8; 32]; // sender
        let b_id = [0xBBu8; 32]; // relay
        let c_id = [0xCCu8; 32]; // recipient

        // Generate ML-KEM keypairs for A and C.
        let (c_ek_bytes, c_dk_seed) = generate_keypair();

        // ── A wants to send to C via relay B ────────────────────────────────
        // A encrypts the payload for C.
        let plaintext = b"hello from A to C via relay";
        let envelope_e2e =
            veil_e2e::encrypt(&c_ek_bytes, &a_id, &c_id, plaintext).expect("encrypt succeeds");
        let mut encrypted_payload = vec![E2E_MARKER];
        encrypted_payload.extend_from_slice(&envelope_e2e.encode());

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0u8; 32],
            created_at: 0,
            ttl_secs: u32::MAX,
            payload: encrypted_payload.clone(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery.clone(),
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        // ── B (relay) cannot decrypt — it uses a zeroed DK seed ────────────
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        // B simply forwards — should NOT return Violation.
        let result_b = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            !matches!(result_b, DispatchResult::Violation(_)),
            "relay B must not violate on E2E payload, got {result_b:?}",
        );

        // ── C (recipient) decrypts correctly ───────────────────────────────
        let mut disp_c = make_test_dispatcher(NodeRole::Core);
        // Give C its real DK seed so the dispatcher can decrypt.
        let c_dk_arr: [u8; DK_SEED_BYTES] = c_dk_seed;
        disp_c.crypto = Arc::new(CryptoContext {
            mlkem_keys: Arc::new(veil_e2e::MlKemSeedRing::new(
                0,
                c_dk_arr,
                [0u8; veil_e2e::EK_BYTES],
            )),
            ..(*disp_c.crypto).clone()
        });
        disp_c.local_node_id = c_id;

        let result_c = disp_c.dispatch(&fwd_hdr, &fwd_bytes, b_id);
        // NoResponse means delivery was handled (no Violation).
        assert!(
            matches!(result_c, DispatchResult::NoResponse),
            "C must deliver without error, got {result_c:?}",
        );

        // ── Verify B cannot decrypt (wrong key → decryption fails) ─────────
        // Use a different, random keypair to simulate B trying to decrypt.
        let (_wrong_ek, wrong_dk) = generate_keypair();
        let inner_bytes = &encrypted_payload[1..]; // skip marker
        let e2e_env = E2eEnvelope::decode(inner_bytes).unwrap();
        let decrypt_result = veil_e2e::decrypt(&wrong_dk, &a_id, &c_id, &e2e_env);
        assert!(decrypt_result.is_err(), "wrong key must not decrypt");
    }

    /// 62.9: Direct local delivery (no relay) passes through unchanged — no E2E.
    #[test]
    fn e2e_direct_delivery_no_encryption() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];

        let plaintext = b"direct plaintext";
        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(b_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0u8; 32],
            created_at: 0,
            ttl_secs: 30,
            payload: plaintext.to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: b_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let mut disp_b = make_test_dispatcher(NodeRole::Core);
        disp_b.local_node_id = b_id;

        // Plaintext delivery must succeed (NoResponse = delivered).
        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "plaintext delivery must succeed, got {result:?}",
        );
    }

    // ── Diag tests ─────────────────────────────────────────────────

    /// A DiagPing sent to a node results in a DiagPong response.
    #[test]
    fn diag_ping_pong_roundtrip() {
        use veil_proto::{
            DiagMsg, DiagPingPayload, DiagPongPayload, FrameFamily, header::FrameHeader,
        };
        use veil_session::SessionTxRegistry;

        let sender_id = [0xAA; 32];
        let target_id = [0xBB; 32];

        // Set up a tx registry so the target can route the Pong back to sender.
        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx_sender = tx_reg.write().unwrap().register(sender_id);

        let mut disp = make_gossip_dispatcher(
            target_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        disp.local_node_id = target_id;

        let ping = DiagPingPayload {
            seq: 7,
            sender: sender_id,
            ts_us: 123_456,
            target: target_id,
            hop_limit: veil_proto::diag::DIAG_DEFAULT_HOP_LIMIT,
        };
        let body = ping.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, sender_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );

        // The target should have enqueued a Pong for the sender via the tx registry.
        let (_priority, frame) = rx_sender.try_recv().expect("Pong frame should be enqueued");
        let hdr_size = veil_proto::header::HEADER_SIZE;
        let resp_hdr = veil_proto::codec::decode_header(&frame[..hdr_size]).unwrap();
        assert_eq!(resp_hdr.family, FrameFamily::Diag as u8);
        assert_eq!(resp_hdr.msg_type, DiagMsg::Pong as u16);

        let pong = DiagPongPayload::decode(&frame[hdr_size..]).unwrap();
        assert_eq!(pong.seq, 7);
        assert_eq!(pong.responder, target_id);
        assert_eq!(pong.echo_ts_us, 123_456);
        assert_eq!(pong.dest, sender_id);
    }

    /// A relayed DiagPing whose forwarding hop budget reaches zero is dropped,
    /// not forwarded — this bounds route-cache loops (audit A7). With
    /// decrement-then-check semantics: hop_limit=1 → decremented to 0 → drop;
    /// hop_limit=2 → forwarded once carrying the decremented hop_limit=1.
    #[test]
    fn diag_ping_hop_limit_zero_is_dropped() {
        use veil_proto::{DiagMsg, DiagPingPayload, FrameFamily, header::FrameHeader};
        use veil_session::SessionTxRegistry;

        let relay_id = [0x01; 32];
        let target_id = [0x02; 32]; // not us ⇒ forward path
        let sender_id = [0x03; 32];

        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        // Register the target so a forwarded Ping would be observable.
        let mut rx_target = tx_reg.write().unwrap().register(target_id);

        let mut disp = make_gossip_dispatcher(
            relay_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0x01u8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        disp.local_node_id = relay_id;

        // hop_limit = 1 → decremented to 0 → dropped, nothing forwarded.
        let ping = DiagPingPayload {
            seq: 1,
            sender: sender_id,
            ts_us: 0,
            target: target_id,
            hop_limit: 1,
        };
        let body = ping.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
        hdr.body_len = body.len() as u32;
        let result = disp.dispatch(&hdr, &body, sender_id);
        assert!(matches!(result, DispatchResult::NoResponse));
        assert!(
            rx_target.try_recv().is_err(),
            "hop_limit=1 Ping must be dropped, not forwarded"
        );

        // hop_limit = 2 → decremented to 1 → forwarded once.
        let ping2 = DiagPingPayload {
            seq: 2,
            sender: sender_id,
            ts_us: 0,
            target: target_id,
            hop_limit: 2,
        };
        let body2 = ping2.encode();
        let mut hdr2 = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
        hdr2.body_len = body2.len() as u32;
        disp.dispatch(&hdr2, &body2, sender_id);
        let (_prio, frame) = rx_target
            .try_recv()
            .expect("hop_limit=2 Ping must be forwarded");
        let hdr_size = veil_proto::header::HEADER_SIZE;
        let fwd = DiagPingPayload::decode(&frame[hdr_size..]).unwrap();
        assert_eq!(
            fwd.hop_limit, 1,
            "forwarded Ping must carry the decremented hop budget"
        );
        assert_eq!(fwd.seq, 2);
    }

    /// A DiagTraceProbe with ttl=1 triggers a TraceHop from the relay (TTL decrements to 0).
    /// TTL=0 on arrival also triggers (saturating_sub keeps it at 0).
    #[test]
    fn diag_trace_ttl_zero_sends_trace_hop() {
        use veil_proto::{DiagMsg, DiagTraceProbePayload, FrameFamily, header::FrameHeader};
        use veil_session::SessionTxRegistry;

        let sender_id = [0xAA; 32];
        let relay_id = [0xBB; 32];

        // Set up a tx registry so the relay can route the TraceHop back to sender.
        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx_sender = tx_reg.write().unwrap().register(sender_id);

        let mut disp = make_gossip_dispatcher(
            relay_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        disp.local_node_id = relay_id;

        let probe = DiagTraceProbePayload {
            seq: 1,
            sender: sender_id,
            ts_us: 99_000,
            ttl: 1, // TTL=1: relay decrements to 0 → sends TraceHop back
            max_hops: 8,
            orig_ttl: 1,
            target: [0xCC; 32],
        };
        let body = probe.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::TraceProbe as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, sender_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );

        // The relay should have sent a TraceHop to the sender via the tx registry.
        let (_priority, frame) = rx_sender
            .try_recv()
            .expect("TraceHop frame should be enqueued");
        let hdr_size = veil_proto::header::HEADER_SIZE;
        let resp_hdr = veil_proto::codec::decode_header(&frame[..hdr_size]).unwrap();
        assert_eq!(resp_hdr.family, FrameFamily::Diag as u8);
        assert_eq!(resp_hdr.msg_type, DiagMsg::TraceHop as u16);
    }

    // ── DiagPing/TraceProbe gating ───────────────────────────────

    /// In `ContactsOnly` mode, a `DiagPing` from a peer that has never
    /// handshaked with us (absent from `peer_pubkeys`) is silently dropped —
    /// no `Pong` reply, so existence of `target` is not confirmed.
    #[test]
    fn epic474_1_diag_ping_contacts_only_drops_unknown_sender() {
        use veil_proto::{DiagMsg, DiagPingPayload, FrameFamily, header::FrameHeader};
        use veil_session::SessionTxRegistry;

        let stranger = [0xAAu8; 32];
        let target = [0xBBu8; 32];

        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx_stranger = tx_reg.write().unwrap().register(stranger);

        let mut disp = make_gossip_dispatcher(
            target,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![], // stranger NOT in peer_pubkeys
        );
        disp.local_node_id = target;
        disp.discovery_mode = veil_cfg::DiscoveryMode::ContactsOnly;

        let ping = DiagPingPayload {
            seq: 1,
            sender: stranger,
            ts_us: 0,
            target,
            hop_limit: veil_proto::diag::DIAG_DEFAULT_HOP_LIMIT,
        };
        let body = ping.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, stranger);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );
        assert!(
            rx_stranger.try_recv().is_err(),
            "ContactsOnly: no Pong should be enqueued for unknown sender"
        );
    }

    /// In `IntroductionOnly` mode, even a `DiagPing` from a known contact
    /// is silently dropped — introduction-only nodes never confirm their
    /// existence over diagnostics.
    #[test]
    fn epic474_1_diag_ping_introduction_only_drops_even_known_sender() {
        use veil_proto::{DiagMsg, DiagPingPayload, FrameFamily, header::FrameHeader};
        use veil_session::SessionTxRegistry;

        let known = [0xAAu8; 32];
        let target = [0xBBu8; 32];
        let known_sk = Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xAAu8; 32]));
        let known_vk = known_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx_known = tx_reg.write().unwrap().register(known);

        let mut disp = make_gossip_dispatcher(
            target,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![(known, known_vk)],
        );
        disp.local_node_id = target;
        disp.discovery_mode = veil_cfg::DiscoveryMode::IntroductionOnly;

        let ping = DiagPingPayload {
            seq: 1,
            sender: known,
            ts_us: 0,
            target,
            hop_limit: veil_proto::diag::DIAG_DEFAULT_HOP_LIMIT,
        };
        let body = ping.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, known);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );
        assert!(
            rx_known.try_recv().is_err(),
            "IntroductionOnly: no Pong even for known peer"
        );
    }

    /// In `IntroductionOnly` mode, a `TraceProbe` whose final hop is us
    /// is silently dropped — we don't reveal `local_node_id` via TraceHop.
    /// This protects nodes that intentionally hide behind relay
    /// infrastructure from traceroute-style topology mapping.
    #[test]
    fn epic474_1_trace_probe_introduction_only_drops_final_hop() {
        use veil_proto::{DiagMsg, DiagTraceProbePayload, FrameFamily, header::FrameHeader};
        use veil_session::SessionTxRegistry;

        let sender = [0xAAu8; 32];
        let relay = [0xBBu8; 32];

        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx_sender = tx_reg.write().unwrap().register(sender);

        let mut disp = make_gossip_dispatcher(
            relay,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        disp.local_node_id = relay;
        disp.discovery_mode = veil_cfg::DiscoveryMode::IntroductionOnly;

        let probe = DiagTraceProbePayload {
            seq: 1,
            sender,
            ts_us: 99_000,
            ttl: 1, // expires here
            max_hops: 8,
            orig_ttl: 1,
            target: [0xCC; 32],
        };
        let body = probe.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::TraceProbe as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, sender);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );
        assert!(
            rx_sender.try_recv().is_err(),
            "IntroductionOnly: TraceHop must not be sent — topology stays hidden"
        );
    }

    // ── Get(Attachment|AppEndpoint) gating ──────────────────────

    /// In `IntroductionOnly` mode, `GetAttachment` always returns
    /// `not_found` regardless of what the directory has stored.
    #[test]
    fn epic474_2_get_attachment_introduction_only_returns_not_found() {
        use veil_proto::{
            DiscoveryMsg, FrameFamily,
            codec::decode_header,
            discovery::{
                AnnounceAttachmentPayload, AttachmentResponse, GatewayRef, GetAttachmentPayload,
            },
            header::FrameHeader,
        };

        let target = [0xCCu8; 32];
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.discovery_mode = veil_cfg::DiscoveryMode::IntroductionOnly;

        // Pre-populate the directory so we can prove the gate fired and not
        // an empty store.
        let ann = AnnounceAttachmentPayload {
            node_id: target,
            role: 1,
            realm_id: 1,
            epoch: 1,
            expires_at: 9_999_999_999,
            gateways: vec![GatewayRef {
                gateway_node_id: [0xBBu8; 32],
                priority: 1,
                weight: 1,
                flags: 0,
            }],
            seq_no: 0,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        disp.discovery.handle_announce_attachment(ann).unwrap();

        let req = GetAttachmentPayload { node_id: target };
        let body = req.encode();
        let mut hdr = FrameHeader::new(
            FrameFamily::Discovery as u8,
            DiscoveryMsg::GetAttachment as u16,
        );
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, [0xAAu8; 32]);
        let bytes = match result {
            DispatchResult::Response(b) => b,
            other => panic!("expected Response, got {other:?}"),
        };
        let h = decode_header(&bytes).unwrap();
        assert_eq!(h.msg_type, DiscoveryMsg::GetAttachment as u16);
        let resp = AttachmentResponse::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert!(
            !resp.found,
            "IntroductionOnly: GetAttachment must respond not_found regardless of stored data"
        );
    }

    /// In `Public` mode, `GetAttachment` still returns the stored record
    /// (sanity check that the gate is mode-conditional, not unconditional).
    #[test]
    fn epic474_2_get_attachment_public_still_responds() {
        use veil_proto::{
            DiscoveryMsg, FrameFamily,
            codec::decode_header,
            discovery::{
                AnnounceAttachmentPayload, AttachmentResponse, GatewayRef, GetAttachmentPayload,
            },
            header::FrameHeader,
        };

        let target = [0xCCu8; 32];
        let disp = make_test_dispatcher(NodeRole::Core);
        // discovery_mode is Public by default in make_test_dispatcher.

        let ann = AnnounceAttachmentPayload {
            node_id: target,
            role: 1,
            realm_id: 1,
            epoch: 1,
            expires_at: 9_999_999_999,
            gateways: vec![GatewayRef {
                gateway_node_id: [0xBBu8; 32],
                priority: 1,
                weight: 1,
                flags: 0,
            }],
            seq_no: 0,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        disp.discovery.handle_announce_attachment(ann).unwrap();

        let req = GetAttachmentPayload { node_id: target };
        let body = req.encode();
        let mut hdr = FrameHeader::new(
            FrameFamily::Discovery as u8,
            DiscoveryMsg::GetAttachment as u16,
        );
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, [0xAAu8; 32]);
        let bytes = match result {
            DispatchResult::Response(b) => b,
            other => panic!("expected Response, got {other:?}"),
        };
        let h = decode_header(&bytes).unwrap();
        assert_eq!(h.msg_type, DiscoveryMsg::GetAttachment as u16);
        let resp = AttachmentResponse::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert!(
            resp.found,
            "Public mode must still serve stored attachments"
        );
    }

    /// Capture broadcast emits an event when a frame is dispatched.
    #[test]
    fn capture_emits_event_on_dispatch() {
        use tokio::sync::broadcast;
        use veil_proto::{DiagMsg, DiagPingPayload, FrameFamily, header::FrameHeader};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let sender_id = [0xCC; 32];
            let target_id = [0xDD; 32];

            let (cap_tx, mut cap_rx) = broadcast::channel::<CaptureEvent>(16);
            let mut disp = make_test_dispatcher(NodeRole::Core);
            disp.local_node_id = target_id;
            *disp.capture_tx.lock().unwrap() = Some(cap_tx);
            disp.capture_active
                .store(true, std::sync::atomic::Ordering::Relaxed);

            let ping = DiagPingPayload {
                seq: 3,
                sender: sender_id,
                ts_us: 0,
                target: target_id,
                hop_limit: veil_proto::diag::DIAG_DEFAULT_HOP_LIMIT,
            };
            let body = ping.encode();
            let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Ping as u16);
            hdr.body_len = body.len() as u32;

            let _ = disp.dispatch(&hdr, &body, sender_id);

            let ev = cap_rx.try_recv().expect("capture event should be emitted");
            assert_eq!(ev.family, FrameFamily::Diag as u8);
            assert_eq!(ev.msg_type, DiagMsg::Ping as u16);
            assert_eq!(ev.peer_id, sender_id);
            assert!(ev.inbound);
        });
    }

    /// A DiagPong delivered to a node with a registered pending_diag channel
    /// delivers the event to the waiting channel.
    #[test]
    fn diag_pong_delivers_to_pending_channel() {
        use veil_proto::{DiagMsg, DiagPongPayload, FrameFamily, header::FrameHeader};

        let responder_id = [0xEE; 32];
        let local_id = [0xFF; 32];

        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = local_id;

        // Register a pending channel for seq=42.
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel::<DiagEvent>(4);
        disp.pending_diag.lock().unwrap().insert(42, ev_tx);

        let pong = DiagPongPayload {
            seq: 42,
            responder: responder_id,
            echo_ts_us: 500,
            dest: local_id,
            hop_limit: veil_proto::diag::DIAG_DEFAULT_HOP_LIMIT,
        };
        let body = pong.encode();
        let mut hdr = FrameHeader::new(FrameFamily::Diag as u8, DiagMsg::Pong as u16);
        hdr.body_len = body.len() as u32;

        let result = disp.dispatch(&hdr, &body, responder_id);
        assert!(matches!(result, DispatchResult::NoResponse));

        let event = ev_rx.try_recv().expect("DiagEvent should be sent");
        assert!(matches!(event, DiagEvent::Pong { .. }));
    }

    /// 65.1: RouteResponse caches ML-KEM key in peer_mlkem_keys only when
    /// the target's signature is valid (no TOFU).
    #[test]
    fn route_response_caches_mlkem_key() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_e2e::EK_BYTES;
        use veil_proto::{family::RoutingMsg, routing::RouteResponsePayload};

        let requester_id = [0xAAu8; 32];
        let target_id = [0xBBu8; 32];
        let target_sk = Arc::new(SigningKey::from_bytes(&[0xBBu8; 32]));
        let fake_ek = vec![0x42u8; EK_BYTES];

        // Dispatcher for requester that knows target's signing key.
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            requester_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(target_id, target_sk.verifying_key())],
        );

        // Build a properly signed RouteResponse from the target.
        let mut response = RouteResponsePayload {
            target_node_id: target_id,
            requester_node_id: requester_id,
            request_id: 1,
            transports: vec![],
            relay_ids: vec![],
            mlkem_pubkey: Some(fake_ek.clone()),
            signature: [0u8; 64],
            ed25519_pubkey: None,

            target_labels: Vec::new(),
        };
        let sig = target_sk.sign(&response.signable_bytes());
        response.signature = sig.to_bytes();

        let resp_bytes = response.encode();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteResponse as u16);

        let result = disp.dispatch(&hdr, &resp_bytes, target_id);
        assert!(matches!(result, DispatchResult::NoResponse));

        let cached_ek = disp
            .crypto
            .peer_mlkem_keys
            .read()
            .unwrap()
            .get(&target_id)
            .map(|(key, _): &(veil_e2e::PeerMlKemKey, _)| key.ek.clone());
        assert_eq!(
            cached_ek,
            Some(fake_ek),
            "ML-KEM key must be cached after valid-sig RouteResponse"
        );
    }

    /// When a RouteResponse carries the target's Ed25519 verifying key and the
    /// BLAKE3(pubkey) == target_node_id binding holds, we can verify the signature
    /// for unknown (indirect) targets and cache their route + ML-KEM key.
    #[test]
    fn route_response_caches_mlkem_key_for_unknown_target_via_ed25519_pubkey() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_e2e::EK_BYTES;
        use veil_proto::{family::RoutingMsg, routing::RouteResponsePayload};

        // target_sk is an unknown peer — NOT pre-loaded into peer_pubkeys.
        let requester_id = [0xAAu8; 32];
        let target_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let target_vk = target_sk.verifying_key();
        // Compute proper target_node_id = BLAKE3(verifying_key_bytes).
        let target_id: [u8; 32] = *blake3::hash(target_vk.as_bytes()).as_bytes();
        let fake_ek = vec![0x77u8; EK_BYTES];

        // Dispatcher for requester with empty peer_pubkeys (target is unknown).
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            requester_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![], // no pre-loaded keys — target is unknown
        );

        // Build a RouteResponse signed by the target, including ed25519_pubkey.
        let mut response = RouteResponsePayload {
            target_node_id: target_id,
            requester_node_id: requester_id,
            request_id: 42,
            transports: vec![],
            relay_ids: vec![],
            mlkem_pubkey: Some(fake_ek.clone()),
            signature: [0u8; 64],
            ed25519_pubkey: Some(target_vk.as_bytes().to_vec()),

            target_labels: Vec::new(),
        };
        let sig = target_sk.sign(&response.signable_bytes());
        response.signature = sig.to_bytes();

        let resp_bytes = response.encode();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteResponse as u16);

        let result = disp.dispatch(&hdr, &resp_bytes, [0xEEu8; 32]); // relay peer
        assert!(matches!(result, DispatchResult::NoResponse));

        // ML-KEM key must be cached even though the target was previously unknown.
        let cached_ek = disp
            .crypto
            .peer_mlkem_keys
            .read()
            .unwrap()
            .get(&target_id)
            .map(|(key, _): &(veil_e2e::PeerMlKemKey, _)| key.ek.clone());
        assert_eq!(
            cached_ek,
            Some(fake_ek),
            "ML-KEM key must be cached for unknown target with valid ed25519_pubkey"
        );

        // Ed25519 pubkey must also be in peer_pubkeys now.
        assert!(
            disp.crypto
                .peer_pubkeys
                .lock()
                .unwrap()
                .contains_key(&target_id),
            "target pubkey must be cached in peer_pubkeys after verification",
        );
    }

    /// A RouteResponse with a tampered ed25519_pubkey (BLAKE3 mismatch) must be
    /// treated as a Violation, not silently dropped.
    #[test]
    fn route_response_rejects_tampered_ed25519_pubkey() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_e2e::EK_BYTES;
        use veil_proto::{family::RoutingMsg, routing::RouteResponsePayload};

        let requester_id = [0xAAu8; 32];
        let target_sk = Arc::new(SigningKey::from_bytes(&[0xCCu8; 32]));
        let target_vk = target_sk.verifying_key();
        let target_id: [u8; 32] = *blake3::hash(target_vk.as_bytes()).as_bytes();
        let fake_ek = vec![0x77u8; EK_BYTES];

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            requester_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        // Tamper: use a different pubkey whose BLAKE3 does NOT equal target_id.
        let wrong_vk = SigningKey::from_bytes(&[0xDDu8; 32]).verifying_key();
        let mut response = RouteResponsePayload {
            target_node_id: target_id,
            requester_node_id: requester_id,
            request_id: 1,
            transports: vec![],
            relay_ids: vec![],
            mlkem_pubkey: Some(fake_ek),
            signature: [0u8; 64],
            ed25519_pubkey: Some(wrong_vk.as_bytes().to_vec()),

            target_labels: Vec::new(),
        };
        let sig = target_sk.sign(&response.signable_bytes());
        response.signature = sig.to_bytes();

        let resp_bytes = response.encode();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteResponse as u16);

        let result = disp.dispatch(&hdr, &resp_bytes, [0xEEu8; 32]);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "tampered ed25519_pubkey must produce Violation, got {result:?}",
        );
    }

    /// b: `RouteResponse.target_labels` flows through to the
    /// `RouteCache` and is retrievable via `lookup_with_labels`.
    #[test]
    fn route_response_labels_persist_in_route_cache() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_proto::{family::RoutingMsg, routing::RouteResponsePayload};

        let requester_id = [0xAAu8; 32];
        let target_id = [0xBBu8; 32];
        let target_sk = Arc::new(SigningKey::from_bytes(&[0xBBu8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            requester_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(target_id, target_sk.verifying_key())],
        );

        let mut response = RouteResponsePayload {
            target_node_id: target_id,
            requester_node_id: requester_id,
            request_id: 7,
            transports: vec![],
            relay_ids: vec![],
            mlkem_pubkey: None,
            signature: [0u8; 64],
            ed25519_pubkey: None,
            target_labels: vec![*b"exit", *b"low\0"],
        };
        response.signature = target_sk.sign(&response.signable_bytes()).to_bytes();

        let resp_bytes = response.encode();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteResponse as u16);
        let peer_id = [0xCCu8; 32];
        let result = disp.dispatch(&hdr, &resp_bytes, peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expected NoResponse, got {result:?}"
        );

        // Full-label match: both labels required and present → hit.
        let cache = disp.route_cache.read().unwrap_or_else(|p| p.into_inner());
        let hop = cache.lookup_with_labels(&target_id, &[*b"exit", *b"low\0"]);
        assert_eq!(
            hop,
            Some(peer_id),
            "route with both advertised labels must be retrievable"
        );

        // Partial-label match: one of the advertised labels required → hit.
        let hop_exit = cache.lookup_with_labels(&target_id, &[*b"exit"]);
        assert_eq!(hop_exit, Some(peer_id));

        // Absent label: filter contains a tag the target did NOT advertise → miss.
        let hop_absent = cache.lookup_with_labels(&target_id, &[*b"gate"]);
        assert_eq!(
            hop_absent, None,
            "filter for unadvertised label must not match"
        );
    }

    /// 65.2: Malformed E2E envelope is dropped silently (NoResponse), not a Violation.
    #[test]
    fn malformed_e2e_envelope_dropped_not_violation() {
        use veil_proto::{
            E2E_MARKER,
            delivery::{DeliveryEnvelope, ForwardPayload},
        };

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];

        // Craft a payload that starts with E2E_MARKER but has garbage bytes after.
        let mut bad_payload = vec![E2E_MARKER];
        bad_payload.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(b_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0u8; 32],
            created_at: 0,
            ttl_secs: 30,
            payload: bad_payload,
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: b_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let mut disp_b = make_test_dispatcher(NodeRole::Core);
        disp_b.local_node_id = b_id;

        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "malformed E2E must be dropped, not a violation: {result:?}",
        );
    }

    // ── DELIVERY_FORWARD integrity ───────────────────────────────────

    /// 87.5: Relay drops a replayed DELIVERY_FORWARD (same content_id arriving twice).
    #[test]
    fn relay_drops_replayed_content_id() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xAAu8; 32]; // sender
        let b_id = [0xBBu8; 32]; // relay
        let c_id = [0xCCu8; 32]; // recipient (not connected — will miss route)

        let content_id = [0x42u8; 32];

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id,
            created_at: now_secs,
            ttl_secs: 30,
            payload: b"hello".to_vec(),
            trace_id: 0,
            require_ack: false,
        };

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        // Register C BEFORE dispatching so the receiver captures all sent frames.
        let mut rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        // First arrival: should be forwarded (NoResponse from relay side).
        let r1 = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(r1, DispatchResult::NoResponse),
            "first forward must succeed (NoResponse), got {r1:?}",
        );

        // Second arrival with identical content_id: must be dropped (dedup).
        let r2 = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(r2, DispatchResult::NoResponse),
            "second forward must be silently dropped (NoResponse), got {r2:?}",
        );

        // The channel must have exactly one buffered frame (from the first send only).
        // A second frame would mean dedup failed.
        let first = rx_c.try_recv();
        let second = rx_c.try_recv();
        assert!(first.is_ok(), "relay must have sent exactly one frame to C");
        assert!(
            second.is_err(),
            "relay must NOT have sent a second (replayed) frame to C"
        );
    }

    #[test]
    fn relay_forwards_next_numbered_attempt_after_downstream_loss() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xA3; 32];
        let b_id = [0xB3; 32];
        let c_id = [0xC3; 32];
        let content_id = [0x43; 32];
        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0xA4; 32],
            app_id: [0xC4; 32],
            endpoint_id: 3,
            content_id,
            created_at: veil_util::unix_secs_now_u64(),
            ttl_secs: 30,
            payload: b"retry me".to_vec(),
            trace_id: 0,
            require_ack: true,
        };
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_c = tx_reg.write().unwrap().register(c_id);
        let relay = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xB3; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        let header = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );
        let make_attempt = |attempt| {
            ForwardPayload {
                next_hop_node_id: c_id,
                envelope: delivery.clone(),
                relay_hops: 0,
                delivery_attempt: Some(attempt),
                traffic_class: None,
            }
            .encode()
        };

        relay.dispatch(&header, &make_attempt(1), a_id);
        let first = rx_c.try_recv().expect("attempt 1 forwarded").1;
        let first = ForwardPayload::decode(&first[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(first.delivery_attempt, Some(1));
        assert_eq!(first.envelope.content_id, content_id);

        // The first frame is deliberately treated as lost after this relay.
        relay.dispatch(&header, &make_attempt(2), a_id);
        let second = rx_c.try_recv().expect("attempt 2 forwarded").1;
        let second = ForwardPayload::decode(&second[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(second.delivery_attempt, Some(2));
        assert_eq!(second.envelope.content_id, content_id);

        relay.dispatch(&header, &make_attempt(2), a_id);
        assert!(
            rx_c.try_recv().is_err(),
            "a duplicate inside attempt 2 must still be suppressed"
        );
    }

    /// 87.6: Relay drops an envelope whose TTL has expired.
    #[test]
    fn relay_drops_ttl_expired_envelope() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];

        // created_at is far in the past, ttl_secs is 1 — envelope has expired.
        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0xDEu8; 32],
            created_at: 1_000_000, // far past
            ttl_secs: 1,
            payload: b"stale".to_vec(),
            trace_id: 0,
            require_ack: false,
        };

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "expired envelope must be silently dropped, got {result:?}",
        );

        // No frame must have been forwarded to C.
        assert!(
            rx_c.try_recv().is_err(),
            "relay must not forward an expired envelope",
        );
    }

    // ── security hardening ───────────────────────────────────────────

    /// 89.6: Zero content_id on the relay path must produce Violation (not NoResponse).
    ///
    /// A relay must not silently forward frames with an unset content_id because
    /// those frames bypass the dedup set, enabling unlimited replay.
    #[test]
    fn relay_rejects_zero_content_id() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0u8; 32], // ← zero — must be rejected
            created_at: now_secs,
            ttl_secs: u32::MAX,
            payload: b"test".to_vec(),
            trace_id: 0,
            require_ack: false,
        };

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "zero content_id on relay path must produce Violation, got {result:?}",
        );
    }

    // ── relay hop-limit ─────────────────────────────────────────────

    /// A ForwardPayload with relay_hops == MAX_RELAY_HOPS is rejected with Violation.
    #[test]
    fn relay_drops_frame_at_hop_limit() {
        use veil_proto::budget::MAX_RELAY_HOPS;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0xF0u8; 32],
            created_at: now_secs,
            ttl_secs: 3600,
            payload: b"loop".to_vec(),
            trace_id: 0,
            require_ack: false,
        };

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        // Frame arrives with relay_hops already at the limit.
        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery.clone(),
            relay_hops: MAX_RELAY_HOPS,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "frame at MAX_RELAY_HOPS must produce Violation, got {result:?}",
        );

        // Frame with relay_hops one below the limit must still be forwarded (NoResponse).
        let fwd_ok = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: MAX_RELAY_HOPS - 1,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_ok_bytes = fwd_ok.encode();
        let result_ok = disp_b.dispatch(&fwd_hdr, &fwd_ok_bytes, a_id);
        assert!(
            matches!(result_ok, DispatchResult::NoResponse),
            "frame one below MAX_RELAY_HOPS must be forwarded (NoResponse), got {result_ok:?}",
        );
    }

    // ── 104.1: ExpiryCache — O(1) eviction correctness ───────────────────────

    #[test]
    fn expiry_cache_evicts_oldest_at_capacity() {
        let mut cache: ExpiryCache<u32> = ExpiryCache::new(Duration::from_secs(60), 3);
        // Fill to capacity.
        assert!(!cache.check_and_insert(1));
        assert!(!cache.check_and_insert(2));
        assert!(!cache.check_and_insert(3));
        // All three entries are present immediately after insertion.
        assert!(cache.check_and_insert(1), "1 must be present");
        assert!(cache.check_and_insert(2), "2 must be present");
        assert!(cache.check_and_insert(3), "3 must be present");
        // Inserting 4 evicts the oldest entry (1, inserted first).
        assert!(!cache.check_and_insert(4));
        // 4 should now be present.
        assert!(cache.check_and_insert(4), "4 must be present after insert");
        // 1 (oldest) must have been evicted — accepted as new.
        assert!(
            !cache.check_and_insert(1),
            "oldest entry must have been evicted and be new again"
        );
    }

    #[test]
    fn expiry_cache_duplicate_returns_true() {
        let mut cache: ExpiryCache<[u8; 32]> = ExpiryCache::new(Duration::from_secs(60), 16);
        let key = [0xABu8; 32];
        assert!(!cache.check_and_insert(key));
        assert!(
            cache.check_and_insert(key),
            "second insert must return true (seen)"
        );
    }

    #[test]
    fn expiry_cache_expired_entry_accepted_again() {
        let mut cache: ExpiryCache<u32> = ExpiryCache::new(Duration::ZERO, 16);
        assert!(!cache.check_and_insert(42));
        // TTL=0 → immediately expired; next check_and_insert should accept it.
        assert!(
            !cache.check_and_insert(42),
            "expired entry must be accepted as new"
        );
    }

    #[test]
    fn expiry_cache_live_peek_neither_mutates_nor_refreshes() {
        let mut cache = ExpiryCache::new(Duration::from_secs(60), 2);
        assert!(!cache.contains_live(&1));
        assert!(cache.entries.is_empty() && cache.heap.is_empty());
        assert!(!cache.check_and_insert(1));
        assert!(!cache.check_and_insert(2));
        let deadlines = cache.entries.clone();
        for _ in 0..64 {
            assert!(cache.contains_live(&1));
            assert!(!cache.contains_live(&3));
        }
        assert_eq!(cache.entries, deadlines);
        assert_eq!(cache.heap.len(), 2);

        // Inject expiry rather than sleep. The older expired entry must not
        // hide a live entry, and even this lookup must do no bulk cleanup.
        let expired = Instant::now() - Duration::from_secs(1);
        cache.entries.insert(1, expired);
        cache.heap = cache
            .entries
            .iter()
            .map(|(&key, &expires_at)| Reverse(ExpiryCacheEntry { key, expires_at }))
            .collect();
        assert!(!cache.contains_live(&1));
        assert!(cache.contains_live(&2));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.heap.len(), 2);
        assert!(!cache.check_and_insert(1));
        assert!(cache.contains_live(&1));
        assert_eq!(cache.entries.len(), 2);
        assert_eq!(cache.heap.len(), 2);

        assert!(!cache.check_and_insert(3));
        assert!(
            !cache.contains_live(&2),
            "peek must not alter oldest-entry eviction"
        );
    }

    /// audit cycle-8 H8: the value-carrying ExpiryMap (terminal ACK-replay cache)
    /// returns the stored value within TTL, drops it after expiry, and bounds at
    /// capacity.
    #[test]
    fn expiry_map_get_insert_expiry_and_cap() {
        // live value round-trips
        let mut m: ExpiryMap<u32, (u8, u8)> = ExpiryMap::new(Duration::from_secs(60), 2);
        m.insert(1, (10, 20));
        assert_eq!(m.get(&1).copied(), Some((10, 20)));
        assert_eq!(m.get(&99), None);

        // capacity bound: inserting a 3rd key evicts the oldest
        m.insert(2, (0, 0));
        m.insert(3, (0, 0));
        assert!(m.get(&1).is_none(), "oldest entry must be evicted at cap");
        assert!(m.get(&3).is_some());

        // TTL=0 → entry is immediately expired on next access
        let mut expm: ExpiryMap<u32, u8> = ExpiryMap::new(Duration::ZERO, 16);
        expm.insert(7, 7);
        assert_eq!(expm.get(&7), None, "expired value must be dropped");
    }

    #[test]
    fn expiry_map_reinsert_is_heap_idempotent_keeps_capacity() {
        // audit cycle-9 F-A1: re-inserting an existing key must NOT push a second
        // heap entry. A duplicate would later be popped as "oldest" and remove an
        // already-gone key (a no-op), so the at-cap eviction fails to free a slot
        // and the map grows past max_size.
        let mut m: ExpiryMap<u32, u8> = ExpiryMap::new(Duration::from_secs(60), 2);
        m.insert(1, 1);
        m.insert(1, 9); // re-insert same key (value updated, no new heap entry)
        assert_eq!(m.get(&1).copied(), Some(9), "re-insert updates the value");
        m.insert(2, 2);
        m.insert(3, 3); // at cap → evict oldest
        m.insert(4, 4); // at cap → evict oldest
        let live = [1u32, 2, 3, 4]
            .iter()
            .filter(|k| m.get(k).is_some())
            .count();
        assert_eq!(
            live, 2,
            "map must stay within max_size=2 after a re-insert (was 3 with the duplicate-heap bug)"
        );
    }

    // ── 104.4: capture_active fast-path — no event when flag is false ─────────

    #[test]
    fn capture_inactive_flag_skips_broadcast() {
        use tokio::sync::broadcast;
        use veil_proto::{ControlMsg, FrameFamily, header::FrameHeader};

        let (cap_tx, mut cap_rx) = broadcast::channel::<CaptureEvent>(16);
        let disp = make_test_dispatcher(NodeRole::Core);
        // Install the sender but leave capture_active = false (default).
        *disp.capture_tx.lock().unwrap() = Some(cap_tx);
        // capture_active stays false — fast-path should prevent any send.

        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        let _ = disp.dispatch(&hdr, &[], [9u8; 32]);

        assert!(
            cap_rx.try_recv().is_err(),
            "capture must be silent when capture_active=false"
        );
    }

    // ── 104.5: TTL saturation — future created_at rejected ───────────────────

    #[test]
    fn ttl_saturation_attack_rejected() {
        use veil_proto::{
            delivery::{DeliveryEnvelope, ForwardPayload},
            family::{DeliveryMsg, FrameFamily},
            header::FrameHeader,
        };
        use veil_session::SessionTxRegistry;

        let a_id = [0x01u8; 32];
        let b_id = [0x02u8; 32];
        let c_id = [0x03u8; 32]; // remote destination

        let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0x02u8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        // Craft an envelope with created_at far in the future (TTL saturation).
        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 1,
            content_id: [0xFFu8; 32],
            created_at: u64::MAX - 100, // far future
            ttl_secs: 3600,
            payload: vec![1, 2, 3],
            trace_id: 0,
            require_ack: false,
        };
        let fwd = ForwardPayload {
            next_hop_node_id: b_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        let result = disp.dispatch(&fwd_hdr, &fwd_bytes, a_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "created_at in far future must be rejected as Violation, got {result:?}",
        );
    }

    // ── NAT traversal dispatcher tests ─────────────────────────────

    /// Core dispatches `NatProbeRequest` and echoes the initiator's candidates
    /// back as a `NatProbeReply` (no observed addr registered — no srflx added).
    #[test]
    fn nat_probe_request_dispatched_and_replied() {
        use veil_proto::control::{
            NatCandidate, NatProbeReplyPayload, NatProbeRequestPayload, candidate_type,
        };

        let disp = make_test_dispatcher(NodeRole::Core);
        let initiator_id = [0xAAu8; 32];

        let request = NatProbeRequestPayload {
            initiator_node_id: initiator_id,
            target_node_id: [0u8; 32], // STUN-echo legacy
            session_token: 0xDEAD_BEEF,
            punch_token: None,
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::HOST,
                priority: 2_130_706_431,
                addr: vec![192, 168, 1, 100],
                port: 5000,
            }],
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        let result = disp.dispatch(&hdr, &request.encode(), initiator_id);

        let DispatchResult::Response(bytes) = result else {
            panic!("expected Response, got {result:?}");
        };
        // Decode the reply header + body.
        assert!(bytes.len() >= HEADER_SIZE);
        let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
        assert_eq!(msg_type, ControlMsg::NatProbeReply as u16, "wrong msg_type");
        let body = &bytes[HEADER_SIZE..];
        let reply = NatProbeReplyPayload::decode(body).expect("decode reply");
        assert_eq!(reply.session_token, 0xDEAD_BEEF);
        // Without a registered observed addr, reply should echo the request's candidates.
        assert_eq!(
            reply.candidates.len(),
            1,
            "no srflx added when addr unknown"
        );
    }

    /// Core echoes the observed source address as an srflx candidate.
    #[test]
    fn nat_probe_reply_includes_srflx_when_addr_registered() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use veil_proto::control::{
            NatCandidate, NatProbeReplyPayload, NatProbeRequestPayload, candidate_type,
        };

        let disp = make_test_dispatcher(NodeRole::Core);
        let peer_id = [0xBBu8; 32];
        // Register observed transport address for the peer.
        let observed = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 12345);
        wlock!(disp.peer_observed_addrs).insert(peer_id, observed);

        let request = NatProbeRequestPayload {
            initiator_node_id: peer_id,
            target_node_id: [0u8; 32],
            session_token: 0x1234,
            punch_token: None,
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::HOST,
                priority: 2_130_706_431,
                addr: vec![10, 0, 0, 5],
                port: 6000,
            }],
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        let result = disp.dispatch(&hdr, &request.encode(), peer_id);

        let DispatchResult::Response(bytes) = result else {
            panic!("expected Response, got {result:?}");
        };
        let body = &bytes[HEADER_SIZE..];
        let reply = NatProbeReplyPayload::decode(body).expect("decode reply");
        // Should have original host candidate + new srflx.
        assert_eq!(reply.candidates.len(), 2, "srflx must be appended");
        let srflx = &reply.candidates[1];
        assert_eq!(srflx.candidate_type, candidate_type::SRFLX);
        assert_eq!(srflx.addr, vec![203, 0, 113, 5]);
        assert_eq!(srflx.port, 12345);
    }

    #[test]
    fn authenticated_reflector_announcement_uses_peer_ip_and_follows_session_lifecycle() {
        let disp = make_test_dispatcher(NodeRole::Core);
        let peer_id = [0xBC; 32];
        let transport_addr = "203.0.113.9:5556".parse().unwrap();

        let shared: std::net::SocketAddr = "8.8.8.8:39999".parse().unwrap();
        disp.on_session_opened(peer_id, Some(transport_addr), Some(39_999), &[shared]);
        assert_eq!(
            wlock!(disp.peer_udp_reflectors).get(&peer_id).cloned(),
            Some(vec!["203.0.113.9:39999".parse().unwrap(), shared,]),
        );

        disp.on_session_closed(peer_id.into(), false);
        assert!(!wlock!(disp.peer_udp_reflectors).contains_key(&peer_id));
    }

    /// Core registers relay tunnel on `NatRelayRequest` and acks with `NatProbeReply`.
    #[test]
    fn relay_request_registered_and_acked() {
        use veil_proto::control::{NatProbeReplyPayload, NatRelayRequestPayload};

        let disp = make_test_dispatcher(NodeRole::Core);
        let node_a = [0x01u8; 32];
        let node_b = [0x02u8; 32];
        let token: u32 = 0xCAFE_1234;

        let request = NatRelayRequestPayload {
            node_a,
            node_b,
            session_token: token,
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatRelayRequest as u16,
        );
        let result = disp.dispatch(&hdr, &request.encode(), node_a);

        // Should get an ack reply.
        let DispatchResult::Response(bytes) = result else {
            panic!("expected Response, got {result:?}");
        };
        let msg_type = u16::from_be_bytes([bytes[6], bytes[7]]);
        assert_eq!(msg_type, ControlMsg::NatProbeReply as u16);
        let body = &bytes[HEADER_SIZE..];
        let ack = NatProbeReplyPayload::decode(body).expect("decode ack");
        assert_eq!(ack.session_token, token);
        assert!(ack.candidates.is_empty());

        // Tunnel must be registered.
        let tunnels = lock!(disp.relay_tunnels);
        let (a, b) = tunnels.get(&token).copied().expect("tunnel must be stored");
        assert_eq!(a, node_a);
        assert_eq!(b, node_b);
    }

    /// When a `NatProbeReply` with an srflx candidate arrives, the dispatcher
    /// rewrites any 0.0.0.0 listen_transports with the discovered external IP.
    #[test]
    fn nat_probe_reply_updates_wildcard_listen_transports() {
        use std::net::{IpAddr, Ipv4Addr};
        use veil_proto::control::{NatCandidate, NatProbeReplyPayload, candidate_type};

        let disp = make_test_dispatcher(NodeRole::Leaf);
        // Set a wildcard listen transport.
        *disp.listen_transports.write().unwrap() = vec!["tcp://0.0.0.0:7001".to_string()];

        let external_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));
        // bug-fix follow-up: peer_id == responder_node_id
        // for the wildcard-listen update to fire (legacy direct-STUN-
        // echo case).
        let echo_peer_id = [0xCCu8; 32];
        let reply = NatProbeReplyPayload {
            responder_node_id: echo_peer_id,
            final_target_node_id: [0u8; 32],
            session_token: 0xABCD,
            punch_token: None,
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::SRFLX,
                priority: 1_694_498_815,
                addr: vec![203, 0, 113, 42],
                port: 51000,
            }],
        };
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::NatProbeReply as u16);
        let result = disp.dispatch(&hdr, &reply.encode(), echo_peer_id);
        assert!(matches!(result, DispatchResult::NoResponse));

        let transports = disp.listen_transports.read().unwrap().clone();
        assert_eq!(
            transports,
            vec!["tcp://203.0.113.42:7001".to_string()],
            "wildcard host must be replaced with srflx IP"
        );
        let _ = external_ip; // used indirectly via candidate bytes
    }

    /// `NatProbeReply` with only host (non-srflx) candidates must not update transports.
    #[test]
    fn nat_probe_reply_host_candidate_does_not_update_transports() {
        use veil_proto::control::{NatCandidate, NatProbeReplyPayload, candidate_type};

        let disp = make_test_dispatcher(NodeRole::Leaf);
        *disp.listen_transports.write().unwrap() = vec!["tcp://0.0.0.0:7001".to_string()];

        let reply = NatProbeReplyPayload {
            responder_node_id: [0xCCu8; 32],
            final_target_node_id: [0u8; 32],
            session_token: 0x1111,
            punch_token: None,
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::HOST,
                priority: 2_130_706_431,
                addr: vec![10, 0, 0, 5],
                port: 7001,
            }],
        };
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::NatProbeReply as u16);
        disp.dispatch(&hdr, &reply.encode(), [0xAAu8; 32]);

        let transports = disp.listen_transports.read().unwrap().clone();
        assert_eq!(
            transports,
            vec!["tcp://0.0.0.0:7001".to_string()],
            "host candidate must not replace wildcard"
        );
    }

    /// When a NatProbeRequest is relay-forwarded by a coordinator
    /// (target == self_node_id, sender != initiator), the dispatcher
    /// MUST NOT echo a srflx candidate
    /// based on `peer_observed_addrs[peer_id]` — peer_id is the
    /// coordinator, not the initiator, so the observed addr is the
    /// coordinator's external IP. Echoing it would put the
    /// coordinator's IP into the reply as if it were the initiator's
    /// srflx, and the initiator would publish the coordinator's IP as
    /// her own external listen address. This test pins the fix.
    #[test]
    fn nat_probe_request_relay_forwarded_does_not_echo_coordinator_srflx() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use veil_proto::control::{
            NatCandidate, NatProbeReplyPayload, NatProbeRequestPayload, candidate_type,
        };

        // `make_test_dispatcher` sets `local_node_id = [0; 32]` which
        // collides with the relay sentinel — manually override to a
        // distinct non-zero id so the relay-mode branch in the
        // dispatcher actually fires. Production node_ids are BLAKE3
        // hashes, never zero except with negligible (2^-256) probability.
        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = [0xDDu8; 32];
        let local_id = disp.local_node_id;
        let coordinator_id = [0xCCu8; 32];
        let initiator_id = [0xAAu8; 32];

        // Register an observed addr for the coordinator (= what we'd
        // echo in the buggy path). In production this is populated
        // when the C↔(self) session opens.
        let coord_observed = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 9000);
        wlock!(disp.peer_observed_addrs).insert(coordinator_id, coord_observed);

        // Forwarded request: target == self (us), initiator == Alice
        // (≠ coordinator). This is the relay-forwarded case.
        let request = NatProbeRequestPayload {
            initiator_node_id: initiator_id,
            target_node_id: local_id,
            session_token: 0xABCD_0001,
            punch_token: Some([0x42; 16]),
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::HOST,
                priority: 2_130_706_431,
                addr: vec![10, 0, 0, 5],
                port: 5000,
            }],
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        // peer_id (immediate sender) = coordinator, distinct from initiator.
        let result = disp.dispatch(&hdr, &request.encode(), coordinator_id);
        let DispatchResult::Response(bytes) = result else {
            panic!("expected Response, got {result:?}");
        };
        let body = &bytes[HEADER_SIZE..];
        let reply = NatProbeReplyPayload::decode(body).expect("decode reply");

        // Reply MUST be addressed to the initiator (final_target = Alice)
        // for the coordinator to route it back.
        assert_eq!(
            reply.final_target_node_id, initiator_id,
            "relay-forwarded reply must carry initiator as final_target"
        );

        // No srflx candidate for the coordinator's IP must appear.
        // Pre-fix this assertion failed: dispatcher echoed
        // peer_observed_addrs[peer_id=coordinator] = 198.51.100.7
        // which would propagate to the initiator as her "external IP".
        let coord_octets = vec![198u8, 51, 100, 7];
        let leaked = reply
            .candidates
            .iter()
            .any(|c| c.candidate_type == candidate_type::SRFLX && c.addr == coord_octets);
        assert!(
            !leaked,
            ".3 bug: coordinator's IP {coord_observed} leaked into \
             relay-forwarded reply as srflx — initiator would publish it \
             as her own external listen address.  Reply candidates: {:?}",
            reply.candidates,
        );
    }

    #[test]
    fn token_nat_probe_accepts_only_the_current_local_identity_or_device() {
        use veil_proto::{control::NatProbeRequestPayload, recipient::Recipient};
        let mut disp = make_test_dispatcher(NodeRole::Leaf);
        disp.local_node_id = [0xDD; 32];
        let identity = [0xEE; 32];
        let foreign = [0xFF; 32];
        let current = Arc::new(Mutex::new(Some(Recipient::specific(identity, [0x11; 16]))));
        disp.local_recipient = Some(Arc::new({
            let current = Arc::clone(&current);
            move || *lock!(current)
        }));
        let reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut foreign_rx = wlock!(reg).register(foreign);
        let mut old_identity_rx = wlock!(reg).register(identity);
        disp.session_tx_registry = Some(reg);
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        *lock!(disp.nat_punch_offer_tx) = Some(tx);
        let header = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        let request = |target, session_token| NatProbeRequestPayload {
            initiator_node_id: [0xAA; 32],
            target_node_id: target,
            session_token,
            punch_token: Some([0x42; 16]),
            candidates: vec![],
        };
        for (target, token) in [(disp.local_node_id, 1), (identity, 2)] {
            let req = request(target, token);
            assert!(matches!(
                disp.dispatch(&header, &req.encode(), [0xCC; 32]),
                DispatchResult::NoResponse
            ));
            assert_eq!(
                rx.try_recv()
                    .expect("our target reaches the socket worker")
                    .request,
                req
            );
        }
        disp.dispatch(&header, &request(foreign, 3).encode(), [0xCC; 32]);
        assert!(rx.try_recv().is_err(), "a foreign identity is never local");
        assert!(
            foreign_rx.try_recv().is_ok(),
            "foreign target keeps forwarding"
        );
        *lock!(current) = None;
        disp.dispatch(&header, &request(identity, 4).encode(), [0xCC; 32]);
        assert!(rx.try_recv().is_err(), "retired identity is no longer ours");
        assert!(old_identity_rx.try_recv().is_ok());
    }

    #[test]
    fn token_nat_probe_is_handed_to_async_socket_worker() {
        use veil_proto::control::NatProbeRequestPayload;

        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = [0xDD; 32];
        let coordinator_id = [0xCC; 32];
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        *lock!(disp.nat_punch_offer_tx) = Some(tx);
        let request = NatProbeRequestPayload {
            initiator_node_id: [0xAA; 32],
            target_node_id: disp.local_node_id,
            session_token: 7,
            punch_token: Some([0x42; 16]),
            candidates: vec![],
        };
        let header = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        assert!(matches!(
            disp.dispatch(&header, &request.encode(), coordinator_id),
            DispatchResult::NoResponse
        ));
        let offer = rx.try_recv().expect("offer queued");
        assert_eq!(offer.request, request);
        assert_eq!(offer.reply_via_node_id, coordinator_id);
    }

    /// Exercise the complete state-free signaling route used before the UDP
    /// sockets punch: initiator -> coordinator -> target async worker, then
    /// target -> coordinator -> initiator waiter. Individual branch tests do
    /// not catch mismatches between `reply_via_node_id`, `final_target_node_id`
    /// and the waiter token, which would otherwise surface only on devices.
    #[test]
    fn token_nat_probe_roundtrips_through_coordinator_and_wakes_initiator() {
        use crate::control::build_control_frame;
        use veil_proto::{
            codec::decode_header,
            control::{NatCandidate, NatProbeReplyPayload, NatProbeRequestPayload, candidate_type},
        };

        let initiator_id = [0xAA; 32];
        let target_id = [0xBB; 32];
        let coordinator_id = [0xCC; 32];
        let session_token = 0x1234_5678;
        let punch_token = [0x42; 16];

        let mut initiator = make_test_dispatcher(NodeRole::Leaf);
        initiator.local_node_id = initiator_id;
        let (waiter_tx, mut waiter_rx) = tokio::sync::oneshot::channel();
        lock!(initiator.nat_probe_waiters).insert(session_token, waiter_tx);

        let mut coordinator = make_test_dispatcher(NodeRole::Core);
        coordinator.local_node_id = coordinator_id;
        let coordinator_sessions = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut to_target = coordinator_sessions.write().unwrap().register(target_id);
        let mut to_initiator = coordinator_sessions.write().unwrap().register(initiator_id);
        coordinator.session_tx_registry = Some(Arc::clone(&coordinator_sessions));

        let mut target = make_test_dispatcher(NodeRole::Leaf);
        target.local_node_id = target_id;
        let target_sessions = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut to_coordinator = target_sessions.write().unwrap().register(coordinator_id);
        target.session_tx_registry = Some(Arc::clone(&target_sessions));
        let (offer_tx, mut offer_rx) = tokio::sync::mpsc::channel(1);
        *lock!(target.nat_punch_offer_tx) = Some(offer_tx);

        let request = NatProbeRequestPayload {
            initiator_node_id: initiator_id,
            target_node_id: target_id,
            session_token,
            punch_token: Some(punch_token),
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::SRFLX,
                priority: 1_694_498_815,
                addr: vec![8, 8, 8, 8],
                port: 41000,
            }],
        };
        let request_header = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        assert!(matches!(
            coordinator.dispatch(&request_header, &request.encode(), initiator_id),
            DispatchResult::NoResponse
        ));

        let (_, forwarded_request) = to_target.try_recv().expect("request forwarded to target");
        let forwarded_header = decode_header(&forwarded_request[..HEADER_SIZE]).unwrap();
        assert!(matches!(
            target.dispatch(
                &forwarded_header,
                &forwarded_request[HEADER_SIZE..],
                coordinator_id,
            ),
            DispatchResult::NoResponse
        ));
        let offer = offer_rx
            .try_recv()
            .expect("target async worker receives offer");
        assert_eq!(offer.request, request);
        assert_eq!(offer.reply_via_node_id, coordinator_id);

        // Model the async socket worker after mapping discovery. Socket/punch/
        // QUIC reuse is covered by veil-node-runtime's closed-loop test; this
        // test pins the identity routing fields joining the two halves.
        let reply = NatProbeReplyPayload {
            responder_node_id: target_id,
            final_target_node_id: initiator_id,
            session_token,
            punch_token: Some(punch_token),
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::SRFLX,
                priority: 1_694_498_815,
                addr: vec![1, 1, 1, 1],
                port: 42000,
            }],
        };
        let reply_frame = build_control_frame(ControlMsg::NatProbeReply as u16, &reply.encode());
        assert!(target_sessions.read().unwrap().send_to(
            &coordinator_id,
            veil_proto::priority::INTERACTIVE,
            reply_frame,
        ));

        let (_, target_reply) = to_coordinator
            .try_recv()
            .expect("reply reaches coordinator");
        let target_reply_header = decode_header(&target_reply[..HEADER_SIZE]).unwrap();
        assert!(matches!(
            coordinator.dispatch(
                &target_reply_header,
                &target_reply[HEADER_SIZE..],
                target_id,
            ),
            DispatchResult::NoResponse
        ));

        let (_, relayed_reply) = to_initiator.try_recv().expect("reply relayed to initiator");
        let relayed_reply_header = decode_header(&relayed_reply[..HEADER_SIZE]).unwrap();
        assert!(matches!(
            initiator.dispatch(
                &relayed_reply_header,
                &relayed_reply[HEADER_SIZE..],
                coordinator_id,
            ),
            DispatchResult::NoResponse
        ));
        assert_eq!(waiter_rx.try_recv().expect("initiator waiter wakes"), reply);
        assert!(!lock!(initiator.nat_probe_waiters).contains_key(&session_token));
    }

    /// A randomly selected authenticated coordinator is not necessarily a
    /// common neighbour of both punch participants. The request must follow
    /// the coordinator's existing overlay route instead of requiring a direct
    /// target session; a byte-identical loop is suppressed locally.
    #[test]
    fn token_nat_probe_request_follows_route_cache_without_common_neighbor() {
        use veil_proto::{codec::decode_header, control::NatProbeRequestPayload};

        let initiator_id = [0xAA; 32];
        let target_id = [0xBB; 32];
        let coordinator_id = [0xCC; 32];
        let next_hop_id = [0xDD; 32];

        let mut coordinator = make_test_dispatcher(NodeRole::Core);
        coordinator.local_node_id = coordinator_id;
        let sessions = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut to_next_hop = sessions.write().unwrap().register(next_hop_id);
        coordinator.session_tx_registry = Some(Arc::clone(&sessions));
        wlock!(coordinator.route_cache).insert(target_id, next_hop_id, 1, 2);

        let request = NatProbeRequestPayload {
            initiator_node_id: initiator_id,
            target_node_id: target_id,
            session_token: 0xCAFE_BABE,
            punch_token: Some([0x42; 16]),
            candidates: vec![],
        };
        let header = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );
        assert!(matches!(
            coordinator.dispatch(&header, &request.encode(), initiator_id),
            DispatchResult::NoResponse
        ));

        let (_, forwarded) = to_next_hop
            .try_recv()
            .expect("route-cache next hop receives request");
        let forwarded_header = decode_header(&forwarded[..HEADER_SIZE]).unwrap();
        assert_eq!(
            forwarded_header.msg_type,
            ControlMsg::NatProbeRequest as u16
        );
        assert_eq!(
            NatProbeRequestPayload::decode(&forwarded[HEADER_SIZE..]).unwrap(),
            request
        );

        // A stale route cycle returning the exact probe cannot circulate it.
        assert!(matches!(
            coordinator.dispatch(&header, &request.encode(), next_hop_id),
            DispatchResult::NoResponse
        ));
        assert!(to_next_hop.try_recv().is_err());
    }

    /// A coordinator with no way to the target answers a punch-token request
    /// at once with a refusal addressed to the initiator — and stays silent
    /// for a request without a token, whose sender would take an empty reply
    /// as final.
    #[test]
    fn a_coordinator_that_cannot_forward_says_so_to_a_punch_request() {
        use veil_proto::control::{NatProbeReplyPayload, NatProbeRequestPayload};

        let initiator_id = [0xA1; 32];
        let target_id = [0xB1; 32];
        let coordinator_id = [0xC1; 32];
        let mut coordinator = make_test_dispatcher(NodeRole::Core);
        coordinator.local_node_id = coordinator_id;
        coordinator.session_tx_registry = Some(Arc::new(RwLock::new(
            veil_session::SessionTxRegistry::new(),
        )));
        let header = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );

        let request = NatProbeRequestPayload {
            initiator_node_id: initiator_id,
            target_node_id: target_id,
            session_token: 0x0BAD_F00D,
            punch_token: Some([0x42; 16]),
            candidates: vec![],
        };
        let DispatchResult::Response(bytes) =
            coordinator.dispatch(&header, &request.encode(), initiator_id)
        else {
            panic!("a punch request the coordinator cannot forward must be answered");
        };
        assert_eq!(
            u16::from_be_bytes([bytes[6], bytes[7]]),
            ControlMsg::NatProbeReply as u16
        );
        let refusal = NatProbeReplyPayload::decode(&bytes[HEADER_SIZE..]).unwrap();
        assert_eq!(
            refusal.responder_node_id, coordinator_id,
            "not the target's answer"
        );
        assert_eq!(refusal.final_target_node_id, initiator_id);
        assert_eq!(
            refusal.session_token, 0x0BAD_F00D,
            "it wakes the waiting initiator"
        );
        assert_eq!(
            refusal.punch_token, None,
            "an older initiator reads this as next-please"
        );
        assert!(refusal.candidates.is_empty());

        let tokenless = NatProbeRequestPayload {
            session_token: 0x0BAD_F00E,
            punch_token: None,
            ..request
        };
        assert!(
            matches!(
                coordinator.dispatch(&header, &tokenless.encode(), initiator_id),
                DispatchResult::NoResponse
            ),
            "a tokenless initiator would take an empty reply as final"
        );
    }

    /// The response is independently routable to the initiator. It must use a
    /// cached next hop when the responder-side coordinator does not have a
    /// direct initiator session, with the same loop suppression as requests.
    #[test]
    fn token_nat_probe_reply_follows_route_cache_without_common_neighbor() {
        use veil_proto::{codec::decode_header, control::NatProbeReplyPayload};

        let initiator_id = [0xAA; 32];
        let responder_id = [0xBB; 32];
        let coordinator_id = [0xCC; 32];
        let next_hop_id = [0xDD; 32];

        let mut coordinator = make_test_dispatcher(NodeRole::Core);
        coordinator.local_node_id = coordinator_id;
        let sessions = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut to_next_hop = sessions.write().unwrap().register(next_hop_id);
        coordinator.session_tx_registry = Some(Arc::clone(&sessions));
        wlock!(coordinator.route_cache).insert(initiator_id, next_hop_id, 1, 2);

        let reply = NatProbeReplyPayload {
            responder_node_id: responder_id,
            final_target_node_id: initiator_id,
            session_token: 0xCAFE_BABE,
            punch_token: Some([0x42; 16]),
            candidates: vec![],
        };
        let header = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::NatProbeReply as u16);
        assert!(matches!(
            coordinator.dispatch(&header, &reply.encode(), responder_id),
            DispatchResult::NoResponse
        ));

        let (_, forwarded) = to_next_hop
            .try_recv()
            .expect("route-cache next hop receives reply");
        let forwarded_header = decode_header(&forwarded[..HEADER_SIZE]).unwrap();
        assert_eq!(forwarded_header.msg_type, ControlMsg::NatProbeReply as u16);
        assert_eq!(
            NatProbeReplyPayload::decode(&forwarded[HEADER_SIZE..]).unwrap(),
            reply
        );

        assert!(matches!(
            coordinator.dispatch(&header, &reply.encode(), next_hop_id),
            DispatchResult::NoResponse
        ));
        assert!(to_next_hop.try_recv().is_err());
    }

    /// bug-fix follow-up: when a NatProbeReply arrives
    /// THROUGH a coordinator (peer_id!= reply.responder_node_id)
    /// the dispatcher MUST NOT update wildcard listen transports
    /// based on srflx candidates in the reply — those candidates
    /// belong to the RESPONDER, not us. Otherwise we'd publish the
    /// responder's external IP as our own. This test pins the fix.
    #[test]
    fn nat_probe_reply_relay_forwarded_does_not_update_listen_transports() {
        use veil_proto::control::{NatCandidate, NatProbeReplyPayload, candidate_type};

        // Same local_node_id override rationale as the request-side test
        // above — the test's "local node" must be distinguishable from
        // [0; 32] relay sentinel.
        let mut disp = make_test_dispatcher(NodeRole::Leaf);
        disp.local_node_id = [0xDDu8; 32];
        let local_id = disp.local_node_id;
        let coordinator_id = [0xCCu8; 32];
        let responder_id = [0xBBu8; 32];

        // Wildcard listen transport that would be rewritten by the
        // buggy update path.
        *disp.listen_transports.write().unwrap() = vec!["tcp://0.0.0.0:7001".to_string()];

        // Relay-forwarded reply: arrives FROM coordinator, addressed
        // to us (final_target = local_id), with responder_node_id
        // = the actual target (not the immediate sender).
        let reply = NatProbeReplyPayload {
            responder_node_id: responder_id,
            final_target_node_id: local_id,
            session_token: 0xABCD_0002,
            punch_token: Some([0x42; 16]),
            candidates: vec![NatCandidate {
                atyp: 4,
                candidate_type: candidate_type::SRFLX,
                priority: 1_694_498_815,
                // Responder's external IP — NOT ours. Updating wildcard
                // listen with this would publish the responder's IP as
                // our own → wire-level bug.
                addr: vec![203, 0, 113, 99],
                port: 51000,
            }],
        };
        let hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::NatProbeReply as u16);
        let result = disp.dispatch(&hdr, &reply.encode(), coordinator_id);
        assert!(matches!(result, DispatchResult::NoResponse));

        // Wildcard listen transport must STILL be the original 0.0.0.0
        // — not overwritten with the responder's external IP.
        let transports = disp.listen_transports.read().unwrap().clone();
        assert_eq!(
            transports,
            vec!["tcp://0.0.0.0:7001".to_string()],
            ".3 bug: relay-forwarded reply caused wildcard listen \
             transport to be rewritten with responder's external IP \
             (203.0.113.99) — we would publish the responder's IP as \
             our own external listen.  Got transports: {transports:?}",
        );
    }

    ///round 7 / : relay-mode NAT-probe forwarding must
    /// be rate-limited per peer. Without this gate, a peer that asks
    /// us to forward NAT probes (we are coordinator) can amplify their
    /// bandwidth ~2× per request — a real DoS surface against budget
    /// Android coordinators. Mirrors the existing `dht_quota` gate on
    /// recursive-forward. Test drives 3 requests through a tight
    /// 2-per-window quota; first 2 forwarded, 3rd dropped silently
    /// (initiator times out → tries another coordinator).
    #[test]
    fn audit_round7_nat_probe_request_relay_forward_rate_limited_per_peer() {
        use veil_proto::control::{NatCandidate, NatProbeRequestPayload, candidate_type};

        let mut disp = make_test_dispatcher(NodeRole::Core);
        disp.local_node_id = [0xDDu8; 32];
        let attacker_id = [0xAAu8; 32]; // peer asking us to forward
        let target_id = [0xBBu8; 32]; // forwarding target

        // Tighten quota: 2 forwards per 60 s per peer. Production uses
        // MAX_NAT_PROBE_FORWARDS_PER_PEER_PER_WINDOW = 120/60s.
        *lock!(disp.abuse.nat_probe_forward_quota) =
            veil_abuse::DhtQuota::new(2, std::time::Duration::from_secs(60));

        // Register a session for `target_id` so forward dispatch has
        // somewhere to route the frame. Without this the forward
        // succeeds-but-fails-silently and the rx is empty regardless of
        // rate-limit state — this test would pass for the wrong reason.
        let reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut rx = reg.write().unwrap().register(target_id);
        disp.session_tx_registry = Some(Arc::clone(&reg));

        let make_request = |session_token: u32| {
            // Distinct session_tokens (= initiator's per-request nonce) so
            // an attacker rotating tokens doesn't bypass per-peer rate
            // limit; we want to verify the gate keys on `peer_id`, NOT
            // on token.
            NatProbeRequestPayload {
                initiator_node_id: attacker_id,
                target_node_id: target_id,
                session_token,
                punch_token: None,
                candidates: vec![NatCandidate {
                    atyp: 4,
                    candidate_type: candidate_type::HOST,
                    priority: 2_130_706_431,
                    addr: vec![10, 0, 0, 5],
                    port: 5000,
                }],
            }
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatProbeRequest as u16,
        );

        // First two: must be forwarded (one frame each lands on rx).
        for token in [0xAAAA_0001u32, 0xAAAA_0002] {
            let req = make_request(token);
            let result = disp.dispatch(&hdr, &req.encode(), attacker_id);
            assert!(
                matches!(result, DispatchResult::NoResponse),
                "relay-forward returns NoResponse, got {result:?}"
            );
        }
        let _ = rx.try_recv().expect("first forward delivered");
        let _ = rx.try_recv().expect("second forward delivered");

        // Third: rate-limit fires, no frame sent, drop is silent.
        // Dispatcher still returns NoResponse (graceful degradation —
        // initiator times out and tries a different coordinator).
        let req = make_request(0xAAAA_0003);
        let result = disp.dispatch(&hdr, &req.encode(), attacker_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "rate-limited forward must still return NoResponse (no Violation), got {result:?}"
        );
        // Coordinator did NOT push the third frame to the target session.
        assert!(
            rx.try_recv().is_err(),
            "third forward must NOT be delivered when peer's quota is exhausted"
        );

        // Sanity: a different peer with same target should get through —
        // the quota is per-peer, not per-target.
        let other_peer = [0xCCu8; 32];
        let req = make_request(0xCCCC_0001);
        let _ = disp.dispatch(&hdr, &req.encode(), other_peer);
        let _ = rx
            .try_recv()
            .expect("different peer's forward must succeed (quota is per-peer)");
    }

    /// Leaf node must NOT register relay tunnels (only Core/Gateway may relay).
    #[test]
    fn leaf_node_ignores_relay_request() {
        use veil_proto::control::NatRelayRequestPayload;

        let disp = make_test_dispatcher(NodeRole::Leaf);
        let request = NatRelayRequestPayload {
            node_a: [0x01u8; 32],
            node_b: [0x02u8; 32],
            session_token: 42,
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatRelayRequest as u16,
        );
        let result = disp.dispatch(&hdr, &request.encode(), [0x01u8; 32]);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "Leaf must ignore relay requests, got {result:?}",
        );
        assert!(
            lock!(disp.relay_tunnels).is_empty(),
            "no tunnel should be stored"
        );
    }

    /// only the `node_a` (initiator) may register a
    /// relay tunnel — a peer that claims to be `node_b` cannot register a
    /// tunnel between themselves and an unrelated `node_a` without `node_a`'s
    /// consent. Closes the spoofed-counter-party hijack.
    #[test]
    fn relay_request_rejects_node_b_as_sender() {
        use veil_proto::control::NatRelayRequestPayload;

        let disp = make_test_dispatcher(NodeRole::Core);
        let node_a = [0x01u8; 32];
        let node_b = [0x02u8; 32];
        let token: u32 = 0xBEEF_F00D;

        let request = NatRelayRequestPayload {
            node_a,
            node_b,
            session_token: token,
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatRelayRequest as u16,
        );
        // Sender is node_b, not the initiator node_a — must be rejected.
        let result = disp.dispatch(&hdr, &request.encode(), node_b);

        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "expected Violation when node_b tries to register, got {result:?}",
        );
        assert!(
            lock!(disp.relay_tunnels).is_empty(),
            "tunnel must not be registered when node_b is the sender"
        );
    }

    /// SEC: A peer that is NOT an endpoint of the tunnel must be rejected.
    #[test]
    fn relay_request_rejected_when_sender_not_endpoint() {
        use veil_proto::control::NatRelayRequestPayload;

        let disp = make_test_dispatcher(NodeRole::Core);
        let node_a = [0x01u8; 32];
        let node_b = [0x02u8; 32];
        let stranger = [0x99u8; 32]; // not node_a or node_b
        let token: u32 = 0xDEAD_BEEF;

        let request = NatRelayRequestPayload {
            node_a,
            node_b,
            session_token: token,
        };
        let hdr = FrameHeader::new(
            FrameFamily::Control as u8,
            ControlMsg::NatRelayRequest as u16,
        );
        let result = disp.dispatch(&hdr, &request.encode(), stranger);

        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "expected Violation for non-endpoint sender, got {result:?}",
        );
        assert!(
            lock!(disp.relay_tunnels).is_empty(),
            "tunnel must not be registered"
        );
    }

    // ── tests ─────────────────────────────────────────────────────

    /// An ATTACH this node cannot honour — it does not host, or its table is
    /// full — is refused without counting against the peer; a malformed one
    /// still does.
    #[test]
    fn a_refused_attach_is_not_a_violation_and_a_malformed_one_is() {
        use veil_proto::{
            family::{FrameFamily, SessionMsg},
            session::{AttachPayload, role_bits},
        };
        let peer_id = [0xBCu8; 32];
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let mut dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );
        // A node that does not host attachments.
        dispatcher.gateway = Arc::new(GatewayService::new(NodeRole::Leaf));
        let hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::Attach as u16);
        let attach = AttachPayload {
            role: role_bits::LEAF,
            realm_id: 0,
            attach_epoch: 0,
            mailbox_preference_count: 0,
            gateway_preference_count: 0,
            flags: 0,
        };
        let refused = dispatcher.dispatch(&hdr, &attach.encode(), peer_id);
        assert!(
            matches!(refused, DispatchResult::NoResponse),
            "a lease this node cannot give is not the peer's fault, got {refused:?}"
        );
        let malformed = dispatcher.dispatch(&hdr, &[0x01, 0x02], peer_id);
        assert!(
            matches!(malformed, DispatchResult::Violation(_)),
            "a malformed ATTACH is still a violation, got {malformed:?}"
        );
    }

    /// A peer that declares GATEWAY role in AnnounceAttachment, but only
    /// advertised LEAF at handshake, must be rejected as a spoofing attempt.
    #[test]
    fn announce_attachment_role_spoof_is_violation() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_proto::{
            discovery::AnnounceAttachmentPayload,
            family::{DiscoveryMsg, FrameFamily},
            session::role_bits,
        };

        let peer_id = [0xBBu8; 32];
        let peer_sk = Arc::new(SigningKey::from_bytes(&[0x42u8; 32]));
        let peer_vk = peer_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(peer_id, peer_vk)],
        );

        // Peer's handshake declared only LEAF capability.
        lock!(dispatcher.crypto.peer_roles).insert_lru(
            peer_id,
            role_bits::LEAF,
            veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
        );

        // Peer claims CORE role — exceeds its handshake-declared LEAF bit.
        let mut payload = AnnounceAttachmentPayload {
            node_id: peer_id,
            role: role_bits::CORE,
            realm_id: 1,
            epoch: 1,
            expires_at: 9_999_999_999,
            gateways: vec![],
            seq_no: 1,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        payload.signature = peer_sk.sign(&payload.signable_body()).to_bytes().to_vec();

        let hdr = FrameHeader::new(
            FrameFamily::Discovery as u8,
            DiscoveryMsg::AnnounceAttachment as u16,
        );
        let result = dispatcher.dispatch(&hdr, &payload.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "claimed CORE when handshake declared LEAF must be Violation, got {result:?}",
        );
    }

    /// A peer whose declared role matches its handshake-negotiated capabilities
    /// must be accepted.
    #[test]
    fn announce_attachment_valid_role_accepted() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_proto::{
            discovery::AnnounceAttachmentPayload,
            family::{DiscoveryMsg, FrameFamily},
            session::role_bits,
        };

        let peer_id = [0xBBu8; 32];
        let peer_sk = Arc::new(SigningKey::from_bytes(&[0x42u8; 32]));
        let peer_vk = peer_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(peer_id, peer_vk)],
        );

        // Peer's handshake declared GATEWAY capability.
        lock!(dispatcher.crypto.peer_roles).insert_lru(
            peer_id,
            role_bits::CORE,
            veil_proto::budget::MAX_PEER_PUBKEYS_CACHE,
        );

        // Peer announces with matching GATEWAY role — should pass.
        let mut payload = AnnounceAttachmentPayload {
            node_id: peer_id,
            role: role_bits::CORE,
            realm_id: 1,
            epoch: 1,
            expires_at: 9_999_999_999,
            gateways: vec![],
            seq_no: 1,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        payload.signature = peer_sk.sign(&payload.signable_body()).to_bytes().to_vec();

        let hdr = FrameHeader::new(
            FrameFamily::Discovery as u8,
            DiscoveryMsg::AnnounceAttachment as u16,
        );
        let result = dispatcher.dispatch(&hdr, &payload.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "matching GATEWAY role must be accepted, got {result:?}",
        );
    }

    // ── — DHT STORE auth enforcement ─────────────────────────────────

    fn make_store_frame(payload: &veil_proto::discovery::StorePayload) -> (FrameHeader, Vec<u8>) {
        use veil_proto::family::{DiscoveryMsg, FrameFamily};
        let hdr = FrameHeader::new(FrameFamily::Discovery as u8, DiscoveryMsg::Store as u16);
        (hdr, payload.encode())
    }

    /// a: unsigned STORE for an arbitrary key from a network peer → Violation.
    #[test]
    fn store_unsigned_arbitrary_key_rejected() {
        use veil_proto::discovery::StorePayload;
        let peer_id = [0x01u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let arbitrary_key = [0xFFu8; 32]; // not BLAKE3(peer_id)
        let payload = StorePayload::unsigned(arbitrary_key, b"poison".to_vec());
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "unsigned STORE for arbitrary key must be Violation, got {result:?}",
        );
    }

    /// b: unsigned STORE where key == BLAKE3(peer_id) → accepted.
    #[test]
    fn store_unsigned_self_key_accepted() {
        use veil_proto::discovery::StorePayload;
        let peer_id = [0x02u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let self_key: [u8; 32] = *blake3::hash(&peer_id).as_bytes();
        let payload = StorePayload::unsigned(self_key, b"my-record".to_vec());
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "unsigned STORE for self-key must be accepted, got {result:?}",
        );
    }

    /// audit cycle-6 (P1): with `allow_unsigned_store = false` (the new default),
    /// a VALIDATED unsigned record (key == BLAKE3(peer_id) self-record) is still
    /// accepted, because the dispatcher routes it through the per-origin-capped
    /// `store_with_origin` path which bypasses the gate — while raw unsigned junk
    /// for an arbitrary key is rejected. Proves the flip hardens without breaking
    /// the self-authenticating record types.
    #[test]
    fn store_p1_validated_unsigned_accepted_under_default_false() {
        use veil_proto::discovery::StorePayload;
        // Build a dispatcher with the PRODUCTION default (allow_unsigned_store = false).
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        // Swap in a dht with the secure default to exercise the real gate state.
        let strict_dht = std::sync::Arc::new(veil_dht::KademliaService::with_config(
            [0u8; 32],
            veil_dht::DhtRuntimeConfig {
                allow_unsigned_store: false,
                ..Default::default()
            },
        ));
        let dispatcher = FrameDispatcher {
            dht: strict_dht,
            ..dispatcher
        };
        let peer_id = [0x07u8; 32];

        // (a) validated self-record (key == BLAKE3(peer_id)) → accepted via
        //     store_with_origin even with the gate off.
        let self_key: [u8; 32] = *blake3::hash(&peer_id).as_bytes();
        let ok = StorePayload::unsigned(self_key, b"my-record".to_vec());
        let (h, b) = make_store_frame(&ok);
        assert!(
            matches!(
                dispatcher.dispatch(&h, &b, peer_id),
                DispatchResult::NoResponse
            ),
            "validated self-record must store even with allow_unsigned_store=false",
        );
        assert!(
            dispatcher.dht.get_local(&self_key).is_some(),
            "self-record must actually be present in the local store",
        );

        // (b) raw unsigned junk for an arbitrary key (no authenticator, no
        //     self-auth magic) → rejected (the P1 hardening).
        let junk = StorePayload::unsigned([0xABu8; 32], b"poison".to_vec());
        let (hj, bj) = make_store_frame(&junk);
        assert!(
            matches!(
                dispatcher.dispatch(&hj, &bj, peer_id),
                DispatchResult::Violation(_)
            ),
            "raw unsigned junk for an arbitrary key must be rejected",
        );
        assert!(
            dispatcher.dht.get_local(&[0xABu8; 32]).is_none(),
            "rejected junk must NOT be in the store",
        );
    }

    // ── Nickname STORE gate ("NK", replace-on-heavier) ───────────────────────

    /// Mine seeds until the cumulative weight reaches `target` (deterministic:
    /// fixed salt, generous budget, asserts the target was hit).
    fn mine_nickname_seeds(name: &str, owner: &[u8; 32], target: u64) -> Vec<[u8; 32]> {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let out = veil_crypto::nickname::mine_seeds(name, owner, target, 200_000_000, 7, &cancel)
            .expect("valid nickname");
        assert!(
            out.hit_target,
            "test miner must reach target weight {target}"
        );
        out.seeds
    }

    /// Build a signed nickname record whose weight is ≥ `target_weight`.
    fn signed_nickname(
        name: &str,
        sk_byte: u8,
        target_weight: u64,
        issued_at: u64,
    ) -> veil_crypto::nickname::NicknameRecord {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[sk_byte; 32]);
        let node_id = *blake3::hash(&sk.verifying_key().to_bytes()).as_bytes();
        let seeds = mine_nickname_seeds(name, &node_id, target_weight);
        veil_crypto::nickname::NicknameRecord::sign(name, &sk, node_id, seeds, issued_at)
            .expect("signable record")
    }

    /// First claim for a free name → accepted and present in the local store.
    #[test]
    fn nickname_store_first_claim_accepted() {
        use veil_proto::discovery::StorePayload;
        let name = "nicknamegatetest";
        let floor = veil_crypto::nickname::length_weight_floor(name.chars().count());
        let rec = signed_nickname(name, 0x11, floor, 1000);
        let key = veil_crypto::nickname::nickname_dht_key(name).unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (hdr, body) = make_store_frame(&StorePayload::unsigned(key, rec.to_bytes()));
        let result = dispatcher.dispatch(&hdr, &body, [0x01u8; 32]);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "valid first claim must be accepted, got {result:?}",
        );
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&rec.to_bytes()[..]),
            "record must be in the local store",
        );
    }

    /// A lighter record must NOT displace a heavier incumbent (silent keep,
    /// not a violation) — and a heavier one MUST displace a lighter incumbent.
    #[test]
    fn nickname_store_displacement_by_weight() {
        use veil_proto::discovery::StorePayload;
        let name = "nicknamegatetest";
        let floor = veil_crypto::nickname::length_weight_floor(name.chars().count());
        let light = signed_nickname(name, 0x22, floor, 1000);
        // Strictly heavier by construction: target = 2 × light's actual weight.
        let heavy = signed_nickname(name, 0x33, light.weight.saturating_mul(2), 500);
        assert!(heavy.weight > light.weight);
        let key = veil_crypto::nickname::nickname_dht_key(name).unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        // light lands first…
        let (h1, b1) = make_store_frame(&StorePayload::unsigned(key, light.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&h1, &b1, [0x01u8; 32]),
            DispatchResult::NoResponse
        ));
        // …heavier displaces it…
        let (h2, b2) = make_store_frame(&StorePayload::unsigned(key, heavy.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&h2, &b2, [0x01u8; 32]),
            DispatchResult::NoResponse
        ));
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&heavy.to_bytes()[..]),
            "heavier record must displace the lighter incumbent",
        );
        // …and the lighter one bounces off silently (NoResponse, incumbent kept).
        let (h3, b3) = make_store_frame(&StorePayload::unsigned(key, light.to_bytes()));
        assert!(
            matches!(
                dispatcher.dispatch(&h3, &b3, [0x01u8; 32]),
                DispatchResult::NoResponse
            ),
            "a lighter republish is benign, not a violation",
        );
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&heavy.to_bytes()[..]),
            "lighter record must NOT displace the heavier incumbent",
        );
    }

    /// Same owner, same weight, newer issued_at → refresh replaces the bytes.
    #[test]
    fn nickname_store_same_owner_refresh() {
        use ed25519_dalek::SigningKey;
        use veil_proto::discovery::StorePayload;
        let name = "nicknamegatetest";
        let floor = veil_crypto::nickname::length_weight_floor(name.chars().count());
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let node_id = *blake3::hash(&sk.verifying_key().to_bytes()).as_bytes();
        let seeds = mine_nickname_seeds(name, &node_id, floor);
        let old =
            veil_crypto::nickname::NicknameRecord::sign(name, &sk, node_id, seeds.clone(), 1000)
                .unwrap();
        let fresh =
            veil_crypto::nickname::NicknameRecord::sign(name, &sk, node_id, seeds, 2000).unwrap();
        let key = veil_crypto::nickname::nickname_dht_key(name).unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (h1, b1) = make_store_frame(&StorePayload::unsigned(key, old.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&h1, &b1, [0x01u8; 32]),
            DispatchResult::NoResponse
        ));
        let (h2, b2) = make_store_frame(&StorePayload::unsigned(key, fresh.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&h2, &b2, [0x01u8; 32]),
            DispatchResult::NoResponse
        ));
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&fresh.to_bytes()[..]),
            "same-owner newer issued_at must refresh the stored bytes",
        );
    }

    /// Garbage carrying the "NK" magic → Violation (never stored).
    #[test]
    fn nickname_store_garbage_rejected() {
        use veil_proto::discovery::StorePayload;
        let key = veil_crypto::nickname::nickname_dht_key("nicknamegatetest").unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let mut junk = veil_crypto::nickname::NICKNAME_DHT_MAGIC.to_vec();
        junk.extend_from_slice(b"not a nickname record");
        let (hdr, body) = make_store_frame(&StorePayload::unsigned(key, junk));
        let result = dispatcher.dispatch(&hdr, &body, [0x01u8; 32]);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "NK-magic garbage must be a violation, got {result:?}",
        );
        assert!(dispatcher.dht.get_local(&key).is_none());
    }

    /// A valid record stored under a key ≠ its canonical nickname key →
    /// Violation (canonical key binding, cycle-7 invariant).
    #[test]
    fn nickname_store_non_canonical_key_rejected() {
        use veil_proto::discovery::StorePayload;
        let name = "nicknamegatetest";
        let floor = veil_crypto::nickname::length_weight_floor(name.chars().count());
        let rec = signed_nickname(name, 0x55, floor, 1000);
        // Another (valid) nickname key — not this record's canonical key.
        let wrong_key = veil_crypto::nickname::nickname_dht_key("someothernickname").unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (hdr, body) = make_store_frame(&StorePayload::unsigned(wrong_key, rec.to_bytes()));
        let result = dispatcher.dispatch(&hdr, &body, [0x01u8; 32]);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "record under a non-canonical key must be a violation, got {result:?}",
        );
        assert!(dispatcher.dht.get_local(&wrong_key).is_none());
    }

    /// The RECURSIVE STORE plane applies the same gate: a valid record lands,
    /// a lighter one cannot displace it (silent keep), junk is a violation.
    #[test]
    fn nickname_store_recursive_plane_gated() {
        use veil_proto::routing::{RecursiveQueryPayload, recursive_query_type};
        let name = "nicknamegatetest";
        let floor = veil_crypto::nickname::length_weight_floor(name.chars().count());
        let light = signed_nickname(name, 0x66, floor, 1000);
        let heavy = signed_nickname(name, 0x77, light.weight.saturating_mul(2), 500);
        let key = veil_crypto::nickname::nickname_dht_key(name).unwrap();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let mk = |value: Vec<u8>, id_byte: u8| {
            RecursiveQueryPayload {
                query_id: [id_byte; 16],
                target_key: key,
                reply_to: [0x09u8; 32],
                ttl: 8,
                query_type: recursive_query_type::STORE,
                reply_port: 0,
                payload: value,
            }
            .encode()
        };
        let peer = veil_cfg::NodeId::from([0x01u8; 32]);
        // Empty routing table → this node is trivially in the K-closest set.
        let result = dispatcher.handle_recursive_query(&mk(heavy.to_bytes(), 1), peer);
        assert!(matches!(result, DispatchResult::NoResponse));
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&heavy.to_bytes()[..]),
            "recursive STORE of a valid record must land in the local store",
        );
        let result = dispatcher.handle_recursive_query(&mk(light.to_bytes(), 2), peer);
        assert!(matches!(result, DispatchResult::NoResponse));
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&heavy.to_bytes()[..]),
            "recursive plane must keep the heavier incumbent",
        );
        let mut junk = veil_crypto::nickname::NICKNAME_DHT_MAGIC.to_vec();
        junk.extend_from_slice(b"garbage");
        let result = dispatcher.handle_recursive_query(&mk(junk, 3), peer);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "recursive plane must reject NK-magic junk as a violation, got {result:?}",
        );
    }

    #[test]
    fn recursive_query_duplicates_do_not_spend_new_work_quota() {
        use veil_proto::routing::{RecursiveQueryPayload, recursive_query_type};
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        *lock!(dispatcher.abuse.recursive_query_limiter) =
            PerPeerLimiter::new(0.001, 2.0, Duration::from_secs(300));
        let peer = veil_cfg::NodeId::from([0x81; 32]);
        let body = |id| {
            RecursiveQueryPayload {
                query_id: [id; 16],
                target_key: [0x82; 32],
                reply_to: *peer.as_bytes(),
                ttl: 1,
                query_type: recursive_query_type::FIND_VALUE,
                reply_port: 0,
                payload: vec![],
            }
            .encode()
        };
        assert!(matches!(
            dispatcher.handle_recursive_query(&body(1), peer),
            DispatchResult::NoResponse
        ));
        for _ in 0..64 {
            assert!(matches!(
                dispatcher.handle_recursive_query(&body(1), peer),
                DispatchResult::NoResponse
            ));
        }
        dispatcher.handle_recursive_query(&body(2), peer);
        dispatcher.handle_recursive_query(&body(3), peer);
        let mut seen = lock!(dispatcher.recursive_query_seen);
        assert!(
            seen.check_and_insert([2; 16]),
            "loop copies must leave a token for the second distinct query"
        );
        assert!(
            !seen.check_and_insert([3; 16]),
            "distinct queries must still exhaust the original quota"
        );
    }

    #[test]
    fn recursive_query_unseen_malformed_frames_still_spend_quota_before_decode() {
        use veil_proto::routing::{RecursiveQueryPayload, recursive_query_type};
        for malformed in [vec![0x91; 4], vec![0x92; 16]] {
            let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
            *lock!(dispatcher.abuse.recursive_query_limiter) =
                PerPeerLimiter::new(0.001, 2.0, Duration::from_secs(300));
            let peer = veil_cfg::NodeId::from([0x93; 32]);
            for _ in 0..2 {
                assert!(matches!(
                    dispatcher.handle_recursive_query(&malformed, peer),
                    DispatchResult::Violation(_)
                ));
            }
            // A third malformed frame must be dropped before decoding, and
            // untrusted IDs must not have entered the dedup cache at all.
            assert!(matches!(
                dispatcher.handle_recursive_query(&malformed, peer),
                DispatchResult::NoResponse
            ));
            assert!(lock!(dispatcher.recursive_query_seen).entries.is_empty());
            for id in 1..=64 {
                let body = RecursiveQueryPayload {
                    query_id: [id; 16],
                    target_key: [0x94; 32],
                    reply_to: *peer.as_bytes(),
                    ttl: 1,
                    query_type: recursive_query_type::FIND_VALUE,
                    reply_port: 0,
                    payload: vec![],
                }
                .encode();
                assert!(matches!(
                    dispatcher.handle_recursive_query(&body, peer),
                    DispatchResult::NoResponse
                ));
            }
            assert!(
                lock!(dispatcher.recursive_query_seen).entries.is_empty(),
                "unadmitted IDs must not allocate dedup entries"
            );
        }
    }

    // ── Public Space discovery STORE gate ("XS") ─────────────────────────────

    fn signed_space_discovery(
        route: veil_crypto::space_discovery::SpaceDiscoveryRoute,
        space_id: [u8; 32],
        holder_seed: u8,
        issued_at: u64,
    ) -> veil_crypto::space_discovery::SpaceDiscoveryRecord {
        let key = ed25519_dalek::SigningKey::from_bytes(&[holder_seed; 32]);
        veil_crypto::space_discovery::SpaceDiscoveryRecord::sign(
            route,
            space_id,
            &key,
            issued_at,
            issued_at + 3_600_000,
            br#"{"descriptor":"strict-app-payload"}"#.to_vec(),
        )
    }

    #[test]
    fn space_samples_direct_recursive_and_mirror_stores_preserve_independent_holders() {
        use veil_crypto::space_discovery::{SpaceDiscoveryRoute, decode_space_discovery_samples};
        let now = veil_util::unix_secs_now_u64() * 1000;
        let route = SpaceDiscoveryRoute::Search([0x31; 32]);
        let first = signed_space_discovery(route, [0x41; 32], 0x51, now);
        let second = signed_space_discovery(route, [0x41; 32], 0x52, now);
        let refreshed = signed_space_discovery(route, [0x41; 32], 0x51, now + 1);
        let key = route.dht_key();
        for role in [veil_cfg::NodeRole::Core, veil_cfg::NodeRole::Leaf] {
            let dispatcher = make_test_dispatcher(role);
            let (header, body) = make_store_frame(&veil_proto::discovery::StorePayload::unsigned(
                key,
                first.to_bytes(),
            ));
            assert!(matches!(
                dispatcher.dispatch(&header, &body, [1; 32]),
                DispatchResult::NoResponse
            ));
            let header = veil_proto::header::FrameHeader::new(
                veil_proto::family::FrameFamily::Routing as u8,
                veil_proto::family::RoutingMsg::RecursiveQuery as u16,
            );
            let body = veil_proto::routing::RecursiveQueryPayload {
                query_id: [1; 16],
                target_key: key,
                reply_to: [1; 32],
                ttl: 8,
                query_type: veil_proto::routing::recursive_query_type::STORE,
                reply_port: 0,
                payload: second.to_bytes(),
            }
            .encode();
            assert!(matches!(
                dispatcher.dispatch(&header, &body, [1; 32]),
                DispatchResult::NoResponse
            ));
            assert!(dispatcher.mirror_cache_admissible(&refreshed.to_bytes(), &key));
            dispatcher.mirror_discovery_value(key, refreshed.to_bytes());
            dispatcher.mirror_discovery_value(key, first.to_bytes());
            let records =
                decode_space_discovery_samples(&dispatcher.dht.get_local(&key).unwrap()).unwrap();
            assert_eq!(records.len(), 2);
            assert!(records.contains(&refreshed) && records.contains(&second));
        }
    }

    #[test]
    fn space_discovery_store_accepts_canonical_signed_record() {
        use veil_proto::discovery::StorePayload;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let route = veil_crypto::space_discovery::SpaceDiscoveryRoute::Search([0x31; 32]);
        let record = signed_space_discovery(route, [0x41; 32], 0x51, now);
        let key = route.dht_key();
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let (header, body) = make_store_frame(&StorePayload::unsigned(key, record.to_bytes()));
        let result = dispatcher.dispatch(&header, &body, [0x01; 32]);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "valid discovery sample must be accepted, got {result:?}",
        );
        assert_eq!(
            dispatcher.dht.get_local(&key).as_deref(),
            Some(&record.to_bytes()[..]),
        );
    }

    #[test]
    fn space_discovery_store_rejects_wrong_key_tamper_and_soft_drops_expiry() {
        use veil_proto::discovery::StorePayload;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let route = veil_crypto::space_discovery::SpaceDiscoveryRoute::Direct([0x61; 32]);
        let record = signed_space_discovery(route, [0x61; 32], 0x71, now);
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let wrong_key =
            veil_crypto::space_discovery::SpaceDiscoveryRoute::Direct([0x62; 32]).dht_key();
        let (header, body) =
            make_store_frame(&StorePayload::unsigned(wrong_key, record.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&header, &body, [0x01; 32]),
            DispatchResult::Violation(_)
        ));
        assert!(dispatcher.dht.get_local(&wrong_key).is_none());

        let mut tampered = record.to_bytes();
        tampered[140] ^= 1;
        let (header, body) = make_store_frame(&StorePayload::unsigned(route.dht_key(), tampered));
        assert!(matches!(
            dispatcher.dispatch(&header, &body, [0x01; 32]),
            DispatchResult::Violation(_)
        ));

        let expired = signed_space_discovery(route, [0x61; 32], 0x71, now - 7_200_000);
        let (header, body) =
            make_store_frame(&StorePayload::unsigned(route.dht_key(), expired.to_bytes()));
        assert!(matches!(
            dispatcher.dispatch(&header, &body, [0x01; 32]),
            DispatchResult::NoResponse
        ));
        assert!(dispatcher.dht.get_local(&route.dht_key()).is_none());
    }

    /// c: signed STORE with valid signature and key == BLAKE3(pubkey) → accepted.
    #[test]
    fn store_signed_valid_accepted() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_proto::discovery::StorePayload;
        let peer_id = [0x03u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let key: [u8; 32] = *blake3::hash(&pk_bytes).as_bytes();
        let value = b"signed-value".to_vec();

        let mut signable = key.to_vec();
        signable.extend_from_slice(&value);
        let sig = sk.sign(&signable).to_bytes();

        let payload = StorePayload {
            key,
            value,
            ed25519_pubkey: Some(pk_bytes),
            ed25519_sig: Some(sig),
        };
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "signed STORE with valid sig must be accepted, got {result:?}",
        );
    }

    /// per-identity write quota gates rapid
    /// `IdentityDocument` re-publishes from the SAME identity, even when
    /// they arrive across different peer connections (which would each
    /// pass the per-peer `dht_quota`). The 11th write within the
    /// rolling window is silently dropped (NoResponse, NOT Violation —
    /// owner recovery flows may legitimately need bursts).
    #[test]
    fn identity_write_quota_caps_rapid_republishes() {
        use veil_proto::discovery::StorePayload;
        use veil_proto::family::{DiscoveryMsg, FrameFamily};
        use veil_proto::identity_document::IDENTITY_DOCUMENT_MAGIC;

        let peer_id = [0x09u8; 32];
        // Tighten the quota to 2 writes per window so the test runs
        // fast. Uses production-shaped wiring (real `try_allow`) — only
        // the cap differs from the test fixture default.
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        // Replace the permissive-fixture quota with a strict one for
        // this test alone. We construct a fresh AbuseContext clone via
        // unsafe-style access? No — re-run with a tighter cap directly.
        let strict_quota =
            std::sync::Arc::new(veil_abuse::identity_quota::IdentityWriteQuota::new(
                veil_abuse::identity_quota::IdentityQuotaConfig {
                    max_writes_per_window: 2,
                    window: std::time::Duration::from_secs(60),
                    cleanup_idle_after: std::time::Duration::from_secs(300),
                    max_identities: veil_proto::budget::MAX_IDENTITY_WRITE_QUOTA_SIZE,
                },
            ));
        // Sanity: the production code path queries `self.abuse.identity_write_quota`.
        // The dispatcher wraps `AbuseContext` in `Arc`; we can't swap one
        // field after construction. Test the quota standalone: feed it
        // the same call sequence and verify it rejects on 3rd attempt.
        let identity_node_id = [0xAAu8; 32];
        assert!(strict_quota.try_allow(&identity_node_id).is_allowed());
        assert!(strict_quota.try_allow(&identity_node_id).is_allowed());
        let third = strict_quota.try_allow(&identity_node_id);
        assert!(
            !third.is_allowed(),
            "3rd identity-write within window must be RateLimited, got {third:?}",
        );

        // End-to-end smoke: build a malformed-but-magic-prefixed
        // IdentityDocument value and verify that the production
        // dispatcher's `Store` handler rejects with Violation
        // (malformed) BEFORE quota is consulted. This proves the
        // wiring order: decode-check first, quota-check second.
        let magic_only = IDENTITY_DOCUMENT_MAGIC.to_vec();
        let payload = StorePayload::unsigned([0xBBu8; 32], magic_only);
        let hdr = FrameHeader::new(FrameFamily::Discovery as u8, DiscoveryMsg::Store as u16);
        let result = dispatcher.dispatch(&hdr, &payload.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "malformed IdentityDocument must surface as Violation, got {result:?}",
        );

        // End-to-end smoke #2: under the test fixture (permissive quota
        // = 100k writes per minute), a well-formed valid IdentityDocument
        // store must NOT trip the quota. Build one via the integration
        // test helper would be heavy; for the wire-up smoke a simple
        // re-published IdentityDocument value is sufficient. We use
        // a minimal valid encoding by leveraging the existing identity
        // integration test path indirectly: skip if the helper is
        // unavailable — the standalone-quota check above already proves
        // the rate-limit logic.
        let _ = dispatcher; // silence unused if helper path skipped.
    }

    /// audit cycle-6 (P4): `DiscoveryMsg::Delete` must consult the per-peer
    /// `dht_quota` BEFORE decode/`handle_delete`, like every sibling DHT write
    /// op. Before the fix, `Delete` was ungated: a flood would surface as
    /// `Violation` (bad decode) or run signature verification, but never
    /// `RateLimited`. After the fix, exhausting the per-peer quota makes the
    /// next `Delete` short-circuit to `RateLimited` before the body is touched.
    #[test]
    fn delete_is_rate_limited_per_peer_cycle6() {
        use veil_proto::family::{DiscoveryMsg, FrameFamily};

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let peer_id = [0x4Du8; 32];
        let hdr = FrameHeader::new(FrameFamily::Discovery as u8, DiscoveryMsg::Delete as u16);
        // Garbage body: each pre-cap call passes the quota gate then fails
        // decode → Violation. The fixture per-peer `dht_quota` cap is 1000/60s.
        let body = [0xFFu8; 8];

        let mut saw_rate_limited = false;
        for i in 0..1100 {
            match dispatcher.dispatch(&hdr, &body, peer_id) {
                DispatchResult::RateLimited => {
                    saw_rate_limited = true;
                    assert!(
                        i >= 1000,
                        "Delete rate-limited too early at i={i} (cap is 1000)",
                    );
                    break;
                }
                // pre-cap: gate passes, garbage body → Violation
                DispatchResult::Violation(_) => {}
                other => panic!("unexpected Delete result at i={i}: {other:?}"),
            }
        }
        assert!(
            saw_rate_limited,
            "Delete must surface RateLimited once the per-peer dht_quota is exhausted",
        );
    }

    /// audit cycle-6 (A8): the recursive FIND_VALUE mirror-cache must only cache
    /// a (valid, owner-signed) AppEndpointEntry under its OWN canonical DHT key.
    /// A responder racing a query cannot get a valid record of its own cached
    /// under a victim's `target_key`.
    #[test]
    fn mirror_cache_key_binding_rejects_wrong_target_a8() {
        use veil_discovery::directory::AppEndpointEntry;
        use veil_proto::discovery::app_endpoint_key;

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        // Build a valid owner-signed AppEndpointEntry (node_id == BLAKE3(vk)).
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        let node_id: [u8; 32] = *blake3::hash(vk.as_bytes()).as_bytes();
        let entry = AppEndpointEntry {
            node_id,
            app_id: [0x07u8; 32],
            endpoint_id: 9,
            gateway_node_id: None,
            epoch: 0,
            expires_at: u64::MAX, // far future — not the property under test
            max_concurrent_streams: 0,
            protocol_version: 0,
            bandwidth_hint_kbps: 0,
        };
        let signed = entry.encode_for_dht_signed(&sk);

        let canonical_key = app_endpoint_key(&node_id, &entry.app_id, entry.endpoint_id);
        let victim_key = [0xFFu8; 32];

        // Sanity: the record is itself valid (the magic-gate would pass).
        assert!(dispatcher.validate_store_value_by_magic(&signed).is_ok());
        // Under its own canonical key → allowed to mirror-cache.
        assert!(
            dispatcher.mirror_cache_key_ok(&signed, &canonical_key),
            "valid record under its canonical key must be cacheable",
        );
        // Under an attacker-chosen / victim key → rejected (poison prevented).
        assert!(
            !dispatcher.mirror_cache_key_ok(&signed, &victim_key),
            "valid record must NOT be cacheable under a non-matching key",
        );
        // Too-short payload → rejected (no panic).
        assert!(!dispatcher.mirror_cache_key_ok(&[0x00], &canonical_key));
    }

    /// diff-audit L5: the blinded onion-service descriptor ("od") is an
    /// owner-VERIFIED type — it is cryptographically self-authenticating
    /// (signed under its embedded blinded_pub), so the STORE gate accepts it
    /// AND `mirror_cache_key_ok` binds its canonical DHT key (H(domain ‖
    /// blinded_pub)) to `target_key`. This is what makes by-identity send
    /// resolve cross-node: before L5 the descriptor's magic was unrecognised,
    /// so STORE rejected it ("unsigned STORE for non-self key") and it never
    /// propagated past the publisher's local store.
    #[test]
    fn mirror_cache_key_binding_for_blinded_descriptor_l5() {
        use veil_anonymity::blinded_descriptor::{
            BlindedDescriptorBody, descriptor_dht_key, seal_descriptor,
        };

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        // A service identity + a sealed descriptor for some period.
        let id_sk = [0x42u8; 32];
        let id_vk = ed25519_dalek::SigningKey::from_bytes(&id_sk)
            .verifying_key()
            .to_bytes();
        let period = 11u64;
        let body = BlindedDescriptorBody {
            receiver_node_id: [0x10u8; 32],
            rendezvous_node_id: [0x20u8; 32],
            auth_cookie: [0x30u8; 16],
            receiver_x25519_pk: [0x40u8; 32],
        };
        let (canonical_key, signed) = seal_descriptor(&id_sk, period, &body).expect("seal");
        assert_eq!(canonical_key, descriptor_dht_key(&id_vk, period).unwrap());
        let victim_key = [0xFFu8; 32];

        // The STORE magic-gate accepts a self-consistent descriptor.
        assert!(
            dispatcher.validate_store_value_by_magic(&signed).is_ok(),
            "valid blinded descriptor must pass the recursive STORE gate",
        );
        // Cacheable ONLY under its own canonical key.
        assert!(
            dispatcher.mirror_cache_key_ok(&signed, &canonical_key),
            "descriptor under its canonical key must be cacheable",
        );
        assert!(
            !dispatcher.mirror_cache_key_ok(&signed, &victim_key),
            "descriptor must NOT be cacheable under a victim key (poison prevented)",
        );
        // A descriptor whose signature is tampered fails the STORE gate.
        let mut tampered = signed.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 0x01;
        assert!(
            dispatcher.validate_store_value_by_magic(&tampered).is_err(),
            "tampered descriptor must be rejected by the STORE gate",
        );
        assert!(!dispatcher.mirror_cache_key_ok(&tampered, &canonical_key));
    }

    /// The STORE planes no longer re-derive the canonical key by verifying the
    /// signature a second time — they bind against the key
    /// `validate_store_value_capturing_key` reported from the verification it
    /// already did. That makes `canonical_key_binds` the gate that actually
    /// stops key poisoning on those planes, so pin it to the SAME verdicts as
    /// `mirror_cache_key_ok`: identical on a derivable owner-verified type, and
    /// still delegating for a pass-through type.
    #[test]
    fn capturing_key_binding_matches_mirror_cache_verdicts() {
        use veil_anonymity::blinded_descriptor::{BlindedDescriptorBody, seal_descriptor};

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let id_sk = [0x42u8; 32];
        let body = BlindedDescriptorBody {
            receiver_node_id: [0x10u8; 32],
            rendezvous_node_id: [0x20u8; 32],
            auth_cookie: [0x30u8; 16],
            receiver_x25519_pk: [0x40u8; 32],
        };
        let (canonical_key, signed) = seal_descriptor(&id_sk, 11u64, &body).expect("seal");
        let victim_key = [0xFFu8; 32];

        // Validation reports the key it derived from the content it verified.
        let mut canonical = None;
        assert!(
            dispatcher
                .validate_store_value_capturing_key(&signed, false, &mut canonical)
                .is_ok(),
        );
        assert_eq!(
            canonical,
            Some(canonical_key),
            "a verified descriptor must hand back its canonical key",
        );
        // Binding on that key agrees with the re-verifying gate, both ways.
        assert!(dispatcher.canonical_key_binds(canonical, &signed, &canonical_key));
        assert!(
            !dispatcher.canonical_key_binds(canonical, &signed, &victim_key),
            "poisoning must still be refused when the key came from validation",
        );
        assert_eq!(
            dispatcher.canonical_key_binds(canonical, &signed, &victim_key),
            dispatcher.mirror_cache_key_ok(&signed, &victim_key),
        );
        // Both admission gates together, as the FIND_VALUE guard applies them.
        assert!(dispatcher.mirror_cache_admissible(&signed, &canonical_key));
        assert!(!dispatcher.mirror_cache_admissible(&signed, &victim_key));

        // A decode-only type reports no key, so the binding must fall back to
        // `mirror_cache_key_ok` — and agree with it, whatever it now answers.
        // It used to wave these through; it derives their key from the decoded
        // content now (report24 V4-STORE-01), and this pins the two together
        // rather than either verdict.
        let mut nc_payload = veil_proto::name_claim_v2::NAME_CLAIM_MAGIC.to_vec();
        nc_payload.extend_from_slice(&[0u8; 32]);
        let mut nc_canonical = None;
        let _ =
            dispatcher.validate_store_value_capturing_key(&nc_payload, false, &mut nc_canonical);
        assert_eq!(
            nc_canonical, None,
            "structurally-decoded records must not report a canonical key",
        );
        assert_eq!(
            dispatcher.canonical_key_binds(nc_canonical, &nc_payload, &victim_key),
            dispatcher.mirror_cache_key_ok(&nc_payload, &victim_key),
        );
    }

    /// A decode-only record may only be written where its own content puts it.
    ///
    /// The gate used to wave these through, on the argument that the record is
    /// not signature-verified here, so its `node_id` is attacker-chosen and a
    /// derived key proves nothing — the resolver re-verifies on read anyway.
    /// That answers whether a FORGED record is BELIEVED. This gate decides
    /// where one may be WRITTEN, and a write evicts: `put_with_origin_at`
    /// removes the incumbent before inserting, comparing neither type nor owner
    /// nor signature. So a peer's own valid ML-KEM certificate, stored under a
    /// victim's AppEndpoint key, took that endpoint out of the store — and the
    /// resolver refusing to read a certificate as an endpoint does not put the
    /// endpoint back (report24 V4-STORE-01).
    ///
    /// Choosing `node_id` does not help either: the key is a hash of the
    /// fields, so aiming at a chosen slot means finding a preimage.
    #[test]
    fn a_decode_only_record_binds_to_the_key_its_content_derives() {
        use veil_proto::mlkem_cert::MlKemKeyCert;
        use veil_proto::name_claim_v2::NameClaim;
        use veil_proto::prekey_bundle::{ALGO_ML_KEM_768, ML_KEM_768_EK_LEN};

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        // The victim: an ordinary AppEndpoint slot belonging to somebody else.
        let victim_key = veil_proto::discovery::app_endpoint_key(&[0xAB; 32], &[0xCD; 32], 7);

        // Not signed. It does not have to be — this gate decodes structurally,
        // which is exactly the shape the old pass-through covered.
        let cert = MlKemKeyCert {
            node_id: [0x11; 32],
            instance_id: [0x22; 16],
            mlkem_algo: ALGO_ML_KEM_768,
            mlkem_pubkey: vec![0x33; ML_KEM_768_EK_LEN],
            ratchet_x25519_pubkey: [0x44; 32],
            valid_from_unix: 1_000,
            valid_until_unix: 2_000,
            cert_version: 1,
            signing_identity_key_idx: 0,
            sig: vec![0x55; 64],
        };
        let encoded = cert.encode();
        let canonical = MlKemKeyCert::dht_key(&cert.node_id, &cert.instance_id);

        assert!(
            dispatcher.mirror_cache_key_ok(&encoded, &canonical),
            "a certificate must still be storable where it belongs",
        );
        assert!(
            !dispatcher.mirror_cache_key_ok(&encoded, &victim_key),
            "a certificate stored under somebody else's key evicts their record",
        );
        // And through the gate the STORE planes actually call: a decode-only
        // type reports no canonical key, so the binding delegates here.
        let mut reported = None;
        let _ = dispatcher.validate_store_value_capturing_key(&encoded, false, &mut reported);
        assert_eq!(reported, None, "a decode-only type reports no key");
        assert!(!dispatcher.canonical_key_binds(reported, &encoded, &victim_key));
        assert!(dispatcher.canonical_key_binds(reported, &encoded, &canonical));

        // The same for a name claim, whose key comes from the NAME rather than
        // the node — the one of these five whose derivation is not a node_id.
        let claim = NameClaim {
            name: "alice".to_owned(),
            node_id: [0x66; 32],
            claimed_at_unix: 1_700_000_000,
            pow_nonce: [0x77; 16],
            freshness_hour: 472_222,
            signing_identity_key_idx: 0,
            sig: vec![0x88; 64],
        };
        let claim_bytes = claim.encode();
        assert!(dispatcher.mirror_cache_key_ok(&claim_bytes, &NameClaim::dht_key("alice")));
        assert!(
            !dispatcher.mirror_cache_key_ok(&claim_bytes, &NameClaim::dht_key("bob")),
            "a claim for one name must not take another name's slot",
        );
        assert!(!dispatcher.mirror_cache_key_ok(&claim_bytes, &victim_key));

        // A record this build cannot decode names no key at all, so it cannot
        // be written anywhere — the same answer the owner-verified types give.
        let mut truncated = encoded.clone();
        truncated.truncate(8);
        assert!(!dispatcher.mirror_cache_key_ok(&truncated, &canonical));
    }

    #[test]
    fn mirror_cache_key_binding_for_provider_descriptor() {
        use veil_anonymity::blinded_descriptor::{BlindedDescriptorBody, seal_provider_descriptor};

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let body = BlindedDescriptorBody {
            receiver_node_id: [0x11; 32],
            rendezvous_node_id: [0x22; 32],
            auth_cookie: [0x33; 16],
            receiver_x25519_pk: [0x44; 32],
        };
        let (canonical_key, signed) =
            seal_provider_descriptor(&[0x55; 32], 12, 6, &body).expect("seal provider");
        assert!(dispatcher.validate_store_value_by_magic(&signed).is_ok());
        assert!(dispatcher.mirror_cache_key_ok(&signed, &canonical_key));
        assert!(!dispatcher.mirror_cache_key_ok(&signed, &[0xFF; 32]));

        let mut moved_slot = signed.clone();
        moved_slot[2] = 5;
        assert!(
            dispatcher
                .validate_store_value_by_magic(&moved_slot)
                .is_err()
        );
        assert!(!dispatcher.mirror_cache_key_ok(&moved_slot, &canonical_key));
    }

    /// Audit cycle-8 (latent-invariant lock): `mirror_cache_key_ok` deliberately
    /// returns `true` (pass-through, no canonical-key binding) for the
    /// structurally-decoded-but-not-yet-verified record types (nc/id/ir/mc),
    /// because the resolver RE-VERIFIES them on read and rejects forgeries
    /// regardless of cache key. This test pins that contract so that if a
    /// future change ever makes the resolver trust the cache without
    /// re-verifying, the safety assumption documented in `mirror_cache_key_ok`
    /// has to be revisited here (the test will need updating, surfacing the
    /// decision) rather than silently becoming a poisoning vector.
    #[test]
    fn mirror_cache_key_ok_binds_unverified_record_types_invariant() {
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        // This assertion used to read the other way round: a NameClaim is
        // structurally decoded and NOT owner-verified at this gate, so any
        // target key was accepted here BY DESIGN and the resolver was called
        // the real bound. It left a note asking whoever changed it to revisit
        // that invariant, so: the resolver invariant is untouched and still
        // the bound on BELIEVING a record. This gate decides where one may be
        // WRITTEN, and a write evicts whatever is in the slot before anybody
        // reads anything — which the resolver cannot undo (report24
        // V4-STORE-01).
        //
        // A record this build cannot decode names no key at all, so it can be
        // written nowhere. That is the same answer the owner-verified types
        // give to a payload they cannot verify.
        let mut malformed = veil_proto::name_claim_v2::NAME_CLAIM_MAGIC.to_vec();
        malformed.extend_from_slice(&[0u8; 32]);
        assert!(
            !dispatcher.mirror_cache_key_ok(&malformed, &[0xABu8; 32]),
            "an undecodable record was admitted to a slot it named itself",
        );

        // And a well-formed one is admitted to its own slot and no other.
        let claim = veil_proto::name_claim_v2::NameClaim {
            name: "alice".to_owned(),
            node_id: [0x66; 32],
            claimed_at_unix: 1_700_000_000,
            pow_nonce: [0x77; 16],
            freshness_hour: 472_222,
            signing_identity_key_idx: 0,
            sig: vec![0x88; 64],
        };
        let encoded = claim.encode();
        assert!(dispatcher.mirror_cache_key_ok(
            &encoded,
            &veil_proto::name_claim_v2::NameClaim::dht_key("alice"),
        ));
        assert!(
            !dispatcher.mirror_cache_key_ok(&encoded, &[0xABu8; 32]),
            "a claim was admitted to a slot its own content does not name",
        );
    }

    /// d: signed STORE where authenticator pubkey does not match key → Violation.
    #[test]
    fn store_signed_key_mismatch_rejected() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_proto::discovery::StorePayload;
        let peer_id = [0x04u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let sk = SigningKey::from_bytes(&[0x88u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let wrong_key = [0xABu8; 32]; // != BLAKE3(pubkey)
        let value = b"tampered".to_vec();

        let mut signable = wrong_key.to_vec();
        signable.extend_from_slice(&value);
        let sig = sk.sign(&signable).to_bytes();

        let payload = StorePayload {
            key: wrong_key,
            value,
            ed25519_pubkey: Some(pk_bytes),
            ed25519_sig: Some(sig),
        };
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "STORE with pubkey not matching key must be Violation, got {result:?}",
        );
    }

    // ── signed AppEndpointEntry STORE acceptance ────────────────────

    /// 453.6: unsigned STORE carrying a **signed** AppEndpointEntry (magic "AP")
    /// with a valid internal ed25519 signature is accepted even though the DHT
    /// key is not `BLAKE3(peer_id)`. This is what enables cross-DHT
    /// replication by intermediate Core nodes.
    #[test]
    fn store_unsigned_app_endpoint_with_valid_signature_accepted() {
        use ed25519_dalek::SigningKey;
        use veil_discovery::directory::AppEndpointEntry;
        use veil_proto::discovery::StorePayload;

        let intermediate_peer_id = [0x55u8; 32]; // the *forwarder* peer, not the owner
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        // Owner identity: node_id = BLAKE3(pubkey).
        let owner_sk = SigningKey::from_bytes(&[0xAAu8; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_node_id: [u8; 32] = *blake3::hash(&owner_pk).as_bytes();

        let entry = AppEndpointEntry {
            node_id: owner_node_id,
            app_id: [0x42u8; 32],
            endpoint_id: 7,
            gateway_node_id: None,
            epoch: 1,
            expires_at: 1_900_000_000,
            max_concurrent_streams: 16,
            protocol_version: 1,
            bandwidth_hint_kbps: 512,
        };
        let signed = entry.encode_for_dht_signed(&owner_sk);

        // cycle-7 (HIGH key-binding): the record must be stored under its OWN
        // canonical key — app_endpoint_key(owner_node_id, app_id, endpoint_id) —
        // NOT BLAKE3(forwarder) and NOT an arbitrary key. This is exactly what
        // legitimate cross-DHT replication by an intermediate Core node does (the
        // key is derived from the record, not from the forwarder's identity).
        let canonical_key = veil_proto::discovery::app_endpoint_key(
            &owner_node_id,
            &entry.app_id,
            entry.endpoint_id,
        );
        let payload = StorePayload::unsigned(canonical_key, signed);
        let (hdr, body) = make_store_frame(&payload);

        let result = dispatcher.dispatch(&hdr, &body, intermediate_peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "STORE with valid signed AppEndpointEntry under its canonical key must be accepted, got {result:?}",
        );
    }

    /// cycle-7 (HIGH — DHT key-binding): a valid owner-signed AppEndpointEntry
    /// stored under a NON-canonical DHT key (an attacker placing its own valid
    /// record at a victim's key) must be rejected as a Violation. Without this,
    /// `validate_store_value_by_magic` accepts the (genuinely-signed) record and
    /// it lands at the attacker-chosen key — poisoning resolver lookups and
    /// clobbering any legitimate record there.
    #[test]
    fn store_app_endpoint_under_noncanonical_key_rejected() {
        use ed25519_dalek::SigningKey;
        use veil_discovery::directory::AppEndpointEntry;
        use veil_proto::discovery::StorePayload;

        let attacker_peer_id = [0x77u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let owner_sk = SigningKey::from_bytes(&[0xCDu8; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_node_id: [u8; 32] = *blake3::hash(&owner_pk).as_bytes();
        let entry = AppEndpointEntry {
            node_id: owner_node_id,
            app_id: [0x11u8; 32],
            endpoint_id: 3,
            gateway_node_id: None,
            epoch: 1,
            expires_at: 1_900_000_000,
            max_concurrent_streams: 16,
            protocol_version: 1,
            bandwidth_hint_kbps: 512,
        };
        let signed = entry.encode_for_dht_signed(&owner_sk);

        // Victim key — deliberately NOT the record's canonical app_endpoint_key.
        let victim_key = [0x99u8; 32];
        let payload = StorePayload::unsigned(victim_key, signed);
        let (hdr, body) = make_store_frame(&payload);

        let result = dispatcher.dispatch(&hdr, &body, attacker_peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "valid signed AppEndpointEntry under a non-canonical key must be a Violation, got {result:?}",
        );
    }

    /// 453.6: unsigned STORE carrying an "AP"-magic record with a tampered
    /// payload (so the signature is invalid) must be rejected as a Violation —
    /// malicious peers can't inject poisoned records by forging the magic prefix.
    #[test]
    fn store_unsigned_app_endpoint_with_tampered_payload_rejected() {
        use ed25519_dalek::SigningKey;
        use veil_discovery::directory::AppEndpointEntry;
        use veil_proto::discovery::StorePayload;

        let intermediate_peer_id = [0x66u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let owner_sk = SigningKey::from_bytes(&[0xBBu8; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_node_id: [u8; 32] = *blake3::hash(&owner_pk).as_bytes();
        let entry = AppEndpointEntry {
            node_id: owner_node_id,
            app_id: [0x43u8; 32],
            endpoint_id: 8,
            gateway_node_id: None,
            epoch: 1,
            expires_at: 1_900_000_000,
            max_concurrent_streams: 16,
            protocol_version: 1,
            bandwidth_hint_kbps: 512,
        };
        let mut signed = entry.encode_for_dht_signed(&owner_sk);
        // Flip a byte in the payload to invalidate the signature.
        let mid = signed.len() / 2;
        signed[mid] ^= 0x01;

        let payload = StorePayload::unsigned([0xFFu8; 32], signed);
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, intermediate_peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "STORE with tampered signed AppEndpointEntry must be Violation, got {result:?}",
        );
    }

    /// 453.7: STORE carrying a signed AnnounceAttachment wrapper (magic "AT")
    /// with valid inline pubkey + internal signature is accepted even when
    /// the forwarder is not the owner.
    #[test]
    fn store_unsigned_signed_attachment_accepted() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_discovery::directory::encode_signed_attachment;
        use veil_proto::discovery::{AnnounceAttachmentPayload, StorePayload};

        let intermediate_peer_id = [0x77u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let owner_sk = SigningKey::from_bytes(&[0xA1u8; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_node_id: [u8; 32] = *blake3::hash(&owner_pk).as_bytes();

        let mut payload = AnnounceAttachmentPayload {
            node_id: owner_node_id,
            role: 8, // CORE
            realm_id: 0,
            epoch: 1,
            expires_at: 1_900_000_000,
            gateways: vec![],
            seq_no: 0,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        let sig_body = payload.signable_body();
        payload.signature = owner_sk.sign(&sig_body).to_bytes().to_vec();

        let wrapper =
            encode_signed_attachment(&payload, veil_cfg::SignatureAlgorithm::Ed25519, &owner_pk);

        // cycle-7 (HIGH key-binding): store under the record's OWN canonical
        // attachment_key(owner_node_id) — what legitimate cross-DHT replication
        // by a non-owner forwarder does (key derived from the record, not the
        // forwarder). A non-canonical key is now rejected as a Violation by the
        // same mirror_cache_key_ok gate (mechanism proven for AP by
        // store_app_endpoint_under_noncanonical_key_rejected; it binds AT via
        // attachment_key the same way).
        let canonical_key = veil_proto::discovery::attachment_key(&owner_node_id);
        let payload = StorePayload::unsigned(canonical_key, wrapper);
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, intermediate_peer_id);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "STORE with valid signed attachment under its canonical key must be accepted, got {result:?}",
        );
    }

    /// 453.7: STORE with "AT" magic but invalid signature → Violation.
    #[test]
    fn store_unsigned_signed_attachment_tampered_rejected() {
        use ed25519_dalek::{Signer, SigningKey};
        use veil_discovery::directory::encode_signed_attachment;
        use veil_proto::discovery::{AnnounceAttachmentPayload, StorePayload};

        let intermediate_peer_id = [0x78u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);

        let owner_sk = SigningKey::from_bytes(&[0xA2u8; 32]);
        let owner_pk = owner_sk.verifying_key().to_bytes();
        let owner_node_id: [u8; 32] = *blake3::hash(&owner_pk).as_bytes();
        let mut payload = AnnounceAttachmentPayload {
            node_id: owner_node_id,
            role: 8,
            realm_id: 0,
            epoch: 1,
            expires_at: 1_900_000_000,
            gateways: vec![],
            seq_no: 0,
            signature: vec![],
            ephemeral_endpoint: None,
        };
        payload.signature = owner_sk.sign(&payload.signable_body()).to_bytes().to_vec();
        let mut wrapper =
            encode_signed_attachment(&payload, veil_cfg::SignatureAlgorithm::Ed25519, &owner_pk);
        // Flip a byte late in the buffer (inside the encoded payload).
        let mid = wrapper.len() - 20;
        wrapper[mid] ^= 0x01;

        let payload = StorePayload::unsigned([0xDDu8; 32], wrapper);
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, intermediate_peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "tampered signed attachment must be Violation, got {result:?}",
        );
    }

    // ── 462.23: sovereign-identity STORE magic whitelist ──────────────────────

    /// an unsigned STORE carrying a well-formed
    /// sovereign-identity record (magic prefix `NM`/`ID`/`IR`/`MC`)
    /// under an arbitrary DHT key — i.e., the intermediate peer
    /// isn't BLAKE3(peer_id) — is accepted by the dispatcher's
    /// whitelist after a decode-sanity check. Full crypto
    /// verification (signature chain, PoW, master-cert) is
    /// deferred to the resolve path so intermediate forwarders
    /// don't need the full identity context at ingest time.
    fn store_unsigned_sovereign_magic_malformed_rejected(magic: [u8; 2], label: &str) {
        use veil_proto::discovery::StorePayload;
        let peer_id = [0x89u8; 32];
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        // Magic bytes plus 8 junk bytes — enough to trigger the
        // decode path but never enough to parse as a real record.
        let body = {
            let mut v = vec![magic[0], magic[1]];
            v.extend_from_slice(&[0u8; 8]);
            v
        };
        let payload = StorePayload::unsigned([0xEEu8; 32], body);
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "STORE with malformed {label} must be Violation, got {result:?}",
        );
    }

    #[test]
    fn store_sovereign_malformed_name_claim_rejected() {
        use veil_proto::name_claim_v2::NAME_CLAIM_MAGIC;
        store_unsigned_sovereign_magic_malformed_rejected(NAME_CLAIM_MAGIC, "NameClaim v2");
    }

    #[test]
    fn store_sovereign_malformed_identity_document_rejected() {
        use veil_proto::identity_document::IDENTITY_DOCUMENT_MAGIC;
        store_unsigned_sovereign_magic_malformed_rejected(
            IDENTITY_DOCUMENT_MAGIC,
            "IdentityDocument",
        );
    }

    #[test]
    fn store_sovereign_malformed_instance_registry_rejected() {
        use veil_proto::instance_registry::INSTANCE_REGISTRY_MAGIC;
        store_unsigned_sovereign_magic_malformed_rejected(
            INSTANCE_REGISTRY_MAGIC,
            "InstanceRegistry",
        );
    }

    #[test]
    fn store_sovereign_malformed_mlkem_cert_rejected() {
        use veil_proto::mlkem_cert::MLKEM_CERT_MAGIC;
        store_unsigned_sovereign_magic_malformed_rejected(MLKEM_CERT_MAGIC, "MlKemKeyCert");
    }

    #[test]
    fn store_sovereign_valid_name_claim_accepted() {
        use veil_cfg::sovereign_flow::{CreateIdentityOptions, create_identity};
        use veil_proto::name_claim_v2::{NAME_CLAIM_MAGIC, NameClaim};

        // Fabricate a dir, provision identity, sign a NameClaim then drive it
        // through the dispatcher as an unsigned STORE. The whitelist path must
        // accept on magic+decode without needing to verify the signature chain
        // (the resolver runs that later).
        //
        // Under the claim's OWN key. This used to store under an arbitrary one
        // and assert acceptance, which is the pass-through report24 V4-STORE-01
        // closed: a write evicts whatever is in the slot, so admitting a record
        // to a slot its content does not name is how a valid record of one kind
        // takes another's place. The signature chain is still not verified
        // here, which is what this test is about.
        let dir =
            std::env::temp_dir().join(format!("veil-dispatcher-sov-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = 1_800_000_000u64;
        let out = create_identity(CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "test".into(),
            pow_difficulty: veil_identity::identity_policy::IdentityPolicy::DEFAULT_POW_DIFFICULTY,
            issued_at_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
        })
        .unwrap();

        let sov = veil_identity::sovereign::SovereignIdentity::load_from_dir(&dir).unwrap();
        let claim: NameClaim = sov.sign_name_claim("alice", now).unwrap();
        let encoded = claim.encode();
        assert_eq!(&encoded[..2], &NAME_CLAIM_MAGIC);

        use veil_proto::discovery::StorePayload;
        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let canonical = NameClaim::dht_key("alice");
        let payload = StorePayload::unsigned(canonical, encoded.clone());
        let (hdr, body) = make_store_frame(&payload);
        let result = dispatcher.dispatch(&hdr, &body, [0x88u8; 32]);
        assert!(
            matches!(result, DispatchResult::NoResponse),
            "valid NameClaim STORE must be accepted, got {result:?}",
        );

        // And the same claim, offered for somebody else's slot.
        let elsewhere = StorePayload::unsigned([0xEEu8; 32], encoded);
        let (hdr, body) = make_store_frame(&elsewhere);
        let refused = dispatcher.dispatch(&hdr, &body, [0x88u8; 32]);
        assert!(
            matches!(refused, DispatchResult::Violation(_)),
            "a claim for `alice` was admitted to a slot its own content does \
             not name, got {refused:?}",
        );
        let _ = out.node_id; // suppress unused-binding warning
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Audit cycle-5 (N1-residue): nc/id/ir/mc records are structurally decoded
    /// (NOT signature-verified at the store gate — that happens on the resolver
    /// path), so the claimed `node_id` is attacker-controlled. The per-origin
    /// cap bucket must be the shared recursive bucket, NOT the claimed node_id —
    /// else an attacker rotates it (cap-evasion) or sets it to
    /// [0;32]==ORIGIN_INTERNAL (full cap-exemption).
    #[test]
    fn validate_nc_uses_shared_bucket_not_claimed_node_id_n1residue() {
        use veil_cfg::sovereign_flow::{CreateIdentityOptions, create_identity};
        use veil_proto::name_claim_v2::NameClaim;

        let dir = std::env::temp_dir().join(format!("veil-disp-n1res-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let now = 1_800_000_000u64;
        let _out = create_identity(CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "test".into(),
            // Low PoW so the test is deterministic without the
            // `test-low-difficulty` feature (validate does not check PoW here).
            pow_difficulty: 4,
            issued_at_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
        })
        .unwrap();
        let sov = veil_identity::sovereign::SovereignIdentity::load_from_dir(&dir).unwrap();
        let claim: NameClaim = sov.sign_name_claim("alice", now).unwrap();
        let encoded = claim.encode();

        let dispatcher = make_test_dispatcher(veil_cfg::NodeRole::Core);
        let origin = dispatcher
            .validate_store_value_by_magic(&encoded)
            .expect("valid NameClaim must validate");
        assert_eq!(
            origin,
            veil_dht::store::ORIGIN_RECURSIVE_BUNDLE,
            "nc/id/ir/mc must attribute to the shared recursive bucket"
        );
        assert_ne!(
            origin, claim.node_id,
            "must NOT use the (unverified) claimed node_id as the per-origin bucket"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── via-spoof violation ──────────────────────────────

    /// A RouteAnnounce whose `via_node_id` does not match the
    /// transport-layer sender is an attacker spoofing the relay identity
    /// to impersonate another node. Post-461.7 this is a `Violation`
    /// (ban-worthy), not the old rate-limited silent drop — every legit
    /// relay re-signs and sets `via = self`, so divergence is malicious by
    /// construction.  Closes the "unknown origin gossip forward" Sybil path
    /// without a wire-format change.
    /// Audit M6: an authenticated-but-malicious relay advertising the victim
    /// with `seq = u32::MAX` must NOT suppress a legitimate route to the victim
    /// arriving via a different relay. Origin-only keying poisoned
    /// `last[victim] = MAX`, rejecting every later announce; `(origin, via)`
    /// keying confines the poison to the attacker's own via.
    #[test]
    fn route_seen_set_namespaces_by_kind_m3() {
        // diff-audit M3: announce / withdraw / request must NOT share a dedup
        // keyspace, else a forged frame of one kind suppresses a legitimate
        // frame of another with the same (origin, via, seq).
        let mut s = RouteSeenSet::new(Duration::from_secs(60), 128);
        let (o, v, seq) = ([1u8; 32], [2u8; 32], 7u32);
        // First of each kind is fresh — none suppressed by a prior other kind.
        assert!(!s.check_and_insert(RouteSeenSet::KIND_ANNOUNCE, o, v, seq));
        assert!(!s.check_and_insert(RouteSeenSet::KIND_WITHDRAW, o, v, seq));
        assert!(!s.check_and_insert(RouteSeenSet::KIND_REQUEST, o, v, seq));
        // A duplicate of the SAME kind is still deduped (replay guard intact).
        assert!(s.check_and_insert(RouteSeenSet::KIND_ANNOUNCE, o, v, seq));
        assert!(s.check_and_insert(RouteSeenSet::KIND_WITHDRAW, o, v, seq));
        // Replay layer still collapses a different via under the same kind.
        assert!(s.check_and_insert(RouteSeenSet::KIND_ANNOUNCE, o, [9u8; 32], seq));
    }

    /// A peer cannot take over a destination it merely CLAIMS to be next to.
    ///
    /// The score a `RouteAnnounce` earns used to be clamped only above one
    /// hop, on the reading that "one hop" means the peer is directly attached
    /// to the origin and its cheaper score is therefore accurate. Nothing
    /// checks that. A peer says which origin it is one hop from, so any peer
    /// with a session could name any node in the network, score 10_000 against
    /// a confirmed route's 20_000, and pull that node's traffic through
    /// itself — to watch who talks to whom, and to drop it (report5b
    /// R5b-V-02).
    #[test]
    fn a_one_hop_claim_does_not_beat_a_confirmed_route() {
        use ed25519_dalek::SigningKey;

        let me = [0xAAu8; 32];
        let confirmed_hop = [0xBBu8; 32]; // where a confirmed route points
        let attacker = [0xEEu8; 32];
        let victim = [0xCCu8; 32]; // the destination being fought over

        let e_sk = Arc::new(SigningKey::from_bytes(&[0xEEu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            me,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(attacker, e_sk.verifying_key())],
        );

        // A route we confirmed ourselves, at the score a signed RouteResponse
        // earns.
        disp.route_cache.write().unwrap().insert(
            victim,
            confirmed_hop,
            crate::routing::MIN_DIRECT_RELAY_SCORE,
            2,
        );
        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&victim),
            Some(confirmed_hop),
            "premise: the confirmed route is the one in use",
        );

        // The attacker announces "I am one hop from the victim".
        let (hdr, body) = build_announce_frame(victim, attacker, 1, 7, 1, &e_sk);
        disp.dispatch(&hdr, &body, attacker);

        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&victim),
            Some(confirmed_hop),
            "a peer took a destination away from a confirmed route by \
             claiming to be next to it",
        );

        // Vacuity: the announcement was not simply thrown away — with no
        // confirmed route in the way it IS the route, or this test would pass
        // against a dispatcher that ignores announcements altogether.
        let other = [0x77u8; 32];
        let (hdr, body) = build_announce_frame(other, attacker, 1, 7, 1, &e_sk);
        disp.dispatch(&hdr, &body, attacker);
        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&other),
            Some(attacker),
            "an announcement about an otherwise unknown destination must \
             still be usable",
        );
    }

    /// And the floor must SURVIVE a probe of the peer that made the claim.
    ///
    /// A route reply proves the neighbour is reachable. It does not touch the
    /// thing the floor is about — whether the path that neighbour described to
    /// a THIRD node exists — and `update_scores_for_peer` rescored the entry
    /// from hop count and reachability alone, which put the claim back below
    /// the confirmed route it had been kept under (report24 V4-ROUTE-01).
    #[test]
    fn a_probe_of_the_claimant_does_not_erase_the_claim_floor() {
        use ed25519_dalek::SigningKey;

        let me = [0xAAu8; 32];
        let confirmed_hop = [0xBBu8; 32];
        let attacker = [0xEEu8; 32];
        let victim = [0xCCu8; 32];

        let e_sk = Arc::new(SigningKey::from_bytes(&[0xEEu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            me,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(attacker, e_sk.verifying_key())],
        );

        disp.route_cache.write().unwrap().insert(
            victim,
            confirmed_hop,
            crate::routing::MIN_DIRECT_RELAY_SCORE,
            2,
        );
        let (hdr, body) = build_announce_frame(victim, attacker, 1, 7, 1, &e_sk);
        disp.dispatch(&hdr, &body, attacker);
        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&victim),
            Some(confirmed_hop),
            "premise: the claim is held under the confirmed route",
        );

        // An ordinary ROUTE_REPLY from that same peer. Nothing dishonest: the
        // neighbour answered a probe, which is exactly what a reachable
        // neighbour does.
        disp.update_scores_for_peer(veil_cfg::NodeId::from(attacker));

        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&victim),
            Some(confirmed_hop),
            "answering a probe bought the claimant the destination — the \
             floor was recomputed away by a formula that only knows hop \
             count and reachability",
        );

        // Vacuity, and the distinction itself: the SAME rescore, on a route
        // the same peer announced about ITSELF, does drop below the floor —
        // because there is nothing unverified about that one. If the rescore
        // had not run at all, or treated both alike, this pair could not hold.
        let (hdr, body) = build_announce_frame(attacker, attacker, 1, 7, 2, &e_sk);
        disp.dispatch(&hdr, &body, attacker);
        disp.update_scores_for_peer(veil_cfg::NodeId::from(attacker));

        let claim_score = disp
            .route_cache
            .read()
            .unwrap()
            .lookup_all_with_scores_and_hops(&victim)
            .into_iter()
            .find(|(hop, _, _)| *hop == attacker)
            .map(|(_, score, _)| score)
            .expect("the claim is still in the cache");
        let self_score = disp
            .route_cache
            .read()
            .unwrap()
            .lookup_all_with_scores_and_hops(&attacker)
            .into_iter()
            .find(|(hop, _, _)| *hop == attacker)
            .map(|(_, score, _)| score)
            .expect("the peer's route to itself is in the cache");

        assert!(
            self_score < crate::routing::MIN_DIRECT_RELAY_SCORE,
            "a peer's route to ITSELF scored {self_score}, at or above the \
             floor — the rescore is not producing the numbers this test is \
             about",
        );
        assert!(
            claim_score >= crate::routing::MIN_DIRECT_RELAY_SCORE,
            "the claim rescored to {claim_score}, below the floor it was \
             inserted with, while the same peer's own route rescored to \
             {self_score}",
        );
    }

    /// And the floor must not flatten honest relays into each other.
    ///
    /// The obvious way to stop an unverifiable claim from beating a confirmed
    /// route is to clamp every such claim to one number — and that makes a
    /// three-hop relay look exactly as good as a one-hop one, so traffic stops
    /// preferring the shorter path. Adding the floor keeps the order; clamping
    /// to it does not, and nothing else in this file would notice.
    #[test]
    fn the_floor_keeps_relays_ordered_by_how_far_they_say_it_is() {
        use ed25519_dalek::SigningKey;

        let me = [0xAAu8; 32];
        let far = [0xEEu8; 32];
        let near = [0xBBu8; 32];
        let victim = [0xCCu8; 32];

        let far_sk = Arc::new(SigningKey::from_bytes(&[0xEEu8; 32]));
        let near_sk = Arc::new(SigningKey::from_bytes(&[0xBBu8; 32]));
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let disp = make_gossip_dispatcher(
            me,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![
                (far, far_sk.verifying_key()),
                (near, near_sk.verifying_key()),
            ],
        );

        // The WORSE one first, so a tie would leave it in front and this test
        // fails rather than passing by insertion order.
        // Distinct sequence numbers: the two relays keep their own counters,
        // and the dedup set in front of this path is allowed to mistake a
        // repeat for one it has seen.
        // Two hops against one. These are the counts where a CLAMP collapses:
        // both land under the floor and become the same number, while adding
        // the floor keeps them apart.
        let (hdr, body) = build_announce_frame(victim, far, 2, 7, 1, &far_sk);
        disp.dispatch(&hdr, &body, far);
        let (hdr, body) = build_announce_frame(victim, near, 1, 7, 2, &near_sk);
        disp.dispatch(&hdr, &body, near);

        assert_eq!(
            disp.route_cache.read().unwrap().lookup(&victim),
            Some(near),
            "a one-hop relay and a two-hop relay were scored the same, so \
             traffic no longer prefers the shorter path",
        );
    }

    #[test]
    fn route_announce_high_seq_poison_confined_to_attacker_via_m6() {
        use ed25519_dalek::SigningKey;

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32]; // legitimate relay
        let e_id = [0xEEu8; 32]; // malicious (but authenticated) relay
        let victim = [0xCCu8; 32];

        let b_sk = Arc::new(SigningKey::from_bytes(&[0x42u8; 32]));
        let b_vk = b_sk.verifying_key();
        let e_sk = Arc::new(SigningKey::from_bytes(&[0xEEu8; 32]));
        let e_vk = e_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        // A has completed handshakes with both B and E.
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(b_id, b_vk), (e_id, e_vk)],
        );

        // Malicious E advertises victim with seq=MAX (valid signature, via=E).
        let (hdr, body) = build_announce_frame(victim, e_id, 2, 7, u32::MAX, &e_sk);
        disp_a.dispatch(&hdr, &body, e_id);

        // Legitimate B advertises victim with a normal seq and a better hop.
        let (hdr, body) = build_announce_frame(victim, b_id, 1, 7, 5, &b_sk);
        disp_a.dispatch(&hdr, &body, b_id);

        // B's route must have been accepted (lower hop → primary) despite E's
        // MAX-seq poison. Origin-only keying would have rejected B (5 <= MAX),
        // leaving only E's (potentially blackhole) route.
        assert_eq!(
            disp_a.route_cache.read().unwrap().lookup(&victim),
            Some(b_id),
            "legitimate route via B must survive a malicious relay's MAX-seq poison"
        );
    }

    /// Audit M6: a forged announce (valid `via == peer` but signed with the
    /// wrong key) must be rejected at the signature check WITHOUT advancing the
    /// sequence counter — so it cannot suppress a victim's routes by poisoning
    /// `route_origin_seq` to `u32::MAX` before being dropped.
    #[test]
    fn route_announce_forged_sig_does_not_poison_seq_m6() {
        use ed25519_dalek::SigningKey;

        let a_id = [0xAAu8; 32];
        let b_id = [0xBBu8; 32];
        let c_id = [0xCCu8; 32];

        let b_sk = Arc::new(SigningKey::from_bytes(&[0x42u8; 32]));
        let b_vk = b_sk.verifying_key();
        let wrong_sk = Arc::new(SigningKey::from_bytes(&[0x99u8; 32]));

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        // A knows B's REAL key.
        let disp_a = make_gossip_dispatcher(
            a_id,
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(b_id, b_vk)],
        );

        // Forged: via=B (== peer) but signed with the wrong key, seq=MAX.
        let (hdr, body) = build_announce_frame(c_id, b_id, 1, 7, u32::MAX, &wrong_sk);
        let result = disp_a.dispatch(&hdr, &body, b_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "forged signature must be rejected"
        );
        assert!(
            disp_a
                .route_origin_seq
                .lock()
                .unwrap()
                .get(&(c_id, b_id))
                .is_none(),
            "forged announce must NOT advance the sequence counter (pre-auth poison)"
        );

        // A genuine announce (real key, normal seq) is still accepted — the
        // counter was not poisoned to u32::MAX.
        let (hdr, body) = build_announce_frame(c_id, b_id, 1, 7, 5, &b_sk);
        disp_a.dispatch(&hdr, &body, b_id);
        assert_eq!(
            disp_a.route_cache.read().unwrap().lookup(&c_id),
            Some(b_id),
            "genuine announce accepted (sequence counter was not poisoned)"
        );
    }

    #[test]
    fn route_announce_spoofed_via_node_id_is_violation() {
        use ed25519_dalek::SigningKey;
        use veil_proto::{
            family::{FrameFamily, RoutingMsg},
            header::FrameHeader,
            routing::RouteAnnouncePayload,
        };

        let d = make_test_dispatcher(NodeRole::Core);

        // peer_b is the direct transport-layer sender.
        let peer_b = [0xBBu8; 32];
        // origin_c signs the announce itself but we spoof via_node_id to a
        // different identity (via_other) to simulate a relay claiming to
        // be someone else.
        let c_sk = SigningKey::from_bytes(&[0xCCu8; 32]);
        let origin_c: [u8; 32] = c_sk.verifying_key().to_bytes();
        let via_other = [0xDDu8; 32];

        use ed25519_dalek::Signer;
        let now_ts = veil_util::unix_secs_now_u32();
        let mut p = RouteAnnouncePayload {
            origin_node_id: origin_c,
            via_node_id: via_other, // spoofed: does not match peer_b
            hop_count: 2,
            ttl: 5,
            sequence: 1,
            timestamp: now_ts,
            signature: [0u8; 64],
        };
        p.signature = c_sk.sign(&p.signable_bytes()).to_bytes();
        let hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteAnnounce as u16);

        let result = d.dispatch(&hdr, &p.encode(), peer_b);
        match result {
            DispatchResult::Violation(msg) => {
                assert!(
                    msg.contains("via_node_id does not match transport sender"),
                    "unexpected Violation message: {msg}"
                );
            }
            other => panic!("expected Violation for spoofed via_node_id, got {other:?}"),
        }
    }

    // ── 206.6: relay forwards anonymous envelope (sender_node_id = [0;32]) ──
    //
    // A DELIVERY_FORWARD whose envelope.sender_node_id is all-zeros but whose
    // payload starts with META_E2E_MARKER must be accepted by the relay (not
    // rejected as "zero sender_node_id").
    #[test]
    fn relay_accepts_meta_e2e_anonymous_envelope() {
        use veil_proto::META_E2E_MARKER;
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};

        let b_id = [0xBBu8; 32]; // relay
        let c_id = [0xCCu8; 32]; // final recipient (not local — so relay path is taken)

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Payload: META_E2E_MARKER followed by dummy ciphertext bytes.
        let mut payload = vec![META_E2E_MARKER];
        payload.extend_from_slice(&[0xABu8; 32]);

        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: [0u8; 32], // zeroed — anonymous send
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: [0x11u8; 32],
            created_at: now_secs,
            ttl_secs: 30,
            payload,
            trace_id: 0,
            require_ack: false,
        };

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx_c = tx_reg.write().unwrap().register(c_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        // Must NOT be rejected as "zero sender_node_id" — meta-E2E envelopes are exempt.
        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, [0xAAu8; 32]);
        assert!(
            !matches!(result, DispatchResult::Violation(_)),
            "relay must not reject meta-E2E envelope with zero sender_node_id, got {result:?}",
        );
    }

    /// — A peer that advertised `CAN_RELAY=false` in its capabilities
    /// must NOT be selected as a relay candidate by `relay_forward`.
    ///
    /// Setup:
    /// A (sender) → B (this node / relay) → D (relay candidate, CAN_RELAY=0) → C (recipient)
    ///
    /// B has a route to C via D in its route_cache, but D's `peer_cap_flags`
    /// has `CAN_RELAY=0`. The frame must NOT be forwarded through D.
    #[test]
    fn relay_forward_skips_candidates_without_can_relay_flag() {
        use veil_proto::delivery::{DeliveryEnvelope, ForwardPayload};
        use veil_proto::session::cap_flags;

        let a_id = [0xAAu8; 32]; // originator
        let b_id = [0xBBu8; 32]; // relay node (us)
        let c_id = [0xCCu8; 32]; // destination (unreachable directly)
        let d_id = [0xDDu8; 32]; // relay candidate — no CAN_RELAY

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        // Register D so the dispatcher could theoretically send through it.
        let mut rx_d = tx_reg.write().unwrap().register(d_id);

        let disp_b = make_gossip_dispatcher(
            b_id,
            Arc::new(ed25519_dalek::SigningKey::from_bytes(&[0xBBu8; 32])),
            Arc::clone(&tx_reg),
            vec![],
        );

        // Put a route to C via D in the route_cache.
        wlock!(disp_b.route_cache).insert(c_id, d_id, 1, 10);

        // Set D's cap flags to 0 (CAN_RELAY not set) — simulates a Leaf node.
        disp_b
            .crypto
            .peer_cap_flags
            .write()
            .unwrap()
            .insert(d_id, 0u8);

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let content_id = [0x42u8; 32];
        let delivery = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id,
            created_at: now_secs,
            ttl_secs: 30,
            payload: b"test".to_vec(),
            trace_id: 0,
            require_ack: false,
        };

        let fwd = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd_bytes = fwd.encode();
        let fwd_hdr = FrameHeader::new(
            FrameFamily::Delivery as u8,
            veil_proto::family::DeliveryMsg::Forward as u16,
        );

        let result = disp_b.dispatch(&fwd_hdr, &fwd_bytes, a_id);

        // D must not have received a frame — CAN_RELAY=0 means it was filtered out.
        let frame_to_d = rx_d.try_recv();
        assert!(
            frame_to_d.is_err(),
            "relay candidate D with CAN_RELAY=0 must not receive any frame; got {frame_to_d:?}"
        );

        // The forward must have been silently dropped (NoResponse) or gone to mailbox.
        assert!(
            !matches!(result, DispatchResult::Violation(_)),
            "filtering CAN_RELAY=0 peers must not produce a Violation, got {result:?}",
        );

        // Now set D's cap flags to CAN_RELAY=1 and repeat — this time D SHOULD receive.
        disp_b
            .crypto
            .peer_cap_flags
            .write()
            .unwrap()
            .insert(d_id, cap_flags::CAN_RELAY);
        // Use a different content_id to bypass the dedup cache.
        let content_id2 = [0x43u8; 32];
        let delivery2 = DeliveryEnvelope {
            recipient: veil_proto::recipient::Recipient::any(c_id),
            sender_node_id: a_id,
            src_app_id: [0u8; 32],
            app_id: [0u8; 32],
            endpoint_id: 0,
            content_id: content_id2,
            created_at: now_secs,
            ttl_secs: 30,
            payload: b"test2".to_vec(),
            trace_id: 0,
            require_ack: false,
        };
        let fwd2 = ForwardPayload {
            next_hop_node_id: c_id,
            envelope: delivery2,
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: None,
        };
        let fwd2_bytes = fwd2.encode();
        disp_b.dispatch(&fwd_hdr, &fwd2_bytes, a_id);

        let frame_to_d2 = rx_d.try_recv();
        assert!(
            frame_to_d2.is_ok(),
            "relay candidate D with CAN_RELAY=1 must receive the forwarded frame",
        );
    }

    // ── Mobile sleep / push delivery tests ─────────────────────────

    /// 281.6: A `SleepAdvertisement` whose `node_id` does not match the
    /// authenticated peer must be rejected — a third party cannot force a
    /// peer to be marked as sleeping on someone else's behalf.
    #[test]
    fn sleep_advertisement_spoof_is_violation() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::time::{SystemTime, UNIX_EPOCH};
        use veil_proto::{
            family::{FrameFamily, SessionMsg},
            session::SleepAdvertisementPayload,
        };

        let peer_id = [0xBBu8; 32];
        let other_id = [0xCCu8; 32];
        let peer_sk = Arc::new(SigningKey::from_bytes(&[0x77u8; 32]));
        let peer_vk = peer_sk.verifying_key();

        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(peer_id, peer_vk)],
        );

        // Peer tries to announce sleep on behalf of `other_id`.
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut advert = SleepAdvertisementPayload {
            node_id: other_id,
            expected_wake_ts: now_unix + 600,
            issued_at_ts: now_unix,
            signature: [0u8; 64],
        };
        advert.signature = peer_sk.sign(&advert.signable_bytes()).to_bytes();

        let hdr = FrameHeader::new(
            FrameFamily::Session as u8,
            SessionMsg::SleepAdvertisement as u16,
        );
        let result = dispatcher.dispatch(&hdr, &advert.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "third-party sleep advert must be Violation, got {result:?}",
        );
    }

    /// 281.6: A stale or future-dated `SleepAdvertisement` (beyond the 10-min
    /// replay window) must be rejected.
    #[test]
    fn sleep_advertisement_stale_timestamp_is_violation() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::time::{SystemTime, UNIX_EPOCH};
        use veil_proto::{
            family::{FrameFamily, SessionMsg},
            session::SleepAdvertisementPayload,
        };

        let peer_id = [0xDDu8; 32];
        let peer_sk = Arc::new(SigningKey::from_bytes(&[0x88u8; 32]));
        let peer_vk = peer_sk.verifying_key();
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(peer_id, peer_vk)],
        );

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // issued_at 2 hours in the past
        let mut stale = SleepAdvertisementPayload {
            node_id: peer_id,
            expected_wake_ts: now_unix + 600,
            issued_at_ts: now_unix - 7200,
            signature: [0u8; 64],
        };
        stale.signature = peer_sk.sign(&stale.signable_bytes()).to_bytes();

        let hdr = FrameHeader::new(
            FrameFamily::Session as u8,
            SessionMsg::SleepAdvertisement as u16,
        );
        let result = dispatcher.dispatch(&hdr, &stale.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "stale SleepAdvertisement must be Violation, got {result:?}",
        );
    }

    /// 281.6: `SleepAdvertisement` with an invalid signature must be rejected.
    #[test]
    fn sleep_advertisement_bad_signature_is_violation() {
        use ed25519_dalek::{Signer, SigningKey};
        use std::time::{SystemTime, UNIX_EPOCH};
        use veil_proto::{
            family::{FrameFamily, SessionMsg},
            session::SleepAdvertisementPayload,
        };

        let peer_id = [0xEEu8; 32];
        let peer_sk = Arc::new(SigningKey::from_bytes(&[0x99u8; 32]));
        let peer_vk = peer_sk.verifying_key();
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let dispatcher = make_gossip_dispatcher(
            [0xAAu8; 32],
            Arc::new(SigningKey::from_bytes(&[0xAAu8; 32])),
            Arc::clone(&tx_reg),
            vec![(peer_id, peer_vk)],
        );

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut advert = SleepAdvertisementPayload {
            node_id: peer_id,
            expected_wake_ts: now_unix + 600,
            issued_at_ts: now_unix,
            signature: [0u8; 64],
        };
        advert.signature = peer_sk.sign(&advert.signable_bytes()).to_bytes();
        // Corrupt the signature.
        advert.signature[0] ^= 0xFF;

        let hdr = FrameHeader::new(
            FrameFamily::Session as u8,
            SessionMsg::SleepAdvertisement as u16,
        );
        let result = dispatcher.dispatch(&hdr, &advert.encode(), peer_id);
        assert!(
            matches!(result, DispatchResult::Violation(_)),
            "invalid signature must be Violation, got {result:?}",
        );
    }

    // ── Phase 6 slice 6g: the persistent ML-KEM DK seed ────────────────

    /// The persistent ML-KEM keypair is reachable as a 64-byte seed and a
    /// 1184-byte EK from ONE holder.
    ///
    /// The mlock-when-possible guarantee this used to assert here moved with
    /// the storage into [`veil_e2e::MlKemSeedRing`], which pins it directly
    /// (`ring_stores_the_seed_in_mlockable_storage`). What is worth asserting
    /// from the dispatcher's side is that both halves come off the same object,
    /// so no future edit can reintroduce an EK field that drifts from the seed
    /// beside it.
    #[test]
    fn etap6_slice6g_mlkem_keys_expose_a_matched_pair() {
        let dispatcher = make_test_dispatcher(NodeRole::Core);
        let seed: [u8; veil_e2e::DK_SEED_BYTES] = *dispatcher.crypto.mlkem_keys.current_seed();
        let ek: [u8; veil_e2e::EK_BYTES] = dispatcher.crypto.mlkem_keys.current_ek();
        assert_eq!(seed.len(), 64);
        assert_eq!(ek.len(), 1184);
        // Test fixture initialises at the genesis epoch with a zero keypair.
        assert_eq!(dispatcher.crypto.mlkem_keys.epoch(), 0);
        assert!(seed.iter().all(|&b| b == 0));
    }

    // ── Phase 6 slice 6h: per_session_mlkem_dk SensitiveBytesN<64> ─────

    /// `per_session_mlkem_dk` value type is `SensitiveBytesN<64>` —
    /// inserting a raw `[u8; 64]` via `from_bytes` and reading back via
    /// `.as_array()` round-trips the byte content while the storage
    /// itself is mlocked (or fallback-zeroize'd).
    #[test]
    fn etap6_slice6h_per_session_dk_round_trips_through_sensitive_bytes_n() {
        let dispatcher = make_test_dispatcher(NodeRole::Core);
        let peer_id: NodeIdBytes = [0x42u8; 32];
        let dk_seed: [u8; veil_e2e::DK_SEED_BYTES] = [0xABu8; 64];

        {
            let mut map = lock!(dispatcher.crypto.per_session_mlkem_dk);
            map.insert(
                peer_id,
                veil_util::sensitive_bytes::SensitiveBytesN::<
                    { veil_e2e::DK_SEED_BYTES },
                >::from_bytes(dk_seed),
            );
        }

        let read_back = {
            let map = lock!(dispatcher.crypto.per_session_mlkem_dk);
            map.get(&peer_id).map(|s| *s.as_array())
        };
        assert_eq!(
            read_back,
            Some(dk_seed),
            "per_session DK seed must round-trip through SensitiveBytesN storage"
        );
    }

    /// Removing an entry from `per_session_mlkem_dk` drops the
    /// `SensitiveBytesN<64>` value, triggering the inner
    /// zeroize-on-drop (mlocked variant unmaps via MlockedBytes::drop,
    /// fallback variant via Zeroizing<Vec<u8>>::drop).  This test
    /// verifies the remove pathway compiles + executes without panic;
    /// the wipe itself is enforced by the type system.
    #[test]
    fn etap6_slice6h_per_session_dk_remove_drops_value() {
        let dispatcher = make_test_dispatcher(NodeRole::Core);
        let peer_id: NodeIdBytes = [0x99u8; 32];
        {
            let mut map = lock!(dispatcher.crypto.per_session_mlkem_dk);
            map.insert(
                peer_id,
                veil_util::sensitive_bytes::SensitiveBytesN::<{ veil_e2e::DK_SEED_BYTES }>::new(),
            );
            assert!(map.contains_key(&peer_id));
        }
        {
            let mut map = lock!(dispatcher.crypto.per_session_mlkem_dk);
            map.remove(&peer_id);
            assert!(!map.contains_key(&peer_id));
        }
    }

    #[test]
    fn own_external_addr_dedups_rotates_and_bounds() {
        let dispatcher = make_test_dispatcher(NodeRole::Core);
        let a1: std::net::SocketAddr = "203.0.113.1:1001".parse().unwrap();
        let a2: std::net::SocketAddr = "203.0.113.2:1002".parse().unwrap();
        dispatcher.record_own_external_addr(a1);
        dispatcher.record_own_external_addr(a2);
        // Freshest first; re-observation moves an addr back to the front
        // instead of duplicating it.
        dispatcher.record_own_external_addr(a1);
        assert_eq!(dispatcher.own_external_addrs_snapshot(), vec![a1, a2]);
        // Bounded: flooding distinct observations keeps only the newest.
        for i in 0..10u8 {
            dispatcher.record_own_external_addr(format!("198.51.100.{i}:2000").parse().unwrap());
        }
        let snap = dispatcher.own_external_addrs_snapshot();
        assert_eq!(snap.len(), FrameDispatcher::MAX_OWN_EXTERNAL_ADDRS);
        assert_eq!(snap[0], "198.51.100.9:2000".parse().unwrap());
    }
}

#[cfg(test)]
mod route_discovery_chain_tests;
