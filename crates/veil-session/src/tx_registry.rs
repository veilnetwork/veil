//! Per-session outbox registry.
//!
//! `SessionTxRegistry` keeps an ordinary queue and a small independent reserve
//! for local latency-sensitive producers per active session. Each sender is
//! keyed by `peer_id`. Each frame is tagged with a `u8` priority level
//! (0=REALTIME … 3=BACKGROUND). The matching receiver is handed to the
//! `SessionRunner`, which feeds a `PriorityQueue` for WRR draining.
//!
//! When a session ends, `unregister` removes the sender so dead channels do
//! not accumulate.
//!
//! ## Broadcast allocation strategy
//!
//! Broadcast helpers (`send_to_all*`) accept `Arc<[u8]>` instead of `Vec<u8>`.
//! This avoids cloning the payload N times (once per active session): callers
//! pay one allocation to build the `Arc`, then each channel receive is a
//! cheap reference-count increment.
//!
//! ## Concurrency
//!
//! Outer wrapper is `Arc<RwLock<SessionTxRegistry>>`. Send-path methods
//! (`send_to`, `send_to_arc`, `send_to_all*`, `has_session`, `get_sender`
//! `total_queued`, …) take `&self` and run under the **read** lock — many
//! threads can send to different peers concurrently, bottlenecked only by
//! the underlying tokio mpsc, which is itself lock-free on the sender
//! side. Map-mutation methods (`register`, `unregister`, `evict_lru`
//! `try_register_unique`) take `&mut self` under the **write** lock and
//! serialize against everything else.
//!
//! `last_active` is `HashMap<peer_id, AtomicU64>` so the hot send path
//! updates local activity order via relaxed atomics without taking the write lock.
//! Closed-channel cleanup is **lazy**: broadcasts detect closed mpsc but
//! cannot remove from the map under a read lock, so eviction defers to
//! the next write-lock op (`prune_closed` runs from register / unregister
//! / evict_lru). Read-path queries (`has_session`, `get_sender`
//! `peer_ids`, `active_node_ids`) filter closed channels inline so callers
//! never observe a stale entry.

use crate::local_replication::ReplicationCompletion;
pub use crate::local_replication::{LocalReplicationReceipt, LocalReplicationStatus};

use std::collections::{HashMap, HashSet};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use veil_cfg::NodeId;
use veil_types::{NodeIdBytes, RelayOrder};

use super::priority_queue::INTERACTIVE;
use crate::frame_outbox::{
    BuildSendError, FrameOutbox, FrameSender, frame_channel_with_source_activity,
};

use crate::route_pressure::RoutePressure;

// A recreated registry for the same node must not reuse the witness of a
// prior route lookup that is still in the endpoint's short-lived cache.
static NEXT_TX_REGISTRATION: AtomicU64 = AtomicU64::new(1);

// Large outboxes can hide substantial queueing delay well before reaching
// their configured limit. Bound the watermarks by both size and frame count.
const RELAY_PRESSURE_HIGH_FRAMES: usize = 32;
const RELAY_PRESSURE_LOW_FRAMES: usize = 8;

/// A priority-tagged frame: `(priority, frame_bytes)`.
///
/// `PooledShared` is a refcounted handle whose final drop returns its
/// backing buffer to the global pool's free list instead of the
/// allocator. Producers should build directly into a pooled buffer
/// (`pool.acquire(n).into_shared` — see `node/bufpool.rs`). Legacy
/// `Vec<u8>`-producing call sites bridge through
/// `veil_bufpool::pooled_shared_from_vec`, which wraps the Vec
/// without copying but bypasses pool-reuse on drop — every such bridge
/// is a missed cache-hit downstream.
pub type PriorityFrame = (u8, veil_bufpool::PooledShared);

/// Default capacity for the per-session outbound frame channel.
pub const DEFAULT_TX_QUEUE_DEPTH: usize = 4096;

/// OVL1 session id that owns a node-id keyed sender. A reconnect may replace
/// the sender before the old runner finishes tearing down; the owner lets that
/// late teardown prove it is stale instead of deleting the replacement.
pub type SessionTxOwner = [u8; 32];

/// The recipients of an announcement or withdrawal.
#[derive(Clone, Copy)]
pub enum RouteUpdateAudience {
    FullFeedAndRequesters,
    Requesters,
}

#[derive(Clone, Copy)]
pub enum RouteUpdateKind {
    Announcement,
    Withdrawal,
}

const NEIGHBOR_OFFER_REPEAT_INTERVAL: Duration = Duration::from_secs(30);
const MAX_RECENT_NEIGHBOR_OFFERS: usize = 32;
const MAX_REQUESTED_ROUTES: usize = 256;
const ROUTE_HISTORY_CAPACITY: usize = 8192;
const ROUTE_REQUEST_INTEREST_TTL: Duration =
    Duration::from_secs(veil_proto::budget::POW_CHALLENGE_TTL_SECS);

#[derive(Debug)]
enum DeliveredRoutes {
    Exact(HashSet<NodeIdBytes>),
    History(veil_bloom::BloomFilter),
}

impl Default for DeliveredRoutes {
    fn default() -> Self {
        Self::Exact(HashSet::new())
    }
}

impl DeliveredRoutes {
    fn contains(&self, target: &NodeIdBytes) -> bool {
        match self {
            Self::Exact(routes) => routes.contains(target),
            Self::History(routes) => routes.contains(target),
        }
    }

    fn insert(&mut self, target: NodeIdBytes) {
        match self {
            Self::History(routes) => routes.insert(&target),
            Self::Exact(routes) => {
                if routes.len() < MAX_REQUESTED_ROUTES || routes.contains(&target) {
                    routes.insert(target);
                    return;
                }
                // Keep withdrawals for every route sent on this session.
                // A local Bloom filter can admit extra gossip on a collision,
                // while a known route always retains its updates.
                let mut history =
                    veil_bloom::BloomFilter::for_capacity(ROUTE_HISTORY_CAPACITY, 0.01);
                for route in routes.iter() {
                    history.insert(route);
                }
                history.insert(&target);
                *self = Self::History(history);
            }
        }
    }
}

#[derive(Debug, Default)]
struct RouteInterests {
    delivered: DeliveredRoutes,
    pending: HashMap<NodeIdBytes, Instant>,
}

impl RouteInterests {
    fn note_request(&mut self, target: NodeIdBytes, now: Instant) {
        if self.delivered.contains(&target) {
            return;
        }
        self.pending.retain(|_, expires| *expires > now);
        if self.pending.len() < MAX_REQUESTED_ROUTES || self.pending.contains_key(&target) {
            self.pending
                .insert(target, now + ROUTE_REQUEST_INTEREST_TTL);
        }
    }

    fn tracks(&self, target: &NodeIdBytes, now: Instant) -> bool {
        self.delivered.contains(target)
            || self
                .pending
                .get(target)
                .is_some_and(|expires| *expires > now)
    }

    fn note_delivery(&mut self, target: NodeIdBytes) {
        self.pending.remove(&target);
        self.delivered.insert(target);
    }
}

#[derive(Debug)]
struct NeighborOfferStamp {
    node: NodeIdBytes,
    transport: blake3::Hash,
    sent_at: Instant,
}

#[derive(Debug)]
struct SessionTxEntry {
    lease_challenge: Option<([u8; 32], std::time::Duration)>,
    // Explicit retirement is independent of a producer retaining its sender.
    retire: mpsc::Sender<()>,
    tx: FrameSender,
    owner: Option<SessionTxOwner>,
    direct_app_chunks: bool,
    ordinary_queue_pressured: AtomicBool,
    route_pressure: Option<Box<Mutex<RoutePressure>>>,
    reduced_route_gossip: bool,
    supports_reduced_route_gossip: bool,
    compact_circuit_keepalive: bool,
    requested_routes: Mutex<RouteInterests>,
    /// Local registration witness, including replacements under the same peer.
    registration: u64,
    recent_neighbor_offers: Mutex<Vec<NeighborOfferStamp>>,
}

/// Registry of outbound send channels, one per active session.
#[derive(Debug)]
pub struct SessionTxRegistry {
    replication: crate::local_replication::LocalReplication,
    source_activity: Arc<crate::local_source_activity::LocalSourceActivity>,
    senders: HashMap<NodeIdBytes, SessionTxEntry>,
    /// Last admitted local activity order per peer. The LRU needs ordering,
    /// not a date or an elapsed interval. No clock reading can reorder it.
    last_active: HashMap<NodeIdBytes, AtomicU64>,
    /// Registry-local monotonically increasing activity order.
    activity_sequence: AtomicU64,
    capacity: usize,
    latest_registration: u64,
    session_changes: watch::Sender<()>,
    /// Cumulative count of frames dropped because a session channel was full.
    drops_total: Arc<AtomicU64>,
}

/// Detailed result for a per-session send attempt.
///
/// The long-standing `send_to* -> bool` API intentionally hides transport
/// details from most callers. Bulk onion/circuit diagnostics need the
/// difference though: "no live session" and "session TX queue full" have very
/// different meanings for congestion-control analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendToError {
    Missing,
    Full,
    Closed,
}

impl Default for SessionTxRegistry {
    fn default() -> Self {
        Self {
            replication: Default::default(),
            source_activity: Arc::default(),
            senders: HashMap::new(),
            last_active: HashMap::new(),
            activity_sequence: AtomicU64::new(1),
            capacity: DEFAULT_TX_QUEUE_DEPTH,
            latest_registration: 0,
            session_changes: watch::Sender::new(()),
            drops_total: Arc::new(AtomicU64::new(0)),
        }
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl SessionTxRegistry {
    /// At most one outstanding document lease per authenticated connection.
    /// Replacing the session also retires any unused challenge.
    pub fn issue_lease_challenge(&mut self, peer: &NodeIdBytes, digest: [u8; 32]) -> Option<()> {
        let start = veil_util::suspend_clock::sample()?.including_suspend;
        self.senders.get_mut(peer)?.lease_challenge = Some((digest, start));
        Some(())
    }

    pub fn consume_lease_challenge(&mut self, peer: &NodeIdBytes, digest: [u8; 32]) -> Option<u32> {
        let slot = &mut self.senders.get_mut(peer)?.lease_challenge;
        if slot.as_ref()?.0 != digest {
            return None;
        }
        let (_, start) = slot.take()?;
        let age = veil_util::suspend_clock::sample()?
            .including_suspend
            .checked_sub(start)?;
        (age < std::time::Duration::from_secs(5)).then(|| age.as_nanos().div_ceil(1_000_000) as u32)
    }

    pub fn new() -> Self {
        Self::default()
    }

    fn next_activity_order(&self) -> u64 {
        self.activity_sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_add(1))
            })
            .expect("activity sequence update always accepts")
    }

    /// Publish fresh endpoint observations for this node's own sources. The
    /// local IPC caller must validate capability, binding ownership and age.
    /// A healthy report cannot erase another local source's pressure lease.
    /// Nothing here changes neutral transit scheduling or network metadata.
    pub fn note_local_source_feedback(&self, pressured: bool, now: std::time::Instant) {
        self.source_activity.note(now);
        self.source_activity.note_feedback(pressured, now);
    }

    pub fn note_local_source_recovery_probe(
        &self,
        sampled_at: std::time::Instant,
        received_at: std::time::Instant,
    ) {
        self.source_activity
            .note_recovery_probe(sampled_at, received_at);
    }

    /// Freeze achieved source growth without contracting paid admission.
    /// The IPC caller validates ownership, original deadline and fresh health.
    pub fn note_local_source_growth_hold(
        &self,
        sampled_at: std::time::Instant,
        until: std::time::Instant,
        received_at: std::time::Instant,
    ) {
        self.source_activity.note(sampled_at);
        self.source_activity
            .note_growth_hold(sampled_at, until, received_at);
    }

    /// Keep an owned source's ordinary pieces below one typical QUIC packet
    /// while a primary is active, so a slow shared downstream FIFO need not
    /// drain a multi-packet data burst before accepting fresh primary traffic.
    pub fn local_source_segment_data_bytes(&self) -> Option<usize> {
        self.source_activity
            .active(std::time::Instant::now())
            .then_some(768)
    }

    /// Local source backpressure only. Observe the shared pacing debt without
    /// changing admission; ordinary idle/full queues retain the 1-ms retry.
    pub fn local_reliable_source_retry_delay(&self) -> std::time::Duration {
        self.source_activity
            .reliable_retry_delay(std::time::Instant::now())
    }

    /// Create with a custom per-session channel capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            replication: Default::default(),
            source_activity: Arc::default(),
            senders: HashMap::new(),
            last_active: HashMap::new(),
            activity_sequence: AtomicU64::new(1),
            capacity,
            latest_registration: 0,
            session_changes: watch::Sender::new(()),
            drops_total: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Create with a custom capacity and a shared drop counter.
    ///
    /// Pass `NodeMetrics::session_tx_drops_counter` here so that drops are
    /// visible in Prometheus metrics.
    pub fn with_capacity_and_drop_counter(capacity: usize, drops_total: Arc<AtomicU64>) -> Self {
        Self {
            replication: Default::default(),
            source_activity: Arc::default(),
            senders: HashMap::new(),
            last_active: HashMap::new(),
            activity_sequence: AtomicU64::new(1),
            capacity,
            latest_registration: 0,
            session_changes: watch::Sender::new(()),
            drops_total,
        }
    }

    /// Prune entries whose mpsc channel is closed (peer's SessionRunner
    /// exited). Called from every `&mut self` path so stale senders
    /// don't drift indefinitely under a pure read-heavy workload.
    ///
    /// Audit batch 2026-05-24 (M4): also exposed via the public wrapper
    /// [`Self::prune_closed_external`] so periodic maintenance tasks can
    /// trigger pruning on hosts with pure broadcast workloads (mesh-hub
    /// nodes where `send_to_all*` is hot but `register()` rarely fires).
    /// Without periodic pruning, closed-channel entries accumulate
    /// indefinitely on such hosts.
    fn prune_closed(&mut self) {
        let dead: Vec<NodeIdBytes> = self
            .senders
            .iter()
            .filter_map(|(k, entry)| if entry.tx.is_closed() { Some(*k) } else { None })
            .collect();
        if dead.is_empty() {
            return;
        }
        for k in dead {
            self.senders.remove(&k);
            self.last_active.remove(&k);
        }
        self.session_changes.send_replace(());
    }

    /// Public wrapper for [`Self::prune_closed`].  Returns the number
    /// of stale entries removed (for metrics / log output).  Caller must
    /// hold the outer `RwLock` write guard — that's how registry mutation
    /// is gated in the runtime.
    ///
    /// Audit batch 2026-05-24 (M4): add a periodic maintenance task in
    /// the node runtime that calls this every ~60 s so that a mesh-hub
    /// running pure-broadcast traffic never accumulates closed entries.
    pub fn prune_closed_external(&mut self) -> usize {
        let before = self.senders.len();
        self.prune_closed();
        before.saturating_sub(self.senders.len())
    }

    /// Register an unowned sender and return its outbox receiver.
    ///
    /// The caller passes the receiver to `SessionRunner`; frames pushed into
    /// the sender (stored here) are priority-tagged and drained via WRR.
    ///
    /// This compatibility API is intended for synthetic/test entries. Runtime
    /// OVL1 sessions use [`Self::try_register_directional`] so late teardown
    /// can prove ownership. The channel is bounded to `tx_queue_depth` frames;
    /// `send_to*` methods drop frames when full rather than blocking.
    pub fn register(&mut self, peer_id: impl Into<NodeId>) -> FrameOutbox {
        let peer_id = *peer_id.into().as_bytes();
        self.prune_closed();
        let (tx, mut rx) =
            frame_channel_with_source_activity(self.capacity, Arc::clone(&self.source_activity));
        self.latest_registration = NEXT_TX_REGISTRATION.fetch_add(1, Ordering::Relaxed);
        self.senders.insert(
            peer_id,
            SessionTxEntry {
                lease_challenge: None,
                retire: rx.bind_registration_retirement(peer_id, self.latest_registration),
                tx,
                owner: None,
                direct_app_chunks: false,
                ordinary_queue_pressured: AtomicBool::new(false),
                route_pressure: None,
                reduced_route_gossip: false,
                supports_reduced_route_gossip: false,
                compact_circuit_keepalive: false,
                requested_routes: Mutex::default(),
                registration: self.latest_registration,
                recent_neighbor_offers: Mutex::default(),
            },
        );
        self.last_active
            .insert(peer_id, AtomicU64::new(self.next_activity_order()));
        self.session_changes.send_replace(());
        rx
    }

    /// Register a sender tied to an OVL1 session owner. Production session
    /// teardown must use [`Self::unregister_owned`] with the same token.
    pub fn register_owned(
        &mut self,
        peer_id: impl Into<NodeId>,
        owner: SessionTxOwner,
    ) -> FrameOutbox {
        let peer_id = *peer_id.into().as_bytes();
        self.prune_closed();
        let (tx, mut rx) =
            frame_channel_with_source_activity(self.capacity, Arc::clone(&self.source_activity));
        self.latest_registration = NEXT_TX_REGISTRATION.fetch_add(1, Ordering::Relaxed);
        self.senders.insert(
            peer_id,
            SessionTxEntry {
                lease_challenge: None,
                retire: rx.bind_registration_retirement(peer_id, self.latest_registration),
                tx,
                owner: Some(owner),
                direct_app_chunks: false,
                ordinary_queue_pressured: AtomicBool::new(false),
                route_pressure: None,
                reduced_route_gossip: false,
                supports_reduced_route_gossip: false,
                compact_circuit_keepalive: false,
                requested_routes: Mutex::default(),
                registration: self.latest_registration,
                recent_neighbor_offers: Mutex::default(),
            },
        );
        self.last_active
            .insert(peer_id, AtomicU64::new(self.next_activity_order()));
        self.session_changes.send_replace(());
        rx
    }

    /// Register `peer_id` ONLY if no live session is already attached to
    /// it. Returns the new outbox receiver on success, or `None` if the
    /// peer already has a registered session.
    ///
    /// Closes the cap+dup TOCTOU race where two concurrent handshakes
    /// for the same peer both pass an `active_node_ids.contains(...)`
    /// peek and both register. The atomic check-and-insert under `&mut
    /// self` (taken via the outer `RwLock` write guard in the runtime)
    /// is the canonical commit point for "this peer has a live session";
    /// `unregister` is the canonical destroy point for these unowned entries.
    pub fn try_register_unique(&mut self, peer_id: impl Into<NodeId>) -> Option<FrameOutbox> {
        let peer_id = *peer_id.into().as_bytes();
        self.prune_closed();
        if self.senders.contains_key(&peer_id) {
            return None;
        }
        let (tx, mut rx) =
            frame_channel_with_source_activity(self.capacity, Arc::clone(&self.source_activity));
        self.latest_registration = NEXT_TX_REGISTRATION.fetch_add(1, Ordering::Relaxed);
        self.senders.insert(
            peer_id,
            SessionTxEntry {
                lease_challenge: None,
                retire: rx.bind_registration_retirement(peer_id, self.latest_registration),
                tx,
                owner: None,
                direct_app_chunks: false,
                ordinary_queue_pressured: AtomicBool::new(false),
                route_pressure: None,
                reduced_route_gossip: false,
                supports_reduced_route_gossip: false,
                compact_circuit_keepalive: false,
                requested_routes: Mutex::default(),
                registration: self.latest_registration,
                recent_neighbor_offers: Mutex::default(),
            },
        );
        self.last_active
            .insert(peer_id, AtomicU64::new(self.next_activity_order()));
        self.session_changes.send_replace(());
        Some(rx)
    }

    /// Direction-aware atomic register with deterministic dedup.
    ///
    /// **Problem**: symmetric outbound dials between two peers A and B race
    /// each other.  Both sides establish handshake successfully → both
    /// receive a "duplicate" inbound mid-completion → both reject their
    /// own inbound → BOTH sides' outbounds symmetrically get killed (peer
    /// closed our outbound = our session sees EOF).  Net: 0 surviving
    /// sessions; immediate reconnect race; loop forever.
    ///
    /// **Solution**: deterministic winner-selection based on
    /// lexicographic `node_id` ordering.  Both sides agree which
    /// underlying TCP connection survives without an explicit negotiation:
    ///
    /// * Convention: pair `(A, B)` with `hex(A) < hex(B)` keeps the
    ///   `A → B` connection.  On A's side this outbound; on B's side inbound.
    /// * Each side accepts only the session that the convention favors
    ///   and rejects the symmetric-direction one BEFORE registering.
    /// * Loser-side caller is signaled to shutdown its transport.
    ///
    /// Returns:
    /// * `Some(rx)` — accepted as the canonical session.  Caller proceeds.
    /// * `None` — caller is the loser; should `shutdown()` the stream.
    ///
    /// `evict_open_on_dedup` — when the policy would otherwise reject because an
    /// OPEN same-`peer_id` session already exists, REPLACE it instead: drop the
    /// stale sender (closing its channel ⇒ the old runner's outbox drain returns
    /// `Break` ⇒ it exits and frees its slot) and register the new one. The caller
    /// sets this ONLY for a LEARNED inbound (a NAT'd client re-dialing): such a
    /// peer only reconnects once ITS side has given up the old link, so
    /// latest-wins is correct and immediately clears an M5 zombie's tx (which
    /// otherwise blocks every reconnect until the liveness ceiling reaps it).
    ///
    /// `false` preserves strict first-wins dedup — the mesh path always passes it.
    pub fn try_register_directional(
        &mut self,
        peer_id: impl Into<NodeId>,
        local_node_id: &NodeIdBytes,
        new_is_outbound: bool,
        bypass_directional: bool,
        evict_open_on_dedup: bool,
        owner: SessionTxOwner,
    ) -> Option<FrameOutbox> {
        let peer_id = *peer_id.into().as_bytes();
        self.prune_closed();

        // Determine which direction we should keep for this peer.
        // Smaller-node_id side keeps its outbound; larger keeps its inbound.
        // Both sides reach the same conclusion (lex order is total and symmetric).
        let local_is_smaller = local_node_id.as_slice() < peer_id.as_slice();
        let we_keep_outbound = local_is_smaller;
        let new_matches_policy = we_keep_outbound == new_is_outbound;

        // Policy violation: regardless of existing state, reject — UNLESS the
        // caller flagged this connection as glare-free (`bypass_directional`).
        // The directional convention assumes BOTH peers independently attempt
        // the canonical direction; that holds only for mutually-dialing peers.
        // For one-sided connections — a node dialing a bootstrap that has no
        // prior knowledge of it, or an inbound from a peer we never dial — the
        // canonical-direction session never materialises, so enforcing the
        // policy strands the larger-node_id side at zero sessions (it observed:
        // any node whose node_id sorted after every bootstrap's node_id could
        // never join). The caller sets the bypass only in those no-glare cases,
        // so this cannot reintroduce the dedup storm E20 fixed.
        if !new_matches_policy && !bypass_directional {
            return None;
        }

        // Policy-compliant.  Accept iff no existing session OR existing
        // is stale (closed).  Don't replace a live policy-compliant
        // session — the first to register wins for that direction — UNLESS
        // `evict_open_on_dedup` (a LEARNED inbound reconnect): then the new
        // session evicts the open-but-likely-zombie one (fall through to the
        // remove+insert below; dropping the old sender exits its runner).
        if let Some(existing) = self.senders.get(&peer_id)
            && !existing.tx.is_closed()
            && !evict_open_on_dedup
        {
            return None;
        }
        // Stale entry survived prune_closed (rare race), OR we are evicting an
        // open session for a learned reconnect — remove + insert fresh.
        self.senders.remove(&peer_id);
        self.last_active.remove(&peer_id);

        let (tx, mut rx) =
            frame_channel_with_source_activity(self.capacity, Arc::clone(&self.source_activity));
        if let Some(status) = rx.local_datagram_status() {
            status.set_runner_starting(true);
        }
        self.latest_registration = NEXT_TX_REGISTRATION.fetch_add(1, Ordering::Relaxed);
        self.senders.insert(
            peer_id,
            SessionTxEntry {
                lease_challenge: None,
                retire: rx.bind_registration_retirement(peer_id, self.latest_registration),
                tx,
                owner: Some(owner),
                direct_app_chunks: false,
                ordinary_queue_pressured: AtomicBool::new(false),
                route_pressure: None,
                reduced_route_gossip: false,
                supports_reduced_route_gossip: false,
                compact_circuit_keepalive: false,
                requested_routes: Mutex::default(),
                registration: self.latest_registration,
                recent_neighbor_offers: Mutex::default(),
            },
        );
        self.last_active
            .insert(peer_id, AtomicU64::new(self.next_activity_order()));
        self.session_changes.send_replace(());
        Some(rx)
    }

    /// Remove the sender for `peer_id` regardless of ownership.
    ///
    /// Reserved for administrative force-teardown and unowned synthetic
    /// entries. Normal OVL1 runner cleanup uses [`Self::unregister_owned`].
    pub fn unregister(&mut self, peer_id: &NodeIdBytes) {
        if let Some(entry) = self.senders.remove(peer_id) {
            // Removing the map entry alone cannot close cloned producer senders.
            let _ = entry.retire.try_send(());
            self.session_changes.send_replace(());
        }
        self.last_active.remove(peer_id);
    }

    /// Remove a sender only when it still belongs to `owner`.
    ///
    /// Reconnect admission is latest-wins for learned inbound peers. It closes
    /// the old sender, installs a new one under the same stable node id, then
    /// the old runner exits asynchronously. An unconditional unregister from
    /// that old runner would otherwise delete the fresh sender and recreate the
    /// exact post-restart delivery blackout the reconnect eviction was meant to
    /// solve.
    pub fn unregister_owned(&mut self, peer_id: &NodeIdBytes, owner: &SessionTxOwner) -> bool {
        if self
            .senders
            .get(peer_id)
            .is_none_or(|entry| entry.owner.as_ref() != Some(owner))
        {
            return false;
        }
        if let Some(entry) = self.senders.remove(peer_id) {
            // Removing the map entry alone cannot close cloned producer senders.
            let _ = entry.retire.try_send(());
        }
        self.last_active.remove(peer_id);
        self.session_changes.send_replace(());
        true
    }

    /// Stamp decoder support while holding the registration write lock, and
    /// only for the session that owns that outbox. A late old handshake cannot
    /// enable a replacement's decoder capability.
    pub fn set_direct_app_chunks_owned(
        &mut self,
        peer: &NodeIdBytes,
        owner: &SessionTxOwner,
        enabled: bool,
    ) -> bool {
        let Some(entry) = self.senders.get_mut(peer) else {
            return false;
        };
        if entry.owner.as_ref() != Some(owner) {
            return false;
        }
        entry.direct_app_chunks = enabled;
        true
    }

    /// Enable pressure advisories on the exact private session whose authenticated
    /// capabilities advertised support. Replacing the session discards its state.
    pub fn enable_route_pressure_owned(&mut self, peer: &NodeIdBytes, owner: &SessionTxOwner) {
        if let Some(entry) = self.senders.get_mut(peer)
            && entry.owner.as_ref() == Some(owner)
        {
            entry.route_pressure.get_or_insert_with(Box::default);
        }
    }

    pub fn record_route_pressure(
        &self,
        peer: &NodeIdBytes,
        owner: &SessionTxOwner,
        dst: NodeIdBytes,
    ) -> bool {
        let Some(pressure) = self
            .senders
            .get(peer)
            .filter(|entry| entry.owner.as_ref() == Some(owner) && !entry.tx.is_closed())
            .and_then(|entry| entry.route_pressure.as_deref())
        else {
            return false;
        };
        veil_util::lock!(pressure).receive(dst, std::time::Instant::now())
    }

    /// Reserve the next advisory slot for this peer and destination. The caller
    /// holds the registry read lock across reservation and best-effort send.
    pub fn reserve_route_pressure_notice(&self, peer: &NodeIdBytes, dst: NodeIdBytes) -> bool {
        let Some(pressure) = self
            .senders
            .get(peer)
            .filter(|entry| !entry.tx.is_closed())
            .and_then(|entry| entry.route_pressure.as_deref())
        else {
            return false;
        };
        veil_util::lock!(pressure).reserve_notice(dst, std::time::Instant::now())
    }

    /// Bind the authenticated preference and support to this connection.
    pub fn set_route_gossip_owned(
        &mut self,
        peer: &NodeIdBytes,
        owner: &SessionTxOwner,
        reduced: bool,
        supported: bool,
    ) -> bool {
        let Some(entry) = self.senders.get_mut(peer) else {
            return false;
        };
        if entry.owner.as_ref() != Some(owner) {
            return false;
        }
        entry.reduced_route_gossip = reduced;
        entry.supports_reduced_route_gossip = supported;
        true
    }

    /// Bind compact circuit keepalive support to the authenticated TX entry.
    pub fn set_compact_circuit_keepalive_owned(
        &mut self,
        peer: &NodeIdBytes,
        owner: &SessionTxOwner,
        supported: bool,
    ) -> bool {
        let Some(entry) = self.senders.get_mut(peer) else {
            return false;
        };
        if entry.owner.as_ref() != Some(owner) {
            return false;
        }
        entry.compact_circuit_keepalive = supported;
        true
    }

    /// Whether this live connection supports compact circuit keepalives.
    pub fn supports_compact_circuit_keepalive(&self, peer: &NodeIdBytes) -> bool {
        self.senders
            .get(peer)
            .is_some_and(|entry| entry.compact_circuit_keepalive && !entry.tx.is_closed())
    }

    /// Whether this live session's authenticated peer can honor a reduced feed.
    pub fn supports_reduced_route_gossip(&self, peer: &NodeIdBytes) -> bool {
        self.senders
            .get(peer)
            .is_some_and(|entry| entry.supports_reduced_route_gossip && !entry.tx.is_closed())
    }

    /// Whether a live peer receives unsolicited routes about other nodes.
    pub fn receives_route_gossip(&self, peer: &NodeIdBytes) -> bool {
        self.senders
            .get(peer)
            .is_some_and(|entry| !entry.reduced_route_gossip && !entry.tx.is_closed())
    }

    /// Whether the live authenticated peer requested the reduced feed.
    pub fn requests_reduced_route_gossip(&self, peer: &NodeIdBytes) -> bool {
        self.senders
            .get(peer)
            .is_some_and(|entry| entry.reduced_route_gossip && !entry.tx.is_closed())
    }

    /// Allow updates for an in-flight query without recording it as a route
    /// until a positive answer or announcement is actually sent to the peer.
    pub fn note_route_request(
        &self,
        peer: &NodeIdBytes,
        target: NodeIdBytes,
        track_full_feed_peer: bool,
    ) {
        if let Some(entry) = self
            .senders
            .get(peer)
            .filter(|entry| track_full_feed_peer || entry.reduced_route_gossip)
        {
            entry
                .requested_routes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .note_request(target, Instant::now());
        }
    }

    /// A peer can cache the route delivered in an on-demand response. Remember
    /// that destination until this session ends so future updates reach it.
    /// The local history remains bounded and preserves withdrawals for
    /// admitted routes. A non-serving leaf also tracks requests from peers
    /// that normally receive gossip.
    pub fn send_route_response_to(
        &self,
        peer: &NodeIdBytes,
        target: NodeIdBytes,
        bytes: Vec<u8>,
        track_full_feed_peer: bool,
    ) -> bool {
        let Some(entry) = self.senders.get(peer) else {
            return false;
        };
        if !track_full_feed_peer && !entry.reduced_route_gossip {
            return self.send_to(peer, INTERACTIVE, bytes);
        }
        let mut requested = entry
            .requested_routes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !self.send_to(peer, INTERACTIVE, bytes) {
            return false;
        }
        requested.note_delivery(target);
        true
    }

    /// Capability and sender are read in one registry snapshot.
    pub fn get_direct_app_chunk_sender(&self, peer: &NodeIdBytes) -> Option<&FrameSender> {
        self.senders
            .get(peer)
            .filter(|entry| entry.direct_app_chunks && !entry.tx.is_closed())
            .map(|entry| &entry.tx)
    }

    /// Get a reference to the sender channel for `peer_id`, skipping
    /// closed-channel stragglers that `prune_closed` hasn't reached yet.
    /// Without this filter the outbound-reconnect loop would observe a
    /// dead session as live and skip recovery indefinitely.
    pub fn get_sender(&self, peer_id: &NodeIdBytes) -> Option<&FrameSender> {
        self.senders
            .get(peer_id)
            .filter(|entry| !entry.tx.is_closed())
            .map(|entry| &entry.tx)
    }

    /// Set of node_ids with currently-registered live sessions. Used
    /// by gateway-failover to pick a gateway that has a live session.
    /// Skips closed-channel stragglers (same lazy-cleanup invariant as
    /// `get_sender`).
    pub fn active_node_ids(&self) -> std::collections::HashSet<NodeIdBytes> {
        self.senders
            .iter()
            .filter_map(|(k, entry)| {
                if !entry.tx.is_closed() {
                    Some(*k)
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn has_at_least_live_peers(&self, count: usize) -> bool {
        count == 0
            || self
                .senders
                .values()
                .filter(|entry| !entry.tx.is_closed())
                .nth(count - 1)
                .is_some()
    }

    /// Cheap O(1) presence check for a single peer. Called by the
    /// outbound reconnect loop to avoid initiating a duplicate session
    /// race when an inbound session already exists. Skips closed-channel
    /// stragglers so the loop doesn't gate recovery on a dead session.
    pub fn has_session(&self, peer_id: &NodeIdBytes) -> bool {
        self.senders
            .get(peer_id)
            .is_some_and(|entry| !entry.tx.is_closed())
    }

    /// Origin route selection can avoid committing lossy cells to an ordered
    /// stream. This is local link state, not a peer service or priority hint.
    pub fn has_datagram_transport(&self, peer_id: &NodeIdBytes) -> bool {
        self.get_sender(peer_id)
            .is_some_and(FrameSender::has_datagram_transport)
    }

    pub fn has_neutral_forward_datagram_transport(&self, peer_id: &NodeIdBytes) -> bool {
        self.get_sender(peer_id)
            .is_some_and(FrameSender::has_neutral_forward_datagram_transport)
    }

    /// Send `bytes` to every registered session at `INTERACTIVE` priority.
    ///
    /// `bytes` is an `Arc<[u8]>` so the payload is shared across sessions
    /// without copying. Silently drops entries whose receiver has been closed.
    pub fn send_to_all(&self, bytes: veil_bufpool::PooledShared) {
        self.send_to_all_with_priority(INTERACTIVE, bytes);
    }

    /// Send `bytes` to every registered session at the specified priority.
    ///
    /// `&self` so concurrent broadcasts share the read lock. Frames are
    /// dropped (not the session) when a channel is full. Closed channels
    /// are skipped silently — eviction is lazy via `prune_closed` at the
    /// next write-lock op.
    pub fn send_to_all_with_priority(&self, priority: u8, bytes: veil_bufpool::PooledShared) {
        for entry in self.senders.values() {
            match entry.tx.try_send((priority, bytes.clone())) {
                Ok(_) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.drops_total.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // Lazy cleanup — next write-lock op prunes.
                }
            }
        }
    }

    /// Send `bytes` to a specific peer at the given priority.
    ///
    /// Returns `false` if the peer is not registered, the channel is closed
    /// or the channel is full (frame is dropped on overflow).
    pub fn send_to(&self, peer_id: &NodeIdBytes, priority: u8, bytes: Vec<u8>) -> bool {
        // Bridge for legacy Vec-producing call sites — wraps without
        // copy but bypasses pool reuse on drop. Prefer `send_to_arc`
        // when the caller already holds a `PooledShared`.
        self.send_to_result(peer_id, priority, bytes).is_ok()
    }

    /// Queue a peer-discovery hint once per session in a short churn burst.
    /// A previously queued hint counts toward the same sample size. New
    /// addresses and fresh sessions can always get their first copy immediately.
    pub fn send_neighbor_offer(
        &self,
        peer: &NodeIdBytes,
        offered_node: NodeIdBytes,
        offered_transport: &str,
        frame: impl FnOnce() -> Vec<u8>,
    ) -> bool {
        let Some(entry) = self.senders.get(peer).filter(|entry| !entry.tx.is_closed()) else {
            return false;
        };
        let transport = blake3::hash(offered_transport.as_bytes());
        let mut recent = entry
            .recent_neighbor_offers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        recent.retain(|stamp| now.duration_since(stamp.sent_at) < NEIGHBOR_OFFER_REPEAT_INTERVAL);
        if recent
            .iter()
            .any(|stamp| stamp.node == offered_node && stamp.transport == transport)
        {
            return true;
        }
        if !self.send_to(peer, INTERACTIVE, frame()) {
            return false;
        }
        recent.retain(|stamp| stamp.node != offered_node);
        if recent.len() >= MAX_RECENT_NEIGHBOR_OFFERS {
            recent.remove(0);
        }
        recent.push(NeighborOfferStamp {
            node: offered_node,
            transport,
            sent_at: now,
        });
        true
    }

    /// Queue this node's OWN best-effort background publication. Uniformly
    /// paced across neighbors, with bounded memory/age and weak task ownership.
    /// Returns local queue admission, not remote delivery. Ordinary routing,
    /// responses and transit use their existing send APIs.
    pub fn send_local_replication(
        registry: &Arc<RwLock<Self>>,
        peer_id: NodeIdBytes,
        bytes: Vec<u8>,
    ) -> bool {
        Self::enqueue_local_replication(registry, peer_id, None, None, bytes)
    }

    /// Publish the latest value of a locally owned DHT record. If the same
    /// destination and key are still queued, update that slot before it is sent.
    pub fn send_latest_local_replication(
        registry: &Arc<RwLock<Self>>,
        peer_id: NodeIdBytes,
        key: [u8; 32],
        generation: u64,
        bytes: Vec<u8>,
    ) -> bool {
        Self::enqueue_local_replication(registry, peer_id, None, Some((key, generation)), bytes)
    }

    /// A placement offer belongs to the registration the tracker recorded.
    /// Its successor will receive its own repair if it needs a copy.
    pub fn send_local_replication_for_registration(
        registry: &Arc<RwLock<Self>>,
        peer_id: NodeIdBytes,
        registration: u64,
        bytes: Vec<u8>,
    ) -> Option<LocalReplicationReceipt> {
        let receipt = LocalReplicationReceipt::new();
        Self::enqueue_local_replication(
            registry,
            peer_id,
            Some((registration, receipt.guard())),
            None,
            bytes,
        )
        .then_some(receipt)
    }

    fn enqueue_local_replication(
        registry: &Arc<RwLock<Self>>,
        peer_id: NodeIdBytes,
        registration: Option<(u64, ReplicationCompletion)>,
        publication: Option<([u8; 32], u64)>,
        bytes: Vec<u8>,
    ) -> bool {
        let guard = registry.read().unwrap_or_else(|p| p.into_inner());
        let Some(live) = guard.live_registration(&peer_id) else {
            return false;
        };
        if registration
            .as_ref()
            .is_some_and(|(expected, _)| *expected != live)
        {
            return false;
        }
        let accepted = guard.replication.enqueue(
            Arc::downgrade(registry),
            peer_id,
            registration,
            publication,
            bytes,
            Arc::clone(&guard.drops_total),
        );
        if !accepted {
            guard.drops_total.fetch_add(1, Ordering::Relaxed);
        }
        accepted
    }

    /// Send only while `owner` still holds this peer's slot.
    ///
    /// A `peer_id` is a SLOT, and a reconnect gives it to a new session. A
    /// detached task that addresses by peer id alone therefore keeps writing
    /// after the session it belongs to is gone — into its successor, which has
    /// its own task doing the same thing. The owner token is what tells the
    /// two apart, and it is the same one `unregister_owned` already uses
    /// (report27 V19).
    ///
    /// `Missing` covers both "no slot" and "the slot is somebody else's": to a
    /// caller holding a token that no longer owns anything, the two are the
    /// same fact.
    pub fn send_to_owned_result(
        &self,
        peer_id: &NodeIdBytes,
        owner: &SessionTxOwner,
        priority: u8,
        bytes: Vec<u8>,
    ) -> Result<(), SendToError> {
        if self
            .senders
            .get(peer_id)
            .is_none_or(|entry| entry.owner.as_ref() != Some(owner))
        {
            return Err(SendToError::Missing);
        }
        self.send_to_result(peer_id, priority, bytes)
    }

    /// Detailed sibling of [`Self::send_to`] for diagnostics-sensitive callers.
    pub fn send_to_result(
        &self,
        peer_id: &NodeIdBytes,
        priority: u8,
        bytes: Vec<u8>,
    ) -> Result<(), SendToError> {
        self.send_to_arc_result(
            peer_id,
            priority,
            veil_bufpool::pooled_shared_from_vec(bytes),
        )
    }

    /// Enqueue bounded-lifetime local work while preserving activity/accounting.
    /// An expired best-effort cell is discarded without declaring route failure.
    pub fn send_to_before_result(
        &self,
        peer_id: &NodeIdBytes,
        priority: u8,
        bytes: Vec<u8>,
        expires_at: std::time::Instant,
    ) -> Result<(), SendToError> {
        if std::time::Instant::now() >= expires_at {
            return Ok(());
        }
        let sender = self.get_sender(peer_id).ok_or(SendToError::Missing)?;
        if sender.is_closed() {
            return Err(SendToError::Closed);
        }
        crate::frame_diag::note_outbound(peer_id, &bytes, "tx_registry");
        crate::frame_diag::note_chunk_frame("relay_enqueue", &bytes);
        if sender.try_send_before(
            (priority, veil_bufpool::pooled_shared_from_vec(bytes)),
            expires_at,
        ) {
            if let Some(ts) = self.last_active.get(peer_id) {
                ts.fetch_max(self.next_activity_order(), Ordering::Relaxed);
            }
            Ok(())
        } else if std::time::Instant::now() >= expires_at {
            Ok(())
        } else if sender.is_closed() {
            Err(SendToError::Closed)
        } else {
            self.drops_total.fetch_add(1, Ordering::Relaxed);
            Err(SendToError::Full)
        }
    }

    /// `PooledShared`-shaped sibling [`send_to`] for fan-out call
    /// sites that already hold a shared frame buffer (gossip, mailbox
    /// replica fan-out, dispatcher relay). Avoids the `to_vec + Vec →
    /// Pool` round-trip that would allocate a fresh buffer per recipient.
    ///
    /// `&self` so concurrent sends to different peers run in parallel
    /// under the outer `RwLock` read guard; the only serialization point
    /// is the lock-free tokio mpsc per-channel.
    pub fn send_to_arc(
        &self,
        peer_id: &NodeIdBytes,
        priority: u8,
        frame: veil_bufpool::PooledShared,
    ) -> bool {
        self.send_to_arc_result(peer_id, priority, frame).is_ok()
    }

    /// Detailed sibling of [`Self::send_to_arc`].
    pub fn send_to_arc_result(
        &self,
        peer_id: &NodeIdBytes,
        priority: u8,
        frame: veil_bufpool::PooledShared,
    ) -> Result<(), SendToError> {
        self.send_to_arc_with_carrier(peer_id, priority, frame, None)
    }

    /// Warm a source-only channel without enqueueing any user/control frame.
    pub fn request_local_datagram_channel(
        &self,
        peer_id: &NodeIdBytes,
        local_lane: u8,
    ) -> crate::LocalDatagramChannelState {
        self.senders
            .get(peer_id)
            .map_or(crate::LocalDatagramChannelState::Unsupported, |entry| {
                entry.tx.request_local_datagram_channel(local_lane)
            })
    }

    /// Local endpoint readiness only; never a relay role or service request.
    pub fn refresh_local_datagram_channel(
        &self,
        peer_id: &NodeIdBytes,
        local_lane: u8,
    ) -> crate::LocalDatagramChannelState {
        self.senders
            .get(peer_id)
            .map_or(crate::LocalDatagramChannelState::Unsupported, |entry| {
                entry.tx.refresh_local_datagram_channel(local_lane)
            })
    }

    /// Local endpoint readiness only; never a relay role or service request.
    pub fn local_datagram_channel_state(
        &self,
        peer_id: &NodeIdBytes,
        local_lane: u8,
    ) -> crate::LocalDatagramChannelState {
        self.get_sender(peer_id)
            .map_or(crate::LocalDatagramChannelState::Unsupported, |sender| {
                sender.local_datagram_channel_state(local_lane)
            })
    }

    /// A circuit return transport is local metadata in the SAME neutral FIFO.
    /// It cannot reserve source ingress, change priority or bypass its budget.
    pub fn send_to_on_carrier_result(
        &self,
        peer_id: &NodeIdBytes,
        frame: Vec<u8>,
        carrier: veil_anonymity::circuit_carrier::Carrier,
    ) -> Result<(), SendToError> {
        self.send_to_arc_with_carrier(
            peer_id,
            INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(frame),
            Some(carrier),
        )
    }

    /// Reserve recoverable source admission before constructing a sealed
    /// frame. The synchronous builder must not re-enter this registry. This
    /// preserves normal activity, diagnostics and queue-rejection accounting.
    pub fn send_recoverable_with_result<E>(
        &self,
        peer_id: &NodeIdBytes,
        expected_len: usize,
        build: impl FnOnce() -> Result<veil_bufpool::PooledShared, E>,
    ) -> Result<(), BuildSendError<E>> {
        let entry = self
            .senders
            .get(peer_id)
            .ok_or(BuildSendError::Queue(SendToError::Missing))?;
        let result = entry.tx.try_send_recoverable_with(expected_len, || {
            let frame = build()?;
            crate::frame_diag::note_outbound(peer_id, &frame, "tx_registry");
            crate::frame_diag::note_chunk_frame("relay_enqueue", &frame);
            Ok(frame)
        });
        // On Full the builder did not run and the producer retains the cell.
        // Counting each retry as a discarded frame reports fictitious loss
        // (and emits repeated warnings) during deliberate pacing.
        if result.is_ok()
            && let Some(ts) = self.last_active.get(peer_id)
        {
            ts.fetch_max(self.next_activity_order(), Ordering::Relaxed);
        }
        result
    }

    fn note_queue_full(&self, peer_id: &NodeIdBytes) {
        // LIMIT: the per-session TX channel (depth = self.capacity) is
        // full, so this frame is silently dropped — the caller only sees
        // a `false` return, never a reason. This is a prime bulk-transfer
        // loss source (a fast sender outruns the peer's drain). Surface
        // it: debug per drop, throttled warn so it's visible but not a
        // flood.
        let n = self.drops_total.fetch_add(1, Ordering::Relaxed) + 1;
        log::debug!(
            "LIMIT tx_queue: session TX channel FULL — frame dropped \
             (peer {}, cap {}, total_drops {})",
            veil_util::hex_short(peer_id),
            self.capacity,
            n,
        );
        if n.is_power_of_two() || n.is_multiple_of(1000) {
            log::warn!(
                "LIMIT tx_queue: {} frames dropped on full session \
                 channels (cap {}); latest peer {}",
                n,
                self.capacity,
                veil_util::hex_short(peer_id),
            );
        }
    }

    fn send_to_arc_with_carrier(
        &self,
        peer_id: &NodeIdBytes,
        priority: u8,
        frame: veil_bufpool::PooledShared,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> Result<(), SendToError> {
        crate::frame_diag::note_outbound(peer_id, &frame, "tx_registry");
        crate::frame_diag::note_chunk_frame("relay_enqueue", &frame);
        let observation = crate::opaque_forward_trace::queue_admission(peer_id, &frame);
        let Some(entry) = self.senders.get(peer_id) else {
            if let Some(observation) = observation {
                observation.finish(&Err(SendToError::Missing), 0);
            }
            return Err(SendToError::Missing);
        };
        let tx = &entry.tx;
        let queued = match carrier {
            Some(carrier) => tx
                .try_send_on_carrier(frame, carrier)
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(envelope) => {
                        mpsc::error::TrySendError::Full(envelope.frame)
                    }
                    mpsc::error::TrySendError::Closed(envelope) => {
                        mpsc::error::TrySendError::Closed(envelope.frame)
                    }
                }),
            None => tx.try_send((priority, frame)),
        };
        let result = match queued {
            Ok(_) => {
                if let Some(ts) = self.last_active.get(peer_id) {
                    ts.fetch_max(self.next_activity_order(), Ordering::Relaxed);
                }
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.note_queue_full(peer_id);
                Err(SendToError::Full)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                // Stale entry — closed receiver. Cleanup deferred to next
                // write-lock op (prune_closed).
                Err(SendToError::Closed)
            }
        };
        if let Some(observation) = observation {
            observation.finish(&result, entry.registration);
        }
        result
    }

    /// Send `bytes` to every registered session **except** `exclude_peer` at `INTERACTIVE` priority.
    ///
    /// Used for gossip broadcasts so the originating peer does not receive its own announcement.
    pub fn send_to_all_except(
        &self,
        exclude_peer: &NodeIdBytes,
        bytes: veil_bufpool::PooledShared,
    ) {
        self.send_to_all_except_with_priority(exclude_peer, INTERACTIVE, bytes);
    }

    /// Send `bytes` to every registered session **except** `exclude_peer` at the given priority.
    ///
    /// Allows callers to explicitly classify gossip traffic (e.g. routing
    /// announcements use `BACKGROUND`; control keepalives use `REALTIME`).
    pub fn send_to_all_except_with_priority(
        &self,
        exclude_peer: &NodeIdBytes,
        priority: u8,
        bytes: veil_bufpool::PooledShared,
    ) {
        self.send_to_matching(priority, bytes, |peer, _| peer != exclude_peer);
    }

    /// Send `bytes` to every registered session except TWO peers.
    ///
    /// Exists for gossip forwarding, which must skip both the peer the frame
    /// arrived from AND the node the frame is about: a route announcement
    /// forwarded back to its own origin tells that node how to reach itself,
    /// which is never useful and cost a measured 14% of all announcements a
    /// phone received. The single-exclusion form above cannot express it.
    pub fn send_to_all_except_two_with_priority(
        &self,
        exclude_a: &NodeIdBytes,
        exclude_b: &NodeIdBytes,
        priority: u8,
        bytes: veil_bufpool::PooledShared,
    ) {
        self.send_to_matching(priority, bytes, |peer, _| {
            peer != exclude_a && peer != exclude_b
        });
    }

    /// Forward a route search to peers that offer discovery and to any
    /// reduced-feed peer that is the destination or a known next hop.
    pub fn forward_route_request(
        &self,
        ingress: &NodeIdBytes,
        target: &NodeIdBytes,
        known_hops: &[NodeIdBytes],
        priority: u8,
        bytes: veil_bufpool::PooledShared,
    ) {
        self.send_to_matching(priority, bytes, |peer, entry| {
            peer != ingress
                && (!entry.reduced_route_gossip || peer == target || known_hops.contains(peer))
        });
    }

    /// Send a route change to peers that queried this destination and, for
    /// routes previously announced as gossip, to those taking the full feed.
    pub fn send_route_gossip_except(
        &self,
        origin: &NodeIdBytes,
        excluded: &[NodeIdBytes],
        audience: RouteUpdateAudience,
        kind: RouteUpdateKind,
        priority: u8,
        bytes: veil_bufpool::PooledShared,
    ) {
        let now = Instant::now();
        for (peer, entry) in &self.senders {
            if excluded.contains(peer) {
                continue;
            }
            if matches!(audience, RouteUpdateAudience::FullFeedAndRequesters)
                && !entry.reduced_route_gossip
            {
                self.enqueue_broadcast(entry, priority, &bytes);
                continue;
            }
            let mut requested = entry
                .requested_routes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if requested.tracks(origin, now)
                && self.enqueue_broadcast(entry, priority, &bytes)
                && matches!(kind, RouteUpdateKind::Announcement)
            {
                requested.note_delivery(*origin);
            }
        }
    }

    fn send_to_matching(
        &self,
        priority: u8,
        bytes: veil_bufpool::PooledShared,
        eligible: impl Fn(&NodeIdBytes, &SessionTxEntry) -> bool,
    ) {
        for (peer_id, entry) in &self.senders {
            if !eligible(peer_id, entry) {
                continue;
            }
            self.enqueue_broadcast(entry, priority, &bytes);
        }
    }

    fn enqueue_broadcast(
        &self,
        entry: &SessionTxEntry,
        priority: u8,
        bytes: &veil_bufpool::PooledShared,
    ) -> bool {
        match entry.tx.try_send((priority, bytes.clone())) {
            Ok(_) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.drops_total.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }

    /// Node-ids of all currently registered live sessions. Skips
    /// closed-channel stragglers (lazy-cleanup invariant).
    pub fn peer_ids(&self) -> Vec<NodeIdBytes> {
        self.senders
            .iter()
            .filter_map(|(k, entry)| {
                if !entry.tx.is_closed() {
                    Some(*k)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Lifetime witness for this peer's current live TX entry. A delayed exit
    /// of an older runner does not change it; accepted replacement does.
    pub fn live_registration(&self, peer: &NodeIdBytes) -> Option<u64> {
        self.senders
            .get(peer)
            .filter(|entry| !entry.tx.is_closed())
            .map(|entry| entry.registration)
    }

    pub(crate) fn latest_registration(&self) -> u64 {
        self.latest_registration
    }

    /// Wake local maintenance when a session is registered, replaced or removed.
    pub fn subscribe_session_changes(&self) -> watch::Receiver<()> {
        self.session_changes.subscribe()
    }

    /// Is this exact authenticated session still the live owner? Callers that
    /// use this to replace an entry must retain the registry write lock across
    /// both this check and registration so a newer owner cannot interleave.
    pub fn owns_live_session(&self, peer: &NodeIdBytes, owner: &SessionTxOwner) -> bool {
        self.senders
            .get(peer)
            .is_some_and(|entry| entry.owner.as_ref() == Some(owner) && !entry.tx.is_closed())
    }

    /// Sorted live registrations for maintenance replication. Reconnects to
    /// the same peer change this witness; queue traffic and rejected duplicate
    /// admission do not. It neither holds sender handles nor includes stale
    /// closed entries, and carries no protocol metadata.
    pub fn live_registration_snapshot(&self) -> Vec<(NodeIdBytes, u64)> {
        let mut entries: Vec<_> = self.live_registrations().collect();
        entries.sort_unstable();
        entries
    }

    /// Iterate over live peers and their current registration witnesses.
    pub fn live_registrations(&self) -> impl Iterator<Item = (NodeIdBytes, u64)> + '_ {
        self.senders
            .iter()
            .filter(|(_, entry)| !entry.tx.is_closed())
            .map(|(peer, entry)| (*peer, entry.registration))
    }

    pub fn len(&self) -> usize {
        self.senders.len()
    }

    pub fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }

    /// Total frames currently queued across all sessions.
    ///
    /// Computed as `capacity − remaining_capacity` per channel.
    /// Used by the congestion monitor to track TX queue pressure.
    pub fn total_queued(&self) -> usize {
        self.senders.values().map(|entry| entry.tx.queued()).sum()
    }

    /// Local queue pressure for one registered peer. A resolver may avoid
    /// repeating a request whose original could still be waiting locally.
    pub fn queued_for(&self, peer: &NodeIdBytes) -> Option<usize> {
        self.senders.get(peer).map(|entry| entry.tx.queued())
    }

    pub fn relay_pressured(
        &self,
        peer: &NodeIdBytes,
        ordered: bool,
        dst: Option<&NodeIdBytes>,
    ) -> Option<bool> {
        let entry = self.senders.get(peer)?;
        if let (Some(pressure), Some(dst)) = (entry.route_pressure.as_deref(), dst)
            && !entry.tx.is_closed()
            && veil_util::lock!(pressure).is_pressured(dst, std::time::Instant::now())
        {
            return Some(true);
        }
        let (queued, capacity) = entry.tx.ordinary_queue_occupancy()?;
        let high = (capacity - capacity / 4).min(RELAY_PRESSURE_HIGH_FRAMES);
        let low = (capacity / 4).min(RELAY_PRESSURE_LOW_FRAMES);
        let was_pressured = entry.ordinary_queue_pressured.load(Ordering::Relaxed);
        let pressured = if was_pressured {
            queued > low
        } else {
            queued >= high
        };
        if pressured != was_pressured {
            entry
                .ordinary_queue_pressured
                .store(pressured, Ordering::Relaxed);
        }
        Some(pressured || (ordered && entry.tx.ordered_writer_pressured()))
    }

    /// An upstream advisory represents present pressure. A downstream report
    /// may be passed on while fresh. The longer local recovery schedule must
    /// not turn a paced trial at an upstream relay into repeated feedback.
    pub fn relay_notice_pressured(&self, peer: &NodeIdBytes, dst: &NodeIdBytes) -> bool {
        self.relay_pressured(peer, true, None) == Some(true)
            || self
                .senders
                .get(peer)
                .filter(|entry| !entry.tx.is_closed())
                .and_then(|entry| entry.route_pressure.as_deref())
                .is_some_and(|pressure| {
                    veil_util::lock!(pressure).recently_reported(dst, std::time::Instant::now())
                })
    }

    /// Return a clear fallback's index when the preferred hop has outbound
    /// pressure. Ordered sends can account for both the current writer and
    /// a downstream advisory for the destination.
    pub fn unpressured_relay_alternative(
        &self,
        ordered_hops: &[NodeIdBytes],
        ordered: bool,
        dst: Option<&NodeIdBytes>,
    ) -> Option<usize> {
        let [preferred, fallbacks @ ..] = ordered_hops else {
            return None;
        };
        if fallbacks.is_empty() || self.relay_pressured(preferred, ordered, dst) != Some(true) {
            return None;
        }
        fallbacks
            .iter()
            .position(|peer| self.relay_pressured(peer, ordered, dst) == Some(false))
            .map(|index| index + 1)
    }

    /// Keep the clear fallback directly behind a paced trial. If there is
    /// no clear fallback, the normal route order remains available.
    pub fn relay_order(
        &self,
        hops: &[NodeIdBytes],
        ordered: bool,
        dst: Option<&NodeIdBytes>,
        wire_bytes: usize,
    ) -> RelayOrder {
        let Some(fallback) = self.unpressured_relay_alternative(hops, ordered, dst) else {
            return RelayOrder::default();
        };
        let preferred = &hops[0];
        let trial = if ordered
            && let Some(dst) = dst
            && self.relay_pressured(preferred, true, None) == Some(false)
            && let Some(pressure) = self
                .senders
                .get(preferred)
                .and_then(|entry| entry.route_pressure.as_deref())
        {
            veil_util::lock!(pressure).reserve_trial(dst, std::time::Instant::now(), wire_bytes)
        } else {
            false
        };
        RelayOrder::new(fallback, trial)
    }

    /// Evict the `n` least-recently-active sessions to free memory.
    /// Drops the mpsc sender for the least recently used sessions. Reads
    /// local activity order via `AtomicU64::load` so it observes whatever
    /// the hot send path has recorded without contention. Returns the count evicted.
    pub fn evict_lru(&mut self, n: usize) -> usize {
        self.prune_closed();
        if n == 0 || self.senders.is_empty() {
            return 0;
        }
        let mut by_activity: Vec<(NodeIdBytes, u64)> = self
            .last_active
            .iter()
            .filter(|(id, _)| self.senders.contains_key(*id))
            .map(|(id, ts)| (*id, ts.load(Ordering::Relaxed)))
            .collect();
        by_activity.sort_by_key(|(_, ts)| *ts);
        let mut evicted = 0;
        for (peer_id, _) in by_activity.into_iter().take(n) {
            self.senders.remove(&peer_id);
            self.last_active.remove(&peer_id);
            evicted += 1;
        }
        if evicted != 0 {
            self.session_changes.send_replace(());
        }
        evicted
    }

    /// Worst-case memory bound for capacity planning. Returns
    /// `active_sessions × (capacity + reserved_capacity) × AVG_FRAME_BYTES`, where
    /// `AVG_FRAME_BYTES = 16 KiB` reflects a typical encrypted IPC chunk
    /// (frame header + ChaCha20-Poly1305 ciphertext for a ~12 KiB
    /// plaintext). Real frames range from ~64 B keepalives to ~60 KiB
    /// DATA — this metric treats every slot as a peak-size frame so
    /// operators tracking RSS-budget headroom get an honest upper
    /// envelope.
    pub fn estimated_memory(&self) -> usize {
        const AVG_FRAME_BYTES: usize = 16 * 1024;
        // saturating_mul chain — defends overflow if some future code
        // grows `capacity` to a huge value.
        self.senders
            .len()
            .saturating_mul(
                self.capacity
                    .saturating_add(self.capacity.min(crate::frame_outbox::RESERVED_QUEUE_DEPTH)),
            )
            .saturating_mul(AVG_FRAME_BYTES)
    }
}

#[cfg(test)]
#[path = "tx_registry_admission_trace_tests.rs"]
mod admission_trace_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn unanswered_route_requests_cannot_enable_full_gossip() {
        let peer = [1; 32];
        let owner = [2; 32];
        let delivered = [3; 32];
        let requesting = [4; 32];
        let dropped = [5; 32];
        let unrelated = [6; 32];
        let mut registry = SessionTxRegistry::with_capacity(1);
        let mut receiver = registry.register_owned(peer, owner);
        assert!(registry.set_route_gossip_owned(&peer, &owner, true, false));
        let send_update = |target, kind| {
            registry.send_route_gossip_except(
                &target,
                &[],
                RouteUpdateAudience::FullFeedAndRequesters,
                kind,
                INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(vec![9]),
            );
        };

        assert!(registry.send_route_response_to(&peer, delivered, vec![1], false));
        registry.note_route_request(&peer, dropped, false);
        send_update(dropped, RouteUpdateKind::Announcement);
        assert_eq!(&receiver.try_recv().unwrap().1[..], &[1]);
        assert!(receiver.try_recv().is_err());

        for i in 0..=MAX_REQUESTED_ROUTES as u32 {
            let mut target = [0; 32];
            target[..4].copy_from_slice(&i.to_be_bytes());
            registry.note_route_request(&peer, target, false);
        }
        send_update(unrelated, RouteUpdateKind::Announcement);
        assert!(receiver.try_recv().is_err());

        tokio::time::advance(ROUTE_REQUEST_INTEREST_TTL).await;
        send_update(dropped, RouteUpdateKind::Withdrawal);
        assert!(receiver.try_recv().is_err());
        registry.note_route_request(&peer, requesting, false);
        send_update(requesting, RouteUpdateKind::Announcement);
        receiver.try_recv().unwrap();

        tokio::time::advance(ROUTE_REQUEST_INTEREST_TTL).await;
        for origin in [delivered, requesting] {
            send_update(origin, RouteUpdateKind::Withdrawal);
            receiver.try_recv().unwrap();
        }
        send_update(unrelated, RouteUpdateKind::Withdrawal);
        assert!(receiver.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn long_route_history_preserves_withdrawals_without_enabling_the_full_feed() {
        let peer = [0xb1; 32];
        let owner = [0xb2; 32];
        let mut registry = SessionTxRegistry::with_capacity(1);
        let mut receiver = registry.register_owned(peer, owner);
        assert!(registry.set_route_gossip_owned(&peer, &owner, true, false));

        let target = |index: usize| {
            let mut target = [0xa1; 32];
            target[..8].copy_from_slice(&(index as u64).to_be_bytes());
            target
        };
        let send_update = |origin, kind| {
            registry.send_route_gossip_except(
                &origin,
                &[],
                RouteUpdateAudience::FullFeedAndRequesters,
                kind,
                INTERACTIVE,
                veil_bufpool::pooled_shared_from_vec(vec![9]),
            );
        };

        let pending = target(ROUTE_HISTORY_CAPACITY + 2048);
        registry.note_route_request(&peer, pending, false);
        for i in 0..ROUTE_HISTORY_CAPACITY {
            assert!(registry.send_route_response_to(&peer, target(i), vec![1], false));
            assert_eq!(&receiver.try_recv().unwrap().1[..], &[1]);
        }
        send_update(pending, RouteUpdateKind::Announcement);
        assert_eq!(&receiver.try_recv().unwrap().1[..], &[9]);

        for i in 0..ROUTE_HISTORY_CAPACITY {
            send_update(target(i), RouteUpdateKind::Withdrawal);
            assert_eq!(&receiver.try_recv().unwrap().1[..], &[9]);
        }
        let unrelated = (ROUTE_HISTORY_CAPACITY..ROUTE_HISTORY_CAPACITY + 1024)
            .filter(|&i| {
                send_update(target(i), RouteUpdateKind::Announcement);
                receiver.try_recv().is_ok()
            })
            .count();
        assert!(
            unrelated < 30,
            "unexpected gossip for {unrelated} unrelated routes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn neighbor_offer_churn_deduplicates_only_admitted_hints_on_the_same_session() {
        let peer = [2; 32];
        let offered = [3; 32];
        let mut registry = SessionTxRegistry::with_capacity(1);
        let mut receiver = registry.register(peer);
        let original = "tcp://10.0.0.1:9000";
        let changed = "tcp://10.0.0.2:9000";
        assert!(registry.send_to(&peer, INTERACTIVE, vec![0]));
        assert!(!registry.send_neighbor_offer(&peer, offered, original, || vec![1]));
        receiver.try_recv().unwrap();
        assert!(registry.send_neighbor_offer(&peer, offered, original, || vec![1]));
        assert_eq!(&receiver.try_recv().unwrap().1[..], &[1]);

        assert!(registry.send_neighbor_offer(&peer, offered, original, || unreachable!()));
        assert!(receiver.try_recv().is_err());
        assert!(registry.send_neighbor_offer(&peer, offered, changed, || vec![2]));
        assert_eq!(&receiver.try_recv().unwrap().1[..], &[2]);

        let mut replacement = registry.register(peer);
        assert!(registry.send_neighbor_offer(&peer, offered, changed, || vec![2]));
        assert_eq!(&replacement.try_recv().unwrap().1[..], &[2]);
        tokio::time::advance(NEIGHBOR_OFFER_REPEAT_INTERVAL).await;
        assert!(registry.send_neighbor_offer(&peer, offered, changed, || vec![2]));
        assert_eq!(&replacement.try_recv().unwrap().1[..], &[2]);
    }

    #[test]
    fn replacing_a_session_retires_cloned_producers() {
        let peer = [2; 32];
        let mut reg = SessionTxRegistry::new();
        let mut old = reg
            .try_register_directional(peer, &[1; 32], false, true, false, [3; 32])
            .unwrap();
        let held_by_media = reg.get_sender(&peer).unwrap().clone();
        let _next = reg
            .try_register_directional(peer, &[1; 32], false, true, true, [4; 32])
            .unwrap();
        assert!(
            matches!(old.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "replaced runner stayed alive through a cloned producer"
        );
        drop(held_by_media);
    }

    #[test]
    fn deferred_recoverable_send_preserves_activity_and_full_accounting() {
        let peer = [0x71; 32];
        let mut registry = SessionTxRegistry::with_capacity(1);
        let _rx = registry.register(peer);
        registry
            .last_active
            .get(&peer)
            .unwrap()
            .store(1, Ordering::Relaxed);
        let calls = std::cell::Cell::new(0);
        let build = || {
            calls.set(calls.get() + 1);
            Ok::<_, &'static str>(veil_bufpool::pooled_shared_from_vec(vec![42; 64]))
        };
        assert!(matches!(
            registry.send_recoverable_with_result(
                &peer,
                64,
                || Err::<veil_bufpool::PooledShared, _>("build failed")
            ),
            Err(BuildSendError::Build("build failed"))
        ));
        assert_eq!(
            registry
                .last_active
                .get(&peer)
                .unwrap()
                .load(Ordering::Relaxed),
            1
        );
        registry
            .send_recoverable_with_result(&peer, 64, build)
            .unwrap();
        let active = registry
            .last_active
            .get(&peer)
            .unwrap()
            .load(Ordering::Relaxed);
        assert!(active > 1);
        let drops = registry.drops_total.load(Ordering::Relaxed);
        assert!(matches!(
            registry.send_recoverable_with_result(&peer, 64, build),
            Err(BuildSendError::Queue(SendToError::Full))
        ));
        assert_eq!(
            registry.drops_total.load(Ordering::Relaxed),
            drops,
            "rejected construction is backpressure, not a discarded frame"
        );
        assert_eq!(
            registry
                .last_active
                .get(&peer)
                .unwrap()
                .load(Ordering::Relaxed),
            active
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            registry.send_to_result(&peer, INTERACTIVE, vec![42; 64]),
            Err(SendToError::Full)
        );
        assert_eq!(
            registry.drops_total.load(Ordering::Relaxed),
            drops + 1,
            "best-effort overflow must still count the discarded frame"
        );
    }

    #[test]
    fn deferred_recoverable_send_skips_builder_for_missing_and_closed_sessions() {
        let peer = [0x71; 32];
        let mut registry = SessionTxRegistry::with_capacity(1);
        let calls = std::cell::Cell::new(0);
        let build = || {
            calls.set(calls.get() + 1);
            Ok::<_, &'static str>(veil_bufpool::pooled_shared_from_vec(vec![42; 64]))
        };
        assert!(matches!(
            registry.send_recoverable_with_result(&peer, 64, build),
            Err(BuildSendError::Queue(SendToError::Missing))
        ));
        let mut rx = registry.register(peer);
        rx.close();
        assert!(matches!(
            registry.send_recoverable_with_result(&peer, 64, build),
            Err(BuildSendError::Queue(SendToError::Closed))
        ));
        assert_eq!(calls.get(), 0);
    }

    #[tokio::test]
    async fn live_registration_snapshot_tracks_reconnect_and_closed_outboxes() {
        let mut registry = SessionTxRegistry::new();
        let first = registry.register([2; 32]);
        let second = registry.register_owned([1; 32], [10; 32]);
        let baseline = registry.live_registration_snapshot();
        assert_eq!(
            baseline.iter().map(|v| v.0).collect::<Vec<_>>(),
            vec![[1; 32], [2; 32]]
        );
        assert!(registry.try_register_unique([2; 32]).is_none());
        assert!(!registry.unregister_owned(&[1; 32], &[11; 32]));
        registry.send_to(&[2; 32], veil_proto::priority::BACKGROUND, vec![1]);
        registry.set_direct_app_chunks_owned(&[1; 32], &[10; 32], true);
        assert_eq!(registry.live_registration_snapshot(), baseline);
        let replacement = registry.register_owned([1; 32], [12; 32]);
        assert_ne!(registry.live_registration_snapshot(), baseline);
        drop(first);
        assert_eq!(registry.live_registration_snapshot().len(), 1);
        drop(replacement);
        assert!(registry.live_registration_snapshot().is_empty());
        drop(second);
    }

    #[tokio::test]
    async fn directional_registration_snapshot_changes_only_on_accepted_replacement() {
        let mut registry = SessionTxRegistry::new();
        let first = registry
            .try_register_directional([2; 32], &[1; 32], true, false, false, [10; 32])
            .unwrap();
        let baseline = registry.live_registration_snapshot();
        assert!(
            registry
                .try_register_directional([2; 32], &[1; 32], false, false, true, [11; 32])
                .is_none()
        );
        assert!(
            registry
                .try_register_directional([2; 32], &[1; 32], true, false, false, [12; 32])
                .is_none()
        );
        assert_eq!(registry.live_registration_snapshot(), baseline);
        let second = registry
            .try_register_directional([2; 32], &[1; 32], true, false, true, [13; 32])
            .unwrap();
        assert_ne!(registry.live_registration_snapshot(), baseline);
        assert!(!registry.unregister_owned(&[2; 32], &[10; 32]));
        assert_eq!(registry.live_registration_snapshot().len(), 1);
        drop((first, second));
    }

    #[test]
    fn endpoint_feedback_holds_own_producers_and_expires_without_global_clear() {
        use crate::local_source_activity::{
            NETWORK_CONTROL_BYTES, PRESSURE_GRACE, RELIABLE_SECONDARY_BYTES,
        };
        use std::time::{Duration, Instant};
        let registry = SessionTxRegistry::new();
        let now = Instant::now();
        registry.note_local_source_feedback(true, now);
        assert!(
            registry
                .source_activity
                .admit_reliable_secondary(RELIABLE_SECONDARY_BYTES, now)
                .is_ok()
        );
        assert!(
            registry
                .source_activity
                .admit_reliable_secondary(1, now)
                .is_err()
        );
        assert!(
            registry
                .source_activity
                .admit_network_control(NETWORK_CONTROL_BYTES, now)
                .is_ok()
        );
        assert!(
            registry
                .source_activity
                .admit_network_control(1, now)
                .is_err()
        );
        assert!(
            registry
                .source_activity
                .allow_secondary(crate::local_source_activity::LOSSY_SECONDARY_BYTES, now)
        );
        registry.note_local_source_feedback(false, now + Duration::from_millis(1));
        assert!(!registry.source_activity.allow_secondary(
            crate::local_source_activity::LOSSY_SECONDARY_BYTES,
            now + Duration::from_millis(1)
        ));
        assert!(
            registry
                .source_activity
                .admit_reliable_secondary(1, now + PRESSURE_GRACE)
                .is_ok()
        );
        assert!(registry.source_activity.allow_secondary(
            crate::local_source_activity::LOSSY_SECONDARY_BYTES,
            now + PRESSURE_GRACE
        ));
    }

    #[tokio::test]
    async fn full_bulk_ingress_still_accepts_a_local_latency_sensitive_frame() {
        use veil_proto::priority::{BULK, REALTIME};
        let mut registry = SessionTxRegistry::with_capacity(2);
        let peer = [8; 32];
        let mut receiver = registry.register(peer);
        assert!(registry.send_to(&peer, BULK, vec![1]));
        assert!(registry.send_to(&peer, BULK, vec![2]));
        assert_eq!(
            registry.send_to_result(&peer, BULK, vec![3]),
            Err(SendToError::Full)
        );
        assert!(registry.send_to(&peer, REALTIME, vec![4]));
        assert_eq!(registry.total_queued(), 3);
        assert_eq!(registry.estimated_memory(), 4 * 16 * 1024);
        assert_eq!(receiver.recv().await.unwrap().1[0], 4);
        assert_eq!(receiver.try_recv().unwrap().1[0], 1);
        assert_eq!(receiver.try_recv().unwrap().1[0], 2);
        assert_eq!(registry.total_queued(), 0);
    }

    /// A send from a session that no longer owns the slot goes nowhere.
    ///
    /// A `peer_id` is a slot, and a reconnect hands it to the next session.
    /// The gateway keepalive addressed it by slot alone, so after a fast
    /// reconnect the OLD loop kept writing into the successor — which had a
    /// keepalive of its own (report27 V19).
    #[tokio::test]
    async fn a_send_tied_to_a_session_stops_when_the_slot_changes_hands() {
        let mut reg = SessionTxRegistry::new();
        let peer = [9u8; 32];
        let old_session: SessionTxOwner = [0xA1u8; 32];
        let new_session: SessionTxOwner = [0xB2u8; 32];

        let mut old_rx = reg.register_owned(peer, old_session);
        assert!(
            reg.send_to_owned_result(&peer, &old_session, INTERACTIVE, b"tick".to_vec())
                .is_ok(),
            "premise: the owner can send while it holds the slot"
        );
        assert!(old_rx.try_recv().is_ok());

        // The reconnect: a new session takes the same slot.
        let mut new_rx = reg.register_owned(peer, new_session);

        assert_eq!(
            reg.send_to_owned_result(&peer, &old_session, INTERACTIVE, b"tick".to_vec()),
            Err(SendToError::Missing),
            "the retired session is still addressing the slot, and what it \
             writes now reaches the session that replaced it"
        );
        assert!(
            new_rx.try_recv().is_err(),
            "a frame from the retired session arrived in the successor's queue"
        );
        // Vacuity: the successor's own sends still work.
        assert!(
            reg.send_to_owned_result(&peer, &new_session, INTERACTIVE, b"tick".to_vec())
                .is_ok()
        );
        assert!(new_rx.try_recv().is_ok());
    }

    #[test]
    fn relay_queue_selection_ignores_the_reserve_and_closed_fallbacks() {
        let preferred = [1; 32];
        let closed = [2; 32];
        let alternate = [3; 32];
        let mut registry = SessionTxRegistry::with_capacity(8);
        let _preferred_queue = registry.register(preferred);
        let _alternate_queue = registry.register(alternate);
        drop(registry.register(closed));
        let hops = [preferred, closed, alternate];

        for _ in 0..8 {
            assert!(registry.send_to(&preferred, veil_proto::priority::REALTIME, vec![7]));
        }
        assert!(
            registry
                .unpressured_relay_alternative(&hops, true, None)
                .is_none()
        );
        for _ in 0..6 {
            assert!(registry.send_to(&preferred, INTERACTIVE, vec![7]));
        }
        assert_eq!(
            registry.unpressured_relay_alternative(&hops, true, None),
            Some(2)
        );
        for _ in 0..6 {
            assert!(registry.send_to(&alternate, INTERACTIVE, vec![7]));
        }
        assert!(
            registry
                .unpressured_relay_alternative(&hops, true, None)
                .is_none()
        );
    }

    #[test]
    fn pressure_is_scoped_to_the_session_and_destination() {
        let (preferred, alternate, dst) = ([1; 32], [2; 32], [3; 32]);
        let (owner, replacement) = ([11; 32], [12; 32]);
        let mut registry = SessionTxRegistry::new();
        let _preferred = registry.register_owned(preferred, owner);
        let _alternate = registry.register(alternate);
        let hops = [preferred, alternate];
        assert!(!registry.reserve_route_pressure_notice(&preferred, dst));
        assert!(!registry.record_route_pressure(&preferred, &owner, dst));
        registry.enable_route_pressure_owned(&preferred, &replacement);
        assert!(!registry.record_route_pressure(&preferred, &owner, dst));
        registry.enable_route_pressure_owned(&preferred, &owner);
        assert!(registry.reserve_route_pressure_notice(&preferred, dst));
        assert!(!registry.reserve_route_pressure_notice(&preferred, dst));
        assert!(registry.record_route_pressure(&preferred, &owner, dst));
        assert_eq!(
            registry.unpressured_relay_alternative(&hops, true, Some(&dst)),
            Some(1)
        );
        assert_eq!(
            registry.unpressured_relay_alternative(&hops, true, Some(&[4; 32])),
            None
        );
        assert_eq!(
            registry.unpressured_relay_alternative(&hops[..1], true, Some(&dst)),
            None
        );

        let _replacement = registry.register_owned(preferred, replacement);
        registry.enable_route_pressure_owned(&preferred, &replacement);
        assert!(!registry.record_route_pressure(&preferred, &owner, dst));
        assert_eq!(
            registry.unpressured_relay_alternative(&hops, true, Some(&dst)),
            None
        );
    }

    #[test]
    fn recovery_trial_keeps_the_clear_fallback_and_only_spends_one_slot() {
        use std::time::Duration;

        let (preferred, closed, clear, dst) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let owner = [11; 32];
        let mut registry = SessionTxRegistry::new();
        let _preference = registry.register_owned(preferred, owner);
        let healthy = registry.register(clear);
        registry.enable_route_pressure_owned(&preferred, &owner);
        let pressure = registry.senders[&preferred]
            .route_pressure
            .as_deref()
            .unwrap();
        assert!(
            veil_util::lock!(pressure)
                .receive(dst, std::time::Instant::now() - Duration::from_secs(6))
        );
        let hops = [preferred, closed, clear];

        let trial = registry.relay_order(&hops, true, Some(&dst), 8192);
        assert!(trial.is_trial(0));
        assert_eq!(trial.indices(hops.len()).collect::<Vec<_>>(), [0, 2, 1]);
        let mut reordered = hops;
        trial.apply(&mut reordered);
        assert_eq!(reordered, [preferred, clear, closed]);

        let next = registry.relay_order(&hops, true, Some(&dst), 8192);
        assert_eq!(next.indices(hops.len()).collect::<Vec<_>>(), [2, 0, 1]);
        drop(healthy);
        let only = registry.relay_order(&hops, true, Some(&dst), 8192);
        assert_eq!(only.indices(hops.len()).collect::<Vec<_>>(), [0, 1, 2]);
    }

    /// A full queue is load, and the caller can tell it from a dead session.
    ///
    /// `send_to` answered `false` for both, so the keepalive loop — whose only
    /// exit condition was that `false` — ended on a burst of traffic and let
    /// the lease of a perfectly live session lapse (report27 V19).
    #[tokio::test]
    async fn a_full_queue_is_distinguishable_from_a_gone_session() {
        let mut reg = SessionTxRegistry::with_capacity(1);
        let peer = [3u8; 32];
        let owner: SessionTxOwner = [0xC3u8; 32];
        let _rx = reg.register_owned(peer, owner);

        assert!(
            reg.send_to_owned_result(&peer, &owner, INTERACTIVE, b"one".to_vec())
                .is_ok()
        );
        // Nothing drains, so the next one has nowhere to go.
        assert_eq!(
            reg.send_to_owned_result(&peer, &owner, INTERACTIVE, b"two".to_vec()),
            Err(SendToError::Full),
            "a full queue must not look like a session that ended",
        );
    }

    #[tokio::test]
    async fn register_and_send() {
        let mut reg = SessionTxRegistry::new();
        let peer = [1u8; 32];
        let mut rx = reg.register(peer);

        reg.send_to_all(veil_bufpool::pooled_shared_from_vec(b"hello".to_vec()));

        let (prio, msg) = rx.recv().await.unwrap();
        assert_eq!(msg.as_ref(), b"hello");
        assert_eq!(prio, INTERACTIVE);
    }

    #[tokio::test]
    async fn closed_receiver_pruned_on_register() {
        // Broadcast under &self cannot evict closed senders inline —
        // cleanup defers to the next write-lock op (register / unregister
        // / evict_lru) via `prune_closed`. This test pins that invariant.
        let mut reg = SessionTxRegistry::new();
        let peer = [2u8; 32];
        let rx = reg.register(peer);
        drop(rx); // close the receiver
        reg.send_to_all(veil_bufpool::pooled_shared_from_vec(b"probe".to_vec())); // tolerate closed
        // Stale entry survives the read-only broadcast (lazy cleanup):
        assert_eq!(reg.len(), 1);
        // Trigger a write-lock op → prune_closed fires:
        let _rx2 = reg.register([99u8; 32]);
        assert_eq!(reg.len(), 1, "registering a fresh peer prunes [2u8;32]");
    }

    #[tokio::test]
    async fn unregister_removes_entry() {
        let mut reg = SessionTxRegistry::new();
        let peer = [3u8; 32];
        let _rx = reg.register(peer);
        assert_eq!(reg.len(), 1);
        reg.unregister(&peer);
        assert_eq!(reg.len(), 0);
    }

    #[tokio::test]
    async fn timed_send_retains_original_expiry_in_the_session_envelope() {
        use veil_proto::priority::REALTIME;
        let peer = [0x51; 32];
        let mut reg = SessionTxRegistry::with_capacity(1);
        let mut rx = reg.register(peer);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        reg.send_to_before_result(&peer, REALTIME, b"fresh".to_vec(), deadline)
            .unwrap();
        let envelope = rx.try_recv_envelope().unwrap();
        assert_eq!(envelope.expires_at, Some(deadline));
        assert_eq!(&*envelope.frame.1, b"fresh");
        reg.send_to_before_result(
            &peer,
            REALTIME,
            b"expired".to_vec(),
            std::time::Instant::now(),
        )
        .unwrap();
        assert!(rx.try_recv_envelope().is_err());
    }

    /// `send_to` under `&self` updates activity order;
    /// `evict_lru` (`&mut self`) observes it without elapsed time.
    #[tokio::test(start_paused = true)]
    async fn last_active_updated_by_send_under_shared_self() {
        for timed in [false, true] {
            let mut reg = SessionTxRegistry::new();
            let peer_a = [10u8; 32];
            let peer_b = [11u8; 32];
            let _rx_a = reg.register(peer_a);
            let _rx_b = reg.register(peer_b);
            // A was registered first. Send to A while the local test clock
            // is frozen. A must now be newer than B, without a timer tick.
            let before = tokio::time::Instant::now();
            let bytes = veil_bufpool::pooled_shared_from_vec(b"x".to_vec());
            if timed {
                reg.send_to_before_result(
                    &peer_a,
                    INTERACTIVE,
                    bytes.to_vec(),
                    std::time::Instant::now() + std::time::Duration::from_secs(1),
                )
                .unwrap();
            } else {
                assert!(reg.send_to_arc(&peer_a, INTERACTIVE, bytes));
            }
            // No elapsed time: evict B, even though its registration was later.
            assert_eq!(tokio::time::Instant::now(), before);
            let evicted = reg.evict_lru(1);
            assert_eq!(evicted, 1);
            assert!(!reg.has_session(&peer_b), "older peer B evicted");
            assert!(reg.has_session(&peer_a), "recently-active peer A retained");
        }
    }

    #[test]
    fn registry_lru_tracks_registration_and_admitted_sends_only() {
        let mut reg = SessionTxRegistry::with_capacity(1);
        let a = [21u8; 32];
        let b = [22u8; 32];
        let c = [23u8; 32];
        let _a_rx = reg.register(a);
        let _b_rx = reg.register(b);
        let _c_rx = reg.register(c);
        reg.send_to_result(&a, INTERACTIVE, vec![1]).unwrap();
        reg.send_to_result(&b, INTERACTIVE, vec![2]).unwrap();
        assert_eq!(
            reg.send_to_result(&a, INTERACTIVE, vec![3]),
            Err(SendToError::Full)
        );
        assert_eq!(reg.evict_lru(1), 1);
        assert!(!reg.has_session(&c));
        assert_eq!(reg.evict_lru(1), 1);
        assert!(!reg.has_session(&a));
        assert!(reg.has_session(&b));
    }

    #[tokio::test]
    async fn directional_bootstrap_bypass_lets_larger_node_keep_outbound() {
        // Regression: the directional policy rejects a node's OWN outbound
        // when its node_id sorts after the peer's (`we_keep_outbound = local <
        // peer = false`). For a bootstrap — which never dials back — that
        // stranded every node whose node_id sorted after all bootstrap
        // node_ids at zero sessions. The `bypass_directional` flag must accept
        // it.
        let mut reg = SessionTxRegistry::new();
        let local = [0xd9u8; 32]; // larger (e.g. node7)
        let peer = [0xc1u8; 32]; // smaller (e.g. a bootstrap)
        // Without bypass: policy rejects the larger side's outbound (the bug).
        assert!(
            reg.try_register_directional(peer, &local, true, false, false, [1; 32])
                .is_none(),
            "directional policy rejects larger-node_id outbound"
        );
        // With bypass (bootstrap dial): accepted. Hold the returned rx so the
        // channel stays open for the has_session assertion — dropping it would
        // close the sender and read as no-session.
        let _rx = reg
            .try_register_directional(peer, &local, true, true, false, [1; 32])
            .expect("bypass lets the larger side keep its outbound to a bootstrap");
        assert!(reg.has_session(&peer), "accepted session is registered");
    }

    #[tokio::test]
    async fn directional_glare_dedup_preserved_without_bypass() {
        // The E20 glare guard must stay intact when bypass is false: only the
        // canonical direction (smaller→larger outbound, larger keeps inbound)
        // is accepted; the symmetric direction is rejected.
        let smaller = [0x10u8; 32];
        let larger = [0x90u8; 32];

        let mut reg = SessionTxRegistry::new();
        assert!(
            reg.try_register_directional(larger, &smaller, true, false, false, [1; 32])
                .is_some(),
            "canonical smaller→larger outbound accepted"
        );

        let mut reg2 = SessionTxRegistry::new();
        assert!(
            reg2.try_register_directional(smaller, &larger, true, false, false, [1; 32])
                .is_none(),
            "non-canonical larger→smaller outbound rejected (glare dedup)"
        );
        assert!(
            reg2.try_register_directional(smaller, &larger, false, false, false, [1; 32])
                .is_some(),
            "canonical inbound (larger keeps inbound) accepted"
        );
    }

    #[tokio::test]
    async fn learned_reconnect_eviction_replaces_open_session() {
        let mut reg = SessionTxRegistry::new();
        // A learned NAT'd client re-dialing arrives INBOUND with bypass=true
        // (the directional tiebreak is bypassed for learned peers — 6d390ef).
        let local = [0x10u8; 32];
        let peer = [0x90u8; 32];

        // First learned inbound registers and stays open (hold its rx).
        let old_owner = [1u8; 32];
        let new_owner = [2u8; 32];
        let mut rx1 = reg
            .try_register_directional(peer, &local, false, true, false, old_owner)
            .expect("first learned inbound accepted");
        assert!(reg.has_session(&peer));

        // Reconnect WITHOUT the evict flag ⇒ strict first-wins dedup (this is the
        // mesh path's behaviour); the open session is kept, the newcomer rejected.
        assert!(
            reg.try_register_directional(peer, &local, false, true, false, new_owner)
                .is_none(),
            "open session ⇒ strict dedup when evict flag is false"
        );
        assert!(reg.has_session(&peer));

        // Learned reconnect WITH the evict flag ⇒ replace the open (zombie)
        // session with the fresh one.
        let _rx2 = reg
            .try_register_directional(peer, &local, false, true, true, new_owner)
            .expect("learned reconnect evicts the open session");
        assert!(reg.has_session(&peer), "fresh session registered");
        // The OLD sender was dropped, so its receiver is now disconnected — this
        // is exactly what makes the stale runner's outbox drain return Break and
        // exit (releasing its slot), instead of zombie-blocking every reconnect.
        assert!(
            matches!(rx1.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
            "evicted session's channel closes so its runner reaps itself"
        );
        assert!(
            !reg.unregister_owned(&peer, &old_owner),
            "late teardown from old owner must not remove replacement"
        );
        assert!(reg.has_session(&peer), "replacement remains routable");
        assert!(
            reg.unregister_owned(&peer, &new_owner),
            "current owner can remove its sender"
        );
        assert!(!reg.has_session(&peer));
    }

    /// Gossip forwarding must skip the node the frame is ABOUT, not only the
    /// peer it came from. A route announcement forwarded back to its origin
    /// tells that node how to reach itself — measured as 15 of the 105
    /// announcements a phone received in 15 minutes.
    #[test]
    fn a_two_way_exclusion_skips_both_and_still_reaches_everyone_else() {
        let mut reg = SessionTxRegistry::new();
        let sender = [1u8; 32];
        let origin = [2u8; 32];
        let bystander = [3u8; 32];
        let mut rx_sender = reg.register(sender);
        let mut rx_origin = reg.register(origin);
        let mut rx_bystander = reg.register(bystander);

        reg.send_to_all_except_two_with_priority(
            &sender,
            &origin,
            veil_proto::header::priority::BACKGROUND,
            veil_bufpool::pooled_shared_from_vec(vec![7u8; 4]),
        );

        assert!(
            rx_sender.try_recv().is_err(),
            "the peer it came from must be skipped"
        );
        assert!(
            rx_origin.try_recv().is_err(),
            "the node it is ABOUT must be skipped"
        );
        let (prio, frame) = rx_bystander
            .try_recv()
            .expect("every other peer still receives the forward");
        assert_eq!(prio, veil_proto::header::priority::BACKGROUND);
        assert_eq!(&frame[..], &[7u8; 4]);
    }

    /// The two exclusions are independent: naming the same peer twice must not
    /// silence anyone else (a `==` typo collapsing both arms would).
    #[test]
    fn excluding_one_peer_twice_silences_only_that_peer() {
        let mut reg = SessionTxRegistry::new();
        let a = [1u8; 32];
        let b = [2u8; 32];
        let mut rx_a = reg.register(a);
        let mut rx_b = reg.register(b);
        reg.send_to_all_except_two_with_priority(
            &a,
            &a,
            veil_proto::header::priority::BACKGROUND,
            veil_bufpool::pooled_shared_from_vec(vec![9u8; 2]),
        );
        assert!(rx_a.try_recv().is_err());
        assert!(
            rx_b.try_recv().is_ok(),
            "the other peer must still be reached"
        );
    }
}

#[cfg(test)]
#[path = "tx_registration_lifetime_tests.rs"]
mod registration_lifetime_tests;
