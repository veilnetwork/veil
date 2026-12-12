//! Periodic runtime-maintenance task + its `tick_*` phase helpers.
//!
//! Originally lived in `mailbox_cleanup.rs`; the
//! mailbox-specific pieces were stripped and the file was
//! renamed. Despite the rename the cleanup task is still load-bearing —
//! it drives the runtime-summary refresh that admin endpoints read, the
//! memory-budget eviction loop, and the secondary-cache GC.
//!
//! The tick runs every `cleanup_interval` and performs a fixed sequence:
//!
//! 1. Update congestion depth from the session-outbox.
//! 2. Account memory pressure + evict when we're over budget.
//! 3. Evict expired primary stores (gateway, discovery, DHT, chunk reassembler).
//! 4. Record eviction metrics.
//! 5. Evict secondary caches (route cache, RTT, rate limiter, ban list
//!    violations, ML-KEM key cache).
//! 6. Refresh the runtime summary.
//! 7. Prune completed JoinHandles.
//!
//! Each phase lives in a `tick_*` associated function so the main loop
//! stays readable and each step is unit-testable in isolation.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use veil_identity::publication_time::VerifiedPublicationTime;
use veil_identity::publication_time_transport::PublicationTimeSource;
use veil_proto::identity_document::DELEGATION_VALIDITY_SECS;
use veil_util::{lock, rlock, wlock};

use veil_types::{NodeIdBytes, PeerPubkeysCache};

use super::{
    NodeLogger, NodeMetrics, NodeRuntime, NodeState, RuntimeSummary, RuntimeTasks, lock_state,
    lock_tasks,
};

/// Per-tick counts from `tick_evict_expired_primary_stores`.  Consumed by
/// `tick_record_eviction_metrics` to charge the storage-eviction counter
/// against the appropriate sub-metric.
#[derive(Default, Clone, Copy)]
pub struct PrimaryEvictionCounts {
    pub discovery_evicted: usize,
    pub dht_evicted: usize,
}

/// Allows a newly confirmed live route to join a recent generation without
/// re-sending that generation to the same replica sessions. Serialize live
/// publication passes so a concurrent confirmation cannot extend an older set.
pub(super) struct LiveAdPublication {
    boot_epoch: u64,
    batches: std::collections::HashMap<
        (super::anonymity_state::RendezvousAdNamespace, NodeIdBytes),
        Option<LiveAdBatch>,
    >,
}

impl Default for LiveAdPublication {
    fn default() -> Self {
        Self {
            boot_epoch: veil_util::unix_secs_now_u64(),
            batches: Default::default(),
        }
    }
}

struct LiveAdBatch {
    generation: u64,
    slots: usize,
    replicas: Vec<(NodeIdBytes, u64)>,
    appendable: bool,
}

struct LiveAdPlan<'a> {
    batch: &'a mut Option<LiveAdBatch>,
    boot_epoch: u64,
    replicas: &'a [(NodeIdBytes, u64)],
    shared_address: bool,
}

fn live_ad_replicas(
    dht: &veil_dht::kademlia::KademliaService,
    registry: &RwLock<veil_session::tx_registry::SessionTxRegistry>,
    receiver: NodeIdBytes,
) -> Vec<(NodeIdBytes, u64)> {
    let mut replicas = rlock!(registry).live_registration_snapshot();
    replicas.retain(|(peer, _)| *peer != receiver && dht.peer_serves_dht(peer));
    replicas
}

/// How long a rendezvous ad may claim to be good for.
///
/// The ad's own window is what the receiver asked for — up to thirty days.
/// The relay key it advertises has a window of its own, and it is usually much
/// shorter: it is published under a device delegation the master endorses for
/// about a week. Advertising the key past that point sends every deposit made
/// from this ad either to whoever holds the old private half or to nobody at
/// all, for the rest of the month (report17 V17-M1).
///
/// `relay_key_until == 0` is "nobody said" — an app that predates the stamp —
/// and leaves the ad on its own window, which is what it always did.
///
/// `None` when there is no future left to publish: the relay key is already
/// past its end, and an ad claiming otherwise is worse than no ad.
fn ad_valid_until(valid_from: u64, ad_until: u64, relay_key_until: u64) -> Option<u64> {
    let until = if relay_key_until == 0 {
        ad_until
    } else {
        ad_until.min(relay_key_until)
    };
    (until > valid_from).then_some(until)
}

/// Whether a published ad is still the one this entry would publish, and
/// still has enough life left not to be re-signed.
///
/// The two halves both used the entry's REQUESTED window, and an ad clipped to
/// a shorter-lived relay key satisfies neither: its span is not the requested
/// window, so the projection check failed, and half of the requested window is
/// more than the whole of the clipped one, so the half-life check said "refresh"
/// as well. A clipped ad was therefore re-signed and re-published on EVERY
/// maintenance tick, forever — signatures and DHT puts for an ad that had not
/// changed (report20 V18-M3). Both questions are asked of the EFFECTIVE window
/// now: what the publisher would compute from these same inputs, and how long
/// this ad actually claims to be good for.
fn ad_is_current(
    ad_from: u64,
    ad_until: u64,
    window_secs: u64,
    relay_key_until: u64,
    now_unix: u64,
) -> bool {
    let expected = ad_valid_until(
        ad_from,
        ad_from.saturating_add(window_secs),
        relay_key_until,
    );
    if expected != Some(ad_until) {
        return false;
    }
    let effective_window = ad_until.saturating_sub(ad_from);
    !veil_anonymity::rendezvous::rendezvous_ad_needs_refresh(ad_until, now_unix, effective_window)
}

/// Whether the ad now at one of our slots was written by ANOTHER device of the
/// same identity, and is still good enough to leave where it is.
///
/// Every device of an identity advertises at the identity's address, under the
/// same slot keys, and replication carries each device's write to the others.
/// So each saw the other's ad in "its" slot, called it stale — it was not an
/// exact projection of its own entry — and re-signed; the sibling then did the
/// same. Measured on a three-node stand: two devices of one identity took
/// strict turns (575 alternations in 638 writes), each re-signing and
/// re-replicating six ads about every second for as long as both ran, and a
/// sender resolving the identity got one device or the other depending on the
/// second it asked.
///
/// The slot goes to whoever wrote it last and keeps it while that device keeps
/// it fresh; once the holder stops (offline, or past half its window) the
/// usual refresh lets another device take over. Only an ad the identity's own
/// document vouches for counts: `ad_binding_ok` is the check a SENDER applies,
/// so nothing a stranger writes at our address can hold a slot against us.
fn held_by_a_sibling(
    dht: &Arc<veil_dht::kademlia::KademliaService>,
    ad: &veil_anonymity::rendezvous::RendezvousAd,
    ad_node_id: &[u8; 32],
    own_issuer_pk: &str,
    now_unix: u64,
) -> bool {
    ad.receiver_node_id == *ad_node_id
        && ad.issuer_pk != own_issuer_pk
        && veil_anonymity::rendezvous::is_currently_valid(ad, now_unix).is_ok()
        && !veil_anonymity::rendezvous::rendezvous_ad_needs_refresh(
            ad.valid_until_unix,
            now_unix,
            ad.valid_until_unix.saturating_sub(ad.valid_from_unix),
        )
        && super::rendezvous_ad_binding::ad_binding_ok(dht, ad)
}

impl NodeRuntime {
    fn spawn_witnessed_delegation_renewal(&self, source: Arc<PublicationTimeSource>) {
        let Some(shutdown) = &self.shutdown_tx else {
            return;
        };
        let cell = self.identity.sovereign_identity.clone();
        if !cell.get().is_some_and(|sov| sov.is_standalone()) {
            return;
        }
        let mut shutdown = shutdown.subscribe();
        let veil_dir = self.identity_dir.clone();
        let logger = Arc::clone(&self.logger);
        let republish = Arc::clone(&self.mlkem_republish_now);
        let handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut next_check: Option<(u64, Duration)> = None;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = tick.tick() => {}
                }
                let Some(sov) = cell.get().filter(|sov| sov.is_standalone()) else {
                    continue;
                };
                let elapsed = veil_util::suspend_clock::sample().map(|s| s.including_suspend);
                if let (Some((valid_until, scheduled)), Some(elapsed)) = (next_check, elapsed)
                    && valid_until == sov.document.valid_until_unix
                    && elapsed < scheduled
                {
                    continue;
                }
                let time = tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    time = source.current() => time,
                };
                let time = match time {
                    Ok(time) => time,
                    Err(error) => {
                        logger.warn(
                            "node.sovereign_identity.reissue_clock_unavailable",
                            error.to_string(),
                        );
                        continue;
                    }
                };
                let Ok(interval) = time.current_interval() else {
                    continue;
                };
                // A reload can finish while the time query is in flight.
                // Read the current certificate again before signing.
                let current = cell.get();
                if let Some(reissued) = Self::tick_reissue_local_delegation(
                    current.as_ref(),
                    &veil_dir,
                    &logger,
                    Some(&time),
                ) {
                    cell.set(reissued);
                    republish.notify_one();
                }
                if let (Some(current), Some(elapsed)) = (cell.get(), elapsed) {
                    let valid_until = current.document.valid_until_unix;
                    let delay = valid_until
                        .saturating_sub(
                            interval
                                .latest_unix
                                .saturating_add(DELEGATION_VALIDITY_SECS / 2),
                        )
                        .clamp(60, 3600);
                    next_check = Some((valid_until, elapsed + Duration::from_secs(delay)));
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }

    pub fn spawn_maintenance_tick(
        &mut self,
        cleanup_interval: std::time::Duration,
        e2e_key_ttl: std::time::Duration,
        // deferred : mobile config governs whether
        // the tick's eviction / diagnostic phases throttle on low
        // battery. When `low_battery_throttle_maintenance = false`
        // (default — opt-) the tick behaves identically to pre-
        // slice baseline. Deadline-driven phases (477.4/
        // 482.4/482.5) and memory-safety phases ALWAYS run.
        mobile_cfg: veil_cfg::MobileConfig,
    ) {
        let Some(shutdown_tx) = &self.shutdown_tx else {
            return;
        };
        let use_system_time_for_delegation = self.identity.publication_time.is_none();
        if let Some(source) = &self.identity.publication_time {
            self.spawn_witnessed_delegation_renewal(Arc::clone(source));
        }
        let mut shutdown_rx = shutdown_tx.subscribe();
        let gateway = Arc::clone(&self.gateway);
        let discovery = Arc::clone(&self.discovery);
        let dht = Arc::clone(&self.dht);
        let route_cache = Arc::clone(&self.routing.route_cache);
        let rtt_table = Arc::clone(&self.routing.rtt_table);
        let rate_limiter = Arc::clone(&self.rate_limiter);
        let ban_list = Arc::clone(&self.ban_list);
        let violation_tracker = Arc::clone(&self.violation_tracker);
        let runtime_summary = Arc::clone(&self.runtime_summary);
        let mesh_forwarder = Arc::clone(&self.mesh_forwarder);
        let state = Arc::clone(&self.state);
        let live_sessions = Arc::clone(&self.live_sessions);
        // Audit M8: mailbox handle for the runtime-summary refresh, so
        // `mailbox_entries` reports the real blob count instead of a hardcoded 0.
        let mailbox_for_summary = self.mailbox_state.mailbox.clone();
        // Audit (this pass): outbox handle for the TTL-prune stage below. The
        // mailbox/outbox `prune_expired` were implemented + tested but had NO
        // periodic caller after the old `MailboxCleanup` loop was renamed, so
        // the 7-day mailbox / 30-day outbox TTLs were never actually enforced —
        // a never-ack'd blob lived forever and held its quota slot.
        let outbox_for_prune = self.mailbox_state.outbox.clone();
        let health_tick = Arc::clone(&self.health_tick);
        let metrics = self.metrics.clone();
        let peer_mlkem_keys = Arc::clone(&self.identity.peer_mlkem_keys);
        let session_tx_registry_for_congestion = Arc::clone(&self.session_tx_registry);
        let congestion_monitor = Arc::clone(&self.congestion_monitor);
        let memory_budget = Arc::clone(&self.memory_budget);
        let peer_pubkeys_for_mem = Arc::clone(&self.identity.peer_pubkeys);
        let peer_vivaldi_for_mem = Arc::clone(&self.dispatcher.peer_vivaldi);
        let chunk_reassembler = Arc::clone(&self.dispatcher.chunk_reassembler);
        let reputation = self.dispatcher.reputation.clone();
        let cleanup_logger = Arc::clone(&self.logger);
        // Audit L-6: the maintenance tick enforces the documented 6h
        // rendezvous-cookie linkability TTL (evict_expired was implemented but
        // never wired to a periodic caller). None on non-relay nodes.
        let rendezvous_registry = self.dispatcher.rendezvous_registry.clone();
        // shared client-side TransportCache. Lives on
        // KademliaService; the maintenance tick periodically calls
        // `evict_stale` to keep cold entries from accumulating.
        let transport_cache = self.dht.transport_cache();
        // Sweep follow-up (same class as L-6/prune_expired above): the
        // per-identity DHT write-quota GC was implemented + tested but had NO
        // periodic caller — on a long-lived node the bucket map only grew.
        let identity_write_quota = Arc::clone(&self.dispatcher.abuse.identity_write_quota);
        // backlog: re-mint our own announcement at half-validity
        // so long-running peers don't go silent ~30 days after startup.
        // The session_outbox is used to re-gossip the fresh bundle to
        // every live peer when we re-mint.
        let session_outbox_for_remint = Arc::clone(&self.session_outbox);
        // discovered-peer cache snapshot. Periodic flush to
        // disk keeps the cache durable across crashes (the
        // `outbound_connector` upserts on every handshake, but only the
        // tick + shutdown writes to disk).
        let discovered_peers_cache = Arc::clone(&self.discovered_peers_cache);
        // snapshots of the anonymity-relay knobs + identity
        // material needed by `tick_publish_relay_directory_entry`.
        // Captured here (sync) so the spawned tick task doesn't need
        // to take the runtime lock to read them.
        let anonymity_relay_capable = self.anonymity.relay_capable;
        let anonymity_advertised_bps = self.anonymity.advertised_bps;
        let anonymity_x25519_sk = Arc::clone(&self.anonymity.x25519_sk);
        let local_identity_for_publish = Arc::clone(&self.identity.local_identity);
        // The identity STATE, not just the handshake key: the sovereign cell is
        // hot-swapped when a document is re-issued, so which addresses this node
        // advertises at is a question to ask each tick rather than at boot.
        let identity_for_publish = Arc::clone(&self.identity);
        let dht_for_publish = Arc::clone(&self.dht);
        let publish_logger = Arc::clone(&self.logger);
        // receiver-controlled rendezvous-publisher state.
        let anonymity_for_publish = Arc::clone(&self.anonymity);
        // follow-up: periodic refresh of adaptive params so the
        // proximity-gate threshold tightens automatically as the network
        // grows, without waiting for an explicit `node reload` from the
        // operator. Maintenance tick is the right home for this — same
        // cadence as the rest of the route-cache resize / metrics
        // refresh logic. Without periodic refresh the gate stays at its
        // bootstrap-mode default (gate=0) forever, weakening anti-
        // amplification on networks that grow past the bootstrap
        // threshold.
        let dispatcher_adaptive_params_for_tick = Arc::clone(&self.dispatcher.adaptive_params);
        // Whole-dispatcher handle for the 300 s peer-gossip exchange heartbeat.
        let dispatcher_for_gossip = Arc::clone(&self.dispatcher);
        let dht_for_tick = Arc::clone(&self.dht);
        let session_tx_registry_for_tick = Arc::clone(&self.session_tx_registry);
        // Only peers that explicitly advertised ANONYMITY_RELAY during the
        // authenticated handshake may be probed for relay-directory entries.
        // Without this filter every ordinary app peer / routing-table contact
        // becomes a permanent DHT miss on every maintenance tick.
        let peer_cap_flags_for_relay_warm = Arc::clone(&self.dispatcher.crypto.peer_cap_flags);
        // Shared with the send path on purpose. This tick already decodes and
        // verifies the SAME entries a send would, over the same candidate set,
        // so warming here means a send finds the verdicts already made instead
        // of paying for a cold walk on whatever unlucky message comes first.
        let relay_entry_verify_cache = Arc::clone(&self.anonymity.relay_entry_verify_cache);
        // Whole-services handle so the tick can rebuild hosted onion-service
        // circuits before their TTL lapses (no-op unless this node registered an
        // onion service via `register_onion_circuit`).
        let access_for_onion = self.access();
        // re-issue local sovereign delegation at half-validity.
        // Standalone-mode only — multi-device delegations need master-sk
        // intervention from a separate device, the tick will skip + log.
        // The veil_dir is the config file's parent; the on-change
        // reload poll in `runtime/sovereign_republish.rs` picks up the
        // mtime change within 60 s and DHT-republishes.
        // Shared cell, not a snapshot: a successful re-issue below is
        // `set()` back into it so handshakes/publishers see the fresh
        // delegation immediately (a snapshot froze the boot document
        // into every handshake until restart — expired-proof rejects
        // after 7 d of uptime, seen live on the production seeds).
        let sovereign_identity_for_reissue = self.identity.sovereign_identity.clone();
        let veil_dir_for_reissue = self.identity_dir.clone();
        let reissue_logger = Arc::clone(&self.logger);
        let tasks = Arc::clone(&self.tasks);
        // OS-suspension recovery handles (see `runtime/suspension_watch.rs`).
        // The maintenance task is the one loop guaranteed alive on every node,
        // so it carries the wall-vs-monotonic clock sample; these are the
        // levers the detector pulls when the two clocks diverge. All cheap
        // Arc clones; the detector fires at most once per resume.
        let event_bus_for_suspension = Arc::clone(&self.event_bus);
        let mlkem_republish_for_suspension = Arc::clone(&self.mlkem_republish_now);
        let dht_republish_for_suspension = Arc::clone(&self.dht_republish_now);
        let force_reconnect_for_suspension = Arc::clone(&self.force_reconnect_notify);
        let suspension_logger = Arc::clone(&self.logger);
        // No per-tick catch_unwind/supervisor here ON PURPOSE: the workspace
        // builds release with `panic = "abort"` (see Cargo.toml), so a panic in
        // any tick phase aborts the whole process — a loud crash that the node's
        // process supervisor restarts, after which maintenance resumes. A
        // catch_unwind would be a no-op under abort and would falsely imply this
        // loop self-heals in-process; the tick phases only touch local,
        // poison-recovering caches, so there is no Result-level failure to
        // recover here either. (Silent in-process task death would only be
        // possible under `panic = "unwind"`, which release does not use.)
        let handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(cleanup_interval);
            // deferred : tick counter for throttle decision.
            // Wraps at u64::MAX (~580 billion years at 1 Hz, not a concern).
            let mut tick_index: u64 = 0;
            // Hourly cadence for the identity-quota GC (its gc_at doc assumes
            // an infrequent caller — the LRU rebuild is O(n log n)).
            let mut last_identity_quota_gc = std::time::Instant::now();
            // Suspension detector: its own 15 s arm rather than piggybacking
            // on `cleanup_interval`, which operators tune from 1 s (seeds) to
            // minutes — detection latency after a resume must not ride along.
            // NEVER battery-throttled: a throttled detector is a detector that
            // misses exactly the low-power suspensions it exists for.
            let mut suspension_interval =
                tokio::time::interval(super::suspension_watch::SUSPENSION_SAMPLE_INTERVAL);
            // Reuse an always-running local tick, including on mobile. No
            // extra timer, network message, logging or per-frame IPC event.
            let mut last_delivery_snapshot = None;
            let mut last_ratchet_snapshot = None;
            let mut suspension_watch = super::suspension_watch::SuspensionWatch::new(
                super::suspension_watch::DEFAULT_SUSPENSION_GAP_THRESHOLD,
            );
            loop {
                tokio::select! {
                    _ = suspension_interval.tick() => {
                        let counts = dispatcher_for_gossip.app_registry.delivery_diagnostic_snapshot();
                        if last_delivery_snapshot != Some(counts) {
                            last_delivery_snapshot = Some(counts);
                            event_bus_for_suspension.publish(veil_proto::ipc::delivery_diagnostic_event(counts));
                        }
                        let ratchet_counts = dispatcher_for_gossip.app_registry.ratchet_diagnostic_snapshot();
                        if last_ratchet_snapshot != Some(ratchet_counts) {
                            last_ratchet_snapshot = Some(ratchet_counts);
                            event_bus_for_suspension.publish(veil_proto::ipc::ratchet_diagnostic_event(ratchet_counts));
                        }
                        if let Some(gap) = suspension_watch.sample_now() {
                            let live_count = lock!(live_sessions).len();
                            super::suspension_watch::fire_suspension_recovery(
                                gap,
                                live_count,
                                &event_bus_for_suspension,
                                &mlkem_republish_for_suspension,
                                &dht_republish_for_suspension,
                                &force_reconnect_for_suspension,
                                &suspension_logger,
                            );
                        }
                    }
                    _ = interval.tick() => {
                        let now = std::time::Instant::now();
                        // 300 s peer-gossip exchange heartbeat: refresh peer
                        // knowledge across all live sessions even on a stable
                        // mesh (the establish/drop triggers only fire on churn).
                        // 8 = PEER_GOSSIP_SAMPLE in veil-dispatcher.
                        if tick_index.is_multiple_of(300) {
                            dispatcher_for_gossip.gossip_peer_sample_to_all(8);
                        }
                        // ── Always-run phase: memory + congestion + heartbeat ──
                        // slice-1 explicitly excludes these from
                        // throttling: memory eviction protects the budget
                        // (correctness), congestion depth feeds adaptive
                        // backpressure (real-time signal), heartbeat is
                        // watchdog liveness — stretching it would trigger
                        // false-positive watchdog kicks.
                        Self::tick_update_congestion_depth(
                            &session_tx_registry_for_congestion,
                            &congestion_monitor,
                        );
                        Self::tick_account_memory_and_evict_over_budget(
                            &memory_budget,
                            &session_tx_registry_for_congestion,
                            &route_cache,
                            &dht,
                            &peer_pubkeys_for_mem,
                            &peer_vivaldi_for_mem,
                        );
                        // ── Throttle-able phase: TTL eviction + diagnostics ──
                        // When `low_battery_throttle_maintenance=true` AND
                        // battery is at-or-below threshold AND multiplier > 1
                        // skip on `(multiplier-1)/multiplier` of ticks.
                        // Default config: skip is always false → same as pre-
                        // slice behaviour for server / desktop / non-opted-in
                        // mobile deployments.
                        let battery = crate::runtime::local_battery_level();
                        let skip_throttleable =
                            mobile_cfg.skip_throttleable_maintenance(battery, tick_index);
                        if !skip_throttleable {
                            let evicted = Self::tick_evict_expired_primary_stores(
                                &gateway, &discovery, &dht,
                                &chunk_reassembler, &cleanup_logger, now,
                            );
                            Self::tick_record_eviction_metrics(evicted, metrics.as_ref());
                            // Enforce mailbox/outbox TTLs (pruned BEFORE the
                            // summary refresh so `mailbox_entries` reflects the
                            // post-prune count).
                            Self::tick_prune_expired_mailbox(
                                mailbox_for_summary.as_ref(),
                                outbox_for_prune.as_ref(),
                                &cleanup_logger,
                            );
                            let (route_cache_size, banned_peers) = Self::tick_evict_secondary_caches(
                                &route_cache, &rtt_table, &rate_limiter,
                                reputation.as_ref(), &ban_list, &violation_tracker,
                                &peer_mlkem_keys, e2e_key_ttl,
                            );
                            Self::tick_refresh_runtime_summary(
                                &runtime_summary, &state, &live_sessions, &discovery,
                                &dht, &mesh_forwarder, route_cache_size, banned_peers,
                                mailbox_for_summary.as_ref(),
                            );
                            Self::tick_evict_transport_cache(&transport_cache);
                            // Audit L-6: enforce the documented 6h
                            // rendezvous-cookie anti-linkability cap. Cookies
                            // from a session that never closes cleanly would
                            // otherwise persist past 6h (only unregister /
                            // clean-close drop_subscriber removed them before).
                            if let Some(reg) = &rendezvous_registry {
                                let dropped = reg.evict_expired(
                                    veil_anonymity::circuit_clock::now_secs(),
                                    veil_anonymity::rendezvous::DEFAULT_RENDEZVOUS_REGISTRY_TTL_SECS,
                                );
                                if dropped > 0 {
                                    cleanup_logger.info(
                                        "rendezvous.ttl_evicted",
                                        format!("cookies_removed={dropped}"),
                                    );
                                }
                            }
                            // Per-identity DHT write-quota GC (see capture
                            // comment above): drop buckets idle past the
                            // policy window so the map stays bounded on
                            // long-lived nodes.
                            if last_identity_quota_gc.elapsed()
                                >= std::time::Duration::from_secs(3600)
                            {
                                last_identity_quota_gc = std::time::Instant::now();
                                identity_write_quota.gc_at(std::time::Instant::now());
                            }
                            // follow-up: refresh adaptive params so
                            // the proximity gate scales with network size on
                            // its own, between explicit reloads.
                            Self::tick_refresh_adaptive_params(
                                &dispatcher_adaptive_params_for_tick,
                                &dht_for_tick,
                                &session_tx_registry_for_tick,
                            );
                            //sweep announcements
                            // for peers no longer in the routing table.
                            let _orphan_count = dht.prune_orphan_announcements();
                        }
                        // backlog: re-mint our local announcement
                        // at half-validity + re-gossip to all live peers.
                        Self::tick_remint_local_announcement(&dht, &session_outbox_for_remint);
                        // re-issue our sovereign delegation at
                        // half-validity (standalone mode only). No-op when
                        // the doc still has > half its window remaining or
                        // when this node runs in multi-device mode.
                        if use_system_time_for_delegation
                            && let Some(reissued) = Self::tick_reissue_local_delegation(
                                sovereign_identity_for_reissue.get().as_ref(),
                                &veil_dir_for_reissue,
                                &reissue_logger,
                                None,
                            )
                        {
                            // Swap the SHARED cell so every holder — the
                            // per-handshake SovereignHandshakeCtx above all —
                            // presents the extended delegation from the next
                            // handshake on. Also makes the next tick no-op at
                            // the half-validity guard (kills the per-second
                            // spin).
                            sovereign_identity_for_reissue.set(reissued);
                        }
                        // persist the discovered-peer cache to
                        // disk if it has any entries. Cheap (single JSON
                        // write of ≤ 32 entries × ~250 B ≈ 8 KB) and
                        // bounded — won't grow with uptime. No-op when
                        // `discovered_peers_cache_path` is unset.
                        Self::tick_save_discovered_peers_cache(&discovered_peers_cache);
                        // republish our relay-directory entry
                        // every tick (typ. 60s) so DHT consumers see the
                        // entry's last_published_unix advance well within
                        // the 24h freshness window. No-op when
                        // `[anonymity].relay_capable = false`.
                        Self::tick_publish_relay_directory_entry(
                            anonymity_relay_capable,
                            anonymity_advertised_bps,
                            &anonymity_x25519_sk,
                            &local_identity_for_publish,
                            &dht_for_publish,
                            &publish_logger,
                        );
                        // re-sign + DHT-store any
                        // active rendezvous-publisher entries near
                        // half-life. No-op when receiver has not
                        // called `register_rendezvous_publisher`.
                        Self::publish_live_rendezvous_ads(
                            &anonymity_for_publish,
                            &local_identity_for_publish,
                            &identity_for_publish.sovereign_identity,
                            &dht_for_publish,
                            &publish_logger,
                            &session_tx_registry_for_tick,
                        );
                        Self::tick_publish_mailbox_ads(
                            &anonymity_for_publish,
                            &local_identity_for_publish,
                            &identity_for_publish.sovereign_identity,
                            &dht_for_publish,
                            &publish_logger,
                            Some(&session_tx_registry_for_tick),
                        );
                        // Proactively populate the local relay-directory cache
                        // for the CONNECTED relays (the onion-circuit hop
                        // candidates). The onion-service build resolves each
                        // hop's X25519 key ONLY from get_local and FAILS the
                        // whole build on a miss, retrying just once per 150 s
                        // tick — so after a restart (empty cache) the receive
                        // path could stay dark for many minutes while it waits
                        // for entries to passively replicate (the client is not
                        // K-closest to them, so it never gets a replica). Each
                        // connected relay answers its OWN relay-directory entry
                        // from its get_local in ONE hop, so a direct-peer
                        // FIND_VALUE resolves it immediately. Bounded + cheap:
                        // skips relays already cached; only the connected set.
                        {
                            use veil_anonymity::directory::{
                                DEFAULT_FRESHNESS_WINDOW_SECS, decode_entry,
                                discover_relay_hops_cached, relay_directory_dht_key, verify_entry,
                            };
                            // Mirror the onion middle-selector's FULL candidate set
                            // (connected sessions ∪ routing table): every relay a
                            // stream / reply / service circuit might pick as a hop.
                            let mut relays: Vec<[u8; 32]> = session_tx_registry_for_tick
                                .read()
                                .unwrap_or_else(|p| p.into_inner())
                                .peer_ids();
                            relays.extend(
                                dht_for_publish
                                    .routing_table_contacts()
                                    .into_iter()
                                    .map(|c| c.node_id),
                            );
                            relays.sort_unstable();
                            relays.dedup();
                            // Never warm our own RD key (self can appear via the
                            // session registry / routing table).
                            let me_id = dht_for_publish.local_node_id();
                            relays.retain(|n| *n != me_id);
                            relays.retain(|n| {
                                super::service_tasks::peer_advertised_anonymity_relay(
                                    &peer_cap_flags_for_relay_warm,
                                    n,
                                )
                            });
                            let now_unix = veil_util::unix_secs_now_u64();
                            let outbox: Arc<dyn veil_dht::FrameRouter> =
                                Arc::clone(&session_outbox_for_remint)
                                    as Arc<dyn veil_dht::FrameRouter>;
                            // Relays we hold a live session with: ask them DIRECTLY.
                            let session_peers: std::collections::HashSet<[u8; 32]> =
                                outbox.peer_ids().into_iter().collect();
                            let mut kept = 0usize;
                            let mut direct_ok = 0usize;
                            let mut walk_ok = 0usize;
                            let mut failed = 0usize;
                            for relay in relays {
                                let key = relay_directory_dht_key(&relay);
                                // FRESHNESS-gated (not a bare `is_some`): a present-but-
                                // stale entry is filtered out by every circuit-building
                                // consumer (`discover_relay_hops`), so it must be
                                // re-fetched, not treated as a hit.
                                let fresh = !discover_relay_hops_cached(
                                    std::slice::from_ref(&relay),
                                    |n| dht_for_publish.get_local(&relay_directory_dht_key(n)),
                                    now_unix,
                                    DEFAULT_FRESHNESS_WINDOW_SECS,
                                    &relay_entry_verify_cache,
                                )
                                .is_empty();
                                if fresh {
                                    continue;
                                }
                                kept += 1;
                                // DIRECT-FIRST for connected relays: the RD entry is
                                // store_local-only at its OWN relay (republished every
                                // tick, never replicated to the key's K-closest), and
                                // that relay is XOR-FAR from its own RD key — so the
                                // iterative walk, which converges toward the key and
                                // admits only strictly-closer contacts, can fail to ever
                                // query the holder even over a live session (device-
                                // observed have:0 under 3/3 seed sessions 2026-07-07).
                                // A single-hop FIND_VALUE to that exact peer resolves
                                // deterministically. Fall back to the iterative walk for
                                // routing-table-only relays or a direct miss.
                                let mut from_direct = false;
                                let bytes = if session_peers.contains(&relay) {
                                    match dht_for_publish
                                        .find_value_from_peer(relay, key, Arc::clone(&outbox))
                                        .await
                                    {
                                        Some(b) => {
                                            from_direct = true;
                                            Some(b)
                                        }
                                        None => {
                                            dht_for_publish
                                                .find_value_iterative_network(
                                                    key,
                                                    Arc::clone(&outbox),
                                                )
                                                .await
                                        }
                                    }
                                } else {
                                    dht_for_publish
                                        .find_value_iterative_network(key, Arc::clone(&outbox))
                                        .await
                                };
                                let Some(bytes) = bytes else {
                                    failed += 1;
                                    continue;
                                };
                                // Re-verify the REMOTE response before caching (the
                                // RD key is well-known; a peer could serve another
                                // node's entry under it to steer our hop choice).
                                if matches!(
                                    decode_entry(&bytes),
                                    Ok(e) if e.node_id == relay && verify_entry(&e).is_ok()
                                ) {
                                    dht_for_publish.store_local(key, bytes);
                                    if from_direct {
                                        direct_ok += 1;
                                    } else {
                                        walk_ok += 1;
                                    }
                                } else {
                                    failed += 1;
                                }
                            }
                            if kept > 0 {
                                log::info!(
                                    "anonymity.relay_directory.keeper_warm stale={kept} direct={direct_ok} walk={walk_ok} failed={failed} session_peers={}",
                                    session_peers.len(),
                                );
                            }
                        }
                        // Rebuild hosted onion-service circuits nearing their TTL.
                        access_for_onion.maintain_onion_circuits(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                        );
                        Self::tick_prune_completed_task_handles(&tasks);
                        // Advance heartbeat so the watchdog knows we're alive.
                        health_tick.fetch_add(1, Ordering::Relaxed);
                        // Advance the throttle counter for next iteration.
                        tick_index = tick_index.wrapping_add(1);
                    }
                    Ok(_) = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }

    /// update the TX queue depth reading in the congestion monitor.
    pub fn tick_update_congestion_depth(
        session_tx_registry: &Arc<RwLock<veil_session::SessionTxRegistry>>,
        congestion_monitor: &Arc<veil_congestion::CongestionMonitor>,
    ) {
        let depth = rlock!(session_tx_registry).total_queued();
        congestion_monitor.set_tx_queue_depth(depth);
    }

    /// 400.5: report every component's memory usage to the budget
    /// then evict 10 % of the lowest-priority component when over budget.
    #[allow(clippy::too_many_arguments)]
    pub fn tick_account_memory_and_evict_over_budget(
        memory_budget: &Arc<crate::memory::MemoryBudget>,
        session_tx_registry: &Arc<RwLock<veil_session::SessionTxRegistry>>,
        route_cache: &Arc<std::sync::RwLock<veil_routing::RouteCache>>,
        dht: &Arc<veil_dht::KademliaService>,
        peer_pubkeys: &PeerPubkeysCache,
        peer_vivaldi: &veil_dispatcher::PeerVivaldiCache,
    ) {
        use crate::memory::MemoryComponent;
        let session_mem = rlock!(session_tx_registry).estimated_memory();
        memory_budget.report(MemoryComponent::Sessions, session_mem);
        let rc_size = rlock!(route_cache).len();
        memory_budget.report(MemoryComponent::RouteCache, rc_size * 200);
        let dht_entries = dht.stored_keys();
        memory_budget.report(MemoryComponent::DhtStore, dht_entries * 4096);
        let pk_count = lock!(peer_pubkeys).map_len();
        memory_budget.report(MemoryComponent::PubkeyCache, pk_count * 80);
        let viv_count = rlock!(peer_vivaldi).len();
        memory_budget.report(MemoryComponent::Vivaldi, viv_count * 48);

        if !memory_budget.over_budget() {
            return;
        }
        let Some((comp, _usage)) = memory_budget.eviction_candidate() else {
            return;
        };
        match comp {
            MemoryComponent::Sessions => {
                wlock!(session_tx_registry).evict_lru(10);
            }
            MemoryComponent::RouteCache => {
                let new_cap = rc_size.saturating_sub(rc_size / 10).max(128);
                wlock!(route_cache).resize(new_cap);
            }
            MemoryComponent::Vivaldi => {
                let mut viv = wlock!(peer_vivaldi);
                let to_remove = viv.len() / 10;
                let mut oldest: Vec<([u8; 32], std::time::Instant)> =
                    viv.iter().map(|(k, (_, ts))| (*k, *ts)).collect();
                oldest.sort_by_key(|(_, ts)| *ts);
                for (k, _) in oldest.into_iter().take(to_remove) {
                    viv.remove(&k);
                }
            }
            MemoryComponent::PubkeyCache => {
                let mut cache = lock!(peer_pubkeys);
                let to_remove = cache.map_len() / 10;
                cache.evict_oldest(to_remove);
            }
            MemoryComponent::DhtStore => {
                dht.cleanup_expired(std::time::Instant::now());
            }
        }
    }

    /// Enforce the mailbox/outbox TTLs. Both stores bound total bytes on the
    /// `put` path, but a blob that is never ack'd (recipient never fetches) is
    /// otherwise reclaimed only under global-quota LRU pressure — never by time
    /// — so the documented 7-day mailbox / 30-day outbox TTLs need an explicit
    /// periodic prune. This stage was silently dropped when the old
    /// `MailboxCleanup` loop was renamed to the generic runtime-maintenance
    /// loop; without it the TTLs were inert and a never-ack'd blob held its
    /// quota slot forever. Best-effort: a prune error is logged, not fatal.
    fn tick_prune_expired_mailbox(
        mailbox: Option<&Arc<veil_mailbox::Mailbox>>,
        outbox: Option<&Arc<veil_mailbox::Outbox>>,
        logger: &Arc<NodeLogger>,
    ) {
        if let Some(mb) = mailbox {
            match mb.prune_expired() {
                Ok(n) if n > 0 => {
                    logger.info("mailbox.ttl_evicted", format!("blobs_removed={n}"));
                }
                Ok(_) => {}
                Err(e) => {
                    logger.warn("mailbox.ttl_prune_failed", format!("error={e}"));
                }
            }
        }
        if let Some(ob) = outbox {
            match ob.prune_expired() {
                Ok(n) if n > 0 => {
                    logger.info("outbox.ttl_evicted", format!("entries_removed={n}"));
                }
                Ok(_) => {}
                Err(e) => {
                    logger.warn("outbox.ttl_prune_failed", format!("error={e}"));
                }
            }
        }
    }

    /// Evict expired entries from the primary stores (gateway, discovery, DHT,
    /// chunk reassembler). Mailbox/outbox TTLs are handled separately by
    /// [`Self::tick_prune_expired_mailbox`].
    #[allow(clippy::too_many_arguments)]
    pub fn tick_evict_expired_primary_stores(
        gateway: &Arc<veil_gateway::GatewayService>,
        discovery: &Arc<veil_discovery::DiscoveryService>,
        dht: &Arc<veil_dht::KademliaService>,
        chunk_reassembler: &Arc<Mutex<veil_dispatcher::envelope_chunks::EnvelopeChunkReassembler>>,
        logger: &Arc<NodeLogger>,
        now: std::time::Instant,
    ) -> PrimaryEvictionCounts {
        gateway.cleanup_expired(now);

        let discovery_before = discovery.entry_count();
        discovery.cleanup_expired(now);
        let discovery_evicted = discovery_before.saturating_sub(discovery.entry_count());

        let dht_before = dht.stored_keys();
        dht.cleanup_expired(now);
        let dht_evicted = dht_before.saturating_sub(dht.stored_keys());

        // evict stale chunked transfers.
        let chunk_evicted = lock!(chunk_reassembler).evict_stale();
        if chunk_evicted > 0 {
            logger.info(
                "chunk.evict_stale",
                format!("evicted {chunk_evicted} stale transfer(s)"),
            );
        }

        PrimaryEvictionCounts {
            discovery_evicted,
            dht_evicted,
        }
    }

    /// Increment the `storage_evictions` counter once per evicted entry
    /// across discovery / DHT. No-op when the metric is unconfigured.
    pub fn tick_record_eviction_metrics(
        evicted: PrimaryEvictionCounts,
        metrics: Option<&Arc<NodeMetrics>>,
    ) {
        let total = evicted.discovery_evicted + evicted.dht_evicted;
        if total == 0 {
            return;
        }
        let Some(m) = metrics else { return };
        for _ in 0..total {
            m.inc_storage_evictions();
        }
    }

    /// Evict stale entries from the secondary caches (route cache, RTT
    /// rate limiter, reputation, ban list, violations, ML-KEM key cache).
    /// removed the replica quorum / fetch replica eviction.
    /// Returns `(route_cache_size, banned_peers)` for the summary refresh step.
    #[allow(clippy::too_many_arguments)]
    pub fn tick_evict_secondary_caches(
        route_cache: &Arc<std::sync::RwLock<veil_routing::RouteCache>>,
        rtt_table: &Arc<Mutex<veil_routing::RttTable>>,
        rate_limiter: &Arc<Mutex<veil_abuse::PerPeerLimiter>>,
        reputation: Option<&Arc<Mutex<veil_reputation::ReputationTracker>>>,
        ban_list: &Arc<Mutex<veil_abuse::BanList>>,
        violation_tracker: &Arc<Mutex<veil_abuse::ViolationTracker>>,
        peer_mlkem_keys: &Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>,
        e2e_key_ttl: std::time::Duration,
    ) -> (usize, usize) {
        let route_cache_size = {
            let mut rc = wlock!(route_cache);
            rc.evict_expired();
            rc.len()
        };
        lock!(rtt_table).evict_stale();
        lock!(rate_limiter).evict_stale();
        if let Some(rep) = reputation {
            lock!(rep).evict_stale(std::time::Duration::from_secs(
                veil_proto::budget::REPUTATION_STALE_SECS,
            ));
        }
        let banned_peers = {
            let mut bl = lock!(ban_list);
            bl.evict_expired();
            bl.len()
        };
        lock!(violation_tracker).evict_stale();
        // Both clocks: the TTL says how long ago we learned the key, and the
        // key's own signed window says whether its owner still stands behind
        // it. A key whose certificate closed is dead weight the reads already
        // refuse, so it goes here too rather than sitting until the TTL
        // (report20 V18-M12).
        let now_unix = veil_util::unix_secs_now_u64();
        wlock!(peer_mlkem_keys).retain(
            |_, (key, cached_at): &mut (veil_e2e::PeerMlKemKey, std::time::Instant)| {
                cached_at.elapsed() < e2e_key_ttl && key.usable_at(now_unix).is_some()
            },
        );
        (route_cache_size, banned_peers)
    }

    /// sweep stale entries out of the client-side
    /// transport cache shared by every `NetworkPeerQuerier` on this
    /// node. Cheap O(n) — `n` is bounded at `MAX_TRANSPORT_CACHE_ENTRIES`
    /// (~4 KiB worth of node_id keys).
    pub fn tick_evict_transport_cache(
        cache: &Arc<Mutex<veil_dht::transport_cache::TransportCache>>,
    ) {
        lock!(cache).evict_stale();
    }

    /// follow-up: refresh the dispatcher's adaptive params
    /// from the live routing table + active session count so the
    /// responder-proximity gate tightens as the network grows, without
    /// requiring an operator-driven `node reload`. Mirrors the
    /// computation in `reload_cycle` (`from_network_size` for cache/
    /// k-bucket fields, `min_responder_prefix_bits_from_observed`
    /// for the gate) so behavior is identical between explicit reload
    /// and periodic tick.
    pub fn tick_refresh_adaptive_params(
        dispatcher_params: &Arc<std::sync::RwLock<veil_cfg::adaptive::AdaptiveParams>>,
        dht: &Arc<veil_dht::KademliaService>,
        session_tx_registry: &Arc<RwLock<veil_session::SessionTxRegistry>>,
    ) {
        let rt_size = dht.routing_table_size();
        let sessions = rlock!(session_tx_registry).len();
        let est = veil_cfg::adaptive::estimate_network_size(rt_size, sessions);
        let mut params = veil_cfg::adaptive::AdaptiveParams::from_network_size(est.estimated_n);
        // feed the responder-proximity gate from
        // the **verified-handshake** session count only. The DHT routing
        // table is Sybil-influenceable (anyone can be inserted via
        // FIND_NODE responses), so combining it into the observed-peer
        // signal would let an attacker inflate the gate and reject
        // legitimate close-key responders. Cache sizes (`from_network_size`
        // above) keep the larger `est` because oversizing caches has no
        // security impact, only memory cost.
        params.min_responder_prefix_bits =
            veil_cfg::adaptive::AdaptiveParams::min_responder_prefix_bits_from_observed(sessions);
        // Single writer-lock acquisition; readers (recursive-response
        // handler in dispatcher/routing.rs) take the reader lock — no
        // contention in practice (gate read is one u32 copy).
        *wlock!(dispatcher_params) = params;
    }

    /// backlog: re-mint the local node's transport
    /// announcement at half-validity and re-gossip the fresh bundle
    /// to every live session peer via `AnnounceTransport`.
    ///
    /// Cheap no-op when the existing announcement is fresh
    /// (one HashMap lookup + one comparison). When re-minting is
    /// needed (~50 µs Ed25519 sign), a single `send_oneway` per live
    /// peer follows — bounded by the session count, typically O(K).
    ///
    /// Without this tick, a long-running peer's announcement expires
    /// `ANNOUNCEMENT_VALIDITY_SECS` (~30 days) after startup, after
    /// which `ResolveTransport(local)` returns `not_found` everywhere
    /// — censor-as-network-observer can simply wait it out.
    /// persist the discovered-peer cache to disk if any
    /// entries are present. Cheap (≤ 32 entries × ~250 B JSON ≈ 8 KB
    /// atomic write) and bounded — won't grow with uptime. No-op when
    /// the cache is in-memory only (`discovered_peers_cache_path = None`).
    pub fn tick_save_discovered_peers_cache(
        cache: &Arc<Mutex<veil_bootstrap::DiscoveredPeerCache>>,
    ) {
        let guard = lock!(cache);
        if guard.is_empty() {
            return;
        }
        // We swallow (don't propagate) save errors — a transient EIO
        // shouldn't bring the maintenance tick down. Cache will retry
        // next interval.
        let _ = guard.save();
    }

    /// publish (or re-publish) the local relay-directory
    /// entry to the DHT. Fires only when the operator opted in via
    /// `[anonymity].relay_capable = true`; otherwise no-op. When
    /// enabled, builds a fresh signed entry every tick (low cost: one
    /// Ed25519 sign + one DHT-store-local), so the entry's
    /// `last_published_unix` advances and downstream senders see the
    /// node as "freshly alive" inside the 24h freshness window.
    ///
    /// Returns `true` when an entry was published this tick (for
    /// metrics + tests); `false` when the no-op branch fired.
    pub fn tick_publish_relay_directory_entry(
        anonymity_relay_capable: bool,
        anonymity_advertised_bps: u32,
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
    ) -> bool {
        if !anonymity_relay_capable {
            return false;
        }
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let x25519_pk = x25519_dalek::PublicKey::from(anonymity_x25519_sk).to_bytes();
        let node_id = *local_identity.node_id.as_bytes();
        let bytes = match veil_anonymity::directory::sign_entry(
            node_id,
            x25519_pk,
            anonymity_advertised_bps,
            now_unix,
            &local_identity.public_key,
            &local_identity.private_key,
            local_identity.algo,
        ) {
            Ok(b) => b,
            Err(e) => {
                logger.warn("anonymity.relay_directory.sign_failed", format!("err={e}"));
                return false;
            }
        };
        let key = veil_anonymity::directory::relay_directory_dht_key(&node_id);
        dht.store_local(key, bytes);
        true
    }

    /// periodically re-sign + DHT-store every
    /// active `RendezvousAd` for receivers using rendezvous-routed
    /// inbound delivery.
    ///
    /// Per-entry flow:
    /// 1. Read existing ad from local DHT cache (key derived from
    ///    `local_node_id`, NOT from rendezvous_node_id — receivers
    ///    publish under their own identity so senders looking up
    ///    `@receiver` find them).
    /// 2. Decode + check freshness. PLAIN slots are GENERATION-batched:
    ///    they are only skipped when every plain slot is fresh AND all
    ///    share one `valid_from` stamp — otherwise ALL plain slots are
    ///    re-signed together with a single new stamp, so senders can
    ///    identify the receiver's current relay set as "the ads with the
    ///    newest valid_from" and never spread introduces onto a stale
    ///    relay from an older generation (`cookie_unknown` black hole).
    ///    Ephemeral slots keep independent per-slot freshness.
    /// 3. Otherwise sign a fresh ad with `valid_from = now`
    ///    `valid_until = now + entry.validity_window_secs` and
    ///    `dht.store_local(...)`.
    ///
    /// Returns the count of ads refreshed this tick (for metrics +
    /// tests). Empty `entries` → 0 with no DHT mutation.
    /// Publish this receiver's ads under EVERY address it receives at.
    ///
    /// The address list is not a parameter on purpose. It was, for four call
    /// sites, and a receiver that is findable at one address and not the other
    /// is exactly the defect this exists to close — so the one thing a caller
    /// could get wrong is the one thing it no longer passes. Hand it the
    /// identity cell this node already holds; which addresses that means is
    /// `rendezvous_ad_binding::receiver_addresses`, in one place.
    pub(super) fn publish_live_rendezvous_ads(
        anonymity: &super::anonymity_state::AnonymityState,
        local_identity: &crate::local_identity::HandshakeIdentity,
        sovereign: &super::identity_state::SovereignIdentityCell,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        registry: &Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>,
    ) -> usize {
        // Acquire the publication lock BEFORE reading the entries. The
        // registry may change again while we sign, so check it before saving
        // evidence for the next pass as well.
        let mut state = lock!(anonymity.live_ad_publication);
        let entries = lock!(anonymity.rendezvous_publisher_entries).clone();
        Self::publish_tracked_rendezvous_ads(
            super::anonymity_state::RendezvousAdNamespace::Live,
            &mut state,
            &entries,
            &anonymity.x25519_sk,
            local_identity,
            sovereign,
            dht,
            logger,
            registry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_tracked_rendezvous_ads(
        namespace: super::anonymity_state::RendezvousAdNamespace,
        state: &mut LiveAdPublication,
        entries: &[veil_anonymity::rendezvous::RendezvousPublisherEntry],
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        sovereign: &super::identity_state::SovereignIdentityCell,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        registry: &Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>,
    ) -> usize {
        let addresses = super::rendezvous_ad_binding::receiver_addresses(
            *local_identity.node_id.as_bytes(),
            sovereign,
        );
        let now = veil_util::unix_secs_now_u64();
        let boot_epoch = state.boot_epoch;
        let shared_address = sovereign.get().and_then(|identity| {
            let keys = &identity.document.identity_keys;
            keys.first()
                .filter(|first| keys.iter().any(|key| key.device_id != first.device_id))
                .map(|_| *identity.node_id())
        });
        state
            .batches
            .retain(|(_, receiver), _| addresses.contains(receiver));
        let mut count = 0;
        for receiver in addresses {
            let replicas = live_ad_replicas(dht, registry, receiver);
            let batch = state.batches.entry((namespace, receiver)).or_default();
            count += Self::publish_rendezvous_ads_with_plan(
                namespace,
                entries,
                anonymity_x25519_sk,
                local_identity,
                &receiver,
                dht,
                logger,
                Some(registry),
                now,
                Some(LiveAdPlan {
                    batch,
                    boot_epoch,
                    replicas: &replicas,
                    shared_address: shared_address == Some(receiver),
                }),
            );
            if replicas != live_ad_replicas(dht, registry, receiver)
                && let Some(batch) = batch
            {
                batch.replicas.clear();
            }
        }
        count
    }

    pub fn tick_publish_rendezvous_ads(
        entries: &Arc<Mutex<Vec<veil_anonymity::rendezvous::RendezvousPublisherEntry>>>,
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        sovereign: &super::identity_state::SovereignIdentityCell,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        session_tx_registry: Option<&Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>>,
    ) -> usize {
        let snapshot: Vec<_> = lock!(entries)
            .iter()
            .take(usize::from(
                veil_anonymity::rendezvous::MAX_RENDEZVOUS_AD_SLOTS,
            ))
            .cloned()
            .collect();
        Self::tick_publish_rendezvous_ads_in(
            super::anonymity_state::RendezvousAdNamespace::Live,
            &snapshot,
            anonymity_x25519_sk,
            local_identity,
            sovereign,
            dht,
            logger,
            session_tx_registry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn tick_publish_mailbox_ads(
        anonymity: &super::anonymity_state::AnonymityState,
        local_identity: &crate::local_identity::HandshakeIdentity,
        sovereign: &super::identity_state::SovereignIdentityCell,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        session_tx_registry: Option<&Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>>,
    ) -> usize {
        use veil_anonymity::rendezvous::MAX_RENDEZVOUS_AD_SLOTS;
        let mut state = lock!(anonymity.live_ad_publication);
        let now = veil_util::unix_secs_now_u64();
        let mut entries = {
            let mut mailbox_entries = lock!(anonymity.mailbox_publisher_entries);
            mailbox_entries
                .retain(|entry| super::service_tasks::mailbox_publisher_key_current(entry, now));
            mailbox_entries.clone()
        };
        // Native callers can still attach mailbox metadata to a live row.
        // Expose those rows to mailbox lookup without another DHT walk.
        for entry in lock!(anonymity.rendezvous_publisher_entries).iter() {
            if entries.len() >= usize::from(MAX_RENDEZVOUS_AD_SLOTS) {
                break;
            }
            if entry.ephemeral_ad_identity.is_none()
                && super::service_tasks::mailbox_publisher_key_current(entry, now)
                && (!entry.rendezvous_kem_pk.is_empty() || !entry.push_envelope.is_empty())
                && !entries.iter().any(|mailbox| {
                    mailbox.rendezvous_node_id == entry.rendezvous_node_id
                        && mailbox.auth_cookie == entry.auth_cookie
                })
            {
                entries.push(entry.clone());
            }
        }
        if let Some(registry) = session_tx_registry {
            return Self::publish_tracked_rendezvous_ads(
                super::anonymity_state::RendezvousAdNamespace::Mailbox,
                &mut state,
                &entries,
                &anonymity.x25519_sk,
                local_identity,
                sovereign,
                dht,
                logger,
                registry,
            );
        }
        Self::tick_publish_rendezvous_ads_in(
            super::anonymity_state::RendezvousAdNamespace::Mailbox,
            &entries,
            &anonymity.x25519_sk,
            local_identity,
            sovereign,
            dht,
            logger,
            session_tx_registry,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn tick_publish_rendezvous_ads_in(
        namespace: super::anonymity_state::RendezvousAdNamespace,
        entries: &[veil_anonymity::rendezvous::RendezvousPublisherEntry],
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        sovereign: &super::identity_state::SovereignIdentityCell,
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        session_tx_registry: Option<&Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>>,
    ) -> usize {
        super::rendezvous_ad_binding::receiver_addresses(
            *local_identity.node_id.as_bytes(),
            sovereign,
        )
        .iter()
        .map(|receiver| {
            Self::publish_rendezvous_ads_at(
                namespace,
                entries,
                anonymity_x25519_sk,
                local_identity,
                receiver,
                dht,
                logger,
                session_tx_registry,
            )
        })
        .sum()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_rendezvous_ads_at(
        namespace: super::anonymity_state::RendezvousAdNamespace,
        entries: &[veil_anonymity::rendezvous::RendezvousPublisherEntry],
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        // The address the ad NAMES, which is not always the address that signs
        // it. A sovereign identity whose device key is not its master — every
        // hybrid one, every device restored from a certificate — is known to
        // its contacts by the identity address and must advertise there; the
        // signing key is still this device's, and the identity document is what
        // ties the two (`rendezvous_ad_binding::ad_binding_ok`). Callers publish
        // once per address in `receiver_addresses`.
        receiver_node_id: &[u8; 32],
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        // When wired, NON-ephemeral ads are also replicated to their K-closest
        // peers so a SENDER can discover the receiver's relay cross-node. `None`
        // (boot/tests) keeps the legacy local-only behaviour.
        session_tx_registry: Option<&Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>>,
    ) -> usize {
        Self::publish_rendezvous_ads_with_plan(
            namespace,
            entries,
            anonymity_x25519_sk,
            local_identity,
            receiver_node_id,
            dht,
            logger,
            session_tx_registry,
            veil_util::unix_secs_now_u64(),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_rendezvous_ads_with_plan(
        namespace: super::anonymity_state::RendezvousAdNamespace,
        entries: &[veil_anonymity::rendezvous::RendezvousPublisherEntry],
        anonymity_x25519_sk: &x25519_dalek::StaticSecret,
        local_identity: &crate::local_identity::HandshakeIdentity,
        receiver_node_id: &[u8; 32],
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        logger: &Arc<veil_observability::NodeLogger>,
        session_tx_registry: Option<&Arc<RwLock<veil_session::tx_registry::SessionTxRegistry>>>,
        now_unix: u64,
        live: Option<LiveAdPlan<'_>>,
    ) -> usize {
        // Each entry gets its own DHT slot. The live and mailbox sets each
        // stamp their own generation, since their relay choices can change
        // independently.
        //
        // Per-slot freshness check: if an existing ad in that slot
        // hasn't crossed half its validity window, skip re-signing it.
        // Operators with churning entry sets (entry added between
        // ticks) get their new entries published next tick — acceptable
        // since the maintenance period is short.
        use veil_anonymity::rendezvous::{
            MAX_RENDEZVOUS_AD_SLOTS, decode_rendezvous_ad, is_currently_valid,
            sign_rendezvous_ad_v5,
        };
        let snapshot = &entries[..entries.len().min(usize::from(MAX_RENDEZVOUS_AD_SLOTS))];
        if snapshot.is_empty() {
            if let Some(batch) = live.and_then(|plan| plan.batch.as_mut()) {
                batch.replicas.clear();
            }
            return 0;
        }
        let receiver_node_id = *receiver_node_id;
        let receiver_x25519_pk = x25519_dalek::PublicKey::from(anonymity_x25519_sk).to_bytes();
        // Slot-level freshness probe. Time freshness alone is NOT enough:
        // the recipient can fail over to another relay while the previous
        // ad still has most of its validity window left. Skipping solely on
        // `valid_until` leaves the old relay/cookie published until
        // half-life, and senders then black-hole every introduce at a relay
        // where the recipient is no longer registered. Only treat an ad as
        // fresh when it is both cryptographically valid and an exact
        // projection of the current publisher entry, so any route or
        // envelope change is visible on the next maintenance tick.
        // Return its generation and whether it is our exact projection.
        let fresh_slot =
            |idx: usize, entry: &veil_anonymity::rendezvous::RendezvousPublisherEntry| {
                let (ad_node_id, issuer_pk, issuer_algo) = match &entry.ephemeral_ad_identity {
                    Some(eph) => (eph.pseudo_node_id, eph.public_key.as_str(), eph.algo),
                    None => (
                        receiver_node_id,
                        local_identity.public_key.as_str(),
                        local_identity.algo,
                    ),
                };
                let dht_key = namespace.key(&ad_node_id, idx as u8);
                let existing_bytes = dht.get_local(&dht_key)?;
                let ad = decode_rendezvous_ad(&existing_bytes).ok()?;
                // A sibling device's ad in this slot is not ours to overwrite
                // while it is fresh. Plain slots only: an ephemeral ad lives
                // under a pseudo identity no sibling shares.
                if entry.ephemeral_ad_identity.is_none()
                    && held_by_a_sibling(dht, &ad, &ad_node_id, issuer_pk, now_unix)
                {
                    return Some((ad.valid_from_unix, false, existing_bytes));
                }
                // The SAME rule the sender's resolver applies, so a node
                // cannot sit re-signing an ad every tick that senders accept,
                // nor keep one they refuse.
                (super::rendezvous_ad_binding::ad_binding_ok(dht, &ad)
                    && is_currently_valid(&ad, now_unix).is_ok()
                    && ad.receiver_node_id == ad_node_id
                    && ad.issuer_pk == issuer_pk
                    && ad.issuer_algo == issuer_algo
                    && ad.rendezvous_node_id == entry.rendezvous_node_id
                    && ad.auth_cookie == entry.auth_cookie
                    && ad.receiver_x25519_pk == receiver_x25519_pk
                    && ad.push_envelope == entry.push_envelope
                    && ad.wake_hmac_envelope == entry.wake_hmac_envelope
                    && ad.rendezvous_kem_algo == entry.rendezvous_kem_algo
                    && ad.rendezvous_kem_pk == entry.rendezvous_kem_pk
                    && ad_is_current(
                        ad.valid_from_unix,
                        ad.valid_until_unix,
                        entry.validity_window_secs,
                        entry.rendezvous_kem_valid_until_unix,
                        now_unix,
                    ))
                .then_some((ad.valid_from_unix, true, existing_bytes))
            };
        // GENERATION batching for the PLAIN (sovereign-signed) slots: senders
        // resolve the union of every slot's replicas across the DHT, and a
        // still-valid ad for a relay the receiver has since left cannot be
        // recalled — the relay dropped the registration the moment the session
        // closed, so an introduce there is dropped as `cookie_unknown`. The
        // sender therefore needs a way to tell "the receiver's CURRENT relay
        // set" apart from that stale tail. Contract: all plain slots are
        // re-signed TOGETHER with one shared `valid_from` (the generation
        // stamp), so the live set is exactly "the ads carrying the newest
        // valid_from" and the send path can refuse to spread onto any relay
        // from an older generation. Replacements and refreshes stamp the
        // whole set. A proven append may extend the current generation.
        // Ephemeral (onion-service) ads live in a different DHT key space and
        // keep independent per-slot freshness.
        let plain = snapshot
            .iter()
            .all(|entry| entry.ephemeral_ad_identity.is_none());
        let stamps: Vec<_> = snapshot
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.ephemeral_ad_identity.is_none())
            .map(|(idx, entry)| fresh_slot(idx, entry).map(|(stamp, owned, _)| (stamp, owned)))
            .collect();
        let shared_address = live.as_ref().is_some_and(|plan| plan.shared_address);
        let previous = live.as_ref().and_then(|plan| plan.batch.as_ref());
        let same_placement = live.as_ref().zip(previous).is_some_and(|(plan, batch)| {
            plain && !plan.replicas.is_empty() && plan.replicas == batch.replicas
        });
        // Only append to an exact prefix we published on these same sessions.
        // A different signed record, a reused slot, a lost session, or a
        // changed key goes through the complete publication immediately.
        let extension = live.as_ref().and_then(|plan| {
            let batch = plan.batch.as_ref()?;
            let from = batch.generation;
            let prefix = batch.slots;
            let same_scope = !shared_address
                && same_placement
                && batch.appendable
                && prefix < snapshot.len()
                && now_unix.saturating_sub(from) <= 60;
            (same_scope
                && stamps[..prefix]
                    .iter()
                    .all(|stamp| *stamp == Some((from, true)))
                && snapshot[prefix..].iter().enumerate().all(|(i, entry)| {
                    dht.get_local(&namespace.key(&receiver_node_id, (prefix + i) as u8))
                        .is_none()
                        && ad_valid_until(
                            from,
                            from.saturating_add(entry.validity_window_secs),
                            entry.rendezvous_kem_valid_until_unix,
                        )
                        .is_some_and(|until| {
                            now_unix < until
                                && ad_is_current(
                                    from,
                                    until,
                                    entry.validity_window_secs,
                                    entry.rendezvous_kem_valid_until_unix,
                                    now_unix,
                                )
                        })
                }))
            .then_some(batch)
        });
        let retained = extension.map_or(0, |batch| batch.slots);
        let plain_generation = extension.map_or(now_unix, |batch| batch.generation);
        let offered_slots = previous
            .filter(|batch| {
                !shared_address && same_placement && batch.generation == plain_generation
            })
            .map_or(0, |batch| batch.slots);
        let shrank = previous.is_some_and(|batch| {
            !shared_address && plain && batch.slots > snapshot.len() && batch.generation < now_unix
        });
        let plain_batch_fresh = !shrank
            && stamps.iter().all(|s| s.is_some())
            && stamps
                .windows(2)
                .all(|w| w[0].map(|s| s.0) == w[1].map(|s| s.0));
        let expected_replicas = live.as_ref().map_or(0, |plan| {
            plan.replicas
                .len()
                .min(veil_proto::budget::DHT_REPLICATION_K)
        });
        let reoffer_fresh = plain && expected_replicas > 0 && !same_placement;
        let mut all_admitted = expected_replicas > 0;
        let mut reoffered_generation = None;
        let mut published = 0usize;
        let mut reused = 0usize;
        for (idx, entry) in snapshot.iter().enumerate() {
            // A location-anonymous entry's ad is keyed and signed under its own
            // PSEUDO identity, which has nothing to do with the address this
            // pass publishes for — so every pass would produce the same ad at
            // the same key, and only the first of them writes anything. Skip
            // the rest.
            //
            // WORK, not safety, and the difference is worth stating: what keeps
            // the pseudo identity unlinked is that the ad's KEY is the pseudo
            // id, which is true whichever pass writes it. Removing this line
            // changes nothing observable — the later pass finds its own ad
            // fresh and skips — which is why no test can hold it in place.
            if entry.ephemeral_ad_identity.is_some()
                && receiver_node_id != *local_identity.node_id.as_bytes()
            {
                continue;
            }
            // Δ2-c: a LOCATION-ANONYMOUS service signs + DHT-keys its ad under a
            // per-service PSEUDO identity, so the ad never reveals the sovereign
            // node_id (which would link the identity to its live rendezvous
            // point). A plain rendezvous receiver uses the sovereign identity (so
            // senders discover the ad by its real node_id).
            let (ad_node_id, issuer_pk, issuer_sk, issuer_algo) = match &entry.ephemeral_ad_identity
            {
                Some(eph) => (
                    eph.pseudo_node_id,
                    eph.public_key.as_str(),
                    eph.private_key.as_str(),
                    eph.algo,
                ),
                None => (
                    receiver_node_id,
                    local_identity.public_key.as_str(),
                    local_identity.private_key.as_str(),
                    local_identity.algo,
                ),
            };
            let dht_key = namespace.key(&ad_node_id, idx as u8);
            // Several confirmations can arrive in the same Unix second.
            // Even a general re-publication would use the same generation
            // then. Reuse identical slots offered on the same registrations.
            if idx < retained
                || (idx < offered_slots && stamps[idx] == Some((plain_generation, true)))
            {
                reused += 1;
                continue;
            }
            // Freshness: plain slots are generation-batched (all fresh AND
            // sharing one valid_from stamp, see `plain_batch_fresh`) so the
            // send path can identify the current relay set by the newest
            // stamp; ephemeral slots keep independent per-slot freshness.
            let slot = (entry.ephemeral_ad_identity.is_some() || shared_address || reoffer_fresh)
                .then(|| fresh_slot(idx, entry))
                .flatten();
            let fresh = if entry.ephemeral_ad_identity.is_some() || shared_address {
                slot.is_some()
            } else {
                plain_batch_fresh
            };
            if fresh {
                if reoffer_fresh
                    && let Some((generation, true, bytes)) = slot
                    && let Some(tx_reg) = session_tx_registry
                {
                    reoffered_generation.get_or_insert(generation);
                    // A fresh local record may predate the current sessions.
                    // Offer the same signed value and leave sibling ads alone.
                    let admitted = crate::identity_local::publisher_dht::replicate_latest_dht_value(
                        dht,
                        tx_reg,
                        receiver_node_id,
                        dht_key,
                        bytes,
                        generation,
                    );
                    all_admitted &= admitted == expected_replicas;
                }
                reused += 1;
                continue;
            }
            let valid_from = if entry.ephemeral_ad_identity.is_none() {
                plain_generation
            } else {
                now_unix
            };
            let valid_until = valid_from.saturating_add(entry.validity_window_secs);
            let Some(valid_until) = ad_valid_until(
                valid_from,
                valid_until,
                entry.rendezvous_kem_valid_until_unix,
            ) else {
                logger.warn(
                    "anonymity.rendezvous_ad.relay_key_expired",
                    format!(
                        "slot={idx} relay key valid_until={} is not in the future; \
                         not republishing this ad",
                        entry.rendezvous_kem_valid_until_unix,
                    ),
                );
                continue;
            };
            // mint a capability token and stash
            // it in the ad alongside the existing push_envelope. Senders
            // that read the ad via DHT include the token in their PUTs;
            // relays running with `require_capability_token = true` use this
            // to gate inbound mailbox deposits.
            //
            // For Ed25519 / Falcon-512 only. Hybrid (Ed25519+Falcon-512)
            // identities skip the token mint and publish a tokenless ad —
            // verify primitive doesn't support hybrid signatures.
            // Relays running require=true will reject puts from such senders;
            // operators with hybrid identities should keep require=false until
            // grows hybrid support.
            // v2 (relay-bound): per-replica token signed by entry.rendezvous_node_id.
            // Each ad carries a token that only its own replica accepts;
            // a malicious relay observing one cannot replay to another.
            // Δ2-c: a pseudo-signed (onion-service) ad skips the capability token
            // — it is discovered via the blinded descriptor, not by mailbox PUTs,
            // and the token mint requires the sovereign HandshakeIdentity anyway.
            let cap_token = if entry.ephemeral_ad_identity.is_some() {
                Vec::new()
            } else {
                mint_capability_token_for_ad(
                    local_identity,
                    entry.rendezvous_node_id,
                    valid_from,
                    valid_until,
                    logger,
                )
            };
            let bytes = match sign_rendezvous_ad_v5(
                ad_node_id,
                entry.rendezvous_node_id,
                entry.auth_cookie,
                receiver_x25519_pk,
                valid_from,
                valid_until,
                &entry.push_envelope, // .10: empty when no push registered
                &cap_token,
                &entry.wake_hmac_envelope, // .10 slice 4.3.2: empty until receiver opts in via IPC (slice 4.3.3)
                entry.rendezvous_kem_algo, // v5: relay KEM key for anonymous mailbox deposit
                &entry.rendezvous_kem_pk,  // empty until set via set_rendezvous_relay_kem
                issuer_pk,
                issuer_sk,
                issuer_algo,
            ) {
                Ok(b) => b,
                Err(e) => {
                    logger.warn(
                        "anonymity.rendezvous_ad.sign_failed",
                        format!("slot={idx} err={e}"),
                    );
                    continue;
                }
            };
            // Replicate NON-EPHEMERAL ads to the K-closest peers so a SENDER can
            // discover them cross-node (the mailbox-relay discovery path).
            // Ephemeral (location-anonymous) ads are NOT replicated — that would
            // route the STORE under the real node for a pseudo-identity ad; they
            // stay local-only and use their own discovery path.
            if let Some(tx_reg) = session_tx_registry
                && entry.ephemeral_ad_identity.is_none()
            {
                let admitted = crate::identity_local::publisher_dht::replicate_latest_dht_value(
                    dht,
                    tx_reg,
                    receiver_node_id,
                    dht_key,
                    bytes.clone(),
                    valid_from,
                );
                all_admitted &= admitted == expected_replicas;
            }
            dht.store_local(dht_key, bytes);
            logger.info(
                "anonymity.rendezvous_ad.published",
                format!(
                    "slot={idx} rendezvous={} valid_until={valid_until}",
                    veil_util::hex_short(&entry.rendezvous_node_id),
                ),
            );
            published += 1;
        }
        let previous = previous.map(|batch| (batch.generation, batch.slots));
        if let Some(plan) = live {
            if plain && (published > 0 || reoffered_generation.is_some()) {
                let complete = all_admitted && reused + published == snapshot.len();
                // A set replacement in the same Unix second can still have
                // old sibling slots under this stamp at a remote replica.
                let reusable = !shared_address
                    && published > 0
                    && complete
                    && plain_generation > plan.boot_epoch
                    && (retained > 0 || previous.is_none_or(|(stamp, _)| stamp < plain_generation));
                let generation = if published > 0 {
                    plain_generation
                } else {
                    reoffered_generation.expect("an existing ad was offered")
                };
                let slots = previous
                    .filter(|(stamp, _)| *stamp == generation)
                    .map_or(snapshot.len(), |(_, slots)| slots.max(snapshot.len()));
                *plan.batch = Some(LiveAdBatch {
                    generation,
                    slots,
                    replicas: if complete {
                        plan.replicas.to_vec()
                    } else {
                        Vec::new()
                    },
                    appendable: reusable,
                });
            } else if !plain && let Some(batch) = plan.batch.as_mut() {
                batch.replicas.clear();
            }
        }
        published
    }

    pub fn tick_remint_local_announcement(
        dht: &Arc<veil_dht::kademlia::KademliaService>,
        session_outbox: &Arc<veil_session::SessionOutbox>,
    ) {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if dht.maybe_remint_local_announcement(now_unix).is_none() {
            return; // still fresh OR no source configured
        }
        // Re-gossip to every live peer — they each replace their
        // cached entry for our node_id with the new signature/expiry.
        for peer_id in session_outbox.peer_ids() {
            crate::runtime::send_local_announcement(dht, session_outbox, peer_id);
        }
    }

    /// re-issue the local sovereign delegation at
    /// half-validity so a long-running standalone node never lapses.
    ///
    /// Mirrors the `tick_remint_local_announcement` shape
    /// backlog: reads the active subkey's `valid_until_unix`, re-signs
    /// when `now + DELEGATION_VALIDITY_SECS / 2 ≥ valid_until`, then
    /// atomically writes the new document to
    /// `<veil_dir>/identity_document.bin`. The on-change mtime poll
    /// in `runtime/sovereign_republish.rs` (60 s cadence) picks up the
    /// new document and DHT-republishes — so the auto-reissue path is
    /// fully composed: tick re-signs → mtime-poll re-publishes → peers
    /// see the fresh `valid_until_unix` within ~1 minute.
    ///
    /// Standalone-mode only (master_pk == device_pk). Multi-device
    /// delegations require master-sk intervention from a different
    /// device; for those the tick logs at debug + is a no-op. The
    /// operator must run `veil-cli identity delegate-device` from
    /// the master before the existing 7-day delegation expires.
    /// Returns the freshly-reissued sovereign when a reissue happened, so the
    /// caller can swap it into its in-memory handle. Returns `None` on a no-op
    /// (skip / not standalone / no sovereign) OR on failure. CRITICAL: the
    /// caller MUST replace its `sovereign_identity` with the returned value —
    /// the reissue extends the in-memory `valid_until`, and without the swap the
    /// next 1 s maintenance tick reads the SAME stale `valid_until`, reissues
    /// again, and spins every second (re-signing + writing the doc forever,
    /// which degraded the seed nodes over days).
    pub fn tick_reissue_local_delegation(
        sovereign_identity: Option<&Arc<veil_identity::sovereign::SovereignIdentity>>,
        veil_dir: &std::path::Path,
        logger: &Arc<NodeLogger>,
        publication_time: Option<&VerifiedPublicationTime>,
    ) -> Option<Arc<veil_identity::sovereign::SovereignIdentity>> {
        let sov = sovereign_identity?;
        if !sov.is_standalone() {
            // Multi-device: master_sk lives elsewhere — the on-change
            // reload poll picks up an externally-re-signed doc within
            // 60 s when the operator drops the new bytes in.
            return None;
        }

        let now_unix = match publication_time {
            Some(time) => time.current_interval().ok()?.earliest_unix,
            None => veil_util::unix_secs_now_u64(),
        };

        let active_idx = sov.sig_key_idx as usize;
        let active_key = sov.document.identity_keys.get(active_idx)?;
        let valid_until = active_key.valid_until_unix;
        let half_validity = DELEGATION_VALIDITY_SECS / 2;
        if now_unix.saturating_add(half_validity) < valid_until {
            return None; // > half the validity window still remains; cheap no-op
        }
        if publication_time.is_some() && now_unix < sov.document.issued_at_unix {
            return None;
        }

        let new_valid_until = now_unix.saturating_add(DELEGATION_VALIDITY_SECS);
        let new_doc = match sov.reissue_self_delegation(now_unix, new_valid_until) {
            Ok(d) => d,
            Err(e) => {
                logger.warn(
                    "node.sovereign_identity.reissue_failed",
                    format!(
                        "node_id={} — reissue at half-validity failed: {e}",
                        veil_util::bytes_to_hex(sov.node_id()),
                    ),
                );
                return None;
            }
        };

        if let Some(time) = publication_time
            && let Err(error) =
                veil_identity::verify::verify_identity_document_at_publication_time(&new_doc, time)
        {
            logger.warn(
                "node.sovereign_identity.reissue_time_rejected",
                error.to_string(),
            );
            return None;
        }
        let path = veil_dir.join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE);
        if let Err(e) = veil_util::atomic_write(&path, &new_doc.encode()) {
            logger.warn(
                "node.sovereign_identity.reissue_persist_failed",
                format!(
                    "node_id={} — wrote re-signed doc but atomic_write failed: {e}",
                    veil_util::bytes_to_hex(sov.node_id()),
                ),
            );
            return None;
        }
        logger.info(
            "node.sovereign_identity.reissued",
            format!(
                "node_id={} prev_valid_until={} new_valid_until={} \
                 (standalone half-validity tick)",
                veil_util::bytes_to_hex(sov.node_id()),
                valid_until,
                new_valid_until,
            ),
        );
        // Reload the freshly-written doc so the caller's in-memory handle advances
        // to the new validity window — the next tick then short-circuits at the
        // `now + half_validity < valid_until` guard instead of re-reissuing.
        match veil_identity::sovereign::SovereignIdentity::load_from_dir(veil_dir) {
            Ok(reissued) => Some(Arc::new(reissued)),
            Err(e) => {
                logger.warn(
                    "node.sovereign_identity.reissue_reload_failed",
                    format!(
                        "node_id={} — reissued doc written but reload failed: {e}",
                        veil_util::bytes_to_hex(sov.node_id()),
                    ),
                );
                None
            }
        }
    }

    /// Refresh the PII-safe runtime summary exposed to admin endpoints.
    ///
    /// Audit M8: `mailbox_entries` now reports the real blob count from
    /// `Mailbox::stats()` (a cheap redb table-length read) instead of a
    /// hardcoded `0` that misled monitoring into reading "0 entries" when the
    /// figure was simply not measured. `None` (mailbox disabled) → genuinely 0;
    /// a transient stats read error keeps the previous value rather than
    /// reporting a false 0.
    #[allow(clippy::too_many_arguments)]
    pub fn tick_refresh_runtime_summary(
        runtime_summary: &Arc<Mutex<RuntimeSummary>>,
        state: &Arc<Mutex<NodeState>>,
        live_sessions: &Arc<
            Mutex<std::collections::BTreeMap<crate::types::LinkId, crate::types::SessionInfo>>,
        >,
        discovery: &Arc<veil_discovery::DiscoveryService>,
        dht: &Arc<veil_dht::KademliaService>,
        mesh_forwarder: &Arc<veil_mesh::MeshForwarder>,
        route_cache_size: usize,
        banned_peers: usize,
        mailbox: Option<&Arc<veil_mailbox::Mailbox>>,
    ) {
        let uptime_secs = lock_state(state).started_at.elapsed().as_secs();
        let active_sessions = lock!(live_sessions).len() as u64;
        mesh_forwarder.prune_neighbors();
        let mut summary = lock!(runtime_summary);
        summary.active_sessions = active_sessions;
        match mailbox {
            // mailbox disabled → genuinely zero stored entries.
            None => summary.mailbox_entries = 0,
            Some(mb) => {
                // A transient redb read error keeps the last good value rather
                // than reporting a misleading 0.
                if let Ok(stats) = mb.stats() {
                    summary.mailbox_entries = stats.blob_count as usize;
                }
            }
        }
        summary.discovery_entries = discovery.entry_count();
        summary.dht_keys = dht.stored_keys();
        summary.neighbor_count = mesh_forwarder.neighbor_count();
        summary.route_cache_size = route_cache_size;
        summary.banned_peers = banned_peers;
        summary.uptime_secs = uptime_secs;
    }

    /// Prune completed JoinHandles from `tasks.sessions` / `tasks.peers` to
    /// prevent unbounded growth on high-churn gateway nodes.
    pub fn tick_prune_completed_task_handles(tasks: &Arc<Mutex<RuntimeTasks>>) {
        let mut t = lock_tasks(tasks);
        t.sessions.retain(|h| !h.is_finished());
        t.peers.retain(|h| !h.is_finished());
    }
}

/// mint a mailbox capability token signed by
/// the receiver's identity sk, for stashing in `RendezvousAd.capability_token`.
///
/// Returns `vec![]` (empty / "no token") when:
/// * The local identity uses a hybrid (Ed25519+Falcon-512) signature —
///   verify primitive doesn't accept hybrid sigs yet.
/// * The base64 → raw conversion of the public key fails (config error).
/// * The signing routine fails.
///
/// Operators running mailbox with `require_capability_token = true` MUST
/// use a pure Ed25519 or Falcon-512 identity until grows
/// hybrid support. The empty fallback prevents pubishing a malformed
/// ad — receivers using hybrid simply won't have a token until then.
pub fn mint_capability_token_for_ad(
    local_identity: &crate::local_identity::HandshakeIdentity,
    relay_node_id: [u8; 32],
    valid_from_unix: u64,
    valid_until_unix: u64,
    logger: &NodeLogger,
) -> Vec<u8> {
    use base64::Engine as _;
    use veil_cfg::SignatureAlgorithm;
    let algo_byte = match local_identity.algo {
        SignatureAlgorithm::Ed25519 => veil_mailbox::ALGO_ED25519,
        SignatureAlgorithm::Falcon512 => veil_mailbox::ALGO_FALCON512,
        // Hybrid = no slice-1 support; receivers w/ hybrid keys publish
        // tokenless ads.
        _ => return Vec::new(),
    };
    // Public key on the wire is base64; decode to raw bytes.
    let pk_raw = match base64::engine::general_purpose::STANDARD.decode(&local_identity.public_key)
    {
        Ok(b) => b,
        Err(e) => {
            logger.warn(
                "mailbox.capability.mint",
                format!("base64 decode of pk failed: {e}"),
            );
            return Vec::new();
        }
    };
    let pk_b64 = local_identity.public_key.clone();
    let sk_b64 = local_identity.private_key.clone();
    let algo = local_identity.algo;
    let sign_fn = |msg: &[u8]| -> Vec<u8> {
        // Sign-failure is a config / fatal error. Empty sig produces
        // an invalid token that fails verify on the relay side; we
        // surface the empty bytes back to the caller which then stashes
        // empty `cap_token` in the ad. Logged at warn — operators
        // know what to do.
        veil_crypto::sign_message(algo, &pk_b64, &sk_b64, msg).unwrap_or_default()
    };
    // v2 bound token: relay_node_id is signed into the token, and the
    // relay's verify path checks expected_relay_id == its own node_id.
    // Closes cross-replica replay attack (malicious relay R observing
    // legitimate PUT cannot replay the token to a sibling replica R').
    match veil_mailbox::capability::sign_token_v2(
        algo_byte,
        &pk_raw,
        relay_node_id,
        valid_from_unix,
        valid_until_unix,
        sign_fn,
    ) {
        Ok(bytes) => bytes,
        Err(e) => {
            logger.warn(
                "mailbox.capability.mint",
                format!("sign_token_v2 failed: {e}"),
            );
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_identity::HandshakeIdentity;
    use veil_cfg::SignatureAlgorithm;
    use veil_dht::kademlia::KademliaService;
    use veil_observability::NodeLogger;

    /// report20 V18-M3: an ad clipped to a short-lived relay key was
    /// re-signed and re-published on EVERY maintenance tick.
    ///
    /// Both halves of the freshness question were asked of the window the
    /// receiver REQUESTED. A clipped ad answers neither: its span is not the
    /// requested window, and half the requested window is longer than the
    /// whole of the clipped one. So the ad was never fresh — signatures and
    /// DHT puts, for the life of the node, for an ad that had not changed.
    #[test]
    fn a_clipped_ad_is_still_fresh_for_half_of_its_own_life() {
        const DAY: u64 = 86_400;
        let month = 30 * DAY;
        let from = 1_700_000_000;
        // The relay key dies in a day, so that is what the publisher wrote.
        let key_until = from + DAY;
        let until = super::ad_valid_until(from, from + month, key_until).expect("a future");
        assert_eq!(until, key_until, "premise: the ad was clipped to the key");

        assert!(
            super::ad_is_current(from, until, month, key_until, from + 1),
            "a freshly published clipped ad was already due for re-signing, \
             so every maintenance tick re-signs and re-publishes it"
        );
        assert!(
            super::ad_is_current(from, until, month, key_until, from + DAY / 2 - 1),
            "the clipped ad went stale before half its own life"
        );
        // Past half of ITS OWN span it genuinely is due.
        assert!(
            !super::ad_is_current(from, until, month, key_until, from + DAY / 2 + 1),
            "an ad past half its life was not refreshed"
        );

        // An unclipped ad behaves exactly as it always did.
        let plain = super::ad_valid_until(from, from + month, 0).expect("a future");
        assert_eq!(plain, from + month);
        assert!(super::ad_is_current(from, plain, month, 0, from + 1));
        assert!(!super::ad_is_current(
            from,
            plain,
            month,
            0,
            from + month / 2 + 1
        ));

        // And an ad whose expiry is NOT what this entry would publish is not
        // this entry's ad, however much life it has left.
        assert!(
            !super::ad_is_current(from, from + month, month, key_until, from + 1),
            "an ad advertising the relay key past its end was accepted as a \
             current projection of the entry"
        );
    }

    fn fresh_identity() -> HandshakeIdentity {
        let kp = veil_crypto::generate_keypair(SignatureAlgorithm::Ed25519);
        let node_id =
            veil_cfg::NodeId::from_public_key(SignatureAlgorithm::Ed25519, &kp.public_key).unwrap();
        HandshakeIdentity {
            algo: SignatureAlgorithm::Ed25519,
            public_key: kp.public_key,
            private_key: kp.private_key,
            nonce: "AAAA".to_owned(),
            node_id,
        }
    }

    /// Regression (production seeds, 2026-07-17): the half-validity
    /// delegation re-issue must reach the SHARED `SovereignIdentityCell` —
    /// the handle every handshake reads — not just a task-local snapshot.
    /// The old task-local `Option<Arc<..>>` froze the boot delegation into
    /// every handshake, so a node with > 7 d uptime presented an expired
    /// proof and every new peer rejected it until restart.
    #[test]
    fn delegation_reissue_reaches_shared_cell() {
        use crate::runtime::identity_state::SovereignIdentityCell;

        let dir = std::env::temp_dir().join(format!(
            "veil-reissue-cell-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Issue a standalone document already past half-validity:
        // issued 4 d ago, expiring in 3 d (7-day window, < 3.5 d left).
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([7u8; 32]);
        let issued_at = now_unix - 4 * 24 * 3600;
        let old_valid_until = now_unix + 3 * 24 * 3600;
        veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            &dir,
            &seed,
            issued_at,
            old_valid_until,
        )
        .expect("persist standalone identity");
        let sov = veil_identity::sovereign::SovereignIdentity::load_from_dir(&dir)
            .expect("load standalone identity");
        let cell = SovereignIdentityCell::new(Some(Arc::new(sov)));
        let logger = Arc::new(NodeLogger::new_noop());

        let reissued =
            NodeRuntime::tick_reissue_local_delegation(cell.get().as_ref(), &dir, &logger, None)
                .expect("past half-validity — tick must re-issue");
        // The production loop swaps the shared cell with the result.
        cell.set(reissued);

        let visible = cell.get().expect("cell holds the re-issued document");
        let active_key = &visible.document.identity_keys[visible.sig_key_idx as usize];
        assert!(
            active_key.valid_until_unix > old_valid_until,
            "handshake-visible delegation must carry the extended window \
             (old={} new={})",
            old_valid_until,
            active_key.valid_until_unix,
        );
        // A fresh window means the next tick is a cheap no-op.
        assert!(
            NodeRuntime::tick_reissue_local_delegation(cell.get().as_ref(), &dir, &logger, None)
                .is_none(),
            "freshly re-issued delegation must not re-issue again"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// when `relay_capable = false` the helper is a
    /// strict no-op — no DHT mutation, returns `false`. This is the
    /// most common case (operator did NOT opt in to being a relay).
    #[test]
    fn epic482_4_publish_helper_is_noop_when_capability_disabled() {
        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());
        let dht_keys_before = dht.stored_keys();

        let did_publish = NodeRuntime::tick_publish_relay_directory_entry(
            false, 0, &sk, &identity, &dht, &logger,
        );

        assert!(
            !did_publish,
            "helper must report no-publish when capability off"
        );
        assert_eq!(
            dht.stored_keys(),
            dht_keys_before,
            "DHT must not be mutated when relay_capable = false"
        );
    }

    /// when `relay_capable = true` the helper signs +
    /// publishes a fresh entry under the deterministic DHT key.
    /// Verifies (a) DHT mutation happened (b) the entry is fetchable
    /// by `relay_directory_dht_key(node_id)` (c) the fetched entry
    /// passes `verify_entry` (d) the X25519 pubkey + bandwidth match
    /// what we passed in.
    #[test]
    fn epic482_4_publish_helper_writes_signed_entry_when_capability_enabled() {
        use veil_anonymity::directory::{decode_entry, relay_directory_dht_key, verify_entry};

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let expected_pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        let did_publish = NodeRuntime::tick_publish_relay_directory_entry(
            true, 1_000_000, &sk, &identity, &dht, &logger,
        );

        assert!(
            did_publish,
            "helper must report published when capability on"
        );

        // Fetch via the deterministic DHT key + decode + verify.
        let key = relay_directory_dht_key(identity.node_id.as_bytes());
        let bytes = dht
            .get_local(&key)
            .expect("entry must be reachable via relay_directory_dht_key");
        let entry = decode_entry(&bytes).expect("decode");
        verify_entry(&entry).expect("freshly-signed entry must verify");

        assert_eq!(
            entry.x25519_pk, expected_pk,
            "published x25519_pk must match the one derived from our sk"
        );
        assert_eq!(
            entry.advertised_bps, 1_000_000,
            "published advertised_bps must match what we passed in"
        );
        assert_eq!(
            entry.node_id,
            *identity.node_id.as_bytes(),
            "published node_id must match local identity"
        );
    }

    /// empty publisher entries → tick is a strict
    /// no-op (no DHT mutation, returns 0). Most-common-case for
    /// nodes that aren't using rendezvous-routed inbound delivery.
    #[test]
    fn epic482_5_publish_rendezvous_noop_when_empty() {
        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());
        let entries = Arc::new(Mutex::new(Vec::new()));
        let dht_keys_before = dht.stored_keys();

        let count = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );

        assert_eq!(count, 0, "no publisher entries → tick must report 0");
        assert_eq!(
            dht.stored_keys(),
            dht_keys_before,
            "DHT must not be mutated"
        );
    }

    /// with one publisher entry, the tick signs
    /// and DHT-stores the ad. Verifies (a) DHT key is the per-receiver
    /// `rendezvous_ad_dht_key(receiver_node_id)`; (b) decoded ad has
    /// the expected rendezvous_node_id, auth_cookie, receiver_x25519_pk;
    /// (c) signature verifies.
    #[test]
    fn epic482_5_publish_rendezvous_signs_and_stores() {
        use veil_anonymity::rendezvous::{
            RendezvousPublisherEntry, decode_rendezvous_ad, rendezvous_ad_dht_key,
            verify_rendezvous_ad,
        };

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let expected_pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        let rendezvous_node_id = [0xCC; 32];
        let auth_cookie = [0xDD; 16];
        let entries = Arc::new(Mutex::new(vec![RendezvousPublisherEntry {
            rendezvous_node_id,
            auth_cookie,
            validity_window_secs: 24 * 3600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: None,
            rendezvous_kem_valid_until_unix: 0,
        }]));

        let count = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(count, 1);

        // Fetch by deterministic DHT key derived from RECEIVER's node_id.
        let key = rendezvous_ad_dht_key(identity.node_id.as_bytes());
        let bytes = dht.get_local(&key).expect("ad in DHT");
        let ad = decode_rendezvous_ad(&bytes).expect("decode");
        verify_rendezvous_ad(&ad).expect("verify");

        assert_eq!(ad.receiver_node_id, *identity.node_id.as_bytes());
        assert_eq!(ad.rendezvous_node_id, rendezvous_node_id);
        assert_eq!(ad.auth_cookie, auth_cookie);
        assert_eq!(ad.receiver_x25519_pk, expected_pk);
    }

    /// Maintenance tick mints **v2 (relay-bound)** capability tokens —
    /// the token in the published ad is bound to its `rendezvous_node_id`,
    /// not unbound v1. Verifies the token (a) decodes; (b) carries the
    /// matching `relay_node_id`; (c) verifies under that relay_id;
    /// (d) **fails** verify against a different relay_id (cross-replica
    /// replay rejection).
    #[test]
    fn mailbox_cap_v2_publish_rendezvous_mints_relay_bound_token() {
        use veil_anonymity::rendezvous::{
            RendezvousPublisherEntry, decode_rendezvous_ad, rendezvous_ad_dht_key,
        };
        use veil_mailbox::capability::MailboxCapabilityToken;

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        let rendezvous_node_id = [0x7Au8; 32];
        let entries = Arc::new(Mutex::new(vec![RendezvousPublisherEntry {
            rendezvous_node_id,
            auth_cookie: [0xEE; 16],
            validity_window_secs: 3600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: None,
            rendezvous_kem_valid_until_unix: 0,
        }]));

        let n = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(n, 1, "tick must publish exactly one ad");

        let key = rendezvous_ad_dht_key(identity.node_id.as_bytes());
        let bytes = dht.get_local(&key).expect("ad in DHT");
        let ad = decode_rendezvous_ad(&bytes).expect("decode ad");

        assert!(
            !ad.capability_token.is_empty(),
            "Ed25519 receiver must publish a non-empty cap_token"
        );

        let token =
            MailboxCapabilityToken::decode(&ad.capability_token).expect("cap_token must decode");
        assert_eq!(
            token.binding,
            veil_mailbox::capability::TokenBinding::Relay(rendezvous_node_id),
            "v2 token must carry the rendezvous_node_id as relay binding"
        );

        // receiver_id = BLAKE3(issuer_pk) — token's verify binds this.
        let receiver_id = *blake3::hash(&token.issuer_pk).as_bytes();
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Verifies against its own relay_id.
        token
            .verify(&receiver_id, Some(&rendezvous_node_id), now_unix)
            .expect("v2 token must verify against its bound relay_id");

        // Cross-replica replay rejection.
        let other_relay = [0x42u8; 32];
        let res = token.verify(&receiver_id, Some(&other_relay), now_unix);
        assert!(
            res.is_err(),
            "v2 token must NOT verify against a different relay_id (cross-replica replay)"
        );
    }

    /// re-running the tick when the existing ad
    /// is still fresh (>50% window remaining) is a no-op. The
    /// existing DHT bytes stay byte-equal — no wasted DHT churn.
    #[test]
    fn epic482_5_publish_rendezvous_skips_when_still_fresh() {
        use veil_anonymity::rendezvous::{RendezvousPublisherEntry, rendezvous_ad_dht_key};

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        let entries = Arc::new(Mutex::new(vec![RendezvousPublisherEntry {
            rendezvous_node_id: [0xAA; 32],
            auth_cookie: [0xBB; 16],
            validity_window_secs: 24 * 3600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: None,
            rendezvous_kem_valid_until_unix: 0,
        }]));

        // First tick — publishes.
        let n1 = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(n1, 1);
        let key = rendezvous_ad_dht_key(identity.node_id.as_bytes());
        let bytes_after_first = dht.get_local(&key).expect("ad in DHT").to_vec();

        // Second tick without passage of time — ad is still very fresh
        // tick must skip and leave bytes byte-equal.
        let n2 = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(n2, 0, "still-fresh ad must NOT trigger republish");
        let bytes_after_second = dht.get_local(&key).expect("ad still in DHT").to_vec();
        assert_eq!(
            bytes_after_first, bytes_after_second,
            "DHT bytes must be unchanged when republish was skipped"
        );
    }

    #[tokio::test]
    async fn live_ads_extend_an_offered_generation_until_membership_or_placement_changes() {
        use super::super::anonymity_state::RendezvousAdNamespace::Live;
        use veil_anonymity::rendezvous::{RendezvousPublisherEntry, decode_rendezvous_ad};
        use veil_session::tx_registry::SessionTxRegistry;

        let identity = fresh_identity();
        let receiver = *identity.node_id.as_bytes();
        let key = x25519_dalek::StaticSecret::from([9; 32]);
        let dht = Arc::new(KademliaService::new(receiver));
        let logger = Arc::new(NodeLogger::new_noop());
        let registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut batch = None;
        let mut publish = |entries: &[RendezvousPublisherEntry], now| {
            let replicas = live_ad_replicas(&dht, &registry, receiver);
            NodeRuntime::publish_rendezvous_ads_with_plan(
                Live,
                entries,
                &key,
                &identity,
                &receiver,
                &dht,
                &logger,
                Some(&registry),
                now,
                Some(LiveAdPlan {
                    batch: &mut batch,
                    boot_epoch: 80,
                    replicas: &replicas,
                    shared_address: false,
                }),
            )
        };
        let entry = |relay| RendezvousPublisherEntry {
            rendezvous_node_id: [relay; 32],
            auth_cookie: [0xBB; 16],
            validity_window_secs: 600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: None,
            rendezvous_kem_valid_until_unix: 0,
        };
        let bytes = |slot| dht.get_local(&Live.key(&receiver, slot)).unwrap();
        let stamp = |slot| decode_rendezvous_ad(&bytes(slot)).unwrap().valid_from_unix;

        // The startup clock can still be in its first second. An identical
        // publication at that stamp would not change the remote generation.
        let mut entries = vec![entry(10)];
        assert_eq!(publish(&entries, 80), 1);
        let first_ad = bytes(0);
        let mut first = wlock!(registry).register_owned([1; 32], [11; 32]);
        let second = wlock!(registry).register_owned([2; 32], [12; 32]);
        assert_eq!(publish(&entries, 80), 0);
        let (_, frame) = tokio::time::timeout(std::time::Duration::from_secs(2), first.recv())
            .await
            .unwrap()
            .expect("fresh ad offered to the late replica");
        let replica_store =
            veil_proto::routing::RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                .unwrap();
        assert_eq!(replica_store.target_key, Live.key(&receiver, 0));
        assert_eq!(replica_store.payload, first_ad);
        entries.push(entry(12));
        assert_eq!(publish(&entries, 80), 1);
        assert_eq!(bytes(0), first_ad);
        assert_eq!(stamp(1), 80);

        entries[0] = entry(11);
        assert_eq!(publish(&entries, 100), 2);
        let kept = [bytes(0), bytes(1)];
        entries.push(entry(13));
        assert_eq!(publish(&entries, 107), 1);
        assert_eq!([bytes(0), bytes(1)], kept);
        assert_eq!(stamp(2), 100);

        let replacement = wlock!(registry).register_owned([1; 32], [14; 32]);
        entries.push(entry(14));
        assert_eq!(
            publish(&entries, 108),
            4,
            "replacement session needs all slots"
        );
        assert!((0..4).all(|slot| stamp(slot) == 108));

        entries[0] = entry(21);
        assert_eq!(
            publish(&entries, 109),
            4,
            "changed relay starts a generation"
        );
        assert!((0..4).all(|slot| stamp(slot) == 109));

        entries.pop();
        assert_eq!(
            publish(&entries, 110),
            3,
            "withdrawal starts a new generation"
        );
        assert!((0..3).all(|slot| stamp(slot) == 110));
        assert_eq!(stamp(3), 109);

        entries.push(entry(22));
        assert_eq!(
            publish(&entries, 111),
            4,
            "a used slot does not extend the batch"
        );
        assert!((0..4).all(|slot| stamp(slot) == 111));
        drop((first, second, replacement));
    }

    /// A relay failover must invalidate the freshness shortcut immediately.
    /// The old ad can still have nearly its full validity window remaining, but
    /// it points at a relay where this receiver no longer owns the cookie.
    #[test]
    fn publish_rendezvous_replaces_fresh_ad_after_relay_failover() {
        use veil_anonymity::rendezvous::{
            RendezvousPublisherEntry, decode_rendezvous_ad, rendezvous_ad_dht_key,
        };

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());
        let old_relay = [0x11; 32];
        let new_relay = [0x22; 32];
        let cookie = [0x33; 16];
        let entries = Arc::new(Mutex::new(vec![RendezvousPublisherEntry {
            rendezvous_node_id: old_relay,
            auth_cookie: cookie,
            validity_window_secs: 600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: None,
            rendezvous_kem_valid_until_unix: 0,
        }]));

        let first = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(first, 1);

        // Fail over immediately, long before the old 10-minute ad reaches its
        // five-minute half-life.
        lock!(entries)[0].rendezvous_node_id = new_relay;
        let second = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(second, 1, "route change must force immediate republish");

        let key = rendezvous_ad_dht_key(identity.node_id.as_bytes());
        let bytes = dht.get_local(&key).expect("replacement ad in DHT");
        let ad = decode_rendezvous_ad(&bytes).expect("decode replacement ad");
        assert_eq!(ad.rendezvous_node_id, new_relay);
        assert_eq!(ad.auth_cookie, cookie);
    }

    #[test]
    fn mailbox_ad_survives_live_relay_republication() {
        use super::super::anonymity_state::{AnonymityState, RendezvousAdNamespace};
        use super::super::service_tasks::{
            rendezvous_register_publisher, rendezvous_register_publisher_with_kem,
        };
        use veil_anonymity::rendezvous::{decode_rendezvous_ad, verify_rendezvous_ad};

        let identity = fresh_identity();
        let receiver = identity.node_id.as_bytes();
        let dht = Arc::new(KademliaService::new(*receiver));
        let state = Arc::new(AnonymityState::new(
            false,
            0,
            Arc::new(x25519_dalek::StaticSecret::from([0x22; 32])),
            None,
            Vec::new(),
        ));
        let sovereign = crate::runtime::identity_state::SovereignIdentityCell::new(None);
        let logger = Arc::new(NodeLogger::new_noop());
        let cookie = [0x45; 16];
        let mailbox_relay = [0xA1; 32];
        let live_relay = [0xA2; 32];
        let kem = vec![0xA3; 32];
        assert!(rendezvous_register_publisher_with_kem(
            &state,
            &mailbox_relay,
            cookie,
            3600,
            0,
            kem.clone(),
            0,
        ));
        assert!(rendezvous_register_publisher(
            &state,
            &mailbox_relay,
            cookie,
            3600,
            None,
        ));
        let publish = || {
            NodeRuntime::tick_publish_rendezvous_ads(
                &state.rendezvous_publisher_entries,
                &state.x25519_sk,
                &identity,
                &sovereign,
                &dht,
                &logger,
                None,
            );
            NodeRuntime::tick_publish_mailbox_ads(
                &state, &identity, &sovereign, &dht, &logger, None,
            );
        };
        publish();
        let mailbox_slot = RendezvousAdNamespace::Mailbox.key(receiver, 0);
        let mailbox_bytes = dht.get_local(&mailbox_slot).expect("signed mailbox ad");

        // Replace the live registration as a recipient recheck does. The
        // mailbox relay can still accept offline deposits after that change.
        lock!(state.rendezvous_publisher_entries).clear();
        assert!(rendezvous_register_publisher(
            &state,
            &live_relay,
            cookie,
            3600,
            None,
        ));
        publish();
        assert_eq!(dht.get_local(&mailbox_slot).unwrap(), mailbox_bytes);
        dht.delete_local(&mailbox_slot);
        publish();
        let restored_mailbox_bytes = dht
            .get_local(&mailbox_slot)
            .expect("the mailbox registration survived and can publish again");
        let mailbox = decode_rendezvous_ad(&restored_mailbox_bytes).unwrap();
        verify_rendezvous_ad(&mailbox).unwrap();
        assert_eq!(mailbox.rendezvous_node_id, mailbox_relay);
        assert_eq!(mailbox.rendezvous_kem_pk, kem);
        let live_bytes = dht
            .get_local(&RendezvousAdNamespace::Live.key(receiver, 0))
            .unwrap();
        let live = decode_rendezvous_ad(&live_bytes).unwrap();
        verify_rendezvous_ad(&live).unwrap();
        assert_eq!(live.rendezvous_node_id, live_relay);
        assert!(live.rendezvous_kem_pk.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn fresh_mailbox_ads_reach_late_replicas_above_the_fanout_limit() {
        use super::super::anonymity_state::{AnonymityState, RendezvousAdNamespace};
        use super::super::service_tasks::rendezvous_register_publisher_with_kem;

        let identity = fresh_identity();
        let receiver = *identity.node_id.as_bytes();
        let dht = Arc::new(KademliaService::new(receiver));
        let state = Arc::new(AnonymityState::new(
            false,
            0,
            Arc::new(x25519_dalek::StaticSecret::from([9; 32])),
            None,
            Vec::new(),
        ));
        let sovereign = super::super::identity_state::SovereignIdentityCell::new(None);
        let logger = Arc::new(NodeLogger::new_noop());
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        assert!(rendezvous_register_publisher_with_kem(
            &state,
            &[3; 32],
            [8; 16],
            3600,
            0,
            vec![7; 32],
            0,
        ));
        let publish = || {
            NodeRuntime::tick_publish_mailbox_ads(
                &state,
                &identity,
                &sovereign,
                &dht,
                &logger,
                Some(&registry),
            )
        };
        assert_eq!(publish(), 1);
        let key = RendezvousAdNamespace::Mailbox.key(&receiver, 0);
        let initial = dht.get_local(&key).unwrap();

        let fanout = veil_proto::budget::DHT_REPLICATION_K;
        let mut late: Vec<_> = (1..=fanout + 1)
            .map(|id| wlock!(registry).register_owned([id as u8; 32], [id as u8; 32]))
            .collect();
        assert_eq!(publish(), 0, "placement does not re-sign the record");
        let requests =
            futures::future::join_all(late.iter_mut().map(|queue| {
                tokio::time::timeout(std::time::Duration::from_secs(2), queue.recv())
            }))
            .await;
        let received: Vec<_> = requests
            .into_iter()
            .filter_map(|reply| reply.ok().flatten())
            .collect();
        assert_eq!(received.len(), fanout);
        for (_, frame) in received {
            let query = veil_proto::routing::RecursiveQueryPayload::decode(
                &frame[veil_proto::HEADER_SIZE..],
            )
            .unwrap();
            assert_eq!(query.target_key, key);
            assert_eq!(query.payload, initial);
        }
        assert_eq!(publish(), 0);
        tokio::time::advance(std::time::Duration::from_secs(2)).await;
        assert!(late.iter_mut().all(|queue| queue.try_recv().is_err()));
    }

    /// diff-audit Δ2-c: an onion-service ad (ephemeral_ad_identity = Some) is
    /// signed + DHT-keyed under the PSEUDO node_id, never the sovereign one — so
    /// it cannot be found by enumerating the service's real node_id, and does not
    /// link the identity to its live rendezvous point.
    #[test]
    fn delta2c_onion_service_ad_keyed_under_pseudo_not_sovereign() {
        use veil_anonymity::rendezvous::{
            EphemeralAdIdentity, RendezvousPublisherEntry, decode_rendezvous_ad,
            rendezvous_ad_dht_key,
        };

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        // Per-service registration key → ephemeral pseudo identity.
        let reg = veil_crypto::generate_keypair(veil_types::SignatureAlgorithm::Ed25519);
        let eph = EphemeralAdIdentity::from_b64_keypair(
            reg.public_key.clone(),
            reg.private_key.clone(),
            veil_types::SignatureAlgorithm::Ed25519,
        )
        .expect("derive pseudo");
        let pseudo = eph.pseudo_node_id;
        assert_ne!(pseudo, *identity.node_id.as_bytes(), "pseudo != sovereign");

        let entries = Arc::new(Mutex::new(vec![RendezvousPublisherEntry {
            rendezvous_node_id: [0xAA; 32],
            auth_cookie: [0xBB; 16],
            validity_window_secs: 24 * 3600,
            push_envelope: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            ephemeral_ad_identity: Some(eph),
            rendezvous_kem_valid_until_unix: 0,
        }]));

        let n = NodeRuntime::tick_publish_rendezvous_ads(
            &entries,
            &sk,
            &identity,
            &crate::runtime::identity_state::SovereignIdentityCell::new(None),
            &dht,
            &logger,
            None,
        );
        assert_eq!(n, 1);

        // The ad is NOT at the sovereign node_id's key (no identity leak)...
        assert!(
            dht.get_local(&rendezvous_ad_dht_key(identity.node_id.as_bytes()))
                .is_none(),
            "ad must NOT be published under the sovereign node_id",
        );
        // ...but IS at the pseudo's key, and binds receiver_node_id = pseudo.
        let bytes = dht
            .get_local(&rendezvous_ad_dht_key(&pseudo))
            .expect("ad under pseudo key");
        let ad = decode_rendezvous_ad(&bytes).expect("decode");
        assert_eq!(ad.receiver_node_id, pseudo);
    }

    /// every tick republishes — even when nothing changed
    /// `last_published_unix` should advance so DHT consumers see the
    /// node as "freshly alive" inside the freshness window. Two
    /// consecutive ticks separated by a 1-second wall-clock boundary
    /// must produce entries with strictly increasing timestamps.
    #[test]
    fn epic482_4_publish_helper_advances_last_published_on_repeated_calls() {
        use veil_anonymity::directory::{decode_entry, relay_directory_dht_key};

        let identity = fresh_identity();
        let sk = x25519_dalek::StaticSecret::random();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let logger = Arc::new(NodeLogger::new_noop());

        NodeRuntime::tick_publish_relay_directory_entry(true, 0, &sk, &identity, &dht, &logger);
        let key = relay_directory_dht_key(identity.node_id.as_bytes());
        let t1 = decode_entry(&dht.get_local(&key).unwrap())
            .unwrap()
            .last_published_unix;

        // Sleep ≥ 1 s so the second tick crosses a wall-clock boundary.
        std::thread::sleep(std::time::Duration::from_secs(1));

        NodeRuntime::tick_publish_relay_directory_entry(true, 0, &sk, &identity, &dht, &logger);
        let t2 = decode_entry(&dht.get_local(&key).unwrap())
            .unwrap()
            .last_published_unix;

        assert!(
            t2 > t1,
            "second tick must advance last_published_unix; t1={t1} t2={t2}"
        );
    }

    /// follow-up: the periodic refresh helper must overwrite
    /// any stale params currently held by the dispatcher with values
    /// computed from live network state. On an empty network the gate
    /// must collapse to 0 (bootstrap-friendly), even when the starting
    /// params claimed a tight gate from a previous big-network state —
    /// otherwise a node that loses peers would keep rejecting its own
    /// recovery handshake responses.
    #[test]
    fn phase6_27_followup_tick_refresh_overwrites_with_observed_state() {
        let identity = fresh_identity();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // Pre-populate dispatcher params with a "stale big-network" view
        // (gate=10, as if from N=2^14 reload). After refresh on an
        // empty live network it must drop to 0.
        let mut stale = veil_cfg::adaptive::AdaptiveParams::from_network_size(16_384);
        stale.min_responder_prefix_bits = 10;
        let dispatcher_params = Arc::new(std::sync::RwLock::new(stale));

        NodeRuntime::tick_refresh_adaptive_params(&dispatcher_params, &dht, &registry);

        let refreshed = *dispatcher_params.read().unwrap();
        assert_eq!(
            refreshed.min_responder_prefix_bits, 0,
            "empty network → gate=0 (bootstrap-mode), regardless of pre-tick value"
        );
    }

    /// follow-up: as live observed peers grow, the gate
    /// returned by the tick must follow `min_responder_prefix_bits_from_observed`
    /// — i.e. with 64 active sessions the gate moves to `log2(64)-4 = 2`.
    /// This is the whole point of the periodic refresh: without it the
    /// gate would stay at the bootstrap default forever.
    #[test]
    fn phase6_27_followup_tick_refresh_tightens_gate_as_sessions_grow() {
        let identity = fresh_identity();
        let dht = Arc::new(KademliaService::new(*identity.node_id.as_bytes()));
        let registry = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));

        // Hold the receivers — dropping them detaches senders, which is
        // fine for `.len` but keeps the test honest about lifetimes.
        let mut _rx_keepalive = Vec::with_capacity(64);
        {
            let mut reg = registry.write().unwrap();
            for i in 0..64u8 {
                let mut peer = [0u8; 32];
                peer[0] = i;
                _rx_keepalive.push(reg.register(peer));
            }
            assert_eq!(reg.len(), 64, "all 64 peers must be registered");
        }

        let dispatcher_params = Arc::new(std::sync::RwLock::new(
            veil_cfg::adaptive::AdaptiveParams::default(),
        ));

        NodeRuntime::tick_refresh_adaptive_params(&dispatcher_params, &dht, &registry);

        let refreshed = *dispatcher_params.read().unwrap();
        let expected =
            veil_cfg::adaptive::AdaptiveParams::min_responder_prefix_bits_from_observed(64);
        assert_eq!(
            refreshed.min_responder_prefix_bits, expected,
            "gate must match the formula for observed=64 (sessions); got {} expected {}",
            refreshed.min_responder_prefix_bits, expected
        );
        assert_eq!(expected, 2, "sanity: log2(64)-4 = 2");
    }
}

#[cfg(test)]
mod ad_window_tests {
    use super::ad_valid_until;

    /// The ad is clipped to the relay key, never the other way round.
    ///
    /// Thirty days of ad over a key that has a week left is thirty days of
    /// deposits going somewhere the receiver cannot read (report17 V17-M1).
    #[test]
    fn the_ad_cannot_outlive_the_relay_key_it_advertises() {
        let now = 1_700_000_000;
        let month = now + 30 * 86_400;
        let week = now + 7 * 86_400;
        assert_eq!(ad_valid_until(now, month, week), Some(week));
    }

    /// And the ad's own window still wins when it is the shorter one — the
    /// clip is a minimum, not a replacement.
    #[test]
    fn a_shorter_ad_is_left_alone() {
        let now = 1_700_000_000;
        let day = now + 86_400;
        let month = now + 30 * 86_400;
        assert_eq!(ad_valid_until(now, day, month), Some(day));
    }

    /// Nobody said: an app that predates the stamp. The ad runs on its own
    /// window, exactly as it did before — this is what keeps the change from
    /// silently shortening every existing publisher.
    #[test]
    fn an_unknown_relay_key_window_changes_nothing() {
        let now = 1_700_000_000;
        let month = now + 30 * 86_400;
        assert_eq!(ad_valid_until(now, month, 0), Some(month));
    }

    /// A key that is already over publishes NO ad. An ad claiming a window
    /// that ends before it starts is worse than none: senders would read it,
    /// deposit, and be unreachable.
    #[test]
    fn an_expired_relay_key_publishes_nothing() {
        let now = 1_700_000_000;
        let month = now + 30 * 86_400;
        assert_eq!(ad_valid_until(now, month, now), None);
        assert_eq!(ad_valid_until(now, month, now - 1), None);
    }

    /// The tick has to ASK. A helper nothing calls is a decision that is not
    /// being made, and this file is 1400 lines long.
    ///
    /// Check the signing path shared by the live and mailbox publishers.
    /// The append planner also consults `ad_valid_until`, so match the call
    /// that actually supplies the end of the signed window.
    #[test]
    fn the_publish_tick_uses_it() {
        let source = include_str!("maintenance.rs");
        let at = source
            .find("fn publish_rendezvous_ads_with_plan")
            .expect("the publishing function moved");
        let body = &source[at..];
        let end = body.find("\n    }\n").expect("no end of function");
        assert!(
            body[..end].contains("let Some(valid_until) = ad_valid_until("),
            "the tick publishes an ad window nothing clipped"
        );
    }
}
