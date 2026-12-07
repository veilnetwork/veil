//! Periodic re-publish of the local sovereign `IdentityDocument` +
//! `InstanceRegistry` + `MlKemKeyCert` + `PrekeyBundle` + `NameClaim`
//! records to the DHT.
//!
//! Extracted from `runtime/mod.rs` during refactor.
//! No-op when the node is running in legacy (node_id-keyed) mode.

use std::sync::Arc;
use std::time::Duration;
use veil_proto::identity_document::IdentityDocument;
use veil_proto::instance_registry::InstanceRegistry;
use veil_proto::mlkem_cert::MlKemKeyCert;

use super::{NodeRuntime, lock_tasks, supervised_spawn};

/// adaptive republish-interval scaling. At trillion
/// scale, network-wide republish load = `O(N × frequency)`. A node
/// with a dense routing-table (many peers know about it) doesn't
/// need to refresh as often — its identity record sits in the DHT
/// stores of many neighbours which themselves republish on their
/// own schedules. A sparsely-connected node (just joined / on a
/// flaky cellular link / behind a CGN-NAT with high churn) must
/// republish more often to maintain visibility.
///
/// On budget cellular phones this also cuts metered-bandwidth +
/// battery: each republish ≈ 1-3 KB DHT STORE × ~k peers; cutting
/// from 6h to 24h cadence saves 75 % of identity-republish bytes
/// (the typical leaf-on-WiFi case where routing table is dense).
///
/// `target_density` is the reference point — a node whose routing
/// table holds exactly `target_density` contacts uses the base
/// interval. Above target → multiplied (less frequent). Below →
/// divided (more frequent). Multiplier clamped to `[0.5, 4.0]`
/// so neither extreme drifts off the safe plateau.
///
/// Pure function — caller passes the current routing-table size.
pub fn adaptive_republish_interval(
    base: Duration,
    current_routing_table_size: usize,
    target_density: usize,
) -> Duration {
    if target_density == 0 {
        return base;
    }
    let raw = (current_routing_table_size.max(1) as f64) / (target_density as f64);
    let multiplier = raw.clamp(0.5, 4.0);
    let scaled_secs = (base.as_secs_f64() * multiplier).round() as u64;
    Duration::from_secs(scaled_secs)
}

/// `route_updated` also wakes lookup waiters for ordinary responses. Compare
/// actual routing changes and live session registrations before interpreting
/// that wake-up as a reason to publish a complete identity bundle again.
/// Session registrations catch same-peer reconnects even if the routing table
/// never removes the peer; the DHT revision catches remote membership changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ReplicationTopology {
    routing_revision: u64,
    sessions: Vec<([u8; 32], u64)>,
}

impl ReplicationTopology {
    fn snapshot(
        dht: &veil_dht::KademliaService,
        registry: &std::sync::RwLock<veil_session::tx_registry::SessionTxRegistry>,
    ) -> Self {
        Self {
            routing_revision: dht.routing_topology_revision(),
            sessions: registry
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .live_registration_snapshot(),
        }
    }

    fn needs_publish(&self, published: Option<&Self>) -> bool {
        !self.sessions.is_empty() && published != Some(self)
    }
}

/// A file revision is consumed only once a read and its identity checks
/// succeed. A transient read failure is not evidence that the update was
/// applied, and a later poll may see the same modification timestamp.
#[derive(Default)]
struct IdentityFileWatch {
    applied: Option<std::time::SystemTime>,
}

impl IdentityFileWatch {
    fn read_changed<T, E>(
        &mut self,
        observed: Option<std::time::SystemTime>,
        read: impl FnOnce() -> Result<T, E>,
    ) -> Result<Option<T>, E> {
        if observed.is_none() || observed == self.applied {
            return Ok(None);
        }
        let loaded = read()?;
        self.applied = observed;
        Ok(Some(loaded))
    }
}

impl NodeRuntime {
    /// runtime: periodic re-publish of the node's sovereign
    /// `IdentityDocument` to the DHT. Keeps the record fresh against
    /// its freshness-window / TTL so late-arriving peers can still
    /// resolve this identity after hours of uptime.
    ///
    /// No-op when no sovereign identity is loaded (legacy nodes).
    /// Cadence: hard-coded 6h default (matches the `IdentityDocument
    /// freshness` figure in `docs/identity-model.md`). A dedicated
    /// config knob can ship with a later polish pass — this task's
    /// whole behavior is idempotent, so the exact interval is a
    /// knob on a safe plateau.
    pub fn spawn_sovereign_identity_republish_task(&mut self) {
        let Some(shutdown_tx) = &self.shutdown_tx else {
            return;
        };
        let Some(sov) = self.identity.sovereign_identity.get() else {
            // Legacy node — nothing to republish.
            return;
        };
        // The CELL, so a document this task re-reads from disk becomes the
        // document the rest of the node uses. Re-reading into the task's own
        // handle and stopping there is what made a merged second device visible
        // to the DHT and invisible to everything local: sealing, handshakes and
        // the delegation re-issue all read the cell.
        let sovereign_cell = self.identity.sovereign_identity.clone();
        let mut shutdown_rx = shutdown_tx.subscribe();
        let dht = Arc::clone(&self.dht);
        let dht_for_density = Arc::clone(&self.dht);
        // republish ticks fan publishes out to K-closest
        // replicas via this session_tx_registry — without it
        // `IdentityDocument` / `NameClaim` are local-only and vanish
        // when the publisher goes offline.
        let session_tx_registry = Arc::clone(&self.session_tx_registry);
        let sessions_for_first_publish = Arc::clone(&self.session_tx_registry);
        let local_node_id_for_replication = *self.identity.local_identity.node_id.as_bytes();
        let mobile_leaf = cfg!(any(target_os = "android", target_os = "ios"))
            && self.dispatcher.role == veil_cfg::NodeRole::Leaf
            && !self.dispatcher.dht_service;
        // subscribe to routing-table-change notifications so
        // a freshly-joined closer-in-keyspace peer picks up replicas
        // immediately instead of waiting for the next 6h republish.
        // Critical under churn (mobile peers walking around with WiFi
        // handoffs every few minutes). Debounced — see the
        // `DEBOUNCE_AFTER_PUBLISH` window below — to keep cellular
        // bandwidth + battery cost bounded on cheap Android.
        let route_updated = Arc::clone(&self.dispatcher.route_updated);
        // Subscribe before spawning: handshakes can finish before the new task
        // is polled, and shared Notify wakeups are not a first-session witness.
        let mut sessions_rx = self.event_bus.subscribe();
        let logger = Arc::clone(&self.logger);
        let diagnostic_events = Arc::clone(&self.event_bus);
        // MlKemCert republish needs the node's own ML-KEM ek to re-sign
        // with a fresh validity window each tick.
        let mlkem_keys = Arc::clone(&self.identity.mlkem_keys);
        // Poked by `spawn_mlkem_rotation_task`; see the select arm below.
        let mlkem_republish_now = Arc::clone(&self.mlkem_republish_now);
        // RelayKeyRecord republish: only relay-capable nodes have an anonymity
        // X25519 keypair to advertise (`None` for non-relays — we skip the
        // record entirely so we never publish a key the dispatcher can't
        // actually decrypt onions for).
        let relay_x25519_pk = self.anonymity_x25519_pk();
        // Veil dir for re-scanning persisted name claims on each tick
        // (so a claim added mid-session starts publishing at the next
        // republish without requiring a node restart).
        let veil_dir = self.identity_dir.clone();

        /// When the one-shot self-check asks the network for our certificate:
        /// after the first REPLICATED republish (about two minutes in; the
        /// startup publish is local-only), so there is something to find.
        const SELFCHECK_DELAY: std::time::Duration = std::time::Duration::from_secs(180);

        /// Default republish cadence — matches the 6-hour TTL/freshness
        /// figure cited in `docs/identity-model.md`.
        const SOVEREIGN_REPUBLISH_INTERVAL: std::time::Duration =
            std::time::Duration::from_secs(6 * 3600);

        /// on-change republish — poll the identity
        /// document's disk mtime at this cadence so rotate/revoke
        /// edits made by the CLI propagate to peers within a minute
        /// rather than waiting the full 6 hours. 60 s is a
        /// reasonable balance between tail-latency on key-compromise
        /// revocation and filesystem-stat cost at scale.
        ///
        /// `test-low-difficulty` feature shrinks this to 2 s so
        /// devnet smoke tests can validate the on-change republish
        /// path without a 60-second
        /// wall clock wait. Production builds keep the 60 s cadence.
        #[cfg(any(test, feature = "test-low-difficulty"))]
        const SOVEREIGN_ON_CHANGE_POLL_INTERVAL: std::time::Duration =
            std::time::Duration::from_secs(2);
        #[cfg(not(any(test, feature = "test-low-difficulty")))]
        const SOVEREIGN_ON_CHANGE_POLL_INTERVAL: std::time::Duration =
            std::time::Duration::from_secs(60);

        // What the NETWORK will hand a peer for us, asked of the network the
        // same way a peer asks. A node can be perfectly self-consistent —
        // advertising exactly the keys it holds — and still be unreachable
        // because what is actually stored under its key is something else.
        // Nothing compared those two, so that gap was invisible.
        // Frames that never reached the wire, counted where they are shed.
        // Without this a lost frame is indistinguishable from one the network
        // ate, and the search goes to the network every time.
        let drop_metrics = self.metrics.clone();
        let selfcheck_resolver = self.proxy_mlkem_ek_resolver();
        let selfcheck_cell = self.identity.sovereign_identity.clone();
        let selfcheck_ring = Arc::clone(&self.identity.mlkem_keys);

        let handle = supervised_spawn(
            Arc::clone(&self.logger),
            "sovereign_identity_republish",
            async move {
                let publisher =
                    crate::identity_local::publisher_dht::DhtBackedPublisher::with_topology_replication(
                        dht,
                        session_tx_registry,
                        local_node_id_for_replication,
                    );
                // One-shot, once the routing table has had a chance to fill:
                // use the ordinary resolver for OUR OWN certificate and
                // compare with the keys we actually hold. The resolver may
                // select local material; matching is useful for local
                // consistency but cannot establish visibility to remote peers.
                let _selfcheck = {
                    let resolver = Arc::clone(&selfcheck_resolver);
                    let ring = Arc::clone(&selfcheck_ring);
                    let cell = selfcheck_cell.clone();
                    let lg = Arc::clone(&logger);
                    // OWNED, not detached (report17 V17-L8). Aborting this
                    // republish task does not touch what it spawned, so a
                    // 45-second sleeper outlived every reload: a node that
                    // reloaded its identity a few times in a minute ended up
                    // with several of them, each waking to make a network
                    // resolve and warn on behalf of a service that was gone.
                    // The guard lives to the end of the task body, so the
                    // child goes when the task does — by return, by panic or
                    // by abort.
                    //
                    // ASKED AS A PEER ASKS, AND WHEN THERE IS SOMETHING TO FIND.
                    // It asked for the DEVICE's own node id, 45 s in. The
                    // certificate is published under the IDENTITY with this
                    // device as its instance — the pair a peer resolves — and
                    // the startup publish is local-only; the first replicated
                    // one comes about two minutes in. So every sovereign node
                    // warned "no peer can seal anything this node could open"
                    // on every start while peers sealed to it fine (a stand,
                    // 2026-09-25: three nodes, every restart, messages
                    // delivered in a second).
                    crate::runtime::AbortOnDrop(tokio::spawn(async move {
                        tokio::time::sleep(SELFCHECK_DELAY).await;
                        let Some(sov) = cell.get() else { return };
                        match resolver
                            .resolve_cert_for_instance(*sov.node_id(), sov.active_instance_id())
                            .await
                        {
                            Some(c) => {
                                // Read the current keys after the awaited lookup: a
                                // rotation may have completed while it was pending.
                                // Compare full keys, not abbreviated log labels.
                                let agree = c.ratchet_x25519_pk == ring.current_ratchet_pk()
                                    && c.mlkem_ek.as_slice() == ring.current_ek().as_slice();
                                // The resolver can answer from the local mirror or
                                // remembered certificates. This is a local
                                // consistency check, NOT a remote storage receipt.
                                if agree {
                                    lg.info(
                                        "node.identity.selfcheck",
                                        "resolved own certificate matches current local keys; remote replication not verified",
                                    );
                                } else {
                                    lg.warn(
                                        "node.identity.selfcheck",
                                        "resolved own certificate differs from current local keys; remote availability unknown",
                                    );
                                }
                            }
                            None => lg.warn(
                                "node.identity.selfcheck",
                                "own certificate did not resolve locally; remote availability unknown",
                            ),
                        }
                    }))
                };
                // target routing-table density at which we
                // use the base republish cadence. Above target → less
                // frequent (save bandwidth); below → more frequent
                // (maintain visibility under churn). 100 is a sensible
                // default for "well-connected leaf" — operator can tune
                // via config if specific deployment needs differ.
                const TARGET_ROUTING_TABLE_DENSITY: usize = 100;

                let initial_interval = adaptive_republish_interval(
                    SOVEREIGN_REPUBLISH_INTERVAL,
                    dht_for_density.routing_table_contacts().len(),
                    TARGET_ROUTING_TABLE_DENSITY,
                );
                // First REPLICATED republish fires ~2 min after startup (once
                // the routing table has peers), NOT a full interval (up to 6h)
                // later. The startup one-shots publish LOCAL-ONLY (no peers
                // exist yet — see DhtBackedPublisher::new), so a freshly-minted
                // record (e.g. a new RelayKeyRecord on a just-restarted node)
                // is not cross-node discoverable until the first with_replication
                // republish. Firing it early closes that cold-start window from
                // up to 6h down to ~minutes; steady-state cadence (recomputed
                // adaptively after each tick) is unchanged. Shrunk under
                // `test-low-difficulty` so devnet smoke tests don't wait 2 min.
                #[cfg(any(test, feature = "test-low-difficulty"))]
                const REPUBLISH_WARMUP: std::time::Duration = std::time::Duration::from_secs(3);
                #[cfg(not(any(test, feature = "test-low-difficulty")))]
                const REPUBLISH_WARMUP: std::time::Duration = std::time::Duration::from_secs(120);
                let mut next_republish_at = tokio::time::Instant::now() + REPUBLISH_WARMUP;
                let mut interval = tokio::time::interval_at(next_republish_at, initial_interval);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // The startup publish is local-only. A newly started phone can
                // already have a session while its first contact is trying to
                // resolve its document and mailbox certificate; waiting the
                // full 120 s warmup makes that request look lost. Session events
                // now publish immediately; keep this poll only as a backstop
                // until the first publication. A shared route Notify alone is
                // not a reliable first-session signal.
                let mut first_network_publish_pending = true;
                let mut first_network_tick = tokio::time::interval_at(
                    tokio::time::Instant::now() + Duration::from_secs(5),
                    Duration::from_secs(5),
                );

                // Cold-start warmup phase. The adaptive interval floors at 0.5×
                // base (≈3h), so a republish that fires while the routing table
                // is still sparse (just-restarted node, or a fleet-wide restart
                // where ALL peers are cold) replicates to an INACCURATE K-closest
                // set — `find_closest` can't see the true closest peers yet — and
                // a freshly-minted record (e.g. a RelayKeyRecord with no prior
                // replicas) then stays cross-node-unresolvable for ~3h. To
                // recover, republish FREQUENTLY (every WARMUP_REPUBLISH_PERIOD)
                // until the routing table is healthy (≥ WARMUP_HEALTHY_CONTACTS)
                // or a bound is hit, so a republish lands once `find_closest` is
                // accurate. Bounded so a genuinely tiny private network doesn't
                // republish forever.
                #[cfg(any(test, feature = "test-low-difficulty"))]
                const WARMUP_REPUBLISH_PERIOD: std::time::Duration =
                    std::time::Duration::from_secs(2);
                #[cfg(not(any(test, feature = "test-low-difficulty")))]
                const WARMUP_REPUBLISH_PERIOD: std::time::Duration =
                    std::time::Duration::from_secs(90);
                const WARMUP_HEALTHY_CONTACTS: usize = 16;
                const MOBILE_WARMUP_MIN_REPLICAS: usize = 3;
                const MAX_WARMUP_REPUBLISHES: u32 = 12;
                let mut warmup_republishes_left = MAX_WARMUP_REPUBLISHES;

                // Fast on-change poll ticks at 60 s regardless of the
                // main republish cadence.
                let mut on_change_tick = tokio::time::interval(SOVEREIGN_ON_CHANGE_POLL_INTERVAL);
                // Skip the immediate first tick — nothing could have
                // changed in the 0 s since startup.
                on_change_tick.tick().await;
                on_change_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                // `sov` is mutable: on-change reload replaces it in
                // place when the document file's mtime advances.
                let mut sov = sov;
                let doc_path = veil_dir.join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE);
                // The captured identity may predate the first stat. Check
                // the initial file revision instead of assuming it was read.
                let mut document_watch = IdentityFileWatch::default();

                // Built once before the loop so we don't reallocate it on every
                // tick — from the DOCUMENT, exactly as the startup publish
                // builds it.
                //
                // It used to be a set of one (this device) under a constant
                // `reg_version = 1`, which is the shape the startup path was
                // fixed away from and this one was not. Left alone it undid that
                // fix on a schedule: every device publishes under the same
                // node_id, so each republish tick overwrote the registry naming
                // both devices with one naming only the publisher, and the equal
                // version gave the network no way to prefer the fuller record.
                // A second device linked successfully and then dropped off the
                // map within a tick.
                let mut registry = super::identity_publish::full_registry(&sov);

                // Repair placement from the current signed bundle when possible.
                // Bound full republishes when that bundle can no longer be replayed.
                #[cfg(any(test, feature = "test-low-difficulty"))]
                const TOPOLOGY_REPUBLISH_DEBOUNCE: std::time::Duration =
                    std::time::Duration::from_secs(2);
                #[cfg(not(any(test, feature = "test-low-difficulty")))]
                const TOPOLOGY_REPUBLISH_DEBOUNCE: std::time::Duration =
                    std::time::Duration::from_secs(60);
                let mut last_topology_publish_at: Option<tokio::time::Instant> = None;
                let mut reconciled_topology: Option<ReplicationTopology> = None;
                let mut pending_topology_at: Option<tokio::time::Instant> = None;
                let mut pending_placement_at: Option<tokio::time::Instant> = None;
                // Coalesce real topology events without moving an already set
                // deadline. A continuous handshake stream cannot starve repair.
                const PLACEMENT_COALESCE: Duration = Duration::from_millis(100);
                const PLACEMENT_RETRY: Duration = Duration::from_secs(1);
                let mut next_publish_reason = "warmup";
                // A session may predate subscription during startup/reload.
                if !sessions_for_first_publish
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_empty()
                {
                    first_network_publish_pending = false;
                    next_publish_reason = "first_session";
                    interval.reset_immediately();
                }

                loop {
                    tokio::select! {
                        Ok(_) = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() { break; }
                        }
                        // The ML-KEM mailbox key just rotated. Every branch that
                        // republishes the `MlKemCert` lives in the interval arm
                        // below, so rather than duplicate it, pull that arm
                        // forward — the next loop turn takes it immediately and
                        // re-signs the cert around whatever `mlkem_keys` now
                        // holds. Until it does, the node is advertising an EK it
                        // has already replaced.
                        _ = mlkem_republish_now.notified() => {
                            next_publish_reason = "key_rotation";
                            interval.reset_immediately();
                        }
                        _ = first_network_tick.tick(), if first_network_publish_pending => {
                            if sessions_for_first_publish.read().is_ok_and(|reg| !reg.is_empty()) {
                                first_network_publish_pending = false;
                                last_topology_publish_at = Some(tokio::time::Instant::now());
                                next_publish_reason = "first_session";
                                interval.reset_immediately();
                            }
                        }
                        // Repair placement when the connected or eligible peers
                        // change. A lookup response also wakes route_updated;
                        // it only needs repair if the topology actually changed.
                        changed = async {
                            loop {
                                tokio::select! {
                                    _ = route_updated.notified() => break true,
                                    event = sessions_rx.recv() => match event {
                                        Ok(ev) if ev.kind == veil_proto::event_kind::SESSIONS_CHANGED => break true,
                                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => break true,
                                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break false,
                                        _ => {},
                                    }
                                }
                            }
                        } => {
                            if !changed { break; }
                            let now = tokio::time::Instant::now();
                            let topology = ReplicationTopology::snapshot(
                                &dht_for_density, &sessions_for_first_publish,
                            );
                            if !topology.needs_publish(reconciled_topology.as_ref()) {
                                continue;
                            }
                            if first_network_publish_pending {
                                if !sessions_for_first_publish.read().is_ok_and(|reg| !reg.is_empty()) {
                                    continue;
                                }
                                first_network_publish_pending = false;
                                next_publish_reason = "first_session";
                                interval.reset_immediately();
                            } else {
                                pending_placement_at.get_or_insert(now + PLACEMENT_COALESCE);
                            }
                        }
                        _ = async {
                            if let Some(at) = pending_placement_at {
                                tokio::time::sleep_until(at).await;
                            }
                        }, if pending_placement_at.is_some() => {
                            pending_placement_at = None;
                            let topology = ReplicationTopology::snapshot(
                                &dht_for_density, &sessions_for_first_publish,
                            );
                            let report = publisher.reconcile_topology();
                            if report.needs_bundle && !topology.sessions.is_empty() {
                                let now = tokio::time::Instant::now();
                                pending_topology_at.get_or_insert_with(|| {
                                    last_topology_publish_at.map_or(now, |last| {
                                        now.max(last + TOPOLOGY_REPUBLISH_DEBOUNCE)
                                    })
                                });
                            }
                            reconciled_topology = Some(topology);
                            if report.retry {
                                pending_placement_at = Some(tokio::time::Instant::now() + PLACEMENT_RETRY);
                            }
                            if report.enqueued > 0 {
                                logger.debug("node.sovereign_identity.placement", format!(
                                    "enqueued={} retry={}", report.enqueued, report.retry,
                                ));
                            }
                        }
                        _ = async {
                            if let Some(at) = pending_topology_at {
                                tokio::time::sleep_until(at).await;
                            }
                        }, if pending_topology_at.is_some() => {
                            pending_topology_at = None;
                            let topology = ReplicationTopology::snapshot(
                                &dht_for_density, &sessions_for_first_publish,
                            );
                            if !topology.sessions.is_empty() {
                                next_publish_reason = "topology";
                                interval.reset_immediately();
                            }
                        }
                        _ = on_change_tick.tick() => {
                            if let Some(m) = &drop_metrics {
                                let snap = m.snapshot();
                                logger.info(
                                    "node.session.shed_totals",
                                    format!(
                                        "tx_queue={} outbox={}",
                                        snap.session_tx_drops_total,
                                        snap.session_outbox_drops_total,
                                    ),
                                );
                            }
                            // On-change republish (462.12): detect CLI-driven
                            // rotate / revoke by comparing the document
                            // file's mtime against the previous tick.
                            let current_mtime =
                                std::fs::metadata(&doc_path).ok().and_then(|m| m.modified().ok());
                            match document_watch.read_changed(current_mtime, || {
                                let loaded = veil_identity::sovereign::SovereignIdentity::load_from_dir(&veil_dir)
                                    .map_err(|e| e.to_string())?;
                                if !super::identity_publish::identity_reload_allowed(
                                    *sov.node_id(), *loaded.node_id(),
                                ) {
                                    return Err("identity re-read names a different identity".to_owned());
                                }
                                Ok(loaded)
                            }) {
                                Ok(Some(new_sov)) => {
                                    // A successful explicit reload may have
                                    // already installed this exact document.
                                    let installed = sovereign_cell.get().filter(|current|
                                        current.document == new_sov.document &&
                                        current.sig_key_idx == new_sov.sig_key_idx
                                    );
                                    if let Some(current) = installed {
                                        if sov.document == current.document &&
                                            sov.sig_key_idx == current.sig_key_idx
                                        {
                                            logger.debug(
                                                "node.sovereign_identity.on_change_no_op",
                                                "file revision advanced but the tracked document is unchanged",
                                            );
                                            continue;
                                        }
                                        // Explicit reload installed the document, but
                                        // its full tracked placement is still outstanding.
                                        sov = current;
                                    } else {
                                        logger.info(
                                            "node.sovereign_identity.reloaded_on_change",
                                            "updated local identity document loaded",
                                        );
                                        sov = std::sync::Arc::new(new_sov);
                                        sovereign_cell.set(std::sync::Arc::clone(&sov));
                                    }
                                    registry = super::identity_publish::full_registry(&sov);
                                    // Use the ordinary full-bundle path, so
                                    // the certificate and placement retries
                                    // belong to the same updated document.
                                    next_publish_reason = "identity_change";
                                    interval.reset_immediately();
                                }
                                Ok(None) => {}
                                Err(e) => logger.warn(
                                    "node.sovereign_identity.reload_on_change_failed",
                                    format!("reload failed: {e} — keeping previous identity, will retry"),
                                ),
                            }
                        }
                        _ = interval.tick() => {
                            // Explicit reload and maintenance can install a
                            // verified document without this watcher's poll.
                            // Publish that snapshot, never a stale captured
                            // handle or a registry from a different revision.
                            if let Some(current) = sovereign_cell.get()
                                && super::identity_publish::identity_reload_allowed(
                                    *sov.node_id(), *current.node_id(),
                                )
                                && !Arc::ptr_eq(&sov, &current)
                            {
                                sov = current;
                                registry = super::identity_publish::full_registry(&sov);
                            }
                            // Capture before enqueueing so a session that appears
                            // during publication still gets a placement repair.
                            pending_topology_at = None;
                            publisher.begin_bundle();
                            reconciled_topology = Some(ReplicationTopology::snapshot(
                                &dht_for_density, &sessions_for_first_publish,
                            ));
                            // Also retry local queue admission failures after a
                            // full publish, even if no further event arrives.
                            pending_placement_at = Some(tokio::time::Instant::now() + PLACEMENT_COALESCE);
                            last_topology_publish_at = Some(tokio::time::Instant::now());
                            let monotonic_marker = if veil_session::rt_trace::rt_trace_enabled() {
                                veil_util::diagnostic_clock::monotonic_us()
                                    .map_or_else(String::new, |us| format!(" monotonic_us={us}"))
                            } else { String::new() };
                            logger.info(
                                "node.sovereign_identity.replication",
                                format!(
                                    "reason={next_publish_reason} wall_unix_ms={}{monotonic_marker}",
                                    veil_session::tx_registry::now_ms(),
                                ),
                            );
                            if sessions_for_first_publish.read().is_ok_and(|reg| !reg.is_empty()) {
                                first_network_publish_pending = false;
                            }
                            let mut local_written = 0u32;
                            // Document.
                            match veil_identity::publish::publish_identity_document(
                                &sov.document, &publisher,
                            ).await {
                                Ok(()) => {
                                    local_written |= 1;
                                    logger.debug(
                                    "node.sovereign_identity.republished",
                                    format!(
                                        "node_id={} valid_until_unix={}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                        sov.document.valid_until_unix,
                                    ),
                                );
                                },
                                Err(e) => logger.warn(
                                    "node.sovereign_identity.republish_failed",
                                    format!(
                                        "node_id={} — republish failed: {e}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                    ),
                                ),
                            }
                            // Registry.
                            match veil_identity::publish::publish_instance_registry(
                                &registry, &publisher,
                            ).await {
                                Ok(()) => {
                                    local_written |= 2;
                                    logger.debug(
                                    "node.sovereign_identity.registry_republished",
                                    format!(
                                        "node_id={} reg_version={}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                        registry.reg_version,
                                    ),
                                );
                                },
                                Err(e) => logger.warn(
                                    "node.sovereign_identity.registry_republish_failed",
                                    format!(
                                        "node_id={} — registry republish failed: {e}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                    ),
                                ),
                            }
                            // MlKemCert — rebuild with fresh validity
                            // window on each tick so the cert's
                            // `valid_until` rolls forward (30 days from
                            // now). Same `cert_version = 1` for MVP.
                            let cert_valid_from = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            match sov.sign_mlkem_cert(
                                mlkem_keys.current_ek().to_vec(),
                                mlkem_keys.current_ratchet_pk(),
                                cert_valid_from,
                                cert_valid_from + 30 * 86_400,
                                1,
                            ) {
                                Ok(cert) => {
                                    if let Err(e) =
                                        veil_identity::publish::publish_mlkem_cert(
                                            &cert, &publisher,
                                        ).await
                                    {
                                        logger.warn(
                                            "node.sovereign_identity.mlkem_cert_republish_failed",
                                            format!(
                                                "node_id={} — ML-KEM cert republish failed: {e}",
                                                veil_util::bytes_to_hex(sov.node_id()),
                                            ),
                                        );
                                    } else {
                                        local_written |= 4;
                                        logger.debug(
                                            "node.sovereign_identity.mlkem_cert_republished",
                                            format!(
                                                "node_id={} cert_version={}",
                                                veil_util::bytes_to_hex(sov.node_id()),
                                                cert.cert_version,
                                            ),
                                        );
                                    }
                                }
                                Err(e) => logger.warn(
                                    "node.sovereign_identity.mlkem_cert_sign_failed",
                                    format!(
                                        "node_id={} — ML-KEM cert sign failed: {e}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                    ),
                                ),
                            }

                            // RelayKeyRecord — only relay-capable nodes have an
                            // anonymity X25519 key to advertise. Rebuilt each
                            // tick with a fresh 30-day validity window so a
                            // resolver always sees an unexpired record; keyed by
                            // node_id, so the put replaces the prior slot.
                            if let Some(relay_pk) = relay_x25519_pk {
                                match sov.sign_relay_key(
                                    relay_pk.to_vec(),
                                    cert_valid_from,
                                    cert_valid_from + 30 * 86_400,
                                    1,
                                ) {
                                    Ok(record) => {
                                        if let Err(e) =
                                            veil_identity::publish::publish_relay_key(
                                                &record, &publisher,
                                            ).await
                                        {
                                            logger.warn(
                                                "node.sovereign_identity.relay_key_republish_failed",
                                                format!(
                                                    "node_id={} — relay-key republish failed: {e}",
                                                    veil_util::bytes_to_hex(sov.node_id()),
                                                ),
                                            );
                                        } else {
                                            logger.debug(
                                                "node.sovereign_identity.relay_key_republished",
                                                format!(
                                                    "node_id={} relay_x25519 advertised",
                                                    veil_util::bytes_to_hex(sov.node_id()),
                                                ),
                                            );
                                        }
                                    }
                                    Err(e) => logger.warn(
                                        "node.sovereign_identity.relay_key_sign_failed",
                                        format!(
                                            "node_id={} — relay-key sign failed: {e}",
                                            veil_util::bytes_to_hex(sov.node_id()),
                                        ),
                                    ),
                                }
                            }

                            // Persisted NameClaims — re-scan every tick
                            // so newly-claimed names published via CLI
                            // mid-session also get republished.
                            match veil_identity::sovereign::load_persisted_name_claims(
                                &veil_dir,
                            ) {
                                Ok(claims) => {
                                    for claim in &claims {
                                        if let Err(e) =
                                            veil_identity::publish::publish_name_claim(
                                                claim, &publisher,
                                            ).await
                                        {
                                            logger.warn(
                                                "node.sovereign_identity.name_claim_republish_failed",
                                                format!(
                                                    "node_id={} name=\"{}\" — {e}",
                                                    veil_util::bytes_to_hex(sov.node_id()),
                                                    claim.name,
                                                ),
                                            );
                                        } else {
                                            logger.debug(
                                                "node.sovereign_identity.name_claim_republished",
                                                format!(
                                                    "node_id={} name=\"{}\"",
                                                    veil_util::bytes_to_hex(sov.node_id()),
                                                    claim.name,
                                                ),
                                            );
                                        }
                                    }
                                }
                                Err(e) => logger.warn(
                                    "node.sovereign_identity.name_claims_scan_failed",
                                    format!(
                                        "node_id={} — name_claims scan failed: {e}",
                                        veil_util::bytes_to_hex(sov.node_id()),
                                    ),
                                ),
                            }
                            // recompute the adaptive interval
                            // for the NEXT tick based on current routing-
                            // table density. A node that's grown its
                            // routing table since the last tick (just
                            // joined a busy LAN, finished initial PEX
                            // walk) gets a longer next-cadence; a node
                            // that lost contacts (cell handover, gateway
                            // churn) gets a shorter one. Recreate the
                            // interval so subsequent `interval.tick`
                            // uses the new period.
                            // These are local write and queue-admission observations.
                            // They never claim that a remote seed stored the bundle.
                            let required = [
                                IdentityDocument::dht_key(sov.node_id()),
                                InstanceRegistry::dht_key(&registry.node_id),
                                MlKemKeyCert::dht_key(sov.node_id(), &sov.active_instance_id()),
                            ];
                            let live_sessions = sessions_for_first_publish.read()
                                .map(|reg| reg.peer_ids().len()).unwrap_or(0);
                            let offered_three = publisher.offered_on_live_sessions(&required, 3);
                            let offered_one = offered_three || publisher.offered_on_live_sessions(&required, 1);
                            diagnostic_events.publish(veil_proto::ipc::key_diagnostic_detail(
                                veil_proto::ipc::KeyDiagnosticStage::Publication,
                                veil_proto::ipc::KeyDiagnosticKind::Publication,
                                [live_sessions as u32, local_written,
                                 u32::from(offered_one), u32::from(offered_three),
                                 0, 0, 0],
                            ));
                            let contacts = dht_for_density.routing_table_contacts().len();
                            // A mobile leaf can have a healthy, deliberately
                            // small peer set. Keep the first warmup replay, then
                            // use normal cadence when this bundle was offered
                            // to several peers that are still live. Topology
                            // repair keeps publishing to replacement sessions.
                            let mobile_placement_ready = mobile_leaf
                                && warmup_republishes_left < MAX_WARMUP_REPUBLISHES
                                && publisher.offered_on_live_sessions(
                                    &[
                                        IdentityDocument::dht_key(sov.node_id()),
                                        InstanceRegistry::dht_key(&registry.node_id),
                                        MlKemKeyCert::dht_key(
                                            sov.node_id(),
                                            &sov.active_instance_id(),
                                        ),
                                    ],
                                    MOBILE_WARMUP_MIN_REPLICAS,
                                );
                            let next_period = if warmup_republishes_left > 0
                                && contacts < WARMUP_HEALTHY_CONTACTS
                                && !mobile_placement_ready
                            {
                                warmup_republishes_left -= 1;
                                WARMUP_REPUBLISH_PERIOD
                            } else {
                                adaptive_republish_interval(
                                    SOVEREIGN_REPUBLISH_INTERVAL,
                                    contacts,
                                    TARGET_ROUTING_TABLE_DENSITY,
                                )
                            };
                            next_publish_reason = if next_period == WARMUP_REPUBLISH_PERIOD {
                                "warmup"
                            } else {
                                "scheduled"
                            };
                            next_republish_at = tokio::time::Instant::now() + next_period;
                            interval = tokio::time::interval_at(
                                next_republish_at,
                                next_period,
                            );
                            interval.set_missed_tick_behavior(
                                tokio::time::MissedTickBehavior::Delay,
                            );
                        }
                    }
                }
            },
        );
        lock_tasks(&self.tasks).sessions.push(handle);
    }
}

#[cfg(test)]
mod tests {
    use super::adaptive_republish_interval;
    use std::time::Duration;

    #[test]
    fn transient_identity_read_failure_does_not_consume_the_revision() {
        use super::IdentityFileWatch;
        use std::time::{Duration, SystemTime};
        let stamp = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
        let mut watch = IdentityFileWatch::default();
        assert_eq!(
            watch.read_changed(Some(stamp), || Err::<u8, _>("temporary read failure")),
            Err("temporary read failure")
        );
        assert_eq!(
            watch.read_changed(Some(stamp), || Ok::<_, &str>(42)),
            Ok(Some(42))
        );
        assert_eq!(
            watch.read_changed(Some(stamp), || -> Result<u8, &str> {
                panic!("a successfully applied revision need not be read again")
            }),
            Ok(None)
        );
        let next = stamp + Duration::from_secs(1);
        assert_eq!(
            watch.read_changed(Some(next), || Ok::<_, &str>(43)),
            Ok(Some(43))
        );
    }

    #[tokio::test]
    async fn topology_gate_ignores_responses_but_retains_first_session_and_reconnect() {
        use super::ReplicationTopology;
        use std::sync::RwLock;
        use veil_dht::{KademliaService, routing::Contact};
        use veil_session::tx_registry::SessionTxRegistry;
        let dht = KademliaService::new([0; 32]);
        let registry = RwLock::new(SessionTxRegistry::new());
        let offline = ReplicationTopology::snapshot(&dht, &registry);
        assert!(!offline.needs_publish(None));
        // First seed works even before the DHT learns its contact.
        let first = registry.write().unwrap().register([1; 32]);
        let published = ReplicationTopology::snapshot(&dht, &registry);
        assert!(published.needs_publish(Some(&offline)));
        for _ in 0..100 {
            // Lookup/STORE responses and queue activity do not change topology.
            dht.store_local([99; 32], vec![1]);
            registry
                .read()
                .unwrap()
                .send_to(&[1; 32], veil_proto::priority::BACKGROUND, vec![1]);
            assert!(
                !ReplicationTopology::snapshot(&dht, &registry).needs_publish(Some(&published))
            );
        }
        let replacement = registry.write().unwrap().register([1; 32]);
        let reconnect = ReplicationTopology::snapshot(&dht, &registry);
        assert!(reconnect.needs_publish(Some(&published)));
        // A debounce must not consume the change before the bundle is sent.
        assert!(ReplicationTopology::snapshot(&dht, &registry).needs_publish(Some(&published)));
        assert!(!reconnect.needs_publish(Some(&reconnect)));
        dht.add_contact_trusted(Contact::new([2; 32], "tcp://remote:9000"));
        let changed = ReplicationTopology::snapshot(&dht, &registry);
        assert!(changed.needs_publish(Some(&reconnect)));
        dht.add_contact_trusted(Contact::new([2; 32], ""));
        assert!(!ReplicationTopology::snapshot(&dht, &registry).needs_publish(Some(&changed)));
        drop(replacement);
        assert!(!ReplicationTopology::snapshot(&dht, &registry).needs_publish(Some(&changed)));
        drop(first);
    }

    const BASE: Duration = Duration::from_secs(6 * 3600); // 6 hours

    #[test]
    fn epic487_5_at_target_density_returns_base_interval() {
        let result = adaptive_republish_interval(BASE, 100, 100);
        assert_eq!(
            result, BASE,
            "actual = target → multiplier 1.0 → base interval unchanged"
        );
    }

    #[test]
    fn epic487_5_dense_routing_table_lengthens_interval() {
        // Node has 4× the target density → multiplier 4.0 → 4× base.
        let result = adaptive_republish_interval(BASE, 400, 100);
        assert_eq!(
            result,
            Duration::from_secs(24 * 3600),
            "4× density → 24h interval (saves 75% bandwidth on dense node)"
        );
    }

    #[test]
    fn epic487_5_sparse_routing_table_shortens_interval() {
        // Node has 1/2 target density → multiplier 0.5 → half base.
        let result = adaptive_republish_interval(BASE, 50, 100);
        assert_eq!(
            result,
            Duration::from_secs(3 * 3600),
            "half density → 3h interval (more frequent, maintain visibility)"
        );
    }

    #[test]
    fn epic487_5_extreme_dense_clamped_at_4x() {
        // 100× the target density would give 600h; clamp at 4× = 24h.
        let result = adaptive_republish_interval(BASE, 10_000, 100);
        assert_eq!(
            result,
            Duration::from_secs(24 * 3600),
            "extreme density must clamp at 4× base, never longer"
        );
    }

    #[test]
    fn epic487_5_extreme_sparse_clamped_at_half() {
        // Empty routing table would give 0; clamp at 0.5× = 3h.
        // (We pass 0 → max(1) → 1/100 = 0.01 → clamp 0.5).
        let result = adaptive_republish_interval(BASE, 0, 100);
        assert_eq!(
            result,
            Duration::from_secs(3 * 3600),
            "extreme sparse must clamp at 0.5× base, never shorter (avoids \
             republish-storm during catastrophic disconnect)"
        );
    }

    #[test]
    fn epic487_5_zero_target_density_returns_base() {
        // Operator misconfigured target_density = 0. Don't divide by 0;
        // fall back to base interval (no adaptation).
        let result = adaptive_republish_interval(BASE, 100, 0);
        assert_eq!(
            result, BASE,
            "target = 0 (misconfig) must fall back to base, not panic"
        );
    }

    #[test]
    fn epic487_5_monotonic_in_density_within_clamp_range() {
        // Sanity: between the clamp bounds, denser routing table → longer
        // interval. This is the load-bearing property of the adapter.
        let dense = adaptive_republish_interval(BASE, 200, 100); // 2.0×
        let medium = adaptive_republish_interval(BASE, 100, 100); // 1.0×
        let sparse = adaptive_republish_interval(BASE, 75, 100); // 0.75×
        assert!(dense > medium, "denser must be longer interval");
        assert!(medium > sparse, "sparser must be shorter interval");
    }

    /// Bandwidth-savings sanity at trillion scale. Even modest density
    /// (200 contacts vs 100 target) cuts republish bytes in half over
    /// any time window. At 10⁹ nodes × 1.5 KB STORE × 6h vs 12h:
    /// Without adapter: 10⁹ × 1.5 KB / 6h ≈ 70 KB/s aggregate
    /// With adapter (dense nodes at 12h): ≈ 35 KB/s aggregate
    /// 50 % reduction in DHT-storage traffic for the median node — and
    /// way more dramatic on sparsely-connected nodes that climb to 24h.
    #[test]
    fn epic487_5_dense_nodes_save_at_least_50_percent_bandwidth() {
        let dense = adaptive_republish_interval(BASE, 200, 100);
        // (12h vs 6h) → 0.5× the publish frequency → 0.5× bandwidth.
        let savings_factor = BASE.as_secs_f64() / dense.as_secs_f64();
        assert!(
            savings_factor <= 0.5 + 1e-9,
            "dense nodes (2× density) must publish ≤ 50% as often \
             as base; savings_factor = {savings_factor}"
        );
    }

    /// The self-check asks for our certificate the way a peer does — the
    /// identity and this device's instance — and only once the first
    /// replicated republish can have happened. Held in the source because the
    /// check runs inside the node's own republish task.
    #[test]
    fn the_self_check_asks_for_the_certificate_a_peer_would_resolve() {
        let src = include_str!("sovereign_republish.rs");
        let body = &src[..src.find("#[cfg(test)]").expect("test module")];
        assert!(
            body.contains("resolve_cert_for_instance(*sov.node_id(), sov.active_instance_id())"),
            "the self-check must resolve (identity, own instance)"
        );
        assert!(
            !body.contains("resolver.resolve_cert(selfcheck_node_id)"),
            "the device's own node id names no certificate"
        );
        let delay = body
            .split("const SELFCHECK_DELAY: std::time::Duration = std::time::Duration::from_secs(")
            .nth(1)
            .and_then(|rest| rest.split(')').next())
            .and_then(|secs| secs.trim().parse::<u64>().ok())
            .expect("SELFCHECK_DELAY is a literal number of seconds");
        assert!(
            delay >= 150,
            "before the first replicated republish there is nothing to find"
        );
    }
}
