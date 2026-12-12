//! Lifecycle methods extracted from `runtime/mod.rs` (
//! refactor follow-up).
//!
//! Holds the start-time `stop` / `reload` / `apply_reload_after_stop`
//! flow plus the helpers that run after the runtime mutex is released
//! (`do_stop_flushes`, `do_stop_tasks`). These live in their own file
//! purely to bound `mod.rs` size — no behavioural change vs the
//! pre-refactor inline definitions.

// NOTE: imports kept identical to `runtime/mod.rs` so any helper or type
// referenced inside the lifted methods continues to resolve unchanged.
// Some imports may be unused here (the linter can prune later); we
// favour zero-behaviour-change over a tight import set during the
// initial split.
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use veil_util::{lock, rlock, wlock};

#[allow(unused_imports)]
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, watch},
    task::JoinHandle,
};

#[allow(unused_imports)]
use veil_cfg::{self, Config};
use veil_identity::publication_time_transport::PublicationTimeSource;

#[allow(unused_imports)]
use crate::error::{NodeError, Result};
use crate::identity_local::mlkem_dk::{self, SelectedEpoch};
use crate::listener_supervisor::lock_waiters;
use crate::local_identity::HandshakeIdentity;
use crate::metrics_http::RuntimeSummary;
use veil_abuse::{PerPeerLimiter, ViolationTracker};
use veil_app::AppEndpointRegistry;
use veil_dht::KademliaService;
use veil_discovery::DiscoveryService;
use veil_dispatcher::FrameDispatcher;
use veil_gateway::GatewayService;
use veil_mesh::{GatewayBridge, MeshForwarder, NeighborTable};
use veil_routing::{NeighborScorer, RouteCache, RttTable, VivaldiCoord};
use veil_session::SessionRegistry;

use super::identity_loaders::{
    build_standalone_sovereign_identity, load_falcon_signer, load_signing_key,
};
use super::{
    NodeRuntime, PeerPubkeySnapshot, RuntimeTasks, StopFlushContext, StopTasksContext,
    build_advertised_transports, build_relay_node_ids, build_state, build_target_labels,
    listen_transport_context, lock_tasks, resolve_metrics_path,
};

impl NodeRuntime {
    pub fn collect_stop_flush_context(&self) -> StopFlushContext {
        StopFlushContext {
            cache_persist_path: self.cache_persist_path.clone(),
            rtt_persist_path: self.rtt_persist_path.clone(),
            persist_enabled: self.persist_enabled,
            config_path: self.config_path.clone(),
            rtt_table: Arc::clone(&self.routing.rtt_table),
            route_cache: Arc::clone(&self.routing.route_cache),
            logger: Arc::clone(&self.logger),
            dht: Arc::clone(&self.dht),
            autodiscovered_peers: Arc::clone(&self.autodiscovered_peers),
            gateway_list: Arc::clone(&self.gateway_list),
            peer_pubkeys: Arc::clone(&self.identity.peer_pubkeys),
            local_vivaldi: self.dispatcher.local_vivaldi.clone(),
            discovered_peers_cache: Arc::clone(&self.discovered_peers_cache),
        }
    }

    /// Extract data needed to run stop_tasks (sync, takes `shutdown_tx` from self).
    pub fn take_stop_tasks_context(&mut self) -> StopTasksContext {
        StopTasksContext {
            session_tx_registry: Arc::clone(&self.session_tx_registry),
            shutdown_tx: self.shutdown_tx.take(),
            pending_accepts: Arc::clone(&self.pending_accepts),
            tasks: Arc::clone(&self.tasks),
            logger: Arc::clone(&self.logger),
            // Audit M7: DRAIN the rotator shutdown senders so `do_stop_tasks`
            // can signal them and the list does not grow across reloads.
            ephemeral_rotator_shutdowns: std::mem::take(&mut *lock!(
                self.ephemeral_rotator_shutdowns
            )),
        }
    }

    /// Execute persist flushes using pre-extracted context (no outer lock needed).
    pub async fn do_stop_flushes(ctx: StopFlushContext) {
        // final route-cache flush.
        if let Some(path) = ctx.cache_persist_path {
            let counts = Self::collect_contact_counts(&ctx.rtt_table);
            let snapshot = rlock!(ctx.route_cache).snapshot(&counts);
            let l = Arc::clone(&ctx.logger);
            tokio::task::spawn_blocking(move || Self::flush_cache_snapshot_sync(path, snapshot, l))
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
        }
        // final RTT table flush.
        if let Some(path) = ctx.rtt_persist_path {
            let snapshot = lock!(ctx.rtt_table).snapshot();
            let l = Arc::clone(&ctx.logger);
            tokio::task::spawn_blocking(move || Self::flush_rtt_snapshot_sync(path, snapshot, l))
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
        }
        // Epics 159–164: final persist flushes.
        if ctx.persist_enabled
            && let Ok(cfg) = veil_cfg::load_config(&ctx.config_path)
        {
            if let (Some(path), Some(lv)) =
                (cfg.routing.vivaldi_persist_path.clone(), &ctx.local_vivaldi)
            {
                let coord = lock!(lv).clone();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_vivaldi_snapshot_sync(path, coord, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            if let Some(path) = cfg.dht.routing_persist_path.clone() {
                let contacts = ctx.dht.routing_table_contacts();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_dht_routing_snapshot_sync(path, contacts, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            if let Some(path) = cfg.dht.values_persist_path.clone() {
                let dht = Arc::clone(&ctx.dht);
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_dht_values_snapshot_sync(path, dht.snapshot_values_file(), l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            if let Some(path) = cfg
                .mesh
                .as_ref()
                .and_then(|m| m.autodiscover_persist_path.clone())
            {
                let snap = ctx.autodiscovered_peers.snapshot();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_autodiscover_snapshot_sync(path, snap, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            if let Some(path) = cfg.routing.gateway_persist_path.clone() {
                let snap = lock!(ctx.gateway_list).snapshot();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_gateway_list_snapshot_sync(path, snap, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            if let Some(path) = cfg.routing.peer_pubkeys_persist_path.clone() {
                let snap: Vec<PeerPubkeySnapshot> = lock!(ctx.peer_pubkeys)
                    .iter()
                    .map(|(id, (algo, pk))| PeerPubkeySnapshot {
                        node_id: *id,
                        algo: *algo,
                        pubkey: pk.clone(),
                    })
                    .collect();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_peer_pubkeys_snapshot_sync(path, snap, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
            //final transport-announcements flush.
            if let Some(path) = cfg.dht.transport_announcements_persist_path.clone() {
                let snap = ctx.dht.snapshot_transport_announcements();
                let l = Arc::clone(&ctx.logger);
                tokio::task::spawn_blocking(move || {
                    Self::flush_transport_announcements_snapshot_sync(path, snap, l)
                })
                .await
                .unwrap_or_else(|e| log::error!("persist flush panicked: {e}"));
            }
        }
        // final discovered-peer cache flush.
        Self::tick_save_discovered_peers_cache(&ctx.discovered_peers_cache);
    }

    /// Execute task teardown using pre-extracted context (no outer lock needed).
    ///
    /// Sends `Detach(SHUTDOWN)` to active sessions, sleeps 200 ms for graceful
    /// drain, then signals and aborts all background tasks.
    pub async fn do_stop_tasks(ctx: StopTasksContext) {
        // Step 1: broadcast Detach(SHUTDOWN) to every active session.
        {
            use veil_proto::{
                codec::encode_header,
                family::{FrameFamily, SessionMsg},
                header::HEADER_SIZE,
                session::{DetachPayload, detach_reason},
            };
            let body = DetachPayload {
                reason: detach_reason::SHUTDOWN,
            }
            .encode();
            let mut hdr = veil_proto::header::FrameHeader::new(
                FrameFamily::Session as u8,
                SessionMsg::Detach as u16,
            );
            hdr.body_len = body.len() as u32;
            let mut frame = Vec::with_capacity(HEADER_SIZE + body.len());
            frame.extend_from_slice(&encode_header(&hdr));
            frame.extend_from_slice(&body);
            rlock!(ctx.session_tx_registry)
                .send_to_all(veil_bufpool::pooled_shared_from_vec(frame));
        }
        // Give session runners up to 200 ms to drain their outbox.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // Step 2: signal all background tasks to stop.
        if let Some(shutdown_tx) = ctx.shutdown_tx {
            let _ = shutdown_tx.send(true);
        }
        // Audit M7: signal each ephemeral-rotator loop to exit gracefully via
        // its `shutdown_rx.changed()` arm before the JoinHandle abort below.
        // The senders were drained from `NodeRuntime`, so they drop at the end
        // of this scope and the source list is left empty for the next reload.
        for rotator_shutdown in &ctx.ephemeral_rotator_shutdowns {
            let _ = rotator_shutdown.send(true);
        }
        lock_waiters(&ctx.pending_accepts).clear();

        let RuntimeTasks {
            listeners,
            peers,
            sessions,
            background,
        } = {
            let mut tasks = lock_tasks(&ctx.tasks);
            std::mem::take(&mut *tasks)
        };
        for handle in listeners
            .into_iter()
            .chain(peers)
            .chain(sessions)
            .chain(background)
        {
            handle.abort();
            let _ = handle.await;
        }
        ctx.logger.info("listen.stop", "all listeners stopped");
    }

    /// Apply final state cleanup after tasks have been torn down (sync).
    pub fn finalize_stop_state(&mut self) {
        {
            let mut state = self.lock_state();
            for listen in state.listens.values_mut() {
                listen.listener_handle = None;
                listen.active = false;
                listen.local_addr = None;
            }
            state.metrics_endpoint = self.metrics_endpoint.clone();
        }
        lock!(self.live_sessions).clear();
        // Withdraw the view this node published. Without it the embedded-FFI
        // registry kept an Arc-clone of a stopped node's state for the life of
        // the process, and a stale FFI id could still find and drive it
        // (report9 V-08).
        crate::runtime::services::withdraw_embedded_services(&self.access().local_node_id());
        self.logger.info("node.stop", "runtime stopped");
    }

    fn pending_received_ban_flush(&self) -> Option<impl Future<Output = ()> + use<>> {
        self.shutdown_tx.as_ref()?;
        let storage = self.received_ban_storage.as_ref()?;
        Some(storage.flush_at_stop(
            Arc::clone(&self.dht),
            Arc::clone(self.network_gate.as_ref()?),
            Arc::clone(&self.logger),
        ))
    }

    pub async fn stop(&mut self) -> Result<()> {
        let ban_flush = self.pending_received_ban_flush();
        let flush_ctx = self.collect_stop_flush_context();
        let stop_ctx = self.take_stop_tasks_context();
        Self::do_stop_flushes(flush_ctx).await;
        Self::do_stop_tasks(stop_ctx).await;
        if let Some(flush) = ban_flush {
            flush.await;
        }
        self.finalize_stop_state();
        Self::flush_console_at_stop().await;
        Ok(())
    }

    /// Stop the runtime without holding the outer `Arc<Mutex<NodeRuntime>>` during
    /// the long-running async phases (persist flushes + 200 ms graceful drain).
    ///
    /// Prefer this over `stop` when the runtime is behind an `Arc<Mutex<…>>`
    /// so that concurrent admin commands are not starved.
    pub async fn stop_via_arc(rt: Arc<tokio::sync::Mutex<NodeRuntime>>) -> Result<()> {
        let (flush_ctx, stop_ctx, ban_flush) = {
            let mut s = rt.lock().await;
            let ban_flush = s.pending_received_ban_flush();
            (
                s.collect_stop_flush_context(),
                s.take_stop_tasks_context(),
                ban_flush,
            )
        };
        Self::do_stop_flushes(flush_ctx).await;
        Self::do_stop_tasks(stop_ctx).await;
        if let Some(flush) = ban_flush {
            flush.await;
        }
        rt.lock().await.finalize_stop_state();
        Self::flush_console_at_stop().await;
        Ok(())
    }

    // Console I/O has its own writer. Drain it during graceful shutdown,
    // outside session tasks and the outer runtime lock. A broken/blocked
    // console must not turn node shutdown into an unbounded sink wait.
    async fn flush_console_at_stop() {
        let flush = tokio::task::spawn_blocking(|| {
            veil_observability::flush_console_logs(std::time::Duration::from_millis(200))
        });
        let _ = tokio::time::timeout(std::time::Duration::from_millis(250), flush).await;
    }

    /// Dry-run the fallible reconstruction that `apply_reload_after_stop`
    /// performs, so a bad config is rejected BEFORE any running task is torn
    /// down (audit cycle-9 reload-zombie). apply_reload_after_stop runs
    /// `context_from_config` (e.g. unreadable TLS cert) and
    /// `HandshakeIdentity::from_config` (e.g. corrupt identity keypair) AFTER
    /// `do_stop_tasks` has aborted every task and taken `shutdown_tx`. A failure
    /// there leaves the node online-but-dead — zero tasks, `shutdown_tx == None`,
    /// so every `spawn_*` early-returns and a retried reload can't recover
    /// either — until a full process restart. Validating here keeps the running
    /// node intact on a bad reload.
    pub fn validate_reloadable_config(config: &veil_cfg::Config) -> Result<()> {
        veil_cfg::require_identity(config)?; // identity section present
        let base_ctx = veil_cfg::transport_glue::context_from_config(config)?;
        let _ = HandshakeIdentity::from_config(config)?;
        config.publication_time_source()?;
        // Dry-run the FULL state build so EVERY fallible step in `build_state`
        // is exercised here, BEFORE do_stop_tasks tears the node down — most
        // importantly the per-peer `NodeId::from_public_key` on each
        // `[[peers]].public_key`. HandshakeIdentity::from_config validates only
        // the LOCAL identity, so a malformed PEER pubkey otherwise sailed
        // through validation and then failed inside `build_state` in
        // apply_reload_after_stop, AFTER the tasks were aborted and shutdown_tx
        // taken → an online-but-dead zombie until process restart. build_state
        // is a pure constructor (no spawns), so this is cheap and future-proofs
        // the gate against new fallible build steps. (audit cycle-10 — completes
        // the cycle-9 reload-zombie fix.)
        let dry_state = build_state(
            config,
            std::path::PathBuf::new(),
            false,
            std::time::Instant::now(),
            false,
            None,
        )?;
        // M-2: exercise the per-listener fallible steps that `spawn_all_services`
        // runs at bind time — `TransportUri::parse` and `listen_transport_context`
        // (TLS cert/key + per-listener PSK file loading). These run AFTER
        // do_stop_tasks in the live reload path, so a malformed listen transport
        // URI / unreadable TLS cert / bad psk_file produced the same
        // online-but-dead zombie that the peer-pubkey check above closes for
        // peers. We deliberately DON'T probe the actual socket bind: the old
        // listeners are still held here (validate runs before do_stop_tasks), so
        // a real bind would EADDRINUSE-false-reject the common same-address
        // reload. Port availability stays a residual; this catches the realistic
        // misconfig (typo'd URI / rotated-out cert).
        for listen in dry_state.listens.values() {
            let _ = veil_transport::TransportUri::parse(&listen.transport)?;
            let _ = listen_transport_context(&base_ctx, listen)?;
        }
        Ok(())
    }

    pub(crate) fn validate_configured_private_reload(
        &self,
        config: &veil_cfg::Config,
    ) -> Result<()> {
        if config.configured_private_network() != self.configured_private_network.as_ref() {
            return Err(NodeError::Config(veil_cfg::ConfigError::ValidationFailed(
                "restart the daemon to change the configured private network or its trust settings"
                    .into(),
            )));
        }
        if self.configured_private_network.is_some()
            && HandshakeIdentity::from_config(config)?.node_id
                != self.identity.local_identity.node_id
        {
            return Err(NodeError::Config(veil_cfg::ConfigError::ValidationFailed(
                "restart the daemon to change the configured private network's local identity"
                    .into(),
            )));
        }
        Ok(())
    }

    pub async fn reload(&mut self) -> Result<()> {
        // validate config BEFORE stopping tasks. If the config is invalid or
        // can't be fully reconstructed, return Err without disrupting the node.
        let config = veil_cfg::load_config(&self.config_path)?;
        self.validate_configured_private_reload(&config)?;
        Self::validate_reloadable_config(&config)?;
        let publication_time = self.prepare_reload_publication_time(&config).await?;
        let stop_ctx = self.take_stop_tasks_context();
        Self::do_stop_tasks(stop_ctx).await;
        self.apply_reload_after_stop(config, publication_time).await
    }

    pub(super) async fn prepare_reload_publication_time(
        &self,
        config: &Config,
    ) -> Result<Option<Arc<PublicationTimeSource>>> {
        // The live onion service is pinned at boot. A reload cannot authorize
        // a direct time query by changing the requested anonymity settings.
        if self.anonymity.onion_service_hops.is_some() {
            return Ok(None);
        }
        let Some(configured) = config.publication_time_source()? else {
            return Ok(None);
        };
        let local = HandshakeIdentity::from_config(config)?;
        let identity_dir = config.identity_dir_for(&self.config_path);
        let same_identity = self.identity.local_identity.node_id == local.node_id
            && self.identity.local_identity.private_key == local.private_key
            && self.identity_dir == identity_dir;
        let checkpoint_enabled = !config.ephemeral_identity
            && PublicationTimeSource::checkpoint_enabled(&identity_dir, config.persist_enabled);
        let source = self
            .identity
            .publication_time
            .as_ref()
            .filter(|running| {
                same_identity
                    && running.has_checkpoint() == checkpoint_enabled
                    && running.same_configuration(&configured)
            })
            .cloned()
            .unwrap_or_else(|| {
                let configured = if checkpoint_enabled {
                    configured.with_checkpoint(&identity_dir, local.private_key.as_bytes())
                } else {
                    configured
                };
                Arc::new(configured)
            });
        let doc_exists = identity_dir
            .join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE)
            .exists();
        if self.needs_standalone_on_reload(config, &local, &identity_dir, doc_exists) {
            source.current().await?;
        }
        Ok(Some(source))
    }

    fn needs_standalone_on_reload(
        &self,
        config: &Config,
        local: &HandshakeIdentity,
        identity_dir: &std::path::Path,
        doc_exists: bool,
    ) -> bool {
        if local.algo != veil_cfg::SignatureAlgorithm::Ed25519
            || config.ephemeral_identity
            || (config.global.identity_dir.is_some() && doc_exists)
        {
            return false;
        }
        match self.identity.sovereign_identity.get() {
            Some(sov) => {
                sov.is_standalone()
                    && (!doc_exists
                        || self.identity_dir != identity_dir
                        || self.identity.local_identity.node_id != local.node_id)
            }
            None => !doc_exists,
        }
    }

    /// Apply the prepared config and restart the services.
    pub(super) async fn apply_reload_after_stop(
        &mut self,
        config: Config,
        publication_time: Option<Arc<PublicationTimeSource>>,
    ) -> Result<()> {
        self.validate_configured_private_reload(&config)?;
        self.transport_ctx = Arc::new(veil_cfg::transport_glue::context_from_config(&config)?);
        // Δ2-a: the `[anonymity]` section is NOT re-applied on reload — the live
        // AnonymityState (relay_capable, advertised_bps, onion_service, x25519
        // key) is frozen at boot so reload can't orphan already-published
        // directory entries / rotate the anonymity key mid-flight. That freezing
        // is deliberate, but silently ignoring a CHANGED `[anonymity]` is an ops
        // trap, so warn the operator that a restart is required to apply it.
        {
            let new_onion_hops = config.anonymity.onion_service.then(|| {
                config
                    .anonymity
                    .onion_service_hops
                    .map_or(3, |h| h as usize)
            });
            if config.anonymity.relay_capable != self.anonymity.relay_capable
                || config.anonymity.advertised_bps != self.anonymity.advertised_bps
                || new_onion_hops != self.anonymity.onion_service_hops
            {
                self.logger.warn(
                    "config.anonymity.reload_ignored",
                    "[anonymity] changed but is applied at startup only — the live \
                     relay_capable / advertised_bps / onion_service settings are unchanged \
                     until a full restart (the anonymity key + published directory entries \
                     are pinned across reload by design)",
                );
            }
        }
        // diff-audit M14: the inbound-handshake admission semaphore is sized at
        // boot from session.max_concurrent and CANNOT be resized mid-flight
        // without risking in-flight handshakes. Warn if reload changes the target
        // so the operator knows a restart is required (it was previously silently
        // ignored).
        {
            let new_target = config.session.max_concurrent.saturating_mul(4).max(1024);
            if new_target != self.inbound_handshake_sem_target {
                self.logger.warn(
                    "config.session.handshake_admission_reload_ignored",
                    format!(
                        "session.max_concurrent changed but the inbound-handshake admission \
                         cap ({} permits) is sized at startup and stays until a full restart",
                        self.inbound_handshake_sem_target
                    ),
                );
            }
        }
        // identity bundle is `Arc<IdentityState>` — can't
        // mutate fields via deref. Build a fresh IdentityState reusing
        // existing Arc-clones for the peer caches (those are interior-mutable
        // already; their Arc<Mutex<...>> contents persist) and a freshly-made
        // local_identity, then swap the bundle Arc. Downstream NodeServices
        // / SessionRuntimeContext clones held the previous bundle's local_id;
        // after this swap they continue to see the OLD local_identity until
        // their own contexts are rebuilt — matches pre-PR5 semantics where
        // NodeServices.local_identity was the same stale Arc clone.
        let new_local_identity = Arc::new(HandshakeIdentity::from_config(&config)?);
        // Deniable deferred boot promotes local_identity (the invite / address /
        // rendezvous publisher / mailbox "me") from the throwaway STUB key to the
        // REAL [identity] key on this reload. The sovereign identity — which signs
        // and publishes the MlKemKeyCert / RelayKeyRecord / InstanceRegistry that
        // REMOTE peers resolve to seal a mailbox deposit or open an onion
        // introduce — was previously cloned forward verbatim, so it stayed under
        // the STUB node_id while the address moved to the real id. Result: every
        // remote mailbox_seal failed with PeerUnresolved and NOTHING could be
        // delivered. Re-derive a standalone sovereign from the PROMOTED config so
        // sovereign.node_id() == the invite id again. ONLY for standalone
        // (degenerate, master_pk==device_pk) sovereigns — a provisioned
        // multi-device IdentityDocument (is_standalone()==false) is never touched,
        // and a rebuild for an unchanged identity is idempotent (same keypair →
        // same node_id).
        // The identity directory is a property of the config, and THIS is where
        // the real config arrives. A deferred boot constructs the runtime under
        // a throwaway stub that names none, so whatever was resolved at
        // construction pointed at veil's own per-boot staging directory. Every
        // read below — and every later republish, re-issue and name-claim scan
        // that uses this field — has to be against the promoted answer.
        let identity_dir = config.identity_dir_for(&self.config_path);
        let doc_path = identity_dir.join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE);
        let doc_exists = doc_path.exists();
        let needs_standalone = self.needs_standalone_on_reload(
            &config,
            &new_local_identity,
            &identity_dir,
            doc_exists,
        );
        self.identity_dir = identity_dir;

        // A provisioned document the construction pass COULD NOT have seen: it
        // tested for one in the staging directory, which by definition holds
        // nothing an embedding host put there. If one is on disk now it wins
        // over any degenerate rebuild — that is the whole difference between one
        // identity with several devices and several devices that collide into
        // one node.
        //
        // ONLY when the config NAMES an identity directory. Without one the
        // veil_dir is the per-boot staging directory this crate made for the
        // deferred boot — and the document sitting there is the one the STUB
        // wrote for itself moments ago. Loading that pinned the node's sovereign
        // identity to the throwaway key while its address moved to the real one:
        // measured live, the node published its instance registry under the stub
        // id, which is the shape of the failure this reload path was written to
        // prevent (`PeerUnresolved` on every remote seal, nothing delivered).
        //
        // A host that provisions an identity of its own always names the
        // directory — that is what `identity_dir` is for — so gating on it
        // separates "a document someone put here" from "a document we just
        // generated for a key that is about to stop existing".
        let named_dir = config.global.identity_dir.is_some();
        let provisioned = if named_dir && doc_exists {
            match veil_identity::sovereign::SovereignIdentity::load_from_dir(&self.identity_dir) {
                Ok(sov) => {
                    self.logger.info(
                        "node.sovereign_identity.loaded",
                        format!(
                            "node_id={} instance_id={} (promoted on reload from {})",
                            veil_util::bytes_to_hex(sov.node_id()),
                            veil_util::bytes_to_hex(&sov.active_instance_id()),
                            self.identity_dir.display(),
                        ),
                    );
                    Some(Arc::new(sov))
                }
                Err(e) => {
                    // Fail loud, then carry on the old way. A document that
                    // exists and does not load is an identity its owner
                    // provisioned and this node cannot use — the one case that
                    // must never pass as ordinary (audit V-07).
                    self.logger.error(
                        "node.sovereign_identity.load_failed",
                        format!("{e} — {} exists but did not load", doc_path.display()),
                    );
                    None
                }
            }
        } else {
            None
        };

        let issued = if needs_standalone {
            let time = match &publication_time {
                Some(source) => Some(source.current().await?),
                None => None,
            };
            build_standalone_sovereign_identity(
                &self.identity_dir,
                &config,
                &self.logger,
                time.as_deref(),
            )?
        } else {
            None
        };
        let new_sovereign = provisioned
            .or(issued)
            .or_else(|| self.identity.sovereign_identity.get());
        // Reuse the SAME shared cell across the reload (only refresh its
        // contents): long-lived holders — the maintenance re-issue tick
        // above all — captured this cell at spawn, and a fresh cell here
        // would silently disconnect them from what handshakes present.
        let sovereign_cell = self.identity.sovereign_identity.clone();
        if let Some(sov) = new_sovereign {
            sovereign_cell.set(sov);
        }

        // ── Identity-bound receive keys must not outlive the identity ──────
        //
        // The deferred boot runs under a placeholder `[identity]`, so the
        // ML-KEM mailbox keypair and the anonymity X25519 keypair it resolved
        // belong to a node that is about to stop existing. Cloning them forward
        // — which is what this did — published their PUBLIC halves under the
        // REAL identity while their private halves stayed bound to the
        // placeholder. Two things go wrong with that, and only one is obvious:
        //
        //  * confidentiality — a placeholder derived from a compiled-in
        //    constant makes those private keys derivable by anyone with the
        //    source (that path is closed separately, at the resolve site);
        //  * delivery — the promotion writes the REAL key to
        //    `device_identity_sk.bin`, so the NEXT start derives a different
        //    keypair than the one this session published. Every blob a peer
        //    sealed in between stops opening after a restart. That is the
        //    store-and-forward black hole the identity-derived scheme exists
        //    to prevent, reintroduced by the clone.
        //
        // So when the identity actually changes, re-derive. The order matters:
        // this runs AFTER `sovereign_cell.set`, because the standalone build
        // above is what writes the new `device_identity_sk.bin` these derive
        // from. An ordinary reload (same identity) still clones, which is what
        // keeps already-published directory entries valid.
        // The id this runtime is CURRENTLY published under in the embedded
        // registry. Taken before the swap below, because after it there is no
        // way to ask what the stub was (report16 V16-L3).
        let published_node_id = *self.identity.local_identity.node_id.as_bytes();
        let identity_changed = new_local_identity.node_id != self.identity.local_identity.node_id;
        let (promoted_mlkem, promoted_anonymity) = if identity_changed {
            self.rederive_identity_bound_keys(&config, publication_time.as_deref())
                .await
        } else {
            (None, None)
        };
        // The ads are signed from `self.anonymity`, the introduces are opened
        // with the dispatcher's key: both must be the re-derived one.
        if let Some(sk) = &promoted_anonymity {
            self.anonymity = Arc::new(self.anonymity.with_x25519_sk(Arc::clone(sk)));
        }

        self.identity = Arc::new(super::identity_state::IdentityState::new(
            new_local_identity,
            sovereign_cell,
            publication_time,
            Arc::clone(&self.identity.peer_pubkeys),
            Arc::clone(&self.identity.peer_sovereign_identities),
            Arc::clone(&self.identity.peer_roles),
            promoted_mlkem.unwrap_or_else(|| Arc::clone(&self.identity.mlkem_keys)),
            Arc::clone(&self.identity.peer_mlkem_keys),
            Arc::clone(&self.identity.peer_mlkem_certs),
            Arc::clone(&self.identity.peer_mlkem_cert_store),
            Arc::clone(&self.identity.peer_ratchet_keys),
            Arc::clone(&self.identity.per_session_mlkem_dk),
        ));
        // The ratchet opens with a ring and a node id it took ONCE, at
        // construction — which on a deniable boot is the placeholder's. Nothing
        // re-pointed them at the promoted identity, so this node published one
        // identity's keys and decapsulated with another's: measured as
        // `we-hold ratchet_pk=95b6dd81` beside `ratchet-ring pk=fe0747c5`, on
        // every one of 8 refused frames, with 0 of 86 delivered in either
        // direction. `local_instance_id` already followed the swap; these are
        // the rest of the same identity and follow it here.
        if identity_changed && let Some(ratchet) = self.dispatcher.crypto.ratchet.as_ref() {
            // THE IDENTITY, NOT THE DEVICE — and the difference is the whole
            // conversation.
            //
            // `local_identity.node_id` is this DEVICE's id. The ratchet's
            // `local_node_id` is not a label: it goes into the AEAD associated
            // data on both ends (`associated_data(sender, sender_instance,
            // recipient, recipient_instance)`), and a sender fills the
            // recipient half from the CERTIFICATE it resolved — whose
            // `node_id` is the IDENTITY. Adopting the device put the two sides
            // on different values and the tag never verified: measured on a
            // clean two-identity stand 2026-09-19 as `app.ratchet.open_failed
            // … published peer key known: true, stored conversation
            // authenticated: None` — the keys were found, the AEAD was not
            // satisfied, and every sealed frame over a DIRECT session was
            // dropped while the mailbox path (which seals differently) worked.
            //
            // Falls back to the node's own id when there is no sovereign
            // document: a legacy node IS its own identity, and there the two
            // values were never different.
            let ratchet_node_id = self
                .identity
                .sovereign_identity
                .get()
                .map(|sov| *sov.node_id())
                .unwrap_or(*self.identity.local_identity.node_id.as_bytes());
            ratchet.adopt_identity(ratchet_node_id, Arc::clone(&self.identity.mlkem_keys));
            self.logger.info(
                "node.ratchet.identity_adopted",
                format!(
                    "ratchet now opens as {} (device {})",
                    veil_util::bytes_to_hex(&ratchet_node_id[..4]),
                    veil_util::bytes_to_hex(&self.identity.local_identity.node_id.as_bytes()[..4]),
                ),
            );
        }

        // re-prime global mobile background-mode
        // multiplier from reloaded config — operator may have
        // bumped it to react to observed cellular usage.
        veil_session::runner::set_mobile_background_keepalive_multiplier(
            config.mobile.background_keepalive_multiplier,
        );
        // deferred : re-prime global outbound-batch
        // signals. Threshold + window are independent atomics so
        // operator who only flips outbound batching (not maintenance
        // throttling) still sees the window apply correctly — the
        // gating predicate in `current_outbound_batch_window` requires
        // BOTH threshold AND window to be set.
        veil_session::runner::set_mobile_low_battery_threshold_pct(
            config.mobile.low_battery_threshold_pct,
        );
        veil_session::runner::set_mobile_outbound_batch_window_ms(
            config.mobile.outbound_batch_window_ms.unwrap_or(0),
        );
        veil_session::runner::set_mobile_outbound_batch_always(config.mobile.outbound_batch_always);
        // re-prime global session-rotation interval
        // from reloaded config. Active sessions keep their
        // existing rotation deadline (computed at session start);
        // new sessions opened after this reload pick up the new
        // value. Operator who bumped max_age sees the change
        // applied gradually as old sessions rotate naturally —
        // not a sync-storm from admin reload.
        //
        // `[transport.rotation]` is the only knob; `-1`/`-1` disables.
        match config.transport.rotation.resolved_range() {
            Some((min, max)) => veil_session::runner::set_session_rotation_range(min, max),
            None => veil_session::runner::set_session_rotation_range(0, 0),
        }
        self.metrics = veil_cfg::observability_glue::metrics_from_config(&config)
            .map(|(metrics, _)| Arc::new(metrics));
        if let Some(metrics) = &self.metrics {
            metrics.set_configured_peers(config.peers.len());
        }
        self.metrics_path = resolve_metrics_path(&config);
        self.metrics_endpoint = None;
        // Clear the OVL1 session registry — all sessions were torn down by stop_tasks.
        *lock!(self.session_registry) = SessionRegistry::new();
        // Reset the per-IP session counter — all sessions have been torn down.
        self.sessions_per_ip.clear();
        // Clear the live-session inspect cache too. Session-runner tasks that
        // would normally remove their entry on Drop were *aborted* by
        // `do_stop_tasks`, so they never executed their cleanup path —
        // entries linger here unless we reset them. Without this, post-reload
        // `runtime.sessions` returns stale sessions from the previous boot
        // and the `gateway_failure_spokes_lose_hub` /
        // `event_driven_churn_reconverges` sim tests fail because the spoke
        // appears to "still have" a session to a hub that's gone.
        lock!(self.live_sessions).clear();
        // mailbox subsystem removed — nothing to reinitialise here.
        let role = config
            .identity
            .as_ref()
            .map(|id| id.role)
            .unwrap_or_default();
        // Clear the app endpoint registry — all local app registrations are re-established on startup.
        self.app_registry = Arc::new({
            let mut r = AppEndpointRegistry::new().with_auto_publish(
                self.dispatcher.local_node_id,
                Arc::clone(&self.discovery),
                300,
            );
            if self.network_gate.is_some() {
                r = super::p_net_ban_sync::guard_private_app_datagrams(r, &self.ban_list);
            }
            if let Some(m) = &self.metrics {
                r.with_metrics(Arc::clone(m) as Arc<dyn veil_app::AppMetrics>)
            } else {
                r
            }
        });
        // Reinitialize gateway service with potentially updated role and lease TTL.
        self.gateway = Arc::new(GatewayService::new_with_lease_ttl(
            role,
            std::time::Duration::from_secs(config.gateway.attachment_lease_ttl_secs),
        ));
        *lock!(self.routing.rtt_table) = RttTable::new(std::time::Duration::from_secs(300));
        self.dht = {
            let mut svc = KademliaService::with_config(
                *self.identity.local_identity.node_id.as_bytes(),
                crate::dht_glue::runtime_config_from(
                    &config.dht,
                    self.configured_private_network.is_some(),
                ),
            );
            svc.set_rtt_table(Arc::new(crate::dht_glue::RttHintAdapter::new(Arc::clone(
                &self.routing.rtt_table,
            ))));
            // wire Vivaldi coords into the DHT for topology-aware ranking.
            if let Some(local_v) = &self.dispatcher.local_vivaldi {
                svc.set_coord_oracle(Arc::new(crate::dht_glue::VivaldiOracle::new(
                    Arc::clone(local_v),
                    Arc::clone(&self.dispatcher.peer_vivaldi),
                )));
            }
            if let Some(gate) = &self.network_gate {
                let received_ban_storage = super::p_net_ban_sync::configure_p_net_bans(
                    &mut svc,
                    gate,
                    &self.ban_list,
                    &self.session_tx_registry,
                    &self.logger,
                    super::received_bans::storage_dir(&config),
                );
                if let (Some(next), Some(previous)) =
                    (&received_ban_storage, &self.received_ban_storage)
                {
                    next.resume_from(previous);
                }
                self.received_ban_storage = received_ban_storage;
                let keys = super::p_net_ban_sync::enforced_ban_keys(
                    &self.ban_list,
                    gate.expected_network_id,
                );
                let restored = svc.restore_private_bans_from(&self.dht, keys);
                if restored > 0 {
                    self.logger
                        .info("network.ban.reload", format!("restored={restored}"));
                }
            }
            Arc::new(svc)
        };
        // This reload has just replaced the DHT. Publish into THIS instance,
        // before its dispatcher/services are exposed, including when the
        // identity did not change. Publishing earlier wrote the promoted
        // bundle into the discarded predecessor; guarding on identity_changed
        // left an ordinary same-identity reload with no local bundle at all.
        // A periodic/network repair must not be required to find our own keys.
        if let Some(sov) = self.identity.sovereign_identity.get() {
            super::identity_publish::publish_sovereign_identity(
                &sov,
                &self.dht,
                super::identity_publish::DelegatedKeyPublication {
                    mlkem_keys: &self.identity.mlkem_keys,
                    relay_x25519_pk: self.anonymity_x25519_pk(),
                    publication_time: self.identity.publication_time.as_deref(),
                },
                &self.identity_dir,
                Some((
                    &self.session_tx_registry,
                    *self.identity.local_identity.node_id.as_bytes(),
                )),
                &self.logger,
            )
            .await;
        }
        // DiscoveryService must wrap (possibly-new) DHT so
        // announce_app_endpoint publishes signed records for cross-DHT
        // replication. Created after the DHT is built.
        self.discovery = {
            let mut svc = DiscoveryService::new(role).with_dht(Arc::clone(&self.dht));
            if let Some(ref sk) = self.dispatcher.crypto.local_signing_key {
                svc = svc.with_signing_key(Arc::clone(sk));
            }
            if let Some(fs) = load_falcon_signer(&config) {
                svc = svc.with_falcon_signer(fs);
            }
            Arc::new(svc)
        };
        let reload_node_id = *self.identity.local_identity.node_id.as_bytes();
        self.mesh_forwarder = Arc::new(MeshForwarder::new(
            reload_node_id,
            role,
            Arc::new(NeighborTable::new()),
        ));
        self.mesh_bridge = Arc::new(
            GatewayBridge::new(reload_node_id, role)
                .with_metrics(
                    self.metrics
                        .as_ref()
                        .map(|m| Arc::clone(m) as Arc<dyn veil_mesh::MeshMetrics>),
                )
                // Same attachment as the initial constructor — a bridge rebuilt
                // by reload must not silently lose the quota. The limiter's
                // contents are replaced in place above, so cloning the Arc here
                // hands the fresh config to the guard.
                .with_leaf_bandwidth_quota(Arc::new(
                    crate::mesh_glue::LeafBandwidthGuard::from_limiter(Arc::clone(
                        &self.rate_limiter,
                    )),
                )),
        );
        // Audit M-D: release the OLD mesh socket BEFORE rebinding. The previous
        // `self.mesh_realm = init_mesh_realm(..)` evaluated the new bind while
        // the old `UdpRealm` still held its socket on the same address; since
        // `UdpRealm::bind` uses a plain `UdpSocket::bind` (no SO_REUSEADDR), the
        // rebind failed with EADDRINUSE, `init_mesh_realm` silently mapped it to
        // `None`, and the entire mesh subsystem was disabled after any reload
        // until a full restart. The beacon tasks' own realm clones were already
        // dropped by `do_stop_tasks`, so taking+dropping this last clone
        // releases the socket before the rebind.
        drop(self.mesh_realm.take());
        self.mesh_realm = Self::init_mesh_realm(&config).await;
        *wlock!(self.routing.route_cache) = RouteCache::new(std::time::Duration::from_secs(
            config.routing.route_cache_ttl_secs,
        ));
        *lock!(self.routing.neighbor_scorer) = NeighborScorer::with_alphas(0.5, 0.1);
        *lock!(self.routing.vivaldi) = VivaldiCoord::new();
        if let Some(m) = &self.metrics {
            {
                let c = lock!(self.routing.vivaldi);
                m.record_vivaldi_coord(c.x, c.y, c.height, c.error);
            };
        }
        *lock!(self.rate_limiter) = {
            let mut limiter = PerPeerLimiter::new(
                config.abuse.rate_limit_fps,
                config.abuse.rate_limit_burst,
                std::time::Duration::from_secs(300),
            );
            if let Some(rate) = config.abuse.per_peer_bytes_per_sec
                && let Some(burst) = config.abuse.resolved_per_peer_byte_burst()
            {
                limiter = limiter.with_byte_rate(rate as f64, burst as f64);
            }
            limiter
        };
        // Reset then RE-LOAD the persisted bans from disk (audit cycle-9
        // CRIT-4). A bare `BanList::new()` wiped every ban (manual + auto) on
        // any reload (SIGHUP / admin reload / apply-config) while bans.json
        // stayed on disk but inactive until a full process restart — banned
        // peers reconnected immediately after a reload. This mirrors the
        // deliberate cross-reload preservation of `recursive_query_limiter`
        // (so a flood-throttled peer can't reset its budget via reload); the
        // ban list must likewise survive a reload. `persist_bans` only writes
        // manual bans, so this restores those; auto-bans re-accumulate via the
        // freshly-rebuilt violation tracker below.
        if self.configured_private_network.is_none() {
            lock!(self.ban_list).clear();
        } else if config.persist_enabled {
            // Verified live records already occupy the new DHT. Restore
            // additional bans from the snapshot under the pinned trust root.
            self.restore_dht_values_snapshot(&config);
        }
        self.issued_bans_dir = super::issued_bans::storage_dir(&config);
        self.restore_issued_p_net_bans().await;
        self.restore_received_p_net_bans(&config).await;
        self.apply_stored_p_net_bans();
        super::persistence::load_bans(&self.ban_list, &self.config_path);
        // `.max(1)` clamp makes the `.expect` unreachable here (same
        // invariant as in `runtime/mod.rs` — see commentary there).
        *lock!(self.violation_tracker) = ViolationTracker::new(
            config.abuse.ban_threshold.max(1),
            std::time::Duration::from_secs(config.abuse.ban_initial_secs),
            std::time::Duration::from_secs(config.abuse.ban_step_secs),
            std::time::Duration::from_secs(config.abuse.ban_max_secs),
            std::time::Duration::from_secs(600),
        )
        .expect("ban_threshold clamped to >= 1 — invariant in this call site");
        *lock!(self.runtime_summary) = RuntimeSummary {
            role: role.to_string(),
            ..Default::default()
        };
        // Audit M2: recreate the PEX channel pair so the initiator/connector
        // tasks — torn down by `do_stop_tasks` (aborted out of `tasks.background`
        // and signalled via the main `shutdown_tx`) — respawn fresh in
        // `spawn_all_services` below. The take-once `Option`s on `self.pex` are
        // `None` after the first start, so without re-priming them the spawn
        // arms are skipped and PEX peer-exchange stays dead until a full
        // restart. The new `event_tx` is threaded into the rebuilt dispatcher
        // so inbound PEX frames reach the new initiator.
        let pex_event_tx = if config.pex.enabled {
            let (event_tx, event_rx) = tokio::sync::mpsc::channel::<veil_pex::PexEvent>(64);
            let (connect_tx, connect_rx) =
                tokio::sync::mpsc::channel::<Vec<veil_proto::pex::PexPeer>>(16);
            self.pex.event_rx = Some(event_rx);
            self.pex.connect_tx = Some(connect_tx);
            self.pex.connect_rx = Some(connect_rx);
            Some(event_tx)
        } else {
            self.pex.event_rx = None;
            self.pex.connect_tx = None;
            self.pex.connect_rx = None;
            None
        };
        // Rebuild the dispatcher to pick up the new service Arcs.
        let reload_node_id = *self.identity.local_identity.node_id.as_bytes();
        self.dispatcher = Arc::new(self.build_reload_dispatcher(
            &config,
            role,
            reload_node_id,
            pex_event_tx,
            promoted_anonymity,
        ));
        {
            let mut state = self.lock_state();
            let started_at = state.started_at;
            *state = build_state(
                &config,
                self.config_path.clone(),
                self.foreground_mode,
                started_at,
                config.metrics.is_some(),
                None,
            )?;
        }
        // recompute adaptive params from current network size and resize caches.
        {
            let rt_size = self.dht.routing_table_size();
            let sessions = rlock!(self.session_tx_registry).len();
            let est = veil_cfg::adaptive::estimate_network_size(rt_size, sessions);
            let mut params = veil_cfg::adaptive::AdaptiveParams::from_network_size(est.estimated_n);
            // override min_responder_prefix_bits with the
            // observed-peer-count formula instead of the floored
            // estimated_n. `from_network_size` floors N at 100 to keep
            // cache/k-bucket parameters sane on tiny networks; that floor
            // backfires on the proximity gate (2-node devnet → floored
            // N=100 → gate=3 bits → every recursive response rejected
            // because expected closest leading_zeros on 2 nodes is ≤1).
            // Computing the gate from the raw observed peer count gives
            // gate=0 on bootstrap and the same `min(16, log2(N)-4)` curve
            // at scale.
            //
            // use **verified-handshake sessions
            // only** as the trust source. The DHT routing-table size is
            // Sybil-influenceable (anyone can be inserted via FIND_NODE
            // responses), so feeding it into a security-critical gate
            // would let an attacker inflate the proximity threshold and
            // reject legitimate close-key responders.
            params.min_responder_prefix_bits =
                veil_cfg::adaptive::AdaptiveParams::min_responder_prefix_bits_from_observed(
                    sessions,
                );
            wlock!(self.routing.route_cache).resize(params.route_cache_capacity);
            // Publish the freshly-computed params into the dispatcher so
            // the recursive-response handler reads the scale-aware
            // `min_responder_prefix_bits`. Mutates under writer lock;
            // dispatch handlers read under reader lock + copy out the u32.
            *wlock!(self.dispatcher.adaptive_params) = params;
            // NOTE: route_seen_set and peer_pubkey_cache don't support online resize.
            // They use fixed capacity set at construction time. Adaptive sizing for
            // these components requires restart (acceptable for current scale).
            if matches!(self.dispatcher.role, veil_cfg::NodeRole::Core) {
                let epoch = veil_proto::discovery::EpochDifficultyRecord::current_epoch();
                let difficulty =
                    veil_cfg::adaptive::AdaptiveParams::adaptive_pow_difficulty(est.estimated_n);
                let key = veil_proto::discovery::epoch_difficulty_key(epoch);
                let mut record = veil_proto::discovery::EpochDifficultyRecord {
                    epoch,
                    difficulty,
                    publisher_node_id: *self.identity.local_identity.node_id.as_bytes(),
                    signature: [0u8; 64],
                };
                // Sign the record with the node's local key. Skipped when no
                // signing key is available (identity loaded without private
                // material); downstream readers will observe a zero signature
                // and can choose to trust-first-publisher.
                if let Some(ref sk) = self.dispatcher.crypto.local_signing_key {
                    use ed25519_dalek::Signer;
                    record.signature = sk.sign(&record.signable_bytes()).to_bytes();
                }
                self.dht.store_local(key, record.encode());
            }
            // consume — read epoch difficulty from local DHT store.
            {
                let epoch = veil_proto::discovery::EpochDifficultyRecord::current_epoch();
                let key = veil_proto::discovery::epoch_difficulty_key(epoch);
                if let Some(value) = self.dht.get_local(&key)
                    && let Ok(record) = veil_proto::discovery::EpochDifficultyRecord::decode(&value)
                {
                    self.logger.info(
                        "epoch_difficulty",
                        format!(
                            "epoch={} difficulty={} publisher={}",
                            record.epoch,
                            record.difficulty,
                            veil_util::hex_short(&record.publisher_node_id)
                        ),
                    );
                }
            }
        }
        self.logger
            .info("node.reload", "reloading runtime configuration");
        self.refresh_runtime_tuning(&config);
        // reset gateway list preference for the new config, then
        // rebuild from the current peer set before the failover task spawns.
        // The Arc is reused so the dispatcher shares the refreshed list.
        {
            use veil_gateway::GatewayList;
            *lock!(self.gateway_list) = GatewayList::new(config.connection.prefer_internet_gateway);
        }
        self.rebuild_gateway_list_from_state();
        // Audit L-10: reset the builtin-app host before re-spawning services.
        // Its tasks live in the host (NOT `self.tasks`), so `do_stop_tasks`
        // never aborted them, and its endpoints were bound to the
        // `app_registry` that this reload replaced with a fresh empty one — so
        // each reload would otherwise park another mailbox-app task against an
        // orphaned registry and grow `host.tasks` / `endpoint_handles`
        // unbounded. Tear the old host down (signals shutdown + joins its
        // tasks) and recreate it empty; `spawn_all_services` below re-spawns its
        // services against the fresh `app_registry`.
        if let Some(old_host) = self
            .builtin_app_host
            .replace(crate::builtin::BuiltinAppHost::new())
        {
            old_host.shutdown().await;
        }
        // single lifecycle list shared with cold start — see
        // `NodeRuntime::spawn_service`.
        self.spawn_all_services(&config).await?;
        // onion-stream Phase 1d: re-publish the LIVE (post-reload) services for
        // the embedded FFI — a deferred-init node reloads from an empty stub to
        // the real config, and this overwrites the stub's empty-DHT services.
        //
        // RE-publish, not publish: the same reload can PROMOTE the identity, so
        // the view goes in under a different node id than the one this runtime
        // is already published under. A plain publish left the stub id in the
        // registry for the life of the process, holding Arc clones of live node
        // state and answering an FFI handle that still carried it — the defect
        // the stop path's withdraw exists for, arriving by another door
        // (report16 V16-L3).
        crate::runtime::services::republish_embedded_services(published_node_id, self.access());
        Ok(())
    }

    /// construct a fresh `FrameDispatcher` wired to the reloaded
    /// config and the current (possibly rebuilt) service Arcs.
    ///
    /// Extracted from `apply_reload_after_stop`. The rule of thumb for every
    /// field: state that must survive a reload is carried forward via
    /// `Arc::clone(&self.dispatcher.*)`; state derived from the config
    /// (routing limits, thresholds, etc.) is read out of `config`; per-reload
    /// singletons (route-seen set, announce seq, discovery forwarder, PoW
    /// challenge limiter) are built fresh here.
    /// Re-derive the two identity-bound receive keypairs for a CHANGED identity.
    ///
    /// Returns `(mlkem_ring, anonymity_x25519)`, each `None` only when the
    /// existing value is already correct to keep.
    ///
    /// When the new identity has an Ed25519 seed on disk, both come out of it —
    /// byte-identical to what the next cold start will derive, which is the
    /// whole point. When it does not (a Falcon node, or a persisted operator
    /// `mlkem.key` that must never be rotated out from under its published
    /// cert), the fallback is deliberately asymmetric:
    ///
    ///  * a persisted `mlkem.key` is KEPT — it is this node's real long-term
    ///    key, not a placeholder's, and replacing it would invalidate the cert
    ///    peers already resolved;
    ///  * anything else is replaced with a FRESH RANDOM key rather than kept.
    ///    Churning a key costs reachability until the next republish; keeping
    ///    one bound to the previous identity costs confidentiality, and that is
    ///    not a trade worth making silently.
    async fn rederive_identity_bound_keys(
        &self,
        config: &veil_cfg::Config,
        source: Option<&PublicationTimeSource>,
    ) -> (
        Option<Arc<veil_e2e::MlKemSeedRing>>,
        Option<Arc<x25519_dalek::StaticSecret>>,
    ) {
        rederive_identity_bound_keys(
            &self.identity_dir,
            mlkem_dk::select_start_epoch(
                &self.identity_dir.join("mlkem.key"),
                &self.identity_dir,
                config.global.mlkem_rotation_secs,
                config.ephemeral_identity,
                source,
                &self.logger,
            )
            .await,
            self.dispatcher.anonymity_x25519_sk.is_some(),
            &self.logger,
        )
    }

    pub fn build_reload_dispatcher(
        &self,
        config: &veil_cfg::Config,
        role: veil_cfg::NodeRole,
        reload_node_id: [u8; 32],
        // Audit M2: the freshly-created PEX event sender (Some iff PEX is
        // enabled). The dispatcher must point at the new channel so the
        // respawned initiator (which holds the new receiver) actually receives
        // inbound PEX events after a reload.
        pex_event_tx: Option<tokio::sync::mpsc::Sender<veil_pex::PexEvent>>,
        // `Some` only when the identity CHANGED and the key was re-derived for
        // it; `None` means "keep what the previous dispatcher held", which is
        // the ordinary-reload case that must not rotate a published key.
        promoted_anonymity_sk: Option<Arc<x25519_dalek::StaticSecret>>,
    ) -> FrameDispatcher {
        let reload_signing_key = load_signing_key(config);
        let reload_listen_transports =
            Arc::new(std::sync::RwLock::new(build_advertised_transports(config)));
        // reuse the same gateway_list Arc across reload so in-flight
        // consumers see the updated entries immediately.
        let reload_gateway_list = Arc::clone(&self.gateway_list);
        FrameDispatcher {
            role,
            gateway: Arc::clone(&self.gateway),
            discovery: Arc::clone(&self.discovery),
            dht: Arc::clone(&self.dht),
            app_registry: Arc::clone(&self.app_registry),
            stream_table: Arc::new(veil_app::AppStreamTable::new()),
            mesh_forwarder: Arc::clone(&self.mesh_forwarder),
            chunk_reassembler: Arc::clone(&self.dispatcher.chunk_reassembler),
            discovery_forwarder: Arc::new(Mutex::new(
                veil_routing::discovery_forwarder::DiscoveryForwarder::with_default_difficulty(
                    reload_node_id,
                    role,
                ),
            )),
            control_plane: Arc::clone(&self.control_plane),
            route_cache: Arc::clone(&self.routing.route_cache),
            metrics: self.metrics.clone(),
            logger: Arc::clone(&self.logger),
            crypto: Arc::new(veil_dispatcher::CryptoContext {
                local_signing_key: reload_signing_key,
                mlkem_keys: Arc::clone(&self.identity.mlkem_keys),
                peer_mlkem_keys: Arc::clone(&self.identity.peer_mlkem_keys),
                peer_pubkeys: Arc::clone(&self.identity.peer_pubkeys),
                peer_roles: Arc::clone(&self.identity.peer_roles),
                peer_cap_flags: Arc::clone(&self.dispatcher.crypto.peer_cap_flags),
                per_session_mlkem_dk: Arc::clone(&self.identity.per_session_mlkem_dk),
                // The same conversations: a config reload rebuilds the
                // dispatcher, and dropping the store here would lose every
                // live session's keys without a single error anywhere.
                ratchet: self.dispatcher.crypto.ratchet.clone(),
                publication_time: self.identity.publication_time.clone(),
            }),
            abuse: Arc::new(veil_dispatcher::AbuseContext {
                // A reload must not hand out a free hour. The bucket's LEVEL is
                // live state — rebuilding it refills it — so the existing
                // budget is carried over whenever the resolved number is
                // unchanged, and replaced only when the operator actually
                // moved the dial.
                service_budget: {
                    let wanted = veil_dispatcher::service_budget::ServiceBudget::for_role(
                        role,
                        config.dht.service_budget_bytes_per_hour,
                    );
                    let held = &self.dispatcher.abuse.service_budget;
                    if held.bytes_per_hour() == wanted.bytes_per_hour() {
                        Arc::clone(held)
                    } else {
                        Arc::new(wanted)
                    }
                },
                rate_limiter: Arc::clone(&self.rate_limiter),
                ban_list: Arc::clone(&self.ban_list),
                violation_tracker: Arc::clone(&self.violation_tracker),
                dht_quota: Arc::clone(&self.dispatcher.abuse.dht_quota),
                // per-identity DHT write quota.
                identity_write_quota: Arc::clone(&self.dispatcher.abuse.identity_write_quota),
                pow_challenge_limiter: Arc::new(Mutex::new(veil_abuse::PerPeerLimiter::new(
                    config.pow.challenge_rate,
                    config.pow.challenge_burst,
                    std::time::Duration::from_secs(config.pow.challenge_window_secs),
                ))),
                // Reused across reloads: a fresh bucket on every reload would
                // hand an attacker a full burst per reload.
                unsigned_route_request_budget: Arc::clone(
                    &self.dispatcher.abuse.unsigned_route_request_budget,
                ),
                // Carried over for the same reason: rebuilding the bucket
                // refills it, and a reload must not hand a flooder a fresh
                // pot of fan-out.
                route_request_forward_budget: Arc::clone(
                    &self.dispatcher.abuse.route_request_forward_budget,
                ),
                private_miss_withdraw_budget: Arc::clone(
                    &self.dispatcher.abuse.private_miss_withdraw_budget,
                ),
                // Reused across reloads for the same reason the others are: a
                // reload must not hand a flooder a fresh pot.
                unproven_ratchet_open_budget: Arc::clone(
                    &self.dispatcher.abuse.unproven_ratchet_open_budget,
                ),
                // reuse across reloads for the same reason.
                dht_contact_quota: Arc::clone(&self.dispatcher.abuse.dht_contact_quota),
                // reuse across reloads to preserve in-flight rate state.
                announce_attachment_limiter: Arc::clone(
                    &self.dispatcher.abuse.announce_attachment_limiter,
                ),
                //round 7 / : reuse so the per-peer NAT
                // probe forward quota persists across reloads.
                nat_probe_forward_quota: Arc::clone(&self.dispatcher.abuse.nat_probe_forward_quota),
                // Reuse the recursive-query limiter across reloads so
                // a flood-throttled peer cannot regain its budget by
                // forcing a config reload.
                recursive_query_limiter: Arc::clone(&self.dispatcher.abuse.recursive_query_limiter),
                // 443: recreate bandwidth gates from updated config.
                inbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(
                    veil_cfg::NodeCapacityConfig::bandwidth_kbps_to_gate(
                        config.capacity.max_inbound_bandwidth_kbps,
                    ),
                ))),
                outbound_bandwidth: Arc::new(Mutex::new(veil_abuse::BandwidthGate::new(
                    veil_cfg::NodeCapacityConfig::bandwidth_kbps_to_gate(
                        config.capacity.max_outbound_bandwidth_kbps,
                    ),
                ))),
            }),
            local_node_id: reload_node_id,
            local_recipient: Some(Arc::new({
                let identity = self.identity.sovereign_identity.clone();
                move || {
                    identity.get().map(|sov| {
                        veil_proto::recipient::Recipient::specific(
                            *sov.node_id(),
                            sov.active_instance_id(),
                        )
                    })
                }
            })),
            session_tx_registry: Some(Arc::clone(&self.session_tx_registry)),
            // Preserve the existing rendezvous weak ref across reload so
            // in-flight handle_request tasks keep upgrading to the same
            // strong controller.
            rendezvous_weak: Arc::clone(&self.dispatcher.rendezvous_weak),
            session_registry: Some(Arc::clone(&self.session_registry)),
            // The same shared slot: a reload rebuilds the dispatcher, and a
            // fresh empty slot here would silently detach the №35 feedback
            // (peer says "unopenable" → nothing invalidates the cert cache).
            peer_cert_invalidate: Arc::clone(&self.dispatcher.peer_cert_invalidate),
            peer_cert_warm: Arc::clone(&self.dispatcher.peer_cert_warm),
            peer_cert_revalidate: Arc::clone(&self.dispatcher.peer_cert_revalidate),
            // Carried over so a reload cannot reopen the per-peer reply window.
            unopenable_replied: Arc::clone(&self.dispatcher.unopenable_replied),
            decrypt_failure_log: Arc::clone(&self.dispatcher.decrypt_failure_log),
            sender_identity_lookup: Arc::clone(&self.dispatcher.sender_identity_lookup),
            // A fresh empty slot would silently stop the relayed reply.
            unopenable_signer: Arc::clone(&self.dispatcher.unopenable_signer),
            route_seen_set: Arc::new(Mutex::new(veil_dispatcher::RouteSeenSet::new(
                std::time::Duration::from_secs(config.routing.route_seen_window_secs),
                config.routing.route_seen_capacity,
            ))),
            // A neighbour can retain our last announce across reload.
            announce_seq: Arc::clone(&self.dispatcher.announce_seq),
            listen_transports: reload_listen_transports,
            // Fresh on reload: a config reload can follow a network change,
            // and stale srflx observations would advertise a dead address —
            // the periodic probe re-learns within one interval.
            own_external_addrs: Arc::new(std::sync::RwLock::new(vec![])),
            relay_node_ids: build_relay_node_ids(config),
            target_labels: build_target_labels(&config.routing),
            route_updated: Arc::new(tokio::sync::Notify::new()),
            pow_difficulty: config.abuse.pow_min_difficulty as u8,
            discovery_paths: Arc::clone(&self.dispatcher.discovery_paths),
            pow_pending: Arc::new(Mutex::new(veil_dispatcher::PowPendingTable::new())),
            discovery_mode: config.routing.discovery_mode,
            dht_service: config.dht.participate,
            pending_diag: Arc::clone(&self.pending_diag),
            capture_tx: Arc::clone(&self.dispatcher.capture_tx),
            capture_active: Arc::clone(&self.dispatcher.capture_active),
            capture_rate_limit: Arc::clone(&self.dispatcher.capture_rate_limit),
            route_miss_tx: Arc::clone(&self.dispatcher.route_miss_tx),
            private_forward_recovery: Default::default(),
            auth_deliver_tx: Arc::clone(&self.dispatcher.auth_deliver_tx),
            neighbor_scorer: Arc::clone(&self.routing.neighbor_scorer),
            local_vivaldi: self.dispatcher.local_vivaldi.clone(),
            peer_vivaldi: Arc::clone(&self.dispatcher.peer_vivaldi),
            // reuse the existing dedup set across reloads so in-flight
            // replays that straddle a config reload are still caught.
            forward_seen_set: Arc::clone(&self.dispatcher.forward_seen_set),
            forward_seen_content: Arc::clone(&self.dispatcher.forward_seen_content),
            lossy_forward_retries: Arc::clone(&self.dispatcher.lossy_forward_retries),
            terminal_ack_replay: Arc::clone(&self.dispatcher.terminal_ack_replay),
            relay_delivery_acks: self.dispatcher.relay_delivery_acks.clone(),
            recursive_query_seen: Arc::clone(&self.dispatcher.recursive_query_seen),
            pending_recursive: Arc::clone(&self.dispatcher.pending_recursive),
            recursive_reverse_path: Arc::clone(&self.dispatcher.recursive_reverse_path),
            alias_registry: Arc::clone(&self.dispatcher.alias_registry),
            peer_observed_addrs: Arc::clone(&self.dispatcher.peer_observed_addrs),
            local_udp_reflector_port: Arc::clone(&self.dispatcher.local_udp_reflector_port),
            peer_udp_reflectors: Arc::clone(&self.dispatcher.peer_udp_reflectors),
            relay_tunnels: Arc::clone(&self.dispatcher.relay_tunnels),
            nat_probe_waiters: Arc::clone(&self.dispatcher.nat_probe_waiters),
            nat_punch_offer_tx: Arc::clone(&self.dispatcher.nat_punch_offer_tx),
            // reuse the same Arc across reloads so the
            // dispatcher swap-in keeps reading the latest computed
            // params (the reload tick subsequently overwrites the
            // contents under the writer lock).
            adaptive_params: Arc::clone(&self.dispatcher.adaptive_params),
            max_gossip_hops: config.routing.max_gossip_hops,
            congestion_monitor: Some(Arc::clone(&self.congestion_monitor)),
            reputation: self.dispatcher.reputation.clone(),
            gateway_list: Some(Arc::clone(&reload_gateway_list)),
            prefer_internet_gateway: config.connection.prefer_internet_gateway,
            exit_diversification: config.connection.exit_diversification,
            exit_diversification_top_k: config.connection.exit_diversification_top_k,
            ecmp_score_band: config.routing.ecmp_score_band,
            redundant_send: config.routing.redundant_send,
            epidemic_seen: Arc::clone(&self.dispatcher.epidemic_seen),
            epidemic_fanout: config.routing.epidemic_fanout,
            epidemic_max_payload: config.routing.epidemic_max_payload,
            battery_threshold_low: config.routing.battery_threshold_low,
            battery_threshold_medium: config.routing.battery_threshold_medium,
            battery_penalty_low: config.routing.battery_penalty_low,
            battery_penalty_medium: config.routing.battery_penalty_medium,
            // Reload path: preserve the last advertisement timestamp so
            // the rate limiter is not accidentally reset on `reload`.
            last_sleep_advertisement_ts: Arc::clone(&self.dispatcher.last_sleep_advertisement_ts),
            multi_path_enabled: config.routing.multi_path_enabled,
            max_parallel_paths: config.routing.max_parallel_paths,
            multi_path_min_priority: config.routing.multi_path_min_priority,
            relay_reputation_min_attempts: config.routing.relay_reputation_min_attempts,
            relay_reputation_threshold: config.routing.relay_reputation_threshold,
            relay_reputation_penalty: config.routing.relay_reputation_penalty,
            jitter_penalty_weight: config.routing.jitter_penalty_weight,
            jitter_threshold_ms: config.routing.jitter_threshold_ms,
            narrow_bandwidth_bulk_penalty: config.routing.narrow_bandwidth_bulk_penalty,
            trace_buffer: Arc::clone(&self.dispatcher.trace_buffer),
            pending_ack: Arc::clone(&self.dispatcher.pending_ack),
            // reuse the same loss tracker across config reloads so
            // in-flight per-peer counters (and warm windows) are preserved.
            loss_tracker: Arc::clone(&self.dispatcher.loss_tracker),
            route_origin_seq: Arc::clone(&self.dispatcher.route_origin_seq),
            // Shared, not fresh: a rebuilt dispatcher that forgot what it had
            // already relayed would forward the whole plane again.
            route_forward_last: Arc::clone(&self.dispatcher.route_forward_last),
            owned_push_last: Arc::clone(&self.dispatcher.owned_push_last),
            pow_solver_semaphore: Arc::clone(&self.dispatcher.pow_solver_semaphore),
            pow_active_difficulty: Arc::clone(&self.dispatcher.pow_active_difficulty),
            pow_challenge_seen: Arc::clone(&self.dispatcher.pow_challenge_seen),
            pending_stream_receipts: Arc::clone(&self.dispatcher.pending_stream_receipts),
            veil_stream_rx: Arc::clone(&self.dispatcher.veil_stream_rx),
            // Audit M2: rebuild a FRESH dispatcher pointing at the new event
            // channel (do NOT Arc-clone the old one — its sender feeds a
            // channel whose receiver was consumed by the now-aborted initiator).
            pex_dispatcher: pex_event_tx.and_then(|tx| {
                super::pex_runtime::build_pex_dispatcher(
                    config,
                    reload_node_id,
                    self.logger.clone(),
                    tx,
                )
            }),
            pex_state: self.dispatcher.pex_state.as_ref().map(Arc::clone),
            // An ordinary reload preserves the same anonymity SK so
            // already-published directory entries (which advertise this
            // pubkey) keep working through it. An operator who wants a fresh
            // SK should do a full restart, not a reload.
            //
            // A reload that CHANGES the identity is not ordinary: keeping the
            // key would advertise a pubkey whose secret belongs to the previous
            // identity. `promoted_anonymity_sk` carries the re-derived one.
            anonymity_x25519_sk: promoted_anonymity_sk
                .or_else(|| self.dispatcher.anonymity_x25519_sk.clone()),
            anonymity_relay_capable: self.dispatcher.anonymity_relay_capable,
            // reload preserves the Introduce
            // replay cache so reload doesn't open a window in which
            // captured ciphertexts could be re-submitted between the
            // dispatcher swap and the next legitimate Introduce.
            introduce_replay_cache: Arc::clone(&self.dispatcher.introduce_replay_cache),
            // Δ2-g1: preserve the relay-side introduce dedup across reload (parity
            // with the introduce replay cache), so reload doesn't briefly reopen
            // the replay window.
            circuit_introduce_seen: Arc::clone(&self.dispatcher.circuit_introduce_seen),
            // reload preserves the rendezvous
            // registry so currently-registered cookies survive without
            // forcing a re-registration round-trip from every receiver.
            rendezvous_registry: self.dispatcher.rendezvous_registry.clone(),
            // Preserve the mailbox cookie registry across reload so receivers
            // don't have to re-register their fetch cookies.
            mailbox_cookie_registry: self.dispatcher.mailbox_cookie_registry.clone(),
            // reload preserves live circuit state so in-flight circuits survive
            // a config reload without a rebuild round-trip.
            circuit_table: self.dispatcher.circuit_table.clone(),
            circuit_rendezvous: self.dispatcher.circuit_rendezvous.clone(),
            circuit_origin: self.dispatcher.circuit_origin.clone(),
            // onion-stream Phase 1c: share the live stream return-cell sinks across
            // the reload so in-flight streams survive a config reload.
            stream_recv: self.dispatcher.stream_recv.clone(),
        }
    }

    /// refresh scalar runtime knobs from a reloaded config.
    ///
    /// Extracted from `apply_reload_after_stop` — pure field assignment with no
    /// task-spawning or I/O. Groups keepalive/idle/session/gateway/NAT/battery
    /// tunables that are picked up from the new config without any restart.
    pub fn refresh_runtime_tuning(&mut self, config: &veil_cfg::Config) {
        // H10 stage-B (4/N): rebuild the SessionDefaults
        // bundle on reload. Same shape as the constructor: 16 args in
        // declaration order. Returning a fresh `Arc<SessionDefaults>` rather than mutating via interior mutability matches the
        // existing reload pattern (`self.mobile = Arc::new(...)` below).
        self.defaults = super::session_defaults::SessionDefaults::new(
            std::time::Duration::from_secs(config.session.keepalive_interval_secs),
            std::time::Duration::from_secs(config.session.idle_timeout_secs),
            config.session.max_pending_responses,
            std::time::Duration::from_millis(config.session.pending_response_ttl_ms),
            config.session.max_frame_body_bytes,
            config.session.rekey_bytes_threshold,
            config.session.rekey_time_threshold_secs,
            config.session.qos_weights.map(|w| w as u32),
            config.session.max_concurrent,
            config.session.referral_headroom,
            config.session.max_per_ip,
            // previously frozen — operator could edit the limit
            // in config but `reload` would silently ignore it (admission
            // control kept using the original value).
            config.session.max_per_subnet,
            std::time::Duration::from_secs(config.gateway.keepalive_interval_secs),
            std::time::Duration::from_millis(config.connection.reconnect_backoff_min_ms),
            std::time::Duration::from_millis(config.connection.reconnect_backoff_max_ms),
            config.connection.reconnect_quiet_after_failures,
        );
        // rebuild mobile state on reload. Preserve
        // the existing `mobile_background_mode` AtomicBool (its current
        // foreground/background state must survive a config reload —
        // resetting to false would break mobile clients mid-suspension).
        // Battery snapshots refresh from the new config.
        self.mobile = std::sync::Arc::new(super::mobile_state::MobileState::new(
            std::sync::Arc::clone(&self.mobile.mobile_background_mode),
            self.mobile.discovery_economy.clone(),
            config.session.battery_keepalive_scale_low,
            config.session.battery_keepalive_scale_medium,
            config.session.battery_threshold_low,
            config.session.battery_threshold_medium,
        ));
        // persist master switch used by readers across the
        // runtime (previously only refreshed inside restart_persist_tasks).
        self.persist_enabled = config.persist_enabled;
    }
}

/// Free-function core of [`NodeRuntime::rederive_identity_bound_keys`].
///
/// Takes what it needs rather than `&self` so the promotion invariant — a
/// changed identity never keeps the previous one's receive keys — is reachable
/// from a test without standing up a whole runtime.
pub(crate) fn rederive_identity_bound_keys(
    veil_dir: &std::path::Path,
    selected_epoch: Option<SelectedEpoch>,
    wants_anonymity_key: bool,
    logger: &Arc<veil_observability::NodeLogger>,
) -> (
    Option<Arc<veil_e2e::MlKemSeedRing>>,
    Option<Arc<x25519_dalek::StaticSecret>>,
) {
    let mlkem_key_path = veil_dir.join("mlkem.key");
    let epoch = selected_epoch.map_or(0, |selected| selected.epoch);

    // ── ML-KEM ─────────────────────────────────────────────────────────
    let mlkem = if mlkem_key_path.exists() {
        logger.info(
            "node.mlkem_dk.promotion_kept_persisted",
            "identity changed but a persisted mlkem.key is this node's real \
             long-term key — keeping it rather than rotating out from under \
             its published cert",
        );
        None
    } else {
        match crate::identity_local::mlkem_dk::derive_for_epoch(&mlkem_key_path, veil_dir, epoch) {
            Some((ek, dk)) => {
                logger.info(
                    "node.mlkem_dk.promotion_rederived",
                    format!("mailbox keypair re-derived for the applied identity at epoch {epoch}"),
                );
                Some(Arc::new(mlkem_dk::build_derived_ring(
                    &mlkem_key_path,
                    veil_dir,
                    selected_epoch,
                    dk,
                    ek,
                )))
            }
            None => {
                // No Ed25519 seed for the new identity. A random key at
                // least is not the previous identity's.
                let (ek, dk) = veil_e2e::generate_keypair();
                logger.warn(
                    "node.mlkem_dk.promotion_random",
                    "identity changed but the new one has no Ed25519 seed to derive \
                     from — minted a random mailbox keypair. It will NOT survive a \
                     restart; expect store-and-forward mail sealed to it to fail \
                     after one.",
                );
                Some(Arc::new(veil_e2e::MlKemSeedRing::new(epoch, dk, ek)))
            }
        }
    };

    // ── anonymity X25519 ───────────────────────────────────────────────
    // Only relay/rendezvous-capable nodes hold one; leave `None` alone.
    let anonymity = wants_anonymity_key.then(|| {
        match veil_identity::sovereign_flow::load_identity_sk(veil_dir) {
            Ok(seed) => {
                logger.info(
                    "node.anonymity_x25519.promotion_rederived",
                    "anonymity keypair re-derived for the applied identity",
                );
                Arc::new(crate::identity_local::anonymity_x25519::derive_from_identity_seed(&seed))
            }
            Err(_) => {
                logger.warn(
                    "node.anonymity_x25519.promotion_random",
                    "identity changed but the new one has no Ed25519 seed to derive \
                     from — minted a random anonymity keypair rather than keeping the \
                     previous identity's",
                );
                Arc::new(x25519_dalek::StaticSecret::random())
            }
        }
    });

    (mlkem, anonymity)
}

#[cfg(test)]
mod promotion_tests {
    use super::*;

    fn logger() -> Arc<veil_observability::NodeLogger> {
        Arc::new(veil_observability::NodeLogger::new_noop())
    }

    fn save_identity(dir: &std::path::Path, byte: u8) {
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([byte; 32]);
        veil_identity::sovereign_flow::save_identity_sk(dir, &seed).unwrap();
    }

    /// Promotion re-derives both receive keys from the APPLIED identity, and the
    /// result is byte-identical to what the next cold start will derive.
    ///
    /// The second half is the part that is easy to lose: a key that is merely
    /// "not the placeholder's" still black-holes store-and-forward mail if it
    /// does not match what a restart reproduces.
    #[test]
    fn promotion_derives_the_keys_a_restart_would_reproduce() {
        let tmp = tempfile::tempdir().unwrap();
        save_identity(tmp.path(), 0x51);

        let (ring, anon) = rederive_identity_bound_keys(
            tmp.path(),
            Some(SelectedEpoch::from_unix(0, 0)),
            true,
            &logger(),
        );
        let ring = ring.expect("a derivable identity must yield a mailbox keypair");
        let anon = anon.expect("a relay-capable node must yield an anonymity key");

        let (want_ek, want_dk) = crate::identity_local::mlkem_dk::derive_for_epoch(
            &tmp.path().join("mlkem.key"),
            tmp.path(),
            0,
        )
        .expect("cold start derives the same way");
        assert_eq!(ring.current_ek(), want_ek);
        assert_eq!(*ring.current_seed(), want_dk);

        let seed = veil_identity::sovereign_flow::load_identity_sk(tmp.path()).unwrap();
        let want_anon = crate::identity_local::anonymity_x25519::derive_from_identity_seed(&seed);
        assert_eq!(anon.to_bytes(), want_anon.to_bytes());
    }

    /// The promoted ring carries NO retired seeds.
    ///
    /// Retired seeds exist so mail sealed to a key we published still opens.
    /// Nothing was ever legitimately sealed to the placeholder's key, and it is
    /// derivable from a compiled-in constant — carrying it forward as a decrypt
    /// candidate would let anyone who knows that constant have their ciphertext
    /// accepted under the real identity.
    #[test]
    fn the_promoted_ring_cannot_decrypt_anything_from_before() {
        let tmp = tempfile::tempdir().unwrap();
        save_identity(tmp.path(), 0x52);

        let (ring, _) = rederive_identity_bound_keys(
            tmp.path(),
            Some(SelectedEpoch::from_unix(0, 0)),
            false,
            &logger(),
        );
        let ring = ring.unwrap();
        assert_eq!(
            ring.decrypt_seeds().len(),
            1,
            "only the applied identity's own seed may open anything"
        );
        assert_eq!(ring.retired_len(), 0);
    }

    /// An identity with no Ed25519 seed gets a RANDOM key, not the previous
    /// identity's. `None` here would mean "keep what you had", which is the bug.
    #[test]
    fn an_underivable_identity_still_replaces_the_old_keys() {
        let tmp = tempfile::tempdir().unwrap();
        // No identity seed on disk at all.
        let (ring, anon) = rederive_identity_bound_keys(
            tmp.path(),
            Some(SelectedEpoch::from_unix(0, 0)),
            true,
            &logger(),
        );
        assert!(
            ring.is_some(),
            "must mint a fresh key rather than keep the previous identity's"
        );
        assert!(anon.is_some());
        // Two calls must differ — proving it is random, not some fixed fallback.
        let (ring2, _) = rederive_identity_bound_keys(
            tmp.path(),
            Some(SelectedEpoch::from_unix(0, 0)),
            true,
            &logger(),
        );
        assert_ne!(ring.unwrap().current_ek(), ring2.unwrap().current_ek());
    }

    /// A persisted operator `mlkem.key` is this node's REAL long-term key, not a
    /// placeholder's — it must survive, or its already-published cert breaks.
    #[test]
    fn a_persisted_operator_key_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        save_identity(tmp.path(), 0x53);
        veil_e2e::load_or_generate_mlkem_key_encrypted(&tmp.path().join("mlkem.key"), None)
            .unwrap();

        let (ring, _) = rederive_identity_bound_keys(
            tmp.path(),
            Some(SelectedEpoch::from_unix(0, 0)),
            false,
            &logger(),
        );
        assert!(ring.is_none(), "a persisted key must not be replaced");
    }
}
