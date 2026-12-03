//! `impl DispatcherSink for FrameDispatcher` block.
//!
//! Phase 2 session 2 (veilcore extraction): trait moved to
//! [`veil_session::dispatcher_sink::DispatcherSink`] sibling crate;
//! impl stays here next to [`FrameDispatcher`]'s definition (Rust
//! orphan rule: impl block must live in the crate where one of the
//! involved types is local).

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, RwLock, Weak};

use tokio::sync::Semaphore;
use veil_observability::NodeLogger;
use veil_proto::header::FrameHeader;
use veil_session::dispatcher_sink::{DispatchResult, DispatcherSink};
use veil_session::rendezvous::RendezvousController;
use veil_session::tx_registry::SessionTxRegistry;
use veil_types::NodeIdBytes;

use crate::FrameDispatcher;

impl DispatcherSink for FrameDispatcher {
    fn abort_app_stream(
        &self,
        peer: NodeIdBytes,
        stream: u32,
        app: [u8; 32],
        endpoint: u32,
        notify: bool,
    ) {
        if notify {
            self.app_registry
                .route_stream_close(app, endpoint, stream, peer);
        }
        self.stream_table.close(&peer, stream);
        self.veil_stream_rx
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(peer, stream));
        if let Some(receipt) = self
            .pending_stream_receipts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(peer, stream))
        {
            let _ = receipt.send(veil_proto::app::receipt_status::REJECTED);
        }
    }
    fn dispatch(&self, header: &FrameHeader, body: &[u8], peer_id: NodeIdBytes) -> DispatchResult {
        FrameDispatcher::dispatch(self, header, body, peer_id)
    }

    fn dispatch_on_session(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeIdBytes,
        owner: &veil_session::tx_registry::SessionTxOwner,
    ) -> DispatchResult {
        self.dispatch_with_ingress(header, body, peer_id.into(), None, Some(owner))
    }

    fn dispatch_with_carrier(
        &self,
        header: &FrameHeader,
        body: &[u8],
        peer_id: NodeIdBytes,
        carrier: Option<veil_anonymity::circuit_carrier::Carrier>,
    ) -> DispatchResult {
        FrameDispatcher::dispatch_with_carrier(self, header, body, peer_id, carrier)
    }

    fn capture_outbound(&self, peer_id: NodeIdBytes, frame: &[u8]) {
        FrameDispatcher::capture_outbound(self, peer_id, frame)
    }

    fn allow_outbound_bandwidth(&self, bytes: usize) -> bool {
        veil_util::lock!(self.abuse.outbound_bandwidth).allow_bytes(bytes)
    }

    fn logger(&self) -> &Arc<NodeLogger> {
        &self.logger
    }

    fn observe_private_relay_pressure(&self) -> bool {
        self.app_registry.peer_revocations_enabled()
    }

    fn session_tx_registry(&self) -> Option<Arc<RwLock<SessionTxRegistry>>> {
        self.session_tx_registry.clone()
    }

    fn cover_only_during_silence(&self, peer: &NodeIdBytes) -> bool {
        (cfg!(any(target_os = "android", target_os = "ios")) && !self.serves_route_discovery())
            || self.session_tx_registry.as_ref().is_some_and(|registry| {
                registry
                    .read()
                    .unwrap_or_else(|error| error.into_inner())
                    .requests_reduced_route_gossip(peer)
            })
    }

    fn dht(&self) -> &Arc<veil_dht::KademliaService> {
        &self.dht
    }

    fn rendezvous_weak(&self) -> Arc<Mutex<Option<Weak<RendezvousController>>>> {
        Arc::clone(&self.rendezvous_weak)
    }

    fn pow_solver_semaphore(&self) -> Arc<Semaphore> {
        Arc::clone(&self.pow_solver_semaphore)
    }

    fn pow_active_difficulty(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.pow_active_difficulty)
    }

    fn route_cache(&self) -> Arc<RwLock<veil_routing::RouteCache>> {
        Arc::clone(&self.route_cache)
    }

    fn register_session_aliases(
        &self,
        local_alias: [u8; 8],
        local_node_id: NodeIdBytes,
        remote_alias: [u8; 8],
        remote_node_id: NodeIdBytes,
    ) {
        FrameDispatcher::register_session_aliases(
            self,
            local_alias,
            local_node_id,
            remote_alias,
            remote_node_id,
        )
    }

    fn unregister_session_aliases(&self, local_alias: [u8; 8], remote_alias: [u8; 8]) {
        FrameDispatcher::unregister_session_aliases(self, local_alias, remote_alias)
    }
}
