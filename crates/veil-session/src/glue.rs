//! Adapter that exposes [`SessionTxRegistry`] as the cross-crate
//! [`veil_types::FrameBroadcaster`] trait.
//!
//! Phase 3 prep (veilcore extraction): moved here from
//! `veilcore/src/node/session_glue.rs` so dispatcher can dep on
//! veil-session directly without a glue-layer detour through veilcore.
//! Consumed by `veil_routing::miss_handler` + future Tier-3 crates
//! (veil-pex, veil-proxy, veil-ipc) that accept any
//! `Arc<dyn FrameBroadcaster>` instead of importing `SessionTxRegistry`.

use std::sync::{Arc, RwLock};

use veil_util::rlock;

use crate::tx_registry::SessionTxRegistry;

/// Wraps `Arc<RwLock<SessionTxRegistry>>` so the trait method can stay
/// `&self` while the underlying registry mutates the senders map under
/// `&mut self`.
pub struct SessionTxBroadcaster {
    inner: Arc<RwLock<SessionTxRegistry>>,
    /// The session registry, when this adapter was given one — the only place
    /// that knows which DEVICES an identity currently has sessions on.
    ///
    /// Optional because most of the seven construction sites are wrappers that
    /// never resolve an identity (proxy frame routing, test doubles), and a
    /// required parameter would have made every one of them carry a registry
    /// they do not use. Absent means `devices_of` answers empty, which is the
    /// documented "I cannot answer this" — the pre-existing behaviour.
    sessions: Option<Arc<std::sync::Mutex<crate::SessionRegistry>>>,
}

impl SessionTxBroadcaster {
    pub fn new(inner: Arc<RwLock<SessionTxRegistry>>) -> Self {
        Self {
            inner,
            sessions: None,
        }
    }

    /// Give this adapter the session registry, so an identity address can be
    /// resolved to the devices currently holding sessions for it.
    pub fn with_sessions(
        mut self,
        sessions: Arc<std::sync::Mutex<crate::SessionRegistry>>,
    ) -> Self {
        self.sessions = Some(sessions);
        self
    }
}

impl veil_types::FrameBroadcaster for SessionTxBroadcaster {
    fn unpressured_relay_alternative(
        &self,
        ordered_hops: &[[u8; 32]],
        destination: &[u8; 32],
    ) -> Option<usize> {
        rlock!(self.inner).unpressured_relay_alternative(ordered_hops, true, Some(destination))
    }

    fn ordinary_relay_order(
        &self,
        hops: &[[u8; 32]],
        destination: &[u8; 32],
        wire_bytes: usize,
    ) -> veil_types::RelayOrder {
        rlock!(self.inner).relay_order(hops, true, Some(destination), wire_bytes)
    }

    fn latest_tx_registration(&self) -> Option<u64> {
        Some(rlock!(self.inner).latest_registration())
    }

    fn local_datagram_channel_state(
        &self,
        peer_id: &[u8; 32],
        local_lane: u8,
    ) -> veil_types::LocalDatagramChannelState {
        rlock!(self.inner).local_datagram_channel_state(peer_id, local_lane)
    }

    fn supports_local_datagram_preparation(&self) -> bool {
        true
    }

    fn prepare_local_datagram_channel(
        &self,
        peer_id: &[u8; 32],
        local_lane: u8,
        refresh: bool,
    ) -> veil_types::LocalDatagramChannelState {
        if refresh {
            rlock!(self.inner).refresh_local_datagram_channel(peer_id, local_lane)
        } else {
            rlock!(self.inner).request_local_datagram_channel(peer_id, local_lane)
        }
    }

    fn supports_local_lossy_work(&self) -> bool {
        true
    }

    fn send_local_lossy_work(
        &self,
        peer_id: &[u8; 32],
        priority: u8,
        bytes: Vec<u8>,
        cell: veil_types::local_lossy_work::LocalLossyCell,
    ) -> bool {
        let sender = rlock!(self.inner).get_sender(peer_id).cloned();
        sender.is_some_and(|sender| {
            sender.try_send_local_work(
                (priority, veil_bufpool::pooled_shared_from_vec(bytes)),
                cell,
            )
        })
    }

    fn supports_local_source_feedback(&self) -> bool {
        true
    }

    fn note_local_source_feedback(&self, pressured: bool, now: std::time::Instant) -> bool {
        rlock!(self.inner).note_local_source_feedback(pressured, now);
        true
    }

    fn supports_local_source_recovery_probe(&self) -> bool {
        true
    }

    fn note_local_source_recovery_probe(
        &self,
        sampled_at: std::time::Instant,
        received_at: std::time::Instant,
    ) -> bool {
        rlock!(self.inner).note_local_source_recovery_probe(sampled_at, received_at);
        true
    }

    fn supports_local_source_growth_hold(&self) -> bool {
        true
    }

    fn note_local_source_growth_hold(
        &self,
        sampled_at: std::time::Instant,
        until: std::time::Instant,
        received_at: std::time::Instant,
    ) -> bool {
        rlock!(self.inner).note_local_source_growth_hold(sampled_at, until, received_at);
        true
    }

    fn local_source_segment_data_bytes(&self) -> Option<usize> {
        rlock!(self.inner).local_source_segment_data_bytes()
    }

    fn has_datagram_transport(&self, peer_id: &[u8; 32]) -> bool {
        rlock!(self.inner).has_datagram_transport(peer_id)
    }

    fn has_neutral_forward_datagram_transport(&self, peer_id: &[u8; 32]) -> bool {
        rlock!(self.inner).has_neutral_forward_datagram_transport(peer_id)
    }

    fn send_to(&self, peer_id: &[u8; 32], priority: u8, bytes: Vec<u8>) -> bool {
        rlock!(self.inner).send_to(peer_id, priority, bytes)
    }

    fn send_to_before(
        &self,
        peer_id: &[u8; 32],
        priority: u8,
        bytes: Vec<u8>,
        expires_at: std::time::Instant,
    ) -> bool {
        rlock!(self.inner)
            .get_sender(peer_id)
            .is_some_and(|sender| {
                sender.try_send_before(
                    (priority, veil_bufpool::pooled_shared_from_vec(bytes)),
                    expires_at,
                )
            })
    }

    fn send_local_source_to<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        local_lane: u8,
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        // This path bypasses try_send. Count the submission once, before
        // credit waits, so expiry remains visible in metadata diagnostics.
        crate::frame_diag::note_metadata(peer_id, &bytes, "source_wait");
        let admitted =
            crate::frame_diag::prepare_metadata(None, peer_id, &bytes, "source_admitted");
        let sender = rlock!(self.inner).get_sender(peer_id).cloned();
        Box::pin(async move {
            let Some(sender) = sender else {
                return false;
            };
            if sender
                .send((local_lane, veil_bufpool::pooled_shared_from_vec(bytes)))
                .await
                .is_err()
            {
                return false;
            }
            if let Some(record) = admitted {
                record.emit();
            }
            true
        })
    }

    fn send_reliable_to<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        // Never hold the registry lock while a source waits for capacity.
        let sender = rlock!(self.inner).get_sender(peer_id).cloned();
        Box::pin(async move {
            match sender {
                Some(sender) => {
                    sender
                        .send_reliable(veil_bufpool::pooled_shared_from_vec(bytes))
                        .await
                }
                None => false,
            }
        })
    }

    fn send_reliable_to_before<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        bytes: Vec<u8>,
        expires_at: std::time::Instant,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        let sender = rlock!(self.inner).get_sender(peer_id).cloned();
        Box::pin(async move {
            let Some(sender) = sender else {
                return false;
            };
            sender
                .send_reliable_until(veil_bufpool::pooled_shared_from_vec(bytes), expires_at)
                .await
        })
    }

    fn send_direct_app_chunk_to<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        let sender = rlock!(self.inner)
            .get_direct_app_chunk_sender(peer_id)
            .cloned();
        Box::pin(async move {
            match sender {
                Some(sender) => {
                    sender
                        .send_reliable(veil_bufpool::pooled_shared_from_vec(bytes))
                        .await
                }
                None => false,
            }
        })
    }

    fn devices_of(&self, identity: &[u8; 32]) -> Vec<[u8; 32]> {
        let Some(sessions) = self.sessions.as_ref() else {
            return Vec::new();
        };
        let guard = match sessions.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .peer_ids_for_identity(&veil_cfg::NodeId::from(*identity))
            .into_iter()
            .map(|(_instance_id, peer_id)| peer_id)
            .collect()
    }

    fn send_to_all_with_priority(&self, priority: u8, bytes: Arc<[u8]>) {
        // SessionTxRegistry consumes PooledShared, but the
        // veil-types trait passes Arc<[u8]> (changing it cascades to
        // every consumer — pex, gossip, identity, etc.). Convert via Vec copy
        // here. Hot-path callers that want zero-copy use the impl directly
        // through SessionTxRegistry without going through this trait.
        let v = bytes.to_vec();
        rlock!(self.inner)
            .send_to_all_with_priority(priority, veil_bufpool::pooled_shared_from_vec(v));
    }

    fn active_node_ids(&self) -> Vec<[u8; 32]> {
        rlock!(self.inner).active_node_ids().into_iter().collect()
    }

    fn has_active_session(&self, peer: &[u8; 32]) -> bool {
        rlock!(self.inner).has_session(peer)
    }
}

/// Adapter exposing [`SessionRegistry`](crate::manager::SessionRegistry) as
/// [`veil_types::SessionInstanceLookup`] — the same shape as
/// [`SessionTxBroadcaster`], for the same reason: veil-ipc's send path needs
/// one answer ("which DEVICE is at the far end of the session to this
/// identity?") without importing the registry concretely, which its crate
/// tier forbids.
pub struct SessionInstanceDirectory {
    inner: Arc<std::sync::Mutex<crate::manager::SessionRegistry>>,
}

impl SessionInstanceDirectory {
    pub fn new(inner: Arc<std::sync::Mutex<crate::manager::SessionRegistry>>) -> Self {
        Self { inner }
    }
}

impl veil_types::SessionInstanceLookup for SessionInstanceDirectory {
    fn supports_direct_app_chunks(&self, peer_node_id: &[u8; 32]) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_by_peer_id(&veil_cfg::NodeId::from(*peer_node_id))
            .is_some_and(|entry| entry.remote_capabilities.supports_direct_app_chunks())
    }

    fn session_instance(&self, peer_node_id: &[u8; 32]) -> Option<[u8; 16]> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_by_peer_id(&veil_cfg::NodeId::from(*peer_node_id))
            .and_then(|e| e.validated_sovereign_identity.as_ref())
            // The instance the handshake's identity proof named — the one
            // answer that is about THIS session rather than about whatever
            // the peer's registry happened to list.
            .map(|v| v.active_instance_id)
    }

    fn session_pairing(&self, peer_node_id: &[u8; 32]) -> Option<veil_types::SessionPairing> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_by_peer_id(&veil_cfg::NodeId::from(*peer_node_id))
            .and_then(|e| e.validated_sovereign_identity.as_ref())
            // Both from the SAME proof, so they cannot disagree: taking the
            // identity from one place and the device from another is how the
            // two halves of one formula ended up on different inputs before.
            .map(|v| veil_types::SessionPairing {
                identity: v.node_id,
                instance: v.active_instance_id,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use veil_types::FrameBroadcaster;

    #[test]
    fn active_session_check_skips_closed_and_replaced_registrations() {
        let registry = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let adapter = SessionTxBroadcaster::new(registry.clone());
        assert!(!adapter.has_active_session(&DEVICE_A));
        let old = registry.write().unwrap().register_owned(DEVICE_A, [1; 32]);
        assert!(adapter.has_active_session(&DEVICE_A));
        let new = registry.write().unwrap().register_owned(DEVICE_A, [2; 32]);
        drop(old);
        assert!(adapter.has_active_session(&DEVICE_A));
        drop(new);
        assert!(!adapter.has_active_session(&DEVICE_A));
    }

    #[test]
    fn local_source_readiness_is_read_only_and_bound_to_live_runner_generation() {
        use veil_types::LocalDatagramChannelState as State;
        let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(4)));
        let adapter = SessionTxBroadcaster::new(registry.clone());
        let old = registry.write().unwrap().register_owned(DEVICE_A, [1; 32]);
        let old_status = old.local_datagram_status().unwrap();
        let old_lease = old_status.activate();
        old_lease.mark(veil_proto::priority::REALTIME, true);
        assert_eq!(
            adapter.local_datagram_channel_state(&DEVICE_A, veil_proto::priority::REALTIME),
            State::Ready
        );
        assert_eq!(
            adapter.local_datagram_channel_state(&DEVICE_A, veil_proto::priority::BULK),
            State::Warming
        );
        assert_eq!(
            old_status.pending(),
            0,
            "a snapshot must not request warming"
        );
        let replacement = registry.write().unwrap().register_owned(DEVICE_A, [2; 32]);
        let status = replacement.local_datagram_status().unwrap();
        let _lease = status.activate();
        old_lease.mark(veil_proto::priority::REALTIME, true);
        assert_eq!(
            adapter.local_datagram_channel_state(&DEVICE_A, veil_proto::priority::REALTIME),
            State::Warming
        );
        assert_eq!(status.pending(), 0);
        drop(replacement);
        assert_eq!(
            adapter.local_datagram_channel_state(&DEVICE_A, veil_proto::priority::REALTIME),
            State::Unsupported
        );
    }

    #[tokio::test]
    async fn signaling_source_wait_does_not_hold_registry_or_primary_ingress() {
        let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
        let adapter = SessionTxBroadcaster::new(registry.clone());
        let mut outbox = registry.write().unwrap().register(DEVICE_A);
        assert!(adapter.send_to(&DEVICE_A, veil_proto::priority::BACKGROUND, vec![0]));
        let mut admission =
            adapter.send_local_source_to(&DEVICE_A, crate::LOCAL_SIGNALING_LANE, vec![1]);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut admission)
                .await
                .is_err()
        );
        assert!(registry.try_write().is_ok());
        assert!(adapter.send_to(&DEVICE_A, veil_proto::priority::REALTIME, vec![2]));
        assert_eq!(&*outbox.recv().await.unwrap().1, [2]);
        assert_eq!(&*outbox.recv().await.unwrap().1, [0]);
        assert!(admission.await);
        let frame = outbox.recv().await.unwrap();
        assert_eq!(frame.0, crate::LOCAL_SIGNALING_LANE);
        assert_eq!(&*frame.1, [1]);
        assert!(adapter.send_to(&DEVICE_A, veil_proto::priority::BACKGROUND, vec![3]));
        let mut held =
            adapter.send_local_source_to(&DEVICE_A, crate::LOCAL_SIGNALING_LANE, vec![4]);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut held)
                .await
                .is_err()
        );
        drop(outbox);
        assert!(!held.await, "closed ingress releases a waiting control");
    }

    #[tokio::test]
    async fn direct_chunk_admission_binds_capability_and_sender_across_reconnect() {
        use veil_types::FrameBroadcaster;
        let registry = Arc::new(RwLock::new(SessionTxRegistry::with_capacity(1)));
        let adapter = SessionTxBroadcaster::new(registry.clone());
        let mut old = registry.write().unwrap().register_owned(DEVICE_A, [1; 32]);
        assert!(
            registry
                .write()
                .unwrap()
                .set_direct_app_chunks_owned(&DEVICE_A, &[1; 32], true)
        );
        assert!(adapter.send_to(&DEVICE_A, veil_proto::priority::BACKGROUND, vec![0]));
        let mut admission = adapter.send_direct_app_chunk_to(&DEVICE_A, vec![1]);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut admission)
                .await
                .is_err()
        );
        let mut replacement = registry.write().unwrap().register_owned(DEVICE_A, [2; 32]);
        assert!(
            !registry
                .write()
                .unwrap()
                .set_direct_app_chunks_owned(&DEVICE_A, &[1; 32], true)
        );
        assert!(
            !adapter.send_direct_app_chunk_to(&DEVICE_A, vec![2]).await,
            "old capability must not activate replacement"
        );
        assert_eq!(&*old.recv().await.unwrap().1, [0]);
        assert!(
            !admission.await,
            "replacement retires the exact sender; an unadmitted suffix must fail"
        );
        assert!(
            matches!(
                old.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            "the accepted prefix drained without keeping the retired sender alive"
        );
        assert!(
            replacement.try_recv().is_err(),
            "no typed bytes on old decoder"
        );
        assert!(
            registry
                .write()
                .unwrap()
                .set_direct_app_chunks_owned(&DEVICE_A, &[2; 32], true)
        );
        assert!(adapter.send_direct_app_chunk_to(&DEVICE_A, vec![3]).await);
        assert_eq!(&*replacement.recv().await.unwrap().1, [3]);
    }

    #[test]
    fn direct_app_capability_reads_only_current_live_session_and_disappears_on_close() {
        use veil_types::SessionInstanceLookup;
        let registry = Arc::new(Mutex::new(crate::manager::SessionRegistry::new()));
        let lookup = SessionInstanceDirectory::new(registry.clone());
        assert!(!lookup.supports_direct_app_chunks(&DEVICE_A));
        let mut entry = sovereign_entry(DEVICE_A, IDENTITY, [1; 16], 1);
        registry.lock().unwrap().insert(entry.clone());
        assert!(!lookup.supports_direct_app_chunks(&DEVICE_A));
        registry.lock().unwrap().remove(&entry.session_id);
        entry.remote_capabilities.extra_flags |=
            veil_proto::session::cap_extra_flags::SUPPORTS_DIRECT_APP_CHUNKS;
        registry.lock().unwrap().insert(entry.clone());
        assert!(lookup.supports_direct_app_chunks(&DEVICE_A));
        registry.lock().unwrap().remove(&entry.session_id);
        assert!(!lookup.supports_direct_app_chunks(&DEVICE_A));
    }

    const DEVICE_A: [u8; 32] = [0xaau8; 32];
    const DEVICE_B: [u8; 32] = [0xbbu8; 32];
    const IDENTITY: [u8; 32] = [0x56u8; 32];

    fn tx() -> Arc<RwLock<SessionTxRegistry>> {
        Arc::new(RwLock::new(SessionTxRegistry::with_capacity(8)))
    }

    /// An adapter given no registry keeps the behaviour it had before this
    /// existed: it answers "I cannot tell you", not "there are none".
    #[test]
    fn without_a_registry_devices_of_is_empty() {
        let b = SessionTxBroadcaster::new(tx());
        assert!(b.devices_of(&IDENTITY).is_empty());
    }

    /// The default path must be untouched: a device address still goes
    /// straight out, and a destination nobody knows still fails.
    #[test]
    fn a_device_address_still_sends_directly() {
        let reg = tx();
        let mut rx = { wlock_for_test(&reg).register(veil_cfg::NodeId::from(DEVICE_A)) };
        let b = SessionTxBroadcaster::new(Arc::clone(&reg));
        assert!(
            b.send_to_peer_or_identity(&DEVICE_A, 1, vec![7u8]),
            "a device we hold a session with must still be reachable by its own id",
        );
        assert!(rx.try_recv().is_ok(), "the frame must reach that device");
        assert!(
            !b.send_to_peer_or_identity(&IDENTITY, 1, vec![7u8]),
            "an identity with no devices must not appear deliverable",
        );
    }

    fn wlock_for_test(
        reg: &Arc<RwLock<SessionTxRegistry>>,
    ) -> std::sync::RwLockWriteGuard<'_, SessionTxRegistry> {
        reg.write().unwrap_or_else(|p| p.into_inner())
    }

    /// The defect this exists for: the app addresses an IDENTITY, the session
    /// is registered under a DEVICE, and the frame must still arrive.
    #[test]
    fn an_identity_address_reaches_its_device() {
        let reg = tx();
        let mut rx = { wlock_for_test(&reg).register(veil_cfg::NodeId::from(DEVICE_A)) };
        let sessions = Arc::new(Mutex::new(crate::SessionRegistry::new()));
        lock_sessions(&sessions).insert(sovereign_entry(DEVICE_A, IDENTITY, [0x01u8; 16], 1));

        let b = SessionTxBroadcaster::new(Arc::clone(&reg)).with_sessions(Arc::clone(&sessions));
        assert_eq!(b.devices_of(&IDENTITY), vec![DEVICE_A]);
        assert!(
            b.send_to_peer_or_identity(&IDENTITY, 1, vec![9u8]),
            "an identity with a live device must be deliverable",
        );
        assert!(rx.try_recv().is_ok(), "the frame must reach the device");
    }

    /// EVERY device, not the first one that takes it. Two devices of one
    /// person are two app instances, and both are meant to receive.
    #[test]
    fn an_identity_address_reaches_every_device() {
        let reg = tx();
        let (mut rx_a, mut rx_b) = {
            let mut g = wlock_for_test(&reg);
            (
                g.register(veil_cfg::NodeId::from(DEVICE_A)),
                g.register(veil_cfg::NodeId::from(DEVICE_B)),
            )
        };
        let sessions = Arc::new(Mutex::new(crate::SessionRegistry::new()));
        lock_sessions(&sessions).insert(sovereign_entry(DEVICE_A, IDENTITY, [0x01u8; 16], 1));
        lock_sessions(&sessions).insert(sovereign_entry(DEVICE_B, IDENTITY, [0x02u8; 16], 2));

        let b = SessionTxBroadcaster::new(Arc::clone(&reg)).with_sessions(sessions);
        assert_eq!(b.devices_of(&IDENTITY).len(), 2);
        assert!(b.send_to_peer_or_identity(&IDENTITY, 1, vec![5u8]));
        assert!(rx_a.try_recv().is_ok(), "first device must receive");
        assert!(rx_b.try_recv().is_ok(), "second device must receive too");
    }

    fn lock_sessions(
        s: &Arc<Mutex<crate::SessionRegistry>>,
    ) -> std::sync::MutexGuard<'_, crate::SessionRegistry> {
        s.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// One live session: the wire proved `device`, and the sovereign proof
    /// said that device belongs to `identity`.
    fn sovereign_entry(
        device: [u8; 32],
        identity: [u8; 32],
        instance: [u8; 16],
        session: u8,
    ) -> crate::SessionEntry {
        crate::SessionEntry {
            session_id: [session; 32],
            remote_node_id: device,
            remote_identity: veil_proto::session::IdentityPayload {
                algo: 1,
                public_key: device.to_vec(),
                nonce: b"nonce".to_vec(),
                node_id: device,
                mlkem_pubkey: None,
            },
            remote_capabilities: veil_proto::session::CapabilitiesPayload {
                extra_flags2: 0,
                extra_flags3: 0,
                roles_supported: veil_proto::session::role_bits::CORE,
                flags: veil_proto::session::cap_flags::CAN_RELAY,
                extra_flags: 0,
                discovery_mode: 0,
            },
            remote_attach: veil_proto::session::AttachPayload {
                role: 3,
                realm_id: 0,
                attach_epoch: 1,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: crate::RemoteRole::Core,
            validated_sovereign_identity: Some(veil_identity::verify::ValidatedIdentity {
                node_id: identity,
                master_algo: 0,
                master_pubkey: vec![0xEE; 32],
                active_identity_pubkey: vec![0xFF; 32],
                active_identity_algo: 0,
                active_key_idx: 0,
                active_device_id: device,
                active_instance_id: instance,
            }),
        }
    }
}
