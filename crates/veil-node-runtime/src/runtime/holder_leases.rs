//! Issue independent storage grants on live links. A stalled or legacy
//! holder never delays the ordinary publisher or any other grant.
use super::{NodeRuntime, identity_state::SovereignIdentityCell, lock_tasks, supervised_spawn};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use veil_dispatcher::FrameDispatcher;
use veil_identity::replica_lease::{ACK, Challenge, GRANT, PROBE};
use veil_proto::identity_document::IdentityDocument;
use veil_session::SessionTxRegistry;

impl NodeRuntime {
    pub(super) fn spawn_holder_leases(&self) -> Arc<tokio::sync::Notify> {
        let wake = Arc::new(tokio::sync::Notify::new());
        let Some(shutdown) = &self.shutdown_tx else {
            return wake;
        };
        let mut stop = shutdown.subscribe();
        let event = wake.clone();
        let cell = self.identity.sovereign_identity.clone();
        let registry = self.session_tx_registry.clone();
        let dispatcher = self.dispatcher.clone();
        let logger = self.logger.clone();
        let handle = supervised_spawn(self.logger.clone(), "holder_leases", async move {
            loop {
                tokio::select! {
                    _=stop.changed()=>break,
                    _=tokio::time::sleep(Duration::from_secs(1800))=>{},
                    _=event.notified()=>{},
                }
                // Coalesce bursts and give queued document STOREs a head start.
                tokio::select! {
                    _=stop.changed()=>break,
                    _=tokio::time::sleep(Duration::from_secs(2))=>{},
                }
                let Some(identity) = cell.get() else {
                    continue;
                };
                let key = IdentityDocument::dht_key(identity.node_id());
                let digest = *blake3::hash(&identity.document.encode()).as_bytes();
                let peers = crate::identity_local::publisher_dht::replication_targets(
                    &dispatcher.dht,
                    &registry,
                    dispatcher.local_node_id,
                    key,
                );
                if peers.is_empty() {
                    continue;
                }
                let total = peers.len();
                let work = futures::future::join_all(peers.into_iter().map(|peer| {
                    Self::renew_holder(&dispatcher, &registry, &cell, peer, key, digest)
                }));
                let results = tokio::select! {
                    _=stop.changed()=>break,
                    results=work=>results,
                };
                let confirmed = results.iter().flatten().count();
                logger.debug(
                    "identity.holder_leases",
                    format!("offered={total} confirmed={confirmed}"),
                );
                // Keep one pending notification across topology churn.
                tokio::select! {
                    _=stop.changed()=>break,
                    _=tokio::time::sleep(Duration::from_secs(30))=>{},
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
        wake
    }

    async fn renew_holder(
        dispatcher: &FrameDispatcher,
        registry: &RwLock<SessionTxRegistry>,
        cell: &SovereignIdentityCell,
        peer: [u8; 32],
        key: [u8; 32],
        digest: [u8; 32],
    ) -> Option<()> {
        let registration = veil_util::rlock!(registry).live_registration(&peer)?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        let direct = [peer];
        let response = Self::target_exchange(
            dispatcher,
            registry,
            peer,
            &direct,
            [PROBE, &key, &digest].concat(),
            deadline,
        )
        .await
        .ok()?;
        let (&missing, raw) = response.strip_prefix(PROBE)?.split_first()?;
        let clock = Challenge::parse(raw, &peer, &dispatcher.local_node_id, &digest)?;
        if veil_util::rlock!(registry).live_registration(&peer)? != registration {
            return None;
        }
        let identity = cell.get()?;
        if IdentityDocument::dht_key(identity.node_id()) != key {
            return None;
        }
        let proof = identity.sign_replica_lease(&clock)?;
        let document = match missing {
            0 => Vec::new(),
            1 => identity.document.encode(),
            _ => return None,
        };
        let len = u16::try_from(document.len()).ok()?.to_be_bytes();
        let grant = [GRANT, &key, clock.bytes(), &len, &document, &proof].concat();
        if grant.len() > veil_proto::budget::MAX_DHT_VALUE_BYTES {
            return None;
        }
        let ack = Self::target_exchange(dispatcher, registry, peer, &direct, grant, deadline)
            .await
            .ok()?;
        (ack.strip_prefix(ACK)? == clock.fingerprint()).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_cfg::NodeRole;
    use veil_dispatcher::make_test_dispatcher;

    #[tokio::test]
    async fn one_live_holder_confirms_while_another_is_silent() {
        exercise_holder(true).await;
    }

    #[tokio::test]
    async fn single_holder_accepts_first_signed_placement_without_prior_store() {
        exercise_holder(false).await;
    }

    async fn exercise_holder(existing: bool) {
        let mut server = make_test_dispatcher(NodeRole::Core);
        let mut client = make_test_dispatcher(NodeRole::Core);
        let signing = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        server.local_node_id = *blake3::hash(signing.verifying_key().as_bytes()).as_bytes();
        Arc::make_mut(&mut server.crypto).local_signing_key = Some(Arc::new(signing));
        if !existing {
            use veil_identity::publication_time_transport::{
                PublicationTimeSource, PublicationTimeWitness,
            };
            let witnesses = [1u8, 2, 3].map(|i| PublicationTimeWitness {
                address: std::net::SocketAddr::from(([127, 0, 0, i], 1)),
                public_key: ed25519_dalek::SigningKey::from_bytes(&[i; 32])
                    .verifying_key()
                    .to_bytes(),
            });
            Arc::make_mut(&mut server.crypto).publication_time = Some(Arc::new(
                PublicationTimeSource::new([1; 32], witnesses).unwrap(),
            ));
        }
        client.local_node_id = [42; 32];
        let tx = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut rx = tx.write().unwrap().register(server.local_node_id);
        let silent = [22; 32];
        let _silent_rx = existing.then(|| tx.write().unwrap().register(silent));
        client.session_tx_registry = Some(tx.clone());
        let replies = Arc::new(RwLock::new(SessionTxRegistry::new()));
        let mut back = replies.write().unwrap().register(client.local_node_id);
        server.session_tx_registry = Some(replies);
        let dir = tempfile::tempdir().unwrap();
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([0x42; 32]);
        let now = veil_util::unix_secs_now_u64();
        veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            dir.path(),
            &seed,
            now - 3600,
            now + 3 * 86400,
        )
        .unwrap();
        let sov = Arc::new(
            veil_identity::sovereign::SovereignIdentity::load_from_dir(dir.path()).unwrap(),
        );
        let cell = SovereignIdentityCell::new(Some(sov.clone()));
        let key = IdentityDocument::dht_key(sov.node_id());
        let bytes = sov.document.encode();
        let digest = *blake3::hash(&bytes).as_bytes();
        if existing {
            server
                .dht
                .store_with_age_if(key, bytes, [9; 32], Some(3500000), |_| true);
            assert!(
                server
                    .dht
                    .get_local_with_meta(&key)
                    .unwrap()
                    .1
                    .elapsed()
                    .as_secs()
                    >= 3500
            );
        }
        let renew = |peer| NodeRuntime::renew_holder(&client, &tx, &cell, peer, key, digest);
        let pump = async {
            for _ in 0..2 {
                let (_, frame) = rx.recv().await.unwrap();
                let h =
                    veil_proto::codec::decode_header(&frame[..veil_proto::HEADER_SIZE]).unwrap();
                let _ =
                    server.dispatch(&h, &frame[veil_proto::HEADER_SIZE..], client.local_node_id);
                let (_, frame) = back.recv().await.unwrap();
                let h =
                    veil_proto::codec::decode_header(&frame[..veil_proto::HEADER_SIZE]).unwrap();
                let _ =
                    client.dispatch(&h, &frame[veil_proto::HEADER_SIZE..], server.local_node_id);
            }
        };
        tokio::select! {
            biased;
            _ = renew(silent), if existing => panic!("silent peer completed first"),
            result = async { tokio::join!(renew(server.local_node_id),pump) } => assert_eq!(result.0,Some(())),
            _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("no signed acknowledgement"),
        }
        assert!(server.dht.get_local_with_meta(&key).unwrap().1.elapsed() < Duration::from_secs(5));
    }
}
