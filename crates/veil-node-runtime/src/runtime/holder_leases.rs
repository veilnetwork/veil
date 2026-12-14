//! Issue independent storage grants on live links. A stalled or legacy
//! holder never delays the ordinary publisher or any other grant.
use super::{NodeRuntime, identity_state::SovereignIdentityCell, lock_tasks, supervised_spawn};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use veil_dispatcher::FrameDispatcher;
use veil_identity::replica_lease::{
    ACK, Challenge, DocumentValidity, GRANT, HolderValidity, LeaseKeys, PROBE,
};
use veil_identity::sovereign::SovereignIdentity;
use veil_proto::identity_document::IdentityDocument;
use veil_proto::{mlkem_cert::MlKemKeyCert, relay_key::RelayKeyRecord};
use veil_session::SessionTxRegistry;

/// Only use the active keypair. A missing time sample must never sign a
/// provisional mailbox key. The portable validity interval is bounded by
/// the issuer, never by a timestamp supplied by a storage peer.
fn lease_keys(
    dispatcher: &FrameDispatcher,
    identity: &SovereignIdentity,
    relay_pk: Option<[u8; 32]>,
) -> LeaseKeys {
    use veil_identity::mlkem_fanout::{
        verify_mlkem_cert_in_interval, verify_relay_key_in_interval,
    };
    let doc = &identity.document;
    let idx = identity.sig_key_idx;
    let device = &doc.identity_keys[usize::from(idx)];
    let start = doc.issued_at_unix.max(device.valid_from_unix);
    let end = doc.valid_until_unix.min(device.valid_until_unix);
    let evidence = dispatcher
        .crypto
        .publication_time
        .as_ref()
        .and_then(|source| source.cached_interval());
    let from = evidence.map_or(start, |time| time.earliest_unix);
    // A long-lived delegation cannot extend the ordinary child lifetime.
    let end = end.min(from.saturating_add(super::identity_publish::KEY_LIFETIME_SECS));
    let instance = identity.active_instance_id();
    let kem = dispatcher
        .crypto
        .mlkem_keys
        .publishable_public_keys()
        .and_then(|(ek, ratchet)| {
            let slot = MlKemKeyCert::dht_key(&doc.node_id, &instance);
            dispatcher
                .dht
                .peek_value(&slot)
                .and_then(|bytes| MlKemKeyCert::decode(&bytes).ok())
                .filter(|cert| {
                    cert.signing_identity_key_idx == idx
                        && cert.instance_id == instance
                        && cert.mlkem_pubkey == ek
                        && cert.ratchet_x25519_pubkey == ratchet
                        && verify_mlkem_cert_in_interval(
                            cert,
                            doc,
                            evidence.unwrap_or_else(|| cert.valid_from_unix.into()),
                        )
                        .is_ok()
                })
                .or_else(|| {
                    identity
                        .sign_mlkem_cert(ek.to_vec(), ratchet, from, end, 1)
                        .ok()
                })
        });
    let relay = relay_pk.and_then(|pk| {
        let slot = RelayKeyRecord::dht_key(&doc.node_id);
        dispatcher
            .dht
            .peek_value(&slot)
            .and_then(|bytes| RelayKeyRecord::decode(&bytes).ok())
            .filter(|record| {
                record.signing_identity_key_idx == idx
                    && record.relay_kem_pk == pk
                    && verify_relay_key_in_interval(
                        record,
                        doc,
                        evidence.unwrap_or_else(|| record.valid_from_unix.into()),
                    )
                    .is_ok()
            })
            .or_else(|| identity.sign_relay_key(pk.to_vec(), from, end, 1).ok())
    });
    LeaseKeys { kem, relay }
}

const REFRESH: Duration = Duration::from_secs(1800);
const RETRY_MIN: Duration = Duration::from_secs(30);

/// Keep only the last authenticated receipt for each current placement.
/// A later clock report can invalidate it early but cannot extend it.
struct Receipt {
    certificate: Challenge,
    validity: HolderValidity,
    document: DocumentValidity,
    registration: u64,
}

impl Receipt {
    fn still_valid(
        &self,
        sample: &Challenge,
        registration: u64,
        anchor: u64,
        sent: Duration,
        received: Duration,
    ) -> bool {
        self.registration == registration
            && self.validity.valid_at(received)
            && self.document.recheck(sample, sent, received)
            && sample
                .local_validity(&self.certificate, anchor, sent, received)
                .is_some_and(|window| window.valid_at(received))
    }
}

/// Only retain failed targets from the last bounded placement. Recompute
/// eligibility before retrying so a former holder never receives a probe.
#[derive(Default)]
struct Retry {
    failed: Vec<[u8; 32]>,
    delay: Duration,
}

impl Retry {
    fn record<T>(&mut self, peers: &[[u8; 32]], results: &[Option<T>]) {
        self.failed = peers
            .iter()
            .zip(results)
            .filter_map(|(peer, result)| result.is_none().then_some(*peer))
            .collect();
        self.delay = (self.delay * 2).clamp(RETRY_MIN, Duration::from_secs(600));
    }

    fn filter(&self, peers: &mut Vec<[u8; 32]>) {
        peers.retain(|id| self.failed.contains(id));
    }
}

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
        let relay_pk = self.anonymity_x25519_pk();
        let handle = supervised_spawn(self.logger.clone(), "holder_leases", async move {
            let mut retry = Retry::default();
            let mut receipts = std::collections::HashMap::new();
            let mut refresh = tokio::time::Instant::now() + REFRESH;
            loop {
                let retry_only = tokio::select! {
                    biased;
                    _=stop.changed()=>break,
                    _=event.notified()=>false,
                    _=tokio::time::sleep_until(refresh)=>false,
                    _=tokio::time::sleep(retry.delay.saturating_sub(RETRY_MIN)), if !retry.failed.is_empty()=>true,
                };
                if !retry_only {
                    retry = Retry::default();
                    refresh = tokio::time::Instant::now() + REFRESH;
                }
                // Coalesce bursts and give queued document STOREs a head start.
                tokio::select! {
                    _=stop.changed()=>break,
                    _=tokio::time::sleep(Duration::from_secs(2))=>{},
                }
                let Some(identity) = cell.get() else {
                    retry.failed.clear();
                    continue;
                };
                let key = IdentityDocument::dht_key(identity.node_id());
                let digest = *blake3::hash(&identity.document.encode()).as_bytes();
                let mut peers = crate::identity_local::publisher_dht::replication_targets(
                    &dispatcher.dht,
                    &registry,
                    dispatcher.local_node_id,
                    key,
                );
                receipts.retain(|peer, _| peers.contains(peer));
                if retry_only {
                    retry.filter(&mut peers);
                }
                if peers.is_empty() {
                    retry.failed.clear();
                    continue;
                }
                let keys = lease_keys(&dispatcher, &identity, relay_pk);
                let total = peers.len();
                let work = futures::future::join_all(peers.iter().copied().map(|peer| {
                    Self::renew_holder(
                        &dispatcher,
                        &registry,
                        &cell,
                        peer,
                        (key, digest),
                        &keys,
                        receipts.get(&peer),
                    )
                }));
                let results = tokio::select! {
                    _=stop.changed()=>break,
                    results=work=>results,
                };
                retry.record(&peers, &results);
                for (peer, result) in peers.into_iter().zip(results) {
                    if let Some(receipt) = result {
                        receipts.insert(peer, receipt);
                    }
                }
                let confirmed = total - retry.failed.len();
                logger.debug(
                    "identity.holder_leases",
                    format!("offered={total} confirmed={confirmed}"),
                );
                // Keep one pending notification across topology churn.
                tokio::select! {
                    _=stop.changed()=>break,
                    _=tokio::time::sleep(RETRY_MIN)=>{},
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
        (key, digest): ([u8; 32], [u8; 32]),
        keys: &LeaseKeys,
        prior: Option<&Receipt>,
    ) -> Option<Receipt> {
        let registration = veil_util::rlock!(registry).live_registration(&peer)?;
        // The remote calendar is only a label on this holder's lease. Check
        // our authorization across the entire local probe/ACK budget. Tokio
        // timeouts alone can miss sleep on platforms with an awake-only clock.
        const BUDGET: Duration = Duration::from_secs(4);
        let elapsed_now = || veil_util::suspend_clock::sample().map(|s| s.including_suspend);
        let started = elapsed_now()?;
        let anchor = veil_identity::certificate_clock::now();
        let deadline = tokio::time::Instant::now() + BUDGET;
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
        let received = elapsed_now()?;
        let clock = Challenge::parse(raw, &peer, &dispatcher.local_node_id, &digest)?;
        let validity = clock.local_validity(&clock, anchor, started, received)?;
        if !validity.valid_at(received) {
            return None;
        }
        if veil_util::rlock!(registry).live_registration(&peer)? != registration {
            return None;
        }
        let identity = cell.get()?;
        if IdentityDocument::dht_key(identity.node_id()) != key {
            return None;
        }
        // A probe might have spanned a mailbox rotation.
        if let Some(cert) = &keys.kem {
            let (ek, ratchet) = dispatcher.crypto.mlkem_keys.publishable_public_keys()?;
            if cert.mlkem_pubkey != ek || cert.ratchet_x25519_pubkey != ratchet {
                return None;
            }
        }
        let proof = identity.sign_replica_keys(&clock, keys)?;
        let authorization = if dispatcher.crypto.publication_time.is_none() {
            clock.placement_window(
                &identity.document,
                &proof,
                anchor,
                started..received,
                BUDGET,
                prior.map(|receipt| &receipt.document),
            )?
        } else {
            clock.verified_document_window(
                &identity.document,
                &proof,
                anchor,
                started,
                received,
                BUDGET,
            )?
        };
        if elapsed_now()?.checked_sub(started)? >= BUDGET {
            return None;
        }
        // A stale receipt triggers a full repair when it fits. A large
        // document already present can still be referenced by signed digest.
        if missing > 1 {
            return None;
        }
        let stale = prior
            .is_some_and(|old| !old.still_valid(&clock, registration, anchor, started, received));
        let mut document = if missing == 1 || stale {
            identity.document.encode()
        } else {
            Vec::new()
        };
        let overhead = GRANT.len() + key.len() + clock.bytes().len() + 2 + proof.len();
        if missing == 0 && overhead + document.len() > veil_proto::budget::MAX_DHT_VALUE_BYTES {
            document.clear();
        }
        let len = u16::try_from(document.len()).ok()?.to_be_bytes();
        let grant = [GRANT, &key, clock.bytes(), &len, &document, &proof].concat();
        if grant.len() > veil_proto::budget::MAX_DHT_VALUE_BYTES {
            return None;
        }
        let ack = Self::target_exchange(dispatcher, registry, peer, &direct, grant, deadline)
            .await
            .ok()?;
        let confirmed = elapsed_now()?;
        (ack.strip_prefix(ACK)? == clock.fingerprint()
            && validity.valid_at(confirmed)
            && authorization.valid_at(confirmed)
            && confirmed.checked_sub(started)? < BUDGET
            && Arc::ptr_eq(&cell.get()?, &identity)
            && veil_util::rlock!(registry).live_registration(&peer)? == registration)
            .then_some(Receipt {
                certificate: clock,
                document: authorization,
                validity,
                registration,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil_cfg::NodeRole;
    use veil_dispatcher::make_test_dispatcher;

    #[test]
    fn one_holder_two_publisher_calendars_and_independent_deadlines() {
        let t = Duration::from_secs;
        for (client, now) in [(2, 1000u64), (3, 315361000)] {
            let dir = tempfile::tempdir().unwrap();
            let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([client; 32]);
            veil_identity::sovereign_flow::save_standalone_identity_to_dir(
                dir.path(),
                &seed,
                now - 500,
                now + 500,
            )
            .unwrap();
            let identity = SovereignIdentity::load_from_dir(dir.path()).unwrap();
            let digest = *blake3::hash(&identity.document.encode()).as_bytes();
            let sample =
                |holder, at| Challenge::issue([holder; 32], [client; 32], digest, at).unwrap();
            let challenge = sample(1, 4000);
            let mut proof = identity.sign_replica_lease(&challenge).unwrap();
            let window = |proof: &[u8]| {
                challenge.verified_document_window(&identity.document, proof, now, t(0), t(0), t(4))
            };
            let doc = window(&proof).unwrap();
            assert!(doc.recheck(&sample(1, 4499), t(499), t(499)));
            assert!(!doc.recheck(&sample(1, 4500), t(499), t(499)));
            assert!(!doc.recheck(&sample(1, 4000), t(500), t(500)));
            assert!(!doc.recheck(&sample(4, 4000), t(1), t(1)));
            assert!(!doc.recheck(&sample(1, 3499), t(1), t(1)));
            *proof.last_mut().unwrap() ^= 1;
            assert!(window(&proof).is_none());
        }
    }

    #[test]
    fn legacy_placement_cold_clock_cannot_grant_portable_rights_or_restart_expiry() {
        let t = Duration::from_secs;
        let dir = tempfile::tempdir().unwrap();
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([7; 32]);
        let doc = veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            dir.path(),
            &seed,
            3500,
            4500,
        )
        .unwrap();
        let identity = SovereignIdentity::load_from_dir(dir.path()).unwrap();
        let digest = *blake3::hash(&doc.encode()).as_bytes();
        let sample = |peer, now| Challenge::issue([peer; 32], [2; 32], digest, now).unwrap();
        let first = sample(1, 4000);
        let mut proof = identity.sign_replica_lease(&first).unwrap();
        for local in [1000u64, 315_361_000] {
            assert!(first.verify_keys(&doc, local.into(), &proof).is_none());
            let receipt = first
                .placement_window(&doc, &proof, local, t(0)..t(1), t(4), None)
                .unwrap();
            assert!(receipt.valid_at(t(499)));
            assert!(!receipt.valid_at(t(500)));
            assert!(!receipt.recheck(&sample(3, 4000), t(2), t(2)));
            assert!(
                sample(3, 4000)
                    .placement_window(&doc, &proof, local, t(0)..t(0), t(4), None)
                    .is_none()
            );
            let again = sample(1, 3900);
            let fresh = identity.sign_replica_lease(&again).unwrap();
            let next = again
                .placement_window(
                    &doc,
                    &fresh,
                    local + 100,
                    t(100)..t(101),
                    t(4),
                    Some(&receipt),
                )
                .unwrap();
            assert!(!next.valid_at(t(500)));
            assert!(
                again
                    .placement_window(&doc, &fresh, local + 500, t(500)..t(501), t(4), Some(&next))
                    .is_none()
            );
        }
        for at in [3499, 4499, 4500] {
            let other = sample(1, at);
            let signed = identity.sign_replica_lease(&other).unwrap();
            assert!(
                other
                    .placement_window(&doc, &signed, 1000, t(0)..t(1), t(4), None)
                    .is_none()
            );
        }
        *proof.last_mut().unwrap() ^= 1;
        assert!(
            first
                .placement_window(&doc, &proof, 1000, t(0)..t(1), t(4), None)
                .is_none()
        );
    }

    #[test]
    fn new_sample_cannot_resurrect_a_previous_receipt() {
        let t = Duration::from_secs;
        let dir = tempfile::tempdir().unwrap();
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([0x42; 32]);
        veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            dir.path(),
            &seed,
            400,
            9000,
        )
        .unwrap();
        let identity = SovereignIdentity::load_from_dir(dir.path()).unwrap();
        let digest = *blake3::hash(&identity.document.encode()).as_bytes();
        let sample = |now| Challenge::issue([1; 32], [2; 32], digest, now).unwrap();
        let certificate = sample(3500);
        let proof = identity.sign_replica_lease(&certificate).unwrap();
        let document = certificate
            .verified_document_window(&identity.document, &proof, 500, t(0), t(0), t(4))
            .unwrap();
        let receipt = Receipt {
            document,
            validity: certificate
                .local_validity(&certificate, 500, t(0), t(0))
                .unwrap(),
            certificate,
            registration: 9,
        };
        assert!(receipt.still_valid(&sample(4000), 9, 1000, t(500), t(500)));
        assert!(!receipt.still_valid(&sample(4000), 10, 1000, t(500), t(500)));
        assert!(!receipt.still_valid(&sample(3501), 9, 501, t(3601), t(3601)));
        assert!(!receipt.still_valid(&sample(7100), 9, 1000, t(500), t(500)));
    }

    #[test]
    fn only_failed_current_holders_are_retried() {
        let mut retry = Retry::default();
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        retry.record(&[a], &[None::<()>]);
        assert_eq!(retry.delay, RETRY_MIN);
        let mut live = vec![a];
        retry.filter(&mut live);
        assert_eq!(live, [a]);
        retry.record(&[a, b], &[Some(()), None]);
        assert_eq!(retry.delay, RETRY_MIN * 2);
        let mut live = vec![a, b, c];
        retry.filter(&mut live);
        assert_eq!(live, [b]);
        let mut changed = vec![a, c];
        retry.filter(&mut changed);
        assert!(changed.is_empty());
        retry.record(&[b], &[Some(())]);
        assert!(retry.failed.is_empty());
    }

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
        let keys = lease_keys(&client, &sov, Some([0x45; 32]));
        assert!(keys.kem.as_ref().unwrap().valid_until_unix > now);
        assert!(keys.relay.as_ref().unwrap().valid_until_unix > now);
        let renew =
            |peer| NodeRuntime::renew_holder(&client, &tx, &cell, peer, (key, digest), &keys, None);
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
            result = async { tokio::join!(renew(server.local_node_id),pump) } => assert!(result.0.is_some()),
            _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("no signed acknowledgement"),
        }
        assert!(server.dht.get_local_with_meta(&key).unwrap().1.elapsed() < Duration::from_secs(5));
        assert_eq!(
            server.dht.peek_value(&MlKemKeyCert::dht_key(
                sov.node_id(),
                &sov.active_instance_id()
            )),
            Some(keys.kem.as_ref().unwrap().encode())
        );
        assert_eq!(
            server
                .dht
                .peek_value(&RelayKeyRecord::dht_key(sov.node_id())),
            Some(keys.relay.as_ref().unwrap().encode())
        );
    }
}
