//! Periodic republish of locally-stored DHT entries to K-closest peers
//! (Kademlia spec: republish at TTL/2).
//!
//! Extracted from `runtime/mod.rs` during refactor.

use std::sync::Arc;

use veil_anonymity::directory::{RELAY_DIRECTORY_DHT_MAGIC, decode_entry};
use veil_proto::identity_document::{IDENTITY_DOCUMENT_MAGIC, IdentityDocument};
use veil_proto::instance_registry::{INSTANCE_REGISTRY_MAGIC, InstanceRegistry};
use veil_proto::mlkem_cert::{MLKEM_CERT_MAGIC, MlKemKeyCert};
use veil_proto::relay_key::{RELAY_KEY_MAGIC, RelayKeyRecord};

use super::{NodeRuntime, lock_tasks, supervised_spawn};

fn is_cached_peer_record(
    value: &[u8],
    local_device: &[u8; 32],
    local_identity: Option<&[u8; 32]>,
) -> bool {
    let owner = match value.get(..2) {
        Some(magic) if magic == IDENTITY_DOCUMENT_MAGIC => {
            IdentityDocument::decode(value).ok().map(|doc| doc.node_id)
        }
        Some(magic) if magic == INSTANCE_REGISTRY_MAGIC => InstanceRegistry::decode(value)
            .ok()
            .map(|registry| registry.node_id),
        Some(magic) if magic == MLKEM_CERT_MAGIC => {
            MlKemKeyCert::decode(value).ok().map(|cert| cert.node_id)
        }
        Some(magic) if magic == RELAY_DIRECTORY_DHT_MAGIC => {
            decode_entry(value).ok().map(|entry| entry.node_id)
        }
        Some(magic) if magic == RELAY_KEY_MAGIC => RelayKeyRecord::decode(value)
            .ok()
            .map(|record| record.node_id),
        _ => None,
    };
    owner.is_some_and(|owner| &owner != local_device && Some(&owner) != local_identity)
}

impl NodeRuntime {
    /// Periodically republish locally-stored DHT entries to the K closest peers.
    ///
    /// The Kademlia spec recommends republishing at half the TTL interval so that
    /// records do not expire on remote nodes before the owner refreshes them.
    /// Interval: `DEFAULT_TTL / 2` = 30 minutes.
    ///
    /// uses `RepublishScheduler` to stagger per-key publication times
    /// so that all keys are NOT republished in a single burst every `interval`.
    /// The task wakes every 1 s and only publishes keys whose individual due
    /// time has elapsed.
    /// is this DHT value a self-authenticating record type that
    /// can be safely re-published via unsigned STORE?
    ///
    /// Returns `true` only for records whose wire format carries an internal
    /// signature that the recipient's dispatcher knows how to verify. Other
    /// values would trip `session.violation: Store: unsigned STORE for
    /// non-self key` on the receiver.
    pub fn is_self_authenticating_dht_value(value: &[u8]) -> bool {
        if value.len() < 2 {
            return false;
        }
        let magic = &value[..2];
        // P-Net ban records use a 4-byte `PBAN` magic; the receiver's
        // `KademliaService::handle_store` routes those through
        // `NetworkAuthGate` regardless of signed-STORE flags, so
        // republishing them propagates legitimate bans to peers that
        // joined after the original publish.
        if value.len() >= 4 && &value[..4] == veil_identity::network_ban::BAN_BLOB_MAGIC {
            return true;
        }
        magic == veil_discovery::directory::APP_ENDPOINT_DHT_MAGIC
            || magic == veil_discovery::directory::ATTACHMENT_DHT_MAGIC
            // sovereign-identity records — each carries
            // its own signature (identity_sk) + PoW / master-cert
            // chain, verifiable at resolve time by the lookup
            // caller. Included here so periodic republish actually
            // propagates them to K-closest peers.
            || magic == veil_proto::name_claim_v2::NAME_CLAIM_MAGIC
            || magic == IDENTITY_DOCUMENT_MAGIC
            || magic == INSTANCE_REGISTRY_MAGIC
            || magic == MLKEM_CERT_MAGIC
            // audit cycle-6 (P1 review): SignedBootstrapBundle ("SB") is also
            // self-authenticating (accepted by the dispatcher's
            // `validate_store_value_by_magic` on both STORE arms), but was
            // missing here — so a forwarding node that stored an SB record never
            // republished it, letting bootstrap bundles decay after one TTL.
            || magic == veil_bootstrap::SIGNED_BUNDLE_MAGIC
            // Blinded onion-service descriptor (diff-audit L5): self-authenticating
            // (signed under the embedded blinded_pub; DHT key = H(domain ‖
            // blinded_pub) — `verify_descriptor_self`). Without this the descriptor
            // was store_local-only and by-identity send never resolved cross-node.
            || magic == veil_anonymity::blinded_descriptor::DESCRIPTOR_DHT_MAGIC
            || magic == veil_anonymity::blinded_descriptor::PROVIDER_DESCRIPTOR_DHT_MAGIC
            // Relay-directory entry ("RD"): the relay's anonymity x25519 pk,
            // resolvable by node_id, that a sender needs for the outer onion
            // layer to the rendezvous relay. Without this it was store_local-only
            // at the relay (never replicated to its K-closest), so a COLD sender
            // — which hasn't organically cached the relay's entry — could not
            // resolve an arbitrary advertised rendezvous relay → introduce
            // silent-drop → `NoRendezvous`. Re-verified on the resolver read path
            // (`verify_entry`); accepted at the STORE gate by the `RD` arm in
            // `validate_store_value_by_magic`.
            || magic == RELAY_DIRECTORY_DHT_MAGIC
            // RelayKeyRecord ("RK"): the relay's signed X25519 KEM pubkey,
            // resolvable by node_id, that a sender needs to seal an anonymous
            // mailbox deposit to an always-on relay. Same gap class as "RD"
            // above: accepted at the STORE gate (`validate_store_value_by_magic`)
            // and self-authenticating (signed under the publisher's identity
            // subkey; verified by `verify_relay_key` on the read path), but
            // missing here — so a forwarding node that cached an RK never
            // republished it, leaving it store_local-only at the publisher and
            // un-discoverable to any node that hadn't organically cached it.
            || magic == RELAY_KEY_MAGIC
            // NicknameRecord ("NK"): fully self-authenticating (owner binding
            // node_id == blake3(pk) + ed25519 sig + cumulative PoW), accepted
            // at the STORE gate via `nickname_store_gate` which additionally
            // applies the replace-on-heavier conflict rule — so republishing
            // an incumbent can never clobber a heavier record at the
            // receiver. Without this arm a nickname decays after one DHT TTL
            // and the name silently un-resolves (this IS the auto-renewal
            // path: holders and the owner alike keep re-fanning the record).
            || magic == &veil_crypto::nickname::NICKNAME_DHT_MAGIC[..]
            // Public Space discovery carrier ("XS"): short-lived,
            // holder-signed and canonical-key-bound at the dispatcher. The
            // application still verifies the strict descriptor/holder payload.
            || magic == &veil_crypto::space_discovery::SPACE_DISCOVERY_DHT_MAGIC[..]
            // Anycast service list ("AC"/"AD"/"AE"): every record in it carries
            // its own owner signature, re-verified at the STORE gate
            // (`anycast_store_gate`, which also merges rather than replaces so
            // a republish cannot erase other providers) and again at resolve
            // under the reader's own policy. Without this arm an advertisement
            // was `store_local`-only at the advertiser and reached no other
            // node at all: the republish driver skipped it, the receiving gate
            // had no arm for it, and a resolver anywhere else therefore
            // returned nothing, always. Anycast had never distributed anything
            // across the network.
            || veil_proto::anycast::is_anycast_blob(value)
    }

    /// Republish only records that are still valid at the current wall clock.
    ///
    /// Most self-authenticating DHT types carry their own longer-lived
    /// lifecycle checks on resolve. `XS` is deliberately short-lived: sending
    /// an expired cached sample would make a correct peer classify a benign
    /// stale cache entry as an invalid STORE.
    ///
    /// DO NOT SEND WHAT YOU WOULD REFUSE, and this is not a tidiness rule.
    /// Measured on the production seeds the day 0.11.30 rolled out: ONE stale
    /// v1 `NicknameRecord` left in every holder's store — a name claimed
    /// before v2 existed — was re-fanned by each of them every republish
    /// interval, refused by every recipient as `Store: invalid NicknameRecord`,
    /// counted as a session VIOLATION, and after enough of them one seed
    /// auto-banned another. Four honest nodes made each other look like
    /// attackers over a record none of them would have accepted.
    ///
    /// A format change turns every holder into a violator unless the sender
    /// applies the receiver's rule first. `nickname_store_decision` is that
    /// rule, and it is the same call the STORE gate makes.
    pub fn is_republishable_dht_value_at(value: &[u8], now_unix_ms: u64) -> bool {
        if value.get(..2) == Some(&veil_crypto::space_discovery::SPACE_DISCOVERY_SAMPLES_MAGIC[..])
        {
            return veil_crypto::space_discovery::decode_space_discovery_samples(value)
                .and_then(|records| records.first().map(|record| record.route.dht_key()))
                .and_then(|key| {
                    veil_crypto::space_discovery::live_space_discovery_samples(
                        value,
                        &key,
                        now_unix_ms,
                    )
                })
                .is_some_and(|records| !records.is_empty());
        }
        if !Self::is_self_authenticating_dht_value(value) {
            return false;
        }
        if value.get(..2) == Some(&veil_crypto::space_discovery::SPACE_DISCOVERY_DHT_MAGIC[..]) {
            return veil_crypto::space_discovery::SpaceDiscoveryRecord::from_bytes(value)
                .is_some_and(|record| record.verify_at(now_unix_ms).is_ok());
        }
        if value.get(..2) == Some(&veil_crypto::nickname::NICKNAME_DHT_MAGIC[..]) {
            // `None` for the incumbent: this asks only "would a peer holding
            // nothing accept this record", which is the weakest form of the
            // question and the one a sender can answer. A peer that holds a
            // heavier incumbent still refuses, and that refusal is benign —
            // `RejectKeepExisting` is not a violation.
            return matches!(
                veil_crypto::nickname::nickname_store_decision(None, value),
                veil_crypto::nickname::StoreDecision::Accept
            );
        }
        true
    }

    pub fn spawn_dht_republish_task(&mut self, republish_interval: std::time::Duration) {
        let Some(shutdown_tx) = &self.shutdown_tx else {
            return;
        };
        let mut shutdown_rx = shutdown_tx.subscribe();
        let dht = Arc::clone(&self.dht);
        let session_outbox = Arc::clone(&self.session_outbox);
        let metrics = self.metrics.clone();
        let logger = Arc::clone(&self.logger);
        let local_device = *self.identity.local_identity.node_id.as_bytes();
        let mobile_leaf = cfg!(any(target_os = "android", target_os = "ios"))
            && self.dispatcher.role == veil_cfg::NodeRole::Leaf
            && !self.dispatcher.dht_service;
        let sovereign = mobile_leaf.then(|| self.identity.sovereign_identity.clone());
        // Poked by the suspension detector — see the select arm below.
        let republish_now = Arc::clone(&self.dht_republish_now);
        let handle = supervised_spawn(Arc::clone(&self.logger), "dht_republish", async move {
            let interval = republish_interval;
            let mut scheduler = veil_dht::republish::RepublishScheduler::new();
            let mut tick_interval = tokio::time::interval(std::time::Duration::from_secs(1));
            tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    Ok(_) = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    // Suspension detected (`runtime/suspension_watch.rs`): the
                    // per-key due times in `RepublishScheduler` are `Instant`s,
                    // which froze with CLOCK_MONOTONIC while the device slept —
                    // so every key is now due LATE by the sleep length, while
                    // the remote holders of our replicas kept expiring them on
                    // the wall clock. Drop the schedule: every stored key
                    // re-staggers over `interval / 4` from now, the same
                    // bounded fan a fresh boot does, instead of trusting
                    // deadlines the suspension silently stretched.
                    _ = republish_now.notified() => {
                        scheduler = veil_dht::republish::RepublishScheduler::new();
                    }
                    _ = tick_interval.tick() => {
                        // audit cycle-7 M4: enumerate KEYS only (32 B each) and
                        // fetch values lazily for the few keys actually due
                        // this tick. The previous `stored_entries()` pulled
                        // every (key, value) pair — including the ENTIRE RocksDB
                        // cold tier — into RAM every second, defeating the disk
                        // tier (same bug class as the U2 cleanup-path fix).
                        // Republish semantics are unchanged: cold-tier records
                        // are still republished when their staggered due time
                        // arrives.
                        let keys = dht.stored_key_ids();
                        // Prune scheduler entries for keys no longer in the
                        // store, so the `RepublishScheduler` HashMap stays
                        // O(live_keys) rather than O(keys_seen_lifetime).
                        let live_keys: std::collections::HashSet<[u8; 32]> =
                            keys.iter().copied().collect();
                        scheduler.retain_keys(&live_keys);
                        for key in keys {
                            if !scheduler.next_due(key, interval) {
                                continue;
                            }
                            // Due — fetch the value now (non-promoting, so we
                            // don't churn the hot/cold boundary). The key may
                            // have been evicted between the key-scan and here;
                            // skip if so.
                            let Some(value) = dht.peek_value(&key) else {
                                continue;
                            };
                            // A non-participating mobile leaf caches identity and relay records
                            // for lookup and authentication. Republishing them starts an
                            // iterative lookup and a STORE fan-out for every cached peer.
                            if let Some(sovereign) = &sovereign {
                                let own = sovereign.get();
                                if is_cached_peer_record(
                                    &value,
                                    &local_device,
                                    own.as_ref().map(|doc| doc.node_id()),
                                ) {
                                    continue;
                                }
                            }
                            // skip records without a recognized
                            // self-authenticating magic prefix. Unsigned
                            // STOREs for non-self keys are violations on the
                            // receiver (`Store: unsigned STORE for non-self
                            // key — ed25519 authenticator required`), so
                            // propagating them accumulates peer violations →
                            // `abuse.auto_ban` → peer-flapping. Accepted magics
                            // cover record types that carry their own signature
                            // (AppEndpoint, Attachment, sovereign-identity
                            // records). Anything else (legacy unsigned `encode_for_dht`
                            // intermediate local state, future record types
                            // without signed wire format) is not propagated.
                            let now_unix_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|duration| duration.as_millis().min(u64::MAX as u128) as u64)
                                .unwrap_or(0);
                            if !Self::is_republishable_dht_value_at(&value, now_unix_ms) {
                                continue;
                            }
                            // audit follow-up: capture the fan-out count for
                            // observability. Fire-and-forget remains — we never
                            // wait for STORE acknowledgements (would serialise
                            // re-publish at RTT × K) — but we DO know how many
                            // peers the outbox accepted a frame for.
                            match dht.store_replicated(
                                key,
                                value,
                                Arc::clone(&session_outbox) as Arc<dyn veil_dht::FrameRouter>,
                            ).await {
                                Ok(replicas_sent) => {
                                    if let Some(m) = &metrics {
                                        if replicas_sent > 0 {
                                            m.add_replicas_published(replicas_sent as u64);
                                        } else {
                                            m.inc_replicas_under_count();
                                            logger.warn(
                                                "dht.republish.under_count",
                                                format!("key={} fan-out reached zero remote peers — partition or empty routing table",
                                                    veil_util::hex_short(&key)),
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    logger.warn(
                                        "dht.republish.failed",
                                        format!("key={} err={:?}", veil_util::hex_short(&key), e),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use veil_crypto::generate_keypair;
    use veil_crypto::space_discovery::{SpaceDiscoveryRecord, SpaceDiscoveryRoute};
    use veil_proto::identity_document::{ALGO_ED25519, IdentityKey};
    use veil_proto::prekey_bundle::{ALGO_ML_KEM_768, ML_KEM_768_EK_LEN};
    use veil_proto::relay_key::RELAY_KEM_ALGO_X25519;
    use veil_types::SignatureAlgorithm;

    use super::{IdentityDocument, InstanceRegistry, MlKemKeyCert, NodeRuntime, RelayKeyRecord};

    #[test]
    fn mobile_leaf_excludes_only_other_peers_records_from_periodic_republish() {
        let owner = [1; 32];
        let other = [2; 32];
        let document = IdentityDocument {
            node_id: owner,
            master_algo: ALGO_ED25519,
            master_pubkey: vec![3; 32],
            issued_at_unix: 1,
            valid_until_unix: 2,
            sig_key_idx: 0,
            identity_keys: vec![IdentityKey {
                algo: ALGO_ED25519,
                pubkey: vec![4; 32],
                device_id: [5; 32],
                valid_from_unix: 1,
                valid_until_unix: 2,
                master_sig: vec![6; 64],
            }],
            revoked_devices: Vec::new(),
            document_sig: vec![7; 64],
        };
        let registry = InstanceRegistry {
            node_id: owner,
            reg_version: 1,
            signing_identity_key_idx: 0,
            instances: Vec::new(),
            sig: vec![8; 64],
        };
        let certificate = MlKemKeyCert {
            node_id: owner,
            instance_id: [9; 16],
            mlkem_algo: ALGO_ML_KEM_768,
            mlkem_pubkey: vec![10; ML_KEM_768_EK_LEN],
            ratchet_x25519_pubkey: [11; 32],
            valid_from_unix: 1,
            valid_until_unix: 2,
            cert_version: 1,
            signing_identity_key_idx: 0,
            sig: vec![12; 64],
        };
        let relay_key = RelayKeyRecord {
            node_id: owner,
            relay_kem_algo: RELAY_KEM_ALGO_X25519,
            relay_kem_pk: vec![13; 32],
            valid_from_unix: 1,
            valid_until_unix: 2,
            record_version: 1,
            signing_identity_key_idx: 0,
            sig: vec![14; 64],
        };
        let keypair = generate_keypair(SignatureAlgorithm::Ed25519);
        let directory_entry = veil_anonymity::directory::sign_entry(
            owner,
            [13; 32],
            1_000_000,
            1,
            &keypair.public_key,
            &keypair.private_key,
            SignatureAlgorithm::Ed25519,
        )
        .unwrap();
        for value in [
            document.encode(),
            registry.encode(),
            certificate.encode(),
            relay_key.encode(),
            directory_entry,
        ] {
            assert!(super::is_cached_peer_record(&value, &other, None));
            assert!(!super::is_cached_peer_record(&value, &owner, None));
            assert!(!super::is_cached_peer_record(&value, &other, Some(&owner)));
        }
        assert!(!super::is_cached_peer_record(b"NK", &other, None));
    }

    #[test]
    fn expired_space_discovery_records_are_not_republished() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let valid = SpaceDiscoveryRecord::sign(
            SpaceDiscoveryRoute::Direct([3; 32]),
            [3; 32],
            &key,
            1_000,
            2_000,
            vec![1],
        )
        .to_bytes();
        assert!(NodeRuntime::is_republishable_dht_value_at(&valid, 1_500));
        assert!(!NodeRuntime::is_republishable_dht_value_at(&valid, 2_000));
    }

    #[test]
    fn space_discovery_bucket_republish_keeps_live_holders_after_another_expires() {
        use veil_crypto::space_discovery::merge_space_discovery_sample;
        let first = SpaceDiscoveryRecord::sign(
            SpaceDiscoveryRoute::Search([3; 32]),
            [4; 32],
            &SigningKey::from_bytes(&[9; 32]),
            1_000,
            2_000,
            vec![1],
        )
        .to_bytes();
        let second = SpaceDiscoveryRecord::sign(
            SpaceDiscoveryRoute::Search([3; 32]),
            [4; 32],
            &SigningKey::from_bytes(&[8; 32]),
            1_000,
            3_000,
            vec![2],
        )
        .to_bytes();
        let bucket = merge_space_discovery_sample(Some(&first), &second, 1_500, &[7; 32]).unwrap();
        assert!(NodeRuntime::is_republishable_dht_value_at(&bucket, 2_000));
        assert!(!NodeRuntime::is_republishable_dht_value_at(&bucket, 3_000));
        let mut forged = bucket;
        let end = forged.len() - 1;
        forged[end] ^= 1;
        assert!(!NodeRuntime::is_republishable_dht_value_at(&forged, 1_500));
    }
}
