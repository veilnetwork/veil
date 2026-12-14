//! Keep verified revocations when an offline device republishes an old record.
//! This is replica arbitration; recipients still verify their own durable floor.
use super::FrameDispatcher;
use veil_proto::identity_document::{IDENTITY_DOCUMENT_MAGIC, IdentityDocument};

impl FrameDispatcher {
    pub(crate) fn mirror_discovery_value(&self, key: [u8; 32], value: Vec<u8>) {
        if value.get(..2) == Some(&veil_crypto::space_discovery::SPACE_DISCOVERY_DHT_MAGIC[..]) {
            self.dht
                .store_space_discovery_sample(key, &value, veil_dht::store::ORIGIN_INTERNAL);
        } else if value.get(..2) == Some(&IDENTITY_DOCUMENT_MAGIC[..]) {
            // Reading an identical replica is not a storage renewal. In
            // particular, do not move its byte charge to the internal bucket.
            if self.dht.get_local(&key).as_deref() != Some(value.as_slice()) {
                self.store_discovery_value(key, value, veil_dht::store::ORIGIN_INTERNAL);
            }
        } else {
            self.dht.store_local(key, value);
        }
    }

    pub(crate) fn store_discovery_value(
        &self,
        key: [u8; 32],
        value: Vec<u8>,
        origin: [u8; 32],
    ) -> bool {
        self.store_discovery_value_with_age(key, value, origin, None)
    }

    pub(crate) fn store_discovery_value_with_age(
        &self,
        key: [u8; 32],
        value: Vec<u8>,
        origin: [u8; 32],
        age_ms: Option<u32>,
    ) -> bool {
        if value.get(..2) != Some(&IDENTITY_DOCUMENT_MAGIC[..]) {
            return match age_ms {
                None => self.dht.store_with_origin(key, value, origin),
                Some(_) => self
                    .dht
                    .store_with_age_if(key, value, origin, age_ms, |_| true),
            };
        }
        // The DHT retains bytes by local elapsed age. Authority to use
        // those bytes follows the same policy as live packet verification.
        let Some(time) = self.receive_certificate_time(veil_identity::certificate_clock::now())
        else {
            return false;
        };
        let Ok(incoming) = IdentityDocument::decode(&value) else {
            return false;
        };
        if IdentityDocument::dht_key(&incoming.node_id) != key
            || veil_identity::verify::verify_identity_document_in_interval(&incoming, time).is_err()
        {
            return false;
        }
        // Verify outside the DHT mutex. Commit against the exact bytes read,
        // so two concurrent stores cannot both beat an older snapshot and then
        // let the last writer erase the first writer's revocations.
        for _ in 0..3 {
            let current = self.dht.get_local(&key);
            if origin == veil_dht::store::ORIGIN_INTERNAL && current.as_ref() == Some(&value) {
                return true;
            }
            if let Some(previous) = current
                .as_deref()
                .and_then(|bytes| IdentityDocument::decode(bytes).ok())
                .filter(|doc| doc.node_id == incoming.node_id)
                .filter(|doc| {
                    veil_identity::verify::verify_identity_document(
                        doc,
                        time.latest_unix.min(doc.valid_until_unix),
                    )
                    .is_ok()
                })
                && (incoming.issued_at_unix < previous.issued_at_unix
                    || previous.revoked_devices.iter().any(|revoked| {
                        !incoming
                            .revoked_devices
                            .iter()
                            .any(|r| r.device_id == revoked.device_id)
                    }))
            {
                return false;
            }
            if self
                .dht
                .store_with_age_if(key, value.clone(), origin, age_ms, |live| {
                    live == current.as_deref()
                })
            {
                // This is also a live authorization update, not just DHT
                // placement. Apply the already verified local document now:
                // waiting for another app packet leaves native/host device
                // proofs stale while the new revocation is already stored.
                // The CAS released the DHT lock before invoking the callback.
                self.revalidate_peer_certificate(&incoming.node_id);
                return true;
            }
            if self.dht.get_local(&key) == current {
                return false; // quota/cap refusal, rather than a racing writer
            }
        }
        false
    }
}

impl FrameDispatcher {
    /// A storage receipt is useful only on this connection, for the exact
    /// signed bytes. A missing replica must also pass ordinary admission.
    pub(crate) fn holder_lease_reply(&self, peer: [u8; 32], request: &[u8]) -> Option<Vec<u8>> {
        use veil_identity::replica_lease::{ACK, CHALLENGE_LEN, Challenge, GRANT, PROBE};
        use veil_util::wlock;
        let registry = self.session_tx_registry.as_ref()?;
        if let Some(query) = request.strip_prefix(PROBE) {
            let key = query.get(..32)?.try_into().ok()?;
            let digest: [u8; 32] = query.get(32..)?.try_into().ok()?;
            let missing = !self
                .dht
                .peek_value(&key)
                .is_some_and(|v| blake3::hash(&v).as_bytes() == &digest);
            let clock = Challenge::issue(
                self.local_node_id,
                peer,
                digest,
                veil_identity::certificate_clock::now(),
            )?;
            wlock!(registry).issue_lease_challenge(&peer, clock.fingerprint())?;
            return Some([PROBE, &[u8::from(missing)], clock.bytes()].concat());
        }
        let grant = request.strip_prefix(GRANT)?;
        let key: [u8; 32] = grant.get(..32)?.try_into().ok()?;
        let challenge = grant.get(32..32 + CHALLENGE_LEN)?;
        let rest = grant.get(32 + CHALLENGE_LEN..)?;
        let n = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
        let proof = rest.get(2 + n..)?;
        let bytes = if n == 0 {
            self.dht.peek_value(&key)?
        } else {
            rest.get(2..2 + n)?.to_vec()
        };
        let clock = Challenge::parse(
            challenge,
            &self.local_node_id,
            &peer,
            blake3::hash(&bytes).as_bytes(),
        )?;
        let age_ms = wlock!(registry).consume_lease_challenge(&peer, clock.fingerprint())?;
        let doc = IdentityDocument::decode(&bytes).ok()?;
        let local = veil_identity::certificate_clock::now();
        // An offline witness set cannot promote a replica to live authority.
        // A holder can still serve the bytes on its own clock in an empty slot.
        let evidence = match &self.crypto.publication_time {
            Some(source) => source.cached_interval(),
            None => Some(local.into()),
        };
        let time = evidence.unwrap_or_else(|| local.into());
        if key != IdentityDocument::dht_key(&doc.node_id) {
            return None;
        }
        let keys = clock.verify_keys(&doc, time, proof)?;
        if n != 0 && self.dht.peek_value(&key).as_ref() != Some(&bytes) {
            let mut canonical = None;
            let origin = self
                .validate_store_value_capturing_key(&bytes, false, &mut canonical)
                .ok()?;
            if !self.canonical_key_binds(canonical, &bytes, &key) {
                return None;
            }
            let admitted = if evidence.is_some() {
                self.store_discovery_value_with_age(key, bytes.clone(), origin, Some(age_ms))
            } else {
                // No displacement, floor update, or live revalidation.
                self.dht
                    .store_with_age_if(key, bytes.clone(), origin, Some(age_ms), |prev| {
                        prev.is_none()
                    })
            };
            if !admitted {
                return None;
            }
        }
        if !self.dht.renew_replica(&key, &bytes, age_ms) {
            return None;
        }
        let records = [
            keys.kem.map(|cert| {
                (
                    veil_proto::mlkem_cert::MlKemKeyCert::dht_key(&cert.node_id, &cert.instance_id),
                    cert.encode(),
                )
            }),
            keys.relay.map(|record| {
                (
                    veil_proto::relay_key::RelayKeyRecord::dht_key(&record.node_id),
                    record.encode(),
                )
            }),
        ];
        for (slot, value) in records.into_iter().flatten() {
            let present = self.dht.peek_value(&slot).as_ref() == Some(&value);
            let mut canonical = None;
            let origin = self
                .validate_store_value_capturing_key(&value, present, &mut canonical)
                .ok()?;
            if !self.canonical_key_binds(canonical, &value, &slot)
                || !self
                    .dht
                    .lease_child((&key, &bytes), slot, value, origin, age_ms)
            {
                return None;
            }
        }
        Some([ACK, &clock.fingerprint()].concat())
    }
}
