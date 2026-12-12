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
        let Some(time) = self.receive_certificate_time(veil_util::unix_secs_now_u64()) else {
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
