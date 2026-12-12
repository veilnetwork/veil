//! A holder can give its own storage lease a calendar date. No such
//! statement can authorize a device, prove UTC, or be used at another holder.
use crate::{publication_time::PublicationTimeInterval, verify};
use rand_core::{OsRng, RngCore};
use veil_proto::identity_document::IdentityDocument;

pub const PROBE: &[u8] = b"veil/holder-clock/1";
pub const GRANT: &[u8] = b"veil/holder-grant/1";
pub const ACK: &[u8] = b"veil/holder-stored/1";
const DOMAIN: &[u8] = b"veil/identity/holder-lease/v1";
pub const CHALLENGE_LEN: usize = 32 * 4 + 8 + 8;
pub const LIFETIME: u64 = 3600;

#[derive(Clone, Debug)]
pub struct Challenge([u8; CHALLENGE_LEN]);

impl Challenge {
    pub fn issue(
        holder: [u8; 32],
        publisher: [u8; 32],
        digest: [u8; 32],
        now: u64,
    ) -> Option<Self> {
        let mut bytes = [0; CHALLENGE_LEN];
        bytes[..32].copy_from_slice(&holder);
        bytes[32..64].copy_from_slice(&publisher);
        bytes[64..96].copy_from_slice(&digest);
        OsRng.try_fill_bytes(&mut bytes[96..128]).ok()?;
        bytes[128..136].copy_from_slice(&now.to_be_bytes());
        bytes[136..].copy_from_slice(&now.checked_add(LIFETIME)?.to_be_bytes());
        Some(Self(bytes))
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Call only after authenticating the response against the target and
    /// the request ID. Never derive a local calendar from these fields.
    pub fn parse(
        bytes: &[u8],
        holder: &[u8; 32],
        publisher: &[u8; 32],
        digest: &[u8; 32],
    ) -> Option<Self> {
        let b: [u8; CHALLENGE_LEN] = bytes.try_into().ok()?;
        let from = u64::from_be_bytes(b[128..136].try_into().ok()?);
        let until = u64::from_be_bytes(b[136..].try_into().ok()?);
        (&b[..32] == holder
            && &b[32..64] == publisher
            && &b[64..96] == digest
            && from.checked_add(LIFETIME) == Some(until))
        .then_some(Self(b))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        *blake3::hash(&self.0).as_bytes()
    }

    pub(crate) fn signing_bytes(&self, idx: u16) -> Vec<u8> {
        [DOMAIN, self.bytes(), &idx.to_be_bytes()].concat()
    }

    pub(crate) fn matches(&self, doc: &IdentityDocument) -> bool {
        &self.0[64..96] == blake3::hash(&doc.encode()).as_bytes()
    }

    /// Check the device with the verifier's own evidence, independently
    /// of the calendar printed on the lease. The caller must also consume
    /// the original session's one-use challenge before committing a grant.
    pub fn verify(
        &self,
        doc: &IdentityDocument,
        time: PublicationTimeInterval,
        proof: &[u8],
    ) -> bool {
        let Some(idx) = proof
            .get(..2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_be_bytes)
        else {
            return false;
        };
        if proof.len() > 2050
            || !self.matches(doc)
            || verify::verify_identity_document_in_interval(doc, time).is_err()
        {
            return false;
        }
        let Some(key) = doc.identity_keys.get(usize::from(idx)) else {
            return false;
        };
        time.is_covered_by(key.valid_from_unix, key.valid_until_unix)
            && !doc
                .revoked_devices
                .iter()
                .any(|r| r.device_id == key.device_id)
            && verify::verify_sig_raw(key.algo, &key.pubkey, &self.signing_bytes(idx), &proof[2..])
                .is_ok()
    }
}
