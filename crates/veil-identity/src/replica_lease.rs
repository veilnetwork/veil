//! A holder can give its own storage lease a calendar date. No such
//! statement can authorize a device, prove UTC, or be used at another holder.
use crate::mlkem_fanout::{verify_mlkem_cert_in_interval, verify_relay_key_in_interval};
use crate::{publication_time::PublicationTimeInterval, verify};
use rand_core::{OsRng, RngCore};
use veil_proto::{
    identity_document::IdentityDocument, mlkem_cert::MlKemKeyCert, relay_key::RelayKeyRecord,
};

/// Both records are portable. Only their storage authorization is scoped
/// to the clock and nonce of a particular holder.
#[derive(Default)]
pub struct LeaseKeys {
    pub kem: Option<MlKemKeyCert>,
    pub relay: Option<RelayKeyRecord>,
}

impl LeaseKeys {
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for bytes in [
            self.kem.as_ref().map(MlKemKeyCert::encode),
            self.relay.as_ref().map(RelayKeyRecord::encode),
        ] {
            let bytes = bytes.unwrap_or_default();
            out.extend_from_slice(&u16::try_from(bytes.len()).ok()?.to_be_bytes());
            out.extend_from_slice(&bytes);
        }
        Some(out)
    }

    fn decode(mut bytes: &[u8]) -> Option<Self> {
        fn take<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
            let len = usize::from(u16::from_be_bytes(input.get(..2)?.try_into().ok()?));
            let (item, tail) = input.get(2..)?.split_at_checked(len)?;
            *input = tail;
            Some(item)
        }
        let kem = take(&mut bytes)?;
        let relay = take(&mut bytes)?;
        if !bytes.is_empty() {
            return None;
        }
        Some(Self {
            kem: if kem.is_empty() {
                None
            } else {
                Some(MlKemKeyCert::decode(kem).ok()?)
            },
            relay: if relay.is_empty() {
                None
            } else {
                Some(RelayKeyRecord::decode(relay).ok()?)
            },
        })
    }

    fn authorized(&self, doc: &IdentityDocument, idx: u16, time: PublicationTimeInterval) -> bool {
        let Some(device) = doc.identity_keys.get(usize::from(idx)) else {
            return false;
        };
        self.kem.as_ref().is_none_or(|cert| {
            cert.signing_identity_key_idx == idx
                && cert.instance_id == device.device_id[..16]
                && verify_mlkem_cert_in_interval(cert, doc, time).is_ok()
        }) && self.relay.as_ref().is_none_or(|record| {
            record.signing_identity_key_idx == idx
                && verify_relay_key_in_interval(record, doc, time).is_ok()
        })
    }
}

pub const PROBE: &[u8] = b"veil/holder-clock/2";
pub const GRANT: &[u8] = b"veil/holder-grant/2";
pub const ACK: &[u8] = b"veil/holder-stored/2";
const DOMAIN: &[u8] = b"veil/identity/holder-lease/v2";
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

    /// Convert a holder's lease to a *local* verification window. Its absolute
    /// offset cancels out: only the signed duration can constrain the exchange.
    /// Anchor before the probe, never at receipt. Round elapsed time outwards
    /// so network delay, sleep, and fractional seconds cannot extend validity.
    pub fn verification_window(
        &self,
        anchor: PublicationTimeInterval,
        elapsed: std::time::Duration,
    ) -> Option<PublicationTimeInterval> {
        let start = u64::from_be_bytes(self.0[128..136].try_into().ok()?);
        let end = u64::from_be_bytes(self.0[136..].try_into().ok()?);
        let span = end.checked_sub(start)?;
        let upper = elapsed
            .as_secs()
            .checked_add(u64::from(elapsed.subsec_nanos() != 0))?;
        if span != LIFETIME || upper >= span || anchor.earliest_unix > anchor.latest_unix {
            return None;
        }
        Some(PublicationTimeInterval {
            earliest_unix: anchor.earliest_unix,
            latest_unix: anchor.latest_unix.checked_add(upper)?,
        })
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        *blake3::hash(&self.0).as_bytes()
    }

    pub(crate) fn signing_bytes(&self, idx: u16, records: &[u8]) -> Vec<u8> {
        [
            DOMAIN,
            self.bytes(),
            &idx.to_be_bytes(),
            blake3::hash(records).as_bytes(),
        ]
        .concat()
    }

    pub(crate) fn matches(&self, doc: &IdentityDocument) -> bool {
        &self.0[64..96] == blake3::hash(&doc.encode()).as_bytes()
    }

    /// Check the device with the verifier's own evidence, independently
    /// of the calendar printed on the lease. Consume the session challenge
    /// before committing a grant. No key is accepted under a sibling proof.
    pub fn verify_keys(
        &self,
        doc: &IdentityDocument,
        time: PublicationTimeInterval,
        proof: &[u8],
    ) -> Option<LeaseKeys> {
        let idx = u16::from_be_bytes(proof.get(..2)?.try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(proof.get(2..4)?.try_into().ok()?));
        let (records, signature) = proof.get(4..)?.split_at_checked(len)?;
        let key = doc.identity_keys.get(usize::from(idx))?;
        if signature.len() > 2048
            || !self.matches(doc)
            || !time.is_covered_by(key.valid_from_unix, key.valid_until_unix)
            || doc
                .revoked_devices
                .iter()
                .any(|r| r.device_id == key.device_id)
        {
            return None;
        }
        verify::verify_identity_document_in_interval(doc, time).ok()?;
        verify::verify_sig_raw(
            key.algo,
            &key.pubkey,
            &self.signing_bytes(idx, records),
            signature,
        )
        .ok()?;
        let keys = LeaseKeys::decode(records)?;
        keys.authorized(doc, idx, time).then_some(keys)
    }

    pub fn verify(
        &self,
        doc: &IdentityDocument,
        time: PublicationTimeInterval,
        proof: &[u8],
    ) -> bool {
        self.verify_keys(doc, time, proof).is_some()
    }
}
