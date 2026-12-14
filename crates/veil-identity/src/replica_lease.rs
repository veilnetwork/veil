//! A holder can give its own storage lease a calendar date. No such
//! statement can authorize a device, prove UTC, or be used at another holder.
use crate::mlkem_fanout::{verify_mlkem_cert_in_interval, verify_relay_key_in_interval};
use crate::{publication_time::PublicationTimeInterval, verify};
use rand_core::{OsRng, RngCore};
use std::time::Duration;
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

/// A single holder's certificate projected onto the client's elapsed clock.
/// Signed offsets allow the beginning to fall before local boot or Unix zero.
/// This cannot be turned into shared publication-time evidence.
#[derive(Debug)]
pub struct HolderValidity {
    received: Duration,
    local_at_receive: i128,
    from: i128,
    until: i128,
}

impl HolderValidity {
    fn project(
        holder_now: u64,
        valid_from: u64,
        valid_until: u64,
        local_at_send: u64,
        sent: Duration,
        received: Duration,
    ) -> Option<Self> {
        // The signed sample was made somewhere between send and receipt.
        // Use the latest possible start and earliest possible expiry.
        let transit = i128::try_from(received.checked_sub(sent)?.as_nanos()).ok()?;
        let ns = |s: u64| i128::from(s) * 1_000_000_000;
        let local_at_receive = ns(local_at_send) + transit;
        let from = local_at_receive + ns(valid_from) - ns(holder_now);
        let until = ns(local_at_send) + ns(valid_until) - ns(holder_now);
        (from < until).then_some(Self {
            received,
            local_at_receive,
            from,
            until,
        })
    }

    /// The caller checks the signature and session separately. The expiry
    /// boundary is exclusive. No later calendar reading can move the bounds.
    pub fn valid_at(&self, elapsed_now: Duration) -> bool {
        let Some(age) = elapsed_now.checked_sub(self.received) else {
            return false;
        };
        let now = self.local_at_receive + age.as_nanos() as i128;
        self.from <= now && now < self.until
    }
}

/// Projection of the signed identity and device windows for one placement.
/// This is created by the publisher, after checking the master signatures.
/// The verifier's original elapsed deadline remains a hard upper bound.
#[derive(Debug)]
pub struct DocumentValidity {
    binding: [u8; 96],
    holder_from: i128,
    holder_until: i128,
    original: HolderValidity,
}

impl DocumentValidity {
    pub fn valid_at(&self, elapsed: Duration) -> bool {
        self.original.valid_at(elapsed)
    }

    pub fn recheck(&self, sample: &Challenge, sent: Duration, received: Duration) -> bool {
        if self.binding != sample.0[..96] || !self.valid_at(received) {
            return false;
        }
        let Some(delay) = received.checked_sub(sent) else {
            return false;
        };
        let observed = i128::from(sample.holder_now());
        self.holder_from <= observed
            && observed + i128::from(delay.as_secs()) + i128::from(delay.subsec_nanos() != 0)
                < self.holder_until
    }
}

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

    fn holder_now(&self) -> u64 {
        u64::from_be_bytes(self.0[128..136].try_into().unwrap())
    }

    /// Translate the intersection of the document, document signer and
    /// publishing device validity periods into this holder's coordinates.
    /// No offset from the holder is applied to an unverified document.
    pub fn verified_document_window(
        &self,
        doc: &IdentityDocument,
        proof: &[u8],
        anchor: u64,
        sent: Duration,
        received: Duration,
        budget: Duration,
    ) -> Option<DocumentValidity> {
        if received.checked_sub(sent)? >= budget {
            return None;
        }
        let window = self.verification_window(anchor.into(), budget)?;
        self.verify_keys(doc, window, proof)?;
        let idx = u16::from_be_bytes(proof.get(..2)?.try_into().ok()?);
        let mut from = doc.issued_at_unix;
        let mut until = doc.valid_until_unix;
        for signer in [doc.sig_key_idx, idx] {
            let device = doc.identity_keys.get(usize::from(signer))?;
            from = from.max(device.valid_from_unix);
            until = until.min(device.valid_until_unix);
        }
        if from > anchor || window.latest_unix >= until {
            return None;
        }
        let offset = i128::from(self.holder_now()) - i128::from(anchor);
        let original = HolderValidity::project(anchor, from, until, anchor, sent, sent)?;
        Some(DocumentValidity {
            binding: self.0[..96].try_into().ok()?,
            holder_from: i128::from(from) + offset,
            holder_until: i128::from(until) + offset,
            original,
        })
    }

    /// A legacy document has no holder ID. When there is no independent
    /// calendar, ask only whether this exact placement fits the holder's
    /// interval. The result cannot be used as time evidence for any other
    /// verifier. The holder still checks everything on its own clock.
    pub fn placement_window(
        &self,
        doc: &IdentityDocument,
        proof: &[u8],
        local: u64,
        exchange: std::ops::Range<Duration>,
        budget: Duration,
        previous: Option<&DocumentValidity>,
    ) -> Option<DocumentValidity> {
        let sent = exchange.start;
        let received = exchange.end;
        let at = self.holder_now();
        let mut grant = self.verified_document_window(doc, proof, at, sent, received, budget)?;
        let from = u64::try_from(grant.holder_from).ok()?;
        let until = u64::try_from(grant.holder_until).ok()?;
        let mut bounds = HolderValidity::project(at, from, until, local, sent, received)?;
        // When our own calendar is also inside the signed window, take
        // the earlier expiry. Never revive or extend a previous receipt
        // for this holder and document, even across a session reconnect.
        if (from..until).contains(&local) {
            bounds.until = bounds.until.min(i128::from(until) * 1_000_000_000);
        }
        if let Some(old) = previous.filter(|old| old.binding == grant.binding) {
            if !old.recheck(self, sent, received) {
                return None;
            }
            let age = received.checked_sub(old.original.received)?;
            let remaining =
                old.original.until - old.original.local_at_receive - age.as_nanos() as i128;
            bounds.until = bounds.until.min(bounds.local_at_receive + remaining);
        }
        grant.original = bounds;
        grant.valid_at(received).then_some(grant)
    }

    /// The authenticated PROBE response carries the holder's issue time.
    /// The certificate being checked may have been issued earlier, but must
    /// name exactly this holder, publisher and document. Never project a
    /// portable credential using an arbitrary DHT replica's clock.
    pub fn local_validity(
        &self,
        certificate: &Challenge,
        local_at_send: u64,
        sent: Duration,
        received: Duration,
    ) -> Option<HolderValidity> {
        if self.0[..96] != certificate.0[..96] {
            return None;
        }
        let timestamp = |b: &[u8]| u64::from_be_bytes(b.try_into().unwrap());
        HolderValidity::project(
            timestamp(&self.0[128..136]),
            timestamp(&certificate.0[128..136]),
            timestamp(&certificate.0[136..]),
            local_at_send,
            sent,
            received,
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    fn t(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn both_bounds_shift_and_elapsed_time_survives_wall_clock_changes() {
        let projected = HolderValidity::project(4000, 3500, 4500, 1000, t(7), t(7)).unwrap();
        assert_eq!(
            (projected.from, projected.until),
            (500_000_000_000, 1_500_000_000_000)
        );
        assert!(projected.valid_at(t(7)));
        assert!(projected.valid_at(t(506)));
        assert!(!projected.valid_at(t(507)));
        assert!(!projected.valid_at(t(6)));
        let ahead = HolderValidity::project(1000, 500, 1500, 4000, t(0), t(0)).unwrap();
        assert_eq!(
            (ahead.from, ahead.until),
            (3_500_000_000_000, 4_500_000_000_000)
        );
    }

    #[test]
    fn future_expired_and_delayed_windows_are_conservative() {
        let future = HolderValidity::project(4000, 4001, 4010, 1000, t(5), t(7)).unwrap();
        assert!(!future.valid_at(t(7)));
        assert!(future.valid_at(t(8)));
        assert!(!future.valid_at(t(15)));
        assert!(
            !HolderValidity::project(4501, 3500, 4500, 1000, t(0), t(0))
                .unwrap()
                .valid_at(t(0))
        );
        assert!(HolderValidity::project(4000, 4500, 3500, 1000, t(0), t(0)).is_none());
        assert!(HolderValidity::project(4000, 3500, 4500, 1000, t(5), t(4)).is_none());
        let near_zero = HolderValidity::project(u64::MAX - 2, 1, u64::MAX, 1, t(0), t(0)).unwrap();
        assert!(near_zero.valid_at(t(1)));
        assert!(!near_zero.valid_at(t(2)));
    }

    #[test]
    fn existing_grant_uses_its_own_holders_sample_only() {
        let grant = Challenge::issue([1; 32], [2; 32], [3; 32], 3500).unwrap();
        let sample = Challenge::issue([1; 32], [2; 32], [3; 32], 4000).unwrap();
        let valid = sample.local_validity(&grant, 1000, t(0), t(1)).unwrap();
        assert!(valid.valid_at(t(3099)));
        assert!(!valid.valid_at(t(3100)));
        for (h, p, d) in [(9, 2, 3), (1, 9, 3), (1, 2, 9)] {
            let other = Challenge::issue([h; 32], [p; 32], [d; 32], 4000).unwrap();
            assert!(other.local_validity(&grant, 1000, t(0), t(1)).is_none());
        }
    }
}
