//! Short-lived calendar evidence from three explicitly pinned witnesses.
//! Each witness must keep its UTC clock within the accuracy it signs.

use std::time::Duration;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use veil_util::suspend_clock;

pub const TIME_QUERY_BYTES: usize = 64;
pub const TIME_REPLY_BYTES: usize = 106;
pub const MAX_WITNESS_ERROR_SECS: u16 = 3;
const RESPONSE_DEADLINE: Duration = Duration::from_secs(8);
const FRESH_EVIDENCE_AGE: Duration = Duration::from_secs(30);
const MAX_EVIDENCE_AGE: Duration = Duration::from_secs(10 * 60);
// Allow 1 ms of elapsed-clock error per second (1,000 ppm), rounded
// outwards to whole UTC seconds, for the short witness-outage window.
const ELAPSED_SECS_PER_DRIFT_SEC: u64 = 1_000;
pub(crate) const MAX_INTERVAL_SECS: u64 = 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PublicationTimeError {
    #[error("the publication time keys must name three distinct strong authorities")]
    InvalidWitnesses,
    #[error("the publication time challenge could not be generated")]
    RandomSource,
    #[error("the suspend-inclusive elapsed clock is unavailable or regressed")]
    ElapsedClock,
    #[error("no fresh publication time quorum is available")]
    NoQuorum,
    #[error("the publication time evidence has expired")]
    Expired,
    #[error("the publication time interval is outside the supported range")]
    CalendarRange,
}

/// Conservative endpoints in integer Unix seconds. Issuers can anchor
/// issuance and lifetime to the lower endpoint. Verifiers must also check
/// expiration at the upper endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationTimeInterval {
    pub earliest_unix: u64,
    pub latest_unix: u64,
}

impl PublicationTimeInterval {
    pub fn is_covered_by(self, valid_from: u64, valid_until: u64) -> bool {
        valid_from <= self.earliest_unix
            && self.earliest_unix <= self.latest_unix
            && self.latest_unix <= valid_until
    }

    fn overlaps(self, other: Self) -> bool {
        self.earliest_unix <= other.latest_unix && other.earliest_unix <= self.latest_unix
    }

    fn cover(self, other: Self) -> Self {
        Self {
            earliest_unix: self.earliest_unix.min(other.earliest_unix),
            latest_unix: self.latest_unix.max(other.latest_unix),
        }
    }
}

impl From<u64> for PublicationTimeInterval {
    fn from(now_unix: u64) -> Self {
        Self {
            earliest_unix: now_unix,
            latest_unix: now_unix,
        }
    }
}

pub struct PublicationTimeQuery {
    keys: [VerifyingKey; 3],
    wire: [u8; TIME_QUERY_BYTES],
    started: Duration,
    responses: [WitnessResponse; 3],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WitnessResponse {
    Missing,
    Signed { unix: u64, error_secs: u16 },
    Conflicting,
}

impl PublicationTimeQuery {
    pub(crate) fn validate_keys(keys: [[u8; 32]; 3]) -> Result<(), PublicationTimeError> {
        Self::parse_keys(keys).map(|_| ())
    }

    /// Begin a fresh query scoped to the publication network. The three
    /// independently configured public keys are the complete trust set.
    pub fn begin(network: [u8; 32], keys: [[u8; 32]; 3]) -> Result<Self, PublicationTimeError> {
        let mut nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| PublicationTimeError::RandomSource)?;
        Self::begin_at(network, keys, nonce, elapsed_now()?)
    }

    fn begin_at(
        network: [u8; 32],
        keys: [[u8; 32]; 3],
        nonce: [u8; 32],
        started: Duration,
    ) -> Result<Self, PublicationTimeError> {
        let mut wire = [0; TIME_QUERY_BYTES];
        wire[..32].copy_from_slice(&network);
        wire[32..].copy_from_slice(&nonce);
        Ok(Self {
            keys: Self::parse_keys(keys)?,
            wire,
            started,
            responses: [WitnessResponse::Missing; 3],
        })
    }

    fn parse_keys(keys: [[u8; 32]; 3]) -> Result<[VerifyingKey; 3], PublicationTimeError> {
        fn parse(bytes: &[u8; 32]) -> Result<VerifyingKey, PublicationTimeError> {
            let key = VerifyingKey::from_bytes(bytes)
                .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
            let point = key.to_edwards();
            if key.is_weak() || !point.is_torsion_free() || point.compress().to_bytes() != *bytes {
                return Err(PublicationTimeError::InvalidWitnesses);
            }
            Ok(key)
        }
        let [a, b, c] = keys;
        if a == b || a == c || b == c {
            return Err(PublicationTimeError::InvalidWitnesses);
        }
        Ok([parse(&a)?, parse(&b)?, parse(&c)?])
    }

    pub fn request(&self) -> &[u8; TIME_QUERY_BYTES] {
        &self.wire
    }

    /// Observe at most one consistent statement per pinned key. An
    /// authentic conflicting statement disqualifies that key for this query.
    pub fn observe(&mut self, reply: &[u8; TIME_REPLY_BYTES]) -> bool {
        let Some(index) = self
            .keys
            .iter()
            .position(|key| key.as_bytes() == &reply[..32])
        else {
            return false;
        };
        let unix = u64::from_be_bytes(reply[32..40].try_into().unwrap());
        let error_secs = u16::from_be_bytes(reply[40..42].try_into().unwrap());
        let signature = Signature::from_bytes(reply[42..].try_into().unwrap());
        let key = &self.keys[index];
        if unix <= u64::from(error_secs)
            || error_secs > MAX_WITNESS_ERROR_SECS
            || unix
                .checked_add(
                    u64::from(error_secs)
                        + 1
                        + RESPONSE_DEADLINE.as_secs()
                        + MAX_EVIDENCE_AGE.as_secs(),
                )
                .is_none()
            || key
                .verify_strict(&signing_message(&self.wire, unix, error_secs), &signature)
                .is_err()
        {
            return false;
        }
        let candidate = WitnessResponse::Signed { unix, error_secs };
        let slot = &mut self.responses[index];
        if *slot != WitnessResponse::Missing && *slot != candidate {
            *slot = WitnessResponse::Conflicting;
            return false;
        }
        *slot = candidate;
        true
    }

    pub fn finish(self) -> Result<VerifiedPublicationTime, PublicationTimeError> {
        self.try_finish()
    }

    pub(crate) fn try_finish(&self) -> Result<VerifiedPublicationTime, PublicationTimeError> {
        self.finish_at(elapsed_now()?)
    }

    /// One pinned reply can date a new master signature. Never promote
    /// that reply to VerifiedPublicationTime, including on retry.
    pub(crate) fn initial_interval(&self) -> Result<PublicationTimeInterval, PublicationTimeError> {
        self.initial_interval_at(elapsed_now()?)
    }

    fn initial_interval_at(
        &self,
        observed: Duration,
    ) -> Result<PublicationTimeInterval, PublicationTimeError> {
        let intervals = self.intervals_at(observed)?;
        if self
            .responses
            .iter()
            .filter(|r| **r != WitnessResponse::Missing)
            .count()
            != 1
        {
            return Err(PublicationTimeError::NoQuorum);
        }
        intervals
            .into_iter()
            .flatten()
            .next()
            .ok_or(PublicationTimeError::NoQuorum)
    }

    fn intervals_at(
        &self,
        observed: Duration,
    ) -> Result<[Option<PublicationTimeInterval>; 3], PublicationTimeError> {
        let age = observed
            .checked_sub(self.started)
            .ok_or(PublicationTimeError::ElapsedClock)?;
        if age > RESPONSE_DEADLINE {
            return Err(PublicationTimeError::NoQuorum);
        }
        let mut intervals = [None; 3];
        for (interval, response) in intervals.iter_mut().zip(self.responses) {
            if let WitnessResponse::Signed { unix, error_secs } = response {
                let error = u64::from(error_secs);
                let latest = unix
                    .checked_add(error + 1 + ceil_seconds(age))
                    .ok_or(PublicationTimeError::CalendarRange)?;
                *interval = Some(PublicationTimeInterval {
                    earliest_unix: unix - error,
                    latest_unix: latest,
                });
            }
        }
        Ok(intervals)
    }

    fn finish_at(
        &self,
        observed: Duration,
    ) -> Result<VerifiedPublicationTime, PublicationTimeError> {
        let intervals = self.intervals_at(observed)?;
        // Every overlapping pair includes an honest witness when at most
        // one key misbehaves. The outside bounds of any such pair preserve
        // the honest witness's uncertainty. Use the tightest pair, so an
        // outlying third reply cannot widen an already available quorum.
        let mut agreed: Option<PublicationTimeInterval> = None;
        for (i, a) in intervals.iter().enumerate() {
            let Some(a) = *a else { continue };
            for b in intervals[i + 1..].iter().flatten().copied() {
                if a.overlaps(b) {
                    let pair = a.cover(b);
                    if agreed.is_none_or(|prior| {
                        pair.latest_unix - pair.earliest_unix
                            < prior.latest_unix - prior.earliest_unix
                    }) {
                        agreed = Some(pair);
                    }
                }
            }
        }
        let interval = agreed.ok_or(PublicationTimeError::NoQuorum)?;
        if interval.latest_unix - interval.earliest_unix > MAX_INTERVAL_SECS {
            return Err(PublicationTimeError::NoQuorum);
        }
        Ok(VerifiedPublicationTime { interval, observed })
    }
}

/// Evidence is usable only against this process's suspend-inclusive clock.
pub struct VerifiedPublicationTime {
    pub(crate) interval: PublicationTimeInterval,
    pub(crate) observed: Duration,
}

impl VerifiedPublicationTime {
    pub fn current_interval(&self) -> Result<PublicationTimeInterval, PublicationTimeError> {
        self.interval_at(elapsed_now()?)
    }

    /// Bounds that cover the entire requested period on the elapsed clock.
    /// The upper bound and the holdover allowance come from the end of the
    /// period, so a host can reuse the interval without extending the sample.
    pub fn interval_for(
        &self,
        horizon: Duration,
    ) -> Result<PublicationTimeInterval, PublicationTimeError> {
        self.interval_for_at(elapsed_now()?, horizon)
    }

    fn interval_for_at(
        &self,
        now: Duration,
        horizon: Duration,
    ) -> Result<PublicationTimeInterval, PublicationTimeError> {
        let end = now
            .checked_add(horizon)
            .ok_or(PublicationTimeError::ElapsedClock)?;
        let latest_unix = self.interval_at(end)?.latest_unix;
        let start_age = now
            .checked_sub(self.observed)
            .ok_or(PublicationTimeError::ElapsedClock)?;
        let end_age = end - self.observed;
        let earliest_unix = self
            .interval
            .earliest_unix
            .checked_add(start_age.as_secs())
            .ok_or(PublicationTimeError::CalendarRange)?
            .saturating_sub(holdover_drift(end_age));
        Ok(PublicationTimeInterval {
            earliest_unix,
            latest_unix,
        })
    }

    /// Refresh with the original cadence even though the same sample can
    /// cover a short outage. A refresh attempt cannot extend that deadline.
    pub(crate) fn fresh_for(&self, horizon: Duration) -> bool {
        let Ok(now) = elapsed_now() else {
            return false;
        };
        self.fresh_for_at(now, horizon)
    }

    fn fresh_for_at(&self, now: Duration, horizon: Duration) -> bool {
        if now < self.observed {
            return false;
        }
        let projected = now.saturating_add(horizon);
        projected
            .checked_sub(self.observed)
            .is_some_and(|age| age <= FRESH_EVIDENCE_AGE)
            && self.interval_at(projected).is_ok()
    }

    pub(crate) fn interval_at(
        &self,
        now: Duration,
    ) -> Result<PublicationTimeInterval, PublicationTimeError> {
        let age = now
            .checked_sub(self.observed)
            .ok_or(PublicationTimeError::ElapsedClock)?;
        if age > MAX_EVIDENCE_AGE {
            return Err(PublicationTimeError::Expired);
        }
        // The fresh interval already rounds both the witness's reading and
        // the elapsed projection. Widen it additionally during holdover.
        let drift = holdover_drift(age);
        Ok(PublicationTimeInterval {
            earliest_unix: self
                .interval
                .earliest_unix
                .checked_add(age.as_secs())
                .ok_or(PublicationTimeError::CalendarRange)?
                .saturating_sub(drift),
            latest_unix: self
                .interval
                .latest_unix
                .checked_add(ceil_seconds(age) + drift)
                .ok_or(PublicationTimeError::CalendarRange)?,
        })
    }
}

fn holdover_drift(age: Duration) -> u64 {
    if age > FRESH_EVIDENCE_AGE {
        ceil_seconds(age).div_ceil(ELAPSED_SECS_PER_DRIFT_SEC)
    } else {
        0
    }
}

/// The witness supplies its calibrated Unix seconds and outward rounding
/// error, and answers only for its configured publication network.
pub fn sign_publication_time(
    request: &[u8; TIME_QUERY_BYTES],
    network: &[u8; 32],
    key: &SigningKey,
    unix: u64,
    error_secs: u16,
) -> Option<[u8; TIME_REPLY_BYTES]> {
    if &request[..32] != network
        || error_secs > MAX_WITNESS_ERROR_SECS
        || unix <= u64::from(error_secs)
    {
        return None;
    }
    let signature = key.sign(&signing_message(request, unix, error_secs));
    let mut reply = [0; TIME_REPLY_BYTES];
    reply[..32].copy_from_slice(key.verifying_key().as_bytes());
    reply[32..40].copy_from_slice(&unix.to_be_bytes());
    reply[40..42].copy_from_slice(&error_secs.to_be_bytes());
    reply[42..].copy_from_slice(&signature.to_bytes());
    Some(reply)
}

fn signing_message(request: &[u8; TIME_QUERY_BYTES], unix: u64, error_secs: u16) -> [u8; 32] {
    let mut message = blake3::Hasher::new_derive_key("veil/identity/publication-time/v1");
    message.update(request);
    message.update(&unix.to_be_bytes());
    message.update(&error_secs.to_be_bytes());
    *message.finalize().as_bytes()
}

fn elapsed_now() -> Result<Duration, PublicationTimeError> {
    suspend_clock::sample()
        .map(|sample| sample.including_suspend)
        .ok_or(PublicationTimeError::ElapsedClock)
}

fn ceil_seconds(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: [u8; 32] = [9; 32];
    const UNIX: u64 = 1_800_000_000;
    const START: Duration = Duration::from_secs(10);

    fn setup() -> ([SigningKey; 3], [[u8; 32]; 3]) {
        let signers = [1, 2, 3].map(|n| SigningKey::from_bytes(&[n; 32]));
        let keys = signers.each_ref().map(|key| key.verifying_key().to_bytes());
        (signers, keys)
    }

    fn reply(query: &PublicationTimeQuery, key: &SigningKey, unix: u64) -> [u8; TIME_REPLY_BYTES] {
        sign_publication_time(query.request(), &NETWORK, key, unix, 1).unwrap()
    }

    #[test]
    fn two_concordant_replies_establish_conservative_time_despite_an_outlier() {
        let (signers, keys) = setup();
        let mut query = PublicationTimeQuery::begin_at(NETWORK, keys, [1; 32], START).unwrap();
        for (i, time) in [UNIX, UNIX + 1, UNIX + 10 * 365 * 86_400]
            .into_iter()
            .enumerate()
        {
            assert!(query.observe(&reply(&query, &signers[i], time)));
        }
        let observed = START + Duration::from_millis(2100);
        let time = query.finish_at(observed).unwrap();
        assert_eq!(
            time.interval_at(observed + Duration::from_millis(2300))
                .unwrap(),
            PublicationTimeInterval {
                earliest_unix: UNIX + 1,
                latest_unix: UNIX + 9,
            },
        );
        assert_eq!(
            time.interval_at(observed - Duration::from_secs(1)),
            Err(PublicationTimeError::ElapsedClock)
        );
        assert_eq!(
            time.interval_at(observed + MAX_EVIDENCE_AGE + Duration::from_millis(1)),
            Err(PublicationTimeError::Expired)
        );
    }

    #[test]
    fn holdover_widens_both_sides_of_the_certificate_check() {
        let time = VerifiedPublicationTime {
            interval: PublicationTimeInterval {
                earliest_unix: UNIX,
                latest_unix: UNIX + 2,
            },
            observed: START,
        };
        let just_after_refresh = time.interval_at(START + Duration::from_secs(31)).unwrap();
        assert_eq!(just_after_refresh.earliest_unix, UNIX + 30);
        assert_eq!(just_after_refresh.latest_unix, UNIX + 34);
        assert!(just_after_refresh.is_covered_by(UNIX + 30, UNIX + 34));
        assert!(!just_after_refresh.is_covered_by(UNIX + 31, UNIX + 34));
        assert!(!just_after_refresh.is_covered_by(UNIX + 30, UNIX + 33));
        assert!(time.interval_at(START + MAX_EVIDENCE_AGE).is_ok());
    }

    #[test]
    fn host_window_covers_holdover_and_cannot_extend_the_original_evidence() {
        let time = VerifiedPublicationTime {
            interval: PublicationTimeInterval {
                earliest_unix: UNIX - 1,
                latest_unix: UNIX + 1,
            },
            observed: START,
        };
        // A look-ahead must not hide a regression in the elapsed clock.
        assert!(!time.fresh_for_at(START - Duration::from_secs(1), Duration::from_secs(5)));
        assert!(time.fresh_for_at(START, Duration::from_secs(5)));
        let start = START + FRESH_EVIDENCE_AGE - Duration::from_millis(100);
        let horizon = Duration::from_secs(2);
        let window = time.interval_for_at(start, horizon).unwrap();
        for offset in [Duration::ZERO, Duration::from_millis(200), horizon] {
            let interval = time.interval_at(start + offset).unwrap();
            assert!(interval.is_covered_by(window.earliest_unix, window.latest_unix));
        }
        assert_eq!(
            time.interval_for_at(START + MAX_EVIDENCE_AGE, horizon),
            Err(PublicationTimeError::Expired),
        );
    }

    #[test]
    fn one_pinned_reply_dates_only_initial_issuance_within_the_original_deadline() {
        let (signers, keys) = setup();
        for index in 0..3 {
            let mut query = PublicationTimeQuery::begin_at(NETWORK, keys, [1; 32], START).unwrap();
            assert!(query.initial_interval_at(START).is_err());
            assert!(query.observe(&reply(&query, &signers[index], UNIX)));
            let interval = query.initial_interval_at(START).unwrap();
            assert!(interval.earliest_unix <= UNIX && interval.latest_unix >= UNIX);
            assert!(query.finish_at(START).is_err());
            assert!(
                query
                    .initial_interval_at(START + RESPONSE_DEADLINE + Duration::from_millis(1))
                    .is_err()
            );
            assert!(query.observe(&reply(&query, &signers[(index + 1) % 3], UNIX + 86400)));
            assert!(query.initial_interval_at(START).is_err());
            assert!(!query.observe(&reply(&query, &signers[index], UNIX + 1)));
            assert!(query.initial_interval_at(START).is_err());
        }
    }

    #[test]
    fn only_a_current_matching_quorum_can_produce_time() {
        let (signers, keys) = setup();
        let mut query = PublicationTimeQuery::begin_at(NETWORK, keys, [1; 32], START).unwrap();
        let previous = PublicationTimeQuery::begin_at(NETWORK, keys, [2; 32], START).unwrap();
        let other_network = [8; 32];
        let other = PublicationTimeQuery::begin_at(other_network, keys, [1; 32], START).unwrap();
        let other_reply =
            sign_publication_time(other.request(), &other_network, &signers[0], UNIX, 1).unwrap();
        assert!(!query.observe(&other_reply));
        assert!(!query.observe(&reply(&previous, &signers[0], UNIX)));
        let unpinned = SigningKey::from_bytes(&[4; 32]);
        assert!(!query.observe(&reply(&query, &unpinned, UNIX)));
        let mut altered = reply(&query, &signers[0], UNIX);
        altered[39] ^= 1;
        assert!(!query.observe(&altered));
        let first = reply(&query, &signers[0], UNIX);
        assert!(query.observe(&first));
        assert!(query.observe(&first));
        assert!(query.observe(&reply(&query, &signers[1], UNIX + 86_400)));
        assert!(matches!(
            query.finish_at(START),
            Err(PublicationTimeError::NoQuorum)
        ));
        assert!(matches!(
            PublicationTimeQuery::begin_at(NETWORK, [keys[0], keys[0], keys[1]], [1; 32], START),
            Err(PublicationTimeError::InvalidWitnesses)
        ));
    }

    #[test]
    fn conflicting_replies_and_late_rounds_cannot_authorize() {
        let (signers, keys) = setup();
        let mut query = PublicationTimeQuery::begin_at(NETWORK, keys, [1; 32], START).unwrap();
        assert!(query.observe(&reply(&query, &signers[0], UNIX)));
        assert!(!query.observe(&reply(&query, &signers[0], UNIX + 1)));
        assert!(query.observe(&reply(&query, &signers[1], UNIX)));
        assert!(matches!(
            query.finish_at(START),
            Err(PublicationTimeError::NoQuorum)
        ));

        let mut query = PublicationTimeQuery::begin_at(NETWORK, keys, [2; 32], START).unwrap();
        assert!(query.observe(&reply(&query, &signers[0], UNIX)));
        assert!(query.observe(&reply(&query, &signers[1], UNIX)));
        assert!(matches!(
            query.finish_at(START + RESPONSE_DEADLINE + Duration::from_millis(1)),
            Err(PublicationTimeError::NoQuorum)
        ));
    }
}
