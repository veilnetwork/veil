//! A bounded publication-time exchange that can run before OVL1 admission.
//! Each endpoint is configured alongside its pinned witness key. Freshness
//! and authenticity are verified by the signed challenge.

use std::{
    io,
    net::SocketAddr,
    path::Path,
    sync::{Arc, RwLock},
    time::Duration,
};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Mutex,
    task::JoinSet,
    time::{Instant, timeout},
};

use crate::publication_time::{
    PublicationTimeError, PublicationTimeInterval, PublicationTimeQuery, TIME_QUERY_BYTES,
    TIME_REPLY_BYTES, VerifiedPublicationTime, sign_publication_time,
};
use crate::publication_time_checkpoint::PublicationTimeCheckpoint;

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);
const RECEIVE_REFRESH_MARGIN: Duration = Duration::from_secs(5);
const FAILURE_RETRY_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicationTimeConfig {
    pub scope: String,
    pub witnesses: [PublicationTimeWitnessConfig; 3],
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublicationTimeWitnessConfig {
    /// An absent route never removes the corresponding trust anchor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<SocketAddr>,
    pub public_key: String,
}

impl PublicationTimeConfig {
    pub fn source(&self) -> Result<PublicationTimeSource, PublicationTimeError> {
        let network = veil_util::hex_to_array(&self.scope)
            .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
        let witness = |entry: &PublicationTimeWitnessConfig| -> Result<_, PublicationTimeError> {
            Ok(PublicationTimeWitness {
                address: entry.address,
                public_key: veil_util::hex_to_array(&entry.public_key)
                    .map_err(|_| PublicationTimeError::InvalidWitnesses)?,
            })
        };
        let [a, b, c] = &self.witnesses;
        let witnesses = [witness(a)?, witness(b)?, witness(c)?];
        let mut source = PublicationTimeSource::from_routes(network, witnesses)?;
        source.share_live_sample = true;
        Ok(source)
    }

    /// The host runs device operations on independent short-lived workers.
    /// Only a live, pinned exchange can populate this slot. A sealed device
    /// checkpoint never crosses a profile boundary. Nodes retain independent
    /// admission caches and never bootstrap from this slot.
    pub fn device_operation_source(&self) -> Result<PublicationTimeSource, PublicationTimeError> {
        let mut source = self.source()?;
        let slot = LAST_EXCHANGE.read().unwrap_or_else(|p| p.into_inner());
        if let Some(sample) = slot.as_ref()
            && sample.network == source.network
            && sample.witnesses == source.witnesses
            && sample.time.current_interval().is_ok()
        {
            source.evidence = RwLock::new(Some(Arc::clone(&sample.time)));
        }
        Ok(source)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PublicationTimeWitness<A = SocketAddr> {
    pub address: A,
    pub public_key: [u8; 32],
}

pub(crate) type WitnessRoute = PublicationTimeWitness<Option<SocketAddr>>;

impl From<PublicationTimeWitness> for WitnessRoute {
    fn from(w: PublicationTimeWitness) -> Self {
        Self {
            address: Some(w.address),
            public_key: w.public_key,
        }
    }
}

// One process-wide slot, regardless of profile count. Retain the original
// observation point so that repeated worker calls cannot renew the sample.
struct LiveExchange {
    network: [u8; 32],
    witnesses: [WitnessRoute; 3],
    time: Arc<VerifiedPublicationTime>,
}

static LAST_EXCHANGE: RwLock<Option<LiveExchange>> = RwLock::new(None);

/// Consumed only when a master signs a first document in a fresh directory.
/// A single response stays inside its query, with its original deadline.
pub struct InitialIssuanceTime(InitialEvidence);

enum InitialEvidence {
    Verified(Arc<VerifiedPublicationTime>),
    Single(Box<PublicationTimeQuery>),
}

impl InitialIssuanceTime {
    pub(crate) fn single_reply(&self) -> bool {
        matches!(self.0, InitialEvidence::Single(_))
    }

    pub(crate) fn interval(&self) -> Result<PublicationTimeInterval, PublicationTimeError> {
        match &self.0 {
            InitialEvidence::Verified(time) => time.current_interval(),
            InitialEvidence::Single(query) => query.initial_interval(),
        }
    }
}

/// One bounded cache per node. A burst of handshakes shares both a refresh
/// and its result, including a short retry interval when the quorum is down.
pub struct PublicationTimeSource {
    network: [u8; 32],
    witnesses: [WitnessRoute; 3],
    evidence: RwLock<Option<Arc<VerifiedPublicationTime>>>,
    retry_after: Arc<Mutex<Option<Instant>>>,
    checkpoint: Option<Arc<PublicationTimeCheckpoint>>,
    share_live_sample: bool,
}

impl PublicationTimeSource {
    pub fn new(
        network: [u8; 32],
        witnesses: [PublicationTimeWitness; 3],
    ) -> Result<Self, PublicationTimeError> {
        Self::from_routes(network, witnesses.map(Into::into))
    }

    fn from_routes(
        network: [u8; 32],
        witnesses: [WitnessRoute; 3],
    ) -> Result<Self, PublicationTimeError> {
        check_addresses(&witnesses)?;
        PublicationTimeQuery::validate_keys(witnesses.map(|witness| witness.public_key))?;
        Ok(Self {
            network,
            witnesses,
            evidence: RwLock::default(),
            retry_after: Arc::default(),
            checkpoint: None,
            share_live_sample: false,
        })
    }

    /// Keep a sample only with the same device, pins and OS boot clock.
    pub fn with_checkpoint(mut self, directory: &Path, device_secret: &[u8]) -> Self {
        if !device_secret.is_empty() {
            let checkpoint = PublicationTimeCheckpoint::new(
                directory,
                device_secret,
                &self.network,
                &self.witnesses,
            );
            self.evidence = RwLock::new(checkpoint.restore().map(Arc::new));
            self.checkpoint = Some(Arc::new(checkpoint));
        }
        self
    }

    /// An embedded host can opt into this one file inside its private lease
    /// without enabling the daemon's other on-disk state.
    pub fn checkpoint_enabled(directory: &Path, persist_enabled: bool) -> bool {
        persist_enabled
            || std::fs::symlink_metadata(directory.join("publication-time-v1-host"))
                .is_ok_and(|entry| entry.is_file())
    }

    pub fn has_checkpoint(&self) -> bool {
        self.checkpoint.is_some()
    }

    /// Keep a verified sample across a reload of unrelated node settings.
    pub fn same_configuration(&self, other: &Self) -> bool {
        self.network == other.network && self.witnesses == other.witnesses
    }

    /// Synchronous lookups may use a still-valid projection of verified time.
    pub fn cached_interval(&self) -> Option<PublicationTimeInterval> {
        self.cached_evidence()?.current_interval().ok()
    }

    /// Receive lanes never wait for I/O. Refresh near the boundary only
    /// while there is traffic, sharing the same in-flight query and cooldown.
    pub fn cached_or_request(self: &Arc<Self>) -> Option<PublicationTimeInterval> {
        let evidence = self.cached_evidence();
        let time = evidence
            .as_ref()
            .and_then(|time| time.current_interval().ok());
        if time.is_none() || evidence.is_some_and(|time| !time.fresh_for(RECEIVE_REFRESH_MARGIN)) {
            self.request_receive_refresh();
        }
        time
    }

    /// A snapshot for synchronous host verification over a bounded period.
    pub fn cached_window_or_request(
        self: &Arc<Self>,
        horizon: Duration,
    ) -> Option<PublicationTimeInterval> {
        let evidence = self.cached_evidence();
        let window = evidence
            .as_ref()
            .and_then(|time| time.interval_for(horizon).ok());
        if window.is_none() || evidence.is_some_and(|time| !time.fresh_for(horizon)) {
            self.request_receive_refresh();
        }
        window
    }

    fn request_receive_refresh(self: &Arc<Self>) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(mut retry_after) = Arc::clone(&self.retry_after).try_lock_owned() else {
            return;
        };
        if retry_after.is_some_and(|deadline| Instant::now() < deadline) {
            return;
        }
        let source = Arc::clone(self);
        runtime.spawn(async move {
            let _ = source
                .refresh(&mut retry_after, RECEIVE_REFRESH_MARGIN)
                .await;
        });
    }

    fn cached_evidence(&self) -> Option<Arc<VerifiedPublicationTime>> {
        self.evidence
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub async fn current(&self) -> Result<Arc<VerifiedPublicationTime>, PublicationTimeError> {
        if let Some(time) = self
            .cached_evidence()
            .filter(|time| time.fresh_for(Duration::ZERO))
        {
            return Ok(time);
        }
        let mut retry_after = self.retry_after.lock().await;
        match self.refresh(&mut retry_after, Duration::ZERO).await {
            Err(PublicationTimeError::NoQuorum) => self
                .cached_evidence()
                .filter(|time| time.current_interval().is_ok())
                .ok_or(PublicationTimeError::NoQuorum),
            result => result,
        }
    }

    fn share_verified(&self, time: &Arc<VerifiedPublicationTime>) {
        if self.share_live_sample {
            let mut slot = LAST_EXCHANGE.write().unwrap_or_else(|p| p.into_inner());
            if slot
                .as_ref()
                .is_none_or(|prior| prior.time.observed <= time.observed)
            {
                *slot = Some(LiveExchange {
                    network: self.network,
                    witnesses: self.witnesses,
                    time: Arc::clone(time),
                });
            }
        }
    }

    /// A disagreement must never be treated as a lone answer. Wait until
    /// all attempts end unless an ordinary quorum is already available.
    pub async fn initial_issuance(self) -> Result<InitialIssuanceTime, PublicationTimeError> {
        if self.cached_interval().is_some() {
            return self
                .current()
                .await
                .map(|time| InitialIssuanceTime(InitialEvidence::Verified(time)));
        }
        let query = collect_publication_time(self.network, self.witnesses).await?;
        match query.try_finish() {
            Ok(time) => {
                let time = Arc::new(time);
                self.share_verified(&time);
                Ok(InitialIssuanceTime(InitialEvidence::Verified(time)))
            }
            Err(PublicationTimeError::NoQuorum) => {
                query.initial_interval()?;
                Ok(InitialIssuanceTime(InitialEvidence::Single(Box::new(
                    query,
                ))))
            }
            Err(error) => Err(error),
        }
    }

    async fn refresh(
        &self,
        retry_after: &mut Option<Instant>,
        needed_for: Duration,
    ) -> Result<Arc<VerifiedPublicationTime>, PublicationTimeError> {
        if let Some(time) = self
            .cached_evidence()
            .filter(|time| time.fresh_for(needed_for))
        {
            return Ok(time);
        }
        if retry_after.is_some_and(|deadline| Instant::now() < deadline) {
            return Err(PublicationTimeError::NoQuorum);
        }
        // Set the retry deadline before awaiting as well, so cancellations
        // during a handshake storm cannot force unbounded refresh attempts.
        *retry_after = Some(Instant::now() + FAILURE_RETRY_INTERVAL);
        match collect_publication_time(self.network, self.witnesses)
            .await
            .and_then(PublicationTimeQuery::finish)
        {
            Ok(time) => {
                let time = Arc::new(time);
                *self.evidence.write().unwrap_or_else(|p| p.into_inner()) = Some(Arc::clone(&time));
                *retry_after = None;
                self.share_verified(&time);
                if let Some(checkpoint) = &self.checkpoint {
                    let checkpoint = Arc::clone(checkpoint);
                    let sample = Arc::clone(&time);
                    // Persistence is optional. Slow storage does not hold a
                    // runtime worker or make a valid interval unavailable.
                    drop(tokio::task::spawn_blocking(move || {
                        checkpoint.save(&sample)
                    }));
                }
                Ok(time)
            }
            Err(error) => {
                *retry_after = Some(Instant::now() + FAILURE_RETRY_INTERVAL);
                Err(error)
            }
        }
    }
}

fn check_addresses(witnesses: &[WitnessRoute; 3]) -> Result<(), PublicationTimeError> {
    let mut seen = Vec::with_capacity(3);
    for address in witnesses.iter().filter_map(|w| w.address) {
        if seen.contains(&address) {
            return Err(PublicationTimeError::InvalidWitnesses);
        }
        seen.push(address);
    }
    Ok(())
}

/// Query the three configured witnesses in parallel. A response signed by a
/// different key is refused on that connection.
pub async fn query_publication_time(
    network: [u8; 32],
    witnesses: [PublicationTimeWitness; 3],
) -> Result<VerifiedPublicationTime, PublicationTimeError> {
    collect_publication_time(network, witnesses.map(Into::into))
        .await?
        .finish()
}

async fn collect_publication_time(
    network: [u8; 32],
    witnesses: [WitnessRoute; 3],
) -> Result<PublicationTimeQuery, PublicationTimeError> {
    check_addresses(&witnesses)?;
    let mut query = PublicationTimeQuery::begin(network, witnesses.map(|w| w.public_key))?;
    let request = *query.request();
    let mut exchanges = JoinSet::new();
    for witness in witnesses {
        let Some(address) = witness.address else {
            continue;
        };
        exchanges.spawn(async move {
            let reply = timeout(EXCHANGE_TIMEOUT, async {
                let mut stream = TcpStream::connect(address).await?;
                stream.write_all(&request).await?;
                let mut reply = [0; TIME_REPLY_BYTES];
                stream.read_exact(&mut reply).await?;
                Ok::<_, io::Error>(reply)
            })
            .await
            .ok()?
            .ok()?;
            (reply[..32] == witness.public_key).then_some(reply)
        });
    }
    while let Some(result) = exchanges.join_next().await {
        // Each endpoint gets exactly one reply slot bound to its own
        // key. A remaining endpoint cannot retract an authenticated pair.
        // Dropping the JoinSet cancels any outstanding socket operation.
        if let Ok(Some(reply)) = result
            && query.observe(&reply)
        {
            match query.try_finish() {
                Err(PublicationTimeError::NoQuorum) => continue,
                Ok(_) => return Ok(query),
                Err(error) => return Err(error),
            }
        }
    }
    Ok(query)
}

/// Serve a single request on the configured listener. The witness reads its
/// calibrated clock after receiving the challenge. An unavailable reading
/// closes the connection.
pub async fn answer_publication_time(
    mut stream: TcpStream,
    network: &[u8; 32],
    key: &SigningKey,
    utc: impl FnOnce() -> Option<(u64, u16)>,
) -> io::Result<()> {
    timeout(EXCHANGE_TIMEOUT, async {
        let mut request = [0; TIME_QUERY_BYTES];
        stream.read_exact(&mut request).await?;
        if &request[..32] != network {
            return Err(io::Error::other("publication time network mismatch"));
        }
        let (unix, error) =
            utc().ok_or_else(|| io::Error::other("publication time witness has no UTC sample"))?;
        let reply = sign_publication_time(&request, network, key, unix, error)
            .ok_or_else(|| io::Error::other("invalid publication time reading"))?;
        stream.write_all(&reply).await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "publication time exchange expired"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn two_agreeing_replies_do_not_wait_for_a_stalled_third_witness() {
        check_third_witness(false).await;
    }

    #[tokio::test]
    async fn conflicting_first_replies_require_a_third_witness() {
        check_third_witness(true).await;
    }

    async fn check_third_witness(disagreement: bool) {
        const NETWORK: [u8; 32] = [8; 32];
        const UTC: u64 = 1_800_000_000;
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let mut endpoints = Vec::new();
        let mut servers = JoinSet::new();
        for id in 1..=3 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let key = SigningKey::from_bytes(&[id; 32]);
            endpoints.push(PublicationTimeWitness {
                address: listener.local_addr().unwrap(),
                public_key: key.verifying_key().to_bytes(),
            });
            let gate = gate.clone();
            servers.spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                if id == 3 {
                    if !disagreement {
                        std::future::pending::<()>().await;
                    }
                    gate.acquire_many(2).await.unwrap().forget();
                }
                let unix = if disagreement && id == 2 {
                    UTC + 3600
                } else {
                    UTC
                };
                answer_publication_time(stream, &NETWORK, &key, || Some((unix, 1)))
                    .await
                    .unwrap();
                gate.add_permits(1);
            });
        }
        let endpoints = endpoints.try_into().ok().unwrap();
        let time = timeout(
            EXCHANGE_TIMEOUT / 2,
            query_publication_time(NETWORK, endpoints),
        )
        .await
        .expect("a slow third witness delayed an established quorum")
        .unwrap();
        assert!(
            time.current_interval()
                .unwrap()
                .is_covered_by(UTC - 5, UTC + 10)
        );
        servers.shutdown().await;
    }

    #[tokio::test]
    async fn witness_outage_keeps_the_last_quorum_but_cannot_bootstrap_time() {
        const NETWORK: [u8; 32] = [8; 32];
        const UTC: u64 = 1_800_000_000;
        let mut endpoints = Vec::new();
        let mut servers = JoinSet::new();
        for id in 1..=3 {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let key = SigningKey::from_bytes(&[id; 32]);
            endpoints.push(PublicationTimeWitness {
                address: listener.local_addr().unwrap(),
                public_key: key.verifying_key().to_bytes(),
            });
            servers.spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let time = if id == 3 {
                    UTC + 10 * 365 * 86_400
                } else {
                    UTC
                };
                answer_publication_time(stream, &NETWORK, &key, || Some((time, 0)))
                    .await
                    .unwrap();
            });
        }
        let endpoints: [_; 3] = endpoints.try_into().ok().unwrap();
        let source = Arc::new(PublicationTimeSource::new(NETWORK, endpoints).unwrap());
        let initial = source.current().await.unwrap();
        assert!(initial.fresh_for(Duration::ZERO));
        servers.shutdown().await;

        let cold = PublicationTimeSource::new(NETWORK, endpoints).unwrap();
        assert!(source.same_configuration(&cold));
        assert!(
            !source.same_configuration(&PublicationTimeSource::new([9; 32], endpoints).unwrap())
        );
        assert!(matches!(
            cold.current().await,
            Err(PublicationTimeError::NoQuorum)
        ));

        // The production sample uses the OS sleep-inclusive clock. Tokio's
        // simulated timer cannot advance that clock.
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(!initial.fresh_for(Duration::ZERO));
        let received = source.cached_or_request().unwrap();
        assert!(received.earliest_unix >= UTC + 29);
        assert!(!received.is_covered_by(UTC, UTC + 30));
        assert!(Arc::ptr_eq(&source.current().await.unwrap(), &initial));
    }
}
