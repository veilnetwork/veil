//! A bounded publication-time exchange that can run before OVL1 admission.
//! Each endpoint is configured alongside its pinned witness key. Freshness
//! and authenticity are verified by the signed challenge.

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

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
    PublicationTimeError, PublicationTimeQuery, TIME_QUERY_BYTES, TIME_REPLY_BYTES,
    VerifiedPublicationTime, sign_publication_time,
};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);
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
    pub address: SocketAddr,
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
        PublicationTimeSource::new(network, witnesses)
    }
}

#[derive(Clone, Copy)]
pub struct PublicationTimeWitness {
    pub address: SocketAddr,
    pub public_key: [u8; 32],
}

/// One bounded cache per node. A burst of handshakes shares both a refresh
/// and its result, including a short retry interval when the quorum is down.
pub struct PublicationTimeSource {
    network: [u8; 32],
    witnesses: [PublicationTimeWitness; 3],
    state: Mutex<PublicationTimeState>,
}

#[derive(Default)]
struct PublicationTimeState {
    evidence: Option<Arc<VerifiedPublicationTime>>,
    retry_after: Option<Instant>,
}

impl PublicationTimeSource {
    pub fn new(
        network: [u8; 32],
        witnesses: [PublicationTimeWitness; 3],
    ) -> Result<Self, PublicationTimeError> {
        check_addresses(&witnesses)?;
        PublicationTimeQuery::validate_keys(witnesses.map(|witness| witness.public_key))?;
        Ok(Self {
            network,
            witnesses,
            state: Mutex::default(),
        })
    }

    pub async fn current(&self) -> Result<Arc<VerifiedPublicationTime>, PublicationTimeError> {
        let mut state = self.state.lock().await;
        if let Some(time) = &state.evidence
            && time.current_interval().is_ok()
        {
            return Ok(Arc::clone(time));
        }
        state.evidence = None;
        if state
            .retry_after
            .is_some_and(|retry_after| Instant::now() < retry_after)
        {
            return Err(PublicationTimeError::NoQuorum);
        }
        // Set the retry deadline before awaiting as well, so cancellations
        // during a handshake storm cannot force unbounded refresh attempts.
        state.retry_after = Some(Instant::now() + FAILURE_RETRY_INTERVAL);
        match query_publication_time(self.network, self.witnesses).await {
            Ok(time) => {
                let time = Arc::new(time);
                state.evidence = Some(Arc::clone(&time));
                state.retry_after = None;
                Ok(time)
            }
            Err(error) => {
                state.retry_after = Some(Instant::now() + FAILURE_RETRY_INTERVAL);
                Err(error)
            }
        }
    }
}

fn check_addresses(witnesses: &[PublicationTimeWitness; 3]) -> Result<(), PublicationTimeError> {
    let [a, b, c] = witnesses;
    if a.address == b.address || a.address == c.address || b.address == c.address {
        return Err(PublicationTimeError::InvalidWitnesses);
    }
    Ok(())
}

/// Query the three configured witnesses in parallel. A response signed by a
/// different key is refused on that connection.
pub async fn query_publication_time(
    network: [u8; 32],
    witnesses: [PublicationTimeWitness; 3],
) -> Result<VerifiedPublicationTime, PublicationTimeError> {
    check_addresses(&witnesses)?;
    let mut query = PublicationTimeQuery::begin(network, witnesses.map(|w| w.public_key))?;
    let request = *query.request();
    let mut exchanges = JoinSet::new();
    for witness in witnesses {
        exchanges.spawn(async move {
            let reply = timeout(EXCHANGE_TIMEOUT, async {
                let mut stream = TcpStream::connect(witness.address).await?;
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
        if let Ok(Some(reply)) = result {
            query.observe(&reply);
        }
    }
    query.finish()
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
