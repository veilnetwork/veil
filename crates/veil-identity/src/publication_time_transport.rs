//! A bounded publication-time exchange that can run before OVL1 admission.
//! Each endpoint is configured alongside its pinned witness key. Freshness
//! and authenticity are verified by the signed challenge.

use std::{io, net::SocketAddr, time::Duration};

use ed25519_dalek::SigningKey;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};

use crate::publication_time::{
    PublicationTimeError, PublicationTimeQuery, TIME_QUERY_BYTES, TIME_REPLY_BYTES,
    VerifiedPublicationTime, sign_publication_time,
};

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub struct PublicationTimeWitness {
    pub address: SocketAddr,
    pub public_key: [u8; 32],
}

/// Query the three configured witnesses in parallel. A response signed by a
/// different key is refused on that connection.
pub async fn query_publication_time(
    network: [u8; 32],
    witnesses: [PublicationTimeWitness; 3],
) -> Result<VerifiedPublicationTime, PublicationTimeError> {
    let [a, b, c] = witnesses;
    if a.address == b.address || a.address == c.address || b.address == c.address {
        return Err(PublicationTimeError::InvalidWitnesses);
    }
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
