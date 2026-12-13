//! Locate time services among already discovered, policy-approved public nodes.
//! An address is a routing hint. A signed challenge proves access to a pinned
//! key, not ownership of an IP (a proxy could relay it). No time sample from
//! discovery is reused to issue or verify a certificate.

use crate::local_identity::HandshakeIdentity;
use std::sync::Arc;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use veil_identity::publication_time::{
    PublicationTimeError, PublicationTimeQuery, TIME_REPLY_BYTES,
};
use veil_identity::publication_time_transport::{
    PublicationTimeConfig, PublicationTimeWitness, PublicationTimeWitnessConfig,
};
use veil_mainline::endpoint::{is_internal, normalize};
use veil_transport::{TransportContext, TransportRegistry, TransportUri};
use veil_util::suspend_clock;

const PORT: u16 = 17996;
const LIMIT: usize = 8;
const DEADLINE: Duration = Duration::from_secs(3);

fn destinations(input: impl IntoIterator<Item = IpAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(LIMIT);
    for ip in input.into_iter().take(64).map(normalize) {
        let address = SocketAddr::new(ip, PORT);
        if is_internal(ip) || out.contains(&address) {
            continue;
        }
        out.push(address);
        if out.len() == LIMIT {
            break;
        }
    }
    out
}

/// Only call after the user opted into public discovery and direct time
/// requests. Never supply LAN or private overlay contacts. Each key gets
/// at most one result, in pin order, including when a single key responds.
pub async fn locate_witnesses(
    scope: [u8; 32],
    pins: [[u8; 32]; 3],
    approved: impl IntoIterator<Item = IpAddr>,
) -> Result<PublicationTimeConfig, PublicationTimeError> {
    let endpoints = locate(scope, pins, destinations(approved)).await?;
    Ok(to_config(scope, pins, endpoints))
}

fn to_config(
    scope: [u8; 32],
    pins: [[u8; 32]; 3],
    found: [Option<PublicationTimeWitness>; 3],
) -> PublicationTimeConfig {
    PublicationTimeConfig {
        scope: veil_util::hex_str(&scope),
        witnesses: std::array::from_fn(|i| PublicationTimeWitnessConfig {
            public_key: veil_util::hex_str(&pins[i]),
            address: found[i].map(|w| w.address),
        }),
    }
}

async fn locate(
    scope: [u8; 32],
    pins: [[u8; 32]; 3],
    addresses: Vec<SocketAddr>,
) -> Result<[Option<PublicationTimeWitness>; 3], PublicationTimeError> {
    // Validate the trust set even if policy filtered out every route.
    let first = PublicationTimeQuery::begin(scope, pins)?;
    let mut first = Some(first);
    let started = suspend_clock::sample()
        .ok_or(PublicationTimeError::ElapsedClock)?
        .including_suspend;
    let mut tasks = JoinSet::new();
    let mut found = [None; 3];
    for address in addresses {
        // Independent nonces prevent replies from being moved between probes.
        let mut query = match first.take() {
            Some(query) => query,
            None => PublicationTimeQuery::begin(scope, pins)?,
        };
        tasks.spawn(async move {
            let mut socket = TcpStream::connect(address).await.ok()?;
            socket.write_all(query.request()).await.ok()?;
            let mut reply = [0; TIME_REPLY_BYTES];
            socket.read_exact(&mut reply).await.ok()?;
            if !query.observe(&reply) {
                return None;
            }
            let idx = pins.iter().position(|k| k[..] == reply[..32])?;
            Some((
                idx,
                PublicationTimeWitness {
                    address,
                    public_key: pins[idx],
                },
            ))
        });
    }
    let _ = timeout(DEADLINE, async {
        while let Some(answer) = tasks.join_next().await {
            if let Ok(Some((index, witness))) = answer {
                found[index].get_or_insert(witness);
                if found.iter().all(Option::is_some) {
                    break;
                }
            }
        }
    })
    .await;
    let elapsed = suspend_clock::sample()
        .and_then(|s| s.including_suspend.checked_sub(started))
        .ok_or(PublicationTimeError::ElapsedClock)?;
    if elapsed > Duration::from_secs(4) {
        return Err(PublicationTimeError::Expired);
    }
    Ok(found)
}

const VEIL_PORT: u16 = 5556;

/// Call only for direct public discovery, with a real, mined device identity.
/// Never use a stub identity for outbound traffic. A verified Veil transport
/// selects a single route. The time client still requires a separate fresh
/// challenge signed by the corresponding time key before using any date.
async fn authenticated_routes(
    scope: [u8; 32],
    pins: [[u8; 32]; 3],
    nodes: [[u8; 32]; 3],
    identity: Arc<HandshakeIdentity>,
    psk: [u8; 32],
    candidates: impl IntoIterator<Item = SocketAddr>,
) -> Result<PublicationTimeConfig, PublicationTimeError> {
    validate_pins(scope, pins, nodes)?;
    let mut context = veil_cfg::transport_glue::context_from_config(&veil_cfg::Config::default())
        .map_err(|_| PublicationTimeError::NoQuorum)?;
    context.obfs4_psk = Some(Arc::new(psk));
    let context = Arc::new(context);
    let mut tasks = JoinSet::new();
    let mut found = [None; 3];
    for address in destinations(
        candidates
            .into_iter()
            .take(64)
            .filter(|a| a.port() == VEIL_PORT)
            .map(|a| a.ip()),
    ) {
        let local = Arc::clone(&identity);
        let ctx = Arc::clone(&context);
        tasks.spawn(async move {
            let id = authenticate(address.ip(), local, ctx).await?;
            let i = nodes.iter().position(|node| *node == id)?;
            Some((
                i,
                PublicationTimeWitness {
                    address,
                    public_key: pins[i],
                },
            ))
        });
    }
    let _ = timeout(DEADLINE, async {
        while let Some(answer) = tasks.join_next().await {
            if let Ok(Some((i, w))) = answer {
                found[i].get_or_insert(w);
                if found.iter().all(Option::is_some) {
                    break;
                }
            }
        }
    })
    .await;
    Ok(to_config(scope, pins, found))
}

async fn authenticate(
    ip: IpAddr,
    local: Arc<HandshakeIdentity>,
    ctx: Arc<TransportContext>,
) -> Option<[u8; 32]> {
    let uri =
        TransportUri::parse(&format!("obfs4-tcp://{}", SocketAddr::new(ip, VEIL_PORT))).ok()?;
    let mut stream = TransportRegistry::with_defaults()
        .connect(&uri, ctx)
        .await
        .ok()?
        .into_stream()
        .ok()?;
    // Some(zero) is the outbound, unknown-peer marker. Never resume a ticket.
    let verified = veil_transport::obfs4_tcp::with_outbound_session_open(
        true,
        veil_session::handshake::perform_ovl1_handshake(
            &mut stream,
            &*local,
            veil_cfg::NodeRole::Leaf,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            Some([0; 32]),
            None,
            None,
            None,
            &[],
            false,
            false,
            None,
            None,
            None,
        ),
    )
    .await
    .ok()?;
    veil_session::handshake::verify_identity_binding(
        &verified.remote_identity_payload,
        "clock route",
    )
    .ok()?;
    Some(*verified.node_id.as_bytes())
}
mod bootstrap;
pub use bootstrap::RoutePins;
fn validate_pins(
    scope: [u8; 32],
    pins: [[u8; 32]; 3],
    nodes: [[u8; 32]; 3],
) -> Result<(), PublicationTimeError> {
    PublicationTimeQuery::begin(scope, pins)?;
    if nodes
        .iter()
        .enumerate()
        .any(|(i, id)| *id == [0; 32] || nodes[..i].contains(id))
    {
        return Err(PublicationTimeError::InvalidWitnesses);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use veil_identity::publication_time::{TIME_QUERY_BYTES, sign_publication_time};

    #[test]
    fn public_only_fixed_port_and_bounded() {
        let private = [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "10.0.0.2",
            "169.254.169.254",
            "fc00::1",
            "64:ff9b::a00:1",
        ];
        let public = (1..30).map(|i| IpAddr::from([192, 0, 2, i]));
        let result = destinations(
            private
                .map(|s| s.parse().unwrap())
                .into_iter()
                .chain(public.flat_map(|ip| [ip, ip])),
        );
        assert_eq!(result.len(), LIMIT);
        for (i, a) in result.iter().enumerate() {
            assert_eq!(a.to_string(), format!("192.0.2.{}:17996", i + 1));
        }
    }

    #[tokio::test]
    async fn no_routes_never_supplies_a_date_or_an_initial_signature() {
        let keys = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes());
        let cfg = locate_witnesses([1; 32], keys, []).await.unwrap();
        assert!(cfg.witnesses.iter().all(|w| w.address.is_none()));
        assert!(matches!(
            cfg.source().unwrap().current().await,
            Err(PublicationTimeError::NoQuorum)
        ));
        assert!(matches!(
            cfg.source().unwrap().initial_issuance().await,
            Err(PublicationTimeError::NoQuorum)
        ));
        assert!(locate_witnesses([1; 32], [keys[0]; 3], []).await.is_err());
    }

    #[tokio::test]
    async fn a_single_location_requires_a_fresh_reply_and_cannot_verify_peers() {
        let scope = [7; 32];
        let keys = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let key = SigningKey::from_bytes(&[2; 32]);
            let mut seen = std::collections::HashSet::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut wire = [0; TIME_QUERY_BYTES];
                stream.read_exact(&mut wire).await.unwrap();
                assert!(seen.insert(wire));
                let reply = sign_publication_time(&wire, &scope, &key, 1800000000, 1).unwrap();
                stream.write_all(&reply).await.unwrap();
            }
        });
        let found = locate(scope, keys, vec![addr]).await.unwrap();
        let cfg = to_config(scope, keys, found);
        assert_eq!(
            cfg.witnesses.clone().map(|w| w.address),
            [None, Some(addr), None]
        );
        let encoded = serde_json::to_string(&cfg).unwrap();
        assert_eq!(encoded.matches("address").count(), 1);
        let recovered: PublicationTimeConfig = serde_json::from_str(&encoded).unwrap();
        assert_eq!(recovered, cfg);
        assert!(cfg.source().unwrap().initial_issuance().await.is_ok());
        assert!(matches!(
            cfg.device_operation_source().unwrap().current().await,
            Err(PublicationTimeError::NoQuorum)
        ));
        timeout(DEADLINE, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pin_order_duplicate_unknown_and_replayed_responses() {
        let scope = [7; 32];
        let pins = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]).verifying_key().to_bytes());
        let mut addresses = vec![];
        let mut servers = JoinSet::new();
        for (id, stale) in [(3, false), (3, false), (4, false), (1, true), (2, false)] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            addresses.push(l.local_addr().unwrap());
            servers.spawn(async move {
                let key = SigningKey::from_bytes(&[id; 32]);
                let (mut stream, _) = l.accept().await.unwrap();
                let mut wire = [0; TIME_QUERY_BYTES];
                stream.read_exact(&mut wire).await.unwrap();
                if stale {
                    wire[63] ^= 1;
                }
                let reply = sign_publication_time(&wire, &scope, &key, 1800000000, 1).unwrap();
                stream.write_all(&reply).await.unwrap();
            });
        }
        let found = locate(scope, pins, addresses.clone()).await.unwrap();
        servers.join_all().await;
        assert!(found[0].is_none());
        assert_eq!(found[1].unwrap().address, addresses[4]);
        assert!(addresses[..2].contains(&found[2].unwrap().address));
    }
}
