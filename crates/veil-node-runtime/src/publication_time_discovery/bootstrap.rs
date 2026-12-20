//! Cold bootstrap for the unkeyed production rendezvous only.
//! Both sources are read-only and independently opt-in.
use super::*;
use serde::Deserialize;
use std::collections::BTreeSet;
use veil_util::discovery_network::DiscoveryNetworkName;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutePins {
    scope: String,
    witnesses: [RoutePin; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutePin {
    public_key: String,
    node_id: String,
}

impl RoutePins {
    /// No sockets or DNS before validating the entire request. The caller must
    /// opt out of both sources on anonymous, private, custom or keyed networks.
    pub async fn discover(
        &self,
        config: &veil_cfg::Config,
        psk: [u8; 32],
        nostr: bool,
        mainline: bool,
    ) -> Result<PublicationTimeConfig, PublicationTimeError> {
        let invalid = PublicationTimeError::InvalidWitnesses;
        let scope = veil_util::hex_to_array::<32>(&self.scope)
            .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
        let mut keys = [[0; 32]; 3];
        let mut nodes = [[0; 32]; 3];
        for (i, pin) in self.witnesses.iter().enumerate() {
            keys[i] = veil_util::hex_to_array::<32>(&pin.public_key)
                .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
            nodes[i] = veil_util::hex_to_array::<32>(&pin.node_id)
                .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
        }
        validate_pins(scope, keys, nodes)?;
        if !nostr && !mainline {
            return Ok(to_config(scope, keys, [None; 3]));
        }
        let local = HandshakeIdentity::from_config(config)
            .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
        let stub = veil_cfg::build_stub_config_with_ephemeral_identity(false)
            .map_err(|_| PublicationTimeError::InvalidWitnesses)?;
        if cfg!(feature = "testnet-seeds")
            || config.ephemeral_identity
            || config.anonymity.onion_service
            || config.configured_private_network().is_some()
            || !config.rendezvous.key.is_empty()
            || config
                .rendezvous
                .name
                .as_deref()
                .is_some_and(|s| s != "production")
            || stub
                .identity
                .is_none_or(|id| id.public_key == local.public_key)
        {
            return Err(invalid);
        }
        let mut queries = JoinSet::new();
        if nostr {
            let ctx = Arc::new(
                veil_cfg::transport_glue::context_from_config(&veil_cfg::Config::default())
                    .map_err(|_| PublicationTimeError::NoQuorum)?,
            );
            for relay in veil_nostr::client::PUBLIC_RELAYS {
                let ctx = ctx.clone();
                queries.spawn(async move {
                    let label =
                        veil_nostr::rendezvous::permanent_label(DiscoveryNetworkName::PRODUCTION);
                    let kind = veil_nostr::event::KIND_APP_DATA;
                    veil_nostr::client::query(&ctx, relay, kind, &label, 64, Duration::from_secs(5))
                        .await
                        .unwrap_or_default()
                        .into_iter()
                        .take(64)
                        .filter(|e| {
                            veil_nostr::client::event_answers_query(e, kind, &label)
                                && veil_nostr::event::verify(e).is_ok()
                        })
                        .filter_map(|e| e.content.parse::<SocketAddr>().ok())
                        .collect::<Vec<_>>()
                });
            }
        }
        // A fast relay can return many irrelevant announcements. Only
        // authenticated results may cancel the independent DHT lookup.
        let mut fallback = JoinSet::new();
        if mainline {
            fallback.spawn(dht(config.global.mainline_seeds.clone()));
        }
        let local = Arc::new(local);
        let candidates = gather(queries, Duration::from_secs(5)).await;
        let mut routes =
            authenticated_routes(scope, keys, nodes, local.clone(), psk, candidates.clone())
                .await?;
        if mainline && routes.witnesses.iter().any(|w| w.address.is_none()) {
            let others = gather(fallback, Duration::from_secs(16)).await;
            let remaining = others.into_iter().filter(|a| !candidates.contains(a));
            let extra = authenticated_routes(scope, keys, nodes, local, psk, remaining).await?;
            for (route, new) in routes.witnesses.iter_mut().zip(extra.witnesses) {
                if route.address.is_none() {
                    route.address = new.address;
                }
            }
        }
        Ok(routes)
    }
}

async fn gather(mut queries: JoinSet<Vec<SocketAddr>>, budget: Duration) -> Vec<SocketAddr> {
    let mut pool = BTreeSet::new();
    let mut deadline = tokio::time::Instant::now() + budget;
    while let Ok(Some(answer)) = tokio::time::timeout_at(deadline, queries.join_next()).await {
        if let Ok(answers) = answer {
            for a in answers.into_iter().take(64) {
                let ip = normalize(a.ip());
                if a.port() == VEIL_PORT && !is_internal(ip) {
                    pool.insert(SocketAddr::new(ip, VEIL_PORT));
                }
            }
        }
        // Allow other relays to contribute to the draw without waiting for
        // a slow or unreachable relay on a successful cold start.
        if pool.len() >= 3 {
            deadline = deadline.min(tokio::time::Instant::now() + Duration::from_millis(400));
        }
    }
    use rand_core::{OsRng, RngCore};
    let mut draw: Vec<_> = pool.into_iter().collect();
    for i in 0..LIMIT.min(draw.len()) {
        let j = i + (OsRng.next_u32() as usize % (draw.len() - i));
        draw.swap(i, j);
    }
    draw.truncate(LIMIT);
    draw
}

async fn dht(hints: Vec<SocketAddr>) -> Vec<SocketAddr> {
    use veil_mainline::client::{Client, PUBLIC_ROUTERS, random_node_id};
    let Ok(client) = Client::bind(random_node_id()).await else {
        return Vec::new();
    };
    let ipv6 = client.has_ipv6();
    let routers = async {
        let mut seeds = Vec::new();
        for router in PUBLIC_ROUTERS {
            if let Ok(Ok(addrs)) =
                timeout(Duration::from_secs(1), tokio::net::lookup_host(*router)).await
            {
                seeds.extend(addrs.filter(|a| a.is_ipv4() || ipv6).take(8));
            }
        }
        seeds
    };
    lookup_routes(&(&client, Duration::from_secs(1)), ipv6, &hints, routers).await
}

// This standalone verifier runs before a node exists. It can use explicit
// numeric hints but must never read another profile's daemon cache.
async fn lookup_routes(
    net: &impl veil_mainline::lookup::GetPeers,
    ipv6: bool,
    hints: &[SocketAddr],
    routers: impl std::future::Future<Output = Vec<SocketAddr>>,
) -> Vec<SocketAddr> {
    use veil_mainline::{contacts::Contacts, lookup::Limits};
    let key = veil_mainline::rendezvous::permanent_infohash(DiscoveryNetworkName::PRODUCTION);
    Contacts::default()
        .lookup_with_seeds(
            net,
            key,
            Limits {
                deadline: Duration::from_secs(16),
                per_query: Duration::from_secs(1),
                ..Default::default()
            },
            ipv6,
            hints,
            routers,
        )
        .await
        .peers
        .into_iter()
        .take(64)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn manual_contact_skips_dns_and_unusable_hints_fall_back() {
        use veil_mainline::{
            client::QueryError,
            krpc::{NodeId, Response},
            lookup::GetPeers,
        };
        struct Net;
        impl GetPeers for Net {
            async fn get_peers(
                &self,
                addr: SocketAddr,
                key: NodeId,
            ) -> Result<Response, QueryError> {
                assert_eq!(addr, "192.0.2.1:6881".parse().unwrap());
                assert_eq!(
                    key,
                    veil_mainline::rendezvous::permanent_infohash(DiscoveryNetworkName::PRODUCTION)
                );
                Ok(Response::Peers {
                    id: NodeId([1; 20]),
                    token: vec![1],
                    peers: vec!["192.0.2.2:5556".parse().unwrap()],
                    nodes: vec![],
                })
            }
        }
        let good = "192.0.2.1:6881".parse().unwrap();
        let wanted = vec!["192.0.2.2:5556".parse::<SocketAddr>().unwrap()];
        assert_eq!(
            lookup_routes(&Net, false, &[good], async { panic!("unexpected DNS") }).await,
            wanted
        );
        let invalid = [
            "127.0.0.1:6881".parse().unwrap(),
            "[2001:db8::1]:6881".parse().unwrap(),
        ];
        assert_eq!(
            lookup_routes(&Net, false, &invalid, async { vec![good] }).await,
            wanted
        );
        assert!(
            lookup_routes(&Net, false, &[], async { vec![] })
                .await
                .is_empty()
        );
    }
    fn pins() -> RoutePins {
        RoutePins {
            scope: veil_util::hex_str(&[9; 32]),
            witnesses: [1, 2, 3].map(|i| RoutePin {
                node_id: veil_util::hex_str(&[i; 32]),
                public_key: veil_util::hex_str(
                    &ed25519_dalek::SigningKey::from_bytes(&[i; 32])
                        .verifying_key()
                        .to_bytes(),
                ),
            }),
        }
    }
    #[tokio::test]
    async fn disabled_sources_keep_all_keys_without_a_route() {
        let cfg = veil_cfg::Config::default();
        let routes = pins().discover(&cfg, [1; 32], false, false).await.unwrap();
        for (r, p) in routes.witnesses.iter().zip(pins().witnesses) {
            assert_eq!(r.public_key, p.public_key);
            assert!(r.address.is_none());
        }
    }
    #[tokio::test]
    async fn reject_shared_identity_and_repeated_nodes_before_lookup() {
        let mut cfg = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
        cfg.ephemeral_identity = false;
        assert!(pins().discover(&cfg, [1; 32], true, true).await.is_err());
        let mut bad = pins();
        bad.witnesses[1].node_id = bad.witnesses[0].node_id.clone();
        assert!(bad.discover(&cfg, [1; 32], false, false).await.is_err());
    }
    #[tokio::test]
    async fn one_public_route_survives_wrong_ports_and_duplicate_advertisements() {
        let mut tasks = JoinSet::new();
        tasks.spawn(async {
            [
                "127.0.0.1:5556",
                "192.0.2.1:5556",
                "[::ffff:192.0.2.1]:5556",
                "192.0.2.2:17996",
            ]
            .map(|s| s.parse().unwrap())
            .to_vec()
        });
        tasks.spawn(async { vec![] });
        assert_eq!(
            gather(tasks, DEADLINE).await,
            vec!["192.0.2.1:5556".parse::<SocketAddr>().unwrap()]
        );
    }
}
