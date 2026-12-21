//! Loopback KRPC stand. Translate documentation addresses only at the
//! socket boundary so the production cache and ingress checks stay enabled.
use super::MainlineSnapshot;
use std::{net::SocketAddr, time::Duration};
use tokio::net::UdpSocket;
use veil_mainline::{
    client::{Client, QueryError, random_node_id},
    krpc::{Message, NodeId, NodeInfo, Query, Response, decode_message, encode_message},
    lookup::{AnnouncePeer, GetPeers, Limits, announce},
};

fn router(index: u8) -> SocketAddr {
    ([192, 0, 2, index], 6881).into()
}
fn contact() -> SocketAddr {
    ([198, 51, 100, 2], 6881).into()
}
fn peer() -> SocketAddr {
    ([203, 0, 113, 3], 9000).into()
}

struct Loopback {
    client: Client,
    routers: Vec<SocketAddr>,
    contact: SocketAddr,
    silent: Option<SocketAddr>,
}

impl GetPeers for Loopback {
    async fn get_peers(&self, addr: SocketAddr, target: NodeId) -> Result<Response, QueryError> {
        if (1..=6).any(|i| addr == silent_contact(i)) {
            return (&self.client, Duration::from_millis(50))
                .get_peers(self.silent.expect("missing black hole"), target)
                .await;
        }
        let local = if addr == contact() {
            self.contact
        } else {
            let index = (1..=4)
                .position(|n| router(n) == addr)
                .expect("unknown destination");
            *self.routers.get(index).expect("bootstrap after shutdown")
        };
        (&self.client, Duration::from_secs(2))
            .get_peers(local, target)
            .await
    }
}
impl AnnouncePeer for Loopback {
    async fn announce_peer(
        &self,
        addr: SocketAddr,
        target: NodeId,
        port: u16,
        token: Vec<u8>,
    ) -> Result<Response, QueryError> {
        assert_eq!(addr, contact());
        (&self.client, Duration::from_secs(2))
            .announce_peer(self.contact, target, port, token)
            .await
    }
}

async fn answer(socket: &UdpSocket, reply: impl FnOnce(Query) -> Response) {
    let mut buffer = [0; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let Message::Query { transaction, query } = decode_message(&buffer[..n]).unwrap() else {
        panic!("expected query")
    };
    let packet = encode_message(&Message::Response {
        transaction,
        response: reply(query),
    });
    socket.send_to(&packet, from).await.unwrap();
}

async fn lookup_and_publish(
    net: &Loopback,
    contacts: &mut super::Contacts,
    server: &UdpSocket,
    pass: u8,
    hints: &[SocketAddr],
) {
    let target = NodeId([pass; 20]);
    let id = NodeId([2; 20]);
    let serve = async {
        answer(server, |q| {
            assert!(matches!(q,Query::GetPeers{info_hash,..} if info_hash==target));
            Response::Peers {
                id,
                token: vec![pass; 8],
                peers: vec![peer()],
                nodes: vec![],
            }
        })
        .await;
        answer(server, |q| {
            let Query::AnnouncePeer {
                info_hash,
                port,
                implied_port,
                token,
                ..
            } = q
            else {
                panic!("expected announce")
            };
            assert_eq!(info_hash, target);
            assert_eq!(port, 9000);
            assert!(!implied_port);
            assert_eq!(token, vec![pass; 8]);
            Response::Id { id }
        })
        .await;
    };
    let search = async {
        let found = contacts
            .lookup_with_seeds(net, target, Limits::default(), false, hints, async {
                assert_eq!(pass, 1, "DNS after successful bootstrap");
                (1..=4).map(router).collect()
            })
            .await;
        assert_eq!(found.peers, [peer()]);
        assert_eq!(announce(net, target, 9000, &found.closest).await, 1);
    };
    tokio::join!(serve, search);
    let rows = contacts.snapshot();
    assert_eq!(rows.len(), if net.silent.is_some() { 7 } else { 1 });
    assert_eq!(rows[0].0, contact());
}

#[tokio::test]
async fn four_routers_then_udp_loss_and_restart_with_only_the_cached_contact() {
    let mut tasks = Vec::new();
    let mut routers = Vec::new();
    for index in 1..=4 {
        let seed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        routers.push(seed.local_addr().unwrap());
        tasks.push(tokio::spawn(async move {
            answer(&seed, |q| {
                assert!(matches!(q, Query::GetPeers { .. }));
                Response::Nodes {
                    id: NodeId([index; 20]),
                    nodes: vec![NodeInfo {
                        id: NodeId([2; 20]),
                        addr: contact(),
                    }],
                }
            })
            .await;
        }));
    }
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut net = Loopback {
        client: Client::bind(random_node_id()).await.unwrap(),
        routers,
        contact: server.local_addr().unwrap(),
        silent: None,
    };
    let handle = MainlineSnapshot::default();
    let mut contacts = handle.begin();
    lookup_and_publish(&net, &mut contacts, &server, 1, &[]).await;
    for task in tasks {
        task.await.unwrap();
    }
    net.routers.clear();
    lookup_and_publish(&net, &mut contacts, &server, 2, &[]).await;
    handle.update(&contacts);
    let good = handle.export().unwrap();

    // Receive the packet and discard it. No DNS answer is available during
    // this pass either. The last confirmed contacts must survive.
    let loss = async {
        let mut buf = [0; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            decode_message(&buf[..n]).unwrap(),
            Message::Query {
                query: Query::GetPeers { .. },
                ..
            }
        ));
    };
    let mut dns_attempted = false;
    let lookup = contacts.lookup(&net, NodeId([3; 20]), Limits::default(), false, async {
        dns_attempted = true;
        Vec::new()
    });
    let (_, failed) = tokio::join!(loss, lookup);
    assert!(failed.peers.is_empty() && failed.closest.is_empty());
    assert_eq!(failed.queries, 1);
    assert!(dns_attempted);
    handle.update(&contacts);
    let saved = handle.export().unwrap();
    assert_eq!(saved, good);
    drop((net, contacts, handle));

    let next = MainlineSnapshot::default();
    assert!(next.restore(saved.as_bytes()));
    let mut contacts = next.begin();
    let net = Loopback {
        client: Client::bind(random_node_id()).await.unwrap(),
        routers: vec![],
        contact: server.local_addr().unwrap(),
        silent: None,
    };
    lookup_and_publish(&net, &mut contacts, &server, 4, &[]).await;
}

fn silent_contact(index: u8) -> SocketAddr {
    ([198, 51, 100 + index, 10], 6881).into()
}

#[tokio::test]
async fn restart_after_two_silent_batches_reaches_untried_contact_without_dns() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let open = || async {
        Loopback {
            client: Client::bind(random_node_id()).await.unwrap(),
            routers: vec![],
            contact: server.local_addr().unwrap(),
            silent: Some(sink.local_addr().unwrap()),
        }
    };
    let now = veil_util::unix_secs_now_u64();
    let mut rows = vec![(router(1), now - 8 * 86400)];
    rows.extend((1..=6).map(|i| (silent_contact(i), now - 3600)));
    rows.push((contact(), now - 7200));
    let host = MainlineSnapshot::default();
    assert!(host.restore(&serde_json::to_vec(&rows).unwrap()));
    let mut contacts = host.begin();
    let previous = contacts.snapshot();
    assert_eq!(previous, rows[1..]);
    let net = open().await;
    let mut dns = false;
    let failed = contacts
        .lookup(&net, NodeId([5; 20]), Limits::default(), false, async {
            dns = true;
            vec![]
        })
        .await;
    assert!(dns && failed.responders.is_empty());
    assert_eq!(failed.queries, 6);
    let persisted = super::checkpoint(&previous, &contacts, Some(&host)).unwrap();
    assert_eq!(persisted[0], (contact(), now - 7200));
    assert_eq!(persisted[1..], previous[..6]);
    let saved = host.export().unwrap();
    drop((host, contacts, net));

    let next = MainlineSnapshot::default();
    assert!(next.restore(saved.as_bytes()));
    let mut restored = next.begin();
    assert_eq!(restored.snapshot(), persisted);
    lookup_and_publish(&open().await, &mut restored, &server, 6, &[]).await;
}

#[tokio::test]
async fn successful_lookup_defers_silent_neighbors_across_restarts() {
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let last_seen = veil_util::unix_secs_now_u64() - 3600;
    let mut rows = vec![(contact(), last_seen)];
    rows.extend((1..=6).map(|i| (silent_contact(i), last_seen)));
    let mut snapshot = serde_json::to_string(&rows).unwrap();
    // Two timeouts alongside a useful response on every pass. All six
    // neighbors get a turn, without refreshing any silent timestamps.
    for pass in 0..3 {
        let host = MainlineSnapshot::default();
        assert!(host.restore(snapshot.as_bytes()));
        let mut contacts = host.begin();
        let previous = contacts.snapshot();
        assert_eq!(previous, rows);
        let net = Loopback {
            client: Client::bind(random_node_id()).await.unwrap(),
            routers: vec![],
            contact: server.local_addr().unwrap(),
            silent: Some(sink.local_addr().unwrap()),
        };
        lookup_and_publish(&net, &mut contacts, &server, 9 + pass, &[]).await;
        let saved = super::checkpoint(&previous, &contacts, Some(&host)).unwrap();
        rows[1..].rotate_left(2);
        assert_eq!(saved[1..], rows[1..]);
        assert!(saved[0].1 > last_seen);
        rows = saved;
        snapshot = host.export().unwrap();
    }
}

#[tokio::test]
async fn empty_or_broken_snapshot_recovers_from_numeric_hint_without_dns() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (pass, input) in [(7, "[]"), (8, "[broken")] {
        let host = MainlineSnapshot::default();
        assert_eq!(host.restore(input.as_bytes()), input == "[]");
        let mut contacts = host.begin();
        assert!(contacts.snapshot().is_empty());
        let net = Loopback {
            client: Client::bind(random_node_id()).await.unwrap(),
            routers: vec![],
            contact: server.local_addr().unwrap(),
            silent: None,
        };
        lookup_and_publish(&net, &mut contacts, &server, pass, &[contact()]).await;
        super::checkpoint(&[], &contacts, Some(&host)).unwrap();
        assert!(host.export().is_some());
    }
}

#[tokio::test]
async fn token_only_neighbors_do_not_starve_peer_discovery_after_restart() {
    // All four cached contacts accept announcements. Only the last knows
    // the peer. Neither DNS nor any bootstrap router is available.
    struct Local {
        client: Client,
        endpoints: Vec<(SocketAddr, SocketAddr)>,
    }
    impl Local {
        fn resolve(&self, addr: SocketAddr) -> SocketAddr {
            self.endpoints.iter().find(|e| e.0 == addr).unwrap().1
        }
    }
    impl GetPeers for Local {
        async fn get_peers(
            &self,
            addr: SocketAddr,
            target: NodeId,
        ) -> Result<Response, QueryError> {
            (&self.client, Duration::from_secs(2))
                .get_peers(self.resolve(addr), target)
                .await
        }
    }
    impl AnnouncePeer for Local {
        async fn announce_peer(
            &self,
            addr: SocketAddr,
            target: NodeId,
            port: u16,
            token: Vec<u8>,
        ) -> Result<Response, QueryError> {
            (&self.client, Duration::from_secs(2))
                .announce_peer(self.resolve(addr), target, port, token)
                .await
        }
    }
    let now = veil_util::unix_secs_now_u64();
    let rows: Vec<_> = (1..=4).map(|i| (silent_contact(i), now)).collect();
    let mut snapshot = serde_json::to_vec(&rows).unwrap();
    for pass in 1..=2_u8 {
        let host = MainlineSnapshot::default();
        assert!(host.restore(&snapshot));
        let mut contacts = host.begin();
        let previous = contacts.snapshot();
        let target = NodeId([pass; 20]);
        let mut net = Local {
            client: Client::bind(random_node_id()).await.unwrap(),
            endpoints: vec![],
        };
        let mut tasks = vec![];
        for (index, &(addr, _)) in previous.iter().take(3).enumerate() {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            net.endpoints.push((addr, socket.local_addr().unwrap()));
            tasks.push(tokio::spawn(async move {
                let id = NodeId([index as u8;20]);
                let token = vec![pass, index as u8];
                answer(&socket, |q| {
                    assert!(matches!(q,Query::GetPeers{info_hash,..} if info_hash==target));
                    Response::Peers {id, token: token.clone(), peers: if addr == silent_contact(4) {vec![peer()]} else {vec![]}, nodes: vec![]}
                }).await;
                answer(&socket, |q| {
                    assert!(matches!(q,Query::AnnouncePeer{info_hash, port:9000, token:got,..} if info_hash==target && got==token));
                    Response::Id {id}
                }).await;
            }));
        }
        let found = contacts
            .lookup(
                &net,
                target,
                Limits {
                    queries: 3,
                    ..Limits::default()
                },
                false,
                async { panic!("unexpected DNS") },
            )
            .await;
        assert_eq!(found.queries, 3);
        if pass == 1 {
            assert!(found.peers.is_empty());
            super::checkpoint(&previous, &contacts, Some(&host)).unwrap();
            snapshot = host.export().unwrap().into_bytes();
        } else {
            assert_eq!(found.peers, [peer()]);
        }
        assert_eq!(announce(&net, target, 9000, &found.closest).await, 3);
        for task in tasks {
            task.await.unwrap();
        }
    }
}
