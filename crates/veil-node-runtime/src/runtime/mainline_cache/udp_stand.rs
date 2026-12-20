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
}

impl GetPeers for Loopback {
    async fn get_peers(&self, addr: SocketAddr, target: NodeId) -> Result<Response, QueryError> {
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
            .lookup(net, target, Limits::default(), false, async {
                assert_eq!(pass, 1, "DNS after successful bootstrap");
                (1..=4).map(router).collect()
            })
            .await;
        assert_eq!(found.peers, [peer()]);
        assert_eq!(announce(net, target, 9000, &found.closest).await, 1);
    };
    tokio::join!(serve, search);
    let rows = contacts.snapshot();
    assert_eq!(rows.len(), 1);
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
    };
    let handle = MainlineSnapshot::default();
    let mut contacts = handle.begin();
    lookup_and_publish(&net, &mut contacts, &server, 1).await;
    for task in tasks {
        task.await.unwrap();
    }
    net.routers.clear();
    lookup_and_publish(&net, &mut contacts, &server, 2).await;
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
    };
    lookup_and_publish(&net, &mut contacts, &server, 4).await;
}
