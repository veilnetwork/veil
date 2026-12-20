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

fn router() -> SocketAddr {
    ([192, 0, 2, 1], 6881).into()
}
fn contact() -> SocketAddr {
    ([198, 51, 100, 2], 6881).into()
}
fn peer() -> SocketAddr {
    ([203, 0, 113, 3], 9000).into()
}

struct Loopback {
    client: Client,
    router: Option<SocketAddr>,
    contact: SocketAddr,
}

impl GetPeers for Loopback {
    async fn get_peers(&self, addr: SocketAddr, target: NodeId) -> Result<Response, QueryError> {
        let local = if addr == router() {
            self.router.expect("bootstrap after restart")
        } else {
            assert_eq!(addr, contact());
            self.contact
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

#[tokio::test]
async fn fresh_client_reuses_only_verified_contact_and_announces_with_new_token() {
    let seed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut bootstrap = Some(seed.local_addr().unwrap());
    let seed_task = tokio::spawn(async move {
        answer(&seed, |query| {
            assert!(matches!(query, Query::GetPeers { .. }));
            Response::Nodes {
                id: NodeId([1; 20]),
                nodes: vec![NodeInfo {
                    id: NodeId([2; 20]),
                    addr: contact(),
                }],
            }
        })
        .await;
    });
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut saved: Option<String> = None;
    for pass in 1..=2 {
        let handle = MainlineSnapshot::default();
        if let Some(rows) = &saved {
            assert!(handle.restore(rows.as_bytes()));
        }
        let mut contacts = handle.begin();
        let net = Loopback {
            client: Client::bind(random_node_id()).await.unwrap(),
            router: bootstrap.take(),
            contact: server.local_addr().unwrap(),
        };
        let target = NodeId([pass; 20]);
        let id = NodeId([2; 20]);
        let serve = async {
            answer(&server, |q| {
                assert!(matches!(q,Query::GetPeers{info_hash,..} if info_hash==target));
                Response::Peers {
                    id,
                    token: vec![pass; 8],
                    peers: vec![peer()],
                    nodes: vec![],
                }
            })
            .await;
            answer(&server,|q|{
                assert!(matches!(q,Query::AnnouncePeer{info_hash,port:9000,implied_port:false,token,..} if info_hash==target && token==vec![pass;8]));
                Response::Id{id}
            }).await;
        };
        let search = async {
            let result = contacts
                .lookup(&net, target, Limits::default(), false, async {
                    assert_eq!(pass, 1, "DNS after restart");
                    vec![router()]
                })
                .await;
            assert_eq!(result.peers, [peer()]);
            assert_eq!(announce(&net, target, 9000, &result.closest).await, 1);
        };
        tokio::join!(serve, search);
        handle.update(&contacts);
        let rows = contacts.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, contact());
        saved = Some(handle.export().unwrap());
        if pass == 1 {
            assert!(seed_task.is_finished());
        }
    }
    seed_task.await.unwrap();
}
