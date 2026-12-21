//! Small warm-start set for Mainline lookups. The caller owns persistence.
//! Only socket addresses of actual respondents cross lookup boundaries.
//! Write tokens, targets, Veil peers and referral lists stay in the lookup.

use crate::endpoint::{is_internal, normalize};
use crate::krpc::NodeId;
use crate::lookup::{ALPHA, Found, GetPeers, Limits, find_peers, find_peers_counted};
use std::collections::VecDeque;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

const CAPACITY: usize = 64;
const LIFETIME: u64 = 7 * 86400;
const MAX_PER_PREFIX: usize = 2;

#[derive(Default)]
pub struct Contacts(VecDeque<(SocketAddr, u64)>);

fn prefix(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(a) => std::net::Ipv4Addr::from(u32::from(a) & 0xffff_ff00).into(),
        IpAddr::V6(a) => std::net::Ipv6Addr::from(u128::from(a) & (u128::MAX << 80)).into(),
    }
}

fn usable(a: SocketAddr) -> bool {
    a.port() != 0
        && !is_internal(a.ip())
        && normalize(a.ip()) == a.ip()
        && !matches!(a, SocketAddr::V6(v) if v.scope_id()!=0)
}

impl Contacts {
    fn record(&mut self, addr: SocketAddr, now: u64) {
        if !usable(addr) {
            return;
        }
        self.0.retain(|(a, _)| a.ip() != addr.ip());
        let group = prefix(addr.ip());
        if self
            .0
            .iter()
            .filter(|(a, _)| prefix(a.ip()) == group)
            .count()
            >= MAX_PER_PREFIX
        {
            return;
        }
        self.0.push_front((addr, now));
        self.0.truncate(CAPACITY);
    }

    /// Rows are in lookup preference order. Only restore from an authenticated store.
    pub fn snapshot(&self) -> Vec<(SocketAddr, u64)> {
        self.0.iter().copied().collect()
    }

    pub fn restore(rows: &[(SocketAddr, u64)], now: u64) -> Self {
        let mut contacts = Self::default();
        for &(addr, seen) in rows.iter().take(CAPACITY).rev() {
            if seen <= now && now - seen < LIFETIME {
                contacts.record(addr, seen)
            }
        }
        contacts
    }

    /// Try independent batches of known contacts before even resolving routers.
    /// Share the query count and deadline across retries. A failed batch moves
    /// behind the others, so an offline pass cannot erase the last good set.
    pub async fn lookup<N: GetPeers>(
        &mut self,
        net: &N,
        target: NodeId,
        limits: Limits,
        ipv6: bool,
        routers: impl Future<Output = Vec<SocketAddr>>,
    ) -> Found {
        self.lookup_with_seeds(net, target, limits, ipv6, &[], routers)
            .await
    }

    /// Operator hints get one batch after the warm set and before router DNS.
    /// An imported address must earn its place by answering a lookup.
    pub async fn lookup_with_seeds<N: GetPeers>(
        &mut self,
        net: &N,
        target: NodeId,
        mut limits: Limits,
        ipv6: bool,
        hints: &[SocketAddr],
        routers: impl Future<Output = Vec<SocketAddr>>,
    ) -> Found {
        let now = veil_util::unix_secs_now_u64();
        self.0.retain(|(_, t)| now.saturating_sub(*t) < LIFETIME);
        let warm: Vec<_> = self
            .0
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| ipv6 || a.is_ipv4())
            .collect();
        let start = Instant::now();
        let deadline = limits.deadline;
        let mut spent = 0;
        let mut publish = None;
        // A small number of unresponsive contacts must not consume the
        // entire cold-start budget. Empty replies are not a usable path.
        let manual: Vec<_> = hints
            .iter()
            .copied()
            .filter(|a| {
                usable(*a) && (ipv6 || a.is_ipv4()) && !warm.iter().take(ALPHA).any(|w| w == a)
            })
            .take(ALPHA)
            .collect();
        let warm_batches = if manual.is_empty() { 2 } else { 1 };
        for batch in warm
            .chunks(ALPHA)
            .take(warm_batches)
            .chain(manual.chunks(ALPHA))
        {
            limits.deadline = deadline.saturating_sub(start.elapsed());
            if limits.queries < batch.len()
                || limits.rounds == 0
                || limits.deadline < limits.per_query.saturating_mul(batch.len() as u32)
            {
                break;
            }
            let (mut found, rounds, asked) = find_peers_counted(net, target, batch, limits).await;
            spent += found.queries;
            limits.queries -= found.queries;
            limits.rounds -= rounds;
            if !found.peers.is_empty() || !found.closest.is_empty() {
                for &a in &found.responders {
                    self.record(a, now);
                }
            }
            // A successful batch can still have silent neighbors. Defer
            // those even if a different contact returned peers. Without
            // peers, rotate all attempted addresses, including referrals.
            // Keep untried rows in order, even after a partial round.
            self.0.make_contiguous().sort_by_key(|(addr, _)| {
                asked.contains(addr) && (found.peers.is_empty() || !found.responders.contains(addr))
            });
            if let Some(earlier) = publish.take() {
                found.include_earlier(earlier, &target);
            }
            found.queries = spent;
            if !found.peers.is_empty() {
                return found;
            }
            // A token lets us announce but does not locate a peer. Preserve
            // it for this pass while trying the next independent batch.
            if !found.closest.is_empty() {
                publish = Some(found);
            }
        }
        if let Some(mut found) = publish {
            // No router DNS solely to improve a usable publication path.
            found.hit_a_limit |=
                limits.queries == 0 || limits.rounds == 0 || start.elapsed() >= deadline;
            return found;
        }
        if limits.queries == 0 || limits.rounds == 0 || start.elapsed() >= deadline {
            return Found {
                queries: spent,
                hit_a_limit: true,
                ..Found::default()
            };
        }
        let Ok(resolved) =
            tokio::time::timeout(deadline.saturating_sub(start.elapsed()), routers).await
        else {
            return Found {
                queries: spent,
                hit_a_limit: true,
                ..Found::default()
            };
        };
        let seeds: Vec<_> = resolved
            .into_iter()
            .filter(|a| usable(*a) && (ipv6 || a.is_ipv4()))
            .take(32)
            .collect();
        limits.deadline = deadline.saturating_sub(start.elapsed());
        let mut found = find_peers(net, target, &seeds, limits).await;
        for &a in &found.responders {
            if !seeds.contains(&a) {
                self.record(a, now)
            }
        }
        found.queries += spent;
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::QueryError,
        krpc::{NodeInfo, Response},
        lookup::{AnnouncePeer, announce},
    };

    fn addr(n: u8) -> SocketAddr {
        ([11, 1, n, 1], 6881).into()
    }
    struct Sim {
        cold: bool,
        token: u8,
    }
    impl GetPeers for Sim {
        async fn get_peers(&self, a: SocketAddr, id: NodeId) -> Result<Response, QueryError> {
            if a == addr(1) || a == addr(9) {
                assert!(self.cold, "queried bootstrap after losing access");
                return Ok(Response::Nodes {
                    id,
                    nodes: vec![
                        NodeInfo { id, addr: addr(2) },
                        NodeInfo { id, addr: addr(3) },
                    ],
                });
            }
            if (10..=15).any(|n| a == addr(n)) {
                return Ok(Response::Peers {
                    id,
                    token: vec![self.token],
                    peers: vec![],
                    nodes: vec![],
                });
            }
            if a == addr(20) {
                return Ok(Response::Nodes {
                    id,
                    nodes: vec![NodeInfo { id, addr: addr(21) }],
                });
            }
            if a == addr(8) {
                return Ok(Response::Id { id });
            }
            if a == addr(2) {
                return Ok(Response::Peers {
                    id,
                    token: vec![self.token],
                    peers: vec![addr(4)],
                    nodes: vec![],
                });
            }
            Err(QueryError::TimedOut)
        }
    }
    impl AnnouncePeer for Sim {
        async fn announce_peer(
            &self,
            a: SocketAddr,
            id: NodeId,
            port: u16,
            token: Vec<u8>,
        ) -> Result<Response, QueryError> {
            assert_eq!(a, addr(2));
            assert_eq!(token, [self.token]);
            assert_eq!(port, 9000);
            Ok(Response::Id { id })
        }
    }

    #[tokio::test]
    async fn lookup_and_announce_survive_router_loss_and_restart() {
        let mut contacts = Contacts::default();
        for token in 1..=3 {
            let net = Sim {
                cold: token == 1,
                token,
            };
            if token == 3 {
                contacts = Contacts::restore(&contacts.snapshot(), veil_util::unix_secs_now_u64());
            }
            let target = NodeId([token; 20]);
            let found = contacts
                .lookup(&net, target, Limits::default(), true, async {
                    assert!(net.cold, "resolved routers on warm lookup");
                    vec![addr(1)]
                })
                .await;
            assert_eq!(found.peers, [addr(4)]);
            assert_eq!(announce(&net, target, 9000, &found.closest).await, 1);
            let rows = contacts.snapshot();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, addr(2));
        }
    }

    #[tokio::test]
    async fn partial_outage_uses_second_batch_and_caps_queries() {
        let net = Sim {
            cold: false,
            token: 1,
        };
        let now = veil_util::unix_secs_now_u64();
        let mut contacts = Contacts::restore(
            &[
                (addr(5), now),
                (addr(6), now),
                (addr(7), now),
                (addr(2), now),
            ],
            now,
        );
        let found = contacts
            .lookup(
                &net,
                NodeId([1; 20]),
                Limits {
                    queries: 4,
                    ..Default::default()
                },
                false,
                async { panic!("unexpected DNS") },
            )
            .await;
        assert_eq!(found.queries, 4);
        assert_eq!(found.peers, [addr(4)]);
    }

    #[tokio::test]
    async fn stale_cache_and_failed_dns_can_recover_next_pass() {
        let net = Sim {
            cold: true,
            token: 1,
        };
        let target = NodeId([1; 20]);
        let mut contacts = Contacts::default();
        contacts.record(addr(5), veil_util::unix_secs_now_u64());
        let empty = contacts
            .lookup(&net, target, Limits::default(), false, async { vec![] })
            .await;
        assert!(empty.peers.is_empty());
        assert_eq!(contacts.snapshot().len(), 1);
        let found = contacts
            .lookup(&net, target, Limits::default(), false, async {
                vec![addr(1)]
            })
            .await;
        assert_eq!(found.peers, [addr(4)]);
    }

    #[tokio::test]
    async fn empty_reply_does_not_pin_a_dead_end() {
        let mut contacts = Contacts::default();
        contacts.record(addr(8), veil_util::unix_secs_now_u64());
        let net = Sim {
            cold: true,
            token: 1,
        };
        let found = contacts
            .lookup(&net, NodeId([1; 20]), Limits::default(), false, async {
                vec![addr(1)]
            })
            .await;
        assert_eq!(found.peers, [addr(4)]);
    }

    #[tokio::test]
    async fn manual_cold_start_works_without_routers_and_never_promotes_a_timeout() {
        let net = Sim {
            cold: false,
            token: 5,
        };
        let mut contacts = Contacts::default();
        let hints = ["127.0.0.1:6881".parse().unwrap(), addr(5), addr(2)];
        let found = contacts
            .lookup_with_seeds(
                &net,
                NodeId([1; 20]),
                Limits::default(),
                false,
                &hints,
                async { panic!("DNS on manual start") },
            )
            .await;
        assert_eq!(found.queries, 2);
        assert_eq!(found.peers, [addr(4)]);
        assert_eq!(contacts.snapshot().len(), 1);
        assert_eq!(contacts.snapshot()[0].0, addr(2));
    }

    #[tokio::test]
    async fn fourth_router_can_supply_first_contact_when_three_are_down() {
        let net = Sim {
            cold: true,
            token: 7,
        };
        let mut contacts = Contacts::default();
        let found = contacts
            .lookup(&net, NodeId([7; 20]), Limits::default(), false, async {
                vec![addr(5), addr(6), addr(7), addr(9)]
            })
            .await;
        assert_eq!(found.peers, [addr(4)]);
        assert_eq!(found.queries, 6); // four routers, two referrals
    }

    #[tokio::test]
    async fn token_only_batch_does_not_hide_cached_peers() {
        let now = veil_util::unix_secs_now_u64();
        let mut contacts = Contacts::restore(
            &[
                (addr(10), now),
                (addr(11), now),
                (addr(12), now),
                (addr(2), now),
            ],
            now,
        );
        let net = Sim {
            cold: false,
            token: 4,
        };
        let found = contacts
            .lookup(&net, NodeId([1; 20]), Limits::default(), false, async {
                panic!("router DNS despite available contacts")
            })
            .await;
        assert_eq!(found.peers, [addr(4)]);
        assert_eq!(found.queries, 4);
        assert_eq!(found.responders.len(), 4);
        assert_eq!(found.closest.len(), 4);
        assert!(found.closest.iter().all(|(_, token)| token == &[4]));
    }

    #[tokio::test]
    async fn token_only_rotation_survives_restart_and_keeps_publish_targets() {
        let now = veil_util::unix_secs_now_u64();
        let mut contacts = Contacts::restore(
            &[
                (addr(10), now),
                (addr(11), now),
                (addr(12), now),
                (addr(2), now),
            ],
            now,
        );
        for pass in 1..=2 {
            let net = Sim {
                cold: false,
                token: pass,
            };
            let found = contacts
                .lookup(
                    &net,
                    NodeId([pass; 20]),
                    Limits {
                        queries: 3,
                        ..Limits::default()
                    },
                    false,
                    async { panic!("unexpected DNS") },
                )
                .await;
            assert_eq!(found.queries, 3);
            assert_eq!(found.closest.len(), 3);
            assert!(found.closest.iter().all(|(_, token)| token == &[pass]));
            if pass == 1 {
                assert!(found.peers.is_empty());
                contacts = Contacts::restore(&contacts.snapshot(), veil_util::unix_secs_now_u64());
            } else {
                assert_eq!(found.peers, [addr(4)]);
            }
        }
    }

    #[test]
    fn merged_publish_targets_keep_new_tokens_and_nearest_nodes() {
        let target = NodeId([0; 20]);
        let batch = |range: std::ops::RangeInclusive<u8>, token| Found {
            closest: range
                .map(|n| {
                    (
                        NodeInfo {
                            id: NodeId([n; 20]),
                            addr: addr(n),
                        },
                        vec![token],
                    )
                })
                .collect(),
            ..Found::default()
        };
        let mut latest = batch(5..=10, 2);
        latest.include_earlier(batch(1..=6, 1), &target);
        assert_eq!(latest.closest.len(), crate::lookup::K);
        for (i, (node, token)) in latest.closest.iter().enumerate() {
            assert_eq!(node.addr, addr(i as u8 + 1));
            assert_eq!(token, &[if i < 4 { 1 } else { 2 }]);
        }
    }

    #[tokio::test]
    async fn referral_rounds_count_against_the_shared_budget() {
        let now = veil_util::unix_secs_now_u64();
        let mut contacts = Contacts::restore(&[(addr(20), now)], now);
        let found = contacts
            .lookup(
                &Sim {
                    cold: false,
                    token: 1,
                },
                NodeId([1; 20]),
                Limits {
                    rounds: 2,
                    ..Limits::default()
                },
                false,
                async { panic!("no rounds left for routers") },
            )
            .await;
        assert_eq!(found.queries, 2);
        assert!(found.hit_a_limit);
    }

    #[tokio::test]
    async fn mixed_success_rotates_timeouts_even_after_restart() {
        let now = veil_util::unix_secs_now_u64();
        let v6 = "[2001:db8:1::1]:6881".parse().unwrap();
        let mut contacts = Contacts::restore(
            &[
                (v6, now - 1),
                (addr(3), now - 1),
                (addr(2), now - 1),
                (addr(10), now - 1),
                (addr(11), now - 1),
            ],
            now,
        );
        let net = Sim {
            cold: false,
            token: 1,
        };
        for pass in 0..2 {
            let found = contacts
                .lookup(&net, NodeId([1; 20]), Limits::default(), true, async {
                    panic!("unexpected DNS")
                })
                .await;
            assert_eq!(found.peers, [addr(4)]);
            assert_eq!(found.queries, 3);
            assert_eq!(found.responders.len(), if pass == 0 { 1 } else { 3 });
            let rows = contacts.snapshot();
            assert_eq!(rows.len(), 5);
            assert!(rows[3..].contains(&(v6, now - 1)));
            assert!(rows[3..].contains(&(addr(3), now - 1)));
            contacts = Contacts::restore(&rows, veil_util::unix_secs_now_u64());
        }
    }

    #[tokio::test]
    async fn offline_ipv6_contacts_survive_an_ipv4_only_pass() {
        let now = veil_util::unix_secs_now_u64();
        let v6 = "[2001:db8:1::1]:6881".parse().unwrap();
        let mut contacts = Contacts::restore(&[(v6, now - 1), (addr(2), now - 1)], now);
        let net = Sim {
            cold: false,
            token: 1,
        };
        let found = contacts
            .lookup(&net, NodeId([1; 20]), Limits::default(), false, async {
                panic!("unexpected DNS")
            })
            .await;
        assert_eq!(found.queries, 1);
        assert!(contacts.snapshot().contains(&(v6, now - 1)));
        let mut restored = Contacts::restore(&contacts.snapshot(), veil_util::unix_secs_now_u64());
        let again = restored
            .lookup(&net, NodeId([1; 20]), Limits::default(), true, async {
                panic!("unexpected DNS")
            })
            .await;
        assert_eq!(again.queries, 2);
    }

    #[test]
    fn bounded_public_contacts_only() {
        let now = LIFETIME + 1;
        let mut c = Contacts::restore(
            &[
                (addr(2), 1),
                (addr(3), now + 1),
                ("127.0.0.1:42".parse().unwrap(), now),
                ("[::ffff:10.1.1.1]:42".parse().unwrap(), now),
                (SocketAddr::new(addr(1).ip(), 0), now),
            ],
            now,
        );
        assert!(c.snapshot().is_empty());
        for i in 1..100 {
            c.record(([11, 1, 1, i], 6881).into(), now)
        }
        assert_eq!(c.snapshot().len(), MAX_PER_PREFIX);
        for i in 1..100 {
            c.record(addr(i), now)
        }
        assert_eq!(c.snapshot().len(), CAPACITY);
    }
}
