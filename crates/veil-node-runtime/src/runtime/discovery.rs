//! The three meeting points, and nothing else.
//!
//! A node that knows nobody has to be told about somebody, and this is where
//! that asking happens: BitTorrent's Mainline DHT (layer 7), Nostr relays
//! (layer 8) and the local network (layer 9). They are one lifecycle by every
//! measure that matters — each is a loop that decides WHETHER to look
//! (`meeting_policy`), looks, and publishes about this node only when
//! `global.bootstrap` says to; each reads the same announcement of what a
//! stranger could dial; and a change to what this node says about itself has
//! to land in all three or it lands in none.
//!
//! They lived in `service_tasks.rs` among fifteen unrelated lifecycles, which
//! is how the last defect here happened: the announcement was captured once
//! before the loop in every one of them, and a listener that rotated left all
//! three publishing a port that had closed (report24 RUNTIME-3). Finding that
//! meant reading three widely separated stretches of a ten-thousand-line file
//! and noticing they were the same shape.
//!
//! What stayed behind, deliberately: the helpers these call
//! (`current_announcement`, `admit_lan_peer`, `dial_and_learn`, the rendezvous
//! address rules) are shared with bootstrap and its watchdog, so moving them
//! would have split THEIR lifecycle instead. Extraction without behaviour
//! change is the whole of this commit — every line below is the line that was
//! there, and the tests that read this source moved with it.

use futures::{StreamExt, stream::FuturesUnordered};
use std::sync::Arc;
use veil_util::discovery_network::DiscoveryNetworkName;
use veil_util::{lock, rlock};

fn local_discovery_network_name() -> DiscoveryNetworkName<'static> {
    if cfg!(feature = "testnet-seeds") {
        DiscoveryNetworkName::TESTNET
    } else {
        DiscoveryNetworkName::PRODUCTION
    }
}

use crate::types::{PeerConfigEntry, PeerId};

use super::rendezvous_order::{MeetingProbe, nearest_first};
use super::service_tasks::{
    LAN_CANDIDATE_GRACE, LanCandidate, MAX_LAN_PEERS, MAX_RENDEZVOUS_ATTEMPTS,
    MAX_RENDEZVOUS_PEERS, RENDEZVOUS_INTERVAL, addresses_we_already_hold, admit_lan_peer,
    bound_ports, current_announcement, dial_and_learn, evict_lan_candidate, free_lan_slot,
    lan_announce_for, rendezvous_address_is_new, rendezvous_address_is_self,
    rendezvous_destination_is_dialable, rendezvous_dial_is_ours, rendezvous_dial_scheme,
    stale_lan_candidates,
};
use super::{
    NodeRuntime, derive_node_id_from_bootstrap_peer, lock_state, lock_tasks, supervised_spawn,
};

/// The first retry after a remembered-peers pass in which an address did not
/// answer.
///
/// A pass right after a restart is the one most likely to fail, and for a
/// reason that clears itself in seconds: a peer still holds the session of
/// this node's PREVIOUS process — killed, crashed, or cut off without a
/// goodbye — and refuses the new one as a duplicate until it reaps the old.
/// Measured on a three-node stand: the seed let go of the stale session 32 s
/// after the restart, and the node, having tried once at 0.3 s, then sat
/// without a single seed for the full fifteen-minute cadence.
///
/// ANY address that did not answer, not "nobody answered": the first version
/// of this retried only a pass that met no one, and on the stand the same
/// pass met two neighbours and lost all three seeds — so it counted as a
/// success and the seeds still waited fifteen minutes.
const REMEMBERED_RETRY_FLOOR: std::time::Duration = std::time::Duration::from_secs(30);

/// Restrict optional fallback dials on a mobile consumer to the already
/// configured target. Pinned peers and dialling a known peer are separate.
pub(super) fn mobile_fallback_peer_target(config: &veil_cfg::Config) -> Option<usize> {
    (cfg!(any(target_os = "android", target_os = "ios"))
        && config
            .identity
            .as_ref()
            .is_some_and(|id| id.role == veil_cfg::NodeRole::Leaf)
        && !config.dht.participate
        && !config.global.bootstrap
        && config.global.meeting_policy == veil_cfg::MeetingPolicy::Fallback)
        .then_some(config.global.meeting_min_peers as usize)
}

/// Three relays with authenticated support for a reduced feed and current
/// receive registrations suffice for automatic discovery at its default
/// target. A legacy peer or a replaced registration cannot fill these slots.
pub(crate) fn mobile_fallback_target_met(
    registry: &veil_session::SessionTxRegistry,
    registered: &std::collections::HashMap<[u8; 32], u64>,
    target: usize,
    economy: bool,
) -> bool {
    registry.has_at_least_live_peers(target)
        || economy
            && target == veil_cfg::GlobalConfig::default_meeting_min_peers() as usize
            && registered
                .iter()
                .filter(|(relay, registration)| {
                    registry.live_registration(relay) == Some(**registration)
                        && registry.supports_reduced_route_gossip(relay)
                })
                .take(super::service_tasks::MIN_MOBILE_RECIPIENT_RELAYS)
                .count()
                == super::service_tasks::MIN_MOBILE_RECIPIENT_RELAYS
}

impl super::NodeServices {
    pub(super) fn mobile_fallback_is_satisfied(&self, target: Option<usize>) -> bool {
        target.is_some_and(|target| {
            mobile_fallback_target_met(
                &rlock!(self.session_tx_registry),
                &self.anonymity.recipient_registrations.borrow(),
                target,
                *self.mobile.discovery_economy.borrow(),
            )
        })
    }
}

/// How long until the next remembered-peers pass.
///
/// The ordinary cadence once a pass has reached every address it tried (or
/// found nothing it still needed to try). After passes where some address did
/// not answer, a doubling ladder from [`REMEMBERED_RETRY_FLOOR`] up to that
/// cadence: these are dials to a handful of addresses this node itself
/// reached before, so asking again soon costs nobody else anything, while
/// waiting can cost a node its only way in. An address that is dead for good
/// drives the ladder to the cadence within a few passes and stays there.
pub(crate) fn remembered_retry_after(failing_passes: u32) -> std::time::Duration {
    if failing_passes == 0 {
        return RENDEZVOUS_INTERVAL;
    }
    let factor = 1u32 << (failing_passes - 1).min(16);
    REMEMBERED_RETRY_FLOOR
        .saturating_mul(factor)
        .min(RENDEZVOUS_INTERVAL)
}

/// The count [`remembered_retry_after`] reads, after a pass that `tried`
/// addresses and `taken` of them answered. A pass that tried nothing — every
/// remembered address already held or not ours to dial — is not a failure,
/// and neither is one where everything tried answered.
pub(crate) fn next_failing_passes(failing_passes: u32, tried: usize, taken: usize) -> u32 {
    if taken < tried {
        failing_passes.saturating_add(1)
    } else {
        0
    }
}

/// Probe remembered addresses without letting stale mobile/UDP endpoints hold
/// up a reachable relay. Preserve the random candidate order and both pass
/// budgets. Count successes together with in-flight probes, so we never exceed
/// the peer budget or cancel a dial that has already claimed a peer-table row.
async fn dial_remembered_concurrently<F, Fut>(
    candidates: Vec<String>,
    mut start: F,
) -> (usize, usize)
where
    F: FnMut(String) -> Option<Fut>,
    Fut: std::future::Future<Output = Option<bool>>,
{
    let mut candidates = candidates.into_iter();
    let mut seen = std::collections::HashSet::new();
    let mut pending = FuturesUnordered::new();
    let mut tried = 0;
    let mut taken = 0;
    let mut target_met = false;
    loop {
        while !target_met
            && taken + pending.len() < MAX_RENDEZVOUS_PEERS
            && tried < MAX_RENDEZVOUS_ATTEMPTS
        {
            let Some(transport) = candidates.next() else {
                break;
            };
            if !seen.insert(transport.clone()) {
                continue;
            }
            if let Some(probe) = start(transport) {
                pending.push(probe);
                tried += 1;
            }
        }
        let Some(met) = pending.next().await else {
            break;
        };
        if let Some(met) = met {
            taken += usize::from(met);
        } else {
            // Give existing handshakes their ordinary completion path.
            target_met = true;
            tried -= 1;
        }
    }
    (tried, taken)
}

// Nostr authenticates a rotating pseudonym. Bind the endpoint separately
// to the bootstrap's transport key before any client reveals its device ID.
fn browser_binding(
    public: &str,
    secret: &str,
    label: &str,
    now: u64,
    url: &str,
) -> Option<Vec<String>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use veil_nostr::event::hex_lower;
    let pk: [u8; 32] = STANDARD.decode(public).ok()?.try_into().ok()?;
    let message = format!("veil.wss.v1\n{label}\n{now}\n{url}");
    let sig = veil_crypto::sign_message(
        veil_cfg::SignatureAlgorithm::Ed25519,
        public,
        secret,
        message.as_bytes(),
    )
    .ok()?;
    Some(vec!["veil".into(), hex_lower(&pk), hex_lower(&sig)])
}

async fn browser_endpoint(path: &std::path::Path) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let metadata = tokio::fs::symlink_metadata(path).await.ok()?;
    if !metadata.is_file() || metadata.modified().ok()?.elapsed().ok()?.as_secs() > 60 {
        return None;
    }
    let mut url = String::new();
    tokio::fs::File::open(path)
        .await
        .ok()?
        .take(160)
        .read_to_string(&mut url)
        .await
        .ok()?;
    let url = url.trim();
    let authority = url.strip_prefix("wss://")?.strip_suffix("/ws")?;
    if let Ok(ip) = authority.parse::<std::net::Ipv4Addr>() {
        // Match the browser's canonical public IPv4 subset. No userinfo,
        // alternate numeric notation, explicit port or local network.
        let [a, b, c, _] = ip.octets();
        let excluded = matches!(
            (a, b, c),
            (0 | 10 | 127 | 224..=255, _, _)
                | (100, 64..=127, _)
                | (169, 254, _)
                | (172, 16..=31, _)
                | (192, 0, 0 | 2)
                | (192, 88, 99)
                | (192, 168, _)
                | (198, 18 | 19, _)
                | (198, 51, 100)
                | (203, 0, 113)
        );
        return (!excluded && ip.to_string() == authority).then(|| url.to_owned());
    }
    let host = authority.strip_suffix(".trycloudflare.com")?;
    (!host.is_empty()
        && host.len() <= 63
        && !host.starts_with('-')
        && !host.ends_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then(|| url.to_owned())
}

impl NodeRuntime {
    pub fn spawn_mainline_discovery_task(&mut self, config: &veil_cfg::Config) {
        if !config
            .global
            .meeting_points
            .includes(veil_cfg::MeetingPoint::DhtBitTorrent)
        {
            return;
        }
        let my_pubkey = self.identity.local_identity.public_key.clone();

        // What we would tell the LAN about ourselves answers the same question
        // here: which listener a stranger could dial. The DHT carries no scheme,
        // so the one we advertise is the one we expect of others -- a network
        // runs one transport.
        //
        // Recomputed INSIDE the loop, from the listener table, because a
        // listener rotates: captured here once, it was published for the life
        // of the process, and the port it named closed with the old listener's
        // grace (report24 RUNTIME-3).
        let my_nonce = self.identity.local_identity.nonce.clone();
        let announce_config = config.clone();
        let network = if cfg!(feature = "testnet-seeds") {
            veil_mainline::rendezvous::Network::Testnet
        } else {
            veil_mainline::rendezvous::Network::Production
        };
        let rendezvous = config.rendezvous.clone();
        let default_name = local_discovery_network_name();
        if rendezvous.network_name(default_name).is_none() {
            self.logger.warn(
                "mainline.invalid_network",
                "invalid rendezvous network configuration",
            );
            return;
        }
        let announce_self = config.global.bootstrap;
        let announce_schedule = config.global.announce_schedule;
        let policy = config.global.meeting_policy;
        let want_peers = config.global.meeting_min_peers;
        let peer_target = mobile_fallback_peer_target(config);
        let mut economy = self.mobile.discovery_economy.subscribe();
        let live_sessions = Arc::clone(&self.live_sessions);
        let dial_scheme = rendezvous_dial_scheme(config);

        let logger = self.logger.clone();
        let access = self.access();
        let state = Arc::clone(&self.state);

        let Some(shutdown_tx) = self.shutdown_tx.clone() else {
            return;
        };
        let manual_seeds = config.global.mainline_seeds.clone();
        let host_snapshot = self
            .mainline_snapshot
            .clone()
            .filter(|_| !config.persist_enabled && self.configured_private_network.is_none());
        let cache_path = config
            .global
            .discovered_peers_cache_path
            .clone()
            .filter(|_| config.persist_enabled && self.configured_private_network.is_none());
        let handle = supervised_spawn(Arc::clone(&self.logger), "mainline_discovery", async move {
            use veil_mainline::client::{Client, PUBLIC_ROUTERS, random_node_id};
            use veil_mainline::lookup::{Limits, announce};
            use veil_mainline::rendezvous::discovery_points;
            let Some(name) = rendezvous.network_name(default_name) else {
                return;
            };

            let client = match Client::bind(random_node_id()).await {
                Ok(c) => c,
                Err(e) => {
                    logger.warn(
                        "mainline.bind_failed",
                        format!("layer 7 is off for this run: {e}"),
                    );
                    return;
                }
            };
            let (cache, mut contacts) = if let Some(path) = cache_path {
                tokio::task::spawn_blocking(move || {
                    let cache = super::mainline_cache::Cache::open(path.into()).map(Arc::new);
                    let contacts = cache.as_ref().and_then(|c| c.load()).unwrap_or_default();
                    (cache, contacts)
                })
                .await
                .unwrap_or_default()
            } else {
                (
                    None,
                    host_snapshot
                        .as_ref()
                        .map(|s| s.begin())
                        .unwrap_or_default(),
                )
            };

            let mut ticker = tokio::time::interval(RENDEZVOUS_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = economy.changed(), if peer_target.is_some() => {
                        if *economy.borrow_and_update() { continue; }
                    }
                }
                // WHERE, asked once per pass for the same reason WHEN is: the
                // listener a stranger could dial is a fact about now, not about
                // startup.
                let (me, my_address) =
                    current_announcement(&state, &announce_config, &my_pubkey, &my_nonce);
                // WHEN, as opposed to where. Asked once per pass rather than at
                // spawn: at spawn this node has no sessions yet, so a startup
                // check would always read "nobody" and `fallback` would mean
                // nothing at all.
                let live_peers = lock!(live_sessions).len();
                if !policy.permits_looking(live_peers, want_peers, announce_self)
                    || access.mobile_fallback_is_satisfied(peer_target)
                {
                    // NEXT pass, not never. A node that has peers now may have
                    // none in fifteen minutes, and that is exactly the case
                    // `fallback` exists for.
                    logger.debug(
                        "mainline.not_needed",
                        format!(
                            "{live_peers} peer(s), wanted {want_peers}, policy \
                             {policy}: the rendezvous is not asked this round"
                        ),
                    );
                    continue;
                }

                let net = (&client, std::time::Duration::from_secs(4));
                let mut taken = 0usize;
                // Every dial spends budget, success or not. See MAX_RENDEZVOUS_ATTEMPTS.
                let mut tried = 0usize;
                let mut already_had = 0usize;
                let mut target_met = false;
                let legacy =
                    (rendezvous.legacy && rendezvous.key.is_empty() && name == default_name)
                        .then(|| (network, veil_util::unix_secs_now_u64()));

                // Gather all selected points before dialing, preserving the
                // shared candidate ordering and dial budget.
                let mut candidates: Vec<String> = Vec::new();
                let mut seen = std::collections::HashSet::new();
                // Lazy and shared for this pass only. Retry DNS next pass after
                // a cold-start failure, and skip it entirely for warm lookups.
                let routers = tokio::sync::OnceCell::new();
                for info_hash in discovery_points(name, &rendezvous.key, legacy) {
                    let resolve = async {
                        routers
                            .get_or_init(|| async {
                                let mut seeds = Vec::new();
                                for router in PUBLIC_ROUTERS {
                                    if let Ok(Ok(addrs)) = tokio::time::timeout(
                                        std::time::Duration::from_secs(1),
                                        tokio::net::lookup_host(*router),
                                    )
                                    .await
                                    {
                                        seeds.extend(
                                            addrs
                                                .filter(|a| a.is_ipv4() || client.has_ipv6())
                                                .take(8),
                                        );
                                    }
                                }
                                if seeds.is_empty() {
                                    logger.warn(
                                        "mainline.no_routers",
                                        "no router resolved; will retry on a later pass",
                                    );
                                }
                                seeds
                            })
                            .await
                            .clone()
                    };
                    let found = contacts
                        .lookup_with_seeds(
                            &net,
                            info_hash,
                            Limits::default(),
                            client.has_ipv6(),
                            &manual_seeds,
                            resolve,
                        )
                        .await;
                    if !found.responders.is_empty()
                        && let Some(snapshot) = &host_snapshot
                    {
                        snapshot.update(&contacts);
                    }
                    if !found.responders.is_empty()
                        && let Some(cache) = cache.clone()
                    {
                        let rows = contacts.snapshot();
                        if !matches!(
                            tokio::task::spawn_blocking(move || cache.save(&rows)).await,
                            Ok(Ok(()))
                        ) {
                            logger.warn(
                                "mainline.cache_write_failed",
                                "keeping Mainline contacts in memory",
                            );
                        }
                    }
                    logger.info(
                        "mainline.looked",
                        format!(
                            "{} quer(ies), {} DHT node(s) answered, {} address(es) at the rendezvous",
                            found.queries,
                            found.responders.len(),
                            found.peers.len()
                        ),
                    );

                    // ASKED EVERY PASS, like WHERE and WHEN above. A window
                    // decided at spawn would hold this node open all night
                    // because it happened to start inside its shift.
                    let announcing = announce_self
                        && announce_schedule.announcing_at(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0),
                            &access.local_node_id,
                        );
                    if announcing && let Some(ref me) = me {
                        let accepted = announce(&net, info_hash, me.port, &found.closest).await;
                        logger.info(
                            "mainline.announced",
                            format!(
                                "this node is listed at port {} with {accepted} of {} DHT node(s)",
                                me.port,
                                found.closest.len()
                            ),
                        );
                    }

                    // NOT gated on `me`. Announcing needs something to announce;
                    // dialling needs only a scheme, and a node with no listener --
                    // every client -- has one to dial with and nothing to offer.
                    //
                    // No `take` here any more: the budget is spent below, on an
                    // order this node drew. Truncating the INDEX's order first
                    // would hand the same few addresses the front of the queue
                    // before the draw could reach the rest.
                    for addr in &found.peers {
                        if !rendezvous_destination_is_dialable(&addr.ip().to_string()) {
                            logger.debug(
                                "mainline.not_dialable",
                                format!("{addr} is not a public address; not dialled"),
                            );
                            continue;
                        }
                        let transport = format!("{dial_scheme}://{addr}");
                        if seen.insert(transport.clone()) {
                            candidates.push(transport);
                        }
                    }
                }

                // WHO GETS CALLED, and it is not whoever the index listed first.
                // See `rendezvous_order`: a fresh probe per pass, nearest
                // first, widening outward as dials fail until the budget runs
                // out or four peers answer.
                let considered = candidates.len();
                for transport in nearest_first(&MeetingProbe::fresh(), candidates) {
                    if taken >= MAX_RENDEZVOUS_PEERS || tried >= MAX_RENDEZVOUS_ATTEMPTS {
                        break;
                    }
                    let transport = transport.as_str();
                    if rendezvous_address_is_self(my_address.as_ref(), transport) {
                        logger.debug(
                            "mainline.self",
                            format!("{transport} is this node's own announcement"),
                        );
                        continue;
                    }
                    // Already ours, by any route. See `rendezvous_address_is_new`.
                    let known: Vec<PeerConfigEntry> =
                        lock_state(&state).peers.values().cloned().collect();
                    let live =
                        addresses_we_already_hold(&live_sessions, &access.discovered_peers_cache);
                    if !rendezvous_address_is_new(&known, &live, transport) {
                        already_had += 1;
                        logger.debug(
                            "mainline.already_known",
                            format!("{transport} is already a peer; not dialled"),
                        );
                        continue;
                    }
                    if !rendezvous_dial_is_ours(
                        announce_self,
                        &access.local_node_id,
                        &access.discovered_peers_cache,
                        transport,
                    ) {
                        logger.debug(
                            "mainline.theirs_to_call",
                            format!("{transport} keeps the outbound; not dialled"),
                        );
                        continue;
                    }
                    match dial_and_learn(&access, &state, transport, &shutdown_tx, peer_target)
                        .await
                    {
                        Ok(Some(node)) => {
                            tried += 1;
                            taken += 1;
                            logger.info(
                                "mainline.met",
                                format!("met {node} at {transport}, learned from the rendezvous"),
                            );
                        }
                        Ok(None) => {
                            target_met = true;
                            break;
                        }
                        Err(e) => {
                            tried += 1;
                            logger.debug("mainline.unreachable", format!("{transport}: {e}"));
                        }
                    }
                }
                logger.debug(
                    "mainline.considered",
                    format!(
                        "{considered} dialable address(es) at the rendezvous, \
                         {tried} tried in this pass's own order"
                    ),
                );

                if taken == 0 && !target_met {
                    // Two different facts, and the old message told the wrong one:
                    // a node already in session with everybody at the rendezvous
                    // was reported as unable to reach anyone.
                    if already_had > 0 {
                        logger.info(
                            "mainline.already_connected",
                            format!(
                                "everybody at the rendezvous ({already_had}) is \
                                 already a peer of this node"
                            ),
                        );
                    } else {
                        logger.info(
                            "mainline.nobody",
                            "the rendezvous named nobody this node could reach",
                        );
                    }
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }

    /// Bootstrap layer 8: find peers through public Nostr relays.
    ///
    /// The same shape as layer 7 and for a different network: a node posts a
    /// small signed record under a rendezvous label that moves daily, and
    /// reads the records other nodes posted under it. What this one buys that
    /// the DHT does not is TLS on 443 — the DHT is UDP, and a network that
    /// drops UDP leaves layers 6 and 7 with nothing.
    ///
    /// Announcing stays with `global.bootstrap`, as it does at every meeting
    /// point: looking costs exposure to the relays asked, being listed costs
    /// exposure to anyone who reads them.
    pub fn spawn_nostr_discovery_task(&mut self, config: &veil_cfg::Config) {
        if !config
            .global
            .meeting_points
            .includes(veil_cfg::MeetingPoint::Nostr)
        {
            return;
        }
        // What this node ADVERTISES is no longer consulted for how it DIALS —
        // see `rendezvous_dial_scheme`. Only the address it publishes about
        // itself is still needed here, and it is read per pass rather than at
        // spawn: a rotated listener leaves a captured one naming a closed port
        // (report24 RUNTIME-3).
        let my_pubkey = self.identity.local_identity.public_key.clone();
        let my_nonce = self.identity.local_identity.nonce.clone();
        let announce_config = config.clone();
        let network = if cfg!(feature = "testnet-seeds") {
            veil_nostr::rendezvous::Network::Testnet
        } else {
            veil_nostr::rendezvous::Network::Production
        };
        let rendezvous = config.rendezvous.clone();
        let default_name = local_discovery_network_name();
        if rendezvous.network_name(default_name).is_none() {
            self.logger.warn(
                "nostr.invalid_network",
                "invalid rendezvous network configuration",
            );
            return;
        }
        let announce_self = config.global.bootstrap;
        let announce_schedule = config.global.announce_schedule;
        let policy = config.global.meeting_policy;
        let want_peers = config.global.meeting_min_peers;
        let peer_target = mobile_fallback_peer_target(config);
        let mut economy = self.mobile.discovery_economy.subscribe();
        let live_sessions = Arc::clone(&self.live_sessions);
        let dial_scheme = rendezvous_dial_scheme(config);
        let secret = self.identity.local_identity.private_key.clone();
        let browser_algo = self.identity.local_identity.algo;

        let logger = self.logger.clone();
        let access = self.access();
        let state = Arc::clone(&self.state);
        let ctx = Arc::clone(&self.transport_ctx);

        let Some(shutdown_tx) = self.shutdown_tx.clone() else {
            return;
        };
        let handle = supervised_spawn(Arc::clone(&self.logger), "nostr_discovery", async move {
            use veil_nostr::client::{DEFAULT_TIMEOUT, PUBLIC_RELAYS, publish, query_labels};
            use veil_nostr::event::{KIND_APP_DATA, hex_lower, sign};
            use veil_nostr::rendezvous::{discovery_labels, epoch_of, identity_from_seed};
            let Some(name) = rendezvous.network_name(default_name) else {
                return;
            };

            // Keep the native discovery cadence unchanged. Only bootstrap operators
            // explicitly running a tunnel publisher need the extra timer.
            let endpoint_file = std::env::var_os("VEIL_WSS_ENDPOINT_FILE")
                .filter(|_| announce_self)
                .map(std::path::PathBuf::from);
            let mut check = tokio::time::interval(std::time::Duration::from_secs(10));
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last: Option<(String, tokio::time::Instant)> = None;
            let mut ticker = tokio::time::interval(RENDEZVOUS_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = check.tick(), if endpoint_file.is_some() => {
                        let Some(path) = endpoint_file.as_ref() else { continue };
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
                        if !announce_schedule.announcing_at(now, &access.local_node_id) {
                            continue;
                        }
                        let Some(url) = browser_endpoint(path).await else { continue };
                        if last.as_ref().is_some_and(|(previous, at)| previous == &url && at.elapsed().as_secs() < 120) {
                            continue;
                        }
                        let label = format!("{}.wss.v1", veil_nostr::rendezvous::keyed_label(name, &rendezvous.key));
                        let key = identity_from_seed(secret.as_bytes(), epoch_of(now));
                        if browser_algo != veil_cfg::SignatureAlgorithm::Ed25519 { continue; }
                        let Some(binding) = browser_binding(&my_pubkey, &secret, &label, now, &url) else { continue };
                        let event = sign(&key, now as i64, KIND_APP_DATA,
                            vec![vec!["d".into(), label], vec!["expiration".into(), (now + 300).to_string()], binding], &url);
                        let mut pending = FuturesUnordered::new();
                        for &relay in PUBLIC_RELAYS {
                            pending.push(publish(&ctx, relay, &event, DEFAULT_TIMEOUT));
                        }
                        let mut accepted = 0;
                        while let Some(result) = pending.next().await {
                            if result.is_ok() { accepted += 1; }
                        }
                        logger.info("nostr.browser", format!("WSS announcement accepted by {accepted} relays"));
                        last = Some((url, tokio::time::Instant::now()));
                        continue;
                    }
                    _ = ticker.tick() => {}
                    _ = economy.changed(), if peer_target.is_some() => {
                        if *economy.borrow_and_update() { continue; }
                    }
                }
                // The listener a stranger could dial, as it is now.
                let (_, my_address) =
                    current_announcement(&state, &announce_config, &my_pubkey, &my_nonce);
                // Per pass, not at spawn: at spawn there are no sessions yet,
                // so `fallback` would read "nobody" every time and mean nothing.
                let live_peers = lock!(live_sessions).len();
                if !policy.permits_looking(live_peers, want_peers, announce_self)
                    || access.mobile_fallback_is_satisfied(peer_target)
                {
                    logger.debug(
                        "nostr.not_needed",
                        format!(
                            "{live_peers} peer(s), wanted {want_peers}, policy \
                             {policy}: the relays are not asked this round"
                        ),
                    );
                    continue;
                }

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let legacy =
                    (rendezvous.legacy && rendezvous.key.is_empty() && name == default_name)
                        .then_some((network, now));
                let labels = discovery_labels(name, &rendezvous.key, legacy);
                // Filter our current and previous announcement authors;
                // the named label is permanent but author rotation remains.
                let epoch = epoch_of(now);
                let my_authors: Vec<String> = (0..2u64)
                    .map(|back| {
                        hex_lower(
                            &identity_from_seed(secret.as_bytes(), epoch.saturating_sub(back))
                                .verifying_key()
                                .to_bytes(),
                        )
                    })
                    .collect();

                let announcing = announce_self
                    && announce_schedule.announcing_at(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                        &access.local_node_id,
                    );
                if announcing && let Some((ref host, port)) = my_address {
                    // Publish the named point and, during migration, the
                    // current legacy point. Never publish the previous one.
                    let key = identity_from_seed(secret.as_bytes(), epoch_of(now));
                    let content =
                        // Through `SocketAddr`, so a v6 address keeps its
                        // brackets. `public_address_for` strips them, and
                        // `{host}:{port}` then produced `2001:db8::1:5556` —
                        // a string whose last colon is part of the address, so
                        // every receiver split it in the wrong place and the
                        // record was unusable (report21 V20-M3b).
                        match host.parse::<std::net::IpAddr>() {
                            Ok(ip) => std::net::SocketAddr::new(ip, port).to_string(),
                            Err(_) => format!("{host}:{port}"),
                        };
                    let mut stored = 0usize;
                    let mut offered = 0usize;
                    for label in labels.iter().take(2) {
                        let event = sign(
                            &key,
                            now as i64,
                            KIND_APP_DATA,
                            vec![vec!["d".to_owned(), label.clone()]],
                            &content,
                        );
                        let pending = FuturesUnordered::new();
                        for &relay in PUBLIC_RELAYS {
                            let request = publish(&ctx, relay, &event, DEFAULT_TIMEOUT);
                            pending.push(async move { (relay, request.await) });
                        }
                        let mut pending = pending;
                        while let Some((relay, result)) = pending.next().await {
                            offered += 1;
                            match result {
                                Ok(()) => stored += 1,
                                Err(e) => {
                                    logger.debug("nostr.publish_failed", format!("{relay}: {e}"))
                                }
                            }
                        }
                    }
                    logger.info(
                        "nostr.announced",
                        format!(
                            "this node is listed as {host}:{port}: {stored} of {offered} publications accepted"
                        ),
                    );
                }

                let mut taken = 0usize;
                // Every dial spends budget, success or not. See MAX_RENDEZVOUS_ATTEMPTS.
                let mut tried = 0usize;
                let mut already_had = 0usize;
                let mut target_met = false;
                let mut seen = std::collections::HashSet::new();
                // Every relay and selected label, gathered before a single dial:
                // the draw has to run over the whole rendezvous, not over
                // whichever relay answered first.
                let mut candidates: Vec<String> = Vec::new();
                // The relay set is fixed locally. One socket per relay, no
                // detached tasks. Drain results as they arrive, but keep the
                // random draw below independent of response latency.
                let pending = FuturesUnordered::new();
                for &relay in PUBLIC_RELAYS {
                    let request = query_labels(
                        &ctx,
                        relay,
                        KIND_APP_DATA,
                        &labels,
                        MAX_RENDEZVOUS_PEERS * 4,
                        DEFAULT_TIMEOUT,
                    );
                    pending.push(async move { (relay, request.await) });
                }
                let mut pending = pending;
                while let Some((relay, answers)) = pending.next().await {
                    for answer in answers {
                        let events = match answer {
                            Ok(events) => events,
                            Err(e) => {
                                logger.debug("nostr.query_failed", format!("{relay}: {e}"));
                                continue;
                            }
                        };
                        logger.info(
                            "nostr.looked",
                            format!("{relay}: {} record(s) at the rendezvous", events.len()),
                        );

                        for event in events {
                            // No budget check here any more: this loop only
                            // COLLECTS. Stopping it early would mean the
                            // relays asked first decide who is in the draw,
                            // which is the bias one layer up from the one this
                            // change removes.
                            //
                            // A relay is a stranger's server and the content is
                            // whatever somebody signed. Take an address from it
                            // and nothing else: the scheme is OURS, as it is at
                            // the DHT, because a network runs one transport and
                            // a stranger does not get to choose ours.
                            let Some((host, port)) = event.content.rsplit_once(':') else {
                                continue;
                            };
                            if host.is_empty() || port.parse::<u16>().is_err() {
                                continue;
                            }
                            if !rendezvous_destination_is_dialable(host) {
                                logger.debug(
                                    "nostr.not_dialable",
                                    format!("{host} is not a public address; not dialled"),
                                );
                                continue;
                            }
                            // ONE spelling per endpoint, and every key below
                            // derives from it — the dedup set, the shuffled
                            // order, the known/live comparisons (report27
                            // V27).
                            let Some(transport) =
                                crate::runtime::service_tasks::canonical_rendezvous_transport(
                                    &dial_scheme,
                                    host,
                                    port,
                                )
                            else {
                                continue;
                            };
                            if !seen.insert(transport.clone()) {
                                continue;
                            }
                            // Ours, by the one field that says so exactly. The
                            // address check below catches it too, but only when
                            // this node has an address to compare -- and a node
                            // that announces always has an author.
                            if my_authors.contains(&event.pubkey) {
                                logger.debug(
                                    "nostr.self",
                                    format!("{transport} is this node's own record"),
                                );
                                continue;
                            }
                            candidates.push(transport);
                        }
                    }
                }

                // WHO GETS CALLED. A relay honours `limit` by returning the
                // NEWEST records, so walking the relays' order means the hosts
                // that republished most recently are rung by everybody at once.
                // The order below is this node's own: see `rendezvous_order`.
                let considered = candidates.len();
                for transport in nearest_first(&MeetingProbe::fresh(), candidates) {
                    if taken >= MAX_RENDEZVOUS_PEERS || tried >= MAX_RENDEZVOUS_ATTEMPTS {
                        break;
                    }
                    let transport = transport.as_str();
                    if rendezvous_address_is_self(my_address.as_ref(), transport) {
                        logger.debug(
                            "nostr.self",
                            format!("{transport} is this node's own address"),
                        );
                        continue;
                    }
                    let known: Vec<PeerConfigEntry> =
                        lock_state(&state).peers.values().cloned().collect();
                    let live =
                        addresses_we_already_hold(&live_sessions, &access.discovered_peers_cache);
                    if !rendezvous_address_is_new(&known, &live, transport) {
                        already_had += 1;
                        logger.debug(
                            "nostr.already_known",
                            format!("{transport} is already a peer; not dialled"),
                        );
                        continue;
                    }
                    if !rendezvous_dial_is_ours(
                        announce_self,
                        &access.local_node_id,
                        &access.discovered_peers_cache,
                        transport,
                    ) {
                        logger.debug(
                            "nostr.theirs_to_call",
                            format!("{transport} keeps the outbound; not dialled"),
                        );
                        continue;
                    }
                    match dial_and_learn(&access, &state, transport, &shutdown_tx, peer_target)
                        .await
                    {
                        Ok(Some(node)) => {
                            tried += 1;
                            taken += 1;
                            logger.info(
                                "nostr.met",
                                format!("met {node} at {transport}, learned from a relay"),
                            );
                        }
                        Ok(None) => {
                            target_met = true;
                            break;
                        }
                        Err(e) => {
                            tried += 1;
                            logger.debug("nostr.unreachable", format!("{transport}: {e}"));
                        }
                    }
                }

                logger.debug(
                    "nostr.considered",
                    format!(
                        "{considered} address(es) at the relays, {tried} tried \
                         in this pass's own order"
                    ),
                );

                if taken == 0 && !target_met {
                    if already_had > 0 {
                        logger.info(
                            "nostr.already_connected",
                            format!(
                                "everybody at the rendezvous ({already_had}) is \
                                 already a peer of this node"
                            ),
                        );
                    } else {
                        logger.info(
                            "nostr.nobody",
                            "the relays named nobody this node could reach",
                        );
                    }
                }
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }

    /// Bootstrap layer 6: look for peers on the local network, and tell it we
    /// are here.
    ///
    /// Off unless `global.local_discovery` says otherwise, and that default is
    /// the point rather than caution — announcing tells whatever network this
    /// machine is plugged into that a machine on it runs veil, and only the
    /// person at the keyboard knows whose network that is.
    ///
    /// Unlike the DNS and HTTPS layers this one does not stop after a first
    /// answer: a laptop that joins a LAN an hour after boot should still find
    /// the node that was already there, and the node already there should hear
    /// the laptop. It runs for the life of the node, capped at
    /// [`MAX_LAN_PEERS`] contributions so a talkative neighbour cannot fill
    /// the peer table by itself.
    /// Bootstrap layer 6b: the addresses this node reached before.
    ///
    /// A node that finds its first peer at a meeting point forgets it the
    /// moment it stops: the peer table lives in memory and the config a node
    /// boots from is composed fresh, so nothing carries a met address across a
    /// restart. Every launch therefore paid the whole discovery cost again —
    /// reported from the field as "узлы, которые получаем через Nostr /
    /// mainline DHT не сохраняются между перезапусками, клиент их заново
    /// набирает".
    ///
    /// These are NOT vouched-for peers. No key, no nonce, nothing claimed
    /// about who is there — they are places to look, exactly as a rendezvous
    /// address is, and they take the same road: dial, and let the handshake
    /// say who answered or drop the row. That is why they are plain strings
    /// and not `[[bootstrap_peers]]`, which demands a public key the
    /// discovering node never had.
    ///
    /// Filtered exactly as a rendezvous find is, and for the same reasons: a
    /// remembered address that has since become this node's own, or one it is
    /// already in session with, or one whose side of the pair holds the
    /// outbound, must not be dialled twice over.
    pub fn spawn_remembered_peers_task(&mut self, config: &veil_cfg::Config) {
        let remembered = config.global.remembered_peers.clone();
        if remembered.is_empty() {
            return;
        }
        let policy = config.global.meeting_policy;
        let want_peers = config.global.meeting_min_peers;
        let peer_target = mobile_fallback_peer_target(config);
        let mut economy = self.mobile.discovery_economy.subscribe();
        let live_sessions = Arc::clone(&self.live_sessions);
        let announce_config = config.clone();
        // Whether anybody could dial US — the same fact the meeting-point
        // passes carry, and the reason the direction tiebreak may apply at
        // all. A node that announces nothing has to keep every outbound.
        let announce_self = config.global.bootstrap;
        let my_pubkey = self.identity.local_identity.public_key.clone();
        let my_nonce = self.identity.local_identity.nonce.clone();
        let logger = self.logger.clone();
        let access = self.access();
        let state = Arc::clone(&self.state);
        let Some(shutdown_tx) = self.shutdown_tx.clone() else {
            return;
        };
        let handle = supervised_spawn(Arc::clone(&self.logger), "remembered_peers", async move {
            // Straight away, then on the rendezvous cadence — or sooner while
            // passes meet nobody, see `remembered_retry_after`. The point is
            // to be in session BEFORE the first meeting-point pass, so a
            // restart costs a dial rather than a discovery round.
            let mut failing_passes = 0u32;
            let mut first = true;
            loop {
                if !first {
                    tokio::select! {
                        _ = tokio::time::sleep(remembered_retry_after(failing_passes)) => {}
                        _ = economy.changed(), if peer_target.is_some() => {
                            if *economy.borrow_and_update() { continue; }
                        }
                    }
                }
                first = false;
                let live_peers = lock!(live_sessions).len();
                // `announce_self: false` — remembering costs nothing to anyone
                // else and offers nothing, so the fallback policy asks only
                // whether this node still needs peers.
                if !policy.permits_looking(live_peers, want_peers, false)
                    || access.mobile_fallback_is_satisfied(peer_target)
                {
                    failing_passes = 0;
                    continue;
                }
                let (_, my_address) =
                    current_announcement(&state, &announce_config, &my_pubkey, &my_nonce);
                let candidates = nearest_first(&MeetingProbe::fresh(), remembered.clone());
                let (tried, taken) = dial_remembered_concurrently(candidates, |transport| {
                    if rendezvous_address_is_self(my_address.as_ref(), &transport) {
                        return None;
                    }
                    let known: Vec<PeerConfigEntry> =
                        lock_state(&state).peers.values().cloned().collect();
                    let live =
                        addresses_we_already_hold(&live_sessions, &access.discovered_peers_cache);
                    if !rendezvous_address_is_new(&known, &live, &transport) {
                        return None;
                    }
                    if !rendezvous_dial_is_ours(
                        announce_self,
                        &access.local_node_id,
                        &access.discovered_peers_cache,
                        &transport,
                    ) {
                        return None;
                    }
                    let access = &access;
                    let state = &state;
                    let shutdown_tx = &shutdown_tx;
                    let logger = &logger;
                    Some(async move {
                        match dial_and_learn(access, state, &transport, shutdown_tx, peer_target)
                            .await
                        {
                            Ok(Some(node)) => {
                                logger.info(
                                    "remembered.met",
                                    format!("met {node} at {transport}, remembered from before"),
                                );
                                Some(true)
                            }
                            Ok(None) => None,
                            Err(e) => {
                                logger.debug("remembered.unreachable", format!("{transport}: {e}"));
                                Some(false)
                            }
                        }
                    })
                })
                .await;
                failing_passes = next_failing_passes(failing_passes, tried, taken);
                logger.debug(
                    "remembered.pass",
                    format!(
                        "{} remembered address(es), {tried} tried, {taken} met; next pass in {}s",
                        remembered.len(),
                        remembered_retry_after(failing_passes).as_secs()
                    ),
                );
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }

    pub fn spawn_lan_discovery_task(&mut self, config: &veil_cfg::Config) {
        if !config
            .global
            .meeting_points
            .includes(veil_cfg::MeetingPoint::LocalNetwork)
        {
            return;
        }
        let my_pubkey = self.identity.local_identity.public_key.clone();
        let announce = lan_announce_for(
            config,
            &my_pubkey,
            &self.identity.local_identity.nonce,
            &bound_ports(&self.listens()),
        );
        if announce.is_none() {
            // Not a reason to stop. Having nothing to SAY is not having
            // nothing to HEAR: an outbound-only node, or one whose identity
            // key the LAN payload cannot carry, still wants to find the
            // neighbour that does listen. Returning here made passive
            // discovery depend on the ability to announce, which is the
            // opposite of what the rule below says (report21 V20-M4).
            self.logger.info(
                "lan_discovery.nothing_to_say",
                "local discovery is on and no listener of this node is \
                 reachable from the wire: listening without announcing",
            );
        }

        // `global.bootstrap` governs THE ANNOUNCE, in its own words, and "a node
        // with this off still USES the permissionless layers -- it asks and it
        // listens. Only publishing is opt-in." Layers 7 and 8 honoured that;
        // this one transmitted regardless, putting a stable identity key, PoW
        // nonce, port and scheme on the wire for every machine on the segment.
        let announce_self = config.global.bootstrap && announce.is_some();
        // What is announced is refreshed per pass — a listener rotates, and
        // the payload built here names the port it had at startup
        // (report24 RUNTIME-3).
        let my_pubkey = self.identity.local_identity.public_key.clone();
        let my_nonce = self.identity.local_identity.nonce.clone();
        let announce_config = config.clone();
        let logger = self.logger.clone();
        let state = Arc::clone(&self.state);
        let dht = Arc::clone(&self.dht);
        let access = self.access();
        let shutdown_tx = self.shutdown_tx.clone();

        let handle = supervised_spawn(Arc::clone(&self.logger), "lan_discovery", async move {
            let bound = match announce {
                Some(a) => veil_bootstrap::LanDiscovery::bind(a).await,
                None => veil_bootstrap::LanDiscovery::bind_listen_only().await,
            };
            let mut discovery = match bound {
                Ok(d) => d,
                Err(e) => {
                    // A host with no multicast-capable interface, or a port
                    // held by something that refuses to share it. Neither is
                    // this node's fault and neither should end its startup.
                    logger.warn(
                        "lan_discovery.bind_failed",
                        format!("local discovery is off for this run: {e}"),
                    );
                    return;
                }
            };
            logger.info(
                "lan_discovery.listening",
                format!(
                    "announcing on the local network: a few times in the first \
                     minute, then every {}s",
                    veil_bootstrap::DEFAULT_ANNOUNCE_INTERVAL.as_secs()
                ),
            );

            // The loop is driven HERE rather than inside veil-bootstrap. A
            // driver spawned from in there would be owned by a `JoinHandle`,
            // and a handle dropped when this task is aborted DETACHES rather
            // than aborting -- which is how a socket outlives the node that
            // opened it. Aborting this one task stops everything.
            let mut seen: std::collections::BTreeMap<String, LanCandidate> =
                std::collections::BTreeMap::new();
            let mut capped_logged = false;
            let mut sent: u32 = 0;
            // Absolute deadlines rather than a repeating timer: the receive
            // branch runs between them, and an absolute deadline cannot drift
            // however long a datagram takes to handle.
            let mut next_announce = tokio::time::Instant::now();
            loop {
                let bp = tokio::select! {
                    _ = tokio::time::sleep_until(next_announce), if announce_self => {
                        // The listener may have rotated since the last one.
                        // Set whatever is current, including nothing: a stale
                        // port is worse than a pass that says nothing, because
                        // a neighbour acts on it.
                        let (fresh, _) = current_announcement(
                            &state,
                            &announce_config,
                            &my_pubkey,
                            &my_nonce,
                        );
                        discovery.set_announce(fresh);
                        if let Err(e) = discovery.announce_once().await {
                            // A LAN that will not take a multicast datagram is
                            // an ordinary state (no route, interface down, a
                            // laptop with the lid shut). It must not end the
                            // layer -- the next tick may find the wire back.
                            logger.debug(
                                "lan_discovery.announce_failed",
                                format!("{e}"),
                            );
                        }
                        sent = sent.saturating_add(1);
                        next_announce =
                            tokio::time::Instant::now() + veil_bootstrap::announce_delay(sent);
                        continue;
                    }
                    heard = discovery.recv_peer() => match heard {
                        Ok(Some(bp)) => bp,
                        Ok(None) => continue,
                        Err(e) => {
                            logger.warn(
                                "lan_discovery.recv_failed",
                                format!("local discovery is off for this run: {e}"),
                            );
                            return;
                        }
                    },
                };

                // Give back the slots of announces that never became peers,
                // BEFORE deciding on this one: otherwise eight datagrams are
                // all it takes to close local discovery for the run.
                if !seen.is_empty() {
                    let connected: std::collections::HashSet<[u8; 32]> = {
                        let g = lock!(access.live_sessions);
                        g.values()
                            .filter(|i| i.state == crate::types::SessionState::Active)
                            .filter_map(|i| i.node_id.as_ref().map(|n| *n.as_bytes()))
                            .collect()
                    };
                    for key in stale_lan_candidates(
                        &seen,
                        &connected,
                        LAN_CANDIDATE_GRACE,
                        std::time::Instant::now(),
                    ) {
                        let Some(candidate) = seen.remove(&key) else {
                            continue;
                        };
                        {
                            let mut st = lock_state(&state);
                            evict_lan_candidate(
                                &mut st.peers,
                                candidate,
                                |id| dht.remove_contact(id),
                                |id| {
                                    crate::outbound_connector::release_connector_claim(
                                        &access.outbound_connector_refresh,
                                        id,
                                    );
                                },
                            );
                        }
                        logger.debug(
                            "lan_discovery.slot_reclaimed",
                            "an announced neighbour never connected; its row, \
                             contact and reconnect task are gone with its slot",
                        );
                    }
                }
                if !admit_lan_peer(&bp.public_key, &my_pubkey, &seen) {
                    // Said once, at the ceiling, and then not again: the whole
                    // point of a cap is that the log does not grow with the
                    // thing it is capping.
                    if seen.len() >= MAX_LAN_PEERS && !capped_logged {
                        capped_logged = true;
                        logger.warn(
                            "lan_discovery.capped",
                            format!(
                                "already took {MAX_LAN_PEERS} peer(s) from this \
                                 network; ignoring further announces"
                            ),
                        );
                    }
                    continue;
                }
                // Derive FIRST: an announce this node cannot turn into an
                // identity is not a neighbour and must not spend a slot.
                let Some(node_id_bytes) = derive_node_id_from_bootstrap_peer(&bp) else {
                    continue;
                };
                let Some(slot) = free_lan_slot(&seen) else {
                    continue;
                };
                // Inserted below, once the row and the task exist: the
                // candidate is the record of what this admission owns.
                let admitted_at = std::time::Instant::now();
                let hex = veil_util::hex_str(&node_id_bytes);
                let Ok(node_id) = <veil_cfg::NodeId as std::str::FromStr>::from_str(&hex) else {
                    continue;
                };
                logger.info(
                    "lan_discovery.found",
                    format!(
                        "a peer on the local network: {} at {}",
                        &hex[..16],
                        bp.transport
                    ),
                );

                dht.add_contact(veil_dht::routing::Contact::new(
                    node_id_bytes,
                    &bp.transport,
                ));

                // Its own PeerId range. The other bootstrap sources share
                // 0x8000_0000 because they are mutually exclusive within
                // `spawn_bootstrap_task`; this one runs alongside all of them,
                // so reusing that base would overwrite their entries.
                let peer_id = PeerId::new(0x9000_0000u32.wrapping_add(slot));
                let entry = PeerConfigEntry {
                    peer_id,
                    node_id,
                    public_key: bp.public_key.clone(),
                    nonce: bp.nonce.clone(),
                    transport: bp.transport.clone(),
                    algo: bp.algo,
                    tls_cert: bp.tls_cert.clone(),
                    tls_key: None,
                    tls_ca_cert: bp.tls_ca_cert.clone(),
                    bootstrap_only: true,
                    // Its own source. As `Bootstrap` this row was the
                    // operator's as far as every other rule was concerned, so
                    // an identity mismatch could not retire it.
                    source: crate::types::PeerSource::Lan,
                };
                lock_state(&state).peers.insert(peer_id, entry.clone());
                let mut abort = None;
                if let Some(ref stx) = shutdown_tx {
                    let handles = access.spawn_owned_outbound_peers(vec![entry], stx);
                    abort = handles.first().cloned();
                }
                seen.insert(
                    bp.public_key.clone(),
                    LanCandidate {
                        node_id: node_id_bytes,
                        slot,
                        admitted: admitted_at,
                        peer_id,
                        abort,
                    },
                );
            }
        });
        lock_tasks(&self.tasks).sessions.push(handle);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn browser_advertisement_is_bound_to_the_transport_key() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let key = ed25519_dalek::SigningKey::from_bytes(&[17; 32]);
        let pk = STANDARD.encode(key.verifying_key().as_bytes());
        let tag = super::browser_binding(
            &pk,
            &STANDARD.encode(key.to_bytes()),
            "test.wss.v1",
            42,
            "wss://seed.trycloudflare.com/ws",
        )
        .unwrap();
        assert_eq!(
            tag[1],
            veil_nostr::event::hex_lower(key.verifying_key().as_bytes())
        );
        use ed25519_dalek::Signer;
        let expected = key.sign(b"veil.wss.v1\ntest.wss.v1\n42\nwss://seed.trycloudflare.com/ws");
        assert_eq!(tag[2], veil_nostr::event::hex_lower(&expected.to_bytes()));
    }

    #[tokio::test]
    async fn only_fresh_browser_tunnel_files_are_published() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("wss");
        for bad in [
            "ws://localhost/ws",
            "wss://127.0.0.1/ws",
            "wss://10.0.0.2/ws",
            "wss://100.64.1.1/ws",
            "wss://169.254.169.254/ws",
            "wss://192.168.10.1/ws",
            "wss://192.0.2.1/ws",
            "wss://224.0.0.1/ws",
            "wss://1.2.3.4:443/ws",
            "wss://1.2.3.4/ws?x",
            "wss://1.2.3.04/ws",
            "wss://bad.trycloudflare.com.evil/ws",
            "wss://x@seed.trycloudflare.com/ws",
            "wss://seed.trycloudflare.com/admin",
        ] {
            std::fs::write(&file, bad).unwrap();
            assert!(super::browser_endpoint(&file).await.is_none());
        }
        let direct = "wss://1.2.3.4/ws";
        std::fs::write(&file, direct).unwrap();
        assert_eq!(
            super::browser_endpoint(&file).await.as_deref(),
            Some(direct)
        );
        let url = "wss://seed-1.trycloudflare.com/ws";
        std::fs::write(&file, url).unwrap();
        assert_eq!(super::browser_endpoint(&file).await.as_deref(), Some(url));
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1234567890))
            .unwrap();
        assert!(super::browser_endpoint(&file).await.is_none());
    }

    use super::{
        MAX_RENDEZVOUS_ATTEMPTS, MAX_RENDEZVOUS_PEERS, RENDEZVOUS_INTERVAL,
        dial_remembered_concurrently, mobile_fallback_target_met, next_failing_passes,
        remembered_retry_after,
    };

    #[test]
    fn default_fallback_stops_after_three_current_reduced_feed_receive_registrations() {
        let mut registry = veil_session::SessionTxRegistry::new();
        let relays = [[1; 32], [2; 32], [3; 32]];
        let owner = [4; 32];
        let _first = registry.register_owned(relays[0], owner);
        let _second = registry.register_owned(relays[1], owner);
        let third = registry.register_owned(relays[2], owner);
        let _extra = registry.register([5; 32]);
        let target = veil_cfg::GlobalConfig::default_meeting_min_peers() as usize;
        let mut published: std::collections::HashMap<_, _> = relays
            .into_iter()
            .map(|relay| (relay, registry.live_registration(&relay).unwrap()))
            .collect();

        for relay in &relays[..2] {
            assert!(registry.set_route_gossip_owned(relay, &owner, false, true));
        }
        // Asking for a reduced feed does not advertise the ability to offer one.
        assert!(registry.set_route_gossip_owned(&relays[2], &owner, true, false));
        assert!(!mobile_fallback_target_met(
            &registry, &published, target, true
        ));
        assert!(registry.set_route_gossip_owned(&relays[2], &owner, false, true));
        assert!(mobile_fallback_target_met(
            &registry, &published, target, true
        ));
        assert!(!mobile_fallback_target_met(
            &registry, &published, target, false
        ));
        assert!(!mobile_fallback_target_met(
            &registry,
            &published,
            target + 1,
            true,
        ));

        drop(third);
        assert!(!mobile_fallback_target_met(
            &registry, &published, target, true
        ));
        let new_owner = [6; 32];
        let _replacement = registry.register_owned(relays[2], new_owner);
        assert!(!registry.set_route_gossip_owned(&relays[2], &owner, false, true));
        assert!(registry.set_route_gossip_owned(&relays[2], &new_owner, false, true));
        assert!(!mobile_fallback_target_met(
            &registry, &published, target, true
        ));
        published.insert(relays[2], registry.live_registration(&relays[2]).unwrap());
        assert!(mobile_fallback_target_met(
            &registry, &published, target, true
        ));
        let _fifth = registry.register([7; 32]);
        assert!(mobile_fallback_target_met(
            &registry, &published, target, false
        ));
    }

    #[tokio::test]
    async fn a_reachable_remembered_relay_does_not_wait_for_stale_udp_addresses() {
        let (met, wait_for_relay) = tokio::sync::watch::channel(false);
        let probes = dial_remembered_concurrently(
            ["stale1", "stale1", "stale2", "stale3", "relay"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            |address| {
                let met = met.clone();
                let mut wait_for_relay = wait_for_relay.clone();
                Some(async move {
                    if address == "relay" {
                        met.send(true).unwrap();
                        Some(true)
                    } else {
                        // These dials cannot finish until the relay is probed.
                        // A serial scheduler therefore never reaches the relay.
                        wait_for_relay.wait_for(|ready| *ready).await.unwrap();
                        Some(false)
                    }
                })
            },
        );
        let counts = tokio::time::timeout(std::time::Duration::from_secs(1), probes)
            .await
            .expect("stale addresses held up the reachable relay");
        assert_eq!(counts, (4, 1));
    }

    #[tokio::test]
    async fn concurrent_remembered_probes_preserve_attempt_and_peer_budgets() {
        for succeeds in [false, true] {
            let mut started = 0;
            let counts = dial_remembered_concurrently(
                (0..100).map(|n| n.to_string()).collect(),
                |address| {
                    if address == "0" {
                        return None; // A known/self address consumes no budget.
                    }
                    started += 1;
                    Some(std::future::ready(Some(succeeds)))
                },
            )
            .await;
            let expected = if succeeds {
                (MAX_RENDEZVOUS_PEERS, MAX_RENDEZVOUS_PEERS)
            } else {
                (MAX_RENDEZVOUS_ATTEMPTS, 0)
            };
            assert_eq!(counts, expected);
            assert_eq!(started, expected.0, "a probe was started then abandoned");
        }
    }

    /// After a restart the first pass fails for a reason that clears in
    /// seconds (a peer still holds the old process's session), so the next
    /// one comes in half a minute, not in fifteen — and a node that stays cut
    /// off backs off to the ordinary cadence rather than dialling forever.
    #[test]
    fn a_remembered_pass_that_met_nobody_retries_soon_and_backs_off() {
        let secs = |n| remembered_retry_after(n).as_secs();
        assert_eq!(
            secs(0),
            RENDEZVOUS_INTERVAL.as_secs(),
            "a pass that met somebody"
        );
        assert_eq!(secs(1), 30, "the first retry after a restart");
        assert_eq!(secs(2), 60);
        assert_eq!(secs(3), 120);
        assert_eq!(secs(6), 900.min(RENDEZVOUS_INTERVAL.as_secs()));
        assert_eq!(
            secs(u32::MAX),
            RENDEZVOUS_INTERVAL.as_secs(),
            "capped, no overflow"
        );

        assert_eq!(next_failing_passes(0, 3, 0), 1, "tried and met nobody");
        assert_eq!(next_failing_passes(4, 3, 0), 5);
        assert_eq!(
            next_failing_passes(0, 5, 2),
            1,
            "met the neighbours and lost the seeds: still retry soon — the \
             stand's own case, which a met-nobody rule counted as a success"
        );
        assert_eq!(
            next_failing_passes(4, 3, 3),
            0,
            "everything answered: back to the cadence"
        );
        assert_eq!(
            next_failing_passes(4, 0, 0),
            0,
            "nothing left to try is not a failure — every address is held"
        );
    }

    /// The task reads the ladder rather than a fixed ticker. A guard on the
    /// source because the loop only runs inside a live node.
    #[test]
    fn the_remembered_peers_loop_sleeps_on_the_ladder() {
        let src = production_source(include_str!("discovery.rs"));
        let at = src
            .find("pub fn spawn_remembered_peers_task")
            .expect("the task is gone; this guard is stale");
        let body = &src[at..at + src[at..].find("\n    }\n").unwrap_or(src.len() - at)];
        assert!(body.contains("sleep(remembered_retry_after(failing_passes))"));
        assert!(
            body.contains("failing_passes = next_failing_passes(failing_passes, tried, taken)")
        );
        assert!(
            !body.contains("interval(RENDEZVOUS_INTERVAL)"),
            "a fixed fifteen-minute ticker is back in the remembered-peers loop"
        );
    }

    /// Production half of this file, so a guard cannot be satisfied by the
    /// tests below quoting the very string they look for.
    ///
    /// Its own copy of three lines rather than a path into another module's
    /// test scope: these guards moved here with the code they read, and a
    /// cross-module reach would tie them back to the file they just left.
    fn production_source(file: &str) -> &str {
        file.split("#[cfg(test)]").next().unwrap_or(file)
    }

    #[test]
    fn every_meeting_point_asks_freely_and_publishes_only_on_opt_in() {
        // `global.bootstrap` says of itself: "This flag governs the ANNOUNCE
        // and nothing else... A node with this off still USES the
        // permissionless layers -- it asks and it listens. Only publishing is
        // opt-in." Layers 7 and 8 read it; layer 6 transmitted regardless,
        // putting a stable identity key, PoW nonce, port and scheme on the
        // wire for every machine on the segment.
        //
        // Read from the source, so a layer that stops consulting the flag
        // fails here rather than on somebody's network.
        let src = include_str!("discovery.rs");
        let span = |name: &str| {
            let at = src
                .find(name)
                .unwrap_or_else(|| panic!("{name} is gone; this guard is stale"));
            let body = &src[at..];
            let end = body.find("\n    }\n").unwrap_or(body.len());
            &body[..end]
        };
        for task in [
            "pub fn spawn_lan_discovery_task",
            "pub fn spawn_mainline_discovery_task",
            "pub fn spawn_nostr_discovery_task",
        ] {
            assert!(
                span(task).contains("config.global.bootstrap"),
                "{task} never consults `global.bootstrap`, so it publishes \
                 whether or not the operator opted in"
            );
        }
        // ...and the LAN transmit specifically is conditioned on it, rather
        // than merely mentioning it somewhere.
        assert!(
            span("pub fn spawn_lan_discovery_task").contains("if announce_self"),
            "the LAN announce timer is not gated on the opt-in"
        );

        // THE SCHEDULE REACHES BOTH PUBLIC INDEXES. A seed that keeps
        // announcing at one of them while resting at the other is worse than
        // one that never rested: the rest looks like coverage and is not, and
        // the address is collectable at the index nobody remembered to gate.
        // The LAN is deliberately not on this list — a schedule for a segment
        // this machine is plugged into protects nobody.
        for task in [
            "pub fn spawn_mainline_discovery_task",
            "pub fn spawn_nostr_discovery_task",
        ] {
            let body = span(task);
            assert!(
                body.contains("announce_schedule.announcing_at("),
                "{task} publishes without consulting `global.announce_schedule`"
            );
            assert!(
                !body.contains("if announce_self && let"),
                "{task} still has the ungated announce beside the scheduled one"
            );
        }
    }

    /// report21 V20-M4: having nothing to announce does not switch the layer
    /// off.
    ///
    /// The task returned before binding when `lan_announce_for` said `None` —
    /// no advertisable listener, or an identity key the payload cannot carry —
    /// so a node that only wanted to FIND the machine down the hall found
    /// nothing, because it had nothing to offer. That is the opposite of the
    /// rule stated two lines below it.
    #[test]
    fn nothing_to_announce_is_not_a_reason_to_stop_listening() {
        let src = production_source(include_str!("discovery.rs"));
        let spawn = src
            .split("pub fn spawn_lan_discovery_task")
            .nth(1)
            .and_then(|t| t.split("\npub ").next())
            .expect("the lan task");
        let head = spawn.split("supervised_spawn").next().unwrap_or_default();
        assert!(
            head.contains("lan_announce_for("),
            "the task no longer composes an announce; re-aim this guard"
        );
        assert!(
            !head.contains("let Some(announce) = lan_announce_for("),
            "having nothing to announce ends the task again, so passive \
             discovery depends on the ability to publish"
        );
        assert!(
            spawn.contains("bind_listen_only()"),
            "there is no receive-only path left, so a node with no \
             advertisable listener never binds the socket"
        );
        assert!(
            head.contains("config.global.bootstrap && announce.is_some()"),
            "the announce ticker no longer requires something to announce: it \
             will call announce_once on a node that has nothing to say"
        );
    }

    /// And the tasks ASK per pass rather than carrying an answer in.
    ///
    /// The helper above cannot prove that by itself: a task that called it once
    /// before its loop would pass every assertion there and still publish one
    /// port forever. Driving three long-lived discovery tasks to a second pass
    /// is not something a unit test can do, so this reads where the call is.
    #[test]
    fn the_discovery_tasks_ask_for_the_announcement_inside_their_loop() {
        let src = production_source(include_str!("discovery.rs"));
        for task in [
            "pub fn spawn_mainline_discovery_task",
            "pub fn spawn_nostr_discovery_task",
            "pub fn spawn_lan_discovery_task",
        ] {
            let body = src
                .split(task)
                .nth(1)
                .and_then(|t| t.split("\npub ").next())
                .unwrap_or_else(|| panic!("{task} is in this file"));
            let spawned = body
                .split("supervised_spawn")
                .nth(1)
                .unwrap_or_else(|| panic!("{task} spawns nothing"));
            assert!(
                spawned.contains("current_announcement("),
                "{task} does not recompute what it publishes, so a rotated \
                 listener leaves it announcing a closed port",
            );
            let head = body.split("supervised_spawn").next().unwrap_or_default();
            assert!(
                !head.contains("current_announcement("),
                "{task} computes the announcement before spawning, which is \
                 the capture this replaced",
            );
        }
    }
}
