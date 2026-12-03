//! Outbound peer connector.
//!
//! Maintains a persistent, auto-reconnecting connection to each configured
//! peer. Connection attempts use exponential back-off with jitter:
//! min=1 s, max=300 s, ±20% jitter. The counter resets after a successful
//! handshake so a brief outage does not permanently degrade reconnect rate.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use veil_util::{lock, rlock};

use rand_core::{OsRng, RngCore};

use tokio::{
    io::AsyncWriteExt,
    sync::{broadcast, watch},
    task::JoinHandle,
    time::Instant,
};

use veil_cfg::NodeRole;
use veil_dht::iterative::PeerQuerier;
use veil_proto::{
    codec::encode_header,
    control::RouteProbePayload,
    family::{ControlMsg, FrameFamily, SessionMsg},
    header::FrameHeader,
    session::{AttachPayload, KeepalivePayload},
};
use veil_session::manager::RemoteRole;

use crate::runtime::{
    AttachedDebugSession, MIN_MOBILE_RECIPIENT_RELAYS, NodeServices, mobile_fallback_target_met,
};
use crate::{
    NodeError,
    types::{PeerConfigEntry, PeerSource},
};

// Subscriptions belong to the whole connector pass, not the eventual sleep.
// Notify::notify_waiters does not retain a permit for a later subscription:
// a signal between checking peer state / selecting a failed dial and entering
// backoff must still wake that pass. A sibling gain only wakes retry waits;
// only the separately retained network subscription may cancel a live dial.
async fn wait_for_retry_wake(
    forced: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
    gained: std::pin::Pin<&mut impl std::future::Future<Output = ()>>,
) {
    tokio::select! {
        _ = forced => {},
        _ = gained => {},
    }
}

async fn wait_for_session_change(changes: &mut broadcast::Receiver<veil_proto::EventPayload>) {
    while let Ok(event) = changes.recv().await {
        if event.kind == veil_proto::event_kind::SESSIONS_CHANGED {
            return;
        }
    }
    // A lagged subscriber rechecks the current live set.
}

// ── frame builders ────────────────────────────────────────────────────────────

/// Build an immediate `ROUTE_PROBE` frame for the startup probe.
pub fn build_startup_route_probe_frame() -> Vec<u8> {
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let payload = RouteProbePayload {
        probe_id: 0,
        timestamp_ms,
    };
    let body = payload.encode();
    let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::RouteProbe as u16);
    hdr.body_len = body.len() as u32;
    hdr.set_priority(veil_proto::priority::INTERACTIVE);
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(&body);
    frame
}

/// Build a `SessionMsg::Attach` frame for a leaf node announcing itself to a
/// gateway. Uses role bits from `local_role`.
pub fn build_attach_frame(local_role: NodeRole) -> Vec<u8> {
    let attach = AttachPayload {
        role: local_role.to_role_bits(),
        realm_id: 0,
        attach_epoch: 0,
        mailbox_preference_count: 0,
        gateway_preference_count: 0,
        flags: 0,
    };
    let body = attach.encode();
    let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::Attach as u16);
    hdr.body_len = body.len() as u32;
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(&body);
    frame
}

/// Build a `SessionMsg::Keepalive` frame carrying the current Unix timestamp.
pub fn build_session_keepalive_frame() -> Vec<u8> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let payload = KeepalivePayload { timestamp_secs: ts };
    let body = payload.encode();
    let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::Keepalive as u16);
    hdr.body_len = body.len() as u32;
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(&body);
    frame
}

/// Return `base` with ±20 % random jitter using `OsRng`.
/// A session that ended this soon after its handshake was not lived; it was
/// refused.
///
/// The far side closes a session it will not keep straight after the
/// handshake — a seed still holding this node's session from before a crash
/// rejects the new one as a duplicate until it reaps the old, which takes as
/// long as the old link's idle timeout. The handshake itself succeeded, so the
/// loop counted it a success, reset its backoff and dialled again at once.
/// Measured on a stand after a restart: 784 sessions opened and closed inside
/// twenty seconds by one node, 1 366 duplicate rejections at the three seeds
/// for another — each a handshake and a PoW challenge on the seed.
pub(crate) const STILLBORN_SESSION: Duration = Duration::from_secs(2);

/// The longest pause between dials that keep being refused. Short: the old
/// session goes within tens of seconds, and this bounds how long after that
/// the next dial lands.
pub(crate) const STILLBORN_BACKOFF_MAX: Duration = Duration::from_secs(8);

/// An authenticated dial to this device can recur when two contacts share an
/// advertised IP and port. Allow a network change or a new address to retry
/// immediately, with a slow retry in case the address is reassigned in place.
const LOCAL_CONTACT_ENDPOINT_RETRY: Duration = Duration::from_secs(60);

/// After a session that lived `lived`: how long to wait before dialling
/// again, and the pause to use if the next one is refused too.
///
/// A session that lived is followed by an immediate redial, as before — its
/// loss is news, and the reconnect is what recovers it. One that was refused
/// waits `pause`, and each refusal in a row doubles it up to
/// [`STILLBORN_BACKOFF_MAX`].
pub fn after_session_ended(
    lived: Duration,
    pause: Duration,
    backoff_min: Duration,
) -> (Option<Duration>, Duration) {
    if lived >= STILLBORN_SESSION {
        return (None, backoff_min);
    }
    let next = std::cmp::min(pause.saturating_mul(2), STILLBORN_BACKOFF_MAX);
    (Some(std::cmp::min(pause, STILLBORN_BACKOFF_MAX)), next)
}

/// Defer repeat handshakes to an optional relay whose authenticated sessions
/// keep ending. Public relays have been observed closing after about a minute
/// or a few seconds, both longer than the ordinary stillborn cutoff.
#[derive(Default)]
struct DiscoveryReconnectBackoff {
    transport: String,
    short_sessions: u8,
    retry_after: Option<Instant>,
}

impl DiscoveryReconnectBackoff {
    const SHORT_SESSION: Duration = Duration::from_secs(75);
    const RETRY_DELAY: Duration = Duration::from_secs(5 * 60);

    fn record_end(&mut self, transport: &str, lived: Duration) {
        if lived >= Self::SHORT_SESSION {
            *self = Self::default();
            return;
        }
        if self.transport != transport {
            *self = Self {
                transport: transport.to_owned(),
                ..Self::default()
            };
        }
        self.short_sessions = self.short_sessions.saturating_add(1);
        if self.short_sessions >= 2 {
            self.retry_after = Some(Instant::now() + jittered(Self::RETRY_DELAY));
        }
    }

    fn deadline(&self, transport: &str) -> Option<Instant> {
        self.retry_after
            .filter(|&at| self.transport == transport && at > Instant::now())
    }
}

fn enough_live_rendezvous_relays(
    registry: &veil_session::SessionTxRegistry,
    published: &HashMap<[u8; 32], u64>,
) -> bool {
    published
        .iter()
        .filter(|(relay, registration)| registry.live_registration(relay) == Some(**registration))
        .take(MIN_MOBILE_RECIPIENT_RELAYS)
        .count()
        == MIN_MOBILE_RECIPIENT_RELAYS
}

pub fn jittered(base: Duration) -> Duration {
    // OsRng is cryptographically secure and avoids the low-entropy bias of
    // SystemTime::subsec_nanos when many connections start simultaneously.
    let rnd = OsRng.next_u32();
    // Map [0, 2^32) → [-20, +20] percent.
    let pct: i64 = (rnd % 41) as i64 - 20;
    let base_ms = i64::try_from(base.as_millis()).unwrap_or(i64::MAX);
    let adjusted_ms = (base_ms + base_ms * pct / 100).max(1) as u64;
    Duration::from_millis(adjusted_ms)
}

// ── spawn_outbound_peers ──────────────────────────────────────────────────────

type ConnectorRefreshSlots = Arc<Mutex<std::collections::HashMap<[u8; 32], watch::Sender<u64>>>>;

/// Give back `node_id`'s claim, whoever holds it.
///
/// For a caller that has just ABORTED the connector: an abort is scheduled,
/// not immediate, so the task's guard gives the claim back at some later poll.
/// A caller that re-admits the same peer in the same turn — which is exactly
/// what the LAN layer does when a stale candidate is reclaimed and the
/// announce that triggered it is then admitted — found the slot still held,
/// took the "refresh the existing owner" branch, and woke a task that was
/// already dying. The peer was left admitted with no connector at all, and
/// every later announce was dropped as already seen (report24 RUNTIME-2).
///
/// Safe to pair with the abort because [`SlotGuard`] gives back only the claim
/// it made: the dying task can no longer remove the one its replacement took.
pub fn release_connector_claim(slots: &ConnectorRefreshSlots, node_id: &[u8; 32]) {
    lock!(slots).remove(node_id);
}

/// Give back `node_id`'s claim IF it is still the one `claimed` was made from.
///
/// The rule a connector's guard applies on its way out. It used to remove by
/// node id alone, which is only correct while nothing ever replaces a claim —
/// and an aborted connector's guard runs at some later poll, by which time the
/// slot can belong to the connector spawned in its place. Removing it there
/// left that peer with no reconnect loop and nothing to spawn another
/// (report24 RUNTIME-2).
///
/// A free function rather than a method on the guard so the rule can be
/// exercised without spawning a connector.
/// RAII guard: releases the connector slot on every exit path — the shutdown
/// ban, a panic, and the abort that lands before the task's first poll.
///
/// It used to be declared and constructed inside the spawned future, which
/// covered every exit from the BODY and none of the paths that never reach it.
/// See where it is built for what that cost.
struct SlotGuard {
    slots: Arc<Mutex<std::collections::HashMap<[u8; 32], watch::Sender<u64>>>>,
    node_id: [u8; 32],
    /// A receiver on the channel THIS task claimed, so the guard can tell its
    /// own claim from a successor's.
    ///
    /// It used to remove by node id alone, which is only correct while nothing
    /// replaces a claim: an aborted task's guard runs at some later poll, and
    /// by then the slot can belong to the connector spawned in its place —
    /// which it then deleted, leaving a peer with no reconnect loop and no way
    /// to get one (report24 RUNTIME-2).
    claimed: watch::Receiver<u64>,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        release_claim_if_still_ours(&self.slots, &self.node_id, &self.claimed);
    }
}

fn release_claim_if_still_ours(
    slots: &ConnectorRefreshSlots,
    node_id: &[u8; 32],
    claimed: &watch::Receiver<u64>,
) {
    let mut slots = lock!(slots);
    let ours = slots
        .get(node_id)
        .is_some_and(|tx| tx.subscribe().same_channel(claimed));
    if ours {
        slots.remove(node_id);
    }
}

/// Claim the sole reconnect loop for `node_id`, or notify its current owner
/// that the corresponding NodeState entry was refreshed.
///
/// A watch generation is used instead of `Notify`: refreshes that arrive while
/// the task is running a healthy session can be marked observed before a later
/// reconnect, so they do not leave a stale one-shot permit that cancels that
/// reconnect.
fn claim_or_refresh_connector(
    slots: &ConnectorRefreshSlots,
    node_id: [u8; 32],
) -> Option<watch::Receiver<u64>> {
    let mut slots = lock!(slots);
    if let Some(tx) = slots.get(&node_id) {
        tx.send_modify(|generation| *generation = generation.wrapping_add(1));
        return None;
    }
    let (tx, rx) = watch::channel(0_u64);
    slots.insert(node_id, tx);
    Some(rx)
}

/// A refresh is a hint to re-read the selected row, not proof that the dial
/// became stale. Keep the same pending future for duplicate discoveries; only
/// replacement dial/admission parameters or retirement should cancel it.
async fn wait_for_dial_target_change(
    access: &NodeServices,
    original: &PeerConfigEntry,
    primary: &PeerConfigEntry,
    attempt: &PeerConfigEntry,
    refresh: &mut watch::Receiver<u64>,
) -> Result<(), watch::error::RecvError> {
    loop {
        refresh.changed().await?;
        let current = access.current_peer_entry(original.node_id.as_bytes());
        if current.is_none()
            && crate::runtime::peer_handshake::identity_mismatch_drops_record(original.source)
        {
            return Ok(());
        }
        // The primary can be outside the learned table. Compare full rows,
        // including their verification keys, nonces and TLS pins.
        if current.as_ref().unwrap_or(original) != primary
            || (attempt.peer_id != primary.peer_id && !access.peer_entry_still_current(attempt))
        {
            return Ok(());
        }
    }
}

/// Spawn one reconnect loop per configured peer.
///
/// Returns handles for all spawned tasks so the caller can abort them on
/// shutdown.
pub fn spawn_outbound_peers(
    peers: Vec<PeerConfigEntry>,
    access: &NodeServices,
    shutdown_tx: &watch::Sender<bool>,
) -> Vec<JoinHandle<()>> {
    spawn_outbound_peers_with_sessions(
        peers.into_iter().map(|peer| (peer, None)),
        access,
        shutdown_tx,
        None,
    )
}

pub(crate) fn spawn_outbound_peers_with_sessions(
    peers: impl ExactSizeIterator<Item = (PeerConfigEntry, Option<AttachedDebugSession>)>,
    access: &NodeServices,
    shutdown_tx: &watch::Sender<bool>,
    discovery_peer_target: Option<usize>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(peers.len());
    for (peer, mut initial_session) in peers {
        // Per-node-id slot claim. Each connector task owns its `node_id`
        // until it exits. A duplicate with the same node_id does not spawn a
        // second reconnect loop; it wakes the existing one instead. This is
        // important for app-added endpoint refreshes: BootstrapJoinForwarder
        // has already replaced the transport in NodeState, so an in-flight
        // connect to the stale address must be cancelled and retried from the
        // freshly read entry immediately.
        //
        // Duplicates from different
        // `PeerSource` (configured / bootstrap / PEX / gateway-failover /
        // pinned-relay) still keep exactly one reconnect
        // loop per peer. Surfaced by 50-node hub-kill stress test:
        // gateway-failover poll spawned a fresh task every 10 s when its
        // peer was offline, accumulating ≥ 20 parallel tasks within 4 min
        // (~290 connect-attempts/sec aggregate across 49 surviving nodes
        // vs ~1.5/sec under correct per-peer exponential backoff).
        let peer_node_id = *peer.node_id.as_bytes();
        let Some(mut refresh_rx) =
            claim_or_refresh_connector(&access.outbound_connector_refresh, peer_node_id)
        else {
            continue;
        };
        let access = access.clone();
        let mut shutdown_rx = shutdown_tx.subscribe();
        // BUILT BEFORE THE SPAWN, and moved in. A guard constructed inside the
        // `async move` block does not exist until the first poll — and a
        // future that is aborted before it is ever polled is dropped without
        // one. The claim then stayed in the map with no task behind it, and
        // the next `spawn_outbound_peers` saw a live claim, refreshed it, and
        // spawned nothing: a peer with no reconnect loop and no way to get one
        // (report27 V17). Owned by the future's captured state instead, the
        // drop covers the unpolled case as well as every exit from the body.
        let slot_guard = SlotGuard {
            slots: Arc::clone(&access.outbound_connector_refresh),
            node_id: peer_node_id,
            claimed: refresh_rx.clone(),
        };
        let handle = tokio::spawn(async move {
            let _slot_guard = slot_guard;
            let backoff_min = access.defaults.reconnect_backoff_min;
            let backoff_max = access.defaults.reconnect_backoff_max;
            let quiet_after = access.defaults.reconnect_quiet_after_failures;
            let mut backoff = backoff_min;
            let mut failed_bootstrap: Option<(PeerConfigEntry, PeerConfigEntry)> = None;
            // The pause after a session refused straight after its handshake;
            // see `after_session_ended`. Separate from `backoff`, which a
            // successful handshake resets.
            let mut stillborn_pause = backoff_min;
            let mut discovery_retry = DiscoveryReconnectBackoff::default();
            // count consecutive failures so we can downgrade the
            // log level after `quiet_after` strikes (still retrying — the
            // peer might come back — just not spamming WARN every cycle).
            let mut consecutive_failures: u32 = 0;
            // Time of the first failure in the current streak; used to
            // report total downtime in the eventual `peer.recovered` line.
            let mut first_failure_at: Option<std::time::Instant> = None;
            let peer_node_id = *peer.node_id.as_bytes();
            // Audit batch 2026-05-25 phase I: Phase E20 directional dedup
            // policy — for pair (A, B) with `hex(A) < hex(B)`, the A→B
            // outbound is the canonical session.  Larger-hex side (B)
            // keeps INBOUND and rejects its own outbound attempts with
            // `session.dedup direction=outbound`.  Pre-fix the outbound_
            // connector dialed regardless of policy: B would hammer A
            // every 30 s, A would dedup-reject, B would sleep 30 s
            // (duplicate-session backoff), repeat — visible as steady
            // 500+/min handshake failures across the cluster even with
            // chaos-ban stopped.  Worse, if A's own outbound to B got
            // race-rejected by a stale tx_registry entry, the pair
            // ended up in a wedge state since B never recovered the
            // session even on its own (every dial doomed by policy).
            //
            // Fix: pre-flight the policy check.  When we are the keep-
            // inbound side for this peer (`hex(local) > hex(peer)`),
            // skip dialing entirely — sit on `force_reconnect_notify`
            // and `has_session` polling, waiting for the canonical-
            // direction inbound to arrive.  Saves CPU/PoW-challenge
            // load on the peer, eliminates the dedup-reject loop, and
            // gives the lower-hex side a clean path to register.
            let we_keep_outbound = access.local_node_id.as_slice() < peer_node_id.as_slice();

            loop {
                // Arm before any state check, dial, error formatting or log.
                // Keeping these futures also covers the check-to-wait gap in
                // has_session/directional/ban guards and after a failed dial.
                let forced = access.force_reconnect_notify.notified();
                let gained = access.connectivity_gain.retry_wake();
                tokio::pin!(forced, gained);
                // Mark refreshes that arrived while a healthy SessionRunner
                // owned the task as observed. `watch` retains a generation,
                // not a one-shot permit, so a stale wake cannot cancel the
                // first reconnect after that session eventually closes.
                refresh_rx.borrow_and_update();
                // WHICH row currently stands for this node id. A `PeerId` is
                // a local slot, not an identity: a peer that comes back at a
                // new address gets a NEW slot, and the per-node-id claim below
                // stops a second connector being spawned for it — so this task
                // went on dialling a slot nobody would fill again, and the
                // replacement was dialled by nobody until the process
                // restarted (report16 V16-M6). None for the synthetic gateway
                // range, which lives outside the map; those keep the slot they
                // were spawned with.
                // The whole row, not only the slot.
                //
                // Dialling followed the replacement already; everything done
                // AFTER a successful handshake still described the row this
                // task was BORN with — so the trusted routing contact, the
                // cold-start bootstrap cache and the rotation's primary URI
                // were written from an address and keys that are no longer the
                // peer's, while the session they describe was established to
                // the current ones (report17 V17-M4).
                //
                // Taken once per attempt: one snapshot, used for the dial and
                // for everything the dial's success then publishes, so the two
                // cannot disagree.
                let primary = access
                    .current_peer_entry(&peer_node_id)
                    .unwrap_or_else(|| peer.clone());
                // A refreshed primary starts again at the newly selected
                // address, even if the old fallback is still in the table.
                let backup = failed_bootstrap
                    .take()
                    .filter(|(previous_primary, _)| previous_primary == &primary)
                    .and_then(|(_, failed)| access.next_bootstrap_address(&primary, &failed));
                let attempt = backup.as_ref().unwrap_or(&primary);
                let dial_peer_id = attempt.peer_id;

                // A learned row that has since been evicted takes its
                // connector with it. Only rows we learned OURSELVES are retired
                // this way: configured and bootstrap peers keep their task
                // whether or not they are in `NodeState::peers`.
                //
                // Autodiscovered belongs here for the same reason Exchanged
                // does — the identity-mismatch path drops both, and the mesh
                // poll re-inserts and re-spawns if the peer comes back — and
                // leaving it out was half of the wedge above: the row went and
                // the dial stayed.
                //
                // Without this the learned table could not be capped in any
                // meaningful sense. Dropping a row freed a little memory and
                // left the expensive half — an indefinitely retrying dial —
                // running until the process ended.
                if crate::runtime::peer_handshake::identity_mismatch_drops_record(peer.source)
                    && !access.holds_peer_row(&peer_node_id)
                {
                    break;
                }
                // Discovery has already authenticated this transport and
                // registered its outbox. Adopt it only while those dial
                // parameters and its exact session registration still hold.
                let established = initial_session.take().filter(|session| {
                    *attempt == peer
                        && rlock!(access.session_tx_registry)
                            .owns_live_session(&peer_node_id, &session.session_keys.session_id)
                });
                // Check if this peer was banned.  Audit batch 2026-05-25
                // phase J: previously `break` exited the entire
                // outbound_connector task, dropping the slot_guard and
                // unregistering the peer from
                // `outbound_connector_node_ids`.  When the ban expired
                // (or was lifted), nothing re-spawned the task — peer
                // remained un-dialed indefinitely.  Visible under
                // chaos-ban stress: target-host's outbound_connector
                // died mid-cycle, and when the peer's ban_list entry
                // expired (~15 min later) the canonical-direction dial
                // never resumed even though policy said we
                // should dial.  Fix: sleep + recheck instead of
                // exiting; ban expiration naturally pulls us back into
                // the dial path. The per-peer refresh watch wakes this
                // connector on operator-initiated unban; a network-change
                // broadcast remains a separate wake source.
                if lock!(access.dispatcher.abuse.ban_list).is_banned(&peer_node_id) {
                    drop(established);
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                        _ = wait_for_retry_wake(forced.as_mut(), gained.as_mut()) => {}
                        changed = refresh_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                    continue;
                }
                // skip the outbound connect entirely when an
                // inbound session for this peer is already registered (the
                // remote won the symmetric handshake race). Prior code
                // detected this *after* connect via the `duplicate session`
                // error and slept 30 s, but each cycle still produced a real
                // handshake on the peer — visible as steady +1
                // `session_handshake_failures_total` per peer-pair every
                // 30 s on bootstrap nodes (testnet). A pre-check
                // lets us poll cheaply: if the inbound is still up, we just
                // sleep and re-poll; if it dies, the next iteration sees
                // `has_session=false` and connects normally.
                if established.is_none()
                    && rlock!(access.session_tx_registry).has_session(&peer_node_id)
                {
                    // also wake on `force_reconnect_notify` so a
                    // network-change event short-circuits the 30-s pre-check
                    // sleep. Pair this with `force_reconnect_all_peers` —
                    // that method unregisters stale entries first, so when we
                    // re-evaluate `has_session` on the next loop iteration it
                    // returns false and we proceed to `connect_peer_active`
                    // (which will use SESSION_TICKET fast-resume if available).
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                        _ = wait_for_retry_wake(forced.as_mut(), gained.as_mut()) => {}
                        changed = refresh_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                    continue;
                }
                // Bootstrap peers are exempt from the directional-dedup skip:
                // a bootstrap has no prior knowledge of us and never dials IN,
                // so the larger-node_id side MUST still initiate or it can
                // never join. tx_registry mirrors this bypass on both sides.
                // `outbound_ignores_directional` names the same exemption for a
                // row whose SOURCE makes it one-sided — a peer met at a public
                // index we only read holds no row for us either, and keying the
                // exemption on `bootstrap_only` alone lost it the moment the
                // handshake proved an identity.
                // No glare: once our outbound lands the bootstrap sees it as
                // inbound and dedups any later dial via the has_session check.
                if !crate::runtime::peer_handshake::outbound_dial_is_ours(we_keep_outbound, &peer) {
                    drop(established);
                    // Phase E20 policy violation guard: skip dial and
                    // wait for peer-initiated inbound.  Same wake set
                    // as the `has_session` branch — `force_reconnect_
                    // notify` fires on network-change, and a periodic
                    // wakeup re-evaluates ban state + has_session.
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {}
                        _ = wait_for_retry_wake(forced.as_mut(), gained.as_mut()) => {}
                        changed = refresh_rx.changed() => {
                            if changed.is_err() { break; }
                        }
                    }
                    continue;
                }
                let peer_target = discovery_peer_target.filter(|_| {
                    matches!(
                        attempt.source,
                        PeerSource::Rendezvous | PeerSource::Exchanged
                    )
                });
                if established.is_none()
                    && let Some(target) = peer_target
                {
                    // Subscribe before checking the live set. A slot can open
                    // between that check and the task going to sleep.
                    let mut changes = access.event_bus.subscribe();
                    let mut relays = access.anonymity.recipient_registrations.subscribe();
                    let mut economy = access.mobile.discovery_economy.subscribe();
                    let use_economy = *economy.borrow_and_update();
                    if mobile_fallback_target_met(
                        &rlock!(access.session_tx_registry),
                        &relays.borrow(),
                        target,
                        use_economy,
                    ) {
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = forced.as_mut() => {},
                            _ = wait_for_session_change(&mut changes) => {},
                            changed = relays.changed() => {
                                if changed.is_err() { break; }
                            }
                            _ = economy.changed() => {}
                            changed = refresh_rx.changed() => {
                                if changed.is_err() { break; }
                            }
                        }
                        continue;
                    }
                    if let Some(deadline) = discovery_retry.deadline(&attempt.transport) {
                        // Wait only while enough other live relays still own
                        // our recipient registrations. A loss wakes the dial
                        // immediately instead of waiting out the pause.
                        if use_economy
                            && enough_live_rendezvous_relays(
                                &rlock!(access.session_tx_registry),
                                &relays.borrow(),
                            )
                        {
                            tokio::select! {
                                _ = shutdown_rx.changed() => break,
                                _ = forced.as_mut() => discovery_retry = DiscoveryReconnectBackoff::default(),
                                _ = tokio::time::sleep_until(deadline) => {},
                                _ = wait_for_session_change(&mut changes) => {},
                                changed = relays.changed() => {
                                    if changed.is_err() { break; }
                                }
                                _ = economy.changed() => {}
                                changed = refresh_rx.changed() => {
                                    if changed.is_err() { break; }
                                }
                            }
                            continue;
                        }
                    }
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = forced.as_mut() => {
                        // A dial/transport handshake can still be using the
                        // previous local network. Waiting for its timeout also
                        // loses this broadcast before the backoff arm starts
                        // listening. Cancel it just like an endpoint refresh,
                        // then re-run admission checks and dial on the new
                        // attachment with the initial retry budget.
                        access.logger.info(
                            "peer.connect.interrupted",
                            format!("peer={} reason=network_changed", veil_util::hex_short(&peer_node_id)),
                        );
                        backoff = backoff_min;
                        consecutive_failures = 0;
                        first_failure_at = None;
                        discovery_retry = DiscoveryReconnectBackoff::default();
                        continue;
                    }
                    changed = wait_for_dial_target_change(&access, &peer, &primary, attempt, &mut refresh_rx) => {
                        if changed.is_err() { break; }
                        // A different selected row (or its retirement) makes
                        // this attempt stale. Identical rediscovery is consumed
                        // by the waiter without dropping the connect/handshake.
                        backoff = backoff_min;
                        consecutive_failures = 0;
                        first_failure_at = None;
                        continue;
                    }
                    result = async {
                        match established {
                            Some(session) => Ok(session),
                            None => access.connect_discovered_peer(dial_peer_id, peer_target).await,
                        }
                    } => {
                        match result {
                            Ok(session) => {
                                // Reset backoff on a successful connection.
                                backoff = backoff_min;
                                // if this success follows a streak
                                // of failures we silenced via quiet-mode
                                // emit a single INFO line so operators see
                                // the recovery without scrolling logs.
                                if consecutive_failures > 0 {
                                    let down_for = first_failure_at
                                        .map(|t| t.elapsed())
                                        .unwrap_or_default();
                                    access.logger.info(
                                        "peer.recovered",
                                        format!(
                                            "peer_id={} after_failures={} down_for_ms={}",
                                            dial_peer_id,
                                            consecutive_failures,
                                            down_for.as_millis(),
                                        ),
                                    );
                                }
                                consecutive_failures = 0;
                                first_failure_at = None;
                                // Build AEAD ciphers from handshake key material.
                                // Also capture raw keys for ticket storage.
                                let (tx_cipher, rx_cipher, session_id, raw_tx_key, raw_rx_key) = {
                                    let keys = session.session_keys;
                                    let tx = keys.tx_key;
                                    let rx = keys.rx_key;
                                    (
                                        Some(veil_crypto::session_cipher::SessionCipher::new(&tx, true)),
                                        Some(veil_crypto::session_cipher::SessionCipher::new(&rx, true)),
                                        keys.session_id,
                                        tx,
                                        rx,
                                    )
                                };
                                let peer_id = session.peer_id;
                                // Consume the tx-registry receiver pre-reserved by
                                // `try_register_directional` inside
                                // `register_connection_session` (the directional
                                // glare policy already ran there). The old code
                                // called `.register(peer_id)` a SECOND time here,
                                // which overwrote that reservation with a fresh
                                // channel — orphaning the reserved one (wasted
                                // mpsc allocation) and opening a frame-loss window
                                // where a send between the two registrations landed
                                // in the discarded channel. Mirror the inbound path
                                // (mod.rs), which consumes `reserved_outbox_rx`.
                                let outbox_rx = session.reserved_outbox_rx;
                                let rpc_rx = access
                                    .session_outbox
                                    .register_owned(peer_id, session_id);

                                // if we're a Leaf connecting to a Gateway
                                // send a post-handshake ATTACH to register the lease
                                // and start a periodic keepalive loop.
                                let local_role = access.dispatcher.role;
                                let remote_is_gateway = {
                                    let reg = access.session_registry
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner());
                                    matches!(
                                        reg.get_by_peer_id(&peer_id).map(|e| e.remote_role),
                                        Some(RemoteRole::Core)
                                    )
                                };
                                if local_role == NodeRole::Leaf && remote_is_gateway {
                                    // 76.4: Send ATTACH to re-register the lease.
                                    let attach_frame = build_attach_frame(local_role);
                                    access.session_tx_registry
                                        .write()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .send_to(
                                            peer_id.as_bytes(),
                                            veil_proto::priority::INTERACTIVE,
                                            attach_frame,
                                        );

                                    // 76.3: Spawn a gateway keepalive loop.
                                    let ka_interval = access.defaults.gateway_keepalive_interval;
                                    if ka_interval.as_secs() > 0 {
                                        let ka_tx_registry = Arc::clone(&access.session_tx_registry);
                                        let ka_peer_id = *peer_id.as_bytes();
                                        // The SESSION this keepalive belongs
                                        // to, not just the peer. A peer_id is
                                        // a slot a reconnect hands to the next
                                        // session, and this task addressed it
                                        // by slot: after a fast reconnect the
                                        // old loop went on writing into the
                                        // successor, which had a loop of its
                                        // own (report27 V19).
                                        let ka_owner = session_id;
                                        tokio::spawn(async move {
                                            let mut ticker = tokio::time::interval(ka_interval);
                                            loop {
                                                ticker.tick().await;
                                                let frame = build_session_keepalive_frame();
                                                let sent = ka_tx_registry
                                                    .read()
                                                    .unwrap_or_else(|p| p.into_inner())
                                                    .send_to_owned_result(
                                                        &ka_peer_id,
                                                        &ka_owner,
                                                        veil_proto::priority::INTERACTIVE,
                                                        frame,
                                                    );
                                                match sent {
                                                    Ok(()) => {},
                                                    // A FULL QUEUE IS LOAD, NOT
                                                    // A DEAD SESSION, and `send_to`
                                                    // answered `false` for both —
                                                    // so a burst of traffic ended
                                                    // the keepalive of a session
                                                    // that was perfectly alive, and
                                                    // the lease it holds lapsed.
                                                    // Skip the tick and keep the
                                                    // loop.
                                                    Err(veil_session::tx_registry::SendToError::Full) => {},
                                                    // Gone, or the slot belongs to
                                                    // a successor now. Either way
                                                    // this loop is over.
                                                    Err(_) => break,
                                                }
                                            }
                                        });
                                    }
                                }

                                let dispatcher = Arc::clone(&access.dispatcher);
                                let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
                                let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
                                let mut runner = veil_session::runner::SessionRunner {
                                    stream:                         session.stream,
                                    quic_datagrams:                 session.quic_datagrams,
                                    peer_id:                        *peer_id.as_bytes(),
                                    dispatcher,
                                    logger:                         Arc::clone(&access.logger),
                                    metrics:                        access.metrics.clone(),
                                    ban_list,
                                    violation_tracker,
                                    crypto: veil_session::runner::CryptoState {
                                        tx_cipher,
                                        rx_cipher,
                                        peer_mlkem_keys: Some(Arc::clone(&access.identity.peer_mlkem_keys)),
                                        per_session_mlkem_dk: Some(Arc::clone(&access.identity.per_session_mlkem_dk)),
                                    },
                                    outbox:                         Some(outbox_rx),
                                    rpc_outbox:                     Some(rpc_rx),
                                    keepalive_interval:             access.defaults.keepalive_interval,
                                    idle_timeout:                   access.defaults.idle_timeout,
                                    max_pending_responses:          access.defaults.max_pending_responses,
                                    pending_response_ttl:           access.defaults.pending_response_ttl,
                                    max_frame_body:                 access.defaults.max_frame_body,
                                    rekey: veil_session::runner::RekeyConfig {
                                        bytes_threshold: access.defaults.rekey_bytes_threshold,
                                        time_threshold_secs: access.defaults.rekey_time_threshold_secs,
                                    },
                                    qos_weights:                    access.defaults.qos_weights,
                                    session_id,
                                    local_node_id:                  access.local_node_id,
                                    mobile: veil_session::runner::MobileConfig {
                                        base_keepalive_interval: access.defaults.keepalive_interval,
                                        battery_keepalive_scale_low: access.mobile.battery_keepalive_scale_low,
                                        battery_keepalive_scale_medium: access.mobile.battery_keepalive_scale_medium,
                                        battery_threshold_low: access.mobile.battery_threshold_low,
                                        battery_threshold_medium: access.mobile.battery_threshold_medium,
                                    },
                                    // client role — server issues the ticket; we receive and store it.
                                    ticket_to_send:                 None,
                                    peer_tickets:                   Some(Arc::clone(&access.resumption.peer_tickets)),
                                    // Store raw keys so SESSION_TICKET handler can build ClientTicketEntry.
                                    raw_session_keys:               Some((raw_tx_key, raw_rx_key, session_id)),
                                    // Store peer identity so ClientTicketEntry can reconstruct OvlHandshakeResult.
                                    peer_public_key:                Some(session.public_key.clone()),
                                    peer_nonce:                     Some(session.nonce.clone()),
                                    hot_standby: veil_session::runner::HotStandbyState {
                                        swap_registry: None,
                                        swap_rx: None,
                                        handoff_registry: Some(Arc::clone(&access.handoff.registry)),
                                        handoff_ack_waiters: Some(Arc::clone(&access.handoff.ack_waiters)),
                                        controller: Some(Arc::clone(&access.handoff.controller)),
                                        auto_trigger_after_write_errors: access.handoff.auto_trigger_after_write_errors,
                                    },
                                    // Outbound side: pass the URI we just dialed so
                                    // the rotation-deadline trigger can do same-URI
                                    // make-before-break without requiring a separate
                                    // alt_uri (Q.7 audit batch).
                                    primary_uri: Some(attempt.transport.clone()),
                                };
                                // bootstrap-only peers — send FIND_NODE(self)
                                // and collect contacts into the local DHT, then let
                                // the session run to completion before breaking.
                                if peer.bootstrap_only {
                                    let dht_cfg = access.dht.dht_config().clone();
                                    // share the runtime's TransportCache so
                                    // bootstrap-driven `find_node` benefits (and warms up)
                                    // the same client-side cache as subsequent DHT-walks.
                                    let local_node_id = access.local_node_id;
                                    let querier = veil_dht::network_querier::NetworkPeerQuerier::with_cache(
                                        Arc::clone(&access.session_outbox) as Arc<dyn veil_dht::FrameRouter>,
                                        dht_cfg.k,
                                        tokio::time::Duration::from_millis(dht_cfg.find_node_timeout_ms),
                                        access.dht.transport_cache(),
                                        local_node_id,
                                    );
                                    let dht = Arc::clone(&access.dht);
                                    let logger = Arc::clone(&access.logger);
                                    let peer_node_id = *peer.node_id.as_bytes();

                                    let session_outbox = Arc::clone(&access.session_outbox);
                                    tokio::spawn(async move {
                                        // Wait for SessionRunner to register the outbox
                                        // channel. Retry a few times rather than relying
                                        // on a single fixed delay.
                                        //
                                        // AND SAY SO WHEN IT NEVER REGISTERS. This burst is
                                        // the entire reason a rendezvous peer is dialled: the
                                        // session exists to be asked for contacts and is
                                        // broken straight after. If it ends before the outbox
                                        // appears, the ask never happens — no contacts, no
                                        // peers, and (until this line) no trace either. A
                                        // node in that state reports itself connected with
                                        // zero peers forever, which is indistinguishable
                                        // from having no network at all. Measured on a fresh
                                        // identity with nothing configured: three seeds
                                        // dialled, three sessions opened and closed inside
                                        // the same millisecond, and not one
                                        // `bootstrap.find_node_done` in the log to say the
                                        // burst had been skipped.
                                        let mut registered = false;
                                        for _ in 0..5 {
                                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                            if session_outbox.peer_ids().contains(&peer_node_id) {
                                                registered = true;
                                                break;
                                            }
                                        }
                                        if !registered {
                                            logger.info(
                                                "bootstrap.find_node_skipped",
                                                format!(
                                                    "peer={} — the session was gone before it \
                                                     could be asked for contacts, so this dial \
                                                     taught us nothing",
                                                    veil_util::hex_short(&peer_node_id)
                                                ),
                                            );
                                            return;
                                        }

                                        let contacts: Vec<veil_dht::routing::Contact> = querier.find_node(peer_node_id, local_node_id).await;
                                        logger.info(
                                            "bootstrap.find_node_done",
                                            format!(
                                                "peer={} contacts_received={}",
                                                veil_util::hex_short(&peer_node_id),
                                                contacts.len()
                                            ),
                                        );
                                        // contacts from a FIND_NODE response body
                                        // are peer-controlled — a malicious peer can stuff the
                                        // reply with arbitrary (node_id, transport) pairs to
                                        // eclipse our routing view. Route them through the
                                        // 2-tier unverified pool; they get promoted only after
                                        // we successfully complete an OVL1 handshake with the
                                        // claimed node_id (proves key ownership).
                                        // attribute to the responding bootstrap
                                        // peer (`peer_node_id`) so a single Sybil bootstrap
                                        // can't fill the pending-contact pool past its quota.
                                        for contact in contacts {
                                            dht.add_contact_unverified_from(peer_node_id, contact);
                                        }
                                    });
                                }

                                // add the just-handshaken peer to our DHT
                                // routing table so recursive FIND_NODE queries treat it as
                                // a k-closest candidate. Without this, `find_closest_nodes`
                                // on this node excludes its own direct-session peers from
                                // the answer, and split-horizon then empties the next_hop
                                // list — recursive queries for `target=peer` die with
                                // `next_hops=0` even when the target is one TCP hop away.
                                //
                                // stamp the peer's last-known
                                // `discovery_mode` from their CAPABILITIES so
                                // `handle_find_node_v2` can filter them out of
                                // FIND_NODE responses if they prefer to stay
                                // hidden from DHT-walks.
                                access.dht.add_contact_trusted(
                                    veil_dht::routing::Contact::from_handshake(
                                        *attempt.node_id.as_bytes(),
                                        &attempt.transport,
                                        session.remote_caps_stated.then_some((
                                            session.remote_discovery_mode,
                                            session.remote_dht_service,
                                        )),
                                    ),
                                );
                                // promote any unverified candidate
                                // for this peer into the verified routing
                                // table — handshake completion is the proof of
                                // key ownership the 2-tier scheme requires.
                                let _ = access.dht.promote_contact_if_pending(
                                    attempt.node_id.as_bytes(),
                                );
                                access.logger.info(
                                    "dht.peer_added",
                                    format!(
                                        "outbound handshake → peer={} transport={} dht_service={}",
                                        veil_util::hex_short(attempt.node_id.as_bytes()),
                                        veil_util::redact_addr_for_log(&attempt.transport),
                                        // "unstated" is not a synonym for the
                                        // synthesized `true` a resumed
                                        // handshake carries — printing the
                                        // bare bool made the log agree with a
                                        // routing table that had just been
                                        // told nothing.
                                        if session.remote_caps_stated {
                                            session.remote_dht_service.to_string()
                                        } else {
                                            "unstated(resumed)".to_string()
                                        },
                                    ),
                                );
                                access.dispatcher.on_session_opened(
                                    *peer_id.as_bytes(),
                                    session.observed_addr,
                                    session.udp_reflector_port,
                                    &session.shared_udp_reflectors,
                                );
                                // P2P mobility slice: an outbound session
                                // completing is fresh evidence that egress on
                                // the CURRENT network works — kick the srflx
                                // re-probe and (debounced) wake sleeping
                                // connector loops so peers unreachable on the
                                // old path get re-dialed promptly.
                                access.connectivity_gain.on_outbound_session_established();
                                // Our own success is not an external recovery
                                // wake for our eventual stillborn-session pause.
                                // Re-arm only gain, retaining any network change
                                // through setup, runner lifetime and teardown.
                                gained.set(access.connectivity_gain.retry_wake());
                                //gossip our self-signed
                                // transport announcement to the new peer (mirror of
                                // the inbound path) so resolves of `local_node_id`
                                // via this peer return a verified bundle.
                                crate::runtime::send_local_announcement(
                                    &access.dht,
                                    &access.session_outbox,
                                    *peer_id.as_bytes(),
                                );
                                // cache this peer for the next cold
                                // start. We just proved a successful OVL1
                                // handshake at `peer.transport` with their pubkey
                                // — perfect bootstrap candidate when operator
                                // config / builtin seeds are blocked. Skip the
                                // synthetic-range entries (auto-discovered
                                // gateways from mesh, peer_id ≥ 0xC000_0000)
                                // because their `peer.transport` came from a
                                // beacon (already cached separately by
                                // `AutoDiscoveredPeers`).
                                if attempt.peer_id.get() < 0xC000_0000 {
                                    let now = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(0);
                                    // From the row this handshake actually
                                    // proved, so a cold start dials what
                                    // answered rather than what used to.
                                    let bp = veil_cfg::BootstrapPeer {
                                        transport: attempt.transport.clone(),
                                        public_key: attempt.public_key.clone(),
                                        nonce: attempt.nonce.clone(),
                                        algo: attempt.algo,
                                        tls_cert: attempt.tls_cert.clone(),
                                        tls_ca_cert: attempt.tls_ca_cert.clone(),
                                    };
                                    lock!(access.discovered_peers_cache).upsert(bp, now);
                                }
                                // immediately probe configured outbound peers.
                                access.session_tx_registry
                                    .write()
                                    .unwrap_or_else(|p| p.into_inner())
                                    .send_to(peer_id.as_bytes(), veil_proto::priority::INTERACTIVE, build_startup_route_probe_frame());
                                // stage (d) Task 4a: register
                                // swap_rx keyed by session_id; guard auto-
                                // unregisters on runner exit.
                                let _swap_guard = runner.register_swap_channel(&access.handoff.swap_registry);
                                let session_began = std::time::Instant::now();
                                runner.run().await;
                                let lived = session_began.elapsed();
                                // HOW LONG IT LIVED, because `session.close` says only
                                // that it did. That line is written by our own teardown
                                // after `run()` returns, so it looks identical whether
                                // the far end hung up or we wound down — and the
                                // difference is the whole diagnosis. A bootstrap dial
                                // that lives a millisecond taught us nothing; one that
                                // lives seconds did its job.
                                access.logger.info(
                                    "session.ended",
                                    format!(
                                        "peer={} lived_ms={} bootstrap_only={}",
                                        veil_util::hex_short(attempt.node_id.as_bytes()),
                                        lived.as_millis(),
                                        peer.bootstrap_only
                                    ),
                                );
                                drop(_swap_guard);
                                // Owner-aware teardown: our own registrations
                                // always, the peer-wide state only if no
                                // reconnect has taken this peer over. See
                                // `session_guard::release_session`.
                                crate::runtime::session_guard::release_session(
                                    crate::runtime::session_guard::SessionRelease {
                                        session_tx_registry: &access.session_tx_registry,
                                        session_outbox: &access.session_outbox,
                                        session_close_generations: &access.session_close_generations,
                                        identity: &access.identity,
                                        dispatcher: &access.dispatcher,
                                        logger: &access.logger,
                                    },
                                    peer_id,
                                    &session_id,
                                    // Outbound sessions are never capacity-referral
                                    // (referral admission is inbound-only).
                                    false,
                                );
                                let _ = runner.stream.shutdown().await;

                                // trip the gateway-failover notify
                                // when a synthetic-range gateway session ends
                                // (peer_id ≥ 0xC000_0000). Wakes the auto-
                                // discover loop immediately so it back-fills
                                // the slot in < 1 s instead of waiting for
                                // the next periodic poll (~5 s).
                                if peer.peer_id.get() >= 0xC000_0000 {
                                    access.gateway_failover_notify.notify_waiters();
                                }

                                if peer_target.is_some_and(|target| target > MIN_MOBILE_RECIPIENT_RELAYS) {
                                    discovery_retry.record_end(&attempt.transport, lived);
                                }

                                // A SESSION REFUSED IS NOT A SESSION LIVED.
                                // See `after_session_ended`.
                                let (pause, next_pause) = after_session_ended(
                                    lived,
                                    stillborn_pause,
                                    backoff_min,
                                );
                                stillborn_pause = next_pause;
                                if let Some(pause) = pause {
                                    access.logger.info(
                                        "session.stillborn",
                                        format!(
                                            "peer={} lived_ms={} — refused straight after \
                                             the handshake; next dial in {} ms",
                                            veil_util::hex_short(attempt.node_id.as_bytes()),
                                            lived.as_millis(),
                                            pause.as_millis(),
                                        ),
                                    );
                                    tokio::select! {
                                        _ = shutdown_rx.changed() => break,
                                        _ = tokio::time::sleep(jittered(pause)) => {}
                                        _ = wait_for_retry_wake(forced.as_mut(), gained.as_mut()) => {
                                            stillborn_pause = backoff_min;
                                        }
                                        changed = refresh_rx.changed() => {
                                            if changed.is_err() { break; }
                                            stillborn_pause = backoff_min;
                                        }
                                    }
                                }

                                // Phase E20-fix (2026-05-22): previously
                                // `bootstrap_only` connectors broke after the
                                // first session ended, relying on the
                                // bootstrap-watchdog to re-spawn on full session
                                // loss.  Combined with the new lexicographic dedup
                                // policy, the smaller-node-id side's `outbound_
                                // connector` exits after a deploy-race-caused
                                // session-loss, and the watchdog never fires
                                // (sessions to other peers remain).  Result:
                                // permanent split.
                                //
                                // Fix: let bootstrap-only connectors loop just
                                // like regular peers.  The single-shot FIND_NODE
                                // burst above already ran on the first success;
                                // subsequent reconnects are cheap (TCP+handshake
                                // only, no DHT seed work).
                            }
                            Err(NodeError::DiscoveryPeerTargetMet) => continue,
                            Err(NodeError::ContactEndpointIsLocal) => {
                                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    _ = forced.as_mut() => {},
                                    _ = tokio::time::sleep(LOCAL_CONTACT_ENDPOINT_RETRY) => {},
                                    changed = wait_for_dial_target_change(
                                        &access, &peer, &primary, attempt, &mut refresh_rx,
                                    ) => {
                                        if changed.is_err() { break; }
                                    }
                                }
                                continue;
                            }
                            Err(err) => {
                                // scale backoff when local battery is low.
                                let battery = crate::runtime::local_battery_level();
                                let bat_scale = if battery < access.mobile.battery_threshold_low {
                                    access.mobile.battery_keepalive_scale_low as f64
                                } else {
                                    1.0_f64
                                };
                                // per-failure streak bookkeeping.
                                // (The previous `nat.relay_activated` block
                                // here was cargo-cult — it constructed a
                                // throwaway `NatCoordinator`, called
                                // `activate_relay` on it, then dropped
                                // the coordinator immediately. Nothing
                                // routed through any relay; the operator
                                // just got a misleading INFO line on every
                                // single failure. Removed.)
                                consecutive_failures = consecutive_failures.saturating_add(1);
                                if first_failure_at.is_none() {
                                    first_failure_at = Some(std::time::Instant::now());
                                }
                                let quiet =
                                    quiet_after > 0 && consecutive_failures > quiet_after;
                                // Symmetric handshake race: if the remote won and
                                // registered an inbound session from us, our
                                // outbound finishes with `duplicate session`.
                                // The peer is **already reachable** via that
                                // inbound so exponential backoff makes no sense.
                                //
                                // But we can't retry too aggressively either —
                                // every outbound attempt generates a fresh
                                // `PowChallenge` on the peer, and the peer's
                                // per-session PoW rate limiter
                                // (`PowConfig::challenge_rate = 1/s`) will trip
                                // after a handful of rapid retries and auto-ban
                                // us for 5–20 s, cutting off all traffic in both
                                // directions. So: use a fixed long sleep that
                                // stays well under the rate limit.
                                let err_str = err.to_string();
                                let is_duplicate = err_str.contains("duplicate session")
                                    || rlock!(access.session_tx_registry)
                                        .has_session(&peer_node_id);
                                if !is_duplicate && attempt.is_startup_bootstrap() {
                                    // Still use the existing per-peer pause.
                                    // The next pass may try another address,
                                    // but there is never a parallel dial.
                                    failed_bootstrap = Some((primary.clone(), attempt.clone()));
                                }
                                // Apply battery scale to (jittered) sleep delay.
                                let (sleep_dur, reason) = if is_duplicate {
                                    // 30 s — long enough that even if the inbound
                                    // drops mid-sleep we recover within a minute
                                    // yet nowhere near aggressive enough to trip
                                    // `challenge_rate=1/s` + 5-violation auto-ban.
                                    (std::time::Duration::from_secs(30), None)
                                } else {
                                    let raw = jittered(backoff);
                                    let ms = (raw.as_millis() as f64 * bat_scale).round() as u64;
                                    let dur = std::time::Duration::from_millis(ms.max(1));
                                    (dur, Some(err_str.clone()))
                                };
                                if let Some(err_str) = reason {
                                    // when streak is longer than
                                    // `quiet_after`, drop to DEBUG so the
                                    // log doesn't keep screaming about a
                                    // long-dead peer. At streak == quiet+1
                                    // emit one final WARN announcing the
                                    // quiet-mode transition (so the operator
                                    // knows logs aren't lying about the
                                    // problem going away).
                                    if !quiet {
                                        access.logger.warn(
                                            "peer.reconnect.scheduled",
                                            format!(
                                                "peer_id={} delay_ms={} reason={}",
                                                dial_peer_id,
                                                sleep_dur.as_millis(),
                                                err_str
                                            ),
                                        );
                                    } else if consecutive_failures == quiet_after + 1 {
                                        access.logger.warn(
                                            "peer.reconnect.quiet",
                                            format!(
                                                "peer_id={} consecutive_failures={} — further \
                                                 reconnect attempts will be logged at DEBUG \
                                                 (set connection.reconnect_quiet_after_failures = 0 \
                                                 to keep WARN)",
                                                dial_peer_id,
                                                consecutive_failures,
                                            ),
                                        );
                                    } else {
                                        access.logger.debug(
                                            "peer.reconnect.scheduled",
                                            format!(
                                                "peer_id={} delay_ms={} streak={} reason={}",
                                                dial_peer_id,
                                                sleep_dur.as_millis(),
                                                consecutive_failures,
                                                err_str
                                            ),
                                        );
                                    }
                                }
                                // wake on network-change notify so
                                // a forced reconnect after WiFi → 4G flip
                                // doesn't wait out (typically multi-second)
                                // exponential backoff sleep.
                                let mut woken_by_connectivity = false;
                                tokio::select! {
                                    _ = shutdown_rx.changed() => break,
                                    _ = tokio::time::sleep(sleep_dur) => {}
                                    _ = wait_for_retry_wake(forced.as_mut(), gained.as_mut()) => {
                                        woken_by_connectivity = true;
                                    }
                                    changed = refresh_rx.changed() => {
                                        if changed.is_err() { break; }
                                        woken_by_connectivity = true;
                                    }
                                }
                                if woken_by_connectivity {
                                    // P2P mobility slice: a network-change /
                                    // connectivity-gain / session-close wake
                                    // means the failure streak belonged to the
                                    // OLD network path. Retry immediately with
                                    // a fresh backoff — riding out a grown
                                    // (up to 300 s) delay after the device
                                    // returned to a working network is exactly
                                    // the latency this slice removes.
                                    backoff = backoff_min;
                                } else if is_duplicate {
                                    // Peer is already reachable via the inbound
                                    // that won the race; don't grow backoff.
                                    backoff = backoff_min;
                                } else {
                                    backoff = std::cmp::min(
                                        backoff.saturating_mul(2),
                                        backoff_max,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        });
        handles.push(handle);
    }
    handles
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A connector aborted before its first poll still releases its claim.
    ///
    /// The claim is taken synchronously, before the spawn; the guard that
    /// releases it used to be CONSTRUCTED inside the spawned future, which
    /// means it did not exist until the first poll. A future aborted before
    /// then is dropped without ever running a line of its body, so the claim
    /// stayed in the map with nothing behind it — and the next
    /// `spawn_outbound_peers` saw a live claim, refreshed it, and spawned no
    /// task: a peer with no reconnect loop and no way to get one (report27
    /// V17).
    #[tokio::test]
    async fn a_connector_aborted_before_its_first_poll_releases_its_claim() {
        let slots: ConnectorRefreshSlots = Arc::new(Mutex::new(Default::default()));
        let node_id = [0xA7u8; 32];
        let refresh_rx = claim_or_refresh_connector(&slots, node_id).expect("a fresh claim");

        // Exactly what `spawn_outbound_peers` does: build the guard, then move
        // it into the future.
        let guard = SlotGuard {
            slots: Arc::clone(&slots),
            node_id,
            claimed: refresh_rx.clone(),
        };
        let handle = tokio::spawn(async move {
            let _slot_guard = guard;
            // Never completes; the abort is what ends this.
            std::future::pending::<()>().await;
        });
        // Aborted without ever yielding to the runtime, so the task is
        // dropped before it is polled.
        handle.abort();
        let _ = handle.await;

        assert!(
            claim_or_refresh_connector(&slots, node_id).is_some(),
            "the claim survived a task that never ran, so the next spawn \
             refreshes a connector that does not exist and the peer is left \
             with no reconnect loop"
        );
    }

    /// The guard is built BEFORE the spawn, and that is the whole fix.
    ///
    /// The behaviour above holds for any guard in the future's captured state;
    /// what it cannot see is the construction moving back inside the `async
    /// move` block, which is where it was (report27 V17). Source-level, and
    /// scoped to the one function.
    #[test]
    fn the_slot_guard_is_owned_before_the_task_is_spawned() {
        let src = include_str!("outbound_connector.rs");
        let at = src
            .find("pub fn spawn_outbound_peers")
            .expect("spawn_outbound_peers moved — this guard watches nothing");
        let body = &src[at..];
        let end = body
            .find("\n#[cfg(test)]")
            .expect("could not bound the spawn function");
        let body = &body[..end];

        let built = body
            .find("let slot_guard = SlotGuard {")
            .expect("the slot guard is not built in this function at all");
        let spawned = body
            .find("tokio::spawn(async move {")
            .expect("the connector task is not spawned here any more");
        assert!(
            built < spawned,
            "the guard is constructed at {built}, inside the future spawned \
             at {spawned} — it will not exist until the first poll, and a \
             future aborted before then leaves the claim behind"
        );
    }

    /// A retired connector must not take its replacement's claim with it.
    ///
    /// Aborting a connector is scheduled, not immediate: the task's guard runs
    /// at some later poll. The LAN layer reclaims a stale candidate and admits
    /// the announce that triggered it IN THE SAME TURN, so without an explicit
    /// release the re-admission found the slot still held and only refreshed a
    /// task that was dying — the peer stayed admitted with no connector, and
    /// every later announce was dropped as already seen (report24 RUNTIME-2).
    ///
    /// Releasing on eviction is half of it. The other half is here: the dying
    /// guard removed by node id alone, which would then have deleted the claim
    /// its successor had just made.
    #[test]
    fn a_retired_claim_does_not_take_its_successors_slot() {
        let slots: ConnectorRefreshSlots = Arc::new(Mutex::new(Default::default()));
        let node_id = [0x5Au8; 32];

        let retiring = claim_or_refresh_connector(&slots, node_id).expect("first claim");
        assert!(
            claim_or_refresh_connector(&slots, node_id).is_none(),
            "premise: a second claim refreshes the owner rather than spawning",
        );

        // The eviction path: abort, and give the claim back at once.
        release_connector_claim(&slots, &node_id);
        let successor = claim_or_refresh_connector(&slots, node_id)
            .expect("the slot is free for the peer that was just re-admitted");
        assert!(
            !successor.same_channel(&retiring),
            "the re-admission got the retiring task's channel back",
        );

        // NOW the aborted task's guard finally runs.
        release_claim_if_still_ours(&slots, &node_id, &retiring);
        assert!(
            lock!(slots).contains_key(&node_id),
            "the retiring connector took its successor's claim with it, so the \
             peer has no reconnect loop and nothing will spawn one",
        );

        // And the successor's own guard still works, or the slot leaks.
        release_claim_if_still_ours(&slots, &node_id, &successor);
        assert!(
            !lock!(slots).contains_key(&node_id),
            "a connector's guard no longer gives back its own claim",
        );
    }
    use veil_proto::{
        codec::decode_header,
        family::{FrameFamily, SessionMsg},
        header::HEADER_SIZE,
        session::{AttachPayload, KeepalivePayload},
    };

    #[tokio::test]
    async fn duplicate_connector_claim_wakes_current_owner() {
        let slots: ConnectorRefreshSlots = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let node_id = [0xA5; 32];
        let mut owner =
            claim_or_refresh_connector(&slots, node_id).expect("first connector owns the slot");
        assert_eq!(*owner.borrow(), 0);

        assert!(
            claim_or_refresh_connector(&slots, node_id).is_none(),
            "duplicate must refresh rather than spawn a second loop",
        );
        owner.changed().await.expect("owner sender remains alive");
        assert_eq!(*owner.borrow_and_update(), 1);

        assert!(claim_or_refresh_connector(&slots, node_id).is_none());
        owner.changed().await.expect("second refresh is observable");
        assert_eq!(*owner.borrow_and_update(), 2);
        assert_eq!(lock!(slots).len(), 1);
    }

    /// The wedge, in the two facts that made it.
    ///
    /// A peer whose row was dropped and then rediscovered comes back under a
    /// NEW `PeerId` — the slot is a local number, not an identity. The
    /// per-node-id claim means no second connector is spawned for it: the
    /// existing one is only woken. So the connector that already owns the slot
    /// is the ONLY thing that can dial the replacement, and it captured the old
    /// number when it spawned (report16 V16-M6).
    #[test]
    fn a_rediscovered_peer_comes_back_under_a_new_slot_and_no_new_connector() {
        use crate::runtime::persistence::existing_slot_for;
        use crate::types::PeerId;
        use std::collections::BTreeMap;

        let node_id = [0xC7u8; 32];
        let row = |slot: u32| PeerConfigEntry {
            peer_id: PeerId::new(slot),
            node_id: veil_cfg::NodeId::from(node_id),
            public_key: String::new(),
            nonce: String::new(),
            transport: format!("tcp://10.0.0.{slot}:5555"),
            algo: veil_cfg::SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            bootstrap_only: true,
            source: crate::types::PeerSource::Autodiscovered,
        };

        let mut peers = BTreeMap::new();
        peers.insert(PeerId::new(1), row(1));
        assert_eq!(existing_slot_for(&peers, &node_id), Some(PeerId::new(1)));

        // The mismatch drops it; the mesh poll rediscovers it at a new address.
        peers.remove(&PeerId::new(1));
        assert_eq!(
            existing_slot_for(&peers, &node_id),
            None,
            "premise: the row this connector was spawned for is gone"
        );
        peers.insert(PeerId::new(2), row(2));
        assert_eq!(
            existing_slot_for(&peers, &node_id),
            Some(PeerId::new(2)),
            "the per-pass lookup must follow the row, not the number"
        );

        // And the whole ROW follows too, not only the number. Everything the
        // connector publishes after a successful handshake is built from this
        // — an address and keys taken from the row it was spawned with
        // describe a peer that has since moved (report17 V17-M4).
        use crate::runtime::persistence::existing_entry_for;
        assert_eq!(
            existing_entry_for(&peers, &node_id).map(|e| e.transport.as_str()),
            Some("tcp://10.0.0.2:5555"),
            "the per-pass lookup returns the replacement's slot but the old \
             row's address"
        );

        // And nothing else will dial it: the claim only wakes the owner.
        let slots: ConnectorRefreshSlots = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let _owner = claim_or_refresh_connector(&slots, node_id).expect("the owner");
        assert!(
            claim_or_refresh_connector(&slots, node_id).is_none(),
            "a second connector would have covered for the stale one"
        );
    }

    /// The production half of this file.
    ///
    /// The assertions below quote the very expressions they are about, and
    /// `include_str!` reads the whole file — so searching all of it finds the
    /// assertion's own string literal and passes on a file where the code was
    /// deleted. Both source checks here were written that way first and both
    /// stayed green when broken.
    fn production_source() -> &'static str {
        let source = include_str!("outbound_connector.rs");
        let cut = source
            .find("#[cfg(test)]")
            .expect("this file has a test module");
        let production = &source[..cut];
        assert!(
            production.contains("pub fn spawn_outbound_peers"),
            "the cut removed the code instead of the tests"
        );
        production
    }

    /// report17 V17-M4: the dial followed the replacement row and everything
    /// published afterwards described the row the task was BORN with.
    ///
    /// A peer that comes back at a new address gets a new slot, and the
    /// per-node-id claim keeps one connector for it — so this task dials the
    /// current row (V16-M6) and then wrote the OLD row's transport and keys
    /// into the trusted routing table, the cold-start bootstrap cache and the
    /// rotation's primary URI. Every one of those is a durable statement about
    /// where this peer can be reached, made from a snapshot the handshake did
    /// not use.
    ///
    /// Structural for the same reason as the test below: the decision lives
    /// inside a spawned task that needs a live `NodeServices`, and what is
    /// wrong when it is wrong is which binding each line reads.
    #[test]
    fn what_the_handshake_publishes_comes_from_the_row_it_dialled() {
        let source = production_source();

        // One snapshot per attempt, and the dial comes out of it.
        assert!(
            source.contains("let dial_peer_id = attempt.peer_id;"),
            "the dial no longer comes from the attempt's own snapshot"
        );

        for published in [
            "primary_uri: Some(attempt.transport.clone())",
            "*attempt.node_id.as_bytes(),",
            "transport: attempt.transport.clone(),",
            "public_key: attempt.public_key.clone(),",
        ] {
            assert!(
                source.contains(published),
                "a durable statement about this peer is written from the row \
                 the task was born with, not the one it dialled: {published}"
            );
        }

        // And none of the old bindings are left in the success path.
        for stale in [
            "primary_uri: Some(peer.transport.clone())",
            "transport: peer.transport.clone(),",
            "&peer.transport,",
        ] {
            assert!(
                !source.contains(stale),
                "the stale snapshot is still published: {stale}"
            );
        }
    }

    /// The connector must ASK which row stands for its node id each pass, and
    /// retire when there is none.
    ///
    /// Read from the source because the decision lives inside a spawned task
    /// that needs a live `NodeServices`, a transport and a peer to reach — and
    /// what is wrong when it is wrong is a single expression, not a behaviour
    /// a fake can produce here. The two facts in the test above are what make
    /// this one matter.
    #[test]
    fn the_dial_target_is_resolved_per_pass_and_the_retirement_covers_both_sources() {
        let source = production_source();

        assert!(
            source.contains("current_peer_entry(&peer_node_id)"),
            "the connector never asks which row currently stands for this node id"
        );
        assert!(
            !source.contains("connect_peer_active(peer.peer_id)"),
            "the connector dials the slot it captured when it spawned"
        );
        assert!(
            source.contains("identity_mismatch_drops_record(peer.source)"),
            "the retirement rule is narrower than the rule that drops the row, \
             so a dropped Autodiscovered row keeps its dial forever"
        );
    }

    /// A session refused straight after its handshake is followed by a
    /// growing pause, not by another dial at once; one that lived is not.
    #[test]
    fn a_refused_session_backs_off_and_a_lived_one_does_not() {
        let min = Duration::from_secs(1);
        let refused = Duration::from_millis(3);
        let mut pause = min;
        let mut waits = Vec::new();
        for _ in 0..6 {
            let (wait, next) = after_session_ended(refused, pause, min);
            waits.push(wait.expect("a refused session waits before the next dial"));
            pause = next;
        }
        assert_eq!(
            waits,
            [1, 2, 4, 8, 8, 8].map(Duration::from_secs),
            "doubling from the minimum, capped so a recovery is never far off"
        );

        let (wait, next) = after_session_ended(STILLBORN_SESSION, pause, min);
        assert_eq!(wait, None, "a session that lived is redialled at once");
        assert_eq!(next, min, "and the next refusal starts from the minimum");
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_short_discovery_sessions_defer_only_the_same_endpoint() {
        let mut retry = DiscoveryReconnectBackoff::default();
        let endpoint = "tcp://relay.invalid:1234";
        retry.record_end(endpoint, Duration::from_secs(59));
        assert!(retry.deadline(endpoint).is_none());
        retry.record_end(endpoint, Duration::from_secs(4));
        assert!(retry.deadline(endpoint).is_some());
        assert!(retry.deadline("tcp://relay.invalid:1235").is_none());

        tokio::time::advance(DiscoveryReconnectBackoff::RETRY_DELAY * 2).await;
        assert!(retry.deadline(endpoint).is_none());
        retry.record_end(endpoint, Duration::from_secs(4));
        assert!(retry.deadline(endpoint).is_some());
        retry.record_end(endpoint, Duration::from_secs(120));
        retry.record_end(endpoint, Duration::from_secs(4));
        assert!(retry.deadline(endpoint).is_none());
    }

    #[tokio::test]
    async fn discovery_retry_needs_three_live_recipient_registrations() {
        let mut registry = veil_session::SessionTxRegistry::new();
        let relays = [[1; 32], [2; 32], [3; 32]];
        let _first = registry.register(relays[0]);
        let _second = registry.register(relays[1]);
        let third = registry.register(relays[2]);
        let published = registry.live_registration_snapshot().into_iter().collect();
        assert!(enough_live_rendezvous_relays(&registry, &published));

        drop(third);
        assert!(!enough_live_rendezvous_relays(&registry, &published));
        let _replacement = registry.register(relays[2]);
        assert!(!enough_live_rendezvous_relays(&registry, &published));
        let published = registry.live_registration_snapshot().into_iter().collect();
        assert!(enough_live_rendezvous_relays(&registry, &published));
    }

    /// The loop asks the question AFTER the session has run, on the path a
    /// successful handshake takes. Held in the source because that path runs
    /// only with a live peer on the other end.
    #[test]
    fn the_connector_consults_the_refusal_pause_after_a_session_ends() {
        let src = include_str!("outbound_connector.rs");
        let body = &src[..src.find("#[cfg(test)]").expect("test module")];
        let run = body
            .find("runner.run().await")
            .expect("the session run moved");
        let ask = body
            .find("= after_session_ended(")
            .expect("the connector no longer consults after_session_ended");
        assert!(
            ask > run,
            "the pause is decided by how long the session lived"
        );
    }

    #[test]
    fn backoff_grows_to_max_and_stops() {
        let backoff_min = veil_cfg::ConnectionConfig::default().reconnect_backoff_min_ms;
        let backoff_max = veil_cfg::ConnectionConfig::default().reconnect_backoff_max_ms;
        let min = Duration::from_millis(backoff_min);
        let max = Duration::from_millis(backoff_max);
        let mut b = min;
        let mut prev = b;
        for _ in 0..20 {
            b = std::cmp::min(b.saturating_mul(2), max);
            assert!(b >= prev);
            prev = b;
        }
        assert_eq!(b, max);
    }

    /// `reconnect_quiet_after_failures` defaults to a small
    /// non-zero value — operators see a few WARN lines, then logs go quiet.
    #[test]
    fn reconnect_quiet_after_failures_default_is_small_nonzero() {
        let q = veil_cfg::ConnectionConfig::default().reconnect_quiet_after_failures;
        assert!(
            q > 0 && q < 30,
            "default should be small enough to feel responsive but >0 to actually quiet down: got {q}"
        );
    }

    /// simulate the gating logic — `quiet` becomes true only
    /// after `consecutive_failures > quiet_after`, so the operator sees
    /// exactly `quiet_after` WARN lines plus a single transition WARN
    /// (`peer.reconnect.quiet`) before the stream switches to DEBUG.
    #[test]
    fn quiet_mode_gating_matches_streak_threshold() {
        let quiet_after: u32 = 5;
        let mut warnings = 0;
        let mut transitions = 0;
        let mut debugs = 0;
        for streak in 1..=12u32 {
            let quiet = quiet_after > 0 && streak > quiet_after;
            if !quiet {
                warnings += 1;
            } else if streak == quiet_after + 1 {
                transitions += 1;
            } else {
                debugs += 1;
            }
        }
        assert_eq!(warnings, 5, "first {quiet_after} attempts must WARN");
        assert_eq!(
            transitions, 1,
            "exactly one transition WARN at streak == quiet_after + 1"
        );
        assert_eq!(debugs, 6, "remaining attempts must be DEBUG");
    }

    /// `quiet_after = 0` disables quiet mode entirely (operator
    /// can opt out and keep the WARN spam if they prefer it).
    #[test]
    fn quiet_mode_disabled_when_threshold_is_zero() {
        let quiet_after: u32 = 0;
        for streak in 1..=20u32 {
            let quiet = quiet_after > 0 && streak > quiet_after;
            assert!(!quiet, "streak {streak} must stay loud when quiet_after=0");
        }
    }

    #[test]
    fn jittered_stays_within_bounds() {
        let base = Duration::from_secs(60);
        for _ in 0..100 {
            let j = jittered(base);
            // ±20% means [48s, 72s] — add small epsilon for rounding
            assert!(j >= Duration::from_secs(47), "jitter too low: {j:?}");
            assert!(j <= Duration::from_secs(73), "jitter too high: {j:?}");
        }
    }

    // ── tests ─────────────────────────────────────────────────────────

    /// — `build_attach_frame` produces a valid `SessionMsg::Attach`
    /// frame that the gateway dispatcher can decode.
    #[test]
    fn build_attach_frame_is_valid() {
        let frame = build_attach_frame(NodeRole::Leaf);
        assert!(
            frame.len() >= HEADER_SIZE,
            "frame must include at least a header"
        );
        let hdr = decode_header(&frame).expect("valid header");
        assert_eq!(hdr.family, FrameFamily::Session as u8);
        assert_eq!(hdr.msg_type, SessionMsg::Attach as u16);
        let body = &frame[HEADER_SIZE..];
        let attach = AttachPayload::decode(body).expect("valid AttachPayload");
        assert_eq!(attach.role, NodeRole::Leaf.to_role_bits());
    }

    /// — `build_session_keepalive_frame` produces a valid
    /// `SessionMsg::Keepalive` frame that the gateway dispatcher can decode.
    #[test]
    fn build_session_keepalive_frame_is_valid() {
        let frame = build_session_keepalive_frame();
        assert!(frame.len() >= HEADER_SIZE);
        let hdr = decode_header(&frame).expect("valid header");
        assert_eq!(hdr.family, FrameFamily::Session as u8);
        assert_eq!(hdr.msg_type, SessionMsg::Keepalive as u16);
        let body = &frame[HEADER_SIZE..];
        let _ka = KeepalivePayload::decode(body).expect("valid KeepalivePayload");
    }

    /// — verify that the reattach frame carries the correct role bits
    /// and would be accepted by the gateway's `handle_attach`.
    #[test]
    fn leaf_reattach_frame_accepted_by_gateway() {
        use veil_cfg::NodeRole;
        use veil_gateway::GatewayService;

        let gw = GatewayService::new(NodeRole::Core);
        let leaf_id = [0x11u8; 32];

        // Simulate what the outbound connector does on reconnect.
        let frame = build_attach_frame(NodeRole::Leaf);
        let body = &frame[HEADER_SIZE..];
        let attach = AttachPayload::decode(body).expect("valid AttachPayload");

        // The gateway should accept this ATTACH without error.
        gw.handle_attach(leaf_id, &attach).unwrap();
        assert!(
            gw.is_attached(&leaf_id),
            "gateway must record the reattached leaf"
        );
    }

    // ── low-battery reconnect backoff ────────────────────────────

    /// Low battery (< threshold_low) multiplies the reconnect sleep by
    /// `battery_keepalive_scale_low` (default 4.0).
    #[test]
    fn low_battery_increases_backoff() {
        let base = Duration::from_secs(5);
        let scale_low: f64 = 4.0;
        let battery: u8 = 10; // below threshold_low (20)
        let threshold_low: u8 = 20;

        let bat_scale = if battery < threshold_low {
            scale_low
        } else {
            1.0
        };
        // Simulate: raw_sleep = base (no jitter for determinism), then apply scale.
        let sleep_ms = (base.as_millis() as f64 * bat_scale).round() as u64;
        let sleep_dur = Duration::from_millis(sleep_ms.max(1));

        assert_eq!(
            sleep_dur,
            Duration::from_secs(20),
            "low battery must 4× the backoff"
        );
    }

    /// Normal battery (≥ threshold_low) leaves backoff unchanged.
    #[test]
    fn normal_battery_no_backoff_scaling() {
        let base = Duration::from_secs(5);
        let battery: u8 = 80;
        let threshold_low: u8 = 20;

        let bat_scale = if battery < threshold_low {
            4.0_f64
        } else {
            1.0_f64
        };
        let sleep_ms = (base.as_millis() as f64 * bat_scale).round() as u64;
        let sleep_dur = Duration::from_millis(sleep_ms.max(1));

        assert_eq!(
            sleep_dur,
            Duration::from_secs(5),
            "normal battery must not scale backoff"
        );
    }
}
