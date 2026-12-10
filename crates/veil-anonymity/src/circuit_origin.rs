//! Origin-side circuit state (onion-registration epic b5a) — the view held by
//! the node that BUILT a circuit (the location-anonymous service / receiver),
//! as opposed to the relays it passes through (`circuit_table`). See
//! `docs/internal/PLAN_ANON_SERVICE_ONION_REGISTRATION.md` §3.D.
//!
//! The originator assigns every link's `circuit_id` and every hop's
//! `circuit_key`, builds the setup envelope (b2), and keeps the ordered keys so
//! it can OPEN return cells (b3): an introduce that R forwards down the circuit
//! arrives at the originator wrapped in N accreted layers, which it peels with
//! `[k0 … k_terminus]`. The relay path never learns the originator — this is the
//! state that makes the originator able to receive without exposing its address.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rand_core::{OsRng, RngCore};

use crate::circuit::CircuitError;
use crate::circuit_data::{CircuitCellBytes, Direction, apply_layers, read_payload};
use crate::circuit_setup::{CIRCUIT_KEY_LEN, CircuitSetupHop, build_circuit_setup};
use crate::circuit_wire::CircuitId;

type Link = [u8; 32];

/// One hop the originator routes through: its id + X25519 public key.
#[derive(Clone, Copy, Debug)]
pub struct OriginHop {
    pub node_id: Link,
    pub pubkey: [u8; 32],
}

/// The originator's record of a circuit it built. Holds the per-hop keys
/// (first-hop → terminus order) needed to open return cells.
#[derive(Clone)]
pub struct OriginCircuit {
    /// Circuit keys in first-hop → terminus order (the open order for returns).
    pub circuit_keys: Vec<[u8; CIRCUIT_KEY_LEN]>,
    /// First hop's node_id — return cells arrive from here.
    pub first_hop: Link,
    /// Circuit id on the originator↔first-hop link — return cells carry it.
    pub origin_circuit_id: CircuitId,
    /// Build time (local elapsed seconds) for idle GC / rotation.
    pub created_tick: u64,
    /// Last successful local DATA/keepalive handoff. Shared with the data
    /// handle, so idle GC does not discard a busy persistent circuit. Remote
    /// return traffic cannot renew this clock; replies retain their hard cap.
    pub last_sent_tick: Arc<std::sync::atomic::AtomicU64>,
    /// Establishment confirmation (diff-audit Δ2-d): set when the terminus's
    /// `CircuitBuilt` ACK reaches the originator, proving the whole path is up.
    /// `Arc<AtomicBool>` so it survives the table's `Arc<OriginCircuit>` sharing.
    /// `false` until the ACK arrives — the maintenance tick re-selects an
    /// unconfirmed path rather than rebuilding a possibly-dead frozen one.
    pub confirmed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// True when this is an EPHEMERAL REPLY circuit (built per outgoing send to
    /// carry the recipient's answer back). An introduce arriving down a reply
    /// circuit is the recipient ANSWERING something we sent live — the one
    /// signal that proves OUR OWN live introduce reached them (a generic
    /// verified inbound only proves them→us). The sender-side stall detector
    /// keys off this. False for hosted-service / data circuits.
    pub is_reply: bool,
    /// When the last return cell came down this circuit (local elapsed seconds), 0 if none
    /// has. Drives when a reply circuit is torn down: see
    /// [`reply_circuit_teardown_due`].
    pub last_return_tick: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Size of every data cell on this circuit — the number the originator
    /// chose and put in the setup, so every send down it pads to the same
    /// quantum the hops are enforcing.
    pub cell_bytes: CircuitCellBytes,
}

impl Drop for OriginCircuit {
    fn drop(&mut self) {
        // diff-audit (zeroize sweep follow-up): scrub the per-hop symmetric
        // keys on drop. This is the originator's copy of EVERY hop key for a
        // circuit it built (used to open every return cell) — the highest-value
        // data-plane key material — and it was the one spot the Δ2-j sweep
        // missed (the relay-side `CircuitState` and `CircuitInstall` already
        // zeroize on drop). `#[derive(Clone)]` is retained; each clone scrubs
        // its own copy here.
        use zeroize::Zeroize;
        self.circuit_keys.zeroize();
    }
}

impl OriginCircuit {
    /// Mark the circuit confirmed (its `CircuitBuilt` ACK arrived).
    pub fn mark_confirmed(&self) {
        self.confirmed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether the establishment ACK has been seen.
    pub fn is_confirmed(&self) -> bool {
        self.confirmed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Record that a return cell came down this circuit at `now_tick`.
    pub fn mark_returned(&self, now_tick: u64) {
        self.last_return_tick
            .fetch_max(now_tick, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether this is a reply circuit its originator should now tear down.
    pub fn teardown_due(&self, now_tick: u64) -> bool {
        self.is_reply
            && reply_circuit_teardown_due(
                self.created_tick,
                self.last_return_tick
                    .load(std::sync::atomic::Ordering::Relaxed),
                now_tick,
            )
    }

    /// Open a return cell (introduce forwarded down the circuit): apply ALL N
    /// circuit-key layers (XOR, fixed-size) then read the framed payload back
    /// out. The result is the inner payload the terminus sent (e.g. a sealed
    /// introduce to decrypt next).
    pub fn open_return(&self, seq: u32, cell: &[u8]) -> Result<Vec<u8>, CircuitError> {
        let mut buf = cell.to_vec();
        apply_layers(&self.circuit_keys, Direction::Return, seq, &mut buf)?;
        read_payload(&buf)
            .ok_or_else(|| CircuitError::Malformed("circuit return payload framing".into()))
    }
}

impl std::fmt::Debug for OriginCircuit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginCircuit")
            .field("hops", &self.circuit_keys.len())
            .field("first_hop", &"…")
            .field("origin_circuit_id", &self.origin_circuit_id)
            .field("circuit_keys", &"<redacted>")
            .finish()
    }
}

/// The cell size a newly-built circuit gets.
///
/// One function so the policy has a single home: the size is the ORIGINATOR's
/// to choose (it is the only party that sees the whole path), every hop merely
/// enforces whatever arrives in the setup.
///
/// # Why 2048 and not the legacy 16384
///
/// The number that mattered was never the bulk one. Measured 23.08 across all
/// three testnet seeds at once, on a phone with zero contacts and nothing to
/// send: `RelayChain` cells were **73.8%** of every body byte it exchanged —
/// twelve frames outweighing the other 715 together. Each is the eight-byte
/// circuit heartbeat (`CIRCUIT_HEARTBEAT_MAGIC`) riding a full 16410-byte cell,
/// because a cell is padded to its size whatever it carries. The heartbeat
/// cadence was already cut 15s → 79s for the same reason; the size is the half
/// that was left, and it is worth eight times as much.
///
/// # What it costs
///
/// A smaller cell is cheaper idle and dearer under load, and the trade is
/// deliberate rather than free:
///
/// * bulk moves in more cells — a 5 MB transfer becomes ~2 500 cells instead of
///   ~310, so per-cell wire overhead goes from ~0.16% to ~1.3% of the payload;
/// * an observer gets more timing samples per byte transferred.
///
/// 1024 (`MIN_CIRCUIT_CELL_BYTES`) would buy roughly 0.3 GB/month more on an
/// idle phone while doubling both of those. 2048 takes eight of the sixteen
/// available factors for a quarter of the bulk cost, which is where the curve
/// stops being worth it.
///
/// # What it does NOT buy
///
/// Uniformity within one circuit is the anonymity property, and it is
/// unchanged. But a single size chosen by every node is still a single size:
/// this is a SMALLER global constant, not the per-circuit variety the plumbing
/// enables. The classifier's free invariant moves from 16410 to 2074 — it does
/// not disappear. Removing it needs sizes that differ per circuit, which needs
/// a hub that can hold more than one MSS.
///
/// ⚠️ Changing this number BREAKS THE WIRE against nodes that expect another —
/// every hop refuses a cell of any other size, and the setup prefix that
/// carries it is length-sensitive. It moves for the whole network at once or
/// not at all.
pub fn choose_cell_bytes() -> CircuitCellBytes {
    // 2048 is inside `MIN_CIRCUIT_CELL_BYTES..=CIRCUIT_PAYLOAD_BYTES`, so the
    // constructor cannot fail; `legacy()` keeps the promise honest if it ever
    // moves outside.
    CircuitCellBytes::new(2048).unwrap_or_else(|_| CircuitCellBytes::legacy())
}

/// Build a circuit-setup envelope addressed through `hops` (`hops[0]` first,
/// `hops[N-1]` the terminus R), with freshly-random per-link ids + per-hop keys.
/// `terminus_payload` rides to R (e.g. a signed `CircuitRegisterPayload`).
/// Returns `(setup_envelope, origin_state)`: send the envelope to `hops[0]` as a
/// `CircuitBuild`; keep `origin_state` to open returns.
pub fn build_origin_circuit(
    hops: &[OriginHop],
    cell: CircuitCellBytes,
    terminus_payload: &[u8],
    now_tick: u64,
) -> Result<(Vec<u8>, OriginCircuit), CircuitError> {
    if hops.is_empty() {
        return Err(CircuitError::NoHops);
    }
    let n = hops.len();
    // N link ids (id on link i = hop i's circuit_id_in) + N hop keys.
    let mut cids = vec![0u32; n];
    let mut keys = vec![[0u8; CIRCUIT_KEY_LEN]; n];
    for i in 0..n {
        let mut c = OsRng.next_u32();
        if c == 0 {
            c = 1; // keep ids nonzero (cosmetic; 0 is a valid id but avoid it)
        }
        cids[i] = c;
        OsRng.fill_bytes(&mut keys[i]);
    }
    let setup_hops: Vec<CircuitSetupHop> = (0..n)
        .map(|i| CircuitSetupHop {
            node_id: hops[i].node_id,
            pubkey: hops[i].pubkey,
            circuit_id_in: cids[i],
            circuit_id_out: if i + 1 < n { cids[i + 1] } else { 0 },
            circuit_key: keys[i],
        })
        .collect();
    let setup = build_circuit_setup(&setup_hops, cell, terminus_payload)?;
    let origin = OriginCircuit {
        circuit_keys: keys,
        first_hop: hops[0].node_id,
        origin_circuit_id: cids[0],
        created_tick: now_tick,
        last_sent_tick: Default::default(),
        confirmed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        is_reply: false, // callers building a REPLY circuit set this afterwards
        last_return_tick: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cell_bytes: cell,
    };
    Ok((setup, origin))
}

/// How long a reply circuit is kept after the last return cell came down it.
///
/// The same grace the terminus gives a served binding
/// ([`SERVED_LINGER_SECS`](crate::circuit_table::SERVED_LINGER_SECS)), for the
/// same reason: one logical reply may arrive as several cells (sliced mailbox
/// FETCH responses, `auth_deliver` fragments), and each one re-arms it.
pub const REPLY_CIRCUIT_SERVED_LINGER_SECS: u64 = crate::circuit_table::SERVED_LINGER_SECS;

/// How long a reply circuit is kept when no reply has come down it at all.
///
/// The replies it exists for are quick: a mailbox FETCH waits 5 s for its
/// answer and a delivery ACK comes back within seconds. A reply later than
/// this is not lost: the app answers a re-received message over its durable
/// path instead of the reply block.
pub const REPLY_CIRCUIT_UNSERVED_LIFETIME_SECS: u64 = 120;

/// Whether a reply circuit built at `created_tick`, whose last return cell
/// came at `last_return_tick` (0 = none), is due to be torn down at
/// `now_tick`.
///
/// Why the originator tears them down at all: one reply circuit is built per
/// reply-expecting send, and nobody else ends it. The terminus reclaims a
/// served binding after [`SERVED_LINGER_SECS`], but a MIDDLE hop has no such
/// signal and held each circuit for the full idle TTL (300 s) — 64 slots per
/// link over 300 s is about one reply circuit every 5 s per neighbour. A burst
/// of sends after a restart went past that, the middle hop refused the next
/// installs (`PerLinkFull`), and the replies those circuits were built for —
/// delivery ACKs, mailbox FETCH answers — were dropped at the rendezvous as
/// `cookie_unknown`. Measured on the stand: 89 such drops in the 2–6 minutes
/// after the apps restarted, every cookie never registered anywhere, against
/// 71 `PerLinkFull` refusals at middle hops. A `CircuitTeardown` from the
/// originator frees every hop on the path.
///
/// [`SERVED_LINGER_SECS`]: crate::circuit_table::SERVED_LINGER_SECS
pub fn reply_circuit_teardown_due(created_tick: u64, last_return_tick: u64, now_tick: u64) -> bool {
    if last_return_tick != 0 {
        now_tick.saturating_sub(last_return_tick) >= REPLY_CIRCUIT_SERVED_LINGER_SECS
    } else {
        now_tick.saturating_sub(created_tick) >= REPLY_CIRCUIT_UNSERVED_LIFETIME_SECS
    }
}

/// Bounded table of circuits THIS node originated, keyed by `(first_hop,
/// origin_circuit_id)` — the routing a return `CircuitData` carries when it
/// reaches the originator.
pub struct OriginCircuitTable {
    inner: Mutex<HashMap<(Link, CircuitId), Arc<OriginCircuit>>>,
    cap: usize,
    ttl_secs: u64,
}

impl OriginCircuitTable {
    /// Default cap on concurrently-originated circuits.
    pub const DEFAULT_CAP: usize = 256;
    /// Default idle TTL.
    pub const DEFAULT_TTL_SECS: u64 = 600;

    pub fn new() -> Self {
        Self::with_params(Self::DEFAULT_CAP, Self::DEFAULT_TTL_SECS)
    }

    pub fn with_params(cap: usize, ttl_secs: u64) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            cap: cap.max(1),
            ttl_secs,
        }
    }

    /// Record an originated circuit. Returns `false` only if at capacity AND no
    /// disposable entry can be reclaimed.
    ///
    /// When full, evict the OLDEST ephemeral REPLY circuit to make room. Reply
    /// circuits are one-shot (built fresh per mailbox-fetch drain); on the
    /// reverse leg a drain that never gets its reply back retries and builds a
    /// new reply circuit each time. At the 10-min TTL those accumulate to the
    /// cap (256) and then EVERY origin-circuit build fails NoRelays — including
    /// the persistent STREAM circuits that carry file transfers (device-observed
    /// bursty `mailbox.fetch.reply_circuit_failed`). Persistent circuits
    /// (stream / onion-service, `is_reply == false`) are NEVER evicted here, so
    /// the disposable reply churn can't starve them; if the table is genuinely
    /// full of persistent state, reject (the honest cap).
    pub fn insert(&self, circuit: Arc<OriginCircuit>) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let key = (circuit.first_hop, circuit.origin_circuit_id);
        if !g.contains_key(&key) && g.len() >= self.cap {
            let victim = g
                .iter()
                .filter(|(_, c)| c.is_reply)
                .min_by_key(|(_, c)| c.created_tick)
                .map(|(k, _)| *k);
            match victim {
                Some(k) => {
                    g.remove(&k);
                }
                None => return false,
            }
        }
        g.insert(key, circuit);
        true
    }

    /// Resolve a return cell's `(first_hop, circuit_id)` to its origin state.
    pub fn lookup(&self, first_hop: &Link, circuit_id: CircuitId) -> Option<Arc<OriginCircuit>> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(*first_hop, circuit_id))
            .cloned()
    }

    pub fn remove(&self, first_hop: &Link, circuit_id: CircuitId) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(*first_hop, circuit_id));
    }

    pub fn gc(&self, now_tick: u64) -> usize {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let ttl = self.ttl_secs;
        let before = g.len();
        g.retain(|_, c| {
            let last_used = if c.is_reply {
                c.created_tick
            } else {
                c.created_tick
                    .max(c.last_sent_tick.load(std::sync::atomic::Ordering::Relaxed))
            };
            let keep = now_tick.saturating_sub(last_used) < ttl;
            if !keep {
                // A retained data handle must repair instead of continuing to
                // send on a path whose return keys are no longer in the table.
                c.confirmed
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            keep
        });
        before - g.len()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Visit every originated circuit (under the table lock — keep `f` short).
    pub fn for_each(&self, mut f: impl FnMut(&OriginCircuit)) {
        for c in self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
        {
            f(c);
        }
    }

    /// Capacity cap (max concurrently-originated circuits).
    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for OriginCircuitTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit_data::{apply_layer, wrap_payload};
    use crate::circuit_setup::{SetupPeelResult, peel_circuit_setup};
    use x25519_dalek::{PublicKey, StaticSecret};

    fn hop() -> (StaticSecret, OriginHop) {
        let sk = StaticSecret::random();
        let pk = PublicKey::from(&sk).to_bytes();
        let h = OriginHop {
            node_id: {
                let mut id = [0u8; 32];
                OsRng.fill_bytes(&mut id);
                id
            },
            pubkey: pk,
        };
        (sk, h)
    }

    #[test]
    fn build_then_peel_through_relays_matches_origin_keys() {
        let (sk0, h0) = hop();
        let (sk1, h1) = hop();
        let (sk2, h2) = hop(); // terminus
        let (env, origin) =
            build_origin_circuit(&[h0, h1, h2], CircuitCellBytes::legacy(), b"register", 1000)
                .unwrap();
        assert_eq!(origin.circuit_keys.len(), 3);
        assert_eq!(origin.first_hop, h0.node_id);

        // Relay-side peels should recover exactly the keys the originator stored,
        // and route hop→hop, with the terminus seeing the payload.
        let r0 = peel_circuit_setup(&env, &sk0).unwrap();
        let inner0 = match r0 {
            SetupPeelResult::Forward {
                install,
                next_hop,
                inner,
            } => {
                assert_eq!(install.circuit_key, origin.circuit_keys[0]);
                assert_eq!(install.circuit_id_in, origin.origin_circuit_id);
                assert_eq!(next_hop, h1.node_id);
                inner
            }
            other => panic!("hop0 {other:?}"),
        };
        let inner1 = match peel_circuit_setup(&inner0, &sk1).unwrap() {
            SetupPeelResult::Forward {
                install,
                next_hop,
                inner,
            } => {
                assert_eq!(install.circuit_key, origin.circuit_keys[1]);
                assert_eq!(next_hop, h2.node_id);
                inner
            }
            other => panic!("hop1 {other:?}"),
        };
        match peel_circuit_setup(&inner1, &sk2).unwrap() {
            SetupPeelResult::Terminus { install, payload } => {
                assert_eq!(install.circuit_key, origin.circuit_keys[2]);
                assert_eq!(&*payload, b"register");
            }
            other => panic!("terminus {other:?}"),
        }
    }

    #[test]
    fn origin_opens_a_return_cell() {
        let (_s0, h0) = hop();
        let (_s1, h1) = hop();
        let (_s2, h2) = hop();
        let (_env, origin) =
            build_origin_circuit(&[h0, h1, h2], CircuitCellBytes::legacy(), b"", 0).unwrap();
        let k = &origin.circuit_keys;
        let seq = 5u32;
        // Terminus wraps + applies its layer; intermediate hops apply theirs.
        let mut cell = wrap_payload(
            b"introduce-bytes",
            crate::circuit_data::CircuitCellBytes::legacy(),
        )
        .unwrap();
        apply_layer(&k[2], Direction::Return, seq, &mut cell);
        apply_layer(&k[1], Direction::Return, seq, &mut cell);
        apply_layer(&k[0], Direction::Return, seq, &mut cell);
        assert_eq!(origin.open_return(seq, &cell).unwrap(), b"introduce-bytes");
        // Wrong seq → wrong keystream → garbage. The framing check REJECTS most
        // garbage but is not authenticated, so with random per-run keys the
        // garbage occasionally parses (pre-existing ~1-in-few flake when this
        // asserted is_err()). The real invariant: the payload is never
        // recovered.
        assert!(
            origin
                .open_return(seq + 1, &cell)
                .map(|p| p != b"introduce-bytes")
                .unwrap_or(true),
            "wrong seq must never recover the true payload"
        );
    }

    #[test]
    fn origin_table_insert_lookup_cap_gc() {
        let t = OriginCircuitTable::with_params(1, 300);
        let (_s, h) = hop();
        let (_env, origin) =
            build_origin_circuit(&[h], CircuitCellBytes::legacy(), b"", 100).unwrap();
        let oc = Arc::new(origin);
        assert!(t.insert(Arc::clone(&oc)));
        assert!(t.lookup(&oc.first_hop, oc.origin_circuit_id).is_some());

        // Cap = 1: a second distinct circuit is refused.
        let (_s2, h2) = hop();
        let (_e2, o2) = build_origin_circuit(&[h2], CircuitCellBytes::legacy(), b"", 100).unwrap();
        assert!(!t.insert(Arc::new(o2)));

        // Remote return traffic does not prove continued local ownership and
        // cannot retain origin slots by replaying old valid cells.
        oc.mark_confirmed();
        oc.mark_returned(100 + 300);
        // GC past the local idle TTL frees it and invalidates retained handles.
        assert_eq!(t.gc(100 + 300), 1);
        assert!(!oc.is_confirmed());
        assert!(t.is_empty());
    }

    #[test]
    fn reply_origin_keeps_its_hard_lifetime_cap() {
        let table = OriginCircuitTable::with_params(1, 300);
        let (_secret, hop) = hop();
        let (_, mut origin) =
            build_origin_circuit(&[hop], CircuitCellBytes::legacy(), b"", 100).unwrap();
        origin.is_reply = true;
        // This clock belongs to persistent DATA, not the lifetime of a
        // one-shot reply, even if a future caller happens to share it.
        origin
            .last_sent_tick
            .store(1000, std::sync::atomic::Ordering::Relaxed);
        assert!(table.insert(Arc::new(origin)));
        assert_eq!(table.gc(400), 1);
    }

    /// An unanswered reply circuit lives its full unserved lifetime, and not a
    /// second more; an answered one lives the served linger past its LAST
    /// return, each return re-arming it.
    #[test]
    fn a_reply_circuit_is_due_after_its_linger_or_its_lifetime() {
        let built = 1_000;
        let unserved = REPLY_CIRCUIT_UNSERVED_LIFETIME_SECS;
        let linger = REPLY_CIRCUIT_SERVED_LINGER_SECS;
        assert!(!reply_circuit_teardown_due(built, 0, built + unserved - 1));
        assert!(reply_circuit_teardown_due(built, 0, built + unserved));

        let answered = built + 2;
        assert!(!reply_circuit_teardown_due(
            built,
            answered,
            answered + linger - 1
        ));
        assert!(reply_circuit_teardown_due(
            built,
            answered,
            answered + linger
        ));

        // A later slice of the same reply keeps it open past the first one's
        // linger — and past the unserved lifetime, which an answered circuit
        // no longer goes by.
        let late_slice = built + unserved;
        assert!(!reply_circuit_teardown_due(
            built,
            late_slice,
            late_slice + linger - 1
        ));
    }

    /// Only a reply circuit is ever due: a hosted-service or stream circuit is
    /// long-lived and its owner rebuilds it on its own schedule.
    #[test]
    fn only_a_reply_circuit_is_torn_down_by_its_originator() {
        let (_s, h) = hop();
        let (_env, mut origin) =
            build_origin_circuit(&[h], CircuitCellBytes::legacy(), b"", 100).unwrap();
        let late = 100 + REPLY_CIRCUIT_UNSERVED_LIFETIME_SECS;
        assert!(!origin.teardown_due(late));
        origin.is_reply = true;
        assert!(origin.teardown_due(late));

        origin.mark_returned(late);
        assert!(!origin.teardown_due(late + 1));
        // An older return cannot move the clock back.
        origin.mark_returned(late - 50);
        assert!(!origin.teardown_due(late + REPLY_CIRCUIT_SERVED_LINGER_SECS - 1));
        assert!(origin.teardown_due(late + REPLY_CIRCUIT_SERVED_LINGER_SECS));
    }
}
