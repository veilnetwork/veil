//! Anonymous reliable byte-streams over veil's onion transport.
//!
//! The fire-and-forget anonymous DATAGRAM path has no congestion control, so a
//! fast sender outruns the relays' bounded TX queues and ~80 % of a bulk
//! transfer is dropped (the ~200 KB/s file-transfer wall). [`AnonStreamHub`]
//! fixes that by running `veil-onion-stream` (end-to-end ARQ + AIMD congestion
//! control) over a [`CellSender`]. Two backends:
//!
//! - DEFAULT (`AnonCells`): each cell rides an authenticated anonymous send — a
//!   FRESH onion circuit + per-cell signature/verify. Reliable, but the per-cell
//!   circuit build inflates the RTT and the varying paths cause reordering →
//!   spurious recoveries → ~42 KB/s (device-measured).
//!   DATA selects the endpoint's recoverable source lane; controls keep their
//!   ordinary lane. The source choice is absent from relay frames.
//! - PINNED CIRCUIT (`CircuitCells`, opt-in `VEIL_ONION_STREAM_CIRCUIT=1`): a
//!   build-once inbound stateful circuit to this node's published rendezvous relay
//!   plus lazy per-peer outbound circuits to each receiver's published R; cheap XOR
//!   `CircuitData` cells, no per-cell ECDH/signature, in-order, stable RTT. R
//!   splices each cell onto the peer's registered circuit. Published mode hides
//!   the sender node id from R behind an opaque per-circuit tag plus encrypted
//!   handshake intro; validation mode keeps the old clear sender-id shortcut.
//!   Needs the embedded node (in-process `NodeServices`).

use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use tokio::sync::mpsc;
use veil_anonymity::circuit_register::COOKIE_LEN;
use veil_onion_stream::wire::Frame;
use veil_onion_stream::{Addr, CellSender, Config, End, OnionStream, StreamMux};
use veilclient::{AppSender, IncomingMessage};

use crate::media::{LocalMediaPlane, SealedMediaCell};

mod producer_circuits;
use producer_circuits::{ProducerCircuit, ProducerCircuitOwner};

/// Emit a one-line diagnostic that NEVER panics. `eprintln!` PANICS if the
/// underlying stderr write fails — and under `flutter run` the desktop app's
/// stderr is a pipe that can break, so an `eprintln!` mid-stream panicked and,
/// unwinding across the `extern "C"` FFI boundary, aborted the whole process
/// (the observed silent desktop crash). Share the non-panicking FFI diagnostic
/// path: queued console output on desktop, logcat on Android.
fn diag(msg: &str) {
    crate::ffi_diag(msg);
}

fn diag_node(node: &[u8; 32], msg: &str) {
    diag(&format!("onion-stream[{}]: {msg}", short_node(node)));
}

fn diag_node_debug(node: &[u8; 32], msg: &str) {
    log::debug!("onion-stream[{}]: {msg}", short_node(node));
}

/// Well-known endpoint the onion-stream cells ride (distinct from the chat
/// inbox). Both peers bind it; a peer's app id is `deriveAppId(peer_node,
/// STREAM_NAMESPACE, STREAM_NAME)` — the caller supplies it (mirrors how the
/// direct `veil_stream_open` takes `dst_app_id`).
pub const STREAM_NAMESPACE: &str = "xveil";
pub const STREAM_NAME: &str = "onion-stream";
pub const STREAM_ENDPOINT_ID: u32 = 12;

/// Gate for the PINNED STATEFUL-CIRCUIT stream path.
///
/// Default is ON (published-rendezvous mode): the pinned circuit IS the
/// production bulk path — it was opt-in only while experimental, and a
/// distribution build launched without the soak harness's env then silently
/// ran the legacy ~40 KB/s datagram path (live symptom: file transfers that
/// never finish, while a soak-launched peer on the circuit backend cannot
/// interoperate on bulk streams at all). Runtime fallback to the datagram
/// path still happens automatically when no embedded node is present or the
/// circuit backend fails to start. On Android, where process env is not
/// normally injectable, the same values are also read from system property
/// `debug.veil.onion_stream_circuit`. Values:
///
/// - unset / `1|true|yes|on|published|prod|production`: resolve published
///   rendezvous ads and build per-peer circuits to the receiver's R.
/// - `validation|legacy|min-routing`: old test-net shortcut where both
///   endpoints independently pick `min(routing)` as R.
/// - anything else (`0|off|false|datagram|…`): force the datagram path.
///
/// Both peers must agree.
const CIRCUIT_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT";
const CIRCUIT_PREFER_RENDEZVOUS_ENV: &str = "VEIL_ONION_STREAM_PREFER_RENDEZVOUS";
const ANDROID_CIRCUIT_PROP: &str = "debug.veil.onion_stream_circuit";
const ANDROID_PREFER_RENDEZVOUS_PROP: &str = "debug.veil.onion_stream_prefer_rendezvous";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CircuitMode {
    PublishedRendezvous,
    ValidationMinRouting,
}

/// Whether/how to attempt the pinned-circuit backend (default ON; an explicit
/// env/property value can force a mode or the datagram path — see CIRCUIT_ENV).
fn circuit_mode() -> Option<CircuitMode> {
    match std::env::var(CIRCUIT_ENV)
        .ok()
        .or_else(|| android_string_property(ANDROID_CIRCUIT_PROP))
    {
        Some(v) => circuit_env_value_mode(&v),
        None => Some(CircuitMode::PublishedRendezvous),
    }
}

fn circuit_env_value_mode(v: &str) -> Option<CircuitMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "published" | "prod" | "production" => {
            Some(CircuitMode::PublishedRendezvous)
        }
        "validation" | "legacy" | "min-routing" | "min_routing" => {
            Some(CircuitMode::ValidationMinRouting)
        }
        _ => None,
    }
}

#[cfg(not(target_os = "android"))]
fn android_string_property(_name: &str) -> Option<String> {
    None
}

#[cfg(target_os = "android")]
fn android_string_property(name: &str) -> Option<String> {
    android_system_property(name)
}

#[cfg(target_os = "android")]
fn android_system_property(name: &str) -> Option<String> {
    use std::ffi::{CStr, CString};

    unsafe extern "C" {
        fn __system_property_get(
            name: *const libc::c_char,
            value: *mut libc::c_char,
        ) -> libc::c_int;
    }

    let name = CString::new(name).ok()?;
    // Android PROP_VALUE_MAX is 92 including NUL. libc does not expose it on all
    // targets, so keep the platform constant local.
    let mut value = [0 as libc::c_char; 92];
    let len = unsafe { __system_property_get(name.as_ptr(), value.as_mut_ptr()) };
    if len <= 0 {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(value.as_ptr()) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn preferred_rendezvous_prefixes() -> Vec<String> {
    std::env::var(CIRCUIT_PREFER_RENDEZVOUS_ENV)
        .ok()
        .or_else(|| android_string_property(ANDROID_PREFER_RENDEZVOUS_PROP))
        .map(|value| {
            value
                .split([',', ';', ' '])
                .filter_map(|part| {
                    let normalized = part.trim().to_ascii_lowercase();
                    if normalized.chars().all(|c| c.is_ascii_hexdigit()) && normalized.len() >= 4 {
                        Some(normalized)
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn rendezvous_preference_rank(relay: &[u8; 32], prefixes: &[String]) -> usize {
    if prefixes.is_empty() {
        return usize::MAX;
    }
    let relay_hex = relay.iter().map(|b| format!("{b:02x}")).collect::<String>();
    prefixes
        .iter()
        .position(|prefix| relay_hex.starts_with(prefix))
        .unwrap_or(usize::MAX)
}

fn rank_stream_rendezvous_ads(
    ads: &mut [veil_anonymity::rendezvous::RendezvousAd],
    preferred: &[String],
) {
    // The resolver orders fresh registrations first. Preserve that criterion
    // even when a partial refresh retains older, still-valid fallbacks: their
    // receive circuit may belong to an earlier process. Only an explicit
    // operator preference can override it; no relay has a built-in advantage.
    // The stable sort retains resolver order for indistinguishable adverts.
    ads.sort_by(|left, right| {
        rendezvous_preference_rank(&left.rendezvous_node_id, preferred)
            .cmp(&rendezvous_preference_rank(
                &right.rendezvous_node_id,
                preferred,
            ))
            .then_with(|| right.valid_from_unix.cmp(&left.valid_from_unix))
            .then_with(|| left.rendezvous_node_id.cmp(&right.rendezvous_node_id))
    });
}

// Single-route media producers need only one warm circuit. Spread them
// across equally recent ads without overriding relay preferences, crossing
// a device binding, or promoting an older registration.
fn spread_warm_media_ads(ads: &mut [veil_anonymity::rendezvous::RendezvousAd], offset: usize) {
    let Some(first) = ads.first() else { return };
    let tied = ads
        .iter()
        .take_while(|ad| {
            ad.valid_from_unix == first.valid_from_unix
                && ad.receiver_x25519_pk == first.receiver_x25519_pk
        })
        .count();
    if tied > 1 {
        ads[..tied].rotate_left(offset % tied);
    }
}

fn prefer_fresh_stream_rendezvous_ads(
    ads: &mut [veil_anonymity::rendezvous::RendezvousAd],
    desired_pool_target: usize,
) -> (u64, usize) {
    let newest = ads
        .iter()
        .map(|ad| ad.valid_from_unix)
        .max()
        .unwrap_or_default();
    let is_fresh = |ad: &veil_anonymity::rendezvous::RendezvousAd| {
        ad.valid_from_unix
            .saturating_add(STREAM_RENDEZVOUS_AD_FRESH_GRACE_SECS)
            >= newest
    };
    let fresh_relays = ads
        .iter()
        .filter(|ad| is_fresh(ad))
        .map(|ad| ad.rendezvous_node_id)
        .collect::<HashSet<_>>()
        .len();
    if fresh_relays >= desired_pool_target {
        // Keep usable older advertisements available if newer candidates
        // are cooled, already represented, or fail during construction.
        ads.sort_by_key(|ad| !is_fresh(ad));
    }
    (newest, fresh_relays)
}

fn short_cookie(cookie: &[u8; COOKIE_LEN]) -> String {
    let mut s = String::with_capacity(8);
    for b in &cookie[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Smaller MSS for the circuit path so the onion-stream cell + the
/// `[cookie 16][peer_tag 32]` splice envelope exactly fill one
/// CircuitData cell.
const CIRCUIT_PEER_TAG_LEN: usize = 32;

/// The stream MSS that a circuit of `cell` bytes can carry.
///
/// Every stream frame becomes one circuit cell, wrapped as
/// `[cookie 16][peer_tag 32][frame]` inside the cell's `[len u16][payload][pad]`
/// envelope. So the frame budget is the cell minus its own length prefix minus
/// that splice header, and the engine's MSS is that minus `DATA_OVERHEAD`.
///
/// This used to be a constant, and being a constant is what pinned every
/// circuit in the network to 16384 bytes: `f54a68bf` moved the size into the
/// circuit, but the framer still cut to a compile-time maximum and handed the
/// result to whichever circuit was at hand, so a circuit that negotiated less
/// would have refused its own stream's frames. Measured 23.08 on an idle phone:
/// the eight-byte circuit heartbeat rode a full 16410-byte cell and accounted
/// for 74% of every body byte the phone exchanged.
///
/// ⚠️ The engine holds ONE MSS for the whole hub, so this must be evaluated
/// against the size this node ORIGINATES ([`veil_anonymity::circuit_origin::
/// choose_cell_bytes`]), not against some individual circuit: the hub is built
/// before any circuit exists, and its pools hold several. A peer that
/// negotiated a smaller cell than we frame for is not a silent corruption —
/// `wrap_payload` refuses the oversized payload at the send path and the hop
/// would refuse the cell anyway.
const fn circuit_mss_for(cell: veil_anonymity::circuit_data::CircuitCellBytes) -> usize {
    cell.get()
        - veil_anonymity::circuit_data::LEN_PREFIX
        - COOKIE_LEN
        - CIRCUIT_PEER_TAG_LEN
        - veil_onion_stream::wire::DATA_OVERHEAD
}

/// The largest splice envelope a cell this node originates can carry.
///
/// The send path checked every envelope against `wire::MAX_CELL`, which is the
/// LEGACY cell's budget. That is the right ceiling only while every circuit is
/// legacy-sized; once a circuit negotiates less, an envelope can pass this gate
/// and still not fit, and the failure then surfaces deeper as
/// `PayloadTooLarge`. Deriving the gate from the same policy the circuits are
/// built with keeps the two in step — and at the legacy size it is bit-exact
/// with the constant it replaces, so today nothing changes.
fn circuit_env_max() -> usize {
    veil_anonymity::circuit_origin::choose_cell_bytes().get()
        - veil_anonymity::circuit_data::LEN_PREFIX
}
// The external-node fallback sends every stream cell as one authenticated app
// payload. That envelope is capped at MAX_AUTH_DELIVER_MSG_BYTES *after* the
// sovereign header + signature are added, so it cannot reuse the 16 KiB
// circuit MSS. Doing so lets SYN/SYN_ACK through (they are tiny) but makes
// every full DATA cell oversized: the IPC write succeeds before the daemon
// rejects the signed envelope, and the stream stalls forever at byte zero.
//
// 4 KiB leaves over 2 KiB for the AuthAppDeliver header and even its maximum
// accepted signature. It is deliberately a cell-size bound; DATA_OVERHEAD is
// removed below to obtain the engine's payload MSS. The circuit backend keeps
// the full fixed-cell MSS above.
const DATAGRAM_MAX_CELL: usize = 4096;
const DATAGRAM_MSS: usize = DATAGRAM_MAX_CELL - veil_onion_stream::wire::DATA_OVERHEAD;
const DATAGRAM_AUTH_DELIVER_MAX: usize = 6144;
const DATAGRAM_AUTH_SIGNATURE_MAX: usize = 1024;
const _: () =
    assert!(DATAGRAM_MAX_CELL + DATAGRAM_AUTH_SIGNATURE_MAX + 128 <= DATAGRAM_AUTH_DELIVER_MAX);
// The onion-stream crate is transport-agnostic, so its MAX_CELL cannot
// reference veil-anonymity directly; hold the tie here where both crates are
// visible. The send path caps every splice envelope (cookie + tag + stream
// cell) at MAX_CELL, so MAX_CELL must not exceed what the circuit's fixed
// inner payload accepts. A max-size DATA envelope fills it exactly:
// COOKIE(16) + TAG(32) + DATA_OVERHEAD(16) + the legacy MSS == MAX_CELL.
const _: () =
    assert!(veil_onion_stream::wire::MAX_CELL <= veil_anonymity::circuit_data::MAX_CIRCUIT_INNER);
const CIRCUIT_INTRO_MARKER: u8 = 0xA7;
const CIRCUIT_INTRO_PLAINTEXT_MAGIC: &[u8; 16] = b"xveil-stream-v1!";
const CIRCUIT_INTRO_PLAINTEXT_LEN: usize = 16 + CIRCUIT_PEER_TAG_LEN + 32;
const CIRCUIT_INTRO_LEN: usize =
    veil_anonymity::rendezvous::INTRODUCE_OVERHEAD + CIRCUIT_INTRO_PLAINTEXT_LEN;
/// Maximum batch body that still fits the worst-case protected-intro envelope:
/// cookie + peer tag + intro marker/seal + MEDIA_MAGIC + the end-to-end seal +
/// the batch magic that now lives INSIDE that seal + body.
///
/// A function rather than a constant for the same reason as [`circuit_env_max`]:
/// the budget is one cell's worth, and a cell is no longer one number for the
/// whole network. At the legacy size it is bit-exact with the constant it
/// replaces.
pub(crate) fn media_batch_body_max() -> usize {
    circuit_env_max()
        - COOKIE_LEN
        - CIRCUIT_PEER_TAG_LEN
        - 1
        - CIRCUIT_INTRO_LEN
        - 1
        - crate::media::MEDIA_SEAL_OVERHEAD
        - 1
}

/// Everything one cell must carry BEFORE any payload: the length prefix, the
/// splice header, and the worst-case protected-intro framing a media batch adds.
const CIRCUIT_CELL_FIXED_COST: usize = veil_anonymity::circuit_data::LEN_PREFIX
    + COOKIE_LEN
    + CIRCUIT_PEER_TAG_LEN
    + 1
    + CIRCUIT_INTRO_LEN
    + 1
    + crate::media::MEDIA_SEAL_OVERHEAD
    + 1;
// The budgets above are `usize` subtractions from the cell size. A cell too
// small for the fixed cost would not error — it would WRAP, and hand the media
// path a batch limit near `usize::MAX`. `CircuitCellBytes::new` already refuses
// anything under `MIN_CIRCUIT_CELL_BYTES`, so pinning the two together here is
// what makes every size the constructor admits arithmetically safe. Checked at
// compile time because the only alternative is discovering it from a wrapped
// length at run time.
const _: () = assert!(
    veil_anonymity::circuit_data::MIN_CIRCUIT_CELL_BYTES > CIRCUIT_CELL_FIXED_COST,
    "the smallest negotiable cell must still leave room for a payload"
);
const CIRCUIT_HOPS: usize = 2;
// How long a pinned INBOUND circuit may sit idle (no received data) before it is
// rebuilt on a fresh path. The jittered forward heartbeat keeps the circuit's
// idle clock and its receive subscription live without rebuilding it. The plain
// rendezvous-recipient recheck owns a DIFFERENT mailbox cookie; it does not
// renew the stream registration. Each rebuild opens a brief
// window where an introduce forwarded down the retiring generation stalls until
// the sender's retry hits the new one — device-observed as ~10-20s inbound
// stalls (desktop receiver, 234 generations/session). Fewer rebuilds = fewer
// such windows. Still bounded well under the 600s cookie TTL so a genuinely
// dead path (heartbeat failing) still rotates for path freshness.
const CIRCUIT_IDLE_REFRESH_AFTER: Duration = Duration::from_secs(300);
// A long-lived outbound circuit can black-hole after a bulk stream RTOs. The
// content layer then opens a fresh stream and sends SYNs, but idle-based refresh
// alone keeps reusing the same stale circuit because every retry updates
// `last_used`. On a new stream handshake, rotate an old circuit if it has not
// carried real DATA/ACK traffic recently. This avoids mid-stream timed rotation
// while making resume retries pick a fresh rendezvous path quickly.
const CIRCUIT_HANDSHAKE_REOPEN_AFTER: Duration = Duration::from_secs(15);
const CIRCUIT_PUBLISHED_RELAY_EXPAND_AFTER: Duration = Duration::from_secs(5);
const CIRCUIT_REFRESH_POLL: Duration = Duration::from_secs(5);
// How often the receiver sends a FORWARD keepalive heartbeat up each pinned
// inbound circuit (`veil_anonymity::circuit_data::CIRCUIT_HEARTBEAT_MAGIC`).
//
// "One tiny cell — negligible cost" was wrong, and measurably so. The payload
// is eight bytes, but it rides one whole circuit cell: 16384 B padded, 16418 B
// on the wire. At the old 15 s cadence that was 56% of an idle phone's entire
// traffic — the single largest line item in a 2.63 GB/day idle bill.
//
// The cadence was chosen against the session keepalive: "15 s ... stays well
// under the session keepalive base (30 s, stretched ×up-to-120 in background)".
// That premise does not hold for this deployment. xVeil configures
// `session.keepalive_interval_secs = 10` and never sets
// `mobile.background_keepalive_multiplier`, whose default is 1 — so nothing
// stretches, and a jittered ~10 s keepalive is already keeping the first-hop
// socket (and its NAT mapping) warm, at 25-120 B a frame instead of 16418.
// Warming the socket is therefore NOT this heartbeat's job; the cheaper
// mechanism was doing it all along, four times as often.
//
// What is left, and what this cadence is now sized against, is the relay-side
// circuit state: `CircuitTable` GCs any circuit whose `last_seen_unix` is older
// than DEFAULT_CIRCUIT_TTL_SECS (300 s), and every accepted cell `touch`es it
// at every hop. So the heartbeat must land inside 300 s even after losses.
// The budget is therefore the WORST gap, not the average one: two consecutive
// misses means three gaps must still fit in 300 s, so the longest a jittered
// draw may produce is 100 s. 75 s ±20% tops out at 90 s (3 × 90 = 270 s) and
// cuts the cell rate five-fold. The compile-time assert below holds that tie to
// the relay's own constant, because the two numbers live in different crates
// and nothing else would notice them drifting apart.
//
// Jittered per fire, for the same reason the session keepalive is: an exactly
// periodic cell is a pattern an observer can lock onto without decrypting it,
// and this one was measured at exactly 15.0 s. The draw is quantised by the
// poll loop, which fires it on the first tick at/after the target.
const CIRCUIT_HEARTBEAT_INTERVAL_SECS: u64 = 75;
/// Jitter applied to each heartbeat wait, as a percentage of the interval.
const CIRCUIT_HEARTBEAT_JITTER_PCT: u64 = 20;
const CIRCUIT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(CIRCUIT_HEARTBEAT_INTERVAL_SECS);
/// Longest wait a jittered draw can produce.
const CIRCUIT_HEARTBEAT_MAX_SECS: u64 = CIRCUIT_HEARTBEAT_INTERVAL_SECS
    + CIRCUIT_HEARTBEAT_INTERVAL_SECS * CIRCUIT_HEARTBEAT_JITTER_PCT / 100;
// Two consecutive misses must still leave the relay-side circuit alive.
const _: () = assert!(
    3 * CIRCUIT_HEARTBEAT_MAX_SECS < veil_anonymity::circuit_table::DEFAULT_CIRCUIT_TTL_SECS,
    "heartbeat cadence must keep the relay's circuit state inside its idle TTL"
);

/// A fresh heartbeat wait: `CIRCUIT_HEARTBEAT_INTERVAL` ±`CIRCUIT_HEARTBEAT_JITTER_PCT`.
fn circuit_heartbeat_wait() -> Duration {
    use rand_core::{OsRng, RngCore};
    let base = CIRCUIT_HEARTBEAT_INTERVAL.as_millis() as u64;
    let span = base * CIRCUIT_HEARTBEAT_JITTER_PCT * 2 / 100;
    let low = base - span / 2;
    Duration::from_millis(low + u64::from(OsRng.next_u32()) % span.max(1))
}
const CIRCUIT_CONFIRM_TIMEOUT: Duration = Duration::from_secs(10);
// Loopback splice-probe cadence inside the confirm window: give the ordinary
// CircuitBuilt ACK a short head start, then probe repeatedly (each probe is an
// independent end-to-end proof; WAN loss that eats the one-shot ACK rarely eats
// every probe in the window too).
const CIRCUIT_CONFIRM_PROBE_INITIAL_DELAY: Duration = Duration::from_millis(1_000);
const CIRCUIT_CONFIRM_PROBE_INTERVAL: Duration = Duration::from_millis(1_500);
// When some published relays failed confirmation (no ACK *and* no probe echo —
// the registration really is absent at that relay), re-run the open/register
// cycle after this much idle instead of waiting the full idle-refresh (300 s):
// the relay's PREVIOUS binding for our cookie survives at most the 600 s
// registry TTL, so a relay that keeps losing our CircuitBuild forward would
// otherwise go dark for pullers that resolve its still-published ad.
const CIRCUIT_UNCONFIRMED_RETRY_AFTER: Duration = Duration::from_secs(30);
// Inbound starvation: the receive side of this hub is provably dead while we
// keep TALKING into the network. Live incident shape (2026-07-06, reproduced
// on the bench after a long netem window): every registration confirmed, the
// 15 s heartbeats flow, retrying pulls/serves keep the circuits "active" —
// but the relay→us return leg black-holes, so idle-refresh (gated on
// idle_for, which SENDS keep resetting) never fires and the pool stays
// "healthy" forever. Manual app restart was the only cure. Trigger: we sent
// hub traffic within SEND_RECENT (real stream cells — heartbeats bypass the
// activity stamp) yet received NOTHING for STARVATION_AFTER → rebuild +
// re-register the inbound generation. generation_age must also exceed the
// threshold so a fresh generation gets a full window to deliver before it
// can be recycled (this also bounds the retry cadence while the network
// stays broken).
const CIRCUIT_INBOUND_STARVATION_AFTER: Duration = Duration::from_secs(90);
const CIRCUIT_INBOUND_STARVATION_SEND_RECENT: Duration = Duration::from_secs(20);
const STREAM_DATA_PACE_US_ENV: &str = "VEIL_ONION_STREAM_DATA_PACE_US";
const CIRCUIT_DATA_PACE_US_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_DATA_PACE_US";
const CIRCUIT_RECV_WINDOW_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_RECV_WINDOW";
const CIRCUIT_MAX_PACING_BATCH_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_MAX_PACING_BATCH";
const CIRCUIT_MAX_RETRANSMITS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_MAX_RETRANSMITS";
const CIRCUIT_INIT_RTO_MS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_INIT_RTO_MS";
const CIRCUIT_MIN_RTO_MS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_MIN_RTO_MS";
const CIRCUIT_MAX_RTO_MS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_MAX_RTO_MS";
const CIRCUIT_INIT_CWND_MSS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_INIT_CWND_MSS";
const CIRCUIT_OUTBOUND_POOL_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_OUTBOUND_POOL";
const CIRCUIT_ACK_OUTBOUND_POOL_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_ACK_OUTBOUND_POOL";
const CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT_ENV: &str =
    "VEIL_ONION_STREAM_CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT";
const DEBUG_SUMMARY_MS_ENV: &str = "VEIL_ONION_STREAM_DEBUG_SUMMARY_MS";
const ANDROID_DEBUG_SUMMARY_MS_PROP: &str = "debug.veil.onion_stream_debug_summary_ms";
const ANDROID_INIT_RTO_MS_PROP: &str = "debug.veil.onion_stream_init_rto_ms";
const ANDROID_MIN_RTO_MS_PROP: &str = "debug.veil.onion_stream_min_rto_ms";
const ANDROID_MAX_RTO_MS_PROP: &str = "debug.veil.onion_stream_max_rto_ms";
const ANDROID_MAX_RETRANSMITS_PROP: &str = "debug.veil.onion_stream_max_retransmits";
const ANDROID_INIT_CWND_MSS_PROP: &str = "debug.veil.onion_stream_init_cwnd_mss";
const ANDROID_OUTBOUND_POOL_PROP: &str = "debug.veil.onion_stream_outbound_pool";
const ANDROID_ACK_OUTBOUND_POOL_PROP: &str = "debug.veil.onion_stream_ack_outbound_pool";
const ANDROID_BULK_ROUTE_ACTIVE_LIMIT_PROP: &str =
    "debug.veil.onion_stream_bulk_route_active_limit";
const ANDROID_MAX_PACING_BATCH_PROP: &str = "debug.veil.onion_stream_max_pacing_batch";
const ANDROID_DATA_PACE_US_PROP: &str = "debug.veil.onion_stream_data_pace_us";
const CIRCUIT_BBR_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_BBR";
const ANDROID_BBR_PROP: &str = "debug.veil.onion_stream_bbr";
/// RACK time-threshold loss detection (engine `Config::rack`), circuit-only.
/// Default ON: the SACK-count/dup-ACK detector misreads any reordering (ACK
/// jitter across route remaps, and systematically under route striping) as
/// loss; RACK declares loss by TIME past a later delivery instead.
const CIRCUIT_RACK_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_RACK";
const ANDROID_RACK_PROP: &str = "debug.veil.onion_stream_rack";
/// Floor (ms) for RACK's adaptive reordering window. Defaults to 0 on a
/// single pinned route (min-RTT/4 base + adaptation suffice) and to
/// [`DEFAULT_STRIPE_RACK_REO_FLOOR_MS`] when route striping is enabled, so
/// the FIRST striped flight already tolerates the cross-route delivery skew.
const CIRCUIT_RACK_REO_FLOOR_MS_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_RACK_REO_FLOOR_MS";
const ANDROID_RACK_REO_FLOOR_MS_PROP: &str = "debug.veil.onion_stream_rack_reo_floor_ms";
const DEFAULT_STRIPE_RACK_REO_FLOOR_MS: u32 = 1_500;
/// Stripe one bulk stream's DATA cells across up to this many distinct
/// outbound routes (distinct first-hop sessions). 1 = classic single-route
/// pinning.
///
/// ⚠️ PROVEN NOT TO WORK as a throughput lever; kept default-1 (off) as a
/// gated experiment base only. The premise was sound — the per-flow ceiling
/// is the first-hop session TCP (live: one flow ~15-17 MB/s, three parallel
/// ~29 MB/s), so one engine fanning its wire across sessions should harvest
/// the aggregate. It does not, because a SINGLE BBR/NewReno control loop
/// cannot distinguish cross-path REORDERING from loss. Two independent
/// striping layouts were measured against a clean-seed single-route baseline
/// (64 MiB, fresh rendezvous registries):
///   * contiguous chunks (seq-block per route): the head-of-line block on a
///     lagging route stalls snd_una with nothing above it to SACK -> a
///     no-SACK RTO collapses the window (sack=0, wb=0, ssthresh pinned
///     ~155 KB, ~3x slowdown).
///   * interleaved cells (round-robin): the reordering generates >=3 dup-ACKs
///     within the first RTT -> fast-retransmit recovery cuts ssthresh ~200 KB
///     -> congestion-avoidance crawl (~4x slowdown).
///     Both collapse via the loss detector misreading reordering. (Earlier notes
///     blamed rendezvous CookieClaimed; that was wrong — clean-seed runs
///     reproduced the collapse with zero registration errors.)
///
/// UPDATE (RACK, engine Config::rack default-on for circuits): the collapse
/// is GONE — with time-threshold loss detection striped runs show zero
/// spurious resends and never cut ssthresh (5-pair device A/B, 64 MiB).
/// Striping is now SAFE to enable, but stays default-1 because it did not
/// out-run single-route in healthy windows (median 14.2s vs 13.3s): the
/// chain's funnel is the receiver-side R->receiver single obfs4/TCP flow
/// (~12-14 MB/s), which one route already saturates, while striping adds a
/// reorder-window delay. It DID dodge a degraded-route window (7.5s vs
/// 36.3s), so it remains a deliberate opt-in for sender-uplink-limited or
/// flaky-route scenarios — flipping it on requires nothing else now.
const CIRCUIT_STRIPE_ROUTES_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_STRIPE_ROUTES";
const ANDROID_STRIPE_ROUTES_PROP: &str = "debug.veil.onion_stream_stripe_routes";
const DEFAULT_CIRCUIT_STRIPE_ROUTES: usize = 1;
/// Below this many cells a run is not worth splitting (per-chunk route
/// resolve/bookkeeping would dominate; reordering absorbs nothing).
const STRIPE_MIN_RUN_CELLS: usize = 32;
const DEFAULT_DATA_PACE_US: u64 = 100;
const DEFAULT_CIRCUIT_DATA_PACE_US: u64 = 50;
const MIN_DATA_PACE_US: u64 = 10;
const MAX_DATA_PACE_US: u64 = 5_000;
const DEFAULT_CIRCUIT_OUTBOUND_POOL: usize = 3;
/// How many of the (shared) outbound pool entries pure-ACK cells may SELECT
/// from. Historically 1 (ACKs pinned to pool entry #0 for a stable ACK clock),
/// which made the return leg a single point of failure with no health signal:
/// a pure ACK never RTOs, so a lossy/black-holed ACK chain is invisible to the
/// receiver — the sender stalls (snd_una frozen), RTO-retransmits, the receiver
/// re-ACKs into the same dead chain forever. Span the full pool so a cooled or
/// dead entry #0 no longer silently drops every ACK.
const DEFAULT_CIRCUIT_ACK_OUTBOUND_POOL: usize = 3;
/// Total copies of each pure-ACK cell sent over DISTINCT rendezvous routes
/// (1 = no redundancy). ACK cells are ~100 bytes vs 16 KiB DATA cells and are
/// cumulative/idempotent, so duplicating them across two return chains costs
/// <1% overhead while turning return-leg loss p into p² for the ACK clock.
/// The engine ignores regressing cumulative ACKs and (with RACK, the circuit
/// default) never enters recovery from duplicate-ACK counts, so extra copies
/// are correctness-neutral. Same relays the stream already uses — no new
/// anonymity exposure.
const CIRCUIT_ACK_REDUNDANCY_ENV: &str = "VEIL_ONION_STREAM_CIRCUIT_ACK_REDUNDANCY";
const ANDROID_ACK_REDUNDANCY_PROP: &str = "debug.veil.onion_stream_ack_redundancy";
const DEFAULT_CIRCUIT_ACK_REDUNDANCY: usize = 2;
const MAX_CIRCUIT_ACK_REDUNDANCY: usize = 4;
const DEFAULT_CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT: usize = 2;
const DEFAULT_CIRCUIT_INIT_CWND_MSS: usize = 64;
const MAX_CIRCUIT_INIT_CWND_MSS: usize = 256;
const MAX_CIRCUIT_OUTBOUND_POOL: usize = 8;
const MAX_CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT: usize = 64;
// A cold path can fail synchronously (e.g. NoRelays). The stream driver's
// local handoff retries must not rebuild that same unavailable path every
// few milliseconds. Keep the first attempt immediate and retry on demand.
const CIRCUIT_OPEN_FAILURE_RETRY: Duration = Duration::from_secs(1);
// Repeated DATA can ask for an alternative even when the peer advertises no
// new rendezvous. Bound that discovery work without delaying actual repairs.
const CIRCUIT_POOL_EXPAND_INTERVAL: Duration = Duration::from_secs(1);
const STREAM_RENDEZVOUS_AD_FRESH_GRACE_SECS: u64 = 30;
const CIRCUIT_ROUTE_SEND_COOLDOWN: Duration = Duration::from_secs(60);
// `StreamEngine::consec_rto` resets on any cumulative ACK progress. A black-holed
// circuit can still dribble one repaired MSS per coarse RTO, so `consec_rto`
// never reaches 2 while the file transfer is effectively stuck. Count repeated
// RTOs for the SAME stream as well, but do not aggregate independent p12 range
// streams into a fake route-wide failure. Isolated app-limited writes with ACK
// progress between their timeouts must not build a backlogged-crawl streak.
const CIRCUIT_ROUTE_NO_PROGRESS_RTO_EVENTS: u64 = 3;
// A route-level RTO is only a weak signal when the same route is actively
// carrying other DATA/ACK streams. With high range fanout (p10/p12) ACK jitter
// can produce isolated stream RTOs while the rendezvous is still healthy; cooling
// that relay immediately causes self-inflicted route storms and long tails. Give
// busy, recently-progressing routes a short grace window; when no-progress is
// confirmed, remap the affected stream without cooling/retiring the rendezvous.
const CIRCUIT_ROUTE_BUSY_RECENT_DATA_GRACE: Duration = Duration::from_secs(2);
const CIRCUIT_ROUTE_BUSY_MIN_DATA_CELLS: u64 = 1024;
const CIRCUIT_ROUTE_BUSY_RTO_EVENTS: u64 = 6;
const CIRCUIT_ROUTE_NO_PROGRESS_COOLDOWN: Duration = Duration::from_secs(20);
// Throughput-aware route shedding. A sick-but-alive chain under RACK repair
// rarely RTOs — losses get repaired by later deliveries, cwnd adapts, and the
// stream just CRAWLS (device A/B 2026-07-06: 20 MB in 183 s on one netem'd
// chain vs 15 s on a clean one), so neither consec_rto nor the no-progress
// path ever fires. Measure per-route DATA throughput over a sliding window;
// after enough consecutive windows that are BUSY (enough bytes to rule out an
// app-limited stream) yet SLOW (below the crawl floor), remap the bulk stream
// to another usable pool route — non-quarantine, rendezvous kept warm, same
// semantics as the no-progress remap. Anti-flap: per-peer shed cooldown, and
// the fresh route starts with a zeroed window streak so it gets a full
// measurement period before it can be shed again.
const CIRCUIT_ROUTE_SHED_WINDOW: Duration = Duration::from_secs(5);
// Crawl floor: clean chains against the production seeds sustain ≥1 MB/s;
// the netem'd sick chain crawled at ~115 KB/s. 256 KiB/s splits those with
// margin on both sides.
const CIRCUIT_ROUTE_SHED_FLOOR_BPS: u64 = 256 * 1024;
// Windows carrying less than this many bytes are treated as app-limited
// (chat, trickle) and never count toward the slow streak.
const CIRCUIT_ROUTE_SHED_MIN_WINDOW_BYTES: u64 = 128 * 1024;
const CIRCUIT_ROUTE_SHED_SLOW_WINDOWS: u32 = 2;
const CIRCUIT_ROUTE_SHED_COOLDOWN: Duration = Duration::from_secs(20);
// How long a route stays marked "crawling" after its last busy-but-slow
// window. The mark (a) biases route selection away from the sick chain for
// NEW streams — short serve/manifest streams otherwise keep landing on it
// via round-robin and dying on the peer's manifest timeout ("sender not
// serving", workers adapt-down) — and (b) expires on its own so a healed
// path gets a probation pick again without needing bulk traffic to prove
// itself first. A busy-and-fast window clears the mark immediately.
const CIRCUIT_ROUTE_SLOW_MARK_TTL: Duration = Duration::from_secs(60);
// Existing streams may still be using the previous published rendezvous relay
// for their ACK path after a refresh. Keep the old circuit/registration around
// long enough for a multi-megabyte transfer to drain instead of black-holing the
// in-flight stream midway through the file.
const CIRCUIT_RETIRE_GRACE: Duration = Duration::from_secs(600);

type SharedPeerTags = Arc<Mutex<HashMap<[u8; CIRCUIT_PEER_TAG_LEN], [u8; 32]>>>;
type SharedOutboundPeerTags = Arc<Mutex<HashMap<[u8; 32], [u8; CIRCUIT_PEER_TAG_LEN]>>>;
type OutboundCircuitPool = HashMap<[u8; 32], Vec<CircuitEntry>>;
type StreamRouteKey = ([u8; 32], u32, RouteClass);
type StreamReceiverKey = ([u8; 32], u32);
type SharedStreamReceivers = Arc<Mutex<HashMap<StreamReceiverKey, StreamReceiverState>>>;
const MAX_STREAM_ROUTE_ENTRIES: usize = 4096;
const MAX_STREAM_RECEIVER_BINDINGS: usize = 4096;

/// Receiver identity belongs to the stream lifetime, not an evictable path.
/// This contains public routing metadata only, without circuit keys/ownership.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StreamReceiverBinding {
    cookie: [u8; COOKIE_LEN],
    protected_key: Option<[u8; 32]>,
}

struct StreamReceiverState {
    binding: StreamReceiverBinding,
    // Keep retry history local to this stream. Silence on a SYN does not
    // disqualify a circuit carrying data for other streams.
    failed_handshakes: std::collections::VecDeque<[u8; 32]>,
}

impl StreamReceiverState {
    fn note_failed_handshake(&mut self, relay: [u8; 32]) {
        self.failed_handshakes.retain(|previous| *previous != relay);
        if self.failed_handshakes.len() == MAX_CIRCUIT_OUTBOUND_POOL {
            self.failed_handshakes.pop_front();
        }
        self.failed_handshakes.push_back(relay);
    }
}

impl StreamReceiverBinding {
    fn from_route(route: &CircuitRoute) -> Self {
        Self {
            cookie: route.peer_cookie,
            protected_key: match route.envelope {
                CircuitEnvelope::ProtectedIntro {
                    receiver_x25519_pk, ..
                } => Some(receiver_x25519_pk),
                CircuitEnvelope::LegacyClearSender { .. } => None,
            },
        }
    }

    fn matches_route(&self, route: &CircuitRoute) -> bool {
        self.cookie == route.peer_cookie
            && self.protected_key.is_none_or(|key| {
                matches!(route.envelope, CircuitEnvelope::ProtectedIntro { receiver_x25519_pk, .. } if key == receiver_x25519_pk)
            })
    }

    fn matches_entry(&self, entry: &CircuitEntry) -> bool {
        self.cookie == entry.peer_cookie
            && self
                .protected_key
                .is_none_or(|key| key == entry.receiver_x25519_pk)
    }
}
type RouteCooldowns = Arc<Mutex<HashMap<[u8; 32], Instant>>>;
type FirstHopCooldowns = Arc<Mutex<HashMap<[u8; 32], Instant>>>;
type NextOutboundRoute = Arc<Mutex<HashMap<([u8; 32], RouteClass), usize>>>;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RouteClass {
    Bulk,
    Ack,
}

/// Deterministic 16-byte stream cookie for a node — LEGACY, validation mode only.
///
/// The published-rendezvous path no longer uses this: the rendezvous relay
/// refuses any cookie that is not the one the registrant's key may claim, so a
/// node_id-derived cookie is unregisterable and its circuit never gets an ACK.
/// There the receiver's cookie is [`veil_node_runtime::NodeServices::
/// onion_stream_local_cookie`] and a sender reads the peer's out of the stream
/// ad. `ValidationMinRouting` has no ad to read, so it keeps deriving both ends'
/// cookies from the node id — the same (unregisterable) shape it always had.
fn stream_cookie(node: &[u8; 32]) -> [u8; COOKIE_LEN] {
    // v2 leaves any pre-fix registration (whose random anti-squat key cannot be
    // reproduced after a hub restart) in a different relay-registry slot. Both
    // updated peers derive the same v2 cookie immediately; no 600 s TTL wait.
    let id = veil_app::address::app_id(node, STREAM_NAMESPACE, "stream-cookie-v2");
    let mut c = [0u8; COOKIE_LEN];
    c.copy_from_slice(&id[..COOKIE_LEN]);
    c
}

fn random_peer_tag() -> [u8; CIRCUIT_PEER_TAG_LEN] {
    let mut tag = [0u8; CIRCUIT_PEER_TAG_LEN];
    OsRng.fill_bytes(&mut tag);
    tag
}

fn outbound_peer_tag(tags: &SharedOutboundPeerTags, peer: [u8; 32]) -> [u8; CIRCUIT_PEER_TAG_LEN] {
    let mut tags = tags.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(tag) = tags.get(&peer) {
        return *tag;
    }
    if tags.len() >= 4096 {
        tags.clear();
    }
    let tag = random_peer_tag();
    tags.insert(peer, tag);
    tag
}

fn stream_peer_intro_plaintext(
    sender_node: &[u8; 32],
    peer_tag: &[u8; CIRCUIT_PEER_TAG_LEN],
) -> [u8; CIRCUIT_INTRO_PLAINTEXT_LEN] {
    let mut out = [0u8; CIRCUIT_INTRO_PLAINTEXT_LEN];
    out[..16].copy_from_slice(CIRCUIT_INTRO_PLAINTEXT_MAGIC);
    out[16..16 + CIRCUIT_PEER_TAG_LEN].copy_from_slice(peer_tag);
    out[16 + CIRCUIT_PEER_TAG_LEN..].copy_from_slice(sender_node);
    out
}

fn parse_stream_peer_intro_plaintext(
    peer_tag: &[u8; CIRCUIT_PEER_TAG_LEN],
    plaintext: &[u8],
) -> Option<[u8; 32]> {
    if plaintext.len() != CIRCUIT_INTRO_PLAINTEXT_LEN {
        return None;
    }
    if &plaintext[..16] != CIRCUIT_INTRO_PLAINTEXT_MAGIC {
        return None;
    }
    if &plaintext[16..16 + CIRCUIT_PEER_TAG_LEN] != peer_tag {
        return None;
    }
    let mut node = [0u8; 32];
    node.copy_from_slice(&plaintext[16 + CIRCUIT_PEER_TAG_LEN..]);
    Some(node)
}

fn seal_stream_peer_intro(
    sender_node: &[u8; 32],
    peer_tag: &[u8; CIRCUIT_PEER_TAG_LEN],
    receiver_x25519_pk: &[u8; 32],
) -> io::Result<Vec<u8>> {
    let plaintext = stream_peer_intro_plaintext(sender_node, peer_tag);
    let sealed = veil_anonymity::rendezvous::encrypt_introduce(&plaintext, receiver_x25519_pk)
        .map_err(|e| io::Error::other(format!("seal stream peer intro: {e:?}")))?;
    if sealed.len() != CIRCUIT_INTRO_LEN {
        return Err(io::Error::other(format!(
            "sealed stream peer intro length {} != {CIRCUIT_INTRO_LEN}",
            sealed.len()
        )));
    }
    Ok(sealed)
}

fn open_stream_peer_intro(
    services: &veil_node_runtime::NodeServices,
    peer_tag: &[u8; CIRCUIT_PEER_TAG_LEN],
    sealed: &[u8],
) -> Option<[u8; 32]> {
    if sealed.len() != CIRCUIT_INTRO_LEN {
        return None;
    }
    let plaintext = services.decrypt_stream_peer_intro(sealed)?;
    parse_stream_peer_intro_plaintext(peer_tag, &plaintext)
}

/// [`CellSender`] over authenticated anonymous sends — the datagram fallback.
struct AnonCells {
    sender: Arc<AppSender>,
    data_pacer: Arc<StreamDataPacer>,
}

impl CellSender for AnonCells {
    async fn send(&self, dst: Addr, cell: Vec<u8>) -> io::Result<()> {
        let is_data = matches!(Frame::decode(&cell), Some(Frame::Data { .. }));
        let sent = if is_data {
            self.data_pacer.wait(dst.node).await;
            self.sender
                .send_on_local_lane(
                    veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE,
                    dst.node,
                    dst.app,
                    STREAM_ENDPOINT_ID,
                    &cell,
                    true,
                )
                .await
        } else {
            // This producer knows SYN/ACK/FIN/RST are stream flow control.
            // Preserve their established local admission explicitly instead
            // of inheriting the SDK's ordinary app-data source default.
            self.sender
                .send_on_local_lane(
                    veil_proto::priority::INTERACTIVE,
                    dst.node,
                    dst.app,
                    STREAM_ENDPOINT_ID,
                    &cell,
                    true,
                )
                .await
        };
        sent.map_err(|e| io::Error::other(format!("anon stream send: {e}")))
    }
}

/// [`CellSender`] over a PINNED stateful onion circuit to a rendezvous relay R.
/// Validation cells go as `[target_cookie 16][my_node 32][stream cell]`. In
/// published mode the relay sees only `[target_cookie 16][peer_tag 32][cell]`;
/// SYN/SYN_ACK prepend one encrypted peer-intro after `peer_tag` so only the
/// receiver can map the opaque tag back to the sender's node id.
#[derive(Clone)]
struct CircuitCells {
    producer_owner: Option<Arc<ProducerCircuitOwner>>,
    path_group: veil_node_runtime::LocalCircuitPathGroup,
    /// Only lossy local sends use this lane; it is absent from circuit frames.
    local_datagram_lane: u8,
    /// Outbound-only producers use fresh unadvertised registrations per
    /// candidate, so neither their peers nor route rebuilds move the hub's
    /// published receive cookie to a different circuit.
    private_outbound_registration: bool,
    services: veil_node_runtime::NodeServices,
    me: [u8; 32],
    mode: CircuitMode,
    reg_kp: Arc<veil_crypto::GeneratedKeyPair>,
    epoch: Arc<AtomicU64>,
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    /// Last successful stream-cell traffic through any pinned circuit owned by
    /// this hub. The inbound registration may be refreshed after a quiet period,
    /// but never while a file transfer is actively moving DATA/ACK cells.
    activity: Arc<Mutex<Instant>>,
    /// Last valid stream cell admitted to the mux. Input to the
    /// inbound-starvation refresh (see CIRCUIT_INBOUND_STARVATION_AFTER).
    inbound_activity: Arc<Mutex<Instant>>,
    /// Filled by the background open task once this node's receiving circuit(s)
    /// are up. Published mode keeps one registration per advertised rendezvous
    /// relay; validation mode keeps a single circuit and also uses it for sends.
    inbound_circuits: Arc<tokio::sync::Mutex<Vec<Arc<veil_node_runtime::DataCircuit>>>>,
    /// Published-ad mode opens a small outbound circuit pool per peer, normally
    /// one route per receiver rendezvous R. Each circuit also registers our
    /// stream cookie at that R so ACKs can splice back. Stream ids are then
    /// pinned to one route for their lifetime so DATA/ACK never hop between
    /// peer tags.
    outbound_circuits: Arc<tokio::sync::Mutex<OutboundCircuitPool>>,
    stream_routes: Arc<tokio::sync::Mutex<HashMap<StreamRouteKey, CircuitRoute>>>,
    stream_receivers: SharedStreamReceivers,
    next_outbound_route: NextOutboundRoute,
    /// Sampled local route-admission diagnostics, only while RT tracing is on.
    selection_misses: Arc<AtomicU64>,
    route_cooldowns: RouteCooldowns,
    first_hop_cooldowns: FirstHopCooldowns,
    /// Per-destination anti-flap mark for throughput shedding: a crawling
    /// bulk stream is remapped off its route at most once per
    /// [`CIRCUIT_ROUTE_SHED_COOLDOWN`] per peer.
    bulk_shed_marks: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    /// Peers for which a cold/stale outbound circuit is currently being opened
    /// in the background. A stream cell sender must never block the stream driver
    /// on circuit construction; the ARQ layer retransmits dropped cells.
    outbound_opening: Arc<tokio::sync::Mutex<HashMap<[u8; 32], OutboundOpening>>>,
    /// Brief per-peer retry deadlines after completed failures. Unlike the
    /// running-opener guard, these also bound a fast NoRelays/error loop.
    /// Expired entries are pruned on admission and completion.
    outbound_retry_after: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    /// Discovery-only cadence. Warm/repair admission does not consult it.
    outbound_expand_after: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    /// Shared DATA-cell pacer per destination node. Multiple onion streams to the
    /// same peer share one pinned rendezvous/circuit bottleneck; if every stream
    /// independently paces at the path ceiling, their aggregate burst still
    /// overfills the relay/session queue. This serialises DATA cells at the circuit
    /// sender boundary while leaving SYN/SYN_ACK/ACK/RST latency low.
    data_pacer: Arc<StreamDataPacer>,
    outbound_pool_target: usize,
    ack_outbound_pool_target: usize,
    /// Total copies of each pure-ACK cell across distinct rendezvous routes
    /// (see [`CIRCUIT_ACK_REDUNDANCY_ENV`]); 1 = single-copy classic.
    ack_redundancy: usize,
    /// Diagnostic counter of redundant ACK copies actually sent (sampled log).
    ack_dup_sent: Arc<AtomicU64>,
    bulk_route_active_limit: usize,
    /// Max distinct routes one bulk stream's DATA runs stripe across (see
    /// [`CIRCUIT_STRIPE_ROUTES_ENV`]); 1 = single-route pinning.
    stripe_routes: usize,
    /// Rotates the chunk->route mapping between striped runs so the pinned
    /// primary is not always the sequence head.
    stripe_rr: Arc<AtomicU64>,
    /// Published-mode peer-introductions are carried only on SYN/SYN_ACK, but
    /// the relay-side cookie mapping may later move DATA/ACK cells to a different
    /// local receive circuit after a legitimate re-registration at the same R.
    /// Keep tag→node mappings hub-wide so demux survives that circuit switch.
    peer_tags: SharedPeerTags,
    /// Published-mode outbound routes may be rebuilt mid-stream after a first-hop
    /// session closes. Non-handshake DATA/ACK cells carry only the peer tag, not
    /// a fresh encrypted intro, so a new per-route tag would be unknown to the
    /// receiver and the old stream's ACK clock would silently collapse. Keep one
    /// outbound tag per peer for this hub; SYN/SYN_ACK introduces it once, and
    /// later route refreshes reuse it.
    outbound_peer_tags: SharedOutboundPeerTags,
    /// Which device answers for which identity, learned from the ad each
    /// outbound route was opened against (see [`veil_onion_stream::PeerAliases`]).
    peer_aliases: veil_onion_stream::PeerAliases,
}

pub(crate) mod media_routes;
pub(crate) use media_routes::{CONTROL_MAGIC as MEDIA_ROUTE_CONTROL_MAGIC, MediaRoutes};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum PoolOpenIntent {
    Expand,
    Warm,
    Refresh,
}

impl PoolOpenIntent {
    fn load(value: &AtomicU8) -> Self {
        match value.load(Ordering::Acquire) {
            0 => Self::Expand,
            1 => Self::Warm,
            2 => Self::Refresh,
            _ => unreachable!("invalid local pool intent"),
        }
    }
}

struct OutboundOpening {
    started: Instant,
    /// Coalesced requests can strengthen discovery to warming or repair.
    /// Admission and completion retain that demand under the running-slot lock.
    required_intent: Arc<AtomicU8>,
}

impl OutboundOpening {
    fn new(started: Instant, intent: PoolOpenIntent) -> Self {
        Self {
            started,
            required_intent: Arc::new(AtomicU8::new(intent as u8)),
        }
    }
}

#[derive(Clone)]
struct CircuitEntry {
    circuit: Arc<veil_node_runtime::DataCircuit>,
    lifetime: Option<Arc<ProducerCircuit>>,
    rendezvous_node: [u8; 32],
    first_hop_close_generation: u64,
    peer_tag: [u8; CIRCUIT_PEER_TAG_LEN],
    /// The peer's stream cookie, taken from the very ad this circuit was opened
    /// against. It is a function of the peer's registration key, not of its
    /// node id, so it cannot be recomputed later from `dst_node` — carrying it
    /// on the route is the only way the send path can address a cell that R
    /// will splice.
    peer_cookie: [u8; COOKIE_LEN],
    receiver_x25519_pk: [u8; 32],
    opened_at: Instant,
    last_used: Instant,
    last_non_handshake: Instant,
    /// Stream ids whose SYN/SYN_ACK already used this circuit. A no-progress
    /// handshake retransmits those cells several times before the app-level
    /// manifest timeout fires; treating that retransmit as "new work on an old
    /// quiet circuit" rotated the path mid-handshake and made the accepted
    /// stream EOF before its 48-byte request arrived. Explicit handshake/data
    /// timeout recovery updates this index together with the sticky route,
    /// without retiring the shared pool. New stream ids after the same quiet
    /// window can still trigger the make-before-break refill.
    handshake_streams: HashSet<u32>,
    stats: Arc<CircuitRouteStats>,
}

impl CircuitEntry {
    fn serves_receiver(&self, route: &CircuitRoute) -> bool {
        StreamReceiverBinding::from_route(route).matches_entry(self)
    }

    fn note_handshake_stream(&mut self, stream_id: u32) {
        if self.handshake_streams.len() >= 256 && !self.handshake_streams.contains(&stream_id) {
            self.handshake_streams.clear();
        }
        self.handshake_streams.insert(stream_id);
    }

    fn route(&self) -> CircuitRoute {
        CircuitRoute {
            circuit: Arc::clone(&self.circuit),
            _lifetime: self.lifetime.clone(),
            rendezvous_node: Some(self.rendezvous_node),
            first_hop_close_generation: self.first_hop_close_generation,
            peer_cookie: self.peer_cookie,
            envelope: CircuitEnvelope::ProtectedIntro {
                peer_tag: self.peer_tag,
                receiver_x25519_pk: self.receiver_x25519_pk,
            },
            stats: Some(Arc::clone(&self.stats)),
        }
    }
}

fn record_stream_route_closed(route_class: RouteClass, route: &CircuitRoute) {
    if route_class != RouteClass::Bulk {
        return;
    }
    if let Some(stats) = route.stats.as_ref() {
        let _ = stats.record_stream_close();
    }
}

#[derive(Clone)]
struct CircuitRoute {
    circuit: Arc<veil_node_runtime::DataCircuit>,
    _lifetime: Option<Arc<ProducerCircuit>>,
    rendezvous_node: Option<[u8; 32]>,
    first_hop_close_generation: u64,
    /// Cookie every cell on this route is addressed to — see
    /// [`CircuitEntry::peer_cookie`].
    peer_cookie: [u8; COOKIE_LEN],
    envelope: CircuitEnvelope,
    stats: Option<Arc<CircuitRouteStats>>,
}

struct CircuitRouteStats {
    opened_at: Instant,
    active_streams: AtomicU64,
    data_cells: AtomicU64,
    data_bytes: AtomicU64,
    control_cells: AtomicU64,
    send_failures: AtomicU64,
    rto_events: AtomicU64,
    last_data_at: Mutex<Option<Instant>>,
    stream_rtos: Mutex<HashMap<u32, StreamRtoStats>>,
    /// Sliding DATA-throughput window for slow-route shedding (see the
    /// CIRCUIT_ROUTE_SHED_* constants). Updated inline by `record_send`.
    rate_window: Mutex<RateWindow>,
    /// Consecutive finalized windows that were busy-but-slow. Read by the
    /// shed decision after each DATA send and by the selection health bias;
    /// cleared by a busy-and-fast window or by the slow-mark TTL. An idle /
    /// app-limited window leaves it untouched — a shed route goes idle
    /// immediately, and an instant reset would erase the very mark that
    /// keeps new streams off the sick chain.
    slow_windows: AtomicU32,
    /// Slow-mark expiry, as milliseconds since `opened_at` (0 = unmarked).
    /// Refreshed on every busy-but-slow window; see
    /// [`CIRCUIT_ROUTE_SLOW_MARK_TTL`].
    slow_mark_expiry_ms: AtomicU64,
}

struct RateWindow {
    started: Instant,
    bytes: u64,
}

struct StreamRtoStats {
    events: u64,
    last_snd_una: u32,
}

impl CircuitRouteStats {
    fn new(opened_at: Instant) -> Self {
        Self {
            opened_at,
            active_streams: AtomicU64::new(0),
            data_cells: AtomicU64::new(0),
            data_bytes: AtomicU64::new(0),
            control_cells: AtomicU64::new(0),
            send_failures: AtomicU64::new(0),
            rto_events: AtomicU64::new(0),
            last_data_at: Mutex::new(None),
            stream_rtos: Mutex::new(HashMap::new()),
            rate_window: Mutex::new(RateWindow {
                started: opened_at,
                bytes: 0,
            }),
            slow_windows: AtomicU32::new(0),
            slow_mark_expiry_ms: AtomicU64::new(0),
        }
    }

    fn record_stream_open(&self) -> RouteStatsSnapshot {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        self.snapshot()
    }

    fn record_stream_close(&self) -> RouteStatsSnapshot {
        let _ = self
            .active_streams
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                current.checked_sub(1)
            });
        self.snapshot()
    }

    fn active_streams(&self) -> u64 {
        self.active_streams.load(Ordering::Relaxed)
    }

    fn record_send(&self, is_data: bool, data_bytes: usize) -> Option<RouteStatsSnapshot> {
        if is_data {
            let data_cells = self.data_cells.fetch_add(1, Ordering::Relaxed) + 1;
            self.data_bytes
                .fetch_add(data_bytes as u64, Ordering::Relaxed);
            let now = Instant::now();
            if let Ok(mut last_data_at) = self.last_data_at.lock() {
                *last_data_at = Some(now);
            }
            self.note_rate_window(data_bytes as u64, now);
            if data_cells.is_multiple_of(8192) {
                return Some(self.snapshot());
            }
        } else {
            self.control_cells.fetch_add(1, Ordering::Relaxed);
        }
        None
    }

    /// Accumulate DATA payload bytes into the sliding shed window; when the
    /// window elapses, finalize it into the busy-but-slow streak. Only a
    /// busy-and-FAST window (or the mark TTL) clears the streak; an idle or
    /// app-limited window leaves it as is, so the crawling mark survives the
    /// route going quiet right after its stream was shed away.
    fn note_rate_window(&self, data_bytes: u64, now: Instant) {
        let Ok(mut window) = self.rate_window.lock() else {
            return;
        };
        window.bytes = window.bytes.saturating_add(data_bytes);
        let elapsed = now.saturating_duration_since(window.started);
        if elapsed < CIRCUIT_ROUTE_SHED_WINDOW {
            return;
        }
        let busy = window.bytes >= CIRCUIT_ROUTE_SHED_MIN_WINDOW_BYTES;
        // bytes/elapsed < floor  ⇔  bytes*1000 < floor*elapsed_ms (integer-safe)
        let slow = (window.bytes as u128) * 1000
            < (CIRCUIT_ROUTE_SHED_FLOOR_BPS as u128) * elapsed.as_millis();
        window.started = now;
        window.bytes = 0;
        if busy && slow {
            // An expired mark means the old streak is stale evidence —
            // restart the count instead of resuming it.
            if !self.slow_marked(now) && self.slow_windows.load(Ordering::Relaxed) > 0 {
                self.slow_windows.store(1, Ordering::Relaxed);
            } else {
                self.slow_windows.fetch_add(1, Ordering::Relaxed);
            }
            let expiry =
                now.saturating_duration_since(self.opened_at) + CIRCUIT_ROUTE_SLOW_MARK_TTL;
            self.slow_mark_expiry_ms
                .store(expiry.as_millis() as u64, Ordering::Relaxed);
        } else if busy {
            self.slow_windows.store(0, Ordering::Relaxed);
            self.slow_mark_expiry_ms.store(0, Ordering::Relaxed);
        }
    }

    /// Active busy-but-slow streak length; 0 once the mark TTL has lapsed.
    fn slow_windows(&self, now: Instant) -> u32 {
        if self.slow_marked(now) {
            self.slow_windows.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Is this route currently marked as crawling (recent busy-but-slow
    /// window, TTL not yet lapsed)?
    fn slow_marked(&self, now: Instant) -> bool {
        let expiry_ms = self.slow_mark_expiry_ms.load(Ordering::Relaxed);
        expiry_ms > 0
            && (now.saturating_duration_since(self.opened_at).as_millis() as u64) < expiry_ms
    }

    fn record_send_failure(&self) -> RouteStatsSnapshot {
        self.send_failures.fetch_add(1, Ordering::Relaxed);
        self.snapshot()
    }

    fn record_rto(
        &self,
        stream_id: u32,
        snd_una: u32,
        consec_rto: u32,
        app_limited: bool,
    ) -> RouteRtoSnapshot {
        self.rto_events.fetch_add(1, Ordering::Relaxed);
        let (stream_rto_events, stream_snd_una_advanced) =
            if let Ok(mut stream_rtos) = self.stream_rtos.lock() {
                if stream_rtos.len() >= 4096 && !stream_rtos.contains_key(&stream_id) {
                    stream_rtos.clear();
                }
                let entry = stream_rtos.entry(stream_id).or_insert(StreamRtoStats {
                    events: 0,
                    last_snd_una: snd_una,
                });
                let advanced = entry.last_snd_una != snd_una;
                // Preserve the anti-dribble guard for a continuously queued
                // file. Only the engine/driver can establish that no app or
                // local replay tail was waiting at this small-flight RTO.
                entry.events = if app_limited && consec_rto == 1 && advanced {
                    1
                } else {
                    entry.events.saturating_add(1)
                };
                entry.last_snd_una = snd_una;
                (entry.events, advanced)
            } else {
                (1, false)
            };
        RouteRtoSnapshot {
            stats: self.snapshot(),
            stream_rto_events,
            stream_snd_una_advanced,
        }
    }

    fn snapshot(&self) -> RouteStatsSnapshot {
        let now = Instant::now();
        let last_data_ago = self
            .last_data_at
            .lock()
            .ok()
            .and_then(|last_data_at| last_data_at.map(|at| now.saturating_duration_since(at)));
        RouteStatsSnapshot {
            age: now.saturating_duration_since(self.opened_at),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            data_cells: self.data_cells.load(Ordering::Relaxed),
            data_bytes: self.data_bytes.load(Ordering::Relaxed),
            control_cells: self.control_cells.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
            rto_events: self.rto_events.load(Ordering::Relaxed),
            last_data_ago,
        }
    }
}

struct RouteRtoSnapshot {
    stats: RouteStatsSnapshot,
    stream_rto_events: u64,
    stream_snd_una_advanced: bool,
}

struct RouteStatsSnapshot {
    age: Duration,
    active_streams: u64,
    data_cells: u64,
    data_bytes: u64,
    control_cells: u64,
    send_failures: u64,
    rto_events: u64,
    last_data_ago: Option<Duration>,
}

impl std::fmt::Display for RouteStatsSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let last_data_ago_ms = self
            .last_data_ago
            .map(|duration| duration.as_millis().to_string())
            .unwrap_or_else(|| "none".to_string());
        write!(
            f,
            "age={}s active_streams={} data_cells={} data_bytes={} control_cells={} send_failures={} rto_events={} last_data_ago_ms={}",
            self.age.as_secs(),
            self.active_streams,
            self.data_cells,
            self.data_bytes,
            self.control_cells,
            self.send_failures,
            self.rto_events,
            last_data_ago_ms
        )
    }
}

fn should_defer_busy_route_no_progress(
    stats: &RouteStatsSnapshot,
    consec_rto: u32,
    stream_rto_events: u64,
) -> bool {
    let busy_route = stats.data_cells >= CIRCUIT_ROUTE_BUSY_MIN_DATA_CELLS
        || stats.control_cells >= CIRCUIT_ROUTE_BUSY_MIN_DATA_CELLS;
    if consec_rto >= 3
        || stream_rto_events >= CIRCUIT_ROUTE_BUSY_RTO_EVENTS
        || stats.send_failures > 0
        || stats.active_streams <= 1
        || !busy_route
    {
        return false;
    }
    matches!(
        stats.last_data_ago,
        Some(last_data_ago) if last_data_ago <= CIRCUIT_ROUTE_BUSY_RECENT_DATA_GRACE
    )
}

#[derive(Clone, Copy)]
enum CircuitEnvelope {
    LegacyClearSender {
        sender_node: [u8; 32],
    },
    ProtectedIntro {
        peer_tag: [u8; CIRCUIT_PEER_TAG_LEN],
        receiver_x25519_pk: [u8; 32],
    },
}

struct StreamDataPacer {
    interval: Duration,
    next_by_peer: tokio::sync::Mutex<HashMap<[u8; 32], Instant>>,
}

impl StreamDataPacer {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            next_by_peer: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    async fn wait(&self, peer: [u8; 32]) {
        self.wait_n(peer, 1).await
    }

    /// Reserve `n` consecutive pacing slots with ONE schedule update and at
    /// most one park. Batched senders reserve their whole DATA run up front
    /// instead of taking the pacer lock per cell.
    async fn wait_n(&self, peer: [u8; 32], n: u32) {
        if self.interval.is_zero() || n == 0 {
            return;
        }
        // `tokio::time::sleep(100us)` is effectively a ~1ms sleep on common
        // desktop/mobile schedulers. Sleeping for every sub-ms cell silently
        // reintroduces the old one-cell-per-ms throughput ceiling. Instead,
        // reserve sub-ms slots in the shared schedule and only park once the
        // accumulated delay reaches the scheduler's millisecond granularity; the
        // stream engine's own `max_pacing_batch` still bounds the microburst.
        //
        // Token-bucket credit: the park can overshoot badly (Android coalesces
        // a 1ms sleep to several ms). Resetting the schedule to `now` after an
        // overshoot forfeited the unused slots, which quantized the whole peer
        // to burst-size cells per REAL sleep duration (~1.4 MiB/s live instead
        // of the configured rate). Let the schedule lag `now` by a bounded
        // credit so an oversleep is repaid by the next burst; the credit cap
        // keeps the burst in the same range the engine's pacing batch allows.
        let min_sleep = Duration::from_millis(1);
        let burst_credit = (self.interval * 64).max(Duration::from_millis(5));
        let delay = {
            let now = Instant::now();
            let mut next_by_peer = self.next_by_peer.lock().await;
            let next = next_by_peer.entry(peer).or_insert(now);
            let earliest = now.checked_sub(burst_credit).unwrap_or(now);
            if *next < earliest {
                *next = earliest;
            }
            let scheduled = *next;
            *next = scheduled + self.interval * n;
            scheduled.saturating_duration_since(now)
        };
        if delay >= min_sleep {
            tokio::time::sleep(delay).await;
        }
    }
}

fn stream_data_pace_interval(is_circuit: bool) -> Duration {
    let default = if is_circuit {
        DEFAULT_CIRCUIT_DATA_PACE_US
    } else {
        DEFAULT_DATA_PACE_US
    };
    let raw = if is_circuit {
        std::env::var(CIRCUIT_DATA_PACE_US_ENV)
            .or_else(|_| std::env::var(STREAM_DATA_PACE_US_ENV))
            .ok()
            .or_else(|| android_string_property(ANDROID_DATA_PACE_US_PROP))
    } else {
        std::env::var(STREAM_DATA_PACE_US_ENV).ok()
    };
    let micros = raw
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(MIN_DATA_PACE_US, MAX_DATA_PACE_US);
    Duration::from_micros(micros)
}

fn env_u32(name: &str, default: u32, min: u32, max: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn env_or_android_u64(env_name: &str, android_prop: &str, default: u64, min: u64, max: u64) -> u64 {
    std::env::var(env_name)
        .ok()
        .or_else(|| android_string_property(android_prop))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn env_or_android_u32(env_name: &str, android_prop: &str, default: u32, min: u32, max: u32) -> u32 {
    std::env::var(env_name)
        .ok()
        .or_else(|| android_string_property(android_prop))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn env_or_android_usize(
    env_name: &str,
    android_prop: &str,
    default: usize,
    min: usize,
    max: usize,
) -> usize {
    std::env::var(env_name)
        .ok()
        .or_else(|| android_string_property(android_prop))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

impl CellSender for CircuitCells {
    async fn send_many(
        &self,
        dst: Addr,
        cells: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> io::Result<()> {
        while !cells.is_empty() {
            // Gather the front run of plain DATA cells for one stream id. Every
            // other frame kind (handshake/ACK/FIN/RST) takes the scalar path,
            // which owns route-class selection and protected-intro sealing.
            let mut run_stream_id = None;
            let mut run_len = 0usize;
            for cell in cells.iter() {
                match Frame::decode(cell) {
                    Some(Frame::Data { stream_id, .. })
                        if run_stream_id.is_none_or(|sid| sid == stream_id) =>
                    {
                        run_stream_id = Some(stream_id);
                        run_len += 1;
                    }
                    _ => break,
                }
            }
            match run_stream_id {
                Some(stream_id) => {
                    self.send_data_run(dst, stream_id, run_len, cells).await?;
                }
                _ => {
                    let front = cells.front().expect("checked non-empty").clone();
                    self.send(dst, front).await?;
                    cells.pop_front();
                }
            }
        }
        Ok(())
    }

    async fn send(&self, dst: Addr, cell: Vec<u8>) -> io::Result<()> {
        let decoded = Frame::decode(&cell);
        if let Some(Frame::Data { stream_id, .. }) = decoded {
            // Small requests need the same alternate-path admission as a
            // larger run. A full pinned queue must not strand a single DATA
            // while another already-open, receiver-bound path is available.
            return self
                .send_data_run(
                    dst,
                    stream_id,
                    1,
                    &mut std::collections::VecDeque::from([cell]),
                )
                .await;
        }
        let stream_id = decoded.as_ref().map(|frame| frame.stream_id());
        // Keep SYN/SYN_ACK on the bulk route: in the file-download pattern the
        // responder sends the payload after SYN_ACK, so treating SYN_ACK as
        // control-only can accidentally shrink the sender's DATA pool to 1 route.
        let route_class = match decoded {
            Some(Frame::Ack { .. }) => RouteClass::Ack,
            _ => RouteClass::Bulk,
        };
        // Redundant return-path copies for pure ACKs (see `send_ack_copies`).
        // Attempted on EVERY exit below — including no-route and stale-route,
        // where the classic path silently drops the ACK with nothing to resend
        // it: the copies are then the only thing keeping the ACK clock alive.
        let ack_copies = if route_class == RouteClass::Ack {
            self.ack_redundancy.saturating_sub(1)
        } else {
            0
        };
        let handshake_stream_id = match decoded {
            Some(Frame::Syn { stream_id, .. } | Frame::SynAck { stream_id, .. }) => Some(stream_id),
            _ => None,
        };
        let is_handshake = handshake_stream_id.is_some();
        let Some(route) = self
            .circuit_for(dst.node, stream_id, route_class, is_handshake)
            .await?
        else {
            // No local handoff happened. Keep the exact encoded cell in the
            // driver's bounded queue while the circuit opens, rather than
            // inventing a network loss and waiting for the six-second SYN RTO.
            if ack_copies > 0
                && self
                    .send_ack_copies(dst.node, None, &cell, ack_copies)
                    .await
                    > 0
            {
                // An alternate actually accepted this cumulative ACK. It need
                // not stay pending and emit duplicate ACKs on every local retry.
                return Ok(());
            }
            return Err(veil_onion_stream::send_backpressure(Duration::from_millis(
                25,
            )));
        };
        if self.route_session_stale(&route) {
            self.mark_route_stale(dst.node, &route).await;
            if ack_copies > 0
                && self
                    .send_ack_copies(dst.node, Some(&route), &cell, ack_copies)
                    .await
                    > 0
            {
                return Ok(());
            }
            // The stale first hop never accepted this cell. Keep it pending
            // while route selection moves to a fresh path.
            return Err(veil_onion_stream::send_backpressure(Duration::from_millis(
                25,
            )));
        }
        let env = self.stream_envelope(&route, &cell, is_handshake)?;
        let accepted_ack_copies = if ack_copies > 0 {
            self.send_ack_copies(dst.node, Some(&route), &cell, ack_copies)
                .await
        } else {
            0
        };
        if let Err(e) = self.send_stream_envelope(&route.circuit, &env, false) {
            let error = self.stream_enqueue_error(dst.node, &route, e).await;
            if accepted_ack_copies > 0 {
                return Ok(());
            }
            return Err(error);
        }
        if let Some(stats) = route.stats.as_ref()
            && let Some(snapshot) = stats.record_send(false, 0)
            && let Some(relay) = route.rendezvous_node
        {
            diag_node(
                &self.me,
                &format!(
                    "outbound route stats for {} via R={} path={} {snapshot}",
                    short_node(&dst.node),
                    short_node(&relay),
                    short_path(route.circuit.relay_path()),
                ),
            );
        }
        mark_circuit_activity(&self.activity);
        if !is_handshake {
            self.mark_outbound_non_handshake(dst.node, &route).await;
        }
        Ok(())
    }

    async fn on_stream_handshake_rto(&self, dst: Addr, stream_id: u32, retries: u32) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        let route = self
            .stream_routes
            .lock()
            .await
            .get(&(dst.node, stream_id, RouteClass::Bulk))
            .cloned();
        let Some(route) = route else {
            return;
        };
        let remapped = self
            .remap_stream_route(dst.node, stream_id, &route, true)
            .await;
        diag_node(
            &self.me,
            &format!(
                "outbound handshake timeout stream={stream_id} retries={retries} remapped={remapped}; keeping shared circuit pool",
            ),
        );
        self.ensure_outbound_opening_for(dst.node, RouteClass::Bulk, "handshake_rto")
            .await;
    }

    async fn on_stream_data_rto(&self, dst: Addr, stream_id: u32, consec_rto: u32, snd_una: u32) {
        self.on_stream_data_rto_with_demand(dst, stream_id, consec_rto, snd_una, false)
            .await;
    }

    async fn on_stream_data_rto_with_demand(
        &self,
        dst: Addr,
        stream_id: u32,
        consec_rto: u32,
        snd_una: u32,
        app_limited: bool,
    ) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        let route = self
            .stream_routes
            .lock()
            .await
            .get(&(dst.node, stream_id, RouteClass::Bulk))
            .cloned();
        let Some(route) = route else {
            return;
        };
        // A delayed timer is evidence about its captured handle, never about
        // a replacement session. Retire it before charging RTO/defer counters.
        if self.route_session_stale(&route) {
            self.mark_route_stale(dst.node, &route).await;
            return;
        }
        let route_rto = route
            .stats
            .as_ref()
            .map(|stats| stats.record_rto(stream_id, snd_una, consec_rto, app_limited));
        let stream_rto_events = route_rto
            .as_ref()
            .map(|rto| rto.stream_rto_events)
            .unwrap_or(consec_rto as u64);
        if consec_rto < 2 && stream_rto_events < CIRCUIT_ROUTE_NO_PROGRESS_RTO_EVENTS {
            return;
        }
        if let Some(rto) = route_rto.as_ref()
            && should_defer_busy_route_no_progress(&rto.stats, consec_rto, stream_rto_events)
        {
            if stream_rto_events == CIRCUIT_ROUTE_NO_PROGRESS_RTO_EVENTS
                || stream_rto_events.is_multiple_of(4)
            {
                diag_node(
                    &dst.node,
                    &format!(
                        "outbound route no-progress deferred stream={} via R={} consec_rto={} stream_rto_events={} snd_una={} snd_una_advanced={} {}",
                        stream_id,
                        route
                            .rendezvous_node
                            .map(|relay| short_node(&relay))
                            .unwrap_or_else(|| "-".to_string()),
                        consec_rto,
                        stream_rto_events,
                        snd_una,
                        rto.stream_snd_una_advanced,
                        rto.stats,
                    ),
                );
            }
            return;
        }
        self.mark_route_no_progress(
            dst.node,
            stream_id,
            &route,
            consec_rto,
            stream_rto_events,
            snd_una,
        )
        .await;
    }

    async fn on_stream_linger(&self, dst: Addr, stream_id: u32) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        // Only the ACK responder remains. Release Bulk capacity exactly once,
        // but retain the ACK pin and immutable receiver binding until close.
        let removed =
            self.stream_routes
                .lock()
                .await
                .remove(&(dst.node, stream_id, RouteClass::Bulk));
        if let Some(route) = removed {
            record_stream_route_closed(RouteClass::Bulk, &route);
        }
        if let Some(entries) = self.outbound_circuits.lock().await.get_mut(&dst.node) {
            for entry in entries {
                entry.handshake_streams.remove(&stream_id);
            }
        }
    }

    async fn on_stream_closed(&self, dst: Addr, stream_id: u32, _end: End) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        let removed_routes = {
            let mut routes = self.stream_routes.lock().await;
            let mut removed = Vec::new();
            routes.retain(|(node, sid, route_class), route| {
                let keep = *node != dst.node || *sid != stream_id;
                if !keep {
                    removed.push((*route_class, route.clone()));
                }
                keep
            });
            removed
        };
        for (route_class, route) in removed_routes {
            record_stream_route_closed(route_class, &route);
        }
        if let Some(entries) = self.outbound_circuits.lock().await.get_mut(&dst.node) {
            for entry in entries {
                entry.handshake_streams.remove(&stream_id);
            }
        }
        self.stream_receivers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(dst.node, stream_id));
    }
}

impl CircuitCells {
    fn retire_outbound_circuits(&self, circuits: Vec<Arc<veil_node_runtime::DataCircuit>>) {
        // Isolated producer guards retire their own circuits. The file hub's
        // delayed receive-sink cleanup would needlessly retain services for
        // ten minutes after a media channel closed.
        if self.producer_owner.is_none() {
            retire_circuits_later(&self.services, circuits);
        }
    }

    /// Independent local circuit ownership for an out-of-band producer.
    /// Published receive registration, feeds and authentication stay hub-wide;
    /// the role of the producer is never added to a circuit frame.
    fn isolated_producer(&self, plane: LocalMediaPlane) -> Self {
        Self {
            producer_owner: Some(Arc::new(ProducerCircuitOwner::default())),
            path_group: match plane {
                LocalMediaPlane::Primary | LocalMediaPlane::Secondary => self.path_group.isolated(),
                LocalMediaPlane::Screen | LocalMediaPlane::Control => {
                    self.path_group.isolated_auxiliary()
                }
            },
            private_outbound_registration: true,
            local_datagram_lane: match plane {
                LocalMediaPlane::Primary => veil_proto::priority::REALTIME,
                LocalMediaPlane::Secondary => veil_proto::priority::BULK,
                LocalMediaPlane::Screen => veil_proto::priority::BACKGROUND,
                LocalMediaPlane::Control => veil_session::LOCAL_SIGNALING_LANE,
            },
            outbound_circuits: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            stream_routes: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            stream_receivers: Arc::new(Mutex::new(HashMap::new())),
            next_outbound_route: Arc::new(Mutex::new(HashMap::new())),
            selection_misses: Arc::new(AtomicU64::new(0)),
            outbound_opening: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            outbound_retry_after: Arc::new(Mutex::new(HashMap::new())),
            outbound_expand_after: Arc::new(Mutex::new(HashMap::new())),
            bulk_shed_marks: Arc::new(Mutex::new(HashMap::new())),
            // Media does not use stream pacing or ACK striping. Keep its route
            // health and repair local, too: a video route's failure must not
            // cool an independently working audio/file circuit to the same R.
            route_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            first_hop_cooldowns: Arc::new(Mutex::new(HashMap::new())),
            // One independent live route per producer; do not delay the first
            // packet while constructing a multi-route file-transfer pool.
            outbound_pool_target: 1,
            ack_outbound_pool_target: 1,
            ..self.clone()
        }
    }

    /// Build the on-wire circuit envelope for `cell` over `route`:
    /// `[cookie][sender-or-peer-tag][optional sealed intro][cell]`.
    fn stream_envelope(
        &self,
        route: &CircuitRoute,
        cell: &[u8],
        is_handshake: bool,
    ) -> io::Result<Vec<u8>> {
        let cookie = route.peer_cookie;
        let protected_intro_len =
            matches!(route.envelope, CircuitEnvelope::ProtectedIntro { .. }) && is_handshake;
        let mut env = Vec::with_capacity(
            COOKIE_LEN
                + CIRCUIT_PEER_TAG_LEN
                + cell.len()
                + if protected_intro_len {
                    1 + CIRCUIT_INTRO_LEN
                } else {
                    0
                },
        );
        env.extend_from_slice(&cookie);
        match route.envelope {
            CircuitEnvelope::LegacyClearSender { sender_node } => {
                env.extend_from_slice(&sender_node);
            }
            CircuitEnvelope::ProtectedIntro {
                peer_tag,
                receiver_x25519_pk,
            } => {
                env.extend_from_slice(&peer_tag);
                if is_handshake {
                    let intro = seal_stream_peer_intro(&self.me, &peer_tag, &receiver_x25519_pk)?;
                    env.push(CIRCUIT_INTRO_MARKER);
                    env.extend_from_slice(&intro);
                }
            }
        }
        env.extend_from_slice(cell);
        if env.len() > circuit_env_max() {
            return Err(io::Error::other(format!(
                "circuit stream envelope too large: {} > {}",
                env.len(),
                circuit_env_max()
            )));
        }
        Ok(env)
    }

    /// Send one lossy MEDIA datagram over the SAME outbound circuit pool as the
    /// reliable stream, bypassing the `Frame`/ARQ/pacing machinery entirely.
    ///
    /// Takes a [`SealedMediaCell`] rather than bytes, and that is the whole
    /// point: the relay that splices this circuit to the peer's must read the
    /// cell to route it, so nothing goes down here that the peer's call key did
    /// not seal. The only prefix added is [`crate::media::MEDIA_MAGIC`] (a byte
    /// distinct from `PROTO_VER`, so the peer's [`spawn_circuit_feed`] peels it
    /// off before the stream demux); batching now lives inside the seal.
    ///
    /// There is no retransmit, no ACK copies, and no pacing: on no-route /
    /// stale-route / `QueueFull` the datagram is silently dropped — the media
    /// codec's PLC/FEC absorbs the gap, and a late packet is worthless. Reuses
    /// the outbound pool + make-before-break refill that `circuit_for` already
    /// drives.
    ///
    /// Returns `true` if the cell entered the first-hop TX queue or expired
    /// locally (which must not trigger route repair), `false` on send failure.
    async fn send_datagram(&self, dst_node: [u8; 32], sealed: &SealedMediaCell) -> bool {
        self.send_datagram_to_receiver(dst_node, sealed, None).await
    }

    async fn send_datagram_to_receiver(
        &self,
        dst_node: [u8; 32],
        sealed: &SealedMediaCell,
        receiver: Option<&media_routes::ReceiveAddress>,
    ) -> bool {
        self.send_framed_datagram(
            dst_node,
            crate::media::MEDIA_MAGIC,
            sealed.as_bytes(),
            sealed.local_deadline(),
            receiver,
        )
        .await
    }

    async fn send_framed_datagram(
        &self,
        dst_node: [u8; 32],
        magic: u8,
        payload: &[u8],
        deadline: Option<tokio::time::Instant>,
        receiver: Option<&media_routes::ReceiveAddress>,
    ) -> bool {
        let expired = || deadline.is_some_and(|at| tokio::time::Instant::now() >= at);
        if expired() {
            return true;
        }
        // Media only exists on the published-rendezvous circuit backend; the
        // validation/datagram fallbacks have no lossy path.
        if self.mode != CircuitMode::PublishedRendezvous {
            return false;
        }
        let mut cell = Vec::with_capacity(1 + payload.len());
        cell.push(magic);
        cell.extend_from_slice(payload);
        // `stream_id = None`, `Bulk`, `is_handshake = false`: reuse the peer's
        // existing bulk pool without pinning a stream route. A `None` result
        // means no route is up yet — `circuit_for` has already kicked a
        // background open, so just drop this datagram (no ARQ) and let the next
        // one ride the warm pool.
        let mut route = match self
            .circuit_for(dst_node, None, RouteClass::Bulk, false)
            .await
        {
            Ok(Some(route)) => route,
            _ => return false,
        };
        if let Some(receiver) = receiver
            && route.rendezvous_node != Some(receiver.relay)
        {
            // A retained pool may contain several rendezvous during repair.
            // Select an existing matching path rather than dropping every
            // round-robin turn which happened to choose another relay.
            let Ok(mut pool) = self.outbound_circuits.try_lock() else {
                return false;
            };
            let Some(entries) = pool.get_mut(&dst_node) else {
                return false;
            };
            let Some(matching) = self.select_outbound_route_for_relay(
                dst_node,
                entries,
                None,
                RouteClass::Bulk,
                Instant::now(),
                Some(receiver.relay),
            ) else {
                return false;
            };
            route = matching;
        }
        if expired() {
            return true;
        }
        if self.route_session_stale(&route) {
            self.mark_route_stale(dst_node, &route).await;
            return false;
        }
        if let Some(receiver) = receiver {
            // The public family ad can point at a sibling which did not
            // answer. Reuse only the transport to this exact rendezvous;
            // cookie and introduction key come from the current call AEAD.
            // Never mutate the public pool entry or retarget a different R.
            if route.rendezvous_node != Some(receiver.relay) {
                return false;
            }
            route.peer_cookie = receiver.cookie;
            route.envelope = CircuitEnvelope::ProtectedIntro {
                peer_tag: outbound_peer_tag(&self.outbound_peer_tags, dst_node),
                receiver_x25519_pk: receiver.intro_key,
            };
        }
        // Attach the sender intro (is_handshake=true for the ENVELOPE only —
        // circuit_for above still selects a Bulk route). On a ProtectedIntro
        // circuit the peer_tag is opaque, so without the intro the receiver
        // can't map peer_tag→our node and would mis-attribute the datagram.
        // Unlike the reliable stream, a call establishes NO prior handshake on
        // this circuit (signaling uses a separate route), so media must carry the
        // intro itself. Each cell pads to a full circuit cell regardless, so the
        // intro bytes are effectively free; the only cost is a per-cell seal
        // (negligible at media rates — optimizable to first-cell-per-route once
        // an ack path exists).
        let env = match self.stream_envelope(&route, &cell, true) {
            Ok(env) => env,
            // Oversized (payload > one cell) — drop; callers batch to fit.
            Err(_) => return false,
        };
        let result = match deadline {
            Some(deadline) => self.services.send_circuit_datagram_on_local_lane_before(
                &route.circuit,
                &env,
                self.local_datagram_lane,
                deadline.into_std(),
            ),
            None => self.services.send_circuit_datagram_on_local_lane_detailed(
                &route.circuit,
                &env,
                self.local_datagram_lane,
            ),
        };
        match result {
            Ok(()) => {
                mark_circuit_activity(&self.activity);
                self.mark_outbound_non_handshake(dst_node, &route).await;
                true
            }
            // First-hop TX queue full → drop-late. Media never retransmits, and
            // surfacing backpressure would only stall the codec's real-time clock.
            Err(veil_node_runtime::DataCircuitSendError::QueueFull) => false,
            Err(e) => {
                // Keep pool health honest so a dead route is reaped, exactly as
                // the stream send path does on enqueue failure.
                self.mark_route_send_failed(dst_node, &route, e).await;
                false
            }
        }
    }

    /// Best-effort redundant copies of a pure-ACK cell over up to `max_extra`
    /// pool routes whose rendezvous relay DIFFERS from the primary's (and from
    /// each other's). A pure ACK is never retransmitted by ARQ — losing it on a
    /// single sticky return chain freezes the sender's window with no feedback
    /// signal anywhere. Copies are cumulative/idempotent, ~100 B each, and ride
    /// relays the stream already uses. Never blocks the driver (`try_lock`,
    /// like [`Self::stripe_alternates`]) and never surfaces errors: the primary
    /// send path owns route-health bookkeeping. Returns the number of local
    /// handoffs, not peer receipts, so a successful ACK copy can release the
    /// driver's pending cell even while its primary route is unavailable.
    async fn send_ack_copies(
        &self,
        dst_node: [u8; 32],
        primary_route: Option<&CircuitRoute>,
        cell: &[u8],
        max_extra: usize,
    ) -> usize {
        if max_extra == 0 {
            return 0;
        }
        let binding = match primary_route {
            Some(route) => StreamReceiverBinding::from_route(route),
            None => {
                let Some(Frame::Ack { stream_id, .. }) = Frame::decode(cell) else {
                    return 0;
                };
                let binding = match self.stream_receiver(dst_node, Some(stream_id)) {
                    Some(binding) => Some(binding),
                    None => self
                        .stream_routes
                        .lock()
                        .await
                        .get(&(dst_node, stream_id, RouteClass::Bulk))
                        .map(StreamReceiverBinding::from_route),
                };
                let Some(binding) = binding else {
                    return 0;
                };
                binding
            }
        };
        let primary_relay = primary_route.and_then(|route| route.rendezvous_node);
        let cooldown_now = Instant::now();
        let cooled_relays = {
            let cooldowns = self
                .route_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.clone()
        };
        let cooled_first_hops = {
            let cooldowns = self
                .first_hop_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.clone()
        };
        let copies = {
            let Ok(circuits) = self.outbound_circuits.try_lock() else {
                return 0;
            };
            let Some(entries) = circuits.get(&dst_node) else {
                return 0;
            };
            let mut copies = Vec::new();
            for entry in entries {
                if Some(entry.rendezvous_node) == primary_relay || !binding.matches_entry(entry) {
                    continue;
                }
                let first_hop = entry.circuit.first_hop();
                if cooled_relays
                    .get(&entry.rendezvous_node)
                    .is_some_and(|until| *until > cooldown_now)
                    || cooled_first_hops
                        .get(&first_hop)
                        .is_some_and(|until| *until > cooldown_now)
                {
                    continue;
                }
                if !self.services.has_live_session(&first_hop) {
                    continue;
                }
                let route = entry.route();
                if self.route_session_stale(&route) {
                    continue;
                }
                copies.push(route);
            }
            copies
        };
        let mut accepted = 0;
        let mut used_relays: Vec<[u8; 32]> = primary_relay.into_iter().collect();
        for alt in copies {
            // A failed local enqueue is not a copy. Keep trying the bounded
            // pool until the configured number of real handoffs is reached.
            if accepted >= max_extra {
                break;
            }
            if alt
                .rendezvous_node
                .is_some_and(|relay| used_relays.contains(&relay))
            {
                continue;
            }
            let Ok(env) = self.stream_envelope(&alt, cell, false) else {
                continue;
            };
            if self
                .services
                .send_circuit_cell_detailed(&alt.circuit, &env)
                .is_ok()
            {
                accepted += 1;
                if let Some(relay) = alt.rendezvous_node {
                    used_relays.push(relay);
                }
                if let Some(stats) = alt.stats.as_ref() {
                    let _ = stats.record_send(false, 0);
                }
                let sent = self.ack_dup_sent.fetch_add(1, Ordering::Relaxed);
                if sent.is_multiple_of(512) {
                    diag_node(
                        &self.me,
                        &format!(
                            "redundant ACK copy #{} for {} via R={}",
                            sent + 1,
                            short_node(&dst_node),
                            alt.rendezvous_node
                                .map(|relay| short_node(&relay))
                                .unwrap_or_else(|| "-".to_string()),
                        ),
                    );
                }
            }
        }
        accepted
    }

    /// Send a contiguous run of DATA cells for one stream over one resolved
    /// route: one route lookup, one staleness check, one pacer reservation and
    /// one activity/bookkeeping pass for the whole run. The per-cell scalar
    /// path takes 3-4 async lock acquisitions per 318-byte cell, which at
    /// 7-9k cells/s dominated the live phone sender in kernel/wake time.
    async fn send_data_run(
        &self,
        dst: Addr,
        stream_id: u32,
        run_len: usize,
        cells: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> io::Result<()> {
        let Some(route) = self
            .circuit_for(dst.node, Some(stream_id), RouteClass::Bulk, false)
            .await?
        else {
            // The scalar path retains unsent cells too. In particular do not
            // drain this DATA run merely because its replacement route is cold.
            return Err(veil_onion_stream::send_backpressure(Duration::from_millis(
                25,
            )));
        };
        if self.route_session_stale(&route) {
            self.mark_route_stale(dst.node, &route).await;
            return Err(veil_onion_stream::send_backpressure(Duration::from_millis(
                25,
            )));
        }
        self.data_pacer.wait_n(dst.node, run_len as u32).await;
        // Route striping: distribute the stream across distinct first hops,
        // so split a large run into contiguous chunks across additional
        // healthy pool routes with DISTINCT first hops. One engine keeps one
        // delivery model/reassembly; only the wire fans out. The pinned
        // primary stays the health/RTO anchor and always carries a chunk.
        let alternates = if self.stripe_routes > 1 && run_len >= STRIPE_MIN_RUN_CELLS {
            self.stripe_alternates(dst.node, &route, self.stripe_routes - 1)
                .await
        } else {
            Vec::new()
        };
        if self.stripe_routes > 1 {
            // Debug visibility: EVERY striped run, sampled non-striped runs.
            let tick = self.stripe_rr.fetch_add(1, Ordering::Relaxed);
            if !alternates.is_empty() || tick.is_multiple_of(64) {
                diag_node(
                    &self.me,
                    &format!(
                        "stripe run for {} stream={} run_len={} alternates={} primary_hop={}",
                        short_node(&dst.node),
                        stream_id,
                        run_len,
                        alternates.len(),
                        short_node(&route.circuit.first_hop()),
                    ),
                );
            }
        }
        if alternates.is_empty() {
            let (sent, err) = self.send_chunk_on_route(dst.node, &route, run_len, cells)?;
            if sent > 0 {
                mark_circuit_activity(&self.activity);
                self.mark_outbound_non_handshake(dst.node, &route).await;
            }
            if let Some(err) = err {
                if err == veil_node_runtime::DataCircuitSendError::QueueFull {
                    // A locally rejected tail has no network handoff yet. It
                    // can use another already-open path to the exact receiver,
                    // even below the normal striping quantum. Try the bounded
                    // pool rather than preselecting one possibly full outbox.
                    let mut remaining = run_len - sent;
                    for alternate in self
                        .stripe_alternates(dst.node, &route, MAX_CIRCUIT_OUTBOUND_POOL)
                        .await
                    {
                        let (accepted, rejected) =
                            self.send_chunk_on_route(dst.node, &alternate, remaining, cells)?;
                        if accepted > 0 {
                            mark_circuit_activity(&self.activity);
                            self.mark_outbound_non_handshake(dst.node, &alternate).await;
                            remaining -= accepted;
                        }
                        if remaining == 0 {
                            return Ok(());
                        }
                        match rejected {
                            Some(veil_node_runtime::DataCircuitSendError::QueueFull) => (),
                            Some(error @ veil_node_runtime::DataCircuitSendError::NoRelays) => {
                                let _ =
                                    self.stream_enqueue_error(dst.node, &alternate, error).await;
                            }
                            Some(error) => {
                                return Err(self
                                    .stream_enqueue_error(dst.node, &alternate, error)
                                    .await);
                            }
                            None => (),
                        }
                    }
                }
                return Err(self.stream_enqueue_error(dst.node, &route, err).await);
            }
            self.maybe_shed_slow_bulk_route(dst.node, stream_id, &route)
                .await;
            return Ok(());
        }
        self.send_striped_run(dst, stream_id, &route, &alternates, run_len, cells)
            .await
    }

    async fn send_striped_run(
        &self,
        dst: Addr,
        stream_id: u32,
        route: &CircuitRoute,
        alternates: &[CircuitRoute],
        run_len: usize,
        cells: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> io::Result<()> {
        let mut routes: Vec<&CircuitRoute> = Vec::with_capacity(1 + alternates.len());
        routes.push(route);
        routes.extend(alternates.iter());
        let n = routes.len();
        // INTERLEAVE cells across routes (round-robin), do NOT hand each route a
        // contiguous seq-block. Contiguous blocks head-of-line-block the stream:
        // seq [0..k) on a fast route and [k..2k) on a slow one means snd_una
        // cannot advance past the fast route's data until the slow route
        // catches up, and if that lag exceeds the RTO the receiver has nothing
        // above the hole to SACK -> a no-SACK RTO collapses the window even
        // with ZERO packet loss (measured: sack=0, wb=0, yet ssthresh pinned at
        // ~155 KB for the whole transfer, 3x slowdown). Interleaving spreads
        // every route's cells through the seq space, so one route lagging just
        // leaves SACKable gaps that higher-seq cells from the other routes
        // expose -> fast-retransmit, not a no-SACK RTO. The receiver's oo
        // reassembly already tolerates the reordering.
        let base = (self.stripe_rr.load(Ordering::Relaxed) as usize) % n;
        // Drain the run once; dispatch cell i to route (base+i) % n.
        let run: Vec<Vec<u8>> = cells.drain(..run_len).collect();
        let mut per_route_ok = vec![true; n];
        let mut failed_routes = Vec::new();
        let mut per_route_sent = vec![false; n];
        let mut retained = std::collections::VecDeque::new();
        let mut terminal_error = None;
        for (i, cell) in run.iter().enumerate() {
            let ri = (base + i) % n;
            if !per_route_ok[ri] {
                // No handoff on this route: retain the exact cell for a later
                // local retry, while healthy stripes can still make progress.
                retained.push_back(cell.clone());
                continue;
            }
            match self.send_one_cell_on_route(&routes[ri].peer_cookie, routes[ri], cell) {
                Ok(()) => per_route_sent[ri] = true,
                Err(
                    error @ (veil_node_runtime::DataCircuitSendError::NoRelays
                    | veil_node_runtime::DataCircuitSendError::QueueFull),
                ) => {
                    per_route_ok[ri] = false;
                    failed_routes.push((ri, error));
                    retained.push_back(cell.clone());
                }
                Err(error) => {
                    retained.extend(run[i..].iter().cloned());
                    terminal_error = Some((ri, error));
                    break;
                }
            }
        }
        // Earlier rejected stripes must precede the unsent tail and unrelated
        // suffix. Only accepted cells disappear from the caller's handoff set.
        retained.append(cells);
        *cells = retained;
        let mut result = Ok(());
        for (ri, error) in failed_routes.into_iter().chain(terminal_error) {
            result = Err(self.stream_enqueue_error(dst.node, routes[ri], error).await);
        }
        if per_route_sent.iter().any(|sent| *sent) {
            mark_circuit_activity(&self.activity);
            for (ri, sent) in per_route_sent.iter().enumerate() {
                if *sent {
                    self.mark_outbound_non_handshake(dst.node, routes[ri]).await;
                }
            }
        }
        if per_route_sent[0] {
            self.maybe_shed_slow_bulk_route(dst.node, stream_id, route)
                .await;
        }
        result
    }

    /// Only DATA enters the recoverable stream's independent local transport.
    /// SYN/ACK/FIN/RST, probes and introductions keep reliable delivery. Relays
    /// receive the ordinary header; ARQ, not a relay priority, repairs loss.
    fn send_stream_envelope(
        &self,
        circuit: &veil_node_runtime::DataCircuit,
        envelope: &[u8],
        recoverable_data: bool,
    ) -> Result<(), veil_node_runtime::DataCircuitSendError> {
        let result = if recoverable_data {
            self.services.send_circuit_datagram_on_local_lane_detailed(
                circuit,
                envelope,
                veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE,
            )
        } else {
            self.services.send_circuit_cell_detailed(circuit, envelope)
        };
        if envelope.len() >= COOKIE_LEN + CIRCUIT_PEER_TAG_LEN
            && let Some(observation) = veil_anonymity::circuit_trace::local(&envelope[COOKIE_LEN..])
        {
            // Endpoint-only interpretation. Relays only see the keyed token
            // of opaque bytes, never this stream/range classification.
            let frame = Frame::decode(&envelope[COOKIE_LEN + CIRCUIT_PEER_TAG_LEN..]);
            let range = match frame {
                Some(Frame::Data {
                    stream_id,
                    seq,
                    payload,
                    ..
                }) => format!("sid={stream_id} data_seq={seq} data_len={}", payload.len()),
                _ => "control=true".to_owned(),
            };
            diag(&format!(
                "onion-stream-cell: event={} token={} prefix={} origin_cid={} {range} result={result:?}",
                observation.event,
                observation.token,
                observation.prefix,
                circuit.origin_circuit_id(),
            ));
        }
        result
    }

    /// Preserve the actual local enqueue result, including a missing session,
    /// a full queue, and an unrecoverable oversized envelope.
    fn send_one_cell_on_route(
        &self,
        cookie: &[u8; COOKIE_LEN],
        route: &CircuitRoute,
        cell: &[u8],
    ) -> Result<(), veil_node_runtime::DataCircuitSendError> {
        let data_payload_len = match Frame::decode(cell) {
            Some(Frame::Data { payload, .. }) => payload.len(),
            _ => 0,
        };
        let mut env = Vec::with_capacity(COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + cell.len());
        env.extend_from_slice(cookie);
        match route.envelope {
            CircuitEnvelope::LegacyClearSender { sender_node } => {
                env.extend_from_slice(&sender_node);
            }
            CircuitEnvelope::ProtectedIntro { peer_tag, .. } => {
                env.extend_from_slice(&peer_tag);
            }
        }
        env.extend_from_slice(cell);
        if env.len() > circuit_env_max() {
            return Err(veil_node_runtime::DataCircuitSendError::PayloadTooLarge);
        }
        match self.send_stream_envelope(&route.circuit, &env, true) {
            Ok(()) => {
                if let Some(stats) = route.stats.as_ref() {
                    stats.record_send(true, data_payload_len);
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Send `count` cells from the front of `cells` on `route`. Returns how
    /// many were accepted plus the enqueue error, if one stopped the chunk
    /// early. Every unaccepted cell stays queued; callers classify the local
    /// error and still account for the accepted prefix.
    fn send_chunk_on_route(
        &self,
        dst_node: [u8; 32],
        route: &CircuitRoute,
        count: usize,
        cells: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> io::Result<(usize, Option<veil_node_runtime::DataCircuitSendError>)> {
        let cookie = route.peer_cookie;
        let mut sent = 0usize;
        while sent < count {
            let cell = cells.front().expect("chunk bounded by deque len");
            let data_payload_len = match Frame::decode(cell) {
                Some(Frame::Data { payload, .. }) => payload.len(),
                _ => 0,
            };
            let mut env = Vec::with_capacity(COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + cell.len());
            env.extend_from_slice(&cookie);
            match route.envelope {
                CircuitEnvelope::LegacyClearSender { sender_node } => {
                    env.extend_from_slice(&sender_node);
                }
                CircuitEnvelope::ProtectedIntro { peer_tag, .. } => {
                    env.extend_from_slice(&peer_tag);
                }
            }
            env.extend_from_slice(cell);
            if env.len() > circuit_env_max() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "circuit stream envelope too large: {} > {}",
                        env.len(),
                        circuit_env_max()
                    ),
                ));
            }
            if let Err(e) = self.send_stream_envelope(&route.circuit, &env, true) {
                return Ok((sent, Some(e)));
            }
            if let Some(stats) = route.stats.as_ref()
                && let Some(snapshot) = stats.record_send(true, data_payload_len)
                && let Some(relay) = route.rendezvous_node
            {
                diag_node(
                    &self.me,
                    &format!(
                        "outbound route stats for {} via R={} path={} {snapshot}",
                        short_node(&dst_node),
                        short_node(&relay),
                        short_path(route.circuit.relay_path()),
                    ),
                );
            }
            cells.pop_front();
            sent += 1;
        }
        Ok((sent, None))
    }

    /// Local rejection is not network loss. A full queue can retry normally;
    /// a missing session needs route recovery; oversized cells must fail rather
    /// than spin or quarantine an otherwise healthy route.
    async fn stream_enqueue_error(
        &self,
        dst_node: [u8; 32],
        route: &CircuitRoute,
        err: veil_node_runtime::DataCircuitSendError,
    ) -> io::Error {
        use veil_node_runtime::DataCircuitSendError;
        match err {
            DataCircuitSendError::QueueFull => {
                let retry = veil_util::rlock!(self.services.session_tx_registry)
                    .local_reliable_source_retry_delay();
                veil_onion_stream::send_backpressure(retry)
            }
            DataCircuitSendError::NoRelays => {
                self.mark_route_send_failed(dst_node, route, err).await;
                veil_onion_stream::send_backpressure(Duration::from_millis(25))
            }
            DataCircuitSendError::PayloadTooLarge => io::Error::new(
                io::ErrorKind::InvalidInput,
                "circuit stream envelope too large",
            ),
        }
    }

    /// Healthy pool routes to stripe extra chunks over: distinct circuit AND
    /// distinct first hop from the primary and from each other (same first
    /// hop = same session TCP = no extra per-flow ceiling), not cooled, with
    /// a live, non-stale first-hop session.
    async fn stripe_alternates(
        &self,
        dst_node: [u8; 32],
        primary: &CircuitRoute,
        max_extra: usize,
    ) -> Vec<CircuitRoute> {
        if max_extra == 0 {
            return Vec::new();
        }
        let cooldown_now = Instant::now();
        let cooled_relays = {
            let cooldowns = self
                .route_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.clone()
        };
        let cooled_first_hops = {
            let cooldowns = self
                .first_hop_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.clone()
        };
        let mut used_first_hops = vec![primary.circuit.first_hop()];
        let mut out = Vec::new();
        // NEVER block the stream driver on the pool mutex: the background
        // opener holds it across circuit construction, and an await here
        // stalls the whole driver task (no sends, no ACK processing) for
        // hundreds of milliseconds right when the first big flight goes out —
        // live this poisoned the delivery model into a permanent crawl.
        // Contended lock == no striping for this run; the next run retries.
        let Ok(circuits) = self.outbound_circuits.try_lock() else {
            return Vec::new();
        };
        if let Some(entries) = circuits.get(&dst_node) {
            for entry in entries {
                if out.len() >= max_extra {
                    break;
                }
                if !entry.serves_receiver(primary) {
                    continue;
                }
                let first_hop = entry.circuit.first_hop();
                if used_first_hops.contains(&first_hop) {
                    continue;
                }
                if cooled_relays
                    .get(&entry.rendezvous_node)
                    .is_some_and(|until| *until > cooldown_now)
                    || cooled_first_hops
                        .get(&first_hop)
                        .is_some_and(|until| *until > cooldown_now)
                {
                    continue;
                }
                if !self.services.has_live_session(&first_hop) {
                    continue;
                }
                let route = entry.route();
                if self.route_session_stale(&route) {
                    continue;
                }
                used_first_hops.push(first_hop);
                out.push(route);
            }
        }
        out
    }

    fn stream_receiver(
        &self,
        dst_node: [u8; 32],
        stream_id: Option<u32>,
    ) -> Option<StreamReceiverBinding> {
        let stream_id = stream_id?;
        self.stream_receivers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(dst_node, stream_id))
            .map(|state| state.binding)
    }

    fn remember_stream_receiver(
        &self,
        dst_node: [u8; 32],
        stream_id: u32,
        route: &CircuitRoute,
    ) -> io::Result<StreamReceiverBinding> {
        let mut receivers = self
            .stream_receivers
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(state) = receivers.get(&(dst_node, stream_id)) {
            return Ok(state.binding);
        }
        if receivers.len() >= MAX_STREAM_RECEIVER_BINDINGS {
            return Err(veil_onion_stream::send_backpressure(Duration::from_millis(
                25,
            )));
        }
        let binding = StreamReceiverBinding::from_route(route);
        receivers.insert(
            (dst_node, stream_id),
            StreamReceiverState {
                binding,
                failed_handshakes: Default::default(),
            },
        );
        Ok(binding)
    }

    async fn circuit_for(
        &self,
        dst_node: [u8; 32],
        stream_id: Option<u32>,
        route_class: RouteClass,
        is_handshake: bool,
    ) -> io::Result<Option<CircuitRoute>> {
        match self.mode {
            CircuitMode::ValidationMinRouting => Ok(self
                .inbound_circuits
                .lock()
                .await
                .first()
                .cloned()
                .map(|circuit| CircuitRoute {
                    circuit,
                    _lifetime: None,
                    rendezvous_node: None,
                    first_hop_close_generation: 0,
                    // Validation mode has no ad to read a cookie out of; it keeps
                    // the legacy node_id derivation both ends agreed on.
                    peer_cookie: stream_cookie(&dst_node),
                    envelope: CircuitEnvelope::LegacyClearSender {
                        sender_node: self.me,
                    },
                    stats: None,
                })),
            CircuitMode::PublishedRendezvous => {
                if let Some(stream_id) = stream_id {
                    let mut routes = self.stream_routes.lock().await;
                    // Bootstrap pre-existing pins as well as new streams. Bulk
                    // is authoritative when an independently chosen ACK pin is
                    // inconsistent. Once set, eviction cannot change binding.
                    if let Some(seed) = routes
                        .get(&(dst_node, stream_id, RouteClass::Bulk))
                        .or_else(|| routes.get(&(dst_node, stream_id, RouteClass::Ack)))
                    {
                        let _ = self.remember_stream_receiver(dst_node, stream_id, seed)?;
                    }
                    let key = (dst_node, stream_id, route_class);
                    if let Some(route) = routes.get(&key).cloned() {
                        let binding = self.remember_stream_receiver(dst_node, stream_id, &route)?;
                        if binding.matches_route(&route) {
                            return Ok(Some(route));
                        }
                        if let Some(removed) = routes.remove(&key) {
                            record_stream_route_closed(route_class, &removed);
                        }
                    }
                    if route_class == RouteClass::Ack
                        && self.stream_receiver(dst_node, Some(stream_id)).is_none()
                    {
                        return Ok(None); // no known receiver for this ACK
                    }
                }
                let route = self
                    .ensure_outbound_circuit(dst_node, stream_id, route_class, is_handshake)
                    .await?;
                if route.is_none() && route_class == RouteClass::Bulk {
                    // All currently usable bulk routes may be at their soft
                    // active-stream admission limit. The caller retains this
                    // SYN/DATA cell for local retry while a background refill
                    // tries to restore a wider route pool.
                    self.ensure_outbound_opening_for(dst_node, route_class, "route_unavailable")
                        .await;
                }
                if let (Some(stream_id), Some(route)) = (stream_id, route.clone()) {
                    let mut routes = self.stream_routes.lock().await;
                    let binding = self.remember_stream_receiver(dst_node, stream_id, &route)?;
                    if !binding.matches_route(&route) {
                        // Another route class may have established the binding
                        // while this selection awaited construction/refill.
                        return Ok(None);
                    }
                    if let Some(existing) = routes.get(&(dst_node, stream_id, route_class))
                        && binding.matches_route(existing)
                    {
                        // Another caller committed while selection awaited the
                        // pool. Reuse that pin without counting a second open.
                        return Ok(Some(existing.clone()));
                    }
                    if routes.len() >= MAX_STREAM_ROUTE_ENTRIES
                        && !routes.contains_key(&(dst_node, stream_id, route_class))
                    {
                        // ACK pins are an optional cache. Never discard live
                        // Bulk pins or their active-stream accounting to admit
                        // another class/stream. An uncached ACK can still use
                        // an independently selected, correctly bound path.
                        let evict = routes
                            .keys()
                            .find(|(_, _, class)| *class == RouteClass::Ack)
                            .copied();
                        if let Some(key) = evict {
                            routes.remove(&key);
                        } else if route_class == RouteClass::Ack {
                            return Ok(Some(route));
                        } else {
                            return Err(veil_onion_stream::send_backpressure(
                                Duration::from_millis(25),
                            ));
                        }
                    }
                    if route_class == RouteClass::Bulk
                        && let Some(stats) = route.stats.as_ref()
                    {
                        let _ = stats.record_stream_open();
                    }
                    routes.insert((dst_node, stream_id, route_class), route);
                }
                Ok(route)
            }
        }
    }

    async fn ensure_outbound_circuit(
        &self,
        dst_node: [u8; 32],
        stream_id: Option<u32>,
        route_class: RouteClass,
        is_handshake: bool,
    ) -> io::Result<Option<CircuitRoute>> {
        let now = Instant::now();
        let binding = self.stream_receiver(dst_node, stream_id);
        let retired = {
            let mut circuits = self.outbound_circuits.lock().await;
            if let Some(entries) = circuits.get_mut(&dst_node) {
                if entries.is_empty() {
                    circuits.remove(&dst_node);
                    None
                } else if let Some(stream_id) = stream_id {
                    if let Some(entry) = entries.iter_mut().find(|entry| {
                        route_class == RouteClass::Bulk
                            && entry.handshake_streams.contains(&stream_id)
                            && binding.is_none_or(|binding| binding.matches_entry(entry))
                    }) {
                        entry.last_used = now;
                        return Ok(Some(entry.route()));
                    }
                    let old_quiet = entries.iter().all(|entry| {
                        now.duration_since(entry.opened_at) >= CIRCUIT_HANDSHAKE_REOPEN_AFTER
                            && now.duration_since(entry.last_non_handshake)
                                >= CIRCUIT_HANDSHAKE_REOPEN_AFTER
                    });
                    if is_handshake && old_quiet {
                        // MAKE-BEFORE-BREAK (device-verified regression,
                        // 2026-07-06): retiring the WHOLE pool here killed the
                        // routes still carrying LIVE streams. On a real-WAN
                        // path the serve side's in-flight reply route died
                        // mid-transfer ("driver gone"), the puller timed out
                        // waiting for its manifest, retried with a NEW
                        // handshake and re-tripped this branch — a
                        // self-sustaining churn loop (20 MB transfers never
                        // completed on the production seeds while a 200 KB
                        // file could slip through between reopen cycles; a
                        // zero-RTT local mesh reopens fast enough that the
                        // loop never bites, which is why the live tests
                        // stayed green). Retire only the genuinely idle
                        // circuits; keep every route with active streams and
                        // refill the pool in the background.
                        let mut kept: Vec<CircuitEntry> = Vec::new();
                        let mut idle: Vec<CircuitEntry> = Vec::new();
                        for entry in entries.drain(..) {
                            if entry.stats.active_streams() > 0 {
                                kept.push(entry);
                            } else {
                                idle.push(entry);
                            }
                        }
                        if kept.is_empty() {
                            diag_node(
                                &self.me,
                                &format!(
                                    "outbound circuit pool handshake on old/quiet path \
                         to {} (stream={} routes={}) — reopening",
                                    short_node(&dst_node),
                                    stream_id,
                                    idle.len(),
                                ),
                            );
                            circuits.remove(&dst_node);
                            Some(idle.into_iter().map(|entry| entry.circuit).collect())
                        } else {
                            diag_node(
                                &self.me,
                                &format!(
                                    "outbound circuit pool handshake on old/quiet path \
                         to {} (stream={}) — keeping {} live route(s), retiring {} idle, \
                         refilling in background",
                                    short_node(&dst_node),
                                    stream_id,
                                    kept.len(),
                                    idle.len(),
                                ),
                            );
                            entries.extend(kept);
                            let route = self.select_outbound_route(
                                dst_node,
                                entries,
                                Some(stream_id),
                                route_class,
                                now,
                            );
                            drop(circuits);
                            self.retire_outbound_circuits(
                                idle.into_iter().map(|entry| entry.circuit).collect(),
                            );
                            self.ensure_outbound_opening_for(
                                dst_node,
                                route_class,
                                "pool_cold_or_quiet",
                            )
                            .await;
                            if let Some(route) = route {
                                return Ok(Some(route));
                            }
                            // Every live route is momentarily unusable
                            // (cooldown / admission limit) — open a fresh
                            // handshake circuit rather than dropping the SYN.
                            return self
                                .open_outbound_for_handshake(dst_node, Some(stream_id), route_class)
                                .await;
                        }
                    } else {
                        let route = self.select_outbound_route(
                            dst_node,
                            entries,
                            Some(stream_id),
                            route_class,
                            now,
                        );
                        return Ok(route);
                    }
                } else {
                    let idle_for = entries
                        .iter()
                        .map(|entry| now.duration_since(entry.last_used))
                        .min()
                        .unwrap_or(CIRCUIT_IDLE_REFRESH_AFTER);
                    if idle_for < CIRCUIT_IDLE_REFRESH_AFTER {
                        let route =
                            self.select_outbound_route(dst_node, entries, None, route_class, now);
                        return Ok(route);
                    }
                    diag_node(
                        &self.me,
                        &format!(
                            "outbound circuit pool to {} idle for {}s — reopening in background",
                            short_node(&dst_node),
                            idle_for.as_secs()
                        ),
                    );
                    let entries = circuits.remove(&dst_node).unwrap_or_default();
                    Some(entries.into_iter().map(|entry| entry.circuit).collect())
                }
            } else {
                None
            }
        };
        if let Some(retired) = retired {
            self.retire_outbound_circuits(retired);
        }
        {
            let mut circuits = self.outbound_circuits.lock().await;
            if let Some(entries) = circuits.get_mut(&dst_node) {
                let route = self.select_outbound_route(
                    dst_node,
                    entries,
                    stream_id,
                    route_class,
                    Instant::now(),
                );
                if route.is_some() {
                    return Ok(route);
                }
            }
        }

        if is_handshake {
            return self
                .open_outbound_for_handshake(dst_node, stream_id, route_class)
                .await;
        }

        self.ensure_outbound_opening_for(dst_node, route_class, "pool_cold_or_quiet")
            .await;
        Ok(None)
    }

    fn outbound_pool_target_for(&self, route_class: RouteClass) -> usize {
        match route_class {
            RouteClass::Bulk => self.outbound_pool_target,
            RouteClass::Ack => self.ack_outbound_pool_target,
        }
        .clamp(1, MAX_CIRCUIT_OUTBOUND_POOL)
    }

    fn select_outbound_route(
        &self,
        dst_node: [u8; 32],
        entries: &mut [CircuitEntry],
        stream_id: Option<u32>,
        route_class: RouteClass,
        now: Instant,
    ) -> Option<CircuitRoute> {
        self.select_outbound_route_for_relay(dst_node, entries, stream_id, route_class, now, None)
    }

    fn select_outbound_route_for_relay(
        &self,
        dst_node: [u8; 32],
        entries: &mut [CircuitEntry],
        stream_id: Option<u32>,
        route_class: RouteClass,
        now: Instant,
        relay: Option<[u8; 32]>,
    ) -> Option<CircuitRoute> {
        if entries.is_empty() {
            return None;
        }
        let route_count = match route_class {
            RouteClass::Bulk => entries.len(),
            RouteClass::Ack => entries.len().min(
                self.ack_outbound_pool_target
                    .clamp(1, MAX_CIRCUIT_OUTBOUND_POOL),
            ),
        };
        let cooldown_now = Instant::now();
        let cooled_relays = {
            let mut cooldowns = self
                .route_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.retain(|_, until| *until > cooldown_now);
            cooldowns.clone()
        };
        let cooled_first_hops = {
            let mut cooldowns = self
                .first_hop_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.retain(|_, until| *until > cooldown_now);
            cooldowns.clone()
        };
        let binding = self.stream_receiver(dst_node, stream_id);
        let compatible = entries
            .iter()
            .filter(|entry| {
                relay.is_none_or(|relay| relay == entry.rendezvous_node)
                    && binding.is_none_or(|binding| binding.matches_entry(entry))
            })
            .count();
        let usable_indices = (0..entries.len())
            .filter(|idx| {
                relay.is_none_or(|relay| relay == entries[*idx].rendezvous_node)
                    && binding.is_none_or(|binding| binding.matches_entry(&entries[*idx]))
                    && cooled_relays
                        .get(&entries[*idx].rendezvous_node)
                        .is_none_or(|until| *until <= cooldown_now)
                    && cooled_first_hops
                        .get(&entries[*idx].circuit.first_hop())
                        .is_none_or(|until| *until <= cooldown_now)
                    && self
                        .services
                        .data_circuit_session_current(&entries[*idx].circuit)
            })
            .take(route_count)
            .collect::<Vec<_>>();
        if usable_indices.is_empty() {
            self.note_route_selection_miss(
                dst_node,
                route_class,
                if compatible == 0 {
                    "receiver_binding"
                } else {
                    "route_health"
                },
                entries.len(),
                compatible,
                0,
            );
            return None;
        }
        let candidate_indices =
            if route_class == RouteClass::Bulk && self.bulk_route_active_limit > 0 {
                let under_limit = usable_indices
                    .iter()
                    .copied()
                    .filter(|idx| {
                        entries[*idx].stats.active_streams() < self.bulk_route_active_limit as u64
                    })
                    .collect::<Vec<_>>();
                if under_limit.is_empty() {
                    self.note_route_selection_miss(
                        dst_node,
                        route_class,
                        "active_limit",
                        entries.len(),
                        compatible,
                        usable_indices.len(),
                    );
                    return None;
                }
                under_limit
            } else {
                usable_indices
            };
        // NOTE deliberately NO slow-mark bias here (tried 2026-07-06 and
        // reverted): a route that kills streams instantly (<128 KB sent, so
        // never a busy window, never marked) stayed "healthy" while the
        // merely-slow routes were marked and excluded — the filter then
        // funneled EVERY new stream into the black hole and the pull
        // serialized into single-attempt retries. Plain round-robin spreads
        // that risk; the slow mark only gates the shed TARGET choice.
        let idx = {
            let mut next = self
                .next_outbound_route
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let slot = next.entry((dst_node, route_class)).or_insert(0);
            let idx = candidate_indices[*slot % candidate_indices.len()];
            *slot = slot.wrapping_add(1);
            idx
        };
        let entry = &mut entries[idx];
        entry.last_used = now;
        if route_class == RouteClass::Bulk
            && let Some(stream_id) = stream_id
        {
            entry.note_handshake_stream(stream_id);
        }
        Some(entry.route())
    }

    fn note_route_selection_miss(
        &self,
        dst_node: [u8; 32],
        route_class: RouteClass,
        reason: &'static str,
        pool: usize,
        compatible: usize,
        usable: usize,
    ) {
        if !veil_session::rt_trace::rt_trace_enabled() {
            return;
        }
        let misses = self.selection_misses.fetch_add(1, Ordering::Relaxed) + 1;
        if misses.is_power_of_two() || misses.is_multiple_of(1000) {
            diag_node(
                &self.me,
                &format!(
                    "route selection blocked for {} class={route_class:?} reason={reason} pool={pool} compatible={compatible} usable={usable} active_limit={} misses={misses}",
                    short_node(&dst_node),
                    self.bulk_route_active_limit,
                ),
            );
        }
    }

    fn route_session_stale(&self, route: &CircuitRoute) -> bool {
        if route.rendezvous_node.is_none() {
            return false;
        }
        !self.services.data_circuit_session_current(&route.circuit)
    }

    async fn mark_route_stale(&self, dst_node: [u8; 32], route: &CircuitRoute) {
        let Some(relay) = route.rendezvous_node else {
            return;
        };
        let first_hop = route.circuit.first_hop();
        // A stale handle identifies a lost session generation, not a failure
        // of a freshly reconnected peer or of the remote rendezvous. In
        // particular, a delayed caller must not evict a replacement published
        // at the same R or quarantine its already-live first hop for a minute.
        // Real send/no-progress cooldowns are retained unchanged.
        let (removed_routes, retired) = {
            // Same pool -> pins lock order as remap_stream_route. A publisher
            // cannot replace the entry between classification and removal.
            let mut circuits = self.outbound_circuits.lock().await;
            let mut routes = self.stream_routes.lock().await;
            let invalidated = |circuit: &Arc<veil_node_runtime::DataCircuit>| {
                Arc::ptr_eq(circuit, &route.circuit)
                    || (circuit.first_hop() == first_hop
                        && !self.services.data_circuit_session_current(circuit))
            };
            let mut removed = Vec::new();
            routes.retain(|(node, _, route_class), cached| {
                let keep = *node != dst_node || !invalidated(&cached.circuit);
                if !keep {
                    removed.push((*route_class, cached.clone()));
                }
                keep
            });
            // Retire obsolete pins even if their circuit has already left the
            // pool. Deduplicate shared handles, and do not schedule another
            // grace timer for a late notification that removed nothing.
            let mut retired = Vec::new();
            for (_, removed_route) in &removed {
                if !retired
                    .iter()
                    .any(|old| Arc::ptr_eq(old, &removed_route.circuit))
                {
                    retired.push(Arc::clone(&removed_route.circuit));
                }
            }
            if let Some(entries) = circuits.get_mut(&dst_node) {
                entries.retain(|entry| {
                    let remove = invalidated(&entry.circuit);
                    if remove && !retired.iter().any(|old| Arc::ptr_eq(old, &entry.circuit)) {
                        retired.push(Arc::clone(&entry.circuit));
                    }
                    !remove
                });
            }
            (removed, retired)
        };
        for (route_class, route) in removed_routes {
            record_stream_route_closed(route_class, &route);
        }
        self.retire_outbound_circuits(retired);
        let stats = route
            .stats
            .as_ref()
            .map(|stats| stats.snapshot().to_string())
            .unwrap_or_else(|| "stats=none".to_string());
        diag_node(
            &self.me,
            &format!(
                "outbound route stale for {} via R={} path={} first_hop={} live={} gen={} now={} {stats} — retired obsolete session handles",
                short_node(&dst_node),
                short_node(&relay),
                short_path(route.circuit.relay_path()),
                short_node(&first_hop),
                self.services.has_live_session(&first_hop),
                route.first_hop_close_generation,
                self.services.session_close_generation(&first_hop),
            ),
        );
        self.ensure_outbound_opening_for(dst_node, RouteClass::Bulk, "stale_session")
            .await;
    }

    /// Change one stream's Bulk pin, leaving shared circuits and other streams
    /// intact. Both route indices must agree: deleting only `stream_routes`
    /// lets `handshake_streams` immediately restore the old path.
    async fn remap_stream_route(
        &self,
        dst_node: [u8; 32],
        stream_id: u32,
        old: &CircuitRoute,
        handshake_retry: bool,
    ) -> bool {
        let now = Instant::now();
        let cooled_relays = self
            .route_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let cooled_hops = self
            .first_hop_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // Hold pool -> stream_routes in this order so a refill cannot retire
        // the target between selection and pinning. Other route updates release
        // stream_routes before awaiting the pool.
        let mut pool = self.outbound_circuits.lock().await;
        let Some(entries) = pool.get_mut(&dst_node) else {
            return false;
        };
        let mut routes = self.stream_routes.lock().await;
        let key = (dst_node, stream_id, RouteClass::Bulk);
        if routes
            .get(&key)
            .is_none_or(|current| !Arc::ptr_eq(&current.circuit, &old.circuit))
        {
            return false;
        }
        let failed_handshakes = if handshake_retry && let Some(relay) = old.rendezvous_node {
            if self
                .remember_stream_receiver(dst_node, stream_id, old)
                .is_err()
            {
                return false;
            }
            let mut receivers = self
                .stream_receivers
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let Some(state) = receivers.get_mut(&(dst_node, stream_id)) else {
                return false;
            };
            state.note_failed_handshake(relay);
            state.failed_handshakes.clone()
        } else {
            std::collections::VecDeque::new()
        };
        let target = {
            entries
                .iter()
                .filter(|entry| {
                    let hop = entry.circuit.first_hop();
                    !Arc::ptr_eq(&entry.circuit, &old.circuit)
                        // A different device or receiver generation does not
                        // own this stream's sequence/reassembly state, even if
                        // its ad is valid for the same identity address.
                        && entry.serves_receiver(old)
                        && cooled_relays
                            .get(&entry.rendezvous_node)
                            .is_none_or(|until| *until <= now)
                        && cooled_hops.get(&hop).is_none_or(|until| *until <= now)
                        && self.services.data_circuit_session_current(&entry.circuit)
                        && (self.bulk_route_active_limit == 0
                            || entry.stats.active_streams() < self.bulk_route_active_limit as u64)
                })
                .min_by_key(|entry| {
                    (
                        failed_handshakes
                            .iter()
                            .position(|relay| *relay == entry.rendezvous_node),
                        entry.circuit.first_hop() == old.circuit.first_hop(),
                        entry.stats.active_streams(),
                    )
                })
                .map(CircuitEntry::route)
        };
        let Some(target) = target else {
            return false;
        };
        {
            if let Some(stats) = target.stats.as_ref() {
                stats.record_stream_open();
            }
            if let Some(previous) = routes.insert(key, target.clone()) {
                record_stream_route_closed(RouteClass::Bulk, &previous);
            }
            let ack_key = (dst_node, stream_id, RouteClass::Ack);
            if routes
                .get(&ack_key)
                .is_some_and(|ack| Arc::ptr_eq(&ack.circuit, &old.circuit))
            {
                routes.insert(ack_key, target.clone());
            }
            for entry in entries {
                entry.handshake_streams.remove(&stream_id);
                if Arc::ptr_eq(&entry.circuit, &target.circuit) {
                    entry.note_handshake_stream(stream_id);
                    entry.last_used = now;
                }
            }
        }
        true
    }

    async fn mark_route_no_progress(
        &self,
        dst_node: [u8; 32],
        stream_id: u32,
        route: &CircuitRoute,
        consec_rto: u32,
        stream_rto_events: u64,
        snd_una: u32,
    ) {
        if self.route_session_stale(route) {
            self.mark_route_stale(dst_node, route).await;
            return;
        }
        let Some(relay) = route.rendezvous_node else {
            return;
        };
        let first_hop = route.circuit.first_hop();
        // `consec_rto` is the STREAM's cumulative counter: it keeps climbing
        // across route remaps, so a single sick stream would otherwise walk
        // through the pool quarantining every fresh route after one RTO on it
        // (observed live as a full pool collapse: consec_rto=3/4/5 with
        // stream_rto_events=1 per route). Quarantine needs route-local
        // evidence: at least two RTO events for this stream on THIS route.
        // Lost first-hop registrations are retired separately above, not
        // evidence against a replacement connection at the same hop.
        let route_local_evidence = stream_rto_events >= 2;
        let quarantine_route = route_local_evidence
            && (consec_rto >= 3 || stream_rto_events > CIRCUIT_ROUTE_NO_PROGRESS_RTO_EVENTS);
        if !quarantine_route {
            let remapped = self
                .remap_stream_route(dst_node, stream_id, route, false)
                .await;
            let stats = route
                .stats
                .as_ref()
                .map(|stats| stats.snapshot().to_string())
                .unwrap_or_else(|| "stats=none".to_string());
            diag_node(
                &self.me,
                &format!(
                    "outbound stream no-progress retry for {} stream={} via R={} consec_rto={} stream_rto_events={} snd_una={} remapped={} {stats} — keeping rendezvous warm",
                    short_node(&dst_node),
                    stream_id,
                    short_node(&relay),
                    consec_rto,
                    stream_rto_events,
                    snd_una,
                    remapped,
                ),
            );
            self.ensure_outbound_opening_for(dst_node, RouteClass::Bulk, "data_no_progress")
                .await;
            return;
        }
        // Pool-preserving guard: on a small relay set, two concurrent
        // quarantines that each cool a rendezvous AND a first-hop can leave
        // ZERO openable routes for the whole cooldown (observed live: every
        // refill failed "first-hop cooled" for 20s and the transfer
        // flat-lined). Downgrade the cooldown scope until at least one other
        // open route stays usable; the sticky remap below still moves the
        // affected stream off this route immediately, and the relay's own
        // circuits are still retired so the refill opens FRESH circuits.
        let (cool_relay, cool_first_hop) = if quarantine_route {
            let cooldown_now = Instant::now();
            let cooled_relays = {
                let cooldowns = self
                    .route_cooldowns
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                cooldowns
                    .iter()
                    .filter(|(_, until)| **until > cooldown_now)
                    .map(|(node, _)| *node)
                    .collect::<HashSet<_>>()
            };
            let cooled_first_hops = {
                let cooldowns = self
                    .first_hop_cooldowns
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                cooldowns
                    .iter()
                    .filter(|(_, until)| **until > cooldown_now)
                    .map(|(node, _)| *node)
                    .collect::<HashSet<_>>()
            };
            let circuits = self.outbound_circuits.lock().await;
            let entries = circuits.get(&dst_node);
            let usable_besides = |block_first_hop: bool| {
                entries
                    .map(|entries| {
                        entries.iter().any(|entry| {
                            let entry_first_hop = entry.circuit.first_hop();
                            entry.rendezvous_node != relay
                                && entry.serves_receiver(route)
                                && (!block_first_hop || entry_first_hop != first_hop)
                                && !cooled_relays.contains(&entry.rendezvous_node)
                                && !cooled_first_hops.contains(&entry_first_hop)
                                && self.services.data_circuit_session_current(&entry.circuit)
                        })
                    })
                    .unwrap_or(false)
            };
            if usable_besides(true) {
                (true, true)
            } else if usable_besides(false) {
                (true, false)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        let removed_routes = {
            let mut routes = self.stream_routes.lock().await;
            let mut removed = Vec::new();
            routes.retain(|(node, sid, route_class), cached| {
                let keep = if quarantine_route {
                    *node != dst_node
                        || (cached.rendezvous_node != Some(relay)
                            && (!cool_first_hop || cached.circuit.first_hop() != first_hop))
                } else {
                    *node != dst_node || *sid != stream_id || cached.rendezvous_node != Some(relay)
                };
                if !keep {
                    removed.push((*route_class, cached.clone()));
                }
                keep
            });
            removed
        };
        for (route_class, route) in removed_routes {
            record_stream_route_closed(route_class, &route);
        }
        let stats = route
            .stats
            .as_ref()
            .map(|stats| stats.snapshot().to_string())
            .unwrap_or_else(|| "stats=none".to_string());
        if quarantine_route {
            if cool_relay {
                mark_rendezvous_cooldown(
                    &self.route_cooldowns,
                    relay,
                    CIRCUIT_ROUTE_NO_PROGRESS_COOLDOWN,
                );
            }
            if cool_first_hop {
                mark_first_hop_cooldown(
                    &self.first_hop_cooldowns,
                    first_hop,
                    CIRCUIT_ROUTE_NO_PROGRESS_COOLDOWN,
                );
            }
            let retired = {
                let mut circuits = self.outbound_circuits.lock().await;
                circuits
                    .get_mut(&dst_node)
                    .map(|entries| {
                        let mut retired = Vec::new();
                        let mut idx = 0;
                        while idx < entries.len() {
                            if entries[idx].rendezvous_node == relay
                                || (cool_first_hop && entries[idx].circuit.first_hop() == first_hop)
                            {
                                retired.push(entries.remove(idx).circuit);
                            } else {
                                idx += 1;
                            }
                        }
                        retired
                    })
                    .unwrap_or_default()
            };
            if !retired.is_empty() {
                self.retire_outbound_circuits(retired);
            }
        }
        let message = if quarantine_route {
            format!(
                "outbound route no-progress quarantine for {} stream={} via R={} path={} first_hop={} consec_rto={} stream_rto_events={} snd_una={} {stats} — cooled for {}s (relay={} first_hop={})",
                short_node(&dst_node),
                stream_id,
                short_node(&relay),
                short_path(route.circuit.relay_path()),
                short_node(&first_hop),
                consec_rto,
                stream_rto_events,
                snd_una,
                CIRCUIT_ROUTE_NO_PROGRESS_COOLDOWN.as_secs(),
                cool_relay,
                cool_first_hop,
            )
        } else {
            format!(
                "outbound stream no-progress remap for {} stream={} via R={} path={} first_hop={} consec_rto={} stream_rto_events={} snd_una={} {stats} — keeping rendezvous warm",
                short_node(&dst_node),
                stream_id,
                short_node(&relay),
                short_path(route.circuit.relay_path()),
                short_node(&first_hop),
                consec_rto,
                stream_rto_events,
                snd_una,
            )
        };
        diag_node(&self.me, &message);
        self.ensure_outbound_opening_for(dst_node, RouteClass::Bulk, "data_no_progress")
            .await;
    }

    /// Throughput-aware route shedding. RACK repair keeps a sick-but-alive
    /// chain making steady progress with almost no RTO events, so the
    /// no-progress/quarantine paths never fire and a bulk stream can crawl
    /// at ~100 KB/s while a clean pool route sits idle (device A/B
    /// 2026-07-06: 20 MB in 183 s on a netem'd chain vs 15 s clean). After
    /// [`CIRCUIT_ROUTE_SHED_SLOW_WINDOWS`] consecutive busy-but-slow windows
    /// on the stream's sticky route, rebind the stream DIRECTLY to the best
    /// other usable pool route — non-quarantine: the slow relay's circuit
    /// stays pooled and warm (it may be slow only for this path direction,
    /// and cooling it under a small relay set starves the pool). Anti-flap:
    /// per-peer [`CIRCUIT_ROUTE_SHED_COOLDOWN`] between sheds, and the fresh
    /// route needs its own full window streak before it can be shed.
    async fn maybe_shed_slow_bulk_route(
        &self,
        dst_node: [u8; 32],
        stream_id: u32,
        route: &CircuitRoute,
    ) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        let Some(stats) = route.stats.as_ref() else {
            return;
        };
        let now = Instant::now();
        if stats.slow_windows(now) < CIRCUIT_ROUTE_SHED_SLOW_WINDOWS {
            return;
        }
        let Some(relay) = route.rendezvous_node else {
            return;
        };
        // Read-only cooldown probe; the mark is written only when the remap
        // actually executes, so a no-alternative pool doesn't burn it.
        {
            let marks = self
                .bulk_shed_marks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(last) = marks.get(&dst_node)
                && now.saturating_duration_since(*last) < CIRCUIT_ROUTE_SHED_COOLDOWN
            {
                return;
            }
        }
        let cooled_relays: HashSet<[u8; 32]> = {
            let cooldowns = self
                .route_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(node, _)| *node)
                .collect()
        };
        let cooled_first_hops: HashSet<[u8; 32]> = {
            let cooldowns = self
                .first_hop_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns
                .iter()
                .filter(|(_, until)| **until > now)
                .map(|(node, _)| *node)
                .collect()
        };
        let slow_first_hop = route.circuit.first_hop();
        let target = {
            let circuits = self.outbound_circuits.lock().await;
            circuits.get(&dst_node).and_then(|entries| {
                entries
                    .iter()
                    .filter(|entry| {
                        let entry_first_hop = entry.circuit.first_hop();
                        entry.rendezvous_node != relay
                            && entry.serves_receiver(route)
                            && !cooled_relays.contains(&entry.rendezvous_node)
                            && !cooled_first_hops.contains(&entry_first_hop)
                            && self.services.data_circuit_session_current(&entry.circuit)
                            // A marked target is measurably crawling too —
                            // remapping onto it is pure churn (observed live
                            // as a 3d↔c92 ping-pong every shed cooldown).
                            // With no unmarked alternative, stay put and let
                            // the marks expire / the pool refill.
                            && !entry.stats.slow_marked(now)
                    })
                    // Prefer a distinct first hop (the slowness may live in
                    // the shared first-hop session), then the least-loaded
                    // route.
                    .min_by_key(|entry| {
                        (
                            entry.circuit.first_hop() == slow_first_hop,
                            entry.stats.active_streams(),
                        )
                    })
                    .map(|entry| entry.route())
            })
        };
        let Some(target) = target else {
            // No usable alternative right now: keep the streak and kick a
            // refill so the shed fires as soon as the pool widens.
            self.ensure_outbound_expansion(dst_node).await;
            return;
        };
        let swapped = {
            let mut routes = self.stream_routes.lock().await;
            let key = (dst_node, stream_id, RouteClass::Bulk);
            // Rebind only if the stream is still pinned to the slow relay —
            // a concurrent no-progress/stale remap may already have moved it.
            match routes.get(&key) {
                Some(current) if current.rendezvous_node == Some(relay) => {
                    if let Some(new_stats) = target.stats.as_ref() {
                        let _ = new_stats.record_stream_open();
                    }
                    if let Some(old_route) = routes.insert(key, target.clone()) {
                        record_stream_route_closed(RouteClass::Bulk, &old_route);
                    }
                    true
                }
                _ => false,
            }
        };
        if !swapped {
            return;
        }
        // Deliberately KEEP the old route's slow mark: it now steers the
        // selection health bias away from the sick chain for new streams,
        // and it self-expires via CIRCUIT_ROUTE_SLOW_MARK_TTL.
        {
            let mut marks = self
                .bulk_shed_marks
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            marks.retain(|_, at| now.saturating_duration_since(*at) < CIRCUIT_ROUTE_SHED_COOLDOWN);
            marks.insert(dst_node, now);
        }
        diag_node(
            &self.me,
            &format!(
                "outbound slow-route shed for {} stream={} via R={} path={} -> R={} path={} {} — keeping rendezvous warm",
                short_node(&dst_node),
                stream_id,
                short_node(&relay),
                short_path(route.circuit.relay_path()),
                target
                    .rendezvous_node
                    .map(|r| short_node(&r))
                    .unwrap_or_else(|| "-".to_string()),
                short_path(target.circuit.relay_path()),
                stats.snapshot(),
            ),
        );
        self.ensure_outbound_expansion(dst_node).await;
    }

    async fn mark_route_send_failed(
        &self,
        dst_node: [u8; 32],
        route: &CircuitRoute,
        err: veil_node_runtime::DataCircuitSendError,
    ) {
        // Registration may change after selection and before native enqueue.
        // This old handle cannot condemn the fresh session or another route
        // already published at the same rendezvous.
        if self.route_session_stale(route) {
            self.mark_route_stale(dst_node, route).await;
            return;
        }
        let Some(relay) = route.rendezvous_node else {
            return;
        };
        let until = Instant::now() + CIRCUIT_ROUTE_SEND_COOLDOWN;
        let first_hop = route.circuit.first_hop();
        {
            let mut cooldowns = self
                .route_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            cooldowns.insert(relay, until);
        }
        mark_first_hop_cooldown(
            &self.first_hop_cooldowns,
            first_hop,
            CIRCUIT_ROUTE_SEND_COOLDOWN,
        );
        let removed_routes = {
            let mut routes = self.stream_routes.lock().await;
            let mut removed = Vec::new();
            routes.retain(|(node, _, route_class), cached| {
                let keep = *node != dst_node || cached.rendezvous_node != Some(relay);
                if !keep {
                    removed.push((*route_class, cached.clone()));
                }
                keep
            });
            removed
        };
        for (route_class, route) in removed_routes {
            record_stream_route_closed(route_class, &route);
        }
        let retired = {
            let mut circuits = self.outbound_circuits.lock().await;
            circuits.get_mut(&dst_node).and_then(|entries| {
                entries
                    .iter()
                    .position(|entry| entry.rendezvous_node == relay)
                    .map(|idx| entries.remove(idx).circuit)
            })
        };
        if let Some(retired) = retired {
            self.retire_outbound_circuits(vec![retired]);
        }
        let stats = route
            .stats
            .as_ref()
            .map(|stats| stats.record_send_failure().to_string())
            .unwrap_or_else(|| "stats=none".to_string());
        diag_node(
            &self.me,
            &format!(
                "outbound route cooled for {} via R={} path={} {stats} for {}s after send failure: {err:?}",
                short_node(&dst_node),
                short_node(&relay),
                short_path(route.circuit.relay_path()),
                CIRCUIT_ROUTE_SEND_COOLDOWN.as_secs(),
            ),
        );
        self.ensure_outbound_opening_for(dst_node, RouteClass::Bulk, "send_failure")
            .await;
    }

    async fn mark_outbound_non_handshake(&self, dst_node: [u8; 32], route: &CircuitRoute) {
        let now = Instant::now();
        if let Some(entries) = self.outbound_circuits.lock().await.get_mut(&dst_node) {
            for entry in entries {
                if Arc::ptr_eq(&entry.circuit, &route.circuit) {
                    entry.last_used = now;
                    entry.last_non_handshake = now;
                    break;
                }
            }
        }
    }

    /// Startup/pre-transfer warm: resolve the current receiver ads and reuse
    /// matching usable circuits, constructing only missing paths. All network
    /// work stays in the background so a cold pool cannot park the stream driver.
    async fn warm_outbound(&self, dst_node: [u8; 32]) {
        if self.mode != CircuitMode::PublishedRendezvous {
            return;
        }
        self.schedule_outbound_opening(dst_node, RouteClass::Bulk, PoolOpenIntent::Warm, "warm")
            .await;
    }

    async fn ensure_outbound_expansion(&self, dst_node: [u8; 32]) {
        self.schedule_outbound_opening(
            dst_node,
            RouteClass::Bulk,
            PoolOpenIntent::Expand,
            "expand",
        )
        .await;
    }

    async fn ensure_outbound_opening(&self, dst_node: [u8; 32], route_class: RouteClass) {
        self.ensure_outbound_opening_for(dst_node, route_class, "explicit")
            .await;
    }

    async fn ensure_outbound_opening_for(
        &self,
        dst_node: [u8; 32],
        route_class: RouteClass,
        cause: &'static str,
    ) {
        self.schedule_outbound_opening(dst_node, route_class, PoolOpenIntent::Refresh, cause)
            .await;
    }

    async fn schedule_outbound_opening(
        &self,
        dst_node: [u8; 32],
        route_class: RouteClass,
        intent: PoolOpenIntent,
        cause: &'static str,
    ) {
        if self
            .producer_owner
            .as_ref()
            .is_some_and(|owner| owner.is_closed())
        {
            return;
        }
        let now = Instant::now();
        let required_intent = {
            let mut opening = self.outbound_opening.lock().await;
            if let Some(running) = opening.get(&dst_node) {
                // Circuit open/confirmation can legitimately take a few seconds
                // on a cold phone. Do not start a stampede of duplicate opens;
                // if a task gets wedged, allow a later retransmit to kick a new one.
                if now.duration_since(running.started) < CIRCUIT_CONFIRM_TIMEOUT * 2 {
                    running
                        .required_intent
                        .fetch_max(intent as u8, Ordering::AcqRel);
                    return;
                }
            }
            {
                let mut retry_after = self
                    .outbound_retry_after
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                retry_after.retain(|_, until| *until > now);
                if retry_after.contains_key(&dst_node) {
                    return;
                }
            }
            if intent == PoolOpenIntent::Expand {
                let mut expand_after = self
                    .outbound_expand_after
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                expand_after.retain(|_, until| *until > now);
                if expand_after.contains_key(&dst_node) {
                    return;
                }
                expand_after.insert(dst_node, now + CIRCUIT_POOL_EXPAND_INTERVAL);
            }
            let running = OutboundOpening::new(now, intent);
            let required_intent = Arc::clone(&running.required_intent);
            opening.insert(dst_node, running);
            required_intent
        };

        if intent == PoolOpenIntent::Refresh && veil_session::rt_trace::rt_trace_enabled() {
            diag_node(
                &self.me,
                &format!(
                    "outbound refresh admitted for {} cause={cause}",
                    short_node(&dst_node),
                ),
            );
        }
        let services = self.services.clone();
        let me = self.me;
        let reg_kp = Arc::clone(&self.reg_kp);
        let epoch = Arc::clone(&self.epoch);
        let in_tx = self.in_tx.clone();
        let activity = Arc::clone(&self.activity);
        let inbound_activity = Arc::clone(&self.inbound_activity);
        let outbound_circuits = Arc::clone(&self.outbound_circuits);
        let stream_routes = Arc::clone(&self.stream_routes);
        let outbound_opening = Arc::clone(&self.outbound_opening);
        let outbound_retry_after = Arc::clone(&self.outbound_retry_after);
        let peer_tags = Arc::clone(&self.peer_tags);
        let outbound_peer_tags = Arc::clone(&self.outbound_peer_tags);
        let peer_aliases = Arc::clone(&self.peer_aliases);
        let route_cooldowns = Arc::clone(&self.route_cooldowns);
        let first_hop_cooldowns = Arc::clone(&self.first_hop_cooldowns);
        let pool_target = self.outbound_pool_target_for(route_class);
        let private_registration = self.private_outbound_registration;
        let path_group = self.path_group.clone();
        let producer_owner = self.producer_owner.clone();
        let task = tokio::spawn(async move {
            loop {
                let intent = PoolOpenIntent::load(&required_intent);
                let represented_rendezvous = if intent == PoolOpenIntent::Expand {
                    // The slow stream's pinned circuit can outlive its pool
                    // entry. Include both indices, using the normal lock order.
                    let pool = outbound_circuits.lock().await;
                    let routes = stream_routes.lock().await;
                    let mut represented: HashSet<_> = pool
                        .get(&dst_node)
                        .into_iter()
                        .flatten()
                        .map(|entry| entry.rendezvous_node)
                        .collect();
                    represented.extend(routes.iter().filter_map(|((peer, _, _), route)| {
                        (*peer == dst_node)
                            .then_some(route.rendezvous_node)
                            .flatten()
                    }));
                    represented
                } else {
                    HashSet::new()
                };
                let opened = open_outbound_circuit(
                    services.clone(),
                    dst_node,
                    me,
                    Arc::clone(&reg_kp),
                    Arc::clone(&epoch),
                    in_tx.clone(),
                    Arc::clone(&activity),
                    Arc::clone(&inbound_activity),
                    Arc::clone(&outbound_circuits),
                    Arc::clone(&peer_tags),
                    Arc::clone(&outbound_peer_tags),
                    peer_aliases.clone(),
                    Arc::clone(&route_cooldowns),
                    Arc::clone(&first_hop_cooldowns),
                    pool_target,
                    intent,
                    represented_rendezvous,
                    private_registration,
                    path_group.clone(),
                    producer_owner.clone(),
                )
                .await;
                if let Err(e) = &opened {
                    diag_node(
                        &me,
                        &format!(
                            "outbound circuit open failed for {}: {e}",
                            short_node(&dst_node)
                        ),
                    );
                }
                // Admission and completion share this lock. A stronger joined
                // request cannot disappear while the running slot is cleared.
                // Intent only increases: expand -> warm -> refresh.
                let mut opening = outbound_opening.lock().await;
                if opening
                    .get(&dst_node)
                    .is_some_and(|running| Arc::ptr_eq(&running.required_intent, &required_intent))
                {
                    // A pass that built everything afresh already served a
                    // stronger request. Revisit only skipped/reused routes;
                    // failed cold construction keeps its normal retry backoff.
                    let unrefreshed = opened.as_ref().is_ok_and(|count| *count > 0);
                    if unrefreshed && PoolOpenIntent::load(&required_intent) > intent {
                        drop(opening);
                        continue;
                    }
                    if opened.is_err() {
                        let completed = Instant::now();
                        let mut retry_after = outbound_retry_after
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        retry_after.retain(|_, until| *until > completed);
                        retry_after.insert(dst_node, completed + CIRCUIT_OPEN_FAILURE_RETRY);
                    }
                    opening.remove(&dst_node);
                }
                break;
            }
        });
        if let Some(owner) = &self.producer_owner {
            owner.track_task(task.abort_handle());
        }
    }

    async fn open_outbound_for_handshake(
        &self,
        dst_node: [u8; 32],
        stream_id: Option<u32>,
        route_class: RouteClass,
    ) -> io::Result<Option<CircuitRoute>> {
        // Pool construction belongs to its debounced background task. Waiting
        // here parks the stream driver, including receive/reset handling, for
        // whole relay-confirmation windows. The caller retains its SYN and
        // retries local WouldBlock while the first confirmed route warms.
        self.ensure_outbound_opening_for(dst_node, route_class, "handshake_cold")
            .await;
        Ok(self.outbound_circuits.try_lock().ok().and_then(|mut pool| {
            pool.get_mut(&dst_node).and_then(|entries| {
                // Publication may have raced admission. Recheck the same
                // receiver, health and capacity rules as the ordinary path;
                // never fall back to an arbitrary first (possibly cooled) entry.
                self.select_outbound_route(
                    dst_node,
                    entries,
                    stream_id,
                    route_class,
                    Instant::now(),
                )
            })
        }))
    }
}

/// One of the two [`CellSender`] backends (gated at hub build).
enum HubCells {
    Anon(AnonCells),
    Circuit(Box<CircuitCells>),
}

impl CellSender for HubCells {
    async fn send(&self, dst: Addr, cell: Vec<u8>) -> io::Result<()> {
        match self {
            HubCells::Anon(c) => c.send(dst, cell).await,
            HubCells::Circuit(c) => c.send(dst, cell).await,
        }
    }

    // MUST forward: without this the trait's default cell-by-cell loop hides
    // the circuit path's batched run sender (one route resolve + one pacer
    // reserve + one bookkeeping pass per DATA run, and the route-striping
    // split). Live this silently degraded every stream back to the scalar
    // per-cell path — batching worked in unit tests (which drive
    // CircuitCells directly) but never end-to-end through the hub.
    async fn send_many(
        &self,
        dst: Addr,
        cells: &mut std::collections::VecDeque<Vec<u8>>,
    ) -> io::Result<()> {
        match self {
            HubCells::Anon(c) => c.send_many(dst, cells).await,
            HubCells::Circuit(c) => c.send_many(dst, cells).await,
        }
    }

    async fn on_stream_handshake_rto(&self, dst: Addr, stream_id: u32, retries: u32) {
        if let HubCells::Circuit(c) = self {
            c.on_stream_handshake_rto(dst, stream_id, retries).await;
        }
    }

    async fn on_stream_data_rto(&self, dst: Addr, stream_id: u32, consec_rto: u32, snd_una: u32) {
        match self {
            HubCells::Anon(_) => {}
            HubCells::Circuit(c) => {
                c.on_stream_data_rto(dst, stream_id, consec_rto, snd_una)
                    .await;
            }
        }
    }

    async fn on_stream_data_rto_with_demand(
        &self,
        dst: Addr,
        stream_id: u32,
        consec_rto: u32,
        snd_una: u32,
        app_limited: bool,
    ) {
        if let HubCells::Circuit(c) = self {
            c.on_stream_data_rto_with_demand(dst, stream_id, consec_rto, snd_una, app_limited)
                .await;
        }
    }

    async fn on_stream_linger(&self, dst: Addr, stream_id: u32) {
        if let HubCells::Circuit(c) = self {
            c.on_stream_linger(dst, stream_id).await;
        }
    }

    async fn on_stream_closed(&self, dst: Addr, stream_id: u32, end: End) {
        match self {
            HubCells::Anon(_) => {}
            HubCells::Circuit(c) => c.on_stream_closed(dst, stream_id, end).await,
        }
    }
}

/// Inbound feed for the datagram path: authenticated anonymous datagrams on the
/// stream endpoint → (Addr{src_node, derived_app}, cell).
fn spawn_anon_feed(
    mut msg_rx: mpsc::Receiver<IncomingMessage>,
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    route_control_only: bool,
) {
    tokio::spawn(async move {
        while let Some(msg) = msg_rx.recv().await {
            if route_control_only {
                if msg.provenance.is_authenticated() {
                    crate::media::dispatch_onion_route_control(msg.src_node_id, &msg.data);
                }
                continue;
            }
            // The authenticated anonymous transport delivers src_app_id = [0;32]
            // (no sender app id) — DERIVE the peer's stream endpoint app from its
            // node id (the deterministic `app_id(node, ns, name)` both ends bind).
            let app = veil_app::address::app_id(&msg.src_node_id, STREAM_NAMESPACE, STREAM_NAME);
            let addr = Addr {
                node: msg.src_node_id,
                app,
            };
            if in_tx.send((addr, msg.data)).await.is_err() {
                break;
            }
        }
    });
}

/// Node-wide multiplexer for anonymous streams (one per node, built lazily on
/// the first open/accept). Keeps the stream endpoint bound for its lifetime.
pub struct AnonStreamHub {
    mux: Arc<StreamMux<HubCells>>,
    /// Direct handle to the cell backend for out-of-band operations
    /// (outbound-pool pre-warm) that must not ride the stream path.
    cells: Arc<HubCells>,
    /// Local producers have separate pools, repair and route-selection state.
    /// They reuse the hub's registration and authenticated receive demux.
    media_cells: Option<[CircuitCells; 4]>,
    _sender: Arc<AppSender>,
}

fn stream_config(me: [u8; 32], cells: &HubCells, mss: usize) -> Config {
    // The onion RTT is variable and relay queues can punish coarse bursts:
    // keep the first RTO above normal jitter, pace the sender, and keep an
    // explicit receive window instead of letting cwnd grow unbounded.
    //
    // The original 1-cell/ms pacer floor capped clean transfers at ~135 KiB/s.
    // After converting both stream and circuit pacing to small millisecond
    // batches, the autonomous embedded harness reliably moves 8 MiB over
    // published rendezvous with 4 MiB × batch64 × 50us. A later 10s RTO
    // floor proved too conservative for ranged pulls: with real SRTT around
    // 150-800ms, a single lost/black-holed hole parked workers for 10→20s
    // and looked like a stack-level stop-and-wait ceiling. Keep the circuit
    // defaults quick enough to repair holes before the content-layer idle
    // timer fires, while still overrideable for hostile WAN probes.
    let is_circuit = matches!(cells, HubCells::Circuit(_));
    let recv_window = match cells {
        // Must cover the path BDP with probe headroom or the advertised
        // window becomes the throughput cap: post-BBR-fix a single circuit
        // stream sustains ~12 MB/s at ~150-300ms live RTT (~2-3.6 MiB of
        // flight), and the 3x-BDP STARTUP probe brushed the old 4 MiB
        // ceiling. BBR's 2x-BDP steady cap keeps the standing queue small,
        // so the larger advert costs memory only when actually in flight.
        HubCells::Circuit(_) => env_u32(
            CIRCUIT_RECV_WINDOW_ENV,
            8 * 1024 * 1024,
            (64 * 1024) as u32,
            (16 * 1024 * 1024) as u32,
        ),
        HubCells::Anon(_) => (1024 * mss) as u32,
    };
    let init_rto_ms = if is_circuit {
        env_or_android_u64(
            CIRCUIT_INIT_RTO_MS_ENV,
            ANDROID_INIT_RTO_MS_PROP,
            2_000,
            1_000,
            120_000,
        )
    } else {
        12_000
    };
    let min_rto_ms = if is_circuit {
        env_or_android_u64(
            CIRCUIT_MIN_RTO_MS_ENV,
            ANDROID_MIN_RTO_MS_PROP,
            1_000,
            500,
            120_000,
        )
    } else {
        10_000
    };
    let max_rto_ms = if is_circuit {
        env_or_android_u64(
            CIRCUIT_MAX_RTO_MS_ENV,
            ANDROID_MAX_RTO_MS_PROP,
            10_000,
            min_rto_ms,
            300_000,
        )
    } else {
        60_000
    };
    let max_retransmits = if is_circuit {
        env_or_android_u32(
            CIRCUIT_MAX_RETRANSMITS_ENV,
            ANDROID_MAX_RETRANSMITS_PROP,
            5,
            1,
            30,
        )
    } else {
        15
    };
    let init_cwnd_mss = if is_circuit {
        env_or_android_usize(
            CIRCUIT_INIT_CWND_MSS_ENV,
            ANDROID_INIT_CWND_MSS_PROP,
            DEFAULT_CIRCUIT_INIT_CWND_MSS,
            1,
            MAX_CIRCUIT_INIT_CWND_MSS,
        )
    } else {
        32
    };
    let init_cwnd = ((init_cwnd_mss * mss).min(recv_window as usize)) as u32;
    let max_pacing_batch = if is_circuit {
        // Pacing uses millisecond ticks for scheduler realism, but on
        // Android the driver timer coalesces well past 1ms, so one batch
        // per wake quantizes the whole stream to batch/wake-interval
        // (64 cells / ~12.5ms real wake = ~1.6 MiB/s live phone ceiling).
        // 256 keeps a phone sender fed across coalesced wakes; the actual
        // wire burst stays bounded by the shared circuit DATA pacer's
        // token-bucket credit, not by this engine-side budget.
        env_or_android_u32(
            CIRCUIT_MAX_PACING_BATCH_ENV,
            ANDROID_MAX_PACING_BATCH_PROP,
            256,
            1,
            512,
        )
    } else {
        4
    };
    let debug_summary_ms = if is_circuit {
        env_or_android_u64(
            DEBUG_SUMMARY_MS_ENV,
            ANDROID_DEBUG_SUMMARY_MS_PROP,
            0,
            0,
            60_000,
        )
    } else {
        0
    };
    let loss_decrease_per_mille = if is_circuit { 750 } else { 500 };
    // BBR-lite queue shaping (see engine Config::bbr). Circuit-only and
    // default ON: the loss-free pinned circuit otherwise parks a full
    // receive window in sender-side queues (live srtt ~2.3s of pure
    // queueing), which slows RTO/loss detection and route failover.
    let bbr = is_circuit && env_or_android_u32(CIRCUIT_BBR_ENV, ANDROID_BBR_PROP, 1, 0, 1) == 1;
    // RACK loss detection (see CIRCUIT_RACK_ENV). The reorder floor
    // defaults high when this hub stripes DATA across routes: adaptation
    // alone pays a spurious-resend learning tax on the first flights.
    let rack = is_circuit && env_or_android_u32(CIRCUIT_RACK_ENV, ANDROID_RACK_PROP, 1, 0, 1) == 1;
    let stripe_active = match cells {
        HubCells::Circuit(c) => c.stripe_routes > 1,
        HubCells::Anon(_) => false,
    };
    let rack_reo_floor_ms = env_or_android_u32(
        CIRCUIT_RACK_REO_FLOOR_MS_ENV,
        ANDROID_RACK_REO_FLOOR_MS_PROP,
        if stripe_active {
            DEFAULT_STRIPE_RACK_REO_FLOOR_MS
        } else {
            0
        },
        0,
        60_000,
    );
    if is_circuit {
        let outbound_pool = match cells {
            HubCells::Circuit(c) => c.outbound_pool_target,
            HubCells::Anon(_) => 1,
        };
        let ack_pool = match cells {
            HubCells::Circuit(c) => c.ack_outbound_pool_target,
            HubCells::Anon(_) => 1,
        };
        let bulk_route_limit = match cells {
            HubCells::Circuit(c) => c.bulk_route_active_limit,
            HubCells::Anon(_) => 0,
        };
        diag_node(
            &me,
            &format!(
                "circuit cfg mss={mss} rwnd={recv_window} \
             init_cwnd={init_cwnd}({init_cwnd_mss}mss) \
             batch={max_pacing_batch} rto={init_rto_ms}/{min_rto_ms}/{max_rto_ms}ms \
             max_retx={max_retransmits} outbound_pool={outbound_pool} ack_pool={ack_pool} \
             bulk_route_active_limit={bulk_route_limit} \
             loss_beta={loss_decrease_per_mille}/1000 bbr={bbr} \
             rack={rack} rack_reo_floor={rack_reo_floor_ms}ms \
             debug_summary={debug_summary_ms}ms",
            ),
        );
    }
    Config {
        mss,
        init_rto_ms,
        min_rto_ms,
        max_rto_ms,
        handshake_rto_ms: 6_000,
        // On the pinned circuit path a no-ACK RTO usually means the
        // current stream/circuit went black-hole, not that a little more
        // exponential backoff will help. Fail fast and let the content layer
        // resume on a fresh stream instead of waiting ~2 minutes for its
        // payload-write idle timeout. The datagram path keeps the conservative
        // retry budget.
        max_retransmits,
        recv_window,
        init_cwnd,
        max_pacing_batch,
        rto_rewind_no_sack: is_circuit,
        loss_decrease_per_mille,
        bbr,
        // Every ACK consumes the same fixed-size circuit cell as DATA.
        // Cumulative ACKs can be
        // thinned without delaying loss signalling: gaps and duplicates
        // still ACK immediately, and the timer bounds tail latency.
        ack_every: if is_circuit {
            // A little more ACK traffic buys faster loss signalling and keeps
            // SACK state fresh during relay-queue drops.
            16
        } else {
            2
        },
        ack_delay_ms: 5,
        debug_summary_ms,
        // A completed circuit can lose its final ACK after local admission.
        // Keep a tiny receive/ACK responder for two maximum RTO intervals;
        // application EOF and engine buffers are released immediately.
        close_linger_ms: if is_circuit {
            max_rto_ms.saturating_mul(2)
        } else {
            0
        },
        rack,
        rack_reo_floor_ms,
        ..Config::default()
    }
}

impl AnonStreamHub {
    /// Build over a freshly-bound stream endpoint's `sender` + raw inbound
    /// datagram channel `msg_rx`. `me` = this node id. MUST be called inside the
    /// tokio runtime. Uses the pinned-circuit backend by default when an embedded
    /// node is present and a rendezvous relay is resolvable (override via
    /// `VEIL_ONION_STREAM_CIRCUIT`); otherwise the datagram path (no regression).
    pub fn new(me: [u8; 32], sender: AppSender, msg_rx: mpsc::Receiver<IncomingMessage>) -> Self {
        let sender = Arc::new(sender);
        let (in_tx, in_rx) = mpsc::channel(1024);

        // Try the pinned-circuit backend (explicit opt-in) + embedded; else datagram.
        let circuit_cells = if let Some(mode) = circuit_mode() {
            try_open_circuit(me, in_tx.clone(), mode)
        } else {
            None
        };

        let (cells, mss) = match circuit_cells {
            // Frame to the size this node ORIGINATES, not to the compile-time
            // ceiling. The hub exists before any circuit does and its pools
            // hold several, so the policy — not one circuit — is what the one
            // shared engine can be sized against. See `circuit_mss_for`.
            Some(c) => {
                spawn_anon_feed(msg_rx, in_tx, true);
                (
                    HubCells::Circuit(Box::new(c)),
                    circuit_mss_for(veil_anonymity::circuit_origin::choose_cell_bytes()),
                )
            }
            None => {
                // Datagram path (default / fallback): feed inbound from msg_rx.
                spawn_anon_feed(msg_rx, in_tx, false);
                let data_pace_interval = stream_data_pace_interval(false);
                diag_node(
                    &me,
                    &format!(
                        "datagram shared DATA pacer {}us",
                        data_pace_interval.as_micros()
                    ),
                );
                (
                    HubCells::Anon(AnonCells {
                        sender: sender.clone(),
                        data_pacer: Arc::new(StreamDataPacer::new(data_pace_interval)),
                    }),
                    DATAGRAM_MSS,
                )
            }
        };
        // Surface which backend engaged (desktop: stderr; phone: logcat).
        let backend = match &cells {
            HubCells::Circuit(c) => match c.mode {
                CircuitMode::PublishedRendezvous => "circuit mode — published rendezvous ads",
                CircuitMode::ValidationMinRouting => "circuit mode — validation min-routing",
            },
            HubCells::Anon(_) => "datagram path (no embedded node)",
        };
        diag_node(&me, backend);

        let cfg = stream_config(me, &cells, mss);
        let aliases = match &cells {
            HubCells::Circuit(c) => Arc::clone(&c.peer_aliases),
            HubCells::Anon(_) => veil_onion_stream::PeerAliases::default(),
        };
        let media_cells = match &cells {
            HubCells::Circuit(c) => Some([
                c.isolated_producer(LocalMediaPlane::Primary),
                c.isolated_producer(LocalMediaPlane::Secondary),
                c.isolated_producer(LocalMediaPlane::Screen),
                c.isolated_producer(LocalMediaPlane::Control),
            ]),
            HubCells::Anon(_) => None,
        };
        let cells = Arc::new(cells);
        let mux = Arc::new(StreamMux::new_with_aliases(
            me,
            Arc::clone(&cells),
            in_rx,
            cfg,
            aliases,
        ));
        AnonStreamHub {
            mux,
            cells,
            media_cells,
            _sender: sender,
        }
    }

    /// Open a stream to a peer (`dst` = its node id + stream-endpoint app id).
    pub fn open(&self, dst: Addr) -> OnionStream {
        self.mux.open(dst)
    }

    /// Accept the next inbound stream, or `None` if the transport closed.
    pub async fn accept(&self) -> Option<(OnionStream, Addr)> {
        self.mux.accept().await
    }

    /// Pre-warm the outbound circuit pool toward `dst_node` (no-op on the
    /// datagram backend). See `CircuitCells::warm_outbound` for why.
    pub async fn warm_outbound(&self, dst_node: [u8; 32]) {
        if let HubCells::Circuit(c) = self.cells.as_ref() {
            c.warm_outbound(dst_node).await;
        }
    }

    pub(crate) fn private_media_routes(
        &self,
        peer: [u8; 32],
        channel: u64,
        cipher: Arc<crate::media::MediaCipher>,
    ) -> Option<Arc<MediaRoutes>> {
        match self.cells.as_ref() {
            HubCells::Circuit(core) => Some(MediaRoutes::new(
                peer,
                channel,
                // A close cancels these producers and retires their circuits.
                // Sharing the hub's producers would close concurrent calls and
                // permanently disable fallback opening for subsequent calls.
                [
                    core.isolated_producer(LocalMediaPlane::Primary),
                    core.isolated_producer(LocalMediaPlane::Secondary),
                    core.isolated_producer(LocalMediaPlane::Screen),
                    core.isolated_producer(LocalMediaPlane::Control),
                ],
                cipher,
                Some(Arc::clone(&self._sender)),
            )),
            HubCells::Anon(_) => None,
        }
    }

    fn media_producer(&self, plane: LocalMediaPlane) -> Option<&CircuitCells> {
        let index = match plane {
            LocalMediaPlane::Primary => 0,
            LocalMediaPlane::Secondary => 1,
            LocalMediaPlane::Screen => 2,
            LocalMediaPlane::Control => 3,
        };
        self.media_cells.as_ref().map(|cells| &cells[index])
    }

    /// Warm only this local producer's pool. Construction is in the background
    /// and shares no opening debounce or route cache with the other producers.
    pub(crate) async fn media_open_channel(&self, peer: [u8; 32], plane: LocalMediaPlane) {
        if let Some(c) = self.media_producer(plane) {
            c.ensure_outbound_opening(peer, RouteClass::Bulk).await;
        }
    }

    /// Send one sealed media cell to `peer` (several RTP/RTCP packets may ride
    /// inside it — the caller folds them with `media::media_cell` before
    /// sealing, so the batch envelope is call content rather than something the
    /// path can read or rewrite). Returns `true` if it entered the first-hop TX
    /// queue, `false` if dropped (no route yet / stale route / `QueueFull` /
    /// datagram-fallback backend without a lossy path).
    pub(crate) async fn media_send_datagram(
        &self,
        peer: [u8; 32],
        plane: LocalMediaPlane,
        sealed: &SealedMediaCell,
    ) -> bool {
        if let Some(c) = self.media_producer(plane) {
            c.send_datagram(peer, sealed).await
        } else {
            false
        }
    }
}

#[cfg(all(test, feature = "test-low-difficulty"))]
pub(crate) struct CircuitStreamMuxForTest(StreamMux<HubCells>);

#[cfg(all(test, feature = "test-low-difficulty"))]
impl CircuitStreamMuxForTest {
    pub(crate) fn open(&self, peer: Addr) -> OnionStream {
        self.0.open(peer)
    }
    pub(crate) async fn accept(&self) -> Option<(OnionStream, Addr)> {
        self.0.accept().await
    }
}

#[cfg(all(test, feature = "test-low-difficulty"))]
pub(crate) fn circuit_stream_mux_for_test(me: [u8; 32]) -> CircuitStreamMuxForTest {
    let (in_tx, in_rx) = mpsc::channel(256);
    let cells = try_open_circuit(me, in_tx, CircuitMode::PublishedRendezvous).unwrap();
    let aliases = Arc::clone(&cells.peer_aliases);
    let mss = circuit_mss_for(veil_anonymity::circuit_origin::choose_cell_bytes());
    let cells = HubCells::Circuit(Box::new(cells));
    let cfg = stream_config(me, &cells, mss);
    CircuitStreamMuxForTest(StreamMux::new_with_aliases(
        me,
        Arc::new(cells),
        in_rx,
        cfg,
        aliases,
    ))
}

/// Open the pinned inbound stream circuit, register this node's cookie, and spawn
/// the inbound feed that turns `[sender_node 32][cell]` return cells into
/// (Addr, cell). Published mode uses this node's advertised rendezvous R;
/// validation mode uses the old auto-agreed test-net R. `None` (→ datagram
/// fallback) if not embedded.
fn try_open_circuit(
    me: [u8; 32],
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    mode: CircuitMode,
) -> Option<CircuitCells> {
    // Only available with an in-process embedded node; else datagram path.
    //
    // Prefer the services published by the SAME node id as this IPC handle.
    // A single global services slot works for one embedded node, but two
    // identities in one host process otherwise race: whichever node published
    // last would drive every pinned circuit. The fallback keeps the old
    // single-node behavior for hosts that have not published keyed services.
    let services = veil_node_runtime::embedded_services_for(&me).or_else(|| {
        let latest = veil_node_runtime::embedded_services()?;
        (latest.local_node_id() == me).then_some(latest)
    })?;
    // OUR cookie: the one our stream registration key may claim. R recomputes it
    // from `reg_pk` and refuses any other pairing, so this must not be derived
    // from the node id (see `onion_stream_local_cookie`).
    let cookie = services.onion_stream_local_cookie();
    let inbound_circuits: Arc<tokio::sync::Mutex<Vec<Arc<veil_node_runtime::DataCircuit>>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let outbound_circuits = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let stream_routes = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let stream_receivers = Arc::new(Mutex::new(HashMap::new()));
    let next_outbound_route = Arc::new(Mutex::new(HashMap::new()));
    let route_cooldowns = Arc::new(Mutex::new(HashMap::new()));
    let first_hop_cooldowns = Arc::new(Mutex::new(HashMap::new()));
    let outbound_opening = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let outbound_retry_after = Arc::new(Mutex::new(HashMap::new()));
    let outbound_expand_after = Arc::new(Mutex::new(HashMap::new()));
    let peer_tags: SharedPeerTags = Arc::new(Mutex::new(HashMap::new()));
    let outbound_peer_tags: SharedOutboundPeerTags = Arc::new(Mutex::new(HashMap::new()));
    let peer_aliases = veil_onion_stream::PeerAliases::default();
    let data_pace_interval = stream_data_pace_interval(true);
    let data_pacer = Arc::new(StreamDataPacer::new(data_pace_interval));
    let outbound_pool_target = env_or_android_usize(
        CIRCUIT_OUTBOUND_POOL_ENV,
        ANDROID_OUTBOUND_POOL_PROP,
        DEFAULT_CIRCUIT_OUTBOUND_POOL,
        1,
        MAX_CIRCUIT_OUTBOUND_POOL,
    );
    let ack_outbound_pool_target = env_or_android_usize(
        CIRCUIT_ACK_OUTBOUND_POOL_ENV,
        ANDROID_ACK_OUTBOUND_POOL_PROP,
        DEFAULT_CIRCUIT_ACK_OUTBOUND_POOL,
        1,
        MAX_CIRCUIT_OUTBOUND_POOL,
    )
    .min(outbound_pool_target);
    let ack_redundancy = env_or_android_usize(
        CIRCUIT_ACK_REDUNDANCY_ENV,
        ANDROID_ACK_REDUNDANCY_PROP,
        DEFAULT_CIRCUIT_ACK_REDUNDANCY,
        1,
        MAX_CIRCUIT_ACK_REDUNDANCY,
    );
    let bulk_route_active_limit = env_or_android_usize(
        CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT_ENV,
        ANDROID_BULK_ROUTE_ACTIVE_LIMIT_PROP,
        DEFAULT_CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT,
        0,
        MAX_CIRCUIT_BULK_ROUTE_ACTIVE_LIMIT,
    );
    let stripe_routes = env_or_android_usize(
        CIRCUIT_STRIPE_ROUTES_ENV,
        ANDROID_STRIPE_ROUTES_PROP,
        DEFAULT_CIRCUIT_STRIPE_ROUTES,
        1,
        MAX_CIRCUIT_OUTBOUND_POOL,
    )
    .min(outbound_pool_target);
    let activity = Arc::new(Mutex::new(Instant::now()));
    let inbound_activity = Arc::new(Mutex::new(Instant::now()));
    let reg_kp = Arc::new(services.onion_stream_registration_keypair());
    let epoch = Arc::new(AtomicU64::new(0));
    diag_node(
        &me,
        &format!(
            "circuit shared DATA pacer {}us outbound_pool={outbound_pool_target} ack_pool={ack_outbound_pool_target} ack_redundancy={ack_redundancy} bulk_route_active_limit={bulk_route_active_limit} stripe_routes={stripe_routes}",
            data_pace_interval.as_micros(),
        ),
    );
    // Open the circuit to R in the BACKGROUND (async relay-dir fetch + CircuitBuild
    // + ACK). Proactive (not lazy-on-send) so the RECEIVER is ready to take inbound
    // splices before it ever sends. Cells before it's up drop; the ARQ resends.
    //
    // Do NOT blindly rotate the pinned circuit by wall-clock time. Device traces
    // showed a 37 MB transfer running at ~1.7 MB/s until a timed refresh swapped
    // the rendezvous registration mid-stream; the sender kept pushing but the
    // receiver stopped advancing at ~54 %. Instead, refresh only after the whole
    // stream backend has been idle long enough that stale relay registrations are
    // more likely than in-flight cells.
    let circuit_slot = Arc::clone(&inbound_circuits);
    let services_bg = services.clone();
    let path_group = veil_node_runtime::LocalCircuitPathGroup::default();
    let path_group_bg = path_group.clone();
    let reg_kp_bg = Arc::clone(&reg_kp);
    let epoch_bg = Arc::clone(&epoch);
    let in_tx_bg = in_tx.clone();
    let activity_bg = Arc::clone(&activity);
    let inbound_activity_bg = Arc::clone(&inbound_activity);
    let peer_tags_bg = Arc::clone(&peer_tags);
    tokio::spawn(async move {
        // The proactive open fires at hub creation — which, on the RECEIVER, is the
        // accept loop starting right after node-arm, BEFORE any relay session is up
        // (observed on-device: connected=0 routing=3 -> NoRelays). warm only works
        // over connected relays, so RETRY with backoff until sessions establish and
        // a terminus R resolves. Cheap while connected=0 (the empty warm returns at
        // once); the loop ends on first success and the task dies with the runtime
        // on app exit, so an indefinite wait through a long pre-unlock idle is fine.
        let mut backoff_ms = 1_500u64;
        let mut attempt = 0u32;
        let mut generation = 0u64;
        // Consecutive short-pool early refreshes (see the unconfirmed-retry
        // gate in the poll loop below). Doubles the required generation age
        // per streak step so a relay that keeps failing confirmation can't
        // make the receiver storm re-register cycles; reset to 0 the moment
        // a cycle confirms its full relay set.
        let mut early_refresh_streak = 0u32;
        let mut attempted_relays = HashSet::new();
        let mut receive_health = HashMap::<_, InboundRouteHealth>::new();
        let splice_probe = [
            &cookie[..],
            veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC,
        ]
        .concat();
        let mut missing_relays: Option<HashSet<[u8; 32]>> = None;
        let mut session_repair_relays: Option<HashSet<[u8; 32]>> = None;
        let mut session_repair_backoff = InboundSessionRepairBackoff::default();
        let mut generation_opened_at = Instant::now();
        let mut last_registration_attempt_at;
        let mut last_heartbeat = generation_opened_at;
        let mut heartbeat_wait = circuit_heartbeat_wait();
        loop {
            attempt += 1;
            if session_repair_relays.is_some() {
                loop {
                    let sessions = services_bg
                        .session_tx_registry
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .live_registration_snapshot();
                    let now = Instant::now();
                    if session_repair_backoff.ready(now, &sessions) {
                        session_repair_backoff.attempted(now, sessions);
                        break;
                    }
                    tokio::time::sleep(CIRCUIT_REFRESH_POLL).await;
                }
            }
            let missing = missing_relays.take();
            let repair_targets = if let Some(stale) = &session_repair_relays {
                let healthy: HashSet<_> = circuit_slot
                    .lock()
                    .await
                    .iter()
                    .filter(|circuit| services_bg.data_circuit_session_current(circuit))
                    .filter_map(|circuit| circuit.relay_path().last().copied())
                    .collect();
                Some(
                    stale
                        .iter()
                        .copied()
                        .chain(services_bg.local_published_rendezvous_relays())
                        .chain(services_bg.pinned_rendezvous_relays())
                        .filter(|relay| stale.contains(relay) || !healthy.contains(relay))
                        .collect(),
                )
            } else {
                None
            };
            let targets = repair_targets.as_ref().or(missing.as_ref());
            use futures::StreamExt;
            let candidates = match inbound_relay_candidates(&services_bg, me, mode, targets) {
                Ok(candidates) => candidates.left_stream(),
                Err(_) if targets.is_some() => futures::stream::empty().right_stream(),
                Err(e) => {
                    if attempt == 1 || attempt.is_multiple_of(15) {
                        diag_node(&me, &format!("circuit open retry #{attempt}: {e:?}"));
                    }
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    backoff_ms = backoff_ms.saturating_mul(2).min(8_000);
                    continue;
                }
            };
            let mut tried_relays = HashSet::new();
            let results = confirm_inbound_candidates(
                candidates,
                |relay| {
                    tried_relays.extend(relay);
                    let services = services_bg.clone();
                    let reg_kp = Arc::clone(&reg_kp_bg);
                    let epoch = Arc::clone(&epoch_bg);
                    let paths = path_group_bg.clone();
                    let in_tx = in_tx_bg.clone();
                    let activity = Arc::clone(&activity_bg);
                    let inbound_activity = Arc::clone(&inbound_activity_bg);
                    let peer_tags = Arc::clone(&peer_tags_bg);
                    async move {
                        let opened = match relay {
                            Some(relay) => services.open_stream_circuit_to_rendezvous_relay_in_group(
                                relay, &reg_kp, &epoch, CIRCUIT_HOPS, Some(&paths),
                            ).await,
                            None => services.open_stream_circuit_auto(&reg_kp, &epoch).await,
                        };
                        let (candidate, recv_rx) = match opened {
                            Ok(opened) => opened,
                            Err(error) => {
                                let message = format!("inbound stream circuit open failed: {error:?}");
                                if matches!(error,
                                    veil_types::AnonOnionSendError::NoRelays |
                                    veil_types::AnonOnionSendError::NoRendezvous)
                                {
                                    diag_node_debug(&me, &message);
                                } else {
                                    diag_node(&me, &message);
                                }
                                return None;
                            }
                        };
                        let health = InboundRouteHealth::new();
                        tokio::spawn(run_circuit_feed(
                            services.clone(), recv_rx, in_tx, Some(activity), Some(inbound_activity),
                            peer_tags, Some(candidate.confirmed_flag()),
                            CircuitFeedMode::PublishedStream(Arc::clone(&health.received)),
                        ));
                        Some((relay, candidate, health))
                    }
                },
                |opened| {
                    let services = services_bg.clone();
                    async move {
                        let (relay, candidate, health) = opened?;
                        let candidate = Arc::new(candidate);
                        if !confirm_circuit_with_probe(&services, &candidate, &cookie).await
                            || !services.data_circuit_session_current(&candidate)
                        {
                            if let Some(relay) = relay {
                                diag_node(&me, &format!(
                                    "inbound circuit not confirmed on current session at R={} — keeping receive sink for grace",
                                    short_node(&relay),
                                ));
                            }
                            retire_circuits_later(&services, vec![candidate]);
                            return None;
                        }
                        if let Some(relay) = relay
                            && !services.publish_stream_rendezvous_ad(relay, cookie)
                        {
                            diag_node(&me, &format!(
                                "inbound circuit confirmed without a publisher slot at R={}",
                                short_node(&relay),
                            ));
                        }
                        Some((relay, candidate, health))
                    }
                },
            ).await;
            let mut confirmed = Vec::with_capacity(results.len());
            let mut confirmed_relays = Vec::with_capacity(results.len());
            for (relay, candidate, health) in results.into_iter().flatten() {
                if let Some(relay) = relay {
                    confirmed_relays.push(relay);
                }
                receive_health.insert(inbound_route_key(&candidate), health);
                confirmed.push(candidate);
            }

            // A failed targeted repair must return to the maintenance loop so
            // the healthy circuits still receive keepalives during backoff.
            if confirmed.is_empty() && targets.is_none() {
                if attempt == 1 || attempt.is_multiple_of(15) {
                    diag_node(
                        &me,
                        &format!("circuit confirmation timed out on attempt #{attempt}"),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                backoff_ms = backoff_ms.saturating_mul(2).min(8_000);
                continue;
            }

            if let Some(missing) = &missing {
                // A failed attempt is not a reason to stop maintaining the
                // rest of the pool. Defer another attempt at these relays to
                // the regular unconfirmed-registration schedule.
                attempted_relays.extend(missing);
            } else if session_repair_relays.take().is_none() {
                attempted_relays.clear();
            }
            attempted_relays.extend(tried_relays);
            let (retired, live_relays) = {
                // MERGE the freshly confirmed circuits into the slot instead of
                // replacing it wholesale (device-verified 2026-07-06): on a
                // lossy WAN one refresh cycle often confirms only a SUBSET of
                // the pool target (1 of 3 was typical against the production
                // seeds). A blind replace then DROPPED still-live confirmed
                // registrations, so the receiver's reachable relay set jumped
                // around every cycle (R=[c92]→R=[3d]→…) and a sender's
                // circuit pool never kept a stable route — mid-transfer
                // resets plus relay cooldowns chasing a moving target.
                // Keep healthy registrations unless this cycle replaces
                // their terminus; a closed carrier has no usable receive path.
                let confirmed_termini: std::collections::HashSet<[u8; 32]> = confirmed
                    .iter()
                    .filter_map(|c| c.relay_path().last().copied())
                    .collect();
                let mut slot = circuit_slot.lock().await;
                let mut retired: Vec<Arc<veil_node_runtime::DataCircuit>> = Vec::new();
                let mut next: Vec<Arc<veil_node_runtime::DataCircuit>> = Vec::new();
                for old in slot.drain(..) {
                    if !services_bg.data_circuit_session_current(&old)
                        || old
                            .relay_path()
                            .last()
                            .is_some_and(|r| confirmed_termini.contains(r))
                    {
                        retired.push(old);
                    } else {
                        next.push(old);
                    }
                }
                next.extend(confirmed);
                let live_relays: HashSet<_> = next
                    .iter()
                    .filter_map(|circuit| circuit.relay_path().last().copied())
                    .collect();
                *slot = next;
                (retired, live_relays)
            };
            let unconfirmed_relay_count = attempted_relays.difference(&live_relays).count();
            last_registration_attempt_at = Instant::now();
            if missing.is_none() {
                generation_opened_at = last_registration_attempt_at;
                last_heartbeat = generation_opened_at;
                heartbeat_wait = circuit_heartbeat_wait();
                generation += 1;
            }
            backoff_ms = 1_500;
            if unconfirmed_relay_count == 0 {
                early_refresh_streak = 0;
            }
            let relay_suffix = if confirmed_relays.is_empty() {
                String::new()
            } else {
                format!(
                    " R=[{}]",
                    confirmed_relays
                        .iter()
                        .map(short_node)
                        .collect::<Vec<_>>()
                        .join(",")
                )
            };
            if missing.is_some() {
                if !confirmed_relays.is_empty() {
                    diag_node(
                        &me,
                        &format!(
                            "PINNED CIRCUIT added {} registration(s){relay_suffix}",
                            confirmed_relays.len()
                        ),
                    );
                }
            } else if generation == 1 {
                diag_node(
                    &me,
                    &format!(
                        "PINNED CIRCUIT opened ({mode:?}, {} registration(s), after {attempt} tries){relay_suffix}",
                        circuit_slot.lock().await.len()
                    ),
                );
            } else {
                diag_node(
                    &me,
                    &format!(
                        "PINNED CIRCUIT refreshed ({mode:?}, {} registration(s), generation {generation}){relay_suffix}",
                        circuit_slot.lock().await.len()
                    ),
                );
            }

            for circuit in &retired {
                receive_health.remove(&inbound_route_key(circuit));
            }
            retire_circuits_later(&services_bg, retired);

            loop {
                tokio::time::sleep(CIRCUIT_REFRESH_POLL).await;
                let now = Instant::now();
                let heartbeat_due = now.saturating_duration_since(last_heartbeat) >= heartbeat_wait;
                let active =
                    circuit_idle_for(&activity_bg) < CIRCUIT_INBOUND_STARVATION_SEND_RECENT;
                if mode == CircuitMode::PublishedRendezvous {
                    let snapshot = circuit_slot.lock().await.clone();
                    let sessions = services_bg
                        .session_tx_registry
                        .read()
                        .unwrap_or_else(|p| p.into_inner())
                        .live_registration_snapshot();
                    let mut probed = HashSet::new();
                    let registrations: Vec<_> = snapshot
                        .iter()
                        .filter_map(|c| {
                            c.relay_path().last().copied().map(|relay| {
                                let current = services_bg.data_circuit_session_current(c);
                                let responsive = current
                                    && receive_health.get_mut(&inbound_route_key(c)).is_none_or(
                                        |health| {
                                            health.poll(now, heartbeat_due && active, || {
                                                if services_bg
                                                    .send_circuit_cell(c, &splice_probe)
                                                    .is_ok()
                                                {
                                                    probed.insert(inbound_route_key(c));
                                                    true
                                                } else {
                                                    false
                                                }
                                            })
                                        },
                                    );
                                (relay, responsive)
                            })
                        })
                        .collect();
                    let published: Vec<_> = registrations
                        .iter()
                        .filter_map(|&(relay, current)| current.then_some(relay))
                        .collect();
                    services_bg.reconcile_stream_rendezvous_ads(cookie, &published);
                    if heartbeat_due {
                        for circuit in &snapshot {
                            if !probed.contains(&inbound_route_key(circuit)) {
                                services_bg.keep_published_receive_circuit_alive(circuit);
                            }
                        }
                    }
                    let stale = inbound_session_repair_relays(
                        registrations,
                        session_repair_backoff.ready(now, &sessions),
                    );
                    if !stale.is_empty() {
                        diag_node(
                            &me,
                            &format!(
                                "{} inbound registration(s) lost their carrier or stopped answering — repairing affected relays",
                                stale.len(),
                            ),
                        );
                        session_repair_relays = Some(stale);
                        break;
                    }
                }
                // Keepalive: send a forward heartbeat UP each confirmed inbound
                // circuit so its first-hop TCP session (and every hop's socket
                // along the path) stays warm. Without it an idle receiver's
                // socket dies and the relay's downstream introduce push queues
                // behind a dead TCP until the receiver next transmits — the
                // on-device delivery stalls. Snapshot the Arcs so the (sync)
                // sends don't hold the slot lock; a QueueFull/NoRelays here is
                // harmless under backpressure. Known session losses are
                // repaired above without waiting for hub-wide idle.
                if heartbeat_due {
                    last_heartbeat = now;
                    heartbeat_wait = circuit_heartbeat_wait();
                    if mode == CircuitMode::ValidationMinRouting {
                        for circ in circuit_slot.lock().await.clone() {
                            let _ = services_bg.send_circuit_cell(
                                &circ,
                                veil_anonymity::circuit_data::CIRCUIT_HEARTBEAT_MAGIC,
                            );
                        }
                    }
                }
                let generation_age = now.saturating_duration_since(generation_opened_at);
                let idle_for = circuit_idle_for(&activity_bg);
                if mode == CircuitMode::PublishedRendezvous
                    && generation_age >= CIRCUIT_PUBLISHED_RELAY_EXPAND_AFTER
                    && idle_for >= CIRCUIT_PUBLISHED_RELAY_EXPAND_AFTER
                {
                    let mut wanted = services_bg.local_published_rendezvous_relays();
                    retain_stream_circuit_relays(&services_bg, &mut wanted);
                    let expansion =
                        untried_inbound_relays(&wanted, &attempted_relays, &live_relays);
                    if !expansion.is_empty() {
                        diag_node(
                            &me,
                            "new published rendezvous relay — expanding inbound circuits",
                        );
                        missing_relays = Some(expansion);
                        break;
                    }
                }
                // A relay that failed confirmation outright (no ACK, no probe
                // echo) has no live binding from this cycle; its previous
                // binding survives at most the registry TTL while its ad stays
                // published. Re-run the register cycle early. Deliberately NOT
                // gated on idle: a short pool is exactly what makes transfers
                // crawl, and retrying transfers keep the circuit busy — an
                // idle gate here was a livelock (pool sat at 1/3 for tens of
                // minutes under load, device-observed 2026-07-06). Rotation is
                // safe mid-transfer because the refresh cycle MERGES: still-
                // live confirmed circuits stay in the slot and every feed
                // lands in the same in_tx. Anti-storm: the required age
                // doubles per consecutive early refresh (30s → 60s → 120s →
                // 240s, capped by the 300s idle-refresh ceiling) and resets
                // once a cycle confirms the full set.
                let unconfirmed_retry_after = CIRCUIT_UNCONFIRMED_RETRY_AFTER
                    .saturating_mul(1u32 << early_refresh_streak.min(4))
                    .min(CIRCUIT_IDLE_REFRESH_AFTER);
                if unconfirmed_relay_count > 0
                    && now.saturating_duration_since(last_registration_attempt_at)
                        >= unconfirmed_retry_after
                {
                    early_refresh_streak = early_refresh_streak.saturating_add(1);
                    diag_node(
                        &me,
                        &format!(
                            "{unconfirmed_relay_count} relay registration(s) unconfirmed — early refresh to re-register (streak {early_refresh_streak}, next after {}s)",
                            unconfirmed_retry_after.as_secs()
                        ),
                    );
                    missing_relays =
                        Some(attempted_relays.difference(&live_relays).copied().collect());
                    break;
                }
                // Inbound starvation: we are actively sending stream cells
                // (idle_for is fresh — and sends are what keep it fresh) yet
                // NOTHING has been received hub-wide for the whole starvation
                // window. The relay→us return legs are dead even though every
                // registration is "confirmed", and the idle-refresh below can
                // never fire because our own retries keep resetting idle_for
                // (bench-reproduced 2026-07-06 after a long netem window; the
                // live 14:00 incident needed manual client restarts for
                // exactly this state). Rebuild + re-register the generation.
                let inbound_idle = circuit_idle_for(&inbound_activity_bg);
                if generation_age >= CIRCUIT_INBOUND_STARVATION_AFTER
                    && inbound_idle >= CIRCUIT_INBOUND_STARVATION_AFTER
                    && idle_for < CIRCUIT_INBOUND_STARVATION_SEND_RECENT
                {
                    diag_node(
                        &me,
                        &format!(
                            "inbound starvation: sending (last send/recv {}s ago) but nothing received for {}s — rebuilding inbound circuits",
                            idle_for.as_secs(),
                            inbound_idle.as_secs()
                        ),
                    );
                    break;
                }
                if generation_age >= CIRCUIT_IDLE_REFRESH_AFTER
                    && idle_for >= CIRCUIT_IDLE_REFRESH_AFTER
                {
                    diag_node(
                        &me,
                        &format!(
                            "inbound circuit idle for {}s — refreshing",
                            idle_for.as_secs()
                        ),
                    );
                    break;
                }
            }
        }
    });
    Some(CircuitCells {
        producer_owner: None,
        path_group,
        local_datagram_lane: veil_proto::priority::INTERACTIVE,
        // An outbound setup/probe must not replace our advertised inbound
        // cookie at the same rendezvous relay. Independent candidate keys also
        // keep concurrent opens from redirecting one another's probe echoes.
        private_outbound_registration: true,
        services,
        me,
        mode,
        reg_kp,
        epoch,
        in_tx,
        activity,
        inbound_activity,
        inbound_circuits,
        outbound_circuits,
        stream_routes,
        stream_receivers,
        next_outbound_route,
        selection_misses: Arc::new(AtomicU64::new(0)),
        route_cooldowns,
        first_hop_cooldowns,
        bulk_shed_marks: Arc::new(Mutex::new(HashMap::new())),
        outbound_opening,
        outbound_retry_after,
        outbound_expand_after,
        data_pacer,
        outbound_pool_target,
        ack_outbound_pool_target,
        ack_redundancy,
        ack_dup_sent: Arc::new(AtomicU64::new(0)),
        bulk_route_active_limit,
        stripe_routes,
        stripe_rr: Arc::new(AtomicU64::new(0)),
        peer_tags,
        outbound_peer_tags,
        peer_aliases,
    })
}

struct OutboundRegistration {
    keypair: Arc<veil_crypto::GeneratedKeyPair>,
    epoch: Arc<AtomicU64>,
    cookie: [u8; COOKIE_LEN],
}

impl Drop for OutboundRegistration {
    fn drop(&mut self) {
        // Fresh registration keys are needed only for setup, not for DATA.
        // Shared hub keys stay owned by their backend; erase an exclusive one.
        if let Some(keypair) = Arc::get_mut(&mut self.keypair) {
            use zeroize::Zeroize;
            keypair.private_key.zeroize();
        }
    }
}

fn outbound_registration(
    shared_key: &Arc<veil_crypto::GeneratedKeyPair>,
    shared_epoch: &Arc<AtomicU64>,
    private: bool,
) -> Result<OutboundRegistration, String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let (keypair, epoch) = if private {
        (
            Arc::new(veil_crypto::generate_keypair(
                veil_types::SignatureAlgorithm::Ed25519,
            )),
            Arc::new(AtomicU64::new(0)),
        )
    } else {
        (Arc::clone(shared_key), Arc::clone(shared_epoch))
    };
    let public_key: [u8; 32] = STANDARD
        .decode(&keypair.public_key)
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(|| "invalid outbound registration public key".to_string())?;
    let cookie = veil_anonymity::circuit_register::cookie_for_reg_pk(&public_key);
    Ok(OutboundRegistration {
        keypair,
        epoch,
        cookie,
    })
}

fn inbound_route_key(circuit: &veil_node_runtime::DataCircuit) -> ([u8; 32], u32) {
    (circuit.first_hop(), circuit.origin_circuit_id())
}

struct InboundRouteHealth {
    received: Arc<Mutex<Instant>>,
    pending: Option<(Instant, u8)>,
}

impl InboundRouteHealth {
    fn new() -> Self {
        Self {
            received: Arc::new(Mutex::new(Instant::now())),
            pending: None,
        }
    }

    fn poll(&mut self, now: Instant, start_probe: bool, send: impl FnOnce() -> bool) -> bool {
        let last = *self.received.lock().unwrap_or_else(|p| p.into_inner());
        if self.pending.is_some_and(|(sent, _)| last >= sent) {
            self.pending = None;
        }
        let attempts = match self.pending {
            Some((sent, _)) if now.saturating_duration_since(sent) < CIRCUIT_CONFIRM_TIMEOUT => {
                return true;
            }
            Some((_, 2)) => return false,
            Some((_, attempts)) => attempts,
            None if start_probe
                && now.saturating_duration_since(last) >= CIRCUIT_INBOUND_STARVATION_AFTER / 2 =>
            {
                0
            }
            None => return true,
        };
        // A full local queue says nothing about the remote splice. Retry
        // admission on the next poll without charging a missing reply.
        if send() {
            self.pending = Some((now, attempts + 1));
        }
        true
    }
}

fn untried_inbound_relays(
    published: &[[u8; 32]],
    attempted: &HashSet<[u8; 32]>,
    live: &HashSet<[u8; 32]>,
) -> HashSet<[u8; 32]> {
    // A failed open or confirmation remains a retry on the original schedule.
    // A new relay can replace an existing one without changing the set size.
    published
        .iter()
        .copied()
        .filter(|relay| !attempted.contains(relay) && !live.contains(relay))
        .collect()
}

/// A receive-anonymous/mailbox peer need not hold relay circuit state. Do not
/// repeatedly rebuild a healthy stream pool to cover a publisher whose
/// authenticated handshake explicitly says it cannot carry onion circuits.
/// Unknown remote relays remain candidates: their directory is resolved by
/// normal circuit opening, without requiring a direct session first.
fn retain_stream_circuit_relays(
    services: &veil_node_runtime::NodeServices,
    relays: &mut Vec<[u8; 32]>,
) {
    let flags = services
        .dispatcher
        .crypto
        .peer_cap_flags
        .read()
        .unwrap_or_else(|p| p.into_inner());
    relays.retain(|relay| {
        flags
            .get(relay)
            .is_none_or(|f| f & veil_proto::session::cap_flags::ANONYMITY_RELAY != 0)
    });
}

const MAX_CONCURRENT_INBOUND_CONFIRMATIONS: usize =
    veil_anonymity::rendezvous::MAX_RENDEZVOUS_AD_SLOTS as usize;

fn with_discovered_relays<C>(
    known: Vec<C>,
    lookup: impl std::future::Future<Output = Vec<C>>,
) -> impl futures::Stream<Item = C> {
    use futures::StreamExt;
    futures::stream::iter(known)
        .chain(futures::stream::once(lookup).flat_map(futures::stream::iter))
}

/// Open, activate and confirm each candidate independently. A ready path
/// can receive and advertise while a neighbour still warms its directory.
async fn confirm_inbound_candidates<C, S, R, F, G>(
    candidates: impl futures::Stream<Item = C>,
    mut open: impl FnMut(C) -> F,
    confirm: impl Fn(S) -> G,
) -> Vec<R>
where
    F: std::future::Future<Output = S>,
    G: std::future::Future<Output = R>,
{
    use futures::StreamExt;
    let confirm = &confirm;
    let confirmations = candidates
        .enumerate()
        .map(|(index, candidate)| {
            let opening = open(candidate);
            async move { (index, confirm(opening.await).await) }
        })
        .buffer_unordered(MAX_CONCURRENT_INBOUND_CONFIRMATIONS);
    futures::pin_mut!(confirmations);
    let mut results = Vec::new();
    while let Some(result) = confirmations.next().await {
        results.push(result);
    }
    results.sort_unstable_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// Retry failed repair on an unchanged carrier set at most every 30 seconds.
/// A newly admitted session is new capacity: never make reconnect pay the
/// cooldown consumed by an attempt on the previous (possibly dying) sessions.
#[derive(Default)]
struct InboundSessionRepairBackoff {
    retry_at: Option<Instant>,
    attempted_sessions: Vec<([u8; 32], u64)>,
}

impl InboundSessionRepairBackoff {
    fn ready(&self, now: Instant, sessions: &[([u8; 32], u64)]) -> bool {
        !sessions.is_empty()
            && (self.retry_at.is_none_or(|deadline| now >= deadline)
                || sessions
                    .iter()
                    .any(|entry| !self.attempted_sessions.contains(entry)))
    }

    fn attempted(&mut self, now: Instant, sessions: Vec<([u8; 32], u64)>) {
        self.retry_at = Some(now + CIRCUIT_UNCONFIRMED_RETRY_AFTER);
        self.attempted_sessions = sessions;
    }
}

/// Known session loss warrants repair even while other streams keep the hub
/// active. No healthy terminus should be rotated merely to repair its neighbour.
fn inbound_session_repair_relays(
    circuits: impl IntoIterator<Item = ([u8; 32], bool)>,
    attempt_allowed: bool,
) -> HashSet<[u8; 32]> {
    if !attempt_allowed {
        return HashSet::new();
    }
    circuits
        .into_iter()
        .filter_map(|(relay, current)| (!current).then_some(relay))
        .collect()
}

fn inbound_relay_candidates<'a>(
    services: &'a veil_node_runtime::NodeServices,
    me: [u8; 32],
    mode: CircuitMode,
    target_relays: Option<&HashSet<[u8; 32]>>,
) -> Result<impl futures::Stream<Item = Option<[u8; 32]>> + 'a, veil_types::AnonOnionSendError> {
    use veil_types::AnonOnionSendError;
    let known = match mode {
        CircuitMode::ValidationMinRouting => vec![None],
        CircuitMode::PublishedRendezvous => {
            // A self-ad lookup cannot create an onion first hop when every
            // connected peer explicitly declines circuit transit. Unknown
            // capabilities remain eligible, just as for remote rendezvous R;
            // a newly admitted/updated peer is rechecked on the next attempt.
            let mut carriers = services
                .session_tx_registry
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .peer_ids();
            retain_stream_circuit_relays(services, &mut carriers);
            if carriers.is_empty() {
                return Err(AnonOnionSendError::NoRelays);
            }
            // Repair and expansion already know the affected termini. Open
            // only those bindings without rotating the rest of the pool or
            // waiting for a self-address DHT lookup.
            let mut relays: Vec<_> = if let Some(targets) = target_relays {
                targets.iter().copied().collect()
            } else {
                services.local_published_rendezvous_relays()
            };
            for relay in services
                .pinned_rendezvous_relays()
                .into_iter()
                .filter(|_| target_relays.is_none())
            {
                if !relays.contains(&relay) {
                    relays.push(relay);
                }
            }
            retain_stream_circuit_relays(services, &mut relays);
            relays.into_iter().map(Some).collect::<Vec<_>>()
        }
    };
    let discover = target_relays.is_none() && mode == CircuitMode::PublishedRendezvous;
    let known_relays: HashSet<_> = known.iter().flatten().copied().collect();
    Ok(with_discovered_relays(known, async move {
        if !discover {
            return Vec::new();
        }
        let mut extra = services
            .resolve_stream_rendezvous_relays(me)
            .await
            .unwrap_or_default();
        retain_stream_circuit_relays(services, &mut extra);
        extra
            .into_iter()
            .filter(|relay| !known_relays.contains(relay))
            .map(Some)
            .collect()
    }))
}

/// A cancelled/failed unpublished file candidate keeps the existing receive
/// grace; an isolated producer's own lifetime guard retires it immediately.
struct PendingOutboundCircuit {
    services: veil_node_runtime::NodeServices,
    candidate: Arc<veil_node_runtime::DataCircuit>,
    lifetime: Option<Arc<ProducerCircuit>>,
    retire_on_drop: bool,
}

impl Drop for PendingOutboundCircuit {
    fn drop(&mut self) {
        if self.retire_on_drop && self.lifetime.is_none() {
            retire_circuits_later(&self.services, vec![Arc::clone(&self.candidate)]);
        }
    }
}

// One silent candidate must leave capacity for an alternative, including a
// single-route media producer. The batch stops once the pool target is published.
const MAX_CONCURRENT_OUTBOUND_ATTEMPTS: usize = 2;

fn outbound_attempts<C, R, F>(
    candidates: Vec<C>,
    prepare: impl FnMut(C) -> F,
) -> impl futures::Stream<Item = R>
where
    F: std::future::Future<Output = R>,
{
    use futures::StreamExt;
    futures::stream::iter(candidates)
        .map(prepare)
        .buffer_unordered(MAX_CONCURRENT_OUTBOUND_ATTEMPTS)
}

/// Resolve the current peer binding and prepare its pool. Returns the number
/// of skipped/reused routes, so a stronger joined request can revisit them.
// Circuit construction owns one coherent snapshot of the hub's shared state;
// grouping these handles would only move, rather than reduce, the coupling.
#[allow(clippy::too_many_arguments)]
async fn open_outbound_circuit(
    services: veil_node_runtime::NodeServices,
    dst_node: [u8; 32],
    me: [u8; 32],
    reg_kp: Arc<veil_crypto::GeneratedKeyPair>,
    epoch: Arc<AtomicU64>,
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    activity: Arc<Mutex<Instant>>,
    inbound_activity: Arc<Mutex<Instant>>,
    outbound_circuits: Arc<tokio::sync::Mutex<OutboundCircuitPool>>,
    peer_tags: SharedPeerTags,
    outbound_peer_tags: SharedOutboundPeerTags,
    peer_aliases: veil_onion_stream::PeerAliases,
    route_cooldowns: RouteCooldowns,
    first_hop_cooldowns: FirstHopCooldowns,
    pool_target: usize,
    intent: PoolOpenIntent,
    represented_rendezvous: HashSet<[u8; 32]>,
    private_registration: bool,
    path_group: veil_node_runtime::LocalCircuitPathGroup,
    producer_owner: Option<Arc<ProducerCircuitOwner>>,
) -> Result<usize, String> {
    let desired_pool_target = pool_target.clamp(1, MAX_CIRCUIT_OUTBOUND_POOL);
    let resolve_started = Instant::now();
    let mut ads = services
        .resolve_stream_rendezvous_ads(dst_node)
        .await
        .map_err(|e| format!("resolve receiver ads: {e:?}"))?;
    let resolve_ms = resolve_started.elapsed().as_millis();
    let resolved_ads = ads.len();
    // The receiver's plain ad space carries two classes: MAILBOX ads under the
    // node_id-derived cookie the rendezvous-recipient task publishes, and the
    // onion-stream ads the receiver publishes once a receive circuit is
    // confirmed. Only the second class names a cookie R will splice, and its
    // value is NOT derivable from the node id — it is the cookie the receiver's
    // registration key may claim (R refuses any other pairing). So identify the
    // stream ads by ELIMINATION and take the cookie from the ad itself.
    //
    // There is deliberately NO fall back to the mailbox ads: addressing a cell
    // to a mailbox cookie cannot splice — R holds it in the session-keyed
    // registry, not the circuit one — so a "fallback" pool only spends circuits
    // and confirmation timeouts on routes that can never carry a byte. Failing
    // here hands the message to the mailbox path instead, which is where it was
    // going to end up anyway.
    let mailbox_cookie = veil_node_runtime::NodeServices::mailbox_rendezvous_cookie(&dst_node);
    // Under a DEVICE address the mailbox ads carry the IDENTITY's cookie, and
    // every stream answer is addressed to the opener's device.
    let identity_mailbox_cookie = services
        .identity_of_device_local(&dst_node)
        .map(|identity| veil_node_runtime::NodeServices::mailbox_rendezvous_cookie(&identity));
    let stream_ads = ads
        .iter()
        .filter(|ad| {
            ad.auth_cookie != mailbox_cookie && Some(ad.auth_cookie) != identity_mailbox_cookie
        })
        .cloned()
        .collect::<Vec<_>>();
    if stream_ads.is_empty() {
        diag_node(
            &me,
            &format!(
                "outbound stream rendezvous miss for {}: none of {} ad(s) carries a stream cookie (mailbox cookie={})",
                short_node(&dst_node),
                resolved_ads,
                short_cookie(&mailbox_cookie),
            ),
        );
        return Err("resolve receiver ads: no stream rendezvous ad".to_string());
    }
    ads = stream_ads;
    let before_fresh_filter = ads.len();
    // Stream rendezvous ads are published one relay at a time, so their
    // valid_from timestamps can legitimately differ by a few seconds on a cold
    // phone or during refresh. A tiny skew window can reduce an otherwise
    // healthy outbound pool from 3/3 to 2/3 before we even attempt the third
    // route. Keep the stale-ad filter, but allow modest publication skew; older
    // receive circuits are retained for CIRCUIT_RETIRE_GRACE to protect
    // in-flight streams.
    let preferred = preferred_rendezvous_prefixes();
    if !preferred.is_empty() {
        let before = ads
            .iter()
            .map(|ad| short_node(&ad.rendezvous_node_id))
            .collect::<Vec<_>>()
            .join(",");
        let mut indexed = ads.into_iter().enumerate().collect::<Vec<_>>();
        indexed.sort_by_key(|(index, ad)| {
            (
                rendezvous_preference_rank(&ad.rendezvous_node_id, &preferred),
                *index,
            )
        });
        ads = indexed.into_iter().map(|(_, ad)| ad).collect();
        let after = ads
            .iter()
            .map(|ad| short_node(&ad.rendezvous_node_id))
            .collect::<Vec<_>>()
            .join(",");
        diag_node(
            &me,
            &format!(
                "outbound rendezvous preference for {} prefixes={} order {} -> {}",
                short_node(&dst_node),
                preferred.join(","),
                before,
                after
            ),
        );
    }

    let before_rank = ads
        .iter()
        .map(|ad| {
            format!(
                "{}:{}/{}",
                short_node(&ad.rendezvous_node_id),
                ad.valid_from_unix,
                ad.valid_until_unix
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    rank_stream_rendezvous_ads(&mut ads, &preferred);
    let mut ranked_ads = ads;
    let after_rank = ranked_ads
        .iter()
        .map(|ad| {
            format!(
                "{}:{}/{}",
                short_node(&ad.rendezvous_node_id),
                ad.valid_from_unix,
                ad.valid_until_unix
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    diag_node(
        &me,
        &format!(
            "outbound rendezvous rank for {} order {} -> {}",
            short_node(&dst_node),
            before_rank,
            after_rank
        ),
    );

    let before_dedup = ranked_ads.len();
    let mut seen_relays = HashSet::new();
    ranked_ads.retain(|ad| seen_relays.insert(ad.rendezvous_node_id));
    if ranked_ads.is_empty() {
        return Err("open to receiver ad: no unique receiver rendezvous ad".to_string());
    }
    if before_dedup != ranked_ads.len() {
        diag_node(
            &me,
            &format!(
                "outbound rendezvous dedup for {} ads {}->{}",
                short_node(&dst_node),
                before_dedup,
                ranked_ads.len()
            ),
        );
    }
    let before_cooldown = ranked_ads.len();
    let cooldown_now = Instant::now();
    let cooled_relays = {
        let mut cooldowns = route_cooldowns.lock().unwrap_or_else(|p| p.into_inner());
        cooldowns.retain(|_, until| *until > cooldown_now);
        cooldowns.clone()
    };
    let cooled_first_hops = {
        let mut cooldowns = first_hop_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        cooldowns.retain(|_, until| *until > cooldown_now);
        cooldowns.clone()
    };
    let uncooled_ads = ranked_ads
        .iter()
        .filter(|ad| {
            cooled_relays
                .get(&ad.rendezvous_node_id)
                .is_none_or(|until| *until <= cooldown_now)
        })
        .cloned()
        .collect::<Vec<_>>();
    if !uncooled_ads.is_empty() || intent == PoolOpenIntent::Expand {
        ranked_ads = uncooled_ads;
    }
    if before_cooldown != ranked_ads.len() {
        diag_node(
            &me,
            &format!(
                "outbound rendezvous cooldown filter for {} ads {}->{}",
                short_node(&dst_node),
                before_cooldown,
                ranked_ads.len()
            ),
        );
    }
    let mut skipped_count = 0;
    if intent == PoolOpenIntent::Expand {
        // Throughput shedding needs a DIFFERENT rendezvous, not another path
        // to an already represented one. Do not republish skipped snapshots as
        // ready or clear their measured health; explicit repair owns refresh.
        skipped_count = before_cooldown - ranked_ads.len();
        let before_expand = ranked_ads.len();
        ranked_ads.retain(|ad| !represented_rendezvous.contains(&ad.rendezvous_node_id));
        skipped_count += before_expand - ranked_ads.len();
        if ranked_ads.is_empty() {
            return Ok(skipped_count);
        }
    }
    let (freshest_stream_valid_from, fresh_count) =
        prefer_fresh_stream_rendezvous_ads(&mut ranked_ads, desired_pool_target);
    diag_node(
        &me,
        &format!(
            "outbound stream candidates for {} usable={} stream_ads={} resolved={} fresh_relays={} max_valid_from={} resolve_ms={resolve_ms}",
            short_node(&dst_node),
            ranked_ads.len(),
            before_fresh_filter,
            resolved_ads,
            fresh_count,
            freshest_stream_valid_from,
        ),
    );
    let pool_target = desired_pool_target;
    if pool_target > 1 && ranked_ads.len() < pool_target {
        diag_node(
            &me,
            &format!(
                "outbound circuit pool degraded for {}: usable rendezvous ads {}/{pool_target}",
                short_node(&dst_node),
                ranked_ads.len(),
            ),
        );
    }
    use futures::StreamExt;
    let mut last_err = "no receiver rendezvous ad opened".to_string();
    let mut opened_entries = Vec::new();
    let peer_tag = outbound_peer_tag(&outbound_peer_tags, dst_node);
    let mut kept_in_flight = 0;
    let mut published_count = 0;
    let mut reused_count = 0;
    let warming_media = producer_owner.is_some() && pool_target == 1;
    if warming_media && preferred.is_empty() {
        use std::hash::BuildHasher;
        let offset = std::collections::hash_map::RandomState::new().hash_one(dst_node);
        spread_warm_media_ads(&mut ranked_ads, offset as usize);
    }
    let backup_at = tokio::time::Instant::now() + Duration::from_millis(150);
    let mut first_attempt = true;
    let attempts = outbound_attempts(ranked_ads, |ad| {
        let delay_backup = warming_media && !first_attempt;
        first_attempt = false;
        let services = services.clone();
        let reg_kp = reg_kp.clone();
        let epoch = epoch.clone();
        let in_tx = in_tx.clone();
        let activity = activity.clone();
        let inbound_activity = inbound_activity.clone();
        let outbound_circuits = outbound_circuits.clone();
        let peer_tags = peer_tags.clone();
        let peer_aliases = peer_aliases.clone();
        let route_cooldowns = route_cooldowns.clone();
        let first_hop_cooldowns = first_hop_cooldowns.clone();
        let path_group = path_group.clone();
        let producer_owner = producer_owner.clone();
        let cooled_first_hops = &cooled_first_hops;
        async move {
            // Avoid registering two paths for every producer at once. The
            // backup still races an unconfirmed first attempt. All retries
            // use the original deadline, never a delay per candidate.
            if delay_backup {
                tokio::time::sleep_until(backup_at).await;
            }
            let last_err;
            if intent == PoolOpenIntent::Warm {
                let reusable = {
                    let pool = outbound_circuits.lock().await;
                    let now = Instant::now();
                    pool.get(&dst_node).and_then(|entries| {
                        entries
                            .iter()
                            .find(|entry| {
                                let first_hop = entry.circuit.first_hop();
                                let old_quiet = now.duration_since(entry.opened_at)
                                    >= CIRCUIT_HANDSHAKE_REOPEN_AFTER
                                    && now.duration_since(entry.last_non_handshake)
                                        >= CIRCUIT_HANDSHAKE_REOPEN_AFTER;
                                entry.rendezvous_node == ad.rendezvous_node_id
                                    && entry.peer_cookie == ad.auth_cookie
                                    && entry.receiver_x25519_pk == ad.receiver_x25519_pk
                                    && entry.circuit.confirmed_flag().load(Ordering::Acquire)
                                    && services.data_circuit_session_current(&entry.circuit)
                                    && !entry.stats.slow_marked(now)
                                    && (!old_quiet || entry.stats.active_streams() > 0)
                                    && route_cooldowns
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get(&entry.rendezvous_node)
                                        .is_none_or(|until| *until <= now)
                                    && first_hop_cooldowns
                                        .lock()
                                        .unwrap_or_else(|p| p.into_inner())
                                        .get(&first_hop)
                                        .is_none_or(|until| *until <= now)
                            })
                            .cloned()
                    })
                };
                if let Some(entry) = reusable {
                    // Keep the same circuit and stats, including live stream pins.
                    // The publication merge below preserves any intervening traffic
                    // metadata instead of restoring this snapshot.
                    note_answering_device(&peer_aliases, &ad, dst_node);
                    return Ok((entry, true, None, None));
                }
            }
            let started = Instant::now();
            let registration = outbound_registration(&reg_kp, &epoch, private_registration)?;
            let (candidate, recv_rx) = match services
                .open_stream_circuit_to_rendezvous_relay_in_group(
                    ad.rendezvous_node_id,
                    &registration.keypair,
                    &registration.epoch,
                    CIRCUIT_HOPS,
                    Some(&path_group),
                )
                .await
            {
                Ok(opened) => opened,
                Err(e) => {
                    last_err = format!(
                        "R={} open failed after {}ms: {e:?}",
                        short_node(&ad.rendezvous_node_id),
                        started.elapsed().as_millis()
                    );
                    mark_rendezvous_cooldown(
                        &route_cooldowns,
                        ad.rendezvous_node_id,
                        CIRCUIT_ROUTE_SEND_COOLDOWN,
                    );
                    diag_node(&me, &format!("outbound {last_err}"));
                    return Err(last_err);
                }
            };

            // Start the return-cell feed immediately: it consumes early peer cells
            // AND recognises the loopback splice-probe echo used below — the open
            // above registered OUR cookie at this relay, so a probe up this
            // candidate echoes back down it exactly as on the inbound side.
            let candidate = Arc::new(candidate);
            let feed = spawn_circuit_feed(
                services.clone(),
                recv_rx,
                in_tx.clone(),
                Some(Arc::clone(&activity)),
                Some(Arc::clone(&inbound_activity)),
                Arc::clone(&peer_tags),
                Some(candidate.confirmed_flag()),
            );
            let lifetime = match &producer_owner {
                Some(owner) => Some(
                    owner
                        .track_circuit(services.clone(), Arc::clone(&candidate), feed)
                        .ok_or_else(|| "local producer closed during circuit open".to_owned())?,
                ),
                None => None,
            };
            let pending = PendingOutboundCircuit {
                services: services.clone(),
                candidate: Arc::clone(&candidate),
                lifetime,
                retire_on_drop: true,
            };
            let circuit_open_ms = started.elapsed().as_millis();
            let confirm_started = Instant::now();
            let confirmed =
                confirm_circuit_with_probe(&services, &candidate, &registration.cookie).await;
            let confirm_ms = confirm_started.elapsed().as_millis();
            if !confirmed {
                last_err = format!(
                    "R={} confirmation timed out after {}ms (no ACK, no probe echo)",
                    short_node(&ad.rendezvous_node_id),
                    started.elapsed().as_millis()
                );
                mark_rendezvous_cooldown(
                    &route_cooldowns,
                    ad.rendezvous_node_id,
                    CIRCUIT_ROUTE_SEND_COOLDOWN,
                );
                diag_node(&me, &format!("outbound {last_err}"));
                // Even with probes the registration can be live with every echo
                // lost; the feed above keeps receiving for the retire grace while
                // a later open picks a confirmed send path.
                return Err(last_err);
            }

            let now = Instant::now();
            let first_hop = candidate.first_hop();
            if !services.data_circuit_session_current(&candidate) {
                last_err = format!(
                    "R={} path={} first-hop {} not current after confirm",
                    short_node(&ad.rendezvous_node_id),
                    short_path(candidate.relay_path()),
                    short_node(&first_hop)
                );
                diag_node(&me, &format!("outbound {last_err}"));
                return Err(last_err);
            }
            if cooled_first_hops
                .get(&first_hop)
                .is_some_and(|until| *until > now)
            {
                last_err = format!(
                    "R={} path={} first-hop {} cooled",
                    short_node(&ad.rendezvous_node_id),
                    short_path(candidate.relay_path()),
                    short_node(&first_hop)
                );
                diag_node(&me, &format!("outbound {last_err}"));
                return Err(last_err);
            }
            note_answering_device(&peer_aliases, &ad, dst_node);
            let entry = CircuitEntry {
                circuit: Arc::clone(&candidate),
                lifetime: pending.lifetime.clone(),
                rendezvous_node: ad.rendezvous_node_id,
                first_hop_close_generation: candidate.first_hop_close_generation(),
                peer_tag,
                peer_cookie: ad.auth_cookie,
                receiver_x25519_pk: ad.receiver_x25519_pk,
                opened_at: now,
                last_used: now,
                last_non_handshake: now,
                handshake_streams: HashSet::new(),
                stats: Arc::new(CircuitRouteStats::new(now)),
            };
            Ok((
                entry,
                false,
                Some((started, circuit_open_ms, confirm_ms)),
                Some(pending),
            ))
        }
    });
    futures::pin_mut!(attempts);
    while let Some(result) = attempts.next().await {
        let (entry, reused, timing, mut pending) = match result {
            Ok(ready) => ready,
            Err(error) => {
                last_err = error;
                continue;
            }
        };
        let candidate = Arc::clone(&entry.circuit);
        let relay = entry.rendezvous_node;
        opened_entries.push(entry);
        reused_count += usize::from(reused);
        // Make a confirmed prefix usable before waiting on slower candidates.
        let publish_started = Instant::now();
        kept_in_flight = publish_outbound_candidates(
            &services,
            dst_node,
            &outbound_circuits,
            &opened_entries,
            OutboundCooldownRecovery {
                route_cooldowns: &route_cooldowns,
                first_hop_cooldowns: &first_hop_cooldowns,
                observed: &cooled_relays,
            },
        )
        .await;
        if let Some(pending) = pending.as_mut() {
            pending.retire_on_drop = false;
        }
        let publish_ms = publish_started.elapsed().as_millis();
        published_count = opened_entries.len();
        mark_circuit_activity(&activity);
        if let Some((started, circuit_open_ms, confirm_ms)) = timing {
            diag_node(
                &me,
                &format!(
                    "outbound circuit ready for {} via R={} path={} open_confirm={}ms circuit_open_ms={circuit_open_ms} confirm_ms={confirm_ms} publish_ms={publish_ms}",
                    short_node(&dst_node),
                    short_node(&relay),
                    short_path(candidate.relay_path()),
                    started.elapsed().as_millis(),
                ),
            );
        }
        if opened_entries.len() >= pool_target {
            break;
        }
    }
    if opened_entries.is_empty() {
        return Err(format!("open to receiver ad: {last_err}"));
    }
    let opened_count = opened_entries.len();
    if published_count != opened_count {
        kept_in_flight = publish_outbound_candidates(
            &services,
            dst_node,
            &outbound_circuits,
            &opened_entries,
            OutboundCooldownRecovery {
                route_cooldowns: &route_cooldowns,
                first_hop_cooldowns: &first_hop_cooldowns,
                observed: &cooled_relays,
            },
        )
        .await;
    }
    if reused_count == opened_count {
        diag_node_debug(
            &me,
            &format!(
                "outbound circuit warm reused for {} routes={reused_count}/{pool_target}",
                short_node(&dst_node),
            ),
        );
        return Ok(reused_count + skipped_count);
    }
    diag_node(
        &me,
        &format!(
            "outbound circuit pool ready for {} routes={opened_count}/{pool_target} (reused {reused_count}, kept {kept_in_flight} in-flight) intent={intent:?}",
            short_node(&dst_node),
        ),
    );
    Ok(reused_count + skipped_count)
}

/// Only a confirmed replacement may recover a failure seen before its open.
/// Comparing the observed deadline preserves failures recorded during setup.
struct OutboundCooldownRecovery<'a> {
    route_cooldowns: &'a RouteCooldowns,
    first_hop_cooldowns: &'a FirstHopCooldowns,
    observed: &'a HashMap<[u8; 32], Instant>,
}

impl OutboundCooldownRecovery<'_> {
    fn clear_recovered(
        &self,
        services: &veil_node_runtime::NodeServices,
        candidate: &CircuitEntry,
    ) -> bool {
        let Some(observed) = self.observed.get(&candidate.rendezvous_node) else {
            return false;
        };
        let first_hop = candidate.circuit.first_hop();
        if !candidate.circuit.is_confirmed()
            || !services.data_circuit_session_current(&candidate.circuit)
            || self
                .first_hop_cooldowns
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&first_hop)
                .is_some_and(|until| *until > Instant::now())
        {
            return false;
        }
        let mut cooldowns = self
            .route_cooldowns
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if cooldowns.get(&candidate.rendezvous_node) != Some(observed) {
            return false;
        }
        cooldowns.remove(&candidate.rendezvous_node);
        true
    }
}

async fn publish_outbound_candidates(
    services: &veil_node_runtime::NodeServices,
    dst_node: [u8; 32],
    outbound_circuits: &Arc<tokio::sync::Mutex<OutboundCircuitPool>>,
    opened_entries: &[CircuitEntry],
    recovery: OutboundCooldownRecovery<'_>,
) -> usize {
    let opened_count = opened_entries.len();
    // MAKE-BEFORE-BREAK refill (device-verified churn root, 2026-07-07): this
    // refill used to full-REPLACE the pool, retiring every prior circuit. Fired
    // by the 5 s degraded-pool poll while the pool sits at 2/3 usable ads, it
    // retired the very circuit an in-flight manifest fetch was waiting on — the
    // puller timed out (8 s), retried, re-tripped the poll, and a fresh (often
    // COLD, ~10 s full handshake) reopen churned every ~15 s. That kept
    // desktop<->phone transfers stuck at 0% for ~70 s while a small file could
    // slip between reopen cycles. Preserve prior circuits that carry a live
    // stream (active_streams>0, the signal already trusted at the handshake
    // teardown) or were just built (opened_at within the confirm window; unlike
    // last_used, opened_at is not bumped by handshake retries, so a genuinely
    // old dead route is still retired). Dedup against freshly-opened first-hops
    // and cap the pool so it cannot grow unbounded.
    let opened_first_hops: HashSet<[u8; 32]> = opened_entries
        .iter()
        .map(|entry| entry.circuit.first_hop())
        .collect();
    let merge_now = Instant::now();
    let mut pool = outbound_circuits.lock().await;
    for candidate in opened_entries {
        // When every rendezvous is cooled, the opener deliberately attempts
        // them as a last resort. A confirmed replacement must become eligible;
        // otherwise selection rejects the whole new pool and reopens it again.
        // Never erase a concurrent newer failure or a first-hop quarantine.
        if recovery.clear_recovered(services, candidate)
            && veil_session::rt_trace::rt_trace_enabled()
        {
            diag(&format!(
                "outbound confirmed rendezvous recovery for {} via R={}",
                short_node(&dst_node),
                short_node(&candidate.rendezvous_node),
            ));
        }
    }
    let mut prior = pool.remove(&dst_node).unwrap_or_default();
    let mut retired: Vec<Arc<veil_node_runtime::DataCircuit>> = Vec::new();
    let mut merged = Vec::with_capacity(MAX_CIRCUIT_OUTBOUND_POOL);
    for candidate in opened_entries {
        // A published prefix may already carry a live handshake/data stream.
        // Preserve its current metadata rather than restoring the opener's
        // earlier snapshot when a later candidate becomes ready.
        if let Some(index) = prior
            .iter()
            .position(|entry| Arc::ptr_eq(&entry.circuit, &candidate.circuit))
        {
            merged.push(prior.remove(index));
        } else {
            merged.push(candidate.clone());
        }
    }
    for entry in prior {
        let busy = entry.stats.active_streams() > 0;
        let fresh = merge_now.duration_since(entry.opened_at) < CIRCUIT_CONFIRM_TIMEOUT;
        let dup = opened_first_hops.contains(&entry.circuit.first_hop());
        if (busy || fresh) && !dup && merged.len() < MAX_CIRCUIT_OUTBOUND_POOL {
            merged.push(entry);
        } else if entry.lifetime.is_none() {
            retired.push(entry.circuit);
        }
    }
    let kept_in_flight = merged.len().saturating_sub(opened_count);
    pool.insert(dst_node, merged);
    drop(pool);
    retire_circuits_later(services, retired);
    kept_in_flight
}

/// Confirm a circuit that carries a cookie registration. While waiting for the
/// `CircuitBuilt` ACK, periodically send a
/// loopback splice probe `[own_cookie ‖ PROBE_MAGIC]` UP the candidate. The
/// terminus binds the cookie BEFORE it emits the ACK, and the ACK is a single
/// unacknowledged return frame — on a lossy WAN it is lost regularly while the
/// binding is LIVE. Timing out on the flag alone then retires the only circuit
/// the relay will splice to (the fresher registration epoch already displaced
/// the previous binding), blackholing that relay until a later cycle
/// re-confirms — device-observed as `origin_stream ok:0 missing:N` on the
/// server plus pullers dying at `waiting manifest`. If the binding landed, the
/// terminus splices the probe back DOWN this very circuit and the feed sets the
/// same confirmed flag: a retryable, end-to-end proof over the exact splice
/// path senders use, with no relay-side changes. No ACK *and* no echo within
/// the window means the registration really is absent — retiring is correct.
async fn confirm_circuit_with_probe(
    services: &veil_node_runtime::NodeServices,
    circuit: &veil_node_runtime::DataCircuit,
    cookie: &[u8; COOKIE_LEN],
) -> bool {
    let started = tokio::time::Instant::now();
    let confirm_deadline = started + CIRCUIT_CONFIRM_TIMEOUT;
    let mut next_probe = started + CIRCUIT_CONFIRM_PROBE_INITIAL_DELAY;
    let mut probe =
        Vec::with_capacity(COOKIE_LEN + veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC.len());
    probe.extend_from_slice(cookie);
    probe.extend_from_slice(veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC);
    while !circuit.is_confirmed() && tokio::time::Instant::now() < confirm_deadline {
        if tokio::time::Instant::now() >= next_probe {
            // QueueFull/NoRelays are fine — the next tick simply re-probes.
            let _ = services.send_circuit_cell(circuit, &probe);
            next_probe += CIRCUIT_CONFIRM_PROBE_INTERVAL;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    circuit.is_confirmed()
}

fn spawn_circuit_feed(
    services: veil_node_runtime::NodeServices,
    recv_rx: mpsc::Receiver<Vec<u8>>,
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    activity: Option<Arc<Mutex<Instant>>>,
    inbound_activity: Option<Arc<Mutex<Instant>>>,
    peer_tags: SharedPeerTags,
    confirmed: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> tokio::task::AbortHandle {
    tokio::spawn(run_circuit_feed(
        services,
        recv_rx,
        in_tx,
        activity,
        inbound_activity,
        peer_tags,
        confirmed,
        CircuitFeedMode::Streams,
    ))
    .abort_handle()
}

enum CircuitFeedMode {
    Streams,
    PublishedStream(Arc<Mutex<Instant>>),
    Media {
        peer: [u8; 32],
        channel: u64,
        cipher: Arc<crate::media::MediaCipher>,
        receive_activity: Arc<std::sync::atomic::AtomicU64>,
        peer_delivered: Arc<std::sync::atomic::AtomicBool>,
        #[cfg(test)]
        received_cells: Option<Arc<AtomicU64>>,
    },
}

fn trace_stream_ingress(event: &'static str, count: &mut u64) {
    if !veil_session::rt_trace::rt_trace_enabled() {
        return;
    }
    *count = count.saturating_add(1);
    // Endpoint diagnostics only: no peer, tag, cookie, sequence or payload.
    // Bound output even when a broken path repeatedly supplies unusable cells.
    if count.is_power_of_two() {
        diag(&format!(
            "onion-stream-ingress: event={event} count={count}"
        ));
    }
}

/// The cell carrier is best-effort even for reliable streams: their end-to-end
/// ARQ repairs dropped cells. Never await a stream queue slot here, because the
/// following cell can be media or a circuit probe. StreamMux already uses this
/// same bounded/drop-on-full contract for its individual stream inboxes.
// Feed ownership includes an endpoint admission policy; all handles form one
// coherent receive snapshot and must be passed together.
#[allow(clippy::too_many_arguments)]
async fn run_circuit_feed(
    services: veil_node_runtime::NodeServices,
    mut recv_rx: mpsc::Receiver<Vec<u8>>,
    in_tx: mpsc::Sender<(Addr, Vec<u8>)>,
    activity: Option<Arc<Mutex<Instant>>>,
    inbound_activity: Option<Arc<Mutex<Instant>>>,
    peer_tags: SharedPeerTags,
    confirmed: Option<Arc<std::sync::atomic::AtomicBool>>,
    mode: CircuitFeedMode,
) {
    let mut stream_queue_drops = 0u64;
    let mut intro_rejections = 0u64;
    let mut unknown_tags = 0u64;
    let mut syn_received = 0u64;
    let mut syn_ack_received = 0u64;
    // Drain inbound bursts: the relay splice delivers many cells per
    // scheduler turn, and one activity stamp per batch is enough.
    let mut batch: Vec<Vec<u8>> = Vec::new();
    'feed: loop {
        batch.clear();
        if recv_rx.recv_many(&mut batch, 256).await == 0 {
            break;
        }
        let mut received_stream_cell = false;
        let route_activity = match &mode {
            CircuitFeedMode::PublishedStream(received) => Some(received),
            _ => None,
        };
        let track_activity =
            activity.is_some() || inbound_activity.is_some() || route_activity.is_some();
        let trace = veil_session::rt_trace::rt_trace_enabled();
        for framed in batch.drain(..) {
            if veil_anonymity::circuit_data::is_probe_echo(&framed) {
                // Loopback splice-probe echo: the terminus binding is
                // proven live end-to-end — confirm the circuit and swallow
                // the cell (it carries no data).
                if let Some(flag) = confirmed.as_ref() {
                    flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                if let Some(received) = route_activity {
                    mark_circuit_activity(received);
                }
                if let CircuitFeedMode::Media {
                    receive_activity, ..
                } = &mode
                {
                    receive_activity.fetch_add(1, std::sync::atomic::Ordering::Release);
                }
                continue;
            }
            if framed.len() < CIRCUIT_PEER_TAG_LEN {
                continue;
            }
            let mut tag = [0u8; CIRCUIT_PEER_TAG_LEN];
            tag.copy_from_slice(&framed[..CIRCUIT_PEER_TAG_LEN]);
            let mut cell_offset = CIRCUIT_PEER_TAG_LEN;
            let node = if framed.get(cell_offset) == Some(&CIRCUIT_INTRO_MARKER) {
                if framed.len() < cell_offset + 1 + CIRCUIT_INTRO_LEN {
                    continue;
                }
                let sealed = &framed[cell_offset + 1..cell_offset + 1 + CIRCUIT_INTRO_LEN];
                let Some(node) = open_stream_peer_intro(&services, &tag, sealed) else {
                    trace_stream_ingress("intro_rejected", &mut intro_rejections);
                    continue;
                };
                {
                    let mut tags = peer_tags.lock().unwrap_or_else(|p| p.into_inner());
                    if tags.len() >= 4096 && !tags.contains_key(&tag) {
                        tags.clear();
                    }
                    tags.insert(tag, node);
                }
                cell_offset += 1 + CIRCUIT_INTRO_LEN;
                node
            } else if let Some(node) = peer_tags
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get(&tag)
                .copied()
            {
                node
            } else {
                trace_stream_ingress("unknown_tag", &mut unknown_tags);
                // Backward-compatible validation/legacy path: the first 32 bytes
                // are the clear sender node id rather than an opaque tag.
                tag
            };
            if framed.len() <= cell_offset {
                continue;
            }
            // Lossy MEDIA datagram? A leading MEDIA_MAGIC (distinct from the
            // stream `PROTO_VER`) means this cell bypasses the reliable
            // demux: hand it to the media ingress, which opens it with the
            // channel's own key before anything reaches the engine, then
            // skip the stream path entirely. Stream and media coexist on
            // one circuit, cleanly split by this first byte.
            //
            // `node` above is NOT a proof of who sent this: on the legacy
            // clear-sender envelope it is simply the first 32 wire bytes,
            // and the receive cookie is a function of a public node id, so
            // the splice relay — or anyone who can reach it — can arrive
            // under any name it likes. That is why the seal, and not this
            // id, decides what plays.
            if let CircuitFeedMode::Media {
                peer,
                channel,
                cipher,
                receive_activity,
                peer_delivered,
                ..
            } = &mode
            {
                // This unadvertised receive address belongs to one call. It
                // never bridges files or another group's peer into the hub.
                if node == *peer
                    || services.peer_device_proof_allowed(
                        peer,
                        &node,
                        veil_util::unix_secs_now_u64(),
                    )
                {
                    // Endpoint-only test evidence, before media AEAD admission.
                    // Circuit probes do not count as encoded media traffic.
                    #[cfg(test)]
                    if framed[cell_offset] == crate::media::MEDIA_MAGIC
                        && let CircuitFeedMode::Media {
                            received_cells: Some(count),
                            ..
                        } = &mode
                    {
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    if crate::media::dispatch_private_onion_cell(
                        *peer,
                        *channel,
                        cipher,
                        &framed[cell_offset..],
                    ) {
                        // Fresh AEAD-admitted data proves this exact receive
                        // circuit's return path. Its independent outbound probe
                        // can lag while the path continues to carry the call.
                        // Never refresh on the clear envelope, failed seals,
                        // replays, file data or local sends.
                        receive_activity.fetch_add(1, std::sync::atomic::Ordering::Release);
                        peer_delivered.store(true, std::sync::atomic::Ordering::Release);
                    }
                }
                continue;
            }
            if framed[cell_offset] == crate::media::MEDIA_MAGIC {
                // Published stream introductions name a physical device, while
                // the app's call callback is keyed by the shared identity.
                // The monotone floor supplies only a currently authorized hint;
                // AEAD/replay admission and exact callback leases still decide
                // what may enter that identity's call. Stream demux is unchanged.
                let identity =
                    services.peer_identity_for_device(&node, veil_util::unix_secs_now_u64());
                crate::media::dispatch_onion_cell_with_identity(
                    node,
                    identity,
                    &framed[cell_offset..],
                );
                continue;
            }
            match in_tx.try_reserve() {
                Ok(permit) => {
                    // Admit before deriving the app id or copying a large cell.
                    // A congested stream must not spend media's receive time
                    // allocating payloads that will immediately be discarded.
                    let app = veil_app::address::app_id(&node, STREAM_NAMESPACE, STREAM_NAME);
                    if trace || (track_activity && !received_stream_cell) {
                        let frame = Frame::decode(&framed[cell_offset..]);
                        received_stream_cell |= frame.is_some();
                        match frame {
                            Some(Frame::Syn { .. }) => {
                                trace_stream_ingress("syn_admitted", &mut syn_received);
                            }
                            Some(Frame::SynAck { .. }) => {
                                trace_stream_ingress("syn_ack_admitted", &mut syn_ack_received);
                            }
                            _ => {}
                        }
                    }
                    permit.send((Addr { node, app }, framed[cell_offset..].to_vec()));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    stream_queue_drops = stream_queue_drops.saturating_add(1);
                    // Exponential sampling bounds diagnostics during a flood.
                    // This is an endpoint queue decision; relays receive no
                    // stream/media role or scheduling instruction.
                    if stream_queue_drops.is_power_of_two() {
                        diag_node_debug(
                            &services.local_node_id(),
                            &format!(
                                "stream ingress full: dropped {stream_queue_drops} cells; end-to-end ARQ recovers",
                            ),
                        );
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break 'feed,
            }
        }
        // A relay's loopback probe confirms the local circuit, not the peer's
        // stream. Only a decodable, admitted stream cell ends the silence.
        if received_stream_cell {
            if let Some(received) = route_activity {
                mark_circuit_activity(received);
            }
            if let Some(activity) = activity.as_ref() {
                mark_circuit_activity(activity);
            }
            if let Some(inbound) = inbound_activity.as_ref() {
                mark_circuit_activity(inbound);
            }
        }
    }
}

/// Record which device will answer a route opened to `dst_node` over `ad`.
///
/// The ad is signed by the device that registered its cookie, and that device
/// answers under its own id, `BLAKE3(issuer_pk)` — the same binding the ad
/// verifier checks. Opened to an identity, the answer names the device.
fn note_answering_device(
    aliases: &veil_onion_stream::PeerAliases,
    ad: &veil_anonymity::rendezvous::RendezvousAd,
    dst_node: [u8; 32],
) {
    use base64::Engine as _;
    let Ok(issuer_pk) = base64::engine::general_purpose::STANDARD.decode(&ad.issuer_pk) else {
        return;
    };
    let device = *blake3::hash(&issuer_pk).as_bytes();
    if device == dst_node {
        return;
    }
    let mut aliases = aliases.lock().unwrap_or_else(|p| p.into_inner());
    if aliases.len() >= 4096 && !aliases.contains_key(&device) {
        aliases.clear();
    }
    aliases.insert(device, dst_node);
}

fn mark_circuit_activity(activity: &Arc<Mutex<Instant>>) {
    *activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
}

fn circuit_idle_for(activity: &Arc<Mutex<Instant>>) -> Duration {
    Instant::now().duration_since(*activity.lock().unwrap_or_else(|p| p.into_inner()))
}

fn short_node(node: &[u8; 32]) -> String {
    let mut s = String::with_capacity(8);
    for b in &node[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn short_path(path: &[[u8; 32]]) -> String {
    if path.is_empty() {
        return "-".to_string();
    }
    path.iter().map(short_node).collect::<Vec<_>>().join(">")
}

fn mark_rendezvous_cooldown(route_cooldowns: &RouteCooldowns, relay: [u8; 32], duration: Duration) {
    route_cooldowns
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(relay, Instant::now() + duration);
}

fn mark_first_hop_cooldown(
    first_hop_cooldowns: &FirstHopCooldowns,
    first_hop: [u8; 32],
    duration: Duration,
) {
    first_hop_cooldowns
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(first_hop, Instant::now() + duration);
}

fn retire_circuits_later(
    services: &veil_node_runtime::NodeServices,
    circuits: Vec<Arc<veil_node_runtime::DataCircuit>>,
) {
    for old in circuits {
        let old_id = old.origin_circuit_id();
        let retire_services = services.clone();
        tokio::spawn(async move {
            tokio::time::sleep(CIRCUIT_RETIRE_GRACE).await;
            retire_services.close_data_circuit(old_id);
        });
    }
}

#[cfg(test)]
#[path = "anon_stream/outbound_activation_tests.rs"]
mod outbound_activation_tests;

#[cfg(test)]
#[path = "anon_stream/inbound_activation_tests.rs"]
mod inbound_activation_tests;

#[cfg(all(test, unix))]
#[path = "anon_stream/source_lane_tests.rs"]
mod source_lane_tests;

#[cfg(all(test, unix))]
#[path = "anon_stream/call_scope_tests.rs"]
mod call_scope_tests;

#[cfg(all(test, feature = "node-embedded"))]
#[path = "anon_stream/inbound_carrier_tests.rs"]
mod inbound_carrier_tests;

#[cfg(all(test, feature = "test-low-difficulty"))]
#[path = "anon_stream/local_enqueue_tests.rs"]
mod local_enqueue_tests;

#[cfg(test)]
mod tests {
    use super::{
        CIRCUIT_HEARTBEAT_INTERVAL, CIRCUIT_HEARTBEAT_MAX_SECS, CIRCUIT_INTRO_LEN,
        CIRCUIT_PEER_TAG_LEN, CircuitMode, DATAGRAM_AUTH_DELIVER_MAX, DATAGRAM_AUTH_SIGNATURE_MAX,
        DATAGRAM_MAX_CELL, DATAGRAM_MSS, circuit_env_max, circuit_env_value_mode,
        circuit_heartbeat_wait, circuit_mss_for, media_batch_body_max, note_answering_device,
        parse_stream_peer_intro_plaintext, stream_peer_intro_plaintext,
    };
    use veil_anonymity::circuit_register::COOKIE_LEN;
    use veil_onion_stream::wire::{DATA_OVERHEAD, Frame, MAX_CELL};

    #[test]
    fn missing_registration_is_a_retry_and_same_size_replacement_is_expansion() {
        let healthy = [1; 32];
        let unconfirmed = [2; 32];
        let failed_to_open = [3; 32];
        let new = [4; 32];
        let live_from_earlier_attempt = [5; 32];
        let attempted = std::collections::HashSet::from([healthy, unconfirmed, failed_to_open]);
        let live = std::collections::HashSet::from([healthy, live_from_earlier_attempt]);

        assert!(
            super::untried_inbound_relays(
                &[
                    healthy,
                    unconfirmed,
                    failed_to_open,
                    live_from_earlier_attempt
                ],
                &attempted,
                &live,
            )
            .is_empty()
        );
        assert_eq!(
            super::untried_inbound_relays(&[healthy, new], &attempted, &live),
            std::collections::HashSet::from([new]),
        );
    }

    #[test]
    fn inbound_session_repair_preserves_healthy_relays_and_reconnect_bypasses_cooldown() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let healthy = [1; 32];
        let stale = [2; 32];
        let pool = [(healthy, true), (stale, false), (stale, false)];
        let mut backoff = super::InboundSessionRepairBackoff::default();
        assert!(
            !backoff.ready(now, &[]),
            "offline must not consume repair attempts"
        );
        let sessions = vec![(healthy, 1), (stale, 2)];
        assert!(backoff.ready(now, &sessions));
        backoff.attempted(now, sessions.clone());
        let retry = now + Duration::from_secs(30);
        assert!(!backoff.ready(retry - Duration::from_nanos(1), &sessions));
        assert!(
            !backoff.ready(now, &sessions[..1]),
            "closing a session adds no capacity"
        );
        assert!(backoff.ready(retry, &sessions));
        let reconnected = vec![(healthy, 1), (stale, 3)];
        assert!(backoff.ready(now + Duration::from_secs(1), &reconnected));
        assert_eq!(
            super::inbound_session_repair_relays(pool, true),
            [stale].into_iter().collect()
        );
        assert!(super::inbound_session_repair_relays(pool, false).is_empty());
        assert!(super::inbound_session_repair_relays([(healthy, true)], true).is_empty());
    }

    #[test]
    fn private_media_registrations_cannot_replace_other_producers_at_a_relay() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use std::sync::{Arc, atomic::AtomicU64};
        use veil_anonymity::{
            circuit_data::CircuitCellBytes,
            circuit_register::{CircuitRegisterPayload, CircuitRendezvousRegistry},
            circuit_setup::CircuitInstall,
            circuit_table::CircuitTable,
        };
        let key = Arc::new(veil_crypto::generate_keypair(
            veil_types::SignatureAlgorithm::Ed25519,
        ));
        let epoch = Arc::new(AtomicU64::new(0));
        let published = super::outbound_registration(&key, &epoch, false).unwrap();
        assert!(Arc::ptr_eq(&published.keypair, &key));
        assert!(Arc::ptr_eq(&published.epoch, &epoch));
        let audio = super::outbound_registration(&key, &epoch, true).unwrap();
        let video = super::outbound_registration(&key, &epoch, true).unwrap();
        let audio_repair = super::outbound_registration(&key, &epoch, true).unwrap();
        let candidates = [&published, &audio, &video, &audio_repair];
        let registry = CircuitRendezvousRegistry::with_params(8, 300);
        let table = CircuitTable::new();
        let link = [0x8d; 32];
        for (index, registration) in candidates.iter().enumerate() {
            let id = index as u32 + 1;
            table
                .install(
                    &CircuitInstall {
                        circuit_id_in: id,
                        circuit_id_out: 0,
                        circuit_key: [9; 32],
                        cell_bytes: CircuitCellBytes::legacy(),
                    },
                    link,
                    None,
                    0,
                )
                .unwrap();
            let reg_pk = STANDARD
                .decode(&registration.keypair.public_key)
                .unwrap()
                .try_into()
                .unwrap();
            let bytes = CircuitRegisterPayload::signing_bytes(
                &registration.cookie,
                &reg_pk,
                index as u64 + 1,
            );
            let signature = veil_crypto::sign_message(
                veil_types::SignatureAlgorithm::Ed25519,
                &registration.keypair.public_key,
                &registration.keypair.private_key,
                &bytes,
            )
            .unwrap();
            let payload = CircuitRegisterPayload {
                cookie: registration.cookie,
                reg_pk,
                epoch: index as u64 + 1,
                signature,
            };
            registry
                .register(&payload, table.lookup_forward(&link, id).unwrap(), 0)
                .unwrap();
        }
        // The repaired audio route has its own cookie; neither video nor the
        // published receive route is displaced by its higher generation.
        assert_eq!(registry.len(), 4);
        for (index, registration) in candidates.iter().enumerate() {
            assert_eq!(
                registry.lookup(&registration.cookie).unwrap().circuit_id_in,
                index as u32 + 1
            );
        }
    }

    pub(super) async fn offline_feed_fixture() -> (
        tempfile::TempDir,
        veil_node_runtime::NodeRuntime,
        veil_node_runtime::NodeServices,
    ) {
        offline_feed_fixture_with_receive(false).await
    }

    pub(super) async fn offline_feed_fixture_with_receive(
        receive_anonymous: bool,
    ) -> (
        tempfile::TempDir,
        veil_node_runtime::NodeRuntime,
        veil_node_runtime::NodeServices,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
        config.identity.as_mut().unwrap().role = veil_cfg::NodeRole::Leaf;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        config.anonymity.receive_anonymous = receive_anonymous;
        veil_cfg::save_config(&path, &config).unwrap();
        let runtime = veil_node_runtime::NodeRuntime::start(&path, true)
            .await
            .unwrap();
        // Every deferred stub shares one pre-mined identity. A parallel
        // fixture may publish different receive capabilities under that id;
        // use this runtime's own view rather than the process-wide last writer.
        let services = runtime.access();
        (dir, runtime, services)
    }

    #[tokio::test]
    async fn cold_stream_route_retains_unsent_handshake_and_data() {
        use veil_onion_stream::{Addr, CellSender};
        let (_dir, mut runtime, _services) = offline_feed_fixture().await;
        let me = runtime.access().local_node_id();
        let (in_tx, _in_rx) = tokio::sync::mpsc::channel(4);
        let cells = super::try_open_circuit(me, in_tx, CircuitMode::PublishedRendezvous).unwrap();
        let destination = Addr {
            node: [0x8b; 32],
            app: [0x82; 32],
        };
        let frames = [
            Frame::Syn {
                stream_id: 11,
                isn: 100,
                win: 8192,
            },
            Frame::SynAck {
                stream_id: 12,
                isn: 100,
                win: 8192,
                ack: 1,
            },
            Frame::Data {
                stream_id: 13,
                seq: 100,
                win: 8192,
                payload: b"request",
            },
            Frame::Ack {
                stream_id: 14,
                ack: 100,
                win: 8192,
                sacks: Default::default(),
            },
        ];
        let mut results = Vec::new();
        for frame in frames {
            let mut encoded = Vec::new();
            frame.encode_into(&mut encoded);
            let mut pending = std::collections::VecDeque::from([encoded.clone()]);
            let result = cells.send_many(destination, &mut pending).await;
            results.push((result.err().map(|e| e.kind()), pending, vec![encoded]));
        }
        // Exercise the separately optimized DATA run path, not just scalars.
        let mut encoded = Vec::new();
        Frame::Data {
            stream_id: 15,
            seq: 100,
            win: 8192,
            payload: b"payload",
        }
        .encode_into(&mut encoded);
        let mut next = Vec::new();
        Frame::Data {
            stream_id: 15,
            seq: 107,
            win: 8192,
            payload: b"next",
        }
        .encode_into(&mut next);
        let expected = vec![encoded, next];
        let mut pending = std::collections::VecDeque::from(expected.clone());
        let result = cells.send_many(destination, &mut pending).await;
        results.push((result.err().map(|e| e.kind()), pending, expected));
        runtime.stop().await.unwrap();
        for (error, pending, expected) in results {
            assert_eq!(
                error,
                Some(std::io::ErrorKind::WouldBlock),
                "a cold local route must not acknowledge a cell it did not send"
            );
            assert_eq!(
                pending.into_iter().collect::<Vec<_>>(),
                expected,
                "the driver must retain the exact unsent cells for local retry"
            );
        }
    }

    #[tokio::test]
    async fn cold_stream_route_resumes_without_waiting_for_handshake_rto() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::time::Duration;
        use veil_onion_stream::{Addr, CellSender, Config, StreamMux};
        struct WarmingSender {
            me: Addr,
            cold: Option<Arc<super::CircuitCells>>,
            ready: AtomicBool,
            attempted: tokio::sync::Notify,
            wire: tokio::sync::mpsc::Sender<(Addr, Vec<u8>)>,
        }
        impl CellSender for WarmingSender {
            async fn send(&self, dst: Addr, cell: Vec<u8>) -> std::io::Result<()> {
                if let Some(cold) = &self.cold
                    && !self.ready.load(Ordering::Acquire)
                {
                    let result = cold.send(dst, cell).await;
                    self.attempted.notify_one();
                    return result;
                }
                self.wire
                    .try_send((self.me, cell))
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::WouldBlock, "wire full"))
            }
        }
        let (_dir, mut runtime, _services) = offline_feed_fixture().await;
        let me = runtime.access().local_node_id();
        let (in_tx, _in_rx) = tokio::sync::mpsc::channel(4);
        let cold =
            Arc::new(super::try_open_circuit(me, in_tx, CircuitMode::PublishedRendezvous).unwrap());
        let a = Addr {
            node: [0xa8; 32],
            app: [1; 32],
        };
        let b = Addr {
            node: [0xaa; 32],
            app: [2; 32],
        };
        let (a_tx, a_rx) = tokio::sync::mpsc::channel(64);
        let (b_tx, b_rx) = tokio::sync::mpsc::channel(64);
        let forward = Arc::new(WarmingSender {
            me: a,
            cold: Some(cold),
            ready: AtomicBool::new(false),
            attempted: Default::default(),
            wire: b_tx,
        });
        let backward = Arc::new(WarmingSender {
            me: b,
            cold: None,
            ready: AtomicBool::new(true),
            attempted: Default::default(),
            wire: a_tx,
        });
        let config = Config {
            handshake_rto_ms: 6000,
            ..Config::default()
        };
        let mux_a = StreamMux::new(a.node, forward.clone(), a_rx, config);
        let mux_b = StreamMux::new(b.node, backward, b_rx, config);
        let mut outgoing = mux_a.open(b);
        outgoing.write_all(b"manifest request").await.unwrap();
        let attempted =
            tokio::time::timeout(Duration::from_secs(2), forward.attempted.notified()).await;
        forward.ready.store(true, Ordering::Release);
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let (mut incoming, peer) = mux_b.accept().await.unwrap();
            assert_eq!(peer.node, a.node);
            let mut bytes = [0u8; 16];
            let mut got = 0;
            while got < bytes.len() {
                let n = incoming.read(&mut bytes[got..]).await.unwrap();
                assert!(n > 0);
                got += n;
            }
            assert_eq!(&bytes, b"manifest request");
            incoming.write_all(b"manifest").await.unwrap();
            let mut reply = [0u8; 8];
            let mut got = 0;
            while got < reply.len() {
                let n = outgoing.read(&mut reply[got..]).await.unwrap();
                assert!(n > 0);
                got += n;
            }
            assert_eq!(&reply, b"manifest");
            incoming
                .reset(veil_onion_stream::wire::reset_reason::APP)
                .await;
        })
        .await;
        outgoing
            .reset(veil_onion_stream::wire::reset_reason::APP)
            .await;
        runtime.stop().await.unwrap();
        assert!(
            attempted.is_ok(),
            "the real cold SDK path was not exercised"
        );
        assert!(
            result.is_ok(),
            "a locally unsent SYN waited for the six-second network RTO"
        );
    }

    fn feed_envelope(tag: [u8; 32], cell: &[u8]) -> Vec<u8> {
        let mut framed = tag.to_vec();
        framed.extend_from_slice(cell);
        framed
    }

    #[tokio::test]
    async fn rejected_peer_intro_does_not_mask_a_later_valid_handshake_reply() {
        let (_dir, mut runtime, services) = offline_feed_fixture_with_receive(true).await;
        let peer = [0xa6; 32];
        let tag = [0xa7; 32];
        let cell = Frame::SynAck {
            stream_id: 41,
            isn: 500,
            ack: 101,
            win: 8192,
        }
        .encode();
        let current_key = services.stream_peer_intro_public_key().unwrap();
        let mut wrong_key = current_key;
        wrong_key[0] ^= 0x42;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        for key in [wrong_key, current_key] {
            let mut framed = tag.to_vec();
            framed.push(super::CIRCUIT_INTRO_MARKER);
            framed.extend(super::seal_stream_peer_intro(&peer, &tag, &key).unwrap());
            framed.extend_from_slice(&cell);
            tx.try_send(framed).unwrap();
        }
        drop(tx);
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(4);
        super::run_circuit_feed(
            services,
            rx,
            stream_tx,
            None,
            None,
            std::sync::Arc::default(),
            None,
            super::CircuitFeedMode::Streams,
        )
        .await;
        let (from, received) = stream_rx.try_recv().unwrap();
        assert_eq!(from.node, peer);
        assert_eq!(received, cell);
        assert!(stream_rx.try_recv().is_err());
        runtime.stop().await.unwrap();
    }

    struct FeedMediaReceiver {
        peer: [u8; 32],
        chan: u64,
        cipher: std::sync::Arc<crate::media::MediaCipher>,
        _context: Box<tokio::sync::mpsc::Sender<Vec<u8>>>,
    }

    impl Drop for FeedMediaReceiver {
        fn drop(&mut self) {
            // The callback's context must outlive every dispatch, even if a
            // test assertion unwinds while the feed task is still running.
            crate::media::clear_recv_callback(self.peer, self.chan);
        }
    }

    extern "C" fn record_feed_media(ctx: *mut std::ffi::c_void, ptr: *const u8, len: usize) {
        let tx = unsafe { &*(ctx as *const tokio::sync::mpsc::Sender<Vec<u8>>) };
        let packet = unsafe { std::slice::from_raw_parts(ptr, len) };
        let _ = tx.try_send(packet.to_vec());
    }

    fn feed_media_receiver(
        peer: [u8; 32],
        chan: u64,
    ) -> (
        FeedMediaReceiver,
        tokio::sync::mpsc::Receiver<Vec<u8>>,
        crate::media::MediaCipher,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let mut context = Box::new(tx);
        let cipher = std::sync::Arc::new(
            crate::media::cipher_for_test(&peer, &[0x81; 32], &[0x82; 32]).unwrap(),
        );
        let sender = crate::media::cipher_for_test(&peer, &[0x82; 32], &[0x81; 32]).unwrap();
        crate::media::set_recv_callback(
            peer,
            chan,
            record_feed_media,
            (&mut *context as *mut tokio::sync::mpsc::Sender<Vec<u8>>).cast(),
            std::sync::Arc::clone(&cipher),
        );
        (
            FeedMediaReceiver {
                peer,
                chan,
                cipher,
                _context: context,
            },
            rx,
            sender,
        )
    }

    fn feed_audio_packet() -> Vec<u8> {
        let mut packet = vec![0x80, 111, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3];
        packet.extend([0x77; 40]);
        packet
    }

    #[tokio::test]
    async fn circuit_feed_media_and_probe_bypass_a_full_stream_ingress() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use tokio::sync::mpsc;
        let (_dir, mut runtime, services) = offline_feed_fixture().await;
        let peer = [0xa9; 32];
        let tag = [0xac; 32];
        let tags = Arc::new(std::sync::Mutex::new(std::collections::HashMap::from([(
            tag, peer,
        )])));
        let (registration, mut media_rx, sender) = feed_media_receiver(peer, 0xa901);
        let before = crate::media::recv_count(peer);
        let packet = feed_audio_packet();
        let sealed = sender.seal(&packet).unwrap();
        let mut media = vec![crate::media::MEDIA_MAGIC];
        media.extend_from_slice(sealed.as_bytes());
        let (stream_tx, mut stream_rx) = mpsc::channel(1);
        stream_tx
            .try_send((
                veil_onion_stream::Addr {
                    node: peer,
                    app: [0; 32],
                },
                vec![0xff],
            ))
            .unwrap();
        let (tx, rx) = mpsc::channel(8);
        let confirmed = Arc::new(AtomicBool::new(false));
        // One burst in FIFO order: file congestion, probe, corrupt media,
        // genuine media, replay. A suspended file consumer stays suspended.
        tx.try_send(feed_envelope(tag, b"file cell")).unwrap();
        tx.try_send(veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC.to_vec())
            .unwrap();
        tx.try_send(feed_envelope(tag, &[crate::media::MEDIA_MAGIC, 1, 2, 3]))
            .unwrap();
        tx.try_send(feed_envelope(tag, &media)).unwrap();
        tx.try_send(feed_envelope(tag, &media)).unwrap();
        drop(tx);
        let feed = tokio::spawn(super::run_circuit_feed(
            services,
            rx,
            stream_tx,
            None,
            None,
            tags,
            Some(Arc::clone(&confirmed)),
            super::CircuitFeedMode::Streams,
        ));
        let result = tokio::time::timeout(std::time::Duration::from_millis(300), async {
            let got = media_rx.recv().await.unwrap();
            feed.await.unwrap();
            got
        })
        .await;
        drop(registration);
        runtime.stop().await.unwrap();
        assert_eq!(result.unwrap(), packet, "audio cannot await the file queue");
        assert!(
            confirmed.load(Ordering::Relaxed),
            "probe cannot await that queue either"
        );
        assert_eq!(crate::media::recv_count(peer), before + 1);
        assert!(
            media_rx.try_recv().is_err(),
            "corrupt packets and replays never reach the callback"
        );
        assert_eq!(
            stream_rx.try_recv().unwrap().1,
            vec![0xff],
            "the consumer never drained"
        );
        assert!(stream_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn private_feed_admits_only_its_call_and_never_bridges_files() {
        use std::sync::Arc;
        let (_dir, mut node, services) = offline_feed_fixture().await;
        let peer = [0xbb; 32];
        let (registration, mut media_rx, sender) = feed_media_receiver(peer, 0xbb01);
        let packet = feed_audio_packet();
        let mut media = vec![crate::media::MEDIA_MAGIC];
        media.extend_from_slice(sender.seal(&packet).unwrap().as_bytes());
        let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(1);
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tx.try_send(feed_envelope(peer, b"file cell")).unwrap();
        tx.try_send(feed_envelope([0xbc; 32], &media)).unwrap();
        tx.try_send(feed_envelope(peer, &media)).unwrap();
        tx.try_send(feed_envelope(peer, &media)).unwrap();
        drop(tx);
        super::run_circuit_feed(
            services,
            rx,
            stream_tx,
            None,
            None,
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            None,
            super::CircuitFeedMode::Media {
                peer,
                channel: registration.chan,
                cipher: Arc::clone(&registration.cipher),
                receive_activity: Arc::default(),
                peer_delivered: Arc::default(),
                received_cells: None,
            },
        )
        .await;
        assert_eq!(media_rx.try_recv().unwrap(), packet);
        assert!(
            media_rx.try_recv().is_err(),
            "foreign peers and replays are dropped"
        );
        assert!(
            stream_rx.try_recv().is_err(),
            "private addresses never route files"
        );
        drop(registration);
        node.stop().await.unwrap();
    }

    #[tokio::test]
    async fn private_feed_liveness_requires_fresh_authenticated_data() {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        let (_dir, mut node, services) = offline_feed_fixture().await;
        let peer = [0xbd; 32];
        let (registration, mut media_rx, sender) = feed_media_receiver(peer, 0xbd01);
        let packet = feed_audio_packet();
        let mut valid = vec![crate::media::MEDIA_MAGIC];
        valid.extend_from_slice(sender.seal(&packet).unwrap().as_bytes());
        let mut fresh = vec![crate::media::MEDIA_MAGIC];
        fresh.extend_from_slice(sender.seal(&packet).unwrap().as_bytes());
        let mut corrupt = valid.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let activity = Arc::new(AtomicU64::new(0));
        let cases = [
            (
                veil_anonymity::circuit_data::CIRCUIT_PROBE_MAGIC.to_vec(),
                true,
                false,
            ),
            (feed_envelope(peer, b"file cell"), false, false),
            (feed_envelope([0xbe; 32], &valid), false, false),
            (feed_envelope(peer, &corrupt), false, false),
            (feed_envelope(peer, &valid), true, true),
            (feed_envelope(peer, &valid), false, false), // Authenticated replay.
            (feed_envelope(peer, &fresh), true, true),
        ];
        for (bytes, local_activity, peer_activity) in cases {
            let before = activity.load(Ordering::Acquire);
            let peer_delivered = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            let (stream_tx, mut stream_rx) = tokio::sync::mpsc::channel(1);
            tx.try_send(bytes).unwrap();
            drop(tx);
            super::run_circuit_feed(
                services.clone(),
                rx,
                stream_tx,
                None,
                None,
                Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
                None,
                super::CircuitFeedMode::Media {
                    peer,
                    channel: registration.chan,
                    cipher: Arc::clone(&registration.cipher),
                    receive_activity: Arc::clone(&activity),
                    peer_delivered: Arc::clone(&peer_delivered),
                    received_cells: None,
                },
            )
            .await;
            assert_eq!(activity.load(Ordering::Acquire) != before, local_activity);
            assert_eq!(peer_delivered.load(Ordering::Acquire), peer_activity);
            assert!(stream_rx.try_recv().is_err());
        }
        assert_eq!(media_rx.try_recv().unwrap(), packet);
        assert_eq!(media_rx.try_recv().unwrap(), packet);
        assert!(media_rx.try_recv().is_err());
        drop(registration);
        node.stop().await.unwrap();
    }

    struct FeedBus {
        me: [u8; 32],
        tx: tokio::sync::mpsc::Sender<Vec<u8>>,
        syns: std::sync::atomic::AtomicU64,
        first_syn: tokio::sync::Notify,
    }

    impl veil_onion_stream::CellSender for FeedBus {
        async fn send(&self, _dst: veil_onion_stream::Addr, cell: Vec<u8>) -> std::io::Result<()> {
            let syn = matches!(Frame::decode(&cell), Some(Frame::Syn { .. }));
            self.tx
                .try_send(feed_envelope(self.me, &cell))
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::WouldBlock, e.to_string()))?;
            if syn {
                self.syns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.first_syn.notify_one();
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn circuit_feed_media_passes_while_stream_arq_recovers_the_file() {
        use std::sync::{Arc, atomic::Ordering};
        use tokio::sync::mpsc;
        use veil_onion_stream::{Addr, Config, StreamMux};
        let (_dir, mut runtime, services) = offline_feed_fixture().await;
        let a = [0xa8; 32];
        let b = [0xaa; 32];
        let (a_wire_tx, a_wire_rx) = mpsc::channel(128);
        let (b_wire_tx, b_wire_rx) = mpsc::channel(128);
        let (a_in_tx, a_in_rx) = mpsc::channel(16);
        let (b_in_tx, mut b_in_rx) = mpsc::channel(1);
        b_in_tx
            .try_send((
                Addr {
                    node: a,
                    app: [0; 32],
                },
                vec![0xff],
            ))
            .unwrap();
        let feed_a = tokio::spawn(super::run_circuit_feed(
            services.clone(),
            a_wire_rx,
            a_in_tx,
            None,
            None,
            Arc::default(),
            None,
            super::CircuitFeedMode::Streams,
        ));
        let feed_b = tokio::spawn(super::run_circuit_feed(
            services,
            b_wire_rx,
            b_in_tx,
            None,
            None,
            Arc::default(),
            None,
            super::CircuitFeedMode::Streams,
        ));
        let sender_a = Arc::new(FeedBus {
            me: a,
            tx: b_wire_tx.clone(),
            syns: Default::default(),
            first_syn: Default::default(),
        });
        let sender_b = Arc::new(FeedBus {
            me: b,
            tx: a_wire_tx,
            syns: Default::default(),
            first_syn: Default::default(),
        });
        let cfg = Config {
            mss: 512,
            init_cwnd: 512,
            recv_window: 128 * 1024,
            init_rto_ms: 50,
            min_rto_ms: 40,
            max_rto_ms: 200,
            handshake_rto_ms: 50,
            ack_every: 1,
            ack_delay_ms: 1,
            max_retransmits: 32,
            ..Config::default()
        };
        let mux_a = StreamMux::new(a, sender_a.clone(), a_in_rx, cfg);
        let b_app = veil_app::address::app_id(&b, super::STREAM_NAMESPACE, super::STREAM_NAME);
        let stream = mux_a.open(Addr {
            node: b,
            app: b_app,
        });
        // Non-periodic contents expose segment duplication/reordering as well
        // as missing bytes; a repeating per-byte pattern would hide it.
        let mut state = 0x7f31_9d25u32;
        let bytes = (0..64 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect::<Vec<_>>();
        let expected = bytes.clone();
        let mut send_task = tokio::spawn(async move {
            stream.write_all(&bytes).await.unwrap();
            stream.finish().await.unwrap();
            stream
        });
        let (registration, mut media_rx, media_sender) = feed_media_receiver(a, 0xa801);
        let packet = feed_audio_packet();
        let sealed = media_sender.seal(&packet).unwrap();
        let mut media = vec![crate::media::MEDIA_MAGIC];
        media.extend_from_slice(sealed.as_bytes());
        let result = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            sender_a.first_syn.notified().await;
            // The first SYN is ahead of this audio in the real feed's FIFO,
            // and the stream queue is still occupied: that SYN must be shed.
            b_wire_tx.send(feed_envelope(a, &media)).await.unwrap();
            let got = tokio::time::timeout(std::time::Duration::from_millis(300), media_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(got, packet);
            assert_eq!(b_in_rx.try_recv().unwrap().1, vec![0xff]);
            let mux_b = StreamMux::new(b, sender_b, b_in_rx, cfg);
            let (mut incoming, addr) = mux_b.accept().await.unwrap();
            assert_eq!(addr.node, a);
            let mut received = Vec::new();
            let mut buf = [0u8; 2048];
            loop {
                let n = incoming.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            let _completed_sender = (&mut send_task).await.unwrap();
            assert_eq!(
                received, expected,
                "ARQ must preserve the entire file and its order"
            );
            assert!(
                sender_a.syns.load(Ordering::Relaxed) >= 2,
                "a real handshake retransmit repaired ingress loss"
            );
        })
        .await;
        if !send_task.is_finished() {
            send_task.abort();
            let _ = send_task.await;
        }
        feed_a.abort();
        let _ = feed_a.await;
        feed_b.abort();
        let _ = feed_b.await;
        drop((registration, mux_a, b_wire_tx));
        runtime.stop().await.unwrap();
        result.expect("file recovery and media must finish within the test budget");
    }

    #[tokio::test]
    async fn circuit_feed_stops_when_the_stream_mux_has_closed() {
        let (_dir, mut runtime, services) = offline_feed_fixture().await;
        let (stream_tx, stream_rx) = tokio::sync::mpsc::channel(1);
        drop(stream_rx);
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.try_send(feed_envelope([0x99; 32], b"stream cell"))
            .unwrap();
        // Leave the circuit sender open: only a closed mux can stop the feed.
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            super::run_circuit_feed(
                services,
                rx,
                stream_tx,
                None,
                None,
                Default::default(),
                None,
                super::CircuitFeedMode::Streams,
            ),
        )
        .await;
        drop(tx);
        runtime.stop().await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn isolated_media_pools_do_not_wait_for_file_or_video_pool_locks() {
        use std::sync::Arc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // Private offline fixture: no listeners, seeds, persistence or mining.
        let mut config = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
        config.identity.as_mut().unwrap().role = veil_cfg::NodeRole::Leaf;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        config.anonymity.receive_anonymous = false;
        veil_cfg::save_config(&path, &config).unwrap();
        let mut runtime = veil_node_runtime::NodeRuntime::start(&path, true)
            .await
            .unwrap();
        let me = runtime.access().local_node_id();
        let (in_tx, _in_rx) = tokio::sync::mpsc::channel(4);
        let files = super::try_open_circuit(me, in_tx, CircuitMode::PublishedRendezvous).unwrap();
        let audio = files.isolated_producer(crate::media::LocalMediaPlane::Primary);
        let video = files.isolated_producer(crate::media::LocalMediaPlane::Secondary);
        let screen = files.isolated_producer(crate::media::LocalMediaPlane::Screen);
        assert!(screen.private_outbound_registration);
        assert_eq!(screen.local_datagram_lane, veil_proto::priority::BACKGROUND);
        assert!(files.private_outbound_registration);
        assert!(audio.private_outbound_registration && video.private_outbound_registration);
        // Receive authentication remains common to files and all media producers.
        assert!(Arc::ptr_eq(&files.peer_tags, &audio.peer_tags));
        assert!(Arc::ptr_eq(&files.peer_aliases, &video.peer_aliases));
        let held_files = files.outbound_circuits.lock().await;
        let held_video = video.outbound_circuits.lock().await;
        let held_video_opening = video.outbound_opening.lock().await;
        let sender = crate::media::cipher_for_test(&[0x8b; 32], &[1; 32], &[2; 32]).unwrap();
        let sealed = sender.seal(b"offline fixture").unwrap();
        let screen_sealed = sender
            .seal_on_plane(crate::media::LocalMediaPlane::Screen, b"screen")
            .unwrap();
        let result = tokio::time::timeout(Duration::from_millis(100), async {
            audio
                .ensure_outbound_opening([0x8b; 32], super::RouteClass::Bulk)
                .await;
            let audio_result = audio.send_datagram([0x8b; 32], &sealed).await;
            screen
                .ensure_outbound_opening([0x8b; 32], super::RouteClass::Bulk)
                .await;
            audio_result || screen.send_datagram([0x8b; 32], &screen_sealed).await
        })
        .await;
        drop((held_files, held_video, held_video_opening));
        runtime.stop().await.unwrap();
        assert!(
            !result.unwrap(),
            "no route on the offline fixture; no stall either"
        );
    }

    /// Install one circuit in a relay-side table and let `secs_between` seconds
    /// pass between touches, `touches` times, running the GC at every step the
    /// way the maintenance tick does. Returns whether the circuit is still
    /// installed at the end.
    fn circuit_survives(secs_between: u64, touches: u32) -> bool {
        use veil_anonymity::circuit_setup::CircuitInstall;
        use veil_anonymity::circuit_table::CircuitTable;

        let table = CircuitTable::new();
        let prev = [0x11u8; 32];
        let install = CircuitInstall {
            circuit_id_in: 7,
            circuit_id_out: 8,
            circuit_key: [0x22u8; 32],
            cell_bytes: veil_anonymity::circuit_data::CircuitCellBytes::legacy(),
        };
        let mut now = 1_000_000u64;
        table
            .install(&install, prev, Some([0x33u8; 32]), now)
            .expect("installs");
        for _ in 0..touches {
            now += secs_between;
            table.gc(now);
            if let Some(state) = table.lookup_forward(&prev, 7) {
                state.touch(now);
            } else {
                return false;
            }
        }
        now += secs_between;
        table.gc(now);
        table.lookup_forward(&prev, 7).is_some()
    }

    /// The heartbeat's ONLY remaining job is keeping the relay-side circuit
    /// state out of the idle GC, so the cadence has to be checked against what
    /// that GC actually does — not against what the const assert assumes it
    /// does. The assert is arithmetic over two constants; this exercises
    /// `CircuitTable::gc` itself.
    ///
    /// The budget is the WORST gap: two consecutive misses means three gaps at
    /// the longest jittered draw must still fit inside the TTL.
    #[test]
    fn the_heartbeat_cadence_outruns_the_relays_idle_gc() {
        assert!(
            circuit_survives(CIRCUIT_HEARTBEAT_MAX_SECS, 6),
            "a heartbeat at the longest jittered wait must keep the circuit installed"
        );
        assert!(
            circuit_survives(CIRCUIT_HEARTBEAT_MAX_SECS * 3, 3),
            "two consecutive misses at the longest wait must still be survivable"
        );
    }

    /// The other half: the GC really does evict, so the test above is not
    /// passing because nothing ever expires.
    ///
    /// Break-check for the pair: raise CIRCUIT_HEARTBEAT_INTERVAL_SECS past the
    /// budget and the const assert stops the build before either runs.
    #[test]
    fn a_circuit_left_longer_than_the_ttl_is_evicted() {
        let ttl = veil_anonymity::circuit_table::DEFAULT_CIRCUIT_TTL_SECS;
        assert!(
            !circuit_survives(ttl + 1, 1),
            "the GC must evict a circuit idle past its TTL"
        );
    }

    /// Every draw must land inside the advertised band, and the band must not
    /// collapse to a point — an exactly periodic cell was the pattern this
    /// replaces.
    #[test]
    fn the_heartbeat_wait_is_drawn_inside_its_band() {
        let base = CIRCUIT_HEARTBEAT_INTERVAL.as_secs();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..256 {
            let w = circuit_heartbeat_wait();
            assert!(
                w.as_secs() >= base * 8 / 10 && w.as_secs() <= CIRCUIT_HEARTBEAT_MAX_SECS,
                "wait {}s outside the band",
                w.as_secs()
            );
            seen.insert(w.as_millis());
        }
        assert!(seen.len() > 32, "jitter collapsed to {} values", seen.len());
    }

    #[test]
    fn circuit_env_is_strict_opt_in() {
        for value in [
            "1",
            "true",
            "TRUE",
            " yes ",
            "On",
            "published",
            "prod",
            "production",
        ] {
            assert_eq!(
                circuit_env_value_mode(value),
                Some(CircuitMode::PublishedRendezvous),
                "{value:?} should opt into published-rendezvous circuit mode"
            );
        }
        for value in ["validation", "legacy", "min-routing", "min_routing"] {
            assert_eq!(
                circuit_env_value_mode(value),
                Some(CircuitMode::ValidationMinRouting),
                "{value:?} should opt into validation circuit mode"
            );
        }
        for value in ["", "0", "false", "no", "off", "anything-else"] {
            assert!(
                circuit_env_value_mode(value).is_none(),
                "{value:?} should leave circuit mode off"
            );
        }
    }

    /// Every send-path budget must track the POLICY, not a legacy constant.
    ///
    /// Two halves, and they check different things:
    ///
    /// * the formula still agrees bit-for-bit with the onion-stream crate's own
    ///   `MAX_CELL` derivation *at the legacy size* — that tie is what says the
    ///   arithmetic was moved, not rewritten;
    /// * the live budgets follow `choose_cell_bytes`, so a policy change cannot
    ///   leave the send path sizing against a cell nobody builds any more.
    ///
    /// If the policy moves again, the second half is re-derived from it — the
    /// literal below is a statement of the current choice, not a magic number.
    #[test]
    fn the_send_path_budgets_track_the_policy_not_the_legacy_cell() {
        use veil_anonymity::circuit_data::{CircuitCellBytes, LEN_PREFIX};

        assert_eq!(
            circuit_mss_for(CircuitCellBytes::legacy()),
            MAX_CELL - COOKIE_LEN - CIRCUIT_PEER_TAG_LEN - DATA_OVERHEAD,
            "the moved arithmetic must still reproduce the crate's own ceiling"
        );

        let policy = veil_anonymity::circuit_origin::choose_cell_bytes();
        assert_eq!(policy.get(), 2048, "the current choice, stated on purpose");
        assert_eq!(circuit_env_max(), policy.get() - LEN_PREFIX);
        assert!(
            circuit_env_max() < MAX_CELL,
            "a policy at the legacy size would make this test vacuous"
        );
        assert!(
            media_batch_body_max() > 0 && media_batch_body_max() < circuit_env_max(),
            "the media batch budget must stay a real, bounded number"
        );
    }

    /// A stream frame plus its splice header must fill EXACTLY one cell, at any
    /// size a circuit may negotiate — not just the legacy one.
    ///
    /// This is the property that pinned the whole network to 16384: the framer
    /// cut to a compile-time maximum, so a smaller circuit would have refused
    /// its own frames. Asserting it across the range is what lets
    /// `choose_cell_bytes` return something else without the data path being
    /// re-derived by hand.
    #[test]
    fn a_full_frame_fills_exactly_one_cell_at_every_negotiable_size() {
        use veil_anonymity::circuit_data::{
            CIRCUIT_PAYLOAD_BYTES, CircuitCellBytes, LEN_PREFIX, MIN_CIRCUIT_CELL_BYTES,
        };
        for bytes in [MIN_CIRCUIT_CELL_BYTES, 2048, 4096, CIRCUIT_PAYLOAD_BYTES] {
            let cell = CircuitCellBytes::new(bytes).expect("inside the negotiable range");
            let mss = circuit_mss_for(cell);
            let payload = vec![0xABu8; mss];
            let data = Frame::Data {
                stream_id: 7,
                seq: 0,
                win: 1024,
                payload: &payload,
            }
            .encode();
            assert_eq!(
                LEN_PREFIX + COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + data.len(),
                bytes,
                "a full DATA frame must fill exactly one {bytes}-byte cell"
            );
        }
    }

    #[test]
    fn protected_circuit_envelopes_fit_one_cell_without_reducing_data_mss() {
        const LEGACY_MSS: usize =
            circuit_mss_for(veil_anonymity::circuit_data::CircuitCellBytes::legacy());
        let payload = [0xABu8; LEGACY_MSS];
        let data = Frame::Data {
            stream_id: 7,
            seq: 0,
            win: 1024,
            payload: &payload,
        }
        .encode();
        assert_eq!(
            COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + data.len(),
            MAX_CELL,
            "protected DATA must still exactly fill one CircuitData inner cell"
        );
        assert_eq!(
            LEGACY_MSS,
            MAX_CELL - COOKIE_LEN - CIRCUIT_PEER_TAG_LEN - DATA_OVERHEAD
        );

        let syn = Frame::Syn {
            stream_id: 7,
            isn: 11,
            win: 4096,
        }
        .encode();
        let syn_ack = Frame::SynAck {
            stream_id: 7,
            isn: 13,
            win: 4096,
            ack: 11,
        }
        .encode();
        assert!(COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + 1 + CIRCUIT_INTRO_LEN + syn.len() <= MAX_CELL);
        assert!(
            COOKIE_LEN + CIRCUIT_PEER_TAG_LEN + 1 + CIRCUIT_INTRO_LEN + syn_ack.len() <= MAX_CELL
        );
    }

    #[test]
    fn datagram_data_cell_fits_authenticated_delivery_envelope() {
        assert_eq!(
            DATAGRAM_AUTH_DELIVER_MAX,
            veil_proto::MAX_AUTH_DELIVER_MSG_BYTES,
            "the fallback bound must track AuthAppDeliver's wire cap"
        );
        assert_eq!(
            DATAGRAM_AUTH_SIGNATURE_MAX,
            veil_proto::AuthAppDeliver::MAX_SIG_LEN,
            "the fallback headroom must track AuthAppDeliver's signature cap"
        );
        let payload = vec![0xCDu8; DATAGRAM_MSS];
        let data = Frame::Data {
            stream_id: 9,
            seq: 0,
            win: 4096,
            payload: &payload,
        }
        .encode();
        assert_eq!(data.len(), DATAGRAM_MAX_CELL);
        assert!(
            data.len() + DATAGRAM_AUTH_SIGNATURE_MAX + 128 <= DATAGRAM_AUTH_DELIVER_MAX,
            "fallback DATA plus the maximum authenticated envelope must fit"
        );
    }

    #[test]
    fn stream_peer_intro_plaintext_is_bound_to_peer_tag() {
        let sender = [0x11u8; 32];
        let tag = [0x22u8; CIRCUIT_PEER_TAG_LEN];
        let plaintext = stream_peer_intro_plaintext(&sender, &tag);
        assert_eq!(
            parse_stream_peer_intro_plaintext(&tag, &plaintext),
            Some(sender)
        );

        let mut other_tag = tag;
        other_tag[0] ^= 0x01;
        assert_eq!(
            parse_stream_peer_intro_plaintext(&other_tag, &plaintext),
            None
        );

        let mut wrong_domain = plaintext;
        wrong_domain[0] ^= 0x01;
        assert_eq!(parse_stream_peer_intro_plaintext(&tag, &wrong_domain), None);
    }

    fn ad_signed_by(
        issuer_pk: &[u8],
        receiver: [u8; 32],
    ) -> veil_anonymity::rendezvous::RendezvousAd {
        use base64::Engine as _;
        veil_anonymity::rendezvous::RendezvousAd {
            receiver_node_id: receiver,
            rendezvous_node_id: [0x52; 32],
            auth_cookie: [0x0C; 16],
            receiver_x25519_pk: [0x25; 32],
            valid_from_unix: 0,
            valid_until_unix: 0,
            issuer_pk: base64::engine::general_purpose::STANDARD.encode(issuer_pk),
            issuer_algo: veil_types::SignatureAlgorithm::Ed25519,
            signature: Vec::new(),
            push_envelope: Vec::new(),
            capability_token: Vec::new(),
            wake_hmac_envelope: Vec::new(),
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: Vec::new(),
            wire_version: 5,
        }
    }

    #[test]
    fn warm_media_spreads_only_equally_fresh_same_device_ads() {
        let mut a = ad_signed_by(&[1; 32], [2; 32]);
        a.valid_from_unix = 100;
        let mut b = a.clone();
        b.rendezvous_node_id = [3; 32];
        let mut older = b.clone();
        older.valid_from_unix = 99;
        let mut other = b.clone();
        other.receiver_x25519_pk = [4; 32];
        for last in [older, other] {
            let mut ads = vec![a.clone(), b.clone(), last.clone()];
            super::spread_warm_media_ads(&mut ads, 3);
            assert_eq!(ads[0].rendezvous_node_id, b.rendezvous_node_id);
            assert_eq!(ads[1].rendezvous_node_id, a.rendezvous_node_id);
            assert_eq!(ads[2].valid_from_unix, last.valid_from_unix);
            assert_eq!(ads[2].receiver_x25519_pk, last.receiver_x25519_pk);
        }
        super::spread_warm_media_ads(&mut [], 0);
    }

    #[test]
    fn stream_rendezvous_ranking_prefers_current_registration_over_relay_id() {
        let mut retired = ad_signed_by(&[1; 32], [2; 32]);
        retired.rendezvous_node_id = [0x10; 32];
        retired.valid_from_unix = 100;
        let mut current = retired.clone();
        current.rendezvous_node_id = [0xf0; 32];
        current.valid_from_unix = 200;
        let mut ads = vec![retired.clone(), current.clone()];
        super::rank_stream_rendezvous_ads(&mut ads, &[]);
        assert_eq!(ads[0].rendezvous_node_id, current.rendezvous_node_id);

        // An explicit local setting is still honored; it is not a compiled
        // default from a prior stand run.
        super::rank_stream_rendezvous_ads(&mut ads, &["10".to_owned()]);
        assert_eq!(ads[0].rendezvous_node_id, retired.rendezvous_node_id);

        // Per-relay deduplication must keep the new registration cookie.
        current.rendezvous_node_id = retired.rendezvous_node_id;
        current.auth_cookie = [9; 16];
        let mut ads = vec![retired, current];
        super::rank_stream_rendezvous_ads(&mut ads, &[]);
        let mut seen = std::collections::HashSet::new();
        ads.retain(|ad| seen.insert(ad.rendezvous_node_id));
        assert_eq!(ads.len(), 1);
        assert_eq!(ads[0].auth_cookie, [9; 16]);
    }

    #[test]
    fn stream_rendezvous_ranking_is_stable_with_equal_generation() {
        let mut a = ad_signed_by(&[1; 32], [2; 32]);
        a.rendezvous_node_id = [0x10; 32];
        a.valid_from_unix = 200;
        let mut b = a.clone();
        b.rendezvous_node_id = [0xf0; 32];
        let mut duplicate = a.clone();
        duplicate.auth_cookie = [9; 16];
        let mut ads = vec![b, a, duplicate];
        super::rank_stream_rendezvous_ads(&mut ads, &[]);
        assert_eq!(ads[0].rendezvous_node_id, [0x10; 32]);
        assert_eq!(ads[0].auth_cookie, [0x0c; 16]);
        assert_eq!(ads[1].auth_cookie, [9; 16]);
        assert_eq!(ads[2].rendezvous_node_id, [0xf0; 32]);
    }

    /// A route opened to an identity over a device's ad is answered by that
    /// device, under the id its key hashes to.
    #[test]
    fn a_route_to_an_identity_names_the_device_that_answers_it() {
        let aliases = veil_onion_stream::PeerAliases::default();
        let device_key = [0xD1u8; 32];
        let device = *blake3::hash(&device_key).as_bytes();
        let identity = [0x1Du8; 32];
        note_answering_device(&aliases, &ad_signed_by(&device_key, identity), identity);
        assert_eq!(aliases.lock().unwrap().get(&device), Some(&identity));

        // A node that signs its own ad answers as itself: nothing to alias.
        let solo = veil_onion_stream::PeerAliases::default();
        note_answering_device(&solo, &ad_signed_by(&device_key, device), device);
        assert!(solo.lock().unwrap().is_empty());
    }
}
