//! Cold-start ML-KEM-768 EK resolver — fetches a recipient's current
//! ML-KEM encapsulation key from the DHT and populates `peer_mlkem_keys`
//! so subsequent E2E-encrypted sends work without a prior session
//! handshake.  **Epic 486.1 slice 3** (audit batch 2026-05-23).
//!
//! ## Why it exists
//!
//! Pre-fix the `peer_mlkem_keys` cache was populated **only** at
//! handshake completion (see. `peer_handshake.rs::cache.insert`).  IPC
//! client sends to peers without a direct session would hit the
//! "no recipient_ek" branch in `veil-ipc::handlers::send::handle_ipc_send`
//! and return `NO_E2E_KEY` silently.
//!
//! Every sovereign identity already publishes a signed `MlKemKeyCert`
//! to its canonical DHT slot at startup and re-publishes every 6 hours
//! (Epic 462.12 / `runtime/sovereign_republish.rs`).  This resolver
//! closes the loop: when IPC encounters a cache miss, it queries the
//! DHT, verifies the cert chain, and populates the cache.
//!
//! ## Resolution pipeline
//!
//! 1. Recursive-walk `IdentityDocument::dht_key(target_node_id)`
//!    → decode + verify Ed25519 / Falcon-512 master signature + freshness.
//! 2. Recursive-walk `InstanceRegistry::dht_key(target_node_id)`
//!    → decode + verify Ed25519 sig against one of the document's subkeys.
//! 3. Pick the most-recent-active instance by `last_seen_unix_ms`.
//! 4. Recursive-walk `MlKemKeyCert::dht_key(target_node_id, instance_id)`
//!    → decode + verify via `mlkem_fanout::verify_mlkem_cert_in_interval(cert, doc, now)`.
//! 5. Insert `(node_id, (ek, Instant::now()))` into `peer_mlkem_keys`.
//! 6. Return the EK bytes so that the IPC handler can retry encryption.
//!
//! ## Failure semantics
//!
//! Every error path returns `None` to the caller (see. trait contract in
//! `veil_types::MlKemEkResolver`).  Diagnostic detail lands in the
//! `NodeLogger` (debug level) — operators turn it on via
//! `[global] log_level = "debug"`.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey as EdVerifyingKey};
use rand_core::RngCore;
use veil_dht::KademliaService;
use veil_dispatcher::PendingRecursive;
use veil_e2e::PeerMlKemCache;
#[cfg(test)]
use veil_identity::mlkem_fanout::verify_mlkem_cert;
use veil_identity::mlkem_fanout::{
    VerifiedMlkemCert, verify_mlkem_cert_in_interval, verify_relay_key_in_interval,
};
use veil_identity::publication_time::PublicationTimeInterval;
use veil_identity::publication_time_transport::PublicationTimeSource;
#[cfg(test)]
use veil_identity::verify::verify_identity_document;
use veil_identity::verify::verify_identity_document_in_interval;
use veil_observability::NodeLogger;
use veil_proto::header::FrameHeader;
use veil_proto::identity_document::{IdentityDocument, document_cache_query};
use veil_proto::instance_registry::{INSTANCE_REGISTRY_SIG_CONTEXT, InstanceRegistry};
use veil_proto::ipc::{KeyDiagnosticKind as DetailKind, KeyDiagnosticStage as DetailStage};
use veil_proto::mlkem_cert::MlKemKeyCert;
use veil_proto::relay_key::RelayKeyRecord;
use veil_proto::routing::{RecursiveQueryPayload, recursive_query_type};
use veil_session::SessionTxRegistry;
use veil_types::{
    KeyLookupFailureCounts, MlKemEkResolver, NodeIdBytes, PeerLruCache, RelayKeyResolver,
};
use veil_util::{lock, rlock, wlock};

use crate::mlkem_cert_store::{CertRecall, MlKemCertStore};

/// Default per-step timeout when none is configured (3 sec).  Three
/// sequential DHT walks (doc + registry + cert) so total budget caps
/// at ~9 sec in the worst case.
const DEFAULT_STEP_TIMEOUT: Duration = Duration::from_secs(3);

/// Independent instance slots may wait on silent replicas. Walk a bounded
/// number together so a full 16-instance registry needs four certificate
/// windows rather than sixteen, without changing any replica's freshness
/// window or the global pending-query cap.
const MAX_CONCURRENT_CERT_WALKS: usize = 4;

/// TTL for the verified-cert fast-path cache. A recipient's ML-KEM EK changes
/// rarely: on a new instance (fresh install / identity reset), or on the
/// recipient's scheduled mailbox-key rotation, which defaults to once every
/// eight days. Between those, the 6-hourly `MlKemKeyCert` republish only
/// refreshes the signature + timestamp, so a previously-verified
/// [`VerifiedMlkemCert`] stays usable.
///
/// Sealing to a stale entry is safe rather than merely likely-safe: the
/// recipient keeps each retired key decrypt-capable for
/// [`veil_e2e::MLKEM_SEED_MIN_OVERLAP_SECS`] (over a week), which this 30-min
/// window sits far inside. So the TTL is a freshness/bandwidth trade — one DHT
/// walk shared across an active conversation's live-E2E encrypts AND its
/// offline mailbox seals — not a correctness boundary.
pub(crate) const CERT_CACHE_TTL: Duration = Duration::from_secs(30 * 60);

/// `node_id → (verified cert, when-resolved)`. Shared across the live-E2E and
/// offline-mailbox-seal resolver instances (both built over `self.identity`),
/// so a live send warms the cache the subsequent seal reuses — this is what
/// makes the offline-deposit path fast + resilient to transient DHT misses
/// (it used to do a fresh 3-step DHT walk on **every** seal). LRU-bounded by
/// [`MAX_PEER_MLKEM_CACHE`](veil_proto::budget::MAX_PEER_MLKEM_CACHE).
pub type PeerMlKemCertCache =
    std::collections::HashMap<[u8; 32], (VerifiedMlkemCert, std::time::Instant)>;

/// `(node_id, instance_id) → (verified cert, when-resolved)` — the
/// per-DEVICE sibling of [`PeerMlKemCertCache`].
///
/// The node-keyed cache holds ONE row per identity and so cannot answer "the
/// certificate of the device my session terminates at" for a multi-device
/// peer: whichever row it holds is the one the singular walk's zero-valued
/// freshness tie handed it. The targeted resolve
/// ([`DhtMlKemEkResolver::fetch_verified_cert_for_instance`]) caches here
/// instead, keyed by the device it was actually asked about, and deliberately
/// does NOT write the node-keyed caches — those answer the broader
/// identity-shaped question and must keep answering it unchanged.
pub type PeerInstanceCertCache =
    std::collections::HashMap<([u8; 32], [u8; 16]), (VerifiedMlkemCert, std::time::Instant)>;

/// What a per-device fan-out resolve produced, and what happened to the devices
/// it produced nothing for.
///
/// The certificates alone could not tell the seal path why it had none, and
/// "none" has two causes that call for opposite responses: a recipient nobody
/// has ever resolved has no key and never will until it publishes one, while a
/// recipient whose remembered certificates have all run past their signed
/// window WAS known and needs only to come online and republish. Collapsing
/// both into an empty vector is what made 45 minutes of identical
/// `PeerUnresolved` lines say nothing about which had happened.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ResolvedCerts {
    /// The devices that can be sealed for.
    pub certs: Vec<VerifiedMlkemCert>,
    /// Devices whose only available material was a remembered certificate whose
    /// own signed validity window has closed.
    pub expired_devices: usize,
    /// Devices the DHT did not answer for and that were never remembered.
    pub unknown_devices: usize,
    /// How far the resolve actually got before it produced nothing.
    pub stage: ResolveStage,
}

/// How far a fan-out resolve got before it ran out of things to ask.
///
/// A fan-out needs three records, and only the LAST of them is about
/// certificates at all: the recipient's identity document, the instance
/// registry that names its devices, and then one certificate per device.
/// Missing any of the three ends with an empty `certs`, and the seal path
/// reported all three as "the recipient has never published a certificate" —
/// a sentence about the recipient's devices, said when we may never have
/// learned that the recipient HAS any. Two live-stand iterations were spent
/// looking for a certificate problem that was never the failing step.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ResolveStage {
    /// The recipient's devices were enumerated and each one was asked about.
    /// Whatever went wrong is then genuinely about certificates.
    #[default]
    Fanned,
    /// The recipient's identity document did not resolve, so its devices were
    /// never enumerated and no certificate was ever asked for.
    DocumentUnresolved,
    /// The document resolved, but the instance registry naming the recipient's
    /// devices did not — the same "no devices to ask" outcome, one step later.
    RegistryUnresolved,
}

/// Whether a cached certificate is still one this node may seal to.
///
/// TWO CLOCKS, and only one of them was consulted. The cache TTL says how long
/// ago this row was verified; `valid_until_unix` is what the OWNER signed, and
/// it is the half that says whether the key is still theirs. A certificate
/// expiring in a minute entered the cache and was then used to seal for the
/// remaining twenty-nine of the TTL -- to a key its owner had already stopped
/// standing behind.
///
/// Both, therefore: recently verified AND not past its signed life. The store
/// applies the same rule when it prunes rows (`valid_until_unix >= now`), so
/// this is the read path catching up with the one beside it.
/// Wall-clock seconds, or 0 when the clock is before the epoch.
///
/// 0 makes every signed window look open, which is the same answer the code
/// gave before any of this existed: a broken clock must not turn into a
/// refusal to talk to anybody.
fn unix_now() -> u64 {
    veil_identity::certificate_clock::now()
}

pub(crate) async fn current_certificate_time(
    source: Option<&PublicationTimeSource>,
    logger: &NodeLogger,
) -> Option<PublicationTimeInterval> {
    let Some(source) = source else {
        return Some(unix_now().into());
    };
    match source
        .current()
        .await
        .and_then(|time| time.current_interval())
    {
        Ok(time) => Some(time),
        Err(error) => {
            logger.debug(
                "mlkem_resolver.publication_time_unavailable",
                error.to_string(),
            );
            None
        }
    }
}

fn cert_is_still_usable(
    cert: &VerifiedMlkemCert,
    cached_at: &std::time::Instant,
    ttl: std::time::Duration,
    time: impl Into<PublicationTimeInterval>,
) -> bool {
    cached_at.elapsed() < ttl
        && time
            .into()
            .is_covered_by(cert.valid_from_unix, cert.valid_until_unix)
}

impl ResolvedCerts {
    /// One resolved certificate — the shape the caller that already holds a
    /// cert needs to speak the same language as a fan-out.
    #[must_use]
    pub fn just(cert: VerifiedMlkemCert) -> Self {
        Self {
            certs: vec![cert],
            expired_devices: 0,
            unknown_devices: 0,
            stage: ResolveStage::Fanned,
        }
    }

    /// The resolve that never learned who the recipient's devices are.
    #[must_use]
    pub fn stopped_at(stage: ResolveStage) -> Self {
        Self {
            stage,
            ..Self::default()
        }
    }

    /// Whether nothing can be sealed for.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }
}

/// DHT-driven impl of [`MlKemEkResolver`].  Wraps the same set of
/// `Arc`-shared runtime components that `NodeRuntime::dht_recursive_get`
/// uses, plus a write-through to `peer_mlkem_keys` cache.
pub struct DhtMlKemEkResolver {
    dht: Arc<KademliaService>,
    session_tx_registry: Arc<RwLock<SessionTxRegistry>>,
    pending_recursive: Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
    local_node_id: [u8; 32],
    peer_mlkem_keys: Arc<RwLock<PeerMlKemCache>>,
    /// `peer → device X25519 key`, the ratchet counterpart of
    /// `peer_mlkem_keys`.
    ///
    /// Written here because this is the only place a certificate is verified,
    /// and read by the frame dispatcher, which decides sender provenance on a
    /// synchronous path that cannot walk a DHT. Two maps rather than one
    /// because the dispatcher must not depend on this crate.
    peer_ratchet_keys: Arc<RwLock<veil_e2e::PeerRatchetKeyCache>>,
    /// Verified-cert fast-path cache (see [`PeerMlKemCertCache`]). Shared with
    /// the other resolver instance over `self.identity` so live + seal paths
    /// warm each other.
    cert_cache: Arc<RwLock<PeerMlKemCertCache>>,
    /// Per-device verified-cert cache (see [`PeerInstanceCertCache`]). Built
    /// fresh per resolver rather than threaded through `new` like `cert_cache`:
    /// its one consumer is the direct-session seal path, which talks to the
    /// long-lived IPC-server resolver, so there is no second instance to share
    /// warmth with.
    instance_cert_cache: Arc<RwLock<PeerInstanceCertCache>>,
    /// Verified certificates that outlive the process. Consulted only when the
    /// DHT answers nothing, and every row re-verified there and then — see
    /// [`MlKemCertStore`].
    ///
    /// The two caches above are RAM and expire on a TTL somebody chose; a
    /// device off longer than that TTL had nothing anywhere, and its
    /// certificate slot has exactly one writer — itself — so no other device of
    /// its family could answer for it either. That is the whole of the
    /// production failure this field exists for.
    cert_store: Arc<MlKemCertStore>,
    logger: Arc<NodeLogger>,
    step_timeout: Duration,
    /// Verified-cert cache TTL. Defaults to [`CERT_CACHE_TTL`]; overridable
    /// via [`with_cert_ttl`](Self::with_cert_ttl) for tests.
    cert_ttl: Duration,
    /// Documents already checked by this resolver. A certificate TTL is not
    /// permission to ignore a newer signed revocation in the local DHT.
    checked_documents: Mutex<std::collections::HashMap<NodeIdBytes, CheckedDocument>>,
    /// Successful signature checks for the current local registry bytes.
    checked_registries: Mutex<PeerLruCache<CheckedRegistry>>,
    /// Overlapping document or instance-registry requests for one DHT key
    /// share a replica walk. Each caller still verifies the candidates.
    record_walks: Mutex<RecordWalks>,
    /// One walk per device at a time: callers asking for the same device while
    /// a walk is running wait for it and read what it found.
    instance_walk_gates: Arc<Mutex<InstanceWalkGates>>,
    /// Walks that found nothing: when the last one ended, and how many in a
    /// row. See [`miss_window`].
    instance_walk_misses:
        Arc<RwLock<std::collections::HashMap<InstanceKey, (std::time::Instant, u32)>>>,
    /// How long a miss is believed. [`INSTANCE_MISS_TTL`] outside tests.
    instance_miss_ttl: Duration,
    /// Walks past both caches, for the tests that hold the gate to its word.
    instance_walks: Arc<std::sync::atomic::AtomicUsize>,
    /// Per-resolver, fixed-size diagnostics. No destination-derived state.
    key_lookup_failures: [AtomicU32; 6],
    diagnostic_events: Option<Arc<veil_ipc::EventBus>>,
    publication_time: Option<Arc<PublicationTimeSource>>,
    /// Added to every instance walk. Zero outside tests; a test sets it so
    /// that concurrent callers really do overlap a walk, which an empty DHT —
    /// answering at once — would otherwise never let them do.
    instance_walk_delay: Duration,
}

struct CheckedDocument {
    digest: [u8; 32],
}

struct CheckedRegistry {
    digest: blake3::Hash,
    signing_key: [u8; 32],
    registry: Arc<InstanceRegistry>,
}

/// What one certificate walk is for: a node, and the device of it when a
/// device was named (`None` = the node's current certificate, whichever device).
type InstanceKey = ([u8; 32], Option<[u8; 16]>);
type InstanceWalkGates = std::collections::HashMap<InstanceKey, Arc<tokio::sync::Mutex<()>>>;

#[repr(usize)]
enum KeyLookupFailure {
    Document,
    Registry,
    Certificate,
    Expired,
    Authorization,
    NegativeCache,
}

const MAX_RECORD_WALKS: usize = 64;
type RecordWalks = std::collections::HashMap<[u8; 32], Arc<RecordWalk>>;

struct RecordWalk {
    deadline: tokio::time::Instant,
    candidates: tokio::sync::OnceCell<Vec<Vec<u8>>>,
}

/// Keep the wave alive through authorization, then discard the last result.
/// OnceCell cancellation lets a remaining caller replace the initializer;
/// retries retain the first wave's deadline, never restart its replica window.
struct RecordWalkLease<'a> {
    walks: &'a Mutex<RecordWalks>,
    key: [u8; 32],
    walk: Arc<RecordWalk>,
}

impl<'a> RecordWalkLease<'a> {
    fn try_new(walks: &'a Mutex<RecordWalks>, key: [u8; 32], timeout: Duration) -> Option<Self> {
        let mut entries = lock!(walks);
        let walk = if let Some(walk) = entries.get(&key) {
            Arc::clone(walk)
        } else {
            // Saturation only disables coalescing for a new key, never lookup.
            if entries.len() >= MAX_RECORD_WALKS {
                return None;
            }
            let walk = Arc::new(RecordWalk {
                deadline: tokio::time::Instant::now() + timeout,
                candidates: tokio::sync::OnceCell::new(),
            });
            entries.insert(key, Arc::clone(&walk));
            walk
        };
        Some(Self { walks, key, walk })
    }

    async fn collect<F: std::future::Future<Output = Vec<Vec<u8>>>>(
        lease: Option<&Self>,
        timeout: Duration,
        fetch: impl FnOnce(Duration) -> F,
    ) -> Vec<Vec<u8>> {
        match lease {
            Some(lease) => lease
                .walk
                .candidates
                .get_or_init(|| {
                    fetch(
                        lease
                            .walk
                            .deadline
                            .saturating_duration_since(tokio::time::Instant::now()),
                    )
                })
                .await
                .clone(),
            None => fetch(timeout).await,
        }
    }
}

impl Drop for RecordWalkLease<'_> {
    fn drop(&mut self) {
        let mut entries = lock!(self.walks);
        if Arc::strong_count(&self.walk) == 2
            && entries
                .get(&self.key)
                .is_some_and(|walk| Arc::ptr_eq(walk, &self.walk))
        {
            entries.remove(&self.key);
        }
    }
}

/// Own the map entry while holding OR waiting for its async turn. A cancelled
/// waiter must not remove the current owner's gate; the last caller removes
/// only its own entry, including cancellation and unwinding.
struct InstanceWalkGate<'a> {
    gates: &'a Mutex<InstanceWalkGates>,
    key: InstanceKey,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl<'a> InstanceWalkGate<'a> {
    fn new(gates: &'a Mutex<InstanceWalkGates>, key: InstanceKey) -> Self {
        let gate = Arc::clone(
            lock!(gates)
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        );
        Self { gates, key, gate }
    }
}

impl Drop for InstanceWalkGate<'_> {
    fn drop(&mut self) {
        let mut gates = lock!(self.gates);
        if Arc::strong_count(&self.gate) == 2
            && gates
                .get(&self.key)
                .is_some_and(|gate| Arc::ptr_eq(gate, &self.gate))
        {
            gates.remove(&self.key);
        }
    }
}

/// This is a gauge, unlike the resolver's cumulative instance_walks counter.
/// A caller's timeout may drop the walk at either await, before its normal exit.
struct ActiveInstanceWalk<'a> {
    counter: &'a std::sync::atomic::AtomicUsize,
    concurrent: usize,
}

impl<'a> ActiveInstanceWalk<'a> {
    fn new(counter: &'a std::sync::atomic::AtomicUsize) -> Self {
        Self {
            counter,
            concurrent: counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1,
        }
    }
}

impl Drop for ActiveInstanceWalk<'_> {
    fn drop(&mut self) {
        self.counter
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// How long a device whose certificate walk found nothing is left alone.
///
/// A walk is three DHT rounds, 3–6 s, and a miss was never remembered, so every
/// send to a device that publishes nothing — an absent sibling, most often —
/// walked again, in parallel with every other send to it. Measured on a stand
/// right after a restart: thirty walks at once for one absent device, every one
/// empty, filling the 32 send slots of the app's connection, while a message to
/// a live device waited behind them for over a minute.
///
/// Ten seconds, not more: the node-wide resolve shares this memory, and right
/// after a restart the DHT is cold enough that a LIVE peer's first walk can
/// miss (measured twice on the stand). A long memory would leave a live peer
/// unsealable for as long; ten seconds is still two or three walks' worth, so
/// a node that publishes nothing costs one walk in ten seconds instead of
/// thirty at once.
const INSTANCE_MISS_TTL: Duration = Duration::from_secs(10);

/// The longest a run of misses is believed before the node is walked again.
const MAX_MISS_WINDOW: Duration = Duration::from_secs(5 * 60);

/// How long the `streak`-th miss in a row is believed: the base window,
/// doubling, up to [`MAX_MISS_WINDOW`].
///
/// A fixed window still walked an absent device every ten to fifteen seconds,
/// and each walk (3–6 s) held every send to it waiting at the gate — measured
/// at a 9 s median per send on the stand. A node that keeps finding nothing is
/// asked less and less often; a live peer that missed once on a cold DHT is
/// asked again after the base window, and its first success ends the run.
fn miss_window(base: Duration, streak: u32) -> Duration {
    let doublings = streak.saturating_sub(1).min(16);
    base.saturating_mul(1u32 << doublings).min(MAX_MISS_WINDOW)
}

impl DhtMlKemEkResolver {
    pub(crate) fn with_publication_time(
        mut self,
        source: Option<Arc<PublicationTimeSource>>,
    ) -> Self {
        self.publication_time = source;
        self
    }

    fn cached_time(&self) -> Option<PublicationTimeInterval> {
        match &self.publication_time {
            Some(source) => source.cached_interval(),
            None => Some(unix_now().into()),
        }
    }

    async fn current_time(&self) -> Option<PublicationTimeInterval> {
        current_certificate_time(self.publication_time.as_deref(), &self.logger).await
    }

    pub(crate) fn with_diagnostic_events(mut self, bus: Arc<veil_ipc::EventBus>) -> Self {
        self.diagnostic_events = Some(bus);
        self
    }

    fn detail(&self, stage: DetailStage, kind: DetailKind, values: [u32; 7]) {
        if let Some(bus) = &self.diagnostic_events {
            bus.publish(veil_proto::ipc::key_diagnostic_detail(stage, kind, values));
        }
    }

    fn certificate_rejection(&self, code: u32) {
        self.detail(
            DetailStage::Certificate,
            DetailKind::CertificateRejection,
            [code, 0, 0, 0, 0, 0, 0],
        );
    }

    fn certificate_verification_rejection(
        &self,
        error: &veil_identity::mlkem_fanout::MlkemFanoutError,
    ) {
        use veil_identity::mlkem_fanout::MlkemFanoutError as E;
        self.certificate_rejection(match error {
            E::NodeIdMismatch { .. } => 2,
            E::CertNotValidNow { .. } => 3,
            E::SigKeyIdxOutOfBounds { .. } => 4,
            E::SigInvalid => 5,
            _ => 6,
        });
    }

    fn checked_certificate_candidate(
        &self,
        bytes: &[u8],
        target: &[u8; 32],
        instance: &[u8; 16],
        doc: &IdentityDocument,
        now: PublicationTimeInterval,
    ) -> Option<MlKemKeyCert> {
        let cert = match MlKemKeyCert::decode(bytes) {
            Ok(cert) => cert,
            Err(_) => {
                self.certificate_rejection(1);
                return None;
            }
        };
        if !cert_addresses_instance(&cert, target, instance) {
            self.certificate_rejection(2);
            return None;
        }
        match verify_mlkem_cert_in_interval(&cert, doc, now) {
            Ok(_) => Some(cert),
            Err(e) => {
                self.certificate_verification_rejection(&e);
                None
            }
        }
    }

    fn count_key_lookup_failure(&self, stage: KeyLookupFailure) {
        let _ = self.key_lookup_failures[stage as usize].fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |count| Some(count.saturating_add(1)),
        );
    }

    fn trace_resolve_stage(
        &self,
        target: &[u8; 32],
        phase: &'static str,
        started: Option<std::time::Instant>,
        success: bool,
        count: usize,
    ) {
        let Some(started) = started else { return };
        if veil_session::rt_trace::rt_trace_enabled() {
            log::info!(
                "mlkem.resolve.stage op={} local={} dst={} phase={phase} elapsed_ms={} success={success} count={count}",
                veil_ipc::route_trace::operation_id(),
                hex8(&self.local_node_id),
                hex8(target),
                started.elapsed().as_millis(),
            );
        }
    }

    /// Invalidate authorization from removed devices before a cached cert can
    /// republish it into the synchronous ratchet receive path. Public keys
    /// remain usable only while the same device is endorsed by the current
    /// master-signed document. No network work is performed here.
    fn observe_document(&self, doc: &IdentityDocument) -> bool {
        let Some(now) = self.cached_time() else {
            return false;
        };
        // Shared by resolver instances and persisted beside remembered certs.
        // Consult before the per-resolver digest shortcut: another resolver may
        // already have learned a newer revocation for this same identity.
        if !self.cert_store.document_floor.observe(doc, now) {
            return false;
        }
        let digest = *blake3::hash(&doc.encode()).as_bytes();
        let mut checked = lock!(self.checked_documents);
        if let Some(previous) = checked.get(&doc.node_id)
            && previous.digest == digest
        {
            return self.cert_store.peer_authorization_is_durable(&doc.node_id);
        }
        // Monotonic authorization belongs to the shared floor above. This
        // table only avoids repeated cache invalidation; a pre-restore replica
        // must not outrank the host's durable floor.
        let allowed: std::collections::HashMap<_, _> = doc
            .identity_keys
            .iter()
            .filter(|key| {
                now.is_covered_by(key.valid_from_unix, key.valid_until_unix)
                    && !doc
                        .revoked_devices
                        .iter()
                        .any(|revoked| revoked.device_id == key.device_id)
            })
            .map(|key| {
                (
                    key.device_id,
                    key.valid_until_unix.min(doc.valid_until_unix),
                )
            })
            .collect();
        let valid = |cert: &mut VerifiedMlkemCert| {
            let Some(until) = cert
                .device_id
                .and_then(|device| allowed.get(&device))
                .copied()
            else {
                return false;
            };
            cert.valid_until_unix = cert.valid_until_unix.min(until);
            now.is_covered_by(cert.valid_from_unix, cert.valid_until_unix)
        };
        let mut survivors = Vec::new();
        {
            let mut certs = wlock!(self.cert_cache);
            if let Some((cert, _)) = certs.get_mut(&doc.node_id) {
                if valid(cert) {
                    survivors.push(cert.clone());
                } else {
                    certs.remove(&doc.node_id);
                }
            }
        }
        wlock!(self.instance_cert_cache).retain(|(peer, _), (cert, _)| {
            if *peer != doc.node_id {
                return true;
            }
            if !valid(cert) {
                return false;
            }
            survivors.push(cert.clone());
            true
        });
        wlock!(self.peer_mlkem_keys).remove(&doc.node_id);
        wlock!(self.peer_ratchet_keys).remove(&doc.node_id);
        for cert in survivors {
            self.publish_ratchet_key(doc.node_id, &cert);
        }
        if checked.len() >= veil_proto::budget::MAX_PEER_MLKEM_CACHE
            && let Some(victim) = checked.keys().next().copied()
        {
            checked.remove(&victim);
        }
        checked.insert(doc.node_id, CheckedDocument { digest });
        self.cert_store.peer_authorization_is_durable(&doc.node_id)
    }

    async fn observe_document_ready(&self, doc: &IdentityDocument) -> bool {
        if self.current_time().await.is_none() {
            return false;
        }
        if self.observe_document(doc) {
            return true;
        }
        // A host checkpoint is local work, not an absent DHT record. Wait
        // briefly rather than installing a 10-second negative resolve cache.
        let pending = self.cert_store.peer_authorization_is_pending(&doc.node_id);
        let ready = if pending
            && self.cert_store.wait_peer_authorization(&doc.node_id).await
            && self.current_time().await.is_some()
        {
            self.observe_document(doc)
        } else {
            false
        };
        self.detail(
            DetailStage::Document,
            DetailKind::Authorization,
            [u32::from(pending), u32::from(ready), 0, 0, 0, 0, 0],
        );
        ready
    }

    pub(crate) fn refresh_local_document(&self, peer: NodeIdBytes) {
        let Some(now) = self.cached_time() else {
            return;
        };
        let floor = &self.cert_store.document_floor;
        let key = IdentityDocument::dht_key(&peer);
        let checked = lock!(self.checked_documents)
            .get(&peer)
            .map(|row| row.digest);
        if let Some(digest) = checked
            // Compare the actual local record, so a new local revocation
            // always reaches the full path before the caller uses a key.
            && self.dht.get_local(&key).is_none_or(|bytes| blake3::hash(&bytes).as_bytes() == &digest)
            && floor.touch_if_current(&peer, &digest, now)
        {
            return;
        }
        // A sibling resolver may have seen a revocation that the local DHT
        // replica no longer serves. Apply that shared floor to warm caches too.
        if let Some(doc) = floor.current(&peer) {
            self.observe_document(&doc);
        }
        if let Some(doc) = self
            .dht
            .get_local(&key)
            .and_then(|bytes| IdentityDocument::decode(&bytes).ok())
            .filter(|doc| doc.node_id == peer)
        {
            self.observe_document(&doc);
        }
    }

    /// A receive-side freshness probe may spend work only on a sender whose
    /// key was verified before. Arbitrary claimed identities use the separate
    /// bounded certificate warmer, never this periodic document refresh.
    pub(crate) fn has_verified_sender(&self, peer: &NodeIdBytes) -> bool {
        rlock!(self.peer_ratchet_keys).contains_key(peer)
    }

    /// Called after refresh_local_document has applied the current floor. A
    /// different sibling's key cannot suppress the named device's cache repair.
    pub(crate) fn has_verified_sender_instance(
        &self,
        peer: &NodeIdBytes,
        instance: &[u8; 16],
    ) -> bool {
        let Some(now) = self.cached_time() else {
            return false;
        };
        rlock!(self.peer_ratchet_keys)
            .get(peer)
            .is_some_and(|keys| {
                keys.names_instance_during(instance, &(now.earliest_unix..=now.latest_unix))
            })
    }

    /// New resolver bound to a node's runtime components.  `step_timeout`
    /// applies to each of the three DHT walks individually — total budget
    /// is at most `3 × step_timeout`.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dht: Arc<KademliaService>,
        session_tx_registry: Arc<RwLock<SessionTxRegistry>>,
        pending_recursive: Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
        local_node_id: [u8; 32],
        peer_mlkem_keys: Arc<RwLock<PeerMlKemCache>>,
        peer_ratchet_keys: Arc<RwLock<veil_e2e::PeerRatchetKeyCache>>,
        cert_cache: Arc<RwLock<PeerMlKemCertCache>>,
        cert_store: Arc<MlKemCertStore>,
        logger: Arc<NodeLogger>,
    ) -> Self {
        Self {
            dht,
            session_tx_registry,
            pending_recursive,
            local_node_id,
            peer_mlkem_keys,
            peer_ratchet_keys,
            cert_cache,
            instance_cert_cache: Arc::new(RwLock::new(PeerInstanceCertCache::new())),
            cert_store,
            logger,
            step_timeout: DEFAULT_STEP_TIMEOUT,
            cert_ttl: CERT_CACHE_TTL,
            checked_documents: Mutex::new(std::collections::HashMap::new()),
            checked_registries: Mutex::new(PeerLruCache::with_capacity(
                veil_proto::budget::MAX_PEER_MLKEM_CACHE,
            )),
            record_walks: Mutex::new(RecordWalks::new()),
            instance_walk_gates: Arc::new(Mutex::new(std::collections::HashMap::new())),
            instance_walk_misses: Arc::new(RwLock::new(std::collections::HashMap::new())),
            instance_miss_ttl: INSTANCE_MISS_TTL,
            instance_walks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            key_lookup_failures: Default::default(),
            diagnostic_events: None,
            publication_time: None,
            instance_walk_delay: Duration::ZERO,
        }
    }

    /// Publish a freshly-verified certificate to the two per-peer caches the
    /// synchronous paths read: the encapsulation key the E2E sealer needs, and
    /// the device Diffie-Hellman key the receive path needs to tell an
    /// authenticated sender from a claimed one.
    ///
    /// One function so the two cannot fall out of step — a peer whose EK is
    /// cached and whose ratchet key is not would seal fine and then be
    /// delivered as unauthenticated, which looks like a protocol failure and
    /// is really a missing write.
    fn cache_verified(&self, target_node_id: [u8; 32], cert: &VerifiedMlkemCert) {
        lru_insert(
            &self.peer_mlkem_keys,
            target_node_id,
            (
                veil_e2e::PeerMlKemKey::signed_until(
                    cert.mlkem_pubkey.clone(),
                    cert.valid_until_unix,
                ),
                std::time::Instant::now(),
            ),
        );
        lru_insert(
            &self.cert_cache,
            target_node_id,
            (cert.clone(), std::time::Instant::now()),
        );
        self.publish_ratchet_key(target_node_id, cert);
    }

    /// Publish just the device Diffie-Hellman key.
    ///
    /// Separate from [`cache_verified`](Self::cache_verified) so the
    /// verified-cert fast path can call it too. That path returns without
    /// re-verifying anything, and it must not refresh the certificate cache's
    /// timestamp (that would make a fresh entry immortal) — but it must still
    /// leave the receive path able to authenticate the peer, because the two
    /// maps are bounded independently and this one can have been evicted while
    /// the certificate is still cached.
    fn publish_ratchet_key(&self, target_node_id: [u8; 32], cert: &VerifiedMlkemCert) {
        let Some(now) = self.cached_time() else {
            return;
        };
        if !self
            .cert_store
            .document_floor
            .allows_cert(&target_node_id, cert, now)
        {
            return;
        }
        let mut keys = wlock!(self.peer_ratchet_keys);
        if keys.len() >= veil_proto::budget::MAX_PEER_MLKEM_CACHE
            && !keys.contains_key(&target_node_id)
            && let Some(victim) = keys.keys().next().copied()
        {
            keys.remove(&victim);
        }
        // Remembered ALONGSIDE this peer's other devices, not over them. A
        // certificate is per device, so a peer with a phone and a laptop
        // publishes two of these; overwriting meant whichever sibling resolved
        // last was the only one the receive path could authenticate
        // (report14 V14-M6).
        keys.entry(target_node_id)
            .or_default()
            .remember_verified_device(
                cert.instance_id,
                cert.ratchet_x25519_pubkey,
                cert.valid_from_unix..=cert.valid_until_unix,
                cert.device_id,
            );
    }

    /// The remembered certificate of one device, for a walk that came back
    /// empty-handed.
    ///
    /// Consulted ONLY after the DHT has been asked and has said nothing, so a
    /// live publication always wins: this cannot pin a key the recipient has
    /// rotated away from while the recipient is reachable. The row is
    /// re-verified inside [`MlKemCertStore::recall`] against the same document
    /// this walk just verified, so what comes back has passed the identical
    /// check the network copy would have.
    fn recall_cert(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
        doc: &IdentityDocument,
        now_unix: PublicationTimeInterval,
    ) -> CertRecall {
        let recall = self
            .cert_store
            .recall(&target_node_id, &instance_id, doc, now_unix);
        match &recall {
            CertRecall::Verified(cert) => self.log_dbg(
                "mlkem_resolver.cert.remembered",
                &target_node_id,
                &format!(
                    "instance={} cert_version={} — DHT silent, serving the stored certificate",
                    veil_util::bytes_to_hex(&instance_id[..4]),
                    cert.cert_version,
                ),
            ),
            CertRecall::Expired { valid_until_unix } => self.log_dbg(
                "mlkem_resolver.cert.remembered_expired",
                &target_node_id,
                &format!(
                    "instance={} valid_until={valid_until_unix} time={now_unix:?} — \
                     the device must republish before anything can be sealed for it",
                    veil_util::bytes_to_hex(&instance_id[..4]),
                ),
            ),
            CertRecall::Absent => {}
        }
        recall
    }

    /// Override the per-step DHT timeout.  Useful for tests +
    /// configurations that want a tighter / looser budget.
    #[must_use]
    pub fn with_step_timeout(mut self, t: Duration) -> Self {
        self.step_timeout = t;
        self
    }

    /// Override the verified-cert cache TTL. Test-only knob — production keeps
    /// [`CERT_CACHE_TTL`]; lets a test force-expire a cached entry (TTL = 0)
    /// without time travel.
    #[must_use]
    pub fn with_cert_ttl(mut self, t: Duration) -> Self {
        self.cert_ttl = t;
        self
    }

    /// Core resolution body.  Each branch returns `None` on any failure
    /// — see module docstring.  Loggable failure points emit DEBUG events
    /// via `NodeLogger` so operators can diagnose with `log_level = "debug"`.
    /// Fetch + verify the target's `IdentityDocument` from the DHT (step 1 of
    /// the cert walk, on its own). Public so the mailbox OPEN path can obtain the
    /// sender's verified document — needed to check the auth-deliver signature —
    /// without resolving an ML-KEM cert. Returns `None` on a DHT miss, a decode
    /// failure, an invalid document signature, or a node_id mismatch.
    pub async fn fetch_verified_document(
        &self,
        target_node_id: [u8; 32],
        direct_peer: Option<[u8; 32]>,
    ) -> Option<IdentityDocument> {
        let now_unix = self.current_time().await?;
        let doc_key = IdentityDocument::dht_key(&target_node_id);
        // No authoritative holder given → compare EVERY reachable holder and
        // take the freshest issue (see [`Self::dht_get_freshest`]): a stale
        // but still-valid document replica must not win the walk. With a
        // direct peer the caller knows the authoritative holder (relay-key
        // resolves), so the single steered walk stays.
        if direct_peer.is_none() {
            let started = veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
            let wave = RecordWalkLease::try_new(&self.record_walks, doc_key, self.step_timeout);
            let mut candidates =
                RecordWalkLease::collect(wave.as_ref(), self.step_timeout, |timeout| {
                    self.collect_document_candidates(target_node_id, timeout)
                })
                .await;
            // Shared bytes are candidates only. No caller may repair the mirror
            // or authorize from another caller's decode, clock or host barrier.
            // A caller joining during the checkpoint must also compare evidence
            // that arrived AFTER the network wave completed. Otherwise it could
            // reinstall old bytes over a new local revocation publication.
            for bytes in self
                .dht
                .get_local(&doc_key)
                .into_iter()
                .chain(self.cert_store.offline_candidate(&target_node_id, &doc_key))
                .chain(
                    self.cert_store
                        .document_floor
                        .current(&target_node_id)
                        .map(|doc| doc.encode()),
                )
            {
                if !candidates.contains(&bytes) {
                    candidates.push(bytes);
                }
            }
            let now_unix = self.current_time().await?;
            let doc = self.select_freshest_candidate(
                doc_key,
                Some(DetailStage::Document),
                candidates,
                |b| {
                    IdentityDocument::decode(b).ok().filter(|d| {
                        d.node_id == target_node_id
                            && verify_identity_document_in_interval(d, now_unix).is_ok()
                    })
                },
                |d| (d.issued_at_unix, 0),
            );
            self.trace_resolve_stage(
                &target_node_id,
                "document_lookup",
                started,
                doc.is_some(),
                usize::from(doc.is_some()),
            );
            if doc.is_none() {
                self.log_dbg("mlkem_resolver.doc.dht_miss", &target_node_id, "");
            }
            return match doc {
                Some(doc) => {
                    let started =
                        veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
                    let ready = self.observe_document_ready(&doc).await;
                    self.trace_resolve_stage(
                        &target_node_id,
                        "document_authorization",
                        started,
                        ready,
                        usize::from(ready),
                    );
                    ready.then_some(doc)
                }
                None => None,
            };
        }
        let doc_bytes = match self
            .dht_recursive_get(doc_key, self.step_timeout, direct_peer, |b| {
                IdentityDocument::decode(b).ok().is_some_and(|d| {
                    d.node_id == target_node_id
                        && verify_identity_document_in_interval(&d, now_unix).is_ok()
                })
            })
            .await
        {
            Some(b) => b,
            None => {
                self.log_dbg("mlkem_resolver.doc.dht_miss", &target_node_id, "");
                return None;
            }
        };
        let doc = IdentityDocument::decode(&doc_bytes)
            .map_err(|e| {
                self.log_dbg(
                    "mlkem_resolver.doc.decode_failed",
                    &target_node_id,
                    &format!("{e}"),
                )
            })
            .ok()?;
        verify_identity_document_in_interval(&doc, self.current_time().await?)
            .map_err(|e| {
                self.log_dbg(
                    "mlkem_resolver.doc.verify_failed",
                    &target_node_id,
                    &format!("{e:?}"),
                )
            })
            .ok()?;
        if doc.node_id != target_node_id {
            self.log_dbg(
                "mlkem_resolver.doc.node_id_mismatch",
                &target_node_id,
                "DHT returned IdentityDocument for a different node_id",
            );
            return None;
        }
        self.observe_document_ready(&doc).await.then_some(doc)
    }

    async fn collect_document_candidates(
        &self,
        node_id: [u8; 32],
        timeout: Duration,
    ) -> Vec<Vec<u8>> {
        let key = IdentityDocument::dht_key(&node_id);
        if timeout.is_zero() {
            // A replacement initializer inherits an already-expired wave.
            // Preserve its local candidate without issuing already-late queries.
            return self
                .dht
                .get_local(&key)
                .filter(|bytes| IdentityDocument::decode(bytes).is_ok())
                .into_iter()
                .collect();
        }
        // Keep the bytes used for the hint even if another lookup changes the
        // floor while this wave awaits network responses. Every caller still
        // compares the current floor and checks freshness and authorization.
        let floor = &self.cert_store.document_floor;
        let known = floor
            .current(&node_id)
            .filter(|doc| {
                self.cached_time()
                    .is_some_and(|time| doc.valid_until_unix >= time.latest_unix)
                    && floor.is_durable(&node_id)
            })
            .map(|doc| doc.encode());
        let digest = known.as_deref().map(blake3::hash);
        let mut candidates = recursive_dht_get_candidates_observed(
            &self.dht,
            &self.session_tx_registry,
            &self.pending_recursive,
            self.local_node_id,
            key,
            timeout,
            veil_proto::budget::DHT_REPLICATION_K,
            Some(CandidateRetry::staggered(0, None)),
            digest.as_ref(),
            self.diagnostic_events
                .as_deref()
                .map(|bus| (bus, DetailStage::Document)),
            |b| IdentityDocument::decode(b).is_ok(),
        )
        .await;
        if let Some(known) = known
            && !candidates.contains(&known)
        {
            candidates.push(known);
        }
        candidates
    }

    async fn shared_record_candidates(
        &self,
        key: [u8; 32],
        stage: DetailStage,
        decodes: impl Fn(&[u8]) -> bool,
    ) -> Vec<Vec<u8>> {
        let lease = RecordWalkLease::try_new(&self.record_walks, key, self.step_timeout);
        RecordWalkLease::collect(lease.as_ref(), self.step_timeout, |timeout| {
            self.collect_key_material_candidates(key, Some(stage), timeout, &decodes)
        })
        .await
    }

    /// Resolve + verify the recipient's current ML-KEM cert — the full
    /// [`VerifiedMlkemCert`] (instance_id + cert_version + node_id + EK), not
    /// just the EK — via the DHT walk IdentityDocument → InstanceRegistry →
    /// MlKemKeyCert, writing the EK back to the peer cache. Public so the fan-out
    /// mailbox-seal path can obtain a cert (fan-out binds instance_id +
    /// cert_version, which the EK-only [`resolve_ek`](MlKemEkResolver::resolve_ek)
    /// surface discards).
    pub async fn fetch_verified_cert(&self, target_node_id: [u8; 32]) -> Option<VerifiedMlkemCert> {
        self.current_time().await?;
        self.refresh_local_document(target_node_id);
        self.log_dbg("mlkem_resolver.start", &target_node_id, "");
        // ── Step 0: verified-cert fast path ─────────────────────────
        // A recently-verified cert for this recipient short-circuits the
        // whole 3-step DHT walk. The EK is instance-stable (see
        // `CERT_CACHE_TTL`), so a fresh cache entry is as good as a
        // re-resolve — and it's what makes the offline mailbox-seal path
        // (which walked the DHT on *every* seal) fast + resilient to a
        // transient DHT miss, since a live encrypt to the same peer will
        // have warmed this cache moments earlier.
        if let Some(cert) = self.node_cache_hit(target_node_id) {
            return Some(cert);
        }
        // The EK resolve of a relayed send and the fallback of a seal both land
        // here, so a node that publishes nothing was walked twice per send.
        self.walk_once(
            (target_node_id, None),
            || self.node_cache_hit(target_node_id),
            || self.walk_cert(target_node_id),
        )
        .await
    }

    /// The node-keyed verified-cert cache, both clocks.
    fn node_cache_hit(&self, target_node_id: [u8; 32]) -> Option<VerifiedMlkemCert> {
        let now_for_cache = self.cached_time()?;
        let cert = {
            let cache = rlock!(self.cert_cache);
            let (cert, ts) = cache.get(&target_node_id)?;
            if !cert_is_still_usable(cert, ts, self.cert_ttl, now_for_cache)
                || !self
                    .cert_store
                    .document_floor
                    .allows_cert(&target_node_id, cert, now_for_cache)
            {
                return None;
            }
            cert.clone()
        };
        self.log_dbg("mlkem_resolver.cert.cache_hit", &target_node_id, "");
        self.publish_ratchet_key(target_node_id, &cert);
        Some(cert)
    }

    async fn walk_cert(&self, target_node_id: [u8; 32]) -> Option<VerifiedMlkemCert> {
        // ── Step 1: IdentityDocument ────────────────────────────────
        // ML-KEM resolves can target any third party (not necessarily a
        // connected peer), so keep the XOR-closest recursive walk.
        let Some(doc) = self.fetch_verified_document(target_node_id, None).await else {
            self.count_key_lookup_failure(KeyLookupFailure::Document);
            return None;
        };
        let now_unix = self.current_time().await?;

        // ── Step 2: InstanceRegistry ────────────────────────────────
        // Freshest-of-candidates (see [`Self::dht_get_freshest`]): a stale
        // registry replica — including OUR OWN local mirror — points at an
        // outdated instance and downstream seals target the wrong material.
        // Freshness = the newest instance the registry has seen.
        let reg_key = InstanceRegistry::dht_key(&target_node_id);
        let reg = match self
            .dht_get_freshest(
                reg_key,
                Some(DetailStage::Registry),
                |b| {
                    InstanceRegistry::decode(b).ok().filter(|r| {
                        r.node_id == target_node_id && verify_instance_registry_sig(r, &doc)
                    })
                },
                registry_freshness,
            )
            .await
        {
            Some(r) => r,
            None => {
                self.log_dbg("mlkem_resolver.registry.dht_miss", &target_node_id, "");
                self.count_key_lookup_failure(KeyLookupFailure::Registry);
                return None;
            }
        };
        // NOT a real choice for a multi-device peer: every published row
        // carries `last_seen_unix_ms = 0` (the registry is deliberately
        // byte-identical across devices — see `sovereign.rs::
        // all_instance_entries`), so `max_by_key` returns whichever row the
        // iterator happened to end on. That is fine for the single-instance
        // peers this walk was built for, and it is why a caller that knows
        // which device it is talking to must use
        // [`Self::fetch_verified_cert_for_instance`] instead of this.
        let Some(instance) = reg.instances.iter().max_by_key(|i| i.last_seen_unix_ms) else {
            self.count_key_lookup_failure(KeyLookupFailure::Registry);
            return None;
        };

        // ── Step 3: MlKemKeyCert ────────────────────────────────────
        // Freshest-of-candidates by the cert's OWN supersede order:
        // `cert_version` is the documented monotonic rotation counter,
        // `valid_from_unix` breaks ties between republications of the same
        // version. First-replica-wins here was THE production message-loss
        // path: a mid-churn re-resolve returned a stale cert whose EK no
        // longer matched the receiver's dk → every blob sealed to it failed
        // open (`Fanout(AeadFailed)`) and was quarantined away.
        let cert_key = MlKemKeyCert::dht_key(&target_node_id, &instance.instance_id);
        let from_dht = match self
            .dht_get_freshest(
                cert_key,
                Some(DetailStage::Certificate),
                |b| {
                    self.checked_certificate_candidate(
                        b,
                        &target_node_id,
                        &instance.instance_id,
                        &doc,
                        now_unix,
                    )
                },
                |c| (c.cert_version, c.valid_from_unix),
            )
            .await
        {
            Some(cert) => match verify_mlkem_cert_in_interval(&cert, &doc, now_unix) {
                Ok(verified) => {
                    self.cert_store.remember(&cert, now_unix);
                    Some(verified)
                }
                Err(e) => {
                    self.log_dbg(
                        "mlkem_resolver.cert.verify_failed",
                        &target_node_id,
                        &format!("{e:?}"),
                    );
                    None
                }
            },
            None => {
                self.log_dbg("mlkem_resolver.cert.dht_miss", &target_node_id, "");
                None
            }
        };
        // The DHT is asked first and always wins, so a live publication can
        // never be overridden by a stored one; the store answers only for the
        // device that has stopped publishing, which is the only device nothing
        // else in the network can answer for.
        let verified = match from_dht {
            Some(verified) => verified,
            None => match self.recall_cert(target_node_id, instance.instance_id, &doc, now_unix) {
                CertRecall::Verified(cert) => *cert,
                CertRecall::Expired { .. } => {
                    self.count_key_lookup_failure(KeyLookupFailure::Expired);
                    return None;
                }
                CertRecall::Absent => {
                    self.count_key_lookup_failure(KeyLookupFailure::Certificate);
                    return None;
                }
            },
        };

        // A verified revocation can arrive while the document/certificate
        // replies are in flight. Recheck the shared current floor before
        // publishing keys, caching, or returning this snapshot as seal authority.
        let now = self.current_time().await?;
        self.refresh_local_document(target_node_id);
        if !self
            .cert_store
            .document_floor
            .allows_cert(&target_node_id, &verified, now)
        {
            self.count_key_lookup_failure(KeyLookupFailure::Authorization);
            return None;
        }

        // ── Step 4: cache writeback ────────────────────────────────
        // Every per-peer cache is [`MAX_PEER_MLKEM_CACHE`]-bounded LRU — same
        // policy as the handshake-time insert site in
        // `peer_handshake.rs:191-204`.  Mirror it here so cache growth
        // under cold-start traffic stays bounded.
        self.cache_verified(target_node_id, &verified);
        self.logger.debug(
            "mlkem_resolver.resolved",
            format!(
                "target={} ek_bytes={}",
                hex8(&target_node_id),
                verified.mlkem_pubkey.len()
            ),
        );
        Some(verified)
    }

    /// The certificate of ONE NAMED DEVICE of the recipient — the resolve the
    /// direct-session seal path must use when the session says which device it
    /// terminates at.
    ///
    /// Defect №35: [`Self::fetch_verified_cert`] and the session answered the
    /// question "which device of the family" INDEPENDENTLY — the cert by an
    /// all-zero `last_seen_unix_ms` tie (i.e. by iterator accident), the
    /// session by whichever device rendezvous happened to resolve — and in a
    /// five-device family the two answers disagree 4/5 of the time. The frame
    /// then goes down the one live session, arrives at a device it was not
    /// keyed to, is refused as `NotForThisDevice`, and the sender — never told
    /// — re-sends its prologue every ~9 s forever. Resolving BY the session's
    /// validated instance removes the second answer.
    ///
    /// The cert slot is directly addressable
    /// (`MlKemKeyCert::dht_key(node_id, instance_id)`), so this skips the
    /// InstanceRegistry round: the registry's only job in the singular walk is
    /// choosing an instance, and here the session already chose. Verification
    /// is unchanged — the same `verify_mlkem_cert` against the same verified
    /// document — plus a check that the fetched cert names the instance it was
    /// asked for, so a mis-stored row cannot re-open the mismatch this exists
    /// to close.
    pub async fn fetch_verified_cert_for_instance(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
    ) -> Option<VerifiedMlkemCert> {
        self.current_time().await?;
        // ── Step 0: fast paths ──────────────────────────────────────
        let key = (target_node_id, Some(instance_id));
        if let Some(cert) = self.instance_cache_hit(target_node_id, instance_id) {
            return Some(cert);
        }

        self.walk_once(
            key,
            || self.instance_cache_hit(target_node_id, instance_id),
            || self.walk_cert_for_instance(target_node_id, instance_id),
        )
        .await
    }

    /// One walk per key at a time, and a miss remembered.
    ///
    /// Whoever waited behind a walk asks the caches (`cached`) again first:
    /// the walk it waited for has usually just answered. Every walk that does
    /// run is logged with how long it took and how many were in flight.
    async fn walk_once<W, F>(
        &self,
        key: InstanceKey,
        cached: impl Fn() -> Option<VerifiedMlkemCert>,
        walk: W,
    ) -> Option<VerifiedMlkemCert>
    where
        W: FnOnce() -> F,
        F: std::future::Future<Output = Option<VerifiedMlkemCert>>,
    {
        if self.recently_missed(&key) {
            self.count_key_lookup_failure(KeyLookupFailure::NegativeCache);
            return None;
        }
        let gate = InstanceWalkGate::new(&self.instance_walk_gates, key);
        let turn = gate.gate.lock().await;
        let out = if let Some(cert) = cached() {
            Some(cert)
        } else if self.recently_missed(&key) {
            self.count_key_lookup_failure(KeyLookupFailure::NegativeCache);
            None
        } else {
            let walk_started = std::time::Instant::now();
            self.instance_walks
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let active = ActiveInstanceWalk::new(&INSTANCE_WALKS_IN_FLIGHT);
            let concurrent = active.concurrent;
            if !self.instance_walk_delay.is_zero() {
                tokio::time::sleep(self.instance_walk_delay).await;
            }
            let found = walk().await;
            drop(active);
            self.logger.info(
                "mlkem_resolver.instance_cert.walked",
                format!(
                    "target={} instance={} ms={} concurrent={concurrent} found={}",
                    hex8(&key.0),
                    key.1
                        .map_or_else(|| "any".to_owned(), |i| veil_util::bytes_to_hex(&i[..4])),
                    walk_started.elapsed().as_millis(),
                    found.is_some(),
                ),
            );
            if found.is_none() && self.cached_time().is_some() {
                self.remember_miss(key);
            } else {
                self.forget_misses(&key);
            }
            found
        };
        drop(turn);
        out
    }

    /// The per-device cache, then the node-keyed one when the row it holds
    /// already names this device (common for the single-instance peer, where
    /// the two questions coincide). BOTH clocks, as in the node-keyed walk
    /// beside it (report20 V18-M12).
    fn instance_cache_hit(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
    ) -> Option<VerifiedMlkemCert> {
        self.refresh_local_document(target_node_id);
        let now_for_cache = self.cached_time()?;
        if let Some((cert, ts)) =
            rlock!(self.instance_cert_cache).get(&(target_node_id, instance_id))
            && cert_is_still_usable(cert, ts, self.cert_ttl, now_for_cache)
            && self
                .cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now_for_cache)
        {
            let cert = cert.clone();
            self.log_dbg(
                "mlkem_resolver.instance_cert.cache_hit",
                &target_node_id,
                "",
            );
            self.publish_ratchet_key(target_node_id, &cert);
            return Some(cert);
        }
        if let Some((cert, ts)) = rlock!(self.cert_cache).get(&target_node_id)
            && cert_is_still_usable(cert, ts, self.cert_ttl, now_for_cache)
            && self
                .cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now_for_cache)
            && cert.instance_id == instance_id
        {
            let cert = cert.clone();
            self.publish_ratchet_key(target_node_id, &cert);
            return Some(cert);
        }
        None
    }

    fn recently_missed(&self, key: &InstanceKey) -> bool {
        rlock!(self.instance_walk_misses)
            .get(key)
            .is_some_and(|(at, streak)| at.elapsed() < miss_window(self.instance_miss_ttl, *streak))
    }

    fn remember_miss(&self, key: InstanceKey) {
        let mut misses = wlock!(self.instance_walk_misses);
        // Bounded: a run idle for longer than the longest window says nothing
        // any more, not even how long it was.
        if misses.len() >= 1_024 {
            misses.retain(|_, (at, _)| at.elapsed() < MAX_MISS_WINDOW * 2);
        }
        let streak = misses.get(&key).map_or(0, |(_, s)| *s).saturating_add(1);
        misses.insert(key, (std::time::Instant::now(), streak));
    }

    /// A walk found what it looked for: the run of misses is over.
    fn forget_misses(&self, key: &InstanceKey) {
        wlock!(self.instance_walk_misses).remove(key);
    }

    /// Test seam: how long a miss is believed.
    #[cfg(test)]
    pub(crate) fn with_instance_miss_ttl(mut self, t: Duration) -> Self {
        self.instance_miss_ttl = t;
        self
    }

    /// Test seam: make every instance walk take at least this long.
    #[cfg(test)]
    pub(crate) fn with_instance_walk_delay(mut self, t: Duration) -> Self {
        self.instance_walk_delay = t;
        self
    }

    /// Test seam: walks that went past both caches.
    #[cfg(test)]
    pub(crate) fn instance_walk_count(&self) -> usize {
        self.instance_walks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn walk_cert_for_instance(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
    ) -> Option<VerifiedMlkemCert> {
        // The authenticated session already named the instance, so BOTH DHT
        // keys are known. Overlap their replica waits instead of charging the
        // cold send two sequential timeouts. Certificate bytes are only a
        // bounded prefetch: no cert cache/store/key publication until the
        // freshest verified document has passed its durable authorization
        // barrier below. A failed document cancels the other walk and its
        // pending-query guard. Keep querying all replicas, not first-wins.
        let cert_key = MlKemKeyCert::dht_key(&target_node_id, &instance_id);
        let Ok((doc, candidates)) = tokio::try_join!(
            async {
                self.fetch_verified_document(target_node_id, None)
                    .await
                    .ok_or(())
            },
            async {
                Ok::<_, ()>(
                    self.shared_record_candidates(cert_key, DetailStage::Certificate, |bytes| {
                        MlKemKeyCert::decode(bytes).is_ok()
                    })
                    .await,
                )
            },
        ) else {
            self.count_key_lookup_failure(KeyLookupFailure::Document);
            return None;
        };
        let now_unix = self.current_time().await?;

        // ── Step 2: MlKemKeyCert at the named device's slot ─────────
        // Freshest-of-candidates by the cert's own supersede order, exactly as
        // in the singular walk (see the Step-3 comment there for why
        // first-replica-wins was a production message-loss path).
        // Why a candidate was thrown away, kept for the miss line below: the
        // filter drops every cert that does not verify, so a miss alone cannot
        // tell "nobody holds it" from "it is there and our document does not
        // vouch for it" — and the second is what a device linked after the
        // document we hold looks like.
        let rejected: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        let from_dht = match self.select_freshest_candidate(
            cert_key,
            Some(DetailStage::Certificate),
            candidates,
            |b| {
                MlKemKeyCert::decode(b).ok().filter(|c| {
                    if !cert_addresses_instance(c, &target_node_id, &instance_id) {
                        self.certificate_rejection(2);
                        *lock!(rejected) =
                            Some("certificate addresses another node or instance".into());
                        return false;
                    }
                    match verify_mlkem_cert_in_interval(c, &doc, now_unix) {
                        Ok(_) => true,
                        Err(e) => {
                            self.certificate_verification_rejection(&e);
                            *lock!(rejected) = Some(format!("{e:?}"));
                            false
                        }
                    }
                })
            },
            |c| (c.cert_version, c.valid_from_unix),
        ) {
            Some(cert) => match verify_mlkem_cert_in_interval(&cert, &doc, now_unix) {
                Ok(verified) => {
                    self.cert_store.remember(&cert, now_unix);
                    Some(verified)
                }
                Err(e) => {
                    // INFO, not debug: this is what a sender sees when a
                    // device was linked after the document it holds, and
                    // debug hid it for a whole investigation.
                    self.logger.info(
                        "mlkem_resolver.instance_cert.verify_failed",
                        format!(
                            "target={} instance={} {e:?}",
                            hex8(&target_node_id),
                            veil_util::bytes_to_hex(&instance_id[..4]),
                        ),
                    );
                    None
                }
            },
            None => {
                match lock!(rejected).take() {
                    Some(why) => self.logger.info(
                        "mlkem_resolver.instance_cert.rejected",
                        format!(
                            "target={} instance={} a cert was found and refused: {why} \
                             (document issued_at={} keys={})",
                            hex8(&target_node_id),
                            veil_util::bytes_to_hex(&instance_id[..4]),
                            doc.issued_at_unix,
                            doc.identity_keys.len(),
                        ),
                    ),
                    None => {
                        self.log_dbg("mlkem_resolver.instance_cert.dht_miss", &target_node_id, "")
                    }
                }
                None
            }
        };
        // Same order as the singular walk: network first, stored only for the
        // device that has stopped answering for itself.
        let verified = match from_dht {
            Some(verified) => verified,
            None => match self.recall_cert(target_node_id, instance_id, &doc, now_unix) {
                CertRecall::Verified(cert) => *cert,
                CertRecall::Expired { .. } => {
                    self.count_key_lookup_failure(KeyLookupFailure::Expired);
                    return None;
                }
                CertRecall::Absent => {
                    self.count_key_lookup_failure(KeyLookupFailure::Certificate);
                    return None;
                }
            },
        };
        if verified.instance_id != instance_id {
            self.log_dbg(
                "mlkem_resolver.instance_cert.instance_mismatch",
                &target_node_id,
                "cert slot returned a different device's certificate",
            );
            self.count_key_lookup_failure(KeyLookupFailure::Certificate);
            return None;
        }

        // A verified revocation can arrive while the document/certificate
        // replies are in flight. Recheck the shared current floor before
        // publishing keys, caching, or returning this snapshot as seal authority.
        let now = self.current_time().await?;
        self.refresh_local_document(target_node_id);
        if !self
            .cert_store
            .document_floor
            .allows_cert(&target_node_id, &verified, now)
        {
            self.count_key_lookup_failure(KeyLookupFailure::Authorization);
            return None;
        }

        // ── Step 3: cache writeback ────────────────────────────────
        // The per-device cache and the receive path's device key — NOT the
        // node-keyed caches: they answer the identity-shaped question and this
        // resolve answered a narrower one. The ratchet-key write is right
        // because the peer's inbound frames come from the device at the far
        // end of the session, which is exactly the device this resolved.
        lru_insert(
            &self.instance_cert_cache,
            (target_node_id, instance_id),
            (verified.clone(), std::time::Instant::now()),
        );
        self.publish_ratchet_key(target_node_id, &verified);
        self.logger.debug(
            "mlkem_resolver.instance_cert.resolved",
            format!(
                "target={} instance={}",
                hex8(&target_node_id),
                veil_util::bytes_to_hex(&instance_id[..4]),
            ),
        );
        Some(verified)
    }

    /// Drop every locally-cached certificate row for `target_node_id`, so the
    /// next seal to that peer re-resolves instead of re-serving the cache.
    ///
    /// This is the sender-side half of the `AppSendUnopenable` feedback: the
    /// peer just told us it cannot open what we sealed (`NotForThisDevice` —
    /// keyed to a sibling device — or a dropped wedged conversation). The
    /// ratchet conversation is forgotten by the dispatcher, but the
    /// verified-cert cache would keep re-issuing the same wrong row for the
    /// rest of its 30-minute TTL, re-wedging every re-key. The EK cache goes
    /// with it — same material, same staleness.
    pub fn invalidate_peer(&self, target_node_id: &[u8; 32]) {
        wlock!(self.cert_cache).remove(target_node_id);
        wlock!(self.instance_cert_cache).retain(|(node_id, _), _| node_id != target_node_id);
        // A remembered miss too: the peer has just said our material is wrong,
        // which is reason to look again now rather than in half a minute.
        wlock!(self.instance_walk_misses).retain(|(node_id, _), _| node_id != target_node_id);
        wlock!(self.peer_mlkem_keys).remove(target_node_id);
        // The stored copy goes with them, and for a stronger reason: the RAM
        // rows die with the process, this one would come back after a restart
        // and re-serve the very material the peer has just refused.
        self.cert_store.forget_node(target_node_id);
    }

    /// Every instance of the recipient, so a message reaches every device of
    /// one identity instead of whichever the registry happened to list first.
    ///
    /// [`Self::fetch_verified_cert`] picks ONE — `max_by_key(last_seen_unix_ms)`
    /// over the registry — which was right only while an identity had exactly
    /// one device. With two it delivers to one of them, and since
    /// `last_seen_unix_ms` is published as 0 that is not even a choice, just
    /// whichever came first. The other device receives nothing and cannot tell:
    /// it is online, its cert is published, and mail addressed to the identity
    /// goes elsewhere. The fan-out format was built for exactly this — one
    /// envelope per instance, each bound to its own instance_id and
    /// cert_version — and was being handed a slice of one.
    ///
    /// Deliberately does NOT read the single-cert cache: that cache holds one
    /// cert per recipient and cannot answer "all of them". A device that
    /// resolves but whose cert is missing is skipped rather than failing the
    /// send — it may never have come online since it was admitted — so this
    /// returns the ones that verified, and empty only when none did.
    pub async fn fetch_verified_certs(&self, target_node_id: [u8; 32]) -> ResolvedCerts {
        let reg_key = InstanceRegistry::dht_key(&target_node_id);
        let document = async {
            let started = veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
            let doc = self.fetch_verified_document(target_node_id, None).await;
            self.trace_resolve_stage(
                &target_node_id,
                "family_document",
                started,
                doc.is_some(),
                usize::from(doc.is_some()),
            );
            doc.ok_or(())
        };
        let registry = async {
            let started = veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
            let lease = RecordWalkLease::try_new(&self.record_walks, reg_key, self.step_timeout);
            let candidates =
                RecordWalkLease::collect(lease.as_ref(), self.step_timeout, |timeout| {
                    self.collect_key_material_candidates(
                        reg_key,
                        Some(DetailStage::Registry),
                        timeout,
                        |bytes| {
                            InstanceRegistry::decode(bytes)
                                .is_ok_and(|reg| reg.node_id == target_node_id)
                        },
                    )
                })
                .await;
            Ok((started, candidates, lease))
        };
        // Only a live recipient can start both walks. A lookup for an
        // arbitrary identity must establish a verified document before it
        // spends registry-query work. Prefetched bytes are still only candidates.
        let direct = rlock!(self.session_tx_registry).has_session(&target_node_id);
        let resolved = if direct {
            tokio::try_join!(document, registry)
        } else {
            match document.await {
                Ok(doc) => registry.await.map(|candidates| (doc, candidates)),
                Err(()) => Err(()),
            }
        };
        let Ok((doc, (registry_started, mut registries, registry_wave))) = resolved else {
            self.count_key_lookup_failure(KeyLookupFailure::Document);
            return ResolvedCerts::stopped_at(ResolveStage::DocumentUnresolved);
        };
        let Some(now_unix) = self.current_time().await else {
            return ResolvedCerts::stopped_at(ResolveStage::DocumentUnresolved);
        };

        // Verify, store and follow registry rows only after the document is
        // authorized. The mirror may have received a newer copy in the interim.
        if let Some(local) = self.dht.get_local(&reg_key)
            && !registries.contains(&local)
        {
            registries.push(local);
        }
        if let Some(bytes) = self.cert_store.offline_candidate(&target_node_id, &reg_key) {
            registries.push(bytes);
        }
        let Some(reg) = self.select_freshest_candidate(
            reg_key,
            Some(DetailStage::Registry),
            registries,
            |b| {
                InstanceRegistry::decode(b).ok().filter(|r| {
                    r.node_id == target_node_id && verify_instance_registry_sig(r, &doc)
                })
            },
            registry_freshness,
        ) else {
            self.trace_resolve_stage(
                &target_node_id,
                "family_registry",
                registry_started,
                false,
                0,
            );
            self.log_dbg("mlkem_resolver.registry.dht_miss", &target_node_id, "");
            self.count_key_lookup_failure(KeyLookupFailure::Registry);
            return ResolvedCerts::stopped_at(ResolveStage::RegistryUnresolved);
        };
        drop(registry_wave);
        self.trace_resolve_stage(
            &target_node_id,
            "family_registry",
            registry_started,
            true,
            reg.instances.len(),
        );

        let started = veil_session::rt_trace::rt_trace_enabled().then(std::time::Instant::now);
        let resolved = self
            .certs_for_instances(target_node_id, &doc, &reg.instances, now_unix)
            .await;
        if resolved.certs.is_empty() {
            if resolved.expired_devices > 0 {
                self.count_key_lookup_failure(KeyLookupFailure::Expired);
            }
            if resolved.unknown_devices > 0 || resolved.expired_devices == 0 {
                self.count_key_lookup_failure(KeyLookupFailure::Certificate);
            }
        }
        self.trace_resolve_stage(
            &target_node_id,
            "family_certificates",
            started,
            !resolved.certs.is_empty(),
            resolved.certs.len(),
        );
        resolved
    }

    /// Resolve the ML-KEM cert of each named instance and keep the ones that
    /// verify against `doc`.
    ///
    /// Split out because OUR OWN devices are not discovered the same way. A
    /// peer's instances come from the registry it published; ours are in the
    /// document this runtime already holds, and asking the network about
    /// ourselves to learn what we know is both slower and a dependency on the
    /// DHT answering about us -- which it may not, and which cost a stand run
    /// to find out. Only the SIBLING'S CERT genuinely needs the network: it is
    /// their key, not ours.
    ///
    /// An instance whose cert is missing is skipped rather than failing the
    /// whole set -- it may never have come online since it was admitted.
    pub(crate) async fn certs_for_instances(
        &self,
        target_node_id: [u8; 32],
        doc: &IdentityDocument,
        instances: &[veil_proto::instance_registry::InstanceEntry],
        now_unix: impl Into<PublicationTimeInterval>,
    ) -> ResolvedCerts {
        use futures::StreamExt;
        let fallback = now_unix.into();
        let time_for_candidates = || async {
            if self.publication_time.is_some() {
                self.current_time().await
            } else {
                Some(fallback)
            }
        };

        let mut out = ResolvedCerts {
            certs: Vec::with_capacity(instances.len()),
            ..ResolvedCerts::default()
        };
        // Keep registry order in the result while overlapping independent
        // network waits. No spawned tail: dropping this stream cancels every
        // active walk and its PendingQueries guard cleans up only its IDs.
        let mut lookups = futures::stream::iter(0..instances.len())
            .map(|index| {
                let instance_id = instances[index].instance_id;
                async move {
                    let cert_key = MlKemKeyCert::dht_key(&target_node_id, &instance_id);
                    let mut candidates = self
                        .shared_record_candidates(cert_key, DetailStage::Certificate, |bytes| {
                            MlKemKeyCert::decode(bytes).is_ok()
                        })
                        .await;
                    if let Some(bytes) = self
                        .cert_store
                        .offline_candidate(&target_node_id, &cert_key)
                    {
                        candidates.push(bytes);
                    }
                    let fetched = time_for_candidates().await.and_then(|now| {
                        self.select_freshest_candidate(
                            cert_key,
                            Some(DetailStage::Certificate),
                            candidates,
                            |bytes| {
                                self.checked_certificate_candidate(
                                    bytes,
                                    &target_node_id,
                                    &instance_id,
                                    doc,
                                    now,
                                )
                            },
                            |cert| (cert.cert_version, cert.valid_from_unix),
                        )
                    });
                    (instance_id, fetched)
                }
            })
            .buffered(MAX_CONCURRENT_CERT_WALKS);
        while let Some((instance_id, fetched)) = lookups.next().await {
            let Some(now_unix) = time_for_candidates().await else {
                return ResolvedCerts::stopped_at(ResolveStage::DocumentUnresolved);
            };
            match fetched
                .as_ref()
                .map(|c| (c, verify_mlkem_cert_in_interval(c, doc, now_unix)))
            {
                Some((cert, Ok(verified))) => {
                    // Kept so this device stays sealable after it goes quiet:
                    // its slot has exactly one writer, itself, and nothing else
                    // in the network can answer for it once it stops.
                    self.cert_store.remember(cert, now_unix);
                    out.certs.push(verified);
                    continue;
                }
                Some((_, Err(e))) => self.log_dbg(
                    "mlkem_resolver.cert.verify_failed",
                    &target_node_id,
                    &format!("{e:?}"),
                ),
                None => self.log_dbg("mlkem_resolver.cert.dht_miss", &target_node_id, ""),
            }
            // DHT silence about a device is the ordinary state of a device that
            // is OFF, not an error — and it used to end the seal. A device
            // whose cert we have held since it was last online is still sealable
            // for as long as that certificate's own signed window says so.
            match self.recall_cert(target_node_id, instance_id, doc, now_unix) {
                CertRecall::Verified(cert) => out.certs.push(*cert),
                CertRecall::Expired { .. } => out.expired_devices += 1,
                CertRecall::Absent => out.unknown_devices += 1,
            }
        }
        // The document above is a snapshot taken before several independent
        // network waits. A verified revocation can arrive while they are in
        // flight. Do not return an old-document certificate as authority for
        // a new outgoing copy after the live floor has retired its device.
        let Some(now) = self.current_time().await else {
            return ResolvedCerts::stopped_at(ResolveStage::DocumentUnresolved);
        };
        self.refresh_local_document(target_node_id);
        out.certs.retain(|cert| {
            self.cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now)
        });
        self.logger.debug(
            "mlkem_resolver.resolved_all",
            format!(
                "target={} instances={} of {} (expired={} unknown={})",
                hex8(&target_node_id),
                out.certs.len(),
                instances.len(),
                out.expired_devices,
                out.unknown_devices,
            ),
        );
        out
    }

    /// Resolve + verify a node's relay X25519 KEM public key from the DHT:
    /// fetch its verified `IdentityDocument` (to obtain the signing subkey),
    /// then recursive-walk `RelayKeyRecord::dht_key(node_id)` and verify the
    /// record's signature against that document via
    /// [`verify_relay_key`](veil_identity::mlkem_fanout::verify_relay_key).
    /// Returns the authenticated 32-byte X25519 key, or `None` on any failure
    /// (no document, no record, bad signature, expired, timeout).
    ///
    /// Reuses the same document fetch + recursive-get the ML-KEM walk uses, so
    /// the relay-key resolve shares the mirror-cache-poison-resistant fast path.
    pub async fn fetch_relay_x25519(
        &self,
        target_node_id: [u8; 32],
    ) -> Option<veil_types::ResolvedRelayKey> {
        self.fetch_relay_x25519_record(target_node_id)
            .await
            .map(|(key, _)| key)
    }

    /// The verified key and the signed publication time of the same record.
    pub(crate) async fn fetch_relay_x25519_record(
        &self,
        target_node_id: [u8; 32],
    ) -> Option<(veil_types::ResolvedRelayKey, u64)> {
        let doc = self
            .fetch_verified_document(target_node_id, Some(target_node_id))
            .await?;
        let now = self.current_time().await?;
        let key = RelayKeyRecord::dht_key(&target_node_id);
        let local = self.dht.get_local(&key);
        // Match the recipient's mailbox renewal window. A successor record
        // might be signed by a renewed delegation, so refresh the document
        // along with a key nearing expiry.
        const RELAY_KEY_REFRESH_LEAD_SECS: u64 = 10 * 60;
        let renew_document = local
            .as_deref()
            .and_then(|bytes| RelayKeyRecord::decode(bytes).ok())
            .and_then(|record| verify_relay_key_in_interval(&record, &doc, now).ok())
            .is_some_and(|entry| {
                entry.valid_until_unix
                    <= now.latest_unix.saturating_add(RELAY_KEY_REFRESH_LEAD_SECS)
            });
        let doc = if renew_document {
            self.fetch_verified_document(target_node_id, None).await?
        } else {
            doc
        };
        let now = self.current_time().await?;
        let decode_verified = |bytes: &[u8]| {
            RelayKeyRecord::decode(bytes)
                .ok()
                .filter(|record| verify_relay_key_in_interval(record, &doc, now).is_ok())
        };
        let freshness = |record: &RelayKeyRecord| (record.record_version, record.valid_from_unix);
        let connected = rlock!(self.session_tx_registry).has_session(&target_node_id);
        let record = if connected && !renew_document {
            // A restarted relay can rotate the key before its old record
            // expires. Ask that connected holder directly, and compare with
            // the local value instead of letting either side win by arrival.
            let remote = self
                .dht_recursive_get(key, self.step_timeout, Some(target_node_id), |_| false)
                .await;
            let candidates = local
                .into_iter()
                .chain(remote)
                .chain(self.dht.get_local(&key))
                .collect();
            self.select_freshest_candidate(key, None, candidates, decode_verified, freshness)
        } else {
            // Off-session, compare reachable signed copies. An in-window
            // local record remains a candidate on a silent network.
            self.dht_get_freshest(key, None, decode_verified, freshness)
                .await
        };
        let Some(record) = record else {
            self.log_dbg("relay_key_resolver.dht_miss", &target_node_id, "");
            return None;
        };
        let verified =
            verify_relay_key_in_interval(&record, &doc, self.current_time().await?).ok()?;
        self.logger.debug(
            "relay_key_resolver.resolved",
            format!(
                "target={} relay_x25519 resolved valid_until={}",
                hex8(&target_node_id),
                verified.valid_until_unix,
            ),
        );
        // The stamp goes with the key. Everything downstream — the IPC reply,
        // and the rendezvous ad built from it — needs to know when this stops
        // being the peer's key, and had no way to ask.
        Some((
            veil_types::ResolvedRelayKey {
                pk: verified.pk,
                valid_until_unix: verified.valid_until_unix,
            },
            record.valid_from_unix,
        ))
    }

    /// Multi-replica FIND_VALUE: ask every directly-reachable replication
    /// holder (never letting a local mirror short-circuit the fan-out), keep
    /// the candidates that decode + verify, pick the FRESHEST by `freshness`,
    /// and repair the local mirror with the winner's bytes.
    ///
    /// The ML-KEM walk analogue of the rendezvous freshest-ad selection
    /// (`freshest_replica_ads`): after receiver churn a STALE replica of
    /// the identity document / instance registry / key cert stays correctly
    /// signed and unexpired, so the old first-replica-wins walk could seal a
    /// mailbox blob to OUTDATED material — the receiver then cannot open it
    /// (generic `Failed`), quarantines it, and the message is destroyed. A
    /// sender that compares all reachable holders and takes the newest cannot
    /// be downgraded by one lagging replica.
    async fn dht_get_freshest<T>(
        &self,
        key: [u8; 32],
        stage: Option<DetailStage>,
        decode_verify: impl Fn(&[u8]) -> Option<T>,
        freshness: impl Fn(&T) -> (u64, u64),
    ) -> Option<T> {
        let candidates = self
            .collect_key_material_candidates(key, stage, self.step_timeout, |bytes| {
                decode_verify(bytes).is_some()
            })
            .await;
        self.select_freshest_candidate(key, stage, candidates, decode_verify, freshness)
    }

    async fn collect_key_material_candidates(
        &self,
        key: [u8; 32],
        stage: Option<DetailStage>,
        timeout: Duration,
        is_candidate: impl Fn(&[u8]) -> bool,
    ) -> Vec<Vec<u8>> {
        recursive_dht_get_candidates_observed(
            &self.dht,
            &self.session_tx_registry,
            &self.pending_recursive,
            self.local_node_id,
            key,
            timeout,
            veil_proto::budget::DHT_REPLICATION_K,
            Some(CandidateRetry::staggered(0, None)),
            None,
            self.diagnostic_events.as_deref().zip(stage),
            is_candidate,
        )
        .await
    }

    /// Called only with the final verifier, including the current authorized
    /// document for prefetched certificates. Unverified bytes must never repair
    /// the local mirror or enter the verified-key caches.
    fn select_freshest_candidate<T>(
        &self,
        key: [u8; 32],
        stage: Option<DetailStage>,
        mut candidates: Vec<Vec<u8>>,
        decode_verify: impl Fn(&[u8]) -> Option<T>,
        freshness: impl Fn(&T) -> (u64, u64),
    ) -> Option<T> {
        // The local mirror can change while a replica walk or a separate
        // authorization step is pending. Verify and compare its latest value too.
        let snapshot = self.dht.peek_value(&key);
        if let Some(bytes) = &snapshot
            && !candidates.contains(bytes)
        {
            candidates.push(bytes.clone());
        }
        let candidate_count = candidates.len();
        let mut decoded: Vec<(T, Vec<u8>)> = candidates
            .into_iter()
            .filter_map(|bytes| decode_verify(&bytes).map(|v| (v, bytes)))
            .collect();
        decoded.sort_by_key(|(v, _)| std::cmp::Reverse(freshness(v)));
        if let Some(stage) = stage {
            let older = decoded.first().map_or(0, |(winner, _)| {
                let latest = freshness(winner);
                decoded
                    .iter()
                    .filter(|(candidate, _)| freshness(candidate) < latest)
                    .count()
            });
            self.detail(
                stage,
                DetailKind::Selection,
                [
                    candidate_count as u32,
                    decoded.len() as u32,
                    older as u32,
                    0,
                    0,
                    0,
                    0,
                ],
            );
        }
        let (winner, bytes) = decoded.into_iter().next()?;
        // Keep other DHT consumers (and our own next walk) from re-reading a
        // known-older value from the ordinary local mirror.
        if snapshot.as_ref() != Some(&bytes) {
            self.dht
                .store_local_if(key, bytes, |live| live == snapshot.as_deref());
        }
        Some(winner)
    }

    /// Recursive DHT FIND_VALUE walk — delegates to the shared
    /// [`recursive_dht_get`] free function (also used by the rendezvous
    /// resolver), passing this resolver's shared references.
    async fn dht_recursive_get(
        &self,
        key: [u8; 32],
        timeout: Duration,
        direct_peer: Option<[u8; 32]>,
        is_valid: impl Fn(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        recursive_dht_get(
            &self.dht,
            &self.session_tx_registry,
            &self.pending_recursive,
            self.local_node_id,
            key,
            timeout,
            direct_peer,
            is_valid,
        )
        .await
    }

    fn log_dbg(&self, event: &'static str, node_id: &[u8; 32], detail: &str) {
        self.logger
            .debug(event, format!("target={} {}", hex8(node_id), detail));
    }
}

/// Release only this lookup's entries, including when its caller cancels the
/// future. Successful replies may already have removed their entries.
struct PendingQueries<'a> {
    pending: &'a Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>,
    ids: Vec<[u8; 16]>,
}

impl Drop for PendingQueries<'_> {
    fn drop(&mut self) {
        let mut pending = lock!(self.pending);
        for id in &self.ids {
            pending.remove(id);
        }
    }
}

/// Recursive DHT FIND_VALUE walk shared by the DHT resolvers (ML-KEM EK,
/// relay-key, and rendezvous-ad). Mirrors `NodeRuntime::dht_recursive_get` but
/// takes the shared references explicitly so it doesn't depend on any one
/// resolver struct. Validated-local-fast-path (mirror-cache-poison resistant) →
/// forward a `RecursiveQuery(FIND_VALUE)` to the top-2 closest session peers →
/// await the matching `RecursiveResponse`. Returns `None` on local-miss +
/// no-peers / queue refusal / timeout. `is_valid` gates ONLY the local fast path.
///
/// `direct_peer` is the **connected-peer fast path** for cold routing tables:
/// when resolving a record that the target node itself is the authoritative
/// publisher of (its own relay-key / identity document) AND we already hold a
/// live session to that node, the XOR-closest top-2 fan is pointless — the
/// holder is right there on a connected socket. So if `direct_peer` is `Some`
/// and that node is in our current session set, the `FIND_VALUE` is sent ONLY
/// to it (it answers authoritatively from its own `store_local`), bypassing the
/// recursive walk that times out on a barely-warm table after a restart. This
/// is anonymity-safe: we send only to the relay we will OPENLY register a
/// mailbox publisher with — it already knows we're connected — and the value is
/// still verified byte-identically by `is_valid` / the caller's signature
/// check, so a hostile direct peer can only withhold, never forge. All other
/// callers (ML-KEM EK, rendezvous-ad, and third-party document lookups) pass
/// `None` and keep the XOR-closest walk.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(crate) async fn recursive_dht_get(
    dht: &Arc<KademliaService>,
    session_tx_registry: &Arc<RwLock<SessionTxRegistry>>,
    pending_recursive: &Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
    local_node_id: [u8; 32],
    key: [u8; 32],
    timeout: Duration,
    direct_peer: Option<[u8; 32]>,
    is_valid: impl Fn(&[u8]) -> bool,
) -> Option<Vec<u8>> {
    // Validated local fast path. Only trust a locally mirror-cached value if it
    // passes the caller's verification (a malicious FIND_VALUE responder can
    // mirror-poison the local cache with a structurally-valid but forged
    // identity-family record under the victim's key; verification is the
    // resolver's job). On an invalid local value we fall through to the walk.
    if let Some(value) = dht.get_local(&key)
        && is_valid(&value)
    {
        return Some(value);
    }
    // Drop the validator before the awaits so it is never held across an await
    // point (keeps the future `Send` regardless of its captures).
    drop(is_valid);

    let peers: Vec<[u8; 32]> = rlock!(session_tx_registry).peer_ids();
    if peers.is_empty() {
        return None;
    }
    let peers = dht_candidate_peers(peers, &dht_opted_out(dht), key);

    let query_id: [u8; 16] = {
        let mut id = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut id);
        id
    };
    let q = RecursiveQueryPayload {
        query_id,
        target_key: key,
        reply_to: local_node_id,
        ttl: 40,
        query_type: recursive_query_type::FIND_VALUE,
        reply_port: 0,
        payload: vec![],
    };
    let q_bytes = q.encode();
    let mut hdr = FrameHeader::new(
        veil_proto::family::FrameFamily::Routing as u8,
        veil_proto::family::RoutingMsg::RecursiveQuery as u16,
    );
    hdr.body_len = q_bytes.len() as u32;
    let mut frame = veil_proto::codec::encode_header(&hdr).to_vec();
    frame.extend_from_slice(&q_bytes);

    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    {
        use veil_proto::budget::MAX_PENDING_RECURSIVE;
        let mut m = lock!(pending_recursive);
        m.retain(|_, p| !p.tx.is_closed());
        if m.len() >= MAX_PENDING_RECURSIVE {
            return None;
        }
        m.insert(
            query_id,
            PendingRecursive {
                target_key: key,
                query_type: recursive_query_type::FIND_VALUE,
                tx,
            },
        );
    }

    let _queries = PendingQueries {
        pending: pending_recursive,
        ids: vec![query_id],
    };
    let admitted = {
        let guard = rlock!(session_tx_registry);
        // Connected-peer fast path: if we're resolving a record whose
        // authoritative holder is a node we have a live session to, ask only it
        // (it answers from its own store_local) instead of walking the cold
        // table. Fall back to the XOR-closest top-2 fan when the direct peer is
        // not connected (or no direct peer was given).
        let direct_targets: Vec<[u8; 32]> = match direct_peer {
            Some(dp) if peers.contains(&dp) => vec![dp],
            _ => peers.iter().take(2).copied().collect(),
        };
        let mut admitted = false;
        for pid in &direct_targets {
            admitted |= guard.send_to(
                pid,
                veil_proto::header::priority::INTERACTIVE,
                frame.clone(),
            );
        }
        admitted
    };
    if !admitted {
        // The registry can still list a full/closing session. Waiting for its
        // reply when no request entered any queue adds a full resolver timeout
        // to local backpressure. Preserve the top-2 fan and connected-holder
        // policy; only an actually admitted request may await a response.
        return None;
    }

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(bytes)) => Some(bytes),
        _ => None,
    }
}

/// Fetch independently-served candidates for one DHT key, including a valid
/// local value but never letting that local value short-circuit the network
/// fan-out.  Rendezvous ads need this stronger read than the ordinary
/// [`recursive_dht_get`]: after a receiver moves to another relay, its old ad
/// remains correctly signed and unexpired, yet its `(relay, cookie)` is no
/// longer live. Comparing replies from several directly-connected DHT peers is
/// what lets the caller select the newest `valid_from_unix` and repair its
/// local mirror.
///
/// Each peer gets a distinct query id. A shared query id would complete on the
/// first response and reproduce the original first-replica-wins bug.
/// Which session peers may carry a recursive DHT query, closest to `key` first.
///
/// A peer that asked not to be given DHT work CANNOT answer one, and picking it
/// spends a slot of a budget of only K. `Contact::dht_service` says in as many
/// words that it gates "store target, walk hop, FIND_NODE referral" — a
/// recursive GET is all three at once — and neither selection consulted it.
///
/// Ordering made it worse rather than diluting it: peers are sorted by XOR
/// distance to the key, so an opted-out neighbour that happens to sit close to
/// it is picked FIRST. A phone opts out by default, and behind one NAT it is
/// exactly such a neighbour of its owner's desktop. Measured on the production
/// network: a contact request could not be sealed because the recipient's
/// instance registry "did not resolve", while the record sat on all three seeds
/// the whole time — so the request was never deposited and never arrived.
///
/// Filtered, not merely deprioritised: a node whose every session peer has
/// opted out still asks them rather than asking nobody — a query that cannot be
/// answered beats a query that is never sent.
fn dht_candidate_peers(
    peers: Vec<[u8; 32]>,
    opted_out: &std::collections::HashSet<[u8; 32]>,
    key: [u8; 32],
) -> Vec<[u8; 32]> {
    let mut peers = if opted_out.is_empty() {
        peers
    } else {
        let serving: Vec<[u8; 32]> = peers
            .iter()
            .copied()
            .filter(|p| !opted_out.contains(p))
            .collect();
        if serving.is_empty() { peers } else { serving }
    };
    peers.sort_by_key(|pid| {
        let mut xor = [0u8; 32];
        for i in 0..32 {
            xor[i] = pid[i] ^ key[i];
        }
        xor
    });
    peers
}

/// The peers of `dht`'s routing table that have opted out of DHT work.
fn dht_opted_out(dht: &Arc<KademliaService>) -> std::collections::HashSet<[u8; 32]> {
    dht.routing_table_contacts()
        .into_iter()
        .filter(|c| !c.dht_service())
        .map(|c| c.node_id)
        .collect()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn recursive_key_material_candidates<F>(
    dht: &Arc<KademliaService>,
    session_tx_registry: &Arc<RwLock<SessionTxRegistry>>,
    pending_recursive: &Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
    local_node_id: [u8; 32],
    key: [u8; 32],
    timeout: Duration,
    max_peers: usize,
    is_valid: F,
) -> Vec<Vec<u8>>
where
    F: Fn(&[u8]) -> bool,
{
    recursive_dht_get_candidates(
        dht,
        session_tx_registry,
        pending_recursive,
        local_node_id,
        key,
        timeout,
        max_peers,
        Some(CandidateRetry::staggered(0, None)),
        None,
        is_valid,
    )
    .await
}

const CANDIDATE_RETRY_JITTER_RANGE_MS: u16 = 251;

#[derive(Clone, Copy)]
pub(crate) struct CandidateRetry<'a> {
    delay: Duration,
    skip_when: Option<&'a AtomicBool>,
}

impl<'a> CandidateRetry<'a> {
    pub(crate) fn staggered(step: u8, skip_when: Option<&'a AtomicBool>) -> Self {
        Self {
            delay: Duration::from_millis(
                500 + u64::from(CANDIDATE_RETRY_JITTER_RANGE_MS) * u64::from(step),
            ),
            skip_when,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn recursive_dht_get_candidates<F>(
    dht: &Arc<KademliaService>,
    session_tx_registry: &Arc<RwLock<SessionTxRegistry>>,
    pending_recursive: &Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
    local_node_id: [u8; 32],
    key: [u8; 32],
    timeout: Duration,
    max_peers: usize,
    retry: Option<CandidateRetry<'_>>,
    known_document: Option<&blake3::Hash>,
    is_valid: F,
) -> Vec<Vec<u8>>
where
    F: Fn(&[u8]) -> bool,
{
    recursive_dht_get_candidates_observed(
        dht,
        session_tx_registry,
        pending_recursive,
        local_node_id,
        key,
        timeout,
        max_peers,
        retry,
        known_document,
        None,
        is_valid,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn recursive_dht_get_candidates_observed<F>(
    dht: &Arc<KademliaService>,
    session_tx_registry: &Arc<RwLock<SessionTxRegistry>>,
    pending_recursive: &Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
    local_node_id: [u8; 32],
    key: [u8; 32],
    timeout: Duration,
    max_peers: usize,
    retry: Option<CandidateRetry<'_>>,
    known_document: Option<&blake3::Hash>,
    diagnostic: Option<(&veil_ipc::EventBus, DetailStage)>,
    is_valid: F,
) -> Vec<Vec<u8>>
where
    F: Fn(&[u8]) -> bool,
{
    let mut stats = [0u32; 7];
    let report = |stats| {
        if let Some((bus, stage)) = diagnostic {
            bus.publish(veil_proto::ipc::key_diagnostic_detail(
                stage,
                DetailKind::Query,
                stats,
            ));
        }
    };
    let mut out = Vec::new();
    if let Some(value) = dht.get_local(&key)
        && is_valid(&value)
    {
        out.push(value);
    }

    let peers: Vec<[u8; 32]> = rlock!(session_tx_registry).peer_ids();
    let mut peers = dht_candidate_peers(peers, &dht_opted_out(dht), key);
    peers.truncate(max_peers.clamp(1, veil_proto::budget::DHT_REPLICATION_K));
    stats[0] = peers.len() as u32;
    if peers.is_empty() {
        report(stats);
        return out;
    }

    struct Query {
        query_id: [u8; 16],
        peer: [u8; 32],
        frame: Vec<u8>,
        rx: tokio::sync::oneshot::Receiver<Vec<u8>>,
    }

    let mut queries = Vec::with_capacity(peers.len());
    for peer in peers {
        let mut query_id = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut query_id);
        let q = RecursiveQueryPayload {
            query_id,
            target_key: key,
            reply_to: local_node_id,
            ttl: 40,
            query_type: recursive_query_type::FIND_VALUE,
            reply_port: 0,
            payload: known_document
                .map(|digest| document_cache_query(&query_id, digest))
                .unwrap_or_default(),
        };
        let q_bytes = q.encode();
        let mut hdr = FrameHeader::new(
            veil_proto::family::FrameFamily::Routing as u8,
            veil_proto::family::RoutingMsg::RecursiveQuery as u16,
        );
        hdr.body_len = q_bytes.len() as u32;
        let mut frame = veil_proto::codec::encode_header(&hdr).to_vec();
        frame.extend_from_slice(&q_bytes);

        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut pending = lock!(pending_recursive);
            pending.retain(|_, p| !p.tx.is_closed());
            if pending.len() >= veil_proto::budget::MAX_PENDING_RECURSIVE {
                break;
            }
            pending.insert(
                query_id,
                PendingRecursive {
                    target_key: key,
                    query_type: recursive_query_type::FIND_VALUE,
                    tx,
                },
            );
        }
        queries.push(Query {
            query_id,
            peer,
            frame,
            rx,
        });
    }

    // Only wait for frames that actually entered a live session queue.
    let mut sent = Vec::with_capacity(queries.len());
    {
        let guard = rlock!(session_tx_registry);
        for query in queries {
            if guard.send_to(
                &query.peer,
                veil_proto::header::priority::INTERACTIVE,
                query.frame.clone(),
            ) {
                sent.push(query);
            } else {
                lock!(pending_recursive).remove(&query.query_id);
            }
        }
    }

    stats[1] = sent.len() as u32;
    let deadline = tokio::time::Instant::now() + timeout;
    let query_ids: Vec<_> = sent.iter().map(|q| q.query_id).collect();
    let queries = PendingQueries {
        pending: pending_recursive,
        ids: query_ids,
    };
    let trace_started = std::time::Instant::now();
    let trace = veil_session::rt_trace::rt_trace_enabled();
    let trace_lookup = if trace {
        DHT_TRACE_LOOKUPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    } else {
        0
    };
    if trace {
        log::info!(
            "dht.candidates.begin op={} lookup={trace_lookup} local={} target={} admitted={} local_values={}",
            veil_ipc::route_trace::operation_id(),
            hex8(&local_node_id),
            hex8(&key),
            sent.len(),
            out.len(),
        );
    }
    let mut replies: futures::stream::FuturesUnordered<_> = sent
        .into_iter()
        .map(|query| {
            let tag = trace.then(|| {
                let digest = blake3::hash(&query.frame[veil_proto::HEADER_SIZE..]);
                veil_util::bytes_to_hex(&digest.as_bytes()[..8])
            });
            async move {
                let walk_tag = trace.then(|| {
                    veil_util::bytes_to_hex(&blake3::hash(&query.query_id).as_bytes()[..8])
                });
                // The peer may silently refuse before decode/dedup when its
                // query token bucket is empty. Repeat once after refill time,
                // with the SAME ID/TTL/body so its existing dedup entry suppresses
                // another forward. Keep the original deadline.
                let retry_at = retry.map(|policy| {
                    let jitter_ms = u16::from_be_bytes([query.query_id[0], query.query_id[1]])
                        % CANDIDATE_RETRY_JITTER_RANGE_MS;
                    tokio::time::Instant::now() + policy.delay + Duration::from_millis(u64::from(jitter_ms))
                });
                let rx = query.rx;
                tokio::pin!(rx);
                if let Some(retry_at) = retry_at.filter(|at| *at < deadline) {
                    tokio::select! {
                        biased;
                        reply = &mut rx => return (query.peer, tag, walk_tag, Ok(reply)),
                        _ = tokio::time::sleep_until(retry_at) => {}
                    }
                    if tokio::time::Instant::now() < deadline
                        && !retry.and_then(|policy| policy.skip_when)
                            .is_some_and(|seen| seen.load(Ordering::Relaxed))
                    {
                        let outcome = {
                            let registry = rlock!(session_tx_registry);
                            match registry.queued_for(&query.peer) {
                                Some(0) => if registry.send_to(&query.peer, veil_proto::header::priority::INTERACTIVE, query.frame) { "accepted" } else { "refused" },
                                Some(_) => "locally_queued",
                                None => "missing",
                            }
                        };
                        if trace {
                            log::info!(
                                "dht.candidates.retry op={} lookup={trace_lookup} local={} target={} peer={} outcome={outcome} elapsed_ms={} qtag={}",
                                veil_ipc::route_trace::operation_id(),
                                hex8(&local_node_id),
                                hex8(&key),
                                hex8(&query.peer),
                                trace_started.elapsed().as_millis(),
                                tag.as_deref().unwrap_or("off"),
                            );
                        }
                    }
                }
                (
                    query.peer,
                    tag,
                    walk_tag,
                    tokio::time::timeout_at(deadline, rx).await,
                )
            }
        })
        .collect();
    use futures::StreamExt;
    while let Some((peer, tag, walk_tag, reply)) = replies.next().await {
        let (outcome, bytes) = match reply {
            Ok(Ok(bytes)) => (
                if bytes.is_empty() { "empty" } else { "value" },
                Some(bytes),
            ),
            Ok(Err(_)) => ("closed", None),
            Err(_) => ("timeout", None),
        };
        let valid = bytes
            .as_ref()
            .is_some_and(|bytes| !bytes.is_empty() && is_valid(bytes));
        match outcome {
            "value" => {
                stats[2] += 1;
                if !valid {
                    stats[6] += 1;
                }
            }
            "empty" => stats[3] += 1,
            "timeout" => stats[4] += 1,
            "closed" => stats[5] += 1,
            _ => {}
        }
        // Explicit endpoint diagnostics only. Bounded by the ordinary replica
        // query cap; no record content, callback I/O or routing-policy change.
        // Raw target/peer identifiers stay in private traces, never reports.
        if trace {
            log::info!(
                "dht.candidates.reply target={} peer={} outcome={outcome} valid={valid} elapsed_ms={} op={} lookup={trace_lookup} local={} qtag={} walk_tag={}",
                veil_util::hex_short(&key),
                veil_util::hex_short(&peer),
                trace_started.elapsed().as_millis(),
                veil_ipc::route_trace::operation_id(),
                hex8(&local_node_id),
                tag.as_deref().unwrap_or("off"),
                walk_tag.as_deref().unwrap_or("off"),
            );
        }
        if valid && let Some(bytes) = bytes {
            out.push(bytes);
        }
    }
    // Dispatcher removes successful entries; this also clears timed-out ones.
    drop(queries);

    // Exact duplicates from replicated holders carry no additional routing
    // information and only inflate the downstream sort/cache.
    out.sort();
    out.dedup();
    if trace {
        log::info!(
            "dht.candidates.complete op={} lookup={trace_lookup} local={} target={} elapsed_ms={} values={}",
            veil_ipc::route_trace::operation_id(),
            hex8(&local_node_id),
            hex8(&key),
            trace_started.elapsed().as_millis(),
            out.len(),
        );
    }
    report(stats);
    out
}

/// A per-peer cache — keyed by node id, or by `(node id, instance id)` for
/// the per-device variant — whose values carry when they were written so the
/// bound can evict the oldest.
type TimestampedPeerCache<K, V> =
    Arc<RwLock<std::collections::HashMap<K, (V, std::time::Instant)>>>;

/// Insert into a `MAX_PEER_MLKEM_CACHE`-bounded map, evicting the oldest entry
/// by its recorded timestamp when full.
fn lru_insert<K: Eq + std::hash::Hash + Copy, V>(
    cache: &TimestampedPeerCache<K, V>,
    key: K,
    value: (V, std::time::Instant),
) {
    let mut c = wlock!(cache);
    if c.len() >= veil_proto::budget::MAX_PEER_MLKEM_CACHE
        && !c.contains_key(&key)
        && let Some(oldest) = c.iter().min_by_key(|(_, (_, ts))| *ts).map(|(id, _)| *id)
    {
        c.remove(&oldest);
    }
    c.insert(key, value);
}

impl DhtMlKemEkResolver {
    /// The caller must observe the current document before using this proof.
    /// The cache remembers only the signature check, so it cannot authorize a
    /// certificate that the document or its shared authorization floor rejects.
    fn verified_local_registry(&self, doc: &IdentityDocument) -> Option<Arc<InstanceRegistry>> {
        let bytes = self
            .dht
            .get_local(&InstanceRegistry::dht_key(&doc.node_id))?;
        // Include the signature itself, so changing it also forces verification.
        let digest = blake3::hash(&bytes);
        if let Some(checked) = lock!(self.checked_registries).get(&doc.node_id)
            && checked.digest == digest
            && registry_signing_key(&checked.registry, doc) == Some(&checked.signing_key)
        {
            return Some(Arc::clone(&checked.registry));
        }

        let registry = InstanceRegistry::decode(&bytes).ok()?;
        let signing_key = *registry_signing_key(&registry, doc)?;
        if registry.node_id != doc.node_id || !verify_instance_registry_sig(&registry, doc) {
            return None;
        }
        let registry = Arc::new(registry);
        lock!(self.checked_registries).insert_lru(
            doc.node_id,
            CheckedRegistry {
                digest,
                signing_key,
                registry: Arc::clone(&registry),
            },
            veil_proto::budget::MAX_PEER_MLKEM_CACHE,
        );
        Some(registry)
    }

    /// The whole verified certificate from local records only — the sync
    /// counterpart of [`fetch_verified_cert`](Self::fetch_verified_cert).
    fn cached_cert(&self, target_node_id: [u8; 32]) -> Option<VerifiedMlkemCert> {
        self.refresh_local_document(target_node_id);
        let now_unix = self.cached_time()?;

        if let Some((cert, ts)) = rlock!(self.cert_cache).get(&target_node_id)
            && cert_is_still_usable(cert, ts, self.cert_ttl, now_unix)
            && self
                .cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now_unix)
        {
            let cert = cert.clone();
            self.publish_ratchet_key(target_node_id, &cert);
            return Some(cert);
        }

        // Reconstruct the same signed document -> registry -> certificate
        // chain as fetch_verified_cert, but touch only the persistent local
        // DHT mirror. Never accept structurally-valid but unsigned cache data.
        let doc = IdentityDocument::decode(
            &self
                .dht
                .get_local(&IdentityDocument::dht_key(&target_node_id))?,
        )
        .ok()?;
        if doc.node_id != target_node_id || !self.observe_document(&doc) {
            return None;
        }

        let registry = self.verified_local_registry(&doc)?;
        let instance = registry
            .instances
            .iter()
            .max_by_key(|instance| instance.last_seen_unix_ms)?;
        let cert = MlKemKeyCert::decode(&self.dht.get_local(&MlKemKeyCert::dht_key(
            &target_node_id,
            &instance.instance_id,
        ))?)
        .ok()?;
        if !cert_addresses_instance(&cert, &target_node_id, &instance.instance_id) {
            return None;
        }
        let verified = verify_mlkem_cert_in_interval(&cert, &doc, now_unix).ok()?;
        self.cache_verified(target_node_id, &verified);
        self.log_dbg("mlkem_resolver.cert.local_hit", &target_node_id, "");
        Some(verified)
    }

    /// The named device's certificate from local records only — the sync
    /// counterpart of [`fetch_verified_cert_for_instance`](Self::fetch_verified_cert_for_instance),
    /// mirroring [`cached_cert`](Self::cached_cert): caches first, then the
    /// persistent local DHT mirror, never accepting unverified bytes.
    fn cached_cert_for_instance(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
    ) -> Option<VerifiedMlkemCert> {
        self.refresh_local_document(target_node_id);
        // Both clocks, as in the async twin above.
        let now_for_cache = self.cached_time()?;
        if let Some((cert, ts)) =
            rlock!(self.instance_cert_cache).get(&(target_node_id, instance_id))
            && cert_is_still_usable(cert, ts, self.cert_ttl, now_for_cache)
            && self
                .cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now_for_cache)
        {
            let cert = cert.clone();
            self.publish_ratchet_key(target_node_id, &cert);
            return Some(cert);
        }
        // The node-keyed row, only when it happens to name this device — a
        // mismatch is a miss, never a substitution.
        if let Some((cert, ts)) = rlock!(self.cert_cache).get(&target_node_id)
            && cert_is_still_usable(cert, ts, self.cert_ttl, now_for_cache)
            && self
                .cert_store
                .document_floor
                .allows_cert(&target_node_id, cert, now_for_cache)
            && cert.instance_id == instance_id
        {
            let cert = cert.clone();
            self.publish_ratchet_key(target_node_id, &cert);
            return Some(cert);
        }

        let now_unix = self.cached_time()?;
        let doc = IdentityDocument::decode(
            &self
                .dht
                .get_local(&IdentityDocument::dht_key(&target_node_id))?,
        )
        .ok()?;
        if doc.node_id != target_node_id || !self.observe_document(&doc) {
            return None;
        }
        // Straight to the named device's cert slot — no registry read, same
        // reasoning as the async walk: the registry only chooses an instance,
        // and the caller already chose.
        let cert = MlKemKeyCert::decode(
            &self
                .dht
                .get_local(&MlKemKeyCert::dht_key(&target_node_id, &instance_id))?,
        )
        .ok()?;
        let verified = verify_mlkem_cert_in_interval(&cert, &doc, now_unix).ok()?;
        if verified.instance_id != instance_id {
            return None;
        }
        lru_insert(
            &self.instance_cert_cache,
            (target_node_id, instance_id),
            (verified.clone(), std::time::Instant::now()),
        );
        self.publish_ratchet_key(target_node_id, &verified);
        self.log_dbg(
            "mlkem_resolver.instance_cert.local_hit",
            &target_node_id,
            "",
        );
        Some(verified)
    }
}

/// A verified certificate, restated in the Tier-0 shape the send path takes.
fn to_peer_cert(cert: VerifiedMlkemCert) -> veil_types::VerifiedPeerCert {
    veil_types::VerifiedPeerCert {
        node_id: cert.node_id,
        instance_id: cert.instance_id,
        mlkem_ek: cert.mlkem_pubkey,
        ratchet_x25519_pk: cert.ratchet_x25519_pubkey,
        cert_version: cert.cert_version,
        valid_from_unix: cert.valid_from_unix,
        valid_until_unix: cert.valid_until_unix,
    }
}

impl MlKemEkResolver for DhtMlKemEkResolver {
    fn cached_certificate_time(&self, local_unix: u64) -> Option<std::ops::RangeInclusive<u64>> {
        let time = match &self.publication_time {
            Some(source) => source.cached_or_request()?,
            None => local_unix.into(),
        };
        Some(time.earliest_unix..=time.latest_unix)
    }

    fn refresh_certificate_time(&self, _local_unix: u64) -> veil_types::CertificateTimeFuture<'_> {
        Box::pin(async {
            let time = self.current_time().await?;
            Some(time.earliest_unix..=time.latest_unix)
        })
    }

    fn key_lookup_failure_counts(&self) -> Option<KeyLookupFailureCounts> {
        let get = |stage: KeyLookupFailure| {
            self.key_lookup_failures[stage as usize].load(Ordering::Relaxed)
        };
        Some(KeyLookupFailureCounts {
            document: get(KeyLookupFailure::Document),
            registry: get(KeyLookupFailure::Registry),
            certificate: get(KeyLookupFailure::Certificate),
            expired: get(KeyLookupFailure::Expired),
            authorization: get(KeyLookupFailure::Authorization),
            negative_cache: get(KeyLookupFailure::NegativeCache),
        })
    }

    fn identity_hint_for_device(&self, device: &[u8; 32]) -> Option<[u8; 32]> {
        self.cert_store
            .document_floor
            .identity_hint_for_device(device, self.cached_time()?)
    }

    fn resolve_device_certs_cached(
        &self,
        target: NodeIdBytes,
    ) -> Vec<(NodeIdBytes, veil_types::VerifiedPeerCert)> {
        let Some(doc) = self
            .dht
            .get_local(&IdentityDocument::dht_key(&target))
            .and_then(|bytes| IdentityDocument::decode(&bytes).ok())
        else {
            return Vec::new();
        };
        if doc.node_id != target || !self.observe_document(&doc) {
            return Vec::new();
        }
        let Some(reg) = self.verified_local_registry(&doc) else {
            return Vec::new();
        };
        let Some(now) = self.cached_time() else {
            return Vec::new();
        };
        reg.instances
            .iter()
            .filter_map(|entry| {
                let key = doc
                    .identity_keys
                    .get(entry.bound_identity_key_idx as usize)?;
                if !now.is_covered_by(key.valid_from_unix, key.valid_until_unix)
                    || doc
                        .revoked_devices
                        .iter()
                        .any(|r| r.device_id == key.device_id)
                {
                    return None;
                }
                let cert = self.cached_cert_for_instance(target, entry.instance_id)?;
                Some((key.device_id, to_peer_cert(cert)))
            })
            .collect()
    }

    fn resolve_device_certs(&self, target: NodeIdBytes) -> veil_types::DeviceCertsFuture<'_> {
        Box::pin(async move {
            if self.current_time().await.is_none() {
                return Vec::new();
            }
            let cached = self.resolve_device_certs_cached(target);
            let expected = self
                .dht
                .get_local(&InstanceRegistry::dht_key(&target))
                .and_then(|bytes| InstanceRegistry::decode(&bytes).ok())
                .map_or(0, |reg| reg.instances.len());
            if expected > 0 && cached.len() == expected {
                return cached;
            }
            let resolved = self.fetch_verified_certs(target).await;
            let mut out = Vec::new();
            for cert in resolved.certs {
                let Some(device) = cert.device_id else {
                    continue;
                };
                self.cache_verified(target, &cert);
                lru_insert(
                    &self.instance_cert_cache,
                    (target, cert.instance_id),
                    (cert.clone(), std::time::Instant::now()),
                );
                out.push((device, to_peer_cert(cert)));
            }
            out
        })
    }

    fn resolve_cert_cached(
        &self,
        target_node_id: NodeIdBytes,
    ) -> Option<veil_types::VerifiedPeerCert> {
        self.cached_cert(target_node_id).map(to_peer_cert)
    }

    fn resolve_cert(
        &self,
        target_node_id: NodeIdBytes,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<veil_types::VerifiedPeerCert>> + Send + '_>,
    > {
        Box::pin(async move {
            self.fetch_verified_cert(target_node_id)
                .await
                .map(to_peer_cert)
        })
    }

    fn resolve_cert_for_instance_cached(
        &self,
        target_node_id: NodeIdBytes,
        instance_id: [u8; 16],
    ) -> Option<veil_types::VerifiedPeerCert> {
        self.cached_cert_for_instance(target_node_id, instance_id)
            .map(to_peer_cert)
    }

    fn resolve_cert_for_instance(
        &self,
        target_node_id: NodeIdBytes,
        instance_id: [u8; 16],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<veil_types::VerifiedPeerCert>> + Send + '_>,
    > {
        Box::pin(async move {
            self.fetch_verified_cert_for_instance(target_node_id, instance_id)
                .await
                .map(to_peer_cert)
        })
    }
}

impl RelayKeyResolver for DhtMlKemEkResolver {
    fn resolve_relay_x25519(
        &self,
        target_node_id: NodeIdBytes,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<veil_types::ResolvedRelayKey>> + Send + '_>,
    > {
        Box::pin(self.fetch_relay_x25519(target_node_id))
    }
}

/// Verify the `InstanceRegistry` Ed25519 signature against the document's
/// active subkey indexed by `signing_identity_key_idx`.  Returns `true`
/// iff the signature is valid AND the subkey is present.
pub(crate) fn verify_instance_registry_sig(reg: &InstanceRegistry, doc: &IdentityDocument) -> bool {
    let Some(pk_arr) = registry_signing_key(reg, doc) else {
        return false;
    };
    let Ok(pk) = EdVerifyingKey::from_bytes(pk_arr) else {
        return false;
    };
    let mut msg = Vec::with_capacity(INSTANCE_REGISTRY_SIG_CONTEXT.len() + reg.encoded_len());
    msg.extend_from_slice(INSTANCE_REGISTRY_SIG_CONTEXT);
    msg.extend_from_slice(&reg.canonical_signing_bytes());
    let Ok(sig) = EdSignature::from_slice(&reg.sig) else {
        return false;
    };
    pk.verify(&msg, &sig).is_ok()
}

/// The v1 registry uses the 32-byte Ed25519 subkey named by its signed index.
fn registry_signing_key<'a>(
    reg: &InstanceRegistry,
    doc: &'a IdentityDocument,
) -> Option<&'a [u8; 32]> {
    doc.identity_keys
        .get(reg.signing_identity_key_idx as usize)?
        .pubkey
        .as_slice()
        .try_into()
        .ok()
}

/// Instance-certificate walks running right now, across every resolver.
static INSTANCE_WALKS_IN_FLIGHT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
static DHT_TRACE_LOOKUPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Format the first 4 bytes of a node_id as 8 hex chars (matches the
/// rest of the codebase's log conventions).
fn hex8(node_id: &[u8; 32]) -> String {
    veil_util::bytes_to_hex(&node_id[..4])
}

/// A valid signature authenticates a certificate, not the DHT slot that
/// returned it. Bind candidates before freshness selection or mirror/cache
/// publication so a newer sibling certificate cannot hide the requested one.
fn cert_addresses_instance(cert: &MlKemKeyCert, node: &[u8; 32], instance: &[u8; 16]) -> bool {
    cert.node_id == *node && cert.instance_id == *instance
}

/// Supersede order for two signed `InstanceRegistry` candidates of the same
/// identity, newest first once reversed.
///
/// `reg_version` FIRST, exactly as the cert walk orders by `cert_version`: it
/// is the registry's own monotonic counter, and its doc has always promised
/// that consumers reject a decreasing one.
///
/// Nothing read it. The key was `(max last_seen, 0)`, and `last_seen_unix_ms`
/// is published as 0 on EVERY row on purpose — `sovereign.rs::
/// all_instance_entries` keeps the registry byte-identical across a device
/// family — so every candidate scored `(0, 0)`, the sort was a no-op, and the
/// winner was whichever replica the walk happened to return first. After a
/// second device is linked, the old one-device registry and the new two-device
/// one are BOTH correctly signed by a still-valid key, so a lagging replica
/// could hand back the old one and the new device silently vanished from the
/// seal fan-out. That is the exact failure [`MlKemResolver::dht_get_freshest`]
/// exists to end, left switched off for this one key by a placeholder.
///
/// `max last_seen` stays as the tie-break rather than being dropped: it costs
/// nothing at 0 and is the right second term if rows ever carry real times.
fn registry_freshness(r: &InstanceRegistry) -> (u64, u64) {
    (
        r.reg_version,
        r.instances
            .iter()
            .map(|i| i.last_seen_unix_ms)
            .max()
            .unwrap_or(0),
    )
}

// ── Tests ─────────────────────────────────────────────────────────────────────
//
// Unit-test coverage focuses on the **pure** parts of the pipeline.
// Full end-to-end (real DHT) coverage lives in integration tests under
// `veilcore/tests/` (Epic 486.1 slice 3.4).

#[cfg(test)]
mod tests {

    #[tokio::test]
    async fn recursive_get_with_no_queue_admission_finishes_without_waiting() {
        let dht = Arc::new(KademliaService::new([1; 32]));
        let peer = [2; 32];
        let mut reg = SessionTxRegistry::with_capacity(1);
        let _rx = reg.register(peer);
        let mut filled = 0;
        while reg.send_to(&peer, veil_proto::header::priority::INTERACTIVE, vec![0]) {
            filled += 1;
            assert!(filled < 100, "fixture queue must be bounded");
        }
        assert!(filled > 0);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));
        for direct in [None, Some(peer)] {
            let mut lookup = Box::pin(recursive_dht_get(
                &dht,
                &registry,
                &pending,
                [1; 32],
                [3; 32],
                Duration::from_secs(60),
                direct,
                |_| false,
            ));
            assert!(
                matches!(
                    futures::poll!(lookup.as_mut()),
                    std::task::Poll::Ready(None)
                ),
                "no query entered a session queue, so no answer can arrive"
            );
            assert!(lock!(pending).is_empty());
        }
    }

    #[tokio::test]
    async fn cancelled_recursive_get_releases_its_own_pending_query_only() {
        let dht = Arc::new(KademliaService::new([1; 32]));
        let mut reg = SessionTxRegistry::new();
        let mut rx = reg.register([2; 32]);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let (other_tx, _other_rx) = tokio::sync::oneshot::channel();
        lock!(pending).insert(
            [9; 16],
            PendingRecursive {
                target_key: [9; 32],
                query_type: recursive_query_type::FIND_VALUE,
                tx: other_tx,
            },
        );
        {
            let mut lookup = Box::pin(recursive_dht_get(
                &dht,
                &registry,
                &pending,
                [1; 32],
                [3; 32],
                Duration::from_secs(60),
                None,
                |_| false,
            ));
            assert!(futures::poll!(lookup.as_mut()).is_pending());
            assert!(rx.try_recv().is_ok(), "the query must really be queued");
            assert_eq!(lock!(pending).len(), 2);
        }
        let remaining = lock!(pending);
        assert_eq!(remaining.len(), 1, "cancellation must clean up immediately");
        assert!(remaining.contains_key(&[9; 16]));
    }

    #[tokio::test]
    async fn recursive_get_waits_for_an_admitted_second_peer_when_first_is_full() {
        let dht = Arc::new(KademliaService::new([1; 32]));
        let mut reg = SessionTxRegistry::with_capacity(1);
        let _full_rx = reg.register([2; 32]);
        let mut responsive = reg.register([3; 32]);
        let mut filled = 0;
        while reg.send_to(&[2; 32], veil_proto::header::priority::INTERACTIVE, vec![0]) {
            filled += 1;
            assert!(filled < 100);
        }
        assert!(filled > 0);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let mut lookup = Box::pin(recursive_dht_get(
            &dht,
            &registry,
            &pending,
            [1; 32],
            [0; 32],
            Duration::from_secs(60),
            None,
            |_| false,
        ));
        assert!(futures::poll!(lookup.as_mut()).is_pending());
        let (_, frame) = responsive
            .try_recv()
            .expect("the second peer must receive the query");
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        lock!(pending)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(b"answer".to_vec())
            .unwrap();
        assert_eq!(lookup.await, Some(b"answer".to_vec()));
        assert!(lock!(pending).is_empty());
    }

    #[tokio::test]
    async fn cancelled_candidate_lookup_releases_its_pending_queries() {
        let dht = Arc::new(KademliaService::new([0x71; 32]));
        let mut reg = SessionTxRegistry::new();
        let mut rx = reg.register([0x72; 32]);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));
        {
            let mut lookup = Box::pin(recursive_dht_get_candidates(
                &dht,
                &registry,
                &pending,
                [0x71; 32],
                [0x73; 32],
                std::time::Duration::from_secs(60),
                1,
                None,
                None,
                |_| true,
            ));
            assert!(futures::poll!(lookup.as_mut()).is_pending());
            assert!(rx.try_recv().is_ok(), "lookup must actually be in flight");
            assert_eq!(lock!(pending).len(), 1);
        }
        assert!(
            lock!(pending).is_empty(),
            "cancelled lookup retained a pending slot"
        );
    }

    #[test]
    fn a_cached_certificate_expires_when_its_owner_said_it_would() {
        use std::time::{Duration, Instant};
        // Two clocks, and only the local one was consulted. The TTL says how
        // long ago this row was verified; `valid_until_unix` is what the OWNER
        // signed. A certificate expiring in a minute entered the cache and was
        // then sealed to for the remaining twenty-nine of the TTL -- to a key
        // its owner had already stopped standing behind.
        let ttl = Duration::from_secs(30 * 60);
        let now: u64 = 1_700_000_000;
        let fresh = Instant::now();

        let mut cert = VerifiedMlkemCert {
            device_id: None,
            node_id: [1u8; 32],
            instance_id: [2u8; 16],
            mlkem_algo: 1,
            mlkem_pubkey: vec![3u8; 8],
            ratchet_x25519_pubkey: [4u8; 32],
            cert_version: 1,
            valid_from_unix: 0,
            valid_until_unix: now + 600,
        };
        assert!(
            super::cert_is_still_usable(&cert, &fresh, ttl, now),
            "a recently verified certificate inside its signed life was refused"
        );
        cert.valid_from_unix = now;
        assert!(!super::cert_is_still_usable(
            &cert,
            &fresh,
            ttl,
            PublicationTimeInterval {
                earliest_unix: now - 1,
                latest_unix: now,
            },
        ));
        assert!(!super::cert_is_still_usable(
            &cert,
            &fresh,
            ttl,
            PublicationTimeInterval {
                earliest_unix: now + 600,
                latest_unix: now + 601,
            },
        ));

        cert.valid_until_unix = now - 1;
        assert!(
            !super::cert_is_still_usable(&cert, &fresh, ttl, now),
            "a certificate past the life its owner signed was still sealed to, \
             because only the cache TTL was checked"
        );

        // The TTL still counts on its own: a row verified long ago is stale
        // even while the signature says the key lives on.
        cert.valid_until_unix = now + 86_400;
        let old = Instant::now() - Duration::from_secs(31 * 60);
        assert!(!super::cert_is_still_usable(&cert, &old, ttl, now));

        // The boundary is inclusive, matching the store's own prune rule.
        cert.valid_until_unix = now;
        assert!(super::cert_is_still_usable(&cert, &fresh, ttl, now));
    }
    use super::*;

    /// A peer that opted out of DHT work must not be asked to carry a query.
    ///
    /// The selection sorted session peers by XOR distance to the key and took
    /// the closest K, without ever consulting `Contact::dht_service` — whose
    /// own documentation says it gates exactly this. So an opted-out peer that
    /// happened to sit close to the key was picked FIRST, and the query went
    /// to a node that cannot answer while the seeds holding the record were
    /// never asked.
    ///
    /// Not hypothetical: on the production network a contact request could not
    /// be sealed because the recipient's instance registry "did not resolve",
    /// while that record sat on all three seeds. A phone opts out by default,
    /// and behind one NAT it is the desktop's nearest session peer.
    #[test]
    fn an_opted_out_peer_is_not_asked_to_carry_a_query() {
        // `near` is one bit from the key; `far` is its complement. Sorting
        // alone would always choose `near` first.
        let key = [0x55u8; 32];
        let mut near = key;
        near[31] ^= 0x01;
        let far = [0xAAu8; 32];

        let opted_out: std::collections::HashSet<[u8; 32]> = [near].into_iter().collect();
        let picked = dht_candidate_peers(vec![near, far], &opted_out, key);

        assert_eq!(
            picked,
            vec![far],
            "the closest peer had opted out of DHT work and was asked anyway"
        );
    }

    /// And distance still decides among the peers that DO serve.
    #[test]
    fn among_serving_peers_the_closest_is_still_first() {
        let key = [0x55u8; 32];
        let mut near = key;
        near[31] ^= 0x01;
        let far = [0xAAu8; 32];

        let picked = dht_candidate_peers(vec![far, near], &Default::default(), key);

        assert_eq!(picked, vec![near, far], "the ordering by distance was lost");
    }

    /// A node whose every peer opted out asks them rather than asking nobody.
    ///
    /// The filter must not be able to empty the list: a query that cannot be
    /// answered is still better than one that is never sent, and this is the
    /// state a lone phone talking only to another phone is in.
    #[test]
    fn a_node_with_only_opted_out_peers_still_asks_them() {
        let key = [0x55u8; 32];
        let a = [0x11u8; 32];
        let b = [0x22u8; 32];
        let opted_out: std::collections::HashSet<[u8; 32]> = [a, b].into_iter().collect();

        let picked = dht_candidate_peers(vec![a, b], &opted_out, key);

        assert_eq!(picked.len(), 2, "the filter emptied the candidate list");
    }

    /// Both registries below are correctly signed by a key that is still in
    /// the document — that is the whole difficulty. Nothing about the old one
    /// is invalid; it is merely superseded, and only `reg_version` says so.
    fn registry_with(version: u64, instances: usize) -> InstanceRegistry {
        InstanceRegistry {
            node_id: [0x22; 32],
            reg_version: version,
            signing_identity_key_idx: 0,
            instances: (0..instances)
                .map(|i| veil_proto::instance_registry::InstanceEntry {
                    instance_id: [i as u8; 16],
                    bound_identity_key_idx: 0,
                    label: String::new(),
                    // 0 on every row, as every publisher writes it.
                    last_seen_unix_ms: 0,
                })
                .collect(),
            sig: vec![0u8; 64],
        }
    }

    /// The freshness key must separate an old registry from a new one. With
    /// `(max last_seen, 0)` it could not: every published row carries
    /// `last_seen_unix_ms = 0`, so both candidates scored identically.
    #[test]
    fn a_newer_registry_outranks_an_older_one() {
        let old = registry_with(1, 1);
        let new = registry_with(2, 2);
        assert!(
            registry_freshness(&new) > registry_freshness(&old),
            "reg_version is the registry's supersede order and must decide"
        );
    }

    /// The bug in the form it actually bit: `dht_get_freshest` sorts with a
    /// STABLE sort, so when every candidate ties the winner is whichever
    /// replica answered first. A lagging replica listed first therefore won,
    /// and the device added by the newer registry was left out of the seal
    /// fan-out — online, correctly signed, and unreachable.
    #[test]
    fn the_newer_registry_wins_from_either_candidate_order() {
        let old = registry_with(1, 1);
        let new = registry_with(2, 2);

        for candidates in [
            vec![old.clone(), new.clone()],
            vec![new.clone(), old.clone()],
        ] {
            let mut sorted = candidates;
            sorted.sort_by_key(|r| std::cmp::Reverse(registry_freshness(r)));
            assert_eq!(
                sorted[0].reg_version, 2,
                "the stale replica must not win by answering first"
            );
            assert_eq!(
                sorted[0].instances.len(),
                2,
                "the linked device must survive selection"
            );
        }
    }

    /// A tie on version falls through to the timestamp rather than to
    /// whichever replica spoke first, for the day rows carry real times.
    #[test]
    fn equal_versions_fall_through_to_last_seen() {
        let mut a = registry_with(5, 1);
        let mut b = registry_with(5, 1);
        a.instances[0].last_seen_unix_ms = 100;
        b.instances[0].last_seen_unix_ms = 200;
        assert!(registry_freshness(&b) > registry_freshness(&a));
    }

    #[test]
    fn hex8_formats_first_four_bytes() {
        let id = [0xAB; 32];
        assert_eq!(hex8(&id), "abababab");
    }

    #[test]
    fn verify_instance_registry_sig_rejects_oob_key_idx() {
        // Build a registry pointing at a subkey index that doesn't
        // exist in the supplied document.  Verifier must say nope.
        // (Synthesising a real-signed registry needs the full identity
        // crate fixtures — covered by the integration test.)
        let reg = InstanceRegistry {
            node_id: [0x11; 32],
            reg_version: 1,
            signing_identity_key_idx: 99, // doc has 1 key — OOB
            instances: vec![],
            sig: vec![0u8; 64],
        };
        let doc = IdentityDocument {
            revoked_devices: Vec::new(),
            node_id: [0x11; 32],
            issued_at_unix: 0,
            valid_until_unix: u64::MAX,
            master_pubkey: vec![0u8; 32],
            master_algo: veil_proto::identity_document::ALGO_ED25519,
            identity_keys: vec![veil_proto::identity_document::IdentityKey {
                algo: veil_proto::identity_document::ALGO_ED25519,
                pubkey: vec![0u8; 32],
                device_id: [0u8; 32],
                valid_from_unix: 0,
                valid_until_unix: u64::MAX,
                master_sig: vec![0u8; 64],
            }],
            sig_key_idx: 0,
            document_sig: vec![0u8; 64],
        };
        assert!(!verify_instance_registry_sig(&reg, &doc));
    }

    fn make_test_resolver(dht: Arc<KademliaService>) -> DhtMlKemEkResolver {
        DhtMlKemEkResolver::new(
            dht,
            Arc::new(RwLock::new(SessionTxRegistry::new())),
            Arc::new(Mutex::new(std::collections::HashMap::new())),
            [1u8; 32],
            Arc::new(RwLock::new(PeerMlKemCache::new())),
            Arc::new(RwLock::new(veil_e2e::PeerRatchetKeyCache::new())),
            Arc::new(RwLock::new(PeerMlKemCertCache::new())),
            Arc::new(crate::mlkem_cert_store::MlKemCertStore::ephemeral()),
            Arc::new(NodeLogger::new_noop()),
        )
    }

    #[test]
    fn mirror_selection_does_not_refresh_or_overwrite_a_concurrent_publication() {
        let dht = Arc::new(KademliaService::new([1; 32]));
        let resolver = make_test_resolver(dht.clone());
        let key = [2; 32];
        dht.store_local(key, vec![1]);
        let original = dht.get_local_with_meta(&key).unwrap();
        assert_eq!(
            resolver.select_freshest_candidate(
                key,
                None,
                vec![],
                |b| b.first().copied(),
                |v| (*v as u64, 0)
            ),
            Some(1)
        );
        assert_eq!(dht.get_local_with_meta(&key).unwrap(), original);
        resolver.select_freshest_candidate(
            key,
            None,
            vec![vec![2]],
            |b| {
                if b == [2] {
                    dht.store_local(key, vec![3]);
                }
                b.first().copied()
            },
            |v| (*v as u64, 0),
        );
        assert_eq!(dht.peek_value(&key), Some(vec![3]));
    }

    fn current_cert_signer(seed: u8) -> crate::mlkem_cert_store::fixture::Signer {
        use ed25519_dalek::{Signer as _, SigningKey};
        let mut fixture = crate::mlkem_cert_store::fixture::signer(seed);
        let now = unix_now();
        fixture.doc.issued_at_unix = now - 60;
        fixture.doc.valid_until_unix = now + 3600;
        let mut bytes = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        bytes.extend_from_slice(&fixture.doc.canonical_signing_bytes());
        fixture.doc.document_sig = SigningKey::from_bytes(&[seed ^ 0xff; 32])
            .sign(&bytes)
            .to_bytes()
            .to_vec();
        fixture
    }

    #[tokio::test(start_paused = true)]
    async fn relay_key_lookup_refreshes_a_valid_but_expiring_mirror() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_identity::{publish::sign_relay_key, signing_key::IdentitySigningKey};

        let seed = 0x39;
        let doc = current_cert_signer(seed).doc;
        let node = doc.node_id;
        let now = unix_now();
        let signing_key = SigningKey::from_bytes(&[seed ^ 0xff; 32]);
        let mut old_doc = doc.clone();
        old_doc.issued_at_unix -= 30;
        old_doc.valid_until_unix = now + 90;
        let mut message = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&old_doc.canonical_signing_bytes());
        old_doc.document_sig = signing_key.sign(&message).to_bytes().to_vec();
        let sk = IdentitySigningKey::Ed25519(signing_key);
        let old = sign_relay_key(
            node,
            vec![0x73; 32],
            now - 30,
            now + 1800,
            1,
            0,
            &sk,
            &old_doc,
        )
        .unwrap();
        let renewed =
            sign_relay_key(node, vec![0x74; 32], now - 10, now + 1800, 1, 0, &sk, &doc).unwrap();
        assert_eq!(old.valid_until_unix, old_doc.valid_until_unix);
        let relay_key = RelayKeyRecord::dht_key(&node);
        let doc_key = IdentityDocument::dht_key(&node);
        for expected_fresh in [true, false] {
            let dht = Arc::new(KademliaService::new([1; 32]));
            dht.store_local(doc_key, old_doc.encode());
            dht.store_local(relay_key, old.encode());
            let resolver = make_test_resolver(Arc::clone(&dht));
            let mut rx = wlock!(resolver.session_tx_registry).register(node);
            let replies = tokio::spawn({
                let pending = Arc::clone(&resolver.pending_recursive);
                let doc_bytes = if expected_fresh { doc.encode() } else { vec![] };
                let renewed_bytes = renewed.encode();
                async move {
                    while let Some((_, frame)) = rx.recv().await {
                        let query =
                            RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                                .unwrap();
                        let bytes = if query.target_key == doc_key {
                            doc_bytes.clone()
                        } else {
                            assert_eq!(query.target_key, relay_key);
                            if expected_fresh {
                                renewed_bytes.clone()
                            } else {
                                vec![]
                            }
                        };
                        let m = lock!(pending).remove(&query.query_id).unwrap();
                        let _ = m.tx.send(bytes);
                    }
                }
            });
            let got = resolver.fetch_relay_x25519(node).await.unwrap();
            replies.abort();
            let _ = replies.await;
            let expected = if expected_fresh { &renewed } else { &old };
            assert_eq!(got.pk.as_slice(), expected.relay_kem_pk);
            assert_eq!(got.valid_until_unix, expected.valid_until_unix);
            assert!(lock!(resolver.pending_recursive).is_empty());
        }
    }

    #[tokio::test]
    async fn relay_key_lookup_can_replace_a_long_lived_key_after_rotation() {
        use ed25519_dalek::SigningKey;
        use veil_identity::{publish::sign_relay_key, signing_key::IdentitySigningKey};

        let seed = 0x3a;
        let doc = current_cert_signer(seed).doc;
        let node = doc.node_id;
        let now = unix_now();
        let sk = IdentitySigningKey::Ed25519(SigningKey::from_bytes(&[seed ^ 0xff; 32]));
        let old =
            sign_relay_key(node, vec![0x31; 32], now - 30, now + 1800, 1, 0, &sk, &doc).unwrap();
        let rotated =
            sign_relay_key(node, vec![0x32; 32], now - 10, now + 1800, 1, 0, &sk, &doc).unwrap();

        let dht = Arc::new(KademliaService::new([1; 32]));
        let target = RelayKeyRecord::dht_key(&node);
        dht.store_local(IdentityDocument::dht_key(&node), doc.encode());
        dht.store_local(target, old.encode());
        let resolver = make_test_resolver(Arc::clone(&dht));
        let mut rx = wlock!(resolver.session_tx_registry).register(node);
        let mut lookup = Box::pin(resolver.fetch_relay_x25519(node));
        assert!(
            poll_family_to_stall(lookup.as_mut()).is_pending(),
            "an unexpired old key must not mask the connected relay's replacement"
        );
        let (_, frame) = rx.try_recv().unwrap();
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(query.target_key, target);
        let waiter = lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap();
        waiter.tx.send(rotated.encode()).unwrap();
        let got = lookup.await.unwrap();
        assert_eq!(got.pk, [0x32; 32]);
        assert_eq!(dht.get_local(&target), Some(rotated.encode()));
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    // Read the actual queued requests before answering either one. No elapsed
    // time assertion: the certificate key is known from the session, so its
    // request must not wait behind the document's replica timeout.
    fn instance_requests(rx: &mut veil_session::FrameOutbox) -> Vec<RecursiveQueryPayload> {
        (0..2)
            .map(|_| {
                let (_, frame) = rx
                    .try_recv()
                    .expect("document and certificate requests must both be in flight");
                RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn document_burst_shares_one_full_replica_walk_without_first_response_wins() {
        use ed25519_dalek::{Signer as _, SigningKey};
        let signer = current_cert_signer(0x71);
        let target = signer.doc.node_id;
        let mut fresh = signer.doc.clone();
        fresh.issued_at_unix += 1;
        let mut msg = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&fresh.canonical_signing_bytes());
        fresh.document_sig = SigningKey::from_bytes(&[0x71 ^ 0xff; 32])
            .sign(&msg)
            .to_bytes()
            .to_vec();
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let (mut a, mut b) = {
            let mut registry = wlock!(resolver.session_tx_registry);
            (registry.register([2; 32]), registry.register([3; 32]))
        };
        let mut one = Box::pin(resolver.fetch_verified_document(target, None));
        let mut two = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        let (_, frame) = a.try_recv().unwrap();
        let qa = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        let (_, frame) = b.try_recv().unwrap();
        let qb = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert!(
            a.try_recv().is_err(),
            "same document must not be queried twice at one peer"
        );
        assert!(
            b.try_recv().is_err(),
            "same document must not be queried twice at another peer"
        );
        assert_eq!(lock!(resolver.pending_recursive).len(), 2);
        lock!(resolver.pending_recursive)
            .remove(&qa.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        lock!(resolver.pending_recursive)
            .remove(&qb.query_id)
            .unwrap()
            .tx
            .send(fresh.encode())
            .unwrap();
        assert_eq!(one.await.unwrap().issued_at_unix, fresh.issued_at_unix);
        assert_eq!(two.await.unwrap().issued_at_unix, fresh.issued_at_unix);
        assert!(lock!(resolver.pending_recursive).is_empty());
        // A completed burst is not a document TTL cache: another call must ask
        // every replica again, even though the local mirror is now populated.
        let mut next = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(next.as_mut()).is_pending());
        assert!(a.try_recv().is_ok());
        assert!(b.try_recv().is_ok());
        drop(next);
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn document_burst_keeps_all_waiters_behind_the_host_checkpoint() {
        let signer = current_cert_signer(0x72);
        let target = signer.doc.node_id;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        resolver
            .cert_store
            .restore_peer_authorization(br#"{"version":1,"entries":[]}"#, unix_now())
            .unwrap();
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut one = Box::pin(resolver.fetch_verified_document(target, None));
        let mut two = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let q = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert!(
            rx.try_recv().is_err(),
            "only one physical lookup for concurrent callers"
        );
        lock!(resolver.pending_recursive)
            .remove(&q.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        assert!(resolver.cert_store.peer_authorization_is_pending(&target));
        let mut three = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(three.as_mut()).is_pending());
        assert!(
            rx.try_recv().is_err(),
            "a caller during authorization must join the same burst"
        );
        assert!(rlock!(resolver.peer_ratchet_keys).is_empty());
        resolver
            .cert_store
            .acknowledge_peer_authorization(resolver.cert_store.peer_authorization_version())
            .unwrap();
        for result in [one.await, two.await, three.await] {
            assert!(result.is_some());
        }
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn document_burst_cancelled_initializer_keeps_the_original_replica_deadline() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])))
            .with_step_timeout(Duration::from_secs(10));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let target = [0x73; 32];
        let start = tokio::time::Instant::now();
        let mut one = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(rx.try_recv().is_ok());
        tokio::time::advance(Duration::from_secs(4)).await;
        let mut two = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        assert!(
            rx.try_recv().is_err(),
            "the waiter must not start another walk"
        );
        drop(one);
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        assert!(
            rx.try_recv().is_ok(),
            "a live waiter replaces the cancelled initializer"
        );
        assert!(two.await.is_none());
        assert_eq!(start.elapsed(), Duration::from_secs(10));
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn document_burst_untrusted_candidates_do_not_authorize_any_waiter() {
        for wrong_identity in [true, false] {
            let mut signer = current_cert_signer(0x75);
            let target = if wrong_identity {
                [0x76; 32]
            } else {
                signer.doc.document_sig[0] ^= 1;
                signer.doc.node_id
            };
            let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
            let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
            let mut one = Box::pin(resolver.fetch_verified_document(target, None));
            let mut two = Box::pin(resolver.fetch_verified_document(target, None));
            assert!(poll_family_to_stall(one.as_mut()).is_pending());
            assert!(poll_family_to_stall(two.as_mut()).is_pending());
            let (_, frame) = rx.try_recv().unwrap();
            let q = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            assert!(rx.try_recv().is_err());
            lock!(resolver.pending_recursive)
                .remove(&q.query_id)
                .unwrap()
                .tx
                .send(signer.doc.encode())
                .unwrap();
            assert!(one.await.is_none());
            assert!(two.await.is_none());
            assert!(
                resolver
                    .dht
                    .get_local(&IdentityDocument::dht_key(&target))
                    .is_none()
            );
            assert!(
                resolver
                    .cert_store
                    .document_floor
                    .current(&target)
                    .is_none()
            );
            assert!(lock!(resolver.record_walks).is_empty());
            assert!(rlock!(resolver.peer_ratchet_keys).is_empty());
        }
    }

    #[tokio::test]
    async fn document_burst_late_waiter_keeps_newer_local_revocation() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_proto::identity_document::RevokedDevice;
        let signer = current_cert_signer(0x74);
        let target = signer.doc.node_id;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        resolver
            .cert_store
            .restore_peer_authorization(br#"{"version":1,"entries":[]}"#, unix_now())
            .unwrap();
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut first = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(first.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let q = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        lock!(resolver.pending_recursive)
            .remove(&q.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert!(poll_family_to_stall(first.as_mut()).is_pending());
        assert!(resolver.cert_store.peer_authorization_is_pending(&target));

        let mut fresh = signer.doc.clone();
        fresh.issued_at_unix += 1;
        fresh.revoked_devices.push(RevokedDevice {
            device_id: [0x77; 32],
            master_sig: SigningKey::from_bytes(&[0x74; 32])
                .sign(&RevokedDevice::signing_message(&target, &[0x77; 32]))
                .to_bytes()
                .to_vec(),
        });
        let mut message = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&fresh.canonical_signing_bytes());
        fresh.document_sig = SigningKey::from_bytes(&[0x74 ^ 0xff; 32])
            .sign(&message)
            .to_bytes()
            .to_vec();
        verify_identity_document(&fresh, unix_now()).unwrap();
        let key = IdentityDocument::dht_key(&target);
        // A new authenticated publication arrived after this wave completed,
        // while its first caller was still waiting for host persistence.
        resolver.dht.store_local(key, fresh.encode());
        let mut late = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(late.as_mut()).is_pending());
        assert!(
            rx.try_recv().is_err(),
            "the overlapping caller shares this wave"
        );
        assert_eq!(
            IdentityDocument::decode(&resolver.dht.get_local(&key).unwrap())
                .unwrap()
                .issued_at_unix,
            fresh.issued_at_unix,
            "the shared result must not clobber the newer local publication",
        );
        resolver
            .cert_store
            .acknowledge_peer_authorization(resolver.cert_store.peer_authorization_version())
            .unwrap();
        assert!(
            first.await.is_none(),
            "old caller cannot regain stale authority"
        );
        let accepted = late.await.unwrap();
        assert_eq!(accepted.issued_at_unix, fresh.issued_at_unix);
        assert_eq!(accepted.revoked_devices.len(), 1);
        assert!(lock!(resolver.record_walks).is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn document_burst_cannot_restore_old_authorization_during_a_checkpoint() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_proto::identity_document::RevokedDevice;
        let signer = current_cert_signer(0x74);
        let target = signer.doc.node_id;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        resolver
            .cert_store
            .restore_peer_authorization(br#"{"version":1,"entries":[]}"#, unix_now())
            .unwrap();
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut one = Box::pin(resolver.fetch_verified_document(target, None));
        let mut two = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let q = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert!(rx.try_recv().is_err());
        lock!(resolver.pending_recursive)
            .remove(&q.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        let mut fresh = signer.doc.clone();
        fresh.issued_at_unix += 1;
        fresh.revoked_devices.push(RevokedDevice {
            device_id: [0x77; 32],
            master_sig: SigningKey::from_bytes(&[0x74; 32])
                .sign(&RevokedDevice::signing_message(&target, &[0x77; 32]))
                .to_bytes()
                .to_vec(),
        });
        let mut message = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&fresh.canonical_signing_bytes());
        fresh.document_sig = SigningKey::from_bytes(&[0x74 ^ 0xff; 32])
            .sign(&message)
            .to_bytes()
            .to_vec();
        verify_identity_document(&fresh, unix_now()).unwrap();
        assert!(
            !resolver.observe_document(&fresh),
            "new negative evidence is pending host persistence"
        );
        resolver
            .cert_store
            .acknowledge_peer_authorization(resolver.cert_store.peer_authorization_version())
            .unwrap();
        assert!(one.await.is_none());
        assert!(two.await.is_none());
        assert_eq!(
            resolver
                .cert_store
                .document_floor
                .current(&target)
                .unwrap()
                .revoked_devices
                .len(),
            1
        );
        assert!(lock!(resolver.record_walks).is_empty());
    }

    #[tokio::test]
    async fn document_burst_cancellation_cleans_the_pool_and_never_merges_other_targets() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut one = Box::pin(resolver.fetch_verified_document([0x78; 32], None));
        let mut two = Box::pin(resolver.fetch_verified_document([0x78; 32], None));
        let mut other = Box::pin(resolver.fetch_verified_document([0x79; 32], None));
        for future in [&mut one, &mut two, &mut other] {
            assert!(poll_family_to_stall(future.as_mut()).is_pending());
        }
        assert_eq!(lock!(resolver.pending_recursive).len(), 2);
        assert_eq!(lock!(resolver.record_walks).len(), 2);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        drop(one);
        assert_eq!(
            lock!(resolver.record_walks).len(),
            2,
            "the waiter keeps its wave"
        );
        drop(two);
        assert_eq!(lock!(resolver.record_walks).len(), 1);
        drop(other);
        assert!(lock!(resolver.record_walks).is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn document_burst_pool_capacity_falls_back_without_losing_queries() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let _rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut lookups = Vec::new();
        for index in 0..=MAX_RECORD_WALKS {
            let mut future = Box::pin(resolver.fetch_verified_document([index as u8; 32], None));
            assert!(poll_family_to_stall(future.as_mut()).is_pending());
            lookups.push(future);
        }
        assert_eq!(lock!(resolver.record_walks).len(), MAX_RECORD_WALKS);
        assert_eq!(
            lock!(resolver.pending_recursive).len(),
            MAX_RECORD_WALKS + 1
        );
        drop(lookups);
        assert!(lock!(resolver.record_walks).is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn ordinary_candidate_walk_never_repeats_background_slot_queries() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let start = tokio::time::Instant::now();
        let mut lookup = Box::pin(recursive_dht_get_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            None,
            None,
            |_| false,
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(rx.try_recv().is_ok());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(
            rx.try_recv().is_err(),
            "background slot walks do not opt in to a repeat"
        );
        assert!(lookup.await.is_empty());
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert!(rx.try_recv().is_err());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_reuses_the_query_and_accepts_the_predecode_drop_repair() {
        // A relay's pre-decode quota may silently drop an admitted query. Its
        // next copy has not been deduplicated there yet. Exercise that exact
        // missing-first-request boundary without sleeping in wall time.
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut lookup = Box::pin(recursive_key_material_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            |b| b == [7],
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, first) = rx.try_recv().unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, retry) = rx
            .try_recv()
            .expect("a silent quota drop needs one bounded repeat");
        assert_eq!(
            retry, first,
            "no new query ID, payload, TTL, or destination"
        );
        assert!(rx.try_recv().is_err());
        let query = RecursiveQueryPayload::decode(&retry[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(lock!(resolver.pending_recursive).len(), 1);
        lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(vec![7])
            .unwrap();
        assert_eq!(lookup.await, vec![vec![7]]);
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_still_waits_for_the_fresh_replica() {
        use ed25519_dalek::{Signer as _, SigningKey};
        let signer = current_cert_signer(0x7a);
        let target = signer.doc.node_id;
        let mut fresh = signer.doc.clone();
        fresh.issued_at_unix += 1;
        let mut message = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&fresh.canonical_signing_bytes());
        fresh.document_sig = SigningKey::from_bytes(&[0x7a ^ 0xff; 32])
            .sign(&message)
            .to_bytes()
            .to_vec();
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let (mut a, mut b) = {
            let mut reg = wlock!(resolver.session_tx_registry);
            (reg.register([2; 32]), reg.register([3; 32]))
        };
        let mut lookup = Box::pin(resolver.fetch_verified_document(target, None));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, frame) = a.try_recv().unwrap();
        let qa = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        let (_, first_b) = b.try_recv().unwrap();
        lock!(resolver.pending_recursive)
            .remove(&qa.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert!(
            poll_family_to_stall(lookup.as_mut()).is_pending(),
            "early stale valid answer cannot win"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(a.try_recv().is_err(), "never repeat an answered replica");
        let (_, retry) = b.try_recv().expect("only the silent replica is repeated");
        assert_eq!(retry, first_b);
        let qb = RecursiveQueryPayload::decode(&retry[veil_proto::HEADER_SIZE..]).unwrap();
        lock!(resolver.pending_recursive)
            .remove(&qb.query_id)
            .unwrap()
            .tx
            .send(fresh.encode())
            .unwrap();
        assert_eq!(lookup.await.unwrap().issued_at_unix, fresh.issued_at_unix);
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn document_cache_reply_preserves_known_and_newer_candidates() {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_proto::identity_document::{DOC_SIG_CONTEXT, document_matches_cache_query};

        let signer = current_cert_signer(0x7b);
        let target = signer.doc.node_id;
        let known = signer.doc.encode();
        let mut fresh = signer.doc.clone();
        fresh.issued_at_unix += 1;
        let mut message = DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&fresh.canonical_signing_bytes());
        fresh.document_sig = SigningKey::from_bytes(&[0x7b ^ 0xff; 32])
            .sign(&message)
            .to_bytes()
            .to_vec();
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(IdentityDocument::dht_key(&target), known.clone());
        let resolver = make_test_resolver(Arc::clone(&dht));
        assert_eq!(
            resolver.fetch_verified_document(target, None).await,
            Some(signer.doc)
        );
        let (mut a, mut b) = {
            let mut reg = wlock!(resolver.session_tx_registry);
            (reg.register([2; 32]), reg.register([3; 32]))
        };

        // Compact responses leave the verified document usable. A newer
        // replica subsequently updates it even after the first empty answer.
        let updated = fresh.encode();
        for (response, expected) in [
            (vec![], known.as_slice()),
            (updated.clone(), updated.as_slice()),
        ] {
            dht.delete_local(&IdentityDocument::dht_key(&target));
            let mut lookup = Box::pin(resolver.fetch_verified_document(target, None));
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            let (_, frame) = a.try_recv().unwrap();
            let qa = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            let (_, frame) = b.try_recv().unwrap();
            let qb = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            assert!(document_matches_cache_query(
                &known,
                &qa.query_id,
                &qa.payload
            ));
            assert!(document_matches_cache_query(
                &known,
                &qb.query_id,
                &qb.payload
            ));
            assert_ne!(qa.payload, qb.payload);
            lock!(resolver.pending_recursive)
                .remove(&qa.query_id)
                .unwrap()
                .tx
                .send(vec![])
                .unwrap();
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            lock!(resolver.pending_recursive)
                .remove(&qb.query_id)
                .unwrap()
                .tx
                .send(response)
                .unwrap();
            assert_eq!(lookup.await.unwrap().encode(), expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_is_once_only_and_never_extends_the_deadline() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let start = tokio::time::Instant::now();
        let mut lookup = Box::pin(recursive_key_material_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            |_| false,
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, first) = rx.try_recv().unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, retry) = rx
            .try_recv()
            .expect("one repeat inside the original window");
        assert_eq!(retry, first);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(rx.try_recv().is_err());
        assert!(lookup.await.is_empty());
        assert_eq!(start.elapsed(), Duration::from_secs(3));
        assert!(rx.try_recv().is_err());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_stops_repetition_but_can_still_collect_the_original_reply() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let seen = std::sync::atomic::AtomicBool::new(false);
        let mut lookup = Box::pin(recursive_dht_get_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            Some(CandidateRetry::staggered(0, Some(&seen))),
            None,
            |value| value == [4],
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, first) = rx.try_recv().unwrap();
        let query = RecursiveQueryPayload::decode(&first[veil_proto::HEADER_SIZE..]).unwrap();
        seen.store(true, std::sync::atomic::Ordering::Relaxed);

        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(rx.try_recv().is_err());
        let waiter = lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap();
        waiter.tx.send(vec![4]).unwrap();
        assert_eq!(lookup.await, vec![vec![4]]);
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_does_not_duplicate_work_still_in_the_local_queue() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut lookup = Box::pin(recursive_key_material_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            |_| false,
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert_eq!(
            rlock!(resolver.session_tx_registry).queued_for(&[2; 32]),
            Some(1)
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert_eq!(
            rlock!(resolver.session_tx_registry).queued_for(&[2; 32]),
            Some(1)
        );
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
        assert!(lookup.await.is_empty());
        assert!(
            rx.try_recv().is_err(),
            "skipping a retry must not schedule a later one"
        );
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_does_not_repeat_explicit_empty_or_closed_replies() {
        for closed in [true, false] {
            let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
            let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
            let start = tokio::time::Instant::now();
            let mut lookup = Box::pin(recursive_key_material_candidates(
                &resolver.dht,
                &resolver.session_tx_registry,
                &resolver.pending_recursive,
                [1; 32],
                [3; 32],
                Duration::from_secs(3),
                1,
                |_| true,
            ));
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            let (_, frame) = rx.try_recv().unwrap();
            let q = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            let pending = lock!(resolver.pending_recursive)
                .remove(&q.query_id)
                .unwrap();
            if closed {
                drop(pending);
            } else {
                pending.tx.send(Vec::new()).unwrap();
            }
            assert!(lookup.await.is_empty());
            assert_eq!(start.elapsed(), Duration::ZERO);
            tokio::time::advance(Duration::from_secs(4)).await;
            assert!(rx.try_recv().is_err());
            assert!(lock!(resolver.pending_recursive).is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_cancellation_leaves_no_timer_or_pending_query() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut lookup = Box::pin(recursive_key_material_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_secs(3),
            1,
            |_| false,
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(rx.try_recv().is_ok());
        drop(lookup);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(rx.try_recv().is_err());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn candidate_retry_short_budget_uses_the_original_local_fallback() {
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local([3; 32], vec![7]);
        let resolver = make_test_resolver(dht);
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let start = tokio::time::Instant::now();
        let mut lookup = Box::pin(recursive_key_material_candidates(
            &resolver.dht,
            &resolver.session_tx_registry,
            &resolver.pending_recursive,
            [1; 32],
            [3; 32],
            Duration::from_millis(200),
            1,
            |b| b == [7],
        ));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(rx.try_recv().is_ok());
        assert_eq!(lookup.await, vec![vec![7]]);
        assert_eq!(start.elapsed(), Duration::from_millis(200));
        assert!(rx.try_recv().is_err());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    /// Hold the certificate reply after the document snapshot was accepted,
    /// then publish a valid revocation through the shared live floor.
    async fn revoke_during_single_certificate_walk(named_instance: bool, revoke_target: bool) {
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_crypto::identity::{certify_message, compute_node_id};
        use veil_proto::identity_document::{
            ALGO_ED25519, DOC_SIG_CONTEXT, IdentityKey, RevokedDevice,
        };
        let seed = 0x76;
        let signer = current_cert_signer(seed);
        let now = unix_now();
        let master = SigningKey::from_bytes(&[seed; 32]);
        let a_key = SigningKey::from_bytes(&[seed ^ 0xff; 32]);
        let b_key = SigningKey::from_bytes(&[0x37; 32]);
        let b_pub = b_key.verifying_key();
        let b_id = compute_node_id(b_pub.as_bytes());
        let mut old = signer.doc.clone();
        old.identity_keys.push(IdentityKey {
            algo: ALGO_ED25519,
            pubkey: b_pub.as_bytes().to_vec(),
            device_id: b_id,
            valid_from_unix: now - 60,
            valid_until_unix: now + 3600,
            master_sig: master
                .sign(&certify_message(
                    &old.node_id,
                    ALGO_ED25519,
                    b_pub.as_bytes(),
                    &b_id,
                    now - 60,
                    now + 3600,
                ))
                .to_bytes()
                .to_vec(),
        });
        let sign_doc = |doc: &mut IdentityDocument, key: &SigningKey| {
            let mut msg = DOC_SIG_CONTEXT.to_vec();
            msg.extend_from_slice(&doc.canonical_signing_bytes());
            doc.document_sig = key.sign(&msg).to_bytes().to_vec();
        };
        sign_doc(&mut old, &a_key);
        verify_identity_document(&old, now).unwrap();
        let cert = signer.cert([0xab; 16], now - 60, now + 1800, 1);
        verify_mlkem_cert(&cert, &old, now).unwrap();
        let mut registry = InstanceRegistry {
            node_id: old.node_id,
            reg_version: 1,
            signing_identity_key_idx: 0,
            instances: vec![entry(cert.instance_id)],
            sig: Vec::new(),
        };
        let mut registry_msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
        registry_msg.extend_from_slice(&registry.canonical_signing_bytes());
        registry.sig = a_key.sign(&registry_msg).to_bytes().to_vec();
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let target = old.node_id;
        let cert_key = MlKemKeyCert::dht_key(&target, &cert.instance_id);
        let mut lookup = Box::pin(async {
            if named_instance {
                resolver
                    .fetch_verified_cert_for_instance(target, cert.instance_id)
                    .await
            } else {
                resolver.fetch_verified_cert(target).await
            }
        });
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let mut held_cert = None;
        let read_requests = |rx: &mut veil_session::FrameOutbox, count| {
            (0..count)
                .map(|_| {
                    let (_, frame) = rx.try_recv().expect("expected resolver stage request");
                    RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap()
                })
                .collect::<Vec<_>>()
        };
        for query in read_requests(&mut rx, if named_instance { 2 } else { 1 }) {
            if query.target_key == cert_key {
                held_cert = Some(query);
            } else {
                assert_eq!(query.target_key, IdentityDocument::dht_key(&target));
                lock!(resolver.pending_recursive)
                    .remove(&query.query_id)
                    .unwrap()
                    .tx
                    .send(old.encode())
                    .unwrap();
            }
        }
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        if !named_instance {
            let requests = read_requests(&mut rx, 1);
            let query = &requests[0];
            assert_eq!(query.target_key, InstanceRegistry::dht_key(&target));
            lock!(resolver.pending_recursive)
                .remove(&query.query_id)
                .unwrap()
                .tx
                .send(registry.encode())
                .unwrap();
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            let requests = read_requests(&mut rx, 1);
            held_cert = requests.into_iter().next();
        }
        let query = held_cert.expect("certificate request held after the accepted document");
        assert_eq!(query.target_key, cert_key);
        assert_eq!(
            resolver
                .cert_store
                .document_floor
                .current(&target)
                .unwrap()
                .issued_at_unix,
            old.issued_at_unix
        );
        let revoked_index = if revoke_target { 0 } else { 1 };
        let revoked_id = old.identity_keys[revoked_index].device_id;
        let mut current = old.clone();
        current.issued_at_unix += 1;
        current.identity_keys.remove(revoked_index);
        current.sig_key_idx = 0;
        current.revoked_devices.push(RevokedDevice {
            device_id: revoked_id,
            master_sig: master
                .sign(&RevokedDevice::signing_message(&target, &revoked_id))
                .to_bytes()
                .to_vec(),
        });
        sign_doc(&mut current, if revoke_target { &b_key } else { &a_key });
        verify_identity_document(&current, now).unwrap();
        assert!(resolver.observe_document(&current));
        lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(cert.encode())
            .unwrap();
        let resolved = lookup.await;
        if !revoke_target {
            let resolved =
                resolved.expect("an unrelated device revocation must preserve this certificate");
            assert_eq!(resolved.instance_id, cert.instance_id);
            assert!(lock!(resolver.pending_recursive).is_empty());
            return;
        }
        assert!(
            resolved.is_none(),
            "walk returned a certificate retired while its reply was pending"
        );
        assert!(rlock!(resolver.cert_cache).is_empty());
        assert!(rlock!(resolver.instance_cert_cache).is_empty());
        assert!(rlock!(resolver.peer_mlkem_keys).is_empty());
        assert!(rlock!(resolver.peer_ratchet_keys).is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn node_walk_rechecks_revocation_after_certificate_reply() {
        revoke_during_single_certificate_walk(false, true).await;
    }

    #[tokio::test]
    async fn instance_walk_rechecks_revocation_after_certificate_reply() {
        revoke_during_single_certificate_walk(true, true).await;
    }

    #[tokio::test]
    async fn node_walk_preserves_surviving_device_after_unrelated_revocation() {
        revoke_during_single_certificate_walk(false, false).await;
    }

    #[tokio::test]
    async fn instance_walk_preserves_surviving_device_after_unrelated_revocation() {
        revoke_during_single_certificate_walk(true, false).await;
    }

    #[tokio::test]
    async fn instance_walk_overlaps_requests_and_keeps_the_freshest_verified_certificate() {
        let signer = current_cert_signer(0x65);
        let now = unix_now();
        let target = signer.doc.node_id;
        let instance = [0xab; 16];
        let old = signer.cert(instance, now - 60, now + 1800, 1);
        let fresh = signer.cert(instance, now - 30, now + 1800, 2);
        let dht = Arc::new(KademliaService::new([1; 32]));
        let resolver = make_test_resolver(Arc::clone(&dht));
        let (mut a, mut b) = {
            let mut reg = wlock!(resolver.session_tx_registry);
            (reg.register([2; 32]), reg.register([3; 32]))
        };
        let mut lookup = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
        assert!(futures::poll!(lookup.as_mut()).is_pending());
        let a_queries = instance_requests(&mut a);
        let b_queries = instance_requests(&mut b);
        let answer = |queries: Vec<RecursiveQueryPayload>, cert: &MlKemKeyCert| {
            for query in queries {
                let value = if query.target_key == IdentityDocument::dht_key(&target) {
                    signer.doc.encode()
                } else {
                    assert_eq!(query.target_key, MlKemKeyCert::dht_key(&target, &instance));
                    cert.encode()
                };
                lock!(resolver.pending_recursive)
                    .remove(&query.query_id)
                    .unwrap()
                    .tx
                    .send(value)
                    .unwrap();
            }
        };
        answer(a_queries, &old);
        assert!(futures::poll!(lookup.as_mut()).is_pending());
        assert!(rlock!(resolver.instance_cert_cache).is_empty());
        answer(b_queries, &fresh);
        let got = lookup.await.expect("verified fresh certificate");
        assert_eq!(
            got.cert_version, 2,
            "the slower fresh replica must still win"
        );
        assert_eq!(got.instance_id, instance);
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn prefetched_certificate_cannot_authorize_an_invalid_document_or_signature() {
        for invalid_document in [true, false] {
            let mut signer = current_cert_signer(0x66);
            let now = unix_now();
            let target = signer.doc.node_id;
            let instance = [0xcd; 16];
            let mut cert = signer.cert(instance, now - 60, now + 1800, 1);
            if invalid_document {
                signer.doc.document_sig[0] ^= 1;
            } else {
                cert.sig[0] ^= 1;
            }
            let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
            let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
            let mut lookup = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
            assert!(futures::poll!(lookup.as_mut()).is_pending());
            for query in instance_requests(&mut rx) {
                let value = if query.target_key == IdentityDocument::dht_key(&target) {
                    signer.doc.encode()
                } else {
                    cert.encode()
                };
                lock!(resolver.pending_recursive)
                    .remove(&query.query_id)
                    .unwrap()
                    .tx
                    .send(value)
                    .unwrap();
            }
            assert!(lookup.await.is_none());
            assert!(rlock!(resolver.instance_cert_cache).is_empty());
            assert!(rlock!(resolver.peer_ratchet_keys).is_empty());
            assert!(resolver.cert_store.is_empty());
            assert!(lock!(resolver.pending_recursive).is_empty());
        }
    }

    #[tokio::test]
    async fn prefetched_certificate_waits_for_the_host_authorization_checkpoint() {
        let signer = current_cert_signer(0x67);
        let now = unix_now();
        let target = signer.doc.node_id;
        let instance = [0xab; 16];
        let cert = signer.cert(instance, now - 60, now + 1800, 1);
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(IdentityDocument::dht_key(&target), signer.doc.encode());
        dht.store_local(MlKemKeyCert::dht_key(&target, &instance), cert.encode());
        let resolver = make_test_resolver(dht);
        resolver
            .cert_store
            .restore_peer_authorization(br#"{"version":1,"entries":[]}"#, now)
            .unwrap();
        let mut lookup = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
        assert!(futures::poll!(lookup.as_mut()).is_pending());
        assert!(resolver.cert_store.peer_authorization_is_pending(&target));
        assert!(rlock!(resolver.instance_cert_cache).is_empty());
        assert!(rlock!(resolver.peer_ratchet_keys).is_empty());
        assert!(resolver.cert_store.is_empty());
        let (revision, _) = resolver.cert_store.export_peer_authorization().unwrap();
        resolver
            .cert_store
            .acknowledge_peer_authorization(revision)
            .unwrap();
        assert_eq!(
            lookup.await.expect("durably authorized key").instance_id,
            instance
        );
    }

    #[tokio::test]
    async fn invalid_document_cancels_the_still_pending_certificate_prefetch() {
        let mut signer = current_cert_signer(0x68);
        signer.doc.document_sig[0] ^= 1;
        let target = signer.doc.node_id;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        let mut lookup = Box::pin(resolver.fetch_verified_cert_for_instance(target, [0xab; 16]));
        assert!(futures::poll!(lookup.as_mut()).is_pending());
        let queries = instance_requests(&mut rx);
        let document_query = queries
            .iter()
            .find(|q| q.target_key == IdentityDocument::dht_key(&target))
            .unwrap();
        lock!(resolver.pending_recursive)
            .remove(&document_query.query_id)
            .unwrap()
            .tx
            .send(signer.doc.encode())
            .unwrap();
        assert_eq!(lock!(resolver.pending_recursive).len(), 1);
        assert!(lookup.await.is_none());
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(rlock!(resolver.instance_cert_cache).is_empty());
    }

    #[tokio::test]
    async fn a_new_document_retires_warm_sender_keys_without_waiting_for_certificate_ttl() {
        use crate::mlkem_cert_store::fixture::signer;
        use ed25519_dalek::{Signer as _, SigningKey};
        use veil_crypto::identity::{certify_message, compute_node_id};
        use veil_proto::identity_document::{
            ALGO_ED25519, DOC_SIG_CONTEXT, IdentityKey, RevokedDevice,
        };
        let now = unix_now();
        let seed = 0x63;
        let a = signer(seed);
        let master = SigningKey::from_bytes(&[seed; 32]);
        let a_sk = SigningKey::from_bytes(&[seed ^ 0xff; 32]);
        let b_sk = SigningKey::from_bytes(&[0x25; 32]);
        let b_pk = b_sk.verifying_key();
        let b_id = compute_node_id(b_pk.as_bytes());
        let mut old = a.doc.clone();
        old.issued_at_unix = now - 10;
        old.valid_until_unix = now + 3600;
        old.identity_keys.push(IdentityKey {
            algo: ALGO_ED25519,
            pubkey: b_pk.as_bytes().to_vec(),
            device_id: b_id,
            valid_from_unix: now - 60,
            valid_until_unix: now + 3600,
            master_sig: master
                .sign(&certify_message(
                    &old.node_id,
                    ALGO_ED25519,
                    b_pk.as_bytes(),
                    &b_id,
                    now - 60,
                    now + 3600,
                ))
                .to_bytes()
                .to_vec(),
        });
        let sign_doc = |doc: &mut IdentityDocument, key: &SigningKey| {
            let mut bytes = DOC_SIG_CONTEXT.to_vec();
            bytes.extend_from_slice(&doc.canonical_signing_bytes());
            doc.document_sig = key.sign(&bytes).to_bytes().to_vec();
        };
        sign_doc(&mut old, &a_sk);
        assert!(verify_identity_document(&old, now).is_ok());
        let target = old.node_id;
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(IdentityDocument::dht_key(&target), old.encode());
        let a_instance = [0xa1; 16];
        let b_instance = [0xb1; 16];
        let a_cert = a.cert(a_instance, now - 60, now + 3600, 1);
        let mut b_cert = a.cert(b_instance, now - 60, now + 3600, 1);
        b_cert.signing_identity_key_idx = 1;
        b_cert.sig = b_sk.sign(&b_cert.signing_message()).to_bytes().to_vec();
        verify_mlkem_cert(&a_cert, &old, now).expect("valid A fixture");
        verify_mlkem_cert(&b_cert, &old, now).expect("valid B fixture");
        for cert in [a_cert, b_cert] {
            dht.store_local(
                MlKemKeyCert::dht_key(&target, &cert.instance_id),
                cert.encode(),
            );
        }
        let directory = tempfile::tempdir().unwrap();
        let config = directory.path().join("config.toml");
        let mut resolver = make_test_resolver(Arc::clone(&dht));
        resolver.cert_store = Arc::new(MlKemCertStore::load(&config, now));
        let stored_doc = IdentityDocument::decode(
            &dht.get_local(&IdentityDocument::dht_key(&target))
                .expect("stored document"),
        )
        .expect("decoded document");
        verify_identity_document(&stored_doc, now).expect("stored document verifies");
        assert!(resolver.observe_document(&stored_doc));
        for instance in [a_instance, b_instance] {
            let stored_cert = MlKemKeyCert::decode(
                &dht.get_local(&MlKemKeyCert::dht_key(&target, &instance))
                    .expect("stored certificate"),
            )
            .expect("decoded certificate");
            verify_mlkem_cert(&stored_cert, &stored_doc, now).expect("stored certificate verifies");
        }
        for instance in [a_instance, b_instance] {
            assert!(
                resolver
                    .resolve_cert_for_instance_cached(target, instance)
                    .is_some(),
                "initial instance {:02x}",
                instance[0]
            );
        }
        assert!(rlock!(resolver.peer_ratchet_keys)[&target].names_instance(&b_instance, now));
        // A family walk captured the old document and is waiting for a remote
        // certificate when a signed revocation arrives on another task.
        let mut rx = wlock!(resolver.session_tx_registry).register([0x91; 32]);
        let entries = [entry(b_instance)];
        let mut pending_family =
            Box::pin(resolver.certs_for_instances(target, &old, &entries, now));
        assert!(poll_family_to_stall(pending_family.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().expect("certificate lookup admitted");
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        let mut current = old.clone();
        current.issued_at_unix = now;
        current.identity_keys.pop(); // canonical documents remove revoked live rows
        current.revoked_devices.push(RevokedDevice {
            device_id: b_id,
            master_sig: master
                .sign(&RevokedDevice::signing_message(&target, &b_id))
                .to_bytes()
                .to_vec(),
        });
        sign_doc(&mut current, &a_sk);
        assert!(verify_identity_document(&current, now).is_ok());
        dht.store_local(IdentityDocument::dht_key(&target), current.encode());
        // The synchronous receive path must retire the key immediately,
        // even when its last refresh matched the entire local document.
        resolver.refresh_local_document(target);
        assert!(!rlock!(resolver.peer_ratchet_keys)[&target].names_instance(&b_instance, now));
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_none()
        );
        assert!(!rlock!(resolver.peer_ratchet_keys)[&target].names_instance(&b_instance, now));
        lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(
                dht.get_local(&MlKemKeyCert::dht_key(&target, &b_instance))
                    .unwrap(),
            )
            .unwrap();
        assert!(
            pending_family.await.certs.is_empty(),
            "a delayed family result must not authorize a device revoked during its await"
        );
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, a_instance)
                .is_some()
        );
        // The embedded host restores a stronger durable baseline AFTER native
        // boot may already have seen an old replica and warmed its digest and
        // certificate caches. Those shortcuts must consult the restored floor.
        let baseline = resolver.cert_store.export_peer_authorization().unwrap().1;
        dht.store_local(IdentityDocument::dht_key(&target), old.encode());
        let embedded_boot = make_test_resolver(Arc::clone(&dht));
        assert!(
            embedded_boot
                .resolve_cert_for_instance_cached(target, a_instance)
                .is_some()
        );
        assert!(
            embedded_boot
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_some()
        );
        embedded_boot
            .cert_store
            .restore_peer_authorization(&baseline, now)
            .unwrap();
        embedded_boot.refresh_local_document(target);
        assert!(!rlock!(embedded_boot.peer_ratchet_keys)[&target].names_instance(&b_instance, now));
        assert!(
            embedded_boot
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_none()
        );
        assert!(
            embedded_boot
                .resolve_cert_for_instance_cached(target, a_instance)
                .is_some()
        );
        // An old replica and a still-valid revoked signing key must not restore
        // an authorization this receiver has already learned to retire.
        // Exercise the original digest-cache eviction and a process restart.
        lock!(resolver.checked_documents).clear();
        dht.store_local(IdentityDocument::dht_key(&target), old.encode());
        let mut restarted = make_test_resolver(Arc::clone(&dht));
        restarted.cert_store = Arc::new(MlKemCertStore::load(&config, now));
        assert!(
            restarted
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_none()
        );
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_none()
        );
        old.issued_at_unix = now + 1;
        old.sig_key_idx = 1;
        sign_doc(&mut old, &b_sk);
        dht.store_local(IdentityDocument::dht_key(&target), old.encode());
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, b_instance)
                .is_none()
        );
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, a_instance)
                .is_some()
        );
    }

    #[tokio::test]
    async fn fetched_document_waits_for_host_commit_instead_of_becoming_a_dht_miss() {
        use ed25519_dalek::{Signer as _, SigningKey};
        let mut fixture = crate::mlkem_cert_store::fixture::signer(0x31);
        let now = unix_now();
        fixture.doc.issued_at_unix = now - 1;
        fixture.doc.valid_until_unix = now + 3600;
        let mut message = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        message.extend_from_slice(&fixture.doc.canonical_signing_bytes());
        fixture.doc.document_sig = SigningKey::from_bytes(&[0x31 ^ 0xff; 32])
            .sign(&message)
            .to_bytes()
            .to_vec();
        let target = fixture.doc.node_id;
        verify_identity_document(&fixture.doc, now).unwrap();
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(IdentityDocument::dht_key(&target), fixture.doc.encode());
        let resolver = make_test_resolver(dht);
        resolver
            .cert_store
            .restore_peer_authorization(br#"{"version":1,"entries":[]}"#, now)
            .unwrap();
        let store = resolver.cert_store.clone();
        let checkpoint = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                while !store.peer_authorization_is_pending(&target) {
                    tokio::task::yield_now().await;
                }
                store
                    .acknowledge_peer_authorization(store.peer_authorization_version())
                    .unwrap();
            })
            .await
            .unwrap();
        });
        assert!(
            resolver
                .fetch_verified_document(target, None)
                .await
                .is_some()
        );
        checkpoint.await.unwrap();
        assert!(resolver.cert_store.peer_authorization_is_durable(&target));
    }

    /// Resolver whose verified-cert cache we hold a handle to, so a test can
    /// pre-seed it and observe the Step-0 fast path.
    fn make_test_resolver_with_cert_cache(
        dht: Arc<KademliaService>,
        cert_cache: Arc<RwLock<PeerMlKemCertCache>>,
    ) -> DhtMlKemEkResolver {
        make_test_resolver_with_ratchet_keys(
            dht,
            cert_cache,
            Arc::new(RwLock::new(veil_e2e::PeerRatchetKeyCache::new())),
        )
    }

    /// A resolver whose peer-ratchet-key map the caller keeps a handle to, so a
    /// test can watch the write-through the receive path depends on.
    fn make_test_resolver_with_ratchet_keys(
        dht: Arc<KademliaService>,
        cert_cache: Arc<RwLock<PeerMlKemCertCache>>,
        peer_ratchet_keys: Arc<RwLock<veil_e2e::PeerRatchetKeyCache>>,
    ) -> DhtMlKemEkResolver {
        DhtMlKemEkResolver::new(
            dht,
            Arc::new(RwLock::new(SessionTxRegistry::new())),
            Arc::new(Mutex::new(std::collections::HashMap::new())),
            [1u8; 32],
            Arc::new(RwLock::new(PeerMlKemCache::new())),
            peer_ratchet_keys,
            cert_cache,
            Arc::new(crate::mlkem_cert_store::MlKemCertStore::ephemeral()),
            Arc::new(NodeLogger::new_noop()),
        )
    }

    /// A resolver over an EMPTY DHT whose persistent cert store the test holds,
    /// so every `Some(_)` it produces can only have come from the store.
    fn make_test_resolver_with_store(
        dht: Arc<KademliaService>,
        cert_store: Arc<crate::mlkem_cert_store::MlKemCertStore>,
    ) -> DhtMlKemEkResolver {
        DhtMlKemEkResolver::new(
            dht,
            Arc::new(RwLock::new(SessionTxRegistry::new())),
            Arc::new(Mutex::new(std::collections::HashMap::new())),
            [1u8; 32],
            Arc::new(RwLock::new(PeerMlKemCache::new())),
            Arc::new(RwLock::new(veil_e2e::PeerRatchetKeyCache::new())),
            Arc::new(RwLock::new(PeerMlKemCertCache::new())),
            cert_store,
            Arc::new(NodeLogger::new_noop()),
        )
    }

    fn entry(instance_id: [u8; 16]) -> veil_proto::instance_registry::InstanceEntry {
        veil_proto::instance_registry::InstanceEntry {
            instance_id,
            bound_identity_key_idx: 0,
            label: String::new(),
            last_seen_unix_ms: 0,
        }
    }

    // FuturesUnordered may cooperatively self-wake before polling every new
    // child. Drive those scheduled polls to quiescence before inspecting the
    // queues; one manual poll is not an executor turn.
    fn poll_family_to_stall<F: std::future::Future>(
        mut future: std::pin::Pin<&mut F>,
    ) -> std::task::Poll<F::Output> {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct Wake(AtomicBool);
        impl futures::task::ArcWake for Wake {
            fn wake_by_ref(this: &Arc<Self>) {
                this.0.store(true, Ordering::SeqCst);
            }
        }
        let wake = Arc::new(Wake(AtomicBool::new(false)));
        let waker = futures::task::waker(Arc::clone(&wake));
        let mut cx = std::task::Context::from_waker(&waker);
        loop {
            wake.0.store(false, Ordering::SeqCst);
            let result = future.as_mut().poll(&mut cx);
            if result.is_ready() || !wake.0.load(Ordering::SeqCst) {
                return result;
            }
        }
    }

    fn family_walk_fixture(
        count: u8,
    ) -> (
        DhtMlKemEkResolver,
        IdentityDocument,
        Vec<veil_proto::instance_registry::InstanceEntry>,
        Vec<MlKemKeyCert>,
    ) {
        use ed25519_dalek::{Signer as _, SigningKey};
        let signer = current_cert_signer(0x2c);
        let now = unix_now();
        let instances: Vec<_> = (1..=count).map(|i| entry([i; 16])).collect();
        let certs: Vec<_> = instances
            .iter()
            .map(|i| signer.cert(i.instance_id, now - 60, now + 1800, 2))
            .collect();
        let mut registry = InstanceRegistry {
            node_id: signer.doc.node_id,
            reg_version: 1,
            signing_identity_key_idx: 0,
            instances: instances.clone(),
            sig: Vec::new(),
        };
        let mut msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&registry.canonical_signing_bytes());
        registry.sig = SigningKey::from_bytes(&[0x2c ^ 0xff; 32])
            .sign(&msg)
            .to_bytes()
            .to_vec();
        assert!(verify_instance_registry_sig(&registry, &signer.doc));
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(
            IdentityDocument::dht_key(&signer.doc.node_id),
            signer.doc.encode(),
        );
        dht.store_local(
            InstanceRegistry::dht_key(&signer.doc.node_id),
            registry.encode(),
        );
        for instance in &instances {
            let old = signer.cert(instance.instance_id, now - 60, now + 1800, 1);
            dht.store_local(
                MlKemKeyCert::dht_key(&signer.doc.node_id, &instance.instance_id),
                old.encode(),
            );
        }
        (make_test_resolver(dht), signer.doc, instances, certs)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn nostr_snapshot_expires_then_renews_and_survives_another_cold_start() {
        use crate::mlkem_cert_store::MlKemCertStore;
        use veil_identity::certificate_clock::{stand_calendar, stand_cold_calendar};

        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                stand_calendar(None);
            }
        }
        let _reset = Reset;
        let now = unix_now();
        stand_cold_calendar(now);
        let (source, doc, instances, _) = family_walk_fixture(1);
        let peer = doc.node_id;
        let instance = instances[0].instance_id;
        let registry = source
            .dht
            .get_local(&InstanceRegistry::dht_key(&peer))
            .unwrap();
        let initial = source.fetch_verified_certs(peer).await;
        assert_eq!(initial.certs[0].cert_version, 1);
        let old = source
            .cert_store
            .offline_snapshot(&peer, &registry)
            .unwrap();
        assert!(
            MlKemCertStore::offline_snapshot_lifetime(peer, &old)
                .is_some_and(|s| s > 1700 && s <= 1800)
        );

        let cold = |raw: &[u8]| {
            let store = Arc::new(MlKemCertStore::ephemeral());
            store.restore_offline_candidates(peer, raw).unwrap();
            make_test_resolver_with_store(Arc::new(KademliaService::new([1; 32])), store)
        };
        let restarted = cold(&old);
        assert_eq!(
            restarted.fetch_verified_certs(peer).await.certs[0].cert_version,
            1
        );
        stand_cold_calendar(now + 1900);
        assert!(MlKemCertStore::offline_snapshot_lifetime(peer, &old).is_none());
        assert!(restarted.fetch_verified_certs(peer).await.certs.is_empty());
        assert!(cold(&old).fetch_verified_certs(peer).await.certs.is_empty());

        // Restore only the newly published certificate. The document and
        // registry remain valid and the device identity stays the same.
        let replacement = crate::mlkem_cert_store::fixture::signer(0x2c).cert(
            instance,
            now + 1850,
            now + 7200,
            2,
        );
        restarted.dht.store_local(
            MlKemKeyCert::dht_key(&peer, &instance),
            replacement.encode(),
        );
        let current = restarted.fetch_verified_certs(peer).await;
        assert_eq!(current.certs[0].cert_version, 2);
        let fresh = restarted
            .cert_store
            .offline_snapshot(&peer, &registry)
            .unwrap();
        assert_ne!(old, fresh);
        // The document ends before the new device certificate.
        assert!(
            MlKemCertStore::offline_snapshot_lifetime(peer, &fresh)
                .is_some_and(|s| s > 1600 && s <= 1700)
        );
        let reopened = cold(&fresh);
        assert_eq!(
            reopened.fetch_verified_certs(peer).await.certs[0].cert_version,
            2
        );
        stand_cold_calendar(now + 3700);
        assert!(MlKemCertStore::offline_snapshot_lifetime(peer, &fresh).is_none());
        assert!(reopened.fetch_verified_certs(peer).await.certs.is_empty());
    }

    // Use ordinary signed records of an existing identity. The test changes
    // neither the identity nor its instance when the certificate is renewed.
    #[tokio::test]
    async fn renewed_certificate_replaces_remembered_version_after_restart() {
        use crate::mlkem_cert_store::MlKemCertStore;

        let (fixture, doc, instances, renewed) = family_walk_fixture(1);
        let target = doc.node_id;
        let instance = instances[0].instance_id;
        let key = MlKemKeyCert::dht_key(&target, &instance);
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("node.toml");
        let dht = fixture.dht.clone();
        let now = unix_now();
        {
            let store = Arc::new(MlKemCertStore::load(&config, now));
            let resolver = make_test_resolver_with_store(dht.clone(), store);
            let initial = resolver
                .fetch_verified_cert_for_instance(target, instance)
                .await
                .expect("initial certificate");
            assert_eq!(initial.cert_version, 1);
        }
        // The peer renewed its certificate while the sender was closed.
        dht.store_local(key, renewed[0].encode());
        {
            let store = Arc::new(MlKemCertStore::load(&config, now));
            assert!(matches!(store.recall(&target, &instance, &doc, now),
                CertRecall::Verified(c) if c.cert_version == 1));
            let resolver = make_test_resolver_with_store(dht, store);
            let current = resolver
                .fetch_verified_cert_for_instance(target, instance)
                .await
                .expect("renewed certificate");
            assert_eq!(current.cert_version, renewed[0].cert_version);
            assert_eq!(current.node_id, target);
            assert_eq!(current.instance_id, instance);
        }
        let remembered = MlKemCertStore::load(&config, now);
        assert!(matches!(remembered.recall(&target, &instance, &doc, now),
            CertRecall::Verified(c) if c.cert_version == renewed[0].cert_version));
    }

    #[tokio::test]
    async fn key_stage_diagnostics_distinguish_no_sessions_and_no_verified_document() {
        let bus = Arc::new(veil_ipc::EventBus::new());
        let mut events = bus.subscribe();
        let resolver =
            make_test_resolver(Arc::new(KademliaService::new([1; 32]))).with_diagnostic_events(bus);
        assert!(
            resolver
                .fetch_verified_cert_for_instance([9; 32], [3; 16])
                .await
                .is_none()
        );
        let mut saw_query = false;
        let mut saw_selection = false;
        while let Ok(event) = events.try_recv() {
            assert_eq!(event.kind, veil_proto::event_kind::KEY_DIAGNOSTIC_DETAIL);
            assert_eq!(event.payload.len(), 31);
            if event.payload[..3] == [1, 1, 1] {
                saw_query = true;
                assert_eq!(&event.payload[3..], &[0; 28]);
            }
            if event.payload[..3] == [1, 1, 2] {
                saw_selection = true;
                assert_eq!(&event.payload[3..], &[0; 28]);
            }
        }
        assert!(saw_query && saw_selection);
    }

    #[tokio::test]
    async fn existing_identity_recovers_when_certificate_becomes_available() {
        let (fixture, doc, instances, renewed) = family_walk_fixture(1);
        let target = doc.node_id;
        let instance = instances[0].instance_id;
        // An ordinary temporary availability gap: the identity and its
        // registry are present, its renewed certificate has not arrived yet.
        let dht = Arc::new(KademliaService::new([1; 32]));
        for key in [
            IdentityDocument::dht_key(&target),
            InstanceRegistry::dht_key(&target),
        ] {
            dht.store_local(key, fixture.dht.get_local(&key).unwrap());
        }
        let resolver = make_test_resolver(dht.clone()).with_instance_miss_ttl(Duration::ZERO);
        assert!(
            resolver
                .fetch_verified_cert_for_instance(target, instance)
                .await
                .is_none()
        );
        let counts = resolver.key_lookup_failure_counts().unwrap();
        assert_eq!(counts.document, 0);
        assert_eq!(counts.certificate, 1);
        dht.store_local(
            MlKemKeyCert::dht_key(&target, &instance),
            renewed[0].encode(),
        );
        let recovered = resolver
            .fetch_verified_cert_for_instance(target, instance)
            .await
            .expect("available certificate after retry window");
        assert_eq!(recovered.cert_version, renewed[0].cert_version);
        assert_eq!(resolver.instance_walk_count(), 2);
        assert!(!resolver.recently_missed(&(target, Some(instance))));
    }

    #[tokio::test]
    async fn family_walk_overlaps_bounded_requests_and_keeps_registry_order() {
        let (resolver, doc, instances, certs) = family_walk_fixture(6);
        let mut rx = wlock!(resolver.session_tx_registry).register(doc.node_id);
        let mut lookup =
            Box::pin(resolver.certs_for_instances(doc.node_id, &doc, &instances, unix_now()));
        for batch_size in [4, 2] {
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            let queries: Vec<_> = (0..batch_size)
                .map(|_| {
                    let (_, frame) = rx.try_recv().expect("independent slots must overlap");
                    RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap()
                })
                .collect();
            assert!(rx.try_recv().is_err(), "family lookup must remain bounded");
            assert_eq!(lock!(resolver.pending_recursive).len(), batch_size);
            // A later slot answers first. The final vector must still follow
            // the registry, and each remote v2 must beat its local v1.
            for query in queries.into_iter().rev() {
                let cert = certs
                    .iter()
                    .find(|c| {
                        MlKemKeyCert::dht_key(&doc.node_id, &c.instance_id) == query.target_key
                    })
                    .unwrap();
                lock!(resolver.pending_recursive)
                    .remove(&query.query_id)
                    .unwrap()
                    .tx
                    .send(cert.encode())
                    .unwrap();
            }
        }
        let got = lookup.await;
        assert_eq!(got.unknown_devices, 0);
        assert_eq!(got.expired_devices, 0);
        assert_eq!(got.certs.len(), instances.len());
        for (actual, expected) in got.certs.iter().zip(&certs) {
            assert_eq!(actual.instance_id, expected.instance_id);
            assert_eq!(actual.cert_version, 2);
            let key = MlKemKeyCert::dht_key(&doc.node_id, &expected.instance_id);
            assert_eq!(resolver.dht.get_local(&key), Some(expected.encode()));
        }
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn unconnected_family_registry_waits_for_verified_document() {
        let next_request = |outbox: &mut veil_session::FrameOutbox| {
            let (_, frame) = outbox.try_recv().expect("expected one metadata request");
            assert!(outbox.try_recv().is_err());
            RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap()
        };
        for scenario in ["missing", "verified", "slow"] {
            let signer = current_cert_signer(0x67);
            let target = signer.doc.node_id;
            let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
            let mut outbox = wlock!(resolver.session_tx_registry).register([0x91; 32]);
            let mut lookup = Box::pin(resolver.fetch_verified_certs(target));
            let start = tokio::time::Instant::now();
            assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
            let document = next_request(&mut outbox);
            assert_eq!(document.target_key, IdentityDocument::dht_key(&target));
            let reply = |request: &RecursiveQueryPayload, bytes: Vec<u8>| {
                lock!(resolver.pending_recursive)
                    .remove(&request.query_id)
                    .unwrap()
                    .tx
                    .send(bytes)
                    .unwrap();
            };

            if scenario == "missing" {
                reply(&document, Vec::new());
                let result = lookup.await;
                assert_eq!(result.stage, ResolveStage::DocumentUnresolved);
                assert!(outbox.try_recv().is_err());
            } else {
                if scenario == "slow" {
                    tokio::time::advance(Duration::from_millis(120)).await;
                    assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
                    assert!(outbox.try_recv().is_err());
                }
                reply(&document, signer.doc.encode());
                assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
                let registry = next_request(&mut outbox);
                assert_eq!(registry.target_key, InstanceRegistry::dht_key(&target));
                reply(&registry, Vec::new());
                let result = lookup.await;
                assert_eq!(result.stage, ResolveStage::RegistryUnresolved);
            }
            assert_eq!(
                start.elapsed(),
                if scenario == "slow" {
                    Duration::from_millis(120)
                } else {
                    Duration::ZERO
                }
            );
            assert!(lock!(resolver.pending_recursive).is_empty());
            assert!(lock!(resolver.record_walks).is_empty());
        }
    }

    #[tokio::test]
    async fn concurrent_family_lookups_share_document_and_registry_requests() {
        let (resolver, doc, _, certs) = family_walk_fixture(1);
        let (mut a, mut b) = {
            let mut registry = wlock!(resolver.session_tx_registry);
            (
                registry.register(doc.node_id),
                registry.register([0x92; 32]),
            )
        };
        let doc_key = IdentityDocument::dht_key(&doc.node_id);
        let registry_key = InstanceRegistry::dht_key(&doc.node_id);
        let mut one = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        let mut two = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        for outbox in [&mut a, &mut b] {
            let mut requests = instance_requests(outbox);
            requests.sort_by_key(|query| query.target_key);
            let mut expected = [doc_key, registry_key];
            expected.sort();
            assert_eq!(
                requests.iter().map(|q| q.target_key).collect::<Vec<_>>(),
                expected
            );
            assert!(outbox.try_recv().is_err(), "metadata walks must be shared");
            for query in requests {
                let bytes = resolver.dht.get_local(&query.target_key).unwrap();
                lock!(resolver.pending_recursive)
                    .remove(&query.query_id)
                    .unwrap()
                    .tx
                    .send(bytes)
                    .unwrap();
            }
        }
        assert!(poll_family_to_stall(one.as_mut()).is_pending());
        assert!(poll_family_to_stall(two.as_mut()).is_pending());
        for outbox in [&mut a, &mut b] {
            let (_, frame) = outbox.try_recv().expect("one shared certificate request");
            assert!(outbox.try_recv().is_err());
            let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
            assert_eq!(
                query.target_key,
                MlKemKeyCert::dht_key(&doc.node_id, &certs[0].instance_id),
            );
            lock!(resolver.pending_recursive)
                .remove(&query.query_id)
                .unwrap()
                .tx
                .send(certs[0].encode())
                .unwrap();
        }
        for found in [one.await, two.await] {
            assert_eq!(found.certs.len(), 1);
            assert_eq!(found.certs[0].cert_version, 2);
        }
        assert!(lock!(resolver.record_walks).is_empty());
        let mut next = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        assert!(poll_family_to_stall(next.as_mut()).is_pending());
        for outbox in [&mut a, &mut b] {
            assert_eq!(instance_requests(outbox).len(), 2);
        }
        drop(next);
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(lock!(resolver.record_walks).is_empty());
    }

    #[tokio::test]
    async fn concurrent_family_lookups_share_registry_and_certificate_requests() {
        let (resolver, doc, _, certs) = family_walk_fixture(1);
        let cert = &certs[0];
        let doc_key = IdentityDocument::dht_key(&doc.node_id);
        let registry_key = InstanceRegistry::dht_key(&doc.node_id);
        let cert_key = MlKemKeyCert::dht_key(&doc.node_id, &cert.instance_id);
        let mut rx = wlock!(resolver.session_tx_registry).register(doc.node_id);
        let mut first = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        let mut second = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        assert!(poll_family_to_stall(first.as_mut()).is_pending());
        assert!(poll_family_to_stall(second.as_mut()).is_pending());
        let mut keys = Vec::new();
        for query in instance_requests(&mut rx) {
            keys.push(query.target_key);
            let value = resolver.dht.get_local(&query.target_key).unwrap();
            lock!(resolver.pending_recursive)
                .remove(&query.query_id)
                .unwrap()
                .tx
                .send(value)
                .unwrap();
        }
        keys.sort_unstable();
        let mut expected = [doc_key, registry_key];
        expected.sort_unstable();
        assert_eq!(keys, expected);
        assert!(rx.try_recv().is_err());

        assert!(poll_family_to_stall(first.as_mut()).is_pending());
        assert!(poll_family_to_stall(second.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(query.target_key, cert_key);
        assert!(rx.try_recv().is_err());
        // A cancelled initializer releases the query. A remaining caller can
        // continue the shared walk and must still verify the returned value.
        drop(first);
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(poll_family_to_stall(second.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(query.target_key, cert_key);
        assert!(rx.try_recv().is_err());
        lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(cert.encode())
            .unwrap();
        let result = second.await;
        assert_eq!(result.certs.len(), 1);
        assert_eq!(result.certs[0].cert_version, 2);
        assert!(lock!(resolver.record_walks).is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
    }

    #[tokio::test]
    async fn prefetched_registry_cannot_authorize_an_invalid_document() {
        let (fixture, mut doc, _, _) = family_walk_fixture(1);
        let registry_key = InstanceRegistry::dht_key(&doc.node_id);
        let registry = fixture.dht.get_local(&registry_key).unwrap();
        doc.document_sig[0] ^= 1;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register(doc.node_id);
        let mut lookup = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let queries = instance_requests(&mut rx);
        assert_eq!(queries.len(), 2);
        let early = queries
            .iter()
            .find(|q| q.target_key == registry_key)
            .unwrap();
        lock!(resolver.pending_recursive)
            .remove(&early.query_id)
            .unwrap()
            .tx
            .send(registry)
            .unwrap();
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert!(resolver.dht.get_local(&registry_key).is_none());
        let document = queries
            .iter()
            .find(|q| q.target_key != registry_key)
            .unwrap();
        lock!(resolver.pending_recursive)
            .remove(&document.query_id)
            .unwrap()
            .tx
            .send(doc.encode())
            .unwrap();
        assert!(lookup.await.certs.is_empty());
        assert!(resolver.dht.get_local(&registry_key).is_none());
        assert!(resolver.cert_store.is_empty());
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(lock!(resolver.record_walks).is_empty());
    }

    #[tokio::test]
    async fn an_unconnected_identity_with_an_invalid_document_never_queries_its_registry() {
        let (_, mut doc, _, _) = family_walk_fixture(1);
        doc.document_sig[0] ^= 1;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let mut rx = wlock!(resolver.session_tx_registry).register([0x91; 32]);
        let mut lookup = Box::pin(resolver.fetch_verified_certs(doc.node_id));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        let (_, frame) = rx.try_recv().unwrap();
        let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(query.target_key, IdentityDocument::dht_key(&doc.node_id));
        assert!(rx.try_recv().is_err());
        lock!(resolver.pending_recursive)
            .remove(&query.query_id)
            .unwrap()
            .tx
            .send(doc.encode())
            .unwrap();
        assert!(lookup.await.certs.is_empty());
        assert!(rx.try_recv().is_err());
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(lock!(resolver.record_walks).is_empty());
        assert!(resolver.cert_store.is_empty());
    }

    #[tokio::test]
    async fn family_walk_cancellation_releases_every_pending_slot() {
        let (resolver, doc, instances, _) = family_walk_fixture(6);
        let _rx = wlock!(resolver.session_tx_registry).register([0x91; 32]);
        let mut lookup =
            Box::pin(resolver.certs_for_instances(doc.node_id, &doc, &instances, unix_now()));
        assert!(poll_family_to_stall(lookup.as_mut()).is_pending());
        assert_eq!(lock!(resolver.pending_recursive).len(), 4);
        drop(lookup);
        assert!(lock!(resolver.pending_recursive).is_empty());
        assert!(resolver.cert_store.is_empty());
    }

    // This is the ordinary IPC family's existing 30-second source budget,
    // measured with a paused clock, not a wall-clock performance threshold.
    // A reachable holder stays silent even though all signed values exist
    // locally: freshest-wins must still give that replica its normal window.
    #[tokio::test(start_paused = true)]
    async fn family_walk_silent_replica_fits_the_ordinary_source_budget() {
        for (count, seconds) in [
            (1, 6),
            (veil_proto::instance_registry::MAX_INSTANCES as u8, 15),
        ] {
            let (resolver, doc, instances, _) = family_walk_fixture(count);
            let _rx = wlock!(resolver.session_tx_registry).register(doc.node_id);
            let start = tokio::time::Instant::now();
            let got = tokio::time::timeout(
                Duration::from_secs(30),
                resolver.fetch_verified_certs(doc.node_id),
            )
            .await;
            assert!(lock!(resolver.pending_recursive).is_empty());
            let got = got.expect("valid family must resolve before the source budget is spent");
            assert_eq!(got.certs.len(), instances.len());
            assert_eq!(got.unknown_devices, 0);
            assert_eq!(got.expired_devices, 0);
            // One shared metadata window followed by the certificate waves.
            assert_eq!(start.elapsed(), Duration::from_secs(seconds));
            for (cert, instance) in got.certs.iter().zip(instances) {
                assert_eq!(cert.instance_id, instance.instance_id);
                assert_eq!(cert.cert_version, 1);
            }
        }
    }

    struct CertSlotFixture {
        resolver: DhtMlKemEkResolver,
        doc: IdentityDocument,
        correct: MlKemKeyCert,
        wrong: MlKemKeyCert,
        now: u64,
    }

    fn cert_slot_fixture() -> CertSlotFixture {
        use ed25519_dalek::{Signer as _, SigningKey};
        let seed = 0x2b;
        let mut s = crate::mlkem_cert_store::fixture::signer(seed);
        let now = unix_now();
        let sk = SigningKey::from_bytes(&[seed ^ 0xff; 32]);
        s.doc.issued_at_unix = now - 60;
        s.doc.valid_until_unix = now + 3600;
        let mut msg = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&s.doc.canonical_signing_bytes());
        s.doc.document_sig = sk.sign(&msg).to_bytes().to_vec();
        IdentityDocument::decode(&s.doc.encode()).unwrap();
        verify_identity_document(&s.doc, now).unwrap();
        let correct = s.cert([0xab; 16], now - 60, now + 3600, 3);
        let wrong = s.cert([0xcd; 16], now - 60, now + 3600, 99);
        verify_mlkem_cert(&wrong, &s.doc, now).unwrap();
        let mut registry = InstanceRegistry {
            node_id: s.doc.node_id,
            reg_version: 1,
            signing_identity_key_idx: 0,
            instances: vec![entry(correct.instance_id)],
            sig: Vec::new(),
        };
        let mut msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&registry.canonical_signing_bytes());
        registry.sig = sk.sign(&msg).to_bytes().to_vec();
        assert!(verify_instance_registry_sig(&registry, &s.doc));
        let dht = Arc::new(KademliaService::new([1; 32]));
        dht.store_local(IdentityDocument::dht_key(&s.doc.node_id), s.doc.encode());
        dht.store_local(InstanceRegistry::dht_key(&s.doc.node_id), registry.encode());
        // A valid, newer certificate belongs to a DIFFERENT canonical slot.
        dht.store_local(
            MlKemKeyCert::dht_key(&s.doc.node_id, &correct.instance_id),
            wrong.encode(),
        );
        CertSlotFixture {
            resolver: make_test_resolver(dht),
            doc: s.doc,
            correct,
            wrong,
            now,
        }
    }

    #[tokio::test]
    async fn node_cached_cert_rejects_another_instances_certificate() {
        let f = cert_slot_fixture();
        assert!(f.resolver.resolve_cert_cached(f.doc.node_id).is_none());
        assert!(rlock!(f.resolver.cert_cache).is_empty());
        assert!(rlock!(f.resolver.peer_mlkem_keys).is_empty());
        assert!(rlock!(f.resolver.peer_ratchet_keys).is_empty());
    }

    #[tokio::test]
    async fn node_walk_rejects_another_instances_certificate() {
        let f = cert_slot_fixture();
        assert!(
            f.resolver
                .fetch_verified_cert(f.doc.node_id)
                .await
                .is_none()
        );
        assert!(f.resolver.cert_store.is_empty());
        assert!(rlock!(f.resolver.cert_cache).is_empty());
    }

    #[tokio::test]
    async fn family_walk_rejects_another_instances_certificate() {
        let f = cert_slot_fixture();
        let resolved = f
            .resolver
            .certs_for_instances(
                f.doc.node_id,
                &f.doc,
                &[entry(f.correct.instance_id)],
                f.now,
            )
            .await;
        assert!(resolved.certs.is_empty());
        assert_eq!(resolved.unknown_devices, 1);
        assert!(f.resolver.cert_store.is_empty());
    }

    #[tokio::test]
    async fn instance_walk_selects_its_slot_before_comparing_versions() {
        use veil_proto::routing::RecursiveQueryPayload;
        let mut f = cert_slot_fixture();
        let key = MlKemKeyCert::dht_key(&f.doc.node_id, &f.correct.instance_id);
        f.resolver.dht.store_local(key, f.correct.encode());
        let mut registry = SessionTxRegistry::new();
        let mut rx = registry.register([0x91; 32]);
        f.resolver.session_tx_registry = Arc::new(RwLock::new(registry));
        let pending = f.resolver.pending_recursive.clone();
        let dht = f.resolver.dht.clone();
        let wrong = f.wrong.encode();
        let responder = tokio::spawn(async move {
            while let Some((_, frame)) = rx.recv().await {
                let query =
                    RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
                let bytes = if query.target_key == key {
                    wrong.clone()
                } else {
                    dht.get_local(&query.target_key).unwrap_or_default()
                };
                if let Some(waiter) = lock!(pending).remove(&query.query_id) {
                    let _ = waiter.tx.send(bytes);
                }
            }
        });
        let result = f
            .resolver
            .fetch_verified_cert_for_instance(f.doc.node_id, f.correct.instance_id)
            .await;
        responder.abort();
        let _ = responder.await;
        assert_eq!(result.unwrap().instance_id, f.correct.instance_id);
        assert_eq!(f.resolver.dht.get_local(&key), Some(f.correct.encode()));
        assert!(lock!(f.resolver.pending_recursive).is_empty());
        assert!(matches!(
            f.resolver
                .cert_store
                .recall(&f.doc.node_id, &f.wrong.instance_id, &f.doc, f.now),
            CertRecall::Absent
        ));
    }

    /// The measured production case, at the function the mailbox seal calls.
    ///
    /// A device of the family is force-stopped, so its certificate slot — which
    /// has exactly ONE writer, itself — goes unanswered while the identity
    /// document and instance registry stay answerable through its live
    /// siblings. With no peers configured the walk genuinely resolves nothing,
    /// so a cert here can only have come from the store, and its acceptance can
    /// only have come from `verify_mlkem_cert` passing against the same document
    /// a live walk would have used.
    #[tokio::test]
    async fn a_stored_cert_seals_for_a_device_the_dht_no_longer_answers_for() {
        use crate::mlkem_cert_store::MlKemCertStore;
        use crate::mlkem_cert_store::fixture::signer_at;

        let now = unix_now();
        let stored_at = now - 86_400;
        let s = signer_at(0x21, stored_at);
        let store = Arc::new(MlKemCertStore::ephemeral());
        // Stored while the device was up; a full day later it is still inside
        // the 30-day window its certificate was SIGNED for.
        assert!(store.remember(
            &s.cert([0xab; 16], stored_at, stored_at + 30 * 86_400, 4),
            stored_at,
        ));
        let resolver = make_test_resolver_with_store(
            Arc::new(KademliaService::new([1u8; 32])),
            Arc::clone(&store),
        );

        let resolved = resolver
            .certs_for_instances(s.doc.node_id, &s.doc, &[entry([0xab; 16])], now)
            .await;
        assert_eq!(
            resolved.certs.len(),
            1,
            "the deposit must have a key to seal to"
        );
        assert_eq!(resolved.certs[0].cert_version, 4);
        assert_eq!(resolved.expired_devices, 0);
        assert_eq!(resolved.unknown_devices, 0);
    }

    /// Past the certificate's own signed window the store must NOT stand in.
    /// The seal fails as it did before — and says which of the two failures it
    /// is, which is the difference between "wait for the device" and "this peer
    /// was never resolvable".
    #[tokio::test]
    async fn an_expired_stored_cert_does_not_seal_and_says_so() {
        use crate::mlkem_cert_store::MlKemCertStore;
        use crate::mlkem_cert_store::fixture::{NOW, signer};

        let s = signer(0x22);
        let store = Arc::new(MlKemCertStore::ephemeral());
        assert!(store.remember(&s.cert([0xab; 16], NOW, NOW + 3600, 1), NOW));
        let resolver = make_test_resolver_with_store(
            Arc::new(KademliaService::new([1u8; 32])),
            Arc::clone(&store),
        );

        let resolved = resolver
            .certs_for_instances(s.doc.node_id, &s.doc, &[entry([0xab; 16])], NOW + 7200)
            .await;
        assert!(
            resolved.is_empty(),
            "expired material must not be sealed to"
        );
        assert_eq!(resolved.expired_devices, 1);
        assert_eq!(resolved.unknown_devices, 0);
    }

    /// A device that was never resolved has no key and cannot acquire one from
    /// a local file — the honest failure, unchanged.
    #[tokio::test]
    async fn a_device_never_resolved_still_fails_as_unknown() {
        use crate::mlkem_cert_store::MlKemCertStore;
        use crate::mlkem_cert_store::fixture::{NOW, signer};

        let s = signer(0x23);
        let resolver = make_test_resolver_with_store(
            Arc::new(KademliaService::new([1u8; 32])),
            Arc::new(MlKemCertStore::ephemeral()),
        );
        let resolved = resolver
            .certs_for_instances(s.doc.node_id, &s.doc, &[entry([0xcd; 16])], NOW)
            .await;
        assert!(resolved.is_empty());
        assert_eq!(resolved.expired_devices, 0);
        assert_eq!(resolved.unknown_devices, 1);
    }

    /// Invalidation must reach the file, or the refused certificate comes back
    /// on the next seal and, worse, after a restart.
    #[tokio::test]
    async fn invalidating_a_peer_drops_its_stored_certs_too() {
        use crate::mlkem_cert_store::MlKemCertStore;
        use crate::mlkem_cert_store::fixture::{NOW, signer};

        let s = signer(0x24);
        let store = Arc::new(MlKemCertStore::ephemeral());
        assert!(store.remember(&s.cert([0xab; 16], NOW, NOW + 30 * 86_400, 1), NOW));
        let resolver = make_test_resolver_with_store(
            Arc::new(KademliaService::new([1u8; 32])),
            Arc::clone(&store),
        );
        resolver.invalidate_peer(&s.doc.node_id);
        assert!(
            store.is_empty(),
            "the peer said it cannot open what we sealed"
        );
        let resolved = resolver
            .certs_for_instances(s.doc.node_id, &s.doc, &[entry([0xab; 16])], NOW)
            .await;
        assert!(resolved.is_empty());
    }

    fn dummy_cert(node_id: [u8; 32]) -> VerifiedMlkemCert {
        dummy_cert_with_instance(node_id, [0xab; 16])
    }

    /// report16 V16-H1: the expiry has to travel WITH the key.
    ///
    /// Structural, and this is why: building a resolver needs a runtime, a DHT
    /// and a certificate store, while what is under test is one line. And the
    /// behavioural tests cannot see it — they construct the device cache
    /// directly, so replacing `cert.valid_until_unix` with "forever" here left
    /// every one of them green. Measured, on the first attempt at breaking it.
    #[test]
    fn the_published_key_carries_its_certificate_expiry() {
        let source = include_str!("mlkem_resolver.rs");
        let at = source
            .find("fn publish_ratchet_key")
            .expect("the publish moved");
        let body = &source[at..(at + 1400).min(source.len())];

        assert!(
            body.contains("cert.valid_until_unix"),
            "the key is published with no expiry, so it authenticates forever"
        );
        assert!(
            !body.contains("u64::MAX"),
            "the expiry was replaced by \"forever\""
        );
    }

    fn dummy_cert_with_instance(node_id: [u8; 32], instance_id: [u8; 16]) -> VerifiedMlkemCert {
        VerifiedMlkemCert {
            device_id: None,
            node_id,
            instance_id,
            mlkem_algo: 1,
            mlkem_pubkey: vec![0x42; 32],
            ratchet_x25519_pubkey: [0x5A; 32],
            cert_version: 7,
            valid_from_unix: 0,
            valid_until_unix: u64::MAX,
        }
    }

    // The verified-cert fast path is what makes the offline mailbox-seal +
    // live-E2E encrypt paths fast: a recently-resolved cert short-circuits the
    // 3-step DHT walk. With NO peers configured a real walk yields `None`, so a
    // `Some(_)` here can ONLY have come from the cache.
    #[tokio::test]
    async fn fetch_verified_cert_returns_fresh_cache_entry_without_dht() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        let resolver = make_test_resolver_with_cert_cache(Arc::clone(&dht), cert_cache);
        assert_eq!(
            resolver.fetch_verified_cert(target).await,
            Some(dummy_cert(target)),
            "a fresh cached cert must short-circuit the DHT walk"
        );
    }

    #[test]
    fn resolve_ek_cached_returns_only_a_fresh_verified_cache_entry() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        let resolver = make_test_resolver_with_cert_cache(dht, cert_cache);

        assert_eq!(resolver.resolve_ek_cached(target), Some(vec![0x42; 32]));
        assert_eq!(resolver.resolve_ek_cached([8u8; 32]), None);
    }

    #[test]
    fn resolve_device_certs_cached_verifies_the_device_address_and_registry() {
        use crate::mlkem_cert_store::fixture::signer;
        use ed25519_dalek::{Signer as _, SigningKey};
        let seed = 0x29;
        let mut s = signer(seed);
        let target = s.doc.node_id;
        let device = s.doc.identity_keys[0].device_id;
        let instance: [u8; 16] = device[..16].try_into().unwrap();
        let now = unix_now();
        let sk = SigningKey::from_bytes(&[seed ^ 0xff; 32]);
        s.doc.issued_at_unix = now - 60;
        s.doc.valid_until_unix = now + 86_400;
        let mut doc_msg = veil_proto::identity_document::DOC_SIG_CONTEXT.to_vec();
        doc_msg.extend_from_slice(&s.doc.canonical_signing_bytes());
        s.doc.document_sig = sk.sign(&doc_msg).to_bytes().to_vec();
        IdentityDocument::decode(&s.doc.encode()).expect("fixture fits the wire freshness window");
        verify_identity_document(&s.doc, now).expect("valid fixture document");
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        dht.store_local(IdentityDocument::dht_key(&target), s.doc.encode());
        let mut registry = InstanceRegistry {
            node_id: target,
            reg_version: 1,
            signing_identity_key_idx: 0,
            instances: vec![veil_proto::instance_registry::InstanceEntry {
                instance_id: instance,
                bound_identity_key_idx: 0,
                label: String::new(),
                last_seen_unix_ms: 0,
            }],
            sig: Vec::new(),
        };
        let mut msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&registry.canonical_signing_bytes());
        registry.sig = sk.sign(&msg).to_bytes().to_vec();
        assert!(verify_instance_registry_sig(&registry, &s.doc));
        dht.store_local(InstanceRegistry::dht_key(&target), registry.encode());
        let cert = s.cert(instance, now - 60, now + 3600, 1);
        verify_mlkem_cert(&cert, &s.doc, now).expect("valid fixture certificate");
        dht.store_local(MlKemKeyCert::dht_key(&target, &instance), cert.encode());
        let resolver = make_test_resolver(Arc::clone(&dht));
        assert_eq!(resolver.identity_hint_for_device(&device), None);
        let pairs = resolver.resolve_device_certs_cached(target);
        assert_eq!(pairs.len(), 1);
        assert_eq!(pairs[0].0, device);
        assert_eq!(pairs[0].1.instance_id, instance);
        assert_eq!(resolver.identity_hint_for_device(&device), Some(target));
        let verified = resolver.verified_local_registry(&s.doc).unwrap();
        assert!(Arc::ptr_eq(
            &verified,
            &resolver.verified_local_registry(&s.doc).unwrap()
        ));
        let mut rotated = s.doc.clone();
        rotated.identity_keys[0].pubkey = SigningKey::from_bytes(&[0xa5; 32])
            .verifying_key()
            .to_bytes()
            .into();
        assert!(
            resolver.verified_local_registry(&rotated).is_none(),
            "the same registry bytes must verify again under a different key"
        );
        let (_, host_state) = resolver.cert_store.export_peer_authorization().unwrap();
        let restored_store = Arc::new(MlKemCertStore::ephemeral());
        restored_store
            .restore_peer_authorization(&host_state, now)
            .unwrap();
        let cold =
            make_test_resolver_with_store(Arc::new(KademliaService::new([1; 32])), restored_store);
        assert_eq!(cold.identity_hint_for_device(&device), Some(target));
        assert!(
            cold.resolve_device_certs_cached(target).is_empty(),
            "the persisted hint alone is not a current certificate"
        );
        registry.reg_version += 1;
        dht.store_local(InstanceRegistry::dht_key(&target), registry.encode());
        assert!(resolver.resolve_device_certs_cached(target).is_empty());
        let mut msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
        msg.extend_from_slice(&registry.canonical_signing_bytes());
        registry.sig = sk.sign(&msg).to_bytes().to_vec();
        dht.store_local(InstanceRegistry::dht_key(&target), registry.encode());
        assert_eq!(resolver.resolve_device_certs_cached(target), pairs);
        assert_eq!(
            resolver
                .verified_local_registry(&s.doc)
                .unwrap()
                .reg_version,
            registry.reg_version
        );
        registry.sig[0] ^= 1;
        dht.store_local(InstanceRegistry::dht_key(&target), registry.encode());
        assert!(
            resolver.resolve_device_certs_cached(target).is_empty(),
            "a cached certificate does not authorize an unsigned device mapping"
        );
    }

    // The whole certificate, not just the key inside it: key agreement needs
    // the device Diffie-Hellman key and the instance id, and taking either from
    // anywhere other than the verified structure would undo the verification.
    #[test]
    fn resolve_cert_cached_carries_the_ratchet_key_and_instance_through() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        let resolver = make_test_resolver_with_cert_cache(dht, cert_cache);

        let got = resolver.resolve_cert_cached(target).expect("cached");
        assert_eq!(got.node_id, target);
        assert_eq!(got.instance_id, [0xab; 16]);
        assert_eq!(got.ratchet_x25519_pk, [0x5A; 32]);
        assert_eq!(got.mlkem_ek, vec![0x42; 32]);
        assert_eq!(got.cert_version, 7);
        assert_eq!(resolver.resolve_cert_cached([8u8; 32]), None);
    }

    // Defect №35: the targeted resolve must return the row of the DEVICE IT
    // WAS ASKED FOR, never the node-keyed cache's row for a different device.
    // That node-keyed row is the singular walk's zero-valued freshness tie —
    // an iterator accident — and serving it here would re-open the exact
    // mismatch (sealed for one device, delivered to another) this surface
    // exists to close.
    #[test]
    fn resolve_cert_for_instance_cached_returns_the_named_row_not_the_tie_accident() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let accident = [0xab; 16]; // what the singular cache holds
        let session_device = [0xcd; 16]; // what the session terminates at
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(
            target,
            (
                dummy_cert_with_instance(target, accident),
                std::time::Instant::now(),
            ),
        );
        let resolver = make_test_resolver_with_cert_cache(dht, cert_cache);
        wlock!(resolver.instance_cert_cache).insert(
            (target, session_device),
            (
                dummy_cert_with_instance(target, session_device),
                std::time::Instant::now(),
            ),
        );

        let got = resolver
            .resolve_cert_for_instance_cached(target, session_device)
            .expect("the per-device row");
        assert_eq!(got.instance_id, session_device);

        // The node-keyed row IS served when it happens to name the requested
        // device — the two questions coincide for a single-instance peer.
        let got = resolver
            .resolve_cert_for_instance_cached(target, accident)
            .expect("the singular row, because it matches");
        assert_eq!(got.instance_id, accident);

        // A device nothing holds a row for is a MISS, never a substitution.
        assert_eq!(
            resolver.resolve_cert_for_instance_cached(target, [0xee; 16]),
            None
        );
    }

    #[tokio::test]
    async fn active_walk_counter_follows_cancelled_and_panicking_future_lifetimes() {
        use futures::FutureExt as _;
        use std::sync::atomic::{AtomicUsize, Ordering};
        // A local gauge isolates the production guard from other tests' real
        // concurrent resolver walks; the resolver uses the same guard globally.
        let counter = AtomicUsize::new(0);
        let mut running = Box::pin(async {
            let _active = ActiveInstanceWalk::new(&counter);
            futures::future::pending::<()>().await;
        });
        assert!(futures::poll!(running.as_mut()).is_pending());
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        let panicked = std::panic::AssertUnwindSafe(async {
            let active = ActiveInstanceWalk::new(&counter);
            assert_eq!(active.concurrent, 2);
            panic!("controlled active walk failure");
        })
        .catch_unwind()
        .await;
        assert!(panicked.is_err());
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(running);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn cancelled_certificate_walks_release_gate_and_pending_queries() {
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let _rx = wlock!(resolver.session_tx_registry).register([2; 32]);
        for n in 0..16 {
            // Both public entrypoints use the same gate owner. Cancellation is
            // not a negative network result and must not remember a miss.
            let target = [0x80 + n; 32];
            let mut node = Box::pin(resolver.fetch_verified_cert(target));
            assert!(poll_family_to_stall(node.as_mut()).is_pending());
            assert_eq!(lock!(resolver.instance_walk_gates).len(), 1);
            drop(node);
            assert!(lock!(resolver.pending_recursive).is_empty());
            assert!(lock!(resolver.instance_walk_gates).is_empty());
            let mut instance = Box::pin(resolver.fetch_verified_cert_for_instance(target, [n; 16]));
            assert!(poll_family_to_stall(instance.as_mut()).is_pending());
            assert_eq!(lock!(resolver.pending_recursive).len(), 2);
            drop(instance);
            assert!(lock!(resolver.pending_recursive).is_empty());
            assert!(lock!(resolver.instance_walk_gates).is_empty());
            assert!(rlock!(resolver.instance_walk_misses).is_empty());
        }
    }

    #[tokio::test]
    async fn cancelled_certificate_walk_preserves_waiter_then_releases_last_gate() {
        for cancel_owner in [true, false] {
            let signer = current_cert_signer(0x69);
            let target = signer.doc.node_id;
            let instance = [0x42; 16];
            let now = unix_now();
            let cert = signer.cert(instance, now - 60, now + 1800, 1);
            let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
            let mut rx = wlock!(resolver.session_tx_registry).register([2; 32]);
            let mut owner = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
            assert!(poll_family_to_stall(owner.as_mut()).is_pending());
            let first = instance_requests(&mut rx);
            let mut waiter = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
            assert!(poll_family_to_stall(waiter.as_mut()).is_pending());
            assert!(
                rx.try_recv().is_err(),
                "the waiter must not start a second walk"
            );
            assert_eq!(resolver.instance_walk_count(), 1);
            let (mut remaining, queries) = if cancel_owner {
                drop(owner);
                assert!(lock!(resolver.pending_recursive).is_empty());
                assert_eq!(lock!(resolver.instance_walk_gates).len(), 1);
                assert!(poll_family_to_stall(waiter.as_mut()).is_pending());
                assert_eq!(resolver.instance_walk_count(), 2);
                (waiter, instance_requests(&mut rx))
            } else {
                drop(waiter);
                assert_eq!(lock!(resolver.instance_walk_gates).len(), 1);
                (owner, first)
            };
            // A third caller still joins the SAME gate after cancellation.
            let mut third = Box::pin(resolver.fetch_verified_cert_for_instance(target, instance));
            assert!(poll_family_to_stall(third.as_mut()).is_pending());
            assert!(rx.try_recv().is_err());
            for q in queries {
                let bytes = if q.target_key == IdentityDocument::dht_key(&target) {
                    signer.doc.encode()
                } else {
                    assert_eq!(q.target_key, MlKemKeyCert::dht_key(&target, &instance));
                    cert.encode()
                };
                lock!(resolver.pending_recursive)
                    .remove(&q.query_id)
                    .unwrap()
                    .tx
                    .send(bytes)
                    .unwrap();
            }
            assert!(remaining.as_mut().await.is_some());
            drop(remaining);
            assert!(third.as_mut().await.is_some());
            drop(third);
            assert_eq!(
                resolver.instance_walk_count(),
                if cancel_owner { 2 } else { 1 }
            );
            assert!(lock!(resolver.instance_walk_gates).is_empty());
            assert!(lock!(resolver.pending_recursive).is_empty());
        }
    }

    #[tokio::test]
    async fn panicking_certificate_walk_releases_its_gate() {
        use futures::FutureExt as _;
        let resolver = make_test_resolver(Arc::new(KademliaService::new([1; 32])));
        let key = ([0x83; 32], Some([0x42; 16]));
        let result = std::panic::AssertUnwindSafe(resolver.walk_once(
            key,
            || None,
            || async { panic!("controlled walk failure") },
        ))
        .catch_unwind()
        .await;
        assert!(result.is_err());
        assert!(lock!(resolver.instance_walk_gates).is_empty());
        assert!(rlock!(resolver.instance_walk_misses).is_empty());
    }

    // With no peers configured a real walk yields None, so a `Some(_)` can
    // only have come from the per-device cache — same proof shape as the
    // singular fast-path test above.
    #[tokio::test]
    async fn concurrent_asks_for_a_device_nobody_publishes_walk_once() {
        // An absent device publishes no certificate. Every send to it used to
        // walk the DHT for one, all at once and every time, and those walks
        // held the app connection's send slots while a live device waited.
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let device = [0xcd; 16];
        // Slow enough that all ten are waiting while the first walks.
        let resolver =
            Arc::new(make_test_resolver(dht).with_instance_walk_delay(Duration::from_millis(50)));
        let asks: Vec<_> = (0..10)
            .map(|_| {
                let r = Arc::clone(&resolver);
                tokio::spawn(
                    async move { r.fetch_verified_cert_for_instance(target, device).await },
                )
            })
            .collect();
        for ask in asks {
            assert_eq!(ask.await.expect("task"), None);
        }
        assert_eq!(
            resolver.instance_walk_count(),
            1,
            "ten concurrent asks for one device are one walk"
        );
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            None
        );
        assert_eq!(
            resolver.instance_walk_count(),
            1,
            "a miss is remembered: asking again at once walks nothing"
        );
        assert!(
            lock!(resolver.instance_walk_gates).is_empty(),
            "a finished walk leaves no gate behind"
        );

        let counts = resolver.key_lookup_failure_counts().unwrap();
        assert_eq!(counts.document, 1);
        assert_eq!(counts.negative_cache, 10);
        assert_eq!(counts.registry, 0);
        assert_eq!(counts.certificate, 0);

        resolver.invalidate_peer(&target);
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            None
        );
        assert_eq!(
            resolver.instance_walk_count(),
            2,
            "the peer saying our material is wrong is reason to look again now"
        );
    }

    #[tokio::test]
    async fn concurrent_asks_for_a_node_that_publishes_nothing_walk_once() {
        // The node-wide resolve behind a relayed send's key and a seal's
        // fallback: two walks per send to an absent device, every send.
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [7u8; 32];
        let resolver =
            Arc::new(make_test_resolver(dht).with_instance_walk_delay(Duration::from_millis(50)));
        let asks: Vec<_> = (0..10)
            .map(|_| {
                let r = Arc::clone(&resolver);
                tokio::spawn(async move { r.fetch_verified_cert(target).await })
            })
            .collect();
        for ask in asks {
            assert_eq!(ask.await.expect("task"), None);
        }
        assert_eq!(
            resolver.instance_walk_count(),
            1,
            "ten concurrent asks, one walk"
        );
        assert_eq!(resolver.fetch_verified_cert(target).await, None);
        assert_eq!(
            resolver.instance_walk_count(),
            1,
            "and the miss is remembered"
        );
        // A device-named ask for the same node is a different question.
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, [1; 16])
                .await,
            None
        );
        assert_eq!(resolver.instance_walk_count(), 2);
    }

    #[test]
    fn a_run_of_misses_is_believed_longer_each_time() {
        let base = Duration::from_secs(10);
        assert_eq!(miss_window(base, 1), Duration::from_secs(10));
        assert_eq!(miss_window(base, 2), Duration::from_secs(20));
        assert_eq!(miss_window(base, 3), Duration::from_secs(40));
        assert_eq!(miss_window(base, 60), MAX_MISS_WINDOW, "capped");

        let resolver = make_test_resolver(Arc::new(KademliaService::new([1u8; 32])));
        let key = ([9u8; 32], None);
        resolver.remember_miss(key);
        resolver.remember_miss(key);
        assert_eq!(
            rlock!(resolver.instance_walk_misses)[&key].1,
            2,
            "the run is counted"
        );
        resolver.forget_misses(&key);
        resolver.remember_miss(key);
        assert_eq!(
            rlock!(resolver.instance_walk_misses)[&key].1,
            1,
            "a success ends the run, so the next miss starts over"
        );

        // And the window read back is the run's, not the base.
        let short = make_test_resolver(Arc::new(KademliaService::new([1u8; 32])))
            .with_instance_miss_ttl(Duration::from_millis(30));
        short.remember_miss(key);
        short.remember_miss(key);
        std::thread::sleep(Duration::from_millis(40));
        assert!(
            short.recently_missed(&key),
            "the second miss in a row is believed for twice the base window"
        );
    }

    #[tokio::test]
    async fn a_remembered_miss_expires() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let device = [0xcd; 16];
        let resolver = make_test_resolver(dht).with_instance_miss_ttl(Duration::from_secs(0));
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            None
        );
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            None
        );
        assert_eq!(
            resolver.instance_walk_count(),
            2,
            "past its window a miss is not believed, so a device that came back \
             becomes sealable"
        );
    }

    #[tokio::test]
    async fn fetch_verified_cert_for_instance_serves_a_fresh_cache_entry_without_dht() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let device = [0xcd; 16];
        let resolver = make_test_resolver(dht);
        wlock!(resolver.instance_cert_cache).insert(
            (target, device),
            (
                dummy_cert_with_instance(target, device),
                std::time::Instant::now(),
            ),
        );
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            Some(dummy_cert_with_instance(target, device)),
        );
        // TTL is enforced on this cache too: expired means the peerless walk,
        // which yields None.
        let resolver = resolver.with_cert_ttl(Duration::from_secs(0));
        assert_eq!(
            resolver
                .fetch_verified_cert_for_instance(target, device)
                .await,
            None,
        );
    }

    /// The per-device caches ask the OWNER's clock too, not only their own.
    ///
    /// These two branches tested `ts.elapsed() < cert_ttl` and nothing else,
    /// and the production send path prefers exactly them whenever a live
    /// session names the recipient's device — so the expiry check added to the
    /// node-keyed walk was the one nobody's messages went through (report20
    /// V18-M12). Behavioural, on the surface `try_ratchet_seal` calls: the
    /// helper's own unit test stayed green through the whole defect.
    #[test]
    fn a_device_cache_row_past_its_signed_expiry_is_not_served() {
        let target = [9u8; 32];
        let device = [0xcd; 16];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let fresh_row = |valid_until_unix: u64| {
            let dht = Arc::new(KademliaService::new([1u8; 32]));
            let resolver = make_test_resolver(dht);
            let mut cert = dummy_cert_with_instance(target, device);
            cert.valid_until_unix = valid_until_unix;
            wlock!(resolver.instance_cert_cache)
                .insert((target, device), (cert, std::time::Instant::now()));
            resolver
        };

        // Inside the signed window: served, or this test proves nothing.
        assert!(
            fresh_row(now + 600)
                .resolve_cert_for_instance_cached(target, device)
                .is_some(),
            "vacuity: a live certificate must still be served from the cache"
        );
        // The last second is still inside it.
        assert!(
            fresh_row(now)
                .resolve_cert_for_instance_cached(target, device)
                .is_some(),
            "the last second the owner signed for was refused"
        );
        // Past it: a miss. The row is recent — only the OWNER's clock says no.
        assert!(
            fresh_row(now - 1)
                .resolve_cert_for_instance_cached(target, device)
                .is_none(),
            "a certificate its owner had stopped standing behind was served \
             to the send path, which seals to whatever it is handed"
        );

        // And the node-keyed row that happens to name this device is judged
        // the same way — it is the second branch of both functions.
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        let mut expired = dummy_cert_with_instance(target, device);
        expired.valid_until_unix = now - 1;
        wlock!(cert_cache).insert(target, (expired, std::time::Instant::now()));
        let resolver = make_test_resolver_with_cert_cache(dht, cert_cache);
        assert!(
            resolver
                .resolve_cert_for_instance_cached(target, device)
                .is_none(),
            "the node-keyed row was served for this device past its expiry"
        );
    }

    /// The async twin asks the same question.
    ///
    /// With no peers configured a real walk yields `None`, so a `Some(_)` can
    /// only have come from the cache — the same proof shape the fast-path
    /// tests beside it use.
    #[tokio::test]
    async fn the_async_device_walk_refuses_an_expired_cache_row() {
        let target = [9u8; 32];
        let device = [0xcd; 16];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let with_expiry = |valid_until_unix: u64| {
            let dht = Arc::new(KademliaService::new([1u8; 32]));
            let resolver = make_test_resolver(dht);
            let mut cert = dummy_cert_with_instance(target, device);
            cert.valid_until_unix = valid_until_unix;
            wlock!(resolver.instance_cert_cache)
                .insert((target, device), (cert, std::time::Instant::now()));
            resolver
        };

        assert!(
            with_expiry(now + 600)
                .fetch_verified_cert_for_instance(target, device)
                .await
                .is_some(),
            "vacuity: a live row must still short-circuit the walk"
        );
        assert!(
            with_expiry(now - 1)
                .fetch_verified_cert_for_instance(target, device)
                .await
                .is_none(),
            "an expired row short-circuited the walk that would have fetched \
             a current certificate"
        );
    }

    // The sender-side half of the AppSendUnopenable feedback: after the peer
    // refuses a frame, EVERY cached row for it must go — cert, per-device
    // certs, and the EK — or the 30-minute TTL re-issues the refused material
    // to the very re-key the feedback triggered.
    #[test]
    fn invalidating_a_peer_drops_every_cached_row_and_only_its_own() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let bystander = [7u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        wlock!(cert_cache).insert(
            bystander,
            (dummy_cert(bystander), std::time::Instant::now()),
        );
        let resolver = make_test_resolver_with_cert_cache(dht, Arc::clone(&cert_cache));
        for instance in [[0x01; 16], [0x02; 16]] {
            wlock!(resolver.instance_cert_cache).insert(
                (target, instance),
                (
                    dummy_cert_with_instance(target, instance),
                    std::time::Instant::now(),
                ),
            );
        }
        wlock!(resolver.peer_mlkem_keys).insert(
            target,
            (
                veil_e2e::PeerMlKemKey::unattested(vec![0x42; 32]),
                std::time::Instant::now(),
            ),
        );

        resolver.invalidate_peer(&target);

        assert!(rlock!(cert_cache).get(&target).is_none());
        assert!(rlock!(resolver.instance_cert_cache).is_empty());
        assert!(rlock!(resolver.peer_mlkem_keys).get(&target).is_none());
        assert!(
            rlock!(cert_cache).get(&bystander).is_some(),
            "a peer's refusal must not evict anyone else's rows"
        );
    }

    // The receive path decides sender provenance synchronously and cannot walk
    // a DHT, so it reads the peer's device key out of this map. Nothing else
    // writes it: a verification that forgot to would leave every message from
    // that peer delivered as merely claimed.
    #[tokio::test]
    async fn a_verified_certificate_publishes_its_ratchet_key_to_the_receive_path() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        let ratchet_keys = Arc::new(RwLock::new(veil_e2e::PeerRatchetKeyCache::new()));
        let resolver = make_test_resolver_with_ratchet_keys(
            Arc::clone(&dht),
            cert_cache,
            Arc::clone(&ratchet_keys),
        );

        assert!(
            rlock!(ratchet_keys).is_empty(),
            "nothing verified yet, nothing published"
        );
        resolver.resolve_cert(target).await.expect("cached cert");
        assert_eq!(
            rlock!(ratchet_keys).get(&target).and_then(|d| d.newest()),
            Some([0x5A; 32]),
            "the verified device key must reach the map the receive path reads"
        );
    }

    // TTL gate: with TTL = 0 even a just-inserted entry is stale, so the fast
    // path is skipped and the peerless DHT walk yields `None`. Proves the TTL
    // is actually enforced — a stale entry never gets served past rotation.
    #[tokio::test]
    async fn fetch_verified_cert_ignores_expired_cache_entry() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let target = [9u8; 32];
        let cert_cache = Arc::new(RwLock::new(PeerMlKemCertCache::new()));
        wlock!(cert_cache).insert(target, (dummy_cert(target), std::time::Instant::now()));
        let resolver = make_test_resolver_with_cert_cache(Arc::clone(&dht), cert_cache)
            .with_cert_ttl(Duration::from_secs(0));
        assert_eq!(
            resolver.fetch_verified_cert(target).await,
            None,
            "an expired cache entry must NOT short-circuit; must fall through to the DHT"
        );
    }

    // Regression for the DHT mirror-cache poison DoS fix: the validated local
    // fast-path must return a locally-cached value ONLY if it passes the
    // caller's validator. A poisoned/invalid local value must NOT short-circuit
    // the remote walk — with no peers configured the walk yields None, proving
    // the poison was neither returned nor allowed to block fallback.
    #[tokio::test]
    async fn dht_recursive_get_rejects_invalid_local_value() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let key = [42u8; 32];
        dht.store_local(key, b"poisoned".to_vec());
        let resolver = make_test_resolver(Arc::clone(&dht));
        let got = resolver
            .dht_recursive_get(key, Duration::from_millis(50), None, |_| false)
            .await;
        assert_eq!(
            got, None,
            "invalid local value must not be returned; must fall through to remote"
        );
    }

    #[tokio::test]
    async fn dht_recursive_get_returns_valid_local_value() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let key = [42u8; 32];
        dht.store_local(key, b"good".to_vec());
        let resolver = make_test_resolver(Arc::clone(&dht));
        let got = resolver
            .dht_recursive_get(key, Duration::from_millis(50), None, |_| true)
            .await;
        assert_eq!(got, Some(b"good".to_vec()));
    }

    // Rendezvous regression: a valid local value must be INCLUDED but must not
    // end the lookup. Each connected replica gets its own query id, so a fresh
    // value held by one seed survives another seed returning the same stale
    // value as our local mirror. The rendezvous layer can then compare
    // `valid_from_unix` and choose the fresh route.
    #[tokio::test]
    async fn recursive_get_candidates_does_not_short_circuit_on_valid_local_value() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let key = [42u8; 32];
        let stale = b"valid-stale-ad".to_vec();
        let fresh = b"valid-fresh-ad".to_vec();
        dht.store_local(key, stale.clone());

        let mut reg = SessionTxRegistry::new();
        let rx_a = reg.register([10u8; 32]);
        let rx_b = reg.register([20u8; 32]);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let spawn_answer =
            |mut rx: veil_session::FrameOutbox,
             pending: Arc<Mutex<std::collections::HashMap<[u8; 16], PendingRecursive>>>,
             value: Vec<u8>| {
                tokio::spawn(async move {
                    let (_, frame) = rx.recv().await.expect("replica query frame");
                    let query = RecursiveQueryPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                        .expect("decode recursive FIND_VALUE");
                    let waiter = lock!(pending)
                        .remove(&query.query_id)
                        .expect("query registered before send");
                    let _ = waiter.tx.send(value);
                })
            };
        let answer_a = spawn_answer(rx_a, Arc::clone(&pending), stale.clone());
        let answer_b = spawn_answer(rx_b, Arc::clone(&pending), fresh.clone());

        let got = recursive_dht_get_candidates(
            &dht,
            &registry,
            &pending,
            [1u8; 32],
            key,
            Duration::from_secs(1),
            2,
            None,
            None,
            |_| true,
        )
        .await;
        answer_a.await.unwrap();
        answer_b.await.unwrap();

        assert_eq!(got.len(), 2, "exact stale duplicates are deduplicated");
        assert!(got.contains(&stale), "valid local candidate is preserved");
        assert!(got.contains(&fresh), "fresh remote candidate is not hidden");
    }

    // Connected-peer fast path: when `direct_peer` is Some AND that node is in
    // our live session set, the FIND_VALUE is sent ONLY to it (it answers
    // authoritatively from its own store_local) — never the XOR-closest top-2
    // fan. This is what lets a cold-restarted node resolve its relay's key in
    // one hop instead of timing out on a barely-warm routing table.
    #[tokio::test]
    async fn recursive_get_direct_peer_targets_only_connected_holder() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let key = [42u8; 32]; // no local value → proceeds to the send fan
        let mut reg = SessionTxRegistry::new();
        let mut rx_a = reg.register([10u8; 32]);
        let mut rx_b = reg.register([20u8; 32]);
        let mut rx_c = reg.register([30u8; 32]);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let _ = recursive_dht_get(
            &dht,
            &registry,
            &pending,
            [1u8; 32],
            key,
            Duration::from_millis(30),
            Some([20u8; 32]), // a CONNECTED holder
            |_| false,
        )
        .await;
        assert!(
            rx_b.try_recv().is_ok(),
            "the connected direct peer must receive the query"
        );
        assert!(
            rx_a.try_recv().is_err() && rx_c.try_recv().is_err(),
            "non-target peers must NOT be queried on the fast path"
        );
    }

    // When `direct_peer` is set but NOT connected, the resolver must fall back
    // to the unchanged XOR-closest top-2 fan (so a stale/wrong hint never
    // strands the lookup with zero outgoing queries).
    #[tokio::test]
    async fn recursive_get_unconnected_direct_peer_falls_back_to_closest_fan() {
        let dht = Arc::new(KademliaService::new([1u8; 32]));
        let key = [42u8; 32];
        let mut reg = SessionTxRegistry::new();
        let mut rx_a = reg.register([10u8; 32]);
        let mut rx_b = reg.register([20u8; 32]);
        let mut rx_c = reg.register([30u8; 32]);
        let registry = Arc::new(RwLock::new(reg));
        let pending = Arc::new(Mutex::new(std::collections::HashMap::new()));

        let _ = recursive_dht_get(
            &dht,
            &registry,
            &pending,
            [1u8; 32],
            key,
            Duration::from_millis(30),
            Some([99u8; 32]), // NOT in the session set
            |_| false,
        )
        .await;
        let hits = [
            rx_a.try_recv().is_ok(),
            rx_b.try_recv().is_ok(),
            rx_c.try_recv().is_ok(),
        ]
        .into_iter()
        .filter(|x| *x)
        .count();
        assert_eq!(
            hits, 2,
            "an unconnected direct peer must fall back to the top-2 closest fan"
        );
    }
}
