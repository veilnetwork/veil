//! Shared primitive types for the Veil network.
//!
//! Tier 0 leaf crate. Hosts small types that ALL upper layers
//! (`cfg`, `proto`, `crypto`, `node`) need to reference, without
//! inducing cyclic dependencies between those layers.
//!
//! # Why this crate exists
//!
//! Before extraction, `SignatureAlgorithm` lived in
//! `veilcore::cfg::model`. But `proto` needs it (encoding
//! algo bytes on the wire) and so does `crypto` (selecting the
//! signing primitive). Both `proto` and `crypto` belong below
//! `cfg` in the dependency hierarchy, so having them depend on
//! `cfg` for one enum created a cycle that blocked extraction of
//! either crate. Moving the type here breaks that cycle.
//!
//! Future shared primitives (`NodeId`, `PeerId`, `LinkId`
//! `ListenId`) will migrate here in subsequent phases as their
//! call sites are untangled from cfg-specific helpers.
//!
//! # No external dependencies beyond serde
//!
//! Crate-level discipline: this crate must NEVER depend on other
//! workspace crates. It's the floor. External deps limited to
//! `serde` (for derive on shared enums); even `std` is the only
//! Rust runtime used.

pub mod local_lossy_work;

/// Readiness of an endpoint's authenticated sibling channel. Never a remote
/// traffic class, scheduling request or proof of end-to-end delivery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LocalDatagramChannelState {
    Unsupported = 0,
    Warming = 1,
    Ready = 2,
}

use serde::{Deserialize, Serialize};

// ── Cross-crate session broadcast surface ────────────────────────────────────
//
// Multiple Tier-3 crates (veil-routing's miss_handler, future
// veil-pex / veil-proxy / veil-ipc) need to push outbound frames
// through the session-runtime's `SessionTxRegistry`. Inverting the dep
// via this trait lets each consumer crate stay free of veilcore.
//
// The methods take `&self` because the production impl (held as
// `Arc<Mutex<SessionTxRegistry>>` everywhere) handles its own interior
// mutability. `Vec<u8>` for `send_to` matches the existing callers that
// build a fresh frame per peer; `Arc<[u8]>` for `send_to_all` matches the
// shared-fan-out hot path in `SessionTxRegistry::send_to_all`.

use std::sync::Arc;

/// Ordering of the caller's existing relay candidates. A paced recovery
/// trial tries the original first hop and keeps the clear fallback next.
#[derive(Clone, Copy, Default)]
pub struct RelayOrder {
    fallback: Option<usize>,
    trial: bool,
}

impl RelayOrder {
    pub fn new(fallback: usize, trial: bool) -> Self {
        Self {
            fallback: Some(fallback),
            trial,
        }
    }

    pub fn is_trial(self, index: usize) -> bool {
        self.trial && index == 0
    }

    pub fn indices(self, len: usize) -> impl Iterator<Item = usize> {
        self.trial
            .then_some(0)
            .into_iter()
            .chain(self.fallback)
            .chain(
                (0..len)
                    .filter(move |&index| !self.is_trial(index) && self.fallback != Some(index)),
            )
    }

    pub fn apply<T>(self, hops: &mut [T]) {
        if let Some(fallback) = self.fallback
            && let Some(prefix) = hops.get_mut(usize::from(self.trial)..=fallback)
        {
            prefix.rotate_right(1);
        }
    }
}

/// Session-tx fan-out surface. Implemented by veilcore's
/// `Arc<Mutex<node::session::tx_registry::SessionTxRegistry>>` via a small
/// adapter newtype in `node::session_glue`.
pub trait FrameBroadcaster: Send + Sync {
    /// Prefer a live fallback with ordinary outbox headroom when the first
    /// eligible relay is under local queue pressure. The index refers to
    /// the caller's route list.
    fn unpressured_relay_alternative(
        &self,
        _ordered_hops: &[[u8; 32]],
        _destination: &[u8; 32],
    ) -> Option<usize> {
        None
    }

    /// Order ordinary private routes using the size of the next send.
    fn ordinary_relay_order(
        &self,
        hops: &[[u8; 32]],
        destination: &[u8; 32],
        _wire_bytes: usize,
    ) -> RelayOrder {
        self.unpressured_relay_alternative(hops, destination)
            .map(|fallback| RelayOrder::new(fallback, false))
            .unwrap_or_default()
    }

    /// Read-only endpoint readiness; never opens a connection or changes a
    /// remote service policy. Unsupported retains legacy route compatibility.
    fn local_datagram_channel_state(
        &self,
        _peer_id: &[u8; 32],
        _local_lane: u8,
    ) -> LocalDatagramChannelState {
        LocalDatagramChannelState::Unsupported
    }

    /// Local IPC may request preparation without submitting user packets.
    fn supports_local_datagram_preparation(&self) -> bool {
        false
    }

    fn prepare_local_datagram_channel(
        &self,
        _peer_id: &[u8; 32],
        _local_lane: u8,
        _refresh: bool,
    ) -> LocalDatagramChannelState {
        LocalDatagramChannelState::Unsupported
    }

    /// Local IPC capability only; relays never receive the work boundary.
    fn supports_local_lossy_work(&self) -> bool {
        false
    }

    fn send_local_lossy_work(
        &self,
        _peer_id: &[u8; 32],
        _priority: u8,
        _bytes: Vec<u8>,
        _cell: local_lossy_work::LocalLossyCell,
    ) -> bool {
        false
    }

    /// Whether fresh local source observations can reach admission state.
    fn supports_local_source_feedback(&self) -> bool {
        false
    }

    /// Called only after local IPC ownership/freshness validation. Restrains
    /// this endpoint's sources; never changes ordinary transit or wire flags.
    fn note_local_source_feedback(&self, _pressured: bool, _now: std::time::Instant) -> bool {
        false
    }

    fn supports_local_source_recovery_probe(&self) -> bool {
        false
    }

    /// A corroborated audio reserve permits a small local lossy trial only.
    fn note_local_source_recovery_probe(
        &self,
        _sampled_at: std::time::Instant,
        _received_at: std::time::Instant,
    ) -> bool {
        false
    }

    /// Whether negotiated local growth holds reach this endpoint's admission.
    fn supports_local_source_growth_hold(&self) -> bool {
        false
    }

    /// Current local health with an original bounded hold deadline. Receipt
    /// freezes the achieved ramp; sampling time bounds freshness. Never forwarded.
    fn note_local_source_growth_hold(
        &self,
        _sampled_at: std::time::Instant,
        _until: std::time::Instant,
        _received_at: std::time::Instant,
    ) -> bool {
        false
    }

    /// Origin packetization advice while this endpoint has an active primary.
    /// Never applied to transit or carried on the wire. None keeps canonical
    /// segmentation; callers retain the protocol's transfer/chunk bounds.
    fn local_source_segment_data_bytes(&self) -> Option<usize> {
        None
    }

    /// Current endpoint-local generic datagram transport readiness. Legacy
    /// implementations retain ordered fallback. Never a remote service hint.
    fn has_datagram_transport(&self, _peer_id: &[u8; 32]) -> bool {
        false
    }

    /// A usable link whose peer negotiated neutral Delivery::Forward cells.
    /// Generic QUIC alone does not imply this frame can avoid the ordered
    /// writer. Unknown/legacy adapters conservatively retain route order.
    fn has_neutral_forward_datagram_transport(&self, _peer_id: &[u8; 32]) -> bool {
        false
    }

    /// Send `bytes` to a single registered peer at `priority`. Returns
    /// `false` if the peer is not registered or its channel is closed/full.
    fn send_to(&self, peer_id: &[u8; 32], priority: u8, bytes: Vec<u8>) -> bool;

    /// Endpoint-local expiration only. Implementations without preservation
    /// decline rather than silently enqueue stale work. No wire TTL changes.
    fn send_to_before(
        &self,
        _peer_id: &[u8; 32],
        _priority: u8,
        _bytes: Vec<u8>,
        _expires_at: std::time::Instant,
    ) -> bool {
        false
    }

    fn send_to_peer_or_identity_before(
        &self,
        dst: &[u8; 32],
        priority: u8,
        bytes: Vec<u8>,
        expires_at: std::time::Instant,
    ) -> bool {
        let devices = self.devices_of(dst);
        let Some((last, rest)) = devices.split_last() else {
            return self.send_to_before(dst, priority, bytes, expires_at);
        };
        let mut sent = false;
        for device in rest {
            sent |= self.send_to_before(device, priority, bytes.clone(), expires_at);
        }
        sent | self.send_to_before(last, priority, bytes, expires_at)
    }

    /// Admit a trusted endpoint source with ingress backpressure. The caller
    /// bounds its wait; transit forwarding must keep the ordinary try-send.
    /// The selector stays local and does not change the encoded wire header.
    fn send_local_source_to<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        local_lane: u8,
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move { self.send_to(peer_id, local_lane, bytes) })
    }

    /// Admit an endpoint-owned reliable byte-stream frame with backpressure.
    /// Production implementations retain a bounded local credit until the
    /// scheduler consumes the frame; relay traffic must not use this API.
    fn send_reliable_to<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move { self.send_to(peer_id, 3, bytes) })
    }

    /// Await reliable admission while carrying the source's existing deadline.
    fn send_reliable_to_before<'a>(
        &'a self,
        peer_id: &'a [u8; 32],
        bytes: Vec<u8>,
        expires_at: std::time::Instant,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        if std::time::Instant::now() >= expires_at {
            return Box::pin(async { false });
        }
        self.send_reliable_to(peer_id, bytes)
    }

    /// Fan `bytes` out to every registered session at `priority`. Closed
    /// channels are evicted; full channels drop the frame.
    fn send_to_all_with_priority(&self, priority: u8, bytes: Arc<[u8]>);

    /// Convenience: `send_to_all_with_priority(INTERACTIVE, bytes)` —
    /// matches the historical default behaviour of `SessionTxRegistry::send_to_all`.
    fn send_to_all(&self, bytes: Arc<[u8]>) {
        // Constant kept here so consumers don't have to import veil-proto
        // just to call this method. Mirrors `proto::header::priority::INTERACTIVE`.
        const INTERACTIVE: u8 = 1;
        self.send_to_all_with_priority(INTERACTIVE, bytes);
    }

    /// Snapshot of the node_ids of every currently-registered (live) session.
    /// Used by veil-pex (random-walk seed selection, response routing) and
    /// available for any future module that needs to enumerate connected
    /// peers without importing veilcore's `SessionTxRegistry` concretely.
    fn active_node_ids(&self) -> Vec<[u8; 32]>;

    /// Whether this device currently has a live TX registration. Route
    /// selection can check one device without listing all connected peers.
    fn has_active_session(&self, peer: &[u8; 32]) -> bool {
        self.active_node_ids().contains(peer)
    }

    /// Endpoint-local witness for newly admitted first-hop sessions. An
    /// adapter without a registration registry can leave this unspecified.
    fn latest_tx_registration(&self) -> Option<u64> {
        None
    }

    /// Live sessions belonging to the IDENTITY `identity`, as device node_ids.
    ///
    /// A sovereign peer holds ONE identity and one or more devices. The
    /// handshake proves the DEVICE key, so that is what a session is
    /// registered under — while an application addresses a CONTACT, and a
    /// contact is published as an identity. Nothing bridged the two on the
    /// send path: a live direct session to someone's phone could not be found
    /// by the only name that person had ever handed out. Measured on the stand
    /// 2026-09-19: direct LAN session `state=active`, `admitted=true`, and the
    /// message still deposited in the mailbox to wait out a 301 s poll.
    ///
    /// EMPTY IS THE HONEST DEFAULT, and it means "I cannot answer this", not
    /// "there are none": an implementation with no identity index (the test
    /// doubles, the routed-frame wrapper) keeps the pre-existing behaviour
    /// rather than silently claiming a peer is offline. Empty is also the
    /// correct answer for a `identity` that is really a device id — devices do
    /// not contain devices — which is what makes [`Self::send_to_peer_or_identity`]
    /// safe to call on either kind of address.
    fn devices_of(&self, _identity: &[u8; 32]) -> Vec<[u8; 32]> {
        Vec::new()
    }

    /// Admit a typed direct application chunk only on the exact sender whose
    /// authenticated handshake advertised its decoder. Capture that sender
    /// before awaiting credit; a reconnect must not lend the old capability
    /// to a replacement session. Unknown adapters safely decline.
    fn send_direct_app_chunk_to<'a>(
        &'a self,
        _peer_id: &'a [u8; 32],
        _bytes: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async { false })
    }

    /// Send `bytes` to `dst`, which may name either a device or an identity.
    ///
    /// Resolution first, because it is the cheap one: `devices_of` is an O(1)
    /// index probe that returns empty for a device id, so an ordinary
    /// device-addressed send pays one HashMap lookup and takes the same path
    /// it always did. Only an address that IS an identity with live devices
    /// takes the fan-out branch.
    ///
    /// SENDS TO EVERY DEVICE, not to a chosen one. An identity's devices are
    /// separate app instances and each is meant to receive; picking one would
    /// deliver a message to a person's laptop and not their phone. Returns
    /// whether ANY device accepted the frame — one device with a full queue
    /// must not report the whole send as failed.
    fn send_to_peer_or_identity(&self, dst: &[u8; 32], priority: u8, bytes: Vec<u8>) -> bool {
        let devices = self.devices_of(dst);
        let Some((last, rest)) = devices.split_last() else {
            return self.send_to(dst, priority, bytes);
        };
        let mut delivered = false;
        for device in rest {
            // `|=`, not `||`: every device is offered the frame. Short-circuit
            // would stop at the first one that took it.
            delivered |= self.send_to(device, priority, bytes.clone());
        }
        delivered | self.send_to(last, priority, bytes)
    }
}

// ── MlKemEkResolver — reactive cold-start ML-KEM-768 EK fetch ─────────────────
//
// Epic 486.1 slice 3 (audit batch 2026-05-23): closes the "no ML-KEM key →
// silent drop" gap when an IPC client sends a datagram to a peer that the
// daemon has not yet handshaked with.  Pre-fix the daemon-side
// `peer_mlkem_keys` cache populated **only** at handshake completion (see
// `peer_handshake.rs`); cold-start relay-routed sends would hit the
// "no recipient_ek" branch in `handle_ipc_send` and return `NO_E2E_KEY`.
//
// This trait lets the IPC layer trigger a reactive **DHT lookup** of the
// peer's `MlKemKeyCert` (already published at startup by every sovereign
// identity per Epic 462.12) without taking a direct dependency on
// veil-node-runtime from veil-ipc.  The IPC layer holds an `Option<
// Arc<dyn MlKemEkResolver>>`; production wireup hands it the runtime-side
// `DhtMlKemEkResolver` from service_tasks.rs.
//
// ## API contract
//
// `resolve_ek` walks the DHT to fetch + verify the recipient's current
// ML-KEM-768 EK.  Steps the implementor performs:
//
// 1. Recursive-get the peer's `IdentityDocument` (verified chain).
// 2. Recursive-get the peer's `InstanceRegistry`; pick a recent-active
//    instance by `last_seen_unix_ms`.
// 3. Recursive-get the matching `MlKemKeyCert` at
//    `MlKemKeyCert::dht_key(node_id, instance_id)`.
// 4. Verify the cert chain via `verify_mlkem_cert(cert, doc, now)`.
// 5. Return `cert.mlkem_pubkey` (1184 bytes) or `None`.
//
// `None` masks every failure mode (missing record, sig invalid, decode
// error, network timeout) — callers fall back to "no E2E key" semantics
// identically.  Diagnostic detail belongs in the implementor's logging
// path, not in the trait surface.
//
// ## Why `Pin<Box<dyn Future>>` rather than `async fn`
//
// veil-types is a Tier-0 leaf crate with zero async deps.  Adding the
// `async-trait` macro crate would invert the layering.  This shape
// matches the existing `BroadcastFn` trait in `veil-transport::rotation`
// (also for the same reason) and keeps the trait object-safe.
/// A bounded caller may await the verified certificates of one identity's devices.
pub type DeviceCertsFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Vec<([u8; 32], VerifiedPeerCert)>> + Send + 'a>,
>;

/// Aggregate local resolver failure counters. No destination identifiers,
/// timestamps, key material or per-peer state crosses this interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyLookupFailureCounts {
    pub document: u32,
    pub registry: u32,
    pub certificate: u32,
    pub expired: u32,
    pub authorization: u32,
    pub negative_cache: u32,
}

impl KeyLookupFailureCounts {
    pub fn values(self) -> [u32; 6] {
        [
            self.document,
            self.registry,
            self.certificate,
            self.expired,
            self.authorization,
            self.negative_cache,
        ]
    }
}

pub type CertificateTimeFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Option<std::ops::RangeInclusive<u64>>> + Send + 'a>,
>;

pub trait MlKemEkResolver: Send + Sync {
    /// Time for certificate authorization only. With a configured witness
    /// source a cache miss carries no authority to use the host clock.
    fn cached_certificate_time(&self, local_unix: u64) -> Option<std::ops::RangeInclusive<u64>> {
        Some(local_unix..=local_unix)
    }

    /// Refresh the witness cache on demand for a reliable send.
    fn refresh_certificate_time(&self, local_unix: u64) -> CertificateTimeFuture<'_> {
        let time = self.cached_certificate_time(local_unix);
        Box::pin(async move { time })
    }

    /// Optional lifetime counters of this resolver, not the outcome of the
    /// current send. Concurrent lookups may contribute to the snapshot.
    fn key_lookup_failure_counts(&self) -> Option<KeyLookupFailureCounts> {
        None
    }
    /// A unique delegated identity hint from previously verified local documents.
    /// This alone grants no membership or encryption key: the caller must
    /// resolve current certificates and match the exact physical device.
    fn identity_hint_for_device(&self, _device: &[u8; 32]) -> Option<[u8; 32]> {
        None
    }

    /// Resolve from already-local, cryptographically verified records only.
    ///
    /// Latency-critical best-effort traffic can use this before starting the
    /// full multi-replica DHT freshness walk. A stale-but-still-valid key can
    /// only make that copy undecryptable; it cannot expose or forge payloads.
    /// Implementations without a local cache keep the conservative miss.
    fn resolve_ek_cached(&self, target_node_id: [u8; 32]) -> Option<Vec<u8>> {
        Some(self.resolve_cert_cached(target_node_id)?.mlkem_ek)
    }

    /// Reactively fetch + verify the recipient's ML-KEM-768 encapsulation
    /// key from the DHT.  Returns `None` on any failure (no document, no
    /// instance, no cert, signature invalid, timeout).  Callers should
    /// treat `None` the same as "key not cached" — i.e. drop the
    /// outbound frame with the usual `NO_E2E_KEY` error.
    fn resolve_ek(
        &self,
        target_node_id: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send + '_>> {
        Box::pin(async move { Some(self.resolve_cert(target_node_id).await?.mlkem_ek) })
    }

    /// The **whole** verified certificate, local records only.
    ///
    /// See [`resolve_cert`](Self::resolve_cert). Implementations without a
    /// local cache keep the conservative miss.
    fn resolve_cert_cached(&self, _target_node_id: [u8; 32]) -> Option<VerifiedPeerCert> {
        None
    }

    /// Active devices from a locally verified identity document and registry,
    /// paired with each device's own verified certificate. Never performs a
    /// network lookup. A single identity-wide certificate cannot describe a
    /// multi-device recipient of latency-critical call control.
    fn resolve_device_certs_cached(
        &self,
        _target_node_id: [u8; 32],
    ) -> Vec<([u8; 32], VerifiedPeerCert)> {
        Vec::new()
    }

    /// Fill missing device certificates for an identity. The caller must bound
    /// network work; implementations without a directory retain cached behavior.
    fn resolve_device_certs(&self, target: [u8; 32]) -> DeviceCertsFuture<'_> {
        Box::pin(async move { self.resolve_device_certs_cached(target) })
    }

    /// The certificate of ONE NAMED DEVICE of the recipient, local records
    /// only. See [`resolve_cert_for_instance`](Self::resolve_cert_for_instance).
    /// Implementations without a local cache keep the conservative miss.
    fn resolve_cert_for_instance_cached(
        &self,
        _target_node_id: [u8; 32],
        _instance_id: [u8; 16],
    ) -> Option<VerifiedPeerCert> {
        None
    }

    /// Reactively fetch + verify the certificate of one named device of the
    /// recipient — `(node_id, instance_id)`, not just `node_id`.
    ///
    /// [`resolve_cert`](Self::resolve_cert) answers "the identity's
    /// certificate", and for a multi-device identity that question has no one
    /// answer: the resolver picks a registry row by a freshness field every
    /// device publishes as zero, so the pick is whichever row the iterator
    /// happened to end on. A caller that already KNOWS which device it is
    /// talking to — a live session's verified identity proof names the far
    /// instance — must ask for that device by name, or it seals to one device
    /// and delivers to another and neither end can tell.
    ///
    /// Returns `None` when that device's certificate cannot be resolved or
    /// verified; callers fall back to the singular resolve, which is exact for
    /// the single-instance peers that are the overwhelming common case.
    fn resolve_cert_for_instance(
        &self,
        target_node_id: [u8; 32],
        instance_id: [u8; 16],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<VerifiedPeerCert>> + Send + '_>>
    {
        // Derived default so existing implementations (test fakes, minimal
        // setups) keep compiling: the singular answer, kept only when it
        // already names the requested device. A mismatch is a miss, never a
        // silent substitution — substituting is the exact defect the targeted
        // surface exists to fix.
        Box::pin(async move {
            self.resolve_cert(target_node_id)
                .await
                .filter(|c| c.instance_id == instance_id)
        })
    }

    /// Reactively fetch + verify the recipient's **whole** certificate.
    ///
    /// This, not [`resolve_ek`](Self::resolve_ek), is the primitive: the two
    /// EK-shaped methods above are derived from it, so there is exactly one
    /// resolution and verification path and no way for the two to disagree
    /// about what a peer published.
    ///
    /// The EK-only surface was enough while a message was one encapsulation to
    /// a published key. Key *agreement* needs three more fields that shape
    /// alone discards: the ratchet Diffie-Hellman key (the one that
    /// authenticates — an encapsulation key authenticates nobody), the
    /// instance id (which device of the recipient's, and part of both the
    /// PQXDH transcript binding and the conversation key), and the node id the
    /// certificate was actually verified for. Reaching back to unverified wire
    /// bytes for any of them would undo the verification this returns.
    fn resolve_cert(
        &self,
        target_node_id: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<VerifiedPeerCert>> + Send + '_>>;
}

/// A peer's signature-verified per-device certificate, as far as anything
/// outside `veil-identity` needs to know it.
///
/// The restatement exists because `veil-types` is a Tier-0 leaf crate and
/// `veil_identity::mlkem_fanout::VerifiedMlkemCert` lives four tiers up; the
/// resolver implementation converts. Nothing here is a claim — every field was
/// read out of bytes whose signature chain to the peer's identity document was
/// checked before this value was constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPeerCert {
    /// The node the certificate was verified for.
    pub node_id: [u8; 32],
    /// Which of that node's devices published it.
    pub instance_id: [u8; 16],
    /// ML-KEM-768 encapsulation key (1184 bytes). Confidentiality only.
    pub mlkem_ek: Vec<u8>,
    /// Rotating device X25519 public key — the half that authenticates.
    ///
    /// All-zero means the peer published a certificate without one, which the
    /// verifier refuses, so a value that reaches here is a usable key.
    pub ratchet_x25519_pk: [u8; 32],
    /// Monotonic rotation counter, for choosing between replicas.
    pub cert_version: u64,
    /// Earliest instant covered by the certificate and its delegation.
    pub valid_from_unix: u64,
    /// When the certificate this row was built from stops vouching for the
    /// key — already clipped to the delegation and document behind it.
    ///
    /// Travels WITH the row for the reason the same stamp travels with a
    /// remembered device key: verification happens once, and everything after
    /// it reads a cache. Without the stamp a conversation could only record
    /// that a peer had been proven, never for how long, and a revoked device
    /// kept its standing until the process ended (report17 V17-H1/H2).
    pub valid_until_unix: u64,
}

/// Names the device at the far end of the live direct session to a peer
/// identity, when there is one and its handshake proved which device it is.
///
/// A session is keyed by the peer's IDENTITY address — every device of that
/// identity answers to the same 32 bytes — so "a session to `node_id`" always
/// terminates at exactly one device: whichever one rendezvous happened to
/// resolve. The handshake's identity proof carries that device's id, and this
/// trait is how a send path that must key material to a device (the ratchet
/// seal) asks for it without importing the session registry concretely.
///
/// `None` means "no live session" or "the session's handshake proved no
/// sovereign identity" (a legacy peer) — callers keep their singular,
/// identity-addressed behaviour for both.
pub trait SessionInstanceLookup: Send + Sync {
    /// Recheck an already authenticated application recipient against current
    /// authorization. This never authenticates a new pairing. Minimal/legacy
    /// adapters have no document fence and retain their existing behavior.
    fn application_device_allowed(&self, _identity: &[u8; 32], _device: &[u8; 32]) -> bool {
        true
    }

    /// The live authenticated session advertised the typed direct chunk decoder.
    /// Never infer this from cached discovery records or transport type.
    fn supports_direct_app_chunks(&self, _peer_node_id: &[u8; 32]) -> bool {
        false
    }

    fn session_instance(&self, peer_node_id: &[u8; 32]) -> Option<[u8; 16]>;

    /// BOTH names the handshake proved for the far end of this session: the
    /// IDENTITY it belongs to and the DEVICE it terminates at.
    ///
    /// A send names a transport destination, which may be either — a contact
    /// is published as an identity, a sibling is addressed as a device. A
    /// CERTIFICATE, though, is only ever published under the identity, at
    /// `dht_key(identity, instance_id)`. Resolving one under whatever the send
    /// happened to name therefore computes a key nobody ever wrote to the
    /// moment the two differ, which is exactly the multi-device case. The same
    /// correction was already made for our own devices in the offline seal;
    /// this is the live path's half of it.
    ///
    /// `None` when no session exists, or when one exists from a handshake that
    /// proved no identity — a legacy peer. Callers then key on what the send
    /// named, which is today's behaviour and exact for a single-device peer,
    /// where the identity and the device are the same value.
    fn session_pairing(&self, _peer_node_id: &[u8; 32]) -> Option<SessionPairing> {
        None
    }

    /// The same pair for one of OUR OWN devices, from our own signed document
    /// and instance registry rather than from a live session.
    ///
    /// Without a session, [`Self::session_pairing`] has nothing to say, and a
    /// sibling addressed by its device id was sealed to a conversation keyed
    /// by that device id — while every frame the sibling sends back arrives
    /// under the IDENTITY and opens a conversation keyed by that. Two
    /// conversations where there should be one, and the first never turns:
    /// measured on a two-device stand (2026-09-23) as a sending chain at
    /// 26 240 beside a live one at 7. Our own devices need no network to be
    /// named: the document that delegates them is already ours.
    ///
    /// `None` for anyone who is not one of our devices, and whenever the
    /// document and registry do not map the device to exactly one instance.
    fn own_device_pairing(&self, _device_id: &[u8; 32]) -> Option<SessionPairing> {
        None
    }
}

/// The identity/device pair a live session proved. See
/// [`SessionInstanceLookup::session_pairing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPairing {
    /// The identity the far end proved it belongs to — what a certificate is
    /// published under.
    pub identity: [u8; 32],
    /// Which of that identity's devices this session ends at.
    pub instance: [u8; 16],
}

/// Reactively resolve a node's relay X25519 KEM public key by `node_id` over
/// the DHT (fetch + verify its signed `RelayKeyRecord` against its
/// `IdentityDocument`). Returns `None` on any failure (no record, no document,
/// signature invalid, expired, timeout). Lets an OFFLINE receiver advertise an
/// always-on third-party relay as its mailbox host — and a sender seal an
/// anonymous deposit to it — knowing only that relay's `node_id`.
pub trait RelayKeyResolver: Send + Sync {
    fn resolve_relay_x25519(
        &self,
        target_node_id: [u8; 32],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<ResolvedRelayKey>> + Send + '_>>;
}

/// A peer's relay X25519 key, and when it stops being theirs.
///
/// The key travelled alone, so whoever received it could only assume it stays
/// good — and the rendezvous ad built from it is valid for up to thirty days.
/// A key resolved shortly before an expiry or a revocation was therefore
/// advertised long past both: the old private key goes on reading deposits, or
/// a rotation turns the ad into a black hole nobody can reach (report17
/// V17-M1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedRelayKey {
    /// The verified 32-byte X25519 relay KEM key.
    pub pk: [u8; 32],
    /// The end of the window the verifier computed: the record's own, clipped
    /// to the signing subkey's and the document's.
    pub valid_until_unix: u64,
}

// ── AnonOnionSender — authenticated anonymous send over rendezvous ────────────
//
// Lets the IPC layer originate an authenticated anonymous onion send
// (`anonymous_authenticated` flag) without depending on veil-node-runtime: the
// runtime implements this trait and is injected as `Option<&dyn AnonOnionSender>`
// on the send context, exactly like `MlKemEkResolver`. The implementation
// resolves the recipient's RendezvousAd, signs + fragments an `AuthAppDeliver`,
// and onion-routes it to the rendezvous relay.

/// Local (pre-transmit) failure reasons for an authenticated anonymous send.
/// All map to an IPC `AppSendFailed` error code; once the cell is on the wire
/// the result is always `Ok` (fire-and-forget, no end-to-end ACK).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnonOnionSendError {
    /// No sovereign identity loaded — cannot sign.
    NoIdentity,
    /// No valid RendezvousAd for the recipient (it hasn't opted in to receiving,
    /// or its ad is unresolvable / stale).
    NoRendezvous,
    /// Could not build a circuit (insufficient relay candidates).
    NoRelays,
    /// Message exceeds the authenticated-send size ceiling.
    PayloadTooLarge,
}

/// Originates an authenticated anonymous onion send to a recipient over the
/// rendezvous transport. Implemented by the node runtime; consumed by the IPC
/// send handler.
pub trait AnonOnionSender: Send + Sync {
    /// Send `data` to `(receiver_node_id, app_id, endpoint_id)` as an
    /// authenticated anonymous message. The recipient cryptographically verifies
    /// the sender; no relay learns the sender's location. The circuit length is
    /// the implementation's configured default. Errors are local/pre-transmit.
    fn send_authenticated<'a>(
        &'a self,
        receiver_node_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Endpoint-only queue choice. Legacy implementations retain anonymous routing.
    fn send_authenticated_on_local_lane<'a>(
        &'a self,
        local_lane: u8,
        receiver_node_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: &'a [u8],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    > {
        let _ = local_lane;
        self.send_authenticated(receiver_node_id, app_id, endpoint_id, data)
    }

    /// Like [`Self::send_authenticated`], but additionally attach a one-time
    /// reply block addressed to `(reply_app_id, reply_endpoint_id)` on this node
    /// — letting the recipient reply WITHOUT either side publishing a public
    /// rendezvous ad (no presence leak). The reply path is registered
    /// R-locally under a fresh cookie inside the implementation.
    fn send_authenticated_with_reply<'a>(
        &'a self,
        receiver_node_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: &'a [u8],
        reply_app_id: [u8; 32],
        reply_endpoint_id: u32,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Like [`Self::send_authenticated_with_reply`], but the caller GIVES the
    /// target's `(target_node_id, target_x25519_pk)` directly (a known mailbox
    /// relay), so the implementation routes a source-routed onion straight to it
    /// with NO rendezvous-ad resolve (eliminates the flaky self-resolve that
    /// returns `NoRendezvous`). Still authenticated — the relay verifies the
    /// sender. The circuit length is the implementation's configured default.
    ///
    /// `reply` is `Some((reply_app_id, reply_endpoint_id))` when the caller
    /// wants an answer: an ephemeral one-time reply circuit is built and a reply
    /// block addressed there is attached, so the relay can answer WITHOUT either
    /// side publishing a public ad. `None` skips the circuit entirely — for a
    /// send the target never answers (the mailbox ACK), where building one costs
    /// a full circuit per relay and carries nothing back.
    #[allow(clippy::too_many_arguments)]
    fn send_authenticated_direct_with_reply<'a>(
        &'a self,
        target_node_id: [u8; 32],
        target_x25519_pk: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: &'a [u8],
        reply: Option<([u8; 32], u32)>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Reply to an earlier authenticated message via the opaque `reply_id` the
    /// recipient app received with it. The implementation sends back over the
    /// original sender's rendezvous path. `src_app_id` is the replying app; it
    /// must own the reply block (diff-audit D3) or the reply is rejected.
    /// `NoRendezvous` means the id is unknown, not owned by `src_app_id`, or
    /// expired.
    fn send_reply<'a>(
        &'a self,
        reply_id: u64,
        data: &'a [u8],
        src_app_id: [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Register this node as a LOCATION-anonymous service over an onion circuit
    /// (the IPC/FFI entry point, complementing the `[anonymity].onion_service`
    /// config flag): pick relays, build the circuit, publish the ad. `hop_count`
    /// is clamped to ≥ 2. Errors are local/pre-transmit (e.g. `NoRelays`).
    fn register_onion_service<'a>(
        &'a self,
        hop_count: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Register a PLAIN rendezvous-publisher entry (the app-IPC entry point for
    /// mailbox-by-discovery): the maintenance tick signs + publishes a v5
    /// `RendezvousAd` under THIS node's real id at the receiver's rendezvous
    /// slot, advertising the relay's KEM key (`relay_kem_algo` / `relay_kem_pk`,
    /// `algo = 0` X25519) so a sender resolving the ad can anonymously deposit a
    /// mailbox PUT at `rendezvous_node_id`. Replaces any existing entry with the
    /// same `(rendezvous_node_id, auth_cookie)`. Empty `relay_kem_pk` advertises
    /// no key. Local + infallible — just records the entry.
    ///
    /// `relay_kem_valid_until_unix` is when the relay key stops being that
    /// relay's, as the resolver reported it; the published ad's validity is
    /// clipped to it. `0` means "not known" and leaves the ad on its own
    /// window (report17 V17-M1).
    ///
    /// Returns whether the node actually holds a publisher slot for it. A node
    /// publishes a bounded number of rendezvous ads; the registry used to
    /// accept every registration and publish only the first few, so a caller
    /// past that point was told its mailbox was live when nothing ever signed
    /// it (report17 V17-M6).
    fn register_rendezvous_publisher(
        &self,
        rendezvous_node_id: [u8; 32],
        auth_cookie: [u8; 16],
        validity_window_secs: u64,
        relay_kem_algo: u8,
        relay_kem_pk: Vec<u8>,
        relay_kem_valid_until_unix: u64,
    ) -> bool;

    /// Send `data` to a LOCATION-anonymous service addressed by its Ed25519
    /// IDENTITY key (the unlinkable analogue of [`Self::send_authenticated`],
    /// which addresses by node_id). Resolves the service's per-period BLINDED
    /// descriptor — a DHT enumerator who doesn't know the identity cannot find
    /// or read it — decrypts it, and routes over the onion. `NoRendezvous` means
    /// no resolvable/decryptable descriptor for that identity.
    fn send_to_onion_service<'a>(
        &'a self,
        service_identity_vk: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        data: &'a [u8],
        hop_count: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// Like [`Self::send_to_onion_service`] but UNAUTHENTICATED: the service
    /// receives the message with `src_node_id = [0; 32]` and never learns the
    /// sender. `src_app_id` rides inside the sealed payload for the service's
    /// app-level routing only. No sovereign identity is required.
    fn send_to_onion_service_anonymous<'a>(
        &'a self,
        service_identity_vk: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        src_app_id: [u8; 32],
        data: &'a [u8],
        hop_count: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;

    /// DIRECT (non-rendezvous) sender-anonymous send to a KNOWN peer addressed by
    /// its `(target_node_id, target_x25519_pk)`. The source-routed onion hides the
    /// sender's location from every relay; the receiver sees `src_node_id =
    /// [0;32]` (never learns who sent it). For reaching a peer whose transport
    /// address + anonymity x25519 the caller already knows — NOT a
    /// location-anonymous service (use the onion-service paths for those). No
    /// sovereign identity required. Errors are local/pre-transmit.
    #[allow(clippy::too_many_arguments)]
    fn send_anonymous_direct<'a>(
        &'a self,
        target_node_id: [u8; 32],
        target_x25519_pk: [u8; 32],
        target_app_id: [u8; 32],
        target_endpoint_id: u32,
        src_app_id: [u8; 32],
        data: &'a [u8],
        hop_count: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<(), AnonOnionSendError>> + Send + 'a>,
    >;
}

// ── Wire-format constants shared by proto + crypto ────────────────────────────
//
// These three constants are consumed by *both* `proto::*` (encode/decode) and
// `crypto::*` (signing / KEM input validation). Hosting them here lets the
// crypto layer reach them without depending on `proto`, breaking the
// crypto → proto direction.

/// 32-byte cryptographic node identifier — `BLAKE3(pubkey)` of the
/// peer's identity key. Used as the wire-format addressing primitive
/// throughout the veil (DHT keying, routing, ban records, etc.).
///
/// Transparent alias for `[u8; 32]`. Strong-typed wrappers (`NodeId`
/// newtype in `veilcore::cfg::model`) build on top for compile-time
/// distinction between peer-id vs link-id vs raw hash. Use this alias
/// when the slot specifically means a node-identity wire byte sequence
/// — not for content_id / session_id / nonce / other 32-byte tokens
/// that share the wire shape but carry different semantics.
pub type NodeIdBytes = [u8; 32];

/// Wire-byte tag for ML-KEM-768 prekeys (`PrekeyBundle::algo` and
/// `MlkemCert::mlkem_algo`). Currently the only KEM the runtime supports.
pub const ALGO_ML_KEM_768: u8 = 1;

/// Encapsulation-key length in bytes for [`ALGO_ML_KEM_768`]. Used by
/// proto length checks and by `crypto::x3dh` input validation.
pub const ML_KEM_768_EK_LEN: usize = 1184;

/// Domain-separation prefix for delegation/sub-key certificate
/// signatures (the `certify_subkey` flow). Both the wire-format
/// encoder (`proto::identity_document`) and the signing helper
/// (`crypto::identity::sign_certify`) prepend this byte string before
/// the structured payload. Must NEVER change without wire-break bump.
pub const CERTIFY_CONTEXT: &[u8] = b"veil.certify.v1";

/// Role bits for `CapabilitiesPayload::roles_supported` (c moved here
/// so [`NodeRole::to_role_bits`] is self-contained, freeing proto from
/// reverse-importing cfg::NodeRole).
pub mod role_bits {
    /// Leaf node — no relay, no DHT.
    pub const LEAF: u8 = 1 << 0;
    /// Core node — full DHT participant, relay, forwarding.
    pub const CORE: u8 = 1 << 3;
}

/// Role this node plays in the veil network.
///
/// Exactly one role per running instance. The binary supports all roles.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NodeRole {
    /// Weak/mobile node; does not participate in DHT, works via core nodes.
    Leaf,
    /// Full participant: DHT (K=40), relay/forwarding, PoW≥24.
    /// Gateway and mesh-bridge features controlled by config flags.
    #[default]
    Core,
}

impl NodeRole {
    /// Convert to the bitset representation used in `CapabilitiesPayload`.
    pub fn to_role_bits(self) -> u8 {
        match self {
            NodeRole::Leaf => role_bits::LEAF,
            NodeRole::Core => role_bits::CORE,
        }
    }
}

impl std::fmt::Display for NodeRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodeRole::Leaf => f.write_str("leaf"),
            NodeRole::Core => f.write_str("core"),
        }
    }
}

impl std::str::FromStr for NodeRole {
    type Err = ParseEnumError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "leaf" => Ok(NodeRole::Leaf),
            "core" => Ok(NodeRole::Core),
            _ => Err(ParseEnumError::new("node role", value)),
        }
    }
}

/// (Layer 2): who is allowed to learn this node's listen
/// transports via `RouteRequest`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryMode {
    /// Default: anyone may probe. PoW-gated when `abuse.pow_min_difficulty > 0`.
    #[default]
    Public,
    /// Only respond to peers already present in `peer_pubkeys` (i.e.
    /// previously handshaked / pre-paired).
    ContactsOnly,
    /// Never disclose `transports` — `RouteResponse.relay_ids` only.
    IntroductionOnly,
}

impl DiscoveryMode {
    pub fn is_default(&self) -> bool {
        matches!(self, DiscoveryMode::Public)
    }
}

/// Default base64-encoded 4-byte zero nonce — used as the serde default for
/// `nonce` fields on `BootstrapPeer` and `IdentityConfig`. : lifted
/// from `cfg::model` to the Tier 0 layer so veil-bootstrap can reference
/// the same default without depending on cfg.
pub fn default_nonce_base64() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([0_u8; 4])
}

/// Update-mechanism configuration.
///
/// extraction: lifted from `cfg::model` to veil-types so
/// veil-update can consume it without depending on the cfg layer.
/// `cfg::model` re-exports for existing call sites.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct UpdateConfig {
    /// HTTPS URLs serving the operator's signed manifest. Multiple URLs
    /// across diverse providers defend against single-endpoint takedown
    ///
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_urls: Vec<String>,

    /// Hex-encoded public key the manifest must be signed by. MUST be set
    /// for the update mechanism to engage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_issuer_pk: Option<String>,

    /// File path where `InstalledVersionStore` records the `release_unix`
    /// of the currently-installed binary. Required for the apply path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_version_path: Option<std::path::PathBuf>,

    /// File path where the binary itself lives. Required for the apply
    /// path (atomic stage + rename target).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_path: Option<std::path::PathBuf>,

    /// When `Some(n)`, runtime spawns a periodic background task polling
    /// `manifest_urls` every `n` seconds. Hard-floor: 60 seconds.
    /// `None` disables auto-poll.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_interval_secs: Option<u64>,
}

impl UpdateConfig {
    pub fn is_default(c: &Self) -> bool {
        c.manifest_urls.is_empty()
            && c.expected_issuer_pk.is_none()
            && c.installed_version_path.is_none()
            && c.install_path.is_none()
            && c.check_interval_secs.is_none()
    }

    /// `true` when both `install_path` AND `installed_version_path` are set
    /// i.e. the apply path is fully configured.
    pub fn is_apply_enabled(&self) -> bool {
        self.is_check_enabled()
            && self.install_path.is_some()
            && self.installed_version_path.is_some()
    }

    /// `true` when both `expected_issuer_pk` and `manifest_urls` are set —
    /// minimum viable configuration for the check-only path.
    pub fn is_check_enabled(&self) -> bool {
        self.expected_issuer_pk.is_some() && !self.manifest_urls.is_empty()
    }
}

/// Output format for log lines. extraction: lifted from
/// `cfg::model` to veil-types so veil-observability can consume it
/// without depending on cfg.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-readable plain text: `[timestamp] LEVEL event message`.
    #[default]
    Text,
    /// Newline-delimited JSON objects.
    Json,
}

/// Log sink — stderr (default) or a file specified by `log_file` config.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LogsConfig {
    #[default]
    Stderr,
    File,
}

/// How the compile-time builtin seed list takes part in bootstrap.
///
/// The builtin seeds are the only entry points a stock binary knows, so when
/// they are blocked the node has nowhere to go. An operator's answer is to
/// name alternative, non-seed entry points — but under [`Auto`] listing even
/// one of them in `[[bootstrap_peers]]` turns the builtin seeds OFF, trading
/// one single point of failure for another. This knob is what lets a node
/// hold both sets at once.
///
/// [`Auto`]: BuiltinSeedPolicy::Auto
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinSeedPolicy {
    /// Builtin seeds are used ONLY when neither `peers` nor `bootstrap_peers`
    /// is configured — the historical behaviour, kept as the default so a
    /// devnet built with `debug_assertions` (where `builtin_seeds()` still
    /// returns the production list) does not start dialing production seeds
    /// the moment it configures its own peers.
    #[default]
    Auto,
    /// Builtin seeds are merged into the candidate set ALONGSIDE the
    /// configured peers. This is the setting for a node that wants
    /// alternative entry points without giving up the seeds.
    Always,
    /// Builtin seeds are never dialed. A build-feature-independent off
    /// switch for testnet deployments that must not touch production
    /// infrastructure even when built from a binary that has seeds compiled
    /// in.
    Never,
}

impl std::fmt::Display for LogsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stderr => f.write_str("stderr"),
            Self::File => f.write_str("file"),
        }
    }
}

impl std::str::FromStr for LogsConfig {
    type Err = ParseEnumError;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "stderr" => Ok(Self::Stderr),
            "file" => Ok(Self::File),
            _ => Err(ParseEnumError::new("logs config", value)),
        }
    }
}

impl std::fmt::Display for BuiltinSeedPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Always => f.write_str("always"),
            Self::Never => f.write_str("never"),
        }
    }
}

impl std::str::FromStr for BuiltinSeedPolicy {
    type Err = ParseEnumError;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "always" => Ok(Self::Always),
            "never" => Ok(Self::Never),
            _ => Err(ParseEnumError::new("builtin seed policy", value)),
        }
    }
}

/// Minimum severity level for log output.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug = 0,
    #[default]
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for LogLevel {
    type Err = ParseEnumError;
    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => Err(ParseEnumError::new("log_level", value)),
        }
    }
}

/// Metrics-server config (Prometheus scrape endpoint).
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// `Debug` is implemented manually (not derived) to redact `auth_token`
/// so an accidental `{:?}` on a config can't leak the metrics bearer token.
pub struct MetricsConfig {
    /// TCP bind URI (e.g. `tcp://127.0.0.1:9000`). **
    /// audit:** prefer a loopback bind for production. When binding to
    /// a non-loopback address (e.g. `0.0.0.0:9000`), `auth_token`
    /// SHOULD be set or the operator-provided firewall must restrict
    /// scrape sources — otherwise `/admin/state/dump` exposes role
    /// session counts, mailbox/dht state, ban counters to anyone who
    /// can reach the port.
    pub listen: String,
    /// Custom Prometheus path (default: `/metrics`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Optional bearer-auth token. When set, every request MUST carry
    /// `Authorization: Bearer <token>` (constant-time compared); other
    /// requests get a `401 Unauthorized`. When unset (default), all
    /// endpoints are unauthenticated — appropriate only for loopback
    /// binds or firewalled networks. audit closure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    /// Explicit opt-in to publish unauthenticated metrics on a non-
    /// loopback bind. Without this flag, a non-loopback `listen` with
    /// `auth_token = None` would be a security misconfiguration —
    /// `/admin/state/dump` exposes role / session / DHT / mailbox state
    /// to anyone who can reach the port. Default `false`: such a config
    /// causes node startup to fail with a `ValidationFailed` error so
    /// the operator notices.
    ///
    /// Set to `true` when the metrics port is firewalled / Tailscale-
    /// scoped / VPN-gated and the operator deliberately wants unauthenticated
    /// scrape (typical testnet / homelab pattern). Setting the flag
    /// without a meaningful network boundary is a documented self-foot-
    /// shoot path; the warn-log on startup tells the operator what just
    /// happened.
    #[serde(default, skip_serializing_if = "is_default_false")]
    pub allow_unauthenticated_remote_metrics: bool,
}

impl std::fmt::Debug for MetricsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsConfig")
            .field("listen", &self.listen)
            .field("path", &self.path)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            // ".." — omit/cover any remaining (and future) fields.
            .finish_non_exhaustive()
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_default_false(b: &bool) -> bool {
    !b
}

/// Private-veil-network configuration.
///
/// Two modes:
///
/// * **Public (default)** — current veil behaviour. Any node that can
///   reach a listening peer can attempt a handshake; per-peer
///   authentication (Ed25519 / Falcon-512) verifies identity but
///   does not gate membership. Ban decisions stay local (node operator
///   owns the policy for their own node).
///
/// * **Private** — handshake-time membership gate. Every member carries
///   a signed certificate from the network owner; peers reject handshake
///   from a node that doesn't present a valid cert for the same
///   `network_id`. Admin-signed ban records propagate via the DHT so
///   bans applied on any admin node take effect across the whole
///   network (mirrors VPN / private-veil semantics).
///
/// The asymmetry is deliberate: in public networks anyone can connect, so
/// remote-initiated bans would be a DoS vector (anyone signs a ban
/// against the local node → cascading exclusion). In private networks
/// the membership set is constrained by the owner's cert issuance, so
/// bans cannot originate from outside the network.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Membership mode. `"public"` (default) preserves the current
    /// open-network behaviour; `"private"` enables cert-gated handshake
    /// + DHT-propagated bans.
    #[serde(default)]
    pub mode: NetworkMode,

    /// Stable 32-byte network identifier. BLAKE3 of a human-readable
    /// network name OR a fresh random ID. Mandatory when `mode = private`.
    /// Carried in the membership cert and checked at handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,

    /// Base64-encoded public key of the network owner. Used to verify
    /// membership-cert signatures. Mandatory when `mode = private`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pubkey: Option<String>,

    /// Signature algorithm used by the owner key. Mandatory when
    /// `mode = private`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_algo: Option<SignatureAlgorithm>,

    /// Path on disk to this node's own membership certificate (signed
    /// by `owner_pubkey`). Loaded at startup and exchanged through the
    /// handshake TLV. Mandatory when `mode = private`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_cert: Option<String>,

    /// Allow-list of admin-cert subject `node_id` values (hex strings).
    /// Only certs with a matching `node_id` AND `admin = true` may
    /// publish ban records to the DHT-propagated ban list. Defense-in-
    /// depth: even if admin private key leaks, only listed node_ids
    /// can act as admins. Empty list (default) accepts any cert with
    /// `admin = true` flag set by the owner.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admin_node_ids: Vec<String>,
}

/// Network membership mode. See [`NetworkConfig`] for behaviour.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    /// Public network (default). Any peer can attempt handshake; bans
    /// stay local.
    #[default]
    Public,
    /// Private network. Handshake requires a valid membership cert;
    /// admin bans propagate via DHT.
    Private,
    /// Private network whose initial entry points must be configured by the operator.
    #[serde(rename = "private_configured")]
    PrivateConfigured,
}

impl NetworkMode {
    pub fn is_private(self) -> bool {
        matches!(self, Self::Private | Self::PrivateConfigured)
    }
}

/// Membership certificate issued by the network owner.
///
/// Format wire-versioned via [`MEMBERSHIP_CERT_VERSION`]. Body fields
/// are serialised in a fixed order for signature-stable canonical
/// encoding (matches the existing identity-cert pattern).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MembershipCert {
    /// Wire-format version. Must match [`MEMBERSHIP_CERT_VERSION`] on
    /// load — older or newer versions are rejected.
    pub version: u8,
    /// Network identifier this cert belongs to. Must match the local
    /// `[network].network_id` at handshake time.
    pub network_id: [u8; 32],
    /// Node identity (BLAKE3(pubkey)) that this cert authorises.
    /// The peer must prove ownership of the matching private key via
    /// the existing handshake signature exchange.
    pub member_node_id: [u8; 32],
    /// Unix seconds when the cert was signed by the owner.
    pub issued_at_unix: u64,
    /// Unix seconds after which the cert is invalid. Certs presenting
    /// `valid_until_unix <= now` are rejected during handshake.
    ///
    /// **Sentinel value `0` ⇒ no expiry** (cert is valid forever as long
    /// as the owner-signature still verifies). Operators wanting a
    /// long-lived service-key for a fleet member set this through
    /// `veil-cli network sign-member --no-expiry`. With `0`, the
    /// only revocation paths are (a) DHT-replicated ban-records and
    /// (b) rotating the network's `owner_pubkey` (re-issues all certs).
    pub valid_until_unix: u64,
    /// Admin flag — when true, this member may publish DHT-replicated
    /// ban records. False members can ONLY ban locally (matches the
    /// public-mode semantics).
    pub admin: bool,
    /// Owner signature algorithm.
    pub algo: SignatureAlgorithm,
    /// Owner signature over the canonical encoding of fields above.
    /// Verified against the local `[network].owner_pubkey` at handshake.
    #[serde(with = "base64_bytes")]
    pub owner_signature: Vec<u8>,
}

/// Wire-format version for [`MembershipCert`]. Bump on every breaking
/// schema change. Older versions in a live deployment must continue
/// to verify until everyone has rotated; do not reuse version numbers.
pub const MEMBERSHIP_CERT_VERSION: u8 = 1;

/// Admin-issued ban record for a private veil network. Replicated
/// via DHT under key `BLAKE3(network_id || ":bans:" || banned_node_id)`
/// so any private-network member can apply bans issued by an admin.
///
/// Verification chain:
/// 1. `admin_cert` is signed by the network owner (verified using the
///    local `[network].owner_pubkey`) and has `admin: true`.
/// 2. `BLAKE3(admin_pubkey) == admin_cert.member_node_id` — pubkey
///    matches the cert's identity binding.
/// 3. `admin_signature` (over the canonical body) verifies against
///    `admin_pubkey` using `admin_cert.algo`.
/// 4. Optional defense-in-depth: `admin_cert.member_node_id` is in the
///    operator-configured `[network].admin_node_ids` allowlist.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BanEntry {
    /// Wire-format version. Must match [`BAN_ENTRY_VERSION`].
    pub version: u8,
    /// Network this ban applies to. Must match local `[network].network_id`.
    pub network_id: [u8; 32],
    /// Node-id being banned (BLAKE3 of its pubkey).
    pub banned_node_id: [u8; 32],
    /// Free-form operator-supplied reason (truncated to 256 bytes
    /// before encoding). Carried inside the signed body so it can be
    /// audited but not altered.
    pub reason: String,
    /// Unix seconds when the admin issued the ban.
    pub issued_at_unix: u64,
    /// Admin node-id (derived from admin_pubkey). Convenience field —
    /// re-derived and checked at verification time.
    pub admin_node_id: [u8; 32],
    /// Bincode-blob of the admin's own membership cert (issued by
    /// network owner, `admin: true`). Embedded so anyone can verify
    /// the ban without prior knowledge of the admin set.
    #[serde(with = "base64_bytes")]
    pub admin_cert_blob: Vec<u8>,
    /// Admin's public key (raw bytes). Must hash to `admin_cert`'s
    /// `member_node_id`.
    #[serde(with = "base64_bytes")]
    pub admin_pubkey: Vec<u8>,
    /// Signature over the canonical ban body, produced by `admin_pubkey`
    /// using `admin_cert.algo`.
    #[serde(with = "base64_bytes")]
    pub admin_signature: Vec<u8>,
}

/// Wire-format version for [`BanEntry`]. Bump on every breaking
/// schema change. Older versions must continue to verify until rotated.
pub const BAN_ENTRY_VERSION: u8 = 1;

/// Cap on `BanEntry.reason` length before encoding. Truncated values
/// signed by the admin remain valid, so writers must clamp themselves
/// before signing.
pub const MAX_BAN_REASON_LEN: usize = 256;

/// Helper for serde base64 round-trip on `Vec<u8>` fields.
mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let encoded = String::deserialize(d)?;
        STANDARD.decode(&encoded).map_err(serde::de::Error::custom)
    }
}

/// NAT-traversal configuration.
///
/// extraction: lifted from `cfg::model` to veil-types so
/// veil-nat can consume it without depending on the cfg layer.
/// `cfg::model` re-exports for existing call sites.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct NatConfig {
    /// Enable NAT traversal. Default: `true`.
    #[serde(default = "NatConfig::default_enabled")]
    pub enabled: bool,
    /// Maximum time (ms) to wait for a hole-punch attempt before falling
    /// back to relay. Default: 3000 ms.
    #[serde(default = "NatConfig::default_punch_timeout_ms")]
    pub punch_timeout_ms: u64,
    /// External STUN servers for reflexive address discovery (RFC 5389).
    /// Empty (default) — discovery via the veil itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stun_servers: Vec<String>,
    /// Enable relay fallback when hole-punching fails. Default: `true`.
    #[serde(default = "NatConfig::default_relay_enabled")]
    pub relay_enabled: bool,
    /// Legacy static fallback reflectors. Normal nodes discover reflector
    /// endpoints from authenticated live peers; an empty list (default) keeps
    /// that decentralized path enabled and merely disables static fallback.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_reflectors: Vec<String>,
    /// Optional local bind override for the bounded reflector protocol. Core
    /// nodes otherwise serve the conventional UDP port automatically and
    /// announce it to authenticated peers; Leaf nodes do not serve by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_reflector_bind: Option<String>,
}

impl NatConfig {
    fn default_enabled() -> bool {
        true
    }
    fn default_punch_timeout_ms() -> u64 {
        3_000
    }
    fn default_relay_enabled() -> bool {
        true
    }

    pub fn is_default(&self) -> bool {
        self.enabled == Self::default_enabled()
            && self.punch_timeout_ms == Self::default_punch_timeout_ms()
            && self.stun_servers.is_empty()
            && self.relay_enabled == Self::default_relay_enabled()
            && self.udp_reflectors.is_empty()
            && self.udp_reflector_bind.is_none()
    }
}

impl Default for NatConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            punch_timeout_ms: Self::default_punch_timeout_ms(),
            stun_servers: Vec::new(),
            relay_enabled: Self::default_relay_enabled(),
            udp_reflectors: Vec::new(),
            udp_reflector_bind: None,
        }
    }
}

/// Peer Exchange (PEX) configuration.
///
/// extraction: lifted from `cfg::model` to veil-types so
/// veil-pex can consume it without depending on the cfg layer.
/// `cfg::model` re-exports for existing call sites.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct PexConfig {
    /// Enable PEX random-walk discovery. Default: `true`.
    #[serde(default = "PexConfig::default_enabled")]
    pub enabled: bool,
    /// Maximum peers to keep from PEX discovery. Default: 32.
    #[serde(default = "PexConfig::default_max_peers")]
    pub max_peers: usize,
    /// Number of parallel walk requests per round. Default: 3.
    #[serde(default = "PexConfig::default_walk_parallelism")]
    pub walk_parallelism: u8,
    /// Maximum peers returned per PEX response. Default: 16.
    #[serde(default = "PexConfig::default_max_response_peers")]
    pub max_response_peers: u8,

    // ── Search-walk cadence (tiered by ACTIVE-SESSION count) ─────────────────
    // The discovery walk interval steps down as the node accumulates SESSIONS
    // (not merely discovered peers — see `veil_pex` `compute_interval`):
    //   active sessions < low_peer_threshold            → search_interval_active
    //   low_peer_threshold..high_peer_threshold         → search_interval_mid
    //   >= high_peer_threshold                          → search_interval_idle
    // Keying on sessions keeps it scale-safe: a node stops aggressive searching
    // once it is connected, regardless of how many peers exist to discover.
    /// Below this many ACTIVE SESSIONS, search aggressively
    /// (`search_interval_active_secs`). Default: 3.
    #[serde(default = "PexConfig::default_low_peer_threshold")]
    pub low_peer_threshold: usize,
    /// At/above this many ACTIVE SESSIONS, drop to once-per-day maintenance
    /// search (`search_interval_idle_secs`). Default: 20.
    #[serde(default = "PexConfig::default_high_peer_threshold")]
    pub high_peer_threshold: usize,
    /// Search interval while under-connected (< `low_peer_threshold` sessions).
    /// Default: 900 (15 min).
    #[serde(default = "PexConfig::default_search_interval_active_secs")]
    pub search_interval_active_secs: u64,
    /// Search interval while minimally connected
    /// (`low_peer_threshold`..`high_peer_threshold` sessions).
    /// Default: 3600 (1 h).
    #[serde(default = "PexConfig::default_search_interval_mid_secs")]
    pub search_interval_mid_secs: u64,
    /// Search interval while well-connected (>= `high_peer_threshold` sessions).
    /// Default: 86400 (1 day).
    #[serde(default = "PexConfig::default_search_interval_idle_secs")]
    pub search_interval_idle_secs: u64,
}

impl PexConfig {
    fn default_enabled() -> bool {
        true
    }
    fn default_max_peers() -> usize {
        32
    }
    fn default_walk_parallelism() -> u8 {
        3
    }
    fn default_max_response_peers() -> u8 {
        16
    }
    fn default_low_peer_threshold() -> usize {
        3
    }
    fn default_high_peer_threshold() -> usize {
        20
    }
    fn default_search_interval_active_secs() -> u64 {
        15 * 60
    }
    fn default_search_interval_mid_secs() -> u64 {
        60 * 60
    }
    fn default_search_interval_idle_secs() -> u64 {
        24 * 60 * 60
    }

    pub fn is_default(&self) -> bool {
        self.enabled == Self::default_enabled()
            && self.max_peers == Self::default_max_peers()
            && self.walk_parallelism == Self::default_walk_parallelism()
            && self.max_response_peers == Self::default_max_response_peers()
            && self.low_peer_threshold == Self::default_low_peer_threshold()
            && self.high_peer_threshold == Self::default_high_peer_threshold()
            && self.search_interval_active_secs == Self::default_search_interval_active_secs()
            && self.search_interval_mid_secs == Self::default_search_interval_mid_secs()
            && self.search_interval_idle_secs == Self::default_search_interval_idle_secs()
    }
}

impl Default for PexConfig {
    fn default() -> Self {
        Self {
            enabled: Self::default_enabled(),
            max_peers: Self::default_max_peers(),
            walk_parallelism: Self::default_walk_parallelism(),
            max_response_peers: Self::default_max_response_peers(),
            low_peer_threshold: Self::default_low_peer_threshold(),
            high_peer_threshold: Self::default_high_peer_threshold(),
            search_interval_active_secs: Self::default_search_interval_active_secs(),
            search_interval_mid_secs: Self::default_search_interval_mid_secs(),
            search_interval_idle_secs: Self::default_search_interval_idle_secs(),
        }
    }
}

/// Local IPC server configuration.
///
/// extraction: lifted from `cfg::model` to veil-types so the
/// freshly-extracted `veil-ipc` crate can consume it without depending
/// on veilcore's full cfg surface. `cfg::model` re-exports for
/// existing call sites.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct IpcConfig {
    /// Whether the IPC server is enabled. Default: `false`.
    #[serde(default)]
    pub enabled: bool,
    /// IPC server backend URI. Accepts `unix:///abs/path` (Linux/macOS) or
    /// `tcp://127.0.0.1:0?runtime_dir=/abs/path` (Windows / multi-node).
    /// TCP host must be loopback — validated at parse time, mirroring
    /// `global.admin_socket`. When unset on Unix, defaults to
    /// `~/.veil/app.sock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_uri: Option<String>,
    /// Lifetime of cached peer ML-KEM-768 encapsulation keys (seconds).
    ///
    /// After this TTL elapses the key is evicted and a fresh `RouteRequest` /
    /// `RouteResponse` exchange is triggered on the next message send, which
    /// installs a new key. Shorter values increase forward-secrecy at the cost
    /// of one extra round-trip per TTL window.
    ///
    /// Default: 3600 (1 hour).
    #[serde(default = "IpcConfig::default_e2e_key_ttl_secs")]
    pub e2e_key_ttl_secs: u64,
    /// Optional directory for per-app_id sockets.
    ///
    /// When set, registering a non-ephemeral `app_id` via `APP_BIND` causes the
    /// node to create an additional Unix socket at `{app_socket_dir}/{hex(app_id)}.sock`
    /// with permissions `0600`. Only the process that can access this path-specific
    /// socket can connect and claim that `app_id`, preventing other local processes
    /// from stealing the binding.
    ///
    /// Ephemeral app_ids (EPHEMERAL flag) are derived from a per-connection token
    /// and are not eligible for per-app sockets (they are connection-scoped by design).
    ///
    /// Default: `None` (feature disabled; shared socket only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_socket_dir: Option<std::path::PathBuf>,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_uri: None,
            e2e_key_ttl_secs: Self::default_e2e_key_ttl_secs(),
            app_socket_dir: None,
        }
    }
}

impl IpcConfig {
    fn default_e2e_key_ttl_secs() -> u64 {
        3600
    }

    /// `is_default` — see impl.
    pub fn is_default(&self) -> bool {
        !self.enabled
            && self.socket_uri.is_none()
            && self.e2e_key_ttl_secs == Self::default_e2e_key_ttl_secs()
            && self.app_socket_dir.is_none()
    }
}

/// Configuration entry for a bootstrap peer (config schema + runtime input).
///
/// extraction: lifted from `cfg::model` to veil-types so
/// veil-bootstrap can consume the type without depending on the cfg
/// layer. cfg/model.rs re-exports this so existing call sites
/// (`cfg::BootstrapPeer`) keep working.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct BootstrapPeer {
    /// Transport URI (e.g. `"tcp://bootstrap.example.com:9000"`).
    pub transport: String,
    /// Node's ed25519 public key (base64).
    pub public_key: String,
    /// Nonce (base64) for node_id derivation.
    #[serde(default = "default_nonce_base64")]
    pub nonce: String,
    /// Signature algorithm used by this bootstrap peer (default: `"ed25519"`).
    #[serde(default)]
    pub algo: SignatureAlgorithm,
    /// TLS certificate (PEM) if the transport is TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,
    /// TLS CA certificate (PEM) if pinning a custom CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ca_cert: Option<String>,
}

/// Error returned by `FromStr` impls on veil enums when the
/// input string doesn't match a known variant. Carries `kind`
/// (the enum name, e.g. "signature algorithm") + `value` (what
/// the operator typed) so the diagnostic can guide them to a
/// valid choice.
///
/// Used by [`SignatureAlgorithm::from_str`] and will be reused by
/// future veil-enums that need string parsing with consistent
/// error format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseEnumError {
    pub(crate) kind: &'static str,
    pub(crate) value: String,
}

impl ParseEnumError {
    /// Construct. `kind` is the enum's friendly name (e.g.
    /// "signature algorithm"), `value` is the operator's input.
    pub fn new(kind: &'static str, value: &str) -> Self {
        Self {
            kind,
            value: value.to_owned(),
        }
    }

    /// Friendly enum name passed at construction.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// Operator input that failed parsing.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Display for ParseEnumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unsupported {} `{}`", self.kind, self.value)
    }
}

impl std::error::Error for ParseEnumError {}

/// Cryptographic signature algorithm advertised on the wire and
/// referenced throughout config, identity, and crypto layers.
///
/// Variants:
/// `Ed25519` (default) — fast, small (32 B pk, 64 B sig), classical.
/// `Falcon512` — post-quantum lattice-based; slower + larger
/// (~900 B pk, ~660 B sig) but quantum-resistant.
/// `Ed25519Falcon512Hybrid` — hybrid mode that signs
/// with BOTH algorithms; verifier requires BOTH signatures valid.
/// pubkey = ed25519_pk(32) || falcon_pk(897); signature carries
/// both ed25519 and falcon detached sigs with explicit framing.
/// Provides classical security via Ed25519 (fast verify) AND
/// post-quantum security via Falcon-512 (quantum-resistant).
/// `Ed25519Falcon1024Hybrid` (Stage 10) — higher-security PQ
/// hybrid; same construction but swaps Falcon-512 for Falcon-1024
/// (NIST PQC Level 5 vs Level 1).  Use for long-lived sovereign
/// identities that must outlive the cryptographic-relevant-quantum-
/// computer (CRQC) horizon AND need a margin beyond Falcon-512's
/// 103-bit classical security level (matches Falcon-1024's
/// ~270-bit classical-equivalent margin).
///
/// Wire-byte encoding (used in `IdentityPayload.algo` and similar
/// frame fields) is centralized [`Self::wire_byte`] and
/// [`Self::from_wire_byte`] — never duplicate the mapping inline
/// always go through these helpers so a single byte change here
/// updates every wire path consistently.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    #[default]
    /// Ed25519 — RFC 8032 Edwards-curve DSA over Curve25519.
    Ed25519,
    /// Falcon-512 — NIST PQC standard, lattice-based.
    Falcon512,
    /// hybrid Ed25519 + Falcon-512 — both signatures
    /// required for verify. Long-term identities should use this.
    Ed25519Falcon512Hybrid,
    /// hybrid Ed25519 + Falcon-1024 (Stage 10) — both signatures
    /// required for verify.  Higher-security PQ alternative to
    /// `Ed25519Falcon512Hybrid` for identities expected to outlive
    /// the CRQC horizon by a wider margin (~270-bit classical-
    /// equivalent vs ~103-bit for Falcon-512).
    Ed25519Falcon1024Hybrid,
}

impl SignatureAlgorithm {
    /// All variants the runtime supports. Used by config
    /// validation, CLI `key list-algos`, and tests that iterate
    /// over all algos.
    pub fn supported() -> &'static [Self] {
        &[
            Self::Ed25519,
            Self::Falcon512,
            Self::Ed25519Falcon512Hybrid,
            Self::Ed25519Falcon1024Hybrid,
        ]
    }

    /// Wire-byte encoding used in `IdentityPayload.algo` and
    /// equivalent frame fields. Inverted from the ad-hoc
    /// `if algo == 2 { Falcon } else { Ed }` pattern previously
    /// scattered through handshake.rs — centralized here so
    /// malformed bytes produce a clean error instead of silently
    /// defaulting to Ed25519.
    pub fn wire_byte(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::Falcon512 => 2,
            Self::Ed25519Falcon512Hybrid => 3,
            Self::Ed25519Falcon1024Hybrid => 4,
        }
    }

    /// Decode an `IdentityPayload.algo` byte into the corresponding
    /// enum variant. Returns `None` for any byte that does not
    /// map to a known variant — the caller MUST treat the unknown
    /// byte as a handshake failure, not fall back to a default.
    ///
    /// Ed25519's byte is historically `1`; some legacy payloads
    /// shipped `0` before the wire was tightened, so we accept
    /// `0` as Ed25519 for back-compat with pre-471.17 peers.
    pub fn from_wire_byte(b: u8) -> Option<Self> {
        match b {
            0 | 1 => Some(Self::Ed25519),
            2 => Some(Self::Falcon512),
            3 => Some(Self::Ed25519Falcon512Hybrid),
            4 => Some(Self::Ed25519Falcon1024Hybrid),
            _ => None,
        }
    }

    /// returns `true` when this algorithm provides
    /// post-quantum security guarantees. Used by deployment
    /// validation to enforce "no classical-only identity in
    /// PQ-required mode" and by CLI flags like `--require-pq`.
    pub fn is_post_quantum(self) -> bool {
        matches!(
            self,
            Self::Falcon512 | Self::Ed25519Falcon512Hybrid | Self::Ed25519Falcon1024Hybrid
        )
    }

    /// returns `true` when this algorithm includes a
    /// classical (pre-quantum) signature component. Used to
    /// detect identities that can be verified by legacy peers
    /// even when running in hybrid mode.
    pub fn has_classical_component(self) -> bool {
        matches!(
            self,
            Self::Ed25519 | Self::Ed25519Falcon512Hybrid | Self::Ed25519Falcon1024Hybrid
        )
    }
}

impl std::fmt::Display for SignatureAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519 => f.write_str("ed25519"),
            Self::Falcon512 => f.write_str("falcon512"),
            Self::Ed25519Falcon512Hybrid => f.write_str("ed25519+falcon512"),
            Self::Ed25519Falcon1024Hybrid => f.write_str("ed25519+falcon1024"),
        }
    }
}

impl std::str::FromStr for SignatureAlgorithm {
    type Err = ParseEnumError;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value {
            "ed25519" => Ok(Self::Ed25519),
            "falcon512" => Ok(Self::Falcon512),
            "ed25519+falcon512" | "hybrid" => Ok(Self::Ed25519Falcon512Hybrid),
            "ed25519+falcon1024" | "hybrid1024" => Ok(Self::Ed25519Falcon1024Hybrid),
            _ => Err(ParseEnumError::new("signature algorithm", value)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn wire_byte_roundtrip() {
        for &a in SignatureAlgorithm::supported() {
            let b = a.wire_byte();
            assert_eq!(SignatureAlgorithm::from_wire_byte(b), Some(a));
        }
    }

    #[test]
    fn unknown_byte_rejected() {
        // Stage 10 added Ed25519Falcon1024Hybrid at wire byte 4 — bump
        // the unknown-range start to 5.  Sequence pinned centrally in
        // `wire_byte` / `from_wire_byte`; rejection range is the
        // complement of the supported byte set.
        for b in 5u8..=255 {
            assert!(
                SignatureAlgorithm::from_wire_byte(b).is_none(),
                "byte 0x{b:02x} should be rejected"
            );
        }
    }

    #[test]
    fn legacy_zero_accepted_as_ed25519() {
        // Pre-471.17 payloads occasionally shipped algo=0 instead of
        // algo=1 for Ed25519. Preserve backwards compat.
        assert_eq!(
            SignatureAlgorithm::from_wire_byte(0),
            Some(SignatureAlgorithm::Ed25519)
        );
    }

    #[test]
    fn display_round_trip() {
        for &a in SignatureAlgorithm::supported() {
            let s = a.to_string();
            assert_eq!(SignatureAlgorithm::from_str(&s).unwrap(), a);
        }
    }

    #[test]
    fn unknown_str_yields_parse_error() {
        let err = SignatureAlgorithm::from_str("rsa-2048").unwrap_err();
        assert_eq!(err.kind(), "signature algorithm");
        assert_eq!(err.value(), "rsa-2048");
        assert!(err.to_string().contains("rsa-2048"));
    }

    #[test]
    fn default_is_ed25519() {
        assert_eq!(SignatureAlgorithm::default(), SignatureAlgorithm::Ed25519);
    }

    #[test]
    fn parse_enum_error_display_format() {
        let e = ParseEnumError::new("test enum", "garbage");
        assert_eq!(e.to_string(), "unsupported test enum `garbage`");
    }
}

// ── PeerLruCache ──────────────────────────────────────────────────────────────
//
// LRU-evicting bounded HashMap keyed on `NodeIdBytes`.
// Used for `peer_pubkeys` and `peer_roles` caches in `NodeRuntime`,
// `NodeServices`, `SessionRuntimeContext`, and `CryptoContext`.  Keeps
// insertion-order in a `VecDeque` so the oldest entry is evicted first
// (FIFO-LRU), preventing unbounded memory growth while preserving recently
// active peers.
//
// Phase 3 prep (veilcore extraction): moved here from veilcore::node::mod.rs
// so dispatcher and other consumers can move to sibling crates.

/// LRU-evicting bounded HashMap keyed on [`NodeIdBytes`].
///
/// On insert when `capacity` is reached the **least recently used**
/// entry (front of the VecDeque) is evicted.
#[derive(Default)]
pub struct PeerLruCache<V> {
    map: std::collections::HashMap<NodeIdBytes, V>,
    order: std::collections::VecDeque<NodeIdBytes>,
}

impl<V> PeerLruCache<V> {
    /// Pre-allocate the inner HashMap + VecDeque so
    /// that subsequent inserts up to `cap` entries do not trigger
    /// `hashbrown::RawTable::reserve_rehash` transients.  Under chaos-ban
    /// peer churn the rehash spikes were pinning ~49 MiB of dirty pages
    /// in jemalloc small-bin arena.
    /// Trade-off: ~64 bytes/slot upfront × cap (e.g. 64 KiB for 1024 cap)
    /// in exchange for a flat allocator footprint over time.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            map: std::collections::HashMap::with_capacity(cap),
            order: std::collections::VecDeque::with_capacity(cap),
        }
    }

    pub fn map_len(&self) -> usize {
        self.map.len()
    }

    /// Insert `(key, value)`, evicting the LRU entry if `map.len >= capacity`.
    ///
    /// If `key` is already present the value is updated and the key is
    /// promoted to most-recently-used (back of the order).
    pub fn insert_lru(&mut self, key: NodeIdBytes, value: V, capacity: usize) {
        if self.map.contains_key(&key) {
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
        } else if self.map.len() >= capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.map.remove(&oldest);
        }
        self.order.push_back(key);
        self.map.insert(key, value);
    }

    /// Evict the `n` oldest entries (front of the insertion order).
    pub fn evict_oldest(&mut self, n: usize) {
        for _ in 0..n {
            if let Some(key) = self.order.pop_front() {
                self.map.remove(&key);
            } else {
                break;
            }
        }
    }

    /// Read-only lookup (does NOT promote — use [`Self::insert_lru`] for LRU
    /// promotion).
    pub fn get(&self, key: &NodeIdBytes) -> Option<&V> {
        self.map.get(key)
    }

    pub fn contains_key(&self, key: &NodeIdBytes) -> bool {
        self.map.contains_key(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&NodeIdBytes, &V)> {
        self.map.iter()
    }
}

/// Shared, bounded pubkey cache: `peer_id → (algo, public_key_bytes)`.
pub type PeerPubkeysCache = std::sync::Arc<std::sync::Mutex<PeerLruCache<(u8, Vec<u8>)>>>;
