//! The ratchet, spliced onto the paths messages actually travel.
//!
//! [`veil_ratchet`] is a primitive: it agrees a key, advances a chain, and
//! hands back opaque bytes. It holds no addresses, no certificates, and no
//! storage. This module is the seam between it and the two send paths this node
//! has — the relay-routed `DeliveryEnvelope` and the direct authenticated
//! session — plus their two receive paths.
//!
//! # What a conversation is keyed by
//!
//! A ratchet is a two-party object, and "party" here is a **device**, not an
//! account. Two of a contact's devices are two independent ratchets: they hold
//! different secrets, they count messages independently, and merging them would
//! feed one device's frames to the other's chain and destroy both. So the key
//! is the triple in [`ConversationKey`] — our device, their node, their device.
//! Our own node id is not in it: every conversation this store holds is ours,
//! and adding it would only make the key longer.
//!
//! # Where the state lives
//!
//! Not here, and not anywhere else in this tree. veil has one database and it
//! belongs to the mailbox; nothing on the send path or in the frame dispatcher
//! can reach it. Ratchet state is therefore held in memory by [`RatchetStore`]
//! and persisted by the host — in this project, xVeil's hidden volume.
//!
//! That makes durability a contract rather than an implementation detail, and
//! the failure mode is silent: a lost write is a lost message key, and the
//! message that needed it never opens and never reports why. So the store
//! counts. [`RatchetStore::version`] advances on every committed operation and
//! [`RatchetStore::drain_dirty`] names exactly the conversations whose bytes
//! changed. A host that persists what `drain_dirty` returns after every send
//! and every receive cannot lose a key; a host that polls on a timer can.
//!
//! # What opening one of these proves
//!
//! An [`E2E_MARKER`](veil_proto::E2E_MARKER) envelope is one ML-KEM
//! encapsulation to a published key — anyone who read that key can produce one,
//! so it proves nothing about who wrote it. A frame from here opens only under
//! a root both parties derived from key material only they hold. On the side
//! that *initiated*, that is conclusive from the first reply: the root mixes a
//! Diffie-Hellman against the responder's certified device key, so a frame that
//! opens came from the holder of that key. On the side that *accepted*, it is
//! conclusive only once the initiator's announced key has been matched against
//! the certificate that peer published — until then the message is genuine
//! ciphertext from someone, and [`Opened::authenticated`] says so.
//!
//! Nothing here signs anything. Deniability is a requirement of this project,
//! and the whole point of the construction is that every authenticator is a
//! symmetric tag either party could have produced.

use std::collections::BTreeMap;
use std::sync::Mutex;

use veil_proto::RATCHET_E2E_MARKER;
use veil_ratchet::{
    InitialMessage, OsRatchetRng, PQXDH_PROLOGUE_LEN, RatchetError, RatchetRng, RatchetSession,
    pqxdh,
};
use zeroize::Zeroizing;

use crate::MlKemSeedRing;

// ── Wire ─────────────────────────────────────────────────────────────────────

/// Payload version. There is no compatibility shim; nothing has shipped.
pub const RATCHET_PAYLOAD_V1: u8 = 1;

/// `kind` byte: a PQXDH prologue with a ratchet frame behind it.
const KIND_PROLOGUE: u8 = 0;
/// `kind` byte: a bare ratchet frame on an established session.
const KIND_FRAME: u8 = 1;

/// `marker(1) ‖ version(1) ‖ kind(1) ‖ sender_instance(16) ‖ recipient_instance(16)`
const HEADER_LEN: usize = 1 + 1 + 1 + 16 + 16;

/// Domain separator for the AEAD associated data. Bound into every tag,
/// transmitted in none of them.
const AD_LABEL: &[u8] = b"veil.ratchet.e2e.v1";

// ── Conversation key ─────────────────────────────────────────────────────────

/// Length of the host-facing storage key: `local_instance ‖ peer_node ‖ peer_instance`.
pub const CONVERSATION_KEY_LEN: usize = 16 + 32 + 16;

/// Which two devices a ratchet session belongs to.
///
/// Ordered fields, so the `BTreeMap` this keys iterates deterministically and a
/// host that lists conversations gets a stable order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConversationKey {
    /// Which of *our* devices holds this half of the conversation.
    pub local_instance_id: [u8; 16],
    /// The peer's node id.
    pub peer_node_id: [u8; 32],
    /// Which of the peer's devices is on the other end.
    pub peer_instance_id: [u8; 16],
}

impl ConversationKey {
    /// The bytes the host addresses this conversation's blob by.
    ///
    /// Flat and reversible on purpose: a host that has to re-key its store
    /// (a device is removed, a contact is forgotten) can decide what to drop by
    /// reading the key, without a side table mapping opaque digests back to
    /// peers. Nothing secret is in it — all three fields are public
    /// identifiers that already travel on the wire.
    #[must_use]
    pub fn storage_key(&self) -> [u8; CONVERSATION_KEY_LEN] {
        let mut out = [0u8; CONVERSATION_KEY_LEN];
        out[..16].copy_from_slice(&self.local_instance_id);
        out[16..48].copy_from_slice(&self.peer_node_id);
        out[48..].copy_from_slice(&self.peer_instance_id);
        out
    }

    /// Inverse of [`storage_key`](Self::storage_key).
    #[must_use]
    pub fn from_storage_key(bytes: &[u8; CONVERSATION_KEY_LEN]) -> Self {
        let mut local_instance_id = [0u8; 16];
        let mut peer_node_id = [0u8; 32];
        let mut peer_instance_id = [0u8; 16];
        local_instance_id.copy_from_slice(&bytes[..16]);
        peer_node_id.copy_from_slice(&bytes[16..48]);
        peer_instance_id.copy_from_slice(&bytes[48..]);
        Self {
            local_instance_id,
            peer_node_id,
            peer_instance_id,
        }
    }

    /// Lowercase hex of [`storage_key`](Self::storage_key), for a host whose
    /// store is keyed by strings.
    #[must_use]
    pub fn storage_key_hex(&self) -> String {
        veil_util::bytes_to_hex(&self.storage_key())
    }
}

// ── Errors ───────────────────────────────────────────────────────────────────

/// Why a ratchet payload could not be built or opened.
///
/// Coarse on the receive path by design: a peer must not learn which of "wrong
/// device", "no session", "forged tag" applies by watching what comes back, so
/// every caller here maps the whole enum to one outcome — the frame is dropped.
/// Re-exported so a caller of [`RatchetStore::skip_send_to`] does not need a
/// direct dependency on `veil-ratchet` just to name its argument.
pub use veil_ratchet::SendPosition;

/// Why a [`skip_send_to`](RatchetStore::skip_send_to) could not be applied.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RatchetSkipError {
    /// The key names nothing this store holds.
    #[error("no conversation under that key")]
    NoConversation,
    /// The ratchet refused the position — see `veil_ratchet::RatchetError`.
    #[error("ratchet refused the position: {0}")]
    Ratchet(String),
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RatchetSpliceError {
    /// The journaling host must commit a sending floor before encryption.
    #[error("ratchet sending chain needs a durable host reservation")]
    HostReservationRequired,

    /// The owner closed or superseded this journaled publication context.
    #[error("ratchet host publication attachment is closed")]
    HostPublicationClosed,
    /// The payload is not a ratchet payload, or is truncated.
    #[error("malformed ratchet payload: {0}")]
    Malformed(&'static str),

    /// A payload version this build does not implement.
    #[error("unsupported ratchet payload version {0}")]
    UnsupportedVersion(u8),

    /// Addressed to a different device of ours. Refused rather than attempted:
    /// the keys are per-device, so trying would only produce a decrypt failure
    /// that looks like a key mismatch.
    #[error("ratchet payload addressed to another instance")]
    NotForThisDevice,

    /// A bare frame arrived for a conversation we hold no session for. The
    /// prologue was lost, or the state was.
    #[error("no ratchet session for this conversation")]
    NoSession,

    /// A held chain uses a sender key absent from the current verified
    /// certificates for that instance. Reading it as a claim would consume
    /// the frame (and let delivery ACK it) even though the application must
    /// reject it. Keep the receive state and ask the sender to re-key instead.
    #[error("ratchet sender key needs a fresh authenticated agreement")]
    SenderKeyChanged,

    /// A prologue was refused against a held conversation. It may be a
    /// replay or a restart waiting for certificate lookup/admission; neither
    /// case justifies telling the sender to discard its working chain.
    #[error("prologue refused while retaining conversation: {0}")]
    PrologueRefused(RatchetError),

    /// The peer's certificate carries no usable device Diffie-Hellman key, so
    /// there is nothing to authenticate them by and no key agreement to run.
    #[error("peer certificate carries no ratchet key")]
    NoRatchetKey,

    /// The certificate these keys came out of has stopped vouching for them.
    ///
    /// The caller decided which certificate to seal to; this is the last
    /// place that decision can still be judged, and the only one that sees
    /// EVERY caller. Refused rather than sealed, because the owner published
    /// an end date exactly so that others would stop after it — a device it
    /// retired may still hold the secret this would encrypt to (report20
    /// V18-M12). Recoverable: resolve a current certificate and send again.
    #[error("peer certificate expired at {valid_until_unix} (now {now_unix})")]
    CertificateExpired {
        /// End of the window the owner signed.
        valid_until_unix: u64,
        /// The authorization time used for this check.
        now_unix: u64,
    },

    /// A certificate cannot authorize sending until its entire time window is known.
    #[error("peer certificate validity could not be established")]
    CertificateTimeUnavailable,

    /// This node has no sovereign device identity, so it has no instance a
    /// peer could address and no ratchet key it could have published. Running
    /// without one is a supported configuration, not a fault.
    #[error("no local device identity")]
    NoLocalInstance,

    /// The conversation stopped opening the peer's frames, so it was dropped.
    ///
    /// Distinct from the failure that preceded it because the caller has
    /// something to DO about this one: the peer still believes its session is
    /// fine — nothing tells a sender that its frames are not being opened —
    /// and will keep sending on it forever unless it is told to start over.
    ///
    /// Reached only after [`WEDGED_AFTER_FRAME_FAILURES`] consecutive bare
    /// frames failed against a session we hold. A prologue that fails is NOT
    /// counted: one of those is how a peer legitimately starts over, and
    /// replaying an old one must not be a way to unseat a live conversation.
    #[error("conversation dropped: it stopped opening this peer's frames")]
    WedgedConversationDropped,

    /// The store is at [`MAX_CONVERSATIONS`] and every conversation in it is
    /// one this device has spoken on, so there is nothing that can be dropped
    /// without stranding a live conversation and its peer for good.
    ///
    /// Not reachable by a stranger: everything a stranger can plant is
    /// unproven, and unproven conversations are exactly what the quota
    /// evicts. Reaching this takes a genuine contact list larger than the
    /// ceiling, and the answer is for the host to forget conversations it no
    /// longer wants — refusing one send is recoverable, silently breaking one
    /// of the thousand already held is not.
    #[error("ratchet store is full ({MAX_CONVERSATIONS} conversations, none droppable)")]
    StoreFull,

    /// The primitive refused. Includes
    /// [`PqDowngrade`](veil_ratchet::RatchetError::PqDowngrade) — a frame that
    /// dropped its post-quantum leg is refused here exactly as it is there,
    /// never accepted with a classical-only derivation.
    #[error(transparent)]
    Ratchet(#[from] RatchetError),
}

// ── The peer's half, as read from a verified certificate ─────────────────────

/// The recipient's published key material, taken from a certificate whose
/// signature chain the caller has already verified.
///
/// Borrowed rather than owned, and spelled out field by field rather than
/// taking `veil_types::VerifiedPeerCert`, so this crate keeps its dependency
/// list and every call site states where each value came from.
#[derive(Debug, Clone, Copy)]
pub struct PeerRatchetKeys<'a> {
    /// The peer's node id.
    pub node_id: &'a [u8; 32],
    /// The device whose certificate these keys came out of.
    pub instance_id: &'a [u8; 16],
    /// ML-KEM-768 encapsulation key (1184 bytes).
    pub mlkem_ek: &'a [u8],
    /// The device's rotating X25519 public key.
    pub ratchet_pk: &'a [u8; 32],
    /// When the certificate these keys came out of stops vouching for them.
    ///
    /// Carried in so the conversation can record HOW LONG the peer is proven
    /// rather than merely that it was, which is what let a revoked device keep
    /// its authenticated standing across restarts (report17 V17-H1). Already
    /// clipped by the verifier to the delegation and document behind it
    /// (V17-H2).
    pub authorized_until_unix: u64,
}

/// Our own half: who we are and what we can decrypt with.
///
/// The two identifiers are held by value, not borrowed: the instance id lives
/// behind a lock in [`RatchetRuntime`] because a device identity can be swapped
/// while the node runs, and 48 bytes is not worth a lifetime.
#[derive(Clone)]
pub struct RatchetIdentity {
    /// Our node id.
    pub local_node_id: [u8; 32],
    /// Which of our devices is speaking.
    pub local_instance_id: [u8; 16],
    /// The ring holding the current mailbox seed and its still-usable
    /// predecessors. Both halves of a certificate come out of it, in matched
    /// order, so a sender working from a week-old certificate still finds the
    /// pair it addressed.
    pub seed_ring: std::sync::Arc<MlKemSeedRing>,
}

impl std::fmt::Debug for RatchetIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RatchetIdentity")
            .field(
                "local_node_id",
                &veil_util::bytes_to_hex(&self.local_node_id[..4]),
            )
            .finish_non_exhaustive()
    }
}

// ── Store ────────────────────────────────────────────────────────────────────

/// Magic for one conversation's persisted blob. Distinct from the primitive's
/// own `VSR1` because this wrapper carries fields the primitive does not know
/// about, and feeding one to the other's parser must fail on the tag.
pub const CONVERSATION_BLOB_MAGIC: [u8; 4] = *b"VRC1";
/// Blob version. `2` carries the last-used timestamp `1` had no room for;
/// there is no shim, because nothing has shipped.
const CONVERSATION_BLOB_V2: u8 = 2;
/// `3` is `2` with the authorization stamp made mandatory and the peer's
/// newest send time appended — the same prefix byte for byte, so anything that
/// reads a field at a fixed offset reads it where it always did. Written from
/// here on; `2` is still read.
const CONVERSATION_BLOB_V3: u8 = 3;
/// V4 adds one bounded receive session for messages sealed during crossed
/// initiation. Ordinary conversations still write V3. The wire is unchanged;
/// downgrading a host with a V4 conversation requires a reader supporting V4.
const CONVERSATION_BLOB_V4: u8 = 4;

/// The most conversations one PEER may hold that this device has never
/// answered.
///
/// Unproven conversations are the ones a stranger can create: they cannot make
/// us seal to them, so every conversation a flood produces is in this class.
/// The global ceiling bounds how many exist; this bounds how many ONE sender
/// can be responsible for, which is what turns "a peer churns the whole store"
/// into "a peer churns eight slots".
///
/// Generous against the honest case it could bite: a contact reaches us from
/// one conversation per device, and the moment we answer any of them it stops
/// being unproven and stops counting here. Eight devices all talking to us
/// before we have said a word back is already an unusual person.
pub const MAX_UNPROVEN_PER_PEER: usize = 8;

/// The most skipped message keys this store banks across ALL conversations.
///
/// `MAX_SKIP_TOTAL` bounds ONE conversation at 2 000, and `MAX_CONVERSATIONS`
/// bounds the count at 1 024 — but 1 024 × 2 000 is two million banked keys,
/// and a banked key is a 32-byte secret in a map node. That is hundreds of
/// megabytes on a device where the whole app has tens, and every one of them
/// is put there by somebody else's frames (report12 V-M10).
///
/// Deliberately NOT a smaller per-conversation cap, which is what the report
/// asks for and what would break the case this store exists to serve: the
/// mailbox hands over up to `MAX_FETCH_COUNT` entries at once and an offline
/// backlog arrives in arbitrary order, so a single conversation legitimately
/// needs its full allowance. This bounds the SUM instead, and 64 000 is
/// thirty-two conversations at their full 2 000 — far past any honest
/// simultaneous backlog, far short of what a flood wants.
pub const MAX_SKIPPED_KEYS_TOTAL: usize = 64_000;

/// The largest number of conversations one device holds at once.
///
/// A ceiling is required because the *inbound* side of this store is driven by
/// strangers: a prologue is sealed to keys we publish, so anyone who can reach
/// this node can make it hold a session, and nothing about that costs the
/// sender more than one encapsulation. Without a ceiling the only bound on our
/// memory is how long an attacker cares to keep sending.
///
/// Sized for the legitimate case with room to spare: the store is per device,
/// and one conversation is one *device* of one contact, so a thousand covers a
/// contact list far larger than a person has, times several devices each.
pub const MAX_CONVERSATIONS: usize = 1_024;

/// How long an UNPROVEN conversation may go unused before it is dropped.
///
/// Measured from last use, not from creation: a conversation that is still
/// carrying traffic is not stale however old it is. Longer than the mailbox's
/// store-and-forward window, so a peer whose prologue is still being
/// retransmitted through the mail is never aged out from under a message that
/// is genuinely in flight.
///
/// It applies to unproven conversations only. See
/// [`RatchetStore::expire`](RatchetStore::expire) for why a proven one has no
/// expiry at all.
pub const UNPROVEN_TTL_SECS: u64 = 14 * 24 * 60 * 60;

/// Consecutive bare frames that must fail against a held session before the
/// conversation is given up as wedged.
///
/// A proven conversation is otherwise permanent, which is right while it works
/// and a trap once it stops: a device re-key, a restored backup or a wire
/// format that moved leaves a session that opens nothing, and it still refuses
/// every prologue that would replace it. Measured on two devices as 48 frames
/// refused in a row with no way back short of reinstalling.
///
/// Small on purpose. Every frame counted here arrived on an AUTHENTICATED
/// session with the peer and still would not open, which a healthy chain does
/// not do even once; the margin is for a reordered or duplicated frame, not for
/// patience.
pub const WEDGED_AFTER_FRAME_FAILURES: u32 = 3;

struct HeldOpenContext<'a> {
    ad: &'a [u8],
    kind: u8,
    peer_devices: Option<&'a PeerDeviceKeys>,
    sender_instance: &'a [u8; 16],
    now_unix: u64,
    authorization_unix: u64,
}

struct HeldOpened {
    plaintext: Vec<u8>,
    authenticated: bool,
    sender_device_id: Option<[u8; 32]>,
}

struct Entry {
    session: RatchetSession,
    /// One other root, only after verified simultaneous initiation. It is
    /// receive-only until a bare frame proves the peer selected it. No nested
    /// alternates: memory and persistence cost at most two primitive sessions.
    crossed_receive: Option<Box<Entry>>,
    /// The peer's device X25519 key this session was keyed to.
    peer_ik: [u8; 32],
    /// How long the evidence that keyed this conversation stays good.
    ///
    /// `0` means nothing has vouched for the key yet. Otherwise it is the
    /// `valid_until` of the certificate that did — clipped, by the verifier,
    /// to the delegation and the document behind it.
    ///
    /// A BIT lived here before, and a bit only ever went up. A device that was
    /// legitimate when the conversation started kept its authenticated
    /// standing after the certificate expired, after the delegation lapsed and
    /// after the owner revoked the device — across restarts too, because the
    /// bit was persisted and restored without asking anything (report17
    /// V17-H1). Whether a session can still DECRYPT is a fact about keys and
    /// does not change; whether the sender may still be shown as proven is a
    /// question about now, and now keeps moving.
    ///
    /// On the side that initiated, this is set from the certificate it read
    /// before deriving anything. On the side that accepted it starts at 0 and
    /// is filled the first time the peer's certificate is in hand.
    authenticated_until: u64,
    /// Was this conversation EVER vouched for, whatever the stamp says now?
    ///
    /// Separate from the stamp because the two answer different questions and
    /// one blob shape can only carry one of them. A build older than the stamp
    /// wrote a bare bit: "proven once, cannot say for how long". Restoring
    /// that as `authenticated_until = 0` is right and is what stops a bit
    /// outliving a revocation — but it also made [`Self::ever_proven`] false,
    /// and that is the question EVICTION asks. So an upgrade turned a proven
    /// conversation into a droppable one, and the doc on `ever_proven` says in
    /// as many words that this must not happen (report18 V18-H1).
    ///
    /// Costs nothing in the format: the byte this is written to is the same
    /// one the bit was always written to, so an older reader sees what it
    /// always saw.
    proven_before: bool,
    /// The PQXDH prologue to re-attach to outgoing frames until the peer
    /// answers. `None` once anything of theirs has opened.
    pending_prologue: Option<Vec<u8>>,
    /// Consecutive frames that failed to open against this session. Reset by
    /// any success, in memory only — never encoded, so a restart forgives.
    ///
    /// A REPLAY of the prologue this entry was built from is never counted:
    /// duplicate delivery of one prologue is ordinary on a lossy network, and
    /// treating it as evidence would let a recorded prologue unseat a live
    /// conversation. Only a bare frame with an available message key can
    /// provide mismatch evidence. A consumed key and a refused new prologue
    /// never count; the latter must wait for verified freshness admission.
    frame_failures: u32,
    /// The prologue this conversation was built from, kept so a replay of it
    /// can be told from a peer genuinely re-keying. Persisted in V4 when a
    /// crossed root must also retain consumed-key replay protection.
    accepted_prologue: Option<Vec<u8>>,
    /// Local unix seconds at the last message this conversation carried, in
    /// either direction. Persisted, so a restart does not make every stale
    /// conversation look fresh — on a phone that would mean the sweep below
    /// never fires at all.
    ///
    /// Only *successful* work moves it. A forged frame aimed at a conversation
    /// must not be able to keep it alive, or the eviction order becomes
    /// something an attacker writes.
    last_used_at: u64,
    /// The newest send time the PEER stamped on anything of theirs that opened
    /// here — its clock, not ours ([`SENT_AT_LEN`]). `0` when nothing stamped
    /// has opened yet. Persisted: a replayed prologue after our restart must
    /// meet the same bar as before it.
    ///
    /// Legacy timestamp fast path. LIVE_PROOF_ONLY disallows calendar-based
    /// displacement after a clock discontinuity, including after restore.
    peer_sent_at: u64,
    /// When a prologue was last allowed to try unseating this conversation
    /// ([`DISPLACE_TRY_INTERVAL_SECS`]). In memory only.
    last_displace_try: Option<std::time::Instant>,
    recovery: recovery::Recovery,
}

impl Entry {
    /// Whether the quota and the sweep may take this conversation.
    ///
    /// The rule is one bit wide on purpose, and it is not "least recently
    /// used". What makes an entry safe to drop is that **we have never sent a
    /// message on it**, and `authenticated` is exactly that fact: every path
    /// that seals into a conversation settles it against a verified
    /// certificate first, so a conversation we have spoken on is proven, and a
    /// conversation that is not proven is one we have never answered.
    ///
    /// That matters because the peer's copy is then still holding its PQXDH
    /// prologue — it stops re-attaching it only when something of ours opens —
    /// so the peer re-opens the conversation on its very next message and
    /// nothing is stranded. Drop a *proven* one and the opposite happens: the
    /// peer's side is proven and answered, [`open`]'s displacement rule
    /// (correctly) refuses to let any prologue re-key it, and both ends are
    /// stuck for good with no message on the wire that could recover them.
    /// Is the peer PROVEN, as of `now`?
    ///
    /// Never "was it ever": that is the question the persisted bit answered,
    /// and the answer outlived every way an owner has of taking a device away.
    fn is_authenticated(&self, now_unix: u64) -> bool {
        self.authenticated_until != 0 && now_unix <= self.authenticated_until
    }

    /// Has anything EVER vouched for this key?
    ///
    /// Deliberately not the same question as [`Self::is_authenticated`], and
    /// this is what eviction and displacement ask. A conversation whose
    /// evidence has merely gone stale still decrypts, still belongs to the
    /// peer it was agreed with, and must not become a slot an inbound prologue
    /// may take — that would turn every expiry into an opening for a stranger.
    /// What expiry costs is standing, not the session.
    fn ever_proven(&self) -> bool {
        self.authenticated_until != 0 || self.proven_before
    }

    fn droppable(&self) -> bool {
        !self.ever_proven()
    }

    fn send_positions(&self) -> Vec<veil_ratchet::SendPosition> {
        self.session
            .send_position()
            .into_iter()
            .chain(
                self.crossed_receive
                    .as_ref()
                    .and_then(|e| e.session.send_position()),
            )
            .collect()
    }

    fn skipped_len(&self) -> usize {
        self.session.skipped_len()
            + self
                .crossed_receive
                .as_ref()
                .map_or(0, |e| e.session.skipped_len())
    }

    /// Consume under either held root before considering a new PQXDH. Failed
    /// decrypts are transactional in the primitive; neither root advances.
    fn open_held(
        &mut self,
        frame: &[u8],
        context: &HeldOpenContext<'_>,
        rng: &mut impl RatchetRng,
    ) -> Result<HeldOpened, RatchetError> {
        let error = match self.session.decrypt(frame, context.ad, rng) {
            Ok(plaintext) => {
                let (authenticated, device) = self.note_opened(&plaintext, context);
                return Ok(HeldOpened {
                    plaintext,
                    authenticated,
                    sender_device_id: device,
                });
            }
            Err(error) => error,
        };
        if let Some(other) = self.crossed_receive.as_mut() {
            match other.session.decrypt(frame, context.ad, rng) {
                Ok(plaintext) => {
                    let (authenticated, device) = other.note_opened(&plaintext, context);
                    self.peer_sent_at = self.peer_sent_at.max(other.peer_sent_at);
                    self.last_used_at = context.now_unix;
                    self.frame_failures = 0;
                    if context.kind == KIND_FRAME {
                        // A bare frame means the peer has heard back under
                        // this root. Honour its choice, including an older
                        // peer that cannot arbitrate crossed initiations.
                        self.select_crossed_root();
                    }
                    return Ok(HeldOpened {
                        plaintext,
                        authenticated,
                        sender_device_id: device,
                    });
                }
                Err(RatchetError::MessageKeyUnavailable) => {
                    // A consumed key under EITHER root is a replay, not a
                    // wedge and not permission to repeat a key agreement.
                    return Err(RatchetError::MessageKeyUnavailable);
                }
                Err(_) => {}
            }
        }
        Err(error)
    }

    fn note_opened(
        &mut self,
        plaintext: &[u8],
        context: &HeldOpenContext<'_>,
    ) -> (bool, Option<[u8; 32]>) {
        let HeldOpenContext {
            peer_devices,
            sender_instance,
            now_unix,
            authorization_unix,
            ..
        } = *context;
        self.pending_prologue = None;
        self.recovery = Default::default();
        self.frame_failures = 0;
        // An answer counts for routing even with an unusable timestamp.
        // Never let an out-of-range timestamp become "fresh" on later replay.
        self.peer_sent_at = self
            .peer_sent_at
            .max(sent_at(plaintext, now_unix).unwrap_or(LIVE_PROOF_ONLY));
        if announces_tree(plaintext, now_unix) {
            self.session.note_peer_supports_tree();
        }
        self.last_used_at = now_unix;
        if let Some(until) =
            peer_devices.and_then(|d| d.authorized_until(sender_instance, &self.peer_ik))
        {
            self.authenticated_until = self.authenticated_until.max(until);
        }
        // A persisted authorization deadline is historical evidence. A device
        // may have been revoked while this receiver was offline. Require the
        // current verified certificate cache as well; missing/evicted evidence
        // decrypts as unproven until the bounded runtime verifier replenishes it.
        let authenticated = self.is_authenticated(authorization_unix)
            && peer_devices
                .is_some_and(|d| d.contains(sender_instance, &self.peer_ik, authorization_unix));
        let device = if authenticated {
            peer_devices
                .and_then(|d| d.device_for_key(sender_instance, &self.peer_ik, authorization_unix))
        } else {
            None
        };
        (authenticated, device)
    }

    fn select_crossed_root(&mut self) {
        let mut selected = self.crossed_receive.take().expect("checked alternate");
        std::mem::swap(self, &mut selected);
        self.peer_sent_at = self.peer_sent_at.max(selected.peer_sent_at);
        self.crossed_receive = Some(selected);
    }

    fn recognizes_prologue(&self, blob: &[u8]) -> bool {
        self.accepted_prologue
            .as_deref()
            .is_some_and(|p| blob.starts_with(p))
            || self.crossed_receive.as_ref().is_some_and(|e| {
                e.accepted_prologue
                    .as_deref()
                    .is_some_and(|p| blob.starts_with(p))
            })
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let session = self.session.export_state();
        let prologue = self.pending_prologue.as_deref().unwrap_or(&[]);
        let alternate = self.crossed_receive.as_ref().map(|e| e.encode());
        let accepted = self.accepted_prologue.as_deref().unwrap_or(&[]);
        let alternate_accepted = self
            .crossed_receive
            .as_ref()
            .and_then(|e| e.accepted_prologue.as_deref())
            .unwrap_or(&[]);
        // Reserve the COMPLETE V3/V4 shape before copying any key material.
        // Growing a plain Vec midway abandons an unwiped old allocation.
        let exact = 4
            + 1
            + 32
            + 1
            + 8
            + 1
            + if self.pending_prologue.is_some() {
                2 + prologue.len()
            } else {
                0
            }
            + 4
            + session.len()
            + 8
            + 8
            + alternate.as_ref().map_or(0, |a| {
                2 + accepted.len() + 4 + a.len() + 2 + alternate_accepted.len()
            });
        let mut out = Zeroizing::new(Vec::with_capacity(exact));
        out.extend_from_slice(&CONVERSATION_BLOB_MAGIC);
        out.push(if self.crossed_receive.is_some() {
            CONVERSATION_BLOB_V4
        } else {
            CONVERSATION_BLOB_V3
        });
        out.extend_from_slice(&self.peer_ik);
        // The byte stays where it was, and still says only "was there ever
        // evidence" — a build that predates the stamp reads this file and gets
        // the same answer it always did.
        out.push(u8::from(self.ever_proven()));
        out.extend_from_slice(&self.last_used_at.to_be_bytes());
        match &self.pending_prologue {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&(p.len() as u16).to_be_bytes());
                out.extend_from_slice(p);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(session.len() as u32).to_be_bytes());
        out.extend_from_slice(&session);
        // Appended LAST, after the session.
        //
        // THE V2 LAYOUT IS CLOSED. Appending was free exactly once, because
        // the reader that refuses trailing bytes and the reader that tolerates
        // this stamp are the same one and shipped together — no released build
        // ever saw a V2 blob with a suffix it did not know. The next field is
        // not free: every build from v0.10.0 onward rejects a longer V2 blob
        // outright ("trailing bytes in conversation blob"), so a downgrade
        // after it would find every conversation on the device unreadable.
        // Add one by bumping to a V3 tag and teaching THIS reader to accept
        // both — never by extending V2 again (report20 V18-M11).
        out.extend_from_slice(&self.authenticated_until.to_be_bytes());
        // V3: the same layout, then this. The next field goes in a V4.
        out.extend_from_slice(&self.peer_sent_at.to_be_bytes());
        if let Some(other) = &self.crossed_receive {
            debug_assert!(other.crossed_receive.is_none());
            out.extend_from_slice(&(accepted.len() as u16).to_be_bytes());
            out.extend_from_slice(accepted);
            let alternate = alternate.as_ref().unwrap(); // V3, never recursive
            out.extend_from_slice(&(alternate.len() as u32).to_be_bytes());
            out.extend_from_slice(alternate);
            out.extend_from_slice(&(alternate_accepted.len() as u16).to_be_bytes());
            out.extend_from_slice(alternate_accepted);
        }
        debug_assert_eq!(out.len(), exact);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, RatchetSpliceError> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Result<&[u8], RatchetSpliceError> {
            let end = at
                .checked_add(n)
                .ok_or(RatchetSpliceError::Malformed("length overflow"))?;
            if end > bytes.len() {
                return Err(RatchetSpliceError::Malformed("truncated conversation blob"));
            }
            let slice = &bytes[at..end];
            at = end;
            Ok(slice)
        };
        if take(4)? != CONVERSATION_BLOB_MAGIC {
            return Err(RatchetSpliceError::Malformed("bad conversation blob magic"));
        }
        let version = take(1)?[0];
        if ![
            CONVERSATION_BLOB_V2,
            CONVERSATION_BLOB_V3,
            CONVERSATION_BLOB_V4,
        ]
        .contains(&version)
        {
            return Err(RatchetSpliceError::UnsupportedVersion(version));
        }
        let mut peer_ik = [0u8; 32];
        peer_ik.copy_from_slice(take(32)?);
        let ever_authenticated = match take(1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(RatchetSpliceError::Malformed("bad boolean")),
        };
        let last_used_at = u64::from_be_bytes(
            take(8)?
                .try_into()
                .map_err(|_| RatchetSpliceError::Malformed("last-used timestamp"))?,
        );
        let pending_prologue = match take(1)?[0] {
            0 => None,
            1 => {
                let len = u16::from_be_bytes(
                    take(2)?
                        .try_into()
                        .map_err(|_| RatchetSpliceError::Malformed("prologue length"))?,
                ) as usize;
                Some(take(len)?.to_vec())
            }
            _ => return Err(RatchetSpliceError::Malformed("bad boolean")),
        };
        let session_len = u32::from_be_bytes(
            take(4)?
                .try_into()
                .map_err(|_| RatchetSpliceError::Malformed("session length"))?,
        ) as usize;
        let session = RatchetSession::import_state(take(session_len)?)?;
        // Written by a build that had only the bit. It said this peer was
        // proven ONCE and cannot say for how long, so the conversation is
        // restored able to decrypt and NOT proven: the next certificate in
        // hand fills the stamp in, and until then a sender is shown as what it
        // can be shown to be. Demoting is the direction that cannot be wrong.
        // The last reads of the cursor, so the borrow the reader holds on it
        // ends below and the trailing-bytes check can read it.
        let stamp = take(8).ok().map(<[u8; 8]>::try_from);
        let authenticated_until = match stamp {
            // Only a V2 blob may end before it.
            None if version == CONVERSATION_BLOB_V2 => 0,
            None => return Err(RatchetSpliceError::Malformed("authorization stamp")),
            Some(Ok(bytes)) => u64::from_be_bytes(bytes),
            Some(Err(_)) => {
                return Err(RatchetSpliceError::Malformed("authorization stamp"));
            }
        };
        let peer_sent_at = if version >= CONVERSATION_BLOB_V3 {
            u64::from_be_bytes(
                take(8)?
                    .try_into()
                    .map_err(|_| RatchetSpliceError::Malformed("peer send time"))?,
            )
        } else {
            // Written before the peer's clock was kept. Our last use is the
            // nearest thing held: a prologue sealed before it cannot be a
            // restart the conversation has not already outlived. Our clock
            // against theirs, once, at the upgrade — and an error there is on
            // the side of refusing, which leaves the old recovery in place.
            last_used_at
        };
        let (accepted_prologue, crossed_receive) = if version == CONVERSATION_BLOB_V4 {
            let len = u16::from_be_bytes(take(2)?.try_into().unwrap()) as usize;
            if len != 0 && len != PQXDH_PROLOGUE_LEN {
                return Err(RatchetSpliceError::Malformed("accepted prologue length"));
            }
            let accepted = (len != 0)
                .then(|| take(len))
                .transpose()?
                .map(<[u8]>::to_vec);
            let len = u32::from_be_bytes(take(4)?.try_into().unwrap()) as usize;
            let alternate = take(len)?;
            // Check BEFORE recursion: a malicious blob cannot grow a stack or
            // hide a third session behind an otherwise valid outer entry.
            if alternate.get(4) != Some(&CONVERSATION_BLOB_V3) {
                return Err(RatchetSpliceError::Malformed(
                    "nested crossed receive session",
                ));
            }
            let mut other = Self::decode(alternate)?;
            let len = u16::from_be_bytes(take(2)?.try_into().unwrap()) as usize;
            if len != 0 && len != PQXDH_PROLOGUE_LEN {
                return Err(RatchetSpliceError::Malformed("alternate prologue length"));
            }
            other.accepted_prologue = (len != 0)
                .then(|| take(len))
                .transpose()?
                .map(<[u8]>::to_vec);
            (accepted, Some(Box::new(other)))
        } else {
            (None, None)
        };
        if at != bytes.len() {
            return Err(RatchetSpliceError::Malformed(
                "trailing bytes in conversation blob",
            ));
        }
        Ok(Self {
            session,
            crossed_receive,
            peer_ik,
            authenticated_until,
            proven_before: ever_authenticated,
            pending_prologue,
            last_used_at,
            // Never encoded: a restart forgives a wedged conversation anyway.
            frame_failures: 0,
            accepted_prologue,
            peer_sent_at,
            last_displace_try: None,
            recovery: Default::default(),
        })
    }
}

mod host_publication;
mod recovery;
use host_publication::HostPublication;
pub use host_publication::{HostPublicationError, HostPublicationState};

struct Inner {
    host_publication: HostPublication,
    entries: BTreeMap<ConversationKey, Entry>,
    version: u64,
    /// Conversations whose bytes changed, each against the version at which
    /// it was last marked. The version is what makes an acknowledgement safe:
    /// a host clearing a mark is saying "the bytes I read at generation G are
    /// down", and a conversation re-marked after G has moved since.
    dirty: BTreeMap<ConversationKey, u64>,
}

impl Inner {
    /// One committed change: the version moves, and the conversation is marked
    /// AT the version it moved to.
    fn commit_change(&mut self, key: ConversationKey) {
        self.version = self.version.wrapping_add(1);
        self.dirty.insert(key, self.version);
    }

    /// Drop every unproven conversation idle for longer than the TTL.
    ///
    /// Idleness is `now_unix - last_used_at` under a saturating subtraction, so
    /// a clock that steps backwards makes conversations look *younger* and
    /// nothing is dropped. That is the safe direction: the cost of aging one
    /// out early is a message the peer has to resend, and the cost of keeping
    /// one too long is a slot the quota below will reclaim anyway.
    fn expire(&mut self, now_unix: u64) -> usize {
        let stale: Vec<ConversationKey> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.droppable() && now_unix.saturating_sub(e.last_used_at) > UNPROVEN_TTL_SECS
            })
            .map(|(k, _)| *k)
            .collect();
        for key in &stale {
            self.entries.remove(key);
            // Marked, not silently dropped: the host is holding a blob for
            // this conversation and has to be told to delete it, or the next
            // launch imports exactly what we just aged out.
            self.commit_change(*key);
        }
        stale.len()
    }

    /// Bring the banked skipped keys back under [`MAX_SKIPPED_KEYS_TOTAL`].
    ///
    /// Swept from UNPROVEN conversations only, largest bank first. A
    /// conversation this device has spoken on keeps its bank
    /// whole — the quota must not become a way to make somebody else's
    /// messages unreadable, which is the same rule `make_room` follows.
    ///
    /// Returns how many keys went, and marks whatever it touched: what is held
    /// is now smaller than what is on disk.
    fn enforce_skipped_budget(&mut self) -> usize {
        self.enforce_skipped_budget_to(MAX_SKIPPED_KEYS_TOTAL)
    }

    /// [`enforce_skipped_budget`](Self::enforce_skipped_budget) against an
    /// explicit ceiling.
    ///
    /// The budget is a parameter rather than a constant read inside so a test
    /// can drive the policy — which entries are swept and which are spared —
    /// without banking sixty-four thousand keys to reach the real one.
    fn enforce_skipped_budget_to(&mut self, budget: usize) -> usize {
        let total: usize = self.entries.values().map(Entry::skipped_len).sum();
        if total <= budget {
            return 0;
        }
        let mut freed = 0;
        loop {
            let victim = self
                .entries
                .iter()
                .filter(|(_, e)| e.droppable() && e.skipped_len() > 0)
                .max_by_key(|(k, e)| (e.skipped_len(), **k))
                .map(|(k, _)| *k);
            let Some(key) = victim else { break };
            let Some(entry) = self.entries.get_mut(&key) else {
                break;
            };
            // Reclaim older gaps first, only in never-answered conversations.
            // This alone is insufficient:
            // flood fills the CURRENT epoch, which that sweep keeps — so a
            // bank still standing after it is cleared outright. Only for a
            // conversation this device has never answered: for one it has,
            // the same act would make a real correspondent unreadable.
            let mut dropped = entry.session.prune_skipped_to_current_epoch();
            if dropped == 0 {
                dropped = entry.session.clear_skipped();
            }
            if let Some(other) = &mut entry.crossed_receive {
                let mut alternate = other.session.prune_skipped_to_current_epoch();
                if alternate == 0 {
                    alternate = other.session.clear_skipped();
                }
                dropped += alternate;
            }
            if dropped == 0 {
                break;
            }
            freed += dropped;
            self.commit_change(key);
            if total - freed.min(total) <= budget {
                break;
            }
        }
        freed
    }

    /// Make room for one more conversation. `false` when there is none.
    ///
    /// Aging out comes first and eviction second, so a store that is merely
    /// stale loses nothing that is still in use. Eviction takes the
    /// least-recently-used *droppable* entry and only ever one, and both
    /// steps are confined to conversations we have never sent on — see
    /// [`Entry::droppable`]. That is what keeps the quota from becoming a
    /// weapon: a stranger's conversations are unproven by construction (they
    /// cannot make us seal to them, and they cannot produce a prologue that
    /// announces the key a contact published and still opens), so however many
    /// a flood creates, every one of them is in the class the next admission
    /// evicts, and not one proven conversation moves.
    fn make_room(&mut self, incoming: &ConversationKey, now_unix: u64) -> bool {
        // One peer may not churn the whole store.
        //
        // A stranger's conversations are unproven by construction, so eviction
        // never touches a proven one — that part already held. What did not is
        // the COST of the churn: by varying its instance id, a single reachable
        // sender takes every unproven slot in turn, and each eviction costs the
        // host a blob delete and the scrub that follows it (report12 V-M10).
        //
        // Confining a peer to its own quota makes that cost proportional to the
        // number of distinct peers rather than to how fast one of them can
        // rename itself. It is checked BEFORE the ceiling, so the peer at its
        // quota recycles its own slot even in a store with room to spare, and
        // never reaches the global victim at all.
        let mut mine: Vec<(u64, ConversationKey)> = self
            .entries
            .iter()
            .filter(|(k, e)| k.peer_node_id == incoming.peer_node_id && e.droppable())
            .map(|(k, e)| (e.last_used_at, *k))
            .collect();
        if mine.len() >= MAX_UNPROVEN_PER_PEER {
            mine.sort_unstable();
            let (_, oldest) = mine[0];
            self.entries.remove(&oldest);
            self.commit_change(oldest);
            return true;
        }
        if self.entries.len() < MAX_CONVERSATIONS {
            return true;
        }
        self.expire(now_unix);
        if self.entries.len() < MAX_CONVERSATIONS {
            return true;
        }
        // `min_by_key` over `(last_used_at, key)` rather than `last_used_at`
        // alone: two conversations can share a second, and which one goes has
        // to be a property of the store and not of the map's traversal.
        let victim = self
            .entries
            .iter()
            .filter(|(_, e)| e.droppable())
            .min_by_key(|(k, e)| (e.last_used_at, **k))
            .map(|(k, _)| *k);
        match victim {
            Some(key) => {
                self.entries.remove(&key);
                self.commit_change(key);
                true
            }
            // Every conversation held is one we have spoken on. Refusing is
            // the only safe answer left: taking one would strand it and its
            // peer permanently, and there is no attacker-reachable path to
            // this state — only a user with more live conversations than the
            // ceiling allows.
            None => false,
        }
    }
}

/// Every ratchet conversation this node currently holds, in memory.
///
/// The store is the thing the host persists. It is deliberately *not* a cache:
/// evicting an entry does not cost a round trip, it costs every message the
/// peer sends afterwards, because the chain cannot be rebuilt from anything
/// public.
///
/// Which is why it holds two classes of entry and treats them as different
/// things. A conversation this device has **spoken on** leaves only when the
/// host says so ([`forget`](Self::forget)) — nothing here drops one, at any
/// age, under any pressure, because the peer's side cannot be restarted by
/// anything on the wire and dropping ours would strand both. A conversation
/// somebody opened that we have **never answered** is the other class, and it
/// is the one an attacker can create at will: a prologue is sealed to keys we
/// publish, so anyone who can reach this node can make it hold state. Those
/// age out ([`expire`](Self::expire)) and are evicted under the
/// [`MAX_CONVERSATIONS`] ceiling, and losing one costs nothing, because the
/// peer is still holding the prologue that re-opens it.
///
/// [`Entry::droppable`] is where that line is drawn and why it lands there.
pub struct RatchetStore {
    inner: Mutex<Inner>,
}

impl Default for RatchetStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RatchetStore {
    /// An empty store. The host hydrates it with [`import`](Self::import).
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                host_publication: HostPublication::default(),
                entries: BTreeMap::new(),
                version: 0,
                dirty: BTreeMap::new(),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many committed operations this store has performed.
    ///
    /// Monotonic and never reset, including across [`import`](Self::import), so
    /// a host can tell "nothing happened" from "something happened and I read
    /// it twice". It counts *committed* work only: a forged frame moves
    /// nothing and does not advance this.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.lock().version
    }

    /// The conversations whose bytes changed since the last drain, and clear
    /// the set.
    ///
    /// The host writes each of these out before it treats the corresponding
    /// send or receive as complete. Draining without persisting loses the
    /// notification, not the state — a later mutation of the same conversation
    /// will name it again — but any message that arrives in between opens
    /// against whatever the host last stored, so the gap is real.
    #[must_use]
    pub fn drain_dirty(&self) -> Vec<ConversationKey> {
        let mut g = self.lock();
        std::mem::take(&mut g.dirty).into_keys().collect()
    }

    /// Take at most `max` of the conversations waiting to be persisted,
    /// leaving the rest marked.
    ///
    /// The bounded form exists for callers that copy into a fixed buffer — a
    /// host that asked for the whole set, got more than it could hold, and
    /// dropped the remainder would have lost the only notice it will get for
    /// those conversations until they change again.
    #[must_use]
    pub fn take_dirty(&self, max: usize) -> Vec<ConversationKey> {
        let mut g = self.lock();
        let taken: Vec<_> = g.dirty.keys().take(max).copied().collect();
        for key in &taken {
            g.dirty.remove(key);
        }
        taken
    }

    /// The conversations waiting to be persisted, WITHOUT clearing anything,
    /// and the generation to acknowledge them at.
    ///
    /// The destructive read is the wrong shape for a durable host. Between
    /// taking a mark and getting the bytes onto a disk there is an export, a
    /// worker hop and a commit, and a failure at any of them loses the only
    /// notice that conversation gets until it changes again — which for the
    /// rest of the same batch may be never. Here the marks stand until the host
    /// says the bytes are down.
    ///
    /// The returned generation is this store's version at the moment of the
    /// read. Hand it back to [`ack_dirty`](Self::ack_dirty): a conversation
    /// that changed in between was re-marked at a LATER version and keeps its
    /// mark, because the write about to land does not contain that change.
    #[must_use]
    pub fn peek_dirty(&self, max: usize) -> (Vec<ConversationKey>, u64) {
        let g = self.lock();
        (g.dirty.keys().take(max).copied().collect(), g.version)
    }

    /// Clear the marks of `keys` whose bytes are now durable, as of
    /// `generation`. Returns how many marks were cleared.
    ///
    /// A key marked after `generation` is left alone: acknowledging it would
    /// throw away the notice for a change the host has not written. A key that
    /// is not marked at all is not an error — a shutdown save writes everything
    /// held and acknowledges nothing.
    pub fn ack_dirty(&self, keys: &[ConversationKey], generation: u64) -> usize {
        let mut g = self.lock();
        let mut cleared = 0;
        for key in keys {
            if g.dirty.get(key).is_some_and(|marked| *marked <= generation) {
                g.dirty.remove(key);
                cleared += 1;
            }
        }
        cleared
    }

    /// How many conversations are waiting to be persisted.
    #[must_use]
    pub fn dirty_len(&self) -> usize {
        self.lock().dirty.len()
    }

    /// Every conversation held, in key order.
    ///
    /// Bounded by [`MAX_CONVERSATIONS`], so this cannot grow without limit —
    /// but it is still the whole set in one allocation, and a host that walks
    /// it to save state holds the lock for the length of the walk. Prefer
    /// [`keys_after`](Self::keys_after), which costs the page and not the
    /// store.
    #[must_use]
    pub fn keys(&self) -> Vec<ConversationKey> {
        self.lock().entries.keys().copied().collect()
    }

    /// One page of conversation keys, in key order, starting strictly after
    /// `after`. `None` starts at the beginning.
    ///
    /// The cursor is the last key of the previous page, and it is a *key*
    /// rather than an offset for the reason offsets are wrong here: the store
    /// mutates between pages — a conversation is opened, another is evicted —
    /// and an offset would then skip or repeat whatever moved across it. A key
    /// cursor cannot: the walk resumes at the same point in the ordering
    /// whether or not the entry it names is still held. A page shorter than
    /// `max` is the end of the walk.
    ///
    /// Costs `O(log n + page)`, so a full pass is linear in the store rather
    /// than quadratic, and each page holds the lock only for its own length.
    #[must_use]
    pub fn keys_after(&self, after: Option<&ConversationKey>, max: usize) -> Vec<ConversationKey> {
        use std::ops::Bound;
        let g = self.lock();
        match after {
            Some(cursor) => g
                .entries
                .range((Bound::Excluded(*cursor), Bound::Unbounded))
                .map(|(k, _)| *k)
                .take(max)
                .collect(),
            None => g.entries.keys().take(max).copied().collect(),
        }
    }

    /// Drop every unproven conversation idle for longer than
    /// [`UNPROVEN_TTL_SECS`], and mark each so the host deletes its blob.
    /// Returns how many went.
    ///
    /// `now_unix` must come from the local clock. Nothing a peer says about
    /// the time reaches this decision, and nothing should be made to: a value
    /// from the wire would let whoever supplied it choose which of our
    /// conversations are old enough to disappear.
    ///
    /// **A proven conversation has no expiry, at any age.** Not an oversight
    /// and not a tuning choice — there is no safe way to age one out. Dropping
    /// it leaves the peer holding a proven, answered session, and [`open`]'s
    /// displacement rule refuses to let any prologue re-key one of those,
    /// precisely so a stranger cannot reset a live conversation by replaying
    /// or forging one. So our fresh prologue is refused, their next frame
    /// arrives at a store that has nothing to open it with, and the two ends
    /// are wedged with no message either could send to recover. What bounds
    /// the proven class is the ceiling and the host's own
    /// [`forget`](Self::forget), which knows what the user still wants.
    pub fn expire(&self, now_unix: u64) -> usize {
        self.lock().expire(now_unix)
    }

    /// The ceiling this store enforces, for a host sizing its own buffers.
    #[must_use]
    pub fn capacity(&self) -> usize {
        MAX_CONVERSATIONS
    }

    /// How many conversations are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether any conversation is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().entries.is_empty()
    }

    /// One conversation's whole state, ready to be written out.
    ///
    /// Every byte is key material. The host stores it encrypted; in this
    /// project that is the hidden volume, which is why this returns
    /// [`Zeroizing`] rather than a plain `Vec`.
    #[must_use]
    pub fn export(&self, key: &ConversationKey) -> Option<Zeroizing<Vec<u8>>> {
        self.lock().entries.get(key).map(Entry::encode)
    }

    /// Where a conversation's sending chain stands.
    ///
    /// Small enough for the host to write durably BEFORE it publishes a
    /// ciphertext — 36 bytes against the state's kilobytes — which is what
    /// makes the guarantee affordable on the send path (report12 X-H5).
    ///
    /// `None` when the key names nothing held, or when the conversation has
    /// no sending chain yet and so has no position to reserve.
    #[must_use]
    pub fn send_position(&self, key: &ConversationKey) -> Option<veil_ratchet::SendPosition> {
        self.lock()
            .entries
            .get(key)
            .and_then(|e| e.session.send_position())
    }

    /// Sending positions retained by a conversation, read under one lock.
    /// Hosts reserve every retained chain before publishing and keep those
    /// reservations until a durable snapshot no longer contains the chain.
    #[must_use]
    pub fn send_positions(&self, key: &ConversationKey) -> Vec<veil_ratchet::SendPosition> {
        self.lock()
            .entries
            .get(key)
            .map_or_else(Vec::new, Entry::send_positions)
    }

    /// Public sending positions in this exact exported snapshot. Decoding
    /// here keeps key material and the private state format out of the host.
    /// This never imports the snapshot or changes a live conversation.
    pub fn stored_send_positions(
        blob: &[u8],
    ) -> Result<Vec<veil_ratchet::SendPosition>, RatchetSpliceError> {
        let entry = Entry::decode(blob)?;
        Ok(entry.send_positions())
    }

    /// Step a conversation's sending chain past every index that might
    /// already have been spent, and report how many were burned.
    ///
    /// The recovery half of [`send_position`](Self::send_position): a state
    /// restored from before an unwritten send is fast-forwarded to the last
    /// position the host recorded, so no key it may already have published
    /// under can come round again.
    ///
    /// Marks the conversation dirty when it actually moves — the chain
    /// changed, and a state left unwritten would be behind again on the next
    /// start, which is where this began.
    pub fn skip_send_to(
        &self,
        key: &ConversationKey,
        to: veil_ratchet::SendPosition,
    ) -> Result<u32, RatchetSkipError> {
        let mut guard = self.lock();
        let entry = guard
            .entries
            .get_mut(key)
            .ok_or(RatchetSkipError::NoConversation)?;
        let session = if entry
            .session
            .send_position()
            .is_some_and(|p| p.chain == to.chain)
        {
            &mut entry.session
        } else if let Some(other) = &mut entry.crossed_receive {
            &mut other.session
        } else {
            &mut entry.session
        };
        let burned = session
            .skip_send_to(to)
            .map_err(|e| RatchetSkipError::Ratchet(e.to_string()))?;
        if burned > 0 {
            guard.version += 1;
            let version = guard.version;
            guard.dirty.insert(*key, version);
        }
        Ok(burned)
    }

    /// Put a conversation back, from bytes [`export`](Self::export) produced.
    ///
    /// Replaces whatever is held under that key. Importing does not mark the
    /// conversation dirty unless an untrusted-entry quota is reclaimed — the
    /// host just read it, so writing it straight back would be pointless. It
    /// does advance
    /// [`version`](Self::version), because the store's contents changed.
    ///
    /// Subject to the same quota as everything else, and for the same reason:
    /// a host's own on-disk set is not trustworthy input either — it is where
    /// yesterday's flood was persisted to. Hydrating a store that outgrew the
    /// ceiling ages out and evicts by the rules in
    /// [`Entry::droppable`], and returns [`StoreFull`](RatchetSpliceError::StoreFull)
    /// only when every conversation held is one this device has spoken on.
    /// Restoring over a key already held always fits: nothing grows.
    ///
    /// `now_unix` is the local clock, and is used only to decide what is stale.
    pub fn import(
        &self,
        key: &ConversationKey,
        blob: &[u8],
        now_unix: u64,
    ) -> Result<(), RatchetSpliceError> {
        let entry = Entry::decode(blob)?;
        // Restoring must preserve unconsumed keys from older epochs: queued
        // ciphertexts may return after reconnect or higher-priority messages.
        // Untrusted entry quotas are enforced separately, never by trimming
        // an established correspondent's message keys on every launch.
        let mut g = self.lock();
        if !g.entries.contains_key(key) && !g.make_room(key, now_unix) {
            return Err(RatchetSpliceError::StoreFull);
        }
        g.entries.insert(*key, entry);
        g.version = g.version.wrapping_add(1);
        g.enforce_skipped_budget();
        Ok(())
    }

    /// Drop a conversation. Returns whether one was held.
    ///
    /// Irreversible: nothing public can rebuild the chain, so every message the
    /// peer has already sealed to it is gone. The peer will open a fresh
    /// conversation on their next prologue.
    pub fn forget(&self, key: &ConversationKey) -> bool {
        let mut g = self.lock();
        let had = g.entries.remove(key).is_some();
        if had {
            g.commit_change(*key);
        }
        had
    }

    /// Whether a session exists for this conversation.
    #[must_use]
    pub fn has_session(&self, key: &ConversationKey) -> bool {
        self.lock().entries.contains_key(key)
    }
}

// ── Sealing ──────────────────────────────────────────────────────────────────

/// Bind who is speaking to whom into the tag, without transmitting it.
///
/// Directional: the sender's identifiers come first, so a frame cannot be
/// reflected back at its author and open. Neither side transmits this — both
/// reconstruct it, which is what makes `sender_node_id` in the outer envelope
/// binding rather than decorative: a relay that rewrites it produces a tag that
/// does not verify.
fn associated_data(
    sender_node_id: &[u8; 32],
    sender_instance_id: &[u8; 16],
    recipient_node_id: &[u8; 32],
    recipient_instance_id: &[u8; 16],
) -> Vec<u8> {
    let mut ad = Vec::with_capacity(AD_LABEL.len() + 32 + 16 + 32 + 16);
    ad.extend_from_slice(AD_LABEL);
    ad.extend_from_slice(sender_node_id);
    ad.extend_from_slice(sender_instance_id);
    ad.extend_from_slice(recipient_node_id);
    ad.extend_from_slice(recipient_instance_id);
    ad
}

fn encode_payload(
    kind: u8,
    sender_instance_id: &[u8; 16],
    recipient_instance_id: &[u8; 16],
    blob: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + blob.len());
    out.push(RATCHET_E2E_MARKER);
    out.push(RATCHET_PAYLOAD_V1);
    out.push(kind);
    out.extend_from_slice(sender_instance_id);
    out.extend_from_slice(recipient_instance_id);
    out.extend_from_slice(blob);
    out
}

/// Length of the delivery-ACK key carried in front of the application payload,
/// inside the ciphertext.
pub const ACK_KEY_LEN: usize = 32;

/// How much of the ACK key is the sender's clock: its first eight bytes are
/// the unix second the message was sealed, big-endian; the other 24 are
/// random, which is what keeps the key a secret.
///
/// The one place a send time can travel without a new wire version. The field
/// is inside the ciphertext, so nobody but the sender can write it, and a
/// build that predates the stamp reads 32 bytes of ACK key exactly as before —
/// and writes 32 random ones, which [`sent_at`] tells apart by range.
///
/// What it is for is telling a peer that STARTED OVER from a replay of how it
/// started before (owner's decision 2д, 2026-09-23): see `fresher` in [`open`].
pub const SENT_AT_LEN: usize = 8;

/// Before this, a stamp is not a stamp but random bytes from an older sender
/// (2020-09-13).
const SENT_AT_FLOOR: u64 = 1_600_000_000;
const LIVE_PROOF_ONLY: u64 = u64::MAX;

/// Limit for the legacy fast path. Outside it, require a live proof for
/// replacement. Older senders put random bytes here. A random value lands
/// inside `[floor, now + week]` with odds of about 1 in 10^11.
const SENT_AT_MAX_AHEAD_SECS: u64 = 7 * 24 * 60 * 60;

/// "I can open a tree-mode chain", written into the ACK key right after the
/// send-time stamp (bytes 8..12).
///
/// Inside the ciphertext for the same reason the stamp is: nobody but the
/// sender writes it, and nobody on the path can strip it — a header bit could
/// not carry it, because a build that predates trees refuses a frame with an
/// unknown flag. A build that predates THIS reads those four bytes as part of
/// a random key, which they otherwise still are: the key keeps 20 random
/// bytes, 160 bits, which is all a DELIVERED MAC needs.
///
/// Believed only beside a stamp that reads as a time, so a random key from an
/// older sender passes both only by chance — 2^-32 on top of about 10^-11.
pub const TREE_CAPABLE_TAG: [u8; 4] = *b"VTR\x01";

/// Whether an opened plaintext's ACK key announces trees. See
/// [`TREE_CAPABLE_TAG`].
fn announces_tree(plaintext: &[u8], now_unix: u64) -> bool {
    sent_at(plaintext, now_unix).is_some()
        && plaintext.get(SENT_AT_LEN..SENT_AT_LEN + TREE_CAPABLE_TAG.len())
            == Some(TREE_CAPABLE_TAG.as_slice())
}

/// The sender's clock out of an opened plaintext, when it carries one.
fn sent_at(plaintext: &[u8], now_unix: u64) -> Option<u64> {
    let stamp = u64::from_be_bytes(plaintext.get(..SENT_AT_LEN)?.try_into().ok()?);
    (SENT_AT_FLOOR..=now_unix.saturating_add(SENT_AT_MAX_AHEAD_SECS))
        .contains(&stamp)
        .then_some(stamp)
}

/// The least time between two attempts to let a new prologue unseat a proven
/// conversation. Deciding costs a full key agreement — the send time is inside
/// the ciphertext — and a prologue that merely NAMES the peer's published key
/// gets that far, so the attempts are rationed per conversation. A peer that
/// genuinely started over re-attaches its prologue to every message, so the
/// ration costs it at most one message's delay.
pub const DISPLACE_TRY_INTERVAL_SECS: u64 = 10;

/// Seal one message for `peer`, opening the conversation if this is the first.
///
/// The whole first return value is the `DeliveryEnvelope.payload` (or the
/// direct session's app payload) — marker byte included, so a caller never
/// prepends anything and cannot forget to.
///
/// The second is the per-message delivery-ACK key, the counterpart of
/// [`encrypt_with_ack`](crate::encrypt_with_ack)'s. It is not derived from
/// anything: it is 32 random bytes carried *inside* the ciphertext, in front of
/// the application payload. That is strictly stronger than deriving it from a
/// key-encapsulation secret, because a party who later learns the recipient's
/// decapsulation seed still cannot reconstruct it — and it is what keeps a
/// relay from forging a DELIVERED and stopping a retransmit for a message it
/// never delivered.
///
/// First contact needs nothing online from the recipient: everything read here
/// is out of the certificate they already published and already signed.
///
/// `now_unix` is the local clock. It is what this conversation's last-use
/// stamp is set to, and nothing a peer sends contributes to it.
pub fn seal(
    store: &RatchetStore,
    me: &RatchetIdentity,
    peer: PeerRatchetKeys<'_>,
    app_payload: &[u8],
    now_unix: u64,
) -> Result<(Vec<u8>, [u8; ACK_KEY_LEN]), RatchetSpliceError> {
    seal_for_attachment(store, me, peer, app_payload, now_unix, now_unix, None)
}

/// Seal for one host attachment, checking ownership under the same lock as
/// key consumption. A request already queued by an old owner cannot borrow a
/// successor's committed floors. The authorization time is independent of the
/// local timestamps used for conversation bookkeeping.
pub fn seal_for_host(
    store: &RatchetStore,
    me: &RatchetIdentity,
    peer: PeerRatchetKeys<'_>,
    app_payload: &[u8],
    now_unix: u64,
    authorization_unix: u64,
    expected_epoch: u64,
) -> Result<(Vec<u8>, [u8; ACK_KEY_LEN]), RatchetSpliceError> {
    seal_for_attachment(
        store,
        me,
        peer,
        app_payload,
        now_unix,
        authorization_unix,
        Some(expected_epoch),
    )
}

fn seal_for_attachment(
    store: &RatchetStore,
    me: &RatchetIdentity,
    peer: PeerRatchetKeys<'_>,
    app_payload: &[u8],
    now_unix: u64,
    authorization_unix: u64,
    expected_epoch: Option<u64>,
) -> Result<(Vec<u8>, [u8; ACK_KEY_LEN]), RatchetSpliceError> {
    let mut ack_key = [0u8; ACK_KEY_LEN];
    ack_key[..SENT_AT_LEN].copy_from_slice(&now_unix.to_be_bytes());
    let tag_end = SENT_AT_LEN + TREE_CAPABLE_TAG.len();
    ack_key[SENT_AT_LEN..tag_end].copy_from_slice(&TREE_CAPABLE_TAG);
    OsRatchetRng.fill_bytes(&mut ack_key[tag_end..]);
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ACK_KEY_LEN + app_payload.len()));
    plaintext.extend_from_slice(&ack_key);
    plaintext.extend_from_slice(app_payload);
    seal_inner(
        store,
        me,
        peer,
        &plaintext,
        now_unix,
        authorization_unix,
        expected_epoch,
    )
    .map(|payload| (payload, ack_key))
}

fn seal_inner(
    store: &RatchetStore,
    me: &RatchetIdentity,
    peer: PeerRatchetKeys<'_>,
    plaintext: &[u8],
    now_unix: u64,
    authorization_unix: u64,
    expected_epoch: Option<u64>,
) -> Result<Vec<u8>, RatchetSpliceError> {
    if peer.ratchet_pk == &[0u8; 32] {
        // The canonical low-order point: every Diffie-Hellman against it is a
        // constant the peer chose, so a certificate carrying one authenticates
        // nobody. The verifier already refuses these; refuse again here rather
        // than derive a root from a value someone else picked.
        return Err(RatchetSpliceError::NoRatchetKey);
    }
    // And the window the owner signed, before the lock is taken and before
    // anything is derived or written.
    //
    // Every cache in front of this one had its own idea of freshness, and one
    // of them was wrong for months: the caches keyed by device tested how long
    // ago a row was read and never what its owner signed, so a live session
    // named a device and the send sealed to a certificate that had expired up
    // to a cache TTL earlier (report20 V18-M12). Those are fixed; this is the
    // check that does not depend on their being fixed, because it is the one
    // place every caller passes through. Fail-closed: the conversation is not
    // touched, so a later send with a current certificate finds the state it
    // left behind.
    if authorization_unix > peer.authorized_until_unix {
        return Err(RatchetSpliceError::CertificateExpired {
            valid_until_unix: peer.authorized_until_unix,
            now_unix: authorization_unix,
        });
    }
    let key = ConversationKey {
        local_instance_id: me.local_instance_id,
        peer_node_id: *peer.node_id,
        peer_instance_id: *peer.instance_id,
    };
    let mut ad = associated_data(
        &me.local_node_id,
        &me.local_instance_id,
        peer.node_id,
        peer.instance_id,
    );

    let mut g = store.lock();

    if expected_epoch.is_some_and(|epoch| epoch != g.host_publication.epoch) {
        return Err(RatchetSpliceError::HostPublicationClosed);
    }

    // A pending initiation repeats its original PQXDH prologue. A restored
    // one can name a retired *local* key even when the recipient never
    // rotated. It may also be beyond the peer's skip window after reserving
    // send positions. Neither condition changes an answered conversation.
    let stale_initiation = g.entries.get(&key).is_some_and(|entry| {
        entry.pending_prologue.as_deref().is_some_and(|prologue| {
            entry.peer_ik != *peer.ratchet_pk
                || InitialMessage::prologue_initiator(prologue).ok()
                    != Some(me.seed_ring.current_ratchet_pk())
                || entry
                    .session
                    .send_position()
                    .is_some_and(|p| p.next as usize > veil_ratchet::MAX_SKIP)
        })
    });
    if stale_initiation {
        g.host_publication.check(key, None)?;
        let entry = g.entries.get_mut(&key).unwrap();
        if entry.crossed_receive.as_ref().is_some_and(|other| {
            other.pending_prologue.is_none()
                && other.peer_ik == *peer.ratchet_pk
                && other.ever_proven()
        }) {
            // Keep both receive chains and their replay state. The floor
            // check below must cover the selected chain before publication.
            entry.select_crossed_root();
            g.commit_change(key);
        } else if entry.crossed_receive.is_none() && entry.peer_sent_at == 0 {
            g.entries.remove(&key);
            g.commit_change(key);
            // A new root still needs its own durable publication floor.
        }
    }

    // Settle the conversation against the certificate BEFORE sealing anything
    // into it.
    //
    // `open` will accept a prologue addressed to our published keys from
    // whoever names a sender, because at first contact there is nothing to
    // check the announced device key against. It records that key and marks
    // the conversation unauthenticated. Here the caller has a certificate
    // whose signature chain it verified, so the claim can finally be judged —
    // and it has to be judged now, because using the entry means sealing our
    // plaintext to whoever announced that key. A stranger who got a prologue
    // in first would otherwise receive every message we send to this contact.
    if let Some((matches_certificate, proven)) = g.entries.get(&key).map(|e| {
        (
            e.peer_ik == *peer.ratchet_pk,
            e.is_authenticated(authorization_unix),
        )
    }) && !proven
    {
        if matches_certificate {
            // The announcement was true. Only the holder of that key's secret
            // could have agreed the root this conversation runs on, so the
            // peer is proven from here on and a later rotation of theirs must
            // not be read as a contradiction.
            if let Some(entry) = g.entries.get_mut(&key) {
                // For as long as the certificate we just checked says so, and
                // no longer.
                entry.authenticated_until = peer.authorized_until_unix;
            }
        } else {
            // It was not: an unverified claim against a verified certificate.
            // Drop it. That closes the disclosure and the denial of service
            // together — the stranger's session neither carries our plaintext
            // nor keeps the real contact's prologue out, because what replaces
            // it is a conversation we open ourselves, to the key the
            // certificate publishes.
            g.entries.remove(&key);
        }
    }

    // The check and key consumption share this store lock. A prior host read
    // cannot authorize a second queued command after the first exhausts it.
    let fresh = !g.entries.contains_key(&key);
    let position = g.entries.get(&key).and_then(|e| e.session.send_position());
    {
        let Inner {
            entries,
            host_publication,
            ..
        } = &mut *g;
        host_publication.prune_at_capacity(|key| entries.contains_key(key));
        host_publication.check(key, position)?;
    }
    let (kind, blob) = match g.entries.get_mut(&key) {
        Some(entry) => {
            let echo = entry
                .pending_prologue
                .as_ref()
                .and_then(|_| entry.recovery.echo());
            if let Some(n) = echo {
                recovery::bind(&mut ad, &n);
            }
            let frame = entry.session.encrypt(plaintext, &ad)?;
            entry.last_used_at = now_unix;
            match &entry.pending_prologue {
                // Still no answer: re-attach the original prologue so a lost
                // first transmission does not strand the conversation. The
                // responder derives the same root from it and the ratchet's
                // skipped-key handling covers whichever frames were lost.
                Some(prologue) => {
                    let mut blob = Vec::new();
                    if let Some(n) = echo {
                        blob.extend_from_slice(&n);
                    }
                    blob.extend_from_slice(prologue);
                    blob.extend_from_slice(&frame);
                    (
                        if echo.is_some() {
                            recovery::CONFIRM
                        } else {
                            KIND_PROLOGUE
                        },
                        blob,
                    )
                }
                None => (KIND_FRAME, frame),
            }
        }
        None => {
            // Room before work: the key agreement below is the expensive part,
            // and a store with nothing droppable in it is not going to hold the
            // result anyway.
            if !g.make_room(&key, now_unix) {
                return Err(RatchetSpliceError::StoreFull);
            }
            let mut rng = OsRatchetRng;
            let our_ik_sk = me.seed_ring.current_ratchet_sk();
            let mlkem_ek: &[u8; veil_ratchet::ML_KEM_768_EK_LEN] = peer
                .mlkem_ek
                .try_into()
                .map_err(|_| RatchetSpliceError::Ratchet(RatchetError::InvalidPqKey))?;
            let (message, session) = pqxdh::initiate(
                &our_ik_sk,
                pqxdh::Peers {
                    initiator_node_id: &me.local_node_id,
                    responder_node_id: peer.node_id,
                    responder_instance_id: peer.instance_id,
                },
                pqxdh::ResponderKeys {
                    ik: peer.ratchet_pk,
                    mlkem_ek,
                },
                plaintext,
                &ad,
                &mut rng,
            )?;
            let blob = message.encode();
            g.entries.insert(
                key,
                Entry {
                    session,
                    crossed_receive: None,
                    peer_ik: *peer.ratchet_pk,
                    // Read out of a certificate whose signature chain the
                    // caller verified — proven from the reply on, and only for
                    // as long as that certificate is good for.
                    authenticated_until: peer.authorized_until_unix,
                    // A fresh conversation is proven exactly as far as its
                    // stamp says; nothing older is being restored here.
                    proven_before: false,
                    pending_prologue: Some(blob[..PQXDH_PROLOGUE_LEN].to_vec()),
                    last_used_at: now_unix,
                    frame_failures: 0,
                    accepted_prologue: None,
                    // Nothing of theirs has opened on it yet.
                    peer_sent_at: 0,
                    last_displace_try: None,
                    recovery: Default::default(),
                },
            );
            (KIND_PROLOGUE, blob)
        }
    };
    if kind != KIND_FRAME {
        g.entries
            .get_mut(&key)
            .unwrap()
            .recovery
            .remember(plaintext);
    }
    g.commit_change(key);
    if fresh {
        let Inner {
            entries,
            host_publication,
            ..
        } = &mut *g;
        host_publication.prune_at_capacity(|key| entries.contains_key(key));
        host_publication.first_seal(key)?;
    }
    drop(g);

    Ok(encode_payload(
        kind,
        &me.local_instance_id,
        peer.instance_id,
        &blob,
    ))
}

// ── Opening ──────────────────────────────────────────────────────────────────

/// One successfully opened ratchet payload.
#[derive(Debug)]
pub struct Opened {
    /// The application payload.
    pub plaintext: Vec<u8>,
    /// The per-message delivery-ACK key the sender put inside the ciphertext.
    /// Only the two endpoints hold it, so a relay cannot forge a DELIVERED.
    pub ack_key: [u8; ACK_KEY_LEN],
    /// The conversation it belongs to — what the host persists.
    pub key: ConversationKey,
    /// Whether the sender is cryptographically proven, not merely claimed.
    ///
    /// `false` only in one case: we accepted a conversation opened by someone
    /// whose certificate we did not have in hand, so the device key they
    /// announced has not been matched against anything they published. The
    /// message is still genuine ciphertext addressed to this device; it is the
    /// *name* on it that is unconfirmed. Callers surface this as
    /// `SenderProvenance::Claimed`, exactly as they do for the anonymous path.
    pub authenticated: bool,
    /// Device address from the verified certificate of the opened key.
    /// Never taken from the outer relay envelope or a routing alias.
    pub sender_device_id: Option<[u8; 32]>,
}

/// Whether a payload is one of ours, cheaply, without parsing it.
#[must_use]
pub fn is_ratchet_payload(payload: &[u8]) -> bool {
    payload.first() == Some(&RATCHET_E2E_MARKER)
}

/// Open a ratchet payload from `sender_node_id`.
///
/// `peer_devices` are the device X25519 keys that peer's verified certificates
/// carry, when the caller has them. They decide two things, and both of them
/// the same way — by whether the key a prologue announces is one the peer
/// published:
///
/// * whether the sender is reported as proven;
/// * whether a prologue may take back a conversation some stranger opened
///   first. It may, because announcing the published key and still producing a
///   frame that opens takes that key's secret.
///
/// Passing `None` never prevents a message from being read — it only means the
/// result comes back unauthenticated and displaces nothing, and a later frame
/// on the same conversation will settle it once the certificate has been
/// resolved.
/// Count one frame that would not open against `entry`, answering whether
/// that makes the conversation wedged ([`WEDGED_AFTER_FRAME_FAILURES`]).
fn count_frame_failure(entry: &mut Entry) -> bool {
    entry.frame_failures = entry.frame_failures.saturating_add(1);
    entry.frame_failures >= WEDGED_AFTER_FRAME_FAILURES
}

impl RatchetSpliceError {
    /// This refusal is compatible with an already delivered packet; it
    /// cannot justify resetting a live chain.
    #[must_use]
    pub fn is_unavailable_message_key(&self) -> bool {
        matches!(self, Self::Ratchet(RatchetError::MessageKeyUnavailable))
    }

    /// A fixed diagnostic category, without the underlying error's data.
    pub fn diagnostic_open_stage(&self) -> veil_proto::ipc::RatchetDiagnosticStage {
        use veil_proto::ipc::RatchetDiagnosticStage as Stage;
        match self {
            Self::NoLocalInstance => Stage::NoLocalInstance,
            Self::NotForThisDevice => Stage::WrongInstance,
            Self::NoSession => Stage::NoSession,
            Self::SenderKeyChanged => Stage::SenderKeyChanged,
            Self::WedgedConversationDropped => Stage::WedgedDropped,
            Self::PrologueRefused(error) | Self::Ratchet(error) => match error {
                RatchetError::MessageKeyUnavailable => Stage::MessageKeyUnavailable,
                RatchetError::AuthFailed => Stage::AuthenticationFailed,
                RatchetError::TooManySkipped(_) => Stage::SkipLimit,
                _ => Stage::OtherOpenRefused,
            },
            _ => Stage::OtherOpenRefused,
        }
    }
}

pub fn open(
    store: &RatchetStore,
    me: &RatchetIdentity,
    sender_node_id: &[u8; 32],
    payload: &[u8],
    peer_devices: Option<&PeerDeviceKeys>,
    now_unix: u64,
) -> Result<Opened, RatchetSpliceError> {
    open_with_authorization_time(
        store,
        me,
        sender_node_id,
        payload,
        peer_devices,
        now_unix,
        now_unix,
    )
}

fn open_with_authorization_time(
    store: &RatchetStore,
    me: &RatchetIdentity,
    sender_node_id: &[u8; 32],
    payload: &[u8],
    peer_devices: Option<&PeerDeviceKeys>,
    now_unix: u64,
    authorization_unix: u64,
) -> Result<Opened, RatchetSpliceError> {
    let mut opened = open_inner(
        store,
        me,
        sender_node_id,
        payload,
        peer_devices,
        now_unix,
        authorization_unix,
    )?;
    if opened.plaintext.len() < ACK_KEY_LEN {
        // Authenticated, so it came from the peer — but the peer built a
        // payload this version does not understand. Refuse rather than hand a
        // truncated application payload upward.
        return Err(RatchetSpliceError::Malformed(
            "plaintext shorter than its ack key",
        ));
    }
    let rest = opened.plaintext.split_off(ACK_KEY_LEN);
    opened
        .ack_key
        .copy_from_slice(&std::mem::replace(&mut opened.plaintext, rest));
    Ok(opened)
}

/// The (sender, recipient) instance ids a ratchet payload's header names,
/// read without opening it; None when it is not a ratchet payload.
///
/// For the refusal log. `NotForThisDevice` said only that a frame was keyed to
/// "another instance", and which one is the whole diagnosis: a sibling device
/// of this identity, a stale instance of this one, or somebody else entirely
/// each has a different fix.
pub fn payload_instances(payload: &[u8]) -> Option<([u8; 16], [u8; 16])> {
    if payload.len() <= HEADER_LEN || payload[0] != RATCHET_E2E_MARKER {
        return None;
    }
    let mut sender = [0u8; 16];
    sender.copy_from_slice(&payload[3..19]);
    let mut recipient = [0u8; 16];
    recipient.copy_from_slice(&payload[19..35]);
    Some((sender, recipient))
}

fn open_inner(
    store: &RatchetStore,
    me: &RatchetIdentity,
    sender_node_id: &[u8; 32],
    payload: &[u8],
    peer_devices: Option<&PeerDeviceKeys>,
    now_unix: u64,
    authorization_unix: u64,
) -> Result<Opened, RatchetSpliceError> {
    if payload.len() <= HEADER_LEN {
        return Err(RatchetSpliceError::Malformed("shorter than a header"));
    }
    if payload[0] != RATCHET_E2E_MARKER {
        return Err(RatchetSpliceError::Malformed("not a ratchet payload"));
    }
    if payload[1] != RATCHET_PAYLOAD_V1 {
        return Err(RatchetSpliceError::UnsupportedVersion(payload[1]));
    }
    let (kind, confirmation, blob) = if payload[2] == recovery::CONFIRM {
        let (nonce, blob) = payload[HEADER_LEN..]
            .split_at_checked(16)
            .ok_or(RatchetSpliceError::Malformed("short restart proof"))?;
        (
            KIND_PROLOGUE,
            Some(<[u8; 16]>::try_from(nonce).unwrap()),
            blob,
        )
    } else {
        (payload[2], None, &payload[HEADER_LEN..])
    };
    let mut sender_instance_id = [0u8; 16];
    sender_instance_id.copy_from_slice(&payload[3..19]);
    let mut recipient_instance_id = [0u8; 16];
    recipient_instance_id.copy_from_slice(&payload[19..35]);
    if recipient_instance_id != me.local_instance_id {
        return Err(RatchetSpliceError::NotForThisDevice);
    }

    let key = ConversationKey {
        local_instance_id: me.local_instance_id,
        peer_node_id: *sender_node_id,
        peer_instance_id: sender_instance_id,
    };
    let mut ad = associated_data(
        sender_node_id,
        &sender_instance_id,
        &me.local_node_id,
        &me.local_instance_id,
    );
    if let Some(n) = confirmation {
        recovery::bind(&mut ad, &n);
    }
    let held_context = HeldOpenContext {
        ad: &ad,
        kind,
        peer_devices,
        sender_instance: &sender_instance_id,
        now_unix,
        authorization_unix,
    };
    let mut rng = OsRatchetRng;

    let (message, frame) = match kind {
        KIND_PROLOGUE => {
            let message = InitialMessage::decode(blob)?;
            let frame = message.first_frame().to_vec();
            (Some(message), frame)
        }
        KIND_FRAME => (None, blob.to_vec()),
        _ => return Err(RatchetSpliceError::Malformed("unknown payload kind")),
    };

    // Whether this prologue proves its own authorship.
    //
    // A prologue is sealed to our *published* keys, so producing one proves
    // nothing on its own — that is the whole reason an established
    // conversation is never re-keyed by one. But a prologue that announces the
    // device key the peer's verified certificate publishes AND opens is a
    // different object: the root is derived against that key, so only the
    // holder of its secret can have built a frame that decrypts.
    //
    // The device is asked for as well as the key, and that is not belt and
    // braces. Holding the secret proves WHO, and a certificate binds that key
    // to one device of theirs; without the second half, a contact whose key we
    // verified once could mint an authenticated conversation per made-up
    // sender instance, and authenticated conversations are the ones eviction
    // may not touch (report15 V15-M5). A device that genuinely changes its
    // instance publishes a certificate saying so, and re-resolving it restores
    // the pair — so this heals rather than latches.
    let proves_authorship = message.as_ref().is_some_and(|m| {
        peer_devices
            .is_some_and(|d| d.contains(&sender_instance_id, m.initiator_ik(), authorization_unix))
    });

    // Whether an entry may be replaced by this prologue. Cheap, and read at
    // both ends of the key agreement below — the store is unlocked in between,
    // so what was true when the work started is re-asked before it lands.
    //
    // Two conversations may be displaced by a prologue that has proved its
    // authorship, and only those two:
    //
    // * one nothing has ever confirmed — a stranger who got in first holds it,
    //   and the contact whose certificate we verified is asking for it back;
    // * one we opened ourselves and have never heard a word back on — the peer
    //   is starting over, or both endpoints initiated at once. Crossed
    //   initiation retains a bounded second receive root rather than dropping
    //   already sealed messages.
    //
    // A proven, answered conversation is untouchable, so a stranger's prologue
    // and a replay of the peer's own both stop here — the second could
    // otherwise rewind a live chain.
    let displaceable =
        |e: &Entry| proves_authorship && (!e.ever_proven() || e.pending_prologue.is_some());

    // And a third, which needs the prologue OPENED to decide (owner's decision
    // 2д, 2026-09-23): a proven, answered conversation, when the prologue was
    // sealed after anything of the peer's that ever opened on it. That is a
    // peer that lost its state and started over — without this it could not
    // get back in until three of its messages had failed against the old
    // session and wedged it. A replay of how the peer started before was
    // sealed before what followed it, so it stays out, as a stranger's does.
    //
    // Deciding costs the key agreement below, so only a ration of prologues
    // get that far against a proven conversation; see `DISPLACE_TRY_INTERVAL_SECS`.
    let fresher = |e: &Entry, sealed_at: Option<u64>| {
        proves_authorship && sealed_at.is_some_and(|t| t > e.peer_sent_at)
    };
    // Set when the key agreement below runs ONLY to ask `fresher`. A prologue
    // that then turns out not to be fresher was never going to be read: it is
    // refused with what the held session said, not handed up as a message —
    // or a replayed prologue would deliver its first message twice.
    let mut only_to_ask_fresher: Option<RatchetSpliceError> = None;

    // An established conversation is never re-keyed by an inbound prologue.
    // Anyone can produce one — a prologue is sealed to our *published* key —
    // so honouring a second one would let any stranger who names the right two
    // device ids replace a live session and take the conversation down with it.
    // The frame behind the prologue is tried against the session we already
    // hold, which is what a legitimate repeat (the peer has not seen our reply
    // yet) actually needs.
    //
    // Symmetric work only, on state that has to be under the lock anyway: a
    // decrypt walks one chain and at most one Diffie-Hellman step.
    {
        let mut g = store.lock();
        if let Some(entry) = g.entries.get_mut(&key) {
            if !proves_authorship
                && entry.ever_proven()
                && peer_devices.is_some_and(|devices| {
                    devices.names_instance(&sender_instance_id, authorization_unix)
                        && !devices.contains(
                            &sender_instance_id,
                            &entry.peer_ik,
                            authorization_unix,
                        )
                        && !entry.crossed_receive.as_ref().is_some_and(|other| {
                            devices.contains(
                                &sender_instance_id,
                                &other.peer_ik,
                                authorization_unix,
                            )
                        })
                })
            {
                // A restart loses the previous certificate cache, while a
                // proven conversation deliberately survives key rotation.
                // Neither historical standing nor an instance name proves
                // the old key under the new certificate. Do not consume this
                // frame or silently acknowledge data the app cannot accept.
                // A fresh, currently authenticated prologue still takes the
                // normal replay/freshness admission path below.
                return Err(RatchetSpliceError::SenderKeyChanged);
            }
            match entry.open_held(&frame, &held_context, &mut rng) {
                Ok(HeldOpened {
                    plaintext,
                    authenticated,
                    sender_device_id,
                }) => {
                    g.commit_change(key);
                    // A frame that opened may have banked keys for the ones it
                    // arrived ahead of. Checked HERE, after the tag verified,
                    // for the same reason `last_used_at` moves here: a frame
                    // that failed must not be able to drive this either.
                    // The count is returned rather than logged: this crate
                    // has no logger, and a sweep is visible in the dirty marks
                    // it leaves behind anyway.
                    let _swept = g.enforce_skipped_budget();
                    return Ok(Opened {
                        plaintext,
                        ack_key: [0u8; ACK_KEY_LEN],
                        key,
                        authenticated,
                        sender_device_id,
                    });
                }
                Err(e) => {
                    // A BARE FRAME that will not open is the evidence that this
                    // session and the peer's have come apart — a prologue that
                    // fails is not, because starting over is exactly what a
                    // prologue is for.
                    //
                    // Nothing tells a SENDER that its frames are not being
                    // opened, so without this the peer keeps sending on a
                    // session nobody can read, forever. Give the conversation
                    // up and say so; the caller's answer is what gets the peer
                    // to start over.
                    let is_replay_of_our_own =
                        kind == KIND_PROLOGUE && entry.recognizes_prologue(blob);
                    // A consumed message key and an already accepted prologue
                    // cannot diagnose a broken conversation. Reject them
                    // without counting a wedge or asking the sender to reset
                    // its still-valid half. No plaintext or authority is granted.
                    if e == RatchetError::MessageKeyUnavailable {
                        return Err(RatchetSpliceError::Ratchet(
                            RatchetError::MessageKeyUnavailable,
                        ));
                    }
                    if is_replay_of_our_own {
                        // Preserve the crypto refusal (including downgrade
                        // attempts); only the reset policy differs here.
                        return Err(RatchetSpliceError::PrologueRefused(e));
                    }
                    // Whether this prologue gets to ask `fresher`. The very
                    // prologue this conversation was built from is known on
                    // sight and is never fresher.
                    let may_try = !displaceable(entry)
                        && kind == KIND_PROLOGUE
                        && !is_replay_of_our_own
                        && proves_authorship
                        && (entry.recovery.try_once(confirmation, blob)
                            || entry.last_displace_try.is_none_or(|at| {
                                at.elapsed().as_secs() >= DISPLACE_TRY_INTERVAL_SECS
                            }));
                    if may_try {
                        // Not counted yet: a peer that started over is not
                        // evidence of a wedge, and counting it first let its
                        // own restart wedge-drop the conversation and lose the
                        // message that would have let it in. Counted below if
                        // the answer is no.
                        entry.last_displace_try = Some(std::time::Instant::now());
                        only_to_ask_fresher = Some(RatchetSpliceError::Ratchet(e));
                    } else {
                        if kind == KIND_FRAME && count_frame_failure(entry) {
                            g.entries.remove(&key);
                            g.commit_change(key);
                            return Err(RatchetSpliceError::WedgedConversationDropped);
                        }
                        if !displaceable(entry) {
                            if kind == KIND_PROLOGUE {
                                return Err(RatchetSpliceError::PrologueRefused(e));
                            }
                            return Err(RatchetSpliceError::Ratchet(e));
                        }
                    }
                }
            }
        } else if kind != KIND_PROLOGUE {
            // No session. Only a prologue can start one; a bare frame is
            // unreadable and saying so is not a leak — the sender learns
            // nothing they did not send.
            return Err(RatchetSpliceError::NoSession);
        }
    }
    let message = message.ok_or(RatchetSpliceError::NoSession)?;

    // Every device key a sender could still have addressed us at, paired with
    // the mailbox seed published beside it. Derive each DH secret from the
    // same snapshot used for decapsulation, including during a rotation.
    //
    // NOT under the store's lock. This is the expensive half — one ML-KEM
    // decapsulation and two Diffie-Hellmans per candidate, every candidate on
    // a miss — and the store is one lock for every conversation this node
    // holds. Running it while holding that lock let anyone who addressed a
    // prologue at this device stall every other send and receive for the
    // duration, for the price of one encapsulation and an instance id they
    // chose themselves. The state this reads is our own key ring, which the
    // store does not own; what the store has to say is asked again below,
    // after the work, before anything lands.
    let mlkem_seeds = me.seed_ring.decrypt_seeds();
    let mut first_err: Option<RatchetSpliceError> = None;
    for mlkem_seed in mlkem_seeds.iter() {
        let ik_sk = veil_crypto::identity::derive_ratchet_x25519_sk(mlkem_seed);
        match pqxdh::accept(
            &ik_sk,
            mlkem_seed,
            pqxdh::Peers {
                initiator_node_id: sender_node_id,
                responder_node_id: &me.local_node_id,
                responder_instance_id: &me.local_instance_id,
            },
            &message,
            &ad,
            &mut rng,
        ) {
            Ok((plaintext, mut session)) => {
                if announces_tree(&plaintext, now_unix) {
                    session.note_peer_supports_tree();
                }
                let peer_ik = *message.initiator_ik();
                let authenticated_until = peer_devices
                    .and_then(|d| d.authorized_until(&sender_instance_id, &peer_ik))
                    .unwrap_or(0);
                let authenticated =
                    authenticated_until != 0 && authorization_unix <= authenticated_until;
                let mut g = store.lock();
                // Ask the store again. Another thread may have opened this
                // conversation while the agreement above ran unlocked, and the
                // same rule decides now as decided then: a conversation that is
                // proven and answered is not overwritten without freshness
                // evidence. A valid ciphertext alone can be a recording.
                // Displacing an existing entry needs no room — the count does
                // not move — so the quota is asked only when this would be a
                // new conversation. A store with nothing droppable left simply
                // does not keep the session: the message opened and still goes
                // up, because refusing to *read* a genuine message would be a
                // worse answer than refusing to remember the conversation.
                if let Some(entry) = g.entries.get_mut(&key)
                    && entry.recognizes_prologue(blob)
                {
                    // Another receiver may have admitted this prologue while
                    // PQXDH ran unlocked. Consume against its stored session;
                    // never hand up the independently opened plaintext twice.
                    let HeldOpened {
                        plaintext,
                        authenticated,
                        sender_device_id,
                    } = entry
                        .open_held(&frame, &held_context, &mut rng)
                        .map_err(RatchetSpliceError::PrologueRefused)?;
                    g.commit_change(key);
                    g.enforce_skipped_budget();
                    return Ok(Opened {
                        plaintext,
                        ack_key: [0u8; ACK_KEY_LEN],
                        key,
                        authenticated,
                        sender_device_id,
                    });
                }
                let sealed_at = sent_at(&plaintext, now_unix);
                // Recheck the live challenge under the store lock after the
                // expensive agreement. Never admit a recorded proof by time,
                // or after its conversation was removed or restored.
                let confirmed = authenticated
                    && confirmation.is_some()
                    && g.entries
                        .get(&key)
                        .is_some_and(|e| e.recovery.matches(confirmation, blob));
                if confirmation.is_some() && !confirmed {
                    if authenticated && let Some(held) = g.entries.get_mut(&key) {
                        held.recovery.issue(key, payload, blob, &plaintext);
                    }
                    return Err(RatchetSpliceError::PrologueRefused(
                        RatchetError::AuthFailed,
                    ));
                }
                let admit = match g.entries.get(&key) {
                    Some(_) if confirmed => Some(true),
                    // Replacing one we hold: allowed, and costs no room.
                    Some(e) if displaceable(e) => Some(true),
                    // A peer that started over, after everything it sent here.
                    Some(e) if fresher(e, sealed_at) => Some(true),
                    // Proven and answered. Untouchable, as it was before.
                    Some(_) => None,
                    // A conversation we do not have. This one has to fit.
                    None => Some(false),
                };
                if !confirmed
                    && authenticated
                    && let Some(held) = g.entries.get_mut(&key)
                    && (admit.is_none()
                        || (held.pending_prologue.is_some()
                            && held.peer_ik == peer_ik
                            && held.crossed_receive.is_some()
                            && !fresher(held, sealed_at)))
                {
                    held.recovery.issue(key, payload, blob, &plaintext);
                }
                if admit.is_none() {
                    let refusal = only_to_ask_fresher.unwrap_or(
                        RatchetSpliceError::PrologueRefused(RatchetError::AuthFailed),
                    );
                    // Cryptographically valid but older than the held peer
                    // send time, including after restore. A recorded prologue
                    // must neither wedge this chain nor reset the sender's.
                    if let RatchetSpliceError::Ratchet(error) = refusal {
                        return Err(RatchetSpliceError::PrologueRefused(error));
                    }
                    return Err(refusal);
                }
                if let Some(replaces) = admit
                    && (replaces || g.make_room(&key, now_unix))
                {
                    let mut incoming = Entry {
                        session,
                        crossed_receive: None,
                        peer_ik,
                        authenticated_until,
                        proven_before: false,
                        pending_prologue: None,
                        last_used_at: now_unix,
                        frame_failures: 0,
                        accepted_prologue: Some(blob[..PQXDH_PROLOGUE_LEN].to_vec()),
                        // After a confirmed clock discontinuity, only another live
                        // proof may replace this root, even after persistence.
                        peer_sent_at: if confirmed {
                            LIVE_PROOF_ONLY
                        } else {
                            sealed_at.unwrap_or(LIVE_PROOF_ONLY)
                        },
                        last_displace_try: None,
                        recovery: Default::default(),
                    };
                    let crossed = g.entries.get(&key).is_some_and(|e| {
                        proves_authorship && e.pending_prologue.is_some() && e.peer_ik == peer_ik
                    });
                    if crossed {
                        let mut held = g.entries.remove(&key).unwrap();
                        if !confirmed
                            && held.crossed_receive.is_some()
                            && !fresher(&held, sealed_at)
                        {
                            g.entries.insert(key, held);
                            return Err(RatchetSpliceError::PrologueRefused(
                                RatchetError::AuthFailed,
                            ));
                        }
                        // No outstanding offer survives a change of roots.
                        held.recovery.clear_offer();
                        // Canonical initiator is a device tuple, so it also
                        // works for two devices belonging to the same node.
                        // Do not pin an old unanswered chain beyond the fresh
                        // responder's linear skip limit: that would block a
                        // one-way peer restart rather than heal it.
                        // A live proof supersedes the older unanswered initiation.
                        let keep_local = !confirmed
                            && (me.local_node_id, me.local_instance_id)
                                < (*sender_node_id, sender_instance_id)
                            && held
                                .session
                                .send_position()
                                .is_some_and(|p| p.next as usize <= veil_ratchet::MAX_SKIP);
                        if keep_local {
                            held.peer_sent_at = held.peer_sent_at.max(incoming.peer_sent_at);
                            held.last_used_at = now_unix;
                            held.frame_failures = 0;
                            held.crossed_receive = Some(Box::new(incoming));
                            g.entries.insert(key, held);
                        } else {
                            held.crossed_receive = None;
                            incoming.peer_sent_at = incoming.peer_sent_at.max(held.peer_sent_at);
                            incoming.crossed_receive = Some(Box::new(held));
                            g.entries.insert(key, incoming);
                        }
                    } else {
                        g.entries.insert(key, incoming);
                    }
                    g.commit_change(key);
                    g.enforce_skipped_budget();
                }
                return Ok(Opened {
                    plaintext,
                    ack_key: [0u8; ACK_KEY_LEN],
                    key,
                    authenticated,
                    sender_device_id: if authenticated {
                        peer_devices.and_then(|devices| {
                            devices.device_for_key(
                                &sender_instance_id,
                                &peer_ik,
                                authorization_unix,
                            )
                        })
                    } else {
                        None
                    },
                });
            }
            // Keep the first refusal that says something. A wrong epoch fails
            // as `AuthFailed` and the next candidate is worth trying; a
            // downgrade attempt is a property of the frame and no candidate
            // will change it, so it must not be overwritten by the generic
            // failure of the last seed in the ring.
            Err(e) => {
                let e = RatchetSpliceError::Ratchet(e);
                if first_err.is_none()
                    || matches!(e, RatchetSpliceError::Ratchet(RatchetError::PqDowngrade))
                {
                    first_err = Some(e);
                }
            }
        }
    }
    // A corrupted confirmation must never trigger the legacy reset signal.
    if confirmation.is_some() {
        return Err(RatchetSpliceError::PrologueRefused(
            RatchetError::AuthFailed,
        ));
    }
    Err(first_err.unwrap_or(RatchetSpliceError::Ratchet(RatchetError::AuthFailed)))
}

// ── Peer ratchet-key directory ───────────────────────────────────────────────

/// The device X25519 keys one peer's verified certificates have published.
///
/// A SET, and that is the fix rather than an optimisation. A certificate is
/// per DEVICE, so a peer with a phone and a laptop publishes two of these —
/// and this held one key per NODE, so whichever sibling's certificate resolved
/// last overwrote the other. An authentic prologue from the overwritten device
/// then failed the comparison and was filed as unauthenticated, which costs
/// that conversation its claim on the slot and can cost the message its place
/// (report14 V14-M6).
///
/// Membership is the question being asked — "is this key one this identity
/// published?" — and the answer is as true of the second device as the first.
/// Retired keys stay in for the same reason the seed ring keeps retired
/// secrets: a peer working from a certificate we resolved last week announced
/// the key that was current then.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerDeviceKeys {
    /// Newest first, each key paired with the instance the certificate that
    /// carried it named. Small and linear on purpose: it is at most
    /// [`Self::MAX`] entries and a scan beats a hash on every one of them.
    ///
    /// The instance is half the fact, not decoration. A certificate says "this
    /// DEVICE of this identity publishes this key", and dropping the device
    /// left the weaker statement "this identity published this key somewhere" —
    /// which one verified key turns into an unlimited supply of authenticated
    /// conversations, one per made-up sender instance (report15 V15-M5).
    ///
    /// The third field is WHEN the certificate stops saying it. Verification
    /// checks validity once, at resolve time, and this cache is what the
    /// receive path consults afterwards — so a key from a certificate that has
    /// since expired went on authenticating conversations for as long as the
    /// process lived, and the authenticated bit is persisted, so it outlived
    /// that too (report16 V16-H1).
    keys: Vec<PublishedDeviceKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PublishedDeviceKey {
    instance: [u8; 16],
    key: [u8; 32],
    valid_from: u64,
    valid_until: u64,
    device: Option<[u8; 32]>,
}

impl PublishedDeviceKey {
    fn covers(&self, time: &std::ops::RangeInclusive<u64>) -> bool {
        !time.is_empty() && self.valid_from <= *time.start() && *time.end() <= self.valid_until
    }
}

impl PeerDeviceKeys {
    /// Devices-times-rotations kept for one peer.
    ///
    /// Bounds what one peer costs, and generously against the honest case: an
    /// identity with eight devices, or one device that rotated eight times
    /// since we last spoke, still authenticates.
    pub const MAX: usize = 8;

    /// Record a key from a verified certificate, with the device it named and
    /// the moment that certificate stops saying so. Newest wins the room.
    pub fn remember(&mut self, instance_id: [u8; 16], key: [u8; 32], valid_until: u64) {
        self.remember_with_device(instance_id, key, valid_until, None);
    }

    /// Remember a transport address only after its document subkey and the
    /// certificate signature/key/instance/validity binding have been checked.
    pub fn remember_with_device(
        &mut self,
        instance_id: [u8; 16],
        key: [u8; 32],
        valid_until: u64,
        device: Option<[u8; 32]>,
    ) {
        self.remember_verified_device(instance_id, key, 0..=valid_until, device);
    }

    /// Retain the effective signed window for a subsequently verified open.
    pub fn remember_verified_device(
        &mut self,
        instance_id: [u8; 16],
        key: [u8; 32],
        validity: std::ops::RangeInclusive<u64>,
        device: Option<[u8; 32]>,
    ) {
        if let Some(at) = self
            .keys
            .iter()
            .position(|entry| entry.instance == instance_id && entry.key == key)
        {
            self.keys.remove(at);
        } else if self.keys.len() == Self::MAX {
            // Evict before inserting so a full directory does not double its allocation.
            self.keys.pop();
        }
        self.keys.insert(
            0,
            PublishedDeviceKey {
                instance: instance_id,
                key,
                valid_from: *validity.start(),
                valid_until: *validity.end(),
                device,
            },
        );
    }

    /// Whether `key` came from a certificate this peer published FOR THIS
    /// DEVICE.
    ///
    /// All three, because the certificate binds all three. Asking only about
    /// the key answers a question nobody needs: any device of this identity,
    /// which is precisely the licence to invent instances. And asking without
    /// `now` answers a question about the past: a certificate said this once,
    /// and it may have stopped saying it since.
    #[must_use]
    pub fn contains(&self, instance_id: &[u8; 16], key: &[u8; 32], now_unix: u64) -> bool {
        self.authorized_until(instance_id, key)
            .is_some_and(|until| now_unix <= until)
    }

    /// When the certificate that named this (device, key) pair stops saying
    /// so, or `None` if none did.
    ///
    /// The conversation keeps this rather than a bit, so "proven" can stop
    /// being true the way the certificate behind it does (report17 V17-H1).
    #[must_use]
    pub fn authorized_until(&self, instance_id: &[u8; 16], key: &[u8; 32]) -> Option<u64> {
        self.keys
            .iter()
            .find(|entry| &entry.instance == instance_id && &entry.key == key)
            .map(|entry| entry.valid_until)
    }

    /// Exact cryptographic key and instance, not an outer transport claim.
    fn device_for_key(
        &self,
        instance: &[u8; 16],
        key: &[u8; 32],
        now_unix: u64,
    ) -> Option<[u8; 32]> {
        self.keys
            .iter()
            .find(|entry| {
                &entry.instance == instance && &entry.key == key && now_unix <= entry.valid_until
            })
            .and_then(|entry| entry.device)
    }

    /// A verified certificate for this exact instance AND physical device.
    /// A session's old delegation alone must not authorize an identity alias.
    #[must_use]
    pub fn proves_instance_device(
        &self,
        instance: &[u8; 16],
        device: &[u8; 32],
        now_unix: u64,
    ) -> bool {
        self.proves_instance_device_during(instance, device, &(now_unix..=now_unix))
    }

    pub fn proves_instance_device_during(
        &self,
        instance: &[u8; 16],
        device: &[u8; 32],
        time: &std::ops::RangeInclusive<u64>,
    ) -> bool {
        self.keys.iter().any(|entry| {
            &entry.instance == instance
                && entry.device.as_ref() == Some(device)
                && entry.covers(time)
        })
    }

    /// Whether an unexpired verified certificate names this instance.
    #[must_use]
    pub fn names_instance(&self, instance: &[u8; 16], now_unix: u64) -> bool {
        self.names_instance_during(instance, &(now_unix..=now_unix))
    }

    pub fn names_instance_during(
        &self,
        instance: &[u8; 16],
        time: &std::ops::RangeInclusive<u64>,
    ) -> bool {
        self.keys
            .iter()
            .any(|entry| &entry.instance == instance && entry.covers(time))
    }

    /// The most recently published key, for callers that need ONE — a
    /// diagnostic, or a readiness check.
    #[must_use]
    pub fn newest(&self) -> Option<[u8; 32]> {
        self.keys.first().map(|entry| entry.key)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

/// `peer_node_id → the device keys that peer's verified certificates carry`.
///
/// The exact counterpart of [`PeerMlKemCache`](crate::PeerMlKemCache), written
/// by whatever resolves and verifies certificates and read on the receive path,
/// which is synchronous and cannot walk a DHT. A miss costs authentication for
/// that one message, never readability.
pub type PeerRatchetKeyCache = std::collections::HashMap<[u8; 32], PeerDeviceKeys>;

// ── The handle both paths hold ───────────────────────────────────────────────

/// Everything a send or a receive path needs to run the ratchet.
///
/// One type rather than five loose fields on two contexts, because the five
/// are only ever useful together: a node missing any of them cannot ratchet at
/// all, and the shape makes that a single `Option` instead of a combination
/// that has to be checked consistently in two crates.
///
/// Cheap to clone — every field is an `Arc` or an identifier.
#[derive(Clone)]
pub struct RatchetRuntime {
    /// The conversations, which the host persists.
    pub store: std::sync::Arc<RatchetStore>,
    /// Our mailbox keys, current and still-usable retired.
    ///
    /// Behind a lock for the same reason `local_instance_id` is: a deniable
    /// boot starts under a placeholder identity and is PROMOTED to the real
    /// one while the node runs. This used to be a snapshot taken once at
    /// construction, so after a promotion the node published one identity's
    /// keys and opened with the placeholder's — every peer sealed to something
    /// this node could not decapsulate, and every direct frame failed
    /// authentication for the life of the process.
    pub seed_ring: std::sync::Arc<std::sync::RwLock<std::sync::Arc<MlKemSeedRing>>>,
    /// Our node id — swapped by the same promotion, for the same reason.
    pub local_node_id: std::sync::Arc<std::sync::RwLock<[u8; 32]>>,
    /// Which of our devices we are, mirroring the active sovereign identity.
    ///
    /// Behind a lock and optional because both are true of the thing it
    /// mirrors: a node can run with no sovereign identity at all (and must —
    /// that is a standing decision), and an identity can be swapped while the
    /// node runs. Reading it per message is what keeps a swap from leaving one
    /// path addressing a device that is no longer us.
    pub local_instance_id: std::sync::Arc<std::sync::RwLock<Option<[u8; 16]>>>,
    /// Peers' device keys, from their verified certificates.
    pub peer_ratchet_keys: std::sync::Arc<std::sync::RwLock<PeerRatchetKeyCache>>,
}

impl std::fmt::Debug for RatchetRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RatchetRuntime")
            .field("conversations", &self.store.len())
            .field("has_instance", &self.identity().is_some())
            .finish_non_exhaustive()
    }
}

impl RatchetRuntime {
    /// Re-point this runtime at the identity now in force.
    ///
    /// A deniable boot runs under a placeholder and is promoted later. Before
    /// this existed the ring was a snapshot taken at construction, so after a
    /// promotion the node published one identity's keys and opened with the
    /// placeholder's: peers sealed to a key it could not decapsulate and every
    /// direct frame failed authentication, silently, for the life of the
    /// process. `local_instance_id` already followed the swap; these two are
    /// the rest of the same identity and have to follow it together.
    pub fn adopt_identity(&self, node_id: [u8; 32], ring: std::sync::Arc<MlKemSeedRing>) {
        *self
            .local_node_id
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = node_id;
        *self
            .seed_ring
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ring;
    }

    /// Our half of a conversation, or `None` when this node has no device
    /// identity to speak as and therefore nothing a peer could address.
    #[must_use]
    pub fn identity(&self) -> Option<RatchetIdentity> {
        let instance = (*self
            .local_instance_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner))?;
        Some(RatchetIdentity {
            local_node_id: *self
                .local_node_id
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            local_instance_id: instance,
            seed_ring: std::sync::Arc::clone(
                &self
                    .seed_ring
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            ),
        })
    }

    /// The device key `peer` published, if a verified certificate for them has
    /// been resolved. `None` costs authentication for one message, never
    /// readability.
    #[must_use]
    /// Drop every conversation held with this peer, so the next thing sealed
    /// for them starts a new key agreement.
    ///
    /// The answer to a peer saying our frames no longer open at their end. We
    /// cannot verify that claim — it arrives unauthenticated — and do not need
    /// to: the cost of believing a false one is a single extra prologue, while
    /// the cost of ignoring a true one is a conversation that never recovers.
    ///
    /// Returns how many were dropped.
    pub fn forget_peer(&self, peer_node_id: &[u8; 32]) -> usize {
        let keys: Vec<_> = {
            let g = self.store.lock();
            g.entries
                .keys()
                .filter(|k| &k.peer_node_id == peer_node_id)
                .copied()
                .collect()
        };
        keys.iter().filter(|k| self.store.forget(k)).count()
    }

    /// Reset only the physical device that reported an unopenable frame.
    /// The caller must establish the device through a verified document
    /// signature or its authenticated transport session, never an app claim.
    ///
    /// Sovereign instance ids are the first 16 bytes of the device id. Keep
    /// both addressing forms (identity and physical key), but preserve every
    /// sibling's independent chain. A legacy peer may use an arbitrary
    /// instance id: retain that fallback only when exactly one instance is
    /// held. An ambiguous old reply must not discard several healthy devices.
    pub fn forget_peer_device(&self, peer_node_id: &[u8; 32], device_id: &[u8; 32]) -> usize {
        let instance: [u8; 16] = device_id[..16].try_into().expect("fixed device id prefix");
        let keys: Vec<_> = {
            let g = self.store.lock();
            let all: Vec<_> = g
                .entries
                .keys()
                .filter(|key| &key.peer_node_id == peer_node_id || &key.peer_node_id == device_id)
                .copied()
                .collect();
            let exact: Vec<_> = all
                .iter()
                .filter(|key| key.peer_instance_id == instance)
                .copied()
                .collect();
            if exact.is_empty()
                && peer_node_id == device_id
                && all.first().is_some_and(|first| {
                    all.iter()
                        .all(|key| key.peer_instance_id == first.peer_instance_id)
                })
            {
                all
            } else {
                exact
            }
        };
        keys.iter().filter(|key| self.store.forget(key)).count()
    }

    /// Diagnostic: is a conversation with this peer stored, and has it ever
    /// opened anything?
    ///
    /// Having been proven is what makes a conversation untouchable by an
    /// inbound prologue (see `displaceable` in [`open`]), so when frames from
    /// a peer stop opening it is the one fact that says whether the
    /// conversation can still recover or is wedged for good. Read-only, no key
    /// material.
    ///
    /// EVER proven, not proven now: the caller is asking whether a prologue
    /// could rescue this conversation, and the answer to that does not change
    /// when a certificate lapses. What lapsing changes is the provenance shown
    /// for a message, which is [`Opened::authenticated`].
    pub fn peer_entry_authenticated(&self, peer_node_id: &[u8; 32]) -> Option<bool> {
        let g = self.store.lock();
        g.entries
            .iter()
            .find(|(k, _)| &k.peer_node_id == peer_node_id)
            .map(|(_, e)| e.ever_proven())
    }

    /// The most recent device key this peer published, for callers that need
    /// ONE — a readiness check, a diagnostic. Authentication asks
    /// [`peer_devices`](Self::peer_devices) instead: a peer has one key PER
    /// DEVICE and any of them proves the identity.
    pub fn published_ik(&self, peer_node_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.peer_devices(peer_node_id).and_then(|d| d.newest())
    }

    /// Every device key this peer's verified certificates have carried.
    #[must_use]
    pub fn peer_devices(&self, peer_node_id: &[u8; 32]) -> Option<PeerDeviceKeys> {
        self.peer_ratchet_keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_node_id)
            .cloned()
    }

    /// The unique delegated identity and instance whose verified certificate
    /// names this physical device. A relayed reply has no live handshake to
    /// supply that binding, but must still seal under the identity, not the
    /// transport address. This selects a certificate lookup; sealing must
    /// resolve that exact instance again. Expired, absent or ambiguous evidence
    /// supplies no alias. Routes, instance prefixes and persisted conversations
    /// alone never establish membership.
    #[must_use]
    pub fn verified_pairing_for_device(
        &self,
        device: &[u8; 32],
        now_unix: u64,
    ) -> Option<([u8; 32], [u8; 16])> {
        let keys = self
            .peer_ratchet_keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut pairing = None;
        for (identity, devices) in keys.iter() {
            // A device's self identity is already its transport address; it
            // is not a competing delegation. Linking keeps that physical key
            // while adopting an identity, so the old self certificate may
            // remain valid alongside the current delegated one.
            if identity == device {
                continue;
            }
            for entry in &devices.keys {
                if entry.device.as_ref() != Some(device) || now_unix > entry.valid_until {
                    continue;
                }
                let candidate = (*identity, entry.instance);
                if pairing.is_some_and(|held| held != candidate) {
                    return None;
                }
                pairing = Some(candidate);
            }
        }
        pairing
    }

    /// Prefer an endpoint that has actually answered us over an arbitrary
    /// registry row. This is a routing hint only: sealing still resolves a
    /// current certificate for the exact instance. Never select an unproven,
    /// expired or send-only conversation, nor compare different peers' clocks.
    pub fn reply_instance(&self, peer: &[u8; 32], now_unix: u64) -> Option<[u8; 16]> {
        let identity = self.identity()?;
        let devices = self.peer_devices(peer)?;
        let store = self.store.lock();
        store
            .entries
            .iter()
            .filter(|(key, entry)| {
                key.local_instance_id == identity.local_instance_id
                    && &key.peer_node_id == peer
                    && entry.peer_sent_at != 0
                    && entry.authenticated_until >= now_unix
                    && devices.contains(&key.peer_instance_id, &entry.peer_ik, now_unix)
            })
            .max_by_key(|(key, entry)| (entry.last_used_at, key.peer_instance_id))
            .map(|(key, _)| key.peer_instance_id)
    }

    /// Find the identity whose verified certificates name the payload's sending
    /// instance, or an existing conversation after restart, including a retained
    /// prologue whose sender has not yet received an answer.
    /// This chooses a decryption context, never grants provenance:
    /// `open_payload` must still authenticate the ciphertext and device key.
    /// Ambiguous instance IDs fail closed rather than depend on map order.
    pub fn peer_identity_for_payload(&self, payload: &[u8], now_unix: u64) -> Option<[u8; 32]> {
        self.peer_identity_for_payload_during(payload, &(now_unix..=now_unix))
    }

    pub fn peer_identity_for_payload_during(
        &self,
        payload: &[u8],
        time: &std::ops::RangeInclusive<u64>,
    ) -> Option<[u8; 32]> {
        let (instance, recipient_instance) = payload_instances(payload)?;
        let keys = self
            .peer_ratchet_keys
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let mut identities = keys
            .iter()
            .filter(|(_, devices)| devices.names_instance_during(&instance, time))
            .map(|(identity, _)| *identity);
        if let Some(identity) = identities.next() {
            return identities.next().is_none().then_some(identity);
        }
        drop(keys);
        // The host restores ratchet state before ephemeral certificate/session
        // caches. Relayed envelopes name physical devices, whereas conversation
        // keys and AEAD associated data name identities. Without this lookup a
        // valid resumed frame gets NoSession under the physical address, and
        // the signed error makes the sender destroy its correct conversation.
        // A sender keeps attaching its original prologue until it receives an
        // answer. That still carries frames for the held conversation; refusing
        // its context here opens under the physical address instead, fails AEAD
        // and asks the sender to destroy its correct half after every restart.
        // Only select a uniquely held context: this cannot authorize a device,
        // refresh a certificate, or teach a route. Prologue replacement retains
        // open_inner's verified-authorship and freshness requirements. The
        // exact local instance and sending instance must match uniquely, and
        // open_payload still verifies the tag under that identity's keys.
        if payload[1] != RATCHET_PAYLOAD_V1
            || !matches!(payload[2], KIND_FRAME | KIND_PROLOGUE | recovery::CONFIRM)
            || self.identity()?.local_instance_id != recipient_instance
        {
            return None;
        }
        let held = self.store.lock();
        let mut contexts = held.entries.keys().filter(|key| {
            key.local_instance_id == recipient_instance && key.peer_instance_id == instance
        });
        let identity = contexts.next()?.peer_node_id;
        contexts.next().is_none().then_some(identity)
    }

    /// Seal for a peer whose certificate the caller has verified. See [`seal`].
    pub fn seal_for(
        &self,
        peer: PeerRatchetKeys<'_>,
        app_payload: &[u8],
        now_unix: u64,
    ) -> Result<(Vec<u8>, [u8; ACK_KEY_LEN]), RatchetSpliceError> {
        let me = self.identity().ok_or(RatchetSpliceError::NoLocalInstance)?;
        seal(&self.store, &me, peer, app_payload, now_unix)
    }

    /// Open a payload from `sender_node_id`. See [`open`].
    pub fn open_payload(
        &self,
        sender_node_id: &[u8; 32],
        payload: &[u8],
        now_unix: u64,
    ) -> Result<Opened, RatchetSpliceError> {
        self.open_payload_during(sender_node_id, payload, now_unix, &(now_unix..=now_unix))
    }

    /// Check the entire calendar interval for sender authority. Keep local
    /// bookkeeping and local seed-retirement timestamps on their own clock.
    pub fn open_payload_during(
        &self,
        sender_node_id: &[u8; 32],
        payload: &[u8],
        now_unix: u64,
        time: &std::ops::RangeInclusive<u64>,
    ) -> Result<Opened, RatchetSpliceError> {
        if time.is_empty() {
            return Err(RatchetSpliceError::CertificateTimeUnavailable);
        }
        let me = self.identity().ok_or(RatchetSpliceError::NoLocalInstance)?;
        let devices = self.peer_devices(sender_node_id).map(|mut devices| {
            devices.keys.retain(|entry| entry.covers(time));
            devices
        });
        open_with_authorization_time(
            &self.store,
            &me,
            sender_node_id,
            payload,
            devices.as_ref(),
            now_unix,
            *time.end(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DK_SEED_BYTES, EK_BYTES, MLKEM_SEED_MIN_OVERLAP_SECS};

    const NOW: u64 = 1_800_000_000;

    /// One published device key, as the peer directory now holds them.
    ///
    /// A peer has one key PER DEVICE, and the cache keeps the set. These tests
    /// speak for one device each, so the set has one member.
    ///
    /// The instance is required rather than defaulted: the receive path asks
    /// for the pair, and a helper that invented an instance would make every
    /// test here pass against a directory that had forgotten which device
    /// published what.
    fn dev(instance_id: [u8; 16], pk: &[u8; 32]) -> PeerDeviceKeys {
        let mut d = PeerDeviceKeys::default();
        d.remember(instance_id, *pk, u64::MAX);
        d
    }

    #[test]
    fn device_proof_follows_the_opened_key_instance_and_certificate_window() {
        let (a, b) = (device(0xA9), device(0xB9));
        let transport = [0xD9; 32];
        let a_pk = a.ratchet_pk();
        let mut published = PeerDeviceKeys::default();
        published.remember_with_device(a.instance_id, a_pk, NOW + 5, Some(transport));
        assert!(published.proves_instance_device(&a.instance_id, &transport, NOW));
        assert!(!published.proves_instance_device(&[0; 16], &transport, NOW));
        assert!(!published.proves_instance_device(&a.instance_id, &[0; 32], NOW));
        assert!(!published.proves_instance_device(&a.instance_id, &transport, NOW + 6));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"proof", NOW)
            .unwrap()
            .0;
        let opened = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&published),
            NOW,
        )
        .unwrap();
        assert!(opened.authenticated);
        assert_eq!(opened.sender_device_id, Some(transport));
        assert_eq!(published.device_for_key(&[0; 16], &a_pk, NOW), None);
        assert_eq!(
            published.device_for_key(&a.instance_id, &[0; 32], NOW),
            None
        );
        assert_eq!(
            published.device_for_key(&a.instance_id, &a_pk, NOW + 6),
            None
        );
        // Persisted authentication alone is insufficient to manufacture a
        // transport device when the current verified cache lacks that key.
        let mut other_key = PeerDeviceKeys::default();
        other_key.remember_with_device(a.instance_id, [0; 32], NOW + 5, Some([0xF9; 32]));
        let payload = seal(
            &a.store,
            &a.me(),
            keys(&b, &ek, &pk),
            b"no guessed device",
            NOW,
        )
        .unwrap()
        .0;
        let refused = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&other_key),
            NOW,
        );
        assert!(matches!(refused, Err(RatchetSpliceError::SenderKeyChanged)));
        // Refusing a changed key grants no device authority and consumes no
        // message key. The same frame still opens with its actual certificate.
        let opened = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&published),
            NOW,
        )
        .unwrap();
        assert!(opened.authenticated);
        assert_eq!(opened.sender_device_id, Some(transport));
    }

    struct Device {
        node_id: [u8; 32],
        instance_id: [u8; 16],
        ring: std::sync::Arc<MlKemSeedRing>,
        store: RatchetStore,
    }

    fn device(tag: u8) -> Device {
        let seed = [tag; DK_SEED_BYTES];
        let (ek, _) = crate::keypair_from_dk_seed(&seed).expect("keypair");
        Device {
            node_id: [tag; 32],
            instance_id: [tag; 16],
            ring: std::sync::Arc::new(MlKemSeedRing::new(0, seed, ek)),
            store: RatchetStore::new(),
        }
    }

    impl Device {
        fn me(&self) -> RatchetIdentity {
            RatchetIdentity {
                local_node_id: self.node_id,
                local_instance_id: self.instance_id,
                seed_ring: std::sync::Arc::clone(&self.ring),
            }
        }
        fn ek(&self) -> [u8; EK_BYTES] {
            self.ring.current_ek()
        }
        fn ratchet_pk(&self) -> [u8; 32] {
            self.ring.current_ratchet_pk()
        }
    }

    fn keys<'a>(d: &'a Device, ek: &'a [u8; EK_BYTES], pk: &'a [u8; 32]) -> PeerRatchetKeys<'a> {
        PeerRatchetKeys {
            node_id: &d.node_id,
            instance_id: &d.instance_id,
            mlkem_ek: ek,
            ratchet_pk: pk,
            // The tests run around 0 and 1_000; far enough out that a
            // certificate's own end never decides a case that is about
            // something else, and every case that IS about it says so.
            authorized_until_unix: u64::MAX,
        }
    }

    /// Alice seals to Bob; Bob opens it. Returns Bob's result.
    fn a_to_b(a: &Device, b: &Device, msg: &[u8]) -> Result<Opened, RatchetSpliceError> {
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(b, &ek, &pk), msg, NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
    }

    /// Sealing to a certificate that has stopped vouching is refused, and the
    /// conversation is left exactly as it was.
    ///
    /// Every cache in front of the seal has its own idea of freshness, and the
    /// two keyed by device tested only how long ago a row was read — so a live
    /// session named a device and the send sealed to a certificate that had
    /// expired up to a cache TTL earlier (report20 V18-M12). This is the check
    /// that does not depend on those caches being right.
    #[test]
    fn a_certificate_that_has_expired_is_not_sealed_to() {
        let a = device(1);
        let b = device(2);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let until = NOW + 100;
        let seal_at = |at: u64| {
            seal(
                &a.store,
                &a.me(),
                PeerRatchetKeys {
                    node_id: &b.node_id,
                    instance_id: &b.instance_id,
                    mlkem_ek: &ek,
                    ratchet_pk: &pk,
                    authorized_until_unix: until,
                },
                b"hello",
                at,
            )
        };

        // The last second of the window is still inside it: a boundary that
        // refuses one second early would drop live traffic every rotation.
        seal_at(until).expect("the last second the owner signed for is still theirs");

        // One second past it is not.
        assert_eq!(
            seal_at(until + 1),
            Err(RatchetSpliceError::CertificateExpired {
                valid_until_unix: until,
                now_unix: until + 1,
            }),
            "a message was sealed to a certificate whose owner had stopped \
             standing behind it"
        );

        // Fail-CLOSED, not fail-broken: the refusal touched nothing, so a send
        // under a current certificate still works and B can still read it.
        let payload = seal(
            &a.store,
            &a.me(),
            PeerRatchetKeys {
                node_id: &b.node_id,
                instance_id: &b.instance_id,
                mlkem_ek: &ek,
                ratchet_pk: &pk,
                authorized_until_unix: until + 1_000,
            },
            b"after renewal",
            until + 1,
        )
        .expect("a renewed certificate seals")
        .0;
        let a_pk = a.ratchet_pk();
        let opened = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            until + 1,
        )
        .expect("B opens what the renewed certificate sealed");
        assert_eq!(opened.plaintext.as_slice(), b"after renewal");
    }

    /// A device that was legitimate stops being proven when its certificate
    /// stops saying so.
    ///
    /// The conversation still DECRYPTS — the keys are the keys, and revoking a
    /// device does not un-agree a root. What ends is the standing: the sender
    /// is no longer shown as proven, so it no longer bypasses the budget for
    /// unproven senders. A bit could not express that, and a bit is what was
    /// persisted (report17 V17-H1).
    #[test]
    fn a_proven_peer_stops_being_proven_when_its_certificate_does() {
        let a = device(1);
        let b = device(2);
        let expires = NOW + 100;

        // A seals to B out of a certificate good until `expires`.
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(
            &a.store,
            &a.me(),
            PeerRatchetKeys {
                node_id: &b.node_id,
                instance_id: &b.instance_id,
                mlkem_ek: &ek,
                ratchet_pk: &pk,
                authorized_until_unix: expires,
            },
            b"hello",
            NOW,
        )
        .expect("seal")
        .0;
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("B opens");

        // B answers twice: once inside the certificate's window, once after.
        let reply = |at: u64| {
            let (ek, pk) = (a.ek(), a.ratchet_pk());
            seal(
                &b.store,
                &b.me(),
                PeerRatchetKeys {
                    node_id: &a.node_id,
                    instance_id: &a.instance_id,
                    mlkem_ek: &ek,
                    ratchet_pk: &pk,
                    authorized_until_unix: u64::MAX,
                },
                b"and back",
                at,
            )
            .expect("seal")
            .0
        };
        let inside = reply(NOW);
        let outside = reply(NOW + 1);

        // Inside: proven, as it always was.
        let opened = open(
            &a.store,
            &a.me(),
            &b.node_id,
            &inside,
            Some(&dev(b.instance_id, &b.ratchet_pk())),
            expires - 1,
        )
        .expect("A opens");
        assert!(
            opened.authenticated,
            "premise: a live certificate proves the peer"
        );

        // Outside: the same session, the same keys — it opens, and it is no
        // longer proven.
        let opened = open(&a.store, &a.me(), &b.node_id, &outside, None, expires + 1)
            .expect("the conversation still decrypts after the certificate lapses");
        assert!(
            !opened.authenticated,
            "a device kept its proven standing after its certificate expired"
        );
    }

    #[test]
    fn a_held_authorization_cannot_replace_current_sender_certificate_evidence() {
        let a = device(1);
        let b = device(2);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let initial = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"initial", NOW)
            .expect("A seals from a verified B cert")
            .0;
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &initial,
            Some(&dev(a.instance_id, &a.ratchet_pk())),
            NOW,
        )
        .unwrap();
        let evidence = dev(b.instance_id, &b.ratchet_pk());
        let empty = PeerDeviceKeys::default();
        for (index, current, expected) in [
            (0, None, false),
            (1, Some(&empty), false),
            (2, Some(&evidence), true),
        ] {
            let (ek, pk) = (a.ek(), a.ratchet_pk());
            let reply = seal(&b.store, &b.me(), keys(&a, &ek, &pk), &[index], NOW + 1)
                .unwrap()
                .0;
            let opened = open(&a.store, &a.me(), &b.node_id, &reply, current, NOW + 1)
                .expect("ciphertext remains readable");
            assert_eq!(opened.plaintext, vec![index]);
            assert_eq!(
                opened.authenticated, expected,
                "historical proof must not override missing current device evidence"
            );
        }
    }

    /// And it survives a restart the same way, because the stamp is what is
    /// written down.
    #[test]
    fn the_authorization_stamp_is_persisted_and_a_bare_bit_is_not_believed() {
        // A real conversation, so the session inside the blob is a real one.
        let a = device(3);
        let b = device(4);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW).expect("seal");
        let blob = {
            let mut g = a.store.lock();
            let entry = g.entries.values_mut().next().expect("entry");
            entry.authenticated_until = NOW + 500;
            entry.encode()
        };
        let back = Entry::decode(&blob).expect("decode");
        assert_eq!(
            back.authenticated_until,
            NOW + 500,
            "the stamp did not survive being written down"
        );
        assert!(back.is_authenticated(NOW));
        assert!(
            !back.is_authenticated(NOW + 501),
            "a restored conversation is proven forever again"
        );

        // A blob from a build that had only the bit: everything up to the
        // stamp, and the byte still says "yes, once".
        let older = &blob_as_written_before_the_stamp(&blob);
        assert_eq!(older[4 + 1 + 32], 1, "premise: the bit says proven");
        let restored = Entry::decode(older).expect("an older blob still loads");
        assert_eq!(
            restored.authenticated_until, 0,
            "a bit with no expiry was restored as proof, which is what \
             outlived every revocation"
        );
        assert!(
            !restored.is_authenticated(NOW),
            "the peer is shown as proven on the strength of a bit"
        );
    }

    /// A bare bit is not proof of standing, and it is still proof of history.
    ///
    /// The migration answered the first question and, by answering it with the
    /// same field, answered the second one too: `ever_proven` was derived from
    /// the stamp, so a conversation restored from an older blob came back
    /// droppable. That is exactly what the doc on `ever_proven` forbids — a
    /// conversation whose evidence has merely gone stale must not become a
    /// slot an inbound prologue may take — and an upgrade is the one moment
    /// when every conversation on the device is in that state at once
    /// (report18 V18-H1).
    #[test]
    fn a_legacy_bit_costs_standing_and_not_the_conversation() {
        let a = device(5);
        let b = device(6);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW).expect("seal");
        let blob = {
            let mut g = a.store.lock();
            let entry = g.entries.values_mut().next().expect("entry");
            entry.authenticated_until = NOW + 500;
            entry.encode()
        };

        let older = &blob_as_written_before_the_stamp(&blob);
        assert_eq!(older[4 + 1 + 32], 1, "premise: the bit says proven");
        let restored = Entry::decode(older).expect("an older blob still loads");

        assert_eq!(
            restored.authenticated_until, 0,
            "a bit with no expiry was restored as standing"
        );
        assert!(!restored.is_authenticated(NOW), "shown as proven on a bit");
        assert!(
            restored.ever_proven(),
            "an upgrade forgot that this conversation was ever vouched for"
        );
        assert!(
            !restored.droppable(),
            "an upgrade made a proven conversation a slot a stranger may take"
        );

        // And it survives being written down again, or the next save undoes
        // the migration.
        let again = Entry::decode(&restored.encode()).expect("round trip");
        assert!(again.ever_proven(), "re-encoding dropped the history");
        assert!(
            !again.is_authenticated(NOW),
            "re-encoding invented standing"
        );
    }

    /// One peer, two devices, and both of them are that peer.
    ///
    /// A certificate is per DEVICE, so a peer with a phone and a laptop
    /// publishes two device keys. The directory held ONE key per node, so
    /// whichever sibling's certificate resolved last overwrote the other — and
    /// an authentic prologue from the overwritten device then failed the
    /// comparison and was filed as merely claimed (report14 V14-M6). The
    /// message still opened; what it lost was its name, and with it the right
    /// to take back a conversation a stranger opened first.
    #[test]
    fn either_device_of_one_peer_authenticates() {
        fn peer_device(node: u8, instance: u8, seed_tag: u8) -> Device {
            let seed = [seed_tag; DK_SEED_BYTES];
            let (ek, _) = crate::keypair_from_dk_seed(&seed).expect("keypair");
            Device {
                node_id: [node; 32],
                instance_id: [instance; 16],
                ring: std::sync::Arc::new(MlKemSeedRing::new(0, seed, ek)),
                store: RatchetStore::new(),
            }
        }

        let me = device(9);
        // ONE identity: same node id, two of its devices.
        let phone = peer_device(5, 0xA1, 0x11);
        let laptop = peer_device(5, 0xB2, 0x22);
        assert_eq!(phone.node_id, laptop.node_id);
        assert_ne!(
            phone.ratchet_pk(),
            laptop.ratchet_pk(),
            "two devices of one identity publish two device keys — if they \
             published one, this test is about nothing"
        );

        // What the directory holds after both certificates have been resolved.
        let mut published = PeerDeviceKeys::default();
        published.remember(phone.instance_id, phone.ratchet_pk(), u64::MAX);
        published.remember(laptop.instance_id, laptop.ratchet_pk(), u64::MAX);
        assert_eq!(published.len(), 2, "one slot per node is the defect");

        let seal_to_me = |from: &Device, body: &[u8]| {
            let (ek, pk) = (me.ek(), me.ratchet_pk());
            seal(&from.store, &from.me(), keys(&me, &ek, &pk), body, NOW)
                .expect("seal")
                .0
        };

        for (who, body) in [
            (&phone, &b"from the phone"[..]),
            (&laptop, &b"from the laptop"[..]),
        ] {
            let payload = seal_to_me(who, body);
            let opened = open(
                &me.store,
                &me.me(),
                &who.node_id,
                &payload,
                Some(&published),
                NOW,
            )
            .expect("open");
            assert_eq!(opened.plaintext, body);
            assert!(
                opened.authenticated,
                "this device's key IS one the identity published; calling it \
                 unproven is the multi-device delivery defect"
            );
        }

        // The vacuity guard: a key the peer never published still fails. The
        // set widens what counts as the peer, it does not stop counting.
        let stranger = peer_device(7, 0xC3, 0x33);
        let payload = seal_to_me(&stranger, b"not this identity");
        let opened = open(
            &me.store,
            &me.me(),
            &stranger.node_id,
            &payload,
            Some(&published),
            NOW,
        )
        .expect("open");
        assert!(
            !opened.authenticated,
            "a key nobody published must not authenticate anyone"
        );
    }

    /// The directory keeps a bounded number of keys per peer, newest first.
    #[test]
    fn the_device_directory_is_bounded_and_newest_first() {
        let mut d = PeerDeviceKeys::default();
        let limit = PeerDeviceKeys::MAX as u8;
        for i in 0..limit {
            d.remember([i; 16], [i; 32], u64::MAX);
        }
        let capacity = d.keys.capacity();
        for i in limit..limit + 3 {
            d.remember([i; 16], [i; 32], u64::MAX);
        }
        assert_eq!(
            d.len(),
            PeerDeviceKeys::MAX,
            "one peer may not grow forever"
        );
        assert_eq!(d.keys.capacity(), capacity);
        assert_eq!(
            d.newest(),
            Some([PeerDeviceKeys::MAX as u8 + 2; 32]),
            "the key that arrived last is the one a caller wanting ONE gets"
        );
        assert!(
            !d.contains(&[0u8; 16], &[0u8; 32], NOW),
            "the oldest fell out, which is what bounded means"
        );

        // Re-publishing a key it already holds moves it, and adds nothing.
        let held = d.len();
        let existing = d.newest().expect("something");
        let existing_instance = [PeerDeviceKeys::MAX as u8 + 2; 16];
        d.remember(existing_instance, existing, u64::MAX);
        assert_eq!(d.len(), held);
        assert_eq!(d.newest(), Some(existing));
    }

    /// report12 X-H5: the position is what a host records BEFORE it publishes,
    /// and the skip is what a restart applies. This pins the store's half of
    /// that — the cryptographic property is pinned in `veil-ratchet` itself.
    #[test]
    fn a_skip_that_moves_the_chain_marks_the_conversation_dirty() {
        let (a, b) = (device(1), device(2));
        a_to_b(&a, &b, b"first").expect("open");
        let key = a.store.keys().first().copied().expect("a conversation");

        let at = a.store.send_position(&key).expect("a sending chain");
        let _ = a.store.drain_dirty();

        // A position we have already passed changes nothing, and a store that
        // marked it dirty anyway would have the host writing for no reason.
        assert_eq!(a.store.skip_send_to(&key, at).expect("skip"), 0);
        assert!(
            a.store.drain_dirty().is_empty(),
            "nothing moved, so nothing is owed to disk"
        );

        let ahead = veil_ratchet::SendPosition {
            next: at.next + 3,
            ..at
        };
        assert_eq!(a.store.skip_send_to(&key, ahead).expect("skip"), 3);
        assert_eq!(
            a.store.send_position(&key).expect("still held").next,
            at.next + 3
        );
        assert_eq!(
            a.store.drain_dirty(),
            vec![key],
            "the chain moved, so the state on disk is behind and must be written"
        );
    }

    #[test]
    fn a_position_for_a_conversation_we_do_not_hold_is_not_an_answer() {
        let a = device(1);
        let missing = ConversationKey::from_storage_key(&[9u8; CONVERSATION_KEY_LEN]);
        assert!(a.store.send_position(&missing).is_none());
        assert_eq!(
            a.store.skip_send_to(
                &missing,
                veil_ratchet::SendPosition {
                    chain: [0u8; 32],
                    next: 5
                }
            ),
            Err(RatchetSkipError::NoConversation)
        );
    }

    /// report12 V-M10: eviction only ever takes an UNPROVEN conversation, so a
    /// flood could never cost anyone a proven one. What it could do is take
    /// every unproven slot in turn — one sender, varying its instance id —
    /// and every eviction costs the host a blob delete and the scrub after it.
    ///
    /// A peer now churns its OWN quota instead of the store's.
    /// report12 V-M10: `MAX_SKIP_TOTAL` bounds ONE conversation and
    /// `MAX_CONVERSATIONS` bounds the count, but their product is two million
    /// banked 32-byte secrets — hundreds of megabytes, all of it put there by
    /// somebody else's frames.
    ///
    /// The sum is bounded now, and the sweep takes only from conversations
    /// this device has never spoken on: a quota that could make a real
    /// correspondent's messages unreadable would be a worse bug than the one
    /// it fixes.
    #[test]
    fn the_sweep_takes_from_a_stranger_and_spares_one_we_answered() {
        let (a, b) = (device(1), device(2));

        // A real banked key: b sends two, a opens only the second, so the
        // first's key is banked against its late arrival.
        let (ek, pk) = (a.ek(), a.ratchet_pk());
        let first = seal(&b.store, &b.me(), keys(&a, &ek, &pk), b"one", NOW)
            .expect("seal")
            .0;
        let second = seal(&b.store, &b.me(), keys(&a, &ek, &pk), b"two", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &second,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("open");
        let key = a.store.keys().first().copied().expect("a conversation");
        assert!(
            a.store.lock().entries[&key].session.skipped_len() > 0,
            "the fixture banked nothing, so the sweep below is not tested"
        );

        // Answered, so it is proven — and a budget of zero would sweep
        // anything sweepable.
        {
            let mut g = a.store.lock();
            g.entries.get_mut(&key).unwrap().authenticated_until = u64::MAX;
            assert_eq!(
                g.enforce_skipped_budget_to(0),
                0,
                "a conversation this device has spoken on keeps its bank, \
                 whatever the pressure"
            );
            assert!(g.entries[&key].session.skipped_len() > 0);

            // The same conversation unproven is exactly what a flood produces.
            g.entries.get_mut(&key).unwrap().authenticated_until = 0;
            let freed = g.enforce_skipped_budget_to(0);
            assert!(
                freed > 0,
                "an unproven bank over budget must be swept: it is the class a \
                 stranger can fill"
            );
        }

        // And the ordinary case costs nothing: under budget, nothing moves.
        assert_eq!(a.store.lock().enforce_skipped_budget(), 0);
        drop(first);
    }

    #[test]
    fn one_peer_cannot_churn_more_than_its_own_share() {
        // `a` receives; the flood comes from node 2; `other` is a genuinely
        // different node — an earlier version reused node 2 here and then
        // asked why "another peer" was being refused.
        let (a, other) = (device(1), device(3));

        // Twice the quota of conversations from the SAME peer, each from a
        // different device instance — the shape of the flood.
        //
        // Opened WITHOUT the sender's ratchet key, which is what makes them
        // unproven: a stranger cannot make us answer, and an answered
        // conversation is authenticated and outside this quota entirely. An
        // earlier version of this test handed the key over and then wondered
        // why the cap did nothing.
        let mut spoken = 0;
        for i in 0..(MAX_UNPROVEN_PER_PEER as u8 * 2) {
            let mut sender = device(2);
            sender.instance_id = [i.wrapping_add(1); 16];
            let (ek, pk) = (a.ek(), a.ratchet_pk());
            let payload = seal(
                &sender.store,
                &sender.me(),
                keys(&a, &ek, &pk),
                b"hello",
                NOW,
            )
            .expect("seal")
            .0;
            if open(&a.store, &a.me(), &sender.node_id, &payload, None, NOW).is_ok() {
                spoken += 1;
            }
        }
        assert!(
            spoken > MAX_UNPROVEN_PER_PEER,
            "the fixture must actually get past the quota, or nothing is tested"
        );
        assert_eq!(
            a.store.len(),
            MAX_UNPROVEN_PER_PEER,
            "one peer must not hold more unproven conversations than its share"
        );

        // And a DIFFERENT peer still gets in: the quota is per sender, not a
        // shared ceiling the first arrival can spend on everyone's behalf.
        a_to_b(&other, &a, b"from somebody else").expect("open");
        assert_eq!(
            a.store.len(),
            MAX_UNPROVEN_PER_PEER + 1,
            "another peer's first conversation must still be admitted"
        );
    }

    #[test]
    fn first_contact_opens_and_is_authenticated() {
        let (a, b) = (device(0xA1), device(0xB1));
        let opened = a_to_b(&a, &b, b"hello").expect("open");
        assert_eq!(opened.plaintext, b"hello");
        assert!(
            opened.authenticated,
            "the initiator announced the key Bob's certificate publishes"
        );
        assert_eq!(opened.key.peer_node_id, a.node_id);
        assert_eq!(opened.key.peer_instance_id, a.instance_id);
        assert_eq!(opened.key.local_instance_id, b.instance_id);
    }

    /// A current blob as a build from before the authorization stamp wrote
    /// it: tag 2, and neither the stamp nor anything after it.
    fn blob_as_written_before_the_stamp(blob: &[u8]) -> Vec<u8> {
        assert_eq!(
            blob[4], CONVERSATION_BLOB_V3,
            "test premise: a current blob"
        );
        let mut older = blob[..blob.len() - 16].to_vec();
        older[4] = CONVERSATION_BLOB_V2;
        older
    }

    /// Alice and Bob, established and answered, so Alice's frames are bare
    /// from here — the prologue is only re-attached until the peer replies.
    fn settled_pair(tag: u8) -> (Device, Device) {
        let (a, b) = (device(tag), device(tag ^ 0xff));
        a_to_b(&a, &b, b"one").expect("first contact");
        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let back = seal(&b.store, &b.me(), keys(&a, &aek, &apk), b"ack", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &back,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("Alice opens");
        (a, b)
    }

    /// One of Alice's bare frames, damaged: whatever the real cause — a
    /// restored backup, a re-keyed device, a wire format that moved — what Bob
    /// sees is a frame of hers that will not open.
    fn unopenable_frame_from(a: &Device, b: &Device) -> Vec<u8> {
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let mut f = seal(&a.store, &a.me(), keys(b, &bek, &bpk), b"x", NOW)
            .expect("seal")
            .0;
        *f.last_mut().expect("non-empty") ^= 1;
        f
    }

    #[test]
    fn a_conversation_that_stops_opening_frames_is_given_up() {
        // A proven conversation is otherwise permanent, and that is a trap once
        // it stops working: it refuses every prologue that would replace it,
        // and the peer is never told its frames are unreadable. Measured on two
        // devices as 48 refusals in a row with no way back.
        let (a, b) = settled_pair(0xC9);
        let a_pk = a.ratchet_pk();

        // Asserted with a LITERAL, not with the constant: a loop written as
        // `1..WEDGED_AFTER_FRAME_FAILURES` empties itself the moment the
        // constant becomes 1, and a test that adapts to the number it is
        // guarding cannot catch that number being wrong. One lost frame must
        // never cost the conversation, whatever the threshold is set to.
        //
        // In a `const` block so it is the BUILD that fails, not this test: a
        // threshold of 1 is wrong for every caller, not just for this case.
        const {
            assert!(
                WEDGED_AFTER_FRAME_FAILURES >= 2,
                "one bad frame has to be forgiven"
            )
        };
        let f = unopenable_frame_from(&a, &b);
        assert!(matches!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &f,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            ),
            Err(RatchetSpliceError::Ratchet(_))
        ));
        assert_eq!(
            b.store.len(),
            1,
            "one frame that would not open is not evidence of a wedge"
        );

        for attempt in 2..WEDGED_AFTER_FRAME_FAILURES {
            let f = unopenable_frame_from(&a, &b);
            assert!(
                matches!(
                    open(
                        &b.store,
                        &b.me(),
                        &a.node_id,
                        &f,
                        Some(&dev(a.instance_id, &a_pk)),
                        NOW
                    ),
                    Err(RatchetSpliceError::Ratchet(_))
                ),
                "attempt {attempt} is still short of the threshold"
            );
            assert_eq!(b.store.len(), 1, "the conversation is still held");
        }

        let f = unopenable_frame_from(&a, &b);
        assert!(matches!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &f,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            ),
            Err(RatchetSpliceError::WedgedConversationDropped)
        ));
        assert_eq!(
            b.store.len(),
            0,
            "a conversation that cannot open the peer's frames is not kept"
        );
    }

    #[test]
    fn a_frame_that_opens_forgives_the_streak() {
        // The failures have to be CONSECUTIVE, or a conversation that loses one
        // frame a week would eventually be given up for no reason.
        let (a, b) = settled_pair(0xCA);
        let a_pk = a.ratchet_pk();
        for _ in 1..WEDGED_AFTER_FRAME_FAILURES {
            let f = unopenable_frame_from(&a, &b);
            let _ = open(
                &b.store,
                &b.me(),
                &a.node_id,
                &f,
                Some(&dev(a.instance_id, &a_pk)),
                NOW,
            );
        }
        a_to_b(&a, &b, b"still here").expect("a good frame opens");
        // Streak cleared: the same number of failures again must not be enough.
        for _ in 1..WEDGED_AFTER_FRAME_FAILURES {
            let f = unopenable_frame_from(&a, &b);
            let _ = open(
                &b.store,
                &b.me(),
                &a.node_id,
                &f,
                Some(&dev(a.instance_id, &a_pk)),
                NOW,
            );
        }
        assert_eq!(b.store.len(), 1, "the conversation survived");
    }

    #[test]
    fn a_replayed_prologue_never_counts_toward_the_wedge() {
        // The reason only BARE frames count. A prologue that fails is how a
        // peer legitimately starts over, and an old one can be replayed by
        // anyone who saw it — counting those would hand a recorded prologue the
        // power to unseat a live conversation by first wedging it.
        let (a, b) = (device(0xCB), device(0xDB));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let prologue = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"race", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &prologue,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("first open");

        // Walk the conversation on, so the recorded prologue is genuinely
        // BEHIND the session and replaying it FAILS. Replaying one the session
        // can still open proves nothing — it never reaches the counter at all,
        // which is how the first version of this test passed while testing
        // nothing.
        for i in 0..4u8 {
            a_to_b(&a, &b, &[i; 5]).expect("conversation continues");
        }
        let mut refused = 0;
        // The CHANGE count, not the final size: dropping the conversation and
        // then letting the next replay start a fresh one leaves the size back
        // at one, so a size check reads as "nothing happened" when in fact the
        // live conversation was thrown away and replaced.
        let version_before = b.store.version();
        for _ in 0..(WEDGED_AFTER_FRAME_FAILURES * 3) {
            if open(
                &b.store,
                &b.me(),
                &a.node_id,
                &prologue,
                Some(&dev(a.instance_id, &a_pk)),
                NOW,
            )
            .is_err()
            {
                refused += 1;
            }
        }
        assert!(
            refused >= WEDGED_AFTER_FRAME_FAILURES,
            "the replays have to actually fail for this test to mean anything \
             (refused {refused})"
        );
        assert_eq!(
            b.store.version(),
            version_before,
            "a replayed prologue moved the conversation"
        );
        assert_eq!(
            b.store.len(),
            1,
            "replaying a prologue must not be able to drop the conversation"
        );
    }

    #[test]
    fn consumed_bare_frames_never_wedge_a_live_conversation() {
        let (a, b) = (device(0xC7), device(0xD7));
        a_to_b(&a, &b, b"first").unwrap();
        let back = seal(
            &b.store,
            &b.me(),
            keys(&a, &a.ek(), &a.ratchet_pk()),
            b"answer",
            NOW,
        )
        .unwrap()
        .0;
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &back,
            Some(&dev(b.instance_id, &b.ratchet_pk())),
            NOW,
        )
        .unwrap();
        let bare = seal(
            &a.store,
            &a.me(),
            keys(&b, &b.ek(), &b.ratchet_pk()),
            b"delivered once",
            NOW,
        )
        .unwrap()
        .0;
        assert_eq!(bare[2], KIND_FRAME);
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &bare,
            Some(&dev(a.instance_id, &a.ratchet_pk())),
            NOW,
        )
        .unwrap();
        let version = b.store.version();
        for _ in 0..WEDGED_AFTER_FRAME_FAILURES * 3 {
            assert_eq!(
                open(
                    &b.store,
                    &b.me(),
                    &a.node_id,
                    &bare,
                    Some(&dev(a.instance_id, &a.ratchet_pk())),
                    NOW
                )
                .unwrap_err(),
                RatchetSpliceError::Ratchet(RatchetError::MessageKeyUnavailable)
            );
        }
        assert_eq!(b.store.version(), version);
        assert_eq!(b.store.len(), 1);
        assert_eq!(
            a_to_b(&a, &b, b"next fresh message").unwrap().plaintext,
            b"next fresh message"
        );
    }

    #[test]
    fn a_conversation_flows_both_ways() {
        let (a, b) = (device(0xA2), device(0xB2));
        a_to_b(&a, &b, b"one").expect("open");
        for i in 0..4u8 {
            let (ek, pk) = (a.ek(), a.ratchet_pk());
            let back = seal(&b.store, &b.me(), keys(&a, &ek, &pk), &[i; 9], NOW)
                .expect("seal")
                .0;
            let b_pk = b.ratchet_pk();
            let got = open(
                &a.store,
                &a.me(),
                &b.node_id,
                &back,
                Some(&dev(b.instance_id, &b_pk)),
                NOW,
            )
            .expect("open");
            assert_eq!(got.plaintext, vec![i; 9]);
            assert!(got.authenticated);

            let fwd = a_to_b(&a, &b, &[i + 100; 3]).expect("open");
            assert_eq!(fwd.plaintext, vec![i + 100; 3]);
        }
    }

    #[test]
    fn the_first_payload_carries_a_prologue_and_later_ones_do_not() {
        let (a, b) = (device(0xA3), device(0xB3));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let first = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"1", NOW)
            .expect("seal")
            .0;
        assert_eq!(first[2], KIND_PROLOGUE);

        // Still no answer from Bob, so the prologue is repeated — a lost first
        // transmission must not strand the conversation.
        let second = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"2", NOW)
            .expect("seal")
            .0;
        assert_eq!(second[2], KIND_PROLOGUE);
        assert_eq!(
            &second[HEADER_LEN..HEADER_LEN + PQXDH_PROLOGUE_LEN],
            &first[HEADER_LEN..HEADER_LEN + PQXDH_PROLOGUE_LEN],
            "a repeat must re-send the SAME prologue; a second key agreement \
             would derive an unrelated root and orphan the first"
        );

        // Bob answers. Now Alice knows he has it.
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &second,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let reply = seal(&b.store, &b.me(), keys(&a, &aek, &apk), b"got it", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &reply,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("open");

        let third = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"3", NOW)
            .expect("seal")
            .0;
        assert_eq!(third[2], KIND_FRAME, "the prologue must stop once answered");
    }

    #[test]
    fn a_lost_first_message_is_recovered_by_the_repeated_prologue() {
        let (a, b) = (device(0xA4), device(0xB4));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let lost = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"lost", NOW)
            .expect("seal")
            .0;
        let kept = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"kept", NOW)
            .expect("seal")
            .0;
        drop(lost);
        let a_pk = a.ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &kept,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(got.plaintext, b"kept");
    }

    #[test]
    fn an_unknown_sender_key_opens_but_is_not_authenticated() {
        let (a, b) = (device(0xA5), device(0xB5));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"who am i", NOW)
            .expect("seal")
            .0;
        // Bob has not resolved Alice's certificate yet.
        let got = open(&b.store, &b.me(), &a.node_id, &payload, None, NOW).expect("open");
        assert_eq!(got.plaintext, b"who am i");
        assert!(
            !got.authenticated,
            "an unmatched device key is a claim, and must be reported as one"
        );

        // It settles the moment the certificate is in hand.
        let next = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"still me", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &next,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert!(got.authenticated);
    }

    /// report16 V16-H1: a certificate stops saying it, and the cache did not
    /// notice.
    ///
    /// Validity is checked once, when the certificate is resolved. This cache
    /// is what the receive path consults afterwards, and it kept the key with
    /// no expiry at all — so a device whose certificate ran out went on
    /// authenticating new conversations for as long as the process lived. The
    /// authenticated bit is persisted, so it outlived that too.
    ///
    /// Authenticated is not a label: it is what makes a conversation
    /// untouchable by eviction and what marks a delivery as coming from a
    /// device this identity vouches for. Neither should survive the vouching.
    #[test]
    fn a_key_whose_certificate_expired_no_longer_authenticates() {
        let (a, b) = (device(0xA8), device(0xB8));
        let a_pk = a.ratchet_pk();
        let expires = NOW + 3600;

        // While the certificate still says so.
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"hello", NOW)
            .expect("seal")
            .0;
        let mut published = PeerDeviceKeys::default();
        published.remember(a.instance_id, a_pk, expires);
        let live = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&published),
            NOW,
        )
        .expect("open");
        assert!(
            live.authenticated,
            "a live certificate must still authenticate, or this test is \
             about nothing"
        );

        // The same key, the same device, one second past the certificate.
        let (c, d) = (device(0xC8), device(0xD8));
        let c_pk = c.ratchet_pk();
        let (ek2, pk2) = (d.ek(), d.ratchet_pk());
        let later = seal(&c.store, &c.me(), keys(&d, &ek2, &pk2), b"hello", NOW)
            .expect("seal")
            .0;
        let mut stale = PeerDeviceKeys::default();
        stale.remember(c.instance_id, c_pk, expires);
        let got = open(
            &d.store,
            &d.me(),
            &c.node_id,
            &later,
            Some(&stale),
            expires + 1,
        )
        .expect("open");

        assert!(
            !got.authenticated,
            "a certificate that has run out still vouched for its device"
        );
    }

    /// report15 V15-M5: a certificate names a DEVICE and a key. Keeping only
    /// the key turns one verified device into an unlimited supply of
    /// authenticated conversations.
    ///
    /// Authenticated is not a label: it is what makes a conversation
    /// untouchable by eviction, so a contact whose key was verified once could
    /// take every slot in the store by renaming itself, and honest peers get
    /// StoreFull.
    #[test]
    fn a_verified_key_under_a_made_up_instance_is_not_authenticated() {
        let (a, b) = (device(0xA7), device(0xB7));
        let a_pk = a.ratchet_pk();

        // The real device: key and instance both from the certificate.
        let honest = a_to_b(&a, &b, b"hello").expect("open");
        assert!(
            honest.authenticated,
            "the genuine device must still authenticate, or this test is \
             about nothing"
        );

        // The same identity, the same verified key, a different instance in
        // the header. Nothing about the certificate says this device exists.
        let mut renamed = device(0xA7);
        renamed.instance_id = [0x5e; 16];
        renamed.ring = a.ring.clone();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(
            &renamed.store,
            &renamed.me(),
            keys(&b, &ek, &pk),
            b"hi",
            NOW,
        )
        .expect("seal")
        .0;
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            // The directory as it stands: one certificate, for the REAL device.
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");

        assert!(
            !got.authenticated,
            "a made-up instance was authenticated on another device's key"
        );
    }

    #[test]
    fn a_sender_announcing_the_wrong_key_is_not_authenticated() {
        let (a, b) = (device(0xA6), device(0xB6));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"impostor", NOW)
            .expect("seal")
            .0;
        // Anyone can seal to Bob's published key and name any sender. Handing
        // Bob a DIFFERENT certificate for that name must not authenticate it.
        let someone_else = device(0xC6).ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &someone_else)),
            NOW,
        )
        .expect("open");
        assert!(!got.authenticated);
    }

    #[test]
    fn a_stranger_cannot_reset_an_established_conversation() {
        // The denial-of-service a naive accept-always receive path allows:
        // anyone can build a prologue to Bob's published key naming Alice's
        // node and device. If that replaced the live session, one frame from a
        // stranger would take the real conversation down.
        let (a, b) = (device(0xA7), device(0xB7));
        a_to_b(&a, &b, b"real one").expect("open");

        let mut impostor = device(0xC7);
        impostor.node_id = a.node_id;
        impostor.instance_id = a.instance_id;
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let forged = seal(
            &impostor.store,
            &impostor.me(),
            keys(&b, &ek, &pk),
            b"reset",
            NOW,
        )
        .expect("seal")
        .0;
        let a_pk = a.ratchet_pk();
        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &forged,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_err(),
            "a second prologue must not re-key a live conversation"
        );

        // And the real one still works.
        let got = a_to_b(&a, &b, b"still here").expect("open");
        assert_eq!(got.plaintext, b"still here");
    }

    /// A stranger's device, wearing the contact's two public identifiers.
    ///
    /// Everything this needs is public and resolvable: the victim's node and
    /// device ids, the keys they published, and the ids of the contact whose
    /// conversation is being taken.
    fn squatter_for(contact: &Device, tag: u8) -> Device {
        let mut s = device(tag);
        s.node_id = contact.node_id;
        s.instance_id = contact.instance_id;
        s
    }

    #[test]
    fn a_squatter_who_got_there_first_does_not_receive_what_we_send() {
        // The order the anti-reset rule does not cover: a stranger opens the
        // conversation BEFORE the real contact ever does. Nothing is re-keyed,
        // so the rule is satisfied — and the entry the stranger left behind is
        // then what every outgoing message to that contact is sealed with.
        // The stranger both plants it and, being the relay that claimed to be
        // the sender, sees the ciphertext.
        let (a, b) = (device(0x60), device(0x61));
        let squatter = squatter_for(&a, 0x62);

        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let grab = seal(
            &squatter.store,
            &squatter.me(),
            keys(&b, &bek, &bpk),
            b"i am alice",
            NOW,
        )
        .expect("seal")
        .0;
        let a_pk = a.ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &grab,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert!(
            !got.authenticated,
            "the key it announced is not the one Alice published"
        );

        // Bob now writes to Alice, from the certificate he verified.
        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let out = seal(
            &b.store,
            &b.me(),
            keys(&a, &aek, &apk),
            b"the account number is",
            NOW,
        )
        .expect("seal")
        .0;
        let b_pk = b.ratchet_pk();
        assert!(
            open(
                &squatter.store,
                &squatter.me(),
                &b.node_id,
                &out,
                Some(&dev(b.instance_id, &b_pk)),
                NOW
            )
            .is_err(),
            "the squatter read a message Bob wrote to Alice"
        );
        assert_eq!(
            open(
                &a.store,
                &a.me(),
                &b.node_id,
                &out,
                Some(&dev(b.instance_id, &b_pk)),
                NOW
            )
            .expect("Alice could not read a message addressed to her")
            .plaintext,
            b"the account number is"
        );
    }

    #[test]
    fn a_squatter_who_got_there_first_is_displaced_by_the_real_contact() {
        // The other half of the same order: the contact arrives second and
        // must be able to take the conversation back. She can, because her
        // prologue announces the key her certificate publishes and still
        // opens — which takes that key's secret and so cannot be imitated.
        let (a, b) = (device(0x63), device(0x64));
        let squatter = squatter_for(&a, 0x65);

        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let grab = seal(
            &squatter.store,
            &squatter.me(),
            keys(&b, &bek, &bpk),
            b"i am alice",
            NOW,
        )
        .expect("seal")
        .0;
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &grab,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");

        let real = a_to_b(&a, &b, b"it is actually me").expect("the real contact was locked out");
        assert_eq!(real.plaintext, b"it is actually me");
        assert!(real.authenticated);

        // And the squatter's session went with it.
        let more = seal(
            &squatter.store,
            &squatter.me(),
            keys(&b, &bek, &bpk),
            b"still here",
            NOW,
        )
        .expect("seal")
        .0;
        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &more,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_err(),
            "the squatter kept the conversation after being displaced"
        );

        // The conversation Alice took back keeps running.
        assert_eq!(
            a_to_b(&a, &b, b"and again").expect("open").plaintext,
            b"and again"
        );
    }

    #[test]
    fn concurrent_first_contact_settles_on_one_conversation() {
        // The key agreement runs with the store unlocked, so two prologues for
        // the same conversation can now be inside it at once. Whatever the
        // interleaving, exactly one session may be held and exactly one change
        // may be counted: a second insert would replace a session whose first
        // message has already been handed upward, and the peer's next frame
        // would arrive at a chain that never saw it.
        let (a, b) = (device(0x70), device(0x71));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"race", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();

        let results: Vec<_> = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        open(
                            &b.store,
                            &b.me(),
                            &a.node_id,
                            &payload,
                            Some(&dev(a.instance_id, &a_pk)),
                            NOW,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("worker panicked"))
                .collect()
        });

        let opened: Vec<_> = results.into_iter().flatten().collect();
        assert!(!opened.is_empty(), "nobody opened the prologue");
        for o in &opened {
            assert_eq!(o.plaintext, b"race");
            assert!(o.authenticated);
        }
        assert_eq!(b.store.len(), 1, "the same conversation was held twice");
        assert_eq!(
            b.store.version(),
            1,
            "a second agreement overwrote the session the first one reported"
        );
    }

    #[test]
    fn a_replay_of_the_peers_own_prologue_does_not_rewind_a_live_conversation() {
        // The cost of getting the displacement rule too wide, stated on its
        // own. A prologue that announces the published key and opens under it
        // is proof of authorship — but a relay that kept a copy of one can
        // present that same proof later. Re-deriving from it would rebuild the
        // conversation at its very first frame, hand the first message up a
        // second time, and throw away every key agreed since. A proven,
        // answered conversation is therefore untouchable no matter who asks.
        let (a, b) = (device(0x6E), device(0x6F));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let opening = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"hello", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &opening,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");

        let key = b.store.keys()[0];
        let before_blob = b.store.export(&key).expect("held");
        let before_version = b.store.version();

        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &opening,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_err(),
            "a replayed prologue was accepted a second time"
        );
        assert_eq!(b.store.version(), before_version);
        assert_eq!(
            *b.store.export(&key).expect("held"),
            *before_blob,
            "and it must not have moved a single byte"
        );
    }

    #[test]
    fn a_squatter_arriving_second_takes_nothing_from_an_unproven_conversation() {
        // The displacement rule's other edge, and the near miss it has to
        // survive. Bob accepted Alice's first contact before her certificate
        // resolved, so the conversation is genuine but unproven — exactly the
        // state a stranger would want to knock over. Being unproven is not
        // enough: the prologue must also announce the key Alice published, and
        // a stranger cannot produce one that announces her key AND opens.
        let (a, b) = (device(0x6B), device(0x6C));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let first = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"hello", NOW)
            .expect("seal")
            .0;
        let got = open(&b.store, &b.me(), &a.node_id, &first, None, NOW).expect("open");
        assert!(!got.authenticated);

        let squatter = squatter_for(&a, 0x6D);
        let forged = seal(
            &squatter.store,
            &squatter.me(),
            keys(&b, &bek, &bpk),
            b"me instead",
            NOW,
        )
        .expect("seal")
        .0;
        let a_pk = a.ratchet_pk();
        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &forged,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_err(),
            "a stranger displaced a conversation it cannot prove is its own"
        );

        // Alice's conversation is untouched, and settles the moment she speaks
        // again against the certificate Bob now holds.
        let next = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"still me", NOW)
            .expect("seal")
            .0;
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &next,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(got.plaintext, b"still me");
        assert!(got.authenticated);
    }

    #[test]
    fn restored_session_with_rotated_sender_key_requests_fresh_proof() {
        let (a, b) = (device(0x66), device(0x67));
        a_to_b(&a, &b, b"first").unwrap();
        a_to_b(&b, &a, b"answer").unwrap();
        let key = b.store.keys()[0];
        let snapshot = b.store.export(&key).unwrap();
        b.store.forget(&key);
        b.store.import(&key, &snapshot, NOW + 1).unwrap();

        let old_key = a.ratchet_pk();
        let seed = [0x68; DK_SEED_BYTES];
        let (ek, _) = crate::keypair_from_dk_seed(&seed).unwrap();
        a.ring
            .rotate(1, seed, ek, MLKEM_SEED_MIN_OVERLAP_SECS)
            .unwrap();
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let current = dev(a.instance_id, &a.ratchet_pk());
        let payload = seal(
            &a.store,
            &a.me(),
            keys(&b, &bek, &bpk),
            b"retry me",
            NOW + 11,
        )
        .unwrap()
        .0;
        assert_eq!(payload[2], KIND_FRAME);
        assert!(matches!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &payload,
                Some(&current),
                NOW + 11
            ),
            Err(RatchetSpliceError::SenderKeyChanged)
        ));
        assert_eq!(
            b.store.export(&key).unwrap().as_slice(),
            snapshot.as_slice(),
            "refusal preserves receive state"
        );

        // A warm cache that still verifies both rotations needs no reset.
        let warm = RatchetStore::new();
        warm.import(&key, &snapshot, NOW + 1).unwrap();
        let mut both = current.clone();
        both.remember(a.instance_id, old_key, u64::MAX);
        assert!(
            open(&warm, &b.me(), &a.node_id, &payload, Some(&both), NOW + 11)
                .unwrap()
                .authenticated
        );

        // The authenticated unopenable reply makes the sender start over.
        a.store.forget(&a.store.keys()[0]);
        let fresh = seal(
            &a.store,
            &a.me(),
            keys(&b, &bek, &bpk),
            b"retry me",
            NOW + 12,
        )
        .unwrap()
        .0;
        assert_eq!(fresh[2], KIND_PROLOGUE);
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &fresh,
            Some(&current),
            NOW + 12,
        )
        .unwrap();
        assert!(got.authenticated);
        assert_eq!(got.plaintext, b"retry me");
    }

    #[test]
    fn a_contact_proven_before_a_rotation_keeps_the_conversation() {
        // The seal-side rule keys off the claim being unverified, NOT off the
        // keys differing. A contact rotates their device key on a schedule,
        // and once a conversation is proven the key it was agreed against is
        // history the ratchet moved past long ago — tearing it down and
        // starting over on every rotation would be a fresh way to lose mail.
        let (a, b) = (device(0x66), device(0x67));
        a_to_b(&a, &b, b"first").expect("open");

        let (new_ek, _) = crate::keypair_from_dk_seed(&[0x68; DK_SEED_BYTES]).expect("keypair");
        a.ring
            .rotate(
                1,
                [0x68; DK_SEED_BYTES],
                new_ek,
                MLKEM_SEED_MIN_OVERLAP_SECS,
            )
            .expect("rotate");

        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let reply = seal(
            &b.store,
            &b.me(),
            keys(&a, &aek, &apk),
            b"still talking",
            NOW,
        )
        .expect("seal")
        .0;
        assert_eq!(
            reply[2], KIND_FRAME,
            "a rotation must not replace the conversation"
        );
        let b_pk = b.ratchet_pk();
        assert_eq!(
            open(
                &a.store,
                &a.me(),
                &b.node_id,
                &reply,
                Some(&dev(b.instance_id, &b_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"still talking"
        );
    }

    #[test]
    fn a_peer_re_opening_a_conversation_we_never_heard_back_on_is_followed() {
        // Our prologue is outstanding and nothing has ever come back on it,
        // and the peer opens the conversation from their side — they lost
        // their state, or dropped one a stranger had taken. Their prologue is
        // provably theirs, there is nothing received to lose, and refusing it
        // would strand both ends for good: neither session can read the
        // other's frames and nothing on the wire would ever change that.
        let (a, b) = (device(0x69), device(0x6A));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        seal(
            &a.store,
            &a.me(),
            keys(&b, &bek, &bpk),
            b"anyone there",
            NOW,
        )
        .expect("seal");

        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let fresh = seal(
            &b.store,
            &b.me(),
            keys(&a, &aek, &apk),
            b"starting over",
            NOW,
        )
        .expect("seal")
        .0;
        let b_pk = b.ratchet_pk();
        let got = open(
            &a.store,
            &a.me(),
            &b.node_id,
            &fresh,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(got.plaintext, b"starting over");
        assert!(got.authenticated);

        // The answer opens immediately. With crossed-init arbitration it
        // can carry our own pending prologue: these inputs are identical to
        // simultaneous initiation, so insisting on a bare reply would force
        // both endpoints to discard opposite roots again.
        let back = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"here now", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &back,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"here now"
        );
    }

    #[test]
    fn a_payload_for_another_device_is_refused_before_any_key_work() {
        let (a, b) = (device(0xA8), device(0xB8));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW)
            .expect("seal")
            .0;
        let other = device(0xD8);
        let me = RatchetIdentity {
            local_node_id: b.node_id,
            local_instance_id: other.instance_id,
            seed_ring: std::sync::Arc::clone(&b.ring),
        };
        assert_eq!(
            open(&b.store, &me, &a.node_id, &payload, None, NOW).unwrap_err(),
            RatchetSpliceError::NotForThisDevice
        );
    }

    /// The header names who sealed the frame and for whom, readable by
    /// anyone holding the bytes — which is what a refusal log needs to say
    /// whose frame it dropped. Anything that is not a ratchet payload is None.
    #[test]
    fn a_payload_names_its_sender_and_recipient_instances() {
        let (a, b) = (device(0xA9), device(0xB9));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW)
            .expect("seal")
            .0;
        assert_eq!(
            payload_instances(&payload),
            Some((a.instance_id, b.instance_id))
        );
        assert_eq!(
            payload_instances(b"not a ratchet payload at all, not one bit"),
            None
        );
    }

    /// Cut the ML-KEM encapsulation key out of the ratchet frame behind a
    /// prologue and clear its presence flags — exactly the payload an attacker
    /// who wanted a classical-only ratchet would put on the wire.
    fn strip_the_post_quantum_leg(payload: &[u8]) -> Vec<u8> {
        const FRAME_FIXED_LEN: usize = 2 + 1 + 1 + 32 + 4 + 4;
        const EK_LEN: usize = 1184;
        let frame_at = HEADER_LEN + PQXDH_PROLOGUE_LEN;
        let mut out = payload[..frame_at + FRAME_FIXED_LEN].to_vec();
        out[frame_at + 3] = 0;
        out.extend_from_slice(&payload[frame_at + FRAME_FIXED_LEN + EK_LEN..]);
        out
    }

    #[test]
    fn stripping_the_post_quantum_leg_is_refused_at_first_contact() {
        // The property the whole hybrid exists for, stated where the payload is
        // parsed rather than only inside the primitive. First contact is where
        // it matters most: the epoch turns, so the encapsulation key is what
        // the new root would be derived from, and deriving without it is the
        // downgrade this protocol exists to rule out.
        let (a, b) = (device(0xA9), device(0xB9));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let good = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"downgrade me", NOW)
            .expect("seal")
            .0;
        assert_eq!(good[2], KIND_PROLOGUE);

        let a_pk = a.ratchet_pk();
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &strip_the_post_quantum_leg(&good),
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .unwrap_err(),
            RatchetSpliceError::Ratchet(RatchetError::PqDowngrade),
            "a header with no ML-KEM leg must be refused outright"
        );
        assert!(
            b.store.is_empty(),
            "and must not have left a half-built session behind"
        );
        // The unmangled payload still opens, so the refusal was about the
        // missing leg and not about the surgery.
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &good,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"downgrade me"
        );
    }

    #[test]
    fn stripping_the_post_quantum_leg_mid_epoch_is_refused_too() {
        // Within an epoch nothing is derived from the encapsulation key, so
        // there is no root to protect — but the key sits inside the frame's
        // authenticated header, so cutting it out breaks the tag. Different
        // mechanism, same answer: refused, and the session does not move.
        let (a, b) = (device(0xB1), device(0xC1));
        a_to_b(&a, &b, b"establish").expect("open");
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let good = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"downgrade me", NOW)
            .expect("seal")
            .0;
        let key = b.store.keys()[0];
        let before = b.store.export(&key).expect("held");

        let a_pk = a.ratchet_pk();
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &strip_the_post_quantum_leg(&good),
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .unwrap_err(),
            RatchetSpliceError::PrologueRefused(RatchetError::AuthFailed),
        );
        assert_eq!(*b.store.export(&key).expect("held"), *before);
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &good,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"downgrade me"
        );
    }

    #[test]
    fn a_bare_frame_with_no_session_is_refused() {
        let (a, b) = (device(0xAA), device(0xBA));
        a_to_b(&a, &b, b"one").expect("open");
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        // Establish so Alice stops repeating the prologue.
        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let reply = seal(&b.store, &b.me(), keys(&a, &aek, &apk), b"hi", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &reply,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("open");
        let bare = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"two", NOW)
            .expect("seal")
            .0;
        assert_eq!(bare[2], KIND_FRAME);

        // A peer that lost its state cannot read it.
        let fresh = device(0xBA);
        assert_eq!(
            open(&fresh.store, &b.me(), &a.node_id, &bare, None, NOW).unwrap_err(),
            RatchetSpliceError::NoSession
        );
    }

    #[test]
    fn a_forged_tag_moves_nothing() {
        let (a, b) = (device(0xAB), device(0xBB));
        a_to_b(&a, &b, b"one").expect("open");
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let good = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"two", NOW)
            .expect("seal")
            .0;

        let before_version = b.store.version();
        let before_blob = b
            .store
            .export(&ConversationKey {
                local_instance_id: b.instance_id,
                peer_node_id: a.node_id,
                peer_instance_id: a.instance_id,
            })
            .expect("held");

        let mut forged = good.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        let a_pk = a.ratchet_pk();
        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &forged,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_err()
        );

        assert_eq!(
            b.store.version(),
            before_version,
            "a forgery must not count as a committed operation"
        );
        let after_blob = b
            .store
            .export(&ConversationKey {
                local_instance_id: b.instance_id,
                peer_node_id: a.node_id,
                peer_instance_id: a.instance_id,
            })
            .expect("held");
        assert_eq!(*before_blob, *after_blob, "and must not move a single byte");

        // And the genuine frame still opens.
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &good,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"two"
        );
    }

    #[test]
    fn a_relay_rewriting_the_sender_breaks_the_tag() {
        // `sender_node_id` rides in the OUTER envelope, where any relay can
        // rewrite it. Binding it into the associated data is what makes it
        // load-bearing rather than decorative.
        let (a, b) = (device(0xAC), device(0xBC));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW)
            .expect("seal")
            .0;
        let lied_about = [0x77u8; 32];
        assert!(open(&b.store, &b.me(), &lied_about, &payload, None, NOW).is_err());
    }

    #[test]
    fn state_survives_an_export_import_round_trip() {
        let (a, b) = (device(0xAD), device(0xBD));
        a_to_b(&a, &b, b"one").expect("open");
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        a_to_b(&a, &b, b"two").expect("open");

        // Both ends go through the host's store and come back.
        for dev in [&a, &b] {
            for key in dev.store.keys() {
                let blob = dev.store.export(&key).expect("held");
                dev.store.forget(&key);
                assert!(!dev.store.has_session(&key));
                dev.store.import(&key, &blob, NOW).expect("import");
            }
        }

        // The conversation continues from exactly where it was.
        let third = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"three", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &third,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(got.plaintext, b"three");
        assert!(got.authenticated, "the authenticated flag must survive too");

        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let back = seal(&b.store, &b.me(), keys(&a, &aek, &apk), b"four", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        assert_eq!(
            open(
                &a.store,
                &a.me(),
                &b.node_id,
                &back,
                Some(&dev(b.instance_id, &b_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"four"
        );
    }

    #[test]
    fn restored_context_selection_does_not_restore_expired_device_authorization() {
        use std::sync::{Arc, RwLock};
        let (a, b) = (device(0xAE), device(0xBE));
        a_to_b(&a, &b, b"initial").unwrap();
        let answer = seal(
            &b.store,
            &b.me(),
            keys(&a, &a.ek(), &a.ratchet_pk()),
            b"answer",
            NOW,
        )
        .unwrap()
        .0;
        open(&a.store, &a.me(), &b.node_id, &answer, None, NOW).unwrap();
        let next = seal(
            &a.store,
            &a.me(),
            keys(&b, &b.ek(), &b.ratchet_pk()),
            b"resumed",
            NOW,
        )
        .unwrap()
        .0;
        assert_eq!(next[2], KIND_FRAME);
        let key = b.store.keys()[0];
        b.store
            .lock()
            .entries
            .get_mut(&key)
            .unwrap()
            .authenticated_until = NOW - 1;
        let blob = b.store.export(&key).unwrap();
        let restored = Arc::new(RatchetStore::new());
        restored.import(&key, &blob, NOW).unwrap();
        let runtime = RatchetRuntime {
            store: restored,
            seed_ring: Arc::new(RwLock::new(b.ring.clone())),
            local_node_id: Arc::new(RwLock::new(b.node_id)),
            local_instance_id: Arc::new(RwLock::new(Some(b.instance_id))),
            peer_ratchet_keys: Arc::new(RwLock::new(PeerRatchetKeyCache::new())),
        };
        let identity = runtime.peer_identity_for_payload(&next, NOW).unwrap();
        assert_eq!(identity, a.node_id);
        let opened = runtime.open_payload(&identity, &next, NOW).unwrap();
        assert_eq!(opened.plaintext, b"resumed");
        assert!(!opened.authenticated);
        assert_eq!(opened.sender_device_id, None);
        let mut other_device = key;
        other_device.local_instance_id = [0xEF; 16];
        runtime.store.forget(&key);
        runtime.store.import(&other_device, &blob, NOW).unwrap();
        assert_eq!(runtime.peer_identity_for_payload(&next, NOW), None);
    }

    #[test]
    fn a_half_persisted_conversation_still_repeats_its_prologue() {
        // The state that is easiest to lose and worst to lose: the initiator
        // has spoken, the responder has not answered, and the host restarts.
        // If the prologue does not survive the round trip the responder never
        // gets a root and every later frame is undecryptable.
        let (a, b) = (device(0xAE), device(0xBE));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let lost = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"lost", NOW)
            .expect("seal")
            .0;
        drop(lost);

        let key = a.store.keys()[0];
        let blob = a.store.export(&key).expect("held");
        let restarted = RatchetStore::new();
        restarted.import(&key, &blob, NOW).expect("import");

        let again = seal(&restarted, &a.me(), keys(&b, &ek, &pk), b"again", NOW)
            .expect("seal")
            .0;
        assert_eq!(again[2], KIND_PROLOGUE);
        let a_pk = a.ratchet_pk();
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &again,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("open")
            .plaintext,
            b"again"
        );
    }

    #[test]
    fn every_committed_operation_names_the_conversation_to_persist() {
        let (a, b) = (device(0xAF), device(0xBF));
        assert_eq!(a.store.version(), 0);
        assert!(a.store.drain_dirty().is_empty());

        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW)
            .expect("seal")
            .0;
        assert_eq!(a.store.version(), 1);
        let dirty = a.store.drain_dirty();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].peer_node_id, b.node_id);
        assert!(
            a.store.drain_dirty().is_empty(),
            "draining must clear, or a host cannot tell new work from old"
        );

        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(b.store.version(), 1);
        assert_eq!(b.store.drain_dirty().len(), 1);
    }

    #[test]
    fn a_bounded_drain_leaves_what_it_could_not_take() {
        // A host copying into a fixed buffer must not lose the notice for the
        // conversations that did not fit — that notice is the only one it gets
        // until those conversations change again.
        let a = device(0xC8);
        let peers: Vec<_> = (0..5u8).map(|i| device(0xD0 + i)).collect();
        for b in &peers {
            let (ek, pk) = (b.ek(), b.ratchet_pk());
            seal(&a.store, &a.me(), keys(b, &ek, &pk), b"x", NOW).expect("seal");
        }
        assert_eq!(a.store.dirty_len(), 5);

        let first = a.store.take_dirty(2);
        assert_eq!(first.len(), 2);
        assert_eq!(a.store.dirty_len(), 3);
        let rest = a.store.take_dirty(99);
        assert_eq!(rest.len(), 3);
        assert_eq!(a.store.dirty_len(), 0);
        assert!(a.store.take_dirty(99).is_empty());

        // Every conversation was named exactly once across the two calls.
        let mut all: Vec<_> = first.into_iter().chain(rest).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 5);
    }

    #[test]
    fn a_peek_consumes_nothing() {
        // The whole difference from a drain: reading the list must not be what
        // discharges the obligation, because between reading it and getting the
        // bytes onto a disk there is an export, a worker hop and a commit.
        let a = device(0xE0);
        let peers: Vec<_> = (0..3u8).map(|i| device(0xE1 + i)).collect();
        for b in &peers {
            let (ek, pk) = (b.ek(), b.ratchet_pk());
            seal(&a.store, &a.me(), keys(b, &ek, &pk), b"x", NOW).expect("seal");
        }

        let (first, gen_first) = a.store.peek_dirty(99);
        assert_eq!(first.len(), 3);
        assert_eq!(a.store.dirty_len(), 3, "peeking cleared a mark");
        let (again, gen_again) = a.store.peek_dirty(99);
        assert_eq!(again, first, "the same work, named the same way");
        assert_eq!(gen_again, gen_first);

        // Bounded the same way a drain is, and the remainder stays.
        let (bounded, _) = a.store.peek_dirty(2);
        assert_eq!(bounded.len(), 2);
        assert_eq!(a.store.dirty_len(), 3);
    }

    #[test]
    fn an_ack_clears_exactly_what_was_written() {
        let a = device(0xF0);
        let peers: Vec<_> = (0..3u8).map(|i| device(0xF1 + i)).collect();
        for b in &peers {
            let (ek, pk) = (b.ek(), b.ratchet_pk());
            seal(&a.store, &a.me(), keys(b, &ek, &pk), b"x", NOW).expect("seal");
        }

        let (batch, generation) = a.store.peek_dirty(2);
        assert_eq!(a.store.ack_dirty(&batch, generation), 2);
        assert_eq!(a.store.dirty_len(), 1);

        let (rest, gen_rest) = a.store.peek_dirty(99);
        assert_eq!(rest.len(), 1);
        assert_eq!(a.store.ack_dirty(&rest, gen_rest), 1);
        assert_eq!(a.store.dirty_len(), 0);
        // Acknowledging a conversation nobody marked is not an error: the
        // shutdown save writes everything held and marks nothing.
        assert_eq!(a.store.ack_dirty(&rest, gen_rest), 0);
    }

    #[test]
    fn a_conversation_that_moved_since_the_peek_keeps_its_mark() {
        // The reason the acknowledgement carries a generation at all. The host
        // read this conversation's bytes at G and is now writing them; the
        // conversation has moved since, and those bytes do not contain the
        // move. Clearing the mark here would throw away the only notice that
        // change gets — and the state that reaches the next launch would then
        // be the one from before it, which is a message key used twice.
        let (a, b) = (device(0x40), device(0x41));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"first", NOW).expect("seal");

        let (batch, generation) = a.store.peek_dirty(99);
        assert_eq!(batch.len(), 1);

        // The send that lands while the write for the previous one is in flight.
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"second", NOW).expect("seal");

        assert_eq!(
            a.store.ack_dirty(&batch, generation),
            0,
            "a stale acknowledgement cleared a live mark"
        );
        assert_eq!(a.store.dirty_len(), 1);

        // And the next pass, whose generation covers the second send, does
        // clear it.
        let (again, gen_again) = a.store.peek_dirty(99);
        assert_eq!(a.store.ack_dirty(&again, gen_again), 1);
        assert_eq!(a.store.dirty_len(), 0);
    }

    #[test]
    fn a_write_that_never_landed_leaves_the_work_for_the_next_pass() {
        // A disk error, a closed worker, a crash between the export and the
        // commit: no acknowledgement, so the mark stands and the next flush
        // does the work again. Under a destructive read this conversation had
        // already been forgotten about — along with the rest of its batch.
        let (a, b) = (device(0x50), device(0x51));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW).expect("seal");

        let (batch, _) = a.store.peek_dirty(99);
        assert_eq!(batch.len(), 1);
        // ... and the write fails here, so nothing is acknowledged.

        let (retried, generation) = a.store.peek_dirty(99);
        assert_eq!(retried, batch, "the work was lost with the notice");
        assert_eq!(a.store.ack_dirty(&retried, generation), 1);
        assert_eq!(a.store.dirty_len(), 0);
    }

    #[test]
    fn a_retired_device_key_still_opens_first_contact() {
        // A sender holding a week-old certificate derived the root from the
        // ratchet key in it. Rotating must not make their message vanish — the
        // same black hole the mailbox seed overlap exists to prevent.
        let (a, b) = (device(0xB0), device(0xC0));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"pre-rotation", NOW)
            .expect("seal")
            .0;

        let (new_ek, _) = crate::keypair_from_dk_seed(&[0xEE; DK_SEED_BYTES]).expect("keypair");
        b.ring
            .rotate(
                1,
                [0xEE; DK_SEED_BYTES],
                new_ek,
                MLKEM_SEED_MIN_OVERLAP_SECS,
            )
            .expect("rotate");
        assert_ne!(b.ring.current_ratchet_pk(), pk, "the key must have turned");

        let a_pk = a.ratchet_pk();
        assert_eq!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &payload,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .expect("a retired pair must still open")
            .plaintext,
            b"pre-rotation"
        );
    }

    #[test]
    fn a_certificate_with_no_ratchet_key_is_refused() {
        let (a, b) = (device(0xB2), device(0xC2));
        let ek = b.ek();
        let zero = [0u8; 32];
        assert_eq!(
            seal(&a.store, &a.me(), keys(&b, &ek, &zero), b"x", NOW).unwrap_err(),
            RatchetSpliceError::NoRatchetKey
        );
    }

    #[test]
    fn the_delivery_ack_key_reaches_the_recipient_and_nobody_else() {
        // Without this the DELIVERED acknowledgement for a ratcheted message
        // would be unauthenticated, and a relay could forge one to stop a
        // retransmit for a message it never delivered.
        let (a, b) = (device(0xB6), device(0xC6));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let (payload, sent_key) =
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"deliver me", NOW).expect("seal");
        assert_ne!(sent_key, [0u8; ACK_KEY_LEN]);
        assert!(
            !payload
                .windows(ACK_KEY_LEN)
                .any(|w| w == sent_key.as_slice()),
            "the ack key must be INSIDE the ciphertext, not beside it"
        );

        let a_pk = a.ratchet_pk();
        let got = open(
            &b.store,
            &b.me(),
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        assert_eq!(got.ack_key, sent_key);
        assert_eq!(got.plaintext, b"deliver me", "and must not leak into it");

        // Every message gets its own.
        let (_, second_key) =
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"again", NOW).expect("seal");
        assert_ne!(second_key, sent_key);
    }

    // ── Quota, expiry, pagination ────────────────────────────────────────────

    /// Put `n` conversations into `store` directly, at `last_used_at = stamp`.
    ///
    /// Built by hand rather than by running `seal`/`open` a thousand times:
    /// filling the store through the real paths costs a PQXDH per entry and
    /// minutes per test. The entries are the real type and the admission rules
    /// are exercised separately by the tests that drive `seal` and `open`.
    fn plant(
        store: &RatchetStore,
        n: usize,
        authenticated: bool,
        stamp: u64,
        tag: u8,
    ) -> Vec<ConversationKey> {
        let (a, b) = (device(0x01), device(0x02));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let blob = {
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"x", NOW).expect("seal");
            a.store.export(&a.store.keys()[0]).expect("held")
        };
        let mut planted = Vec::with_capacity(n);
        let mut g = store.lock();
        for i in 0..n {
            // `tag` namespaces one call's keys away from another's, so a test
            // that plants two groups gets two groups and not one overwritten
            // by the other.
            let mut key = ConversationKey {
                local_instance_id: [0x11; 16],
                peer_node_id: [0x22; 32],
                peer_instance_id: [tag; 16],
            };
            key.peer_node_id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let mut entry = Entry::decode(&blob).expect("decode");
            // Said outright rather than implied by a zero stamp. The blob this
            // is cut from belongs to a conversation that WAS proven, so its
            // history bit is set; zeroing the stamp alone now describes a
            // conversation restored from an older build, which is a different
            // thing and deliberately not droppable.
            entry.proven_before = false;
            entry.authenticated_until = if authenticated { u64::MAX } else { 0 };
            entry.pending_prologue = None;
            entry.last_used_at = stamp;
            g.entries.insert(key, entry);
            planted.push(key);
        }
        drop(g);
        planted
    }

    #[test]
    fn a_flood_of_unproven_conversations_cannot_grow_past_the_ceiling() {
        // The reason the ceiling exists. A prologue is sealed to keys this
        // device published, so anyone who can reach it can make it hold a
        // session, and the sender pays one encapsulation for each.
        // The literals here are deliberate. A test that compared against the
        // constant would move whenever the constant moved, so raising the
        // ceiling — or the window — would keep it green while the bound it is
        // supposed to pin quietly went somewhere else.
        assert_eq!(MAX_CONVERSATIONS, 1_024, "the documented ceiling");
        assert_eq!(
            UNPROVEN_TTL_SECS,
            14 * 24 * 60 * 60,
            "the documented window, and it must stay longer than the mailbox's \
             seven-day store-and-forward reach"
        );

        let store = RatchetStore::new();
        plant(&store, MAX_CONVERSATIONS, false, NOW, 0xA0);
        assert_eq!(store.len(), 1_024, "the ceiling, spelled out");
        assert_eq!(
            store.len(),
            store.capacity(),
            "the fixture must have filled it exactly"
        );

        // One more, through the real inbound path.
        let (a, b) = (device(0x80), device(0x81));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"one more", NOW)
            .expect("seal")
            .0;
        let me = RatchetIdentity {
            local_node_id: b.node_id,
            local_instance_id: b.instance_id,
            seed_ring: std::sync::Arc::clone(&b.ring),
        };
        let a_pk = a.ratchet_pk();
        open(
            &store,
            &me,
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");

        // Held, and the store did not grow: one of the planted entries went.
        assert_eq!(store.len(), 1_024, "the store grew past its ceiling");
        assert!(
            store.has_session(&ConversationKey {
                local_instance_id: b.instance_id,
                peer_node_id: a.node_id,
                peer_instance_id: a.instance_id,
            }),
            "the newcomer was not admitted"
        );
    }

    #[test]
    fn eviction_never_takes_a_conversation_this_device_has_spoken_on() {
        // H-03's lesson as a test. Evicting a proven conversation does not
        // cost a round trip — it wedges that conversation permanently, because
        // the peer's side is proven and answered and `open` refuses to let any
        // prologue re-key one of those. So a full store must take the unproven
        // entry and leave every proven one where it is, and when there is no
        // unproven entry left it must refuse rather than choose a victim.
        let store = RatchetStore::new();
        let proven = plant(&store, MAX_CONVERSATIONS - 1, true, NOW, 0xA1);
        // The single unproven entry, made the NEWEST so that a plain
        // least-recently-used rule would pass over it and take a proven one.
        let unproven = plant(&store, 1, false, NOW + 9_999, 0xA2);
        assert_eq!(store.len(), 1_024);

        let (a, b) = (device(0x82), device(0x83));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"admit me", NOW)
            .expect("seal")
            .0;
        let me = RatchetIdentity {
            local_node_id: b.node_id,
            local_instance_id: b.instance_id,
            seed_ring: std::sync::Arc::clone(&b.ring),
        };
        let a_pk = a.ratchet_pk();
        open(
            &store,
            &me,
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");

        assert!(
            !store.has_session(&unproven[0]),
            "the unproven conversation should have been the one to go"
        );
        for (i, key) in proven.iter().enumerate() {
            assert!(
                store.has_session(key),
                "proven conversation {i} was evicted; its peer is now unreachable forever"
            );
        }
    }

    #[test]
    fn a_full_store_of_proven_conversations_refuses_rather_than_evicts() {
        // The end of the line: nothing droppable left. Refusing one new
        // conversation is recoverable — the host forgets something, or the
        // user does. Silently breaking one of the thousand already running is
        // not, and it would be indistinguishable from data loss.
        let store = RatchetStore::new();
        let proven = plant(&store, MAX_CONVERSATIONS, true, NOW, 0xA3);

        let (a, b) = (device(0x84), device(0x85));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let me = RatchetIdentity {
            local_node_id: a.node_id,
            local_instance_id: a.instance_id,
            seed_ring: std::sync::Arc::clone(&a.ring),
        };
        assert_eq!(
            seal(&store, &me, keys(&b, &bek, &bpk), b"no room", NOW).unwrap_err(),
            RatchetSpliceError::StoreFull,
        );
        assert_eq!(store.len(), 1_024);
        for (i, key) in proven.iter().enumerate() {
            assert!(
                store.has_session(key),
                "proven conversation {i} was evicted"
            );
        }

        // And forgetting one makes room again, so the refusal is a full store
        // and not a dead store.
        assert!(store.forget(&proven[0]));
        seal(&store, &me, keys(&b, &bek, &bpk), b"room now", NOW).expect("seal");
    }

    #[test]
    fn a_first_contact_still_waiting_for_its_answer_is_never_evicted() {
        // The case that looks droppable and is the worst one to drop. We have
        // opened a conversation and heard nothing back, so there is no traffic
        // on it and it is the obvious thing for a cache to discard — and
        // discarding it wedges the contact permanently. The peer receives our
        // prologue, answers, and their side is proven and answered from that
        // moment. Our replacement prologue then meets `open`'s displacement
        // rule, which refuses to re-key a proven answered conversation, and
        // their reply meets a store that has nothing to open it with. Neither
        // end can send anything that recovers the other.
        //
        // So "we have spoken on it" is the test, not "it has carried traffic",
        // and this pins the difference: `pending_prologue` being outstanding
        // makes an entry DISPLACEABLE by the peer who can prove it is theirs,
        // and still not DROPPABLE by us.
        let store = RatchetStore::new();
        let proven = plant(&store, MAX_CONVERSATIONS - 1, true, NOW + 500, 0xB0);
        let outstanding = plant(&store, 1, true, NOW, 0xB1);
        // Make it exactly what an unanswered first contact is, and the oldest
        // entry in the store, so any age-based rule would take it first.
        {
            let mut g = store.lock();
            let entry = g.entries.get_mut(&outstanding[0]).expect("held");
            entry.pending_prologue = Some(vec![0u8; PQXDH_PROLOGUE_LEN]);
        }

        let (a, b) = (device(0x8C), device(0x8D));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let me = RatchetIdentity {
            local_node_id: a.node_id,
            local_instance_id: a.instance_id,
            seed_ring: std::sync::Arc::clone(&a.ring),
        };
        assert_eq!(
            seal(&store, &me, keys(&b, &bek, &bpk), b"someone new", NOW).unwrap_err(),
            RatchetSpliceError::StoreFull,
            "an unanswered first contact was treated as spare room"
        );
        assert!(
            store.has_session(&outstanding[0]),
            "the conversation waiting for its answer was evicted; both ends are \
             now wedged with nothing on the wire that can recover them"
        );
        // And it is still what it was, prologue and all.
        assert!(
            store
                .export(&outstanding[0])
                .map(|b| Entry::decode(&b)
                    .expect("decode")
                    .pending_prologue
                    .is_some())
                .unwrap_or(false),
            "the outstanding prologue did not survive"
        );
        assert_eq!(store.len(), 1_024);
        for (i, key) in proven.iter().enumerate() {
            assert!(
                store.has_session(key),
                "proven conversation {i} was evicted"
            );
        }

        // Time does not take it either: it is not in the class the sweep can
        // touch, however long it waits.
        assert_eq!(store.expire(NOW + 100 * UNPROVEN_TTL_SECS), 0);
        assert!(store.has_session(&outstanding[0]));
    }

    #[test]
    fn a_full_store_still_reads_an_inbound_message_it_cannot_remember() {
        // The inbound half of "nothing droppable left", and the one place the
        // two answers differ. On the send path a refusal is the whole answer.
        // Here the message has ALREADY decrypted under a root only its author
        // could have agreed, so refusing to hand it up would discard a genuine
        // message to protect a memory bound — the wrong trade twice over. So
        // the plaintext goes up and only the session is dropped, and the store
        // neither grows past its ceiling nor gives up a proven conversation to
        // make room for one it was never asked to keep.
        let store = RatchetStore::new();
        let proven = plant(&store, MAX_CONVERSATIONS, true, NOW, 0xAE);

        let (a, b) = (device(0x8E), device(0x8F));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let payload = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"read me", NOW)
            .expect("seal")
            .0;
        let me = RatchetIdentity {
            local_node_id: b.node_id,
            local_instance_id: b.instance_id,
            seed_ring: std::sync::Arc::clone(&b.ring),
        };
        let a_pk = a.ratchet_pk();
        let got = open(
            &store,
            &me,
            &a.node_id,
            &payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("a genuine message was dropped because the store was full");
        assert_eq!(got.plaintext, b"read me");

        assert_eq!(store.len(), 1_024, "the store grew past its ceiling");
        assert!(
            !store.has_session(&ConversationKey {
                local_instance_id: b.instance_id,
                peer_node_id: a.node_id,
                peer_instance_id: a.instance_id,
            }),
            "there was nothing droppable, so the session must not have been kept"
        );
        for (i, key) in proven.iter().enumerate() {
            assert!(
                store.has_session(key),
                "proven conversation {i} was evicted to store one we were not asked to keep"
            );
        }
    }

    #[test]
    fn a_flood_cannot_deny_the_user_a_new_conversation() {
        // The property that makes the quota safe to have at all, stated end to
        // end: whatever a stranger plants is unproven, so however much of it
        // there is, the user's next outgoing conversation still gets a slot.
        // A quota that could be filled by an attacker would be a denial of
        // service with a different name.
        let store = RatchetStore::new();
        plant(&store, MAX_CONVERSATIONS, false, NOW, 0xA4);

        let a = device(0x86);
        let me = RatchetIdentity {
            local_node_id: a.node_id,
            local_instance_id: a.instance_id,
            seed_ring: std::sync::Arc::clone(&a.ring),
        };
        for i in 0..4u8 {
            let peer = device(0x88 + i);
            let (pek, ppk) = (peer.ek(), peer.ratchet_pk());
            seal(&store, &me, keys(&peer, &pek, &ppk), b"hello", NOW)
                .unwrap_or_else(|e| panic!("a flood denied outgoing conversation {i}: {e}"));
            assert!(store.len() <= 1_024);
        }
    }

    #[test]
    fn an_unproven_conversation_ages_out_and_a_proven_one_never_does() {
        // TTL is measured from last USE. A conversation that carried a message
        // an hour ago is not stale however long ago it was opened, and a quiet
        // one that is proven is not stale at all — there is no way to restart
        // it, so aging it out would strand both ends.
        let store = RatchetStore::new();
        let stale = plant(&store, 3, false, NOW, 0xA5);
        let fresh = plant(&store, 1, false, NOW + 1, 0xA6);
        let proven = plant(&store, 1, true, NOW, 0xA7);

        // One second inside the window: nothing is stale yet.
        assert_eq!(store.expire(NOW + UNPROVEN_TTL_SECS), 0);
        assert_eq!(store.len(), 5);

        // One second past it.
        let dropped = store.expire(NOW + UNPROVEN_TTL_SECS + 1);
        assert_eq!(dropped, 3, "the three idle unproven conversations must go");
        for key in &stale {
            assert!(!store.has_session(key));
        }
        assert!(
            store.has_session(&proven[0]),
            "a proven conversation has no expiry"
        );
        assert!(
            store.has_session(&fresh[0]),
            "a conversation used one second later is not yet stale"
        );

        // Far in the future the proven one is still there, and the unproven
        // one is not.
        store.expire(NOW + 100 * UNPROVEN_TTL_SECS);
        assert!(store.has_session(&proven[0]));
        assert!(!store.has_session(&fresh[0]));
    }

    #[test]
    fn traffic_keeps_a_conversation_alive_and_a_forgery_does_not() {
        // Two halves of "measured from last use". Carrying a message must
        // refresh the stamp, or a long quiet dialogue dies mid-life. A frame
        // that fails to open must NOT, or an attacker aiming garbage at a
        // conversation decides what the sweep spares.
        let (a, b) = (device(0x90), device(0x91));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let first = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"hello", NOW)
            .expect("seal")
            .0;
        // Opened WITHOUT Alice's certificate, so Bob's entry stays unproven —
        // the only class the sweep can touch.
        open(&b.store, &b.me(), &a.node_id, &first, None, NOW).expect("open");
        let key = b.store.keys()[0];

        // Most of the way through the window, a genuine message lands.
        let later = NOW + UNPROVEN_TTL_SECS - 10;
        let second = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"still here", NOW)
            .expect("seal")
            .0;
        open(&b.store, &b.me(), &a.node_id, &second, None, later).expect("open");

        // The window measured from the ORIGINAL contact has now passed. A
        // conversation stamped at creation would die here.
        assert_eq!(
            b.store.expire(NOW + UNPROVEN_TTL_SECS + 1),
            0,
            "a conversation that carried a message ten seconds ago was aged out"
        );
        assert!(b.store.has_session(&key));

        // A forgery aimed at it, well past the window.
        let third = seal(&a.store, &a.me(), keys(&b, &bek, &bpk), b"forge me", NOW)
            .expect("seal")
            .0;
        let mut forged = third.clone();
        let last = forged.len() - 1;
        forged[last] ^= 0xFF;
        let much_later = later + UNPROVEN_TTL_SECS;
        assert!(open(&b.store, &b.me(), &a.node_id, &forged, None, much_later).is_err());

        // It moved nothing, so the conversation is exactly as stale as the
        // last message it really carried, and now ages out.
        assert_eq!(
            b.store.expire(later + UNPROVEN_TTL_SECS + 1),
            1,
            "a forged frame refreshed the conversation it was aimed at"
        );
        assert!(!b.store.has_session(&key));
    }

    fn stamp_of(store: &RatchetStore, key: &ConversationKey) -> u64 {
        store.lock().entries.get(key).expect("held").last_used_at
    }

    #[test]
    fn sending_marks_a_conversation_used_and_the_stamp_survives_a_restart() {
        // Two things nothing else reaches. `last_used_at` is the last message
        // in EITHER direction, so the send path has to write it — otherwise it
        // is a received-at stamp wearing the wrong name, and any later rule
        // that reads it inherits the lie.
        //
        // And it is persisted rather than reset on import, which is the part
        // that decides whether the sweep ever fires at all: this store lives
        // on a phone, the process restarts many times a day, and a stamp
        // refreshed by hydration would make every conversation permanently
        // one restart old.
        let (a, b) = (device(0x96), device(0x97));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"one", NOW).expect("seal");
        let key = a.store.keys()[0];
        assert_eq!(stamp_of(&a.store, &key), NOW);

        seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"two", NOW + 1_000).expect("seal");
        assert_eq!(
            stamp_of(&a.store, &key),
            NOW + 1_000,
            "sending did not mark the conversation used"
        );

        // Out to the host's store and back, a long time later.
        let blob = a.store.export(&key).expect("held");
        let restarted = RatchetStore::new();
        restarted
            .import(&key, &blob, NOW + 10_000_000)
            .expect("import");
        assert_eq!(
            stamp_of(&restarted, &key),
            NOW + 1_000,
            "hydrating the store reset the staleness clock"
        );
    }

    #[test]
    fn a_clock_that_steps_backwards_drops_nothing() {
        // `now - last_used` under a saturating subtraction. The safe direction
        // is for a backwards jump to make everything look young: dropping
        // state because a clock resynchronised would be a way to lose mail.
        let store = RatchetStore::new();
        let planted = plant(&store, 2, false, NOW, 0xA8);
        assert_eq!(store.expire(NOW - 10 * UNPROVEN_TTL_SECS), 0);
        assert_eq!(store.expire(0), 0);
        for key in &planted {
            assert!(store.has_session(key));
        }
    }

    #[test]
    fn an_aged_out_conversation_is_named_for_the_host_to_delete() {
        // The store is in memory and the blobs are on the host's disk. A sweep
        // that dropped an entry without saying so would free nothing: the next
        // launch imports exactly what was just aged out.
        let store = RatchetStore::new();
        let planted = plant(&store, 2, false, NOW, 0xA9);
        let before = store.version();
        assert_eq!(store.drain_dirty().len(), 0, "planting marks nothing");

        assert_eq!(store.expire(NOW + UNPROVEN_TTL_SECS + 1), 2);
        assert!(store.version() > before, "a sweep is committed work");
        let named = store.drain_dirty();
        assert_eq!(named.len(), 2);
        for key in &planted {
            assert!(named.contains(key), "an aged-out conversation went unnamed");
            assert!(
                store.export(key).is_none(),
                "and the host must find nothing to write for it"
            );
        }
    }

    #[test]
    fn the_quota_ages_out_before_it_evicts() {
        // Order matters: a store that is merely stale must lose only stale
        // entries, not the least-recently-used live one. Here everything is
        // droppable, so a plain eviction would take exactly one and leave 1023
        // dead conversations behind.
        let store = RatchetStore::new();
        plant(&store, MAX_CONVERSATIONS, false, NOW, 0xAA);

        let (a, b) = (device(0x94), device(0x95));
        let (bek, bpk) = (b.ek(), b.ratchet_pk());
        let me = RatchetIdentity {
            local_node_id: a.node_id,
            local_instance_id: a.instance_id,
            seed_ring: std::sync::Arc::clone(&a.ring),
        };
        seal(
            &store,
            &me,
            keys(&b, &bek, &bpk),
            b"much later",
            NOW + UNPROVEN_TTL_SECS + 1,
        )
        .expect("seal");
        assert_eq!(
            store.len(),
            1,
            "admission evicted one stale conversation instead of sweeping them"
        );
    }

    #[test]
    fn a_conversation_import_respects_the_ceiling() {
        // The host's own disk is not a trusted source of counts either: it is
        // where yesterday's flood was persisted to.
        let store = RatchetStore::new();
        let proven = plant(&store, MAX_CONVERSATIONS, true, NOW, 0xAB);
        let blob = store.export(&proven[0]).expect("held");

        let newcomer = ConversationKey {
            local_instance_id: [0xEE; 16],
            peer_node_id: [0xEE; 32],
            peer_instance_id: [0xEE; 16],
        };
        assert_eq!(
            store.import(&newcomer, &blob, NOW).unwrap_err(),
            RatchetSpliceError::StoreFull
        );
        assert_eq!(store.len(), 1_024);
        // Restoring one already held is not growth, so it always fits.
        store
            .import(&proven[0], &blob, NOW)
            .expect("re-importing a conversation already held must fit");
        assert_eq!(store.len(), 1_024);
    }

    #[test]
    fn a_paginated_walk_names_every_conversation_exactly_once() {
        let store = RatchetStore::new();
        let mut planted = plant(&store, 37, false, NOW, 0xAC);
        planted.sort();

        for page_size in [1usize, 2, 5, 36, 37, 38, 1_000] {
            let mut seen = Vec::new();
            let mut cursor: Option<ConversationKey> = None;
            let mut rounds = 0usize;
            loop {
                let page = store.keys_after(cursor.as_ref(), page_size);
                assert!(page.len() <= page_size, "a page overran {page_size}");
                if page.is_empty() {
                    break;
                }
                cursor = page.last().copied();
                seen.extend(page);
                rounds += 1;
                // A cursor that does not ADVANCE past the key it names walks
                // forever rather than failing an assertion, and a test that
                // hangs is a test that reports nothing.
                assert!(
                    rounds <= planted.len() + 1,
                    "page size {page_size}: the walk did not advance past its cursor"
                );
            }
            assert_eq!(
                seen, planted,
                "page size {page_size} did not walk the store in key order, once each"
            );
        }
    }

    #[test]
    fn a_page_costs_the_page_and_not_the_store() {
        // The point of the cursor. A host with a small buffer must be able to
        // reach the tail; `keys()` only ever hands back the front of the store
        // and a host that could not hold it all had no way to see the rest.
        let store = RatchetStore::new();
        let mut planted = plant(&store, 500, false, NOW, 0xAD);
        planted.sort();

        let front = store.keys_after(None, 4);
        assert_eq!(front, planted[..4]);
        // The tail, reached without ever materialising the middle.
        let mut cursor = planted[planted.len() - 3];
        let tail = store.keys_after(Some(&cursor), 4);
        assert_eq!(
            tail,
            planted[planted.len() - 2..],
            "the tail was unreachable"
        );

        // A cursor naming a conversation that has since gone still resumes at
        // the right place — which is why it is a key and not an offset.
        assert!(store.forget(&cursor));
        assert_eq!(
            store.keys_after(Some(&cursor), 4),
            planted[planted.len() - 2..]
        );

        // And a cursor past the end is the end.
        cursor = ConversationKey {
            local_instance_id: [0xFF; 16],
            peer_node_id: [0xFF; 32],
            peer_instance_id: [0xFF; 16],
        };
        assert!(store.keys_after(Some(&cursor), 4).is_empty());
    }

    #[test]
    fn conversation_keys_round_trip_through_their_storage_form() {
        let k = ConversationKey {
            local_instance_id: [0x11; 16],
            peer_node_id: [0x22; 32],
            peer_instance_id: [0x33; 16],
        };
        assert_eq!(ConversationKey::from_storage_key(&k.storage_key()), k);
        assert_eq!(k.storage_key_hex().len(), CONVERSATION_KEY_LEN * 2);
        // Two devices of one contact must not collapse onto one key.
        let other = ConversationKey {
            peer_instance_id: [0x44; 16],
            ..k
        };
        assert_ne!(other.storage_key(), k.storage_key());
    }

    #[test]
    fn corrupt_conversation_blobs_are_refused() {
        let (a, b) = (device(0xB3), device(0xC3));
        a_to_b(&a, &b, b"x").expect("open");
        let key = b.store.keys()[0];
        let good = b.store.export(&key).expect("held");

        let fresh = RatchetStore::new();
        assert!(fresh.import(&key, &[], NOW).is_err(), "empty accepted");
        assert!(
            fresh.import(&key, &good[..good.len() - 1], NOW).is_err(),
            "truncated accepted"
        );
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(
            fresh.import(&key, &trailing, NOW).is_err(),
            "trailing accepted"
        );
        let mut bad_magic = good.to_vec();
        bad_magic[0] = b'X';
        assert!(
            fresh.import(&key, &bad_magic, NOW).is_err(),
            "bad magic accepted"
        );
        let mut bad_version = good.to_vec();
        bad_version[4] = 9;
        assert!(
            fresh.import(&key, &bad_version, NOW).is_err(),
            "bad version accepted"
        );
        assert!(fresh.is_empty(), "no refusal may leave a partial entry");
        fresh
            .import(&key, &good, NOW)
            .expect("the genuine blob imports");
        assert_eq!(fresh.len(), 1);
    }

    #[test]
    fn malformed_payloads_are_refused() {
        let (a, b) = (device(0xB4), device(0xC4));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let good = seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"z", NOW)
            .expect("seal")
            .0;
        let a_pk = a.ratchet_pk();

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", vec![]),
            ("header only", good[..HEADER_LEN].to_vec()),
            ("wrong marker", {
                let mut v = good.clone();
                v[0] = veil_proto::E2E_MARKER;
                v
            }),
            ("wrong version", {
                let mut v = good.clone();
                v[1] = 9;
                v
            }),
            ("unknown kind", {
                let mut v = good.clone();
                v[2] = 7;
                v
            }),
            ("truncated prologue", good[..HEADER_LEN + 40].to_vec()),
        ];
        for (name, payload) in cases {
            assert!(
                open(
                    &b.store,
                    &b.me(),
                    &a.node_id,
                    &payload,
                    Some(&dev(a.instance_id, &a_pk)),
                    NOW
                )
                .is_err(),
                "{name} was accepted"
            );
        }
        assert!(
            open(
                &b.store,
                &b.me(),
                &a.node_id,
                &good,
                Some(&dev(a.instance_id, &a_pk)),
                NOW
            )
            .is_ok()
        );
    }

    #[test]
    fn the_transcript_carries_no_signature() {
        // Deniability as a property of the bytes on the wire: a payload is a
        // header, a prologue or nothing, one AEAD blob, and no room for
        // anything else. A signature would show up as length.
        let (a, b) = (device(0xB5), device(0xC5));
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let plaintext = b"the entire message";
        let first = seal(&a.store, &a.me(), keys(&b, &ek, &pk), plaintext, NOW)
            .expect("seal")
            .0;
        // 44 header + 1184 encapsulation key + 16 tag, per the primitive, and
        // the 32-byte delivery-ACK key that rides inside the ciphertext.
        const FRAME_OVERHEAD: usize = 44 + 1184 + 16 + ACK_KEY_LEN;
        assert_eq!(
            first.len(),
            HEADER_LEN + PQXDH_PROLOGUE_LEN + FRAME_OVERHEAD + plaintext.len()
        );
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            &first,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open");
        let (aek, apk) = (a.ek(), a.ratchet_pk());
        let reply = seal(&b.store, &b.me(), keys(&a, &aek, &apk), b"r", NOW)
            .expect("seal")
            .0;
        let b_pk = b.ratchet_pk();
        open(
            &a.store,
            &a.me(),
            &b.node_id,
            &reply,
            Some(&dev(b.instance_id, &b_pk)),
            NOW,
        )
        .expect("open");
        let second = seal(&a.store, &a.me(), keys(&b, &ek, &pk), plaintext, NOW)
            .expect("seal")
            .0;
        // A bare frame answering an outstanding ciphertext: 1088 more.
        assert_eq!(
            second.len(),
            HEADER_LEN + FRAME_OVERHEAD + 1088 + plaintext.len()
        );
    }

    // ── A peer that started over (owner's decision 2д) ──────────────────────

    fn seal_at(from: &Device, to: &Device, msg: &[u8], at: u64) -> Vec<u8> {
        let (ek, pk) = (to.ek(), to.ratchet_pk());
        seal(&from.store, &from.me(), keys(to, &ek, &pk), msg, at)
            .expect("seal")
            .0
    }

    fn open_at(
        to: &Device,
        from: &Device,
        payload: &[u8],
        at: u64,
    ) -> Result<Opened, RatchetSpliceError> {
        let pk = from.ratchet_pk();
        open(
            &to.store,
            &to.me(),
            &from.node_id,
            payload,
            Some(&dev(from.instance_id, &pk)),
            at,
        )
    }

    #[test]
    fn a_prechecked_host_window_must_not_reuse_a_published_message_key() {
        let (a, b) = settled_pair(0xB3);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        while a.store.send_position(&key).unwrap().next < 31 {
            seal_at(&a, &b, b"fixture padding", NOW);
        }
        let snapshot = a.store.export(&key).unwrap();
        let before = a.store.send_position(&key).unwrap();
        let epoch = a.store.begin_host_publication();
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: before.chain,
                    next: 32,
                }],
            )
            .unwrap();
        assert!(a.store.send_position(&key).unwrap().next < 32);
        assert!(a.store.send_position(&key).unwrap().next < 32);
        seal_at(&a, &b, b"first outstanding", NOW);
        let version = a.store.version();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        assert!(matches!(
            seal(
                &a.store,
                &a.me(),
                keys(&b, &ek, &pk),
                b"observed-message",
                NOW
            ),
            Err(RatchetSpliceError::HostReservationRequired)
        ));
        assert_eq!(a.store.send_position(&key).unwrap().next, 32);
        assert_eq!(a.store.version(), version);
        // The host commits the next reservation before installing this floor.
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: before.chain,
                    next: 64,
                }],
            )
            .unwrap();
        let old_plaintext = b"observed-message";
        let published = seal_at(&a, &b, old_plaintext, NOW);
        // A crash loses all volatile floors. Restore the old snapshot and burn
        // through the host's last COMMITTED reservation, including that send.
        let resumed = a.store.begin_host_publication();
        a.store.import(&key, &snapshot, NOW).unwrap();
        a.store
            .skip_send_to(
                &key,
                veil_ratchet::SendPosition {
                    chain: before.chain,
                    next: 64,
                },
            )
            .unwrap();
        a.store
            .allow_host_publication(
                resumed,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: before.chain,
                    next: 96,
                }],
            )
            .unwrap();
        let new_plaintext = b"changed--message";
        let repeated = seal_at(&a, &b, new_plaintext, NOW);
        let n = old_plaintext.len();
        let old_tail = &published[published.len() - 16 - n..published.len() - 16];
        let new_tail = &repeated[repeated.len() - 16 - n..repeated.len() - 16];
        let cipher_xor: Vec<u8> = old_tail.iter().zip(new_tail).map(|(a, b)| a ^ b).collect();
        let plain_xor: Vec<u8> = old_plaintext
            .iter()
            .zip(new_plaintext)
            .map(|(a, b)| a ^ b)
            .collect();
        assert_ne!(
            cipher_xor, plain_xor,
            "a previously published keystream must not repeat after recovery"
        );
    }

    #[test]
    fn fresh_host_chain_waits_once_and_keeps_its_prologue_readable() {
        let (a, b) = (device(0x35), device(0xA1));
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let epoch = a.store.begin_host_publication();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        for _ in 0..10 {
            assert!(matches!(
                seal(
                    &a.store,
                    &a.me(),
                    keys(&b, &ek, &pk),
                    b"first actual post",
                    NOW
                ),
                Err(RatchetSpliceError::HostReservationRequired)
            ));
            assert_eq!(
                a.store.send_position(&key).unwrap().next,
                1,
                "blocked retries cannot keep burning unseen keys"
            );
        }
        assert_eq!(a.store.host_publication_state().required, 1);
        let at = a.store.send_position(&key).unwrap();
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: at.chain,
                    next: 33,
                }],
            )
            .unwrap();
        let payload = seal_at(&a, &b, b"first actual post", NOW);
        assert_eq!(
            open_at(&b, &a, &payload, NOW).unwrap().plaintext,
            b"first actual post"
        );
        assert_eq!(a.store.host_publication_state().required, 0);
    }

    #[test]
    fn parallel_seals_cannot_overrun_the_one_remaining_host_position() {
        let (a, b) = settled_pair(0x53);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let at = a.store.send_position(&key).unwrap();
        let epoch = a.store.begin_host_publication();
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: at.chain,
                    next: at.next + 1,
                }],
            )
            .unwrap();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let successes = std::thread::scope(|scope| {
            let jobs: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"parallel", NOW))
                })
                .collect();
            jobs.into_iter()
                .map(|job| job.join().unwrap().is_ok())
                .filter(|ok| *ok)
                .count()
        });
        assert_eq!(successes, 1);
        assert_eq!(a.store.send_position(&key).unwrap().next, at.next + 1);
    }

    #[test]
    fn retired_host_cannot_authorize_or_close_its_successor() {
        let (a, b) = settled_pair(0x61);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let at = a.store.send_position(&key).unwrap();
        let first = a.store.begin_host_publication();
        let second = a.store.begin_host_publication();
        let marks = [veil_ratchet::SendPosition {
            chain: at.chain,
            next: at.next + 32,
        }];
        assert_eq!(
            a.store.allow_host_publication(first, &key, &marks),
            Err(HostPublicationError::Inactive)
        );
        a.store.end_host_publication(first);
        assert!(a.store.host_publication_state().active);
        a.store
            .allow_host_publication(second, &key, &marks)
            .unwrap();
        seal_at(&a, &b, b"new owner", NOW);
        a.store.end_host_publication(second);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let before = a.store.send_position(&key).unwrap();
        assert!(matches!(
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"closed", NOW),
            Err(RatchetSpliceError::HostPublicationClosed)
        ));
        assert_eq!(a.store.send_position(&key).unwrap(), before);
    }

    #[test]
    fn host_floor_is_bounded_and_old_requests_cannot_borrow_a_new_owner() {
        let (a, b) = settled_pair(0x76);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let at = a.store.send_position(&key).unwrap();
        let old = a.store.begin_host_publication();
        let epoch = a.store.begin_host_publication();
        assert_eq!(
            a.store.allow_host_publication(
                epoch,
                &key,
                &[SendPosition {
                    chain: at.chain,
                    next: at.next + veil_ratchet::MAX_SEND_SKIP + 1
                }]
            ),
            Err(HostPublicationError::TooFar)
        );
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[SendPosition {
                    chain: at.chain,
                    next: at.next + 32,
                }],
            )
            .unwrap();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        assert!(matches!(
            seal_for_host(
                &a.store,
                &a.me(),
                keys(&b, &ek, &pk),
                b"retired",
                NOW,
                NOW,
                old
            ),
            Err(RatchetSpliceError::HostPublicationClosed)
        ));
        assert_eq!(a.store.send_position(&key).unwrap(), at);
        assert!(
            seal_for_host(
                &a.store,
                &a.me(),
                keys(&b, &ek, &pk),
                b"current",
                NOW,
                NOW,
                epoch
            )
            .is_ok()
        );
    }

    #[test]
    fn a_dh_rotation_cannot_publish_using_the_previous_chain_floor() {
        let (a, b) = settled_pair(0x77);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let previous = a.store.send_position(&key).unwrap();
        let epoch = a.store.begin_host_publication();
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[SendPosition {
                    chain: previous.chain,
                    next: previous.next + 32,
                }],
            )
            .unwrap();
        let first = seal_at(&a, &b, b"before turn", NOW);
        open_at(&b, &a, &first, NOW).unwrap();
        let reply = seal_at(&b, &a, b"new peer turn", NOW);
        open_at(&a, &b, &reply, NOW).unwrap();
        let current = a.store.send_position(&key).unwrap();
        assert_ne!(current.chain, previous.chain);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        assert!(matches!(
            seal_for_host(
                &a.store,
                &a.me(),
                keys(&b, &ek, &pk),
                b"after turn",
                NOW,
                NOW,
                epoch
            ),
            Err(RatchetSpliceError::HostReservationRequired)
        ));
        assert_eq!(a.store.send_position(&key).unwrap(), current);
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[SendPosition {
                    chain: current.chain,
                    next: current.next + 32,
                }],
            )
            .unwrap();
        let post = seal_at(&a, &b, b"after turn", NOW);
        assert_eq!(
            open_at(&b, &a, &post, NOW).unwrap().plaintext,
            b"after turn"
        );
    }

    #[test]
    fn stored_sending_positions_describe_the_snapshot_not_live_state() {
        let (a, b) = settled_pair(0xA4);
        let key = ConversationKey {
            local_instance_id: a.instance_id,
            peer_node_id: b.node_id,
            peer_instance_id: b.instance_id,
        };
        let snapshot = a.store.export(&key).unwrap();
        let at = a.store.send_position(&key).unwrap();
        let positions = RatchetStore::stored_send_positions(&snapshot).unwrap();
        assert_eq!(positions.len(), 1);
        assert_eq!(positions[0], at);
        assert_eq!(a.store.send_positions(&key), positions);
        let outbound = seal_at(&a, &b, b"after snapshot", NOW + 1);
        open_at(&b, &a, &outbound, NOW + 1).unwrap();
        let reply = seal_at(&b, &a, b"new DH epoch", NOW + 2);
        open_at(&a, &b, &reply, NOW + 2).unwrap();
        assert_ne!(a.store.send_position(&key).unwrap().chain, at.chain);
        assert_eq!(
            RatchetStore::stored_send_positions(&snapshot).unwrap(),
            positions
        );
        let version = a.store.version();
        let mut trailing = snapshot.to_vec();
        trailing.push(0);
        assert!(RatchetStore::stored_send_positions(&trailing).is_err());
        assert!(RatchetStore::stored_send_positions(&snapshot[..snapshot.len() - 1]).is_err());
        assert_eq!(a.store.version(), version);
    }

    #[test]
    fn simultaneous_initiations_converge_before_the_next_bare_frame() {
        for reverse_delivery in [false, true] {
            let (a, b) = (device(0xA3), device(0xB3));
            assert!(a.node_id < b.node_id);
            let a_first = seal_at(&a, &b, b"A first", NOW);
            let b_first = seal_at(&b, &a, b"B first", NOW);
            assert_eq!((a_first[2], b_first[2]), (0, 0));
            if reverse_delivery {
                assert_eq!(
                    open_at(&a, &b, &b_first, NOW).unwrap().plaintext,
                    b"B first"
                );
                open_at(&b, &a, &a_first, NOW).unwrap();
            } else {
                open_at(&b, &a, &a_first, NOW).unwrap();
                assert_eq!(
                    open_at(&a, &b, &b_first, NOW).unwrap().plaintext,
                    b"B first"
                );
            }
            let b_next = seal_at(&b, &a, b"B retry after A's initiation", NOW + 1);
            assert_eq!(b_next[2], 1);
            assert_eq!(
                open_at(&a, &b, &b_next, NOW + 1).unwrap().plaintext,
                b"B retry after A's initiation"
            );
            let a_next = seal_at(&a, &b, b"A next", NOW + 2);
            assert_eq!(a_next[2], 1);
            assert_eq!(
                open_at(&b, &a, &a_next, NOW + 2).unwrap().plaintext,
                b"A next"
            );
        }
    }

    fn restore_device_conversation(device: &Device, at: u64) {
        let key = device.store.keys()[0];
        let snapshot = device.store.export(&key).unwrap();
        assert!(device.store.forget(&key));
        device.store.import(&key, &snapshot, at).unwrap();
        assert_eq!(
            device.store.export(&key).unwrap().as_slice(),
            snapshot.as_slice()
        );
    }

    #[test]
    fn priority_turns_and_store_restore_preserve_delayed_file_keys() {
        let (a, b) = settled_pair(0xD2);
        let queued = seal_at(&a, &b, b"queued file", NOW + 1);
        let health = seal_at(&a, &b, b"priority health", NOW + 1);
        open_at(&b, &a, &health, NOW + 1).unwrap();
        for turn in 2..10 {
            let reply = seal_at(&b, &a, b"health reply", NOW + turn);
            open_at(&a, &b, &reply, NOW + turn).unwrap();
            let health = seal_at(&a, &b, b"priority health", NOW + turn);
            open_at(&b, &a, &health, NOW + turn).unwrap();
        }
        restore_device_conversation(&b, NOW + 10);
        assert_eq!(
            open_at(&b, &a, &queued, NOW + 11).unwrap().plaintext,
            b"queued file"
        );
        assert!(open_at(&b, &a, &queued, NOW + 11).is_err(), "replay");
        let next = seal_at(&a, &b, b"still live", NOW + 12);
        assert_eq!(
            open_at(&b, &a, &next, NOW + 12).unwrap().plaintext,
            b"still live"
        );
    }

    #[test]
    fn restored_unanswered_primary_cannot_strand_a_working_crossed_receiver() {
        let (a, b) = (device(0x24), device(0x41));
        seal_at(&a, &b, b"lost on the way", NOW);
        let incoming = seal_at(&b, &a, b"still reachable", NOW + 1);
        assert_eq!(
            open_at(&a, &b, &incoming, NOW + 1).unwrap().plaintext,
            b"still reachable"
        );
        restore_device_conversation(&a, NOW + 2);
        let key = a.store.keys()[0];
        let mut position = a.store.send_position(&key).unwrap();
        position.next = veil_ratchet::MAX_SKIP as u32 + 2;
        a.store.skip_send_to(&key, position).unwrap();
        let epoch = a.store.begin_host_publication();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        assert!(matches!(
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"wait", NOW + 3),
            Err(RatchetSpliceError::HostReservationRequired)
        ));
        let mut selected = a.store.send_position(&key).unwrap();
        assert_ne!(selected.chain, position.chain);
        assert!(a.store.send_positions(&key).contains(&position));
        selected.next += 32;
        a.store
            .allow_host_publication(epoch, &key, &[selected])
            .unwrap();
        let reply = seal_at(&a, &b, b"after restore", NOW + 3);
        assert_eq!(
            open_at(&b, &a, &reply, NOW + 3).unwrap().plaintext,
            b"after restore"
        );
        let back = seal_at(&b, &a, b"receipt", NOW + 4);
        assert_eq!(
            open_at(&a, &b, &back, NOW + 4).unwrap().plaintext,
            b"receipt"
        );
        assert!(open_at(&a, &b, &incoming, NOW + 5).is_err());
    }

    #[test]
    fn restored_pending_prologue_uses_the_current_local_epoch() {
        let (old, b) = settled_pair(0x24);
        // Restore a pending initiation from a previous key epoch. The
        // recipient already knows our current device key and an answered root.
        let mut a = device(0x76);
        a.node_id = old.node_id;
        a.instance_id = old.instance_id;
        let stale = seal_at(&a, &b, b"lost", NOW + 1);
        restore_device_conversation(&a, NOW + 2);
        a.ring = old.ring;
        assert!(matches!(
            open_at(&b, &a, &stale, NOW + 3),
            Err(RatchetSpliceError::PrologueRefused(
                RatchetError::PqDowngrade
            ))
        ));
        let retry = seal_at(&a, &b, b"retry after rotation", NOW + 4);
        let opened = open_at(&b, &a, &retry, NOW + 4).unwrap();
        assert!(opened.authenticated);
        assert_eq!(opened.plaintext, b"retry after rotation");
        let back = seal_at(&b, &a, b"receipt", NOW + 5);
        assert_eq!(
            open_at(&a, &b, &back, NOW + 5).unwrap().plaintext,
            b"receipt"
        );
        assert!(open_at(&b, &a, &stale, NOW + 30).is_err());
    }

    #[test]
    fn one_way_after_local_rotation_answers_on_the_verified_crossed_root() {
        let (a, b) = (device(0x24), device(0x41));
        let stale = seal_at(&a, &b, b"lost before rotation", NOW);
        let seed = [0x76; DK_SEED_BYTES];
        let (ek, _) = crate::keypair_from_dk_seed(&seed).unwrap();
        a.ring
            .rotate(1, seed, ek, MLKEM_SEED_MIN_OVERLAP_SECS)
            .unwrap();
        // Both devices initiated. Only B's prologue still names a live key.
        let inbound = seal_at(&b, &a, b"from desktop", NOW + 1);
        assert!(matches!(
            open_at(&b, &a, &stale, NOW + 1),
            Err(RatchetSpliceError::PrologueRefused(
                RatchetError::PqDowngrade
            ))
        ));
        assert!(open_at(&a, &b, &inbound, NOW + 1).unwrap().authenticated);
        restore_device_conversation(&a, NOW + 2);
        restore_device_conversation(&b, NOW + 2);
        let key = a.store.keys()[0];
        let old_position = a.store.send_position(&key).unwrap();
        let reply = seal_at(&a, &b, b"from phone", NOW + 3);
        let opened = open_at(&b, &a, &reply, NOW + 3).unwrap();
        assert_eq!(opened.plaintext, b"from phone");
        assert!(opened.authenticated);
        assert_eq!(reply[2], KIND_FRAME);
        assert!(a.store.send_positions(&key).contains(&old_position));
        restore_device_conversation(&a, NOW + 4);
        assert!(open_at(&a, &b, &inbound, NOW + 4).is_err());
        let receipt = seal_at(&b, &a, b"confirmed", NOW + 5);
        assert!(open_at(&a, &b, &receipt, NOW + 5).unwrap().authenticated);
        assert!(open_at(&b, &a, &reply, NOW + 6).is_err());
    }

    #[test]
    fn crossed_bursts_open_once_after_reordering_and_restore() {
        for reverse_delivery in [false, true] {
            let (a, b) = (device(0xA3), device(0xB3));
            let seal_message = |from: &Device, to: &Device, i: u8| {
                let (ek, pk) = (to.ek(), to.ratchet_pk());
                seal(&from.store, &from.me(), keys(to, &ek, &pk), &[i; 280], NOW).unwrap()
            };
            let a_burst: Vec<_> = (0..32).map(|i| seal_message(&a, &b, i)).collect();
            let b_burst: Vec<_> = (0..32).map(|i| seal_message(&b, &a, i)).collect();
            for (to, from, burst) in [(&a, &b, &b_burst), (&b, &a, &a_burst)] {
                let opened = open_at(to, from, &burst[31].0, NOW).unwrap();
                assert_eq!(opened.plaintext, vec![31; 280]);
                assert_eq!(opened.ack_key, burst[31].1);
                assert!(opened.authenticated);
            }
            restore_device_conversation(&a, NOW + 1);
            restore_device_conversation(&b, NOW + 1);
            let order: Vec<usize> = if reverse_delivery {
                (0..31).rev().collect()
            } else {
                (0..31).collect()
            };
            for i in order {
                for (to, from, burst) in [(&a, &b, &b_burst), (&b, &a, &a_burst)] {
                    let opened = open_at(to, from, &burst[i].0, NOW + 2).unwrap();
                    assert_eq!(opened.plaintext, vec![i as u8; 280]);
                    assert_eq!(opened.ack_key, burst[i].1);
                    assert!(opened.authenticated);
                }
            }
            let b_next = seal_at(&b, &a, b"canonical reply", NOW + 3);
            assert_eq!(b_next[2], KIND_FRAME);
            open_at(&a, &b, &b_next, NOW + 3).unwrap();
            let a_next = seal_at(&a, &b, b"canonical return", NOW + 4);
            assert_eq!(a_next[2], KIND_FRAME);
            open_at(&b, &a, &a_next, NOW + 4).unwrap();
            restore_device_conversation(&a, NOW + 5);
            restore_device_conversation(&b, NOW + 5);
            for (to, from, burst) in [(&a, &b, &b_burst), (&b, &a, &a_burst)] {
                let key = to.store.keys()[0];
                let before = to.store.export(&key).unwrap();
                let version = to.store.version();
                for (payload, _) in burst {
                    assert!(open_at(to, from, payload, NOW + 60).is_err());
                }
                assert_eq!(
                    to.store.version(),
                    version,
                    "replay never wedges either root"
                );
                assert_eq!(to.store.export(&key).unwrap().as_slice(), before.as_slice());
                let next = seal_at(from, to, b"live after replay", NOW + 61);
                assert_eq!(
                    open_at(to, from, &next, NOW + 61).unwrap().plaintext,
                    b"live after replay"
                );
            }
        }
    }

    #[test]
    fn crossed_devices_of_one_identity_choose_by_instance() {
        let (a, mut b) = (device(0x71), device(0x72));
        b.node_id = a.node_id;
        let a_first = seal_at(&a, &b, b"device A", NOW);
        let b_first = seal_at(&b, &a, b"device B", NOW);
        open_at(&a, &b, &b_first, NOW).unwrap();
        open_at(&b, &a, &a_first, NOW).unwrap();
        let reply = seal_at(&b, &a, b"joined", NOW + 1);
        assert_eq!(reply[2], KIND_FRAME);
        open_at(&a, &b, &reply, NOW + 1).unwrap();
        let reply = seal_at(&a, &b, b"joined too", NOW + 2);
        assert_eq!(reply[2], KIND_FRAME);
        open_at(&b, &a, &reply, NOW + 2).unwrap();
    }

    #[test]
    fn an_unanswered_root_restarts_when_the_verified_recipient_key_changes() {
        let (a, b) = (device(0x73), device(0x74));
        let first = seal_at(&a, &b, b"waiting for a reply", NOW);
        let key = a.store.keys()[0];
        let old_chain = a.store.send_position(&key).unwrap().chain;
        let (ek, _) = crate::keypair_from_dk_seed(&[0x75; DK_SEED_BYTES]).unwrap();
        b.ring
            .rotate(1, [0x75; DK_SEED_BYTES], ek, MLKEM_SEED_MIN_OVERLAP_SECS)
            .unwrap();
        let next = seal_at(&a, &b, b"retry with current verified key", NOW + 2);
        assert_eq!(next[2], KIND_PROLOGUE);
        assert_ne!(a.store.send_position(&key).unwrap().chain, old_chain);
        assert_ne!(
            &first[HEADER_LEN..HEADER_LEN + PQXDH_PROLOGUE_LEN],
            &next[HEADER_LEN..HEADER_LEN + PQXDH_PROLOGUE_LEN]
        );
        assert_eq!(
            open_at(&b, &a, &next, NOW + 2).unwrap().plaintext,
            b"retry with current verified key"
        );
    }

    #[test]
    fn an_unanswered_root_beyond_the_fresh_window_restarts_with_a_durable_floor() {
        let (a, b) = (device(0x77), device(0x78));
        seal_at(&a, &b, b"unanswered", NOW);
        let key = a.store.keys()[0];
        let mut position = a.store.send_position(&key).unwrap();
        position.next = veil_ratchet::MAX_SKIP as u32 + 1;
        a.store.skip_send_to(&key, position).unwrap();
        let epoch = a.store.begin_host_publication();
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        assert!(matches!(
            seal(&a.store, &a.me(), keys(&b, &ek, &pk), b"retry", NOW + 1),
            Err(RatchetSpliceError::HostReservationRequired)
        ));
        let fresh = a.store.send_position(&key).unwrap();
        assert_ne!(fresh.chain, position.chain);
        assert!(fresh.next < position.next);
        assert_eq!(a.store.host_publication_state().required, 1);
        a.store
            .allow_host_publication(
                epoch,
                &key,
                &[veil_ratchet::SendPosition {
                    chain: fresh.chain,
                    next: fresh.next + 32,
                }],
            )
            .unwrap();
        let next = seal_at(&a, &b, b"retry", NOW + 2);
        assert_eq!(open_at(&b, &a, &next, NOW + 2).unwrap().plaintext, b"retry");
    }

    #[test]
    fn a_pending_chain_beyond_the_fresh_skip_window_does_not_pin_a_restart() {
        let (a, b) = (device(0x73), device(0x74));
        seal_at(&a, &b, b"unanswered", NOW);
        let key = a.store.keys()[0];
        let mut position = a.store.send_position(&key).unwrap();
        position.next = veil_ratchet::MAX_SKIP as u32 + 2;
        a.store.skip_send_to(&key, position).unwrap();
        let restart = seal_at(&b, &a, b"new peer root", NOW + 20);
        open_at(&a, &b, &restart, NOW + 20).unwrap();
        let reply = seal_at(&a, &b, b"immediate readable reply", NOW + 21);
        assert_eq!(reply[2], KIND_FRAME);
        assert_eq!(
            open_at(&b, &a, &reply, NOW + 21).unwrap().plaintext,
            b"immediate readable reply"
        );
    }

    #[test]
    fn crossed_auxiliary_reservations_survive_restore_and_root_selection() {
        let (a, b) = (device(0x75), device(0x76));
        let a_first = seal_at(&a, &b, b"A", NOW);
        seal_at(&b, &a, b"B", NOW);
        let b_key = b.store.keys()[0];
        let old_position = b.store.send_position(&b_key).unwrap();
        open_at(&b, &a, &a_first, NOW).unwrap();
        let snapshot = b.store.export(&b_key).unwrap();
        let positions = RatchetStore::stored_send_positions(&snapshot).unwrap();
        assert_eq!(positions.len(), 2);
        assert_eq!(positions, b.store.send_positions(&b_key));
        assert!(positions.contains(&old_position));
        restore_device_conversation(&b, NOW + 1);
        let mut reserved = old_position;
        reserved.next += 8;
        assert_eq!(b.store.skip_send_to(&b_key, reserved).unwrap(), 8);
        assert!(b.store.send_positions(&b_key).contains(&reserved));
        let restored = b.store.export(&b_key).unwrap();
        assert!(
            RatchetStore::stored_send_positions(&restored)
                .unwrap()
                .contains(&reserved)
        );
    }

    #[test]
    fn a_bare_frame_from_a_non_arbitrating_peer_selects_the_held_other_root() {
        let (a, b) = (device(0x77), device(0x78));
        let a_first = seal_at(&a, &b, b"A", NOW);
        let b_first = seal_at(&b, &a, b"B", NOW);
        open_at(&a, &b, &b_first, NOW).unwrap();
        // Model the old peer's displacement: it always follows the incoming
        // root, even when its tuple would retain its own initiation now.
        {
            let key = a.store.keys()[0];
            let mut g = a.store.lock();
            let entry = g.entries.get_mut(&key).unwrap();
            let mut selected = entry.crossed_receive.take().unwrap();
            std::mem::swap(entry, &mut selected);
            // The old build has no alternate receive state at all.
        }
        open_at(&b, &a, &a_first, NOW).unwrap();
        restore_device_conversation(&b, NOW + 1);
        let legacy_reply = seal_at(&a, &b, b"old peer answered B root", NOW + 2);
        assert_eq!(legacy_reply[2], KIND_FRAME);
        assert_eq!(
            open_at(&b, &a, &legacy_reply, NOW + 2).unwrap().plaintext,
            b"old peer answered B root"
        );
        let back = seal_at(&b, &a, b"B follows peer choice", NOW + 3);
        assert_eq!(back[2], KIND_FRAME);
        assert_eq!(
            open_at(&a, &b, &back, NOW + 3).unwrap().plaintext,
            b"B follows peer choice"
        );
    }

    #[test]
    fn crossed_v4_refuses_truncation_trailing_bytes_and_nested_sessions() {
        let (a, b) = (device(0x79), device(0x7A));
        seal_at(&a, &b, b"A", NOW);
        let b_first = seal_at(&b, &a, b"B", NOW);
        open_at(&a, &b, &b_first, NOW).unwrap();
        let key = a.store.keys()[0];
        let snapshot = a.store.export(&key).unwrap();
        assert_eq!(snapshot[4], CONVERSATION_BLOB_V4);
        assert_eq!(
            snapshot.capacity(),
            snapshot.len(),
            "export must not abandon a secret allocation"
        );
        for cut in [1, 2, PQXDH_PROLOGUE_LEN, snapshot.len() / 2] {
            assert!(Entry::decode(&snapshot[..snapshot.len() - cut]).is_err());
        }
        let mut trailing = snapshot.to_vec();
        trailing.push(0);
        assert!(Entry::decode(&trailing).is_err());
        // Locate the nested V3 record by its magic, and claim it is V4.
        let offset = snapshot[5..]
            .windows(5)
            .position(|w| w == [b'V', b'R', b'C', b'1', 3])
            .unwrap()
            + 5;
        let mut nested = snapshot.to_vec();
        nested[offset + 4] = CONVERSATION_BLOB_V4;
        assert!(matches!(
            Entry::decode(&nested),
            Err(RatchetSpliceError::Malformed(
                "nested crossed receive session"
            ))
        ));
    }

    #[test]
    fn a_forged_prologue_cannot_create_a_crossed_receive_root() {
        let (a, b, mut stranger) = (device(0x7B), device(0x7C), device(0x7D));
        // Same claimed node and instance, different secret: actually target
        // the held conversation instead of an unrelated fresh entry.
        stranger.node_id = b.node_id;
        stranger.instance_id = b.instance_id;
        seal_at(&a, &b, b"pending genuine", NOW);
        let forged = seal_at(&stranger, &a, b"forged", NOW);
        let key = a.store.keys()[0];
        let before = a.store.export(&key).unwrap();
        let pk = b.ratchet_pk();
        for _ in 0..4 {
            let result = open(
                &a.store,
                &a.me(),
                &b.node_id,
                &forged,
                Some(&dev(stranger.instance_id, &pk)),
                NOW,
            );
            assert!(result.is_err());
        }
        assert_eq!(a.store.export(&key).unwrap().as_slice(), before.as_slice());
        assert!(a.store.lock().entries[&key].crossed_receive.is_none());
        let genuine = seal_at(&b, &a, b"genuine", NOW);
        assert_eq!(
            open_at(&a, &b, &genuine, NOW).unwrap().plaintext,
            b"genuine"
        );
    }

    #[test]
    fn concurrent_crossed_prologue_receivers_deliver_one_plaintext() {
        let (a, b) = (device(0x7E), device(0x7F));
        let a_first = seal_at(&a, &b, b"A", NOW);
        let b_first = seal_at(&b, &a, b"one B message", NOW);
        let start = std::sync::Barrier::new(16);
        let opened = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..16)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        open_at(&a, &b, &b_first, NOW).ok()
                    })
                })
                .collect();
            threads
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].plaintext, b"one B message");
        assert_eq!(a.store.len(), 1);
        open_at(&b, &a, &a_first, NOW).unwrap();
        let reply = seal_at(&b, &a, b"healthy after race", NOW + 1);
        assert_eq!(
            open_at(&a, &b, &reply, NOW + 1).unwrap().plaintext,
            b"healthy after race"
        );
    }

    #[test]
    fn skipped_budget_counts_both_crossed_roots_and_preserves_proven_keys() {
        let (a, b) = (device(0x81), device(0x82));
        seal_at(&a, &b, b"A", NOW);
        let b_burst: Vec<_> = (0..8).map(|i| seal_at(&b, &a, &[i], NOW)).collect();
        open_at(&a, &b, &b_burst[7], NOW).unwrap();
        let key = a.store.keys()[0];
        let mut g = a.store.lock();
        assert_eq!(g.entries[&key].session.skipped_len(), 0);
        assert_eq!(g.entries[&key].skipped_len(), 7);
        assert_eq!(g.enforce_skipped_budget_to(0), 0);
        assert_eq!(
            g.entries[&key].skipped_len(),
            7,
            "a proven peer keeps the alternate bank"
        );
        let entry = g.entries.get_mut(&key).unwrap();
        // Drive the quota policy's unproven case with the real two-root bank.
        entry.authenticated_until = 0;
        entry.proven_before = false;
        assert_eq!(g.enforce_skipped_budget_to(0), 7);
        assert_eq!(g.entries[&key].skipped_len(), 0);
    }

    /// The case this exists for. Alice and Bob are proven and answered; Alice
    /// loses her state (a reinstall, a restore) and seals again from nothing.
    /// Her new prologue used to be refused by the conversation Bob still held,
    /// until three of her messages had failed against it and wedged it. It is
    /// sealed after anything of hers Bob ever opened, so it is let in at once
    /// — and the conversation it builds is the one both ends now hold.
    #[test]
    fn a_peer_that_started_over_is_let_back_in_at_once() {
        let (a, b) = settled_pair(0xE1);
        let a_again = device(0xE1);
        assert_eq!(a_again.store.len(), 0, "test premise: Alice kept nothing");

        let prologue = seal_at(&a_again, &b, b"it is me again", NOW + 60);
        let opened = open_at(&b, &a_again, &prologue, NOW + 60)
            .expect("a peer that started over is read at once");
        assert_eq!(opened.plaintext, b"it is me again");
        assert_eq!(b.store.len(), 1, "replaced, not added");

        // Bob now answers on the NEW conversation, which only the new Alice
        // can open; the old one would have answered where she has nothing.
        let back = seal_at(&b, &a_again, b"welcome back", NOW + 61);
        assert_eq!(
            open_at(&a_again, &b, &back, NOW + 61)
                .expect("the restarted Alice opens Bob's answer")
                .plaintext,
            b"welcome back"
        );
        drop(a);
    }

    /// The other half of the same rule: a recording of how Alice started
    /// BEFORE was sealed before what followed it, so it never unseats the
    /// conversation — and although it is now opened to find that out, its
    /// message is not handed up a second time.
    #[test]
    fn an_old_prologue_replayed_is_refused_and_not_read_again() {
        let (a, b) = (device(0xE2), device(0x1D));
        let old_prologue = seal_at(&a, &b, b"first ever", NOW);
        open_at(&b, &a, &old_prologue, NOW).expect("first contact");
        // Bob answers, so the conversation is proven and answered.
        let back = seal_at(&b, &a, b"ack", NOW);
        open_at(&a, &b, &back, NOW).expect("Alice opens");

        // Alice starts over, and that is let in; then talks on it.
        let a_again = device(0xE2);
        let restart = seal_at(&a_again, &b, b"restart", NOW + 30);
        open_at(&b, &a_again, &restart, NOW + 30).expect("the restart is fresher");
        let back = seal_at(&b, &a_again, b"ack 2", NOW + 31);
        open_at(&a_again, &b, &back, NOW + 31).expect("answered");
        let later = seal_at(&a_again, &b, b"later", NOW + 40);
        open_at(&b, &a_again, &later, NOW + 40).expect("the new conversation carries on");

        // The FIRST prologue, replayed. Not the one this conversation was
        // built from, so it is not caught on sight — it has to be opened, and
        // opening it must not deliver "first ever" again.
        let version_before = b.store.version();
        for i in 0..9 {
            let replayed = open_at(&b, &a, &old_prologue, NOW + 100 + i);
            assert!(
                matches!(replayed, Err(RatchetSpliceError::PrologueRefused(_))),
                "recorded prologue must not ask either side to reset: {replayed:?}"
            );
            assert_eq!(b.store.version(), version_before, "nothing was replaced");
        }
        let still = seal_at(&a_again, &b, b"still here", NOW + 110);
        assert_eq!(
            open_at(&b, &a_again, &still, NOW + 110)
                .expect("the live conversation is untouched")
                .plaintext,
            b"still here"
        );
    }

    /// Asking costs a key agreement, and a prologue that merely NAMES the
    /// peer's published key gets that far, so a proven conversation answers
    /// the question once per interval. A peer that genuinely started over
    /// re-attaches its prologue to every message, so it gets in on the next.
    #[test]
    fn a_proven_conversation_is_asked_at_most_once_per_interval() {
        let (a, b) = settled_pair(0xE3);
        // A stale prologue spends the ration at NOW + 50...
        let stale = {
            let a_stale = device(0xE3);
            seal_at(&a_stale, &b, b"stale", NOW - 10)
        };
        assert!(open_at(&b, &a, &stale, NOW + 50).is_err());

        // ...so a genuine restart one second later waits its turn,
        let a_again = device(0xE3);
        let restart = seal_at(&a_again, &b, b"restart", NOW + 51);
        let refused = open_at(&b, &a_again, &restart, NOW + 51);
        assert!(
            matches!(refused, Err(RatchetSpliceError::PrologueRefused(_))),
            "inside the interval the question is not asked again: {:?}",
            refused.map(|o| o.plaintext),
        );
        // Still HELD. Refused, not wedged: had the prologues asking been
        // counted as failures before the answer, this is where the peer's own
        // restart would have thrown the conversation away — and the next
        // message would then get in as a stranger's would, which reads the
        // same from outside and is not the same thing.
        assert_eq!(b.store.len(), 1, "the conversation is still held");
        // Simulate elapsed monotonic time independently of the wall clock.
        b.store
            .lock()
            .entries
            .values_mut()
            .next()
            .unwrap()
            .last_displace_try = Some(
            std::time::Instant::now() - std::time::Duration::from_secs(DISPLACE_TRY_INTERVAL_SECS),
        );
        assert_eq!(
            open_at(
                &b,
                &a_again,
                &restart,
                NOW + 50 + DISPLACE_TRY_INTERVAL_SECS
            )
            .expect("asked again after the interval")
            .plaintext,
            b"restart"
        );
    }

    /// A build that predates the stamp puts 32 random bytes where the send
    /// time now goes. They read as no time at all, and no time is never
    /// fresher — so an older peer that starts over still takes the old way
    /// back, and nothing it sends can be mistaken for a restart.
    #[test]
    fn an_unstamped_prologue_does_not_unseat_a_proven_conversation() {
        let (_a, b) = settled_pair(0xE4);
        let a_again = device(0xE4);
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        // What an older build sealed: a wholly random ACK key in front.
        let mut plaintext = vec![0xFFu8; ACK_KEY_LEN];
        plaintext.extend_from_slice(b"from an older build");
        let payload = seal_inner(
            &a_again.store,
            &a_again.me(),
            keys(&b, &ek, &pk),
            &plaintext,
            NOW + 60,
            NOW + 60,
            None,
        )
        .expect("seal");
        assert_eq!(sent_at(&plaintext, NOW + 60), None, "test premise");
        let version_before = b.store.version();
        assert!(open_at(&b, &a_again, &payload, NOW + 60).is_err());
        assert_eq!(b.store.version(), version_before);
    }

    /// The bar survives a restart of OURS: written as V3, read back the same,
    /// or a replay after every app restart would meet no bar at all. A V2 blob
    /// from before the field reads it as our last use of the conversation.
    #[test]
    fn the_peers_send_time_survives_the_blob_and_v2_reads_last_use() {
        let (a, b) = settled_pair(0xE5);
        let later = seal_at(&a, &b, b"later", NOW + 500);
        open_at(&b, &a, &later, NOW + 500).expect("opens");
        let key = b.store.keys()[0];
        let blob = b.store.export(&key).expect("held");
        assert_eq!(blob[4], CONVERSATION_BLOB_V3);
        let entry = Entry::decode(&blob).expect("V3 decodes");
        assert_eq!(entry.peer_sent_at, NOW + 500);

        // The same conversation as a V2 build wrote it: tag 2, no send time.
        let mut v2 = blob.to_vec();
        v2[4] = CONVERSATION_BLOB_V2;
        v2.truncate(v2.len() - 8);
        let entry = Entry::decode(&v2).expect("V2 still decodes");
        assert_eq!(entry.peer_sent_at, entry.last_used_at);
        assert_eq!(entry.last_used_at, NOW + 500);

        // And a V3 that lost its tail is not quietly read as a V2.
        let mut short = blob.to_vec();
        short.truncate(short.len() - 8);
        assert!(Entry::decode(&short).is_err());
    }

    /// When WE opened the conversation, the only thing that sets the bar is
    /// the peer's answer. A prologue of Alice's from an earlier era — a
    /// conversation long gone, recorded by someone — was sealed before that
    /// answer, and must not unseat the conversation Bob started.
    #[test]
    fn the_peers_answer_sets_the_bar_on_a_conversation_we_opened() {
        let (a, b) = (device(0xE6), device(0x6E));
        // An era ago: Alice to Bob, a conversation since lost on both ends.
        let old_era = seal_at(&device(0xE6), &b, b"long ago", NOW - 1_000);

        // Now Bob opens one, and Alice answers on it.
        let first = seal_at(&b, &a, b"hello", NOW);
        open_at(&a, &b, &first, NOW).expect("Alice opens");
        let answer = seal_at(&a, &b, b"hi", NOW + 5);
        open_at(&b, &a, &answer, NOW + 5).expect("Bob opens the answer");

        let version_before = b.store.version();
        assert!(
            open_at(&b, &a, &old_era, NOW + 50).is_err(),
            "a prologue from before the answer does not unseat the conversation",
        );
        assert_eq!(b.store.version(), version_before);
    }

    // ── Tree-mode chains: the announcement ──────────────────────────────────

    /// The ratchet header's flag byte of a BARE frame (no prologue in front).
    fn bare_frame_flags(payload: &[u8]) -> u8 {
        assert_eq!(payload[2], KIND_FRAME, "test premise: a bare frame");
        assert_eq!(&payload[HEADER_LEN..HEADER_LEN + 2], b"VR");
        payload[HEADER_LEN + 3]
    }

    fn seal_to(a: &Device, b: &Device, msg: &[u8]) -> Vec<u8> {
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        seal(&a.store, &a.me(), keys(b, &ek, &pk), msg, NOW)
            .expect("seal")
            .0
    }

    fn open_from(b: &Device, a: &Device, payload: &[u8]) -> Opened {
        let a_pk = a.ratchet_pk();
        open(
            &b.store,
            &b.me(),
            &a.node_id,
            payload,
            Some(&dev(a.instance_id, &a_pk)),
            NOW,
        )
        .expect("open")
    }

    fn peer_supports_tree(d: &Device) -> bool {
        let g = d.store.lock();
        assert_eq!(g.entries.len(), 1, "test premise: one conversation");
        g.entries.values().all(|e| e.session.peer_supports_tree())
    }

    /// Two current builds put their conversation on trees within one exchange
    /// and without starting it over: each learns the other can open one from
    /// the first frame it opens, and its next new sending chain is a tree.
    #[test]
    fn two_current_builds_move_to_trees_within_one_exchange() {
        let a = device(1);
        let b = device(2);
        open_from(&b, &a, &seal_to(&a, &b, b"hi"));
        assert!(peer_supports_tree(&b), "b heard it from a's first frame");

        let reply = seal_to(&b, &a, b"back");
        assert_ne!(
            bare_frame_flags(&reply) & 0b100,
            0,
            "b's first chain is a tree"
        );
        open_from(&a, &b, &reply);
        assert!(peer_supports_tree(&a));

        let next = seal_to(&a, &b, b"on a tree");
        assert_ne!(
            bare_frame_flags(&next) & 0b100,
            0,
            "a's next chain is a tree"
        );
        assert_eq!(open_from(&b, &a, &next).plaintext, b"on a tree");
    }

    /// A sender from before trees writes 24 random bytes after its stamp. It is
    /// not taken for a tree build, so nothing it would refuse is ever sent to
    /// it — the whole of the compatibility story.
    #[test]
    fn a_sender_from_before_trees_is_never_sent_one() {
        let a = device(1);
        let b = device(2);
        // What a build without the tag seals: stamp, then random.
        let mut old_ack = [0x5Au8; ACK_KEY_LEN];
        old_ack[..SENT_AT_LEN].copy_from_slice(&NOW.to_be_bytes());
        let mut plaintext = old_ack.to_vec();
        plaintext.extend_from_slice(b"from an older build");
        let (ek, pk) = (b.ek(), b.ratchet_pk());
        let payload = seal_inner(
            &a.store,
            &a.me(),
            keys(&b, &ek, &pk),
            &plaintext,
            NOW,
            NOW,
            None,
        )
        .expect("seal");
        open_from(&b, &a, &payload);
        assert!(!peer_supports_tree(&b));

        for turn in 0..3u8 {
            let reply = seal_to(&b, &a, &[turn]);
            assert_eq!(
                bare_frame_flags(&reply) & 0b100,
                0,
                "turn {turn}: an older build refuses a frame on this bit alone"
            );
            open_from(&a, &b, &reply);
        }
    }

    #[test]
    fn the_announcement_needs_the_tag_and_a_stamp_beside_it() {
        let mut ack = [0u8; ACK_KEY_LEN];
        ack[..SENT_AT_LEN].copy_from_slice(&NOW.to_be_bytes());
        ack[SENT_AT_LEN..SENT_AT_LEN + 4].copy_from_slice(&TREE_CAPABLE_TAG);
        assert!(announces_tree(&ack, NOW));

        let mut no_tag = ack;
        no_tag[SENT_AT_LEN + 3] ^= 1;
        assert!(!announces_tree(&no_tag, NOW), "one bit off is random bytes");

        let mut no_stamp = ack;
        no_stamp[..SENT_AT_LEN].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(
            !announces_tree(&no_stamp, NOW),
            "a tag without a believable stamp is an older sender's random key"
        );
        assert!(!announces_tree(&ack[..10], NOW), "too short to carry it");
    }
    #[test]
    fn confirmed_restart_survives_skew_lost_reply_and_replay() {
        for skew in [
            -315360000i64,
            -31536000,
            -86400,
            -3600,
            -120,
            0,
            604801,
            31536000,
            315360000,
        ] {
            let (a, b) = (device(0x24), device(0x41));
            let original = seal_at(&a, &b, b"original", NOW);
            open_at(&b, &a, &original, NOW).unwrap();
            let _lost = seal_at(&b, &a, b"lost", NOW + 1);
            let seed = [0x76; DK_SEED_BYTES];
            let (ek, _) = crate::keypair_from_dk_seed(&seed).unwrap();
            a.ring
                .rotate(1, seed, ek, MLKEM_SEED_MIN_OVERLAP_SECS)
                .unwrap();
            let t = NOW.saturating_add_signed(skew);
            let first = seal_at(&a, &b, b"retry", t);
            let key = b.store.keys()[0];
            let before = b.store.export(&key).unwrap();
            assert!(matches!(
                open_at(&b, &a, &first, NOW),
                Err(RatchetSpliceError::PrologueRefused(_))
            ));
            let challenge = b.store.restart_challenge(a.node_id, &first).unwrap();
            assert!(b.store.restart_challenge(a.node_id, &first).is_none());
            assert_eq!(b.store.export(&key).unwrap(), before);
            let mut bad = challenge.clone();
            bad[32] ^= 1;
            assert!(!a.store.accept_restart_challenge(&bad));
            assert!(a.store.accept_restart_challenge(&challenge));
            assert!(!a.store.accept_restart_challenge(&challenge));
            let retry = seal_at(&a, &b, b"retry", t + 1);
            assert_eq!(retry[2], recovery::CONFIRM);
            let mut altered = retry.clone();
            altered[HEADER_LEN] ^= 1;
            assert!(open_at(&b, &a, &altered, NOW - 3600).is_err());
            assert_eq!(b.store.export(&key).unwrap(), before);
            let result = open_at(&b, &a, &retry, NOW - 3600).unwrap();
            assert!(result.authenticated);
            assert_eq!(result.plaintext, b"retry");
            let receipt = seal_at(&b, &a, b"ok", NOW - 3599);
            assert_eq!(open_at(&a, &b, &receipt, t + 2).unwrap().plaintext, b"ok");
            restore_device_conversation(&b, NOW + 10);
            assert!(open_at(&b, &a, &retry, NOW + 11).is_err());
            assert!(!a.store.accept_restart_challenge(&challenge));
            let next = seal_at(&a, &b, b"settled", t + 3);
            assert_eq!(next[2], KIND_FRAME);
            assert_eq!(
                open_at(&b, &a, &next, NOW + 12).unwrap().plaintext,
                b"settled"
            );
        }
    }

    #[test]
    fn lost_challenge_is_reissued_after_monotonic_interval_and_old_proof_cannot_reset() {
        let (_old, b) = settled_pair(0x24);
        let a = device(0x24);
        let first = seal_at(&a, &b, b"retry", NOW - 3600);
        assert!(open_at(&b, &a, &first, NOW).is_err());
        let lost = b.store.restart_challenge(a.node_id, &first).unwrap();
        let second = seal_at(&a, &b, b"retry", NOW - 3599);
        assert!(open_at(&b, &a, &second, NOW + 10000).is_err());
        assert!(b.store.restart_challenge(a.node_id, &second).is_none());
        let key = b.store.keys()[0];
        b.store
            .lock()
            .entries
            .get_mut(&key)
            .unwrap()
            .last_displace_try = Some(
            std::time::Instant::now() - std::time::Duration::from_secs(DISPLACE_TRY_INTERVAL_SECS),
        );
        assert!(open_at(&b, &a, &second, NOW - 3600).is_err());
        let again = b.store.restart_challenge(a.node_id, &second).unwrap();
        assert!(a.store.accept_restart_challenge(&again));
        assert!(!a.store.accept_restart_challenge(&lost));
        let proof = seal_at(&a, &b, b"retry", NOW - 3598);
        restore_device_conversation(&b, NOW);
        assert!(open_at(&b, &a, &proof, NOW).is_err());
        let new = b.store.restart_challenge(a.node_id, &proof).unwrap();
        assert!(a.store.accept_restart_challenge(&new));
        let current = seal_at(&a, &b, b"retry", NOW - 3597);
        assert_eq!(open_at(&b, &a, &current, NOW).unwrap().plaintext, b"retry");
    }

    #[test]
    fn correcting_a_week_of_skew_does_not_make_an_accepted_prologue_fresh() {
        let (a, b) = (device(0x24), device(0x41));
        let future = NOW + 604801;
        let old = seal_at(&a, &b, b"first", future);
        assert!(open_at(&b, &a, &old, NOW).unwrap().authenticated);
        let back = seal_at(&b, &a, b"receipt", NOW);
        open_at(&a, &b, &back, future).unwrap();
        restore_device_conversation(&b, future);
        assert!(open_at(&b, &a, &old, future).is_err());
        let next = seal_at(&a, &b, b"still live", future + 1);
        assert_eq!(
            open_at(&b, &a, &next, future + 1).unwrap().plaintext,
            b"still live"
        );
    }

    #[test]
    fn confirmed_restart_answers_on_the_new_root_after_crossed_initiations() {
        let (a, b) = (device(0x24), device(0x41));
        seal_at(&a, &b, b"lost", NOW);
        let incoming = seal_at(&b, &a, b"first", NOW + 1);
        open_at(&a, &b, &incoming, NOW + 1).unwrap();
        let restarted = device(0x41);
        let request = seal_at(&restarted, &a, b"restart", NOW - 120);
        assert!(open_at(&a, &restarted, &request, NOW + 2).is_err());
        let challenge = a.store.restart_challenge(b.node_id, &request).unwrap();
        assert!(restarted.store.accept_restart_challenge(&challenge));
        let proof = seal_at(&restarted, &a, b"restart", NOW - 119);
        assert!(
            open_at(&a, &restarted, &proof, NOW + 3)
                .unwrap()
                .authenticated
        );
        let back = seal_at(&a, &restarted, b"answer", NOW + 4);
        assert_eq!(back[2], KIND_FRAME);
        assert_eq!(
            open_at(&restarted, &a, &back, NOW - 118).unwrap().plaintext,
            b"answer"
        );
        assert!(open_at(&a, &restarted, &proof, NOW + 5).is_err());
    }
}
