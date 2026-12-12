//! Runtime-facing sovereign-identity provider.
//!
//! The library-layer helpers ([`sign_identity_proof`]
//! [`verify_identity_proof_frame`]) are stateless — they take the
//! material they need as parameters. The runtime session layer
//! doesn't want to thread 5 arguments through every call site; it
//! wants a single handle that says "here is my sovereign identity
//! use it".
//!
//! [`SovereignIdentity`] is that handle. It bundles:
//!
//! the signed [`IdentityDocument`] (cert chain + revocations)
//! the active instance's `identity_sk` (for signing [`IdentityProof`]s)
//! the `sig_key_idx` pointing at the active subkey in the document.
//!
//! The node loads one of these at startup (from the disk layout
//! written by `cfg/sovereign_flow`) and hands a reference to the
//! handshake. The handshake calls [`SovereignIdentity::sign_proof`]
//! each time it needs to emit an `IdentityProof` frame bound to a
//! fresh X25519 ephemeral pk.
//!
//! ## Invariants
//!
//! Constructed `SovereignIdentity` values always satisfy:
//!
//! 1. `sig_key_idx` is a valid in-document subkey index.
//! 2. The SK's derived pubkey matches that subkey's `pubkey`.
//!
//! The document's OWN signature / master cert chain is NOT
//! re-verified here — that's the job of
//! [`verify_identity_document`] which the caller typically runs
//! before constructing a [`SovereignIdentity`]. This module trusts
//! the passed-in document and only cross-checks the SK↔subkey
//! binding.
//!
//! [`sign_identity_proof`]: super::publish::sign_identity_proof
//! [`verify_identity_proof_frame`]: super::verify::verify_identity_proof_frame
//! [`verify_identity_document`]: super::verify::verify_identity_document

use std::path::Path;

use crate::signing_key::{IdentitySigningKey, IdentitySigningKeyError};
use crate::sovereign_flow::{DEVICE_IDENTITY_SK_FILE, load_device_sig_key_idx};
use veil_proto::ProtoError;
use veil_proto::identity_document::IdentityDocument;
use veil_proto::identity_proof::IdentityProof;

use super::publish::{PublishError, sign_identity_proof};

/// Detached signer over arbitrary bytes with the active `identity_sk` — the SK
/// stays encapsulated inside the closure. Returned by
/// [`SovereignIdentity::anycast_owner_signer`]; aliased to keep that signature
/// (and its caller) under clippy's `type_complexity` threshold.
pub type IdentitySignFn = std::sync::Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

// ── Constants ────────────────────────────────────────────────────────────────

/// Filename where the signed [`IdentityDocument`] is persisted.
/// Mirrors [`cfg::sovereign_flow::IDENTITY_DOCUMENT_FILE`] but re-exported
/// here so the loader's contract is self-contained.
pub const IDENTITY_DOCUMENT_FILE: &str = "identity_document.bin";

/// Subdirectory under `veil_dir` where persisted
/// [`NameClaim`](veil_proto::name_claim_v2::NameClaim) files live.
/// Each claim lives at `<veil_dir>/name_claims/<normalized-name>.bin`
/// so `load_persisted_name_claims` can enumerate them with a single
/// directory read.
pub const NAME_CLAIMS_DIR: &str = "name_claims";

// ── Types ────────────────────────────────────────────────────────────────────

/// Runtime handle bundling the signed document + active subkey SK.
///
/// See module docs for invariants and construction contract.
pub struct SovereignIdentity {
    /// The full signed identity document (cert chain, revocations
    /// document sig). Kept in-memory so the handshake can embed
    /// subkey fields into outbound [`IdentityProof`]s without
    /// re-reading the file.
    pub document: IdentityDocument,
    /// Index into `document.identity_keys` of the subkey this handle
    /// signs with. Validated by the constructor.
    pub sig_key_idx: u16,
    /// (Falcon producer): the active
    /// subkey's secret, dispatched by algo. `Ed25519SigningKey`
    /// implements `ZeroizeOnDrop`; Falcon-512 SK lives in
    /// `pqcrypto-falcon`'s structure (no built-in zeroize, but the
    /// SK material is heap-bound and dropped when the handle is).
    identity_sk: IdentitySigningKey,
}

/// Errors emitted by [`SovereignIdentity::reissue_self_delegation`]
///
#[derive(Debug, thiserror::Error)]
pub enum ReissueError {
    #[error(
        "reissue: not standalone — master_pubkey != active_subkey.pubkey, \
         re-issue requires the master_sk which lives on a different device"
    )]
    NotStandalone,
    #[error(
        "reissue: freshness window {secs}s out of range \
         (must be > 0 and ≤ MAX_FRESHNESS_WINDOW_SECS)"
    )]
    FreshnessWindowTooLong { secs: u64 },
    #[error(
        "reissue: new valid_until_unix {proposed} is not strictly later than \
         the current document's {current} — refusing to write a non-progressing \
         delegation"
    )]
    NewValidityNotForward { current: u64, proposed: u64 },
}

#[derive(Debug, thiserror::Error)]
pub enum SovereignIdentityError {
    #[error("sovereign_identity: sig_key_idx {idx} out of bounds ({n_keys} keys)")]
    SigKeyIdxOutOfBounds { idx: u16, n_keys: usize },
    #[error(
        "sovereign_identity: identity_sk derived pubkey does not match document.identity_keys[{idx}].pubkey — \
         wrong SK for the indexed subkey"
    )]
    SkSubkeyMismatch { idx: u16 },
    #[error(
        "sovereign_identity: subkey algo {algo} is not supported (Ed25519 = 1, Falcon-512 = 2)"
    )]
    UnsupportedAlgo { algo: u8 },
    #[error("sovereign_identity: signing-key dispatch error: {0}")]
    SigningKey(#[from] IdentitySigningKeyError),
    #[error("sovereign_identity: i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sovereign_identity: document decode failed: {0}")]
    DocumentDecode(#[from] ProtoError),
    #[error(
        "sovereign_identity: required file `{file}` missing from `{dir}` \
         (has the node been provisioned with `identity create`?)"
    )]
    FileMissing { file: &'static str, dir: String },
    #[error(
        "sovereign_identity: the document in `{dir}` does not verify against itself: {source} \
         — every peer would reject this identity; refusing to run on it"
    )]
    DocumentInvalid {
        dir: String,
        #[source]
        source: crate::verify::VerifyError,
    },
}

/// The index of the subkey in `document` that `identity_sk` actually holds.
///
/// `hint` is tried first so the ordinary case costs one comparison; the scan
/// runs only when the hint does not hold, which is the crash-window case. The
/// answer is unambiguous: a document may not carry the same pubkey twice, so
/// at most one slot can match.
fn resolve_sig_key_idx(
    document: &IdentityDocument,
    identity_sk: &IdentitySigningKey,
    hint: u16,
) -> Option<u16> {
    let matches = |idx: usize| -> bool {
        document.identity_keys.get(idx).is_some_and(|k| {
            k.algo == identity_sk.algo() && identity_sk.verify_skpk_match(&k.pubkey).is_ok()
        })
    };
    if matches(hint as usize) {
        return Some(hint);
    }
    (0..document.identity_keys.len())
        .find(|i| matches(*i))
        .and_then(|i| u16::try_from(i).ok())
}

impl SovereignIdentity {
    /// Construct from already-in-memory material, validating the
    /// SK↔subkey binding and the "active subkey is not revoked"
    /// invariant.
    ///
    /// Caller typically obtains `sig_key_idx` from
    /// `document.sig_key_idx` — see [`Self::from_parts_active`] for
    /// that convenience.
    pub fn from_parts(
        document: IdentityDocument,
        identity_sk_seed: &veil_util::sensitive_bytes::SensitiveBytesN<32>,
        sig_key_idx: u16,
    ) -> Result<Self, SovereignIdentityError> {
        let n_keys = document.identity_keys.len();
        let idx = sig_key_idx as usize;
        let subkey = document.identity_keys.get(idx).ok_or(
            SovereignIdentityError::SigKeyIdxOutOfBounds {
                idx: sig_key_idx,
                n_keys,
            },
        )?;

        // (Falcon producer):
        // * Ed25519 subkeys: 32-byte seed → wrap in `IdentitySigningKey`.
        // * Falcon-512 subkeys: see `from_parts_with_signer` for the
        // SK-bytes path — this constructor is reserved for the
        // 32-byte Ed25519 seed shape. Backward-compatible: existing
        // callers loading a 32-byte seed file continue to work.
        if subkey.algo != veil_proto::identity_document::ALGO_ED25519 {
            return Err(SovereignIdentityError::UnsupportedAlgo { algo: subkey.algo });
        }

        // SK↔subkey cross-check: derive the pubkey from the seed and
        // compare bytes via the dispatcher's challenge-response check.
        let identity_sk = IdentitySigningKey::from_ed25519_seed(*identity_sk_seed.as_array());
        identity_sk
            .verify_skpk_match(&subkey.pubkey)
            .map_err(|_| SovereignIdentityError::SkSubkeyMismatch { idx: sig_key_idx })?;

        Ok(Self {
            document,
            sig_key_idx,
            identity_sk,
        })
    }

    /// (Falcon producer): construct from a
    /// pre-built [`IdentitySigningKey`]. Supports both Ed25519 and
    /// Falcon-512 subkeys. Caller is responsible for safely loading
    /// the SK material from disk (encrypted file, hardware token, etc.)
    /// and constructing the appropriate variant.
    pub fn from_parts_with_signer(
        document: IdentityDocument,
        identity_sk: IdentitySigningKey,
        sig_key_idx: u16,
    ) -> Result<Self, SovereignIdentityError> {
        let n_keys = document.identity_keys.len();
        let idx = sig_key_idx as usize;
        let subkey = document.identity_keys.get(idx).ok_or(
            SovereignIdentityError::SigKeyIdxOutOfBounds {
                idx: sig_key_idx,
                n_keys,
            },
        )?;
        if subkey.algo != identity_sk.algo() {
            return Err(SovereignIdentityError::UnsupportedAlgo { algo: subkey.algo });
        }
        identity_sk
            .verify_skpk_match(&subkey.pubkey)
            .map_err(|_| SovereignIdentityError::SkSubkeyMismatch { idx: sig_key_idx })?;
        Ok(Self {
            document,
            sig_key_idx,
            identity_sk,
        })
    }

    /// Test-only accessor for the embedded `IdentitySigningKey`. Used
    /// by integration tests that need to drive the producer functions
    /// directly; production code calls the dedicated `sign_*` methods
    /// on this handle which forward to `&self.identity_sk` internally.
    #[cfg(test)]
    pub fn identity_signing_key_for_test(&self) -> &crate::signing_key::IdentitySigningKey {
        &self.identity_sk
    }

    /// Audit batch 2026-05-25 phase O: borrow the embedded Ed25519
    /// signing key for service layers that need it directly (currently
    /// only [`veil_anycast::AnycastService::with_signing_key`]
    /// to auto-sign IPC-initiated advertisements).  Returns `None`
    /// for PQ-only identities (Falcon-512 sovereign), wherein the
    /// service should fall back to unsigned advertise.
    ///
    /// Caller pattern:
    ///   let sk_arc = sovereign.ed25519_signing_key()
    ///       .map(|sk| Arc::new(sk.clone()));
    pub fn ed25519_signing_key(&self) -> Option<&ed25519_dalek::SigningKey> {
        self.identity_sk.as_ed25519()
    }

    /// Algo-generic owner-signing material for anycast v3 records (A1 fix:
    /// supersedes the Ed25519-only [`ed25519_signing_key`] above so a
    /// Falcon-512 / hybrid sovereign can sign too, instead of falling back
    /// to unsigned advertise).
    ///
    /// Returns `(algo_wire_byte, owner_pubkey, sign)` — the active
    /// `identity_sk`'s algorithm, its public key, and a closure that signs
    /// arbitrary bytes with it. The closure captures `Arc<Self>`, so it
    /// outlives this borrow.
    ///
    /// Returns `None` unless this identity is **standalone**. Anycast
    /// owner-binding requires the MASTER key: the record's owner_pubkey must
    /// satisfy the owner-binding, and the returned index says WHICH of the two
    /// bindings a verifier must apply.
    ///
    /// The key handed out is this device's ACTIVE key, whatever it is. On a
    /// standalone device that key IS the master, the index is 0, and the
    /// self-signed binding `BLAKE3(owner_pubkey) == node_id` holds directly.
    /// On every other device it is a subkey at its own index, and the binding
    /// is proved through the identity document instead — see
    /// `veil_anycast::verify_record_owner_binding_delegated`.
    ///
    /// This used to return `None` for anything but a standalone device, which
    /// disabled anycast advertising for every multi-device identity: records
    /// went out unsigned and peers on the default `SignedBound` policy dropped
    /// them. That is the opposite of what anycast is for — several nodes
    /// answering on one address — and only one device of an identity can ever
    /// hold the master key.
    ///
    /// `None` only when the active index does not fit the record's `u8` field,
    /// which would be an identity with more than 255 device keys.
    ///
    /// [`ed25519_signing_key`]: Self::ed25519_signing_key
    /// [`is_standalone`]: Self::is_standalone
    pub fn anycast_owner_signer(
        self: &std::sync::Arc<Self>,
    ) -> Option<(u8, Vec<u8>, u8, IdentitySignFn)> {
        let sig_key_idx = u8::try_from(self.sig_key_idx).ok()?;
        let algo = self.identity_sk.algo();
        let owner_pubkey = self.identity_sk.public_key_bytes();
        let me = std::sync::Arc::clone(self);
        let sign: IdentitySignFn = std::sync::Arc::new(move |msg: &[u8]| me.identity_sk.sign(msg));
        Some((algo, owner_pubkey, sig_key_idx, sign))
    }

    /// Convenience: use `document.sig_key_idx` as the active index.
    pub fn from_parts_active(
        document: IdentityDocument,
        identity_sk_seed: &veil_util::sensitive_bytes::SensitiveBytesN<32>,
    ) -> Result<Self, SovereignIdentityError> {
        let idx = document.sig_key_idx;
        // Crash-recovery (diff-audit M8): a crash BETWEEN the rotate's document
        // write and the SK-file write leaves the document's active sig_key_idx
        // pointing at the NEW subkey while the on-disk seed is still the OLD one,
        // so `from_parts` would fail SkSubkeyMismatch and the node refuses to
        // boot (manual recovery). Instead, if the documented active subkey does
        // not match the on-disk seed, fall back to the subkey index whose pubkey
        // DOES match — the still-valid pre-rotation subkey, which is still in the
        // document. We sign as that subkey until the next rotation re-attempts
        // and re-signs a consistent document. Determine the index by reference
        // (no clone) before `from_parts` consumes the document.
        let probe = IdentitySigningKey::from_ed25519_seed(*identity_sk_seed.as_array());
        let matches_seed = |k: &veil_proto::identity_document::IdentityKey| {
            k.algo == veil_proto::identity_document::ALGO_ED25519
                && probe.verify_skpk_match(&k.pubkey).is_ok()
        };
        let active_ok = document
            .identity_keys
            .get(idx as usize)
            .is_some_and(&matches_seed);
        let chosen = if active_ok {
            idx
        } else if let Some(found) = document.identity_keys.iter().position(matches_seed) {
            log::warn!(
                "sovereign_identity.rotate_recovery: document active sig_key_idx={idx} does \
                 not match the on-disk seed (likely a crash mid-rotation); recovering with the \
                 matching subkey idx={found}. Re-run rotate to converge the document."
            );
            found as u16
        } else {
            // No subkey matches the seed at all — not a half-rotation; let
            // `from_parts` surface the precise SkSubkeyMismatch on the documented
            // index.
            idx
        };
        Self::from_parts(document, identity_sk_seed, chosen)
    }

    /// Load from the canonical on-disk layout written by
    /// `cfg::sovereign_flow::create_identity`:
    ///
    /// `<veil_dir>/identity_document.bin` — encoded document
    /// **One of**:
    /// * `<veil_dir>/device_identity_sk.bin` — 32-byte Ed25519 seed
    /// * `<veil_dir>/device_identity_sk_falcon.bin` +
    ///   `<veil_dir>/device_identity_pk_falcon.bin` —
    ///   Falcon-512 keypair
    ///   `<veil_dir>/device_sig_key_idx.bin` — *optional* 2-byte
    ///   override. Present on
    ///   target-side devices whose `identity_sk` signs as a
    ///   subkey whose index isn't `document.sig_key_idx`; absent
    ///   on source-side devices where the doc's `sig_key_idx`
    ///   already matches.
    ///
    /// Returns a validated [`SovereignIdentity`] handle: the document's own
    /// signature chain is checked here, not merely the SK↔subkey binding.
    ///
    /// The SK↔subkey binding says nothing about the rest of the document. A
    /// device whose `identity_document.bin` has been edited — a delegation
    /// appended, a tombstone dropped, a master pubkey swapped — satisfies that
    /// binding and starts up clean, then fails EVERY handshake, because peers
    /// run [`verify_identity_document`] on what they receive. The
    /// disagreement surfaces as unexplained per-peer rejections instead of one
    /// refusal at boot, and boot is the only moment anything can name the file
    /// that is wrong. So the chain the peers check is the chain checked here.
    ///
    /// Deliberately the CLOCK-FREE ladder
    /// ([`verify_identity_document_bindings`]): a lapsed delegation is a state
    /// this device recovers from, and the recovery path starts by loading. See
    /// that function for why. [`Self::load_from_dir_unverified`] remains for
    /// tooling that must inspect a document precisely BECAUSE it is broken.
    ///
    /// [`verify_identity_document`]: crate::verify::verify_identity_document
    /// [`verify_identity_document_bindings`]: crate::verify::verify_identity_document_bindings
    pub fn load_from_dir(veil_dir: &Path) -> Result<Self, SovereignIdentityError> {
        let sov = Self::load_from_dir_unverified(veil_dir)?;
        crate::verify::verify_identity_document_bindings(&sov.document).map_err(|source| {
            SovereignIdentityError::DocumentInvalid {
                dir: veil_dir.display().to_string(),
                source,
            }
        })?;
        Ok(sov)
    }

    /// [`Self::load_from_dir`] without the document-chain verification — the
    /// SK↔subkey binding only.
    ///
    /// Separately named so that reaching for it is a decision. Its callers are
    /// recovery and diagnosis: a repair tool has to read the document that
    /// does not verify in order to say what is wrong with it, and refusing to
    /// load is the opposite of what it needs. Nothing that goes on to sign or
    /// handshake should call this.
    pub fn load_from_dir_unverified(veil_dir: &Path) -> Result<Self, SovereignIdentityError> {
        let doc_path = veil_dir.join(IDENTITY_DOCUMENT_FILE);
        if !doc_path.exists() {
            return Err(SovereignIdentityError::FileMissing {
                file: IDENTITY_DOCUMENT_FILE,
                dir: veil_dir.display().to_string(),
            });
        }
        let doc_bytes = std::fs::read(&doc_path)?;
        let document = IdentityDocument::decode(&doc_bytes)?;

        // follow-up: dispatch via the unified loader so
        // both Ed25519 (`device_identity_sk.bin`) and Falcon-512
        // (`device_identity_sk_falcon.bin` + sidecar pk) layouts work
        // transparently. The loader returns `NotFound` when neither
        // file is present — re-mapped to `FileMissing` here for the
        // caller's existing error-handling shape.
        let identity_sk = match crate::sovereign_flow::load_identity_signing_key(veil_dir) {
            Ok(sk) => sk,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SovereignIdentityError::FileMissing {
                    file: DEVICE_IDENTITY_SK_FILE,
                    dir: veil_dir.display().to_string(),
                });
            }
            Err(e) => return Err(SovereignIdentityError::Io(e)),
        };

        // The stored index is a HINT, not the authority (report12 V-M4).
        //
        // The document and this index are two files written one after the
        // other, so a crash or a power loss between them leaves the pair
        // disagreeing: an index naming a slot that moved, or one past the end
        // of a document that shrank. The cross-check inside
        // `from_parts_with_signer` catches that — it derives the pubkey from
        // this device's secret key and compares — but catching it as an error
        // means the identity does not load at all, and the device is bricked
        // until someone repairs a file by hand.
        //
        // Nothing has to be guessed to repair it: the document says which
        // subkey is ours, because only one of them matches our key. So the
        // hint is tried first, and if it does not hold the document is asked
        // instead. That makes the pair self-correcting and the write ordering
        // between the two files stop mattering.
        let hint = load_device_sig_key_idx(veil_dir)?.unwrap_or(document.sig_key_idx);
        let sig_key_idx = match resolve_sig_key_idx(&document, &identity_sk, hint) {
            Some(idx) => idx,
            // No slot matches: this is not a stale index, it is a document
            // that does not carry this device at all (revoked, or another
            // identity's). Let the constructor say so in its own words.
            None => hint,
        };
        Self::from_parts_with_signer(document, identity_sk, sig_key_idx)
    }

    /// Stable `node_id` (BLAKE3 over master_pubkey). This is
    /// the value runtime code keys its peer-identity cache by.
    pub fn node_id(&self) -> &[u8; 32] {
        &self.document.node_id
    }

    /// Instance_id of the active subkey. : derived from the
    /// deterministic `device_id` (= BLAKE3(active_pubkey)) by truncation
    /// — a compatibility shim for runtime code that still keys on
    /// `[u8; 16]` instance ids. New code should prefer
    /// [`Self::active_device_id`].
    pub fn active_instance_id(&self) -> [u8; 16] {
        let dev = self.active_device_id();
        let mut out = [0u8; 16];
        out.copy_from_slice(&dev[..16]);
        out
    }

    /// Deterministic device address of the active subkey
    /// (`BLAKE3(active_pubkey)`).
    pub fn active_device_id(&self) -> [u8; 32] {
        self.document.identity_keys[self.sig_key_idx as usize].device_id
    }

    /// One storage holder, one document and one challenge. The remote
    /// clock never enters the portable document or a device delegation.
    pub fn sign_replica_lease(
        &self,
        challenge: &crate::replica_lease::Challenge,
    ) -> Option<Vec<u8>> {
        self.sign_replica_keys(challenge, &crate::replica_lease::LeaseKeys::default())
    }

    pub fn sign_replica_keys(
        &self,
        challenge: &crate::replica_lease::Challenge,
        keys: &crate::replica_lease::LeaseKeys,
    ) -> Option<Vec<u8>> {
        if !challenge.matches(&self.document) {
            return None;
        }
        let mut proof = self.sig_key_idx.to_be_bytes().to_vec();
        let records = keys.encode()?;
        proof.extend_from_slice(&u16::try_from(records.len()).ok()?.to_be_bytes());
        proof.extend_from_slice(&records);
        proof.extend(
            self.identity_sk
                .sign(&challenge.signing_bytes(self.sig_key_idx, &records)),
        );
        Some(proof)
    }

    /// Produce an [`IdentityProof`] binding this identity to the
    /// handshake's freshly-generated X25519 ephemeral pk. This is
    /// the one-call emitter the runtime handshake invokes at frame
    /// send time.
    pub fn sign_proof(
        &self,
        ephemeral_x25519_pk: [u8; 32],
        proof_valid_until_unix: u64,
        freshness_hour: u32,
    ) -> Result<IdentityProof, PublishError> {
        sign_identity_proof(
            &self.document,
            self.sig_key_idx,
            &self.identity_sk,
            ephemeral_x25519_pk,
            proof_valid_until_unix,
            freshness_hour,
        )
    }

    /// Sign an authenticated anonymous delivery (v1). Fills `sender_node_id`
    /// from this identity, `sig_key_idx` from the active subkey, and signs
    /// [`veil_proto::AuthAppDeliver::signing_bytes`] with `identity_sk`. The
    /// caller onion-wraps the result; the recipient verifies via
    /// [`crate::auth_deliver::verify_auth_deliver`]. See
    /// `docs/internal/PLAN_AUTHENTICATED_ONION_DELIVERY.md`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_auth_deliver(
        &self,
        dst_node_id: [u8; 32],
        app_id: [u8; 32],
        endpoint_id: u32,
        timestamp: u64,
        nonce: u64,
        data: Vec<u8>,
        reply_blocks: Vec<veil_proto::ReplyBlock>,
    ) -> veil_proto::AuthAppDeliver {
        let mut p = veil_proto::AuthAppDeliver {
            version: veil_proto::AuthAppDeliver::VERSION,
            sender_node_id: self.document.node_id,
            sig_key_idx: self.sig_key_idx,
            timestamp,
            nonce,
            dst_node_id,
            app_id,
            endpoint_id,
            data,
            // One-time reply paths — signed so a relay can neither forge one
            // nor drop one to force the reply onto a single endpoint. Empty for
            // one-way sends.
            reply_blocks,
            signature: Vec::new(),
        };
        p.signature = self.identity_sk.sign(&p.signing_bytes());
        p
    }

    /// helper: returns `true` iff this handle's active
    /// subkey IS the master key — i.e. the document was built in
    /// standalone mode (or is functionally equivalent: single subkey
    /// whose pubkey equals `master_pubkey`).
    ///
    /// In standalone mode the device's `identity_sk` IS the
    /// `master_sk`, so the runtime can re-issue its own delegation
    /// without an external master ceremony. See
    /// [`Self::reissue_self_delegation`].
    pub fn is_standalone(&self) -> bool {
        let active = &self.document.identity_keys[self.sig_key_idx as usize];
        active.pubkey == self.document.master_pubkey
    }

    /// re-sign the active subkey's delegation with a
    /// fresh `valid_until_unix`. Standalone-mode only — the runtime
    /// holds the master_sk as part of the device's `identity_sk`
    /// (since master_pk == device_pk).
    ///
    /// Multi-device delegations cannot be re-issued by the runtime:
    /// the master keypair lives on a different device. Operators
    /// must run `veil-cli identity delegate-device --validity 7d`
    /// from the master before the existing delegation expires; the
    /// re-signed document is transported back to this device + dropped
    /// into `<veil_dir>/identity_document.bin` (the on-change
    /// reload poll in `runtime/sovereign_republish.rs` picks it up
    /// within 60 s).
    ///
    /// On success, returns the new `IdentityDocument` (with bumped
    /// `valid_until_unix` on both the document AND the active
    /// `IdentityKey`, plus a fresh document signature). Errors
    /// indicate either non-standalone mode or a freshness-window
    /// violation.
    pub fn reissue_self_delegation(
        &self,
        now_unix: u64,
        new_valid_until_unix: u64,
    ) -> Result<IdentityDocument, ReissueError> {
        use veil_crypto::identity::certify_message as build_certify;
        use veil_proto::identity_document::{
            ALGO_ED25519, DOC_SIG_CONTEXT, MAX_FRESHNESS_WINDOW_SECS,
        };

        if !self.is_standalone() {
            return Err(ReissueError::NotStandalone);
        }
        let window = new_valid_until_unix.saturating_sub(now_unix);
        if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
            return Err(ReissueError::FreshnessWindowTooLong { secs: window });
        }
        if new_valid_until_unix <= self.document.valid_until_unix {
            return Err(ReissueError::NewValidityNotForward {
                current: self.document.valid_until_unix,
                proposed: new_valid_until_unix,
            });
        }

        let mut new_doc = self.document.clone();
        let active_idx = self.sig_key_idx as usize;
        let active_pubkey = new_doc.identity_keys[active_idx].pubkey.clone();
        let active_device_id = new_doc.identity_keys[active_idx].device_id;
        let valid_from = new_doc.identity_keys[active_idx].valid_from_unix;

        // Standalone re-issue: master_sk == identity_sk, so the
        // self.identity_sk produces both the cert sig and the doc sig.
        let cert_msg = build_certify(
            &new_doc.node_id,
            ALGO_ED25519,
            &active_pubkey,
            &active_device_id,
            valid_from,
            new_valid_until_unix,
        );
        let cert_sig = self.identity_sk.sign(&cert_msg);

        new_doc.identity_keys[active_idx].valid_until_unix = new_valid_until_unix;
        new_doc.identity_keys[active_idx].master_sig = cert_sig;
        new_doc.issued_at_unix = now_unix;
        new_doc.valid_until_unix = new_valid_until_unix;

        // Re-sign the document with (unchanged) identity_sk.
        let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
        doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
        doc_msg.extend_from_slice(&new_doc.canonical_signing_bytes());
        new_doc.document_sig = self.identity_sk.sign(&doc_msg);

        Ok(new_doc)
    }

    /// source-side: sign a pairing invite binding this
    /// identity to a fresh `pair_secret_hash`. The caller owns the
    /// raw `pair_secret` (never persisted) and must render it into
    /// a `PairingUri` / QR separately — only its hash is signed
    /// here, so a scanned URI can be checked against the published
    /// invite.
    pub fn sign_pair_invite(
        &self,
        pair_secret_hash: [u8; 32],
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<veil_proto::pairing_invite::PairingInvite, PublishError> {
        crate::publish::sign_pairing_invite(
            self.document.node_id,
            pair_secret_hash,
            self.active_instance_id(),
            issued_at_unix,
            expires_at_unix,
            self.sig_key_idx,
            &self.identity_sk,
            &self.document,
        )
    }

    /// runtime: mine + sign a fresh
    /// [`NameClaim`](veil_proto::name_claim_v2::NameClaim) binding
    /// `name` to this identity. The input name is normalized (via
    /// `name_claim_v2::normalize_name`) and rarity-proportional PoW is
    /// mined inside `sign_name_claim`.
    ///
    /// Production callers (CLI `identity claim-name`) run this on a
    /// worker thread and persist the result to disk via
    /// [`save_name_claim`]. Runtime startup scans the persisted
    /// claims and DHT-publishes each one.
    pub fn sign_name_claim(
        &self,
        name: &str,
        claimed_at_unix: u64,
    ) -> Result<veil_proto::name_claim_v2::NameClaim, PublishError> {
        use crate::publish::{build_name_claim, sign_name_claim};
        use veil_proto::name_claim_v2;

        let normalized =
            name_claim_v2::normalize_name(name).map_err(PublishError::NameNormalization)?;
        let draft = build_name_claim(
            normalized,
            self.document.node_id,
            claimed_at_unix,
            self.sig_key_idx,
        );
        sign_name_claim(draft, &self.identity_sk)
    }

    /// runtime: sign a per-instance
    /// [`MlKemKeyCert`](veil_proto::mlkem_cert::MlKemKeyCert) binding
    /// this node's ML-KEM-768 encapsulation key to the active subkey
    /// of the identity document.
    ///
    /// Runtime callers (`NodeRuntime::start`) use this to certify
    /// their own `mlkem_ek` at startup — peers can then E2E-encrypt
    /// payloads toward this node without a separate key-exchange
    /// round-trip. The cert is DHT-published at the canonical
    /// `(node_id, instance_id)` slot and replaces
    /// on each rotation.
    ///
    /// `cert_version` is monotonic across key rotations; `valid_from` /
    /// `valid_until` are usually `now` and `now + 30 days` per the
    /// spec — callers set them to pin clock expectations.
    ///
    /// `ratchet_x25519_pubkey` is the public half of the device's rotating
    /// key-agreement secret (`derive_device_x25519_sk_epoch`). It rides in the
    /// same certificate, at the same slot, on the same schedule as the ML-KEM
    /// key, because a device must not acquire a second published identifier
    /// just to become authenticable.
    pub fn sign_mlkem_cert(
        &self,
        mlkem_pubkey: Vec<u8>,
        ratchet_x25519_pubkey: [u8; 32],
        valid_from_unix: u64,
        valid_until_unix: u64,
        cert_version: u64,
    ) -> Result<veil_proto::mlkem_cert::MlKemKeyCert, PublishError> {
        crate::publish::sign_mlkem_cert(
            self.document.node_id,
            self.active_instance_id(),
            mlkem_pubkey,
            ratchet_x25519_pubkey,
            valid_from_unix,
            valid_until_unix,
            cert_version,
            self.sig_key_idx,
            &self.identity_sk,
            &self.document,
        )
    }

    /// Build + sign a fresh [`RelayKeyRecord`](veil_proto::relay_key::RelayKeyRecord)
    /// advertising this node's relay X25519 KEM public key, resolvable by
    /// `node_id` over the DHT. Only meaningful for a relay-capable node (one
    /// with an anonymity X25519 keypair); callers gate on that.
    pub fn sign_relay_key(
        &self,
        relay_kem_pk: Vec<u8>,
        valid_from_unix: u64,
        valid_until_unix: u64,
        record_version: u64,
    ) -> Result<veil_proto::relay_key::RelayKeyRecord, PublishError> {
        crate::publish::sign_relay_key(
            self.document.node_id,
            relay_kem_pk,
            valid_from_unix,
            valid_until_unix,
            record_version,
            self.sig_key_idx,
            &self.identity_sk,
            &self.document,
        )
    }

    /// runtime: build + sign a fresh
    /// [`InstanceRegistry`](veil_proto::instance_registry::InstanceRegistry)
    /// that advertises this node's `instances`.
    ///
    /// The runtime calls this at startup to produce the registry
    /// shipped to the DHT alongside the identity document. For
    /// single-device identities `instances` is a single-entry vec
    /// carrying this node's `InstanceEntry`; multi-device identities
    /// (future pairing / sync) extend the list.
    ///
    /// `reg_version` is monotonic — callers either persist the
    /// previous value and bump, or (for now) stamp `1` on every
    /// fresh startup; peers tie-break on `(reg_version, sig)` so
    /// publishing the same version repeatedly is benign.
    /// One registry entry per device the document names — not just this one.
    ///
    /// The registry is how a peer turns an identity into somewhere to deliver:
    /// it resolves `node_id`, reads the instances, and seals one envelope per
    /// instance. A node that advertises only ITSELF therefore hides every other
    /// device of the same identity, and since all of them publish under the one
    /// `node_id` they overwrite each other in turn — whichever wrote last is
    /// the only device anyone can reach, and the rest stay online believing
    /// they are reachable.
    ///
    /// Derived from the document rather than from local state, which is what
    /// makes every device publish the SAME registry: the document already names
    /// each device, and an instance id is the head of the device id that is
    /// already in the entry. Two devices racing to publish now write identical
    /// bytes instead of contradicting each other.
    ///
    /// `last_seen_unix_ms` is 0 on every entry, DELIBERATELY, for the same
    /// reason: stamping publish time would make each device's registry unique
    /// again — each claiming itself (or the moment of its own publish) as
    /// freshest — and whichever wrote last would once more decide what peers
    /// see, which is the exact contradiction this derivation removed. The
    /// cost is that the field cannot rank instances (defect №35: a resolver
    /// `max_by_key` over all-zero values picks a row by iterator accident),
    /// so nothing may use it to choose a device; a sender that knows which
    /// device it is talking to must ask for it by instance id
    /// (`resolve_cert_for_instance`), and one that does not must fan out to
    /// all of them.
    pub fn all_instance_entries(&self) -> Vec<veil_proto::instance_registry::InstanceEntry> {
        use crate::publish::build_instance_entry;
        self.document
            .identity_keys
            .iter()
            .enumerate()
            .map(|(idx, key)| {
                let mut instance_id = [0u8; 16];
                instance_id.copy_from_slice(&key.device_id[..16]);
                build_instance_entry(instance_id, idx as u16, String::new(), 0)
            })
            .collect()
    }

    /// The version to publish the registry under.
    ///
    /// The document's own issue time, so it is monotonic without any stored
    /// counter and identical on every device holding that document. A device
    /// still carrying an older document publishes a LOWER version and loses the
    /// tie-break, instead of overwriting the newer registry with a set that has
    /// one device missing — which is what a constant version 1 on every startup
    /// allowed.
    pub fn registry_version(&self) -> u64 {
        self.document.issued_at_unix
    }

    pub fn build_and_sign_registry(
        &self,
        reg_version: u64,
        instances: Vec<veil_proto::instance_registry::InstanceEntry>,
    ) -> veil_proto::instance_registry::InstanceRegistry {
        use crate::publish::{build_instance_registry, sign_instance_registry};
        let draft = build_instance_registry(
            self.document.node_id,
            reg_version,
            self.sig_key_idx,
            instances,
        );
        sign_instance_registry(draft, &self.identity_sk)
    }
}

// ── NameClaim disk persistence ───────────────────

/// Persist `claim` to `<veil_dir>/name_claims/<name>.bin` with an
/// atomic tmp-then-rename so a partial write never leaves a
/// half-signed claim on disk. Overwrites if the file already exists
/// (re-claiming a name after rotation produces a newer signature with
/// the same name).
pub fn save_name_claim(
    veil_dir: &std::path::Path,
    claim: &veil_proto::name_claim_v2::NameClaim,
) -> std::io::Result<std::path::PathBuf> {
    let dir = veil_dir.join(NAME_CLAIMS_DIR);
    veil_util::create_dir_all_with_eacces_retry(&dir)?;
    // `claim.name` is already normalized at sign time — safe to use as a filename.
    let path = dir.join(format!("{}.bin", claim.name));
    // Through the shared helper rather than a hand-rolled write+rename: this
    // one fsynced the file and then published it with a bare rename and no
    // parent fsync at all, so a power loss could drop a name the operator had
    // registered. `atomic_write` adds that fsync on POSIX and the
    // write-through barrier on Windows, plus the unpredictable tmp name the
    // fixed `.tmp` suffix here did not have.
    veil_util::atomic_write(&path, &claim.encode())?;
    Ok(path)
}

/// Load all persisted [`NameClaim`](veil_proto::name_claim_v2::NameClaim)
/// files from `<veil_dir>/name_claims/*.bin`. Files that fail to
/// decode (partial writes mid-update, corrupt content) are silently
/// skipped — a single bad claim must not block startup publish of
/// the remaining good ones.
///
/// Returns an empty `Vec` when the directory does not exist (the
/// common case for a freshly-provisioned node with no names claimed).
pub fn load_persisted_name_claims(
    veil_dir: &std::path::Path,
) -> std::io::Result<Vec<veil_proto::name_claim_v2::NameClaim>> {
    let dir = veil_dir.join(NAME_CLAIMS_DIR);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("bin") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if let Ok(claim) = veil_proto::name_claim_v2::NameClaim::decode(&bytes) {
            out.push(claim);
        }
    }
    // Deterministic order for runtime observability (log lines list claims
    // in the same order run-over-run).
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

impl std::fmt::Debug for SovereignIdentity {
    /// Avoid Debug-leaking the identity_sk. The derived
    /// `SigningKey::Debug` is safe (it zeroes), but handlers that
    /// log the whole `SovereignIdentity` would still expose the SK
    /// representation. Hide it explicitly.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SovereignIdentity")
            .field("node_id", &self.document.node_id)
            .field("sig_key_idx", &self.sig_key_idx)
            .field("document.valid_until_unix", &self.document.valid_until_unix)
            .field("identity_sk", &"<redacted>")
            .finish()
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    use crate::sovereign_flow::{CreateIdentityOptions, create_identity};
    use crate::verify::{verify_identity_document, verify_identity_proof_frame};

    use std::path::PathBuf;

    /// Test PoW difficulty kept low so create_identity completes in
    /// milliseconds during tests.
    const TEST_POW_DIFFICULTY: u32 = 8;

    fn tempdir() -> PathBuf {
        crate::test_support::scratch_dir("veil-sovereign-tests")
    }

    fn fresh_dir_with_identity() -> (PathBuf, crate::sovereign_flow::CreateIdentityOutput) {
        let dir = tempdir();
        let out = create_identity(CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "test".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: 1_700_000_000,
            valid_until_unix: 1_700_000_000 + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
        })
        .unwrap();
        (dir, out)
    }

    #[test]
    fn load_from_dir_happy_path() {
        let (dir, out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).expect("load ok");
        assert_eq!(sov.node_id(), &out.node_id);
        // `active_instance_id` is derived deterministically
        // from the active subkey's device_id (truncated), not from the
        // legacy on-disk `LocalInstance.instance_id`.
        assert_eq!(
            sov.active_device_id(),
            out.document.identity_keys[out.document.sig_key_idx as usize].device_id
        );
        assert_eq!(sov.sig_key_idx, out.document.sig_key_idx);
    }

    #[test]
    fn load_from_dir_honours_sig_key_idx_override() {
        // Simulate a paired target: doc has `sig_key_idx = 0` but
        // this device's identity_sk corresponds to a later subkey.
        // Persist the override file and assert `load_from_dir`
        // uses it (via `from_parts`, not `from_parts_active`).
        //
        // The second key is admitted through `delegate_device` rather than
        // hand-appended with a zero cert: the loader verifies the document's
        // own chain, so a fabricated cert is refused, and a fixture carrying
        // one would only be testing that refusal.
        use crate::sovereign_flow::{
            DelegateDeviceOptions, MasterSecret, delegate_device, save_device_sig_key_idx,
            save_identity_sk,
        };
        use ed25519_dalek::SigningKey as EdSk;

        let (dir, out) = fresh_dir_with_identity();

        let tgt_seed: veil_util::sensitive_bytes::SensitiveBytesN<32> =
            veil_util::sensitive_bytes::SensitiveBytesN::from_bytes([0x33u8; 32]);
        let tgt_pk = EdSk::from_bytes(tgt_seed.as_array()).verifying_key();
        let delegated = delegate_device(DelegateDeviceOptions {
            veil_dir: dir.clone(),
            master: MasterSecret::Seed(out.master_seed.clone()),
            device_pubkey: tgt_pk.as_bytes().to_vec(),
            now_unix: 1_700_000_000,
            valid_until_unix: 1_700_000_000 + 7 * 86_400,
            out_path: None,
        })
        .expect("delegate the target device");
        let new_idx = delegated.new_key_idx;
        assert_ne!(
            new_idx, delegated.document.sig_key_idx,
            "the override must point somewhere the document does not"
        );

        // The target's SK seed + override pointer, over the document the
        // delegation just wrote.
        save_identity_sk(&dir, &tgt_seed).unwrap();
        save_device_sig_key_idx(&dir, new_idx).unwrap();

        let sov = SovereignIdentity::load_from_dir(&dir).expect("load ok");
        assert_eq!(sov.sig_key_idx, new_idx);
        // `from_parts_active` would have rejected with `SkSubkeyMismatch`
        // since doc.sig_key_idx still points at slot 0 and its
        // SK is the source's, not the target's.
    }

    /// report12 V-M4: the document and the index file are written one after
    /// the other, so a crash or a power loss between them leaves the index
    /// naming a slot that is no longer this device's. The SK↔subkey
    /// cross-check catches the disagreement — but catching it as an error
    /// means the identity does not load AT ALL, and the device is bricked
    /// until someone edits a file by hand.
    ///
    /// Nothing has to be guessed to repair it: only one subkey in the document
    /// matches this device's key. `from_parts_active` already recovers the
    /// neighbouring window this way (see the test below); this is the same
    /// recovery for the window between the two writes.
    #[test]
    fn a_stale_sig_key_idx_is_repaired_from_the_document() {
        use crate::sovereign_flow::{
            DelegateDeviceOptions, MasterSecret, delegate_device, save_device_sig_key_idx,
            save_identity_sk,
        };
        use ed25519_dalek::SigningKey as EdSk;

        let (dir, out) = fresh_dir_with_identity();

        let tgt_seed: veil_util::sensitive_bytes::SensitiveBytesN<32> =
            veil_util::sensitive_bytes::SensitiveBytesN::from_bytes([0x33u8; 32]);
        let tgt_pk = EdSk::from_bytes(tgt_seed.as_array()).verifying_key();
        let delegated = delegate_device(DelegateDeviceOptions {
            veil_dir: dir.clone(),
            master: MasterSecret::Seed(out.master_seed.clone()),
            device_pubkey: tgt_pk.as_bytes().to_vec(),
            now_unix: 1_700_000_000,
            valid_until_unix: 1_700_000_000 + 7 * 86_400,
            out_path: None,
        })
        .expect("delegate the target device");
        let real_idx = delegated.new_key_idx;
        let stale_idx = delegated.document.sig_key_idx;
        assert_ne!(
            real_idx, stale_idx,
            "the fixture must leave the index pointing somewhere ELSE, or \
             there is no staleness to repair"
        );

        save_identity_sk(&dir, &tgt_seed).unwrap();
        // What the crash left behind: the index still naming the old slot.
        save_device_sig_key_idx(&dir, stale_idx).unwrap();

        let sov = SovereignIdentity::load_from_dir(&dir)
            .expect("a stale index must not stop the identity from loading");
        assert_eq!(
            sov.sig_key_idx, real_idx,
            "the document was asked and it knows which subkey is ours"
        );
    }

    #[test]
    fn from_parts_active_recovers_half_completed_rotation() {
        // diff-audit M8: a crash BETWEEN the rotate's document write and the
        // SK-file write leaves doc.sig_key_idx pointing at the NEW subkey while
        // the on-disk seed is still the OLD one. from_parts_active must recover
        // by selecting the subkey whose pubkey matches the seed, not refuse boot.
        use ed25519_dalek::SigningKey as EdSk;
        use veil_proto::identity_document::IdentityKey;
        use veil_util::sensitive_bytes::SensitiveBytesN;

        let (_dir, out) = fresh_dir_with_identity();
        let mut doc = out.document.clone();
        let old_idx = doc.sig_key_idx; // matches out.identity_sk_seed

        // Append a NEW subkey (different seed) and point sig_key_idx at it —
        // the document write of a rotation whose SK write never landed.
        let new_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x55u8; 32]);
        let new_pk = EdSk::from_bytes(new_seed.as_array()).verifying_key();
        doc.identity_keys.push(IdentityKey {
            algo: veil_proto::identity_document::ALGO_ED25519,
            pubkey: new_pk.as_bytes().to_vec(),
            device_id: veil_crypto::identity::compute_node_id(new_pk.as_bytes()),
            valid_from_unix: 1_700_000_000,
            valid_until_unix: 1_700_000_000 + 7 * 86_400,
            master_sig: vec![0u8; 64],
        });
        doc.sig_key_idx = (doc.identity_keys.len() - 1) as u16; // new subkey

        // On-disk seed is still the OLD one (matches old_idx).
        let sov = SovereignIdentity::from_parts_active(doc, &out.identity_sk_seed)
            .expect("must recover, not SkSubkeyMismatch");
        assert_eq!(
            sov.sig_key_idx, old_idx,
            "recovers to the subkey index whose pubkey matches the on-disk seed"
        );
    }

    #[test]
    fn load_from_dir_without_override_falls_back_to_document_sig_key_idx() {
        // Backward-compat guard: the override file is optional;
        // `load_from_dir` must still work for single-device layouts.
        let (dir, out) = fresh_dir_with_identity();
        assert!(
            !dir.join(crate::sovereign_flow::DEVICE_SIG_KEY_IDX_FILE)
                .exists()
        );

        let sov = SovereignIdentity::load_from_dir(&dir).expect("load ok");
        assert_eq!(sov.sig_key_idx, out.document.sig_key_idx);
    }

    #[test]
    fn load_rejects_missing_document() {
        let dir = tempdir();
        // No files written — loader must report the expected filename.
        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        match err {
            SovereignIdentityError::FileMissing { file, .. } => {
                assert_eq!(file, IDENTITY_DOCUMENT_FILE);
            }
            other => panic!("expected FileMissing, got {other:?}"),
        }
    }

    #[test]
    fn load_rejects_missing_identity_sk() {
        let (dir, _out) = fresh_dir_with_identity();
        std::fs::remove_file(dir.join(DEVICE_IDENTITY_SK_FILE)).unwrap();
        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        match err {
            SovereignIdentityError::FileMissing { file, .. } => {
                assert_eq!(file, DEVICE_IDENTITY_SK_FILE);
            }
            other => panic!("expected FileMissing, got {other:?}"),
        }
    }

    #[test]
    fn load_rejects_corrupted_document() {
        let (dir, _out) = fresh_dir_with_identity();
        std::fs::write(dir.join(IDENTITY_DOCUMENT_FILE), b"garbage").unwrap();
        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        assert!(
            matches!(err, SovereignIdentityError::DocumentDecode(_)),
            "{err:?}"
        );
    }

    #[test]
    fn load_rejects_wrong_sk_seed() {
        // Overwrite the SK file with random bytes so the derived
        // pubkey no longer matches the document's active subkey.
        let (dir, _out) = fresh_dir_with_identity();
        std::fs::write(dir.join(DEVICE_IDENTITY_SK_FILE), [0xFFu8; 32]).unwrap();
        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        assert!(
            matches!(err, SovereignIdentityError::SkSubkeyMismatch { .. }),
            "{err:?}"
        );
    }

    /// A document edited under the loader's nose must not start the node.
    ///
    /// The tamper is the smallest one that leaves every OTHER invariant
    /// intact: the SK still matches the subkey it is indexed at, decode still
    /// succeeds, only the master certification over that subkey no longer
    /// holds. That is precisely the shape the old loader admitted and every
    /// peer refused — it checked the SK↔subkey binding and nothing else.
    #[test]
    fn load_rejects_a_document_whose_master_cert_was_tampered() {
        let (dir, _out) = fresh_dir_with_identity();
        let mut doc = veil_proto::identity_document::IdentityDocument::decode(
            &std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
        )
        .unwrap();
        doc.identity_keys[0].master_sig[0] ^= 0xFF;
        std::fs::write(dir.join(IDENTITY_DOCUMENT_FILE), doc.encode()).unwrap();

        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        assert!(
            matches!(err, SovereignIdentityError::DocumentInvalid { .. }),
            "{err:?}"
        );
        // The recovery entry point still hands the broken document over — a
        // repair tool cannot describe what is wrong with a file it is refused.
        SovereignIdentity::load_from_dir_unverified(&dir)
            .expect("the unverified loader still opens it");
    }

    /// Same, one rung further down: a tombstone whose master signature does
    /// not hold. Unsigned tombstones would let anything that can re-sign a
    /// document retire any device, so the verifier checks them — and a loader
    /// that skipped the chain skipped this too.
    #[test]
    fn load_rejects_a_document_whose_tombstone_signature_was_forged() {
        use veil_proto::identity_document::RevokedDevice;
        let (dir, _out) = fresh_dir_with_identity();
        let mut doc = veil_proto::identity_document::IdentityDocument::decode(
            &std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
        )
        .unwrap();
        doc.revoked_devices.push(RevokedDevice {
            device_id: [0x7Au8; 32],
            master_sig: vec![0u8; 64],
        });
        std::fs::write(dir.join(IDENTITY_DOCUMENT_FILE), doc.encode()).unwrap();

        let err = SovereignIdentity::load_from_dir(&dir).unwrap_err();
        assert!(
            matches!(err, SovereignIdentityError::DocumentInvalid { .. }),
            "{err:?}"
        );
    }

    /// The clock must not be able to brick a device.
    ///
    /// A delegation window is days long and a device can be off for longer;
    /// the cure is `reissue_self_delegation`, which needs the identity
    /// LOADED. Gating the loader on `now` would refuse the one device that
    /// has to self-heal, so the ladder the loader runs is the clock-free one.
    #[test]
    fn load_accepts_a_document_whose_delegation_window_has_passed() {
        let (dir, _out) = fresh_dir_with_identity();
        // The fixture is pinned to 2023 with a 7-day window, so wall-clock
        // "now" is already years past it.
        let doc = veil_proto::identity_document::IdentityDocument::decode(
            &std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            now > doc.valid_until_unix,
            "fixture must already be expired for this test to mean anything"
        );
        assert!(
            verify_identity_document(&doc, now).is_err(),
            "the time-checked ladder must refuse it — that is the contrast"
        );
        SovereignIdentity::load_from_dir(&dir)
            .expect("an expired delegation still loads, so the device can re-issue it");
    }

    #[test]
    fn from_parts_rejects_out_of_bounds_idx() {
        let (_, out) = fresh_dir_with_identity();
        let err = SovereignIdentity::from_parts(out.document.clone(), &out.identity_sk_seed, 99)
            .unwrap_err();
        assert!(
            matches!(err, SovereignIdentityError::SigKeyIdxOutOfBounds { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn sign_proof_round_trips_through_frame_consumer() {
        // End-to-end plausibility: a `SovereignIdentity` produces a
        // proof that the runtime-facing frame consumer accepts
        // against the same ephemeral_pk. This is the exact loop
        // `node/session/handshake.rs` will run.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();

        let now = 1_700_000_000u64;
        let eph_pk = veil_crypto::kex::generate_ephemeral().public_key;
        let proof = sov
            .sign_proof(eph_pk, now + 300, (now / 3600) as u32)
            .unwrap();
        let body = proof.encode();

        let validated = verify_identity_proof_frame(&body, &eph_pk, now).unwrap();
        assert_eq!(validated.node_id, *sov.node_id());
        assert_eq!(validated.active_instance_id, sov.active_instance_id());
    }

    #[test]
    fn sign_name_claim_produces_valid_claim() {
        // Helper signs a name claim; the resulting bytes decode back
        // to the same struct and the embedded node_id/sig_key_idx
        // match self.
        use veil_proto::name_claim_v2::NameClaim;

        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let now = 1_700_000_000u64;

        let claim = sov.sign_name_claim("alice", now).unwrap();
        assert_eq!(claim.name, "alice");
        assert_eq!(claim.node_id, *sov.node_id());
        assert_eq!(claim.signing_identity_key_idx, sov.sig_key_idx);
        assert!(!claim.sig.is_empty());

        // Wire round-trip.
        let bytes = claim.encode();
        let decoded = NameClaim::decode(&bytes).unwrap();
        assert_eq!(decoded, claim);
    }

    #[test]
    fn sign_auth_deliver_round_trips_through_verify() {
        use crate::auth_deliver::{DEFAULT_AUTH_DELIVER_FRESHNESS_SECS, verify_auth_deliver};
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        // `now` within the fixture's subkey validity window (issued_at
        // 1_700_000_000, valid 7 days) — verify checks the subkey window.
        let now = 1_700_000_100u64;
        let bob = [0xBB; 32]; // recipient

        let p = sov.sign_auth_deliver(
            bob,
            [0xCC; 32],
            9,
            now,
            0x1234,
            b"hi from alice".to_vec(),
            Vec::new(),
        );
        assert_eq!(p.sender_node_id, *sov.node_id());
        assert_eq!(p.sig_key_idx, sov.sig_key_idx);

        // Recipient (bob) verifies against the SENDER's (alice's) document.
        // The Ok value is the signing subkey's device_id — verify names the
        // exact family device behind the identity, off the same proof.
        assert_eq!(
            verify_auth_deliver(
                &p,
                &sov.document,
                &bob,
                now,
                DEFAULT_AUTH_DELIVER_FRESHNESS_SECS
            ),
            Ok(sov.document.identity_keys[sov.sig_key_idx as usize].device_id),
            "a genuine signed delivery must verify",
        );
        // Tampered data must be rejected.
        let mut bad = p.clone();
        bad.data.push(1);
        assert!(
            verify_auth_deliver(
                &bad,
                &sov.document,
                &bob,
                now,
                DEFAULT_AUTH_DELIVER_FRESHNESS_SECS
            )
            .is_err(),
            "tampered delivery must fail verify",
        );
    }

    #[test]
    fn sign_auth_deliver_with_reply_block_verifies_and_binds() {
        use crate::auth_deliver::{DEFAULT_AUTH_DELIVER_FRESHNESS_SECS, verify_auth_deliver};
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let now = 1_700_000_100u64;
        let bob = [0xBB; 32];
        let rb = veil_proto::ReplyBlock {
            rendezvous_node_id: [0x1A; 32],
            auth_cookie: [0x2B; 16],
            x25519_pk: [0x3C; 32],
            reply_app_id: [0x4D; 32],
            reply_endpoint_id: 5,
            receiver_node_id: [0x5E; 32],
        };

        let p = sov.sign_auth_deliver(
            bob,
            [0xCC; 32],
            9,
            now,
            0x1234,
            b"hi + reply path".to_vec(),
            vec![rb.clone()],
        );
        // The signed reply block survives a wire round-trip.
        let decoded = veil_proto::AuthAppDeliver::decode(&p.encode()).unwrap();
        assert_eq!(decoded.reply_blocks, vec![rb]);
        // It verifies as-is (Ok = the signing subkey's device_id).
        assert_eq!(
            verify_auth_deliver(
                &decoded,
                &sov.document,
                &bob,
                now,
                DEFAULT_AUTH_DELIVER_FRESHNESS_SECS
            ),
            Ok(sov.document.identity_keys[sov.sig_key_idx as usize].device_id),
        );
        // Tampering the reply block breaks the signature.
        let mut bad = decoded.clone();
        bad.reply_blocks[0].rendezvous_node_id = [0xEE; 32];
        assert!(
            verify_auth_deliver(
                &bad,
                &sov.document,
                &bob,
                now,
                DEFAULT_AUTH_DELIVER_FRESHNESS_SECS
            )
            .is_err(),
            "a relay altering the reply path must fail verify",
        );
    }

    #[test]
    fn sign_name_claim_rejects_non_normalizable_name() {
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        // Unicode homoglyph — normalize_name rejects.
        let err = sov.sign_name_claim("alíce", 1_700_000_000).unwrap_err();
        assert!(matches!(err, PublishError::NameNormalization(_)), "{err:?}");
    }

    #[test]
    fn save_and_load_name_claim_roundtrips() {
        // Sign + save a claim, then scan the directory — the loader
        // must return exactly what was saved.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let claim = sov.sign_name_claim("bob", 1_700_000_000).unwrap();

        let saved_path = save_name_claim(&dir, &claim).unwrap();
        assert!(saved_path.exists());
        assert_eq!(
            saved_path.file_name().and_then(|s| s.to_str()),
            Some("bob.bin"),
        );

        let loaded = load_persisted_name_claims(&dir).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0], claim);
    }

    #[test]
    fn load_persisted_name_claims_handles_missing_dir() {
        // Fresh veil_dir with no `name_claims/` subdirectory returns
        // empty — not an error.
        let dir = tempdir();
        assert!(load_persisted_name_claims(&dir).unwrap().is_empty());
    }

    #[test]
    fn load_persisted_name_claims_skips_corrupt_files() {
        // A partial/garbage.bin file must not block scanning the rest
        // of the valid claims.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();

        // Write a good claim.
        let good = sov.sign_name_claim("carol", 1_700_000_000).unwrap();
        save_name_claim(&dir, &good).unwrap();

        // Write a bad.bin file alongside it.
        let bad_path = dir.join(NAME_CLAIMS_DIR).join("garbage.bin");
        std::fs::write(&bad_path, b"not a valid NameClaim").unwrap();

        let loaded = load_persisted_name_claims(&dir).unwrap();
        assert_eq!(loaded.len(), 1, "only the good claim loads");
        assert_eq!(loaded[0], good);
    }

    #[test]
    fn sign_mlkem_cert_verifies_against_document() {
        // Helper signs an ML-KEM cert for an ephemeral keypair; the
        // cert must verify through the `verify_mlkem_cert` consumer
        // path (same function runtime peers call to validate).
        use crate::mlkem_fanout::verify_mlkem_cert;
        use veil_crypto::x3dh::generate_prekey;

        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let now = 1_700_000_000u64;

        let (ek, _dk_seed) = generate_prekey();
        let cert = sov
            .sign_mlkem_cert(ek, [0x5A; 32], now - 60, now + 30 * 86_400, 1)
            .unwrap();

        assert_eq!(cert.node_id, *sov.node_id());
        assert_eq!(cert.instance_id, sov.active_instance_id());
        assert_eq!(cert.cert_version, 1);

        // Full verify through the consumer API — cert chain + window
        // + subkey-in-doc checks all pass.
        let verified = verify_mlkem_cert(&cert, &sov.document, now).unwrap();
        assert_eq!(verified.node_id, *sov.node_id());
        assert_eq!(verified.instance_id, sov.active_instance_id());
    }

    #[test]
    fn build_and_sign_registry_verifies_against_document() {
        // Build a single-entry registry for this node's instance
        // sign it, and confirm:
        // (a) the sig verifies with the active identity subkey
        // (b) the encoded bytes round-trip cleanly through decode
        // (c) the embedded node_id + sig_key_idx match `self`.
        use crate::publish::build_instance_entry;
        use ed25519_dalek::Verifier as _;
        use veil_proto::instance_registry::{INSTANCE_REGISTRY_SIG_CONTEXT, InstanceRegistry};

        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();

        let entry = build_instance_entry(
            sov.active_instance_id(),
            sov.sig_key_idx,
            "laptop".into(),
            0,
        );
        let reg = sov.build_and_sign_registry(1, vec![entry]);

        // Wire round-trip.
        let bytes = reg.encode();
        let decoded = InstanceRegistry::decode(&bytes).unwrap();
        assert_eq!(decoded, reg);

        // Correct node_id + sig_key_idx.
        assert_eq!(decoded.node_id, *sov.node_id());
        assert_eq!(decoded.signing_identity_key_idx, sov.sig_key_idx);
        assert_eq!(decoded.reg_version, 1);
        assert_eq!(decoded.instances.len(), 1);

        // Signature verifies against the active subkey's pubkey.
        let active_pk = &sov.document.identity_keys[sov.sig_key_idx as usize].pubkey;
        let pk_arr: &[u8; 32] = active_pk.as_slice().try_into().unwrap();
        let pk = ed25519_dalek::VerifyingKey::from_bytes(pk_arr).unwrap();
        let mut msg = Vec::new();
        msg.extend_from_slice(INSTANCE_REGISTRY_SIG_CONTEXT);
        msg.extend_from_slice(&decoded.canonical_signing_bytes());
        let sig = ed25519_dalek::Signature::from_slice(&decoded.sig).unwrap();
        pk.verify(&msg, &sig).expect("registry sig verifies");
    }

    #[test]
    fn loaded_document_passes_full_verifier() {
        // Sanity: what we loaded is also what the document verifier
        // signs off on. If this ever regresses, the loader and
        // verifier have drifted apart.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        verify_identity_document(&sov.document, 1_700_000_000).expect("loaded document verifies");
    }

    #[test]
    fn debug_impl_redacts_identity_sk() {
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let s = format!("{sov:?}");
        assert!(s.contains("<redacted>"), "Debug must redact SK: {s}");
        assert!(
            !s.contains("SigningKey"),
            "Debug must not leak inner type: {s}"
        );
    }

    // ── standalone re-issue ────────────────────────────────────

    fn fresh_standalone_dir() -> (PathBuf, veil_proto::identity_document::IdentityDocument) {
        use crate::sovereign_flow::save_standalone_identity_to_dir;
        use veil_proto::identity_document::DELEGATION_VALIDITY_SECS;
        let dir = tempdir();
        let now = 1_700_000_000u64;
        let valid_until = now + DELEGATION_VALIDITY_SECS;
        // Deterministic seed so the test pins one identity.
        let seed: veil_util::sensitive_bytes::SensitiveBytesN<32> =
            veil_util::sensitive_bytes::SensitiveBytesN::from_bytes([0xA5u8; 32]);
        let doc = save_standalone_identity_to_dir(&dir, &seed, now, valid_until)
            .expect("standalone save");
        (dir, doc)
    }

    #[test]
    fn standalone_load_reports_is_standalone() {
        let (dir, _) = fresh_standalone_dir();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        assert!(sov.is_standalone(), "standalone flag must be true");
    }

    #[test]
    fn multi_device_load_reports_not_standalone() {
        // Normal `create_identity` produces master_pk!= device_pk
        // (master is derived from a fresh master_seed; device gets
        // its own random Ed25519 key). The flag must be false.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        assert!(
            !sov.is_standalone(),
            "create_identity produces master != device → not standalone",
        );
    }

    #[test]
    fn anycast_owner_signer_standalone_signs_and_binds() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let (dir, _) = fresh_standalone_dir();
        let sov = std::sync::Arc::new(SovereignIdentity::load_from_dir(&dir).unwrap());

        let (algo_byte, owner_pubkey, sig_key_idx, sign) = sov
            .anycast_owner_signer()
            .expect("standalone identity must yield an owner-signer");
        assert_eq!(sig_key_idx, 0, "the master's own index is 0");

        // Standalone seed is Ed25519 → wire byte 0, owner_pubkey == master_pubkey.
        assert_eq!(algo_byte, 0, "standalone seed identity is Ed25519");
        assert_eq!(
            owner_pubkey, sov.document.master_pubkey,
            "owner_pubkey must be the master verifying key",
        );
        // Owner-binding: BLAKE3(owner_pubkey) == node_id, with sig_key_idx 0.
        assert_eq!(
            blake3::hash(&owner_pubkey).as_bytes(),
            sov.node_id(),
            "BLAKE3(owner_pubkey) must equal node_id",
        );

        // The closure produces a valid Ed25519 signature over arbitrary bytes.
        let msg = b"anycast canonical bytes under test";
        let sig_bytes = sign(msg);
        let vk = VerifyingKey::from_bytes(owner_pubkey.as_slice().try_into().unwrap())
            .expect("32-byte ed25519 pubkey");
        let sig = Signature::from_slice(&sig_bytes).expect("64-byte ed25519 sig");
        vk.verify(msg, &sig)
            .expect("owner-signer signature must verify under owner_pubkey");
    }

    /// A multi-device identity advertises too — with its own key, at its own
    /// index.
    ///
    /// This test replaces one that asserted the opposite. That rule disabled
    /// anycast for every identity made through the master ceremony, which is
    /// every identity that has more than one device: exactly the case several
    /// nodes behind one address exists to serve.
    #[test]
    fn anycast_owner_signer_hands_a_subkey_its_own_index() {
        let (dir, _out) = fresh_dir_with_identity();
        let sov = std::sync::Arc::new(SovereignIdentity::load_from_dir(&dir).unwrap());
        assert!(
            !sov.is_standalone(),
            "the fixture must be a ceremony identity, or this proves nothing"
        );
        let (_algo, owner_pubkey, sig_key_idx, _sign) = sov
            .anycast_owner_signer()
            .expect("a device of an identity must be able to advertise for it");

        // The key handed out is the DEVICE's, and the document names it at the
        // index returned — the two facts a verifier checks against the
        // document.
        assert_eq!(
            owner_pubkey, sov.document.identity_keys[sig_key_idx as usize].pubkey,
            "the signer must hand out the key the document names at this index",
        );
        // And it is NOT the master, so the self-signed binding must not be the
        // one a verifier applies.
        assert_ne!(
            blake3::hash(&owner_pubkey).as_bytes(),
            sov.node_id(),
            "a device key that hashed to the address would be the master",
        );
    }

    #[test]
    fn reissue_self_delegation_extends_valid_until_and_verifies() {
        use crate::verify::verify_identity_document;
        use veil_proto::identity_document::DELEGATION_VALIDITY_SECS;

        let (dir, original) = fresh_standalone_dir();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();

        let now = original.issued_at_unix + DELEGATION_VALIDITY_SECS / 2 + 100;
        let new_valid_until = now + DELEGATION_VALIDITY_SECS;
        let new_doc = sov
            .reissue_self_delegation(now, new_valid_until)
            .expect("standalone reissue");
        assert!(new_doc.valid_until_unix > original.valid_until_unix);
        assert_eq!(new_doc.valid_until_unix, new_valid_until);
        assert_eq!(
            new_doc.identity_keys[0].valid_until_unix, new_valid_until,
            "per-key valid_until must match the document-level extension",
        );
        // Same node_id, same active pubkey — only the windows + sigs change.
        assert_eq!(new_doc.node_id, original.node_id);
        assert_eq!(
            new_doc.identity_keys[0].pubkey,
            original.identity_keys[0].pubkey,
        );
        // Verifier accepts the re-issued document.
        verify_identity_document(&new_doc, now).expect("re-issued doc verifies");
    }

    #[test]
    fn reissue_rejects_non_standalone() {
        // Multi-device handle (master!= device) cannot self-reissue —
        // the runtime doesn't have access to the master_sk.
        let (dir, _out) = fresh_dir_with_identity();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let err = sov
            .reissue_self_delegation(1_700_500_000, 1_700_500_000 + 7 * 86_400)
            .unwrap_err();
        assert!(matches!(err, ReissueError::NotStandalone), "{err:?}");
    }

    #[test]
    fn reissue_rejects_non_progressing_validity() {
        let (dir, original) = fresh_standalone_dir();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let err = sov
            .reissue_self_delegation(
                original.issued_at_unix + 100,
                original.valid_until_unix, // not strictly later
            )
            .unwrap_err();
        assert!(
            matches!(err, ReissueError::NewValidityNotForward { .. }),
            "{err:?}",
        );
    }

    #[test]
    fn reissue_rejects_oversized_window() {
        use veil_proto::identity_document::MAX_FRESHNESS_WINDOW_SECS;
        let (dir, _) = fresh_standalone_dir();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let now = 1_700_900_000u64;
        let err = sov
            .reissue_self_delegation(now, now + MAX_FRESHNESS_WINDOW_SECS + 1)
            .unwrap_err();
        assert!(
            matches!(err, ReissueError::FreshnessWindowTooLong { .. }),
            "{err:?}",
        );
    }

    #[test]
    fn reissue_preserves_active_device_id() {
        // device_id = BLAKE3(pubkey) is a function of the pubkey
        // and re-issue does not rotate the pubkey — so device_id
        // must be byte-identical pre/post re-issue. Peers' caches
        // keyed on (node_id, device_id) keep working unchanged.
        let (dir, original) = fresh_standalone_dir();
        let sov = SovereignIdentity::load_from_dir(&dir).unwrap();
        let now = original.issued_at_unix + 100;
        let new_doc = sov.reissue_self_delegation(now, now + 7 * 86_400).unwrap();
        assert_eq!(
            new_doc.identity_keys[0].device_id, original.identity_keys[0].device_id,
            "re-issue MUST NOT rotate device_id (same pubkey, same hash)",
        );
    }
}
