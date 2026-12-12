//! Sovereign-identity creation flow.
//!
//! One-stop composition of every primitive needed to spin up a
//! fresh sovereign identity:
//!
//! 1. Generate a 32-byte `master_seed` (optionally mixed with
//!    caller-supplied extra entropy).
//! 2. Encode to the 24-word BIP-39 phrase — returned
//!    to the caller so the CLI / app layer displays it to the
//!    operator for paper backup.
//! 3. Derive `master_sk` (HKDF-SHA256).
//! 4. Compute the stable `node_id` (length-prefixed BLAKE3).
//! 5. Generate the first instance's Ed25519 `identity_sk`.
//! 6. Build an `IdentityKey` certified by `master_sk`.
//! 7. Build + sign a freshness certificate for the document.
//! 8. Mine the document-level PoW (rainbow-table guard via
//!    `freshness_hour`).
//! 9. Sign the document with the new `identity_sk`.
//! 10. Load-or-init a `LocalInstance` id.
//! 11. Optionally save the master seed to an Argon2id-encrypted
//!     file.
//!
//! The function does NOT publish to the DHT — that is a runtime
//! concern handled by the dispatcher once wires up
//! InstanceRegistry + IdentityDocument publish. Callers receive
//! the built `IdentityDocument` and can publish it themselves.
//!
//! ## Invariants the caller can rely on
//!
//! The returned `document` passes [`verify_identity_document`]
//! against an empty cache at `issued_at_unix`.
//! The returned phrase round-trips through
//! [`decode_master_seed_from_phrase`] and reproduces the same
//! `master_sk`.
//! `document.identity_keys[0].device_id == BLAKE3(identity_pubkey)`
//!
//!
//! [`verify_identity_document`]: crate::verify::verify_identity_document
//! [`decode_master_seed_from_phrase`]: super::master_seed::decode_master_seed_from_phrase

use std::path::{Path, PathBuf};

use bip39::Mnemonic;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use veil_util::sensitive_bytes::SensitiveBytesN;
use zeroize::Zeroizing;

use super::instance::{LocalInstance, default_instance_path};
use super::master_file::{save_master_seed_encrypted, save_master_seed_encrypted_with};
use super::master_seed::{
    MASTER_SEED_LEN, encode_master_seed_to_phrase, generate_master_seed,
    generate_master_seed_with_extra_entropy,
};
use super::publication_time::{PublicationTimeError, VerifiedPublicationTime};
use veil_crypto::identity::{
    certify_message as build_certify, compute_node_id, derive_master_sk_ed25519,
};
// `DELEGATION_VALIDITY_SECS` referenced only from #[cfg(test)] paths
// in this file; cfg-gating the import avoids unused-import warning in
// non-test builds while keeping it available for tests.
#[cfg(test)]
use veil_proto::identity_document::DELEGATION_VALIDITY_SECS;
use veil_proto::identity_document::{
    ALGO_ED25519, ALGO_ED25519_FALCON512_HYBRID, ALGO_ED25519_FALCON1024_HYBRID, ALGO_FALCON512,
    DOC_SIG_CONTEXT, IdentityDocument, IdentityKey, MAX_FRESHNESS_WINDOW_SECS,
};

// ── Errors ───────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum CreateIdentityError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("master seed: {0}")]
    MasterSeed(#[from] super::master_seed::MasterSeedError),
    #[error("master file: {0}")]
    MasterFile(#[from] super::master_file::MasterFileError),
    #[error("instance state: {0}")]
    InstanceFile(#[from] super::instance::InstanceFileError),
    #[error(
        "valid_until_unix - issued_at_unix = {secs}s exceeds \
         MAX_FRESHNESS_WINDOW_SECS ({MAX_FRESHNESS_WINDOW_SECS}s)"
    )]
    FreshnessWindowTooLong { secs: u64 },
    #[error("internal: {0}")]
    Internal(String),
}

// ── Inputs ───────────────────────────────────────────────────────────────────

/// Options controlling a `create_identity` call.
#[derive(Debug, Clone)]
pub struct CreateIdentityOptions {
    /// Directory that holds per-identity state
    /// (`~/.config/veil` in production; a `tempfile`-style
    /// directory in tests). Created if missing.
    pub veil_dir: PathBuf,

    /// If `Some(password)`, additionally write an encrypted master
    /// file alongside the BIP-39 paper backup. The encryption
    /// params default to spec-production (64 MiB Argon2id).
    pub save_encrypted_with_password: Option<Vec<u8>>,

    /// If `Some`, override the Argon2id KDF cost — intended for
    /// tests that would otherwise spend seconds on each call.
    /// `(m_cost_kib, t_cost, p_cost)`.
    pub argon2_params_override: Option<(u32, u32, u32)>,

    /// If `Some`, mix this byte string into the RNG draw
    ///. Must be ≥ 32 bytes.
    pub extra_entropy: Option<Vec<u8>>,

    /// Human-readable label for this first instance (e.g.
    /// `"laptop"`). Persisted in the `instance_id` file.
    pub instance_label: String,

    /// Minimum leading-zero bits a future PoW component would have
    /// to satisfy. Retained for API stability and CLI plumbing —
    /// dropped the document-level PoW, so this value is
    /// currently unused by `create_identity`.
    pub pow_difficulty: u32,

    /// Unix seconds at which the document is considered issued.
    /// Typically `now`; pinning it lets tests be deterministic.
    pub issued_at_unix: u64,

    /// Unix seconds past which the document is stale and will be
    /// rejected by verifiers. Must satisfy
    /// `valid_until_unix − issued_at_unix ≤ MAX_FRESHNESS_WINDOW_SECS`.
    pub valid_until_unix: u64,

    /// master-key algorithm. `Ed25519` (default) keeps the
    /// classical-only flow; `Ed25519Falcon512Hybrid` produces a hybrid
    /// master with both classical (Ed25519, BIP-39 recoverable) and
    /// post-quantum (Falcon-512, persisted to `master_falcon.bin` because
    /// Falcon is NOT BIP-39 recoverable) components. `Falcon512`
    /// standalone is rejected here — too brittle (loss of the on-disk
    /// SK = total identity loss with no paper backup). Operators
    /// choosing PQ should use Hybrid.
    ///
    /// **Recovery semantics for Hybrid:** restore from BIP-39 alone
    /// recovers the Ed25519 component of the master. The Falcon
    /// component requires the on-disk `master_falcon.bin` file to be
    /// preserved alongside the BIP-39 paper backup — losing the file
    /// degrades the identity to Ed25519-only. Operators MUST be
    /// explicitly instructed of this trade-off at the CLI surface.
    pub algo: veil_types::SignatureAlgorithm,
}

// ── Outputs ──────────────────────────────────────────────────────────────────

/// Result of a successful `create_identity` call.
//
// Manual `Debug` (NOT derived): `master_seed` and `master_seed_phrase` are
// recovery secrets — a derived Debug would dump the master seed / BIP-39 phrase
// into any `{:?}` (tracing span, error context, test panic). Redact them.
// Keep this in sync if secret-bearing fields are added (diff-audit defect M7).
/// Whether an identity with this master algorithm can add or remove devices.
///
/// It is a property of the SIGNER behind the device flows, not of the flows:
/// `delegate_device`, `adopt_identity_document` and `revoke_identity_device`
/// each check `doc.master_algo == master.algo()` and then ask the master to
/// sign, so an algorithm can join the lifecycle the moment [`MasterSecret`]
/// can produce a signature for it.
///
/// Ed25519 always could. The HYBRID master can since the Falcon half was
/// plumbed through [`MasterSecret::Hybrid512`] — it certifies a subkey with
/// both halves and revokes with both — so a hybrid identity is no longer
/// single-device. Standalone Falcon-512 still is: nothing holds that key in a
/// form these flows can sign with.
///
/// The refusals are fail-fast and write nothing, so nothing is CORRUPTED when
/// an algorithm is outside this. What was missing is that an operator learned
/// it at the moment they tried to link a second phone, or to revoke a stolen
/// one — long after the identity was created and the choice was expensive to
/// unmake (report14 V14-M12). Creation reports it, in
/// [`CreateIdentityOutput::supports_device_lifecycle`].
#[must_use]
pub fn master_algo_supports_device_lifecycle(master_algo: u8) -> bool {
    master_algo == ALGO_ED25519 || master_algo == ALGO_ED25519_FALCON512_HYBRID
}

pub struct CreateIdentityOutput {
    /// Stable 32-byte identity address (BLAKE3 over master_pk).
    pub node_id: [u8; 32],
    /// 24-word BIP-39 phrase. **The caller MUST display this to
    /// the operator once and then drop the value**; paper backup is
    /// the only true recovery channel.
    pub master_seed_phrase: Mnemonic,
    /// Raw 32-byte master_seed (also wrapped in Zeroizing). The
    /// caller typically discards this immediately after saving the
    /// encrypted file or collecting the BIP-39 phrase.
    pub master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
    /// The freshly-signed, PoW-mined IdentityDocument ready for
    /// DHT publication.
    pub document: IdentityDocument,
    /// Local instance state (id + label) persisted under
    /// `veil_dir/instance_id`.
    pub instance: LocalInstance,
    /// Absolute path to the identity secret-key file (not written
    /// by this function — caller handles identity_sk storage per
    /// their policy). Populated for convenience.
    pub identity_sk_path: PathBuf,
    /// Absolute path to the encrypted master file, if one was
    /// written.
    pub encrypted_master_path: Option<PathBuf>,
    /// Whether this identity can add or remove DEVICES.
    ///
    /// `false` for a standalone-Falcon master: the device lifecycle has no
    /// signer for it, so such an identity is single-device for as long as that
    /// is true — a phone linked to it cannot be added, and one that is stolen
    /// cannot be revoked. True for Ed25519 and for the hybrid master, which
    /// signs with both halves. See
    /// [`master_algo_supports_device_lifecycle`] (report14 V14-M12).
    ///
    /// Reported HERE because this is the only moment the choice is cheap.
    pub supports_device_lifecycle: bool,
    /// The raw identity signing key seed for this instance. The
    /// caller is responsible for persisting this however they
    /// choose (plain TOML, encrypted file, hardware token…).
    ///
    /// Phase 6 slice 6i — backed by `SensitiveBytesN<32>` (mlocked when
    /// `RLIMIT_MEMLOCK` permits, zeroize-on-drop fallback otherwise).
    /// Consumers that need a `[u8; 32]` for downstream APIs (e.g.
    /// `IdentitySigningKey::from_ed25519_seed`) use `.as_array()` to
    /// borrow a typed view; the value moves into the receiver via a
    /// brief stack copy.
    pub identity_sk_seed: SensitiveBytesN<32>,
    /// present only when `opts.algo ==
    /// Ed25519Falcon512Hybrid`. Path to `master_falcon.bin` (mode
    /// `0o600`) holding the post-quantum half of the master key —
    /// the BIP-39 phrase recovers ONLY the Ed25519 half; this file
    /// is the sole copy of the Falcon SK. Operators MUST back this
    /// up alongside (or as well as) the BIP-39 paper backup. `None`
    /// for the classical Ed25519 path.
    pub master_falcon_path: Option<PathBuf>,
}

impl std::fmt::Debug for CreateIdentityOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateIdentityOutput")
            .field("node_id", &self.node_id)
            .field("master_seed_phrase", &"<redacted>")
            .field("master_seed", &"<redacted>")
            .field("document", &self.document)
            .field("instance", &self.instance)
            .field("identity_sk_path", &self.identity_sk_path)
            .field("encrypted_master_path", &self.encrypted_master_path)
            .field("identity_sk_seed", &self.identity_sk_seed)
            .field("master_falcon_path", &self.master_falcon_path)
            .finish()
    }
}

// ── Main flow ────────────────────────────────────────────────────────────────

/// Create a complete, signed, PoW-mined sovereign identity.
///
/// Composable end-to-end: consumes every library primitive from
/// (master storage → crypto → proto → instance state →
/// verifier). Production callers (the CLI `identity create`
/// flow, or an app SDK's first-run setup) typically follow the
/// shape:
///
/// ```ignore
/// use veilcore::cfg::sovereign_flow::{create_identity, CreateIdentityOptions};
/// let out = create_identity(CreateIdentityOptions {
/// veil_dir: dirs::config_dir.unwrap.join("veil")
/// save_encrypted_with_password: Some(prompt_password.into_bytes)
/// argon2_params_override: None
/// extra_entropy: None
/// instance_label: "laptop".into
/// pow_difficulty: 0
/// issued_at_unix: now_unix
/// valid_until_unix: now_unix + 7 * 86_400
/// })?;
/// println!("Identity: {}", hex::encode(out.node_id));
/// println!("BIP-39 phrase:");
/// for word in out.master_seed_phrase.words {
/// println!(" {word}");
/// }
/// ```
pub fn create_identity(
    opts: CreateIdentityOptions,
) -> Result<CreateIdentityOutput, CreateIdentityError> {
    // 0. Validate inputs.
    let window = opts.valid_until_unix.saturating_sub(opts.issued_at_unix);
    if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
        return Err(CreateIdentityError::FreshnessWindowTooLong { secs: window });
    }

    // all three algos accepted at the library boundary.
    // Standalone Falcon-512 has NO BIP-39 paper-backup path — operator
    // safety is enforced at the CLI layer (`--accept-no-recovery`
    // gate); library callers are trusted to know what they're doing.
    use veil_types::SignatureAlgorithm;

    std::fs::create_dir_all(&opts.veil_dir)?;

    // 1. Generate master_seed.
    let master_seed = match &opts.extra_entropy {
        Some(bytes) => generate_master_seed_with_extra_entropy(bytes)?,
        None => generate_master_seed(),
    };

    // 2. BIP-39 encode (for caller to display as paper backup).
    let phrase = encode_master_seed_to_phrase(&master_seed)?;

    // 3. Derive Ed25519 master_sk from the BIP-39 seed. In the hybrid
    // branch this is just the classical half — the Falcon half is
    // generated fresh from OsRng at step 3b below (Falcon is not
    // BIP-39 recoverable; the operator-side mitigation is the
    // `master_falcon.bin` file).
    let master_sk_bytes = derive_master_sk_ed25519(&master_seed);
    let master_sk = SigningKey::from_bytes(&master_sk_bytes);
    let master_ed_pk = master_sk.verifying_key();

    // 3b. Hybrid: generate Falcon-512 master keypair + compose the
    // canonical hybrid pk/sk wire encodings (see
    // veil-crypto::signature::generate_keypair for the layout
    // reference: pk = ed_pk(32) || falcon_pk(897) = 929 B; sk =
    // ed_sk(32) || u16-LE falcon_sk_len || falcon_sk). We do NOT
    // call generate_keypair here because we need the Ed25519
    // half to come from the BIP-39 seed, not OsRng.
    let (
        master_algo_byte,
        master_pubkey_bytes,
        master_pk_b64,
        master_sk_b64,
        falcon_master_sk_bytes,
    ) = match opts.algo {
        SignatureAlgorithm::Ed25519 => (
            ALGO_ED25519,
            master_ed_pk.as_bytes().to_vec(),
            String::new(),
            Zeroizing::new(String::new()),
            None,
        ),
        SignatureAlgorithm::Ed25519Falcon512Hybrid => {
            use base64::Engine as _;
            use pqcrypto_falcon::falcon512;
            use pqcrypto_traits::sign::PublicKey as _;
            use pqcrypto_traits::sign::SecretKey as _;

            let (fal_pk, fal_sk) = falcon512::keypair();
            let fal_pk_bytes = fal_pk.as_bytes();
            let fal_sk_bytes = fal_sk.as_bytes();
            if fal_pk_bytes.len() != 897 {
                return Err(CreateIdentityError::Internal(format!(
                    "hybrid create: Falcon-512 pubkey size invariant \
                     changed (expected 897, got {})",
                    fal_pk_bytes.len()
                )));
            }

            let mut pk = Vec::with_capacity(32 + 897);
            pk.extend_from_slice(master_ed_pk.as_bytes());
            pk.extend_from_slice(fal_pk_bytes);

            // audit cycle-9: the assembled master SK (Ed25519 half + Falcon SK)
            // must be zeroized on drop — it does not escape this scope (only the
            // base64 `sk_b64` derived from it does).
            let mut sk = zeroize::Zeroizing::new(Vec::with_capacity(32 + 2 + fal_sk_bytes.len()));
            sk.extend_from_slice(&master_sk_bytes[..]);
            sk.extend_from_slice(&(fal_sk_bytes.len() as u16).to_le_bytes());
            sk.extend_from_slice(fal_sk_bytes);

            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk);
            // audit cycle-10: the base64 master SK is just as sensitive as the
            // raw `sk` Vec wrapped above — wrap it too so a freed-heap / swap
            // read can't recover the Ed25519+Falcon master secret.
            let sk_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk[..]));

            (
                ALGO_ED25519_FALCON512_HYBRID,
                pk,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(fal_sk_bytes.to_vec())),
            )
        }
        SignatureAlgorithm::Ed25519Falcon1024Hybrid => {
            // Phase 10 follow-up: Falcon-1024 hybrid master.  Mirrors
            // the Falcon-512 hybrid path exactly with the larger Falcon
            // suite (1793 B pk vs 897 B, ~2305 B sk vs ~1281 B).
            // BIP-39 phrase recovers ONLY the Ed25519 half; the
            // Falcon-1024 SK lives in `master_falcon.bin` (same file
            // name as Falcon-512 hybrid — disambiguated by the
            // surrounding `master_algo` byte in the IdentityDocument).
            use base64::Engine as _;
            use pqcrypto_falcon::falcon1024;
            use pqcrypto_traits::sign::PublicKey as _;
            use pqcrypto_traits::sign::SecretKey as _;

            let (fal_pk, fal_sk) = falcon1024::keypair();
            let fal_pk_bytes = fal_pk.as_bytes();
            let fal_sk_bytes = fal_sk.as_bytes();
            // Falcon-1024 pubkey size invariant — pqcrypto-falcon 0.4
            // pins this to 1793 bytes across all backends (CLEAN /
            // AVX2 / AArch64).  Panic-on-regression matches the
            // 512-hybrid pattern: silently-misshapen pk layouts would
            // produce nodes that cannot interop with the rest of the network.
            if fal_pk_bytes.len() != 1793 {
                return Err(CreateIdentityError::Internal(format!(
                    "hybrid-1024 create: Falcon-1024 pubkey size invariant \
                     changed (expected 1793, got {})",
                    fal_pk_bytes.len()
                )));
            }

            let mut pk = Vec::with_capacity(32 + 1793);
            pk.extend_from_slice(master_ed_pk.as_bytes());
            pk.extend_from_slice(fal_pk_bytes);

            // audit cycle-9: the assembled master SK (Ed25519 half + Falcon SK)
            // must be zeroized on drop — it does not escape this scope (only the
            // base64 `sk_b64` derived from it does).
            let mut sk = zeroize::Zeroizing::new(Vec::with_capacity(32 + 2 + fal_sk_bytes.len()));
            sk.extend_from_slice(&master_sk_bytes[..]);
            sk.extend_from_slice(&(fal_sk_bytes.len() as u16).to_le_bytes());
            sk.extend_from_slice(fal_sk_bytes);

            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk);
            // audit cycle-10: the base64 master SK is just as sensitive as the
            // raw `sk` Vec wrapped above — wrap it too so a freed-heap / swap
            // read can't recover the Ed25519+Falcon master secret.
            let sk_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk[..]));

            (
                ALGO_ED25519_FALCON1024_HYBRID,
                pk,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(fal_sk_bytes.to_vec())),
            )
        }
        SignatureAlgorithm::Falcon512 => {
            // ext: standalone Falcon-512 master. No BIP-39
            // recovery — the master SK is OsRng-derived and `master_seed`
            // plus its 24-word phrase remain populated on the output
            // struct purely for API uniformity, but they DO NOT recover
            // anything. The SOLE recovery medium is `master_falcon.bin`.
            //
            // CLI gates this with `--accept-no-recovery`; library callers
            // are responsible for their own safety.
            use base64::Engine as _;
            use pqcrypto_falcon::falcon512;
            use pqcrypto_traits::sign::PublicKey as _;
            use pqcrypto_traits::sign::SecretKey as _;

            let (fal_pk, fal_sk) = falcon512::keypair();
            let fal_pk_bytes = fal_pk.as_bytes();
            let fal_sk_bytes = fal_sk.as_bytes();
            if fal_pk_bytes.len() != 897 {
                return Err(CreateIdentityError::Internal(format!(
                    "falcon512 create: pubkey size invariant changed \
                     (expected 897, got {})",
                    fal_pk_bytes.len()
                )));
            }

            let pk_bytes = fal_pk_bytes.to_vec();
            let sk_bytes = fal_sk_bytes.to_vec();
            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk_bytes);
            // audit cycle-10: wrap the base64 master SK (see hybrid arms above).
            let sk_b64 =
                Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk_bytes));

            (
                ALGO_FALCON512,
                pk_bytes,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(sk_bytes)),
            )
        }
    };

    // 4. Compute node_id (stable, master-pk-derived; for hybrid this
    // is BLAKE3 over the 929 B hybrid pk so a hybrid identity has a
    // distinct node_id from any Ed25519-only identity that shared
    // the same BIP-39 phrase).
    let node_id = compute_node_id(&master_pubkey_bytes);

    // 5. Load or generate the local instance_id + label.
    let instance_path = default_instance_path(&opts.veil_dir);
    let instance = LocalInstance::load_or_init(&instance_path, &opts.instance_label)?;

    // 6. Generate the first instance's Ed25519 identity_sk. The
    // per-device subkey stays Ed25519 even in hybrid mode — fast
    // sign/verify for the hot path, hybrid PQ protection lives at
    // the master layer (cert_sig is hybrid; rotation re-issues
    // cert_sig under hybrid master).
    //
    // Phase 6 slice 6i — fill the seed bytes inside `SensitiveBytesN<32>`
    // so the entropy material lives in mlocked storage (or the zeroize-
    // only fallback) from the moment OsRng returns.
    let mut identity_sk_seed: SensitiveBytesN<32> = SensitiveBytesN::new();
    OsRng.fill_bytes(identity_sk_seed.as_mut_array());
    let identity_sk = SigningKey::from_bytes(identity_sk_seed.as_array());
    let identity_pk = identity_sk.verifying_key();

    // 7. Master certifies the identity subkey. : device_id is
    // deterministic from the subkey pubkey; the per-key delegation
    // inherits the document's `valid_until_unix` (or the 7-day
    // default, whichever is sooner) and the master re-issues at
    // half-validity via the maintenance loop.
    let device_id = compute_node_id(identity_pk.as_bytes());
    let key_valid_until = opts.valid_until_unix;
    let cert_msg = build_certify(
        &node_id,
        ALGO_ED25519,
        identity_pk.as_bytes(),
        &device_id,
        opts.issued_at_unix,
        key_valid_until,
    );
    let cert_sig_bytes: Vec<u8> = match opts.algo {
        SignatureAlgorithm::Ed25519 => master_sk.sign(&cert_msg).to_bytes().to_vec(),
        SignatureAlgorithm::Ed25519Falcon512Hybrid => veil_crypto::sign_message(
            SignatureAlgorithm::Ed25519Falcon512Hybrid,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| CreateIdentityError::Internal(format!("hybrid cert sign: {e}")))?,
        SignatureAlgorithm::Falcon512 => veil_crypto::sign_message(
            SignatureAlgorithm::Falcon512,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| CreateIdentityError::Internal(format!("falcon512 cert sign: {e}")))?,
        SignatureAlgorithm::Ed25519Falcon1024Hybrid => veil_crypto::sign_message(
            SignatureAlgorithm::Ed25519Falcon1024Hybrid,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| CreateIdentityError::Internal(format!("hybrid-1024 cert sign: {e}")))?,
    };

    let identity_key = IdentityKey {
        algo: ALGO_ED25519,
        pubkey: identity_pk.as_bytes().to_vec(),
        device_id,
        valid_from_unix: opts.issued_at_unix,
        valid_until_unix: key_valid_until,
        master_sig: cert_sig_bytes,
    };

    // 8. Draft the document.
    let mut doc = IdentityDocument {
        node_id,
        master_algo: master_algo_byte,
        master_pubkey: master_pubkey_bytes.clone(),
        issued_at_unix: opts.issued_at_unix,
        valid_until_unix: opts.valid_until_unix,
        sig_key_idx: 0,
        identity_keys: vec![identity_key],
        revoked_devices: Vec::new(),
        document_sig: Vec::new(),
    };

    // 9. Sign the canonical document bytes with the active
    // identity_sk (always Ed25519, fast verify in hot path).
    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = identity_sk.sign(&doc_msg).to_bytes().to_vec();

    // 10. Persist the signed document + device identity_sk so
    // subsequent `rotate` / `show` / runtime-bootstrap flows
    // have a canonical on-disk source of truth. File-mode
    // 0o600 on the identity_sk file.
    let doc_path = opts.veil_dir.join(IDENTITY_DOCUMENT_FILE);
    atomic_write(&doc_path, &doc.encode())?;
    save_identity_sk(&opts.veil_dir, &identity_sk_seed)?;

    // 10b. Hybrid OR standalone Falcon: persist the master Falcon
    // keypair (SK + PK) to master_falcon.bin in framed form. For
    // hybrid this file holds the PQ half (Ed25519 half is BIP-39
    // recoverable); for standalone Falcon it's the WHOLE master
    // and the only recovery medium that exists. SK + PK are
    // bundled because pqcrypto-falcon's SecretKey doesn't expose
    //.public_key.
    let master_falcon_path: Option<PathBuf> = match falcon_master_sk_bytes {
        Some(falcon_sk) => {
            // Hybrid: master_pubkey_bytes = ed_pk(32) || falcon_pk(897);
            // standalone Falcon: master_pubkey_bytes = falcon_pk(897).
            let falcon_pk: &[u8] = match opts.algo {
                SignatureAlgorithm::Ed25519Falcon512Hybrid => &master_pubkey_bytes[32..],
                SignatureAlgorithm::Ed25519Falcon1024Hybrid => &master_pubkey_bytes[32..],
                SignatureAlgorithm::Falcon512 => &master_pubkey_bytes,
                SignatureAlgorithm::Ed25519 => {
                    unreachable!("falcon_master_sk_bytes is None for Ed25519 path")
                }
            };
            save_master_falcon_keypair(&opts.veil_dir, &falcon_sk, falcon_pk)?;
            Some(opts.veil_dir.join(MASTER_FALCON_FILE))
        }
        None => None,
    };

    // 13. Optionally persist the encrypted master file.
    let encrypted_master_path = if let Some(password) = &opts.save_encrypted_with_password {
        let path = opts.veil_dir.join("master.enc");
        match opts.argon2_params_override {
            Some((m, t, p)) => {
                save_master_seed_encrypted_with(&path, &master_seed, password, m, t, p)?;
            }
            None => save_master_seed_encrypted(&path, &master_seed, password)?,
        }
        Some(path)
    } else {
        None
    };

    let identity_sk_path = opts.veil_dir.join("identity_sk.toml");

    Ok(CreateIdentityOutput {
        node_id,
        master_seed_phrase: phrase,
        master_seed,
        document: doc,
        instance,
        identity_sk_path,
        encrypted_master_path,
        supports_device_lifecycle: master_algo_supports_device_lifecycle(master_algo_byte),
        identity_sk_seed,
        master_falcon_path,
    })
}

// d removed the `revoke_identity` flow entirely. Subkey
// revocation no longer exists as a first-class operation; the
// mitigation for compromise is now a short `valid_until_unix` window
// (refresh often, revoke never). Operators that need to retire a
// device drop its `IdentityKey` on the next `rotate_identity` cycle.

// ── Restore flow ────────────────────────────────────────────────

/// Options controlling a `restore_identity` call — the device
/// already has the 32-byte master seed (recovered from BIP-39 or
/// decrypted from `master.enc`) and wants to bring up a fresh
/// per-device `identity_sk` under that seed's identity.
#[derive(Debug)]
/// What a restore knows the identity's master by.
///
/// Not one field with two meanings, because the two media do not carry the
/// same thing and only one of them can be written back to `master.enc`.
#[derive(Clone)]
pub enum MasterRecovery {
    /// The 32-byte BIP-39 master seed: what the words reproduce, and what
    /// `create_identity` minted. Everything downstream can be derived from it,
    /// including the copy `save_encrypted_with_password` writes.
    Seed(Zeroizing<[u8; MASTER_SEED_LEN]>),

    /// The master's Ed25519 SECRET KEY, for a medium that carries the key
    /// rather than the words behind it.
    ///
    /// A sovereign credential stores `derive_master_sk_ed25519(seed)`, and that
    /// derivation is one-way: a recovery CERTIFICATE can hand over this and can
    /// never hand over the seed. Restoring from one therefore reproduces the
    /// identity exactly — same master, same `node_id` — while being unable to
    /// re-create `master.enc`, which is why asking for both is refused rather
    /// than quietly writing a file that would not open the identity.
    Ed25519SecretKey(Zeroizing<[u8; 32]>),
}

impl MasterRecovery {
    /// The master's Ed25519 secret key, however this restore came to know it.
    #[must_use]
    pub fn ed25519_secret_key(&self) -> Zeroizing<[u8; 32]> {
        match self {
            Self::Seed(seed) => derive_master_sk_ed25519(seed),
            Self::Ed25519SecretKey(sk) => sk.clone(),
        }
    }

    /// The BIP-39 seed, when there is one. `None` for a credential-carried
    /// master — see the variant's own note.
    #[must_use]
    pub fn seed(&self) -> Option<&Zeroizing<[u8; MASTER_SEED_LEN]>> {
        match self {
            Self::Seed(seed) => Some(seed),
            Self::Ed25519SecretKey(_) => None,
        }
    }
}

pub struct RestoreIdentityOptions {
    /// Directory where per-identity state is persisted (created
    /// if missing).
    pub veil_dir: PathBuf,

    /// What this restore knows the master by.
    ///
    /// Two media, and they are not interchangeable — see [`MasterRecovery`].
    pub master: MasterRecovery,

    /// If `Some`, re-save the master seed to `master.enc` under
    /// this password (typical when the recovery medium was the
    /// BIP-39 phrase and the user wants a convenience file too).
    ///
    /// Audit L-15: `Zeroizing` so the in-flight password copy is wiped on drop
    /// — the FFI `_zeroize_with_password` path moves its owned copy in here, and
    /// a plain `Vec<u8>` would otherwise leave the plaintext in freed heap.
    pub save_encrypted_with_password: Option<Zeroizing<Vec<u8>>>,

    /// Test-only override of Argon2id parameters; production
    /// leaves this `None`.
    pub argon2_params_override: Option<(u32, u32, u32)>,

    /// Human-readable label for this device's first instance on
    /// the fresh machine.
    pub instance_label: String,

    /// Retained for API stability — `restore_identity` dropped the
    /// document-level PoW, so this value is currently unused (mirrors
    /// `CreateIdentityOptions::pow_difficulty`). (audit cycle-3: the doc was
    /// misleadingly "the new document must satisfy".)
    pub pow_difficulty: u32,

    /// Now, in Unix seconds — used as `issued_at`.
    pub now_unix: u64,

    /// New document's `valid_until_unix`. Window capped at
    /// `MAX_FRESHNESS_WINDOW_SECS` (30 days).
    pub valid_until_unix: u64,

    /// master-key algorithm. `Ed25519` (default) restores
    /// the classical-only flow; `Ed25519Falcon512Hybrid` restores a
    /// hybrid identity and REQUIRES `master_falcon_sk_bytes` to be set
    /// (this is the SOLE copy of the post-quantum master half — BIP-39
    /// alone cannot recover it). Caller is expected to have read the
    /// preserved `master_falcon.bin` from a backup medium and pass its
    /// contents through. `Falcon512` standalone is rejected (mirrors
    /// `create_identity`).
    pub algo: veil_types::SignatureAlgorithm,

    /// framed Falcon-512 master keypair bundle (SK + PK)
    /// loaded from the caller's preserved `master_falcon.bin` — see
    /// [`MASTER_FALCON_FILE`] for the wire layout. Required when
    /// `algo == Ed25519Falcon512Hybrid`; ignored otherwise. Missing
    /// on a hybrid restore surfaces as `MissingFalconMaster` — the
    /// caller MUST forward that error to the operator, since silently
    /// degrading to Ed25519-only would change the node_id and lose
    /// name-claim continuity. Tests can also pass this bundle
    /// in-memory without touching disk.
    pub master_falcon_keypair_bytes: Option<Vec<u8>>,

    /// This device's signing seed, when the caller already has one.
    ///
    /// A restore GENERATES a random device key and names it in the document.
    /// That is one key too many on any host that already runs a node: the node
    /// boots on its own mined key, signs with it, and is known to the network
    /// by it — while the document vouches for a different key entirely. Every
    /// signature the device makes then fails its own author binding, and the
    /// symptoms are silent: the message is stored, filtered out of every read
    /// and skipped by every send, with nothing anywhere saying why.
    ///
    /// Passing the node's own key here collapses the two into one, so "this
    /// device" stops meaning two different things. `None` keeps the previous
    /// behaviour for callers that have no node key to offer.
    pub device_sk_seed: Option<Zeroizing<[u8; 32]>>,
}

/// Successful restoration result. The returned `document` is the
/// caller's **newly-minted** replacement — the previous network
/// `IdentityDocument` (if one exists on the DHT) must be republished
/// by the caller OR superseded by version-monotonicity once the
/// restored device publishes.
#[derive(Debug)]
pub struct RestoreIdentityOutput {
    /// Stable identity address (matches what `create_identity`
    /// originally produced, because the master_seed is the same).
    pub node_id: [u8; 32],
    /// Signed, PoW-mined IdentityDocument. First-key restoration
    /// returns a single-key document — any other devices'
    /// `identity_keys` entries must be recovered separately (e.g.
    /// by fetching the latest on-DHT document, merging the old
    /// subkeys, and calling `rotate_identity` on the restored
    /// device).
    pub document: IdentityDocument,
    /// Local per-device instance state (loaded-or-initialised).
    pub instance: LocalInstance,
    /// Freshly-generated device identity_sk seed. Caller persists
    /// per their key-storage policy.  Phase 6 slice 6i — backed by
    /// `SensitiveBytesN<32>` (see `CreateIdentityOutput.identity_sk_seed`
    /// for the threat-model rationale).
    pub identity_sk_seed: SensitiveBytesN<32>,
    /// Path to the optional encrypted master file written by this
    /// call. `None` if `save_encrypted_with_password` was `None`.
    pub encrypted_master_path: Option<PathBuf>,

    /// when `algo == Ed25519Falcon512Hybrid`, path to the
    /// re-saved `master_falcon.bin` (the function persists the
    /// caller-supplied Falcon SK into the new veil_dir with mode
    /// 0o600). `None` for the classical Ed25519 path.
    pub master_falcon_path: Option<PathBuf>,
}

#[derive(Debug, thiserror::Error)]
pub enum RestoreIdentityError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("publication time: {0}")]
    PublicationTime(#[from] PublicationTimeError),
    #[error("restored identity document: {0}")]
    InvalidDocument(#[from] crate::verify::VerifyError),
    #[error(
        "this master was recovered from a credential, which carries the \
         Ed25519 KEY and not the BIP-39 seed behind it — there is nothing to \
         write to master.enc. Restore without a password, or restore from the \
         phrase if you want that file."
    )]
    NoSeedToSave,
    #[error("instance state: {0}")]
    Instance(#[from] crate::instance::InstanceFileError),
    #[error("master file: {0}")]
    MasterFile(#[from] crate::master_file::MasterFileError),
    #[error(
        "valid_until_unix − now_unix = {secs}s exceeds \
         MAX_FRESHNESS_WINDOW_SECS ({MAX_FRESHNESS_WINDOW_SECS}s)"
    )]
    FreshnessWindowTooLong { secs: u64 },
    #[error(
        "hybrid restore: master_falcon_sk_bytes missing — Ed25519 half \
         can be recovered from BIP-39 alone but the Falcon-512 half \
         requires the preserved master_falcon.bin contents"
    )]
    MissingFalconMaster,
    #[error("internal: {0}")]
    Internal(String),
}

/// Restore an existing identity on a fresh device given the
/// recovered master seed. Produces a **new** device-local
/// identity_sk — the caller's on-disk state is overwritten with
/// a fresh signed document.
///
/// Typical flow (via CLI):
///
/// 1. User runs `veil-cli identity restore --phrase-file
/// words.txt` on a blank machine.
/// 2. CLI reads BIP-39 phrase → decodes to master_seed.
/// 3. This function bootstraps the device under that seed.
/// 4. User's `node_id`, name registration, reputation all
///    survive — they're anchored to `master_pubkey`, not any
///    per-device subkey.
pub fn restore_identity(
    opts: RestoreIdentityOptions,
) -> Result<RestoreIdentityOutput, RestoreIdentityError> {
    restore_identity_inner(opts, None)
}

/// Issue the first device delegation using a verified publication interval.
/// The lower bound anchors issuance and the lifetime cap. The finished
/// document must cover the entire current interval before it is saved.
pub fn restore_identity_at_publication_time(
    opts: RestoreIdentityOptions,
    time: &VerifiedPublicationTime,
    validity_secs: u64,
) -> Result<RestoreIdentityOutput, RestoreIdentityError> {
    issue_at_interval(opts, &|| time.current_interval(), validity_secs)
}

/// Only a master signing a fresh document may use this one-shot evidence.
/// Existing credentials are never checked or renewed with a single reply.
pub fn issue_initial_identity(
    opts: RestoreIdentityOptions,
    time: crate::publication_time_transport::InitialIssuanceTime,
    validity_secs: u64,
) -> Result<RestoreIdentityOutput, RestoreIdentityError> {
    if opts.veil_dir.try_exists()?
        && std::fs::read_dir(&opts.veil_dir)?
            .next()
            .transpose()?
            .is_some()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "initial issuance requires an empty directory",
        )
        .into());
    }
    let marker_path = opts.veil_dir.join(INITIAL_MAILBOX_FILE);
    let output = issue_at_interval(opts, &|| time.interval(), validity_secs)?;
    if time.single_reply() {
        let marker = mailbox_marker(output.identity_sk_seed.as_array(), &output.document);
        atomic_write(&marker_path, marker.as_bytes())?;
    }
    Ok(output)
}

/// Device-local authorization to derive a genesis mailbox key for this exact
/// initial document. No date from a single issuer becomes a rotation number.
pub const INITIAL_MAILBOX_FILE: &str = "initial-mailbox-v1";

fn mailbox_marker(seed: &[u8; 32], doc: &IdentityDocument) -> blake3::Hash {
    let key = Zeroizing::new(blake3::derive_key(
        "veil/initial mailbox authorization/v1",
        seed,
    ));
    blake3::keyed_hash(&key, &doc.encode())
}

pub fn initial_mailbox_marker(dir: &Path) -> Option<[u8; 32]> {
    let path = dir.join(INITIAL_MAILBOX_FILE);
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() != 32 {
        return None;
    }
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut bytes = [0; 32];
    file.read_exact(&mut bytes).ok()?;
    if file.read(&mut [0]).ok()? != 0 {
        return None;
    }
    let marker = blake3::Hash::from_bytes(bytes);
    let seed = load_identity_sk(dir).ok()?;
    let identity = crate::sovereign::SovereignIdentity::load_from_dir(dir).ok()?;
    (marker == mailbox_marker(seed.as_array(), &identity.document)).then(|| *marker.as_bytes())
}

type IssueClock<'a> =
    dyn Fn() -> Result<crate::publication_time::PublicationTimeInterval, PublicationTimeError> + 'a;

fn issue_at_interval(
    mut opts: RestoreIdentityOptions,
    time: &IssueClock<'_>,
    validity_secs: u64,
) -> Result<RestoreIdentityOutput, RestoreIdentityError> {
    opts.now_unix = time()?.earliest_unix;
    opts.valid_until_unix = opts
        .now_unix
        .checked_add(validity_secs)
        .ok_or(PublicationTimeError::CalendarRange)?;
    restore_identity_inner(opts, Some(time))
}

fn restore_identity_inner(
    opts: RestoreIdentityOptions,
    time: Option<&IssueClock<'_>>,
) -> Result<RestoreIdentityOutput, RestoreIdentityError> {
    let window = opts.valid_until_unix.saturating_sub(opts.now_unix);
    if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
        return Err(RestoreIdentityError::FreshnessWindowTooLong { secs: window });
    }

    // "Write master.enc from a master that has no seed" is inadmissible, and
    // it is knowable from the ARGUMENTS — no file has to be touched to find
    // out. It used to be discovered at the last step, after the document, the
    // device key and the Falcon material had all been written: the caller got
    // an error and the directory got a half-restored identity, which is the
    // one state a restore must never leave behind (report27 V13). Every check
    // that can be made before the directory is touched is made here.
    if opts.save_encrypted_with_password.is_some() && opts.master.seed().is_none() {
        return Err(RestoreIdentityError::NoSeedToSave);
    }

    use veil_types::SignatureAlgorithm;

    // Derive the Ed25519 master half (always — present in both
    // classical and hybrid paths, recoverable from BIP-39).
    // Standalone Falcon-512 doesn't use it (master_seed is informational
    // only) but we still derive for structural simplicity.
    let master_sk_bytes = opts.master.ed25519_secret_key();
    let master_sk = SigningKey::from_bytes(&master_sk_bytes);
    let master_ed_pk = master_sk.verifying_key();

    // Hybrid path: rebuild the canonical 929 B hybrid pubkey + base64
    // SK encoding from the operator-supplied Falcon SK (loaded from the
    // preserved master_falcon.bin) so cert signing goes through the
    // canonical hybrid `sign_message`. Mirrors the composition in
    // `create_identity`.
    let (
        master_algo_byte,
        master_pubkey_bytes,
        master_pk_b64,
        master_sk_b64,
        falcon_master_sk_to_persist,
    ) = match opts.algo {
        SignatureAlgorithm::Ed25519 => (
            ALGO_ED25519,
            master_ed_pk.as_bytes().to_vec(),
            String::new(),
            Zeroizing::new(String::new()),
            None,
        ),
        SignatureAlgorithm::Ed25519Falcon512Hybrid => {
            use base64::Engine as _;

            let bundle_bytes = opts
                .master_falcon_keypair_bytes
                .as_deref()
                .ok_or(RestoreIdentityError::MissingFalconMaster)?;
            let (falcon_sk, falcon_pk) =
                parse_master_falcon_keypair(bundle_bytes).map_err(|e| {
                    RestoreIdentityError::Internal(format!(
                        "hybrid restore: master_falcon bundle parse failed: {e}"
                    ))
                })?;
            if falcon_pk.len() != 897 {
                return Err(RestoreIdentityError::Internal(format!(
                    "hybrid restore: Falcon-512 PK length invariant changed \
                     (expected 897, got {})",
                    falcon_pk.len()
                )));
            }

            let mut pk = Vec::with_capacity(32 + 897);
            pk.extend_from_slice(master_ed_pk.as_bytes());
            pk.extend_from_slice(&falcon_pk);

            // audit cycle-9: zeroize the assembled master SK on drop (does not
            // escape this scope; only the derived base64 `sk_b64` does).
            let mut sk = zeroize::Zeroizing::new(Vec::with_capacity(32 + 2 + falcon_sk.len()));
            sk.extend_from_slice(&master_sk_bytes[..]);
            sk.extend_from_slice(&(falcon_sk.len() as u16).to_le_bytes());
            sk.extend_from_slice(&falcon_sk);

            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk);
            // audit cycle-10: the base64 master SK is just as sensitive as the
            // raw `sk` Vec wrapped above — wrap it too so a freed-heap / swap
            // read can't recover the Ed25519+Falcon master secret.
            let sk_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk[..]));

            (
                ALGO_ED25519_FALCON512_HYBRID,
                pk,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(falcon_sk)),
            )
        }
        SignatureAlgorithm::Ed25519Falcon1024Hybrid => {
            // Phase 10 follow-up: Falcon-1024 hybrid restore.  Mirrors
            // the 512-hybrid path with the larger Falcon suite.  The
            // BIP-39 phrase reconstructs the Ed25519 half; the
            // Falcon-1024 SK + PK come from a previously-backed
            // `master_falcon.bin` bundle supplied via
            // `opts.master_falcon_keypair_bytes`.
            use base64::Engine as _;

            let bundle_bytes = opts
                .master_falcon_keypair_bytes
                .as_deref()
                .ok_or(RestoreIdentityError::MissingFalconMaster)?;
            let (falcon_sk, falcon_pk) =
                parse_master_falcon_keypair(bundle_bytes).map_err(|e| {
                    RestoreIdentityError::Internal(format!(
                        "hybrid-1024 restore: master_falcon bundle parse failed: {e}"
                    ))
                })?;
            if falcon_pk.len() != 1793 {
                return Err(RestoreIdentityError::Internal(format!(
                    "hybrid-1024 restore: Falcon-1024 PK length invariant changed \
                     (expected 1793, got {})",
                    falcon_pk.len()
                )));
            }

            let mut pk = Vec::with_capacity(32 + 1793);
            pk.extend_from_slice(master_ed_pk.as_bytes());
            pk.extend_from_slice(&falcon_pk);

            // audit cycle-9: zeroize the assembled master SK on drop (does not
            // escape this scope; only the derived base64 `sk_b64` does).
            let mut sk = zeroize::Zeroizing::new(Vec::with_capacity(32 + 2 + falcon_sk.len()));
            sk.extend_from_slice(&master_sk_bytes[..]);
            sk.extend_from_slice(&(falcon_sk.len() as u16).to_le_bytes());
            sk.extend_from_slice(&falcon_sk);

            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk);
            // audit cycle-10: the base64 master SK is just as sensitive as the
            // raw `sk` Vec wrapped above — wrap it too so a freed-heap / swap
            // read can't recover the Ed25519+Falcon master secret.
            let sk_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk[..]));

            (
                ALGO_ED25519_FALCON1024_HYBRID,
                pk,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(falcon_sk)),
            )
        }
        SignatureAlgorithm::Falcon512 => {
            // Standalone Falcon-512 restore: BIP-39 phrase / master_seed
            // is irrelevant — the bundle is the SOLE recovery medium.
            // Library still requires opts.master_seed to be supplied for
            // API uniformity; callers with no preserved seed pass a dummy
            // zero-seed (CLI does this when --phrase-file is omitted).
            use base64::Engine as _;

            let bundle_bytes = opts
                .master_falcon_keypair_bytes
                .as_deref()
                .ok_or(RestoreIdentityError::MissingFalconMaster)?;
            let (falcon_sk, falcon_pk) =
                parse_master_falcon_keypair(bundle_bytes).map_err(|e| {
                    RestoreIdentityError::Internal(format!(
                        "falcon512 restore: master_falcon bundle parse failed: {e}"
                    ))
                })?;
            if falcon_pk.len() != 897 {
                return Err(RestoreIdentityError::Internal(format!(
                    "falcon512 restore: Falcon-512 PK length invariant changed \
                     (expected 897, got {})",
                    falcon_pk.len()
                )));
            }

            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&falcon_pk);
            // audit cycle-10: wrap the base64 master SK (see hybrid arms above).
            let sk_b64 =
                Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&falcon_sk));

            (
                ALGO_FALCON512,
                falcon_pk,
                pk_b64,
                sk_b64,
                Some(Zeroizing::new(falcon_sk)),
            )
        }
    };

    let node_id = compute_node_id(&master_pubkey_bytes);

    // Fresh per-device identity_sk (always Ed25519).
    // Phase 6 slice 6i — mlocked storage from the OsRng output forward.
    let mut identity_sk_seed: SensitiveBytesN<32> = SensitiveBytesN::new();
    match &opts.device_sk_seed {
        // The host's node key, so the document names the key this device
        // actually signs and handshakes with. See `device_sk_seed`.
        Some(seed) => identity_sk_seed.as_mut_array().copy_from_slice(&seed[..]),
        None => OsRng.fill_bytes(identity_sk_seed.as_mut_array()),
    }
    let identity_sk = SigningKey::from_bytes(identity_sk_seed.as_array());
    let identity_pk = identity_sk.verifying_key();

    // Master certifies it (deterministic device_id +
    // explicit valid_until on the delegation).
    let device_id = compute_node_id(identity_pk.as_bytes());
    let cert_msg = build_certify(
        &node_id,
        ALGO_ED25519,
        identity_pk.as_bytes(),
        &device_id,
        opts.now_unix,
        opts.valid_until_unix,
    );
    let cert_sig_bytes: Vec<u8> = match opts.algo {
        SignatureAlgorithm::Ed25519 => master_sk.sign(&cert_msg).to_bytes().to_vec(),
        SignatureAlgorithm::Ed25519Falcon512Hybrid => veil_crypto::sign_message(
            SignatureAlgorithm::Ed25519Falcon512Hybrid,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| RestoreIdentityError::Internal(format!("hybrid restore cert sign: {e}")))?,
        SignatureAlgorithm::Falcon512 => veil_crypto::sign_message(
            SignatureAlgorithm::Falcon512,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| RestoreIdentityError::Internal(format!("falcon512 restore cert sign: {e}")))?,
        SignatureAlgorithm::Ed25519Falcon1024Hybrid => veil_crypto::sign_message(
            SignatureAlgorithm::Ed25519Falcon1024Hybrid,
            &master_pk_b64,
            &master_sk_b64,
            &cert_msg,
        )
        .map_err(|e| {
            RestoreIdentityError::Internal(format!("hybrid-1024 restore cert sign: {e}"))
        })?,
    };

    let identity_key = IdentityKey {
        algo: ALGO_ED25519,
        pubkey: identity_pk.as_bytes().to_vec(),
        device_id,
        valid_from_unix: opts.now_unix,
        valid_until_unix: opts.valid_until_unix,
        master_sig: cert_sig_bytes,
    };

    let mut doc = IdentityDocument {
        node_id,
        master_algo: master_algo_byte,
        master_pubkey: master_pubkey_bytes.clone(),
        issued_at_unix: opts.now_unix,
        valid_until_unix: opts.valid_until_unix,
        sig_key_idx: 0,
        identity_keys: vec![identity_key],
        revoked_devices: Vec::new(),
        document_sig: Vec::new(),
    };

    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = identity_sk.sign(&doc_msg).to_bytes().to_vec();

    if let Some(time) = time {
        crate::verify::verify_identity_document_in_interval(&doc, time()?)?;
    }

    std::fs::create_dir_all(&opts.veil_dir)?;
    let instance_path = default_instance_path(&opts.veil_dir);
    let instance = LocalInstance::load_or_init(&instance_path, &opts.instance_label)?;

    let doc_path = opts.veil_dir.join(IDENTITY_DOCUMENT_FILE);
    atomic_write(&doc_path, &doc.encode())?;
    save_identity_sk(&opts.veil_dir, &identity_sk_seed)?;

    // Hybrid OR standalone Falcon: re-persist the master Falcon
    // keypair in the new veil_dir. Hybrid: PK lives at
    // master_pubkey_bytes[32..] (after the Ed25519 prefix); standalone:
    // master_pubkey_bytes IS the falcon_pk (897 B total).
    let master_falcon_path: Option<PathBuf> = match falcon_master_sk_to_persist {
        Some(falcon_sk) => {
            let falcon_pk: &[u8] = match opts.algo {
                SignatureAlgorithm::Ed25519Falcon512Hybrid => &master_pubkey_bytes[32..],
                SignatureAlgorithm::Ed25519Falcon1024Hybrid => &master_pubkey_bytes[32..],
                SignatureAlgorithm::Falcon512 => &master_pubkey_bytes,
                SignatureAlgorithm::Ed25519 => {
                    unreachable!("falcon_master_sk_to_persist is None for Ed25519 path")
                }
            };
            save_master_falcon_keypair(&opts.veil_dir, &falcon_sk, falcon_pk)?;
            Some(opts.veil_dir.join(MASTER_FALCON_FILE))
        }
        None => None,
    };

    let encrypted_master_path = if let Some(pw) = &opts.save_encrypted_with_password {
        // `master.enc` holds the SEED, and a credential-carried master has
        // none. Refused rather than written from something else: a master.enc
        // that does not reproduce this identity is worse than no master.enc,
        // because it is the file its owner would reach for.
        // Already refused at the top, before anything was written — this is
        // the binding, and a second guard on the same fact.
        let Some(seed) = opts.master.seed() else {
            return Err(RestoreIdentityError::NoSeedToSave);
        };
        let path = opts.veil_dir.join("master.enc");
        match opts.argon2_params_override {
            Some((m, t, p)) => {
                save_master_seed_encrypted_with(&path, seed, pw, m, t, p)?;
            }
            None => save_master_seed_encrypted(&path, seed, pw)?,
        }
        Some(path)
    } else {
        None
    };

    Ok(RestoreIdentityOutput {
        node_id,
        document: doc,
        instance,
        identity_sk_seed,
        master_falcon_path,
        encrypted_master_path,
    })
}

// ── Rotate flow ─────────────────────────────────────────────────

/// Options controlling a `rotate_identity` call.
//
// Manual `Debug` (NOT derived): `master_seed` is a recovery secret (diff-audit
// defect M7). Redact it; a derived Debug would print the raw seed.
pub struct RotateIdentityOptions {
    /// Directory containing the existing identity state.
    pub veil_dir: PathBuf,

    /// 32-byte master seed the caller has already recovered
    /// (typically via BIP-39 prompt, encrypted-file decrypt, or
    /// hardware-backed unwrap). This function derives `master_sk`
    /// from it and discards the result when the rotation completes.
    pub master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,

    /// Unix seconds at rotation time.
    pub now_unix: u64,

    /// Unix seconds the new document's freshness window ends.
    /// Capped at `now_unix + MAX_FRESHNESS_WINDOW_SECS`.
    pub valid_until_unix: u64,
}

impl std::fmt::Debug for RotateIdentityOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateIdentityOptions")
            .field("veil_dir", &self.veil_dir)
            .field("master_seed", &"<redacted>")
            .field("now_unix", &self.now_unix)
            .field("valid_until_unix", &self.valid_until_unix)
            .finish()
    }
}

/// Result of a successful `rotate_identity` call.
#[derive(Debug)]
pub struct RotateIdentityOutput {
    /// The newly-signed, PoW-mined IdentityDocument ready for
    /// publication.
    pub document: IdentityDocument,
    /// Index in `document.identity_keys` of the new active subkey.
    pub new_identity_key_idx: u16,
    /// Index (before the rotation) of the previously-active
    /// subkey. `0` on the first rotation.
    pub old_identity_key_idx: u16,
    /// The fresh Ed25519 secret for this device — caller persists
    /// per their key-storage policy.  Phase 6 slice 6i — backed by
    /// `SensitiveBytesN<32>`.
    pub new_identity_sk_seed: SensitiveBytesN<32>,
    /// Local time of the rotation (copied from `opts.now_unix`).
    pub rotated_at_unix: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum RotateIdentityError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "master_seed does not match the existing identity: computed \
         node_id {computed:?} but document carries {doc:?}"
    )]
    MasterSeedMismatch { computed: [u8; 32], doc: [u8; 32] },
    #[error("document malformed on disk: {0}")]
    DocumentMalformed(String),
    #[error("instance state: {0}")]
    Instance(#[from] crate::instance::InstanceFileError),
    #[error(
        "valid_until_unix − now_unix = {secs}s exceeds \
         MAX_FRESHNESS_WINDOW_SECS ({MAX_FRESHNESS_WINDOW_SECS}s)"
    )]
    FreshnessWindowTooLong { secs: u64 },
    #[error(
        "cannot rotate: MAX_IDENTITY_KEYS ({cap}) would be exceeded \
         (current = {current})"
    )]
    IdentityKeysFull { current: usize, cap: usize },
    #[error(
        "master_falcon.bin missing or unreadable — required to certify a new \
         subkey under a hybrid/Falcon master"
    )]
    MissingFalconMaster,
    #[error("hybrid master cert signing failed: {0}")]
    HybridCertSign(String),
    #[error("rotation not supported for master algo byte {0}")]
    UnsupportedMasterAlgo(u8),
}

/// Rotate the device's active `identity_sk` on an existing
/// sovereign identity. See module doc for the full step list;
/// succeeds only if the supplied `master_seed` matches the
/// identity recorded in `veil_dir/identity_document.bin`.
///
/// The rotation is **additive**: a fresh subkey is appended
/// `sig_key_idx` advances to it, old subkey stays valid until its
/// natural expiry. dropped the `revoke_current` flag
/// alongside the in-band revocation flow.
///
/// This helper does NOT publish the updated document — caller is
/// responsible for the DHT put. It DOES persist the new signed
/// document to `veil_dir/identity_document.bin` atomically.
pub fn rotate_identity(
    opts: RotateIdentityOptions,
) -> Result<RotateIdentityOutput, RotateIdentityError> {
    use veil_proto::identity_document::MAX_IDENTITY_KEYS;
    use veil_types::SignatureAlgorithm;

    // 0. Validate freshness window.
    let window = opts.valid_until_unix.saturating_sub(opts.now_unix);
    if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
        return Err(RotateIdentityError::FreshnessWindowTooLong { secs: window });
    }

    // 1. Load existing document + instance.
    let doc_path = opts.veil_dir.join(IDENTITY_DOCUMENT_FILE);
    let doc_bytes = std::fs::read(&doc_path)?;
    let mut doc = IdentityDocument::decode(&doc_bytes)
        .map_err(|e| RotateIdentityError::DocumentMalformed(e.to_string()))?;

    // The on-disk LocalInstance is still kept for backwards-compat
    // routing, but derives `device_id` deterministically
    // from the new subkey pubkey rather than reading an instance
    // tag from disk. We still need to ensure the file exists so
    // subsequent `load_from_dir` calls succeed.
    let instance_path = default_instance_path(&opts.veil_dir);
    let _instance = LocalInstance::load(&instance_path)?;

    // 2. Verify master_seed matches AND reconstruct the master key material
    //    needed to certify the new subkey.
    //
    //    The BIP-39 master_seed yields only the Ed25519 half.  For a hybrid
    //    identity the node_id binds the FULL master pubkey (ed_pk||falcon_pk)
    //    and the subkey cert must carry a HYBRID signature (mirroring
    //    create_identity).  The previous implementation derived only the
    //    Ed25519 half and signed the cert Ed25519-only, which broke hybrid
    //    rotation two ways: compute_node_id(ed_pk) never equals doc.node_id
    //    for a hybrid doc (every hybrid rotate failed MasterSeedMismatch
    //    before signing), and even past that the Ed25519-only cert would fail
    //    hybrid verification.  Reload the Falcon master half from
    //    master_falcon.bin (persisted by create/restore in veil_dir) and
    //    rebuild the exact pk/sk framing the hybrid signer expects.
    let master_ed_sk_bytes = derive_master_sk_ed25519(&opts.master_seed);
    let master_ed_sk = SigningKey::from_bytes(&master_ed_sk_bytes);
    let master_ed_pk = master_ed_sk.verifying_key();

    let (master_algo, master_pubkey_bytes, master_pk_b64, master_sk_b64) = match doc.master_algo {
        ALGO_ED25519 => (
            SignatureAlgorithm::Ed25519,
            master_ed_pk.as_bytes().to_vec(),
            String::new(),
            Zeroizing::new(String::new()),
        ),
        ALGO_ED25519_FALCON512_HYBRID | ALGO_ED25519_FALCON1024_HYBRID => {
            use base64::Engine as _;
            let (algo, expected_falcon_pk_len) = if doc.master_algo == ALGO_ED25519_FALCON512_HYBRID
            {
                (SignatureAlgorithm::Ed25519Falcon512Hybrid, 897usize)
            } else {
                (SignatureAlgorithm::Ed25519Falcon1024Hybrid, 1793usize)
            };
            let (falcon_sk, falcon_pk) = load_master_falcon_keypair(&opts.veil_dir)
                .map_err(|_| RotateIdentityError::MissingFalconMaster)?;
            if falcon_pk.len() != expected_falcon_pk_len {
                return Err(RotateIdentityError::DocumentMalformed(format!(
                    "master_falcon.bin Falcon PK length {} != expected {expected_falcon_pk_len} \
                     for master algo {}",
                    falcon_pk.len(),
                    doc.master_algo
                )));
            }
            // pk = ed_pk(32) || falcon_pk; sk = ed_sk(32) || u16-LE len || falcon_sk
            // (identical framing to create_identity / restore_identity).
            let mut pk = Vec::with_capacity(32 + falcon_pk.len());
            pk.extend_from_slice(master_ed_pk.as_bytes());
            pk.extend_from_slice(&falcon_pk);
            // audit cycle-9: zeroize the assembled master SK on drop (does not
            // escape this scope; only the derived base64 `sk_b64` does).
            let mut sk = zeroize::Zeroizing::new(Vec::with_capacity(32 + 2 + falcon_sk.len()));
            sk.extend_from_slice(&master_ed_sk_bytes[..]);
            sk.extend_from_slice(&(falcon_sk.len() as u16).to_le_bytes());
            sk.extend_from_slice(&falcon_sk);
            let pk_b64 = base64::engine::general_purpose::STANDARD.encode(&pk);
            // audit cycle-10: the base64 master SK is just as sensitive as the
            // raw `sk` Vec wrapped above — wrap it too so a freed-heap / swap
            // read can't recover the Ed25519+Falcon master secret.
            let sk_b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&sk[..]));
            (algo, pk, pk_b64, sk_b64)
        }
        other => return Err(RotateIdentityError::UnsupportedMasterAlgo(other)),
    };

    let computed_id = compute_node_id(&master_pubkey_bytes);
    if computed_id != doc.node_id {
        return Err(RotateIdentityError::MasterSeedMismatch {
            computed: computed_id,
            doc: doc.node_id,
        });
    }

    // 3. Cap check.
    if doc.identity_keys.len() >= MAX_IDENTITY_KEYS {
        return Err(RotateIdentityError::IdentityKeysFull {
            current: doc.identity_keys.len(),
            cap: MAX_IDENTITY_KEYS,
        });
    }

    let old_identity_key_idx = doc.sig_key_idx;

    // 4. Generate fresh identity_sk for this device.
    // Phase 6 slice 6i — fresh entropy lands in mlocked storage.
    let mut new_sk_seed: SensitiveBytesN<32> = SensitiveBytesN::new();
    OsRng.fill_bytes(new_sk_seed.as_mut_array());
    let new_identity_sk = SigningKey::from_bytes(new_sk_seed.as_array());
    let new_identity_pk = new_identity_sk.verifying_key();

    // 5. Master certifies the new subkey. : deterministic
    // device_id from the new pubkey + per-key valid_until window.
    let new_device_id = compute_node_id(new_identity_pk.as_bytes());
    let cert_msg = build_certify(
        &doc.node_id,
        ALGO_ED25519,
        new_identity_pk.as_bytes(),
        &new_device_id,
        opts.now_unix,
        opts.valid_until_unix,
    );
    // Certify the new subkey with the master keypair.  Hybrid masters MUST
    // produce a hybrid signature (both Ed25519 and Falcon halves), matching
    // what create_identity emits and what the verifier expects given
    // doc.master_algo — an Ed25519-only cert here would fail hybrid verify.
    let cert_sig_bytes: Vec<u8> = match master_algo {
        SignatureAlgorithm::Ed25519 => master_ed_sk.sign(&cert_msg).to_bytes().to_vec(),
        SignatureAlgorithm::Ed25519Falcon512Hybrid
        | SignatureAlgorithm::Ed25519Falcon1024Hybrid => {
            veil_crypto::sign_message(master_algo, &master_pk_b64, &master_sk_b64, &cert_msg)
                .map_err(|e| RotateIdentityError::HybridCertSign(e.to_string()))?
        }
        // master_algo is constrained to the three arms above by the match on
        // doc.master_algo; standalone Falcon-512 never reaches rotation.
        SignatureAlgorithm::Falcon512 => {
            return Err(RotateIdentityError::UnsupportedMasterAlgo(doc.master_algo));
        }
    };
    doc.identity_keys.push(IdentityKey {
        algo: ALGO_ED25519,
        pubkey: new_identity_pk.as_bytes().to_vec(),
        device_id: new_device_id,
        valid_from_unix: opts.now_unix,
        valid_until_unix: opts.valid_until_unix,
        master_sig: cert_sig_bytes,
    });
    let new_identity_key_idx = (doc.identity_keys.len() - 1) as u16;

    // 6. Bump document-level fields.
    doc.issued_at_unix = opts.now_unix;
    doc.valid_until_unix = opts.valid_until_unix;
    doc.sig_key_idx = new_identity_key_idx;

    // 7. Sign document with the new identity_sk.
    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = new_identity_sk.sign(&doc_msg).to_bytes().to_vec();

    // 8. Persist atomically + save new device identity_sk.
    atomic_write(&doc_path, &doc.encode())?;
    save_identity_sk(&opts.veil_dir, &new_sk_seed).map_err(RotateIdentityError::Io)?;

    Ok(RotateIdentityOutput {
        document: doc,
        new_identity_key_idx,
        old_identity_key_idx,
        new_identity_sk_seed: new_sk_seed,
        rotated_at_unix: opts.now_unix,
    })
}

// ── Standalone-mode flow ────────────────────────────────────────

/// Build a degenerate ("standalone") `IdentityDocument` from a single
/// device keypair. In standalone mode the device IS the master:
/// `master_pubkey == device_pubkey`, `node_id == device_id ==
/// BLAKE3(device_pubkey)`, and the lone `IdentityKey` carries a
/// self-signed delegation.
///
/// This is the default UX for single-device users (phone-only
/// laptop-only) — no master-key ceremony, no BIP-39 phrase, no
/// `master.enc` file. The caller supplies the device signing key
/// (typically the same Ed25519 keypair the runtime uses for the
/// session-layer handshake from `[identity]` config); the helper
/// builds the cert + signs the document.
///
/// The rest of the runtime sees a normal `IdentityDocument` and does
/// not branch on standalone-ness — verifier, dispatcher, mesh, DHT
/// republish all work unchanged. Only the bootstrap path knows
/// whether to build the degenerate doc or load a real one from disk.
///
/// Wire format is unchanged. An external observer cannot tell a
/// standalone document from a multi-device document with one key;
/// the `master_pubkey == identity_keys[0].pubkey` equivalence is
/// the only structural signal, and that holds for any single-device
/// identity right after `create_identity`.
///
/// Returns the built document — caller is responsible for atomically
/// writing it to `<veil_dir>/identity_document.bin` (typically
/// [`save_standalone_identity_to_dir`]).
pub fn build_standalone_identity_document(
    device_sk_seed: &SensitiveBytesN<32>,
    issued_at_unix: u64,
    valid_until_unix: u64,
) -> Result<IdentityDocument, CreateIdentityError> {
    let window = valid_until_unix.saturating_sub(issued_at_unix);
    if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
        return Err(CreateIdentityError::FreshnessWindowTooLong { secs: window });
    }

    let device_sk = SigningKey::from_bytes(device_sk_seed.as_array());
    let device_pk = device_sk.verifying_key();
    let node_id = compute_node_id(device_pk.as_bytes());
    let device_id = node_id; // standalone: master == device, so device_id == node_id

    // Self-signed delegation: master_sk == device_sk, so the cert is
    // produced and verified with the same key. Verifier ladder
    // doesn't care whether master_pk and identity_pk happen to be
    // the same byte sequence — step 4c just checks the cert sig
    // verifies against `master_pubkey`, which it does.
    let cert_msg = build_certify(
        &node_id,
        ALGO_ED25519,
        device_pk.as_bytes(),
        &device_id,
        issued_at_unix,
        valid_until_unix,
    );
    let cert_sig = device_sk.sign(&cert_msg);

    let identity_key = IdentityKey {
        algo: ALGO_ED25519,
        pubkey: device_pk.as_bytes().to_vec(),
        device_id,
        valid_from_unix: issued_at_unix,
        valid_until_unix,
        master_sig: cert_sig.to_bytes().to_vec(),
    };

    let mut doc = IdentityDocument {
        node_id,
        master_algo: ALGO_ED25519,
        master_pubkey: device_pk.as_bytes().to_vec(),
        issued_at_unix,
        valid_until_unix,
        sig_key_idx: 0,
        identity_keys: vec![identity_key],
        revoked_devices: Vec::new(),
        document_sig: Vec::new(),
    };

    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = device_sk.sign(&doc_msg).to_bytes().to_vec();

    Ok(doc)
}

/// Build + persist a degenerate ("standalone") `IdentityDocument`
/// into the given veil directory. Writes both
/// `identity_document.bin` (atomic tmp+rename) and
/// `device_identity_sk.bin` (0o600 on Unix) so a subsequent
/// [`SovereignIdentity::load_from_dir`] picks the document up.
///
/// `device_sk_seed` is the 32-byte Ed25519 seed. Standalone-mode
/// callers usually pass the same seed the runtime uses for the
/// session-layer handshake (from `[identity]` config) so the
/// sovereign `node_id` and the cfg `node_id` coincide byte-for-byte.
///
/// [`SovereignIdentity::load_from_dir`]:
/// crate::sovereign::SovereignIdentity::load_from_dir
pub fn save_standalone_identity_to_dir(
    veil_dir: &Path,
    device_sk_seed: &SensitiveBytesN<32>,
    issued_at_unix: u64,
    valid_until_unix: u64,
) -> Result<IdentityDocument, CreateIdentityError> {
    std::fs::create_dir_all(veil_dir)?;
    let doc = build_standalone_identity_document(device_sk_seed, issued_at_unix, valid_until_unix)?;
    atomic_write(&veil_dir.join(IDENTITY_DOCUMENT_FILE), &doc.encode())?;
    save_identity_sk(veil_dir, device_sk_seed)?;
    Ok(doc)
}

/// Filename where the rotate + create flows persist the signed
/// document. Kept `pub` so cmd-level / sovereign-identity loaders
/// can refer to it without a private-name dance.
pub const IDENTITY_DOCUMENT_FILE: &str = "identity_document.bin";

/// Filename where the per-device Ed25519 identity_sk seed is
/// persisted (32 bytes, file-mode `0o600` on Unix). Loaded by
/// ongoing flows like `identity revoke` and the runtime handshake.
pub const DEVICE_IDENTITY_SK_FILE: &str = "device_identity_sk.bin";

/// combined Falcon-512 keypair file.
///
/// Holds SK + PK in a single file with a small framing header so a
/// `tmp + rename` write is genuinely atomic — there is no two-file
/// partial-write window. Mutually exclusive with
/// [`DEVICE_IDENTITY_SK_FILE`] (Ed25519); the unified loader
/// [`load_identity_signing_key`] picks whichever it finds.
///
/// File mode `0o600` on Unix because the file carries SK material.
/// The PK half is "public" but it lives in the same file as the SK
/// so the strict mode applies. Operators inspecting the PK should
/// use `veil-cli identity show-pubkey` rather than `cat`.
///
/// # Wire format (binary, big-endian)
///
/// ```text
/// [0..4] magic b"OFAL" (Veil-Falcon)
/// [4] version u8 (1)
/// [5..9] sk_len u32 BE (typically 1281 for Falcon-512)
/// [9..] sk_bytes [u8; sk_len]
/// [..] pk_len u32 BE (typically 897 for Falcon-512)
/// [..] pk_bytes [u8; pk_len]
/// ```
///
/// The field-order (SK-then-PK) keeps the SK at a small fixed offset
/// for fast resumption; both halves are length-prefixed so future
/// PQ algos with different key sizes drop in without a format bump.
pub const DEVICE_IDENTITY_FALCON_FILE: &str = "device_identity_falcon.bin";

/// file-format magic. Caller-visible so an
/// operator running `file` / `xxd` can identify an Veil Falcon
/// keypair file at a glance.
pub const DEVICE_IDENTITY_FALCON_MAGIC: &[u8; 4] = b"OFAL";

/// current keypair-file version. Bumped only
/// when the binary layout changes incompatibly.
pub const DEVICE_IDENTITY_FALCON_VERSION: u8 = 1;

/// Sanity ceiling on a Falcon-512 keypair file; rejects oversized
/// files at decode time before any allocation. Real files are
/// ~1281 (SK) + 897 (PK) + 13 (header) ≈ 2.1 KiB.
const DEVICE_IDENTITY_FALCON_MAX_BYTES: usize = 8 * 1024;

/// filename where the **master-layer** Falcon-512 keypair
/// (SK + PK) is persisted when `create_identity` produces a hybrid
/// identity. Distinct from [`DEVICE_IDENTITY_FALCON_FILE`]
/// (per-device Falcon-512 keypair). Mode `0o600`.
///
/// # Wire format (binary, big-endian)
///
/// ```text
/// [0..4] magic b"OFAM" (Veil Falcon Master)
/// [4] version u8 (1)
/// [5..9] sk_len u32 BE (typically 1281)
/// [9..] sk_bytes [u8; sk_len]
/// [..] pk_len u32 BE (897 for Falcon-512)
/// [..] pk_bytes [u8; pk_len]
/// ```
///
/// SK + PK are bundled in one file because pqcrypto-falcon's
/// `SecretKey` doesn't expose `.public_key` — restore therefore
/// needs both halves preserved, and a single framed file is the only
/// atomic way to persist them.
///
/// **Recovery semantics:** the BIP-39 paper backup recovers only the
/// Ed25519 half of the hybrid master. Loss of `master_falcon.bin`
/// degrades the identity to the Ed25519 component only — the node_id
/// (which depends on the 929 B hybrid pk = ed_pk||falcon_pk) is no
/// longer reproducible. Operators choosing the hybrid algo MUST
/// preserve this file alongside the BIP-39 phrase.
pub const MASTER_FALCON_FILE: &str = "master_falcon.bin";

/// file-format magic (4 bytes) for `master_falcon.bin`.
pub const MASTER_FALCON_MAGIC: &[u8; 4] = b"OFAM";

/// current `master_falcon.bin` version.
pub const MASTER_FALCON_VERSION: u8 = 1;

/// Sanity ceiling for `master_falcon.bin`; rejects oversized files at
/// decode time before any allocation. Real files are ~1281 (SK) +
/// 897 (PK) + 13 (header) ≈ 2.2 KiB.
const MASTER_FALCON_MAX_BYTES: usize = 8 * 1024;

/// persist the **master-layer** Falcon-512 keypair (SK +
/// PK) to `<veil_dir>/master_falcon.bin` (mode `0o600`) using the
/// framed `OFAM` format (see [`MASTER_FALCON_FILE`] for wire layout).
/// Caller is responsible for emitting an operator warning that this
/// file is the SOLE copy of the Falcon master keypair — the BIP-39
/// phrase only recovers the Ed25519 half.
/// Frame a Falcon master keypair into the `master_falcon.bin` bundle shape,
/// without writing it anywhere.
///
/// Split out of [`save_master_falcon_keypair`] because the bytes are needed in
/// memory too: an identity whose master lives in an encrypted credential has
/// its Falcon half there rather than in a file, and
/// [`RestoreIdentityOptions::master_falcon_keypair_bytes`] takes exactly this
/// framing.
pub fn encode_master_falcon_keypair(
    falcon_sk_bytes: &[u8],
    falcon_pk_bytes: &[u8],
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    // audit cycle-8: the framed bundle carries the Falcon master SK — the
    // single highest-value, non-BIP-39-recoverable secret. Hold it in
    // `Zeroizing` so it is wiped from the heap on drop rather than lingering
    // in freed memory.
    let mut framed = zeroize::Zeroizing::new(Vec::with_capacity(
        MASTER_FALCON_MAGIC.len() + 1 + 4 + falcon_sk_bytes.len() + 4 + falcon_pk_bytes.len(),
    ));
    framed.extend_from_slice(MASTER_FALCON_MAGIC);
    framed.push(MASTER_FALCON_VERSION);
    framed.extend_from_slice(&(falcon_sk_bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(falcon_sk_bytes);
    framed.extend_from_slice(&(falcon_pk_bytes.len() as u32).to_be_bytes());
    framed.extend_from_slice(falcon_pk_bytes);
    if framed.len() > MASTER_FALCON_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "master_falcon framed bundle too large: {} > {} bytes",
                framed.len(),
                MASTER_FALCON_MAX_BYTES
            ),
        ));
    }
    Ok(framed)
}

pub fn save_master_falcon_keypair(
    veil_dir: &std::path::Path,
    falcon_sk_bytes: &[u8],
    falcon_pk_bytes: &[u8],
) -> std::io::Result<()> {
    // audit cycle-8: the framed bundle carries the Falcon master SK — the single
    // highest-value, non-BIP-39-recoverable secret. Hold it in `Zeroizing` so it
    // is wiped from the heap on drop rather than lingering in freed memory.
    let framed = encode_master_falcon_keypair(falcon_sk_bytes, falcon_pk_bytes)?;

    // cycle-7 MH3: hardened atomic write (O_EXCL + O_NOFOLLOW + 0o600 +
    // fsync + parent-dir fsync) instead of the predictable-tmp + rename dance.
    // OWNER-ONLY, not merely 0o600. On POSIX the two are byte-for-byte the
    // same; on Windows the plain helper lets the file inherit the parent
    // directory's ACL, and a master signing key in a directory somebody chose
    // for their own reasons is readable by whoever that ACL admits. This is a
    // BEARER SECRET, so the write sets an explicit owner-SID-only DACL, reads
    // it back, and FAILS rather than leaving a file whose permissions it could
    // not vouch for (report14 V14-M8).
    let path = veil_dir.join(MASTER_FALCON_FILE);
    veil_util::atomic_write_owner_only(&path, &framed)
}

/// The hybrid master, assembled from the two halves an operator actually holds.
///
/// The Ed25519 half comes from the recovery seed — the 24 words reproduce it —
/// and the Falcon half from a `master_falcon.bin` bundle, which nothing
/// reproduces: it is minted once and that file (or the encrypted credential
/// carrying the same bytes) is its only copy. Losing it does not lose the
/// identity's *words*, it loses the identity's *address*, because the address
/// is BLAKE3 over both halves.
///
/// Here rather than at each caller: the layout is positional on both sides —
/// public `ed_pk ‖ falcon_pk`, private `ed_sk ‖ u16-LE len ‖ falcon_sk` — and a
/// second hand-rolled copy of a positional layout is a silent wrong answer,
/// not a compile error. `create_identity` writes it, `sovereign_bundle` reads
/// it back out of a credential, and this is how a caller holding the FILE
/// builds the same thing.
pub fn hybrid512_master_from_parts(
    master_seed: &[u8; MASTER_SEED_LEN],
    falcon_keypair_bundle: &[u8],
) -> std::io::Result<MasterSecret> {
    let (falcon_sk, falcon_pk) = parse_master_falcon_keypair(falcon_keypair_bundle)?;
    let ed_sk = derive_master_sk_ed25519(master_seed);
    let ed_pk = SigningKey::from_bytes(&ed_sk).verifying_key();

    let mut public_key = Vec::with_capacity(32 + falcon_pk.len());
    public_key.extend_from_slice(ed_pk.as_bytes());
    public_key.extend_from_slice(&falcon_pk);

    let mut private_key = Vec::with_capacity(32 + 2 + falcon_sk.len());
    private_key.extend_from_slice(&ed_sk[..]);
    private_key.extend_from_slice(&(falcon_sk.len() as u16).to_le_bytes());
    private_key.extend_from_slice(&falcon_sk);

    Ok(MasterSecret::Hybrid512 {
        public_key,
        private_key: Zeroizing::new(private_key),
    })
}

/// parse the framed `master_falcon.bin` bundle into
/// `(sk_bytes, pk_bytes)`. Caller is the one that already loaded the
/// file's contents — splitting parse from I/O makes the function
/// reusable for in-memory bundles passed via
/// `RestoreIdentityOptions::master_falcon_keypair_bytes`.
pub fn parse_master_falcon_keypair(bundle: &[u8]) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    if bundle.len() > MASTER_FALCON_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "master_falcon bundle too large: {} > {}",
                bundle.len(),
                MASTER_FALCON_MAX_BYTES
            ),
        ));
    }
    let mut p = 0usize;
    let need = |p: usize, n: usize| -> std::io::Result<()> {
        if bundle.len() - p < n {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "master_falcon bundle truncated: need {n} at {p}, have {}",
                    bundle.len() - p
                ),
            ))
        } else {
            Ok(())
        }
    };
    need(p, 4)?;
    let magic = &bundle[p..p + 4];
    if magic != MASTER_FALCON_MAGIC {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("master_falcon: bad magic {magic:?}, expected {MASTER_FALCON_MAGIC:?}"),
        ));
    }
    p += 4;
    need(p, 1)?;
    let version = bundle[p];
    if version != MASTER_FALCON_VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("master_falcon: unsupported version {version}"),
        ));
    }
    p += 1;
    need(p, 4)?;
    let sk_len = u32::from_be_bytes(bundle[p..p + 4].try_into().unwrap()) as usize;
    p += 4;
    need(p, sk_len)?;
    let sk = bundle[p..p + sk_len].to_vec();
    p += sk_len;
    need(p, 4)?;
    let pk_len = u32::from_be_bytes(bundle[p..p + 4].try_into().unwrap()) as usize;
    p += 4;
    need(p, pk_len)?;
    let pk = bundle[p..p + pk_len].to_vec();
    p += pk_len;
    if p != bundle.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "master_falcon: trailing bytes ({} unexpected)",
                bundle.len() - p
            ),
        ));
    }
    Ok((sk, pk))
}

/// load + parse `<veil_dir>/master_falcon.bin` into
/// `(sk_bytes, pk_bytes)`. Returns the file's `io::Error` for I/O
/// failures and `InvalidData` for structural decode errors.
pub fn load_master_falcon_keypair(
    veil_dir: &std::path::Path,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let path = veil_dir.join(MASTER_FALCON_FILE);
    let bytes = std::fs::read(&path)?;
    parse_master_falcon_keypair(&bytes)
}

/// The identity address a signed document names — `BLAKE3(master_pubkey)`.
///
/// The address an identity RECEIVES under, which is not always the address its
/// node speaks under: a host whose config keypair IS the master sees the same
/// 32 bytes both ways, and a host whose device has a transport key of its own
/// does not. Reading it takes only a decode, so an embedding application can
/// answer "where does my mail arrive" from the document it already stores.
pub fn document_node_id(encoded: &[u8]) -> Result<[u8; 32], veil_proto::ProtoError> {
    Ok(IdentityDocument::decode(encoded)?.node_id)
}

// ── Device delegation ────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum DelegateDeviceError {
    #[error(transparent)]
    PublicationTime(#[from] PublicationTimeError),
    #[error("publication time precedes this identity document's signed issuance")]
    PublicationTimeBeforeDocument,
    #[error("identity document verification: {0}")]
    InvalidDocument(#[from] crate::verify::VerifyError),
    #[error(
        "device {device_id} is REVOKED in this document: a tombstoned key can \
         never return; relinking requires a freshly minted device key"
    )]
    Revoked { device_id: String },
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("no identity_document.bin in {0}")]
    NoDocument(PathBuf),
    #[error("document decode: {0}")]
    DocumentDecode(String),
    #[error("device pubkey must be 32 bytes, got {0}")]
    PubkeyLength(usize),
    #[error(
        "device pubkey already present as identity_keys[{idx}] — use \
         `identity rotate` to extend its validity instead"
    )]
    AlreadyPresent { idx: usize },
    #[error("MAX_IDENTITY_KEYS ({max}) would be exceeded (document already has {current})")]
    TooManyKeys { max: usize, current: usize },
    #[error(
        "device {device_id} is not named by this document — renewal refreshes an \
         existing delegation, it does not admit a new device"
    )]
    NotPresent { device_id: String },
    #[error("renewal must move the window forward: current {current}, proposed {proposed}")]
    NotForward { current: u64, proposed: u64 },
    /// The key that would sign the document is not one the document names.
    ///
    /// `sig_key_idx` has to point at the key that produced `document_sig`, and
    /// finding that index means finding the SIGNER in the key set. A device
    /// whose own subkey is missing cannot produce a document any verifier will
    /// accept, and writing one anyway is how an unverifiable document reaches
    /// the network (report27 V11).
    #[error(
        "the signing key is not named by this document — it cannot produce a \
         document any verifier will accept"
    )]
    SignerNotInDocument,
    #[error("internal: {0}")]
    Internal(String),
    #[error(
        "master seed does not match this identity: it derives node_id {computed}, \
         the document carries {document}"
    )]
    WrongMaster { computed: String, document: String },
    // Says which master the DOCUMENT wants, because the failure is almost
    // always a caller that brought the wrong kind — not an identity that
    // cannot do this. The old text said the device lifecycle was Ed25519-only
    // and advised re-creating the identity, which stopped being true when the
    // hybrid master gained a signer, and would have cost the operator their
    // address for nothing.
    #[error(
        "this identity's master is algo {algo} (0 = Ed25519, \
         3 = Ed25519+Falcon-512) and the secret offered is not that kind. \
         A hybrid identity signs with the credential — open it and pass it \
         alongside the secret; the words alone build only the Ed25519 half"
    )]
    UnsupportedMasterAlgo { algo: u8 },
    #[error(
        "valid_until_unix − now_unix = {secs}s exceeds \
         MAX_FRESHNESS_WINDOW_SECS ({MAX_FRESHNESS_WINDOW_SECS}s)"
    )]
    FreshnessWindowTooLong { secs: u64 },
}

/// How the caller holds the master secret.
///
/// Two shapes, because two callers have it in different forms and neither can
/// cheaply produce the other's. An operator recovering an identity has the
/// BIP-39 SEED. An embedded application has no seed at all — the phrase is
/// consumed at setup and never stored — but its node config carries
/// `derive_master_sk_ed25519(seed)` in `[identity] private_key`, because that
/// is exactly what a phrase-provisioned config is built from. Deriving is one
/// way: the seed cannot be recovered from the key.
///
/// Without this an application could only delegate by asking for the phrase
/// again, at a moment (linking a second device, days later) when there is
/// nothing to prompt from.
pub enum MasterSecret {
    /// The BIP-39 master seed; the signing key is derived from it.
    Seed(Zeroizing<[u8; 32]>),
    /// The already-derived Ed25519 master secret.
    SigningKey(Zeroizing<[u8; 32]>),
    /// A hybrid master, BOTH halves.
    ///
    /// The Ed25519 half is reproducible from the phrase and the Falcon half is
    /// not — it is random at creation and exists only in the identity's
    /// encrypted credential. So a hybrid master cannot be handed over as a
    /// seed: whoever signs with it must have opened that credential, and what
    /// comes out is the keypair itself.
    Hybrid512 {
        /// The full 929-byte `ed25519 ‖ falcon512` public key. `node_id` is
        /// BLAKE3 of exactly these bytes.
        public_key: Vec<u8>,
        private_key: Zeroizing<Vec<u8>>,
    },
}

impl MasterSecret {
    /// Wire byte of this master's signature algorithm.
    pub fn algo(&self) -> u8 {
        match self {
            Self::Seed(_) | Self::SigningKey(_) => ALGO_ED25519,
            Self::Hybrid512 { .. } => ALGO_ED25519_FALCON512_HYBRID,
        }
    }

    /// The master PUBLIC key — the bytes `node_id` is BLAKE3 of.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Seed(seed) => SigningKey::from_bytes(&derive_master_sk_ed25519(seed))
                .verifying_key()
                .to_bytes()
                .to_vec(),
            Self::SigningKey(sk) => SigningKey::from_bytes(sk)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            Self::Hybrid512 { public_key, .. } => public_key.clone(),
        }
    }

    /// Sign with the master, in the master's own algorithm.
    ///
    /// This is what a delegation cert is: the only signature that can admit a
    /// device to an identity. A hybrid master signs with BOTH halves, and the
    /// verifier already requires both to check out.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, DelegateDeviceError> {
        match self {
            Self::Seed(seed) => Ok(SigningKey::from_bytes(&derive_master_sk_ed25519(seed))
                .sign(message)
                .to_bytes()
                .to_vec()),
            Self::SigningKey(sk) => {
                Ok(SigningKey::from_bytes(sk).sign(message).to_bytes().to_vec())
            }
            Self::Hybrid512 {
                public_key,
                private_key,
            } => {
                use base64::Engine as _;
                let pk_b64 = base64::engine::general_purpose::STANDARD.encode(public_key);
                let sk_b64 = Zeroizing::new(
                    base64::engine::general_purpose::STANDARD.encode(&private_key[..]),
                );
                veil_crypto::sign_message(
                    veil_types::SignatureAlgorithm::Ed25519Falcon512Hybrid,
                    &pk_b64,
                    &sk_b64,
                    message,
                )
                .map_err(|e| DelegateDeviceError::Internal(format!("hybrid master sign: {e}")))
            }
        }
    }
}

pub struct DelegateDeviceOptions {
    pub veil_dir: PathBuf,
    /// Only the master can authorise a new device, which is what makes this a
    /// delegation rather than a claim.
    pub master: MasterSecret,
    /// The Ed25519 public key of the device being admitted, 32 bytes.
    pub device_pubkey: Vec<u8>,
    pub now_unix: u64,
    pub valid_until_unix: u64,
    /// Where the updated document goes. `None` replaces the one in `veil_dir`,
    /// which is what a device admitting another wants. `Some` writes elsewhere
    /// and leaves `veil_dir` untouched — for handing the result to the admitted
    /// device out of band, without this one adopting it first.
    pub out_path: Option<PathBuf>,
}

// Safe to derive, unlike the Options beside it: this carries a public document
// and two indices. The master seed never appears here.
#[derive(Debug)]
pub struct DelegateDeviceOutput {
    pub document: IdentityDocument,
    /// Index of the newly appended key — what the admitted device writes into
    /// its own `device_sig_key_idx.bin`.
    pub new_key_idx: u16,
    /// True when the delegated key is THIS device's own: the document is then
    /// re-signed by the new key and `sig_key_idx` moves to it, because the
    /// previous signer's secret lives on another machine.
    pub signed_by_new_key: bool,
}

/// Admit another device to an existing identity: append its key to the signed
/// document, under the master's signature.
///
/// This is the operation that makes one identity hold several devices, and the
/// alternative is not "several documents" — it is data loss. Two devices that
/// each restore the same phrase produce two documents with the SAME node_id and
/// one key apiece, both published to the DHT under that id. Whichever
/// republishes last wins, and the other device becomes unreachable through the
/// identity layer while still believing it is online.
///
/// Lifted out of `veil-cli identity delegate-device`, which is where this logic
/// used to live in full — unreachable from a library caller, and therefore from
/// any embedding application, which is exactly the caller that needs it.
///
/// Two signing cases, and the difference is not cosmetic. Normally the document
/// is re-signed by the LOCAL active subkey: an operator runs this on the device
/// that already belongs to the identity, admitting another. But a device that
/// is delegating ITSELF — restored from the phrase, holding the master and its
/// own fresh key, merging into a document it received from elsewhere — cannot
/// sign with the previous signer's subkey, because that secret is on the other
/// machine. It signs with the key it just delegated and moves `sig_key_idx`
/// there; every subkey in the document is master-signed, so a verifier accepts
/// either.
/// The doc-independent half of [`delegate_device`]'s preconditions: the
/// freshness window and the pubkey length. Split out so the in-memory core
/// and the on-disk wrapper reject the same inputs, and so the wrapper keeps
/// rejecting them BEFORE it touches the filesystem.
/// Refresh the window on a delegation the document ALREADY names, and re-sign
/// it with the master.
///
/// [`delegate_device`] cannot do this: it refuses a key the document already
/// carries (`AlreadyPresent`), because admitting the same device twice would
/// put two live entries under one `device_id`. And the runtime's
/// [`SovereignIdentity::reissue_self_delegation`] cannot either — it re-signs
/// with the device's own key, which is only the master on a standalone
/// identity. So for every identity with a real master there was no way at all
/// to renew a device that had aged out, and a device whose delegation lapsed
/// stayed lapsed.
///
/// `device_pubkey` is `None` for the ordinary call: renew THIS device, whose
/// key is read from `device_identity_sk.bin`. The caller then handles no key
/// material — it supplies the master and the new window, nothing else.
///
/// The device key is untouched: this is a re-signature, not a re-enrolment.
/// The device keeps its address, its `device_id` and its place in the
/// document; only `valid_until_unix` and the master's certificate over it
/// move forward.
pub fn reissue_device_delegation(
    opts: ReissueDelegationOptions,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    reissue_device_delegation_inner(opts, None)
}

/// Reissue using current publication witness evidence. The lower bound
/// anchors both issuance and the lifetime cap. The finished document must
/// verify across the entire current interval before any write.
pub fn reissue_device_delegation_at_publication_time(
    veil_dir: PathBuf,
    master: MasterSecret,
    device_pubkey: Option<Vec<u8>>,
    out_path: Option<PathBuf>,
    time: &VerifiedPublicationTime,
    validity_secs: u64,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    let now_unix = time.current_interval()?.earliest_unix;
    let valid_until_unix = now_unix
        .checked_add(validity_secs)
        .ok_or(PublicationTimeError::CalendarRange)?;
    reissue_device_delegation_inner(
        ReissueDelegationOptions {
            veil_dir,
            master,
            device_pubkey,
            now_unix,
            valid_until_unix,
            out_path,
        },
        Some(time),
    )
}

fn reissue_device_delegation_inner(
    opts: ReissueDelegationOptions,
    time: Option<&VerifiedPublicationTime>,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    let doc_path = opts.veil_dir.join(IDENTITY_DOCUMENT_FILE);
    if !doc_path.exists() {
        return Err(DelegateDeviceError::NoDocument(doc_path));
    }
    let mut doc = IdentityDocument::decode(&std::fs::read(&doc_path)?)
        .map_err(|e| DelegateDeviceError::DocumentDecode(e.to_string()))?;
    if time.is_some() {
        crate::verify::verify_identity_document_bindings(&doc)?;
        if opts.now_unix < doc.issued_at_unix {
            return Err(DelegateDeviceError::PublicationTimeBeforeDocument);
        }
    }
    let local_seed = load_identity_sk(&opts.veil_dir)?;
    let local_sk = SigningKey::from_bytes(local_seed.as_array());

    let device_pubkey = match opts.device_pubkey {
        Some(pk) => pk,
        None => local_sk.verifying_key().to_bytes().to_vec(),
    };
    check_delegation_inputs(&device_pubkey, opts.now_unix, opts.valid_until_unix)?;

    // The master the caller holds must be the kind and the one this document
    // names — same two refusals as a first delegation, for the same reasons.
    if doc.master_algo != opts.master.algo() {
        return Err(DelegateDeviceError::UnsupportedMasterAlgo {
            algo: doc.master_algo,
        });
    }
    let computed_node_id = compute_node_id(&opts.master.public_key());
    if computed_node_id != doc.node_id {
        return Err(DelegateDeviceError::WrongMaster {
            computed: hex_encode(&computed_node_id),
            document: hex_encode(&doc.node_id),
        });
    }

    let device_id = compute_node_id(&device_pubkey);
    // A tombstoned device may never come back, and renewal is not the way
    // around that: `delegate_device` refuses it for the same reason, and a
    // document naming a key both live and revoked does not decode at all.
    if doc.revoked_devices.iter().any(|r| r.device_id == device_id) {
        return Err(DelegateDeviceError::Revoked {
            device_id: hex_encode(&device_id),
        });
    }

    let idx = doc
        .identity_keys
        .iter()
        .position(|k| k.pubkey == device_pubkey)
        .ok_or(DelegateDeviceError::NotPresent {
            device_id: hex_encode(&device_id),
        })?;

    // Forward only. Renewal that moved a window BACKWARDS would be a way to
    // retire a device without a tombstone, and the caller asking for it has
    // misread its own clock.
    if opts.valid_until_unix <= doc.identity_keys[idx].valid_until_unix {
        return Err(DelegateDeviceError::NotForward {
            current: doc.identity_keys[idx].valid_until_unix,
            proposed: opts.valid_until_unix,
        });
    }

    let valid_from = doc.identity_keys[idx].valid_from_unix;
    let cert_sig = opts.master.sign(&build_certify(
        &doc.node_id,
        ALGO_ED25519,
        &device_pubkey,
        &device_id,
        valid_from,
        opts.valid_until_unix,
    ))?;
    doc.identity_keys[idx].valid_until_unix = opts.valid_until_unix;
    doc.identity_keys[idx].master_sig = cert_sig;

    doc.issued_at_unix = opts.now_unix;
    if opts.valid_until_unix > doc.valid_until_unix {
        doc.valid_until_unix = opts.valid_until_unix;
    }

    // The document must be signed by a key that is itself in-window, or a
    // verifier refuses it at the active-key rung. The key just renewed is such
    // a key when it is this device's; say so rather than leave sig_key_idx
    // pointing at a delegation that may have lapsed.
    //
    // WHO SIGNS AND WHICH INDEX SAYS SO ARE ONE QUESTION, and one flag used to
    // answer both. `sig_key_idx` moved only when the key being renewed was
    // this device's own — so renewing ANOTHER device left the index where it
    // was while the document was signed by the local key. On a paired target
    // "where it was" is the SOURCE's index: the document went out signed by B
    // and claiming A, and every verifier answered DocumentSigInvalid
    // (report27 V11). The index names the signer, always.
    let signer_pk = local_sk.verifying_key().as_bytes().to_vec();
    let Some(signer_idx) = doc.identity_keys.iter().position(|k| k.pubkey == signer_pk) else {
        return Err(DelegateDeviceError::SignerNotInDocument);
    };
    doc.sig_key_idx = signer_idx as u16;
    let signed_by_renewed = signer_idx == idx;
    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = local_sk.sign(&doc_msg).to_bytes().to_vec();

    if let Some(time) = time {
        crate::verify::verify_identity_document_at_publication_time(&doc, time)?;
    }
    atomic_write(opts.out_path.as_ref().unwrap_or(&doc_path), &doc.encode())?;
    Ok(DelegateDeviceOutput {
        document: doc,
        new_key_idx: idx as u16,
        signed_by_new_key: signed_by_renewed,
    })
}

/// Inputs for [`reissue_device_delegation`].
pub struct ReissueDelegationOptions {
    pub veil_dir: PathBuf,
    /// Only the master can extend a delegation — that is what makes the
    /// window mean anything.
    pub master: MasterSecret,
    /// `None` renews THIS device, read from `device_identity_sk.bin`.
    pub device_pubkey: Option<Vec<u8>>,
    pub now_unix: u64,
    pub valid_until_unix: u64,
    /// `None` replaces the document in `veil_dir`.
    pub out_path: Option<PathBuf>,
}

fn check_delegation_inputs(
    device_pubkey: &[u8],
    now_unix: u64,
    valid_until_unix: u64,
) -> Result<(), DelegateDeviceError> {
    let window = valid_until_unix.saturating_sub(now_unix);
    if window == 0 || window > MAX_FRESHNESS_WINDOW_SECS {
        return Err(DelegateDeviceError::FreshnessWindowTooLong { secs: window });
    }
    if device_pubkey.len() != 32 {
        return Err(DelegateDeviceError::PubkeyLength(device_pubkey.len()));
    }
    Ok(())
}

fn verify_device_window_at_publication_time(
    doc: &IdentityDocument,
    idx: usize,
    time: &VerifiedPublicationTime,
) -> Result<(), crate::verify::VerifyError> {
    let interval = time.current_interval()?;
    let key = &doc.identity_keys[idx];
    if key.valid_until_unix < interval.latest_unix {
        return Err(crate::verify::VerifyError::KeyExpired {
            idx,
            now: interval.latest_unix,
            valid_until: key.valid_until_unix,
        });
    }
    let skew = crate::verify::TIME_VALIDITY_SKEW_SECS;
    if key.valid_from_unix > interval.earliest_unix.saturating_add(skew) {
        return Err(crate::verify::VerifyError::KeyNotYetValid {
            idx,
            now: interval.earliest_unix,
            valid_from: key.valid_from_unix,
            skew,
        });
    }
    Ok(())
}

/// Everything [`delegate_device`] does EXCEPT read and write files: every
/// precondition, the master cert, the append and the re-signature, against a
/// document held in memory.
///
/// EXISTS SO A CALLER CAN VALIDATE BEFORE IT COMMITS. `adopt_identity_document`
/// used to stage the incoming document to `identity_document.bin` and only then
/// call `delegate_device`, which re-read it and could still refuse —
/// `TooManyKeys`, `Revoked`, a bad freshness window. The refusal returned an
/// `Err` over a directory that had ALREADY been overwritten with a document
/// naming no key this device holds, and `SovereignIdentity::load_from_dir`
/// fails closed on exactly that shape: a caller that handled the error by
/// leaving things alone was left with no identity at all. Revocation makes the
/// case ordinary rather than theoretical — a tombstoned device that adopts a
/// sibling's announcement takes the `Revoked` branch every time.
fn delegate_into_document(
    mut doc: IdentityDocument,
    local_sk: &SigningKey,
    master: &MasterSecret,
    device_pubkey: &[u8],
    now_unix: u64,
    valid_until_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    use veil_proto::identity_document::MAX_IDENTITY_KEYS;

    check_delegation_inputs(device_pubkey, now_unix, valid_until_unix)?;

    if doc.identity_keys.len() >= MAX_IDENTITY_KEYS {
        return Err(DelegateDeviceError::TooManyKeys {
            max: MAX_IDENTITY_KEYS,
            current: doc.identity_keys.len(),
        });
    }
    for (idx, k) in doc.identity_keys.iter().enumerate() {
        if k.pubkey == device_pubkey {
            if let Some(time) = time {
                crate::verify::verify_identity_document_at_publication_time(&doc, time)?;
                verify_device_window_at_publication_time(&doc, idx, time)?;
            }
            return Err(DelegateDeviceError::AlreadyPresent { idx });
        }
    }
    // A tombstoned key can NEVER come back — and refusing here is not just
    // policy but self-preservation: encode would happily write a document
    // with the key both live and revoked, and decode REJECTS that document
    // as malformed, so a successful delegation of a revoked key would brick
    // the identity on its next load. Relinking a revoked device requires a
    // freshly minted device key.
    let delegated_device_id = compute_node_id(device_pubkey);
    if doc
        .revoked_devices
        .iter()
        .any(|r| r.device_id == delegated_device_id)
    {
        return Err(DelegateDeviceError::Revoked {
            device_id: hex_encode(&delegated_device_id),
        });
    }

    // Say which of the two things is wrong before comparing node_ids.
    //
    // The master key is reconstructed from 32 Ed25519 bytes below, and a
    // hybrid identity's node_id is BLAKE3 over its 929-byte (Ed25519+Falcon)
    // master pubkey — so the comparison can never match, and without this it
    // reports "master seed does not match this identity", sending the operator
    // hunting for a wrong phrase that is in fact correct. `identity create
    // --algo=hybrid` builds such an identity today, so this is reachable, not
    // hypothetical. Naming the algorithm is a refusal, not support: signing
    // the cert with a hybrid master needs the Falcon half plumbed through
    // MasterSecret and a hybrid cert on the wire.
    // The master the CALLER holds must be the kind this document names. A
    // hybrid identity handed an Ed25519 seed would otherwise hash 32 bytes
    // where the document names 929 and report a wrong phrase for a correct
    // one.
    if doc.master_algo != master.algo() {
        return Err(DelegateDeviceError::UnsupportedMasterAlgo {
            algo: doc.master_algo,
        });
    }

    // The master must be the one this document names. Without this check a
    // wrong phrase produces a document that verifies against a different
    // identity entirely, and the failure surfaces much later as peers refusing
    // a node they cannot resolve.
    let master_pubkey = master.public_key();
    let computed_node_id = compute_node_id(&master_pubkey);
    if computed_node_id != doc.node_id {
        return Err(DelegateDeviceError::WrongMaster {
            computed: hex_encode(&computed_node_id),
            document: hex_encode(&doc.node_id),
        });
    }

    let device_id = delegated_device_id;
    // The ALGO in the certify message is the DEVICE key's, which is always
    // Ed25519 — a subkey is what signs in the hot path. What changes with a
    // hybrid identity is who SIGNS the message, not the message.
    let cert_sig = master.sign(&build_certify(
        &doc.node_id,
        ALGO_ED25519,
        device_pubkey,
        &device_id,
        now_unix,
        valid_until_unix,
    ))?;
    doc.identity_keys.push(IdentityKey {
        algo: ALGO_ED25519,
        pubkey: device_pubkey.to_vec(),
        device_id,
        valid_from_unix: now_unix,
        valid_until_unix,
        master_sig: cert_sig,
    });
    let new_key_idx = (doc.identity_keys.len() - 1) as u16;

    // Whose secret re-signs the document. The local subkey normally; the newly
    // delegated one when it IS the local subkey (self-delegation).
    // The index names the signer, always — see the renewal path above, where
    // one flag answered both questions and a delegation of ANOTHER device
    // left `sig_key_idx` pointing at whoever signed last (report27 V11).
    let signer_pk = local_sk.verifying_key().as_bytes().to_vec();
    let Some(signer_idx) = doc.identity_keys.iter().position(|k| k.pubkey == signer_pk) else {
        return Err(DelegateDeviceError::SignerNotInDocument);
    };
    doc.sig_key_idx = signer_idx as u16;
    let signed_by_new_key = signer_idx as u16 == new_key_idx;

    // Independent quorums can move the lower bound slightly backward. Keep
    // the previously signed revision reachable by peers that have seen it.
    doc.issued_at_unix = if time.is_some() {
        doc.issued_at_unix.max(now_unix)
    } else {
        now_unix
    };
    if valid_until_unix > doc.valid_until_unix {
        doc.valid_until_unix = valid_until_unix;
    }
    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = local_sk.sign(&doc_msg).to_bytes().to_vec();
    if let Some(time) = time {
        crate::verify::verify_identity_document_at_publication_time(&doc, time)?;
        verify_device_window_at_publication_time(&doc, new_key_idx as usize, time)?;
    }

    Ok(DelegateDeviceOutput {
        document: doc,
        new_key_idx,
        signed_by_new_key,
    })
}

pub fn delegate_device(
    opts: DelegateDeviceOptions,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    delegate_device_inner(opts, None)
}

pub fn delegate_device_at_publication_time(
    mut opts: DelegateDeviceOptions,
    time: &VerifiedPublicationTime,
    validity_secs: u64,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    opts.now_unix = time.current_interval()?.earliest_unix;
    opts.valid_until_unix = opts
        .now_unix
        .checked_add(validity_secs)
        .ok_or(PublicationTimeError::CalendarRange)?;
    delegate_device_inner(opts, Some(time))
}

fn delegate_device_inner(
    opts: DelegateDeviceOptions,
    time: Option<&VerifiedPublicationTime>,
) -> Result<DelegateDeviceOutput, DelegateDeviceError> {
    // Cheap, doc-independent refusals first — the pre-split order, so a bad
    // window is still reported ahead of a missing document.
    check_delegation_inputs(&opts.device_pubkey, opts.now_unix, opts.valid_until_unix)?;

    let doc_path = opts.veil_dir.join(IDENTITY_DOCUMENT_FILE);
    if !doc_path.exists() {
        return Err(DelegateDeviceError::NoDocument(doc_path));
    }
    let doc = IdentityDocument::decode(&std::fs::read(&doc_path)?)
        .map_err(|e| DelegateDeviceError::DocumentDecode(e.to_string()))?;
    let local_seed = load_identity_sk(&opts.veil_dir)?;
    let local_sk = SigningKey::from_bytes(local_seed.as_array());

    let out = delegate_into_document(
        doc,
        &local_sk,
        &opts.master,
        &opts.device_pubkey,
        opts.now_unix,
        opts.valid_until_unix,
        time,
    )?;

    atomic_write(
        opts.out_path.as_ref().unwrap_or(&doc_path),
        &out.document.encode(),
    )?;
    Ok(out)
}

#[derive(Debug, thiserror::Error)]
pub enum AdoptDocumentError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("publication time: {0}")]
    PublicationTime(#[from] PublicationTimeError),
    #[error("incoming document decode: {0}")]
    DocumentDecode(String),
    #[error("incoming document does not verify: {0}")]
    Verify(String),
    #[error(
        "incoming document is a different identity: it carries node_id {incoming}, \
         this master derives {mine}"
    )]
    DifferentIdentity { incoming: String, mine: String },
    #[error("delegation: {0}")]
    Delegate(#[from] DelegateDeviceError),
    /// The write failed AND putting the previous contents back failed too, so
    /// the identity directory is in a state this crate otherwise guarantees it
    /// never leaves. Distinct from [`Self::Io`] because the recovery is
    /// different: the caller has not merely failed to adopt a document, it is
    /// now holding a directory that may be half-written (report12 V-M4).
    #[error(
        "write failed ({cause}) and the rollback of {path} failed too \
         ({rollback}) — the identity directory may be inconsistent"
    )]
    RollbackFailed {
        path: String,
        cause: String,
        rollback: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum AdoptOutcome {
    /// The incoming document already named this device: taken as it stands.
    Adopted { key_idx: u16 },
    /// It did not: this device appended itself under the master.
    Delegated { key_idx: u16 },
}

impl AdoptOutcome {
    pub fn key_idx(&self) -> u16 {
        match self {
            Self::Adopted { key_idx } | Self::Delegated { key_idx } => *key_idx,
        }
    }
}

/// The union of a local and an incoming document's key sets, or None when the
/// incoming brings nothing the local does not already hold.
///
/// EXISTS BECAUSE WHOLESALE ADOPTION ROLLS KEYS BACK. "The incoming document
/// names me, take it as it stands" is correct for a device with no document
/// and destructive for one with a richer document: a sibling that missed a
/// delegation keeps announcing its stale copy, and whichever device adopts it
/// wholesale silently DROPS the delegated key — measured live as a
/// retro-delegated writer key vanishing from the whole family, taking every
/// row that writer ever signed back to "unverifiable".
///
/// Each subkey carries its own master-signed cert, so a union of two verified
/// documents is verifiable by construction — it only needs re-signing, which
/// the caller does with its own key exactly the way `delegate_device` does.
fn union_identity_keys(
    local: &IdentityDocument,
    incoming: &IdentityDocument,
) -> Option<(
    Vec<IdentityKey>,
    Vec<veil_proto::identity_document::RevokedDevice>,
)> {
    use veil_proto::identity_document::{MAX_IDENTITY_KEYS, MAX_REVOKED_DEVICE_IDS, RevokedDevice};
    // Tombstones first: a grow-only set, kept strictly ascending (the wire's
    // canonical order). The lattice is what makes the merge order-free —
    // sets only grow, keys only leave through tombstone membership, so any
    // two devices converge no matter who merged whom first.
    let mut revoked: Vec<RevokedDevice> = local.revoked_devices.clone();
    let mut changed = false;
    for r in &incoming.revoked_devices {
        match revoked.binary_search_by(|have| have.device_id.cmp(&r.device_id)) {
            Ok(_) => {}
            Err(at) => {
                revoked.insert(at, r.clone());
                changed = true;
            }
        }
    }
    let is_revoked = |id: &[u8; 32]| {
        revoked
            .binary_search_by(|have| have.device_id.cmp(id))
            .is_ok()
    };
    let mut keys: Vec<IdentityKey> = local
        .identity_keys
        .iter()
        .filter(|k| !is_revoked(&k.device_id))
        .cloned()
        .collect();
    if keys.len() != local.identity_keys.len() {
        changed = true; // a fresh tombstone just retired a local key
    }
    for k in &incoming.identity_keys {
        if is_revoked(&k.device_id) {
            continue; // never resurrect a revoked key
        }
        match keys.iter_mut().find(|have| have.pubkey == k.pubkey) {
            None => {
                keys.push(k.clone());
                changed = true;
            }
            // SAME PUBKEY IS NOT THE SAME CERTIFICATE. A renewal re-issues the
            // master's endorsement of a key the device keeps — same bytes, new
            // `valid_until_unix`, new `master_sig` — and matching on the pubkey
            // alone called that "already have it" and kept the OLD cert. The
            // adoption then reported success while the renewal it was carrying
            // went no further, and the family's copies expired on the schedule
            // the renewal existed to move (report27 V10).
            //
            // Later WINS, and only later: the certs are both master-signed, so
            // the one that endorses further into the future is the newer
            // issue. Taking it unconditionally would let a stale announcement
            // roll the endorsement BACK, which is the whole reason this
            // function exists.
            Some(have) if k.valid_until_unix > have.valid_until_unix => {
                *have = k.clone();
                changed = true;
            }
            Some(_) => {}
        }
    }
    // THE OUTPUT HAS TO BE DECODABLE. Both lists are unions, so either can
    // come out longer than the wire format admits — two branches each within
    // the cap can union past it, and a revocation on top of a full tombstone
    // list is one more. `canonical_signing_bytes` and the writer had no
    // opinion about that, so the document was signed and saved, and then the
    // decoder that every reader uses — this device included, at its next
    // start — refused it. A document nobody can read is worse than a merge
    // that did not happen (report27 V12).
    //
    // Refused rather than truncated: dropping a live key silently retires a
    // device, and dropping a tombstone RE-ADMITS a revoked one. Which of them
    // to give up is the operator's decision and it needs the master.
    if keys.len() > MAX_IDENTITY_KEYS || revoked.len() > MAX_REVOKED_DEVICE_IDS {
        log::warn!(
            "identity: refusing to merge a document past the wire caps — \
             {} keys (max {MAX_IDENTITY_KEYS}), {} tombstones (max \
             {MAX_REVOKED_DEVICE_IDS}); the merged document would not decode",
            keys.len(),
            revoked.len(),
        );
        return None;
    }
    changed.then_some((keys, revoked))
}

/// Re-sign `doc` with this device's own subkey and write it out, recording the
/// device's own index. The one signing shape every non-master path shares.
fn resign_and_store_document(
    veil_dir: &Path,
    mut doc: IdentityDocument,
    own_sk: &SigningKey,
    own_pk: &[u8],
    now_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<u16, AdoptDocumentError> {
    let Some(idx) = doc.identity_keys.iter().position(|k| k.pubkey == own_pk) else {
        return Err(AdoptDocumentError::Verify(
            "unioned document does not name this device's key".into(),
        ));
    };
    let idx = idx as u16;
    doc.sig_key_idx = idx;
    doc.issued_at_unix = if time.is_some() {
        doc.issued_at_unix.max(now_unix)
    } else {
        now_unix
    };
    let mut doc_msg = Vec::with_capacity(DOC_SIG_CONTEXT.len() + 512);
    doc_msg.extend_from_slice(DOC_SIG_CONTEXT);
    doc_msg.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = own_sk.sign(&doc_msg).to_bytes().to_vec();
    if let Some(time) = time {
        crate::verify::verify_identity_document_at_publication_time(&doc, time)
            .map_err(|error| AdoptDocumentError::Verify(error.to_string()))?;
    }
    write_document_and_index(veil_dir, &doc, idx)?;
    Ok(idx)
}

/// Merge a document received from another device of the same identity with
/// this device's own state. Idempotent, and safe to run in either direction.
///
/// Both directions occur and they are NOT symmetric. The device that merges
/// first receives a document naming only the other and has to append itself.
/// The device that merges second receives one that already names it — nothing
/// to append, and nothing it could append, since the key is already there.
/// Handling only the first case leaves the second device on its old single-key
/// document, which is the state this whole mechanism exists to leave behind.
///
/// Either way this writes `device_sig_key_idx.bin`, and that file is the part
/// that is easy to miss. `sig_key_idx` inside the document names whichever
/// subkey signed it — the OTHER device's, in the adopt case. A device that
/// stores such a document without recording its own index tries to sign with a
/// key it does not have, `SovereignIdentity::load_from_dir` rejects the
/// mismatch, and the node fails closed: no identity at all, from a merge that
/// looked like it worked.
pub fn adopt_identity_document(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    master: MasterSecret,
    now_unix: u64,
    valid_until_unix: u64,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    adopt_identity_document_inner(
        veil_dir,
        incoming_bytes,
        master,
        now_unix,
        valid_until_unix,
        None,
    )
}

pub fn adopt_identity_document_at_publication_time(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    master: MasterSecret,
    time: &VerifiedPublicationTime,
    validity_secs: u64,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    let now_unix = time.current_interval()?.earliest_unix;
    let valid_until_unix = now_unix
        .checked_add(validity_secs)
        .ok_or(PublicationTimeError::CalendarRange)?;
    adopt_identity_document_inner(
        veil_dir,
        incoming_bytes,
        master,
        now_unix,
        valid_until_unix,
        Some(time),
    )
}

fn verify_document_for_adoption(
    doc: &IdentityDocument,
    now_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<(), AdoptDocumentError> {
    match time {
        Some(time) => crate::verify::verify_identity_document_at_publication_time(doc, time),
        None => crate::verify::verify_identity_document(doc, now_unix),
    }
    .map(|_| ())
    .map_err(|error| AdoptDocumentError::Verify(error.to_string()))
}

fn adopt_identity_document_inner(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    master: MasterSecret,
    now_unix: u64,
    valid_until_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    let incoming = IdentityDocument::decode(incoming_bytes)
        .map_err(|e| AdoptDocumentError::DocumentDecode(e.to_string()))?;
    // Verified BEFORE anything is written. An unverifiable document from a
    // device that is not what the ceremony took it for must not reach disk.
    verify_document_for_adoption(&incoming, now_unix, time)?;

    // Ahead of the identity comparison, for the reason spelled out in
    // `delegate_into_document`: a hybrid master can never match a node_id
    // hashed over its 929-byte pubkey, and "this is a different identity" is
    // the wrong thing to tell an operator whose phrase is right. Nothing has
    // been written at this point.
    if incoming.master_algo != master.algo() {
        return Err(AdoptDocumentError::Delegate(
            DelegateDeviceError::UnsupportedMasterAlgo {
                algo: incoming.master_algo,
            },
        ));
    }

    let mine = compute_node_id(&master.public_key());
    if mine != incoming.node_id {
        return Err(AdoptDocumentError::DifferentIdentity {
            incoming: hex_encode(&incoming.node_id),
            mine: hex_encode(&mine),
        });
    }

    let own_seed = load_identity_sk(veil_dir)?;
    let own_pk = SigningKey::from_bytes(own_seed.as_array())
        .verifying_key()
        .as_bytes()
        .to_vec();

    let doc_path = veil_dir.join(IDENTITY_DOCUMENT_FILE);
    if let Some(idx) = incoming
        .identity_keys
        .iter()
        .position(|k| k.pubkey == own_pk)
    {
        let idx = idx as u16;
        // Never let a stale announcement shrink the key set: keep every key
        // the local document holds that the incoming one lost.
        if let Ok(local_bytes) = std::fs::read(&doc_path)
            && let Ok(local) = IdentityDocument::decode(&local_bytes)
            && local.node_id == incoming.node_id
        {
            let revision = if time.is_some() {
                now_unix.max(incoming.issued_at_unix)
            } else {
                now_unix
            };
            match union_identity_keys(&local, &incoming) {
                None => {
                    // Nothing new — refresh expiry at most.
                    let mut keep = local;
                    if incoming.valid_until_unix > keep.valid_until_unix {
                        keep.valid_until_unix = incoming.valid_until_unix;
                        let own_sk = SigningKey::from_bytes(own_seed.as_array());
                        let key_idx = resign_and_store_document(
                            veil_dir, keep, &own_sk, &own_pk, revision, time,
                        )?;
                        return Ok(AdoptOutcome::Adopted { key_idx });
                    }
                    let key_idx = keep
                        .identity_keys
                        .iter()
                        .position(|k| k.pubkey == own_pk)
                        .map(|i| i as u16)
                        .unwrap_or(idx);
                    save_device_sig_key_idx(veil_dir, key_idx)?;
                    return Ok(AdoptOutcome::Adopted { key_idx });
                }
                Some((keys, revoked)) => {
                    let mut merged = local;
                    merged.identity_keys = keys;
                    merged.revoked_devices = revoked;
                    if incoming.valid_until_unix > merged.valid_until_unix {
                        merged.valid_until_unix = incoming.valid_until_unix;
                    }
                    let own_sk = SigningKey::from_bytes(own_seed.as_array());
                    let key_idx = resign_and_store_document(
                        veil_dir, merged, &own_sk, &own_pk, revision, time,
                    )?;
                    return Ok(AdoptOutcome::Adopted { key_idx });
                }
            }
        }
        if let Some(time) = time {
            verify_device_window_at_publication_time(&incoming, idx as usize, time)
                .map_err(|error| AdoptDocumentError::Verify(error.to_string()))?;
        }
        write_document_and_index(veil_dir, &incoming, idx)?;
        return Ok(AdoptOutcome::Adopted { key_idx: idx });
    }

    // Not named yet: append ourselves to the incoming document IN MEMORY and
    // re-sign it with our own key, because the signer of what we just received
    // keeps its secret on another machine.
    //
    // In memory and not on disk, deliberately. This used to stage `incoming`
    // to `identity_document.bin` first and let `delegate_device` re-read it,
    // which meant every refusal that path can raise — `TooManyKeys`, a bad
    // freshness window, and above all `Revoked` — returned an error over a
    // directory whose document no longer named ANY key this device holds.
    // `load_from_dir` fails closed on that shape, so a device that got
    // tombstoned and then adopted a sibling's announcement lost its identity
    // outright, and re-running the adopt could not recover it: the same branch
    // refused again, every time. Building the result first leaves the
    // directory untouched on every one of those paths.
    let own_sk = SigningKey::from_bytes(own_seed.as_array());
    let out = delegate_into_document(
        incoming,
        &own_sk,
        &master,
        &own_pk,
        now_unix,
        valid_until_unix,
        time,
    )?;
    write_document_and_index(veil_dir, &out.document, out.new_key_idx)?;
    Ok(AdoptOutcome::Delegated {
        key_idx: out.new_key_idx,
    })
}

/// Publish a finished document and the device's own key index together, and
/// leave the directory byte-for-byte untouched if either write fails.
///
/// The pair is not atomic on POSIX and cannot be made so with two renames, so
/// the failure is COMPENSATED instead: the previous bytes of both files are
/// captured first and put back if anything goes wrong. Without that, an
/// `identity_document.bin` that landed next to a `device_sig_key_idx.bin` that
/// never did names a key at the wrong offset, `load_from_dir` rejects the
/// mismatch, and the node comes up with no identity at all.
fn write_document_and_index(
    veil_dir: &Path,
    doc: &IdentityDocument,
    key_idx: u16,
) -> Result<(), AdoptDocumentError> {
    let doc_path = veil_dir.join(IDENTITY_DOCUMENT_FILE);
    let idx_path = veil_dir.join(DEVICE_SIG_KEY_IDX_FILE);
    // Captured BEFORE anything is touched, and the capture must be CERTAIN.
    //
    // These were `std::fs::read(..).ok()`, which answers `None` both for a
    // file that is not there and for one that could not be read. `restore`
    // reads `None` as "there was nothing here" and DELETES — so a transient
    // read failure at capture time turned the compensation into the very thing
    // it exists to prevent, removing an identity document that was present the
    // whole time. Absence and not-knowing are different answers, and only one
    // of them can be put back.
    let prev_doc = read_for_compensation(&doc_path)?;
    let prev_idx = read_for_compensation(&idx_path)?;

    // A restore that itself fails leaves the directory in the state this
    // function promises never to leave it in, and the caller is about to be
    // told only about the ORIGINAL error. Say so where it happens.
    // A restore that itself fails leaves the directory in the state this
    // function promises never to leave it in. It used to say so only in a log,
    // and the caller was told about the ORIGINAL error alone — so a process
    // with logging off could not tell "the write failed, nothing changed" from
    // "the write failed and the directory is now half-written". Those need
    // different answers, so they are now different errors (report12 V-M4).
    let restore = |path: &Path, prev: Option<&Vec<u8>>| -> std::io::Result<()> {
        match prev {
            Some(bytes) => atomic_write(path, bytes),
            None => match std::fs::remove_file(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            },
        }
    };
    let rolled_back = |path: &Path, prev: Option<&Vec<u8>>, cause: &dyn std::fmt::Display| {
        restore(path, prev).map_err(|e| {
            log::error!(
                "veil-identity: could not put {} back after a failed write ({e}) — \
                 the identity directory may now be inconsistent",
                path.display()
            );
            AdoptDocumentError::RollbackFailed {
                path: path.display().to_string(),
                cause: cause.to_string(),
                rollback: e.to_string(),
            }
        })
    };

    if let Err(e) = atomic_write(&doc_path, &doc.encode()) {
        rolled_back(&doc_path, prev_doc.as_ref(), &e)?;
        return Err(e.into());
    }
    if let Err(e) = save_device_sig_key_idx(veil_dir, key_idx) {
        // Both are attempted even if the first fails: the second may still be
        // restorable, and leaving it alone because the first was not would
        // widen the damage rather than report it.
        let first = rolled_back(&doc_path, prev_doc.as_ref(), &e);
        let second = rolled_back(&idx_path, prev_idx.as_ref(), &e);
        first?;
        second?;
        return Err(e.into());
    }
    Ok(())
}

/// The bytes currently at `path`, or `None` when there is genuinely no file.
///
/// Any other read failure is an ERROR rather than an absence: what cannot be
/// captured cannot be put back, and treating it as "nothing was here" is what
/// turns the compensation into a delete.
fn read_for_compensation(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Retire a device's key from the identity document, permanently.
///
/// Group-membership revocation already exists and is not enough: the group
/// stops LISTING the device, but the document keeps VOUCHING for its key —
/// every row it ever signs verifies until the cert ages out, on every peer.
/// This is the cryptographic half: the key leaves `identity_keys` and a
/// MASTER-signed tombstone takes its place, so no stale sibling copy can
/// ever union it back in (the tombstone is what beats the merge's
/// never-shrink rule — and it is master-signed because the document's own
/// signature is a device subkey's, and an unsigned tombstone would let any
/// sibling permanently revoke any other).
///
/// Idempotent: revoking an already-tombstoned device changes nothing and
/// reports it. Refuses to revoke the LOCAL signing key — a device leaves,
/// it does not erase itself out from under its own document signature.
pub fn revoke_identity_device(
    veil_dir: &Path,
    master: MasterSecret,
    device_id: &[u8; 32],
    now_unix: u64,
) -> Result<bool, AdoptDocumentError> {
    revoke_identity_device_inner(veil_dir, master, device_id, now_unix, None)
}

pub fn revoke_identity_device_at_publication_time(
    veil_dir: &Path,
    master: MasterSecret,
    device_id: &[u8; 32],
    time: &VerifiedPublicationTime,
) -> Result<bool, AdoptDocumentError> {
    let now_unix = time.current_interval()?.earliest_unix;
    revoke_identity_device_inner(veil_dir, master, device_id, now_unix, Some(time))
}

fn revoke_identity_device_inner(
    veil_dir: &Path,
    master: MasterSecret,
    device_id: &[u8; 32],
    now_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<bool, AdoptDocumentError> {
    use veil_proto::identity_document::RevokedDevice;

    let doc_path = veil_dir.join(IDENTITY_DOCUMENT_FILE);
    let local_bytes = std::fs::read(&doc_path)?;
    let mut doc = IdentityDocument::decode(&local_bytes)
        .map_err(|e| AdoptDocumentError::DocumentDecode(e.to_string()))?;

    // Same refusal, same reason, and it matters most here: revoking a
    // compromised device is the operation you least want reported as "wrong
    // phrase". Checked before the tombstone is minted and long before
    // `resign_and_store_document` writes anything.
    if doc.master_algo != master.algo() {
        return Err(AdoptDocumentError::Delegate(
            DelegateDeviceError::UnsupportedMasterAlgo {
                algo: doc.master_algo,
            },
        ));
    }

    let mine = compute_node_id(&master.public_key());
    if mine != doc.node_id {
        return Err(AdoptDocumentError::DifferentIdentity {
            incoming: hex_encode(&doc.node_id),
            mine: hex_encode(&mine),
        });
    }

    if doc
        .revoked_devices
        .iter()
        .any(|r| &r.device_id == device_id)
    {
        return Ok(false); // already tombstoned — nothing to change
    }

    let own_seed = load_identity_sk(veil_dir)?;
    let own_sk = SigningKey::from_bytes(own_seed.as_array());
    let own_pk = own_sk.verifying_key().as_bytes().to_vec();
    if compute_node_id(&own_pk) == *device_id {
        return Err(AdoptDocumentError::Verify(
            "refusing to revoke this device's own signing key".into(),
        ));
    }

    doc.identity_keys.retain(|k| &k.device_id != device_id);
    // The tombstone carries the MASTER's signature, in the master's own
    // algorithm — a hybrid identity revokes with both halves, exactly as it
    // certifies with both.
    let sig = master
        .sign(&RevokedDevice::signing_message(&doc.node_id, device_id))
        .map_err(AdoptDocumentError::Delegate)?;
    let tombstone = RevokedDevice {
        device_id: *device_id,
        master_sig: sig,
    };
    let at = doc
        .revoked_devices
        .binary_search_by(|have| have.device_id.cmp(device_id))
        .unwrap_err();
    doc.revoked_devices.insert(at, tombstone);

    resign_and_store_document(veil_dir, doc, &own_sk, &own_pk, now_unix, time)?;
    Ok(true)
}

/// Adopt a document that ALREADY NAMES this device, with no master secret.
///
/// The linking ceremony's receiving half on a device that has no sovereign
/// material of its own — the "mined" temporary identity every fresh install
/// starts with. The source device delegated OUR pubkey into the document
/// under the master and handed the result over the ceremony channel; the
/// master's authority is IN the document (every subkey is master-signed),
/// so nothing here needs a secret this device was never given.
///
/// What binds the document to us is the pair of checks below: it verifies
/// internally against its own `node_id`, and it carries a master-signed
/// cert for exactly the key whose secret THIS device holds. A document from
/// a different identity can pass the first only by being a real document of
/// that identity — and then it cannot contain our key, because only our
/// ceremony partner was given it.
///
/// Measured before this existed: the receiving device logged
/// `source document merged=false` on every adopt, kept `documentBytes: 0`
/// forever, and dropped every sibling-signed row as unverifiable — the
/// device-linking flow silently produced a device that could never verify
/// its own family.
pub fn adopt_named_identity_document(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    own_identity_sk: &SensitiveBytesN<32>,
    now_unix: u64,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    adopt_named_identity_document_inner(veil_dir, incoming_bytes, own_identity_sk, now_unix, None)
}

pub fn adopt_named_identity_document_at_publication_time(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    own_identity_sk: &SensitiveBytesN<32>,
    time: &VerifiedPublicationTime,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    let now_unix = time.current_interval()?.earliest_unix;
    adopt_named_identity_document_inner(
        veil_dir,
        incoming_bytes,
        own_identity_sk,
        now_unix,
        Some(time),
    )
}

fn adopt_named_identity_document_inner(
    veil_dir: &Path,
    incoming_bytes: &[u8],
    own_identity_sk: &SensitiveBytesN<32>,
    now_unix: u64,
    time: Option<&VerifiedPublicationTime>,
) -> Result<AdoptOutcome, AdoptDocumentError> {
    let incoming = IdentityDocument::decode(incoming_bytes)
        .map_err(|e| AdoptDocumentError::DocumentDecode(e.to_string()))?;
    verify_document_for_adoption(&incoming, now_unix, time)?;

    let own_sk = SigningKey::from_bytes(own_identity_sk.as_array());
    let own_pk = own_sk.verifying_key().as_bytes().to_vec();

    // A device that already holds a document must never let this call SHRINK
    // it — a sibling that missed a delegation announces its stale copy
    // forever, and wholesale adoption would drop the delegated keys. Union
    // instead, and accept an incoming that does not name us as long as the
    // union still does (our own local document names us).
    let doc_path = veil_dir.join(IDENTITY_DOCUMENT_FILE);
    if let Ok(local_bytes) = std::fs::read(&doc_path)
        && let Ok(local) = IdentityDocument::decode(&local_bytes)
        && local.node_id == incoming.node_id
        && local.identity_keys.iter().any(|k| k.pubkey == own_pk)
    {
        return match union_identity_keys(&local, &incoming) {
            None => {
                let key_idx = local
                    .identity_keys
                    .iter()
                    .position(|k| k.pubkey == own_pk)
                    .expect("checked above") as u16;
                save_device_sig_key_idx(veil_dir, key_idx)?;
                Ok(AdoptOutcome::Adopted { key_idx })
            }
            Some((keys, revoked)) => {
                let mut merged = local;
                merged.identity_keys = keys;
                merged.revoked_devices = revoked;
                if incoming.valid_until_unix > merged.valid_until_unix {
                    merged.valid_until_unix = incoming.valid_until_unix;
                }
                let revision = if time.is_some() {
                    now_unix.max(incoming.issued_at_unix)
                } else {
                    now_unix
                };
                let key_idx =
                    resign_and_store_document(veil_dir, merged, &own_sk, &own_pk, revision, time)?;
                Ok(AdoptOutcome::Adopted { key_idx })
            }
        };
    }

    let Some(idx) = incoming
        .identity_keys
        .iter()
        .position(|k| k.pubkey == own_pk)
    else {
        // Being ABSENT and being REVOKED are different answers: the first
        // means "not delegated yet, ask the ceremony partner", the second
        // means "this key is finished — relinking needs a fresh one". The
        // caller surfaces them differently, so they must not share a string.
        let own_id = compute_node_id(&own_pk);
        if incoming
            .revoked_devices
            .iter()
            .any(|r| r.device_id == own_id)
        {
            return Err(AdoptDocumentError::Verify(
                "this device's key is REVOKED in the incoming document: \
                 relinking requires a freshly minted device key"
                    .into(),
            ));
        }
        return Err(AdoptDocumentError::Verify(
            "document does not name this device's key".into(),
        ));
    };

    if let Some(time) = time {
        verify_device_window_at_publication_time(&incoming, idx, time)
            .map_err(|error| AdoptDocumentError::Verify(error.to_string()))?;
    }

    // The sk file first: a document on disk whose recorded index names a key
    // this directory cannot load is exactly the fail-closed state the
    // adopt_identity_document doc-comment warns about.
    std::fs::create_dir_all(veil_dir)?;
    save_identity_sk(veil_dir, own_identity_sk)?;
    write_document_and_index(veil_dir, &incoming, idx as u16)?;

    // Instance file, only when the dir has none. The id is the device_id
    // truncation — the SAME value this device has been publishing while it ran
    // on its degenerate single-key document, so adopting the family document
    // does not change which instance peers know it as.
    {
        use crate::instance::{LocalInstance, default_instance_path};
        let inst_path = default_instance_path(veil_dir);
        if !inst_path.exists() {
            let device_id = veil_crypto::identity::compute_node_id(&own_pk);
            let mut instance_id = [0u8; 16];
            instance_id.copy_from_slice(&device_id[..16]);
            LocalInstance {
                instance_id,
                label: "device".into(),
            }
            .save(&inst_path)
            .map_err(|e| AdoptDocumentError::Io(std::io::Error::other(e.to_string())))?;
        }
    }
    Ok(AdoptOutcome::Adopted {
        key_idx: idx as u16,
    })
}

/// Persist the device's identity_sk seed to
/// `<veil_dir>/device_identity_sk.bin` with restrictive
/// permissions. File is 32 raw bytes — no magic header because
/// an attacker with read access already has the secret material.
///
/// Phase 6 slice 6i — accepts `&SensitiveBytesN<32>` so the in-memory
/// copy that flows to disk is mlocked (or zeroize-only fallback).
pub fn save_identity_sk(
    veil_dir: &std::path::Path,
    seed: &SensitiveBytesN<32>,
) -> std::io::Result<()> {
    // cycle-7 MH3: route private-key persistence through the hardened
    // `atomic_write` (unpredictable getrandom tmp suffix + O_EXCL + O_NOFOLLOW
    // + 0o600 + fsync + parent-dir fsync) instead of a hand-rolled predictable
    // `path.with_extension("tmp")` + rename, which a local actor with write
    // access to `veil_dir` could pre-empt with a symlink to redirect the SK
    // write, and which skipped the parent-dir fsync (crash-window key loss).
    // Owner-only: this is the device's private key, and on Windows the plain
    // helper inherits the parent ACL (report14 V14-M8).
    let path = veil_dir.join(DEVICE_IDENTITY_SK_FILE);
    veil_util::atomic_write_owner_only(&path, seed.as_slice())
}

/// Load the device's identity_sk seed from
/// `<veil_dir>/device_identity_sk.bin`.  Returned in
/// `SensitiveBytesN<32>` (Phase 6 slice 6i) — mlocked when
/// `RLIMIT_MEMLOCK` permits, zeroize-on-drop fallback otherwise.
pub fn load_identity_sk(veil_dir: &std::path::Path) -> std::io::Result<SensitiveBytesN<32>> {
    let path = veil_dir.join(DEVICE_IDENTITY_SK_FILE);
    // audit U8: wipe the transient read buffer holding the raw Ed25519 SK on
    // every exit path (it is copied into the mlocked SensitiveBytesN below).
    // Mirrors master_file::load_master_seed_encrypted — cheap insurance against
    // a memory-disclosure / core-dump leaking the plaintext from freed heap.
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(std::fs::read(&path)?);
    if bytes.len() != 32 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("identity_sk file is {} bytes, expected 32", bytes.len()),
        ));
    }
    let mut out: SensitiveBytesN<32> = SensitiveBytesN::new();
    out.as_mut_slice().copy_from_slice(&bytes);
    Ok(out)
}

/// persist a Falcon-512 keypair (SK + PK) to
/// `<veil_dir>/device_identity_falcon.bin`. The two halves are
/// packed into a **single** length-prefixed file so a `tmp + rename`
/// write is genuinely atomic — there is no two-file partial-write
/// window where SK exists without PK or vice-versa.
///
/// File mode `0o600` (Unix). See [`DEVICE_IDENTITY_FALCON_FILE`] for
/// the wire format.
///
/// # Why a combined file
///
/// The previous implementation wrote two separate files
/// (SK + PK sidecar) and tried to coordinate two sequential renames.
/// On the second-rename-fails branch the rollback `remove_file(sk)`
/// destroyed the just-renamed SK — losing the user's identity on
/// any installer-retry / partial-disk-failure scenario. Combining
/// into one file makes the failure mode binary: either the rename
/// landed (file is fully present) or it didn't (file is fully
/// absent). No middle state.
pub fn save_identity_falcon_keypair(
    veil_dir: &std::path::Path,
    sk_bytes: &Zeroizing<Vec<u8>>,
    pk_bytes: &[u8],
) -> std::io::Result<()> {
    let path = veil_dir.join(DEVICE_IDENTITY_FALCON_FILE);

    // Build the file body in memory so we never write a partial header
    // to disk. The SK portion is held inside `Zeroizing<Vec<u8>>` so
    // the body buffer below is the temporary copy that crosses the I/O
    // boundary; we wipe it via `Zeroizing` too.
    let sk_len = u32::try_from(sk_bytes.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "SK exceeds u32::MAX")
    })?;
    let pk_len = u32::try_from(pk_bytes.len()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "PK exceeds u32::MAX")
    })?;
    let mut body: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(
        4 + 1 + 4 + sk_bytes.len() + 4 + pk_bytes.len(),
    ));
    body.extend_from_slice(DEVICE_IDENTITY_FALCON_MAGIC);
    body.push(DEVICE_IDENTITY_FALCON_VERSION);
    body.extend_from_slice(&sk_len.to_be_bytes());
    body.extend_from_slice(&sk_bytes[..]);
    body.extend_from_slice(&pk_len.to_be_bytes());
    body.extend_from_slice(pk_bytes);

    // cycle-7 MH3: hardened atomic write (O_EXCL + O_NOFOLLOW + 0o600 +
    // fsync + parent-dir fsync) — replaces the predictable-tmp + rename dance.
    // The combined SK+PK body keeps the write atomic (no SK-without-PK window),
    // and owner-only because it carries the SK (report14 V14-M8).
    veil_util::atomic_write_owner_only(&path, &body)
}

/// load a Falcon-512 keypair from the
/// combined-file layout written by [`save_identity_falcon_keypair`].
/// Returns `(sk_bytes, pk_bytes)`. SK is wrapped in
/// `Zeroizing<Vec<u8>>` so it gets wiped on drop.
pub fn load_identity_falcon_keypair(
    veil_dir: &std::path::Path,
) -> std::io::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let path = veil_dir.join(DEVICE_IDENTITY_FALCON_FILE);
    // audit U8: the read buffer holds the full Falcon SK plaintext; wipe it on
    // drop (decode_falcon_keypair copies the SK half into its own Zeroizing).
    let bytes: Zeroizing<Vec<u8>> = Zeroizing::new(std::fs::read(&path)?);
    if bytes.len() > DEVICE_IDENTITY_FALCON_MAX_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} oversized: {} B > {} B cap",
                DEVICE_IDENTITY_FALCON_FILE,
                bytes.len(),
                DEVICE_IDENTITY_FALCON_MAX_BYTES,
            ),
        ));
    }
    decode_falcon_keypair(&bytes)
}

/// Decode the keypair body produced by [`save_identity_falcon_keypair`].
/// Pulled out so unit tests can drive the parser without touching
/// the filesystem.
fn decode_falcon_keypair(bytes: &[u8]) -> std::io::Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    use std::io::{Error, ErrorKind};
    if bytes.len() < 4 + 1 + 4 + 4 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "{} truncated: {} B < min header",
                DEVICE_IDENTITY_FALCON_FILE,
                bytes.len(),
            ),
        ));
    }
    if &bytes[0..4] != DEVICE_IDENTITY_FALCON_MAGIC {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{} bad magic", DEVICE_IDENTITY_FALCON_FILE),
        ));
    }
    let version = bytes[4];
    if version != DEVICE_IDENTITY_FALCON_VERSION {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "{} unsupported version {} (expected {})",
                DEVICE_IDENTITY_FALCON_FILE, version, DEVICE_IDENTITY_FALCON_VERSION,
            ),
        ));
    }
    let sk_len = u32::from_be_bytes(bytes[5..9].try_into().expect("len 4")) as usize;
    let sk_off: usize = 9;
    let sk_end = sk_off
        .checked_add(sk_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "sk_len overflow"))?;
    if sk_end + 4 > bytes.len() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{} truncated SK", DEVICE_IDENTITY_FALCON_FILE),
        ));
    }
    let sk = Zeroizing::new(bytes[sk_off..sk_end].to_vec());
    let pk_len_off = sk_end;
    let pk_len =
        u32::from_be_bytes(bytes[pk_len_off..pk_len_off + 4].try_into().expect("len 4")) as usize;
    let pk_off = pk_len_off + 4;
    let pk_end = pk_off
        .checked_add(pk_len)
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "pk_len overflow"))?;
    if pk_end > bytes.len() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{} truncated PK", DEVICE_IDENTITY_FALCON_FILE),
        ));
    }
    if pk_end != bytes.len() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!("{} trailing bytes after PK", DEVICE_IDENTITY_FALCON_FILE,),
        ));
    }
    let pk = bytes[pk_off..pk_end].to_vec();
    Ok((sk, pk))
}

/// follow-up + / : unified loader.
/// Inspects `veil_dir` and returns whichever flavour of identity
/// SK is present:
///
/// * If `device_identity_sk.bin` exists → returns Ed25519 variant.
/// * Else if `device_identity_falcon.bin` exists → returns Falcon-512
///   variant (combined SK+PK file, atomic write semantics).
/// * Else → `NotFound` error.
///
/// If BOTH are present, Ed25519 wins (legacy preference; operators
/// should remove the unused file to make the choice explicit).
pub fn load_identity_signing_key(
    veil_dir: &std::path::Path,
) -> std::io::Result<crate::signing_key::IdentitySigningKey> {
    let ed_path = veil_dir.join(DEVICE_IDENTITY_SK_FILE);
    if ed_path.exists() {
        let seed = load_identity_sk(veil_dir)?;
        return Ok(crate::signing_key::IdentitySigningKey::from_ed25519_seed(
            *seed.as_array(),
        ));
    }
    let fa_path = veil_dir.join(DEVICE_IDENTITY_FALCON_FILE);
    if fa_path.exists() {
        let (sk_bytes, pk_bytes) = load_identity_falcon_keypair(veil_dir)?;
        return crate::signing_key::IdentitySigningKey::from_falcon512_bytes(&sk_bytes, &pk_bytes)
            .map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Falcon-512 keypair decode error: {e}"),
                )
            });
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!(
            "no identity SK file in `{}` (looked for `{}` and `{}`)",
            veil_dir.display(),
            DEVICE_IDENTITY_SK_FILE,
            DEVICE_IDENTITY_FALCON_FILE,
        ),
    ))
}

/// Filename carrying a 2-byte (u16 big-endian) per-device override
/// for which `identity_keys[..]` slot this device's `identity_sk`
/// corresponds to. Written by the target side of the pairing
/// ceremony when the device on-disk copy of the
/// `IdentityDocument` has `sig_key_idx` pointing at *another*
/// device's subkey — the target's subkey lives at a different
/// index, and `load_from_dir` honours this file over
/// `document.sig_key_idx` when present. Absent for source-side
/// devices, preserving the legacy one-device layout.
pub const DEVICE_SIG_KEY_IDX_FILE: &str = "device_sig_key_idx.bin";

/// Persist the per-device `sig_key_idx` override (2 bytes, BE).
/// Paired targets call this after `pair-accept` so subsequent
/// `SovereignIdentity::load_from_dir` picks the correct subkey.
pub fn save_device_sig_key_idx(
    veil_dir: &std::path::Path,
    sig_key_idx: u16,
) -> std::io::Result<()> {
    // cycle-7 MH3: hardened atomic write (the previous path used a bare
    // `File::create` with no 0o600 mode and a predictable tmp name).
    let path = veil_dir.join(DEVICE_SIG_KEY_IDX_FILE);
    veil_util::atomic_write(&path, &sig_key_idx.to_be_bytes())
}

/// Load the per-device `sig_key_idx` override. Returns `Ok(None)`
/// when the file is absent (i.e., source-side device — caller
/// should fall back to `document.sig_key_idx`).
pub fn load_device_sig_key_idx(veil_dir: &std::path::Path) -> std::io::Result<Option<u16>> {
    let path = veil_dir.join(DEVICE_SIG_KEY_IDX_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            if bytes.len() != 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "device_sig_key_idx file is {} bytes, expected 2",
                        bytes.len()
                    ),
                ));
            }
            Ok(Some(u16::from_be_bytes([bytes[0], bytes[1]])))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Errors raised by [`save_paired_target_state`]. Distinct from
/// [`RotateIdentityError`] because the pair-accept path has its own
/// error surface (no master-seed mismatch check, no revocation, no
/// PoW mining).
#[derive(Debug, thiserror::Error)]
pub enum PairedTargetPersistError {
    #[error("paired target persist: i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("paired target persist: instance file: {0}")]
    Instance(#[from] crate::instance::InstanceFileError),
    #[error(
        "paired target persist: sig_key_idx {idx} out of bounds \
         (document has {n_keys} keys)"
    )]
    SigKeyIdxOutOfBounds { idx: u16, n_keys: usize },
}

/// Atomically persist the four files a target device needs after a
/// successful pair-accept ceremony:
///
/// `identity_document.bin` — source's updated doc carrying the
/// target's freshly master-certified `IdentityKey`.
/// `device_identity_sk.bin` — target's fresh Ed25519 SK seed.
/// `device_sig_key_idx.bin` — u16 big-endian pointing at the
/// target's subkey slot (since the doc's own `sig_key_idx`
/// points at the *source's* active subkey).
/// `instance_id` — `LocalInstance` with the target's fresh
/// `target_instance_id` + operator-chosen label.
///
/// Writes each file atomically (tmp → rename). Rolls forward on
/// partial failure — caller is expected to retry on I/O error
/// rather than running the ceremony again.
pub fn save_paired_target_state(
    veil_dir: &std::path::Path,
    document: &IdentityDocument,
    identity_sk_seed: &SensitiveBytesN<32>,
    sig_key_idx: u16,
    target_instance_id: [u8; 16],
    instance_label: impl Into<String>,
) -> Result<(), PairedTargetPersistError> {
    use crate::instance::{LocalInstance, default_instance_path};

    if (sig_key_idx as usize) >= document.identity_keys.len() {
        return Err(PairedTargetPersistError::SigKeyIdxOutOfBounds {
            idx: sig_key_idx,
            n_keys: document.identity_keys.len(),
        });
    }

    std::fs::create_dir_all(veil_dir)?;

    // 1. IdentityDocument.
    atomic_write(&veil_dir.join(IDENTITY_DOCUMENT_FILE), &document.encode())?;

    // 2. identity_sk seed (0o600 on Unix).
    save_identity_sk(veil_dir, identity_sk_seed)?;

    // 3. sig_key_idx override.
    save_device_sig_key_idx(veil_dir, sig_key_idx)?;

    // 4. instance_id file.
    let instance = LocalInstance {
        instance_id: target_instance_id,
        label: instance_label.into(),
    };
    instance.save(&default_instance_path(veil_dir))?;

    Ok(())
}

use veil_util::atomic_write;

// ── Pretty-printer ───────────────────────────────────────────────────────────

/// Format an `IdentityDocument` summary for user-facing display.
/// Used by the CLI `identity show` flow; safe to include in app
/// logs because it hides all secret material.
pub fn format_identity_summary(doc: &IdentityDocument, instance: &LocalInstance) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(&mut s, "node_id:        {}", hex_encode(&doc.node_id));
    let _ = writeln!(
        &mut s,
        "master_algo:        {}",
        match doc.master_algo {
            0 => "ed25519",
            2 => "falcon512",
            3 => "ed25519+falcon512",
            4 => "ed25519+falcon1024",
            other => {
                return format!("unknown master algo byte {other}");
            }
        }
    );
    let _ = writeln!(&mut s, "issued_at_unix:     {}", doc.issued_at_unix);
    let _ = writeln!(&mut s, "valid_until_unix:   {}", doc.valid_until_unix);
    let _ = writeln!(&mut s, "identity_keys:      {}", doc.identity_keys.len());
    for (i, key) in doc.identity_keys.iter().enumerate() {
        let _ = writeln!(
            &mut s,
            "  [{i}] device_id = {}, algo = {}, valid_until = {}",
            hex_encode(&key.device_id),
            key.algo,
            key.valid_until_unix,
        );
    }
    let _ = writeln!(
        &mut s,
        "local_instance_id:  {}  (label = {:?})",
        hex_encode(&instance.instance_id),
        instance.label,
    );
    s
}

fn hex_encode(bytes: &[u8]) -> String {
    veil_util::bytes_to_hex(bytes)
}

// ── Path helpers ─────────────────────────────────────────────────────────────

/// Default identity-state directory path. Callers that want the
/// standard veil layout use this; tests pass a `tempfile` dir.
pub fn default_identity_dir() -> std::io::Result<PathBuf> {
    use std::env;
    let dir = if let Ok(custom) = env::var("VEIL_IDENTITY_DIR") {
        PathBuf::from(custom)
    } else if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".config").join("veil")
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no HOME env var and no VEIL_IDENTITY_DIR",
        ));
    };
    Ok(dir)
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {

    /// Every file that holds a private key is written with an explicit
    /// owner-only ACL, not with the plain helper.
    ///
    /// A STRUCTURAL guard, because the difference is invisible where these
    /// tests run: on POSIX `atomic_write_owner_only` is byte-for-byte
    /// `atomic_write` — `0o600` comes from the `open(2)` that creates the
    /// staging file either way. On WINDOWS the plain helper lets the published
    /// file inherit the parent directory's ACL, and a private key in a
    /// directory somebody chose for their own reasons is then readable by
    /// whoever that ACL admits (report14 V14-M8).
    ///
    /// So what is asserted is the call, in the functions that write secrets.
    /// A document or a key index is not one of them and keeps the plain
    /// helper.
    #[test]
    fn every_private_key_file_is_written_owner_only() {
        const SECRET_WRITERS: &[&str] = &[
            "pub fn save_master_falcon_keypair(",
            "pub fn save_identity_sk(",
            "pub fn save_identity_falcon_keypair(",
        ];
        let src = include_str!("sovereign_flow.rs");
        for start in SECRET_WRITERS {
            let at = src.find(start).unwrap_or_else(|| {
                panic!("{start} is gone — this guard names a function that no longer exists")
            });
            // Up to the next top-level item: enough to cover the body.
            let rest = &src[at + start.len()..];
            let body_end = rest.find("\npub fn ").unwrap_or(rest.len());
            let body = &rest[..body_end];
            assert!(
                body.contains("atomic_write_owner_only("),
                "{start} must publish its secret owner-only"
            );
            assert!(
                !body.contains("veil_util::atomic_write(") && !body.contains(" atomic_write("),
                "{start} still writes a private key with the plain helper, \
                 which inherits the parent ACL on Windows"
            );
        }

        // The master file's encrypted blob goes through its own helper.
        let master = include_str!("master_file.rs");
        let at = master
            .find("fn write_file_atomically_secure(")
            .expect("the master file writer is gone");
        let body = &master[at..];
        let end = body.find("\n// ").unwrap_or(body.len());
        assert!(
            body[..end].contains("atomic_write_owner_only("),
            "the encrypted master secret must be written owner-only"
        );
    }
    use super::*;

    use crate::master_file::load_master_seed_encrypted;
    use crate::master_seed::decode_master_seed_from_phrase;
    use crate::verify::verify_identity_document;

    #[test]
    fn rotate_options_debug_redacts_master_seed() {
        // diff-audit M7: a derived Debug would dump the raw master seed. The
        // manual impl must redact it. (CreateIdentityOutput / TargetTransport-
        // Outcome use the identical manual-redact pattern; this is the cheaply
        // constructible one — no IdentityDocument fixture needed.)
        let opts = RotateIdentityOptions {
            veil_dir: std::path::PathBuf::from("/tmp/veil-x"),
            master_seed: Zeroizing::new([0xAB; MASTER_SEED_LEN]),
            now_unix: 1,
            valid_until_unix: 2,
        };
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("<redacted>"), "must mark master_seed redacted");
        assert!(
            !dbg.contains("171"),
            "raw seed byte 0xAB (171) must not appear in Debug: {dbg}"
        );
    }

    /// PoW difficulty kept at 0 (dropped document-level
    /// PoW); retained as an inert field on `CreateIdentityOptions`.
    const TEST_POW_DIFFICULTY: u32 = 0;

    fn tempdir() -> PathBuf {
        crate::test_support::scratch_dir("veil-sovereign-flow")
    }

    fn test_opts(dir: PathBuf) -> CreateIdentityOptions {
        let issued = 1_700_000_000u64;
        CreateIdentityOptions {
            veil_dir: dir,
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "test-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
        }
    }

    // ── delegate_device ────────────────────────────────────────
    //
    // What makes one identity hold several devices. The alternative is not
    // "several documents": two devices that each restore the same phrase
    // publish two documents under the SAME node_id, whichever republishes last
    // wins, and the loser drops out of the identity layer while still believing
    // it is online.

    const DELEGATE_NOW: u64 = 1_700_000_000;

    fn provision(dir: PathBuf, seed: Zeroizing<[u8; MASTER_SEED_LEN]>) -> RestoreIdentityOutput {
        restore_identity(RestoreIdentityOptions {
            veil_dir: dir,
            master: MasterRecovery::Seed(seed),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "device".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: DELEGATE_NOW,
            valid_until_unix: DELEGATE_NOW + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
            master_falcon_keypair_bytes: None,
            device_sk_seed: None,
        })
        .expect("provision")
    }

    /// This device's own public key, as the delegation names it.
    fn device_pubkey(dir: &Path) -> Vec<u8> {
        let seed = load_identity_sk(dir).expect("identity_sk");
        SigningKey::from_bytes(seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec()
    }

    fn delegate_opts(
        dir: PathBuf,
        seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
        pk: Vec<u8>,
    ) -> DelegateDeviceOptions {
        DelegateDeviceOptions {
            veil_dir: dir,
            master: MasterSecret::Seed(seed),
            device_pubkey: pk,
            now_unix: DELEGATE_NOW,
            valid_until_unix: DELEGATE_NOW + 7 * 86_400,
            out_path: None,
        }
    }

    #[test]
    fn delegate_device_admits_a_second_device_and_the_document_still_verifies() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        // Two devices, one identity: same node_id, different keys. That is the
        // precondition the whole mechanism rests on.
        assert_ne!(device_pubkey(&a), device_pubkey(&b));

        let out = delegate_device(delegate_opts(a.clone(), seed.clone(), device_pubkey(&b)))
            .expect("delegate");

        assert_eq!(out.new_key_idx, 1);
        assert_eq!(out.document.identity_keys.len(), 2);
        assert!(!out.signed_by_new_key, "the local subkey signs");
        assert_eq!(
            out.document.sig_key_idx, 0,
            "the local device keeps signing"
        );
        verify_identity_document(&out.document, DELEGATE_NOW)
            .expect("a delegated document must verify");
        // And it is on disk, not merely returned — the node reads the file.
        let reread =
            IdentityDocument::decode(&std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        assert_eq!(reread.identity_keys.len(), 2);
    }

    /// The index must name the key that SIGNED, not the one that signed last.
    ///
    /// A device holding a document signed by ANOTHER device — which is every
    /// paired target, and any device that adopted a sibling's copy — signs
    /// with its own subkey when it delegates or renews a third device. The
    /// index moved only when the key being delegated happened to be the local
    /// one, so in this case the document went out signed by B while
    /// `sig_key_idx` still named A. It wrote and it published, and every
    /// verifier answered DocumentSigInvalid (report27 V11).
    #[test]
    fn delegating_a_third_device_names_the_key_that_actually_signs() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        let c = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        provision(c.clone(), seed.clone());

        // A admits B; the document A writes is signed by A at index 0.
        let out = delegate_device(delegate_opts(a.clone(), seed.clone(), device_pubkey(&b)))
            .expect("delegate B");
        assert_eq!(out.document.sig_key_idx, 0, "premise: A signed it");
        // B takes that document — the paired-target shape: a document signed
        // by the source, and a local signer of its own at another index.
        std::fs::copy(
            a.join(IDENTITY_DOCUMENT_FILE),
            b.join(IDENTITY_DOCUMENT_FILE),
        )
        .unwrap();
        let b_idx = out
            .document
            .identity_keys
            .iter()
            .position(|k| k.pubkey == device_pubkey(&b))
            .expect("B is in the document") as u16;
        assert_ne!(b_idx, 0, "premise: B is not the key the document names");

        // Now B admits C. B signs, because B's is the only device secret here.
        let out = delegate_device(delegate_opts(b.clone(), seed.clone(), device_pubkey(&c)))
            .expect("delegate C");

        assert!(
            !out.signed_by_new_key,
            "premise: the key being delegated is C's, not the signer's"
        );
        assert_eq!(
            out.document.sig_key_idx, b_idx,
            "the document is signed by B and names identity_keys[{}] — a \
             verifier checks B's signature against that key and refuses",
            out.document.sig_key_idx
        );
        verify_identity_document(&out.document, DELEGATE_NOW).expect(
            "a document a device wrote for its own family must verify — this \
             one went out unverifiable",
        );
    }

    // THE CASE AN APP NEEDS. A device restored from the phrase holds the master
    // and its own fresh key, receives the other device's document, and must add
    // itself — it cannot sign with the previous signer's subkey, because that
    // secret is on the other machine.
    #[test]
    fn delegate_device_signs_with_the_new_key_when_delegating_itself() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());

        // B receives A's document, replacing its own single-key one.
        std::fs::copy(
            a.join(IDENTITY_DOCUMENT_FILE),
            b.join(IDENTITY_DOCUMENT_FILE),
        )
        .unwrap();

        let out = delegate_device(delegate_opts(b.clone(), seed.clone(), device_pubkey(&b)))
            .expect("self-delegate");

        assert!(out.signed_by_new_key);
        assert_eq!(out.document.sig_key_idx, out.new_key_idx);
        assert_eq!(out.document.identity_keys.len(), 2);
        verify_identity_document(&out.document, DELEGATE_NOW)
            .expect("a self-delegated document must verify");
        // Both devices are in it, and the identity did not move.
        let keys: Vec<&Vec<u8>> = out
            .document
            .identity_keys
            .iter()
            .map(|k| &k.pubkey)
            .collect();
        assert!(keys.contains(&&device_pubkey(&a)));
        assert!(keys.contains(&&device_pubkey(&b)));
    }

    #[test]
    fn delegate_device_refuses_a_master_that_is_not_this_identity() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let other = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed);

        // A wrong phrase must fail HERE. Left unchecked it produces a document
        // that verifies against a different identity, and the fault surfaces
        // much later as peers refusing a node they cannot resolve.
        let err = delegate_device(delegate_opts(a, other, device_pubkey(&b))).unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::WrongMaster { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn delegate_device_refuses_a_key_already_in_the_document() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        provision(a.clone(), seed.clone());
        let own = device_pubkey(&a);
        let err = delegate_device(delegate_opts(a, seed, own)).unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::AlreadyPresent { idx: 0 }),
            "got {err:?}"
        );
    }

    #[test]
    fn delegate_device_refuses_a_pubkey_of_the_wrong_length() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        provision(a.clone(), seed.clone());
        let err = delegate_device(delegate_opts(a, seed, vec![7u8; 31])).unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::PubkeyLength(31)),
            "got {err:?}"
        );
    }

    #[test]
    fn delegate_device_refuses_a_freshness_window_out_of_range() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        let mut opts = delegate_opts(a.clone(), seed.clone(), device_pubkey(&b));
        opts.valid_until_unix = opts.now_unix; // zero window
        assert!(matches!(
            delegate_device(opts).unwrap_err(),
            DelegateDeviceError::FreshnessWindowTooLong { secs: 0 }
        ));

        let mut opts = delegate_opts(a, seed, device_pubkey(&b));
        opts.valid_until_unix = opts.now_unix + MAX_FRESHNESS_WINDOW_SECS + 1;
        assert!(matches!(
            delegate_device(opts).unwrap_err(),
            DelegateDeviceError::FreshnessWindowTooLong { .. }
        ));
    }

    #[test]
    fn delegate_device_says_so_when_there_is_no_document() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let empty = tempdir();
        let err = delegate_device(delegate_opts(empty, seed, vec![9u8; 32])).unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::NoDocument(_)),
            "got {err:?}"
        );
    }

    // ── adopt_identity_document ────────────────────────────────

    // THE ROUND TRIP, and the assertion that matters is not "two keys" — it is
    // that BOTH directories still load. `sig_key_idx` inside the document names
    // whichever subkey signed it, so the device that merely adopts must record
    // its OWN index separately; without that it tries to sign with a key it does
    // not have, the loader rejects the mismatch, and the node comes up with no
    // identity at all from a merge that looked like it worked.
    #[test]
    fn adopting_in_both_directions_leaves_two_loadable_devices() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());

        // B receives A's document and is not in it: it appends itself.
        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let first = adopt_identity_document(
            &b,
            &a_doc,
            MasterSecret::Seed(seed.clone()),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .expect("B merges");
        assert!(matches!(first, AdoptOutcome::Delegated { .. }));

        // A receives the merged document back and IS in it: nothing to append.
        let merged = std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let second = adopt_identity_document(
            &a,
            &merged,
            MasterSecret::Seed(seed.clone()),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .expect("A adopts");
        assert!(
            matches!(second, AdoptOutcome::Adopted { .. }),
            "got {second:?}"
        );
        assert_ne!(
            first.key_idx(),
            second.key_idx(),
            "the two devices are different subkeys"
        );

        // The proof: both directories load, under one identity, as two devices.
        let sov_a = SovereignIdentity::load_from_dir(&a).expect("A loads");
        let sov_b = SovereignIdentity::load_from_dir(&b).expect("B loads");
        assert_eq!(sov_a.node_id(), sov_b.node_id(), "one identity");
        assert_ne!(
            sov_a.active_instance_id(),
            sov_b.active_instance_id(),
            "two devices"
        );
        assert_eq!(sov_a.document.identity_keys.len(), 2);
        assert_eq!(sov_b.document.identity_keys.len(), 2);
    }

    // ── adopt_named_identity_document ──────────────────────────
    //
    // The no-master path. The live shape it exists for: a freshly installed
    // device holds a mined temporary identity — no phrase, no master config,
    // no document — and receives over the linking ceremony a document into
    // which the source device already delegated ITS key.

    #[test]
    fn named_adopt_takes_a_document_that_names_this_device() {
        use crate::sovereign::SovereignIdentity;
        use ed25519_dalek::SigningKey as EdSk;

        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;

        // The ceremony's source side: delegate the fresh device's pubkey.
        let dev_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        let dev_pk = EdSk::from_bytes(dev_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed, dev_pk.clone())).unwrap();
        let doc_bytes = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        // The receiving side: an empty dir and the device's own sk. No master.
        let fresh = tempdir();
        std::fs::create_dir_all(&fresh).unwrap();
        let outcome = adopt_named_identity_document(&fresh, &doc_bytes, &dev_seed, DELEGATE_NOW)
            .expect("named adopt");
        assert!(matches!(outcome, AdoptOutcome::Adopted { key_idx: 1 }));

        // The state the whole mechanism exists to produce: the dir LOADS,
        // as this device, under the master's identity.
        let sov = SovereignIdentity::load_from_dir(&fresh).expect("fresh dir loads");
        let master_sov = SovereignIdentity::load_from_dir(&master).unwrap();
        assert_eq!(sov.node_id(), master_sov.node_id(), "one identity");
        assert_eq!(
            sov.document.identity_keys[1].pubkey, dev_pk,
            "our key, at our recorded index"
        );

        // The instance file exists and carries the device_id truncation — the
        // id this device was already publishing before the adopt.
        let inst =
            crate::instance::LocalInstance::load(&crate::instance::default_instance_path(&fresh))
                .expect("instance file");
        let device_id = veil_crypto::identity::compute_node_id(&dev_pk);
        assert_eq!(inst.instance_id, device_id[..16], "instance id is stable");
    }

    // THE ROLLBACK REGRESSION, measured live: A delegated a third key, a
    // sibling that missed it kept announcing its two-key copy, A adopted it
    // wholesale ("it names me"), and the third key vanished from the family —
    // with every row that writer ever signed going back to "unverifiable".
    #[test]
    fn adopting_a_stale_subset_document_drops_no_keys() {
        use crate::sovereign::SovereignIdentity;
        use ed25519_dalek::SigningKey as EdSk;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        provision(a.clone(), seed.clone());
        let stale = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        // A grows: a retro-delegated writer key.
        let writer_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x51u8; 32]);
        let writer_pk = EdSk::from_bytes(writer_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(a.clone(), seed.clone(), writer_pk.clone())).unwrap();
        assert_eq!(
            IdentityDocument::decode(&std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap()
                .identity_keys
                .len(),
            2
        );

        // The stale one-key document comes back — master path.
        let out = adopt_identity_document(
            &a,
            &stale,
            MasterSecret::Seed(seed.clone()),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .expect("adopt");
        assert!(matches!(out, AdoptOutcome::Adopted { .. }));
        let doc = IdentityDocument::decode(&std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap())
            .unwrap();
        assert_eq!(doc.identity_keys.len(), 2, "stale adopt must not shrink");
        assert!(
            doc.identity_keys.iter().any(|k| k.pubkey == writer_pk),
            "the delegated writer key survives"
        );
        SovereignIdentity::load_from_dir(&a).expect("still loads");
    }

    #[test]
    fn named_adopt_unions_a_stale_document_too() {
        use crate::sovereign::SovereignIdentity;
        use ed25519_dalek::SigningKey as EdSk;

        // Master provisions, delegates the device, hands over the document.
        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;
        let one_key_doc = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let dev_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        let dev_pk = EdSk::from_bytes(dev_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed.clone(), dev_pk)).unwrap();
        let two_key_doc = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let fresh = tempdir();
        std::fs::create_dir_all(&fresh).unwrap();
        adopt_named_identity_document(&fresh, &two_key_doc, &dev_seed, DELEGATE_NOW)
            .expect("first adopt");

        // The stale ONE-key document arrives (does not even name us). The
        // union keeps our key, and the call reports our recorded index.
        let out = adopt_named_identity_document(&fresh, &one_key_doc, &dev_seed, DELEGATE_NOW)
            .expect("stale adopt");
        assert!(matches!(out, AdoptOutcome::Adopted { key_idx: 1 }));
        let doc =
            IdentityDocument::decode(&std::fs::read(fresh.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        assert_eq!(doc.identity_keys.len(), 2, "nothing shrank");
        SovereignIdentity::load_from_dir(&fresh).expect("still loads");

        // And a genuinely new key arriving later is UNIONED in.
        let third_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x77u8; 32]);
        let third_pk = EdSk::from_bytes(third_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed, third_pk.clone())).unwrap();
        let three_key_doc = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        adopt_named_identity_document(&fresh, &three_key_doc, &dev_seed, DELEGATE_NOW)
            .expect("union adopt");
        let doc =
            IdentityDocument::decode(&std::fs::read(fresh.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        assert_eq!(doc.identity_keys.len(), 3, "the new key is unioned in");
        assert!(doc.identity_keys.iter().any(|k| k.pubkey == third_pk));
        SovereignIdentity::load_from_dir(&fresh).expect("still loads after union");
    }

    /// Every file in `dir`, sorted, contents included — the only comparison
    /// that can tell "wrote nothing" from "wrote something equivalent".
    fn dir_snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry"))
            .filter(|e| e.path().is_file())
            .map(|e| {
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).expect("read file"),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// A previous state that cannot be READ is not a previous state that was
    /// ABSENT, and only one of the two can be put back.
    ///
    /// The capture was `std::fs::read(..).ok()`, which answers `None` for
    /// both. `restore` reads `None` as "there was nothing here" and DELETES,
    /// so a document that was present the whole time — merely unreadable for a
    /// moment — was removed by the compensation that exists to protect it.
    /// `load_from_dir` then fails closed and the node comes up with no
    /// identity at all.
    ///
    /// Arranged so the two behaviours differ: the document is unreadable
    /// (mode 000) but still WRITABLE through temp+rename, which needs
    /// directory permission rather than file permission, and the index path is
    /// a directory so the second write fails. Old code: document written,
    /// index refused, document deleted. New code: refuses before touching
    /// anything.
    #[cfg(unix)]
    /// report12 V-M4: a rollback that fails leaves the directory in the state
    /// this function promises never to leave it in. It used to say so only in
    /// a log, while the caller was handed the ORIGINAL write error — so a
    /// process with logging off could not tell "the write failed and nothing
    /// changed" from "the write failed and the directory is half-written".
    /// Those call for different answers, so they are different errors.
    #[test]
    fn a_rollback_that_fails_reaches_the_caller_and_is_not_only_logged() {
        use std::os::unix::fs::PermissionsExt;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let d = tempdir();
        provision(d.clone(), seed.clone());
        let doc_path = d.join(IDENTITY_DOCUMENT_FILE);
        let doc = IdentityDocument::decode(&std::fs::read(&doc_path).unwrap()).unwrap();

        // A directory nothing can be created in: the write fails, and so does
        // putting the previous document back. Reading still works, so the
        // capture before it succeeds — which is what makes this the rollback
        // path rather than the capture path next door.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(d.join("probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(d.join("probe"));
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            // Running as root: the mode is not enforced, so neither write can
            // be made to fail. Say so rather than pass vacuously.
            eprintln!("skipped: running as root, mode 500 is not enforced");
            return;
        }

        let err = write_document_and_index(&d, &doc, 0).unwrap_err();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            matches!(err, AdoptDocumentError::RollbackFailed { .. }),
            "a failed rollback must reach the caller as itself, got {err:?}"
        );
        assert!(
            doc_path.exists(),
            "and the document that was there all along must still be there"
        );
    }

    // POSIX modes are how this arrangement is made — a file that exists and
    // cannot be read. Windows expresses that through ACLs, so the test is
    // gated exactly like the rollback one above it, which was gated and this
    // one was not. Ungated, it did not merely skip on Windows: it took the
    // whole crate's test build down with it, so NOTHING in veil-identity was
    // runnable there — including the guard that every private-key file is
    // published owner-only.
    #[cfg(unix)]
    #[test]
    fn a_previous_state_that_cannot_be_read_is_never_treated_as_absent() {
        use std::os::unix::fs::PermissionsExt;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let d = tempdir();
        provision(d.clone(), seed.clone());
        let doc_path = d.join(IDENTITY_DOCUMENT_FILE);
        let doc = IdentityDocument::decode(&std::fs::read(&doc_path).unwrap()).unwrap();

        // The second write must fail: a directory where the index file goes.
        let idx_path = d.join(DEVICE_SIG_KEY_IDX_FILE);
        let _ = std::fs::remove_file(&idx_path);
        std::fs::create_dir(&idx_path).unwrap();

        // The document becomes unreadable, and stays present.
        std::fs::set_permissions(&doc_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read(&doc_path).is_ok() {
            // Running as root: the mode is not enforced, so this arrangement
            // cannot be made. Say so rather than pass vacuously.
            eprintln!("skipped: running as root, mode 000 is not enforced");
            return;
        }

        let err = write_document_and_index(&d, &doc, 0).unwrap_err();
        assert!(
            matches!(err, AdoptDocumentError::Io(_)),
            "an uncapturable previous state must be an io error, got {err:?}"
        );
        std::fs::set_permissions(&doc_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            doc_path.exists(),
            "the document was present the whole time and must still be there"
        );
        assert!(
            !std::fs::read(&doc_path).unwrap().is_empty(),
            "and it must still hold its bytes, not an empty file"
        );
    }

    /// A REFUSED adopt must not have already replaced the document.
    ///
    /// Revocation makes the case ordinary rather than theoretical: a
    /// tombstoned device is not named in its siblings' announcements, so it
    /// takes the append-myself branch, and that branch is refused — a
    /// tombstoned key can never come back. The old code staged the incoming
    /// document to disk BEFORE asking, so the refusal returned an `Err` over a
    /// directory whose `identity_document.bin` named no key this device holds.
    /// `load_from_dir` fails closed on exactly that, and re-running the adopt
    /// could not repair it: the same branch refused again, forever. Comparing
    /// the whole directory byte-for-byte is the assertion; comparing only the
    /// document would pass on a write that happened to round-trip.
    #[test]
    fn a_refused_adopt_leaves_the_directory_byte_for_byte_unchanged() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());

        // A admits B and then retires it, which is what puts B's key behind a
        // master-signed tombstone in everything A announces from now on.
        let b_pk = device_pubkey(&b);
        delegate_device(delegate_opts(a.clone(), seed.clone(), b_pk.clone())).unwrap();
        let b_id = veil_crypto::identity::compute_node_id(&b_pk);
        assert!(
            revoke_identity_device(&a, MasterSecret::Seed(seed.clone()), &b_id, DELEGATE_NOW)
                .expect("revoke"),
        );
        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let before = dir_snapshot(&b);
        let err = adopt_identity_document(
            &b,
            &a_doc,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .expect_err("a tombstoned key can never re-delegate itself");
        assert!(
            matches!(
                err,
                AdoptDocumentError::Delegate(DelegateDeviceError::Revoked { .. })
            ),
            "got {err:?}"
        );
        assert_eq!(
            before,
            dir_snapshot(&b),
            "a refused adopt must leave the directory exactly as it found it"
        );
        SovereignIdentity::load_from_dir(&b)
            .expect("the refused device still holds its own identity");
    }

    // ── revoke_identity_device ─────────────────────────────────

    /// Bare documents for the merge itself. The union reads key sets and
    /// tombstones and nothing else, so signatures are not what these are
    /// about — the ceremonies above cover those.
    fn doc_with(keys: Vec<veil_proto::identity_document::IdentityKey>) -> IdentityDocument {
        IdentityDocument {
            node_id: [7u8; 32],
            master_algo: veil_proto::identity_document::ALGO_ED25519,
            master_pubkey: vec![1u8; 32],
            issued_at_unix: 1_000,
            valid_until_unix: 2_000,
            sig_key_idx: 0,
            identity_keys: keys,
            revoked_devices: Vec::new(),
            document_sig: vec![0u8; 64],
        }
    }

    fn key_valid_until(n: u8, until: u64) -> veil_proto::identity_document::IdentityKey {
        let pubkey = vec![n; 32];
        veil_proto::identity_document::IdentityKey {
            algo: veil_proto::identity_document::ALGO_ED25519,
            device_id: veil_crypto::identity::compute_node_id(&pubkey),
            pubkey,
            valid_from_unix: 0,
            valid_until_unix: until,
            // The cert differs with the renewal, which is the point: same key,
            // new endorsement.
            master_sig: vec![until as u8; 64],
        }
    }

    /// A renewal of a key the device keeps must reach the merged document.
    ///
    /// A renewal re-issues the master's endorsement over the SAME pubkey with
    /// a later `valid_until_unix` and a fresh `master_sig`. The union matched
    /// on the pubkey alone, called it "already have it", and kept the old
    /// cert — so adoption reported success while the renewal went no further
    /// and every copy expired on the schedule the renewal existed to move
    /// (report27 V10).
    #[test]
    fn a_renewal_of_a_key_we_already_hold_replaces_its_certificate() {
        let local = doc_with(vec![key_valid_until(0xAA, 1_000)]);
        let incoming = doc_with(vec![key_valid_until(0xAA, 9_000)]);

        let (keys, _revoked) = union_identity_keys(&local, &incoming)
            .expect("a renewal is a change — the merge must report one");
        assert_eq!(keys.len(), 1, "the renewal added a second copy of the key");
        assert_eq!(
            keys[0].valid_until_unix, 9_000,
            "the merged document kept the OLD endorsement, so the renewal \
             stops here and the family expires on the old schedule"
        );
        assert_eq!(
            keys[0].master_sig,
            vec![9_000u64 as u8; 64],
            "the validity moved but the certificate proving it did not",
        );

        // And not the other way: a stale announcement must not roll the
        // endorsement back, which is the whole reason this merge exists.
        assert!(
            union_identity_keys(&incoming, &local).is_none(),
            "an older certificate was taken as a change and would replace the \
             newer one"
        );
    }

    /// A merge that cannot be decoded must not be written.
    ///
    /// Both lists are unions, so either can come out longer than the wire
    /// format admits: two branches each inside the cap union past it. The
    /// writer had no opinion, so the document was signed and saved — and the
    /// decoder every reader uses, this device included at its next start,
    /// refused it (report27 V12).
    #[test]
    fn a_merge_past_the_wire_caps_is_refused_rather_than_written() {
        use veil_proto::identity_document::MAX_IDENTITY_KEYS;

        let local = doc_with(
            (0..MAX_IDENTITY_KEYS as u8)
                .map(|n| key_valid_until(n, 1_000))
                .collect(),
        );
        let incoming = doc_with(vec![key_valid_until(0xF0, 1_000)]);
        assert_eq!(local.identity_keys.len(), MAX_IDENTITY_KEYS);

        assert!(
            union_identity_keys(&local, &incoming).is_none(),
            "the merge produced {} keys, past the cap of {MAX_IDENTITY_KEYS} — \
             it would be signed, saved, and then refused by every decoder \
             that reads it back",
            MAX_IDENTITY_KEYS + 1
        );

        // Vacuity: one below the cap still merges, or the refusal above is
        // only saying that the merge never happens.
        let local = doc_with(
            (0..MAX_IDENTITY_KEYS as u8 - 1)
                .map(|n| key_valid_until(n, 1_000))
                .collect(),
        );
        let (keys, _) =
            union_identity_keys(&local, &incoming).expect("a merge that fits must still happen");
        assert_eq!(keys.len(), MAX_IDENTITY_KEYS);
        // And the result really does decode, which is the property the cap
        // stands in for.
        let mut merged = local;
        merged.identity_keys = keys;
        assert!(
            IdentityDocument::decode(&merged.encode()).is_ok(),
            "the merged document does not decode",
        );
    }

    #[test]
    fn revoking_a_device_tombstones_it_and_the_union_cannot_resurrect_it() {
        use crate::sovereign::SovereignIdentity;
        use ed25519_dalek::SigningKey as EdSk;

        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;
        let dev_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        let dev_pk = EdSk::from_bytes(dev_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed.clone(), dev_pk.clone())).unwrap();
        let dev_id = veil_crypto::identity::compute_node_id(&dev_pk);
        // A stale sibling copy from BEFORE the revocation — the union input
        // that used to make removal impossible.
        let stale = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let changed = revoke_identity_device(
            &master,
            MasterSecret::Seed(seed.clone()),
            &dev_id,
            DELEGATE_NOW,
        )
        .expect("revoke");
        assert!(changed);
        let doc =
            IdentityDocument::decode(&std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        assert!(
            doc.identity_keys.iter().all(|k| k.device_id != dev_id),
            "the key left the document"
        );
        assert_eq!(doc.revoked_devices.len(), 1, "one master-signed tombstone");
        crate::verify::verify_identity_document(&doc, DELEGATE_NOW)
            .expect("the amended document verifies, tombstone sig included");
        SovereignIdentity::load_from_dir(&master).expect("still loads");

        // Idempotent.
        assert!(
            !revoke_identity_device(
                &master,
                MasterSecret::Seed(seed.clone()),
                &dev_id,
                DELEGATE_NOW,
            )
            .expect("second revoke")
        );

        // THE POINT: the stale pre-revocation copy comes back through the
        // merge and the revoked key must NOT return with it.
        let out = adopt_identity_document(
            &master,
            &stale,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .expect("stale adopt");
        assert!(matches!(out, AdoptOutcome::Adopted { .. }));
        let after =
            IdentityDocument::decode(&std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        assert!(
            after.identity_keys.iter().all(|k| k.device_id != dev_id),
            "the tombstone outlives every stale copy"
        );
        assert_eq!(after.revoked_devices.len(), 1);
    }

    #[test]
    fn a_forged_tombstone_does_not_verify() {
        use ed25519_dalek::SigningKey as EdSk;
        // A sibling without the master must not be able to mint a tombstone:
        // the document re-signs fine (its signature is a subkey's), so the
        // master check on the tombstone itself is the only thing standing
        // between "any device" and "permanently revoke any other".
        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;
        let dev_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        let dev_pk = EdSk::from_bytes(dev_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed, dev_pk.clone())).unwrap();
        let mut doc =
            IdentityDocument::decode(&std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        let dev_id = veil_crypto::identity::compute_node_id(&dev_pk);
        doc.identity_keys.retain(|k| k.device_id != dev_id);
        doc.revoked_devices = vec![veil_proto::identity_document::RevokedDevice {
            device_id: dev_id,
            master_sig: vec![0x66; 64], // not the master's signature
        }];
        let err = crate::verify::verify_identity_document(&doc, DELEGATE_NOW).unwrap_err();
        assert!(
            matches!(err, crate::verify::VerifyError::RevocationSigInvalid { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn a_tombstoned_key_cannot_be_delegated_back() {
        use ed25519_dalek::SigningKey as EdSk;
        // Not just policy — self-preservation: encode would write a document
        // with the key both live and revoked, and DECODE rejects that as
        // malformed, so a successful re-delegation would brick the identity
        // on its next load.
        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;
        let dev_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        let dev_pk = EdSk::from_bytes(dev_seed.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        delegate_device(delegate_opts(master.clone(), seed.clone(), dev_pk.clone())).unwrap();
        let dev_id = veil_crypto::identity::compute_node_id(&dev_pk);
        revoke_identity_device(
            &master,
            MasterSecret::Seed(seed.clone()),
            &dev_id,
            DELEGATE_NOW,
        )
        .unwrap();

        let err = delegate_device(delegate_opts(master.clone(), seed, dev_pk)).unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::Revoked { .. }),
            "got {err:?}"
        );
        // And the document still loads — nothing was written.
        crate::sovereign::SovereignIdentity::load_from_dir(&master).expect("still loads");
    }

    #[test]
    fn a_device_cannot_revoke_its_own_signing_key() {
        let master = tempdir();
        let seed = create_identity(test_opts(master.clone()))
            .unwrap()
            .master_seed;
        let own = device_pubkey(&master);
        let own_id = veil_crypto::identity::compute_node_id(&own);
        let err = revoke_identity_device(&master, MasterSecret::Seed(seed), &own_id, DELEGATE_NOW)
            .unwrap_err();
        assert!(matches!(err, AdoptDocumentError::Verify(_)), "got {err:?}");
    }

    // ── hybrid master: an honest refusal, not a wrong-phrase story ──────
    //
    // `identity create --algo=hybrid` is a shipped CLI path, so these three
    // operations DO get handed hybrid documents. The master they rebuild is
    // 32 Ed25519 bytes while a hybrid node_id is BLAKE3 over 929, so the
    // node_id comparison can never match and the mismatch reads as if the
    // operator supplied the wrong seed. Revocation is the one that costs: the
    // answer to a compromised device, reported as "wrong phrase".
    //
    // Asserted with the CORRECT master seed, which is the whole point — that
    // message is reachable with nothing wrong but the algorithm.

    fn hybrid_opts(dir: PathBuf) -> CreateIdentityOptions {
        CreateIdentityOptions {
            algo: veil_types::SignatureAlgorithm::Ed25519Falcon512Hybrid,
            ..test_opts(dir)
        }
    }

    /// An Ed25519 seed cannot act for a HYBRID identity.
    ///
    /// It used to be the whole story — a hybrid master could not delegate at
    /// all. Now it is the narrower rule it should always have been: the seed
    /// reproduces only the Ed25519 half, and half a master is not the master.
    /// A hybrid identity delegates with both halves; see
    /// `a_hybrid_master_delegates_a_second_device`.
    #[test]
    fn delegating_from_a_hybrid_master_names_the_algorithm() {
        let dir = tempdir();
        let seed = create_identity(hybrid_opts(dir.clone()))
            .unwrap()
            .master_seed;
        let device: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x21u8; 32]);
        let device_pk = ed25519_dalek::SigningKey::from_bytes(device.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();

        let err = delegate_device(delegate_opts(dir, seed, device_pk)).unwrap_err();
        assert!(
            matches!(
                err,
                DelegateDeviceError::UnsupportedMasterAlgo { algo }
                    if algo == veil_proto::identity_document::ALGO_ED25519_FALCON512_HYBRID
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn revoking_on_a_hybrid_master_names_the_algorithm_and_writes_nothing() {
        let dir = tempdir();
        let seed = create_identity(hybrid_opts(dir.clone()))
            .unwrap()
            .master_seed;
        let before = std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let err =
            revoke_identity_device(&dir, MasterSecret::Seed(seed), &[0x9Au8; 32], DELEGATE_NOW)
                .unwrap_err();
        assert!(
            matches!(
                err,
                AdoptDocumentError::Delegate(DelegateDeviceError::UnsupportedMasterAlgo { .. })
            ),
            "got {err:?}"
        );
        assert_eq!(
            before,
            std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
            "a refused revoke must not have touched the document"
        );
    }

    #[test]
    fn adopting_a_hybrid_document_names_the_algorithm_and_writes_nothing() {
        let a = tempdir();
        let seed = create_identity(hybrid_opts(a.clone())).unwrap().master_seed;
        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let before = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let err = adopt_identity_document(
            &a,
            &a_doc,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                AdoptDocumentError::Delegate(DelegateDeviceError::UnsupportedMasterAlgo { .. })
            ),
            "got {err:?}"
        );
        assert_eq!(
            before,
            std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
            "a refused adopt must not have touched the document"
        );
    }

    #[test]
    fn named_adopt_refuses_a_document_that_does_not_name_us() {
        let master = tempdir();
        create_identity(test_opts(master.clone())).unwrap();
        let doc_bytes = std::fs::read(master.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        // A key the document has never seen. This is also the accept-anything
        // check: a valid FOREIGN document must not be storable, or any peer
        // could hand a device someone else's identity.
        let stranger: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x66u8; 32]);
        let fresh = tempdir();
        std::fs::create_dir_all(&fresh).unwrap();
        let err =
            adopt_named_identity_document(&fresh, &doc_bytes, &stranger, DELEGATE_NOW).unwrap_err();
        assert!(matches!(err, AdoptDocumentError::Verify(_)), "got {err:?}");
        assert!(
            !fresh.join(IDENTITY_DOCUMENT_FILE).exists()
                && !fresh.join(DEVICE_IDENTITY_SK_FILE).exists(),
            "a refused adopt must write nothing"
        );
    }

    #[test]
    fn adopting_the_same_document_twice_changes_nothing() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        adopt_identity_document(
            &b,
            &a_doc,
            MasterSecret::Seed(seed.clone()),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap();
        let after_first = std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        // A device re-announcing its document must not grow B's a third key.
        let again = adopt_identity_document(
            &b,
            &after_first,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap();
        assert!(matches!(again, AdoptOutcome::Adopted { .. }));
        assert_eq!(
            SovereignIdentity::load_from_dir(&b)
                .unwrap()
                .document
                .identity_keys
                .len(),
            2
        );
    }

    #[test]
    fn adopting_refuses_a_document_from_another_identity() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let other = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), other);
        let stranger_doc = std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let before = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let err = adopt_identity_document(
            &a,
            &stranger_doc,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap_err();
        assert!(
            matches!(err, AdoptDocumentError::DifferentIdentity { .. }),
            "got {err:?}"
        );
        // And nothing was written: a device left holding someone else's
        // document signs with a key that document does not name, which takes it
        // off the network entirely.
        assert_eq!(
            std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
            before
        );
    }

    #[test]
    fn adopting_refuses_bytes_that_do_not_decode() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        provision(a.clone(), seed.clone());
        let before = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let err = adopt_identity_document(
            &a,
            b"not a document at all",
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap_err();
        assert!(
            matches!(err, AdoptDocumentError::DocumentDecode(_)),
            "got {err:?}"
        );
        assert_eq!(
            std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
            before
        );
    }

    // A truncated or tampered transfer decodes but does not verify. It must be
    // refused BEFORE anything reaches disk.
    #[test]
    fn adopting_refuses_a_document_whose_signature_is_broken() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        let mut doc =
            IdentityDocument::decode(&std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap())
                .unwrap();
        doc.document_sig[0] ^= 0xFF;
        let before = std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap();

        let err = adopt_identity_document(
            &b,
            &doc.encode(),
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap_err();
        assert!(matches!(err, AdoptDocumentError::Verify(_)), "got {err:?}");
        assert_eq!(
            std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap(),
            before
        );
    }

    // ── what the merged identity advertises ────────────────────
    //
    // The registry is how a peer turns an identity into somewhere to deliver.
    // Both devices publish it under the same node_id, so if they disagree the
    // last writer decides who is reachable — and if either advertises only
    // itself, the other drops out of reach while still believing it is online.
    #[test]
    fn a_merged_document_makes_both_devices_advertise_the_same_two() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());

        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        adopt_identity_document(
            &b,
            &a_doc,
            MasterSecret::Seed(seed.clone()),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap();
        let merged = std::fs::read(b.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        adopt_identity_document(
            &a,
            &merged,
            MasterSecret::Seed(seed),
            DELEGATE_NOW,
            DELEGATE_NOW + 7 * 86_400,
        )
        .unwrap();

        let sov_a = SovereignIdentity::load_from_dir(&a).unwrap();
        let sov_b = SovereignIdentity::load_from_dir(&b).unwrap();
        let ea = sov_a.all_instance_entries();
        let eb = sov_b.all_instance_entries();

        assert_eq!(ea.len(), 2, "both devices are advertised");
        // Identical, not merely equal in size: two devices racing to publish
        // must write the same bytes rather than contradict each other.
        let ids_a: Vec<[u8; 16]> = ea.iter().map(|e| e.instance_id).collect();
        let ids_b: Vec<[u8; 16]> = eb.iter().map(|e| e.instance_id).collect();
        assert_eq!(ids_a, ids_b);
        let idx_a: Vec<u16> = ea.iter().map(|e| e.bound_identity_key_idx).collect();
        let idx_b: Vec<u16> = eb.iter().map(|e| e.bound_identity_key_idx).collect();
        assert_eq!(idx_a, idx_b);
        assert_eq!(idx_a, vec![0u16, 1u16], "each entry names its own subkey");

        // And each device finds ITSELF in what the other advertises — the
        // property that makes it deliverable.
        assert!(ids_a.contains(&sov_a.active_instance_id()));
        assert!(ids_a.contains(&sov_b.active_instance_id()));
        assert_ne!(sov_a.active_instance_id(), sov_b.active_instance_id());

        // One version, so neither overwrites the other with a poorer set.
        assert_eq!(sov_a.registry_version(), sov_b.registry_version());
    }

    #[test]
    fn a_single_device_advertises_exactly_itself() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        provision(a.clone(), seed);
        let sov = SovereignIdentity::load_from_dir(&a).unwrap();
        let entries = sov.all_instance_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].instance_id, sov.active_instance_id());
        assert_eq!(entries[0].bound_identity_key_idx, sov.sig_key_idx);
    }

    // A device still holding the pre-merge document must LOSE the tie-break,
    // not win it: it would otherwise replace a registry naming both devices
    // with one naming only itself.
    #[test]
    fn an_older_document_publishes_a_lower_registry_version() {
        use crate::sovereign::SovereignIdentity;

        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());
        let before = SovereignIdentity::load_from_dir(&b)
            .unwrap()
            .registry_version();

        let a_doc = std::fs::read(a.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        adopt_identity_document(
            &b,
            &a_doc,
            MasterSecret::Seed(seed),
            DELEGATE_NOW + 60,
            DELEGATE_NOW + 60 + 7 * 86_400,
        )
        .unwrap();
        let after = SovereignIdentity::load_from_dir(&b)
            .unwrap()
            .registry_version();
        assert!(after > before, "merging moves the version forward");
    }

    // ── hybrid create_identity ─────────────────────────────────
    //
    // Asserts the hybrid algo path produces a document that:
    // • carries master_algo = ALGO_ED25519_FALCON512_HYBRID (3)
    // • has a 929-byte master_pubkey (32 ed + 897 falcon)
    // • has a node_id distinct from the Ed25519-only path under the
    // same BIP-39 seed (BLAKE3(929 B) ≠ BLAKE3(32 B))
    // • verifies under verify_identity_document (canonical hybrid
    // verify in verify::verify_proof_sig)
    // • persists `master_falcon.bin` (mode 0o600) inside veil_dir.
    /// What each master algorithm can actually DO, reported where the choice
    /// is still cheap.
    ///
    /// The device lifecycle refuses anything but Ed25519 — a hybrid master
    /// cannot match a node_id hashed over its 929-byte public key, and there
    /// is no algorithm-generic signer behind delegate/adopt/revoke yet. The
    /// refusals are fail-fast and write nothing, so nothing is corrupted; what
    /// was missing is that an operator learned it at the moment they tried to
    /// link a second phone, or to revoke a stolen one, long after the identity
    /// was created (report14 V14-M12). The refusals themselves are pinned by
    /// the three tests above this one.
    #[test]
    fn creation_reports_whether_this_identity_can_ever_add_a_device() {
        use veil_proto::identity_document::{ALGO_ED25519, ALGO_ED25519_FALCON512_HYBRID};
        use veil_types::SignatureAlgorithm;

        assert!(master_algo_supports_device_lifecycle(ALGO_ED25519));
        // The hybrid master joined the lifecycle when its Falcon half gained a
        // signer; `a_hybrid_master_delegates_a_second_device` is the proof.
        // Standalone Falcon-512 has none, and is the case this still reports.
        assert!(master_algo_supports_device_lifecycle(
            ALGO_ED25519_FALCON512_HYBRID
        ));
        assert!(!master_algo_supports_device_lifecycle(
            veil_proto::identity_document::ALGO_FALCON512
        ));

        let issued = 1_700_000_000u64;
        let make = |algo: SignatureAlgorithm| {
            let dir = tempdir();
            create_identity(CreateIdentityOptions {
                veil_dir: dir,
                save_encrypted_with_password: None,
                argon2_params_override: None,
                extra_entropy: None,
                instance_label: "capability".into(),
                pow_difficulty: TEST_POW_DIFFICULTY,
                issued_at_unix: issued,
                valid_until_unix: issued + 7 * 86_400,
                algo,
            })
            .expect("create")
        };

        let ed = make(SignatureAlgorithm::Ed25519);
        assert!(
            ed.supports_device_lifecycle,
            "an Ed25519 identity can add and revoke devices"
        );
        assert_eq!(ed.document.master_algo, ALGO_ED25519);

        let hybrid = make(SignatureAlgorithm::Ed25519Falcon512Hybrid);
        assert!(
            hybrid.supports_device_lifecycle,
            "a hybrid identity admits and revokes devices — saying otherwise \
             at creation sends the operator to a weaker master for no reason"
        );
        assert_eq!(hybrid.document.master_algo, ALGO_ED25519_FALCON512_HYBRID);
    }

    /// A hybrid identity can admit a second device.
    ///
    /// Without this a hybrid master was an identity that could never have more
    /// than one device: the certificate that admits a device is a MASTER
    /// signature, and the signing side refused any master that was not a bare
    /// Ed25519 key. The verifier already accepted hybrid certificates — only
    /// the half that produces them was missing.
    #[test]
    fn a_hybrid_master_delegates_a_second_device() {
        use veil_proto::identity_document::ALGO_ED25519_FALCON512_HYBRID;

        let dir = tempdir();
        let out = create_identity(hybrid_opts(dir.clone())).expect("hybrid create");
        assert_eq!(out.document.master_algo, ALGO_ED25519_FALCON512_HYBRID);

        // Reassemble the master from the two halves an operator holds: the
        // Ed25519 one from the seed (the phrase reproduces it), the Falcon one
        // from the file create_identity persisted because nothing else can.
        //
        // Through the shared constructor on purpose. It used to be assembled
        // by hand here, which meant the test could not tell a correct layout
        // from one that merely agreed with itself — the assertion below is now
        // a real check that what a FILE-holding caller builds is the master the
        // document names.
        let falcon_path = out
            .master_falcon_path
            .clone()
            .expect("a hybrid create persists the Falcon half");
        let master =
            hybrid512_master_from_parts(&out.master_seed, &std::fs::read(&falcon_path).unwrap())
                .expect("the two halves reassemble");
        assert_eq!(master.algo(), ALGO_ED25519_FALCON512_HYBRID);
        assert_eq!(
            master.public_key(),
            out.document.master_pubkey,
            "the reassembled master must be the one the document is named by"
        );

        let device: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x31u8; 32]);
        let device_pk = ed25519_dalek::SigningKey::from_bytes(device.as_array())
            .verifying_key()
            .as_bytes()
            .to_vec();
        let now = out.document.issued_at_unix;
        let delegated = delegate_device(DelegateDeviceOptions {
            veil_dir: dir.clone(),
            master,
            device_pubkey: device_pk.clone(),
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            out_path: None,
        })
        .expect("a hybrid master must be able to admit a device");

        // Two devices under one address, and the document still verifies —
        // which means the hybrid certificate over the new subkey checks out.
        assert_eq!(delegated.document.identity_keys.len(), 2);
        assert_eq!(delegated.document.node_id, out.document.node_id);
        crate::verify::verify_identity_document(&delegated.document, now)
            .expect("the delegated document must verify");
        // The admitted key is the one we asked for, and its cert is a HYBRID
        // signature — far longer than the 64 bytes an Ed25519 master produces.
        let added = &delegated.document.identity_keys[delegated.new_key_idx as usize];
        assert_eq!(added.pubkey, device_pk);
        assert!(
            added.master_sig.len() > 64,
            "an Ed25519-length cert means the Falcon half never signed: {}",
            added.master_sig.len()
        );
    }

    /// A device whose delegation has LAPSED renews itself with one secret.
    ///
    /// This is the whole point of the primitive: before it existed, an
    /// identity with a real master had no way to renew a device at all —
    /// `delegate_device` refuses a key already in the document, and the
    /// runtime's self-reissue re-signs with the device key, which is the
    /// master only on a standalone identity. A device that went quiet stayed
    /// quiet.
    ///
    /// Note what is NOT needed: no other device, no network, no new key. The
    /// device keeps its address and its place in the document.
    #[test]
    fn a_lapsed_device_renews_itself_without_being_re_added() {
        let dir = tempdir();
        let out = create_identity(test_opts(dir.clone())).expect("create");
        let issued = out.document.issued_at_unix;
        let was = out.document.identity_keys[0].clone();

        // Well past the original window — the state a device comes back in.
        let now = was.valid_until_unix + 86_400;
        let renewed = reissue_device_delegation(ReissueDelegationOptions {
            veil_dir: dir.clone(),
            master: MasterSecret::Seed(out.master_seed.clone()),
            device_pubkey: None, // this device's own key
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            out_path: None,
        })
        .expect("a lapsed device must be able to renew itself");

        let after = &renewed.document.identity_keys[renewed.new_key_idx as usize];
        // Same key, same device, same address — only the window moved.
        assert_eq!(after.pubkey, was.pubkey, "the device key must not change");
        assert_eq!(after.device_id, was.device_id);
        assert_eq!(renewed.document.node_id, out.document.node_id);
        assert_eq!(renewed.document.identity_keys.len(), 1, "no second entry");
        assert!(after.valid_until_unix > was.valid_until_unix);
        assert_ne!(
            after.master_sig, was.master_sig,
            "the certificate must be re-signed for the new window"
        );
        assert_ne!(issued, renewed.document.issued_at_unix);

        // And it verifies AT THE NEW TIME, which is what "back on the network"
        // means.
        crate::verify::verify_identity_document(&renewed.document, now)
            .expect("the renewed document must verify now");
    }

    #[tokio::test]
    async fn publication_time_renews_and_verifies_a_lapsed_device() {
        use crate::publication_time_transport::{
            PublicationTimeWitness, answer_publication_time, query_publication_time,
        };
        use crate::verify::{VerifyError, verify_identity_document_at_publication_time};

        if !veil_util::suspend_clock::SUPPORTED {
            return;
        }
        let dir = tempdir();
        let original = create_identity(test_opts(dir.clone())).unwrap();
        let path = dir.join(IDENTITY_DOCUMENT_FILE);
        let before = std::fs::read(&path).unwrap();
        let network = [9; 32];
        let evidence = async |unix: u64| {
            let mut endpoints = Vec::with_capacity(3);
            let mut responders = tokio::task::JoinSet::new();
            for n in 1..=3 {
                let key = SigningKey::from_bytes(&[n; 32]);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                endpoints.push(PublicationTimeWitness {
                    address: listener.local_addr().unwrap(),
                    public_key: key.verifying_key().to_bytes(),
                });
                let report = if n == 3 { unix + 3650 * 86_400 } else { unix };
                responders.spawn(async move {
                    let (stream, _) = listener.accept().await.unwrap();
                    answer_publication_time(stream, &network, &key, || Some((report, 1)))
                        .await
                        .unwrap();
                });
            }
            let verified = query_publication_time(network, endpoints.try_into().ok().unwrap())
                .await
                .unwrap();
            responders.shutdown().await;
            verified
        };
        let now = original.document.valid_until_unix + 86_400;
        let stale = evidence(original.document.issued_at_unix - 86_400).await;
        let renew = |time| {
            reissue_device_delegation_at_publication_time(
                dir.clone(),
                MasterSecret::Seed(original.master_seed.clone()),
                None,
                None,
                time,
                7 * 86_400,
            )
        };
        assert!(matches!(
            renew(&stale),
            Err(DelegateDeviceError::PublicationTimeBeforeDocument)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let time = evidence(now).await;
        let renewed = renew(&time).unwrap().document;
        assert!((now - 1..=now).contains(&renewed.issued_at_unix));
        assert_eq!(
            renewed.valid_until_unix,
            renewed.issued_at_unix + 7 * 86_400
        );
        assert_eq!(renewed.node_id, original.document.node_id);
        assert_eq!(
            renewed.identity_keys[0].device_id,
            original.document.identity_keys[0].device_id
        );
        for wrong_calendar in [now - 3650 * 86_400, now + 3650 * 86_400] {
            assert!(verify_identity_document(&renewed, wrong_calendar).is_err());
            assert!(verify_identity_document_at_publication_time(&renewed, &time).is_ok());
        }
        let near_expiry = evidence(renewed.valid_until_unix).await;
        assert!(matches!(
            verify_identity_document_at_publication_time(&renewed, &near_expiry),
            Err(VerifyError::Expired { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Renewal refreshes; it never admits.
    #[test]
    fn renewal_refuses_a_device_the_document_does_not_name() {
        let dir = tempdir();
        let out = create_identity(test_opts(dir.clone())).expect("create");
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x44u8; 32])
            .verifying_key()
            .to_bytes()
            .to_vec();
        let now = out.document.issued_at_unix;
        let err = reissue_device_delegation(ReissueDelegationOptions {
            veil_dir: dir,
            master: MasterSecret::Seed(out.master_seed.clone()),
            device_pubkey: Some(stranger),
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            out_path: None,
        })
        .unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::NotPresent { .. }),
            "renewal must not become a back door for admitting a device: {err:?}"
        );
    }

    /// A tombstoned device may never come back — renewal is not a way around
    /// the revocation that retired it.
    ///
    /// The fixture revokes through the real flow on purpose: a hand-made
    /// document naming a key both live and revoked does not even decode, so
    /// the only reachable shape is the true one — the key gone from
    /// `identity_keys`, its tombstone behind it.
    #[test]
    fn renewal_refuses_a_revoked_device() {
        let seed = create_identity(test_opts(tempdir())).unwrap().master_seed;
        let a = tempdir();
        let b = tempdir();
        provision(a.clone(), seed.clone());
        provision(b.clone(), seed.clone());

        let b_pk = device_pubkey(&b);
        delegate_device(delegate_opts(a.clone(), seed.clone(), b_pk.clone())).unwrap();
        let b_id = veil_crypto::identity::compute_node_id(&b_pk);
        assert!(
            revoke_identity_device(&a, MasterSecret::Seed(seed.clone()), &b_id, DELEGATE_NOW)
                .expect("revoke"),
        );

        let err = reissue_device_delegation(ReissueDelegationOptions {
            veil_dir: a,
            master: MasterSecret::Seed(seed),
            device_pubkey: Some(b_pk),
            now_unix: DELEGATE_NOW,
            valid_until_unix: DELEGATE_NOW + 7 * 86_400,
            out_path: None,
        })
        .unwrap_err();
        assert!(
            matches!(err, DelegateDeviceError::Revoked { .. }),
            "a revoked device must not be renewable: {err:?}"
        );
    }

    #[test]
    fn create_identity_hybrid_produces_verifiable_document() {
        use veil_proto::identity_document::ALGO_ED25519_FALCON512_HYBRID;
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let issued = 1_700_000_000u64;
        let opts = CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon512Hybrid,
        };
        let out = create_identity(opts).expect("hybrid create");

        assert_eq!(out.document.master_algo, ALGO_ED25519_FALCON512_HYBRID);
        assert_eq!(out.document.master_pubkey.len(), 32 + 897);

        // The per-device subkey (identity_sk) stays Ed25519 — fast
        // verify in hot path; PQ protection lives at the master layer.
        assert_eq!(
            out.document.identity_keys[0].algo,
            veil_proto::identity_document::ALGO_ED25519,
        );

        // Document verifies (hybrid cert_sig + Ed25519 doc_sig).
        let validated =
            verify_identity_document(&out.document, issued).expect("hybrid document must verify");
        assert_eq!(validated.node_id, out.node_id);

        // master_falcon.bin must exist and be non-empty.
        let falcon_path = out
            .master_falcon_path
            .as_ref()
            .expect("hybrid create must set master_falcon_path");
        assert!(falcon_path.exists(), "master_falcon.bin must be created");
        let falcon_bytes = std::fs::read(falcon_path).expect("read master_falcon.bin");
        assert!(
            falcon_bytes.len() > 100,
            "Falcon-512 SK is ~1281 bytes; got {}",
            falcon_bytes.len()
        );

        // node_id is BLAKE3(929 B) — distinct from any Ed25519-only
        // identity even under an identical BIP-39 seed. Sanity-check
        // by recomputing.
        let recomputed = veil_crypto::identity::compute_node_id(&out.document.master_pubkey);
        assert_eq!(recomputed, out.node_id);
    }

    // ── hybrid-1024 create_identity (Falcon-1024 follow-up) ────────────
    //
    // Mirrors the 512-hybrid acceptance test with the larger Falcon suite:
    // • master_algo = ALGO_ED25519_FALCON1024_HYBRID (4)
    // • master_pubkey is 1825 bytes (32 ed + 1793 falcon-1024)
    // • document verifies under verify_identity_document (canonical
    //   hybrid-1024 verify in verify::verify_proof_sig)
    // • master_falcon.bin persists a Falcon-1024 SK+PK bundle (~2305 B
    //   SK + ~1800 B PK + framing > the 512-hybrid 1281 B bound).
    #[test]
    fn create_identity_hybrid_1024_produces_verifiable_document() {
        use veil_proto::identity_document::ALGO_ED25519_FALCON1024_HYBRID;
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let issued = 1_700_000_000u64;
        let opts = CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-1024-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon1024Hybrid,
        };
        let out = create_identity(opts).expect("hybrid-1024 create");

        assert_eq!(out.document.master_algo, ALGO_ED25519_FALCON1024_HYBRID);
        assert_eq!(
            out.document.master_pubkey.len(),
            32 + 1793,
            "hybrid-1024 master_pubkey = ed_pk(32) + falcon1024_pk(1793)"
        );

        // Per-device subkey stays Ed25519 — fast verify on the hot
        // path, PQ protection lives at the master layer.
        assert_eq!(
            out.document.identity_keys[0].algo,
            veil_proto::identity_document::ALGO_ED25519,
        );

        // Document verifies through the canonical hybrid-1024 path.
        let validated = verify_identity_document(&out.document, issued)
            .expect("hybrid-1024 document must verify");
        assert_eq!(validated.node_id, out.node_id);

        // master_falcon.bin must exist and hold the Falcon-1024 bundle.
        let falcon_path = out
            .master_falcon_path
            .as_ref()
            .expect("hybrid-1024 create must set master_falcon_path");
        assert!(falcon_path.exists(), "master_falcon.bin must be created");
        let falcon_bytes = std::fs::read(falcon_path).expect("read master_falcon.bin");
        // Falcon-1024 SK is ~2305 B; bundle is SK + PK (1793 B) +
        // framing overhead → well > 3000 bytes. Use 2000 as a defensive
        // lower-bound that excludes a Falcon-512 misroute.
        assert!(
            falcon_bytes.len() > 2000,
            "Falcon-1024 bundle should be > 2000 bytes; got {} \
             (Falcon-512 hybrid would be ~1281)",
            falcon_bytes.len()
        );

        let recomputed = veil_crypto::identity::compute_node_id(&out.document.master_pubkey);
        assert_eq!(recomputed, out.node_id);
    }

    /// hybrid-1024 and hybrid-512 produce **different** node_ids even
    /// under an identical BIP-39 seed — the master_pubkey layouts have
    /// different sizes (1825 vs 929 B), so BLAKE3 outputs diverge.
    /// Guards against a silent regression that would let a hybrid-1024
    /// node accidentally collide with a hybrid-512 node under matched
    /// recovery phrases.
    #[test]
    fn etap10_followup_hybrid_1024_node_id_distinct_from_hybrid_512() {
        use veil_types::SignatureAlgorithm;
        // Both paths take the seed from OsRng internally — we can't pin
        // identical phrases at the API surface, but we CAN confirm
        // structural distinctness via a side-by-side create call.
        let dir_a = tempdir();
        let dir_b = tempdir();
        let issued = 1_700_000_000u64;

        let opts_512 = CreateIdentityOptions {
            veil_dir: dir_a,
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-512-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon512Hybrid,
        };
        let opts_1024 = CreateIdentityOptions {
            veil_dir: dir_b,
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-1024-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon1024Hybrid,
        };
        let out_512 = create_identity(opts_512).expect("hybrid-512");
        let out_1024 = create_identity(opts_1024).expect("hybrid-1024");

        assert_ne!(
            out_512.document.master_pubkey.len(),
            out_1024.document.master_pubkey.len(),
            "hybrid-512 (929 B) and hybrid-1024 (1825 B) must differ structurally"
        );
        assert_ne!(out_512.node_id, out_1024.node_id);
        assert_ne!(
            out_512.document.master_algo, out_1024.document.master_algo,
            "ALGO_ED25519_FALCON512_HYBRID (3) vs ALGO_ED25519_FALCON1024_HYBRID (4)"
        );
    }

    /// ext: standalone Falcon-512 master. Library-level
    /// path now accepts it (CLI gates with --accept-no-recovery).
    /// Verify: master_pubkey is 897 B (raw Falcon pk, no Ed25519
    /// prefix), master_falcon.bin holds the SK+PK bundle, document
    /// verifies under canonical Falcon verify.
    #[test]
    fn create_identity_falcon512_standalone() {
        use veil_proto::identity_document::ALGO_FALCON512;
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let issued = 1_700_000_000u64;
        let opts = CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "falcon-only".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Falcon512,
        };
        let out = create_identity(opts).expect("falcon-only create");

        assert_eq!(out.document.master_algo, ALGO_FALCON512);
        assert_eq!(
            out.document.master_pubkey.len(),
            897,
            "standalone Falcon master_pubkey is the raw 897 B falcon_pk"
        );

        // Document verifies under the canonical hybrid-verify path
        // (Falcon-only signatures are a valid arm).
        let validated = verify_identity_document(&out.document, issued)
            .expect("falcon-only document must verify");
        assert_eq!(validated.node_id, out.node_id);
        assert_eq!(validated.master_algo, ALGO_FALCON512);

        // master_falcon.bin holds the SK+PK bundle in OFAM framing.
        let falcon_path = out
            .master_falcon_path
            .expect("standalone Falcon must persist master_falcon.bin");
        assert!(falcon_path.exists());
        let bytes = std::fs::read(&falcon_path).unwrap();
        assert_eq!(&bytes[..4], MASTER_FALCON_MAGIC);
        let (sk, pk) = parse_master_falcon_keypair(&bytes).expect("parse OFAM bundle");
        assert_eq!(pk.len(), 897);
        assert!(sk.len() > 100, "Falcon-512 SK is ~1281 B; got {}", sk.len());

        // node_id = BLAKE3(897 B falcon_pk) — distinct from any Ed25519
        // identity AND from any hybrid identity (which would hash 929 B).
        let recomputed = veil_crypto::identity::compute_node_id(&out.document.master_pubkey);
        assert_eq!(recomputed, out.node_id);
    }

    /// ext: standalone Falcon-512 restore — preserve the
    /// OFAM bundle, throw away the BIP-39 phrase (irrelevant), and
    /// reproduce the same node_id from the bundle alone. master_seed
    /// is fed as a zero-seed (mirrors what the CLI does when
    ///phrase-file is omitted on a Falcon restore).
    #[test]
    fn restore_identity_falcon512_standalone() {
        use veil_types::SignatureAlgorithm;

        let original_dir = tempdir();
        let issued = 1_700_000_000u64;
        let created = create_identity(CreateIdentityOptions {
            veil_dir: original_dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "falcon-only".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Falcon512,
        })
        .expect("falcon-only create");
        let original_node_id = created.node_id;
        let bundle = std::fs::read(created.master_falcon_path.as_ref().unwrap()).unwrap();

        // Restore: zero-seed for master_seed (the standalone Falcon
        // branch ignores it), bundle is the SOLE recovery medium.
        let fresh_dir = tempdir();
        let now = 1_700_800_000u64;
        let restored = restore_identity(RestoreIdentityOptions {
            veil_dir: fresh_dir,
            master: MasterRecovery::Seed(Zeroizing::new([0u8; MASTER_SEED_LEN])),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "falcon-only-restored".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: SignatureAlgorithm::Falcon512,
            master_falcon_keypair_bytes: Some(bundle.clone()),
            device_sk_seed: None,
        })
        .expect("falcon-only restore");

        assert_eq!(
            restored.node_id, original_node_id,
            "standalone Falcon restore must reproduce the original node_id from the bundle alone"
        );
        verify_identity_document(&restored.document, now)
            .expect("restored Falcon-only document must verify");
        // master_falcon.bin re-saved in the new veil_dir.
        let restored_falcon_path = restored
            .master_falcon_path
            .expect("standalone Falcon restore must re-save master_falcon.bin");
        let restored_bundle = std::fs::read(restored_falcon_path).unwrap();
        assert_eq!(restored_bundle, bundle, "round-trip preserves the bundle");
    }

    /// ext: standalone Falcon-512 restore without bundle still
    /// fails fast — the BIP-39 phrase has no Falcon recovery path
    /// so the error message must point operator at the bundle, not
    /// at any phrase-related fix.
    #[test]
    fn restore_identity_falcon512_rejects_missing_bundle() {
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let now = 1_700_800_000u64;
        let err = restore_identity(RestoreIdentityOptions {
            veil_dir: dir,
            master: MasterRecovery::Seed(Zeroizing::new([0u8; MASTER_SEED_LEN])),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "falcon-fail".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: SignatureAlgorithm::Falcon512,
            master_falcon_keypair_bytes: None,
            device_sk_seed: None,
        })
        .expect_err("falcon-only restore must reject missing bundle");
        assert!(
            matches!(err, RestoreIdentityError::MissingFalconMaster),
            "expected MissingFalconMaster, got {err:?}"
        );
    }

    // ── End-to-end ─────────────────────────────────────────────────────────

    #[test]
    fn create_identity_produces_verifiable_document() {
        let dir = tempdir();
        let out = create_identity(test_opts(dir.clone())).expect("create");
        let validated = verify_identity_document(&out.document, 1_700_000_000)
            .expect("freshly-created document must verify");
        assert_eq!(validated.node_id, out.node_id);
        assert_eq!(validated.active_key_idx, 0);
        // active_device_id is deterministic from the active
        // subkey pubkey; the prior random-tag binding is gone.
        assert_eq!(
            validated.active_device_id, out.document.identity_keys[0].device_id,
            "verifier must report the deterministic device_id of the active subkey",
        );
    }

    #[test]
    fn bip39_phrase_roundtrips_to_same_master_seed() {
        let dir = tempdir();
        let out = create_identity(test_opts(dir)).unwrap();
        let phrase = out.master_seed_phrase.to_string();
        let restored = decode_master_seed_from_phrase(&phrase).unwrap();
        assert_eq!(
            *out.master_seed, *restored,
            "paper backup must reconstitute the same seed"
        );
    }

    #[test]
    fn instance_id_persists_across_create_calls() {
        // Per 462.11, instance_id is stable for device lifetime.
        // Calling create_identity twice against the same dir MUST
        // reuse the existing instance_id (even though node_id
        // master_seed, etc. differ — they're per-call fresh).
        let dir = tempdir();
        let first = create_identity(test_opts(dir.clone())).unwrap();
        let second = create_identity(test_opts(dir)).unwrap();
        assert_eq!(first.instance.instance_id, second.instance.instance_id);
        assert_ne!(first.node_id, second.node_id);
    }

    #[test]
    fn encrypted_master_file_roundtrips() {
        let dir = tempdir();
        let opts = CreateIdentityOptions {
            save_encrypted_with_password: Some(b"test-password".to_vec()),
            argon2_params_override: Some((16 * 1024, 1, 1)),
            ..test_opts(dir.clone())
        };
        let out = create_identity(opts).unwrap();
        let path = out.encrypted_master_path.as_ref().expect("path set");
        assert!(path.exists());
        let decoded = load_master_seed_encrypted(path, b"test-password").unwrap();
        assert_eq!(*out.master_seed, *decoded);
    }

    #[test]
    fn encrypted_master_file_rejects_wrong_password() {
        let dir = tempdir();
        let opts = CreateIdentityOptions {
            save_encrypted_with_password: Some(b"pw".to_vec()),
            argon2_params_override: Some((16 * 1024, 1, 1)),
            ..test_opts(dir)
        };
        let out = create_identity(opts).unwrap();
        let path = out.encrypted_master_path.as_ref().unwrap();
        assert!(load_master_seed_encrypted(path, b"wrong").is_err());
    }

    // ── Extra-entropy path ─────────────────────────────────────────────────

    #[test]
    fn extra_entropy_produces_different_identities_than_default() {
        let dir1 = tempdir();
        let dir2 = tempdir();
        let baseline = create_identity(test_opts(dir1)).unwrap();
        let extra = CreateIdentityOptions {
            extra_entropy: Some(vec![0xABu8; 64]),
            ..test_opts(dir2)
        };
        let mixed = create_identity(extra).unwrap();
        // They draw fresh OsRng anyway so identities differ on every
        // call — the real check is that the extra_entropy path doesn't
        // panic or produce an invalid document.
        assert_ne!(baseline.node_id, mixed.node_id);
        verify_identity_document(&mixed.document, 1_700_000_000)
            .expect("extra-entropy doc must verify");
    }

    #[test]
    fn rejects_short_extra_entropy() {
        let dir = tempdir();
        let opts = CreateIdentityOptions {
            extra_entropy: Some(vec![0u8; 16]), // < 32
            ..test_opts(dir)
        };
        let err = create_identity(opts).unwrap_err();
        assert!(matches!(err, CreateIdentityError::MasterSeed(_)), "{err:?}");
    }

    // ── Guardrails ─────────────────────────────────────────────────────────

    #[test]
    fn rejects_zero_freshness_window() {
        let dir = tempdir();
        let issued = 1_700_000_000;
        let opts = CreateIdentityOptions {
            issued_at_unix: issued,
            valid_until_unix: issued, // window = 0
            ..test_opts(dir)
        };
        let err = create_identity(opts).unwrap_err();
        assert!(matches!(
            err,
            CreateIdentityError::FreshnessWindowTooLong { .. }
        ));
    }

    #[test]
    fn rejects_oversize_freshness_window() {
        let dir = tempdir();
        let issued = 1_700_000_000;
        let opts = CreateIdentityOptions {
            issued_at_unix: issued,
            valid_until_unix: issued + MAX_FRESHNESS_WINDOW_SECS + 1,
            ..test_opts(dir)
        };
        let err = create_identity(opts).unwrap_err();
        assert!(matches!(
            err,
            CreateIdentityError::FreshnessWindowTooLong { .. }
        ));
    }

    #[test]
    fn creates_veil_dir_if_missing() {
        let parent = tempdir();
        let nested = parent.join("nested").join("dir");
        assert!(!nested.exists());
        let opts = CreateIdentityOptions {
            veil_dir: nested.clone(),
            ..test_opts(parent)
        };
        create_identity(opts).unwrap();
        assert!(nested.exists());
    }

    // ── Pretty printer ─────────────────────────────────────────────────────

    #[test]
    fn format_identity_summary_includes_required_fields() {
        let dir = tempdir();
        let out = create_identity(test_opts(dir)).unwrap();
        let summary = format_identity_summary(&out.document, &out.instance);
        assert!(summary.contains("node_id:"));
        assert!(summary.contains("master_algo:"));
        assert!(summary.contains("issued_at_unix:"));
        assert!(summary.contains("local_instance_id:"));
        // The 64-hex node_id should appear somewhere.
        assert!(summary.contains(&hex_encode(&out.node_id)));
    }

    #[test]
    fn format_identity_summary_hides_secrets() {
        // The summary must never include seed bytes, master_sk
        // identity_sk, or raw pubkeys. Only the BLAKE3 hashes /
        // node_id are safe to display.
        let dir = tempdir();
        let out = create_identity(test_opts(dir)).unwrap();
        let summary = format_identity_summary(&out.document, &out.instance);
        // master_pubkey itself shouldn't appear in full.
        let pk_hex = hex_encode(&out.document.master_pubkey);
        assert!(
            !summary.contains(&pk_hex),
            "summary must not leak master_pubkey bytes"
        );
    }

    // ── Default identity dir ──────────────────────────────────────────────

    /// env var mutations are process-global; serialise
    /// against any concurrent test that reads VEIL_IDENTITY_DIR.
    /// Process-wide Mutex deterministically orders writers (preferred
    /// over a dev-dep on `serial_test`).
    fn env_test_lock() -> std::sync::MutexGuard<'static, ()> {
        use std::sync::OnceLock;
        static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn default_identity_dir_respects_env_override() {
        let _g = env_test_lock();
        let key = "VEIL_IDENTITY_DIR";
        let original = std::env::var_os(key);
        // Use a unique-per-test path so racing threads don't stomp
        // on each other (race is also bounded by the lock above).
        let custom = tempdir();
        unsafe {
            std::env::set_var(key, &custom);
        }
        let resolved = default_identity_dir().unwrap();
        assert_eq!(resolved, custom);
        match original {
            Some(v) => unsafe {
                std::env::set_var(key, v);
            },
            None => unsafe {
                std::env::remove_var(key);
            },
        }
    }

    // ── leading_zero_bits helper ───────────────────────────────────────────

    #[test]
    fn leading_zero_bits_matches_byte_patterns() {
        assert_eq!(veil_util::leading_zero_bits(&[0xFF]), 0);
        assert_eq!(veil_util::leading_zero_bits(&[0x0F]), 4);
        assert_eq!(veil_util::leading_zero_bits(&[0x00, 0x80]), 8);
        assert_eq!(veil_util::leading_zero_bits(&[0x00, 0x00, 0x01]), 23);
    }

    // ── Rotate flow (462.6) ────────────────────────────────────────────────

    fn rotate_opts(
        dir: PathBuf,
        master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
    ) -> RotateIdentityOptions {
        let now = 1_700_500_000u64; // after the create's issued_at
        RotateIdentityOptions {
            veil_dir: dir,
            master_seed,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
        }
    }

    #[test]
    fn rotate_adds_new_subkey_and_preserves_verifier() {
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let rotated = rotate_identity(rotate_opts(dir, master_seed)).unwrap();

        assert_eq!(rotated.old_identity_key_idx, 0);
        assert_eq!(rotated.new_identity_key_idx, 1);
        assert_eq!(rotated.document.identity_keys.len(), 2);
        assert_eq!(rotated.document.sig_key_idx, 1);

        verify_identity_document(&rotated.document, 1_700_500_000)
            .expect("rotated document verifies");
    }

    /// Build CreateIdentityOptions for a given algo in a temp dir — mirrors
    /// `test_opts` but lets the hybrid-rotation tests choose the master algo.
    fn create_opts_for(
        dir: PathBuf,
        algo: veil_types::SignatureAlgorithm,
        issued: u64,
    ) -> CreateIdentityOptions {
        CreateIdentityOptions {
            veil_dir: dir,
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-rotate".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo,
        }
    }

    /// Regression for Phase 10: a Falcon-1024 hybrid identity must be able to
    /// rotate. The fix reconstructs the FULL master pubkey (ed||falcon, from
    /// master_falcon.bin) so the node_id check passes, and certifies the new
    /// subkey with a HYBRID master signature. Before the fix rotate derived
    /// only the Ed25519 half: it failed MasterSeedMismatch outright, and even
    /// past that would have produced an Ed25519-only cert the hybrid verifier
    /// rejects.
    #[test]
    fn rotate_hybrid_1024_certifies_new_subkey_with_hybrid_master() {
        use veil_types::SignatureAlgorithm;
        let dir = tempdir();
        let issued = 1_700_000_000u64;
        let created = create_identity(create_opts_for(
            dir.clone(),
            SignatureAlgorithm::Ed25519Falcon1024Hybrid,
            issued,
        ))
        .expect("hybrid-1024 create");

        let rotated = rotate_identity(rotate_opts(dir.clone(), created.master_seed.clone()))
            .expect("hybrid-1024 rotation must succeed");

        assert_eq!(rotated.document.identity_keys.len(), 2);
        assert_eq!(rotated.document.sig_key_idx, 1);
        assert_eq!(
            rotated.document.node_id, created.node_id,
            "node_id stable across hybrid-1024 rotation"
        );
        assert_eq!(
            rotated.document.master_algo,
            veil_proto::identity_document::ALGO_ED25519_FALCON1024_HYBRID
        );
        // Full verify exercises the new subkey's HYBRID master cert (via
        // verify_identity_key_cert → verify_sig_raw under the hybrid
        // master_algo): an Ed25519-only cert — the pre-fix bug — fails here.
        verify_identity_document(&rotated.document, 1_700_500_000)
            .expect("rotated hybrid-1024 document (incl. new subkey cert) must verify");
        // The new subkey cert must be a hybrid signature, materially larger
        // than a 64-byte Ed25519 signature.
        assert!(
            rotated.document.identity_keys[1].master_sig.len() > 64,
            "new subkey cert must be a hybrid signature, got {} bytes",
            rotated.document.identity_keys[1].master_sig.len()
        );

        // Wire round-trip: the rotated (2-key) 1024-hybrid document — whose
        // master_pubkey (1825 B) and two hybrid certs (~1.5 KiB each) blow the
        // old 1024 B per-field caps and the old 4 KiB document cap — must
        // re-decode from disk and re-verify. This is the path a runtime
        // reboot or the next rotate takes; the create-only test never
        // exercised it, which is why the cap regressions went unnoticed.
        let reread_bytes = std::fs::read(dir.join("identity_document.bin"))
            .expect("read persisted rotated document");
        let reread = IdentityDocument::decode(&reread_bytes)
            .expect("rotated hybrid-1024 document must re-decode within wire caps");
        assert_eq!(reread, rotated.document, "disk round-trip is lossless");
        verify_identity_document(&reread, 1_700_500_000)
            .expect("re-decoded hybrid-1024 document must verify");
    }

    /// Same regression for the Falcon-512 hybrid master.
    #[test]
    fn rotate_hybrid_512_certifies_new_subkey_with_hybrid_master() {
        use veil_types::SignatureAlgorithm;
        let dir = tempdir();
        let issued = 1_700_000_000u64;
        let created = create_identity(create_opts_for(
            dir.clone(),
            SignatureAlgorithm::Ed25519Falcon512Hybrid,
            issued,
        ))
        .expect("hybrid-512 create");

        let rotated = rotate_identity(rotate_opts(dir, created.master_seed.clone()))
            .expect("hybrid-512 rotation must succeed");

        assert_eq!(rotated.document.identity_keys.len(), 2);
        assert_eq!(rotated.document.node_id, created.node_id);
        assert_eq!(
            rotated.document.master_algo,
            veil_proto::identity_document::ALGO_ED25519_FALCON512_HYBRID
        );
        verify_identity_document(&rotated.document, 1_700_500_000)
            .expect("rotated hybrid-512 document must verify");
        assert!(rotated.document.identity_keys[1].master_sig.len() > 64);
    }

    #[test]
    fn rotate_preserves_node_id() {
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let rotated = rotate_identity(rotate_opts(dir, master_seed)).unwrap();
        assert_eq!(
            rotated.document.node_id, created.node_id,
            "node_id is stable across rotation"
        );
    }

    #[test]
    fn rotate_rejects_wrong_master_seed() {
        let dir = tempdir();
        let _created = create_identity(test_opts(dir.clone())).unwrap();
        let wrong_seed = Zeroizing::new([0x99u8; MASTER_SEED_LEN]);
        let err = rotate_identity(rotate_opts(dir, wrong_seed)).unwrap_err();
        assert!(
            matches!(err, RotateIdentityError::MasterSeedMismatch { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rotate_rejects_missing_document() {
        let dir = tempdir();
        // No prior create — document file is absent.
        let seed = Zeroizing::new([0x00u8; MASTER_SEED_LEN]);
        let err = rotate_identity(rotate_opts(dir, seed)).unwrap_err();
        assert!(matches!(err, RotateIdentityError::Io(_)), "{err:?}");
    }

    #[test]
    fn rotate_rejects_inverted_freshness_window() {
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let opts = RotateIdentityOptions {
            valid_until_unix: 1, // way before now_unix
            now_unix: 1_700_500_000,
            ..rotate_opts(dir, master_seed)
        };
        let err = rotate_identity(opts).unwrap_err();
        assert!(
            matches!(err, RotateIdentityError::FreshnessWindowTooLong { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rotate_persists_updated_document_to_disk() {
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let rotated = rotate_identity(rotate_opts(dir.clone(), master_seed)).unwrap();

        let reread_bytes = std::fs::read(dir.join("identity_document.bin")).unwrap();
        let reread = IdentityDocument::decode(&reread_bytes).unwrap();
        assert_eq!(reread, rotated.document);
    }

    #[test]
    fn rotate_caps_at_max_identity_keys() {
        use veil_proto::identity_document::MAX_IDENTITY_KEYS;
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();

        // Rotate enough times to saturate the keys list.
        for _ in 1..MAX_IDENTITY_KEYS {
            rotate_identity(rotate_opts(dir.clone(), master_seed.clone())).unwrap();
        }
        // One more rotation must fail with IdentityKeysFull.
        let err = rotate_identity(rotate_opts(dir, master_seed)).unwrap_err();
        assert!(
            matches!(err, RotateIdentityError::IdentityKeysFull { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn rotate_sequence_produces_distinct_device_ids() {
        // each rotation generates a fresh subkey, so the
        // deterministic `device_id = BLAKE3(pubkey)` differs from the
        // previous one. (Pre the random `bound_instance_id`
        // was preserved across rotations from the on-disk LocalInstance;
        // that field is gone.)
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let r1 = rotate_identity(rotate_opts(dir.clone(), master_seed.clone())).unwrap();
        let r2 = rotate_identity(rotate_opts(dir, master_seed)).unwrap();
        let d1 = r1.document.identity_keys[r1.new_identity_key_idx as usize].device_id;
        let d2 = r2.document.identity_keys[r2.new_identity_key_idx as usize].device_id;
        assert_ne!(d1, d2, "fresh rotation must produce a distinct device_id");
    }

    // d removed the entire `revoke_identity` test suite —
    // no in-band revocation flow remains.

    // ── Restore flow (462.8) ──────────────────────────────────────────────

    fn restore_opts(
        dir: PathBuf,
        master_seed: Zeroizing<[u8; MASTER_SEED_LEN]>,
    ) -> RestoreIdentityOptions {
        let now = 1_700_800_000u64;
        RestoreIdentityOptions {
            veil_dir: dir,
            master: MasterRecovery::Seed(master_seed),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "restored-device".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: veil_types::SignatureAlgorithm::Ed25519,
            master_falcon_keypair_bytes: None,
            device_sk_seed: None,
        }
    }

    #[test]
    fn restore_reproduces_same_node_id_as_original_create() {
        let original_dir = tempdir();
        let created = create_identity(test_opts(original_dir)).unwrap();
        // Simulate: user writes down the BIP-39 phrase, device
        // burns, fresh laptop.
        let phrase = created.master_seed_phrase.to_string();
        let recovered_seed = crate::master_seed::decode_master_seed_from_phrase(&phrase).unwrap();

        let fresh_dir = tempdir();
        let restored = restore_identity(restore_opts(fresh_dir, recovered_seed)).unwrap();

        assert_eq!(
            restored.node_id, created.node_id,
            "node_id must be stable across device-loss recovery"
        );
    }

    #[test]
    fn restored_document_verifies_cleanly() {
        let original = tempdir();
        let created = create_identity(test_opts(original)).unwrap();
        let phrase = created.master_seed_phrase.to_string();
        let seed = crate::master_seed::decode_master_seed_from_phrase(&phrase).unwrap();
        let fresh = tempdir();
        let restored = restore_identity(restore_opts(fresh, seed)).unwrap();
        verify_identity_document(&restored.document, 1_700_800_000)
            .expect("restored document must verify");
    }

    /// hybrid create_identity → preserve master_falcon.bin
    /// → wipe device → restore_identity using BIP-39 phrase + bundle
    /// must reproduce the SAME hybrid node_id and produce a verifying
    /// document.
    #[test]
    fn restore_hybrid_reproduces_node_id_with_falcon_bundle() {
        use veil_types::SignatureAlgorithm;

        // Step 1: create hybrid identity, capture phrase + falcon bundle.
        let original_dir = tempdir();
        let issued = 1_700_000_000u64;
        let created = create_identity(CreateIdentityOptions {
            veil_dir: original_dir.clone(),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            extra_entropy: None,
            instance_label: "hybrid-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            issued_at_unix: issued,
            valid_until_unix: issued + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon512Hybrid,
        })
        .expect("hybrid create");
        let original_node_id = created.node_id;
        let phrase = created.master_seed_phrase.to_string();
        let falcon_bundle = std::fs::read(
            created
                .master_falcon_path
                .as_ref()
                .expect("master_falcon_path must be set for hybrid create"),
        )
        .expect("read master_falcon.bin");

        // Step 2: simulate device loss + paper-backup-only restore.
        let recovered_seed = crate::master_seed::decode_master_seed_from_phrase(&phrase).unwrap();

        let fresh_dir = tempdir();
        let now = 1_700_800_000u64;
        let restored = restore_identity(RestoreIdentityOptions {
            veil_dir: fresh_dir.clone(),
            master: MasterRecovery::Seed(recovered_seed),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "restored-hybrid-laptop".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon512Hybrid,
            master_falcon_keypair_bytes: Some(falcon_bundle.clone()),
            device_sk_seed: None,
        })
        .expect("hybrid restore");

        // Same node_id ⇒ master_pubkey (929 B hybrid pk) reproduced.
        assert_eq!(
            restored.node_id, original_node_id,
            "hybrid restore must reproduce the original node_id"
        );
        // Document verifies cleanly under canonical hybrid verify.
        verify_identity_document(&restored.document, now)
            .expect("restored hybrid document must verify");
        // master_falcon.bin re-saved in the new veil_dir.
        let restored_falcon_path = restored
            .master_falcon_path
            .as_ref()
            .expect("master_falcon_path must be set on hybrid restore");
        assert!(restored_falcon_path.exists());
        let restored_bundle = std::fs::read(restored_falcon_path).unwrap();
        // Round-trip preserves the bundle bytes verbatim (same SK + PK
        // bundled in framed format).
        assert_eq!(restored_bundle, falcon_bundle);
    }

    /// hybrid restore without master_falcon_keypair_bytes
    /// surfaces `MissingFalconMaster` instead of silently producing a
    /// degraded Ed25519-only identity (which would change the
    /// node_id and lose name-claim continuity).
    #[test]
    fn restore_hybrid_rejects_missing_falcon_bundle() {
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let now = 1_700_800_000u64;
        let dummy_seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
        let err = restore_identity(RestoreIdentityOptions {
            veil_dir: dir,
            master: MasterRecovery::Seed(dummy_seed),
            save_encrypted_with_password: None,
            argon2_params_override: None,
            instance_label: "nope".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519Falcon512Hybrid,
            master_falcon_keypair_bytes: None,
            device_sk_seed: None, // ← the operator forgot to back up.
        })
        .expect_err("must reject hybrid restore without master_falcon bundle");
        assert!(
            matches!(err, RestoreIdentityError::MissingFalconMaster),
            "expected MissingFalconMaster, got {err:?}"
        );
    }

    /// A restore that cannot finish must not have started.
    ///
    /// "Write master.enc from a master that carries no seed" is inadmissible
    /// and is knowable from the ARGUMENTS — no file has to be touched to find
    /// out. It was discovered at the last step, after the document, the device
    /// key and the Falcon material had been written, so the caller got an
    /// error and the directory got a half-restored identity: exactly the state
    /// a restore exists to avoid, and one whose files look like a working
    /// identity to everything that reads them (report27 V13).
    #[test]
    fn a_restore_refused_for_its_arguments_writes_nothing() {
        use veil_types::SignatureAlgorithm;

        let dir = tempdir();
        let now = 1_700_800_000u64;
        // A credential-carried master: the key, never the seed behind it.
        let err = restore_identity(RestoreIdentityOptions {
            veil_dir: dir.clone(),
            master: MasterRecovery::Ed25519SecretKey(Zeroizing::new([7u8; 32])),
            save_encrypted_with_password: Some(Zeroizing::new(b"a password".to_vec())),
            argon2_params_override: None,
            instance_label: "nope".into(),
            pow_difficulty: TEST_POW_DIFFICULTY,
            now_unix: now,
            valid_until_unix: now + 7 * 86_400,
            algo: SignatureAlgorithm::Ed25519,
            master_falcon_keypair_bytes: None,
            device_sk_seed: None,
        })
        .expect_err("asking for master.enc without a seed must be refused");
        assert!(
            matches!(err, RestoreIdentityError::NoSeedToSave),
            "expected NoSeedToSave, got {err:?}"
        );

        let left: Vec<String> = std::fs::read_dir(&dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            left.is_empty(),
            "the refused restore left {left:?} behind — an identity document \
             and a device key that nothing will finish, and that every reader \
             takes for a working identity"
        );
    }

    #[test]
    fn restore_uses_fresh_identity_sk_not_original() {
        // Fresh device gets a DIFFERENT identity_sk — the one the
        // original device had is still valid under the master's
        // cert, but we don't reconstruct it. Only node_id is
        // stable.
        let original = tempdir();
        let created = create_identity(test_opts(original)).unwrap();
        let phrase = created.master_seed_phrase.to_string();
        let seed = crate::master_seed::decode_master_seed_from_phrase(&phrase).unwrap();
        let fresh = tempdir();
        let restored = restore_identity(restore_opts(fresh, seed)).unwrap();
        assert_ne!(
            created.document.identity_keys[0].pubkey, restored.document.identity_keys[0].pubkey,
            "each device draws its own identity_sk"
        );
    }

    #[test]
    fn restore_rejects_inverted_freshness_window() {
        let dir = tempdir();
        let seed = Zeroizing::new([0u8; MASTER_SEED_LEN]);
        let opts = RestoreIdentityOptions {
            valid_until_unix: 1,
            now_unix: 1_700_800_000,
            ..restore_opts(dir, seed)
        };
        let err = restore_identity(opts).unwrap_err();
        assert!(
            matches!(err, RestoreIdentityError::FreshnessWindowTooLong { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn restore_creates_veil_dir_if_missing() {
        let parent = tempdir();
        let nested = parent.join("never").join("existed");
        assert!(!nested.exists());
        let seed = Zeroizing::new([0x42u8; MASTER_SEED_LEN]);
        restore_identity(restore_opts(nested.clone(), seed)).unwrap();
        assert!(nested.exists());
        assert!(nested.join(IDENTITY_DOCUMENT_FILE).exists());
    }

    #[test]
    fn restore_saves_encrypted_master_when_requested() {
        let dir = tempdir();
        let seed = Zeroizing::new([0x77u8; MASTER_SEED_LEN]);
        let opts = RestoreIdentityOptions {
            save_encrypted_with_password: Some(Zeroizing::new(b"new-pw".to_vec())),
            argon2_params_override: Some((16 * 1024, 1, 1)),
            ..restore_opts(dir.clone(), seed.clone())
        };
        let out = restore_identity(opts).unwrap();
        let path = out.encrypted_master_path.as_ref().unwrap();
        assert!(path.exists());
        let decoded = crate::master_file::load_master_seed_encrypted(path, b"new-pw").unwrap();
        assert_eq!(*seed, *decoded);
    }

    #[test]
    fn restore_persists_document_atomically() {
        let dir = tempdir();
        let seed = Zeroizing::new([0x55u8; MASTER_SEED_LEN]);
        let out = restore_identity(restore_opts(dir.clone(), seed)).unwrap();
        let reread = std::fs::read(dir.join(IDENTITY_DOCUMENT_FILE)).unwrap();
        let decoded = IdentityDocument::decode(&reread).unwrap();
        assert_eq!(decoded, out.document);
    }

    #[test]
    fn restore_has_single_identity_key_not_full_list() {
        // Recovery on a fresh device produces a single-key
        // document — the other devices' subkeys are NOT
        // reconstructed (they're lost along with their SKs).
        // The app layer is expected to re-pair other devices
        // afterward (or let them naturally fetch via DHT and
        // call rotate to append themselves).
        let dir = tempdir();
        let seed = Zeroizing::new([0x66u8; MASTER_SEED_LEN]);
        let out = restore_identity(restore_opts(dir, seed)).unwrap();
        assert_eq!(out.document.identity_keys.len(), 1);
        assert_eq!(out.document.sig_key_idx, 0);
    }

    #[test]
    fn restore_then_rotate_composes_correctly() {
        // After restore, the user should be able to do normal
        // ongoing rotations just like create.
        let dir = tempdir();
        let seed_bytes = [0x88u8; MASTER_SEED_LEN];
        let seed = Zeroizing::new(seed_bytes);
        restore_identity(restore_opts(dir.clone(), seed)).unwrap();

        let rotate_seed = Zeroizing::new(seed_bytes);
        let rotated = rotate_identity(rotate_opts(dir, rotate_seed)).unwrap();
        assert_eq!(rotated.document.identity_keys.len(), 2);
    }

    #[test]
    fn rotate_then_fresh_start_produces_different_node_id() {
        // Safety guard: a rotation keeps node_id stable, but a
        // fresh `create_identity` with new master_seed bytes (new
        // seed drawn from OsRng each call) produces a new identity.
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let master_seed = created.master_seed.clone();
        let rotated = rotate_identity(rotate_opts(dir.clone(), master_seed)).unwrap();
        assert_eq!(rotated.document.node_id, created.node_id);
        // Second create_identity in the SAME dir overwrites — gives
        // a new node_id (this behaviour is asserted already).
        let fresh = create_identity(test_opts(dir)).unwrap();
        assert_ne!(fresh.node_id, created.node_id);
    }

    // ── Paired-target persistence ────────────────────────────

    #[test]
    fn device_sig_key_idx_round_trip_writes_and_reads_u16_be() {
        let dir = tempdir();
        save_device_sig_key_idx(&dir, 7).unwrap();
        assert_eq!(load_device_sig_key_idx(&dir).unwrap(), Some(7));
        // Written exactly 2 bytes, big-endian.
        let raw = std::fs::read(dir.join(DEVICE_SIG_KEY_IDX_FILE)).unwrap();
        assert_eq!(raw, vec![0x00, 0x07]);
    }

    #[test]
    fn device_sig_key_idx_absent_returns_none() {
        let dir = tempdir();
        assert_eq!(load_device_sig_key_idx(&dir).unwrap(), None);
    }

    #[test]
    fn device_sig_key_idx_malformed_length_is_invalid_data() {
        let dir = tempdir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(DEVICE_SIG_KEY_IDX_FILE), [0u8; 3]).unwrap();
        let err = load_device_sig_key_idx(&dir).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn save_paired_target_state_writes_all_four_files() {
        use crate::instance::{LocalInstance, default_instance_path};
        use veil_proto::identity_document::IdentityKey;

        // Seed the target dir from a source-side `create_identity`
        // then append a fake target IdentityKey so we can exercise
        // the persistence path against a real document shape.
        let dir = tempdir();
        let created = create_identity(test_opts(dir.clone())).unwrap();
        let mut doc = created.document;
        let fake_target_pk = [0x99u8; 32];
        let fake_target_instance = [0x55u8; 16];
        doc.identity_keys.push(IdentityKey {
            algo: ALGO_ED25519,
            pubkey: fake_target_pk.to_vec(),
            device_id: veil_crypto::identity::compute_node_id(&fake_target_pk),
            valid_from_unix: 1_700_000_000,
            valid_until_unix: 1_700_000_000 + 7 * 86_400,
            master_sig: vec![0xAA; 64], // fake — persistence
                                        // doesn't verify sigs
        });
        let target_idx = (doc.identity_keys.len() - 1) as u16;

        let tgt_dir = tempdir();
        let tgt_sk_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0x42u8; 32]);
        save_paired_target_state(
            &tgt_dir,
            &doc,
            &tgt_sk_seed,
            target_idx,
            fake_target_instance,
            "laptop",
        )
        .unwrap();

        assert!(tgt_dir.join(IDENTITY_DOCUMENT_FILE).exists());
        assert!(tgt_dir.join(DEVICE_IDENTITY_SK_FILE).exists());
        assert!(tgt_dir.join(DEVICE_SIG_KEY_IDX_FILE).exists());
        assert!(default_instance_path(&tgt_dir).exists());

        // Override file carries the target's idx.
        assert_eq!(load_device_sig_key_idx(&tgt_dir).unwrap(), Some(target_idx));

        // instance_id file carries the target's fresh instance.
        let inst = LocalInstance::load(&default_instance_path(&tgt_dir)).unwrap();
        assert_eq!(inst.instance_id, fake_target_instance);
        assert_eq!(inst.label, "laptop");
    }

    #[test]
    fn save_paired_target_state_round_trips_through_load_from_dir() {
        use crate::sovereign::SovereignIdentity;
        use ed25519_dalek::SigningKey as EdSk;

        // Provision a source, then admit a "target device" whose SK seed we
        // know; save paired target state into a second dir and load it back.
        //
        // Admitted through `delegate_device`, not hand-appended: the loader
        // verifies the document's own chain, and a zero master_sig is exactly
        // what that refuses.
        let src_dir = tempdir();
        let created = create_identity(test_opts(src_dir.clone())).unwrap();
        let tgt_seed: SensitiveBytesN<32> = SensitiveBytesN::from_bytes([0xCDu8; 32]);
        let tgt_pk = EdSk::from_bytes(tgt_seed.as_array()).verifying_key();
        let delegated = delegate_device(DelegateDeviceOptions {
            veil_dir: src_dir,
            master: MasterSecret::Seed(created.master_seed.clone()),
            device_pubkey: tgt_pk.as_bytes().to_vec(),
            now_unix: DELEGATE_NOW,
            valid_until_unix: DELEGATE_NOW + 7 * 86_400,
            out_path: None,
        })
        .expect("delegate the target device");
        let doc = delegated.document;
        let tgt_idx = delegated.new_key_idx;

        let tgt_dir = tempdir();
        save_paired_target_state(&tgt_dir, &doc, &tgt_seed, tgt_idx, [0xEE; 16], "phone").unwrap();

        let sov = SovereignIdentity::load_from_dir(&tgt_dir).expect("load");
        assert_eq!(sov.sig_key_idx, tgt_idx);
        // device_id is deterministic from the appended target
        // pubkey rather than the random `[0xEE; 16]` legacy tag.
        assert_eq!(
            sov.active_device_id(),
            veil_crypto::identity::compute_node_id(tgt_pk.as_bytes()),
        );
        assert_eq!(sov.node_id(), &created.node_id);
    }

    #[test]
    fn save_paired_target_state_rejects_out_of_bounds_idx() {
        let dir = tempdir();
        let created = create_identity(test_opts(dir)).unwrap();
        let doc = created.document;
        let n_keys = doc.identity_keys.len() as u16;

        let tgt_dir = tempdir();
        let placeholder: SensitiveBytesN<32> = SensitiveBytesN::new();
        let err = save_paired_target_state(
            &tgt_dir,
            &doc,
            &placeholder,
            n_keys, // one past the end
            [0u8; 16],
            "phone",
        )
        .unwrap_err();
        assert!(
            matches!(err, PairedTargetPersistError::SigKeyIdxOutOfBounds { .. }),
            "{err:?}"
        );
    }

    // ── Standalone-mode flow ──────────────────────────────────

    fn fixed_seed() -> SensitiveBytesN<32> {
        SensitiveBytesN::from_bytes([0x42u8; 32])
    }

    #[test]
    fn standalone_doc_collapses_master_and_device_pubkey() {
        let now = 1_700_000_000u64;
        let valid_until = now + DELEGATION_VALIDITY_SECS;
        let doc = build_standalone_identity_document(&fixed_seed(), now, valid_until)
            .expect("standalone build");
        // master_pk == device_pk == the lone subkey's pubkey.
        assert_eq!(doc.master_pubkey, doc.identity_keys[0].pubkey);
        // node_id == BLAKE3(pubkey) == identity_keys[0].device_id.
        assert_eq!(
            doc.node_id,
            veil_crypto::identity::compute_node_id(&doc.master_pubkey),
        );
        assert_eq!(doc.node_id, doc.identity_keys[0].device_id);
    }

    #[test]
    fn standalone_doc_passes_full_verifier() {
        use crate::verify::verify_identity_document;
        let now = 1_700_000_000u64;
        let valid_until = now + DELEGATION_VALIDITY_SECS;
        let doc = build_standalone_identity_document(&fixed_seed(), now, valid_until)
            .expect("standalone build");
        let validated =
            verify_identity_document(&doc, now).expect("standalone document must verify");
        // The active subkey IS the master pubkey.
        assert_eq!(validated.active_identity_pubkey, doc.master_pubkey);
        assert_eq!(validated.node_id, doc.node_id);
        assert_eq!(validated.active_device_id, doc.node_id);
    }

    #[test]
    fn standalone_doc_rejects_inverted_window() {
        let err = build_standalone_identity_document(&fixed_seed(), 100, 50).unwrap_err();
        assert!(
            matches!(err, CreateIdentityError::FreshnessWindowTooLong { .. }),
            "{err:?}",
        );
    }

    #[test]
    fn standalone_doc_rejects_oversized_window() {
        let err =
            build_standalone_identity_document(&fixed_seed(), 0, MAX_FRESHNESS_WINDOW_SECS + 1)
                .unwrap_err();
        assert!(
            matches!(err, CreateIdentityError::FreshnessWindowTooLong { .. }),
            "{err:?}",
        );
    }

    #[test]
    fn save_standalone_persists_doc_and_sk_and_loads_via_sovereign_identity() {
        use crate::sovereign::SovereignIdentity;

        let dir = tempdir();
        let now = 1_700_000_000u64;
        let valid_until = now + DELEGATION_VALIDITY_SECS;
        let written = save_standalone_identity_to_dir(&dir, &fixed_seed(), now, valid_until)
            .expect("standalone save");

        // Both files exist under veil_dir.
        assert!(dir.join(IDENTITY_DOCUMENT_FILE).exists());
        assert!(dir.join(DEVICE_IDENTITY_SK_FILE).exists());

        // SovereignIdentity::load_from_dir picks the doc up + matches
        // the SK to the active subkey (master == device, so the SK
        // produces the master_pubkey AND the active subkey pubkey).
        let sov = SovereignIdentity::load_from_dir(&dir).expect("load");
        assert_eq!(sov.node_id(), &written.node_id);
        assert_eq!(sov.active_device_id(), written.node_id);
    }

    #[test]
    fn standalone_node_id_matches_cfg_node_id() {
        // Pin the equivalence between sovereign-id derivation and the
        // cfg::NodeId derivation that the runtime keys handshakes on.
        // In standalone mode they coincide byte-for-byte against the
        // device pubkey. Both reduce to a bare BLAKE3 over the raw
        // public key bytes (part 1 dropped the legacy
        // domain-tag prefix from `compute_node_id`).
        use ed25519_dalek::SigningKey;
        let seed = fixed_seed();
        let sk = SigningKey::from_bytes(seed.as_array());
        let pk = sk.verifying_key();

        let now = 1_700_000_000u64;
        let valid_until = now + DELEGATION_VALIDITY_SECS;
        let doc = build_standalone_identity_document(&seed, now, valid_until).expect("standalone");

        let cfg_node_id = *blake3::hash(pk.as_bytes()).as_bytes();
        assert_eq!(
            doc.node_id, cfg_node_id,
            "standalone sovereign node_id MUST equal BLAKE3(device_pubkey)",
        );
    }

    // ── Falcon-512 combined-file persistence ────────

    #[test]
    fn phase647_c3_falcon_keypair_save_load_round_trip() {
        use crate::signing_key::IdentitySigningKey;
        let dir = crate::test_support::scratch_dir("veil-falcon-c3-roundtrip");
        let (sk, pk_bytes) = IdentitySigningKey::generate_falcon512();
        let sk_bytes = Zeroizing::new(sk.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &sk_bytes, &pk_bytes).expect("save");
        // ONE file (combined SK+PK).
        assert!(dir.join(DEVICE_IDENTITY_FALCON_FILE).exists());
        // Round-trip.
        let (sk2_bytes, pk2_bytes) = load_identity_falcon_keypair(&dir).expect("load");
        assert_eq!(&*sk2_bytes, &*sk_bytes);
        assert_eq!(pk2_bytes, pk_bytes);
        // Reconstructed SK signs verifiably under the original PK.
        let sk2 = IdentitySigningKey::from_falcon512_bytes(&sk2_bytes, &pk2_bytes).unwrap();
        sk2.verify_skpk_match(&pk_bytes)
            .expect("loaded SK signs valid sigs");
    }

    #[test]
    fn phase647_c3_falcon_file_has_unix_mode_0o600() {
        #[cfg(unix)]
        {
            use crate::signing_key::IdentitySigningKey;
            use std::os::unix::fs::PermissionsExt;
            let dir = crate::test_support::scratch_dir("veil-falcon-c3-mode");
            let (sk, pk_bytes) = IdentitySigningKey::generate_falcon512();
            let sk_bytes = Zeroizing::new(sk.raw_secret_bytes());
            save_identity_falcon_keypair(&dir, &sk_bytes, &pk_bytes).expect("save");
            let meta = std::fs::metadata(dir.join(DEVICE_IDENTITY_FALCON_FILE)).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "combined Falcon file must be 0o600 (contains SK material)"
            );
        }
    }

    /// regression: single-file format makes
    /// rollback **impossible to corrupt** — there is no second-rename
    /// branch. A failed save leaves either:
    /// * the previous file unchanged (rename never landed), or
    /// * the new file fully present.
    ///
    /// We exercise the "rotation succeeded" path explicitly and
    /// confirm the new content replaced the old.
    #[test]
    fn phase647_c3_falcon_save_replaces_old_atomically() {
        use crate::signing_key::IdentitySigningKey;
        let dir = crate::test_support::scratch_dir("veil-falcon-c3-rotation");
        // First save.
        let (sk1, pk1) = IdentitySigningKey::generate_falcon512();
        let sk1_bytes = Zeroizing::new(sk1.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &sk1_bytes, &pk1).expect("save 1");
        // Second save (rotation).
        let (sk2, pk2) = IdentitySigningKey::generate_falcon512();
        let sk2_bytes = Zeroizing::new(sk2.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &sk2_bytes, &pk2).expect("save 2");
        // Disk now holds the v2 keypair, NOT the v1 keypair.
        let (sk_loaded, pk_loaded) = load_identity_falcon_keypair(&dir).expect("load");
        assert_eq!(&*sk_loaded, &*sk2_bytes);
        assert_eq!(pk_loaded, pk2);
        assert_ne!(
            &*sk_loaded, &*sk1_bytes,
            "rotation must replace v1 SK on disk"
        );
    }

    /// file-format guards.
    #[test]
    fn phase647_c3_falcon_decoder_rejects_malformed() {
        use std::io::ErrorKind;
        // Truncated header.
        let err = decode_falcon_keypair(b"OFA").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // Bad magic.
        let bad_magic = b"XXXX\x01\x00\x00\x00\x00\x00\x00\x00\x00";
        let err = decode_falcon_keypair(bad_magic).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // Wrong version.
        let bad_ver = b"OFAL\x99\x00\x00\x00\x00\x00\x00\x00\x00";
        let err = decode_falcon_keypair(bad_ver).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // Truncated SK.
        let mut buf = Vec::new();
        buf.extend_from_slice(b"OFAL");
        buf.push(1);
        buf.extend_from_slice(&100u32.to_be_bytes()); // sk_len = 100
        buf.extend_from_slice(&[0u8; 50]); // only 50 SK bytes present
        let err = decode_falcon_keypair(&buf).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        // Trailing bytes after PK.
        let dir = crate::test_support::scratch_dir("veil-falcon-c3-trailing");
        use crate::signing_key::IdentitySigningKey;
        let (sk, pk) = IdentitySigningKey::generate_falcon512();
        let sk_bytes = Zeroizing::new(sk.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &sk_bytes, &pk).unwrap();
        let path = dir.join(DEVICE_IDENTITY_FALCON_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.push(0xFF); // tamper: trailing byte
        let err = decode_falcon_keypair(&bytes).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn phase647_c3_falcon_oversized_file_rejected() {
        use std::io::ErrorKind;
        let dir = crate::test_support::scratch_dir("veil-falcon-c3-oversize");
        std::fs::create_dir_all(&dir).unwrap();
        // Write a file larger than DEVICE_IDENTITY_FALCON_MAX_BYTES.
        let huge = vec![0u8; DEVICE_IDENTITY_FALCON_MAX_BYTES + 1];
        std::fs::write(dir.join(DEVICE_IDENTITY_FALCON_FILE), &huge).unwrap();
        let err = load_identity_falcon_keypair(&dir).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn phase647_c3_unified_loader_picks_ed25519_when_only_ed25519_present() {
        use crate::signing_key::IdentitySigningKey;
        use veil_proto::identity_document::ALGO_ED25519;
        let dir = crate::test_support::scratch_dir("veil-c3-ed25519-only");
        let mut seed: SensitiveBytesN<32> = SensitiveBytesN::new();
        rand_core::OsRng.fill_bytes(seed.as_mut_array());
        save_identity_sk(&dir, &seed).expect("save ed25519 sk");
        let sk = load_identity_signing_key(&dir).expect("load");
        assert_eq!(sk.algo(), ALGO_ED25519);
        sk.verify_skpk_match(&sk.public_key_bytes())
            .expect("self-verify");
        let _ = IdentitySigningKey::from_ed25519_seed(*seed.as_array());
    }

    #[test]
    fn phase647_c3_unified_loader_picks_falcon_when_only_falcon_present() {
        use crate::signing_key::IdentitySigningKey;
        use veil_proto::identity_document::ALGO_FALCON512;
        let dir = crate::test_support::scratch_dir("veil-c3-falcon-only");
        let (sk, pk_bytes) = IdentitySigningKey::generate_falcon512();
        let sk_bytes = Zeroizing::new(sk.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &sk_bytes, &pk_bytes).expect("save");
        let loaded = load_identity_signing_key(&dir).expect("load");
        assert_eq!(loaded.algo(), ALGO_FALCON512);
        loaded
            .verify_skpk_match(&pk_bytes)
            .expect("falcon sk verify");
    }

    #[test]
    fn phase647_c3_unified_loader_prefers_ed25519_when_both_present() {
        use crate::signing_key::IdentitySigningKey;
        use veil_proto::identity_document::ALGO_ED25519;
        let dir = crate::test_support::scratch_dir("veil-c3-both");
        let mut seed: SensitiveBytesN<32> = SensitiveBytesN::new();
        rand_core::OsRng.fill_bytes(seed.as_mut_array());
        save_identity_sk(&dir, &seed).expect("save ed25519 sk");
        let (falcon, falcon_pk) = IdentitySigningKey::generate_falcon512();
        let falcon_bytes = Zeroizing::new(falcon.raw_secret_bytes());
        save_identity_falcon_keypair(&dir, &falcon_bytes, &falcon_pk).expect("save");
        let sk = load_identity_signing_key(&dir).expect("load");
        assert_eq!(sk.algo(), ALGO_ED25519);
    }

    #[test]
    fn phase647_c3_unified_loader_errors_when_neither_present() {
        let dir = crate::test_support::scratch_dir("veil-c3-empty");
        let err = load_identity_signing_key(&dir).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }
}
