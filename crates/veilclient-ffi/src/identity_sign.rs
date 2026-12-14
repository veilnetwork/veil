//! Opt-in message-authorship signature (deniable-by-default attestation).
//!
//! xVeil is a DENIABLE messenger: authorship is deliberately non-provable to a
//! third party by default. This module implements the *opt-in* exception — a
//! recipient may ASK the author to sign a specific message, and the author may
//! (per policy / per prompt) VOLUNTARILY produce a portable signature over
//! `author ‖ recipient ‖ msgId ‖ body`. That binds the attestation to exactly
//! one message sent to exactly one recipient, so it cannot be transplanted.
//! Deniability is preserved because it is the author's conscious choice each
//! time — nothing is signed unless the author opts in.
//!
//! Both entry points are STATELESS pure crypto (no node handle, no IPC): sign
//! takes the caller's own identity config TOML (already held in the app's
//! deniable container, the same bytes it boots the node from); verify takes the
//! author's public key + node_id. Identities are Ed25519 (`node_id =
//! BLAKE3(public_key)`), so verify also re-derives the node_id from the key to
//! prove the key really belongs to the claimed author.

use std::ffi::{CString, c_char, c_int};

use libc::size_t;

/// `veil_identity_verify` verdicts.
const VERIFY_VALID: c_int = 0;
const VERIFY_INVALID: c_int = 1;
const SIGN_ERR: c_int = -1;

/// Write an owned error string into `*err_out` (freed by `veil_free_string`).
unsafe fn set_err(err_out: *mut *mut c_char, msg: &str) {
    if err_out.is_null() {
        return;
    }
    let c = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
    unsafe { *err_out = c.into_raw() };
}

/// Sign `message` with the Ed25519 identity in `identity_toml` (the config the
/// host stores in its deniable container). Writes the 64-byte signature to
/// `out_sig_64` and the 32-byte public key to `out_pubkey_32` (so the verifier
/// can bind it to the author's node_id). Returns 0 on success, -1 on error with
/// `*err_out` set (free with `veil_free_string`).
///
/// # Safety
/// `identity_toml_ptr`/`msg_ptr` must point to their respective readable byte
/// lengths; `out_sig_64` must be writable for 64 bytes and `out_pubkey_32` for
/// 32; `err_out` (if non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_sign(
    identity_toml_ptr: *const u8,
    identity_toml_len: size_t,
    msg_ptr: *const u8,
    msg_len: size_t,
    out_sig_64: *mut u8,
    out_pubkey_32: *mut u8,
    err_out: *mut *mut c_char,
) -> c_int {
    if identity_toml_ptr.is_null()
        || msg_ptr.is_null()
        || out_sig_64.is_null()
        || out_pubkey_32.is_null()
    {
        unsafe { set_err(err_out, "veil_identity_sign: null argument") };
        return SIGN_ERR;
    }
    let toml_bytes = unsafe { std::slice::from_raw_parts(identity_toml_ptr, identity_toml_len) };
    let toml = match std::str::from_utf8(toml_bytes) {
        Ok(s) => s,
        Err(_) => {
            unsafe { set_err(err_out, "identity_toml is not valid UTF-8") };
            return SIGN_ERR;
        }
    };
    // `msg_len == 0` is legal (empty message) — from_raw_parts requires a
    // non-null ptr even for len 0, which the null check above guarantees.
    let message = unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) };

    let config = match veil_cfg::parse_toml_str(toml) {
        Ok(c) => c,
        Err(e) => {
            unsafe { set_err(err_out, &format!("identity_toml parse failed: {e}")) };
            return SIGN_ERR;
        }
    };
    let identity = match config.identity {
        Some(id) => id,
        None => {
            unsafe { set_err(err_out, "identity_toml carries no [Identity]") };
            return SIGN_ERR;
        }
    };
    if identity.algo != veil_types::SignatureAlgorithm::Ed25519 {
        unsafe {
            set_err(
                err_out,
                "message signing is only supported for Ed25519 identities",
            )
        };
        return SIGN_ERR;
    }

    let sig = match veil_crypto::sign_message(
        identity.algo,
        identity.public_key.as_str(),
        identity.private_key.as_str(),
        message,
    ) {
        Ok(s) => s,
        Err(e) => {
            unsafe { set_err(err_out, &format!("sign failed: {e}")) };
            return SIGN_ERR;
        }
    };
    let pubkey = match veil_crypto::signature::decode_public_key(
        identity.algo,
        identity.public_key.as_str(),
    ) {
        Ok(p) => p,
        Err(e) => {
            unsafe { set_err(err_out, &format!("public-key decode failed: {e}")) };
            return SIGN_ERR;
        }
    };
    if sig.len() != 64 || pubkey.len() != 32 {
        unsafe {
            set_err(
                err_out,
                &format!(
                    "unexpected Ed25519 sizes (sig={} pk={})",
                    sig.len(),
                    pubkey.len()
                ),
            )
        };
        return SIGN_ERR;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(sig.as_ptr(), out_sig_64, 64);
        std::ptr::copy_nonoverlapping(pubkey.as_ptr(), out_pubkey_32, 32);
    }
    0
}

/// Verify a message-authorship signature. Checks BOTH that `pubkey_32` really
/// belongs to `node_id_32` (`node_id = BLAKE3(pubkey)` — so a forged pubkey for
/// a claimed author is rejected) AND that `sig_64` is a valid Ed25519 signature
/// over `message` by that key.
///
/// Returns 0 (`VERIFY_VALID`) if authentic, 1 (`VERIFY_INVALID`) if the node_id
/// binding or the signature fails, -1 on a bad argument (null pointer).
///
/// # Safety
/// `node_id_32`/`pubkey_32` must be readable for 32 bytes, `sig_64` for 64, and
/// `msg_ptr` for `msg_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_verify(
    node_id_32: *const u8,
    pubkey_32: *const u8,
    msg_ptr: *const u8,
    msg_len: size_t,
    sig_64: *const u8,
) -> c_int {
    if node_id_32.is_null() || pubkey_32.is_null() || msg_ptr.is_null() || sig_64.is_null() {
        return SIGN_ERR;
    }
    let node_id = unsafe { std::slice::from_raw_parts(node_id_32, 32) };
    let pubkey = unsafe { std::slice::from_raw_parts(pubkey_32, 32) };
    let message = unsafe { std::slice::from_raw_parts(msg_ptr, msg_len) };
    let sig = unsafe { std::slice::from_raw_parts(sig_64, 64) };

    // Bind the key to the claimed author: node_id MUST be BLAKE3(pubkey), else a
    // third party could present someone else's signature under this author's id.
    if veil_crypto::identity::compute_node_id(pubkey) != *node_id {
        return VERIFY_INVALID;
    }
    // Re-encode the raw key to base64 for the audited verify path.
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let pubkey_b64 = STANDARD.encode(pubkey);
    match veil_crypto::verify_message(
        veil_types::SignatureAlgorithm::Ed25519,
        &pubkey_b64,
        message,
        sig,
    ) {
        Ok(()) => VERIFY_VALID,
        Err(_) => VERIFY_INVALID,
    }
}

/// Does the identity document in `doc` authorise `pubkey_32` to speak for
/// `node_id_32`?
///
/// The question a device's signature raises and `veil_identity_verify` cannot
/// answer. That one binds a key to an author by hash — `node_id = BLAKE3(key)` —
/// which is exactly right when the author signs with their own key and exactly
/// wrong for an identity with several devices: the author is the IDENTITY, the
/// key is the DEVICE's, and the two hashes differ by construction. A device
/// therefore rejected its own messages, and every peer rejected them too.
///
/// The identity document is what closes that gap: the master signs each device
/// subkey, so a subkey speaks for the identity without the master being present
/// anywhere near the message. Answering here rather than handing the document
/// out keeps every check on this side of the boundary — the master binding, the
/// validity window, the per-device certificate — where they are already audited
/// and cannot be half-applied by a caller.
///
/// Returns 0 when the document verifies, names `node_id_32`, and lists
/// `pubkey_32` among its identity keys; 1 when any of those is false — which
/// includes a REVOKED subkey, because a document that no longer lists a key no
/// longer speaks for it; -1 on a bad argument.
///
/// # Safety
/// `doc_ptr` must be readable for `doc_len` bytes; `node_id_32` and
/// `pubkey_32` for 32 bytes each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_document_authorizes(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    pubkey_32: *const u8,
) -> c_int {
    if doc_ptr.is_null() || node_id_32.is_null() || pubkey_32.is_null() {
        return SIGN_ERR;
    }
    let doc_bytes = unsafe { std::slice::from_raw_parts(doc_ptr, doc_len) };
    let node_id = unsafe { std::slice::from_raw_parts(node_id_32, 32) };
    let pubkey = unsafe { std::slice::from_raw_parts(pubkey_32, 32) };

    let Ok(doc) = veil_proto::identity_document::IdentityDocument::decode(doc_bytes) else {
        return VERIFY_INVALID;
    };
    // The document must be the claimed identity's own, or any master could
    // vouch for any key under any name.
    if doc.node_id != *node_id {
        return VERIFY_INVALID;
    }
    let now = veil_identity::certificate_clock::now();
    // Master binding, validity window and every device certificate, in the one
    // audited place that knows all three.
    if veil_identity::verify::verify_identity_document(&doc, now).is_err() {
        return VERIFY_INVALID;
    }
    // WHAT THIS DOES NOT PROVE: that the key may act NOW.
    //
    // The document verifier enforces the window of the key that signed the
    // document and tolerates a sibling whose own window has passed. This
    // function is used to check AUTHORSHIP — a signature made at some point in
    // the past — where requiring the key to be valid today would reject
    // history that was legitimate when it was written. Revocation still
    // applies: a document that no longer lists a key does not authorise it.
    //
    // A caller authorising a NEW action wants `authorize_device_key_at`
    // instead, which is what the delegation lookup, the rendezvous binding and
    // name claims now use (report27 V02).
    if doc.identity_keys.iter().any(|key| key.pubkey == pubkey) {
        VERIFY_VALID
    } else {
        VERIFY_INVALID
    }
}

/// Local time used for portable certificate checks, in Unix seconds.
#[unsafe(no_mangle)]
pub extern "C" fn veil_local_certificate_unix() -> u64 {
    veil_identity::certificate_clock::now()
}

/// Read the calendar bounds of this device's locally held, signed document.
/// This is diagnostic metadata only, never an authorization verdict. It
/// intersects the document, its signer and the named physical device, using
/// the existing protocol lower-bound tolerance. All live operations must
/// still perform the ordinary time-checked verification.
///
/// Returns 0 on a verified local window, -1 if the document or bindings
/// cannot be read. Outputs are Unix seconds.
///
/// # Safety
/// The document and both 32-byte inputs must be readable; both output
/// pointers must be writable u64 slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_local_delegation_calendar_window(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    pubkey_32: *const u8,
    out_not_before: *mut u64,
    out_valid_until: *mut u64,
) -> c_int {
    unsafe {
        signed_authorization_window(
            doc_ptr,
            doc_len,
            node_id_32,
            pubkey_32,
            out_not_before,
            out_valid_until,
            true,
        )
    }
}

/// Verify the signed identity and device binding, and report the interval
/// in which the document vouches for historical authorship by this key.
/// The caller must intersect the result with authenticated current time.
///
/// # Safety
/// Same pointer requirements as [`veil_local_delegation_calendar_window`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_authorship_window(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    pubkey_32: *const u8,
    out_not_before: *mut u64,
    out_valid_until: *mut u64,
) -> c_int {
    unsafe {
        signed_authorization_window(
            doc_ptr,
            doc_len,
            node_id_32,
            pubkey_32,
            out_not_before,
            out_valid_until,
            false,
        )
    }
}

unsafe fn signed_authorization_window(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    pubkey_32: *const u8,
    out_not_before: *mut u64,
    out_valid_until: *mut u64,
    check_device_window: bool,
) -> c_int {
    if doc_ptr.is_null()
        || node_id_32.is_null()
        || pubkey_32.is_null()
        || out_not_before.is_null()
        || out_valid_until.is_null()
        || doc_len > 16 * 1024
    {
        return SIGN_ERR;
    }
    let bytes = unsafe { std::slice::from_raw_parts(doc_ptr, doc_len) };
    let node_id = unsafe { std::slice::from_raw_parts(node_id_32, 32) };
    let pubkey = unsafe { std::slice::from_raw_parts(pubkey_32, 32) };
    let Ok(doc) = veil_proto::identity_document::IdentityDocument::decode(bytes) else {
        return SIGN_ERR;
    };
    // A broken document must not be reported as an ordinary clock problem.
    // The existing local-only bindings check verifies every signature without
    // making a live admission decision.
    let Ok(verified) = veil_identity::verify::verify_identity_document_bindings(&doc) else {
        return SIGN_ERR;
    };
    if verified.node_id != *node_id {
        return SIGN_ERR;
    }
    let Some(own) = doc.identity_keys.iter().find(|key| key.pubkey == pubkey) else {
        return SIGN_ERR;
    };
    let Some(active) = doc.identity_keys.get(verified.active_key_idx as usize) else {
        return SIGN_ERR;
    };
    let mut not_before = doc.issued_at_unix.max(active.valid_from_unix);
    let mut until = doc.valid_until_unix.min(active.valid_until_unix);
    if check_device_window {
        not_before = not_before.max(own.valid_from_unix);
        until = until.min(own.valid_until_unix);
    }
    let not_before = not_before.saturating_sub(veil_identity::verify::TIME_VALIDITY_SKEW_SECS);
    if until == 0 || not_before > until {
        return SIGN_ERR;
    }
    unsafe {
        *out_not_before = not_before;
        *out_valid_until = until;
    }
    0
}

/// Does the current, verified document of `node_id_32` explicitly revoke
/// `device_id_32`? Returns 1 for a tombstone, 0 otherwise, and -1 for invalid
/// arguments or a document that cannot be verified for this identity.
///
/// Absence of a tombstone is NOT authorization. In particular, this does not
/// admit an unknown device or replace delegation/session proof checks.
///
/// # Safety
/// `doc_ptr` must be readable for `doc_len` bytes; both id pointers for 32.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_document_device_revoked(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    device_id_32: *const u8,
) -> c_int {
    unsafe { identity_document_device_revoked(doc_ptr, doc_len, node_id_32, device_id_32, true) }
}

/// Verify a permanent tombstone in the identity's locally held document.
/// A positive result can only deny the named device; it grants no access.
///
/// # Safety
/// Same pointer requirements as [`veil_identity_document_device_revoked`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_local_identity_document_device_revoked(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    device_id_32: *const u8,
) -> c_int {
    unsafe { identity_document_device_revoked(doc_ptr, doc_len, node_id_32, device_id_32, false) }
}

unsafe fn identity_document_device_revoked(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    device_id_32: *const u8,
    check_current_time: bool,
) -> c_int {
    if doc_ptr.is_null() || node_id_32.is_null() || device_id_32.is_null() {
        return SIGN_ERR;
    }
    let bytes = unsafe { std::slice::from_raw_parts(doc_ptr, doc_len) };
    let identity = unsafe { std::slice::from_raw_parts(node_id_32, 32) };
    let device = unsafe { std::slice::from_raw_parts(device_id_32, 32) };
    let Ok(doc) = veil_proto::identity_document::IdentityDocument::decode(bytes) else {
        return SIGN_ERR;
    };
    if doc.node_id != identity {
        return SIGN_ERR;
    }
    let verified = if check_current_time {
        veil_identity::verify::verify_identity_document(
            &doc,
            veil_identity::certificate_clock::now(),
        )
    } else {
        veil_identity::verify::verify_identity_document_bindings(&doc)
    };
    if verified.is_err() {
        return SIGN_ERR;
    }
    c_int::from(
        doc.revoked_devices
            .iter()
            .any(|entry| entry.device_id == device),
    )
}

/// Did this document authorise `pubkey_32` for something written at
/// `at_unix_secs`?
///
/// The receive-time answer to the question [`veil_identity_document_authorizes`]
/// cannot ask. That one checks that the key is LISTED and deliberately ignores
/// its window, because requiring a key to be valid today would reject history
/// that was legitimate when it was written — and the cost of that tolerance is
/// that a device secret keeps its authorship authority forever, long after the
/// delegation that granted it lapsed (report27 V02).
///
/// The two halves are asked at different times on purpose:
///
///   * the DOCUMENT is verified at `now`. It is the identity's current
///     statement about itself — master binding, its own freshness window, every
///     certificate — and a document re-issued last week cannot be verified "as
///     of" last year: `issued_at` bounds it from below.
///   * the KEY's own window is checked at `at_unix_secs`. That is the question
///     actually being asked — could this key act THEN — and it survives
///     renewal, because a renewal moves `valid_until` and leaves `valid_from`
///     where it was.
///
/// Revocation still applies at `now`, and still wins: a document that no longer
/// lists a key does not authorise it, whenever the row was written.
///
/// Returns 0 when it authorises, 1 when it does not, -1 on a bad argument.
/// `at_unix_secs` of 0 means "no receive time recorded" and falls back to the
/// listed-only answer, so a caller with nothing better is no worse off than
/// before.
///
/// # Safety
/// `doc_ptr` must be readable for `doc_len` bytes; `node_id_32` and `pubkey_32`
/// for 32 bytes each.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_identity_document_authorized_at(
    doc_ptr: *const u8,
    doc_len: size_t,
    node_id_32: *const u8,
    pubkey_32: *const u8,
    at_unix_secs: u64,
) -> c_int {
    let listed =
        unsafe { veil_identity_document_authorizes(doc_ptr, doc_len, node_id_32, pubkey_32) };
    if listed != VERIFY_VALID || at_unix_secs == 0 {
        return listed;
    }
    let doc_bytes = unsafe { std::slice::from_raw_parts(doc_ptr, doc_len) };
    let pubkey = unsafe { std::slice::from_raw_parts(pubkey_32, 32) };
    let Ok(doc) = veil_proto::identity_document::IdentityDocument::decode(doc_bytes) else {
        return VERIFY_INVALID;
    };
    let Some(key) = doc.identity_keys.iter().find(|k| k.pubkey == pubkey) else {
        return VERIFY_INVALID;
    };
    if at_unix_secs > key.valid_until_unix {
        return VERIFY_INVALID;
    }
    // Zero is "no lower bound", exactly as the document level treats it.
    if key.valid_from_unix > 0
        && at_unix_secs + veil_identity::verify::TIME_VALIDITY_SKEW_SECS < key.valid_from_unix
    {
        return VERIFY_INVALID;
    }
    VERIFY_VALID
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{CStr, CString};

    // Mine a low-difficulty Ed25519 identity and return its config TOML.
    fn identity_toml() -> String {
        let mut err: *mut c_char = std::ptr::null_mut();
        let out = unsafe { crate::node::veil_config_init(8, &mut err) };
        assert!(!out.is_null(), "config_init failed");
        let toml = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };
        toml
    }

    /// Build a standalone sovereign identity on disk and return its document
    /// bytes plus the one subkey it names.
    fn standalone_document() -> (Vec<u8>, [u8; 32], [u8; 32]) {
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([0x5Cu8; 32]);
        let now = veil_identity::certificate_clock::now();
        veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            dir.path(),
            &seed,
            now - 3600,
            now + 3 * 86_400,
        )
        .expect("persist standalone identity");
        let sov = veil_identity::sovereign::SovereignIdentity::load_from_dir(dir.path())
            .expect("load standalone identity");
        let mut subkey = [0u8; 32];
        subkey.copy_from_slice(&sov.document.identity_keys[0].pubkey);
        (sov.document.encode(), *sov.node_id(), subkey)
    }

    #[test]
    fn historical_window_is_distinct_from_the_devices_live_window() {
        use veil_identity::sovereign_flow::{DelegateDeviceOptions, MasterSecret, delegate_device};

        let dir = tempfile::tempdir().unwrap();
        let device_seed = [3u8; 32];
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes(device_seed);
        let start = 1_000_000;
        veil_identity::sovereign_flow::save_standalone_identity_to_dir(
            dir.path(),
            &seed,
            start,
            start + 10_000,
        )
        .unwrap();
        let sibling = ed25519_dalek::SigningKey::from_bytes(&[4; 32])
            .verifying_key()
            .to_bytes();
        let result = delegate_device(DelegateDeviceOptions {
            veil_dir: dir.path().to_path_buf(),
            master: MasterSecret::SigningKey(zeroize::Zeroizing::new(device_seed)),
            device_pubkey: sibling.to_vec(),
            now_unix: start,
            valid_until_unix: start + 100,
            out_path: None,
        })
        .unwrap();
        let doc = result.document;
        let bytes = doc.encode();
        let (mut lower, mut upper) = (0, 0);
        for (window, expected_end) in [
            (
                veil_local_delegation_calendar_window
                    as unsafe extern "C" fn(_, _, _, _, _, _) -> _,
                start + 100,
            ),
            (veil_identity_authorship_window, start + 10_000),
        ] {
            assert_eq!(
                unsafe {
                    window(
                        bytes.as_ptr(),
                        bytes.len(),
                        doc.node_id.as_ptr(),
                        sibling.as_ptr(),
                        &mut lower,
                        &mut upper,
                    )
                },
                0
            );
            assert_eq!(upper, expected_end);
        }
    }

    fn authorizes(doc: &[u8], node_id: &[u8; 32], pubkey: &[u8; 32]) -> c_int {
        unsafe {
            veil_identity_document_authorizes(
                doc.as_ptr(),
                doc.len(),
                node_id.as_ptr(),
                pubkey.as_ptr(),
            )
        }
    }

    #[test]
    fn local_calendar_window_reports_verified_device_bounds() {
        let (bytes, identity, key) = standalone_document();
        let doc = veil_proto::identity_document::IdentityDocument::decode(&bytes).unwrap();
        let mut from = 0;
        let mut until = 0;
        let rc = unsafe {
            veil_local_delegation_calendar_window(
                bytes.as_ptr(),
                bytes.len(),
                identity.as_ptr(),
                key.as_ptr(),
                &mut from,
                &mut until,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            from,
            doc.issued_at_unix
                .max(doc.identity_keys[0].valid_from_unix)
                .saturating_sub(veil_identity::verify::TIME_VALIDITY_SKEW_SECS)
        );
        assert_eq!(
            until,
            doc.valid_until_unix
                .min(doc.identity_keys[0].valid_until_unix)
        );
        let now = veil_util::unix_secs_now_u64();
        assert!(from <= now && now < until);
    }

    fn authorized_at(doc: &[u8], node_id: &[u8; 32], pubkey: &[u8; 32], at: u64) -> c_int {
        unsafe {
            veil_identity_document_authorized_at(
                doc.as_ptr(),
                doc.len(),
                node_id.as_ptr(),
                pubkey.as_ptr(),
                at,
            )
        }
    }

    fn device_revoked(doc: &[u8], identity: &[u8; 32], device: &[u8; 32]) -> c_int {
        unsafe {
            veil_identity_document_device_revoked(
                doc.as_ptr(),
                doc.len(),
                identity.as_ptr(),
                device.as_ptr(),
            )
        }
    }

    #[test]
    fn device_tombstone_lookup_is_verified_and_identity_scoped() {
        use veil_identity::sovereign_flow::{
            MasterSecret, revoke_identity_device, save_standalone_identity_to_dir,
        };
        let dir = tempfile::tempdir().unwrap();
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::<32>::from_bytes([0x5C; 32]);
        let now = veil_util::unix_secs_now_u64();
        save_standalone_identity_to_dir(dir.path(), &seed, now - 3600, now + 86_400).unwrap();
        let path = dir.path().join("identity_document.bin");
        let before = std::fs::read(&path).unwrap();
        let parsed = veil_proto::identity_document::IdentityDocument::decode(&before).unwrap();
        let identity = parsed.node_id;
        let mine = parsed.identity_keys[0].device_id;
        let removed = [0xA7; 32];
        assert_eq!(device_revoked(&before, &identity, &mine), 0);
        // Unknown is not a tombstone; this API must not invent authorization.
        assert_eq!(device_revoked(&before, &identity, &removed), 0);
        assert!(
            revoke_identity_device(
                dir.path(),
                MasterSecret::SigningKey(zeroize::Zeroizing::new(*seed.as_array())),
                &removed,
                now
            )
            .unwrap()
        );
        let after = std::fs::read(&path).unwrap();
        assert_eq!(device_revoked(&after, &identity, &removed), 1);
        assert_eq!(device_revoked(&after, &identity, &mine), 0);
        assert_eq!(device_revoked(&after, &[0x71; 32], &removed), SIGN_ERR);
        let mut tampered = after.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(device_revoked(&tampered, &identity, &removed), SIGN_ERR);
        assert_eq!(device_revoked(b"invalid", &identity, &removed), SIGN_ERR);
        assert_eq!(device_revoked(&[], &identity, &removed), SIGN_ERR);
        for (doc, node, device) in [
            (std::ptr::null(), identity.as_ptr(), removed.as_ptr()),
            (after.as_ptr(), std::ptr::null(), removed.as_ptr()),
            (after.as_ptr(), identity.as_ptr(), std::ptr::null()),
        ] {
            assert_eq!(
                unsafe { veil_identity_document_device_revoked(doc, after.len(), node, device) },
                SIGN_ERR
            );
        }
    }

    /// Authorship is judged by the key's window AT THE TIME THE ROW ARRIVED.
    ///
    /// `veil_identity_document_authorizes` answers "is this key listed" and
    /// ignores the window on purpose, so that history written while a
    /// delegation was live stays readable after it lapses. The cost was that a
    /// device secret kept its authorship authority for ever (report27 V02).
    /// This entry point asks the question the caller actually has: could this
    /// key act at the moment this device accepted the row.
    #[test]
    fn a_row_is_authorised_by_the_window_at_the_time_it_arrived() {
        let (doc_bytes, node_id, subkey) = standalone_document();
        let doc = veil_proto::identity_document::IdentityDocument::decode(&doc_bytes)
            .expect("the fixture must decode");
        let key = &doc.identity_keys[0];
        assert!(
            key.valid_from_unix > 0 && key.valid_until_unix > key.valid_from_unix,
            "premise: the fixture's key has a real window",
        );

        // Inside the window: authorised.
        let inside = key.valid_from_unix + (key.valid_until_unix - key.valid_from_unix) / 2;
        assert_eq!(
            authorized_at(&doc_bytes, &node_id, &subkey, inside),
            VERIFY_VALID,
            "a row written while the delegation was live must stay verifiable",
        );

        // After it: NOT authorised. This is the whole point — the key is still
        // listed, and `authorizes` still says yes.
        assert_eq!(
            authorized_at(&doc_bytes, &node_id, &subkey, key.valid_until_unix + 1),
            VERIFY_INVALID,
            "a key out of its window still authorised a row dated past it",
        );
        assert_eq!(
            authorizes(&doc_bytes, &node_id, &subkey),
            VERIFY_VALID,
            "premise: the listed-only answer is unchanged, so this really is \
             the window and not revocation",
        );

        // Before it: a key delegated later could not have signed then.
        assert_eq!(
            authorized_at(&doc_bytes, &node_id, &subkey, 1),
            VERIFY_INVALID,
            "a row dated before the delegation existed was authorised by it",
        );

        // No receive time recorded: the listed-only answer, so a caller with
        // nothing better is no worse off than before.
        assert_eq!(
            authorized_at(&doc_bytes, &node_id, &subkey, 0),
            VERIFY_VALID,
        );

        // Revocation still wins over any time: a key the document does not
        // list is not authorised for any moment.
        let stranger = [0x9Au8; 32];
        assert_eq!(
            authorized_at(&doc_bytes, &node_id, &stranger, inside),
            VERIFY_INVALID,
        );
    }

    /// The case the whole entry point exists for: a key that is NOT the hash
    /// preimage of the author still speaks for them, because the master said so.
    /// THE ONE THE DEFECT WAS ABOUT: a restore that is handed the host's node
    /// key must name THAT key in the document, not a fresh random one.
    ///
    /// With two keys the node signs with one and the document vouches for the
    /// other, so every signature the device makes fails its own author binding
    /// — silently, since such a message is stored, filtered out of every read
    /// and skipped by every send.
    #[test]
    fn a_restore_given_a_node_key_names_that_key() {
        use std::ffi::CString;
        let toml = identity_toml();
        // The key the node actually runs on.
        let cfg = veil_cfg::parse_toml_str(&toml).expect("parse");
        let identity = cfg.identity.expect("identity");
        let node_pub = {
            use base64::{Engine as _, engine::general_purpose::STANDARD};
            STANDARD
                .decode(identity.public_key.as_bytes())
                .expect("pubkey")
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let dir_s = CString::new(dir.path().to_str().unwrap()).unwrap();
        let label = CString::new("stand").unwrap();
        let phrase = veil_identity::master_seed::encode_master_seed_to_phrase(&[0x77u8; 32])
            .expect("phrase");
        let mut phrase_buf = phrase.to_string().into_bytes();
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            crate::veil_restore_identity_from_phrase_zeroize_with_node_key(
                phrase_buf.as_mut_ptr(),
                phrase_buf.len(),
                dir_s.as_ptr() as *const u8,
                dir_s.as_bytes().len(),
                label.as_ptr() as *const u8,
                label.as_bytes().len(),
                toml.as_ptr(),
                toml.len(),
                &mut err,
            )
        };
        assert_eq!(rc, 0, "restore failed: rc={rc}");

        let sov = veil_identity::sovereign::SovereignIdentity::load_from_dir(dir.path())
            .expect("load restored identity");
        assert!(
            sov.document
                .identity_keys
                .iter()
                .any(|k| k.pubkey == node_pub),
            "the document must name the node's own key, not a generated one",
        );
        // And the whole point: that key now verifies for this identity.
        let mut node_pub_32 = [0u8; 32];
        node_pub_32.copy_from_slice(&node_pub);
        assert_eq!(
            authorizes(&sov.document.encode(), sov.node_id(), &node_pub_32),
            VERIFY_VALID,
        );
    }

    #[test]
    fn a_subkey_the_document_names_is_authorized() {
        let (doc, node_id, subkey) = standalone_document();
        assert_eq!(authorizes(&doc, &node_id, &subkey), VERIFY_VALID);
    }

    #[test]
    fn a_key_the_document_does_not_name_is_refused() {
        let (doc, node_id, _) = standalone_document();
        assert_eq!(authorizes(&doc, &node_id, &[0xAAu8; 32]), VERIFY_INVALID);
    }

    /// A master may vouch only for its OWN identity. Without this, any document
    /// would authorise any key under any name.
    #[test]
    fn a_document_for_another_identity_authorizes_nothing() {
        let (doc, _, subkey) = standalone_document();
        assert_eq!(authorizes(&doc, &[0x11u8; 32], &subkey), VERIFY_INVALID);
    }

    /// A document whose master signature has been tampered with grants nothing,
    /// even for a key it still lists — otherwise "the document says so" would
    /// mean "somebody wrote it down".
    #[test]
    fn a_tampered_document_authorizes_nothing() {
        let (mut doc, node_id, subkey) = standalone_document();
        let last = doc.len() - 1;
        doc[last] ^= 0xFF;
        assert_eq!(authorizes(&doc, &node_id, &subkey), VERIFY_INVALID);
    }

    #[test]
    fn garbage_is_refused_rather_than_trusted() {
        assert_eq!(
            authorizes(b"not a document", &[0x11u8; 32], &[0x22u8; 32]),
            VERIFY_INVALID
        );
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let toml = identity_toml();
        let msg = b"veil-msg-attest-v1\x1fauthor\x1frecipient\x1fmid\x1fhello";
        let mut sig = [0u8; 64];
        let mut pk = [0u8; 32];
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            veil_identity_sign(
                toml.as_ptr(),
                toml.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                pk.as_mut_ptr(),
                &mut err,
            )
        };
        assert_eq!(rc, 0, "sign failed");
        // node_id = BLAKE3(pubkey).
        let node_id = veil_crypto::identity::compute_node_id(&pk);
        let v = unsafe {
            veil_identity_verify(
                node_id.as_ptr(),
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
            )
        };
        assert_eq!(v, VERIFY_VALID, "valid signature must verify");
    }

    #[test]
    fn tampered_message_or_key_fails() {
        let toml = identity_toml();
        let msg = b"original body";
        let mut sig = [0u8; 64];
        let mut pk = [0u8; 32];
        let mut err: *mut c_char = std::ptr::null_mut();
        unsafe {
            veil_identity_sign(
                toml.as_ptr(),
                toml.len(),
                msg.as_ptr(),
                msg.len(),
                sig.as_mut_ptr(),
                pk.as_mut_ptr(),
                &mut err,
            )
        };
        let node_id = veil_crypto::identity::compute_node_id(&pk);
        // A different message under the same (node_id, pubkey, sig) is rejected.
        let tampered = b"tampered body";
        let v = unsafe {
            veil_identity_verify(
                node_id.as_ptr(),
                pk.as_ptr(),
                tampered.as_ptr(),
                tampered.len(),
                sig.as_ptr(),
            )
        };
        assert_eq!(v, VERIFY_INVALID, "tampered message must fail");

        // A mismatched node_id (not BLAKE3 of this key) is rejected before the
        // signature is even checked.
        let wrong_node_id = [0x11u8; 32];
        let v2 = unsafe {
            veil_identity_verify(
                wrong_node_id.as_ptr(),
                pk.as_ptr(),
                msg.as_ptr(),
                msg.len(),
                sig.as_ptr(),
            )
        };
        assert_eq!(v2, VERIFY_INVALID, "wrong node_id binding must fail");
    }

    #[test]
    fn sign_rejects_null_and_bad_toml() {
        let mut sig = [0u8; 64];
        let mut pk = [0u8; 32];
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            veil_identity_sign(
                std::ptr::null(),
                0,
                b"m".as_ptr(),
                1,
                sig.as_mut_ptr(),
                pk.as_mut_ptr(),
                &mut err,
            )
        };
        assert_eq!(rc, SIGN_ERR);
        unsafe {
            if !err.is_null() {
                crate::veil_free_string(err);
            }
        }
        // Non-identity TOML → clean error, not a panic.
        let bad = CString::new("[global]\n").unwrap();
        let bad_bytes = bad.as_bytes();
        let mut err2: *mut c_char = std::ptr::null_mut();
        let rc2 = unsafe {
            veil_identity_sign(
                bad_bytes.as_ptr(),
                bad_bytes.len(),
                b"m".as_ptr(),
                1,
                sig.as_mut_ptr(),
                pk.as_mut_ptr(),
                &mut err2,
            )
        };
        assert_eq!(rc2, SIGN_ERR);
        unsafe {
            if !err2.is_null() {
                crate::veil_free_string(err2);
            }
        }
    }
}
