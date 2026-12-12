//! The crate's main test suite: the handle table, the ABI contract, and the entry points.
//!
//! Moved verbatim out of `lib.rs`, which was fourteen thousand lines with four
//! thousand of them test code interleaved with the production surface
//! (report24 RUNTIME-3). Nothing here is compiled into the library — the
//! module keeps the same `cfg`, the same name and the same `use super::*`, so
//! every test still runs under the path it ran under before.
//!
//! The production code was deliberately NOT moved. cbindgen emits this crate's
//! header in parse order and skips `pub` items it finds in a private module,
//! so moving a section of `lib.rs` into a submodule rewrote the header and
//! DROPPED declarations from it — measured, then reverted. Tests are the part
//! that can move without the header noticing, and this checks that it did not.

use super::*;

#[test]
fn aead_rejects_oversized_input_before_reading_it_and_resets_outputs() {
    let key = [0u8; 32];
    let nonce = [0u8; 24];
    let input = [0u8; 1]; // Deliberately shorter than the rejected length.
    for unseal in [false, true] {
        for len in [VEIL_MAX_DATA_LEN + if unseal { 17 } else { 1 }, usize::MAX] {
            let mut out = std::ptr::dangling_mut::<u8>();
            let mut size = 123;
            let mut error = ptr::null_mut();
            let rc = unsafe {
                if unseal {
                    veil_unseal(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        input.as_ptr(),
                        len,
                        &mut out,
                        &mut size,
                        &mut error,
                    )
                } else {
                    veil_seal(
                        key.as_ptr(),
                        nonce.as_ptr(),
                        input.as_ptr(),
                        len,
                        &mut out,
                        &mut size,
                        &mut error,
                    )
                }
            };
            assert_eq!(rc, VEIL_ERR_INVALID_ARG);
            assert!(out.is_null());
            assert_eq!(size, 0);
            assert!(!error.is_null());
            unsafe {
                veil_free_string(error);
            }
        }
    }
}

#[test]
fn aead_roundtrip_at_the_plaintext_limit_accepts_the_ciphertext_tag() {
    let key = [9u8; 32];
    let nonce = [7u8; 24];
    let plain = vec![42u8; VEIL_MAX_DATA_LEN];
    let mut cipher = ptr::null_mut();
    let mut cipher_len = 0;
    let mut error = ptr::null_mut();
    unsafe {
        assert_eq!(
            veil_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                plain.as_ptr(),
                plain.len(),
                &mut cipher,
                &mut cipher_len,
                &mut error
            ),
            VEIL_OK
        );
        assert_eq!(cipher_len, plain.len() + 16);
        let mut opened = ptr::null_mut();
        let mut opened_len = 0;
        let result = veil_unseal(
            key.as_ptr(),
            nonce.as_ptr(),
            cipher,
            cipher_len,
            &mut opened,
            &mut opened_len,
            &mut error,
        );
        veil_free_buf(cipher, cipher_len);
        assert_eq!(result, VEIL_OK);
        assert_eq!(std::slice::from_raw_parts(opened, opened_len), plain);
        veil_free_buf(opened, opened_len);
    }
}

#[test]
fn blob_piece_aead_matches_address_bound_layout_and_rejects_wrong_index() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    let key = [7u8; 32];
    let nonce = [12u8; 24];
    let index = 0x0102_0304_0506_0708u64;
    let bytes = b"blob fixture";
    let aad = [8, 7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 0];
    let expected = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: bytes,
                aad: &aad,
            },
        )
        .unwrap();
    unsafe {
        let mut sealed = ptr::null_mut();
        let mut sealed_len = 0;
        let mut error = ptr::null_mut();
        assert_eq!(
            veil_blob_piece_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                index,
                bytes.as_ptr(),
                bytes.len(),
                &mut sealed,
                &mut sealed_len,
                &mut error
            ),
            VEIL_OK
        );
        assert_eq!(std::slice::from_raw_parts(sealed, sealed_len), expected);
        for candidate in [index, index + 1] {
            let mut output = ptr::null_mut();
            let mut output_len = 0;
            let rc = veil_blob_piece_open(
                key.as_ptr(),
                nonce.as_ptr(),
                candidate,
                sealed,
                sealed_len,
                &mut output,
                &mut output_len,
                &mut error,
            );
            if candidate == index {
                assert_eq!(rc, VEIL_OK);
                assert_eq!(std::slice::from_raw_parts(output, output_len), bytes);
                veil_free_buf(output, output_len);
            } else {
                assert_eq!(rc, VEIL_ERR);
                assert!(output.is_null());
                assert_eq!(output_len, 0);
                assert!(!error.is_null());
                veil_free_string(error);
            }
        }
        veil_free_buf(sealed, sealed_len);
    }
}

#[test]
fn blob_piece_aead_validates_lengths_and_supports_adaptive_maximum() {
    let key = [7u8; 32];
    let nonce = [12u8; 24];
    let one = [0u8];
    unsafe {
        for (seal, length) in [
            (true, VEIL_MAX_BLOB_PIECE_BYTES + 1),
            (false, VEIL_MAX_BLOB_PIECE_BYTES + 17),
            (false, 15),
            (true, usize::MAX),
        ] {
            let mut output = ptr::dangling_mut::<u8>();
            let mut output_len = 123;
            let mut error = ptr::null_mut();
            let call = if seal {
                veil_blob_piece_seal
            } else {
                veil_blob_piece_open
            };
            assert_eq!(
                call(
                    key.as_ptr(),
                    nonce.as_ptr(),
                    0,
                    one.as_ptr(),
                    length,
                    &mut output,
                    &mut output_len,
                    &mut error
                ),
                VEIL_ERR_INVALID_ARG
            );
            assert!(output.is_null());
            assert_eq!(output_len, 0);
            veil_free_string(error);
        }
        let bytes = vec![42u8; VEIL_MAX_BLOB_PIECE_BYTES];
        let mut sealed = ptr::null_mut();
        let mut sealed_len = 0;
        let mut error = ptr::null_mut();
        assert_eq!(
            veil_blob_piece_seal(
                key.as_ptr(),
                nonce.as_ptr(),
                3,
                bytes.as_ptr(),
                bytes.len(),
                &mut sealed,
                &mut sealed_len,
                &mut error
            ),
            VEIL_OK
        );
        assert_eq!(sealed_len, bytes.len() + 16);
        let mut clear = ptr::null_mut();
        let mut clear_len = 0;
        assert_eq!(
            veil_blob_piece_open(
                key.as_ptr(),
                nonce.as_ptr(),
                3,
                sealed,
                sealed_len,
                &mut clear,
                &mut clear_len,
                &mut error
            ),
            VEIL_OK
        );
        assert_eq!(std::slice::from_raw_parts(clear, clear_len), bytes);
        veil_free_buf(clear, clear_len);
        veil_free_buf(sealed, sealed_len);
    }
}

#[cfg(feature = "node-embedded")]
#[test]
fn media_datagrams_reject_oversized_input_before_dereference() {
    let one = [0u8; 1];
    unsafe {
        assert_eq!(
            crate::media_ffi::veil_media_send_datagram(1, one.as_ptr(), usize::MAX),
            -1
        );
        assert_eq!(
            crate::media_ffi::veil_media_send_video_control_datagram(1, one.as_ptr(), usize::MAX),
            -1
        );
        assert_eq!(
            crate::media_ffi::veil_media_dispatch_direct_datagram(
                one.as_ptr(),
                one.as_ptr(),
                usize::MAX
            ),
            -1
        );
    }
}

#[cfg(feature = "node-embedded")]
#[test]
fn media_direct_ingress_reserves_the_sealed_cell_overhead() {
    let peer = [0x93; 32];
    let sealed_len = 65_535 + crate::media::MEDIA_SEAL_OVERHEAD;
    let bytes = vec![0; sealed_len];
    unsafe {
        // Ingress admits the wire-sized buffer; an unregistered/unsealed cell
        // is still dropped by the authenticated media dispatcher.
        assert_eq!(
            crate::media_ffi::veil_media_dispatch_direct_datagram(
                peer.as_ptr(),
                bytes.as_ptr(),
                bytes.len()
            ),
            0
        );
        // Length rejection must precede any payload dereference.
        assert_eq!(
            crate::media_ffi::veil_media_dispatch_direct_datagram(
                peer.as_ptr(),
                bytes.as_ptr(),
                sealed_len + 1
            ),
            -1
        );
    }
}

#[tokio::test]
async fn close_before_stream_io_subscription_does_not_admit_ready_bytes() {
    let closed = tokio::sync::watch::Sender::new(false);
    // An FFI call may clone its handle just before close and only enter its
    // runtime afterwards. With no receiver yet, close must retain the signal.
    closed.send_replace(true);
    let entered = std::sync::atomic::AtomicBool::new(false);
    let result = stream_io_until_closed(&closed, async {
        entered.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(1)
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::NotConnected);
    assert!(
        !entered.load(std::sync::atomic::Ordering::SeqCst),
        "a ready operation won after close before cancellation subscription"
    );
}

#[cfg(unix)]
#[path = "stream_sender_isolation_tests.rs"]
mod stream_sender_isolation_tests;
// The families that moved to files of their own; the tests came with
// neither, because they reach across several of them.
use crate::mailbox::*;
/// The peer-list capability bit is written as a literal so cbindgen can put
/// its value in the header; this is what keeps it the handshake's bit.
const _: () = assert!(
    VEIL_PEER_CAP_ANONYMITY_RELAY == veil_proto::session::cap_flags::ANONYMITY_RELAY as i32
);

#[cfg(feature = "node-embedded")]
use crate::media_ffi::direct_media_source_app;
#[cfg(feature = "node-embedded")]
use crate::onion_services::*;
use crate::sovereign_sign::*;
use std::ffi::CStr;

/// The compiled-in contract hash must be the hash of the header actually
/// committed next to it.
///
/// This is the "forgot to regenerate the derived files" half of the gate.
/// The other half — "forgot to regenerate the header itself" — is the
/// cbindgen diff CI already runs; neither catches the other's case, and
/// together nothing gets through. Note the direction this one covers is
/// the one a local run can prove: `include_bytes!` reads the same file the
/// generator hashed, so a stale header hashes consistently and passes here
/// while the cbindgen diff fails.
#[test]
fn local_lane_send_rejects_invalid_hints_before_inputs() {
    for (lane, anonymous) in [(5, 0), (0, 2), (255, 255)] {
        let mut err = ptr::null_mut();
        let rc = unsafe {
            veil_send_on_local_lane(
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                usize::MAX,
                lane,
                anonymous,
                &mut err,
            )
        };
        assert_eq!(rc, VEIL_ERR_INVALID_ARG);
        assert!(!err.is_null());
        let message = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
        assert!(message.contains("invalid local lane"));
        unsafe {
            veil_free_string(err);
        }
    }
}

#[test]
fn local_source_feedback_rejects_invalid_flags_and_unknown_handles() {
    for pressure in [2, 255] {
        let mut err = ptr::null_mut();
        let rc = unsafe {
            veil_app_report_local_source_pressure(
                ptr::dangling_mut::<VeilApp>(),
                pressure,
                0,
                &mut err,
            )
        };
        assert_eq!(rc, VEIL_ERR_INVALID_ARG);
        assert!(!err.is_null());
        assert!(
            unsafe { CStr::from_ptr(err) }
                .to_str()
                .unwrap()
                .contains("pressured must be")
        );
        unsafe {
            veil_free_string(err);
        }
    }
    let mut err = ptr::null_mut();
    let rc = unsafe {
        veil_app_report_local_source_pressure(ptr::dangling_mut::<VeilApp>(), 0, 0, &mut err)
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn local_growth_hold_rejects_bad_times_and_unknown_handles() {
    for (sample, event) in [
        (0, 0),
        (10_000, 0),
        (10_000, 10_001),
        (10_000, 7_000),
        (10_000, 9_000),
    ] {
        let mut err = ptr::null_mut();
        let rc = unsafe {
            veil_app_hold_local_source_growth(
                ptr::dangling_mut::<VeilApp>(),
                sample,
                event,
                &mut err,
            )
        };
        assert_eq!(rc, VEIL_ERR_INVALID_ARG);
        assert!(!err.is_null());
        unsafe {
            veil_free_string(err);
        }
    }
}

#[test]
fn abi_contract_hash_is_the_hash_of_the_committed_header() {
    use sha2::{Digest, Sha256};
    let header = include_bytes!("../include/veil_ffi.h");
    let want = format!("{:x}", Sha256::digest(header));
    assert_eq!(
        abi_contract::VEIL_ABI_CONTRACT_HASH.to_str().unwrap(),
        want,
        "abi_contract.rs is stale — run ./scripts/regen-ffi-header.sh"
    );
    assert_eq!(
        abi_contract::VEIL_ABI_CONTRACT_HASH.count_bytes(),
        VEIL_ABI_CONTRACT_HASH_LEN,
        "the advertised hash length must match the hash"
    );
}

/// The accessor hands out exactly that hash, NUL-terminated, and the
/// pointer is static (a caller must never free it).
#[test]
fn abi_contract_accessor_returns_the_compiled_in_hash() {
    let a = veil_abi_contract_hash();
    assert!(!a.is_null());
    let s = unsafe { CStr::from_ptr(a) };
    assert_eq!(s, abi_contract::VEIL_ABI_CONTRACT_HASH);
    // Static storage: two calls yield the SAME pointer, so there is
    // nothing to free and nothing to race.
    assert_eq!(a, veil_abi_contract_hash());
}

/// The `VEIL_MAILBOX_*` constants are what a C or Dart caller sizes its
/// fetch buffers from; the daemon's are what actually bound a batch. Held
/// equal HERE, mechanically, because the alternative — a doc comment saying
/// they mirror — is what let the Dart data ceiling sit 256 bytes above this
/// crate's for however long it did (report7 V-07). A drift is a failing
/// test in the standard gate, not a `blob_buf too small` on a phone.
#[test]
fn mailbox_abi_constants_track_the_daemon() {
    assert_eq!(
        VEIL_MAILBOX_MAX_FETCH_BYTES as u64,
        veil_mailbox::MAX_FETCH_BYTES,
        "exported fetch-byte ceiling drifted from veil_mailbox::MAX_FETCH_BYTES"
    );
    assert_eq!(
        VEIL_MAILBOX_MAX_FETCH_COUNT as usize,
        veil_mailbox::MAX_FETCH_COUNT,
        "exported fetch-count ceiling drifted from veil_mailbox::MAX_FETCH_COUNT"
    );
    assert_eq!(
        VEIL_MAILBOX_MAX_BLOB_BYTES as u64,
        veil_mailbox::MAX_BLOB_BYTES,
        "exported blob ceiling drifted from veil_mailbox::MAX_BLOB_BYTES"
    );
}

/// A batch has to fit the transport that carries it, or the ceiling moved
/// the wedge instead of removing it; and a batch has to hold at least one
/// worst-case record, or an oversized head is served alone forever. Both
/// are relations between compile-time constants, so they are checked at
/// compile time.
const _: () = assert!(VEIL_MAILBOX_MAX_FETCH_BYTES <= VEIL_MAX_DATA_LEN);
const _: () = assert!(VEIL_MAILBOX_MAX_BLOB_BYTES <= VEIL_MAILBOX_MAX_FETCH_BYTES);

#[cfg(feature = "node-embedded")]
#[test]
fn direct_media_receiver_binds_named_app_to_authenticated_node() {
    let peer = [0x42; 32];
    let expected = direct_media_source_app(&peer, "xveil", "media");

    assert_eq!(expected, veil_app::app_id(&peer, "xveil", "media"));
    assert_ne!(
        expected,
        direct_media_source_app(&[0x43; 32], "xveil", "media")
    );
    assert_ne!(
        expected,
        direct_media_source_app(&peer, "xveil", "messages")
    );
}

/// diff-audit M26 (explicit-length ABI): a non-NULL but non-UTF-8 password
/// must NOT collapse to `None` (which silently emits a plaintext invite) —
/// `opt_slice_to_str` must reject it.
#[test]
fn opt_slice_to_str_distinguishes_null_utf8_and_invalid_m26() {
    // NULL ptr → no value (length ignored), intended plain output.
    assert!(matches!(
        unsafe { opt_slice_to_str(ptr::null(), 7) },
        Ok(None)
    ));
    // Valid UTF-8 → Some.
    let ok = b"hunter2";
    assert!(matches!(
        unsafe { opt_slice_to_str(ok.as_ptr(), ok.len()) },
        Ok(Some("hunter2"))
    ));
    // Non-NULL but non-UTF-8 (0xFF) → Err — caller rejects, never coerces to
    // a plaintext-emitting None.
    let bad = [0xFFu8, 0xFE];
    assert!(matches!(
        unsafe { opt_slice_to_str(bad.as_ptr(), bad.len()) },
        Err(())
    ));
    // Over-cap length → Err (not silently dropped).
    let big = vec![b'x'; MAX_FFI_CSTR_LEN + 1];
    assert!(matches!(
        unsafe { opt_slice_to_str(big.as_ptr(), big.len()) },
        Err(())
    ));
}

/// `slice_to_str`: NULL, over-cap, and invalid-UTF-8 all reject; a valid
/// non-terminated buffer of exactly `len` bytes decodes (no NUL needed).
#[test]
fn slice_to_str_rejects_null_overcap_and_invalid() {
    assert!(unsafe { slice_to_str(ptr::null(), 4) }.is_none());
    let good = b"obfs4-tcp://host:1"; // no NUL terminator
    assert_eq!(
        unsafe { slice_to_str(good.as_ptr(), good.len()) },
        Some("obfs4-tcp://host:1")
    );
    let bad = [0xFFu8, 0x00, 0x01];
    assert!(unsafe { slice_to_str(bad.as_ptr(), bad.len()) }.is_none());
    let big = vec![b'x'; MAX_FFI_CSTR_LEN + 1];
    assert!(unsafe { slice_to_str(big.as_ptr(), big.len()) }.is_none());
    // Exactly at cap is accepted.
    let at_cap = vec![b'a'; MAX_FFI_CSTR_LEN];
    assert!(unsafe { slice_to_str(at_cap.as_ptr(), at_cap.len()) }.is_some());
}

#[test]
fn null_handle_close_is_noop() {
    unsafe {
        veil_close(ptr::null_mut());
    }
}

#[test]
fn max_data_len_leaves_frame_headroom() {
    // The daemon frames an FFI send as body_len = <payload FIXED_SIZE> +
    // data_len and rejects body_len > MAX_FRAME_BODY (16 MiB), tearing down
    // the WHOLE IPC connection on overflow (diff-audit defect M25). So
    // VEIL_MAX_DATA_LEN must leave headroom for the LARGEST send-payload
    // fixed prefix. Literals mirror veil_proto::codec::MAX_FRAME_BODY and
    // SendAnonymousDirectPayload::FIXED_SIZE (the largest cap-using sender);
    // veilclient-ffi does not depend on veil-proto directly, hence the
    // documented constants here.
    const MAX_FRAME_BODY: usize = 16 * 1024 * 1024;
    const LARGEST_SEND_PREFIX: usize = 136; // SendAnonymousDirectPayload::FIXED_SIZE
    // Asserting a compile-time-constant invariant is the whole point here —
    // this test pins that VEIL_MAX_DATA_LEN can never grow past the headroom.
    #[allow(clippy::assertions_on_constants)]
    {
        assert!(
            VEIL_MAX_DATA_LEN + LARGEST_SEND_PREFIX <= MAX_FRAME_BODY,
            "VEIL_MAX_DATA_LEN ({VEIL_MAX_DATA_LEN}) + prefix ({LARGEST_SEND_PREFIX}) \
             must stay <= MAX_FRAME_BODY ({MAX_FRAME_BODY})"
        );
    }
}

#[test]
fn validate_bip39_zeroize_wipes_invalid_utf8_input() {
    // audit cycle-3: even a non-UTF-8 (so rejected) but NUL-terminated
    // writable buffer must be scrubbed — the RAII guard runs on every path.
    let mut buf: Vec<u8> = vec![0xFF, 0xFE, 0xAA]; // invalid UTF-8
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_validate_bip39_phrase_zeroize(buf.as_mut_ptr(), n, &mut err) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert_eq!(&buf[..3], &[0, 0, 0], "content bytes must be zeroed");
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
}

#[test]
fn validate_bip39_zeroize_wipes_rejected_phrase() {
    // A valid-UTF-8 but not-a-mnemonic phrase is also wiped (was already the
    // case; guards against regression).
    let mut buf: Vec<u8> = b"not a real mnemonic".to_vec();
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_validate_bip39_phrase_zeroize(buf.as_mut_ptr(), n, &mut err) };
    assert_ne!(rc, VEIL_OK);
    assert!(
        buf.iter().all(|&b| b == 0),
        "phrase buffer must be fully zeroed"
    );
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
}

/// The generational table makes a double-close a safe no-op and a stale
/// token (slot reused by a DIFFERENT handle) fail validation, WITHOUT
/// dereferencing the opaque token. Exercised on a local table with a cheap
/// value type — no real handle / allocation / deref required.
#[test]
fn handle_table_insert_get_remove_roundtrip() {
    let table = StdMutex::new(HandleTable::<u64>::new());
    let tok = HandleTable::insert(&table, 0xABCD);
    assert_ne!(tok, 0, "a live token must never be NULL");
    assert_eq!(
        HandleTable::get(&table, tok).as_deref().copied(),
        Some(0xABCD),
        "get must return the live value"
    );
    assert_eq!(
        HandleTable::remove(&table, tok).as_deref().copied(),
        Some(0xABCD),
        "first close must claim the live entry"
    );
    assert!(
        HandleTable::get(&table, tok).is_none(),
        "use-after-close must report not-live"
    );
    assert!(
        HandleTable::remove(&table, tok).is_none(),
        "double-close must be a safe no-op"
    );
}

/// ABA: closing a handle and creating a new one that REUSES the freed slot
/// must NOT let the old (stale) token address the new handle. The bumped
/// per-slot generation makes the two tokens distinct and the stale one
/// invalid — the property the prior address-keyed registry could not give.
/// A bumped generation must always still fit the token that carries it.
///
/// This host is 64-bit, where the token splits 32/32 and the counter and
/// the field are the same width — so the end-to-end path CANNOT be
/// exercised here. The 32-bit split (16/16) is the broken one: bumping the
/// `u32` counter at full width walked it past the 16-bit field, and from
/// then on every token that slot handed out carried `generation & 0xFFFF`
/// while validation compared the whole counter, so the slot's handles
/// failed permanently. The rule is checked at BOTH splits.
#[test]
fn a_bumped_generation_always_fits_the_token_field() {
    for &mask in &[0xFFFFu32, u32::MAX] {
        let mut generation = 1u32;
        for _ in 0..4 {
            generation = bump_generation(generation, mask);
            assert!(
                generation <= mask,
                "generation {generation} left field {mask:#x}"
            );
            assert_ne!(generation, 0, "an all-zero token would look like NULL");
        }
        // At the top of the field it must wrap back INSIDE the field.
        let wrapped = bump_generation(mask, mask);
        assert!(
            wrapped <= mask,
            "wrap left the field: {wrapped:#x} > {mask:#x}"
        );
        assert_ne!(wrapped, 0);
    }
    // On this target the mask must leave the index bits alone.
    assert_eq!(
        HANDLE_GENERATION_MASK as usize & HANDLE_INDEX_MASK,
        HANDLE_INDEX_MASK.min(HANDLE_GENERATION_MASK as usize),
        "generation field and index field must not be mis-sized"
    );
}

#[test]
fn handle_table_generation_defeats_aba() {
    let table = StdMutex::new(HandleTable::<u64>::new());
    let t1 = HandleTable::insert(&table, 1);
    assert!(HandleTable::remove(&table, t1).is_some());
    // New handle reuses slot 0 with a bumped generation.
    let t2 = HandleTable::insert(&table, 2);
    assert_ne!(
        t1, t2,
        "slot reuse must yield a distinct token (new generation)"
    );
    assert!(
        HandleTable::get(&table, t1).is_none(),
        "stale token must NOT address the reused slot (ABA closed)"
    );
    assert_eq!(
        HandleTable::get(&table, t2).as_deref().copied(),
        Some(2),
        "the live token still resolves"
    );
    assert!(
        HandleTable::remove(&table, t1).is_none(),
        "stale double-close must not free the reused slot"
    );
    assert!(
        HandleTable::get(&table, t2).is_some(),
        "live handle survives a stale close of its predecessor"
    );
}

/// Per-type isolation: a token minted by one table must not resolve in
/// another, so the use path rejects a cross-type token before any deref.
#[test]
fn handle_table_tokens_are_per_table() {
    let a = StdMutex::new(HandleTable::<u64>::new());
    let b = StdMutex::new(HandleTable::<u64>::new());
    let tok = HandleTable::insert(&a, 7);
    assert!(
        HandleTable::get(&b, tok).is_none(),
        "a token from table A must not resolve in table B"
    );
}

/// Audit M-2 (use path): a real USE entry point handed a token that is not
/// live in its table — never-created, already-closed, ABA-stale, or the
/// wrong type — must return INVALID_ARG via the liveness guard and NEVER
/// dereference the opaque (non-pointer) token. In a unit test the global
/// handle/app/stream tables are empty (no daemon connection), so any
/// synthetic non-NULL token is "not live" and exercises exactly that guard.
#[test]
fn use_with_unknown_handle_token_returns_error_not_uaf() {
    let bogus = 0x0AF5_0001_usize as *mut VeilHandle;
    let mut out_node = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_get_node_id(bogus, out_node.as_mut_ptr(), &mut err) };
    assert_eq!(
        rc, VEIL_ERR_INVALID_ARG,
        "unknown handle must return INVALID_ARG, not crash"
    );
    let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
    assert_eq!(msg, "VeilHandle: use-after-close or unknown handle");
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn use_with_unknown_app_token_returns_error_not_uaf() {
    let bogus = 0x0AF5_0003_usize as *mut VeilApp;
    let dst_node = [0u8; 32];
    let dst_app = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    // len == 0 with valid stack dst buffers carries control past the cheap
    // arg checks straight to the liveness guard.
    let rc = unsafe {
        veil_send(
            bogus,
            dst_node.as_ptr(),
            dst_app.as_ptr(),
            0,
            ptr::null(),
            0,
            &mut err,
        )
    };
    assert_eq!(
        rc, VEIL_ERR_INVALID_ARG,
        "unknown app must return INVALID_ARG, not crash"
    );
    let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
    assert_eq!(msg, "VeilApp: use-after-close or unknown handle");
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn use_with_unknown_stream_token_returns_error_not_uaf() {
    let bogus = 0x0AF5_0004_usize as *mut VeilStreamFfi;
    let mut err: *mut c_char = ptr::null_mut();
    // len == 0 → no payload deref; control reaches the liveness guard.
    let rc = unsafe { veil_stream_write(bogus, ptr::null(), 0, &mut err) };
    assert_eq!(
        rc, VEIL_ERR_INVALID_ARG,
        "unknown stream must return INVALID_ARG, not crash"
    );
    let msg = unsafe { CStr::from_ptr(err) }.to_str().unwrap();
    assert_eq!(msg, "VeilStreamFfi: use-after-close or unknown handle");
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn null_string_free_is_noop() {
    unsafe {
        veil_free_string(ptr::null_mut());
    }
}

/// Onboarding phrase epic: a freshly generated master phrase is 24 words
/// and round-trips through the production decoder (checksum valid) — the
/// same phrase later drives the deterministic restore.
#[test]
fn generate_master_phrase_roundtrips() {
    let mut phrase: *mut c_char = ptr::null_mut();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_generate_master_phrase(&mut phrase, &mut err) };
    assert_eq!(rc, VEIL_OK);
    assert!(!phrase.is_null());
    let s = unsafe { CStr::from_ptr(phrase) }
        .to_str()
        .expect("utf-8 phrase")
        .to_string();
    assert_eq!(s.split(' ').count(), 24);
    assert!(
        veil_identity::master_seed::decode_master_seed_from_phrase(&s).is_ok(),
        "generated phrase must satisfy the master-phrase checksum"
    );
    // Two calls must not collide (fresh entropy each time).
    let mut phrase2: *mut c_char = ptr::null_mut();
    let rc2 = unsafe { veil_generate_master_phrase(&mut phrase2, &mut err) };
    assert_eq!(rc2, VEIL_OK);
    let s2 = unsafe { CStr::from_ptr(phrase2) }.to_str().unwrap();
    assert_ne!(s, s2);
    unsafe {
        veil_free_string(phrase);
        veil_free_string(phrase2);
    }
}

#[test]
fn generate_master_phrase_null_out_is_invalid_arg() {
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_generate_master_phrase(ptr::null_mut(), &mut err) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    unsafe { veil_free_string(err) };
}

#[test]
fn connect_to_invalid_path_returns_null() {
    let path = CString::new("/nonexistent/path/that/does/not/exist.sock").unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { veil_connect(path.as_bytes().as_ptr(), path.as_bytes().len(), &mut err) };
    assert!(h.is_null());
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn connect_with_null_path_returns_null() {
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { veil_connect(ptr::null(), 0, &mut err) };
    assert!(h.is_null());
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn null_app_get_id_returns_invalid_arg() {
    let mut buf = [0u8; 32];
    let rc = unsafe { veil_app_get_app_id(ptr::null(), buf.as_mut_ptr()) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
}

#[test]
fn null_app_get_endpoint_id_returns_zero() {
    let rc = unsafe { veil_app_get_endpoint_id(ptr::null()) };
    assert_eq!(rc, 0);
}

#[test]
fn null_app_close_is_noop() {
    unsafe {
        veil_app_close(ptr::null_mut());
    }
}

#[test]
fn null_stream_close_is_noop() {
    unsafe {
        veil_stream_close(ptr::null_mut());
    }
}

#[test]
fn null_app_send_returns_invalid_arg() {
    let dst_node = [0u8; 32];
    let dst_app = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_send(
            ptr::null_mut(),
            dst_node.as_ptr(),
            dst_app.as_ptr(),
            0,
            ptr::null(),
            0,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn null_app_realtime_send_returns_invalid_arg() {
    let dst_node = [0u8; 32];
    let dst_app = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_send_realtime(
            ptr::null_mut(),
            dst_node.as_ptr(),
            dst_app.as_ptr(),
            0,
            ptr::null(),
            0,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn null_app_relay_realtime_send_returns_invalid_arg() {
    let dst_node = [0u8; 32];
    let dst_app = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_send_relay_realtime(
            ptr::null_mut(),
            dst_node.as_ptr(),
            dst_app.as_ptr(),
            0,
            ptr::null(),
            0,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

/// every block_on / blocking_lock FFI entry
/// point must refuse to run when called from inside a Tokio
/// runtime worker (e.g. recv-handler callback) — a re-entrant
/// `block_on` would park the only worker forever. We verify the
/// guard fires by calling `veil_connect` from a tokio task; the
/// runtime context check should trip and surface
/// [`VEIL_ERR_REENTRANT`] / a NULL handle without ever
/// reaching `runtime.block_on`.
#[test]
fn phase647_h6_connect_from_tokio_runtime_returns_reentrant() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let r = rt.block_on(async {
        let path = CString::new("/tmp/veil-h6.sock").unwrap();
        let mut err: *mut c_char = ptr::null_mut();
        let h = unsafe { veil_connect(path.as_bytes().as_ptr(), path.as_bytes().len(), &mut err) };
        let err_string = if err.is_null() {
            String::new()
        } else {
            let s = unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned();
            unsafe {
                veil_free_string(err);
            }
            s
        };
        (h.is_null(), err_string)
    });
    assert!(
        r.0,
        "handle must be NULL when called from inside tokio runtime"
    );
    assert!(
        r.1.contains("would deadlock"),
        "err message should mention deadlock; got: {}",
        r.1
    );
}

/// sanity: the same call from a non-tokio thread must NOT trip
/// the guard (otherwise the guard is broken). We can't actually
/// connect (path is invalid), but the failure mode must be the
/// connect-error path, not the re-entrancy path.
#[test]
fn phase647_h6_connect_from_plain_thread_does_not_trip_guard() {
    let path = CString::new("/nonexistent/h6.sock").unwrap();
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { veil_connect(path.as_bytes().as_ptr(), path.as_bytes().len(), &mut err) };
    assert!(h.is_null());
    assert!(!err.is_null());
    let s = unsafe { CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    unsafe {
        veil_free_string(err);
    }
    // Real failure is "connect failed:..." — guard would say "would deadlock".
    assert!(
        !s.contains("would deadlock"),
        "guard must NOT fire on a fresh thread; got: {s}"
    );
}

/// zeroize-on-consume variant overwrites
/// the caller's phrase buffer in place. After return, every byte
/// of the original phrase must be `0` — including on the error
/// path (invalid checksum), so a UI bug that retries with the
/// same buffer doesn't keep the secret resident in heap.
#[test]
fn phase647_h8_validate_zeroize_clears_phrase_buffer_on_success() {
    let phrase = fresh_phrase();
    // Explicit-length ABI: pass the content bytes (no NUL terminator).
    let mut buf: Vec<u8> = phrase.as_bytes().to_vec();
    let n = buf.len();
    let buf_ptr = buf.as_mut_ptr();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_validate_bip39_phrase_zeroize(buf_ptr, n, &mut err) };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    // Every byte must now be 0.
    assert!(
        buf.iter().all(|&b| b == 0),
        "buffer must be fully zeroed; got: {:?}",
        buf
    );
}

#[test]
fn phase647_h8_validate_zeroize_clears_phrase_buffer_on_error() {
    // Crafted invalid phrase (random words but not a real BIP-39).
    let bad = std::ffi::CString::new(
        "abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon abandon \
         abandon abandon abandon abandon abandon abandon abandon zoo",
    )
    .unwrap();
    let mut buf: Vec<u8> = bad.as_bytes().to_vec();
    let n = buf.len();
    let buf_ptr = buf.as_mut_ptr();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_validate_bip39_phrase_zeroize(buf_ptr, n, &mut err) };
    assert_eq!(rc, VEIL_ERR); // bad checksum
    if !err.is_null() {
        unsafe {
            veil_free_string(err);
        }
    }
    // Even on the error path the buffer must be zeroed.
    assert!(
        buf.iter().all(|&b| b == 0),
        "buffer must be zeroed on error path; got: {:?}",
        buf
    );
}

/// A `_zeroize` entry point that refuses the call because of a SECONDARY
/// argument must still have wiped the secret.
///
/// The guard used to be armed after those checks, so a NULL device id, a
/// NULL document or a TOML that would not parse returned the documented
/// error with the caller's phrase exactly where they had put it. xVeil
/// wipes its own buffer in a `finally` and never saw it; a C caller
/// following the header has no such second line of defence
/// (report14 V14-M14).
// Two of the three entry points below live behind `node-embedded`, and
// the whole point is the ORDER inside them, so the test follows the gate.
#[cfg(feature = "node-embedded")]
#[test]
fn a_refusal_over_another_argument_still_wipes_the_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dir_s = dir.path().to_str().unwrap();

    // 1. Revoke: valid phrase, NULL device id.
    let phrase = fresh_phrase();
    let mut buf: Vec<u8> = phrase.as_bytes().to_vec();
    let n = buf.len();
    let mut changed: u8 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_revoke_identity_device_from_phrase_zeroize(
            buf.as_mut_ptr(),
            n,
            dir_s.as_ptr(),
            dir_s.len(),
            ptr::null(),
            &mut changed,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
    assert!(
        buf.iter().all(|&b| b == 0),
        "a NULL device_id must not cost the caller their phrase: {buf:?}"
    );

    // 2. Master signing key: valid phrase, NULL output pointer.
    let phrase = fresh_phrase();
    let mut buf: Vec<u8> = phrase.as_bytes().to_vec();
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_master_signing_key_from_phrase_zeroize(buf.as_mut_ptr(), n, ptr::null_mut(), &mut err)
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
    assert!(
        buf.iter().all(|&b| b == 0),
        "a NULL out_master_sk must not cost the caller their phrase: {buf:?}"
    );

    // 3. Restore with a node key: valid phrase, TOML that will not parse.
    let phrase = fresh_phrase();
    let mut buf: Vec<u8> = phrase.as_bytes().to_vec();
    let n = buf.len();
    let junk = b"this is not toml at all {{{";
    let label = "test-device";
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_restore_identity_from_phrase_zeroize_with_node_key(
            buf.as_mut_ptr(),
            n,
            dir_s.as_ptr(),
            dir_s.len(),
            label.as_ptr(),
            label.len(),
            junk.as_ptr(),
            junk.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
    assert!(
        buf.iter().all(|&b| b == 0),
        "a TOML that would not parse must not cost the caller their \
         phrase: {buf:?}"
    );
}

/// A hybrid identity is provisioned from the credential, and it is named by
/// the WHOLE master.
///
/// This is the shape the sovereign identity is meant to have: `node_id` over
/// `ed25519 ‖ falcon512`, so the words alone cannot reproduce the address and
/// the credential is what restores it. The device keeps the key it already
/// runs on — naming a different one would leave every signature it makes
/// failing its own author binding, silently.
// Only where the entry point exists: `veil-cfg` and the provisioning path are
// behind `node-embedded`, and a test that ignored that broke a plain
// `cargo clippy --workspace` exactly as the entry point it tests once did.
#[cfg(feature = "node-embedded")]
#[test]
fn hybrid_identity_is_provisioned_from_the_credential_and_named_by_both_halves() {
    use veil_proto::identity_document::{ALGO_ED25519_FALCON512_HYBRID, IdentityDocument};

    let dir = tempfile::tempdir().expect("tempdir");
    let dir_s = dir.path().to_str().unwrap().to_string();
    let phrase = fresh_phrase();
    let phrase_str = phrase.to_str().unwrap().to_string();

    // The node key this device already runs on. Difficulty 1: what is under
    // test is the document, not the nonce search.
    let mut buf: Vec<u8> = phrase_str.as_bytes().to_vec();
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let toml_ptr = unsafe {
        crate::node::veil_config_init_from_phrase_zeroize(buf.as_mut_ptr(), n, 1, &mut err)
    };
    assert!(!toml_ptr.is_null(), "node config from phrase");
    let node_toml = unsafe { std::ffi::CStr::from_ptr(toml_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { veil_free_string(toml_ptr) };

    // The credential: this is where the Falcon half comes into being, and the
    // only place it will ever exist.
    let credential = veil_identity::sovereign_bundle::create_hybrid512(phrase_str.as_bytes())
        .expect("hybrid credential");

    let label = "test-device";
    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_provision_hybrid_identity_from_credential_zeroize(
            credential.as_ptr(),
            credential.len(),
            secret.as_mut_ptr(),
            sn,
            dir_s.as_ptr(),
            dir_s.len(),
            label.as_ptr(),
            label.len(),
            node_toml.as_ptr(),
            node_toml.len(),
            &mut err,
        )
    };
    if !err.is_null() {
        let msg = unsafe { std::ffi::CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { veil_free_string(err) };
        panic!("provisioning failed: {msg}");
    }
    assert_eq!(rc, VEIL_OK);
    assert!(
        secret.iter().all(|&b| b == 0),
        "the secret must be wiped on the success path too: {secret:?}"
    );

    let doc_bytes =
        std::fs::read(dir.path().join("identity_document.bin")).expect("document written");
    let doc = IdentityDocument::decode(&doc_bytes).expect("document decodes");

    // Named by BOTH halves — the whole reason the credential is needed.
    assert_eq!(doc.master_algo, ALGO_ED25519_FALCON512_HYBRID);
    assert_eq!(doc.master_pubkey.len(), 32 + 897);
    assert_eq!(
        doc.node_id,
        *blake3::hash(&doc.master_pubkey).as_bytes(),
        "node_id must be BLAKE3 over the whole master",
    );
    // And NOT the address the words alone would produce.
    assert_ne!(
        doc.node_id,
        *blake3::hash(&doc.master_pubkey[..32]).as_bytes(),
        "if the Ed25519 half named the identity, the credential would be optional",
    );

    // The device is named by the key it already runs on.
    let config = veil_cfg::parse_toml_str(&node_toml).expect("node toml parses");
    use base64::Engine as _;
    let node_pk = base64::engine::general_purpose::STANDARD
        .decode(config.identity.expect("identity").public_key.as_bytes())
        .expect("node pubkey");
    assert_eq!(doc.identity_keys.len(), 1);
    assert_eq!(
        doc.identity_keys[0].pubkey, node_pk,
        "the document must name the key this device signs with",
    );

    // The document verifies, which means the hybrid master actually certified
    // that subkey.
    veil_identity::verify::verify_identity_document(&doc, doc.issued_at_unix)
        .expect("a hybrid-rooted document must verify");
}

/// A HYBRID identity admits a second device, and revokes it — through the FFI.
///
/// The flows underneath had been algorithm-generic for a while; the FFI was
/// not. `veil_delegate_device_from_phrase_zeroize` and its revoke twin built
/// `MasterSecret::Seed` from the words and nothing else, so on a hybrid
/// identity — the kind xVeil creates by default — they hashed 32 bytes where
/// the document names 929 and refused with `UnsupportedMasterAlgo`, every
/// time. An identity that could never hold two devices, nor disown a stolen
/// one, and every closed-loop test green: the app has only one entry point per
/// operation, and both were the phrase-only ones. Found by standing two
/// daemons up on 2026-09-12.
///
/// The phrase-only call is exercised HERE as the control, because a test that
/// only shows the new path working would pass just as well if the old one had
/// never been broken.
#[cfg(feature = "node-embedded")]
#[test]
fn a_hybrid_identity_admits_and_revokes_a_second_device_through_the_ffi() {
    use veil_proto::identity_document::IdentityDocument;

    let dir = tempfile::tempdir().expect("tempdir");
    let dir_s = dir.path().to_str().unwrap().to_string();
    let phrase = fresh_phrase();
    let phrase_str = phrase.to_str().unwrap().to_string();

    let mut buf: Vec<u8> = phrase_str.as_bytes().to_vec();
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let toml_ptr = unsafe {
        crate::node::veil_config_init_from_phrase_zeroize(buf.as_mut_ptr(), n, 1, &mut err)
    };
    assert!(!toml_ptr.is_null(), "node config from phrase");
    let node_toml = unsafe { std::ffi::CStr::from_ptr(toml_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { veil_free_string(toml_ptr) };

    let credential = veil_identity::sovereign_bundle::create_hybrid512(phrase_str.as_bytes())
        .expect("hybrid credential");

    let label = "first-device";
    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_provision_hybrid_identity_from_credential_zeroize(
            credential.as_ptr(),
            credential.len(),
            secret.as_mut_ptr(),
            sn,
            dir_s.as_ptr(),
            dir_s.len(),
            label.as_ptr(),
            label.len(),
            node_toml.as_ptr(),
            node_toml.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK, "provisioning the hybrid identity");
    assert!(err.is_null());

    let doc_path = dir.path().join("identity_document.bin");
    let before = IdentityDocument::decode(&std::fs::read(&doc_path).unwrap()).unwrap();
    assert_eq!(before.identity_keys.len(), 1);

    // The second device's key. A fixed seed: what is under test is the
    // certificate over it, not where it came from.
    let second_pk = ed25519_dalek::SigningKey::from_bytes(&[0x31u8; 32])
        .verifying_key()
        .to_bytes()
        .to_vec();

    // THE CONTROL, first: the phrase-only entry point cannot serve this
    // identity. If this ever returns VEIL_OK the bug is gone by some other
    // route and the rest of this test is measuring nothing.
    let mut words: Vec<u8> = phrase_str.as_bytes().to_vec();
    let wn = words.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_delegate_device_from_phrase_zeroize(
            words.as_mut_ptr(),
            wn,
            dir_s.as_ptr(),
            dir_s.len(),
            second_pk.as_ptr(),
            second_pk.len(),
            &mut err,
        )
    };
    assert_eq!(
        rc, VEIL_ERR,
        "a hybrid document names a 929-byte master; the words alone build 32 \
         bytes of it and must not be taken for the whole"
    );
    assert!(!err.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(err) }
        .to_string_lossy()
        .into_owned();
    unsafe { veil_free_string(err) };
    assert!(
        msg.contains("master algorithm") || msg.contains("algo"),
        "the refusal must name the ALGORITHM, or it reads as a wrong phrase \
         and sends the operator hunting for a correct one: {msg}"
    );
    assert!(
        words.iter().all(|&b| b == 0),
        "a refusal must not cost the caller their phrase"
    );
    assert_eq!(
        std::fs::read(&doc_path).unwrap(),
        before.encode(),
        "a refused delegation must leave the document alone"
    );

    // Exercise the flat C ABI used by Flutter. An explicitly configured
    // but invalid witness set must never fall back to the device calendar.
    {
        let config = b"{}";
        let mut secret = phrase_str.as_bytes().to_vec();
        let mut err = ptr::null_mut();
        let rc = unsafe {
            veil_delegate_device_at_publication_time_zeroize(
                credential.as_ptr(),
                credential.len(),
                secret.as_mut_ptr(),
                secret.len(),
                dir_s.as_ptr(),
                dir_s.len(),
                second_pk.as_ptr(),
                second_pk.len(),
                config.as_ptr(),
                config.len(),
                &mut err,
            )
        };
        assert_eq!(rc, VEIL_ERR_INVALID_ARG);
        assert!(!err.is_null());
        let message = unsafe { std::ffi::CStr::from_ptr(err) }.to_bytes().to_vec();
        unsafe { veil_free_string(err) };
        assert_eq!(message, b"invalid publication time configuration");
        assert!(secret.iter().all(|&b| b == 0));
        assert_eq!(std::fs::read(&doc_path).unwrap(), before.encode());
    }

    // And now the same admission with the credential, which is the whole fix.
    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_delegate_device_zeroize(
            credential.as_ptr(),
            credential.len(),
            secret.as_mut_ptr(),
            sn,
            dir_s.as_ptr(),
            dir_s.len(),
            second_pk.as_ptr(),
            second_pk.len(),
            &mut err,
        )
    };
    if !err.is_null() {
        let msg = unsafe { std::ffi::CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { veil_free_string(err) };
        panic!("a hybrid master must be able to admit a device: {msg}");
    }
    assert_eq!(rc, VEIL_OK);
    assert!(
        secret.iter().all(|&b| b == 0),
        "the secret must be wiped on the success path too"
    );

    let two = IdentityDocument::decode(&std::fs::read(&doc_path).unwrap()).unwrap();
    assert_eq!(two.identity_keys.len(), 2, "two devices under one identity");
    assert_eq!(
        two.node_id, before.node_id,
        "THE POINT: a second device does not mean a second address"
    );
    let added = two
        .identity_keys
        .iter()
        .find(|k| k.pubkey == second_pk)
        .expect("the document names the key we asked for");
    assert!(
        added.master_sig.len() > 64,
        "an Ed25519-length certificate means the Falcon half never signed: {}",
        added.master_sig.len()
    );
    veil_identity::verify::verify_identity_document(&two, two.issued_at_unix)
        .expect("the grown document must still verify");

    // Revocation, the operation this identity could least afford to refuse.
    let device_id = veil_crypto::identity::compute_node_id(&second_pk);
    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut changed: u8 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_revoke_identity_device_zeroize(
            credential.as_ptr(),
            credential.len(),
            secret.as_mut_ptr(),
            sn,
            dir_s.as_ptr(),
            dir_s.len(),
            device_id.as_ptr(),
            &mut changed,
            &mut err,
        )
    };
    if !err.is_null() {
        let msg = unsafe { std::ffi::CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { veil_free_string(err) };
        panic!("a hybrid master must be able to revoke a device: {msg}");
    }
    assert_eq!(rc, VEIL_OK);
    assert_eq!(changed, 1, "the document changed");

    let after = IdentityDocument::decode(&std::fs::read(&doc_path).unwrap()).unwrap();
    assert!(
        after.identity_keys.iter().all(|k| k.pubkey != second_pk),
        "the revoked device must no longer be certified"
    );
    assert!(
        after
            .revoked_devices
            .iter()
            .any(|r| r.device_id == device_id),
        "and a master-signed tombstone must outlive every stale sibling copy"
    );
    veil_identity::verify::verify_identity_document(&after, after.issued_at_unix)
        .expect("the document must still verify after a revocation");
}

/// A RECOVERY CERTIFICATE restores the identity — the same address, not a
/// lookalike.
///
/// This is what the certificate was offered for, and it did not work. An XVRC
/// is re-wrapped under its own high-entropy code so the exported file is not
/// openable by the words; every provisioning path opened credentials with the
/// PHRASE. A device that stored a certificate therefore booted degenerate —
/// no sovereign document at all — with the certificate sitting right there.
/// Measured through the app's own boot on 2026-09-12: `material=NULL`.
///
/// The control is the point: the same certificate through the phrase-taking
/// entry point must still be refused, or this test would pass in a world where
/// the defect never existed.
#[cfg(feature = "node-embedded")]
#[test]
fn a_recovery_certificate_restores_the_same_identity() {
    use veil_proto::identity_document::{ALGO_ED25519_FALCON512_HYBRID, IdentityDocument};

    let phrase = fresh_phrase();
    let phrase_str = phrase.to_str().unwrap().to_string();

    // The identity, as the app creates it: hybrid, credential minted at birth.
    let origin = tempfile::tempdir().expect("tempdir");
    let origin_s = origin.path().to_str().unwrap().to_string();
    let mut buf: Vec<u8> = phrase_str.as_bytes().to_vec();
    let n = buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let toml_ptr = unsafe {
        crate::node::veil_config_init_from_phrase_zeroize(buf.as_mut_ptr(), n, 1, &mut err)
    };
    assert!(!toml_ptr.is_null(), "node config from phrase");
    let node_toml = unsafe { std::ffi::CStr::from_ptr(toml_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { veil_free_string(toml_ptr) };

    let bundle = veil_identity::sovereign_bundle::create_hybrid512(phrase_str.as_bytes())
        .expect("hybrid credential");
    let label = "origin";
    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let rc = unsafe {
        veil_provision_hybrid_identity_from_credential_zeroize(
            bundle.as_ptr(),
            bundle.len(),
            secret.as_mut_ptr(),
            sn,
            origin_s.as_ptr(),
            origin_s.len(),
            label.as_ptr(),
            label.len(),
            node_toml.as_ptr(),
            node_toml.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK, "provisioning the origin device");
    let want = IdentityDocument::decode(
        &std::fs::read(origin.path().join("identity_document.bin")).unwrap(),
    )
    .unwrap();
    assert_eq!(want.master_algo, ALGO_ED25519_FALCON512_HYBRID);

    // What the operator actually exports: an XVRC under a code of its own.
    // 32 bytes is the floor the module enforces; a fixed value keeps the test
    // deterministic and the code is not what is under test here.
    let code = "a-recovery-code-of-at-least-32-bytes!!".to_string();
    let certificate = veil_identity::sovereign_bundle::export_recovery_certificate(
        &bundle,
        phrase_str.as_bytes(),
        code.as_bytes(),
    )
    .expect("export certificate");
    assert!(certificate.starts_with(b"XVRC"));

    // A FRESH machine: its own node config, so its own device key.
    let fresh = tempfile::tempdir().expect("tempdir");
    let fresh_s = fresh.path().to_str().unwrap().to_string();
    let other_phrase = fresh_phrase();
    let mut buf2: Vec<u8> = other_phrase.to_str().unwrap().as_bytes().to_vec();
    let n2 = buf2.len();
    let mut err: *mut c_char = ptr::null_mut();
    let toml2_ptr = unsafe {
        crate::node::veil_config_init_from_phrase_zeroize(buf2.as_mut_ptr(), n2, 1, &mut err)
    };
    assert!(!toml2_ptr.is_null());
    let fresh_toml = unsafe { std::ffi::CStr::from_ptr(toml2_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { veil_free_string(toml2_ptr) };

    // THE CONTROL: the phrase-taking path cannot open an XVRC. If this ever
    // returns VEIL_OK the defect is gone by another route and the assertion
    // below is measuring nothing.
    let mut wrong: Vec<u8> = phrase_str.as_bytes().to_vec();
    let wn = wrong.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_provision_hybrid_identity_from_credential_zeroize(
            certificate.as_ptr(),
            certificate.len(),
            wrong.as_mut_ptr(),
            wn,
            fresh_s.as_ptr(),
            fresh_s.len(),
            label.as_ptr(),
            label.len(),
            fresh_toml.as_ptr(),
            fresh_toml.len(),
            &mut err,
        )
    };
    assert_eq!(
        rc, VEIL_ERR_INVALID_ARG,
        "an XVRC opens with its CODE; taking the phrase for it would provision \
         a different identity"
    );
    if !err.is_null() {
        unsafe { veil_free_string(err) };
    }
    assert!(
        !fresh.path().join("identity_document.bin").exists(),
        "a refused provisioning must leave nothing behind"
    );

    // And now the certificate, with its own code.
    let mut code_buf: Vec<u8> = code.as_bytes().to_vec();
    let cn = code_buf.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_provision_identity_from_certificate_zeroize(
            certificate.as_ptr(),
            certificate.len(),
            code_buf.as_mut_ptr(),
            cn,
            fresh_s.as_ptr(),
            fresh_s.len(),
            label.as_ptr(),
            label.len(),
            fresh_toml.as_ptr(),
            fresh_toml.len(),
            &mut err,
        )
    };
    if !err.is_null() {
        let msg = unsafe { std::ffi::CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { veil_free_string(err) };
        panic!("a certificate must restore its identity: {msg}");
    }
    assert_eq!(rc, VEIL_OK);
    assert!(
        code_buf.iter().all(|&b| b == 0),
        "the code must be wiped on the success path too"
    );

    let got = IdentityDocument::decode(
        &std::fs::read(fresh.path().join("identity_document.bin")).unwrap(),
    )
    .unwrap();

    // THE POINT: the same address, restored from the certificate alone.
    assert_eq!(
        got.node_id, want.node_id,
        "the certificate has to restore the identity's ADDRESS — recovering to \
         a lookalike is what makes the 24 words pointless"
    );
    assert_eq!(got.master_pubkey, want.master_pubkey);
    assert_eq!(got.master_algo, ALGO_ED25519_FALCON512_HYBRID);

    // ...and it is a DIFFERENT device under it, not a clone of the first.
    assert_ne!(
        got.identity_keys[0].pubkey, want.identity_keys[0].pubkey,
        "the device key is the host's; sharing one would make the two machines \
         a single device"
    );
    veil_identity::verify::verify_identity_document(&got, got.issued_at_unix)
        .expect("the restored document must verify");

    // No master.enc, and that is deliberate: a certificate carries the KEY and
    // not the seed behind it, so a file claiming to hold the seed would be a
    // file that does not open this identity.
    assert!(!fresh.path().join("master.enc").exists());
}

#[cfg(feature = "node-embedded")]
#[test]
fn publication_time_renewal_wipes_secret_when_configuration_is_invalid() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let mut secret = b"fixture secret".to_vec();
    let config = b"{}";
    let mut error = ptr::null_mut();
    let status = unsafe {
        veil_reissue_device_delegation_at_publication_time_zeroize(
            ptr::null(),
            0,
            secret.as_mut_ptr(),
            secret.len(),
            path.as_ptr(),
            path.len(),
            config.as_ptr(),
            config.len(),
            &mut error,
        )
    };
    unsafe { veil_free_string(error) };
    assert_eq!(status, VEIL_ERR_INVALID_ARG);
    assert!(secret.iter().all(|byte| *byte == 0));
    assert!(!dir.path().join("identity_document.bin").exists());
}

/// A device that came back from a week offline renews itself — one secret, no
/// other device, no new key.
///
/// The state under test is the one that matters: the delegation has ALREADY
/// lapsed. A renewal that only worked before expiry would be no use to the
/// device that needs it.
#[cfg(feature = "node-embedded")]
#[test]
fn a_lapsed_device_renews_through_the_ffi_with_one_secret() {
    use veil_proto::identity_document::IdentityDocument;

    let dir = tempfile::tempdir().expect("tempdir");
    let dir_s = dir.path().to_str().unwrap().to_string();
    let phrase = fresh_phrase();
    let phrase_str = phrase.to_str().unwrap().to_string();

    // A classic identity: no credential, so the master is what the words give.
    let mut buf: Vec<u8> = phrase_str.as_bytes().to_vec();
    let n = buf.len();
    let label = "renew-me";
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_restore_identity_from_phrase_zeroize(
            buf.as_mut_ptr(),
            n,
            dir_s.as_ptr(),
            dir_s.len(),
            label.as_ptr(),
            label.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK, "provisioning the classic identity");

    // Wind the delegation back so the device is in the state this exists for:
    // LAPSED. Renewing a window that is still fresh is correctly refused — it
    // would not move forward — so a test that skipped this would exercise the
    // refusal and call it the feature.
    let mut before =
        IdentityDocument::decode(&std::fs::read(dir.path().join("identity_document.bin")).unwrap())
            .unwrap();
    // BOTH ends move: the decoder refuses a window that ends before it starts,
    // and rightly — that is a malformed key, not an expired one.
    before.identity_keys[0].valid_from_unix = before.issued_at_unix - 100;
    before.identity_keys[0].valid_until_unix = before.issued_at_unix - 1;
    std::fs::write(dir.path().join("identity_document.bin"), before.encode()).unwrap();
    let was = before.identity_keys[0].clone();

    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_reissue_device_delegation_zeroize(
            ptr::null(), // no credential: the classic identity
            0,
            secret.as_mut_ptr(),
            sn,
            dir_s.as_ptr(),
            dir_s.len(),
            ptr::null(), // NULL: this device's own key
            0,
            &mut err,
        )
    };
    if !err.is_null() {
        let msg = unsafe { std::ffi::CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { veil_free_string(err) };
        panic!("renewal failed: {msg}");
    }
    assert_eq!(rc, VEIL_OK);
    assert!(
        secret.iter().all(|&b| b == 0),
        "the secret must be wiped on the success path too",
    );

    let after =
        IdentityDocument::decode(&std::fs::read(dir.path().join("identity_document.bin")).unwrap())
            .unwrap();
    let now = after.identity_keys[0].clone();
    // Same device, same address — a re-signature, not a re-enrolment.
    assert_eq!(now.pubkey, was.pubkey, "the device key must not change");
    assert_eq!(now.device_id, was.device_id);
    assert_eq!(after.node_id, before.node_id);
    assert_eq!(after.identity_keys.len(), 1, "no second entry");
    assert!(
        now.valid_until_unix > was.valid_until_unix,
        "the window moved"
    );
    assert_ne!(
        now.master_sig, was.master_sig,
        "the certificate must be re-signed for the new window",
    );
}

/// The expiry reported is THIS device's, and renewal moves it.
///
/// Asked of veil rather than parsed in the host: a second reader of the
/// document's wire format is a second thing to keep in step, and the symptom
/// of letting it drift is a device that goes quiet.
#[cfg(feature = "node-embedded")]
#[test]
fn delegation_expiry_is_reported_and_renewal_moves_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dir_s = dir.path().to_str().unwrap().to_string();
    let phrase = fresh_phrase();
    let phrase_str = phrase.to_str().unwrap().to_string();

    let mut buf: Vec<u8> = phrase_str.as_bytes().to_vec();
    let n = buf.len();
    let label = "expiry";
    let mut err: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            veil_restore_identity_from_phrase_zeroize(
                buf.as_mut_ptr(),
                n,
                dir_s.as_ptr(),
                dir_s.len(),
                label.as_ptr(),
                label.len(),
                &mut err,
            )
        },
        VEIL_OK,
    );

    let mut before_until: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_device_delegation_valid_until(dir_s.as_ptr(), dir_s.len(), &mut before_until, &mut err)
    };
    assert_eq!(rc, VEIL_OK);
    assert!(before_until > 0, "a provisioned device has a window");

    // Wind it back so renewal has somewhere to go, both ends together.
    {
        use veil_proto::identity_document::IdentityDocument;
        let mut doc = IdentityDocument::decode(
            &std::fs::read(dir.path().join("identity_document.bin")).unwrap(),
        )
        .unwrap();
        doc.identity_keys[0].valid_from_unix = doc.issued_at_unix - 100;
        doc.identity_keys[0].valid_until_unix = doc.issued_at_unix - 1;
        std::fs::write(dir.path().join("identity_document.bin"), doc.encode()).unwrap();
    }

    let mut lapsed_until: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            veil_device_delegation_valid_until(
                dir_s.as_ptr(),
                dir_s.len(),
                &mut lapsed_until,
                &mut err,
            )
        },
        VEIL_OK,
    );
    assert!(
        lapsed_until < before_until,
        "the reported window must follow the document, not a cached answer",
    );

    let mut secret: Vec<u8> = phrase_str.as_bytes().to_vec();
    let sn = secret.len();
    let mut err: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            veil_reissue_device_delegation_zeroize(
                ptr::null(),
                0,
                secret.as_mut_ptr(),
                sn,
                dir_s.as_ptr(),
                dir_s.len(),
                ptr::null(),
                0,
                &mut err,
            )
        },
        VEIL_OK,
    );

    let mut after_until: u64 = 0;
    let mut err: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            veil_device_delegation_valid_until(
                dir_s.as_ptr(),
                dir_s.len(),
                &mut after_until,
                &mut err,
            )
        },
        VEIL_OK,
    );
    assert!(
        after_until > lapsed_until,
        "renewal must move the window the query reports",
    );
}

#[test]
fn phase647_h8_validate_zeroize_rejects_null() {
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_validate_bip39_phrase_zeroize(ptr::null_mut(), 0, &mut err) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

unsafe extern "C" fn noop_event_cb(
    _user: *mut std::ffi::c_void,
    _kind: u8,
    _payload: *const u8,
    _payload_len: size_t,
) {
}

#[test]
fn null_handle_set_event_handler_returns_invalid_arg() {
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_set_event_handler(
            ptr::null_mut(),
            Some(noop_event_cb),
            ptr::null_mut(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

/// NULL callback (i.e. `None` after
/// the `Option<fn>` retype) must be rejected with `VEIL_ERR_INVALID_ARG`
/// rather than dereferenced — pre-fix this would have segfaulted.
#[test]
fn null_callback_set_event_handler_returns_invalid_arg() {
    // Note: passing `None` requires a live handle to exercise the
    // post-handle-check path. We use a null handle here to confirm
    // that handle check fires first; a separate test would need a
    // real VeilHandle to hit the cb-check after.
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_set_event_handler(ptr::null_mut(), None, ptr::null_mut(), &mut err) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
    }
}

#[test]
fn event_kind_constants_match_proto() {
    assert_eq!(
        VEIL_EVENT_SESSIONS_CHANGED,
        veil_proto::event_kind::SESSIONS_CHANGED
    );
    assert_eq!(
        VEIL_EVENT_MOBILE_TIER_CHANGED,
        veil_proto::event_kind::MOBILE_TIER_CHANGED
    );
    assert_eq!(
        VEIL_EVENT_IDENTITY_ROTATED,
        veil_proto::event_kind::IDENTITY_ROTATED
    );
    assert_eq!(
        VEIL_EVENT_MAILBOX_DRAINED,
        veil_proto::event_kind::MAILBOX_DRAINED
    );
}

// ── Wake-HMAC FFI (Epic 489.10 slice 4.3.3) ──────────────────────

#[test]
fn wake_hmac_constants_match_crypto() {
    assert_eq!(
        VEIL_WAKE_HMAC_KEY_LEN,
        veil_crypto::wake_hmac::WAKE_HMAC_KEY_LEN,
    );
    assert_eq!(
        VEIL_WAKE_PAYLOAD_LEN,
        veil_crypto::wake_hmac::WAKE_PAYLOAD_LEN,
    );
    // Verdict codes are not exposed on the crypto side as integers
    // (they're a Rust enum), but this test pins the FFI mapping
    // contract: 0 = Valid, 1 = Tampered, 2 = Expired, 3 = Malformed.
    assert_eq!(VEIL_WAKE_VERDICT_VALID, 0);
    assert_eq!(VEIL_WAKE_VERDICT_TAMPERED, 1);
    assert_eq!(VEIL_WAKE_VERDICT_EXPIRED, 2);
    assert_eq!(VEIL_WAKE_VERDICT_MALFORMED, 3);
}

#[test]
fn generate_wake_hmac_key_writes_32_bytes() {
    let mut buf = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_generate_wake_hmac_key(buf.as_mut_ptr(), &mut err) };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    // OsRng-generated key is extremely unlikely to be all zeros.
    assert!(buf.iter().any(|&b| b != 0));
}

#[test]
fn generate_wake_hmac_key_rejects_null_out() {
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe { veil_generate_wake_hmac_key(ptr::null_mut(), &mut err) };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe { veil_free_string(err) };
}

#[test]
fn verify_wake_hmac_accepts_well_formed_payload() {
    let key = veil_crypto::wake_hmac::WakeHmacKey::from_bytes([1u8; 32]);
    let cid = [2u8; 32];
    let rid = [3u8; 32];
    let ts = 1_700_000_000u64;
    let tag = veil_crypto::wake_hmac::compute_wake_hmac(&key, ts, &cid, &rid);
    let payload = veil_crypto::wake_hmac::encode_wake_payload(ts, &cid, &tag);
    let mut verdict: c_int = -1;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_verify_wake_hmac(
            key.as_bytes().as_ptr(),
            payload.as_ptr(),
            payload.len(),
            rid.as_ptr(),
            ts + 10,
            &mut verdict,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert_eq!(verdict, VEIL_WAKE_VERDICT_VALID);
    assert!(err.is_null());
}

#[test]
fn verify_wake_hmac_rejects_forged_payload_silently() {
    let key = veil_crypto::wake_hmac::WakeHmacKey::from_bytes([1u8; 32]);
    let wrong_key = veil_crypto::wake_hmac::WakeHmacKey::from_bytes([2u8; 32]);
    let cid = [2u8; 32];
    let rid = [3u8; 32];
    let ts = 1_700_000_000u64;
    let forged_tag = veil_crypto::wake_hmac::compute_wake_hmac(&wrong_key, ts, &cid, &rid);
    let payload = veil_crypto::wake_hmac::encode_wake_payload(ts, &cid, &forged_tag);
    let mut verdict: c_int = -1;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_verify_wake_hmac(
            key.as_bytes().as_ptr(),
            payload.as_ptr(),
            payload.len(),
            rid.as_ptr(),
            ts + 10,
            &mut verdict,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert_eq!(verdict, VEIL_WAKE_VERDICT_TAMPERED);
}

#[test]
fn verify_wake_hmac_surfaces_expired_distinct_from_tampered() {
    let key = veil_crypto::wake_hmac::WakeHmacKey::from_bytes([1u8; 32]);
    let cid = [2u8; 32];
    let rid = [3u8; 32];
    let ts = 1_700_000_000u64;
    let tag = veil_crypto::wake_hmac::compute_wake_hmac(&key, ts, &cid, &rid);
    let payload = veil_crypto::wake_hmac::encode_wake_payload(ts, &cid, &tag);
    let now_far_future = ts + veil_crypto::wake_hmac::WAKE_FRESHNESS_SECS + 1;
    let mut verdict: c_int = -1;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_verify_wake_hmac(
            key.as_bytes().as_ptr(),
            payload.as_ptr(),
            payload.len(),
            rid.as_ptr(),
            now_far_future,
            &mut verdict,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert_eq!(verdict, VEIL_WAKE_VERDICT_EXPIRED);
}

#[test]
fn verify_wake_hmac_rejects_malformed_length() {
    let key = [0u8; 32];
    let rid = [0u8; 32];
    let short = [0u8; VEIL_WAKE_PAYLOAD_LEN - 1];
    let mut verdict: c_int = -1;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_verify_wake_hmac(
            key.as_ptr(),
            short.as_ptr(),
            short.len(),
            rid.as_ptr(),
            1_700_000_000,
            &mut verdict,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert_eq!(verdict, VEIL_WAKE_VERDICT_MALFORMED);
}

#[test]
fn verify_wake_hmac_rejects_null_args() {
    let key = [0u8; 32];
    let mut verdict: c_int = -1;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_verify_wake_hmac(
            ptr::null(),
            ptr::null(),
            0,
            key.as_ptr(),
            0,
            &mut verdict,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe { veil_free_string(err) };
}

// ── BIP-39 restore FFI ───────────────────────────────────────

fn fresh_phrase() -> std::ffi::CString {
    // Generate a fresh master_seed and convert to its BIP-39 phrase.
    // This guarantees the phrase is well-formed (24 words, valid
    // checksum) without hardcoding a secret in the test.
    let seed = veil_identity::master_seed::generate_master_seed();
    let mnemonic =
        veil_identity::master_seed::encode_master_seed_to_phrase(&seed).expect("seed → phrase");
    std::ffi::CString::new(mnemonic.to_string()).unwrap()
}

#[test]
fn sovereign_signer_is_one_burst_phrase_bound_and_zeroizing() {
    let phrase = fresh_phrase();
    let mut phrase_buf = phrase.as_bytes().to_vec();
    let phrase_len = phrase_buf.len();
    let mut signer: *mut VeilSovereignSigner = ptr::null_mut();
    let mut node_id = [0u8; 32];
    let mut public_key = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();

    let rc = unsafe {
        veil_sovereign_signer_open_from_phrase_zeroize(
            phrase_buf.as_mut_ptr(),
            phrase_len,
            &mut signer,
            node_id.as_mut_ptr(),
            node_id.len(),
            public_key.as_mut_ptr(),
            public_key.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    assert!(!signer.is_null());
    assert!(phrase_buf.iter().all(|byte| *byte == 0));
    assert_eq!(node_id, veil_crypto::identity::compute_node_id(&public_key));

    let message = b"xveil-device-membership-v2";
    let mut signature = [0u8; 64];
    let rc = unsafe {
        veil_sovereign_signer_sign(
            signer,
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    ed25519_dalek::VerifyingKey::from_bytes(&public_key)
        .expect("valid sovereign public key")
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
        .expect("signature verifies against exported public key");

    unsafe { veil_sovereign_signer_close(signer) };
    let rc = unsafe {
        veil_sovereign_signer_sign(
            signer,
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_CLOSED);
    assert!(!err.is_null());
    unsafe {
        veil_free_string(err);
        veil_sovereign_signer_close(signer);
    }
}

#[test]
fn sovereign_signer_rejects_invalid_phrase_after_wiping_it() {
    let mut phrase_buf = b"not a recovery phrase".to_vec();
    let phrase_len = phrase_buf.len();
    let mut signer: *mut VeilSovereignSigner = ptr::null_mut();
    let mut node_id = [0u8; 32];
    let mut public_key = [0u8; 32];
    let mut err: *mut c_char = ptr::null_mut();

    let rc = unsafe {
        veil_sovereign_signer_open_from_phrase_zeroize(
            phrase_buf.as_mut_ptr(),
            phrase_len,
            &mut signer,
            node_id.as_mut_ptr(),
            node_id.len(),
            public_key.as_mut_ptr(),
            public_key.len(),
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR);
    assert!(signer.is_null());
    assert!(phrase_buf.iter().all(|byte| *byte == 0));
    assert!(!err.is_null());
    unsafe { veil_free_string(err) };
}

#[test]
fn sovereign_hybrid_bundle_ffi_round_trip_is_variable_length_and_zeroizing() {
    let phrase = fresh_phrase();
    let mut create_phrase = phrase.as_bytes().to_vec();
    let create_len = create_phrase.len();
    let mut bundle_ptr: *mut u8 = ptr::null_mut();
    let mut bundle_len = 0usize;
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_sovereign_bundle_create_hybrid512_zeroize(
            create_phrase.as_mut_ptr(),
            create_len,
            &mut bundle_ptr,
            &mut bundle_len,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    assert!(create_phrase.iter().all(|byte| *byte == 0));
    assert!(!bundle_ptr.is_null());
    let bundle = unsafe { std::slice::from_raw_parts(bundle_ptr, bundle_len) };

    let mut open_phrase = phrase.as_bytes().to_vec();
    let open_len = open_phrase.len();
    let mut signer: *mut VeilSovereignSigner = ptr::null_mut();
    let mut algorithm = 0u8;
    let mut node_id = [0u8; 32];
    let mut public_key = [0u8; 1024];
    let mut public_key_len = 0usize;
    let rc = unsafe {
        veil_sovereign_signer_open_bundle_zeroize(
            bundle.as_ptr(),
            bundle.len(),
            open_phrase.as_mut_ptr(),
            open_len,
            &mut signer,
            &mut algorithm,
            node_id.as_mut_ptr(),
            node_id.len(),
            public_key.as_mut_ptr(),
            public_key.len(),
            &mut public_key_len,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(err.is_null());
    assert!(open_phrase.iter().all(|byte| *byte == 0));
    assert_eq!(
        algorithm,
        veil_types::SignatureAlgorithm::Ed25519Falcon512Hybrid.wire_byte()
    );
    assert_eq!(public_key_len, 929);
    assert_eq!(
        node_id,
        veil_crypto::identity::compute_node_id(&public_key[..public_key_len])
    );

    let message = b"xveil-sovereign-hybrid-probe";
    let mut signature = [0u8; 1024];
    let mut signature_len = 0usize;
    let rc = unsafe {
        veil_sovereign_signer_sign_into(
            signer,
            message.as_ptr(),
            message.len(),
            signature.as_mut_ptr(),
            signature.len(),
            &mut signature_len,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(signature_len > 64);
    let mut valid = false;
    let rc = unsafe {
        veil_sovereign_verify(
            algorithm,
            node_id.as_ptr(),
            public_key.as_ptr(),
            public_key_len,
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
            signature_len,
            &mut valid,
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_OK);
    assert!(valid);

    unsafe {
        veil_sovereign_signer_close(signer);
        veil_free_buf(bundle_ptr, bundle_len);
    }
}

#[test]
fn sovereign_recovery_certificate_ffi_preserves_node_id_and_wipes_codes() {
    let phrase = fresh_phrase();
    let mut create_phrase = phrase.as_bytes().to_vec();
    let create_len = create_phrase.len();
    let mut bundle_ptr: *mut u8 = ptr::null_mut();
    let mut bundle_len = 0usize;
    let mut err: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            veil_sovereign_bundle_create_hybrid512_zeroize(
                create_phrase.as_mut_ptr(),
                create_len,
                &mut bundle_ptr,
                &mut bundle_len,
                &mut err,
            )
        },
        VEIL_OK
    );

    let mut export_phrase = phrase.as_bytes().to_vec();
    let export_phrase_len = export_phrase.len();
    let mut export_code = b"xvrc-ffi-code-with-more-than-thirty-two-randomish-bytes".to_vec();
    let export_code_len = export_code.len();
    let mut certificate_ptr: *mut u8 = ptr::null_mut();
    let mut certificate_len = 0usize;
    assert_eq!(
        unsafe {
            veil_sovereign_recovery_certificate_export_zeroize(
                bundle_ptr,
                bundle_len,
                export_phrase.as_mut_ptr(),
                export_phrase_len,
                export_code.as_mut_ptr(),
                export_code_len,
                &mut certificate_ptr,
                &mut certificate_len,
                &mut err,
            )
        },
        VEIL_OK
    );
    assert!(err.is_null());
    assert!(export_phrase.iter().all(|byte| *byte == 0));
    assert!(export_code.iter().all(|byte| *byte == 0));
    let certificate =
        unsafe { std::slice::from_raw_parts(certificate_ptr.cast_const(), certificate_len) };
    assert_eq!(&certificate[..4], b"XVRC");

    let mut open_code = b"xvrc-ffi-code-with-more-than-thirty-two-randomish-bytes".to_vec();
    let open_code_len = open_code.len();
    let mut signer: *mut VeilSovereignSigner = ptr::null_mut();
    let mut algorithm = 0u8;
    let mut node_id = [0u8; 32];
    let mut public_key = [0u8; 1024];
    let mut public_key_len = 0usize;
    assert_eq!(
        unsafe {
            veil_sovereign_signer_open_recovery_certificate_zeroize(
                certificate.as_ptr(),
                certificate.len(),
                open_code.as_mut_ptr(),
                open_code_len,
                &mut signer,
                &mut algorithm,
                node_id.as_mut_ptr(),
                node_id.len(),
                public_key.as_mut_ptr(),
                public_key.len(),
                &mut public_key_len,
                &mut err,
            )
        },
        VEIL_OK
    );
    assert!(err.is_null());
    assert!(open_code.iter().all(|byte| *byte == 0));
    assert_eq!(public_key_len, 929);
    assert_eq!(
        node_id,
        veil_crypto::identity::compute_node_id(&public_key[..public_key_len])
    );
    assert_eq!(&certificate[6..38], &node_id);

    unsafe {
        veil_sovereign_signer_close(signer);
        veil_free_buf(certificate_ptr, certificate_len);
        veil_free_buf(bundle_ptr, bundle_len);
    }
}

// (validate accept/garbage/null are covered by the `phase647_h8_*` zeroize
// tests above; the non-zeroize `veil_validate_bip39_phrase` was removed in
// the explicit-length ABI migration.)

#[test]
fn epic489_8_restore_writes_identity_files() {
    // End-to-end: valid phrase + tempdir → produces signed identity
    // document + instance file + identity_sk on disk. Uses the zeroize
    // restore variant (explicit-length ABI; the phrase buffer is wiped).
    let dir = tempfile::tempdir().expect("tempdir");
    let phrase = fresh_phrase();
    let mut pbuf = phrase.as_bytes().to_vec();
    let pbuf_len = pbuf.len();
    let dir_s = dir.path().to_str().unwrap();
    let label = "test-device";
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_restore_identity_from_phrase_zeroize(
            pbuf.as_mut_ptr(),
            pbuf_len,
            dir_s.as_ptr(),
            dir_s.len(),
            label.as_ptr(),
            label.len(),
            &mut err,
        )
    };
    if rc != VEIL_OK {
        let detail = unsafe { CStr::from_ptr(err).to_string_lossy().into_owned() };
        unsafe {
            veil_free_string(err);
        }
        panic!("restore failed: {detail}");
    }
    assert!(
        dir.path().join("identity_document.bin").exists(),
        "identity_document.bin must be written"
    );
}

#[test]
fn epic489_8_restore_same_phrase_yields_same_node_id() {
    // Critical: BIP-39 → master_seed → master_pk → node_id is
    // DETERMINISTIC. Restoring on Device A and Device B from the
    // same phrase MUST give the same node_id (that's the whole
    // point of identity recovery). Each zeroize call wipes its buffer,
    // so we materialize a fresh phrase buffer per device.
    let phrase = fresh_phrase();
    let label = "dev";

    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_a_s = dir_a.path().to_str().unwrap();
    let dir_b_s = dir_b.path().to_str().unwrap();
    let mut err: *mut c_char = ptr::null_mut();

    let mut pbuf_a = phrase.as_bytes().to_vec();
    let pbuf_a_len = pbuf_a.len();
    let rc_a = unsafe {
        veil_restore_identity_from_phrase_zeroize(
            pbuf_a.as_mut_ptr(),
            pbuf_a_len,
            dir_a_s.as_ptr(),
            dir_a_s.len(),
            label.as_ptr(),
            label.len(),
            &mut err,
        )
    };
    assert_eq!(rc_a, VEIL_OK);
    let mut pbuf_b = phrase.as_bytes().to_vec();
    let pbuf_b_len = pbuf_b.len();
    let rc_b = unsafe {
        veil_restore_identity_from_phrase_zeroize(
            pbuf_b.as_mut_ptr(),
            pbuf_b_len,
            dir_b_s.as_ptr(),
            dir_b_s.len(),
            label.as_ptr(),
            label.len(),
            &mut err,
        )
    };
    assert_eq!(rc_b, VEIL_OK);

    // Both files start with the same node_id field (first 32 bytes
    // after magic "ID" + version + master_algo). We just
    // byte-compare the node_id range, not decode the full document.
    let bytes_a = std::fs::read(dir_a.path().join("identity_document.bin")).unwrap();
    let bytes_b = std::fs::read(dir_b.path().join("identity_document.bin")).unwrap();
    // Magic "ID" (2) + version (1) + master_algo (1) = 4 byte prefix
    // before node_id.
    assert_eq!(
        &bytes_a[4..36],
        &bytes_b[4..36],
        "same phrase MUST produce same node_id (BIP-39 deterministic)"
    );
}

// ── Wake-HMAC put + replica-lookup FFI (Epic 489.10 slice 4.3.4) ──

/// `veil_mailbox_put_with_wake_hmac` must exist with the full arg
/// set (incl. the wake bytes) and reject a NULL handle up-front with
/// `VEIL_ERR_INVALID_ARG` — i.e. the wake-arg slot is wired through
/// without needing a live daemon. Compile-time presence of the symbol
/// with this exact signature is itself part of what we're asserting.
#[test]
fn mailbox_put_with_wake_hmac_rejects_null_handle() {
    let id = [7u8; 32];
    let wake = [0xABu8; 16];
    let mut err: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_mailbox_put_with_wake_hmac(
            ptr::null_mut(), // handle
            id.as_ptr(),     // receiver_id
            id.as_ptr(),     // content_id
            id.as_ptr(),     // sender_id
            ptr::null(),     // blob
            0,
            ptr::null(), // push_envelope
            0,
            ptr::null(), // capability_token
            0,
            wake.as_ptr(), // wake_hmac_envelope
            wake.len(),
            ptr::null_mut(), // out_evicted
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe { veil_free_string(err) };
}

/// The legacy `veil_mailbox_put` / `_with_capability` exports must
/// keep their original ABI — same arg arity, same NULL-handle
/// rejection. (A signature drift would fail to compile here.)
#[test]
fn legacy_mailbox_put_exports_keep_abi() {
    let id = [5u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    let rc1 = unsafe {
        veil_mailbox_put(
            ptr::null_mut(),
            id.as_ptr(),
            id.as_ptr(),
            id.as_ptr(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null_mut(),
            &mut err,
        )
    };
    assert_eq!(rc1, VEIL_ERR_INVALID_ARG);
    unsafe { veil_free_string(err) };
    err = ptr::null_mut();
    let rc2 = unsafe {
        veil_mailbox_put_with_capability(
            ptr::null_mut(),
            id.as_ptr(),
            id.as_ptr(),
            id.as_ptr(),
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null_mut(),
            &mut err,
        )
    };
    assert_eq!(rc2, VEIL_ERR_INVALID_ARG);
    unsafe { veil_free_string(err) };
}

/// `veil_lookup_rendezvous_replicas` must reject NULL out-params
/// up-front and leave them in the documented empty/failure state.
#[test]
fn lookup_rendezvous_replicas_rejects_null_out_params() {
    let id = [9u8; 32];
    let mut err: *mut c_char = ptr::null_mut();
    // NULL handle → INVALID_ARG (null_check! fires before any deref).
    let rc = unsafe {
        veil_lookup_rendezvous_replicas(
            ptr::null_mut(),
            id.as_ptr(),
            0,
            ptr::null_mut(), // out_buf
            ptr::null_mut(), // out_len
            &mut err,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert!(!err.is_null());
    unsafe { veil_free_string(err) };
}

/// `veil_free_replica_buf(NULL, _)` is a documented no-op.
#[test]
fn free_replica_buf_null_is_noop() {
    unsafe {
        veil_free_replica_buf(ptr::null_mut(), 0);
        veil_free_replica_buf(ptr::null_mut(), 9999);
    }
}

/// Independent parser for the replica wire layout documented on
/// `veil_lookup_rendezvous_replicas` — decodes back to
/// `(relay_node_id, valid_until, push, cap, wake)` tuples WITHOUT
/// reusing the serializer, so a layout change in either direction
/// fails the round-trip.
#[allow(clippy::type_complexity)]
fn parse_replica_buf(buf: &[u8]) -> Vec<([u8; 32], u64, Vec<u8>, Vec<u8>, Vec<u8>, u8, Vec<u8>)> {
    let mut off = 0usize;
    let take = |buf: &[u8], off: &mut usize, n: usize| -> Vec<u8> {
        let out = buf[*off..*off + n].to_vec();
        *off += n;
        out
    };
    let count = u32::from_le_bytes(take(buf, &mut off, 4).try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut rid = [0u8; 32];
        rid.copy_from_slice(&take(buf, &mut off, 32));
        let valid = u64::from_le_bytes(take(buf, &mut off, 8).try_into().unwrap());
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(3);
        for _ in 0..3 {
            let len = u16::from_le_bytes(take(buf, &mut off, 2).try_into().unwrap()) as usize;
            blobs.push(take(buf, &mut off, len));
        }
        let wake = blobs.pop().unwrap();
        let cap = blobs.pop().unwrap();
        let push = blobs.pop().unwrap();
        // v5 KEM trailer: algo byte + u16-len-prefixed pubkey.
        let kem_algo = take(buf, &mut off, 1)[0];
        let kem_len = u16::from_le_bytes(take(buf, &mut off, 2).try_into().unwrap()) as usize;
        let kem_pk = take(buf, &mut off, kem_len);
        out.push((rid, valid, push, cap, wake, kem_algo, kem_pk));
    }
    assert_eq!(off, buf.len(), "no trailing bytes in replica buffer");
    out
}

#[test]
fn serialize_replica_buf_roundtrips_layout() {
    let replicas = vec![
        veilclient::RendezvousReplicaInfo {
            relay_node_id: [0x11; 32],
            valid_until_unix: 1_700_000_000,
            push_envelope: vec![1, 2, 3, 4, 5],
            capability_token: vec![9, 8, 7],
            wake_hmac_envelope: vec![0xAA, 0xBB],
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: vec![0xCC, 0xDD, 0xEE],
        },
        // Second entry exercises empty blobs (all len-prefixes 0, incl. KEM).
        veilclient::RendezvousReplicaInfo {
            relay_node_id: [0x22; 32],
            valid_until_unix: 0,
            push_envelope: vec![],
            capability_token: vec![],
            wake_hmac_envelope: vec![],
            rendezvous_kem_algo: 0,
            rendezvous_kem_pk: vec![],
        },
    ];
    let buf = serialize_replica_buf(&replicas);
    // count(4) + entry0 (32+8 + (2+5)+(2+3)+(2+2) + 1+(2+3))
    //          + entry1 (32+8 + 2+2+2 + 1+2)
    let expected_len = 4 + (32 + 8 + 7 + 5 + 4 + 1 + 5) + (32 + 8 + 2 + 2 + 2 + 1 + 2);
    assert_eq!(buf.len(), expected_len, "exact serialized length");

    let parsed = parse_replica_buf(&buf);
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].0, [0x11; 32]);
    assert_eq!(parsed[0].1, 1_700_000_000);
    assert_eq!(parsed[0].2, vec![1, 2, 3, 4, 5]);
    assert_eq!(parsed[0].3, vec![9, 8, 7]);
    assert_eq!(parsed[0].4, vec![0xAA, 0xBB]);
    assert_eq!(parsed[0].5, 0);
    assert_eq!(parsed[0].6, vec![0xCC, 0xDD, 0xEE]);
    assert_eq!(parsed[1].0, [0x22; 32]);
    assert_eq!(parsed[1].1, 0);
    assert!(parsed[1].2.is_empty());
    assert!(parsed[1].3.is_empty());
    assert!(parsed[1].4.is_empty());
    assert_eq!(parsed[1].5, 0);
    assert!(parsed[1].6.is_empty());
}

#[test]
fn serialize_replica_buf_empty_is_count_header_only() {
    let buf = serialize_replica_buf(&[]);
    assert_eq!(
        buf,
        vec![0, 0, 0, 0],
        "empty list = u32 count 0, nothing else"
    );
    // And it round-trips back to an empty parse.
    assert!(parse_replica_buf(&buf).is_empty());
}

/// The (ptr, len) the C entry-point leaks must be reconstructable by
/// `veil_free_replica_buf` with no leak/double-free. Mirror the
/// shrink_to_fit + forget + from_raw_parts dance the export performs.
#[test]
fn replica_buf_leak_then_free_roundtrips() {
    let replicas = vec![veilclient::RendezvousReplicaInfo {
        relay_node_id: [0x33; 32],
        valid_until_unix: 42,
        push_envelope: vec![0; 10],
        capability_token: vec![1; 4],
        wake_hmac_envelope: vec![2; 6],
        rendezvous_kem_algo: 0,
        rendezvous_kem_pk: vec![3; 8],
    }];
    let mut buf = serialize_replica_buf(&replicas);
    buf.shrink_to_fit();
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    // Caller would parse here; we just confirm the free path is sound
    // (run under `cargo test` / Miri this proves no double-free / leak).
    unsafe { veil_free_replica_buf(ptr, len) };
}

#[cfg(feature = "node-embedded")]
#[test]
fn ephemeral_service_registration_zeroizes_seed_before_dead_handle_error() {
    let mut seed = [0xA5u8; 32];
    let mut public_key = [0u8; 32];
    let mut error: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_register_ephemeral_onion_service_zeroize(
            ptr::dangling_mut::<VeilHandle>(),
            seed.as_mut_ptr(),
            3,
            public_key.as_mut_ptr(),
            &mut error,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert_eq!(seed, [0u8; 32], "writable caller seed is always scrubbed");
    assert!(!error.is_null());
    unsafe { veil_free_string(error) };
}

#[cfg(feature = "node-embedded")]
#[test]
fn ephemeral_service_registration_rejects_zero_seed_after_scrub() {
    let mut seed = [0u8; 32];
    let mut public_key = [0u8; 32];
    let mut error: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_register_ephemeral_onion_service_zeroize(
            ptr::dangling_mut::<VeilHandle>(),
            seed.as_mut_ptr(),
            3,
            public_key.as_mut_ptr(),
            &mut error,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert_eq!(seed, [0u8; 32]);
    assert!(!error.is_null());
    unsafe { veil_free_string(error) };
}

#[cfg(feature = "node-embedded")]
#[test]
fn provider_slot_registration_rejects_range_after_seed_scrub() {
    let mut seed = [0x5Au8; 32];
    let mut public_key = [0u8; 32];
    let mut error: *mut c_char = ptr::null_mut();
    let rc = unsafe {
        veil_register_ephemeral_onion_service_zeroize_v2(
            ptr::dangling_mut::<VeilHandle>(),
            seed.as_mut_ptr(),
            3,
            veil_anonymity::blinded_descriptor::MAX_PROVIDER_SLOTS,
            public_key.as_mut_ptr(),
            &mut error,
        )
    };
    assert_eq!(rc, VEIL_ERR_INVALID_ARG);
    assert_eq!(seed, [0u8; 32], "invalid slot still scrubs caller seed");
    assert!(!error.is_null());
    unsafe { veil_free_string(error) };
}

#[cfg(feature = "node-embedded")]
#[test]
fn publication_time_renewal_survives_witness_loss_but_never_crosses_networks() {
    use std::io::{Read, Write};
    use veil_identity::publication_time::{TIME_QUERY_BYTES, sign_publication_time};
    use veil_proto::identity_document::IdentityDocument;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    let phrase = fresh_phrase();
    let mut secret = phrase.as_bytes().to_vec();
    let mut error = ptr::null_mut();
    let rc = unsafe {
        veil_restore_identity_from_phrase_zeroize(
            secret.as_mut_ptr(),
            secret.len(),
            path.as_ptr(),
            path.len(),
            b"device".as_ptr(),
            6,
            &mut error,
        )
    };
    assert_eq!(rc, VEIL_OK);
    let doc_path = dir.path().join("identity_document.bin");
    let before = std::fs::read(&doc_path).unwrap();
    let doc = IdentityDocument::decode(&before).unwrap();
    let reported = doc.issued_at_unix + 3650 * 86400;
    let scope = [0x48; 32];
    let mut pins = Vec::new();
    let mut workers = Vec::new();
    for i in 1..=3 {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[i; 32]);
        pins.push(serde_json::json!({
            "address": socket.local_addr().unwrap(),
            "public_key": veil_util::hex_str(&key.verifying_key().to_bytes()),
        }));
        // Exactly two reachable endpoints, each serving one challenge.
        if i == 3 {
            continue;
        }
        workers.push(std::thread::spawn(move || {
            let (mut client, _) = socket.accept().unwrap();
            let mut query = [0; TIME_QUERY_BYTES];
            client.read_exact(&mut query).unwrap();
            let reply = sign_publication_time(&query, &scope, &key, reported, 0).unwrap();
            client.write_all(&reply).unwrap();
        }));
    }
    let mut config = serde_json::json!({"scope":veil_util::hex_str(&scope),"witnesses":pins});
    let original = config.to_string();
    let sample =
        unsafe { query_publication_time(original.as_ptr(), original.len(), &mut error) }.unwrap();
    for worker in workers {
        worker.join().unwrap();
    }
    let renew = |config: &str| {
        let mut secret = phrase.as_bytes().to_vec();
        let mut error = ptr::null_mut();
        let status = unsafe {
            veil_reissue_device_delegation_at_publication_time_zeroize(
                ptr::null(),
                0,
                secret.as_mut_ptr(),
                secret.len(),
                path.as_ptr(),
                path.len(),
                config.as_ptr(),
                config.len(),
                &mut error,
            )
        };
        unsafe { veil_free_string(error) };
        assert!(secret.iter().all(|b| *b == 0));
        status
    };
    assert_eq!(renew(&original), VEIL_OK);
    let after = std::fs::read(&doc_path).unwrap();
    let updated = IdentityDocument::decode(&after).unwrap();
    assert_eq!(updated.node_id, doc.node_id);
    assert_eq!(
        updated.identity_keys[0].valid_from_unix,
        doc.identity_keys[0].valid_from_unix
    );
    assert!(updated.issued_at_unix >= reported);
    assert_eq!(
        updated.identity_keys[0].valid_until_unix,
        updated.issued_at_unix + VEIL_DEFAULT_RESTORE_VALIDITY_SECS
    );
    let reused =
        unsafe { query_publication_time(original.as_ptr(), original.len(), &mut error) }.unwrap();
    assert!(std::sync::Arc::ptr_eq(&sample, &reused));
    veil_identity::verify::verify_identity_document_at_publication_time(&updated, &sample).unwrap();
    config["scope"] = serde_json::json!(veil_util::hex_str(&[0x49; 32]));
    assert_eq!(
        renew(&config.to_string()),
        VEIL_ERR_PUBLICATION_TIME_UNAVAILABLE
    );
    config["scope"] = serde_json::json!(veil_util::hex_str(&scope));
    let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
    config["witnesses"][0]["public_key"] =
        serde_json::json!(veil_util::hex_str(&other.verifying_key().to_bytes()));
    assert_eq!(
        renew(&config.to_string()),
        VEIL_ERR_PUBLICATION_TIME_UNAVAILABLE
    );
    assert_eq!(std::fs::read(doc_path).unwrap(), after);
}
