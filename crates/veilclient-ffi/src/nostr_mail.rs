//! Nostr is an untrusted store for already sealed mailbox blobs. Its signature
//! protects the event, never the chat identity. Only mailbox open verifies that.
use std::ffi::{CString, c_char};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use libc::size_t;
use rand_core::{OsRng, RngCore};
use veil_nostr::event::{Event, KIND_APP_DATA, hex_lower, sign, verify};
use veil_nostr::rendezvous::identity_from_seed;
use zeroize::Zeroizing;

const MAX_BLOB: usize = 32768;
const MAX_EVENT: usize = 49152;
const LIFETIME: i64 = 86400;

fn now() -> Option<i64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_secs()
        .try_into()
        .ok()
}

fn tags(label: &[u8], created: i64) -> Option<Vec<Vec<String>>> {
    Some(vec![
        vec!["d".into(), hex_lower(label)],
        vec![
            "expiration".into(),
            created.checked_add(LIFETIME)?.to_string(),
        ],
    ])
}

fn wrap(label: &[u8], blob: &[u8], created: i64) -> Option<Event> {
    if label.len() != 32 || blob.is_empty() || blob.len() > MAX_BLOB {
        return None;
    }
    // Kind 30078 is replaceable per (pubkey, d). Never reuse an author key
    // across deposits, even when two pending messages share a mailbox label.
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.try_fill_bytes(seed.as_mut()).ok()?;
    let key = identity_from_seed(seed.as_ref(), 0);
    Some(sign(
        &key,
        created,
        KIND_APP_DATA,
        tags(label, created)?,
        &STANDARD.encode(blob),
    ))
}

fn open(label: &[u8], raw: &[u8], clock: i64) -> Option<String> {
    if label.len() != 32 || raw.len() > MAX_EVENT {
        return None;
    }
    let event: Event = serde_json::from_slice(raw).ok()?;
    if event.kind != KIND_APP_DATA
        || event.created_at > clock.saturating_add(120)
        || event.created_at <= clock.saturating_sub(LIFETIME)
        || event.tags != tags(label, event.created_at)?
        || event.content.is_empty()
        || event.content.len() > MAX_BLOB.div_ceil(3) * 4
        || STANDARD.decode(&event.content).ok()?.len() > MAX_BLOB
        || verify(&event).is_err()
    {
        return None;
    }
    Some(event.content)
}

fn owned(value: Option<String>) -> *mut c_char {
    value
        .and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

/// Sign one pre-encrypted blob as a short-lived Nostr event with a fresh
/// author. Return JSON or NULL. Release the result with veil_free_string.
/// # Safety
/// label must point to 32 readable public routing bytes and blob to len bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_nostr_mail_event(
    label: *const u8,
    blob: *const u8,
    len: size_t,
) -> *mut c_char {
    if label.is_null() || blob.is_null() || len == 0 || len > MAX_BLOB {
        return std::ptr::null_mut();
    }
    let (label, blob) = unsafe {
        (
            std::slice::from_raw_parts(label, 32),
            std::slice::from_raw_parts(blob, len),
        )
    };
    owned(
        now()
            .and_then(|t| wrap(label, blob, t))
            .and_then(|event| serde_json::to_string(&event).ok()),
    )
}

/// Check the signature, routing label, expiry and bounds. Return base64 sealed
/// bytes or NULL. The recipient MUST authenticate the inner envelope separately.
/// Release the result with veil_free_string.
/// # Safety
/// label must point to 32 readable public routing bytes and json to len bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_nostr_mail_verify(
    label: *const u8,
    json: *const u8,
    len: size_t,
) -> *mut c_char {
    if label.is_null() || json.is_null() || len == 0 || len > MAX_EVENT {
        return std::ptr::null_mut();
    }
    let (label, raw) = unsafe {
        (
            std::slice::from_raw_parts(label, 32),
            std::slice::from_raw_parts(json, len),
        )
    };
    owned(now().and_then(|t| open(label, raw, t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_signed_events_are_distinct_and_expire_locally() {
        let label = [3; 32];
        let blob = vec![42; MAX_BLOB];
        let t = 1900000000;
        let mut event = wrap(&label, &blob, t).unwrap();
        let other = wrap(&label, &blob, t).unwrap();
        assert_ne!(event.pubkey, other.pubkey);
        let wire = serde_json::to_vec(&event).unwrap();
        assert_eq!(
            open(&label, &wire, t + LIFETIME - 1),
            Some(STANDARD.encode(&blob))
        );
        assert!(open(&label, &wire, t + LIFETIME).is_none());
        assert!(open(&label, &wire, t - 121).is_none());
        assert!(open(&[4; 32], &wire, t).is_none());
        assert!(wrap(&label, &vec![0; MAX_BLOB + 1], t).is_none());
        assert!(wrap(&label, &[], t).is_none());
        event.content = STANDARD.encode([1, 2, 3]);
        assert!(open(&label, &serde_json::to_vec(&event).unwrap(), t).is_none());
    }
}
