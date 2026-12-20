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
    // A public, signed index for subdividing a saturated timestamp.
    // Use two independent bytes already visible in the disposable author.
    let mut fields = tags(label, created)?;
    fields.push(vec![
        "b".into(),
        hex_lower(&key.verifying_key().to_bytes()[..1]),
    ]);
    fields.push(vec![
        "c".into(),
        hex_lower(&key.verifying_key().to_bytes()[1..2]),
    ]);
    Some(sign(
        &key,
        created,
        KIND_APP_DATA,
        fields,
        &STANDARD.encode(blob),
    ))
}

fn open(label: &[u8], raw: &[u8], clock: i64) -> Option<String> {
    if label.len() != 32 || raw.len() > MAX_EVENT {
        return None;
    }
    let event: Event = serde_json::from_slice(raw).ok()?;
    let mut expected = tags(label, event.created_at)?;
    // Read existing events without the index until their normal expiry.
    if event.tags.len() > expected.len() {
        expected.push(vec!["b".into(), event.pubkey.get(..2)?.to_owned()]);
    }
    if event.tags.len() > expected.len() {
        expected.push(vec!["c".into(), event.pubkey.get(2..4)?.to_owned()]);
    }
    if event.kind != KIND_APP_DATA
        || event.created_at > clock.saturating_add(120)
        || event.created_at <= clock.saturating_sub(LIFETIME)
        || event.tags != expected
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

/// Refresh hint in seconds, or zero when no usable window remains.
/// This is not a permission to encrypt, deliver, or accept a message.
///
/// # Safety
/// peer must point to 32 readable bytes and data to len readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_nostr_mail_checkpoint_lifetime(
    peer: *const u8,
    data: *const u8,
    len: size_t,
) -> u64 {
    if peer.is_null() || data.is_null() || len == 0 || len > 131072 {
        return 0;
    }
    let peer = unsafe { *peer.cast::<[u8; 32]>() };
    let raw = unsafe { std::slice::from_raw_parts(data, len) };
    veil_node_runtime::mlkem_cert_store::MlKemCertStore::offline_snapshot_lifetime(peer, raw)
        .unwrap_or(0)
}

/// Transfer public mailbox candidates to/from the host's encrypted profile.
/// Returns bytes written on export, 1 on successful import, 0 on failure.
/// Import with zero length clears the candidate set for the contact.
///
/// # Safety
/// The handle must be live, peer readable for 32 bytes and buffer readable
/// on import or writable on export for len bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_nostr_mail_checkpoint(
    handle: *mut crate::VeilHandle,
    peer: *const u8,
    buffer: *mut u8,
    len: size_t,
    restore: u8,
) -> size_t {
    if peer.is_null() || buffer.is_null() || len > 131072 {
        return 0;
    }
    let Some(live) = crate::HandleTable::get(crate::handle_table(), handle as usize) else {
        return 0;
    };
    let Ok(services) = crate::embedded_services_for_bundle(&live.bundle) else {
        return 0;
    };
    let peer = unsafe { *peer.cast::<[u8; 32]>() };
    let store = &services.identity.peer_mlkem_cert_store;
    if restore == 1 {
        let raw = unsafe { std::slice::from_raw_parts(buffer, len) };
        return usize::from(store.restore_offline_candidates(peer, raw).is_some());
    }
    if restore != 0 {
        return 0;
    }
    let key = veil_proto::instance_registry::InstanceRegistry::dht_key(&peer);
    let Some(raw) = services
        .dht
        .get_local(&key)
        .and_then(|r| store.offline_snapshot(&peer, &r))
    else {
        return 0;
    };
    if raw.len() > len {
        return 0;
    }
    unsafe { std::ptr::copy_nonoverlapping(raw.as_ptr(), buffer, raw.len()) };
    raw.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexed_and_legacy_events_share_the_same_mailbox() {
        let label = [3; 32];
        let t = 1900000000;
        let indexed = wrap(&label, b"mail", t).unwrap();
        assert_eq!(indexed.tags[2], ["b", &indexed.pubkey[..2]]);
        assert_eq!(indexed.tags[3], ["c", &indexed.pubkey[2..4]]);
        let key = identity_from_seed(&[7; 32], 0);
        let mut fields = tags(&label, t).unwrap();
        let event = |fields| {
            let signed = sign(&key, t, KIND_APP_DATA, fields, &STANDARD.encode(b"mail"));
            serde_json::to_vec(&signed).unwrap()
        };
        assert!(open(&label, &event(fields.clone()), t).is_some());
        let author = key.verifying_key().to_bytes();
        fields.push(vec!["b".into(), hex_lower(&author[..1])]);
        assert!(open(&label, &event(fields.clone()), t).is_some());
        fields.push(vec!["c".into(), hex_lower(&[author[1] ^ 1])]);
        assert!(open(&label, &event(fields.clone()), t).is_none());
        fields.pop();
        fields[2][1] = "invalid".into();
        assert!(open(&label, &event(fields), t).is_none());
    }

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
