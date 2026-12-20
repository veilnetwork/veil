//! Optional daemon-only Mainline cache. The embedded runtime owns no files.
//! Keep these UDP contacts separate from authenticated Veil peers.
use std::{
    io::{self, Read},
    net::SocketAddr,
    path::PathBuf,
};
use veil_mainline::contacts::Contacts;

/// Per-handle exchange with an embedded host's encrypted store.
/// Only the first discovery task accepts imported rows. Later restarts use
/// the latest in-memory observations from this same node.
#[derive(Clone, Default)]
pub struct MainlineSnapshot(std::sync::Arc<std::sync::Mutex<SnapshotState>>);

#[derive(Default)]
struct SnapshotState {
    started: bool,
    rows: Vec<(SocketAddr, u64)>,
}

impl MainlineSnapshot {
    pub fn restore(&self, bytes: &[u8]) -> bool {
        if bytes.len() > 8192 {
            return false;
        }
        let Ok(rows) = serde_json::from_slice::<Vec<(SocketAddr, u64)>>(bytes) else {
            return false;
        };
        let Ok(mut state) = self.0.lock() else {
            return false;
        };
        if state.started {
            return false;
        }
        state.rows = Contacts::restore(&rows, veil_util::unix_secs_now_u64()).snapshot();
        true
    }

    pub fn export(&self) -> Option<String> {
        let state = self.0.lock().ok()?;
        if state.rows.is_empty() {
            return None;
        }
        serde_json::to_string(&state.rows).ok()
    }

    pub(super) fn begin(&self) -> Contacts {
        let Ok(mut state) = self.0.lock() else {
            return Contacts::default();
        };
        state.started = true;
        Contacts::restore(&state.rows, veil_util::unix_secs_now_u64())
    }

    pub(super) fn update(&self, contacts: &Contacts) {
        let rows = contacts.snapshot();
        if !rows.is_empty()
            && let Ok(mut state) = self.0.lock()
        {
            state.rows = rows
        }
    }
}

/// A silent pass can still rotate failed contacts behind untried ones.
/// Keep the original timestamps and never replace the last copy with an empty set.
pub(super) fn checkpoint(
    previous: &[(SocketAddr, u64)],
    contacts: &Contacts,
    host: Option<&MainlineSnapshot>,
) -> Option<Vec<(SocketAddr, u64)>> {
    let rows = contacts.snapshot();
    if rows.is_empty() || rows == previous {
        return None;
    }
    if let Some(snapshot) = host {
        snapshot.update(contacts);
    }
    Some(rows)
}

pub(super) struct Cache {
    path: PathBuf,
    key: [u8; 32],
}

impl Cache {
    pub(super) fn open(mut path: PathBuf) -> Option<Self> {
        let root = path.parent()?;
        let key = veil_bootstrap::load_or_generate_cache_hmac_key(root).ok()?;
        let key = blake3::derive_key("veil.mainline.contacts.v1", &key);
        path.as_mut_os_string().push(".mainline-v1");
        Some(Self { path, key })
    }

    pub(super) fn load(&self) -> Option<Contacts> {
        const MAX: u64 = 8192;
        let meta = std::fs::symlink_metadata(&self.path).ok()?;
        if !meta.is_file() || meta.len() > MAX {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&self.path)
            .ok()?
            .take(MAX + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 > MAX {
            return None;
        }
        let (tag, data) = bytes.split_at_checked(32)?;
        let tag = blake3::Hash::from_bytes(tag.try_into().ok()?);
        if blake3::keyed_hash(&self.key, data) != tag {
            return None;
        }
        let rows: Vec<(SocketAddr, u64)> = serde_json::from_slice(data).ok()?;
        Some(Contacts::restore(&rows, veil_util::unix_secs_now_u64()))
    }

    pub(super) fn save(&self, rows: &[(SocketAddr, u64)]) -> io::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let data = serde_json::to_vec(rows)?;
        let mut bytes = blake3::keyed_hash(&self.key, &data).as_bytes().to_vec();
        bytes.extend_from_slice(&data);
        veil_util::atomic_write_owner_only(&self.path, &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_import_is_per_handle_and_closed_after_discovery_starts() {
        let source = MainlineSnapshot::default();
        let other = MainlineSnapshot::default();
        let now = veil_util::unix_secs_now_u64();
        let json = format!(r#"[["11.2.3.4:6881",{now}],["127.0.0.1:99",{now}]]"#);
        assert!(!source.restore(&[0; 8193]));
        assert!(!source.restore(b"broken"));
        assert!(source.restore(json.as_bytes()));
        let worker = source.clone();
        let contacts = worker.begin();
        assert_eq!(contacts.snapshot().len(), 1);
        assert!(!source.restore(b"[]"));
        assert!(other.export().is_none());
        let next = Contacts::restore(&[("11.9.9.9:6881".parse().unwrap(), now)], now);
        worker.update(&next);
        assert!(other.restore(source.export().unwrap().as_bytes()));
        assert_eq!(other.begin().snapshot(), next.snapshot());
    }

    #[test]
    fn restart_preserves_verified_rows_and_ignores_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers");
        let a = Cache::open(path.clone()).unwrap();
        let rows = [(
            "8.8.8.8:6881".parse().unwrap(),
            veil_util::unix_secs_now_u64(),
        )];
        a.save(&rows).unwrap();
        a.save(&[]).unwrap();
        let b = Cache::open(path.clone()).unwrap();
        assert_eq!(b.load().unwrap().snapshot(), rows);
        assert!(!path.exists());
        let mut bytes = std::fs::read(&b.path).unwrap();
        bytes[0] ^= 1;
        std::fs::write(&b.path, bytes).unwrap();
        assert!(b.load().is_none());
        std::fs::write(&b.path, [0; 9000]).unwrap();
        assert!(b.load().is_none());
    }
}

#[cfg(test)]
mod udp_stand;
