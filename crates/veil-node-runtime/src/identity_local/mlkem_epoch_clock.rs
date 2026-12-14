//! Device-local ML-KEM rotation when there is no publication-time source.
//! The first checkpoint preserves the old epoch. From then on only elapsed
//! time can advance it, including across a same-boot process restart.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use veil_util::boot_clock::{self, BootClockSample};
use zeroize::Zeroizing;

use super::mlkem_dk::{SelectedEpoch, rotation_epoch};

const STATE: &str = "mlkem-epoch-v1";
const PROPOSAL: &str = "mlkem-epoch-v1-proposal";
const HOST: &str = "mlkem-epoch-v1-host";
const DOMAIN: &str = "veil/local ML-KEM epoch checkpoint/v1";
const MAGIC: &[u8; 4] = b"VME1";
const FIRST_ROTATION: &[u8; 4] = b"VMI1";
const FIELDS_LEN: usize = 4 + 8 * 4 + 16;
const RECORD_LEN: usize = FIELDS_LEN + 32;
const CHECKPOINT_INTERVAL: u64 = 3600;
// In xVeil each vault commit occupies a padded append-only bucket. A boot
// anchor still accounts for elapsed time across same-OS-boot app restarts.
const HOST_CHECKPOINT_INTERVAL: u64 = 12 * 3600;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Record {
    follows_initial: bool,
    epoch: u64,
    elapsed_secs: u64,
    period_secs: u64,
    boot: [u8; 16],
    uptime_secs: u64,
}

impl Record {
    fn new(epoch: u64, elapsed_secs: u64, period_secs: u64, boot: Option<BootClockSample>) -> Self {
        Self {
            follows_initial: false,
            epoch,
            elapsed_secs,
            period_secs,
            boot: boot.map_or([0; 16], |sample| sample.marker),
            uptime_secs: boot.map_or(0, |sample| sample.uptime.as_secs()),
        }
    }

    fn elapsed_at(self, boot: Option<BootClockSample>) -> u64 {
        let same_boot_elapsed = boot
            .filter(|sample| self.boot == sample.marker && self.boot != [0; 16])
            .and_then(|sample| sample.uptime.as_secs().checked_sub(self.uptime_secs))
            .unwrap_or(0);
        self.elapsed_secs.saturating_add(same_boot_elapsed)
    }

    fn selected(self, elapsed_secs: u64) -> SelectedEpoch {
        let mut selected = SelectedEpoch::new(
            self.epoch,
            Duration::from_secs(self.period_secs.saturating_sub(elapsed_secs)),
        );
        selected.follows_initial = self.follows_initial;
        selected
    }

    fn encode(self, key: &[u8; 32]) -> [u8; RECORD_LEN] {
        let mut bytes = [0; RECORD_LEN];
        bytes[..4].copy_from_slice(if self.follows_initial {
            FIRST_ROTATION
        } else {
            MAGIC
        });
        for (index, value) in [
            self.epoch,
            self.elapsed_secs,
            self.period_secs,
            self.uptime_secs,
        ]
        .into_iter()
        .enumerate()
        {
            let start = 4 + index * 8;
            bytes[start..start + 8].copy_from_slice(&value.to_be_bytes());
        }
        bytes[36..FIELDS_LEN].copy_from_slice(&self.boot);
        let tag = blake3::keyed_hash(key, &bytes[..FIELDS_LEN]);
        bytes[FIELDS_LEN..].copy_from_slice(tag.as_bytes());
        bytes
    }

    fn decode(bytes: &[u8; RECORD_LEN], key: &[u8; 32]) -> io::Result<Self> {
        let tag = blake3::keyed_hash(key, &bytes[..FIELDS_LEN]);
        let follows_initial = &bytes[..4] == FIRST_ROTATION;
        if (!follows_initial && &bytes[..4] != MAGIC)
            || tag != blake3::Hash::from_bytes(bytes[FIELDS_LEN..].try_into().unwrap())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mailbox epoch checkpoint",
            ));
        }
        let read = |offset| u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let record = Self {
            follows_initial,
            epoch: read(4),
            elapsed_secs: read(12),
            period_secs: read(20),
            uptime_secs: read(28),
            boot: bytes[36..FIELDS_LEN].try_into().unwrap(),
        };
        if record.period_secs == 0 || record.elapsed_secs > record.period_secs {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mailbox epoch duration",
            ));
        }
        Ok(record)
    }
}

pub(crate) struct EpochStore {
    dir: PathBuf,
    key: Zeroizing<[u8; 32]>,
    host: bool,
}

impl EpochStore {
    pub(crate) fn open(dir: &Path) -> io::Result<Self> {
        let seed = veil_identity::sovereign_flow::load_identity_sk(dir)?;
        Ok(Self {
            dir: dir.to_owned(),
            key: Zeroizing::new(blake3::derive_key(DOMAIN, seed.as_array())),
            host: dir.join(HOST).exists(),
        })
    }

    fn confirmed_store(&self) -> Self {
        Self {
            dir: self.dir.clone(),
            key: Zeroizing::new(blake3::derive_key(
                "veil/confirmed ML-KEM epoch checkpoint/v1",
                self.key.as_ref(),
            )),
            host: self.dir.join("mlkem-confirmed-v1-host").exists(),
        }
    }

    /// Distinct authentication domain and files. A prior local-clock
    /// checkpoint cannot turn into a confirmed rotation by changing modes.
    pub(super) fn confirmed(
        &self,
        period: u64,
        witnessed: Option<u64>,
        allow_initial: bool,
    ) -> io::Result<Option<SelectedEpoch>> {
        const SAVED: &str = "mlkem-confirmed-v1";
        const PENDING: &str = "mlkem-confirmed-v1-proposal";
        let store = self.confirmed_store();
        let _lock = store.lock()?;
        let prior = store.read(SAVED)?;
        let boot = store.boot_sample();
        let fallback = prior
            .filter(|r| r.period_secs == period)
            .map(|r| r.selected(r.elapsed_at(boot)));
        // Restoring a key does not supply a date to certificate verification.
        let Some(now) = witnessed else {
            if allow_initial
                && prior.is_none()
                && store.read(PENDING)?.is_none()
                && (!store.host || store.dir.join("mlkem-confirmed-v1-empty").is_file())
            {
                return Ok(
                    veil_identity::sovereign_flow::initial_mailbox_marker(&store.dir)
                        .map(SelectedEpoch::initial),
                );
            }
            return Ok(fallback);
        };
        let mut candidate = Record::new(rotation_epoch(now, period), now % period, period, boot);
        // Bind the exceptional predecessor to the first acknowledged rotation.
        // Later rotations can only restore their immediate numeric predecessor.
        candidate.follows_initial = prior.is_none()
            && (!store.host || store.dir.join("mlkem-confirmed-v1-empty").is_file())
            && veil_identity::sovereign_flow::initial_mailbox_marker(&store.dir).is_some();
        if let Some(saved) = prior.filter(|r| r.period_secs == period && r.epoch >= candidate.epoch)
        {
            let elapsed = saved.elapsed_at(boot);
            if saved.epoch > candidate.epoch {
                return Ok(fallback);
            }
            return Ok(Some(saved.selected(elapsed.max(candidate.elapsed_secs))));
        }
        let encoded = candidate.encode(&store.key);
        if store.host {
            if store
                .read(PENDING)?
                .is_none_or(|r| r.period_secs != period || r.epoch < candidate.epoch)
            {
                veil_util::atomic_write_owner_only(&self.dir.join(PENDING), &encoded)?;
            }
            return Ok(None);
        }
        veil_util::atomic_write_owner_only(&self.dir.join(SAVED), &encoded)?;
        Ok(Some(candidate.selected(candidate.elapsed_secs)))
    }

    fn lock(&self) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.dir.join("mlkem-epoch-v1-lock"))?;
        veil_util::file_lock::try_lock_exclusive(&file)?;
        Ok(file)
    }

    fn read(&self, name: &str) -> io::Result<Option<Record>> {
        let mut file = match File::open(self.dir.join(name)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = [0; RECORD_LEN];
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized mailbox epoch checkpoint",
            ));
        }
        Record::decode(&bytes, &self.key).map(Some)
    }

    /// Host-backed identities may use a proposal only after the host copies
    /// the authenticated bytes back from its durable store.
    fn save(&self, record: Record) -> io::Result<Option<Record>> {
        if self.host {
            // A retry must leave the same candidate available to a slow host.
            if self.read(PROPOSAL)?.is_none_or(|pending| {
                (pending.epoch, pending.elapsed_secs) < (record.epoch, record.elapsed_secs)
                    || pending.period_secs != record.period_secs
            }) {
                veil_util::atomic_write_owner_only(
                    &self.dir.join(PROPOSAL),
                    &record.encode(&self.key),
                )?;
            }
            return Ok(None);
        }
        veil_util::atomic_write_owner_only(&self.dir.join(STATE), &record.encode(&self.key))?;
        Ok(Some(record))
    }

    fn load_or_initialize(
        &self,
        period_secs: u64,
        legacy_unix: u64,
        boot: Option<BootClockSample>,
    ) -> io::Result<Option<Record>> {
        let _lock = self.lock()?;
        match self.read(STATE)? {
            Some(record) => Ok(Some(record)),
            None if self.host && self.read(PROPOSAL)?.is_some() => Ok(None),
            None => {
                if self.host {
                    // One-way migration. Never treat a local checkpoint as
                    // witnessed, nor use the wall calendar to replace a bad MAC.
                    let old = self.confirmed_store();
                    if let Some(prior) = old.read("mlkem-confirmed-v1-import")? {
                        let elapsed = prior.elapsed_at(old.boot_sample()).min(prior.period_secs);
                        let mut record = Record::new(prior.epoch, elapsed, prior.period_secs, boot);
                        record.follows_initial = prior.follows_initial;
                        return self.save(record);
                    }
                }
                let mut record = Record::new(
                    rotation_epoch(legacy_unix, period_secs),
                    legacy_unix % period_secs,
                    period_secs,
                    boot,
                );
                record.follows_initial = self.host
                    && veil_identity::sovereign_flow::initial_mailbox_marker(&self.dir).is_some();
                self.save(record)
            }
        }
    }

    fn advance(&self, known: Record, next: Record) -> io::Result<Option<Record>> {
        let _lock = self.lock()?;
        match self.read(STATE)? {
            Some(saved) if saved == known => self.save(next),
            Some(saved)
                if (saved.epoch, saved.elapsed_secs) >= (known.epoch, known.elapsed_secs) =>
            {
                Ok(Some(saved))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mailbox epoch checkpoint went backwards",
            )),
        }
    }

    pub(super) fn select_for_start(&self, period: u64) -> io::Result<Option<SelectedEpoch>> {
        let boot = self.boot_sample();
        Ok(self
            .load_or_initialize(period, veil_util::unix_secs_now_u64(), boot)?
            .map(|record| record.selected(record.elapsed_at(boot))))
    }

    fn boot_sample(&self) -> Option<BootClockSample> {
        let mut sample = boot_clock::sample()?;
        // Store a device-scoped value, not the OS's raw boot identifier.
        let marker = blake3::keyed_hash(&self.key, &sample.marker);
        sample.marker.copy_from_slice(&marker.as_bytes()[..16]);
        Some(sample)
    }
}

pub(crate) struct EpochClock {
    record: Record,
    elapsed_at_load: u64,
    loaded_at: Instant,
    sleep_at_load: Option<Duration>,
}

impl EpochClock {
    pub(crate) fn load(
        store: &EpochStore,
        period: u64,
        legacy_unix: u64,
    ) -> io::Result<Option<Self>> {
        let boot = store.boot_sample();
        Ok(store
            .load_or_initialize(period, legacy_unix, boot)?
            .map(|record| Self::resume(record, boot)))
    }

    fn resume(record: Record, boot: Option<BootClockSample>) -> Self {
        Self {
            record,
            elapsed_at_load: record.elapsed_at(boot),
            loaded_at: Instant::now(),
            sleep_at_load: veil_util::suspend_clock::sample()
                .map(|sample| sample.including_suspend),
        }
    }

    pub(crate) fn poll(&mut self, store: &EpochStore, period: u64) -> io::Result<SelectedEpoch> {
        let elapsed = self
            .sleep_at_load
            .and_then(|start| {
                veil_util::suspend_clock::sample()?
                    .including_suspend
                    .checked_sub(start)
            })
            .unwrap_or_else(|| self.loaded_at.elapsed());
        let elapsed_secs = self.elapsed_at_load.saturating_add(elapsed.as_secs());
        let boot = store.boot_sample();
        let checkpoint_interval = if store.host {
            HOST_CHECKPOINT_INTERVAL
        } else {
            CHECKPOINT_INTERVAL
        };

        let next = if elapsed_secs >= period {
            let epoch = self
                .record
                .epoch
                .checked_add(1)
                .ok_or_else(|| io::Error::other("mailbox epoch exhausted"))?;
            Some(Record::new(epoch, 0, period, boot))
        } else if elapsed_secs.saturating_sub(self.record.elapsed_secs) >= checkpoint_interval
            || self.record.period_secs != period
            || boot.is_some_and(|sample| sample.marker != self.record.boot)
        {
            Some(Record {
                follows_initial: self.record.follows_initial,
                ..Record::new(self.record.epoch, elapsed_secs, period, boot)
            })
        } else {
            None
        };
        if let Some(record) = next
            && let Some(saved) = store.advance(self.record, record)?
        {
            *self = Self::resume(saved, boot);
            return Ok(saved.selected(self.elapsed_at_load));
        }
        Ok(self.record.selected(elapsed_secs))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERIOD: u64 = 8 * 86_400;

    fn boot(marker: u8, uptime_secs: u64) -> BootClockSample {
        BootClockSample {
            marker: [marker; 16],
            uptime: Duration::from_secs(uptime_secs),
        }
    }

    fn store(dir: &Path, host: bool) -> EpochStore {
        EpochStore {
            dir: dir.to_owned(),
            key: Zeroizing::new([7; 32]),
            host,
        }
    }

    #[test]
    fn elapsed_clock_imports_authenticated_epoch_only_after_host_ack() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), true);
        let mut prior = Record::new(17, 33, PERIOD, None);
        prior.follows_initial = true;
        let path = dir.path().join("mlkem-confirmed-v1-import");
        std::fs::write(&path, prior.encode(&store.key)).unwrap();
        let load = || store.load_or_initialize(PERIOD, 999 * PERIOD, None);
        assert!(load().is_err());
        assert!(!dir.path().join(PROPOSAL).exists());
        std::fs::write(&path, prior.encode(&store.confirmed_store().key)).unwrap();
        assert!(load().unwrap().is_none());
        assert!(load().unwrap().is_none());
        std::fs::rename(dir.path().join(PROPOSAL), dir.path().join(STATE)).unwrap();
        let restored = load().unwrap().unwrap();
        assert!(restored == prior);
        assert!(store.confirmed(PERIOD, None, false).unwrap().is_none());
    }

    #[test]
    fn confirmed_epoch_cannot_be_forged_by_a_local_calendar_or_pending_host_write() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), false);
        store
            .load_or_initialize(PERIOD, 999 * PERIOD, None)
            .unwrap();
        assert!(store.confirmed(PERIOD, None, true).unwrap().is_none());
        let t = 7 * PERIOD + 1;
        assert_eq!(
            store
                .confirmed(PERIOD, Some(t), true)
                .unwrap()
                .unwrap()
                .epoch,
            7
        );
        assert_eq!(
            store.confirmed(PERIOD, None, true).unwrap().unwrap().epoch,
            7
        );
        assert_eq!(
            store
                .confirmed(PERIOD, Some(t - PERIOD), true)
                .unwrap()
                .unwrap()
                .epoch,
            7
        );
        assert!(store.confirmed(PERIOD * 2, None, true).unwrap().is_none());
        let p = dir.path();
        std::fs::write(p.join("mlkem-confirmed-v1-host"), []).unwrap();
        assert!(
            store
                .confirmed(PERIOD, Some(t + PERIOD), true)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.confirmed(PERIOD, None, true).unwrap().unwrap().epoch,
            7
        );
        std::fs::copy(
            p.join("mlkem-confirmed-v1-proposal"),
            p.join("mlkem-confirmed-v1"),
        )
        .unwrap();
        assert_eq!(
            store.confirmed(PERIOD, None, true).unwrap().unwrap().epoch,
            8
        );
        std::fs::copy(p.join(STATE), p.join("mlkem-confirmed-v1")).unwrap();
        assert!(store.confirmed(PERIOD, None, true).is_err());
    }

    #[test]
    fn saved_epoch_ignores_clock_changes_and_bounds_restart_credit() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), false);
        let original_wall = 1_800_000_000;
        let initial = store
            .load_or_initialize(PERIOD, original_wall, Some(boot(1, 200)))
            .unwrap()
            .unwrap();
        let year = 365 * 86_400;
        for offset in [120, 3_600, 86_400, year, 10 * year]
            .into_iter()
            .flat_map(|offset| [-offset, offset])
        {
            for sample in [Some(boot(1, 260)), Some(boot(2, 600)), None] {
                let restarted = store
                    .load_or_initialize(
                        PERIOD,
                        original_wall.checked_add_signed(offset).unwrap(),
                        sample,
                    )
                    .unwrap()
                    .unwrap();
                assert_eq!(restarted.epoch, initial.epoch);
                let credit = if sample == Some(boot(1, 260)) { 60 } else { 0 };
                assert_eq!(restarted.elapsed_at(sample), initial.elapsed_secs + credit);
            }
        }
    }

    #[test]
    fn host_proposal_is_not_active_until_acknowledged_and_recovers_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), true);
        let local = 1_800_000_000;
        assert!(
            store
                .load_or_initialize(PERIOD, local, Some(boot(1, 50)))
                .unwrap()
                .is_none()
        );
        let initial = store.read(PROPOSAL).unwrap().unwrap();
        assert!(
            store
                .load_or_initialize(PERIOD, local + 315_360_000, Some(boot(1, 51)))
                .unwrap()
                .is_none()
        );
        assert_eq!(store.read(PROPOSAL).unwrap().unwrap().epoch, initial.epoch);

        veil_util::atomic_write_owner_only(&dir.path().join(STATE), &initial.encode(&store.key))
            .unwrap();
        assert_eq!(
            store
                .load_or_initialize(PERIOD, local, None)
                .unwrap()
                .unwrap()
                .epoch,
            initial.epoch
        );
        let next = Record::new(initial.epoch + 1, 0, PERIOD, Some(boot(1, 300)));
        assert!(store.advance(initial, next).unwrap().is_none());
        assert_eq!(store.read(STATE).unwrap().unwrap().epoch, initial.epoch);
        let saved = store.read(PROPOSAL).unwrap().unwrap();
        veil_util::atomic_write_owner_only(&dir.path().join(STATE), &saved.encode(&store.key))
            .unwrap();
        assert_eq!(
            store.advance(initial, next).unwrap().unwrap().epoch,
            next.epoch
        );
        let reopened = store.select_for_start(PERIOD).unwrap().unwrap();
        assert_eq!(reopened.epoch, next.epoch);
    }

    #[test]
    fn a_checkpoint_from_a_different_device_or_altered_on_disk_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path(), false);
        let path = dir.path().join(STATE);
        let record = Record::new(9, 0, PERIOD, None);
        let different_device = record.encode(&[8; 32]);
        let mut modified = record.encode(&store.key);
        modified[11] ^= 0x80;
        for bytes in [different_device, modified] {
            veil_util::atomic_write_owner_only(&path, &bytes).unwrap();
            assert_eq!(
                store.select_for_start(PERIOD).err().unwrap().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }
}
