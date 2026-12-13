//! A sealed copy of a witnessed interval for the current OS boot only.

use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use veil_util::boot_clock::{self, BootClockSample};
use zeroize::Zeroizing;

use crate::{
    publication_time::{MAX_INTERVAL_SECS, PublicationTimeInterval, VerifiedPublicationTime},
    publication_time_transport::WitnessRoute,
};

const NAME: &str = "publication-time-v1";
const MAGIC: &[u8; 4] = b"VPT1";
const PAYLOAD_LEN: usize = 4 + 16 + 8 * 3;
const RECORD_LEN: usize = PAYLOAD_LEN + 32;
const WRITE_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) struct PublicationTimeCheckpoint {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    written: Mutex<Option<Duration>>,
}

impl PublicationTimeCheckpoint {
    pub(crate) fn new(
        dir: &Path,
        device_secret: &[u8],
        network: &[u8; 32],
        witnesses: &[WitnessRoute; 3],
    ) -> Self {
        let mut key = blake3::Hasher::new_derive_key("veil/publication time checkpoint/v1");
        key.update(&(device_secret.len() as u64).to_be_bytes());
        key.update(device_secret);
        key.update(network);
        for witness in witnesses {
            key.update(&witness.public_key);
            if let Some(address) = witness.address {
                key.update(address.to_string().as_bytes());
            }
            key.update(&[0]);
        }
        Self {
            path: dir.join(NAME),
            key: Zeroizing::new(*key.finalize().as_bytes()),
            written: Mutex::default(),
        }
    }

    pub(crate) fn restore(&self) -> Option<VerifiedPublicationTime> {
        let boot = boot_clock::sample()?;
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = options.open(&self.path).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() != RECORD_LEN as u64 {
            return None;
        }
        let mut bytes = [0; RECORD_LEN];
        file.read_exact(&mut bytes).ok()?;
        let time = self.decode(&bytes, boot)?;
        *self.written.lock().unwrap_or_else(|p| p.into_inner()) = Some(time.observed);
        Some(time)
    }

    pub(crate) fn save(&self, time: &VerifiedPublicationTime) -> io::Result<()> {
        let Ok(mut written) = self.written.try_lock() else {
            return Ok(());
        };
        if written.is_some_and(|last| time.observed.saturating_sub(last) < WRITE_INTERVAL) {
            return Ok(());
        }
        let Some(boot) = boot_clock::sample() else {
            return Ok(());
        };
        if time.interval_at(boot.uptime).is_err() {
            return Ok(());
        }
        let Some(bytes) = self.encode(time, boot) else {
            return Ok(());
        };
        veil_util::atomic_write_owner_only(&self.path, &bytes)?;
        *written = Some(time.observed);
        Ok(())
    }

    fn encode(
        &self,
        time: &VerifiedPublicationTime,
        boot: BootClockSample,
    ) -> Option<[u8; RECORD_LEN]> {
        let mut bytes = [0; RECORD_LEN];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4..20].copy_from_slice(&self.boot_tag(boot).as_bytes()[..16]);
        let nanos = u64::try_from(time.observed.as_nanos()).ok()?;
        bytes[20..28].copy_from_slice(&nanos.to_be_bytes());
        bytes[28..36].copy_from_slice(&time.interval.earliest_unix.to_be_bytes());
        bytes[36..44].copy_from_slice(&time.interval.latest_unix.to_be_bytes());
        let tag = blake3::keyed_hash(&self.key, &bytes[..PAYLOAD_LEN]);
        bytes[PAYLOAD_LEN..].copy_from_slice(tag.as_bytes());
        Some(bytes)
    }

    fn decode(
        &self,
        bytes: &[u8; RECORD_LEN],
        boot: BootClockSample,
    ) -> Option<VerifiedPublicationTime> {
        let tag = blake3::Hash::from_bytes(bytes[PAYLOAD_LEN..].try_into().ok()?);
        if &bytes[..4] != MAGIC
            || bytes[4..20] != self.boot_tag(boot).as_bytes()[..16]
            || tag != blake3::keyed_hash(&self.key, &bytes[..PAYLOAD_LEN])
        {
            return None;
        }
        let read = |offset| u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let time = VerifiedPublicationTime {
            observed: Duration::from_nanos(read(20)),
            interval: PublicationTimeInterval {
                earliest_unix: read(28),
                latest_unix: read(36),
            },
        };
        if time
            .interval
            .latest_unix
            .checked_sub(time.interval.earliest_unix)?
            > MAX_INTERVAL_SECS
        {
            return None;
        }
        time.interval_at(boot.uptime).ok()?;
        Some(time)
    }

    fn boot_tag(&self, boot: BootClockSample) -> blake3::Hash {
        blake3::keyed_hash(&self.key, &boot.marker)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn boot(marker: u8, uptime: u64) -> BootClockSample {
        BootClockSample {
            marker: [marker; 16],
            uptime: Duration::from_secs(uptime),
        }
    }

    #[test]
    fn restored_evidence_keeps_its_original_age_and_trust_scope() {
        let directory = tempfile::tempdir().unwrap();
        let witnesses = [1, 2, 3].map(|n| WitnessRoute {
            address: Some(
                format!("127.0.0.1:{}", 9000 + u16::from(n))
                    .parse()
                    .unwrap(),
            ),
            public_key: [n; 32],
        });
        let open = |key: u8, network: u8, authorities| {
            PublicationTimeCheckpoint::new(
                directory.path(),
                &[key; 32],
                &[network; 32],
                authorities,
            )
        };
        let checkpoint = open(5, 6, &witnesses);
        let time = VerifiedPublicationTime {
            interval: PublicationTimeInterval {
                earliest_unix: 1_800_000_000,
                latest_unix: 1_800_000_005,
            },
            observed: Duration::from_secs(100),
        };
        let bytes = checkpoint.encode(&time, boot(9, 100)).unwrap();
        let restored = checkpoint.decode(&bytes, boot(9, 680)).unwrap();
        assert_eq!(restored.observed, time.observed);
        assert_eq!(restored.interval, time.interval);
        assert!(checkpoint.decode(&bytes, boot(9, 700)).is_some());
        assert!(checkpoint.decode(&bytes, boot(9, 701)).is_none());
        assert!(checkpoint.decode(&bytes, boot(9, 99)).is_none());
        assert!(checkpoint.decode(&bytes, boot(8, 120)).is_none());
        assert!(
            open(7, 6, &witnesses)
                .decode(&bytes, boot(9, 120))
                .is_none()
        );
        assert!(
            open(5, 7, &witnesses)
                .decode(&bytes, boot(9, 120))
                .is_none()
        );
        let mut changed = witnesses;
        changed[0].public_key[0] ^= 1;
        assert!(open(5, 6, &changed).decode(&bytes, boot(9, 120)).is_none());
        let mut altered = bytes;
        altered[35] ^= 1;
        assert!(checkpoint.decode(&altered, boot(9, 120)).is_none());
    }

    #[test]
    fn file_round_trip_uses_the_local_boot_clock_when_available() {
        use crate::publication_time_transport::PublicationTimeSource;

        let Some(boot) = boot_clock::sample() else {
            println!("no boot evidence on this platform");
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        assert!(!PublicationTimeSource::checkpoint_enabled(
            directory.path(),
            false
        ));
        std::fs::File::create(directory.path().join("publication-time-v1-host")).unwrap();
        assert!(PublicationTimeSource::checkpoint_enabled(
            directory.path(),
            false
        ));
        let witnesses = [1, 2, 3].map(|n| WitnessRoute {
            address: Some(
                format!("127.0.0.1:{}", 9000 + u16::from(n))
                    .parse()
                    .unwrap(),
            ),
            public_key: [n; 32],
        });
        let open =
            || PublicationTimeCheckpoint::new(directory.path(), &[4; 32], &[5; 32], &witnesses);
        let time = VerifiedPublicationTime {
            observed: boot.uptime,
            interval: PublicationTimeInterval {
                earliest_unix: 1_800_000_000,
                latest_unix: 1_800_000_005,
            },
        };
        open().save(&time).unwrap();
        let reopened = open().restore().expect("checkpoint for this OS boot");
        assert_eq!(reopened.observed, time.observed);
        assert_eq!(reopened.interval, time.interval);
        println!("sealed sample restored on the same OS boot");
    }
}
