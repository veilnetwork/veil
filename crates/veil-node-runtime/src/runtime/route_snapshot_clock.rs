//! Local age evidence for the optional route-cache snapshot. Its rows remain
//! advisory, stale route hints; neither this timestamp nor the boot ID is
//! used in authentication or transmitted to peers.

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeSeed, IgnoredAny, SeqAccess, Visitor},
    ser::SerializeSeq,
};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use veil_routing::cache::CacheEntrySnapshot;
use veil_util::boot_clock::BootClockSample;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ClockStamp {
    boot: [u8; 32],
    uptime_ns: u64,
}

fn boot_digest(sample: BootClockSample) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"veil/local-route-cache-boot/v1:");
    hash.update(sample.marker);
    hash.finalize().into()
}

impl ClockStamp {
    fn observe(sample: BootClockSample) -> Option<Self> {
        Some(Self {
            boot: boot_digest(sample),
            uptime_ns: u64::try_from(sample.uptime.as_nanos()).ok()?,
        })
    }

    fn age(&self, sample: BootClockSample) -> Option<Duration> {
        if self.boot != boot_digest(sample) {
            return None;
        }
        sample
            .uptime
            .checked_sub(Duration::from_nanos(self.uptime_ns))
    }
}

/// Keep the original top-level array and entry fields. Only the first row
/// carries extra metadata, which legacy readers ignore. This is written by
/// the usual single atomic snapshot write (no independently aged sidecar).
pub(super) struct SnapshotWrite<'a> {
    entries: &'a [CacheEntrySnapshot],
    clock: Option<ClockStamp>,
}

impl<'a> SnapshotWrite<'a> {
    pub(super) fn new(entries: &'a [CacheEntrySnapshot], sample: Option<BootClockSample>) -> Self {
        Self {
            entries,
            clock: sample.and_then(ClockStamp::observe),
        }
    }
}

impl Serialize for SnapshotWrite<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct First<'a> {
            #[serde(flatten)]
            entry: &'a CacheEntrySnapshot,
            #[serde(rename = "_local_cache_clock_v1")]
            clock: &'a ClockStamp,
        }

        let mut seq = serializer.serialize_seq(Some(self.entries.len()))?;
        for (i, entry) in self.entries.iter().enumerate() {
            if i == 0
                && let Some(clock) = &self.clock
            {
                seq.serialize_element(&First { entry, clock })?;
            } else {
                seq.serialize_element(entry)?;
            }
        }
        seq.end()
    }
}

pub(super) enum SnapshotRead {
    Ready(Vec<CacheEntrySnapshot>),
    Stale,
}

#[derive(Clone, Copy)]
struct SnapshotAge {
    sample: Option<BootClockSample>,
    modified: Option<SystemTime>,
    wall_now: SystemTime,
    max_age: Duration,
}

impl SnapshotAge {
    /// The wall fallback is used only if there is no matching same-boot
    /// observation. A future modification date remains ineligible there.
    fn stale(self, clock: Option<&ClockStamp>) -> bool {
        if let Some(age) = clock.and_then(|clock| clock.age(self.sample?)) {
            return age > self.max_age;
        }
        self.modified.is_some_and(|modified| {
            self.wall_now
                .duration_since(modified)
                .map_or(true, |age| age > self.max_age)
        })
    }
}

#[derive(Deserialize)]
struct FirstRoute {
    #[serde(flatten)]
    entry: CacheEntrySnapshot,
    // Malformed optional evidence must not discard otherwise readable
    // legacy route data. Parse the one field independently.
    #[serde(default, rename = "_local_cache_clock_v1")]
    clock: Option<serde_json::Value>,
}

impl<'de> Visitor<'de> for SnapshotAge {
    type Value = SnapshotRead;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an array of route-cache entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let first = seq.next_element::<FirstRoute>()?;
        let clock = first
            .as_ref()
            .and_then(|row| row.clock.as_ref())
            .and_then(|raw| ClockStamp::deserialize(raw).ok());
        if self.stale(clock.as_ref()) {
            // Do not allocate a vector of already-expired routes.
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(SnapshotRead::Stale);
        }
        let mut entries = Vec::new();
        if let Some(first) = first {
            entries.push(first.entry);
        }
        while let Some(entry) = seq.next_element::<CacheEntrySnapshot>()? {
            entries.push(entry);
        }
        Ok(SnapshotRead::Ready(entries))
    }
}

impl<'de> DeserializeSeed<'de> for SnapshotAge {
    type Value = SnapshotRead;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl SnapshotRead {
    pub(super) fn load<R: std::io::Read>(
        reader: R,
        sample: Option<BootClockSample>,
        modified: Option<SystemTime>,
        wall_now: SystemTime,
        max_age: Duration,
    ) -> Result<Self, serde_json::Error> {
        let mut decoder = serde_json::Deserializer::from_reader(reader);
        let result = SnapshotAge {
            sample,
            modified,
            wall_now,
            max_age,
        }
        .deserialize(&mut decoder)?;
        decoder.end()?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(marker: u8, seconds: u64) -> BootClockSample {
        BootClockSample {
            marker: [marker; 16],
            uptime: Duration::from_secs(seconds),
        }
    }

    fn entries() -> Vec<CacheEntrySnapshot> {
        (1..=3)
            .map(|n| CacheEntrySnapshot {
                dst_node_id: [n; 32],
                next_hop: [9; 32],
                score: u32::from(n),
                hop_count: 2,
                contact_count: 5,
                policy_penalty: 7,
            })
            .collect()
    }

    fn read(
        bytes: &[u8],
        reading: Option<BootClockSample>,
        modified: SystemTime,
        wall: SystemTime,
        max_age: Duration,
    ) -> SnapshotRead {
        SnapshotRead::load(bytes, reading, Some(modified), wall, max_age).unwrap()
    }

    #[test]
    fn same_boot_route_snapshot_age_independent_of_calendar() {
        let original = entries();
        let encoded = serde_json::to_vec(&SnapshotWrite::new(&original, Some(sample(1, 100))))
            .expect("encode");
        // Existing binaries still read precisely the same route data.
        let legacy: Vec<CacheEntrySnapshot> = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(
            serde_json::to_vec(&legacy).unwrap(),
            serde_json::to_vec(&original).unwrap()
        );
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let max_age = Duration::from_secs(3600);
        for seconds in [0, 120, 3600, 86_400, 31_536_000, 315_360_000] {
            let offset = Duration::from_secs(seconds);
            for wall_now in [modified + offset, modified - offset] {
                let SnapshotRead::Ready(decoded) =
                    read(&encoded, Some(sample(1, 3700)), modified, wall_now, max_age)
                else {
                    panic!("fresh snapshot rejected after calendar offset");
                };
                assert_eq!(
                    serde_json::to_vec(&decoded).unwrap(),
                    serde_json::to_vec(&original).unwrap()
                );
                assert!(matches!(
                    read(&encoded, Some(sample(1, 3701)), modified, wall_now, max_age),
                    SnapshotRead::Stale
                ));
            }
        }
    }

    #[test]
    fn missing_different_or_regressed_boot_uses_original_wall_policy() {
        let encoded =
            serde_json::to_vec(&SnapshotWrite::new(&entries(), Some(sample(1, 100)))).unwrap();
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let max_age = Duration::from_secs(3600);
        for reading in [None, Some(sample(2, 200)), Some(sample(1, 99))] {
            assert!(matches!(
                read(&encoded, reading, modified, modified + max_age, max_age),
                SnapshotRead::Ready(_)
            ));
            assert!(matches!(
                read(
                    &encoded,
                    reading,
                    modified,
                    modified - Duration::from_secs(120),
                    max_age
                ),
                SnapshotRead::Stale
            ));
            assert!(matches!(
                read(
                    &encoded,
                    reading,
                    modified,
                    modified + max_age + Duration::from_secs(1),
                    max_age
                ),
                SnapshotRead::Stale
            ));
        }
    }

    #[test]
    fn legacy_empty_and_bad_optional_metadata_are_readable() {
        let original = entries();
        let mut raw = serde_json::to_value(&original).unwrap();
        raw[0]["_local_cache_clock_v1"] = serde_json::json!("bad");
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let max_age = Duration::from_secs(3600);
        for encoded in [
            serde_json::to_vec(&original).unwrap(),
            serde_json::to_vec(&SnapshotWrite::new(&original, None)).unwrap(),
            serde_json::to_vec(&raw).unwrap(),
            b"[]".to_vec(),
        ] {
            // Even a current boot sample is not enough without the matching
            // local witness: these files all use the legacy mtime fallback.
            assert!(matches!(
                read(&encoded, Some(sample(1, 100)), modified, modified, max_age),
                SnapshotRead::Ready(_)
            ));
            assert!(matches!(
                read(
                    &encoded,
                    Some(sample(1, 100)),
                    modified,
                    modified + max_age + Duration::from_secs(1),
                    max_age
                ),
                SnapshotRead::Stale
            ));
        }
    }

    #[test]
    fn persisted_snapshot_survives_same_boot_reopen_with_calendar_correction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes.json");
        let encoded =
            serde_json::to_vec(&SnapshotWrite::new(&entries(), Some(sample(1, 100)))).unwrap();
        veil_util::atomic_write(&path, &encoded).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        let decoded = SnapshotRead::load(
            std::io::BufReader::new(file),
            Some(sample(1, 101)),
            Some(modified),
            modified - Duration::from_secs(315_360_000),
            Duration::from_secs(3600),
        )
        .unwrap();
        let SnapshotRead::Ready(decoded) = decoded else {
            panic!("recorded same-boot cache age lost during reopen");
        };
        assert_eq!(decoded.len(), 3);
    }

    #[test]
    fn native_flusher_records_boot_evidence_in_its_atomic_route_file() {
        use super::super::NodeRuntime;
        use std::sync::Arc;

        let before = veil_util::boot_clock::sample();
        #[cfg(target_os = "macos")]
        assert!(before.is_some());
        if before.is_none() {
            // Platforms without native same-boot evidence keep legacy age.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes.json");
        let logger = Arc::new(
            veil_cfg::observability_glue::logger_from_config(&veil_cfg::Config::default()).unwrap(),
        );
        NodeRuntime::flush_cache_snapshot_sync(
            path.to_str().unwrap().to_owned(),
            entries(),
            logger,
        );
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        // Only the disposable snapshot's metadata is changed, never the
        // host clock. A large calendar correction alone must not lose it.
        file.set_modified(SystemTime::now() - Duration::from_secs(31_536_000))
            .unwrap();
        let modified = file.metadata().unwrap().modified().unwrap();
        let decoded = SnapshotRead::load(
            std::io::BufReader::new(file),
            veil_util::boot_clock::sample(),
            Some(modified),
            SystemTime::now(),
            Duration::from_secs(3600),
        )
        .unwrap();
        let SnapshotRead::Ready(decoded) = decoded else {
            panic!("native flusher did not preserve same-boot cache age");
        };
        assert_eq!(decoded.len(), 3);
    }
}
