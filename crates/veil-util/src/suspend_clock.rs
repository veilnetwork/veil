//! Sleep-inclusive and awake-only elapsed clocks. Neither is a calendar or
//! suitable for persisted/signed timestamps.

use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuspendClockSample {
    pub awake: Duration,
    pub including_suspend: Duration,
}

/// These platforms have a monotonic clock which continues through OS sleep,
/// and one which measures only the time the system was awake.
pub const SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
));

// A process that was descheduled for a long *awake* interval between the two
// OS reads must not report it as sleep. Bracket the sleep-inclusive read with
// the awake source and skip an excessively wide sample.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
))]
fn read_pair(
    mut awake: impl FnMut() -> Option<Duration>,
    total: impl FnOnce() -> Option<Duration>,
) -> Option<SuspendClockSample> {
    let before = awake()?;
    let including_suspend = total()?;
    let after = awake()?;
    if after.checked_sub(before)? > Duration::from_secs(1) {
        return None;
    }
    Some(SuspendClockSample {
        awake: after,
        including_suspend,
    })
}

/// A failed OS read is not a clock correction or a fabricated zero sample.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
pub fn sample() -> Option<SuspendClockSample> {
    fn read(id: libc::clockid_t) -> Option<Duration> {
        let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: clock_gettime initializes the timespec on success; its
        // storage is writable and aligned, and we check the return value.
        if unsafe { libc::clock_gettime(id, ts.as_mut_ptr()) } != 0 {
            return None;
        }
        let ts = unsafe { ts.assume_init() };
        let seconds = u64::try_from(ts.tv_sec).ok()?;
        let nanos = u32::try_from(ts.tv_nsec).ok()?;
        if nanos >= 1_000_000_000 {
            return None;
        }
        Some(Duration::new(seconds, nanos))
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (awake, including_suspend) = (libc::CLOCK_MONOTONIC, libc::CLOCK_BOOTTIME);
    // Darwin's MONOTONIC_RAW keeps counting during sleep; UPTIME_RAW does
    // not. Compare elapsed differences from each source, never their origins.
    #[cfg(target_vendor = "apple")]
    let (awake, including_suspend) = (libc::CLOCK_UPTIME_RAW, libc::CLOCK_MONOTONIC_RAW);
    read_pair(|| read(awake), || read(including_suspend))
}

#[cfg(windows)]
pub fn sample() -> Option<SuspendClockSample> {
    use windows_sys::Win32::System::{
        SystemInformation::GetTickCount64, WindowsProgramming::QueryUnbiasedInterruptTime,
    };
    read_pair(
        || {
            let mut awake_100ns = 0u64;
            // SAFETY: writable aligned u64; Windows initializes it on success.
            if unsafe { QueryUnbiasedInterruptTime(&mut awake_100ns) } == 0 {
                return None;
            }
            Some(Duration::new(
                awake_100ns / 10_000_000,
                ((awake_100ns % 10_000_000) * 100) as u32,
            ))
        },
        // SAFETY: no arguments or caller-owned memory.
        || Some(Duration::from_millis(unsafe { GetTickCount64() })),
    )
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
pub fn sample() -> Option<SuspendClockSample> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    ))]
    #[test]
    fn a_descheduled_clock_read_is_not_a_sample() {
        let mut awake = [Duration::from_secs(1), Duration::from_secs(40)].into_iter();
        assert_eq!(
            read_pair(|| awake.next(), || Some(Duration::from_secs(80))),
            None
        );
        let mut awake = [Duration::from_secs(1), Duration::from_millis(1010)].into_iter();
        assert_eq!(
            read_pair(|| awake.next(), || Some(Duration::from_secs(80))),
            Some(SuspendClockSample {
                awake: Duration::from_millis(1010),
                including_suspend: Duration::from_secs(80),
            })
        );
    }

    #[test]
    fn platform_clocks_advance_without_a_calendar() {
        if !SUPPORTED {
            assert!(sample().is_none());
            return;
        }
        let before = sample().expect("supported elapsed clocks");
        std::thread::sleep(Duration::from_millis(50));
        let after = sample().expect("supported elapsed clocks");
        assert!(after.awake > before.awake);
        assert!(after.including_suspend > before.including_suspend);
    }
}
