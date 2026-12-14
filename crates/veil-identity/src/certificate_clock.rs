//! Local coordinate for portable certificates only. No peer can set this
//! anchor. Operators using a verified publication source keep their own policy.
//! Wall time is sampled once, including its fractional part; subsequent checks
//! use elapsed time including suspend. This does not establish UTC at cold boot.
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct Clock(OnceLock<(Duration, Duration)>);

impl Clock {
    fn read(&self, elapsed: Duration, wall: impl FnOnce() -> Duration) -> Option<u64> {
        let &(origin, unix) = self.0.get_or_init(|| (elapsed, wall()));
        Some(unix.checked_add(elapsed.checked_sub(origin)?)?.as_secs())
    }
}

#[cfg(feature = "test-certificate-clock")]
thread_local! {
    static STAND: std::cell::RefCell<Option<(Clock, Duration, usize)>> = const { std::cell::RefCell::new(None) };
}

/// Only for a current-thread test runtime. Establish an independent local
/// reference and then move its calendar without moving its elapsed clock.
#[cfg(feature = "test-certificate-clock")]
pub fn stand_calendar(wall: Option<u64>) -> usize {
    STAND.with(|slot| {
        let old = slot.replace(wall.map(|unix| {
            let clock = Clock::default();
            let elapsed = veil_util::suspend_clock::sample()
                .unwrap()
                .including_suspend;
            clock
                .read(elapsed, || {
                    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
                })
                .unwrap();
            (clock, Duration::from_secs(unix), 0)
        }));
        old.map_or(0, |(_, _, calls)| calls)
    })
}

/// Simulate a fresh process with no earlier trustworthy sample.
#[cfg(feature = "test-certificate-clock")]
pub fn stand_cold_calendar(unix: u64) {
    STAND.with(|slot| {
        slot.replace(Some((Clock::default(), Duration::from_secs(unix), 0)));
    });
}

/// Each process samples only its own calendar. The fallback covers platforms
/// without a continuous clock and never uses an incoming protocol timestamp.
pub fn now() -> u64 {
    #[cfg(feature = "test-certificate-clock")]
    if let Some(value) = STAND.with(|slot| {
        let mut state = slot.borrow_mut();
        let (clock, wall, calls) = state.as_mut()?;
        *calls += 1;
        clock.read(
            veil_util::suspend_clock::sample()?.including_suspend,
            || *wall,
        )
    }) {
        return value;
    }
    static LOCAL: Clock = Clock(OnceLock::new());
    let wall = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
    };
    veil_util::suspend_clock::sample()
        .and_then(|sample| LOCAL.read(sample.including_suspend, wall))
        .unwrap_or_else(|| wall().as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_clients_keep_expiry_despite_opposite_wall_jumps() {
        for delta in [120, 3600, 86400, 31536000, 315360000] {
            for sign in [-1, 1] {
                let t = Duration::from_secs;
                let local = Clock::default();
                let start = 1_800_000_000;
                let changed = (start as i64 + sign * delta) as u64;
                assert_eq!(local.read(t(10), || t(start)), Some(start));
                assert_eq!(local.read(t(509), || t(changed)), Some(start + 499));
                assert_eq!(local.read(t(510), || t(changed)), Some(start + 500));
                assert_eq!(local.read(t(1), || t(changed)), None);
            }
        }
    }
}
