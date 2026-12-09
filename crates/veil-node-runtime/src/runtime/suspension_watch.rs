//! Runtime-side OS-suspension detector — recover inbound reachability after
//! a sleep the app never told us about.
//!
//! Every deadline this runtime keeps — rendezvous-registration TTLs, republish
//! due times, keepalive probes — is measured with `std::time::Instant`, i.e.
//! CLOCK_MONOTONIC. On mobile that clock does NOT advance while the device is
//! in deep sleep (Doze, screen-off freezes, laptop lids). The relays and DHT
//! holders that hold our registrations run on the WALL clock and keep expiring
//! us while we sleep. So a node coming back from a suspension is split-brained
//! about time: its own deadlines all claim "still fresh" (they were silently
//! stretched by the sleep length), while the network expired everything long
//! ago. Measured live on Android: QUIC sessions to the seeds resume, outbound
//! works, and INBOUND stays dark for 17+ minutes — the rendezvous registration
//! expired at the relays mid-sleep, senders' introduces evaporate, and nothing
//! on this side re-registers because no local deadline has fired.
//!
//! The app-level resume hook (lifecycle event → re-join + drain nudge) covers
//! the suspensions the app SEES. This detector covers the ones it doesn't:
//! Doze with the app "foregrounded", screen-off freezes, anything where the OS
//! stopped the process without a lifecycle transition.
//!
//! The suspension signal is the difference between OS awake-only and
//! sleep-inclusive elapsed clocks. Linux/Android, Apple platforms and Windows
//! supply both; their deltas are independent of user/NTP calendar changes.
//! On other platforms the former Instant/wall heuristic remains a best-effort
//! fallback, but a forward wall step there is only a suspected suspension.
//! A failed read on a supported platform retains the native baseline rather
//! than switching to a different clock domain mid-interval.
//!
//! Recovery fans out to the mechanisms the runtime already owns:
//! * a synthetic `SESSIONS_CHANGED` on the event bus — the rendezvous-recipient
//!   task treats it as "re-check now" and calls its `force = true` re-register
//!   path (`rendezvous_recipient_recheck`), re-registering at the relays and
//!   republishing the ads immediately;
//! * `mlkem_republish_now` — pulls the sovereign-identity republish task's
//!   interval arm forward (document + registry + ML-KEM cert + relay key);
//! * `dht_republish_now` — drops the DHT-republish task's `Instant`-based
//!   per-key schedule so every stored key re-staggers from now;
//! * `force_reconnect_notify` — wakes every outbound-connector loop parked in
//!   a backoff sleep that the suspension stretched, so dead peers re-dial now.
//!
//! There is deliberately NO direct "probe every live session now" trigger:
//! the session runners have no external probe channel, and their reap-on-
//! stale-probe path (`should_reeval_teardown`) recovers them once their own
//! stretched deadlines fire. Adding such a channel would touch every runner
//! select loop for a path the redial wake already covers in practice.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use veil_observability::NodeLogger;
use veil_util::suspend_clock::{self, SuspendClockSample};

/// How often the maintenance loop samples the clock pair. Short enough that a
/// resume is noticed within one office-elevator ride; long enough to be free.
/// Independent of `cleanup_interval` on purpose — operators tune that from 1 s
/// (seeds) to minutes, and the detector's latency should not ride along.
pub(crate) const SUSPENSION_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// Minimum sleep-inclusive versus awake elapsed divergence that counts as suspension.
/// Thirty seconds is far above the sampling resolution and the maximum
/// bracketed read span. A shorter sleep expires nothing the next periodic
/// tick wouldn't refresh anyway.
pub(crate) const DEFAULT_SUSPENSION_GAP_THRESHOLD: Duration = Duration::from_secs(30);

/// Fallback detection core for platforms without the OS elapsed clock pair.
///
/// `delta_wall_ms` is signed because the wall clock is allowed to move
/// backward (operator, NTP step); that is never a suspension. Returns the gap
/// — the sleep length, which is how long ago the network last heard from us —
/// when the wall clock ran ahead of the monotonic clock by at least
/// `threshold`; `None` otherwise.
pub(crate) fn detect(
    delta_mono: Duration,
    delta_wall_ms: i64,
    threshold: Duration,
) -> Option<Duration> {
    let mono_ms = delta_mono.as_millis().min(i64::MAX as u128) as i64;
    let threshold_ms = threshold.as_millis().min(i64::MAX as u128) as i64;
    let gap_ms = delta_wall_ms.saturating_sub(mono_ms);
    if gap_ms >= threshold_ms {
        Some(Duration::from_millis(gap_ms as u64))
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SuspensionSource {
    OsElapsed,
    WallFallback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SuspensionGap {
    pub duration: Duration,
    pub source: SuspensionSource,
}

/// Local read-only timing state, never shared with certificate or signed
/// record timestamps. Each source has its own baseline.
pub(crate) struct SuspensionWatch {
    threshold: Duration,
    last_native: Option<SuspendClockSample>,
    last_fallback: Option<(Instant, SystemTime)>,
}

impl SuspensionWatch {
    pub(crate) fn new(threshold: Duration) -> Self {
        Self {
            threshold,
            last_native: None,
            last_fallback: None,
        }
    }

    /// Supported platforms never read the calendar for this decision. Skip
    /// a failed native sample and keep the previous good baseline.
    pub(crate) fn sample_now(&mut self) -> Option<SuspensionGap> {
        self.sample_from(suspend_clock::SUPPORTED, suspend_clock::sample, || {
            (Instant::now(), SystemTime::now())
        })
    }

    fn sample_from(
        &mut self,
        native_supported: bool,
        native: impl FnOnce() -> Option<SuspendClockSample>,
        fallback: impl FnOnce() -> (Instant, SystemTime),
    ) -> Option<SuspensionGap> {
        if native_supported {
            self.sample_native(native()?)
        } else {
            let (mono, wall) = fallback();
            self.sample_fallback(mono, wall)
        }
    }

    fn sample_native(&mut self, now: SuspendClockSample) -> Option<SuspensionGap> {
        let previous = self.last_native.replace(now)?;
        let awake = now.awake.checked_sub(previous.awake)?;
        let total = now
            .including_suspend
            .checked_sub(previous.including_suspend)?;
        let duration = total.checked_sub(awake)?;
        (duration >= self.threshold).then_some(SuspensionGap {
            duration,
            source: SuspensionSource::OsElapsed,
        })
    }

    fn sample_fallback(
        &mut self,
        now_mono: Instant,
        now_wall: SystemTime,
    ) -> Option<SuspensionGap> {
        let (prev_mono, prev_wall) = self.last_fallback.replace((now_mono, now_wall))?;
        let delta_mono = now_mono.saturating_duration_since(prev_mono);
        let delta_wall_ms = match now_wall.duration_since(prev_wall) {
            Ok(d) => d.as_millis().min(i64::MAX as u128) as i64,
            Err(e) => -(e.duration().as_millis().min(i64::MAX as u128) as i64),
        };
        detect(delta_mono, delta_wall_ms, self.threshold).map(|duration| SuspensionGap {
            duration,
            source: SuspensionSource::WallFallback,
        })
    }
}

/// Fan a detected suspension out to the runtime's existing recovery levers.
///
/// Everything here is a "run your next tick now" nudge to a loop that already
/// exists, so even a spurious wall-fallback observation costs one round of
/// work each loop was going to do anyway:
///
/// * The synthetic `SESSIONS_CHANGED` mirrors the one `SessionGuard::drop`
///   publishes (same `u16` live-count payload) — the rendezvous-recipient
///   task's event arm re-registers at the relays with `force = true` and
///   republishes the ads; every other subscriber sees an ordinary
///   sessions-changed hint.
/// * `notify_one` (not `notify_waiters`) for the two republish nudges: it
///   stores a permit, so a consumer that is mid-turn when we fire still takes
///   the wake on its next `notified().await` — losing the wake right after a
///   resume is the exact failure this module exists to close.
/// * `notify_waiters` for the reconnect wake, matching its established
///   fan-out semantics (many connector loops parked at once; see
///   `connectivity_gain.rs`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn fire_suspension_recovery(
    gap: SuspensionGap,
    live_session_count: usize,
    event_bus: &veil_ipc::EventBus,
    mlkem_republish_now: &tokio::sync::Notify,
    dht_republish_now: &tokio::sync::Notify,
    force_reconnect_notify: &tokio::sync::Notify,
    logger: &Arc<NodeLogger>,
) {
    logger.info(
        "runtime.suspension.detected",
        format!(
            "gap={}s source={} — forcing rendezvous re-registration + \
             identity/DHT republish + redial wake",
            gap.duration.as_secs(),
            match gap.source {
                SuspensionSource::OsElapsed => "os-elapsed",
                SuspensionSource::WallFallback => "wall-fallback",
            },
        ),
    );
    // (a) Rendezvous re-registration: the recipient task's event arm calls
    // `rendezvous_recipient_recheck(..., force = true)` on this.
    let count_u16 = live_session_count.min(u16::MAX as usize) as u16;
    event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: count_u16.to_be_bytes().to_vec(),
    });
    // (b) Identity records (document / registry / ML-KEM cert / relay key)
    // + the staggered DHT store re-fan.
    mlkem_republish_now.notify_one();
    dht_republish_now.notify_one();
    // (c) Wake every outbound-connector loop out of its stretched backoff.
    force_reconnect_notify.notify_waiters();
}

#[cfg(test)]
mod tests {
    use super::*;

    const THRESHOLD: Duration = DEFAULT_SUSPENSION_GAP_THRESHOLD;

    #[test]
    fn ordinary_passage_of_time_is_not_a_suspension() {
        // Both clocks moved 15 s — awake and healthy.
        assert_eq!(detect(Duration::from_secs(15), 15_000, THRESHOLD), None);
        // Half a second of NTP slew / scheduler delay stays under threshold.
        assert_eq!(detect(Duration::from_secs(15), 15_500, THRESHOLD), None);
        // Just under the threshold must not fire.
        assert_eq!(
            detect(Duration::from_secs(15), 15_000 + 29_999, THRESHOLD),
            None
        );
    }

    #[test]
    fn a_wall_clock_running_ahead_of_monotonic_is_the_suspension() {
        // The measured live shape: the post-resume tick fires within a couple
        // of monotonic seconds while the wall clock jumped 17 minutes.
        let gap = detect(Duration::from_secs(2), 17 * 60 * 1000 + 2_000, THRESHOLD)
            .expect("a 17-minute divergence IS the suspension");
        assert_eq!(gap, Duration::from_secs(17 * 60));
        // Exactly at threshold fires — the boundary belongs to detection.
        assert_eq!(
            detect(Duration::from_secs(0), 30_000, THRESHOLD),
            Some(Duration::from_secs(30)),
        );
    }

    #[test]
    fn a_backward_wall_step_is_never_a_suspension() {
        // Operator set the clock back five minutes: monotonic moved, wall
        // went negative. Suspensions only stretch wall FORWARD.
        assert_eq!(detect(Duration::from_secs(15), -300_000, THRESHOLD), None);
    }

    #[test]
    fn the_first_sample_has_no_baseline_and_detection_rebaselines() {
        let t0 = Instant::now();
        let w0 = SystemTime::now();
        let mut watch = SuspensionWatch::new(THRESHOLD);

        // First sample: nothing to compare against.
        assert_eq!(watch.sample_fallback(t0, w0), None);

        // 15 s of honest time, then a 10-minute sleep: the next sample sees
        // wall 10 min ahead of monotonic.
        let t1 = t0 + Duration::from_secs(15);
        let w1 = w0 + Duration::from_secs(15 + 600);
        assert_eq!(
            watch.sample_fallback(t1, w1),
            Some(SuspensionGap {
                duration: Duration::from_secs(600),
                source: SuspensionSource::WallFallback
            })
        );

        // The detecting sample became the new baseline: the very next sample
        // sees only its own 15 s of honest time and must NOT re-fire.
        let t2 = t1 + Duration::from_secs(15);
        let w2 = w1 + Duration::from_secs(15);
        assert_eq!(watch.sample_fallback(t2, w2), None);
    }

    fn elapsed_sample(awake: u64, total: u64) -> SuspendClockSample {
        SuspendClockSample {
            awake: Duration::from_secs(awake),
            including_suspend: Duration::from_secs(total),
        }
    }

    #[test]
    fn native_sleep_detection_ignores_calendar_steps_and_detects_real_sleep() {
        let start = Instant::now();
        let calendar = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for magnitude in [120, 300, 1800, 3600, 86400, 365 * 86400, 3650 * 86400] {
            for forward in [false, true] {
                let mut watch = SuspensionWatch::new(THRESHOLD);
                let mut wall_reads = 0;
                let mut observe = |awake: u64, total: u64, elapsed: u64, corrected: bool| {
                    watch.sample_from(
                        true,
                        || Some(elapsed_sample(awake, total)),
                        || {
                            wall_reads += 1;
                            let wall = calendar + Duration::from_secs(elapsed);
                            let wall = if !corrected {
                                wall
                            } else if forward {
                                wall + Duration::from_secs(magnitude)
                            } else {
                                wall - Duration::from_secs(magnitude)
                            };
                            (start + Duration::from_secs(elapsed), wall)
                        },
                    )
                };
                assert_eq!(observe(10_000, 19_000, 0, false), None);
                // Merely changing the clock must not trigger network recovery.
                assert_eq!(observe(10_015, 19_015, 15, true), None);
                // Reverse correction while actually sleeping cannot conceal it.
                assert_eq!(
                    observe(10_030, 19_630, 30, false),
                    Some(SuspensionGap {
                        duration: Duration::from_secs(600),
                        source: SuspensionSource::OsElapsed,
                    }),
                );
                assert_eq!(observe(10_045, 19_645, 45, false), None);
                assert_eq!(wall_reads, 0);
            }
        }
    }

    #[test]
    fn native_clock_read_failure_retains_baseline_without_wall_fallback() {
        let mut watch = SuspensionWatch::new(THRESHOLD);
        let fallback = || panic!("must not use calendar on a supported platform");
        assert_eq!(
            watch.sample_from(true, || Some(elapsed_sample(100, 200)), fallback),
            None
        );
        assert_eq!(watch.sample_from(true, || None, fallback), None);
        assert_eq!(
            watch.sample_from(true, || Some(elapsed_sample(130, 330)), fallback),
            Some(SuspensionGap {
                duration: Duration::from_secs(100),
                source: SuspensionSource::OsElapsed,
            }),
        );
        // A reset rebaselines; the next ordinary sample does not inherit age.
        assert_eq!(watch.sample_native(elapsed_sample(1, 1)), None);
        assert_eq!(watch.sample_native(elapsed_sample(16, 16)), None);
        assert_eq!(
            watch.sample_native(elapsed_sample(31, 61)),
            Some(SuspensionGap {
                duration: THRESHOLD,
                source: SuspensionSource::OsElapsed,
            }),
        );
    }

    #[tokio::test]
    async fn recovery_reaches_every_wired_consumer() {
        let event_bus = veil_ipc::EventBus::new();
        let mut events = event_bus.subscribe();
        let mlkem = Arc::new(tokio::sync::Notify::new());
        let dht = Arc::new(tokio::sync::Notify::new());
        let reconnect = Arc::new(tokio::sync::Notify::new());
        let logger = Arc::new(NodeLogger::new_noop());

        // `notify_waiters` stores no permit — park the reconnect waiter first,
        // exactly as the real connector loops sit parked in their `select!`s.
        let reconnect_waiter = {
            let n = Arc::clone(&reconnect);
            tokio::spawn(async move { n.notified().await })
        };
        tokio::task::yield_now().await;

        fire_suspension_recovery(
            SuspensionGap {
                duration: Duration::from_secs(120),
                source: SuspensionSource::OsElapsed,
            },
            3,
            &event_bus,
            &mlkem,
            &dht,
            &reconnect,
            &logger,
        );

        // (a) The rendezvous-recipient task's wake: a well-formed
        // SESSIONS_CHANGED carrying the live count.
        let ev = tokio::time::timeout(Duration::from_secs(1), events.recv())
            .await
            .expect("event must arrive")
            .expect("bus must stay open");
        assert_eq!(ev.kind, veil_proto::event_kind::SESSIONS_CHANGED);
        assert_eq!(ev.payload, 3u16.to_be_bytes().to_vec());

        // (b) Republish nudges use permit semantics: an await AFTER the fire
        // must still complete — the consumer being mid-turn loses nothing.
        tokio::time::timeout(Duration::from_secs(1), mlkem.notified())
            .await
            .expect("mlkem republish permit must be stored");
        tokio::time::timeout(Duration::from_secs(1), dht.notified())
            .await
            .expect("dht republish permit must be stored");

        // (c) The parked reconnect waiter was woken.
        tokio::time::timeout(Duration::from_secs(1), reconnect_waiter)
            .await
            .expect("reconnect waiter must wake")
            .expect("waiter task must not panic");
    }
}
