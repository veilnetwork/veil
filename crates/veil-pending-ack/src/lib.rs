//! Pending-ACK tracker for at-least-once delivery.
//!
//! When the originator sends an envelope with `require_ack = true`, it
//! registers the `content_id` here. If a `DeliveryStatus(DELIVERED)` is
//! received before the deadline the entry is cleared. Otherwise the tracker
//! fires retransmit callbacks until `MAX_DELIVERY_ATTEMPTS` is exhausted
//! at which point the entry transitions to `Failed` and the originator is
//! notified via an application-visible event.
//!
//! lifted out of `veilcore::node::dispatcher::pending_ack` —
//! this tracker has zero coupling to dispatcher internals (only depends on
//! `veil_proto::budget` constants), so it stands as its own crate and
//! unblocks the upcoming veil-ipc extraction whose request handlers
//! call `register` / `ack` / `tick` directly.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use veil_proto::budget::{
    DELIVERY_ACK_TIMEOUT_MS, MAX_DELIVERY_ATTEMPTS, MAX_PENDING_ACK_BYTES,
    MAX_PENDING_ACK_BYTES_PER_PEER, MAX_PENDING_ACK_ENTRIES, MAX_PENDING_ACK_PER_PEER,
};

// ── PendingEntry ──────────────────────────────────────────────────────────────

struct PendingEntry {
    /// One or more raw wire-encoded `ForwardPayload` frames. A normal envelope
    /// has one; a chunked transfer retains its complete carrier batch under the
    /// ORIGINAL content id and retransmits it until the final E2E ACK arrives.
    frames: Arc<[Arc<[u8]>]>,
    frame_bytes_len: usize,
    /// Direct next-hop to send `frames` (may be an intermediate relay
    /// NOT the final recipient). This is the node whose session we must use
    /// for `session_tx_registry.send_to` on retransmit.
    next_hop: [u8; 32],
    /// `node_id` of the final recipient. Stored for informational purposes
    /// (e.g. `AckTickOutcome::Failed` so the caller can notify the app).
    dst_node_id: [u8; 32],
    /// `app_id` of the originating IPC client. Used to route the failure
    /// notification back to the sender on permanent failure.
    src_app_id: [u8; 32],
    /// **C-09** — per-message delivery-ACK key, derived from the E2E ML-KEM
    /// shared secret (`veil_e2e::derive_ack_key`). The recipient MACs
    /// `content_id` with it in the DELIVERED frame; the originator verifies that
    /// MAC before crediting relay reputation, so an on-path relay cannot forge a
    /// delivery confirmation. All-zero when no E2E key was established (then the
    /// entry is still cleared on DELIVERED, but no reputation is credited).
    ack_key: [u8; 32],
    /// Attempt counter (1-based: 1 = first send, already counted on register).
    attempts: u32,
    /// Deadline for the current attempt.
    deadline: Instant,
    /// Original source admission lifetime, kept across retries and route changes.
    expires_at: Option<Instant>,
}

// ── PendingAckTracker ─────────────────────────────────────────────────────────

/// Outcome returned by [`PendingAckTracker::tick`] for every timed-out entry.
#[derive(Debug)]
pub enum AckTickOutcome {
    /// Retransmit the envelope (attempt ≤ MAX_DELIVERY_ATTEMPTS).
    Retransmit {
        content_id: [u8; 32],
        /// Direct next-hop session to send `frame_bytes` to.
        /// This is an intermediate relay, NOT the final recipient.
        next_hop: [u8; 32],
        /// Final recipient — for logging / app notification only.
        dst_node_id: [u8; 32],
        frames: Arc<[Arc<[u8]>]>,
        attempt: u32,
        expires_at: Option<Instant>,
    },
    /// All attempts exhausted — notify the application.
    Failed {
        content_id: [u8; 32],
        /// `app_id` of the originator — used to route the failure notification.
        src_app_id: [u8; 32],
        /// Direct next-hop the final attempt was sent through. :
        /// counted as a loss against this peer in the in-line loss tracker.
        next_hop: [u8; 32],
        /// Final recipient. Lets the consumer distinguish a relayed timeout
        /// (`next_hop != dst_node_id` → the relay may be at fault) from a direct
        /// send to an offline destination (`next_hop == dst_node_id` → the
        /// destination is down, not a relay), so relay-reputation attribution
        /// doesn't blame a node for a peer being offline (audit cycle-10).
        dst_node_id: [u8; 32],
    },
    /// The recipient is no longer authorized. Report failure without
    /// assigning a loss to the relay.
    Revoked {
        content_id: [u8; 32],
        src_app_id: [u8; 32],
    },
}

type RecipientRevocationCheck = dyn Fn(&[u8; 32]) -> bool + Send + Sync;

/// Tracks in-flight envelopes that require an end-to-end ACK.
#[derive(Default)]
pub struct PendingAckTracker {
    pending: HashMap<[u8; 32], PendingEntry>,
    /// per-peer entry counter for the per-peer cap.
    /// Keyed by `dst_node_id` (final recipient); incremented on register and
    /// decremented on ack / failure / retain-drop.
    per_peer: HashMap<[u8; 32], u32>,
    total_bytes: usize,
    per_peer_bytes: HashMap<[u8; 32], usize>,
    limits: TrackerLimits,
    recipient_revocation_check: Option<Arc<RecipientRevocationCheck>>,
}

#[derive(Clone, Copy)]
struct TrackerLimits {
    entries: usize,
    entries_per_peer: usize,
    bytes: usize,
    bytes_per_peer: usize,
}

impl Default for TrackerLimits {
    fn default() -> Self {
        Self {
            entries: MAX_PENDING_ACK_ENTRIES,
            entries_per_peer: MAX_PENDING_ACK_PER_PEER,
            bytes: MAX_PENDING_ACK_BYTES,
            bytes_per_peer: MAX_PENDING_ACK_BYTES_PER_PEER,
        }
    }
}

impl PendingAckTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the private network's current revocation state when admitting
    /// retries or processing the pending queue.
    pub fn with_recipient_revocation_check(
        mut self,
        check: impl Fn(&[u8; 32]) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.recipient_revocation_check = Some(Arc::new(check));
        self
    }

    /// Register a newly sent envelope.
    ///
    /// `next_hop` — the direct session peer the frame was sent (may be an
    /// intermediate relay). Used verbatim in `send_to` on retransmit.
    /// `dst_node_id` — the final recipient (for logging / app notification).
    /// `src_app_id` — the originating IPC client's app_id; used to route the
    /// failure notification back to the sender on permanent failure.
    /// `frame_bytes` — the complete `ForwardPayload` frame (header + body).
    ///
    /// Returns `false` and is a no-op when [`MAX_PENDING_ACK_ENTRIES`] is
    /// reached — the envelope is still sent, just without retransmit tracking.
    pub fn register(
        &mut self,
        content_id: [u8; 32],
        next_hop: [u8; 32],
        dst_node_id: [u8; 32],
        src_app_id: [u8; 32],
        ack_key: [u8; 32],
        frame_bytes: impl Into<Arc<[u8]>>,
    ) -> bool {
        self.register_until(
            content_id,
            next_hop,
            dst_node_id,
            src_app_id,
            ack_key,
            frame_bytes,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_until(
        &mut self,
        content_id: [u8; 32],
        next_hop: [u8; 32],
        dst_node_id: [u8; 32],
        src_app_id: [u8; 32],
        ack_key: [u8; 32],
        frame: impl Into<Arc<[u8]>>,
        expires_at: Option<Instant>,
    ) -> bool {
        self.register_frames(
            content_id,
            next_hop,
            dst_node_id,
            src_app_id,
            ack_key,
            vec![frame.into()].into(),
            expires_at,
        )
    }

    /// Register all carrier frames for one chunked original envelope. The
    /// receiver acknowledges only `content_id` after full reassembly and E2E
    /// delivery, so the batch is one pending entry and one failure outcome.
    pub fn register_batch(
        &mut self,
        content_id: [u8; 32],
        next_hop: [u8; 32],
        dst_node_id: [u8; 32],
        src_app_id: [u8; 32],
        ack_key: [u8; 32],
        frames: Vec<Vec<u8>>,
    ) -> bool {
        self.register_batch_until(
            content_id,
            next_hop,
            dst_node_id,
            src_app_id,
            ack_key,
            frames,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_batch_until(
        &mut self,
        content_id: [u8; 32],
        next_hop: [u8; 32],
        dst_node_id: [u8; 32],
        src_app_id: [u8; 32],
        ack_key: [u8; 32],
        frames: Vec<Vec<u8>>,
        expires_at: Option<Instant>,
    ) -> bool {
        if frames.is_empty() {
            return false;
        }
        let frames: Vec<Arc<[u8]>> = frames.into_iter().map(Arc::from).collect();
        self.register_frames(
            content_id,
            next_hop,
            dst_node_id,
            src_app_id,
            ack_key,
            frames.into(),
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn register_frames(
        &mut self,
        content_id: [u8; 32],
        next_hop: [u8; 32],
        dst_node_id: [u8; 32],
        src_app_id: [u8; 32],
        ack_key: [u8; 32],
        frames: Arc<[Arc<[u8]>]>,
        expires_at: Option<Instant>,
    ) -> bool {
        let frame_bytes_len = frames
            .iter()
            .try_fold(0usize, |sum, frame| sum.checked_add(frame.len()));
        let Some(frame_bytes_len) = frame_bytes_len else {
            return false;
        };
        // Only gate on the growth caps when this registration actually grows
        // the relevant table — re-registering an EXISTING content_id replaces
        // in place and must not be rejected just because the table is full.
        // (audit cycle-8 F13.)
        let existing_dst = self.pending.get(&content_id).map(|e| e.dst_node_id);
        let existing_bytes = self
            .pending
            .get(&content_id)
            .map(|entry| entry.frame_bytes_len)
            .unwrap_or(0);
        if existing_dst.is_none() && self.pending.len() >= self.limits.entries {
            return false;
        }
        // Per-peer cap: enforce only when this registration adds to
        // `dst_node_id`'s count — a brand-new entry, or a redirect-update that
        // moves the entry from a different peer. A same-peer re-register leaves
        // the per-peer count unchanged, so it must not be denied at the cap.
        if existing_dst != Some(dst_node_id) {
            let peer_count = self.per_peer.get(&dst_node_id).copied().unwrap_or(0);
            if (peer_count as usize) >= self.limits.entries_per_peer {
                return false;
            }
        }
        let next_total = self
            .total_bytes
            .saturating_sub(existing_bytes)
            .checked_add(frame_bytes_len);
        if next_total.is_none_or(|bytes| bytes > self.limits.bytes) {
            return false;
        }
        let current_peer_bytes = self.per_peer_bytes.get(&dst_node_id).copied().unwrap_or(0);
        let replaced_here = if existing_dst == Some(dst_node_id) {
            existing_bytes
        } else {
            0
        };
        let next_peer_bytes = current_peer_bytes
            .saturating_sub(replaced_here)
            .checked_add(frame_bytes_len);
        if next_peer_bytes.is_none_or(|bytes| bytes > self.limits.bytes_per_peer) {
            return false;
        }
        let deadline = Instant::now() + Duration::from_millis(DELIVERY_ACK_TIMEOUT_MS);
        // When re-registering a
        // content_id that was previously bound to a DIFFERENT
        // `dst_node_id` (e.g. delivery retry redirected to a new peer)
        // decrement the old peer's counter before incrementing the new
        // one. Previously the prior peer's counter stayed inflated
        // until eviction, causing per-peer cap to deny legitimate new
        // registrations.
        let prior = self.pending.insert(
            content_id,
            PendingEntry {
                frames,
                frame_bytes_len,
                next_hop,
                dst_node_id,
                src_app_id,
                ack_key,
                attempts: 1,
                deadline,
                expires_at,
            },
        );
        self.total_bytes = next_total.expect("validated above");
        if let Some(previous) = prior.as_ref() {
            decrement_peer_bytes(
                &mut self.per_peer_bytes,
                &previous.dst_node_id,
                previous.frame_bytes_len,
            );
        }
        *self.per_peer_bytes.entry(dst_node_id).or_insert(0) += frame_bytes_len;
        match prior {
            None => {
                // Fresh insert — increment the new peer's counter.
                *self.per_peer.entry(dst_node_id).or_insert(0) += 1;
            }
            Some(prev) if prev.dst_node_id != dst_node_id => {
                // Same content_id rebound to a different peer — net
                // zero on the new peer (it was 0 before, and we add
                // 1 here), but decrement the old peer.
                decrement_peer(&mut self.per_peer, &prev.dst_node_id);
                *self.per_peer.entry(dst_node_id).or_insert(0) += 1;
            }
            Some(_) => {
                // Same peer — counter unchanged.
            }
        }
        true
    }

    /// Acknowledge successful delivery — removes the entry if present.
    pub fn ack(&mut self, content_id: &[u8; 32]) {
        if let Some(entry) = self.pending.remove(content_id) {
            decrement_peer(&mut self.per_peer, &entry.dst_node_id);
            self.total_bytes = self.total_bytes.saturating_sub(entry.frame_bytes_len);
            decrement_peer_bytes(
                &mut self.per_peer_bytes,
                &entry.dst_node_id,
                entry.frame_bytes_len,
            );
        }
    }

    /// Acknowledge successful delivery and return both the relay `next_hop`
    /// (for relay reputation tracking) and the `src_app_id`
    /// (for E2E delivery stage notification to the originating app).
    ///
    /// Returns `Some((next_hop, src_app_id))` if the entry was found and
    /// removed, `None` if unknown or already acknowledged.
    pub fn ack_and_get_info(&mut self, content_id: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        self.pending.remove(content_id).map(|e| {
            decrement_peer(&mut self.per_peer, &e.dst_node_id);
            self.total_bytes = self.total_bytes.saturating_sub(e.frame_bytes_len);
            decrement_peer_bytes(&mut self.per_peer_bytes, &e.dst_node_id, e.frame_bytes_len);
            (e.next_hop, e.src_app_id)
        })
    }

    /// **C-09** — like [`Self::ack_and_get_info`] but **does not remove** the
    /// entry. Returns `(next_hop, src_app_id, ack_key)`. The caller reads the
    /// stored `ack_key` to verify a DELIVERED MAC *before* deciding to clear the
    /// entry (via [`Self::ack`]) and credit reputation — so a forged ACK whose
    /// MAC fails leaves the pending entry intact (retransmit continues) and
    /// earns nothing.
    pub fn peek_ack_info(&self, content_id: &[u8; 32]) -> Option<([u8; 32], [u8; 32], [u8; 32])> {
        self.pending
            .get(content_id)
            .map(|e| (e.next_hop, e.src_app_id, e.ack_key))
    }

    /// Final recipient of an in-flight acknowledged message.
    pub fn recipient(&self, content_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.pending.get(content_id).map(|entry| entry.dst_node_id)
    }

    /// Admission must stop if an ACK cleared this message, a new registration
    /// replaced the attempt or the recipient was revoked while it waited.
    pub fn retry_is_current(&self, content_id: &[u8; 32], attempt: u32) -> bool {
        self.pending.get(content_id).is_some_and(|entry| {
            entry.attempts == attempt
                && entry.expires_at.is_none_or(|until| Instant::now() < until)
                && !self
                    .recipient_revocation_check
                    .as_ref()
                    .is_some_and(|check| check(&entry.dst_node_id))
        })
    }

    // cleanup: `peek_src_app_id` removed — ended up
    // using `ack_and_get_info` (consume on DELIVERED) at delivery.rs:1086, so
    // this non-consuming peek had zero non-test callers. Re-introduce from git
    // history if a stage-notification path needs the src_app_id without ACK.

    /// Drive the timer: collect outcomes for all entries whose deadline has
    /// passed. Entries that still have attempts left are rescheduled;
    /// exhausted entries are removed and returned as `Failed`.
    ///
    /// Call this on every `DELIVERY_ACK_CHECK_INTERVAL_MS` tick.
    pub fn tick(&mut self) -> Vec<AckTickOutcome> {
        self.tick_with_batch_admission(&HashSet::new(), usize::MAX)
    }

    /// A bounded local chunk sender owns these retries until admission ends.
    /// Do not spend another attempt or expire an in-flight batch. When worker
    /// slots are full, leave other chunk deadlines/attempts intact; ordinary
    /// single-frame delivery still ticks normally.
    pub fn tick_with_batch_admission(
        &mut self,
        in_flight: &HashSet<[u8; 32]>,
        mut batch_slots: usize,
    ) -> Vec<AckTickOutcome> {
        let now = Instant::now();
        let mut outcomes = Vec::new();
        let timeout = Duration::from_millis(DELIVERY_ACK_TIMEOUT_MS);
        let per_peer = &mut self.per_peer;
        let per_peer_bytes = &mut self.per_peer_bytes;
        let total_bytes = &mut self.total_bytes;
        let revocation_check = self.recipient_revocation_check.as_deref();

        self.pending.retain(|&content_id, entry| {
            let revoked = revocation_check.is_some_and(|check| check(&entry.dst_node_id));
            let expired = entry.expires_at.is_some_and(|until| now >= until);
            if !revoked && !expired && (now < entry.deadline || in_flight.contains(&content_id)) {
                return true;
            }
            if revoked || expired || entry.attempts >= MAX_DELIVERY_ATTEMPTS {
                outcomes.push(if revoked {
                    AckTickOutcome::Revoked {
                        content_id,
                        src_app_id: entry.src_app_id,
                    }
                } else {
                    AckTickOutcome::Failed {
                        content_id,
                        src_app_id: entry.src_app_id,
                        next_hop: entry.next_hop,
                        dst_node_id: entry.dst_node_id,
                    }
                });
                decrement_peer(per_peer, &entry.dst_node_id);
                decrement_peer_bytes(per_peer_bytes, &entry.dst_node_id, entry.frame_bytes_len);
                *total_bytes = total_bytes.saturating_sub(entry.frame_bytes_len);
                false
            } else {
                if entry.frames.len() > 1 {
                    if batch_slots == 0 {
                        return true;
                    }
                    batch_slots -= 1;
                }
                entry.attempts += 1;
                entry.deadline = now + timeout;
                outcomes.push(AckTickOutcome::Retransmit {
                    content_id,
                    next_hop: entry.next_hop,
                    dst_node_id: entry.dst_node_id,
                    frames: Arc::clone(&entry.frames),
                    attempt: entry.attempts,
                    expires_at: entry.expires_at,
                });
                true
            }
        });

        outcomes
    }

    /// Start the ACK wait after a retry's bounded source admission finishes.
    /// An ACK that already removed the entry wins; a stale completion cannot
    /// replace another attempt's next hop or deadline.
    pub fn finish_retry_admission(
        &mut self,
        content_id: &[u8; 32],
        attempt: u32,
        accepted_hop: Option<[u8; 32]>,
    ) {
        if let Some(entry) = self.pending.get_mut(content_id)
            && entry.attempts == attempt
        {
            if let Some(hop) = accepted_hop {
                entry.next_hop = hop;
            }
            entry.deadline = Instant::now() + Duration::from_millis(DELIVERY_ACK_TIMEOUT_MS);
        }
    }

    /// Number of in-flight entries currently tracked.
    pub fn len(&self) -> usize {
        self.pending.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Number of carrier frames retained for one logical acknowledged message.
    /// Useful for metrics and black-box wiring tests; returns no frame bytes.
    pub fn tracked_frame_count(&self, content_id: &[u8; 32]) -> Option<usize> {
        self.pending.get(content_id).map(|entry| entry.frames.len())
    }

    /// Update the stored `next_hop` for a tracked entry so that future
    /// retransmits target the new relay peer instead of the stale one.
    /// Called after a successful re-route when the original hop is dead.
    pub fn update_next_hop(&mut self, content_id: &[u8; 32], new_hop: [u8; 32]) {
        if let Some(entry) = self.pending.get_mut(content_id) {
            entry.next_hop = new_hop;
        }
    }
}

/// decrement the per-peer counter and prune the
/// entry once it hits zero.
fn decrement_peer(per_peer: &mut HashMap<[u8; 32], u32>, dst_node_id: &[u8; 32]) {
    if let Some(c) = per_peer.get_mut(dst_node_id) {
        *c = c.saturating_sub(1);
        if *c == 0 {
            per_peer.remove(dst_node_id);
        }
    }
}

fn decrement_peer_bytes(
    per_peer: &mut HashMap<[u8; 32], usize>,
    dst_node_id: &[u8; 32],
    bytes: usize,
) {
    if let Some(current) = per_peer.get_mut(dst_node_id) {
        *current = current.saturating_sub(bytes);
        if *current == 0 {
            per_peer.remove(dst_node_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(b: u8) -> [u8; 32] {
        [b; 32]
    }
    fn dst() -> [u8; 32] {
        [0xDD; 32]
    }
    fn hop() -> [u8; 32] {
        [0xEE; 32]
    }
    fn src() -> [u8; 32] {
        [0xAA; 32]
    }

    #[test]
    fn ack_clears_entry() {
        let mut t = PendingAckTracker::new();
        t.register(cid(1), hop(), dst(), src(), [0u8; 32], vec![0xAA]);
        assert_eq!(t.len(), 1);
        t.ack(&cid(1));
        assert!(t.is_empty());
    }

    #[test]
    fn tick_no_timeout_returns_nothing() {
        let mut t = PendingAckTracker::new();
        t.register(cid(2), hop(), dst(), src(), [0u8; 32], vec![]);
        assert!(t.tick().is_empty());
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn revocation_discards_pending_and_in_flight_entries_and_releases_budget() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let revoked = Arc::new(AtomicBool::new(false));
        let check = Arc::clone(&revoked);
        let mut tracker = PendingAckTracker::new().with_recipient_revocation_check(move |peer| {
            *peer == dst() && check.load(Ordering::Relaxed)
        });
        assert!(tracker.register(cid(1), hop(), dst(), src(), [0; 32], vec![1; 64]));
        assert!(tracker.register_batch(
            cid(2),
            hop(),
            dst(),
            src(),
            [0; 32],
            vec![vec![2; 32], vec![3; 32]],
        ));
        let allowed = [0x44; 32];
        assert!(tracker.register(cid(3), hop(), allowed, src(), [0; 32], vec![3; 16]));
        let in_flight = HashSet::from([cid(2)]);
        assert!(tracker.tick_with_batch_admission(&in_flight, 0).is_empty());

        revoked.store(true, Ordering::Relaxed);
        assert!(!tracker.retry_is_current(&cid(1), 1));
        let outcomes = tracker.tick_with_batch_admission(&in_flight, 0);
        let removed: HashSet<_> = outcomes
            .into_iter()
            .map(|outcome| match outcome {
                AckTickOutcome::Revoked {
                    content_id,
                    src_app_id,
                } => {
                    assert_eq!(src_app_id, src());
                    content_id
                }
                other => panic!("expected revocation, got {other:?}"),
            })
            .collect();
        assert_eq!(removed, HashSet::from([cid(1), cid(2)]));
        assert_eq!(tracker.total_bytes, 16);
        assert!(!tracker.per_peer.contains_key(&dst()));
        assert!(!tracker.per_peer_bytes.contains_key(&dst()));
        assert!(tracker.retry_is_current(&cid(3), 1));
        assert!(tracker.tick().is_empty());
    }

    #[test]
    fn cycle8_f13_reregister_existing_at_cap_is_allowed() {
        // audit cycle-8 F13 — at the per-peer cap, a NEW content_id is rejected,
        // but re-registering an EXISTING content_id (a retransmit refresh)
        // replaces in place and must still succeed rather than being denied.
        let mut t = PendingAckTracker::new();
        let dst_a = [0xAA; 32];
        for i in 0..MAX_PENDING_ACK_PER_PEER {
            assert!(t.register([i as u8; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        }
        // A brand-new content_id at the cap is rejected.
        assert!(!t.register([0xFE; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        // Re-registering content_id [0;32] (already present) for the same peer
        // succeeds — it's a replacement, not growth.
        assert!(t.register([0u8; 32], hop(), dst_a, src(), [0u8; 32], vec![0x99]));
        assert_eq!(t.len(), MAX_PENDING_ACK_PER_PEER);
    }

    #[test]
    fn per_peer_cap_rejects_excess_entries_for_same_peer() {
        let mut t = PendingAckTracker::new();
        let dst_a = [0xAA; 32];
        // Fill exactly to the per-peer cap.
        for i in 0..MAX_PENDING_ACK_PER_PEER {
            assert!(t.register([i as u8; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        }
        // The next register for the same peer should fail.
        assert!(!t.register([0xFE; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        // A different peer is still accepted.
        let dst_b = [0xBB; 32];
        assert!(t.register([0xFD; 32], hop(), dst_b, src(), [0u8; 32], vec![]));
    }

    #[test]
    fn ack_releases_per_peer_slot() {
        let mut t = PendingAckTracker::new();
        let dst_a = [0xAA; 32];
        for i in 0..MAX_PENDING_ACK_PER_PEER {
            assert!(t.register([i as u8; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        }
        assert!(!t.register([0xFE; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
        // Free one slot.
        t.ack(&[0u8; 32]);
        // Now there should be room again.
        assert!(t.register([0xFE; 32], hop(), dst_a, src(), [0u8; 32], vec![]));
    }

    #[test]
    fn original_elapsed_expiry_stops_an_admitted_retry() {
        let mut tracker = PendingAckTracker::new();
        let now = Instant::now();
        let expires_at = now + Duration::from_secs(30);
        assert!(tracker.register_until(
            cid(3),
            hop(),
            dst(),
            src(),
            [0; 32],
            vec![0xBB],
            Some(expires_at),
        ));
        tracker.pending.get_mut(&cid(3)).unwrap().deadline = now - Duration::from_millis(1);
        assert!(matches!(
            tracker.tick().as_slice(),
            [AckTickOutcome::Retransmit { attempt: 2, expires_at: Some(at), .. }] if *at == expires_at
        ));
        assert!(tracker.retry_is_current(&cid(3), 2));
        tracker.pending.get_mut(&cid(3)).unwrap().expires_at = Some(now - Duration::from_millis(1));
        assert!(!tracker.retry_is_current(&cid(3), 2));
        let in_flight = HashSet::from([cid(3)]);
        assert!(matches!(
            tracker.tick_with_batch_admission(&in_flight, 0).as_slice(),
            [AckTickOutcome::Failed { content_id, .. }] if *content_id == cid(3)
        ));
        assert!(tracker.is_empty());
    }

    #[test]
    fn tick_retransmits_then_fails() {
        use std::time::Duration;
        let mut t = PendingAckTracker::new();
        t.register(cid(3), hop(), dst(), src(), [0u8; 32], vec![0xBB]);
        if let Some(e) = t.pending.get_mut(&cid(3)) {
            e.deadline = Instant::now() - Duration::from_millis(1);
        }

        let out = t.tick();
        assert_eq!(out.len(), 1);
        assert!(matches!(
            out[0],
            AckTickOutcome::Retransmit { attempt: 2, .. }
        ));
        assert_eq!(t.len(), 1);

        for expected_attempt in 3..=MAX_DELIVERY_ATTEMPTS {
            if let Some(e) = t.pending.get_mut(&cid(3)) {
                e.deadline = Instant::now() - Duration::from_millis(1);
            }
            let out = t.tick();
            assert_eq!(out.len(), 1);
            assert!(
                matches!(out[0], AckTickOutcome::Retransmit { attempt, .. } if attempt == expected_attempt)
            );
        }

        if let Some(e) = t.pending.get_mut(&cid(3)) {
            e.deadline = Instant::now() - Duration::from_millis(1);
        }
        let out = t.tick();
        assert_eq!(out.len(), 1);
        // The Failed outcome must carry BOTH next_hop and dst_node_id so the
        // consumer can tell a relayed timeout from a direct-to-offline-dst one
        // (audit cycle-10 — relay-reputation attribution guard).
        assert!(matches!(
            out[0],
            AckTickOutcome::Failed { next_hop, dst_node_id, .. }
                if next_hop == hop() && dst_node_id == dst()
        ));
        assert!(t.is_empty());
    }

    #[test]
    fn bounded_batch_admission_keeps_attempts_and_single_frame_timer_live() {
        let mut tracker = PendingAckTracker::new();
        for id in [1, 2, 3] {
            tracker.register_batch(
                cid(id),
                hop(),
                dst(),
                src(),
                [4; 32],
                vec![vec![1], vec![2]],
            );
        }
        tracker.register(cid(4), hop(), dst(), src(), [4; 32], vec![3]);
        for entry in tracker.pending.values_mut() {
            entry.deadline = Instant::now() - Duration::from_secs(1);
        }
        let busy = HashSet::from([cid(1)]);
        let outcomes = tracker.tick_with_batch_admission(&busy, 1);
        assert_eq!(
            outcomes.len(),
            2,
            "one chunk worker and the ordinary single frame"
        );
        assert!(outcomes.iter().any(
            |o| matches!(o,AckTickOutcome::Retransmit {content_id,..} if *content_id==cid(4))
        ));
        assert_eq!(tracker.pending[&cid(1)].attempts, 1);
        assert_eq!(
            [2, 3]
                .into_iter()
                .filter(|id| tracker.pending[&cid(*id)].attempts == 2)
                .count(),
            1
        );
        assert!(tracker.tick_with_batch_admission(&busy, 0).is_empty());
        tracker.pending.get_mut(&cid(1)).unwrap().attempts = MAX_DELIVERY_ATTEMPTS;
        assert!(
            tracker.tick_with_batch_admission(&busy, 0).is_empty(),
            "busy admission cannot expire"
        );
        assert!(
            tracker
                .tick_with_batch_admission(&HashSet::new(), 0)
                .iter()
                .any(|o| matches!(o,AckTickOutcome::Failed {content_id,..} if *content_id==cid(1)))
        );
    }

    #[test]
    fn retry_completion_rearms_only_current_attempt_and_ack_wins() {
        let mut tracker = PendingAckTracker::new();
        tracker.register_batch(cid(1), hop(), dst(), src(), [4; 32], vec![vec![1], vec![2]]);
        let entry = tracker.pending.get_mut(&cid(1)).unwrap();
        entry.attempts = 2;
        entry.deadline = Instant::now() - Duration::from_secs(1);
        let old_deadline = entry.deadline;
        assert!(tracker.retry_is_current(&cid(1), 2));
        assert!(!tracker.retry_is_current(&cid(1), 1));
        tracker.finish_retry_admission(&cid(1), 1, Some([5; 32]));
        assert_eq!(tracker.pending[&cid(1)].deadline, old_deadline);
        assert_eq!(tracker.pending[&cid(1)].next_hop, hop());
        tracker.finish_retry_admission(&cid(1), 2, Some([5; 32]));
        assert_eq!(tracker.pending[&cid(1)].next_hop, [5; 32]);
        assert!(tracker.pending[&cid(1)].deadline > Instant::now());
        assert!(tracker.tick().is_empty());
        tracker.ack(&cid(1));
        assert!(!tracker.retry_is_current(&cid(1), 2));
        tracker.finish_retry_admission(&cid(1), 2, Some(hop()));
        assert!(tracker.is_empty());
        assert_eq!(tracker.total_bytes, 0);
    }

    #[test]
    fn chunk_batch_is_one_entry_and_ack_releases_all_bytes() {
        let mut t = PendingAckTracker::new();
        assert!(t.register_batch(
            cid(4),
            hop(),
            dst(),
            src(),
            [0x44; 32],
            vec![vec![1, 2, 3], vec![4, 5], vec![6]],
        ));
        assert_eq!(t.len(), 1);
        assert_eq!(t.total_bytes, 6);
        assert_eq!(t.per_peer_bytes.get(&dst()), Some(&6));

        t.pending.get_mut(&cid(4)).unwrap().deadline =
            Instant::now() - std::time::Duration::from_millis(1);
        let outcomes = t.tick();
        match &outcomes[0] {
            AckTickOutcome::Retransmit {
                frames, attempt, ..
            } => {
                assert_eq!(*attempt, 2);
                assert_eq!(frames.len(), 3);
                assert_eq!(&*frames[0], &[1, 2, 3]);
                assert_eq!(&*frames[1], &[4, 5]);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        t.ack(&cid(4));
        assert_eq!(t.total_bytes, 0);
        assert!(t.per_peer_bytes.is_empty());
    }

    #[test]
    fn byte_caps_and_replacement_accounting_are_enforced() {
        let mut t = PendingAckTracker::new();
        t.limits.bytes = 8;
        t.limits.bytes_per_peer = 6;
        assert!(t.register_batch(
            cid(5),
            hop(),
            dst(),
            src(),
            [0; 32],
            vec![vec![0; 3], vec![0; 3]],
        ));
        assert!(!t.register(cid(6), hop(), dst(), src(), [0; 32], vec![0]));

        // Replacing the same id subtracts its old bytes before applying caps.
        assert!(t.register(cid(5), hop(), dst(), src(), [0; 32], vec![9, 9]));
        assert_eq!(t.total_bytes, 2);
        assert_eq!(t.per_peer_bytes.get(&dst()), Some(&2));

        let other_dst = [0xBC; 32];
        assert!(t.register(cid(7), hop(), other_dst, src(), [0; 32], vec![0; 6]));
        assert_eq!(t.total_bytes, 8);
        assert!(!t.register(cid(8), hop(), other_dst, src(), [0; 32], vec![1]));
    }
}
