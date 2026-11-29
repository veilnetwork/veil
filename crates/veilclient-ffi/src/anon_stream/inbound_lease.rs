//! A receive circuit may outlive its idle review only if its own rendezvous
//! binding has returned a fresh challenge on that circuit. The relay handles
//! the challenge as ordinary splice data.

use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use veil_anonymity::circuit_register::COOKIE_LEN;

use super::{CIRCUIT_CONFIRM_TIMEOUT, CIRCUIT_PEER_TAG_LEN};

const PROBE_MAGIC: &[u8] = b"veil/idle1";
const NONCE_LEN: usize = 16;
const ECHO_LEN: usize = PROBE_MAGIC.len() + NONCE_LEN;
const PROBE_LEN: usize = COOKIE_LEN + ECHO_LEN;
const MAX_IDLE_LIFETIME: Duration = Duration::from_secs(900);

// A feed that does not have the lease drops a short, unknown echo as before.
const _: () = assert!(ECHO_LEN < CIRCUIT_PEER_TAG_LEN);

pub(super) struct InboundLease {
    opened_at: Instant,
    pending: Option<(Instant, [u8; NONCE_LEN])>,
    proved_at: Option<Instant>,
}

impl InboundLease {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            opened_at: now,
            pending: None,
            proved_at: None,
        }
    }

    pub(super) fn can_keep(&self, now: Instant, since: Instant) -> bool {
        self.within_lifetime(now) && self.proved_at.is_some_and(|proved| proved >= since)
    }

    pub(super) fn probe(
        &mut self,
        cookie: &[u8; COOKIE_LEN],
        now: Instant,
        since: Instant,
    ) -> Option<[u8; PROBE_LEN]> {
        if !self.within_lifetime(now) || self.can_keep(now, since) {
            return None;
        }
        let mut nonce = [0; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        self.pending = Some((now, nonce));
        let mut probe = [0; PROBE_LEN];
        probe[..COOKIE_LEN].copy_from_slice(cookie);
        probe[COOKIE_LEN..COOKIE_LEN + PROBE_MAGIC.len()].copy_from_slice(PROBE_MAGIC);
        probe[COOKIE_LEN + PROBE_MAGIC.len()..].copy_from_slice(&nonce);
        Some(probe)
    }

    pub(super) fn is_echo(payload: &[u8]) -> bool {
        payload.len() == ECHO_LEN && payload.starts_with(PROBE_MAGIC)
    }

    pub(super) fn observe_echo(&mut self, payload: &[u8], now: Instant) {
        if let Some((sent, nonce)) = self.pending
            && now.saturating_duration_since(sent) <= CIRCUIT_CONFIRM_TIMEOUT
            && payload.strip_prefix(PROBE_MAGIC) == Some(nonce.as_slice())
        {
            self.proved_at = Some(sent);
            self.pending = None;
        }
    }

    fn within_lifetime(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.opened_at) < MAX_IDLE_LIFETIME
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeping_a_circuit_requires_a_fresh_echo_on_that_circuit() {
        let opened = Instant::now();
        let since = opened + Duration::from_secs(195);
        let sent = opened + Duration::from_secs(240);
        let reviewed = opened + Duration::from_secs(300);
        let mut circuit = InboundLease::new(opened);
        let mut other = InboundLease::new(opened);
        assert!(!circuit.can_keep(reviewed, since));
        let first = circuit.probe(&[3; COOKIE_LEN], sent, since).unwrap();
        let echo = &first[COOKIE_LEN..];
        assert!(InboundLease::is_echo(echo));
        other.probe(&[3; COOKIE_LEN], sent, since).unwrap();
        other.observe_echo(echo, sent);
        assert!(!other.can_keep(reviewed, since));

        circuit.observe_echo(
            echo,
            sent + CIRCUIT_CONFIRM_TIMEOUT + Duration::from_secs(1),
        );
        assert!(!circuit.can_keep(reviewed, since));
        let retry_at = sent + Duration::from_secs(30);
        let second = circuit.probe(&[3; COOKIE_LEN], retry_at, since).unwrap();
        circuit.observe_echo(echo, retry_at);
        assert!(!circuit.can_keep(reviewed, since));
        circuit.observe_echo(&second[COOKIE_LEN..], retry_at);
        assert!(circuit.can_keep(reviewed, since));
        assert!(circuit.probe(&[3; COOKIE_LEN], reviewed, since).is_none());
        assert!(!circuit.can_keep(reviewed, reviewed));
        assert!(!circuit.can_keep(opened + MAX_IDLE_LIFETIME, since));
    }
}
