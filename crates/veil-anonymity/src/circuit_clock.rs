//! Process-local circuit and rendezvous lifecycle clock. Never used as a wire timestamp,
//! registration epoch, descriptor period or certificate time.

use std::sync::OnceLock;
use std::time::Instant;

/// All local circuit/rendezvous tables and their runtime producers share this origin.
/// Zero is reserved for "no activity yet"; the arbitrary offset has no
/// calendar interpretation and leaves room for synthetic older observations.
pub fn now_secs() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    const LOCAL_ORIGIN: u64 = 1 << 32;
    LOCAL_ORIGIN.saturating_add(ORIGIN.get_or_init(Instant::now).elapsed().as_secs())
}

#[cfg(test)]
mod tests {
    #[test]
    fn shared_clock_is_positive_and_nondecreasing() {
        let first = super::now_secs();
        assert_ne!(first, 0);
        let second = std::thread::spawn(super::now_secs).join().unwrap();
        assert!(second >= first);
        assert!(super::now_secs() >= second);
    }
}
