//! Exclusive advisory locks. Keep the file open for the entire critical section.
//! On Unix duplicated descriptors share the lock until the last one closes.
use std::fs::{File, TryLockError};
use std::io;

/// Wait for the current owner. Only use where blocking is intentional.
pub fn lock_exclusive(file: &File) -> io::Result<()> {
    #[cfg(target_os = "android")]
    return flock(file, libc::LOCK_EX);
    #[cfg(not(target_os = "android"))]
    file.lock()
}

/// Distinguish contention from failure to establish exclusion.
pub fn try_lock_exclusive(file: &File) -> Result<(), TryLockError> {
    #[cfg(target_os = "android")]
    return flock(file, libc::LOCK_EX | libc::LOCK_NB).map_err(|error| {
        if error.kind() == io::ErrorKind::WouldBlock {
            TryLockError::WouldBlock
        } else {
            TryLockError::Error(error)
        }
    });
    #[cfg(not(target_os = "android"))]
    file.try_lock()
}

// Rust std returns Unsupported on Android even though bionic provides flock.
#[cfg(target_os = "android")]
fn flock(file: &File, operation: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: the borrowed File keeps this descriptor live throughout the call.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_handles_contend_then_reacquire() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock");
        let first = File::create(&path).unwrap();
        let second = File::options().read(true).write(true).open(&path).unwrap();
        try_lock_exclusive(&first).unwrap();
        assert!(matches!(
            try_lock_exclusive(&second),
            Err(TryLockError::WouldBlock)
        ));
        drop(first);
        lock_exclusive(&second).unwrap();
        let third = File::open(&path).unwrap();
        assert!(matches!(
            try_lock_exclusive(&third),
            Err(TryLockError::WouldBlock)
        ));
        drop(second);
        try_lock_exclusive(&third).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pinned_directory_stays_locked_until_last_duplicate_closes() {
        let dir = tempfile::tempdir().unwrap();
        let root = File::open(dir.path()).unwrap();
        let other = File::open(dir.path()).unwrap();
        let duplicate = root.try_clone().unwrap();
        try_lock_exclusive(&duplicate).unwrap();
        drop(duplicate);
        assert!(matches!(
            try_lock_exclusive(&other),
            Err(TryLockError::WouldBlock)
        ));
        drop(root);
        try_lock_exclusive(&other).unwrap();
    }
}
