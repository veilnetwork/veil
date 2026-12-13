//! Crate-wide micro utilities shared across layers.
//!
//! Only truly cross-cutting helpers live here (hex encoding that both `cfg`
//! and `node` need, clock sources, atomic-write retry). Layer-specific
//! helpers belong in that layer's own `util.rs`.

pub mod boot_clock;
pub mod diagnostic_clock;
pub mod discovery_network;
pub mod file_lock;
pub mod operator_trace;
pub mod sealed_trace;
pub mod suspend_clock;

/// Cross-platform mlocked-bytes primitive for secret-key allocations.
/// See [`mlock::MlockedBytes`].
pub mod mlock;

/// Sensitive-bytes container with automatic mlock-or-fallback selection.
/// See [`sensitive_bytes::SensitiveBytes`].
pub mod sensitive_bytes;

/// Process-wide outbound-interface pin used to keep Veil control sockets out
/// of an OS full-tunnel route on Windows.
pub mod outbound_interface;

/// Owner-only NTFS DACLs for bearer-secret files. Windows only — POSIX gets
/// the same property from `0o600` at create time.
#[cfg(windows)]
mod win_acl;

/// What reading an object's access-control state actually established.
///
/// POSIX collapses to `OwnerOnly` by construction: the mode is set in the
/// `open(2)` that creates the file, so there is no window in which it could be
/// anything else and nothing to read back. Windows has to ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclVerdict {
    /// The DACL was read back and no trustee other than the owner is granted
    /// anything.
    OwnerOnly,
    /// The DACL was read back and `foreign_grants` trustees besides the owner
    /// are granted access. A NULL DACL — which means "everyone, everything",
    /// not "nobody" — counts as one.
    Shared { foreign_grants: usize },
    /// The DACL could neither be applied nor read back: the API failed, or the
    /// filesystem carries no ACLs at all (FAT32, some network redirectors).
    Unverifiable,
}

/// May a file carrying a bearer secret be published under `verdict`?
///
/// Only a DACL that was read back and named nobody but the owner qualifies.
/// `Unverifiable` is refused rather than tolerated, because the two outcomes
/// are indistinguishable afterwards: a token file on a filesystem that silently
/// dropped the ACL looks exactly like one that took it, and the process that
/// could still have deleted it has already moved on. The cost of refusing is a
/// node that will not start; the cost of guessing is a 32-byte admin/IPC
/// credential readable by every account on the machine.
pub fn secret_write_permitted(verdict: &AclVerdict) -> bool {
    matches!(verdict, AclVerdict::OwnerOnly)
}

/// Run `op` with up to 5 attempts when it returns
/// [`std::io::ErrorKind::PermissionDenied`]. Exponential backoff
/// 25 / 50 / 100 / 200 ms before retries 2-5; any other error is
/// propagated immediately.
///
/// Motivation: WSL2 ext4 sporadically returns `EACCES` on `openat`/`mkdirat`
/// when many threads contend on `/tmp` directory-entry cache. This retry
/// papers over the kernel race without hiding real permission misconfigs
/// — a permanent `EACCES` (wrong owner, immutable bit) still surfaces after
/// the retries (worst-case ~375 ms accumulated delay before final error).
pub fn with_eacces_retry<F, T>(mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    const ATTEMPTS: u32 = 5;
    let mut last_err: Option<std::io::Error> = None;
    for attempt in 0..ATTEMPTS {
        match op() {
            Ok(v) => return Ok(v),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                if attempt + 1 < ATTEMPTS {
                    let delay_ms = 25u64 << attempt; // 25, 50, 100, 200
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                }
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.expect("loop body sets last_err on every PermissionDenied iteration"))
}

/// Wrapper around [`std::fs::create_dir_all`] with
/// [`with_eacces_retry`] semantics.
pub fn create_dir_all_with_eacces_retry(path: &std::path::Path) -> std::io::Result<()> {
    with_eacces_retry(|| std::fs::create_dir_all(path))
}

/// Create the runtime directory and restrict it to the current user: `0o700`
/// on Unix, an inheritable owner-SID-only DACL on Windows.
///
/// `veil_cfg::locate::runtime_veil_dir` has always documented this as the
/// caller's job — "the directory is not created here, that's the caller's job
/// after applying the correct mode (`0o700` on Unix / ACL-owner-only on
/// Windows)" — and every caller was reaching for a bare `create_dir_all`, which
/// applies neither. That matters because the directory is where the admin and
/// IPC bearer tokens land, and the platform default falls through to `%TEMP%`
/// (`C:\Windows\Temp` for a service account) when neither `%LOCALAPPDATA%` nor
/// `%APPDATA%` is set.
///
/// Tightening is BEST-EFFORT and logged, not fatal: a directory that stays
/// permissive cannot by itself expose a file whose own DACL denies the reader,
/// so the token file's own verified permissions remain the gate. Refusing to
/// start over a directory ACL would trade a contained weakness for an outage.
pub fn create_dir_owner_only(path: &std::path::Path) -> std::io::Result<()> {
    create_dir_all_with_eacces_retry(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
            log::warn!(
                "could not restrict runtime directory {} to 0o700: {e} — files \
                 written there still carry their own owner-only mode",
                path.display()
            );
        }
    }

    #[cfg(windows)]
    if let Err(e) = win_acl::harden_dir(path) {
        log::warn!(
            "could not restrict runtime directory {} to an owner-only ACL: {e} — \
             bearer-token files written there still carry their own verified \
             owner-only ACL",
            path.display()
        );
    }

    Ok(())
}

/// Arm `command` to call `setsid` in the child between `fork` and `exec`
/// so daemon-mode spawns detach from the controlling terminal.
///
/// No-op on non-Unix platforms — Windows uses different process-group
/// primitives handled separately in the daemon path.
#[cfg(unix)]
pub fn setsid_on_spawn(command: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only calls `setsid` and constructs an
    // `io::Error` on failure. Both are async-signal-safe operations
    // permitted between `fork` and `exec`.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Non-Unix no-op; see [`setsid_on_spawn`] above.
#[cfg(not(unix))]
pub fn setsid_on_spawn(_command: &mut std::process::Command) {}

/// scrub a spawning `Command`'s environment to a
/// minimal allow-list before spawn. Carries through only:
///
/// * `PATH` — pinned to a minimal `/usr/bin:/bin` if the parent did not
///   set it. Stdlib requires a PATH for any future
///   `Command::new("name")` (vs. absolute path) calls in the child.
/// * `HOME`, `USER`, `LOGNAME` — needed by tilde-expansion and user-
///   relative config paths.
/// * `TZ` — timestamp formatting.
/// * `LANG`, `LC_ALL` — UTF-8 stderr formatting (when set).
/// * `RUST_BACKTRACE` — preserve debug-friendliness on operator opt-in.
///
/// **Notably dropped**: `LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_*`
/// `RUST_LOG` (custom targets can divert logs), `PYTHONPATH`
/// `VEIL_*` (only the explicit `--config` arg should drive veil
/// behaviour). The pattern matches systemd's `EnvironmentFile=` discipline.
///
/// Use this for long-lived daemon spawns (`spawn_restart_child`
/// `spawn_background_node_process`) where the child runs unattended and
/// the parent's env could come from an exec'd-into context (sudo, su
/// CI runner) with unwanted variables in scope.
pub fn scrub_command_env(command: &mut std::process::Command) {
    const ALLOW: &[&str] = &[
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "TZ",
        "LANG",
        "LC_ALL",
        "RUST_BACKTRACE",
    ];
    command.env_clear();
    for &key in ALLOW {
        if let Ok(value) = std::env::var(key) {
            command.env(key, value);
        }
    }
    // Make sure PATH is always set — child needs it to resolve any
    // sub-spawn target by name. Falls to the POSIX-standard minimum.
    if std::env::var_os("PATH").is_none() {
        command.env("PATH", "/usr/bin:/bin");
    }
}

/// Count the number of leading zero bits in `bytes` (big-endian).
///
/// Scans from the most-significant byte; stops as soon as a non-zero
/// byte is found. For a 32-byte BLAKE3 hash the maximum is 256.
///
/// previously duplicated in 8 modules (`node/util.rs`
/// `node/identity/verify.rs/publish.rs/resolver.rs`, `node/pex/initiator.rs`
/// `node/routing/pow.rs`, `crypto/pow/score.rs`, `cfg/sovereign_flow.rs`)
/// with varying return types (u8 / u16 / u32). One canonical `u32`
/// version lives here; call sites that want a narrower type cast down.
pub fn leading_zero_bits(bytes: &[u8]) -> u32 {
    let mut total = 0u32;
    for byte in bytes {
        let zeros = byte.leading_zeros();
        total += zeros;
        if zeros != 8 {
            break;
        }
    }
    total
}

/// Atomically replace `path` with `bytes`.
///
/// Sequence: write → `<path>.tmp` (mode 0o600 on Unix), `fsync`
/// `rename(tmp, path)`. A crash mid-write leaves only the sidecar tmp
/// file; the target is either the previous version or the new version
/// never truncated garbage.
///
/// The tmp write and the mkdir-of-parent are wrapped in
/// [`with_eacces_retry`] to paper over WSL2 kernel-level `EACCES` flakes
/// on shared `/tmp` directory-entry cache.
///
/// previously the tmp file inherited the
/// process umask (typically `0o644` on Linux → world-readable), which
/// leaked the peer-graph in every snapshot consumer (RouteCache
/// RTT table, Vivaldi coords, GatewayList, peer-pubkeys, autodiscover
/// cache). On Unix we now hard-set mode `0o600` at create time so the
/// snapshot is owner-readable only. On non-Unix targets (Windows) the
/// default ACL inherits from the parent directory; deployments are
/// expected to keep `~/.veil/` (or equivalent) under the user's own
/// profile, where the directory ACL already excludes other users. A file whose
/// contents are a BEARER SECRET must not settle for that inheritance — use
/// [`atomic_write_owner_only`], which sets and verifies an explicit DACL.
pub fn atomic_write(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    atomic_write_inner(path, bytes, false)
}

/// [`atomic_write`] for a file whose contents authenticate the reader.
///
/// Adds, on Windows only, an explicit owner-SID-only DACL on the staging file
/// (inherited by the published path through the rename) and a read-back of the
/// published path, and FAILS rather than leaving a file whose permissions could
/// not be confirmed — see [`secret_write_permitted`] for why an unverifiable
/// ACL is refused instead of warned about. The refusal path deletes the file it
/// could not vouch for.
///
/// On POSIX this is byte-for-byte [`atomic_write`]: `0o600` is applied by the
/// `open(2)` that creates the staging file and carried by the rename, so there
/// is nothing to add and nothing to check.
pub fn atomic_write_owner_only(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    atomic_write_inner(path, bytes, true)
}

/// Publish `bytes` at `path` ONLY if nothing is there yet.
///
/// `O_EXCL` rather than [`atomic_write`]'s temp-and-rename, and the difference
/// is the whole point: a rename ALWAYS wins, so two processes that both create
/// a fresh secret on first start both believe they published, while the disk
/// holds one of them. The loser then runs on a key nothing on disk backs, and
/// everything it sealed under that key is un-openable at its next start —
/// silently.
///
/// Here the race has a winner and a LOSER: `AlreadyExists` is the signal that
/// somebody else published first, and the caller must adopt what is on disk
/// rather than keep what it generated.
///
/// Publishing is TWO steps — the claim on the name, then the bytes — so a
/// reader arriving between them sees a file of length zero. That is not
/// corruption, it is a publish in progress, and an adopting caller has to
/// tolerate it briefly (see the retry in `anonymity_x25519::load_after_race`).
///
/// Mode `0o600` and `O_NOFOLLOW` on Unix, exactly as the staging file of
/// [`atomic_write`]; on Windows the parent directory's ACL applies, which for
/// a BEARER SECRET is the same caveat [`atomic_write`] documents.
pub fn write_new_owner_only(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent();
    if let Some(p) = parent {
        create_dir_all_with_eacces_retry(p)?;
    }
    // Written to a TEMP name and published by LINKING it, rather than opened
    // at the final name and filled in place.
    //
    // The direct version made the claim in two steps, and a crash or a write
    // error between them left the final name existing and EMPTY — a claim
    // nobody would ever finish, and every later start of that directory then
    // met a file it could neither read nor replace (report14 V14-L6). Here
    // the final name appears only once the bytes are on the platter, so a
    // reader either does not see it or sees it whole.
    //
    // `hard_link` and not `rename`: a rename REPLACES, and losing is the whole
    // point of this function. `link(2)` fails with `AlreadyExists` when the
    // target is there, which is the same answer `O_EXCL` gave and the answer
    // the caller acts on.
    let mut rand_bytes = [0u8; 8];
    getrandom::getrandom(&mut rand_bytes).map_err(|e| {
        std::io::Error::other(format!("write_new_owner_only: getrandom failed: {e}"))
    })?;
    let tmp = path.with_extension(format!("claim.{}", bytes_to_hex(&rand_bytes)));
    {
        let mut f = open_owner_only_create_new(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let published = std::fs::hard_link(&tmp, path);
    // The temp is ours either way: we chose an unpredictable name and created
    // it with `O_EXCL`, so removing it cannot touch anybody else's file.
    let _ = std::fs::remove_file(&tmp);
    published?;
    // The DIRENT has to be durable too, or a power loss can leave the bytes on
    // disk with no name pointing at them — which reads as "never published"
    // and lets a later start mint a second key.
    if let Some(p) = parent {
        let _ = std::fs::File::open(p).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(test)]
mod write_new_tests {
    use super::*;

    /// The published name appears WHOLE or not at all.
    ///
    /// The version this replaced opened the final name with `O_EXCL` and then
    /// wrote into it, so a crash or a write error between the two left a file
    /// of length zero standing at the name every later start reads — a claim
    /// nobody would finish, and one that cannot be replaced either, because
    /// the next `O_EXCL` sees it and loses (report14 V14-L6).
    #[test]
    fn a_published_file_is_never_seen_half_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        write_new_owner_only(&path, &[7u8; 32]).expect("publish");
        assert_eq!(std::fs::read(&path).expect("read"), vec![7u8; 32]);

        // Nothing of the staging is left behind for the next start to trip
        // over — a stray claim file is how a directory grows one per crash.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "key")
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
    }

    /// A durable rename still replaces, which is what the install path needs.
    ///
    /// On POSIX this is `fs::rename` and the assertion is about the contract
    /// rather than the barrier: the barrier there is the caller's parent
    /// fsync, and on Windows it is `MOVEFILE_WRITE_THROUGH` inside the call —
    /// which cannot be observed from here, and is why the flag is asserted
    /// structurally in the update crate instead (report14 V14-L4).
    #[test]
    fn a_durable_rename_replaces_what_is_there() {
        let dir = tempfile::tempdir().expect("tempdir");
        let from = dir.path().join("new");
        let to = dir.path().join("installed");
        std::fs::write(&from, b"new binary").expect("stage");
        std::fs::write(&to, b"old binary").expect("old");

        rename_durable(&from, &to).expect("rename");

        assert_eq!(std::fs::read(&to).expect("read"), b"new binary");
        assert!(!from.exists(), "the staging name must be gone");
    }

    /// Losing is what this is for: the second publish must not replace the
    /// first, which a rename would.
    #[test]
    fn a_second_publish_loses_and_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        write_new_owner_only(&path, b"first").expect("first");
        let err = write_new_owner_only(&path, b"second").expect_err("must lose");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).expect("read"), b"first");

        // …and the loser's staging is not left lying around either.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "key")
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
    }

    /// Owner-only on POSIX, where it can be observed.
    #[test]
    #[cfg(unix)]
    fn a_published_secret_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("key");
        write_new_owner_only(&path, &[1u8; 32]).expect("publish");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "got {:o}", mode & 0o777);
    }
}

/// Rename `from` onto `to` with the directory entry made DURABLE.
///
/// `rename(2)` is atomic in the kernel and not durable until the parent
/// directory's entry is flushed, so a caller that needs the new name to
/// survive a power loss follows it with an fsync of the parent. Windows
/// documents no directory fsync at all, and `std::fs::rename` there gives no
/// barrier either — so the binary-replacement path skipped the durability
/// check entirely on that platform and advanced its installed-state floor
/// anyway. A power loss in that window leaves the OLD binary with a state file
/// that says the new release is installed, and the next apply refuses to
/// install the release that never landed (report14 V14-L4).
///
/// `MOVEFILE_WRITE_THROUGH` is the barrier Windows does have: the call does
/// not return until the change is flushed to disk. On POSIX this is
/// `fs::rename` unchanged — the caller's parent fsync is what makes it
/// durable there, and doing both would be the same barrier twice.
pub fn rename_durable(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        fn wide(p: &std::path::Path) -> Vec<u16> {
            p.as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        }
        let from_w = wide(from);
        let to_w = wide(to);
        // SAFETY: both buffers are NUL-terminated and outlive the call.
        let ok = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                from_w.as_ptr(),
                to_w.as_ptr(),
                windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING
                    | windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            // ERROR_ACCESS_DENIED (5) is not "you may not do this". On Windows
            // it is what `MoveFileEx` returns when the destination is open
            // elsewhere or carries the readonly attribute.
            //
            // `std::fs::rename` survives that by falling back to
            // `SetFileInformationByHandle` with POSIX semantics, which
            // replaces a file other handles still hold. Calling `MoveFileExW`
            // directly drops that fallback — which broke compaction outright
            // in hidden-volume, where the identical helper was measured on a
            // Windows machine. The cross-compile was green there too.
            //
            // The barrier is lost on this path. A publish that happens without
            // it beats one that does not happen.
            if err.raw_os_error() == Some(5) {
                return std::fs::rename(from, to);
            }
            return Err(err);
        }
        Ok(())
    }
}

fn atomic_write_inner(
    path: &std::path::Path,
    bytes: &[u8],
    owner_only: bool,
) -> std::io::Result<()> {
    use std::io::Write as _;
    let _ = owner_only;
    let parent = path.parent();
    if let Some(p) = parent {
        create_dir_all_with_eacces_retry(p)?;
    }
    // The tmp path uses an UNPREDICTABLE getrandom suffix (NOT the old
    // time-XOR-pid mix, which an attacker who knows the approximate time and
    // pid could guess) AND is opened with `create_new` (O_EXCL). Together, a
    // pre-existing file at the tmp path — a symlink an attacker placed to
    // redirect the write, OR a plain regular file / hardlink they pre-created
    // in an attacker-writable parent to capture the secret — FAILS the open
    // instead of being followed or truncated. On the astronomically unlikely
    // name collision (or a transient Windows EACCES) we regenerate the suffix
    // and retry. Mode `0o600` + `O_NOFOLLOW` (Unix) are kept as belt-and-braces.
    const MAX_TMP_ATTEMPTS: usize = 8;
    let mut tmp_path: Option<std::path::PathBuf> = None;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..MAX_TMP_ATTEMPTS {
        let mut rand_bytes = [0u8; 8];
        getrandom::getrandom(&mut rand_bytes)
            .map_err(|e| std::io::Error::other(format!("atomic_write: getrandom failed: {e}")))?;
        let tmp = path.with_extension(format!("tmp.{}", bytes_to_hex(&rand_bytes)));
        match open_owner_only_create_new(&tmp) {
            Ok(mut f) => {
                // Freshly-created exclusive file — write + fsync, then keep it
                // for the rename. A write/sync error is real (not a name race):
                // clean up the partial tmp and propagate without retrying.
                //
                // The DACL goes on BEFORE the bytes: the staging name is
                // unpredictable and opened `O_EXCL`, so nobody can be holding
                // this object, but a secret should never sit in an object whose
                // permissions are still whatever the directory handed down.
                #[cfg(windows)]
                if owner_only
                    && let Err(e) = win_acl::harden_open_file(&f, &tmp.display().to_string())
                {
                    drop(f);
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                tmp_path = Some(tmp);
                break;
            }
            // AlreadyExists (collision / attacker pre-creation) or a transient
            // PermissionDenied (Windows AV) — retry with a fresh suffix.
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    let tmp = tmp_path.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "atomic_write: could not create a unique tmp file after retries",
            )
        })
    })?;
    match rename_durable(&tmp, path) {
        Ok(()) => {
            // A rename within a volume carries the object's own security
            // descriptor, so the published path should already be owner-only —
            // "should" is what the read-back is here to replace. If the
            // published file cannot be confirmed, delete it: a caller that
            // sees an error must not also be leaving a readable secret behind.
            #[cfg(windows)]
            if owner_only && let Err(e) = win_acl::verify_path(path) {
                let _ = std::fs::remove_file(path);
                return Err(e);
            }
            // fsync the parent
            // directory after the rename so the rename itself is
            // durably persisted. This is the POSIX half only: on Windows
            // `fsync_dir` is `Ok(())` and there is no directory-fsync concept
            // to stand in for it, so the barrier there has to live INSIDE the
            // rename — which is why the call above is `rename_durable` rather
            // than `std::fs::rename`. Content was already `sync_all`'d; what
            // was unbarriered on Windows was the publish, and every durable
            // file veil writes is published through here (report14 V14-L4).
            // Without this, a power loss in the
            // narrow window between rename(2) returning and the dirent
            // hitting disk could leave the directory referencing
            // either the old name (file gone), the new name (good)
            // or a half-allocated inode — depending on the FS's
            // behaviour for unflushed dirent entries. Most ext4 /
            // xfs / btrfs configs already journal directory updates
            // but explicitly fsync'ing the parent is the only way to
            // make this guarantee portable. Best-effort: error here
            // does NOT roll back the rename (the file IS at its
            // target name, just not yet flushed) — a sync error on
            // the parent is recoverable on next boot.
            if let Some(p) = parent {
                let _ = fsync_dir(p);
            }
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Stage an EXECUTABLE file next to `install_path`, returning the staged path
/// for the caller to `rename(2)` into place.
///
/// Hardened exactly like [`atomic_write`], for the privileged-updater case
/// where the install directory may be writable by a less-trusted user:
/// * the staging path is `<install_path>.update-tmp.<getrandom-hex>` —
///   UNPREDICTABLE, so an attacker cannot pre-create a file/symlink at it;
/// * opened with `create_new` (`O_EXCL`) + `O_NOFOLLOW` (Unix), so a
///   pre-existing symlink or regular file at the path FAILS the open instead of
///   being followed (clobbering the victim's target) or captured;
/// * written, `fsync`'d, and chmod'd `0o755` (Unix) BEFORE return, so the
///   caller's `rename` publishes an already-executable binary with no
///   post-rename `+x` TOCTOU window.
///
/// The caller owns the returned path: `rename` it into place on success, and
/// `remove_file` it on any later failure. Crashed-mid-apply leftovers are swept
/// by the updater's startup `cleanup_stale_update_artifacts`.
pub fn write_executable_staged(
    install_path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<std::path::PathBuf> {
    use std::io::Write as _;
    if let Some(parent) = install_path.parent() {
        create_dir_all_with_eacces_retry(parent)?;
    }
    const MAX_TMP_ATTEMPTS: usize = 8;
    let mut last_err: Option<std::io::Error> = None;
    for _ in 0..MAX_TMP_ATTEMPTS {
        let mut rand_bytes = [0u8; 8];
        getrandom::getrandom(&mut rand_bytes).map_err(|e| {
            std::io::Error::other(format!("write_executable_staged: getrandom failed: {e}"))
        })?;
        let mut name = install_path.as_os_str().to_owned();
        name.push(format!(".update-tmp.{}", bytes_to_hex(&rand_bytes)));
        let tmp = std::path::PathBuf::from(name);
        match open_owner_only_create_new(&tmp) {
            Ok(mut f) => {
                if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mut perms = std::fs::metadata(&tmp)?.permissions();
                    // 0o755: owner rwx, group/other rx — typical install perms.
                    perms.set_mode(0o755);
                    if let Err(e) = std::fs::set_permissions(&tmp, perms) {
                        let _ = std::fs::remove_file(&tmp);
                        return Err(e);
                    }
                }
                return Ok(tmp);
            }
            // AlreadyExists (collision / attacker pre-creation / refused
            // symlink) or transient PermissionDenied (Windows AV) — retry with
            // a fresh suffix.
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    || e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "write_executable_staged: could not create a unique tmp file after retries",
        )
    }))
}

/// best-effort fsync of a directory
/// so a recently-completed `rename(2)` is durably persisted across
/// power loss. No-op on Windows where directory fsync semantics are
/// not exposed by the public std API.
#[cfg(unix)]
fn fsync_dir(dir: &std::path::Path) -> std::io::Result<()> {
    let f = std::fs::File::open(dir)?;
    f.sync_all()
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

/// Owner-only (`0o600`) EXCLUSIVE create on Unix (`O_CREAT|O_EXCL` via
/// `create_new`); exclusive create on non-Unix too. `create_new` fails if the
/// path already exists — a plain regular file/hardlink OR a symlink — and
/// `O_NOFOLLOW` (Unix) additionally refuses a symlink, together closing BOTH
/// the symlink-redirect AND the pre-created-regular-file capture vectors where
/// an attacker pre-places a file at our tmp path to redirect or capture the
/// write. See [`atomic_write`] for the rationale.
#[cfg(unix)]
fn open_owner_only_create_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open_owner_only_create_new(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // The mask is the point. A plain `.write(true)` asks for
        // `GENERIC_WRITE`, and `SetSecurityInfo` — which is how the owner-only
        // DACL gets onto this handle — needs `WRITE_DAC`, which
        // `GENERIC_WRITE` does not include. Without it every owner-only write
        // failed on Windows with `ERROR_ACCESS_DENIED` before a byte was
        // written, which means the identity secrets that go through
        // `atomic_write_owner_only` could not be saved on that platform at
        // all. `READ_CONTROL` is needed to read the DACL back for the verdict,
        // and `DELETE` to rename the staging file into place.
        const GENERIC_WRITE: u32 = 0x4000_0000;
        const DELETE: u32 = 0x0001_0000;
        const READ_CONTROL: u32 = 0x0002_0000;
        const WRITE_DAC: u32 = 0x0004_0000;
        // `.write(true)` stays: Rust validates the logical flags before it
        // looks at the mask, and `create_new` without it is refused with
        // "creating or truncating a file requires write or append access".
        // The mask is what actually reaches `CreateFileW`.
        std::fs::OpenOptions::new()
            .write(true)
            .access_mode(GENERIC_WRITE | DELETE | READ_CONTROL | WRITE_DAC)
            .create_new(true)
            .open(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Encode a byte slice as a lowercase hex string. Uses a pre-allocated
/// buffer and `write!` so the per-byte `format!` allocation is avoided.
///
/// Replaces the 7 previous ad-hoc copies scattered across `node/util.rs`
/// `cmd/handlers.rs`, `cmd/peers_cmd.rs`, `cfg/model.rs`
/// `node/admin_transport.rs`, `node/local_transport.rs`, `node/admin.rs`.
/// X3: capacity-bounded `HashMap` with random eviction.
///
/// Wraps `std::collections::HashMap` with a hard cap on entry count.
/// Once at capacity, subsequent `insert` evicts one arbitrary existing
/// entry to make room. This matches-C2 pattern that
/// was hand-rolled for `peer_sovereign_identities` /
/// `per_session_mlkem_dk` and replaces the ad-hoc "manually check
/// `len` before insert" code that led to the unbounded-growth audit
/// findings.
///
/// Random eviction is intentional and security-correct: the worst case
/// is forcing one extra full handshake / cache miss, which the caller
/// already handles. An attacker who churns the map can only cause
/// extra work bounded by `CAPACITY` per attack-cycle, not memory blow-up.
///
/// For LRU semantics use a different type (e.g. the `lru` crate); for
/// "drop-oldest insertion" use `VecDeque` + `HashMap` keyed by index.
/// `BoundedMap` is the right choice when:
/// * the entries are roughly equal-cost to recompute
/// * cache misses are bounded recovery (handshake, lookup), AND
/// * insertion-order tracking would cost more than re-doing the work.
#[derive(Debug, Clone)]
pub struct BoundedMap<K, V> {
    inner: std::collections::HashMap<K, V>,
    capacity: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V> BoundedMap<K, V> {
    /// Create a `BoundedMap` with the given hard cap on entry count.
    /// `capacity = 0` is treated as "unbounded" — the map never evicts;
    /// callers who need uncapped behaviour should still wrap so all
    /// access goes through one type.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: std::collections::HashMap::new(),
            capacity,
        }
    }

    /// Insert a key-value pair. If at capacity AND the key is not
    /// already present, evicts one arbitrary existing entry first.
    /// Returns the previous value for `key`, if any (matching
    /// `HashMap::insert` semantics).
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if self.capacity > 0
            && self.inner.len() >= self.capacity
            && !self.inner.contains_key(&key)
            && let Some(victim) = self.inner.keys().next().cloned()
        {
            self.inner.remove(&victim);
        }
        self.inner.insert(key, value)
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.inner.get(key)
    }
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.inner.get_mut(key)
    }
    pub fn contains_key(&self, key: &K) -> bool {
        self.inner.contains_key(key)
    }
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.inner.remove(key)
    }
    pub fn len(&self) -> usize {
        self.inner.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn iter(&self) -> std::collections::hash_map::Iter<'_, K, V> {
        self.inner.iter()
    }
    pub fn iter_mut(&mut self) -> std::collections::hash_map::IterMut<'_, K, V> {
        self.inner.iter_mut()
    }
    pub fn entry(&mut self, key: K) -> std::collections::hash_map::Entry<'_, K, V> {
        // Capacity-aware Entry is non-trivial (Vacant gets exclusive
        // borrow before we can evict). For now, callers that need
        // Entry semantics under cap should use `insert` + `get`.
        // This raw access is provided for read-modify-write paths
        // where the caller has already validated `len < capacity`
        // OR where `key` is known to exist.
        self.inner.entry(key)
    }
    pub fn retain<F: FnMut(&K, &mut V) -> bool>(&mut self, f: F) {
        self.inner.retain(f);
    }
}

impl<K: std::hash::Hash + Eq + Clone, V> Default for BoundedMap<K, V> {
    fn default() -> Self {
        Self::new(0)
    }
}

#[cfg(test)]
mod bounded_map_tests {
    use super::BoundedMap;

    #[test]
    fn insert_under_cap_keeps_all_entries() {
        let mut m: BoundedMap<u32, &'static str> = BoundedMap::new(3);
        m.insert(1, "a");
        m.insert(2, "b");
        m.insert(3, "c");
        assert_eq!(m.len(), 3);
        assert!(m.contains_key(&1));
        assert!(m.contains_key(&2));
        assert!(m.contains_key(&3));
    }

    #[test]
    fn insert_at_cap_evicts_one_on_new_key() {
        let mut m: BoundedMap<u32, &'static str> = BoundedMap::new(2);
        m.insert(1, "a");
        m.insert(2, "b");
        m.insert(3, "c"); // forces eviction
        assert_eq!(m.len(), 2);
        assert!(m.contains_key(&3));
    }

    #[test]
    fn insert_at_cap_does_not_evict_on_update() {
        let mut m: BoundedMap<u32, &'static str> = BoundedMap::new(2);
        m.insert(1, "a");
        m.insert(2, "b");
        m.insert(1, "a-updated"); // same key — no eviction
        assert_eq!(m.len(), 2);
        assert_eq!(m.get(&1), Some(&"a-updated"));
        assert!(m.contains_key(&2));
    }

    #[test]
    fn capacity_zero_is_unbounded() {
        let mut m: BoundedMap<u32, u32> = BoundedMap::new(0);
        for i in 0..1000 {
            m.insert(i, i);
        }
        assert_eq!(m.len(), 1000);
    }
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // write! to &mut String is infallible; ignoring the result is OK.
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Format the first 4 bytes of a node/peer ID as a lowercase hex string.
///
/// Used in log messages where the full 32-byte ID would be too verbose.
pub fn hex_short(b: &[u8; 32]) -> String {
    bytes_to_hex(&b[..4])
}

/// Format a byte slice as a lowercase hex string.  Identical to
/// [`bytes_to_hex`]; preserved for call-site continuity with veilcore
/// code that used the legacy alias.
pub fn hex_str(bytes: &[u8]) -> String {
    bytes_to_hex(bytes)
}

/// Error from the canonical hex decoders ([`hex_to_array`] / [`hex_to_bytes`]).
///
/// Carries enough detail that call sites which previously produced custom
/// `String` diagnostics can preserve them via a `match` on the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// Input length was not the expected number of hex chars (`2 * N` for
    /// [`hex_to_array`], or odd for [`hex_to_bytes`]).
    WrongLength { expected: usize, got: usize },
    /// A 2-char chunk did not parse as a hex byte.
    InvalidByte,
}

impl std::fmt::Display for HexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HexError::WrongLength { expected, got } => {
                write!(f, "expected {expected} hex chars, got {got}")
            }
            HexError::InvalidByte => write!(f, "non-hex character"),
        }
    }
}

impl std::error::Error for HexError {}

/// Decode a fixed-length lowercase/uppercase hex string into `[u8; N]`.
///
/// Strict: the input MUST be exactly `2 * N` chars. Each 2-char chunk is
/// parsed with [`u8::from_str_radix`] (radix 16) — identical to the dozen-odd
/// hand-rolled decoders this replaces, so migrations are behaviour-preserving.
///
/// Returns [`HexError::WrongLength`] on a length mismatch and
/// [`HexError::InvalidByte`] on the first non-hex chunk.
pub fn hex_to_array<const N: usize>(s: &str) -> Result<[u8; N], HexError> {
    if s.len() != 2 * N {
        return Err(HexError::WrongLength {
            expected: 2 * N,
            got: s.len(),
        });
    }
    let mut out = [0u8; N];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate() {
        // `chunk` is exactly 2 bytes of an ASCII-range &str slice.
        let pair = std::str::from_utf8(chunk).map_err(|_| HexError::InvalidByte)?;
        out[i] = u8::from_str_radix(pair, 16).map_err(|_| HexError::InvalidByte)?;
    }
    Ok(out)
}

/// Decode an even-length hex string into a `Vec<u8>`.
///
/// Strict: the input length MUST be even. Per-chunk semantics match
/// [`hex_to_array`].
pub fn hex_to_bytes(s: &str) -> Result<Vec<u8>, HexError> {
    if !s.len().is_multiple_of(2) {
        return Err(HexError::WrongLength {
            expected: s.len() + 1,
            got: s.len(),
        });
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|chunk| {
            let pair = std::str::from_utf8(chunk).map_err(|_| HexError::InvalidByte)?;
            u8::from_str_radix(pair, 16).map_err(|_| HexError::InvalidByte)
        })
        .collect()
}

/// Current UNIX timestamp truncated to `u32` seconds.
///
/// Clamps to `u32::MAX` rather than wrapping — timestamps after year 2106
/// saturate instead of rolling over to zero and breaking TTL comparisons.
///
/// Returns `0` if the system clock is before the UNIX epoch.
pub fn unix_secs_now_u32() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .min(u32::MAX as u64) as u32
}

/// Current UNIX timestamp as a full `u64` seconds value.
///
/// Prefer this over inline `SystemTime::now.duration_since(UNIX_EPOCH)`
/// to keep timestamp acquisition in one place.  Returns `0` if the system
/// clock is before the UNIX epoch.
pub fn unix_secs_now_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Strip the host portion from a transport URI for log output.
///
/// Replaces the host:port pair with `[redacted]:port`, preserving the
/// scheme prefix (`tcp://`, `quic://`, `ws://`, …) and the port number.
/// Operators correlate sessions by `node_id` (always logged adjacent
/// in the same INFO line); routine logs no longer announce who is
/// talking to whom at the IP level.  Local schemes (`unix://`, `ipc://`)
/// pass through unchanged because they are not PII.
pub fn redact_addr_for_log(transport: &str) -> std::borrow::Cow<'_, str> {
    let scheme_end = match transport.find("://") {
        Some(i) => i + 3,
        None => return std::borrow::Cow::Borrowed(transport),
    };
    let scheme = &transport[..scheme_end];
    let rest = &transport[scheme_end..];

    if scheme == "unix://" || scheme == "ipc://" {
        return std::borrow::Cow::Borrowed(transport);
    }

    let port_part = if rest.starts_with('[') {
        rest.split(']').nth(1).and_then(|s| s.strip_prefix(':'))
    } else {
        rest.rsplit_once(':').map(|(_, p)| p)
    };
    match port_part {
        Some(port) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            std::borrow::Cow::Owned(format!("{scheme}[redacted]:{port}"))
        }
        _ => std::borrow::Cow::Owned(format!("{scheme}[redacted]")),
    }
}

/// Whether hickory-resolver's system-DNS configuration reader can run on
/// `target_os` without aborting the process.
///
/// `hickory-resolver`'s `Resolver::builder_tokio()` (and `TokioResolver::
/// builder_tokio()`) call `system_conf::read_system_conf()`. Every platform
/// implements that by parsing a file — except Android, whose implementation
/// (`hickory-resolver-0.26.1/src/system_conf/android.rs:10`) opens with
///
/// ```text
/// let ctx = ndk_context::android_context();
/// ```
///
/// and `ndk_context::android_context()` is
/// `ANDROID_CONTEXT.expect("android context was not initialized")`. Nothing in
/// this workspace — and nothing in the hosting app — ever calls
/// `ndk_context::initialize_android_context`, because that needs a global-ref'd
/// Java `Context` that only the app process can hand over. So on Android that
/// `expect` always fires, and with `panic = "abort"` (workspace release profile)
/// a panic on a tokio worker is an immediate `SIGABRT` — not an `Err` the
/// caller can fall back from, and not something a `JoinHandle` can catch.
///
/// Callers of this predicate are the ones that treat resolver construction as
/// *fallible* (`.ok()?`, `Err(_) => Vec::new()`). This function restores that
/// contract on Android by telling them to skip the constructor entirely, so the
/// documented soft-failure path runs instead of the process dying.
///
/// Takes the OS name instead of reading `cfg!` directly so the decision is
/// testable from any host; production call sites pass [`std::env::consts::OS`],
/// which is `"android"` for every Android target.
///
/// This does NOT make a Veil node DNS-blind on Android:
/// * A/AAAA resolution goes through `tokio::net::lookup_host` (getaddrinfo),
///   which needs no JVM context.
/// * Seed discovery's DoT and DoH stages build resolvers from pinned upstream
///   IPs (`ResolverConfig::tls` / `::https`) and never touch system config.
///
/// Only the paths that *enumerate the OS nameservers* are affected.
pub fn system_dns_config_readable(target_os: &str) -> bool {
    target_os != "android"
}

/// Probe the device's battery level (0-100 percent).
///
/// Returns 100 (assume full / no battery) on:
/// * Non-Linux platforms.
/// * Linux hosts without a `BAT*` entry in `/sys/class/power_supply`.
/// * Read errors (mount-point absent, kernel rebuild rare-case, etc.).
///
/// The 100-sentinel was chosen so battery-thresholded paths default to
/// the "no power-saving" branch when the level is unknown — better to
/// drain a desktop's wall power than over-aggressively slow a device
/// that happens to not expose battery info.
///
/// The Linux reading is shared by the process and refreshed on demand at most
/// once a minute.
pub fn local_battery_level() -> u8 {
    #[cfg(target_os = "linux")]
    {
        static BATTERY: BatterySnapshot = BatterySnapshot(std::sync::Mutex::new(None));
        BATTERY.level_at(std::time::Instant::now(), read_linux_battery_level)
    }
    #[cfg(not(target_os = "linux"))]
    {
        100
    }
}

#[cfg(any(target_os = "linux", test))]
struct BatterySnapshot(std::sync::Mutex<Option<(std::time::Instant, u8)>>);

#[cfg(any(target_os = "linux", test))]
impl BatterySnapshot {
    fn level_at(&self, now: std::time::Instant, read: impl FnOnce() -> u8) -> u8 {
        let mut entry = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((sampled_at, level)) = *entry
            && now.saturating_duration_since(sampled_at) < std::time::Duration::from_secs(60)
        {
            return level;
        }
        let level = read();
        *entry = Some((now, level));
        level
    }
}

#[cfg(target_os = "linux")]
fn read_linux_battery_level() -> u8 {
    // Use the first readable BAT* capacity. Hosts without one report 100.
    if let Ok(entries) = std::fs::read_dir("/sys/class/power_supply") {
        for entry in entries.flatten() {
            if entry.file_name().to_string_lossy().starts_with("BAT")
                && let Ok(value) = std::fs::read_to_string(entry.path().join("capacity"))
                && let Ok(level) = value.trim().parse::<u8>()
            {
                return level;
            }
        }
    }
    100
}

#[cfg(test)]
mod battery_snapshot_tests {
    use super::BatterySnapshot;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::{Duration, Instant};

    #[test]
    fn concurrent_battery_consumers_share_one_refresh() {
        let snapshot = BatterySnapshot(Mutex::new(None));
        let system_reads = AtomicUsize::new(0);
        let start = Instant::now();
        for (elapsed, expected, read_count) in [(0, 100, 1), (59, 100, 1), (60, 23, 2)] {
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        let level = snapshot.level_at(start + Duration::from_secs(elapsed), || {
                            system_reads.fetch_add(1, Ordering::Relaxed);
                            if elapsed == 0 { 100 } else { 23 }
                        });
                        assert_eq!(level, expected);
                    });
                }
            });
            assert_eq!(system_reads.load(Ordering::Relaxed), read_count);
        }
    }
}

// ── Poison-recovering lock macros ─────────────────────────────────────────────
//
// moved from `veilcore::lib` so downstream crates
// (veil-mesh etc.) can use the same recovery helpers without
// reverse-importing veilcore. Macros stay `#[macro_export]` so
// `use veil_util::lock;` works at every call site.

/// Acquire a `Mutex`, recovering from a poisoned state by consuming the guard.
///
/// If the mutex is poisoned (i.e. a previous holder panicked while holding it)
/// the error is logged at `error` level and the guard is returned anyway.
/// Callers must ensure that the data behind the mutex remains logically
/// consistent — poisoning means some invariant may have been violated.
#[macro_export]
macro_rules! lock {
    ($m:expr) => {
        $m.lock().unwrap_or_else(|p| {
            eprintln!(
                "WARN mutex poisoned at {}:{} — recovering from panic in prior holder",
                file!(),
                line!(),
            );
            p.into_inner()
        })
    };
}

/// Acquire an `RwLock` for reading, recovering from poisoning.
#[macro_export]
macro_rules! rlock {
    ($m:expr) => {
        $m.read().unwrap_or_else(|p| {
            eprintln!(
                "WARN rwlock poisoned (read) at {}:{} — recovering from panic in prior holder",
                file!(),
                line!(),
            );
            p.into_inner()
        })
    };
}

/// Acquire an `RwLock` for writing, recovering from poisoning.
#[macro_export]
macro_rules! wlock {
    ($m:expr) => {
        $m.write().unwrap_or_else(|p| {
            eprintln!(
                "WARN rwlock poisoned (write) at {}:{} — recovering from panic in prior holder",
                file!(),
                line!(),
            );
            p.into_inner()
        })
    };
}

// ── Ttl: typed wrapper for time-to-live durations ────────────
//
// cleanup: ~50 `*_TTL_SECS: u64` constants spread across crates
// freely mixed with `Duration` values, occasionally compared against `_TTL_MS`
// constants of different unit. Easy to accidentally pass a seconds value where
// milliseconds expected (or vice-versa) — `60u64` doesn't tell the compiler
// whether it's seconds or millis.
//
// `Ttl` makes the unit explicit at the type level: `Ttl::from_secs(60)` and
// `Ttl::from_millis(60)` are the same TYPE but the construction site documents
// which unit the literal is in. Callers pass `Ttl` and can no longer confuse
// units; the wrapped `Duration` is recovered via `as_duration` for arithmetic
// and comparison without dropping the type information.

/// Time-to-live duration. Newtype wrapper over `Duration` to
/// make TTL semantics explicit at function/struct boundaries and prevent
/// accidental seconds-vs-millis mix-ups at constant-declaration sites.
///
/// # Why this exists
///
/// ~50 `*_TTL_SECS: u64` constants spread across veil crates. Operator
/// who adds a new `_TTL_MS: u64` next to existing seconds constants creates
/// a footgun: the type system silently accepts the wrong-unit value. Wrapping
/// in `Ttl` makes the unit explicit at construction (`from_secs` / `from_millis`)
/// and opaque at boundaries — callers can't accidentally pass a raw integer
/// without going through one of the named constructors.
///
/// # Construction
///
/// Always go through one [`Ttl::from_secs`], [`Ttl::from_millis`], or
/// [`Ttl::from_duration`]. No `From<u64>` impl on purpose — would re-introduce
/// the unit-confusion footgun the type exists to prevent.
///
/// # Use
///
/// `as_duration` exposes the wrapped `Duration` for use in comparison
/// arithmetic, and `tokio::time::sleep`/etc. without unwrapping. `as_secs` /
/// `as_millis` for the rare cases where a raw integer is needed (typically
/// for serialization on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ttl(std::time::Duration);

impl Ttl {
    /// Zero-duration TTL, useful as a sentinel.
    pub const ZERO: Ttl = Ttl(std::time::Duration::ZERO);

    /// Construct from a seconds count.
    pub const fn from_secs(secs: u64) -> Self {
        Self(std::time::Duration::from_secs(secs))
    }

    /// Construct from a milliseconds count.
    pub const fn from_millis(millis: u64) -> Self {
        Self(std::time::Duration::from_millis(millis))
    }

    /// Construct from an explicit `Duration` (preserves any sub-second
    /// precision). Used when wrapping a pre-existing duration calculated
    /// dynamically (e.g. configurable interval scaled by a multiplier).
    pub const fn from_duration(d: std::time::Duration) -> Self {
        Self(d)
    }

    /// Underlying `Duration`. Use for comparison, arithmetic, and sleep
    /// calls without dropping the `Ttl` annotation prematurely.
    pub const fn as_duration(&self) -> std::time::Duration {
        self.0
    }

    /// Whole seconds (truncating fractional). Use only when serializing
    /// over the wire or to a human-readable format.
    pub const fn as_secs(&self) -> u64 {
        self.0.as_secs()
    }

    /// Whole milliseconds (preserves sub-second precision).
    pub const fn as_millis(&self) -> u128 {
        self.0.as_millis()
    }

    /// Whether the TTL is zero (sentinel for "disabled" in some configs).
    pub const fn is_zero(&self) -> bool {
        self.0.is_zero()
    }

    /// Saturating addition. Returns `Ttl::MAX` (u64::MAX seconds) on overflow
    /// rather than panicking — defends against operator-supplied arithmetic
    /// that might compose long TTLs.
    pub fn saturating_add(self, other: Ttl) -> Ttl {
        Ttl(self.0.saturating_add(other.0))
    }

    /// Checked subtraction. Returns `None` if result would be negative —
    /// callers MUST handle the absent value explicitly rather than silently
    /// clamping to zero (which is a common bug source in TTL math).
    pub fn checked_sub(self, other: Ttl) -> Option<Ttl> {
        self.0.checked_sub(other.0).map(Ttl)
    }
}

impl std::fmt::Display for Ttl {
    /// Human-readable formatting: picks the largest whole-unit representation
    /// (e.g. 86400s prints as `1d`, 3600s as `1h`, 60s as `1m`, sub-second as
    /// `Nms`). Used in operator-facing log/IPC output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let secs = self.0.as_secs();
        let nanos = self.0.subsec_nanos();
        if nanos == 0 {
            if secs == 0 {
                return write!(f, "0s");
            }
            if secs.is_multiple_of(86400) {
                return write!(f, "{}d", secs / 86400);
            }
            if secs.is_multiple_of(3600) {
                return write!(f, "{}h", secs / 3600);
            }
            if secs.is_multiple_of(60) {
                return write!(f, "{}m", secs / 60);
            }
            return write!(f, "{secs}s");
        }
        // Sub-second precision: format as ms.
        write!(f, "{}ms", self.0.as_millis())
    }
}

impl From<Ttl> for std::time::Duration {
    fn from(ttl: Ttl) -> Self {
        ttl.0
    }
}

#[cfg(test)]
mod tests {

    /// Every durable file veil writes is published through `atomic_write`, and
    /// the publish renames DURABLY.
    ///
    /// A STRUCTURAL guard, for the same reason as the one in `veil-update`:
    /// the half that matters cannot be observed where these tests run. On
    /// POSIX `rename_durable` IS `fs::rename` and the barrier is the parent
    /// fsync beneath it, so no behavioural test on this platform can tell the
    /// two apart — a passing suite here says nothing about Windows either way.
    ///
    /// What was wrong: `fsync_dir` is `Ok(())` on non-Unix, so on Windows the
    /// content was fsynced and the PUBLISH had no barrier at all. V14-L4 was
    /// closed by hardening the updater's binary rename, and this — the helper
    /// underneath the identity document, the master file, the config store,
    /// the runtime state and the updater's own installed-version file — was
    /// left on a bare rename. A power loss could therefore lose the very state
    /// file whose durability that fix was about.
    ///
    /// Still unproven ON Windows: that needs a power-fault run on a VM.
    #[test]
    fn atomic_write_publishes_through_the_durable_rename() {
        let src = include_str!("lib.rs");
        let at = src
            .find("fn atomic_write_inner(")
            .expect("the helper moved — this guard no longer watches it");
        let body = &src[at..];
        let end = body
            .find("\nfn fsync_dir")
            .or_else(|| body.find("\npub fn write_executable_staged"))
            .expect("could not bound the helper");
        let body = &body[..end];
        assert!(
            body.contains("rename_durable(&tmp, path)"),
            "the publish must go through the durable helper"
        );
        assert!(
            !body.contains("std::fs::rename(&tmp, path)"),
            "a bare rename leaves Windows with no barrier on the publish, and \
             fsync_dir is a no-op there"
        );
    }
    use super::*;

    /// Android is the one target whose hickory `read_system_conf` reaches for
    /// an uninitialised `ndk_context`, so it is the one target that must be
    /// refused. Weakening this to `true` puts the `SIGABRT` back.
    #[test]
    fn android_may_not_read_system_dns_config() {
        assert!(
            !system_dns_config_readable("android"),
            "Android must never reach hickory's system_conf reader: it calls \
             ndk_context::android_context(), which panics \"android context was \
             not initialized\", and panic=abort turns that into SIGABRT on the \
             tokio worker"
        );
    }

    /// Every other target parses a config file and is safe — refusing them all
    /// would silently drop the last-resort DNS stage on desktop too.
    #[test]
    fn non_android_targets_may_read_system_dns_config() {
        for os in ["linux", "macos", "windows", "ios", "freebsd"] {
            assert!(
                system_dns_config_readable(os),
                "{os} reads system DNS config from a file; it must stay enabled"
            );
        }
    }

    /// The production call sites pass `std::env::consts::OS`. Pin that this
    /// host agrees with the predicate, so a rename of the constant's Android
    /// spelling could not silently re-arm the abort.
    #[test]
    fn host_os_constant_is_accepted_off_android() {
        assert_eq!(
            system_dns_config_readable(std::env::consts::OS),
            std::env::consts::OS != "android"
        );
    }

    /// Structural guard for the abort itself.
    ///
    /// The unit tests above prove the *predicate* is right; they cannot prove
    /// it is *used*, and the abort only reproduces on an Android device — no
    /// test on this host can execute the panicking branch. So pin the shape
    /// instead: every non-comment system-config resolver constructor in the
    /// workspace must be accompanied, in its own file, by at least as many
    /// `system_dns_config_readable(` guards.
    ///
    /// The hazard list is exhaustive against hickory 0.26: `read_system_conf`
    /// has exactly two entries, `TokioResolver::builder_tokio()` and
    /// `Resolver::builder(provider)` — the latter is what the former delegates
    /// to. `Resolver::builder_with_config(...)` is deliberately absent: it
    /// takes an explicit `ResolverConfig` (that is how the DoT and DoH stages
    /// build, from pinned upstream IPs) and never reads system config, so it
    /// is safe on Android and must NOT be gated.
    ///
    /// Adding an unguarded system-config resolver anywhere in `crates/` turns
    /// this red. Deleting a guard while leaving its constructor turns this
    /// red. That is the property that keeps `libveilclient_ffi.so` from
    /// re-acquiring a `SIGABRT` on the "no seeds at all" path.
    #[test]
    fn every_system_conf_resolver_is_android_guarded() {
        /// Constructors that reach `hickory_resolver::system_conf::read_system_conf`.
        const HAZARDS: [&str; 2] = ["builder_tokio(", "Resolver::builder("];

        fn code_lines(src: &str) -> impl Iterator<Item = &str> {
            src.lines().filter(|l| {
                let t = l.trim_start();
                !(t.starts_with("//") || t.starts_with("*") || t.starts_with("#!["))
            })
        }

        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    // `target/` can be nested under a crate; never scan build
                    // output — it contains vendored copies of hickory itself.
                    if path.file_name().is_some_and(|n| n == "target") {
                        continue;
                    }
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }

        let crates_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("veil-util lives at <workspace>/crates/veil-util")
            .to_path_buf();
        assert!(
            crates_dir.join("veil-bootstrap").is_dir(),
            "expected the workspace crates dir at {}",
            crates_dir.display()
        );

        let mut files = Vec::new();
        walk(&crates_dir, &mut files);

        let mut constructor_files = 0usize;
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let constructors = code_lines(&src)
                .filter(|l| HAZARDS.iter().any(|h| l.contains(h)))
                .count();
            if constructors == 0 {
                continue;
            }
            constructor_files += 1;
            let guards = code_lines(&src)
                .filter(|l| l.contains("system_dns_config_readable("))
                .count();
            assert!(
                guards >= constructors,
                "{}: {constructors} system-config resolver constructor(s) but \
                 only {guards} system_dns_config_readable guard(s). Every \
                 {HAZARDS:?} must be skipped on Android — they reach \
                 hickory's read_system_conf, which calls \
                 ndk_context::android_context(), which panics \"android \
                 context was not initialized\", and panic=abort makes that a \
                 process-wide SIGABRT on a tokio worker.",
                file.display(),
            );
        }

        assert!(
            constructor_files >= 2,
            "expected to find the known system-config resolver sites \
             (veil-bootstrap/src/dns.rs and veil-transport/src/ech_dns.rs); \
             found {constructor_files}. If they were renamed this guard is \
             scanning nothing and must be re-pointed."
        );
    }

    #[test]
    fn empty_input_is_empty_string() {
        assert_eq!(bytes_to_hex(&[]), "");
    }

    #[test]
    fn single_byte_is_two_chars() {
        assert_eq!(bytes_to_hex(&[0x00]), "00");
        assert_eq!(bytes_to_hex(&[0xff]), "ff");
        assert_eq!(bytes_to_hex(&[0xab]), "ab");
    }

    #[test]
    fn multi_byte_lowercase() {
        assert_eq!(bytes_to_hex(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn hex_to_array_roundtrips_encode() {
        let bytes = [0xde, 0xad, 0xbe, 0xef];
        let s = bytes_to_hex(&bytes);
        assert_eq!(hex_to_array::<4>(&s), Ok(bytes));
        // uppercase accepted too (from_str_radix is case-insensitive).
        assert_eq!(hex_to_array::<4>("DEADBEEF"), Ok(bytes));
    }

    #[test]
    fn hex_to_array_rejects_wrong_length_and_non_hex() {
        assert_eq!(
            hex_to_array::<4>("dead"),
            Err(HexError::WrongLength {
                expected: 8,
                got: 4
            })
        );
        assert_eq!(hex_to_array::<2>("zzzz"), Err(HexError::InvalidByte));
    }

    #[test]
    fn hex_to_bytes_strict_even_length() {
        assert_eq!(hex_to_bytes("00ffab"), Ok(vec![0x00, 0xff, 0xab]));
        assert_eq!(hex_to_bytes(""), Ok(vec![]));
        assert_eq!(
            hex_to_bytes("abc"),
            Err(HexError::WrongLength {
                expected: 4,
                got: 3
            })
        );
        assert_eq!(hex_to_bytes("0g"), Err(HexError::InvalidByte));
    }

    #[test]
    fn thirty_two_bytes_expected_length() {
        let bytes = [0u8; 32];
        assert_eq!(bytes_to_hex(&bytes).len(), 64);
    }

    /// snapshots written via `atomic_write`
    /// must end up with mode `0o600` on Unix (owner-only). Regression
    /// guard against accidental return to umask-default `0o644`.
    #[cfg(unix)]
    #[test]
    fn phase647_h25_atomic_write_uses_owner_only_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("snapshot.bin");
        atomic_write(&path, b"secret peer graph").expect("atomic_write succeeds");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        // Mask off type bits — only the low 9 bits are the rwx triple.
        assert_eq!(
            mode & 0o777,
            0o600,
            "atomic_write must produce owner-only files; got {:o}",
            mode & 0o777
        );
    }

    /// Round-trip sanity: contents survive write+rename intact.
    #[test]
    fn atomic_write_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.bin");
        atomic_write(&path, b"hello world").expect("write");
        assert_eq!(std::fs::read(&path).unwrap(), b"hello world");
    }

    /// Replace existing file: second write overwrites first.
    #[test]
    fn atomic_write_replaces_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rotate.bin");
        atomic_write(&path, b"v1").unwrap();
        atomic_write(&path, b"v2-longer-payload").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"v2-longer-payload");
        // The.tmp sidecar is cleaned up on success.
        assert!(!path.with_extension("tmp").exists());
    }

    /// M-1 (audit 2026-06-03): the tmp open uses `create_new` (O_EXCL), so a
    /// pre-existing file at the tmp path is REFUSED (not followed/truncated) —
    /// the capture vector where an attacker pre-creates a file in an
    /// attacker-writable parent to grab a secret write. Pre-`create_new` this
    /// opened+truncated the attacker's file instead.
    #[test]
    fn open_owner_only_create_new_refuses_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("precreated");
        std::fs::write(&victim, b"attacker-content").unwrap();
        let err = open_owner_only_create_new(&victim)
            .expect_err("create_new must refuse a pre-existing path");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        // The pre-existing content must be intact (NOT truncated).
        assert_eq!(std::fs::read(&victim).unwrap(), b"attacker-content");
    }

    // ── V13-H3: bearer-token files must not settle for an inherited ACL ──

    /// The whole point of the read-back. Windows has no `chmod 0o600`, so the
    /// only evidence that a token file is owner-only is a DACL that was read
    /// back and named nobody else.
    #[test]
    fn only_a_confirmed_owner_only_acl_may_carry_a_secret() {
        assert!(secret_write_permitted(&AclVerdict::OwnerOnly));
    }

    /// A filesystem with no ACLs at all (FAT32, some network redirectors) and a
    /// correctly-restricted NTFS file are indistinguishable once the handle is
    /// gone. Refusing is the only answer that does not depend on which one it
    /// was.
    #[test]
    fn an_unverifiable_acl_refuses_the_secret_write() {
        assert!(!secret_write_permitted(&AclVerdict::Unverifiable));
    }

    /// One foreign grant is one local account that can authenticate to the
    /// admin and IPC planes, so the threshold is one, not "a lot".
    #[test]
    fn a_single_foreign_grant_refuses_the_secret_write() {
        assert!(!secret_write_permitted(&AclVerdict::Shared {
            foreign_grants: 1
        }));
        assert!(!secret_write_permitted(&AclVerdict::Shared {
            foreign_grants: 7
        }));
    }

    /// `atomic_write_owner_only` must publish the same bytes as
    /// `atomic_write` — the hardening is additive, not a different write.
    #[test]
    fn owner_only_write_publishes_the_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        atomic_write_owner_only(&path, b"deadbeef").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"deadbeef");
        // Replacing an existing secret must work too — the token is rewritten
        // on every bind.
        atomic_write_owner_only(&path, b"cafebabe").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"cafebabe");
    }

    /// The POSIX path is unchanged: `0o600` comes from the `open(2)` that
    /// creates the staging file and rides the rename.
    #[cfg(unix)]
    #[test]
    fn owner_only_write_is_0o600_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        atomic_write_owner_only(&path, b"secret").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "published token mode was {mode:o}");
    }

    /// The runtime directory is where both bearer tokens land; a bare
    /// `create_dir_all` applies neither `0o700` nor an owner-only DACL.
    #[cfg(unix)]
    #[test]
    fn runtime_dir_is_0o700_on_unix() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("veil").join("run");
        create_dir_owner_only(&run).unwrap();
        let mode = std::fs::metadata(&run).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "runtime dir mode was {mode:o}");
        // Idempotent: every bind calls it again on an existing directory.
        create_dir_owner_only(&run).unwrap();
    }

    // ── R4: Ttl newtype ──────────────────────────────────────

    #[test]
    fn r4_ttl_secs_and_millis_construct_correctly() {
        assert_eq!(Ttl::from_secs(60).as_secs(), 60);
        assert_eq!(Ttl::from_secs(60).as_millis(), 60_000);
        assert_eq!(Ttl::from_millis(500).as_millis(), 500);
        assert_eq!(Ttl::from_millis(500).as_secs(), 0); // truncates
    }

    #[test]
    fn r4_ttl_zero_constant_and_predicate() {
        assert!(Ttl::ZERO.is_zero());
        assert_eq!(Ttl::ZERO.as_duration(), std::time::Duration::ZERO);
        assert!(!Ttl::from_secs(1).is_zero());
        assert!(!Ttl::from_millis(1).is_zero());
    }

    #[test]
    fn r4_ttl_as_duration_round_trips() {
        let d = std::time::Duration::from_millis(1234);
        let ttl = Ttl::from_duration(d);
        assert_eq!(ttl.as_duration(), d);
        // From impl works in the conversion direction too.
        let back: std::time::Duration = ttl.into();
        assert_eq!(back, d);
    }

    #[test]
    fn r4_ttl_saturating_add_does_not_panic() {
        let huge = Ttl::from_secs(u64::MAX);
        let sum = huge.saturating_add(Ttl::from_secs(1));
        // Saturated to Duration::MAX (which is u64::MAX seconds + max nanos).
        // Just check it didn't panic and result >= huge.
        assert!(sum >= huge);
    }

    #[test]
    fn r4_ttl_checked_sub_handles_underflow() {
        assert_eq!(
            Ttl::from_secs(10).checked_sub(Ttl::from_secs(3)),
            Some(Ttl::from_secs(7))
        );
        assert_eq!(
            Ttl::from_secs(3).checked_sub(Ttl::from_secs(10)),
            None,
            "subtracting larger TTL must return None, NOT silently wrap"
        );
    }

    #[test]
    fn r4_ttl_display_picks_largest_clean_unit() {
        assert_eq!(format!("{}", Ttl::from_secs(86_400)), "1d");
        assert_eq!(format!("{}", Ttl::from_secs(3 * 86_400)), "3d");
        assert_eq!(format!("{}", Ttl::from_secs(3600)), "1h");
        assert_eq!(format!("{}", Ttl::from_secs(7200)), "2h");
        assert_eq!(format!("{}", Ttl::from_secs(60)), "1m");
        assert_eq!(format!("{}", Ttl::from_secs(45)), "45s");
        assert_eq!(format!("{}", Ttl::from_millis(500)), "500ms");
        assert_eq!(format!("{}", Ttl::ZERO), "0s");
    }

    #[test]
    fn r4_ttl_display_breaks_ties_at_largest_unit_first() {
        // 90 seconds is NOT a whole minute — fall through to seconds.
        assert_eq!(format!("{}", Ttl::from_secs(90)), "90s");
        // 25h is NOT a whole day — fall through to hours.
        assert_eq!(format!("{}", Ttl::from_secs(25 * 3600)), "25h");
    }

    #[test]
    fn r4_ttl_compare_ord() {
        // Ord/PartialOrd derived from Duration — ensure intuitive ordering
        // without unwrapping. Critical for "is this TTL larger than that
        // threshold" branches.
        assert!(Ttl::from_secs(60) < Ttl::from_secs(120));
        assert!(Ttl::from_millis(999) < Ttl::from_secs(1));
        assert_eq!(Ttl::from_secs(60), Ttl::from_millis(60_000));
    }

    #[test]
    fn r4_ttl_const_constructors_compile_in_const_context() {
        // Lock in the const-fn property — necessary so call sites can use
        // Ttl::from_secs(60) directly in `pub const FOO_TTL: Ttl =...;`
        // declarations (the migration target for ~50 _TTL_SECS constants).
        const FOO: Ttl = Ttl::from_secs(60);
        const BAR: Ttl = Ttl::ZERO;
        assert_eq!(FOO.as_secs(), 60);
        assert!(BAR.is_zero());
    }

    // scrub_command_env tests. We can't easily
    // inspect a std::process::Command's env after configuration (no
    // public accessor), so we drive an actual `printenv` child and read
    // stdout. Skipped on non-Unix because /usr/bin/printenv is GNU.
    #[cfg(unix)]
    #[test]
    fn scrub_command_env_drops_unallowed_vars() {
        use std::process::Command;
        // SAFETY: unsetting an env var is documented to be safe in single-
        // threaded contexts; cargo test runs each #[test] on a fresh thread
        // but other tests in the same process could race. We use a unique
        // var name to avoid collisions.
        // SAFETY: see Rust 1.85+ deprecation notice on std::env::set_var —
        // this is only safe in single-threaded test scope. cargo nextest
        // gives each test its own process; the workspace standard runner
        // serializes scrub_command_env_* via single-threaded grouping is
        // not enforced, so we accept the small race risk for a unique
        // var name (env::set_var is locked behind the unsafe gate as of
        // 1.85 specifically to flag this).
        unsafe {
            std::env::set_var("VEIL_SCRUB_TEST_LEAK", "leaked");
            std::env::set_var("LD_PRELOAD", "/tmp/evil.so");
        }
        let mut cmd = Command::new("/usr/bin/printenv");
        scrub_command_env(&mut cmd);
        let out = cmd.output().expect("printenv");
        let env_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            !env_text.contains("VEIL_SCRUB_TEST_LEAK"),
            "VEIL_SCRUB_TEST_LEAK should be scrubbed; saw:\n{env_text}"
        );
        assert!(
            !env_text.contains("LD_PRELOAD"),
            "LD_PRELOAD should be scrubbed; saw:\n{env_text}"
        );
        // PATH must always survive scrubbing (fallback applied if unset).
        assert!(
            env_text.lines().any(|l| l.starts_with("PATH=")),
            "PATH should survive scrub; saw:\n{env_text}"
        );
        unsafe {
            std::env::remove_var("VEIL_SCRUB_TEST_LEAK");
            std::env::remove_var("LD_PRELOAD");
        }
    }
}
