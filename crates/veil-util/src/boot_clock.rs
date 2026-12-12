//! Optional same-OS-boot evidence for local cache age. This is not a
//! calendar authority, and must not be used as a network identity.

#[cfg(any(target_os = "android", test))]
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(target_os = "android")]
static ANDROID_HOST_MARKER: OnceLock<[u8; 16]> = OnceLock::new();

/// Local boot evidence supplied by the owning Android application when
/// access to the kernel boot UUID is restricted. Install before node boot.
#[cfg(target_os = "android")]
pub fn install_android_host_marker(marker: [u8; 16]) -> bool {
    install_marker(&ANDROID_HOST_MARKER, marker)
}

#[cfg(any(target_os = "android", test))]
fn install_marker(slot: &OnceLock<[u8; 16]>, marker: [u8; 16]) -> bool {
    marker != [0; 16] && *slot.get_or_init(|| marker) == marker
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootClockSample {
    pub marker: [u8; 16],
    pub uptime: Duration,
}

/// A boot identifier and sleep-inclusive uptime; unavailable evidence is
/// never replaced by a wall-derived boot date.
pub fn sample() -> Option<BootClockSample> {
    let marker = platform_marker();
    #[cfg(target_os = "android")]
    let marker = marker.or_else(|| ANDROID_HOST_MARKER.get().copied());
    let marker = marker?;
    let uptime = crate::suspend_clock::sample()?.including_suspend;
    Some(BootClockSample { marker, uptime })
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn parse_uuid(input: &str) -> Option<[u8; 16]> {
    let input = input.trim().as_bytes();
    if input.len() != 36 {
        return None;
    }
    let mut compact = [0u8; 32];
    let mut n = 0;
    for (i, &byte) in input.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
        } else {
            if !byte.is_ascii_hexdigit() {
                return None;
            }
            compact[n] = byte;
            n += 1;
        }
    }
    let id = crate::hex_to_array::<16>(std::str::from_utf8(&compact).ok()?).ok()?;
    (id != [0; 16]).then_some(id)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn platform_marker() -> Option<[u8; 16]> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open("/proc/sys/kernel/random/boot_id")
        .ok()?
        .take(80)
        .read_to_string(&mut text)
        .ok()?;
    parse_uuid(&text)
}

#[cfg(target_vendor = "apple")]
fn platform_marker() -> Option<[u8; 16]> {
    let mut bytes = [0u8; 80];
    let mut len = bytes.len();
    // SAFETY: the output buffer is writable for len bytes, and the name
    // is a NUL-terminated C string. No new value is supplied.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.bootsessionuuid".as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || !(36..=bytes.len()).contains(&len) {
        return None;
    }
    let bytes = &bytes[..len];
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(len);
    parse_uuid(std::str::from_utf8(&bytes[..end]).ok()?)
}

#[cfg(all(windows, target_pointer_width = "64"))]
fn platform_marker() -> Option<[u8; 16]> {
    use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
    // The optional Windows SystemBootEnvironmentInformation information
    // class provides a GUID in its first 16 bytes. Reject unsupported or
    // unexpected results; never infer an ID from the calendar.
    let mut result = [0u64; 8];
    let mut len = 0u32;
    // SAFETY: aligned writable stack storage of exactly 64 bytes and a
    // writable output-length pointer; this is a read-only system query.
    let status = unsafe { NtQuerySystemInformation(90, result.as_mut_ptr().cast(), 64, &mut len) };
    if status != 0 || !(16..=64).contains(&len) {
        return None;
    }
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&result[0].to_ne_bytes());
    id[8..].copy_from_slice(&result[1].to_ne_bytes());
    (id != [0; 16]).then_some(id)
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    all(windows, target_pointer_width = "64")
)))]
fn platform_marker() -> Option<[u8; 16]> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_marker_is_nonzero_and_cannot_change_mid_process() {
        let slot = OnceLock::new();
        assert!(!install_marker(&slot, [0; 16]));
        assert!(slot.get().is_none());
        assert!(install_marker(&slot, [1; 16]));
        assert!(install_marker(&slot, [1; 16]));
        assert!(!install_marker(&slot, [2; 16]));
        assert_eq!(slot.get(), Some(&[1; 16]));
    }

    #[test]
    fn available_boot_marker_is_stable_and_nonzero() {
        let reading = sample();
        #[cfg(target_os = "macos")]
        assert!(reading.is_some(), "macOS boot UUID and elapsed clock");
        let Some(first) = reading else {
            // Restricted Android / unsupported OS: no continuity is claimed.
            return;
        };
        assert_ne!(first.marker, [0; 16]);
        std::thread::sleep(Duration::from_millis(20));
        let second = sample().expect("boot clock still available");
        assert_eq!(first.marker, second.marker);
        assert!(second.uptime >= first.uptime);
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    #[test]
    fn malformed_boot_uuid_is_not_evidence() {
        assert!(parse_uuid("00000000-0000-0000-0000-000000000000").is_none());
        assert!(parse_uuid("00112233-4455-6677-8899-AABBCCDDEEFF").is_some());
        assert!(parse_uuid("001122334455-6677-8899-AABBCCDDEEFF").is_none());
        assert!(parse_uuid("00112233-4455-6677-8899-AABBCCDDEEFG").is_none());
    }
}
