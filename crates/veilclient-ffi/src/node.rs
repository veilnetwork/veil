//! Embedded node-runtime FFI (`node-embedded` feature).
//!
//! Runs a full veil node IN-PROCESS on a dedicated OS thread with its own
//! tokio runtime, so hosts that cannot spawn a subprocess (iOS, sandboxed
//! desktop) still get a node. The node serves its IPC socket from the config;
//! the existing `veil_connect` client then talks to it in-process.
//!
//! Readiness is intentionally the caller's responsibility: after `start`,
//! probe the IPC socket named in the config (or sent on apply-config), then
//! `veil_connect` to it. Keeping start non-blocking avoids the FFI guessing
//! when "ready" means.

use std::ffi::{CString, c_char, c_int};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use libc::size_t;
use tokio::sync::watch;

/// Minimal `log` -> queued console bridge for non-Android hosts. The embedded node's
/// runtime emits some diagnostics through the `log` crate (e.g. the onion-stream
/// `relay-pick` line), but on desktop nothing consumes `log`, so those vanish
/// (only the node's own tracing logger reaches stderr). Bridge them — non-
/// panicking: enqueue never waits for stderr, and failed writes are counted
/// instead of aborting (see the FFI `diag` crash). Android already routes
/// `log` to logcat via `android_logger`.
#[cfg(not(target_os = "android"))]
struct StderrLogBridge;

#[cfg(not(target_os = "android"))]
impl log::Log for StderrLogBridge {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= log::Level::Info
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            let _ = veil_observability::enqueue_console_record(format!(
                "[{} {}] {}\n",
                record.level(),
                record.target(),
                record.args()
            ));
        }
    }
    fn flush(&self) {
        let _ = veil_observability::flush_console_logs(Duration::from_millis(200));
    }
}

/// Share the existing bounded console/logcat bridge with explicitly traced
/// SDK clients that connect to a node hosted in another process. Do not
/// replace a host-owned logger or alter its chosen maximum level.
pub(crate) fn initialize_logging() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        #[cfg(target_os = "android")]
        android_logger::init_once(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Info)
                .with_tag("veilnode"),
        );
        #[cfg(not(target_os = "android"))]
        {
            static BRIDGE: StderrLogBridge = StderrLogBridge;
            if log::set_logger(&BRIDGE).is_ok() {
                log::set_max_level(log::LevelFilter::Info);
            }
        }
    });
}

/// Opaque handle to a running embedded node.
pub struct VeilNode {
    mainline: veil_node_runtime::runtime::MainlineSnapshot,
    shutdown: Mutex<Option<watch::Sender<bool>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Admin socket path — set when the node was started in deferred mode. This
    /// is the channel `veil_node_apply_config` uses to promote the ephemeral
    /// deferred node to its real (host-supplied) identity. `None` for nodes
    /// started from a config file (their admin socket lives in that config).
    admin_socket: Option<PathBuf>,
    /// Optional caller-owned runtime directory. The Apple VPN upstream keeps
    /// its ephemeral config, identity-derived runtime files and obfs4 key here
    /// for exactly as long as the node handle is alive.
    ///
    /// The only writer is `veil_vpn_upstream_start`, which is itself
    /// `packet-tunnel`-only, so the field carries the same gate. Without it the
    /// field is neither written nor read and rustc says so: a `dead_code`
    /// warning that stood on `--features node-embedded` alone — a set hosts do
    /// build — while `node-embedded,packet-tunnel` stayed quiet, because an
    /// assignment counts as a use. Neither set was compiled by any gate until
    /// `scripts/check-feature-gated-lints.sh`.
    ///
    /// A `Mutex` now, because the handle handed to C is an opaque token rather
    /// than an address: the VPN upstream used to write this field through
    /// `(*node).owned_runtime_dir = ...`, which a token cannot do and which was
    /// the one mutation-through-pointer easy to miss when auditing the three
    /// obvious dereferences.
    #[cfg(feature = "packet-tunnel")]
    owned_runtime_dir: Mutex<Option<tempfile::TempDir>>,
}

/// Restore a previous snapshot from the same profile before applying config.
/// Returns false on invalid input, stale handles or an already active search.
///
/// # Safety
/// `data` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_restore_mainline_contacts(
    node: *const VeilNode,
    data: *const u8,
    len: size_t,
) -> bool {
    if data.is_null() || len == 0 || len > 8192 {
        return false;
    }
    let Some(live) = crate::HandleTable::get(crate::node_table(), node as usize) else {
        return false;
    };
    live.admin_socket.is_some()
        && live
            .mainline
            .restore(unsafe { std::slice::from_raw_parts(data, len) })
}

/// Return the node's Mainline snapshot for encrypted storage, or NULL if empty.
/// Free the returned string with veil_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn veil_node_mainline_contacts(node: *const VeilNode) -> *mut c_char {
    crate::HandleTable::get(crate::node_table(), node as usize)
        .filter(|live| live.admin_socket.is_some())
        .and_then(|live| live.mainline.export())
        .and_then(|s| CString::new(s).ok())
        .map_or(std::ptr::null_mut(), CString::into_raw)
}

fn provision_identity() -> Result<veil_cfg::IdentityConfig, String> {
    use veil_cfg::identity_ops::{IdentityPowParams, IdentityProvisionParams, IdentityUseCases};

    let defaults = IdentityProvisionParams::default();
    IdentityUseCases::new(IdentityPowParams::default())
        .provision(defaults.algo, None)
        .map_err(|error| format!("identity provisioning failed: {error}"))
}

/// Write an owned error string into `*err_out` (freed by `veil_free_string`).
unsafe fn set_err(err_out: *mut *mut c_char, msg: &str) {
    if err_out.is_null() {
        return;
    }
    let c = CString::new(msg).unwrap_or_else(|_| CString::new("error").unwrap());
    unsafe { *err_out = c.into_raw() };
}

/// Provision a fresh node identity IN-PROCESS — generate an Ed25519 keypair and
/// mine its proof-of-work nonce — and return a ready-to-use config (TOML)
/// carrying that identity, WITHOUT writing anything to disk. The host stores the
/// returned bytes inside its own (deniable) container, so nothing
/// identity-bearing (private key, node_id) ever touches the filesystem. This is
/// the in-process replacement for `veil-cli config init` on mobile / sandboxed
/// hosts.
///
/// `difficulty` is the PoW difficulty in leading zero bits; pass `0` for the
/// canonical default. Mining runs synchronously on the calling thread (it can
/// take a while), so call this off the host's UI thread.
///
/// Returns a newly allocated C string (free it with `veil_free_string`) on
/// success, or NULL with `*err_out` set on failure.
///
/// # Safety
/// `err_out` (if non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_config_init(
    difficulty: u32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    use veil_cfg::identity_ops::{IdentityPowParams, IdentityProvisionParams, IdentityUseCases};

    let identity = match if difficulty == 0 {
        provision_identity()
    } else {
        let defaults = IdentityProvisionParams::default();
        IdentityUseCases::new(IdentityPowParams {
            difficulty,
            ..IdentityPowParams::default()
        })
        .provision(defaults.algo, None)
        .map_err(|error| format!("identity provisioning failed: {error}"))
    } {
        Ok(id) => id,
        Err(e) => {
            unsafe { set_err(err_out, &e) };
            return std::ptr::null_mut();
        }
    };
    unsafe { render_ephemeral_config(identity, err_out) }
}

/// Mine a fresh canonical identity for a temporary relay without occupying
/// every host core. The first parameter limits worker threads, not difficulty.
///
/// # Safety
/// `err_out` must be null or writable. Release the result via veil_free_string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_config_init_volunteer(
    threads: u32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    use veil_cfg::identity_ops::{IdentityPowParams, IdentityProvisionParams, IdentityUseCases};
    let params = IdentityPowParams {
        threads: threads.clamp(1, 2) as usize,
        ..IdentityPowParams::default()
    };
    match IdentityUseCases::new(params).provision(IdentityProvisionParams::default().algo, None) {
        Ok(identity) => unsafe { render_ephemeral_config(identity, err_out) },
        Err(_) => {
            unsafe { set_err(err_out, "volunteer identity provisioning failed") };
            std::ptr::null_mut()
        }
    }
}

unsafe fn render_ephemeral_config(
    identity: veil_cfg::IdentityConfig,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    let config = veil_cfg::Config {
        identity: Some(identity),
        ..veil_cfg::Config::default()
    };
    let toml = match veil_cfg::render_config_to_string(&config) {
        Ok(s) => s,
        Err(e) => {
            unsafe { set_err(err_out, &format!("config render failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    match CString::new(toml) {
        Ok(c) => c.into_raw(),
        Err(_) => {
            unsafe { set_err(err_out, "rendered config contained a NUL byte") };
            std::ptr::null_mut()
        }
    }
}

/// Like `veil_config_init`, but the Ed25519 identity is DERIVED FROM A MASTER
/// PHRASE instead of random (onboarding-phrase epic P2): phrase → master seed
/// (checksum verified) → the SAME HKDF the sovereign restore uses
/// (`veil_crypto::identity::derive_master_sk_ed25519`) → keypair; only the
/// anti-sybil nonce is searched. `node_id` depends only on the public key, so
/// the identity is deterministic in the phrase — a later disaster-recovery
/// restore lands on the SAME node_id — while the nonce is simply re-mined.
///
/// The caller's `(phrase, phrase_len)` buffer is overwritten with `0` before
/// returning on EVERY path (same contract as the validate/restore zeroize
/// variants); the decoded seed and derived secret zeroize on drop. Returns
/// the rendered config TOML (free with `veil_free_string`), or NULL with
/// `err_out` set. `difficulty` 0 = canonical.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_config_init_from_phrase_zeroize(
    phrase: *mut u8,
    phrase_len: size_t,
    difficulty: u32,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    use veil_cfg::identity_ops::{IdentityPowParams, IdentityUseCases};

    if phrase.is_null() {
        unsafe { set_err(err_out, "phrase is null") };
        return std::ptr::null_mut();
    }
    if phrase_len > 4096 {
        unsafe { set_err(err_out, "phrase too long (>4 KiB)") };
        return std::ptr::null_mut();
    }
    // Copy into an owned zeroizing buffer, then scrub the caller's bytes
    // immediately — the plaintext window collapses to this call regardless
    // of which error path is taken below.
    let owned =
        zeroize::Zeroizing::new(unsafe { std::slice::from_raw_parts(phrase, phrase_len) }.to_vec());
    unsafe { std::ptr::write_bytes(phrase, 0, phrase_len) };
    let phrase_str = match std::str::from_utf8(&owned) {
        Ok(s) => s,
        Err(_) => {
            unsafe { set_err(err_out, "phrase is not valid UTF-8") };
            return std::ptr::null_mut();
        }
    };
    let seed = match veil_identity::master_seed::decode_master_seed_from_phrase(phrase_str) {
        Ok(s) => s,
        Err(e) => {
            unsafe { set_err(err_out, &format!("phrase decode failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    let sk_seed = veil_crypto::identity::derive_master_sk_ed25519(&seed);
    let pow = if difficulty == 0 {
        IdentityPowParams::default()
    } else {
        IdentityPowParams {
            difficulty,
            ..IdentityPowParams::default()
        }
    };
    let identity = match IdentityUseCases::new(pow).provision_ed25519_from_secret(&sk_seed, None) {
        Ok(id) => id,
        Err(e) => {
            unsafe { set_err(err_out, &format!("identity provisioning failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    let config = veil_cfg::Config {
        identity: Some(identity),
        ..veil_cfg::Config::default()
    };
    let toml = match veil_cfg::render_config_to_string(&config) {
        Ok(s) => s,
        Err(e) => {
            unsafe { set_err(err_out, &format!("config render failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    match CString::new(toml) {
        Ok(c) => c.into_raw(),
        Err(_) => {
            unsafe { set_err(err_out, "rendered config contained a NUL byte") };
            std::ptr::null_mut()
        }
    }
}

/// Read a `(ptr, len)` UTF-8 argument into an owned `String`, or set `*err_out`
/// and return `None`. `what` names the argument for the error message.
unsafe fn read_arg(
    ptr: *const u8,
    len: size_t,
    what: &str,
    err_out: *mut *mut c_char,
) -> Option<String> {
    if ptr.is_null() {
        unsafe { set_err(err_out, &format!("{what} is null")) };
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    match std::str::from_utf8(bytes) {
        Ok(s) => Some(s.to_owned()),
        Err(_) => {
            unsafe { set_err(err_out, &format!("{what} is not valid UTF-8")) };
            None
        }
    }
}

/// Render `value` as a TOML basic string — quotes included — so it can be
/// dropped into a config template as a VALUE and read back byte for byte.
///
/// The runtime endpoints are filesystem paths and URIs chosen by the host, and
/// a host is entitled to characters the TOML grammar reserves. A Windows
/// runtime directory is the loud case (`C:\Users\...` fails to parse: `\U`
/// begins a unicode escape), but a POSIX directory name may legally contain a
/// quote or a newline, and pasting one between two quote characters lets it
/// close the string and append keys of its own to the composed config.
///
/// Escapes exactly what TOML v1.0 requires: the two delimiters, and the
/// control characters — the compact forms where they exist, `\u00XX` for the
/// rest. Any value without them is returned unchanged inside quotes, so the
/// output for an ordinary POSIX socket path is byte-identical to the plain
/// interpolation this replaced.
fn toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Compose a full, bootable node config by combining a stored identity (the
/// config TOML from `veil_config_init`, kept in the host's deniable container)
/// with EPHEMERAL runtime endpoints chosen per launch: `listen_transport` (e.g.
/// `tcp://127.0.0.1:9931`), `ipc_socket`, and `admin_socket` (filesystem paths,
/// wrapped as `unix://`). None of these endpoints are identity-bearing, so they
/// are not stored — only the identity is. Returns the merged config as TOML
/// (free with `veil_free_string`), or NULL with `*err_out` set.
///
/// # Safety
/// Each `*_ptr` must point to its `*_len` readable bytes; `err_out` (if non-null)
/// must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn veil_config_compose(
    identity_toml_ptr: *const u8,
    identity_toml_len: size_t,
    listen_transport_ptr: *const u8,
    listen_transport_len: size_t,
    ipc_socket_ptr: *const u8,
    ipc_socket_len: size_t,
    admin_socket_ptr: *const u8,
    admin_socket_len: size_t,
    err_out: *mut *mut c_char,
) -> *mut c_char {
    let identity_toml = match unsafe {
        read_arg(
            identity_toml_ptr,
            identity_toml_len,
            "identity_toml",
            err_out,
        )
    } {
        Some(s) => s,
        None => return std::ptr::null_mut(),
    };
    let listen = match unsafe {
        read_arg(
            listen_transport_ptr,
            listen_transport_len,
            "listen_transport",
            err_out,
        )
    } {
        Some(s) => s,
        None => return std::ptr::null_mut(),
    };
    let ipc = match unsafe { read_arg(ipc_socket_ptr, ipc_socket_len, "ipc_socket", err_out) } {
        Some(s) => s,
        None => return std::ptr::null_mut(),
    };
    let admin =
        match unsafe { read_arg(admin_socket_ptr, admin_socket_len, "admin_socket", err_out) } {
            Some(s) => s,
            None => return std::ptr::null_mut(),
        };

    // Build the runtime endpoints as a TOML template so veil-cfg parses them
    // into the right structs (no hand-constructed ListenConfig), then graft on
    // the stored identity.
    let ipc_endpoint = if ipc.contains("://") {
        ipc
    } else {
        format!("unix://{ipc}")
    };
    let admin_endpoint = if admin.contains("://") {
        admin
    } else {
        format!("unix://{admin}")
    };
    // Each endpoint is rendered as a TOML string rather than pasted between two
    // quote characters. A Windows runtime directory is the case that forced it:
    // `C:\Users\...` is not a mangled value in a basic string, it is a PARSE
    // ERROR (`\U` opens a unicode escape), so the boot died here, before the
    // node started, with nothing in any log but a TOML column number.
    let template = format!(
        "[[listen]]\nid = \"0x00000001\"\ntransport = {}\n\n\
         [ipc]\nenabled = true\nsocket_uri = {}\n\n\
         [global]\nadmin_socket = {}\n",
        toml_basic_string(&listen),
        toml_basic_string(&ipc_endpoint),
        toml_basic_string(&admin_endpoint),
    );
    let mut config = match veil_cfg::parse_toml_str(&template) {
        Ok(c) => c,
        Err(e) => {
            unsafe { set_err(err_out, &format!("runtime template parse failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    let identity_config = match veil_cfg::parse_toml_str(&identity_toml) {
        Ok(c) => c,
        Err(e) => {
            unsafe { set_err(err_out, &format!("identity parse failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    if identity_config.identity.is_none() {
        unsafe { set_err(err_out, "identity_toml carries no [Identity]") };
        return std::ptr::null_mut();
    }
    config.identity = identity_config.identity;
    // The embedded deniable node is ephemeral and keeps NOTHING on disk: the
    // host app holds all state in its encrypted container, so writing veil's
    // snapshot files (DHT values, RTT/Vivaldi/gateway tables, peer pubkeys,
    // discovered-peer cache) to the working dir would be a deniability leak and
    // the source of the `dht.values.persist.flush_err` warning. Apply-config is
    // a reload that re-spawns the persist tasks from THIS config, so the switch
    // must be set here too (not only in the deferred stub).
    config.persist_enabled = false;

    let toml = match veil_cfg::render_config_to_string(&config) {
        Ok(s) => s,
        Err(e) => {
            unsafe { set_err(err_out, &format!("config render failed: {e}")) };
            return std::ptr::null_mut();
        }
    };
    match CString::new(toml) {
        Ok(c) => c.into_raw(),
        Err(_) => {
            unsafe { set_err(err_out, "rendered config contained a NUL byte") };
            std::ptr::null_mut()
        }
    }
}

/// Start an embedded node from a config file at `config_path` (`(ptr,len)`,
/// UTF-8). Non-blocking. Returns an opaque handle, or null with `*err_out` set
/// (free it with `veil_free_string`).
/// The host retains its SIGINT/SIGTERM/SIGHUP handlers; use `veil_node_stop*`
/// to stop this node without affecting the host process or sibling nodes.
///
/// # Safety
/// `config_path_ptr` must point to `config_path_len` readable bytes; `err_out`
/// (if non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_start(
    config_path_ptr: *const u8,
    config_path_len: size_t,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    if config_path_ptr.is_null() {
        unsafe { set_err(err_out, "config_path is null") };
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(config_path_ptr, config_path_len) };
    let path = match std::str::from_utf8(bytes) {
        Ok(s) => PathBuf::from(s),
        Err(_) => {
            unsafe { set_err(err_out, "config_path is not valid UTF-8") };
            return std::ptr::null_mut();
        }
    };
    // Fail fast on an unreadable/invalid config so the caller gets a clean
    // error rather than a handle to a node that exits immediately.
    if let Err(e) = veil_cfg::load_config(&path) {
        unsafe { set_err(err_out, &format!("config load failed: {e}")) };
        return std::ptr::null_mut();
    }
    // Config-file mode carries its own `[anonymity]` in that file — the stub
    // `anonymous` flag only applies to the deferred (config-less) boot.
    start_thread(Some(path), None, None, false, None, None, err_out)
}

/// Start an embedded node in deferred-init mode: it boots under an ephemeral
/// throwaway identity, binds ONLY the admin endpoint at `admin_socket` (`(ptr,
/// len)`, UTF-8 Unix path or authenticated loopback-TCP URI), and waits. Promote it to its real identity by
/// pushing a config with `veil_node_apply_config` — so the real private key
/// never has to be written to a config file on disk.
///
/// Pick an ephemeral, identity-free endpoint for `admin_socket` (e.g. a path
/// under a per-launch temp dir, or `tcp://127.0.0.1:0?runtime_dir=...`).
/// Non-blocking; returns an opaque handle or null + err.
///
/// `anonymous` arms `[anonymity]` in the stub boot config so the node is
/// actually onion-reachable once its real identity is applied. It MUST be set
/// here (at boot) rather than via `veil_node_apply_config`: anonymity is pinned
/// at startup and the later apply-config (a reload) does not re-apply it. The
/// published onion descriptor is sealed against the live identity, so it
/// resolves to the real identity once `veil_node_apply_config` promotes it.
///
/// # Safety
/// `admin_socket_ptr` must point to `admin_socket_len` readable bytes; `err_out`
/// (if non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_start_deferred(
    admin_socket_ptr: *const u8,
    admin_socket_len: size_t,
    anonymous: bool,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    unsafe {
        start_deferred_impl(
            admin_socket_ptr,
            admin_socket_len,
            anonymous,
            None,
            None,
            err_out,
        )
    }
}

/// Start a deferred embedded node with an explicit diagnostic file sink.
/// Unlike the applied configuration, this selects the logger before the
/// runtime and its services are constructed. A failure to open the diagnostic
/// file falls back to the default console sink; it cannot prevent node boot.
///
/// # Safety
/// Both input pointers must refer to their respective readable UTF-8 byte
/// lengths. The log path must be an absolute local path selected by the host.
/// `err_out` (if non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_start_deferred_with_log(
    admin_socket_ptr: *const u8,
    admin_socket_len: size_t,
    anonymous: bool,
    log_path_ptr: *const u8,
    log_path_len: size_t,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    // Match the platform's maximum path scale, and refuse malformed input
    // before constructing an owned path or accessing the filesystem.
    if log_path_len == 0 || log_path_len > 32 * 1024 {
        unsafe { set_err(err_out, "invalid diagnostic log path length") };
        return std::ptr::null_mut();
    }
    let Some(log_path) = (unsafe { read_arg(log_path_ptr, log_path_len, "log_path", err_out) })
    else {
        return std::ptr::null_mut();
    };
    if log_path.contains('\0') || !Path::new(&log_path).is_absolute() {
        unsafe { set_err(err_out, "diagnostic log path must be absolute") };
        return std::ptr::null_mut();
    }
    unsafe {
        start_deferred_impl(
            admin_socket_ptr,
            admin_socket_len,
            anonymous,
            Some(log_path),
            None,
            err_out,
        )
    }
}

/// Start a separate deferred forwarding node for an explicit, time-limited
/// volunteer session. The host must apply a matching ephemeral relay config
/// and release the node handle even after automatic shutdown.
///
/// # Safety
/// Same pointer contract as veil_node_start_deferred.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_start_volunteer(
    admin_socket_ptr: *const u8,
    admin_socket_len: size_t,
    lifetime_seconds: u32,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    if !(1..=900).contains(&lifetime_seconds) {
        unsafe { set_err(err_out, "volunteer lifetime must be 1..900 seconds") };
        return std::ptr::null_mut();
    }
    unsafe {
        start_deferred_impl(
            admin_socket_ptr,
            admin_socket_len,
            false,
            None,
            Some(Duration::from_secs(u64::from(lifetime_seconds))),
            err_out,
        )
    }
}

unsafe fn start_deferred_impl(
    admin_socket_ptr: *const u8,
    admin_socket_len: size_t,
    anonymous: bool,
    log_file: Option<String>,
    volunteer: Option<Duration>,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    if admin_socket_ptr.is_null() {
        unsafe { set_err(err_out, "admin_socket is null") };
        return std::ptr::null_mut();
    }
    let bytes = unsafe { std::slice::from_raw_parts(admin_socket_ptr, admin_socket_len) };
    let endpoint = match std::str::from_utf8(bytes) {
        Ok(s) if s.contains("://") => s.to_owned(),
        Ok(s) => format!("unix://{s}"),
        Err(_) => {
            unsafe { set_err(err_out, "admin_socket is not valid UTF-8") };
            return std::ptr::null_mut();
        }
    };
    let anchor = if let Some(path) = endpoint.strip_prefix("unix://") {
        PathBuf::from(path)
    } else if endpoint.starts_with("tcp://") {
        let runtime_dir = endpoint
            .split_once('?')
            .and_then(|(_, query)| {
                query
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("runtime_dir="))
            })
            .filter(|value| !value.is_empty());
        let Some(runtime_dir) = runtime_dir else {
            unsafe { set_err(err_out, "TCP admin endpoint requires runtime_dir") };
            return std::ptr::null_mut();
        };
        PathBuf::from(runtime_dir).join("admin.anchor")
    } else {
        unsafe { set_err(err_out, "admin_socket must use unix:// or tcp://") };
        return std::ptr::null_mut();
    };
    start_thread(
        None,
        Some(endpoint),
        Some(anchor),
        anonymous,
        log_file,
        volunteer,
        err_out,
    )
}

/// Where THIS boot's deferred working directory belongs, given its local
/// admin endpoint anchor. The explicit parent is the host's per-run directory
/// (also for authenticated loopback TCP). Keeping the native scratch child in
/// that owner scope makes crash cleanup independent of wall-clock file age.
/// A bare relative socket has no explicit parent and retains the platform
/// temporary-directory default.
///
/// Derived per boot, never through a process-wide environment or OnceLock:
/// several embedded nodes may coexist, and a later boot must not inherit
/// an earlier boot's now-released directory.
fn deferred_work_dir_for(admin_socket: Option<&Path>) -> Option<PathBuf> {
    admin_socket
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

fn start_thread(
    config: Option<PathBuf>,
    admin_endpoint: Option<String>,
    admin_socket: Option<PathBuf>,
    anonymous: bool,
    log_file: Option<String>,
    volunteer: Option<Duration>,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    let (tx, mut rx) = watch::channel(false);
    let mut shutdown_deadline = rx.clone();
    let lease = volunteer.map(|duration| (duration, tx.clone()));
    let mainline = veil_node_runtime::runtime::MainlineSnapshot::default();
    let thread_contacts = mainline.clone();
    let thread_admin_endpoint = admin_endpoint;
    // THIS boot's working directory, from THIS boot's socket.
    let thread_work_dir = deferred_work_dir_for(admin_socket.as_deref());
    let spawn = std::thread::Builder::new()
        .name("veil-node".into())
        .spawn(move || {
            initialize_logging();
            // Same size as the FFI runtime next door, and for the same reason.
            //
            // Left uncapped, tokio takes one worker per core — which is a
            // number chosen for a machine that wants to finish a batch, not for
            // a phone that wants to stay asleep. Sampling the desktop app found
            // 18 `tokio-rt-worker` threads on an 18-core Mac while
            // `build_runtime` right beside it was deliberately holding its own
            // pool to `min(cpu, 4)` "to keep RSS low on a budget Android
            // device". Two decisions about the same host, disagreeing.
            //
            // This runtime drives the node's own I/O, which is network-bound
            // and not parallel work: more workers buy wake-ups and stacks, not
            // throughput.
            let workers = std::thread::available_parallelism()
                .map(|n| n.get().min(4))
                .unwrap_or(2);
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    crate::ffi_diag(&format!("veil_node: tokio runtime build failed: {e}"));
                    #[cfg(target_os = "android")]
                    log::error!("veil_node: tokio runtime build failed: {e}");
                    return;
                }
            };
            let role = if let Some((duration, stop)) = lease {
                rt.spawn(async move {
                    tokio::time::sleep(duration).await;
                    let _ = stop.send(true);
                });
                veil_node_runtime::admin::DeferredRole::Volunteer
            } else {
                veil_node_runtime::admin::DeferredRole::Client { anonymous }
            };
            let shutdown = async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            let foreground = async move {
                match config {
                    Some(p) => {
                        veil_node_runtime::admin::run_embedded_with_shutdown(p, shutdown).await
                    }
                    None => {
                        veil_node_runtime::admin::run_embedded_with_role(
                            thread_admin_endpoint,
                            role,
                            thread_work_dir,
                            log_file,
                            shutdown,
                            Some(thread_contacts),
                        )
                        .await
                    }
                }
            };
            let result = rt.block_on(async move {
                tokio::pin!(foreground);
                tokio::select! {
                    result = &mut foreground => Some(result),
                    _ = async move {
                        while !*shutdown_deadline.borrow() {
                            if shutdown_deadline.changed().await.is_err() {
                                return;
                            }
                        }
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } => None,
                }
            });
            if let Some(Err(e)) = result {
                crate::ffi_diag(&format!("veil_node: runtime exited with error: {e}"));
                #[cfg(target_os = "android")]
                log::error!("veil_node: runtime exited with error: {e}");
            } else if result.is_none() {
                crate::ffi_diag(
                    "veil_node: graceful shutdown exceeded 5s; cancelling residual tasks",
                );
            }
            // `NodeRuntime::stop` owns and joins its tracked services, but
            // defensive/background work spawned below the overlay stack may
            // still be alive (for example an in-flight onion resolve). A plain
            // Runtime drop waits forever for any blocking task that outlives
            // the node, which makes the synchronous `veil_node_stop`/thread
            // join hang the embedding process during shutdown. Cancel all
            // remaining async work and bound the wait for blocking work at the
            // outermost owner. The normal graceful path above still runs first.
            rt.shutdown_timeout(Duration::from_secs(5));
        });

    match spawn {
        Ok(thread) => crate::HandleTable::insert(
            crate::node_table(),
            VeilNode {
                mainline,
                shutdown: Mutex::new(Some(tx)),
                thread: Mutex::new(Some(thread)),
                admin_socket,
                #[cfg(feature = "packet-tunnel")]
                owned_runtime_dir: Mutex::new(None),
            },
        ) as *mut VeilNode,
        Err(e) => {
            unsafe { set_err(err_out, &format!("failed to spawn node thread: {e}")) };
            std::ptr::null_mut()
        }
    }
}

#[cfg(feature = "packet-tunnel")]
fn parse_vpn_exit_node_ids(value: &str) -> Result<Vec<String>, &'static str> {
    let exit_node_ids = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .collect::<Vec<_>>();
    if exit_node_ids.is_empty() || exit_node_ids.len() > 32 {
        return Err("exit_node_id chain must contain 1..32 node IDs");
    }
    if exit_node_ids
        .iter()
        .any(|node_id| veil_util::hex_to_array::<32>(node_id).is_err())
    {
        return Err("every exit_node_id must be 64 hexadecimal characters");
    }
    Ok(exit_node_ids.into_iter().map(str::to_owned).collect())
}

/// Start a dedicated, ephemeral Veil node that owns the SOCKS5 upstream for an
/// Apple Packet Tunnel extension.
///
/// The messaging identity is deliberately not accepted by this API. A fresh
/// leaf identity lives only in a mode-0700 temporary runtime directory; the
/// already-bundled deployment-wide obfs4 key is copied there mode 0600.
/// Persistence is disabled and the directory is removed on stop. This keeps
/// iOS host suspension from killing the upstream
/// and keeps the extension's own overlay sockets outside its default route.
/// `listen_out` receives the selected loopback `host:port` and must be freed
/// with [`crate::veil_free_string`].
///
/// # Safety
/// `exit_node_id_ptr` accepts either one node ID or a comma-separated ordered
/// failover chain. The node-id chain and PSK pointers must point to their
/// respective readable UTF-8 byte lengths; `listen_out` and `err_out` must be
/// writable pointer slots when non-null.
#[cfg(feature = "packet-tunnel")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_vpn_upstream_start(
    exit_node_id_ptr: *const u8,
    exit_node_id_len: size_t,
    obfs4_psk_ptr: *const u8,
    obfs4_psk_len: size_t,
    listen_out: *mut *mut c_char,
    err_out: *mut *mut c_char,
) -> *mut VeilNode {
    if !listen_out.is_null() {
        unsafe { *listen_out = std::ptr::null_mut() };
    }
    let Some(exit_node_id_chain) =
        (unsafe { read_arg(exit_node_id_ptr, exit_node_id_len, "exit_node_id", err_out) })
    else {
        return std::ptr::null_mut();
    };
    let exit_node_ids = match parse_vpn_exit_node_ids(&exit_node_id_chain) {
        Ok(value) => value,
        Err(detail) => {
            unsafe { set_err(err_out, detail) };
            return std::ptr::null_mut();
        }
    };
    let Some(obfs4_psk) = (unsafe { read_arg(obfs4_psk_ptr, obfs4_psk_len, "obfs4_psk", err_out) })
    else {
        return std::ptr::null_mut();
    };
    use base64::Engine as _;
    let obfs4_psk = obfs4_psk.trim();
    match base64::engine::general_purpose::STANDARD.decode(obfs4_psk) {
        Ok(value) if value.len() == 32 => {}
        Ok(value) => {
            unsafe {
                set_err(
                    err_out,
                    &format!("obfs4_psk must decode to 32 bytes, got {}", value.len()),
                )
            };
            return std::ptr::null_mut();
        }
        Err(error) => {
            unsafe { set_err(err_out, &format!("obfs4_psk is invalid base64: {error}")) };
            return std::ptr::null_mut();
        }
    }
    if listen_out.is_null() {
        unsafe { set_err(err_out, "listen_out is null") };
        return std::ptr::null_mut();
    }

    let reservation = match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)) {
        Ok(listener) => listener,
        Err(error) => {
            unsafe { set_err(err_out, &format!("reserve SOCKS5 listener failed: {error}")) };
            return std::ptr::null_mut();
        }
    };
    let listen = match reservation.local_addr() {
        Ok(address) => address.to_string(),
        Err(error) => {
            unsafe { set_err(err_out, &format!("read SOCKS5 listener failed: {error}")) };
            return std::ptr::null_mut();
        }
    };

    let runtime_dir = match tempfile::Builder::new().prefix("veil-vpn-").tempdir() {
        Ok(directory) => directory,
        Err(error) => {
            unsafe {
                set_err(
                    err_out,
                    &format!("create VPN runtime directory failed: {error}"),
                )
            };
            return std::ptr::null_mut();
        }
    };
    let psk_path = runtime_dir.path().join("obfs4_psk.b64");
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let psk_write = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&psk_path)
        .and_then(|mut file| file.write_all(obfs4_psk.as_bytes()));
    if let Err(error) = psk_write {
        unsafe { set_err(err_out, &format!("write VPN obfs4 PSK failed: {error}")) };
        return std::ptr::null_mut();
    }
    let mut identity = match provision_identity() {
        Ok(identity) => identity,
        Err(error) => {
            unsafe { set_err(err_out, &error) };
            return std::ptr::null_mut();
        }
    };
    identity.role = veil_types::NodeRole::Leaf;
    identity.lazy_mining = false;
    identity.max_lazy_difficulty = 0;

    let mut config = veil_cfg::Config {
        identity: Some(identity),
        persist_enabled: false,
        ..veil_cfg::Config::default()
    };
    config.transport.obfs4_psk_file = Some(psk_path);
    config.proxy.socks5.enabled = true;
    config.proxy.socks5.listen = listen.clone();
    config.proxy.socks5.exit_node_id = exit_node_ids.first().cloned();
    config.proxy.socks5.exit_node_ids = exit_node_ids;
    let config_toml = match veil_cfg::render_config_to_string(&config) {
        Ok(toml) => toml,
        Err(error) => {
            unsafe {
                set_err(
                    err_out,
                    &format!("render VPN upstream config failed: {error}"),
                )
            };
            return std::ptr::null_mut();
        }
    };

    let config_path = runtime_dir.path().join("node.toml");
    let config_write = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&config_path)
        .and_then(|mut file| file.write_all(config_toml.as_bytes()));
    if let Err(error) = config_write {
        unsafe { set_err(err_out, &format!("write VPN node config failed: {error}")) };
        return std::ptr::null_mut();
    }
    let Some(config_path_utf8) = config_path.to_str() else {
        unsafe { set_err(err_out, "VPN node config path is not valid UTF-8") };
        return std::ptr::null_mut();
    };

    // Release the reservation immediately before the runtime binds the chosen
    // address. If another process wins the tiny race, start fails closed.
    drop(reservation);
    let mut start_error = std::ptr::null_mut();
    let node = unsafe {
        veil_node_start(
            config_path_utf8.as_ptr(),
            config_path_utf8.len(),
            &mut start_error,
        )
    };
    if node.is_null() {
        let detail = if start_error.is_null() {
            "unknown error".to_owned()
        } else {
            unsafe { CString::from_raw(start_error) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe { set_err(err_out, &format!("start VPN upstream failed: {detail}")) };
        return std::ptr::null_mut();
    }
    match crate::HandleTable::get(crate::node_table(), node as usize) {
        Some(live) => *veil_util::lock!(live.owned_runtime_dir) = Some(runtime_dir),
        None => {
            // Only reachable if the node were stopped between start and here.
            // Fail closed rather than leak the directory silently.
            unsafe { set_err(err_out, "node handle went away during VPN start") };
            return std::ptr::null_mut();
        }
    }

    let address = match listen.parse::<std::net::SocketAddr>() {
        Ok(address) => address,
        Err(error) => {
            unsafe { veil_node_stop(node) };
            unsafe {
                set_err(
                    err_out,
                    &format!("invalid selected SOCKS5 address: {error}"),
                )
            };
            return std::ptr::null_mut();
        }
    };
    let ready = (0..200).any(|_| {
        if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            true
        } else {
            std::thread::sleep(Duration::from_millis(50));
            false
        }
    });
    if !ready {
        unsafe { veil_node_stop(node) };
        unsafe { set_err(err_out, "VPN SOCKS5 upstream did not become ready") };
        return std::ptr::null_mut();
    }

    match CString::new(listen) {
        Ok(value) => unsafe { *listen_out = value.into_raw() },
        Err(_) => {
            unsafe { veil_node_stop(node) };
            unsafe { set_err(err_out, "selected SOCKS5 address contained NUL") };
            return std::ptr::null_mut();
        }
    }
    node
}

/// Promote a deferred-init node to its real identity by applying `config_toml`
/// (`(ptr, len)`, UTF-8 — e.g. the bytes returned by `veil_config_init` and
/// kept in the host's deniable storage) over the node's admin socket, IN MEMORY
/// (`persist = false`, so nothing is written to disk). Retries briefly while the
/// deferred node finishes binding its admin socket.
///
/// The node must have been started with `veil_node_start_deferred`. Returns 0 on
/// success, -1 on failure with `*err_out` set (free it with `veil_free_string`).
///
/// # Safety
/// `node` must be a live handle from `veil_node_start_deferred`; `config_ptr`
/// must point to `config_len` readable bytes; `err_out` (if non-null) must be a
/// writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_apply_config(
    node: *const VeilNode,
    config_ptr: *const u8,
    config_len: size_t,
    err_out: *mut *mut c_char,
) -> c_int {
    if node.is_null() {
        unsafe { set_err(err_out, "node is null") };
        return -1;
    }
    // The Arc is cloned out of the table BEFORE the admin-socket round trip,
    // which can take up to ninety seconds. A concurrent stop removes the entry
    // and invalidates the token, but the value itself lives until this call
    // drops its clone -- which is the whole point of the table.
    let node = match crate::HandleTable::get(crate::node_table(), node as usize) {
        Some(live) => live,
        None => {
            unsafe { set_err(err_out, "node handle is not live (already stopped?)") };
            return -1;
        }
    };
    let admin_socket = match &node.admin_socket {
        Some(p) => p.clone(),
        None => {
            unsafe {
                set_err(
                    err_out,
                    "node was not started in deferred mode (no admin socket to apply config to)",
                )
            };
            return -1;
        }
    };
    if config_ptr.is_null() {
        unsafe { set_err(err_out, "config is null") };
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(config_ptr, config_len) };
    let toml_content = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            unsafe { set_err(err_out, "config is not valid UTF-8") };
            return -1;
        }
    };

    // A short-lived current-thread runtime drives the async admin client. The
    // deferred node may still be binding its admin socket, so retry-connect for
    // a few seconds before giving up.
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            unsafe { set_err(err_out, &format!("apply_config runtime build failed: {e}")) };
            return -1;
        }
    };
    // A deferred node binds its admin socket only once its runtime is up. The
    // stub identity is a FIXED pre-mined constant (see
    // `build_stub_config_with_ephemeral_identity`, `lazy_mining = false`), so
    // there is NO per-boot PoW search — admin normally comes up within a second
    // or two (tokio runtime spin-up + socket bind). The first attempt fires
    // immediately and we only sleep AFTER a failed connect, so this returns the
    // instant admin is ready. The generous ceiling is purely a failsafe for a
    // node that never comes up at all (e.g. a port it can't bind).
    const APPLY_CONNECT_ATTEMPTS: usize = 900; // ~90 s @ 100 ms
    let started = std::time::Instant::now();
    let outcome = rt.block_on(async {
        let mut last_err = String::from("admin socket never became ready");
        for attempt in 1..=APPLY_CONNECT_ATTEMPTS {
            let cmd = veil_node_runtime::admin::AdminCommand::ApplyConfig {
                toml_content: toml_content.clone(),
                persist: false,
            };
            match veil_node_runtime::admin::send_request(&admin_socket, cmd).await {
                Ok(resp) => {
                    return match resp.error {
                        Some(e) => Err(format!("apply-config rejected: {e}")),
                        None => Ok(()),
                    };
                }
                Err(e) => {
                    last_err = e.to_string();
                    // The node runs on its own thread. Once that thread has
                    // EXITED there will never be an admin socket, so the
                    // remaining attempts are ninety seconds of waiting for
                    // something that already failed — and the caller is left
                    // with the connect error rather than the reason.
                    if node_thread_finished(&node) {
                        return Err(format!(
                            "the node stopped before binding its admin socket at {} \
                             (after {attempt} attempt(s), {:?}); \
                             the node's own log carries why it stopped. \
                             Last connect error: {last_err}",
                            admin_socket.display(),
                            started.elapsed(),
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        // Say what actually happened. This used to surface `last_err` alone,
        // which for a socket that never appeared is a bare "No such file or
        // directory (os error 2)" naming no file — indistinguishable from a
        // config that points at a missing path, and read as exactly that.
        Err(format!(
            "the node did not bind its admin socket at {} within {:?} \
             ({APPLY_CONNECT_ATTEMPTS} attempts), so apply-config never ran. \
             Last connect error: {last_err}",
            admin_socket.display(),
            started.elapsed(),
        ))
    });
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_err(err_out, &e) };
            -1
        }
    }
}

/// Install an Android application's local boot digest before starting a node.
/// The application must derive it from a per-installation nonce and Android's
/// current OS boot count. Returns 0 on installation or an identical retry and
/// -1 on unsupported platforms or invalid input.
///
/// # Safety
/// `marker_16` must be null or point to 16 readable bytes during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_install_android_boot_marker(marker_16: *const u8) -> c_int {
    #[cfg(target_os = "android")]
    {
        if marker_16.is_null() {
            return -1;
        }
        let marker = unsafe { marker_16.cast::<[u8; 16]>().read() };
        if veil_util::boot_clock::install_android_host_marker(marker) {
            return 0;
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = marker_16;
    -1
}

/// Read the live node's cached publication-time interval. Returns 0 with
/// both bounds, 1 while the node has no verified time, or -1 on local failure.
/// A pending refresh runs on the node without delaying this call.
///
/// # Safety
/// `node` must be a live opaque handle. Both output pointers must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_publication_time(
    node: *const VeilNode,
    earliest_unix: *mut u64,
    latest_unix: *mut u64,
) -> c_int {
    unsafe {
        read_publication_time(
            node,
            earliest_unix,
            latest_unix,
            veil_node_runtime::admin::AdminCommand::PublicationTime,
        )
    }
}

/// Read verified calendar bounds valid for a host-side elapsed-time window.
/// The horizon is at most 30 seconds. Measure its deadline from before this
/// call. Return codes match [`veil_node_publication_time`].
///
/// # Safety
/// `node` is a live opaque handle. Both output pointers must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_publication_time_window(
    node: *const VeilNode,
    horizon_ms: u64,
    earliest_unix: *mut u64,
    latest_unix: *mut u64,
) -> c_int {
    unsafe {
        read_publication_time(
            node,
            earliest_unix,
            latest_unix,
            veil_node_runtime::admin::AdminCommand::PublicationTimeWindow { horizon_ms },
        )
    }
}

unsafe fn read_publication_time(
    node: *const VeilNode,
    earliest_unix: *mut u64,
    latest_unix: *mut u64,
    command: veil_node_runtime::admin::AdminCommand,
) -> c_int {
    use veil_node_runtime::admin::{AdminResult, send_request};

    if earliest_unix.is_null() || latest_unix.is_null() {
        return -1;
    }
    let Some(node) = crate::HandleTable::get(crate::node_table(), node as usize) else {
        return -1;
    };
    let Some(socket) = node.admin_socket.as_ref() else {
        return -1;
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return -1;
    };
    let result = runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(2), send_request(socket, command))
            .await
            .ok()?
            .ok()?
            .result
    });
    match result {
        Some(AdminResult::PublicationTime {
            interval: Some((earliest, latest)),
        }) => {
            unsafe {
                *earliest_unix = earliest;
                *latest_unix = latest;
            }
            0
        }
        Some(AdminResult::PublicationTime { interval: None }) => 1,
        _ => -1,
    }
}

/// Tell a running node to re-read `identity_document.bin` and republish, WITHOUT
/// restarting anything.
///
/// The counterpart to [`veil_node_apply_config`] for the one thing that is not a
/// reconfiguration: a host that merges another device's document into the
/// identity directory has changed a file the node already read, and the node has
/// to read it again. Applying a config does that as a side effect of stopping
/// and restarting every service — which drops every client's IPC connection, so
/// the mailbox, chat and media clients all fail their next call. Measured on a
/// two-device stand: the link succeeded and each deposit after it failed with
/// `connection closed`.
///
/// Returns 0 on success, -1 on failure with `*err_out` set (free it with
/// `veil_free_string`). A document naming a DIFFERENT identity is a failure, not
/// a silent no-op.
///
/// # Safety
/// `node` must be a live handle from `veil_node_start_deferred`; `err_out` (if
/// non-null) must be a writable `*mut c_char` slot.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_reload_identity(
    node: *const VeilNode,
    err_out: *mut *mut c_char,
) -> c_int {
    if node.is_null() {
        unsafe { set_err(err_out, "node is null") };
        return -1;
    }
    let node = match crate::HandleTable::get(crate::node_table(), node as usize) {
        Some(live) => live,
        None => {
            unsafe { set_err(err_out, "node handle is not live (already stopped?)") };
            return -1;
        }
    };
    let admin_socket = match &node.admin_socket {
        Some(p) => p.clone(),
        None => {
            unsafe {
                set_err(
                    err_out,
                    "node was not started in deferred mode (no admin socket to reload identity on)",
                )
            };
            return -1;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            unsafe {
                set_err(
                    err_out,
                    &format!("reload_identity runtime build failed: {e}"),
                )
            };
            return -1;
        }
    };
    // Unlike apply_config there is no waiting for the admin socket to appear:
    // this is only ever called on a node that has been serving for a while, so
    // a socket that is not there is a fact to report rather than a race to
    // ride out.
    let outcome = rt.block_on(async {
        let cmd = veil_node_runtime::admin::AdminCommand::ReloadIdentity;
        match veil_node_runtime::admin::send_request(&admin_socket, cmd).await {
            Ok(resp) => match resp.error {
                Some(e) => Err(format!("reload-identity rejected: {e}")),
                None => Ok(()),
            },
            Err(e) => Err(format!(
                "reload-identity could not reach the node's admin socket at {}: {e}",
                admin_socket.display(),
            )),
        }
    });
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_err(err_out, &e) };
            -1
        }
    }
}

/// Change the target for optional mobile discovery without restarting the node.
/// Returns 0 on success or -1 with an error freed by `veil_free_string`.
///
/// # Safety
/// `node` must be a live deferred node. `err_out`, when non-null, must be
/// writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_set_mobile_discovery_economy(
    node: *const VeilNode,
    enabled: bool,
    err_out: *mut *mut c_char,
) -> c_int {
    let result = (|| {
        let live = crate::HandleTable::get(crate::node_table(), node as usize)
            .ok_or_else(|| "node handle is not live".to_owned())?;
        let socket = live
            .admin_socket
            .as_ref()
            .ok_or_else(|| "node was not started in deferred mode".to_owned())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())?;
        runtime.block_on(async {
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                veil_node_runtime::admin::send_request(
                    socket,
                    veil_node_runtime::admin::AdminCommand::SetMobileDiscoveryEconomy { enabled },
                ),
            )
            .await
            .map_err(|_| "timed out setting the discovery economy policy".to_owned())?
            .map_err(|error| error.to_string())?;
            if let Some(error) = response.error {
                return Err(error);
            }
            match response.result {
                Some(veil_node_runtime::admin::AdminResult::Ack { .. }) => Ok(()),
                _ => Err("unexpected discovery economy response".to_owned()),
            }
        })
    })();
    match result {
        Ok(()) => 0,
        Err(error) => {
            unsafe { set_err(err_out, &error) };
            -1
        }
    }
}

/// Whether the node's own thread has already exited.
///
/// `true` also when the handle no longer holds a thread — a node that was
/// stopped is not going to bind anything either, and reporting "still coming
/// up" for it would be the same wait-for-nothing this answers.
fn node_thread_finished(node: &VeilNode) -> bool {
    // Scoped so the std guard is dropped before any await in the caller.
    let guard = veil_util::lock!(node.thread);
    guard.as_ref().map(|t| t.is_finished()).unwrap_or(true)
}

/// How often the bounded stop asks whether the node's thread has finished.
///
/// Short enough that a normal stop — which finishes in milliseconds — is not
/// held up by the polling itself, long enough that a wedged one does not spin.
const STOP_POLL: Duration = Duration::from_millis(25);

/// Stop the embedded node with a BOUND on the wait, and say which happened.
///
/// Returns `0` when the node's thread finished and everything it held was
/// released; `1` when `timeout_ms` passed first and the thread was DETACHED;
/// `-1` for a null handle.
///
/// ## Why this exists (report9 X-17)
///
/// [`veil_node_stop`] joins without a bound. A host that gives its teardown a
/// deadline — xVeil gives it fifteen seconds — can abandon the WAIT, but the
/// call stays blocked in `join`, and by then the handle has already been
/// consumed. So there is no second attempt: retrying with the same pointer is
/// a double free, and the app is left saying "locked" while a node it can no
/// longer reach keeps its sockets and its network identity.
///
/// This does not make a wedged node let go. Its sockets belong to a tokio
/// runtime inside that thread, and the only thing that closes them is that
/// runtime winding down; a thread cannot be killed from outside in Rust.
/// What this buys is that the CALLER stops waiting, learns which of the two
/// things happened, and can stop claiming a lock it does not have.
///
/// ## What detaching leaks, and why on purpose
///
/// On the timeout path the handle is deliberately NOT dropped. `VeilNode` owns
/// the node's runtime directory (`owned_runtime_dir`, a `TempDir`), and
/// dropping it DELETES that directory — the config, the identity-derived files
/// and the obfs4 key of a node that is, by construction here, still running.
/// Freeing the handle would take those out from under it. One small struct and
/// one directory guard are leaked per wedged stop instead, and the directory
/// then lives until the process exits, which is exactly as long as the node
/// using it does.
///
/// # Safety
/// `node` must be a handle returned by `veil_node_start*` and not yet stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_stop_timeout(node: *mut VeilNode, timeout_ms: u64) -> i32 {
    if node.is_null() {
        return -1;
    }
    // Removing from the table IS the consume: a second stop with the same
    // token finds nothing and returns, where `Box::from_raw` twice was a
    // double free.
    let Some(node) = crate::HandleTable::remove(crate::node_table(), node as usize) else {
        return -1;
    };
    if let Some(tx) = veil_util::lock!(node.shutdown).take() {
        let _ = tx.send(true);
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.min(u64::from(u32::MAX)));
    while !node_thread_finished(&node) {
        if Instant::now() >= deadline {
            // Detached, not freed. See the note above: the handle owns the
            // runtime directory of a node that is still using it. Forgetting
            // the Arc leaks one strong reference, so the value outlives every
            // other clone and the directory survives for as long as the node
            // that is still writing into it.
            std::mem::forget(node);
            return 1;
        }
        std::thread::sleep(STOP_POLL);
    }
    if let Some(thread) = veil_util::lock!(node.thread).take() {
        let _ = thread.join();
    }
    let _ =
        veil_observability::flush_console_logs(deadline.saturating_duration_since(Instant::now()));
    0
}

/// Stop the embedded node: trigger graceful shutdown and join its thread.
/// Consumes the handle.
///
/// Waits as long as it takes. A caller that cannot afford that wants
/// [`veil_node_stop_timeout`], which bounds it and reports which way it went.
///
/// # Safety
/// `node` must be a handle returned by `veil_node_start*` and not yet stopped.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn veil_node_stop(node: *mut VeilNode) {
    if node.is_null() {
        return;
    }
    let Some(node) = crate::HandleTable::remove(crate::node_table(), node as usize) else {
        // Double stop, or a token from a node that is already gone. A safe
        // no-op, where the previous `Box::from_raw` freed the same allocation
        // twice.
        return;
    };
    if let Some(tx) = veil_util::lock!(node.shutdown).take() {
        let _ = tx.send(true);
    }
    if let Some(thread) = veil_util::lock!(node.thread).take() {
        let _ = thread.join();
    }
    let _ = veil_observability::flush_console_logs(Duration::from_millis(200));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    /// Build a handle whose thread runs for `run_for`, as `veil_node_start`
    /// would leave one.
    fn node_running_for(run_for: Duration) -> *mut VeilNode {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::spawn(move || std::thread::sleep(run_for));
        // Through the table, exactly as `veil_node_start` does. A test that
        // minted a real pointer would hand the code under test a token it
        // would decode as a slot index -- the test would be exercising a
        // different program from the one that ships.
        crate::HandleTable::insert(
            crate::node_table(),
            VeilNode {
                mainline: Default::default(),
                shutdown: std::sync::Mutex::new(Some(tx)),
                thread: std::sync::Mutex::new(Some(thread)),
                admin_socket: None,
                #[cfg(feature = "packet-tunnel")]
                owned_runtime_dir: std::sync::Mutex::new(None),
            },
        ) as *mut VeilNode
    }

    /// Two stops of the same node must not free it twice (report10 #1).
    ///
    /// The old shape was `Box::from_raw` on both paths: the second call
    /// reinterpreted freed memory as a live struct and freed it again. There is
    /// no way to assert "did not corrupt the heap" directly, so this asserts
    /// the observable consequence of the fix -- the second stop finds no live
    /// entry and says so -- and runs under the ordinary test allocator, where a
    /// genuine double free aborts the process rather than failing an assertion.
    #[test]
    fn stopping_twice_is_a_safe_no_op() {
        let node = node_running_for(Duration::from_millis(10));
        assert_eq!(unsafe { veil_node_stop_timeout(node, 5_000) }, 0);
        // Same token, second time. Not "returns 0 again" -- it must report that
        // there was nothing to stop, which is what lets a caller tell a real
        // stop from a repeat.
        assert_eq!(
            unsafe { veil_node_stop_timeout(node, 5_000) },
            -1,
            "the second stop must find no live node, not free one again",
        );
        // And the untimed entry point, which returns nothing: it must simply
        // not blow up.
        unsafe { veil_node_stop(node) };
    }

    /// A token whose slot was freed and handed to a DIFFERENT node must not
    /// resolve to that node (classic ABA).
    #[test]
    fn a_stale_token_never_matches_its_successor() {
        let first = node_running_for(Duration::from_millis(5));
        assert_eq!(unsafe { veil_node_stop_timeout(first, 5_000) }, 0);
        let second = node_running_for(Duration::from_millis(5));
        // The slot is reused -- that is the point of the free list -- so the
        // addresses can coincide while the generations cannot.
        assert_eq!(
            unsafe { veil_node_stop_timeout(first, 5_000) },
            -1,
            "a stale token resolved to the node that took over its slot",
        );
        assert_eq!(unsafe { veil_node_stop_timeout(second, 5_000) }, 0);
    }

    /// A stop that lands while `apply_config` is in flight must not free the
    /// node under it.
    ///
    /// This is the pair the finding is actually about: `apply_config` held
    /// `&*node` across an admin-socket round trip of up to ninety seconds while
    /// a concurrent stop ran `Box::from_raw`. The call must now finish against
    /// its own clone -- failing on the socket, which is fine, rather than on
    /// freed memory.
    #[test]
    fn a_stop_during_apply_config_does_not_free_it_underneath() {
        let node = node_running_for(Duration::from_secs(30));
        // The token crosses as a `usize`: a raw pointer is not `Send`, and the
        // handle is not an address any more anyway.
        let token = node as usize;
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            unsafe { veil_node_stop_timeout(token as *mut VeilNode, 5_000) }
        });
        let mut err: *mut c_char = std::ptr::null_mut();
        let toml = b"[global]\n";
        // Returns -1 either way: this node has no admin socket. What matters is
        // that it RETURNS -- under the old shape the same interleaving read a
        // freed allocation.
        let rc = unsafe { veil_node_apply_config(node, toml.as_ptr(), toml.len(), &mut err) };
        assert_eq!(rc, -1);
        if !err.is_null() {
            unsafe { crate::veil_free_string(err) };
        }
        let _ = stopper.join().expect("stopper thread panicked");
    }

    /// A stop that runs out of its budget must RETURN, and say so.
    ///
    /// The unbounded `veil_node_stop` cannot: the host's own deadline abandons
    /// the wait while the call stays in `join`, and the handle is consumed by
    /// then, so there is no second attempt (report9 X-17).
    #[test]
    fn a_stop_that_runs_out_of_budget_returns_and_reports_it() {
        let node = node_running_for(Duration::from_secs(30));
        let started = Instant::now();
        let rc = unsafe { veil_node_stop_timeout(node, 150) };
        let waited = started.elapsed();
        assert_eq!(rc, 1, "a node that did not finish must report 1, not 0");
        assert!(
            waited < Duration::from_secs(5),
            "the bounded stop waited {waited:?} on a 150ms budget — it is not \
             bounded at all"
        );
    }

    /// And the ordinary case still finishes and says so.
    ///
    /// Without this the test above passes on an implementation that returns 1
    /// unconditionally, which would report every clean shutdown as abandoned.
    #[test]
    fn a_node_that_stops_reports_that_it_stopped() {
        let node = node_running_for(Duration::from_millis(1));
        let rc = unsafe { veil_node_stop_timeout(node, 5_000) };
        assert_eq!(rc, 0, "a node whose thread finished must report 0");
    }

    #[test]
    fn a_null_handle_is_refused_rather_than_dereferenced() {
        assert_eq!(
            unsafe { veil_node_stop_timeout(std::ptr::null_mut(), 10) },
            -1
        );
    }

    /// Detaching must not delete the runtime directory of a node that is still
    /// using it.
    ///
    /// `VeilNode` owns a `TempDir`, and dropping the handle DELETES it — the
    /// config, the identity-derived files and the obfs4 key. On the timeout
    /// path the node is by construction still running, so freeing the handle
    /// would pull those out from under it. The handle is leaked instead, and
    /// this is what says so.
    #[cfg(feature = "packet-tunnel")]
    #[test]
    fn a_detached_node_keeps_its_runtime_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().to_path_buf();
        std::fs::write(path.join("identity.toml"), b"x").expect("write");
        let (tx, _rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::spawn(|| std::thread::sleep(Duration::from_secs(30)));
        let node = crate::HandleTable::insert(
            crate::node_table(),
            VeilNode {
                mainline: Default::default(),
                shutdown: std::sync::Mutex::new(Some(tx)),
                thread: std::sync::Mutex::new(Some(thread)),
                admin_socket: None,
                owned_runtime_dir: std::sync::Mutex::new(Some(dir)),
            },
        ) as *mut VeilNode;
        assert_eq!(unsafe { veil_node_stop_timeout(node, 100) }, 1);
        assert!(
            path.join("identity.toml").exists(),
            "the detached node's runtime directory was deleted out from under \
             it — the node is still running and those are its files"
        );
    }

    #[cfg(feature = "packet-tunnel")]
    #[test]
    fn vpn_upstream_accepts_an_ordered_exit_chain() {
        let first = "11".repeat(32);
        let second = "22".repeat(32);
        assert_eq!(
            parse_vpn_exit_node_ids(&format!("{first},{second}")),
            Ok(vec![first, second])
        );
    }

    #[cfg(feature = "packet-tunnel")]
    #[test]
    fn vpn_upstream_rejects_non_node_id_before_starting_runtime() {
        let invalid = b"not-a-node-id";
        let mut listen: *mut c_char = std::ptr::null_mut();
        let mut err: *mut c_char = std::ptr::null_mut();
        let node = unsafe {
            veil_vpn_upstream_start(
                invalid.as_ptr(),
                invalid.len(),
                std::ptr::null(),
                0,
                &mut listen,
                &mut err,
            )
        };
        assert!(node.is_null());
        assert!(listen.is_null());
        assert!(!err.is_null());
        let detail = unsafe { CStr::from_ptr(err) }.to_string_lossy();
        assert!(detail.contains("64 hexadecimal"));
        unsafe { crate::veil_free_string(err) };
    }

    #[cfg(feature = "packet-tunnel")]
    #[test]
    #[ignore = "spawns a full embedded node; run in the Apple VPN build profile"]
    fn vpn_upstream_owns_a_ready_loopback_socks_lifecycle() {
        use base64::Engine as _;
        let exit_node_id = b"0000000000000000000000000000000000000000000000000000000000000000";
        let obfs4_psk = base64::engine::general_purpose::STANDARD.encode([0x42; 32]);
        let mut listen: *mut c_char = std::ptr::null_mut();
        let mut err: *mut c_char = std::ptr::null_mut();
        let node = unsafe {
            veil_vpn_upstream_start(
                exit_node_id.as_ptr(),
                exit_node_id.len(),
                obfs4_psk.as_ptr(),
                obfs4_psk.len(),
                &mut listen,
                &mut err,
            )
        };
        let detail = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        assert!(!node.is_null(), "{detail}");
        assert!(!listen.is_null(), "{detail}");
        let address = unsafe { CStr::from_ptr(listen) }
            .to_str()
            .unwrap()
            .parse::<std::net::SocketAddr>()
            .unwrap();
        assert!(std::net::TcpStream::connect(address).is_ok());
        unsafe {
            crate::veil_free_string(listen);
            if !err.is_null() {
                crate::veil_free_string(err);
            }
            veil_node_stop(node);
        }
    }

    /// Onboarding-phrase epic P2: the identity config is DETERMINISTIC in the
    /// phrase (same public_key + node_id across calls — a later restore lands
    /// on the same identity), the caller's phrase buffer is scrubbed, and a
    /// garbage phrase is rejected.
    #[test]
    fn config_init_from_phrase_is_deterministic_in_the_phrase() {
        let mut phrase_ptr: *mut c_char = std::ptr::null_mut();
        let mut err: *mut c_char = std::ptr::null_mut();
        let rc = unsafe { crate::veil_generate_master_phrase(&mut phrase_ptr, &mut err) };
        assert_eq!(rc, crate::VEIL_OK);
        let phrase = unsafe { CStr::from_ptr(phrase_ptr) }
            .to_str()
            .unwrap()
            .to_string();
        unsafe { crate::veil_free_string(phrase_ptr) };

        fn init(phrase: &str) -> String {
            let mut buf = phrase.as_bytes().to_vec();
            let mut err: *mut c_char = std::ptr::null_mut();
            let toml_ptr = unsafe {
                veil_config_init_from_phrase_zeroize(buf.as_mut_ptr(), buf.len(), 1, &mut err)
            };
            assert!(!toml_ptr.is_null(), "init from phrase failed");
            assert!(
                buf.iter().all(|b| *b == 0),
                "caller phrase buffer must be scrubbed"
            );
            let s = unsafe { CStr::from_ptr(toml_ptr) }
                .to_str()
                .unwrap()
                .to_string();
            unsafe { crate::veil_free_string(toml_ptr) };
            s
        }
        fn field(toml: &str, key: &str) -> String {
            toml.lines()
                .find(|l| l.trim_start().starts_with(key))
                .unwrap_or_else(|| panic!("no {key} in config"))
                .trim()
                .to_string()
        }

        let a = init(&phrase);
        let b = init(&phrase);
        assert_eq!(field(&a, "public_key"), field(&b, "public_key"));
        assert_eq!(field(&a, "node_id"), field(&b, "node_id"));

        // Garbage phrase → NULL + error, buffer still scrubbed.
        let mut junk = b"not a phrase at all".to_vec();
        let mut err2: *mut c_char = std::ptr::null_mut();
        let p = unsafe {
            veil_config_init_from_phrase_zeroize(junk.as_mut_ptr(), junk.len(), 1, &mut err2)
        };
        assert!(p.is_null());
        assert!(!err2.is_null());
        assert!(junk.iter().all(|b| *b == 0));
        unsafe { crate::veil_free_string(err2) };
    }

    #[test]
    fn start_rejects_unreadable_config() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let path = b"/nonexistent/definitely/no/such/config.toml";
        let handle = unsafe { veil_node_start(path.as_ptr(), path.len(), &mut err) };
        assert!(
            handle.is_null(),
            "should not return a handle for a bad config"
        );
        assert!(!err.is_null(), "should set an error string");
        let msg = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        assert!(msg.contains("config load failed"), "got: {msg}");
        unsafe { crate::veil_free_string(err) };
    }

    #[test]
    fn start_rejects_null_path() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let handle = unsafe { veil_node_start(std::ptr::null(), 0, &mut err) };
        assert!(handle.is_null());
        unsafe {
            if !err.is_null() {
                crate::veil_free_string(err);
            }
        }
    }

    #[test]
    fn config_init_mines_identity_in_memory() {
        let mut err: *mut c_char = std::ptr::null_mut();
        // Low difficulty so the test is fast — the default is intentionally slow.
        let out = unsafe { veil_config_init(8, &mut err) };
        assert!(!out.is_null(), "expected a config string");
        assert!(err.is_null(), "no error expected");
        let toml = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };

        // The returned bytes are a parseable config carrying a usable identity —
        // and nothing was written to disk to produce it.
        let cfg = veil_cfg::parse_toml_str(&toml).expect("config parses back");
        let id = cfg.identity.expect("identity present");
        assert!(!id.private_key.is_empty(), "has a private key");
        assert!(!id.public_key.is_empty(), "has a public key");
        assert!(id.node_id.is_some(), "has a node_id");
    }

    #[test]
    fn config_compose_merges_identity_with_runtime() {
        // Mine an identity (the bytes a host stores in its container) ...
        let mut err: *mut c_char = std::ptr::null_mut();
        let id_out = unsafe { veil_config_init(8, &mut err) };
        assert!(!id_out.is_null());
        let identity_toml = unsafe { CStr::from_ptr(id_out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_out) };

        // ... then compose a bootable config around it with ephemeral endpoints.
        let listen = b"tcp://127.0.0.1:9931";
        let ipc = b"/tmp/xveil-test-ipc.sock";
        let admin = b"/tmp/xveil-test-admin.sock";
        let out = unsafe {
            veil_config_compose(
                identity_toml.as_ptr(),
                identity_toml.len(),
                listen.as_ptr(),
                listen.len(),
                ipc.as_ptr(),
                ipc.len(),
                admin.as_ptr(),
                admin.len(),
                &mut err,
            )
        };
        assert!(!out.is_null(), "compose returned null");
        let full = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };

        let cfg = veil_cfg::parse_toml_str(&full).expect("composed config parses");
        // Identity preserved...
        assert!(cfg.identity.is_some(), "identity merged in");
        // ...and the runtime endpoints are present so the node can actually run.
        assert_eq!(cfg.listen.len(), 1, "one listener");
        assert!(cfg.ipc.enabled, "ipc enabled");
        assert!(
            cfg.ipc
                .socket_uri
                .as_deref()
                .unwrap_or("")
                .contains("xveil-test-ipc.sock")
        );
        assert!(
            cfg.global
                .admin_socket
                .as_deref()
                .unwrap_or("")
                .contains("xveil-test-admin.sock")
        );
    }

    #[test]
    fn config_compose_preserves_authenticated_loopback_endpoints() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let id_out = unsafe { veil_config_init(8, &mut err) };
        assert!(!id_out.is_null());
        let identity_toml = unsafe { CStr::from_ptr(id_out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_out) };

        let listen = b"tcp://127.0.0.1:9931";
        let ipc = b"tcp://127.0.0.1:0?runtime_dir=/tmp/xveil-ios";
        let admin = b"tcp://127.0.0.1:0?runtime_dir=/tmp/xveil-ios";
        let out = unsafe {
            veil_config_compose(
                identity_toml.as_ptr(),
                identity_toml.len(),
                listen.as_ptr(),
                listen.len(),
                ipc.as_ptr(),
                ipc.len(),
                admin.as_ptr(),
                admin.len(),
                &mut err,
            )
        };
        assert!(!out.is_null(), "compose returned null");
        let full = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };

        let cfg = veil_cfg::parse_toml_str(&full).expect("composed config parses");
        assert_eq!(
            cfg.ipc.socket_uri.as_deref(),
            Some(std::str::from_utf8(ipc).unwrap())
        );
        assert_eq!(
            cfg.global.admin_socket.as_deref(),
            Some(std::str::from_utf8(admin).unwrap())
        );
    }

    /// The escaping table itself, pinned.
    ///
    /// The identity case is the one the POSIX builds depend on: an ordinary
    /// socket path must come back with nothing but quotes added, so composing
    /// on macOS, Linux and Android renders exactly the bytes it always did.
    #[test]
    fn toml_basic_string_escapes_only_what_the_grammar_reserves() {
        assert_eq!(
            toml_basic_string("/tmp/xveil-rt-1/admin.sock"),
            "\"/tmp/xveil-rt-1/admin.sock\"",
            "an ordinary POSIX path must be the identity function"
        );
        assert_eq!(
            toml_basic_string(r"C:\Users\me\admin.sock"),
            r#""C:\\Users\\me\\admin.sock""#
        );
        assert_eq!(toml_basic_string("a\"b"), r#""a\"b""#);
        assert_eq!(toml_basic_string("a\nb\tc\rd"), r#""a\nb\tc\rd""#);
        // No compact form: the long escape, and uppercase hex per the spec.
        assert_eq!(toml_basic_string("a\u{1}b"), r#""a\u0001b""#);
        assert_eq!(toml_basic_string("a\u{7f}b"), r#""a\u007Fb""#);
        // Non-ASCII is legal in a basic string and stays literal. The case that
        // matters is the localized name of the very directory the `C:\Users`
        // assertion above walks: a Russian Windows install spells it in
        // Cyrillic, and those bytes must survive composition untouched.
        //
        // Spelled with `\u{..}` escapes ON PURPOSE — do NOT "tidy" this back
        // into literal characters. `scripts/check-cyrillic-runtime-strings.sh`
        // fails on any Cyrillic sharing a line with `assert*!` (a homoglyph in
        // an operator-visible string is a review-obfuscation vector), and that
        // gate runs in pr-gate.yml, pr-hygiene.yml and ci.yml — un-escaping
        // turns all three red. rustc resolves the escapes at lex time, so the
        // bytes under test are identical either way.
        let users_ru =
            "\u{41F}\u{43E}\u{43B}\u{44C}\u{437}\u{43E}\u{432}\u{430}\u{442}\u{435}\u{43B}\u{438}";
        assert_eq!(
            toml_basic_string(users_ru),
            format!("\"{users_ru}\""),
            "non-ASCII must pass through unchanged, gaining only the quotes"
        );
    }

    /// A Windows runtime path must survive composition.
    ///
    /// The runtime endpoints used to be interpolated RAW into a hand-built TOML
    /// template, and a TOML basic string reads `\` as the start of an escape.
    /// A stock Windows temp directory (`C:\Users\...`) therefore did not merely
    /// arrive mangled: `\U` opens a unicode escape, so the template failed to
    /// PARSE and the boot died inside compose — before the node was ever asked
    /// to bind anything, and with no "unsupported endpoint" in any log to say
    /// so. Anyone reading a user's report saw only "runtime template parse
    /// failed" naming a TOML column.
    ///
    /// Composition is pure string work, so this holds on every host: it fails
    /// on macOS against the raw-interpolation version.
    #[test]
    fn config_compose_escapes_windows_runtime_paths() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let id_out = unsafe { veil_config_init(8, &mut err) };
        assert!(!id_out.is_null());
        let identity_toml = unsafe { CStr::from_ptr(id_out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_out) };

        let listen = b"tcp://127.0.0.1:9931";
        // What `Directory.systemTemp` actually hands the app on Windows.
        let ipc = br"tcp://127.0.0.1:0?runtime_dir=C:\Users\me\AppData\Local\Temp\xveil-rt-1";
        // A bare path (no scheme) gets the `unix://` wrapper — the shape a
        // Windows host sent before the endpoint plan gave it TCP.
        let admin = br"C:\Users\me\AppData\Local\Temp\xveil-rt-1\admin.sock";
        let out = unsafe {
            veil_config_compose(
                identity_toml.as_ptr(),
                identity_toml.len(),
                listen.as_ptr(),
                listen.len(),
                ipc.as_ptr(),
                ipc.len(),
                admin.as_ptr(),
                admin.len(),
                &mut err,
            )
        };
        let detail = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        assert!(
            !out.is_null(),
            "compose rejected a Windows runtime path: {detail}"
        );
        let full = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };

        let cfg = veil_cfg::parse_toml_str(&full).expect("composed config parses");
        // Every backslash survives, in both the query string and the path.
        assert_eq!(
            cfg.ipc.socket_uri.as_deref(),
            Some(std::str::from_utf8(ipc).unwrap()),
            "the TCP runtime_dir lost its backslashes"
        );
        assert_eq!(
            cfg.global.admin_socket.as_deref(),
            Some(format!("unix://{}", std::str::from_utf8(admin).unwrap()).as_str()),
            "the admin path lost its backslashes"
        );
    }

    /// A quote or a newline in the runtime directory must stay DATA.
    ///
    /// Both are legal in a POSIX directory name, so this hole is open on the
    /// platforms that ship today, not only on Windows: raw interpolation let
    /// the path close the TOML string and append keys of its own to the
    /// composed config.
    #[test]
    fn config_compose_keeps_quotes_in_paths_out_of_the_grammar() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let id_out = unsafe { veil_config_init(8, &mut err) };
        assert!(!id_out.is_null());
        let identity_toml = unsafe { CStr::from_ptr(id_out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_out) };

        let listen = b"tcp://127.0.0.1:9931";
        let ipc = b"/tmp/xveil-rt/app.sock";
        // Closes the string and tries to graft a second key on behind it.
        let admin = "/tmp/xveil-rt/a\".sock\npersist_enabled = true\nx = \"";
        let out = unsafe {
            veil_config_compose(
                identity_toml.as_ptr(),
                identity_toml.len(),
                listen.as_ptr(),
                listen.len(),
                ipc.as_ptr(),
                ipc.len(),
                admin.as_ptr(),
                admin.len(),
                &mut err,
            )
        };
        assert!(!out.is_null(), "compose returned null");
        let full = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(out) };

        let cfg = veil_cfg::parse_toml_str(&full).expect("composed config parses");
        // The whole thing is ONE value, punctuation and all.
        assert_eq!(
            cfg.global.admin_socket.as_deref(),
            Some(format!("unix://{admin}").as_str()),
            "the injected text did not stay inside the value"
        );
        // ... and it did not reach the switch it was aiming at. The embedded
        // node keeps nothing on disk; an injected `persist_enabled = true`
        // would write veil's snapshot files out of the container.
        assert!(
            !cfg.persist_enabled,
            "a path injected persist_enabled into the composed config"
        );
    }

    /// A second boot must work from ITS OWN runtime directory.
    ///
    /// This was process-wide, write-once state. The value is the node's
    /// ephemeral runtime directory, teardown deletes it, and so the second boot
    /// in one process — toggling anonymity — tried to create its working dir
    /// inside a directory that had just been removed. The node thread died with
    /// ENOENT before binding its admin socket, and what the app showed was a
    /// bare "No such file or directory (os error 2)" from the admin connect,
    /// naming nothing, after ninety seconds of waiting.
    #[test]
    fn each_boot_derives_its_own_deferred_work_dir() {
        let first = PathBuf::from("/data/app/files/xveil-rt-1/rt-aaaa/admin.sock");
        let second = PathBuf::from("/data/app/files/xveil-rt-1/rt-bbbb/admin.sock");

        let a = deferred_work_dir_for(Some(first.as_path()));
        let b = deferred_work_dir_for(Some(second.as_path()));
        assert_eq!(a.as_deref(), first.parent());
        assert_eq!(b.as_deref(), second.parent());
        assert_ne!(a, b, "the second boot must use its own runtime parent");
        assert_eq!(deferred_work_dir_for(Some(Path::new("admin.sock"))), None);
        assert_eq!(deferred_work_dir_for(None), None);
    }

    #[test]
    fn volunteer_deadline_stops_the_native_thread_without_a_host_timer() {
        let dir = tempfile::tempdir().unwrap();
        let endpoint = format!("tcp://127.0.0.1:0?runtime_dir={}", dir.path().display());
        for lifetime in [0, 901] {
            let node = unsafe {
                veil_node_start_volunteer(
                    endpoint.as_ptr(),
                    endpoint.len(),
                    lifetime,
                    std::ptr::null_mut(),
                )
            };
            assert!(node.is_null());
        }
        let node = unsafe {
            veil_node_start_volunteer(endpoint.as_ptr(), endpoint.len(), 2, std::ptr::null_mut())
        };
        assert!(!node.is_null());
        let live = crate::HandleTable::get(crate::node_table(), node as usize).unwrap();
        let start = std::time::Instant::now();
        while !node_thread_finished(&live) && start.elapsed() < Duration::from_secs(14) {
            std::thread::sleep(Duration::from_millis(50));
        }
        let finished = node_thread_finished(&live);
        unsafe { veil_node_stop(node) };
        assert!(finished && start.elapsed() >= Duration::from_secs(2));
    }

    #[test]
    fn deferred_diagnostic_log_file_is_selected_at_startup() {
        use veil_node_runtime::admin::{AdminCommand, AdminResult, send_request};

        // The same authenticated TCP admin backend used on Windows, without
        // depending on a Unix-domain socket or a public bootstrap service.
        for writable in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let endpoint = format!("tcp://127.0.0.1:0?runtime_dir={}", dir.path().display());
            let log_path = if writable {
                dir.path().join("node diagnostic.log")
            } else {
                dir.path().join("missing").join("node.log")
            };
            let log_path_str = log_path.to_str().unwrap();
            let mut err = std::ptr::null_mut();
            let node = unsafe {
                veil_node_start_deferred_with_log(
                    endpoint.as_ptr(),
                    endpoint.len(),
                    false,
                    log_path_str.as_ptr(),
                    log_path_str.len(),
                    &mut err,
                )
            };
            assert!(!node.is_null());
            assert!(err.is_null());
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let anchor = dir.path().join("admin.anchor");
            let ready = rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(15), async {
                    loop {
                        if let Ok(response) = send_request(&anchor, AdminCommand::Health).await
                            && matches!(response.result, Some(AdminResult::Health(_)))
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .is_ok()
            });
            // Inspect the ordinary host-owned temp directory while the
            // node lives. Stop it before making assertions.
            let work_dirs = std::fs::read_dir(dir.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("veil-deferred-")
                })
                .map(|entry| entry.path())
                .collect::<Vec<_>>();
            unsafe { veil_node_stop(node) };
            assert!(ready, "diagnostic logging must not block deferred boot");
            assert_eq!(
                work_dirs.len(),
                1,
                "deferred child must be inside the host runtime"
            );
            assert!(
                !work_dirs[0].exists(),
                "graceful stop releases the native child"
            );
            if writable {
                let log = std::fs::read_to_string(&log_path).unwrap();
                assert!(log.contains("node.start"), "{log}");
                assert!(log.contains("node.stop"), "{log}");
            } else {
                assert!(!log_path.exists());
            }
        }
    }

    #[test]
    fn apply_config_rejects_null_node() {
        let mut err: *mut c_char = std::ptr::null_mut();
        let toml = b"[global]\n";
        let rc = unsafe {
            veil_node_apply_config(std::ptr::null(), toml.as_ptr(), toml.len(), &mut err)
        };
        assert_eq!(rc, -1);
        unsafe {
            if !err.is_null() {
                crate::veil_free_string(err);
            }
        }
    }

    #[test]
    fn apply_config_requires_a_deferred_node() {
        // A node with no admin socket (i.e. not started deferred) is rejected
        // immediately — no hang on admin-socket connect retries.
        // Through the table, because the handle is a token now. Passing `&node`
        // still compiles and still returns -1 -- but for "this handle is not
        // live" rather than "this node was not started deferred", so the test
        // would have gone on passing while checking something else entirely.
        let node = crate::HandleTable::insert(
            crate::node_table(),
            VeilNode {
                mainline: Default::default(),
                shutdown: Mutex::new(None),
                thread: Mutex::new(None),
                admin_socket: None,
                #[cfg(feature = "packet-tunnel")]
                owned_runtime_dir: Mutex::new(None),
            },
        ) as *mut VeilNode;
        let mut err: *mut c_char = std::ptr::null_mut();
        let toml = b"[global]\n";
        let rc = unsafe { veil_node_apply_config(node, toml.as_ptr(), toml.len(), &mut err) };
        crate::HandleTable::remove(crate::node_table(), node as usize);
        assert_eq!(rc, -1);
        assert!(!err.is_null());
        let msg = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        assert!(msg.contains("deferred"), "got: {msg}");
        unsafe { crate::veil_free_string(err) };
    }

    /// A node whose thread has exited will never bind an admin socket, and the
    /// old loop spent ninety seconds finding that out — then reported the
    /// connect error, `No such file or directory (os error 2)`, naming no file.
    ///
    /// On a phone that read as "the config points at a missing path" and sent
    /// the search in the wrong direction entirely, while the app quietly fell
    /// back to a fake transport and kept answering "ready".
    #[test]
    fn apply_config_gives_up_at_once_when_the_node_thread_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("admin.sock");
        let done = std::thread::spawn(|| {});
        while !done.is_finished() {
            std::thread::yield_now();
        }
        let node = crate::HandleTable::insert(
            crate::node_table(),
            VeilNode {
                mainline: Default::default(),
                shutdown: Mutex::new(None),
                thread: Mutex::new(Some(done)),
                admin_socket: Some(sock.clone()),
                #[cfg(feature = "packet-tunnel")]
                owned_runtime_dir: Mutex::new(None),
            },
        ) as *mut VeilNode;
        let mut err: *mut c_char = std::ptr::null_mut();
        let toml = b"[global]\n";
        let started = std::time::Instant::now();
        let rc = unsafe { veil_node_apply_config(node, toml.as_ptr(), toml.len(), &mut err) };
        crate::HandleTable::remove(crate::node_table(), node as usize);
        let elapsed = started.elapsed();
        assert_eq!(rc, -1);
        assert!(!err.is_null());
        let msg = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(err) };

        assert!(
            msg.contains("stopped before binding"),
            "the message must say the node stopped, not repeat a connect \
             errno; got: {msg}"
        );
        assert!(
            msg.contains(&sock.display().to_string()),
            "the message must name the socket it waited for; got: {msg}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "a dead node must not be waited out to the 90 s ceiling; took {elapsed:?}"
        );
    }

    // Reproduces the xVeil deniable-boot flow end to end: provision an identity,
    // compose a full config around ephemeral sockets, start a deferred node, and
    // promote it with apply-config. Heavy (boots a real node) — run explicitly:
    //   cargo test -p veilclient-ffi --features node-embedded \
    //     deferred_boot_then_apply -- --ignored --nocapture
    #[test]
    #[ignore = "boots a real node; run with --ignored --nocapture"]
    fn deferred_boot_then_apply_brings_node_up() {
        let dir = tempfile::tempdir().unwrap();
        let admin = dir.path().join("admin.sock").to_string_lossy().into_owned();
        let ipc = dir.path().join("app.sock").to_string_lossy().into_owned();
        let listen = "tcp://127.0.0.1:19099";
        let mut err: *mut c_char = std::ptr::null_mut();

        // difficulty 0 = canonical (matches the app); an 8-bit identity would be
        // rejected by apply-config validation (floor is DEFAULT_POW_DIFFICULTY).
        let id_ptr = unsafe { veil_config_init(0, &mut err) };
        assert!(!id_ptr.is_null(), "config_init failed");
        let id_toml = unsafe { CStr::from_ptr(id_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_ptr) };

        let full_ptr = unsafe {
            veil_config_compose(
                id_toml.as_ptr(),
                id_toml.len(),
                listen.as_ptr(),
                listen.len(),
                ipc.as_ptr(),
                ipc.len(),
                admin.as_ptr(),
                admin.len(),
                &mut err,
            )
        };
        assert!(!full_ptr.is_null(), "compose failed");
        let full = unsafe { CStr::from_ptr(full_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(full_ptr) };
        crate::ffi_diag(&format!(
            "=== composed config ===\n{full}\n======================="
        ));

        let node =
            unsafe { veil_node_start_deferred(admin.as_ptr(), admin.len(), false, &mut err) };
        assert!(!node.is_null(), "start_deferred returned null");

        let rc = unsafe { veil_node_apply_config(node, full.as_ptr(), full.len(), &mut err) };
        let apply_err = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe { veil_node_stop(node) };
        assert_eq!(rc, 0, "apply_config failed: {apply_err}");
    }

    /// The Windows boot, on a real Windows runtime directory, end to end.
    ///
    /// Nothing had ever run this. No developer machine on this project is a
    /// Windows host, and the Windows gate watched `veil-local-transport` only,
    /// so every `#[cfg(windows)]` decision on the embedded-node path shipped
    /// reviewed by eye. What shipped could not start a node at all: the host
    /// sent a bare `C:\...\admin.sock`, this crate wrapped it `unix://` and
    /// pasted it into a TOML template, and `\U` opened a unicode escape — the
    /// boot died in compose, before the node ran, reporting a TOML column.
    ///
    /// Heavy (mines an identity and boots a real node), so it is `--ignored`
    /// and run by name from the Windows gate:
    ///   cargo test -p veilclient-ffi --features node-embedded \
    ///     a_windows_runtime_dir_boots -- --ignored --nocapture
    #[cfg(windows)]
    #[test]
    #[ignore = "boots a real node; run with --ignored --nocapture"]
    fn a_windows_runtime_dir_boots_a_node_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().to_string_lossy().into_owned();
        // The fixture must be the real thing, not a POSIX-looking path that
        // would let this pass without touching the defect.
        assert!(
            runtime_dir.contains('\\'),
            "expected a backslashed Windows path, got {runtime_dir}"
        );

        // Exactly the endpoints `localEndpointPlanFor('windows')` now sends.
        let endpoint = format!("tcp://127.0.0.1:0?runtime_dir={runtime_dir}");
        let listen = "tcp://127.0.0.1:19098";
        let mut err: *mut c_char = std::ptr::null_mut();

        // Difficulty 0 = canonical. An 8-bit identity is refused by
        // apply-config validation, whose floor is DEFAULT_POW_DIFFICULTY.
        let id_ptr = unsafe { veil_config_init(0, &mut err) };
        assert!(!id_ptr.is_null(), "config_init failed");
        let id_toml = unsafe { CStr::from_ptr(id_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(id_ptr) };

        // 1. COMPOSE — where the shipped build died.
        let full_ptr = unsafe {
            veil_config_compose(
                id_toml.as_ptr(),
                id_toml.len(),
                listen.as_ptr(),
                listen.len(),
                endpoint.as_ptr(),
                endpoint.len(),
                endpoint.as_ptr(),
                endpoint.len(),
                &mut err,
            )
        };
        let detail = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        assert!(!full_ptr.is_null(), "compose failed: {detail}");
        let full = unsafe { CStr::from_ptr(full_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { crate::veil_free_string(full_ptr) };

        // 2. START_DEFERRED — the arm that used to answer `Unsupported`.
        let node =
            unsafe { veil_node_start_deferred(endpoint.as_ptr(), endpoint.len(), false, &mut err) };
        assert!(!node.is_null(), "start_deferred returned null");

        // 3. The sidecars appear: proof the node really bound a TCP admin
        // endpoint and published where to find it. This is what the app's
        // readiness probe watches for.
        let port_file = dir.path().join("admin.port");
        let token_file = dir.path().join("admin.token");
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < deadline && !(port_file.exists() && token_file.exists()) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            port_file.exists() && token_file.exists(),
            "admin.port/admin.token never appeared in {runtime_dir}"
        );

        // 4. APPLY_CONFIG — connects to that admin endpoint and promotes the
        // node to its real identity. Exercises the whole client path.
        let rc = unsafe { veil_node_apply_config(node, full.as_ptr(), full.len(), &mut err) };
        let apply_err = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };

        // 5. STOP.
        unsafe { veil_node_stop(node) };
        assert_eq!(rc, 0, "apply_config failed: {apply_err}");

        // 6. A SECOND boot reuses the same runtime directory.
        //
        // Deliberately not "the sidecars are deleted on stop" — they are not.
        // `prepare_admin_endpoint` sweeps STALE sidecars before it binds, and
        // the TCP arm of the Restart path skips `remove_file` because the
        // anchor is synthetic. What the app depends on is this: the files a
        // stopped node leaves behind must not wedge the next launch. On the
        // desktop the directory is leased per boot, but a crash leaves it, and
        // this is the first time that path has ever run on Windows.
        let again =
            unsafe { veil_node_start_deferred(endpoint.as_ptr(), endpoint.len(), false, &mut err) };
        let again_err = if err.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(err) }
                .to_string_lossy()
                .into_owned()
        };
        assert!(
            !again.is_null(),
            "a second boot could not reuse the runtime dir: {again_err}"
        );
        unsafe { veil_node_stop(again) };
    }
}
