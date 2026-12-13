use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use veil_cfg;

use super::{
    handlers::{CommandContext, ConfigOps},
    output::{OutputFormat, StdCommandIo},
};

#[derive(Debug)]
pub struct StdConfigOps;

#[derive(Debug)]
pub struct CliRuntime<'a> {
    pub context: CommandContext<'a, StdCommandIo, StdConfigOps>,
}

impl<'a> CliRuntime<'a> {
    pub fn new(config_arg: Option<&'a Path>, output_format: OutputFormat) -> Self {
        Self {
            context: CommandContext {
                config_arg,
                io: StdCommandIo::new(output_format),
                ops: StdConfigOps,
            },
        }
    }
}

/// Configuration publication uses rename. Lock a stable file in the same
/// directory so writers keep coordinating after the config inode changes.
fn acquire_config_update_lock(config: &Path) -> veil_cfg::Result<File> {
    let dir = config.parent().unwrap_or_else(|| Path::new("."));
    let path = dir.join(".veil-config.lock");
    let problem = |cause: &dyn std::fmt::Display| {
        veil_cfg::ConfigError::CommandFailed(format!(
            "cannot lock config {} using {}: {cause}",
            config.display(),
            path.display()
        ))
    };

    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(&path).map_err(|error| problem(&error))?;
    let metadata = file.metadata().map_err(|error| problem(&error))?;
    if !metadata.is_file() {
        return Err(problem(&"the lock path is not a regular file"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(problem(&"the lock path is a reparse point"));
        }
    }

    let started = Instant::now();
    loop {
        match veil_util::file_lock::try_lock_exclusive(&file) {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if started.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(problem(&"another config update is active"));
            }
            Err(error) => return Err(problem(&error)),
        }
    }
}

impl ConfigOps for StdConfigOps {
    fn with_update_lock<T>(
        &self,
        path: &Path,
        update: impl FnOnce() -> veil_cfg::Result<T>,
    ) -> veil_cfg::Result<T> {
        let _lock = acquire_config_update_lock(path)?;
        update()
    }

    fn default_init_path(&self) -> PathBuf {
        veil_cfg::default_init_path()
    }

    fn prepare_init_path(&self, path: &Path, force: bool) -> veil_cfg::Result<PathBuf> {
        veil_cfg::prepare_init_path(path, force)
    }

    fn locate_config(&self, config_arg: Option<&Path>) -> veil_cfg::Result<PathBuf> {
        veil_cfg::locate_config(config_arg)
    }

    fn read_raw_config(&self, path: &Path) -> veil_cfg::Result<String> {
        veil_cfg::read_raw_config(path)
    }

    fn load_config(&self, path: &Path) -> veil_cfg::Result<veil_cfg::Config> {
        veil_cfg::load_config(path)
    }

    fn save_config(&self, path: &Path, config: &veil_cfg::Config) -> veil_cfg::Result<()> {
        veil_cfg::save_config(path, config)
    }

    fn save_config_render(&self, path: &Path, config: &veil_cfg::Config) -> veil_cfg::Result<()> {
        veil_cfg::render_config(path, config)
    }

    fn write_raw_config(&self, path: &Path, content: &str) -> veil_cfg::Result<()> {
        // Atomic write via `veil_util::atomic_write` — writes to a
        // temp file alongside the target, fsyncs, then renames.  Same
        // primitive `veil_cfg::save_config` uses internally, so the
        // crash-safety story is identical.
        veil_util::atomic_write(path, content.as_bytes()).map_err(|e| {
            veil_cfg::ConfigError::CommandFailed(format!(
                "write_raw_config {}: {e}",
                path.display()
            ))
        })
    }
}
