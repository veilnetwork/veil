use std::{
    fs::OpenOptions,
    future::Future,
    io::{self, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use tokio::{net::TcpListener, task::JoinSet};
use veil_identity::{
    publication_time::MAX_WITNESS_ERROR_SECS, publication_time_transport::answer_publication_time,
};
use zeroize::Zeroizing;

use super::{
    cli::PublicationTimeCommand,
    output::{CommandIo, OutputEvent},
};

const MAX_EXCHANGES: usize = 64;
const MICROS_PER_SEC: u64 = 1_000_000;

pub(super) fn run(
    io: &mut impl CommandIo,
    command: PublicationTimeCommand,
    config_path: Option<&Path>,
) -> veil_cfg::Result<()> {
    match command {
        PublicationTimeCommand::Init { key } => {
            let mut seed = Zeroizing::new([0; 32]);
            OsRng
                .try_fill_bytes(&mut *seed)
                .map_err(|error| io::Error::other(error.to_string()))?;
            veil_util::write_new_owner_only(&key, &*seed)?;
            let public_key = SigningKey::from_bytes(&seed).verifying_key();
            io.emit(OutputEvent::config_value(veil_util::hex_str(
                public_key.as_bytes(),
            )));
        }
        PublicationTimeCommand::CheckClock => {
            let (unix, error) = kernel_utc().ok_or_else(|| {
                io::Error::other(
                    "kernel clock has no synchronized UTC sample within the error limit",
                )
            })?;
            io.emit(OutputEvent::message(format!(
                "UTC second {unix} with kernel error bound {error} s"
            )));
        }
        PublicationTimeCommand::CheckQuorum => {
            let config = veil_cfg::load_config(&veil_cfg::locate_config(config_path)?)?;
            let source = config.publication_time_source()?.ok_or_else(|| {
                veil_cfg::ConfigError::ValidationFailed(
                    "no publication-time witnesses configured".into(),
                )
            })?;
            let interval = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async { source.current().await?.current_interval() })
                .map_err(|error| veil_cfg::ConfigError::CommandFailed(error.to_string()))?;
            io.emit(OutputEvent::message(format!(
                "Verified UTC interval {} through {}",
                interval.earliest_unix, interval.latest_unix,
            )));
        }
        PublicationTimeCommand::Serve { key, scope, listen } => {
            let scope = veil_util::hex_to_array(&scope).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "scope must be 32 hex-encoded bytes",
                )
            })?;
            let key = load_key(&key)?;
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(async {
                    let listener = TcpListener::bind(listen).await?;
                    io.emit(OutputEvent::message(format!(
                        "Publication-time witness listening on {}",
                        listener.local_addr()?,
                    )));
                    serve(listener, scope, key, kernel_utc, tokio::signal::ctrl_c()).await
                })?;
        }
    }
    Ok(())
}

fn load_key(path: &Path) -> io::Result<SigningKey> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no arguments and returns the effective user ID.
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "witness key must be an owner-only file belonging to this user",
        ));
    }
    let mut seed = Zeroizing::new([0; 32]);
    file.read_exact(&mut *seed)?;
    if file.read(&mut *Zeroizing::new([0]))? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid witness key length",
        ));
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn kernel_utc() -> Option<(u64, u16)> {
    // SAFETY: timex consists of integers, with mode 0 requesting a read-only
    // query. adjtimex writes only within this initialized object.
    let mut reading: libc::timex = unsafe { std::mem::zeroed() };
    let state = unsafe { libc::adjtimex(&mut reading) };
    calibrated_utc(
        state,
        reading.status,
        reading.time.tv_sec as i64,
        reading.maxerror as i64,
    )
}

fn calibrated_utc(state: i32, status: i32, unix: i64, max_error_micros: i64) -> Option<(u64, u16)> {
    if state != libc::TIME_OK || status & (libc::STA_UNSYNC | libc::STA_CLOCKERR) != 0 {
        return None;
    }
    let unix = u64::try_from(unix).ok()?;
    let error = u64::try_from(max_error_micros)
        .ok()?
        .div_ceil(MICROS_PER_SEC);
    (error <= u64::from(MAX_WITNESS_ERROR_SECS) && unix > error).then_some((unix, error as u16))
}

async fn serve(
    listener: TcpListener,
    scope: [u8; 32],
    key: SigningKey,
    clock: impl Fn() -> Option<(u64, u16)> + Clone + Send + 'static,
    shutdown: impl Future<Output = io::Result<()>>,
) -> io::Result<()> {
    let key = Arc::new(key);
    let mut exchanges = JoinSet::new();
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            result = &mut shutdown => break result,
            _ = exchanges.join_next(), if !exchanges.is_empty() => {},
            result = listener.accept(), if exchanges.len() < MAX_EXCHANGES => {
                let (stream, _) = result?;
                let key = Arc::clone(&key);
                let clock = clock.clone();
                exchanges.spawn(async move {
                    let _ = answer_publication_time(stream, &scope, &key, clock).await;
                });
            }
        }
    };
    exchanges.shutdown().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicBool, Ordering},
    };
    use veil_identity::publication_time_transport::{
        PublicationTimeWitness, query_publication_time,
    };

    const UTC: i64 = 1_800_000_000;

    #[test]
    fn kernel_sample_requires_normal_sync_and_rounds_the_error_outwards() {
        assert_eq!(
            calibrated_utc(libc::TIME_OK, 0, UTC, 1_000_001),
            Some((UTC as u64, 2))
        );
        assert!(calibrated_utc(libc::TIME_ERROR, 0, UTC, 1).is_none());
        assert!(calibrated_utc(libc::TIME_INS, 0, UTC, 1).is_none());
        assert!(calibrated_utc(libc::TIME_OK, libc::STA_UNSYNC, UTC, 1).is_none());
        assert!(calibrated_utc(libc::TIME_OK, libc::STA_CLOCKERR, UTC, 1).is_none());
        assert!(calibrated_utc(libc::TIME_OK, 0, UTC, 3_000_001).is_none());
        assert!(calibrated_utc(libc::TIME_OK, 0, UTC, -1).is_none());
        assert!(calibrated_utc(libc::TIME_OK, 0, -1, 0).is_none());
    }

    #[test]
    fn witness_signing_key_is_owner_only_and_cannot_be_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("witness.key");
        veil_util::write_new_owner_only(&path, &[11; 32]).unwrap();
        assert!(veil_util::write_new_owner_only(&path, &[12; 32]).is_err());
        let expected = SigningKey::from_bytes(&[11; 32]).verifying_key();
        assert_eq!(load_key(&path).unwrap().verifying_key(), expected);
        let link = directory.path().join("link.key");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_key(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_key(&path).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn witness_service_withdraws_its_signature_while_the_clock_is_unsynchronized() {
        let scope = [11; 32];
        let synchronized = Arc::new(AtomicBool::new(true));
        let mut endpoints = Vec::new();
        let mut services = Vec::new();
        for id in 1..=3 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let key = SigningKey::from_bytes(&[id; 32]);
            endpoints.push(PublicationTimeWitness {
                address: listener.local_addr().unwrap(),
                public_key: key.verifying_key().to_bytes(),
            });
            let synchronized = Arc::clone(&synchronized);
            let clock = move || match id {
                1 => Some((UTC as u64, 1)),
                2 if synchronized.load(Ordering::Relaxed) => Some((UTC as u64, 1)),
                2 => None,
                _ => Some((UTC as u64 + 3650 * 86_400, 1)),
            };
            let (stop, stopped) = tokio::sync::oneshot::channel();
            let service = tokio::spawn(serve(listener, scope, key, clock, async {
                stopped.await.map_err(io::Error::other)
            }));
            services.push((stop, service));
        }
        let endpoints = endpoints.try_into().ok().unwrap();
        assert!(query_publication_time([12; 32], endpoints).await.is_err());
        let verified = query_publication_time(scope, endpoints).await.unwrap();
        assert!(
            verified
                .current_interval()
                .unwrap()
                .is_covered_by(UTC as u64 - 2, UTC as u64 + 5)
        );
        synchronized.store(false, Ordering::Relaxed);
        assert!(query_publication_time(scope, endpoints).await.is_err());
        synchronized.store(true, Ordering::Relaxed);
        assert!(query_publication_time(scope, endpoints).await.is_ok());
        for (stop, service) in services {
            stop.send(()).unwrap();
            service.await.unwrap().unwrap();
        }
    }
}
