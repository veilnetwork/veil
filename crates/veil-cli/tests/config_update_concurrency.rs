use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use veil_bootstrap::invite::encode_uri;
use veil_cfg::{BootstrapPeer, Config, SignatureAlgorithm};

fn cli(config: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_veil-cli"));
    command
        .arg("-c")
        .arg(config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
fn concurrent_cli_joins_and_config_set_preserve_each_change() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    veil_cfg::save_config(&config, &Config::default()).unwrap();

    let peers: Vec<_> = (1..=8)
        .map(|id| BootstrapPeer {
            transport: format!("tcp://127.0.0.1:{}", 9000 + u16::from(id)),
            public_key: STANDARD.encode([id; 32]),
            nonce: STANDARD.encode([0; 8]),
            algo: SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_ca_cert: None,
        })
        .collect();
    let mut writers = vec![
        cli(&config)
            .args(["config", "set", "ipc.enabled", "true"])
            .spawn()
            .unwrap(),
    ];
    for peer in &peers {
        let uri = encode_uri(peer).unwrap();
        writers.push(
            cli(&config)
                .args(["bootstrap", "join", "--uri", &uri])
                .spawn()
                .unwrap(),
        );
    }
    let outputs: Vec<_> = writers
        .into_iter()
        .map(|writer| writer.wait_with_output().unwrap())
        .collect();
    for output in outputs {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let saved = veil_cfg::load_config(&config).unwrap();
    assert!(saved.ipc.enabled);
    assert_eq!(saved.bootstrap_peers.len(), peers.len());
    for peer in peers {
        assert!(
            saved
                .bootstrap_peers
                .iter()
                .any(|entry| entry.public_key == peer.public_key)
        );
    }
}

#[cfg(unix)]
#[test]
fn a_link_at_the_lock_path_refuses_the_update_without_changing_files() {
    use std::{fs, os::unix::fs::symlink};

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.toml");
    veil_cfg::save_config(&config, &Config::default()).unwrap();
    let before = fs::read(&config).unwrap();
    let unrelated = dir.path().join("unrelated");
    fs::write(&unrelated, b"preserve me").unwrap();
    symlink(&unrelated, dir.path().join(".veil-config.lock")).unwrap();

    let result = cli(&config)
        .args(["config", "set", "ipc.enabled", "true"])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains(".veil-config.lock"));
    assert_eq!(fs::read(&config).unwrap(), before);
    assert_eq!(fs::read(&unrelated).unwrap(), b"preserve me");
}
