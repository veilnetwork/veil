use toml_edit::{DocumentMut, Item, Table, Value, value};

use crate::format::{FormatBackend, GLOBAL_SECTION, IDENTITY_SECTION, SaveStrategy};
use crate::{Config, ConfigError, Result};

pub(crate) static BACKEND: TomlBackend = TomlBackend;
const IDENTITY_SECTION_ALIAS: &str = "identity";

pub(crate) struct TomlBackend;

impl FormatBackend for TomlBackend {
    fn load(&self, content: &str) -> Result<Config> {
        load_config(content)
    }

    fn save_strategy(&self) -> SaveStrategy {
        SaveStrategy::PatchExisting
    }

    fn render(&self, config: &Config) -> Result<String> {
        Ok(toml::to_string_pretty(config)?)
    }

    fn patch_existing(&self, content: &str, config: &Config) -> Result<String> {
        save_existing(content, config)
    }
}

fn load_config(content: &str) -> Result<Config> {
    Ok(toml::from_str(content)?)
}

fn save_existing(content: &str, config: &Config) -> Result<String> {
    let mut document =
        content
            .parse::<DocumentMut>()
            .map_err(|err| ConfigError::TomlDocumentParse {
                details: err.to_string(),
            })?;
    update_document(&mut document, config)?;
    Ok(document.to_string())
}

fn update_document(document: &mut DocumentMut, config: &Config) -> Result<()> {
    let g = &config.global;

    if !document.get(GLOBAL_SECTION).is_some_and(Item::is_table) {
        document[GLOBAL_SECTION] = Item::Table(Table::new());
    }

    let global =
        document[GLOBAL_SECTION]
            .as_table_mut()
            .ok_or(ConfigError::TomlSectionNotTable {
                section: GLOBAL_SECTION,
            })?;
    set_string(global, "runtime_flavor", &g.runtime_flavor.to_string());
    set_integer(global, "worker_threads", g.worker_threads.map(i64::from));
    set_integer(
        global,
        "max_blocking_threads",
        g.max_blocking_threads.map(i64::from),
    );
    set_integer(
        global,
        "thread_keep_alive_ms",
        checked_integer(
            "global.thread_keep_alive_ms",
            g.thread_keep_alive_ms,
            u128::from,
        )?,
    );
    set_string_optional(global, "thread_name", g.thread_name.as_deref());
    set_integer(
        global,
        "thread_stack_size",
        checked_integer("global.thread_stack_size", g.thread_stack_size, |v| {
            v as u128
        })?,
    );
    set_string_optional(global, "admin_socket", g.admin_socket.as_deref());
    set_string(global, "logs", &g.logs.to_string());
    set_string_optional(global, "log_file", g.log_file.as_deref());
    // follow-up + pre-existing-bug fix: previous global-section
    // patcher dropped these fields on save (operator edits the file by
    // hand, runs `node show` or any path that re-saves config, the field
    // silently disappears). Patch them explicitly so set/unset round-
    // trips through `cfg::save_config`.
    set_string_optional(
        global,
        "bootstrap_dns_domain",
        g.bootstrap_dns_domain.as_deref(),
    );
    set_string_optional(
        global,
        "discovered_peers_cache_path",
        g.discovered_peers_cache_path.as_deref(),
    );
    set_string_optional(
        global,
        "trusted_bundle_issuer_pubkey",
        g.trusted_bundle_issuer_pubkey.as_deref(),
    );
    set_string_array(global, "bootstrap_https_urls", &g.bootstrap_https_urls);
    // `[global]` is in MANUALLY_OWNED below, so the serde render is NOT
    // spliced over it — a field that is not patched here is dropped the
    // first time anything re-saves the config. See the comment above
    // `bootstrap_dns_domain` for the last time that bit someone.
    set_string(
        global,
        "builtin_seed_policy",
        &g.builtin_seed_policy.to_string(),
    );
    set_integer(
        global,
        "mlkem_rotation_secs",
        Some(g.mlkem_rotation_secs as i64),
    );
    // The two switches an operator sets to say what this node offers. They are
    // `skip_serializing_if = is_false`, so `false` must REMOVE the key rather
    // than write it — otherwise turning one off would leave `= false` behind
    // and read as a decision somebody took rather than a default.
    set_bool(global, "bootstrap", g.bootstrap);
    set_raw(global, "meeting_points", &g.meeting_points.to_toml_value());
    set_string(global, "meeting_policy", g.meeting_policy.as_str());
    set_integer(
        global,
        "meeting_min_peers",
        Some(i64::from(g.meeting_min_peers)),
    );
    // `[global]` is MANUALLY OWNED: a field not named here is dropped the
    // first time anything re-saves the config, with no error anywhere. Both of
    // these decide whether a node is findable at all, which is the worst thing
    // to lose silently.
    set_string(
        global,
        "announce_schedule",
        &g.announce_schedule.to_string(),
    );
    let mainline: Vec<String> = g.mainline_seeds.iter().map(ToString::to_string).collect();
    set_string_array(global, "mainline_seeds", &mainline);
    set_string_array(global, "remembered_peers", &g.remembered_peers);

    set_transport(document, &config.transport)?;

    match config.identity.as_ref() {
        Some(identity) => {
            let target_section = identity_section_name(document);
            document.remove(other_identity_section_name(target_section));

            if !document.get(target_section).is_some_and(Item::is_table) {
                document[target_section] = Item::Table(Table::new());
            }

            let identity_table = document[target_section].as_table_mut().ok_or(
                ConfigError::TomlSectionNotTable {
                    section: target_section,
                },
            )?;
            set_string(identity_table, "algo", &identity.algo.to_string());
            set_string(identity_table, "public_key", &identity.public_key);
            set_string(identity_table, "private_key", &identity.private_key);
            set_string(identity_table, "nonce", &identity.nonce);
            set_string_optional(
                identity_table,
                "node_id",
                identity.node_id.map(|value| value.to_string()).as_deref(),
            );
            identity_table.remove("names");
        }
        None => {
            document.remove(IDENTITY_SECTION);
            document.remove(IDENTITY_SECTION_ALIAS);
        }
    }

    set_ipc(document, &config.ipc)?;
    set_peers(document, &config.peers);
    set_listens(document, &config.listen);
    set_metrics(document, config.metrics.as_ref());
    set_bootstrap_peers(document, &config.bootstrap_peers);

    // Sync EVERY remaining section from the in-memory config (diff-audit M11).
    // The manual patches above own a fixed set of sections (comment/format-
    // preserving). All OTHER Config sections — [mesh] [mailbox] [anonymity]
    // [dht] [routing] [session] [gateway] [nat] [pex] … — were never touched,
    // so a programmatic mutation to any of them (e.g. an IPC/CLI command editing
    // config.mailbox then save) was silently dropped on disk while the user-
    // facing call reported success. Render the full config via serde and splice
    // in the un-owned SECTIONS (tables / arrays-of-tables), overwriting any
    // stale on-disk copy. Root scalars are skipped: in TOML they must precede
    // all tables, and appending one here would reorder it into a preceding
    // section (out of scope; the reported loss is sections).
    const MANUALLY_OWNED: &[&str] = &[
        GLOBAL_SECTION, // "global"
        "transport",
        "identity",       // lowercase alias the patcher may write
        IDENTITY_SECTION, // "Identity" — the serde-rendered key (rename)
        "ipc",
        "peers",
        "listen",
        "metrics",
        "bootstrap_peers",
    ];
    // A reset to the default (empty key) must remove the previous table.
    document.remove("rendezvous");
    let rendered = toml::to_string_pretty(config)?;
    let rendered_doc =
        rendered
            .parse::<DocumentMut>()
            .map_err(|err| ConfigError::TomlDocumentParse {
                details: err.to_string(),
            })?;
    for (key, item) in rendered_doc.as_table().iter() {
        if MANUALLY_OWNED.contains(&key) {
            continue;
        }
        if item.is_table() || item.is_array_of_tables() {
            document.insert(key, item.clone());
        }
    }
    Ok(())
}

fn identity_section_name(document: &DocumentMut) -> &'static str {
    if document.get(IDENTITY_SECTION_ALIAS).is_some() && document.get(IDENTITY_SECTION).is_none() {
        IDENTITY_SECTION_ALIAS
    } else {
        IDENTITY_SECTION
    }
}

fn other_identity_section_name(section: &'static str) -> &'static str {
    if section == IDENTITY_SECTION {
        IDENTITY_SECTION_ALIAS
    } else {
        IDENTITY_SECTION
    }
}

fn set_string(table: &mut Table, key: &str, new_value: &str) {
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(existing) => replace_value(existing, Value::from(new_value)),
        None => {
            table[key] = value(new_value);
        }
    }
}

fn set_string_optional(table: &mut Table, key: &str, value: Option<&str>) {
    match value {
        Some(value) => set_string(table, key, value),
        None => {
            table.remove(key);
        }
    }
}

/// Patch a `Vec<String>` table entry: empty Vec → remove key (mirrors
/// the `serde::skip_serializing_if = "Vec::is_empty"` annotation), non-
/// empty → write the array. Used for `bootstrap_https_urls` etc.
fn set_string_array(table: &mut Table, key: &str, values: &[String]) {
    if values.is_empty() {
        table.remove(key);
        return;
    }
    let mut array = toml_edit::Array::new();
    for v in values {
        array.push(v.as_str());
    }
    table[key] = value(array);
}

/// Write a boolean, or remove the key when it is `false`.
///
/// Removal rather than `= false` because these keys are
/// `skip_serializing_if = "is_false"`: a file that never mentions them and a
/// file that says `false` mean the same thing to the loader, and the shorter
/// one does not look like somebody's decision.
/// Write a value that is ALREADY TOML — a quoted word, or an array.
///
/// `meeting_points` is either, and rendering it through `set_string` would
/// quote the array into a string the loader then refuses.
fn set_raw(table: &mut Table, key: &str, toml_value: &str) {
    match toml_value.parse::<Value>() {
        Ok(parsed) => match table.get_mut(key).and_then(Item::as_value_mut) {
            Some(existing) => replace_value(existing, parsed),
            None => {
                table[key] = Item::Value(parsed);
            }
        },
        // Unparseable is a bug in the caller, not something to write half of.
        Err(_) => {
            table.remove(key);
        }
    }
}

fn set_bool(table: &mut Table, key: &str, new_value: bool) {
    if !new_value {
        table.remove(key);
        return;
    }
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(existing) => replace_value(existing, Value::from(true)),
        None => {
            table[key] = value(true);
        }
    }
}

fn set_integer(table: &mut Table, key: &str, new_value: Option<i64>) {
    match new_value {
        Some(new_value) => match table.get_mut(key).and_then(Item::as_value_mut) {
            Some(existing) => replace_value(existing, Value::from(new_value)),
            None => {
                table[key] = value(new_value);
            }
        },
        None => {
            table.remove(key);
        }
    }
}

fn set_transport(document: &mut DocumentMut, transport: &crate::TransportConfig) -> Result<()> {
    // Rotation is **always** emitted (see `TransportConfig::rotation`
    // doc) — its anti-DPI semantics matter enough that operators should
    // discover it by reading their config file even when it's at default.
    // So we don't take the "skip the whole section if default" shortcut
    // anymore — only skip the optional sub-tables (`tls_client`).
    if !document.get("transport").is_some_and(Item::is_table) {
        document["transport"] = Item::Table(Table::new());
    }
    let transport_table =
        document["transport"]
            .as_table_mut()
            .ok_or(ConfigError::TomlSectionNotTable {
                section: "transport",
            })?;

    set_tls_client_table(transport_table, &transport.tls_client)?;
    set_rotation_table(transport_table, &transport.rotation)?;
    set_tls_fingerprint_table(transport_table, &transport.tls_fingerprint)?;
    // Prune sub-tables that are not part of the current schema (e.g.
    // legacy `quic_client` / `websocket` left over from older configs
    // someone copied and updated incrementally).  Pre-Q.7 the entire
    // `[transport]` section was removed-and-rebuilt in the default
    // case, which incidentally cleaned these up; now that we always
    // emit `[transport.rotation]`, we have to do the pruning explicitly.
    //
    // `tls_fingerprint` MUST be in this list: it is an always-serialised,
    // runtime-consumed anti-censorship control. Before it was added here the
    // pruner deleted a `pinned` profile on every save, silently reverting the
    // node to the default `rotate` policy (operator DPI-evasion downgrade).
    const KNOWN_SUB_TABLES: &[&str] = &["rotation", "tls_client", "tls_fingerprint"];
    let stale: Vec<String> = transport_table
        .iter()
        .filter_map(|(k, v)| {
            if v.is_table() && !KNOWN_SUB_TABLES.contains(&k) {
                Some(k.to_string())
            } else {
                None
            }
        })
        .collect();
    for k in stale {
        transport_table.remove(&k);
    }
    Ok(())
}

/// Always emit `[transport.rotation]` with the current `min`/`max`
/// pair, EVEN when it matches the baked-in default.  Rationale: see
/// `set_transport` — discoverability of the anti-DPI knob beats keeping
/// the file minimal.
fn set_rotation_table(table: &mut Table, rotation: &crate::TransportRotationConfig) -> Result<()> {
    if !table.get("rotation").is_some_and(Item::is_table) {
        table["rotation"] = Item::Table(Table::new());
    }
    let rotation_table =
        table["rotation"]
            .as_table_mut()
            .ok_or(ConfigError::TomlSectionNotTable {
                section: "transport.rotation",
            })?;
    rotation_table.insert(
        "min_lifetime_secs",
        Item::Value(Value::from(rotation.min_lifetime_secs)),
    );
    rotation_table.insert(
        "max_lifetime_secs",
        Item::Value(Value::from(rotation.max_lifetime_secs)),
    );
    Ok(())
}

/// Always emit `[transport.tls_fingerprint]` with the current policy, EVEN
/// when it matches the baked-in default.  Rationale mirrors
/// `set_rotation_table`: discoverability of the censor-evasion knob beats
/// keeping the file minimal, and the struct doc marks it "Always serialised".
fn set_tls_fingerprint_table(table: &mut Table, fp: &crate::TlsFingerprintConfig) -> Result<()> {
    if !table.get("tls_fingerprint").is_some_and(Item::is_table) {
        table["tls_fingerprint"] = Item::Table(Table::new());
    }
    let fp_table =
        table["tls_fingerprint"]
            .as_table_mut()
            .ok_or(ConfigError::TomlSectionNotTable {
                section: "transport.tls_fingerprint",
            })?;
    fp_table.insert("mode", Item::Value(Value::from(fp.mode.as_str())));
    fp_table.insert("profile", Item::Value(Value::from(fp.profile.as_str())));
    set_string_array(fp_table, "rotation", &fp.rotation);
    fp_table.insert("sticky", Item::Value(Value::from(fp.sticky)));
    Ok(())
}

fn set_tls_client_table(table: &mut Table, tls_client: &crate::TlsClientConfig) -> Result<()> {
    if tls_client.is_default() {
        table.remove("tls_client");
        return Ok(());
    }
    if !table.get("tls_client").is_some_and(Item::is_table) {
        table["tls_client"] = Item::Table(Table::new());
    }
    let tls_client_table =
        table["tls_client"]
            .as_table_mut()
            .ok_or(ConfigError::TomlSectionNotTable {
                section: "transport",
            })?;
    set_integer(
        tls_client_table,
        "connect_timeout_ms",
        checked_integer(
            "transport.tls_client.connect_timeout_ms",
            tls_client.connect_timeout_ms,
            u128::from,
        )?,
    );
    if tls_client_table.is_empty() {
        table.remove("tls_client");
    }
    Ok(())
}

fn set_ipc(document: &mut DocumentMut, ipc: &crate::IpcConfig) -> Result<()> {
    if ipc.is_default() {
        document.remove("ipc");
        return Ok(());
    }
    if !document.get("ipc").is_some_and(Item::is_table) {
        document["ipc"] = Item::Table(Table::new());
    }
    let ipc_table = document["ipc"]
        .as_table_mut()
        .ok_or(ConfigError::TomlSectionNotTable { section: "ipc" })?;
    match ipc_table.get_mut("enabled").and_then(Item::as_value_mut) {
        Some(existing) => replace_value(existing, Value::from(ipc.enabled)),
        None => {
            ipc_table["enabled"] = value(ipc.enabled);
        }
    }
    set_string_optional(ipc_table, "socket_uri", ipc.socket_uri.as_deref());
    set_string_optional(
        ipc_table,
        "app_socket_dir",
        ipc.app_socket_dir.as_deref().and_then(|p| p.to_str()),
    );
    Ok(())
}

fn set_peers(document: &mut DocumentMut, peers: &[crate::PeerConfig]) {
    // Render via serde so EVERY `PeerConfig` field is preserved on save. The
    // previous hand-maintained inline-table writer silently dropped `algo`
    // (audit cycle-9 CRIT-2) — a Falcon/hybrid peer reloaded as ed25519, failing
    // key-length/identity validation and becoming unreachable. The same
    // field-drift class previously dropped advertise/relay. Mirroring
    // `set_bootstrap_peers`'s serde render makes field coverage structural: a
    // new model field can no longer be forgotten here.
    document.remove("peers");
    if peers.is_empty() {
        return;
    }
    #[derive(serde::Serialize)]
    struct Wrapper<'a> {
        peers: &'a [crate::PeerConfig],
    }
    let rendered = toml::to_string_pretty(&Wrapper { peers }).unwrap_or_default();
    let sub: DocumentMut = rendered.parse().unwrap_or_default();
    if let Some(item) = sub.get("peers") {
        document["peers"] = item.clone();
    }
}

fn set_listens(document: &mut DocumentMut, listens: &[crate::ListenConfig]) {
    // Render via serde so EVERY `ListenConfig` field is preserved on save. The
    // previous hand-maintained inline-table writer dropped `visibility`,
    // `psk_file`, `allowlist_node_ids`, `group_label`, `ephemeral` and
    // `on_demand` (audit cycle-9 CRIT-1) — any save over an existing config
    // (incl. daemon-initiated peer-nonce persistence) silently turned a
    // stealth/hidden/trusted listener PUBLIC on the next load, binding the port
    // and announcing it in PEX/DHT (defeating PoW-gated rendezvous) and dropping
    // the allowlist accept-gate. The same drift earlier dropped advertise/relay.
    // Serde render makes field coverage structural — see `set_peers`.
    document.remove("listen");
    if listens.is_empty() {
        return;
    }
    #[derive(serde::Serialize)]
    struct Wrapper<'a> {
        listen: &'a [crate::ListenConfig],
    }
    let rendered = toml::to_string_pretty(&Wrapper { listen: listens }).unwrap_or_default();
    let sub: DocumentMut = rendered.parse().unwrap_or_default();
    if let Some(item) = sub.get("listen") {
        document["listen"] = item.clone();
    }
}

fn set_bootstrap_peers(document: &mut DocumentMut, peers: &[crate::BootstrapPeer]) {
    // Remove any existing [[bootstrap_peers]] array-of-tables.
    document.remove("bootstrap_peers");
    if peers.is_empty() {
        return;
    }
    // Serialize as an array-of-tables using toml::to_string_pretty on a
    // wrapper struct, then splice the resulting TOML into the document.
    // Because toml_edit has no ergonomic array-of-tables builder, we render
    // the bootstrap_peers sub-document and merge it in.
    #[derive(serde::Serialize)]
    struct Wrapper<'a> {
        bootstrap_peers: &'a [crate::BootstrapPeer],
    }
    let rendered = toml::to_string_pretty(&Wrapper {
        bootstrap_peers: peers,
    })
    .unwrap_or_default();
    let sub: DocumentMut = rendered.parse().unwrap_or_default();
    if let Some(item) = sub.get("bootstrap_peers") {
        document["bootstrap_peers"] = item.clone();
    }
}

fn set_metrics(document: &mut DocumentMut, metrics: Option<&crate::MetricsConfig>) {
    match metrics {
        Some(metrics) => {
            if !document.get("metrics").is_some_and(Item::is_table) {
                document["metrics"] = Item::Table(Table::new());
            }
            if let Some(metrics_table) = document["metrics"].as_table_mut() {
                set_string(metrics_table, "listen", &metrics.listen);
                set_string_optional(metrics_table, "path", metrics.path.as_deref());
                set_string_optional(metrics_table, "auth_token", metrics.auth_token.as_deref());
                if metrics.allow_unauthenticated_remote_metrics {
                    metrics_table["allow_unauthenticated_remote_metrics"] = value(true);
                } else {
                    metrics_table.remove("allow_unauthenticated_remote_metrics");
                }
            }
        }
        None => {
            document.remove("metrics");
        }
    }
}

fn checked_integer<T>(
    key: &'static str,
    value: Option<T>,
    to_u128: impl Fn(T) -> u128,
) -> Result<Option<i64>>
where
    T: TryInto<i64> + Copy,
{
    value
        .map(|value| {
            value
                .try_into()
                .map_err(|_| ConfigError::TomlIntegerOutOfRange {
                    key,
                    value: to_u128(value),
                })
        })
        .transpose()
}

fn replace_value(existing: &mut Value, mut replacement: Value) {
    std::mem::swap(existing.decor_mut(), replacement.decor_mut());
    *existing = replacement;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_without_removing_comments() {
        let mut document = "[global]\n# for test\nruntime_flavor = \"multi_thread\"\n"
            .parse::<DocumentMut>()
            .unwrap();

        let mut config = Config::default();
        config.global.runtime_flavor = "current_thread".parse().unwrap();

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("# for test"));
        assert!(rendered.contains("runtime_flavor = \"current_thread\""));
    }

    #[test]
    fn save_preserves_non_owned_section_mutations() {
        // diff-audit M11: sections the manual patcher does not own (mesh,
        // mailbox, anonymity, dht, …) must still be written from the in-memory
        // config, not silently dropped. Start from a file with NO [anonymity],
        // mutate it, save, reload, and assert the change survived on disk.
        let start = "[global]\n# keep me\nruntime_flavor = \"multi_thread\"\n";
        let mut config: Config = load_config(start).unwrap();
        config.anonymity.onion_service = true;
        config.mailbox.require_capability_token = true;

        let saved = save_existing(start, &config).unwrap();
        assert!(
            saved.contains("# keep me"),
            "owned-section comments preserved"
        );
        assert!(saved.contains("[anonymity]"), "un-owned section written");

        let reloaded = load_config(&saved).unwrap();
        assert!(
            reloaded.anonymity.onion_service,
            "anonymity mutation must survive save (was the M11 data loss)"
        );
        assert!(
            reloaded.mailbox.require_capability_token,
            "mailbox mutation must survive save"
        );
    }

    #[test]
    fn adds_identity_section_when_missing() {
        let mut document = "[global]\nruntime_flavor = \"multi_thread\"\n"
            .parse::<DocumentMut>()
            .unwrap();

        let config = Config {
            identity: Some(crate::IdentityConfig {
                algo: crate::SignatureAlgorithm::Ed25519,
                role: Default::default(),
                public_key: "pub".to_owned(),
                private_key: "priv".to_owned(),
                nonce: "AAAAAA==".to_owned(),
                node_id: None,
                key_passphrase: None,
                key_passphrase_file: None,
                key_passphrase_prompt: false,
                lazy_mining: true,
                max_lazy_difficulty: 64,
            }),
            ..Config::default()
        };

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("[Identity]"));
        assert!(rendered.contains("algo = \"ed25519\""));
        assert!(rendered.contains("public_key = \"pub\""));
    }

    #[test]
    fn updates_existing_lowercase_identity_without_creating_uppercase_duplicate() {
        let mut document =
            "[global]\nruntime_flavor = \"multi_thread\"\n\n[identity]\nnonce = \"AAAAAA==\"\n"
                .parse::<DocumentMut>()
                .unwrap();

        let config = Config {
            identity: Some(crate::IdentityConfig {
                algo: crate::SignatureAlgorithm::Ed25519,
                role: Default::default(),
                public_key: "pub".to_owned(),
                private_key: "priv".to_owned(),
                nonce: "AQAAAA==".to_owned(),
                node_id: None,
                key_passphrase: None,
                key_passphrase_file: None,
                key_passphrase_prompt: false,
                lazy_mining: true,
                max_lazy_difficulty: 64,
            }),
            ..Config::default()
        };

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("[identity]"));
        assert!(!rendered.contains("[Identity]"));
        assert!(rendered.contains("public_key = \"pub\""));
        assert!(rendered.contains("private_key = \"priv\""));
        assert!(rendered.contains("nonce = \"AQAAAA==\""));
    }

    #[test]
    fn removing_identity_drops_uppercase_and_lowercase_sections() {
        let mut document = "[global]\nruntime_flavor = \"multi_thread\"\n\n[Identity]\npublic_key = \"upper\"\n\n[identity]\npublic_key = \"lower\"\n"
            .parse::<DocumentMut>()
            .unwrap();

        update_document(&mut document, &Config::default()).unwrap();

        let rendered = document.to_string();
        assert!(!rendered.contains("[Identity]"));
        assert!(!rendered.contains("[identity]"));
    }

    #[test]
    fn thread_keep_alive_ms_overflow_returns_error_without_removing_existing_key() {
        let mut document =
            "[global]\nthread_keep_alive_ms = 42\nruntime_flavor = \"multi_thread\"\n"
                .parse::<DocumentMut>()
                .unwrap();
        let mut config = Config::default();
        config.global.thread_keep_alive_ms = Some(u64::MAX);

        let err = update_document(&mut document, &config).unwrap_err();

        assert!(matches!(
            err,
            ConfigError::TomlIntegerOutOfRange {
                key: "global.thread_keep_alive_ms",
                value,
            } if value == u128::from(u64::MAX)
        ));
        assert!(document.to_string().contains("thread_keep_alive_ms = 42"));
    }

    #[test]
    fn thread_stack_size_overflow_returns_error_without_removing_existing_key() {
        let mut document = "[global]\nthread_stack_size = 64\nruntime_flavor = \"multi_thread\"\n"
            .parse::<DocumentMut>()
            .unwrap();
        let mut config = Config::default();
        config.global.thread_stack_size = Some(usize::MAX);

        let err = update_document(&mut document, &config).unwrap_err();

        assert!(matches!(
            err,
            ConfigError::TomlIntegerOutOfRange {
                key: "global.thread_stack_size",
                value,
            } if value == (usize::MAX as u128)
        ));
        assert!(document.to_string().contains("thread_stack_size = 64"));
    }

    #[test]
    fn adds_node_sections_when_missing() {
        let mut document = "[global]\nruntime_flavor = \"multi_thread\"\n"
            .parse::<DocumentMut>()
            .unwrap();
        let mut config = Config::default();
        config.global.admin_socket = Some("unix:///tmp/veil.sock".to_owned());
        config.global.logs = crate::LogsConfig::File;
        config.global.log_file = Some("/tmp/veil.log".to_owned());
        config.peers.push(crate::PeerConfig {
            peer_id: crate::PeerId::new(1),
            public_key: "pub".to_owned(),
            nonce: "AAAAAA==".to_owned(),
            transport: "tcp://127.0.0.1:9000".to_owned(),
            algo: Default::default(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            alt_uri: None,
        });
        config.listen.push(crate::ListenConfig {
            id: crate::ListenId::new(2),
            transport: "tcp://127.0.0.1:9001".to_owned(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            advertise: None,
            relay: None,
            ..Default::default()
        });
        config.metrics = Some(crate::MetricsConfig {
            listen: "tcp://127.0.0.1:9100".to_owned(),
            path: Some("/metrics".to_owned()),
            auth_token: None,
            allow_unauthenticated_remote_metrics: false,
        });

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("admin_socket = \"unix:///tmp/veil.sock\""));
        assert!(rendered.contains("logs = \"file\""));
        assert!(rendered.contains("[metrics]"));
        // peers/listen now render as array-of-tables via serde (cycle-9 CRIT-1/2
        // field-preservation fix) rather than inline `peers = [{...}]`.
        assert!(rendered.contains("[[peers]]"), "rendered: {rendered}");
        assert!(rendered.contains("[[listen]]"), "rendered: {rendered}");
        // Round-trips with all fields intact.
        let reloaded = load_config(&rendered).expect("re-parses");
        assert_eq!(reloaded.peers.len(), 1);
        assert_eq!(reloaded.listen.len(), 1);
    }

    #[test]
    fn cycle9_listen_and_peer_save_preserves_all_fields() {
        // audit cycle-9 CRIT-1/CRIT-2: a save over an EXISTING config (incl. a
        // daemon-initiated peer-nonce persist) must not drop listener
        // visibility/allowlist/psk/group/ephemeral/on_demand (silent
        // stealth→public downgrade) or peer `algo` (Falcon→ed25519 downgrade).
        // This also re-parses the patched output, catching any array-of-tables
        // placement corruption from the serde-render path.
        let existing = "[global]\nruntime_flavor = \"multi_thread\"\n\
             listen = [{ id = \"2\", transport = \"tcp://127.0.0.1:9001\" }]\n\
             [identity]\nnonce = \"AAAAAA==\"\n";
        let mut document = existing.parse::<DocumentMut>().unwrap();

        let mut config = Config::default();
        config.listen.push(crate::ListenConfig {
            id: crate::ListenId::new(2),
            transport: "tcp://127.0.0.1:9001".to_owned(),
            visibility: crate::Visibility::Stealth,
            group_label: Some("friends".to_owned()),
            psk_file: Some(std::path::PathBuf::from("/etc/veil/psk")),
            allowlist_node_ids: vec!["aa".to_owned(), "bb".to_owned()],
            ..Default::default()
        });
        config.peers.push(crate::PeerConfig {
            peer_id: crate::PeerId::new(1),
            public_key: "pub".to_owned(),
            nonce: "AAAAAA==".to_owned(),
            transport: "tcp://127.0.0.1:9000".to_owned(),
            algo: crate::SignatureAlgorithm::Falcon512,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            alt_uri: None,
        });

        update_document(&mut document, &config).unwrap();
        let rendered = document.to_string();

        // Re-parse the patched TOML (fails if array-of-tables placement broke it).
        let reloaded = load_config(&rendered).expect("patched config must re-parse");
        let l = &reloaded.listen[0];
        assert_eq!(
            l.visibility,
            crate::Visibility::Stealth,
            "visibility must survive save (CRIT-1)"
        );
        assert_eq!(l.allowlist_node_ids, vec!["aa".to_owned(), "bb".to_owned()]);
        assert_eq!(l.group_label.as_deref(), Some("friends"));
        assert_eq!(
            l.psk_file.as_deref(),
            Some(std::path::Path::new("/etc/veil/psk"))
        );
        assert_eq!(
            reloaded.peers[0].algo,
            crate::SignatureAlgorithm::Falcon512,
            "peer algo must survive save (CRIT-2)"
        );
    }

    #[test]
    fn adds_ipc_section_when_enabled() {
        let mut document = "[global]\nruntime_flavor = \"multi_thread\"\n"
            .parse::<DocumentMut>()
            .unwrap();

        let config = Config {
            ipc: crate::IpcConfig {
                enabled: true,
                ..Default::default()
            },
            ..Config::default()
        };

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(rendered.contains("[ipc]"), "rendered: {rendered}");
        assert!(rendered.contains("enabled = true"), "rendered: {rendered}");
    }

    #[test]
    fn removes_ipc_section_when_disabled() {
        let mut document = "[global]\nruntime_flavor = \"multi_thread\"\n\n[ipc]\nenabled = true\n"
            .parse::<DocumentMut>()
            .unwrap();

        update_document(&mut document, &Config::default()).unwrap();

        let rendered = document.to_string();
        assert!(!rendered.contains("[ipc]"), "rendered: {rendered}");
    }

    #[test]
    fn removes_default_transport_sections() {
        let mut document = "[transport]\n[transport.tls_client]\nbrowser_profile = \"chrome_like\"\n[transport.quic_client]\nbackend = \"native_quinn\"\n[transport.websocket]\n"
            .parse::<DocumentMut>()
            .unwrap();

        update_document(&mut document, &Config::default()).unwrap();

        let rendered = document.to_string();
        // [transport] and [transport.rotation] are now ALWAYS emitted
        // (rotation is a discoverable anti-DPI knob — see set_transport).
        // Other default sub-tables still get removed.
        assert!(rendered.contains("[transport.rotation]"));
        assert!(!rendered.contains("[transport.tls_client]"));
        assert!(!rendered.contains("[transport.quic_client]"));
        assert!(!rendered.contains("[transport.websocket]"));
        assert!(!rendered.contains("browser_profile"));
    }

    #[test]
    fn rotation_section_always_emitted_with_defaults() {
        // Fresh config (no existing [transport] in document) must
        // still get a [transport.rotation] section with default values.
        let mut document = DocumentMut::new();
        update_document(&mut document, &Config::default()).unwrap();
        let rendered = document.to_string();
        assert!(
            rendered.contains("[transport.rotation]"),
            "rotation section must always appear, got: {rendered}"
        );
        assert!(rendered.contains("min_lifetime_secs = 1800"));
        assert!(rendered.contains("max_lifetime_secs = 3600"));
    }

    #[test]
    fn rotation_section_reflects_custom_values() {
        let mut config = Config::default();
        config.transport.rotation.min_lifetime_secs = 600;
        config.transport.rotation.max_lifetime_secs = 1_200;
        let mut document = DocumentMut::new();
        update_document(&mut document, &config).unwrap();
        let rendered = document.to_string();
        assert!(rendered.contains("min_lifetime_secs = 600"));
        assert!(rendered.contains("max_lifetime_secs = 1200"));
    }

    #[test]
    fn rotation_section_emits_minus_one_disable_sentinel() {
        let mut config = Config::default();
        config.transport.rotation.min_lifetime_secs = -1;
        config.transport.rotation.max_lifetime_secs = -1;
        let mut document = DocumentMut::new();
        update_document(&mut document, &config).unwrap();
        let rendered = document.to_string();
        assert!(rendered.contains("min_lifetime_secs = -1"));
        assert!(rendered.contains("max_lifetime_secs = -1"));
    }

    #[test]
    fn tls_fingerprint_pinned_survives_save() {
        // Regression: the [transport.*] pruner used to delete the live,
        // runtime-consumed `tls_fingerprint` section on every save, silently
        // reverting a pinned anti-DPI profile to the default `rotate` policy.
        let mut document =
            "[transport]\n[transport.tls_fingerprint]\nmode = \"pinned\"\nprofile = \"firefox\"\n"
                .parse::<DocumentMut>()
                .unwrap();
        let mut config = Config::default();
        config.transport.tls_fingerprint.mode = "pinned".to_owned();
        config.transport.tls_fingerprint.profile = "firefox".to_owned();

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(
            rendered.contains("[transport.tls_fingerprint]"),
            "tls_fingerprint section must survive a save, got: {rendered}"
        );
        assert!(rendered.contains("mode = \"pinned\""));
        assert!(rendered.contains("profile = \"firefox\""));
    }

    #[test]
    fn rendezvous_key_survives_save_and_is_removed_on_reset() {
        let mut document = DocumentMut::new();
        let mut config = Config::default();
        config.rendezvous.name = Some("lab-2026".into());
        config.rendezvous.key = "local-rendezvous-key".into();
        config.rendezvous.legacy = false;
        update_document(&mut document, &config).unwrap();
        assert_eq!(
            crate::parse_toml_str(&document.to_string())
                .unwrap()
                .rendezvous,
            config.rendezvous,
        );
        config.rendezvous = Default::default();
        update_document(&mut document, &config).unwrap();
        assert!(!document.to_string().contains("local-rendezvous-key"));
        assert_eq!(
            crate::parse_toml_str(&document.to_string())
                .unwrap()
                .rendezvous,
            config.rendezvous,
        );
    }

    #[test]
    fn builtin_seed_policy_survives_save() {
        // `[global]` is MANUALLY_OWNED, so the serde render is not spliced
        // over it: a field nobody patches into `set_global` is silently
        // dropped the first time anything re-saves the config. For this field
        // that would revert an operator who chose `always` back to `auto` —
        // switching the builtin seeds back off behind their alternative entry
        // points, which is the exact failure the knob exists to prevent.
        let mut document = DocumentMut::new();
        let mut config = Config::default();
        config.global.builtin_seed_policy = crate::BuiltinSeedPolicy::Always;

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(
            rendered.contains("builtin_seed_policy = \"always\""),
            "builtin_seed_policy must survive a save, got: {rendered}"
        );
        let back: Config = toml::from_str(&rendered).unwrap();
        assert_eq!(
            back.global.builtin_seed_policy,
            crate::BuiltinSeedPolicy::Always
        );
    }

    #[test]
    fn mlkem_rotation_secs_survives_save() {
        // Same MANUALLY_OWNED trap as above, with a worse failure: an operator
        // who disabled rotation (0) or lengthened it would find the value
        // reverted to the default on the next save, and the node would start
        // replacing its published mailbox key on a schedule they had opted out
        // of. Silent, and only visible as mail that stops opening.
        let mut document = DocumentMut::new();
        let mut config = Config::default();
        config.global.mlkem_rotation_secs = 0;

        update_document(&mut document, &config).unwrap();

        let rendered = document.to_string();
        assert!(
            rendered.contains("mlkem_rotation_secs = 0"),
            "mlkem_rotation_secs must survive a save, got: {rendered}"
        );
        let back: Config = toml::from_str(&rendered).unwrap();
        assert_eq!(back.global.mlkem_rotation_secs, 0);
    }

    #[test]
    fn mlkem_rotation_secs_defaults_when_absent() {
        // An existing on-disk config predates the field. It must come back as
        // the default rather than 0, or upgrading a node would silently leave
        // rotation off on exactly the nodes that never opted out of it.
        let config: Config = toml::from_str("[global]\n").unwrap();
        assert_eq!(config.global.mlkem_rotation_secs, 8 * 24 * 3600);
        assert!(
            config.global.mlkem_rotation_secs >= veil_e2e::MLKEM_SEED_MIN_OVERLAP_SECS,
            "the default must clear the overlap floor it will be checked against"
        );
    }

    #[test]
    fn builtin_seed_policy_defaults_to_auto_when_absent() {
        // Absent from an existing on-disk config → the historical either/or,
        // so upgrading a binary never changes who a node dials.
        let config: Config = toml::from_str("[global]\n").unwrap();
        assert_eq!(
            config.global.builtin_seed_policy,
            crate::BuiltinSeedPolicy::Auto
        );
    }

    #[test]
    fn tls_fingerprint_section_always_emitted_with_defaults() {
        let mut document = DocumentMut::new();
        update_document(&mut document, &Config::default()).unwrap();
        let rendered = document.to_string();
        assert!(
            rendered.contains("[transport.tls_fingerprint]"),
            "tls_fingerprint section must always appear, got: {rendered}"
        );
        assert!(rendered.contains("mode = \"rotate\""));
    }
}

#[cfg(test)]
mod every_settable_key_survives_a_save {
    use crate::keys::ConfigKey;
    use crate::{Config, access, load_config, save_config};

    /// A value worth writing for each key, or `None` for the keys this guard
    /// cannot exercise.
    ///
    /// The match is exhaustive on purpose: a key added to `ConfigKey` without a
    /// line here does not compile, so nobody can add one and quietly leave it
    /// untested. `None` is for `[identity]`, whose fields the patcher writes
    /// from a different branch and which a half-filled identity would make the
    /// loader reject.
    /// A distinct number and a value worth writing, for each key.
    ///
    /// One exhaustive match doing both jobs on purpose. A key added to
    /// `ConfigKey` without a line here does not compile, and the ordinal makes
    /// the list below provably complete -- an earlier version had only the
    /// sample, so `global.mainline_discovery` got a sample, never reached the
    /// list, and was never exercised. `None` is for `[identity]`, whose fields
    /// the patcher writes from a different branch and which a half-filled
    /// identity would make the loader reject.
    fn ordinal_and_sample(key: ConfigKey) -> (usize, Option<&'static str>) {
        match key {
            ConfigKey::GlobalRuntimeFlavor => (0, Some("current_thread")),
            ConfigKey::GlobalWorkerThreads => (1, Some("7")),
            ConfigKey::GlobalMaxBlockingThreads => (2, Some("9")),
            ConfigKey::GlobalThreadKeepAliveMs => (3, Some("1234")),
            ConfigKey::GlobalThreadName => (4, Some("weaver")),
            ConfigKey::GlobalThreadStackSize => (5, Some("262144")),
            ConfigKey::GlobalAdminSocket => (6, Some("unix:///tmp/a.sock")),
            ConfigKey::GlobalLogs => (7, Some("file")),
            ConfigKey::GlobalLogFile => (8, Some("/tmp/veil.log")),
            ConfigKey::GlobalBootstrap => (9, Some("true")),
            ConfigKey::GlobalMeetingPoints => (10, Some("dht_bit_torrent")),
            ConfigKey::GlobalMeetingPolicy => (11, Some("always")),
            ConfigKey::GlobalMeetingMinPeers => (12, Some("7")),
            ConfigKey::IpcEnabled => (13, Some("true")),
            ConfigKey::IpcSocketUri => (14, Some("unix:///tmp/b.sock")),
            ConfigKey::IpcAppSocketDir => (15, Some("/tmp/apps")),
            ConfigKey::GlobalAnnounceSchedule => (28, Some("01:00-09:00")),
            ConfigKey::GlobalMainlineSeeds => (30, Some("192.0.2.1:6881,[2001:db8::1]:6881")),
            ConfigKey::GlobalRememberedPeers => (29, Some("obfs4-tcp://198.51.100.7:5555")),
            ConfigKey::IdentityAlgo => (16, None),
            ConfigKey::IdentityRole => (17, None),
            ConfigKey::IdentityPublicKey => (18, None),
            ConfigKey::IdentityPrivateKey => (19, None),
            ConfigKey::IdentityNonce => (20, None),
            ConfigKey::IdentityNodeId => (21, None),
            ConfigKey::NatEnabled => (22, Some("false")),
            ConfigKey::NatPunchTimeoutMs => (23, Some("4321")),
            ConfigKey::NatRelayEnabled => (24, Some("true")),
            ConfigKey::NatUdpReflectors => (25, Some(r#"["1.2.3.4:1234"]"#)),
            ConfigKey::NatUdpReflectorBind => (26, Some("0.0.0.0:5678")),
            ConfigKey::TransportTlsClientConnectTimeoutMs => (27, Some("9876")),
        }
    }

    /// How many keys there are. Bump it when you add one.
    const KEY_COUNT: usize = 31;

    #[test]
    fn mainline_seed_limits_apply_to_both_cli_and_toml() {
        let mut config = Config::default();
        let key = "global.mainline_seeds";
        for invalid in [
            "localhost:9000",
            "192.0.2.1:0",
            "192.0.2.1:1,192.0.2.2:2,192.0.2.3:3,192.0.2.4:4",
        ] {
            assert!(access::set(&mut config, key, invalid).is_err());
            let items = invalid
                .split(',')
                .map(|s| format!(r#""{s}""#))
                .collect::<Vec<_>>()
                .join(",");
            assert!(
                crate::parse_toml_str(&format!("[global]\nmainline_seeds = [{items}]")).is_err()
            );
        }
        access::set(&mut config, key, "192.0.2.1:6881").unwrap();
        access::set(&mut config, key, "").unwrap();
        assert!(config.global.mainline_seeds.is_empty());
    }

    #[test]
    fn a_value_you_set_is_still_there_after_the_file_is_rewritten() {
        // `[global]` is MANUALLY_OWNED by the TOML patcher, which means a field
        // it does not name is DROPPED the next time anything saves. The file
        // says so, and it has bitten this repository before. It bit again with
        // `global.bootstrap` and `global.local_discovery`: `config set` printed
        // the path and reported success, and `config get` right afterwards said
        // `false`. Nothing failed; the value simply was not there.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");

        // The order is what makes this a guard. A config saved to a path that
        // does not exist yet is rendered whole by serde, and every field is in
        // it; the patcher is only reached when the file ALREADY exists, and a
        // key it does not name is one the patch never adds. That is the shape
        // of `config set`: load the operator's file, change one field in
        // memory, write it back through the patcher. So: write the file first,
        // THEN edit.
        save_config(&path, &Config::default()).expect("write the file first");
        let mut config = load_config(&path).expect("load the file we just wrote");
        let keys = [
            ConfigKey::GlobalRuntimeFlavor,
            ConfigKey::GlobalWorkerThreads,
            ConfigKey::GlobalMaxBlockingThreads,
            ConfigKey::GlobalThreadKeepAliveMs,
            ConfigKey::GlobalThreadName,
            ConfigKey::GlobalThreadStackSize,
            ConfigKey::GlobalAdminSocket,
            ConfigKey::GlobalLogs,
            ConfigKey::GlobalLogFile,
            ConfigKey::GlobalBootstrap,
            ConfigKey::GlobalMeetingPoints,
            ConfigKey::GlobalMeetingPolicy,
            ConfigKey::GlobalMeetingMinPeers,
            ConfigKey::IpcEnabled,
            ConfigKey::IpcSocketUri,
            ConfigKey::IpcAppSocketDir,
            ConfigKey::IdentityAlgo,
            ConfigKey::IdentityRole,
            ConfigKey::IdentityPublicKey,
            ConfigKey::IdentityPrivateKey,
            ConfigKey::IdentityNonce,
            ConfigKey::IdentityNodeId,
            ConfigKey::NatEnabled,
            ConfigKey::NatPunchTimeoutMs,
            ConfigKey::NatRelayEnabled,
            ConfigKey::NatUdpReflectors,
            ConfigKey::NatUdpReflectorBind,
            ConfigKey::TransportTlsClientConnectTimeoutMs,
            ConfigKey::GlobalAnnounceSchedule,
            ConfigKey::GlobalRememberedPeers,
            ConfigKey::GlobalMainlineSeeds,
        ];
        // The list is complete, or the loop below proves nothing about the
        // key somebody forgot to add to it.
        for i in 0..KEY_COUNT {
            assert!(
                keys.iter().any(|k| ordinal_and_sample(*k).0 == i),
                "key number {i} is missing from this test's list"
            );
        }
        assert_eq!(keys.len(), KEY_COUNT, "the list has a duplicate or a stray");

        let mut exercised = 0;
        for key in keys {
            let Some(value) = ordinal_and_sample(key).1 else {
                continue;
            };
            access::set(&mut config, key.as_str(), value)
                .unwrap_or_else(|e| panic!("set {} = {value}: {e}", key.as_str()));
            exercised += 1;
        }
        assert!(
            exercised >= 15,
            "only {exercised} keys were set; the guard is thin"
        );

        save_config(&path, &config).expect("save the edited config");
        let final_config = load_config(&path).expect("load it back");

        for key in keys {
            let Some(value) = ordinal_and_sample(key).1 else {
                continue;
            };
            let got = access::get(&final_config, key.as_str())
                .unwrap_or_else(|e| panic!("get {}: {e}", key.as_str()));
            assert_eq!(
                got,
                value,
                "`{}` was set to `{value}` and came back `{got}` after a save: \
                 the TOML patcher does not write this field",
                key.as_str()
            );
        }
    }
}
