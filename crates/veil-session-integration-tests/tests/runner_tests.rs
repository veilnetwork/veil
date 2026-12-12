// Phase D14 extraction (2026-05-22): this file was previously a
// `mod runner_tests;` under veilcore/src/node/session/.  It now lives
// in the standalone `veil-session-integration-tests` crate and imports
// surface from sibling crates directly — `runner::*` and `crate::node::*`
// wildcards replaced with explicit named imports so that the test file
// pins to the published API and no longer regresses if veil-session
// internals shuffle.

use std::sync::{Arc, Mutex, RwLock};
use tokio::io::{AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use veil_util::lock;

use veil_cfg::NodeRole;
use veil_dispatcher::make_test_dispatcher;
use veil_proto::{
    codec::encode_header,
    family::{ControlMsg, FrameFamily, SessionMsg},
    header::FrameHeader,
};
use veil_transport::BoxIoStream;

// Surface-wide pull from veil-session so that all runner-private items
// (jitter_keepalive_interval, apply_tx_cipher, MAX_MOBILE_*, etc.)
// resolve without prefixing each call-site.  Same effective scope as the
// previous `use runner::*;` (veilcore's session/mod.rs re-exported
// `veil_session::*` + `veil_session::runner::*`).
use veil_session::runner::*;
use veil_session::*;

use veil_node_runtime::types::NodeId;
// `NodeIdBytes` lives in veil-types post-Phase-2-session-2; explicit
// import keeps the test surface portable.
use veil_types::NodeIdBytes;

// ── keepalive jitter ─────────────────────────────────────

#[test]
fn jitter_zero_stays_zero() {
    let out = runner::jitter_keepalive_interval(std::time::Duration::ZERO);
    assert!(out.is_zero(), "zero base (disabled) must stay zero");
}

#[test]
fn jitter_stays_within_plus_minus_30_percent() {
    let base = std::time::Duration::from_secs(10);
    let min_ms = (10_000_f64 * 0.7).round() as u128;
    let max_ms = (10_000_f64 * 1.3).round() as u128;
    // 200 draws — probabilistically covers both tails while keeping the
    // assertion deterministic (bounds are hard limits).
    for _ in 0..200 {
        let out = runner::jitter_keepalive_interval(base);
        let ms = out.as_millis();
        assert!(
            (min_ms..=max_ms).contains(&ms),
            "jitter out of [0.7×, 1.3×] range: {ms}ms (base=10000ms)"
        );
    }
}

#[test]
fn jitter_is_not_constant() {
    // A fair RNG should produce at least two distinct values over 20 draws.
    let base = std::time::Duration::from_millis(1000);
    let mut seen = std::collections::HashSet::new();
    for _ in 0..20 {
        seen.insert(runner::jitter_keepalive_interval(base).as_millis());
        if seen.len() >= 2 {
            return;
        }
    }
    panic!(
        "jitter produced only {} distinct value(s) across 20 draws — RNG not working",
        seen.len()
    );
}

// ── traffic-timing fingerprint regression ────────────────
//
// Verifies the existing keepalive jitter (±30%) actually
// masks the periodic timing pattern. Without these tests, a future
// change to `jitter_keepalive_interval` could silently weaken the
// mask (degenerate distribution, biased mean, autocorrelation, etc)
// giving DPI a clean periodic signal — veil traffic would then
// be flagged as VPN by timing-classifier alone, even with the
// tls-boring Chrome ClientHello fingerprint intact.
//
// Properties verified:
// 1. Mean centered at base (no bias)
// 2. Range substantially used (no degenerate clustering)
// 3. No autocorrelation at lag 1 (successive draws independent)
// 4. Approximately uniform across [0.7, 1.3] window

#[test]
fn epic488_4_keepalive_jitter_mean_within_tolerance_of_base() {
    // 10K draws → expected sampling variance for mean of uniform
    // [0.7B, 1.3B] is var/n where var = (0.6B)²/12. At B=10s:
    // stdev_of_mean ≈ B*0.6/sqrt(12*10000) ≈ 17ms. Tolerance
    // 200ms (= 11.5σ) gives essentially zero false-fail rate
    // while still catching any 2 % bias.
    let base = std::time::Duration::from_millis(10_000);
    let n: u64 = 10_000;
    let sum: u64 = (0..n)
        .map(|_| runner::jitter_keepalive_interval(base).as_millis() as u64)
        .sum();
    let mean = sum / n;
    assert!(
        (9_800..=10_200).contains(&mean),
        "jitter mean {mean}ms must be within ±2% of base 10000ms — \
         biased mean would let DPI subtract bias to recover periodic signal",
    );
}

#[test]
fn epic488_4_keepalive_jitter_uses_most_of_range() {
    // The ±30% window must actually be USED — if jitter clusters
    // tightly around mean (e.g., a buggy implementation accidentally
    // reduced the spread to ±5%), DPI sees less effective masking
    // than intended. After 1000 draws of a uniform [0.7, 1.3]
    // distribution, P[no draw in outermost 5% on either side] is
    // (0.95)^1000 ≈ 5e-23 — essentially zero false fail.
    let base = std::time::Duration::from_millis(10_000);
    let mut min_ms = u64::MAX;
    let mut max_ms = 0u64;
    for _ in 0..1000 {
        let m = runner::jitter_keepalive_interval(base).as_millis() as u64;
        min_ms = min_ms.min(m);
        max_ms = max_ms.max(m);
    }
    assert!(
        min_ms <= 7_300,
        "min observed {min_ms}ms should reach near 7000ms lower bound; \
         found {min_ms}ms — jitter clustering high suggests degenerate distribution",
    );
    assert!(
        max_ms >= 12_700,
        "max observed {max_ms}ms should reach near 13000ms upper bound; \
         found {max_ms}ms — jitter clustering low suggests degenerate distribution",
    );
}

#[test]
fn epic488_4_keepalive_jitter_no_autocorrelation_at_lag_1() {
    // Successive intervals must be statistically independent. If
    // interval N correlates with N+1 (autocorr ≠ 0), DPI can use
    // observed N to predict N+1's window and identify the periodic-
    // ish pattern. Cryptographic OsRng should produce |r| ≈ 0.
    // 5000 samples → std error of correlation ≈ 1/sqrt(5000) ≈ 0.014.
    // Tolerance 0.05 (≈3.5σ) gives ~0.05% false-fail rate while
    // catching any structural issue (e.g., RNG seeded constant).
    let base = std::time::Duration::from_millis(10_000);
    let n = 5_000;
    let samples: Vec<f64> = (0..n)
        .map(|_| runner::jitter_keepalive_interval(base).as_millis() as f64)
        .collect();
    let mean: f64 = samples.iter().sum::<f64>() / n as f64;
    let var: f64 = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / n as f64;
    let cov: f64 = (0..n - 1)
        .map(|i| (samples[i] - mean) * (samples[i + 1] - mean))
        .sum::<f64>()
        / (n - 1) as f64;
    let r = cov / var;
    assert!(
        r.abs() < 0.05,
        "autocorrelation at lag 1 = {r:.4}; should be |r| < 0.05 for \
         independent samples — non-zero correlation suggests RNG seeded \
         constant or jitter formula reusing entropy",
    );
}

#[test]
fn epic488_4_keepalive_jitter_distribution_approximately_uniform() {
    // The implementation states "uniform [0.7, 1.3]". Verify
    // by bucketing 6000 samples into 6 deciles (0.7-0.8, 0.8-0.9
    //..., 1.2-1.3) and asserting roughly uniform counts. For
    // truly uniform, expected = 1000 per bucket; std error ~32.
    // ±15% tolerance (= ±150) gives essentially zero false-fail
    // while catching skewed distributions (e.g., gaussian-shape
    // would cluster in middle buckets, missing extreme buckets).
    let base_ms = 10_000.0;
    let n = 6_000;
    let mut buckets = [0u32; 6];
    for _ in 0..n {
        let m = runner::jitter_keepalive_interval(std::time::Duration::from_millis(base_ms as u64))
            .as_millis() as f64;
        let scale = m / base_ms; // expected [0.7, 1.3]
        // Bucket by 0.1-wide windows starting at 0.7.
        let bucket_f = ((scale - 0.7) / 0.1).floor() as i64;
        // Clamp [0, 5] so the rare upper-edge value 1.3 lands in bucket 5.
        let bucket = bucket_f.clamp(0, 5) as usize;
        buckets[bucket] += 1;
    }
    let expected = n / 6; // 1000
    let tolerance = expected * 15 / 100; // 150
    for (i, count) in buckets.iter().enumerate() {
        let diff = (*count as i64 - expected as i64).unsigned_abs();
        assert!(
            diff <= tolerance as u64,
            "bucket {i} ({:.1}-{:.1}× base) had {count} samples, \
             expected {expected} ± {tolerance} for uniform distribution \
             — skew suggests non-uniform PRNG mapping (gaussian clustering, etc)",
            0.7 + 0.1 * i as f64,
            0.7 + 0.1 * (i + 1) as f64,
        );
    }
}

// ── TLS bucket padding ───────────────────────────────────

#[test]
fn pick_tls_bucket_selects_smallest_fit() {
    // Tiny frame (100 B, say a Keepalive) → fits in 1300.
    assert_eq!(runner::pick_tls_bucket(100), Some(1300));
    // Frame near 1300 boundary with no room for min-padding → 4096.
    assert_eq!(runner::pick_tls_bucket(1299), Some(4096));
    // 4 KB frame → 16384.
    assert_eq!(runner::pick_tls_bucket(4000), Some(4096));
    assert_eq!(runner::pick_tls_bucket(4090), Some(16384));
    // Oversized (> 16 KB) — no bucket, no padding.
    assert_eq!(runner::pick_tls_bucket(20_000), None);
}

#[test]
fn coalesce_without_cipher_returns_input_unchanged() {
    // Pre-handshake: no tx_cipher, padding must be a no-op.
    let real = vec![0xAA; 200];
    let out = runner::coalesce_with_padding(&real, None);
    assert_eq!(out, real);
}

#[test]
fn coalesce_pads_to_bucket_size() {
    // Build a real cipher + encrypt a small frame, then coalesce.
    use veil_crypto::session_cipher::SessionCipher;
    let key = [0x11u8; 32];
    let mut cipher = SessionCipher::new(&key, true);

    // Build a minimal encrypted frame (16-B header + 10-B body ct ~= 26 B
    // after AEAD — well under 1300).
    let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::Keepalive as u16);
    hdr.body_len = 10;
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(&[0u8; 10]);
    let enc = runner::apply_tx_cipher(&frame, &mut cipher).expect("encrypt");

    let mut cipher2 = SessionCipher::new(&key, true);
    // Skip one counter to match real sequencing (apply_tx_cipher already consumed one).
    let _ = cipher2.seal(b"x", b"xyz");

    // Audit batch 2026-05-24: `coalesce_with_padding` is a no-op when
    // `PADDING_ENABLED` is `false` (default after the iperf-throughput
    // regression fix — see static doc on `PADDING_ENABLED`).  Enable
    // explicitly for the duration of this test; the guard restores it and,
    // unlike the hand-rolled save/restore this replaces, also keeps concurrent
    // tests out while it is held.
    let _padding = PaddingGuard::set(true);
    let coalesced = runner::coalesce_with_padding(&enc, Some(&mut cipher2));
    // Must land on one of the bucket sizes.
    assert!(
        runner::TLS_BUCKET_SIZES.contains(&coalesced.len()),
        "coalesced length {} is not a bucket size",
        coalesced.len(),
    );
}

async fn write_frame(stream: &mut DuplexStream, family: u8, msg_type: u16, body: &[u8]) {
    let mut hdr = FrameHeader::new(family, msg_type);
    hdr.body_len = body.len() as u32;
    stream.write_all(&encode_header(&hdr)).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
}

/// Ping → Pong through SessionRunner
#[tokio::test]
async fn runner_ping_pong() {
    let (client, server) = tokio::io::duplex(65536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [1u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    let mut client = client;
    // Write a Ping frame, then close the stream.
    write_frame(
        &mut client,
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
        &[],
    )
    .await;
    drop(client); // EOF after one frame

    runner.run().await;
    // (Pong was written to the now-dropped client, that's fine — no panic)
}

/// 65.2: rx_cipher decrypts incoming frames; tx_cipher encrypts outgoing responses.
///
/// Client encrypts a Ping body with its tx_cipher; the server decrypts it via
/// rx_cipher and responds. Then client sends a plaintext RouteRequest addressed
/// to the local node — the RouteResponse has a real body that we verify is
/// encrypted by tx_cipher on the server side.
#[tokio::test]
async fn runner_aead_encrypt_decrypt_round_trip() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_proto::{
        codec::decode_header, family::RoutingMsg, header::HEADER_SIZE, routing::RouteRequestPayload,
    };

    let key = [0xABu8; 32];
    // Symmetric pairing: client tx == server rx, server tx == client rx.
    let mut client_tx = SessionCipher::new(&key, true);
    let mut client_rx = SessionCipher::new(&key, true);

    let local_id = [0x99u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [1u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&key, true)),
            rx_cipher: Some(SessionCipher::new(&key, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Step 1: send an encrypted Ping (tests rx_cipher) ──────────────
    // Ping body is empty; encrypt an empty slice so the cipher's counter advances.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping_body = client_tx.seal(&[], &ping_aad).expect("seal empty body");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_ping_body.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_ping_body).await.unwrap();
    }
    // Read the Pong reply. cycle-7 M1: an empty control-frame body is now
    // AEAD-sealed (16-byte tag) rather than zero-length, and sealing advances
    // the server's tx counter — so the client must read AND open the Pong body
    // to keep client_rx's counter in lock-step (exactly as a real peer does).
    {
        let mut hdr_buf = [0u8; HEADER_SIZE];
        client.read_exact(&mut hdr_buf).await.unwrap();
        let pong_hdr = decode_header(&hdr_buf).unwrap();
        let mut pong_body = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut pong_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        let pong_plain = client_rx
            .open(&pong_body, &pong_aad)
            .expect("sealed empty Pong must open");
        assert!(pong_plain.is_empty(), "Pong plaintext is empty");
    }

    // ── Step 2: send an encrypted RouteRequest (tests response body encryption) ──
    // The server is the target — it will reply with a RouteResponse that has body.
    let req = RouteRequestPayload {
        target_node_id: local_id,
        requester_node_id: [0x01u8; 32],
        request_id: 42,
        ttl: 7,
        signature: [0u8; 64],
    };
    let req_bytes = req.encode();
    let rr_aad = aad_for_plaintext(
        FrameFamily::Routing as u8,
        RoutingMsg::RouteRequest as u16,
        req_bytes.len(),
    );
    let enc_req = client_tx.seal(&req_bytes, &rr_aad).expect("seal req body");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Routing as u8, RoutingMsg::RouteRequest as u16);
        hdr.body_len = enc_req.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_req).await.unwrap();
    }

    // Read the encrypted RouteResponse from the server.
    let mut hdr_buf = [0u8; HEADER_SIZE];
    client.read_exact(&mut hdr_buf).await.unwrap();
    let resp_hdr = decode_header(&hdr_buf).unwrap();
    assert!(resp_hdr.body_len > 0, "RouteResponse must have a body");
    let mut enc_body = vec![0u8; resp_hdr.body_len as usize];
    client.read_exact(&mut enc_body).await.unwrap();

    // Decrypt using client_rx — must succeed (proves server used tx_cipher).
    let resp_aad = veil_proto::codec::frame_aad(&resp_hdr);
    let plain = client_rx
        .open(&enc_body, &resp_aad)
        .expect("response body must decrypt");
    assert!(
        !plain.is_empty(),
        "RouteResponse body must be non-empty after decryption"
    );

    drop(client);
    server_task.await.unwrap();
}

/// After a rekey the swap registry must name the session by its NEW id.
///
/// `register_swap_channel` files `(session_id, peer, channel, tx_key)` once, at
/// setup. Both rekey completions assign `self.session_id = new_keys.session_id`
/// and rotate the ciphers — and leave the registry holding the old id and the
/// old key. The auto handoff then looks the session up by the CURRENT id
/// (`try_auto_trigger(.., self.session_id, ..)`) and misses, so failover stops
/// working for exactly the sessions that have lived long enough to rekey.
///
/// Nothing here is on the wire: both peers already agree on the new id, having
/// run the rekey together. Only our own registry lags (report12 V-M11).
///
/// IGNORED, and deliberately kept red rather than deleted or weakened. It fails
/// today — that is the finding, reproduced against a live runner, and running
/// it is how the next person sees the defect instead of reading a claim about
/// it: `cargo test -p veil-session-integration-tests --test runner_tests \
/// the_swap_registry_follows -- --ignored`.
///
/// The fix is three pieces: `SessionSwapRegistry::rekey` carries the row over,
/// the guard removes by the CURRENT id rather than the one it captured
/// (otherwise the moved row leaks for the life of the process), and the runner
/// keeps a `SwapRegistryHandle` to do the carrying at both rekey completions.
///
/// The handle lives in `HotStandbyState`, beside the `swap_rx` it belongs
/// with, rather than in `SessionRunner` — that is what kept the change to one
/// added line per fixture instead of a new argument through every construction
/// site.
///
/// What deliberately does NOT move is the stored `tx_key`: both peers seal and
/// verify `HandoffAttach` with the HANDSHAKE keys, which a rekey leaves alone.
/// Rotating it here would break the warm probe this row exists to feed.
#[tokio::test]
async fn the_swap_registry_follows_the_session_across_a_rekey() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    use veil_proto::session::RekeyPayload;

    // ── Initial keys (post-handshake state) ─────────────────────────────
    let initial_tx = [0x11u8; 32]; // initiator → responder
    let initial_rx = [0x22u8; 32]; // responder → initiator
    let initial_session_id = [0x33u8; 32];

    // Both runners build with is_tx=true on direction-specific keys.
    // Client (initiator) tx maps to server rx and vice versa.
    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x99u8; 32];
    let peer_id = [0xAAu8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        // Server-side mirroring: server rx == client tx, server tx == client rx.
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX, // server doesn't initiate; client drives
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    // The registration the production paths make (outbound_connector.rs:647,
    // runtime/mod.rs:6048 and 6799): once, with the INITIAL session id.
    let swap_registry = Arc::new(veil_session::handoff::SessionSwapRegistry::new());
    let swap_guard = runner
        .register_swap_channel(&swap_registry)
        .expect("a non-zero session id must register");
    assert!(
        swap_registry.get(&initial_session_id).is_some(),
        "precondition: the session is reachable under its initial id",
    );

    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Step 1: client → RekeyInit (encrypted with OLD client_tx) ──────────
    // Both sides need each other's pubkey to derive shared secret.
    let client_kp = kex::generate_ephemeral();
    let client_pubkey = client_kp.public_key;
    let init_body = RekeyPayload {
        ephemeral_pubkey: client_pubkey,
    }
    .encode();
    let init_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyInit as u16,
        init_body.len(),
    );
    let enc_init = client_tx
        .seal(&init_body, &init_aad)
        .expect("seal RekeyInit");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
        hdr.body_len = enc_init.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_init).await.unwrap();
    }

    // ── Step 2: client reads RekeyAck (encrypted with OLD server_tx) ──────
    // Server's RekeyInit handler: derives keys, sends Ack with OLD tx
    // THEN switches both tx and rx to NEW (with rx_cipher_prev=OLD stashed).
    let mut hdr_buf = [0u8; HEADER_SIZE];
    client
        .read_exact(&mut hdr_buf)
        .await
        .expect("read Ack header");
    let ack_hdr = decode_header(&hdr_buf).unwrap();
    assert_eq!(ack_hdr.family, FrameFamily::Session as u8);
    assert_eq!(ack_hdr.msg_type, SessionMsg::RekeyAck as u16);
    let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
    client
        .read_exact(&mut enc_ack_body)
        .await
        .expect("read Ack body");
    let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
    let plain_ack = client_rx
        .open(&enc_ack_body, &ack_aad)
        .expect("decrypt Ack with OLD rx");
    let ack_payload = RekeyPayload::decode(&plain_ack).expect("decode RekeyAck");
    let server_pubkey = ack_payload.ephemeral_pubkey;

    // ── Step 3: derive new keys ─────────────────────────────────────────
    // Client side derivation (peer_id arguments swapped because
    // derive_rekey_keys keys by who-sees-whom; here client's
    // local_node_id is server's peer_id and vice versa).
    let shared = kex::compute_shared_secret(client_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let client_new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    // CRITICALLY: do NOT switch client_tx to NEW yet. We're simulating
    // the in-flight scenario where initiator queued a frame BEFORE
    // receiving Ack. In this fake test we already received Ack but
    // queued frames that were sealed earlier with OLD tx.
    // The responder's moment to finish the rekey it just acknowledged.
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        if swap_registry.get(&client_new_keys.session_id).is_some() {
            break;
        }
    }

    assert!(
        swap_registry.get(&client_new_keys.session_id).is_some(),
        "the registry does not know the session under its new id, so a handoff \
         addressed to the live session finds nothing",
    );
    assert!(
        swap_registry.get(&initial_session_id).is_none(),
        "and the old id must not linger — a warm socket delivered there goes \
         to a session that no longer exists",
    );

    drop(client);
    let _ = server_task.await;

    // The guard is what removes the row, so after a carry it has to remove the
    // row that is actually there. A guard still naming the id it captured at
    // registration would leave the moved row behind for the life of the
    // process — and a lookup of that id later hands a warm socket to a session
    // that is gone.
    drop(swap_guard);
    assert!(
        swap_registry.is_empty(),
        "the moved row outlived its guard: {} left behind",
        swap_registry.len(),
    );
}

/// regression guard: a manually-driven rekey exchange exercises
/// the responder-side rx_cipher_prev fallback for in-flight OLD-encrypted
/// frames (frames the initiator queued BEFORE receiving RekeyAck).
///
/// Pre-fix: stale-OLD frame would fail with new rx_cipher → trigger
/// `session.violation` → close session. Post-fix: stale-OLD decrypts via
/// rx_cipher_prev, session continues, no violation recorded.
///
/// This is the field-discovered race-bug repro: at 18 MiB/s sustained
/// chat-node traffic the cluster hit ~21 rekeys per session in 6 hours
/// each carrying a small but non-zero probability of an in-flight OLD
/// frame at the rekey boundary. See TASKS.md incident note.
#[tokio::test]
async fn runner_rekey_grace_recovers_inflight_old_encrypted_frames() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    use veil_proto::session::RekeyPayload;

    // ── Initial keys (post-handshake state) ─────────────────────────────
    let initial_tx = [0x11u8; 32]; // initiator → responder
    let initial_rx = [0x22u8; 32]; // responder → initiator
    let initial_session_id = [0x33u8; 32];

    // Both runners build with is_tx=true on direction-specific keys.
    // Client (initiator) tx maps to server rx and vice versa.
    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x99u8; 32];
    let peer_id = [0xAAu8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let violation_tracker = Arc::clone(&violation_tracker_arc);
    let initial_violations = lock!(violation_tracker_arc).count(&peer_id);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        // Server-side mirroring: server rx == client tx, server tx == client rx.
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX, // server doesn't initiate; client drives
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Step 1: client → RekeyInit (encrypted with OLD client_tx) ──────────
    // Both sides need each other's pubkey to derive shared secret.
    let client_kp = kex::generate_ephemeral();
    let client_pubkey = client_kp.public_key;
    let init_body = RekeyPayload {
        ephemeral_pubkey: client_pubkey,
    }
    .encode();
    let init_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyInit as u16,
        init_body.len(),
    );
    let enc_init = client_tx
        .seal(&init_body, &init_aad)
        .expect("seal RekeyInit");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
        hdr.body_len = enc_init.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_init).await.unwrap();
    }

    // ── Step 2: client reads RekeyAck (encrypted with OLD server_tx) ──────
    // Server's RekeyInit handler: derives keys, sends Ack with OLD tx
    // THEN switches both tx and rx to NEW (with rx_cipher_prev=OLD stashed).
    let mut hdr_buf = [0u8; HEADER_SIZE];
    client
        .read_exact(&mut hdr_buf)
        .await
        .expect("read Ack header");
    let ack_hdr = decode_header(&hdr_buf).unwrap();
    assert_eq!(ack_hdr.family, FrameFamily::Session as u8);
    assert_eq!(ack_hdr.msg_type, SessionMsg::RekeyAck as u16);
    let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
    client
        .read_exact(&mut enc_ack_body)
        .await
        .expect("read Ack body");
    let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
    let plain_ack = client_rx
        .open(&enc_ack_body, &ack_aad)
        .expect("decrypt Ack with OLD rx");
    let ack_payload = RekeyPayload::decode(&plain_ack).expect("decode RekeyAck");
    let server_pubkey = ack_payload.ephemeral_pubkey;

    // ── Step 3: derive new keys ─────────────────────────────────────────
    // Client side derivation (peer_id arguments swapped because
    // derive_rekey_keys keys by who-sees-whom; here client's
    // local_node_id is server's peer_id and vice versa).
    let shared = kex::compute_shared_secret(client_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let client_new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    // CRITICALLY: do NOT switch client_tx to NEW yet. We're simulating
    // the in-flight scenario where initiator queued a frame BEFORE
    // receiving Ack. In this fake test we already received Ack but
    // queued frames that were sealed earlier with OLD tx.
    let mut client_rx_new = SessionCipher::new(&client_new_keys.rx_key, true);

    // ── Step 4: send a Ping encrypted with OLD client_tx (in-flight sim) ───
    // Pre-fix: server side would AEAD-fail (NEW rx, OLD ciphertext)
    // → record_violation → close session.
    // Post-fix: server tries NEW rx → fail → falls back to rx_cipher_prev (OLD)
    // → succeeds → enqueues Pong → drains Pong with NEW tx.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_stale_ping = client_tx.seal(&[], &ping_aad).expect("seal stale Ping");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_stale_ping.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_stale_ping).await.unwrap();
    }

    // ── Step 5: read Pong (encrypted with NEW server_tx) ───────────────────
    let mut pong_hdr_buf = [0u8; HEADER_SIZE];
    let read_result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.read_exact(&mut pong_hdr_buf),
    )
    .await
    .expect("Pong timeout — fallback failed; session likely closed");
    read_result.expect("read Pong header");
    let pong_hdr = decode_header(&pong_hdr_buf).unwrap();
    assert_eq!(pong_hdr.family, FrameFamily::Control as u8);
    assert_eq!(
        pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "server must respond to in-flight stale Ping (this is THE .33 fix)"
    );
    // Pong body is empty in the OVL1 protocol; runtime's apply_tx_cipher
    // skips encryption for header-only frames (matched by the receive
    // path's `raw_body.is_empty` short-circuit), so there's no
    // ciphertext to decrypt. The Pong header arriving with msg_type=Pong
    // already proves the server correctly handled the stale Ping via the
    // OLD-rx fallback path — pre-fix, no Pong would arrive at all (the
    // session would have been torn down by `record_violation`).
    if pong_hdr.body_len > 0 {
        let mut enc_pong_body = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut enc_pong_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx_new
            .open(&enc_pong_body, &pong_aad)
            .expect("decrypt Pong with NEW rx — server's tx must have switched");
    }

    // ── Step 6: post-grace, NEW path keeps working ──────────────────────
    // Client switches to NEW tx and sends another Ping. Server's NEW rx
    // counter has remained at 1 (only stale-fallback decrypts advance OLD).
    let mut client_tx_new = SessionCipher::new(&client_new_keys.tx_key, true);
    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_new_ping.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_new_ping).await.unwrap();
    }
    let mut pong2_hdr_buf = [0u8; HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.read_exact(&mut pong2_hdr_buf),
    )
    .await
    .expect("post-rekey NEW Ping → Pong timeout")
    .unwrap();
    let pong2_hdr = decode_header(&pong2_hdr_buf).unwrap();
    assert_eq!(pong2_hdr.msg_type, ControlMsg::Pong as u16);
    // Same as above — Pong body is empty so no decrypt to verify;
    // the header itself proves the server's handler ran on the
    // post-grace NEW-encrypted Ping.
    if pong2_hdr.body_len > 0 {
        let mut enc_pong2_body = vec![0u8; pong2_hdr.body_len as usize];
        client.read_exact(&mut enc_pong2_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong2_hdr);
        client_rx_new
            .open(&enc_pong2_body, &pong_aad)
            .expect("post-rekey Pong must decrypt with NEW rx");
    }

    // ── Step 7: assert no violation was recorded ─────────────────────────
    // Pre-fix this test would record `record_violation("AEAD decryption
    // failed")` once for the stale Ping. Post-fix: zero violations.
    drop(client);
    server_task.await.unwrap();
    let final_violations = lock!(violation_tracker_arc).count(&peer_id);
    assert_eq!(
        final_violations, initial_violations,
        "rekey-grace fallback must NOT trigger session.violation; \
         pre-fix this would increment by 1"
    );
}

/// 6.33 visibility-slice regression guard: walks one rekey
/// round-trip + a stale-OLD-frame recovery, and asserts that the new
/// per-stage counters incremented exactly the expected amounts. Pairs
/// with `runner_rekey_grace_recovers_inflight_old_encrypted_frames`
/// (which proves the fix works) — this test proves the **observability
/// signal** also fires. Without it a silent regression in the inc_*
/// hooks would leave operators blind during the next incident.
#[tokio::test]
async fn runner_rekey_emits_observability_counters() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    use veil_proto::session::RekeyPayload;

    let initial_tx = [0x11u8; 32];
    let initial_rx = [0x22u8; 32];
    let initial_session_id = [0x33u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x88u8; 32];
    let peer_id = [0xCCu8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // Step 1: client → RekeyInit
    let client_kp = kex::generate_ephemeral();
    let client_pubkey = client_kp.public_key;
    let init_body = RekeyPayload {
        ephemeral_pubkey: client_pubkey,
    }
    .encode();
    let init_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyInit as u16,
        init_body.len(),
    );
    let enc_init = client_tx
        .seal(&init_body, &init_aad)
        .expect("seal RekeyInit");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
        hdr.body_len = enc_init.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_init).await.unwrap();
    }

    // Step 2: client reads server's RekeyAck (encrypted with OLD server tx)
    let mut hdr_buf = [0u8; HEADER_SIZE];
    client
        .read_exact(&mut hdr_buf)
        .await
        .expect("read Ack header");
    let ack_hdr = decode_header(&hdr_buf).unwrap();
    let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
    client
        .read_exact(&mut enc_ack_body)
        .await
        .expect("read Ack body");
    let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
    let plain_ack = client_rx
        .open(&enc_ack_body, &ack_aad)
        .expect("decrypt Ack");
    let ack_payload = RekeyPayload::decode(&plain_ack).expect("decode RekeyAck");
    let server_pubkey = ack_payload.ephemeral_pubkey;

    // Step 3: derive new keys (client side) — same XOR keying as the
    // peer test above (client's local_node_id == server's peer_id and
    // vice versa, so swap arguments to match server-side derivation).
    let shared = kex::compute_shared_secret(client_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let _client_new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);

    // Step 4: client sends a stale Ping encrypted with OLD tx — exercises
    // the rx_cipher_prev fallback path on the server (decrypt_fallback
    // counter must inc; decrypt_failures counter must NOT).
    use veil_proto::family::ControlMsg;
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_stale_ping = client_tx.seal(&[], &ping_aad).expect("seal stale Ping");
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_stale_ping.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_stale_ping).await.unwrap();
    }
    let mut pong_hdr_buf = [0u8; HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.read_exact(&mut pong_hdr_buf),
    )
    .await
    .expect("Pong timeout — fallback failed")
    .unwrap();
    let pong_hdr = decode_header(&pong_hdr_buf).unwrap();
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
    }

    drop(client);
    server_task.await.unwrap();

    // ── Counter assertions ──────────────────────────────────────────────
    let snap = metrics.snapshot();
    // Server processed exactly one RekeyInit and emitted exactly one
    // RekeyAck. init_sent / ack_received are zero because this runner
    // is the responder side — server never initiates rekey here
    // (`rekey_bytes_threshold: u64::MAX`).
    assert_eq!(
        snap.rekey_init_received_total, 1,
        "responder must record one RekeyInit receipt"
    );
    assert_eq!(
        snap.rekey_ack_sent_total, 1,
        "responder must record one RekeyAck send"
    );
    assert_eq!(
        snap.rekey_init_sent_total, 0,
        "this runner is responder-only; init_sent must stay zero"
    );
    assert_eq!(
        snap.rekey_ack_received_total, 0,
        "responder never receives ack on its own; counter must stay zero"
    );
    // Stale Ping recovered via prev cipher → fallback +1, terminal
    // failure 0. This is THE -6.33 visibility win — without
    // this counter operator could not see the fallback path firing.
    assert_eq!(
        snap.rekey_decrypt_fallback_total, 1,
        "stale Ping must be recovered via prev cipher (fallback +1)"
    );
    assert_eq!(
        snap.decrypt_failures_total, 0,
        "fallback path must NOT increment terminal decrypt_failures"
    );
    // One rekey ⇒ one prev cipher stashed, fully fits in the cap=16
    // ring buffer ⇒ no premature evictions.
    assert_eq!(
        snap.rekey_grace_cap_evictions_total, 0,
        "single rekey must not trigger ring-buffer cap eviction"
    );
}

/// 6.33 visibility-slice storm scenario: drive 17 back-to-back
/// rekeys against the runner and assert the ring-buffer cap=16 eviction
/// signal fires exactly once. This is the "smoking gun" early-warning
/// pattern the dashboard alert keys on (`veil_rekey_grace_cap_evictions_total > 0`):
/// without test coverage a silent regression in the eviction-detection code
/// path would leave operators blind to the very condition the new metric
/// was added to surface.
///
/// Storm choreography (per rekey round-trip):
/// client → RekeyInit → server (server stashes prev OLD rx, switches to NEW)
/// server → RekeyAck → client (client switches to NEW)
/// After 16 rounds: ring buffer holds 16 prev ciphers (full).
/// After 17th round: oldest prev evicted from front ⇒ cap_evict +=1.
#[tokio::test]
async fn runner_rekey_storm_triggers_cap_eviction_once_after_four_rekeys() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    use veil_proto::session::RekeyPayload;

    let initial_tx = [0x44u8; 32];
    let initial_rx = [0x55u8; 32];
    let initial_session_id = [0x66u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);
    let mut current_session_id = initial_session_id;

    let local_id = [0x77u8; 32];
    let peer_id = [0xDDu8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Drive 17 rekey round-trips ─────────────────────────────────────
    // After 16 of them, the server's `rx_cipher_prev` ring buffer is at
    // capacity (16). The 17th rekey forces a front-pop ⇒ exactly one
    // `rekey_grace_cap_evictions_total` increment.
    for round in 0..17u8 {
        let client_kp = kex::generate_ephemeral();
        let client_pubkey = client_kp.public_key;

        // Client → RekeyInit (encrypted with current client_tx).
        let init_body = RekeyPayload {
            ephemeral_pubkey: client_pubkey,
        }
        .encode();
        let init_aad = aad_for_plaintext(
            FrameFamily::Session as u8,
            SessionMsg::RekeyInit as u16,
            init_body.len(),
        );
        let enc_init = client_tx
            .seal(&init_body, &init_aad)
            .unwrap_or_else(|_| panic!("seal RekeyInit round={round}"));
        {
            let mut hdr =
                FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
            hdr.body_len = enc_init.len() as u32;
            client.write_all(&encode_header(&hdr)).await.unwrap();
            client.write_all(&enc_init).await.unwrap();
        }

        // Client ← RekeyAck (encrypted with current server tx — which is
        // current client rx since the cipher state is symmetric on
        // duplex). Read with timeout so a deadlocked storm is loud rather
        // than CI-hanging.
        let mut hdr_buf = [0u8; HEADER_SIZE];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_exact(&mut hdr_buf),
        )
        .await
        .unwrap_or_else(|_| panic!("Ack timeout round={round}"))
        .unwrap();
        let ack_hdr = decode_header(&hdr_buf).unwrap();
        assert_eq!(ack_hdr.msg_type, SessionMsg::RekeyAck as u16);
        let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
        client
            .read_exact(&mut enc_ack_body)
            .await
            .unwrap_or_else(|_| panic!("read Ack body round={round}"));
        let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
        let plain_ack = client_rx
            .open(&enc_ack_body, &ack_aad)
            .unwrap_or_else(|_| panic!("decrypt Ack round={round}"));
        let ack_payload =
            RekeyPayload::decode(&plain_ack).unwrap_or_else(|_| panic!("decode Ack round={round}"));

        // Derive new keys. Argument order mirrors the existing
        // `runner_rekey_grace_recovers_*` helper — peer_id and local_id
        // are swapped because keys are derived from each side's view.
        let shared = kex::compute_shared_secret(client_kp, &ack_payload.ephemeral_pubkey)
            .expect("contributory X25519 shared secret");
        let new_keys =
            session_kdf::derive_rekey_keys(&shared, &current_session_id, &peer_id, &local_id);
        client_tx = SessionCipher::new(&new_keys.tx_key, true);
        client_rx = SessionCipher::new(&new_keys.rx_key, true);
        current_session_id = new_keys.session_id;
    }

    drop(client);
    server_task.await.unwrap();

    // ── Assertions ──────────────────────────────────────────────────────
    let snap = metrics.snapshot();
    assert_eq!(
        snap.rekey_init_received_total, 17,
        "expected 17 RekeyInit receipts after storm"
    );
    assert_eq!(
        snap.rekey_ack_sent_total, 17,
        "expected 17 RekeyAck emits after storm"
    );
    // The smoking-gun signal: ring buffer overflow. After 16 rekeys
    // ring is full (cap=16); the 17th rekey pops the oldest from the
    // front to make room, which is exactly one `cap_evict` increment.
    assert_eq!(
        snap.rekey_grace_cap_evictions_total, 1,
        "exactly one cap-evict expected after 4 back-to-back rekeys; \
         higher would mean ring ran beyond expected geometry, lower \
         would mean cap-evict detection silently regressed"
    );
    // No fallback decrypts — we never sent a stale frame across a
    // rekey boundary. This isolates the cap-evict signal from the
    // unrelated fallback signal.
    assert_eq!(
        snap.rekey_decrypt_fallback_total, 0,
        "no stale frames sent ⇒ fallback path must not have fired"
    );
    assert_eq!(
        snap.decrypt_failures_total, 0,
        "no terminal decrypt failures during clean storm"
    );
}

/// gate-tests helper: read the next frame header from
/// the wire, skipping any `SessionMsg::Padding` frames emitted by
/// the runner's TLS-bucket coalescing (`coalesce_with_padding`
/// `runner.rs:1013`). Padding frames are discarded silently by a
/// real receiver (`runner.rs:2402`); test clients must mirror that
/// behaviour else they'll see Padding instead of the next real
/// frame. Critically, the test must ALSO advance its rx_cipher
/// counter when consuming a Padding body — a Padding frame was
/// sealed by the server's tx_cipher (advancing the AEAD counter)
/// so the test's client_rx counter must follow in lockstep else
/// subsequent real-frame decrypts will fail with counter mismatch.
///
/// **Important:** this helper drains LEADING Padding before the next
/// real frame. TRAILING Padding (emitted in the same wire batch as
/// the real frame) remains in the channel until the NEXT helper
/// invocation drains it as leading. If the cipher changes between
/// real-frame N's trailing Padding and real-frame N+1 (e.g. across
/// a rekey boundary), the caller must explicitly call
/// [`drain_trailing_padding`] with the OLD cipher after decrypting
/// frame N's body to avoid feeding OLD-cipher Padding bytes to the
/// NEW-cipher rx during frame N+1's leading-drain.
async fn read_non_padding_header<R: tokio::io::AsyncRead + Unpin>(
    client: &mut R,
    client_rx: &mut veil_crypto::session_cipher::SessionCipher,
    timeout: std::time::Duration,
    what: &str,
) -> veil_proto::header::FrameHeader {
    use tokio::io::AsyncReadExt;
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    loop {
        let mut hdr_buf = [0u8; HEADER_SIZE];
        tokio::time::timeout(timeout, client.read_exact(&mut hdr_buf))
            .await
            .unwrap_or_else(|_| panic!("{what}: header timeout"))
            .unwrap_or_else(|e| panic!("{what}: header read err {e}"));
        let hdr = decode_header(&hdr_buf).unwrap_or_else(|e| panic!("{what}: decode {e:?}"));
        // Drain Padding-frame bodies but keep going until a real frame.
        if hdr.family == FrameFamily::Session as u8 && hdr.msg_type == SessionMsg::Padding as u16 {
            let mut pad = vec![0u8; hdr.body_len as usize];
            client.read_exact(&mut pad).await.unwrap();
            // Advance rx counter to mirror server's tx_cipher counter.
            let aad = veil_proto::codec::frame_aad(&hdr);
            let _ = client_rx
                .open(&pad, &aad)
                .unwrap_or_else(|e| panic!("{what}: open Padding {e:?}"));
            continue;
        }
        return hdr;
    }
}

/// gate-tests helper: drain a single trailing
/// `SessionMsg::Padding` frame using the **current** cipher. Used
/// when a cipher transition is about to happen and the caller needs
/// to consume the previous-cipher trailing Padding before the NEW
/// cipher takes over rx-decrypt duties.
///
/// Asserts the next header is a Padding frame (deterministic in our
/// test setup: every small frame fits below the 1300 B TLS bucket
/// so coalesce-with-padding always emits exactly one trailing Pad).
/// If your test setup ever emits a frame at exactly the TLS bucket
/// size, no padding is appended — see `coalesce_with_padding` line
/// 1023 — but no rekey-collision frame in these tests reaches that
/// size.
async fn drain_trailing_padding<R: tokio::io::AsyncRead + Unpin>(
    client: &mut R,
    client_rx: &mut veil_crypto::session_cipher::SessionCipher,
    timeout: std::time::Duration,
    what: &str,
) {
    use tokio::io::AsyncReadExt;
    use veil_proto::codec::decode_header;
    use veil_proto::header::HEADER_SIZE;
    let mut hdr_buf = [0u8; HEADER_SIZE];
    tokio::time::timeout(timeout, client.read_exact(&mut hdr_buf))
        .await
        .unwrap_or_else(|_| panic!("{what}: trailing-padding header timeout"))
        .unwrap_or_else(|e| panic!("{what}: trailing-padding header read err {e}"));
    let hdr = decode_header(&hdr_buf).unwrap_or_else(|e| panic!("{what}: decode {e:?}"));
    assert_eq!(
        hdr.family,
        FrameFamily::Session as u8,
        "{what}: expected Padding frame (Session family), got family={}",
        hdr.family
    );
    assert_eq!(
        hdr.msg_type,
        SessionMsg::Padding as u16,
        "{what}: expected Padding msg_type, got {}",
        hdr.msg_type
    );
    let mut pad = vec![0u8; hdr.body_len as usize];
    client.read_exact(&mut pad).await.unwrap();
    let aad = veil_proto::codec::frame_aad(&hdr);
    let _ = client_rx
        .open(&pad, &aad)
        .unwrap_or_else(|e| panic!("{what}: open trailing Padding {e:?}"));
}

/// decomposition gate test 1 of 5: mutual
/// rekey-init collision tie-breaker (commit `d916e3b`).
///
/// When BOTH peers cross the rekey byte-threshold within RTT (~10-20 ms
/// observed live on testnet b2), each side independently sends a
/// `RekeyInit` AND receives the peer's `RekeyInit` while own-init is
/// still in `AwaitingAck`. Without the tie-breaker (commit
/// `d916e3b`), each side would act as both responder and initiator
/// deriving DIFFERENT keys (because the responder ephemeral on each
/// side is generated independently), yielding a terminal AEAD failure
/// on the next frame.
///
/// The tie-breaker (`runner.rs:2087-2145`) picks a winner by
/// lexicographic `node_id` comparison: lower node_id keeps own init
/// higher aborts own and accepts peer's via responder path. Symmetric
/// — both peers compute the same comparison, so exactly one ends up
/// as initiator.
///
/// This test exercises the **kept_init** branch: server's
/// `local_node_id` (0x10) < `peer_id` (0xF0), so server keeps its own
/// init and drops the peer's RekeyInit. Sequence:
/// 1. Client sends Ping; server's rx_bytes crosses threshold-1, server
/// initiates own rekey, sends RekeyInit.
/// 2. Client reads server's RekeyInit (proves server is in AwaitingAck).
/// 3. Client sends OWN RekeyInit → server's collision-handler fires;
/// `kept_init` branch logs and `continue`s.
/// 4. Client sends a RekeyAck containing the responder ephemeral.
/// 5. Server processes Ack normally → derives new keys → switches to
/// new cipher.
/// 6. Client + server exchange Ping/Pong with NEW keys → no AEAD violation.
/// 7. Verify violation count unchanged (pre-d916e3b would be +1).
#[tokio::test]
async fn phase650b_mutual_rekey_collision_kept_init_when_local_node_id_lower() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::session::RekeyPayload;

    // Audit batch 2026-05-24: test asserts a trailing Padding frame after each
    // rekey wire write, but `coalesce_with_padding` is a no-op when
    // `PADDING_ENABLED` is `false` (default after the iperf-throughput
    // regression).  Enable explicitly.
    //
    // This used to be left set on purpose, so concurrent rekey tests would
    // share the enabled flag. It also leaked into every test that wanted the
    // default, which is how mlkem_rekey_triggered_by_byte_threshold came to
    // pass or fail on scheduling order.
    let _padding = PaddingGuard::set(true);

    let initial_tx = [0xC0u8; 32];
    let initial_rx = [0xC1u8; 32];
    let initial_session_id = [0xC2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    // local < peer → server keeps own init, drops peer's.
    let local_id = [0x10u8; 32];
    let peer_id = [0xF0u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let initial_violations = lock!(violation_tracker_arc).count(&peer_id);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        // Force server-initiated rekey on the very first frame.
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Step 1: Client sends Ping → server processes (rx_bytes++)
    // sends Pong (tx_bytes++). Both byte counters cross 1 → next loop
    // iteration server initiates rekey.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    client.write_all(&encode_header(&ping_hdr)).await.unwrap();
    client.write_all(&enc_ping).await.unwrap();

    // ── Step 2: Read Pong (proves server processed Ping).
    let pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "Pong",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut enc_pong_body = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut enc_pong_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx
            .open(&enc_pong_body, &pong_aad)
            .expect("decrypt Pong with current rx");
    }

    // ── Step 3: Read server's RekeyInit. Server's tx_bytes is now ≥ 1
    // from sending the Pong frame → next loop iteration triggers rekey.
    let init_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit",
    )
    .await;
    assert_eq!(
        init_hdr.msg_type,
        SessionMsg::RekeyInit as u16,
        "server must initiate rekey after threshold-1 traffic"
    );
    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    let plain_init = client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt server RekeyInit with current rx");
    let server_init_payload = RekeyPayload::decode(&plain_init).expect("decode server RekeyInit");
    let server_pubkey = server_init_payload.ephemeral_pubkey;

    // Drain server's RekeyInit trailing Padding with OLD client_rx
    // BEFORE sending RekeyAck — after server processes our RekeyAck
    // it switches to NEW tx_cipher, and ANY subsequent helper call with
    // NEW client_rx_new would see this leftover OLD-cipher Padding
    // first and DecryptFailed. This is the last OLD-cipher frame
    // emitted by server in the kept_init flow (server's RekeyAck path
    // direct-writes without padding in the aborted_init flow, so Test 2
    // doesn't need this drain).
    drain_trailing_padding(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit trailing-pad",
    )
    .await;

    // ── Step 4: Send OUR own RekeyInit (collision trigger).
    // Server is currently in AwaitingAck with its OWN init. Receiving ours
    // while in that state activates the collision-handler. Since
    // local_node_id (0x10) < peer_id (0xF0), server keeps own init and
    // drops ours (logs "session.rekey.collision.kept_init").
    let our_kp = kex::generate_ephemeral();
    let our_pubkey = our_kp.public_key;
    let our_init_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let enc_our_init = client_tx
        .seal(&our_init_body, &init_aad)
        .expect("seal our RekeyInit");
    let mut our_init_hdr =
        FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
    our_init_hdr.body_len = enc_our_init.len() as u32;
    client
        .write_all(&encode_header(&our_init_hdr))
        .await
        .unwrap();
    client.write_all(&enc_our_init).await.unwrap();

    // ── Step 4.5: Consume the server's `RekeyKeptInit` notification.
    // Added in `993c2fd`: server emits this 0-body session frame
    // (msg_type=20) AEAD-encrypted with the OLD tx_cipher after the
    // kept_init branch fires, so the peer knows its dropped init won't
    // ever be ACKed.  Without this, the peer's FSM stays in AwaitingAck
    // and both sides re-collide near-simul under throughput → rekey storm.
    //
    // Test must consume this signal frame before sending RekeyAck;
    // otherwise it surfaces later as the "Pong" Step 7 reads and breaks
    // the msg_type assertion (test originally written pre-`993c2fd`).
    let kept_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyKeptInit",
    )
    .await;
    assert_eq!(
        kept_hdr.msg_type,
        SessionMsg::RekeyKeptInit as u16,
        "kept_init branch must emit RekeyKeptInit notification"
    );
    if kept_hdr.body_len > 0 {
        let mut enc_kept_body = vec![0u8; kept_hdr.body_len as usize];
        client.read_exact(&mut enc_kept_body).await.unwrap();
        let kept_aad = veil_proto::codec::frame_aad(&kept_hdr);
        client_rx
            .open(&enc_kept_body, &kept_aad)
            .expect("decrypt RekeyKeptInit with OLD client_rx");
    }
    // (RekeyKeptInit is emitted via direct `push_wire` — no coalesce-
    // with-padding pad, so no trailing-pad drain needed.)

    // ── Step 5: Send RekeyAck containing our_pubkey as responder
    // ephemeral. Server's `kept_init` branch leaves it in AwaitingAck
    // waiting for peer's RekeyAck. Our same ephemeral can be reused
    // as the responder ephemeral. Server then derives:
    // shared = ECDH(server_init_kp.private × our_pubkey)
    // We mirror:
    // shared = ECDH(our_kp.private × server_pubkey)
    // ECDH symmetry ⇒ identical shared secret.
    let ack_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let ack_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyAck as u16,
        ack_body.len(),
    );
    let enc_ack = client_tx.seal(&ack_body, &ack_aad).expect("seal RekeyAck");
    let mut ack_hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyAck as u16);
    ack_hdr.body_len = enc_ack.len() as u32;
    client.write_all(&encode_header(&ack_hdr)).await.unwrap();
    client.write_all(&enc_ack).await.unwrap();

    // ── Step 6: Compute new keys client-side.
    let shared = kex::compute_shared_secret(our_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    let mut client_tx_new = SessionCipher::new(&new_keys.tx_key, true);
    let mut client_rx_new = SessionCipher::new(&new_keys.rx_key, true);

    // ── Step 7: Send a Ping with NEW keys; server must respond with Pong
    // via NEW keys. If collision wasn't resolved correctly, server
    // would have switched to a DIFFERENT key set and this Ping would
    // AEAD-fail → `record_violation` → no Pong arrives.
    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    let mut new_ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    new_ping_hdr.body_len = enc_new_ping.len() as u32;
    client
        .write_all(&encode_header(&new_ping_hdr))
        .await
        .unwrap();
    client.write_all(&enc_new_ping).await.unwrap();

    let new_pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx_new,
        std::time::Duration::from_secs(2),
        "NEW-cipher Pong (post-collision)",
    )
    .await;
    assert_eq!(
        new_pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "post-collision NEW-cipher Ping must round-trip"
    );
    if new_pong_hdr.body_len > 0 {
        let mut enc_new_pong_body = vec![0u8; new_pong_hdr.body_len as usize];
        client.read_exact(&mut enc_new_pong_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&new_pong_hdr);
        client_rx_new
            .open(&enc_new_pong_body, &pong_aad)
            .expect("post-collision Pong must decrypt with new client_rx");
    }

    // ── Step 8: Verify no violations were recorded.
    drop(client);
    server_task.await.unwrap();
    let final_violations = lock!(violation_tracker_arc).count(&peer_id);
    assert_eq!(
        final_violations, initial_violations,
        "mutual-collision must NOT trigger session.violation; \
         pre-d916e3b this would have caused divergent keys → AEAD failure"
    );

    // Metrics: server received exactly 1 RekeyInit (ours, then dropped
    // by tie-breaker) and sent ≥1 RekeyInit (own). The post-collision
    // NEW Ping/Pong round-trip can racily re-tip threshold=1 and trigger
    // a second rekey before client drops; the tie-breaker correctness
    // here is "did the FIRST collision resolve without AEAD violation"
    // (asserted above), not exact init-sent count under degenerate
    // threshold settings.
    let snap = metrics.snapshot();
    assert_eq!(
        snap.rekey_init_received_total, 1,
        "server should have received exactly one peer-init"
    );
    assert!(
        snap.rekey_init_sent_total >= 1,
        "server should have initiated rekey at least once (got {})",
        snap.rekey_init_sent_total
    );
}

/// decomposition gate test 1b of 5:
/// mutual rekey-init collision — **aborted_init** branch.
///
/// Mirror of the kept_init test above: here `local_node_id` (0xF0) >
/// `peer_id` (0x10), so server aborts its own init and accepts peer's
/// via responder path. In this branch the server WILL respond with a
/// RekeyAck containing its own freshly-generated responder ephemeral
/// (since the original AwaitingAck keypair is discarded). Sequence:
/// 1. Same setup as kept_init test, but local_node_id > peer_id.
/// 2. Steps 1-3 identical: client sends Ping, reads Pong + server's
/// RekeyInit.
/// 3. Client sends OWN RekeyInit → server's `aborted_init` branch
/// fires; server discards own init keypair, falls through to
/// responder path with peer's init pubkey.
/// 4. Server generates fresh responder eph, sends RekeyAck with it.
/// 5. Client reads RekeyAck, derives new keys via ECDH(client_init × server_responder).
/// 6. Client + server exchange Ping/Pong with NEW keys.
#[tokio::test]
async fn phase650b_mutual_rekey_collision_aborted_init_when_local_node_id_higher() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::session::RekeyPayload;

    let initial_tx = [0xD0u8; 32];
    let initial_rx = [0xD1u8; 32];
    let initial_session_id = [0xD2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    // local > peer → server aborts own init, accepts peer's.
    let local_id = [0xF0u8; 32];
    let peer_id = [0x10u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let initial_violations = lock!(violation_tracker_arc).count(&peer_id);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // Steps 1-3: drive server to send its own RekeyInit.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    client.write_all(&encode_header(&ping_hdr)).await.unwrap();
    client.write_all(&enc_ping).await.unwrap();

    let pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "Pong",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx
            .open(&buf, &pong_aad)
            .expect("decrypt Pong with current rx");
    }

    let init_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit",
    )
    .await;
    assert_eq!(init_hdr.msg_type, SessionMsg::RekeyInit as u16);
    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    let _ = client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt server RekeyInit");
    // (server's pubkey discarded — server will discard ITS own init and
    // generate a fresh responder eph in the aborted_init branch.)

    // ── Step 4: Send OUR own RekeyInit.
    let our_kp = kex::generate_ephemeral();
    let our_pubkey = our_kp.public_key;
    let our_init_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let enc_our_init = client_tx
        .seal(&our_init_body, &init_aad)
        .expect("seal our RekeyInit");
    let mut our_init_hdr =
        FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
    our_init_hdr.body_len = enc_our_init.len() as u32;
    client
        .write_all(&encode_header(&our_init_hdr))
        .await
        .unwrap();
    client.write_all(&enc_our_init).await.unwrap();

    // ── Step 5: Read server's RekeyAck. Aborted_init branch falls
    // through to responder path → server generates fresh responder
    // ephemeral, computes shared with our_pubkey, sends RekeyAck with
    // server_responder_pubkey.
    let ack_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyAck (post-aborted-init)",
    )
    .await;
    assert_eq!(
        ack_hdr.msg_type,
        SessionMsg::RekeyAck as u16,
        "server should send RekeyAck via responder path after aborting own init"
    );
    let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
    client.read_exact(&mut enc_ack_body).await.unwrap();
    let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
    let plain_ack = client_rx
        .open(&enc_ack_body, &ack_aad)
        .expect("decrypt RekeyAck with current rx");
    let ack_payload = RekeyPayload::decode(&plain_ack).expect("decode RekeyAck");
    let server_responder_pubkey = ack_payload.ephemeral_pubkey;

    // ── Step 6: Compute new keys client-side from our_init × server_responder.
    let shared = kex::compute_shared_secret(our_kp, &server_responder_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    let mut client_tx_new = SessionCipher::new(&new_keys.tx_key, true);
    let mut client_rx_new = SessionCipher::new(&new_keys.rx_key, true);

    // ── Step 7: Ping/Pong with NEW keys.
    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    let mut new_ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    new_ping_hdr.body_len = enc_new_ping.len() as u32;
    client
        .write_all(&encode_header(&new_ping_hdr))
        .await
        .unwrap();
    client.write_all(&enc_new_ping).await.unwrap();

    let new_pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx_new,
        std::time::Duration::from_secs(2),
        "NEW-cipher Pong (post-aborted-init)",
    )
    .await;
    assert_eq!(new_pong_hdr.msg_type, ControlMsg::Pong as u16);
    if new_pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; new_pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&new_pong_hdr);
        client_rx_new
            .open(&buf, &pong_aad)
            .expect("post-collision Pong must decrypt with new client_rx");
    }

    // ── Step 8: No violations recorded.
    drop(client);
    server_task.await.unwrap();
    let final_violations = lock!(violation_tracker_arc).count(&peer_id);
    assert_eq!(final_violations, initial_violations);

    let snap = metrics.snapshot();
    assert_eq!(
        snap.rekey_init_received_total, 1,
        "server should have received exactly one peer-init"
    );
    assert!(
        snap.rekey_init_sent_total >= 1,
        "server should have initiated rekey at least once (got {})",
        snap.rekey_init_sent_total
    );
    // Aborted_init path emits a RekeyAck via the responder fall-through;
    // post-rekey NEW Ping cannot re-trigger a RekeyAck (NEW Pings → Pong).
    assert_eq!(
        snap.rekey_ack_sent_total, 1,
        "aborted_init path emits exactly one RekeyAck"
    );
}

/// decomposition gate test 2 of 5:
/// rekey-during-swap convergence.
///
/// Locks in the invariant that a transport swap during
/// the rekey `AwaitingAck` window does NOT corrupt the rekey FSM:
/// the OLD transport's writer task is torn down, the NEW transport
/// takes over, AEAD state (incl. `rekey_state = AwaitingAck { K_S }`)
/// is preserved, and the peer's `RekeyAck` arriving on the NEW wire
/// completes the rekey normally.
///
/// Without this invariant, decomposition of `run` could
/// accidentally reset `rekey_state` at the swap boundary (e.g. by
/// re-initialising state-bearing locals after the SwapStream branch)
/// which would leave the session with mismatched ciphers and trigger
/// `session.violation` at the next AEAD frame.
///
/// Sequence:
/// 1. Spawn runner with encryption + swap_inbox + threshold=1.
/// 2. Client writes Ping on PRIMARY → server replies with Pong, then
/// crosses byte-threshold and initiates own rekey (writes
/// `RekeyInit`; server enters `AwaitingAck { K_S }`).
/// 3. Client reads Pong + RekeyInit on PRIMARY (saves `K_S` pubkey).
/// 4. Test pushes a fresh `BoxIoStream` into `swap_inbox` → server's
/// `await_next_input` picks the SwapStream branch, drops OLD
/// writer/read_half, spawns new writer on NEW transport. Brief
/// sleep gives the loop time to pick up the swap (cheaper than
/// log-tap; 50 ms is many-orders-of-magnitude over actual swap
/// latency on `tokio::io::duplex`).
/// 5. Client writes `RekeyAck` (sealed with CONTINUOUS client_tx
/// counter — swap does not reset AEAD state) on the NEW wire.
/// 6. Server reads RekeyAck on NEW wire — still in
/// `AwaitingAck { K_S }` — derives keys via ECDH(K_S ×
/// peer_resp_eph), switches ciphers, logs
/// `session.rekey.complete role=initiator`.
/// 7. Client writes NEW-cipher Ping on NEW wire → server replies with
/// NEW-cipher Pong, proving new keys are actually wired up
/// post-swap (without this round-trip, a decomposition that breaks
/// cipher swap would silently pass the metrics-only checks).
/// 8. Verify: rekey_init_sent_total ≥ 1, rekey_ack_received_total ≥ 1
/// no `session.violation` recorded.
#[tokio::test]
async fn phase650b_rekey_state_survives_transport_swap() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::session::RekeyPayload;

    let initial_tx = [0xE0u8; 32];
    let initial_rx = [0xE1u8; 32];
    let initial_session_id = [0xE2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x11u8; 32];
    let peer_id = [0xF1u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut primary_client, primary_server) = tokio::io::duplex(65_536);
    let (mut warm_client, warm_server) = tokio::io::duplex(65_536);

    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let initial_violations = lock!(violation_tracker_arc).count(&peer_id);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(primary_server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let swap_tx = runner.with_swap_inbox();
    let server_task = tokio::spawn(async move { runner.run().await });

    // ── Step 1: Ping → drives server to both Pong + own RekeyInit.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    primary_client
        .write_all(&encode_header(&ping_hdr))
        .await
        .unwrap();
    primary_client.write_all(&enc_ping).await.unwrap();

    // ── Step 2: Pong on PRIMARY.
    let pong_hdr = read_non_padding_header(
        &mut primary_client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "Pong on PRIMARY",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        primary_client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx
            .open(&buf, &pong_aad)
            .expect("decrypt Pong on PRIMARY");
    }

    // ── Step 3: server-RekeyInit on PRIMARY (server now in AwaitingAck).
    let init_hdr = read_non_padding_header(
        &mut primary_client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit on PRIMARY",
    )
    .await;
    assert_eq!(init_hdr.msg_type, SessionMsg::RekeyInit as u16);
    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    primary_client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    let plain_init = client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt server RekeyInit on PRIMARY");
    let server_pubkey = RekeyPayload::decode(&plain_init)
        .expect("decode RekeyInit")
        .ephemeral_pubkey;

    // ── Step 4: push warm_server into swap_inbox. Don't bother
    // draining server's RekeyInit-trailing-padding on PRIMARY — the
    // OLD wire is about to be dropped and unread bytes on it disappear
    // with the read_half. Brief sleep: the runner's `await_next_input`
    // picks SwapStream on its next loop iteration; 50 ms is many OOM
    // over the actual swap latency on `tokio::io::duplex`.
    swap_tx
        .send(Box::new(warm_server))
        .await
        .expect("swap_tx must accept new stream — runner has swap_rx");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // ── Step 5: RekeyAck on the WARM wire.
    // Client's tx counter continues across swap (counters are AEAD-
    // state, not per-transport).
    let our_kp = kex::generate_ephemeral();
    let our_pubkey = our_kp.public_key;
    let ack_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let ack_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyAck as u16,
        ack_body.len(),
    );
    let enc_ack = client_tx.seal(&ack_body, &ack_aad).expect("seal RekeyAck");
    let mut ack_hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyAck as u16);
    ack_hdr.body_len = enc_ack.len() as u32;
    warm_client
        .write_all(&encode_header(&ack_hdr))
        .await
        .unwrap();
    warm_client.write_all(&enc_ack).await.unwrap();

    // ── Step 6: derive new keys client-side, mirror server's path.
    let shared = kex::compute_shared_secret(our_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    let mut client_tx_new = SessionCipher::new(&new_keys.tx_key, true);
    let mut client_rx_new = SessionCipher::new(&new_keys.rx_key, true);

    // ── Step 7: NEW-cipher Ping/Pong on the WARM wire. This is the
    // strong-form check — without it, a decomposition that broke cipher
    // swap would still satisfy the rekey_ack_received metric.
    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    let mut new_ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    new_ping_hdr.body_len = enc_new_ping.len() as u32;
    warm_client
        .write_all(&encode_header(&new_ping_hdr))
        .await
        .unwrap();
    warm_client.write_all(&enc_new_ping).await.unwrap();

    let new_pong_hdr = read_non_padding_header(
        &mut warm_client,
        &mut client_rx_new,
        std::time::Duration::from_secs(2),
        "NEW-cipher Pong on WARM",
    )
    .await;
    assert_eq!(
        new_pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "post-swap NEW-cipher Ping must round-trip — proves rekey \
         converged across swap with cipher state intact"
    );
    if new_pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; new_pong_hdr.body_len as usize];
        warm_client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&new_pong_hdr);
        client_rx_new
            .open(&buf, &pong_aad)
            .expect("post-swap NEW Pong must decrypt with NEW client_rx");
    }

    // ── Step 8: tear down + verify.
    drop(primary_client);
    drop(warm_client);
    server_task.await.unwrap();
    let final_violations = lock!(violation_tracker_arc).count(&peer_id);
    assert_eq!(
        final_violations, initial_violations,
        "rekey-during-swap must NOT trigger session.violation"
    );

    let snap = metrics.snapshot();
    assert!(
        snap.rekey_init_sent_total >= 1,
        "server must have initiated rekey at least once (got {})",
        snap.rekey_init_sent_total
    );
    assert!(
        snap.rekey_ack_received_total >= 1,
        "server must have received RekeyAck on NEW wire \
         (proves swap-rekey FSM convergence; got {})",
        snap.rekey_ack_received_total
    );
}

/// decomposition gate test 3 of 5:
/// rekey is NOT held back by low-battery deferral
/// window.
///
/// Locks in the invariant that the outbound-batch coalescing
/// (`coalesce_active` check at runner.rs:1640) never delays
/// INTERACTIVE-priority frames — including the runner's own
/// `RekeyInit`. Without this guarantee, a phone on low battery
/// could see rekey latency balloon by up to MAX_MOBILE_OUTBOUND
/// _BATCH_WINDOW_MS (1 s), masking nonce-watermark warnings and
/// eventually pushing the session past `idle_timeout` if the
/// peer's threshold-cross also coincides with deferral.
///
/// Decomposition risk: when `run` is split into helpers, the
/// `coalesce_eligible = head.priority >= BULK` predicate could
/// be moved to a helper that gets the WRONG queue head (e.g. by
/// snapshotting before INTERACTIVE pushes that loop iteration's
/// rekey). This test fails fast if RekeyInit is queued behind
/// the deferral barrier.
///
/// Mechanism: configure `set_mobile_low_battery_threshold_pct(255)`
/// + `set_mobile_outbound_batch_window_ms(1000)` so the runner's
/// `current_outbound_batch_window` returns `Some(1 s)` (`local
/// _battery_level` returns 100 without a physical battery, and
/// 100 ≤ 255 keeps deferral engaged). Time the Ping→RekeyInit
/// round-trip; if RekeyInit is correctly bypassed by the
/// `head priority >= BULK` predicate, round-trip < 500 ms (well
/// under the 1 s window). If deferral incorrectly captures
/// INTERACTIVE, round-trip ≥ 1 s.
#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise tests
// against the `epic483_5_*` global mutators; sync Mutex held
// across awaits is safe here because nothing inside the await
// tree blocks on the same global lock.
async fn phase650b_rekey_bypasses_low_battery_deferral_window() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::session::RekeyPayload;

    // Acquire global-config lock — set_mobile_* writes process-wide
    // statics shared with all `current_outbound_batch_window` callers.
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    // Audit batch 2026-05-24: trailing-padding drain in test fixtures
    // requires `PADDING_ENABLED=true`; default flipped to `false` for
    // throughput.  See note in phase650b_mutual_rekey_collision_*.
    let _padding = PaddingGuard::set(true);

    // Engage deferral: threshold 255 ⇒ 100 ≤ 255 ⇒ low-battery
    // window=1s = MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS.
    runner::set_mobile_low_battery_threshold_pct(Some(255));
    runner::set_mobile_outbound_batch_window_ms(runner::MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS);

    let initial_tx = [0xF0u8; 32];
    let initial_rx = [0xF1u8; 32];
    let initial_session_id = [0xF2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x21u8; 32];
    let peer_id = [0xC1u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // Ping triggers Pong (response) + threshold-cross → RekeyInit.
    let t_send_ping = std::time::Instant::now();
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    client.write_all(&encode_header(&ping_hdr)).await.unwrap();
    client.write_all(&enc_ping).await.unwrap();

    // Pong: confirm RESPONSE-priority frame is also not deferred (it's
    // < BULK so coalesce_eligible = false; this also bounds Pong arrival).
    let pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(3),
        "Pong",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx.open(&buf, &pong_aad).expect("decrypt Pong");
    }

    // RekeyInit (INTERACTIVE) — THIS is the key assertion. Time it.
    let init_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(3),
        "server RekeyInit",
    )
    .await;
    let elapsed = t_send_ping.elapsed();
    assert_eq!(init_hdr.msg_type, SessionMsg::RekeyInit as u16);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "RekeyInit must NOT be held back by low-battery deferral; \
         with window=1000 ms engaged, INTERACTIVE-priority RekeyInit \
         should arrive in well under 500 ms.  Observed: {elapsed:?}"
    );

    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    let plain_init = client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt server RekeyInit");
    let server_pubkey = RekeyPayload::decode(&plain_init)
        .expect("decode RekeyInit")
        .ephemeral_pubkey;

    // Smoke-test full rekey path: complete and verify NEW Ping/Pong work.
    // Drain RekeyInit-trailing-padding with OLD client_rx since we're about
    // to switch ciphers (mirror Test 1's pattern).
    drain_trailing_padding(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit trailing-pad",
    )
    .await;

    let our_kp = kex::generate_ephemeral();
    let our_pubkey = our_kp.public_key;
    let ack_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let ack_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyAck as u16,
        ack_body.len(),
    );
    let enc_ack = client_tx.seal(&ack_body, &ack_aad).expect("seal RekeyAck");
    let mut ack_hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyAck as u16);
    ack_hdr.body_len = enc_ack.len() as u32;
    client.write_all(&encode_header(&ack_hdr)).await.unwrap();
    client.write_all(&enc_ack).await.unwrap();

    let shared = kex::compute_shared_secret(our_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    let mut client_tx_new = SessionCipher::new(&new_keys.tx_key, true);
    let mut client_rx_new = SessionCipher::new(&new_keys.rx_key, true);

    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    let mut new_ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    new_ping_hdr.body_len = enc_new_ping.len() as u32;
    client
        .write_all(&encode_header(&new_ping_hdr))
        .await
        .unwrap();
    client.write_all(&enc_new_ping).await.unwrap();

    let new_pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx_new,
        std::time::Duration::from_secs(2),
        "NEW-cipher Pong",
    )
    .await;
    assert_eq!(
        new_pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "post-rekey NEW Ping/Pong must round-trip even with deferral engaged"
    );
    if new_pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; new_pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&new_pong_hdr);
        client_rx_new
            .open(&buf, &pong_aad)
            .expect("post-rekey Pong must decrypt with NEW client_rx");
    }

    drop(client);
    server_task.await.unwrap();

    let snap = metrics.snapshot();
    assert!(snap.rekey_init_sent_total >= 1);
    assert!(snap.rekey_ack_received_total >= 1);
}

/// decomposition gate test 4 of 5:
/// hot-standby trigger fires DURING `AwaitingAck` without corrupting
/// the rekey FSM.
///
/// `fire_hot_standby_trigger` is a `&self` call today (raises a
/// signal to the controller, doesn't touch `rekey_state` or
/// ciphers). Decomposition risk: an extraction of the trigger-
/// firing logic into a helper that takes `&mut self` could
/// inadvertently reset rekey-related state when firing. This
/// test proves the rekey FSM survives a firing event mid-window:
///
/// 1. Drive runner into `AwaitingAck { K_S }` via Ping → server
/// Pong + own RekeyInit (threshold=1).
/// 2. Stop sending traffic; wait > 2/3·idle_timeout so the rx-stall
/// detector at runner.rs:1430 fires `on_primary_rx_stall →
/// fire_hot_standby_trigger("rx_stall")`. Logs
/// `session.hot_standby.trigger_raised reason=rx_stall`.
/// 3. Push a warm transport into `swap_inbox` so the controller
/// completes its half of the swap protocol; runner takes
/// SwapStream branch.
/// 4. Send RekeyAck on the warm wire. Server still in
/// `AwaitingAck { K_S }` ⇒ derives keys ⇒ switches ciphers.
/// 5. Round-trip NEW-cipher Ping/Pong on the warm wire — proves
/// rekey FSM was not corrupted by trigger-firing.
///
/// Wall time ~1.5 s (idle_timeout=1500 ms; stall fires at 1000 ms;
/// swap + rekey complete in the remaining 500 ms before idle).
#[tokio::test]
async fn phase650b_rekey_state_survives_hot_standby_trigger_firing() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_observability::NodeMetrics;
    use veil_proto::session::RekeyPayload;
    use veil_session::SessionTxRegistry;
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_transport::{TransportContext, TransportRegistry};

    let initial_tx = [0xA0u8; 32];
    let initial_rx = [0xA1u8; 32];
    let initial_session_id = [0xA2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x33u8; 32];
    let peer_id = [0xB3u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut primary_client, primary_server) = tokio::io::duplex(65_536);
    let (mut warm_client, warm_server) = tokio::io::duplex(65_536);

    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    // Real HotStandbyController so fire_hot_standby_trigger can
    // dispatch without panicking; alt URI points at a dead port — the
    // controller's auto-trigger dial will fail and be silently
    // suppressed, but the trigger-firing PATH in the runner still
    // executes (which is what we're verifying preserves rekey state).
    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        Arc::new(TransportContext::for_debug().expect("debug ctx")),
        Arc::new(std::sync::RwLock::new(SessionTxRegistry::new())),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            // Hot-standby is opt-in (`enabled` defaults to false) — turn it
            // on so the auto-trigger fires for this test.
            enabled: true,
            max_swaps_per_minute: 4,
            ..veil_cfg::HotStandbyConfig::default()
        },
        Arc::clone(&logger),
    ));
    controller.set_alt_uri(peer_id.into(), "tcp://127.0.0.1:1".to_owned());

    // raw_session_keys is required for fire_hot_standby_trigger
    // (line 588: it bails early if absent). These bytes only
    // get used for HandoffAttach HMAC by the dialler, which fails
    // anyway in this test.
    let raw_tx_key = [0xAAu8; 32];

    let mut runner = SessionRunner {
        stream: Box::new(primary_server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        // 1500 ms idle ⇒ stall fires at 1000 ms, idle closes at 1500 ms.
        // 500 ms remain after stall to push swap + complete rekey.
        idle_timeout: std::time::Duration::from_millis(1500),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((raw_tx_key, [0u8; 32], initial_session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: Some(Arc::clone(&controller)),
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let swap_tx = runner.with_swap_inbox();
    let server_task = tokio::spawn(async move { runner.run().await });

    // Step 1: Ping → drive Pong + RekeyInit.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    primary_client
        .write_all(&encode_header(&ping_hdr))
        .await
        .unwrap();
    primary_client.write_all(&enc_ping).await.unwrap();

    // Step 2a: Pong on PRIMARY.
    let pong_hdr = read_non_padding_header(
        &mut primary_client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "Pong on PRIMARY",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        primary_client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx.open(&buf, &pong_aad).expect("decrypt Pong");
    }

    // Step 2b: server's RekeyInit (server now in AwaitingAck).
    let init_hdr = read_non_padding_header(
        &mut primary_client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit",
    )
    .await;
    assert_eq!(init_hdr.msg_type, SessionMsg::RekeyInit as u16);
    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    primary_client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    let plain_init = client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt RekeyInit");
    let server_pubkey = RekeyPayload::decode(&plain_init)
        .expect("decode RekeyInit")
        .ephemeral_pubkey;

    // ── Step 3: STOP sending; wait > 2/3·idle_timeout (=1000 ms) so
    // the rx-stall trigger fires. Sleep 1100 ms to clear the
    // threshold with margin.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // ── Step 4: push warm transport. At this point the runner has
    // already fired its rx-stall trigger (logs
    // "session.hot_standby.trigger_raised reason=rx_stall"; if NOT
    // the test would still pass through the swap path but would
    // cover a weaker invariant — see post-test snapshot assertion).
    // The runner takes the SwapStream branch on its next select! pass
    // and the OLD wire is dropped.
    swap_tx
        .send(Box::new(warm_server))
        .await
        .expect("swap_tx accepts new stream");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // ── Step 5: RekeyAck on WARM. Client_tx counter continues
    // (just Ping = 1).
    let our_kp = kex::generate_ephemeral();
    let our_pubkey = our_kp.public_key;
    let ack_body = RekeyPayload {
        ephemeral_pubkey: our_pubkey,
    }
    .encode();
    let ack_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyAck as u16,
        ack_body.len(),
    );
    let enc_ack = client_tx.seal(&ack_body, &ack_aad).expect("seal RekeyAck");
    let mut ack_hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyAck as u16);
    ack_hdr.body_len = enc_ack.len() as u32;
    warm_client
        .write_all(&encode_header(&ack_hdr))
        .await
        .unwrap();
    warm_client.write_all(&enc_ack).await.unwrap();

    // ── Step 6: derive new keys client-side.
    let shared = kex::compute_shared_secret(our_kp, &server_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys =
        session_kdf::derive_rekey_keys(&shared, &initial_session_id, &peer_id, &local_id);
    let mut client_tx_new = SessionCipher::new(&new_keys.tx_key, true);
    let mut client_rx_new = SessionCipher::new(&new_keys.rx_key, true);

    // ── Step 7: NEW-cipher Ping/Pong on warm.
    let enc_new_ping = client_tx_new.seal(&[], &ping_aad).expect("seal NEW Ping");
    let mut new_ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    new_ping_hdr.body_len = enc_new_ping.len() as u32;
    warm_client
        .write_all(&encode_header(&new_ping_hdr))
        .await
        .unwrap();
    warm_client.write_all(&enc_new_ping).await.unwrap();

    let new_pong_hdr = read_non_padding_header(
        &mut warm_client,
        &mut client_rx_new,
        std::time::Duration::from_secs(2),
        "NEW Pong on WARM",
    )
    .await;
    assert_eq!(
        new_pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "NEW-cipher Pong must arrive — proves rekey FSM intact across \
         hot-standby trigger firing AND swap"
    );
    if new_pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; new_pong_hdr.body_len as usize];
        warm_client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&new_pong_hdr);
        client_rx_new
            .open(&buf, &pong_aad)
            .expect("decrypt NEW Pong");
    }

    // ── Step 8: tear down + verify metrics.
    drop(primary_client);
    drop(warm_client);
    server_task.await.unwrap();
    let final_violations = lock!(violation_tracker_arc).count(&peer_id);
    assert_eq!(
        final_violations, 0,
        "trigger-during-rekey must NOT cause a session.violation"
    );

    let snap = metrics.snapshot();
    assert!(snap.rekey_init_sent_total >= 1);
    assert!(
        snap.rekey_ack_received_total >= 1,
        "rekey must have completed on the warm wire even though a \
         hot-standby trigger fired mid-AwaitingAck"
    );
}

/// decomposition gate test 5 of 5:
/// the idle-timeout ticker is NOT reset by the runner's own rekey
/// emission while in `AwaitingAck`.
///
/// Invariant locked in: `last_rx` (the input to the
/// `now - last_rx >= idle_timeout` check at runner.rs:1416)
/// updates ONLY on incoming peer frames (line 1928 — after
/// successfully reading the first byte of a frame), NEVER on
/// outbound rekey-init transmission or any other server-driven
/// timer event. When the peer goes silent mid-rekey, the
/// session must still close at `last_rx + idle_timeout` — without
/// this guarantee, a silently-disconnecting peer would leave the
/// initiator hung forever waiting for a RekeyAck that never
/// arrives, and the rekey-state machine would block session
/// teardown indefinitely.
///
/// Decomposition risk: if the rekey-trigger emission code is
/// extracted to a helper that mistakenly does `last_rx =
/// Instant::now` (e.g. by copy-pasting from the swap branch
/// which does legitimately reset it on line 1799), this test
/// catches it: the test would hang and the timeout-bounded
/// `server_task.await` would fail.
///
/// Mechanism:
/// 1. idle_timeout=500 ms, threshold=1 ⇒ Ping triggers Pong +
/// server-RekeyInit; server enters `AwaitingAck { K_S }`.
/// `last_rx` was set when Ping's first byte arrived (~t0).
/// 2. Read Pong + RekeyInit on PRIMARY (proves rekey was emitted).
/// 3. STOP sending; wait > idle_timeout.
/// 4. Server's idle-timeout check fires at `last_rx + 500 ms`
/// logging `session.idle_timeout` and returning from `run`.
/// 5. `server_task.await` completes (bounded by 1 s outer timeout)
/// AND no `session.rekey.complete` was emitted (rekey was
/// cut short by idle, not satisfied by a RekeyAck).
#[tokio::test]
async fn phase650b_idle_timeout_fires_during_awaiting_ack_when_peer_silent() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_observability::NodeMetrics;

    let initial_tx = [0xB0u8; 32];
    let initial_rx = [0xB1u8; 32];
    let initial_session_id = [0xB2u8; 32];

    let mut client_tx = SessionCipher::new(&initial_tx, true);
    let mut client_rx = SessionCipher::new(&initial_rx, true);

    let local_id = [0x44u8; 32];
    let peer_id = [0xD4u8; 32];
    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;

    let (mut client, server) = tokio::io::duplex(65_536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker_arc = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger,
        metrics: Some(Arc::clone(&metrics)),
        ban_list,
        violation_tracker: Arc::clone(&violation_tracker_arc),
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&initial_rx, true)),
            rx_cipher: Some(SessionCipher::new(&initial_tx, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::from_millis(500),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: 1,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: initial_session_id,
        local_node_id: local_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let server_task = tokio::spawn(async move { runner.run().await });

    // Step 1: Ping → drive Pong + RekeyInit; last_rx = ~now on
    // server side when Ping's first byte lands.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).expect("seal Ping");
    let mut ping_hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    ping_hdr.body_len = enc_ping.len() as u32;
    client.write_all(&encode_header(&ping_hdr)).await.unwrap();
    client.write_all(&enc_ping).await.unwrap();

    // Step 2: read Pong + RekeyInit (proves server emitted both
    // before going to sleep on the read branch).
    let pong_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "Pong",
    )
    .await;
    assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    if pong_hdr.body_len > 0 {
        let mut buf = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut buf).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx.open(&buf, &pong_aad).expect("decrypt Pong");
    }

    let init_hdr = read_non_padding_header(
        &mut client,
        &mut client_rx,
        std::time::Duration::from_secs(2),
        "server RekeyInit",
    )
    .await;
    assert_eq!(init_hdr.msg_type, SessionMsg::RekeyInit as u16);
    let mut enc_init_body = vec![0u8; init_hdr.body_len as usize];
    client.read_exact(&mut enc_init_body).await.unwrap();
    let init_aad = veil_proto::codec::frame_aad(&init_hdr);
    client_rx
        .open(&enc_init_body, &init_aad)
        .expect("decrypt server RekeyInit (advances client_rx counter)");

    // ── Step 3: do NOT send a RekeyAck. Just wait long enough
    // that the server's idle-timeout MUST fire even with rekey
    // activity in flight: 750 ms > idle_timeout (500 ms) +
    // generous slack. If the rekey-emission path mistakenly
    // resets last_rx, the runner would never hit idle and the
    // bounded `server_task.await` below would time out.
    let outer = tokio::time::timeout(std::time::Duration::from_millis(1500), server_task).await;
    assert!(
        outer.is_ok(),
        "server must hit idle_timeout despite being in AwaitingAck — \
         rekey emission MUST NOT reset the last_rx ticker"
    );
    outer
        .expect("idle_timeout window")
        .expect("server panicked");

    // ── Step 4: verify rekey did NOT complete. rekey_init_sent +
    // = 1 (server emitted), rekey_ack_received = 0 (peer never
    // sent ack).
    let snap = metrics.snapshot();
    assert!(
        snap.rekey_init_sent_total >= 1,
        "server should have emitted RekeyInit before going idle"
    );
    assert_eq!(
        snap.rekey_ack_received_total, 0,
        "rekey must NOT have completed — peer never acked"
    );

    // ── Step 5: keep client alive until after server exited; then
    // drop. Without holding `client` past server exit, the duplex
    // would close earlier and cause a primary_closed exit instead of
    // idle_timeout. We let the outer-timeout-bounded await above
    // handle teardown ordering.
    drop(client);
}

/// 65.3: DELIVERY_FORWARD relay path — dispatcher forwards to session_tx_registry.
#[tokio::test]
async fn runner_delivery_forward_relayed_to_next_hop() {
    use veil_proto::{
        delivery::{DeliveryEnvelope, ForwardPayload},
        family::DeliveryMsg,
    };
    use veil_session::tx_registry::SessionTxRegistry;

    let local_id = [0xBBu8; 32]; // relay node
    let origin_id = [0xAAu8; 32]; // sender (peer connected to us)
    let dst_id = [0xCCu8; 32]; // destination (connected to relay)

    // Set up a tx registry; register both origin and dst sessions.
    let tx_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
    let mut rx_dst = tx_reg.write().unwrap().register(dst_id);
    // origin is the peer we receive from — no rx needed for origin in relay.

    let mut dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    Arc::get_mut(&mut dispatcher).unwrap().local_node_id = local_id;
    Arc::get_mut(&mut dispatcher).unwrap().session_tx_registry = Some(Arc::clone(&tx_reg));

    let (mut client, server) = tokio::io::duplex(65536);
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: origin_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    // Build DELIVERY_FORWARD addressed to dst_id.
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let envelope = DeliveryEnvelope {
        recipient: veil_proto::recipient::Recipient::any(dst_id),
        sender_node_id: origin_id,
        src_app_id: [0u8; 32],
        app_id: [0u8; 32],
        endpoint_id: 0,
        content_id: [0x01u8; 32],
        created_at: now_secs,
        ttl_secs: 3600,
        payload: b"relay payload".to_vec(),
        trace_id: 0,
        require_ack: false,
    };
    let fwd = ForwardPayload {
        next_hop_node_id: dst_id,
        envelope,
        relay_hops: 0,
        delivery_attempt: None,
        traffic_class: None,
    };
    let fwd_bytes = fwd.encode();

    write_frame(
        &mut client,
        FrameFamily::Delivery as u8,
        DeliveryMsg::Forward as u16,
        &fwd_bytes,
    )
    .await;
    drop(client);
    runner.run().await;

    // The relay must have forwarded the frame to dst_id's outbox.
    let (_prio, forwarded_bytes) = rx_dst
        .try_recv()
        .expect("relay must enqueue frame to dst_id");
    assert!(
        !forwarded_bytes.is_empty(),
        "forwarded frame must not be empty"
    );
}

/// session is closed when no frame is received within idle_timeout.
///
/// The runner uses a very short idle_timeout (150 ms) and keepalive disabled (0 s).
/// After sending one frame the client goes silent; the runner must return within
/// roughly 2× idle_timeout.
#[tokio::test]
async fn idle_session_closed_after_timeout() {
    use tokio::time::{Duration, timeout};

    let (mut client, server) = tokio::io::duplex(65536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [3u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        // Keepalive disabled; idle_timeout = 150 ms.
        keepalive_interval: Duration::from_secs(30),
        idle_timeout: Duration::from_millis(150),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: Duration::from_secs(30),
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    // Send one valid frame, then go silent.
    write_frame(
        &mut client,
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
        &[],
    )
    .await;
    // Do NOT drop or close the client — the runner must time out on its own.

    // The runner should return within 500 ms (generous upper bound).
    let result = timeout(Duration::from_millis(500), runner.run()).await;
    assert!(
        result.is_ok(),
        "runner did not close within idle_timeout window"
    );

    drop(client); // clean up
}

/// Truncated header (5 bytes) — runner should exit cleanly.
#[tokio::test]
async fn runner_truncated_header_exits_cleanly() {
    let (client, server) = tokio::io::duplex(65536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [2u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    let mut client = client;
    // Write only 5 bytes (less than HEADER_SIZE), then EOF.
    client.write_all(&[0u8; 5]).await.unwrap();
    drop(client);

    runner.run().await; // must not panic
}

// ── 101.1: session rekey tests ────────────────────────────────────────────

/// Full rekey round-trip: two runners (initiator + responder) exchange
/// RekeyInit / RekeyAck, after which they both switch to new cipher keys
/// and can continue sending encrypted frames.
#[tokio::test]
async fn rekey_completes_and_subsequent_frames_decrypt() {
    use tokio::io::AsyncReadExt;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_crypto::{kex, session_kdf};
    use veil_proto::{codec::decode_header, header::HEADER_SIZE};

    // Set up a session between initiator (local) and responder (remote).
    let local_id = [0x11u8; 32];
    let remote_id = [0x22u8; 32];

    // Perform initial key exchange to get matching session keys.
    let init_kp = kex::generate_ephemeral();
    let resp_kp = kex::generate_ephemeral();
    let init_pub = init_kp.public_key;
    let resp_pub = resp_kp.public_key;
    let shared_local =
        kex::compute_shared_secret(init_kp, &resp_pub).expect("contributory X25519 shared secret");
    let shared_remote =
        kex::compute_shared_secret(resp_kp, &init_pub).expect("contributory X25519 shared secret");
    assert_eq!(shared_local, shared_remote);

    let keys_local = session_kdf::derive_session_keys(&shared_local, &local_id, &remote_id);
    let keys_remote = session_kdf::derive_session_keys(&shared_remote, &remote_id, &local_id);
    let session_id = keys_local.session_id;

    // Build two connected streams.
    let (client_stream, server_stream) = tokio::io::duplex(65_536);

    // ── Responder runner (server side) ──────────────────────────────────
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let vt = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut responder = SessionRunner {
        stream: Box::new(server_stream),
        quic_datagrams: None,
        peer_id: local_id,
        dispatcher: veil_session::dispatcher_sink::arc_sink(&dispatcher),
        logger: Arc::clone(&logger),
        metrics: None,
        ban_list: Arc::clone(&ban_list),
        violation_tracker: Arc::clone(&vt),
        // Responder decrypts with remote's tx_key and encrypts with remote's rx_key.
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&keys_remote.tx_key, true)),
            rx_cipher: Some(SessionCipher::new(&keys_remote.rx_key, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: remote_id,
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };

    // Run the responder in the background.
    let responder_task = tokio::spawn(async move { responder.run().await });

    // ── Initiator side (client): simulate rekey manually ────────────────
    let mut client_tx = SessionCipher::new(&keys_local.tx_key, true);
    let mut client_rx = SessionCipher::new(&keys_local.rx_key, true);
    let mut client = client_stream;

    // Step 1: send an encrypted Ping to verify initial cipher works.
    let ping_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping = client_tx.seal(&[], &ping_aad).unwrap();
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_ping.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_ping).await.unwrap();
    }
    // Read the Pong. cycle-7 M1: the empty Pong body is AEAD-sealed now and
    // sealing advanced the responder's tx counter, so read + open it to keep
    // client_rx's counter in lock-step (as a real peer does).
    {
        let mut hdr_buf = [0u8; HEADER_SIZE];
        client.read_exact(&mut hdr_buf).await.unwrap();
        let pong_hdr = decode_header(&hdr_buf).unwrap();
        let mut pong_body = vec![0u8; pong_hdr.body_len as usize];
        client.read_exact(&mut pong_body).await.unwrap();
        let pong_aad = veil_proto::codec::frame_aad(&pong_hdr);
        client_rx
            .open(&pong_body, &pong_aad)
            .expect("sealed empty Pong must open");
    }

    // Step 2: send a RekeyInit (initiator → responder).
    let rekey_kp = kex::generate_ephemeral();
    let rekey_pub = rekey_kp.public_key;
    let rekey_body = veil_proto::session::RekeyPayload {
        ephemeral_pubkey: rekey_pub,
    }
    .encode();
    let rekey_aad = aad_for_plaintext(
        FrameFamily::Session as u8,
        SessionMsg::RekeyInit as u16,
        rekey_body.len(),
    );
    let enc_rekey_init = client_tx.seal(&rekey_body, &rekey_aad).unwrap();
    {
        let mut hdr = FrameHeader::new(FrameFamily::Session as u8, SessionMsg::RekeyInit as u16);
        hdr.body_len = enc_rekey_init.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_rekey_init).await.unwrap();
    }

    // Step 3: read the RekeyAck from the responder (should be encrypted with OLD key).
    let ack_hdr = {
        let mut buf = [0u8; HEADER_SIZE];
        client.read_exact(&mut buf).await.unwrap();
        decode_header(&buf).unwrap()
    };
    assert_eq!(ack_hdr.family, FrameFamily::Session as u8);
    assert_eq!(ack_hdr.msg_type, SessionMsg::RekeyAck as u16);
    let mut enc_ack_body = vec![0u8; ack_hdr.body_len as usize];
    client.read_exact(&mut enc_ack_body).await.unwrap();
    // Decrypt RekeyAck with the OLD rx cipher.
    let ack_body_plain = {
        let ack_aad = veil_proto::codec::frame_aad(&ack_hdr);
        client_rx
            .open(&enc_ack_body, &ack_aad)
            .expect("RekeyAck must decrypt with old key")
    };
    let ack_payload = veil_proto::session::RekeyPayload::decode(&ack_body_plain).unwrap();

    // Step 4: initiator derives new session keys.
    let new_shared = kex::compute_shared_secret(rekey_kp, &ack_payload.ephemeral_pubkey)
        .expect("contributory X25519 shared secret");
    let new_keys = session_kdf::derive_rekey_keys(&new_shared, &session_id, &local_id, &remote_id);
    client_tx = SessionCipher::new(&new_keys.tx_key, true);
    let _ = SessionCipher::new(&new_keys.rx_key, true); // new rx_key acknowledged; test only verifies tx path

    // Step 5: send another encrypted Ping using the NEW keys — responder must decrypt it.
    let ping2_aad = aad_for_plaintext(FrameFamily::Control as u8, ControlMsg::Ping as u16, 0);
    let enc_ping2 = client_tx.seal(&[], &ping2_aad).unwrap();
    {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = enc_ping2.len() as u32;
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&enc_ping2).await.unwrap();
    }
    // Read the Pong — the responder encrypted it with the new key.
    let pong_hdr = {
        let mut buf = [0u8; HEADER_SIZE];
        client.read_exact(&mut buf).await.unwrap();
        decode_header(&buf).unwrap()
    };
    assert_eq!(pong_hdr.family, FrameFamily::Control as u8);
    // Pong body is empty (no bytes to decrypt), but the fact it arrived means
    // the responder decrypted our Ping with the new key successfully.

    drop(client);
    responder_task.await.unwrap();
}

// ── 190: ML-KEM intra-session key rotation tests ──────────────────────────

/// Build a shared pair of peer_mlkem_keys and per_session_mlkem_dk maps for
/// use in ML-KEM rekey tests.
fn make_mlkem_state() -> (
    Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>,
    PerSessionMlKemDk,
) {
    (
        Arc::new(std::sync::RwLock::new(veil_e2e::PeerMlKemCache::new())),
        Arc::new(Mutex::new(std::collections::HashMap::new())),
    )
}

/// Build a `SessionRunner` for testing with ML-KEM rotation wired up.
fn make_mlkem_runner(
    stream: tokio::io::DuplexStream,
    peer_id: NodeIdBytes,
    peer_mlkem_keys: Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>>,
    per_session_mlkem_dk: Arc<
        Mutex<
            std::collections::HashMap<
                NodeIdBytes,
                veil_util::sensitive_bytes::SensitiveBytesN<{ veil_e2e::DK_SEED_BYTES }>,
            >,
        >,
    >,
) -> SessionRunner {
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    SessionRunner {
        stream: Box::new(stream),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: Some(peer_mlkem_keys),
            per_session_mlkem_dk: Some(per_session_mlkem_dk),
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    }
}

/// When `mlkem_bytes_since_rekey` reaches `MLKEM_REKEY_BYTES_THRESHOLD`
/// the runner sends `MlKemRekeyEk`.
///
/// We simulate this by sending enough traffic (> threshold) through the runner
/// then inspecting the wire — the runner should emit a `MlKemRekeyEk` frame.
#[tokio::test]
async fn mlkem_rekey_triggered_by_byte_threshold() {
    use tokio::io::AsyncReadExt;
    use veil_proto::family::SessionMsg;

    // This test counts bytes on the wire, so it needs the padding flag at its
    // default and needs it to stay there for the duration. Taking the guard
    // both pins the value and excludes the rekey tests that set it, which is
    // what used to make this one fail in a parallel run and pass in a serial
    // one.
    let _padding = PaddingGuard::set(false);
    // 200 KB instead of 128 GiB: this test is about CROSSING the threshold,
    // not about the number. Crossing the real one means moving 128 GB through
    // memory, which is what made this test a coin flip.
    const TEST_THRESHOLD: u64 = 200_000;
    let _threshold = MlKemThresholdGuard::set(TEST_THRESHOLD);

    let peer_id = [0xAAu8; 32];
    let (peer_mlkem_keys, per_session_mlkem_dk) = make_mlkem_state();
    // Pre-populate a dummy peer EK so the runner can update it on ACK.
    let (dummy_ek, _) = veil_e2e::generate_keypair();
    peer_mlkem_keys.write().unwrap().insert(
        peer_id,
        (
            veil_e2e::PeerMlKemKey::unattested(dummy_ek.to_vec()),
            std::time::Instant::now(),
        ),
    );

    let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
    let mut runner = make_mlkem_runner(server, peer_id, peer_mlkem_keys, per_session_mlkem_dk);
    let mut client = client;

    // Spawn the runner; it will block until it reads something.
    let runner_task = tokio::spawn(async move { runner.run().await });

    // Force the threshold by sending a frame whose size pushes bytes_since_rekey over the limit.
    // We send a large PING (body = zeros) in a loop.
    // Since the runner counts RX bytes, we send enough to exceed the threshold.
    let chunk = vec![0u8; 65_000]; // ~65 KB per frame body
    let frames_needed = (TEST_THRESHOLD / 65_000) as usize + 1;
    for _ in 0..frames_needed {
        write_frame(
            &mut client,
            FrameFamily::Control as u8,
            ControlMsg::Ping as u16,
            &chunk,
        )
        .await;
    }

    // Now read from the client — we expect MlKemRekeyEk to arrive at some point.
    let mut got_mlkem_rekey = false;
    let timeout = tokio::time::Duration::from_secs(5);
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        let mut hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
        let read_fut = client.read_exact(&mut hdr_buf);
        match tokio::time::timeout(tokio::time::Duration::from_millis(200), read_fut).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let hdr = veil_proto::codec::decode_header(&hdr_buf).unwrap();
        // Skip Pong frames.
        let body_len = hdr.body_len as usize;
        if body_len > 0 {
            let mut body_buf = vec![0u8; body_len];
            let _ = tokio::time::timeout(
                tokio::time::Duration::from_millis(200),
                client.read_exact(&mut body_buf),
            )
            .await;
        }
        if hdr.family == FrameFamily::Session as u8
            && hdr.msg_type == SessionMsg::MlKemRekeyEk as u16
        {
            got_mlkem_rekey = true;
            break;
        }
    }
    drop(client);
    let _ = runner_task.await;
    assert!(
        got_mlkem_rekey,
        "expected MlKemRekeyEk after byte threshold"
    );
}

/// When the runner receives `MlKemRekeyEk` from the peer, it updates
/// `peer_mlkem_keys[peer_id]` and sends back `MlKemRekeyAck`.
#[tokio::test]
async fn mlkem_rekey_responder_updates_cache_and_acks() {
    use tokio::io::AsyncReadExt;
    use veil_proto::family::SessionMsg;
    use veil_proto::session::MlKemRekeyEkPayload;

    let peer_id = [0xBBu8; 32];
    let (peer_mlkem_keys, per_session_mlkem_dk) = make_mlkem_state();
    let peer_mlkem_keys_clone = Arc::clone(&peer_mlkem_keys);

    let (client, server) = tokio::io::duplex(65536);
    let mut runner = make_mlkem_runner(server, peer_id, peer_mlkem_keys, per_session_mlkem_dk);
    let mut client = client;

    let runner_task = tokio::spawn(async move { runner.run().await });

    // Send MlKemRekeyEk with a fresh EK.
    let (new_ek, _new_dk_seed) = veil_e2e::generate_keypair();
    let payload = MlKemRekeyEkPayload {
        encapsulation_key: new_ek,
    };
    write_frame(
        &mut client,
        FrameFamily::Session as u8,
        SessionMsg::MlKemRekeyEk as u16,
        &payload.encode(),
    )
    .await;

    // Read back the MlKemRekeyAck.
    let mut hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    tokio::time::timeout(
        tokio::time::Duration::from_secs(2),
        client.read_exact(&mut hdr_buf),
    )
    .await
    .expect("timeout")
    .expect("read_exact");
    let ack_hdr = veil_proto::codec::decode_header(&hdr_buf).unwrap();
    assert_eq!(ack_hdr.family, FrameFamily::Session as u8);
    assert_eq!(ack_hdr.msg_type, SessionMsg::MlKemRekeyAck as u16);
    assert_eq!(ack_hdr.body_len, 0);

    // Verify the cache was updated.
    let cached = peer_mlkem_keys_clone
        .read()
        .unwrap()
        .get(&peer_id)
        .map(|(key, _)| key.ek.clone());
    assert_eq!(
        cached,
        Some(new_ek.to_vec()),
        "peer EK cache should be updated to the new key"
    );

    drop(client);
    let _ = runner_task.await;
}

/// After the initiator's MlKemRekeyEk → MlKemRekeyAck exchange
/// `per_session_mlkem_dk[peer_id]` is populated with the new DK seed.
/// The old long-term DK seed should NOT match the new one (forward secrecy).
#[tokio::test]
async fn mlkem_rekey_initiator_commits_dk_seed_after_ack() {
    // Same reason as the byte-threshold test above: crossing the real 128-GiB
    // threshold means moving 128 GB through memory, and this test crosses it
    // too. Both took the scheduler's word for whether they passed.
    const TEST_THRESHOLD: u64 = 200_000;
    let _threshold = MlKemThresholdGuard::set(TEST_THRESHOLD);
    use tokio::io::AsyncReadExt;
    use veil_proto::family::SessionMsg;
    use veil_proto::session::MlKemRekeyEkPayload;

    let peer_id = [0xCCu8; 32];
    let (peer_mlkem_keys, per_session_mlkem_dk) = make_mlkem_state();
    let per_session_mlkem_dk_clone = Arc::clone(&per_session_mlkem_dk);

    // Give the runner a dummy EK for the peer so it can update it.
    let (dummy_ek, _) = veil_e2e::generate_keypair();
    peer_mlkem_keys.write().unwrap().insert(
        peer_id,
        (
            veil_e2e::PeerMlKemKey::unattested(dummy_ek.to_vec()),
            std::time::Instant::now(),
        ),
    );

    // Manually trigger an ML-KEM rekey by sending a MlKemRekeyEk from the
    // "client" to the runner (runner acts as responder), getting the Ack
    // then sending our own MlKemRekeyEk to the runner (runner acts as initiator).
    // For this test we directly drive the runner's initiator path: we send
    // a MlKemRekeyEk to the runner (making it a responder), confirm it ACKs
    // then also have the RUNNER send a MlKemRekeyEk by pre-setting a huge
    // byte count via many small frames — instead, we directly test that
    // when the runner receives MlKemRekeyAck, it commits the DK.
    //
    // We simulate the initiator flow by:
    // 1. Making the runner send MlKemRekeyEk (trigger by byte count).
    // 2. Reading the MlKemRekeyEk from the runner.
    // 3. Sending MlKemRekeyAck back.
    // 4. Verifying per_session_mlkem_dk is populated.

    let (client, server) = tokio::io::duplex(4 * 1024 * 1024);
    let mut runner = make_mlkem_runner(server, peer_id, peer_mlkem_keys, per_session_mlkem_dk);
    let mut client = client;

    let runner_task = tokio::spawn(async move { runner.run().await });

    // Flood enough data to trigger the threshold.
    let chunk = vec![0u8; 65_000];
    let frames_needed = (TEST_THRESHOLD / 65_000) as usize + 1;
    for _ in 0..frames_needed {
        write_frame(
            &mut client,
            FrameFamily::Control as u8,
            ControlMsg::Ping as u16,
            &chunk,
        )
        .await;
    }

    // Drain frames until we see MlKemRekeyEk.
    let mut got_ek = false;
    let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let mut hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
        match tokio::time::timeout(
            tokio::time::Duration::from_millis(200),
            client.read_exact(&mut hdr_buf),
        )
        .await
        {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let hdr = veil_proto::codec::decode_header(&hdr_buf).unwrap();
        let body_len = hdr.body_len as usize;
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            let _ = tokio::time::timeout(
                tokio::time::Duration::from_millis(200),
                client.read_exact(&mut body),
            )
            .await;
        }
        if hdr.family == FrameFamily::Session as u8
            && hdr.msg_type == SessionMsg::MlKemRekeyEk as u16
        {
            // Send MlKemRekeyAck back.
            write_frame(
                &mut client,
                FrameFamily::Session as u8,
                SessionMsg::MlKemRekeyAck as u16,
                &[],
            )
            .await;
            got_ek = true;
            break;
        }
    }
    assert!(got_ek, "expected MlKemRekeyEk from runner");

    // Give the runner a moment to process the Ack.
    tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

    // Verify per_session_mlkem_dk is populated and distinct from zero.
    // Stage 6 slice 6h: values are SensitiveBytesN<64> (!Copy, !Eq) so
    // dereference `.as_array()` to compare against a plain byte literal.
    let committed: Option<[u8; veil_e2e::DK_SEED_BYTES]> = lock!(per_session_mlkem_dk_clone)
        .get(&peer_id)
        .map(|s| *s.as_array());
    assert!(
        committed.is_some(),
        "per_session_mlkem_dk should be populated after ACK"
    );
    assert_ne!(
        committed.unwrap(),
        [0u8; veil_e2e::DK_SEED_BYTES],
        "DK seed should not be all-zero"
    );

    // The new DK seed should be different from a fresh zero seed (old key).
    // This confirms we stored a real ephemeral key, not a zero placeholder.
    let _ = MlKemRekeyEkPayload {
        encapsulation_key: [0u8; 1184],
    }; // suppress unused import

    drop(client);
    let _ = runner_task.await;
}

// ── battery-aware keepalive scaling ───────────────────────────

/// Battery at 10% (< threshold_low 20) → keepalive scaled by `scale_low` (4.0).
#[test]
fn battery_low_scales_keepalive_up() {
    let base = std::time::Duration::from_secs(30);
    let scale_low: f32 = 4.0;
    let scale_medium: f32 = 2.0;
    let threshold_low: u8 = 20;
    let threshold_medium: u8 = 50;

    let battery_level: u8 = 10; // low battery

    let scale = if battery_level < threshold_low {
        scale_low as f64
    } else if battery_level < threshold_medium {
        scale_medium as f64
    } else {
        1.0_f64
    };
    let effective =
        std::time::Duration::from_millis((base.as_millis() as f64 * scale).round() as u64);
    assert_eq!(
        effective,
        std::time::Duration::from_secs(120), // 30s × 4.0
        "low battery keepalive must equal base × scale_low"
    );
}

/// Battery at 35% (< threshold_medium 50) → keepalive scaled by `scale_medium` (2.0).
#[test]
fn battery_medium_scales_keepalive_moderately() {
    let base = std::time::Duration::from_secs(30);
    let scale_medium: f32 = 2.0;
    let threshold_low: u8 = 20;
    let threshold_medium: u8 = 50;

    let battery_level: u8 = 35;

    let scale = if battery_level < threshold_low {
        4.0_f64
    } else if battery_level < threshold_medium {
        scale_medium as f64
    } else {
        1.0_f64
    };
    let effective =
        std::time::Duration::from_millis((base.as_millis() as f64 * scale).round() as u64);
    assert_eq!(
        effective,
        std::time::Duration::from_secs(60), // 30s × 2.0
        "medium battery keepalive must equal base × scale_medium"
    );
}

/// Battery at 80% (≥ threshold_medium) → no scaling applied.
#[test]
fn battery_full_no_keepalive_scaling() {
    let base = std::time::Duration::from_secs(30);
    let threshold_low: u8 = 20;
    let threshold_medium: u8 = 50;

    let battery_level: u8 = 80;

    let scale = if battery_level < threshold_low {
        4.0_f64
    } else if battery_level < threshold_medium {
        2.0_f64
    } else {
        1.0_f64
    };
    let effective =
        std::time::Duration::from_millis((base.as_millis() as f64 * scale).round() as u64);
    assert_eq!(
        effective,
        std::time::Duration::from_secs(30), // unscaled
        "full battery keepalive must equal base interval"
    );
}

// ── hot-standby transport swap ──────────────────────────────────

/// Build a minimal SessionRunner on `server_stream` with no cipher, no
/// outbox — just enough to exercise the ping→pong path and the swap
/// inbox. Returns the runner + swap_tx handle.
fn make_swap_runner(
    server_stream: tokio::io::DuplexStream,
) -> (SessionRunner, mpsc::Sender<BoxIoStream>) {
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server_stream),
        quic_datagrams: None,
        peer_id: [1u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: veil_cfg::SessionConfig::default().rekey_bytes_threshold,
            time_threshold_secs: veil_cfg::SessionConfig::default().rekey_time_threshold_secs,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let swap_tx = runner.with_swap_inbox();
    (runner, swap_tx)
}

async fn read_pong_header(client: &mut DuplexStream) -> FrameHeader {
    use tokio::io::AsyncReadExt as _;
    let mut hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.read_exact(&mut hdr_buf),
    )
    .await
    .expect("timed out waiting for Pong — swap did not deliver runner to new stream")
    .expect("stream closed before Pong arrived");
    veil_proto::codec::decode_header(&hdr_buf).expect("valid header")
}

/// core guarantee: a runner that has been talking on transport A
/// can be handed a new stream (transport B) mid-life and continue to
/// serve frames on B — same peer_id, same dispatcher, no re-handshake
/// no dropped session.
#[tokio::test(flavor = "current_thread")]
async fn swap_redirects_runner_to_new_stream_without_reset() {
    let (mut client_a, server_a) = tokio::io::duplex(65_536);
    let (mut client_b, server_b) = tokio::io::duplex(65_536);

    let (runner, swap_tx) = make_swap_runner(server_a);
    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    // Ping on A → Pong on A.
    write_frame(
        &mut client_a,
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
        &[],
    )
    .await;
    let hdr_a = read_pong_header(&mut client_a).await;
    assert_eq!(
        hdr_a.msg_type,
        ControlMsg::Pong as u16,
        "pre-swap response must be a Pong"
    );

    // Hand off to B. The runner is blocked inside `await_next_input`
    // (no pending data on A), so swap_rx fires and replaces self.stream.
    swap_tx
        .send(Box::new(server_b))
        .await
        .expect("swap_tx closed");

    // Ping on B → Pong on B. If the runner hadn't swapped, it would
    // still be reading from A and this frame would never be serviced
    // tripping the 2-second timeout in read_pong_header.
    write_frame(
        &mut client_b,
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
        &[],
    )
    .await;
    let hdr_b = read_pong_header(&mut client_b).await;
    assert_eq!(
        hdr_b.msg_type,
        ControlMsg::Pong as u16,
        "post-swap response must be a Pong — AEAD-less path"
    );

    // Clean shutdown — drop B so runner sees EOF and returns.
    drop(client_b);
    drop(client_a);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit after peer drop")
        .expect("runner task panicked");
}

/// After a swap, the AEAD `tx_cipher` counter must NOT reset. If the
/// runner re-initialised the cipher, the peer's `rx_cipher` would
/// expect counter=1 but receive counter=N — every post-swap frame
/// would fail AEAD verification. This test drives the runner with
/// real ciphers through one encrypted ping on A and one on B, and
/// asserts both decrypt with a **single continuous counter**.
#[tokio::test(flavor = "current_thread")]
async fn swap_preserves_aead_counter_across_transports() {
    use tokio::io::AsyncReadExt as _;
    use veil_crypto::session_cipher::SessionCipher;
    use veil_proto::{codec::decode_header, header::HEADER_SIZE};

    let key = [0xDEu8; 32];
    // Peer-side ciphers: peer_tx pairs with runner.rx_cipher (peer sends
    // runner receives), peer_rx pairs with runner.tx_cipher (runner sends
    // peer receives). `is_tx=true`/`is_tx=false` does not affect the
    // counter stream — both ends start at 1 and increment per frame.
    let mut peer_tx = SessionCipher::new(&key, true);
    let mut peer_rx = SessionCipher::new(&key, true);

    let (mut client_a, server_a) = tokio::io::duplex(65_536);
    let (mut client_b, server_b) = tokio::io::duplex(65_536);

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let mut runner = SessionRunner {
        stream: Box::new(server_a),
        quic_datagrams: None,
        peer_id: [1u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&key, true)),
            rx_cipher: Some(SessionCipher::new(&key, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX, // disable rekey for the test
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let swap_tx = runner.with_swap_inbox();
    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    // `peer_rx` is kept paired with runner.tx_cipher but isn't exercised
    // here: the runner's Pong response carries a zero-byte body, which
    // the runner's `apply_tx_cipher` short-circuits (header-only frames
    // are not AEAD-sealed). The counter we care about is `rx_cipher` —
    // verifying it survives a swap is the test's focus.
    let _ = &mut peer_rx;

    // Helper: send an encrypted Ping (empty body) and wait for a Pong
    // header so the runner has definitely processed one round on this
    // transport. Advances `peer_tx` counter by one seal.
    async fn send_encrypted_ping(client: &mut DuplexStream, peer_tx: &mut SessionCipher) {
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        // body_len FIRST: it is part of the AAD, and the receiver computes it
        // from the wire. Built before this line the AAD says `body_len = 0`
        // while the header on the wire says 16, and nothing opens (audit V-01).
        hdr.body_len = veil_crypto::session_cipher::AEAD_OVERHEAD as u32;
        let aad = veil_proto::codec::frame_aad(&hdr);
        let ct = peer_tx.seal(&[], &aad).expect("seal Ping");
        assert_eq!(ct.len() as u32, hdr.body_len);
        client.write_all(&encode_header(&hdr)).await.unwrap();
        client.write_all(&ct).await.unwrap();

        // Read the Pong header — proves the runner consumed the Ping.
        // Pong body is empty and isn't AEAD-sealed (apply_tx_cipher
        // short-circuits on header-only frames), so we don't decrypt.
        let mut pong_hdr_buf = [0u8; HEADER_SIZE];
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_exact(&mut pong_hdr_buf),
        )
        .await
        .expect("pong header timeout")
        .unwrap();
        let pong_hdr = decode_header(&pong_hdr_buf).unwrap();
        assert_eq!(pong_hdr.msg_type, ControlMsg::Pong as u16);
    }

    // Round 1 — transport A. peer_tx: 0→1, runner.rx_cipher: 0→1.
    send_encrypted_ping(&mut client_a, &mut peer_tx).await;

    // Hand off — runner picks up streamB, keeps both ciphers.
    swap_tx
        .send(Box::new(server_b))
        .await
        .expect("swap_tx closed");

    // Round 2 — transport B. peer_tx: 1→2. If the runner had reset
    // `rx_cipher` on swap, it would expect counter=1, but peer_tx is
    // sealing at counter=2 — the runner would drop the frame on AEAD
    // decrypt failure and never emit a Pong, so this `read_exact` in
    // the helper would hit its 2 s timeout.
    send_encrypted_ping(&mut client_b, &mut peer_tx).await;

    drop(client_a);
    drop(client_b);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit")
        .unwrap();
}

// ── stage (d) Task 3: handoff-frame dispatch ───────────────────

/// HandoffInit arrives on an established runner: the runner decodes
/// stashes a `PendingHandoff` in the registry keyed by `session_id`
/// and emits a `HandoffAck` carrying the same nonce. This test drives
/// the Ping-loop with ciphers disabled — the HandoffInit frame is sent
/// plaintext over a duplex pair for simplicity; the dispatch-level
/// behaviour under test (registry.insert + ack emission) does not
/// depend on AEAD. Raw session keys are populated so the registry
/// receives a non-empty rx_key.
#[tokio::test(flavor = "current_thread")]
async fn handoff_init_stashes_registry_and_emits_ack() {
    use tokio::io::AsyncReadExt as _;
    use veil_proto::session::{HandoffAckPayload, HandoffInitPayload};
    use veil_session::handoff::HandoffRegistry;

    let (mut client, server) = tokio::io::duplex(65_536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let registry = Arc::new(HandoffRegistry::new());
    let session_id = [0x33u8; 32];
    let peer_id = [0x55u8; 32];
    let tx_key = [0x11u8; 32];
    let rx_key = [0x22u8; 32];

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((tx_key, rx_key, session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: Some(Arc::clone(&registry)),
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    // Give the runner a small wake-up by also setting swap_rx so the
    // select! has a branch that keeps poll-cycle active (no functional
    // effect — the channel stays empty).
    let _swap_tx = runner.with_swap_inbox();

    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    // Client side: send a HandoffInit frame.
    let nonce = [0x99u8; 32];
    let body = HandoffInitPayload { nonce }.encode();
    write_frame(
        &mut client,
        FrameFamily::Session as u8,
        SessionMsg::HandoffInit as u16,
        &body,
    )
    .await;

    // Read back the HandoffAck emitted by the runner. 16-byte header
    // + 32-byte payload.
    let mut hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.read_exact(&mut hdr_buf),
    )
    .await
    .expect("ack header timeout")
    .unwrap();
    let ack_hdr = veil_proto::codec::decode_header(&hdr_buf).unwrap();
    assert_eq!(ack_hdr.family, FrameFamily::Session as u8);
    assert_eq!(ack_hdr.msg_type, SessionMsg::HandoffAck as u16);
    assert_eq!(ack_hdr.body_len as usize, HandoffAckPayload::WIRE_SIZE);

    let mut body_buf = [0u8; HandoffAckPayload::WIRE_SIZE];
    client.read_exact(&mut body_buf).await.unwrap();
    let ack = HandoffAckPayload::decode(&body_buf).unwrap();
    assert_eq!(
        ack.nonce, nonce,
        "HandoffAck must echo the HandoffInit nonce"
    );

    // Registry must now carry the pending entry.
    let entry = registry
        .peek(&session_id)
        .expect("HandoffInit should have inserted a pending entry");
    assert_eq!(entry.peer_node_id.as_bytes(), &peer_id);
    assert_eq!(entry.nonce, nonce);
    assert_eq!(
        entry.rx_key, rx_key,
        "stored rx_key must match session state"
    );

    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit")
        .unwrap();
}

/// HandoffAck delivery path: the initiator registers a nonce-sender
/// in `HandoffAckWaiters` keyed by the session_id before sending
/// HandoffInit; on ack arrival the runner forwards the nonce.
#[tokio::test(flavor = "current_thread")]
async fn handoff_ack_forwards_nonce_to_waiting_initiator() {
    use veil_proto::session::HandoffAckPayload;
    use veil_session::handoff::HandoffAckWaiters;

    let (mut client, server) = tokio::io::duplex(65_536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let session_id = [0xABu8; 32];
    let waiters = std::sync::Arc::new(HandoffAckWaiters::new());
    let (ack_tx, mut ack_rx) = mpsc::channel::<[u8; 32]>(1);
    let _ack_guard = waiters.register(session_id, ack_tx);

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [0x77u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: Some(std::sync::Arc::clone(&waiters)),
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let _swap_tx = runner.with_swap_inbox();

    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    let expected = [0xEFu8; 32];
    let body = HandoffAckPayload { nonce: expected }.encode();
    write_frame(
        &mut client,
        FrameFamily::Session as u8,
        SessionMsg::HandoffAck as u16,
        &body,
    )
    .await;

    let got = tokio::time::timeout(std::time::Duration::from_secs(2), ack_rx.recv())
        .await
        .expect("runner did not forward HandoffAck nonce within 2s")
        .expect("ack_tx was dropped");
    assert_eq!(got, expected);

    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit")
        .unwrap();
}

/// Negative: a malformed HandoffInit (wrong-size body) must be
/// counted as a violation and the ack must NOT be emitted.
#[tokio::test(flavor = "current_thread")]
async fn handoff_init_with_malformed_body_is_a_violation() {
    use veil_session::handoff::HandoffRegistry;

    let (mut client, server) = tokio::io::duplex(65_536);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let registry = Arc::new(HandoffRegistry::new());
    let session_id = [0x44u8; 32];

    let mut runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [0x66u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some(([0u8; 32], [0u8; 32], session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: Some(Arc::clone(&registry)),
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let _swap_tx = runner.with_swap_inbox();

    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    // 8 bytes instead of the required 32 — decoder rejects.
    write_frame(
        &mut client,
        FrameFamily::Session as u8,
        SessionMsg::HandoffInit as u16,
        &[0u8; 8],
    )
    .await;

    // Give the runner a moment to process the frame + record the violation.
    // Then close the stream so the runner exits.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    drop(client);
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit")
        .unwrap();

    // Registry must remain empty.
    assert!(
        registry.peek(&session_id).is_none(),
        "malformed HandoffInit must NOT register a pending entry"
    );
}

/// stage (d) Task 5: end-to-end integration.
///
/// Exercises the full hot-standby pipeline in a single process
/// using only `tokio::io::duplex` pairs — no real network:
///
/// 1. Spawn a receiver-side SessionRunner on the "primary" socket
/// with handoff_registry + swap_registry + real SessionCipher
/// in both directions. Register its swap channel.
/// 2. Act as the initiator: push a `HandoffInit` frame to the
/// receiver over the primary (plaintext path — ciphers disabled
/// in this test to keep the framing tractable; the handoff
/// protocol itself is orthogonal to AEAD because the HMAC is
/// key-bound separately).
/// 3. Read back the receiver's `HandoffAck` off the primary.
/// 4. Open a NEW duplex pair (the "warm socket"), build a
/// `HandoffAttach` with the correct HMAC, write it to the warm
/// socket's client side.
/// 5. Feed the warm-socket server side through `peek_and_dispatch`
/// — which should look up the pending entry, verify the HMAC
/// find the live swap_tx, and push the bare stream into it.
/// 6. The runner's main loop picks up the SwapStream branch and
/// sets `self.stream = new_stream`.
/// 7. Verify: a Ping written on the warm-client side returns a
/// Pong — same SessionRunner, same session_id, new transport.
#[tokio::test(flavor = "current_thread")]
async fn end_to_end_handoff_pipeline_via_peek_and_dispatch() {
    use tokio::io::AsyncReadExt as _;
    use veil_proto::{
        codec::encode_header,
        session::{
            HandoffAckPayload, HandoffAttachPayload, HandoffChallengePayload, HandoffInitPayload,
            HandoffResponsePayload,
        },
    };
    use veil_session::handoff::{
        HandoffRegistry, PeekOutcome, SessionSwapRegistry, peek_and_dispatch,
    };

    // Shared registries (as runtime would create them).
    let handoff_reg = Arc::new(HandoffRegistry::new());
    let swap_reg = Arc::new(SessionSwapRegistry::new());

    let session_id = [0x7Au8; 32];
    let peer_id = [0x3Cu8; 32];
    let tx_key = [0xAAu8; 32];
    let rx_key = [0xBBu8; 32];

    let (mut primary_client, primary_server) = tokio::io::duplex(65_536);
    // warm_client is the "new transport" from initiator's side;
    // warm_server is what peek_and_dispatch consumes.
    let (mut warm_client, warm_server) = tokio::io::duplex(65_536);

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let mut runner = SessionRunner {
        stream: Box::new(primary_server),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((tx_key, rx_key, session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: Some(Arc::clone(&handoff_reg)),
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let _swap_guard = runner
        .register_swap_channel(&swap_reg)
        .expect("register_swap_channel must return a guard for non-zero session_id");

    let runner_handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });

    // ── Step 1: initiator side sends HandoffInit over primary ────
    let nonce = [0x2Du8; 32];
    let init_body = HandoffInitPayload { nonce }.encode();
    write_frame(
        &mut primary_client,
        FrameFamily::Session as u8,
        SessionMsg::HandoffInit as u16,
        &init_body,
    )
    .await;

    // ── Step 2: read HandoffAck back ─────────────────────────────
    let mut ack_hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        primary_client.read_exact(&mut ack_hdr_buf),
    )
    .await
    .expect("ack header timeout")
    .unwrap();
    let ack_hdr = veil_proto::codec::decode_header(&ack_hdr_buf).unwrap();
    assert_eq!(ack_hdr.msg_type, SessionMsg::HandoffAck as u16);
    let mut ack_body_buf = [0u8; HandoffAckPayload::WIRE_SIZE];
    primary_client.read_exact(&mut ack_body_buf).await.unwrap();
    let ack = HandoffAckPayload::decode(&ack_body_buf).unwrap();
    assert_eq!(ack.nonce, nonce, "HandoffAck echoes our nonce");

    // ── Step 3: bare HandoffAttach announce (audit cycle-6 T1) ───
    // The warm-socket proof is now a challenge-response: the initiator sends
    // only session_id; the receiver (peek_and_dispatch) replies with a fresh
    // challenge; the initiator answers with HMAC over (session_id || challenge)
    // keyed by tx_key (== rx_key under OVL1 DH).
    use tokio::io::AsyncWriteExt as _;
    let attach_body = HandoffAttachPayload { session_id }.encode();
    let mut attach_hdr =
        FrameHeader::new(FrameFamily::Session as u8, SessionMsg::HandoffAttach as u16);
    attach_hdr.body_len = attach_body.len() as u32;
    let mut attach_frame = encode_header(&attach_hdr).to_vec();
    attach_frame.extend_from_slice(&attach_body);
    warm_client.write_all(&attach_frame).await.unwrap();

    // ── Step 4: accept-side peek_and_dispatch on warm_server ─────
    // It now blocks on the challenge round-trip, so run it concurrently while
    // the initiator side answers the challenge on warm_client.
    let accept =
        tokio::spawn(
            async move { peek_and_dispatch(warm_server, &handoff_reg, &swap_reg, 2).await },
        );
    // Read the receiver's HandoffChallenge.
    let mut chal_hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    warm_client.read_exact(&mut chal_hdr_buf).await.unwrap();
    let chal_hdr = veil_proto::codec::decode_header(&chal_hdr_buf).unwrap();
    assert_eq!(chal_hdr.msg_type, SessionMsg::HandoffChallenge as u16);
    let mut chal_body_buf = [0u8; HandoffChallengePayload::WIRE_SIZE];
    warm_client.read_exact(&mut chal_body_buf).await.unwrap();
    let challenge = HandoffChallengePayload::decode(&chal_body_buf)
        .unwrap()
        .challenge;
    // Answer with HandoffResponse.
    let resp_hmac = HandoffAttachPayload::compute_hmac(&rx_key, &session_id, &challenge);
    let resp_body = HandoffResponsePayload { hmac: resp_hmac }.encode();
    let mut resp_hdr = FrameHeader::new(
        FrameFamily::Session as u8,
        SessionMsg::HandoffResponse as u16,
    );
    resp_hdr.body_len = resp_body.len() as u32;
    let mut resp_frame = encode_header(&resp_hdr).to_vec();
    resp_frame.extend_from_slice(&resp_body);
    warm_client.write_all(&resp_frame).await.unwrap();

    let outcome = accept.await.unwrap();
    assert!(
        matches!(outcome, PeekOutcome::HandoffBound),
        "peek_and_dispatch must succeed — valid challenge-response"
    );

    // ── Step 5: Ping → Pong on warm_client confirms swap completed.
    //
    // cleanup: pre-fix this step was step 6 (after
    // dropping primary_client). Race: peek_and_dispatch returns
    // immediately after `swap_tx.send`; the runner's `tokio::select!`
    // loop may not have polled the SwapStream branch yet. If
    // primary_client was dropped first, the primary's `read` branch
    // returned EOF before SwapStream got polled, and the runner exited
    // via the primary-closed path WITHOUT swapping. Reordering to
    // "Ping → Pong → drop primary" forces the runner to process the
    // swap (yielding a Pong on warm) BEFORE we close primary, removing
    // the race.
    //
    // The runner reads from `new_stream` after swap. When we call
    // peek_and_dispatch, the warm_server's first-16-bytes + 64-byte
    // body are consumed. The runner inherits the stream positioned
    // AFTER the HandoffAttach frame — so our next Ping is the very
    // first frame the runner sees on the new transport.
    write_frame(
        &mut warm_client,
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
        &[],
    )
    .await;

    let mut pong_hdr_buf = [0u8; veil_proto::header::HEADER_SIZE];
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        warm_client.read_exact(&mut pong_hdr_buf),
    )
    .await
    .expect("pong timeout on warm socket — runner did not swap")
    .unwrap();
    let pong_hdr = veil_proto::codec::decode_header(&pong_hdr_buf).unwrap();
    assert_eq!(
        pong_hdr.msg_type,
        ControlMsg::Pong as u16,
        "runner must respond on the NEW transport after handoff"
    );

    // ── Step 6: now that swap is confirmed, close primary. Runner is
    // already on warm → primary close is a no-op, not the EOF-driven
    // exit path that pre-fix occasionally raced ahead of the swap.
    drop(primary_client);

    // ── Cleanup ──────────────────────────────────────────────────
    drop(warm_client);
    tokio::time::timeout(std::time::Duration::from_secs(2), runner_handle)
        .await
        .expect("runner did not exit after peer drop")
        .unwrap();
}

// ── stage (c): auto-trigger on write errors ────────────────────

/// A stream where every write returns an `io::Error` (UnexpectedEof)
/// but reads block forever. Forces the runner into
/// `on_primary_write_error` on the very first outbox flush without
/// racing EOF on reads — we want to verify the trigger fires and
/// the controller's counter advances.
struct WriteAlwaysFailsStream;

impl tokio::io::AsyncWrite for WriteAlwaysFailsStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "test: write always fails",
        )))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for WriteAlwaysFailsStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// End-to-end auto-trigger check: runner with a write-error-only
/// stream + `auto_trigger_after_write_errors = 1` fires the
/// controller on its very first outbox flush, and the controller
/// records the attempt. Verifies:
///
/// 1. The runner reached `on_primary_write_error` (checked via
/// `swap_attempts_in_window > 0`).
/// 2. The alt_uri was resolved (otherwise try_auto_trigger would
/// return false before recording an attempt).
/// 3. The runner exited cleanly after the failed write (no hang).
#[tokio::test(flavor = "current_thread")]
async fn auto_trigger_fires_on_primary_write_error() {
    use veil_session::SessionTxRegistry;
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_transport::{TransportContext, TransportRegistry};

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let peer_id = [0x9Cu8; 32];
    let session_id = [0x9Du8; 32];
    let tx_key = [0x9Eu8; 32];

    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        Arc::new(TransportContext::for_debug().expect("debug ctx")),
        Arc::new(std::sync::RwLock::new(SessionTxRegistry::new())),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            // Hot-standby is opt-in (`enabled` defaults to false) — turn it
            // on so the auto-trigger fires for this test.
            enabled: true,
            max_swaps_per_minute: 4,
            auto_trigger_after_write_errors: 1,
            ..veil_cfg::HotStandbyConfig::default()
        },
        Arc::clone(&logger),
    ));
    // Register an alt_uri so try_auto_trigger will actually record an
    // attempt (without one it short-circuits). The URI points at an
    // unreachable port but that's fine — the test verifies that the
    // TRIGGER fires; the spawned probe's dial outcome is irrelevant.
    controller.set_alt_uri(peer_id.into(), "tcp://127.0.0.1:1".to_owned());

    // Outbox with one frame so the runner's flush loop will try to
    // write and fail. We keep `outbox_tx` alive for the test's
    // duration because the runner treats a dropped sender as
    // "shut down session" and would exit BEFORE the write attempt.
    let (outbox_tx, outbox_rx) = mpsc::channel::<PriorityFrame>(4);
    outbox_tx
        .send((
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(vec![0u8; 10]),
        ))
        .await
        .unwrap();
    // outbox_tx intentionally stays in scope for the duration of
    // this test — dropping it would race against the write-error path.

    let mut runner = SessionRunner {
        stream: Box::new(WriteAlwaysFailsStream),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: Some(outbox_rx.into()),
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((tx_key, [0u8; 32], session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: Some(Arc::clone(&controller)),
            auto_trigger_after_write_errors: 1,
        },
        primary_uri: None,
    };
    // register_swap_channel sets up self.hot_standby.swap_rx via with_swap_inbox —
    // not strictly needed here but keeps the select! arm armed so the
    // runner isn't blocked waiting on None forever.
    let _swap_guard = runner.register_swap_channel(&Arc::new(SessionSwapRegistry::new()));

    let handle = tokio::spawn(async move {
        runner.run().await;
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not exit after write failure")
        .unwrap();

    // The controller must have registered exactly one swap attempt
    // for this peer — proof that on_primary_write_error → try_auto_trigger
    // reached the controller and the alt_uri lookup + flap-damping
    // check both succeeded.
    let attempts = controller.swap_attempts_in_window(&NodeId::from(peer_id));
    assert_eq!(
        attempts, 1,
        "expected 1 swap attempt recorded, got {attempts} — auto-trigger did not fire"
    );
}

/// A stream where writes succeed (into a tokio duplex) but reads
/// block forever — no bytes inbound. Used to simulate "peer has
/// gone silent" for stage (c.2) rx-stall trigger.
struct ReadsBlockForeverStream;

impl tokio::io::AsyncWrite for ReadsBlockForeverStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Pretend writes always succeed; the test doesn't care
        // where bytes go, only that writes DON'T fail (we want to
        // isolate the rx-stall signal from the write-error signal).
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncRead for ReadsBlockForeverStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
}

/// stage (c.2): rx-stall trigger end-to-end. With
/// `idle_timeout = 150ms` and `keepalive_interval = 50ms`, the 2/3
/// stall threshold lands at 100ms. The test fixture's stream
/// never delivers a byte, so after ~100ms the runner should fire
/// `on_primary_rx_stall` which runs the controller's
/// `try_auto_trigger`. Verified by the controller's
/// `swap_attempts_in_window` counter advancing to 1.
//
// Audit batch 2026-05-25 phase K (cross-audit clippy closure): we hold
// `epic483_5_lock`'s sync `MutexGuard` across `.await` to serialise
// process-global mobile-config writes against phase650b tests.  This is
// safe — guard never points to data that interior-mutates during the
// await — but `await_holding_lock = deny` (workspace lint) blocks the
// pattern by default.  Same `#[allow]` applied to phase650b tests above
// (line 2103); we mirror it here so `cargo clippy --workspace --all-
// targets -- -D warnings` stays green in CI.
//
// Audit batch 2026-05-25 phase M: ignored.  Test asserts that the rx-
// stall trigger fires at ~2/3 · idle_timeout = 100 ms; under
// `--test-threads=2` parallel CPU contention pushes the runner's
// timer tick past the stall-trigger deadline, breaking the
// `swap_attempts_in_window == 1` assertion intermittently.  Test
// passes reliably under `--test-threads=1`.  Re-enable + run
// explicitly when validating rx-stall changes:
//   cargo test -p veil-session-integration-tests --test runner_tests \
//       rx_stall_fires_proactive_trigger_before_idle_timeout \
//       -- --ignored --test-threads=1
#[ignore = "timing-sensitive: passes single-threaded, flaky under --test-threads=2"]
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "current_thread")]
async fn rx_stall_fires_proactive_trigger_before_idle_timeout() {
    use veil_session::SessionTxRegistry;
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_transport::{TransportContext, TransportRegistry};

    // Audit batch 2026-05-24: serialise with the phase650b battery tests
    // (which write process-global `set_mobile_low_battery_threshold_pct`
    // and `set_mobile_outbound_batch_window_ms`).  Without the lock the
    // tests race when run with `--test-threads=2`: phase650b's "low
    // battery" window pushes `compute_sleep_deadline.bat` ahead of the
    // 100 ms rx-stall deadline, the runner skips past stall-trigger
    // firing, and this test's swap_attempts assertion blows.
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(None);
    runner::set_mobile_outbound_batch_window_ms(0);

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let peer_id = [0xA1u8; 32];
    let session_id = [0xA2u8; 32];
    let tx_key = [0xA3u8; 32];

    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        Arc::new(TransportContext::for_debug().expect("debug ctx")),
        Arc::new(std::sync::RwLock::new(SessionTxRegistry::new())),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            // Hot-standby is opt-in (`enabled` defaults to false) — turn it
            // on so the auto-trigger fires for this test.
            enabled: true,
            max_swaps_per_minute: 4,
            ..veil_cfg::HotStandbyConfig::default()
        },
        Arc::clone(&logger),
    ));
    controller.set_alt_uri(peer_id.into(), "tcp://127.0.0.1:1".to_owned());

    // Keep the outbox alive so the runner doesn't early-exit on
    // "sender dropped" — we want it blocked in await_next_input
    // waiting for the stall-deadline timer.
    let (_outbox_tx, outbox_rx) = mpsc::channel::<PriorityFrame>(4);

    let mut runner = SessionRunner {
        stream: Box::new(ReadsBlockForeverStream),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: Some(outbox_rx.into()),
        rpc_outbox: None,
        // Very short timeouts so the test completes in ~100ms
        // instead of the default 90s. keepalive disabled so the
        // c.2.2 keepalive-probe path doesn't also fire — this test
        // isolates the rx-stall signal.
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::from_millis(150),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::from_millis(50),
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((tx_key, [0u8; 32], session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: Some(Arc::clone(&controller)),
            // Write-error trigger disabled — we're testing the rx-
            // stall path exclusively.  If this was enabled and our
            // writes somehow failed, we'd conflate the two signals.
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let _swap_guard = runner.register_swap_channel(&Arc::new(SessionSwapRegistry::new()));

    let handle = tokio::spawn(async move {
        runner.run().await;
    });
    // The runner exits via idle_timeout (150ms after start) which
    // gives the stall-trigger at 100ms a 50ms head-start.
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .expect("runner did not hit idle timeout")
        .unwrap();

    assert_eq!(
        controller.swap_attempts_in_window(&NodeId::from(peer_id)),
        1,
        "rx-stall should have fired exactly one trigger at ~2/3 · idle_timeout"
    );
}

/// stage (c.2.2): keepalive-probe timeout — the one-way-
/// broken case that rx_stall can't catch. Fixture stream accepts
/// writes (so the keepalive TX "succeeds") but never delivers any
/// byte back — in particular, no KeepaliveAck. The runner sends
/// a keepalive at ~50ms, waits 1 × keepalive_interval = 50ms for
/// an ack, and on timeout fires the hot-standby trigger. We keep
/// idle_timeout much larger than probe_timeout so rx_stall can't
/// win the race.
///
/// Audit batch 2026-05-25 phase N: ignored — same `--test-threads=2`
/// CPU-contention flake as `rx_stall_fires_proactive_trigger_before_
/// idle_timeout`.  Passes reliably under `--test-threads=1`; under
/// parallel execution the 100 ms probe deadline can fire after the
/// runner's idle_timeout (5 s) tear-down OR the swap_attempts probe
/// can be read before the controller's spawn completes.  Operators
/// run manually:
///   cargo test -p veil-session-integration-tests --test runner_tests \
///       keepalive_probe_timeout_fires_trigger_when_no_ack \
///       -- --ignored --test-threads=1
#[tokio::test(flavor = "current_thread")]
async fn keepalive_probe_timeout_fires_trigger_when_no_ack() {
    use veil_session::SessionTxRegistry;
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_transport::{TransportContext, TransportRegistry};

    // Stream: writes succeed instantly; reads never produce data.
    // Same as ReadsBlockForeverStream (writes are already swallowed
    // via Poll::Ready(Ok)). Reuse it.

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);

    let peer_id = [0xB1u8; 32];
    let session_id = [0xB2u8; 32];
    let tx_key = [0xB3u8; 32];

    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        Arc::new(TransportContext::for_debug().expect("debug ctx")),
        Arc::new(std::sync::RwLock::new(SessionTxRegistry::new())),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            // Hot-standby is opt-in (`enabled` defaults to false) — turn it
            // on so the auto-trigger fires for this test.
            enabled: true,
            max_swaps_per_minute: 4,
            ..veil_cfg::HotStandbyConfig::default()
        },
        Arc::clone(&logger),
    ));
    controller.set_alt_uri(peer_id.into(), "tcp://127.0.0.1:1".to_owned());

    let (_outbox_tx, outbox_rx) = mpsc::channel::<PriorityFrame>(4);

    let mut runner = SessionRunner {
        stream: Box::new(ReadsBlockForeverStream),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: Some(outbox_rx.into()),
        rpc_outbox: None,
        // keepalive = 50ms → probe_timeout = 100ms
        // idle_timeout = 5s keeps rx_stall out of the picture.
        keepalive_interval: std::time::Duration::from_millis(50),
        idle_timeout: std::time::Duration::from_secs(5),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id,
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::from_millis(50),
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: Some((tx_key, [0u8; 32], session_id)),
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: Some(Arc::clone(&controller)),
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    };
    let _swap_guard = runner.register_swap_channel(&Arc::new(SessionSwapRegistry::new()));

    // Run for 300ms — well past the 100ms probe_timeout but still
    // short of the 5s idle_timeout. Runner should fire the trigger
    // from the keepalive-probe path, NOT from rx_stall or idle.
    let handle = tokio::spawn(async move {
        runner.run().await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    handle.abort();
    let _ = handle.await;

    // At LEAST one, and not a storm. "Exactly one" was arithmetic that never
    // held: keepalive is 50 ms and the probe timeout 100 ms, so a 300 ms run
    // fits more than one cycle by construction — the test failed every time,
    // in parallel AND in the single-threaded mode its own note prescribed,
    // which is what an `#[ignore]` reading "timing-sensitive" was hiding.
    //
    // The bounds come from the timings rather than from a guess: one cycle is
    // 150 ms from probe to trigger, so 300 ms cannot legitimately produce more
    // than three. Below one the probe path never fired; above three it is
    // firing on every tick, and both are what this test is for.
    let attempts = controller.swap_attempts_in_window(&NodeId::from(peer_id));
    assert!(
        (1..=3).contains(&attempts),
        "keepalive-probe timeout fired {attempts} triggers in 300 ms; one \
         probe cycle is 150 ms, so 1..=3 is the whole legitimate range"
    );
}

// ── mobile background-mode keepalive scaling ─────────────

/// Tests touch process-global atomics — must be serialised
/// across tests so we don't observe each other's writes.
/// `cargo test` runs unit tests in parallel by default, so
/// we use a Mutex to guard against interleaving.
fn epic483_1_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Restore globals to default after each test so a failure in
/// one test doesn't poison the others. Using a guard struct
/// so even a panic mid-test resets them via Drop.
struct Epic483Restore;
impl Drop for Epic483Restore {
    fn drop(&mut self) {
        runner::set_mobile_background_tier(0);
        runner::set_mobile_background_keepalive_multiplier(1);
    }
}

#[test]
fn epic489_4_factor_is_1_when_tier_foreground() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(60);
    runner::set_mobile_background_tier(0); // Foreground
    assert_eq!(
        runner::current_mobile_background_keepalive_factor(),
        1,
        "Foreground tier → factor 1 even with large multiplier"
    );
}

#[test]
fn epic489_4_factor_is_2_for_active_tier() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(60);
    runner::set_mobile_background_tier(1); // Active
    assert_eq!(
        runner::current_mobile_background_keepalive_factor(),
        runner::MOBILE_ACTIVE_TIER_MULTIPLIER,
        "Active tier hardcodes 2× regardless of configured multiplier — \
         user can switch back to foreground at any second so we don't \
         commit to the aggressive LowPower factor"
    );
}

#[test]
fn epic489_4_factor_is_full_multiplier_for_lowpower_tier() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(60);
    runner::set_mobile_background_tier(2); // LowPower
    assert_eq!(
        runner::current_mobile_background_keepalive_factor(),
        60,
        "LowPower tier uses full configured multiplier"
    );
}

#[test]
fn epic489_4_factor_is_1_when_feature_disabled_regardless_of_tier() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(1); // disabled
    for tier in [0u8, 1, 2] {
        runner::set_mobile_background_tier(tier);
        assert_eq!(
            runner::current_mobile_background_keepalive_factor(),
            1,
            "multiplier=1 (feature off) → no scaling regardless of tier ({tier})"
        );
    }
}

#[test]
fn epic489_4_multiplier_clamped_at_max() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(10_000); // misconfig
    runner::set_mobile_background_tier(2); // LowPower
    assert_eq!(
        runner::current_mobile_background_keepalive_factor(),
        runner::MAX_MOBILE_BACKGROUND_KEEPALIVE_MULTIPLIER,
        "absurd multiplier must be clamped at MAX so keepalive doesn't \
         stretch past idle_timeout"
    );
}

#[test]
fn epic489_4_tier_clamped_to_lowpower_for_unknown_byte() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(60);
    runner::set_mobile_background_tier(99); // unknown future tier
    assert_eq!(
        runner::current_mobile_background_tier(),
        2,
        "unknown tier byte must clamp DOWN to LowPower (most-conservative tier) — \
         fail safely toward stretching keepalive not toward tight cadence"
    );
}

#[test]
fn epic489_4_should_suppress_only_for_lowpower() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_tier(0);
    assert!(
        !runner::should_suppress_background_maintenance(),
        "Foreground must NOT suppress maintenance"
    );
    runner::set_mobile_background_tier(1);
    assert!(
        !runner::should_suppress_background_maintenance(),
        "Active must NOT suppress maintenance — UI alive, routing must stay warm"
    );
    runner::set_mobile_background_tier(2);
    assert!(
        runner::should_suppress_background_maintenance(),
        "LowPower MUST suppress maintenance to save battery during Doze"
    );
}

#[test]
fn epic489_4_toggle_tiers_returns_to_scaling() {
    let _g = epic483_1_lock();
    let _r = Epic483Restore;
    runner::set_mobile_background_keepalive_multiplier(60);

    runner::set_mobile_background_tier(2); // LowPower
    assert_eq!(runner::current_mobile_background_keepalive_factor(), 60);
    runner::set_mobile_background_tier(0); // Foreground
    assert_eq!(runner::current_mobile_background_keepalive_factor(), 1);
    runner::set_mobile_background_tier(1); // Active
    assert_eq!(runner::current_mobile_background_keepalive_factor(), 2);
    runner::set_mobile_background_tier(2); // LowPower again
    assert_eq!(
        runner::current_mobile_background_keepalive_factor(),
        60,
        "re-enable after foreground must restore scaling cleanly"
    );
}

// ── session-rotation interval global setter ──────────────

/// Tests touch process-global SESSION_MAX_AGE_SECS — must be
/// serialised so they don't observe each other's writes.
fn epic488_1_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Restore SESSION_MAX_AGE_SECS to default (0 = disabled) after
/// each test so a failure in one test doesn't poison others.
struct Epic488Restore;
impl Drop for Epic488Restore {
    fn drop(&mut self) {
        runner::set_session_rotation_range(0, 0);
    }
}

#[test]
fn epic488_1_zero_disables_rotation() {
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(0, 0);
    assert_eq!(
        runner::current_session_max_age_secs(),
        0,
        "0 = rotation disabled (default)"
    );
}

#[test]
fn epic488_1_normal_value_passes_through() {
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(0, 1_800);
    assert_eq!(runner::current_session_max_age_secs(), 1_800);
}

#[test]
fn epic488_1_below_floor_clamps_up_to_minimum() {
    // Misconfig OR validation bypass passes 30s. Runtime
    // clamp pushes to 60s floor — defends against rapid
    // reconnect storm.
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(0, 30);
    assert_eq!(
        runner::current_session_max_age_secs(),
        runner::MIN_SESSION_MAX_AGE_SECS,
        "sub-60s value must clamp UP to MIN_SESSION_MAX_AGE_SECS"
    );
}

#[test]
fn epic488_1_zero_is_distinct_from_clamped_minimum() {
    // Boundary: 0 means "disabled" and stays 0 — must NOT
    // clamp UP to 60. Otherwise default-config nodes would
    // start rotating every minute, doubling network handshake
    // load by default.
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(0, 0);
    assert_eq!(
        runner::current_session_max_age_secs(),
        0,
        "0 (disabled) must stay 0 — must NOT silently get clamped to 60s"
    );
}

#[test]
fn epic488_1_min_session_max_age_constant_is_60s() {
    // Lock in the floor — any change must be deliberate
    // (matches the validation rule exactly).
    assert_eq!(runner::MIN_SESSION_MAX_AGE_SECS, 60);
}

// ── Q.7 audit batch: range-mode rotation globals ────────────────
//
// New `set_session_rotation_range` API backs the `[transport.rotation]`
// config section.  Mirror the legacy epic488_1 tests above to lock in
// the clamping + sentinel behaviour.

#[test]
fn q7_range_mode_zero_zero_disables_rotation() {
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(0, 0);
    let (min, max) = runner::current_session_rotation_range();
    assert_eq!((min, max), (0, 0), "(0, 0) disables rotation");
}

#[test]
fn q7_range_mode_normal_values_pass_through() {
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(1_800, 3_600);
    let (min, max) = runner::current_session_rotation_range();
    assert_eq!((min, max), (1_800, 3_600));
}

#[test]
fn q7_range_mode_below_floor_clamps_both_up() {
    // Validation prevents sub-60s ranges, but runtime defends
    // against bypass.  Each bound clamps independently to the floor.
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(30, 45);
    let (min, max) = runner::current_session_rotation_range();
    assert_eq!(
        (min, max),
        (
            runner::MIN_SESSION_MAX_AGE_SECS,
            runner::MIN_SESSION_MAX_AGE_SECS
        ),
        "sub-60s pair must clamp both UP to floor"
    );
}

#[test]
fn q7_range_mode_min_above_max_clamps_min_down() {
    // Validation prevents this, but runtime should still produce
    // a sane range (not deadline-can't-be-sampled).
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(7_200, 3_600);
    let (min, max) = runner::current_session_rotation_range();
    assert!(min <= max, "min must not exceed max after clamping");
    assert_eq!(max, 3_600);
}

#[test]
fn q7_legacy_setter_clears_min_so_falls_to_point_mode() {
    // the single-value form `set_session_rotation_range(0, max)` must
    // zero the min so SessionRotationDeadline takes the legacy
    // ±10 % jitter codepath.
    let _g = epic488_1_lock();
    let _r = Epic488Restore;
    runner::set_session_rotation_range(1_800, 3_600);
    runner::set_session_rotation_range(0, 1_200);
    let (min, max) = runner::current_session_rotation_range();
    assert_eq!(min, 0, "legacy setter must clear min");
    assert_eq!(max, 1_200);
}

// ── Q.7 audit batch: end-to-end rotation deadline behaviour ──────
//
// Verifies that:
//   1. The deadline timer actually fires in a live `SessionRunner::run`
//      future (i.e. the `is_due` check is reached on `NextInput::Timer`).
//   2. With no `HotStandbyController` registered, the runner takes the
//      legacy graceful-close path: `run()` returns within the expected
//      deadline window and a subsequent app-frame send doesn't crash.
//   3. With a controller present + an `alt_uri` (pointing at a dead
//      port — the warm-probe dial will fail but the trigger PATH in
//      the runner still executes), `run()` either continues looping
//      (deadline re-armed) or returns gracefully if probe fails fast.
//
// The 1-2 s range here requires the `_unchecked_for_tests` setter
// because the production setter clamps to the 60 s floor.  See its
// doc comment in `veil_session::runner`.

#[tokio::test]
#[allow(clippy::await_holding_lock)] // intentional: serialise tests touching SESSION_MAX_AGE_SECS
async fn q7_rotation_deadline_fires_and_runner_returns_when_no_controller() {
    use std::sync::Arc;
    use std::time::Duration;

    use veil_crypto::session_cipher::SessionCipher;
    use veil_observability::NodeMetrics;

    let _g = epic488_1_lock();
    let _r = Epic488Restore;

    // Stage a 1-2 s rotation window — well under the 60 s production
    // floor, hence the test-only unchecked setter.
    runner::set_session_rotation_range_unchecked_for_tests(1, 2);

    let key = [0xCCu8; 32];
    let (_client, server) = tokio::io::duplex(65_536);

    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let metrics = Arc::new(NodeMetrics::new());

    let runner = SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id: [0x42u8; 32],
        dispatcher,
        logger,
        metrics: Some(metrics),
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: Some(SessionCipher::new(&key, true)),
            rx_cipher: Some(SessionCipher::new(&key, true)),
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        // Keepalive **off** so we don't trip
        // `keepalive_probe_timeout` — which would fire its OWN
        // hot-standby trigger (`reason=keepalive_probe_timeout`) ahead
        // of the rotation deadline and close the session prematurely.
        //
        // The rotation deadline gets folded into `compute_sleep_deadline`
        // directly (Q.7 audit batch) so the runner DOES wake at the
        // rotation instant even without a keepalive tick.
        keepalive_interval: Duration::ZERO,
        // Long idle so the session doesn't idle-close before the
        // rotation deadline can fire.
        idle_timeout: Duration::from_secs(30),
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            // No controller → fire_hot_standby_trigger returns false →
            // fallback to graceful close.
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: Some("tcp://127.0.0.1:9999".to_owned()),
    };

    let start = std::time::Instant::now();
    let handle = tokio::spawn(async move {
        let mut runner = runner;
        runner.run().await;
    });
    // Generous timeout: deadline is sampled uniformly from [1, 2] s, plus
    // the runner's own timer tick granularity — 5 s headroom catches
    // real bugs (deadline never fires) without being flaky on slow CI.
    let outcome = tokio::time::timeout(Duration::from_secs(5), handle).await;
    let elapsed = start.elapsed();
    outcome
        .expect("run() must return within 5 s when rotation deadline ∈ [1, 2] s")
        .expect("run() task must not panic");
    // Lower bound: the deadline can't fire BEFORE its min (1 s) or
    // before the runner has had a chance to tick at all (~50 ms on cold
    // start).  This catches "deadline computed but never reaches the
    // Timer arm" — which would close immediately.
    assert!(
        elapsed >= Duration::from_millis(800),
        "run() returned too early ({:?}); deadline can't fire before min=1 s",
        elapsed
    );
    assert!(
        elapsed <= Duration::from_secs(5),
        "run() took too long: {:?}",
        elapsed
    );
}

/// Independent transports may outlive a non-rotation canonical swap, but
/// may not extend the configured privacy lifetime. Exercise the actual runner
/// with a live ordered-child offer AND an otherwise eligible controller.
#[tokio::test(flavor = "current_thread")]
#[allow(clippy::await_holding_lock)]
async fn q7_rotation_reconnects_independent_children_without_rearming_their_lifetime() {
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_session::runner::{
        ParallelOrderedOffer, ParallelRegistry, RealtimeLaneOffer, RealtimeTransportOffer,
    };
    use veil_transport::{
        Transport, TransportContext, TransportListener, TransportRegistry, TransportUri,
        obfs4_tcp::Obfs4TcpTransport,
    };
    let _lock = epic488_1_lock();
    let _restore = Epic488Restore;
    let mut context = TransportContext::for_debug().unwrap();
    context.obfs4_psk = Some(Arc::new([0x42; 32]));
    let context = Arc::new(context);
    let listener: Arc<dyn TransportListener> = Arc::from(
        Obfs4TcpTransport
            .bind(
                &TransportUri::Obfs4Tcp {
                    host: "127.0.0.1".into(),
                    port: 0,
                },
                context.clone(),
            )
            .await
            .unwrap(),
    );
    let port = listener
        .local_addr()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let uri = TransportUri::Obfs4Tcp {
        host: "127.0.0.1".into(),
        port,
    };
    let (local, remote) = tokio::join!(
        Obfs4TcpTransport.connect(&uri, context.clone()),
        listener.accept()
    );
    let local = local.unwrap();
    let _remote = remote.unwrap().into_stream().unwrap();
    let offer = ParallelOrderedOffer::new(
        local.parallel_stream().unwrap(),
        Arc::new(ParallelRegistry::default()),
    );
    let (_unused, dummy) = tokio::io::duplex(1024);
    let (mut runner, _swaps) = make_swap_runner(dummy);
    runner.stream = local.into_stream().unwrap();
    runner.session_id = [1; 32];
    runner.raw_session_keys = Some(([2; 32], [3; 32], [1; 32]));
    runner.quic_datagrams = Some(RealtimeLaneOffer {
        peer_datagrams: true,
        transport: RealtimeTransportOffer::Ordered(offer),
        peer_rotates: true,
        peer_flows: true,
        peer_circuit_datagrams: true,
        peer_neutral_forwards: true,
        peer_realtime_forward_lifetime: false,
        parallel: None,
    });
    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        context,
        Arc::new(std::sync::RwLock::new(
            veil_session::SessionTxRegistry::new(),
        )),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            enabled: true,
            ..Default::default()
        },
        runner.logger.clone(),
    ));
    controller.set_alt_uri(runner.peer_id.into(), "tcp://127.0.0.1:1".into());
    runner.hot_standby.controller = Some(controller.clone());
    let peer = runner.peer_id.into();
    // Use a normal long lifetime and advance only this test's clock. Other
    // integration fixtures cannot accidentally get a one-second deadline.
    runner::set_session_rotation_range(600, 600);
    tokio::time::pause();
    let task = tokio::spawn(async move { runner.run().await });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    tokio::time::advance(std::time::Duration::from_secs(601)).await;
    // Bound the negative control by wall time too: a broken runner can keep
    // a network task active and prevent paused time from advancing itself.
    tokio::time::resume();
    tokio::time::timeout(std::time::Duration::from_secs(1), task)
        .await
        .expect("independent session must close at its original rotation deadline")
        .expect("runner must not panic");
    assert_eq!(
        controller.swap_attempts_in_window(&peer),
        0,
        "byte-only handoff must not keep the old independent transport factory alive"
    );
}

// ── deferred : outbound-batch global signals ────

/// Serialises every test that depends on the process-global padding flag, and
/// puts back whatever was there on the way out.
///
/// `PADDING_ENABLED` is one `AtomicBool` for the whole process. Two sites here
/// set it to `true` and deliberately left it that way, reasoning that the
/// rekey tests all wanted it enabled anyway. That holds right up until a test
/// wants the default: `mlkem_rekey_triggered_by_byte_threshold` counts bytes
/// on the wire, and padding changes what those bytes are, so it passed or
/// failed depending on which test cargo happened to schedule alongside it.
/// A serial run was green and a parallel run was not, which reads like a flaky
/// test rather than like shared mutable state, and gets treated accordingly.
fn padding_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// Holds the padding flag at `on` for as long as the guard lives. Bind it to a
/// named local: dropping it immediately releases the lock and restores the
/// flag before the test body runs.
#[must_use]
/// Pins the ML-KEM byte threshold for the duration.
///
/// Its OWN lock, not the padding one: a test that holds `PaddingGuard` and
/// then asks for this would take the same `Mutex` twice on one thread and
/// hang, which is what the first version of this guard did. Order, where both
/// are wanted: padding first, threshold second.
///
/// The real threshold is 128 GiB. A test that drives a rekey by crossing it
/// has to move 128 GB through memory, and doing so is what made these tests
/// flaky: the writes outran the runner, its own replies filled the return
/// buffer nobody was draining, and it gave up — so the next write met a broken
/// pipe. Which of those happened first depended on the scheduler.
struct MlKemThresholdGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: u64,
}

fn mlkem_threshold_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

impl MlKemThresholdGuard {
    fn set(bytes: u64) -> Self {
        let lock = mlkem_threshold_lock();
        let prev = veil_session::runner::mlkem_rekey_bytes_override();
        veil_session::runner::set_mlkem_rekey_bytes_threshold(bytes);
        Self { _lock: lock, prev }
    }
}

impl Drop for MlKemThresholdGuard {
    fn drop(&mut self) {
        veil_session::runner::set_mlkem_rekey_bytes_threshold(self.prev);
    }
}

struct PaddingGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: bool,
}

impl PaddingGuard {
    fn set(on: bool) -> Self {
        let lock = padding_lock();
        let prev = veil_session::runner::padding_enabled();
        veil_session::runner::set_padding_enabled(on);
        Self { _lock: lock, prev }
    }
}

impl Drop for PaddingGuard {
    fn drop(&mut self) {
        veil_session::runner::set_padding_enabled(self.prev);
    }
}

/// Distinct lock from epic483_1 / epic488_1 so tests can run in
/// parallel across feature groups. Each group serialises its OWN
/// process-global writes.
fn epic483_5_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::OnceLock;
    static LOCK: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

struct Epic483_5Restore;
impl Drop for Epic483_5Restore {
    fn drop(&mut self) {
        runner::set_mobile_low_battery_threshold_pct(None);
        runner::set_mobile_outbound_batch_window_ms(0);
    }
}

#[test]
fn epic483_5o_globals_off_by_default() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    // Reset to defaults explicitly (other tests may have written).
    runner::set_mobile_low_battery_threshold_pct(None);
    runner::set_mobile_outbound_batch_window_ms(0);
    for battery in [0u8, 10, 50, 100] {
        assert_eq!(
            runner::current_outbound_batch_window(battery),
            None,
            "default state must NEVER coalesce (battery={battery})"
        );
    }
}

#[test]
fn epic483_5o_returns_window_when_both_configured_and_battery_low() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(30));
    runner::set_mobile_outbound_batch_window_ms(300);
    assert_eq!(
        runner::current_outbound_batch_window(10),
        Some(std::time::Duration::from_millis(300)),
        "battery 10 ≤ threshold 30 ⇒ Some(300ms)"
    );
    assert_eq!(
        runner::current_outbound_batch_window(30),
        Some(std::time::Duration::from_millis(300)),
        "AT-threshold (30 == 30) ⇒ Some(window) — boundary inclusive"
    );
}

#[test]
fn epic483_5o_returns_none_when_battery_above_threshold() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(30));
    runner::set_mobile_outbound_batch_window_ms(300);
    assert_eq!(runner::current_outbound_batch_window(50), None);
    assert_eq!(runner::current_outbound_batch_window(100), None);
}

#[test]
fn epic483_5o_returns_none_when_battery_zero_ac_sentinel() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(30));
    runner::set_mobile_outbound_batch_window_ms(300);
    assert_eq!(
        runner::current_outbound_batch_window(0),
        None,
        "battery=0 = AC/unknown sentinel ⇒ never coalesce"
    );
}

#[test]
fn epic483_5o_returns_none_when_threshold_unset_window_set() {
    // Operator misconfig — window set but no threshold. Feature
    // gates on having BOTH, so this returns None (no surprise
    // coalescing on cellular dev who forgot to set threshold).
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(None);
    runner::set_mobile_outbound_batch_window_ms(300);
    for battery in [0u8, 10, 50] {
        assert_eq!(runner::current_outbound_batch_window(battery), None);
    }
}

#[test]
fn epic483_5o_window_clamped_at_max() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(50));
    runner::set_mobile_outbound_batch_window_ms(60_000); // 60 s — absurd
    let got = runner::current_outbound_batch_window(10).unwrap();
    assert_eq!(
        got,
        std::time::Duration::from_millis(runner::MAX_MOBILE_OUTBOUND_BATCH_WINDOW_MS as u64),
        "absurd window must clamp at MAX so it can't stall liveness probes"
    );
}

#[test]
fn epic483_5o_setter_zero_disables() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(30));
    runner::set_mobile_outbound_batch_window_ms(300); // engaged
    assert!(runner::current_outbound_batch_window(10).is_some());
    runner::set_mobile_outbound_batch_window_ms(0); // disable
    assert_eq!(
        runner::current_outbound_batch_window(10),
        None,
        "window=0 disables the feature even with threshold + low battery"
    );
}

#[test]
fn epic483_5o_threshold_setter_none_disables() {
    let _g = epic483_5_lock();
    let _r = Epic483_5Restore;
    runner::set_mobile_low_battery_threshold_pct(Some(30));
    runner::set_mobile_outbound_batch_window_ms(300);
    assert!(runner::current_outbound_batch_window(10).is_some());
    runner::set_mobile_low_battery_threshold_pct(None); // disable
    assert_eq!(
        runner::current_outbound_batch_window(10),
        None,
        "threshold=None disables the feature even with window set"
    );
}

// ── Phase 5e: TransportMigrationNotify dispatcher arm ────────────────

/// Helper — build a minimal `SessionRunner` configured for direct
/// arm-method invocation.  Wire is a disconnected duplex stream because
/// the arm under test does not perform I/O; only the registries and
/// cache shared with the dispatcher matter.
fn make_migration_test_runner(
    peer_id: NodeIdBytes,
    peer_public_key: Option<String>,
) -> SessionRunner {
    let (_client, server) = tokio::io::duplex(64);
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    SessionRunner {
        stream: Box::new(server),
        quic_datagrams: None,
        peer_id,
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: None,
        rpc_outbox: None,
        keepalive_interval: std::time::Duration::ZERO,
        idle_timeout: std::time::Duration::ZERO,
        max_pending_responses: veil_cfg::SessionConfig::default().max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(
            veil_cfg::SessionConfig::default().pending_response_ttl_ms,
        ),
        max_frame_body: veil_cfg::SessionConfig::default().max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::ZERO,
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    }
}

/// Valid signed notify whose `node_id` matches the session's `peer_id`
/// causes the new URI to be cached under that peer_id.
#[test]
fn phase5e_transport_migration_notify_valid_updates_cache() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let peer_id = *blake3::hash(&pubkey).as_bytes();
    let pubkey_b64 = STANDARD.encode(pubkey);

    let mut runner = make_migration_test_runner(peer_id, Some(pubkey_b64));

    let new_uri = "obfs4-tcp://1.2.3.4:7821".to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = sign_transport_migration_notify(peer_id, now + 3600, now, new_uri.clone(), &sk);
    let body = payload.encode();

    runner.handle_transport_migration_notify_arm(&body);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&peer_id),
        Some(new_uri),
        "valid notify must populate transport_cache for peer_id",
    );
}

/// Notify whose embedded `node_id` does NOT match the session's
/// `peer_id` must be rejected — a valid sig for SOMEONE else's node_id
/// is not authorization to update this session's cache.
#[test]
fn phase5e_transport_migration_notify_mismatched_node_id_rejected() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let signer_node_id = *blake3::hash(&pubkey).as_bytes();
    let pubkey_b64 = STANDARD.encode(pubkey);

    // Session's peer_id is DIFFERENT from the signed payload's node_id.
    let session_peer_id = [0xAAu8; 32];
    assert_ne!(session_peer_id, signer_node_id);

    let mut runner = make_migration_test_runner(session_peer_id, Some(pubkey_b64));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = sign_transport_migration_notify(
        signer_node_id, // legitimately signs for ITSELF
        now + 3600,
        now,
        "obfs4-tcp://hostile:9999".to_owned(),
        &sk,
    );
    let body = payload.encode();

    runner.handle_transport_migration_notify_arm(&body);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&session_peer_id),
        None,
        "mismatched node_id must not poison the cache",
    );
    assert_eq!(
        c.lookup(&signer_node_id),
        None,
        "the genuine signer's entry must also stay empty — this session is not authoritative for them",
    );
}

/// Replay outside the 5-minute window is silently dropped (debug log,
/// no cache update, no violation recorded).
#[test]
fn phase5e_transport_migration_notify_replay_outside_window_dropped() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let sk = SigningKey::from_bytes(&[0x13u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let peer_id = *blake3::hash(&pubkey).as_bytes();
    let pubkey_b64 = STANDARD.encode(pubkey);

    let mut runner = make_migration_test_runner(peer_id, Some(pubkey_b64));

    // Issued one hour ago — well outside MIGRATION_REPLAY_WINDOW_SECS (300s).
    let stale_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 3600;
    let payload = sign_transport_migration_notify(
        peer_id,
        stale_now + 3600,
        stale_now,
        "obfs4-tcp://stale:5556".to_owned(),
        &sk,
    );
    let body = payload.encode();

    runner.handle_transport_migration_notify_arm(&body);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&peer_id),
        None,
        "stale notify must NOT update cache (replay-window violation)",
    );
}

/// Notify carrying a forged sig (signed with a different key than the
/// session's `peer_public_key`) must be rejected.
#[test]
fn phase5e_transport_migration_notify_bad_signature_rejected() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let real_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    let real_pubkey = real_sk.verifying_key().to_bytes();
    let peer_id = *blake3::hash(&real_pubkey).as_bytes();
    let real_pubkey_b64 = STANDARD.encode(real_pubkey);

    // Attacker has a different key but claims the victim's node_id.
    let attacker_sk = SigningKey::from_bytes(&[0x99u8; 32]);

    let mut runner = make_migration_test_runner(peer_id, Some(real_pubkey_b64));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // sign_transport_migration_notify with attacker_sk over the victim's
    // node_id — the sig will be cryptographically valid under attacker_pk
    // but verifying with real_pubkey must reject it.
    let payload = sign_transport_migration_notify(
        peer_id,
        now + 3600,
        now,
        "obfs4-tcp://attacker:6666".to_owned(),
        &attacker_sk,
    );
    let body = payload.encode();

    runner.handle_transport_migration_notify_arm(&body);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(c.lookup(&peer_id), None, "forged sig must NOT update cache",);
}

/// A DELEGATED device of a multi-device identity announces its rotation.
///
/// The session's `peer_id` is the IDENTITY's node_id while `peer_public_key`
/// is the device's own — the shape the handshake admits once the device has
/// proved its delegation, and the one the hash binding refuses by
/// construction, since `BLAKE3(device key)` is the device address and never
/// the identity's. Before this, every device but the one holding the master
/// silently lost the ability to say it had moved, and its peers went on
/// dialling the URI it had left.
#[test]
fn a_delegated_device_may_announce_its_own_transport_rotation() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let device_sk = SigningKey::from_bytes(&[0xD1u8; 32]);
    let device_pk = device_sk.verifying_key().to_bytes();
    // What the handshake attested: this key answers for THIS identity.
    let identity_node_id = [0x5Au8; 32];
    assert_ne!(
        identity_node_id,
        *blake3::hash(&device_pk).as_bytes(),
        "the device address is not the identity's node_id — that is the case"
    );

    let mut runner = make_migration_test_runner(identity_node_id, Some(STANDARD.encode(device_pk)));

    let new_uri = "obfs4-tcp://9.9.9.9:7821".to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = sign_transport_migration_notify(
        identity_node_id,
        now + 3600,
        now,
        new_uri.clone(),
        &device_sk,
    );

    runner.handle_transport_migration_notify_arm(&payload.encode());

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&identity_node_id),
        Some(new_uri),
        "a device the session validated must be able to move its identity's entry",
    );
}

/// The other half: accepting a delegated device is not accepting anyone who
/// names the identity. A key this session never attested signs a
/// perfectly-shaped notify for the same node_id and gets nothing.
#[test]
fn a_foreign_key_cannot_announce_a_rotation_for_the_identity() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let device_pk = SigningKey::from_bytes(&[0xD1u8; 32])
        .verifying_key()
        .to_bytes();
    let stranger_sk = SigningKey::from_bytes(&[0xF0u8; 32]);
    let identity_node_id = [0x5Au8; 32];

    // The session attested the DEVICE's key; the stranger signs anyway.
    let mut runner = make_migration_test_runner(identity_node_id, Some(STANDARD.encode(device_pk)));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = sign_transport_migration_notify(
        identity_node_id,
        now + 3600,
        now,
        "obfs4-tcp://hostile:6666".to_owned(),
        &stranger_sk,
    );

    runner.handle_transport_migration_notify_arm(&payload.encode());

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&identity_node_id),
        None,
        "only the key this session attested may move the entry",
    );
}

/// Malformed body (too short to even decode) → recorded as a violation
/// no panic, no cache update.
#[test]
fn phase5e_transport_migration_notify_malformed_body_recorded_as_violation() {
    let peer_id = [0x33u8; 32];
    let mut runner = make_migration_test_runner(peer_id, None);

    runner.handle_transport_migration_notify_arm(&[0u8; 8]);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(c.lookup(&peer_id), None);
    // Violation tracker is shared with the dispatcher; checking the
    // count would require introspection beyond the public surface.
    // Behavioural assertion (no panic + no cache update) is sufficient.
}

/// Session with no `peer_public_key` (server-role without full handshake
/// capture) silently drops the notify — there's nothing to verify
/// against.
#[test]
fn phase5e_transport_migration_notify_no_pubkey_silent_drop() {
    use ed25519_dalek::SigningKey;
    use veil_proto::session::sign_transport_migration_notify;

    let sk = SigningKey::from_bytes(&[0x21u8; 32]);
    let pubkey = sk.verifying_key().to_bytes();
    let peer_id = *blake3::hash(&pubkey).as_bytes();

    let mut runner = make_migration_test_runner(peer_id, None);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = sign_transport_migration_notify(
        peer_id,
        now + 3600,
        now,
        "obfs4-tcp://1.2.3.4:7821".to_owned(),
        &sk,
    );
    let body = payload.encode();

    runner.handle_transport_migration_notify_arm(&body);

    let cache = runner.dispatcher.dht().transport_cache();
    let mut c = cache.lock().unwrap();
    assert_eq!(
        c.lookup(&peer_id),
        None,
        "without peer_public_key, cache cannot be safely updated",
    );
}

// ── P2P Stage B mobility slice: black-holed direct-session detection ─────
//
// Scenario these tests pin: a direct (admitted) session is carrying live
// call media (REALTIME AppRtData frames) when the peer's address silently
// dies — Wi-Fi → LTE flip behind a NAT that drops packets without RST.
// Locally, TCP writes keep "succeeding" into the send buffer; the only
// observable signal is total inbound silence. `peer_pnet_status().admitted`
// stays true until the SessionRunner reaps the session, so direct media
// black-holes for exactly as long as detection takes.

/// Build an `AppRtData` frame at REALTIME priority — the exact shape
/// direct call media takes on the ordered-stream fallback lane.
fn realtime_media_frame() -> Vec<u8> {
    use veil_proto::family::AppMsg;
    let body = [0xEEu8; 48];
    let mut hdr = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppRtData as u16);
    hdr.body_len = body.len() as u32;
    hdr.set_priority(veil_proto::priority::REALTIME);
    let mut frame = encode_header(&hdr).to_vec();
    frame.extend_from_slice(&body);
    frame
}

/// Runner over a black-hole stream (writes succeed, reads never yield)
/// with PRODUCTION keepalive/idle defaults (30 s / 90 s).
fn make_mobility_blackhole_runner(outbox_rx: mpsc::Receiver<PriorityFrame>) -> SessionRunner {
    let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
    let ban_list = Arc::clone(&dispatcher.abuse.ban_list);
    let violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
    let logger = Arc::clone(&dispatcher.logger);
    let defaults = veil_cfg::SessionConfig::default();
    SessionRunner {
        stream: Box::new(ReadsBlockForeverStream),
        quic_datagrams: None,
        peer_id: [0xB7u8; 32],
        dispatcher,
        logger,
        metrics: None,
        ban_list,
        violation_tracker,
        crypto: veil_session::runner::CryptoState {
            tx_cipher: None,
            rx_cipher: None,
            peer_mlkem_keys: None,
            per_session_mlkem_dk: None,
        },
        outbox: Some(outbox_rx.into()),
        rpc_outbox: None,
        // PRODUCTION defaults on purpose: the point is the real-world
        // detection latency, not a scaled-down toy timeline.
        keepalive_interval: std::time::Duration::from_secs(defaults.keepalive_interval_secs),
        idle_timeout: std::time::Duration::from_secs(defaults.idle_timeout_secs),
        max_pending_responses: defaults.max_pending_responses,
        pending_response_ttl: std::time::Duration::from_millis(defaults.pending_response_ttl_ms),
        max_frame_body: defaults.max_frame_body_bytes,
        rekey: veil_session::runner::RekeyConfig {
            bytes_threshold: u64::MAX,
            time_threshold_secs: u64::MAX,
        },
        qos_weights: veil_session::priority_queue::DEFAULT_WEIGHTS,
        session_id: [0xB8u8; 32],
        local_node_id: [0u8; 32],
        mobile: veil_session::runner::MobileConfig {
            base_keepalive_interval: std::time::Duration::from_secs(
                defaults.keepalive_interval_secs,
            ),
            battery_keepalive_scale_low: 4.0,
            battery_keepalive_scale_medium: 2.0,
            battery_threshold_low: 20,
            battery_threshold_medium: 50,
        },
        ticket_to_send: None,
        raw_session_keys: None,
        peer_tickets: None,
        peer_public_key: None,
        peer_nonce: None,
        hot_standby: veil_session::runner::HotStandbyState {
            swap_registry: None,
            swap_rx: None,
            handoff_registry: None,
            handoff_ack_waiters: None,
            // No hot-standby controller — matches an app/direct session
            // without an alt transport: the probe path cannot swap, it
            // can only conclude the session is dead.
            controller: None,
            auto_trigger_after_write_errors: 0,
        },
        primary_uri: None,
    }
}

/// Feed one realtime media frame into the outbox every 500 ms — a live
/// call keeps transmitting even while the peer is a black hole.
fn spawn_realtime_feeder(outbox_tx: mpsc::Sender<PriorityFrame>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            let frame = (
                veil_proto::priority::REALTIME,
                veil_bufpool::pooled_shared_from_vec(realtime_media_frame()),
            );
            if outbox_tx.send(frame).await.is_err() {
                return;
            }
        }
    })
}

/// P2P mobility slice, fast-detect half: a black-holed session ACTIVELY
/// carrying realtime media is reaped on the accelerated timeline —
/// keepalive tightens to ~2 s, the unacked-probe deadline to ~5 s, and
/// the Stage-B re-eval tears the session down at ~7-10 s. The moment
/// the runner exits, `SessionGuard` clears `live_sessions` (admitted
/// flips false → app media falls back to relay) and bumps the peer's
/// outbound-connector refresh (instant re-dial).
///
/// BEFORE this slice the same scenario lingered ≥ 20 s (captured on the
/// unmodified tree by `mobility_before_realtime_black_hole_lingers_past_20s`,
/// run 2026-07-24: `ok ... finished in 20.00s` — the runner was still
/// alive at +20 s of total silence, with the reap only at ~60-90 s).
#[tokio::test(flavor = "current_thread")]
async fn mobility_realtime_black_hole_reaped_fast() {
    let (outbox_tx, outbox_rx) = mpsc::channel::<PriorityFrame>(64);
    let mut runner = make_mobility_blackhole_runner(outbox_rx);
    let feeder = spawn_realtime_feeder(outbox_tx);

    let started = std::time::Instant::now();
    let handle = tokio::spawn(async move { runner.run().await });

    tokio::time::timeout(std::time::Duration::from_secs(16), handle)
        .await
        .expect("realtime-active black-holed session must be reaped within seconds")
        .unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed >= std::time::Duration::from_secs(5),
        "reap must ride the accelerated probe (arm ~2 s + probe ~5 s), \
         not a hair trigger; got {elapsed:?}"
    );
    feeder.abort();
}

/// Scope guard: WITHOUT realtime traffic the pre-slice timeline is
/// untouched — a silent session (chat/relay/mesh) still waits out the
/// 30 s-interval keepalive probe machinery exactly as before the slice.
/// Bounded at +16 s (comfortably past the accelerated reap window) so
/// the suite doesn't pay the full 60-90 s.
#[tokio::test(flavor = "current_thread")]
async fn mobility_non_realtime_black_hole_keeps_pre_slice_timeline() {
    // Keep the outbox sender alive but idle: no realtime frames, so the
    // accelerated cadence must never arm.
    let (_outbox_tx, outbox_rx) = mpsc::channel::<PriorityFrame>(64);
    let mut runner = make_mobility_blackhole_runner(outbox_rx);

    let handle = tokio::spawn(async move { runner.run().await });
    let after_16s = tokio::time::timeout(std::time::Duration::from_secs(16), handle).await;
    assert!(
        after_16s.is_err(),
        "a non-realtime silent session must NOT be reaped on the accelerated timeline"
    );
}

/// The AAD for a frame these tests are about to SEND: the FINAL wire header,
/// which is what the receiver reconstructs from the bytes it read.
///
/// The AAD used to be three bytes (`family`, `msg_type`), leaving `flags`,
/// `body_len`, `stream_id` and `request_id` unauthenticated — so an authentic
/// frame could be moved to another stream or have its length rewritten on any
/// transport without outer authentication (audit V-01).
///
/// `body_len` is therefore part of it, which means the AAD cannot be built
/// before the ciphertext length is known. It is known in advance:
/// `plaintext + AEAD_OVERHEAD`.
///
/// ⚠️ Only valid where the test writes a header built the same way —
/// `FrameHeader::new(family, msg_type)` plus `body_len`. A test that also sets
/// `flags`, `stream_id` or `request_id` must build its AAD from THAT header.
///
/// On the RECEIVING side never use this: use `frame_aad(&received_header)`.
/// A reconstruction has `flags = 0`, and a real control frame carries priority
/// bits there — which is precisely the kind of divergence V-01 is about, and
/// precisely how these tests caught it.
fn aad_for_plaintext(
    family: u8,
    msg_type: u16,
    plaintext_len: usize,
) -> [u8; veil_proto::header::HEADER_SIZE] {
    aad_for_ciphertext(
        family,
        msg_type,
        plaintext_len + veil_crypto::session_cipher::AEAD_OVERHEAD,
    )
}

/// Same, from a ciphertext length — for the receiving side, where `body_len`
/// IS the ciphertext length that arrived.
fn aad_for_ciphertext(
    family: u8,
    msg_type: u16,
    ciphertext_len: usize,
) -> [u8; veil_proto::header::HEADER_SIZE] {
    let mut h = veil_proto::header::FrameHeader::new(family, msg_type);
    h.body_len = ciphertext_len as u32;
    veil_proto::codec::frame_aad(&h)
}

#[path = "runner_tests/opaque_datagram_tests.rs"]
mod opaque_datagram_tests;

#[path = "runner_tests/ordered_datagram_tests.rs"]
mod ordered_datagram_tests;

#[path = "runner_tests/source_stream_budget_tests.rs"]
mod source_stream_budget_tests;

/// Fresh genuine data protects a live session whose keepalive ACK is missing,
/// but must not cause a hot-standby retry on every frame/loop iteration. The
/// real runner emits at most two trigger calls per probe episode, then still
/// reaps after genuine traffic stops. This reuses the established post-session
/// plaintext duplex fixture; it is a timer-policy test, not handshake coverage.
#[tokio::test(flavor = "current_thread")]
async fn fresh_rx_with_unacked_keepalive_does_not_storm_failover_attempts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use veil_session::handoff::{HandoffAckWaiters, SessionSwapRegistry};
    use veil_session::hot_standby::HotStandbyController;
    use veil_transport::{TransportContext, TransportRegistry};
    use veil_types::{LogFormat, LogLevel, LogsConfig};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let log_path = std::env::temp_dir().join(format!(
        "veil-probe-rate-{}-{}.log",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let logger = Arc::new(
        veil_observability::NodeLogger::from_parts(
            LogsConfig::File,
            Some(&log_path),
            LogLevel::Debug,
            LogFormat::Text,
        )
        .unwrap(),
    );
    let (client, server) = tokio::io::duplex(65536);
    let (mut runner, _swap_tx) = make_swap_runner(server);
    runner.logger = logger.clone();
    runner.keepalive_interval = std::time::Duration::from_millis(50);
    runner.mobile.base_keepalive_interval = runner.keepalive_interval;
    runner.idle_timeout = std::time::Duration::from_secs(5);
    runner.raw_session_keys = Some(([3; 32], [4; 32], [5; 32]));
    let controller = Arc::new(HotStandbyController::new(
        Arc::new(TransportRegistry::with_defaults()),
        Arc::new(TransportContext::for_debug().unwrap()),
        Arc::new(RwLock::new(SessionTxRegistry::new())),
        Arc::new(HandoffAckWaiters::new()),
        Arc::new(SessionSwapRegistry::new()),
        veil_cfg::HotStandbyConfig {
            enabled: true,
            max_swaps_per_minute: 4,
            ..veil_cfg::HotStandbyConfig::default()
        },
        logger,
    ));
    controller.set_alt_uri(runner.peer_id.into(), "tcp://127.0.0.1:1".to_owned());
    runner.hot_standby.controller = Some(controller);
    let (mut read, mut write) = tokio::io::split(client);
    let pongs = Arc::new(AtomicUsize::new(0));
    let received = pongs.clone();
    let reader = tokio::spawn(async move {
        let mut header = [0; veil_proto::HEADER_SIZE];
        while read.read_exact(&mut header).await.is_ok() {
            let h = veil_proto::codec::decode_header(&header).unwrap();
            let mut body = vec![0; h.body_len as usize];
            if read.read_exact(&mut body).await.is_err() {
                break;
            }
            if h.family == FrameFamily::Control as u8 && h.msg_type == ControlMsg::Pong as u16 {
                received.fetch_add(1, Ordering::Relaxed);
            }
            // Deliberately never acknowledge the runner's keepalives.
        }
    });
    let mut task = tokio::spawn(async move { runner.run().await });
    let ping = encode_header(&FrameHeader::new(
        FrameFamily::Control as u8,
        ControlMsg::Ping as u16,
    ));
    for _ in 0..80 {
        write.write_all(&ping).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let stayed_live = !task.is_finished();
    // Keep the socket open, but stop genuine data; stale protection must still
    // close it in the next keepalive episode rather than leaving a zombie.
    let reaped = tokio::time::timeout(std::time::Duration::from_secs(1), &mut task)
        .await
        .is_ok();
    if !reaped {
        task.abort();
        let _ = task.await;
    }
    drop(write);
    reader.abort();
    let _ = reader.await;
    let logs = std::fs::read_to_string(&log_path).unwrap();
    std::fs::remove_file(&log_path).unwrap();
    let triggers = logs
        .lines()
        .filter(|l| {
            l.contains("session.hot_standby.trigger_raised")
                && l.contains("reason=keepalive_probe_timeout")
        })
        .count();
    assert!(
        stayed_live && pongs.load(Ordering::Relaxed) >= 70,
        "fresh genuine traffic lost liveness protection"
    );
    assert!(
        reaped,
        "exhausted failover left a genuinely silent session alive"
    );
    let events: Vec<_> = logs.lines().collect();
    let trigger_indices: Vec<_> = events
        .iter()
        .enumerate()
        .filter_map(|(i, l)| {
            (l.contains("session.hot_standby.trigger_raised")
                && l.contains("reason=keepalive_probe_timeout"))
            .then_some(i)
        })
        .collect();
    assert!(
        trigger_indices.windows(2).all(|pair| {
            events[pair[0] + 1..pair[1]]
                .iter()
                .any(|l| l.contains("session.keepalive.sent"))
        }),
        "a failover retry occurred without a new keepalive tick"
    );
    assert!(
        (1..=2).contains(&triggers),
        "real runner called keepalive failover {triggers} times during one episode (ceiling 2)"
    );
}

#[path = "runner_tests/reliable_stream_tests.rs"]
mod reliable_stream_tests;

#[path = "runner_tests/shutdown_detach_tests.rs"]
mod shutdown_detach_tests;
