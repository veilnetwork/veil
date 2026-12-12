use super::*;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use veil_app::registry::AppMessage;
use veil_proto::{AppRtDataPayload, family::AppMsg};
use veil_transport::{
    Transport, TransportContext, TransportListener, TransportUri,
    quic::QuicTransport,
    quic::{PunchedQuicRole, promote_punched_quic},
};

async fn runner_channels_over_real_quic(
    flows: bool,
    parallel: bool,
    rotate: bool,
    shared: bool,
    resumed: bool,
) {
    runner_channels_with_backlog(flows, parallel, rotate, shared, resumed, None, None).await;
}

async fn runner_channels_with_backlog(
    flows: bool,
    parallel: bool,
    rotate: bool,
    shared: bool,
    resumed: bool,
    reliable_priority: Option<u8>,
    idle_probe: Option<Duration>,
) {
    runner_channels_with_partial_read(
        flows,
        parallel,
        rotate,
        shared,
        resumed,
        RunnerProbe {
            reliable_priority,
            idle_probe,
            ..RunnerProbe::default()
        },
    )
    .await;
}

async fn receive_after_warmup(receiver: &mut mpsc::Receiver<AppMessage>) -> AppMessage {
    loop {
        let message = receiver.recv().await.expect("runner receiver closed");
        if !matches!(&message, AppMessage::RtData { payload, .. } if payload.seq == u32::MAX) {
            return message;
        }
    }
}

async fn warm_legacy_source_channels(
    senders: &[mpsc::Sender<PriorityFrame>],
    receivers: &mut [mpsc::Receiver<AppMessage>],
    diagnostics: &[Arc<ParallelDiagnostics>],
    app_id: [u8; 32],
) {
    // These legacy, one-way children predate readiness requests. Keep a
    // paced producer alive while they authenticate; startup loss is allowed.
    // The partial canonical frame remains in place throughout preparation.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            for sender in senders {
                for lane in [0, 2, 3] {
                    let body = AppRtDataPayload {
                        src_app_id: [0xb0; 32],
                        app_id,
                        endpoint_id: 1,
                        seq: u32::MAX,
                        timestamp_us: 0,
                        marker: 0,
                        payload_type: 0,
                        payload: vec![0x57; 32],
                    }.encode();
                    let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppRtData as u16);
                    header.body_len = body.len() as u32;
                    let mut frame = encode_header(&header).to_vec();
                    frame.extend(body);
                    sender.send((lane, veil_bufpool::pooled_shared_from_vec(frame))).await.unwrap();
                }
            }
            for receiver in receivers.iter_mut() {
                while let Ok(message) = receiver.try_recv() {
                    assert!(matches!(message, AppMessage::RtData { payload, .. } if payload.seq == u32::MAX));
                }
            }
            if diagnostics.iter().all(|d| [0, 2, 3].iter().all(|&lane| d.sent_this_generation(lane) > 0)) { break; }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.expect("independent source children did not authenticate");
}

#[derive(Default)]
struct RunnerProbe {
    reliable_priority: Option<u8>,
    idle_probe: Option<Duration>,
    partial: Option<usize>,
}

async fn runner_channels_with_partial_read(
    flows: bool,
    parallel: bool,
    rotate: bool,
    shared: bool,
    resumed: bool,
    probe: RunnerProbe,
) {
    let RunnerProbe {
        reliable_priority,
        idle_probe,
        partial,
    } = probe;
    let blocked_reliable = reliable_priority.is_some();
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let registry = Arc::new(ParallelRegistry::default());
    let listener: Option<Arc<dyn TransportListener>> = if shared {
        let uri: TransportUri = "quic://127.0.0.1:0".parse().unwrap();
        Some(Arc::from(
            QuicTransport
                .bind(&uri, Arc::clone(&context))
                .await
                .unwrap(),
        ))
    } else {
        None
    };
    let (a, b_task) = if let Some(listener) = &listener {
        let uri: TransportUri = format!("quic://{}", listener.local_addr()).parse().unwrap();
        let listener = Arc::clone(listener);
        let accepted = tokio::spawn(async move { listener.accept().await });
        let a = QuicTransport
            .connect(&uri, Arc::clone(&context))
            .await
            .unwrap();
        (a, accepted)
    } else {
        let a_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let b_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a_addr = a_socket.local_addr().unwrap();
        let b_addr = b_socket.local_addr().unwrap();
        let b_context = Arc::clone(&context);
        let b_task = tokio::spawn(async move {
            promote_punched_quic(b_socket, a_addr, b_context, PunchedQuicRole::Responder).await
        });
        let a = promote_punched_quic(a_socket, b_addr, context, PunchedQuicRole::Initiator)
            .await
            .unwrap();
        (a, b_task)
    };
    let a_datagrams = a.quic_datagrams().unwrap();
    let a_parallel = a.parallel_quic().unwrap();
    let mut a_stream = a.into_stream().unwrap();
    // Advertise the first bidi stream before waiting for accept_bi.
    a_stream.write_all(b"test").await.unwrap();
    let b = b_task.await.unwrap().unwrap();
    let b_datagrams = b.quic_datagrams().unwrap();
    let b_parallel = b.parallel_quic().unwrap();
    let mut b_stream = b.into_stream().unwrap();
    let mut prelude = [0u8; 4];
    b_stream.read_exact(&mut prelude).await.unwrap();

    let mut keys = [([1; 32], [2; 32]), ([2; 32], [1; 32])];
    let mut node_ids = [[1; 32], [2; 32]];
    let mut resumed_caps = None;
    if resumed {
        use base64::Engine as _;
        use veil_node_runtime::local_identity::HandshakeIdentity;
        use veil_session::handshake::perform_ovl1_handshake;
        use veil_session::ticket::{TicketIssuer, TicketKey};
        let identities = [0xAA, 0xBB].map(|seed| {
            let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let public_key =
                base64::engine::general_purpose::STANDARD.encode(sk.verifying_key().to_bytes());
            HandshakeIdentity {
                algo: veil_cfg::SignatureAlgorithm::Ed25519,
                node_id: veil_cfg::NodeId::from_public_key(
                    veil_cfg::SignatureAlgorithm::Ed25519,
                    &public_key,
                )
                .unwrap(),
                public_key,
                private_key: base64::engine::general_purpose::STANDARD.encode([seed; 32]),
                nonce: format!("resume-test-{seed}"),
            }
        });
        node_ids = identities
            .each_ref()
            .map(|identity| *identity.node_id.as_bytes());
        let issuer = Arc::new(std::sync::Mutex::new(TicketIssuer::new(
            TicketKey::generate(),
        )));
        let blob = issuer.lock().unwrap().issue_for_instance(
            [3; 32],
            node_ids[0],
            [5; 16],
            [2; 32],
            [1; 32],
        );
        let ticket = veil_proto::session::ClientTicketEntry {
            blob,
            tx_key: [1; 32],
            rx_key: [2; 32],
            session_id: [3; 32],
            peer_public_key: identities[1].public_key.clone(),
            peer_nonce: identities[1].nonce.clone(),
            issued_at: std::time::Instant::now(),
        };
        let (a_result, b_result) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                perform_ovl1_handshake(
                    &mut a_stream,
                    &identities[0],
                    NodeRole::Core,
                    veil_cfg::DiscoveryMode::Public,
                    None,
                    None,
                    None,
                    Some(node_ids[1]),
                    Some(ticket),
                    None,
                    None,
                    &[],
                    false,
                    true,
                    None,
                    None,
                    None,
                ),
                perform_ovl1_handshake(
                    &mut b_stream,
                    &identities[1],
                    NodeRole::Core,
                    veil_cfg::DiscoveryMode::Public,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(issuer),
                    None,
                    &[],
                    false,
                    true,
                    None,
                    None,
                    None,
                ),
            )
        })
        .await
        .expect("resumption over real QUIC timed out");
        let results = [a_result.unwrap(), b_result.unwrap()];
        for (index, result) in results.iter().enumerate() {
            assert!(result.remote_caps_stated);
            assert!(result.remote_capabilities.supports_shared_parallel_quic());
            assert!(result.remote_capabilities.supports_duplex_parallel_quic());
            assert_ne!(result.session_keys.tx_key, keys[index].0);
            assert_ne!(result.session_keys.rx_key, keys[index].1);
            keys[index] = (result.session_keys.tx_key, result.session_keys.rx_key);
        }
        resumed_caps = Some(results.map(|result| result.remote_capabilities));
    }

    if let Some(bytes) = partial {
        assert!(!rotate && !resumed);
        let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppData as u16);
        header.body_len = 4096;
        let mut unfinished = encode_header(&header).to_vec();
        unfinished.extend_from_slice(&[0x55; 32]);
        a_stream.write_all(&unfinished[..bytes]).await.unwrap();
        b_stream.write_all(&unfinished[..bytes]).await.unwrap();
        // Neither peer completes this ordered frame during the probe. Both
        // must still dequeue local sources onto real independent connections.
    }
    let mut tasks = Vec::new();
    let mut runner_indices = Vec::new();
    if let Some(listener) = listener {
        let registry = Arc::clone(&registry);
        tasks.push(tokio::spawn(async move {
            loop {
                let connection = listener.accept().await.unwrap();
                let datagrams = connection.quic_datagrams();
                let stream = connection.into_stream().unwrap();
                match registry.peek_and_dispatch(stream, datagrams).await {
                    ParallelPeekOutcome::Bound => {}
                    ParallelPeekOutcome::Drop(_) => {} // rekey can retire a proof in flight
                    ParallelPeekOutcome::Handshake(_) => {
                        panic!("child created a new canonical peer")
                    }
                }
            }
        }));
    }
    let mut receivers = Vec::new();
    let mut senders = Vec::new();
    let mut endpoints = Vec::new();
    let mut diagnostics = Vec::new();
    let mut writer_attempts = Vec::new();
    let app_id = [0xa0; 32];
    for (direction, device) in [
        (a_stream, a_datagrams, keys[0].0, keys[0].1, a_parallel),
        (b_stream, b_datagrams, keys[1].0, keys[1].1, b_parallel),
    ]
    .into_iter()
    .enumerate()
    {
        let (stream, datagrams, tx_key, rx_key, handle) = device;
        let (_, dummy) = tokio::io::duplex(64);
        let (mut runner, _) = make_swap_runner(dummy);
        let dispatcher = Arc::new(make_test_dispatcher(NodeRole::Core));
        let (endpoint, receiver) = dispatcher.app_registry.register(app_id, 1, 64);
        endpoints.push(endpoint);
        let (out_tx, out_rx) = mpsc::channel::<PriorityFrame>(32);
        let attempted = Arc::new(tokio::sync::Notify::new());
        writer_attempts.push(Arc::clone(&attempted));
        runner.stream = if parallel && !rotate {
            Box::new(StoppedStreamWriter { stream, attempted })
        } else {
            stream
        };
        let offer = if handle.has_exclusive_accept() {
            ParallelQuicOffer::new(handle)
        } else {
            ParallelQuicOffer::new(handle).with_registry(Arc::clone(&registry))
        };
        diagnostics.push(offer.diagnostics());
        let caps = resumed_caps.as_ref().map(|caps| &caps[direction]);
        runner.quic_datagrams = Some(RealtimeLaneOffer {
            peer_datagrams: true,
            transport: veil_session::runner::RealtimeTransportOffer::Quic(datagrams),
            peer_rotates: caps.is_none_or(|caps| caps.supports_realtime_rekey()),
            peer_flows: caps.map_or(flows, |caps| caps.supports_datagram_flows()),
            peer_circuit_datagrams: caps.is_some_and(|caps| caps.supports_circuit_datagrams()),
            peer_neutral_forwards: caps
                .is_some_and(|caps| caps.supports_neutral_forward_datagrams()),
            peer_realtime_forward_lifetime: false,
            parallel: (parallel && caps.is_none_or(|caps| caps.supports_parallel_quic()))
                .then_some(offer),
        });
        runner.session_id = [3; 32];
        runner.raw_session_keys = Some((tx_key, rx_key, [3; 32]));
        runner.local_node_id = node_ids[direction];
        runner.peer_id = node_ids[1 - direction];
        if rotate || resumed {
            runner.crypto.tx_cipher = Some(veil_crypto::session_cipher::SessionCipher::new(
                &tx_key, true,
            ));
            runner.crypto.rx_cipher = Some(veil_crypto::session_cipher::SessionCipher::new(
                &rx_key, true,
            ));
        }
        if rotate {
            // Only A initiates; B exercises the actual responder rekey arm.
            if direction == 0 {
                runner.rekey.time_threshold_secs = 1;
            }
        }
        if let Some(timeout) = idle_probe {
            runner.idle_timeout = timeout;
            runner.keepalive_interval = Duration::ZERO;
        }
        runner.outbox = Some(out_rx.into());
        runner.ban_list = Arc::clone(&dispatcher.abuse.ban_list);
        runner.violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
        runner.logger = Arc::clone(&dispatcher.logger);
        runner.dispatcher = dispatcher;
        runner_indices.push(tasks.len());
        tasks.push(tokio::spawn(async move { runner.run().await }));
        receivers.push(receiver);
        senders.push(out_tx);
    }
    if parallel {
        warm_legacy_source_channels(&senders, &mut receivers, &diagnostics, app_id).await;
    }
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let probe_started = tokio::time::Instant::now();
        let mut last_received = [None; 2];
        let mut rekey_boundary = [None; 2];
        let mut received_after_rekey = [0usize; 2];
        // Exercise BOTH queue selections and both directions through actual
        // SessionRunners, QUIC DATAGRAM I/O, frame parsing and app dispatch.
        for direction in 0..2 {
            if rotate && direction != 0 {
                // The first producer crossed a credential generation while
                // the other was idle. Prepare its new children before measuring.
                warm_legacy_source_channels(&senders, &mut receivers, &diagnostics, app_id).await;
            }
            let mut backlog_start: Option<[u64; 3]> = None;
            for seq in 0..if idle_probe.is_some() {
                450
            } else if rotate {
                400
            } else if parallel {
                200
            } else {
                16
            } {
                if rotate && diagnostics[direction].rekeys() > 0 {
                    rekey_boundary[direction].get_or_insert(seq + 1);
                }
                let data = vec![seq as u8; if seq % 2 == 0 { 160 } else { 1500 }];
                let payload = AppRtDataPayload {
                    src_app_id: [0xb0; 32],
                    app_id,
                    endpoint_id: 1,
                    seq,
                    timestamp_us: u64::from(seq) * 20_000,
                    marker: 0,
                    payload_type: 0,
                    payload: data.clone(),
                };
                let body = payload.encode();
                let mut header = FrameHeader::new(FrameFamily::App as u8, AppMsg::AppRtData as u16);
                header.body_len = body.len() as u32;
                let mut frame = encode_header(&header).to_vec();
                frame.extend(body);
                let local_priority = if let Some([primary, _, _]) = backlog_start {
                    if diagnostics[direction].sent(0) < primary + 24 {
                        0
                    } else {
                        [0, 2, 3][seq as usize % 3]
                    }
                } else if parallel && seq % 7 == 0 {
                    1
                } else if parallel {
                    [0, 2, 3][seq as usize % 3]
                } else if seq % 2 == 0 {
                    0
                } else {
                    2
                };
                let frame = veil_bufpool::pooled_shared_from_vec(frame);
                senders[direction]
                    .send((local_priority, frame.clone()))
                    .await
                    .unwrap();
                if idle_probe.is_some() {
                    senders[1 - direction]
                        .send((local_priority, frame))
                        .await
                        .unwrap();
                    match receive_after_warmup(&mut receivers[direction]).await {
                        AppMessage::RtData { payload, .. } => {
                            assert_eq!(payload.seq, seq);
                            assert_eq!(payload.payload, data);
                        }
                        other => panic!("unexpected reverse dispatch {other:?}"),
                    }
                }
                // A credential transition may drop an unreliable datagram.
                // Keep the producer alive, then require fresh delivery after
                // the new generation instead of waiting forever for a lost cell.
                let received = if rotate {
                    match tokio::time::timeout(
                        Duration::from_millis(100),
                        receive_after_warmup(&mut receivers[1 - direction]),
                    )
                    .await
                    {
                        Ok(message) => message,
                        Err(_) => continue,
                    }
                } else {
                    receive_after_warmup(&mut receivers[1 - direction]).await
                };
                match received {
                    AppMessage::RtData {
                        src_node_id,
                        payload,
                        ..
                    } => {
                        assert_eq!(src_node_id, node_ids[direction]);
                        if rotate {
                            assert!(payload.seq <= seq, "unproduced sequence");
                            assert!(
                                last_received[direction].is_none_or(|last| payload.seq > last),
                                "duplicate or reordered cell"
                            );
                            last_received[direction] = Some(payload.seq);
                            assert_eq!(
                                payload.payload,
                                vec![
                                    payload.seq as u8;
                                    if payload.seq % 2 == 0 { 160 } else { 1500 }
                                ]
                            );
                            if rekey_boundary[direction]
                                .is_some_and(|boundary| payload.seq >= boundary)
                            {
                                received_after_rekey[direction] += 1;
                            }
                        } else {
                            assert_eq!(payload.seq, seq);
                            assert_eq!(payload.payload, data);
                        }
                    }
                    other => panic!("unexpected dispatched message {other:?}"),
                }
                if parallel {
                    // Keep a paced producer while TLS binding
                    // warms, then prove frames used BOTH independent senders.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    if seq >= 16
                        && diagnostics[direction].sent_this_generation(0) >= 8
                        && diagnostics[direction].sent_this_generation(2) >= 8
                        && diagnostics[direction].sent_this_generation(3) >= 8
                        && (!rotate
                            || (diagnostics[direction].rekeys() >= 1
                                && received_after_rekey[direction] >= 8))
                    {
                        if idle_probe.is_some() && probe_started.elapsed() < Duration::from_secs(2)
                        {
                            continue;
                        }
                        if blocked_reliable {
                            if backlog_start.is_none() {
                                backlog_start =
                                    Some([0, 2, 3].map(|lane| diagnostics[direction].sent(lane)));
                                // Fill the eight-frame writer channel and retain
                                // a reliable FIFO backlog in the actual runner.
                                // Audio must continue for multiple source rounds.
                                for reliable_seq in 0..32 {
                                    let body = veil_proto::AppDataPayload {
                                        app_id,
                                        endpoint_id: 1,
                                        seq: reliable_seq,
                                        data: vec![0x55; 4096],
                                    }
                                    .encode();
                                    let mut header = FrameHeader::new(
                                        FrameFamily::App as u8,
                                        AppMsg::AppData as u16,
                                    );
                                    header.body_len = body.len() as u32;
                                    let mut frame = encode_header(&header).to_vec();
                                    frame.extend(body);
                                    senders[direction]
                                        .send((
                                            reliable_priority.unwrap(),
                                            veil_bufpool::pooled_shared_from_vec(frame),
                                        ))
                                        .await
                                        .unwrap();
                                }
                                writer_attempts[direction].notified().await;
                                continue;
                            }
                            let [primary, secondary, additional] = backlog_start.unwrap();
                            if diagnostics[direction].sent(0) < primary + 24
                                || diagnostics[direction].sent(2) < secondary + 8
                                || diagnostics[direction].sent(3) < additional + 8
                            {
                                continue;
                            }
                        }
                        break;
                    }
                }
            }
        }
        if rotate {
            assert!(
                received_after_rekey
                    .into_iter()
                    .all(|received| received >= 8),
                "new credentials did not restore bidirectional delivery"
            );
        }
    })
    .await;
    if let Some(timeout) = idle_probe {
        // Silence must still reap the parent; observing the old last-RX stamp
        // again is not a new packet and must not keep it alive indefinitely.
        tokio::time::sleep(timeout * 2).await;
        assert!(
            runner_indices
                .iter()
                .all(|index| tasks[*index].is_finished()),
            "authenticated datagram liveness masked a genuinely silent peer"
        );
    }
    // Aborting a runner must also drop its receive task and transport clones.
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert!(
        result.is_ok(),
        "local QUIC channels stalled (blocked_reliable={blocked_reliable}); sent={:?}",
        diagnostics
            .iter()
            .map(|observations| [0, 2, 3].map(|lane| observations.sent(lane)))
            .collect::<Vec<_>>()
    );
    if parallel {
        for observations in &diagnostics {
            assert!(
                observations.sent(0) >= 8,
                "primary must leave the shared connection"
            );
            assert!(
                observations.sent(2) >= 8,
                "secondary must use its own connection too"
            );
            assert!(
                observations.sent(3) >= 8,
                "additional source must use its own connection"
            );
            assert_eq!(observations.sent(1), 0, "transit must remain neutral");
            if rotate {
                assert!(
                    observations.rekeys() >= 1,
                    "canonical rekey did not complete"
                );
                assert!(
                    observations.sent_this_generation(0) >= 8,
                    "primary did not rebind"
                );
                assert!(
                    observations.sent_this_generation(2) >= 8,
                    "secondary did not rebind"
                );
                assert!(
                    observations.sent_this_generation(3) >= 8,
                    "additional source did not rebind"
                );
            }
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while diagnostics
                .iter()
                .any(|observations| observations.active_connections() != 0)
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("child tasks/connections survived their session");
    }
}

#[tokio::test]
async fn local_sources_keep_sending_with_a_full_reliable_writer_queue() {
    runner_channels_with_backlog(true, true, false, true, false, Some(1), None).await;
}

#[tokio::test]
async fn local_sources_bypass_reliable_primary_backlog() {
    runner_channels_with_backlog(true, true, false, true, false, Some(0), None).await;
}

#[tokio::test]
async fn local_sources_bypass_reliable_secondary_backlog() {
    runner_channels_with_backlog(true, true, false, true, false, Some(2), None).await;
}

#[tokio::test]
async fn local_sources_bypass_reliable_background_backlog() {
    runner_channels_with_backlog(true, true, false, true, false, Some(3), None).await;
}

#[tokio::test]
async fn resumed_shared_quic_sessions_keep_both_independent_senders() {
    runner_channels_over_real_quic(true, true, false, true, true).await;
}

#[tokio::test]
async fn opaque_channels_run_bidirectionally_over_real_quic() {
    runner_channels_over_real_quic(true, false, false, false, false).await;
}

#[tokio::test]
async fn legacy_datagram_lane_still_runs_bidirectionally_over_real_quic() {
    runner_channels_over_real_quic(false, false, false, false, false).await;
}

/// Stop the primary writer after QUIC setup, retaining the same connection's
/// real datagram handle. No fake dispatcher or mocked datagram transport.
struct StoppedStreamWriter {
    stream: BoxIoStream,
    attempted: Arc<tokio::sync::Notify>,
}

#[tokio::test]
async fn neutral_forward_datagrams_require_capability_and_keep_legacy_ordered_fallback() {
    use veil_proto::{
        delivery::{DeliveryEnvelope, ForwardPayload},
        family::DeliveryMsg,
    };
    for (negotiated, stopped) in [(true, true), (false, true), (false, false)] {
        let context = Arc::new(TransportContext::for_debug().unwrap());
        let uri: TransportUri = "quic://127.0.0.1:0".parse().unwrap();
        let listener = QuicTransport.bind(&uri, context.clone()).await.unwrap();
        let uri: TransportUri = format!("quic://{}", listener.local_addr()).parse().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await });
        let a = QuicTransport.connect(&uri, context).await.unwrap();
        let a_datagrams = a.quic_datagrams().unwrap();
        let mut a_stream = a.into_stream().unwrap();
        a_stream.write_all(b"test").await.unwrap();
        let b = accepted.await.unwrap().unwrap();
        let b_datagrams = b.quic_datagrams().unwrap();
        let mut b_stream = b.into_stream().unwrap();
        b_stream.read_exact(&mut [0; 4]).await.unwrap();
        let mut tasks = Vec::new();
        let mut senders = Vec::new();
        let mut receivers = Vec::new();
        let mut endpoints = Vec::new();
        let mut attempts = Vec::new();
        let ids = [[1; 32], [2; 32]];
        let app = [0xa0; 32];
        for (direction, (stream, datagrams, tx, rx)) in [
            (a_stream, a_datagrams, [1; 32], [2; 32]),
            (b_stream, b_datagrams, [2; 32], [1; 32]),
        ]
        .into_iter()
        .enumerate()
        {
            let (_, dummy) = tokio::io::duplex(64);
            let (mut runner, _) = make_swap_runner(dummy);
            let mut dispatcher = make_test_dispatcher(NodeRole::Core);
            dispatcher.local_node_id = ids[direction];
            let (endpoint, receiver) = dispatcher.app_registry.register(app, 1, 8);
            endpoints.push(endpoint);
            receivers.push(receiver);
            let attempted = Arc::new(tokio::sync::Notify::new());
            attempts.push(attempted.clone());
            runner.stream = if stopped {
                Box::new(StoppedStreamWriter { stream, attempted })
            } else {
                stream
            };
            runner.quic_datagrams = Some(RealtimeLaneOffer {
                peer_datagrams: true,
                transport: veil_session::runner::RealtimeTransportOffer::Quic(datagrams),
                peer_rotates: true,
                peer_flows: true,
                peer_circuit_datagrams: false,
                peer_neutral_forwards: negotiated,
                peer_realtime_forward_lifetime: false,
                parallel: None,
            });
            runner.local_node_id = ids[direction];
            runner.peer_id = ids[1 - direction];
            runner.session_id = [3; 32];
            runner.raw_session_keys = Some((tx, rx, [3; 32]));
            runner.crypto.tx_cipher =
                Some(veil_crypto::session_cipher::SessionCipher::new(&tx, true));
            runner.crypto.rx_cipher =
                Some(veil_crypto::session_cipher::SessionCipher::new(&rx, true));
            let (sender, outbox) = veil_session::frame_outbox::frame_channel(8);
            senders.push(sender);
            runner.outbox = Some(outbox);
            let dispatcher = Arc::new(dispatcher);
            runner.ban_list = dispatcher.abuse.ban_list.clone();
            runner.violation_tracker = dispatcher.abuse.violation_tracker.clone();
            runner.dispatcher = dispatcher;
            tasks.push(tokio::spawn(async move { runner.run().await }));
        }
        // Query the actual runner generation before choosing an origin hop.
        // Both links offer QUIC; only negotiated peers can carry this Forward.
        tokio::time::timeout(Duration::from_secs(1), async {
            while !senders.iter().all(|s| s.has_datagram_transport()) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("runner did not publish generic transport readiness");
        for sender in &senders {
            assert_eq!(sender.has_neutral_forward_datagram_transport(), negotiated);
        }
        let body = ForwardPayload {
            next_hop_node_id: ids[1],
            relay_hops: 0,
            delivery_attempt: None,
            traffic_class: Some(veil_proto::priority::INTERACTIVE),
            envelope: DeliveryEnvelope {
                recipient: veil_proto::recipient::Recipient::any(ids[1]),
                sender_node_id: ids[0],
                src_app_id: [0xb0; 32],
                app_id: app,
                endpoint_id: 1,
                content_id: [9; 32],
                created_at: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
                ttl_secs: veil_proto::delivery::FORWARD_REALTIME_TTL_SECS,
                payload: b"neutral opaque data".to_vec(),
                trace_id: 0,
                require_ack: false,
            },
        }
        .encode();
        let mut header = FrameHeader::new(FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16);
        header.set_priority(veil_proto::priority::INTERACTIVE);
        header.body_len = body.len() as u32;
        let mut frame = encode_header(&header).to_vec();
        frame.extend(body);
        senders[0]
            .try_send((0, veil_bufpool::pooled_shared_from_vec(frame)))
            .unwrap();
        let receive = tokio::time::timeout(Duration::from_millis(300), receivers[1].recv()).await;
        if negotiated || !stopped {
            match receive
                .expect("neutral data did not reach the endpoint")
                .unwrap()
            {
                AppMessage::Deliver { data, .. } => assert_eq!(&*data, b"neutral opaque data"),
                other => panic!("unexpected neutral delivery: {other:?}"),
            }
        } else {
            assert!(
                receive.is_err(),
                "unnegotiated neutral datagram reached an old decoder"
            );
            tokio::time::timeout(Duration::from_secs(1), attempts[0].notified())
                .await
                .expect("legacy ordered fallback was never attempted");
        }
        for task in tasks {
            task.abort();
            let _ = task.await;
        }
        for sender in &senders {
            assert!(!sender.has_datagram_transport());
            assert!(!sender.has_neutral_forward_datagram_transport());
        }
    }
}

impl tokio::io::AsyncRead for StoppedStreamWriter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StoppedStreamWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.attempted.notify_one();
        std::task::Poll::Pending
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Pending
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

async fn runner_circuit_datagrams_over_real_quic(
    negotiated: bool,
    stop_writer: bool,
    offer_lane: bool,
) {
    use veil_anonymity::{
        circuit_data::{CircuitCellBytes, Direction, apply_layer, wrap_payload},
        circuit_origin::{OriginCircuit, OriginCircuitTable},
        circuit_wire::CircuitDataPayload,
    };
    use veil_proto::family::RelayChainMsg;
    let a_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a_addr, b_addr) = (
        a_socket.local_addr().unwrap(),
        b_socket.local_addr().unwrap(),
    );
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let b_context = Arc::clone(&context);
    let b_task = tokio::spawn(async move {
        promote_punched_quic(b_socket, a_addr, b_context, PunchedQuicRole::Responder).await
    });
    let a = promote_punched_quic(a_socket, b_addr, context, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    let a_datagrams = a.quic_datagrams().unwrap();
    let mut a_stream = a.into_stream().unwrap();
    a_stream.write_all(b"test").await.unwrap();
    let b = b_task.await.unwrap().unwrap();
    let b_datagrams = b.quic_datagrams().unwrap();
    let mut b_stream = b.into_stream().unwrap();
    b_stream.read_exact(&mut [0u8; 4]).await.unwrap();

    let cell_bytes = CircuitCellBytes::legacy(); // 16 KiB: real fragmentation
    let circuit_key = [0x44; 32];
    let circuit_id = 4242;
    let circuit_frame = |circuit_id, seq, msg| {
        let bytes = vec![seq as u8; 250];
        let mut cipher = wrap_payload(&bytes, cell_bytes).unwrap();
        apply_layer(&circuit_key, Direction::Return, seq, &mut cipher);
        let body = CircuitDataPayload {
            circuit_id,
            seq,
            ciphertext: cipher,
        }
        .encode(cell_bytes)
        .unwrap();
        let mut header = FrameHeader::new(FrameFamily::RelayChain as u8, msg as u16);
        header.set_priority(veil_proto::priority::INTERACTIVE);
        header.body_len = body.len() as u32;
        let mut frame = encode_header(&header).to_vec();
        frame.extend(body);
        (
            veil_proto::priority::INTERACTIVE,
            veil_bufpool::pooled_shared_from_vec(frame),
        )
    };
    let mut tasks = Vec::new();
    let mut senders = Vec::new();
    let mut receivers = Vec::new();
    let mut stopped = Vec::new();
    for (stream, datagrams, tx_key, rx_key) in [
        (a_stream, a_datagrams, [1; 32], [2; 32]),
        (b_stream, b_datagrams, [2; 32], [1; 32]),
    ] {
        let (_, dummy) = tokio::io::duplex(64);
        let (mut runner, _) = make_swap_runner(dummy);
        let mut dispatcher = make_test_dispatcher(NodeRole::Core);
        dispatcher.circuit_origin = Some(Arc::new(OriginCircuitTable::new()));
        let mut circuit_receivers = Vec::new();
        for id in [circuit_id, circuit_id + 1] {
            dispatcher
                .circuit_origin
                .as_ref()
                .unwrap()
                .insert(Arc::new(OriginCircuit {
                    cell_bytes,
                    circuit_keys: vec![circuit_key],
                    first_hop: [1; 32],
                    origin_circuit_id: id,
                    created_tick: 0,
                    last_sent_tick: Default::default(),
                    confirmed: Arc::default(),
                    is_reply: false,
                    last_return_tick: Arc::default(),
                }));
            let (recv_tx, recv_rx) = mpsc::channel(32);
            dispatcher.stream_recv.lock().unwrap().insert(id, recv_tx);
            circuit_receivers.push(recv_rx);
        }
        let attempted = Arc::new(tokio::sync::Notify::new());
        stopped.push(Arc::clone(&attempted));
        runner.stream = if stop_writer {
            Box::new(StoppedStreamWriter { stream, attempted })
        } else {
            stream
        };
        runner.quic_datagrams = offer_lane.then_some(RealtimeLaneOffer {
            peer_datagrams: true,
            transport: veil_session::runner::RealtimeTransportOffer::Quic(datagrams),
            peer_rotates: true,
            peer_flows: true,
            peer_circuit_datagrams: negotiated,
            peer_neutral_forwards: false,
            peer_realtime_forward_lifetime: false,
            parallel: None,
        });
        runner.session_id = [3; 32];
        runner.raw_session_keys = Some((tx_key, rx_key, [3; 32]));
        let (out_tx, out_rx) = mpsc::channel(32);
        runner.outbox = Some(out_rx.into());
        let dispatcher = Arc::new(dispatcher);
        runner.ban_list = Arc::clone(&dispatcher.abuse.ban_list);
        runner.violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
        runner.logger = Arc::clone(&dispatcher.logger);
        runner.dispatcher = dispatcher;
        tasks.push(tokio::spawn(async move { runner.run().await }));
        senders.push(out_tx);
        receivers.push(circuit_receivers);
    }
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        for direction in 0..2 {
            if stop_writer {
                // Reliable control/file cells are already held by the writer.
                senders[direction]
                    .send(circuit_frame(circuit_id, 1, RelayChainMsg::CircuitData))
                    .await
                    .unwrap();
                stopped[direction].notified().await;
                assert!(
                    receivers[1 - direction]
                        .iter_mut()
                        .all(|rx| rx.try_recv().is_err())
                );
            }
            for seq in 2..=7 {
                for (index, id) in [circuit_id, circuit_id + 1].into_iter().enumerate() {
                    senders[direction]
                        .send(circuit_frame(id, seq, RelayChainMsg::CircuitDatagram))
                        .await
                        .unwrap();
                    let got = receivers[1 - direction][index].recv().await.unwrap();
                    assert_eq!(got, vec![seq as u8; 250]);
                }
            }
            // Reliable seq=1 never rode the datagram lane.
            assert!(
                receivers[1 - direction]
                    .iter_mut()
                    .all(|rx| rx.try_recv().is_err())
            );
        }
    })
    .await;
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    assert!(
        result.is_ok(),
        "circuit transport must deliver in both directions, negotiated={negotiated}, stopped={stop_writer}"
    );
}

#[tokio::test]
async fn circuit_datagrams_survive_stopped_ordered_writers_over_real_quic() {
    runner_circuit_datagrams_over_real_quic(true, true, true).await;
}

#[tokio::test]
async fn older_opaque_flow_peer_receives_circuit_cells_via_legacy_stream() {
    runner_circuit_datagrams_over_real_quic(false, false, true).await;
}

#[tokio::test]
async fn circuit_cells_preserve_stream_only_transport_fallback() {
    runner_circuit_datagrams_over_real_quic(true, false, false).await;
}

#[tokio::test]
async fn independent_parallel_senders_deliver_through_actual_runners_with_stopped_main_writers() {
    runner_channels_over_real_quic(true, true, false, false, false).await;
}

#[tokio::test]
async fn independent_parallel_senders_rebind_after_actual_canonical_rekey() {
    runner_channels_over_real_quic(true, true, true, false, false).await;
}

#[tokio::test]
async fn shared_listener_parallel_senders_deliver_with_stopped_main_writers() {
    runner_channels_over_real_quic(true, true, false, true, false).await;
}

#[tokio::test]
async fn shared_listener_parallel_senders_rebind_after_actual_canonical_rekey() {
    runner_channels_over_real_quic(true, true, true, true, false).await;
}

/// Two clients share one relay listener. Replies must use the authenticated
/// ingress child through the relay's existing neutral outbox, never source
/// priority slots. Real QUIC sockets and the actual dispatcher/runner are used.
async fn duplex_children_through_neutral_relay(rotate: bool) {
    use veil_anonymity::{
        circuit_data::{CircuitCellBytes, Direction, apply_layer, wrap_payload},
        circuit_origin::{OriginCircuit, OriginCircuitTable},
        circuit_setup::CircuitInstall,
        circuit_table::CircuitTable,
        circuit_wire::CircuitDataPayload,
    };
    use veil_proto::family::RelayChainMsg;
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let uri: TransportUri = "quic://127.0.0.1:0".parse().unwrap();
    let listener: Arc<dyn TransportListener> = Arc::from(
        QuicTransport
            .bind(&uri, Arc::clone(&context))
            .await
            .unwrap(),
    );
    let uri: TransportUri = format!("quic://{}", listener.local_addr()).parse().unwrap();
    let registry = Arc::new(ParallelRegistry::default());
    let cell_bytes = CircuitCellBytes::new(4096).unwrap(); // fragmented real datagrams
    let relay_key = [0x44; 32];
    let receiver_key = [0x55; 32];
    let relay_id = [2; 32];
    let client_ids = [[1; 32], [3; 32]];
    let mut relay = make_test_dispatcher(NodeRole::Core);
    relay.circuit_table = Some(Arc::new(CircuitTable::new()));
    for cid in [42, 142] {
        relay
            .circuit_table
            .as_ref()
            .unwrap()
            .install(
                &CircuitInstall {
                    circuit_id_in: cid,
                    circuit_id_out: cid + 1,
                    circuit_key: relay_key,
                    cell_bytes,
                },
                client_ids[0],
                Some(client_ids[1]),
                0,
            )
            .unwrap();
    }
    let mut tx_registry = SessionTxRegistry::new();
    let relay_outboxes = client_ids.map(|peer| tx_registry.register(peer));
    relay.session_tx_registry = Some(Arc::new(RwLock::new(tx_registry)));
    let relay = Arc::new(relay);
    let mut tasks = Vec::new();
    let mut senders = Vec::new();
    let mut receivers = Vec::new();
    let mut source_observations = Vec::new();
    let mut relay_observations = Vec::new();
    for (direction, relay_outbox) in relay_outboxes.into_iter().enumerate() {
        let acceptor = Arc::clone(&listener);
        let accepted = tokio::spawn(async move { acceptor.accept().await });
        let client = QuicTransport
            .connect(&uri, Arc::clone(&context))
            .await
            .unwrap();
        let client_datagrams = client.quic_datagrams().unwrap();
        let client_parallel = client.parallel_quic().unwrap();
        let mut client_stream = client.into_stream().unwrap();
        client_stream.write_all(b"test").await.unwrap();
        let connection = accepted.await.unwrap().unwrap();
        let relay_datagrams = connection.quic_datagrams().unwrap();
        let relay_parallel = connection.parallel_quic().unwrap();
        let mut relay_stream = connection.into_stream().unwrap();
        relay_stream.read_exact(&mut [0; 4]).await.unwrap();
        let mut endpoint = make_test_dispatcher(NodeRole::Core);
        endpoint.circuit_origin = Some(Arc::new(OriginCircuitTable::new()));
        let mut cell_receivers = Vec::new();
        for cid in [42, 142] {
            let cid = cid + direction as u32;
            endpoint
                .circuit_origin
                .as_ref()
                .unwrap()
                .insert(Arc::new(OriginCircuit {
                    cell_bytes,
                    circuit_keys: vec![if direction == 0 {
                        relay_key
                    } else {
                        receiver_key
                    }],
                    first_hop: relay_id,
                    origin_circuit_id: cid,
                    created_tick: 0,
                    last_sent_tick: Default::default(),
                    confirmed: Arc::default(),
                    is_reply: false,
                    last_return_tick: Arc::default(),
                }));
            let (tx, rx) = mpsc::channel(32);
            endpoint.stream_recv.lock().unwrap().insert(cid, tx);
            cell_receivers.push(rx);
        }
        receivers.push(cell_receivers);
        let endpoint = Arc::new(endpoint);
        let (out_tx, out_rx) = veil_session::frame_outbox::frame_channel(32);
        senders.push(out_tx);
        let client_key = [direction as u8 + 10; 32];
        let relay_session_key = [direction as u8 + 20; 32];
        let sid = [direction as u8 + 30; 32];
        let client_offer = ParallelQuicOffer::new(client_parallel).with_duplex();
        source_observations.push(client_offer.diagnostics());
        let relay_offer = ParallelQuicOffer::new(relay_parallel)
            .with_registry(Arc::clone(&registry))
            .with_duplex();
        relay_observations.push(relay_offer.diagnostics());
        for (stream, datagrams, offer, dispatcher, outbox, local, peer, tx, rx) in [
            (
                client_stream,
                client_datagrams,
                client_offer,
                endpoint,
                out_rx,
                client_ids[direction],
                relay_id,
                client_key,
                relay_session_key,
            ),
            (
                relay_stream,
                relay_datagrams,
                relay_offer,
                Arc::clone(&relay),
                relay_outbox,
                relay_id,
                client_ids[direction],
                relay_session_key,
                client_key,
            ),
        ] {
            let (_, dummy) = tokio::io::duplex(64);
            let (mut runner, _) = make_swap_runner(dummy);
            // Stop all ordered writers. The bidirectional relay path must
            // retain its datagrams without creating canonical peer sessions.
            runner.stream = if rotate {
                stream
            } else {
                Box::new(StoppedStreamWriter {
                    stream,
                    attempted: Arc::new(tokio::sync::Notify::new()),
                })
            };
            runner.quic_datagrams = Some(RealtimeLaneOffer {
                peer_datagrams: true,
                transport: veil_session::runner::RealtimeTransportOffer::Quic(datagrams),
                peer_rotates: true,
                peer_flows: true,
                peer_circuit_datagrams: true,
                peer_neutral_forwards: true,
                peer_realtime_forward_lifetime: false,
                parallel: Some(offer),
            });
            runner.local_node_id = local;
            runner.peer_id = peer;
            runner.session_id = sid;
            runner.raw_session_keys = Some((tx, rx, sid));
            if rotate {
                runner.crypto.tx_cipher =
                    Some(veil_crypto::session_cipher::SessionCipher::new(&tx, true));
                runner.crypto.rx_cipher =
                    Some(veil_crypto::session_cipher::SessionCipher::new(&rx, true));
                if local < peer {
                    runner.rekey.time_threshold_secs = 1;
                }
            }
            runner.outbox = Some(outbox);
            runner.ban_list = Arc::clone(&dispatcher.abuse.ban_list);
            runner.violation_tracker = Arc::clone(&dispatcher.abuse.violation_tracker);
            runner.logger = Arc::clone(&dispatcher.logger);
            runner.dispatcher = dispatcher;
            tasks.push(tokio::spawn(async move { runner.run().await }));
        }
    }
    tasks.push(tokio::spawn(async move {
        loop {
            let connection = listener.accept().await.unwrap();
            let datagrams = connection.quic_datagrams();
            let stream = connection.into_stream().unwrap();
            assert!(matches!(
                registry.peek_and_dispatch(stream, datagrams).await,
                ParallelPeekOutcome::Bound | ParallelPeekOutcome::Drop(_)
            ));
        }
    }));
    let result = tokio::time::timeout(Duration::from_secs(15), async {
        // Prepare both local receive channels with no data frame whatsoever.
        // An idle runner must wake, bind and publish readiness on TLS adoption.
        warm_receive_only_channels(&senders).await;
        for d in &source_observations {
            assert_eq!(d.sent(0), 0);
            assert_eq!(d.sent(2), 0);
            assert_eq!(d.sent(3), 0);
        }
        for d in &relay_observations {
            assert_eq!(d.sent(0), 0);
            assert_eq!(d.sent(2), 0);
            assert_eq!(d.sent(3), 0);
            assert_eq!(d.replies(), 0);
        }
        let mut first_epoch_done = false;
        let mut replies_before = [0; 2];
        for seq in 1..=200u32 {
            for direction in 0..2 {
                for (index, cid) in [42, 142].into_iter().enumerate() {
                    let payload = vec![seq as u8, index as u8, direction as u8];
                    let mut cipher = wrap_payload(&payload, cell_bytes).unwrap();
                    if direction == 0 {
                        apply_layer(&receiver_key, Direction::Return, seq, &mut cipher);
                        apply_layer(&relay_key, Direction::Forward, seq, &mut cipher);
                    }
                    let body = CircuitDataPayload {
                        circuit_id: cid + direction as u32,
                        seq,
                        ciphertext: cipher,
                    }
                    .encode(cell_bytes)
                    .unwrap();
                    let mut header = FrameHeader::new(
                        FrameFamily::RelayChain as u8,
                        RelayChainMsg::CircuitDatagram as u16,
                    );
                    header.set_priority(veil_proto::priority::INTERACTIVE);
                    header.body_len = body.len() as u32;
                    let mut frame = encode_header(&header).to_vec();
                    frame.extend(body);
                    senders[direction]
                        .send((
                            if index == 0 { 0 } else { 2 },
                            veil_bufpool::pooled_shared_from_vec(frame),
                        ))
                        .await
                        .unwrap();
                    assert_eq!(
                        receivers[1 - direction][index].recv().await.unwrap(),
                        payload
                    );
                }
            }
            let ready = source_observations
                .iter()
                .all(|d| d.sent_this_generation(0) >= 8 && d.sent_this_generation(2) >= 8)
                && relay_observations
                    .iter()
                    .enumerate()
                    .all(|(i, d)| d.replies() + d.transit_sent() >= replies_before[i] + 16);
            if ready {
                if !rotate || first_epoch_done {
                    break;
                }
                first_epoch_done = true;
                replies_before = [
                    relay_observations[0].replies() + relay_observations[0].transit_sent(),
                    relay_observations[1].replies() + relay_observations[1].transit_sent(),
                ];
                // Quiesce the producers across credential retirement. In-flight
                // loss-tolerant cells are allowed to expire during rekey.
                while source_observations
                    .iter()
                    .chain(&relay_observations)
                    .any(|d| d.rekeys() == 0)
                {
                    // This fixture disables idle/keepalive timers. Wake the
                    // real canonical loops with ordinary encrypted control
                    // traffic while circuit producers remain quiescent.
                    let ping =
                        FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
                    for sender in &senders {
                        sender
                            .send((
                                veil_proto::priority::INTERACTIVE,
                                veil_bufpool::pooled_shared_from_vec(encode_header(&ping).to_vec()),
                            ))
                            .await
                            .unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                for sender in &senders {
                    assert_eq!(
                        sender.local_datagram_channel_state(0),
                        LocalDatagramChannelState::Warming
                    );
                    assert_eq!(
                        sender.local_datagram_channel_state(2),
                        LocalDatagramChannelState::Warming
                    );
                }
                warm_receive_only_channels(&senders).await;
                for d in &source_observations {
                    assert_eq!(d.sent_this_generation(0), 0);
                    assert_eq!(d.sent_this_generation(2), 0);
                    assert_eq!(d.sent_this_generation(3), 0);
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            receivers
                .iter_mut()
                .flatten()
                .all(|rx| rx.try_recv().is_err()),
            "no duplicates"
        );
    })
    .await;
    for task in tasks {
        task.abort();
        let _ = task.await;
    }
    let all_observations = source_observations.iter().chain(&relay_observations);
    tokio::time::timeout(Duration::from_secs(1), async {
        while all_observations
            .clone()
            .any(|d| d.active_connections() != 0)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("children survived their canonical sessions");
    assert!(result.is_ok(), "duplex relay path did not converge");
    for sender in &senders {
        assert_eq!(
            sender.local_datagram_channel_state(0),
            LocalDatagramChannelState::Unsupported
        );
        assert_eq!(
            sender.local_datagram_channel_state(2),
            LocalDatagramChannelState::Unsupported
        );
    }
    for d in source_observations {
        assert!(d.sent(0) >= 8 && d.sent(2) >= 8);
        if rotate {
            assert!(d.rekeys() >= 1);
            assert!(d.sent_this_generation(0) >= 8 && d.sent_this_generation(2) >= 8);
        }
    }
    for d in relay_observations {
        assert!(
            d.replies() + d.transit_sent() >= 16,
            "relay must forward through authenticated generic children"
        );
        assert_eq!(d.sent(0), 0, "relay cannot choose source priority channels");
        assert_eq!(d.sent(2), 0, "relay cannot choose source priority channels");
        assert_eq!(d.sent(3), 0, "relay cannot choose source priority channels");
    }
}

#[tokio::test]
async fn duplex_children_route_both_directions_through_neutral_relay() {
    duplex_children_through_neutral_relay(false).await;
}

#[tokio::test]
async fn duplex_relay_children_rebind_after_canonical_rekey() {
    duplex_children_through_neutral_relay(true).await;
}

async fn warm_receive_only_channels(senders: &[FrameSender]) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut ready = true;
            for sender in senders {
                assert_eq!(
                    sender.request_local_datagram_channel(1),
                    LocalDatagramChannelState::Unsupported
                );
                for lane in [0, 2, 3] {
                    ready &= sender.request_local_datagram_channel(lane)
                        == LocalDatagramChannelState::Ready;
                }
            }
            if ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("receive-only source channels did not bind without data frames");
}

#[path = "neutral_chain_tests.rs"]
mod neutral_chain_tests;

#[tokio::test]
async fn authenticated_independent_datagrams_keep_parent_alive_then_silence_reaps_it() {
    runner_channels_with_backlog(
        true,
        true,
        false,
        true,
        false,
        None,
        Some(Duration::from_millis(800)),
    )
    .await;
}

#[tokio::test]
async fn independent_sources_continue_while_ordered_frame_header_is_incomplete() {
    runner_channels_with_partial_read(
        true,
        true,
        false,
        false,
        false,
        RunnerProbe {
            partial: Some(3),
            ..RunnerProbe::default()
        },
    )
    .await;
}

#[tokio::test]
async fn independent_sources_continue_while_ordered_frame_body_is_incomplete() {
    runner_channels_with_partial_read(
        true,
        true,
        false,
        false,
        false,
        RunnerProbe {
            partial: Some(veil_proto::header::HEADER_SIZE + 16),
            ..RunnerProbe::default()
        },
    )
    .await;
}
