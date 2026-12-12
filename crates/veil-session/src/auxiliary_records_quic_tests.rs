//! Real QUIC proof streams and the production scheduler, without a media role
//! on the wire. The ordinary parent is observed independently of child records.
use super::super::auxiliary_records;
use super::super::parallel_lanes::ParallelSession;
use super::super::{
    ParallelQuicOffer, RealtimeLaneOffer, RealtimeReceiverContext, RealtimeTransportOffer,
};
use super::*;
use veil_crypto::session_cipher::SessionCipher;
use veil_proto::{
    AppMsg, FrameFamily,
    codec::encode_frame,
    header::{FrameHeader, HEADER_SIZE},
};

fn record(family: FrameFamily, msg: u16, id: u32, body: &[u8]) -> veil_bufpool::PooledShared {
    let mut h = FrameHeader::new(family as u8, msg);
    h.request_id = id;
    h.body_len = body.len() as u32;
    veil_bufpool::pooled_shared_from_vec(encode_frame(&h, body))
}

fn data(byte: u8) -> veil_bufpool::PooledShared {
    let mut body = vec![byte; 1096];
    body[68..72].copy_from_slice(&1024u32.to_be_bytes());
    record(FrameFamily::App, AppMsg::AppSendChunk as u16, 0, &body)
}

struct Stand {
    // The fixture models a live node: its registration owner must outlive
    // the runner, rather than disappear when construction returns.
    _registry: crate::SessionTxRegistry,
    task: JoinHandle<()>,
    sender: crate::FrameSender,
    rpc: Arc<crate::SessionOutbox>,
    remote: ParallelSession,
    remote_factory: veil_transport::QuicParallelHandle,
    remote_stream: veil_transport::BoxIoStream,
    handles: [QuicDatagramHandle; 2],
    diagnostics: Arc<super::super::parallel_lanes::ParallelDiagnostics>,
    activity: Arc<crate::local_source_activity::LocalSourceActivity>,
}

impl Stand {
    async fn new(records: bool) -> Self {
        Self::modes(records, false).await
    }

    async fn modes(records: bool, streams: bool) -> Self {
        Self::transport_modes(records, streams, false).await
    }

    async fn transport_modes(records: bool, streams: bool, auxiliary_only: bool) -> Self {
        let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let la = left.local_addr().unwrap();
        let ra = right.local_addr().unwrap();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());
        let other = tokio::spawn(promote_punched_quic(
            right,
            la,
            ctx.clone(),
            PunchedQuicRole::Responder,
        ));
        let local = promote_punched_quic(left, ra, ctx, PunchedQuicRole::Initiator)
            .await
            .unwrap();
        let handle = local.quic_datagrams().unwrap();
        let mut offer = ParallelQuicOffer::new(local.parallel_quic().unwrap()).with_duplex();
        if records {
            offer = offer.with_auxiliary_records().with_reliable();
        }
        if streams {
            offer = offer.with_auxiliary_app_streams();
        }
        if auxiliary_only {
            offer = offer.with_auxiliary_only();
        }
        let diagnostics = offer.diagnostics();
        let mut stream = local.into_stream().unwrap();
        stream.write_all(b"main").await.unwrap();
        let other = other.await.unwrap().unwrap();
        let remote_handle = other.quic_datagrams().unwrap();
        let remote_factory = other.parallel_quic().unwrap();
        let mut remote_offer = ParallelQuicOffer::new(remote_factory.clone()).with_duplex();
        if records {
            remote_offer = remote_offer.with_auxiliary_records().with_reliable();
        }
        if streams {
            remote_offer = remote_offer.with_auxiliary_app_streams();
        }
        if auxiliary_only {
            remote_offer = remote_offer.with_auxiliary_only();
        }
        let mut remote_stream = other.into_stream().unwrap();
        remote_stream.read_exact(&mut [0; 4]).await.unwrap();
        let mut registry = crate::SessionTxRegistry::new();
        let outbox = registry.register([0xB1; 32]);
        let activity = outbox.shared_source_activity();
        let sender = registry.get_sender(&[0xB1; 32]).unwrap().clone();
        let mut runner = super::reliable_source_pressure_quic_tests::make_runner(
            stream,
            outbox,
            Some(RealtimeLaneOffer {
                transport: RealtimeTransportOffer::Quic(handle.clone()),
                peer_datagrams: true,
                peer_flows: true,
                peer_rotates: true,
                peer_circuit_datagrams: true,
                peer_neutral_forwards: true,
                peer_realtime_forward_lifetime: false,
                parallel: Some(offer),
            }),
        );
        runner.crypto.tx_cipher = Some(SessionCipher::new(&[2; 32], true));
        runner.crypto.rx_cipher = Some(SessionCipher::new(&[3; 32], true));
        runner.raw_session_keys = Some(([2; 32], [3; 32], [1; 32]));
        let rpc = crate::SessionOutbox::new();
        runner.rpc_outbox = Some(rpc.register([0xB1; 32]));
        let context = RealtimeReceiverContext {
            peer_id: [0xA0; 32],
            dispatcher: runner.dispatcher.clone(),
            logger: runner.logger.clone(),
            metrics: None,
            ban_list: runner.ban_list.clone(),
            violation_tracker: runner.violation_tracker.clone(),
            activity: Arc::new(crate::datagram_activity::AuthenticatedDatagramActivity::new()),
        };
        let remote = ParallelSession::new(remote_offer, &[3; 32], &[2; 32], [1; 32], context, None);
        let task = tokio::spawn(async move { runner.run().await });
        Self {
            _registry: registry,
            task,
            sender,
            rpc,
            remote,
            remote_factory,
            remote_stream,
            handles: [handle, remote_handle],
            diagnostics,
            activity,
        }
    }

    async fn next(&self) -> auxiliary_records::Received {
        timeout(Duration::from_secs(5), async {
            loop {
                let event = self.remote.next_auxiliary().await;
                if !event.ended {
                    break event;
                }
            }
        })
        .await
        .expect("source record delivered")
    }

    async fn stop(mut self) {
        for handle in &self.handles {
            handle.close();
        }
        timeout(Duration::from_secs(3), &mut self.task)
            .await
            .expect("runner stopped")
            .unwrap();
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        for h in &self.handles {
            h.close();
        }
        self.task.abort();
    }
}

#[tokio::test]
async fn auxiliary_files_and_rpc_use_separate_children_while_transit_stays_canonical() {
    verify_files_and_rpc(false).await;
}

#[tokio::test]
async fn auxiliary_only_rpc_uses_control_connection_and_preserves_file_isolation() {
    verify_files_and_rpc(true).await;
}

async fn verify_files_and_rpc(auxiliary_only: bool) {
    let mut stand = Stand::transport_modes(true, auxiliary_only, auxiliary_only).await;
    let payload = data(7);
    assert!(stand.sender.send_reliable(payload.clone()).await);
    let file = stand.next().await;
    assert_eq!(&*file.frame, &*payload);
    assert!(file.parent.is_active());
    assert!(file.received_at <= Instant::now());

    let request = record(
        FrameFamily::Discovery,
        veil_proto::DiscoveryMsg::FindValue as u16,
        71,
        b"query",
    );
    let reply = stand
        .rpc
        .send_request([0xB1; 32], 71, request.to_vec())
        .unwrap();
    let query = stand.next().await;
    assert_eq!(&*query.frame, &*request);
    assert_ne!(query.handle.id(), file.handle.id());
    assert_eq!(
        stand
            .sender
            .local_datagram_channel_state(if auxiliary_only {
                crate::LOCAL_NETWORK_CONTROL_LANE
            } else {
                crate::LOCAL_SIGNALING_LANE
            }),
        crate::LocalDatagramChannelState::Ready
    );
    assert_eq!(
        stand.remote.network_control_source(),
        if auxiliary_only {
            crate::LOCAL_NETWORK_CONTROL_LANE
        } else {
            crate::LOCAL_SIGNALING_LANE
        }
    );
    // Independent child TX/RX state: a file-side failure cannot close control.
    file.handle.close();
    let response = record(
        FrameFamily::Discovery,
        veil_proto::DiscoveryMsg::FindValueResponse as u16,
        71,
        b"answer",
    );
    let receipt = query
        .handle
        .try_send((crate::LOCAL_NETWORK_CONTROL_LANE, response).into())
        .ok()
        .unwrap();
    receipt.wait().await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), reply)
            .await
            .unwrap()
            .unwrap(),
        Some(b"answer".to_vec())
    );

    // Same exact bytes without trusted own credit: no promotion from headers.
    stand
        .sender
        .try_send((veil_proto::priority::INTERACTIVE, payload.clone()))
        .unwrap();
    let mut prefix = [0; HEADER_SIZE];
    timeout(
        Duration::from_secs(3),
        stand.remote_stream.read_exact(&mut prefix),
    )
    .await
    .unwrap()
    .unwrap();
    let h = veil_proto::codec::decode_header(&prefix).unwrap();
    let mut body = vec![0; h.body_len as usize];
    stand.remote_stream.read_exact(&mut body).await.unwrap();
    let body = SessionCipher::new(&[2; 32], true)
        .open(&body, &veil_proto::codec::frame_aad(&h))
        .unwrap();
    assert_eq!(body, payload[HEADER_SIZE..]);
    assert!(stand.diagnostics.active_connections() <= 8);
    stand.stop().await;
}

#[tokio::test]
async fn auxiliary_legacy_peer_keeps_ordinary_writer_and_source_credit() {
    let mut stand = Stand::new(false).await;
    let payload = data(8);
    assert!(stand.sender.send_reliable(payload.clone()).await);
    let mut prefix = [0; HEADER_SIZE];
    timeout(
        Duration::from_secs(3),
        stand.remote_stream.read_exact(&mut prefix),
    )
    .await
    .unwrap()
    .unwrap();
    let h = veil_proto::codec::decode_header(&prefix).unwrap();
    let mut body = vec![0; h.body_len as usize];
    stand.remote_stream.read_exact(&mut body).await.unwrap();
    let body = SessionCipher::new(&[2; 32], true)
        .open(&body, &veil_proto::codec::frame_aad(&h))
        .unwrap();
    assert_eq!(body, payload[HEADER_SIZE..]);
    assert!(
        timeout(Duration::from_millis(30), stand.remote.next_auxiliary())
            .await
            .is_err()
    );
    assert_eq!(stand.diagnostics.active_connections(), 0);
    stand.stop().await;
}

#[test]
fn auxiliary_rejects_session_stream_and_realtime_payloads() {
    assert!(auxiliary_records::eligible(&data(3)));
    assert!(!auxiliary_records::eligible(&record(
        FrameFamily::Session,
        veil_proto::SessionMsg::RekeyInit as u16,
        0,
        &[]
    )));
    assert!(!auxiliary_records::eligible(&record(
        FrameFamily::App,
        AppMsg::AppData as u16,
        0,
        &[]
    )));
    assert!(!auxiliary_records::eligible(&record(
        FrameFamily::App,
        AppMsg::AppRtData as u16,
        0,
        &[1; 20]
    )));
    let mut malformed = data(4).to_vec();
    malformed.pop();
    assert!(!auxiliary_records::eligible(&malformed));
}

#[tokio::test]
async fn auxiliary_control_remains_usable_at_the_generic_connection_limit() {
    timeout(Duration::from_secs(15), async {
        let mut stand = Stand::new(true).await;
        for lane in crate::local_datagram_status::LOCAL_DATAGRAM_PRIORITIES {
            timeout(Duration::from_secs(3), async {
                while !stand.remote.prepare(lane) {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
        for index in [5, 6] {
            timeout(Duration::from_secs(3), async {
                while !stand.remote.prepare_without_recovery(index) {
                    sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
        let connection = stand.remote_factory.connect().await.unwrap();
        let raw = connection.quic_datagrams().unwrap();
        let mut stream = connection.into_stream().unwrap();
        let owner = crate::parallel_binding::ParallelParent::new([1; 32], [3; 32], [2; 32]);
        let (hello, pending) = owner.begin(raw.channel_binding().unwrap()).unwrap();
        stream.write_all(&hello).await.unwrap();
        let mut ack = [0; 32];
        stream.read_exact(&mut ack).await.unwrap();
        let _extra = pending
            .finish(&ack)
            .unwrap()
            .into_auxiliary_records(stream, raw)
            .unwrap();
        assert_eq!(stand.remote_factory.available_connection_slots(), 0);
        let source = crate::local_source_activity::LocalSourceActivity::default();
        for _ in 0..5 {
            assert!(
                stand
                    .remote
                    .auxiliary_sender(crate::LOCAL_SIGNALING_LANE, &source)
                    .is_some(),
                "control cannot be evicted at quota"
            );
            sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(stand.remote_factory.available_connection_slots(), 0);
        stand.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn owned_source_warm_is_accounted_before_remote_tls_accept() {
    timeout(Duration::from_secs(6), async {
        let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let la = left.local_addr().unwrap();
        let ra = right.local_addr().unwrap();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());
        let other = tokio::spawn(promote_punched_quic(
            right,
            la,
            ctx.clone(),
            PunchedQuicRole::Responder,
        ));
        let local = promote_punched_quic(left, ra, ctx, PunchedQuicRole::Initiator)
            .await
            .unwrap();
        let raw = local.quic_datagrams().unwrap();
        let offer = ParallelQuicOffer::new(local.parallel_quic().unwrap()).with_duplex();
        let mut stream = local.into_stream().unwrap();
        stream.write_all(b"warm").await.unwrap();
        let remote = other.await.unwrap().unwrap();
        let remote_raw = remote.quic_datagrams().unwrap();
        let mut remote_stream = remote.into_stream().unwrap();
        remote_stream.read_exact(&mut [0; 4]).await.unwrap();
        let mut registry = crate::SessionTxRegistry::new();
        let outbox = registry.register([0xB1; 32]);
        let activity = outbox.shared_source_activity();
        let sender = registry.get_sender(&[0xB1; 32]).unwrap().clone();
        let mut runner = super::reliable_source_pressure_quic_tests::make_runner(
            stream,
            outbox,
            Some(RealtimeLaneOffer {
                transport: RealtimeTransportOffer::Quic(raw.clone()),
                peer_datagrams: true,
                peer_flows: true,
                peer_rotates: true,
                peer_circuit_datagrams: true,
                peer_neutral_forwards: true,
                peer_realtime_forward_lifetime: false,
                parallel: Some(offer),
            }),
        );
        runner.raw_session_keys = Some(([2; 32], [3; 32], [1; 32]));
        let task = tokio::spawn(async move { runner.run().await });
        sender
            .try_send((
                veil_proto::priority::REALTIME,
                veil_bufpool::pooled_shared_from_vec(super::primary_test_frame(false, 1, 0)),
            ))
            .unwrap();
        // The remote still owns only its canonical stream: no child TLS accept
        // or proof reader is running. Late attachment cannot pass this check.
        timeout(Duration::from_secs(2), async {
            while activity.transport_members() == 0 {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("own warm must enter the node ledger before the peer accepts TLS");
        assert_eq!(activity.transport_members(), 1);
        raw.close();
        remote_raw.close();
        timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
    })
    .await
    .unwrap();
}

fn stream_record(msg: AppMsg, stream: u32, n: u64) -> veil_bufpool::PooledShared {
    use veil_proto::app::{AppClosePayload, AppDataPayload, AppOpenPayload, AppReceiptPayload};
    let body = match msg {
        AppMsg::AppOpen => AppOpenPayload {
            app_id: [0x56; 32],
            endpoint_id: 17,
            flags: 0,
        }
        .encode()
        .to_vec(),
        AppMsg::AppData => AppDataPayload {
            app_id: [0x56; 32],
            endpoint_id: 17,
            seq: n,
            data: vec![n as u8; 1024],
        }
        .encode(),
        AppMsg::AppClose => AppClosePayload {
            app_id: [0x56; 32],
            endpoint_id: 17,
            reason: 0,
        }
        .encode()
        .to_vec(),
        AppMsg::AppReceipt => AppReceiptPayload {
            app_id: [0x56; 32],
            endpoint_id: 17,
            seq: n,
            status: veil_proto::app::receipt_status::ACCEPTED,
        }
        .encode()
        .to_vec(),
        _ => unreachable!(),
    };
    let mut h = FrameHeader::new(FrameFamily::App as u8, msg as u16);
    h.stream_id = stream;
    h.body_len = body.len() as u32;
    veil_bufpool::pooled_shared_from_vec(encode_frame(&h, &body))
}

#[tokio::test]
async fn auxiliary_app_stream_stays_on_one_source_channel_and_receives_replies() {
    verify_whole_app_stream(false).await;
}

#[tokio::test]
async fn auxiliary_only_app_stream_works_without_a_mixed_reliable_pool() {
    verify_whole_app_stream(true).await;
}

async fn verify_whole_app_stream(auxiliary_only: bool) {
    timeout(Duration::from_secs(20), async {
        let mut stand = Stand::transport_modes(true, true, auxiliary_only).await;
        assert_eq!(stand.remote.reliable().is_none(), auxiliary_only);
        let stream = 317;
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppOpen, stream, 0))
                .await
        );
        let opened = stand.next().await;
        assert_eq!(opened.frame, stream_record(AppMsg::AppOpen, stream, 0));
        let child = opened.handle.id();
        assert!(
            opened
                .handle
                .try_send(
                    (
                        veil_proto::priority::INTERACTIVE,
                        stream_record(AppMsg::AppReceipt, stream, 0)
                    )
                        .into()
                )
                .is_ok()
        );
        for n in 0..48 {
            assert!(
                stand
                    .sender
                    .send_reliable(stream_record(AppMsg::AppData, stream, n))
                    .await
            );
        }
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppClose, stream, 0))
                .await
        );
        for n in 0..48 {
            let received = stand.next().await;
            assert_eq!(received.handle.id(), child, "App stream changed child");
            assert_eq!(received.frame, stream_record(AppMsg::AppData, stream, n));
        }
        let closed = stand.next().await;
        assert_eq!(closed.handle.id(), child);
        assert_eq!(closed.frame, stream_record(AppMsg::AppClose, stream, 0));
        assert_eq!(
            stand
                .sender
                .local_datagram_channel_state(veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE),
            crate::LocalDatagramChannelState::Ready
        );
        // No App byte entered the mixed parent even though the stream owns
        // real sequence state and its receipt travels on the same child.
        assert!(
            timeout(Duration::from_millis(50), stand.remote_stream.read_u8())
                .await
                .is_err()
        );
        assert!(!stand.task.is_finished());
        stand.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auxiliary_app_stream_yields_to_primary_and_rpc_while_preserving_bytes() {
    timeout(Duration::from_secs(15), async {
        let mut stand = Stand::modes(true, true).await;
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppOpen, 518, 0))
                .await
        );
        let opened = stand.next().await;
        let child = opened.handle.id();
        stand.activity.note(std::time::Instant::now());
        stand.activity.note_pressure(std::time::Instant::now());
        let producer = stand.sender.clone();
        let producer = tokio::spawn(async move {
            for n in 0..64 {
                assert!(
                    producer
                        .send_reliable(stream_record(AppMsg::AppData, 518, n))
                        .await
                );
            }
            assert!(
                producer
                    .send_reliable(stream_record(AppMsg::AppClose, 518, 0))
                    .await
            );
        });
        let request = record(
            FrameFamily::Discovery,
            veil_proto::DiscoveryMsg::FindValue as u16,
            711,
            b"query",
        );
        let pending = stand
            .rpc
            .send_request([0xB1; 32], 711, request.to_vec())
            .unwrap();
        let mut parts = 0;
        let mut rpc_at_parts = None;
        loop {
            let event = stand.next().await;
            let h = veil_proto::codec::decode_header(&event.frame).unwrap();
            if h.family == FrameFamily::Discovery as u8 {
                assert!(rpc_at_parts.is_none());
                rpc_at_parts = Some(parts);
                assert_ne!(event.handle.id(), child, "RPC inherited the App writer");
                let response = record(
                    FrameFamily::Discovery,
                    veil_proto::DiscoveryMsg::FindValueResponse as u16,
                    711,
                    b"answer",
                );
                event
                    .handle
                    .try_send((veil_proto::priority::INTERACTIVE, response).into())
                    .ok()
                    .unwrap()
                    .wait()
                    .await
                    .unwrap();
            } else if h.msg_type == AppMsg::AppClose as u16 {
                assert_eq!(event.handle.id(), child);
                break;
            } else {
                assert_eq!(event.frame, stream_record(AppMsg::AppData, 518, parts));
                assert_eq!(event.handle.id(), child);
                parts += 1;
            }
        }
        assert_eq!(parts, 64);
        assert!(
            rpc_at_parts.unwrap() < 64,
            "control waited for the whole file"
        );
        assert_eq!(pending.await.unwrap(), Some(b"answer".to_vec()));
        producer.await.unwrap();
        assert!(stand.diagnostics.active_connections() <= 8);
        assert!(
            timeout(Duration::from_millis(30), stand.remote_stream.read_u8())
                .await
                .is_err()
        );
        stand.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auxiliary_app_stream_failure_does_not_move_old_stream_to_a_replacement() {
    timeout(Duration::from_secs(12), async {
        let stand = Stand::modes(true, true).await;
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppOpen, 619, 0))
                .await
        );
        let opened = stand.next().await;
        let old = opened.handle.id();
        opened.handle.close();
        sleep(Duration::from_millis(50)).await;
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppData, 619, 0))
                .await
        );
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppOpen, 620, 0))
                .await
        );
        let replacement = stand.next().await;
        assert_eq!(replacement.frame, stream_record(AppMsg::AppOpen, 620, 0));
        assert_ne!(replacement.handle.id(), old);
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppData, 620, 1))
                .await
        );
        assert_eq!(
            stand.next().await.frame,
            stream_record(AppMsg::AppData, 620, 1)
        );
        assert!(!stand.task.is_finished());
        stand.stop().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auxiliary_app_stream_legacy_record_peer_keeps_its_original_carrier() {
    timeout(Duration::from_secs(8), async {
        let stand = Stand::modes(true, false).await;
        loop {
            if stand.remote.reliable().unwrap().ready().is_some() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        assert!(
            stand
                .sender
                .send_reliable(stream_record(AppMsg::AppOpen, 721, 0))
                .await
        );
        let frame = loop {
            use super::super::reliable_session::ReliableEvent;
            if let ReliableEvent::Frame { result, .. } =
                stand.remote.reliable().unwrap().next().await
            {
                break result.unwrap();
            }
        };
        assert_eq!(frame, stream_record(AppMsg::AppOpen, 721, 0));
        assert_ne!(
            stand
                .sender
                .local_datagram_channel_state(veil_proto::ipc::LOCAL_RECOVERABLE_DATA_LANE),
            crate::LocalDatagramChannelState::Ready
        );
        assert!(
            timeout(Duration::from_millis(30), stand.remote.next_auxiliary())
                .await
                .is_err()
        );
        stand.stop().await;
    })
    .await
    .unwrap();
}
