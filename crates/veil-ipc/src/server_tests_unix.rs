use super::*;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use veil_app::registry::AppEndpointRegistry;
use veil_proto::{
    AppBindErrPayload, AppBindOkPayload, AppBindPayload, AppDeliverPayload, AppIpcRtSendPayload,
    AppIpcSendPayload, AppRtDataPayload, STREAM_INITIAL_WINDOW, StreamOpenErrPayload,
    StreamOpenOkPayload, StreamOpenPayload, ipc_bind_err, stream_open_err,
};

fn node_id() -> [u8; 32] {
    [0x01u8; 32]
}

fn make_server(sock: PathBuf) -> (IpcServer, watch::Sender<bool>, Arc<AppEndpointRegistry>) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let server = IpcServer::new(
        IpcEndpoint::Unix(sock),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    );
    (server, shutdown_tx, registry)
}

fn temp_socket_path() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let id = std::process::id();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("veil-ipc-test-{}-{}.sock", id, n))
}

#[tokio::test]
async fn aborting_server_removes_only_its_unix_socket() {
    for replace in [false, true] {
        let path = temp_socket_path();
        let (mut server, _shutdown, _) = make_server(path.clone());
        let task = tokio::spawn(async move { server.run().await });
        let client = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match UnixStream::connect(&path).await {
                    Ok(stream) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        tokio::task::yield_now().await;
                    }
                    Err(e) => panic!("cannot connect to test IPC: {e}"),
                }
            }
        })
        .await
        .expect("IPC listener did not start");
        let replacement = replace.then(|| {
            std::fs::remove_file(&path).unwrap();
            UnixListener::bind(&path).unwrap()
        });
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(client);
        let exists_after_abort = path.exists();
        if replacement.is_some() {
            assert!(UnixStream::connect(&path).await.is_ok());
        }
        let _ = std::fs::remove_file(&path);
        assert_eq!(exists_after_abort, replace);
    }
}

struct CapturingPeerBroadcaster {
    peer_id: [u8; 32],
    tx: tokio::sync::mpsc::UnboundedSender<(u8, Vec<u8>)>,
}

impl veil_types::FrameBroadcaster for CapturingPeerBroadcaster {
    fn supports_local_lossy_work(&self) -> bool {
        true
    }
    fn send_local_lossy_work(
        &self,
        peer_id: &[u8; 32],
        priority: u8,
        bytes: Vec<u8>,
        cell: veil_types::local_lossy_work::LocalLossyCell,
    ) -> bool {
        assert!(matches!(priority, 2 | 3));
        assert_eq!(
            cell.admit(7, bytes.len() + 20, |_| Ok(())),
            veil_types::local_lossy_work::WorkAdmission::Admitted
        );
        self.send_to(peer_id, priority, bytes)
    }

    fn send_to(&self, peer_id: &[u8; 32], priority: u8, bytes: Vec<u8>) -> bool {
        peer_id == &self.peer_id && self.tx.send((priority, bytes)).is_ok()
    }

    fn send_to_all_with_priority(&self, _priority: u8, _bytes: Arc<[u8]>) {}

    fn active_node_ids(&self) -> Vec<[u8; 32]> {
        vec![self.peer_id]
    }
}

async fn connect_and_hello(sock: &PathBuf) -> UnixStream {
    connect_with_flags(sock, 0).await
}
async fn connect_with_flags(sock: &PathBuf, flags: u32) -> UnixStream {
    connect_with_hello_body(sock, flags).await.0
}

async fn connect_with_hello_body(sock: &PathBuf, flags: u32) -> (UnixStream, FrameHeader, Vec<u8>) {
    let mut client = UnixStream::connect(sock).await.unwrap();
    // Write HELLO frame
    let hello = AppIpcHelloPayload {
        version: IPC_PROTOCOL_VERSION,
        flags,
    };
    let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, LocalAppMsg::AppHello as u16);
    hdr.body_len = AppIpcHelloPayload::WIRE_SIZE as u32;
    client.write_all(&codec::encode_header(&hdr)).await.unwrap();
    client.write_all(&hello.encode()).await.unwrap();
    // Read HELLO_OK
    let mut hdr_buf = [0u8; veil_proto::HEADER_SIZE];
    client.read_exact(&mut hdr_buf).await.unwrap();
    let hdr = codec::decode_header(&hdr_buf).unwrap();
    assert_eq!(hdr.msg_type, LocalAppMsg::AppHelloOk as u16);
    assert_eq!(
        hdr.flags,
        (if flags & veil_proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT != 0 {
            veil_proto::ipc::IPC_HELLO_OK_STREAM_WRITE_CREDIT
        } else {
            0
        }) | (if flags & veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK != 0 {
            veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_FEEDBACK
        } else {
            0
        }) | (if flags
            & (veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK
                | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD)
            == veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK
                | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD
        {
            veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_GROWTH_HOLD
        } else {
            0
        }) | (if flags & veil_proto::ipc::IPC_CAP_LOCAL_LOSSY_WORK != 0 {
            veil_proto::ipc::IPC_HELLO_OK_LOCAL_LOSSY_WORK
        } else {
            0
        }) | (if flags
            & (veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK
                | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE)
            == veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_FEEDBACK
                | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE
        {
            veil_proto::ipc::IPC_HELLO_OK_LOCAL_SOURCE_RECOVERY_PROBE
        } else {
            0
        }) | (if flags & veil_proto::ipc::IPC_CAP_PNET_ADMISSION_BATCH != 0 {
            veil_proto::ipc::IPC_HELLO_OK_PNET_ADMISSION_BATCH
        } else {
            0
        })
    );
    let mut body = vec![0u8; hdr.body_len as usize];
    if !body.is_empty() {
        client.read_exact(&mut body).await.unwrap();
    }
    (client, hdr, body)
}

#[tokio::test]
async fn wide_stream_credit_hello_reservation_and_legacy_compatibility() {
    use veil_proto::ipc::{
        IPC_CAP_STREAM_WRITE_CREDIT, IPC_CAP_STREAM_WRITE_WINDOW, IPC_STREAM_WRITE_WIDE_WINDOW,
        IPC_STREAM_WRITE_WINDOW, negotiated_stream_write_window,
    };
    let path = temp_socket_path();
    let (mut server, stop, _) = make_server(path.clone());
    let task = tokio::spawn(async move { server.run().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !path.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let legacy_flags = IPC_CAP_STREAM_WRITE_CREDIT;
    let wide_flags = legacy_flags | IPC_CAP_STREAM_WRITE_WINDOW;
    let (old, legacy_header, legacy_body) = connect_with_hello_body(&path, legacy_flags).await;
    assert_eq!(legacy_body.len(), AppIpcHelloOkPayload::WIRE_SIZE);
    assert_eq!(
        negotiated_stream_write_window(legacy_flags, legacy_header.flags, &legacy_body),
        Some(IPC_STREAM_WRITE_WINDOW)
    );
    let mut wide_clients = Vec::new();
    for _ in 0..MAX_WIDE_STREAM_CREDIT_CLIENTS {
        let (client, header, body) = connect_with_hello_body(&path, wide_flags).await;
        assert_eq!(
            negotiated_stream_write_window(wide_flags, header.flags, &body),
            Some(IPC_STREAM_WRITE_WIDE_WINDOW)
        );
        wide_clients.push(client);
    }
    let (fallback, header, body) = connect_with_hello_body(&path, wide_flags).await;
    assert_eq!(body.len(), AppIpcHelloOkPayload::WIRE_SIZE);
    assert_eq!(
        negotiated_stream_write_window(wide_flags, header.flags, &body),
        Some(IPC_STREAM_WRITE_WINDOW)
    );

    drop(wide_clients.pop());
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (client, header, body) = connect_with_hello_body(&path, wide_flags).await;
            if negotiated_stream_write_window(wide_flags, header.flags, &body)
                == Some(IPC_STREAM_WRITE_WIDE_WINDOW)
            {
                wide_clients.push(client);
                break;
            }
            drop(client);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop((old, fallback, wide_clients));
    let _ = stop.send(true);
    task.await.unwrap();
}

#[tokio::test]
async fn private_admission_batch_is_negotiated_bounded_and_correlated() {
    use veil_proto::ipc::{
        IPC_CAP_PNET_ADMISSION_BATCH, PNET_ADMISSION_BATCH_MAX_PEERS, PnetAdmission,
        PnetStatusResultPayload,
    };

    struct Admission;
    impl crate::PnetStatusProvider for Admission {
        fn peer_status(&self, peer: &[u8; 32]) -> PnetStatusResultPayload {
            PnetStatusResultPayload {
                admitted: *peer != [4; 32],
                has_cert: *peer != [2; 32],
                admin: false,
                valid_until_unix: u64::from(*peer == [3; 32]),
                network_id: [5; 32],
                peer_node_id: *peer,
            }
        }
    }

    let path = temp_socket_path();
    let (server, stop, _) = make_server(path.clone());
    let mut server = server.with_pnet_status_provider(Arc::new(Admission));
    let task = tokio::spawn(async move { server.run().await.unwrap() });
    tokio::time::timeout(Duration::from_secs(2), async {
        while !path.exists() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let query = LocalAppMsg::PnetAdmissionBatchQuery as u16;
    let peers = [[1; 32], [2; 32], [3; 32], [4; 32]];
    let mut old_client = connect_and_hello(&path).await;
    send_ipc_frame_id(&mut old_client, query, 1, peers.as_flattened()).await;
    send_ipc_frame(
        &mut old_client,
        LocalAppMsg::PnetStatusQuery as u16,
        &peers[1],
    )
    .await;
    let (header, body) =
        tokio::time::timeout(Duration::from_secs(2), recv_ipc_frame(&mut old_client))
            .await
            .unwrap();
    assert_eq!(header.msg_type, LocalAppMsg::PnetStatusResult as u16);
    let legacy = PnetStatusResultPayload::decode(&body).unwrap();
    assert!(legacy.admitted && !legacy.has_cert);
    drop(old_client);

    let mut client = connect_with_flags(&path, IPC_CAP_PNET_ADMISSION_BATCH).await;
    send_ipc_frame_id(&mut client, query, 0, peers.as_flattened()).await;
    send_ipc_frame_id(&mut client, query, 2, &[0; 33]).await;
    send_ipc_frame_id(
        &mut client,
        query,
        3,
        [[1; 32]; PNET_ADMISSION_BATCH_MAX_PEERS + 1].as_flattened(),
    )
    .await;
    send_ipc_frame_id(&mut client, query, 19, peers.as_flattened()).await;
    let (header, body) = tokio::time::timeout(Duration::from_secs(2), recv_ipc_frame(&mut client))
        .await
        .unwrap();
    assert_eq!(
        header.msg_type,
        LocalAppMsg::PnetAdmissionBatchResult as u16
    );
    assert_eq!(header.request_id, 19);
    let (entries, extra) = body.as_chunks::<{ PnetAdmission::WIRE_SIZE }>();
    assert!(extra.is_empty());
    assert_eq!(entries.len(), peers.len());
    for (index, record) in entries.iter().enumerate() {
        let result = PnetAdmission::decode(record).unwrap();
        assert_eq!(result.peer_node_id, peers[index]);
        assert_eq!(result.valid_until_unix, (index == 0).then_some(0));
    }
    drop(client);
    stop.send(true).unwrap();
    task.await.unwrap();
}

async fn send_ipc_frame(client: &mut UnixStream, msg_type: u16, body: &[u8]) {
    let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, msg_type);
    hdr.body_len = body.len() as u32;
    client.write_all(&codec::encode_header(&hdr)).await.unwrap();
    if !body.is_empty() {
        client.write_all(body).await.unwrap();
    }
}

#[tokio::test]
async fn local_source_feedback_is_bound_fresh_negotiated_and_never_forwarded() {
    use veil_proto::ipc::{
        IPC_CAP_LOCAL_SOURCE_FEEDBACK, IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE,
        LocalSourceFeedbackKind, LocalSourceFeedbackPayload,
    };
    #[derive(Default)]
    struct Observer(AtomicUsize, AtomicUsize, AtomicUsize);
    impl FrameBroadcaster for Observer {
        fn supports_local_source_feedback(&self) -> bool {
            true
        }
        fn note_local_source_feedback(&self, pressured: bool, _: std::time::Instant) -> bool {
            self.0
                .fetch_add(if pressured { 1 } else { 100 }, Ordering::SeqCst);
            true
        }
        fn supports_local_source_growth_hold(&self) -> bool {
            true
        }
        fn supports_local_source_recovery_probe(&self) -> bool {
            true
        }
        fn note_local_source_recovery_probe(
            &self,
            sampled_at: std::time::Instant,
            received_at: std::time::Instant,
        ) -> bool {
            assert!(sampled_at <= received_at);
            self.2.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn note_local_source_growth_hold(
            &self,
            sampled_at: std::time::Instant,
            until: std::time::Instant,
            received: std::time::Instant,
        ) -> bool {
            assert!(sampled_at <= received && received < until);
            self.1.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
            panic!("local feedback cannot be forwarded");
        }
        fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {
            panic!("local feedback cannot be forwarded");
        }
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            vec![]
        }
    }
    async fn barrier(client: &mut UnixStream) {
        send_ipc_frame(client, LocalAppMsg::ListenTransportsQuery as u16, &[]).await;
        let (hdr, _) = recv_ipc_frame(client).await;
        assert_eq!(hdr.msg_type, LocalAppMsg::ListenTransportsResult as u16);
    }
    let sock = temp_socket_path();
    let (server, shutdown, _) = make_server(sock.clone());
    let observer = Arc::new(Observer::default());
    let mut server = server.with_session_tx_registry(observer.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut client = connect_with_flags(
        &sock,
        IPC_CAP_LOCAL_SOURCE_FEEDBACK
            | IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE
            | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD,
    )
    .await;
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"feedback".to_vec(),
        name: b"source".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app_id = AppBindOkPayload::decode(&body).unwrap().app_id;
    let now_ms = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    };
    let mut report = LocalSourceFeedbackPayload {
        source_app_id: app_id,
        kind: veil_proto::ipc::LocalSourceFeedbackKind::Pressured,
        sampled_at_unix_ms: now_ms(),
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(observer.0.load(Ordering::SeqCst), 1);
    let mut stranger = connect_with_flags(
        &sock,
        IPC_CAP_LOCAL_SOURCE_FEEDBACK
            | IPC_CAP_LOCAL_SOURCE_RECOVERY_PROBE
            | veil_proto::ipc::IPC_CAP_LOCAL_SOURCE_GROWTH_HOLD,
    )
    .await;
    send_ipc_frame(
        &mut stranger,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    barrier(&mut stranger).await;
    report.sampled_at_unix_ms = now_ms() - 2000;
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    report.sampled_at_unix_ms = now_ms();
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode()[..40],
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(observer.0.load(Ordering::SeqCst), 1);
    let mut legacy = connect_and_hello(&sock).await;
    let legacy_bind = AppBindPayload {
        endpoint_id: 10,
        ..bind
    };
    send_ipc_frame(
        &mut legacy,
        LocalAppMsg::AppBind as u16,
        &legacy_bind.encode(),
    )
    .await;
    let (_, legacy_body) = recv_ipc_frame(&mut legacy).await;
    assert_eq!(
        AppBindOkPayload::decode(&legacy_body).unwrap().app_id,
        app_id
    );
    // It owns the source too; missing negotiation alone must reject it.
    send_ipc_frame(
        &mut legacy,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    barrier(&mut legacy).await;
    assert_eq!(observer.0.load(Ordering::SeqCst), 1);
    report.kind = veil_proto::ipc::LocalSourceFeedbackKind::Healthy;
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(observer.0.load(Ordering::SeqCst), 101);

    report.kind = LocalSourceFeedbackKind::RecoveryProbe;
    report.sampled_at_unix_ms = now_ms();
    for other in [&mut stranger, &mut legacy] {
        send_ipc_frame(
            other,
            LocalAppMsg::LocalSourceFeedback as u16,
            &report.encode(),
        )
        .await;
        barrier(other).await;
    }
    assert_eq!(observer.2.load(Ordering::SeqCst), 0);
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceFeedback as u16,
        &report.encode(),
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(observer.2.load(Ordering::SeqCst), 1);
    assert_eq!(observer.0.load(Ordering::SeqCst), 101);

    let hold = veil_proto::ipc::LocalSourceGrowthHoldPayload {
        source_app_id: app_id,
        sampled_at_unix_ms: now_ms(),
        hold_started_at_unix_ms: now_ms() - 1000,
    };
    for other in [&mut stranger, &mut legacy] {
        send_ipc_frame(
            other,
            LocalAppMsg::LocalSourceGrowthHold as u16,
            &hold.encode(),
        )
        .await;
        barrier(other).await;
    }
    assert_eq!(
        observer.1.load(Ordering::SeqCst),
        0,
        "ownership and negotiation independently required"
    );
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceGrowthHold as u16,
        &hold.encode(),
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(observer.1.load(Ordering::SeqCst), 1);
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceGrowthHold as u16,
        &hold.encode()[..47],
    )
    .await;
    let expired = veil_proto::ipc::LocalSourceGrowthHoldPayload {
        sampled_at_unix_ms: now_ms(),
        hold_started_at_unix_ms: now_ms() - 3001,
        ..hold
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LocalSourceGrowthHold as u16,
        &expired.encode(),
    )
    .await;
    barrier(&mut client).await;
    assert_eq!(
        observer.1.load(Ordering::SeqCst),
        1,
        "malformed/expired holds cannot reach the sink"
    );
    drop((client, stranger, legacy));
    shutdown.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn local_source_feedback_is_not_advertised_without_an_admission_sink() {
    use veil_proto::ipc::{IPC_CAP_LOCAL_SOURCE_FEEDBACK, IPC_HELLO_OK_LOCAL_SOURCE_FEEDBACK};
    let sock = temp_socket_path();
    let (mut server, shutdown, _) = make_server(sock.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut client = UnixStream::connect(&sock).await.unwrap();
    let hello = AppIpcHelloPayload {
        version: IPC_PROTOCOL_VERSION,
        flags: IPC_CAP_LOCAL_SOURCE_FEEDBACK,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppHello as u16, &hello.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppHelloOk as u16);
    assert_eq!(hdr.flags & IPC_HELLO_OK_LOCAL_SOURCE_FEEDBACK, 0);
    drop(client);
    shutdown.send(true).unwrap();
    task.await.unwrap().unwrap();
}

/// How long a test waits for one IPC frame before calling it a failure.
///
/// Generous for a local socket, and the point is not the number: it is that
/// there IS one. Every test in this file reads through here, and an unbounded
/// `read_exact` turns a server that never answers into a run that never ends.
/// Several of these tests are `#[ignore]`d as flaky on sandboxed sockets and
/// the note invites running them by hand — which used to WEDGE instead of
/// reporting, so the invitation cost ten minutes and told you nothing.
const IPC_FRAME_WAIT: Duration = Duration::from_secs(10);

async fn recv_ipc_frame(client: &mut UnixStream) -> (FrameHeader, Vec<u8>) {
    let mut hdr_buf = [0u8; veil_proto::HEADER_SIZE];
    tokio::time::timeout(IPC_FRAME_WAIT, client.read_exact(&mut hdr_buf))
        .await
        .expect("no IPC frame header arrived within IPC_FRAME_WAIT")
        .unwrap();
    let hdr = codec::decode_header(&hdr_buf).unwrap();
    let mut body = vec![0u8; hdr.body_len as usize];
    if !body.is_empty() {
        tokio::time::timeout(IPC_FRAME_WAIT, client.read_exact(&mut body))
            .await
            .expect("IPC frame header arrived but its body did not")
            .unwrap();
    }
    (hdr, body)
}

// ── 24.6: hello roundtrip ─────────────────────────────────────────────

#[tokio::test]
async fn client_hello_ok() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _registry) = make_server(sock.clone());
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = UnixStream::connect(&sock).await.unwrap();
    let hello = AppIpcHelloPayload {
        version: IPC_PROTOCOL_VERSION,
        flags: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppHello as u16, &hello.encode()).await;

    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppHelloOk as u16);
    let ok = AppIpcHelloOkPayload::decode(&body).unwrap();
    assert_eq!(ok.version, IPC_PROTOCOL_VERSION);
    assert_ne!(ok.client_token, [0u8; 16]);

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

/// Shutting the server down must reach the clients it accepted.
///
/// The accept loop had the signal; the tasks it spawned did not. So `run`
/// returning said nothing about them: an authenticated client task kept its
/// socket, its permit and its clone of the registry and the sinks for the life
/// of the process (report9 V-13).
///
/// EOF on the client's socket is the observable: it can only come from the
/// client TASK ending, since `run` returning closes the listener and not an
/// accepted connection.
#[tokio::test]
async fn shutdown_reaches_an_already_accepted_client() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _registry) = make_server(sock.clone());
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = connect_and_hello(&sock).await;

    let _ = shutdown_tx.send(true);

    let mut buf = [0u8; 1];
    let closed = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await;
    assert!(
        matches!(closed, Ok(Ok(0))),
        "the client task outlived the server: it still holds this socket, its \
         permit and its clone of the registry — got {closed:?}"
    );
    let _ = server_handle.await;
}

// ── 24.7: version mismatch ────────────────────────────────────────────

#[tokio::test]
async fn client_version_mismatch() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _registry) = make_server(sock.clone());
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = UnixStream::connect(&sock).await.unwrap();
    let hello = AppIpcHelloPayload {
        version: 99,
        flags: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppHello as u16, &hello.encode()).await;

    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppHelloErr as u16);
    let err = AppIpcHelloErrPayload::decode(&body).unwrap();
    assert_eq!(err.error_code, ipc_hello_err::VERSION_MISMATCH);

    // Connection should be closed — further reads fail
    let mut buf = [0u8; 1];
    let res = tokio::time::timeout(Duration::from_millis(200), client.read_exact(&mut buf)).await;
    assert!(res.map_or(true, |r| r.is_err()));

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

// ── 25.6: bind → correct app_id ──────────────────────────────────────

#[tokio::test]
async fn bind_returns_correct_app_id() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"veil.chat".to_vec(),
        name: b"main".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;

    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok = AppBindOkPayload::decode(&body).unwrap();
    let expected = veil_app::address::app_id(&node_id(), "veil.chat", "main");
    assert_eq!(ok.app_id, expected);

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 25.7: disconnect → auto-unbind ────────────────────────────────────

#[tokio::test]
async fn disconnect_unbinds_endpoints() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, registry) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    {
        let mut client = connect_and_hello(&sock).await;
        let bind = AppBindPayload {
            endpoint_id: 5,
            flags: 0,
            namespace: b"ns".to_vec(),
            name: b"app".to_vec(),
        };
        send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
        let (hdr, _) = recv_ipc_frame(&mut client).await;
        assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
        assert_eq!(registry.len(), 1);
    }

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(registry.len(), 0);

    let mut client_b = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 5,
        flags: 0,
        namespace: b"ns".to_vec(),
        name: b"app".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);

    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 25.8: second bind same endpoint → ALREADY_BOUND ──────────────────

#[tokio::test]
async fn second_bind_same_endpoint_rejected() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"svc".to_vec(),
        name: b"api".to_vec(),
    };

    let mut client_a = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);

    let mut client_b = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindErr as u16);
    let err = AppBindErrPayload::decode(&body).unwrap();
    assert_eq!(err.error_code, ipc_bind_err::ALREADY_BOUND);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 26.5: E2E: client B sends → client A (same node) gets APP_DELIVER ─

// A successful APP_SEND only has a reverse IPC reply when require_ack is
// true. Exercise both contracts; a fire-and-forget sender must not wait
// for a nonexistent success reply.
#[tokio::test]
async fn e2e_local_send_delivers_to_receiver() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Client A binds an endpoint
    let mut client_a = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 42,
        flags: 0,
        namespace: b"chat".to_vec(),
        name: b"main".to_vec(),
    };
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok = AppBindOkPayload::decode(&body).unwrap();
    let target_app_id = ok.app_id;

    // Client B binds its own endpoint so it has a valid src_app_id.
    let mut client_b = connect_and_hello(&sock).await;
    let bind_b = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"chat".to_vec(),
        name: b"sender".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind_b.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok_b = AppBindOkPayload::decode(&body).unwrap();
    let src_app_id = ok_b.app_id;

    for require_ack in [true, false] {
        let message = if require_ack {
            b"hello with receipt".as_slice()
        } else {
            b"hello without receipt".as_slice()
        };
        let send = AppIpcSendPayload {
            my_other_devices: false,
            src_app_id,
            dst_node_id: node_id(),
            app_id: target_app_id,
            endpoint_id: 42,
            data: veil_bufpool::pooled_shared_from_vec(message.to_vec()),
            require_ack,
            anonymous: false,
            anonymous_authenticated: false,
            expect_reply: false,
            is_reply: false,
            reply_id: 0,
            reply_endpoint_id: 0,
        };
        send_ipc_frame(
            &mut client_b,
            LocalAppMsg::AppIpcSend as u16,
            &send.encode(),
        )
        .await;
        if require_ack {
            let (hdr, _) = recv_ipc_frame(&mut client_b).await;
            assert_eq!(hdr.msg_type, LocalAppMsg::AppSendOk as u16);
        }
        let (hdr, body) = recv_ipc_frame(&mut client_a).await;
        assert_eq!(hdr.msg_type, LocalAppMsg::AppDeliver as u16);
        let deliver = AppDeliverPayload::decode(&body).unwrap();
        assert_eq!(deliver.data.as_ref(), message);
        assert_eq!(deliver.app_id, target_app_id);
        assert_eq!(deliver.endpoint_id, 42);
    }

    // A subsequent ordinary reply on B must not be confused with a
    // phantom success acknowledgment for the fire-and-forget send.
    let next = AppBindPayload {
        endpoint_id: 43,
        flags: 0,
        namespace: b"chat".to_vec(),
        name: b"other".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &next.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

#[tokio::test]
async fn local_send_reports_actual_queue_admission_and_recovers_when_available() {
    use veil_proto::ipc::ipc_send_err;
    let sock = temp_socket_path();
    let (mut server, shutdown, registry) = make_server(sock.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = connect_and_hello(&sock).await;
    let binding = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"admission".to_vec(),
        name: b"sender".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &binding.encode()).await;
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppBindOk as u16);
    let src_app_id = AppBindOkPayload::decode(&body).unwrap().app_id;
    let target = [0x35; 32];
    let mut send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id,
        dst_node_id: node_id(),
        app_id: target,
        endpoint_id: 17,
        data: veil_bufpool::pooled_shared_from_vec(b"local payload".to_vec()),
        require_ack: true,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };

    // A normal send before the receiving endpoint is registered must not
    // be marked as accepted. The same sender remains usable afterward.
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppSendFailed as u16);
    assert_eq!(body, ipc_send_err::NO_ROUTE.to_be_bytes());

    let (_handle, mut rx) = registry.register(target, 17, 1);
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (header, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppSendOk as u16);

    // A one-slot local test inbox is temporarily busy until its consumer
    // receives the preceding ordinary message.
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppSendFailed as u16);
    assert_eq!(body, ipc_send_err::SERVER_BUSY.to_be_bytes());
    let first = rx.try_recv().unwrap();
    match first {
        veil_app::registry::AppMessage::Deliver {
            data, provenance, ..
        } => {
            assert_eq!(data.as_ref(), b"local payload");
            assert_eq!(provenance, veil_proto::SenderProvenance::LocalIpc);
        }
        other => panic!("unexpected delivery: {other:?}"),
    }
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (header, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppSendOk as u16);
    assert!(rx.try_recv().is_ok());

    // A closed consumer is unavailable, not busy. A fire-and-forget
    // failure still reports the existing async error; only success ACKs
    // are optional.
    drop(rx);
    send.require_ack = false;
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppSendFailed as u16);
    assert_eq!(body, ipc_send_err::NO_ROUTE.to_be_bytes());

    drop(client);
    let _ = shutdown.send(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn offline_remote_and_sibling_sends_report_no_route() {
    use veil_proto::ipc::ipc_send_err;
    let sock = temp_socket_path();
    let (mut server, shutdown, registry) = make_server(sock.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = connect_and_hello(&sock).await;
    let binding = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"offline".to_vec(),
        name: b"sender".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &binding.encode()).await;
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::AppBindOk as u16);
    let src_app_id = AppBindOkPayload::decode(&body).unwrap().app_id;
    let target = [0x36; 32];
    let (_handle, mut rx) = registry.register(target, 17, 2);
    // The local recipient happens to exist; a sibling-device send must
    // still not route into it when the physical transport is unavailable.
    for (dest, my_other_devices) in [([0x77; 32], false), (node_id(), true)] {
        let send = AppIpcSendPayload {
            my_other_devices,
            src_app_id,
            dst_node_id: dest,
            app_id: target,
            endpoint_id: 17,
            data: veil_bufpool::pooled_shared_from_vec(b"offline payload".to_vec()),
            require_ack: true,
            anonymous: false,
            anonymous_authenticated: false,
            expect_reply: false,
            is_reply: false,
            reply_id: 0,
            reply_endpoint_id: 0,
        };
        send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
        let (header, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(header.msg_type, LocalAppMsg::AppSendFailed as u16);
        assert_eq!(body, ipc_send_err::NO_ROUTE.to_be_bytes());
        assert!(rx.try_recv().is_err());
    }
    drop(client);
    let _ = shutdown.send(true);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn inbound_rt_delivery_preserves_authenticated_source() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, registry) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 42,
        flags: 0,
        namespace: b"media".to_vec(),
        name: b"direct".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let target_app_id = AppBindOkPayload::decode(&body).unwrap().app_id;

    let src_node_id = [0x71u8; 32];
    let src_app_id = [0x72u8; 32];
    assert!(registry.route_rt_data(
        src_node_id,
        AppRtDataPayload {
            src_app_id,
            app_id: target_app_id,
            endpoint_id: 42,
            seq: 5,
            timestamp_us: 6,
            marker: 1,
            payload_type: 111,
            payload: b"rtp-packet".to_vec(),
        },
    ));

    let (hdr, body) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client))
        .await
        .expect("timeout waiting for inbound RT delivery");
    assert_eq!(hdr.msg_type, LocalAppMsg::AppDeliver as u16);
    let delivered = AppDeliverPayload::decode(&body).unwrap();
    assert_eq!(delivered.src_node_id, src_node_id);
    assert_eq!(delivered.src_app_id, src_app_id);
    assert_eq!(delivered.app_id, target_app_id);
    assert_eq!(delivered.endpoint_id, 42);
    assert_eq!(&*delivered.data, b"rtp-packet");
    assert_eq!(delivered.reply_id, 0);

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 26.6: slow reader — node drops, doesn't block ────────────────────

// Request positive receipts explicitly; no success notification is
// emitted otherwise.
#[tokio::test]
async fn slow_reader_does_not_block_server() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    // A healthy sender should still receive its normal local receipts
    // while an unrelated bound client has paused its reads.
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Client A binds an endpoint but never reads
    let mut client_a = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"ns".to_vec(),
        name: b"a".to_vec(),
    };
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok = AppBindOkPayload::decode(&body).unwrap();

    // Client B binds its own endpoint so it has a valid src_app_id.
    let mut client_b = connect_and_hello(&sock).await;
    let bind_b = AppBindPayload {
        endpoint_id: 2,
        flags: 0,
        namespace: b"ns".to_vec(),
        name: b"b".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind_b.encode()).await;
    let (bind_hdr, bind_body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(bind_hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok_b = AppBindOkPayload::decode(&bind_body).unwrap();

    let send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id: ok_b.app_id,
        dst_node_id: node_id(),
        app_id: ok.app_id,
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(b"flood".to_vec()),
        require_ack: true,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };

    // Send an ordinary short sequence while the other client is idle.
    for _ in 0..20 {
        send_ipc_frame(
            &mut client_b,
            LocalAppMsg::AppIpcSend as u16,
            &send.encode(),
        )
        .await;
    }

    // Should complete quickly (within 1 second) without blocking
    let result = tokio::time::timeout(Duration::from_secs(1), async {
        for _ in 0..20 {
            let (hdr, _) = recv_ipc_frame(&mut client_b).await;
            assert_eq!(hdr.msg_type, LocalAppMsg::AppSendOk as u16);
        }
    })
    .await;
    assert!(result.is_ok(), "server blocked on slow reader");

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 27.6: stream open → data exchange → close ────────────────────────

// Audit batch 2026-05-24: pre-existing flake (see
// [`e2e_local_send_delivers_to_receiver`]).  Documented in commit
// 884e32c.  Run with --ignored on Linux bare metal to validate IPC changes.
#[ignore = "flaky on sandboxed Unix sockets — run with --ignored"]
#[tokio::test]
async fn ipc_stream_open_data_close() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Client B binds the acceptor endpoint.
    let mut client_b = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 7,
        flags: 0,
        namespace: b"stream_test".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let bind_ok = AppBindOkPayload::decode(&body).unwrap();
    let target_app_id = bind_ok.app_id;

    // Client A opens a stream to B.
    let mut client_a = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: node_id(),
        app_id: target_app_id,
        endpoint_id: 7,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamOpen as u16,
        &open.encode(),
    )
    .await;

    // A receives STREAM_OPEN_OK.
    let (hdr, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
            .await
            .expect("timeout waiting for STREAM_OPEN_OK");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenOk as u16);
    let open_ok = StreamOpenOkPayload::decode(&body).unwrap();
    let stream_id = open_ok.stream_id;
    assert!(stream_id > 0);

    // B receives STREAM_OPEN_INBOUND (Phase 6.51: distinct from
    // StreamOpenOk which is the reply to B's own outbound opens).
    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
        .await
        .expect("timeout waiting for B STREAM_OPEN_INBOUND");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenInbound as u16);

    // A sends data to B.
    let data_payload = StreamDataPayload {
        stream_id,
        data: b"ping".to_vec(),
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamData as u16,
        &data_payload.encode(),
    )
    .await;

    // B receives STREAM_DATA.
    let (hdr, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
            .await
            .expect("timeout waiting for B StreamData");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamData as u16);
    let rd = StreamDataPayload::decode(&body).unwrap();
    assert_eq!(rd.data, b"ping");

    // A closes the stream.
    let close = StreamClosePayload { stream_id };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamClose as u16,
        &close.encode(),
    )
    .await;

    // B receives STREAM_CLOSE.
    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
        .await
        .expect("timeout waiting for B StreamClose");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamClose as u16);

    // A also receives STREAM_CLOSE from the table (both sides notified).
    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
        .await
        .expect("timeout waiting for A StreamClose");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamClose as u16);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── Audit batch 2026-05-23: bidirectional ping/pong over IPC stream ─────
//
// Regression bar for HIGH-1: the SDK contract says an `VeilStream` is
// a **bidirectional** byte channel, but pre-fix the server only registered
// stream ownership on the opener (A) side.  When the acceptor (B) SDK
// tried to write a reply via `STREAM_DATA`, server.rs's
// `owns_stream(p.stream_id)` returned false (B never claimed the id) and
// the frame was silently dropped — turning every "RPC reply" pattern
// (oproxy CONNECT handshake, request/response IPC services) into a
// permanent hang.
//
// Post-fix: the per-endpoint forwarder, when it translates
// `AppMessage::StreamOpen` into a STREAM_OPEN_INBOUND frame, claims B-side
// ownership in the shared `owned_streams_acceptor` set on that IPC
// connection.  The server's STREAM_DATA handler now consults BOTH the
// opener and acceptor sets and dispatches to either `route_data_from_a`
// or `route_data_from_b` accordingly.
#[tokio::test]
async fn ipc_stream_bidirectional_ping_pong() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Client B binds the acceptor endpoint.
    let mut client_b = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"pingpong".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let bind_ok = AppBindOkPayload::decode(&body).unwrap();
    let target_app_id = bind_ok.app_id;

    // Client A opens a stream to B.
    let mut client_a = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: node_id(),
        app_id: target_app_id,
        endpoint_id: 9,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamOpen as u16,
        &open.encode(),
    )
    .await;

    let (hdr, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
            .await
            .expect("timeout waiting for STREAM_OPEN_OK");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenOk as u16);
    let open_ok = StreamOpenOkPayload::decode(&body).unwrap();
    let stream_id = open_ok.stream_id;

    // B receives STREAM_OPEN_INBOUND.
    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
        .await
        .expect("timeout waiting for B StreamOpenInbound");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenInbound as u16);

    // ── A → B (opener → acceptor): "ping" ─────────────────────────────
    let ping = StreamDataPayload {
        stream_id,
        data: b"ping".to_vec(),
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamData as u16,
        &ping.encode(),
    )
    .await;

    let (hdr, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
            .await
            .expect("timeout waiting for B to receive ping");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamData as u16);
    assert_eq!(StreamDataPayload::decode(&body).unwrap().data, b"ping");

    // ── B → A (acceptor → opener): "pong" — the formerly-broken path ──
    let pong = StreamDataPayload {
        stream_id,
        data: b"pong".to_vec(),
    };
    send_ipc_frame(
        &mut client_b,
        LocalAppMsg::StreamData as u16,
        &pong.encode(),
    )
    .await;

    let (hdr, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
            .await
            .expect(
                "HIGH-1 regression: opener (A) did not receive the acceptor's (B) \
                 STREAM_DATA reply — bidirectional stream is one-way again",
            );
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamData as u16);
    assert_eq!(StreamDataPayload::decode(&body).unwrap().data, b"pong");

    // ── Acceptor-initiated close should also work ─────────────────────
    let close = StreamClosePayload { stream_id };
    send_ipc_frame(
        &mut client_b,
        LocalAppMsg::StreamClose as u16,
        &close.encode(),
    )
    .await;

    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
        .await
        .expect("timeout waiting for A StreamClose (from acceptor-initiated close)");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamClose as u16);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── Cross-client hijack: third client cannot push bytes into a stream ──

#[tokio::test]
async fn failed_remote_acceptor_send_notifies_its_sdk_and_releases_ownership() {
    struct Unavailable;
    impl veil_types::FrameBroadcaster for Unavailable {
        fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
            false
        }
        fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
    }
    let sock = temp_socket_path();
    let (server, shutdown_tx, registry) = make_server(sock.clone());
    let mut server = server.with_session_tx_registry(Arc::new(Unavailable));
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"remote-pressure".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app = AppBindOkPayload::decode(&body).unwrap().app_id;
    assert!(registry.route_stream_open(
        app,
        9,
        41,
        [0xee; 32],
        veil_proto::SenderProvenance::Claimed,
        STREAM_INITIAL_WINDOW,
    ));
    let (hdr, open) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenInbound as u16);
    let stream_id = veil_proto::StreamOpenInboundPayload::decode(&open)
        .unwrap()
        .stream_id;
    let data = StreamDataPayload {
        stream_id,
        data: b"cannot vanish".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::StreamData as u16, &data.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamClose as u16);
    assert_eq!(
        StreamClosePayload::decode(&body).unwrap().stream_id,
        stream_id
    );
    // A queued write after failure no longer owns the route and cannot emit
    // another close or route bytes into a future stream with this id.
    send_ipc_frame(&mut client, LocalAppMsg::StreamData as u16, &data.encode()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), recv_ipc_frame(&mut client))
            .await
            .is_err()
    );
    drop(client);
    let _ = shutdown_tx.send(true);
    sh.await.unwrap().unwrap();
}
//
// Closes the same hijack vector that the original (opener-only) ownership
// check guarded against — the new A/B model must NOT widen this surface.
// A client that owns neither side of `stream_id` sees its STREAM_DATA
// silently dropped (no error frame, no delivery, no metrics spike).
#[tokio::test]
async fn ipc_stream_third_party_cannot_hijack() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // B binds endpoint 11.
    let mut client_b = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 11,
        flags: 0,
        namespace: b"hj".to_vec(),
        name: b"victim".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_h, body) = recv_ipc_frame(&mut client_b).await;
    let target_app_id = AppBindOkPayload::decode(&body).unwrap().app_id;

    // A opens stream.
    let mut client_a = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: node_id(),
        app_id: target_app_id,
        endpoint_id: 11,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamOpen as u16,
        &open.encode(),
    )
    .await;
    let (_h, body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
            .await
            .expect("STREAM_OPEN_OK");
    let stream_id = StreamOpenOkPayload::decode(&body).unwrap().stream_id;

    // Drain B's STREAM_OPEN_INBOUND.
    let _ = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_b))
        .await
        .expect("STREAM_OPEN_INBOUND");

    // Attacker connects and tries to push bytes into stream_id.
    let mut attacker = connect_and_hello(&sock).await;
    let inj = StreamDataPayload {
        stream_id,
        data: b"injected".to_vec(),
    };
    send_ipc_frame(&mut attacker, LocalAppMsg::StreamData as u16, &inj.encode()).await;

    // Neither A nor B should see "injected" anywhere — give the daemon
    // plenty of time to mis-route, then assert no further frames arrived.
    let r_b = tokio::time::timeout(Duration::from_millis(150), recv_ipc_frame(&mut client_b)).await;
    assert!(
        r_b.is_err(),
        "third-party STREAM_DATA leaked to acceptor — hijack vector reopened"
    );
    let r_a = tokio::time::timeout(Duration::from_millis(150), recv_ipc_frame(&mut client_a)).await;
    assert!(
        r_a.is_err(),
        "third-party STREAM_DATA leaked to opener — hijack vector reopened"
    );

    drop(client_a);
    drop(client_b);
    drop(attacker);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

#[test]
fn generate_token_is_nonzero() {
    let t = generate_client_token();
    assert_ne!(t, [0u8; 16]);
}

// ── STREAM_OPEN dst_node_id != local, NO stream bridge → REMOTE_NOT_IMPLEMENTED ──
//
// Inter-node IPC stream-forwarding has landed (`handle_stream_open_remote`,
// `docs/en/PLAN_IPC_STREAM_FORWARDING.md` Phases 2-4) and works when the daemon
// wired the stream bridge (the full `NodeRuntime` does so). This `make_server`
// fixture builds a server WITHOUT the bridge / session-tx registry, which is the
// fallback case: a remote `dst_node_id` must surface the distinct
// `REMOTE_NOT_IMPLEMENTED` code so SDK callers can tell "this daemon has no
// remote bridge" apart from "endpoint not bound anywhere." Without this branch the
// handler silently returned NOT_FOUND, that caused the oproxy smoke test to hang.
// (The bridge-wired success + cleanup paths are covered by
// `server::remote_stream_open_tests`.)
#[tokio::test]
async fn ipc_stream_open_remote_without_bridge_returns_not_implemented() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    // dst_node_id is a fabricated remote node — not the local
    // server's node_id().  Any non-matching value triggers the branch.
    let remote_node_id = [0xEEu8; 32];
    assert_ne!(remote_node_id, node_id(), "fixture must differ from local");

    let open = StreamOpenPayload {
        dst_node_id: remote_node_id,
        app_id: [0xAA; 32],
        endpoint_id: 1,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame(&mut client, LocalAppMsg::StreamOpen as u16, &open.encode()).await;

    let (hdr, body) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client))
        .await
        .expect("timeout waiting for STREAM_OPEN_ERR");
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::StreamOpenErr as u16,
        "remote stream open must surface an error, not StreamOpenOk"
    );
    let err = StreamOpenErrPayload::decode(&body).expect("valid error payload");
    assert_eq!(
        err.error_code,
        stream_open_err::REMOTE_NOT_IMPLEMENTED,
        "remote dst_node_id must yield REMOTE_NOT_IMPLEMENTED, not NOT_FOUND"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 50.2/50.4: ipc_send relay via RouteCache ──────────────────────────
//
// Scenario: node A (IpcServer) has a RouteCache entry saying that
// dst=C goes via next_hop=B. Node A has a live session to B (but
// not to C). When the IPC client asks A to send to C, A should
// enqueue a DELIVERY_FORWARD frame in B's outbox (not return NO_ROUTE).
#[tokio::test]
async fn ipc_send_relay_via_route_cache() {
    use veil_proto::delivery::ForwardPayload;
    use veil_routing::RouteCache;
    use veil_types::FrameBroadcaster;

    let sock = temp_socket_path();

    // Use the public broadcaster seam so this regression runs in the normal
    // veil-ipc suite instead of depending on veilcore's internal registry.
    let b_id = [0x0Bu8; 32];
    let c_id = [0x0Cu8; 32];
    let a_id = [0x0Au8; 32];

    let (b_tx, mut b_rx) = tokio::sync::mpsc::unbounded_channel();
    let session_reg: Arc<dyn FrameBroadcaster> = Arc::new(CapturingPeerBroadcaster {
        peer_id: b_id,
        tx: b_tx,
    });

    // Build a RouteCache with dst=C → next_hop=B.
    let route_cache = Arc::new(RwLock::new(RouteCache::new(Duration::from_secs(60))));
    route_cache.write().unwrap().insert(c_id, b_id, 10_000, 2);

    // Start the IpcServer (node A) with both registry and route cache.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        a_id,
    )
    .with_session_tx_registry(Arc::clone(&session_reg))
    .with_route_cache(Arc::clone(&route_cache));

    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect IPC client and complete handshake.
    let mut client = connect_with_flags(&sock, veil_proto::ipc::IPC_CAP_LOCAL_LOSSY_WORK).await;

    // Bind to get a valid src_app_id.
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0, // named
        namespace: b"test".to_vec(),
        name: b"relay".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (bind_hdr, bind_body) = recv_ipc_frame(&mut client).await;
    assert_eq!(
        bind_hdr.msg_type,
        LocalAppMsg::AppBindOk as u16,
        "bind must succeed"
    );
    let bind_ok = AppBindOkPayload::decode(&bind_body).unwrap();
    let src_app_id = bind_ok.app_id;

    // Send APP_IPC_SEND with dst=C (no direct session, but B is the relay).
    let app_id = [0xAAu8; 32];
    let send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id,
        dst_node_id: c_id,
        app_id,
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(b"hello relay".to_vec()),
        require_ack: false,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;

    // Fire-and-forget sends deliberately have no reverse success ACK. B's
    // outbox is the authoritative proof that the frame was accepted locally.
    let (prio, frame_bytes) = tokio::time::timeout(Duration::from_millis(500), b_rx.recv())
        .await
        .expect("timeout waiting for frame at B's outbox")
        .expect("B outbox channel closed unexpectedly");

    // Priority should be INTERACTIVE.
    assert_eq!(prio, veil_proto::header::priority::INTERACTIVE);

    // Decode the frame: it must be a DELIVERY_FORWARD.
    assert!(
        frame_bytes.len() > veil_proto::HEADER_SIZE,
        "frame too short"
    );
    let fwd_hdr =
        veil_proto::codec::decode_header(&frame_bytes[..veil_proto::HEADER_SIZE]).unwrap();
    assert_eq!(
        fwd_hdr.family,
        veil_proto::family::FrameFamily::Delivery as u8
    );
    assert_eq!(
        fwd_hdr.msg_type,
        veil_proto::family::DeliveryMsg::Forward as u16
    );

    let body = &frame_bytes[veil_proto::HEADER_SIZE..];
    let fwd = ForwardPayload::decode(body).unwrap();
    assert_eq!(fwd.next_hop_node_id, b_id, "next_hop should be B");
    assert_eq!(
        fwd.envelope.recipient_node_id(),
        c_id,
        "final recipient should be C"
    );
    assert_eq!(fwd.envelope.payload, b"hello relay");

    // A v3 media cell is already symmetrically E2E-sealed by the local media
    // FFI. The additive flags must preserve those exact bytes instead of
    // wrapping a fresh ~1.1 KiB ML-KEM ciphertext around every RTP packet.
    let mut sealed = veil_proto::ipc::RELAY_MEDIA_SEALED_MAGIC.to_vec();
    sealed.extend_from_slice(&[0x5au8; 96]);
    let compact_send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id,
        dst_node_id: c_id,
        app_id,
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(sealed.clone()),
        require_ack: false,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    let mut compact_body = compact_send.encode();
    let compact_flags = veil_proto::ipc::IPC_SEND_FLAG_RELAY_REALTIME
        | veil_proto::ipc::IPC_SEND_FLAG_RELAY_MEDIA_SEALED;
    compact_body[veil_proto::AppIpcSendPayload::FLAGS_RANGE]
        .copy_from_slice(&compact_flags.to_be_bytes());
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &compact_body).await;

    let (prio, frame_bytes) = tokio::time::timeout(Duration::from_millis(500), b_rx.recv())
        .await
        .expect("timeout waiting for compact frame at B's outbox")
        .expect("B outbox channel closed unexpectedly");
    assert_eq!(prio, veil_proto::header::priority::REALTIME);
    let compact_body = &frame_bytes[veil_proto::HEADER_SIZE..];
    assert!(ForwardPayload::is_realtime_datagram_eligible(compact_body));
    let compact_fwd = ForwardPayload::decode(compact_body).unwrap();
    assert_eq!(compact_fwd.envelope.payload, sealed);
    assert_eq!(compact_fwd.envelope.ttl_secs, 30);
    assert!(!compact_fwd.envelope.require_ack);

    // Call control retains the endpoint's signaling queue and the legacy
    // Forward wire shape. Public relays can lag the endpoint rollout and some
    // old decoders reject optional trailing extensions.
    let compat_payload = b"call-control".to_vec();
    let compat_send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id,
        dst_node_id: c_id,
        app_id,
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(compat_payload.clone()),
        require_ack: false,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    let mut compat_body = compat_send.encode();
    compat_body[veil_proto::AppIpcSendPayload::FLAGS_RANGE]
        .copy_from_slice(&veil_proto::ipc::IPC_SEND_FLAG_RELAY_CONTROL_COMPAT.to_be_bytes());
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &compat_body).await;

    let (prio, frame_bytes) = tokio::time::timeout(Duration::from_millis(500), b_rx.recv())
        .await
        .expect("timeout waiting for compatible control frame")
        .expect("B outbox channel closed unexpectedly");
    assert_eq!(prio, veil_proto::ipc::LOCAL_SIGNALING_LANE);
    assert_eq!(
        veil_proto::codec::decode_header(&frame_bytes)
            .unwrap()
            .priority(),
        veil_proto::header::priority::INTERACTIVE,
        "the source selector is never serialized as a relay priority",
    );
    let compat_body = &frame_bytes[veil_proto::HEADER_SIZE..];
    assert!(!ForwardPayload::is_realtime_datagram_eligible(compat_body));
    let compat_fwd = ForwardPayload::decode(compat_body).unwrap();
    assert_eq!(compat_fwd.envelope.payload, compat_payload);
    assert_eq!(compat_fwd.traffic_class, None);
    assert_eq!(compat_fwd.envelope.ttl_secs, 30);

    // Whole local work has the same opaque neutral Forward wire shape.
    let batch = veil_proto::ipc_lossy_batch::LocalLossyBatchPayload {
        destination: c_id,
        source_app: src_app_id,
        destination_app: app_id,
        endpoint: 1,
        cells: vec![sealed.clone(); 3],
    };
    let bytes = batch.encode().unwrap();
    let mut header = FrameHeader::new(
        FrameFamily::LocalApp as u8,
        LocalAppMsg::AppIpcLossyBatch as u16,
    );
    veil_proto::ipc::set_ipc_local_source_lane(&mut header, 2, true);
    header.body_len = bytes.len() as u32;
    let mut spoofed = bytes.clone();
    spoofed[32..64].copy_from_slice(&[0xab; 32]);
    client
        .write_all(&codec::encode_header(&header))
        .await
        .unwrap();
    client.write_all(&spoofed).await.unwrap();
    let (failed, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(failed.msg_type, LocalAppMsg::AppSendFailed as u16);
    assert_eq!(
        body,
        veil_proto::ipc::ipc_send_err::SPOOFED_SRC.to_be_bytes()
    );
    assert!(
        b_rx.try_recv().is_err(),
        "unbound app cannot submit grouped work"
    );
    client
        .write_all(&codec::encode_header(&header))
        .await
        .unwrap();
    client.write_all(&bytes).await.unwrap();
    for _ in 0..3 {
        let (priority, bytes) = tokio::time::timeout(Duration::from_millis(500), b_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(priority, 2);
        let header = codec::decode_header(&bytes).unwrap();
        assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
        assert_eq!(header.stream_id, 0);
        assert_eq!(header.request_id, 0);
        let fwd = ForwardPayload::decode(&bytes[veil_proto::HEADER_SIZE..]).unwrap();
        assert_eq!(fwd.envelope.payload, sealed);
        assert_eq!(fwd.traffic_class, Some(veil_proto::priority::INTERACTIVE));
        assert!(!fwd.envelope.require_ack);
    }
    assert!(b_rx.try_recv().is_err(), "each member sent once");

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 86.6: ephemeral — two clients, same (ns, name, ep) → different app_ids ─

#[tokio::test]
async fn ephemeral_two_clients_get_different_app_ids() {
    use veil_proto::ipc::ipc_bind_flags;

    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: ipc_bind_flags::EPHEMERAL,
        namespace: b"veil.chat".to_vec(),
        name: b"main".to_vec(),
    };

    let mut client_a = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok_a = AppBindOkPayload::decode(&body).unwrap();

    let mut client_b = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::AppBindOk as u16,
        "second ephemeral client must succeed"
    );
    let ok_b = AppBindOkPayload::decode(&body).unwrap();

    assert_ne!(
        ok_a.app_id, ok_b.app_id,
        "ephemeral app_ids must differ across connections"
    );

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 86.7: named — second bind same (ns, name, ep) → ALREADY_BOUND ────

#[tokio::test]
async fn named_second_bind_returns_already_bound() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 7,
        flags: 0, // named mode
        namespace: b"svc".to_vec(),
        name: b"worker".to_vec(),
    };

    let mut client_a = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);

    let mut client_b = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::AppBindErr as u16,
        "named second bind must fail"
    );
    let err = AppBindErrPayload::decode(&body).unwrap();
    assert_eq!(err.error_code, ipc_bind_err::ALREADY_BOUND);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 86.8: ephemeral app_id changes on reconnect ───────────────────────

#[tokio::test]
async fn ephemeral_app_id_changes_on_reconnect() {
    use veil_proto::ipc::ipc_bind_flags;

    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: ipc_bind_flags::EPHEMERAL,
        namespace: b"app".to_vec(),
        name: b"svc".to_vec(),
    };

    // First connection.
    let app_id_1 = {
        let mut client = connect_and_hello(&sock).await;
        send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
        let (hdr, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
        let ok = AppBindOkPayload::decode(&body).unwrap();
        drop(client);
        ok.app_id
    };

    // Wait for disconnect to be processed.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Second (fresh) connection.
    let app_id_2 = {
        let mut client = connect_and_hello(&sock).await;
        send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
        let (hdr, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
        let ok = AppBindOkPayload::decode(&body).unwrap();
        drop(client);
        ok.app_id
    };

    assert_ne!(
        app_id_1, app_id_2,
        "ephemeral app_id must differ on reconnect (different client_token)"
    );

    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── atomic socket bind ───────────────────────────────────────

/// Verify that the server performs an atomic bind by checking:
/// 1. After `run` starts, the socket exists at the final path (not.tmp).
/// 2. A pre-existing stale socket at the final path is atomically replaced
/// (the server starts successfully and accepts connections).
#[tokio::test]
async fn atomic_bind_replaces_stale_socket() {
    let sock = temp_socket_path();

    // Create a stale socket file at the path to simulate a leftover from
    // a previous crash. A naive implementation would fail here because
    // `remove_file` → `bind` has a window; the atomic rename handles it.
    let _stale = UnixListener::bind(&sock).unwrap();

    // Start the server — it must succeed despite the stale socket.
    let (mut server, shutdown_tx, _registry) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Must be connectable at the final path.
    let mut client = UnixStream::connect(&sock)
        .await
        .expect("server must accept connections after atomic bind");
    let hello = AppIpcHelloPayload {
        version: IPC_PROTOCOL_VERSION,
        flags: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppHello as u16, &hello.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppHelloOk as u16);

    // No.tmp file should remain after a successful start.
    let tmp = sock.with_extension("tmp");
    assert!(!tmp.exists(), ".tmp socket must not remain after bind");

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── src_app_id validation ───────────────────────────────────────

/// 88.2: APP_IPC_SEND with a src_app_id not registered by this client is
/// rejected with SPOOFED_SRC error; the server must not forward the message.
#[tokio::test]
async fn spoofed_src_app_id_is_rejected() {
    use std::time::Duration;
    use veil_proto::ipc::ipc_send_err;

    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _registry) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    // Bind one endpoint so the client has a real src_app_id.
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"test".to_vec(),
        name: b"valid".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);

    // Send with a DIFFERENT (spoofed) src_app_id — all 0x55 bytes.
    let spoofed_src = [0x55u8; 32];
    let send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id: spoofed_src,
        dst_node_id: [0xCCu8; 32],
        app_id: [0xAAu8; 32],
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(b"should not arrive".to_vec()),
        require_ack: false,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;

    // Server must respond with an error (AppSendFailed carrying SPOOFED_SRC).
    let (resp_hdr, resp_body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client))
            .await
            .expect("timeout waiting for SPOOFED_SRC error");

    assert_eq!(
        resp_hdr.msg_type,
        LocalAppMsg::AppSendFailed as u16,
        "expected AppSendFailed for spoofed src_app_id, got msg_type={}",
        resp_hdr.msg_type,
    );
    assert_eq!(
        resp_body.len(),
        2,
        "error body must be 2 bytes (u16 error code)"
    );
    let code = u16::from_be_bytes([resp_body[0], resp_body[1]]);
    assert_eq!(
        code,
        ipc_send_err::SPOOFED_SRC,
        "error code must be SPOOFED_SRC"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── per-app socket + duplicate bind rejection ──────────────────

/// In PerApp mode, a successful non-ephemeral APP_BIND creates a
/// `{app_socket_dir}/{hex(app_id)}.sock` file with restricted permissions.
#[tokio::test]
async fn per_app_socket_created_and_cleaned_up() {
    use std::os::unix::fs::PermissionsExt;

    let sock = temp_socket_path();
    // Unix-domain socket paths cap at 104 bytes on macOS (108 on Linux), and
    // the per-app socket filename alone is 69 chars (64-hex app_id + ".sock"),
    // so the directory prefix must stay short.  `std::env::temp_dir()` is
    // unusable here: macOS `$TMPDIR` is `/var/folders/.../T/` (~50 chars) and
    // blows the budget (full path ≈ 111 B > 104).  Anchor at the short,
    // universally-writable `/tmp` instead — this is a unix-only test file, so
    // `/tmp` is always present.  pid + 32 bits of OsRng keep the dir unique
    // across processes AND concurrent same-process tests.  Resulting path
    // `/tmp/ov-<pid>-<8hex>/<64hex>.sock` ≈ 94 B, comfortably under 104.
    use rand_core::{OsRng, RngCore};
    let nonce32 = OsRng.next_u32();
    let app_dir =
        std::path::PathBuf::from("/tmp").join(format!("ov-{}-{:08x}", std::process::id(), nonce32));
    std::fs::create_dir_all(&app_dir).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    )
    .with_app_socket_dir(app_dir.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0, // named (non-ephemeral)
        namespace: b"svc".to_vec(),
        name: b"alpha".to_vec(),
    };

    let mut client = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok = AppBindOkPayload::decode(&body).unwrap();

    // Socket file must exist.
    let hex_id: String = ok
        .app_id
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
    let app_sock = app_dir.join(format!("{hex_id}.sock"));
    assert!(
        app_sock.exists(),
        "per-app socket must be created after bind"
    );

    // Permissions must be 0600.
    let mode = std::fs::metadata(&app_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "per-app socket must have mode 0600");

    // Dropping the client causes disconnect → socket file must be cleaned up.
    drop(client);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !app_sock.exists(),
        "per-app socket must be removed after client disconnect"
    );

    let _ = shutdown_tx.send(true);
    let _ = sh.await;
    let _ = std::fs::remove_dir_all(&app_dir);
}

/// Two clients attempting to bind the same named (app_id, endpoint_id)
/// — the second must receive ALREADY_BOUND. This test verifies that
/// `try_register` provides the exclusion guarantee even without per-app sockets.
#[tokio::test]
async fn duplicate_named_bind_from_two_connections_rejected() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let bind = AppBindPayload {
        endpoint_id: 42,
        flags: 0, // named
        namespace: b"com.example".to_vec(),
        name: b"service".to_vec(),
    };

    // First client binds successfully.
    let mut client_a = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, _) = recv_ipc_frame(&mut client_a).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::AppBindOk as u16,
        "first bind must succeed"
    );

    // Second client with same (ns, name, ep) must be rejected.
    let mut client_b = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::AppBindErr as u16,
        "second bind must fail"
    );
    let err = AppBindErrPayload::decode(&body).unwrap();
    assert_eq!(err.error_code, ipc_bind_err::ALREADY_BOUND);

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── full delivery channel drops frame, increments counter ─────

/// Verify that when the delivery channel is full, `forward_endpoint` drops
/// the frame (does not block), counts it in the metrics, and keeps running
/// so subsequent frames are delivered once the receiver drains.
#[tokio::test]
async fn full_delivery_channel_drops_frame_and_increments_counter() {
    use crate::IpcMetrics;
    use std::sync::atomic::{AtomicU64, Ordering};
    use veil_app::registry::AppMessage;

    /// In-process recorder for the two metrics surfaces the IPC server
    /// touches. Replaces the production `NodeMetrics` for unit tests
    /// since we no longer depend on veilcore here.
    #[derive(Default)]
    struct RecordingMetrics {
        ipc_delivery_drops: AtomicU64,
        rt_frames_tx: AtomicU64,
    }
    impl IpcMetrics for RecordingMetrics {
        fn inc_ipc_delivery_drops(&self) {
            self.ipc_delivery_drops.fetch_add(1, Ordering::Relaxed);
        }
        fn inc_rt_frames_tx(&self) {
            self.rt_frames_tx.fetch_add(1, Ordering::Relaxed);
        }
    }
    impl RecordingMetrics {
        fn drops(&self) -> u64 {
            self.ipc_delivery_drops.load(Ordering::Relaxed)
        }
    }

    // Channel capacity = 1: second frame overflows immediately.
    let (delivery_tx, mut delivery_rx) = mpsc::channel::<veil_bufpool::PooledShared>(1);
    let (app_tx, app_rx) = mpsc::channel::<AppMessage>(8);
    let metrics = Arc::new(RecordingMetrics::default());
    let metrics_clone: Arc<dyn IpcMetrics> = Arc::clone(&metrics) as Arc<dyn IpcMetrics>;

    let fwd = tokio::spawn(async move {
        // Phase 6.51: forward_endpoint signature gained `endpoint_app_id` +
        // `endpoint_id` (used to label StreamOpenInbound payloads).
        // Audit batch 2026-05-23: also `acceptor_streams` (used to track
        // bidirectional stream ownership).  Test fixture passes zero-bytes
        // + a fresh empty set — irrelevant to the backpressure path under
        // test, which never touches StreamOpen/StreamClose.
        let acceptor_streams =
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        let acceptor_routes = SharedAcceptorRoutes::default();
        forward_endpoint(
            app_rx,
            delivery_tx,
            node_id(),
            [0u8; 32],
            0,
            Some(metrics_clone),
            acceptor_streams,
            acceptor_routes,
            None,
        )
        .await;
    });

    // Send 3 Deliver messages — only the first should fit in the channel.
    for i in 0u8..3 {
        app_tx
            .send(AppMessage::Deliver {
                src_node_id: [i; 32],
                provenance: veil_proto::SenderProvenance::SessionPeer,
                sender_device_id: None,
                src_app_id: [0u8; 32],
                app_id: [0u8; 32],
                endpoint_id: 1,
                data: veil_bufpool::pooled_shared_from_vec(vec![i]),
                reply_id: 0,
                origin_device: None,
            })
            .await
            .unwrap();
    }

    // Allow forward_endpoint to process all three.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Exactly 2 frames were dropped (channel was full for the 2nd and 3rd sends).
    let drops = metrics.drops();
    assert_eq!(drops, 2, "expected 2 drops, got {drops}");

    // The one frame that fit is still in the channel (we haven't drained it).
    assert!(
        delivery_rx.try_recv().is_ok(),
        "first frame should be in channel"
    );
    assert!(
        delivery_rx.try_recv().is_err(),
        "no second frame should be present"
    );

    // Drain the app_tx, then drop it — forward_endpoint should exit cleanly.
    drop(app_tx);
    let _ = tokio::time::timeout(Duration::from_millis(100), fwd).await;
}

// ── 206.5: anonymous send → META_E2E_MARKER on wire ─────────────────────
//
// When a client sends with `anonymous: true`, the resulting
// DELIVERY_FORWARD payload must start with `META_E2E_MARKER` (0xE3).
#[cfg(feature = "veilcore-internals-test")]
#[tokio::test]
async fn anonymous_send_payload_starts_with_meta_e2e_marker() {
    use veil_proto::META_E2E_MARKER;
    use veil_proto::delivery::ForwardPayload;
    use veil_routing::RouteCache;
    use veil_session::glue::SessionTxBroadcaster;
    use veil_session::tx_registry::SessionTxRegistry;

    let sock = temp_socket_path();
    let a_id = [0x0Au8; 32]; // local (server) node
    let b_id = [0x0Bu8; 32]; // relay
    let c_id = [0x0Cu8; 32]; // destination

    // Generate a real ML-KEM keypair for C.
    let (ek_bytes, _dk_seed) = veil_e2e::generate_keypair();

    // Populate peer_mlkem_keys with C's encapsulation key.
    let mlkem_cache: Arc<std::sync::RwLock<veil_e2e::PeerMlKemCache>> =
        Arc::new(std::sync::RwLock::new(std::collections::HashMap::new()));
    mlkem_cache.write().unwrap().insert(
        c_id,
        (
            veil_e2e::PeerMlKemKey::unattested(ek_bytes.to_vec()),
            std::time::Instant::now(),
        ),
    );

    // Route: c_id → via b_id.
    let route_cache = Arc::new(RwLock::new(RouteCache::new(Duration::from_secs(60))));
    route_cache.write().unwrap().insert(c_id, b_id, 10_000, 2);

    let session_reg = Arc::new(RwLock::new(SessionTxRegistry::new()));
    let mut b_rx = veil_util::wlock!(session_reg).register(b_id);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        a_id,
    )
    // The builder took Arc<RwLock<SessionTxRegistry>> when this test was
    // written and now takes Arc<dyn FrameBroadcaster>; SessionTxBroadcaster is
    // the adapter veil-session provides for exactly that. Nothing caught the
    // drift because the feature gating this test is off in every build that
    // runs - the other call sites in this file were carried forward, these two
    // were not.
    .with_session_tx_registry(Arc::new(SessionTxBroadcaster::new(Arc::clone(
        &session_reg,
    ))))
    .with_route_cache(Arc::clone(&route_cache))
    .with_e2e_keys(Arc::clone(&mlkem_cache));
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"test".to_vec(),
        name: b"anon".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let ok = AppBindOkPayload::decode(&body).unwrap();

    let send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id: ok.app_id,
        dst_node_id: c_id,
        app_id: [0xAAu8; 32],
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(b"secret".to_vec()),
        require_ack: false,
        anonymous: true,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;

    // No AppSendOk to wait for: with require_ack=false the server deliberately
    // writes nothing back (handlers/send.rs, Phase E24 - the per-send ack cost
    // an IPC syscall round trip per packet and capped a single stream at about
    // 150 Mbps). This test asked for the ack anyway and had been doing so ever
    // since, unnoticed, because the feature gating it is off in every build
    // that runs. The assertion it exists for is the relayed frame below, which
    // is its own synchronisation.

    // Inspect the frame that arrived at B's outbox.
    let (_prio, frame_bytes) = tokio::time::timeout(Duration::from_millis(500), b_rx.recv())
        .await
        .expect("timeout waiting for relayed frame")
        .expect("outbox channel closed");

    let body = &frame_bytes[veil_proto::HEADER_SIZE..];
    let fwd = ForwardPayload::decode(body).unwrap();
    assert_eq!(
        fwd.envelope.payload.first().copied(),
        Some(META_E2E_MARKER),
        "anonymous send: first byte of payload must be META_E2E_MARKER (0xE3), got {:?}",
        fwd.envelope.payload.first(),
    );
    // Outer envelope identity fields must be zeroed (anonymity).
    assert_eq!(
        fwd.envelope.sender_node_id, [0u8; 32],
        "sender_node_id must be zero"
    );
    assert_eq!(
        fwd.envelope.src_app_id, [0u8; 32],
        "src_app_id must be zero"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

#[tokio::test]
async fn acknowledged_oversized_send_registers_one_complete_chunk_batch() {
    use veil_proto::budget::MAX_CHUNK_PAYLOAD;
    use veil_proto::delivery::{ChunkedEnvelopePayload, ForwardPayload, MAX_ENVELOPE_PAYLOAD};
    use veil_routing::RouteCache;
    use veil_types::FrameBroadcaster;

    let sock = temp_socket_path();
    let local = [0x31; 32];
    let relay = [0x32; 32];
    let destination = [0x33; 32];
    let route_cache = Arc::new(RwLock::new(RouteCache::new(Duration::from_secs(60))));
    route_cache
        .write()
        .unwrap()
        .insert(destination, relay, 10_000, 2);
    let (relay_tx, mut relay_rx) = tokio::sync::mpsc::unbounded_channel();
    let session_reg: Arc<dyn FrameBroadcaster> = Arc::new(CapturingPeerBroadcaster {
        peer_id: relay,
        tx: relay_tx,
    });
    let pending = Arc::new(std::sync::Mutex::new(
        veil_pending_ack::PendingAckTracker::new(),
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        local,
    )
    .with_session_tx_registry(session_reg)
    .with_route_cache(Arc::clone(&route_cache))
    .with_pending_ack(Arc::clone(&pending));
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"test".to_vec(),
        name: b"chunk-batch".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app = AppBindOkPayload::decode(&body).unwrap();

    let ordinary = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id: app.app_id,
        dst_node_id: destination,
        app_id: [0x34; 32],
        endpoint_id: 8,
        data: veil_bufpool::pooled_shared_from_vec(vec![1, 2, 3]),
        require_ack: true,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AppIpcSend as u16,
        &ordinary.encode(),
    )
    .await;
    let (response, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(response.msg_type, LocalAppMsg::AppSendOk as u16);
    let ordinary_frame = tokio::time::timeout(Duration::from_secs(2), relay_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .1;
    let ordinary_fwd = ForwardPayload::decode(&ordinary_frame[veil_proto::HEADER_SIZE..]).unwrap();
    assert_eq!(ordinary_fwd.delivery_attempt, Some(1));
    assert_eq!(
        pending
            .lock()
            .unwrap()
            .tracked_frame_count(&ordinary_fwd.envelope.content_id),
        Some(1)
    );
    pending
        .lock()
        .unwrap()
        .ack(&ordinary_fwd.envelope.content_id);

    let payload_len = MAX_ENVELOPE_PAYLOAD + MAX_CHUNK_PAYLOAD + 7;
    let send = AppIpcSendPayload {
        my_other_devices: false,
        src_app_id: app.app_id,
        dst_node_id: destination,
        app_id: [0x34; 32],
        endpoint_id: 8,
        data: veil_bufpool::pooled_shared_from_vec(vec![0xA5; payload_len]),
        require_ack: true,
        anonymous: false,
        anonymous_authenticated: false,
        expect_reply: false,
        is_reply: false,
        reply_id: 0,
        reply_endpoint_id: 0,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppIpcSend as u16, &send.encode()).await;
    let (response, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(response.msg_type, LocalAppMsg::AppSendOk as u16);

    let mut chunks = Vec::new();
    let first = tokio::time::timeout(Duration::from_secs(2), relay_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .1;
    let first_fwd = ForwardPayload::decode(&first[veil_proto::HEADER_SIZE..]).unwrap();
    let first_chunk = ChunkedEnvelopePayload::decode(&first_fwd.envelope.payload).unwrap();
    let chunk_count = first_chunk.chunk_count as usize;
    chunks.push((first_fwd.envelope.content_id, first_chunk));
    for _ in 1..chunk_count {
        let frame = tokio::time::timeout(Duration::from_secs(2), relay_rx.recv())
            .await
            .unwrap()
            .unwrap()
            .1;
        let fwd = ForwardPayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
        chunks.push((
            fwd.envelope.content_id,
            ChunkedEnvelopePayload::decode(&fwd.envelope.payload).unwrap(),
        ));
    }
    let original = chunks[0].1.orig_content_id;
    assert!(
        chunks
            .iter()
            .all(|(_, chunk)| chunk.orig_content_id == original)
    );
    let carrier_ids: std::collections::HashSet<_> =
        chunks.iter().map(|(content_id, _)| *content_id).collect();
    assert_eq!(carrier_ids.len(), chunk_count);
    {
        let tracker = pending.lock().unwrap();
        assert_eq!(tracker.len(), 1);
        assert_eq!(tracker.tracked_frame_count(&original), Some(chunk_count));
    }

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 233.5: APP_RT_SEND dispatched at REALTIME priority ───────────────────

#[tokio::test]
async fn rt_send_dispatched_at_realtime_priority() {
    let sock = temp_socket_path();
    let dst_id = [0xDDu8; 32];
    let a_id = [0xAAu8; 32];

    // Capture the direct-session send without depending on veilcore's concrete
    // SessionTxRegistry (veil-ipc is intentionally a stand-alone crate).
    let (dst_tx, mut dst_rx) = tokio::sync::mpsc::unbounded_channel();
    let session_reg: Arc<dyn veil_types::FrameBroadcaster> = Arc::new(CapturingPeerBroadcaster {
        peer_id: dst_id,
        tx: dst_tx,
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        a_id,
    )
    .with_session_tx_registry(Arc::clone(&session_reg));

    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    // Bind to get a valid src_app_id.
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"rt".to_vec(),
        name: b"sender".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (bind_hdr, bind_body) = recv_ipc_frame(&mut client).await;
    assert_eq!(bind_hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let src_app_id = AppBindOkPayload::decode(&bind_body).unwrap().app_id;

    let dst_app_id = [0xBBu8; 32];
    let rt_send = AppIpcRtSendPayload {
        dst_node_id: dst_id,
        src_app_id,
        dst_app_id,
        endpoint_id: 7,
        seq: 42,
        timestamp_us: 1_700_000_000_000_000,
        marker: 1,
        payload_type: 99,
        data: b"audio-frame".to_vec(),
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AppRtSend as u16,
        &rt_send.encode(),
    )
    .await;

    // dst_rx must receive an AppMsg::AppRtData frame at REALTIME priority.
    let (prio, frame_bytes) = tokio::time::timeout(Duration::from_millis(500), dst_rx.recv())
        .await
        .expect("timeout waiting for RT frame at dst outbox")
        .expect("capture channel closed");

    assert_eq!(
        prio,
        veil_proto::header::priority::REALTIME,
        "RT frame must be REALTIME priority"
    );

    // Verify the wire frame is AppMsg::AppRtData.
    assert!(frame_bytes.len() > veil_proto::HEADER_SIZE);
    let wire_hdr =
        veil_proto::codec::decode_header(&frame_bytes[..veil_proto::HEADER_SIZE]).unwrap();
    assert_eq!(wire_hdr.family, veil_proto::family::FrameFamily::App as u8);
    assert_eq!(
        wire_hdr.msg_type,
        veil_proto::family::AppMsg::AppRtData as u16
    );

    // Decode AppRtDataPayload and verify fields.
    let rt = AppRtDataPayload::decode(&frame_bytes[veil_proto::HEADER_SIZE..]).unwrap();
    assert_eq!(rt.src_app_id, src_app_id, "src_app_id must survive RT wire");
    assert_eq!(rt.app_id, dst_app_id, "app_id must be dst_app_id");
    assert_eq!(rt.endpoint_id, 7);
    assert_eq!(rt.seq, 42);
    assert_eq!(rt.timestamp_us, 1_700_000_000_000_000);
    assert_eq!(rt.marker, 1);
    assert_eq!(rt.payload_type, 99);
    assert_eq!(rt.payload, b"audio-frame");

    // APP_RT_SEND is loss-tolerant fire-and-forget. The public client API has
    // no reply waiter, so a success response per RTP packet would only consume
    // reverse IPC bandwidth and reader time.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), recv_ipc_frame(&mut client))
            .await
            .is_err(),
        "successful APP_RT_SEND must not emit APP_SEND_OK"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

#[tokio::test]
async fn rt_send_no_session_returns_no_session_error() {
    // Server has no session_tx_registry — any APP_RT_SEND must return
    // APP_SEND_FAILED(NO_SESSION).
    let sock = temp_socket_path();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    // Deliberately omit.with_session_tx_registry(...)
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        [0x01u8; 32],
    );

    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 1,
        flags: 0,
        namespace: b"rt".to_vec(),
        name: b"nosess".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, bind_body) = recv_ipc_frame(&mut client).await;
    let src_app_id = AppBindOkPayload::decode(&bind_body).unwrap().app_id;

    let rt_send = AppIpcRtSendPayload {
        dst_node_id: [0xFFu8; 32],
        src_app_id,
        dst_app_id: [0xEEu8; 32],
        endpoint_id: 1,
        seq: 0,
        timestamp_us: 0,
        marker: 0,
        payload_type: 0,
        data: vec![],
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AppRtSend as u16,
        &rt_send.encode(),
    )
    .await;

    let (resp_hdr, resp_body) =
        tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client))
            .await
            .expect("timeout");
    assert_eq!(resp_hdr.msg_type, LocalAppMsg::AppSendFailed as u16);
    let err_code = u16::from_be_bytes([resp_body[0], resp_body[1]]);
    assert_eq!(
        err_code,
        ipc_send_err::NO_SESSION,
        "expected NO_SESSION error code"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 455.1: transport-hint query roundtrip ─────────────────────────────
#[tokio::test]
async fn transport_hint_query_returns_ranked_entries() {
    use veil_proto::transport_hints::TransportHintResultPayload;
    use veil_transport::hint_registry::TransportHintRegistry;

    let sock = temp_socket_path();
    let hints = Arc::new(TransportHintRegistry::new());
    // Pre-populate with a few observed connect outcomes.
    for _ in 0..9 {
        hints.record("tcp", true);
    }
    hints.record("tcp", false);
    hints.record("quic", true);
    for _ in 0..15 {
        hints.record("tls", true);
    }
    hints.record("tls", false);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    )
    .with_hint_registry(Arc::clone(&hints));
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    send_ipc_frame(&mut client, LocalAppMsg::TransportHintQuery as u16, &[]).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::TransportHintResult as u16);
    let result = TransportHintResultPayload::decode(&body).unwrap();
    // quic = 100% (1/1) → first. tls = 93% (15/16). tcp = 90% (9/10).
    assert_eq!(result.entries.len(), 3);
    assert_eq!(result.entries[0].scheme, "quic");
    assert_eq!(result.entries[0].success_pct, 100);
    assert_eq!(result.entries[1].scheme, "tls");
    assert_eq!(result.entries[2].scheme, "tcp");

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── 454.14: anycast advertise → resolve roundtrip ────────────────────
#[cfg(feature = "veilcore-internals-test")]
#[tokio::test]
async fn anycast_advertise_then_resolve_returns_self() {
    use veil_anycast::{AnycastResolvePolicy, AnycastService};
    use veil_dht::KademliaService;
    use veil_proto::anycast::{
        AnycastAdvertisePayload, AnycastResolvePayload, AnycastResultPayload,
    };

    let sock = temp_socket_path();
    let dht = Arc::new(KademliaService::new(node_id()));
    // BestEffort explicitly. The IPC advertise wire format is unsigned, and a
    // daemon with no signing key wired publishes a v1 record, so under the
    // default SignedBound policy this roundtrip correctly resolves to nothing.
    // That default arrived in audit cycle-6 and this test kept asserting the
    // old one for as long as the feature gating it stayed off in every build.
    // The legacy discovery path is still what this test is about; the default
    // is pinned by anycast_default_policy_drops_the_unsigned_ipc_advertise
    // below.
    let svc = Arc::new(
        AnycastService::new(Arc::clone(&dht), node_id())
            .with_policy(AnycastResolvePolicy::BestEffort),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    )
    .with_anycast_service(svc);
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    // Advertise — fire-and-forget, no response frame.
    let adv = AnycastAdvertisePayload {
        service_tag: *b"mbox",
        score: 42,
        ttl_secs: 3600,
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AnycastAdvertise as u16,
        &adv.encode(),
    )
    .await;

    // Give the server a moment to apply the DHT write before we query.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let q = AnycastResolvePayload {
        service_tag: *b"mbox",
        max_results: 8,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AnycastResolve as u16, &q.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AnycastResult as u16);
    let result = AnycastResultPayload::decode(&body).unwrap();
    assert_eq!(result.service_tag, *b"mbox");
    assert_eq!(result.node_ids, vec![node_id()]);

    // Withdraw → resolve returns empty.
    let w = veil_proto::anycast::AnycastWithdrawPayload {
        service_tag: *b"mbox",
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AnycastWithdraw as u16,
        &w.encode(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    send_ipc_frame(&mut client, LocalAppMsg::AnycastResolve as u16, &q.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let result = AnycastResultPayload::decode(&body).unwrap();
    assert!(
        result.node_ids.is_empty(),
        "node_ids should be empty after withdraw"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

/// The secure-by-default posture, pinned from the IPC side.
///
/// `AnycastAdvertise` has no signature field on the wire, so an app talking to
/// a daemon that has no signing key wired publishes an unsigned v1 record. The
/// default resolve policy is `SignedBound`, which drops exactly those - and
/// that is the point of it, not a gap. Without this test the default could be
/// relaxed back to `BestEffort` and every test in this file would still pass,
/// because the only other one that touches anycast now opts down explicitly.
#[cfg(feature = "veilcore-internals-test")]
#[tokio::test]
async fn anycast_default_policy_drops_the_unsigned_ipc_advertise() {
    use veil_anycast::AnycastService;
    use veil_dht::KademliaService;
    use veil_proto::anycast::{
        AnycastAdvertisePayload, AnycastResolvePayload, AnycastResultPayload,
    };

    let sock = temp_socket_path();
    let dht = Arc::new(KademliaService::new(node_id()));
    // No with_policy: this is the shipped default.
    let svc = Arc::new(AnycastService::new(Arc::clone(&dht), node_id()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let mut server = IpcServer::new(
        IpcEndpoint::Unix(sock.clone()),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    )
    .with_anycast_service(svc);
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let adv = AnycastAdvertisePayload {
        service_tag: *b"mbox",
        score: 0, // the value a sybil would claim to win every resolve
        ttl_secs: 3600,
    };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AnycastAdvertise as u16,
        &adv.encode(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let q = AnycastResolvePayload {
        service_tag: *b"mbox",
        max_results: 8,
    };
    send_ipc_frame(&mut client, LocalAppMsg::AnycastResolve as u16, &q.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AnycastResult as u16);
    let result = AnycastResultPayload::decode(&body).unwrap();
    assert!(
        result.node_ids.is_empty(),
        "an unsigned record resolved under the default policy: {:?}",
        result.node_ids
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

/// Audit M4 (completing U3): `AbortOnDrop` must abort its wrapped task when
/// dropped, so the per-connection read-half task is torn down on every exit
/// path of `handle_ipc_client` — including `?` error propagation out of a frame
/// handler — not only the post-loop teardown. Verified by observing that the
/// aborted task's future is dropped (its move-captured marker fires on Drop).
#[tokio::test]
async fn abort_on_drop_aborts_wrapped_task_m4() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct SetOnDrop(Arc<AtomicBool>);
    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let dropped = Arc::new(AtomicBool::new(false));
    let marker = SetOnDrop(dropped.clone());
    let handle = tokio::spawn(async move {
        // `marker` drops iff this future is dropped — i.e. the task is aborted.
        let _m = marker;
        std::future::pending::<()>().await;
    });

    // Let the task start and park on `pending`.
    tokio::task::yield_now().await;
    assert!(
        !dropped.load(Ordering::SeqCst),
        "task should still be parked"
    );

    // Dropping the guard must abort the task → its future (and `marker`) drop.
    drop(AbortOnDrop(handle));
    for _ in 0..100 {
        if dropped.load(Ordering::SeqCst) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        dropped.load(Ordering::SeqCst),
        "AbortOnDrop must abort the wrapped task on drop"
    );
}

// ── request_id concurrency (Stage 2, audit V) ─────────────────────────────────
//
// The seconds-class arcs spawn off the connection loop when the request
// carries a non-zero request_id, so a slow request no longer freezes the
// fast ones behind it on the same connection. A legacy client (id = 0)
// keeps the strict inline/in-order behaviour.

/// RelayKeyResolver that parks for `delay` before answering — the injected
/// "slow DHT walk".
struct SlowRelayKeyResolver {
    delay: Duration,
}

impl veil_types::RelayKeyResolver for SlowRelayKeyResolver {
    fn resolve_relay_x25519(
        &self,
        _target_node_id: [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Option<veil_types::ResolvedRelayKey>> + Send + '_>,
    > {
        let delay = self.delay;
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            Some(veil_types::ResolvedRelayKey {
                pk: [0xAB; 32],
                valid_until_unix: u64::MAX,
            })
        })
    }
}

async fn send_ipc_frame_id(client: &mut UnixStream, msg_type: u16, request_id: u32, body: &[u8]) {
    let mut hdr = FrameHeader::new(FrameFamily::LocalApp as u8, msg_type);
    hdr.request_id = request_id;
    hdr.body_len = body.len() as u32;
    client.write_all(&codec::encode_header(&hdr)).await.unwrap();
    if !body.is_empty() {
        client.write_all(body).await.unwrap();
    }
}

#[tokio::test]
async fn peers_list_echoes_the_request_id_including_legacy_zero() {
    let sock = temp_socket_path();
    let (mut server, shutdown, _) = make_server(sock.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = connect_and_hello(&sock).await;

    for id in [0, 123, 456] {
        send_ipc_frame_id(&mut client, LocalAppMsg::GetPeers as u16, id, &[]).await;
        let (header, body) =
            tokio::time::timeout(Duration::from_secs(2), recv_ipc_frame(&mut client))
                .await
                .expect("peer-list reply did not arrive");
        assert_eq!(header.msg_type, LocalAppMsg::PeersList as u16);
        assert_eq!(header.request_id, id);
        assert_eq!(body, veil_proto::PeersListPayload::default().encode());
    }

    drop(client);
    shutdown.send(true).unwrap();
    task.await.unwrap().unwrap();
}

/// Two requests on ONE connection: a slow LookupRelayKey (id 1, resolver
/// sleeps 300 ms) then a fast GetNodeIdentity (id 2). With non-zero ids the
/// slow arc is spawned off-loop, so the fast reply must arrive FIRST and
/// both replies must echo their request ids.
#[tokio::test]
async fn request_id_slow_arc_does_not_block_fast_arc() {
    let sock = temp_socket_path();
    let (server, shutdown_tx, _registry) = make_server(sock.clone());
    let mut server = server.with_relay_key_resolver(Arc::new(SlowRelayKeyResolver {
        delay: Duration::from_millis(300),
    }));
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    let lookup = veil_proto::LookupRelayKeyPayload { node_id: [7u8; 32] };
    let started = std::time::Instant::now();
    send_ipc_frame_id(
        &mut client,
        LocalAppMsg::LookupRelayKey as u16,
        1,
        &lookup.encode(),
    )
    .await;
    send_ipc_frame_id(&mut client, LocalAppMsg::GetNodeIdentity as u16, 2, &[]).await;

    // Fast reply must come first, well before the slow resolver finishes,
    // and echo id 2.
    let (hdr, _body) = recv_ipc_frame(&mut client).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::NodeIdentity as u16,
        "fast reply must not wait behind the slow spawned arc"
    );
    // Fast arcs never spawn, so they reply inline with id 0 — within a
    // never-spawned reply type the order is stable and the client's FIFO
    // fallback matches correctly. Only spawnable arcs must echo the id.
    assert_eq!(hdr.request_id, 0, "inline fast arcs reply with id 0");
    assert!(
        started.elapsed() < Duration::from_millis(250),
        "fast reply arrived only after the slow delay — inline head-of-line"
    );

    // Then the slow reply, echoing id 1.
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::LookupRelayKeyResp as u16);
    assert_eq!(hdr.request_id, 1, "slow reply must echo its request id");
    let resp = veil_proto::LookupRelayKeyRespPayload::decode(&body).unwrap();
    assert_eq!(resp.relay_x25519, Some([0xAB; 32]));

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

/// Legacy client (request_id = 0): the same slow-then-fast pair must stay
/// strictly in-order (inline), with id 0 echoed on the wire — byte-identical
/// to the pre-request_id daemon.
#[tokio::test]
async fn legacy_zero_id_requests_stay_inline_and_in_order() {
    let sock = temp_socket_path();
    let (server, shutdown_tx, _registry) = make_server(sock.clone());
    let mut server = server.with_relay_key_resolver(Arc::new(SlowRelayKeyResolver {
        delay: Duration::from_millis(150),
    }));
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    let lookup = veil_proto::LookupRelayKeyPayload { node_id: [7u8; 32] };
    send_ipc_frame(
        &mut client,
        LocalAppMsg::LookupRelayKey as u16,
        &lookup.encode(),
    )
    .await;
    send_ipc_frame(&mut client, LocalAppMsg::GetNodeIdentity as u16, &[]).await;

    // In-order: the slow lookup answers FIRST (inline), then the identity.
    let (hdr, _body) = recv_ipc_frame(&mut client).await;
    assert_eq!(
        hdr.msg_type,
        LocalAppMsg::LookupRelayKeyResp as u16,
        "legacy path must answer strictly in request order"
    );
    assert_eq!(hdr.request_id, 0, "legacy replies carry id 0");
    let (hdr, _body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::NodeIdentity as u16);
    assert_eq!(hdr.request_id, 0);

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

/// Concurrency inside ONE arc type: two slow LookupRelayKey requests with
/// different delays (id 1 = 300 ms, id 2 = 50 ms) run in parallel spawned
/// tasks — the shorter one replies first and each reply routes by id.
#[tokio::test]
async fn request_id_same_arc_replies_out_of_order_by_id() {
    struct PerTargetDelayResolver;
    impl veil_types::RelayKeyResolver for PerTargetDelayResolver {
        fn resolve_relay_x25519(
            &self,
            target_node_id: [u8; 32],
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<veil_types::ResolvedRelayKey>> + Send + '_>,
        > {
            Box::pin(async move {
                // target[0] encodes the delay in units of 10 ms.
                tokio::time::sleep(Duration::from_millis(u64::from(target_node_id[0]) * 10)).await;
                Some(veil_types::ResolvedRelayKey {
                    pk: target_node_id,
                    valid_until_unix: u64::MAX,
                })
            })
        }
    }

    let sock = temp_socket_path();
    let (server, shutdown_tx, _registry) = make_server(sock.clone());
    let mut server = server.with_relay_key_resolver(Arc::new(PerTargetDelayResolver));
    let server_handle = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;

    let slow_target = {
        let mut t = [0u8; 32];
        t[0] = 30; // 300 ms
        t
    };
    let fast_target = {
        let mut t = [0u8; 32];
        t[0] = 5; // 50 ms
        t
    };
    send_ipc_frame_id(
        &mut client,
        LocalAppMsg::LookupRelayKey as u16,
        1,
        &veil_proto::LookupRelayKeyPayload {
            node_id: slow_target,
        }
        .encode(),
    )
    .await;
    send_ipc_frame_id(
        &mut client,
        LocalAppMsg::LookupRelayKey as u16,
        2,
        &veil_proto::LookupRelayKeyPayload {
            node_id: fast_target,
        }
        .encode(),
    )
    .await;

    // The fast lookup (sent second!) replies first; ids route each reply to
    // the right request, payloads prove no cross-matching.
    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::LookupRelayKeyResp as u16);
    assert_eq!(hdr.request_id, 2, "shorter lookup must finish first");
    let resp = veil_proto::LookupRelayKeyRespPayload::decode(&body).unwrap();
    assert_eq!(resp.relay_x25519, Some(fast_target));

    let (hdr, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::LookupRelayKeyResp as u16);
    assert_eq!(hdr.request_id, 1);
    let resp = veil_proto::LookupRelayKeyRespPayload::decode(&body).unwrap();
    assert_eq!(resp.relay_x25519, Some(slow_target));

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

// ── audit V-04 (adjacent hole): the disconnect sweep vs. `?` error-exits ──

/// The per-connection stream sweep used to be trailing statements after the
/// `select!` loop, so it ran only on the loop's `break`s. Every `?` in the
/// frame dispatcher — ~40 handler calls, `handle_stream_open` among them —
/// returns straight out of `handle_ipc_client` and jumped clean over it, so a
/// client whose connection ended that way leaked EVERY stream it owned: each
/// keeps a `MAX_TOTAL_STREAMS` slot and (for remote-bound ones) a parked bridge
/// task plus wire state on the peer, until the idle reaper eventually notices.
///
/// Forced here through the bind decode-failure cap, which is a real `?` exit
/// with a real trigger a local app can reach. As a `Drop` guard the sweep no
/// longer distinguishes the exit paths.
#[tokio::test]
async fn ipc_client_error_exit_still_closes_its_streams() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_server(sock.clone());
    let table = Arc::clone(&server.stream_table);
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // B binds the acceptor endpoint; A opens a stream to it, so A owns a live
    // stream at the moment its connection dies.
    let mut client_b = connect_and_hello(&sock).await;
    let bind = AppBindPayload {
        endpoint_id: 7,
        flags: 0,
        namespace: b"v04_error_exit".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client_b, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(&mut client_b).await;
    assert_eq!(hdr.msg_type, LocalAppMsg::AppBindOk as u16);
    let target_app_id = AppBindOkPayload::decode(&body).unwrap().app_id;

    let mut client_a = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: node_id(),
        app_id: target_app_id,
        endpoint_id: 7,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame(
        &mut client_a,
        LocalAppMsg::StreamOpen as u16,
        &open.encode(),
    )
    .await;
    let (hdr, _) = tokio::time::timeout(Duration::from_millis(500), recv_ipc_frame(&mut client_a))
        .await
        .expect("timeout waiting for STREAM_OPEN_OK");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenOk as u16);
    assert_eq!(table.len(), 1, "the stream must be live before the fault");

    // Drive A's connection into a `?` exit: malformed APP_BIND payloads until
    // the decode-failure cap trips and the handler returns an io::Error.
    for _ in 0..=veil_proto::budget::MAX_BIND_DECODE_FAILURES {
        send_ipc_frame(&mut client_a, LocalAppMsg::AppBind as u16, &[0xFFu8]).await;
    }

    // The stream A owned must be gone. Poll so the assertion fails cleanly
    // (rather than hanging) if the sweep is skipped again.
    let mut closed = false;
    for _ in 0..2000 {
        if table.is_empty() {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        closed,
        "a connection that ended by `?` left its stream in the table — the \
         disconnect sweep only covered the loop's `break` exits"
    );

    drop(client_a);
    drop(client_b);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

/// CONTROL for the V-04 teardown guard, driven through the REAL connection
/// loop: when the loop does act on `RemoteStreamOpened` — claims ownership and
/// disarms — the stream must survive and the peer must NOT be sent an
/// A wire-stream id that is already in use must not be handed out again.
///
/// The counter is a `u32` shared by every surface that opens wire streams on
/// this node; after four billion opens it wraps. The map key includes the node
/// id, so a wrap can only collide with a stream to the SAME peer — and `insert`
/// replaces, so the collision silently stole a live stream's receipt waiter and
/// inbound route (report9 V-19). The two owners need not be the same local app.
///
/// The wrap itself is not staged here — four billion `fetch_add`s is not a
/// test. What is staged is the state a wrap produces: the id the counter is
/// about to hand out is already registered and live.
#[tokio::test]
async fn an_id_already_in_use_is_not_handed_out_again() {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicU32;

    let sock = temp_socket_path();
    let remote = [0xEEu8; 32];
    let (wire_tx, _wire_rx) = tokio::sync::mpsc::unbounded_channel();
    let bcast: Arc<dyn veil_types::FrameBroadcaster> = Arc::new(CapturingPeerBroadcaster {
        peer_id: remote,
        tx: wire_tx,
    });
    let bridge = crate::bridge::IpcStreamBridge {
        veil_stream_rx: Arc::new(StdMutex::new(HashMap::new())),
        pending_receipts: Arc::new(StdMutex::new(HashMap::new())),
        wire_stream_counter: Arc::new(AtomicU32::new(1)),
    };

    // A stream that is ALREADY running on the id the counter will offer first.
    // Both halves are kept alive here, which is what makes it a live stream
    // rather than a stale key.
    let (victim_receipt_tx, _victim_receipt_rx) = tokio::sync::oneshot::channel::<u8>();
    let (victim_data_tx, _victim_data_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    bridge
        .pending_receipts
        .lock()
        .unwrap()
        .insert((remote, 1), victim_receipt_tx);
    bridge
        .veil_stream_rx
        .lock()
        .unwrap()
        .insert((remote, 1), victim_data_tx);

    let (server, shutdown_tx, _) = make_server(sock.clone());
    let mut server = server
        .with_session_tx_registry(bcast)
        .with_stream_bridge(bridge.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: remote,
        app_id: [0xAAu8; 32],
        endpoint_id: 1,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame_id(
        &mut client,
        LocalAppMsg::StreamOpen as u16,
        7,
        &open.encode(),
    )
    .await;

    let mut moved_on = false;
    for _ in 0..2000 {
        if bridge
            .pending_receipts
            .lock()
            .unwrap()
            .contains_key(&(remote, 2))
        {
            moved_on = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(
        moved_on,
        "the open took an id that was already live: the stream holding it has \
         just lost its receipt waiter and its inbound route to a stranger"
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

/// `AppClose`.
///
/// Deleting the `guard.disarm()` at that call site would tear down every
/// successfully-opened remote stream the instant the client learned its id;
/// that is a far worse bug than the orphan the guard exists to prevent, and
/// this is the test that would catch it.
#[tokio::test]
async fn remote_stream_open_survives_the_teardown_guard_once_claimed() {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicU32;
    use veil_proto::app::receipt_status;
    use veil_proto::family::AppMsg;

    let sock = temp_socket_path();
    let remote = [0xEEu8; 32];
    assert_ne!(remote, node_id(), "fixture must be a REMOTE node");

    let (wire_tx, mut wire_rx) = tokio::sync::mpsc::unbounded_channel();
    let bcast: Arc<dyn veil_types::FrameBroadcaster> = Arc::new(CapturingPeerBroadcaster {
        peer_id: remote,
        tx: wire_tx,
    });
    let bridge = crate::bridge::IpcStreamBridge {
        veil_stream_rx: Arc::new(StdMutex::new(HashMap::new())),
        pending_receipts: Arc::new(StdMutex::new(HashMap::new())),
        wire_stream_counter: Arc::new(AtomicU32::new(1)),
    };

    let (server, shutdown_tx, _) = make_server(sock.clone());
    let mut server = server
        .with_session_tx_registry(bcast)
        .with_stream_bridge(bridge.clone());
    let table = Arc::clone(&server.stream_table);
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let open = StreamOpenPayload {
        dst_node_id: remote,
        app_id: [0xAAu8; 32],
        endpoint_id: 1,
        initial_window: STREAM_INITIAL_WINDOW,
    };
    send_ipc_frame_id(
        &mut client,
        LocalAppMsg::StreamOpen as u16,
        42,
        &open.encode(),
    )
    .await;

    // The peer ACCEPTS.
    let mut accepted = false;
    for _ in 0..2000 {
        if let Some(tx) = bridge.pending_receipts.lock().unwrap().remove(&(remote, 1)) {
            let _ = tx.send(receipt_status::ACCEPTED);
            accepted = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert!(accepted, "the handler never registered a receipt waiter");

    let (hdr, body) = tokio::time::timeout(Duration::from_secs(2), recv_ipc_frame(&mut client))
        .await
        .expect("timeout waiting for STREAM_OPEN_OK");
    assert_eq!(hdr.msg_type, LocalAppMsg::StreamOpenOk as u16);
    assert_eq!(hdr.request_id, 42, "the reply must echo the request id");
    let stream_id = StreamOpenOkPayload::decode(&body).unwrap().stream_id;
    assert!(stream_id > 0);

    // Give a mis-armed guard time to fire before asserting it did not.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        table.len(),
        1,
        "a claimed remote stream must stay in the table"
    );
    let mut saw_open = false;
    while let Ok((_, frame)) = wire_rx.try_recv() {
        let h = codec::decode_header(&frame).unwrap();
        if h.msg_type == AppMsg::AppOpen as u16 {
            saw_open = true;
        }
        assert_ne!(
            h.msg_type,
            AppMsg::AppClose as u16,
            "the teardown guard fired on a stream the loop had CLAIMED — every \
             successful remote open would be closed the moment the client \
             learned its id"
        );
    }
    assert!(saw_open, "the AppOpen must have gone out");

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── device-scoped bind: a sibling device has no other name to address ──────

/// The identity a sovereign node publishes — what a CONTACT holds for it, and
/// what `bind_node_id` is set to in production.
fn sovereign_identity() -> [u8; 32] {
    [0x02u8; 32]
}

/// A server whose two names DIFFER, which is the only shape these guards can
/// see anything in: on a node with no sovereign document `bind_node_id` and
/// `node_id` are the same value, so a test built on `make_server` would pass
/// whichever id the handler picked.
fn make_sovereign_server(
    sock: PathBuf,
) -> (IpcServer, watch::Sender<bool>, Arc<AppEndpointRegistry>) {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let registry = Arc::new(AppEndpointRegistry::new());
    let server = IpcServer::new(
        IpcEndpoint::Unix(sock),
        shutdown_rx,
        Arc::clone(&registry),
        node_id(),
    )
    .with_bind_node_id(sovereign_identity());
    (server, shutdown_tx, registry)
}

async fn bind_and_read_app_id(
    client: &mut UnixStream,
    flags: u16,
    endpoint_id: u32,
) -> Result<[u8; 32], AppBindErrPayload> {
    let bind = AppBindPayload {
        endpoint_id,
        flags,
        namespace: b"veil.chat".to_vec(),
        name: b"main".to_vec(),
    };
    send_ipc_frame(client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (hdr, body) = recv_ipc_frame(client).await;
    if hdr.msg_type == LocalAppMsg::AppBindOk as u16 {
        Ok(AppBindOkPayload::decode(&body).unwrap().app_id)
    } else {
        Err(AppBindErrPayload::decode(&body).unwrap())
    }
}

/// DEVICE_SCOPED derives the endpoint address from the DEVICE, and the
/// ordinary named bind on the very same server still derives it from the
/// identity.
///
/// The control is the point: without it this passes for a handler that ignores
/// `bind_node_id` altogether and derives everything from the device, which
/// would silently move the address every contact already holds.
#[tokio::test]
async fn device_scoped_bind_answers_to_the_device_and_named_still_to_the_identity() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_sovereign_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let device_app_id = bind_and_read_app_id(
        &mut client,
        veil_proto::ipc::ipc_bind_flags::DEVICE_SCOPED,
        1,
    )
    .await
    .expect("device-scoped bind refused");
    let identity_app_id = bind_and_read_app_id(&mut client, 0, 2)
        .await
        .expect("named bind refused");

    assert_eq!(
        device_app_id,
        veil_app::address::app_id(&node_id(), "veil.chat", "main"),
        "DEVICE_SCOPED must derive from the device id — a sibling can address \
         nothing else, because an identity is shared by every device of one person",
    );
    assert_eq!(
        identity_app_id,
        veil_app::address::app_id(&sovereign_identity(), "veil.chat", "main"),
        "CONTROL: the ordinary named bind must still answer to the identity — \
         this flag is additive and must not move the address contacts hold",
    );
    assert_ne!(
        device_app_id, identity_app_id,
        "the two inboxes must be distinct or the flag bought nothing",
    );

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

/// CAPABILITY derives from no node id at all, so "which of my two names" has no
/// answer. Refused rather than quietly handed the capability address.
#[tokio::test]
async fn device_scoped_with_capability_is_refused() {
    let sock = temp_socket_path();
    let (mut server, shutdown_tx, _) = make_sovereign_server(sock.clone());
    let sh = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut client = connect_and_hello(&sock).await;
    let err = bind_and_read_app_id(
        &mut client,
        veil_proto::ipc::ipc_bind_flags::DEVICE_SCOPED
            | veil_proto::ipc::ipc_bind_flags::CAPABILITY,
        1,
    )
    .await
    .expect_err("a device-scoped capability alias is not a thing this node can produce");
    assert_eq!(err.error_code, ipc_bind_err::INVALID_REQUEST);

    drop(client);
    let _ = shutdown_tx.send(true);
    let _ = sh.await;
}

// ── the device a direct frame came from reaches the client ─────────────────
//
// `origin_device` on `AppMessage::Deliver` is useless if the one place that
// turns it into the client's frame drops it — which is exactly what that
// place did with `sender_device_id`, by design. This one must ride.
#[tokio::test]
async fn a_delivery_names_its_origin_device_to_the_client() {
    let (delivery_tx, mut delivery_rx) = mpsc::channel::<veil_bufpool::PooledShared>(4);
    let (app_tx, app_rx) = mpsc::channel::<AppMessage>(4);
    let fwd = tokio::spawn(async move {
        forward_endpoint(
            app_rx,
            delivery_tx,
            node_id(),
            [0u8; 32],
            0,
            None,
            std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            SharedAcceptorRoutes::default(),
            None,
        )
        .await;
    });
    for device in [Some([0xD7u8; 32]), None] {
        app_tx
            .send(AppMessage::Deliver {
                src_node_id: [0x1D; 32],
                provenance: veil_proto::SenderProvenance::SessionPeer,
                sender_device_id: None,
                origin_device: device,
                src_app_id: [0u8; 32],
                app_id: [0u8; 32],
                endpoint_id: 1,
                data: veil_bufpool::pooled_shared_from_vec(b"x".to_vec()),
                reply_id: 0,
            })
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(2), delivery_rx.recv())
            .await
            .expect("forwarded")
            .expect("frame");
        let body = &frame.as_ref()[veil_proto::header::HEADER_SIZE..];
        let got = veil_proto::AppDeliverPayload::decode(body).expect("decode");
        assert_eq!(got.origin_device, device);
        assert_eq!(got.src_node_id, [0x1D; 32]);
    }
    drop(app_tx);
    let _ = tokio::time::timeout(Duration::from_millis(100), fwd).await;
}

/// An actual local IPC connection must keep serving control commands while a
/// remote file waits for reliable source admission. The broadcaster gate models
/// that production await; this is not a QUIC/network quality test.
#[tokio::test]
async fn remote_file_backpressure_does_not_hold_shared_ipc_loop() {
    struct Blocked {
        entered: std::sync::atomic::AtomicUsize,
        permits: tokio::sync::Semaphore,
        frames: Mutex<Vec<Vec<u8>>>,
    }
    impl FrameBroadcaster for Blocked {
        fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
            true
        }
        fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            vec![[0xee; 32]]
        }
        fn send_reliable_to<'a>(
            &'a self,
            _: &'a [u8; 32],
            bytes: Vec<u8>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
            Box::pin(async move {
                self.entered
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.permits.acquire().await.unwrap().forget();
                self.frames.lock().unwrap().push(bytes);
                true
            })
        }
    }
    let sock = temp_socket_path();
    let (server, shutdown, registry) = make_server(sock.clone());
    let blocked = Arc::new(Blocked {
        entered: std::sync::atomic::AtomicUsize::new(0),
        permits: tokio::sync::Semaphore::new(1),
        frames: Mutex::new(Vec::new()),
    });
    let mut server = server.with_session_tx_registry(blocked.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut client = UnixStream::connect(&sock).await.unwrap();
    send_ipc_frame(
        &mut client,
        LocalAppMsg::AppHello as u16,
        &AppIpcHelloPayload {
            version: IPC_PROTOCOL_VERSION,
            flags: 1,
        }
        .encode(),
    )
    .await;
    let (hello_header, _) = recv_ipc_frame(&mut client).await;
    assert_eq!(hello_header.msg_type, LocalAppMsg::AppHelloOk as u16);
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"blocked-file".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app = AppBindOkPayload::decode(&body).unwrap().app_id;
    assert!(registry.route_stream_open(
        app,
        9,
        41,
        [0xee; 32],
        veil_proto::SenderProvenance::Claimed,
        STREAM_INITIAL_WINDOW
    ));
    let (header, open) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::StreamOpenInbound as u16);
    let stream_id = veil_proto::StreamOpenInboundPayload::decode(&open)
        .unwrap()
        .stream_id;
    // Commit one segment, then block in the middle of a single large write.
    let first: Vec<u8> = (0..6000).map(|n| (n % 251) as u8).collect();
    for data in [first.clone(), b"second".to_vec()] {
        send_ipc_frame(
            &mut client,
            LocalAppMsg::StreamData as u16,
            &StreamDataPayload { stream_id, data }.encode(),
        )
        .await;
    }
    tokio::time::timeout(Duration::from_secs(1), async {
        while blocked.entered.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    send_ipc_frame(&mut client, LocalAppMsg::GetNodeIdentity as u16, &[]).await;
    let fast = tokio::time::timeout(Duration::from_millis(250), recv_ipc_frame(&mut client)).await;
    // Always release the blocked operation and close the server, also on the
    // negative baseline, so the regression reports instead of stranding tasks.
    blocked.permits.add_permits(3);
    send_ipc_frame(
        &mut client,
        LocalAppMsg::StreamClose as u16,
        &StreamClosePayload { stream_id }.encode(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if blocked.frames.lock().unwrap().len() == 4 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(client);
    let _ = shutdown.send(true);
    task.await.unwrap().unwrap();
    let (header, _) = fast.expect("file source admission held the shared IPC loop");
    assert_eq!(header.msg_type, LocalAppMsg::NodeIdentity as u16);
    let frames = blocked.frames.lock().unwrap();
    let headers: Vec<_> = frames
        .iter()
        .map(|f| codec::decode_header(f).unwrap())
        .collect();
    assert_eq!(
        headers.iter().map(|h| h.msg_type).collect::<Vec<_>>(),
        vec![
            veil_proto::AppMsg::AppData as u16,
            veil_proto::AppMsg::AppData as u16,
            veil_proto::AppMsg::AppData as u16,
            veil_proto::AppMsg::AppClose as u16
        ]
    );
    let reconstructed: Vec<u8> = frames[..2]
        .iter()
        .flat_map(|frame| {
            assert!(frame.len() + 16 <= 4096);
            veil_proto::AppDataPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                .unwrap()
                .data
        })
        .collect();
    assert_eq!(
        reconstructed, first,
        "partial admission duplicated or lost bytes"
    );
    assert_eq!(
        veil_proto::AppDataPayload::decode(&frames[2][veil_proto::HEADER_SIZE..])
            .unwrap()
            .data,
        b"second"
    );
}

/// One stalled source session cannot hold another stream's IPC write credit.
#[tokio::test]
async fn blocked_remote_stream_keeps_independent_ipc_stream_credit_flowing() {
    struct Source {
        entered: tokio::sync::Notify,
        admitted: tokio::sync::mpsc::UnboundedSender<([u8; 32], Vec<u8>)>,
    }
    impl FrameBroadcaster for Source {
        fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
            true
        }
        fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            vec![[0xee; 32], [0xdd; 32]]
        }
        fn send_reliable_to<'a>(
            &'a self,
            peer: &'a [u8; 32],
            bytes: Vec<u8>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
            Box::pin(async move {
                if peer == &[0xee; 32] {
                    self.entered.notify_one();
                    return std::future::pending().await;
                }
                self.admitted.send((*peer, bytes)).is_ok()
            })
        }
    }
    let sock = temp_socket_path();
    let (server, shutdown, registry) = make_server(sock.clone());
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let source = Arc::new(Source {
        entered: tokio::sync::Notify::new(),
        admitted: tx,
    });
    let mut server = server.with_session_tx_registry(source.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut client = connect_with_flags(&sock, veil_proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT).await;
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"independent-streams".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app = AppBindOkPayload::decode(&body).unwrap().app_id;
    let mut ids = Vec::new();
    for (wire, peer) in [(41, [0xee; 32]), (41, [0xdd; 32])] {
        assert!(registry.route_stream_open(
            app,
            9,
            wire,
            peer,
            veil_proto::SenderProvenance::SessionPeer,
            STREAM_INITIAL_WINDOW
        ));
        let (header, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(header.msg_type, LocalAppMsg::StreamOpenInbound as u16);
        ids.push(
            veil_proto::StreamOpenInboundPayload::decode(&body)
                .unwrap()
                .stream_id,
        );
    }
    assert_ne!(ids[0], ids[1]);
    assert!(registry.route_stream_data(app, 9, 41, [0xee; 32], b"from first".to_vec()));
    assert!(registry.route_stream_data(app, 9, 41, [0xdd; 32], b"from second".to_vec()));
    for (id, data) in ids
        .iter()
        .copied()
        .zip([b"from first".as_slice(), b"from second"])
    {
        let (header, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(header.msg_type, LocalAppMsg::StreamData as u16);
        let segment = StreamDataPayload::decode(&body).unwrap();
        assert_eq!(segment.stream_id, id);
        assert_eq!(segment.data, data);
    }
    send_ipc_frame(
        &mut client,
        LocalAppMsg::StreamData as u16,
        &StreamDataPayload {
            stream_id: ids[0],
            data: b"blocked".to_vec(),
        }
        .encode(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), source.entered.notified())
        .await
        .unwrap();
    send_ipc_frame(
        &mut client,
        LocalAppMsg::StreamData as u16,
        &StreamDataPayload {
            stream_id: ids[1],
            data: b"independent".to_vec(),
        }
        .encode(),
    )
    .await;
    let independent = tokio::time::timeout(Duration::from_millis(250), async {
        let accepted = rx.recv().await.unwrap();
        let credit = recv_ipc_frame(&mut client).await;
        (accepted, credit)
    })
    .await;
    assert!(registry.route_stream_close(app, 9, 41, [0xee; 32]));
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::StreamClose as u16);
    assert_eq!(StreamClosePayload::decode(&body).unwrap().stream_id, ids[0]);
    assert!(registry.route_stream_data(app, 9, 41, [0xdd; 32], b"still live".to_vec()));
    let (header, body) = recv_ipc_frame(&mut client).await;
    assert_eq!(header.msg_type, LocalAppMsg::StreamData as u16);
    assert_eq!(StreamDataPayload::decode(&body).unwrap().stream_id, ids[1]);
    drop(client);
    let _ = shutdown.send(true);
    task.await.unwrap().unwrap();
    let ((peer, bytes), (header, body)) =
        independent.expect("blocked stream held another IPC stream's credit");
    assert_eq!(peer, [0xdd; 32]);
    let wire_header = codec::decode_header(&bytes).unwrap();
    assert_eq!(wire_header.stream_id, 41);
    assert_eq!(wire_header.priority(), veil_proto::priority::INTERACTIVE);
    assert_eq!(wire_header.msg_type, veil_proto::AppMsg::AppData as u16);
    assert_eq!(
        veil_proto::AppDataPayload::decode(&bytes[veil_proto::HEADER_SIZE..])
            .unwrap()
            .data,
        b"independent"
    );
    assert_eq!(header.msg_type, LocalAppMsg::StreamWindow as u16);
    let credit = StreamWindowPayload::decode(&body).unwrap();
    assert_eq!(credit.stream_id, ids[1]);
    assert_eq!(
        credit.increment,
        11 + veil_proto::ipc::IPC_STREAM_WRITE_OVERHEAD
    );
}

/// A producer exceeding its negotiated local credit must lose only its file;
/// dropping the in-flight reliable await releases admission resources at once.
#[tokio::test]
async fn remote_stream_credit_violation_cancels_file_without_closing_ipc() {
    struct Gate {
        entered: tokio::sync::Notify,
        dropped: Arc<AtomicUsize>,
    }
    impl FrameBroadcaster for Gate {
        fn send_to(&self, _: &[u8; 32], _: u8, _: Vec<u8>) -> bool {
            true
        }
        fn send_to_all_with_priority(&self, _: u8, _: Arc<[u8]>) {}
        fn active_node_ids(&self) -> Vec<[u8; 32]> {
            vec![[0xee; 32]]
        }
        fn send_reliable_to<'a>(
            &'a self,
            _: &'a [u8; 32],
            _: Vec<u8>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
            struct DropWatch(Arc<AtomicUsize>);
            impl Drop for DropWatch {
                fn drop(&mut self) {
                    self.0.fetch_add(1, Ordering::SeqCst);
                }
            }
            Box::pin(async move {
                let _guard = DropWatch(self.dropped.clone());
                self.entered.notify_one();
                std::future::pending().await
            })
        }
    }
    let sock = temp_socket_path();
    let (server, shutdown, registry) = make_server(sock.clone());
    let gate = Arc::new(Gate {
        entered: tokio::sync::Notify::new(),
        dropped: Arc::new(AtomicUsize::new(0)),
    });
    let mut server = server.with_session_tx_registry(gate.clone());
    let task = tokio::spawn(async move { server.run().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mut client = connect_with_flags(&sock, veil_proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT).await;
    let bind = AppBindPayload {
        endpoint_id: 9,
        flags: 0,
        namespace: b"credit-limit".to_vec(),
        name: b"svc".to_vec(),
    };
    send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
    let (_, body) = recv_ipc_frame(&mut client).await;
    let app = AppBindOkPayload::decode(&body).unwrap().app_id;
    assert!(registry.route_stream_open(
        app,
        9,
        41,
        [0xee; 32],
        veil_proto::SenderProvenance::SessionPeer,
        STREAM_INITIAL_WINDOW
    ));
    let (_, open) = recv_ipc_frame(&mut client).await;
    let stream_id = veil_proto::StreamOpenInboundPayload::decode(&open)
        .unwrap()
        .stream_id;
    let chunk = StreamDataPayload {
        stream_id,
        data: vec![1; 2048],
    };
    send_ipc_frame(&mut client, LocalAppMsg::StreamData as u16, &chunk.encode()).await;
    tokio::time::timeout(Duration::from_secs(1), gate.entered.notified())
        .await
        .unwrap();
    // Another IPC client guessing the id cannot spend this credit or cancel
    // this file. Its control RPC proves the malicious frame was consumed.
    let mut stranger =
        connect_with_flags(&sock, veil_proto::ipc::IPC_CAP_STREAM_WRITE_CREDIT).await;
    send_ipc_frame(
        &mut stranger,
        LocalAppMsg::StreamClose as u16,
        &StreamClosePayload { stream_id }.encode(),
    )
    .await;
    send_ipc_frame(
        &mut stranger,
        LocalAppMsg::StreamData as u16,
        &chunk.encode(),
    )
    .await;
    send_ipc_frame(&mut stranger, LocalAppMsg::GetNodeIdentity as u16, &[]).await;
    assert_eq!(
        recv_ipc_frame(&mut stranger).await.0.msg_type,
        LocalAppMsg::NodeIdentity as u16
    );
    assert_eq!(
        gate.dropped.load(Ordering::SeqCst),
        0,
        "foreign client cancelled another file"
    );
    for _ in 0..3 {
        send_ipc_frame(&mut client, LocalAppMsg::StreamData as u16, &chunk.encode()).await;
    }
    let (header, body) =
        tokio::time::timeout(Duration::from_millis(250), recv_ipc_frame(&mut client))
            .await
            .unwrap();
    assert_eq!(header.msg_type, LocalAppMsg::StreamClose as u16);
    assert_eq!(
        StreamClosePayload::decode(&body).unwrap().stream_id,
        stream_id
    );
    assert_eq!(
        gate.dropped.load(Ordering::SeqCst),
        1,
        "pending source admission not cancelled"
    );
    send_ipc_frame(&mut client, LocalAppMsg::GetNodeIdentity as u16, &[]).await;
    assert_eq!(
        recv_ipc_frame(&mut client).await.0.msg_type,
        LocalAppMsg::NodeIdentity as u16
    );
    // Disconnect has the same cancellation guarantee for another open file.
    assert!(registry.route_stream_open(
        app,
        9,
        42,
        [0xee; 32],
        veil_proto::SenderProvenance::SessionPeer,
        STREAM_INITIAL_WINDOW
    ));
    let (_, open) = recv_ipc_frame(&mut client).await;
    let another_stream = veil_proto::StreamOpenInboundPayload::decode(&open)
        .unwrap()
        .stream_id;
    send_ipc_frame(
        &mut client,
        LocalAppMsg::StreamData as u16,
        &StreamDataPayload {
            stream_id: another_stream,
            data: vec![2; 2048],
        }
        .encode(),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(1), gate.entered.notified())
        .await
        .unwrap();
    drop(client);
    tokio::time::timeout(Duration::from_millis(250), async {
        while gate.dropped.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    drop(stranger);
    let _ = shutdown.send(true);
    task.await.unwrap().unwrap();
}

/// Authorization uses the session proof; accepted stream replies retain the
/// physical opener route. An untrusted identity hint cannot rename an opener.
#[tokio::test]
async fn stream_identity_authorization_preserves_device_return_route() {
    use veil_proto::{SenderProvenance, StreamDataPayload, StreamOpenInboundPayload};
    let physical = [0xEE; 32];
    let identity = [0xDD; 32];
    for provenance in [SenderProvenance::SessionPeer, SenderProvenance::Claimed] {
        let sock = temp_socket_path();
        let (server, shutdown, registry) = make_server(sock.clone());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut server = server.with_session_tx_registry(Arc::new(CapturingPeerBroadcaster {
            peer_id: physical,
            tx,
        }));
        let task = tokio::spawn(async move { server.run().await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut client = connect_and_hello(&sock).await;
        let bind = AppBindPayload {
            endpoint_id: 9,
            flags: 0,
            namespace: b"identity-stream".to_vec(),
            name: b"svc".to_vec(),
        };
        send_ipc_frame(&mut client, LocalAppMsg::AppBind as u16, &bind.encode()).await;
        let (_, body) = recv_ipc_frame(&mut client).await;
        let app = AppBindOkPayload::decode(&body).unwrap().app_id;
        let wire_streams = veil_app::AppStreamTable::new();
        let lease = wire_streams
            .open_for_endpoint(physical, 41, app, 9)
            .unwrap();
        assert!(registry.route_stream_open_with_lease(
            app,
            9,
            41,
            physical,
            identity,
            provenance,
            STREAM_INITIAL_WINDOW,
            Some(lease),
        ));
        let (header, body) = recv_ipc_frame(&mut client).await;
        assert_eq!(header.msg_type, LocalAppMsg::StreamOpenInbound as u16);
        let inbound = StreamOpenInboundPayload::decode(&body).unwrap();
        assert_eq!(
            inbound.src_node_id,
            if provenance.is_authenticated() {
                identity
            } else {
                physical
            }
        );
        send_ipc_frame(
            &mut client,
            LocalAppMsg::StreamData as u16,
            &StreamDataPayload {
                stream_id: inbound.stream_id,
                data: b"reply".to_vec(),
            }
            .encode(),
        )
        .await;
        let captured = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await;
        send_ipc_frame(
            &mut client,
            LocalAppMsg::StreamClose as u16,
            &veil_proto::StreamClosePayload {
                stream_id: inbound.stream_id,
            }
            .encode(),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while wire_streams.is_open(&physical, 41) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("local close must release the dispatcher's slot without a peer close");
        assert!(wire_streams.open_for_endpoint(physical, 41, app, 9).is_ok());
        drop(client);
        let _ = shutdown.send(true);
        task.await.unwrap().unwrap();
        let (_, frame) = captured
            .expect("reply was sent to identity instead of physical opener")
            .unwrap();
        let header = codec::decode_header(&frame).unwrap();
        assert_eq!(header.msg_type, veil_proto::AppMsg::AppData as u16);
        assert_eq!(
            veil_proto::AppDataPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                .unwrap()
                .data,
            b"reply"
        );
    }
}
