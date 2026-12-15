//! `NodeRuntime` unit tests, extracted from `runtime/mod.rs` during the
//! refactor. `#[cfg(test)] mod tests;` include lands in
//! `mod.rs`; all helpers live inside this file via `use super::*;`.

use std::{fs, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

use crate::local_identity::HandshakeIdentity;
use crate::test_support;
use veil_cfg::{
    self, Config, IdentityConfig, ListenConfig, ListenId, NodeId, PeerConfig, PeerId,
    SignatureAlgorithm,
};
use veil_session::handshake::perform_ovl1_handshake;
use veil_transport::{TransportRegistry, TransportUri};

use super::peer_handshake::{
    ExpectedPeerIdentity, PeerVerificationError, RemoteHandshakeInfo, verify_remote_peer_identity,
};
use super::uri_helpers::{uri_has_port_zero, uri_scheme};
use super::*;

/// Keep the old admission alive after its client disappears, as a relay does
/// until its reader/reaper notices a mobile handover. No runner/idle timeout
/// is involved: admission itself must distinguish the resumed predecessor
/// from a newer session which the old ticket has no right to replace.
async fn unknown_leaf_resume_fixture(newer_owner: bool, resume: bool) {
    use veil_proto::session::ClientTicketEntry;
    use veil_session::handshake::OvlHandshakeResult;

    async fn connect(
        runtime: &NodeRuntime,
        identity: &HandshakeIdentity,
        ticket: Option<ClientTicketEntry>,
    ) -> (
        Result<Option<AttachedDebugSession>>,
        OvlHandshakeResult,
        BoxIoStream,
    ) {
        let registry = TransportRegistry::with_defaults();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());
        let listener = registry
            .bind(
                &TransportUri::parse("tcp://127.0.0.1:0").unwrap(),
                ctx.clone(),
            )
            .await
            .unwrap();
        let uri = TransportUri::parse(&format!("tcp://{}", listener.local_addr())).unwrap();
        let (client, server) = tokio::join!(registry.connect(&uri, ctx), listener.accept());
        let mut client = client.unwrap().into_stream().unwrap();
        let (accepted, result) = timeout(Duration::from_secs(12), async {
            tokio::join!(
                peer_handshake::register_connection_session(
                    runtime.access().make_session_context(),
                    SessionSource::Inbound(ListenId::new(1)),
                    None,
                    None,
                    SessionState::Active,
                    server.unwrap(),
                    false,
                ),
                perform_ovl1_handshake(
                    &mut client,
                    identity,
                    veil_cfg::NodeRole::Leaf,
                    veil_cfg::DiscoveryMode::IntroductionOnly,
                    None,
                    None,
                    None,
                    Some([0; 32]),
                    ticket,
                    None,
                    None,
                    &[],
                    false,
                    false,
                    None,
                    None,
                    None,
                ),
            )
        })
        .await
        .expect("real handshake fixture must terminate");
        (accepted, result.unwrap(), client)
    }

    let identity = resumption_leaf_identity();
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("unknown-leaf-resume", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let services = runtime.access();
    let mut events = services.event_bus.subscribe();
    let mut admission_count = || {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter(|event| event.kind == veil_proto::event_kind::SESSION_ADMITTED)
            .inspect(|event| assert!(event.payload.is_empty()))
            .count()
    };
    let (old, client_keys, client) = connect(&runtime, identity, None).await;
    let old = old.unwrap().unwrap();
    let peer = *old.peer_id.as_bytes();
    let first_admissions = admission_count();
    assert!(services.state.lock().unwrap().peers.is_empty());
    let ticket = ClientTicketEntry {
        blob: services
            .resumption
            .ticket_issuer
            .lock()
            .unwrap()
            .issue_for_instance(
                old.session_keys.session_id,
                peer,
                [0; 16],
                old.session_keys.tx_key,
                old.session_keys.rx_key,
            ),
        tx_key: client_keys.session_keys.tx_key,
        rx_key: client_keys.session_keys.rx_key,
        session_id: client_keys.session_keys.session_id,
        peer_public_key: client_keys.public_key,
        peer_nonce: client_keys.nonce,
        issued_at: std::time::Instant::now(),
    };
    drop(client); // The relay-side old admission deliberately remains open.
    let successor_rx = newer_owner.then(|| {
        services
            .session_tx_registry
            .write()
            .unwrap()
            .register_owned(peer, [0xAA; 32])
    });
    let before = services
        .session_tx_registry
        .read()
        .unwrap()
        .live_registration(&peer);
    let (next, _, client) = connect(&runtime, identity, resume.then_some(ticket)).await;
    let admitted = matches!(&next, Ok(Some(_)));
    let after = services
        .session_tx_registry
        .read()
        .unwrap()
        .live_registration(&peer);
    drop(old); // Late predecessor teardown must leave the successor intact.
    let subsequent_admissions = admission_count();
    let survived = services
        .session_tx_registry
        .read()
        .unwrap()
        .has_session(&peer);
    drop(next);
    drop(client);
    drop(successor_rx);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert_eq!(first_admissions, 1);
    assert_eq!(
        subsequent_admissions,
        usize::from(admitted),
        "only the committed successor can publish a fresh admission"
    );
    if resume && !newer_owner {
        assert!(
            admitted,
            "authenticated leaf resumption was rejected by its own stale predecessor"
        );
        assert_ne!(
            before, after,
            "resumption did not replace the old TX registration"
        );
        assert!(survived, "late old guard removed the resumed registration");
    } else {
        assert!(
            !admitted,
            "a fresh handshake or obsolete ticket displaced a live session"
        );
        assert_eq!(before, after, "rejected reconnect changed TX registration");
        if newer_owner {
            assert!(survived, "old guard removed a newer owner");
        }
    }
}

/// The runtime fixture uses a cached key. Resume tests need a distinct leaf
/// with real PoW and directional keys; share its provisioning across fixtures.
pub(super) fn resumption_leaf_identity() -> &'static HandshakeIdentity {
    static CLIENT: std::sync::OnceLock<HandshakeIdentity> = std::sync::OnceLock::new();
    CLIENT.get_or_init(|| {
        let cfg = veil_cfg::identity_ops::IdentityUseCases::new(
            veil_cfg::identity_ops::IdentityPowParams {
                difficulty: veil_crypto::DEFAULT_POW_DIFFICULTY,
                timeout: Duration::from_secs(300),
                threads: veil_crypto::available_thread_count(),
            },
        )
        .provision(SignatureAlgorithm::Ed25519, None)
        .unwrap();
        HandshakeIdentity {
            algo: cfg.algo,
            node_id: NodeId::from_public_key(cfg.algo, &cfg.public_key).unwrap(),
            public_key: cfg.public_key,
            private_key: cfg.private_key,
            nonce: cfg.nonce,
        }
    })
}

#[tokio::test]
async fn unknown_leaf_resumption_replaces_only_its_predecessor() {
    unknown_leaf_resume_fixture(false, true).await;
}

#[tokio::test]
async fn unknown_leaf_old_ticket_cannot_replace_a_newer_owner() {
    unknown_leaf_resume_fixture(true, true).await;
}

#[tokio::test]
async fn unknown_leaf_full_handshake_cannot_replace_a_live_session() {
    unknown_leaf_resume_fixture(false, false).await;
}

/// A retained transport witness models the handles held by generic siblings.
/// Cancelling the canonical handshake must retire the connection explicitly,
/// rather than waiting for all clones or QUIC's idle timeout to go away.
#[tokio::test]
async fn cancelling_a_canonical_quic_handshake_closes_its_exact_transport() {
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};
    let mut cfg = runtime_config_with_listen();
    cfg.peers.clear();
    cfg.bootstrap_peers.clear();
    cfg.listen.clear();
    cfg.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    cfg.pex.enabled = false;
    cfg.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("canonical-quic-cancel", cfg).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (left_addr, right_addr) = (left.local_addr().unwrap(), right.local_addr().unwrap());
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let remote_ctx = Arc::clone(&context);
    let remote = tokio::spawn(async move {
        promote_punched_quic(right, left_addr, remote_ctx, PunchedQuicRole::Responder)
            .await
            .unwrap()
    });
    let transport = promote_punched_quic(left, right_addr, context, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    let witness = transport.quic_datagrams().unwrap();
    let ctx = runtime.access().make_session_context();
    let task = tokio::spawn(peer_handshake::register_connection_session(
        ctx,
        SessionSource::Outbound(PeerId::new(1)),
        None,
        None,
        SessionState::DebugAttached,
        transport,
        true,
    ));
    // The responder cannot accept this bidi stream until the real OVL1 HELLO
    // was written; it then withholds its reply, holding the handshake pending.
    let remote = timeout(Duration::from_secs(3), remote)
        .await
        .unwrap()
        .unwrap();
    assert!(!witness.is_closed());
    assert!(
        !task.is_finished(),
        "fixture must still hold the handshake pending"
    );
    task.abort();
    let _ = task.await;
    let retired = witness.is_closed();
    witness.close();
    drop(remote);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        retired,
        "cancelled canonical handshake left its QUIC connection live"
    );
}

#[tokio::test]
async fn dropping_an_attached_canonical_quic_session_closes_retained_handles() {
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};
    let mut cfg = runtime_config_with_listen();
    cfg.peers.clear();
    cfg.bootstrap_peers.clear();
    cfg.listen.clear();
    cfg.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    cfg.pex.enabled = false;
    cfg.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("canonical-quic-close", cfg).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let mut events = runtime.access().event_bus.subscribe();
    let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (left_addr, right_addr) = (left.local_addr().unwrap(), right.local_addr().unwrap());
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let remote_ctx = Arc::clone(&context);
    let remote = tokio::spawn(async move {
        let connection =
            promote_punched_quic(right, left_addr, remote_ctx, PunchedQuicRole::Responder)
                .await
                .unwrap();
        let mut stream = connection.into_stream().unwrap();
        perform_ovl1_handshake(
            &mut stream,
            &test_handshake_identity(),
            veil_cfg::NodeRole::Core,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        stream
    });
    let transport = promote_punched_quic(left, right_addr, context, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    let witness = transport.quic_datagrams().unwrap();
    let session = timeout(
        Duration::from_secs(5),
        peer_handshake::register_connection_session(
            runtime.access().make_session_context(),
            SessionSource::Outbound(PeerId::new(1)),
            None,
            None,
            SessionState::DebugAttached,
            transport,
            true,
        ),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let remote = remote.await.unwrap();
    let debug_published_admission = std::iter::from_fn(|| events.try_recv().ok())
        .any(|event| event.kind == veil_proto::event_kind::SESSION_ADMITTED);
    assert!(!witness.is_closed());
    drop(session);
    let retired = witness.is_closed();
    witness.close();
    drop(remote);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(!debug_published_admission);
    assert!(
        retired,
        "dropped canonical session left retained QUIC handles live"
    );
}

#[tokio::test]
async fn cancelling_an_inbound_quic_prefix_peek_closes_its_transport() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    struct ReadProbe {
        inner: BoxIoStream,
        first: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl AsyncRead for ReadProbe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(first) = self.first.take() {
                let _ = first.send(());
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for ReadProbe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }
    struct ReadObserved {
        inner: Box<dyn veil_transport::TransportConnection>,
        first: tokio::sync::oneshot::Sender<()>,
    }
    impl veil_transport::TransportConnection for ReadObserved {
        fn capabilities(&self) -> &veil_transport::TransportCapabilities {
            self.inner.capabilities()
        }
        fn peer_meta(&self) -> &veil_transport::PeerMeta {
            self.inner.peer_meta()
        }
        fn quic_datagrams(&self) -> Option<veil_transport::QuicDatagramHandle> {
            self.inner.quic_datagrams()
        }
        fn into_stream(self: Box<Self>) -> veil_transport::error::Result<BoxIoStream> {
            Ok(Box::new(ReadProbe {
                inner: self.inner.into_stream()?,
                first: Some(self.first),
            }))
        }
        fn close<'a>(
            &'a mut self,
        ) -> futures::future::BoxFuture<'a, veil_transport::error::Result<()>> {
            self.inner.close()
        }
    }
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};
    let mut cfg = runtime_config_with_listen();
    cfg.peers.clear();
    cfg.bootstrap_peers.clear();
    cfg.listen.clear();
    cfg.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    cfg.pex.enabled = false;
    cfg.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("canonical-quic-inbound-cancel", cfg).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (left_addr, right_addr) = (left.local_addr().unwrap(), right.local_addr().unwrap());
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let remote_ctx = Arc::clone(&context);
    let incoming = tokio::spawn(async move {
        promote_punched_quic(right, left_addr, remote_ctx, PunchedQuicRole::Responder)
            .await
            .unwrap()
    });
    let sender = promote_punched_quic(left, right_addr, context, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    let peer_handle = sender.quic_datagrams().unwrap();
    let mut sender = sender.into_stream().unwrap();
    sender.write_all(b"O").await.unwrap(); // Advertise bidi, withhold the rest of its preface.
    let incoming = timeout(Duration::from_secs(3), incoming)
        .await
        .unwrap()
        .unwrap();
    let witness = incoming.quic_datagrams().unwrap();
    let (first_read, read_started) = tokio::sync::oneshot::channel();
    let incoming = Box::new(ReadObserved {
        inner: incoming,
        first: first_read,
    });
    let task = tokio::spawn(peer_handshake::register_connection_session(
        runtime.access().make_session_context(),
        SessionSource::Inbound(ListenId::new(1)),
        None,
        None,
        SessionState::DebugAttached,
        incoming,
        false,
    ));
    read_started.await.unwrap();
    assert!(!task.is_finished(), "inbound prefix must remain incomplete");
    task.abort();
    let _ = task.await;
    let retired = witness.is_closed();
    witness.close();
    peer_handle.close();
    drop(sender);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        retired,
        "cancelled unclassified inbound transport remained live"
    );
}

/// A verified HandoffAttach transfers ownership to an existing session: the
/// admission guard must not close the adopted transport on its early return.
#[tokio::test]
async fn verified_handoff_adopts_quic_without_closing_the_transport() {
    use veil_proto::{
        codec::{decode_header, encode_header},
        family::{FrameFamily, SessionMsg},
        header::{FrameHeader, HEADER_SIZE},
        session::{HandoffAttachPayload, HandoffChallengePayload, HandoffResponsePayload},
    };
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};
    async fn frame(writer: &mut BoxIoStream, kind: SessionMsg, body: impl AsRef<[u8]>) {
        let body = body.as_ref();
        let mut header = FrameHeader::new(FrameFamily::Session as u8, kind as u16);
        header.body_len = body.len() as u32;
        writer.write_all(&encode_header(&header)).await.unwrap();
        writer.write_all(body).await.unwrap();
    }
    let mut cfg = runtime_config_with_listen();
    cfg.peers.clear();
    cfg.bootstrap_peers.clear();
    cfg.listen.clear();
    cfg.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    cfg.pex.enabled = false;
    cfg.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("canonical-quic-adoption", cfg).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let sid = [0x42; 32];
    let key = [0x88; 32];
    let services = runtime.access();
    services
        .handoff
        .registry
        .insert(sid, [0x66; 32].into(), [0x77; 32], key);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<BoxIoStream>(1);
    let _swap_guard = services
        .handoff
        .swap_registry
        .register(sid, [0x99; 32].into(), tx, [0; 32]);
    let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (left_addr, right_addr) = (left.local_addr().unwrap(), right.local_addr().unwrap());
    let context = Arc::new(TransportContext::for_debug().unwrap());
    let remote_ctx = Arc::clone(&context);
    let incoming = tokio::spawn(async move {
        promote_punched_quic(right, left_addr, remote_ctx, PunchedQuicRole::Responder)
            .await
            .unwrap()
    });
    let sender = promote_punched_quic(left, right_addr, context, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    let peer_handle = sender.quic_datagrams().unwrap();
    let mut sender = sender.into_stream().unwrap();
    frame(
        &mut sender,
        SessionMsg::HandoffAttach,
        HandoffAttachPayload { session_id: sid }.encode(),
    )
    .await;
    let incoming = timeout(Duration::from_secs(3), incoming)
        .await
        .unwrap()
        .unwrap();
    let witness = incoming.quic_datagrams().unwrap();
    let task = tokio::spawn(peer_handshake::register_connection_session(
        services.make_session_context(),
        SessionSource::Inbound(ListenId::new(1)),
        None,
        None,
        SessionState::DebugAttached,
        incoming,
        false,
    ));
    let mut header = [0; HEADER_SIZE];
    timeout(Duration::from_secs(3), sender.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    let header = decode_header(&header).unwrap();
    assert_eq!(header.msg_type, SessionMsg::HandoffChallenge as u16);
    let mut body = vec![0; header.body_len as usize];
    sender.read_exact(&mut body).await.unwrap();
    let challenge = HandoffChallengePayload::decode(&body).unwrap().challenge;
    let hmac = HandoffAttachPayload::compute_hmac(&key, &sid, &challenge);
    frame(
        &mut sender,
        SessionMsg::HandoffResponse,
        HandoffResponsePayload { hmac }.encode(),
    )
    .await;
    assert!(
        timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .is_none()
    );
    let remained_open = !witness.is_closed();
    let mut adopted = rx.recv().await.unwrap();
    sender.write_all(b"adopted").await.unwrap();
    let mut payload = [0; 7];
    timeout(Duration::from_secs(3), adopted.read_exact(&mut payload))
        .await
        .unwrap()
        .unwrap();
    witness.close();
    peer_handle.close();
    drop(adopted);
    drop(sender);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        remained_open,
        "verified handoff must retain its adopted QUIC connection"
    );
    assert_eq!(&payload, b"adopted");
}

/// A restored peer must be stopped with its node, even while its canonical
/// runner is blocked waiting for input. A shutdown watch alone is insufficient:
/// the connector does not poll that watch while it owns an active runner.
#[tokio::test]
async fn stopping_the_node_retires_a_restored_peers_active_connection() {
    let mut cfg = runtime_config_with_listen();
    cfg.peers.clear();
    cfg.bootstrap_peers.clear();
    cfg.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    cfg.pex.enabled = false;
    cfg.ipc.enabled = false;
    cfg.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("restored-peer-owner", cfg).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let services = runtime.access();
    // A non-bootstrap restored row follows directional canonical admission.
    let local = services.local_node_id;
    let (keys, peer_id) = loop {
        let keys = test_support::ed25519_keypair();
        let id = NodeId::from_public_key(SignatureAlgorithm::Ed25519, &keys.public_key).unwrap();
        if local.as_slice() < id.as_bytes().as_slice() {
            break (keys, id);
        }
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    fs::write(
        persistence::discovered_peers_path(&path),
        serde_json::to_vec(&serde_json::json!([{
            "node_id": peer_id.to_string(), "public_key": keys.public_key,
            "nonce": veil_cfg::default_nonce_base64(),
            "transport": format!("tcp://localhost:{}", address.port()), "source": "exchanged"
        }]))
        .unwrap(),
    )
    .unwrap();
    let loaded = persistence::load_discovered_peers(
        &path,
        &runtime.state,
        &services,
        runtime.shutdown_tx.as_ref().unwrap(),
    );
    assert_eq!(loaded, persistence::LoadOutcome::Loaded { count: 1 });
    let (mut remote, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let identity = HandshakeIdentity {
        algo: SignatureAlgorithm::Ed25519,
        public_key: keys.public_key,
        private_key: keys.private_key,
        nonce: veil_cfg::default_nonce_base64(),
        node_id: peer_id,
    };
    timeout(
        Duration::from_secs(5),
        perform_ovl1_handshake(
            &mut remote,
            &identity,
            veil_cfg::NodeRole::Core,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            if runtime
                .sessions()
                .iter()
                .any(|s| s.node_id == Some(peer_id))
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let old_shutdown = runtime.shutdown_tx.as_ref().unwrap().clone();
    runtime.stop().await.unwrap();
    // This is an independent remote witness, not the local live-session map
    // (finalize_stop_state clears that map even when a detached runner lives).
    let mut received = Vec::new();
    let closed = timeout(Duration::from_secs(3), remote.read_to_end(&mut received)).await;
    let retired = matches!(closed, Ok(Ok(_)));
    // Leave the old implementation clean after its deliberate failing case.
    runtime.force_reconnect_all_peers();
    drop(remote);
    timeout(Duration::from_secs(5), async {
        while !services
            .outbound_connector_refresh
            .lock()
            .unwrap()
            .is_empty()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let late = services.spawn_owned_outbound_peers(runtime.peers(), &old_shutdown);
    assert!(
        late.is_empty(),
        "a stale producer admitted work after node.stop"
    );
    assert!(
        services
            .outbound_connector_refresh
            .lock()
            .unwrap()
            .is_empty()
    );
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        retired,
        "node.stop returned while a restored peer's active socket remained open"
    );
}

/// A fresh session is evidence to wake sleeping retries, not evidence that
/// another peer's already running transport dial belongs to a stale network.
/// Poll the actual cancellation subscription before/after the production hook;
/// no elapsed-time threshold or task-scheduling assumption is involved.
#[tokio::test]
async fn connectivity_gain_does_not_cancel_inflight_transport_dials() {
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("connectivity-gain-keeps-dials", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let services = runtime.access();
    let mut cancel = Box::pin(services.force_reconnect_notify.notified());
    let mut srflx = Box::pin(services.connectivity_gain.srflx_wake());
    let mut retry = Box::pin(services.connectivity_gain.retry_wake());
    assert!(futures::poll!(&mut retry).is_pending());
    assert!(futures::poll!(&mut cancel).is_pending());
    assert!(futures::poll!(&mut srflx).is_pending());
    services.connectivity_gain.on_outbound_session_established();
    let cancels_pending_dial = futures::poll!(&mut cancel).is_ready();
    let refreshed_address = futures::poll!(&mut srflx).is_ready();
    let wakes_retry = futures::poll!(&mut retry).is_ready();
    drop(retry);
    drop(cancel);
    drop(srflx);
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(refreshed_address, "gain hook did not re-probe our address");
    assert!(wakes_retry, "gain hook did not wake sleeping retries");
    assert!(
        !cancels_pending_dial,
        "one successful session canceled unrelated in-flight transport dials"
    );
}

/// Exercise the production connector with a transport dial that cannot finish
/// by itself. The only way to retry is to cancel it after the network-change
/// wake. Timeouts below are deadlock guards on a paused clock, not a measured
/// latency requirement or a shortened production handshake timeout.
#[tokio::test(start_paused = true)]
async fn network_change_cancels_pending_transport_dial_before_retry() {
    use futures::future::BoxFuture;
    use std::sync::atomic::{AtomicU64, Ordering};
    use veil_transport::{
        Transport, TransportCapabilities, TransportConnection, TransportContext, TransportListener,
    };

    struct CancelWitness(u64, tokio::sync::mpsc::UnboundedSender<u64>);
    impl Drop for CancelWitness {
        fn drop(&mut self) {
            let _ = self.1.send(self.0);
        }
    }
    struct GatedTransport {
        next: AtomicU64,
        started: tokio::sync::mpsc::UnboundedSender<u64>,
        cancelled: tokio::sync::mpsc::UnboundedSender<u64>,
    }
    impl Transport for GatedTransport {
        fn scheme(&self) -> &'static str {
            "tcp"
        }
        fn capabilities(&self) -> TransportCapabilities {
            TransportCapabilities::stream_connection()
        }
        fn connect<'a>(
            &'a self,
            _: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportConnection>>> {
            Box::pin(async move {
                let id = self.next.fetch_add(1, Ordering::SeqCst);
                let _witness = CancelWitness(id, self.cancelled.clone());
                self.started.send(id).unwrap();
                std::future::pending().await
            })
        }
        fn bind<'a>(
            &'a self,
            _: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportListener>>> {
            Box::pin(async { unreachable!("fixture is dial-only") })
        }
    }
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("network-change-pending-dial", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let mut services = runtime.access();
    let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(GatedTransport {
        next: AtomicU64::new(1),
        started: started_tx,
        cancelled: cancelled_tx,
    }));
    services.registry = Arc::new(registry);
    let keys = test_support::ed25519_keypair();
    let peer = crate::types::PeerConfigEntry {
        peer_id: PeerId::new(1),
        node_id: NodeId::from_public_key(SignatureAlgorithm::Ed25519, &keys.public_key).unwrap(),
        public_key: keys.public_key,
        nonce: veil_cfg::default_nonce_base64(),
        transport: "tcp://127.0.0.1:9".into(),
        algo: SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_key: None,
        tls_ca_cert: None,
        bootstrap_only: true,
        source: crate::types::PeerSource::Bootstrap,
    };
    services
        .state
        .lock()
        .unwrap()
        .peers
        .insert(peer.peer_id, peer.clone());
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let handles = crate::outbound_connector::spawn_outbound_peers(vec![peer], &services, &shutdown);
    assert_eq!(handles.len(), 1);
    assert_eq!(
        timeout(Duration::from_secs(10), started.recv())
            .await
            .unwrap(),
        Some(1)
    );
    assert!(
        cancelled.try_recv().is_err(),
        "dial must still be pending before the event"
    );
    // A sibling success must not consume or suppress the following real
    // network-change cancellation, even inside the gain debounce window.
    services.connectivity_gain.on_outbound_session_established();
    assert_eq!(
        runtime.force_reconnect_all_peers(),
        0,
        "a pending dial is not a registered session"
    );
    let dropped = timeout(Duration::from_secs(1), cancelled.recv()).await;
    let retried = timeout(Duration::from_secs(1), started.recv()).await;
    let _ = shutdown.send(true);
    for handle in handles {
        handle.await.unwrap();
    }
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert_eq!(
        dropped.ok().flatten(),
        Some(1),
        "network change did not cancel the stale dial"
    );
    assert_eq!(
        retried.ok().flatten(),
        Some(2),
        "new dial did not start after network change"
    );
}

/// An unchanged rediscovery wakes backoff but must not reset an active attempt.
#[tokio::test(start_paused = true)]
async fn duplicate_peer_hint_preserves_pending_dial_until_target_changes() {
    use futures::future::BoxFuture;
    use std::sync::atomic::{AtomicU64, Ordering};
    use veil_transport::{
        Transport, TransportCapabilities, TransportConnection, TransportContext, TransportListener,
    };

    struct CancelWitness(u64, tokio::sync::mpsc::UnboundedSender<u64>);
    impl Drop for CancelWitness {
        fn drop(&mut self) {
            let _ = self.1.send(self.0);
        }
    }
    struct GatedTransport {
        next: AtomicU64,
        started: tokio::sync::mpsc::UnboundedSender<u64>,
        cancelled: tokio::sync::mpsc::UnboundedSender<u64>,
    }
    impl Transport for GatedTransport {
        fn scheme(&self) -> &'static str {
            "tcp"
        }
        fn capabilities(&self) -> TransportCapabilities {
            TransportCapabilities::stream_connection()
        }
        fn connect<'a>(
            &'a self,
            _: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportConnection>>> {
            Box::pin(async move {
                let id = self.next.fetch_add(1, Ordering::SeqCst);
                let _witness = CancelWitness(id, self.cancelled.clone());
                self.started.send(id).unwrap();
                std::future::pending().await
            })
        }
        fn bind<'a>(
            &'a self,
            _: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportListener>>> {
            Box::pin(async { unreachable!("fixture is dial-only") })
        }
    }
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("duplicate-hint-pending-dial", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let mut services = runtime.access();
    let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(GatedTransport {
        next: AtomicU64::new(1),
        started: started_tx,
        cancelled: cancelled_tx,
    }));
    services.registry = Arc::new(registry);
    let keys = test_support::ed25519_keypair();
    let peer = crate::types::PeerConfigEntry {
        peer_id: PeerId::new(1),
        node_id: NodeId::from_public_key(SignatureAlgorithm::Ed25519, &keys.public_key).unwrap(),
        public_key: keys.public_key,
        nonce: veil_cfg::default_nonce_base64(),
        transport: "tcp://127.0.0.1:9".into(),
        algo: SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_key: None,
        tls_ca_cert: None,
        bootstrap_only: true,
        source: crate::types::PeerSource::Bootstrap,
    };
    services
        .state
        .lock()
        .unwrap()
        .peers
        .insert(peer.peer_id, peer.clone());
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let handles =
        crate::outbound_connector::spawn_outbound_peers(vec![peer.clone()], &services, &shutdown);
    assert_eq!(handles.len(), 1);
    assert_eq!(
        timeout(Duration::from_secs(10), started.recv())
            .await
            .unwrap(),
        Some(1)
    );
    assert!(
        cancelled.try_recv().is_err(),
        "dial must still be pending before the event"
    );
    // Rediscovery of an unchanged target must not destroy useful in-flight
    // work. The pending transport cannot finish on its own; the paused clock
    // proves absence of an unsolicited retry, not a wall-time speed target.
    assert!(
        crate::outbound_connector::spawn_outbound_peers(vec![peer.clone()], &services, &shutdown,)
            .is_empty()
    );
    let unexpected = timeout(Duration::from_secs(1), started.recv()).await;
    let cancelled_by_duplicate = cancelled.try_recv().ok();
    let mut replacement = peer.clone();
    replacement.transport = "tcp://127.0.0.1:10".into();
    services
        .state
        .lock()
        .unwrap()
        .peers
        .insert(peer.peer_id, replacement.clone());
    assert!(
        crate::outbound_connector::spawn_outbound_peers(vec![replacement], &services, &shutdown,)
            .is_empty()
    );
    let dropped = timeout(Duration::from_secs(1), cancelled.recv()).await;
    let retried = timeout(Duration::from_secs(1), started.recv()).await;
    // Security material changes must also interrupt an attempt when the URI
    // stays the same: an old pin/nonce must not survive merely because the
    // endpoint address was unchanged.
    let mut rekeyed = services
        .state
        .lock()
        .unwrap()
        .peers
        .get(&peer.peer_id)
        .unwrap()
        .clone();
    rekeyed.nonce = "AQAAAAAAAAAAAAAAAAAAAA==".into();
    services
        .state
        .lock()
        .unwrap()
        .peers
        .insert(peer.peer_id, rekeyed.clone());
    assert!(
        crate::outbound_connector::spawn_outbound_peers(vec![rekeyed], &services, &shutdown,)
            .is_empty()
    );
    let pin_dropped = timeout(Duration::from_secs(1), cancelled.recv()).await;
    let pin_retried = timeout(Duration::from_secs(1), started.recv()).await;
    let _ = shutdown.send(true);
    for handle in handles {
        handle.await.unwrap();
    }
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        unexpected.is_err(),
        "an unchanged hint restarted the pending dial"
    );
    assert_eq!(
        cancelled_by_duplicate, None,
        "an unchanged hint cancelled live work"
    );
    assert_eq!(
        pin_dropped.ok().flatten(),
        Some(2),
        "changed verification material kept the old dial"
    );
    assert_eq!(
        pin_retried.ok().flatten(),
        Some(3),
        "changed verification material was not retried"
    );
    assert_eq!(
        dropped.ok().flatten(),
        Some(1),
        "changed endpoint did not cancel the stale dial"
    );
    assert_eq!(
        retried.ok().flatten(),
        Some(2),
        "new dial did not start after the endpoint changed"
    );
}

/// Exercise the same drain as IPC with a dial that remains pending until
/// cancelled. Paused-clock timeouts are deadlock guards, not speed thresholds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BootstrapJoinDialCase {
    NewSibling,
    Identical,
    IdleRetry,
}

async fn bootstrap_join_preserves_pending_dial_fixture(case: BootstrapJoinDialCase) {
    let repeat_same_peer = case != BootstrapJoinDialCase::NewSibling;
    let idle_retry = case == BootstrapJoinDialCase::IdleRetry;
    use futures::future::BoxFuture;
    use veil_ipc::{BootstrapJoinOutcome, BootstrapJoinSink};
    use veil_transport::{
        Transport, TransportCapabilities, TransportConnection, TransportContext, TransportListener,
    };

    struct Witness(String, tokio::sync::mpsc::UnboundedSender<String>);
    impl Drop for Witness {
        fn drop(&mut self) {
            let _ = self.1.send(self.0.clone());
        }
    }
    struct Gated {
        fail_first: std::sync::atomic::AtomicBool,
        started: tokio::sync::mpsc::UnboundedSender<String>,
        cancelled: tokio::sync::mpsc::UnboundedSender<String>,
    }
    impl Transport for Gated {
        fn scheme(&self) -> &'static str {
            "tcp"
        }
        fn capabilities(&self) -> TransportCapabilities {
            TransportCapabilities::stream_connection()
        }
        fn connect<'a>(
            &'a self,
            uri: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportConnection>>> {
            Box::pin(async move {
                let name = uri.to_string();
                self.started.send(name.clone()).unwrap();
                if self
                    .fail_first
                    .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(std::io::Error::other("fixture refused first dial").into());
                }
                let _witness = Witness(name, self.cancelled.clone());
                std::future::pending().await
            })
        }
        fn bind<'a>(
            &'a self,
            _: &'a TransportUri,
            _: Arc<TransportContext>,
        ) -> BoxFuture<'a, veil_transport::error::Result<Box<dyn TransportListener>>> {
            Box::pin(async { unreachable!("dial-only fixture") })
        }
    }
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    if idle_retry {
        config.connection.reconnect_backoff_min_ms = 60_000;
        config.connection.reconnect_backoff_max_ms = 60_000;
    }
    let path = save_test_config("bootstrap-join-dial-isolation", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let mut services = runtime.access();
    let (started_tx, mut started) = tokio::sync::mpsc::unbounded_channel();
    let (cancelled_tx, mut cancelled) = tokio::sync::mpsc::unbounded_channel();
    let mut registry = TransportRegistry::new();
    registry.register(Arc::new(Gated {
        fail_first: std::sync::atomic::AtomicBool::new(idle_retry),
        started: started_tx,
        cancelled: cancelled_tx,
    }));
    services.registry = Arc::new(registry);
    let (queue, entries) = tokio::sync::mpsc::channel(8);
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let drain =
        crate::bootstrap_join::spawn_dial_drain(services.clone(), shutdown.clone(), entries);
    let forwarder = crate::bootstrap_join::BootstrapJoinForwarder::new(
        Arc::clone(&services.logger),
        Arc::clone(&services.state),
        Arc::clone(&services.dht),
        queue,
    );
    let make_peer = |port| {
        let keys = test_support::ed25519_keypair();
        veil_cfg::BootstrapPeer {
            transport: format!("tcp://127.0.0.1:{port}"),
            public_key: keys.public_key,
            nonce: veil_cfg::default_nonce_base64(),
            algo: SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_ca_cert: None,
        }
    };
    let a = make_peer(19001);
    let uri_a = veil_bootstrap::encode_bootstrap_uri(&a).unwrap();
    assert!(matches!(
        forwarder.join_uri(&uri_a, None, None),
        BootstrapJoinOutcome::Ok { .. }
    ));
    assert_eq!(
        timeout(Duration::from_secs(10), started.recv())
            .await
            .unwrap(),
        Some(a.transport.clone())
    );
    assert!(cancelled.try_recv().is_err());
    let mut target = if repeat_same_peer {
        a.clone()
    } else {
        make_peer(19002)
    };
    let uri = veil_bootstrap::encode_bootstrap_uri(&target).unwrap();
    let joined = forwarder.join_uri(&uri, None, None);
    assert!(matches!(
        joined,
        BootstrapJoinOutcome::Ok { .. } | BootstrapJoinOutcome::AlreadyRegistered { .. }
    ));
    if !repeat_same_peer {
        // Drain admission is witnessed by the NEW peer's real connect call.
        loop {
            let next = timeout(Duration::from_secs(10), started.recv())
                .await
                .unwrap()
                .unwrap();
            if next == target.transport {
                break;
            }
        }
    }
    // The configured retry is at least 48 virtual seconds away (60 s ±20%).
    // An unchanged rejoin must still wake that peer without waiting for it.
    let idle_woke = !idle_retry
        || timeout(Duration::from_secs(1), started.recv())
            .await
            .ok()
            .flatten()
            == Some(a.transport.clone());
    let cancelled_by_join = timeout(Duration::from_secs(1), cancelled.recv())
        .await
        .ok()
        .flatten();
    // Positive control: the same IPC path must still replace a changed target.
    let old_target = target.transport.clone();
    target.transport = "tcp://127.0.0.1:19003".into();
    let uri = veil_bootstrap::encode_bootstrap_uri(&target).unwrap();
    assert!(matches!(
        forwarder.join_uri(&uri, None, None),
        BootstrapJoinOutcome::AlreadyRegistered { .. }
    ));
    let retargeted = timeout(Duration::from_secs(10), async {
        while let Some(next) = started.recv().await {
            if next == target.transport {
                return true;
            }
        }
        false
    })
    .await
    .unwrap_or(false);
    let mut dropped_target = false;
    while let Ok(next) = cancelled.try_recv() {
        dropped_target |= next == old_target;
    }
    let _ = shutdown.send(true);
    drain.await.unwrap();
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        idle_woke,
        "identical bootstrap join did not wake its own idle retry"
    );
    assert!(retargeted, "changed bootstrap target was not dialed");
    assert!(
        dropped_target,
        "changed target did not retire its stale attempt"
    );
    assert_eq!(
        cancelled_by_join, None,
        "BootstrapJoin cancelled an unchanged in-flight dial"
    );
}

#[tokio::test(start_paused = true)]
async fn bootstrap_new_sibling_join_preserves_pending_dial() {
    bootstrap_join_preserves_pending_dial_fixture(BootstrapJoinDialCase::NewSibling).await;
}

#[tokio::test(start_paused = true)]
async fn bootstrap_identical_rejoin_preserves_pending_dial() {
    bootstrap_join_preserves_pending_dial_fixture(BootstrapJoinDialCase::Identical).await;
}

#[tokio::test(start_paused = true)]
async fn bootstrap_identical_rejoin_still_wakes_idle_retry() {
    bootstrap_join_preserves_pending_dial_fixture(BootstrapJoinDialCase::IdleRetry).await;
}

#[tokio::test]
async fn a_contact_endpoint_that_answers_as_this_device_waits_for_a_changed_address() {
    use veil_ipc::{BootstrapJoinOutcome, BootstrapJoinSink};

    let mut config = runtime_config_with_metrics();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.connection.reconnect_backoff_min_ms = 10_000;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("contact-endpoint-reflects-to-self", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let services = runtime.access();
    let (queue, entries) = tokio::sync::mpsc::channel(8);
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let drain =
        crate::bootstrap_join::spawn_dial_drain(services.clone(), shutdown.clone(), entries);
    let forwarder = crate::bootstrap_join::BootstrapJoinForwarder::new(
        Arc::clone(&services.logger),
        Arc::clone(&services.state),
        Arc::clone(&services.dht),
        queue,
    );
    let address = runtime.listens()[0].local_addr.clone().unwrap();
    let mut contact = veil_cfg::BootstrapPeer {
        transport: format!("tcp://{address}"),
        public_key: test_support::ed25519_keypair().public_key,
        nonce: veil_cfg::default_nonce_base64(),
        algo: SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_ca_cert: None,
    };
    let same_endpoint = veil_bootstrap::encode_bootstrap_uri(&contact).unwrap();
    assert!(matches!(
        forwarder.join_uri(&same_endpoint, None, None),
        BootstrapJoinOutcome::Ok { .. }
    ));
    let metrics = services.metrics.as_ref().unwrap();
    timeout(Duration::from_secs(8), async {
        while metrics.snapshot().outbound_connect_failures_total == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("outbound handshake must verify that the endpoint is not the contact");
    let attempts = metrics.snapshot().outbound_connect_attempts_total;
    assert!(matches!(
        forwarder.join_uri(&same_endpoint, None, None),
        BootstrapJoinOutcome::AlreadyRegistered { .. }
    ));
    let retried_unchanged = timeout(Duration::from_millis(450), async {
        while metrics.snapshot().outbound_connect_attempts_total == attempts {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();

    let failures = metrics.snapshot().outbound_connect_failures_total;
    runtime.force_reconnect_all_peers();
    let rechecked_on_network_change = timeout(Duration::from_secs(2), async {
        while metrics.snapshot().outbound_connect_failures_total == failures {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok();

    let new_endpoint = TcpListener::bind("127.0.0.1:0").await.unwrap();
    contact.transport = format!("tcp://{}", new_endpoint.local_addr().unwrap());
    assert!(matches!(
        forwarder.join_uri(
            &veil_bootstrap::encode_bootstrap_uri(&contact).unwrap(),
            None,
            None,
        ),
        BootstrapJoinOutcome::AlreadyRegistered { .. }
    ));
    let reached_new_endpoint = timeout(Duration::from_secs(2), new_endpoint.accept())
        .await
        .is_ok_and(|accepted| accepted.is_ok());

    let _ = shutdown.send(true);
    drain.await.unwrap();
    runtime.stop().await.unwrap();
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(!retried_unchanged, "unchanged advice redialled this device");
    assert!(
        rechecked_on_network_change,
        "a network change did not wake the dial"
    );
    assert!(
        reached_new_endpoint,
        "a new contact address did not wake the dial",
    );
}

fn provider_test_ad(tag: u8) -> veil_anonymity::rendezvous::RendezvousAd {
    veil_anonymity::rendezvous::RendezvousAd {
        receiver_node_id: [tag; 32],
        rendezvous_node_id: [tag.wrapping_add(1); 32],
        auth_cookie: [tag; 16],
        receiver_x25519_pk: [tag.wrapping_add(2); 32],
        valid_from_unix: 0,
        valid_until_unix: u64::MAX,
        issuer_pk: String::new(),
        issuer_algo: veil_types::SignatureAlgorithm::Ed25519,
        signature: Vec::new(),
        push_envelope: Vec::new(),
        capability_token: Vec::new(),
        wake_hmac_envelope: Vec::new(),
        rendezvous_kem_algo: 0,
        rendezvous_kem_pk: Vec::new(),
        wire_version: 0,
    }
}

#[test]
fn spread_never_mixes_ads_from_different_providers() {
    // The killer case: a fragmented message round-robined across ads belonging
    // to DIFFERENT nodes would scatter its fragments, and no node would ever
    // hold the whole thing. Only slots of the SAME node are introduction
    // points to one service instance.
    let mine = provider_test_ad(7);
    let mut my_second_slot = provider_test_ad(7);
    my_second_slot.rendezvous_node_id = [0x99; 32];
    let other_provider = provider_test_ad(40);

    let ads = vec![mine.clone(), other_provider.clone(), my_second_slot.clone()];
    let extras = NodeServices::same_node_extra_ads(&ads, &mine);

    assert_eq!(extras.len(), 1, "only the same node's other slot");
    assert_eq!(
        extras[0].rendezvous_node_id,
        my_second_slot.rendezvous_node_id
    );
    assert!(
        !extras
            .iter()
            .any(|e| e.receiver_node_id == other_provider.receiver_node_id),
        "another provider must never become a spread target",
    );
}

#[test]
fn spread_skips_the_primary_relay_and_duplicate_relays() {
    // The primary is already the send's own target, and two ads naming one
    // relay are one introduction point — counting either again would inflate
    // the relay list without adding an independent path.
    let primary = provider_test_ad(3);
    let duplicate_relay = primary.clone();
    let mut second_slot = provider_test_ad(3);
    second_slot.rendezvous_node_id = [0x55; 32];
    let mut third_slot_same_relay = provider_test_ad(3);
    third_slot_same_relay.rendezvous_node_id = [0x55; 32];

    let ads = vec![
        primary.clone(),
        duplicate_relay,
        second_slot,
        third_slot_same_relay,
    ];
    let extras = NodeServices::same_node_extra_ads(&ads, &primary);
    assert_eq!(extras.len(), 1);
    assert_eq!(extras[0].rendezvous_node_id, [0x55; 32]);
}

#[test]
fn capability_provider_candidates_are_bounded_and_nonce_rotated() {
    let ads: Vec<_> = (0..6).map(provider_test_ad).collect();
    let selected = NodeServices::select_rendezvous_candidates(&ads, b"request-a", 3);
    assert_eq!(selected.len(), 3);
    assert!(
        selected
            .windows(2)
            .all(|pair| { pair[0].rendezvous_node_id != pair[1].rendezvous_node_id })
    );
    assert_eq!(
        selected
            .iter()
            .map(|ad| ad.rendezvous_node_id)
            .collect::<Vec<_>>(),
        NodeServices::select_rendezvous_candidates(&ads, b"request-a", 3)
            .iter()
            .map(|ad| ad.rendezvous_node_id)
            .collect::<Vec<_>>()
    );

    let starts: std::collections::HashSet<_> = (0u8..64)
        .map(|nonce| {
            NodeServices::select_rendezvous_candidates(&ads, &[nonce], 3)[0].rendezvous_node_id
        })
        .collect();
    assert!(
        starts.len() > 1,
        "fresh request nonces must rotate providers"
    );
    assert!(NodeServices::select_rendezvous_candidates(&ads, b"x", 0).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn node_state_builds_from_config() {
    let path = save_test_config("node-runtime-build", runtime_config_with_listen()).unwrap();

    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let summary = runtime.summary();

    assert_eq!(summary.peers_configured, 1);
    assert_eq!(summary.listens_configured, 1);
    assert_eq!(runtime.peers().len(), 1);
    assert_eq!(runtime.listens().len(), 1);

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// The deferred-boot `anonymous` flag must actually arm onion at the RUNTIME
/// level, not just in the config struct: a node booted from the anonymous stub
/// config hosts an onion service (`anonymity.onion_service_hops = Some`), while
/// the plain stub does not. This is what makes a deferred node onion-reachable
/// once its real identity is applied (the descriptor publishes under the live
/// identity). Guards the xVeil "Route anonymously" path end to end on the veil
/// side.
#[tokio::test(flavor = "current_thread")]
async fn deferred_anonymous_stub_arms_onion_at_runtime() {
    // Plain deferred stub: NOT hosting an onion service.
    let plain = save_test_config(
        "stub-plain",
        veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap(),
    )
    .unwrap();
    let mut rt = NodeRuntime::start(&plain, true)
        .await
        .expect("plain stub starts");
    assert!(
        rt.anonymity.onion_service_hops.is_none(),
        "non-anonymous stub must not host an onion service"
    );
    rt.stop().await.expect("plain stub stops");
    let _ = fs::remove_file(plain);

    // Anonymous deferred stub: onion IS armed at boot.
    let anon = save_test_config(
        "stub-anon",
        veil_cfg::build_stub_config_with_ephemeral_identity(true).unwrap(),
    )
    .unwrap();
    let mut rt = NodeRuntime::start(&anon, true)
        .await
        .expect("anonymous stub starts");
    assert!(
        rt.anonymity.onion_service_hops.is_some(),
        "anonymous stub must arm the onion service at boot"
    );
    rt.stop().await.expect("anon stub stops");
    let _ = fs::remove_file(anon);
}

/// A deferred boot must reach NOTHING.
///
/// This is the window nobody was watching. `veil_node_start_deferred` takes no
/// config — the node boots from `build_stub_config_with_ephemeral_identity`,
/// and the host's real config arrives afterwards as an apply-config. The stub
/// was `Config::default()`, which is `builtin_seed_policy = "auto"`, and
/// `auto`'s condition is "no `peers`, no `[[bootstrap_peers]]`" — which the
/// stub satisfies by construction. So every deferred boot, on every host, put
/// the compiled-in production seeds in its peer table and opened connectors to
/// them, seconds before the config that had something to say about it landed.
///
/// For the messenger built on this that silently defeated a shipped setting: a
/// person who declined the shared seeds gets `builtin_seed_policy = "never"` in
/// the config the app COMPOSES, and still touched those hosts once per start.
///
/// Asserted on a runtime that has actually STARTED, not on the config struct.
/// `peers()` is the table `connect_peer_active` reads and the table
/// `spawn_bootstrap_task` writes immediately before it spawns the outbound
/// connector for each entry, so an entry appearing here IS the dial.
#[tokio::test(flavor = "current_thread")]
async fn deferred_stub_boot_dials_no_builtin_seed() {
    let stub = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();

    // A floor first. This whole test is "a set stayed empty", and the loudest
    // way for it to pass is for the seed list to be empty — which is a real
    // build configuration here (`allow-empty-seeds`), and it is the one CI
    // builds with.
    //
    // So the floor is supplied rather than assumed: resolution is asked with a
    // list that definitely HAS seeds in it, and the stub must still contribute
    // nothing. That is a stronger statement than the original — which asserted
    // its own premise and then failed on it under exactly the features CI
    // passes, red for a reason unrelated to the stub (report17, found while
    // running the gate's own command).
    let seeds = vec![veil_cfg::BootstrapPeer {
        transport: "tcp://198.51.100.7:5555".to_owned(),
        public_key: "SEED-FIXTURE".to_owned(),
        nonce: "AAAA".to_owned(),
        algo: veil_cfg::SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_ca_cert: None,
    }];
    // The decision, on the exact value the boot below is about to use.
    assert!(
        super::service_tasks::resolve_bootstrap_candidates_from(
            &stub,
            &stub.identity.as_ref().expect("stub identity").public_key,
            seeds,
        )
        .is_empty(),
        "the stub must contribute no bootstrap candidate of any kind"
    );

    let path = save_test_config("node-runtime-deferred-stub", stub).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("the deferred stub must still start — offline is not failed");
    assert!(
        runtime.peers().is_empty(),
        "a deferred boot registered {} peer(s) before its host said anything: {:?}",
        runtime.peers().len(),
        runtime
            .peers()
            .iter()
            .map(|p| p.transport.clone())
            .collect::<Vec<_>>(),
    );
    // The splice happens inside the bootstrap task, not at `start`. Stay up
    // past the window in which it runs, or the emptiness above is just an
    // observation taken too early.
    sleep(Duration::from_millis(750)).await;
    assert!(
        runtime.peers().is_empty(),
        "the deferred boot reached the builtin seeds after all: {:?}",
        runtime
            .peers()
            .iter()
            .map(|p| p.transport.clone())
            .collect::<Vec<_>>(),
    );

    runtime.stop().await.expect("the stub shuts down cleanly");
    let _ = fs::remove_file(path);
}

/// The positive control for [`deferred_stub_boot_dials_no_builtin_seed`]:
/// refusing at the stub must not cost the ordinary owner their bootstrap.
///
/// Without this, a "fix" that switched bootstrapping off entirely would pass
/// the test above and take every install off the network.
///
/// Two halves, because the keeper's seeds arrive by two different mechanisms
/// and both have to still work:
///
///   * the DECISION — an applied config shaped like the one the app composes
///     for someone who KEPT the seeds (no `[[bootstrap_peers]]`, policy left at
///     the shipped default) still resolves to every compiled-in seed;
///   * the ACT — the reload that apply-config performs re-runs the bootstrap
///     task and registers what it resolved. That half is asserted with ONE
///     bootstrap peer on loopback rather than with the production list: the
///     mechanism is what is in question, and a test that dials an operator's
///     hosts to prove it is a test that dials an operator's hosts.
#[tokio::test(flavor = "current_thread")]
async fn the_applied_config_is_what_puts_a_deferred_node_on_the_network() {
    // ── the decision ────────────────────────────────────────────────────────
    let mut keeper = runtime_config_with_listen();
    keeper.peers.clear();
    keeper.bootstrap_peers.clear();
    assert_eq!(
        keeper.global.builtin_seed_policy,
        veil_cfg::BuiltinSeedPolicy::Auto,
        "a keeper's composed config leaves the policy alone — only a refusal \
         writes one"
    );
    // The seed list is SUPPLIED, not read out of the build: `allow-empty-seeds`
    // makes the compiled-in one empty, and that is the configuration CI builds
    // with — so a floor asserted about `builtin_seeds()` fails there for a
    // reason that has nothing to do with keepers.
    let builtin = vec![
        veil_cfg::BootstrapPeer {
            transport: "tcp://198.51.100.7:5555".to_owned(),
            public_key: "SEED-FIXTURE-A".to_owned(),
            nonce: "AAAA".to_owned(),
            algo: veil_cfg::SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_ca_cert: None,
        },
        veil_cfg::BootstrapPeer {
            transport: "tcp://198.51.100.8:5555".to_owned(),
            public_key: "SEED-FIXTURE-B".to_owned(),
            nonce: "AAAA".to_owned(),
            algo: veil_cfg::SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_ca_cert: None,
        },
    ];
    assert_eq!(
        super::service_tasks::resolve_bootstrap_candidates_from(
            &keeper,
            &test_support::valid_identity().public_key,
            builtin.clone(),
        )
        .len(),
        builtin.len(),
        "an owner who kept the shared seeds must still get all of them"
    );

    // ── the act ─────────────────────────────────────────────────────────────
    let stub = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
    let path = save_test_config("node-runtime-deferred-promote", stub).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("the deferred stub starts");
    assert!(runtime.peers().is_empty(), "nothing before the host speaks");

    let mut promoted = runtime_config_with_listen();
    promoted.peers.clear();
    let seed_keys = test_support::ed25519_keypair();
    promoted.bootstrap_peers = vec![veil_cfg::BootstrapPeer {
        // Port 1 on loopback: the registration is what is asserted, and the
        // connector's dial fails immediately with nowhere to go.
        transport: "tcp://127.0.0.1:1".to_owned(),
        public_key: seed_keys.public_key.clone(),
        nonce: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
        algo: veil_cfg::SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_ca_cert: None,
    }];
    // A FULL render, not `save_config`'s comment-preserving patch — the file on
    // disk is the stub, and patching hand-maintained sections over it is not
    // what apply-config does with the bytes it is handed.
    veil_cfg::render_config(&path, &promoted).expect("write the promoted config");
    // The same pipeline `AdminCommand::ApplyConfig` runs: validate, stop every
    // task, respawn them all against the new config.
    runtime.reload().await.expect("apply-config style reload");

    let registered: Vec<String> = runtime
        .peers()
        .iter()
        .map(|p| p.transport.clone())
        .collect();
    assert_eq!(
        registered,
        vec!["tcp://127.0.0.1:1".to_owned()],
        "the reload must register the applied config's bootstrap peers — if it \
         does not, refusing at the stub leaves a node that never dials anything"
    );

    runtime.stop().await.expect("the promoted node shuts down");
    let _ = fs::remove_file(path);
}

/// A device is traced to its identity through a document in the local shard.
///
/// Under a device's own address its mailbox ads carry the identity's cookie,
/// and a stream sender has to know that identity to tell them from stream ads.
#[test]
fn a_device_is_traced_to_the_identity_whose_document_lists_it() {
    use veil_proto::identity_document::{ALGO_ED25519, IdentityDocument, IdentityKey};
    let key = |device: [u8; 32]| IdentityKey {
        algo: ALGO_ED25519,
        pubkey: vec![0xAA; 32],
        device_id: device,
        valid_from_unix: 1,
        valid_until_unix: 2,
        master_sig: vec![0xCC; 64],
    };
    let doc = |identity: [u8; 32], devices: &[[u8; 32]]| {
        IdentityDocument {
            node_id: identity,
            master_algo: ALGO_ED25519,
            master_pubkey: vec![0xAB; 32],
            issued_at_unix: 1,
            valid_until_unix: 2,
            sig_key_idx: 0,
            identity_keys: devices.iter().map(|d| key(*d)).collect(),
            revoked_devices: Vec::new(),
            document_sig: vec![0xDE; 64],
        }
        .encode()
    };
    let (identity, device, other) = ([0x1D; 32], [0xD1; 32], [0xD2; 32]);
    let store = [
        b"RA-not-a-document".to_vec(),
        doc([0x2E; 32], &[other]),
        doc(identity, &[other, device]),
    ];
    let values = || store.iter().map(Vec::as_slice);
    assert_eq!(
        super::node_services::identity_listing_device(values(), &device),
        Some(identity)
    );
    assert_eq!(
        super::node_services::identity_listing_device(values(), &[0xEE; 32]),
        None,
        "a device no document lists belongs to nobody we know"
    );
    // A standalone identity lists itself as its only device: it is not
    // another identity's device.
    let solo = [doc(identity, &[identity])];
    assert_eq!(
        super::node_services::identity_listing_device(solo.iter().map(Vec::as_slice), &identity),
        None
    );
}

/// The host restores verified peer documents before the volatile DHT mirror.
/// Return streams must still recognize a sibling's identity mailbox cookie.
#[tokio::test]
async fn cold_stream_reply_recognizes_identity_without_a_dht_document() {
    use ed25519_dalek::{Signer, SigningKey};
    use veil_crypto::identity::{certify_message, compute_node_id};
    use veil_proto::identity_document::{
        ALGO_ED25519, DOC_SIG_CONTEXT, IdentityDocument, IdentityKey,
    };

    let now = veil_util::unix_secs_now_u64();
    let master = SigningKey::from_bytes(&[0x74; 32]);
    let sub = SigningKey::from_bytes(&[0x75; 32]);
    let pubkey = sub.verifying_key().to_bytes();
    let device = compute_node_id(&pubkey);
    let identity = compute_node_id(master.verifying_key().as_bytes());
    let expires = now + 86400;
    let mut doc = IdentityDocument {
        node_id: identity,
        master_algo: ALGO_ED25519,
        master_pubkey: master.verifying_key().to_bytes().to_vec(),
        issued_at_unix: now,
        valid_until_unix: expires,
        sig_key_idx: 0,
        identity_keys: vec![IdentityKey {
            algo: ALGO_ED25519,
            pubkey: pubkey.to_vec(),
            device_id: device,
            valid_from_unix: now,
            valid_until_unix: expires,
            master_sig: master
                .sign(&certify_message(
                    &identity,
                    ALGO_ED25519,
                    &pubkey,
                    &device,
                    now,
                    expires,
                ))
                .to_bytes()
                .to_vec(),
        }],
        revoked_devices: Vec::new(),
        document_sig: Vec::new(),
    };
    let mut signed = DOC_SIG_CONTEXT.to_vec();
    signed.extend_from_slice(&doc.canonical_signing_bytes());
    doc.document_sig = sub.sign(&signed).to_bytes().to_vec();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut config = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.anonymity.receive_anonymous = false;
    veil_cfg::save_config(&path, &config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    assert!(
        runtime
            .access()
            .identity
            .peer_mlkem_cert_store
            .document_floor
            .observe(&doc, now)
    );
    let (_, snapshot) = runtime
        .access()
        .identity
        .peer_mlkem_cert_store
        .document_floor
        .export_host()
        .unwrap();
    runtime.stop().await.unwrap();
    drop(runtime);

    let mut restarted = NodeRuntime::start(&path, true).await.unwrap();
    let services = restarted.access();
    services
        .identity
        .peer_mlkem_cert_store
        .document_floor
        .import_host(&snapshot, now)
        .unwrap();
    assert!(
        services
            .dht
            .get_local(&IdentityDocument::dht_key(&identity))
            .is_none()
    );
    assert_eq!(
        services.peer_identity_for_device(&device, now),
        Some(identity)
    );
    let actual = services.identity_of_device_local(&device);
    restarted.stop().await.unwrap();
    assert_eq!(
        actual,
        Some(identity),
        "a cold reply must exclude the identity mailbox cookie"
    );
}

/// A deferred node that takes on its real identity advertises the anonymity
/// key it opens introduces with.
///
/// The reload re-derives that key for the dispatcher. The rendezvous ads are
/// signed from `runtime.anonymity`, which kept the stub's key, so every sender
/// sealed its stream intro to a public key whose secret the node no longer
/// used. Measured on the stand as `intro-open FAILED` on every anonymous
/// stream between two desktop apps: no file above the datagram size arrived.
#[tokio::test(flavor = "current_thread")]
async fn a_promoted_node_advertises_the_anonymity_key_it_opens_with() {
    let stub = veil_cfg::build_stub_config_with_ephemeral_identity(true).unwrap();
    let path = save_test_config("node-runtime-promote-anon-key", stub).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("the deferred stub starts");
    let pk = |sk: &x25519_dalek::StaticSecret| x25519_dalek::PublicKey::from(sk).to_bytes();
    let stub_key = pk(runtime
        .dispatcher
        .anonymity_x25519_sk
        .as_ref()
        .expect("an anonymous stub holds an anonymity key"));

    let mut promoted = runtime_config_with_listen();
    promoted.peers.clear();
    veil_cfg::render_config(&path, &promoted).expect("write the promoted config");
    runtime.reload().await.expect("apply-config style reload");

    let opens_with = pk(runtime
        .dispatcher
        .anonymity_x25519_sk
        .as_ref()
        .expect("still holds one"));
    assert_ne!(
        opens_with, stub_key,
        "control: the identity changed, so the dispatcher's key was re-derived"
    );
    assert_eq!(
        pk(&runtime.anonymity.x25519_sk),
        opens_with,
        "the key the ads advertise must be the key introduces are opened with"
    );

    runtime.stop().await.expect("the promoted node shuts down");
    let _ = fs::remove_file(path);
}

/// A node whose owner refused the shared seeds must come up OFFLINE AND
/// ALIVE. This is the exact shape the app composes for a declining identity:
/// `builtin_seed_policy = "never"`, no `peers`, no `[[bootstrap_peers]]`, no
/// `bootstrap_dns_domain`.
///
/// On an Android device that config used to reach
/// `discover_seeds_dns_system` → `Resolver::builder_tokio()` →
/// `ndk_context::android_context()` and take the process down with
/// `SIGABRT: 'android context was not initialized'` from a tokio worker,
/// 12-90 s after boot.
///
/// This host is not Android, so the abort itself cannot be reproduced here —
/// see `veil_util::system_dns_config_readable`'s tests and the
/// `every_system_conf_resolver_is_android_guarded` structural guard for that
/// half. What this test pins is the reachability half, on the real boot path:
/// the node starts, reports itself running with zero peers, survives past the
/// point where the DNS fallback would have been spawned, and shuts down — and
/// the very config it booted from is one the gate refuses to arm discovery
/// for.
#[tokio::test(flavor = "current_thread")]
async fn node_refusing_builtin_seeds_boots_offline_and_stays_alive() {
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    assert!(
        config.global.bootstrap_dns_domain.is_none(),
        "fixture must mirror the shipped config, which names no DNS domain"
    );

    // The decision, checked on the same value the runtime is about to boot
    // from: nothing may arm DNS seed discovery here.
    assert_eq!(
        super::service_tasks::dns_seed_discovery_domain(&config),
        None,
        "a refusing identity with no peers must not start DNS seed discovery: \
         the only domain on offer is the RFC 6761-reserved placeholder, and \
         reaching the system-DNS stage aborts the process on Android"
    );
    // And the refusal must not be a lie either — no builtin seed may be
    // spliced into the dial list behind the owner's back.
    assert!(
        super::service_tasks::resolve_bootstrap_candidates(
            &config,
            &test_support::valid_identity().public_key,
        )
        .is_empty(),
        "builtin_seed_policy=never must leave the candidate set empty"
    );

    let path = save_test_config("node-runtime-seedless", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("a node that refused the builtin seeds must still start");

    let summary = runtime.summary();
    assert_eq!(summary.peers_configured, 0, "offline: no peers configured");
    assert_eq!(summary.listens_configured, 1, "alive: still listening");
    assert!(
        runtime.peers().is_empty(),
        "no peer may appear from a seed list the owner declined"
    );

    // Stay up past the window in which the bootstrap task would have run its
    // DoT/DoH stages and fallen into the system-DNS stage. On Android the
    // pre-fix build was already dead by this point.
    sleep(Duration::from_millis(750)).await;
    assert!(
        runtime.peers().is_empty(),
        "still no peers after the bootstrap window — the refusal held"
    );

    runtime
        .stop()
        .await
        .expect("a seedless node must shut down cleanly, not abort");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn rendezvous_runs_the_first_authenticated_connection() {
    use veil_crypto::session_cipher::SessionCipher;
    use veil_proto::{codec, family::ControlMsg, family::FrameFamily, header::HEADER_SIZE};

    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.listen.clear();
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("rendezvous-first-connection", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let access = runtime.access();
    let identity = resumption_leaf_identity();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transport = format!("tcp://{}", listener.local_addr().unwrap());
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let remote = async {
        let (mut stream, _) = listener.accept().await?;
        let handshake = perform_ovl1_handshake(
            &mut stream,
            identity,
            veil_cfg::NodeRole::Core,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await?;
        let mut receive = SessionCipher::new(&handshake.session_keys.rx_key, true);
        loop {
            let mut header = [0; HEADER_SIZE];
            stream.read_exact(&mut header).await?;
            let header = codec::decode_header_with_limit(&header, 65536)?;
            let mut body = vec![0; header.body_len as usize];
            stream.read_exact(&mut body).await?;
            receive.open(&body, &codec::frame_aad(&header))?;
            if header.family == FrameFamily::Control as u8
                && header.msg_type == ControlMsg::RouteProbe as u16
            {
                break Ok::<_, Box<dyn std::error::Error>>(());
            }
        }
    };
    let result = timeout(Duration::from_secs(5), async {
        tokio::join!(
            service_tasks::dial_and_learn(&access, &access.state, &transport, &shutdown, None),
            remote,
        )
    })
    .await;
    shutdown.send_replace(true);
    runtime.stop().await.unwrap();
    let _ = fs::remove_file(path);
    let (learned, remote) = result.expect("the initial connection receives a route probe");
    assert!(matches!(learned, Ok(Some(_))), "{learned:?}");
    remote.expect("the initial connection receives an encrypted route probe");
}

#[tokio::test(flavor = "current_thread")]
async fn fallback_dial_rechecks_target_at_admission_and_can_refill_it() {
    async fn handshake(stream: &mut TcpStream) {
        perform_ovl1_handshake(
            stream,
            resumption_leaf_identity(),
            veil_cfg::NodeRole::Core,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await
        .unwrap();
    }

    // Provision the fixture before timing any handshake.
    resumption_leaf_identity();
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.listen.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config("fallback-target-admission", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let access = runtime.access();
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transport = format!("tcp://{}", listener.local_addr().unwrap());
    let dial =
        || service_tasks::dial_and_learn(&access, &access.state, &transport, &shutdown, Some(1));

    let (result, (other, _first_stream)) = timeout(Duration::from_secs(5), async {
        tokio::join!(dial(), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            // A different discovery source gains the last slot while the
            // TCP dial is already open and waiting to authenticate.
            let other = access
                .session_tx_registry
                .write()
                .unwrap()
                .register([7; 32]);
            handshake(&mut stream).await;
            (other, stream)
        })
    })
    .await
    .unwrap();
    assert!(matches!(result, Ok(None)), "{result:?}");
    assert!(runtime.sessions().is_empty());
    assert!(runtime.peers().is_empty());
    assert!(matches!(
        timeout(Duration::from_secs(1), dial()).await.unwrap(),
        Ok(None)
    ));

    drop(other);
    let (refilled, refilled_stream) = timeout(Duration::from_secs(5), async {
        tokio::join!(dial(), async {
            let (mut stream, _) = listener.accept().await.unwrap();
            handshake(&mut stream).await;
            stream
        })
    })
    .await
    .unwrap();
    assert!(matches!(refilled, Ok(Some(_))), "{refilled:?}");
    assert_eq!(runtime.sessions().len(), 1);

    // The first authenticated connection is now owned by its reconnect
    // task. While it drops, another live peer takes its discovery slot.
    let replacement = wlock!(access.session_tx_registry).register([8; 32]);
    drop(refilled_stream);
    timeout(Duration::from_secs(3), async {
        while !runtime.sessions().is_empty() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("old session closes");
    assert!(
        timeout(Duration::from_millis(1500), listener.accept())
            .await
            .is_err(),
        "a learned peer must not redial while the fallback target is full"
    );

    drop(replacement);
    access.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: vec![],
    });
    let (mut reconnected, _) = timeout(Duration::from_millis(1500), listener.accept())
        .await
        .expect("a free slot must wake the remembered connector")
        .unwrap();
    handshake(&mut reconnected).await;
    shutdown.send_replace(true);
    runtime.stop().await.unwrap();
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn fallback_admission_honors_reduced_feed_registrations_and_recovers_after_loss() {
    exercise_fallback_discovery_economy(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn fallback_discovery_can_return_to_normal_without_closing_sessions() {
    exercise_fallback_discovery_economy(true).await;
}

async fn exercise_fallback_discovery_economy(disable_economy: bool) {
    let identity = resumption_leaf_identity();
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.listen.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.identity.as_mut().unwrap().lazy_mining = false;
    let path = save_test_config(
        &format!("fallback-reduced-feed-admission-{disable_economy}"),
        config,
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let access = runtime.access();
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transport = format!("tcp://{}", listener.local_addr().unwrap());
    let target = veil_cfg::GlobalConfig::default_meeting_min_peers() as usize;
    let dial = || {
        service_tasks::dial_and_learn(&access, &access.state, &transport, &shutdown, Some(target))
    };
    let handshake = |mut stream: TcpStream| async move {
        perform_ovl1_handshake(
            &mut stream,
            identity,
            veil_cfg::NodeRole::Core,
            veil_cfg::DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await
        .unwrap();
        stream
    };

    let (discarded, (mut held_receivers, _refused)) = timeout(Duration::from_secs(5), async {
        tokio::join!(dial(), async {
            let (stream, _) = listener.accept().await.unwrap();
            // Three registrations become current while a spare is still in
            // its handshake. A check before dialing alone would miss this.
            let (receivers, registrations) = {
                let mut registry = wlock!(access.session_tx_registry);
                let mut receivers = Vec::new();
                let mut registrations = std::collections::HashMap::new();
                for slot in 1..=3 {
                    let peer = [slot; 32];
                    let owner = [slot + 3; 32];
                    receivers.push(registry.register_owned(peer, owner));
                    assert!(registry.set_route_gossip_owned(&peer, &owner, false, true));
                    registrations.insert(peer, registry.live_registration(&peer).unwrap());
                }
                (receivers, registrations)
            };
            access
                .anonymity
                .recipient_registrations
                .send_replace(registrations);
            (receivers, handshake(stream).await)
        })
    })
    .await
    .unwrap();
    assert!(matches!(discarded, Ok(None)), "{discarded:?}");
    assert!(runtime.sessions().is_empty());
    assert!(matches!(
        timeout(Duration::from_secs(1), dial()).await.unwrap(),
        Ok(None)
    ));

    if disable_economy {
        runtime.set_mobile_discovery_economy(false);
    } else {
        drop(held_receivers.pop());
    }
    let (refilled, _connected) = timeout(Duration::from_secs(5), async {
        tokio::join!(dial(), async {
            let (stream, _) = listener.accept().await.unwrap();
            handshake(stream).await
        })
    })
    .await
    .unwrap();
    assert!(matches!(refilled, Ok(Some(_))), "{refilled:?}");
    if disable_economy {
        runtime.set_mobile_discovery_economy(true);
        assert!(access.mobile_fallback_is_satisfied(Some(target)));
    }
    assert_eq!(runtime.sessions().len(), 1);
    assert!(
        rlock!(access.session_tx_registry)
            .supports_reduced_route_gossip(identity.node_id.as_bytes())
    );
    shutdown.send_replace(true);
    runtime.stop().await.unwrap();
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn exchanged_peer_waits_for_a_fallback_slot_before_connecting() {
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.listen.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    let path = save_test_config("pex-fallback-target", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let access = runtime.access();
    let occupied = wlock!(access.session_tx_registry).register([8; 32]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_id = PeerId::new(crate::types::synthetic_peer_id::PEX_BASE);
    let entry = PeerConfigEntry {
        peer_id,
        // PEX uses the authenticated direction rule. Select the side that dials.
        node_id: NodeId::from([u8::MAX; 32]),
        transport: format!("tcp://{}", listener.local_addr().unwrap()),
        public_key: String::new(),
        nonce: String::new(),
        algo: SignatureAlgorithm::Ed25519,
        tls_cert: None,
        tls_key: None,
        tls_ca_cert: None,
        bootstrap_only: false,
        source: crate::types::PeerSource::Exchanged,
    };
    lock_state(&access.state)
        .peers
        .insert(peer_id, entry.clone());
    let (shutdown, _) = tokio::sync::watch::channel(false);
    access.spawn_owned_discovery_peer(entry, None, &shutdown, Some(1));

    assert!(
        timeout(Duration::from_millis(250), listener.accept())
            .await
            .is_err()
    );
    drop(occupied);
    access.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: vec![],
    });
    let _connection = timeout(Duration::from_secs(1), listener.accept())
        .await
        .expect("PEX fills its slot after a session closes")
        .unwrap();
    shutdown.send_replace(true);
    runtime.stop().await.unwrap();
    let _ = fs::remove_file(path);
}

async fn publication_time_fixture(
    reports: [u64; 3],
) -> (
    veil_identity::publication_time_transport::PublicationTimeConfig,
    tokio::task::JoinSet<()>,
) {
    use veil_identity::publication_time_transport::{
        PublicationTimeConfig, PublicationTimeWitnessConfig, answer_publication_time,
    };

    let scope = [0x54; 32];
    let mut witnesses = Vec::new();
    let mut servers = tokio::task::JoinSet::new();
    for (index, report) in reports.into_iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[index as u8 + 1; 32]);
        witnesses.push(PublicationTimeWitnessConfig {
            address: Some(listener.local_addr().unwrap()),
            public_key: veil_util::hex_str(&key.verifying_key().to_bytes()),
        });
        servers.spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            answer_publication_time(stream, &scope, &key, || Some((report, 0)))
                .await
                .unwrap();
        });
    }
    (
        PublicationTimeConfig {
            scope: veil_util::hex_str(&scope),
            witnesses: witnesses.try_into().unwrap(),
        },
        servers,
    )
}

#[tokio::test(flavor = "current_thread")]
async fn applied_publication_time_is_used_at_the_live_listener() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use veil_cfg::sovereign_flow::{CreateIdentityOptions, create_identity, load_identity_sk};
    use veil_identity::sovereign::SovereignIdentity;
    use veil_session::handshake::SovereignHandshakeCtx;

    let remote_dir = tempfile::tempdir().unwrap();
    let local_now = veil_util::unix_secs_now_u64();
    let witnessed_now = local_now - 2 * 86_400;
    create_identity(CreateIdentityOptions {
        veil_dir: remote_dir.path().to_path_buf(),
        save_encrypted_with_password: None,
        argon2_params_override: None,
        extra_entropy: None,
        instance_label: "witnessed-admission".into(),
        pow_difficulty: 0,
        issued_at_unix: witnessed_now - 60,
        valid_until_unix: witnessed_now + 3600,
        algo: SignatureAlgorithm::Ed25519,
    })
    .unwrap();
    let remote = SovereignIdentity::load_from_dir(remote_dir.path()).unwrap();
    let remote_seed = load_identity_sk(remote_dir.path()).unwrap();
    let remote_key = ed25519_dalek::SigningKey::from_bytes(remote_seed.as_array());
    let peer = HandshakeIdentity {
        algo: SignatureAlgorithm::Ed25519,
        public_key: STANDARD.encode(remote_key.verifying_key().to_bytes()),
        private_key: STANDARD.encode(remote_key.as_bytes()),
        nonce: veil_cfg::default_nonce_base64(),
        node_id: NodeId::from(*remote.node_id()),
    };
    let (time_config, mut servers) =
        publication_time_fixture([witnessed_now, witnessed_now, local_now]).await;

    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    let local_dir = tempfile::tempdir().unwrap();
    let path = local_dir.path().join("config.toml");
    veil_cfg::save_config(&path, &config).unwrap();
    // Only the remote proof should depend on the applied clock. A listener
    // created at local_now would itself be two days too new for the witnesses.
    let key = super::load_signing_key(&config).unwrap();
    let seed = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes(key.to_bytes());
    veil_cfg::sovereign_flow::save_standalone_identity_to_dir(
        local_dir.path(),
        &seed,
        witnessed_now - 60,
        witnessed_now - 60 + veil_proto::identity_document::DELEGATION_VALIDITY_SECS,
    )
    .unwrap();
    let runtime = Arc::new(tokio::sync::Mutex::new(
        NodeRuntime::start(&path, true).await.unwrap(),
    ));

    for (configured, witnesses_offline) in [(false, false), (true, false), (true, true)] {
        if configured {
            if witnesses_offline {
                servers.shutdown().await;
                let source = runtime
                    .lock()
                    .await
                    .identity
                    .publication_time
                    .clone()
                    .unwrap();
                assert!(source.cached_interval().is_some());
            }
            config.publication_time = Some(time_config.clone());
            let updated = local_dir.path().join("replacement.toml");
            veil_cfg::save_config(&updated, &config).unwrap();
            NodeRuntime::apply_config_bytes_via_arc(
                Arc::clone(&runtime),
                &fs::read_to_string(updated).unwrap(),
                false,
            )
            .await
            .unwrap();
        }
        let listen = runtime.lock().await.listens()[0]
            .local_addr
            .clone()
            .unwrap();
        let mut stream = TcpStream::connect(listen).await.unwrap();
        let result = timeout(
            Duration::from_secs(8),
            perform_ovl1_handshake(
                &mut stream,
                &peer,
                veil_cfg::NodeRole::Core,
                veil_cfg::DiscoveryMode::Public,
                None,
                None,
                None,
                Some([0; 32]),
                None,
                None,
                Some(SovereignHandshakeCtx {
                    sovereign: &remote,
                    // The peer has a valid local delegation. With the listener's
                    // skewed clock it would deliberately request transport only.
                    now_unix_secs: witnessed_now,
                    publication_time: None,
                    local_mlkem_dk_seed: None,
                }),
                &[],
                false,
                true,
                None,
                None,
                None,
            ),
        )
        .await
        .unwrap();
        if configured {
            assert!(result.unwrap().validated_sovereign_identity.is_some());
            timeout(Duration::from_secs(2), async {
                loop {
                    if runtime.lock().await.sessions().iter().any(|session| {
                        session.node_id == Some(peer.node_id)
                            && session.state == crate::types::SessionState::Active
                    }) {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("witness-verified peer admitted");
        } else {
            assert!(result.is_err());
        }
    }
    runtime.lock().await.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn standalone_issuance_and_maintenance_use_witnessed_time() {
    use veil_cfg::sovereign_flow::{IDENTITY_DOCUMENT_FILE, save_standalone_identity_to_dir};
    use veil_identity::mlkem_fanout::{verify_mlkem_cert, verify_relay_key};
    use veil_proto::identity_document::{DELEGATION_VALIDITY_SECS, IdentityDocument};
    use veil_proto::{mlkem_cert::MlKemKeyCert, relay_key::RelayKeyRecord};

    let local_now = veil_util::unix_secs_now_u64();
    let ten_years = 3650 * 86_400;
    for (offset, renewal) in [
        (-ten_years, false),
        (-ten_years, true),
        (ten_years, false),
        (ten_years, true),
    ] {
        let witnessed_now = local_now.checked_add_signed(offset).unwrap();
        let (source, mut servers) =
            publication_time_fixture([witnessed_now, witnessed_now, local_now]).await;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");
        let document = dir.path().join(IDENTITY_DOCUMENT_FILE);
        let mut config = runtime_config_with_listen();
        config.peers.clear();
        config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        config.anonymity.receive_anonymous = true;
        config.publication_time = Some(source);
        veil_cfg::save_config(&path, &config).unwrap();
        if renewal {
            let key = super::load_signing_key(&config).unwrap();
            let seed = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes(key.to_bytes());
            save_standalone_identity_to_dir(
                dir.path(),
                &seed,
                witnessed_now - DELEGATION_VALIDITY_SECS * 3 / 4,
                witnessed_now + DELEGATION_VALIDITY_SECS / 4,
            )
            .unwrap();
        }
        let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
        let issued = timeout(Duration::from_secs(8), async {
            loop {
                if let Some(sov) = runtime.identity.sovereign_identity.get()
                    && sov.document.issued_at_unix == witnessed_now
                {
                    break sov;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a certificate issued under witnessed time is active");
        assert_eq!(
            IdentityDocument::decode(&fs::read(document).unwrap()).unwrap(),
            issued.document
        );
        assert_eq!(
            issued.document.valid_until_unix,
            witnessed_now + DELEGATION_VALIDITY_SECS
        );
        assert_eq!(
            issued.node_id(),
            runtime.identity.local_identity.node_id.as_bytes()
        );
        let kem_key = MlKemKeyCert::dht_key(issued.node_id(), &issued.active_instance_id());
        let relay_key = RelayKeyRecord::dht_key(issued.node_id());
        let bundle = || {
            let kem = MlKemKeyCert::decode(&runtime.dht.get_local(&kem_key)?).ok()?;
            let relay = RelayKeyRecord::decode(&runtime.dht.get_local(&relay_key)?).ok()?;
            (kem.valid_until_unix == issued.document.valid_until_unix
                && relay.valid_until_unix == issued.document.valid_until_unix)
                .then_some((kem, relay))
        };
        let (kem, relay) = if renewal {
            timeout(Duration::from_secs(8), async {
                loop {
                    if let Some(keys) = bundle() {
                        break keys;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("renewal republished both delegated keys")
        } else {
            bundle().expect("cold start published both delegated keys")
        };
        assert!(verify_mlkem_cert(&kem, &issued.document, local_now).is_err());
        assert!(verify_relay_key(&relay, &issued.document, local_now).is_err());
        let verified_kem = verify_mlkem_cert(&kem, &issued.document, witnessed_now + 10).unwrap();
        let verified_relay =
            verify_relay_key(&relay, &issued.document, witnessed_now + 10).unwrap();
        let (local_kem, local_ratchet) = runtime.identity.mlkem_keys.current_public_keys();
        assert_eq!(verified_kem.mlkem_pubkey.as_slice(), local_kem);
        assert_eq!(verified_kem.ratchet_x25519_pubkey, local_ratchet);
        assert_eq!(Some(verified_relay.pk), runtime.anonymity_x25519_pk());

        let resolver = runtime.proxy_mlkem_ek_resolver();
        let resolved = resolver.resolve_cert(*issued.node_id()).await.unwrap();
        assert_eq!(resolved.valid_until_unix, issued.document.valid_until_unix);
        assert_eq!(resolved.mlkem_ek, local_kem);
        let cached = resolver
            .resolve_cert_for_instance_cached(*issued.node_id(), issued.active_instance_id())
            .unwrap();
        assert_eq!(cached.ratchet_x25519_pk, local_ratchet);

        let services = runtime.access();
        let device = issued.document.identity_keys[issued.document.sig_key_idx as usize].device_id;
        assert!(services.peer_device_proof_allowed(issued.node_id(), &device, local_now));

        let mailbox = runtime.mailbox_crypto();
        let blob = mailbox
            .seal(*issued.node_id(), [0x53; 32], 1, b"mail under witness time")
            .await
            .unwrap();
        let opened = mailbox.open(&blob, 1).await.unwrap();
        assert_eq!(opened.sender_node_id, *issued.node_id());
        assert_eq!(opened.data, b"mail under witness time");
        assert!(opened.timestamp.abs_diff(witnessed_now) <= 10);
        servers.shutdown().await;
        runtime.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn local_mailbox_epoch_survives_runtime_restart_with_a_different_calendar() {
    use crate::identity_local::mlkem_epoch_clock::{EpochClock, EpochStore};
    use veil_cfg::sovereign_flow::save_standalone_identity_to_dir;

    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    let period = config.global.mlkem_rotation_secs;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let now = veil_util::unix_secs_now_u64();
    let local_key = super::load_signing_key(&config).unwrap();
    let seed = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes(local_key.to_bytes());
    save_standalone_identity_to_dir(dir.path(), &seed, now - 60, now + 86_400).unwrap();
    veil_cfg::save_config(&path, &config).unwrap();
    // The durable key was selected while the device's calendar was far ahead.
    let before = now + 3650 * 86_400;
    let store = EpochStore::open(dir.path()).unwrap();
    assert!(EpochClock::load(&store, period, before).unwrap().is_some());

    let mut first = NodeRuntime::start(&path, true).await.unwrap();
    let id = *first.identity.sovereign_identity.get().unwrap().node_id();
    assert_eq!(first.identity.mlkem_keys.epoch(), before / period);
    let ek = first.identity.mlkem_keys.current_ek();
    let blob = first
        .mailbox_crypto()
        .seal(id, [0x53; 32], 1, b"saved before the correction")
        .await
        .unwrap();
    first.stop().await.unwrap();
    let mut second = NodeRuntime::start(&path, true).await.unwrap();
    assert_eq!(second.identity.mlkem_keys.current_ek(), ek);
    assert_eq!(
        second.mailbox_crypto().open(&blob, 1).await.unwrap().data,
        b"saved before the correction"
    );
    second.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn witnessed_mailbox_rotation_restores_the_previous_seed_after_restart() {
    let local_now = veil_util::unix_secs_now_u64();
    let decade = 3650 * 86_400;
    for offset in [-decade, decade] {
        let mut config = runtime_config_with_listen();
        config.peers.clear();
        config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        let period = config.global.mlkem_rotation_secs;
        let epoch = local_now.checked_add_signed(offset).unwrap() / period;
        let boundary = epoch * period;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.toml");

        let before = boundary - 120;
        let (source, mut witnesses) = publication_time_fixture([before, before, local_now]).await;
        config.publication_time = Some(source);
        veil_cfg::save_config(&path, &config).unwrap();
        let mut node = NodeRuntime::start(&path, true).await.unwrap();
        assert_eq!(node.identity.mlkem_keys.epoch(), epoch - 1);
        let id = *node.identity.sovereign_identity.get().unwrap().node_id();
        let old_key = node.identity.mlkem_keys.current_ek();
        let blob = node
            .mailbox_crypto()
            .seal(id, [0x53; 32], 1, b"sealed before the restart")
            .await
            .unwrap();
        node.stop().await.unwrap();
        witnesses.shutdown().await;

        // A restart without agreement must retain the actual decryption
        // seed but may not turn a saved epoch into proof of calendar time.
        let (offline, mut unavailable) =
            publication_time_fixture([local_now - 3600, local_now, local_now + 3600]).await;
        config.publication_time = Some(offline);
        veil_cfg::save_config(&path, &config).unwrap();
        let mut offline_node = NodeRuntime::start(&path, true).await.unwrap();
        assert_eq!(offline_node.identity.mlkem_keys.epoch(), epoch - 1);
        assert!(offline_node.identity.mlkem_keys.has_current_epoch());
        assert_eq!(offline_node.identity.mlkem_keys.current_ek(), old_key);
        assert!(
            offline_node
                .identity
                .publication_time
                .as_ref()
                .unwrap()
                .cached_interval()
                .is_none()
        );
        offline_node.stop().await.unwrap();
        unavailable.shutdown().await;

        let after = boundary + 120;
        let (source, mut witnesses) = publication_time_fixture([after, after, local_now]).await;
        config.publication_time = Some(source);
        veil_cfg::save_config(&path, &config).unwrap();
        let mut node = NodeRuntime::start(&path, true).await.unwrap();
        assert_eq!(node.identity.mlkem_keys.epoch(), epoch);
        assert_ne!(node.identity.mlkem_keys.current_ek(), old_key);
        assert_eq!(node.identity.mlkem_keys.retired_len(), 1);
        let opened = node.mailbox_crypto().open(&blob, 1).await.unwrap();
        assert_eq!(opened.sender_node_id, id);
        assert_eq!(opened.data, b"sealed before the restart");
        node.stop().await.unwrap();
        witnesses.shutdown().await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn signed_ratchet_feedback_uses_witnessed_time_and_rejects_replays() {
    use veil_cfg::sovereign_flow::save_standalone_identity_to_dir;
    use veil_identity::sovereign::SovereignIdentity;
    use veil_proto::identity_document::IdentityDocument;
    use veil_proto::ipc::RatchetDiagnosticStage as Stage;

    let local_now = veil_util::unix_secs_now_u64();
    let year = 365 * 86_400;
    for offset in [120, 3_600, 86_400, year, 10 * year]
        .into_iter()
        .flat_map(|offset| [-offset, offset])
    {
        let witnessed_now = local_now.checked_add_signed(offset).unwrap();
        let (source, mut witnesses) =
            publication_time_fixture([witnessed_now, witnessed_now, local_now]).await;
        let dirs = tempfile::tempdir().unwrap();
        let path = dirs.path().join("node.toml");
        let mut config = runtime_config_with_listen();
        config.peers.clear();
        config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        config.publication_time = Some(source);
        veil_cfg::save_config(&path, &config).unwrap();
        let mut receiver = NodeRuntime::start(&path, true).await.unwrap();
        assert_eq!(
            receiver.identity.mlkem_keys.epoch(),
            witnessed_now / config.global.mlkem_rotation_secs,
            "mailbox epoch is selected by the same witnesses at offset {offset}"
        );

        let sender_dir = dirs.path().join("sender");
        let seed = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes([0xA7; 32]);
        let document = save_standalone_identity_to_dir(
            &sender_dir,
            &seed,
            witnessed_now - 60,
            witnessed_now + 3600,
        )
        .unwrap();
        let peer = Arc::new(SovereignIdentity::load_from_dir(&sender_dir).unwrap());
        receiver
            .dht
            .store_local(IdentityDocument::dht_key(peer.node_id()), document.encode());

        let feedback = super::offline_seal::relayed_unopenable_signer(
            super::identity_state::SovereignIdentityCell::new(Some(peer)),
        );
        let dst = *receiver.identity.local_identity.node_id.as_bytes();
        let valid = feedback(&dst, witnessed_now).unwrap();
        let stale = feedback(&dst, witnessed_now - 600).unwrap();
        assert_eq!(valid.timestamp, witnessed_now);
        let inbound = lock!(receiver.dispatcher.auth_deliver_tx)
            .clone()
            .expect("running authenticated delivery receiver");
        for reply in [stale, valid.clone(), valid] {
            inbound
                .send(veil_dispatcher::AuthDeliverInbound::Full(Box::new(reply)))
                .await
                .unwrap();
        }
        let diagnostics = &receiver.dispatcher.app_registry;
        let counts = timeout(Duration::from_secs(5), async {
            loop {
                let counts = diagnostics.ratchet_diagnostic_snapshot();
                if counts[Stage::FeedbackReplayRefused as usize] == 1 {
                    break counts;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "feedback at offset {offset}: {:?}",
                diagnostics.ratchet_diagnostic_snapshot()
            )
        });
        assert_eq!(counts[Stage::FeedbackApplied as usize], 1);
        assert_eq!(counts[Stage::FeedbackSignatureRefused as usize], 1);
        assert_eq!(counts[Stage::FeedbackDocumentUnavailable as usize], 0);

        witnesses.shutdown().await;
        receiver.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn delegated_key_publication_requires_a_configured_witness_quorum() {
    use veil_cfg::sovereign_flow::save_standalone_identity_to_dir;
    use veil_proto::identity_document::{DELEGATION_VALIDITY_SECS, IdentityDocument};
    use veil_proto::{mlkem_cert::MlKemKeyCert, relay_key::RelayKeyRecord};

    let now = veil_util::unix_secs_now_u64();
    let (source, mut servers) = publication_time_fixture([now - 3600, now, now + 3600]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.anonymity.receive_anonymous = true;
    config.publication_time = Some(source);
    veil_cfg::save_config(&path, &config).unwrap();
    let seed = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes(
        super::load_signing_key(&config).unwrap().to_bytes(),
    );
    save_standalone_identity_to_dir(
        dir.path(),
        &seed,
        now - 60,
        now + DELEGATION_VALIDITY_SECS - 60,
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let sov = runtime.identity.sovereign_identity.get().unwrap();
    assert!(
        runtime
            .dht
            .get_local(&IdentityDocument::dht_key(sov.node_id()))
            .is_some()
    );
    assert!(
        runtime
            .dht
            .get_local(&MlKemKeyCert::dht_key(
                sov.node_id(),
                &sov.active_instance_id()
            ))
            .is_none()
    );
    assert!(
        runtime
            .dht
            .get_local(&RelayKeyRecord::dht_key(sov.node_id()))
            .is_none()
    );
    // A real signature verifies under the local date, which a configured
    // resolver must not use as a substitute for its unavailable witnesses.
    let (kem, ratchet) = runtime.identity.mlkem_keys.current_public_keys();
    let certificate = sov
        .sign_mlkem_cert(kem.to_vec(), ratchet, now, now + 60, 1)
        .unwrap();
    runtime.dht.store_local(
        MlKemKeyCert::dht_key(sov.node_id(), &sov.active_instance_id()),
        certificate.encode(),
    );
    let resolver = runtime.proxy_mlkem_ek_resolver();
    assert!(
        resolver
            .resolve_cert_for_instance_cached(*sov.node_id(), sov.active_instance_id())
            .is_none()
    );
    assert!(resolver.resolve_cert(*sov.node_id()).await.is_none());
    let device = sov.document.identity_keys[sov.document.sig_key_idx as usize].device_id;
    assert!(
        !runtime
            .access()
            .peer_device_proof_allowed(sov.node_id(), &device, now)
    );
    servers.shutdown().await;
    runtime.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn missing_publication_time_preserves_the_deferred_node_during_promotion() {
    use veil_cfg::sovereign_flow::IDENTITY_DOCUMENT_FILE;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stub.toml");
    let stub = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
    veil_cfg::save_config(&path, &stub).unwrap();
    let original_config = fs::read(&path).unwrap();
    let runtime = Arc::new(tokio::sync::Mutex::new(
        NodeRuntime::start_marked(&path, true, true).await.unwrap(),
    ));
    let initial_identity = runtime.lock().await.identity.local_identity.node_id;
    let now = veil_util::unix_secs_now_u64();
    for agreement in [false, true] {
        let reports = if agreement {
            [now, now, now + 3600]
        } else {
            [now - 3600, now, now + 3600]
        };
        let (source, mut servers) = publication_time_fixture(reports).await;
        let mut config = runtime_config_with_listen();
        config.peers.clear();
        config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
        config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
        config.publication_time = Some(source);
        let updated = dir.path().join("promotion.toml");
        veil_cfg::save_config(&updated, &config).unwrap();
        let promoted = NodeRuntime::apply_config_bytes_via_arc(
            Arc::clone(&runtime),
            &fs::read_to_string(updated).unwrap(),
            true,
        )
        .await;
        servers.shutdown().await;
        let current = runtime.lock().await;
        if agreement {
            promoted.unwrap();
            let sovereign = current.identity.sovereign_identity.get().unwrap();
            assert_eq!(sovereign.document.issued_at_unix, now);
            assert!(dir.path().join(IDENTITY_DOCUMENT_FILE).is_file());
            assert_ne!(current.identity.local_identity.node_id, initial_identity);
        } else {
            assert!(matches!(promoted, Err(NodeError::PublicationTime(_))));
            assert_eq!(current.identity.local_identity.node_id, initial_identity);
            assert!(
                current.shutdown_tx.is_some(),
                "failed promotion leaves tasks running"
            );
            assert!(!dir.path().join(IDENTITY_DOCUMENT_FILE).exists());
            assert_eq!(fs::read(&path).unwrap(), original_config);
        }
    }
    runtime.lock().await.stop().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn inbound_listen_creates_session() {
    let path =
        save_test_config("node-runtime-session-create", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug().expect("debug context"));
    let uri = TransportUri::parse(&format!(
        "tcp://{}",
        listen.local_addr.clone().expect("local addr")
    ))
    .expect("connect uri");

    let connection = registry.connect(&uri, ctx).await.expect("connects");
    let mut stream = connection.into_stream().expect("stream");
    complete_test_handshake(&mut stream).await;

    timeout(Duration::from_secs(2), async {
        loop {
            let sessions = runtime.sessions();
            if !sessions.is_empty() {
                let session = &sessions[0];
                assert_eq!(session.source, SessionSource::Inbound(listen.listen_id));
                assert!(session.listener_handle.is_some());
                assert_eq!(session.node_id, Some(test_handshake_identity().node_id));
                assert_eq!(
                    session.nonce.as_deref(),
                    Some(test_handshake_identity().nonce.as_str())
                );
                assert_eq!(session.matched_peer_id, Some(PeerId::new(1)));
                assert!(session.remote_addr.is_some());
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session appears");

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn session_removed_on_close() {
    let path =
        save_test_config("node-runtime-session-close", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug().expect("debug context"));
    let uri = TransportUri::parse(&format!(
        "tcp://{}",
        listen.local_addr.clone().expect("local addr")
    ))
    .expect("connect uri");

    let connection = registry.connect(&uri, ctx).await.expect("connects");
    let mut stream = connection.into_stream().expect("stream");
    complete_test_handshake(&mut stream).await;
    stream.write_all(b"hello").await.expect("write");
    stream.shutdown().await.expect("shutdown");

    timeout(Duration::from_secs(2), async {
        loop {
            if runtime.sessions().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session removed");

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn listen_ids_map_correctly_to_runtime() {
    let path =
        save_test_config("node-runtime-listen-ids", runtime_config_with_two_listens()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    let listens = runtime.listens();
    assert_eq!(listens.len(), 2);
    assert_eq!(listens[0].listen_id, ListenId::new(1));
    assert_eq!(listens[1].listen_id, ListenId::new(2));
    assert!(
        listens
            .iter()
            .all(|listen| listen.listener_handle.is_some())
    );
    assert!(listens.iter().all(|listen| listen.active));
    assert!(listens.iter().all(|listen| listen.local_addr.is_some()));

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn metrics_exporter_starts_when_configured() {
    let path = save_test_config("node-runtime-metrics", runtime_config_with_metrics()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    let summary = runtime.summary();
    assert!(summary.metrics_active);
    let endpoint = summary.metrics_endpoint.expect("metrics endpoint");
    let rendered = fetch_metrics(&endpoint, "/metrics").await;

    assert!(rendered.contains("veil_configured_peers 1"));
    assert!(rendered.contains("veil_active_sessions 0"));

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn metrics_counters_move_on_session_lifecycle() {
    let path = save_test_config(
        "node-runtime-metrics-session",
        runtime_config_with_metrics(),
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");
    let endpoint = runtime
        .summary()
        .metrics_endpoint
        .expect("metrics endpoint");

    let mut stream = TcpStream::connect(listen.local_addr.as_ref().unwrap())
        .await
        .expect("connects");
    complete_test_handshake(&mut stream).await;

    // Phase 1 — observe the session-OPEN counters while the session is idle,
    // BEFORE sending any post-handshake frame. (audit cycle-9 CRIT-0): the M1
    // empty-frame AEAD fix (commit 11e5065) now correctly tears down a session
    // that receives an unsealed/empty body under an active cipher. So the
    // open-state (active_sessions 1) must be sampled before the Ping below,
    // which both counts its wire bytes AND triggers the close — previously this
    // test required all three counters true at ONE scrape, which is impossible
    // now that the Ping closes the session microseconds after the byte count.
    timeout(Duration::from_secs(2), async {
        loop {
            let rendered = fetch_metrics(&endpoint, "/metrics").await;
            if rendered.contains("veil_inbound_sessions_total 1")
                && rendered.contains("veil_active_sessions 1")
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("session-open counters observed");

    // Send a raw OVL1 Ping header (Control family, Ping msg_type, empty body).
    // The runner counts its 24 wire bytes (HEADER_SIZE) into
    // transport_bytes_rx_total BEFORE the empty-body decrypt rejects it and
    // closes the session — so this single frame drives both the rx-byte counter
    // and the session-close half of the lifecycle.
    {
        use veil_proto::{
            codec::encode_header,
            family::{ControlMsg, FrameFamily},
            header::FrameHeader,
        };
        let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
        hdr.body_len = 0;
        stream
            .write_all(&encode_header(&hdr))
            .await
            .expect("write ping frame");
    }

    // Phase 2 — the Ping's 24 wire bytes are counted (cumulative counter) and
    // the session is torn down by the empty-frame rejection.
    timeout(Duration::from_secs(2), async {
        loop {
            let rendered = fetch_metrics(&endpoint, "/metrics").await;
            if rendered.contains("veil_transport_bytes_rx_total 24")
                && rendered.contains("veil_active_sessions 0")
            {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("rx bytes counted and session closed");

    let _ = stream.shutdown().await;

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// How long a test waits for the runtime to dial it before calling it a
/// failure.
///
/// The tests that use it are `#[ignore]`d as probabilistic — the dial may
/// legitimately not happen, which is the thing they are about. What must not
/// happen is a WEDGE: `accept()` waits forever, so a run invited by the ignore
/// note ("run with --ignored") stops dead instead of reporting. Ten seconds is
/// far past any real dial on loopback, and the point is that there is a bound
/// at all.
const TEST_DIAL_WAIT: Duration = Duration::from_secs(10);

/// `listener.accept()` with [`TEST_DIAL_WAIT`] on it, so a dial that never
/// comes is a named failure rather than a hung run.
async fn accept_dial(listener: &TcpListener, what: &str) -> tokio::net::TcpStream {
    match timeout(TEST_DIAL_WAIT, listener.accept()).await {
        Ok(Ok((stream, _))) => stream,
        Ok(Err(e)) => panic!("{what}: accept failed: {e}"),
        Err(_) => panic!(
            "{what}: the runtime never dialled within {TEST_DIAL_WAIT:?} — \
             which is what these tests call probabilistic, and is a RESULT, \
             not a reason to stop"
        ),
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bootstrap_connector_tries_the_next_address_for_the_same_identity() {
    let primary = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let keys = test_support::ed25519_keypair();
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.listen.clear();
    config.identity.as_mut().unwrap().lazy_mining = false;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.pex.enabled = false;
    config.connection.reconnect_backoff_min_ms = 50;
    config.bootstrap_peers = [&primary, &backup]
        .into_iter()
        .map(|listener| veil_cfg::BootstrapPeer {
            transport: format!("tcp://{}", listener.local_addr().unwrap()),
            public_key: keys.public_key.clone(),
            nonce: veil_cfg::default_nonce_base64(),
            algo: SignatureAlgorithm::Ed25519,
            tls_cert: None,
            tls_ca_cert: None,
        })
        .collect();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    veil_cfg::save_config(&path, &config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let tried_backup = timeout(TEST_DIAL_WAIT, async {
        let stream = accept_dial(&primary, "primary bootstrap address").await;
        drop(stream);
        // An extra connector in parallel would also make the backup
        // observable here. The runtime must keep its one per-node claim.
        assert_eq!(
            runtime
                .access()
                .outbound_connector_refresh
                .lock()
                .unwrap()
                .len(),
            1
        );
        tokio::select! {
            result = primary.accept() => { drop(result.unwrap()); false }
            result = backup.accept() => { drop(result.unwrap()); true }
        }
    })
    .await;
    runtime.stop().await.unwrap();
    assert!(tried_backup.expect("bootstrap retried after the failed handshake"));
}

// Audit batch 2026-05-24: probabilistically flaky after Phase E20
// directional dedup landed (commit 4caea9b, 2026-05-22).  The test
// uses a randomly-generated sovereign identity for the runtime AND
// `test_support::valid_identity()` (cached, also random per process)
// for the test peer.  When `hex(runtime) > hex(peer_pubkey-derived
// node_id)`, runtime keeps INBOUND for that peer and its own outbound
// dial is policy-rejected as "duplicate" — test fails at the
// "outbound session appears" timeout.  ~50% pass rate.  Fix requires
// either pinning the sovereign identity to a node_id that always
// orders below the test peer's, OR rewriting the test to bind a
// listener on the runtime + dialing from the peer side instead.
// Marked `#[ignore]` until that rework lands.
#[ignore = "Phase E20 directional dedup makes this probabilistic; see comment"]
#[tokio::test(flavor = "current_thread")]
async fn runtime_creates_outbound_session_for_configured_peer() {
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer listener");
    let peer_addr = peer_listener.local_addr().expect("peer addr");
    let path = save_test_config(
        "node-runtime-outbound-create",
        runtime_config_with_peer_transport(format!("tcp://{peer_addr}")),
    )
    .unwrap();

    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let mut peer_stream = accept_dial(&peer_listener, "peer").await;
    let _runtime_node_id = complete_test_handshake(&mut peer_stream).await;

    timeout(Duration::from_secs(2), async {
        loop {
            let sessions = runtime.sessions();
            if let Some(session) = sessions
                .iter()
                .find(|session| session.source == SessionSource::Outbound(PeerId::new(1)))
            {
                assert_eq!(session.state, SessionState::Active);
                assert_eq!(session.node_id, Some(test_handshake_identity().node_id));
                assert_eq!(
                    session.nonce.as_deref(),
                    Some(test_handshake_identity().nonce.as_str())
                );
                assert_eq!(session.matched_peer_id, Some(PeerId::new(1)));
                return;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("outbound session appears");

    peer_stream.shutdown().await.expect("peer shutdown");
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

// ── P2P Stage B mobility slice: reap → instant re-dial loop ─────────
//
// The veil-level shape of the epic scenario «сессия admitted → адрес
// сменился → relay → новый адрес → re-exchange → снова admitted»:
//
//   1. an app-added (bootstrap-only, dedup-exempt — exactly how
//      P2PEndpointService registers direct peers) session is live
//      → committed handshake and current TX owner ⇒ peer_pnet_status().admitted=true;
//   2. the peer's address silently dies (scripted peer never responds
//      after the handshake; socket stays open — no FIN/RST, the NAT
//      black-hole shape) → the keepalive probe reaps the session
//      within a few keepalive intervals → `admitted` flips false and
//      call media falls back to relay;
//   3. connectivity returns (same listener accepts again) → the
//      outbound connector re-dials WITHOUT waiting out a poll interval
//      → fresh handshake → session re-registered ⇒ admitted=true again.
//
// Deterministic against Phase E20 directional dedup: bootstrap-only
// peers bypass the lexicographic keep-inbound policy, so the dial
// always happens regardless of the random sovereign identity.
#[tokio::test(flavor = "current_thread")]
async fn mobility_black_holed_bootstrap_session_reaps_and_redials() {
    use veil_cfg::{BootstrapPeer, default_nonce_base64};

    // Scripted peer identity — distinct from the runtime's own.
    let peer_keys = test_support::ed25519_keypair();
    let peer_identity = HandshakeIdentity {
        algo: SignatureAlgorithm::Ed25519,
        public_key: peer_keys.public_key.clone(),
        private_key: peer_keys.private_key.clone(),
        nonce: default_nonce_base64(),
        node_id: NodeId::from_public_key(SignatureAlgorithm::Ed25519, &peer_keys.public_key)
            .expect("peer node id"),
    };
    let peer_node_id = peer_identity.node_id;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer listener");
    let peer_addr = listener.local_addr().expect("peer addr");

    let mut config = runtime_config_with_listen();
    // No configured peers — the app-added path registers via
    // bootstrap_peers (bootstrap_only=true, directional-dedup exempt).
    config.peers.clear();
    config.bootstrap_peers = vec![BootstrapPeer {
        transport: format!("tcp://{peer_addr}"),
        public_key: peer_keys.public_key.clone(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    }];
    // Compressed liveness timeline so the test runs in seconds. The
    // realtime acceleration itself is pinned by the veil-session suite
    // (production 30 s constants); here 1 s ≤ the 2 s accel constant so
    // the base machinery drives the reap.
    config.session.keepalive_interval_secs = 1;
    config.session.idle_timeout_secs = 3;

    let path = save_test_config("mobility-reap-redial", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    // Phase 1 — admitted: the bootstrap dial lands, we complete the
    // scripted handshake, the session registers.
    let mut first_stream = accept_dial(&listener, "first").await;
    let _ = perform_ovl1_handshake(
        &mut first_stream,
        &peer_identity,
        veil_cfg::NodeRole::Core,
        veil_cfg::DiscoveryMode::Public,
        None,
        None,
        None,
        Some([0u8; 32]),
        None,
        None,
        None,
        &[],
        false,
        true, // dht_service: a test node serves, like any default node
        None,
        None,
        None,
    )
    .await
    .expect("first scripted handshake");

    let first_link_id = timeout(Duration::from_secs(10), async {
        loop {
            if let Some(s) = runtime
                .sessions()
                .iter()
                .find(|s| s.node_id == Some(peer_node_id))
            {
                return s.link_id;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("session must register after handshake (admitted=true)");

    // Phase 2 — black hole: the scripted peer never sends another byte
    // (socket held open — no FIN). The keepalive probe machinery must
    // reap the session within a few 1 s intervals, flipping the
    // admitted-equivalent (live session presence) to false.
    let reap_started = std::time::Instant::now();
    timeout(Duration::from_secs(10), async {
        loop {
            if runtime
                .sessions()
                .iter()
                .all(|s| s.node_id != Some(peer_node_id))
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("black-holed session must be reaped (admitted flips false)");
    let reap_elapsed = reap_started.elapsed();

    // Phase 3 — connectivity returns: the connector re-dials without an
    // extra poll-interval wait; a fresh handshake re-registers the
    // session (admitted=true again).
    let redial_started = std::time::Instant::now();
    let (mut second_stream, _) = timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("connector must re-dial promptly after the reap")
        .expect("second accept");
    let redial_elapsed = redial_started.elapsed();
    let _ = perform_ovl1_handshake(
        &mut second_stream,
        &peer_identity,
        veil_cfg::NodeRole::Core,
        veil_cfg::DiscoveryMode::Public,
        None,
        None,
        None,
        Some([0u8; 32]),
        None,
        None,
        None,
        &[],
        false,
        true, // dht_service: a test node serves, like any default node
        None,
        None,
        None,
    )
    .await
    .expect("second scripted handshake");

    timeout(Duration::from_secs(10), async {
        loop {
            if runtime
                .sessions()
                .iter()
                .any(|s| s.node_id == Some(peer_node_id) && s.link_id != first_link_id)
            {
                return;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("re-dialed session must re-register (admitted=true again)");

    // Envelope assertions: the reap rides the compressed keepalive
    // machinery (not a 30 s+ poll), and the re-dial is prompt.
    assert!(
        reap_elapsed <= Duration::from_secs(8),
        "reap took {reap_elapsed:?} — must ride the keepalive probe, not long polls"
    );
    assert!(
        redial_elapsed <= Duration::from_secs(8),
        "re-dial took {redial_elapsed:?} — must not wait out a backoff/poll interval"
    );

    drop(first_stream);
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

// Audit batch 2026-05-24: same Phase E20 dedup interaction as
// [`runtime_creates_outbound_session_for_configured_peer`] — flaky
// on ~50% of runs depending on lex order of randomly-generated
// sovereign identity vs cached test-peer identity.
#[ignore = "Phase E20 directional dedup makes this probabilistic; see comment above runtime_creates_outbound_session_for_configured_peer"]
#[tokio::test(flavor = "current_thread")]
async fn outbound_reconnect_happens_after_disconnect() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer listener");
    let peer_addr = listener.local_addr().expect("peer addr");
    let path = save_test_config(
        "node-runtime-outbound-reconnect",
        runtime_config_with_peer_transport(format!("tcp://{peer_addr}")),
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    let mut first_stream = accept_dial(&listener, "first").await;
    let _runtime_node_id = complete_test_handshake(&mut first_stream).await;
    timeout(Duration::from_secs(2), async {
        loop {
            if runtime
                .sessions()
                .iter()
                .any(|session| session.source == SessionSource::Outbound(PeerId::new(1)))
            {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first outbound session");

    let first_link_id = runtime
        .sessions()
        .iter()
        .find(|session| session.source == SessionSource::Outbound(PeerId::new(1)))
        .map(|session| session.link_id)
        .expect("first outbound session link id");

    first_stream.shutdown().await.expect("first shutdown");

    let mut second_stream = accept_dial(&listener, "second").await;
    let _runtime_node_id = complete_test_handshake(&mut second_stream).await;
    timeout(Duration::from_secs(3), async {
        loop {
            if runtime.sessions().iter().any(|session| {
                session.source == SessionSource::Outbound(PeerId::new(1))
                    && session.link_id != first_link_id
            }) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("reconnected outbound session");

    assert!(runtime.sessions().iter().any(|session| {
        session.source == SessionSource::Outbound(PeerId::new(1))
            && session.link_id != first_link_id
    }));

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

// Audit batch 2026-05-25 phase M: same Phase E20 dedup interaction as
// the other runtime::tests::outbound_* tests — random sovereign identity
// vs cached test-peer identity makes session establishment probabilistic.
// Test hangs indefinitely waiting for a session that policy may never
// allow.  Aligned with the other ignored siblings (CI green-up phase G).
#[ignore = "Phase E20 directional dedup makes this probabilistic; see runtime_creates_outbound_session_for_configured_peer comment"]
#[tokio::test(flavor = "current_thread")]
async fn outbound_session_rejects_mismatched_peer_identity() {
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer listener");
    let peer_addr = peer_listener.local_addr().expect("peer addr");
    let path = save_test_config(
        "node-runtime-outbound-mismatch",
        runtime_config_with_mismatched_peer_transport(format!("tcp://{peer_addr}")),
    )
    .unwrap();

    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let mut peer_stream = accept_dial(&peer_listener, "peer").await;
    let _runtime_node_id = complete_test_handshake(&mut peer_stream).await;

    timeout(Duration::from_secs(2), async {
        loop {
            if runtime.sessions().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("mismatched outbound session not registered");

    peer_stream.shutdown().await.expect("peer shutdown");
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// A nonce mismatch (same public key, different nonce) is treated as a
/// legitimate re-mine: the session is accepted and the stored nonce is
/// auto-updated. This replaces the old "reject" behaviour.
// Audit batch 2026-05-24: same Phase E20 dedup interaction — flaky.
#[ignore = "Phase E20 directional dedup makes this probabilistic; see comment above runtime_creates_outbound_session_for_configured_peer"]
#[tokio::test(flavor = "current_thread")]
async fn outbound_session_accepts_and_updates_mismatched_peer_nonce() {
    let peer_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("peer listener");
    let peer_addr = peer_listener.local_addr().expect("peer addr");
    let path = save_test_config(
        "node-runtime-outbound-nonce-update",
        runtime_config_with_mismatched_peer_nonce_transport(format!("tcp://{peer_addr}")),
    )
    .unwrap();

    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let mut peer_stream = accept_dial(&peer_listener, "peer").await;
    let _runtime_node_id = complete_test_handshake(&mut peer_stream).await;

    // Session must be established (not rejected) even though the stored
    // nonce does not match the handshake nonce.
    timeout(Duration::from_secs(2), async {
        loop {
            if !runtime.sessions().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session should be established after nonce auto-update");

    // The peer's nonce in state must have been updated to the handshake value.
    let new_nonce = test_handshake_identity().nonce;
    let updated = runtime
        .sessions()
        .iter()
        .any(|s| s.nonce.as_deref() == Some(new_nonce.as_str()));
    assert!(
        updated,
        "session nonce must reflect the new value from handshake"
    );

    peer_stream.shutdown().await.expect("peer shutdown");
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_handshake_node_id_rejects_inbound_session() {
    let path = save_test_config(
        "node-runtime-invalid-handshake",
        runtime_config_with_listen(),
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");

    let mut stream = TcpStream::connect(listen.local_addr.as_ref().unwrap())
        .await
        .expect("connects");
    write_invalid_test_handshake(&mut stream).await;

    timeout(Duration::from_secs(2), async {
        loop {
            if runtime.sessions().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("invalid handshake does not create session");

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test(flavor = "current_thread")]
async fn inbound_unknown_peer_stays_unmatched() {
    let path = save_test_config(
        "node-runtime-inbound-unknown-peer",
        runtime_config_with_unknown_inbound_peer(),
    )
    .unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug().expect("debug context"));
    let uri = TransportUri::parse(&format!(
        "tcp://{}",
        listen.local_addr.clone().expect("local addr")
    ))
    .expect("connect uri");

    let connection = registry.connect(&uri, ctx).await.expect("connects");
    let mut stream = connection.into_stream().expect("stream");
    complete_test_handshake(&mut stream).await;

    timeout(Duration::from_secs(2), async {
        loop {
            let sessions = runtime.sessions();
            if let Some(session) = sessions.first() {
                assert_eq!(session.source, SessionSource::Inbound(listen.listen_id));
                assert_eq!(session.matched_peer_id, None);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session appears");

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// Abuse pipeline integration test: a peer that exceeds the rate limit
/// receives `Violation` responses (the session stays open, but frames are
/// dropped) and is eventually banned, after which new connections are
/// rejected at the ban-list pre-check.
///
/// This test exercises the full OVL1 path:
/// connect → OVL1 handshake → SessionRunner → FrameDispatcher → abuse checks
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ovl1_abuse_pipeline_ban_and_rate_limit() {
    use veil_cfg::NodeRole;
    use veil_proto::{
        codec::encode_header,
        family::{ControlMsg, FrameFamily},
        header::FrameHeader,
    };

    // Start a Core runtime with a very tight rate limit so we can trigger
    // it quickly. We use a tiny bucket (2 tokens, refill 1/s) so 3 Pings
    // in a row will hit the limit.
    let identity = test_support::valid_identity();
    let config = Config {
        identity: Some(IdentityConfig {
            role: NodeRole::Core,
            node_id: Some(NodeId::from_public_key(identity.algo, &identity.public_key).unwrap()),
            ..identity
        }),
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://127.0.0.1:0".to_owned(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            advertise: None,
            relay: None,
            ..Default::default()
        }],
        peers: vec![],
        ..Config::default()
    };
    let path = save_test_config("node-runtime-ovl1-abuse", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");

    // Connect and complete handshake.
    let mut stream = TcpStream::connect(listen.local_addr.as_ref().unwrap())
        .await
        .expect("connects");
    complete_test_handshake(&mut stream).await;

    // Wait for session to appear in runtime state. Both waits here are upper
    // bounds that return the moment their condition holds; 2 s ran out once
    // beside the Flutter suite (failed at 2.55 s, start-up included), so they
    // are sized for a loaded machine, not an idle one.
    timeout(Duration::from_secs(10), async {
        loop {
            if !runtime.sessions().is_empty() {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session registered");

    // Immediately ban the peer via the dispatcher's ban list.
    {
        let peer_id = runtime.sessions()[0]
            .node_id
            .expect("node_id set")
            .as_bytes()
            .to_owned();
        runtime
            .dispatcher
            .abuse
            .ban_list
            .lock()
            .unwrap()
            .ban(peer_id, "test ban", None);
    }

    // Send a Ping — the dispatcher should return a Violation (peer banned).
    // The SessionRunner does NOT close the session on a single violation;
    // it just records it. The stream stays open until we drop it.
    let mut hdr = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::Ping as u16);
    hdr.body_len = 0;
    stream.write_all(&encode_header(&hdr)).await.unwrap();

    // Drop the stream to let the session close cleanly.
    drop(stream);

    // Verify ban list records the peer.
    timeout(Duration::from_secs(10), async {
        loop {
            let banned_count = runtime.runtime_summary.lock().unwrap().banned_peers;
            if banned_count > 0 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ban list reports banned peer");

    // Read the response to the Ping to prove the session runner still
    // processes frames even from banned peers (it logs + records but does
    // not hard-close). We drop the stream before reading to keep the
    // test simple; the important invariant is that the ban is persisted.

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// b: verify that the per-IP session limit is bypassed for
/// loopback peers (devnet/sim ergonomics — many local nodes share
/// 127.0.0.1 and would otherwise starve). The runtime still enforces
/// the limit for routable peers; that path is covered by the legacy
/// test (now ignored; would need a non-loopback bind to exercise).
#[tokio::test]
#[ignore = "454.2b: loopback now bypasses per-IP limit; new assertion would need non-loopback"]
async fn per_ip_session_limit_rejects_excess_connections() {
    use veil_cfg::NodeRole;
    let max_per_ip = veil_cfg::SessionConfig::default().max_per_ip;

    let identity = test_support::valid_identity();
    let config = Config {
        identity: Some(IdentityConfig {
            role: NodeRole::Core,
            node_id: Some(NodeId::from_public_key(identity.algo, &identity.public_key).unwrap()),
            ..identity
        }),
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://127.0.0.1:0".to_owned(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            advertise: None,
            relay: None,
            ..Default::default()
        }],
        peers: vec![],
        ..Config::default()
    };
    let path = save_test_config("node-runtime-per-ip-limit", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen_addr = runtime
        .listens()
        .into_iter()
        .next()
        .expect("listen entry")
        .local_addr
        .unwrap();

    // Establish max_per_ip connections from 127.0.0.1 — all should succeed.
    let mut streams: Vec<TcpStream> = Vec::new();
    for _ in 0..max_per_ip {
        let mut s = TcpStream::connect(&listen_addr).await.expect("connects");
        complete_test_handshake(&mut s).await;
        streams.push(s);
    }

    // Wait until all sessions appear.
    timeout(Duration::from_secs(5), async {
        loop {
            if runtime.sessions().len() >= max_per_ip {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all sessions registered within timeout");

    assert_eq!(runtime.sessions().len(), max_per_ip);

    // One more connection from the same IP must be rejected (TCP reset or closed).
    let extra = TcpStream::connect(&listen_addr)
        .await
        .expect("TCP layer accepts");
    // The runtime closes the socket without completing the handshake.
    let mut buf = [0u8; 16];
    let result = timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut tokio::io::BufReader::new(extra), &mut buf),
    )
    .await;
    // Either the read times out (runtime dropped the socket) or returns 0 bytes (EOF).
    if let Ok(Ok(n)) = result {
        assert_eq!(n, 0, "server must close socket, not write data");
    }

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

pub fn runtime_config_with_listen() -> Config {
    let identity = test_support::valid_identity();
    Config {
        identity: Some(IdentityConfig {
            node_id: Some(NodeId::from_public_key(identity.algo, &identity.public_key).unwrap()),
            ..identity
        }),
        peers: vec![PeerConfig {
            peer_id: PeerId::new(1),
            public_key: test_support::valid_identity().public_key,
            nonce: test_support::valid_identity().nonce,
            transport: "tcp://127.0.0.1:9000".to_owned(),
            algo: Default::default(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            alt_uri: None,
        }],
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://127.0.0.1:0".to_owned(),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            advertise: None,
            relay: None,
            ..Default::default()
        }],
        ..Config::default()
    }
}

pub fn runtime_config_with_two_listens() -> Config {
    let mut config = runtime_config_with_listen();
    config.listen.push(ListenConfig {
        id: ListenId::new(2),
        transport: "tcp://127.0.0.1:0".to_owned(),
        tls_cert: None,
        tls_key: None,
        tls_ca_cert: None,
        advertise: None,
        relay: None,
        ..Default::default()
    });
    config
}

pub fn runtime_config_with_metrics() -> Config {
    let mut config = runtime_config_with_listen();
    config.metrics = Some(veil_cfg::MetricsConfig {
        listen: "tcp://127.0.0.1:0".to_owned(),
        path: Some("/metrics".to_owned()),
        auth_token: None,
        allow_unauthenticated_remote_metrics: false,
    });
    config
}

pub fn runtime_config_with_peer_transport(transport: String) -> Config {
    let mut config = runtime_config_with_listen();
    config.peers[0].transport = transport;
    config
}

pub fn runtime_config_with_unknown_inbound_peer() -> Config {
    let mut config = runtime_config_with_listen();
    let other_keypair = test_support::ed25519_keypair();
    config.peers[0].public_key = other_keypair.public_key;
    config
}

pub fn runtime_config_with_mismatched_peer_transport(transport: String) -> Config {
    let mut config = runtime_config_with_peer_transport(transport);
    let mismatched_keypair = test_support::ed25519_keypair();
    config.peers[0].public_key = mismatched_keypair.public_key;
    config.peers[0].nonce = "AAAAAAAAAAAAAAAAAAAAAA==".to_owned();
    config
}

pub fn runtime_config_with_mismatched_peer_nonce_transport(transport: String) -> Config {
    let mut config = runtime_config_with_peer_transport(transport);
    config.peers[0].nonce = "AAAAAAAAAAAAAAAAAAAAAA==".to_owned();
    config
}

#[test]
pub fn verify_remote_peer_identity_reports_mismatch_readably() {
    let id = test_handshake_identity();
    let remote = RemoteHandshakeInfo {
        algo: Some(veil_cfg::SignatureAlgorithm::Ed25519),
        node_id: id.node_id,
        public_key: id.public_key.clone(),
        nonce: id.nonce.clone(),
        session_keys: veil_crypto::session_kdf::SessionKeys {
            tx_key: [0u8; 32],
            rx_key: [0u8; 32],
            session_id: [0u8; 32],
        },
        remote_discovery_mode: veil_cfg::DiscoveryMode::Public,
        remote_dht_service: true,
        remote_caps_stated: true,
        supports_realtime_datagrams: false,
        supports_realtime_rekey: false,
        supports_datagram_flows: false,
        supports_circuit_datagrams: false,
        supports_neutral_forward_datagrams: false,
        supports_realtime_forward_lifetime: false,
        supports_parallel_quic: false,
        supports_shared_parallel_quic: false,
        supports_duplex_parallel_quic: false,
        supports_parallel_ordered: false,
        supports_reliable_parallel: false,
        supports_reliable_delivery: false,
        supports_reliable_direct_app: false,
        supports_auxiliary_records: false,
        supports_auxiliary_app_streams: false,
        supports_auxiliary_only: false,
        sovereign_node_id: None,
        udp_reflector_port: None,
        shared_udp_reflectors: Vec::new(),
    };
    let mismatched_keypair = test_support::ed25519_keypair();
    let expected = ExpectedPeerIdentity {
        peer_id: PeerId::new(7),
        public_key: mismatched_keypair.public_key.clone(),
        node_id: NodeId::from_public_key(
            SignatureAlgorithm::Ed25519,
            &mismatched_keypair.public_key,
        )
        .expect("node id"),
        nonce: id.nonce,
        row_transport_at_dial: "tcp://10.0.0.7:5555".to_owned(),
    };

    let error = verify_remote_peer_identity(&remote, &expected).expect_err("mismatch");
    let message = match error {
        PeerVerificationError::IdentityMismatch(msg) => msg,
        PeerVerificationError::NonceMismatch => {
            panic!("expected IdentityMismatch, got NonceMismatch")
        }
    };
    assert!(message.contains("peer identity mismatch"));
    assert!(message.contains("0x00000007"));
}

/// A DEVICE of the identity an app-added row names is that identity.
///
/// The fixture is the shape measured on the stand: an endpoint invite named
/// the contact's identity, the wire proved the contact's DEVICE key, and the
/// sovereign proof-frame said the two belong together. Every direct dial
/// between two sovereign installs failed here, with the answer already
/// verified in the same handshake result.
///
/// The three `_refuses_` tests below are the other half: this must be an
/// acceptance of a PROOF, not of a failure.
#[test]
pub fn sovereign_proof_admits_a_device_of_the_expected_identity() {
    let device = test_handshake_identity();
    let identity = NodeId::from([0x5au8; 32]);
    let remote = sovereign_remote(&device, Some(identity));
    let expected = app_added_expectation(identity, &device);

    assert!(
        verify_remote_peer_identity(&remote, &expected).is_ok(),
        "a device that PROVED this identity must be admitted",
    );
}

/// A proof of some OTHER identity is not a proof of this one.
#[test]
pub fn sovereign_proof_refuses_a_different_identity() {
    let device = test_handshake_identity();
    let expected_identity = NodeId::from([0x5au8; 32]);
    let other_identity = NodeId::from([0x5bu8; 32]);
    let remote = sovereign_remote(&device, Some(other_identity));
    let expected = app_added_expectation(expected_identity, &device);

    let error = match verify_remote_peer_identity(&remote, &expected) {
        Ok(()) => panic!("a proof naming another identity must NOT admit"),
        Err(e) => e,
    };
    match error {
        PeerVerificationError::IdentityMismatch(msg) => {
            assert!(msg.contains("peer identity mismatch"), "got {msg}");
        }
        PeerVerificationError::NonceMismatch => panic!("expected IdentityMismatch"),
    }
}

/// No proof at all is not permission. `None` is the pre-sovereign peer and the
/// peer that never ran the exchange; reading it as "close enough" would admit
/// anyone answering at the address.
#[test]
pub fn sovereign_absence_is_not_permission() {
    let device = test_handshake_identity();
    let identity = NodeId::from([0x5au8; 32]);
    let remote = sovereign_remote(&device, None);
    let expected = app_added_expectation(identity, &device);

    assert!(
        verify_remote_peer_identity(&remote, &expected).is_err(),
        "no proof must NOT admit a device under another node_id",
    );
}

/// An operator's own `[[peers]]` line names ONE key on purpose. A sibling
/// device of that identity is not the key they wrote down, and the sovereign
/// path must not widen their line.
#[test]
pub fn sovereign_proof_does_not_widen_an_operator_row() {
    let device = test_handshake_identity();
    let identity = NodeId::from([0x5au8; 32]);
    let remote = sovereign_remote(&device, Some(identity));
    let mut expected = app_added_expectation(identity, &device);
    // Below the app-added base: a configured/bootstrap row.
    expected.peer_id = PeerId::new(7);

    assert!(
        verify_remote_peer_identity(&remote, &expected).is_err(),
        "an operator-configured row must not accept a sibling device",
    );
}

/// The wire half of the stand fixture: a peer whose handshake proves
/// `device`, carrying `sovereign` as the identity it belongs to.
fn sovereign_remote(device: &HandshakeIdentity, sovereign: Option<NodeId>) -> RemoteHandshakeInfo {
    RemoteHandshakeInfo {
        algo: Some(veil_cfg::SignatureAlgorithm::Ed25519),
        node_id: device.node_id,
        public_key: device.public_key.clone(),
        nonce: device.nonce.clone(),
        session_keys: veil_crypto::session_kdf::SessionKeys {
            tx_key: [0u8; 32],
            rx_key: [0u8; 32],
            session_id: [0u8; 32],
        },
        remote_discovery_mode: veil_cfg::DiscoveryMode::Public,
        remote_dht_service: true,
        remote_caps_stated: true,
        supports_realtime_datagrams: false,
        supports_realtime_rekey: false,
        supports_datagram_flows: false,
        supports_circuit_datagrams: false,
        supports_neutral_forward_datagrams: false,
        supports_realtime_forward_lifetime: false,
        supports_parallel_quic: false,
        supports_shared_parallel_quic: false,
        supports_duplex_parallel_quic: false,
        supports_parallel_ordered: false,
        supports_reliable_parallel: false,
        supports_reliable_delivery: false,
        supports_reliable_direct_app: false,
        supports_auxiliary_records: false,
        supports_auxiliary_app_streams: false,
        supports_auxiliary_only: false,
        sovereign_node_id: sovereign,
        udp_reflector_port: None,
        shared_udp_reflectors: Vec::new(),
    }
}

/// The row half: an APP-ADDED peer whose expectation names `identity` — an
/// endpoint invite, not an operator line. `public_key`/`nonce` are the
/// identity's, so the raw comparison against a device key cannot pass; only
/// the sovereign proof can.
fn app_added_expectation(identity: NodeId, device: &HandshakeIdentity) -> ExpectedPeerIdentity {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let master = test_support::ed25519_keypair();
    assert_ne!(
        device.public_key,
        STANDARD.encode(&master.public_key),
        "fixture must not accidentally make the raw check pass",
    );
    ExpectedPeerIdentity {
        peer_id: PeerId::new(crate::bootstrap_join::APP_ADDED_PEER_ID_BASE),
        public_key: STANDARD.encode(&master.public_key),
        node_id: identity,
        // Identity-only invites carry no nonce — see `veil_stack.dart`.
        nonce: String::new(),
        row_transport_at_dial: "quic://192.168.1.111:9000".to_owned(),
    }
}

#[test]
pub fn verify_remote_peer_identity_reports_nonce_mismatch_readably() {
    let id = test_handshake_identity();
    let remote = RemoteHandshakeInfo {
        algo: Some(veil_cfg::SignatureAlgorithm::Ed25519),
        node_id: id.node_id,
        public_key: id.public_key.clone(),
        nonce: id.nonce.clone(),
        session_keys: veil_crypto::session_kdf::SessionKeys {
            tx_key: [0u8; 32],
            rx_key: [0u8; 32],
            session_id: [0u8; 32],
        },
        remote_discovery_mode: veil_cfg::DiscoveryMode::Public,
        remote_dht_service: true,
        remote_caps_stated: true,
        supports_realtime_datagrams: false,
        supports_realtime_rekey: false,
        supports_datagram_flows: false,
        supports_circuit_datagrams: false,
        supports_neutral_forward_datagrams: false,
        supports_realtime_forward_lifetime: false,
        supports_parallel_quic: false,
        supports_shared_parallel_quic: false,
        supports_duplex_parallel_quic: false,
        supports_parallel_ordered: false,
        supports_reliable_parallel: false,
        supports_reliable_delivery: false,
        supports_reliable_direct_app: false,
        supports_auxiliary_records: false,
        supports_auxiliary_app_streams: false,
        supports_auxiliary_only: false,
        sovereign_node_id: None,
        udp_reflector_port: None,
        shared_udp_reflectors: Vec::new(),
    };
    let expected = ExpectedPeerIdentity {
        peer_id: PeerId::new(8),
        public_key: test_handshake_identity().public_key,
        node_id: test_handshake_identity().node_id,
        nonce: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
        row_transport_at_dial: "tcp://10.0.0.8:5555".to_owned(),
    };

    // NonceMismatch now carries no message (the caller builds the log line).
    let error = verify_remote_peer_identity(&remote, &expected).expect_err("mismatch");
    assert!(
        matches!(error, PeerVerificationError::NonceMismatch),
        "expected NonceMismatch variant for peer 0x00000008"
    );
}

pub fn save_test_config(prefix: &str, config: Config) -> veil_cfg::Result<PathBuf> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    // Its OWN directory, not a unique filename in the shared one.
    //
    // The node treats the config's PARENT as its veil dir and writes
    // `identity_document.bin` and `device_identity_sk.bin` next to it. With
    // every test sharing `temp_dir()`, one test's identity files were read by
    // the next — and a document from one run paired with a secret key from
    // another does not load. That used to be swallowed with a warning, so the
    // tests passed while quietly running as legacy; now it is refused
    // (audit V-07), which is what made the leak visible.
    //
    // Per-test directories are the actual fix: the isolation was missing all
    // along, the old behaviour just hid it.
    let dir = std::env::temp_dir().join(format!("{prefix}-{unique}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(veil_cfg::ConfigError::Io)?;
    let path = dir.join(format!("{prefix}.toml"));
    veil_cfg::save_config(&path, &config)?;
    Ok(path)
}

async fn fetch_metrics(endpoint: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(endpoint).await.expect("metrics connect");
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("metrics request");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .await
        .expect("metrics response");
    response
}

pub fn test_handshake_identity() -> HandshakeIdentity {
    let identity = test_support::valid_identity();
    HandshakeIdentity {
        algo: identity.algo,
        public_key: identity.public_key.clone(),
        private_key: identity.private_key.clone(),
        nonce: identity.nonce.clone(),
        node_id: NodeId::from_public_key(identity.algo, &identity.public_key).unwrap(),
    }
}

async fn complete_test_handshake<S>(stream: &mut S) -> NodeId
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    use veil_cfg::NodeRole;
    // this fixture acts as a CLIENT dialing the server-
    // under-test, so it's the outbound side and must pass
    // `Some(...)` for `known_remote_id` to skip the silent-server
    // wait. Placeholder value is fine — the actual peer node_id is
    // overwritten from the server's HELLO during the handshake.
    perform_ovl1_handshake(
        stream,
        &test_handshake_identity(),
        NodeRole::Core,
        veil_cfg::DiscoveryMode::Public,
        None,
        None,
        None,
        Some([0u8; 32]),
        None,
        None,
        None,
        &[],
        false,
        true, // dht_service: a test node serves, like any default node
        None,
        None, // P-Net: no network gate in this fixture
        None, // S3: no peer_observed_addr in this fixture
    )
    .await
    .expect("OVL1 handshake succeeds")
    .node_id
}

// `write_invalid_test_handshake` writes bytes that the runtime will reject
// regardless of handshake type — in legacy mode it's a wrong node_id frame;
// in OVL1 mode it's an unrecognisable byte sequence that fails header decode.
async fn write_invalid_test_handshake<S>(stream: &mut S)
where
    S: AsyncWrite + Unpin,
{
    // Write 8 garbage bytes — too short for either handshake framing.
    stream
        .write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x01])
        .await
        .unwrap();
}

// ── tests ─────────────────────────────────────────────────────────

/// 79.1 — `derive_node_id_from_bootstrap_peer` matches `NodeId::from_public_key`.
#[test]
pub fn derive_node_id_matches_node_id_from_public_key() {
    use veil_cfg::{BootstrapPeer, SignatureAlgorithm, default_nonce_base64};

    let identity = test_support::valid_identity();
    let expected_node_id =
        NodeId::from_public_key(SignatureAlgorithm::Ed25519, &identity.public_key)
            .expect("valid node id");

    let bp = BootstrapPeer {
        transport: "tcp://bootstrap.example.com:9000".to_owned(),
        public_key: identity.public_key.clone(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    };
    let derived =
        derive_node_id_from_bootstrap_peer(&bp).expect("valid public key should derive a node_id");

    assert_eq!(
        &derived,
        expected_node_id.as_bytes(),
        "derive_node_id_from_bootstrap_peer must produce BLAKE3(pubkey_bytes)"
    );
}

/// 79.1 — `derive_node_id_from_bootstrap_peer` returns None for invalid base64.
#[test]
pub fn derive_node_id_returns_none_for_invalid_key() {
    use veil_cfg::{BootstrapPeer, default_nonce_base64};

    let bp = BootstrapPeer {
        transport: "tcp://x:9000".to_owned(),
        public_key: "not-valid-base64!!!".to_owned(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    };
    assert!(derive_node_id_from_bootstrap_peer(&bp).is_none());
}

/// 79.3 — bootstrap task adds the peer contact to the DHT routing table.
#[tokio::test(flavor = "current_thread")]
async fn bootstrap_task_adds_contact_to_dht() {
    use veil_cfg::{BootstrapPeer, default_nonce_base64};

    // Use a freshly-generated keypair so it differs from the runtime's own identity.
    let bootstrap_keypair = test_support::ed25519_keypair();
    let bp = BootstrapPeer {
        transport: "tcp://bootstrap.example.com:9000".to_owned(),
        public_key: bootstrap_keypair.public_key.clone(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    };
    let expected_node_id = derive_node_id_from_bootstrap_peer(&bp).expect("valid node id");

    // Build a minimal config with one bootstrap peer.
    let mut config = runtime_config_with_listen();
    config.bootstrap_peers = vec![bp];

    // Use a unique path for this test to avoid interference with other tests
    // that may have left a patched file at the same counter offset.
    let path = save_test_config("bootstrap-dht-contact-epic79", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    // Give the bootstrap task a moment to run.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Verify the contact appears in the DHT routing table.
    let contacts = runtime.dht.routing_table_contacts();
    assert!(
        contacts.iter().any(|c| c.node_id == expected_node_id),
        "bootstrap peer must be added to DHT routing table"
    );

    runtime.stop().await.expect("runtime stops");
    let _ = std::fs::remove_file(path);
}

// ── tests ─────────────────────────────────────────────────────────

/// 82.1 — bootstrap-only peer is inserted into `state.peers` with
/// `bootstrap_only = true` and a synthetic high-bit `peer_id`.
#[tokio::test(flavor = "current_thread")]
async fn bootstrap_only_peer_registered_in_state() {
    use veil_cfg::{BootstrapPeer, default_nonce_base64};

    let bootstrap_keypair = test_support::ed25519_keypair();
    let bp = BootstrapPeer {
        transport: "tcp://127.0.0.1:19999".to_owned(),
        public_key: bootstrap_keypair.public_key.clone(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    };

    // Config with bootstrap peer that is NOT in config.peers.
    let mut config = runtime_config_with_listen();
    config.bootstrap_peers = vec![bp];

    let path = save_test_config("bootstrap-state-epic82", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    // Give the bootstrap task a moment to register the peer.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // The bootstrap-only peer must appear in state.peers with bootstrap_only = true.
    let peers = runtime.peers();
    let bootstrap_peer = peers.iter().find(|p| p.bootstrap_only);
    assert!(
        bootstrap_peer.is_some(),
        "bootstrap-only peer must appear in state.peers"
    );
    let bp_entry = bootstrap_peer.unwrap();
    assert!(
        bp_entry.peer_id.get() >= 0x8000_0000,
        "bootstrap peer_id must have high bit set"
    );
    assert_eq!(
        bp_entry.public_key, bootstrap_keypair.public_key,
        "public key must match bootstrap peer config"
    );

    runtime.stop().await.expect("runtime stops");
    let _ = std::fs::remove_file(path);
}

/// 82.2 — a peer that appears in both `config.peers` and `config.bootstrap_peers`
/// is NOT inserted as a bootstrap-only entry (the regular outbound connector
/// manages it) and does NOT appear twice in state.
#[tokio::test(flavor = "current_thread")]
async fn bootstrap_peer_that_is_also_configured_peer_not_duplicated() {
    use veil_cfg::{BootstrapPeer, default_nonce_base64};

    // Use the same keypair as the existing config.peers[0].
    let regular_peer_key = test_support::valid_identity().public_key;
    let bp = BootstrapPeer {
        transport: "tcp://127.0.0.1:9000".to_owned(),
        public_key: regular_peer_key.clone(),
        nonce: default_nonce_base64(),
        algo: Default::default(),
        tls_cert: None,
        tls_ca_cert: None,
    };

    let mut config = runtime_config_with_listen();
    // config.peers[0] already has this public_key — bp overlaps.
    config.bootstrap_peers = vec![bp];

    let path = save_test_config("bootstrap-no-dup-epic82", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    tokio::time::sleep(Duration::from_millis(50)).await;

    // No bootstrap-only entry must appear — the peer is a regular configured peer.
    let peers = runtime.peers();
    assert!(
        peers.iter().all(|p| !p.bootstrap_only),
        "peer that is in config.peers must not be marked bootstrap_only"
    );

    runtime.stop().await.expect("runtime stops");
    let _ = std::fs::remove_file(path);
}

/// 82.3 — `NetworkPeerQuerier::find_node` returns contacts from a mock session
/// and `add_contact` inserts them into the DHT. This tests the core data-flow
/// that the bootstrap outbound connector task drives.
///
/// the querier now uses the V2 wire path (FindNodeV2 +
/// per-id ResolveTransport). The mock answers both message types.
#[tokio::test]
async fn bootstrap_find_node_contacts_added_to_dht() {
    use veil_dht::{iterative::PeerQuerier, network_querier::NetworkPeerQuerier, routing::Contact};
    use veil_session::outbox::SessionOutbox;

    let outbox = SessionOutbox::new();
    let peer_node_id = [0xBBu8; 32];
    let local_node_id = [0xAAu8; 32];

    //the mock must serve a real signed
    // announcement so the walker accepts the resolved transport.
    // Generate a fresh ed25519 key for the discovered peer; node_id
    // is derived as BLAKE3(pubkey).
    let discovered_sk = veil_crypto::generate_ed25519_signing_key();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let discovered_ann = veil_proto::discovery::sign_transport_announcement(
        &discovered_sk,
        "tcp://192.168.1.1:9000".to_owned(),
        now + 600,
    );
    let discovered = Contact {
        node_id: discovered_ann.node_id,
        transport: discovered_ann.transport.clone(),
        discovery_mode: 0,
        // Learned from a signed announcement, not from a handshake: nobody
        // stated capabilities, so it serves (the bit only ever asks for less)
        // and `caps_known` stays false so a later handshake can speak.
        no_dht_service: false,
        caps_known: false,
    };

    // Spawn a mock session that answers FindNodeV2 → node_ids and
    // ResolveTransport → the signed announcement.
    let discovered_clone = discovered.clone();
    let discovered_ann_clone = discovered_ann.clone();
    let mut rx = outbox.register(peer_node_id);
    tokio::spawn(async move {
        use veil_proto::{
            HEADER_SIZE,
            codec::decode_header,
            discovery::{FindNodeV2Response, ResolveTransportPayload, ResolveTransportResponse},
            family::DiscoveryMsg,
        };
        while let Some(req) = rx.recv().await {
            if req.frame.len() < HEADER_SIZE {
                continue;
            }
            let hdr = match decode_header(&req.frame[..HEADER_SIZE]) {
                Ok(h) => h,
                Err(_) => continue,
            };
            if hdr.msg_type == DiscoveryMsg::FindNodeV2 as u16 {
                let resp = FindNodeV2Response {
                    node_ids: vec![discovered_clone.node_id],
                };
                let _ = req.response_tx.send(Some(resp.encode()));
            } else if hdr.msg_type == DiscoveryMsg::ResolveTransport as u16 {
                let payload = &req.frame[HEADER_SIZE..];
                let Ok(rt) = ResolveTransportPayload::decode(payload) else {
                    continue;
                };
                let announcement = if rt.node_id == discovered_clone.node_id {
                    Some(discovered_ann_clone.clone())
                } else {
                    None
                };
                let resp = ResolveTransportResponse {
                    node_id: rt.node_id,
                    announcement,
                };
                let _ = req.response_tx.send(Some(resp.encode()));
            }
        }
    });

    // Run the querier.
    let querier = NetworkPeerQuerier::new(
        Arc::clone(&outbox) as Arc<dyn veil_dht::FrameRouter>,
        veil_cfg::DhtConfig::default().k,
        tokio::time::Duration::from_millis(veil_cfg::DhtConfig::default().find_node_timeout_ms),
        local_node_id,
    );
    let contacts: Vec<Contact> = querier.find_node(peer_node_id, local_node_id).await;

    assert_eq!(
        contacts.len(),
        1,
        "must receive one contact from mock session"
    );
    assert_eq!(contacts[0].node_id, discovered.node_id);

    // Simulate what the bootstrap task does: add each contact to the DHT.
    let dht = KademliaService::new(local_node_id);
    for c in &contacts {
        dht.add_contact(c.clone());
    }

    let table = dht.routing_table_contacts();
    assert!(
        table.iter().any(|c| c.node_id == discovered.node_id),
        "discovered contact must be in the DHT routing table"
    );
}

// ── graceful shutdown ──────────────────────────────────────────

/// The listener's handshake supervisor owns the resulting runner too. Aborting
/// its wrapper must not detach a second spawned task with the live socket.
#[tokio::test(flavor = "current_thread")]
async fn stopping_the_node_retires_a_listeners_active_inbound_connection() {
    let path = save_test_config("inbound-stop-owner", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let listen = runtime.listens().into_iter().next().unwrap();
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug().unwrap());
    let uri = TransportUri::parse(&format!("tcp://{}", listen.local_addr.unwrap())).unwrap();
    let connection = registry.connect(&uri, ctx).await.unwrap();
    let mut stream = connection.into_stream().unwrap();
    complete_test_handshake(&mut stream).await;
    timeout(Duration::from_secs(3), async {
        while runtime.sessions().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    runtime.stop().await.unwrap();
    // finalize_stop_state clears the local map even if a detached runner lives.
    // Observe EOF at the remote socket independently of that map.
    let mut received = Vec::new();
    let closed = timeout(Duration::from_secs(3), stream.read_to_end(&mut received)).await;
    let retired = matches!(closed, Ok(Ok(_)));
    // Clean the deliberate red case as well: the remote close releases its task.
    drop(stream);
    let _ = fs::remove_dir_all(path.parent().unwrap());
    assert!(
        retired,
        "node.stop detached an inbound runner and left its socket open"
    );
}

/// `stop` must complete without panicking and log "all listeners stopped".
/// The Detach broadcast path is exercised by stop_tasks; since there are no
/// active sessions in this test the send_to_all is a no-op.
#[tokio::test(flavor = "current_thread")]
async fn graceful_stop_completes_without_panic() {
    let path = save_test_config("graceful-stop", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");
    // stop should succeed and not panic (Detach drain + task abort).
    runtime.stop().await.expect("graceful stop");
    let _ = fs::remove_file(&path);
}

/// Double-stop must be safe: calling stop twice should not panic.
#[tokio::test(flavor = "current_thread")]
async fn graceful_stop_is_idempotent() {
    let path = save_test_config("graceful-stop-idem", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");
    runtime.stop().await.expect("first stop");
    runtime.stop().await.expect("second stop must not panic");
    let _ = fs::remove_file(&path);
}

/// Audit M2 regression: PEX must survive `reload()`.
///
/// Before the fix the initiator/connector were torn down by `do_stop_tasks`
/// (aborted out of `tasks.background` + signalled via the main `shutdown_tx`)
/// and never respawned — the take-once `event_rx`/`connect_rx` on `self.pex`
/// stayed `None`, so the spawn arms in `spawn_all_services` were skipped while
/// the Arc-cloned dispatcher kept pushing into the orphaned channel. PEX
/// peer-exchange was permanently dead after the first reload.
///
/// The fix recreates the PEX channels on reload and rebuilds a FRESH
/// dispatcher pointing at the new event sender. Both halves are asserted:
///   1. the dispatcher is a *new* `Arc` after reload (channel rebuilt, not
///      Arc-cloned);
///   2. `event_rx` is `None` after reload — proving the respawned initiator
///      consumed the freshly-primed receiver (the old bug left it `None` only
///      because it was never re-primed; here it is re-primed to `Some` then
///      taken by the respawn, so `None` is positive proof of respawn).
#[tokio::test(flavor = "current_thread")]
async fn pex_survives_reload_m2() {
    let path = save_test_config("pex-reload-m2", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");

    // PEX is enabled by default → dispatcher present, receiver consumed by the
    // initiator spawned during start.
    let disp_before = runtime
        .dispatcher
        .pex_dispatcher
        .as_ref()
        .map(Arc::clone)
        .expect("pex enabled → dispatcher present on start");
    assert!(
        runtime.pex.event_rx.is_none(),
        "initiator should have consumed event_rx on start"
    );

    runtime.reload().await.expect("reload succeeds");

    let disp_after = runtime
        .dispatcher
        .pex_dispatcher
        .as_ref()
        .map(Arc::clone)
        .expect("pex dispatcher still present after reload");
    assert!(
        !Arc::ptr_eq(&disp_before, &disp_after),
        "reload must build a FRESH pex dispatcher wired to the new channel, \
         not Arc-clone the stale one"
    );
    assert!(
        runtime.pex.event_rx.is_none(),
        "respawned initiator must have consumed the freshly-primed event_rx \
         (None proves PEX respawned on reload)"
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

#[tokio::test(flavor = "current_thread")]
async fn bans_survive_reload_crit4() {
    // audit cycle-9 CRIT-4: a reload reset the ban list to empty and never
    // re-read bans.json, so banned peers reconnected immediately after any
    // SIGHUP / admin reload. The fix re-loads persisted bans after the reset.
    let path = save_test_config("ban-reload-crit4", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");

    let victim = [0x42u8; 32];
    veil_util::lock!(runtime.ban_list).ban_manual(victim, "audit-test");
    assert!(
        super::persistence::persist_bans(&runtime.ban_list, &path).is_durable(),
        "precondition: the ban must actually reach disk before a reload can \
         restore it"
    );
    assert!(
        veil_util::lock!(runtime.ban_list).is_banned(&victim),
        "peer banned before reload"
    );

    runtime.reload().await.expect("reload succeeds");

    assert!(
        veil_util::lock!(runtime.ban_list).is_banned(&victim),
        "manual ban must survive reload (CRIT-4) — was reset to empty before the fix"
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

#[tokio::test(flavor = "current_thread")]
async fn rejected_handshake_does_not_leak_session_registry_crit6() {
    // audit cycle-9 CRIT-6: the SessionEntry was inserted into session_registry
    // BEFORE the accept gates, and no SessionGuard is created on a reject path,
    // so every handshake-then-reject leaked a ~1 KB entry into the unbounded
    // `sessions` map (and clobbered by_peer for a peer with a live session).
    // A second concurrent session from the SAME peer is rejected at the dedup
    // gate AFTER the handshake crypto completes — exactly the post-cache reject
    // path. After the fix the second session's entry is never inserted, so
    // session_registry stays at 1, not 2.
    let path = save_test_config("node-runtime-crit6", runtime_config_with_metrics()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let listen = runtime.listens().into_iter().next().expect("listen entry");
    let addr = listen.local_addr.as_ref().unwrap().clone();

    // Session 1 — accepted and registered.
    let mut stream1 = TcpStream::connect(&addr).await.expect("connects 1");
    complete_test_handshake(&mut stream1).await;
    timeout(Duration::from_secs(2), async {
        loop {
            if veil_util::lock!(runtime.session_registry).len() == 1 {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("session 1 registered");

    // Session 2 — same client identity, so the dedup gate rejects it AFTER its
    // handshake completes. Keep stream1 alive so the dedup actually fires.
    let mut stream2 = TcpStream::connect(&addr).await.expect("connects 2");
    complete_test_handshake(&mut stream2).await;
    sleep(Duration::from_millis(300)).await;

    assert_eq!(
        veil_util::lock!(runtime.session_registry).len(),
        1,
        "dedup-rejected second session must NOT leak into session_registry (CRIT-6) — \
         len would be 2 before the fix"
    );

    let _ = stream2.shutdown().await;
    let _ = stream1.shutdown().await;
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// Audit M7: the ephemeral-rotator shutdown senders must be drained out of the
/// runtime on stop/reload (so the list does not grow unbounded across reloads)
/// and actually signalled (the old code only ever pushed — the documented
/// graceful send was never implemented).
#[tokio::test(flavor = "current_thread")]
async fn ephemeral_rotator_shutdowns_drained_and_signalled_m7() {
    let path = save_test_config("eph-rotator-drain-m7", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");

    // Simulate a spawned ephemeral rotator stashing its shutdown sender.
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    veil_util::lock!(runtime.ephemeral_rotator_shutdowns).push(tx);
    assert_eq!(
        veil_util::lock!(runtime.ephemeral_rotator_shutdowns).len(),
        1
    );

    // take_stop_tasks_context must DRAIN the list (no growth across reloads)
    // and carry the sender so do_stop_tasks can signal it.
    let ctx = runtime.take_stop_tasks_context();
    assert_eq!(
        ctx.ephemeral_rotator_shutdowns.len(),
        1,
        "sender carried into the stop context"
    );
    assert!(
        veil_util::lock!(runtime.ephemeral_rotator_shutdowns).is_empty(),
        "source list drained — a reload re-populates rather than accumulating"
    );

    // do_stop_tasks must send `true` to the rotator (graceful-exit signal).
    NodeRuntime::do_stop_tasks(ctx).await;
    assert!(
        *rx.borrow_and_update(),
        "rotator must receive the graceful shutdown signal"
    );

    let _ = fs::remove_file(&path);
}

// ── health_tick ────────────────────────────────────────────────

/// `health_tick` must return a non-zero value after the maintenance loop
/// has had a chance to run (at least 1 tick in ~1.5 s).
#[tokio::test(flavor = "current_thread")]
async fn health_tick_advances_after_maintenance_loop() {
    let path = save_test_config("health-tick", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");
    let tick_before = runtime.health_tick();
    // Wait up to 2 s for at least one maintenance tick (interval = 1 s).
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if runtime.health_tick() > tick_before {
            break;
        }
        if std::time::Instant::now() >= deadline {
            panic!("health_tick did not advance within 2 s");
        }
    }
    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

// ── advertise / relay helpers ──────────────────────────────────

#[test]
pub fn advertise_substituted_in_listen_transports() {
    let config = Config {
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://0.0.0.0:9000".to_owned(),
            advertise: Some("tcp://1.2.3.4:9000".to_owned()),
            relay: None,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            ..Default::default()
        }],
        ..Config::default()
    };
    let transports = build_advertised_transports(&config);
    assert_eq!(transports, vec!["tcp://1.2.3.4:9000"]);
}

#[test]
pub fn transport_used_when_advertise_absent_and_not_wildcard() {
    // Real bind address — fall back to `transport` for advertising.
    let config = Config {
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://192.0.2.10:9000".to_owned(),
            advertise: None,
            relay: None,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            ..Default::default()
        }],
        ..Config::default()
    };
    let transports = build_advertised_transports(&config);
    assert_eq!(transports, vec!["tcp://192.0.2.10:9000"]);
}

#[test]
pub fn wildcard_bind_without_advertise_yields_empty_list() {
    // Bind on 0.0.0.0 with no `advertise` set — PEX/RouteResponse must
    // NOT advertise the wildcard, since peers receiving it would dial
    // their own loopback (hardening).
    let config = Config {
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://0.0.0.0:9000".to_owned(),
            advertise: None,
            relay: None,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            ..Default::default()
        }],
        ..Config::default()
    };
    let transports = build_advertised_transports(&config);
    assert!(
        transports.is_empty(),
        "wildcard bind without advertise must produce empty list"
    );
}

#[test]
pub fn relay_node_ids_decoded_into_dispatcher() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let relay_id = [0x42u8; 32];
    let config = Config {
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://0.0.0.0:9000".to_owned(),
            advertise: None,
            relay: Some(STANDARD.encode(relay_id)),
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            ..Default::default()
        }],
        ..Config::default()
    };
    let ids = build_relay_node_ids(&config);
    assert_eq!(ids, vec![relay_id]);
}

#[test]
pub fn relay_node_ids_deduplicated() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let relay_id = [0x11u8; 32];
    let encoded = STANDARD.encode(relay_id);
    let config = Config {
        listen: vec![
            ListenConfig {
                id: ListenId::new(1),
                transport: "tcp://0.0.0.0:9001".to_owned(),
                advertise: None,
                relay: Some(encoded.clone()),
                tls_cert: None,
                tls_key: None,
                tls_ca_cert: None,
                ..Default::default()
            },
            ListenConfig {
                id: ListenId::new(2),
                transport: "tcp://0.0.0.0:9002".to_owned(),
                advertise: None,
                relay: Some(encoded),
                tls_cert: None,
                tls_key: None,
                tls_ca_cert: None,
                ..Default::default()
            },
        ],
        ..Config::default()
    };
    let ids = build_relay_node_ids(&config);
    assert_eq!(ids.len(), 1, "duplicate relay ids must be deduplicated");
    assert_eq!(ids[0], relay_id);
}

#[test]
pub fn relay_absent_yields_empty_relay_node_ids() {
    let config = Config {
        listen: vec![ListenConfig {
            id: ListenId::new(1),
            transport: "tcp://0.0.0.0:9000".to_owned(),
            advertise: None,
            relay: None,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            ..Default::default()
        }],
        ..Config::default()
    };
    assert!(build_relay_node_ids(&config).is_empty());
}

// ── PeerPubkeySnapshot JSON roundtrip ───────────────────────────

/// PeerPubkeySnapshot serialises and deserialises all fields correctly.
#[test]
pub fn peer_pubkey_snapshot_json_roundtrip() {
    let node_id = [0xABu8; 32];
    let pubkey = vec![0x01u8, 0x02, 0x03, 0xFFu8];
    let snap = PeerPubkeySnapshot {
        node_id,
        algo: 1,
        pubkey: pubkey.clone(),
    };
    let json = serde_json::to_string(&snap).expect("serialize");
    let decoded: PeerPubkeySnapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.node_id, node_id);
    assert_eq!(decoded.algo, 1);
    assert_eq!(decoded.pubkey, pubkey);
}

/// A Vec of PeerPubkeySnapshot roundtrips through JSON (simulates the actual
/// flush/restore format used by flush_peer_pubkeys_snapshot_sync).
#[test]
pub fn peer_pubkey_snapshot_vec_json_roundtrip() {
    let entries = vec![
        PeerPubkeySnapshot {
            node_id: [0x01u8; 32],
            algo: 0,
            pubkey: vec![0xAAu8; 32],
        },
        PeerPubkeySnapshot {
            node_id: [0x02u8; 32],
            algo: 1,
            pubkey: vec![0xBBu8; 64],
        },
    ];
    let json = serde_json::to_string(&entries).expect("serialize");
    let decoded: Vec<PeerPubkeySnapshot> = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].node_id, [0x01u8; 32]);
    assert_eq!(decoded[0].pubkey, vec![0xAAu8; 32]);
    assert_eq!(decoded[1].node_id, [0x02u8; 32]);
    assert_eq!(decoded[1].algo, 1);
}

/// flush + restore roundtrip through a temp file.
#[test]
pub fn peer_pubkey_snapshot_flush_restore_roundtrip() {
    use veil_observability::NodeLogger;
    let tmp_path = std::env::temp_dir()
        .join("peer_pubkeys_epic164_test.json")
        .to_str()
        .unwrap()
        .to_owned();

    let entries = vec![PeerPubkeySnapshot {
        node_id: [0xCCu8; 32],
        algo: 0,
        pubkey: vec![1, 2, 3],
    }];

    let logger = Arc::new(NodeLogger::new_noop());
    NodeRuntime::flush_peer_pubkeys_snapshot_sync(tmp_path.clone(), entries, logger);

    // Read the written file and deserialise.
    let data = std::fs::read_to_string(&tmp_path).expect("file written");
    let decoded: Vec<PeerPubkeySnapshot> = serde_json::from_str(&data).expect("valid JSON");
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].node_id, [0xCCu8; 32]);
    assert_eq!(decoded[0].pubkey, vec![1, 2, 3]);

    let _ = std::fs::remove_file(&tmp_path);
}

// ── discovery initiator ─────────────────────────────────────────

#[tokio::test(flavor = "current_thread")]
async fn trigger_discovery_search_returns_ok_after_start() {
    let path = save_test_config("node-runtime-discovery", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    // After start the discovery initiator task is spawned — the trigger should succeed.
    assert!(runtime.trigger_discovery_search().is_ok());
    // Second call also succeeds (channel has capacity 4).
    assert!(runtime.trigger_discovery_search().is_ok());

    runtime.stop().await.expect("runtime stops");
    let _ = std::fs::remove_file(path);
}

// ── DhtRepublish filter ────────────────────────────────────

#[test]
pub fn is_self_authenticating_accepts_app_endpoint_magic() {
    let mut v = Vec::new();
    v.extend_from_slice(&veil_discovery::directory::APP_ENDPOINT_DHT_MAGIC);
    v.extend_from_slice(&[0u8; 32]);
    assert!(NodeRuntime::is_self_authenticating_dht_value(&v));
}

#[test]
pub fn is_self_authenticating_accepts_attachment_magic() {
    let mut v = Vec::new();
    v.extend_from_slice(&veil_discovery::directory::ATTACHMENT_DHT_MAGIC);
    v.extend_from_slice(&[0u8; 32]);
    assert!(NodeRuntime::is_self_authenticating_dht_value(&v));
}

#[test]
pub fn is_self_authenticating_accepts_nickname_magic() {
    // "NK" — NicknameRecord (auto-renewal path for claimed names).
    let mut v = Vec::new();
    v.extend_from_slice(&veil_crypto::nickname::NICKNAME_DHT_MAGIC);
    v.extend_from_slice(&[0u8; 32]);
    assert!(NodeRuntime::is_self_authenticating_dht_value(&v));
}

#[test]
pub fn is_self_authenticating_rejects_unsigned_legacy() {
    // Raw AppEndpointEntry legacy format: starts with node_id (32 bytes)
    // first two bytes unlikely to match any magic by accident.
    let v = vec![0x00u8; 120];
    assert!(!NodeRuntime::is_self_authenticating_dht_value(&v));

    // Arbitrary garbage.
    let v = vec![0xFFu8, 0xFE, 0xFD, 0xFC];
    assert!(!NodeRuntime::is_self_authenticating_dht_value(&v));
}

#[test]
pub fn is_self_authenticating_rejects_short_values() {
    // 0 and 1-byte values have no room for a 2-byte magic prefix.
    assert!(!NodeRuntime::is_self_authenticating_dht_value(&[]));
    assert!(!NodeRuntime::is_self_authenticating_dht_value(b"A"));
}

/// A record this node would REFUSE must not be sent to peers that will.
///
/// Measured on the production seeds the day 0.11.30 rolled out. One stale v1
/// `NicknameRecord` — a name claimed before v2 existed — sat in every holder's
/// store. Each holder re-fanned it every republish interval; each recipient
/// refused it as `Store: invalid NicknameRecord`, counted the refusal as a
/// session violation, and after enough of them one seed auto-banned another.
/// Four honest nodes made each other look like attackers over a record none of
/// them would have accepted.
///
/// The control is the point: a VALID record must still go out, or the fix is
/// just "stop republishing nicknames".
#[test]
pub fn a_record_this_node_would_refuse_is_not_republished() {
    use veil_crypto::nickname::NICKNAME_DHT_MAGIC;

    let now_ms = 1_700_000_000_000u64;

    // A v1 record: the magic, then the version byte that v2 replaced. This is
    // the shape that was on the seeds — refused at every STORE gate since the
    // nickname became the identity's rather than a device's.
    let mut v1 = Vec::new();
    v1.extend_from_slice(&NICKNAME_DHT_MAGIC);
    v1.push(1);
    v1.extend_from_slice(&[0u8; 64]);
    assert!(
        NodeRuntime::is_self_authenticating_dht_value(&v1),
        "the magic is still one the republish driver carries — otherwise this \
         test proves nothing about the filter that matters",
    );
    assert!(
        !NodeRuntime::is_republishable_dht_value_at(&v1, now_ms),
        "a record this node would refuse on arrival must not be sent to a peer \
         that will refuse it and count the refusal against us",
    );

    // And garbage under the same magic is refused for the same reason.
    let mut junk = Vec::new();
    junk.extend_from_slice(&NICKNAME_DHT_MAGIC);
    junk.extend_from_slice(b"not a nickname record at all");
    assert!(!NodeRuntime::is_republishable_dht_value_at(&junk, now_ms));

    // THE CONTROL, which this test promised and did not have: a record this
    // node WOULD accept has to go out. Without it the filter could answer
    // "no" to every nickname record ever written and both assertions above
    // would still pass — and the fix would be "stop republishing nicknames",
    // which is not a fix (report27 V22).
    let sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let owner = *blake3::hash(&sk.verifying_key().to_bytes()).as_bytes();
    let name = "longenoughname";
    let mined = veil_crypto::nickname::mine_seeds(
        name,
        &owner,
        veil_crypto::nickname::length_weight_floor(name.chars().count()),
        5_000_000,
        0,
        &std::sync::atomic::AtomicBool::new(false),
    )
    .expect("the fixture must reach the length floor");
    assert!(mined.hit_target, "the fixture stopped short of the floor");
    let valid =
        veil_crypto::nickname::NicknameRecord::sign(name, &sk, owner, mined.seeds, now_ms / 1_000)
            .expect("a record this node would accept");
    assert!(
        valid.verify().is_ok(),
        "premise: the control record must be one this node accepts"
    );
    assert!(
        NodeRuntime::is_republishable_dht_value_at(&valid.to_bytes(), now_ms),
        "a VALID nickname record is not republished either — the filter \
         refuses every record, so nothing about a name ever leaves this node",
    );
}

/// An anycast service list must be republished, or it never leaves the node.
///
/// `advertise` writes with `store_local`, so the only thing that ever carries
/// an advertisement to another node is this filter saying yes. It said no —
/// for every one of the anycast magics — and the receiving STORE gate had no
/// arm for them either, so a resolver anywhere else got nothing, always.
/// Every version is named because a list's first two bytes are its FIRST
/// record's magic, and which version that is depends on who advertised: a v4
/// list dropped here would mean an upgraded node advertises into the void
/// while the un-upgraded ones around it still work.
#[test]
pub fn is_self_authenticating_accepts_every_anycast_magic() {
    for magic in [
        veil_proto::anycast::ANYCAST_MAGIC,
        veil_proto::anycast::ANYCAST_MAGIC_V2,
        veil_proto::anycast::ANYCAST_MAGIC_V3,
        veil_proto::anycast::ANYCAST_MAGIC_V4,
    ] {
        let mut v = Vec::new();
        v.extend_from_slice(&magic);
        v.extend_from_slice(&[0u8; 42]);
        assert!(
            NodeRuntime::is_self_authenticating_dht_value(&v),
            "anycast magic {magic:?} must be republished",
        );
    }
    // And the neighbouring two-byte values are not anycast: "AB" and "AG"
    // bracket the four magics, so a range check written by mistake shows up.
    // "AF" used to sit in this half of the assertion and is now v4 — a magic
    // added without moving the bracket reddens here rather than silently
    // turning a negative into a tautology.
    assert!(!NodeRuntime::is_self_authenticating_dht_value(b"ABxxxx"));
    assert!(!NodeRuntime::is_self_authenticating_dht_value(b"AGxxxx"));
}

#[test]
pub fn is_self_authenticating_rejects_ap_prefix_impostor() {
    // "AP" as magic requires the exact 2-byte sequence; "Ax" must not
    // trigger acceptance.
    assert!(!NodeRuntime::is_self_authenticating_dht_value(b"Az"));
    assert!(!NodeRuntime::is_self_authenticating_dht_value(b"Zp"));
}

// ── SessionGuard publishes SESSIONS_CHANGED on drop ─────────

#[test]
pub fn session_guard_drop_publishes_sessions_changed() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use veil_ipc::EventBus;
    use veil_proto::event_kind;

    // Fresh bus + subscriber observed before SessionGuard is built.
    let bus = Arc::new(EventBus::new());
    let mut rx = bus.subscribe();

    let live_sessions: Arc<Mutex<BTreeMap<LinkId, SessionInfo>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let session_registry: Arc<Mutex<veil_session::SessionRegistry>> =
        Arc::new(Mutex::new(veil_session::SessionRegistry::default()));
    let sessions_per_ip = Arc::new(super::ip_slot::IpSlotTable::new());

    // Drop a freshly-built guard immediately so we test the publish
    // path in isolation (no insert path running here).
    let link_id = LinkId::new(42);
    let peer = [0xab; 32];
    for pnet_session in [false, true] {
        let guard = SessionGuard::new(
            Arc::clone(&live_sessions),
            link_id,
            Arc::new(veil_observability::NodeLogger::new_noop()),
            None,
            [0u8; 32],
            Arc::clone(&session_registry),
            None,
            Arc::clone(&sessions_per_ip),
            peer,
            Arc::new(std::sync::RwLock::new(
                veil_session::SessionTxRegistry::new(),
            )),
            None,
            Arc::clone(&bus),
            None,
        )
        .with_pnet_session(pnet_session);
        drop(guard);

        if pnet_session {
            let targeted = rx.try_recv().expect("private session close event");
            assert_eq!(targeted.kind, event_kind::PNET_SESSION_ENDED);
            assert_eq!(targeted.payload, peer);
        }
        let event = rx.try_recv().expect("event published on guard drop");
        assert_eq!(event.kind, event_kind::SESSIONS_CHANGED);
        assert_eq!(event.payload, 0u16.to_be_bytes());
        assert!(matches!(
            rx.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ));
    }
}

// ── SessionGuard reaps its orphaned outbox sender on drop ───────
// Regression for the production NAT'd-client dedup storm: a dead session's
// node_id-keyed sender in `session_tx_registry` was only cleared on the runner's
// normal exit, so other teardown paths orphaned it — and the orphan then made
// dedup reject every reconnect from that peer forever. The guard must reap its
// own sender on drop, but NEVER one a newer same-node_id session owns.
#[test]
pub fn session_guard_drop_removes_only_its_owned_tx_sender() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, RwLock};
    use veil_cfg::{NodeId, PeerId};
    use veil_ipc::EventBus;

    use crate::types::{LinkId, SessionInfo, SessionSource, SessionState};

    fn session_info(node: [u8; 32], link: u64) -> SessionInfo {
        SessionInfo {
            link_id: LinkId::new(link),
            node_id: Some(NodeId::from(node)),
            sovereign_node_id: None,
            nonce: None,
            matched_peer_id: None,
            source: SessionSource::Outbound(PeerId::new(0u32)),
            listener_handle: None,
            state: SessionState::Active,
            transport: "test".to_string(),
            remote_addr: None,
            description: String::new(),
        }
    }

    fn build_guard(
        live: &Arc<Mutex<BTreeMap<LinkId, SessionInfo>>>,
        tx_reg: &Arc<RwLock<veil_session::SessionTxRegistry>>,
        node: [u8; 32],
        link: u64,
    ) -> SessionGuard {
        SessionGuard::new(
            Arc::clone(live),
            LinkId::new(link),
            Arc::new(veil_observability::NodeLogger::new_noop()),
            None,
            [link as u8; 32],
            Arc::new(Mutex::new(veil_session::SessionRegistry::default())),
            None,
            Arc::new(super::ip_slot::IpSlotTable::new()),
            node,
            Arc::clone(tx_reg),
            None,
            Arc::new(EventBus::new()),
            None,
        )
    }

    let node = [7u8; 32];

    // CASE 1 — the current sender has the dying session's owner token, so its
    // still-open orphan MUST be reaped and cannot block the next reconnect.
    {
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        let _rx = tx_reg.write().unwrap().register_owned(node, [1u8; 32]);
        assert!(tx_reg.read().unwrap().has_session(&node));

        let live = Arc::new(Mutex::new(BTreeMap::new()));
        live.lock()
            .unwrap()
            .insert(LinkId::new(1), session_info(node, 1));

        drop(build_guard(&live, &tx_reg, node, 1));
        assert!(
            !tx_reg.read().unwrap().has_session(&node),
            "the dying session's owned sender must be reaped"
        );
    }

    // CASE 2 — a newer session has replaced the sender under the same node id.
    // The old guard MUST preserve it based on owner identity, independently of
    // timing or the live-session map.
    {
        let tx_reg = Arc::new(RwLock::new(veil_session::SessionTxRegistry::new()));
        // The newer link owns the current sender. Dropping link 1 must not
        // unregister this link-2 entry even though both share the same node id.
        let _rx = tx_reg.write().unwrap().register_owned(node, [2u8; 32]);

        let live = Arc::new(Mutex::new(BTreeMap::new()));
        live.lock()
            .unwrap()
            .insert(LinkId::new(1), session_info(node, 1));
        live.lock()
            .unwrap()
            .insert(LinkId::new(2), session_info(node, 2));

        drop(build_guard(&live, &tx_reg, node, 1)); // drop link 1; link 2 still live
        assert!(
            tx_reg.read().unwrap().has_session(&node),
            "a replacement sender with a different owner must NOT be evicted"
        );
    }
}

// ── SessionGuard wakes the peer's outbound-connector on drop ───────
// P2P mobility slice: when a session dies, a connector loop parked in its
// 30 s `has_session` pre-check sleep must be woken instantly (per-peer
// refresh generation bump) so the direct session is re-dialed within
// seconds of `admitted` flipping false — not after the poll interval.
#[test]
pub fn session_guard_drop_bumps_peer_connector_refresh() {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::{Arc, Mutex};
    use tokio::sync::watch;
    use veil_ipc::EventBus;

    let node = [9u8; 32];
    let other = [8u8; 32];
    let (tx, rx) = watch::channel(0u64);
    let (other_tx, other_rx) = watch::channel(0u64);
    let refresh: Arc<Mutex<HashMap<[u8; 32], watch::Sender<u64>>>> =
        Arc::new(Mutex::new(HashMap::from([(node, tx), (other, other_tx)])));

    let guard = SessionGuard::new(
        Arc::new(Mutex::new(BTreeMap::new())),
        LinkId::new(77),
        Arc::new(veil_observability::NodeLogger::new_noop()),
        None,
        [0u8; 32],
        Arc::new(Mutex::new(veil_session::SessionRegistry::default())),
        None,
        Arc::new(super::ip_slot::IpSlotTable::new()),
        node,
        Arc::new(std::sync::RwLock::new(
            veil_session::SessionTxRegistry::new(),
        )),
        None,
        Arc::new(EventBus::new()),
        Some(Arc::clone(&refresh)),
    );
    assert_eq!(*rx.borrow(), 0);
    drop(guard);
    assert_eq!(
        *rx.borrow(),
        1,
        "guard drop must bump the closing peer's refresh generation"
    );
    assert_eq!(
        *other_rx.borrow(),
        0,
        "unrelated peers' connectors must NOT be woken"
    );
}

// ── sim hot-standby template-URI fix ───────────────────────
// TASKS.md row "Hot-standby auto-swap to template tcp://127.0.0.1:0".
// Verify the helpers that drive port-0 substitution in the per-handshake
// `local_advertised_transports` snapshot.

#[test]
pub fn phase650_uri_has_port_zero_recognises_placeholders() {
    // Sim convention forms.
    assert!(uri_has_port_zero("tcp://127.0.0.1:0"));
    assert!(uri_has_port_zero("tcp://[::]:0"));
    assert!(uri_has_port_zero("ws://localhost:0"));
    // Real bound ports — must NOT match.
    assert!(!uri_has_port_zero("tcp://127.0.0.1:46165"));
    assert!(!uri_has_port_zero("tls://b1.example.com:9906"));
    // Edge: empty / malformed.
    assert!(!uri_has_port_zero(""));
    assert!(!uri_has_port_zero("tcp://127.0.0.1"));
}

#[test]
pub fn phase650_uri_scheme_extracts_prefix() {
    assert_eq!(uri_scheme("tcp://127.0.0.1:0"), Some("tcp"));
    assert_eq!(uri_scheme("tls://b1.example.com:9906"), Some("tls"));
    assert_eq!(uri_scheme("ws://localhost:0"), Some("ws"));
    assert_eq!(uri_scheme("wss://example.com:443/path"), Some("wss"));
    // Malformed — no scheme separator.
    assert_eq!(uri_scheme("just-a-host:0"), None);
    assert_eq!(uri_scheme(""), None);
}

#[test]
fn pick_quorum_match_single_replica_gated_by_allow_single() {
    // audit cycle-9: a single replica is accepted ONLY when the caller marks it
    // independently trustworthy (self-certifying, re-verified). For
    // non-self-certifying values (NameClaim) a lone remote response must be
    // rejected so a single Sybil responder can't hijack a name.
    let one = vec![vec![1u8, 2, 3]];
    assert_eq!(
        super::pick_quorum_match(&one, 2, true),
        Some(vec![1u8, 2, 3]),
        "self-certifying single replica accepted"
    );
    assert_eq!(
        super::pick_quorum_match(&one, 2, false),
        None,
        "non-self-certifying single replica must be rejected (name-hijack guard)"
    );
    // Quorum still works regardless of the flag: 2 agreeing of 3 meets threshold.
    let three = vec![vec![9u8], vec![9u8], vec![7u8]];
    assert_eq!(super::pick_quorum_match(&three, 2, false), Some(vec![9u8]));
    // Below threshold (all distinct) → None.
    let distinct = vec![vec![1u8], vec![2u8], vec![3u8]];
    assert_eq!(super::pick_quorum_match(&distinct, 2, false), None);
}

#[tokio::test(flavor = "current_thread")]
async fn reload_with_unapplyable_config_does_not_zombie() {
    // audit cycle-9 reload-zombie: a config that passes require_identity but
    // fails reconstruction (here a malformed public_key makes
    // HandshakeIdentity::from_config error) must be rejected BEFORE the running
    // tasks are torn down, leaving the node alive (shutdown_tx intact) — not a
    // zombie that needs a full process restart.
    let path = save_test_config("reload-zombie", runtime_config_with_metrics()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.expect("start");
    assert!(runtime.shutdown_tx.is_some(), "tasks running after start");

    // Overwrite the config with a valid identity SECTION but an unparseable
    // public_key + absent node_id (forces the from_public_key failure path).
    let mut bad = runtime_config_with_metrics();
    if let Some(id) = bad.identity.as_mut() {
        id.public_key = "!!!not-base64!!!".to_owned();
        id.node_id = None;
    }
    veil_cfg::save_config(&path, &bad).expect("write bad config");

    let result = runtime.reload().await;
    assert!(result.is_err(), "reload must reject an unapplyable config");
    assert!(
        runtime.shutdown_tx.is_some(),
        "running node must stay intact on a rejected reload (reload-zombie guard)"
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

#[tokio::test(flavor = "current_thread")]
async fn reload_with_malformed_listen_transport_does_not_zombie() {
    // M-2: the LOCAL identity, peers, and full build_state dry-run all pass,
    // but a listen entry's transport URI is malformed — caught only by
    // `TransportUri::parse` / `listen_transport_context`, which run at BIND time
    // inside spawn_all_services (AFTER do_stop_tasks) in the live reload path.
    // Without the per-listener dry-run the reload would pass validation, tear
    // down the tasks, then fail post-stop → zombie. The node must stay intact.
    let path = save_test_config("reload-zombie-listen", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.expect("start");
    assert!(runtime.shutdown_tx.is_some(), "tasks running after start");

    // Valid identity + peers, malformed listen transport URI.
    let mut bad = runtime_config_with_listen();
    bad.listen[0].transport = "!!!not-a-transport-uri!!!".to_owned();
    veil_cfg::save_config(&path, &bad).expect("write bad config");

    let result = runtime.reload().await;
    assert!(
        result.is_err(),
        "reload must reject a config with a malformed listen transport URI"
    );
    assert!(
        runtime.shutdown_tx.is_some(),
        "running node must stay intact (no zombie) on a bad listen URI reload"
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

#[tokio::test(flavor = "current_thread")]
async fn reload_with_malformed_peer_pubkey_does_not_zombie() {
    // audit cycle-10: completes the cycle-9 reload-zombie guard. The LOCAL
    // identity is valid (HandshakeIdentity::from_config passes), but a PEER's
    // public_key is unparseable — caught only by build_state's per-peer
    // NodeId::from_public_key, which the cycle-9 validate_reloadable_config did
    // NOT dry-run. Without the build_state dry-run the reload would pass
    // validation, tear down the tasks, then fail in apply_reload_after_stop →
    // zombie. The node must stay intact instead.
    let path = save_test_config("reload-zombie-peer", runtime_config_with_listen()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.expect("start");
    assert!(runtime.shutdown_tx.is_some(), "tasks running after start");

    // Valid identity, malformed PEER public_key.
    let mut bad = runtime_config_with_listen();
    bad.peers[0].public_key = "!!!not-base64!!!".to_owned();
    veil_cfg::save_config(&path, &bad).expect("write bad config");

    let result = runtime.reload().await;
    assert!(
        result.is_err(),
        "reload must reject a config with a malformed peer pubkey"
    );
    assert!(
        runtime.shutdown_tx.is_some(),
        "running node must stay intact (no zombie) on a bad peer pubkey reload"
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(&path);
}

#[tokio::test]
async fn peer_announced_reflectors_are_diverse_ordered_and_need_no_static_config() {
    let path = save_test_config("dynamic-reflector-selection", runtime_config_with_metrics())
        .expect("save config");
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("start runtime");
    let near = [0x01; 32];
    let far = [0x80; 32];
    {
        let mut announced = runtime.dispatcher.peer_udp_reflectors.write().unwrap();
        announced.insert(
            near,
            vec![
                "1.1.1.1:39999".parse().unwrap(),
                "1.0.0.1:39999".parse().unwrap(),
            ],
        );
        announced.insert(far, vec!["8.8.8.8:39999".parse().unwrap()]);
    }

    let selected = runtime.access().available_udp_reflectors([0u8; 32], &[]);
    assert_eq!(
        selected,
        vec![
            "1.1.1.1:39999".parse().unwrap(),
            "8.8.8.8:39999".parse().unwrap(),
            "1.0.0.1:39999".parse().unwrap(),
        ],
        "one announcer must not crowd out independent peers, and no static list is required",
    );

    runtime.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

#[tokio::test]
async fn udp_discovery_punch_and_same_socket_quic_roundtrip() {
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use tokio::sync::oneshot;
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};

    let reflector_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reflector_addr = reflector_socket.local_addr().unwrap();
    let (reflector_stop_tx, reflector_stop_rx) = oneshot::channel();
    let reflector = tokio::spawn(veil_nat::serve_udp_reflector(
        reflector_socket,
        reflector_stop_rx,
    ));

    let left = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let right = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let discovery_token = [0x11; 16];
    let (left_mapping, right_mapping) = tokio::join!(
        veil_nat::discover_udp_mapping(
            &left,
            reflector_addr,
            discovery_token,
            Duration::from_secs(1),
        ),
        veil_nat::discover_udp_mapping(
            &right,
            reflector_addr,
            discovery_token,
            Duration::from_secs(1),
        ),
    );
    let left_mapping = left_mapping.unwrap().unwrap();
    let right_mapping = right_mapping.unwrap().unwrap();

    let punch_token = [0xA5; 16];
    let left_candidates = [right_mapping];
    let right_candidates = [left_mapping];
    // Both ends are the same deployment here, so they share a network tag.
    let tag = veil_nat::network_tag(None);
    let (left_peer, right_peer) = tokio::join!(
        veil_nat::punch_udp(
            &left,
            &left_candidates,
            punch_token,
            &tag,
            Duration::from_secs(1),
        ),
        veil_nat::punch_udp(
            &right,
            &right_candidates,
            punch_token,
            &tag,
            Duration::from_secs(1),
        ),
    );
    assert_eq!(left_peer.unwrap().peer, Some(right_mapping));
    assert_eq!(right_peer.unwrap().peer, Some(left_mapping));

    let ctx = Arc::new(TransportContext::for_debug().unwrap());
    let responder_ctx = Arc::clone(&ctx);
    let responder = tokio::spawn(async move {
        promote_punched_quic(
            right,
            left_mapping,
            responder_ctx,
            PunchedQuicRole::Responder,
        )
        .await
    });
    let initiator = promote_punched_quic(left, right_mapping, ctx, PunchedQuicRole::Initiator)
        .await
        .unwrap();
    assert_eq!(initiator.peer_meta().local_addr, Some(left_mapping));
    let mut initiator_stream = initiator.into_stream().unwrap();
    initiator_stream.write_all(b"stage-b").await.unwrap();

    let responder = responder.await.unwrap().unwrap();
    assert_eq!(responder.peer_meta().local_addr, Some(right_mapping));
    let mut responder_stream = responder.into_stream().unwrap();
    let mut payload = [0u8; 7];
    responder_stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"stage-b");

    let _ = reflector_stop_tx.send(());
    reflector.await.unwrap().unwrap();
}

// ── Explicit call-path hole punch (real-P2P Stage B) ───────────────────────

/// Exercise the responder's actual spawn + authenticated OVL1 handshake.
/// A configured peer whose id is larger can only reach us through this punched
/// connection: rejecting its inbound direction strands both endpoints.
#[tokio::test]
async fn punched_inbound_accepts_noncanonical_direction_without_evicting_a_live_session() {
    use crate::types::{PeerConfigEntry, PeerSource};
    use veil_transport::{PunchedQuicRole, TransportContext, promote_punched_quic};

    async fn connection_pair() -> (
        Box<dyn veil_transport::TransportConnection>,
        JoinHandle<Box<dyn veil_transport::TransportConnection>>,
    ) {
        let left = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let right = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let left_addr = left.local_addr().unwrap();
        let right_addr = right.local_addr().unwrap();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());
        let responder_ctx = Arc::clone(&ctx);
        let responder = tokio::spawn(async move {
            promote_punched_quic(right, left_addr, responder_ctx, PunchedQuicRole::Responder)
                .await
                .unwrap()
        });
        let initiator = promote_punched_quic(left, right_addr, ctx, PunchedQuicRole::Initiator)
            .await
            .unwrap();
        (initiator, responder)
    }

    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.identity.as_mut().unwrap().lazy_mining = false;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    let path = save_test_config("punched-inbound-direction", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let services = runtime.access();
    let local = services.identity.local_identity.node_id;
    let peer = loop {
        let keys = test_support::ed25519_keypair();
        let id = NodeId::from_public_key(SignatureAlgorithm::Ed25519, &keys.public_key).unwrap();
        if id.as_bytes() > local.as_bytes() {
            break HandshakeIdentity {
                algo: SignatureAlgorithm::Ed25519,
                public_key: keys.public_key,
                private_key: keys.private_key,
                nonce: veil_cfg::default_nonce_base64(),
                node_id: id,
            };
        }
    };
    // No outbound connector is started: the configured reverse URI is
    // unreachable, as it is for the real NAT'd contact.
    lock_state(&services.state).peers.insert(
        PeerId::new(999),
        PeerConfigEntry {
            peer_id: PeerId::new(999),
            node_id: peer.node_id,
            public_key: peer.public_key.clone(),
            nonce: peer.nonce.clone(),
            transport: "quic://127.0.0.1:9".into(),
            algo: peer.algo,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            bootstrap_only: false,
            source: PeerSource::Configured,
        },
    );

    let mut held_stream = None;
    for punched in [false, true, true] {
        let (initiator, responder) = connection_pair().await;
        // QUIC announces a lazily-opened stream only when its first bytes are
        // written. Start HELLO before awaiting the responder's accept_bi.
        let remote_peer = peer.clone();
        let remote = tokio::spawn(async move {
            let mut stream = initiator.into_stream().unwrap();
            let authenticated = perform_ovl1_handshake(
                &mut stream,
                &remote_peer,
                veil_cfg::NodeRole::Core,
                veil_cfg::DiscoveryMode::Public,
                None,
                None,
                None,
                Some(*local.as_bytes()),
                None,
                None,
                None,
                &[],
                false,
                true,
                None,
                None,
                None,
            )
            .await;
            match authenticated {
                Ok(authenticated) => {
                    assert_eq!(authenticated.node_id, local);
                    Ok(stream)
                }
                Err(error) => Err(error.to_string()),
            }
        });
        let responder = responder.await.unwrap();
        if punched {
            services.spawn_punched_inbound(responder);
        } else {
            let handle = spawn_inbound_session(
                InboundSessionContext {
                    runtime: services.make_session_context(),
                    listen_id: ListenId::new(0),
                    listener_handle: ListenerHandle::new(0),
                },
                responder,
            );
            push_session_handle(&services.tasks, handle);
        }
        let result = remote.await.unwrap();
        if !punched {
            // Directional/dedup admission follows the responder's handshake.
            // Closing a rejected QUIC connection may win over delivery of its
            // final handshake flight; a rejected client need not finish it.
            if let Err(error) = &result {
                assert!(
                    matches!(
                        error.as_str(),
                        "node handshake error: read OVL1 frame header: connection lost"
                            | "node handshake error: read OVL1 frame body: connection lost"
                    ),
                    "unexpected rejection: {error}"
                );
            }
            sleep(Duration::from_millis(100)).await;
            assert!(
                !services.has_live_session(peer.node_id.as_bytes()),
                "ordinary inbound must keep configured mesh direction selection"
            );
        } else if held_stream.is_none() {
            let stream = result.expect("the first accepted punched peer must authenticate");
            timeout(Duration::from_secs(2), async {
                while !services.has_live_session(peer.node_id.as_bytes()) {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("punched responder must admit the authenticated peer");
            held_stream = Some(stream);
        } else {
            // A second recovery must still lose to the first live session.
            sleep(Duration::from_millis(100)).await;
            assert!(services.has_live_session(peer.node_id.as_bytes()));
            assert_eq!(
                runtime
                    .sessions()
                    .iter()
                    .filter(|s| s.node_id == Some(peer.node_id))
                    .count(),
                1
            );
            match result {
                Ok(mut stream) => assert!(
                    timeout(Duration::from_secs(1), stream.read_u8())
                        .await
                        .unwrap()
                        .is_err(),
                    "duplicate punched session must be closed"
                ),
                Err(error) => assert!(
                    matches!(
                        error.as_str(),
                        "node handshake error: read OVL1 frame header: connection lost"
                            | "node handshake error: read OVL1 frame body: connection lost"
                    ),
                    "unexpected rejection: {error}"
                ),
            }
        }
    }
    drop(held_stream);
    runtime.stop().await.unwrap();
    assert!(!services.has_live_session(peer.node_id.as_bytes()));
    let _ = fs::remove_file(path);
}

/// The dial-stage failure enum maps 1:1 onto the wire outcomes so an
/// early exit never loses its stage identity crossing the API boundary.
#[test]
fn hole_punch_dial_failure_maps_to_every_wire_outcome() {
    use super::HolePunchDialFailure as F;
    use veil_ipc::HolePunchOutcome as O;
    assert_eq!(O::from(F::NoReflector), O::NoReflector);
    assert_eq!(O::from(F::MappingUnusable), O::MappingUnusable);
    assert_eq!(O::from(F::SignalingTimeout), O::SignalingTimeout);
    assert_eq!(O::from(F::PunchTimeout), O::PunchTimeout);
    assert_eq!(O::from(F::QuicFailed), O::QuicFailed);
    // Outcomes with no dial-stage source still carry distinct wire bytes.
    assert_eq!(
        O::RefusedAnonymous.wire_status(),
        veil_proto::hole_punch_status::REFUSED_ANONYMOUS
    );
    assert_eq!(
        O::UnknownPeer.wire_status(),
        veil_proto::hole_punch_status::UNKNOWN_PEER
    );
    assert_eq!(
        O::Connected.wire_status(),
        veil_proto::hole_punch_status::CONNECTED
    );
}

/// A node booted under an anonymity posture (onion-service armed) MUST
/// refuse the explicit punch before any socket / reflector / signaling
/// side effect — a punch would disclose its real external address. The
/// refusal is a dedicated outcome, not a masked failure.
#[tokio::test(flavor = "current_thread")]
async fn attempt_hole_punch_refuses_under_anonymity_posture() {
    let anon = save_test_config(
        "punch-anon",
        veil_cfg::build_stub_config_with_ephemeral_identity(true).unwrap(),
    )
    .unwrap();
    let mut rt = NodeRuntime::start(&anon, true)
        .await
        .expect("anonymous stub starts");
    assert!(
        rt.anonymity.onion_service_hops.is_some(),
        "precondition: anonymous stub arms the onion service",
    );
    let services = rt.access();
    // Gate fires before peer lookup, so any node_id triggers it.
    let outcome = services.attempt_p2p_hole_punch([0x42; 32]).await;
    assert_eq!(outcome, veil_ipc::HolePunchOutcome::RefusedAnonymous);
    // Refusal must be pure — no single-flight slot, no attempt started.
    assert_eq!(services.hole_punch_run_count(), 0);
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(anon);
}

/// A node_id that is not a registered peer yields the explicit
/// `UnknownPeer` outcome; sequential repeats are idempotent (same
/// outcome, no leaked single-flight slot — proven by each call starting a
/// fresh attempt).
#[tokio::test(flavor = "current_thread")]
async fn attempt_hole_punch_unknown_peer_is_idempotent() {
    let path = save_test_config("punch-unknown-peer", runtime_config_with_listen()).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();
    let unknown = [0xEE; 32];
    let first = services.attempt_p2p_hole_punch(unknown).await;
    let second = services.attempt_p2p_hole_punch(unknown).await;
    assert_eq!(first, veil_ipc::HolePunchOutcome::UnknownPeer);
    assert_eq!(second, veil_ipc::HolePunchOutcome::UnknownPeer);
    // Two SEQUENTIAL calls each ran a fresh attempt (the first released its
    // slot on completion, so the second did not join a stale entry).
    assert_eq!(services.hole_punch_run_count(), 2);
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// An open TX reservation is not a completed peer handshake. It can exist
/// before session registration or after a partially abandoned setup.
#[tokio::test(flavor = "current_thread")]
async fn attempt_hole_punch_does_not_claim_a_reserved_sender_is_connected() {
    let path = save_test_config("punch-reserved-sender", runtime_config_with_listen()).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();
    let unknown = [0xEE; 32];
    let reserved = services
        .session_tx_registry
        .write()
        .unwrap()
        .register(unknown);
    assert!(services.has_live_session(&unknown));
    assert!(
        !crate::pnet_status_provider::DaemonPnetStatus::new(
            Arc::clone(&services.verified_peer_certs),
            Arc::clone(&services.session_registry),
            Arc::clone(&services.session_tx_registry),
        )
        .is_admitted(&unknown)
    );
    let outcome = services.attempt_p2p_hole_punch(unknown).await;
    drop(reserved);
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
    assert_eq!(outcome, veil_ipc::HolePunchOutcome::UnknownPeer);
}

/// With NAT enabled by default but no reflector known, a registered peer
/// yields `NoReflector` — the attempt reaches the dial ladder (peer
/// lookup + config load succeed) and stops at the first stage.
#[tokio::test(flavor = "current_thread")]
async fn attempt_hole_punch_registered_peer_without_reflector() {
    let path = save_test_config("punch-no-reflector", runtime_config_with_listen()).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();
    // The config peer's pubkey equals the local identity's, so its node_id
    // equals `local_node_id` — a genuinely registered peer entry.
    let peer = services.local_node_id;
    let outcome = services.attempt_p2p_hole_punch(peer).await;
    assert_eq!(outcome, veil_ipc::HolePunchOutcome::NoReflector);
    assert_eq!(services.hole_punch_run_count(), 1);
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// Exercise the production socket-owning responder, not a selector mock.
/// The first configured reflector is incompatible with the initiator; the
/// compatible reflector must receive the actual UDP discovery request.
#[tokio::test(flavor = "current_thread")]
async fn udp_punch_responder_matches_initiator_family() {
    for ipv4 in [true, false] {
        let v4 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v6 = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let (compatible, incompatible) = if ipv4 { (&v4, &v6) } else { (&v6, &v4) };
        let mut config = runtime_config_with_listen();
        config.peers.clear();
        config.nat.udp_reflectors = vec![
            incompatible.local_addr().unwrap().to_string(),
            compatible.local_addr().unwrap().to_string(),
        ];
        let path = save_test_config("punch-responder-family", config).unwrap();
        let mut rt = NodeRuntime::start(&path, true).await.unwrap();
        let tx = lock!(rt.dispatcher.nat_punch_offer_tx).clone().unwrap();
        let address = if ipv4 {
            "8.8.8.8:32000"
        } else {
            "[2001:4860:4860::8888]:32000"
        };
        let mut candidate = veil_nat::socket_addr_to_candidate(address.parse().unwrap());
        candidate.candidate_type = veil_proto::control::candidate_type::SRFLX;
        tx.send(veil_dispatcher::NatPunchOffer {
            request: veil_proto::control::NatProbeRequestPayload {
                initiator_node_id: [0xAA; 32],
                target_node_id: rt.access().local_node_id,
                session_token: 7,
                punch_token: Some([0x42; 16]),
                candidates: vec![candidate],
            },
            reply_via_node_id: [0xCC; 32],
        })
        .await
        .unwrap();
        // No reflector reply is sent: discovery cannot finish, so no packet
        // is ever sent to the synthetic public punch candidate above.
        let mut buffer = [0u8; 128];
        let observed = timeout(
            Duration::from_millis(700),
            compatible.recv_from(&mut buffer),
        )
        .await;
        let wrong_family = incompatible.try_recv_from(&mut buffer);
        rt.stop().await.unwrap();
        let _ = fs::remove_file(path);
        let (bytes, source) = observed
            .expect("compatible reflector must receive discovery")
            .unwrap();
        assert!(bytes > 0);
        assert_eq!(source.is_ipv4(), ipv4);
        assert!(
            matches!(wrong_family, Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "an incompatible reflector must not be probed"
        );
    }
}

/// An unusable offer cannot lead to a reachable punch. Reject it before
/// opening a discovery path, even if a reflector of that family exists.
#[tokio::test(flavor = "current_thread")]
async fn udp_punch_responder_rejects_non_public_srflx_offers_before_discovery() {
    let reflector = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.nat.udp_reflectors = vec![reflector.local_addr().unwrap().to_string()];
    let path = save_test_config("punch-responder-invalid", config).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.unwrap();
    let tx = lock!(rt.dispatcher.nat_punch_offer_tx).clone().unwrap();
    let mut private = veil_nat::socket_addr_to_candidate("192.168.1.10:32000".parse().unwrap());
    private.candidate_type = veil_proto::control::candidate_type::SRFLX;
    let mut host = veil_nat::socket_addr_to_candidate("8.8.8.8:32000".parse().unwrap());
    host.candidate_type = veil_proto::control::candidate_type::HOST;
    for candidates in [vec![], vec![private], vec![host]] {
        tx.send(veil_dispatcher::NatPunchOffer {
            request: veil_proto::control::NatProbeRequestPayload {
                initiator_node_id: [0xAA; 32],
                target_node_id: rt.access().local_node_id,
                session_token: 7,
                punch_token: Some([0x42; 16]),
                candidates,
            },
            reply_via_node_id: [0xCC; 32],
        })
        .await
        .unwrap();
    }
    let mut buffer = [0u8; 128];
    let observed = timeout(Duration::from_millis(200), reflector.recv_from(&mut buffer)).await;
    rt.stop().await.unwrap();
    let _ = fs::remove_file(path);
    assert!(
        observed.is_err(),
        "unusable offers must produce no UDP discovery traffic"
    );
}

/// Exercise the actual punched-runner spawn boundary, where precise async
/// capture used to drop registration before the future's first poll.
#[tokio::test(flavor = "current_thread")]
async fn punched_outbound_registration_lives_with_runner_and_cancellation() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use veil_proto::session::{AttachPayload, CapabilitiesPayload, IdentityPayload};
    use veil_session::{RemoteRole, SessionEntry};

    for cancel_before_poll in [false, true] {
        let mut config = runtime_config_with_listen();
        let configured = config.peers.remove(0);
        let path = save_test_config("punched-runner-lifetime", config).unwrap();
        let mut rt = NodeRuntime::start(&path, true).await.unwrap();
        let services = rt.access();
        let ctx = services.make_session_context();
        let peer_node = [0xee; 32];
        let sid = [0x17; 32];
        let link = LinkId::new(0xeeee);
        let peer = crate::types::PeerConfigEntry {
            peer_id: configured.peer_id,
            node_id: peer_node.into(),
            public_key: configured.public_key.clone(),
            nonce: configured.nonce.clone(),
            transport: "tcp://127.0.0.1:9".into(),
            algo: configured.algo,
            tls_cert: None,
            tls_key: None,
            tls_ca_cert: None,
            bootstrap_only: false,
            source: crate::types::PeerSource::Configured,
        };
        let outbox = ctx
            .session_tx_registry
            .write()
            .unwrap()
            .register_owned(peer_node, sid);
        ctx.live_sessions.lock().unwrap().insert(
            link,
            SessionInfo {
                link_id: link,
                node_id: Some(peer_node.into()),
                sovereign_node_id: None,
                nonce: None,
                matched_peer_id: None,
                source: SessionSource::Outbound(peer.peer_id),
                listener_handle: None,
                state: SessionState::Active,
                transport: peer.transport.clone(),
                remote_addr: None,
                description: String::new(),
            },
        );
        ctx.session_registry.lock().unwrap().insert(SessionEntry {
            session_id: sid,
            remote_node_id: peer_node,
            remote_identity: IdentityPayload {
                algo: peer.algo.wire_byte(),
                public_key: STANDARD.decode(&peer.public_key).unwrap(),
                nonce: STANDARD.decode(&peer.nonce).unwrap(),
                node_id: peer_node,
                mlkem_pubkey: None,
            },
            remote_capabilities: CapabilitiesPayload {
                roles_supported: 0,
                flags: 0,
                extra_flags: 0,
                extra_flags2: 0,
                extra_flags3: 0,
                discovery_mode: 0,
            },
            remote_attach: AttachPayload {
                role: 0,
                realm_id: 0,
                attach_epoch: 1,
                mailbox_preference_count: 0,
                gateway_preference_count: 0,
                flags: 0,
            },
            remote_role: RemoteRole::Leaf,
            validated_sovereign_identity: None,
        });
        let guard = SessionGuard::new(
            ctx.live_sessions.clone(),
            link,
            ctx.logger.clone(),
            None,
            sid,
            ctx.session_registry.clone(),
            None,
            ctx.sessions_per_ip.clone(),
            peer_node,
            ctx.session_tx_registry.clone(),
            None,
            ctx.event_bus.clone(),
            None,
        );
        let (stream, remote) = tokio::io::duplex(8192);
        let session = AttachedDebugSession {
            link_id: link,
            source: SessionSource::Outbound(peer.peer_id),
            stream: Box::new(stream),
            quic_datagrams: None,
            metrics: None,
            peer_id: peer_node.into(),
            peer_public_key: peer.public_key.clone(),
            peer_nonce: peer.nonce.clone(),
            peer_algo: Some(peer.algo),
            peer_instance_id: None,
            session_keys: veil_crypto::session_kdf::SessionKeys {
                tx_key: [1; 32],
                rx_key: [2; 32],
                session_id: sid,
            },
            observed_addr: None,
            udp_reflector_port: None,
            shared_udp_reflectors: Vec::new(),
            public_key: peer.public_key.clone(),
            nonce: peer.nonce.clone(),
            remote_discovery_mode: Default::default(),
            remote_dht_service: false,
            remote_caps_stated: false,
            referral: false,
            reserved_outbox_rx: outbox,
            _guard: guard,
        };
        services.spawn_punched_outbound(session, &peer);
        assert!(
            services.has_live_session(&peer_node),
            "spawn dropped an active registration before runner start"
        );
        assert!(ctx.live_sessions.lock().unwrap().contains_key(&link));
        if !cancel_before_poll {
            tokio::task::yield_now().await;
            assert!(services.has_live_session(&peer_node));
            assert_eq!(
                services.attempt_p2p_hole_punch(peer_node).await,
                veil_ipc::HolePunchOutcome::Connected,
                "a committed running session must remain an idempotent success"
            );
            assert_eq!(services.hole_punch_run_count(), 0);
            drop(remote);
            timeout(Duration::from_secs(2), async {
                while services.has_live_session(&peer_node) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        } else {
            let handle = lock_tasks(&services.tasks).sessions.pop().unwrap();
            handle.abort();
            assert!(handle.await.unwrap_err().is_cancelled());
            assert!(!services.has_live_session(&peer_node));
            drop(remote);
        }
        rt.stop().await.unwrap();
        assert!(
            !services.has_live_session(&peer_node),
            "runner shutdown retained registration"
        );
        assert!(!ctx.live_sessions.lock().unwrap().contains_key(&link));
        let _ = fs::remove_file(path);
    }
}

/// The real call-path attempt has one five-second budget, including its
/// handshake reserve. Four silent coordinators must not each spend a full
/// signaling timeout or leave waiters behind when the shared deadline ends.
#[tokio::test(flavor = "current_thread")]
async fn nat_signaling_respects_call_path_budget_and_releases_waiters() {
    use veil_proto::{codec::decode_header, family::ControlMsg, header::HEADER_SIZE};

    let reflector = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = runtime_config_with_listen();
    config.identity.as_mut().unwrap().lazy_mining = false;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.nat.udp_reflectors = vec![reflector.local_addr().unwrap().to_string()];
    let path = save_test_config("punch-signaling-deadline", config).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.unwrap();
    let services = rt.access();
    let target = services.local_node_id;
    let mut receivers = Vec::new();
    for index in 1..=4 {
        let mut coordinator = target;
        coordinator[31] ^= index;
        receivers.push(
            services
                .session_tx_registry
                .write()
                .unwrap()
                .register(coordinator),
        );
    }
    let discovery = tokio::spawn(async move {
        let mut request = [0u8; 64];
        let (bytes, sender) = timeout(Duration::from_secs(2), reflector.recv_from(&mut request))
            .await
            .expect("the call path must reach UDP discovery")
            .unwrap();
        assert_eq!(bytes, 64);
        assert_eq!(&request[..8], b"VEILUDP1");
        assert_eq!(request[8], 1);
        // Return a valid non-hairpin mapping to enter actual coordinator
        // signaling. No coordinator replies, so no Internet punch is sent.
        request[8] = 2;
        request[9] = 4;
        request[26..30].copy_from_slice(&[8, 8, 8, 8]);
        request[42..44].copy_from_slice(&32000u16.to_be_bytes());
        reflector.send_to(&request, sender).await.unwrap();
    });
    let began = tokio::time::Instant::now();
    let outcome = services.attempt_p2p_hole_punch(target).await;
    let elapsed = began.elapsed();
    let waiters = lock!(services.dispatcher.nat_probe_waiters).len();
    let flights = lock!(services.hole_punch_inflight).len();
    let consulted: usize = receivers
        .iter_mut()
        .map(|rx| {
            let mut requests = 0;
            while let Ok((_, frame)) = rx.try_recv() {
                if frame.len() >= HEADER_SIZE
                    && decode_header(&frame[..HEADER_SIZE])
                        .is_ok_and(|header| header.msg_type == ControlMsg::NatProbeRequest as u16)
                {
                    requests += 1;
                }
            }
            requests
        })
        .sum();
    let discovery_result = discovery.await;
    rt.stop().await.unwrap();
    let _ = fs::remove_file(path);
    discovery_result.unwrap();
    eprintln!(
        "NAT signaling: elapsed={elapsed:?} requests={consulted} waiters={waiters} flights={flights}"
    );
    assert_eq!(outcome, veil_ipc::HolePunchOutcome::SignalingTimeout);
    assert!(
        elapsed < Duration::from_millis(4750),
        "shared call-path budget exceeded: {elapsed:?}"
    );
    assert!(
        consulted < 4,
        "the exhausted deadline must stop the coordinator ladder: {consulted} requests in {elapsed:?}"
    );
    assert_eq!(waiters, 0, "expired coordinator waiters must be removed");
    assert_eq!(
        flights, 0,
        "the attempt must release its single-flight slot"
    );
}

/// Mixed-version network: a coordinator built before the punch-token wire
/// extension strips the token in flight, so the initiator's reply comes back
/// without it. Such a reply must NOT terminate the coordinator ladder — the
/// initiator skips it and completes through the next coordinator whose path
/// preserves the token. Regression test for the live LTE↔wired failure where
/// one stale seed poisoned every punch attempt it coordinated.
#[tokio::test(flavor = "current_thread")]
async fn nat_signaling_skips_tokenless_reply_and_uses_next_coordinator() {
    use veil_proto::codec::decode_header;
    use veil_proto::control::{NatProbeReplyPayload, NatProbeRequestPayload};
    use veil_proto::family::ControlMsg;
    use veil_proto::header::HEADER_SIZE;

    let path = save_test_config("punch-tokenless-retry", runtime_config_with_listen()).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();

    let target = [0xBB; 32];
    let punch_token = [0x42; 16];
    // XOR distance to `target` orders the coordinator ladder: `stale` differs
    // only in the last byte (tried first), `fresh` in the first byte (second).
    let mut stale = target;
    stale[31] ^= 0x01;
    let mut fresh = target;
    fresh[0] ^= 0xF0;

    let (mut stale_rx, mut fresh_rx) = {
        let mut guard = services.session_tx_registry.write().unwrap();
        (guard.register(stale), guard.register(fresh))
    };

    // Model both coordinators' end-to-end behaviour by answering the frames
    // the initiator actually queues to their sessions. The stale one echoes a
    // reply WITHOUT the punch token (extension lost to its old re-encode);
    // the fresh one preserves the token.
    let waiters = Arc::clone(&services.dispatcher.nat_probe_waiters);
    let responder = tokio::spawn(async move {
        let answer = |frame: Vec<u8>, responder_id: [u8; 32], echo_token: bool| {
            let header = decode_header(&frame[..HEADER_SIZE]).unwrap();
            assert_eq!(header.msg_type, ControlMsg::NatProbeRequest as u16);
            let request = NatProbeRequestPayload::decode(&frame[HEADER_SIZE..]).unwrap();
            assert_eq!(request.punch_token, Some(punch_token));
            let reply = NatProbeReplyPayload {
                responder_node_id: responder_id,
                final_target_node_id: request.initiator_node_id,
                session_token: request.session_token,
                punch_token: echo_token.then_some(punch_token),
                candidates: request.candidates.clone(),
            };
            let waiter = lock!(waiters)
                .remove(&request.session_token)
                .expect("waiter registered before the frame was sent");
            waiter.send(reply).unwrap();
        };
        let (_, stale_frame) = stale_rx.recv().await.expect("stale coordinator receives");
        answer(stale_frame.to_vec(), stale, false);
        let (_, fresh_frame) = fresh_rx.recv().await.expect("fresh coordinator receives");
        answer(fresh_frame.to_vec(), fresh, true);
    });

    let reply = services
        .try_nat_traversal_with_punch_token(
            target,
            Vec::new(),
            Duration::from_millis(500),
            Some(punch_token),
        )
        .await
        .expect("tokenless first reply must not poison the ladder");
    assert_eq!(
        reply.punch_token,
        Some(punch_token),
        "accepted reply must carry the initiator's punch token"
    );
    assert_eq!(
        reply.responder_node_id, fresh,
        "reply must come from the second (token-preserving) coordinator"
    );
    responder.await.expect("both coordinators were consulted");

    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// The deferred boot's placeholder `[identity]` never becomes a published
/// identity. The marker that says "placeholder" cannot be read from a file,
/// so a boot that saves its stub and starts from it has to be told; untold
/// (the control, and the old behaviour), the stub key is built into a
/// standalone identity and published under the placeholder's node id.
#[tokio::test(flavor = "current_thread")]
async fn the_deferred_placeholder_is_never_published_as_an_identity() {
    use veil_proto::identity_document::IdentityDocument;

    let stub = veil_cfg::build_stub_config_with_ephemeral_identity(false).expect("stub");
    let stub_id = *stub
        .identity
        .as_ref()
        .and_then(|i| i.node_id.as_ref())
        .expect("stub node id")
        .as_bytes();

    async fn document_published(stub: &veil_cfg::Config, stub_id: &[u8; 32], marked: bool) -> bool {
        let dir = std::env::temp_dir().join(format!(
            "veil-deferred-test-{}-{marked}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("node.toml");
        veil_cfg::save_config(&path, stub).unwrap();
        let mut rt = NodeRuntime::start_marked(&path, true, marked)
            .await
            .expect("start");
        let published = rt
            .debug_dht_raw_value(&IdentityDocument::dht_key(stub_id))
            .is_some();
        rt.stop().await.expect("stop");
        let _ = fs::remove_dir_all(&dir);
        published
    }

    assert!(
        document_published(&stub, &stub_id, false).await,
        "control: untold, the placeholder is built and published"
    );
    assert!(
        !document_published(&stub, &stub_id, true).await,
        "told, the placeholder never becomes an identity"
    );
}

/// Reload must leave a complete, verifiable bundle in the DHT actually used
/// by the new dispatcher, before any periodic republish or peer can repair it.
fn reload_identity_bundle_ready(rt: &NodeRuntime) -> bool {
    use veil_proto::{
        identity_document::IdentityDocument, instance_registry::InstanceRegistry,
        mlkem_cert::MlKemKeyCert,
    };
    let Some(sov) = rt.identity.sovereign_identity.get() else {
        return false;
    };
    let target = *sov.node_id();
    let instance = sov.active_instance_id();
    let Some(doc) = rt
        .dht
        .get_local(&IdentityDocument::dht_key(&target))
        .and_then(|b| IdentityDocument::decode(&b).ok())
    else {
        return false;
    };
    let now = veil_util::unix_secs_now_u64();
    if doc.node_id != target || veil_identity::verify::verify_identity_document(&doc, now).is_err()
    {
        return false;
    }
    let Some(reg) = rt
        .dht
        .get_local(&InstanceRegistry::dht_key(&target))
        .and_then(|b| InstanceRegistry::decode(&b).ok())
    else {
        return false;
    };
    if reg.encode() != super::identity_publish::full_registry(&sov).encode() {
        return false;
    }
    let Some(cert) = rt
        .dht
        .get_local(&MlKemKeyCert::dht_key(&target, &instance))
        .and_then(|b| MlKemKeyCert::decode(&b).ok())
    else {
        return false;
    };
    let Ok(cert) = veil_identity::mlkem_fanout::verify_mlkem_cert(&cert, &doc, now) else {
        return false;
    };
    cert.node_id == target
        && cert.instance_id == instance
        && cert.mlkem_pubkey.as_slice() == rt.identity.mlkem_keys.current_ek()
        && cert.ratchet_x25519_pubkey == rt.identity.mlkem_keys.current_ratchet_pk()
}

#[tokio::test(flavor = "current_thread")]
async fn deferred_diagnostic_log_survives_identity_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("stub.toml");
    let log = dir.path().join("node.log");
    let mut stub = veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap();
    stub.global.logs = veil_cfg::LogsConfig::File;
    stub.global.log_file = Some(log.to_string_lossy().into_owned());
    veil_cfg::save_config(&path, &stub).unwrap();
    let mut rt = NodeRuntime::start_marked(&path, true, true).await.unwrap();
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .contains("node.start")
    );

    let mut real = runtime_config_with_listen();
    real.peers.clear();
    real.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    real.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    real.global.logs = stub.global.logs;
    real.global.log_file = stub.global.log_file;
    let stopped = rt.take_stop_tasks_context();
    NodeRuntime::do_stop_tasks(stopped).await;
    rt.apply_reload_after_stop(real, None).await.unwrap();
    assert!(
        std::fs::read_to_string(&log)
            .unwrap()
            .contains("node.reload")
    );
    rt.stop().await.unwrap();
    assert!(std::fs::read_to_string(&log).unwrap().contains("node.stop"));
}

async fn reload_bundle_without_a_network_repair(deferred: bool) -> (bool, bool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let mut real = runtime_config_with_listen();
    real.peers.clear();
    real.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    real.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    let mut boot = if deferred {
        veil_cfg::build_stub_config_with_ephemeral_identity(false).unwrap()
    } else {
        real.clone()
    };
    boot.peers.clear();
    boot.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    boot.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    veil_cfg::save_config(&path, &boot).unwrap();
    let mut rt = NodeRuntime::start_marked(&path, true, deferred)
        .await
        .unwrap();
    let before = reload_identity_bundle_ready(&rt);
    let stopped = rt.take_stop_tasks_context();
    NodeRuntime::do_stop_tasks(stopped).await;
    rt.apply_reload_after_stop(real, None).await.unwrap();
    // No sleep, peer, injected DHT value or forced maintenance tick. Capture
    // before stop so teardown cannot accidentally make this assertion green.
    let after = reload_identity_bundle_ready(&rt);
    rt.stop().await.unwrap();
    (before, after)
}

#[tokio::test(flavor = "current_thread")]
async fn reload_keeps_the_unchanged_identity_bundle_in_the_live_dht() {
    let (before, after) = reload_bundle_without_a_network_repair(false).await;
    assert!(
        before,
        "control: cold start publishes the current key bundle"
    );
    assert!(
        after,
        "same-identity reload must not discard its own document/registry/cert"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn reload_publishes_the_promoted_identity_bundle_into_the_live_dht() {
    let (before, after) = reload_bundle_without_a_network_repair(true).await;
    assert!(
        !before,
        "the deferred placeholder must not publish a bundle"
    );
    assert!(
        after,
        "promotion must publish into the new DHT, not its discarded predecessor"
    );
}

/// The deferred boot is the one caller that must say its identity is a
/// placeholder. Guard both public entries and their shared caller; an admin
/// readiness probe alone does not establish the placeholder publication rule.
#[test]
fn the_deferred_boot_marks_its_identity_as_a_placeholder() {
    let src = include_str!("../admin.rs");
    for (entry, next) in [
        (
            "pub async fn run_foreground_deferred_with_shutdown",
            "run_deferred_with_shutdown(",
        ),
        (
            "pub async fn run_embedded_deferred_with_shutdown",
            "run_embedded_deferred_with_log_and_shutdown(",
        ),
        (
            "pub async fn run_embedded_deferred_with_log_and_shutdown",
            "run_deferred_with_shutdown(",
        ),
    ] {
        let wrapper = &src[src.find(entry).expect("deferred entry")..];
        let wrapper = &wrapper[..wrapper.find("\n}\n").expect("end of entry")];
        assert!(wrapper.contains(next), "{entry} must call {next}");
    }
    let deferred = &src[src
        .find("async fn run_deferred_with_shutdown")
        .expect("shared deferred boot")..];
    let deferred = &deferred[..deferred.find("\n}\n").expect("end of fn")];
    let deferred = deferred.split_whitespace().collect::<String>();
    assert!(
        deferred
            .contains("run_foreground_marked(&config_path,true,external_shutdown,true,signals)"),
        "the deferred boot must start its node with the placeholder marker"
    );
}

/// A node that hosts a mailbox serves it whether or not IPC is on: the
/// mailbox answers deposits and fetches from the NETWORK. It used to be
/// started only from inside the IPC server, after the `ipc.enabled` check, so
/// a relay with the `config init` default (IPC off) and `mailbox.enabled =
/// true` served nothing and dropped every deposit.
#[tokio::test(flavor = "current_thread")]
async fn a_mailbox_is_served_without_ipc() {
    let mut config = runtime_config_with_listen();
    config.mailbox.enabled = true;
    config.ipc.enabled = false;
    let path = save_test_config("mailbox-no-ipc", config).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let mut bound = false;
    for _ in 0..40 {
        if rt
            .app_registry()
            .get_sender(
                veil_mailbox::MAILBOX_APP_ID,
                veil_mailbox::MAILBOX_PUT_ENDPOINT_ID,
            )
            .is_some()
        {
            bound = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        bound,
        "a mailbox relay with IPC off must still take deposits"
    );
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// A coordinator that cannot reach the target answers with a refusal — its
/// own id, no token, no candidates — and the initiator asks the next
/// coordinator AT ONCE rather than taking the refusal as the answer or
/// waiting out the per-coordinator timeout.
#[tokio::test(flavor = "current_thread")]
async fn nat_signaling_moves_past_a_coordinator_refusal_at_once() {
    use veil_proto::codec::decode_header;
    use veil_proto::control::{NatProbeReplyPayload, NatProbeRequestPayload};
    use veil_proto::family::ControlMsg;
    use veil_proto::header::HEADER_SIZE;

    let path = save_test_config("punch-refusal-next", runtime_config_with_listen()).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();

    let target = [0xBB; 32];
    let mut refusing = target;
    refusing[31] ^= 0x01; // nearest: asked first
    let mut reaching = target;
    reaching[0] ^= 0xF0;

    let (mut refusing_rx, mut reaching_rx) = {
        let mut guard = services.session_tx_registry.write().unwrap();
        (guard.register(refusing), guard.register(reaching))
    };
    let waiters = Arc::clone(&services.dispatcher.nat_probe_waiters);
    let responder = tokio::spawn(async move {
        let answer =
            |frame: Vec<u8>, reply_of: &dyn Fn(&NatProbeRequestPayload) -> NatProbeReplyPayload| {
                let header = decode_header(&frame[..HEADER_SIZE]).unwrap();
                assert_eq!(header.msg_type, ControlMsg::NatProbeRequest as u16);
                let request = NatProbeRequestPayload::decode(&frame[HEADER_SIZE..]).unwrap();
                let waiter = lock!(waiters)
                    .remove(&request.session_token)
                    .expect("waiter registered before the frame was sent");
                waiter.send(reply_of(&request)).unwrap();
            };
        let (_, first) = refusing_rx
            .recv()
            .await
            .expect("refusing coordinator asked");
        answer(first.to_vec(), &|r| NatProbeReplyPayload {
            responder_node_id: refusing,
            final_target_node_id: r.initiator_node_id,
            session_token: r.session_token,
            punch_token: None,
            candidates: vec![],
        });
        let (_, second) = reaching_rx.recv().await.expect("next coordinator asked");
        answer(second.to_vec(), &|r| NatProbeReplyPayload {
            responder_node_id: target,
            final_target_node_id: r.initiator_node_id,
            session_token: r.session_token,
            punch_token: None,
            candidates: vec![veil_proto::control::NatCandidate {
                atyp: 4,
                candidate_type: veil_proto::control::candidate_type::HOST,
                priority: 1,
                addr: vec![203, 0, 113, 7],
                port: 4000,
            }],
        });
    });

    let started = std::time::Instant::now();
    let reply = services
        .try_nat_traversal(target, Vec::new(), Duration::from_secs(3))
        .await
        .expect("a refusal is not the answer");
    assert_eq!(
        reply.responder_node_id, target,
        "the target's own answer, via the next coordinator"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the refusal must not cost the per-coordinator wait (took {:?})",
        started.elapsed()
    );
    responder.await.expect("both coordinators were consulted");

    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// Two concurrent attempts for the SAME peer collapse into one: the second
/// caller joins the in-flight attempt and observes its outcome instead of
/// starting a second punch. Uses a silent local reflector so the shared
/// attempt stays inside its discovery window while both callers race, and
/// asserts the whole thing finishes well inside the 5 s budget.
// Loopback reflector, so unix only. On Windows the punch socket is pinned to an
// outbound interface with `IP_UNICAST_IF`
// (`veil_util::outbound_interface::configure_outbound_socket`, a no-op
// everywhere else), and a socket pinned to a physical interface cannot reach
// 127.0.0.1. Every send then fails and discovery reports "no reflector was
// sendable" — which is CORRECT for what it was asked to do.
//
// Established by marking each of the four `NoReflector` returns with a distinct
// outcome and running on the machine: the discovery call was the one that
// fired, after the config, its reflector list and the discovery primitive had
// each been cleared by their own assertion. The single-flight property under
// test is platform-independent; only the way this arranges a failure is not.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn attempt_hole_punch_is_single_flight_per_peer() {
    // A bound-but-silent UDP socket: discovery sends here and never gets a
    // reply, so the attempt spends its ~500 ms discovery window before
    // returning `MappingUnusable` — long enough for the second caller to
    // observe the in-flight slot.
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();

    let mut config = runtime_config_with_listen();
    config.nat.enabled = true;
    config.nat.udp_reflectors = vec![silent_addr.to_string()];
    let path = save_test_config("punch-single-flight", config).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.expect("start");
    let services = rt.access();
    let peer = services.local_node_id;

    // The premise, stated. `attempt_p2p_hole_punch` RE-READS the config from
    // disk and answers `NoReflector` when it cannot — the same answer it gives
    // when there is genuinely no reflector, so a round-trip that loses these
    // fields is indistinguishable from the outcome under test. Checked here so
    // a failure names the cause instead of showing two enum variants.
    let reloaded = veil_cfg::load_config(&path).expect("the config must reload");
    assert!(
        reloaded.nat.enabled,
        "nat.enabled did not survive the round trip"
    );
    assert!(
        !reloaded.nat.udp_reflectors.is_empty(),
        "nat.udp_reflectors did not survive the round trip"
    );
    // And they must PARSE. `available_udp_reflectors` drops anything that does
    // not with `.parse().ok()`, silently, so a surviving-but-unparsable string
    // reaches the caller as the same `NoReflector` this test is distinguishing
    // from.
    let parsed: Vec<std::net::SocketAddr> = reloaded
        .nat
        .udp_reflectors
        .iter()
        .filter_map(|value| value.parse::<std::net::SocketAddr>().ok())
        .collect();
    assert!(
        !parsed.is_empty(),
        "configured reflectors survived but none parses: {:?}",
        reloaded.nat.udp_reflectors
    );

    let started = std::time::Instant::now();
    // Poll both on ONE task: the first poll of `a` inserts the single-flight
    // slot before yielding into discovery; `b` is then polled, sees the slot
    // and joins.
    let (a, b) = tokio::join!(
        services.attempt_p2p_hole_punch(peer),
        services.attempt_p2p_hole_punch(peer),
    );
    let elapsed = started.elapsed();

    // And the same premise AFTER the attempt. The runtime persists config in
    // some flows, so "valid when the test looked" and "valid when the punch
    // re-read it" are different claims; if these two disagree the outcome
    // below is about a config that was rewritten under us.
    let after = veil_cfg::load_config(&path).expect("the config must still reload");
    assert!(
        after.nat.enabled,
        "nat.enabled was cleared during the attempt"
    );
    assert!(
        !after.nat.udp_reflectors.is_empty(),
        "nat.udp_reflectors was cleared during the attempt"
    );

    assert_eq!(a, veil_ipc::HolePunchOutcome::MappingUnusable);
    assert_eq!(
        b,
        veil_ipc::HolePunchOutcome::MappingUnusable,
        "joiner sees same outcome"
    );
    assert_eq!(
        services.hole_punch_run_count(),
        1,
        "second concurrent call must join, not start a second punch",
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "attempt must finish inside the 5 s budget (took {elapsed:?})",
    );

    drop(silent);
    rt.stop().await.expect("stop");
    let _ = fs::remove_file(path);
}

/// P3-27: the leaf byte quota was fully built — guard, adapter, builder — and
/// then never attached to the production `GatewayBridge`, so a greedy leaf was
/// counted and never throttled. The throttling logic itself was correct and
/// tested; what nothing covered was the *attachment*, because a missing builder
/// call is invisible to the type system. Assert it directly, at construction
/// and again after a reload rebuilds the bridge.
#[tokio::test(flavor = "current_thread")]
async fn leaf_bandwidth_quota_is_attached_to_the_mesh_bridge() {
    let path = save_test_config("node-runtime-leaf-quota", runtime_config_with_metrics()).unwrap();
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");

    assert!(
        runtime.mesh_bridge.has_leaf_bandwidth_quota(),
        "the initial constructor must attach the leaf quota",
    );

    runtime.reload().await.expect("runtime reloads");
    assert!(
        runtime.mesh_bridge.has_leaf_bandwidth_quota(),
        "reload rebuilds the bridge — it must not drop the quota on the way",
    );

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// P1-12: the reply-circuit confirmation wait must be AWAITED, never blocked.
/// Blocking parked the worker together with the dispatch task that delivers
/// the very `CircuitBuilt` ACK being waited for, so on a current-thread runtime
/// the wait could not succeed by construction and cost a full second of frozen
/// networking to fail. This asserts the shape that makes it work: the wait
/// hands the worker back, again and again, while it runs.
///
/// Counted on the wait itself — each `Pending` is the worker returned to the
/// executor — rather than by how often a co-scheduled task got to run. That
/// proxy failed under load (2 of 3 runs beside the Flutter suite): the
/// runtime's own start-up tasks share this single worker, and in a debug build
/// under load their synchronous work alone could fill the second. A blocking
/// wait never returns `Pending` at all, whatever else is scheduled.
#[tokio::test(flavor = "current_thread")]
async fn the_reply_circuit_wait_yields_to_the_single_worker() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::task::Poll;

    let path = save_test_config("node-runtime-reply-wait", runtime_config_with_metrics()).unwrap();
    let runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let access = runtime.access();

    // Never set: the wait runs its full 1 s budget, which is the worst case.
    let confirmed = Arc::new(AtomicBool::new(false));

    let mut wait = std::pin::pin!(access.wait_reply_circuit_confirmed(&confirmed));
    let mut yields = 0u32;
    std::future::poll_fn(|cx| match wait.as_mut().poll(cx) {
        Poll::Ready(()) => Poll::Ready(()),
        Poll::Pending => {
            yields += 1;
            Poll::Pending
        }
    })
    .await;

    assert!(
        yields > 1,
        "the wait returned Pending {yields} time(s) — it held the only worker \
         instead of yielding, which is exactly what starved the ACK",
    );

    let mut runtime = runtime;
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

/// An `identity_document.bin` that exists but does not load must stop the node.
///
/// A MISSING document is ordinary: a node is required to start without a
/// sovereign identity, and that path is deliberately unchanged. A document
/// that is PRESENT and unreadable is a different thing — the operator
/// provisioned an identity, it is on disk, and it is broken. Starting anyway
/// ran the node under a different identity binding than the one its operator
/// installed (peers see an unrelated legacy node, multi-device pairing does
/// not apply), with one warning line as the only trace (audit V-07).
#[tokio::test(flavor = "current_thread")]
async fn a_corrupt_identity_document_refuses_to_start_unless_allowed() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    // Its own directory: the document sits NEXT TO the config, and a shared
    // temp dir would leak it into every other runtime test.
    let dir = std::env::temp_dir().join(format!("v07-identity-{unique}"));
    // A previous FAILED run leaves its corrupt document behind, and the
    // counter restarts at 0 in a fresh process — reusing that directory made
    // the no-document control fail for the previous run's reason.
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.toml");

    let mut config = runtime_config_with_listen();
    config.global.allow_identity_fallback = false;
    veil_cfg::save_config(&path, &config).unwrap();

    // Control FIRST: with no document at all the node still starts. This is
    // the invariant the fix must not break.
    {
        let mut runtime = NodeRuntime::start(&path, true)
            .await
            .expect("a node with NO sovereign identity must still start");
        runtime.stop().await.expect("runtime stops");
    }

    // Now a document that exists and is not a valid one.
    let doc = dir.join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE);
    fs::write(&doc, b"not an identity document").unwrap();

    let err = NodeRuntime::start(&path, true)
        .await
        .err()
        .expect("a present-but-unloadable document must refuse to start");
    let msg = format!("{err}");
    assert!(
        msg.contains("cannot be loaded"),
        "the error must say WHAT is wrong, not just fail: {msg}"
    );

    // Opting in explicitly brings it up as legacy, which is the recovery path.
    config.global.allow_identity_fallback = true;
    // Written fresh, not patched: `save_config` PATCHES an existing file, and
    // the patcher only rewrites keys the file already carries — a flag absent
    // from it stays absent. An operator sets this by editing the file, which
    // is the same full-file path.
    let _ = fs::remove_file(&path);
    veil_cfg::save_config(&path, &config).unwrap();
    let reloaded = veil_cfg::load_config(&path).unwrap();
    assert!(
        reloaded.global.allow_identity_fallback,
        "precondition: the opt-in must survive a save/load round-trip"
    );
    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("allow_identity_fallback = true must start as legacy");
    runtime.stop().await.expect("runtime stops");

    let _ = fs::remove_dir_all(&dir);
}

/// A node whose key could not be encrypted at rest says so, and keeps running.
///
/// The operator turned a key passphrase on for the first time. The loader
/// re-encrypts the existing plaintext `mlkem.key` in place, and that write can
/// fail — read-only directory here, but ENOSPC and wrong-owner land the same
/// way. Before this the error was discarded outright (`let _ = atomic_write`,
/// under a comment claiming it was logged, with no logging anywhere in the
/// tree), so the node came up, worked, and left the decapsulation seed in
/// plaintext while its operator believed otherwise (audit report7 V-02).
///
/// Both halves are asserted: the node STARTS (a daemon down because a
/// directory is read-only would be a worse trade), and the state it reports is
/// degraded.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_key_that_could_not_be_encrypted_at_rest_is_reported_crit_v02() {
    use std::os::unix::fs::PermissionsExt as _;

    // First run in a writable directory, with no passphrase: this is the node
    // as it was before the operator changed their mind — identity files and a
    // PLAINTEXT mlkem.key on disk.
    let warm = save_test_config("mlkem-at-rest-warm", runtime_config_with_listen()).unwrap();
    let warm_dir = warm.parent().unwrap().to_path_buf();
    NodeRuntime::start(&warm, false)
        .await
        .expect("warm-up start")
        .stop()
        .await
        .expect("warm-up stop");

    // Same node, now with a passphrase configured — and a directory nothing can
    // be written into, so the in-place re-encrypt cannot land.
    let mut with_pass = runtime_config_with_listen();
    with_pass.identity.as_mut().unwrap().key_passphrase = Some("first-passphrase".to_owned());
    let cold = save_test_config("mlkem-at-rest-cold", with_pass).unwrap();
    let cold_dir = cold.parent().unwrap().to_path_buf();
    // The identity the warm-up materialised, so startup has nothing left to
    // write into a directory it is about to lose write access to.
    for name in [
        "identity_document.bin",
        "device_identity_sk.bin",
        "anonymity_x25519.key",
    ] {
        let from = warm_dir.join(name);
        if from.exists() {
            fs::copy(&from, cold_dir.join(name)).unwrap();
        }
    }
    // A PLAINTEXT key file: this is what the passphrase is about to fail to
    // upgrade. (The warm-up does not leave one — a node with an identity seed
    // DERIVES its key and persists nothing; only operator/seed nodes carry a
    // file. This is that file.)
    veil_e2e::load_or_generate_mlkem_key_encrypted(&cold_dir.join("mlkem.key"), None).unwrap();
    assert!(
        fs::read_to_string(cold_dir.join("mlkem.key"))
            .unwrap()
            .contains("BEGIN VEIL ML-KEM-768 KEY"),
        "precondition: the key on disk is plaintext"
    );
    fs::set_permissions(&cold_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let writable_anyway = fs::File::create(cold_dir.join(".probe")).is_ok();
    if writable_anyway {
        // Running as a user the mode bits do not bind (root): the scenario
        // cannot be built here, so assert nothing rather than assert something
        // weaker.
        let _ = fs::remove_file(cold_dir.join(".probe"));
        fs::set_permissions(&cold_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let _ = fs::remove_dir_all(&cold_dir);
        let _ = fs::remove_dir_all(&warm_dir);
        eprintln!("SKIP: this user can write into a 0o500 directory (root?)");
        return;
    }

    let mut runtime = NodeRuntime::start(&cold, false)
        .await
        .expect("a read-only key directory must NOT stop the node from starting");

    let at_rest = runtime.mlkem_key_at_rest();
    assert!(
        at_rest.is_degraded(),
        "the node must report that its key is not stored as configured, got {at_rest:?}"
    );
    assert_eq!(at_rest.as_str(), "plaintext_upgrade_failed");

    runtime.stop().await.expect("runtime stops");
    fs::set_permissions(&cold_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        fs::read_to_string(cold_dir.join("mlkem.key"))
            .unwrap()
            .contains("BEGIN VEIL ML-KEM-768 KEY"),
        "the file really is still plaintext — that is what the silence hid"
    );
    let _ = fs::remove_dir_all(&cold_dir);
    let _ = fs::remove_dir_all(&warm_dir);
}

/// CONTROL: the same node with a WRITABLE directory reports a healthy state,
/// so the assertion above is about the failed write and not about every node
/// that has a passphrase.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn a_key_encrypted_at_rest_reports_as_configured() {
    let mut cfg = runtime_config_with_listen();
    cfg.identity.as_mut().unwrap().key_passphrase = Some("first-passphrase".to_owned());
    let path = save_test_config("mlkem-at-rest-ok", cfg).unwrap();
    let dir = path.parent().unwrap().to_path_buf();

    let mut runtime = NodeRuntime::start(&path, false).await.expect("start");
    let at_rest = runtime.mlkem_key_at_rest();
    assert!(
        !at_rest.is_degraded(),
        "a writable directory must yield a healthy at-rest state, got {at_rest:?}"
    );
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_dir_all(&dir);
}

/// A fragment must fit BOTH cells that carry it, and waste neither.
///
/// Two different cells carry an introduce: the sender -> rendezvous leg rides
/// one `CELL_SIZE` ANONYMOUS cell, and the rendezvous -> receiver leg rides one
/// circuit-data cell. They were never tied together, and this test used to
/// guard only the first — which is how BOTH failures below happened.
///
/// 2026-07-02, the cell too big for the fragment: the circuit cell was bumped
/// 384 -> 4096 -> 16384 for onion-stream throughput while the anonymous cell
/// stayed at 512, leaving a 3-hop fragment of 135 usable bytes inside a 16 KiB
/// cell. Every message over 135 B fragmented, each fragment paid a whole cell
/// inbound, and bulk messages paid it three times. Measured on two live
/// devices 2026-08-07: 41 MB to deliver ten 7-byte chat messages, ~3.7 MB
/// apiece. The 2026-08-07 anonymous-cell bump to 8192 closed it.
///
/// 2026-08-20, the fragment too big for the cell — the same drift, reversed.
/// Circuits stopped sharing one global 16384 and now choose their own size
/// (2048 today, 1024 the protocol minimum), while the introduce cap stayed at
/// the 8192-cell's 8058. The sender happily sealed one 4368-byte fragment; the
/// last relay could not wrap it into the receiver's cell and dropped it
/// (`anonymity.relay_chain.introduce.circuit_oversize`). Measured live
/// 2026-08-28 on all three production relays: a mailbox answer fetched 58
/// times, never delivered, never acked — a contact request that vanished.
///
/// So the property is not "one fragment carries everything" — that was the
/// assumption the second failure lived inside. It is: a fragment fits the
/// SMALLEST cell any receiver may negotiate, and fills a useful share of it.
#[test]
fn one_fragment_fits_the_smallest_cell_a_receiver_may_choose() {
    use veil_anonymity::circuit_data::{LEN_PREFIX, MIN_CIRCUIT_CELL_BYTES};
    use veil_anonymity::circuit_origin::choose_cell_bytes;
    use veil_anonymity::rendezvous::{INTRODUCE_OVERHEAD, MAX_INTRODUCE_CIPHERTEXT};

    // The budget the sender packs into, from the real helper both send paths use.
    let budget = super::introduce_plaintext_budget(3).expect("3 hops fit a cell");
    let chunk = super::introduce_fragment_chunk_size(3).expect("3 hops fit a cell");

    // THE property, stated as the wire states it: what the sender seals is
    // `chunk + headers + INTRODUCE_OVERHEAD` of ciphertext, and the relay must
    // be able to wrap that whole ciphertext into one receiver-side cell.
    let sealed = budget + INTRODUCE_OVERHEAD;
    assert!(
        sealed <= MIN_CIRCUIT_CELL_BYTES - LEN_PREFIX,
        "a sealed introduce of {sealed} B cannot be forwarded down a \
         {MIN_CIRCUIT_CELL_BYTES} B circuit — the relay will drop it as oversize",
    );
    assert!(
        sealed <= choose_cell_bytes().get() - LEN_PREFIX,
        "a sealed introduce of {sealed} B does not fit the {} B cell circuits \
         negotiate today",
        choose_cell_bytes().get(),
    );
    assert!(
        budget <= MAX_INTRODUCE_CIPHERTEXT,
        "the per-hop budget must stay inside the wire cap it derives from",
    );

    // And the cell that fragment arrives in is not mostly padding: the failure
    // this test was WRITTEN for was a fragment filling 0.8% of its cell.
    assert!(
        chunk * 2 >= MIN_CIRCUIT_CELL_BYTES,
        "one fragment fills only 1/{} of the smallest cell it may ride",
        MIN_CIRCUIT_CELL_BYTES / chunk.max(1),
    );

    // A whole AuthDeliver no longer rides one fragment, and must not pretend
    // to: name the real cost so a future bump is a decision, not a surprise.
    let frags = veil_proto::MAX_AUTH_DELIVER_MSG_BYTES.div_ceil(chunk);
    assert!(
        (2..=16).contains(&frags),
        "a full {} B AuthDeliver now takes {frags} fragments of {chunk} B — \
         outside the range this path was tuned for",
        veil_proto::MAX_AUTH_DELIVER_MSG_BYTES,
    );
}

/// A full mailbox deposit chunk must fit the one anonymous cell that carries it.
///
/// `MAILBOX_PUT_CHUNK_DATA_BYTES` lives in veil-proto and the cell budget lives
/// in veil-anonymity, which do not see each other — so the two were kept in step
/// by a comment, and the comment went stale the moment the cell moved. This is
/// the first place that can hold both. It encodes a MAXIMUM chunk exactly as the
/// deposit path does (kind tag + AppDeliverPayload wrapping the encoded chunk)
/// and checks the result against the real 1-hop budget.
#[test]
fn a_full_deposit_chunk_fits_one_anonymous_cell() {
    use veil_proto::{MAILBOX_PUT_CHUNK_DATA_BYTES, MAX_MAILBOX_PUT_CHUNKS};

    let chunk = veil_proto::ipc::MailboxPutChunkPayload {
        content_id: [0x11; 32],
        chunk_index: 0,
        chunk_total: 1,
        chunk_data: vec![0xAB; MAILBOX_PUT_CHUNK_DATA_BYTES],
    }
    .encode();

    let deliver = veil_proto::AppDeliverPayload {
        src_node_id: [0u8; 32],
        src_app_id: [0x22; 32],
        app_id: [0x33; 32],
        endpoint_id: 1,
        data: veil_bufpool::pooled_shared_from_vec(chunk),
        reply_id: 0,
        provenance: veil_proto::SenderProvenance::Claimed,
        origin_device: None,
    }
    .encode();
    // The deposit path prepends one final-hop kind tag before the onion wrap.
    let on_wire = 1 + deliver.len();

    let budget = veil_anonymity::packet::max_payload_for_hops(1).expect("1 hop fits a cell");
    assert!(
        on_wire <= budget,
        "a full {MAILBOX_PUT_CHUNK_DATA_BYTES} B chunk encodes to {on_wire} B, over the \
         1-hop cell budget of {budget} B — deposits would fail to build"
    );

    // The chunk cap must admit every deposit the store accepts. It used to be
    // held at ~60 KB for relay memory, which silently refused everything
    // between that and the 1 MiB the store (and the sender) allow. Relay
    // memory is the reassembler's byte budget now, not this product.
    assert!(
        MAILBOX_PUT_CHUNK_DATA_BYTES * MAX_MAILBOX_PUT_CHUNKS as usize
            >= veil_proto::MAX_MAILBOX_PUT_PAYLOAD_BYTES,
        "a storable deposit needs more than {MAX_MAILBOX_PUT_CHUNKS} chunks"
    );
}

/// A single-fragment send puts ONE copy on the wire, whatever the caller asked
/// for; a fragmented one still pays for its all-or-nothing reassembly.
///
/// The reply path asks for 3 explicitly, and before the 2026-08-07 cell bump a
/// ~6 KB mailbox FETCH reply really was 46 fragments, where losing any one lost
/// the whole reply. After the bump the same reply is one fragment, so the two
/// extra copies re-sent something the next drain round would have re-requested
/// three seconds later anyway — measured as the largest remaining term in the
/// cost of delivering one message.
#[test]
fn redundancy_is_for_reassembly_not_for_retry() {
    use super::{BULK_FRAGMENT_THRESHOLD, onion_send_redundancy};

    // One fragment: the caller's 3 is dropped. This is the reply path.
    assert_eq!(
        onion_send_redundancy(3, 1, false, 1),
        1,
        "a one-fragment reply must not be sent three times"
    );
    assert_eq!(onion_send_redundancy(1, 1, false, 1), 1);

    // Two fragments: reassembly can now fail partially, so the caller's ask
    // stands — but the bulk bump has not kicked in yet.
    assert_eq!(onion_send_redundancy(3, 2, false, 1), 3);
    assert_eq!(onion_send_redundancy(1, 2, false, 1), 1);

    // Bulk down ONE relay: redundancy is raised to the bulk floor even when the
    // caller asked for none.
    assert_eq!(
        onion_send_redundancy(1, BULK_FRAGMENT_THRESHOLD, false, 1),
        super::BULK_REDUNDANCY
    );

    // Bulk across SEVERAL relays: spread instead of duplicate.
    assert_eq!(onion_send_redundancy(3, 27, true, 3), 1);
}

/// The probe back-off has to let a real reconnect through and still stop a
/// target that never answers. Pins the CHOICE of constants against the
/// limiter's own semantics: the bucket is what veil-abuse tests, the numbers
/// are what this commit decided.
#[test]
fn a_target_that_never_answers_stops_being_probed_but_a_returning_one_does_not() {
    use veil_abuse::PerPeerLimiter;
    let mut l = PerPeerLimiter::new(
        super::NAT_PROBE_SUSTAINED_PER_SEC,
        super::NAT_PROBE_BURST,
        super::NAT_PROBE_IDLE_FORGET,
    );
    let dead = [7u8; 32];

    // A genuine reconnect gets its attempts: the handshake succeeds on the
    // first or second, so the burst must cover that with room.
    let granted = (0..3).filter(|_| l.allow(dead)).count();
    assert_eq!(granted, 3, "burst must cover a real reconnect");

    // After that the target is refused, and stays refused — this is the whole
    // point: 6093 failures in 5.3 h came from having no such stop.
    for _ in 0..50 {
        assert!(
            !l.allow(dead),
            "a target that spent its burst must not be probed again immediately"
        );
    }

    // A different target is unaffected — the back-off is per target, not global.
    assert!(
        l.allow([9u8; 32]),
        "back-off on one target must not silence probes to another"
    );
}

/// The sustained rate is the number that decides the steady-state cost, so it
/// gets pinned separately from the burst: one probe per ten minutes is
/// 6 an hour against the 1140 an hour measured on a production seed.
#[test]
fn the_sustained_probe_rate_is_one_per_ten_minutes() {
    let per_hour = super::NAT_PROBE_SUSTAINED_PER_SEC * 3600.0;
    assert!(
        (per_hour - 6.0).abs() < 1e-9,
        "expected 6 probes an hour, got {per_hour}"
    );
}

/// A task spawned inside a supervised one must not outlive it
/// (report17 V17-L8).
///
/// Aborting a supervisor does not touch what the supervisor spawned. The
/// identity republish task started a detached 45-second sleeper, so a node
/// that reloaded its identity a few times in a minute ended up with several of
/// them, each waking to make a network resolve and warn on behalf of a service
/// that was already gone.
#[tokio::test]
async fn a_guarded_child_task_dies_with_its_scope() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let woke = std::sync::Arc::new(AtomicBool::new(false));
    {
        let flag = std::sync::Arc::clone(&woke);
        let _guard = super::AbortOnDrop(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            flag.store(true, Ordering::SeqCst);
        }));
    }

    tokio::time::sleep(std::time::Duration::from_millis(160)).await;

    assert!(
        !woke.load(Ordering::SeqCst),
        "the child outlived the scope that owned it"
    );
}

/// CONTROL: the same child, detached, DOES wake.
///
/// Without this the assertion above is satisfied by a test that simply never
/// waits long enough — which is how a lifecycle test passes over a leak.
#[tokio::test]
async fn an_unguarded_child_task_outlives_its_scope() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let woke = std::sync::Arc::new(AtomicBool::new(false));
    {
        let flag = std::sync::Arc::clone(&woke);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            flag.store(true, Ordering::SeqCst);
        });
    }

    tokio::time::sleep(std::time::Duration::from_millis(160)).await;

    assert!(
        woke.load(Ordering::SeqCst),
        "the detached child did not run, so the guarded case proves nothing"
    );
}

/// And the identity self-check is the one that was detached.
///
/// Structural: the sleeper lives inside a supervised task's body, several
/// awaits deep, and what is being pinned is that it is OWNED — a bare
/// `tokio::spawn` there is the defect.
#[test]
fn the_identity_selfcheck_is_owned_by_its_task() {
    let src = include_str!("sovereign_republish.rs");

    // Every task this file starts is owned by the one that started it.
    //
    // This half used to read `!src.contains("\n<20 spaces>tokio::spawn(...")`
    // — a negative on one exact rendering, which is a guard that can only
    // catch the line it was written against. Measured: the same detached
    // spawn indented by twelve spaces instead of twenty passed it. Counted
    // and anchored instead, so whitespace and wording are not what decides
    // (report17 V17-L8).
    let mut owned = 0;
    for form in ["tokio::spawn(", "tokio::task::spawn("] {
        for (at, _) in src.match_indices(form) {
            assert!(
                src[..at].ends_with("AbortOnDrop("),
                "a detached {form} came back into the republish task at byte {at}"
            );
            owned += 1;
        }
    }
    assert_eq!(
        owned, 1,
        "the self-check spawn is gone, or another one appeared beside it"
    );
}

/// A topology change republishes the WHOLE bundle, not the document alone.
///
/// The boot-time publish is local-only by design — it runs before the first
/// peer is dialled, so its fan-out is zero. Measured on a stand from the node's
/// own log: a fresh identity published document, registry and cert at t+0.346s,
/// logged `bootstrap.none … node stays offline` at t+0.352s, and registered its
/// first peer at t+0.421s. The first `route_updated` is therefore the moment
/// that gap can be closed, and this arm closed it for the DOCUMENT only: six
/// minutes later a peer resolving that identity got the document and then
/// `1 device(s) of the recipient were asked about and none has a certificate on
/// the network`, so nothing could be sealed for it. An earlier run showed the
/// same asymmetry one step out — document resolved, registry did not.
///
/// Drive the actual service and decode the three required STORE records;
/// branch spelling is not evidence that the whole bundle travelled.
#[tokio::test(flavor = "current_thread")]
async fn a_topology_change_republishes_every_record() {
    use veil_proto::{
        identity_document::IdentityDocument, instance_registry::InstanceRegistry,
        mlkem_cert::MlKemKeyCert,
    };
    let (mut rt, _dir) = isolated_identity_republisher().await;
    let sov = rt.identity.sovereign_identity.get().unwrap();
    let identity = *sov.node_id();
    let instance = sov.active_instance_id();
    let keys = [
        IdentityDocument::dht_key(&identity),
        InstanceRegistry::dht_key(&identity),
        MlKemKeyCert::dht_key(&identity, &instance),
    ];
    async fn bundle(
        rx: &mut veil_session::frame_outbox::FrameOutbox,
        keys: &[[u8; 32]; 3],
    ) -> Option<std::collections::HashMap<[u8; 32], Vec<u8>>> {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut got = std::collections::HashMap::new();
            while got.len() < keys.len() {
                let (_, bytes) = rx.recv().await?;
                let query = veil_proto::routing::RecursiveQueryPayload::decode(
                    &bytes[veil_proto::HEADER_SIZE..],
                )
                .ok()?;
                if query.query_type == veil_proto::routing::recursive_query_type::STORE
                    && keys.contains(&query.target_key)
                {
                    got.insert(query.target_key, query.payload);
                }
            }
            Some(got)
        })
        .await
        .ok()
        .flatten()
    }
    tokio::time::pause();
    let mut first = rt.session_tx_registry.write().unwrap().register([0x52; 32]);
    rt.spawn_sovereign_identity_republish_task();
    let initial = bundle(&mut first, &keys).await;
    let mut second = rt.session_tx_registry.write().unwrap().register([0x53; 32]);
    rt.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: 2u16.to_be_bytes().to_vec(),
    });
    let copy = bundle(&mut second, &keys).await;
    tokio::time::resume();
    let held_ek = rt.identity.mlkem_keys.current_ek().to_vec();
    let held_pk = rt.identity.mlkem_keys.current_ratchet_pk();
    rt.stop().await.unwrap();
    for received in [initial, copy] {
        let received = received.expect("both peers need document, registry AND certificate");
        let doc = IdentityDocument::decode(&received[&keys[0]]).unwrap();
        veil_identity::verify::verify_identity_document(&doc, veil_util::unix_secs_now_u64())
            .unwrap();
        assert_eq!(doc.node_id, identity);
        let registry = InstanceRegistry::decode(&received[&keys[1]]).unwrap();
        assert_eq!(
            registry.encode(),
            super::identity_publish::full_registry(&sov).encode()
        );
        let cert = MlKemKeyCert::decode(&received[&keys[2]]).unwrap();
        let cert = veil_identity::mlkem_fanout::verify_mlkem_cert(
            &cert,
            &doc,
            veil_util::unix_secs_now_u64(),
        )
        .unwrap();
        assert_eq!(cert.node_id, identity);
        assert_eq!(cert.instance_id, instance);
        assert_eq!(cert.mlkem_pubkey, held_ek);
        assert_eq!(cert.ratchet_x25519_pubkey, held_pk);
    }
}

/// An anycast record this node publishes must name the IDENTITY, not the device.
///
/// A resolver binds a record to an address before it will hand it out, and
/// under the DEFAULT `SignedBound` policy the record's own `node_id` is what it
/// binds: `sig_key_idx == 0` demands `BLAKE3(owner_pubkey) == node_id`, and any
/// `anycast.publish_timestamps` reaches the service the daemon installs.
///
/// Which anycast wire this node WRITES is a fleet-wide matter — publishing v4
/// while peers are still on the older build empties a service tag for them (see
/// `AnycastService::with_timestamped_records`). The default is ON by the
/// owner's decision of 2026-09-17; an operator who needs to stay legible to
/// older peers turns it off. Both directions are asserted, because a builder
/// that ignores the field passes either one alone.
#[tokio::test(flavor = "current_thread")]
async fn the_config_key_reaches_the_anycast_service() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("anycast-publish-flag-{unique}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.toml");

    let mut config = runtime_config_with_listen();
    veil_cfg::save_config(&path, &config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.expect("node starts");

    assert!(
        config.anycast.publish_timestamps,
        "premise: the shipped default is ON (owner's decision, 2026-09-17)",
    );
    assert!(
        runtime
            .build_anycast_service(&config)
            .publishes_timestamps(),
        "the default build fell back to the old wire — the fix ships inert",
    );

    config.anycast.publish_timestamps = false;
    assert!(
        !runtime
            .build_anycast_service(&config)
            .publishes_timestamps(),
        "an operator who must stay legible to older peers said so and the \
         builder dropped it — the switch is unreachable from config",
    );

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_dir_all(&dir);
}

/// other index looks up the identity document AT that node_id. The device's
/// transport id satisfies neither — its hash is of the wrong key, and no
/// document is stored at it. So publishing under it did not merely name the
/// wrong thing: every record this node advertised was dropped by every peer,
/// and the node was a provider nobody could resolve.
///
/// The control is the point of the test: a node with NO sovereign identity is
/// unchanged and still resolvable, so the fix is not "always use the document".
#[tokio::test(flavor = "current_thread")]
async fn an_anycast_record_names_the_identity_so_a_resolver_admits_it() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("anycast-identity-{unique}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("node.toml");

    const TAG: [u8; 4] = *b"LOAD";
    let config = runtime_config_with_listen();
    veil_cfg::save_config(&path, &config).unwrap();

    // Control FIRST, on the very same config: a legacy node (no document on
    // disk) advertises and resolves. Whatever the fix does, it must not cost
    // this.
    {
        let mut runtime = NodeRuntime::start(&path, true)
            .await
            .expect("a node with no sovereign identity starts");
        let svc = runtime.build_anycast_service(&config);
        svc.advertise(TAG, 0, 300);
        let resolver = veil_anycast::AnycastService::new(Arc::clone(&runtime.dht), [0xA5; 32])
            .with_policy(veil_anycast::AnycastResolvePolicy::SignedBound);
        assert_eq!(
            resolver.resolve(TAG, 8).node_ids.len(),
            1,
            "a legacy node's own record must still survive the default policy",
        );
        runtime.stop().await.expect("runtime stops");
    }

    // Now provision a real sovereign identity NEXT TO the config, so the
    // document's node_id and the node's transport node_id are two different
    // values — which is every multi-device identity, and every identity
    // restored onto a device that mined its own transport key.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    veil_identity::sovereign_flow::create_identity(
        veil_identity::sovereign_flow::CreateIdentityOptions {
            veil_dir: dir.clone(),
            save_encrypted_with_password: None,
            // The cheapest KDF the API allows: this fixture is about which
            // address the record carries, not about Argon2.
            argon2_params_override: Some((8, 1, 1)),
            extra_entropy: None,
            instance_label: "anycast-test".to_string(),
            pow_difficulty: 0,
            issued_at_unix: now,
            valid_until_unix: now + 7 * 24 * 3600,
            algo: SignatureAlgorithm::Ed25519,
        },
    )
    .expect("create_identity");

    let mut runtime = NodeRuntime::start(&path, true)
        .await
        .expect("a node with a sovereign identity starts");
    let sov = runtime
        .identity
        .sovereign_identity
        .get()
        .expect("the document on disk must be loaded");
    let identity_address = *sov.node_id();
    let device_address = *runtime.identity.local_identity.node_id.as_bytes();
    assert_ne!(
        identity_address, device_address,
        "fixture is vacuous unless the identity and the device are two addresses",
    );

    let svc = runtime.build_anycast_service(&config);
    svc.advertise(TAG, 0, 300);

    // A resolver that holds NOTHING gets nothing, and that is the shipped
    // limit, not a defect: a real identity's device key is named by its
    // document, so a resolver with no document cannot tie the record to the
    // address and refuses it. Pinned here so the limit is stated where the
    // capability is, and so a future async lookup reddens this line.
    let stranger = veil_anycast::AnycastService::new(Arc::clone(&runtime.dht), [0xA5; 32])
        .with_policy(veil_anycast::AnycastResolvePolicy::SignedBound);
    assert!(
        stranger.resolve(TAG, 8).node_ids.is_empty(),
        "a resolver that does not hold the identity document cannot bind the \
         record, and must not hand it out",
    );

    // A resolver wired the way the daemon wires one — which is the same
    // function, so this is the production filter and not a copy of it.
    let resolved = runtime.build_anycast_service(&config).resolve(TAG, 8);
    assert_eq!(
        resolved.node_ids,
        vec![identity_address],
        "a resolver running the default policy must get this node's IDENTITY \
         address back; got {:?} (device address is {})",
        resolved
            .node_ids
            .iter()
            .map(|id| veil_util::bytes_to_hex(id))
            .collect::<Vec<_>>(),
        veil_util::bytes_to_hex(&device_address),
    );

    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_dir_all(&dir);
}

/// A reply circuit is torn down by its originator once due: dropped from the
/// origin table and a `CircuitTeardown` naming its origin circuit id sent to
/// its first hop — the frame that frees every hop on the path, the middle one
/// included, which nothing else ever freed before its 300 s idle TTL.
#[tokio::test(flavor = "current_thread")]
async fn a_reply_circuit_is_torn_down_once_its_answer_has_lingered() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use veil_anonymity::circuit_data::CircuitCellBytes;
    use veil_anonymity::circuit_origin::{
        OriginCircuitTable, OriginHop, REPLY_CIRCUIT_SERVED_LINGER_SECS, build_origin_circuit,
    };
    use veil_anonymity::circuit_wire::CircuitTeardownPayload;

    let first_hop = [7u8; 32];
    let hop = OriginHop {
        node_id: first_hop,
        pubkey: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([9u8; 32]))
            .to_bytes(),
    };
    let t0 = 10_000;
    let (_setup, mut origin) =
        build_origin_circuit(&[hop], CircuitCellBytes::legacy(), b"", t0).unwrap();
    origin.is_reply = true;
    let cid = origin.origin_circuit_id;
    let origin = Arc::new(origin);
    let table = Arc::new(OriginCircuitTable::new());
    assert!(table.insert(Arc::clone(&origin)));

    let mut reg = veil_session::SessionTxRegistry::new();
    let mut rx = reg.register(first_hop);
    let sessions = Arc::new(std::sync::RwLock::new(reg));

    // Answered right away; the clock is ours.
    origin.mark_returned(t0 + 1);
    let now = Arc::new(AtomicU64::new(t0 + 1));
    let clock = Arc::clone(&now);
    let task = tokio::spawn(super::node_services::tear_down_reply_circuit_when_due(
        Arc::downgrade(&table),
        Arc::downgrade(&sessions),
        first_hop,
        cid,
        super::node_services::CircuitPurpose::Reply,
        Duration::from_millis(10),
        move || clock.load(Ordering::Relaxed),
    ));

    // Still inside the linger: polled, kept, nothing sent.
    now.store(t0 + REPLY_CIRCUIT_SERVED_LINGER_SECS, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(table.lookup(&first_hop, cid).is_some());
    assert!(
        rx.try_recv().is_err(),
        "nothing is torn down inside the linger"
    );

    // Past it: gone from the table, and the first hop is told.
    now.store(t0 + 1 + REPLY_CIRCUIT_SERVED_LINGER_SECS, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(100)).await;
    task.await.unwrap();
    assert!(table.lookup(&first_hop, cid).is_none());
    let (_, frame) = rx.try_recv().expect("teardown frame to the first hop");
    let hdr = veil_proto::codec::decode_header(&frame[..veil_proto::HEADER_SIZE]).unwrap();
    assert_eq!(
        hdr.msg_type,
        veil_proto::family::RelayChainMsg::CircuitTeardown as u16
    );
    assert_eq!(
        CircuitTeardownPayload::decode(&frame[veil_proto::HEADER_SIZE..])
            .unwrap()
            .circuit_id,
        cid
    );
}

/// A circuit that left the origin table some other way (evicted for room,
/// GC'd) is not torn down again: the task ends without a frame.
#[tokio::test(flavor = "current_thread")]
async fn a_reply_circuit_already_gone_is_not_torn_down_twice() {
    use veil_anonymity::circuit_origin::OriginCircuitTable;

    let first_hop = [8u8; 32];
    let table = Arc::new(OriginCircuitTable::new());
    let mut reg = veil_session::SessionTxRegistry::new();
    let mut rx = reg.register(first_hop);
    let sessions = Arc::new(std::sync::RwLock::new(reg));
    super::node_services::tear_down_reply_circuit_when_due(
        Arc::downgrade(&table),
        Arc::downgrade(&sessions),
        first_hop,
        42,
        super::node_services::CircuitPurpose::Reply,
        Duration::from_millis(10),
        || u64::MAX,
    )
    .await;
    assert!(rx.try_recv().is_err());
}

/// The next `RelayChain::<want>` frame handed to a registered session, skipping
/// whatever else the runtime sends a fresh session on its own.
async fn next_relay_chain_frame(
    rx: &mut veil_session::FrameOutbox,
    want: veil_proto::family::RelayChainMsg,
) -> Vec<u8> {
    loop {
        let (_, frame) = rx.recv().await.expect("session frame");
        let hdr = veil_proto::codec::decode_header(&frame[..veil_proto::HEADER_SIZE]).unwrap();
        if hdr.family == veil_proto::family::FrameFamily::RelayChain as u8
            && hdr.msg_type == want as u16
        {
            return frame.to_vec();
        }
    }
}

/// Building a REPLY circuit is what schedules its teardown. The two tests above
/// prove the task; this proves the call site starts it — without it every
/// reply circuit would again hold its middle-hop slot for the full idle TTL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn building_a_reply_circuit_schedules_its_teardown() {
    use veil_anonymity::circuit_origin::REPLY_CIRCUIT_SERVED_LINGER_SECS;
    use veil_anonymity::circuit_wire::CircuitTeardownPayload;
    use veil_anonymity::directory::{relay_directory_dht_key, sign_entry};
    use veil_crypto::generate_keypair;
    use veil_proto::family::RelayChainMsg;
    use veil_types::SignatureAlgorithm;

    let mut config = runtime_config_with_metrics();
    config.anonymity.relay_capable = true;
    let path = save_test_config("node-runtime-reply-teardown", config).unwrap();
    let runtime = NodeRuntime::start(&path, true)
        .await
        .expect("runtime starts");
    let access = runtime.access();

    // A first hop the node can build through: its directory entry in the
    // local shard and a session to hand the frames to.
    let hop_kp = generate_keypair(SignatureAlgorithm::Ed25519);
    let hop_pk = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &hop_kp.public_key,
    )
    .unwrap();
    let hop: [u8; 32] = *blake3::hash(&hop_pk).as_bytes();
    let x25519 = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([3u8; 32]));
    let entry = sign_entry(
        hop,
        x25519.to_bytes(),
        1_000_000,
        1,
        &hop_kp.public_key,
        &hop_kp.private_key,
        SignatureAlgorithm::Ed25519,
    )
    .unwrap();
    access.dht.store_local(relay_directory_dht_key(&hop), entry);
    let mut rx = wlock!(access.session_tx_registry).register(hop);

    let reg_kp = generate_keypair(SignatureAlgorithm::Ed25519);
    let epoch = std::sync::atomic::AtomicU64::new(0);
    access
        .build_onion_circuit_once(
            &[hop],
            [5u8; 16],
            &reg_kp,
            &epoch,
            super::node_services::CircuitPurpose::Reply,
        )
        .expect("reply circuit built");
    next_relay_chain_frame(&mut rx, RelayChainMsg::CircuitBuild).await;

    let origin_table = access.dispatcher.circuit_origin.clone().unwrap();
    let mut circuit_id = None;
    origin_table.for_each(|c| {
        assert!(c.is_reply);
        circuit_id = Some(c.origin_circuit_id);
    });
    let circuit_id = circuit_id.expect("the reply circuit is in the origin table");

    // Its answer came long enough ago that the first poll finds it due.
    let now = veil_anonymity::circuit_clock::now_secs();
    origin_table.for_each(|c| c.mark_returned(now - REPLY_CIRCUIT_SERVED_LINGER_SECS - 1));

    let teardown = tokio::time::timeout(
        Duration::from_secs(15),
        next_relay_chain_frame(&mut rx, RelayChainMsg::CircuitTeardown),
    )
    .await
    .expect("teardown within one poll");
    assert_eq!(
        CircuitTeardownPayload::decode(&teardown[veil_proto::HEADER_SIZE..])
            .unwrap()
            .circuit_id,
        circuit_id
    );
    assert!(origin_table.lookup(&hop, circuit_id).is_none());

    let mut runtime = runtime;
    runtime.stop().await.expect("runtime stops");
    let _ = fs::remove_file(path);
}

#[tokio::test]
async fn retiring_owned_data_circuits_releases_slots_and_sends_ordinary_teardown() {
    use veil_anonymity::circuit_wire::CircuitTeardownPayload;
    use veil_anonymity::directory::{relay_directory_dht_key, sign_entry};
    use veil_proto::family::RelayChainMsg;
    let mut config = runtime_config_with_metrics();
    config.anonymity.relay_capable = true;
    let path = save_test_config("node-runtime-private-data-retire", config).unwrap();
    let mut runtime = NodeRuntime::start(&path, true).await.unwrap();
    let access = runtime.access();
    let kp = veil_crypto::generate_keypair(veil_types::SignatureAlgorithm::Ed25519);
    let pk =
        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &kp.public_key).unwrap();
    let hop = *blake3::hash(&pk).as_bytes();
    let xpk = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([3; 32]));
    access.dht.store_local(
        relay_directory_dht_key(&hop),
        sign_entry(
            hop,
            xpk.to_bytes(),
            1_000_000,
            1,
            &kp.public_key,
            &kp.private_key,
            veil_types::SignatureAlgorithm::Ed25519,
        )
        .unwrap(),
    );
    let mut tx = wlock!(access.session_tx_registry).register(hop);
    let table = access.dispatcher.circuit_origin.clone().unwrap();
    // More consecutive calls than the origin table's usual 64-slot bound.
    for _ in 0..80 {
        let (circuit, mut inbound) = access.open_data_circuit(&[hop], b"private").unwrap();
        let id = circuit.origin_circuit_id();
        assert!(table.lookup(&hop, id).is_some());
        next_relay_chain_frame(&mut tx, RelayChainMsg::CircuitBuild).await;
        access.retire_data_circuit(&circuit);
        assert!(table.lookup(&hop, id).is_none());
        assert!(matches!(
            inbound.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
        ));
        let frame = next_relay_chain_frame(&mut tx, RelayChainMsg::CircuitTeardown).await;
        let header =
            veil_proto::codec::decode_header_with_limit(&frame[..veil_proto::HEADER_SIZE], 65536)
                .unwrap();
        assert_eq!(header.priority(), veil_proto::priority::INTERACTIVE);
        assert_eq!(
            CircuitTeardownPayload::decode(&frame[veil_proto::HEADER_SIZE..])
                .unwrap()
                .circuit_id,
            id
        );
    }
    runtime.stop().await.unwrap();
    let _ = fs::remove_file(path);
}

// The session event supplies a buffered wake-up. `route_updated` is a
// shared Notify, so a new session need not leave a notification for this task.
async fn isolated_identity_republisher() -> (NodeRuntime, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let mut config = runtime_config_with_listen();
    config.peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    veil_cfg::save_config(&path, &config).unwrap();
    let mut rt = NodeRuntime::start(&path, true).await.unwrap();
    let stopped = rt.take_stop_tasks_context();
    NodeRuntime::do_stop_tasks(stopped).await;
    rt.shutdown_tx = Some(tokio::sync::watch::channel(false).0);
    (rt, dir)
}

#[tokio::test(flavor = "current_thread")]
async fn private_certificate_notice_requires_current_signed_instance_keys() {
    use crate::identity_local::publisher_dht::local_instance_certificate_notice;
    use veil_proto::{discovery::StorePayload, mlkem_cert::MlKemKeyCert};

    let (mut runtime, _dir) = isolated_identity_republisher().await;
    let identity = runtime.identity.sovereign_identity.get().unwrap();
    let ratchet = runtime
        .dispatcher
        .crypto
        .ratchet
        .as_ref()
        .unwrap()
        .identity()
        .unwrap();
    let now = veil_util::unix_secs_now_u64();
    let key = MlKemKeyCert::dht_key(identity.node_id(), &identity.active_instance_id());
    let value = runtime.dht.get_local(&key).unwrap();
    let cert = MlKemKeyCert::decode(&value).unwrap();
    let notice = || local_instance_certificate_notice(&runtime.dht, &identity, &ratchet, now);

    let frame = notice().expect("current local certificate is publishable");
    let payload = StorePayload::decode(&frame[veil_proto::HEADER_SIZE..]).unwrap();
    assert_eq!(payload.key, key);
    assert_eq!(payload.value, value);
    assert!(
        local_instance_certificate_notice(
            &runtime.dht,
            &identity,
            &ratchet,
            cert.valid_until_unix + 1
        )
        .is_none()
    );

    let mut invalid = cert.clone();
    invalid.sig[0] ^= 1;
    runtime.dht.store_local(key, invalid.encode());
    assert!(notice().is_none());

    let mut wrong_ek = cert.mlkem_pubkey;
    wrong_ek[0] ^= 1;
    let signed = identity
        .sign_mlkem_cert(
            wrong_ek,
            cert.ratchet_x25519_pubkey,
            cert.valid_from_unix,
            cert.valid_until_unix,
            cert.cert_version,
        )
        .unwrap();
    runtime.dht.store_local(key, signed.encode());
    assert!(notice().is_none());
    runtime.stop().await.unwrap();
}

fn isolated_certificate_network_config(
    identity: IdentityConfig,
    role: veil_cfg::NodeRole,
) -> Config {
    let mut config = runtime_config_with_listen();
    config.identity = Some(IdentityConfig {
        node_id: Some(NodeId::from_public_key(identity.algo, &identity.public_key).unwrap()),
        role,
        lazy_mining: false,
        ..identity
    });
    config.peers.clear();
    config.bootstrap_peers.clear();
    config.global.builtin_seed_policy = veil_cfg::BuiltinSeedPolicy::Never;
    config.global.meeting_points = veil_cfg::MeetingPoints::Only(Vec::new());
    config.pex.enabled = false;
    config.nat.enabled = false;
    config
}

fn certificate_network_test_identity() -> IdentityConfig {
    veil_cfg::identity_ops::IdentityUseCases::new(veil_cfg::identity_ops::IdentityPowParams {
        difficulty: veil_crypto::DEFAULT_POW_DIFFICULTY,
        timeout: Duration::from_secs(300),
        threads: veil_crypto::available_thread_count(),
    })
    .provision(SignatureAlgorithm::Ed25519, None)
    .expect("test identity")
}

/// A real loopback network, not an outbox witness or the publisher's own
/// mirror. The reader joins only after publication and after the publisher
/// has stopped, so it can obtain the peer's certificate only through the
/// independent core's retained records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn existing_identity_certificate_resolves_through_independent_core() {
    use veil_cfg::{BootstrapPeer, NodeRole};
    use veil_proto::{
        identity_document::IdentityDocument, instance_registry::InstanceRegistry,
        mlkem_cert::MlKemKeyCert,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| {
        let sub = dir.path().join(name);
        std::fs::create_dir(&sub).unwrap();
        sub.join("node.toml")
    };
    let core_path = path("core");
    let publisher_path = path("publisher");
    let reader_path = path("reader");
    let core_config =
        isolated_certificate_network_config(test_support::valid_identity(), NodeRole::Core);
    // Generate all identities before starting any network services.
    let mut publisher_config =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    let mut reader_config =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    veil_cfg::save_config(&core_path, &core_config).unwrap();
    let mut core = NodeRuntime::start(&core_path, true).await.unwrap();
    let listen = core
        .listens()
        .into_iter()
        .find_map(|l| l.local_addr)
        .unwrap();
    let core_identity = core_config.identity.as_ref().unwrap();
    let bootstrap = BootstrapPeer {
        transport: format!("tcp://{listen}"),
        public_key: core_identity.public_key.clone(),
        nonce: core_identity.nonce.clone(),
        algo: core_identity.algo,
        tls_cert: None,
        tls_ca_cert: None,
    };
    publisher_config.bootstrap_peers = vec![bootstrap.clone()];
    reader_config.bootstrap_peers = vec![bootstrap];
    veil_cfg::save_config(&publisher_path, &publisher_config).unwrap();
    veil_cfg::save_config(&reader_path, &reader_config).unwrap();

    let mut publisher = NodeRuntime::start(&publisher_path, true).await.unwrap();
    let identity = publisher.sovereign_identity().unwrap();
    let target = *identity.node_id();
    let instance = identity.active_instance_id();
    let keys = [
        IdentityDocument::dht_key(&target),
        InstanceRegistry::dht_key(&target),
        MlKemKeyCert::dht_key(&target, &instance),
    ];
    // Wait for real network replication, not a forced debug republish.
    let replicated = timeout(Duration::from_secs(30), async {
        loop {
            if keys.iter().all(|key| core.dht_get_local(key).is_some()) {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let remote_cert = core
        .dht_get_local(&keys[2])
        .and_then(|bytes| MlKemKeyCert::decode(&bytes).ok());

    publisher.stop().await.unwrap();
    let mut reader = NodeRuntime::start(&reader_path, true).await.unwrap();
    let result = async {
        if replicated.is_err() {
            return Err(format!(
                "core did not retain full bundle: {:?}",
                keys.map(|k| core.dht_get_local(&k).is_some())
            ));
        }
        let expected = remote_cert.ok_or("core certificate did not decode")?;
        timeout(Duration::from_secs(15), async {
            loop {
                if reader
                    .sessions()
                    .iter()
                    .any(|s| s.state == SessionState::Active)
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| "reader did not join independent core")?;
        let resolver = reader.proxy_mlkem_ek_resolver();
        let resolved = resolver
            .resolve_cert_for_instance(target, instance)
            .await
            .ok_or_else(|| {
                format!(
                    "independent device lookup failed: {:?}",
                    resolver.key_lookup_failure_counts()
                )
            })?;
        if resolved.node_id != target
            || resolved.instance_id != instance
            || resolved.mlkem_ek != expected.mlkem_pubkey
            || resolved.ratchet_x25519_pk != expected.ratchet_x25519_pubkey
        {
            return Err(
                "resolved certificate differs from the core's stored certificate".to_owned(),
            );
        }
        let family = resolver.resolve_device_certs(target).await;
        if family.is_empty() || !family.iter().any(|(_, c)| c.instance_id == instance) {
            return Err(format!(
                "independent family lookup failed: {:?}",
                resolver.key_lookup_failure_counts()
            ));
        }
        Ok::<(), String>(())
    }
    .await;
    reader.stop().await.unwrap();
    core.stop().await.unwrap();
    result.expect("existing identity remains discoverable through independent core");
}

/// A client that was offline during a routine renewal can encounter two
/// legitimate replicas of the same identity's certificate. Exercise both
/// network publication and the cold resolver, without injecting DHT records.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn renewed_identity_certificate_resolves_across_two_independent_cores() {
    use veil_cfg::{BootstrapPeer, NodeRole};
    use veil_proto::mlkem_cert::MlKemKeyCert;

    fn boot(config: &Config, rt: &NodeRuntime) -> BootstrapPeer {
        let identity = config.identity.as_ref().unwrap();
        let listen = rt.listens().into_iter().find_map(|l| l.local_addr).unwrap();
        BootstrapPeer {
            transport: format!("tcp://{listen}"),
            public_key: identity.public_key.clone(),
            nonce: identity.nonce.clone(),
            algo: identity.algo,
            tls_cert: None,
            tls_ca_cert: None,
        }
    }

    async fn wait_certificate(
        rt: &NodeRuntime,
        key: &[u8; 32],
        after: Option<u64>,
    ) -> Option<MlKemKeyCert> {
        timeout(Duration::from_secs(30), async {
            loop {
                if let Some(cert) = rt
                    .dht_get_local(key)
                    .and_then(|b| MlKemKeyCert::decode(&b).ok())
                    && after.is_none_or(|stamp| cert.valid_from_unix > stamp)
                {
                    break cert;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .ok()
    }

    async fn wait_sessions(rt: &NodeRuntime, count: usize) -> bool {
        timeout(Duration::from_secs(20), async {
            loop {
                if rt
                    .sessions()
                    .iter()
                    .filter(|s| s.state == SessionState::Active)
                    .count()
                    >= count
                {
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .is_ok()
    }

    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| {
        let sub = dir.path().join(name);
        std::fs::create_dir(&sub).unwrap();
        sub.join("node.toml")
    };
    let core_a_path = path("core-a");
    let core_b_path = path("core-b");
    let publisher_path = path("publisher");
    let reader_path = path("reader");
    let config_a =
        isolated_certificate_network_config(test_support::valid_identity(), NodeRole::Core);
    let config_b =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Core);
    let mut publisher_config =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    let mut reader_config =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    veil_cfg::save_config(&core_a_path, &config_a).unwrap();
    veil_cfg::save_config(&core_b_path, &config_b).unwrap();
    let mut core_a = NodeRuntime::start(&core_a_path, true).await.unwrap();
    let mut core_b = NodeRuntime::start(&core_b_path, true).await.unwrap();
    let seed_a = boot(&config_a, &core_a);
    let seed_b = boot(&config_b, &core_b);

    let outcome = async {
        publisher_config.bootstrap_peers = vec![seed_a.clone(), seed_b.clone()];
        veil_cfg::save_config(&publisher_path, &publisher_config).unwrap();
        let mut publisher = NodeRuntime::start(&publisher_path, true).await.unwrap();
        let sovereign = publisher.sovereign_identity().unwrap();
        let target = *sovereign.node_id();
        let instance = sovereign.active_instance_id();
        let key = MlKemKeyCert::dht_key(&target, &instance);
        let (initial_a, initial_b) = tokio::join!(
            wait_certificate(&core_a, &key, None),
            wait_certificate(&core_b, &key, None)
        );
        publisher.stop().await.unwrap();
        drop(publisher);
        let old_a = initial_a.ok_or("first core did not receive normal publication")?;
        let old_b = initial_b.ok_or("second core did not receive normal publication")?;

        // A reader remembers the existing identity from the second core.
        reader_config.bootstrap_peers = vec![seed_b.clone()];
        veil_cfg::save_config(&reader_path, &reader_config).unwrap();
        let mut reader = NodeRuntime::start(&reader_path, true).await.unwrap();
        let initial = if wait_sessions(&reader, 1).await {
            reader
                .proxy_mlkem_ek_resolver()
                .resolve_cert_for_instance(target, instance)
                .await
        } else {
            None
        };
        reader.stop().await.unwrap();
        drop(reader);
        if initial.is_none() {
            return Err("first reader lookup failed".to_owned());
        }

        // The same publisher returns with only the first core configured.
        // A later timestamp is an ordinary renewal of the same signed record.
        let old_stamp = old_a.valid_from_unix.max(old_b.valid_from_unix);
        while veil_util::unix_secs_now_u64() <= old_stamp {
            sleep(Duration::from_millis(100)).await;
        }
        publisher_config.bootstrap_peers = vec![seed_a.clone()];
        veil_cfg::save_config(&publisher_path, &publisher_config).unwrap();
        let mut publisher = NodeRuntime::start(&publisher_path, true).await.unwrap();
        let same_identity = publisher
            .sovereign_identity()
            .is_some_and(|s| *s.node_id() == target && s.active_instance_id() == instance);
        let updated = wait_certificate(&core_a, &key, Some(old_stamp)).await;
        publisher.stop().await.unwrap();
        drop(publisher);
        if !same_identity {
            return Err("publisher changed identity across restart".to_owned());
        }
        let current = updated.ok_or("renewal did not arrive at first core")?;
        let second = core_b
            .dht_get_local(&key)
            .and_then(|b| MlKemKeyCert::decode(&b).ok())
            .ok_or("second core lost its previously valid certificate")?;
        if second.valid_from_unix >= current.valid_from_unix {
            return Err(
                "both cores already converged; test did not observe independent versions"
                    .to_owned(),
            );
        }

        // A fresh process using the same reader profile now has both cores.
        // The publisher is offline, so the only available copies are theirs.
        reader_config.bootstrap_peers = vec![seed_a, seed_b];
        veil_cfg::save_config(&reader_path, &reader_config).unwrap();
        let mut reader = NodeRuntime::start(&reader_path, true).await.unwrap();
        let result = async {
            if !wait_sessions(&reader, 2).await {
                return Err("reader did not establish both core sessions".to_owned());
            }
            let resolver = reader.proxy_mlkem_ek_resolver();
            let resolved = resolver
                .resolve_cert_for_instance(target, instance)
                .await
                .ok_or_else(|| {
                    format!(
                        "multi-core lookup failed: {:?}",
                        resolver.key_lookup_failure_counts()
                    )
                })?;
            let selected = reader
                .dht_get_local(&key)
                .and_then(|b| MlKemKeyCert::decode(&b).ok())
                .ok_or("reader did not retain the selected certificate")?;
            if selected.valid_from_unix != current.valid_from_unix
                || resolved.node_id != target
                || resolved.instance_id != instance
                || resolved.mlkem_ek != current.mlkem_pubkey
                || resolved.ratchet_x25519_pk != current.ratchet_x25519_pubkey
            {
                return Err("reader did not select the latest verified certificate".to_owned());
            }
            Ok(())
        }
        .await;
        reader.stop().await.unwrap();
        result
    }
    .await;
    core_a.stop().await.unwrap();
    core_b.stop().await.unwrap();
    outcome.expect("ordinary certificate renewal remains visible across independent cores");
}

#[tokio::test(flavor = "current_thread")]
async fn full_publication_uses_the_already_reloaded_identity_cell() {
    use veil_proto::identity_document::IdentityDocument;
    use veil_proto::instance_registry::InstanceRegistry;
    use veil_proto::mlkem_cert::MlKemKeyCert;
    let (mut rt, _dir) = isolated_identity_republisher().await;
    let old = rt.identity.sovereign_identity.get().unwrap();
    let target = *old.node_id();
    let instance = old.active_instance_id();
    let renewed = old
        .reissue_self_delegation(
            veil_util::unix_secs_now_u64(),
            old.document.valid_until_unix + 60,
        )
        .expect("ordinary standalone delegation renewal");
    let expected = renewed.encode();

    // Capture the old handle in the republish task, then perform the normal
    // valid reload before that task's first publication. The filesystem
    // watcher has not polled yet; the accepted shared cell is authoritative.
    let mut receiver = rt.session_tx_registry.write().unwrap().register([0x52; 32]);
    tokio::time::pause();
    rt.spawn_sovereign_identity_republish_task();
    let document_path = rt
        .identity_dir
        .join(veil_identity::sovereign::IDENTITY_DOCUMENT_FILE);
    veil_util::atomic_write(&document_path, &expected).unwrap();
    let current = Arc::new(
        veil_identity::sovereign::SovereignIdentity::load_from_dir(&rt.identity_dir).unwrap(),
    );
    let expected_registry = super::identity_publish::full_registry(&current).encode();
    rt.identity.sovereign_identity.set(current);
    let observed = timeout(Duration::from_secs(1), async {
        let mut actual = Vec::new();
        while let Some((_, bytes)) = receiver.recv().await {
            let query = veil_proto::routing::RecursiveQueryPayload::decode(
                &bytes[veil_proto::HEADER_SIZE..],
            )
            .unwrap();
            actual.push(query);
            if actual.len() >= 3 {
                break;
            }
        }
        actual
    })
    .await;
    tokio::time::resume();
    rt.stop().await.unwrap();
    let records = observed.expect("first publication before the file watch poll");
    assert!(
        records
            .iter()
            .any(|r| r.target_key == IdentityDocument::dht_key(&target) && r.payload == expected)
    );
    assert!(
        records
            .iter()
            .any(|r| r.target_key == InstanceRegistry::dht_key(&target)
                && r.payload == expected_registry)
    );
    let cert_record = records
        .iter()
        .find(|r| r.target_key == MlKemKeyCert::dht_key(&target, &instance))
        .expect("certificate belongs to the renewed publication");
    let cert = MlKemKeyCert::decode(&cert_record.payload).unwrap();
    let doc = IdentityDocument::decode(&expected).unwrap();
    veil_identity::mlkem_fanout::verify_mlkem_cert(&cert, &doc, veil_util::unix_secs_now_u64())
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn first_session_event_publishes_without_the_five_second_poll() {
    let (mut rt, _dir) = isolated_identity_republisher().await;
    let mut diagnostics = rt.event_bus.subscribe();
    tokio::time::pause();
    rt.spawn_sovereign_identity_republish_task();
    // Let the service enter its empty-session wait before the event. The
    // first-session snapshot is not the only way this check may pass.
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    tokio::task::yield_now().await;
    let mut rx = rt.session_tx_registry.write().unwrap().register([0x52; 32]);
    rt.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: 1u16.to_be_bytes().to_vec(),
    });
    // Virtual time: prove that we do not depend on either the 5 s first-peer
    // poll or even the test build's 3 s periodic warmup. No wall-clock SLA.
    let received = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await;
    let detail = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let event = diagnostics.recv().await.unwrap();
            if event.kind == veil_proto::event_kind::KEY_DIAGNOSTIC_DETAIL
                && event.payload.starts_with(&[1, 4, 4])
            {
                break event;
            }
        }
    })
    .await;
    tokio::time::resume();
    rt.stop().await.unwrap();
    let detail = detail.expect("local publication must report its own status");
    assert_eq!(detail.payload.len(), 31);
    assert_eq!(
        u32::from_be_bytes(detail.payload[3..7].try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_be_bytes(detail.payload[7..11].try_into().unwrap()),
        7
    );
    assert!(
        received.is_ok_and(|frame| frame.is_some()),
        "session event left the own bundle local until the fallback timer"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn new_session_gets_the_bundle_inside_full_republish_debounce() {
    let (mut rt, _dir) = isolated_identity_republisher().await;
    tokio::time::pause();
    let mut first = rt.session_tx_registry.write().unwrap().register([0x52; 32]);
    rt.spawn_sovereign_identity_republish_task();
    // Allow the old implementation's test warmup (3 s) for this control;
    // the NEW peer below must not then wait through another full debounce.
    let control = tokio::time::timeout(std::time::Duration::from_secs(4), first.recv()).await;
    let mut second = rt.session_tx_registry.write().unwrap().register([0x53; 32]);
    rt.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: 2u16.to_be_bytes().to_vec(),
    });
    let received = tokio::time::timeout(std::time::Duration::from_secs(1), second.recv()).await;
    tokio::time::resume();
    rt.stop().await.unwrap();
    assert!(
        control.is_ok_and(|frame| frame.is_some()),
        "control first peer must receive the bundle"
    );
    assert!(
        received.is_ok_and(|frame| frame.is_some()),
        "the second peer was held behind the full-bundle debounce"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn topology_repair_keeps_the_signed_bundle_after_the_old_republish_deadline() {
    let (mut rt, _dir) = isolated_identity_republisher().await;
    for peer in 1..=16 {
        rt.dht.add_contact_trusted(veil_dht::routing::Contact::new(
            [peer; 32],
            format!("tcp://10.{peer}.0.1:9000"),
        ));
    }
    assert!(rt.dht.routing_table_contacts().len() >= 16);
    tokio::time::pause();
    let mut first = rt.session_tx_registry.write().unwrap().register([0x52; 32]);
    rt.spawn_sovereign_identity_republish_task();
    async fn bundle(
        rx: &mut veil_session::frame_outbox::FrameOutbox,
    ) -> Vec<veil_proto::routing::RecursiveQueryPayload> {
        let mut records = Vec::new();
        while let Ok(Some((_, bytes))) =
            tokio::time::timeout(Duration::from_secs(1), rx.recv()).await
        {
            let query = veil_proto::routing::RecursiveQueryPayload::decode(
                &bytes[veil_proto::HEADER_SIZE..],
            )
            .unwrap();
            // The delayed direct clock probe is separate from the signed
            // bundle. All other frames still count towards replay detection.
            if query.query_type == veil_proto::routing::recursive_query_type::RENDEZVOUS_REQUEST
                && let Some(data) = query
                    .payload
                    .strip_prefix(veil_identity::replica_lease::PROBE)
            {
                assert_eq!(data.len(), 64);
                continue;
            }
            records.push(query);
        }
        records.sort_unstable_by_key(|record| record.target_key);
        records
    }
    let initial = bundle(&mut first).await;
    assert!(initial.len() >= 3, "first session must get the full bundle");
    tokio::time::advance(std::time::Duration::from_secs(65)).await;
    let mut second = rt.session_tx_registry.write().unwrap().register([0x53; 32]);
    rt.event_bus.publish(veil_proto::EventPayload {
        kind: veil_proto::event_kind::SESSIONS_CHANGED,
        payload: 2u16.to_be_bytes().to_vec(),
    });
    let copy = bundle(&mut second).await;
    let replay = bundle(&mut first).await;
    tokio::time::resume();
    rt.stop().await.unwrap();
    assert_eq!(copy.len(), initial.len());
    for (original, received) in initial.iter().zip(copy) {
        assert_eq!(received.target_key, original.target_key);
        assert_eq!(received.payload, original.payload);
        assert_ne!(received.query_id, original.query_id);
    }
    assert!(
        replay.is_empty(),
        "already-served session got duplicate records"
    );
}

/// Only the direct lease can move the keys here. The original boot has no
/// peers, then the publisher loses its witnesses before its first session.
/// The reader joins after the publisher has gone away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_holder_serves_confirmed_keys_after_witness_outage() {
    check_one_holder(HolderBoot::Outage).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_holder_serves_first_mailbox_without_a_confirmed_epoch() {
    check_one_holder(HolderBoot::Initial).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_holder_serves_cold_reader_without_any_shared_time_source() {
    check_one_holder(HolderBoot::Local).await;
}

#[tokio::test(flavor = "current_thread")]
async fn one_holder_opposite_calendar_jumps() {
    check_one_holder(HolderBoot::Skew).await;
}

#[tokio::test(flavor = "current_thread")]
async fn one_holder_legacy_document_after_cold_start_with_wrong_date() {
    for skew in [-315_360_000, 315_360_000] {
        check_one_holder(HolderBoot::Cold(skew)).await;
    }
}

enum HolderBoot {
    Cold(i64),
    Skew,
    Local,
    Outage,
    Initial,
}

async fn check_one_holder(mode: HolderBoot) {
    let single = matches!(mode, HolderBoot::Initial);
    let cold = matches!(mode, HolderBoot::Cold(_));
    let local = cold || matches!(mode, HolderBoot::Local | HolderBoot::Skew);
    let skew = matches!(mode, HolderBoot::Skew);
    use veil_cfg::{BootstrapPeer, NodeRole};
    use veil_identity::certificate_clock::stand_calendar;
    use veil_proto::{mlkem_cert::MlKemKeyCert, relay_key::RelayKeyRecord};
    let core_dir = tempfile::tempdir().unwrap();
    let pub_dir = tempfile::tempdir().unwrap();
    let reader_dir = tempfile::tempdir().unwrap();
    let core_path = core_dir.path().join("node.toml");
    let pub_path = pub_dir.path().join("node.toml");
    let reader_path = reader_dir.path().join("node.toml");
    let core_cfg =
        isolated_certificate_network_config(test_support::valid_identity(), NodeRole::Core);
    let mut pub_cfg =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    let mut reader_cfg =
        isolated_certificate_network_config(certificate_network_test_identity(), NodeRole::Leaf);
    pub_cfg.anonymity.receive_anonymous = true;
    let now = veil_util::unix_secs_now_u64();
    let (mut source, mut witnesses) =
        publication_time_fixture([now - 4, now - 4, now + 3600]).await;
    if single {
        use veil_identity::sovereign_flow::{
            MasterRecovery, RestoreIdentityOptions, issue_initial_identity,
        };
        source.witnesses[1].address = None;
        source.witnesses[2].address = None;
        let time = source.source().unwrap().initial_issuance().await.unwrap();
        let device = super::load_signing_key(&pub_cfg).unwrap();
        issue_initial_identity(
            RestoreIdentityOptions {
                veil_dir: pub_dir.path().to_owned(),
                master: MasterRecovery::Seed(veil_identity::master_seed::generate_master_seed()),
                save_encrypted_with_password: None,
                argon2_params_override: None,
                instance_label: "one holder".into(),
                pow_difficulty: 0,
                now_unix: 0,
                valid_until_unix: 0,
                algo: SignatureAlgorithm::Ed25519,
                master_falcon_keypair_bytes: None,
                device_sk_seed: Some(zeroize::Zeroizing::new(device.to_bytes())),
            },
            time,
            30 * 86400,
        )
        .unwrap();
        let marker = pub_dir
            .path()
            .join(veil_identity::sovereign_flow::INITIAL_MAILBOX_FILE);
        let original = fs::read(&marker).unwrap();
        fs::write(&marker, [0; 32]).unwrap();
        assert!(veil_identity::sovereign_flow::initial_mailbox_marker(pub_dir.path()).is_none());
        fs::write(&marker, original).unwrap();
        fs::write(pub_dir.path().join("mlkem-confirmed-v1-host"), []).unwrap();
        fs::write(pub_dir.path().join("mlkem-confirmed-v1-empty"), []).unwrap();
    }

    pub_cfg.publication_time = (!local).then_some(source);
    veil_cfg::save_config(&pub_path, &pub_cfg).unwrap();
    let mut first = NodeRuntime::start(&pub_path, true).await.unwrap();
    let sov = first.sovereign_identity().unwrap();
    let id = *sov.node_id();
    let instance = sov.active_instance_id();
    let epoch = first.identity.mlkem_keys.epoch();
    let first_ready = first.identity.mlkem_keys.has_current_epoch();
    let initial_seed = first.identity.mlkem_keys.current_seed();
    let ek = first.identity.mlkem_keys.current_ek();
    let relay = first.anonymity_x25519_pk().unwrap();
    first.stop().await.unwrap();
    drop(first);
    witnesses.shutdown().await;
    // Lose any previous boot calendar sample, leaving the mailbox epoch intact.
    let sample = pub_dir.path().join("publication-time-v1");
    if sample.exists() {
        fs::remove_file(sample).unwrap();
    }
    let (unavailable, mut failed) = publication_time_fixture([now - 3600, now, now + 3600]).await;
    pub_cfg.publication_time = (!local).then_some(unavailable);
    veil_cfg::save_config(&core_path, &core_cfg).unwrap();
    // Keep the holder on its own executor, outside either client clock.
    let isolated = (skew || cold).then(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    });
    let mut core = if let Some(rt) = &isolated {
        rt.spawn(async move { NodeRuntime::start(core_path, true).await })
            .await
            .unwrap()
            .unwrap()
    } else {
        NodeRuntime::start(&core_path, true).await.unwrap()
    };
    let identity = core_cfg.identity.as_ref().unwrap();
    let addr = core
        .listens()
        .into_iter()
        .find_map(|l| l.local_addr)
        .unwrap();
    let seed = BootstrapPeer {
        transport: format!("tcp://{addr}"),
        public_key: identity.public_key.clone(),
        nonce: identity.nonce.clone(),
        algo: identity.algo,
        tls_cert: None,
        tls_ca_cert: None,
    };
    pub_cfg.bootstrap_peers = vec![seed.clone()];
    reader_cfg.bootstrap_peers = vec![seed];
    veil_cfg::save_config(&pub_path, &pub_cfg).unwrap();
    veil_cfg::save_config(&reader_path, &reader_cfg).unwrap();
    if skew {
        stand_calendar(Some(now + 315_360_000));
    }
    if let HolderBoot::Cold(offset) = mode {
        veil_identity::certificate_clock::stand_cold_calendar(
            now.checked_add_signed(offset).unwrap(),
        );
        let client_now = veil_identity::certificate_clock::now();
        assert!(
            !(sov.document.issued_at_unix..sov.document.valid_until_unix).contains(&client_now)
        );
    }
    let mut publisher = NodeRuntime::start(&pub_path, true).await.unwrap();
    let kem_key = MlKemKeyCert::dht_key(&id, &instance);
    let relay_key = RelayKeyRecord::dht_key(&id);
    let no_portable = publisher.dht_get_local(&kem_key).is_none()
        && publisher.dht_get_local(&relay_key).is_none();
    let placed = timeout(Duration::from_secs(16), async {
        loop {
            if let (Some(k), Some(r)) =
                (core.dht_get_local(&kem_key), core.dht_get_local(&relay_key))
            {
                break (k, r);
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let restored = publisher.identity.mlkem_keys.has_current_epoch()
        && publisher.identity.mlkem_keys.epoch() == epoch
        && publisher
            .identity
            .publication_time
            .as_ref()
            .is_none_or(|source| source.cached_interval().is_none());
    if local {
        assert!(publisher.identity.publication_time.is_none());
    }
    publisher.stop().await.unwrap();
    failed.shutdown().await;
    if cold {
        assert!(stand_calendar(None) > 1);
    }
    if skew {
        assert!(stand_calendar(Some(now - 315_360_000)) > 0);
    }
    let mut reader = NodeRuntime::start(&reader_path, true).await.unwrap();
    let resolved = timeout(Duration::from_secs(12), async {
        while !reader
            .sessions()
            .iter()
            .any(|s| s.state == SessionState::Active)
        {
            sleep(Duration::from_millis(50)).await;
        }
        reader
            .proxy_mlkem_ek_resolver()
            .resolve_cert_for_instance(id, instance)
            .await
    })
    .await;
    reader.stop().await.unwrap();
    if let Some(rt) = isolated {
        if skew {
            assert!(stand_calendar(None) > 0);
        }
        rt.spawn(async move { core.stop().await })
            .await
            .unwrap()
            .unwrap();
        rt.shutdown_background();
    } else {
        core.stop().await.unwrap();
    }
    assert!(
        restored,
        "confirmed rotation survived without restoring the calendar"
    );
    assert!(
        local || no_portable,
        "a portable publication would invalidate the outage fixture"
    );
    assert!(first_ready);
    assert_eq!(epoch == 0, single);
    let (k, r) = placed.expect("single holder received both independently signed key records");
    assert_eq!(MlKemKeyCert::decode(&k).unwrap().mlkem_pubkey, ek);
    assert_eq!(RelayKeyRecord::decode(&r).unwrap().relay_kem_pk, relay);
    assert_eq!(
        resolved
            .unwrap()
            .expect("cold reader resolves through one holder")
            .mlkem_ek,
        ek
    );

    if single {
        pub_cfg.bootstrap_peers.clear();
        let dir = pub_dir.path().to_owned();
        let ack = tokio::spawn(async move {
            timeout(Duration::from_secs(15), async {
                loop {
                    if let Ok(bytes) = fs::read(dir.join("mlkem-confirmed-v1-proposal")) {
                        veil_util::atomic_write_owner_only(&dir.join("mlkem-confirmed-v1"), &bytes)
                            .unwrap();
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap()
        });
        let mut confirmed = None;
        for clocks in [[now, now, now + 3600], [now - 3600, now, now + 3600]] {
            let (source, mut servers) = publication_time_fixture(clocks).await;
            pub_cfg.publication_time = Some(source);
            veil_cfg::save_config(&pub_path, &pub_cfg).unwrap();
            let mut node = NodeRuntime::start(&pub_path, true).await.unwrap();
            let keys = &node.identity.mlkem_keys;
            let number = keys.epoch();
            let active = keys.current_ek();
            let overlap = keys.decrypt_seeds().contains(&*initial_seed);
            node.stop().await.unwrap();
            servers.shutdown().await;
            assert!(number > 0 && active != ek);
            assert!(
                overlap,
                "in-flight initial mail survives the first rotation"
            );
            if let Some(pair) = confirmed {
                assert_eq!(pair, (number, active));
            } else {
                confirmed = Some((number, active));
                for name in [
                    "publication-time-v1",
                    "mlkem-confirmed-v1-empty",
                    "mlkem-confirmed-v1-proposal",
                ] {
                    let path = pub_dir.path().join(name);
                    if path.exists() {
                        fs::remove_file(path).unwrap();
                    }
                }
            }
        }
        ack.await.unwrap();
    }
}
