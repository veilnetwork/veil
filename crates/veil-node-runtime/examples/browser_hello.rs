//! Loopback fixture for browser OVL1 interoperability.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand_core::{OsRng, RngCore};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use veil_cfg::{DiscoveryMode, NodeRole, SignatureAlgorithm};
use veil_node_runtime::local_identity::HandshakeIdentity;
use veil_transport::{TransportContext, TransportRegistry, TransportUri};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug()?);
    let listener = registry
        .bind(&TransportUri::parse("ws://127.0.0.1:18088/ws")?, ctx)
        .await?;
    let mut seed = [0; 32];
    OsRng.fill_bytes(&mut seed);
    let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let id = blake3::hash(&pk).to_hex().to_string();
    let identity = HandshakeIdentity {
        algo: SignatureAlgorithm::Ed25519,
        public_key: STANDARD.encode(pk),
        private_key: STANDARD.encode(seed),
        nonce: "test".into(),
        node_id: id.parse()?,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let secret = veil_util::sensitive_bytes::SensitiveBytesN::from_bytes(seed);
    let doc = veil_identity::sovereign_flow::build_standalone_identity_document(
        &secret,
        now - 30,
        now + 3600,
    )?;
    let sovereign = veil_identity::sovereign::SovereignIdentity::from_parts(doc, &secret, 0)?;
    println!("ready {id}");
    // With --negative the proxy first runs two rejected handshakes
    // and one valid handshake with a corrupted encrypted reply.
    let reject = std::env::args().any(|arg| arg == "--negative");
    for attempt in 0..if reject { 13 } else { 1 } {
        let mut stream =
            tokio::time::timeout(std::time::Duration::from_secs(30), listener.accept())
                .await??
                .into_stream()?;
        let result = veil_session::handshake::perform_ovl1_handshake(
            &mut stream,
            &identity,
            NodeRole::Core,
            DiscoveryMode::Public,
            None,
            None,
            None,
            None,
            None,
            None,
            (attempt >= 8 && attempt != 11).then_some(
                veil_session::handshake::SovereignHandshakeCtx {
                    sovereign: &sovereign,
                    now_unix_secs: now,
                    publication_time: None,
                    local_mlkem_dk_seed: None,
                },
            ),
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await;
        if reject && (attempt < 2 || (9..12).contains(&attempt)) {
            assert!(result.is_err());
            continue;
        }
        let result = result?;
        assert!(!result.remote_capabilities.dht_service());
        use tokio::io::AsyncWriteExt;
        use veil_crypto::session_cipher::{AEAD_OVERHEAD, SessionCipher};
        use veil_proto::{
            ControlMsg, FrameFamily, FrameHeader, HEADER_SIZE, codec::frame_aad, decode_header,
            encode_header,
        };
        let mut rx = SessionCipher::new(&result.session_keys.rx_key, true);
        let mut tx = SessionCipher::new(&result.session_keys.tx_key, true);
        if attempt >= 8 {
            let verified = result
                .validated_sovereign_identity
                .as_ref()
                .expect("browser proof");
            assert_eq!(verified.node_id, result.remote_identity_payload.node_id);
            assert_eq!(
                verified.active_identity_pubkey,
                result.remote_identity_payload.public_key
            );
            assert_ne!(verified.master_pubkey, verified.active_identity_pubkey);
            println!("identity {}", blake3::Hash::from(verified.node_id).to_hex());
        }
        let persistent = (6..8).contains(&attempt);
        for round in 0..if persistent { 3 } else { 1 } {
            let mut header = [0; HEADER_SIZE];
            tokio::time::timeout(
                std::time::Duration::from_secs(30),
                stream.read_exact(&mut header),
            )
            .await??;
            let h = decode_header(&header)?;
            let expected = if round == 1 {
                ControlMsg::KeepaliveAck
            } else {
                ControlMsg::Keepalive
            };
            assert_eq!(
                (h.family, h.msg_type),
                (FrameFamily::Control as u8, expected as u16)
            );
            assert!(h.body_len <= 112);
            let mut body = vec![0; h.body_len as usize];
            stream.read_exact(&mut body).await?;
            let ping = rx.open(&body, &frame_aad(&h)).unwrap();
            assert!((1..=96).contains(&ping.len()));
            if round == 1 {
                continue;
            }
            let mut output = Vec::new();
            for msg in [ControlMsg::KeepaliveAck, ControlMsg::Keepalive] {
                let mut ack = FrameHeader::new(FrameFamily::Control as u8, msg as u16);
                let mut pad = [0; 16];
                OsRng.fill_bytes(&mut pad);
                ack.body_len = (pad.len() + AEAD_OVERHEAD) as u32;
                let reply = tx.seal(&pad, &frame_aad(&ack)).unwrap();
                output.extend(encode_header(&ack));
                output.extend(reply);
                if !persistent || round == 2 {
                    break;
                }
            }
            stream.write_all(&output).await?;
            stream.flush().await?;
        }
        if reject && matches!(attempt, 8 | 12) {
            use veil_dispatcher::{DispatchResult, make_test_dispatcher};
            use veil_proto::{
                discovery::StorePayload, family::DiscoveryMsg, identity_document::IdentityDocument,
            };
            let dispatcher = make_test_dispatcher(NodeRole::Core);
            let peer = result.remote_identity_payload.node_id;
            let mut messages = vec![DiscoveryMsg::Store, DiscoveryMsg::FindValue];
            if attempt == 12 {
                messages.extend((0..6).map(|_| DiscoveryMsg::FindValue));
            }
            for (index, expected) in messages.into_iter().enumerate() {
                let mut header = [0; HEADER_SIZE];
                tokio::time::timeout(
                    std::time::Duration::from_secs(8),
                    stream.read_exact(&mut header),
                )
                .await??;
                let h = decode_header(&header)?;
                assert_eq!(
                    (h.family, h.msg_type),
                    (FrameFamily::Discovery as u8, expected as u16)
                );
                assert!(h.body_len < 8192);
                let mut body = vec![0; h.body_len as usize];
                stream.read_exact(&mut body).await?;
                let plain = rx.open(&body, &frame_aad(&h)).unwrap();
                if h.msg_type == DiscoveryMsg::Store as u16 {
                    let store = StorePayload::decode(&plain)?;
                    let doc = IdentityDocument::decode(&store.value)?;
                    assert_eq!(doc.node_id, peer);
                    assert_eq!(store.key, IdentityDocument::dht_key(&peer));
                    veil_identity::verify::verify_identity_document(
                        &doc,
                        veil_util::unix_secs_now_u64(),
                    )
                    .unwrap();
                    // Simulate a soft dropped write in the first signed session.
                    if attempt == 12 {
                        assert!(matches!(
                            dispatcher.dispatch(&h, &plain, peer),
                            DispatchResult::NoResponse
                        ));
                    }
                } else {
                    assert_ne!(h.request_id, 0);
                    let DispatchResult::Response(response) = dispatcher.dispatch(&h, &plain, peer)
                    else {
                        panic!("no discovery response")
                    };
                    let mut reply = decode_header(&response[..HEADER_SIZE])?;
                    let rx_body = plain;
                    let mut plain = response[HEADER_SIZE..].to_vec();
                    if index >= 2 {
                        use veil_proto::discovery::{FindValuePayload, FindValueResponse};
                        let requested = FindValuePayload::decode(&rx_body)?;
                        let mut contact =
                            veil_identity::sovereign_flow::build_standalone_identity_document(
                                &secret,
                                now - 120,
                                if index == 4 { now - 60 } else { now + 3600 },
                            )?;
                        if index == 3 {
                            contact.document_sig[0] ^= 1;
                        }
                        if index == 6 {
                            contact.master_algo = veil_proto::identity_document::ALGO_FALCON512;
                        }
                        if index != 5 {
                            assert_eq!(requested.key, IdentityDocument::dht_key(&contact.node_id));
                        } else {
                            assert_ne!(requested.key, IdentityDocument::dht_key(&contact.node_id));
                        }
                        if index != 2 {
                            plain = FindValueResponse::Value(contact.encode()).encode();
                        }
                    }
                    reply.body_len = (plain.len() + AEAD_OVERHEAD) as u32;
                    let encrypted = tx.seal(&plain, &frame_aad(&reply)).unwrap();
                    stream.write_all(&encode_header(&reply)).await?;
                    stream.write_all(&encrypted).await?;
                    stream.flush().await?;
                }
            }
        }
        println!("confirmed");
        if attempt == 6 {
            continue;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_u8()).await;
    }
    Ok(())
}
