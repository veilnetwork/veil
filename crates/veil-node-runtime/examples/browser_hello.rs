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
    {
        use ed25519_dalek::Signer;
        use veil_nostr::{
            event::{KIND_APP_DATA, hex_lower, sign},
            rendezvous::{identity_from_seed, keyed_label},
        };
        use veil_util::discovery_network::DiscoveryNetworkName;
        let label = format!(
            "{}.wss.v1",
            keyed_label(
                DiscoveryNetworkName::TESTNET,
                include_str!("fixtures/browser-network-key.txt").trim_end()
            )
        );
        let url = "wss://bound.trycloudflare.com/ws";
        let signed = format!("veil.wss.v1\n{label}\n{now}\n{url}");
        let sig = ed25519_dalek::SigningKey::from_bytes(&seed).sign(signed.as_bytes());
        let advert = sign(
            &identity_from_seed(&seed, 0),
            now as i64,
            KIND_APP_DATA,
            vec![
                vec!["d".into(), label],
                vec!["expiration".into(), (now + 300).to_string()],
                vec!["veil".into(), hex_lower(&pk), hex_lower(&sig.to_bytes())],
            ],
            url,
        );
        println!("advert {}", serde_json::to_string(&advert)?);
    }
    println!("ready {id}");
    // With --negative the proxy first runs two rejected handshakes
    // and one valid handshake with a corrupted encrypted reply.
    let reject = std::env::args().any(|arg| arg == "--negative");
    let mut clients = Vec::new();
    let relay = veil_dispatcher::make_test_dispatcher(NodeRole::Core);
    for attempt in 0..if reject { 18 } else { 1 } {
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
            assert_eq!(
                verified.active_device_id,
                result.remote_identity_payload.node_id
            );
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
        if attempt >= 13 {
            use veil_dispatcher::DispatchResult;
            use veil_proto::{delivery::ForwardPayload, family::DeliveryMsg};
            let peer = result
                .validated_sovereign_identity
                .as_ref()
                .unwrap()
                .node_id;
            let device = result
                .validated_sovereign_identity
                .as_ref()
                .unwrap()
                .active_device_id;
            if matches!(attempt, 15 | 17) {
                clients.clear();
            }
            clients.push((peer, device, stream, rx, tx));
            // Two isolated browsers. Each publishes and looks up the other
            // via a shared native dispatcher. Only rewrap the transport layer.
            let order: &[usize] = if attempt == 17 {
                &[0; 3]
            } else if attempt == 15 {
                &[]
            } else if attempt == 16 {
                &[0, 0, 0, 1, 1, 1, 0, 1, 1, 0]
            } else if attempt == 13 {
                &[0; 6]
            } else {
                &[1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, 1, 0, 1, 1, 0, 0, 1, 1, 0]
            };
            for &from in order {
                let (peer, _, stream, rx, _) = &mut clients[from];
                let mut header = [0; HEADER_SIZE];
                tokio::time::timeout(
                    std::time::Duration::from_secs(12),
                    stream.read_exact(&mut header),
                )
                .await??;
                let h = decode_header(&header)?;
                assert!(h.body_len < 16384);
                let mut body = vec![0; h.body_len as usize];
                stream.read_exact(&mut body).await?;
                let plain = rx.open(&body, &frame_aad(&h)).unwrap();
                let (to, mut out, data) = if h.family == FrameFamily::Discovery as u8 {
                    match relay.dispatch(&h, &plain, *peer) {
                        DispatchResult::Response(response) => (
                            from,
                            decode_header(&response[..HEADER_SIZE])?,
                            response[HEADER_SIZE..].to_vec(),
                        ),
                        DispatchResult::NoResponse => continue,
                        _ => panic!("invalid discovery frame"),
                    }
                } else {
                    assert_eq!(
                        (h.family, h.msg_type),
                        (FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16)
                    );
                    let mut packet = ForwardPayload::decode(&plain)?;
                    assert_eq!(packet.envelope.sender_node_id, *peer);
                    let dest = clients[1 - from].1;
                    let instance = clients[1 - from].1[..16].try_into().unwrap();
                    assert_eq!(
                        packet.envelope.recipient,
                        veil_proto::recipient::Recipient::specific(dest, instance)
                    );
                    assert_eq!(packet.next_hop_node_id, *sovereign.node_id());
                    packet.next_hop_node_id = dest;
                    packet.relay_hops += 1;
                    (1 - from, h, packet.encode())
                };
                let (_, _, stream, _, tx) = &mut clients[to];
                out.body_len = (data.len() + AEAD_OVERHEAD) as u32;
                let encrypted = tx.seal(&data, &frame_aad(&out)).unwrap();
                stream.write_all(&encode_header(&out)).await?;
                stream.write_all(&encrypted).await?;
                stream.flush().await?;
            }
            if matches!(attempt, 14 | 16 | 17) {
                println!("relayed");
                for (_, _, stream, _, _) in &mut clients {
                    let _ =
                        tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_u8())
                            .await;
                }
            }
            continue;
        }
        if reject && matches!(attempt, 8 | 12) {
            use veil_dispatcher::{DispatchResult, make_test_dispatcher};
            use veil_proto::{
                discovery::StorePayload, family::DiscoveryMsg, identity_document::IdentityDocument,
            };
            let dispatcher = make_test_dispatcher(NodeRole::Core);
            let peer = result
                .validated_sovereign_identity
                .as_ref()
                .unwrap()
                .node_id;
            let mut document = None;
            let mut remote = None;
            let mut dk = [0; 64];
            OsRng.fill_bytes(&mut dk);
            let me = veil_e2e::RatchetIdentity {
                local_node_id: *sovereign.node_id(),
                local_instance_id: sovereign.active_instance_id(),
                seed_ring: Arc::new(veil_e2e::MlKemSeedRing::new(
                    0,
                    dk,
                    veil_e2e::keypair_from_dk_seed(&dk)?.0,
                )),
            };
            let mut messages = Vec::new();
            for _ in 0..3 {
                messages.extend([DiscoveryMsg::Store, DiscoveryMsg::FindValue]);
            }
            if attempt == 12 {
                messages.extend((0..13).map(|_| DiscoveryMsg::FindValue));
            }
            for (frame_index, expected) in messages.into_iter().enumerate() {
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
                    match frame_index {
                        0 => {
                            let doc = IdentityDocument::decode(&store.value)?;
                            assert_eq!(doc.node_id, peer);
                            assert_eq!(store.key, IdentityDocument::dht_key(&peer));
                            veil_identity::verify::verify_identity_document(
                                &doc,
                                veil_util::unix_secs_now_u64(),
                            )
                            .unwrap();
                            document = Some(doc);
                        }
                        2 => {
                            use veil_proto::instance_registry::{
                                INSTANCE_REGISTRY_SIG_CONTEXT, InstanceRegistry,
                            };
                            let reg = InstanceRegistry::decode(&store.value)?;
                            assert_eq!(reg.node_id, peer);
                            assert_eq!(store.key, InstanceRegistry::dht_key(&peer));
                            assert_eq!(reg.instances.len(), 1);
                            let key = &document.as_ref().unwrap().identity_keys[0];
                            assert_eq!(reg.instances[0].instance_id, key.device_id[..16]);
                            let mut msg = INSTANCE_REGISTRY_SIG_CONTEXT.to_vec();
                            msg.extend(reg.canonical_signing_bytes());
                            ed25519_dalek::VerifyingKey::from_bytes(
                                key.pubkey.as_slice().try_into().unwrap(),
                            )?
                            .verify_strict(
                                &msg,
                                &ed25519_dalek::Signature::from_slice(&reg.sig)?,
                            )?;
                        }
                        4 => {
                            use veil_proto::mlkem_cert::MlKemKeyCert;
                            let cert = MlKemKeyCert::decode(&store.value)?;
                            assert_eq!(store.key, MlKemKeyCert::dht_key(&peer, &cert.instance_id));
                            let verified = veil_identity::mlkem_fanout::verify_mlkem_cert(
                                &cert,
                                document.as_ref().unwrap(),
                                veil_util::unix_secs_now_u64(),
                            )?;
                            assert_eq!(verified.instance_id, verified.device_id.unwrap()[..16]);
                            veil_crypto::x3dh::PreparedEncapsulator::from_bytes(
                                &verified.mlkem_pubkey,
                            )?;
                            remote = Some(verified);
                        }
                        _ => unreachable!(),
                    }
                    // Drop just the last write. Document readback alone must not confirm the batch.
                    if attempt == 12 || frame_index < 4 {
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
                    let index = frame_index.saturating_sub(4);
                    if matches!(index, 8 | 10 | 13) {
                        use veil_proto::discovery::{FindValuePayload, FindValueResponse};
                        let mut reg = sovereign.build_and_sign_registry(
                            sovereign.registry_version(),
                            sovereign.all_instance_entries(),
                        );
                        assert_eq!(
                            FindValuePayload::decode(&rx_body)?.key,
                            veil_proto::instance_registry::InstanceRegistry::dht_key(&reg.node_id)
                        );
                        if index == 8 {
                            reg.sig[0] ^= 1;
                        }
                        plain = FindValueResponse::Value(reg.encode()).encode();
                    } else if matches!(index, 11 | 14) {
                        use veil_proto::discovery::{FindValuePayload, FindValueResponse};
                        let ek = me.seed_ring.current_ek();
                        let mut cert = sovereign.sign_mlkem_cert(
                            ek.to_vec(),
                            me.seed_ring.current_ratchet_pk(),
                            now - 10,
                            now + 1800,
                            1,
                        )?;
                        assert_eq!(
                            FindValuePayload::decode(&rx_body)?.key,
                            veil_proto::mlkem_cert::MlKemKeyCert::dht_key(
                                &cert.node_id,
                                &cert.instance_id
                            )
                        );
                        if index == 11 {
                            cert.sig[0] ^= 1;
                        }
                        plain = FindValueResponse::Value(cert.encode()).encode();
                    } else if index >= 2 {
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
            if attempt == 12 {
                use veil_e2e::ratchet::{self, PeerDeviceKeys, PeerRatchetKeys, RatchetStore};
                use veil_proto::{
                    delivery::ForwardPayload, family::DeliveryMsg, recipient::Recipient,
                };
                let cert = remote.unwrap();
                let mut devices = PeerDeviceKeys::default();
                devices.remember_verified_device(
                    cert.instance_id,
                    cert.ratchet_x25519_pubkey,
                    cert.valid_from_unix..=cert.valid_until_unix,
                    cert.device_id,
                );
                let store = RatchetStore::new();
                let app = |id| veil_app::address::app_id(id, "xveil", "inbox");
                for n in 0..2 {
                    let mut header = [0; HEADER_SIZE];
                    tokio::time::timeout(
                        std::time::Duration::from_secs(8),
                        stream.read_exact(&mut header),
                    )
                    .await??;
                    let h = decode_header(&header)?;
                    assert_eq!(
                        (h.family, h.msg_type),
                        (FrameFamily::Delivery as u8, DeliveryMsg::Forward as u16)
                    );
                    assert!(h.body_len < 16384);
                    let mut body = vec![0; h.body_len as usize];
                    stream.read_exact(&mut body).await?;
                    let mut forward =
                        ForwardPayload::decode(&rx.open(&body, &frame_aad(&h)).unwrap())?;
                    let env = &mut forward.envelope;
                    assert_eq!(
                        env.recipient,
                        Recipient::specific(me.local_node_id, me.local_instance_id)
                    );
                    assert_eq!(
                        (
                            env.sender_node_id,
                            env.src_app_id,
                            env.app_id,
                            env.endpoint_id
                        ),
                        (peer, app(&peer), app(&me.local_node_id), 0)
                    );
                    let now = veil_util::unix_secs_now_u64();
                    let opened =
                        ratchet::open(&store, &me, &peer, &env.payload, Some(&devices), now)
                            .unwrap();
                    assert!(opened.authenticated);
                    let msg: serde_json::Value = serde_json::from_slice(&opened.plaintext)?;
                    let answer = if n == 0 {
                        assert_eq!(msg["t"], 0);
                        assert_eq!(msg["cr"].as_str().unwrap().len(), 36);
                        assert_eq!(
                            msg["fid"],
                            format!("request:{}", msg["i"].as_str().unwrap())
                        );
                        serde_json::json!({"t":1,"b":"","cr":msg["cr"]})
                    } else {
                        assert_eq!(msg["t"], 2);
                        assert_eq!(
                            msg["b"],
                            include_str!("fixtures/browser-request.txt").trim_end()
                        );
                        serde_json::json!({"t":2,"b":include_str!("fixtures/browser-reply.txt").trim_end(),"i":"ff123456-0000-4000-8000-0123456789ab"})
                    };
                    let keys = PeerRatchetKeys {
                        node_id: &peer,
                        instance_id: &cert.instance_id,
                        mlkem_ek: &cert.mlkem_pubkey,
                        ratchet_pk: &cert.ratchet_x25519_pubkey,
                        authorized_until_unix: cert.valid_until_unix,
                    };
                    env.payload =
                        ratchet::seal(&store, &me, keys, &serde_json::to_vec(&answer)?, now)
                            .unwrap()
                            .0;
                    env.sender_node_id = me.local_node_id;
                    env.recipient = Recipient::specific(cert.device_id.unwrap(), cert.instance_id);
                    forward.next_hop_node_id = peer;
                    std::mem::swap(&mut env.app_id, &mut env.src_app_id);
                    OsRng.fill_bytes(&mut env.content_id);
                    let original = forward.encode();
                    let mut damaged = forward.clone();
                    *damaged.envelope.payload.last_mut().unwrap() ^= 1;
                    for plain in [damaged.encode(), original.clone(), original] {
                        let mut reply = FrameHeader::new(h.family, h.msg_type);
                        reply.body_len = (plain.len() + AEAD_OVERHEAD) as u32;
                        let encrypted = tx.seal(&plain, &frame_aad(&reply)).unwrap();
                        stream.write_all(&encode_header(&reply)).await?;
                        stream.write_all(&encrypted).await?;
                    }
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
