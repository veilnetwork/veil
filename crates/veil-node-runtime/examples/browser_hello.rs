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
    println!("ready {id}");
    // With --negative the proxy first runs two rejected handshakes
    // and one valid handshake with a corrupted encrypted reply.
    let reject = std::env::args().any(|arg| arg == "--negative");
    for attempt in 0..if reject { 6 } else { 1 } {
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
            None,
            &[],
            false,
            true,
            None,
            None,
            None,
        )
        .await;
        if reject && attempt < 2 {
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
        let mut header = [0; HEADER_SIZE];
        stream.read_exact(&mut header).await?;
        let h = decode_header(&header)?;
        assert_eq!(
            (h.family, h.msg_type),
            (FrameFamily::Control as u8, ControlMsg::Keepalive as u16)
        );
        assert!(h.body_len <= 112);
        let mut body = vec![0; h.body_len as usize];
        stream.read_exact(&mut body).await?;
        let mut rx = SessionCipher::new(&result.session_keys.rx_key, true);
        let ping = rx.open(&body, &frame_aad(&h)).unwrap();
        assert!((1..=96).contains(&ping.len()));
        let mut ack = FrameHeader::new(FrameFamily::Control as u8, ControlMsg::KeepaliveAck as u16);
        let mut pad = [0; 16];
        OsRng.fill_bytes(&mut pad);
        ack.body_len = (pad.len() + AEAD_OVERHEAD) as u32;
        let mut tx = SessionCipher::new(&result.session_keys.tx_key, true);
        let reply = tx.seal(&pad, &frame_aad(&ack)).unwrap();
        stream.write_all(&encode_header(&ack)).await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
        println!("confirmed");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_u8()).await;
    }
    Ok(())
}
