//! Single-use loopback fixture for browser transport interoperability.
//! Only reads and responds to the unauthenticated first flight.
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veil_proto::{
    FrameHeader, HEADER_SIZE, VERSION, decode_header, encode_header, session::HelloPayload,
};
use veil_transport::{TransportContext, TransportRegistry, TransportUri};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let registry = TransportRegistry::with_defaults();
    let ctx = Arc::new(TransportContext::for_debug()?);
    let listener = registry
        .bind(&TransportUri::parse("ws://127.0.0.1:18088/ws")?, ctx)
        .await?;
    println!("ready");
    let mut stream = listener.accept().await?.into_stream()?;
    let mut header = [0; HEADER_SIZE];
    stream.read_exact(&mut header).await?;
    let h = decode_header(&header)?;
    assert_eq!((h.family, h.msg_type), (0, 0));
    assert!((2048..=3072).contains(&h.body_len));
    let mut body = vec![0; h.body_len as usize];
    stream.read_exact(&mut body).await?;
    let client = HelloPayload::decode(&body)?;
    assert_eq!(client.ovl1_major, u16::from(VERSION));
    let reply = HelloPayload {
        node_id: [5; 32],
        ovl1_major: VERSION.into(),
        membership_cert_blob: None,
        resume_nonce: None,
        resume_ticket: None,
    };
    let body = veil_session::handshake::pad_handshake_body(&reply.encode());
    let mut h = FrameHeader::new(0, 0);
    h.body_len = body.len() as u32;
    stream.write_all(&encode_header(&h)).await?;
    stream.write_all(&body).await?;
    stream.flush().await?;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stream.read_u8()).await;
    Ok(())
}
