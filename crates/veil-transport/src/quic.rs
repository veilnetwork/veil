use std::sync::Arc;

use futures::future::BoxFuture;
use tokio::time::timeout;

mod accept_trace;
mod parallel;
pub use accept_trace::set_enabled as set_quic_accept_trace;
pub use parallel::QuicParallelHandle;

use super::{
    TransportContext,
    error::{Result, TransportError, connect_timeout, handshake_timeout, quic_error},
    tcp::peer_meta,
    traits::{
        BoxIoStream, PeerMeta, RawInbound, Transport, TransportCapabilities, TransportConnection,
        TransportHandshakeMode, TransportListener, native_runtime_info,
    },
    uri::TransportUri,
};

/// QUIC `Transport` implementation. Opens an endpoint per
/// `connect`/`listen` and serves one bidirectional stream per logical
/// connection; TLS is integrated into the QUIC handshake.
#[derive(Debug, Default)]
pub struct QuicTransport;

/// Deterministic role used when promoting a simultaneously-punched UDP socket
/// into a QUIC connection. Callers derive this from stable node-id ordering so
/// exactly one peer emits the QUIC Initial while the other accepts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchedQuicRole {
    Initiator,
    Responder,
}

/// A bounded, deliberately small QUIC DATAGRAM queue keeps realtime media
/// fresh under congestion. Quinn's 1 MiB send / 1.25 MiB receive defaults are
/// appropriate for throughput-oriented application datagrams, but at a
/// 900-kbit/s video rate they can retain roughly 9--11 seconds of obsolete
/// RTP. 64 KiB is about sixteen 30-fps frames at that rate: enough to absorb a
/// short scheduler hiccup while still preferring a current frame over stale
/// video.
pub const REALTIME_DATAGRAM_BUFFER_BYTES: usize = 64 * 1024;

/// Quinn's current reliable admission default, made explicit so a temporary
/// endpoint bound can restore the same baseline after its producer stops.
pub const DEFAULT_RELIABLE_SEND_WINDOW_BYTES: u64 = 10_000_000;

/// Stable transport-level classification of Quinn DATAGRAM send failures.
/// Session code needs to distinguish a path-MTU change (drop one lossy frame,
/// refresh the ceiling and continue) from a permanently unavailable lane.
#[derive(Clone, Debug, thiserror::Error)]
pub enum QuicDatagramSendError {
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    #[error("datagram support disabled")]
    Disabled,
    #[error("datagram too large")]
    TooLarge,
    #[error("connection lost: {0}")]
    ConnectionLost(String),
}

/// Cloneable access to QUIC's unreliable datagram plane while the primary
/// OVL1 byte stream remains owned by the session runner.
///
/// The handle is intentionally transport-scoped: callers cannot reach Quinn
/// configuration or open arbitrary streams, but can query the negotiated
/// datagram ceiling and send/receive one authenticated-session side channel.
/// Keeping a clone also keeps the underlying connection alive.
#[derive(Clone)]
pub struct QuicDatagramHandle {
    connection: quinn::Connection,
}

/// Local counters for a generic encrypted connection. No source role,
/// endpoint address, identity material, or decrypted application data.
#[derive(Clone, Copy, Debug)]
pub struct QuicConfirmedDelivery {
    /// Connection-local route epoch; connection_trace_id scopes its lifetime.
    pub epoch: u64,
    pub validation_pending: bool,
    /// Explicitly ACKed current-route congestion-counted Data packet bytes.
    /// Includes QUIC framing/padding, excludes UDP/IP; not available capacity.
    pub bytes: u64,
    pub packets: u64,
    pub first_sent: Option<std::time::Instant>,
    pub last_sent: Option<std::time::Instant>,
    pub last_ack: Option<std::time::Instant>,
    /// Snapshot time after reading the coherent transport counters.
    pub observed_at: std::time::Instant,
}

#[derive(Clone, Copy, Debug)]
pub struct QuicDatagramPathStats {
    /// None means no confirmed-delivery implementation, never a zero-delay
    /// or zero-cost transport. Ordered fallback does not manufacture QUIC ACKs.
    pub confirmed_delivery: Option<QuicConfirmedDelivery>,
    pub rtt_us: u64,
    pub congestion_window_bytes: u64,
    pub in_flight_bytes: u64,
    pub stream_retained_bytes: u64,
    pub stream_send_window_bytes: u64,
    pub pto_count: u32,
    pub lost_packets: u64,
    pub congestion_events: u64,
    pub udp_sent: u64,
    pub udp_received: u64,
    /// Cumulative UDP payload bytes prepared by QUIC / observed on receive,
    /// including framing, encryption, padding and control traffic. Excludes
    /// IP/UDP headers; prepared sends can still be waiting for the socket.
    pub udp_sent_bytes: u64,
    pub udp_received_bytes: u64,
    /// UDP payload bytes admitted by the socket API, not remote ACKs. The UDP
    /// backend may ignore local errors; opt-in rejected_datagram trace reveals
    /// those, so this counter alone does not prove kernel or wire acceptance.
    pub udp_socket_sent_bytes: u64,
    pub acknowledgments_received: u64,
    pub stream_frames_sent: u64,
    pub stream_frames_received: u64,
    pub max_data_received: u64,
    pub max_stream_data_received: u64,
    pub data_blocked_sent: u64,
    pub stream_data_blocked_sent: u64,
    pub expired_outgoing_datagrams: u64,
    pub datagram_queue_max_us: u64,
    pub datagram_cwnd_blocked_max_age_us: u64,
    pub datagram_cwnd_blocked_window: u64,
    pub datagram_cwnd_blocked_inflight: u64,
    pub datagram_cwnd_blocked_untracked: u64,
    pub datagram_cwnd_blocked_payload_bytes: u64,
    pub datagram_cwnd_blocked_pto: u64,
    pub datagram_cwnd_blocked_rtt_us: u64,
    pub datagram_pacing_blocked_max_age_us: u64,
    pub datagram_pacing_max_delay_us: u64,
    pub datagram_amplification_blocked_max_age_us: u64,

    pub residual_window_transmits: u64,
    pub event_queue_last_us: u64,
    pub event_queue_max_us: u64,
    pub event_queue_stalls: u64,
    pub timer_late_last_us: u64,
    pub timer_late_max_us: u64,
    pub timer_stalls: u64,
    pub udp_send_wait_last_us: u64,
    pub udp_send_wait_max_us: u64,
    pub udp_send_stalls: u64,
    pub udp_send_pending_us: u64,
}

impl QuicDatagramHandle {
    /// Join opt-in local path counters to encrypted UDP send samples without
    /// exposing socket addresses, pointer values or wire connection IDs.
    pub fn local_trace_id(&self) -> u64 {
        self.connection.local_trace_id()
    }

    /// Couple only a caller-authenticated local source; no role goes on wire.
    pub fn set_local_send_budget(
        &self,
        budget: Arc<dyn quinn::local_send_budget::LocalSendBudget>,
    ) -> bool {
        self.connection.set_local_send_budget(budget)
    }

    /// Snapshot actual transport progress, separately from queue admission.
    pub fn path_stats(&self) -> QuicDatagramPathStats {
        let stats = self.connection.stats();
        let driver = self.connection.driver_stats();
        QuicDatagramPathStats {
            confirmed_delivery: Some(QuicConfirmedDelivery {
                epoch: stats.path.confirmed_delivery.epoch,
                validation_pending: stats.path.confirmed_delivery.validation_pending,
                bytes: stats.path.confirmed_delivery.bytes,
                packets: stats.path.confirmed_delivery.packets,
                first_sent: stats.path.confirmed_delivery.first_sent,
                last_sent: stats.path.confirmed_delivery.last_sent,
                last_ack: stats.path.confirmed_delivery.last_ack,
                observed_at: std::time::Instant::now(),
            }),
            rtt_us: stats.path.rtt.as_micros().min(u64::MAX as u128) as u64,
            congestion_window_bytes: stats.path.cwnd,
            in_flight_bytes: stats.path.in_flight_bytes,
            stream_retained_bytes: stats.path.stream_retained_bytes,
            stream_send_window_bytes: stats.path.stream_send_window_bytes,
            pto_count: stats.path.pto_count,
            lost_packets: stats.path.lost_packets,
            congestion_events: stats.path.congestion_events,
            udp_sent: stats.udp_tx.datagrams,
            udp_received: stats.udp_rx.datagrams,
            udp_sent_bytes: stats.udp_tx.bytes,
            udp_received_bytes: stats.udp_rx.bytes,
            udp_socket_sent_bytes: driver.udp_socket_sent_bytes,
            acknowledgments_received: stats.frame_rx.acks,
            stream_frames_sent: stats.frame_tx.stream,
            stream_frames_received: stats.frame_rx.stream,
            max_data_received: stats.frame_rx.max_data,
            max_stream_data_received: stats.frame_rx.max_stream_data,
            data_blocked_sent: stats.frame_tx.data_blocked,
            stream_data_blocked_sent: stats.frame_tx.stream_data_blocked,
            expired_outgoing_datagrams: self.connection.expired_outgoing_datagrams(),
            datagram_queue_max_us: self
                .connection
                .outgoing_datagram_queue_age_max()
                .as_micros()
                .min(u64::MAX as u128) as u64,
            residual_window_transmits: stats.path.residual_window_transmits,
            datagram_cwnd_blocked_max_age_us: stats
                .path
                .datagram_cwnd_blocked_max_age
                .as_micros()
                .min(u64::MAX as u128) as u64,
            datagram_cwnd_blocked_window: stats.path.datagram_cwnd_blocked_window,
            datagram_cwnd_blocked_inflight: stats.path.datagram_cwnd_blocked_inflight,
            datagram_cwnd_blocked_untracked: stats.path.datagram_cwnd_blocked_untracked,
            datagram_cwnd_blocked_payload_bytes: stats.path.datagram_cwnd_blocked_payload_bytes,
            datagram_cwnd_blocked_pto: u64::from(stats.path.datagram_cwnd_blocked_pto),
            datagram_cwnd_blocked_rtt_us: stats
                .path
                .datagram_cwnd_blocked_rtt
                .as_micros()
                .min(u64::MAX as u128) as u64,
            datagram_pacing_blocked_max_age_us: stats
                .path
                .datagram_pacing_blocked_max_age
                .as_micros()
                .min(u64::MAX as u128) as u64,
            datagram_pacing_max_delay_us: stats
                .path
                .datagram_pacing_max_delay
                .as_micros()
                .min(u64::MAX as u128) as u64,
            datagram_amplification_blocked_max_age_us: stats
                .path
                .datagram_amplification_blocked_max_age
                .as_micros()
                .min(u64::MAX as u128)
                as u64,

            event_queue_last_us: driver.event_queue_last_us,
            event_queue_max_us: driver.event_queue_max_us,
            event_queue_stalls: driver.event_queue_stalls,
            timer_late_last_us: driver.timer_late_last_us,
            timer_late_max_us: driver.timer_late_max_us,
            timer_stalls: driver.timer_stalls,
            udp_send_wait_last_us: driver.udp_send_wait_last_us,
            udp_send_wait_max_us: driver.udp_send_wait_max_us,
            udp_send_stalls: driver.udp_send_stalls,
            udp_send_pending_us: driver.udp_send_pending_us,
        }
    }
    /// TLS exporter for authenticating a new, independent transport against
    /// an existing OVL1 session. This is secret keying material, not a peer
    /// identity or a wire field; callers must not log it.
    pub fn channel_binding(&self) -> Result<[u8; 32]> {
        let mut binding = [0; 32];
        self.connection
            .export_keying_material(&mut binding, b"veil/parallel-channel/v1", b"")
            .map_err(|_| quic_error("QUIC channel exporter unavailable"))?;
        Ok(binding)
    }
    /// Close this connection only; sibling connections on the endpoint survive.
    pub fn close(&self) {
        self.connection.close(0u32.into(), b"channel retired");
    }

    /// Whether this connection has reached a terminal state.
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Wait for this connection's terminal state without exposing Quinn types.
    pub async fn closed(&self) {
        let _ = self.connection.closed().await;
    }

    /// Local admission bound for reliable bytes. This neither changes remote
    /// transport parameters nor retracts previously accepted stream bytes.
    pub fn set_reliable_send_window(&self, bytes: u64) {
        self.connection.set_send_window(bytes);
    }
    /// Largest payload accepted by both QUIC endpoints, or `None` when the
    /// peer disabled DATAGRAM support.
    pub fn max_size(&self) -> Option<usize> {
        self.connection.max_datagram_size()
    }

    /// Queue one unreliable datagram. Success means Quinn accepted the bytes;
    /// loss after that point is expected and must be handled by the caller.
    pub fn send(&self, payload: &[u8]) -> std::result::Result<(), QuicDatagramSendError> {
        self.connection
            .send_datagram(payload.to_vec().into())
            .map_err(|error| match error {
                quinn::SendDatagramError::UnsupportedByPeer => {
                    QuicDatagramSendError::UnsupportedByPeer
                }
                quinn::SendDatagramError::Disabled => QuicDatagramSendError::Disabled,
                quinn::SendDatagramError::TooLarge => QuicDatagramSendError::TooLarge,
                quinn::SendDatagramError::ConnectionLost(error) => {
                    QuicDatagramSendError::ConnectionLost(error.to_string())
                }
            })
    }

    /// Queue an unreliable datagram with a local monotonic deadline. Expiry
    /// applies only while unsent; it is not a wire field or a delivery promise.
    pub fn send_before(
        &self,
        payload: &[u8],
        expires_at: std::time::Instant,
    ) -> std::result::Result<(), QuicDatagramSendError> {
        self.connection
            .send_datagram_with_expiry(payload.to_vec().into(), expires_at)
            .map_err(|error| match error {
                quinn::SendDatagramError::UnsupportedByPeer => {
                    QuicDatagramSendError::UnsupportedByPeer
                }
                quinn::SendDatagramError::Disabled => QuicDatagramSendError::Disabled,
                quinn::SendDatagramError::TooLarge => QuicDatagramSendError::TooLarge,
                quinn::SendDatagramError::ConnectionLost(error) => {
                    QuicDatagramSendError::ConnectionLost(error.to_string())
                }
            })
    }

    /// Queue bytes charged for the payload and its local datagram metadata.
    pub fn queue_charge(payload_bytes: usize) -> usize {
        quinn::Connection::datagram_send_queue_charge(payload_bytes)
    }

    /// Remaining bytes in Quinn's outgoing DATAGRAM queue. A value smaller
    /// than the next datagram means `send_datagram` will discard older queued
    /// media to preserve recency.
    pub fn send_buffer_space(&self) -> usize {
        self.connection.datagram_send_queue_space()
    }

    /// Receive the next unreliable datagram for this connection.
    pub async fn recv(&self) -> Result<Vec<u8>> {
        self.connection
            .read_datagram()
            .await
            .map(|bytes| bytes.to_vec())
            .map_err(Into::into)
    }
}

/// Adapter that exposes a QUIC `(SendStream, RecvStream)` pair as a single
/// duplex stream satisfying `AsyncRead + AsyncWrite`.
pub struct QuicBidiStream {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
}

/// Owns the endpoint/connection handles when a `TransportConnection` is
/// consumed into its primary byte stream. Without this wrapper, consuming the
/// connection dropped the last Endpoint handle and Quinn immediately closed an
/// otherwise healthy stream with application code 0.
struct QuicOwnedStream {
    inner: BoxIoStream,
    _endpoint: quinn::Endpoint,
    _connection: quinn::Connection,
}

impl tokio::io::AsyncRead for QuicOwnedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for QuicOwnedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl tokio::io::AsyncRead for QuicBidiStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for QuicBidiStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::pin::Pin;
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|err| std::io::Error::other(err.to_string()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(|err| std::io::Error::other(err.to_string()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::pin::Pin;
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(|err| std::io::Error::other(err.to_string()))
    }
}

struct QuicTransportConnection {
    capabilities: TransportCapabilities,
    peer_meta: PeerMeta,
    // Quinn closes every connection when the last Endpoint handle is dropped.
    // Keep one beside the promoted/accepted connection for its full lifetime.
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    stream: Option<BoxIoStream>,
    parallel: Option<QuicParallelHandle>,
}

impl QuicTransportConnection {
    fn new(
        peer_meta: PeerMeta,
        endpoint: quinn::Endpoint,
        connection: quinn::Connection,
        stream: BoxIoStream,
    ) -> Self {
        Self {
            capabilities: TransportCapabilities::quic_connection(),
            peer_meta,
            _endpoint: endpoint,
            connection,
            stream: Some(stream),
            parallel: None,
        }
    }
}

fn boxed_quic_connection(
    peer_meta: PeerMeta,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    stream: BoxIoStream,
) -> Box<dyn TransportConnection> {
    Box::new(QuicTransportConnection::new(
        peer_meta, endpoint, connection, stream,
    )) as Box<dyn TransportConnection>
}

// Canonical connections alone may create siblings. Children use the plain
// boxed constructor, preventing recursive budgets or endpoint accept loops.
fn boxed_parallel_quic_connection(
    peer: PeerMeta,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    stream: BoxIoStream,
    context: Arc<TransportContext>,
    exclusive_accept: bool,
) -> Box<dyn TransportConnection> {
    let mut dial_peer = peer.clone();
    if !exclusive_accept {
        // An accepted peer's URI describes OUR listener. For reverse dial use
        // the authenticated connection's remote socket, preserving explicit
        // SNI/ALPN and the original TLS policy.
        if let TransportUri::Quic { host, port, .. } = &mut dial_peer.uri {
            let remote = connection.remote_address();
            *host = remote.ip().to_string();
            *port = remote.port();
        }
    }
    let parallel = QuicParallelHandle::new(
        endpoint.clone(),
        connection.clone(),
        dial_peer,
        context,
        exclusive_accept,
        true,
    );
    let mut transport = QuicTransportConnection::new(peer, endpoint, connection, stream);
    transport.parallel = Some(parallel);
    Box::new(transport)
}

fn native_quic_peer(
    uri: TransportUri,
    local_addr: Option<std::net::SocketAddr>,
    remote_addr: Option<std::net::SocketAddr>,
) -> PeerMeta {
    let mut peer = peer_meta("quic", uri, local_addr, remote_addr);
    peer.runtime_info = Some(native_runtime_info(TransportHandshakeMode::QuicNative));
    peer
}

fn boxed_quic_listener(
    endpoint: quinn::Endpoint,
    bind_uri: TransportUri,
    context: Arc<TransportContext>,
) -> Box<dyn TransportListener> {
    Box::new(QuicTransportListener {
        endpoint,
        bind_uri,
        context,
    }) as Box<dyn TransportListener>
}

type QuicConnectParts<'a> = (&'a str, u16, Option<&'a str>, Vec<Vec<u8>>);

fn quic_connect_parts(uri: &TransportUri) -> Result<QuicConnectParts<'_>> {
    match uri {
        TransportUri::Quic {
            host,
            port,
            sni,
            alpn,
        } => Ok((host.as_str(), *port, sni.as_deref(), alpn.clone())),
        _ => Err(TransportError::Unsupported(format!(
            "quic transport cannot handle `{}`",
            uri.scheme()
        ))),
    }
}

fn quic_bind_parts(uri: &TransportUri) -> Result<(&str, u16, Vec<Vec<u8>>)> {
    match uri {
        TransportUri::Quic {
            host, port, alpn, ..
        } => Ok((host.as_str(), *port, alpn.clone())),
        _ => Err(TransportError::Unsupported(format!(
            "quic transport cannot bind `{}`",
            uri.scheme()
        ))),
    }
}

async fn resolve_remote_addr(
    ctx: &TransportContext,
    host: &str,
    port: u16,
) -> Result<Vec<std::net::SocketAddr>> {
    let addrs = ctx.resolver.resolve(host, port).await?;
    if addrs.is_empty() {
        return Err(TransportError::Dns(format!(
            "no addresses resolved for {host}:{port}"
        )));
    }
    Ok(addrs)
}

/// default QUIC ALPN when the user did not specify `?alpn=...`.
/// `h3` (HTTP/3) is the standard QUIC ALPN, so OVL1 traffic masquerades as
/// ordinary HTTP/3 to on-path DPI.
pub(crate) const DEFAULT_QUIC_ALPN: &[u8] = b"h3";

fn effective_quic_alpn(alpn: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if alpn.is_empty() {
        vec![DEFAULT_QUIC_ALPN.to_vec()]
    } else {
        alpn
    }
}

// ── Chrome HTTP/3 transport-parameter mimicry (anti-censorship P1 #4) ──
//
// Chrome's QUIC sends a distinctive set of transport-parameter values
// in its TLS-CRYPTO-frame ClientHello — DPI tooling that fingerprints
// QUIC connections (SKAT DPI 12.0+, Wireshark dissectors,
// independent classifier services) profile these values to
// distinguish "real Chrome HTTP/3" from "library defaults / VPN /
// proxy".  quinn's `TransportConfig::default()` matches none of
// them — initial_max_data is the most obviously distinct (quinn's
// default is `VarInt::MAX`, Chrome's is a modest 15 MiB).
//
// Reproducing Chrome's exact values closes the QUIC-fingerprint
// half of #19 (QUIC_UNKNOWN_MARKED) against stateless classifiers.
// The TLS crypto is deliberately kept on Quinn's maintained rustls backend.
// `quinn-btls` 0.1 can panic while deriving application secrets and poison the
// endpoint mutex, turning a malformed/failed handshake into a process abort.
// BoringSSL remains available to the TCP-TLS camouflage transports; peer QUIC
// prioritizes memory safety and keeps the Chrome-like transport parameters.
//
// Values sourced from Chromium's net/quic/quic_session_pool.cc
// (`InitializeSessionConfig`) and net/third_party/quiche/src/
// quiche/quic/core/quic_session.cc (stable channel mid-2026).
//
// Note: quinn names some parameters differently from the IETF spec:
// - `stream_receive_window`  ↔ `initial_max_stream_data_bidi_local`
// - `receive_window`         ↔ `initial_max_data`
// - `send_window` is a quinn-only knob; baseline is 10,000,000 bytes as
//   it doesn't appear in the transport-param list sent on the wire.

/// `initial_max_data` value Chrome 120+ stable advertises (≈ 15 MiB).
/// DPI compares this to pattern-bucket Chrome's 15728640 falls in;
/// quinn's default `VarInt::MAX` (62-bit) is the dead giveaway.
pub(crate) const CHROME_INITIAL_MAX_DATA: u64 = 15 * 1024 * 1024;

/// `initial_max_stream_data_bidi_{local,remote}` value Chrome
/// advertises (6 MiB).
pub(crate) const CHROME_INITIAL_MAX_STREAM_DATA: u64 = 6 * 1024 * 1024;

/// `initial_max_streams_bidi` value Chrome advertises (100).  quinn's
/// default for connect-side is 100, server-side is unbounded — we
/// pin both to Chrome's 100 for symmetry.
pub(crate) const CHROME_INITIAL_MAX_STREAMS_BIDI: u64 = 100;

/// `initial_max_streams_uni` value Chrome advertises (100).
pub(crate) const CHROME_INITIAL_MAX_STREAMS_UNI: u64 = 100;

/// `max_idle_timeout` value Chrome advertises (30 seconds).  quinn's
/// default is 0 = "no idle timeout from this endpoint"; both sides
/// must agree on min, so we set a concrete value matching Chrome.
pub(crate) const CHROME_MAX_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Build a `TransportConfig` that mimics Chrome HTTP/3's transport
/// parameters.  Applied to both client + server config builders.
pub fn chrome_mimic_transport_config() -> quinn::TransportConfig {
    let mut cfg = quinn::TransportConfig::default();
    cfg.max_concurrent_bidi_streams(
        quinn::VarInt::from_u64(CHROME_INITIAL_MAX_STREAMS_BIDI).expect("≤ VarInt::MAX"),
    );
    cfg.max_concurrent_uni_streams(
        quinn::VarInt::from_u64(CHROME_INITIAL_MAX_STREAMS_UNI).expect("≤ VarInt::MAX"),
    );
    cfg.stream_receive_window(
        quinn::VarInt::from_u64(CHROME_INITIAL_MAX_STREAM_DATA).expect("≤ VarInt::MAX"),
    );
    cfg.receive_window(quinn::VarInt::from_u64(CHROME_INITIAL_MAX_DATA).expect("≤ VarInt::MAX"));
    cfg.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_millis(CHROME_MAX_IDLE_TIMEOUT_MS))
            .expect("30s is a valid IdleTimeout"),
    ));
    cfg.datagram_send_buffer_size(REALTIME_DATAGRAM_BUFFER_BYTES);
    cfg.datagram_receive_buffer_size(Some(REALTIME_DATAGRAM_BUFFER_BYTES));
    cfg.send_window(DEFAULT_RELIABLE_SEND_WINDOW_BYTES);
    cfg
}

fn context_transport_config(ctx: &TransportContext) -> quinn::TransportConfig {
    let mut cfg = chrome_mimic_transport_config();
    if ctx.quic.congestion_control == super::context::QuicCongestionControl::Bbr {
        // A context-wide experiment, without payload inspection or service
        // priority. Preserve Cubic's 10-MSS startup window for comparison.
        let mut congestion = quinn::congestion::BbrConfig::default();
        congestion.initial_window(12_000);
        cfg.congestion_controller_factory(Arc::new(congestion));
    }
    cfg
}

#[derive(Debug)]
struct SessionBoundQuicServerVerifier(Arc<rustls::crypto::CryptoProvider>);

impl SessionBoundQuicServerVerifier {
    fn new() -> Arc<Self> {
        Arc::new(Self(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        ))
    }
}

/// Veil peer QUIC authenticates the remote node in the mandatory signed
/// session handshake immediately after TLS. The transport certificate is an
/// ephemeral encryption shell, not a PKI identity, so independently generated
/// self-signed certs must be accepted here. Signature checks are retained to
/// prove possession of the presented certificate key. Public HTTPS uses the
/// separate PKI-verifying path in `tls.rs` and never this verifier.
impl rustls::client::danger::ServerCertVerifier for SessionBoundQuicServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn build_quic_client_config(
    ctx: &TransportContext,
    alpn: Vec<Vec<u8>>,
) -> Result<quinn::ClientConfig> {
    let mut client_crypto = (*ctx.tls.client_config).clone();
    client_crypto.alpn_protocols = effective_quic_alpn(alpn);
    client_crypto
        .dangerous()
        .set_certificate_verifier(SessionBoundQuicServerVerifier::new());
    let client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(client_crypto).map_err(quic_error)?;
    let mut client_config = quinn::ClientConfig::new(Arc::new(client_crypto));
    // Anti-censorship P1 #4: Chrome-mimic transport parameters
    // (see chrome_mimic_transport_config docs above).
    client_config.transport_config(Arc::new(context_transport_config(ctx)));
    Ok(client_config)
}

fn build_quic_server_config(
    ctx: &TransportContext,
    alpn: Vec<Vec<u8>>,
) -> Result<quinn::ServerConfig> {
    let mut server_crypto = (*ctx.tls.server_config).clone();
    server_crypto.alpn_protocols = effective_quic_alpn(alpn);
    let server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).map_err(quic_error)?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    // Anti-censorship P1 #4: same Chrome-mimic transport params on
    // the accept side.  Servers and clients negotiate the min of each
    // side's advertised value, so symmetry minimizes the chance that
    // a DPI middlebox observes a transport-params mismatch.
    server_config.transport_config(Arc::new(context_transport_config(ctx)));
    Ok(server_config)
}

fn quic_requires_outbound_pin(remote_addr: std::net::SocketAddr) -> bool {
    !remote_addr.ip().to_canonical().is_loopback()
}

fn build_client_endpoint(
    bind_addr: std::net::SocketAddr,
    pin_outbound: bool,
) -> Result<quinn::Endpoint> {
    use socket2::{Domain, Protocol, Socket, Type};
    use veil_util::outbound_interface::{SocketFamilies, configure_outbound_socket};

    let socket = Socket::new(
        Domain::for_address(bind_addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    let families = if bind_addr.is_ipv6() {
        match socket.set_only_v6(false) {
            Ok(()) => SocketFamilies::Dual,
            Err(error) => {
                log::debug!("failed to enable QUIC dual-stack socket: {error}");
                SocketFamilies::V6
            }
        }
    } else {
        SocketFamilies::V4
    };
    if pin_outbound {
        configure_outbound_socket(&socket, families)?;
    }
    socket.bind(&bind_addr.into())?;
    let socket: std::net::UdpSocket = socket.into();
    socket.set_nonblocking(true)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(Into::into)
}

fn build_punched_endpoint(
    socket: std::net::UdpSocket,
    server_config: quinn::ServerConfig,
) -> Result<quinn::Endpoint> {
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(Into::into)
}

/// Promote the exact UDP socket used for mapping discovery and hole punching
/// into a native QUIC byte-stream connection.
///
/// Consuming the socket is intentional: binding a fresh endpoint would choose
/// a different local port and invalidate the NAT mapping just opened by the
/// punch. Both roles install client and server configuration so role selection
/// remains a signaling policy, not a different transport surface.
pub async fn promote_punched_quic(
    socket: tokio::net::UdpSocket,
    remote_addr: std::net::SocketAddr,
    ctx: Arc<TransportContext>,
    role: PunchedQuicRole,
) -> Result<Box<dyn TransportConnection>> {
    let alpn = Vec::new();
    let server_config = build_quic_server_config(&ctx, alpn.clone())?;
    let std_socket = socket.into_std()?;
    if quic_requires_outbound_pin(remote_addr) {
        veil_util::outbound_interface::configure_outbound_socket(
            &std_socket,
            if remote_addr.is_ipv4() {
                veil_util::outbound_interface::SocketFamilies::V4
            } else {
                veil_util::outbound_interface::SocketFamilies::V6
            },
        )?;
    }
    let mut endpoint = build_punched_endpoint(std_socket, server_config)?;
    endpoint.set_default_client_config(build_quic_client_config(&ctx, alpn)?);

    let host = remote_addr.ip().to_string();
    let uri = TransportUri::Quic {
        host: host.clone(),
        port: remote_addr.port(),
        sni: None,
        alpn: Vec::new(),
    };
    let local_addr = endpoint.local_addr().ok();

    let connection = match role {
        PunchedQuicRole::Initiator => {
            let connecting = endpoint.connect(remote_addr, ctx.effective_sni(None, &host))?;
            timeout(ctx.quic.connect_timeout, connecting)
                .await
                .map_err(|_| connect_timeout(ctx.quic.connect_timeout))??
        }
        PunchedQuicRole::Responder => {
            let incoming = timeout(ctx.quic.connect_timeout, async {
                loop {
                    let incoming = endpoint
                        .accept()
                        .await
                        .ok_or_else(|| quic_error("punched QUIC endpoint closed"))?;
                    if incoming.remote_address() == remote_addr {
                        return Ok::<_, TransportError>(incoming);
                    }
                    // The punch established one expected peer-reflexive source.
                    // Ignore unrelated QUIC Initials instead of allowing them to
                    // consume this one-shot promotion.
                    incoming.refuse();
                }
            })
            .await
            .map_err(|_| connect_timeout(ctx.quic.connect_timeout))??;
            // Convert the one-shot `Incoming` into `Connecting` before it is
            // wrapped in a cancellable timeout. This is the same ownership
            // rule as the normal listener paths below: cancellation must drop
            // a handshake future, never an unconsumed Quinn incoming whose
            // accept state can be re-entered during unwind.
            let connecting = incoming.accept().map_err(quic_error)?;
            timeout(ctx.quic.handshake_timeout, connecting)
                .await
                .map_err(|_| handshake_timeout(ctx.quic.handshake_timeout))??
        }
    };

    let stream: BoxIoStream = match role {
        PunchedQuicRole::Initiator => {
            let (send, recv) = timeout(ctx.quic.handshake_timeout, connection.open_bi())
                .await
                .map_err(|_| handshake_timeout(ctx.quic.handshake_timeout))??;
            Box::new(QuicBidiStream { recv, send })
        }
        PunchedQuicRole::Responder => {
            let (send, recv) = timeout(ctx.quic.handshake_timeout, connection.accept_bi())
                .await
                .map_err(|_| handshake_timeout(ctx.quic.handshake_timeout))??;
            Box::new(QuicBidiStream { recv, send })
        }
    };
    let peer_meta = native_quic_peer(uri, local_addr, Some(remote_addr));
    let parallel = QuicParallelHandle::new(
        endpoint.clone(),
        connection.clone(),
        peer_meta.clone(),
        Arc::clone(&ctx),
        true,
        false,
    );
    let mut transport = QuicTransportConnection::new(peer_meta, endpoint, connection, stream);
    transport.parallel = Some(parallel);
    Ok(Box::new(transport))
}

fn build_server_endpoint(
    config: quinn::ServerConfig,
    bind_addr: std::net::SocketAddr,
) -> Result<quinn::Endpoint> {
    quinn::Endpoint::server(config, bind_addr).map_err(Into::into)
}

async fn connect_native_quic(
    ctx: &TransportContext,
    host: &str,
    port: u16,
    sni: Option<&str>,
    alpn: Vec<Vec<u8>>,
) -> Result<(quinn::Endpoint, std::net::SocketAddr, quinn::Connection)> {
    let remote_addrs = resolve_remote_addr(ctx, host, port).await?;
    let server_config = build_quic_server_config(ctx, alpn.clone())?;
    let client_config = build_quic_client_config(ctx, alpn)?;
    // Try all resolved addresses (IPv4 + IPv6), not just the first.
    let mut last_err = None;
    let mut active: Option<(bool, quinn::Endpoint)> = None;
    for &remote_addr in &remote_addrs {
        // Windows' external-interface pin is necessary for non-loopback
        // traffic, but forces a wildcard-bound UDP socket off the loopback
        // route when the destination is local. Keep the two policies separate,
        // including when DNS supplies both kinds of address.
        let pin = cfg!(windows) && quic_requires_outbound_pin(remote_addr);
        if active.as_ref().is_none_or(|(previous, _)| *previous != pin) {
            drop(active.take());
            let mut endpoint = match build_client_endpoint(ctx.quic.bind_addr, pin) {
                Ok(endpoint) => endpoint,
                Err(error) => {
                    last_err = Some(error);
                    continue;
                }
            };
            endpoint.set_server_config(Some(server_config.clone()));
            endpoint.set_default_client_config(client_config.clone());
            active = Some((pin, endpoint));
        }
        let Some((_, endpoint)) = active.as_ref() else {
            continue;
        };
        match endpoint.connect(remote_addr, ctx.effective_sni(sni, host)) {
            Ok(connecting) => match timeout(ctx.quic.connect_timeout, connecting).await {
                Ok(Ok(connection)) => return Ok((endpoint.clone(), remote_addr, connection)),
                Ok(Err(e)) => last_err = Some(TransportError::from(e)),
                Err(_) => last_err = Some(connect_timeout(ctx.quic.connect_timeout)),
            },
            Err(e) => last_err = Some(TransportError::from(e)),
        }
    }
    Err(last_err
        .unwrap_or_else(|| TransportError::Dns(format!("no addresses resolved for {host}:{port}"))))
}

async fn bind_native_quic(
    ctx: &TransportContext,
    host: &str,
    port: u16,
    alpn: Vec<Vec<u8>>,
) -> Result<quinn::Endpoint> {
    let bind_addrs = resolve_remote_addr(ctx, host, port).await?;
    build_server_endpoint(build_quic_server_config(ctx, alpn)?, bind_addrs[0])
}

impl TransportConnection for QuicTransportConnection {
    fn capabilities(&self) -> &TransportCapabilities {
        &self.capabilities
    }

    fn peer_meta(&self) -> &PeerMeta {
        &self.peer_meta
    }

    fn into_stream(mut self: Box<Self>) -> Result<BoxIoStream> {
        let stream = self
            .stream
            .take()
            .ok_or_else(|| TransportError::Unsupported("stream already taken".to_owned()))?;
        Ok(Box::new(QuicOwnedStream {
            inner: stream,
            _endpoint: self._endpoint.clone(),
            _connection: self.connection.clone(),
        }))
    }

    fn quic_connection(&self) -> Option<quinn::Connection> {
        Some(self.connection.clone())
    }

    fn quic_datagrams(&self) -> Option<QuicDatagramHandle> {
        Some(QuicDatagramHandle {
            connection: self.connection.clone(),
        })
    }

    fn parallel_quic(&self) -> Option<QuicParallelHandle> {
        self.parallel.clone()
    }

    fn send_datagram<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.connection
                .send_datagram(payload.to_vec().into())
                .map_err(quic_error)
        })
    }

    fn recv_datagram<'a>(&'a self) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            let payload = self.connection.read_datagram().await?;
            Ok(payload.to_vec())
        })
    }

    fn open_substream<'a>(&'a self) -> BoxFuture<'a, Result<BoxIoStream>> {
        Box::pin(async move {
            let (send, recv) = self.connection.open_bi().await?;
            Ok(Box::new(QuicBidiStream { recv, send }) as BoxIoStream)
        })
    }

    fn close<'a>(&'a mut self) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.connection.close(0u32.into(), b"closed");
            self.stream.take();
            Ok(())
        })
    }
}

struct QuicTransportListener {
    endpoint: quinn::Endpoint,
    bind_uri: TransportUri,
    context: Arc<TransportContext>,
}

/// Bound the QUIC handshake + first-stream accept (audit cycle-8 H2). The QUIC
/// `accept()` and `accept_bi()` were previously UNbounded; a peer that starts a
/// connection then stalls could hold the accept path indefinitely.
const QUIC_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Keep the same TLS and first-stream deadlines for both listener entrypoints.
/// Trace guards only borrow the connection, including cancellation, so observing
/// a failed accept cannot keep a dead connection alive.
async fn finish_native_handshake(
    incoming: quinn::Incoming,
    trace: &mut accept_trace::AcceptTrace,
) -> Result<quinn::Connection> {
    trace.stage("tls");
    // Consume Incoming once before placing Connecting inside a timeout.
    let connecting = incoming.accept().map_err(|e| {
        trace.outcome("tls_rejected");
        quic_error(e)
    })?;
    match timeout(QUIC_HANDSHAKE_TIMEOUT, connecting).await {
        Ok(Ok(connection)) => Ok(connection),
        Ok(Err(error)) => {
            trace.outcome("tls_failed");
            Err(error.into())
        }
        Err(_) => {
            trace.outcome("tls_timeout");
            Err(quic_error("quic handshake timed out"))
        }
    }
}

async fn accept_native_stream(
    connection: &quinn::Connection,
    trace: &mut accept_trace::AcceptTrace,
) -> Result<BoxIoStream> {
    let (send, recv) = {
        let mut span = trace.first_stream(connection);
        match timeout(QUIC_HANDSHAKE_TIMEOUT, connection.accept_bi()).await {
            Ok(Ok(streams)) => {
                span.outcome("ready");
                streams
            }
            Ok(Err(error)) => {
                span.outcome("stream_failed");
                return Err(error.into());
            }
            Err(_) => {
                span.outcome("stream_timeout");
                return Err(quic_error("quic accept_bi timed out"));
            }
        }
    };
    Ok(Box::new(QuicBidiStream { recv, send }))
}

impl TransportListener for QuicTransportListener {
    fn accept<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn TransportConnection>>> {
        Box::pin(async move {
            let incoming = self
                .endpoint
                .accept()
                .await
                .ok_or_else(|| quic_error("endpoint closed"))?;
            let local_addr = incoming
                .local_ip()
                .map(|ip| std::net::SocketAddr::new(ip, 0));
            // Consume `Incoming` exactly once before wrapping the handshake in
            // a timeout. Passing `Incoming` itself through the generic
            // `IntoFuture` adapter can re-enter its consuming `accept()` while
            // unwinding a cancelled accept; quinn then panics on its empty
            // internal state. `Connecting` is the actual cancellable future.
            let mut trace = accept_trace::AcceptTrace::dequeued();
            let connection = finish_native_handshake(incoming, &mut trace).await?;
            let remote_addr = connection.remote_address();
            let peer_meta = native_quic_peer(self.bind_uri.clone(), local_addr, Some(remote_addr));
            let stream = accept_native_stream(&connection, &mut trace).await?;

            Ok(boxed_parallel_quic_connection(
                peer_meta,
                self.endpoint.clone(),
                connection,
                stream,
                Arc::clone(&self.context),
                false,
            ))
        })
    }

    /// cycle-8 H2: split the QUIC connection accept (fast) from the handshake +
    /// first bidi-stream accept (slow, attacker-driven, previously UNbounded).
    /// The peer address is known pre-handshake via `Incoming::remote_address`.
    fn accept_split<'a>(&'a self) -> BoxFuture<'a, Result<RawInbound>> {
        Box::pin(async move {
            let incoming = self
                .endpoint
                .accept()
                .await
                .ok_or_else(|| quic_error("endpoint closed"))?;
            let local_addr = incoming
                .local_ip()
                .map(|ip| std::net::SocketAddr::new(ip, 0));
            let remote_addr = incoming.remote_address();
            let bind_uri = self.bind_uri.clone();
            let endpoint = self.endpoint.clone();
            let context = Arc::clone(&self.context);
            let mut trace = accept_trace::AcceptTrace::dequeued();
            let finish: BoxFuture<'static, Result<Box<dyn TransportConnection>>> =
                Box::pin(async move {
                    // See `accept()` above: consume Incoming once, then time
                    // out the resulting handshake future.
                    let connection = finish_native_handshake(incoming, &mut trace).await?;
                    let peer_meta = native_quic_peer(bind_uri, local_addr, Some(remote_addr));
                    let stream = accept_native_stream(&connection, &mut trace).await?;
                    Ok(boxed_parallel_quic_connection(
                        peer_meta, endpoint, connection, stream, context, false,
                    ))
                });
            Ok(RawInbound {
                remote_addr: Some(remote_addr),
                finish,
            })
        })
    }

    fn local_addr(&self) -> String {
        self.endpoint
            .local_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| self.bind_uri.to_string())
    }
}

impl Transport for QuicTransport {
    fn scheme(&self) -> &'static str {
        "quic"
    }

    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities::quic_listener()
    }

    fn connect<'a>(
        &'a self,
        uri: &'a TransportUri,
        ctx: Arc<TransportContext>,
    ) -> BoxFuture<'a, Result<Box<dyn TransportConnection>>> {
        Box::pin(async move {
            let (host, port, sni, alpn) = quic_connect_parts(uri)?;
            let (endpoint, remote_addr, connection) =
                connect_native_quic(&ctx, host, port, sni, alpn).await?;
            let peer_meta =
                native_quic_peer(uri.clone(), endpoint.local_addr().ok(), Some(remote_addr));

            let stream: BoxIoStream = {
                let (send, recv) = timeout(ctx.quic.handshake_timeout, connection.open_bi())
                    .await
                    .map_err(|_| handshake_timeout(ctx.quic.handshake_timeout))??;
                Box::new(QuicBidiStream { recv, send })
            };

            Ok(boxed_parallel_quic_connection(
                peer_meta, endpoint, connection, stream, ctx, true,
            ))
        })
    }

    fn bind<'a>(
        &'a self,
        uri: &'a TransportUri,
        ctx: Arc<TransportContext>,
    ) -> BoxFuture<'a, Result<Box<dyn TransportListener>>> {
        Box::pin(async move {
            let (host, port, alpn) = quic_bind_parts(uri)?;
            let endpoint = bind_native_quic(&ctx, host, port, alpn).await?;
            Ok(boxed_quic_listener(endpoint, uri.clone(), ctx))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Anti-censorship P1 #4: the Chrome-mimic transport config builder
    /// must produce concrete values matching Chromium's QUIC params, not
    /// the quinn defaults (which are wildly different — initial_max_data
    /// defaults to `VarInt::MAX` for example).  This test pins the
    /// concrete constants so a quinn upgrade that changes its defaults
    /// can't silently regress the DPI-fingerprint surface.
    #[test]
    fn chrome_mimic_constants_match_published_values() {
        assert_eq!(CHROME_INITIAL_MAX_DATA, 15 * 1024 * 1024);
        assert_eq!(CHROME_INITIAL_MAX_STREAM_DATA, 6 * 1024 * 1024);
        assert_eq!(CHROME_INITIAL_MAX_STREAMS_BIDI, 100);
        assert_eq!(CHROME_INITIAL_MAX_STREAMS_UNI, 100);
        assert_eq!(CHROME_MAX_IDLE_TIMEOUT_MS, 30_000);
    }

    /// `chrome_mimic_transport_config()` must construct without panicking;
    /// pre-shadow the VarInt::from_u64 conversions in case quinn ever
    /// shrinks VarInt::MAX (unlikely — currently 2^62 - 1, far above
    /// 15 MiB).
    #[test]
    fn chrome_mimic_transport_config_constructs_ok() {
        let _cfg = chrome_mimic_transport_config();
    }

    /// Default ALPN must be the bare bytes `b"h3"` — matches Chrome
    /// stable from ~v120 (which dropped the `h3-29 / h3-32` draft
    /// variants).  A DPI fingerprint check on the ClientHello ALPN
    /// list would flag any variant.
    #[test]
    fn default_alpn_is_h3_only() {
        assert_eq!(DEFAULT_QUIC_ALPN, b"h3");
        let effective = effective_quic_alpn(vec![]);
        assert_eq!(effective, vec![b"h3".to_vec()]);
    }

    /// Operator-supplied ALPN overrides the default — so test harnesses
    /// can use a distinct ALPN to isolate test traffic without dragging in
    /// production's anti-DPI guarantees.
    #[test]
    fn user_supplied_alpn_overrides_default() {
        let user = vec![b"my-test-proto".to_vec()];
        let effective = effective_quic_alpn(user.clone());
        assert_eq!(effective, user);
    }

    #[test]
    fn loopback_uses_local_routing_and_other_destinations_keep_the_pin() {
        for address in ["127.0.0.1:1", "[::1]:1", "[::ffff:127.0.0.1]:1"] {
            assert!(!quic_requires_outbound_pin(address.parse().unwrap()));
        }
        for address in ["192.0.2.1:1", "[2001:db8::1]:1"] {
            assert!(quic_requires_outbound_pin(address.parse().unwrap()));
        }
    }

    #[tokio::test]
    async fn ordinary_quic_loopback_roundtrip() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for bind in ["127.0.0.1", "0.0.0.0"] {
            let ctx = Arc::new(TransportContext::for_debug().unwrap());
            let listener = QuicTransport
                .bind(
                    &TransportUri::parse(&format!("quic://{bind}:0")).unwrap(),
                    ctx.clone(),
                )
                .await
                .unwrap();
            let addr: std::net::SocketAddr = listener.local_addr().parse().unwrap();
            let target = TransportUri::parse(&format!("quic://127.0.0.1:{}", addr.port())).unwrap();
            let accept = tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap().into_stream().unwrap();
                let mut buf = [0; 4];
                stream.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"veil");
                stream.write_all(&buf).await.unwrap();
                stream.flush().await.unwrap();
                // The echo must be read before the server retires its stream.
                let mut ack = [0; 1];
                stream.read_exact(&mut ack).await.unwrap();
            });
            let mut client = QuicTransport
                .connect(&target, ctx)
                .await
                .unwrap()
                .into_stream()
                .unwrap();
            client.write_all(b"veil").await.unwrap();
            let mut buf = [0; 4];
            tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf, b"veil");
            client.write_all(&[1]).await.unwrap();
            tokio::time::timeout(Duration::from_secs(5), accept)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn punched_socket_is_reused_for_quic_roundtrip() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let initiator_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let responder_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let initiator_addr = initiator_socket.local_addr().unwrap();
        let responder_addr = responder_socket.local_addr().unwrap();
        let ctx = Arc::new(TransportContext::for_debug().unwrap());

        let responder_ctx = Arc::clone(&ctx);
        let responder_task = tokio::spawn(async move {
            promote_punched_quic(
                responder_socket,
                initiator_addr,
                responder_ctx,
                PunchedQuicRole::Responder,
            )
            .await
        });
        let initiator = promote_punched_quic(
            initiator_socket,
            responder_addr,
            Arc::clone(&ctx),
            PunchedQuicRole::Initiator,
        )
        .await
        .unwrap();
        assert_eq!(initiator.peer_meta().local_addr, Some(initiator_addr));
        let initiator_datagrams = initiator.quic_datagrams().unwrap();

        let mut initiator_stream = initiator.into_stream().unwrap();
        // QUIC bidi streams are advertised lazily on first write. Real session
        // startup writes its handshake immediately; do the same before awaiting
        // the responder's `accept_bi`.
        initiator_stream.write_all(b"veil").await.unwrap();
        let responder = responder_task.await.unwrap().unwrap();
        assert_eq!(responder.peer_meta().local_addr, Some(responder_addr));
        let responder_datagrams = responder.quic_datagrams().unwrap();
        assert!(initiator_datagrams.max_size().is_some());
        assert_eq!(
            initiator_datagrams.send_buffer_space(),
            REALTIME_DATAGRAM_BUFFER_BYTES,
        );
        let sent_before = initiator_datagrams.path_stats().udp_sent_bytes;
        let socket_sent_before = initiator_datagrams.path_stats().udp_socket_sent_bytes;
        let received_before = responder_datagrams.path_stats().udp_received_bytes;
        let payload = [0x5au8; 512];
        initiator_datagrams.send(&payload).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(5), responder_datagrams.recv())
                .await
                .unwrap()
                .unwrap(),
            payload,
        );
        // Count the actual encrypted UDP payload, rather than application
        // admission bytes. Handshake/control traffic can share this interval,
        // so only require a lower bound, not a specific packetization.
        assert!(
            initiator_datagrams.path_stats().udp_sent_bytes > sent_before + payload.len() as u64
        );
        assert!(
            initiator_datagrams.path_stats().udp_socket_sent_bytes
                > socket_sent_before + payload.len() as u64
        );
        assert!(
            responder_datagrams.path_stats().udp_received_bytes
                > received_before + payload.len() as u64
        );
        let mut responder_stream = responder.into_stream().unwrap();
        let (read_done_tx, read_done_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut bytes = [0u8; 4];
            responder_stream.read_exact(&mut bytes).await.unwrap();
            responder_stream.write_all(&bytes).await.unwrap();
            responder_stream.flush().await.unwrap();
            let _ = read_done_rx.await;
        });
        let mut echoed = [0u8; 4];
        initiator_stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"veil");
        let _ = read_done_tx.send(());
        server.await.unwrap();
    }
}

#[cfg(test)]
#[path = "quic/source_budget_tests.rs"]
mod source_budget_tests;
