use async_trait::async_trait;
use bytes::BytesMut;
use futures_util::{SinkExt, StreamExt};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{server::TlsStream as ServerTlsStream, TlsAcceptor};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{
    accept_async, connect_async, connect_async_tls_with_config, Connector, MaybeTlsStream,
    WebSocketStream,
};

/// A stream wrapper that replays `prefix` bytes before delegating all reads to
/// the inner stream.  Writes always go directly to the inner stream.
///
/// Used by the server bootstrap router: after reading and parsing the HTTP
/// request headers to decide whether a connection is a WebSocket upgrade or a
/// plain REST request, the router creates a `PrependedStream` that replays those
/// headers so that `tokio_tungstenite::accept_async` can complete the WebSocket
/// handshake as if it had read them itself.
pub struct PrependedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

// Safety: all fields are Unpin when S: Unpin (Vec<u8>, usize, and S).
impl<S: Unpin> Unpin for PrependedStream<S> {}

impl<S> PrependedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    /// The wrapped stream, so callers that need the underlying socket
    /// (e.g. the TCP_INFO retransmit read, 4.121) can reach it. The
    /// replayed prefix is a read-side concern only; the socket is the
    /// same one either way.
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrependedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            this.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrependedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

use crate::heartbeat::WG_KEEPALIVE_INTERVAL;
use crate::session::SessionFrame;

const MIN_SESSION_FRAME_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    NaiveTcp,
    WebSocketTls,
    Quic,
    WireGuard,
}

/// Bytes actually written to / read from the transport's socket, as
/// observed by the transport implementation. This is the "outside the
/// tunnel" (wire) side of the overhead diagnostic: it includes session
/// framing, transport framing, and encryption overhead, but excludes
/// IP/UDP/TCP headers below the transport's socket.
///
/// Per transport:
/// - NaiveTcp: TCP stream bytes (4-byte frame length prefix + encoded
///   frame on send; socket bytes read on recv, including bytes still
///   buffered for the next frame).
/// - Quic: QUIC UDP datagram bytes from quinn connection stats (QUIC
///   packets incl. headers, encryption, ACKs and PINGs; excludes
///   IP/UDP headers). Cumulative per connection; take deltas.
/// - WireGuard: UDP datagram bytes sent/received on the socket
///   (WireGuard packets incl. handshake and keepalives; excludes
///   IP/UDP headers).
/// - WebSocketTls: wire BYTES are NOT measured (None). tokio-tungstenite
///   owns the TCP+TLS stack behind a closed connector enum, so there is
///   no hook at which socket bytes can be counted without reimplementing
///   the client handshake; reporting message bytes as wire bytes would
///   understate overhead (WS framing + TLS records excluded). Its TCP
///   retransmit counters ARE measured (4.121): the socket fd is
///   reachable through `WebSocketStream::get_ref()`, so TCP_INFO works
///   even though byte counting does not. This split is why `tx_bytes` /
///   `rx_bytes` are `Option`: a transport may measure loss without
///   measuring bytes, and the overhead diagnostic must never see a
///   fabricated 0 in place of "unmeasured".
///
/// Loss counters, per transport:
/// - QUIC: quinn `path.lost_packets` / `path.lost_bytes` /
///   `path.sent_packets` — a lost QUIC packet is retransmitted by
///   quinn, so `lost_packets` is effectively the retransmit count.
///   The loss rate is lost / sent; no rate exists while sent is zero.
/// - TCP (NaiveTcp, WebSocketTls): TCP_INFO `tcpi_total_retrans` /
///   `tcpi_data_segs_out` (4.121), cumulative per connection.
///   `tcpi_data_segs_out` INCLUDES retransmitted data segments (it
///   counts every data segment `tcp_transmit_skb` sends, first
///   transmissions and retransmissions alike — kernel commit
///   "tcp: Add RFC4898 tcpEStatsPerfDataSegsOut/In", Martin KaFai Lau,
///   2016-03-14: "they count segments sent/received containing a
///   positive length data segment (that includes retransmission
///   segments carrying data)"; the uapi header agrees,
///   `TCP_NLA_DATA_SEGS_OUT, /* Data pkts sent including
///   retransmission */`). So the first-transmission denominator for
///   the retransmit rate is `data_segs_out - total_retrans`, not
///   `data_segs_out` itself: rate = retrans / (sent - retrans).
/// - WireGuard: no retransmits and boringtun counts no loss; loss
///   stays QUIC-only there (4.49).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireStats {
    /// Socket bytes, when the transport can observe them. `None`
    /// means unmeasured (WebSocketTls), never zero-by-default: the
    /// overhead diagnostic treats `None` as "cannot measure" and
    /// must not see a fabricated 0.
    pub tx_bytes: Option<u64>,
    pub rx_bytes: Option<u64>,
    /// QUIC PING frames sent on this connection (quinn `frame_tx.ping`),
    /// cumulative like the byte counters. The 60 s keepalive PINGs are
    /// the transport's steady wakeup source; the battery profiler reads
    /// this per path. Zero for non-QUIC transports (TCP/WireGuard have
    /// no PING frames; session heartbeat PINGs are counted separately
    /// at session level, not here).
    pub ping_frames_tx: u64,
    /// QUIC packets lost / bytes lost / packets sent on this connection
    /// (quinn `path.lost_packets` / `path.lost_bytes` /
    /// `path.sent_packets`), cumulative. `None` for transports that
    /// cannot observe loss this way: only QUIC counts it.
    pub quic_lost_packets: Option<u64>,
    pub quic_lost_bytes: Option<u64>,
    pub quic_sent_packets: Option<u64>,
    /// TCP retransmitted data segments / data segments sent on this
    /// connection (TCP_INFO `tcpi_total_retrans` /
    /// `tcpi_data_segs_out`), cumulative. `None` where the transport
    /// has no TCP socket to read (QUIC, WireGuard) or the kernel does
    /// not expose the counters. See the `tcpi_data_segs_out`
    /// semantics note above: the denominator for the retransmit rate
    /// is `tcp_data_segments - tcp_retrans_segments`.
    pub tcp_retrans_segments: Option<u64>,
    pub tcp_data_segments: Option<u64>,
}

/// Read the TCP retransmit counters for a socket fd via the
/// `TCP_INFO` getsockopt: `(total_retrans, data_segs_out)`,
/// cumulative for the life of the connection.
///
/// Linux + Android only. The kernel fills a `struct tcp_info` by
/// offset, so this uses a local `#[repr(C)]` prefix of the kernel
/// UAPI struct (through `tcpi_data_segs_out`) rather than
/// `libc::tcp_info`: libc exposes that struct for glibc/musl Linux
/// but NOT for Android (bionic), and the transports this serves run
/// on Android phones. The prefix layout is byte-identical to
/// libc 0.2.190's `tcp_info` up to `tcpi_data_segs_out` (the 7
/// leading `u8`s plus the implicit padding byte match the kernel's
/// 8th bitfield byte), and a Linux test cross-checks both structs
/// against the same live socket. The getsockopt length the kernel
/// writes back is checked: kernels older than the `data_segs_out`
/// field (Linux 4.6+, RFC4898 counters) report a shorter struct,
/// and then the counters are absent (`None`), not zero.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn tcp_info_retrans(fd: std::os::unix::io::RawFd) -> Option<(u64, u64)> {
    /// Prefix of the kernel UAPI `struct tcp_info`
    /// (`include/uapi/linux/tcp.h`), through `tcpi_data_segs_out`.
    /// Fields past that point are never read and are omitted; the
    /// kernel only fills up to the buffer length given.
    #[repr(C)]
    struct TcpInfoPrefix {
        tcpi_state: u8,
        tcpi_ca_state: u8,
        tcpi_retransmits: u8,
        tcpi_probes: u8,
        tcpi_backoff: u8,
        tcpi_options: u8,
        /// Bitfields `tcpi_snd_wscale:4, tcpi_rcv_wscale:4`.
        tcpi_snd_rcv_wscale: u8,
        tcpi_rto: u32,
        tcpi_ato: u32,
        tcpi_snd_mss: u32,
        tcpi_rcv_mss: u32,
        tcpi_unacked: u32,
        tcpi_sacked: u32,
        tcpi_lost: u32,
        tcpi_retrans: u32,
        tcpi_fackets: u32,
        tcpi_last_data_sent: u32,
        tcpi_last_ack_sent: u32,
        tcpi_last_data_recv: u32,
        tcpi_last_ack_recv: u32,
        tcpi_pmtu: u32,
        tcpi_rcv_ssthresh: u32,
        tcpi_rtt: u32,
        tcpi_rttvar: u32,
        tcpi_snd_ssthresh: u32,
        tcpi_snd_cwnd: u32,
        tcpi_advmss: u32,
        tcpi_reordering: u32,
        tcpi_rcv_rtt: u32,
        tcpi_rcv_space: u32,
        tcpi_total_retrans: u32,
        tcpi_pacing_rate: u64,
        tcpi_max_pacing_rate: u64,
        tcpi_bytes_acked: u64,
        tcpi_bytes_received: u64,
        tcpi_segs_out: u32,
        tcpi_segs_in: u32,
        tcpi_notsent_bytes: u32,
        tcpi_min_rtt: u32,
        tcpi_data_segs_in: u32,
        tcpi_data_segs_out: u32,
    }

    let mut info: TcpInfoPrefix = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<TcpInfoPrefix>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut info as *mut TcpInfoPrefix as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    // `data_segs_out` is the last field of the prefix; if the kernel
    // wrote fewer bytes than its offset, the counter does not exist
    // on this kernel — absent, not zero.
    let needed =
        std::mem::offset_of!(TcpInfoPrefix, tcpi_data_segs_out) + std::mem::size_of::<u32>();
    if (len as usize) < needed {
        return None;
    }
    Some((
        info.tcpi_total_retrans as u64,
        info.tcpi_data_segs_out as u64,
    ))
}

/// Other targets have no TCP_INFO: call sites return `(None, None)`
/// there (see the `#[cfg]` arms in each transport's `wire_stats`),
/// never an error.

#[async_trait]
pub trait Transport: Send {
    async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()>;
    async fn recv(&mut self) -> anyhow::Result<SessionFrame>;
    fn kind(&self) -> TransportKind;
    /// Socket byte counters for the overhead diagnostic, or None when
    /// this transport cannot observe them (see [`WireStats`]).
    fn wire_stats(&self) -> Option<WireStats> {
        None
    }
}

pub struct NaiveTcpTransport {
    stream: TcpStream,
    /// Accumulates bytes across `select!` cancellations so that `recv()` is cancel-safe.
    read_buf: BytesMut,
    wire_tx_bytes: u64,
    wire_rx_bytes: u64,
}

enum WebSocketStreamInner {
    Client(WebSocketStream<MaybeTlsStream<TcpStream>>),
    Server(WebSocketStream<TcpStream>),
    ServerTls(WebSocketStream<ServerTlsStream<TcpStream>>),
    /// Server-side, plain TCP, HTTP headers already consumed for routing and replayed.
    ServerRoutedPlain(WebSocketStream<PrependedStream<TcpStream>>),
    /// Server-side, TLS-terminated, HTTP headers already consumed for routing and replayed.
    ServerRoutedTls(WebSocketStream<PrependedStream<ServerTlsStream<TcpStream>>>),
}

pub struct WebSocketTlsTransport {
    stream: WebSocketStreamInner,
}

impl WebSocketStreamInner {
    /// The underlying TCP socket fd, for the TCP_INFO retransmit
    /// read (4.121). Every variant bottoms out at a `TcpStream`:
    /// `Client` via `WebSocketStream::get_ref()` into
    /// `MaybeTlsStream` (Plain is the socket; Rustls unwraps
    /// `tokio_rustls::TlsStream::get_ref().0`), `Server` directly,
    /// `ServerTls` via the server TLS stream's `get_ref().0`, and
    /// the two routed variants via `PrependedStream::inner()`.
    /// Linux + Android only; other targets have no TCP_INFO.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn socket_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        match self {
            WebSocketStreamInner::Client(stream) => match stream.get_ref() {
                MaybeTlsStream::Plain(tcp) => tcp.as_raw_fd(),
                MaybeTlsStream::Rustls(tls) => tls.get_ref().0.as_raw_fd(),
                // `MaybeTlsStream` is `#[non_exhaustive]`; the only
                // other variant is NativeTls, which is not compiled
                // in (no native-tls feature on tokio-tungstenite).
                _ => unreachable!("native-tls is not enabled"),
            },
            WebSocketStreamInner::Server(stream) => stream.get_ref().as_raw_fd(),
            WebSocketStreamInner::ServerTls(stream) => stream.get_ref().get_ref().0.as_raw_fd(),
            WebSocketStreamInner::ServerRoutedPlain(stream) => stream.get_ref().inner().as_raw_fd(),
            WebSocketStreamInner::ServerRoutedTls(stream) => {
                stream.get_ref().inner().get_ref().0.as_raw_fd()
            }
        }
    }
}

impl NaiveTcpTransport {
    pub async fn connect(address: &str) -> anyhow::Result<Self> {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            read_buf: BytesMut::new(),
            wire_tx_bytes: 0,
            wire_rx_bytes: 0,
        })
    }

    pub fn from_stream(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            read_buf: BytesMut::new(),
            wire_tx_bytes: 0,
            wire_rx_bytes: 0,
        }
    }

    pub async fn close(&mut self) -> anyhow::Result<()> {
        self.stream.shutdown().await?;
        Ok(())
    }
}

impl WebSocketTlsTransport {
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        let (stream, _response) = connect_async(url).await?;
        Ok(Self {
            stream: WebSocketStreamInner::Client(stream),
        })
    }

    pub async fn connect_with_connector(url: &str, connector: Connector) -> anyhow::Result<Self> {
        let (stream, _response) =
            connect_async_tls_with_config(url, None, false, Some(connector)).await?;
        Ok(Self {
            stream: WebSocketStreamInner::Client(stream),
        })
    }

    pub fn from_client_stream(stream: WebSocketStream<MaybeTlsStream<TcpStream>>) -> Self {
        Self {
            stream: WebSocketStreamInner::Client(stream),
        }
    }

    pub async fn accept(stream: TcpStream) -> anyhow::Result<Self> {
        let stream = accept_async(stream).await?;
        Ok(Self {
            stream: WebSocketStreamInner::Server(stream),
        })
    }

    pub async fn accept_tls(stream: TcpStream, acceptor: TlsAcceptor) -> anyhow::Result<Self> {
        let tls_stream = acceptor.accept(stream).await?;
        let ws_stream = accept_async(tls_stream).await?;
        Ok(Self {
            stream: WebSocketStreamInner::ServerTls(ws_stream),
        })
    }

    /// Build a server-side transport from a plain TCP stream whose leading HTTP
    /// request bytes have already been consumed for routing and must be replayed.
    pub async fn from_routed_plain(stream: PrependedStream<TcpStream>) -> anyhow::Result<Self> {
        let ws_stream = accept_async(stream).await?;
        Ok(Self {
            stream: WebSocketStreamInner::ServerRoutedPlain(ws_stream),
        })
    }

    /// Build a server-side transport from a TLS-terminated stream whose leading
    /// HTTP request bytes have already been consumed for routing and must be replayed.
    pub async fn from_routed_tls(
        stream: PrependedStream<ServerTlsStream<TcpStream>>,
    ) -> anyhow::Result<Self> {
        let ws_stream = accept_async(stream).await?;
        Ok(Self {
            stream: WebSocketStreamInner::ServerRoutedTls(ws_stream),
        })
    }

    pub async fn send_text(&mut self, text: &str) -> anyhow::Result<()> {
        match &mut self.stream {
            WebSocketStreamInner::Client(stream) => {
                stream.send(Message::Text(text.to_owned())).await?;
            }
            WebSocketStreamInner::Server(stream) => {
                stream.send(Message::Text(text.to_owned())).await?;
            }
            WebSocketStreamInner::ServerTls(stream) => {
                stream.send(Message::Text(text.to_owned())).await?;
            }
            WebSocketStreamInner::ServerRoutedPlain(stream) => {
                stream.send(Message::Text(text.to_owned())).await?;
            }
            WebSocketStreamInner::ServerRoutedTls(stream) => {
                stream.send(Message::Text(text.to_owned())).await?;
            }
        }
        Ok(())
    }

    pub async fn recv_text(&mut self) -> anyhow::Result<String> {
        loop {
            let next = match &mut self.stream {
                WebSocketStreamInner::Client(stream) => stream.next().await,
                WebSocketStreamInner::Server(stream) => stream.next().await,
                WebSocketStreamInner::ServerTls(stream) => stream.next().await,
                WebSocketStreamInner::ServerRoutedPlain(stream) => stream.next().await,
                WebSocketStreamInner::ServerRoutedTls(stream) => stream.next().await,
            };

            match next {
                Some(Ok(Message::Text(text))) => return Ok(text),
                Some(Ok(Message::Binary(_))) => {
                    anyhow::bail!("unexpected websocket binary message while awaiting text")
                }
                Some(Ok(Message::Close(_))) => {
                    anyhow::bail!("websocket closed while awaiting text")
                }
                Some(Ok(_)) => continue,
                Some(Err(err)) => return Err(err.into()),
                None => anyhow::bail!("websocket closed while awaiting text"),
            }
        }
    }

    pub async fn close(&mut self) -> anyhow::Result<()> {
        match &mut self.stream {
            WebSocketStreamInner::Client(stream) => stream.close(None).await?,
            WebSocketStreamInner::Server(stream) => stream.close(None).await?,
            WebSocketStreamInner::ServerTls(stream) => stream.close(None).await?,
            WebSocketStreamInner::ServerRoutedPlain(stream) => stream.close(None).await?,
            WebSocketStreamInner::ServerRoutedTls(stream) => stream.close(None).await?,
        }
        Ok(())
    }
}

#[async_trait]
impl Transport for NaiveTcpTransport {
    async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()> {
        let encoded = frame.encode();
        let len = u32::try_from(encoded.len())?;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(&encoded).await?;
        self.stream.flush().await?;
        self.wire_tx_bytes += 4 + encoded.len() as u64;
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<SessionFrame> {
        // Fill the internal buffer until we have the 4-byte length prefix.
        // Bytes already in `self.read_buf` survive a `tokio::select!` cancellation,
        // making this method cancel-safe.
        while self.read_buf.len() < 4 {
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("connection closed while reading frame length prefix");
            }
            self.wire_rx_bytes += n as u64;
            self.read_buf.extend_from_slice(&tmp[..n]);
        }

        let len = u32::from_be_bytes([
            self.read_buf[0],
            self.read_buf[1],
            self.read_buf[2],
            self.read_buf[3],
        ]) as usize;

        if len < MIN_SESSION_FRAME_LEN {
            anyhow::bail!(
                "invalid session frame length prefix: {len} bytes (minimum {MIN_SESSION_FRAME_LEN})"
            );
        }

        // Fill the buffer until we have the full frame (length prefix + payload).
        while self.read_buf.len() < 4 + len {
            let mut tmp = [0u8; 4096];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                anyhow::bail!("connection closed while reading frame payload");
            }
            self.wire_rx_bytes += n as u64;
            self.read_buf.extend_from_slice(&tmp[..n]);
        }

        // Consume exactly one frame from the front of the buffer.
        let _ = self.read_buf.split_to(4); // discard 4-byte length prefix
        let frame_bytes = self.read_buf.split_to(len);
        Ok(SessionFrame::decode(&frame_bytes)?)
    }

    fn kind(&self) -> TransportKind {
        TransportKind::NaiveTcp
    }

    fn wire_stats(&self) -> Option<WireStats> {
        // TCP retransmit counters come straight from the kernel
        // (TCP_INFO, 4.121); a failed read leaves them None, never 0.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (tcp_retrans_segments, tcp_data_segments) = {
            use std::os::unix::io::AsRawFd;
            match tcp_info_retrans(self.stream.as_raw_fd()) {
                Some((retrans, segs)) => (Some(retrans), Some(segs)),
                None => (None, None),
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (tcp_retrans_segments, tcp_data_segments) = (None, None);
        Some(WireStats {
            tx_bytes: Some(self.wire_tx_bytes),
            rx_bytes: Some(self.wire_rx_bytes),
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments,
            tcp_data_segments,
        })
    }
}

#[async_trait]
impl Transport for WebSocketTlsTransport {
    async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()> {
        let payload = frame.encode().to_vec();
        match &mut self.stream {
            WebSocketStreamInner::Client(stream) => {
                stream.send(Message::Binary(payload)).await?;
            }
            WebSocketStreamInner::Server(stream) => {
                stream.send(Message::Binary(payload)).await?;
            }
            WebSocketStreamInner::ServerTls(stream) => {
                stream.send(Message::Binary(payload)).await?;
            }
            WebSocketStreamInner::ServerRoutedPlain(stream) => {
                stream.send(Message::Binary(payload)).await?;
            }
            WebSocketStreamInner::ServerRoutedTls(stream) => {
                stream.send(Message::Binary(payload)).await?;
            }
        }
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<SessionFrame> {
        loop {
            let next = match &mut self.stream {
                WebSocketStreamInner::Client(stream) => stream.next().await,
                WebSocketStreamInner::Server(stream) => stream.next().await,
                WebSocketStreamInner::ServerTls(stream) => stream.next().await,
                WebSocketStreamInner::ServerRoutedPlain(stream) => stream.next().await,
                WebSocketStreamInner::ServerRoutedTls(stream) => stream.next().await,
            };

            match next {
                Some(Ok(Message::Binary(raw))) => return Ok(SessionFrame::decode(&raw)?),
                Some(Ok(Message::Close(_))) => anyhow::bail!("websocket closed"),
                Some(Ok(_)) => continue,
                Some(Err(err)) => return Err(err.into()),
                None => anyhow::bail!("websocket closed"),
            }
        }
    }

    fn kind(&self) -> TransportKind {
        TransportKind::WebSocketTls
    }

    fn wire_stats(&self) -> Option<WireStats> {
        // Wire BYTES stay unmeasured (None): tungstenite owns the
        // TCP+TLS stack, so no byte hook exists. The TCP retransmit
        // counters ARE measured (4.121) — the socket fd is reachable
        // through `get_ref()` — so this returns `Some` with `None`
        // bytes rather than `None` outright; a failed TCP_INFO read
        // leaves the counters `None`, never 0.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (tcp_retrans_segments, tcp_data_segments) =
            match tcp_info_retrans(self.stream.socket_fd()) {
                Some((retrans, segs)) => (Some(retrans), Some(segs)),
                None => (None, None),
            };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (tcp_retrans_segments, tcp_data_segments) = (None, None);
        Some(WireStats {
            tx_bytes: None,
            rx_bytes: None,
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments,
            tcp_data_segments,
        })
    }
}

// ── QUIC transport ────────────────────────────────────────────────────────────

/// Transport backed by a single persistent QUIC bidirectional stream.
///
/// Both the client and server open exactly one bidirectional stream per session
/// (via [`QuicTransport::from_client_connection`] /
/// [`QuicTransport::from_server_connection`]).  Frames are length-prefixed with
/// a 4-byte big-endian `u32` — the same encoding used by `NaiveTcpTransport`.
///
/// The underlying `quinn::Connection` is kept alive as long as the transport
/// exists.  Dropping the transport closes the QUIC stream but does not
/// immediately close the connection (the caller should call `connection.close()`
/// separately if needed).
pub struct QuicTransport {
    /// The QUIC send half of the bidirectional stream.
    send: quinn::SendStream,
    /// The QUIC receive half of the bidirectional stream.
    recv: quinn::RecvStream,
    /// Buffered bytes that survive `select!`/`await` cancellations between
    /// individual `recv()` calls, making `recv()` cancel-safe.
    read_buf: BytesMut,
    /// Hold the connection alive while the transport is open.
    _connection: quinn::Connection,
}

impl QuicTransport {
    /// Open a new bidirectional QUIC stream on an outbound (client) connection.
    pub async fn from_client_connection(connection: quinn::Connection) -> anyhow::Result<Self> {
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| anyhow::anyhow!("failed to open QUIC bidirectional stream: {e}"))?;
        Ok(Self {
            send,
            recv,
            read_buf: BytesMut::new(),
            _connection: connection,
        })
    }

    /// Accept the first inbound bidirectional QUIC stream on a server connection.
    pub async fn from_server_connection(connection: quinn::Connection) -> anyhow::Result<Self> {
        let (send, recv) = connection
            .accept_bi()
            .await
            .map_err(|e| anyhow::anyhow!("failed to accept QUIC bidirectional stream: {e}"))?;
        Ok(Self {
            send,
            recv,
            read_buf: BytesMut::new(),
            _connection: connection,
        })
    }

    /// Whether the underlying QUIC connection has closed (locally, by
    /// the peer, or by error). Lets owners of a transport that is not
    /// actively being read notice a dead connection without a recv.
    pub fn connection_closed(&self) -> bool {
        self._connection.close_reason().is_some()
    }

    /// Send a UTF-8 text line terminated with `\n` over the QUIC stream.
    /// Used during the auth handshake before the session frame protocol starts.
    pub async fn send_text(&mut self, text: &str) -> anyhow::Result<()> {
        self.send.write_all(text.as_bytes()).await?;
        self.send.write_all(b"\n").await?;
        Ok(())
    }

    /// Receive a UTF-8 line (terminated with `\n`) from the QUIC stream.
    /// Used during the auth handshake before the session frame protocol starts.
    pub async fn recv_text(&mut self) -> anyhow::Result<String> {
        use tokio::io::AsyncBufReadExt;
        let mut buf_reader = tokio::io::BufReader::new(&mut self.recv);
        let mut line = String::new();
        let n = buf_reader.read_line(&mut line).await?;
        if n == 0 {
            anyhow::bail!("QUIC: connection closed while reading text line");
        }
        Ok(line)
    }

    /// Gracefully finish the send stream, then close the connection
    /// and give the endpoint driver an explicit window to flush the
    /// CONNECTION_CLOSE before the caller drops the transport (and
    /// the worker runtime it was driven on). `closed()` does NOT
    /// provide that window: it resolves locally once the close is
    /// queued (bench 2026-10-29: close "completed" in 1 ms over a
    /// 200 ms-RTT link, yet the server still saw "connection lost"
    /// 30-60 s later) — without a real poll window the close packet
    /// never leaves and the server only learns of the close via the
    /// idle timeout, keeping the dead transport in the session
    /// router. A 50 ms sleep fits inside the caller's 100 ms close
    /// timeout and is plenty for one driver poll. Best effort: a
    /// dead peer simply never acks, and close still succeeds.
    pub async fn close(&mut self) -> anyhow::Result<()> {
        let _ = self.send.finish();
        self._connection.close(quinn::VarInt::from_u32(0), b"");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        Ok(())
    }
}

#[async_trait]
impl Transport for QuicTransport {
    async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()> {
        let encoded = frame.encode();
        let len = u32::try_from(encoded.len())
            .map_err(|_| anyhow::anyhow!("QUIC: frame too large ({} bytes)", encoded.len()))?;
        self.send.write_all(&len.to_be_bytes()).await?;
        self.send.write_all(&encoded).await?;
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<SessionFrame> {
        // Accumulate until we have the 4-byte length prefix.
        while self.read_buf.len() < 4 {
            let mut tmp = [0u8; 4096];
            match self.recv.read(&mut tmp).await? {
                None | Some(0) => {
                    anyhow::bail!("QUIC: connection closed while reading frame length prefix")
                }
                Some(n) => self.read_buf.extend_from_slice(&tmp[..n]),
            }
        }

        let len = u32::from_be_bytes([
            self.read_buf[0],
            self.read_buf[1],
            self.read_buf[2],
            self.read_buf[3],
        ]) as usize;

        if len < MIN_SESSION_FRAME_LEN {
            anyhow::bail!(
                "QUIC: invalid frame length prefix: {len} bytes (minimum {MIN_SESSION_FRAME_LEN})"
            );
        }

        // Accumulate until we have the full frame.
        while self.read_buf.len() < 4 + len {
            let mut tmp = [0u8; 4096];
            match self.recv.read(&mut tmp).await? {
                None | Some(0) => {
                    anyhow::bail!("QUIC: connection closed while reading frame payload")
                }
                Some(n) => self.read_buf.extend_from_slice(&tmp[..n]),
            }
        }

        let _ = self.read_buf.split_to(4); // discard length prefix
        let frame_bytes = self.read_buf.split_to(len);
        Ok(SessionFrame::decode(&frame_bytes)?)
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Quic
    }

    fn wire_stats(&self) -> Option<WireStats> {
        // Quinn connection stats are cumulative for the whole
        // connection (all streams, incl. ACKs, PINGs, retransmits);
        // the diagnostic takes deltas around the transfer, so the
        // handshake and any background streams are excluded.
        // frame_tx.ping counts the keepalive PING frames (plus any
        // PING sent for path validation); it is the per-path QUIC
        // wakeup count for the battery profiler.
        let stats = self._connection.stats();
        Some(WireStats {
            tx_bytes: Some(stats.udp_tx.bytes),
            rx_bytes: Some(stats.udp_rx.bytes),
            ping_frames_tx: stats.frame_tx.ping,
            // quinn counts loss per path; a lost packet is
            // retransmitted, so lost_packets is effectively the
            // retransmit count. Loss rate = lost / sent.
            quic_lost_packets: Some(stats.path.lost_packets),
            quic_lost_bytes: Some(stats.path.lost_bytes),
            quic_sent_packets: Some(stats.path.sent_packets),
            // QUIC runs over UDP: no TCP socket, no TCP_INFO.
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{NaiveTcpTransport, Transport, TransportKind, WebSocketTlsTransport};
    use crate::session::{SessionFrame, SessionHeader};
    use bytes::Bytes;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn naive_tcp_transport_exchanges_frames() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");

        let server_task = tokio::spawn(async move {
            let (server_stream, _) = listener.accept().await.expect("accept should succeed");
            let mut server_transport = NaiveTcpTransport::from_stream(server_stream);
            let frame = server_transport
                .recv()
                .await
                .expect("server should recv frame");
            assert_eq!(frame.header.connection_id, 88);
            assert_eq!(&frame.payload[..], b"ping");

            let response = SessionFrame {
                header: SessionHeader {
                    connection_id: 88,
                    sequence: 1,
                    flags: 0,
                },
                payload: Bytes::from_static(b"pong"),
            };
            server_transport
                .send(response)
                .await
                .expect("server should send response");
        });

        let mut client_transport = NaiveTcpTransport::connect(&address.to_string())
            .await
            .expect("client should connect");
        assert_eq!(client_transport.kind(), TransportKind::NaiveTcp);

        let request = SessionFrame {
            header: SessionHeader {
                connection_id: 88,
                sequence: 0,
                flags: 0,
            },
            payload: Bytes::from_static(b"ping"),
        };
        client_transport
            .send(request)
            .await
            .expect("client should send request");

        let response = client_transport
            .recv()
            .await
            .expect("client should receive response");
        assert_eq!(response.header.sequence, 1);
        assert_eq!(&response.payload[..], b"pong");

        server_task.await.expect("server task should join");
    }

    #[tokio::test]
    async fn naive_tcp_wire_stats_count_socket_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");

        let server_task = tokio::spawn(async move {
            let (server_stream, _) = listener.accept().await.expect("accept should succeed");
            let mut server_transport = NaiveTcpTransport::from_stream(server_stream);
            let frame = server_transport
                .recv()
                .await
                .expect("server should recv frame");
            let response = SessionFrame {
                header: SessionHeader {
                    connection_id: 7,
                    sequence: 1,
                    flags: 0,
                },
                payload: Bytes::from_static(b"pong"),
            };
            server_transport
                .send(response)
                .await
                .expect("server should send response");
            // Server read exactly one frame (4-byte prefix + encoded
            // frame) and wrote exactly one response frame.
            let stats = server_transport
                .wire_stats()
                .expect("naive tcp should measure wire bytes");
            assert_eq!(stats.rx_bytes, Some(4 + frame.encode().len() as u64));
            assert_eq!(
                stats.tx_bytes,
                Some(
                    4 + SessionFrame {
                        header: SessionHeader {
                            connection_id: 7,
                            sequence: 1,
                            flags: 0,
                        },
                        payload: Bytes::from_static(b"pong"),
                    }
                    .encode()
                    .len() as u64
                )
            );
        });

        let mut client_transport = NaiveTcpTransport::connect(&address.to_string())
            .await
            .expect("client should connect");
        let request = SessionFrame {
            header: SessionHeader {
                connection_id: 7,
                sequence: 0,
                flags: 0,
            },
            payload: Bytes::from_static(b"ping"),
        };
        let request_len = request.encode().len() as u64;
        client_transport
            .send(request)
            .await
            .expect("client should send request");
        let response = client_transport
            .recv()
            .await
            .expect("client should receive response");
        let response_len = response.encode().len() as u64;
        let stats = client_transport
            .wire_stats()
            .expect("naive tcp should measure wire bytes");
        assert_eq!(stats.tx_bytes, Some(4 + request_len));
        assert_eq!(stats.rx_bytes, Some(4 + response_len));

        server_task.await.expect("server task should join");
    }

    #[tokio::test]
    async fn websocket_wire_stats_measure_tcp_retrans_not_bytes() {
        // WebSocketTls (4.121): wire BYTES stay unmeasured (None) —
        // tungstenite owns the TCP+TLS stack, so no socket byte hook
        // exists — but the TCP retransmit counters ARE measured via
        // the socket fd, so `wire_stats` returns `Some` with `None`
        // bytes rather than `None` outright.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");
        let server_task = tokio::spawn(async move {
            let (server_stream, _) = listener.accept().await.expect("accept should succeed");
            let mut server_transport = WebSocketTlsTransport::accept(server_stream)
                .await
                .expect("server websocket should accept");
            let frame = server_transport
                .recv()
                .await
                .expect("server should recv websocket frame");
            assert_eq!(&frame.payload[..], b"hello-ws");
        });
        let mut client_transport = WebSocketTlsTransport::connect(&format!("ws://{address}"))
            .await
            .expect("client websocket should connect");
        // The handshake alone sends data segments, so the counters
        // are already live; loopback never retransmits.
        let stats = client_transport
            .wire_stats()
            .expect("websocket should measure tcp retrans counters");
        assert_eq!(stats.tx_bytes, None);
        assert_eq!(stats.rx_bytes, None);
        assert_eq!(stats.tcp_retrans_segments, Some(0));
        assert!(
            stats.tcp_data_segments.is_some_and(|segs| segs > 0),
            "handshake should have sent data segments: {stats:?}"
        );
        let request = SessionFrame {
            header: SessionHeader {
                connection_id: 6,
                sequence: 0,
                flags: 0,
            },
            payload: Bytes::from_static(b"hello-ws"),
        };
        client_transport
            .send(request)
            .await
            .expect("client should send websocket request");
        let stats = client_transport
            .wire_stats()
            .expect("websocket should measure tcp retrans counters");
        assert_eq!(stats.tx_bytes, None, "websocket wire bytes stay unmeasured");
        assert_eq!(stats.rx_bytes, None, "websocket wire bytes stay unmeasured");
        assert_eq!(stats.tcp_retrans_segments, Some(0));
        server_task.await.expect("server task should join");
    }

    #[test]
    fn wire_stats_ping_frames_default_to_zero() {
        // The QUIC PING counter is read live from quinn
        // (`frame_tx.ping`) in the QUIC transport's `wire_stats`;
        // a live-connection test is not possible in this sandbox
        // (UDP is blocked, like the existing QUIC tests), so this
        // pins the field's default and shape instead: a fresh
        // connection reports zero PINGs, and a literal round-trips.
        use super::WireStats;
        assert_eq!(WireStats::default().ping_frames_tx, 0);
        let stats = WireStats {
            tx_bytes: Some(10),
            rx_bytes: Some(20),
            ping_frames_tx: 7,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        };
        assert_eq!(stats.ping_frames_tx, 7);
        assert_eq!(stats.tx_bytes, Some(10));
        assert_eq!(stats.rx_bytes, Some(20));
    }

    #[test]
    fn wire_stats_quic_loss_defaults_to_none() {
        // QUIC loss is read live from quinn (`path.lost_packets` /
        // `path.lost_bytes` / `path.sent_packets`) in the QUIC
        // transport's `wire_stats`; a live-connection test is not
        // possible in this sandbox (UDP is blocked, like the existing
        // QUIC tests), so this pins the field's default and shape
        // instead: a fresh connection reports no loss counters, and
        // a literal round-trips.
        use super::WireStats;
        let default = WireStats::default();
        assert_eq!(default.quic_lost_packets, None);
        assert_eq!(default.quic_lost_bytes, None);
        assert_eq!(default.quic_sent_packets, None);
        assert_eq!(default.tcp_retrans_segments, None);
        assert_eq!(default.tcp_data_segments, None);
        assert_eq!(default.tx_bytes, None);
        assert_eq!(default.rx_bytes, None);
        let stats = WireStats {
            tx_bytes: Some(10),
            rx_bytes: Some(20),
            ping_frames_tx: 7,
            quic_lost_packets: Some(3),
            quic_lost_bytes: Some(3600),
            quic_sent_packets: Some(100),
            tcp_retrans_segments: Some(2),
            tcp_data_segments: Some(1000),
        };
        assert_eq!(stats.quic_lost_packets, Some(3));
        assert_eq!(stats.quic_lost_bytes, Some(3600));
        assert_eq!(stats.quic_sent_packets, Some(100));
        assert_eq!(stats.tcp_retrans_segments, Some(2));
        assert_eq!(stats.tcp_data_segments, Some(1000));
    }

    #[tokio::test]
    async fn websocket_transport_exchanges_frames() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");

        let server_task = tokio::spawn(async move {
            let (server_stream, _) = listener.accept().await.expect("accept should succeed");
            let mut server_transport = WebSocketTlsTransport::accept(server_stream)
                .await
                .expect("server websocket should accept");
            let frame = server_transport
                .recv()
                .await
                .expect("server should recv websocket frame");
            assert_eq!(frame.header.connection_id, 66);
            assert_eq!(&frame.payload[..], b"hello-ws");

            let response = SessionFrame {
                header: SessionHeader {
                    connection_id: 66,
                    sequence: 1,
                    flags: 0,
                },
                payload: Bytes::from_static(b"world-ws"),
            };
            server_transport
                .send(response)
                .await
                .expect("server should send websocket response");
        });

        let mut client_transport = WebSocketTlsTransport::connect(&format!("ws://{address}"))
            .await
            .expect("client websocket should connect");
        assert_eq!(client_transport.kind(), TransportKind::WebSocketTls);

        let request = SessionFrame {
            header: SessionHeader {
                connection_id: 66,
                sequence: 0,
                flags: 0,
            },
            payload: Bytes::from_static(b"hello-ws"),
        };
        client_transport
            .send(request)
            .await
            .expect("client should send websocket request");

        let response = client_transport
            .recv()
            .await
            .expect("client should recv websocket response");
        assert_eq!(response.header.sequence, 1);
        assert_eq!(&response.payload[..], b"world-ws");

        server_task.await.expect("server task should join");
    }

    /// The TCP_INFO helper on a real loopback pair (4.121): counters
    /// are `Some`, `data_segs_out` is > 0 after sending, and
    /// `total_retrans` is 0 on loopback.
    #[test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tcp_info_retrans_on_loopback_pair() {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept should succeed");
            let mut buf = [0u8; 64];
            use std::io::Read;
            let _ = stream.read(&mut buf).expect("server should read");
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        let mut client = std::net::TcpStream::connect(address).expect("client should connect");
        client
            .write_all(b"hello-tcp-info")
            .expect("client should send");
        let (retrans, segs) = super::tcp_info_retrans(client.as_raw_fd())
            .expect("tcp_info should read counters on a live socket");
        assert_eq!(retrans, 0, "loopback never retransmits");
        assert!(segs > 0, "sent data should count data segments: {segs}");
        drop(client);
        server.join().expect("server thread should join");
    }

    /// The local `TcpInfoPrefix` layout matches libc's `tcp_info`
    /// (4.121): both structs read from the same live socket must
    /// agree on both counters. This is the proof the hand-written
    /// prefix — needed because libc exposes no `tcp_info` on
    /// Android — is byte-identical to the real struct where it
    /// exists.
    #[test]
    #[cfg(target_os = "linux")]
    fn tcp_info_prefix_matches_libc_tcp_info() {
        use std::io::Write;
        use std::os::unix::io::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listener should bind");
        let address = listener.local_addr().expect("local addr should resolve");
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().expect("accept should succeed");
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
        let mut client = std::net::TcpStream::connect(address).expect("client should connect");
        client
            .write_all(b"hello-tcp-info")
            .expect("client should send");
        let (retrans, segs) = super::tcp_info_retrans(client.as_raw_fd())
            .expect("helper should read counters on a live socket");
        let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                client.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                &mut info as *mut libc::tcp_info as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "libc tcp_info getsockopt should succeed");
        assert_eq!(
            info.tcpi_total_retrans as u64, retrans,
            "total_retrans must agree"
        );
        assert_eq!(
            info.tcpi_data_segs_out as u64, segs,
            "data_segs_out must agree"
        );
        assert!(segs > 0, "sent data should count data segments: {segs}");
        drop(client);
        server.join().expect("server thread should join");
    }

    /// Self-signed TLS configs for the TLS WebSocket variants, mirroring
    /// the bonded-server test helper: the cert is for `localhost`, so
    /// wss clients connect to `wss://localhost:<port>`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn test_tls_configs() -> (tokio_rustls::TlsAcceptor, tokio_tungstenite::Connector) {
        use std::sync::Arc;
        // `rustls` itself is not a direct bonded-core dependency;
        // tokio-rustls re-exports it.
        use tokio_rustls::rustls;
        // The core lib build enables no rustls CryptoProvider; the
        // test binary enables `ring` (dev-dependency above) and must
        // install it before any TLS config is built. Ignore
        // AlreadyInstalled: the two TLS cases share one process.
        let _ = rustls::crypto::CryptoProvider::install_default(
            rustls::crypto::ring::default_provider(),
        );
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("test cert should generate");
        let cert_der = certified.cert.der().to_vec();
        let key_der = certified.key_pair.serialize_der();
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )
            .expect("server config should build");
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(cert_der))
            .expect("root cert should add");
        let client_config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (
            tokio_rustls::TlsAcceptor::from(Arc::new(server_config)),
            tokio_tungstenite::Connector::Rustls(Arc::new(client_config)),
        )
    }

    /// After a frame exchange, a WebSocket transport's counters must
    /// be live: bytes stay `None`, retrans is `Some(0)` on loopback,
    /// and `data_segs_out` strictly grows with traffic — proof the fd
    /// reaches the socket carrying this connection, not some other
    /// socket or a dead read.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn assert_wss_tcp_counters_live(
        client: &mut WebSocketTlsTransport,
        server_done: tokio::task::JoinHandle<()>,
    ) {
        let before = client
            .wire_stats()
            .expect("websocket should measure tcp retrans counters");
        assert_eq!(before.tx_bytes, None);
        assert_eq!(before.rx_bytes, None);
        assert_eq!(before.tcp_retrans_segments, Some(0));
        let segs_before = before.tcp_data_segments.expect("data segments should read");
        assert!(segs_before > 0, "handshake should have sent data segments");
        let request = SessionFrame {
            header: SessionHeader {
                connection_id: 9,
                sequence: 0,
                flags: 0,
            },
            payload: Bytes::from_static(b"hello-ws"),
        };
        client
            .send(request)
            .await
            .expect("client should send websocket request");
        let after = client
            .wire_stats()
            .expect("websocket should measure tcp retrans counters");
        assert_eq!(after.tcp_retrans_segments, Some(0));
        let segs_after = after.tcp_data_segments.expect("data segments should read");
        assert!(
            segs_after > segs_before,
            "data segments must grow with traffic: {segs_before} -> {segs_after}"
        );
        server_done.await.expect("server task should join");
    }

    /// Every `WebSocketStreamInner` variant reaches its socket fd
    /// (4.121): Client (plain + Rustls), Server, ServerTls,
    /// ServerRoutedPlain, ServerRoutedTls. Each case builds the real
    /// variant end to end, then proves the counters are live on that
    /// connection.
    #[tokio::test]
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn websocket_fd_reachability_per_variant() {
        use super::PrependedStream;

        // Client (Plain) / Server.
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("local addr should resolve");
            let server_task = tokio::spawn(async move {
                let (server_stream, _) = listener.accept().await.expect("accept should succeed");
                let mut server_transport = WebSocketTlsTransport::accept(server_stream)
                    .await
                    .expect("server websocket should accept");
                let _ = server_transport.recv().await.expect("server should recv");
            });
            let mut client = WebSocketTlsTransport::connect(&format!("ws://{address}"))
                .await
                .expect("client websocket should connect");
            assert_wss_tcp_counters_live(&mut client, server_task).await;
        }

        // Client (Rustls) / ServerTls.
        {
            let (tls_acceptor, tls_connector) = test_tls_configs();
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("local addr should resolve");
            let server_task = tokio::spawn(async move {
                let (server_stream, _) = listener.accept().await.expect("accept should succeed");
                let mut server_transport =
                    WebSocketTlsTransport::accept_tls(server_stream, tls_acceptor)
                        .await
                        .expect("server tls websocket should accept");
                let _ = server_transport.recv().await.expect("server should recv");
            });
            let mut client = WebSocketTlsTransport::connect_with_connector(
                &format!("wss://localhost:{}", address.port()),
                tls_connector,
            )
            .await
            .expect("client tls websocket should connect");
            assert_wss_tcp_counters_live(&mut client, server_task).await;
        }

        // ServerRoutedPlain (client is plain).
        {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("local addr should resolve");
            let server_task = tokio::spawn(async move {
                let (server_stream, _) = listener.accept().await.expect("accept should succeed");
                let mut server_transport = WebSocketTlsTransport::from_routed_plain(
                    PrependedStream::new(vec![], server_stream),
                )
                .await
                .expect("server routed websocket should accept");
                let _ = server_transport.recv().await.expect("server should recv");
            });
            let mut client = WebSocketTlsTransport::connect(&format!("ws://{address}"))
                .await
                .expect("client websocket should connect");
            assert_wss_tcp_counters_live(&mut client, server_task).await;
        }

        // ServerRoutedTls (client is Rustls).
        {
            let (tls_acceptor, tls_connector) = test_tls_configs();
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener should bind");
            let address = listener.local_addr().expect("local addr should resolve");
            let server_task = tokio::spawn(async move {
                let (server_stream, _) = listener.accept().await.expect("accept should succeed");
                let tls_stream = tls_acceptor
                    .accept(server_stream)
                    .await
                    .expect("tls accept should succeed");
                let mut server_transport = WebSocketTlsTransport::from_routed_tls(
                    PrependedStream::new(vec![], tls_stream),
                )
                .await
                .expect("server routed tls websocket should accept");
                let _ = server_transport.recv().await.expect("server should recv");
            });
            let mut client = WebSocketTlsTransport::connect_with_connector(
                &format!("wss://localhost:{}", address.port()),
                tls_connector,
            )
            .await
            .expect("client tls websocket should connect");
            assert_wss_tcp_counters_live(&mut client, server_task).await;
        }
    }
}

// ─── WireGuard transport ─────────────────────────────────────────────────────

/// Maximum WireGuard UDP datagram size.
const WG_MAX_DATAGRAM: usize = 1500;
/// Minimum output buffer size required by boringtun for handshake packets.
const WG_HS_BUF: usize = 148;
/// WireGuard encryption adds up to 60 bytes of overhead per packet.
const WG_ENCAP_OVERHEAD: usize = 60;
/// Fake IPv4 source used to satisfy boringtun's IP-version check.
const WG_FAKE_SRC_IP: [u8; 4] = [100, 64, 0, 1];
/// Fake IPv4 destination used to satisfy boringtun's IP-version check.
const WG_FAKE_DST_IP: [u8; 4] = [100, 64, 0, 2];
/// IPv4 header length in bytes (no options).
const IPV4_HDR_LEN: usize = 20;

/// Wrap raw bytes in a minimal IPv4 header so boringtun's decapsulate can
/// classify the payload.  boringtun checks the IP version nibble when routing
/// decapsulated bytes; without a valid IP header the frame is silently dropped.
fn wrap_in_ipv4(payload: &[u8]) -> Vec<u8> {
    let total_len = IPV4_HDR_LEN + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // version=4, IHL=5
    pkt[1] = 0x00; // DSCP / ECN
    let tl = (total_len as u16).to_be_bytes();
    pkt[2] = tl[0];
    pkt[3] = tl[1];
    // id, flags, frag offset all zero
    pkt[8] = 64; // TTL
    pkt[9] = 253; // protocol: experimental (RFC 3692)
                  // checksum (bytes 10-11) — compute over header
    pkt[12..16].copy_from_slice(&WG_FAKE_SRC_IP);
    pkt[16..20].copy_from_slice(&WG_FAKE_DST_IP);
    // Compute header checksum.
    let mut csum: u32 = 0;
    for i in (0..IPV4_HDR_LEN).step_by(2) {
        let word = u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        csum += word;
    }
    while csum >> 16 != 0 {
        csum = (csum & 0xffff) + (csum >> 16);
    }
    let csum = !(csum as u16);
    pkt[10] = (csum >> 8) as u8;
    pkt[11] = (csum & 0xff) as u8;
    pkt[IPV4_HDR_LEN..].copy_from_slice(payload);
    pkt
}

/// Strip the IPv4 header added by `wrap_in_ipv4` and return the payload bytes.
fn unwrap_from_ipv4(ip_pkt: &[u8]) -> anyhow::Result<&[u8]> {
    if ip_pkt.len() < IPV4_HDR_LEN {
        anyhow::bail!(
            "WireGuard: received IP packet too short ({} bytes)",
            ip_pkt.len()
        );
    }
    let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
    if ip_pkt.len() < ihl {
        anyhow::bail!(
            "WireGuard: malformed IP packet (IHL={ihl} > pkt_len={})",
            ip_pkt.len()
        );
    }
    Ok(&ip_pkt[ihl..])
}

/// WireGuard-encapsulated UDP transport.
///
/// Uses [`boringtun::noise::Tunn`] as a pure crypto engine — no second TUN
/// device is created.  Session frames are the payload that WireGuard encrypts;
/// they travel as WireGuard UDP packets between client and server.
///
/// ## Key exchange
///
/// X25519 key material is generated randomly (`WireGuardKeypair::generate`) or
/// restored from persisted 32-byte seeds.  The peer's public key must be
/// provided before the transport can send or receive authenticated data.
///
/// ## Handshake
///
/// The WireGuard handshake is initiated lazily on the first `send()` or driven
/// transparently during `recv()`.  Frames arriving during a handshake window
/// are buffered in `pending_recv` and returned from the next `recv()` call.
pub struct WireGuardTransport {
    tunn: boringtun::noise::Tunn,
    socket: tokio::net::UdpSocket,
    peer_addr: std::net::SocketAddr,
    /// Decoded frames that arrived while a handshake was completing.
    pending_recv: std::collections::VecDeque<SessionFrame>,
    /// Scratch buffer for incoming UDP datagrams.
    udp_buf: Vec<u8>,
    /// Scratch buffer for boringtun encapsulate / decapsulate output.
    wg_buf: Vec<u8>,
    wire_tx_bytes: u64,
    wire_rx_bytes: u64,
}

/// A Curve25519 keypair used with the WireGuard transport.
pub struct WireGuardKeypair {
    pub secret: boringtun::x25519::StaticSecret,
    pub public: boringtun::x25519::PublicKey,
}

impl WireGuardKeypair {
    /// Generate a fresh random keypair.
    pub fn generate() -> Self {
        let secret = boringtun::x25519::StaticSecret::random_from_rng(rand::thread_rng());
        let public = boringtun::x25519::PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Restore a keypair from a 32-byte seed (the raw secret scalar bytes).
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = boringtun::x25519::StaticSecret::from(bytes);
        let public = boringtun::x25519::PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Base64-encode the public key for use in API requests / peer registration.
    pub fn public_key_b64(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(self.public.as_bytes())
    }
}

impl WireGuardTransport {
    /// Bind a UDP socket to `bind_addr` and create a WireGuard transport to
    /// `peer_addr` using `local_keypair` and the peer's `peer_public_key`.
    ///
    /// The WireGuard handshake is not performed here — it is driven lazily on
    /// the first `send()`.
    pub async fn new(
        local_keypair: WireGuardKeypair,
        peer_public_key: boringtun::x25519::PublicKey,
        bind_addr: &str,
        peer_addr: std::net::SocketAddr,
        session_index: u32,
        #[cfg(unix)] socket_protect: Option<&crate::config::SocketProtectFn>,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .with_context(|| format!("WireGuard: failed to bind UDP socket on {bind_addr}"))?;
        #[cfg(unix)]
        if let Some(protect) = socket_protect {
            use std::os::unix::io::AsRawFd;
            let fd = socket.as_raw_fd();
            if !protect.0(fd) {
                anyhow::bail!("WireGuard: failed to protect UDP socket from VPN capture (fd={fd})");
            }
        }
        socket.connect(peer_addr).await?;

        let tunn = boringtun::noise::Tunn::new(
            local_keypair.secret,
            peer_public_key,
            None,     // no preshared key
            // Persistent keepalive matched to the idle heartbeat
            // (4.72): a 25 s keepalive would wake the radio more
            // often than the 60 s heartbeat it is meant to serve.
            Some(WG_KEEPALIVE_INTERVAL.as_secs() as u16),
            session_index,
            None, // no rate limiter
        );

        Ok(Self {
            tunn,
            socket,
            peer_addr,
            pending_recv: std::collections::VecDeque::new(),
            udp_buf: vec![0u8; WG_MAX_DATAGRAM],
            wg_buf: vec![0u8; WG_MAX_DATAGRAM + WG_ENCAP_OVERHEAD],
            wire_tx_bytes: 0,
            wire_rx_bytes: 0,
        })
    }

    /// Initiate the WireGuard handshake and drive it to completion.
    ///
    /// Sends the initiation packet and processes inbound datagrams until the
    /// session key is established (`time_since_last_handshake()` becomes
    /// `Some`).  Data packets received during the handshake are buffered.
    pub async fn establish_session(&mut self) -> anyhow::Result<()> {
        use boringtun::noise::TunnResult;

        if self.tunn.time_since_last_handshake().is_some() {
            return Ok(());
        }

        // Send handshake initiation.
        let init_pkt: Option<Vec<u8>> = {
            let result = self
                .tunn
                .format_handshake_initiation(&mut self.wg_buf, false);
            match result {
                TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
                TunnResult::Done => None,
                other => anyhow::bail!(
                    "WireGuard: format_handshake_initiation returned unexpected result: {other:?}"
                ),
            }
        };
        if let Some(init_pkt) = init_pkt {
            self.send_datagram(&init_pkt).await?;
        }

        // Wait up to 5 s for handshake to complete.
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        loop {
            if self.tunn.time_since_last_handshake().is_some() {
                return Ok(());
            }
            let n = tokio::time::timeout_at(deadline, self.socket.recv(&mut self.udp_buf))
                .await
                .map_err(|_| anyhow::anyhow!("WireGuard: handshake timed out after 5 s"))?
                .map_err(|e| {
                    anyhow::anyhow!("WireGuard: socket read error during handshake: {e}")
                })?;
            let datagram = self.udp_buf[..n].to_vec();
            self.process_datagram(&datagram).await?;
        }
    }

    /// Process one UDP datagram through boringtun's `decapsulate`.
    ///
    /// Handshake packets produce response datagrams that are sent immediately.
    /// Data packets are unwrapped from their fake IPv4 header, decoded into
    /// [`SessionFrame`]s, and pushed onto `pending_recv`.
    async fn process_datagram(&mut self, datagram: &[u8]) -> anyhow::Result<()> {
        use boringtun::noise::TunnResult;

        let peer_ip = self.peer_addr.ip();
        let mut outbound: Vec<Vec<u8>> = Vec::new();
        let mut decoded_frames: Vec<SessionFrame> = Vec::new();

        // First call with real datagram.
        {
            let result = self
                .tunn
                .decapsulate(Some(peer_ip), datagram, &mut self.wg_buf);
            match result {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(pkt) => outbound.push(pkt.to_vec()),
                TunnResult::WriteToTunnelV4(ip_pkt, ..)
                | TunnResult::WriteToTunnelV6(ip_pkt, ..) => {
                    match unwrap_from_ipv4(ip_pkt)
                        .and_then(|b| SessionFrame::decode(b).map_err(Into::into))
                    {
                        Ok(frame) => decoded_frames.push(frame),
                        Err(e) => tracing::warn!("WireGuard: failed to decode frame: {e}"),
                    }
                }
                TunnResult::Err(e) => tracing::warn!("WireGuard: decapsulate error: {e:?}"),
            }
        }

        // Drain any follow-up results (handshake may produce multiple outbound packets).
        loop {
            let result = self.tunn.decapsulate(None, &[], &mut self.wg_buf);
            let done = matches!(result, TunnResult::Done);
            match result {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(pkt) => outbound.push(pkt.to_vec()),
                TunnResult::WriteToTunnelV4(ip_pkt, ..)
                | TunnResult::WriteToTunnelV6(ip_pkt, ..) => {
                    match unwrap_from_ipv4(ip_pkt)
                        .and_then(|b| SessionFrame::decode(b).map_err(Into::into))
                    {
                        Ok(frame) => decoded_frames.push(frame),
                        Err(e) => tracing::warn!("WireGuard: failed to decode frame (drain): {e}"),
                    }
                }
                TunnResult::Err(e) => tracing::warn!("WireGuard: decapsulate error (drain): {e:?}"),
            }
            if done {
                break;
            }
        }

        for pkt in outbound {
            self.send_datagram(&pkt).await?;
        }
        for frame in decoded_frames {
            self.pending_recv.push_back(frame);
        }
        Ok(())
    }
}

#[async_trait]
impl Transport for WireGuardTransport {
    async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()> {
        use boringtun::noise::TunnResult;

        // Service keepalive timers before sending data.
        {
            let result = self.tunn.update_timers(&mut self.wg_buf);
            if let TunnResult::WriteToNetwork(pkt) = result {
                let pkt = pkt.to_vec();
                self.send_datagram(&pkt).await?;
            }
        }

        // Ensure a data-capable session exists BEFORE encapsulating. On a
        // fresh transport, boringtun's encapsulate() queues the frame and
        // returns only the handshake initiation as WriteToNetwork — treating
        // that as "frame sent" drops the frame and never drives the
        // handshake, so discovery waits forever for a PONG to a ping that
        // was never transmitted. (The Err|Done branch below only covered
        // the cases where encapsulate declines to return a packet.)
        if self.tunn.time_since_last_handshake().is_none() {
            self.establish_session().await?;
        }

        let encoded = frame.encode();
        let ip_pkt = wrap_in_ipv4(&encoded);

        let dst_len = (ip_pkt.len() + WG_ENCAP_OVERHEAD).max(WG_HS_BUF);
        if self.wg_buf.len() < dst_len {
            self.wg_buf.resize(dst_len, 0);
        }

        let result = self.tunn.encapsulate(&ip_pkt, &mut self.wg_buf);
        match result {
            TunnResult::WriteToNetwork(pkt) => {
                let pkt = pkt.to_vec();
                self.send_datagram(&pkt).await?;
            }
            TunnResult::Err(_) | TunnResult::Done => {
                // boringtun may report either `Err(_)` or `Done` before the first
                // data-capable session key is established. Drive the handshake, then
                // retry the encapsulation once.
                self.establish_session().await?;
                let result = self.tunn.encapsulate(&ip_pkt, &mut self.wg_buf);
                match result {
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt = pkt.to_vec();
                        self.send_datagram(&pkt).await?;
                    }
                    other => {
                        anyhow::bail!("WireGuard: encapsulate failed after handshake: {other:?}");
                    }
                }
            }
            other => {
                anyhow::bail!("WireGuard: unexpected encapsulate result: {other:?}");
            }
        }
        Ok(())
    }

    async fn recv(&mut self) -> anyhow::Result<SessionFrame> {
        // Return any frame buffered during a previous handshake exchange.
        if let Some(frame) = self.pending_recv.pop_front() {
            return Ok(frame);
        }

        loop {
            // Service keepalive timers.
            {
                let result = self.tunn.update_timers(&mut self.wg_buf);
                if let boringtun::noise::TunnResult::WriteToNetwork(pkt) = result {
                    let pkt = pkt.to_vec();
                    self.send_datagram(&pkt).await?;
                }
            }

            let n = self.socket.recv(&mut self.udp_buf).await?;
            self.wire_rx_bytes += n as u64;
            let datagram = self.udp_buf[..n].to_vec();
            self.process_datagram(&datagram).await?;

            if let Some(frame) = self.pending_recv.pop_front() {
                return Ok(frame);
            }
        }
    }

    fn kind(&self) -> TransportKind {
        TransportKind::WireGuard
    }

    fn wire_stats(&self) -> Option<WireStats> {
        Some(WireStats {
            tx_bytes: Some(self.wire_tx_bytes),
            rx_bytes: Some(self.wire_rx_bytes),
            ping_frames_tx: 0,
            // WireGuard has no retransmits and boringtun counts no
            // loss; loss is QUIC-only (4.49). No TCP socket either,
            // so no TCP_INFO counters.
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
        })
    }
}

impl WireGuardTransport {
    /// Send one UDP datagram, counting it for the overhead diagnostic.
    /// Every socket send in this transport goes through here (data,
    /// handshake, and keepalive alike — all of it is wire bytes).
    async fn send_datagram(&mut self, pkt: &[u8]) -> anyhow::Result<()> {
        let n = self.socket.send(pkt).await?;
        self.wire_tx_bytes += n as u64;
        Ok(())
    }

    /// Gracefully shut down: the QUIC-style close is not needed for UDP, but
    /// callers may want a no-op method to match `NaiveTcpTransport::close`.
    pub async fn close(&mut self) -> anyhow::Result<()> {
        Ok(())
    }
}
