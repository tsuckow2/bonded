use anyhow::Context;
use async_trait::async_trait;
use bonded_core::auth::{sign_auth_challenge, DeviceKeypair};
use bonded_core::config::ClientConfig;
use crate::platform::{CallbackPlatformHooks, PlatformHooks};
use bonded_core::heartbeat::{
    is_idle, pong_silence_timeout, standby_ping_due, IDLE_INTERVAL, QUIC_KEEPALIVE_INTERVAL,
    QUIC_MAX_IDLE_TIMEOUT, STANDBY_PING_INTERVAL,
};
#[cfg(target_os = "linux")]
use bonded_core::peer_share::PeerShareDialBackNotification;
use bonded_core::session::SessionFrame;
#[cfg(target_os = "linux")]
use bonded_core::session::{
    SessionHeader, SessionState, SessionStateError, FLAG_MULTIPATH_RECV,
    FLAG_PING, FLAG_PONG, FLAG_REDUNDANT,
};
#[cfg(target_os = "linux")]
use bonded_core::traffic_mode::PathSignal;
use bonded_core::transport::{
    NaiveTcpTransport, QuicTransport, Transport, WebSocketTlsTransport, WireGuardTransport,
};
use bytes::Buf;
#[cfg(target_os = "linux")]
use bytes::Bytes;
use bytes::Bytes as RawBytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use h3::client;
use http::Request;
use pnet_datalink::NetworkInterface;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::ServerName;
use rustls::ClientConfig as RustlsClientConfig;
use serde::Deserialize;
use serde_json::json;
use std::fs;
use std::future::{poll_fn, Future};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
#[cfg(target_os = "linux")]
use tokio::select;
use tokio::time::{timeout, Duration};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::client_async_tls_with_config;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::Connector;
use tracing::{debug, error, info, warn};
#[cfg(target_os = "linux")]
use tun::Configuration;

pub mod cert_proof;
pub mod diagnostics;
pub mod mint_invite;
pub mod pairing;
pub mod peer_discovery;
pub mod peer_listener;
pub mod peer_runtime;
pub mod path_supervisor;
pub mod platform;
pub mod session_runtime;

#[cfg(test)]
mod client_integration;

pub enum ClientTransport {
    NaiveTcp(NaiveTcpTransport),
    WebSocket(Box<WebSocketTlsTransport>),
    Quic(Box<QuicTransport>),
    PeerRelay {
        transport: Box<QuicTransport>,
        peer_id: String,
        // Stable per-leg identity (4.114): a fresh id for every
        // PeerRelay transport, assigned in `peer_relay()` from a
        // process-wide counter. A renewed leg gets a NEW id, so
        // `publish_path_stats` (bonded-ffi) can tell a renewed
        // leg from the same leg republished — the name prior is
        // matched by this id, not by vec position, so a renewal
        // can no longer hand a Wi-Fi leg the cellular leg's
        // PONG-derived name (the v371 bench finding: both OnePlus
        // legs read T-Mobile because the vec-position prior
        // matched the renewed Wi-Fi leg to the old cellular leg).
        leg_id: u64,
        // No introduction-seeded network name (4.113): the
        // server-signed introduction carries ONE provider name,
        // resolved from the provider's last-seen IP, and for a
        // mutual (reversed) leg that name is the acceptor's OWN
        // name (the roles swap, 4.93) — so seeding a peer leg
        // from it shows the wrong network on the leg (the 7a's
        // peer legs both read T-Mobile, its own cellular; a
        // Wi-Fi peer leg reads the provider's cellular carrier,
        // because its PONGs carry no name to correct it — the
        // Wi-Fi egress is hairpinned to 192.168.1.1). A peer
        // leg's name comes only from a PONG on that leg (the
        // live per-leg value, see bonded-ffi); until its first
        // named PONG the leg shows no name and the UI falls
        // back to the public IP.
        /// Friendly device name of the provider (4.106), from the
        /// server-signed introduction claims. `None` when the
        /// server's charter holds no name for the device — the UI
        /// falls back to the short peer id.
        peer_device_name: Option<String>,
        close_notifier: Option<tokio::sync::mpsc::UnboundedSender<String>>,
        expires_at: u64,
    },
    WireGuard(Box<WireGuardTransport>),
}

impl ClientTransport {
    /// Next stable peer-leg id (4.114). One fresh id per
    /// `peer_relay()` call; a renewed leg gets a new id, so the
    /// FFI name prior can distinguish it from the leg it replaces.
    fn next_peer_leg_id() -> u64 {
        static NEXT_PEER_LEG_ID: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        NEXT_PEER_LEG_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    pub fn peer_relay(
        transport: QuicTransport,
        peer_id: String,
        peer_device_name: Option<String>,
        close_notifier: tokio::sync::mpsc::UnboundedSender<String>,
        expires_at: u64,
    ) -> Self {
        Self::PeerRelay {
            transport: Box::new(transport),
            peer_id,
            leg_id: Self::next_peer_leg_id(),
            peer_device_name,
            close_notifier: Some(close_notifier),
            expires_at,
        }
    }

    /// Stable per-leg identity for a peer relay (4.114); `None`
    /// for direct transports, which are matched by path index.
    /// Also the per-session grade key (4.117 slice 2): the FFI
    /// keys a peer leg's grade tracker by this id, so a renewed
    /// leg (new id) starts ungraded instead of inheriting the old
    /// leg's grade.
    pub fn peer_leg_id(&self) -> Option<u64> {
        match self {
            ClientTransport::PeerRelay { leg_id, .. } => Some(*leg_id),
            _ => None,
        }
    }

    /// Whether this transport is a peer relay whose server-signed
    /// introduction has expired (Unix epoch seconds). An expired relay
    /// can never be re-registered by the provider, so once it stops
    /// carrying traffic it is unrecoverable and should be retired in
    /// favour of a fresh introduction.
    pub fn peer_relay_expired(&self, now_secs: u64) -> bool {
        match self {
            ClientTransport::PeerRelay { expires_at, .. } => *expires_at <= now_secs,
            _ => false,
        }
    }

    /// Whether this transport is a peer relay whose QUIC connection to
    /// the provider has closed. A non-active relay is never read by the
    /// session loop, so without this check a dead provider leg goes
    /// unnoticed until the introduction expires: sends keep succeeding
    /// into the closed connection's buffers while the provider's
    /// re-registered upstreams starve at the server.
    pub fn peer_relay_connection_closed(&self) -> bool {
        match self {
            ClientTransport::PeerRelay { transport, .. } => transport.connection_closed(),
            _ => false,
        }
    }

    /// (peer_id, introduction expires_at) for a peer-relay transport,
    /// else None. Used by the FFI worker to retire a superseded leg
    /// when a newer leg for the same peer arrives: the provider's
    /// RelayPathClaims lets a newer introduction take over a path,
    /// so the consumer must replace the old leg, not add alongside
    /// it (4.110).
    pub fn peer_relay_key(&self) -> Option<(&str, u64)> {
        match self {
            ClientTransport::PeerRelay {
                peer_id, expires_at, ..
            } => Some((peer_id, *expires_at)),
            _ => None,
        }
    }

    pub async fn send(&mut self, frame: bonded_core::session::SessionFrame) -> anyhow::Result<()> {
        match self {
            ClientTransport::NaiveTcp(inner) => inner.send(frame).await,
            ClientTransport::WebSocket(inner) => inner.send(frame).await,
            ClientTransport::Quic(inner) => inner.send(frame).await,
            ClientTransport::PeerRelay {
                transport,
                peer_id,
                close_notifier,
                ..
            } => match transport.send(frame).await {
                Ok(()) => Ok(()),
                Err(err) => {
                    notify_peer_relay_closed(close_notifier, peer_id);
                    Err(err)
                }
            },
            ClientTransport::WireGuard(inner) => inner.send(frame).await,
        }
    }

    pub async fn recv(&mut self) -> anyhow::Result<bonded_core::session::SessionFrame> {
        match self {
            ClientTransport::NaiveTcp(inner) => inner.recv().await,
            ClientTransport::WebSocket(inner) => inner.recv().await,
            ClientTransport::Quic(inner) => inner.recv().await,
            ClientTransport::PeerRelay {
                transport,
                peer_id,
                close_notifier,
                ..
            } => match transport.recv().await {
                Ok(frame) => Ok(frame),
                Err(err) => {
                    notify_peer_relay_closed(close_notifier, peer_id);
                    Err(err)
                }
            },
            ClientTransport::WireGuard(inner) => inner.recv().await,
        }
    }

    pub async fn close(&mut self) -> anyhow::Result<()> {
        match self {
            ClientTransport::NaiveTcp(inner) => inner.close().await,
            ClientTransport::WebSocket(inner) => inner.close().await,
            ClientTransport::Quic(inner) => inner.close().await,
            ClientTransport::PeerRelay {
                transport,
                peer_id,
                close_notifier,
                ..
            } => {
                notify_peer_relay_closed(close_notifier, peer_id);
                transport.close().await
            }
            ClientTransport::WireGuard(inner) => inner.close().await,
        }
    }

    /// Socket byte counters for the overhead diagnostic, or None when
    /// the transport cannot observe them (see
    /// [`bonded_core::transport::WireStats`]). WebSocketTls returns
    /// `Some` with `None` bytes: it measures TCP retransmit counters
    /// (4.121) but not wire bytes. Peer relays delegate to
    /// their inner QUIC transport's connection stats.
    pub fn wire_stats(&self) -> Option<bonded_core::transport::WireStats> {
        use bonded_core::transport::Transport as _;
        match self {
            ClientTransport::NaiveTcp(inner) => inner.wire_stats(),
            ClientTransport::WebSocket(inner) => inner.wire_stats(),
            ClientTransport::Quic(inner) => inner.wire_stats(),
            ClientTransport::PeerRelay { transport, .. } => transport.wire_stats(),
            ClientTransport::WireGuard(inner) => inner.wire_stats(),
        }
    }
}

fn notify_peer_relay_closed(
    close_notifier: &mut Option<tokio::sync::mpsc::UnboundedSender<String>>,
    peer_id: &str,
) {
    if let Some(notifier) = close_notifier.take() {
        let _ = notifier.send(peer_id.to_owned());
    }
}

#[async_trait]
impl Transport for ClientTransport {
    async fn send(&mut self, frame: bonded_core::session::SessionFrame) -> anyhow::Result<()> {
        ClientTransport::send(self, frame).await
    }

    async fn recv(&mut self) -> anyhow::Result<bonded_core::session::SessionFrame> {
        ClientTransport::recv(self).await
    }

    fn kind(&self) -> bonded_core::transport::TransportKind {
        match self {
            ClientTransport::NaiveTcp(_) => bonded_core::transport::TransportKind::NaiveTcp,
            ClientTransport::WebSocket(_) => bonded_core::transport::TransportKind::WebSocketTls,
            ClientTransport::Quic(_) => bonded_core::transport::TransportKind::Quic,
            ClientTransport::PeerRelay { .. } => bonded_core::transport::TransportKind::Quic,
            ClientTransport::WireGuard(_) => bonded_core::transport::TransportKind::WireGuard,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientRuntime {
    pub config: ClientConfig,
}

impl ClientRuntime {
    pub fn new(config: ClientConfig) -> Self {
        Self { config }
    }

    pub async fn start(&self) -> anyhow::Result<()> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let interfaces = enumerate_interfaces();
        info!(
            interfaces = interfaces.len(),
            "detected network interfaces for client runtime"
        );

        let max_paths = interfaces.len().clamp(1, 2);
        let established = establish_transport_paths(&self.config, max_paths).await?;
        info!(
            paths = established.len(),
            "authenticated transport paths established"
        );
        let transports: Vec<ClientTransport> =
            established.into_iter().map(|(_, transport)| transport).collect();

        #[cfg(target_os = "linux")]
        {
            let (peer_transport_tx, peer_transport_rx) = tokio::sync::mpsc::unbounded_channel();
            let _peer_transport_hold = peer_transport_tx.clone();
            let _peer_share_runtime = if self.config.client.peer_share_enabled {
                match peer_runtime::start_peer_share_runtime(
                    &self.config,
                    peer_transport_tx,
                    None,
                    None,
                    // No screen on the CLI: never idle-paced.
                    None,
                    // No Doze on the CLI: never dozing.
                    None,
                )
                .await
                {
                    Ok(runtime) => Some(runtime),
                    Err(err) => {
                        // Peer-share is an enhancement, not the session itself:
                        // degrade to direct paths only instead of failing a
                        // session whose transports already connected.
                        warn!(
                            "peer-share runtime failed to start; continuing without peer-share: {err:#}"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let dial_back_tx = _peer_share_runtime
                .as_ref()
                .and_then(|runtime| runtime.dial_back_tx());
            run_linux_packet_loop(
                &self.config.client.tun_name,
                transports,
                peer_transport_rx,
                dial_back_tx,
            )
            .await?;
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = transports;
        }

        info!(
            device = %self.config.client.device_name,
            "bonded client runtime starting"
        );
        Ok(())
    }
}

pub async fn establish_transport_paths(
    config: &ClientConfig,
    count: usize,
) -> anyhow::Result<Vec<(usize, ClientTransport)>> {
    establish_transport_paths_with_observer(config, count, |_| {}).await
}

/// Establish up to `count` transport paths. Returns the established
/// transports paired with their path indexes, in path order.
///
/// No single path is load-bearing: a path whose bind address is dead
/// or whose protocols all fail is skipped, and establishment succeeds
/// with whatever subset connected. (Previously a path-0 failure
/// aborted the whole session — a phone carrying a stale bind address
/// for a network it had left could not connect at all, even with a
/// healthy Wi-Fi/cellular path right behind it.) The same holds for a
/// server-identity mismatch on one path (e.g. a captive portal on
/// Wi-Fi): that path is skipped and the others are tried. Callers that
/// track paths by index (the Android supervisor) use the returned
/// indexes to know exactly which paths are present and which to re-dial
/// later. Returns `Err` only when no path at all could be established;
/// when every path failed with an identity mismatch the error is a
/// server-identity failure.
pub async fn establish_transport_paths_with_observer<F>(
    config: &ClientConfig,
    count: usize,
    mut observer: F,
) -> anyhow::Result<Vec<(usize, ClientTransport)>>
where
    F: FnMut(String),
{
    let target = count.max(1);

    // Session-start identity gate: when a paired server key is configured,
    // verify the bootstrap endpoint's cert proof against it before any path
    // is established. The gate runs over the default route, so a captive
    // portal (or any middlebox) on that route can present a cert that does
    // not verify — that proves only that THIS route is intercepted, not
    // that the server key changed. A gate identity mismatch is therefore
    // NOT fatal: per-path verification below re-checks the proof on each
    // bound path, and a path that presents the right cert (e.g. cellular
    // while Wi-Fi is captive) carries the session. Only when every path
    // fails with an identity mismatch is it a server-identity failure
    // (see the empty-paths check below). A reachability failure or timeout
    // is likewise not fatal: a bound path may reach the server when the
    // default route cannot.
    let (gate_host, gate_port) = bootstrap_host_port(config);
    let hooks = CallbackPlatformHooks::from_config(config);
    if !config.client.server_public_key.is_empty() {
        let dial_override = (!config.client.server_resolved_address.trim().is_empty())
            .then_some(config.client.server_resolved_address.as_str());
        match timeout(
            PATH_ESTABLISH_TIMEOUT,
            cert_proof::fetch_and_verify_cert_proof(
                &gate_host,
                gate_port,
                &config.client.server_public_key,
                &hooks,
                dial_override,
            ),
        )
        .await
        {
            Ok(Ok(fingerprint)) => {
                observer(format!(
                    "server identity verified via cert proof fingerprint={fingerprint}"
                ));
            }
            Ok(Err(err)) if cert_proof::is_identity_mismatch_error(&err) => {
                // Intercepted default route (e.g. a captive portal): do not
                // abort. The per-path check below re-verifies the proof on
                // each bound path; only if every path mismatches is it a
                // server-identity failure.
                observer(format!(
                    "server identity gate mismatch ({err:#}); continuing with per-path verification"
                ));
            }
            Ok(Err(err)) => {
                observer(format!(
                    "server identity gate unreachable ({err:#}); continuing with per-path verification"
                ));
            }
            Err(_) => {
                observer(
                    "server identity gate timed out; continuing with per-path verification"
                        .to_owned(),
                );
            }
        }
    }

    let mut paths: Vec<(usize, ClientTransport)> = Vec::with_capacity(target);
    let mut failure_reasons: Vec<String> = Vec::new();
    for path_index in 0..target {
        match establish_single_transport_path(config, path_index, target, None, &mut observer)
            .await?
        {
            SinglePathResult::Connected(path) => paths.push((path_index, path)),
            SinglePathResult::Failed(reason) => {
                warn!(
                    path_index,
                    requested_paths = target,
                    established_paths = paths.len(),
                    reason = %reason,
                    "failed to establish path; continuing with available paths"
                );
                failure_reasons.push(format!("path {path_index}: {reason}"));
            }
        }
    }

    if paths.is_empty() {
        // No path established. If every path failed with an identity
        // mismatch, every route presented a cert that does not verify
        // against the paired server key — the key really did change, or
        // every route is being steered to a different server. Surface
        // the server-identity failure instead of a generic transport
        // error. Otherwise (some path failed for another reason, e.g. it
        // was unreachable) the key may be fine and the route was just
        // dead, so keep the generic error.
        let all_identity = !failure_reasons.is_empty()
            && failure_reasons
                .iter()
                .all(|reason| reason.contains(cert_proof::IDENTITY_MISMATCH_MARKER));
        if all_identity {
            let detail = failure_reasons.join(" | ");
            return Err(server_identity_failure(&gate_host, gate_port, &detail));
        }
        anyhow::bail!(
            "failed to establish any transport path: {}",
            failure_reasons.join(" | ")
        );
    }

    Ok(paths)
}

/// Outcome of one path's establishment attempts.
pub enum SinglePathResult {
    /// A transport was established for the path.
    Connected(ClientTransport),
    /// Every protocol attempt failed (non-fatally). The string is the
    /// joined per-protocol errors, for logging.
    Failed(String),
}

/// Establish one transport path: try the configured protocols (rotated
/// by `path_index`, as session start does) against the path's bind
/// address. Extracted from [`establish_transport_paths_with_observer`]
/// so the Android path supervisor can re-dial a single lost path
/// mid-session with exactly the session-start behavior.
///
/// An identity mismatch on this path (a well-formed cert proof that does
/// not verify) fails the PATH, not the session: the endpoint on this
/// path may be a captive portal rather than the paired server, so the
/// caller tries the remaining paths. Only when every path fails this way
/// does the caller surface a server-identity failure. A transport that
/// connected on this path anyway is discarded when identity evidence
/// exists — it must not carry the session.
/// Outcome of [`race_preferred`].
struct RaceOutcome<T> {
    /// (rank, transport) of the winning attempt, if any.
    winner: Option<(usize, T)>,
    /// (rank, error text) for every failed attempt, in completion order.
    errors: Vec<(usize, String)>,
    /// Error text of the first identity-mismatch failure, if any.
    identity_error: Option<String>,
    /// Ranks still pending when the race settled (superseded, cancelled).
    superseded: Vec<usize>,
}

/// Race several protocol attempts to a preference-ordered winner.
///
/// All attempts run concurrently. The winner is the most-preferred
/// attempt that succeeds: a rank-0 success wins immediately; a
/// less-preferred success is held as provisional while a more-preferred
/// attempt is still pending, up to `grace`, so a blackholed preferred
/// protocol costs at most `grace` extra instead of its full timeout.
/// If no better-ranked attempt can still arrive, the provisional wins
/// at once. Remaining attempts are dropped (cancelled) when the race
/// settles, and their ranks are reported as superseded.
async fn race_preferred<T, F>(
    mut pending: FuturesUnordered<F>,
    mut remaining: Vec<usize>,
    grace: Duration,
) -> RaceOutcome<T>
where
    F: Future<Output = (usize, Result<T, (String, bool)>)>,
{
    let mut provisional: Option<(usize, T)> = None;
    let mut errors: Vec<(usize, String)> = Vec::new();
    let mut identity_error: Option<String> = None;
    let mut grace_deadline: Option<tokio::time::Instant> = None;
    while !pending.is_empty() {
        let item = match grace_deadline {
            Some(deadline) => {
                tokio::select! {
                    biased;
                    item = pending.next() => item,
                    _ = tokio::time::sleep_until(deadline) => None,
                }
            }
            None => pending.next().await,
        };
        let Some((rank, result)) = item else {
            break;
        };
        remaining.retain(|r| *r != rank);
        match result {
            Ok(transport) => {
                if rank == 0 {
                    let mut superseded = remaining;
                    if let Some((best, _)) = provisional {
                        superseded.push(best);
                    }
                    return RaceOutcome {
                        winner: Some((rank, transport)),
                        errors,
                        identity_error,
                        superseded,
                    };
                }
                match &provisional {
                    Some((best, _)) if *best <= rank => {}
                    _ => {
                        provisional = Some((rank, transport));
                        if grace_deadline.is_none() {
                            grace_deadline = Some(tokio::time::Instant::now() + grace);
                        }
                    }
                }
            }
            Err((msg, is_identity)) => {
                if is_identity && identity_error.is_none() {
                    identity_error = Some(msg.clone());
                }
                errors.push((rank, msg));
            }
        }
        // Nothing better can still arrive: settle on the provisional now
        // instead of waiting out the grace (a failure can eliminate the
        // last better-ranked pending attempt just as a success can).
        if let Some((best, _)) = &provisional {
            if remaining.iter().all(|r| *r > *best) {
                break;
            }
        }
    }
    RaceOutcome {
        winner: provisional,
        errors,
        identity_error,
        superseded: remaining,
    }
}

pub async fn establish_single_transport_path<F>(
    config: &ClientConfig,
    path_index: usize,
    requested_paths: usize,
    bind_override: Option<&str>,
    observer: &mut F,
) -> anyhow::Result<SinglePathResult>
where
    F: FnMut(String),
{
    let protocols = sanitize_preferred_protocols(
        &config.client.preferred_protocols,
        config.client.allow_insecure_debug_transports,
    );
    let target = requested_paths.max(1);
    let mut identity_error: Option<String> = None;
    let mut attempt_errors: Vec<String> = Vec::new();

        let bind_address = bind_override.or_else(|| {
            config
                .client
                .path_bind_addresses
                .get(path_index)
                .map(String::as_str)
        });

        // Pre-flight the bind address: if the OS will not let us bind a
        // socket to it, the address is not assigned to any live local
        // interface (a stale snapshot entry for a network the device has
        // left, in the field case) and every protocol attempt on this
        // path is doomed — the address-bound ones fail at bind, the
        // others burn their full establish timeout. Fail the path in
        // milliseconds instead and let the remaining paths carry the
        // session. Link-local IPv6 is exempt: it needs a scope id this
        // check cannot supply, so its bindability cannot be judged here.
        if let Some(bind) = bind_address {
            let preflightable = match bind.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => true,
                Ok(IpAddr::V6(v6)) => (v6.segments()[0] & 0xffc0) != 0xfe80,
                Err(_) => false,
            };
            if preflightable {
                if let Err(err) = std::net::UdpSocket::bind((bind, 0)) {
                    let reason = format!(
                        "bind address {bind} is not assignable on this device: {err}"
                    );
                    observer(format!(
                        "transport path skipped path_index={path_index} requested_paths={target} bind_address={bind} error={reason}"
                    ));
                    return Ok(SinglePathResult::Failed(reason));
                }
            }
        }

        // Initiate every configured protocol at once, in preference order
        // (the sanitized list order — no per-path rotation: there is no
        // need to spread the transport TYPE across paths; traffic
        // spreading happens across paths regardless of type). The winner
        // is the most-preferred protocol that succeeds; see race_preferred.
        let pending = FuturesUnordered::new();
        let mut rank_protocol: Vec<String> = Vec::new();
        for protocol in &protocols {
            if !matches!(
                protocol.as_str(),
                "naive_tcp" | "wss" | "websocket_tls" | "h3" | "quic" | "wireguard" | "wg"
            ) {
                continue;
            }
            let rank = rank_protocol.len();
            rank_protocol.push(protocol.clone());
            observer(format!(
                "transport attempt path_index={path_index} requested_paths={target} protocol={protocol} bind_address={}",
                bind_address.unwrap_or("<default>")
            ));
            let protocol = protocol.clone();
            pending.push(async move {
                let attempt = match (protocol.as_str(), bind_address) {
                    ("naive_tcp", Some(bind)) => timeout(
                        PATH_ESTABLISH_TIMEOUT,
                        establish_naive_tcp_session_with_bind(config, bind),
                    )
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result)
                    .map(NaiveTcpTransport::from_stream)
                    .map(ClientTransport::NaiveTcp),
                    ("naive_tcp", None) => {
                        timeout(PATH_ESTABLISH_TIMEOUT, establish_naive_tcp_session(config))
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|result| result)
                            .map(NaiveTcpTransport::from_stream)
                            .map(ClientTransport::NaiveTcp)
                    }
                    ("wss" | "websocket_tls", Some(bind)) => timeout(
                        PATH_ESTABLISH_TIMEOUT,
                        establish_websocket_session_with_bind(config, bind),
                    )
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result)
                    .map(|transport| ClientTransport::WebSocket(Box::new(transport))),
                    ("wss" | "websocket_tls", None) => {
                        timeout(PATH_ESTABLISH_TIMEOUT, establish_websocket_session(config))
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|result| result)
                            .map(|transport| ClientTransport::WebSocket(Box::new(transport)))
                    }
                    ("h3" | "quic", Some(bind)) => timeout(
                        PATH_ESTABLISH_TIMEOUT,
                        establish_quic_session_with_bind(config, bind),
                    )
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result)
                    .map(|transport| ClientTransport::Quic(Box::new(transport))),
                    ("h3" | "quic", None) => {
                        timeout(PATH_ESTABLISH_TIMEOUT, establish_quic_session(config))
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|result| result)
                            .map(|transport| ClientTransport::Quic(Box::new(transport)))
                    }
                    ("wireguard" | "wg", Some(bind)) => timeout(
                        PATH_ESTABLISH_TIMEOUT,
                        establish_wireguard_session_with_bind(config, bind),
                    )
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(|result| result)
                    .map(|transport| ClientTransport::WireGuard(Box::new(transport))),
                    ("wireguard" | "wg", None) => {
                        timeout(PATH_ESTABLISH_TIMEOUT, establish_wireguard_session(config))
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|result| result)
                            .map(|transport| ClientTransport::WireGuard(Box::new(transport)))
                    }
                    _ => unreachable!("unknown protocols are filtered before racing"),
                };
                (
                    rank,
                    attempt.map_err(|err| {
                        (
                            format!("{err:#}"),
                            cert_proof::is_identity_mismatch_error(&err),
                        )
                    }),
                )
            });
        }
        let outcome = race_preferred(
            pending,
            (0..rank_protocol.len()).collect(),
            PROTOCOL_RACE_GRACE,
        )
        .await;
        if let Some(detail) = &outcome.identity_error {
            observer(format!(
                "server-identity-mismatch path_index={path_index} detail={detail}"
            ));
            identity_error = Some(detail.clone());
        }
        for (rank, msg) in &outcome.errors {
            let protocol = &rank_protocol[*rank];
            let bind_context = bind_address
                .map(|bind| format!(", bind_address={bind}"))
                .unwrap_or_default();
            observer(format!(
                "transport attempt failed path_index={path_index} requested_paths={target} protocol={protocol} bind_address={} error={msg}",
                bind_address.unwrap_or("<default>")
            ));
            attempt_errors.push(format!(
                "protocol={protocol}, path_index={path_index}{bind_context}: {msg}"
            ));
        }
        for rank in &outcome.superseded {
            let protocol = &rank_protocol[*rank];
            observer(format!(
                "transport attempt superseded path_index={path_index} requested_paths={target} protocol={protocol} bind_address={}",
                bind_address.unwrap_or("<default>")
            ));
        }
        if let Some((rank, _)) = &outcome.winner {
            let protocol = &rank_protocol[*rank];
            observer(format!(
                "transport established path_index={path_index} requested_paths={target} protocol={protocol} bind_address={}",
                bind_address.unwrap_or("<default>")
            ));
        }
        let connected = outcome.winner.map(|(_, path)| path);

        // Fail this path closed on identity evidence from any attempt: a
        // well-formed proof that does not verify means this path's endpoint
        // is not the paired server (a captive portal intercepting this
        // path, or a real key change) — so a transport that connected
        // anyway on this path (e.g. an unverified debug transport) must
        // not carry the session. But it is only THIS path that is
        // suspect: fail the path, not the session, so the caller can try
        // the remaining paths. Only when every path fails this way is it
        // a server-identity failure (see establish_transport_paths).
        if let Some(detail) = &identity_error {
            return Ok(SinglePathResult::Failed(format!(
                "server identity mismatch on this path: {detail}"
            )));
        }

        Ok(match connected {
            Some(path) => SinglePathResult::Connected(path),
            None => SinglePathResult::Failed(if attempt_errors.is_empty() {
                "no matching protocols configured".to_owned()
            } else {
                attempt_errors.join(" | ")
            }),
        })
}

/// Derive the bootstrap endpoint (host, port) from the client config,
/// mirroring the address handling in the QUIC establishment path.
fn bootstrap_host_port(config: &ClientConfig) -> (String, u16) {
    let address = &config.client.server_public_address;
    let ws_addr = &config.client.server_websocket_address;
    let raw = if ws_addr.trim().is_empty() {
        address.as_str()
    } else {
        ws_addr.as_str()
    };
    let host_port = raw
        .trim()
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_start_matches("h3://");
    let host_port = host_port.split('/').next().unwrap_or(host_port);
    if let Some(pos) = host_port.rfind(':') {
        if let Ok(port) = host_port[pos + 1..].parse::<u16>() {
            return (host_port[..pos].to_owned(), port);
        }
    }
    (host_port.to_owned(), 443)
}

/// The canonical, user-surfaced error for a server-identity verification
/// failure. The "Server identity verification failed" prefix is matched by
/// the Android service to skip automatic session recovery — reconnecting
/// cannot fix a key mismatch, the user must re-pair — and the full message
/// is what the dashboard error banner displays.
fn server_identity_failure(host: &str, port: u16, detail: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "Server identity verification failed: the server at {host}:{port} did not prove the identity this device paired with. Its key may have changed, or this connection is being steered to a different server. Re-pair this device to trust the current server. Detail: {detail}"
    )
}

const PATH_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(8);

/// How long a less-preferred success waits for a more-preferred attempt
/// still pending in the protocol race before settling. Long enough to
/// cover a couple of loss-recovery cycles at ordinary RTTs, short enough
/// that a blackholed preferred protocol costs at most this long extra
/// instead of its full establish timeout.
const PROTOCOL_RACE_GRACE: Duration = Duration::from_secs(5);

fn sanitize_preferred_protocols(
    protocols: &[String],
    allow_insecure_debug_transports: bool,
) -> Vec<String> {
    let source = if protocols.is_empty() {
        vec!["h3".to_owned(), "wireguard".to_owned(), "wss".to_owned()]
    } else {
        protocols.to_vec()
    };

    let filtered: Vec<String> = source
        .into_iter()
        .filter(|protocol| {
            allow_insecure_debug_transports || !protocol.eq_ignore_ascii_case("naive_tcp")
        })
        .collect();

    if filtered.is_empty() {
        vec!["h3".to_owned(), "wireguard".to_owned(), "wss".to_owned()]
    } else {
        filtered
    }
}

#[derive(Debug, Deserialize)]
struct ServerChallenge {
    challenge_b64: String,
}

#[derive(Debug, Deserialize)]
struct ServerAuthResult {
    status: String,
}

#[derive(Debug, Deserialize)]
pub struct PairingPayload {
    pub server_public_address: String,
    pub invite_token: String,
    pub server_public_key: String,
}

#[derive(Clone, Copy, Debug)]
enum BootstrapScheme {
    Http,
    Https,
    H3,
}

#[derive(Debug, Deserialize)]
struct WireGuardCapabilitiesResponse {
    wireguard: Option<WireGuardCapability>,
}

#[derive(Debug, Deserialize)]
struct WireGuardCapability {
    endpoint: String,
    #[serde(default)]
    server_public_key: String,
    #[serde(default)]
    peer_lease_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct WireGuardProvisionResponse {
    #[serde(default)]
    server_wg_public_key: String,
    #[allow(dead_code)]
    #[serde(default)]
    peer_ip: String,
    #[allow(dead_code)]
    #[serde(default)]
    lease_expires_at: u64,
}

#[derive(Debug)]
struct WireGuardBootstrapInfo {
    endpoint: String,
    server_public_key: String,
    #[allow(dead_code)]
    peer_lease_seconds: u64,
    #[allow(dead_code)]
    lease_expires_at: u64,
}

pub async fn establish_naive_tcp_session(config: &ClientConfig) -> anyhow::Result<TcpStream> {
    if config.client.server_public_address.trim().is_empty() {
        anyhow::bail!("server_public_address is required for NaiveTCP connection");
    }

    let hooks = CallbackPlatformHooks::from_config(config);
    let dial_address = if config.client.server_resolved_address.trim().is_empty() {
        config.client.server_public_address.as_str()
    } else {
        config.client.server_resolved_address.as_str()
    };
    let server_addr = resolve_server_address(dial_address, None, &hooks).await?;
    let socket = match server_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.bind(local_wildcard_bind_addr_for(server_addr))?;
    #[cfg(unix)]
    if hooks.has_protect() {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        debug!("protecting NaiveTCP socket fd={}", fd);
        if !hooks.protect_fd(fd) {
            warn!("failed to protect NaiveTCP socket fd={}", fd);
            anyhow::bail!("failed to protect NaiveTCP socket from VPN capture");
        }
        debug!("successfully protected NaiveTCP socket fd={}", fd);
    }
    #[cfg(not(unix))]
    if hooks.has_protect() {
        debug!("socket protect callback configured but platform is not Unix");
    }
    let stream = socket.connect(server_addr).await?;
    authenticate_naive_tcp_stream(config, stream).await
}

pub async fn establish_naive_tcp_session_with_bind(
    config: &ClientConfig,
    bind_address: &str,
) -> anyhow::Result<TcpStream> {
    if config.client.server_public_address.trim().is_empty() {
        anyhow::bail!("server_public_address is required for NaiveTCP connection");
    }

    let bind_ip = parse_bind_ip(bind_address)?;
    let hooks = CallbackPlatformHooks::from_config(config);
    let dial_address = if config.client.server_resolved_address.trim().is_empty() {
        config.client.server_public_address.as_str()
    } else {
        config.client.server_resolved_address.as_str()
    };
    let server_address = resolve_server_address(dial_address, Some(bind_ip), &hooks).await?;
    let socket = match bind_ip {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.bind(SocketAddr::new(bind_ip, 0))?;
    #[cfg(unix)]
    prepare_bound_socket_for_connect(
        &hooks,
        socket.as_raw_fd(),
        bind_address,
        "NaiveTCP",
    )?;
    #[cfg(not(unix))]
    if hooks.has_protect() || hooks.has_network_bind() {
        debug!("socket protect callback configured but platform is not Unix");
    }
    let stream = socket.connect(server_address).await?;
    authenticate_naive_tcp_stream(config, stream).await
}

pub async fn authenticate_naive_tcp_stream(
    config: &ClientConfig,
    stream: TcpStream,
) -> anyhow::Result<TcpStream> {
    let keypair = load_or_create_device_keypair(
        &expand_home_path(&config.client.private_key_path),
        &expand_home_path(&config.client.public_key_path),
    )?;

    perform_auth_handshake(stream, &keypair, &config.client.invite_token, &config.client.device_name).await
}

pub async fn establish_naive_tcp_sessions(
    config: &ClientConfig,
    count: usize,
) -> anyhow::Result<Vec<TcpStream>> {
    let target = count.max(1);
    let mut streams = Vec::with_capacity(target);
    for _ in 0..target {
        streams.push(establish_naive_tcp_session(config).await?);
    }
    Ok(streams)
}

async fn establish_websocket_session(
    config: &ClientConfig,
) -> anyhow::Result<WebSocketTlsTransport> {
    if config.client.server_public_address.trim().is_empty() {
        anyhow::bail!("server_public_address is required for websocket connection");
    }

    let hooks = CallbackPlatformHooks::from_config(config);
    let keypair = load_or_create_device_keypair(
        &expand_home_path(&config.client.private_key_path),
        &expand_home_path(&config.client.public_key_path),
    )?;

    let address = &config.client.server_public_address;
    let websocket_address = if config.client.server_websocket_address.trim().is_empty() {
        address
    } else {
        &config.client.server_websocket_address
    };
    let websocket_url =
        if websocket_address.starts_with("ws://") || websocket_address.starts_with("wss://") {
            websocket_address.clone()
        } else {
            format!("wss://{websocket_address}")
        };

    let request = websocket_url.as_str().into_client_request()?;
    let uri = request.uri().clone();
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("websocket URL is missing host: {websocket_url}"))?
        .to_owned();
    let scheme = uri.scheme_str().unwrap_or("wss").to_owned();
    let default_port = if scheme.eq_ignore_ascii_case("wss") {
        443
    } else {
        80
    };
    let port = uri.port_u16().unwrap_or(default_port);
    let endpoint = format!("{scheme}://{host}:{port}");
    let dial_address = if config.client.server_resolved_address.trim().is_empty() {
        format!("{host}:{port}")
    } else {
        config.client.server_resolved_address.clone()
    };

    let server_addr = resolve_server_address(&dial_address, None, &hooks).await?;
    let socket = match server_addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.bind(local_wildcard_bind_addr_for(server_addr))?;
    #[cfg(unix)]
    if hooks.has_protect() {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        debug!(
            "protecting WebSocket socket fd={} target={}://{}:{}",
            fd, scheme, host, port
        );
        if !hooks.protect_fd(fd) {
            warn!("FAILED to protect WebSocket socket fd={}", fd);
            anyhow::bail!("failed to protect WebSocket socket from VPN capture");
        }
        debug!("successfully protected WebSocket socket fd={}", fd);
    }
    #[cfg(not(unix))]
    if hooks.has_protect() {
        debug!("socket protect callback configured but platform is not Unix");
    }

    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let connector = resolve_wss_tls_connector(&scheme, &host, port, config, dial_override, &hooks)
        .await
        .with_context(|| {
            format!("failed to resolve WSS TLS connector for {scheme}://{host}:{port}")
        })?;

    let first_stream = socket
        .connect(server_addr)
        .await
        .with_context(|| format!("failed to connect websocket TCP socket to {server_addr}"))?;
    let ws_attempt = client_async_tls_with_config(request, first_stream, None, connector).await;
    let (ws_stream, _response) = match ws_attempt {
        Ok(result) => result,
        Err(err) if scheme.eq_ignore_ascii_case("wss") && should_retry_tls_rotation(config) => {
            let refreshed = refresh_tls_fingerprint_after_rotation(
                host.as_str(),
                port,
                config,
                dial_override,
                "WSS",
                &hooks,
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing refreshed fingerprint for rotated WSS cert"))?;
            let retry_stream = connect_websocket_tcp_socket(
                server_addr,
                None,
                &hooks,
            )
            .await
            .with_context(|| {
                format!("failed to reconnect websocket TCP socket to {server_addr}")
            })?;
            let retry_request = websocket_url.as_str().into_client_request()?;
            client_async_tls_with_config(
                retry_request,
                retry_stream,
                None,
                Some(Connector::Rustls(cert_proof::make_pinned_tls_config(
                    &refreshed,
                ))),
            )
            .await
            .with_context(|| format!("websocket TLS/upgrade retry failed for {endpoint}: {err}"))?
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("websocket TLS/upgrade failed for {endpoint}"));
        }
    };

    let mut transport = WebSocketTlsTransport::from_client_stream(ws_stream);
    perform_websocket_auth_handshake(&mut transport, &keypair, &config.client.invite_token, &config.client.device_name)
        .await
        .with_context(|| format!("websocket auth handshake failed for {host}:{port}"))?;
    Ok(transport)
}

async fn establish_websocket_session_with_bind(
    config: &ClientConfig,
    bind_address: &str,
) -> anyhow::Result<WebSocketTlsTransport> {
    if config.client.server_public_address.trim().is_empty() {
        anyhow::bail!("server_public_address is required for websocket connection");
    }

    let bind_ip = parse_bind_ip(bind_address)?;
    let hooks = CallbackPlatformHooks::from_config(config);
    let keypair = load_or_create_device_keypair(
        &expand_home_path(&config.client.private_key_path),
        &expand_home_path(&config.client.public_key_path),
    )?;

    let address = &config.client.server_public_address;
    let websocket_address = if config.client.server_websocket_address.trim().is_empty() {
        address
    } else {
        &config.client.server_websocket_address
    };
    let websocket_url =
        if websocket_address.starts_with("ws://") || websocket_address.starts_with("wss://") {
            websocket_address.clone()
        } else {
            format!("wss://{websocket_address}")
        };

    let request = websocket_url.as_str().into_client_request()?;
    let uri = request.uri().clone();
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("websocket URL is missing host: {websocket_url}"))?
        .to_owned();
    let scheme = uri.scheme_str().unwrap_or("wss").to_owned();
    let default_port = if scheme.eq_ignore_ascii_case("wss") {
        443
    } else {
        80
    };
    let port = uri.port_u16().unwrap_or(default_port);
    let endpoint = format!("{scheme}://{host}:{port}");
    let dial_address = if config.client.server_resolved_address.trim().is_empty() {
        format!("{host}:{port}")
    } else {
        config.client.server_resolved_address.clone()
    };

    let server_addr = resolve_server_address(&dial_address, Some(bind_ip), &hooks).await?;
    let socket = match bind_ip {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    socket.bind(SocketAddr::new(bind_ip, 0))?;
    #[cfg(unix)]
    prepare_bound_socket_for_connect(
        &hooks,
        socket.as_raw_fd(),
        bind_address,
        "WebSocket",
    )?;
    #[cfg(not(unix))]
    if hooks.has_protect() || hooks.has_network_bind() {
        debug!("socket protect callback configured but platform is not Unix");
    }

    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let connector = resolve_wss_tls_connector(&scheme, &host, port, config, dial_override, &hooks)
        .await
        .with_context(|| {
            format!("failed to resolve WSS TLS connector for {scheme}://{host}:{port}")
        })?;

    let stream = socket.connect(server_addr).await.with_context(|| {
        format!("failed to connect websocket TCP socket to {server_addr} from bind {bind_ip}")
    })?;
    let ws_attempt = client_async_tls_with_config(request, stream, None, connector).await;
    let (ws_stream, _response) = match ws_attempt {
        Ok(result) => result,
        Err(err) if scheme.eq_ignore_ascii_case("wss") && should_retry_tls_rotation(config) => {
            let refreshed = refresh_tls_fingerprint_after_rotation(
                host.as_str(),
                port,
                config,
                dial_override,
                "WSS",
                &hooks,
            )
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing refreshed fingerprint for rotated WSS cert"))?;
            let retry_stream = connect_websocket_tcp_socket(
                server_addr,
                Some(bind_ip),
                &hooks,
            )
            .await
            .with_context(|| {
                format!(
                    "failed to reconnect websocket TCP socket to {server_addr} from bind {bind_ip}"
                )
            })?;
            let retry_request = websocket_url.as_str().into_client_request()?;
            client_async_tls_with_config(
                retry_request,
                retry_stream,
                None,
                Some(Connector::Rustls(cert_proof::make_pinned_tls_config(
                    &refreshed,
                ))),
            )
            .await
            .with_context(|| {
                format!(
                    "websocket TLS/upgrade retry failed for {endpoint} from bind {bind_ip}: {err}"
                )
            })?
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!("websocket TLS/upgrade failed for {endpoint} from bind {bind_ip}")
            });
        }
    };

    let mut transport = WebSocketTlsTransport::from_client_stream(ws_stream);
    perform_websocket_auth_handshake(&mut transport, &keypair, &config.client.invite_token, &config.client.device_name)
        .await
        .with_context(|| {
            format!("websocket auth handshake failed for {host}:{port} from bind {bind_ip}")
        })?;
    Ok(transport)
}

/// Establish a QUIC (HTTP/3) transport session with the bonded server.
///
/// The server address is resolved from `config.client.server_websocket_address`
/// or `config.client.server_public_address`.  TLS is pinned using the same
/// cert-proof mechanism as WSS: if `tls_cert_fingerprint` is already stored it
/// is used directly; otherwise `fetch_and_verify_cert_proof` is called.
async fn establish_quic_session(config: &ClientConfig) -> anyhow::Result<QuicTransport> {
    let hooks = CallbackPlatformHooks::from_config(config);
    let address = &config.client.server_public_address;
    let ws_addr = &config.client.server_websocket_address;
    let quic_address = if ws_addr.trim().is_empty() {
        address
    } else {
        ws_addr
    };

    // Strip any URL scheme prefix — QUIC connects directly to host:port.
    let quic_host_port = quic_address
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_start_matches("h3://");

    // Split host and port.
    let (host, port) = if let Some(pos) = quic_host_port.rfind(':') {
        let port_str = &quic_host_port[pos + 1..];
        if let Ok(port) = port_str.parse::<u16>() {
            (&quic_host_port[..pos], port)
        } else {
            (quic_host_port, 443u16)
        }
    } else {
        (quic_host_port, 443u16)
    };

    // Build rustls ClientConfig with cert pinning.
    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let rustls_config = if !config.client.tls_cert_fingerprint.is_empty() {
        (*cert_proof::make_pinned_tls_config(&config.client.tls_cert_fingerprint)).clone()
    } else if !config.client.server_public_key.is_empty() {
        let fingerprint = cert_proof::fetch_and_verify_cert_proof(
            host,
            port,
            &config.client.server_public_key,
            &hooks,
            dial_override,
        )
        .await
        .map_err(|e| anyhow::anyhow!("QUIC cert-proof bootstrap failed for {host}:{port}: {e}"))?;
        info!(fingerprint = %fingerprint, "QUIC cert-proof verified");
        (*cert_proof::make_pinned_tls_config(&fingerprint)).clone()
    } else {
        anyhow::bail!(
            "QUIC transport requires tls_cert_fingerprint or server_public_key in client config"
        );
    };

    let (_endpoint, connection) = match connect_quic_client(
        host,
        port,
        rustls_config.clone(),
        b"bonded-quic",
        &hooks,
        dial_override,
    )
    .await
    {
        Ok(result) => result,
        Err(err) if should_retry_tls_rotation(config) => {
            let refreshed =
                refresh_tls_fingerprint_after_rotation(host, port, config, dial_override, "QUIC", &hooks)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing refreshed fingerprint for rotated QUIC cert")
                    })?;
            connect_quic_client(
                host,
                port,
                (*cert_proof::make_pinned_tls_config(&refreshed)).clone(),
                b"bonded-quic",
                &hooks,
                dial_override,
            )
            .await
            .with_context(|| {
                format!("QUIC reconnect after cert rotation failed for {host}:{port}: {err}")
            })?
        }
        Err(err) => return Err(err),
    };

    let mut transport = QuicTransport::from_client_connection(connection).await?;

    // Perform the same challenge-response auth handshake as over WSS.
    let keypair = load_or_create_device_keypair(
        &expand_home_path(&config.client.private_key_path),
        &expand_home_path(&config.client.public_key_path),
    )?;
    perform_quic_auth_handshake(&mut transport, &keypair, &config.client.invite_token, &config.client.device_name).await?;
    Ok(transport)
}

async fn establish_quic_session_with_bind(
    config: &ClientConfig,
    bind_address: &str,
) -> anyhow::Result<QuicTransport> {
    let bind_ip = parse_bind_ip(bind_address)?;
    let hooks = CallbackPlatformHooks::from_config(config);
    let address = &config.client.server_public_address;
    let ws_addr = &config.client.server_websocket_address;
    let quic_address = if ws_addr.trim().is_empty() {
        address
    } else {
        ws_addr
    };

    let quic_host_port = quic_address
        .trim_start_matches("wss://")
        .trim_start_matches("ws://")
        .trim_start_matches("h3://");

    let (host, port) = if let Some(pos) = quic_host_port.rfind(':') {
        let port_str = &quic_host_port[pos + 1..];
        if let Ok(port) = port_str.parse::<u16>() {
            (&quic_host_port[..pos], port)
        } else {
            (quic_host_port, 443u16)
        }
    } else {
        (quic_host_port, 443u16)
    };

    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let rustls_config = if !config.client.tls_cert_fingerprint.is_empty() {
        (*cert_proof::make_pinned_tls_config(&config.client.tls_cert_fingerprint)).clone()
    } else if !config.client.server_public_key.is_empty() {
        let fingerprint = cert_proof::fetch_and_verify_cert_proof(
            host,
            port,
            &config.client.server_public_key,
            &hooks,
            dial_override,
        )
        .await
        .map_err(|e| anyhow::anyhow!("QUIC cert-proof bootstrap failed for {host}:{port}: {e}"))?;
        info!(fingerprint = %fingerprint, bind_ip = %bind_ip, "QUIC cert-proof verified for bind-aware session");
        (*cert_proof::make_pinned_tls_config(&fingerprint)).clone()
    } else {
        anyhow::bail!(
            "QUIC transport requires tls_cert_fingerprint or server_public_key in client config"
        );
    };

    let (_endpoint, connection) = match connect_quic_client_with_bind(
        host,
        port,
        rustls_config.clone(),
        b"bonded-quic",
        &hooks,
        Some(bind_ip),
        dial_override,
    )
    .await
    {
        Ok(result) => result,
        Err(err) if should_retry_tls_rotation(config) => {
            let refreshed =
                refresh_tls_fingerprint_after_rotation(host, port, config, dial_override, "QUIC", &hooks)
                    .await?
                    .ok_or_else(|| {
                        anyhow::anyhow!("missing refreshed fingerprint for rotated QUIC cert")
                    })?;
            connect_quic_client_with_bind(
                host,
                port,
                (*cert_proof::make_pinned_tls_config(&refreshed)).clone(),
                b"bonded-quic",
                &hooks,
                Some(bind_ip),
                dial_override,
            )
            .await
            .with_context(|| {
                format!(
                    "QUIC reconnect after cert rotation failed for {host}:{port} from bind {bind_ip}: {err}"
                )
            })?
        }
        Err(err) => return Err(err),
    };

    let mut transport = QuicTransport::from_client_connection(connection).await?;
    let keypair = load_or_create_device_keypair(
        &expand_home_path(&config.client.private_key_path),
        &expand_home_path(&config.client.public_key_path),
    )?;
    perform_quic_auth_handshake(&mut transport, &keypair, &config.client.invite_token, &config.client.device_name).await?;
    Ok(transport)
}

/// Build the auth ClientHello JSON shared by all three handshake
/// paths (QUIC, NaiveTCP, WSS): the device public key, the invite
/// token, and the device model (4.119 slice 2) — the Android device
/// name (`Settings.Global.DEVICE_NAME`, `Build.MODEL` fallback) on
/// the session path, the configured `device_name` (`"linux-cli"` by
/// default) on the CLI path. The server (slice 1) parses
/// `device_model` with `#[serde(default)]`, so an old server that
/// does not know the field ignores it and still authenticates.
fn client_hello_json(
    keypair: &DeviceKeypair,
    invite_token: &str,
    device_model: &str,
) -> serde_json::Value {
    json!({
        "public_key_b64": keypair.public_key_b64,
        "invite_token": invite_token,
        "device_model": device_model,
    })
}

/// Perform the challenge-response auth handshake over a QUIC transport.
async fn perform_quic_auth_handshake(
    transport: &mut QuicTransport,
    keypair: &DeviceKeypair,
    invite_token: &str,
    device_model: &str,
) -> anyhow::Result<()> {
    // Send hello — byte-for-byte the same schema as the WebSocket path
    // ({public_key_b64, invite_token, device_model}); the server's
    // ClientHello parser requires public_key_b64. (This fn previously
    // sent {type, public_key}, which the real server rejected as
    // invalid hello JSON on every QUIC attempt; the integration-test
    // mock had codified the wrong schema, which is why the divergence
    // survived.)
    let hello = client_hello_json(keypair, invite_token, device_model);
    transport.send_text(&hello.to_string()).await?;

    // Receive challenge (an auth result with a status field means the
    // hello was rejected instead).
    let challenge_line = transport.recv_text().await?;
    let challenge_value: serde_json::Value = serde_json::from_str(challenge_line.trim_end())
        .map_err(|e| anyhow::anyhow!("server sent invalid JSON: {e}"))?;
    if let Some(status) = challenge_value.get("status").and_then(|v| v.as_str()) {
        anyhow::bail!("server rejected QUIC authentication: status={status}");
    }
    let challenge: ServerChallenge = serde_json::from_value(challenge_value).map_err(|e| {
        anyhow::anyhow!("server sent unexpected JSON (expected challenge_b64): {e}")
    })?;

    // Sign and respond (same proof schema as the WebSocket path).
    let signature_b64 = sign_auth_challenge(keypair, &challenge.challenge_b64)?;
    let response = json!({
        "signature_b64": signature_b64,
    });
    transport.send_text(&response.to_string()).await?;

    // Receive result.
    let result_line = transport.recv_text().await?;
    let result: serde_json::Value = serde_json::from_str(result_line.trim())?;
    if result.get("status").and_then(|v| v.as_str()) != Some("ok") {
        anyhow::bail!(
            "QUIC auth failed: {}",
            result
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error")
        );
    }
    Ok(())
}

/// Establish a WireGuard UDP transport session.
///
/// Generates a fresh client-side WireGuard keypair, resolves the server's WG
/// public key from config, and connects.  The session handshake is driven
/// lazily on the first `send()` call.
///
/// Config requirements:
/// - `server_public_address` or `server_websocket_address` — host:port for UDP
/// - `wireguard_server_public_key` — the server's X25519 public key (base64)
async fn establish_wireguard_session(config: &ClientConfig) -> anyhow::Result<WireGuardTransport> {
    use bonded_core::transport::WireGuardKeypair;

    let hooks = CallbackPlatformHooks::from_config(config);
    let private_key_path = expand_home_path(&config.client.private_key_path);
    let public_key_path = expand_home_path(&config.client.public_key_path);
    let device_keypair = load_or_create_device_keypair(&private_key_path, &public_key_path)?;
    let local_keypair = WireGuardKeypair::generate();
    let bootstrap = bootstrap_wireguard_peer(
        config,
        &device_keypair.public_key_b64,
        &local_keypair.public_key_b64(),
    )
    .await?;
    let peer_public_key = decode_wireguard_public_key(&bootstrap.server_public_key)?;

    let server_addr: std::net::SocketAddr =
        resolve_wireguard_endpoint(config, &bootstrap.endpoint, None)
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to resolve WireGuard server {}: {e}",
                    bootstrap.endpoint
                )
            })?;

    // The WireGuard transport takes its protect callback in the core
    // shape (core cannot depend on the client trait): bridge the
    // hooks' protect through it, so the FFI-installed callback still
    // runs behind the trait. `None` exactly when no callback is
    // configured, as before.
    #[cfg(unix)]
    let wg_protect = hooks.as_socket_protect_fn();
    let transport = WireGuardTransport::new(
        local_keypair,
        peer_public_key,
        "[::]:0", // bind to any local UDP port
        server_addr,
        rand::random::<u32>(),
        #[cfg(unix)]
        wg_protect.as_ref(),
    )
    .await?;
    Ok(transport)
}

async fn establish_wireguard_session_with_bind(
    config: &ClientConfig,
    bind_address: &str,
) -> anyhow::Result<WireGuardTransport> {
    use bonded_core::transport::WireGuardKeypair;

    let bind_ip = parse_bind_ip(bind_address)?;
    let hooks = CallbackPlatformHooks::from_config(config);
    let private_key_path = expand_home_path(&config.client.private_key_path);
    let public_key_path = expand_home_path(&config.client.public_key_path);
    let device_keypair = load_or_create_device_keypair(&private_key_path, &public_key_path)?;
    let local_keypair = WireGuardKeypair::generate();
    let bootstrap = bootstrap_wireguard_peer(
        config,
        &device_keypair.public_key_b64,
        &local_keypair.public_key_b64(),
    )
    .await?;
    let peer_public_key = decode_wireguard_public_key(&bootstrap.server_public_key)?;
    let server_addr =
        resolve_wireguard_endpoint(config, &bootstrap.endpoint, Some(bind_ip)).await?;
    let bind_addr = SocketAddr::new(bind_ip, 0).to_string();

    // See establish_wireguard_session: the core-side protect callback
    // is bridged through the hooks (None when unconfigured, as before).
    #[cfg(unix)]
    let wg_protect = hooks.as_socket_protect_fn();
    let transport = WireGuardTransport::new(
        local_keypair,
        peer_public_key,
        &bind_addr,
        server_addr,
        rand::random::<u32>(),
        #[cfg(unix)]
        wg_protect.as_ref(),
    )
    .await?;
    Ok(transport)
}

async fn bootstrap_wireguard_peer(
    config: &ClientConfig,
    device_public_key_b64: &str,
    wireguard_public_key_b64: &str,
) -> anyhow::Result<WireGuardBootstrapInfo> {
    let bootstrap_address = config.client.server_public_address.trim();
    if bootstrap_address.is_empty() {
        anyhow::bail!("server_public_address is required for WireGuard bootstrap");
    }

    let mut errors = Vec::new();
    for scheme in bootstrap_scheme_candidates(config) {
        let capabilities_raw = match request_bootstrap_json(
            config,
            scheme,
            bootstrap_address,
            "GET",
            "/v1/bootstrap/capabilities",
            None,
        )
        .await
        {
            Ok(body) => body,
            Err(err) => {
                errors.push(format!(
                    "scheme={scheme:?}: capabilities request failed: {err:#}"
                ));
                continue;
            }
        };

        let capabilities: WireGuardCapabilitiesResponse =
            serde_json::from_str(&capabilities_raw)
                .map_err(|e| anyhow::anyhow!("invalid WireGuard capabilities JSON: {e}"))?;
        let Some(wireguard) = capabilities.wireguard else {
            errors.push(format!(
                "scheme={scheme:?}: server did not advertise wireguard transport"
            ));
            continue;
        };

        let request_body = json!({
            "device_public_key": device_public_key_b64,
            "wg_public_key": wireguard_public_key_b64,
        })
        .to_string();
        let provision_raw = match request_bootstrap_json(
            config,
            scheme,
            bootstrap_address,
            "POST",
            "/v1/bootstrap/wireguard/peer",
            Some(&request_body),
        )
        .await
        {
            Ok(body) => body,
            Err(err) => {
                errors.push(format!(
                    "scheme={scheme:?}: peer provisioning failed: {err:#}"
                ));
                continue;
            }
        };

        let provision: WireGuardProvisionResponse = serde_json::from_str(&provision_raw)
            .map_err(|e| anyhow::anyhow!("invalid WireGuard provision JSON: {e}"))?;
        let server_public_key = if !provision.server_wg_public_key.is_empty() {
            provision.server_wg_public_key
        } else if !wireguard.server_public_key.is_empty() {
            wireguard.server_public_key
        } else {
            config.client.wireguard_server_public_key.clone()
        };

        if server_public_key.is_empty() {
            errors.push(format!(
                "scheme={scheme:?}: server did not provide a WireGuard public key"
            ));
            continue;
        }

        return Ok(WireGuardBootstrapInfo {
            endpoint: wireguard.endpoint,
            server_public_key,
            peer_lease_seconds: wireguard.peer_lease_seconds,
            lease_expires_at: provision.lease_expires_at,
        });
    }

    anyhow::bail!(
        "failed to bootstrap WireGuard transport via {}: {}",
        bootstrap_address,
        errors.join(" | ")
    )
}

pub(crate) fn bootstrap_scheme_candidates(config: &ClientConfig) -> Vec<BootstrapScheme> {
    let websocket_address = config
        .client
        .server_websocket_address
        .trim()
        .to_ascii_lowercase();
    if websocket_address.starts_with("ws://") {
        vec![BootstrapScheme::Http, BootstrapScheme::Https]
    } else if websocket_address.starts_with("wss://") {
        vec![
            BootstrapScheme::H3,
            BootstrapScheme::Https,
            BootstrapScheme::Http,
        ]
    } else {
        vec![
            BootstrapScheme::H3,
            BootstrapScheme::Https,
            BootstrapScheme::Http,
        ]
    }
}

pub(crate) async fn request_bootstrap_json(
    config: &ClientConfig,
    scheme: BootstrapScheme,
    address: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<String> {
    let (host, port) = split_host_port(address)?;
    match scheme {
        BootstrapScheme::H3 => {
            request_bootstrap_json_h3(config, &host, port, method, path, body).await
        }
        BootstrapScheme::Http => {
            request_bootstrap_json_http(config, &host, port, method, path, body).await
        }
        BootstrapScheme::Https => {
            request_bootstrap_json_https(config, &host, port, method, path, body).await
        }
    }
}

async fn request_bootstrap_json_h3(
    config: &ClientConfig,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<String> {
    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let hooks = CallbackPlatformHooks::from_config(config);
    let (rustls_config, require_cert_proof) = if !config.client.tls_cert_fingerprint.is_empty() {
        (
            (*cert_proof::make_pinned_tls_config(&config.client.tls_cert_fingerprint)).clone(),
            false,
        )
    } else if !config.client.server_public_key.is_empty() {
        (
            (*cert_proof::make_insecure_capture_tls_config(Arc::new(std::sync::Mutex::new(None))))
                .clone(),
            true,
        )
    } else {
        anyhow::bail!("HTTP/3 bootstrap requires tls_cert_fingerprint or server_public_key");
    };

    info!(host = %host, port, method, path, "HTTP/3 bootstrap request");

    let (_endpoint, connection) = match connect_quic_client(
        host,
        port,
        rustls_config,
        b"h3",
        &hooks,
        dial_override,
    )
    .await
    {
        Ok(result) => result,
        Err(err) if should_retry_tls_rotation(config) => {
            let refreshed = refresh_tls_fingerprint_after_rotation(
                host,
                port,
                config,
                dial_override,
                "HTTP/3 bootstrap",
                &hooks,
            )
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("missing refreshed fingerprint for rotated HTTP/3 cert")
            })?;
            connect_quic_client(
                host,
                port,
                (*cert_proof::make_pinned_tls_config(&refreshed)).clone(),
                b"h3",
                &hooks,
                dial_override,
            )
            .await
            .with_context(|| {
                format!("HTTP/3 reconnect after cert rotation failed for {host}:{port}: {err}")
            })?
        }
        Err(err) => {
            warn!(host = %host, port, method, path, error = %err, "HTTP/3 bootstrap connect failed");
            return Err(err);
        }
    };

    let presented_cert = if require_cert_proof {
        Some(extract_quic_peer_certificate(&connection)?)
    } else {
        None
    };

    let h3_conn = h3_quinn::Connection::new(connection);
    let (mut driver, mut send_request) = client::new(h3_conn)
        .await
        .map_err(|e| anyhow::anyhow!("failed to open HTTP/3 bootstrap connection: {e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ = poll_fn(|cx| driver.poll_close(cx)).await;
    });

    if let Some(cert) = presented_cert {
        let cert_proof_body = send_h3_json_request(
            &mut send_request,
            host,
            "GET",
            "/v1/bootstrap/cert-proof",
            None,
        )
        .await
        .map_err(|err| {
            warn!(host = %host, port, error = %err, "HTTP/3 cert-proof request failed");
            err
        })?;
        cert_proof::verify_cert_proof_response(
            cert.as_ref(),
            &config.client.server_public_key,
            &cert_proof_body,
        )?;
    }

    let result = send_h3_json_request(&mut send_request, host, method, path, body).await;
    driver_task.abort();
    match &result {
        Ok(_) => info!(host = %host, port, method, path, "HTTP/3 bootstrap request succeeded"),
        Err(err) => warn!(host = %host, port, method, path, error = %err, "HTTP/3 bootstrap request failed"),
    }
    result
}

async fn request_bootstrap_json_http(
    config: &ClientConfig,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<String> {
    let hooks = CallbackPlatformHooks::from_config(config);
    let mut stream = connect_bootstrap_tcp(host, port, &hooks).await?;
    let request = build_http_request(method, host, path, body);
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    extract_http_json_body(&raw)
}

async fn request_bootstrap_json_https(
    config: &ClientConfig,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<String> {
    let dial_override = (!config.client.server_resolved_address.trim().is_empty())
        .then_some(config.client.server_resolved_address.as_str());
    let hooks = CallbackPlatformHooks::from_config(config);
    let tls_config = if !config.client.tls_cert_fingerprint.is_empty() {
        cert_proof::make_pinned_tls_config(&config.client.tls_cert_fingerprint)
    } else if !config.client.server_public_key.is_empty() {
        let fingerprint = cert_proof::fetch_and_verify_cert_proof(
            host,
            port,
            &config.client.server_public_key,
            &hooks,
            dial_override,
        )
        .await?;
        cert_proof::make_pinned_tls_config(&fingerprint)
    } else {
        anyhow::bail!(
            "HTTPS WireGuard bootstrap requires tls_cert_fingerprint or server_public_key"
        );
    };

    let tcp = connect_bootstrap_tcp(host, port, &hooks).await?;
    let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_owned())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name: {host}"))?
    };
    let connector = TlsConnector::from(tls_config);
    let mut tls = match connector.connect(server_name.clone(), tcp).await {
        Ok(tls) => tls,
        Err(err) if should_retry_tls_rotation(config) => {
            let refreshed = refresh_tls_fingerprint_after_rotation(
                host,
                port,
                config,
                dial_override,
                "HTTPS bootstrap",
                &hooks,
            )
            .await?
            .ok_or_else(|| {
                anyhow::anyhow!("missing refreshed fingerprint for rotated HTTPS cert")
            })?;
            let retry_tcp =
                connect_bootstrap_tcp(host, port, &hooks).await?;
            let retry_connector =
                TlsConnector::from(cert_proof::make_pinned_tls_config(&refreshed));
            retry_connector
                .connect(server_name, retry_tcp)
                .await
                .with_context(|| format!("HTTPS bootstrap reconnect after cert rotation failed for {host}:{port}: {err}"))?
        }
        Err(err) => return Err(err.into()),
    };

    let request = build_http_request(method, host, path, body);
    tls.write_all(request.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await?;
    extract_http_json_body(&raw)
}

async fn connect_bootstrap_tcp(
    host: &str,
    port: u16,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<TcpStream> {
    let target = format!("{host}:{port}");
    let address = hooks
        .resolve_host(&target)
        .await
        .map_err(|e| anyhow::anyhow!("failed to resolve {target}: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addresses resolved for {target}"))?;
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    #[cfg(unix)]
    if hooks.has_protect() {
        use std::os::unix::io::AsRawFd;
        let fd = socket.as_raw_fd();
        if !hooks.protect_fd(fd) {
            anyhow::bail!("failed to protect bootstrap socket from VPN capture (fd={fd})");
        }
    }
    Ok(socket.connect(address).await?)
}

#[cfg(unix)]
fn prepare_bound_socket_for_connect(
    hooks: &dyn PlatformHooks,
    fd: i32,
    bind_address: &str,
    transport_name: &str,
) -> anyhow::Result<()> {
    // Bench instrumentation (quic-probe-diag): log, at INFO so it
    // reaches logcat, whether each dial's prepare step actually has
    // the callbacks — the WAN-session dials never logged a bind call.
    info!(
        "prepare {} socket fd={} bind_address={} network_bind={} protect={}",
        transport_name,
        fd,
        bind_address,
        hooks.has_network_bind(),
        hooks.has_protect()
    );
    if hooks.has_network_bind() {
        debug!(
            "binding {} socket fd={} to Android network for bind_address={}",
            transport_name, fd, bind_address
        );
        if !hooks.bind_to_network(fd, bind_address) {
            anyhow::bail!(
                "failed to bind {transport_name} socket to Android network for bind address {bind_address} (fd={fd})"
            );
        }
    }

    if hooks.has_protect() {
        debug!(
            "protecting {} socket fd={} bind_address={}",
            transport_name, fd, bind_address
        );
        if !hooks.protect_fd(fd) {
            anyhow::bail!(
                "failed to protect {transport_name} socket from VPN capture for bind address {bind_address} (fd={fd})"
            );
        }
    }

    Ok(())
}

async fn connect_websocket_tcp_socket(
    server_addr: SocketAddr,
    bind_ip: Option<IpAddr>,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<TcpStream> {
    let socket = match bind_ip.unwrap_or_else(|| server_addr.ip()) {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    match bind_ip {
        Some(ip) => socket.bind(SocketAddr::new(ip, 0))?,
        None => socket.bind(local_wildcard_bind_addr_for(server_addr))?,
    }
    #[cfg(unix)]
    if let Some(ip) = bind_ip {
        prepare_bound_socket_for_connect(
            hooks,
            socket.as_raw_fd(),
            &ip.to_string(),
            "WebSocket",
        )?;
    } else if hooks.has_protect() {
        let fd = socket.as_raw_fd();
        if !hooks.protect_fd(fd) {
            anyhow::bail!("failed to protect websocket socket from VPN capture (fd={fd})");
        }
    }

    Ok(socket.connect(server_addr).await?)
}

fn local_wildcard_udp_bind_addr_for(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

/// Create the QUIC endpoint socket for a session dial.
///
/// Bench experiments 2026-10-27/28 (branch quic-fix, OnePlus One
/// through the home router's NAT hairpin) tried every permutation of
/// {local-address bind, wildcard bind} x {bindSocket, no bindSocket}
/// with protect always applied: ALL of them stall identically when
/// the app's own VPN TUN is up, while the same production recipe
/// connects in TUN-transition windows and whenever the reply source
/// matches the dialed address (on-link, cellular, external). The
/// socket recipe is therefore NOT the discriminator for the QUIC
/// field failure — the dialed-vs-actual reply-source mismatch
/// (hairpin DNAT without SNAT) interacting with the active TUN is.
/// Full evidence: quic-fix-report-2026-10-27.md in the goal's
/// hidden_files. The production recipe stays: local-address bind +
/// bindSocket to the owning network + protect. (Preserved from the
/// quic-fix branch, 2026-10-28: its `create_quic_session_socket`
/// refactor is identical to this function — same bind, same
/// protect/bindSocket choice — so only the finding is carried
/// forward, not the rename.)
fn bind_quic_udp_socket(
    bind_addr: SocketAddr,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<StdUdpSocket> {
    let socket = StdUdpSocket::bind(bind_addr)?;
    #[cfg(unix)]
    if !bind_addr.ip().is_unspecified() {
        prepare_bound_socket_for_connect(
            hooks,
            socket.as_raw_fd(),
            &bind_addr.ip().to_string(),
            "QUIC",
        )?;
    } else if hooks.has_protect() {
        let fd = socket.as_raw_fd();
        if !hooks.protect_fd(fd) {
            anyhow::bail!("failed to protect QUIC socket from VPN capture (fd={fd})");
        }
    }

    Ok(socket)
}

pub(crate) async fn connect_quic_client(
    host: &str,
    port: u16,
    rustls_config: RustlsClientConfig,
    alpn: &[u8],
    hooks: &dyn PlatformHooks,
    dial_target: Option<&str>,
) -> anyhow::Result<(quinn::Endpoint, quinn::Connection)> {
    connect_quic_client_with_bind(host, port, rustls_config, alpn, hooks, None, dial_target).await
}

async fn resolve_quic_host(
    host: &str,
    port: u16,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<SocketAddr> {
    hooks
        .resolve_host(&format!("{host}:{port}"))
        .await
        .map_err(|e| anyhow::anyhow!("failed to resolve QUIC server {host}:{port}: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("no addresses resolved for {host}:{port}"))
}

pub(crate) async fn connect_quic_client_with_bind(
    host: &str,
    port: u16,
    rustls_config: RustlsClientConfig,
    alpn: &[u8],
    hooks: &dyn PlatformHooks,
    bind_ip: Option<IpAddr>,
    // Pre-resolved dial target (server_resolved_address, "ip:port" or
    // bare IP) when the caller has one. When present it is used
    // directly instead of resolving `host` here: after the VPN TUN
    // comes up, Android routes DNS through the tunnel, so resolving
    // the hostname at dial time deadlocks session establishment (the
    // tunnel cannot forward DNS before the session exists). `host`
    // remains the TLS server name either way.
    dial_target: Option<&str>,
) -> anyhow::Result<(quinn::Endpoint, quinn::Connection)> {
    let quic_client_config = build_quic_client_config(rustls_config, alpn)?;
    let server_addr: SocketAddr = match dial_target {
        Some(target) => match target.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => match target.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, port),
                Err(_) => resolve_quic_host(host, port, hooks).await?,
            },
        },
        None => resolve_quic_host(host, port, hooks).await?,
    };

    // Bench instrumentation (quic-probe-diag): record the exact dial
    // target and bind choice, so a session dial can be compared with
    // the standalone probe's dial (same host, same bind).
    info!(
        "QUIC dial host={} resolved={} bind_ip={:?}",
        host, server_addr, bind_ip
    );
    let mut endpoint = quinn::Endpoint::new(
        Default::default(),
        None,
        bind_quic_udp_socket(
            bind_ip
                .map(|ip| SocketAddr::new(ip, 0))
                .unwrap_or_else(|| local_wildcard_udp_bind_addr_for(server_addr)),
            hooks,
        )?,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|e| anyhow::anyhow!("failed to bind QUIC client endpoint: {e}"))?;
    endpoint.set_default_client_config(quic_client_config);

    debug!(peer = %server_addr, "connecting QUIC endpoint");
    let connection = endpoint
        .connect(server_addr, host)
        .map_err(|e| anyhow::anyhow!("QUIC connect error: {e}"))?
        .await
        .map_err(|e| anyhow::anyhow!("QUIC connection failed: {e}"))?;
    Ok((endpoint, connection))
}

fn should_retry_tls_rotation(config: &ClientConfig) -> bool {
    !config.client.tls_cert_fingerprint.is_empty() && !config.client.server_public_key.is_empty()
}

async fn refresh_tls_fingerprint_after_rotation(
    host: &str,
    port: u16,
    config: &ClientConfig,
    dial_address: Option<&str>,
    transport: &str,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<Option<String>> {
    if !should_retry_tls_rotation(config) {
        return Ok(None);
    }

    warn!(
        host,
        port, transport, "TLS pin failed; retrying cert-proof bootstrap for rotated certificate"
    );
    let fingerprint = cert_proof::fetch_and_verify_cert_proof(
        host,
        port,
        &config.client.server_public_key,
        hooks,
        dial_address,
    )
    .await
    .with_context(|| format!("{transport} cert rotation re-proof failed for {host}:{port}"))?;
    info!(fingerprint = %fingerprint, transport, "cert rotation re-proof succeeded");
    Ok(Some(fingerprint))
}

fn build_quic_client_config(
    mut rustls_config: RustlsClientConfig,
    alpn: &[u8],
) -> anyhow::Result<quinn::ClientConfig> {
    rustls_config.alpn_protocols = vec![alpn.to_vec()];
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(rustls_config)
            .map_err(|e| anyhow::anyhow!("QUIC crypto config error: {e}"))?,
    ));
    let mut transport = quinn::TransportConfig::default();
    // 60 s, not 10: quinn applies this at connection setup and offers
    // no dynamic adjustment, so this is the idle cadence as well as
    // the active one. Matched to the session idle heartbeat (4.72):
    // a 60 s keepalive stays comfortably under the server's 90 s
    // transport reap, and session-level heartbeats (10 s active,
    // 60 s idle) provide the faster liveness detection while active.
    // The max idle timeout must stay above the keepalive (4.72):
    // quinn's default is 30 s, which would kill an idle connection
    // before its first 60 s keepalive. The server sets the same
    // value; the effective timeout is the minimum of the two.
    transport.keep_alive_interval(Some(QUIC_KEEPALIVE_INTERVAL));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(QUIC_MAX_IDLE_TIMEOUT)
            .expect("120 s idle timeout is in range"),
    ));
    client_config.transport_config(Arc::new(transport));
    Ok(client_config)
}

/// Diagnostics: perform a single production-shaped QUIC session dial —
/// the same socket creation, protect / network-bind callbacks, ALPN and
/// transport config as `establish_quic_session` — and report the outcome
/// as a one-line string, WITHOUT running the bonded auth handshake.
/// Backs the in-app TEST_QUIC_PROBE diagnostic, which bisects QUIC
/// establishment failures from inside a live app process (e.g. with a
/// real session's TUN up). The TLS config is the bootstrap capture
/// verifier: identity proof is out of scope for a delivery probe and
/// the on-the-wire flight is identical either way.
pub async fn probe_quic_handshake(
    hooks: &dyn PlatformHooks,
    bind_ip: Option<std::net::IpAddr>,
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> Result<String, String> {
    let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
    let rustls_config = (*cert_proof::make_insecure_capture_tls_config(captured)).clone();
    let start = std::time::Instant::now();
    let dial = connect_quic_client_with_bind(
        host,
        port,
        rustls_config,
        b"bonded-quic",
        hooks,
        bind_ip,
        None,
    );
    let (endpoint, connection) = match tokio::time::timeout(timeout, dial).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => return Err(format!("dial failed: {e:#}")),
        Err(_) => return Err(format!("TIMEOUT after {}ms", timeout.as_millis())),
    };
    let remote = connection.remote_address();
    let ms = start.elapsed().as_millis();
    // Post-handshake data-plane check: open a bidi stream and push a
    // small payload (the server reads it as the start of an auth hello
    // and simply waits/errors — that is fine for a delivery probe).
    let stream_note = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        connection.open_bi(),
    )
    .await
    {
        Ok(Ok((mut send, _recv))) => match send.write_all(&[0u8; 64]).await {
            Ok(()) => {
                let _ = send.finish();
                "stream=OK".to_string()
            }
            Err(e) => format!("stream-write-err={e}"),
        },
        Ok(Err(e)) => format!("stream-err={e}"),
        Err(_) => "stream-timeout".to_string(),
    };
    connection.close(0u32.into(), b"probe-done");
    endpoint.close(0u32.into(), b"probe-done");
    Ok(format!("CONNECTED remote={remote} in {ms}ms {stream_note}"))
}

pub(crate) fn extract_quic_peer_certificate(
    connection: &quinn::Connection,
) -> anyhow::Result<Vec<u8>> {
    let certs = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| anyhow::anyhow!("QUIC peer identity did not expose a certificate chain"))?;
    certs
        .first()
        .map(|cert| cert.as_ref().to_vec())
        .ok_or_else(|| anyhow::anyhow!("QUIC peer certificate chain was empty"))
}

async fn send_h3_json_request<T>(
    send_request: &mut h3::client::SendRequest<T, RawBytes>,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<String>
where
    T: h3::quic::OpenStreams<RawBytes> + Clone,
{
    let request = Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .header("content-type", "application/json")
        .body(())
        .map_err(|e| anyhow::anyhow!("failed to build HTTP/3 bootstrap request: {e}"))?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| anyhow::anyhow!("failed to send HTTP/3 bootstrap request: {e}"))?;
    if let Some(body) = body {
        stream
            .send_data(RawBytes::copy_from_slice(body.as_bytes()))
            .await
            .map_err(|e| anyhow::anyhow!("failed to send HTTP/3 bootstrap request body: {e}"))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| anyhow::anyhow!("failed to finish HTTP/3 bootstrap request: {e}"))?;

    let response = stream
        .recv_response()
        .await
        .map_err(|e| anyhow::anyhow!("failed to receive HTTP/3 bootstrap response: {e}"))?;
    let status = response.status();
    let mut raw = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| anyhow::anyhow!("failed to read HTTP/3 bootstrap response body: {e}"))?
    {
        raw.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let body = String::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("HTTP/3 bootstrap response contained non-UTF8 bytes"))?;
    if status != http::StatusCode::OK {
        anyhow::bail!("bootstrap request failed: {}; body={}", status, body);
    }
    Ok(body.trim().to_owned())
}

fn build_http_request(method: &str, host: &str, path: &str, body: Option<&str>) -> String {
    match body {
        Some(body) => format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body,
        ),
        None => format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        ),
    }
}

fn extract_http_json_body(raw: &[u8]) -> anyhow::Result<String> {
    let response = std::str::from_utf8(raw)
        .map_err(|_| anyhow::anyhow!("bootstrap response contained non-UTF8 bytes"))?;
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("bootstrap response missing header terminator"))?;
    let status_line = headers
        .lines()
        .next()
        .ok_or_else(|| anyhow::anyhow!("bootstrap response missing status line"))?;
    if !status_line.contains(" 200 ") {
        anyhow::bail!("bootstrap request failed: {status_line}; body={body}");
    }
    Ok(body.trim().to_owned())
}

fn split_host_port(address: &str) -> anyhow::Result<(String, u16)> {
    if let Some(stripped) = address.strip_prefix('[') {
        let end = stripped
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid bracketed address: {address}"))?;
        let host = stripped[..end].to_owned();
        let port = stripped[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in address: {address}"))?
            .parse::<u16>()?;
        return Ok((host, port));
    }

    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("address must be host:port: {address}"))?;
    Ok((host.to_owned(), port.parse::<u16>()?))
}

fn decode_wireguard_public_key(
    public_key_b64: &str,
) -> anyhow::Result<boringtun::x25519::PublicKey> {
    use base64::Engine as _;

    let server_pub_bytes: Vec<u8> = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .map_err(|e| anyhow::anyhow!("invalid wireguard_server_public_key base64: {e}"))?;
    if server_pub_bytes.len() != 32 {
        anyhow::bail!(
            "wireguard_server_public_key must be 32 bytes (got {})",
            server_pub_bytes.len()
        );
    }
    let mut peer_pub_bytes = [0u8; 32];
    peer_pub_bytes.copy_from_slice(&server_pub_bytes);
    Ok(boringtun::x25519::PublicKey::from(peer_pub_bytes))
}

/// Determine the TLS `Connector` to use for a `wss://` WebSocket connection.
///
/// * Plain (`ws://`) — returns `None` (no TLS).
/// * `wss://` with a pinned fingerprint already stored in config — returns a
///   `Connector::Rustls` that verifies the leaf cert matches that fingerprint.
/// * `wss://` with no stored fingerprint, but a server public key from pairing
///   — runs the cert-proof bootstrap, pins the fingerprint for this session,
///   and returns a `Connector::Rustls` that verifies it on the WS connect.
/// * `wss://` with neither fingerprint nor public key — returns `None` (falls
///   back to system CAs / webpki roots as compiled into tokio-tungstenite).
async fn resolve_wss_tls_connector(
    scheme: &str,
    host: &str,
    port: u16,
    config: &ClientConfig,
    dial_address: Option<&str>,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<Option<Connector>> {
    if !scheme.eq_ignore_ascii_case("wss") {
        return Ok(None);
    }

    // If we already have a pinned fingerprint, use it directly.
    if !config.client.tls_cert_fingerprint.is_empty() {
        debug!(
            "using pinned TLS cert fingerprint for WSS connection: {}",
            &config.client.tls_cert_fingerprint
        );
        let tls_config = cert_proof::make_pinned_tls_config(&config.client.tls_cert_fingerprint);
        return Ok(Some(Connector::Rustls(tls_config)));
    }

    // No stored fingerprint. If we have the server public key (from pairing),
    // run the cert-proof bootstrap to fetch and verify a fingerprint.
    if !config.client.server_public_key.is_empty() {
        info!(
            host,
            port, "no TLS cert fingerprint stored; running cert-proof bootstrap"
        );
        match cert_proof::fetch_and_verify_cert_proof(
            host,
            port,
            &config.client.server_public_key,
            hooks,
            dial_address,
        )
        .await
        {
            Ok(fingerprint) => {
                info!(
                    fingerprint = %fingerprint,
                    "cert-proof verified; pinning TLS cert fingerprint for this session"
                );
                // NOTE: the caller should persist `fingerprint` back to
                // config.client.tls_cert_fingerprint to avoid re-bootstrapping
                // on every connection.  We return the connector here; the
                // calling code in establish_transport_paths can do the persist.
                let tls_config = cert_proof::make_pinned_tls_config(&fingerprint);
                return Ok(Some(Connector::Rustls(tls_config)));
            }
            Err(err) if cert_proof::is_identity_mismatch_error(&err) => {
                // The endpoint answered with a well-formed proof that does
                // not verify against the paired server key: the server key
                // changed, or this connection is being steered to a different
                // server. Never fall back to CA validation here — that would
                // silently defeat the pairing pin.
                return Err(err).with_context(|| {
                    format!(
                        "WSS cert-proof identity verification failed for {host}:{port}; refusing CA fallback"
                    )
                });
            }
            Err(err) => {
                // The proof could not be obtained at all (endpoint
                // unreachable, non-proof response). Keep the CA fallback for
                // reachability, but log it loudly: the server identity is
                // NOT verified for this connection.
                error!(
                    error = %err,
                    host,
                    port,
                    "cert-proof bootstrap unreachable; falling back to system CAs (server identity NOT verified)"
                );
                // Fall through to default connector.
            }
        }
    }

    // Fall back to the default TLS connector (webpki roots bundled in
    // tokio-tungstenite with the `rustls-tls-webpki-roots` feature).
    Ok(None)
}

fn parse_bind_ip(bind_address: &str) -> anyhow::Result<IpAddr> {
    if let Ok(ip) = bind_address.parse::<IpAddr>() {
        return Ok(ip);
    }

    if let Ok(socket_addr) = bind_address.parse::<SocketAddr>() {
        return Ok(socket_addr.ip());
    }

    anyhow::bail!("invalid bind address {bind_address}")
}

fn local_wildcard_bind_addr_for(remote: SocketAddr) -> SocketAddr {
    match remote {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

async fn resolve_server_address(
    address: &str,
    bind_ip: Option<IpAddr>,
    hooks: &dyn PlatformHooks,
) -> anyhow::Result<SocketAddr> {
    let addresses: Vec<SocketAddr> = hooks.resolve_host(address).await?.into_iter().collect();
    if addresses.is_empty() {
        anyhow::bail!("failed to resolve server address {address}");
    }

    if let Some(bind_ip) = bind_ip {
        if let Some(matched) = addresses
            .iter()
            .copied()
            .find(|candidate| candidate.is_ipv4() == bind_ip.is_ipv4())
        {
            return Ok(matched);
        }
    }

    Ok(addresses[0])
}

/// Resolve a WireGuard endpoint, preferring the pre-resolved server IP
/// when the config carries one. Same DNS-bootstrap-deadlock reason as
/// the QUIC dial fix: after the VPN TUN comes up, Android routes DNS
/// through the tunnel, so resolving the endpoint hostname here stalls
/// path establishment. Only the endpoint's host is replaced — its port
/// (the WireGuard port, e.g. 51820) is kept, since the resolved address
/// on the record names the TLS bootstrap port (443).
async fn resolve_wireguard_endpoint(
    config: &ClientConfig,
    endpoint: &str,
    bind_ip: Option<IpAddr>,
) -> anyhow::Result<SocketAddr> {
    if !config.client.server_resolved_address.trim().is_empty() {
        let resolved = config.client.server_resolved_address.trim();
        let resolved_ip: Option<IpAddr> = resolved
            .parse::<SocketAddr>()
            .ok()
            .map(|addr| addr.ip())
            .or_else(|| resolved.parse::<IpAddr>().ok());
        if let (Some(ip), Ok((_, port))) = (resolved_ip, split_host_port(endpoint)) {
            return Ok(SocketAddr::new(ip, port));
        }
        // Unparseable override or endpoint: fall through to DNS below.
    }
    let hooks = CallbackPlatformHooks::from_config(config);
    resolve_server_address(endpoint, bind_ip, &hooks).await
}

async fn perform_auth_handshake(
    mut stream: TcpStream,
    keypair: &DeviceKeypair,
    invite_token: &str,
    device_model: &str,
) -> anyhow::Result<TcpStream> {
    let hello = client_hello_json(keypair, invite_token, device_model);
    stream.write_all(format!("{}\n", hello).as_bytes()).await?;

    let challenge_line = read_line_from_stream(&mut stream).await?;

    let challenge_value: serde_json::Value = serde_json::from_str(challenge_line.trim_end())
        .map_err(|e| anyhow::anyhow!("server sent invalid JSON: {e}"))?;
    if let Some(status) = challenge_value.get("status").and_then(|v| v.as_str()) {
        anyhow::bail!("server rejected authentication: status={status}");
    }
    let challenge: ServerChallenge = serde_json::from_value(challenge_value).map_err(|e| {
        anyhow::anyhow!("server sent unexpected JSON (expected challenge_b64): {e}")
    })?;
    let signature_b64 = sign_auth_challenge(keypair, &challenge.challenge_b64)?;

    let proof = json!({
        "signature_b64": signature_b64,
    });
    stream.write_all(format!("{}\n", proof).as_bytes()).await?;

    let result_line = read_line_from_stream(&mut stream).await?;

    let result: ServerAuthResult = serde_json::from_str(result_line.trim_end())?;
    if result.status != "ok" {
        anyhow::bail!(
            "server rejected authentication with status {}",
            result.status
        );
    }

    Ok(stream)
}

async fn read_line_from_stream(stream: &mut TcpStream) -> anyhow::Result<String> {
    const MAX_AUTH_LINE_BYTES: usize = 16 * 1024;
    let mut buf = Vec::with_capacity(256);
    loop {
        let byte = match stream.read_u8().await {
            Ok(value) => value,
            Err(err) if buf.is_empty() && err.kind() == std::io::ErrorKind::UnexpectedEof => {
                anyhow::bail!("server closed connection during auth handshake")
            }
            Err(err) => return Err(err.into()),
        };
        buf.push(byte);
        if byte == b'\n' {
            return Ok(String::from_utf8(buf)?);
        }
        if buf.len() >= MAX_AUTH_LINE_BYTES {
            anyhow::bail!("auth handshake line exceeded {MAX_AUTH_LINE_BYTES} bytes");
        }
    }
}

async fn perform_websocket_auth_handshake(
    transport: &mut WebSocketTlsTransport,
    keypair: &DeviceKeypair,
    invite_token: &str,
    device_model: &str,
) -> anyhow::Result<()> {
    let hello = client_hello_json(keypair, invite_token, device_model);
    transport.send_text(&hello.to_string()).await?;

    let challenge_line = transport.recv_text().await?;
    let challenge_value: serde_json::Value = serde_json::from_str(challenge_line.trim_end())
        .map_err(|e| anyhow::anyhow!("server sent invalid JSON: {e}"))?;
    if let Some(status) = challenge_value.get("status").and_then(|v| v.as_str()) {
        anyhow::bail!("server rejected websocket authentication: status={status}");
    }
    let challenge: ServerChallenge = serde_json::from_value(challenge_value).map_err(|e| {
        anyhow::anyhow!("server sent unexpected JSON (expected challenge_b64): {e}")
    })?;
    let signature_b64 = sign_auth_challenge(keypair, &challenge.challenge_b64)?;

    let proof = json!({
        "signature_b64": signature_b64,
    });
    transport.send_text(&proof.to_string()).await?;

    let result_line = transport.recv_text().await?;
    let result: ServerAuthResult = serde_json::from_str(result_line.trim_end())?;
    if result.status != "ok" {
        anyhow::bail!(
            "server rejected websocket authentication with status {}",
            result.status
        );
    }

    Ok(())
}

/// Load the device keypair, creating it on first run. Also used by the
/// Android frontend (FFI) for pairing flows that need the device identity
/// outside a live session.
pub fn load_or_create_device_keypair(
    private_key_path: &Path,
    public_key_path: &Path,
) -> anyhow::Result<DeviceKeypair> {
    if private_key_path.exists() {
        let private_key_b64 = fs::read_to_string(private_key_path)?.trim().to_owned();
        let keypair = DeviceKeypair::from_private_key_b64(&private_key_b64)?;

        if let Some(parent) = public_key_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(public_key_path, format!("{}\n", keypair.public_key_b64))?;
        return Ok(keypair);
    }

    if let Some(parent) = private_key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = public_key_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let keypair = DeviceKeypair::generate();
    fs::write(private_key_path, format!("{}\n", keypair.private_key_b64))?;
    fs::write(public_key_path, format!("{}\n", keypair.public_key_b64))?;
    Ok(keypair)
}

fn expand_home_path(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

pub fn apply_pairing_payload(config: &mut ClientConfig, payload_json: &str) -> anyhow::Result<()> {
    let payload: PairingPayload = serde_json::from_str(payload_json)?;
    config.client.server_public_address = payload.server_public_address;
    config.client.server_websocket_address = config.client.server_public_address.clone();
    config.client.server_public_key = payload.server_public_key;
    config.client.invite_token = payload.invite_token;
    Ok(())
}

pub fn enumerate_interfaces() -> Vec<NetworkInterface> {
    pnet_datalink::interfaces()
}

#[cfg(target_os = "linux")]
fn build_tun_config(tun_name: &str) -> Configuration {
    let mut config = Configuration::default();
    config.tun_name(tun_name).up();
    config
}

/// Poll every transport's `recv()` concurrently and return the frames
/// that complete: the first one awaited, plus whatever else is already
/// buffered (bounded drain, no waiting). Every transport impl's `recv()`
/// is cancel-safe (persistent read buffers / datagram atomicity), so
/// dropping the still-pending futures when the caller's `select!` picks
/// another branch loses nothing.
///
/// Events carry their transport's vec index at poll time. Callers must
/// process removals carefully (errors in descending index order) because
/// removing a transport shifts the indices above it.
///
/// Shared by the Linux packet loop and the session runtime's worker
/// loop ([`session_runtime::SessionRuntime::run`]); the FFI worker
/// used its own identical copy before 4.117 slice 5.
pub(crate) async fn recv_batch(
    transports: &mut [ClientTransport],
) -> Vec<(usize, anyhow::Result<SessionFrame>)> {
    use futures_util::future::FutureExt;
    use futures_util::stream::{FuturesUnordered, StreamExt};

    if transports.is_empty() {
        std::future::pending::<()>().await;
        unreachable!("recv_batch resumed with no transports");
    }
    let mut set: FuturesUnordered<_> = transports
        .iter_mut()
        .enumerate()
        .map(|(index, transport)| async move { (index, transport.recv().await) })
        .collect();
    let mut events = Vec::new();
    if let Some(first) = set.next().await {
        events.push(first);
    }
    while events.len() < 64 {
        match set.next().now_or_never() {
            Some(Some(event)) => events.push(event),
            _ => break,
        }
    }
    events
}

#[cfg(target_os = "linux")]
/// One second's worth of TCP retransmit deltas for the CLI's
/// recent-loss window: per-path (retransmitted segments, data
/// segments sent) deltas by transport vec index.
#[cfg(target_os = "linux")]
struct TcpRecentLossBucket {
    second: u64,
    per_path: Vec<(u64, u64)>,
}

/// Per-path TCP retransmit rate over a rolling window (4.121 slice
/// 5): retransmitted segments over first transmissions
/// (`data_segs_out - total_retrans`, because `tcpi_data_segs_out`
/// includes retransmissions) in the last 10 s, per path. The CLI
/// mirror of the FFI's `RetransmitWindow` — same window, same rate
/// definition, same `None`-while-idle semantics — so the two pin
/// points feed the adaptive policy the same recent-loss signal and
/// cannot drift. TCP legs only: a QUIC leg never records, so it
/// reads `None`, never a fabricated 0.
///
/// Time-injected like the FFI window: `record` / `rates` take the
/// current second explicitly (the packet loop passes the adaptive
/// epoch's elapsed seconds, a monotonic clock), so the unit tests
/// run on a deterministic clock. `record` is called once per
/// packet with the live counters; a tick with no traffic records
/// nothing, so the per-packet cadence costs a prune + bucket
/// lookup, not a bucket per packet.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct TcpRecentLossWindow {
    buckets: std::collections::VecDeque<TcpRecentLossBucket>,
    prev: Vec<Option<(u64, u64)>>,
}

#[cfg(target_os = "linux")]
impl TcpRecentLossWindow {
    /// Rolling window length, in seconds (4.121 slice 5).
    const WINDOW_SECS: u64 = 10;

    /// Feed one poll's cumulative TCP counters, per transport vec
    /// index. The first poll for a path only baselines (no delta
    /// known yet); a counter reset (a re-dialed path restarts from
    /// zero) saturates to a zero delta and re-baselines, never a
    /// negative one; a path whose counters go unmeasured clears its
    /// baseline, so a later measurement cannot delta against a
    /// stale base.
    fn record(
        &mut self,
        now_secs: u64,
        wire_stats: &[Option<bonded_core::transport::WireStats>],
    ) {
        if self.prev.len() < wire_stats.len() {
            self.prev.resize(wire_stats.len(), None);
        }
        for (index, stats) in wire_stats.iter().enumerate() {
            let current = stats.as_ref().and_then(|stats| {
                match (stats.tcp_retrans_segments, stats.tcp_data_segments) {
                    (Some(retrans), Some(segs)) => Some((retrans, segs)),
                    _ => None,
                }
            });
            match (self.prev[index], current) {
                (Some((prev_retrans, prev_segs)), Some((retrans, segs))) => {
                    let retrans_delta = retrans.saturating_sub(prev_retrans);
                    let segs_delta = segs.saturating_sub(prev_segs);
                    if retrans_delta != 0 || segs_delta != 0 {
                        self.record_delta(now_secs, index, retrans_delta, segs_delta);
                    }
                    self.prev[index] = Some((retrans, segs));
                }
                (None, Some(current)) => {
                    self.prev[index] = Some(current);
                }
                (_, None) => {
                    self.prev[index] = None;
                }
            }
        }
    }

    /// Record one tick's TCP deltas for the path at vec `index`.
    fn record_delta(&mut self, now_secs: u64, index: usize, retrans_delta: u64, segs_delta: u64) {
        self.prune(now_secs);
        // Buckets are appended in non-decreasing time order; a
        // record stamped older than the last bucket (clock step)
        // still lands in its own new bucket — the sums below are
        // order-independent, so attribution stays correct.
        let needs_new = match self.buckets.back() {
            Some(bucket) => bucket.second != now_secs,
            None => true,
        };
        if needs_new {
            self.buckets.push_back(TcpRecentLossBucket {
                second: now_secs,
                per_path: Vec::new(),
            });
        }
        let bucket = self
            .buckets
            .back_mut()
            .expect("recent-loss bucket just pushed");
        if index >= bucket.per_path.len() {
            bucket.per_path.resize(index + 1, (0, 0));
        }
        let entry = &mut bucket.per_path[index];
        entry.0 = entry.0.saturating_add(retrans_delta);
        entry.1 = entry.1.saturating_add(segs_delta);
    }

    /// Per-path retransmit rates (fraction 0–1, NOT integer
    /// percent: the grade/adaptive thresholds live at 0.1%/2%/5%/
    /// 10%) in transport vec-index order, or `None` per path while
    /// the window holds no first transmissions for it (idle, or a
    /// leg that cannot observe TCP retransmits). A path with
    /// traffic but no retransmits in the window reads `Some(0.0)`.
    /// Prunes stale buckets first, so this is fresh at every call.
    fn rates(&mut self, now_secs: u64, count: usize) -> Vec<Option<f64>> {
        self.prune(now_secs);
        let mut per_path = vec![(0u64, 0u64); count];
        for bucket in &self.buckets {
            for (index, (retrans, segs)) in bucket.per_path.iter().enumerate() {
                if index < count {
                    per_path[index].0 = per_path[index].0.saturating_add(*retrans);
                    per_path[index].1 = per_path[index].1.saturating_add(*segs);
                }
            }
        }
        per_path
            .iter()
            .map(|(retrans, segs)| {
                let first = segs.checked_sub(*retrans)?;
                if first > 0 {
                    Some(*retrans as f64 / first as f64)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Drop buckets at least [`Self::WINDOW_SECS`] old: a bucket
    /// stamped `second` covers `[second, second + 1)` and leaves
    /// the window once `now_secs - second >= WINDOW_SECS`.
    fn prune(&mut self, now_secs: u64) {
        while let Some(bucket) = self.buckets.front() {
            if now_secs.saturating_sub(bucket.second) < Self::WINDOW_SECS {
                break;
            }
            self.buckets.pop_front();
        }
    }
}

#[cfg(target_os = "linux")]
/// Build the per-transport signals for one packet's pin decision
/// on the Linux CLI (4.101): RTT from the heartbeat ping/pong
/// round trip, loss from the counters in `wire_stats` — QUIC
/// lost/sent, or TCP retransmissions over first transmissions
/// (`tcp_data_segments - tcp_retrans_segments`, because
/// `tcpi_data_segs_out` includes retransmissions); the same shape
/// as the FFI's `path_signals`. A path is one transport kind, so
/// at most one counter pair is `Some`; if both are `Some`, QUIC
/// wins (the same preference as the core grade tracker). No
/// grades: grade computation lives in core (4.117) but is fed from
/// the FFI snapshot stream, and the CLI has no grader — so the CLI
/// ranks on RTT then loss (the engine's BestTransport order with
/// unknown grades) and degrades on loss spikes only. Pure over its
/// inputs so the loss math is unit-testable without transports.
///
/// The windowed recent loss (4.121 slice 5) arrives as
/// `recent_loss_rates`, computed by the packet loop's
/// [`TcpRecentLossWindow`] from per-packet counter deltas over the
/// same 10 s window the FFI's `retransRate10s` uses; a slice
/// shorter than the wire-stats list pads with `None`. No leg is
/// ever paused on the CLI — it has no pause mechanism — so
/// `paused` is always false here (the FFI feeds it from the
/// snapshot).
fn cli_path_signals(
    wire_stats: &[Option<bonded_core::transport::WireStats>],
    rtt_by_index: &std::collections::HashMap<usize, u64>,
    recent_loss_rates: &[Option<f64>],
) -> Vec<PathSignal> {
    wire_stats
        .iter()
        .enumerate()
        .map(|(index, stats)| {
            let loss_rate = stats.as_ref().and_then(|stats| {
                match (stats.quic_lost_packets, stats.quic_sent_packets) {
                    (Some(lost), Some(sent)) if sent > 0 => Some(lost as f64 / sent as f64),
                    _ => match (stats.tcp_retrans_segments, stats.tcp_data_segments) {
                        (Some(retrans), Some(data)) => {
                            let first = data.checked_sub(retrans)?;
                            if first > 0 {
                                Some(retrans as f64 / first as f64)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    },
                }
            });
            PathSignal {
                rtt_ms: rtt_by_index.get(&index).copied(),
                loss_rate,
                grade: None,
                recent_loss_rate: recent_loss_rates.get(index).copied().flatten(),
                paused: false,
            }
        })
        .collect()
}

/// Deliver one reassembled inbound packet to the TUN device, through
/// the platform hooks. The Linux packet loop's only TUN write goes
/// through here, so the sink is a trait call (4.117 slice 3) — the
/// loop never touches the device for writes directly.
#[cfg(target_os = "linux")]
async fn deliver_inbound_to_tun(
    hooks: &dyn PlatformHooks,
    payload: &[u8],
) -> std::io::Result<()> {
    hooks.write_to_tun(payload).await
}

#[cfg(target_os = "linux")]
async fn run_linux_packet_loop(
    tun_name: &str,
    transports: Vec<ClientTransport>,
    mut peer_transport_rx: tokio::sync::mpsc::UnboundedReceiver<ClientTransport>,
    dial_back_tx: Option<tokio::sync::mpsc::UnboundedSender<PeerShareDialBackNotification>>,
) -> anyhow::Result<()> {
    let config = build_tun_config(tun_name);
    let device = Arc::new(tun::create_as_async(&config)?);
    // The TUN sink for the platform hooks is this same device: the
    // loop keeps its `Arc` for reads, the hooks take a clone for
    // writes, and every inbound packet below is delivered through
    // the trait instead of the device directly (4.117 slice 3).
    let tun_hooks = CallbackPlatformHooks::default().with_tun(device.clone());
    let mut transports = transports;
    let mut active_index = 0_usize;
    // Complete server-side session binding on every path with an initial
    // heartbeat ping. The server's pong carries the authoritative session id,
    // which this session's frame state adopts (the server assigns session ids
    // starting from 0; the client cannot know its id before this exchange).
    let mut session_id: u32 = 0;
    let mut path_index = 0_usize;
    while path_index < transports.len() {
        let ping = SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: 0,
                flags: FLAG_PING | FLAG_MULTIPATH_RECV,
            },
            payload: Bytes::new(),
        };
        if let Err(err) = transports[path_index].send(ping).await {
            info!(path = path_index, error = %err, "path failed during session discovery, dropping it");
            transports.remove(path_index);
            if transports.is_empty() {
                return Err(err);
            }
            continue;
        }
        match transports[path_index].recv().await {
            Ok(frame) => {
                // A dial-back notification can arrive on this path
                // while binding (the session is registered at auth,
                // before the binding PONG): forward it to the
                // dial-back handler and keep waiting for the PONG
                // instead of failing session start on a non-PONG
                // frame (4.57).
                if peer_runtime::forward_dial_back_frame(&frame, &dial_back_tx) {
                    continue;
                }
                if frame.header.flags & FLAG_PONG != 0 {
                    session_id = frame.header.connection_id;
                    info!(path = path_index, session_id, "path bound to session");
                    path_index += 1;
                } else {
                    anyhow::bail!(
                        "expected session announcement pong on path {path_index}, got a data frame"
                    );
                }
            }
            Err(err) => {
                info!(path = path_index, error = %err, "path failed during session discovery, dropping it");
                transports.remove(path_index);
                if transports.is_empty() {
                    return Err(err);
                }
            }
        }
    }
    let mut state = SessionState::new(session_id);
    let mut tun_buf = vec![0_u8; 8192];
    // Path liveness: send periodic PINGs on every path; if a path's PONG
    // has been silent past the timeout, that path is blackholed (send()
    // may still return Ok while the kernel buffers into Send-Q). Drop it
    // and fail over. Per-index pong times are reseeded whenever the
    // transport count changes, since removals shift indices (the same
    // discipline the Android worker uses for its per-index counters).
    // Adaptive heartbeat (battery): fast while traffic flows, backed
    // off while idle — see bonded_core::heartbeat for the policy and
    // its detection-lag tradeoff. The interval is recreated whenever
    // the mode flips; the immediate tick of a fresh interval is
    // consumed below so the first ping fires after a full period.
    const HEARTBEAT_ACTIVE_INTERVAL: Duration = Duration::from_secs(5);
    let mut heartbeat = tokio::time::interval(HEARTBEAT_ACTIVE_INTERVAL);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_pong_by_index: std::collections::HashMap<usize, Instant> =
        (0..transports.len()).map(|i| (i, Instant::now())).collect();
    // Signals for the adaptive table (4.101): when each path's last
    // heartbeat ping went out, and the RTT the last pong measured
    // for it. The ping send time is recorded per index — standbys
    // are pinged on a 60 s cadence while the active path is pinged
    // every 5 s, so one shared timestamp (the FFI's shape, where
    // every path is pinged on the same tick) would attribute a
    // standby's pong to the active path's ping. Both maps start
    // empty: no RTT exists until a pong answers a ping sent after
    // session start.
    let mut last_ping_sent_by_index: std::collections::HashMap<usize, Instant> =
        std::collections::HashMap::new();
    let mut last_rtt_by_index: std::collections::HashMap<usize, u64> =
        std::collections::HashMap::new();
    let mut last_transport_count = transports.len();
    let mut last_traffic = Instant::now();
    let mut last_transport_change = Instant::now();
    let mut heartbeat_idle = false;
    // Standby-ping timer (4.74): standbys are pinged every 60 s
    // while active, not every 5 s tick. Seeded in the past so the
    // first active tick pings every path and proves the set early,
    // then every 60 s after.
    let mut last_standby_ping = Instant::now() - STANDBY_PING_INTERVAL;
    // Traffic modes (4.51): the Linux CLI has no rule input in this
    // slice, so the loop below runs the default engine — today's
    // flow-hash spreading, unchanged.
    let traffic_engine = bonded_core::traffic_mode::TrafficModeEngine::default();
    // Adaptive traffic mode (4.100, signals 4.101): one AdaptiveFlow per flow, in
    // the table the pin point below consults for every packet — the
    // same call the Android worker makes, so the two pin points
    // cannot drift. The CLI feeds it the per-path signals built at
    // the pin point below (heartbeat RTT + QUIC loss; no grades —
    // grade computation lives in the Dart UI), so an adaptive flow
    // here ranks on RTT then loss instead of starting on leg 0 and
    // staying there. The epoch is the loop's monotonic clock for
    // decide's now_ms.
    let mut adaptive_flows = bonded_core::adaptive::AdaptiveFlowTable::new();
    let adaptive_epoch = Instant::now();
    // Recent TCP loss window (4.121 slice 5): the per-packet
    // counter deltas behind the signals' windowed loss rate — the
    // CLI mirror of the FFI's retransmit window, so the two pin
    // points feed the adaptive policy the same signal.
    let mut recent_tcp_loss = TcpRecentLossWindow::default();
    // Skip the immediate first tick; we just completed binding.
    heartbeat.tick().await;

    loop {
        select! {
            tun_result = device.recv(&mut tun_buf) => {
                let read = tun_result?;
                debug!("TUN read: {} bytes", read);
                if read == 0 {
                    continue;
                }
                // User traffic resets the idle clock: fast heartbeats
                // resume on the next tick.
                last_traffic = Instant::now();

                let packet = Bytes::copy_from_slice(&tun_buf[..read]);
                // Adaptive (4.100, signals 4.101): the pin comes from the per-flow
                // table — one call that resolves the mode and, when
                // it is adaptive, applies the flow's decision (stay
                // / move / spread / duplicate), fed with this
                // packet's length, the live signals built just
                // below, and the loop clock. The same call the Android
                // worker makes, so the two pin points cannot drift.
                // A flow pinned by a rule to another mode never
                // reaches the table; `duplicate` is true exactly
                // for a redundant flow, an adaptive handover, or
                // an adaptive flow in sustained duplication.
                // Signals (4.101): the CLI's per-path signals —
                // heartbeat RTT + QUIC loss — so adaptive flows
                // rank on RTT then loss and degrade on loss spikes.
                // No grades: grade computation lives in the Dart
                // UI. Built fresh per packet from the live
                // counters, the same shape as the FFI's
                // path_signals. The windowed recent loss (4.121
                // slice 5) is fed from the per-packet counter
                // deltas the loop accumulates into the recent-loss
                // window, on the loop's monotonic clock.
                let wire_stats: Vec<_> = transports
                    .iter()
                    .map(|transport| transport.wire_stats())
                    .collect();
                let now_secs = adaptive_epoch.elapsed().as_secs();
                recent_tcp_loss.record(now_secs, &wire_stats);
                let recent_loss = recent_tcp_loss.rates(now_secs, transports.len());
                let signals =
                    cli_path_signals(&wire_stats, &last_rtt_by_index, &recent_loss);
                let pin = adaptive_flows.pin_for_packet(
                    &traffic_engine,
                    &packet,
                    transports.len(),
                    active_index,
                    &signals,
                    adaptive_epoch.elapsed().as_millis() as u64,
                );
                // Redundant (4.54): a flow in this mode is NOT pinned
                // — its packet is fanned out to every live transport,
                // and the frame carries FLAG_REDUNDANT so the server
                // fans the return traffic out the same way. The CLI
                // runs the default engine (no rule input yet), so no
                // flow resolves redundant here today — the branch is
                // the same fan-out the Android worker runs, kept so
                // the two pin points cannot drift when CLI rule
                // input lands. An adaptive handover duplicates the
                // same way, on its two legs — as does sustained
                // duplication while the home leg stays lossy.
                let redundant = pin.duplicate;
                let frame_flags = if redundant { FLAG_REDUNDANT } else { 0 };
                let frame = state.create_outbound_frame(packet.clone(), frame_flags);
                // Traffic modes (4.51): the candidates are the
                // mode-ordered transports, then the active transport
                // as a last resort. A failed candidate is removed and
                // the next one is tried with the same frame; failing
                // the last remaining transport ends the session, as
                // before. For a redundant flow the candidates are
                // the fan-out set (every transport, index order) and
                // each gets a copy instead of the first success
                // stopping the loop.
                let candidates: Vec<usize> = pin.candidates;
                let mut sent = false;
                if redundant {
                    // Fan out: targets are ascending (redundant
                    // order is index order), so each removal shifts
                    // every later target down by exactly one.
                    let mut shift = 0usize;
                    for orig in candidates {
                        let index = orig - shift;
                        match transports[index].send(frame.clone()).await {
                            Ok(()) => {
                                sent = true;
                            }
                            Err(err) => {
                                if transports.len() == 1 {
                                    return Err(err);
                                }
                                last_transport_change = Instant::now();
                                transports.remove(index);
                                adaptive_flows.on_transport_removed(index);
                                if index < active_index {
                                    active_index -= 1;
                                } else if index == active_index
                                    && active_index >= transports.len()
                                {
                                    active_index = 0;
                                }
                                shift += 1;
                                info!(active_path = active_index, remaining_paths = transports.len(), "switched path after send failure");
                            }
                        }
                    }
                } else {
                    let mut send_queue: std::collections::VecDeque<usize> = candidates.into();
                    while let Some(index) = send_queue.pop_front() {
                        match transports[index].send(frame.clone()).await {
                            Ok(()) => {
                                sent = true;
                                break;
                            }
                            Err(err) => {
                                if transports.len() == 1 {
                                    return Err(err);
                                }
                                last_transport_change = Instant::now();
                                transports.remove(index);
                                adaptive_flows.on_transport_removed(index);
                                if index < active_index {
                                    active_index -= 1;
                                } else if index == active_index
                                    && active_index >= transports.len()
                                {
                                    active_index = 0;
                                }
                                for queued in send_queue.iter_mut() {
                                    if *queued > index {
                                        *queued -= 1;
                                    }
                                }
                                info!(active_path = active_index, remaining_paths = transports.len(), "switched path after send failure");
                            }
                        }
                    }
                }
                if !sent {
                    // Every candidate failed but transports remain: drop
                    // the packet (IP tolerates loss).
                    debug!("dropped TUN packet after all send candidates failed");
                }
            }
            _ = heartbeat.tick() => {
                // Adaptive cadence: flip the interval when the idle
                // state changes. A fresh interval's first tick fires
                // immediately, so consume it here to keep a full
                // period between pings.
                let idle_now =
                    is_idle(last_traffic, last_transport_change, Instant::now());
                if idle_now != heartbeat_idle {
                    heartbeat_idle = idle_now;
                    let period = if heartbeat_idle {
                        IDLE_INTERVAL
                    } else {
                        HEARTBEAT_ACTIVE_INTERVAL
                    };
                    heartbeat = tokio::time::interval(period);
                    heartbeat.set_missed_tick_behavior(
                        tokio::time::MissedTickBehavior::Delay,
                    );
                    heartbeat.tick().await;
                    info!(idle = heartbeat_idle, period_secs = period.as_secs(), "heartbeat cadence changed");
                }
                // Reseed per-index pong times whenever the transport set
                // changed size since the last tick (indices shifted).
                if transports.len() != last_transport_count {
                    last_pong_by_index = (0..transports.len())
                        .map(|i| (i, Instant::now()))
                        .collect();
                    // The RTT maps are index-keyed too: a shifted
                    // index would inherit the wrong path's ping time
                    // and RTT, so clear them — the next pong on each
                    // path re-measures its RTT within one interval.
                    last_ping_sent_by_index.clear();
                    last_rtt_by_index.clear();
                    last_transport_count = transports.len();
                    last_transport_change = Instant::now();
                    // A changed transport set is pinged in full on
                    // this tick so a newly added standby proves
                    // itself promptly instead of waiting out a 60 s
                    // standby cadence.
                    last_standby_ping = Instant::now() - STANDBY_PING_INTERVAL;
                }
                // While active, PING the active path every tick and
                // each standby at the 60 s standby cadence (4.74),
                // not every path every tick: the old all-paths ping
                // multiplied the wakeup rate by the transport count
                // (the Android overnight 2026-11-11/12 ran ~6 paths
                // x 360 ticks/h = 2,128 pings/h). 60 s stays under
                // the server's 90 s reap, so a live standby is never
                // reaped for going quiet between standby pings.
                // While idle, ping only the active path — standby
                // paths go silent and the server reaps them after
                // 90s; they are re-pinged (and evicted if dead, then
                // re-dialed by the supervisor) when traffic resumes
                // and the fast cadence restarts. See
                // bonded_core::heartbeat for the full tradeoff.
                let ping = SessionFrame {
                    header: SessionHeader {
                        connection_id: session_id,
                        sequence: 0,
                        flags: FLAG_PING | FLAG_MULTIPATH_RECV,
                    },
                    payload: Bytes::new(),
                };
                // Standbys are pinged on this tick only when active
                // AND their 60 s cadence is due. The timer resets
                // here so the cadence is measured from the last
                // standby ping, not from session start — idle
                // stretches (where standbys are not pinged at all)
                // do not shift it.
                let now = Instant::now();
                let ping_standbys =
                    !heartbeat_idle && standby_ping_due(last_standby_ping, now);
                if ping_standbys {
                    last_standby_ping = now;
                }
                let mut failed: Vec<usize> = Vec::new();
                for index in 0..transports.len() {
                    if index != active_index && !ping_standbys {
                        continue;
                    }
                    // RTT (4.101): record when this path's ping went
                    // out, so its pong measures the round trip.
                    last_ping_sent_by_index.insert(index, Instant::now());
                    if let Err(err) = transports[index].send(ping.clone()).await {
                        warn!(path = index, error = %err, "heartbeat ping send failed, dropping path");
                        failed.push(index);
                    }
                }
                // A path whose PONG has been silent for three heartbeat
                // intervals is blackholed even if its sends still
                // succeed. The interval is per-path: the active path
                // is pinged every 5 s while active (15 s timeout) and
                // every 60 s while idle (180 s), but a standby is
                // pinged every 60 s while active too (4.74), so its
                // pong silence is judged against three standby
                // intervals (180 s) — a healthy standby's last pong
                // is up to 60 s old by design, and the old 15 s
                // timeout would evict every standby.
                for index in 0..transports.len() {
                    if failed.contains(&index) {
                        continue;
                    }
                    let pong_timeout = if index == active_index {
                        pong_silence_timeout(if heartbeat_idle {
                            IDLE_INTERVAL
                        } else {
                            HEARTBEAT_ACTIVE_INTERVAL
                        })
                    } else {
                        pong_silence_timeout(STANDBY_PING_INTERVAL)
                    };
                    let silent = last_pong_by_index
                        .get(&index)
                        .map(|pong| now.duration_since(*pong) > pong_timeout)
                        .unwrap_or(false);
                    if silent {
                        warn!(path = index, timeout_secs = pong_timeout.as_secs(), "heartbeat timeout: no PONG, dropping blackholed path");
                        failed.push(index);
                    }
                }
                // Descending order: removals leave lower indices valid.
                failed.sort_unstable_by(|a, b| b.cmp(a));
                failed.dedup();
                for index in failed {
                    last_transport_change = Instant::now();
                    transports.remove(index);
                    adaptive_flows.on_transport_removed(index);
                    if transports.is_empty() {
                        anyhow::bail!("all paths lost");
                    }
                    if index < active_index {
                        active_index -= 1;
                    } else if index == active_index && active_index >= transports.len() {
                        active_index = 0;
                    }
                }
            }
            peer_transport = peer_transport_rx.recv() => {
                if let Some(transport) = peer_transport {
                    let kind = transport.kind();
                    last_transport_change = Instant::now();
                    transports.push(transport);
                    info!(kind = ?kind, total_paths = transports.len(), "added peer-share transport path");
                }
            }
            recv_events = recv_batch(&mut transports) => {
                // Receive on every transport (multipath). Data frames
                // first; errors afterwards in descending index order so
                // removals leave the remaining error indices valid.
                let mut errors: Vec<(usize, anyhow::Error)> = Vec::new();
                for (index, result) in recv_events {
                    match result {
                        Ok(frame) => {
                            // Dial-back notifications (4.57) are
                            // control frames for the peer runtime,
                            // not TUN data: intercept them BEFORE
                            // the PONG check and the data path so
                            // they never reach the reorder buffer
                            // or the TUN device.
                            if peer_runtime::forward_dial_back_frame(&frame, &dial_back_tx) {
                                continue;
                            }
                            // Heartbeat pongs are liveness replies, not TUN data: keep them
                            // out of the session reorder buffer and off the TUN device.
                            if frame.header.flags & FLAG_PONG != 0 {
                                last_pong_by_index.insert(index, Instant::now());
                                // RTT (4.101): the pong answers the
                                // last ping sent on this index. A
                                // pong arriving after the next ping
                                // went out overstates the RTT by up
                                // to one interval — the same
                                // tradeoff the FFI's shared
                                // timestamp makes — and a slow path
                                // ranking last is the safe direction.
                                if let Some(sent) = last_ping_sent_by_index.get(&index) {
                                    last_rtt_by_index.insert(
                                        index,
                                        sent.elapsed().as_millis() as u64,
                                    );
                                }
                                continue;
                            }
                            // Inbound user traffic resets the idle clock.
                            last_traffic = Instant::now();
                            // A stale sequence is a duplicate: the
                            // payload was already delivered (redundant
                            // mode, 4.54, delivers every downlink
                            // packet on every transport, so the second
                            // copy routinely arrives after the first
                            // was consumed). Drop it instead of ending
                            // the session — only a connection mismatch
                            // is still fatal.
                            let ready = match state.ingest_inbound(frame) {
                                Ok(ready) => ready,
                                Err(SessionStateError::StaleSequence { expected, found }) => {
                                    debug!(
                                        expected = expected,
                                        found = found,
                                        "dropping duplicate/stale inbound frame"
                                    );
                                    continue;
                                }
                                Err(err) => return Err(err.into()),
                            };
                            for packet in ready {
                                // Adaptive (4.101): count the
                                // return-path packet toward its
                                // flow's cumulative bytes, so a
                                // download's inbound stream drives
                                // its bulk classification (its
                                // outbound ACKs alone never would).
                                // Only a flow the table already
                                // tracks is counted.
                                adaptive_flows.note_inbound(
                                    &packet.payload,
                                    adaptive_epoch.elapsed().as_millis() as u64,
                                );
                                deliver_inbound_to_tun(&tun_hooks, &packet.payload).await?;
                            }
                        }
                        Err(err) => errors.push((index, err)),
                    }
                }
                errors.sort_by_key(|(index, _)| std::cmp::Reverse(*index));
                for (index, err) in errors {
                    let kind = transports[index].kind();
                    warn!(path = index, kind = ?kind, error = %err, "recv failed on path");
                    if transports.len() == 1 {
                        return Err(err);
                    }
                    last_transport_change = Instant::now();
                    transports.remove(index);
                    adaptive_flows.on_transport_removed(index);
                    if index < active_index {
                        active_index -= 1;
                    } else if index == active_index && active_index >= transports.len() {
                        active_index = 0;
                    }
                    info!(active_path = active_index, remaining_paths = transports.len(), "switched active path after recv failure");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bind_quic_udp_socket, connect_bootstrap_tcp, connect_websocket_tcp_socket,
        deliver_inbound_to_tun, enumerate_interfaces, load_or_create_device_keypair,
        prepare_bound_socket_for_connect, resolve_quic_host, resolve_server_address,
    };
    use crate::platform::{FakePlatformHooks, HookCall};
    use bonded_core::auth::verify_auth_challenge;
    use bonded_core::auth::{create_auth_challenge, DeviceKeypair};
    use bonded_core::config::ClientConfig;
    use futures_util::stream::FuturesUnordered;
    use serde_json::json;
    use std::fs;
    use std::net::{IpAddr, SocketAddr};
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[test]
    fn interfaces_can_be_enumerated() {
        let interfaces = enumerate_interfaces();
        assert!(!interfaces.is_empty());
    }

    fn temp_file_path(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("bonded-client-{name}-{stamp}.txt"))
    }

    #[test]
    fn keypair_is_created_and_then_reloaded() {
        let private_path = temp_file_path("private");
        let public_path = temp_file_path("public");

        let first = load_or_create_device_keypair(&private_path, &public_path)
            .expect("keypair should be created");
        let second = load_or_create_device_keypair(&private_path, &public_path)
            .expect("keypair should be reloaded");

        assert_eq!(first.public_key_b64, second.public_key_b64);

        let _ = fs::remove_file(private_path);
        let _ = fs::remove_file(public_path);
    }

    #[test]
    fn client_hello_json_carries_device_model() {
        // The one hello builder all three handshake paths (QUIC,
        // NaiveTCP, WSS) send: the model rides alongside the key
        // and the token.
        let keypair = DeviceKeypair::generate();
        let hello = super::client_hello_json(&keypair, "tok", "Pixel 7a");
        assert_eq!(
            hello["public_key_b64"].as_str().unwrap_or_default(),
            keypair.public_key_b64
        );
        assert_eq!(hello["invite_token"].as_str().unwrap_or_default(), "tok");
        assert_eq!(
            hello["device_model"].as_str().unwrap_or_default(),
            "Pixel 7a"
        );
    }

    #[test]
    fn client_default_device_name_is_linux_cli() {
        // The CLI reports the configured device_name, or the
        // default when nothing is supplied (4.119 slice 2).
        assert_eq!(ClientConfig::default().client.device_name, "linux-cli");
    }

    #[tokio::test]
    async fn auth_handshake_flow_is_compatible_with_server_protocol() {
        let keypair = DeviceKeypair::generate();
        let server_keypair = keypair.clone();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener should bind");
        let addr = listener.local_addr().expect("addr should resolve");

        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept should succeed");
            let (read_half, mut write_half) = stream.into_split();
            let mut reader = BufReader::new(read_half);

            let mut hello_line = String::new();
            reader
                .read_line(&mut hello_line)
                .await
                .expect("hello should be readable");
            let hello: serde_json::Value =
                serde_json::from_str(hello_line.trim_end()).expect("hello should parse");
            assert_eq!(
                hello["public_key_b64"].as_str().unwrap_or_default(),
                server_keypair.public_key_b64
            );
            // The hello carries the device model (4.119 slice 2).
            assert_eq!(
                hello["device_model"].as_str().unwrap_or_default(),
                "Pixel 7a"
            );

            // Old-server compat: a server that only knows
            // {public_key_b64, invite_token} still parses the
            // hello — the unknown device_model field is ignored —
            // and the handshake completes.
            #[derive(serde::Deserialize)]
            struct OldClientHello {
                public_key_b64: String,
                invite_token: String,
            }
            let old_hello: OldClientHello = serde_json::from_str(hello_line.trim_end())
                .expect("hello without device_model knowledge should parse");
            assert_eq!(old_hello.public_key_b64, server_keypair.public_key_b64);
            assert_eq!(old_hello.invite_token, "");

            let challenge_b64 = create_auth_challenge();
            let challenge = json!({ "challenge_b64": challenge_b64 });
            write_half
                .write_all(format!("{}\n", challenge).as_bytes())
                .await
                .expect("challenge should be written");

            let mut proof_line = String::new();
            reader
                .read_line(&mut proof_line)
                .await
                .expect("proof should be readable");
            let proof: serde_json::Value =
                serde_json::from_str(proof_line.trim_end()).expect("proof should parse");
            let signature_b64 = proof["signature_b64"]
                .as_str()
                .expect("signature should exist");

            verify_auth_challenge(
                &server_keypair.public_key_b64,
                &challenge_b64,
                signature_b64,
            )
            .expect("signature should verify");

            write_half
                .write_all(b"{\"status\":\"ok\"}\n")
                .await
                .expect("result should be written");
        });

        let stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("client should connect");
        super::perform_auth_handshake(stream, &keypair, "", "Pixel 7a")
            .await
            .expect("auth handshake should succeed");

        server_task.await.expect("server task should join");
    }

    #[test]
    fn pairing_payload_updates_client_config() {
        let mut cfg = ClientConfig::default();
        let original_protocols = cfg.client.preferred_protocols.clone();
        let payload = r#"{
            "server_public_address": "bonded.example.com:8080",
            "invite_token": "token-abc",
            "server_public_key": "server-pub"
        }"#;

        super::apply_pairing_payload(&mut cfg, payload).expect("payload should apply");
        assert_eq!(cfg.client.server_public_address, "bonded.example.com:8080");
        assert_eq!(cfg.client.invite_token, "token-abc");
        assert_eq!(cfg.client.server_public_key, "server-pub");
        assert_eq!(cfg.client.preferred_protocols, original_protocols);
    }

    #[test]
    fn insecure_debug_transports_are_filtered_by_default() {
        let mut cfg = ClientConfig::default();
        cfg.client.preferred_protocols = vec!["naive_tcp".to_owned(), "wss".to_owned()];

        assert_eq!(
            super::sanitize_preferred_protocols(
                &cfg.client.preferred_protocols,
                cfg.client.allow_insecure_debug_transports,
            ),
            vec!["wss".to_owned()]
        );
    }

    #[test]
    fn insecure_debug_transports_require_explicit_opt_in() {
        let protocols = vec!["naive_tcp".to_owned(), "wss".to_owned()];

        assert_eq!(
            super::sanitize_preferred_protocols(&protocols, true),
            protocols
        );
    }

    fn fake_race_attempt(
        rank: usize,
        delay: Duration,
        result: Result<u32, (String, bool)>,
    ) -> impl std::future::Future<Output = (usize, Result<u32, (String, bool)>)> {
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            (rank, result)
        }
    }

    #[tokio::test]
    async fn preferred_race_rank_zero_wins_immediately() {
        let pending = FuturesUnordered::new();
        pending.push(fake_race_attempt(0, Duration::ZERO, Ok(1)));
        pending.push(fake_race_attempt(1, Duration::ZERO, Ok(2)));
        let outcome = super::race_preferred(pending, vec![0, 1], Duration::from_secs(5)).await;
        assert_eq!(outcome.winner, Some((0, 1)));
        assert!(outcome.errors.is_empty());
        assert_eq!(outcome.superseded, vec![1]);
    }

    #[tokio::test]
    async fn preferred_race_better_wins_within_grace() {
        let pending = FuturesUnordered::new();
        pending.push(fake_race_attempt(1, Duration::ZERO, Ok(2)));
        pending.push(fake_race_attempt(0, Duration::from_millis(100), Ok(1)));
        let outcome = super::race_preferred(pending, vec![0, 1], Duration::from_secs(5)).await;
        assert_eq!(outcome.winner, Some((0, 1)));
        assert_eq!(outcome.superseded, vec![1]);
    }

    #[tokio::test]
    async fn preferred_race_grace_expiry_takes_provisional() {
        let pending = FuturesUnordered::new();
        pending.push(fake_race_attempt(1, Duration::ZERO, Ok(2)));
        pending.push(fake_race_attempt(0, Duration::from_secs(60), Ok(1)));
        let outcome =
            super::race_preferred(pending, vec![0, 1], Duration::from_millis(500)).await;
        assert_eq!(outcome.winner, Some((1, 2)));
        assert_eq!(outcome.superseded, vec![0]);
    }

    #[tokio::test]
    async fn preferred_race_all_fail_reports_errors_and_identity() {
        let pending = FuturesUnordered::new();
        pending.push(fake_race_attempt(
            0,
            Duration::ZERO,
            Err(("id-mismatch".to_owned(), true)),
        ));
        pending.push(fake_race_attempt(
            1,
            Duration::ZERO,
            Err(("boom".to_owned(), false)),
        ));
        let outcome = super::race_preferred(pending, vec![0, 1], Duration::from_secs(5)).await;
        assert!(outcome.winner.is_none());
        assert_eq!(outcome.errors.len(), 2);
        assert_eq!(outcome.identity_error.as_deref(), Some("id-mismatch"));
        assert!(outcome.superseded.is_empty());
    }

    #[tokio::test]
    async fn preferred_race_early_exit_skips_grace_wait() {
        let pending = FuturesUnordered::new();
        pending.push(fake_race_attempt(1, Duration::ZERO, Ok(2)));
        pending.push(fake_race_attempt(
            0,
            Duration::ZERO,
            Err(("nope".to_owned(), false)),
        ));
        pending.push(fake_race_attempt(2, Duration::from_secs(60), Ok(3)));
        let start = std::time::Instant::now();
        let outcome = super::race_preferred(pending, vec![0, 1, 2], Duration::from_secs(5)).await;
        assert_eq!(outcome.winner, Some((1, 2)));
        assert_eq!(outcome.superseded, vec![2]);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "race waited out the grace: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn cli_path_signals_loss_and_rtt() {
        use bonded_core::transport::WireStats;
        use std::collections::HashMap;
        // Path 0: QUIC with loss 3/100 and a measured RTT.
        // Path 1: TCP (no QUIC counters) and no RTT yet.
        // Path 2: QUIC with no packets sent yet (no rate).
        // Path 3: TCP with retransmits: 3 retrans / 103 data
        // segments -> 3 lost per 100 first transmissions.
        // Path 4: both counter pairs — QUIC wins (3/100), the
        // TCP counters would read 50 retrans / 50 first-sent.
        // Path 5: degenerate TCP counters — every data segment a
        // retransmission — no denominator, so no rate.
        let stats = vec![
            Some(WireStats {
                quic_lost_packets: Some(3),
                quic_sent_packets: Some(100),
                ..Default::default()
            }),
            Some(WireStats {
                quic_lost_packets: None,
                quic_sent_packets: None,
                ..Default::default()
            }),
            Some(WireStats {
                quic_lost_packets: Some(0),
                quic_sent_packets: Some(0),
                ..Default::default()
            }),
            Some(WireStats {
                tcp_retrans_segments: Some(3),
                tcp_data_segments: Some(103),
                ..Default::default()
            }),
            Some(WireStats {
                quic_lost_packets: Some(3),
                quic_sent_packets: Some(100),
                tcp_retrans_segments: Some(50),
                tcp_data_segments: Some(100),
                ..Default::default()
            }),
            Some(WireStats {
                tcp_retrans_segments: Some(100),
                tcp_data_segments: Some(100),
                ..Default::default()
            }),
        ];
        let mut rtt = HashMap::new();
        rtt.insert(0, 12u64);
        // No recent-loss window fed here: every recent rate is
        // unknown, never a fabricated 0.
        let signals = super::cli_path_signals(&stats, &rtt, &[]);
        assert_eq!(signals.len(), 6);
        // Path 0: RTT 12 ms, loss 3/100, no grade (the CLI has no
        // grader — grades stay unknown).
        assert_eq!(signals[0].rtt_ms, Some(12));
        assert_eq!(signals[0].loss_rate, Some(0.03));
        assert_eq!(signals[0].grade, None);
        assert_eq!(signals[0].recent_loss_rate, None);
        assert!(!signals[0].paused);
        // Path 1: nothing measured yet — all unknown, never a
        // fabricated 0.
        assert_eq!(signals[1].rtt_ms, None);
        assert_eq!(signals[1].loss_rate, None);
        assert_eq!(signals[1].grade, None);
        assert_eq!(signals[1].recent_loss_rate, None);
        // Path 2: no packets sent, so no loss rate exists.
        assert_eq!(signals[2].rtt_ms, None);
        assert_eq!(signals[2].loss_rate, None);
        // Path 3: TCP retransmit rate, 3 per 100 first-sent.
        assert_eq!(signals[3].rtt_ms, None);
        assert_eq!(signals[3].loss_rate, Some(0.03));
        assert_eq!(signals[3].grade, None);
        // Path 4: QUIC wins over TCP when both are present.
        assert_eq!(signals[4].loss_rate, Some(0.03));
        // Path 5: no first transmissions, so no loss rate exists.
        assert_eq!(signals[5].loss_rate, None);
        // A transport with no wire stats at all is all-unknown.
        let signals = super::cli_path_signals(&[None], &HashMap::new(), &[]);
        assert_eq!(signals.len(), 1);
        assert_eq!(signals[0].rtt_ms, None);
        assert_eq!(signals[0].loss_rate, None);
        assert_eq!(signals[0].grade, None);
        assert_eq!(signals[0].recent_loss_rate, None);
        assert!(!signals[0].paused);
    }

    #[test]
    fn cli_path_signals_carries_recent_loss() {
        // 4.121 slice 5: the windowed recent loss rides along
        // beside the cumulative rate. Leg 0 (TCP) reads its window
        // rate (6%); leg 1 (QUIC) has no window rate. A recent
        // slice shorter than the wire-stats list pads with None.
        use bonded_core::transport::WireStats;
        use std::collections::HashMap;
        let stats = vec![
            Some(WireStats {
                tcp_retrans_segments: Some(6),
                tcp_data_segments: Some(106),
                ..Default::default()
            }),
            Some(WireStats {
                quic_lost_packets: Some(1),
                quic_sent_packets: Some(100),
                ..Default::default()
            }),
        ];
        let signals = super::cli_path_signals(&stats, &HashMap::new(), &[Some(0.06)]);
        assert_eq!(signals[0].recent_loss_rate, Some(0.06));
        assert_eq!(signals[0].loss_rate, Some(0.06));
        assert_eq!(signals[1].recent_loss_rate, None);
        assert_eq!(signals[1].loss_rate, Some(0.01));
        assert!(!signals[0].paused);
        assert!(!signals[1].paused);
    }

    fn tcp_wire_stats(retrans: u64, segs: u64) -> Option<bonded_core::transport::WireStats> {
        Some(bonded_core::transport::WireStats {
            tcp_retrans_segments: Some(retrans),
            tcp_data_segments: Some(segs),
            ..Default::default()
        })
    }

    #[test]
    fn tcp_recent_loss_window_empty_is_all_none() {
        let mut window = super::TcpRecentLossWindow::default();
        assert_eq!(window.rates(1_000, 2), vec![None, None]);
    }

    #[test]
    fn tcp_recent_loss_window_known_deltas_give_expected_rate() {
        let mut window = super::TcpRecentLossWindow::default();
        // Tick 1 baselines both legs; tick 2 deltas them in.
        // Leg 0: 25 retrans / 1025 segs -> 25 first transmissions
        // lost per 1000 sent. Leg 1: traffic, no retransmits ->
        // exactly 0.
        window.record(1_000, &[tcp_wire_stats(0, 0), tcp_wire_stats(0, 0)]);
        window.record(
            1_000,
            &[tcp_wire_stats(25, 1_025), tcp_wire_stats(0, 500)],
        );
        assert_eq!(window.rates(1_000, 2), vec![Some(0.025), Some(0.0)]);
    }

    #[test]
    fn tcp_recent_loss_window_all_retransmit_is_none() {
        let mut window = super::TcpRecentLossWindow::default();
        window.record(1_000, &[tcp_wire_stats(0, 0)]);
        window.record(1_000, &[tcp_wire_stats(100, 100)]);
        assert_eq!(window.rates(1_000, 1), vec![None]);
    }

    #[test]
    fn tcp_recent_loss_window_prunes_buckets_older_than_10s() {
        let mut window = super::TcpRecentLossWindow::default();
        window.record(1_000, &[tcp_wire_stats(0, 0), tcp_wire_stats(0, 0)]);
        window.record(1_000, &[tcp_wire_stats(7, 107), tcp_wire_stats(0, 100)]);
        window.record(1_005, &[tcp_wire_stats(7, 107), tcp_wire_stats(3, 203)]);
        // At t=1009 both seconds are inside the 10 s window:
        // leg 0 7/100, leg 1 3/200.
        assert_eq!(window.rates(1_009, 2), vec![Some(0.07), Some(0.015)]);
        // At t=1010 the t=1000 bucket is exactly 10 s old and
        // leaves the window; the t=1005 bucket stays: leg 0 has
        // no deltas left, leg 1 3/100.
        assert_eq!(window.rates(1_010, 2), vec![None, Some(0.03)]);
        // At t=1015 the t=1005 bucket is 10 s old too: the
        // window is empty and every rate is None again.
        assert_eq!(window.rates(1_015, 2), vec![None, None]);
    }

    #[test]
    fn tcp_recent_loss_window_counter_reset_rebaselines() {
        let mut window = super::TcpRecentLossWindow::default();
        window.record(1_000, &[tcp_wire_stats(10, 1_010)]);
        window.record(1_001, &[tcp_wire_stats(20, 2_020)]);
        assert_eq!(window.rates(1_001, 1), vec![Some(0.01)]);
        // Counter reset (a re-dial restarts from zero): saturates
        // to a zero delta and re-baselines, never a negative one.
        window.record(1_002, &[tcp_wire_stats(0, 0)]);
        assert_eq!(window.rates(1_002, 1), vec![Some(0.01)]);
        // New traffic after the reset deltas from the new base:
        // the window holds (10, 1010) + (5, 505) -> 15/1500.
        window.record(1_003, &[tcp_wire_stats(5, 505)]);
        assert_eq!(window.rates(1_003, 1), vec![Some(0.01)]);
    }

    #[test]
    fn tcp_recent_loss_window_unmeasured_clears_baseline() {
        let mut window = super::TcpRecentLossWindow::default();
        window.record(1_000, &[tcp_wire_stats(10, 1_010)]);
        window.record(1_001, &[tcp_wire_stats(20, 2_020)]);
        assert_eq!(window.rates(1_001, 1), vec![Some(0.01)]);
        // Counters go unmeasured: the baseline clears.
        window.record(1_002, &[None]);
        // A later measurement cannot delta against the stale base
        // — it only baselines — and the old bucket has aged out
        // of the window by then, so there is no rate until new
        // deltas arrive.
        window.record(1_012, &[tcp_wire_stats(5, 505)]);
        assert_eq!(window.rates(1_012, 1), vec![None]);
        window.record(1_013, &[tcp_wire_stats(10, 1_010)]);
        assert_eq!(window.rates(1_013, 1), vec![Some(0.01)]);
    }

    #[test]
    fn tcp_recent_loss_window_ignores_quic_legs() {
        let mut window = super::TcpRecentLossWindow::default();
        let quic = Some(bonded_core::transport::WireStats {
            quic_lost_packets: Some(3),
            quic_sent_packets: Some(100),
            ..Default::default()
        });
        window.record(1_000, &[quic]);
        window.record(1_001, &[quic]);
        assert_eq!(
            window.rates(1_001, 1),
            vec![None],
            "a QUIC leg has no TCP window records, so no recent rate"
        );
    }

    // ── Platform hooks (4.117 slice 3) ─────────────────────────────
    // Each trait method is covered through a real call site, not a
    // direct trait call: the socket-prepare helper, the bootstrap
    // dial, the QUIC / websocket socket builders, the resolvers, and
    // the TUN delivery helper the packet loop uses.

    #[test]
    fn prepare_bound_socket_binds_to_network_then_protects() {
        let hooks = FakePlatformHooks::default();
        prepare_bound_socket_for_connect(&hooks, 42, "10.0.0.5", "QUIC")
            .expect("prepare should succeed");
        assert_eq!(
            hooks.calls(),
            vec![
                HookCall::BindToNetwork(42, "10.0.0.5".to_owned()),
                HookCall::ProtectFd(42),
            ]
        );
    }

    #[test]
    fn prepare_bound_socket_fails_before_protect_when_bind_fails() {
        let hooks = FakePlatformHooks::default();
        hooks.set_bind_ok(false);
        let err = prepare_bound_socket_for_connect(&hooks, 42, "10.0.0.5", "QUIC")
            .expect_err("failed bind must fail prepare");
        assert!(
            err.to_string().contains(
                "failed to bind QUIC socket to Android network for bind address 10.0.0.5 (fd=42)"
            ),
            "unexpected error: {err:#}"
        );
        // The bind failure aborts before protect runs.
        assert_eq!(
            hooks.calls(),
            vec![HookCall::BindToNetwork(42, "10.0.0.5".to_owned())]
        );
    }

    #[test]
    fn prepare_bound_socket_fails_when_protect_fails() {
        let hooks = FakePlatformHooks::default();
        hooks.set_protect_ok(false);
        let err = prepare_bound_socket_for_connect(&hooks, 42, "10.0.0.5", "QUIC")
            .expect_err("failed protect must fail prepare");
        assert!(
            err.to_string().contains(
                "failed to protect QUIC socket from VPN capture for bind address 10.0.0.5 (fd=42)"
            ),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            hooks.calls(),
            vec![
                HookCall::BindToNetwork(42, "10.0.0.5".to_owned()),
                HookCall::ProtectFd(42),
            ]
        );
    }

    #[test]
    fn prepare_bound_socket_skips_calls_when_unconfigured() {
        let hooks = FakePlatformHooks::default();
        hooks.set_has_protect(false);
        hooks.set_has_network_bind(false);
        prepare_bound_socket_for_connect(&hooks, 42, "10.0.0.5", "QUIC")
            .expect("unconfigured hooks must succeed");
        assert!(hooks.calls().is_empty());
    }

    #[tokio::test]
    async fn bootstrap_tcp_resolves_then_protects_before_dialing() {
        let hooks = FakePlatformHooks::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener should bind");
        let addr = listener.local_addr().expect("addr should resolve");
        let stream = connect_bootstrap_tcp("127.0.0.1", addr.port(), &hooks)
            .await
            .expect("bootstrap dial should connect");
        drop(stream);
        // The server side sees the dial.
        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("server should see the dial")
            .expect("accept should succeed");
        drop(accepted);
        // Resolve first, then protect — before the connect completed.
        let calls = hooks.calls();
        assert_eq!(calls.len(), 2, "unexpected calls: {calls:?}");
        assert_eq!(calls[0], HookCall::ResolveHost(format!("127.0.0.1:{}", addr.port())));
        assert!(
            matches!(&calls[1], HookCall::ProtectFd(fd) if *fd >= 0),
            "unexpected calls: {calls:?}"
        );
    }

    #[tokio::test]
    async fn bootstrap_tcp_refuses_to_dial_when_protect_fails() {
        let hooks = FakePlatformHooks::default();
        hooks.set_protect_ok(false);
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener should bind");
        let addr = listener.local_addr().expect("addr should resolve");
        let err = connect_bootstrap_tcp("127.0.0.1", addr.port(), &hooks)
            .await
            .expect_err("failed protect must fail the dial");
        assert!(
            err.to_string().contains("failed to protect bootstrap socket"),
            "unexpected error: {err:#}"
        );
        // No dial was attempted: nothing arrives at the listener.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "a connection arrived despite the failed protect"
        );
    }

    #[test]
    fn quic_udp_socket_binds_to_network_before_protect() {
        let hooks = FakePlatformHooks::default();
        let socket = bind_quic_udp_socket(
            SocketAddr::new(IpAddr::V4([127, 0, 0, 1].into()), 0),
            &hooks,
        )
        .expect("loopback QUIC socket should bind");
        drop(socket);
        let calls = hooks.calls();
        assert_eq!(calls.len(), 2, "unexpected calls: {calls:?}");
        let (bind_fd, protect_fd) = match (&calls[0], &calls[1]) {
            (HookCall::BindToNetwork(bfd, key), HookCall::ProtectFd(pfd)) => {
                assert_eq!(key, "127.0.0.1");
                (*bfd, *pfd)
            }
            _ => panic!("unexpected calls: {calls:?}"),
        };
        assert_eq!(bind_fd, protect_fd, "bind and protect must use the same fd");
        assert!(bind_fd >= 0);
    }

    #[tokio::test]
    async fn websocket_tcp_socket_binds_and_protects() {
        let hooks = FakePlatformHooks::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener should bind");
        let addr = listener.local_addr().expect("addr should resolve");
        let stream = connect_websocket_tcp_socket(
            addr,
            Some(IpAddr::V4([127, 0, 0, 1].into())),
            &hooks,
        )
        .await
        .expect("websocket TCP dial should connect");
        drop(stream);
        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .expect("server should see the dial")
            .expect("accept should succeed");
        drop(accepted);
        let calls = hooks.calls();
        assert_eq!(calls.len(), 2, "unexpected calls: {calls:?}");
        let (bind_fd, protect_fd) = match (&calls[0], &calls[1]) {
            (HookCall::BindToNetwork(bfd, key), HookCall::ProtectFd(pfd)) => {
                assert_eq!(key, "127.0.0.1");
                (*bfd, *pfd)
            }
            _ => panic!("unexpected calls: {calls:?}"),
        };
        assert_eq!(bind_fd, protect_fd, "bind and protect must use the same fd");
    }

    #[tokio::test]
    async fn resolve_server_address_goes_through_hooks() {
        let hooks = FakePlatformHooks::default();
        let addr = resolve_server_address("127.0.0.1:443", Some(IpAddr::V4([127, 0, 0, 1].into())), &hooks)
            .await
            .expect("loopback should resolve");
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 443)));
        assert_eq!(hooks.calls(), vec![HookCall::ResolveHost("127.0.0.1:443".to_owned())]);
    }

    #[tokio::test]
    async fn resolve_quic_host_goes_through_hooks() {
        let hooks = FakePlatformHooks::default();
        let addr = resolve_quic_host("127.0.0.1", 443, &hooks)
            .await
            .expect("loopback should resolve");
        assert_eq!(addr, SocketAddr::from(([127, 0, 0, 1], 443)));
        assert_eq!(hooks.calls(), vec![HookCall::ResolveHost("127.0.0.1:443".to_owned())]);
    }

    #[tokio::test]
    async fn deliver_inbound_to_tun_writes_exact_bytes() {
        let hooks = FakePlatformHooks::default();
        let packet = vec![0x45u8, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];
        deliver_inbound_to_tun(&hooks, &packet).await.expect("fake tun write should succeed");
        assert_eq!(hooks.calls(), vec![HookCall::TunWrite(packet)]);
    }
}
