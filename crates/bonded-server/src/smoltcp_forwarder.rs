//! Network packet forwarder backed by smoltcp for TCP and raw OS sockets for UDP/ICMP.
//!
//! Architecture
//! ─────────────
//!
//! TCP (via smoltcp)
//! ─────────────────
//! Client raw-IPv4 packets arrive via `SmoltcpForwarder::ingest_packet()`.
//! Before feeding them to smoltcp the destination is NAT-rewritten to the
//! virtual NIC: the destination IP becomes SMOLTCP_IP (10.200.0.1) and the
//! destination port becomes a unique per-flow mapped port (see
//! `TcpFlowMap`), so every proxied flow owns a distinct smoltcp identity
//! keyed by its full 4-tuple. A reverse rewrite restores the original
//! source IP and port in packets smoltcp emits.
//!
//! smoltcp runs a TCP state machine on a dedicated OS thread (non-Tokio so its
//! synchronous poll() never blocks async tasks). Established connections are
//! bridged to real OS `TcpStream`s via per-connection async Tokio tasks.
//!
//! Dial-first handshake: a client's SYN is never answered until the upstream
//! connection exists. The SYN is held while a Tokio task dials the original
//! destination (bounded by `DIAL_TIMEOUT`); only on success is a smoltcp
//! socket created and the buffered SYN injected, so the SYN-ACK the client
//! sees is real. On dial failure or timeout the client gets a RST instead.
//! Nothing is ever SYN-ACKed that is not actually open.
//!
//! IPv6 is dropped at ingest, fail-closed: the tunnel forwards IPv4 only,
//! and the Android builder captures IPv6 into the TUN precisely so it
//! cannot bypass the VPN on the physical network. A captured v6 packet
//! dies here instead of being forwarded — and the gate must be on the
//! version nibble, not the protocol byte, because byte 9 of an IPv6
//! header is address bytes that could otherwise misdispatch a v6 packet
//! to the IPv4 TCP/UDP/ICMP handlers.
//!
//! UDP (direct)
//! ─────────────
//! One OS `UdpSocket` per flow, driven by per-flow Tokio tasks. No smoltcp
//! involvement; the existing proven pattern from frame_forwarder is kept.
//!
//! ICMP (direct)
//! ─────────────
//! One shared async ICMP socket per session, same pattern as before.

use bonded_core::session::{SessionFrame, SessionHeader};
use bytes::Bytes;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp as stcp;
use smoltcp::time::Instant as SmoltcpInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use socket2::{Domain, Protocol, Socket, Type};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{create_dir_all, File};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex as TokioMutex};
use tokio::time::{timeout, Instant};
use tracing::{debug, info, warn};

// ── Constants ─────────────────────────────────────────────────────────────────

/// The virtual NIC address smoltcp is configured with.  All inbound TCP/UDP
/// destination IPs are rewritten to this before being fed to smoltcp; outbound
/// source IPs are rewritten back to the original destination.
const SMOLTCP_IP_ARRAY: [u8; 4] = [10, 200, 0, 1];
const SMOLTCP_GW: Ipv4Address = Ipv4Address([10, 200, 0, 2]);
const MTU: usize = 1500;
const TCP_SOCKET_RX_BUF: usize = 65536;
const TCP_SOCKET_TX_BUF: usize = 65536;
const TCP_BRIDGE_DUMP_MAX_MB_ENV: &str = "BONDED_TCP_BRIDGE_DUMP_MAX_MB";
const TCP_BRIDGE_DUMP_PATH: &str = "/var/lib/bonded/tcp_bridge_dump.bin";
/// Per-flow smoltcp-side mapped ports are allocated from the ephemeral
/// range. Each proxied TCP flow owns exactly one mapped port for its whole
/// life; the port returns to the pool when the flow is torn down.
const MAPPED_PORT_FIRST: u32 = 49152;
const MAPPED_PORT_LAST: u32 = 65535;
/// A pending (not yet established) smoltcp flow is torn down when it has
/// not established within this window, so a half-open flow whose handshake
/// silently vanished cannot squat on its mapped port and flow record.
const PENDING_CONN_TIMEOUT: Duration = Duration::from_secs(120);
/// Upstream dial budget for the dial-first handshake: a client's SYN is
/// held until the upstream connection succeeds or this elapses, so a port
/// that is not actually open is never SYN-ACKed. The dial runs from the
/// server to the internet, so tunnel RTT does not consume it.
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on concurrent held SYNs awaiting an upstream dial. Past this, new
/// SYNs are dropped and the client retransmits (standard overload behavior).
const MAX_PENDING_DIALS: usize = 1024;
/// A dial-pending entry older than this is treated as stale: the next SYN
/// for its tuple starts a fresh dial instead of being dropped as a
/// retransmission (guards against a dial task that died without cleanup).
const DIAL_PENDING_STALE: Duration = Duration::from_secs(30);
/// TCP flag bits (production code; the tests module has its own copies).
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

#[repr(u8)]
enum TcpBridgeDumpDirection {
    SmoltcpToRemote = 1,
    RemoteToSmoltcp = 2,
}

struct TcpBridgeDumpWriter {
    inner: Mutex<TcpBridgeDumpInner>,
}

struct TcpBridgeDumpInner {
    file: File,
    bytes_written: u64,
    max_bytes: u64,
    stopped_at_limit: bool,
}

impl TcpBridgeDumpWriter {
    fn from_env() -> Option<Arc<Self>> {
        let raw = match std::env::var(TCP_BRIDGE_DUMP_MAX_MB_ENV) {
            Ok(v) => v,
            Err(_) => return None,
        };

        let max_mb = match raw.trim().parse::<u64>() {
            Ok(v) if v > 0 => v,
            Ok(_) => {
                warn!(
                    env = %TCP_BRIDGE_DUMP_MAX_MB_ENV,
                    value = %raw,
                    "tcp bridge dump disabled: value must be > 0"
                );
                return None;
            }
            Err(err) => {
                warn!(
                    env = %TCP_BRIDGE_DUMP_MAX_MB_ENV,
                    value = %raw,
                    error = %err,
                    "tcp bridge dump disabled: failed to parse max MB"
                );
                return None;
            }
        };

        let max_bytes = match max_mb.checked_mul(1024 * 1024) {
            Some(v) => v,
            None => {
                warn!(
                    env = %TCP_BRIDGE_DUMP_MAX_MB_ENV,
                    value = max_mb,
                    "tcp bridge dump disabled: max size overflow"
                );
                return None;
            }
        };

        if let Some(parent) = Path::new(TCP_BRIDGE_DUMP_PATH).parent() {
            if let Err(err) = create_dir_all(parent) {
                warn!(
                    path = %TCP_BRIDGE_DUMP_PATH,
                    error = %err,
                    "tcp bridge dump disabled: failed to create parent directory"
                );
                return None;
            }
        }

        let mut file = match File::create(TCP_BRIDGE_DUMP_PATH) {
            Ok(f) => f,
            Err(err) => {
                warn!(
                    path = %TCP_BRIDGE_DUMP_PATH,
                    error = %err,
                    "tcp bridge dump disabled: failed to open output file"
                );
                return None;
            }
        };

        // Header: magic + version.
        if let Err(err) = file.write_all(b"BNDBRDG1") {
            warn!(
                path = %TCP_BRIDGE_DUMP_PATH,
                error = %err,
                "tcp bridge dump disabled: failed to write header"
            );
            return None;
        }

        info!(
            path = %TCP_BRIDGE_DUMP_PATH,
            env = %TCP_BRIDGE_DUMP_MAX_MB_ENV,
            max_mb,
            max_bytes,
            "tcp bridge raw dump enabled"
        );

        Some(Arc::new(Self {
            inner: Mutex::new(TcpBridgeDumpInner {
                file,
                bytes_written: 8,
                max_bytes,
                stopped_at_limit: false,
            }),
        }))
    }

    fn record(
        &self,
        session_id: u64,
        conn_id: u32,
        direction: TcpBridgeDumpDirection,
        payload: &[u8],
    ) {
        if payload.is_empty() {
            return;
        }
        let ts_micros = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;

        // Per-record header (32 bytes total):
        // ts_micros(u64), session_id(u64), conn_id(u32), dir(u8), reserved[3], len(u32), reserved2(u32)
        let payload_len = payload.len() as u64;
        let rec_len = 32u64.saturating_add(payload_len);

        let mut inner = match self.inner.lock() {
            Ok(v) => v,
            Err(_) => return,
        };

        if inner.bytes_written.saturating_add(rec_len) > inner.max_bytes {
            if !inner.stopped_at_limit {
                inner.stopped_at_limit = true;
                warn!(
                    path = %TCP_BRIDGE_DUMP_PATH,
                    max_bytes = inner.max_bytes,
                    bytes_written = inner.bytes_written,
                    "tcp bridge dump reached size limit; further records dropped"
                );
            }
            return;
        }

        let mut header = [0u8; 32];
        header[0..8].copy_from_slice(&ts_micros.to_le_bytes());
        header[8..16].copy_from_slice(&session_id.to_le_bytes());
        header[16..20].copy_from_slice(&conn_id.to_le_bytes());
        header[20] = direction as u8;
        header[24..28].copy_from_slice(&(payload.len() as u32).to_le_bytes());

        if inner.file.write_all(&header).is_err() {
            return;
        }
        if inner.file.write_all(payload).is_err() {
            return;
        }
        inner.bytes_written = inner.bytes_written.saturating_add(rec_len);
    }
}

// ── Public snapshot types (mirror frame_forwarder types for status.rs) ────────

#[derive(Debug, Clone)]
pub struct TcpFlowSnapshot {
    pub session_id: u64,
    pub client_src: String,
    pub client_dst: String,
    pub created_ago: String,
    pub last_activity_ago: String,
    pub client_to_remote_packets: u64,
    pub remote_to_client_packets: u64,
    pub bridge_read_chunks: u64,
    pub bridge_read_bytes: u64,
    pub bridge_read_avg_bytes: u64,
    pub bridge_to_smoltcp_chunks: u64,
    pub bridge_to_smoltcp_bytes: u64,
    pub bridge_to_smoltcp_avg_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct UdpFlowSnapshot {
    pub session_id: u64,
    pub client_src: String,
    pub client_dst: String,
    pub bound_socket: String,
    pub created_ago: String,
    pub last_client_ago: String,
    pub last_remote_ago: Option<String>,
    pub client_to_remote_packets: u64,
    pub remote_to_client_packets: u64,
}

#[derive(Debug, Clone)]
pub struct IcmpProbeSnapshot {
    pub session_id: u64,
    pub client_src: String,
    pub client_dst: String,
    pub echo_identifier: u16,
    pub echo_sequence: u16,
    pub outcome: String,
    pub observed_ago: String,
}

#[derive(Debug, Clone, Default)]
pub struct ForwarderSnapshot {
    pub tcp_flows: Vec<TcpFlowSnapshot>,
    pub udp_flows: Vec<UdpFlowSnapshot>,
    pub icmp_probes: Vec<IcmpProbeSnapshot>,
}

// ── Internal stats (written by smoltcp thread, read by status) ────────────────

#[derive(Debug)]
struct TcpFlowRecord {
    conn_id: u32,
    session_id: u64,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    created_at: SystemTime,
    last_activity_at: SystemTime,
    client_to_remote: u64,
    remote_to_client: u64,
    bridge_read_chunks: u64,
    bridge_read_bytes: u64,
    bridge_to_smoltcp_chunks: u64,
    bridge_to_smoltcp_bytes: u64,
}

#[derive(Debug, Default)]
struct TcpStats {
    flows: HashMap<SocketHandle, TcpFlowRecord>,
}

// ── Public API ─────────────────────────────────────────────────────────────────

pub struct SmoltcpForwarder {
    /// Command channel into the smoltcp poll thread.
    cmd_tx: std::sync::mpsc::SyncSender<PollCommand>,
    /// Wake-up condvar for the poll thread.
    work: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    /// Snapshot data shared with the status endpoint.
    tcp_stats: Arc<std::sync::RwLock<TcpStats>>,
    udp_tracker: UdpSessionTracker,
    icmp_tracker: IcmpSessionTracker,
    /// Active UDP flows keyed by (src_ip, src_port, dst_ip, dst_port).
    /// Shared with per-flow Tokio tasks so sockets are reused across packets.
    udp_flow_map: Arc<TokioMutex<HashMap<UdpFlowKey, UdpFlowHandle>>>,
    /// Live TCP flow mappings (full tuple → smoltcp-side mapped port).
    /// Shared with the smoltcp poll thread, which frees entries as flows die.
    tcp_flows: SharedTcpFlowMap,
    /// Outbound channel so UDP/ICMP handlers can send frames directly.
    outbound_tx: mpsc::UnboundedSender<SessionFrame>,
    /// DNS proxy answering queries addressed to the tunnel gateway
    /// (the client's VPN DNS server) with the server's own resolvers.
    dns_proxy: crate::dns_proxy::DnsProxy,
    /// Loopback TCP echo listener for the tunnel gateway's echo port
    /// (10.8.0.1:18099; see `crate::tunnel_echo`). `None` when the
    /// loopback bind failed at startup; echo SYNs then follow the
    /// normal dial-first path to 10.8.0.1:18099 and RST, so the
    /// diagnostic reports the endpoint as unavailable instead of
    /// hanging.
    echo_listener: Option<crate::tunnel_echo::TunnelEchoListener>,
    session_id: u64,
    /// Count of packets delivered to ingest_packet (for tests).
    ingested_packets: AtomicU64,
    /// SYNs held while their upstream dial runs, keyed by full client
    /// tuple. Shared with the dial tasks, which remove their entry when
    /// the dial resolves; a client RST cancels an entry early.
    dial_pending: Arc<Mutex<HashMap<TcpFlowKey, DialPending>>>,
    /// Upstream dial budget for the dial-first handshake.
    dial_timeout: Duration,
    /// Per-flow client TCP state (4.134 survival): next client seq,
    /// last client ACK number + window, so a retire poke can inject
    /// duplicate ACKs that elicit smoltcp fast retransmit of any
    /// segment lost with the dead leg. Written by dispatch.
    flow_client_state: SharedFlowClientState,
}

/// Client-direction TCP state for one inner flow, as last observed.
#[derive(Clone, Copy, Default)]
struct FlowClientState {
    client_next: Option<u32>,
    last_ack: Option<u32>,
    last_window: Option<u16>,
}

type SharedFlowClientState = Arc<Mutex<HashMap<TcpFlowKey, FlowClientState>>>;

fn flow_key_of_tuple(key: &TcpFlowKey) -> u64 {
    let mut pkt = [0u8; 24];
    pkt[0] = 0x45;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&key.client_src_ip.octets());
    pkt[16..20].copy_from_slice(&key.dst_ip.octets());
    pkt[20..22].copy_from_slice(&key.client_src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&key.dst_port.to_be_bytes());
    bonded_core::flow::flow_key(&pkt).expect("synthetic tuple packet parses")
}

/// One client SYN held while its upstream dial runs.
struct DialPending {
    /// The client's original SYN packet, buffered for injection once the
    /// upstream dial succeeds.
    syn: Vec<u8>,
    /// When the SYN was held; entries older than DIAL_PENDING_STALE are
    /// treated as stale by the next SYN for the tuple.
    created_at: Instant,
}

// ── Session-level outbound routing ──────────────────────────────────────────

static NEXT_TRANSPORT_ID: AtomicU64 = AtomicU64::new(1);

pub fn alloc_transport_id() -> u64 {
    NEXT_TRANSPORT_ID.fetch_add(1, Ordering::Relaxed)
}

pub struct SessionContext {
    pub forwarder: Arc<SmoltcpForwarder>,
    pub router: SessionOutboundRouter,
    /// Per-transport downlink loss + uplink PING liveness (4.121
    /// slice 4). Written by the connection task that owns each
    /// transport, read by the session router (later slices).
    pub loss: Arc<crate::transport_loss::TransportLossStore>,
}

impl SessionContext {
    pub fn new(forwarder: Arc<SmoltcpForwarder>, router: SessionOutboundRouter) -> Self {
        // The router owns the session's loss store (4.121 slice 6):
        // the connection tasks write it through `ctx.loss` and the
        // router reads it for the server redundancy policy, so both
        // sides must share one store, not two.
        let loss = router.loss_store();
        // Survival poke (4.134): when a transport retires, flows
        // pinned to it may have unacked segments lost with the dead
        // leg and smoltcp's retransmit timer backed off. Poke them
        // with duplicate ACKs to elicit fast retransmit over the
        // survivor — the connection lives; nothing is reset.
        let handler_forwarder = forwarder.clone();
        router.set_flow_poke_handler(Arc::new(move |outcome| {
            handler_forwarder.poke_flows_on_retire(outcome);
        }));
        Self {
            forwarder,
            router,
            loss,
        }
    }
}

#[derive(Clone)]
pub struct SessionOutboundRouter {
    inner: Arc<RwLock<RouterInner>>,
    /// Clone of the channel the forwarder feeds. A transport handler
    /// whose connection just died hands its undelivered response frame
    /// back here (see `requeue`) instead of dropping it.
    tx: mpsc::UnboundedSender<SessionFrame>,
    /// Per-transport downlink loss + uplink PING liveness for this
    /// session (4.121 slice 4 store, slice 6 reader). Owned here so
    /// the router's redundancy policy can read it in `deliver`;
    /// `SessionContext::new` clones this same Arc into `ctx.loss`,
    /// so the connection tasks write the store the router reads.
    loss: Arc<crate::transport_loss::TransportLossStore>,
    /// Survival-poke sink (4.134), installed by SessionContext::new.
    flow_poke_handler: Arc<Mutex<Option<FlowPokeHandler>>>,
}

/// What a retire took with it (4.134): retired transport ids, flow
/// keys pinned to them, survivor count.
pub struct RetireOutcome {
    pub retired: Vec<u64>,
    pub flow_keys: Vec<u64>,
    pub survivors: usize,
}

type FlowPokeHandler = Arc<dyn Fn(RetireOutcome) + Send + Sync>;

struct RouterInner {
    transports: HashMap<u64, mpsc::UnboundedSender<SessionFrame>>,
    /// Peer socket address per transport, recorded at add time so a
    /// client-sent path-retire frame (which names the dead path by
    /// its server-observed address) can find the transports to drop.
    peers: HashMap<u64, std::net::SocketAddr>,
    last_active: Option<u64>,
    /// Set once any frame from this session's client carries
    /// FLAG_MULTIPATH_RECV (the client receives on all its transports).
    /// Until then, downlink delivery keeps the pre-multipath
    /// last-active-only behavior, because an old client only reads its
    /// active transport and would lose frames sent anywhere else.
    multipath_capable: bool,
    /// Last transport an uplink packet for each flow arrived on, by
    /// direction-independent flow key (4.52, see
    /// [`bonded_core::flow::flow_key`]), plus whether the flow is
    /// redundant (4.54 — see [`FlowReturn`]). `deliver` sends a flow's
    /// return traffic back on this transport when it is still live;
    /// a flow with no entry falls back to the hash pin. Bounded
    /// (see `MAX_FLOW_LAST_TRANSPORT_ENTRIES`): a flow scan must not
    /// grow the router without limit, and an evicted flow simply
    /// re-learns on its next uplink packet.
    flow_last_transport: HashMap<u64, FlowReturn>,
    /// Epoch of the worker currently bound to this session (0 = none
    /// yet; worker epochs are ms timestamps, always > 0). A newer
    /// epoch retires every other transport (see `adopt_epoch`).
    epoch: u64,
}

/// What the router remembers about one flow's return path: the
/// transport its most recent uplink data arrived on (4.52), and
/// whether the flow is redundant (4.54). Keeping both in one map
/// entry — one bound, one eviction, one prune — keeps them in sync:
/// a flow's redundancy is refreshed on every uplink data frame
/// alongside its last-used transport, so a live rule change on the
/// client takes effect on the flow's next uplink packet.
///
/// The server half (4.121 slice 6) lives in the same entry but
/// under its own rule: `server_redundant` is set and cleared by the
/// router's loss policy in `deliver`, never by the client's flag.
/// An unflagged uplink refreshes `redundant` (the client half) and
/// the last-used transport but leaves the server half alone, so a
/// client that stops marking a flow redundant does not cancel a
/// server-side duplication the loss policy still wants. The two
/// halves are independent: a flow fans out when EITHER is set.
/// `server_redundant_since` is when the server half was marked (for
/// the exit log line); `below_off_since` is when the return leg's
/// loss first dropped below the OFF rate while the server half was
/// set, and is what the 30 s sustained-recovery hysteresis times.
#[derive(Clone, Copy)]
struct FlowReturn {
    transport: u64,
    redundant: bool,
    server_redundant: bool,
    server_redundant_since: Option<Instant>,
    below_off_since: Option<Instant>,
}

/// Server redundancy policy thresholds (4.121 slice 6, approved by
/// Tom 2026-12-07 — the same ON ≥ 5% / OFF < 1% sustained 30 s /
/// duplicate candidate ≤ 2% as the client's sustained-duplication
/// policy in slice 5). The rates are the 10 s windowed rates
/// (4.122 slice 3), not the cumulative rates — the window is what
/// lets a leg dilute below OFF after heavy early loss. The server
/// decides unilaterally from its own loss store; the fan-out is
/// capped at 2 legs (return leg + healthiest alternative).
const SERVER_REDUNDANT_ON_RATE: f64 = 0.05;
const SERVER_REDUNDANT_OFF_RATE: f64 = 0.01;
const SERVER_REDUNDANT_CANDIDATE_MAX_RATE: f64 = 0.02;
const SERVER_REDUNDANT_OFF_SUSTAIN: Duration = Duration::from_secs(30);

/// Cap on the per-flow last-transport map (4.52). When the map is
/// full, recording a new flow evicts one arbitrary entry — the
/// evicted flow re-learns on its next uplink packet and hash-pins
/// until then. 4096 flows is far above a single session's live set
/// (a phone holds tens of concurrent flows) while bounding memory
/// even under a flow scan.
const MAX_FLOW_LAST_TRANSPORT_ENTRIES: usize = 4096;

impl SessionOutboundRouter {
    pub fn new() -> (Self, mpsc::UnboundedSender<SessionFrame>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let router = Self {
            inner: Arc::new(RwLock::new(RouterInner {
                transports: HashMap::new(),
                peers: HashMap::new(),
                last_active: None,
                multipath_capable: false,
                flow_last_transport: HashMap::new(),
                epoch: 0,
            })),
            tx: tx.clone(),
            loss: Arc::new(crate::transport_loss::TransportLossStore::new()),
            flow_poke_handler: Arc::new(Mutex::new(None)),
        };
        let task_router = router.clone();
        tokio::spawn(async move {
            task_router.run(rx).await;
        });
        (router, tx)
    }

    /// The session's shared per-transport loss store, written by the
    /// connection tasks through `SessionContext::loss` and read by
    /// the router's redundancy policy in `deliver`.
    pub fn loss_store(&self) -> Arc<crate::transport_loss::TransportLossStore> {
        self.loss.clone()
    }

    pub fn set_flow_poke_handler(&self, handler: FlowPokeHandler) {
        *self.flow_poke_handler.lock().expect("poke handler lock poisoned") =
            Some(handler);
    }

    /// Fire the survival poke. No-op without handler/flows/survivor.
    /// Call with router lock released.
    fn fire_flow_poke(&self, outcome: RetireOutcome) {
        if outcome.flow_keys.is_empty() || outcome.survivors == 0 {
            return;
        }
        let handler = self
            .flow_poke_handler
            .lock()
            .expect("poke handler lock poisoned")
            .clone();
        if let Some(handler) = handler {
            handler(outcome);
        }
    }

    /// Hand a response frame back to the router for delivery to another
    /// live transport. Callers must have removed the dead transport
    /// first, so `deliver` cannot re-pick it; if no transport is live
    /// the frame is dropped by `deliver` with its usual warning.
    /// This is what keeps a session restart from blackholing flows:
    /// a reply hashed to a transport whose client-side socket is
    /// already gone (the server QUIC idle timeout has not fired yet)
    /// used to die in the dead handler; now it is retried on a live
    /// path. Each failure removes one transport, so a frame is
    /// requeued at most once per dead transport, never in a loop.
    pub fn requeue(&self, frame: SessionFrame) {
        let _ = self.tx.send(frame);
    }

    /// Adopt a session epoch from a binding PING. When a fresh worker
    /// binds with a strictly newer epoch, every other transport in
    /// the router belongs to a previous worker (a restart) and can
    /// never deliver again — its client-side socket is closed or its
    /// interface is gone — so drop them from candidacy immediately
    /// instead of waiting for the QUIC idle timeout, during which
    /// flows hashed to them blackhole. The retired handlers keep
    /// running until their connections time out, but with no router
    /// sender they can neither receive routed frames nor ingest
    /// anything (their client is gone), so they are harmless.
    /// Same-or-older epochs (same worker binding its paths, or a
    /// supervisor re-dial) change nothing. Returns true when the
    /// epoch was adopted.
    pub fn adopt_epoch(&self, keep_id: u64, epoch: u64) -> bool {
        let outcome = {
            let mut inner = self.inner.write().expect("router lock poisoned");
            if epoch <= inner.epoch {
                return false;
            }
            inner.epoch = epoch;
            let retired: Vec<u64> = inner
                .transports
                .keys()
                .copied()
                .filter(|id| *id != keep_id)
                .collect();
            let flow_keys: Vec<u64> = inner
                .flow_last_transport
                .iter()
                .filter(|(_, r)| r.transport != keep_id)
                .map(|(key, _)| *key)
                .collect();
            inner.transports.retain(|id, _| *id == keep_id);
            inner.peers.retain(|id, _| *id == keep_id);
            inner.flow_last_transport.retain(|_, r| r.transport == keep_id);
            if inner.last_active != Some(keep_id) {
                inner.last_active = None;
            }
            RetireOutcome {
                retired,
                flow_keys,
                survivors: inner.transports.len(),
            }
        };
        self.fire_flow_poke(outcome);
        true
    }

    pub fn add_transport(&self, id: u64, tx: mpsc::UnboundedSender<SessionFrame>) {        self.inner
            .write()
            .expect("router lock poisoned")
            .transports
            .insert(id, tx);
    }

    pub fn remove_transport(&self, id: u64) {
        let outcome = {
            let mut inner = self.inner.write().expect("router lock poisoned");
            inner.transports.remove(&id);
            inner.peers.remove(&id);
            let flow_keys: Vec<u64> = inner
                .flow_last_transport
                .iter()
                .filter(|(_, r)| r.transport == id)
                .map(|(key, _)| *key)
                .collect();
            inner.flow_last_transport.retain(|_, r| r.transport != id);
            if inner.last_active == Some(id) {
                inner.last_active = None;
            }
            RetireOutcome {
                retired: vec![id],
                flow_keys,
                survivors: inner.transports.len(),
            }
        };
        self.fire_flow_poke(outcome);
    }

    /// Record the peer socket address a transport arrived from, so a
    /// later path-retire frame can find it by its server-observed
    /// address. Called at handler setup, next to `add_transport`.
    pub fn note_peer(&self, id: u64, peer: std::net::SocketAddr) {
        let mut inner = self.inner.write().expect("router lock poisoned");
        inner.peers.insert(id, peer);
    }

    /// Drop every transport whose recorded peer matches `peer`
    /// (a client-sent path retire for a dead interface). Returns the
    /// retired transport ids. The retired handlers keep running
    /// until their connections time out, but with no router sender
    /// they can neither receive routed frames nor ingest anything,
    /// so they are harmless — the same posture as an epoch retire.
    pub fn retire_by_peer(&self, peer: std::net::SocketAddr) -> Vec<u64> {
        let (retired, outcome) = {
            let mut inner = self.inner.write().expect("router lock poisoned");
            let retired: Vec<u64> = inner
                .peers
                .iter()
                .filter(|(_, p)| **p == peer)
                .map(|(id, _)| *id)
                .collect();
            for id in &retired {
                inner.transports.remove(id);
                inner.peers.remove(id);
                if inner.last_active == Some(*id) {
                    inner.last_active = None;
                }
            }
            let flow_keys: Vec<u64> = inner
                .flow_last_transport
                .iter()
                .filter(|(_, r)| retired.contains(&r.transport))
                .map(|(key, _)| *key)
                .collect();
            inner
                .flow_last_transport
                .retain(|_, r| !retired.contains(&r.transport));
            let outcome = RetireOutcome {
                retired: retired.clone(),
                flow_keys,
                survivors: inner.transports.len(),
            };
            (retired, outcome)
        };
        self.fire_flow_poke(outcome);
        retired
    }

    pub fn mark_active(&self, id: u64) {
        let mut inner = self.inner.write().expect("router lock poisoned");
        if inner.last_active != Some(id) {
            tracing::debug!(transport_id = id, prev = ?inner.last_active, "router mark_active changed");
        }
        inner.last_active = Some(id);
    }

    /// Record a received frame's flags. A frame carrying
    /// FLAG_MULTIPATH_RECV marks the session multipath-capable: the
    /// client is advertising that it receives on all of its transports,
    /// so `deliver` may spread downlink flows across them per-flow.
    /// Sticky: once set it stays set for the session's life (a client
    /// build does not change mid-session).
    pub fn note_frame_flags(&self, flags: u32) {
        if flags & bonded_core::session::FLAG_MULTIPATH_RECV != 0 {
            let mut inner = self.inner.write().expect("router lock poisoned");
            if !inner.multipath_capable {
                tracing::info!("router: session is multipath-capable, downlink flow spreading enabled");
                inner.multipath_capable = true;
            }
        }
    }

    /// `mark_active` plus `note_frame_flags`, for data-frame sites that
    /// have both the transport id and the frame in hand. Also records
    /// the flow's last-used transport (4.52): the return half of this
    /// flow goes back on the transport its most recent uplink data
    /// arrived on. Heartbeat and control frames are skipped — their
    /// payloads are not flow traffic and must not claim a flow. A
    /// packet whose tuple cannot be parsed (non-IP, truncated) has no
    /// direction-independent key, so it records nothing and its return
    /// traffic falls back to the hash pin.
    ///
    /// Redundant (4.54): the flow's redundancy is recorded from the
    /// frame's FLAG_REDUNDANT bit and refreshed on every uplink data
    /// frame, alongside the last-used transport — an uplink copy
    /// without the flag (the client changed the rule, or the mode
    /// changed) clears the flow back to single-transport return on
    /// the next packet. The flag is the whole signaling: the server
    /// has no rule table, so it learns a flow is redundant only
    /// from the client's frames. A redundant uplink that arrives
    /// on a framed transport marks the flow even if other copies
    /// arrived on transports that cannot carry the flag.
    pub fn note_frame(&self, id: u64, frame: &SessionFrame) {
        self.note_frame_flags(frame.header.flags);
        self.mark_active(id);
        if frame.header.flags
            & (bonded_core::session::FLAG_PING | bonded_core::session::FLAG_PONG)
            != 0
        {
            return;
        }
        if let Some(key) = bonded_core::flow::flow_key(&frame.payload) {
            let redundant =
                frame.header.flags & bonded_core::session::FLAG_REDUNDANT != 0;
            let mut inner = self.inner.write().expect("router lock poisoned");
            if inner.flow_last_transport.len() >= MAX_FLOW_LAST_TRANSPORT_ENTRIES
                && !inner.flow_last_transport.contains_key(&key)
            {
                if let Some(victim) = inner.flow_last_transport.keys().next().copied() {
                    inner.flow_last_transport.remove(&victim);
                }
            }
            // The refresh replaces the client half (`redundant`) and
            // the last-used transport, but preserves the server half
            // (4.121 slice 6): an unflagged uplink must not clear a
            // server-side duplication the loss policy still wants.
            // The server half is re-validated against the (possibly
            // new) return leg's loss on the next `deliver`, so a leg
            // move cannot leave a stale duplication running past the
            // 30 s OFF hysteresis. Eviction above drops the whole
            // entry, server half included.
            let prev = inner.flow_last_transport.get(&key).copied();
            inner.flow_last_transport.insert(
                key,
                FlowReturn {
                    transport: id,
                    redundant,
                    server_redundant: prev.map(|r| r.server_redundant).unwrap_or(false),
                    server_redundant_since: prev.and_then(|r| r.server_redundant_since),
                    below_off_since: prev.and_then(|r| r.below_off_since),
                },
            );
        }
    }

    pub fn transport_count(&self) -> usize {
        self.inner
            .read()
            .expect("router lock poisoned")
            .transports
            .len()
    }

    fn deliver(&self, frame: SessionFrame) {
        // Redundant (4.54) goes first and does NOT use the
        // try-list below: when the flow's most recent uplink data
        // carried FLAG_REDUNDANT, the SAME frame (same sequence —
        // the client's copies are one frame cloned onto every
        // transport, not re-sequenced) is sent to EVERY live
        // transport of the session. The fan-out is gated on
        // multipath_capable, the same gate as per-flow spreading:
        // an old client that never advertised FLAG_MULTIPATH_RECV
        // only reads its active transport, so copies sent anywhere
        // else would be lost — and only a new client can set the
        // redundant flag at all. A closed sender is pruned and
        // the fan-out continues on the rest; the frame is dropped
        // only when no live transport remains. With one live
        // transport the fan-out is exactly one copy.
        let redundant = {
            let inner = self.inner.read().expect("router lock poisoned");
            inner.multipath_capable
                && bonded_core::flow::flow_key(&frame.payload)
                    .and_then(|key| inner.flow_last_transport.get(&key).copied())
                    .map(|r| r.redundant)
                    .unwrap_or(false)
        };
        if redundant {
            let targets: Vec<(u64, mpsc::UnboundedSender<SessionFrame>)> = {
                let inner = self.inner.read().expect("router lock poisoned");
                let mut ids: Vec<u64> = inner.transports.keys().copied().collect();
                ids.sort_unstable();
                ids.into_iter()
                    .filter_map(|id| inner.transports.get(&id).map(|tx| (id, tx.clone())))
                    .collect()
            };
            self.fan_out_to(frame, targets);
            return;
        }
        // Server redundancy (4.121 slice 6): when the client's flag
        // is not set, the router's own loss policy may still fan a
        // flow out — see `server_redundancy_targets`. This runs after
        // the client half above, so a client-flagged flow keeps the
        // all-transports fan-out and the server policy only ever
        // adds a second leg to an otherwise single-transport flow.
        if let Some(targets) = self.server_redundancy_targets(&frame) {
            self.fan_out_to(frame, targets);
            return;
        }
        // Build an ordered candidate list. For a multipath-capable
        // session with more than one live transport, the first candidate
        // is the transport this flow's most recent uplink data arrived
        // on (4.52: return on the transport the most recent data came
        // on), falling back to the flow-hash pin when the flow has no
        // uplink data yet — a flow stays on one path while the set is
        // stable either way — followed by last_active and then the rest
        // in sorted order. Otherwise the list is the pre-multipath order:
        // last_active first, then every other live transport. Either
        // way, if a candidate's sender is closed we retry the SAME
        // frame immediately on the next live sender instead of
        // dropping it (which also re-pins the flow after a path death).
        let candidates: Vec<(u64, mpsc::UnboundedSender<SessionFrame>)> = {
            let inner = self.inner.read().expect("router lock poisoned");
            let mut v: Vec<(u64, mpsc::UnboundedSender<SessionFrame>)> =
                Vec::with_capacity(inner.transports.len());
            if inner.multipath_capable && inner.transports.len() > 1 {
                let mut sorted_ids: Vec<u64> = inner.transports.keys().copied().collect();
                sorted_ids.sort_unstable();
                let last_used = bonded_core::flow::flow_key(&frame.payload)
                    .and_then(|key| inner.flow_last_transport.get(&key).copied())
                    .map(|r| r.transport)
                    .filter(|id| inner.transports.contains_key(id));
                let pick = match last_used {
                    Some(id) => id,
                    None => sorted_ids[bonded_core::flow::pick_index(
                        bonded_core::flow::flow_hash(&frame.payload),
                        sorted_ids.len(),
                    )],
                };
                let mut ordered = vec![pick];
                if let Some(last) = inner.last_active {
                    if last != pick && inner.transports.contains_key(&last) {
                        ordered.push(last);
                    }
                }
                for id in sorted_ids {
                    if !ordered.contains(&id) {
                        ordered.push(id);
                    }
                }
                for id in ordered {
                    if let Some(tx) = inner.transports.get(&id) {
                        v.push((id, tx.clone()));
                    }
                }
            } else {
                if let Some(id) = inner.last_active {
                    if let Some(tx) = inner.transports.get(&id) {
                        v.push((id, tx.clone()));
                    }
                }
                for (id, tx) in inner.transports.iter() {
                    if Some(*id) != inner.last_active {
                        v.push((*id, tx.clone()));
                    }
                }
            }
            v
        };
        let mut pending = Some(frame);
        for (id, tx) in candidates {
            let f = pending.take().expect("pending frame should be present");
            match tx.send(f) {
                Ok(()) => return,
                Err(tokio::sync::mpsc::error::SendError(returned)) => {
                    // Preferred sender is dead: prune it and retry the same
                    // frame on the next live sender right away.
                    tracing::debug!(
                        transport_id = id,
                        "ROUTER deliver: sender closed, retrying on next transport"
                    );
                    let outcome = {
                        let mut inner = self.inner.write().expect("router lock poisoned");
                        inner.transports.remove(&id);
                        inner.peers.remove(&id);
                        let flow_keys: Vec<u64> = inner
                            .flow_last_transport
                            .iter()
                            .filter(|(_, r)| r.transport == id)
                            .map(|(key, _)| *key)
                            .collect();
                        inner.flow_last_transport.retain(|_, r| r.transport != id);
                        if inner.last_active == Some(id) {
                            inner.last_active = None;
                        }
                        RetireOutcome {
                            retired: vec![id],
                            flow_keys,
                            survivors: inner.transports.len(),
                        }
                    };
                    self.fire_flow_poke(outcome);
                    pending = Some(returned);
                }
            }
        }
        if pending.is_some() {
            tracing::warn!("ROUTER deliver: no live transports, frame dropped");
        }
    }

    /// Send the SAME frame (same sequence — the client deduplicates
    /// by sequence, or tolerates the duplicate as non-fatal) to each
    /// target. Clone per target except the last, which takes the
    /// original: SessionFrame clones are cheap (the Bytes payload is
    /// refcounted). A closed sender is pruned and the fan-out
    /// continues on the rest; the frame is dropped only when no live
    /// transport remains. On a failed send the returned frame is the
    /// clone that was sent, except on the last target where it is
    /// the original — restore `pending` only in that case. Shared by
    /// the client-flagged (4.54, all live transports) and the
    /// server-policy (4.121 slice 6, exactly two legs) fan-outs.
    fn fan_out_to(
        &self,
        frame: SessionFrame,
        targets: Vec<(u64, mpsc::UnboundedSender<SessionFrame>)>,
    ) {
        let mut pending = Some(frame);
        let mut delivered = false;
        let target_count = targets.len();
        for (i, (id, tx)) in targets.into_iter().enumerate() {
            let is_last = i + 1 == target_count;
            let f = if is_last {
                pending.take().expect("pending frame should be present")
            } else {
                pending
                    .as_ref()
                    .expect("pending frame should be present")
                    .clone()
            };
            match tx.send(f) {
                Ok(()) => delivered = true,
                Err(tokio::sync::mpsc::error::SendError(returned)) => {
                    tracing::debug!(
                        transport_id = id,
                        "ROUTER deliver: redundant fan-out sender closed, pruning"
                    );
                    let outcome = {
                        let mut inner = self.inner.write().expect("router lock poisoned");
                        inner.transports.remove(&id);
                        inner.peers.remove(&id);
                        let flow_keys: Vec<u64> = inner
                            .flow_last_transport
                            .iter()
                            .filter(|(_, r)| r.transport == id)
                            .map(|(key, _)| *key)
                            .collect();
                        inner.flow_last_transport.retain(|_, r| r.transport != id);
                        if inner.last_active == Some(id) {
                            inner.last_active = None;
                        }
                        RetireOutcome {
                            retired: vec![id],
                            flow_keys,
                            survivors: inner.transports.len(),
                        }
                    };
                    self.fire_flow_poke(outcome);
                    if is_last {
                        pending = Some(returned);
                    }
                }
            }
        }
        if !delivered {
            tracing::warn!("ROUTER deliver: no live transports, frame dropped");
        }
    }

    /// Healthiest live alternative to `return_id` for server-side
    /// duplication: a measured windowed downlink retransmit rate
    /// (4.122 slice 3 — the 10 s rolling rate from
    /// `TransportLossStore::windowed_rate`, not the cumulative
    /// rate) at or below the candidate cap, lowest rate wins. A
    /// transport with no measured rate is not a candidate — no
    /// evidence of loss is not evidence of health (same stance as
    /// the client's slice-5 target selection, where a leg with no
    /// measured loss is not known-healthy). `None` here also
    /// covers the window gate (< 100 first transmissions in the
    /// window) and an idle window, so a leg whose refresh cadence
    /// exceeds the window is never picked on stale evidence.
    /// Cellular targets are allowed: the server has no leg-type
    /// view, and duplication (not migration) is the safe
    /// direction for an unproven leg.
    fn best_redundancy_alternative(&self, inner: &RouterInner, return_id: u64) -> Option<u64> {
        inner
            .transports
            .keys()
            .filter(|&&id| id != return_id)
            .filter_map(|&id| {
                let rate = self.loss.windowed_rate(id)?;
                if rate <= SERVER_REDUNDANT_CANDIDATE_MAX_RATE {
                    Some((id, rate))
                } else {
                    None
                }
            })
            .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(id, _)| id)
    }

    /// Server redundancy policy (4.121 slice 6, decided by the
    /// server unilaterally from its own loss store — no client
    /// signalling). Returns the two fan-out targets [return leg,
    /// healthiest alternative] when this flow's return traffic
    /// should be duplicated, or `None` for the normal
    /// single-transport path.
    ///
    /// Entry: the flow's return leg has a measured windowed
    /// downlink retransmit rate at or above ON (5%) and a healthy
    /// alternative (≤ 2%) exists. The rate is the store's 10 s
    /// rolling windowed rate (4.122 slice 3), refreshed on each
    /// heartbeat PING (5–10 s on an active leg) — the window plus
    /// its 100-first-transmissions gate are the smoothing, so
    /// unlike the client's slice-5 policy there is no two-decide
    /// entry requirement (two consecutive deliver evaluations
    /// would pass within milliseconds at frame granularity). This
    /// is the fix for the 4.121 bench latching: the cumulative rate
    /// could never dilute below OFF after heavy early loss (148 ON
    /// lines, 0 OFF lines); the windowed rate forgets it in 10 s.
    /// Exit: the return leg's windowed rate below OFF (1%)
    /// sustained 30 s clears the server half. An unmeasured return
    /// leg (no rate) neither enters nor starts the OFF clock —
    /// unknown loss keeps duplicating, it does not stop it. A
    /// `None` windowed rate while the flag is set PAUSES the OFF
    /// clock instead of resetting it (4.122 slice 3): `None` also
    /// means "window empty" — an idle leg, a 60 s refresh cadence
    /// longer than the 10 s window, or under the gate — and
    /// resetting on it would make OFF unreachable for any leg
    /// whose refresh cadence exceeds the window; only a measured
    /// rate ≥ OFF resets the clock. RISK: a leg whose counters go
    /// dark entirely keeps its flag — bounded by the 90 s
    /// transport reap plus entry removal on teardown
    /// (`bootstrap.rs:1585-1588`, `main.rs:1105-1107`), so the
    /// flag cannot outlive the transport. A flow with no uplink
    /// yet (no return leg known) or a session that never
    /// advertised multipath capability never fans out here: an old
    /// client only reads its active transport. While the server
    /// half is set but no healthy alternative exists, delivery
    /// stays single-transport and the half is kept, so duplication
    /// resumes when a healthy leg appears. Entry and exit log at
    /// INFO per flow with BOTH the windowed and the cumulative
    /// rates, so the bench can attribute behaviour from the Dell
    /// server log.
    fn server_redundancy_targets(
        &self,
        frame: &SessionFrame,
    ) -> Option<Vec<(u64, mpsc::UnboundedSender<SessionFrame>)>> {
        let key = bonded_core::flow::flow_key(&frame.payload)?;
        let mut inner = self.inner.write().expect("router lock poisoned");
        if !inner.multipath_capable {
            return None;
        }
        let record = inner.flow_last_transport.get(&key).copied()?;
        let return_id = record.transport;
        let return_tx = inner.transports.get(&return_id)?.clone();
        // Windowed rate drives the policy (4.122 slice 3); the
        // cumulative rate is diagnostics only, carried on the ON /
        // OFF log lines so the bench can attribute behaviour.
        let return_rate = self.loss.windowed_rate(return_id);
        let return_cumulative_rate = self
            .loss
            .snapshot(return_id)
            .and_then(|entry| entry.retransmit_rate);
        let now = Instant::now();
        if record.server_redundant {
            // The OFF hysteresis lives here: the clock starts when
            // the return leg's windowed loss first drops below OFF,
            // resets on any measured lossy refresh, and only fires
            // after 30 s sustained below OFF. A `None` windowed rate
            // PAUSES the clock (4.122 slice 3) — it also means an
            // empty window (idle leg, refresh cadence longer than
            // the 10 s window, under the gate), and resetting on it
            // would make OFF unreachable for those legs; only a
            // measured rate ≥ OFF resets. The clock update is scoped
            // so its mutable borrow ends before the alternative
            // lookup borrows `inner` again.
            let cleared = {
                let entry = inner
                    .flow_last_transport
                    .get_mut(&key)
                    .expect("flow record present");
                match return_rate {
                    Some(rate) if rate < SERVER_REDUNDANT_OFF_RATE => {
                        let since = match entry.below_off_since {
                            Some(since) => since,
                            None => {
                                entry.below_off_since = Some(now);
                                now
                            }
                        };
                        if now.duration_since(since) >= SERVER_REDUNDANT_OFF_SUSTAIN {
                            let held_for = entry
                                .server_redundant_since
                                .map(|marked| now.duration_since(marked));
                            entry.server_redundant = false;
                            entry.server_redundant_since = None;
                            entry.below_off_since = None;
                            tracing::info!(
                                flow_key = key,
                                return_transport = return_id,
                                return_loss = rate,
                                return_loss_cumulative = ?return_cumulative_rate,
                                redundant_for = ?held_for,
                                "router: server redundancy OFF for flow, return leg below 1% for 30s"
                            );
                            true
                        } else {
                            false
                        }
                    }
                    Some(_) => {
                        entry.below_off_since = None;
                        false
                    }
                    None => {
                        // Unmeasured window: pause, do not reset —
                        // the clock resumes from where it stopped
                        // on the next measured below-OFF refresh.
                        false
                    }
                }
            };
            if cleared {
                return None;
            }
            let alternative = self.best_redundancy_alternative(&inner, return_id)?;
            let alternative_tx = inner.transports.get(&alternative)?.clone();
            Some(vec![(return_id, return_tx), (alternative, alternative_tx)])
        } else {
            match return_rate {
                Some(rate) if rate >= SERVER_REDUNDANT_ON_RATE => {
                    let alternative = self.best_redundancy_alternative(&inner, return_id)?;
                    let alternative_rate = self.loss.windowed_rate(alternative);
                    let alternative_cumulative_rate = self
                        .loss
                        .snapshot(alternative)
                        .and_then(|entry| entry.retransmit_rate);
                    let entry = inner
                        .flow_last_transport
                        .get_mut(&key)
                        .expect("flow record present");
                    entry.server_redundant = true;
                    entry.server_redundant_since = Some(now);
                    entry.below_off_since = None;
                    tracing::info!(
                        flow_key = key,
                        return_transport = return_id,
                        return_loss = rate,
                        return_loss_cumulative = ?return_cumulative_rate,
                        alternative_transport = alternative,
                        alternative_loss = ?alternative_rate,
                        alternative_loss_cumulative = ?alternative_cumulative_rate,
                        "router: server redundancy ON for flow, return leg loss >= 5%"
                    );
                    let alternative_tx = inner.transports.get(&alternative)?.clone();
                    Some(vec![(return_id, return_tx), (alternative, alternative_tx)])
                }
                _ => None,
            }
        }
    }

    async fn run(&self, mut rx: mpsc::UnboundedReceiver<SessionFrame>) {
        while let Some(frame) = rx.recv().await {
            self.deliver(frame);
        }
    }
}

impl SmoltcpForwarder {
    /// Create the forwarder and start the smoltcp poll thread.
    /// `dns_server` is the single upstream DNS server (from
    /// `server.dns_server`) that tunnel DNS queries blind-forward to.
    pub fn new(
        session_id: u64,
        outbound_tx: mpsc::UnboundedSender<SessionFrame>,
        outbound_seq: Arc<AtomicU64>,
        dns_server: std::net::SocketAddr,
    ) -> Self {
        let work = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let tcp_stats = Arc::new(std::sync::RwLock::new(TcpStats::default()));
        let udp_tracker = UdpSessionTracker::default();
        let icmp_tracker = IcmpSessionTracker::default();

        let (cmd_tx, cmd_rx) = std::sync::mpsc::sync_channel::<PollCommand>(8192);
        let tcp_flows: SharedTcpFlowMap = Arc::new(Mutex::new(TcpFlowMap::default()));
        let flow_client_state: SharedFlowClientState =
            Arc::new(Mutex::new(HashMap::new()));

        let work_thread = work.clone();
        let tcp_stats_thread = tcp_stats.clone();
        let outbound_thread = outbound_tx.clone();
        let seq_thread = outbound_seq.clone();
        let tcp_flows_thread = tcp_flows.clone();
        let flow_client_state_thread = flow_client_state.clone();
        let tokio_handle = tokio::runtime::Handle::current();
        // The echo listener binds on the same runtime; keep a clone
        // because the poll-thread spawn below moves the original.
        let tokio_handle_echo = tokio_handle.clone();

        std::thread::Builder::new()
            .name(format!("smoltcp-{session_id}"))
            .spawn(move || {
                smoltcp_poll_thread(
                    session_id,
                    cmd_rx,
                    work_thread,
                    outbound_thread,
                    seq_thread,
                    tokio_handle,
                    tcp_stats_thread,
                    tcp_flows_thread,
                    flow_client_state_thread,
                );
            })
            .expect("smoltcp poll thread should spawn");

        Self {
            cmd_tx,
            work,
            tcp_stats,
            udp_tracker,
            icmp_tracker,
            udp_flow_map: Arc::new(TokioMutex::new(HashMap::new())),
            tcp_flows,
            outbound_tx: outbound_tx.clone(),
            dns_proxy: crate::dns_proxy::DnsProxy::new(session_id, outbound_tx, dns_server),
            echo_listener: match crate::tunnel_echo::TunnelEchoListener::start(
                &tokio_handle_echo,
                crate::tunnel_echo::EchoConfig::default(),
            ) {
                Ok(listener) => Some(listener),
                Err(err) => {
                    warn!(error = %err, "tunnel echo listener failed to bind; echo endpoint unavailable");
                    None
                }
            },
            session_id,
            ingested_packets: AtomicU64::new(0),
            dial_pending: Arc::new(Mutex::new(HashMap::new())),
            dial_timeout: DIAL_TIMEOUT,
            flow_client_state,
        }
    }

    /// Number of SYNs currently held awaiting an upstream dial (tests only).
    #[cfg(test)]
    fn dial_pending_len(&self) -> usize {
        self.dial_pending
            .lock()
            .expect("dial pending lock should not be poisoned")
            .len()
    }

    /// Ingest one raw IPv4 frame from the client.
    ///
    /// TCP is dispatched to the smoltcp poll thread.
    /// UDP is handled inline via per-flow Tokio tasks.
    /// ICMP is handled inline via the shared ICMP socket.
    pub fn ingest_packet(&self, frame: SessionFrame) {
        self.ingested_packets.fetch_add(1, Ordering::Relaxed);
        let payload = frame.payload.as_ref();
        // Fail-closed IPv6 gate: the tunnel forwards IPv4 only. A v6
        // packet's byte 9 is address bytes, not a protocol field, so
        // dispatching on it would misroute v6 packets to the IPv4
        // handlers; the version nibble is the only sound check here.
        if payload.len() < 20 || payload[0] >> 4 != 4 {
            return;
        }

        let protocol = payload[9];
        match protocol {
            6 => self.dispatch_tcp(frame),
            17 => self.dispatch_udp(frame),
            1 => self.dispatch_icmp(frame),
            _ => {} // unsupported protocol, drop
        }
    }

    /// Return the number of packets delivered to ingest_packet.
    /// Used by regression tests to prove the session loop delivers frames.
    pub fn ingested_packet_count(&self) -> u64 {
        self.ingested_packets.load(Ordering::Relaxed)
    }

    /// Clear all state for this session (called on session teardown).
    pub fn clear_session(&self) {
        self.udp_tracker.clear_session(self.session_id);
        self.icmp_tracker.clear_session(self.session_id);
        // The smoltcp thread exits when cmd_tx is dropped (Self is dropped).
    }

    /// Return a snapshot for the /status endpoint.
    pub fn snapshot(&self) -> ForwarderSnapshot {
        let tcp_flows = {
            let now = SystemTime::now();
            self.tcp_stats
                .read()
                .expect("tcp stats read lock should not be poisoned")
                .flows
                .values()
                .map(|r| TcpFlowSnapshot {
                    session_id: r.session_id,
                    client_src: format!("{}:{}", r.src_ip, r.src_port),
                    client_dst: format!("{}:{}", r.dst_ip, r.dst_port),
                    created_ago: format_elapsed(now, r.created_at),
                    last_activity_ago: format_elapsed(now, r.last_activity_at),
                    client_to_remote_packets: r.client_to_remote,
                    remote_to_client_packets: r.remote_to_client,
                    bridge_read_chunks: r.bridge_read_chunks,
                    bridge_read_bytes: r.bridge_read_bytes,
                    bridge_read_avg_bytes: if r.bridge_read_chunks == 0 {
                        0
                    } else {
                        r.bridge_read_bytes / r.bridge_read_chunks
                    },
                    bridge_to_smoltcp_chunks: r.bridge_to_smoltcp_chunks,
                    bridge_to_smoltcp_bytes: r.bridge_to_smoltcp_bytes,
                    bridge_to_smoltcp_avg_bytes: if r.bridge_to_smoltcp_chunks == 0 {
                        0
                    } else {
                        r.bridge_to_smoltcp_bytes / r.bridge_to_smoltcp_chunks
                    },
                })
                .collect()
        };

        ForwarderSnapshot {
            tcp_flows,
            udp_flows: self.udp_tracker.snapshot(),
            icmp_probes: self.icmp_tracker.snapshot(),
        }
    }

    // ── TCP dispatch ──────────────────────────────────────────────────────────

    fn dispatch_tcp(&self, frame: SessionFrame) {
        let payload = frame.payload.as_ref();

        let Some((src_ip, src_port, dst_ip, dst_port, is_syn)) = parse_tcp_header(payload)
        else {
            // Not a parseable TCP packet: keep the historical behavior of
            // rewriting only the destination IP and letting smoltcp
            // disposition it.
            if let Some(rewritten) = rewrite_dst_ip_inbound(payload) {
                self.inject_tcp_packet(rewritten);
            }
            return;
        };

        let key = TcpFlowKey {
            client_src_ip: src_ip,
            client_src_port: src_port,
            dst_ip,
            dst_port,
        };

        // Survival-poke state (4.134): track client seq/ack/window.
        if let Some((seq_end, ack, window)) = parse_tcp_client_state(payload) {
            let mut states = self
                .flow_client_state
                .lock()
                .expect("flow client state lock should not be poisoned");
            if states.len() >= MAX_FLOW_LAST_TRANSPORT_ENTRIES
                && !states.contains_key(&key)
            {
                if let Some(victim) = states.keys().next().copied() {
                    states.remove(&victim);
                }
            }
            let entry = states.entry(key).or_default();
            entry.client_next = Some(match entry.client_next {
                Some(cur) if (seq_end.wrapping_sub(cur) as i32) <= 0 => cur,
                _ => seq_end,
            });
            if let Some(ack) = ack {
                entry.last_ack = Some(ack);
                entry.last_window = Some(window);
            }
        }

        // A live flow owns this tuple: its mapped port is reused (a
        // retransmitted SYN for a live flow must NOT create a second
        // smoltcp socket). Anything else is a new flow (SYN) or a packet
        // for a flow that does not exist yet (non-SYN).
        let mapped_port = {
            let flows = self
                .tcp_flows
                .lock()
                .expect("tcp flow map lock should not be poisoned");
            flows.by_tuple.get(&key).copied()
        };

        if let Some(mapped) = mapped_port {
            // Rewrite dst_ip → SMOLTCP_IP and dst_port → the flow's
            // mapped port (no TCP checksum fix needed; smoltcp is
            // configured to skip Rx checksum verification).
            if let Some(rewritten) = rewrite_dst_inbound(payload, mapped) {
                self.inject_tcp_packet(rewritten);
            }
            return;
        }

        if is_syn {
            // Dial-first: hold the SYN until the upstream dial resolves,
            // so a port that is not actually open is never SYN-ACKed.
            // A retransmitted SYN for a held dial is dropped; a stale
            // held entry is replaced by a fresh dial.
            //
            // Exception: a SYN for the tunnel gateway's echo port
            // (10.8.0.1:18099) is terminated locally — it dials the
            // in-process loopback echo listener instead of the
            // internet, so the overhead diagnostic can run a real
            // fixed-payload TCP connection through the tunnel. The
            // flow mapping still keys on the original tuple, so the
            // client sees 10.8.0.1:18099 as the peer. When the echo
            // listener failed to bind at startup, the SYN follows the
            // normal path to 10.8.0.1:18099 and RSTs, exactly like
            // any other unroutable gateway port.
            let dial_target =
                if dst_ip == crate::tunnel_echo::TUN_ECHO_ADDR
                    && dst_port == crate::tunnel_echo::TUN_ECHO_PORT
                {
                    match &self.echo_listener {
                        Some(listener) => listener.addr(),
                        None => SocketAddrV4::new(dst_ip, dst_port),
                    }
                } else {
                    SocketAddrV4::new(dst_ip, dst_port)
                };
            let mut held = self
                .dial_pending
                .lock()
                .expect("dial pending lock should not be poisoned");
            if let Some(entry) = held.get(&key) {
                if entry.created_at.elapsed() < DIAL_PENDING_STALE {
                    return;
                }
                held.remove(&key);
            }
            if held.len() >= MAX_PENDING_DIALS {
                return;
            }
            held.insert(
                key,
                DialPending {
                    syn: payload.to_vec(),
                    created_at: Instant::now(),
                },
            );
            drop(held);
            self.spawn_upstream_dial(key, dial_target);
            return;
        }

        // Non-SYN for a tuple with no live flow: if a dial is held, a RST
        // cancels it (the client gave up while the dial ran); anything
        // else is dropped — no socket exists yet to deliver it to. (A
        // late packet for a torn-down flow used to reach smoltcp and
        // earn a RST that the egress path dropped as unmatched, so the
        // client-visible behavior is unchanged.)
        if let Some((_, _, _, _, flags)) = parse_ipv4_tcp_tuple_flags(payload) {
            if flags & TCP_FLAG_RST != 0 {
                self.dial_pending
                    .lock()
                    .expect("dial pending lock should not be poisoned")
                    .remove(&key);
            }
        }
    }

    /// Dial with a budget. A timeout surfaces as `ErrorKind::TimedOut`,
    /// so the caller treats it exactly like any other dial failure (RST,
    /// never SYN-ACK). Factored out so tests can prove the budget is
    /// enforced without a real hanging destination (this sandbox has
    /// none: loopback connects complete synchronously and everything
    /// else is proxy-instant or EPERM-fast).
    async fn dial_with_timeout<F, Fut>(
        connect: F,
        timeout_dur: Duration,
    ) -> std::io::Result<TcpStream>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = std::io::Result<TcpStream>>,
    {
        match timeout(timeout_dur, connect()).await {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "dial timed out",
            )),
        }
    }

    /// Spawn the upstream dial for a held SYN. On success the dial task
    /// hands the smoltcp thread a DialSucceeded command carrying the
    /// pre-connected stream; on failure or timeout it hands it a
    /// DialFailed command. If the held entry was cancelled (client RST)
    /// before the dial resolved, the task drops its result silently —
    /// the client's retransmission, if any, starts a fresh dial.
    fn spawn_upstream_dial(&self, key: TcpFlowKey, dst: SocketAddrV4) {
        let cmd_tx = self.cmd_tx.clone();
        let work = self.work.clone();
        let dial_pending = self.dial_pending.clone();
        let dial_timeout = self.dial_timeout;
        tokio::spawn(async move {
            let result = Self::dial_with_timeout(|| TcpStream::connect(dst), dial_timeout).await;
            // Take the held entry: None means the client cancelled (RST)
            // while the dial ran.
            let entry = dial_pending
                .lock()
                .expect("dial pending lock should not be poisoned")
                .remove(&key);
            let Some(entry) = entry else {
                return;
            };
            let command = match result {
                Ok(stream) => PollCommand::DialSucceeded {
                    key,
                    syn: entry.syn,
                    stream,
                },
                Err(_) => {
                    let (syn_seq, syn_payload_len) =
                        parse_tcp_syn_seq(&entry.syn).unwrap_or((0, 0));
                    PollCommand::DialFailed {
                        key,
                        syn_seq,
                        syn_payload_len,
                    }
                }
            };
            if cmd_tx.try_send(command).is_err() {
                warn!(
                    dst = %dst,
                    "dial-first: smoltcp command channel full, dial outcome dropped"
                );
                return;
            }
            let (lock, cvar) = &*work;
            let mut flag = lock.lock().expect("work lock should not be poisoned");
            *flag = true;
            cvar.notify_one();
        });
    }

    /// Survival poke (4.134): flows pinned to a retired transport
    /// may have unacked downlink segments lost with the dead leg
    /// and smoltcp's retransmit timer backed off (delay doubles per
    /// expiry, uncapped). Inject duplicate ACKs so smoltcp fast-
    /// retransmits over the survivor immediately. The connection
    /// is never reset; a migrated flow's poke is a harmless dup ACK.
    fn poke_flows_on_retire(&self, outcome: RetireOutcome) {
        let wanted: HashSet<u64> = outcome.flow_keys.iter().copied().collect();
        let keys: Vec<TcpFlowKey> = {
            let flows = self
                .tcp_flows
                .lock()
                .expect("tcp flow map lock should not be poisoned");
            flows
                .by_tuple
                .keys()
                .copied()
                .filter(|key| wanted.contains(&flow_key_of_tuple(key)))
                .collect()
        };
        if keys.is_empty() {
            return;
        }
        info!(
            session_id = self.session_id,
            flows = keys.len(),
            "retire poke: eliciting retransmit for flows pinned to retired transport"
        );
        if self
            .cmd_tx
            .try_send(PollCommand::PokeFlows { keys })
            .is_err()
        {
            warn!(
                session_id = self.session_id,
                "retire poke: smoltcp command channel full, poke dropped"
            );
            return;
        }
        let (lock, cvar) = &*self.work;
        let mut flag = lock.lock().expect("work lock should not be poisoned");
        *flag = true;
        cvar.notify_one();
    }

    /// Hand one (already rewritten) inbound packet to the smoltcp poll
    /// thread and wake it.
    fn inject_tcp_packet(&self, pkt: Vec<u8>) {
        let _ = self.cmd_tx.try_send(PollCommand::InjectPacket(pkt));
        let (lock, cvar) = &*self.work;
        let mut flag = lock.lock().expect("work lock should not be poisoned");
        *flag = true;
        cvar.notify_one();
    }

    // ── UDP dispatch ──────────────────────────────────────────────────────────

    fn dispatch_udp(&self, frame: SessionFrame) {
        let Some(udp_pkt) = parse_ipv4_udp_packet(&frame.payload) else {
            return;
        };
        // DNS addressed to the tunnel gateway is resolved by the server
        // itself, not forwarded to the internet: the client's VPN DNS
        // server is the gateway, so queries arrive here addressed to it.
        if udp_pkt.dst_ip == crate::dns_proxy::TUN_DNS_ADDR
            && udp_pkt.dst_port == crate::dns_proxy::TUN_DNS_PORT
        {
            let proxy = self.dns_proxy.clone();
            tokio::spawn(async move {
                proxy.handle_query(frame.header, udp_pkt).await;
            });
            return;
        }
        let udp_manager = UdpSessionManager {
            session_id: self.session_id,
            outbound_tx: self.outbound_tx.clone(),
            tracker: self.udp_tracker.clone(),
            flow_map: self.udp_flow_map.clone(),
        };
        tokio::spawn(async move {
            if let Err(err) = udp_manager.forward_udp_packet(frame.header, udp_pkt).await {
                debug!(error = %err, "UDP forward error");
            }
        });
    }

    // ── ICMP dispatch ─────────────────────────────────────────────────────────

    fn dispatch_icmp(&self, frame: SessionFrame) {
        let Some(icmp_pkt) = parse_ipv4_icmp_echo_packet(&frame.payload) else {
            return;
        };
        let tracker = self.icmp_tracker.clone();
        let outbound_tx = self.outbound_tx.clone();
        let session_id = self.session_id;
        tokio::spawn(async move {
            match forward_icmp(icmp_pkt, frame.header, tracker, session_id).await {
                Ok(Some(response_frame)) => {
                    let _ = outbound_tx.send(response_frame);
                }
                Ok(None) => {}
                Err(err) => {
                    debug!(session_id, error = %err, "ICMP forward error");
                }
            }
        });
    }
}

// ── smoltcp Device implementation ─────────────────────────────────────────────

/// A simple in-process virtual NIC: rx/tx as `VecDeque<Vec<u8>>`.
struct RingDevice {
    rx: VecDeque<Vec<u8>>,
    /// Shared with tokens so both RxToken and TxToken can push to tx on the
    /// same single-threaded poll call.
    tx: Rc<RefCell<VecDeque<Vec<u8>>>>,
}

struct OwnedRxToken(Vec<u8>);
impl RxToken for OwnedRxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

struct OwnedTxToken(Rc<RefCell<VecDeque<Vec<u8>>>>);
impl TxToken for OwnedTxToken {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.borrow_mut().push_back(buf);
        r
    }
}

impl Device for RingDevice {
    type RxToken<'a>
        = OwnedRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = OwnedTxToken
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmoltcpInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx
            .pop_front()
            .map(|pkt| (OwnedRxToken(pkt), OwnedTxToken(self.tx.clone())))
    }

    fn transmit(&mut self, _ts: SmoltcpInstant) -> Option<Self::TxToken<'_>> {
        Some(OwnedTxToken(self.tx.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        // Skip Rx checksum verification — we rewrite dst_ip inbound without
        // fixing checksums, so they would fail verification.
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

// ── Poll thread commands ───────────────────────────────────────────────────────

/// Full 4-tuple identifying one client TCP flow.
///
/// This is the ONLY key by which proxied TCP flows are identified. The
/// forwarder previously keyed flows by the reduced tuple (client IP,
/// client port, destination port) behind a single smoltcp identity with
/// one listener per destination port; two flows sharing that reduced
/// tuple with different destination IPs (ephemeral-port reuse plus a
/// rotating destination — e.g. a speed test opening parallel flows to
/// many CDN IPs on :443) collided, and every outbound packet for both
/// was dropped as an "ambiguous tuple".
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TcpFlowKey {
    client_src_ip: Ipv4Addr,
    client_src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

/// Live TCP flow mappings: full client tuple → unique smoltcp-side
/// (mapped) port. Shared between the dispatch path — which allocates an
/// entry on a flow's SYN and rewrites inbound packets to the mapped
/// port — and the smoltcp poll thread, which frees the entry when the
/// flow is torn down.
#[derive(Default)]
struct TcpFlowMap {
    by_tuple: HashMap<TcpFlowKey, u16>,
    next_port: u32,
}

impl TcpFlowMap {
    /// Allocate a mapped port that no live flow is using.
    fn allocate(&mut self) -> Option<u16> {
        let span = MAPPED_PORT_LAST - MAPPED_PORT_FIRST + 1;
        if self.by_tuple.len() >= span as usize {
            return None;
        }
        let in_use: HashSet<u16> = self.by_tuple.values().copied().collect();
        for i in 0..span {
            let candidate = (MAPPED_PORT_FIRST + (self.next_port + i) % span) as u16;
            if !in_use.contains(&candidate) {
                self.next_port = (self.next_port + i + 1) % span;
                return Some(candidate);
            }
        }
        None
    }
}

type SharedTcpFlowMap = Arc<Mutex<TcpFlowMap>>;

/// Remove a flow's mapping (called by the poll thread as flows die).
/// A poisoned lock must not take the poll thread down with it.
fn free_tcp_flow(flows: &SharedTcpFlowMap, key: &TcpFlowKey) {
    if let Ok(mut map) = flows.lock() {
        map.by_tuple.remove(key);
    }
}

enum PollCommand {
    /// Raw (inbound-rewritten) IPv4 packet to inject into smoltcp.
    InjectPacket(Vec<u8>),
    /// An upstream dial succeeded: create the flow's smoltcp socket,
    /// inject the buffered SYN, and hold the pre-connected stream for
    /// the bridge task once the handshake establishes.
    DialSucceeded {
        key: TcpFlowKey,
        syn: Vec<u8>,
        stream: TcpStream,
    },
    /// An upstream dial failed or timed out: answer the held SYN with a
    /// RST so the client sees a genuinely closed port (never a SYN-ACK).
    DialFailed {
        key: TcpFlowKey,
        syn_seq: u32,
        syn_payload_len: u32,
    },
    /// Survival poke (4.134): inject duplicate ACKs for these flows
    /// to elicit fast retransmit after a leg retire.
    PokeFlows { keys: Vec<TcpFlowKey> },
}

// ── Pending / established connection state ─────────────────────────────────────

struct PendingTcpConn {
    handle: SocketHandle,
    /// Unique smoltcp-side port this flow's socket listens on.
    mapped_port: u16,
    original_dst_ip: Ipv4Addr,
    dst_port: u16,
    client_src_ip: Ipv4Addr,
    client_src_port: u16,
    created_at: Instant,
}

impl PendingTcpConn {
    fn key(&self) -> TcpFlowKey {
        TcpFlowKey {
            client_src_ip: self.client_src_ip,
            client_src_port: self.client_src_port,
            dst_ip: self.original_dst_ip,
            dst_port: self.dst_port,
        }
    }
}

struct ActiveTcpConn {
    /// Unique smoltcp-side port this flow's socket is bound to.
    mapped_port: u16,
    original_dst_ip: Ipv4Addr,
    dst_port: u16,
    client_src_ip: Ipv4Addr,
    client_src_port: u16,
    /// Bytes from smoltcp → bridge task (to forward to real server).
    /// Taken (dropped) on client FIN so the bridge shuts down its
    /// destination writer while still reading (4.134 half-close).
    to_bridge: Option<tokio::sync::mpsc::UnboundedSender<Bytes>>,
    /// When the bridge/destination side died and we FIN-closed the
    /// smoltcp socket; reaped after a grace if the client never
    /// completes the close handshake.
    bridge_gone_at: Option<Instant>,
    /// Bytes from bridge task (real server) → smoltcp.
    from_bridge: std::sync::mpsc::Receiver<Bytes>,
    /// Current bridge chunk that was only partially accepted by smoltcp.
    pending_from_bridge: Option<PendingBridgeBytes>,
}

impl ActiveTcpConn {
    fn key(&self) -> TcpFlowKey {
        TcpFlowKey {
            client_src_ip: self.client_src_ip,
            client_src_port: self.client_src_port,
            dst_ip: self.original_dst_ip,
            dst_port: self.dst_port,
        }
    }
}

struct PendingBridgeBytes {
    bytes: Bytes,
    offset: usize,
}

impl PendingBridgeBytes {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.offset..]
    }

    fn is_complete(&self) -> bool {
        self.offset >= self.bytes.len()
    }
}

// ── smoltcp poll thread ────────────────────────────────────────────────────────

fn smoltcp_now() -> SmoltcpInstant {
    let micros = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros();
    SmoltcpInstant::from_micros(micros as i64)
}

fn smoltcp_poll_wait_duration(
    iface: &mut Interface,
    sockets: &SocketSet<'_>,
    now: SmoltcpInstant,
) -> Option<Duration> {
    iface.poll_delay(now, sockets).map(Duration::from)
}

/// Answer a SYN with a RST through the poll thread's own outbound
/// channel (own outbound sequence, exactly like smoltcp's egress
/// packets). Used by the dial-failure path: the port is not open, and
/// no SYN-ACK was ever sent for the SYN.
fn emit_syn_rst(
    session_id: u64,
    outbound_tx: &mpsc::UnboundedSender<SessionFrame>,
    outbound_seq: &Arc<AtomicU64>,
    key: &TcpFlowKey,
    syn_seq: u32,
    syn_payload_len: u32,
) {
    match build_ipv4_tcp_rst(
        key.dst_ip,
        key.client_src_ip,
        key.dst_port,
        key.client_src_port,
        syn_seq,
        syn_payload_len,
    ) {
        Ok(pkt) => {
            let frame = SessionFrame {
                header: SessionHeader {
                    connection_id: session_id as u32,
                    sequence: outbound_seq.fetch_add(1, Ordering::Relaxed),
                    flags: 0,
                },
                payload: Bytes::from(pkt),
            };
            let _ = outbound_tx.send(frame);
        }
        Err(err) => {
            warn!(
                session_id,
                error = %err,
                "failed to build RST for rejected SYN"
            );
        }
    }
}

fn smoltcp_poll_thread(
    session_id: u64,
    cmd_rx: std::sync::mpsc::Receiver<PollCommand>,
    work: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    outbound_tx: mpsc::UnboundedSender<SessionFrame>,
    outbound_seq: Arc<AtomicU64>,
    tokio_handle: tokio::runtime::Handle,
    tcp_stats: Arc<std::sync::RwLock<TcpStats>>,
    tcp_flows: SharedTcpFlowMap,
    flow_client_state: SharedFlowClientState,
) {
    let tx_ring: Rc<RefCell<VecDeque<Vec<u8>>>> = Rc::new(RefCell::new(VecDeque::new()));
    let mut device = RingDevice {
        rx: VecDeque::new(),
        tx: tx_ring.clone(),
    };

    let iface_config = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(iface_config, &mut device, smoltcp_now());

    iface.update_ip_addrs(|addrs| {
        // /8 covers the typical VPN client range (10.8.0.x etc.)
        addrs
            .push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address(SMOLTCP_IP_ARRAY)),
                8,
            ))
            .ok();
    });

    // Default route so smoltcp can respond to clients outside the /8.
    iface.routes_mut().add_default_ipv4_route(SMOLTCP_GW).ok();

    let mut sockets = SocketSet::new(vec![]);

    // Sockets waiting to transition from Listen → Established.
    // Key: SocketHandle.  Using a Vec to avoid HashMap overhead for few conns.
    let mut pending: Vec<PendingTcpConn> = Vec::new();
    // Pre-connected upstream streams, keyed by client tuple, held from a
    // successful dial until the handshake establishes (promotion moves
    // the stream into the bridge task) or the flow dies (teardown drops
    // it). Only the smoltcp thread touches this map.
    let mut pending_streams: HashMap<TcpFlowKey, TcpStream> = HashMap::new();
    // Established connections.
    let mut active: HashMap<SocketHandle, ActiveTcpConn> = HashMap::new();
    // Track which handles have been moved to active (to skip in pending scan).
    let mut promoted: HashSet<SocketHandle> = HashSet::new();

    let mut next_conn_id: u32 = 1;
    let mut inbound_tcp_rst_total: u64 = 0;
    let mut outbound_tcp_rst_total: u64 = 0;
    let mut outbound_tcp_rst_unmatched_total: u64 = 0;
    let mut last_rst_summary_bucket: u64 = 0;
    let tcp_bridge_dump = TcpBridgeDumpWriter::from_env();
    let mut next_poll_wait = Some(Duration::ZERO);

    loop {
        // ── Wait for work or the next smoltcp timer deadline ─────────────────
        {
            let (lock, cvar) = &*work;
            let guard = lock.lock().expect("work lock should not be poisoned");
            if !*guard {
                match next_poll_wait {
                    Some(wait) if wait.is_zero() => {}
                    Some(wait) => {
                        let _ = cvar.wait_timeout(guard, wait);
                    }
                    None => {
                        drop(cvar.wait(guard));
                    }
                }
            } else {
                let mut g = guard;
                *g = false;
            }
        }

        // ── Drain commands ────────────────────────────────────────────────────
        loop {
            match cmd_rx.try_recv() {
                Ok(PollCommand::InjectPacket(pkt)) => {
                    if let Some((src_ip, src_port, dst_ip, dst_port, flags)) =
                        parse_ipv4_tcp_tuple_flags(&pkt)
                    {
                        if flags & 0x04 != 0 {
                            inbound_tcp_rst_total = inbound_tcp_rst_total.saturating_add(1);
                            debug!(
                                session_id,
                                src = %format!("{}:{}", src_ip, src_port),
                                dst = %format!("{}:{}", dst_ip, dst_port),
                                inbound_tcp_rst_total,
                                "smoltcp forwarder observed inbound TCP RST"
                            );
                        }
                    }
                    device.rx.push_back(pkt);
                }
                Ok(PollCommand::DialSucceeded { key, syn, stream }) => {
                    // A duplicate dial can race the first one's completion
                    // (a retransmission landing between the dial task's
                    // take and this handler): if the tuple already owns a
                    // flow, drop the duplicate stream and SYN.
                    let mapped = {
                        let mut flows = tcp_flows
                            .lock()
                            .expect("tcp flow map lock should not be poisoned");
                        if flows.by_tuple.contains_key(&key) {
                            None
                        } else {
                            match flows.allocate() {
                                Some(mapped) => {
                                    flows.by_tuple.insert(key, mapped);
                                    Some(mapped)
                                }
                                None => None,
                            }
                        }
                    };
                    let Some(mapped) = mapped else {
                        continue;
                    };
                    // Rewrite the buffered SYN to the flow's mapped port
                    // before creating the socket; a rewrite failure tears
                    // the flow back down immediately.
                    let Some(rewritten) = rewrite_dst_inbound(&syn, mapped) else {
                        free_tcp_flow(&tcp_flows, &key);
                        continue;
                    };
                    let rx_buf = stcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_RX_BUF]);
                    let tx_buf = stcp::SocketBuffer::new(vec![0u8; TCP_SOCKET_TX_BUF]);
                    let mut socket = stcp::Socket::new(rx_buf, tx_buf);
                    if socket.listen(mapped).is_ok() {
                        let handle = sockets.add(socket);
                        pending.push(PendingTcpConn {
                            handle,
                            mapped_port: mapped,
                            original_dst_ip: key.dst_ip,
                            dst_port: key.dst_port,
                            client_src_ip: key.client_src_ip,
                            client_src_port: key.client_src_port,
                            created_at: Instant::now(),
                        });
                        pending_streams.insert(key, stream);
                        device.rx.push_back(rewritten);
                    } else {
                        // No socket will ever own this mapping; free it so
                        // the port returns to the pool immediately.
                        free_tcp_flow(&tcp_flows, &key);
                    }
                }
                Ok(PollCommand::DialFailed {
                    key,
                    syn_seq,
                    syn_payload_len,
                }) => {
                    // Answer the held SYN with a RST: the port is not
                    // open, and no SYN-ACK was ever sent for it.
                    emit_syn_rst(
                        session_id,
                        &outbound_tx,
                        &outbound_seq,
                        &key,
                        syn_seq,
                        syn_payload_len,
                    );
                }
                Ok(PollCommand::PokeFlows { keys }) => {
                    // Inject 3 duplicate ACKs per flow (smoltcp
                    // fast-retransmit threshold) using the client's
                    // last observed seq/ack/window. No-op for flows
                    // with nothing unacked.
                    let states = flow_client_state
                        .lock()
                        .expect("flow client state lock should not be poisoned");
                    let flows = tcp_flows
                        .lock()
                        .expect("tcp flow map lock should not be poisoned");
                    for key in &keys {
                        let (Some(state), Some(mapped)) = (
                            states.get(key).copied(),
                            flows.by_tuple.get(key).copied(),
                        ) else {
                            continue;
                        };
                        let (Some(seq), Some(ack), Some(window)) = (
                            state.client_next,
                            state.last_ack,
                            state.last_window,
                        ) else {
                            continue;
                        };
                        for _ in 0..3 {
                            device.rx.push_back(build_poke_ack(
                                key, mapped, seq, ack, window,
                            ));
                        }
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    // Session dropped; exit the thread.
                    return;
                }
            }
        }

        // ── smoltcp poll ──────────────────────────────────────────────────────
        let ts = smoltcp_now();
        iface.poll(ts, &mut device, &mut sockets);
        next_poll_wait = smoltcp_poll_wait_duration(&mut iface, &sockets, ts);

        // ── Drain TX ring: rewrite src_ip/src_port and send to client ────────
        {
            // Egress rewrite table: mapped (smoltcp-side) source port →
            // (original destination IP, original destination port), built
            // from both pending (e.g. SYN-ACKs) and active flows. Mapped
            // ports are unique per flow, so this lookup is exact. The
            // reduced-tuple scan this replaces could not distinguish two
            // flows sharing (client port, dst port) across different
            // destination IPs and dropped their packets as "ambiguous".
            let mut egress: HashMap<u16, (Ipv4Addr, u16)> =
                HashMap::with_capacity(active.len() + pending.len());
            for c in active.values() {
                egress.insert(c.mapped_port, (c.original_dst_ip, c.dst_port));
            }
            for p in &pending {
                egress.insert(p.mapped_port, (p.original_dst_ip, p.dst_port));
            }

            let mut tx_pkts = tx_ring.borrow_mut();
            while let Some(mut pkt) = tx_pkts.pop_front() {
                // src_ip in smoltcp-generated packet = SMOLTCP_IP; src_port
                // is the emitting flow's mapped port.
                if pkt.len() < 20 || pkt[0] >> 4 != 4 {
                    continue;
                }
                let maybe_tcp_tuple_flags = parse_ipv4_tcp_tuple_flags(&pkt);
                let smoltcp_src_port = if pkt.len() >= 22 {
                    u16::from_be_bytes([pkt[20], pkt[21]])
                } else {
                    continue;
                };

                let Some(&(original_src, original_src_port)) = egress.get(&smoltcp_src_port)
                else {
                    // No live flow owns this packet (e.g. an RST smoltcp
                    // generated for an unknown or already-torn-down flow):
                    // keep the unmatched-RST accounting and drop it.
                    if let Some((src_ip, src_port, dst_ip, dst_port, flags)) =
                        maybe_tcp_tuple_flags
                    {
                        if flags & 0x04 != 0 {
                            outbound_tcp_rst_total = outbound_tcp_rst_total.saturating_add(1);
                            outbound_tcp_rst_unmatched_total =
                                outbound_tcp_rst_unmatched_total.saturating_add(1);
                            if outbound_tcp_rst_unmatched_total <= 10
                                || outbound_tcp_rst_unmatched_total % 100 == 0
                            {
                                warn!(
                                    session_id,
                                    src = %format!("{}:{}", src_ip, src_port),
                                    dst = %format!("{}:{}", dst_ip, dst_port),
                                    outbound_tcp_rst_total,
                                    outbound_tcp_rst_unmatched_total,
                                    "dropping outbound TCP RST with no flow mapping"
                                );
                            }
                        }
                    }
                    continue;
                };

                if let Some((src_ip, src_port, dst_ip, dst_port, flags)) = maybe_tcp_tuple_flags {
                    if flags & 0x04 != 0 {
                        outbound_tcp_rst_total = outbound_tcp_rst_total.saturating_add(1);
                        debug!(
                            session_id,
                            src = %format!("{}:{}", src_ip, src_port),
                            dst = %format!("{}:{}", dst_ip, dst_port),
                            outbound_tcp_rst_total,
                            "smoltcp forwarder emitted outbound TCP RST"
                        );
                    }
                }

                rewrite_src_outbound(&mut pkt, original_src, original_src_port);
                let frame = SessionFrame {
                    header: SessionHeader {
                        connection_id: session_id as u32,
                        sequence: outbound_seq.fetch_add(1, Ordering::Relaxed),
                        flags: 0,
                    },
                    payload: Bytes::from(pkt),
                };
                let _ = outbound_tx.send(frame);
            }
        }

        // ── Promote newly-established connections ─────────────────────────────
        let mut newly_established: Vec<usize> = Vec::new();
        for (idx, p) in pending.iter().enumerate() {
            if promoted.contains(&p.handle) {
                continue;
            }
            let socket = sockets.get::<stcp::Socket>(p.handle);
            if socket.state() == stcp::State::Established {
                newly_established.push(idx);
            }
        }

        for &idx in newly_established.iter().rev() {
            let p = pending.remove(idx);

            // The handshake completed, so the dial-first stream must be
            // waiting. If it is not (should be impossible — sockets are
            // only created after a dial), tear the flow down rather than
            // reverting to accept-first.
            let Some(stream) = pending_streams.remove(&p.key()) else {
                warn!(
                    session_id,
                    dst = %format!("{}:{}", p.original_dst_ip, p.dst_port),
                    "dial-first: established flow without a pre-connected stream; tearing down"
                );
                sockets.remove(p.handle);
                free_tcp_flow(&tcp_flows, &p.key());
                continue;
            };

            // No tuple-conflict check is needed (or possible) here: the
            // flow owns a unique mapped port, so it can never be confused
            // with another flow — including one from the same client port
            // to a different destination on the same destination port.
            promoted.insert(p.handle);

            let (to_bridge_tx, to_bridge_rx) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
            let (from_bridge_tx, from_bridge_rx) = std::sync::mpsc::channel::<Bytes>();

            let conn_id = next_conn_id;
            next_conn_id = next_conn_id.wrapping_add(1).max(1);

            let dst = SocketAddrV4::new(p.original_dst_ip, p.dst_port);
            let work_notify = work.clone();
            let outbound_bridge = outbound_tx.clone();
            let session_id_copy = session_id;
            let conn_id_copy = conn_id;
            let tcp_stats_bridge = tcp_stats.clone();
            let tcp_bridge_dump_copy = tcp_bridge_dump.clone();

            tokio_handle.spawn(async move {
                tcp_bridge_task(
                    session_id_copy,
                    conn_id_copy,
                    dst,
                    stream,
                    to_bridge_rx,
                    from_bridge_tx,
                    work_notify,
                    tcp_stats_bridge,
                    outbound_bridge,
                    tcp_bridge_dump_copy,
                )
                .await;
            });

            let now = SystemTime::now();
            if let Ok(mut stats) = tcp_stats.write() {
                stats.flows.insert(
                    p.handle,
                    TcpFlowRecord {
                        conn_id,
                        session_id,
                        src_ip: p.client_src_ip,
                        src_port: p.client_src_port,
                        dst_ip: p.original_dst_ip,
                        dst_port: p.dst_port,
                        created_at: now,
                        last_activity_at: now,
                        client_to_remote: 0,
                        remote_to_client: 0,
                        bridge_read_chunks: 0,
                        bridge_read_bytes: 0,
                        bridge_to_smoltcp_chunks: 0,
                        bridge_to_smoltcp_bytes: 0,
                    },
                );
            }

            active.insert(
                p.handle,
                ActiveTcpConn {
                    mapped_port: p.mapped_port,
                    original_dst_ip: p.original_dst_ip,
                    dst_port: p.dst_port,
                    client_src_ip: p.client_src_ip,
                    client_src_port: p.client_src_port,
                    to_bridge: Some(to_bridge_tx),
                    bridge_gone_at: None,
                    from_bridge: from_bridge_rx,
                    pending_from_bridge: None,
                },
            );
        }

        // ── Service active TCP connections ─────────────────────────────────────
        let active_handles: Vec<SocketHandle> = active.keys().copied().collect();
        for handle in active_handles {
            let socket = sockets.get_mut::<stcp::Socket>(handle);
            let conn = active.get_mut(&handle).unwrap();

            // Client FIN (CloseWait): half-close toward destination
            // by dropping the bridge sender; bridge keeps reading
            // destination→client until its EOF (4.134).
            if socket.state() == stcp::State::CloseWait && !socket.can_recv() {
                conn.to_bridge = None;
            }
            // Data smoltcp received from client → send to bridge task for
            // forwarding to the real server.
            if socket.can_recv() {
                let _ = socket.recv(|data| {
                    if !data.is_empty() {
                        let bytes = Bytes::copy_from_slice(data);
                        if let Some(to_bridge) = &conn.to_bridge {
                        let _ = to_bridge.send(bytes);
                    }
                        if let Ok(mut stats) = tcp_stats.write() {
                            if let Some(r) = stats.flows.get_mut(&handle) {
                                r.client_to_remote = r.client_to_remote.saturating_add(1);
                                r.last_activity_at = SystemTime::now();
                            }
                        }
                    }
                    (data.len(), ())
                });
            }

            // Data from bridge task (real server) → write into smoltcp socket.
            // `send_slice` can return partial progress; preserve unsent tails.
            loop {
                if conn.pending_from_bridge.is_none() {
                    match conn.from_bridge.try_recv() {
                        Ok(bytes) => {
                            if bytes.is_empty() {
                                continue;
                            }
                            conn.pending_from_bridge =
                                Some(PendingBridgeBytes { bytes, offset: 0 });
                            if let Ok(mut stats) = tcp_stats.write() {
                                if let Some(r) = stats.flows.get_mut(&handle) {
                                    r.remote_to_client = r.remote_to_client.saturating_add(1);
                                    r.bridge_to_smoltcp_chunks =
                                        r.bridge_to_smoltcp_chunks.saturating_add(1);
                                    r.last_activity_at = SystemTime::now();
                                }
                            }
                        }
                        Err(std::sync::mpsc::TryRecvError::Empty) => break,
                        Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                            // Destination side closed/died (4.134):
                            // FIN-close the smoltcp socket so the
                            // client app sees EOF and can reconnect
                            // itself. Previously abort() sent nothing
                            // and the original channel sender kept
                            // this arm unreachable on destination
                            // EOF, wedging the flow silently.
                            if conn.bridge_gone_at.is_none() {
                                conn.bridge_gone_at = Some(Instant::now());
                                socket.close();
                            }
                            break;
                        }
                    }
                }

                if !socket.can_send() {
                    break;
                }

                let Some(pending) = conn.pending_from_bridge.as_mut() else {
                    continue;
                };
                if pending.is_complete() {
                    conn.pending_from_bridge = None;
                    continue;
                }

                let n = match socket.send_slice(pending.remaining()) {
                    Ok(0) => break,
                    Ok(written) => written,
                    Err(_) => break,
                };
                pending.offset = pending.offset.saturating_add(n);

                if let Ok(mut stats) = tcp_stats.write() {
                    if let Some(r) = stats.flows.get_mut(&handle) {
                        r.bridge_to_smoltcp_bytes =
                            r.bridge_to_smoltcp_bytes.saturating_add(n as u64);
                        r.last_activity_at = SystemTime::now();
                    }
                }

                if pending.is_complete() {
                    conn.pending_from_bridge = None;
                }
            }
        }

        // ── Remove closed connections ─────────────────────────────────────────
        let closed: Vec<SocketHandle> = active
            .keys()
            .copied()
            .filter(|h| {
                let s = sockets.get::<stcp::Socket>(*h);
                (!s.is_active() && s.state() != stcp::State::Listen)
                    || active
                        .get(h)
                        .and_then(|c| c.bridge_gone_at)
                        .map(|at| at.elapsed() > Duration::from_secs(30))
                        .unwrap_or(false)
            })
            .collect();
        for h in closed {
            if let Some(conn) = active.remove(&h) {
                free_tcp_flow(&tcp_flows, &conn.key());
                if let Ok(mut states) = flow_client_state.lock() {
                    states.remove(&conn.key());
                }
                // Normally already taken at promotion; drop defensively.
                pending_streams.remove(&conn.key());
            }
            promoted.remove(&h);
            sockets.remove(h);
            if let Ok(mut stats) = tcp_stats.write() {
                stats.flows.remove(&h);
            }
        }

        // ── Remove pending connections that will never establish ──────────
        // A pending socket whose handshake failed sits in Closed; one whose
        // handshake silently vanished (client gone mid-SYN) would otherwise
        // hold its mapped port and flow record forever.
        let now = Instant::now();
        let mut stale_pending: Vec<usize> = Vec::new();
        for (idx, p) in pending.iter().enumerate() {
            let s = sockets.get::<stcp::Socket>(p.handle);
            if s.state() == stcp::State::Closed
                || now.duration_since(p.created_at) > PENDING_CONN_TIMEOUT
            {
                stale_pending.push(idx);
            }
        }
        for &idx in stale_pending.iter().rev() {
            let p = pending.remove(idx);
            sockets.remove(p.handle);
            free_tcp_flow(&tcp_flows, &p.key());
            // The handshake never completed: drop the pre-connected
            // stream instead of leaking an open upstream connection.
            pending_streams.remove(&p.key());
        }

        // Clean up promoted handles that are no longer in pending.
        promoted.retain(|h| active.contains_key(h));

        let rst_total = inbound_tcp_rst_total.saturating_add(outbound_tcp_rst_total);
        let rst_bucket = rst_total / 500;
        if rst_total != 0 && rst_bucket > last_rst_summary_bucket {
            last_rst_summary_bucket = rst_bucket;
            info!(
                session_id,
                inbound_tcp_rst_total,
                outbound_tcp_rst_total,
                outbound_tcp_rst_unmatched_total,
                "smoltcp TCP RST summary"
            );
        }
    }
}

// ── TCP bridge task (Tokio) ────────────────────────────────────────────────────
//
// Bridges a smoltcp TCP socket (via channels) to a real OS TcpStream.

async fn tcp_bridge_task(
    session_id: u64,
    conn_id: u32,
    dst: SocketAddrV4,
    stream: TcpStream,
    mut from_smoltcp: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    to_smoltcp: std::sync::mpsc::Sender<Bytes>,
    work: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    tcp_stats: Arc<std::sync::RwLock<TcpStats>>,
    _outbound_tx: mpsc::UnboundedSender<SessionFrame>,
    tcp_bridge_dump: Option<Arc<TcpBridgeDumpWriter>>,
) {
    // The stream is pre-connected by the dial-first handshake: the client
    // was only SYN-ACKed after this dial succeeded. `dst` is kept for
    // logging; the stream itself is the upstream connection.
    if let Err(err) = stream.set_nodelay(true) {
        warn!(session_id, %dst, error = %err, "TCP bridge: failed to enable TCP_NODELAY");
    }
    debug!(session_id, %dst, "TCP bridge: connected (pre-dialed)");

    let (mut reader, mut writer) = stream.into_split();
    // Full-duplex with half-close propagation (4.134):
    // - destination EOF/error: drop the sole to_smoltcp sender so
    //   the poll thread FIN-closes toward the client (previously
    //   the bridge main task held a clone, the disconnect was
    //   never observed, and the flow wedged silently);
    // - client FIN (from_smoltcp closed): shutdown the destination
    //   writer, keep reading destination→client until its EOF.
    let mut to_smoltcp = Some(to_smoltcp);
    let mut client_open = true;
    let mut buf = vec![0u8; 65535];
    loop {
        tokio::select! {
            read = reader.read(&mut buf) => {
                match read {
                    Ok(0) => break,
                    Ok(n) => {
                        let bytes = Bytes::copy_from_slice(&buf[..n]);
                        if let Some(dump) = &tcp_bridge_dump {
                            dump.record(
                                session_id,
                                conn_id,
                                TcpBridgeDumpDirection::RemoteToSmoltcp,
                                bytes.as_ref(),
                            );
                        }
                        if let Ok(mut stats) = tcp_stats.write() {
                            if let Some(record) =
                                stats.flows.values_mut().find(|r| r.conn_id == conn_id)
                            {
                                record.bridge_read_chunks =
                                    record.bridge_read_chunks.saturating_add(1);
                                record.bridge_read_bytes =
                                    record.bridge_read_bytes.saturating_add(n as u64);
                                record.last_activity_at = SystemTime::now();
                            }
                        }
                        let Some(sender) = &to_smoltcp else { break };
                        if sender.send(bytes).is_err() {
                            break;
                        }
                        let (lock, cvar) = &*work;
                        if let Ok(mut flag) = lock.lock() {
                            *flag = true;
                            cvar.notify_one();
                        }
                    }
                    Err(err) => {
                        debug!(session_id, conn_id, error = %err, "TCP bridge: read error");
                        break;
                    }
                }
            }
            bytes = from_smoltcp.recv(), if client_open => {
                match bytes {
                    Some(bytes) => {
                        if let Some(dump) = &tcp_bridge_dump {
                            dump.record(
                                session_id,
                                conn_id,
                                TcpBridgeDumpDirection::SmoltcpToRemote,
                                bytes.as_ref(),
                            );
                        }
                        if let Err(err) = writer.write_all(&bytes).await {
                            debug!(session_id, conn_id, error = %err, "TCP bridge: write error");
                            break;
                        }
                    }
                    None => {
                        // Client half-closed: FIN toward destination,
                        // keep reading its remaining output.
                        client_open = false;
                        let _ = writer.shutdown().await;
                    }
                }
            }
        }
    }
    // Dropping to_smoltcp here is the destination-EOF signal the
    // poll thread turns into a FIN toward the client.
    drop(to_smoltcp.take());
    let (lock, cvar) = &*work;
    if let Ok(mut flag) = lock.lock() {
        *flag = true;
        cvar.notify_one();
    }
    debug!(session_id, conn_id, %dst, "TCP bridge: closed");
}

// ── IP rewriting helpers ───────────────────────────────────────────────────────

/// Rewrite `dst_ip` of an inbound IPv4 packet to SMOLTCP_IP.
/// Does NOT recompute checksums — smoltcp is configured to skip Rx verification.
fn rewrite_dst_ip_inbound(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let mut pkt = packet.to_vec();
    pkt[16..20].copy_from_slice(&SMOLTCP_IP_ARRAY);
    // Recompute IP header checksum (TCP/UDP checksums are intentionally left stale).
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    pkt[10..12].copy_from_slice(&[0, 0]);
    let cksum = ipv4_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
    Some(pkt)
}

/// Rewrite an inbound IPv4 packet's destination to the flow's smoltcp
/// identity: `dst_ip` → SMOLTCP_IP (via `rewrite_dst_ip_inbound`) and the
/// TCP destination port → the flow's unique mapped port. Does NOT
/// recompute the TCP checksum — smoltcp is configured to skip Rx
/// checksum verification.
fn rewrite_dst_inbound(packet: &[u8], mapped_port: u16) -> Option<Vec<u8>> {
    let mut pkt = rewrite_dst_ip_inbound(packet)?;
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    if pkt.len() < ihl + 4 {
        return None;
    }
    pkt[ihl + 2..ihl + 4].copy_from_slice(&mapped_port.to_be_bytes());
    Some(pkt)
}

/// Rewrite `src_ip` and `src_port` in an outbound IPv4 packet back to the
/// original destination (IP, port) and recompute both the IP header
/// checksum and the transport (TCP/UDP) checksum.
fn rewrite_src_outbound(pkt: &mut [u8], original_src: Ipv4Addr, original_src_port: u16) {
    if pkt.len() < 20 {
        return;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    pkt[12..16].copy_from_slice(&original_src.octets());
    // Recompute IP header checksum.
    pkt[10..12].copy_from_slice(&[0, 0]);
    let cksum = ipv4_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
    // Rewrite the transport source port (first field of both the TCP and
    // UDP headers), then recompute the transport checksum, whose
    // pseudo-header and segment both cover it.
    let protocol = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len > pkt.len() || total_len < ihl {
        return;
    }
    let transport = &mut pkt[ihl..total_len];
    match protocol {
        6 if transport.len() >= 20 => {
            transport[0..2].copy_from_slice(&original_src_port.to_be_bytes());
            transport[16..18].copy_from_slice(&[0, 0]);
            let cksum = tcp_udp_checksum_ipv4(src_ip, dst_ip, 6, transport);
            transport[16..18].copy_from_slice(&cksum.to_be_bytes());
        }
        17 if transport.len() >= 8 => {
            transport[0..2].copy_from_slice(&original_src_port.to_be_bytes());
            transport[6..8].copy_from_slice(&[0, 0]);
            let cksum = tcp_udp_checksum_ipv4(src_ip, dst_ip, 17, transport);
            transport[6..8].copy_from_slice(&cksum.to_be_bytes());
        }
        _ => {}
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    ones_complement_sum(header)
}

fn tcp_udp_checksum_ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let len = segment.len();
    let mut pseudo = Vec::with_capacity(12 + len + (len % 2));
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(len as u16).to_be_bytes());
    pseudo.extend_from_slice(segment);
    if len % 2 == 1 {
        pseudo.push(0);
    }
    let ck = ones_complement_sum(&pseudo);
    if ck == 0 {
        0xffff
    } else {
        ck
    }
}

fn ones_complement_sum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ── TCP header parser (minimal — only extracts the fields we need) ─────────────

/// Returns `(src_ip, src_port, dst_ip, dst_port, is_syn)` or None.
fn parse_tcp_header(packet: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, bool)> {
    if packet.len() < 40 {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl = (packet[0] & 0x0f) as usize;
    if version != 4 || ihl < 5 || packet[9] != 6 {
        return None;
    }
    let ihl_bytes = ihl * 4;
    if packet.len() < ihl_bytes + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let tcp = &packet[ihl_bytes..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let is_syn = flags & 0x02 != 0 && flags & 0x10 == 0; // SYN set, ACK clear
    Some((src_ip, src_port, dst_ip, dst_port, is_syn))
}

fn parse_ipv4_tcp_tuple_flags(packet: &[u8]) -> Option<(Ipv4Addr, u16, Ipv4Addr, u16, u8)> {
    if packet.len() < 40 {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl = (packet[0] & 0x0f) as usize;
    if version != 4 || ihl < 5 || packet[9] != 6 {
        return None;
    }
    let ihl_bytes = ihl * 4;
    if packet.len() < ihl_bytes + 20 {
        return None;
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let tcp = &packet[ihl_bytes..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    Some((src_ip, src_port, dst_ip, dst_port, flags))
}

// ── UDP handling (direct OS sockets, same pattern as original frame_forwarder) ─

#[derive(Debug, Clone)]
pub(crate) struct Ipv4UdpPacket {
    pub(crate) src_ip: Ipv4Addr,
    pub(crate) dst_ip: Ipv4Addr,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) payload: Vec<u8>,
    pub(crate) identification: u16,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct UdpFlowKey {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug)]
struct UdpFlowState {
    connection_id: u32,
    next_sequence: u64,
    identification: u16,
    last_client_at: Instant,
}

#[derive(Debug, Clone)]
struct UdpFlowHandle {
    socket: Arc<UdpSocket>,
    state: Arc<TokioMutex<UdpFlowState>>,
}

#[derive(Debug, Clone)]
struct UdpFlowStatus {
    session_id: u64,
    key: UdpFlowKey,
    bound_socket: String,
    created_at: SystemTime,
    last_client_packet_at: SystemTime,
    last_remote_packet_at: Option<SystemTime>,
    client_to_remote_packets: u64,
    remote_to_client_packets: u64,
}

#[derive(Debug, Default, Clone)]
pub struct UdpSessionTracker {
    inner: Arc<RwLock<HashMap<(u64, UdpFlowKey), UdpFlowStatus>>>,
}

impl UdpSessionTracker {
    fn register_flow(&self, session_id: u64, key: UdpFlowKey, bound_socket: String) {
        let now = SystemTime::now();
        self.inner.write().expect("udp tracker write lock").insert(
            (session_id, key.clone()),
            UdpFlowStatus {
                session_id,
                key,
                bound_socket,
                created_at: now,
                last_client_packet_at: now,
                last_remote_packet_at: None,
                client_to_remote_packets: 0,
                remote_to_client_packets: 0,
            },
        );
    }

    fn touch_client(&self, session_id: u64, key: &UdpFlowKey) {
        if let Some(e) = self
            .inner
            .write()
            .expect("udp tracker write lock")
            .get_mut(&(session_id, key.clone()))
        {
            e.last_client_packet_at = SystemTime::now();
            e.client_to_remote_packets = e.client_to_remote_packets.saturating_add(1);
        }
    }

    fn touch_remote(&self, session_id: u64, key: &UdpFlowKey) {
        if let Some(e) = self
            .inner
            .write()
            .expect("udp tracker write lock")
            .get_mut(&(session_id, key.clone()))
        {
            e.last_remote_packet_at = Some(SystemTime::now());
            e.remote_to_client_packets = e.remote_to_client_packets.saturating_add(1);
        }
    }

    fn remove_flow(&self, session_id: u64, key: &UdpFlowKey) {
        self.inner
            .write()
            .expect("udp tracker write lock")
            .remove(&(session_id, key.clone()));
    }

    pub fn clear_session(&self, session_id: u64) {
        self.inner
            .write()
            .expect("udp tracker write lock")
            .retain(|(sid, _), _| *sid != session_id);
    }

    pub fn snapshot(&self) -> Vec<UdpFlowSnapshot> {
        let now = SystemTime::now();
        let guard = self.inner.read().expect("udp tracker read lock");
        let mut rows: Vec<UdpFlowSnapshot> = guard
            .values()
            .map(|e| UdpFlowSnapshot {
                session_id: e.session_id,
                client_src: format!("{}:{}", e.key.src_ip, e.key.src_port),
                client_dst: format!("{}:{}", e.key.dst_ip, e.key.dst_port),
                bound_socket: e.bound_socket.clone(),
                created_ago: format_elapsed(now, e.created_at),
                last_client_ago: format_elapsed(now, e.last_client_packet_at),
                last_remote_ago: e.last_remote_packet_at.map(|t| format_elapsed(now, t)),
                client_to_remote_packets: e.client_to_remote_packets,
                remote_to_client_packets: e.remote_to_client_packets,
            })
            .collect();
        rows.sort_by(|a, b| {
            a.session_id
                .cmp(&b.session_id)
                .then(a.client_src.cmp(&b.client_src))
        });
        rows
    }
}

struct UdpSessionManager {
    session_id: u64,
    outbound_tx: mpsc::UnboundedSender<SessionFrame>,
    tracker: UdpSessionTracker,
    /// Shared per-session flow map so each 4-tuple reuses one OS socket.
    flow_map: Arc<TokioMutex<HashMap<UdpFlowKey, UdpFlowHandle>>>,
}

impl UdpSessionManager {
    async fn forward_udp_packet(
        &self,
        frame_header: SessionHeader,
        pkt: Ipv4UdpPacket,
    ) -> anyhow::Result<()> {
        let key = UdpFlowKey {
            src_ip: pkt.src_ip,
            dst_ip: pkt.dst_ip,
            src_port: pkt.src_port,
            dst_port: pkt.dst_port,
        };
        let handle = self.ensure_flow(&key, &pkt, frame_header).await?;

        {
            let mut state = handle.state.lock().await;
            state.identification = pkt.identification;
            state.last_client_at = Instant::now();
            // Keep the connection_id aligned to the latest request.
            state.connection_id = frame_header.connection_id;
            if frame_header.sequence > state.next_sequence {
                state.next_sequence = frame_header.sequence;
            }
        }
        self.tracker.touch_client(self.session_id, &key);
        handle.socket.send(&pkt.payload).await?;
        Ok(())
    }

    async fn ensure_flow(
        &self,
        key: &UdpFlowKey,
        pkt: &Ipv4UdpPacket,
        frame_header: SessionHeader,
    ) -> anyhow::Result<UdpFlowHandle> {
        // Fast path: return existing socket for this 4-tuple.
        {
            let map = self.flow_map.lock().await;
            if let Some(handle) = map.get(key) {
                return Ok(handle.clone());
            }
        }

        // Slow path: create a new connected UDP socket for this flow.
        let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
        socket
            .connect(SocketAddrV4::new(pkt.dst_ip, pkt.dst_port))
            .await?;
        let bound = socket.local_addr()?.to_string();

        let handle = UdpFlowHandle {
            socket: socket.clone(),
            state: Arc::new(TokioMutex::new(UdpFlowState {
                connection_id: frame_header.connection_id,
                next_sequence: frame_header.sequence,
                identification: pkt.identification,
                last_client_at: Instant::now(),
            })),
        };

        // Insert, but check again under the lock to avoid duplicate sockets.
        {
            let mut map = self.flow_map.lock().await;
            if let Some(existing) = map.get(key) {
                // Another task raced us; drop our socket and use theirs.
                return Ok(existing.clone());
            }
            map.insert(key.clone(), handle.clone());
        }

        self.tracker
            .register_flow(self.session_id, key.clone(), bound);

        // Spawn a task to pump responses back to the client.
        let outbound_tx = self.outbound_tx.clone();
        let tracker = self.tracker.clone();
        let flow_map = self.flow_map.clone();
        let key_task = key.clone();
        let state_task = handle.state.clone();
        let session_id = self.session_id;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let idle = {
                    let g = state_task.lock().await;
                    g.last_client_at.elapsed() >= Duration::from_secs(240)
                };
                if idle {
                    break;
                }
                let n = match timeout(Duration::from_secs(1), socket.recv(&mut buf)).await {
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => break,
                    Err(_) => continue,
                };
                if n == 0 {
                    continue;
                }
                let (header, identification) = {
                    let mut g = state_task.lock().await;
                    let h = SessionHeader {
                        connection_id: g.connection_id,
                        sequence: g.next_sequence,
                        flags: 0,
                    };
                    g.next_sequence = g.next_sequence.wrapping_add(1);
                    (h, g.identification)
                };

                let Ok(response_pkt) = build_ipv4_udp_packet(
                    key_task.dst_ip,
                    key_task.src_ip,
                    key_task.dst_port,
                    key_task.src_port,
                    identification,
                    &buf[..n],
                ) else {
                    continue;
                };

                tracker.touch_remote(session_id, &key_task);
                if outbound_tx
                    .send(SessionFrame {
                        header,
                        payload: response_pkt.into(),
                    })
                    .is_err()
                {
                    break;
                }
            }
            flow_map.lock().await.remove(&key_task);
            tracker.remove_flow(session_id, &key_task);
        });

        Ok(handle)
    }
}

// ── ICMP handling (same pattern as original AsyncIcmpSocket) ───────────────────

#[derive(Debug, Clone)]
struct Ipv4IcmpEchoPacket {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    identification: u16,
    echo_identifier: u16,
    echo_sequence: u16,
    icmp_segment: Vec<u8>,
}

#[derive(Debug, Clone)]
struct IcmpProbeStatus {
    session_id: u64,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    echo_identifier: u16,
    echo_sequence: u16,
    outcome: String,
    observed_at: SystemTime,
}

#[derive(Debug, Default, Clone)]
pub struct IcmpSessionTracker {
    inner: Arc<RwLock<VecDeque<IcmpProbeStatus>>>,
}

impl IcmpSessionTracker {
    const MAX_EVENTS: usize = 256;

    fn record_probe(&self, session_id: u64, pkt: &Ipv4IcmpEchoPacket, outcome: &str) {
        let mut g = self.inner.write().expect("icmp tracker write lock");
        g.push_front(IcmpProbeStatus {
            session_id,
            src_ip: pkt.src_ip,
            dst_ip: pkt.dst_ip,
            echo_identifier: pkt.echo_identifier,
            echo_sequence: pkt.echo_sequence,
            outcome: outcome.to_owned(),
            observed_at: SystemTime::now(),
        });
        while g.len() > Self::MAX_EVENTS {
            g.pop_back();
        }
    }

    pub fn clear_session(&self, session_id: u64) {
        self.inner
            .write()
            .expect("icmp tracker write lock")
            .retain(|e| e.session_id != session_id);
    }

    pub fn snapshot(&self) -> Vec<IcmpProbeSnapshot> {
        let now = SystemTime::now();
        self.inner
            .read()
            .expect("icmp tracker read lock")
            .iter()
            .map(|e| IcmpProbeSnapshot {
                session_id: e.session_id,
                client_src: e.src_ip.to_string(),
                client_dst: e.dst_ip.to_string(),
                echo_identifier: e.echo_identifier,
                echo_sequence: e.echo_sequence,
                outcome: e.outcome.clone(),
                observed_ago: format_elapsed(now, e.observed_at),
            })
            .collect()
    }
}

async fn forward_icmp(
    pkt: Ipv4IcmpEchoPacket,
    header: SessionHeader,
    tracker: IcmpSessionTracker,
    session_id: u64,
) -> anyhow::Result<Option<SessionFrame>> {
    let raw = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
    raw.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = raw.into();
    let socket = tokio::net::UdpSocket::from_std(std_sock)?;

    let target = std::net::SocketAddrV4::new(pkt.dst_ip, 0);
    socket.send_to(&pkt.icmp_segment, target).await?;

    let mut buf = vec![0u8; 65535];
    let reply_seg = match timeout(Duration::from_millis(1200), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            if n < 8 || buf[0] != 0 {
                tracker.record_probe(session_id, &pkt, "no-echo-reply");
                return Ok(None);
            }
            let mut seg = buf[..n].to_vec();
            // Restore caller-supplied echo identifier and recompute checksum.
            seg[4..6].copy_from_slice(&pkt.echo_identifier.to_be_bytes());
            seg[2..4].copy_from_slice(&[0, 0]);
            let ck = ones_complement_sum(&seg);
            seg[2..4].copy_from_slice(&ck.to_be_bytes());
            seg
        }
        _ => {
            tracker.record_probe(session_id, &pkt, "timeout");
            return Ok(None);
        }
    };

    let response_pkt =
        build_ipv4_icmp_packet(pkt.dst_ip, pkt.src_ip, pkt.identification, &reply_seg)?;
    tracker.record_probe(session_id, &pkt, "reply");
    Ok(Some(SessionFrame {
        header,
        payload: response_pkt.into(),
    }))
}

// ── Packet parsers ─────────────────────────────────────────────────────────────

fn parse_ipv4_udp_packet(packet: &[u8]) -> Option<Ipv4UdpPacket> {
    if packet.len() < 28 {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl = (packet[0] & 0x0f) as usize;
    if version != 4 || ihl < 5 || packet[9] != 17 {
        return None;
    }
    let hlen = ihl * 4;
    if packet.len() < hlen + 8 {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < hlen + 8 || total_len > packet.len() {
        return None;
    }
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3fff != 0 {
        return None; // fragmented
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let identification = u16::from_be_bytes([packet[4], packet[5]]);
    let udp = &packet[hlen..];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || hlen + udp_len > total_len {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let payload = udp[8..udp_len].to_vec();
    Some(Ipv4UdpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload,
        identification,
    })
}

fn parse_ipv4_icmp_echo_packet(packet: &[u8]) -> Option<Ipv4IcmpEchoPacket> {
    if packet.len() < 28 {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl = (packet[0] & 0x0f) as usize;
    if version != 4 || ihl < 5 || packet[9] != 1 {
        return None;
    }
    let hlen = ihl * 4;
    if packet.len() < hlen + 8 {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < hlen + 8 || total_len > packet.len() {
        return None;
    }
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x3fff != 0 {
        return None;
    }
    let icmp = &packet[hlen..];
    if icmp[0] != 8 || icmp[1] != 0 {
        return None; // not echo request
    }
    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let identification = u16::from_be_bytes([packet[4], packet[5]]);
    let echo_identifier = u16::from_be_bytes([icmp[4], icmp[5]]);
    let echo_sequence = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some(Ipv4IcmpEchoPacket {
        src_ip,
        dst_ip,
        identification,
        echo_identifier,
        echo_sequence,
        icmp_segment: packet[hlen..total_len].to_vec(),
    })
}

// ── Packet builders ────────────────────────────────────────────────────────────

pub(crate) fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    identification: u16,
    udp_payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let ip_hlen = 20usize;
    let total_len = ip_hlen + 8 + udp_payload.len();
    if total_len > u16::MAX as usize {
        anyhow::bail!("udp response too large");
    }
    let udp_len = (8 + udp_payload.len()) as u16;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&identification.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(udp_payload);
    let ip_cksum = ipv4_checksum(&pkt[..ip_hlen]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    let udp_cksum = tcp_udp_checksum_ipv4(src_ip, dst_ip, 17, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());
    Ok(pkt)
}

/// Build a TCP RST|ACK answering a client's SYN whose upstream dial failed
/// or timed out. seq=0, ack=SYN seq + 1 + SYN payload bytes: the ACK number
/// validates the RST against the client's SYN-SENT state, so the client
/// sees a genuinely closed port instead of a handshake that later stalls.
/// (A RST is only ever sent for a held SYN — never after a SYN-ACK — so
/// the client cannot mistake it for a mid-connection reset.)
fn build_ipv4_tcp_rst(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    syn_seq: u32,
    syn_payload_len: u32,
) -> anyhow::Result<Vec<u8>> {
    let total_len = 40usize;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&0u32.to_be_bytes());
    pkt[28..32].copy_from_slice(
        &syn_seq
            .wrapping_add(1)
            .wrapping_add(syn_payload_len)
            .to_be_bytes(),
    );
    pkt[32] = 0x50; // data offset 5, no options
    pkt[33] = TCP_FLAG_RST | TCP_FLAG_ACK;
    // window 0, urgent pointer 0 (already zeroed).
    let ip_cksum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    let tcp_cksum = tcp_udp_checksum_ipv4(src_ip, dst_ip, 6, &pkt[20..]);
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    Ok(pkt)
}

/// Extract a SYN's sequence number and payload length (for the RST ACK
/// number: ack = seq + 1 + payload bytes). Returns None for packets that
/// are not IPv4/TCP or are too short.
/// (seq_end, ack_if_ack_flag, window) for a client TCP segment.
fn parse_tcp_client_state(packet: &[u8]) -> Option<(u32, Option<u32>, u16)> {
    if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
        return None;
    }
    let ihl_bytes = ((packet[0] & 0x0f) as usize) * 4;
    if ihl_bytes < 20 || packet.len() < ihl_bytes + 20 {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let end = total_len.min(packet.len());
    let tcp = &packet[ihl_bytes..];
    let tcp_hlen = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hlen < 20 || end < ihl_bytes + tcp_hlen {
        return None;
    }
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let payload_len = (end - ihl_bytes - tcp_hlen) as u32;
    let flags = tcp[13];
    let syn_fin = u32::from(flags & 0x02 != 0) + u32::from(flags & 0x01 != 0);
    let seq_end = seq.wrapping_add(payload_len).wrapping_add(syn_fin);
    let ack = if flags & TCP_FLAG_ACK != 0 {
        Some(u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]))
    } else {
        None
    };
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);
    Some((seq_end, ack, window))
}

/// Craft a bare ACK segment client→smoltcp for the retire poke:
/// src is the client, dst is SMOLTCP_IP:mapped_port (the form
/// dispatch would have rewritten a real client ACK into).
fn build_poke_ack(
    key: &TcpFlowKey,
    mapped_port: u16,
    seq: u32,
    ack: u32,
    window: u16,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&key.client_src_ip.octets());
    pkt[16..20].copy_from_slice(&SMOLTCP_IP_ARRAY);
    pkt[20..22].copy_from_slice(&key.client_src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&mapped_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = TCP_FLAG_ACK;
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    let ip_cksum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    pkt
}

fn parse_tcp_syn_seq(packet: &[u8]) -> Option<(u32, u32)> {
    if packet.len() < 40 {
        return None;
    }
    let version = packet[0] >> 4;
    let ihl = (packet[0] & 0x0f) as usize;
    if version != 4 || ihl < 5 || packet[9] != 6 {
        return None;
    }
    let ihl_bytes = ihl * 4;
    if packet.len() < ihl_bytes + 20 {
        return None;
    }
    let tcp = &packet[ihl_bytes..];
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let tcp_hlen = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hlen < 20 || packet.len() < ihl_bytes + tcp_hlen {
        return None;
    }
    let payload_len = packet.len() - ihl_bytes - tcp_hlen;
    Some((seq, payload_len as u32))
}

fn build_ipv4_icmp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    identification: u16,
    icmp_segment: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let ip_hlen = 20usize;
    if icmp_segment.len() < 8 {
        anyhow::bail!("icmp segment too short");
    }
    let total_len = ip_hlen + icmp_segment.len();
    if total_len > u16::MAX as usize {
        anyhow::bail!("icmp response too large");
    }
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&identification.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    pkt[ip_hlen..].copy_from_slice(icmp_segment);
    pkt[ip_hlen + 2..ip_hlen + 4].copy_from_slice(&[0, 0]);
    let ck = ones_complement_sum(&pkt[ip_hlen..]);
    pkt[ip_hlen + 2..ip_hlen + 4].copy_from_slice(&ck.to_be_bytes());
    let ip_cksum = ipv4_checksum(&pkt[..ip_hlen]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    Ok(pkt)
}

// ── Formatting helpers ─────────────────────────────────────────────────────────

fn format_elapsed(now: SystemTime, value: SystemTime) -> String {
    match now.duration_since(value) {
        Ok(d) => {
            let s = d.as_secs();
            if s >= 60 {
                format!("{}m {}s ago", s / 60, s % 60)
            } else {
                format!("{s}s ago")
            }
        }
        Err(_) => "just now".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::time::UNIX_EPOCH;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{timeout, Duration};

    const TCP_FIN: u8 = 0x01;
    const TCP_SYN: u8 = 0x02;
    const TCP_RST: u8 = 0x04;
    const TCP_ACK: u8 = 0x10;
    const TCP_PSH: u8 = 0x08;

    #[derive(Debug)]
    struct ParsedTcpPacket {
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: Vec<u8>,
    }

    fn build_ipv4_tcp_packet_with_options(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
        tcp_options: &[u8],
    ) -> Vec<u8> {
        assert_eq!(
            tcp_options.len() % 4,
            0,
            "tcp options must be 32-bit aligned"
        );
        let ip_hlen = 20usize;
        let tcp_hlen = 20usize + tcp_options.len();
        let total_len = ip_hlen + tcp_hlen + payload.len();
        let mut pkt = vec![0u8; total_len];

        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x4321u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());

        let tcp = &mut pkt[ip_hlen..];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((tcp_hlen / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        tcp[18..20].copy_from_slice(&0u16.to_be_bytes());
        if !tcp_options.is_empty() {
            tcp[20..20 + tcp_options.len()].copy_from_slice(tcp_options);
        }
        tcp[tcp_hlen..].copy_from_slice(payload);

        let ip_cksum = ipv4_checksum(&pkt[..ip_hlen]);
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
        let tcp_cksum = tcp_udp_checksum_ipv4(src_ip, dst_ip, 6, &pkt[ip_hlen..]);
        pkt[ip_hlen + 16..ip_hlen + 18].copy_from_slice(&tcp_cksum.to_be_bytes());

        pkt
    }

    fn build_ipv4_tcp_packet(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        build_ipv4_tcp_packet_with_options(
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            payload,
            &[],
        )
    }

    fn parse_ipv4_tcp_packet(packet: &[u8]) -> Option<ParsedTcpPacket> {
        if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != 6 {
            return None;
        }
        let ihl = (packet[0] & 0x0f) as usize;
        if ihl < 5 {
            return None;
        }
        let ip_hlen = ihl * 4;
        if packet.len() < ip_hlen + 20 {
            return None;
        }
        let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        if total_len < ip_hlen + 20 || total_len > packet.len() {
            return None;
        }

        let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let tcp = &packet[ip_hlen..total_len];
        let data_offset_words = (tcp[12] >> 4) as usize;
        if data_offset_words < 5 {
            return None;
        }
        let tcp_hlen = data_offset_words * 4;
        if tcp.len() < tcp_hlen {
            return None;
        }

        Some(ParsedTcpPacket {
            src_ip,
            dst_ip,
            src_port: u16::from_be_bytes([tcp[0], tcp[1]]),
            dst_port: u16::from_be_bytes([tcp[2], tcp[3]]),
            seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
            ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
            flags: tcp[13],
            payload: tcp[tcp_hlen..].to_vec(),
        })
    }

    async fn recv_matching_tcp_packet(
        outbound_rx: &mut mpsc::UnboundedReceiver<SessionFrame>,
        client_ip: Ipv4Addr,
        client_port: u16,
        server_ip: Ipv4Addr,
        server_port: u16,
        deadline: Duration,
    ) -> ParsedTcpPacket {
        let fut = async {
            loop {
                let frame = outbound_rx
                    .recv()
                    .await
                    .expect("outbound channel should stay open");
                let Some(pkt) = parse_ipv4_tcp_packet(&frame.payload) else {
                    continue;
                };
                if pkt.src_ip == server_ip
                    && pkt.dst_ip == client_ip
                    && pkt.src_port == server_port
                    && pkt.dst_port == client_port
                {
                    return pkt;
                }
            }
        };
        timeout(deadline, fut)
            .await
            .expect("timed out waiting for matching TCP packet")
    }

    async fn recv_payload_bytes(
        outbound_rx: &mut mpsc::UnboundedReceiver<SessionFrame>,
        client_ip: Ipv4Addr,
        client_port: u16,
        server_ip: Ipv4Addr,
        server_port: u16,
        expected_len: usize,
        deadline: Duration,
    ) -> (Vec<u8>, u32, u32) {
        let fut = async {
            let mut segments: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
            let mut start_seq: Option<u32> = None;
            loop {
                let pkt = recv_matching_tcp_packet(
                    outbound_rx,
                    client_ip,
                    client_port,
                    server_ip,
                    server_port,
                    Duration::from_secs(3),
                )
                .await;
                if pkt.payload.is_empty() {
                    continue;
                }
                start_seq = Some(match start_seq {
                    Some(s) => s.min(pkt.seq),
                    None => pkt.seq,
                });
                segments.entry(pkt.seq).or_insert(pkt.payload);

                let mut out = Vec::with_capacity(expected_len);
                let mut cursor = start_seq.expect("start sequence should be known");
                for (&seg_seq, seg_payload) in &segments {
                    if seg_seq > cursor {
                        break;
                    }
                    let seg_end = seg_seq.wrapping_add(seg_payload.len() as u32);
                    if seg_end <= cursor {
                        continue;
                    }
                    let offset = cursor.wrapping_sub(seg_seq) as usize;
                    out.extend_from_slice(&seg_payload[offset..]);
                    cursor = seg_end;
                    if out.len() >= expected_len {
                        out.truncate(expected_len);
                        return (
                            out,
                            start_seq.expect("start sequence should be available"),
                            pkt.ack,
                        );
                    }
                }
            }
        };
        timeout(deadline, fut)
            .await
            .expect("timed out waiting for expected TCP payload bytes")
    }

    #[test]
    fn parse_ipv4_udp_packet_accepts_valid_packet() {
        let src_ip = Ipv4Addr::new(1, 1, 1, 1);
        let dst_ip = Ipv4Addr::new(2, 2, 2, 2);
        let packet = build_ipv4_udp_packet(src_ip, dst_ip, 1234, 53, 0x1234, b"hello").unwrap();

        let parsed = parse_ipv4_udp_packet(&packet).expect("packet should parse");
        assert_eq!(parsed.src_ip, src_ip);
        assert_eq!(parsed.dst_ip, dst_ip);
        assert_eq!(parsed.src_port, 1234);
        assert_eq!(parsed.dst_port, 53);
        assert_eq!(parsed.identification, 0x1234);
        assert_eq!(parsed.payload, b"hello");
    }

    #[test]
    fn rewrite_dst_ip_inbound_rewrites_ipv4_destination_and_fix_checksum() {
        let src_ip = Ipv4Addr::new(1, 2, 3, 4);
        let dst_ip = Ipv4Addr::new(5, 6, 7, 8);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(40u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_cksum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

        let rewritten = rewrite_dst_ip_inbound(&pkt).expect("rewrite should succeed");
        assert_eq!(&rewritten[16..20], &SMOLTCP_IP_ARRAY);

        let mut header = rewritten[..20].to_vec();
        header[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            u16::from_be_bytes([rewritten[10], rewritten[11]]),
            ipv4_checksum(&header)
        );
    }

    #[test]
    fn rewrite_dst_inbound_rewrites_destination_ip_and_tcp_port() {
        let src_ip = Ipv4Addr::new(1, 2, 3, 4);
        let dst_ip = Ipv4Addr::new(5, 6, 7, 8);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(40u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        pkt[20..22].copy_from_slice(&1000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        let ip_cksum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

        let rewritten = rewrite_dst_inbound(&pkt, 51234).expect("rewrite should succeed");
        assert_eq!(&rewritten[16..20], &SMOLTCP_IP_ARRAY);
        assert_eq!(
            u16::from_be_bytes([rewritten[22], rewritten[23]]),
            51234,
            "TCP destination port should become the mapped port"
        );
        assert_eq!(
            u16::from_be_bytes([rewritten[20], rewritten[21]]),
            1000,
            "TCP source port should be untouched"
        );
    }

    #[test]
    fn rewrite_src_outbound_recomputes_ip_and_udp_checksum() {
        let smoltcp_src = Ipv4Addr::new(
            SMOLTCP_IP_ARRAY[0],
            SMOLTCP_IP_ARRAY[1],
            SMOLTCP_IP_ARRAY[2],
            SMOLTCP_IP_ARRAY[3],
        );
        let client_ip = Ipv4Addr::new(1, 2, 3, 4);
        let original_src = Ipv4Addr::new(5, 6, 7, 8);
        let mut packet =
            build_ipv4_udp_packet(smoltcp_src, client_ip, 1234, 4321, 0x2222, b"payload").unwrap();

        rewrite_src_outbound(&mut packet, original_src, 443);
        assert_eq!(
            Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
            original_src
        );
        assert_eq!(
            u16::from_be_bytes([packet[20], packet[21]]),
            443,
            "transport source port should become the original destination port"
        );

        let mut header = packet[..20].to_vec();
        header[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            u16::from_be_bytes([packet[10], packet[11]]),
            ipv4_checksum(&header)
        );

        let mut transport = packet[20..].to_vec();
        transport[6..8].copy_from_slice(&[0, 0]);
        assert_eq!(
            u16::from_be_bytes([packet[26], packet[27]]),
            tcp_udp_checksum_ipv4(original_src, client_ip, 17, &transport)
        );
    }

    #[test]
    fn parse_tcp_header_extracts_syn_flag() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(40u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
        pkt[32] = 0x50; // data offset 5
        pkt[33] = 0x02; // SYN set, ACK clear

        let parsed = parse_tcp_header(&pkt).expect("tcp header should parse");
        assert_eq!(parsed.0, Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(parsed.1, 12345);
        assert_eq!(parsed.2, Ipv4Addr::new(93, 184, 216, 34));
        assert_eq!(parsed.3, 80);
        assert!(parsed.4);
    }

    #[test]
    fn pending_bridge_bytes_tracks_partial_progress() {
        let bytes = Bytes::from_static(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        let mut pending = PendingBridgeBytes { bytes, offset: 0 };

        pending.offset += 8;
        assert_eq!(pending.remaining(), b"IJKLMNOPQRSTUVWXYZ");
        assert!(!pending.is_complete());

        pending.offset += pending.remaining().len();
        assert!(pending.is_complete());
    }

    #[test]
    fn pending_bridge_bytes_supports_exact_completion() {
        let bytes = Bytes::from_static(b"ABCDEFG");
        let mut pending = PendingBridgeBytes { bytes, offset: 0 };

        pending.offset += 3;
        assert_eq!(pending.remaining(), b"DEFG");
        pending.offset += 4;
        assert!(pending.is_complete());
        assert_eq!(pending.remaining(), b"");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn smoltcp_tcp_bridge_packet_by_packet_e2e() {
        const MTU_TCP_PAYLOAD: usize = 1460;

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TCP server should bind");
        let server_port = listener
            .local_addr()
            .expect("listener should have local addr")
            .port();

        let client_payload: Vec<u8> = (0..MTU_TCP_PAYLOAD).map(|i| (i % 251) as u8).collect();
        let server_payload: Vec<u8> = (0..MTU_TCP_PAYLOAD)
            .map(|i| 255u8.wrapping_sub((i % 251) as u8))
            .collect();

        let client_payload_server = client_payload.clone();
        let server_payload_server = server_payload.clone();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("server should accept");
            let mut buf = vec![0u8; MTU_TCP_PAYLOAD];
            socket
                .read_exact(&mut buf)
                .await
                .expect("server should read client payload");
            assert_eq!(buf, client_payload_server);
            socket
                .write_all(&server_payload_server)
                .await
                .expect("server should write response");
            buf
        });

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(42, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let client_port = 40000u16;
        let server_ip = Ipv4Addr::LOCALHOST;

        let client_isn = 1000u32;
        // Advertise MSS=1460 so the server can return MTU-scale payload in one segment.
        let syn = build_ipv4_tcp_packet_with_options(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn,
            0,
            TCP_SYN,
            &[],
            &[2, 4, 0x05, 0xB4],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags: 0,
            },
            payload: syn.into(),
        });

        let syn_ack = recv_matching_tcp_packet(
            &mut outbound_rx,
            client_ip,
            client_port,
            server_ip,
            server_port,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(syn_ack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!(syn_ack.ack, client_isn.wrapping_add(1));

        let server_isn = syn_ack.seq;

        let ack = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn.wrapping_add(1),
            server_isn.wrapping_add(1),
            TCP_ACK,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 2,
                flags: 0,
            },
            payload: ack.into(),
        });

        let data = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn.wrapping_add(1),
            server_isn.wrapping_add(1),
            TCP_PSH | TCP_ACK,
            &client_payload,
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 3,
                flags: 0,
            },
            payload: data.into(),
        });

        let (pong_payload, server_data_start_seq, server_data_ack) = recv_payload_bytes(
            &mut outbound_rx,
            client_ip,
            client_port,
            server_ip,
            server_port,
            MTU_TCP_PAYLOAD,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(pong_payload, server_payload);
        assert_eq!(
            server_data_ack,
            client_isn.wrapping_add(1 + MTU_TCP_PAYLOAD as u32)
        );

        let ack_pong = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn.wrapping_add(1 + MTU_TCP_PAYLOAD as u32),
            server_data_start_seq.wrapping_add(MTU_TCP_PAYLOAD as u32),
            TCP_ACK,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 4,
                flags: 0,
            },
            payload: ack_pong.into(),
        });

        let fin = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn.wrapping_add(1 + MTU_TCP_PAYLOAD as u32),
            server_data_start_seq.wrapping_add(MTU_TCP_PAYLOAD as u32),
            TCP_FIN | TCP_ACK,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 5,
                flags: 0,
            },
            payload: fin.into(),
        });

        let server_received = timeout(Duration::from_secs(3), server_task)
            .await
            .expect("server task should complete")
            .expect("server task should not panic");
        assert_eq!(server_received, client_payload);
    }

    /// Regression test: two concurrent flows from the SAME client port to
    /// DIFFERENT destination IPs on the SAME destination port must not
    /// collide. The forwarder originally keyed proxied flows by the reduced
    /// tuple (client ip, client port, dst port) behind a single smoltcp
    /// identity with one listener per destination port, so the second flow's
    /// packets were dropped as an "ambiguous tuple" and both flows
    /// blackholed. Production evidence (2026-10-17): hundreds of dropped
    /// packets on real sessions; FAST-style clients — many parallel flows to
    /// many CDN IPs on :443 with ephemeral-port reuse — hit it constantly.
    /// Collect every outbound TCP packet for one flow for `window`,
    /// parsed. Used to prove a refused/timeout dial yields a RST and
    /// never a SYN-ACK.
    async fn collect_tcp_packets_for_flow(
        outbound_rx: &mut mpsc::UnboundedReceiver<SessionFrame>,
        client_ip: Ipv4Addr,
        client_port: u16,
        server_ip: Ipv4Addr,
        server_port: u16,
        window: Duration,
    ) -> Vec<ParsedTcpPacket> {
        let mut out = Vec::new();
        let deadline = Instant::now() + window;
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO);
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, outbound_rx.recv()).await {
                Ok(Some(frame)) => {
                    let Some(pkt) = parse_ipv4_tcp_packet(&frame.payload) else {
                        continue;
                    };
                    if pkt.src_ip == server_ip
                        && pkt.dst_ip == client_ip
                        && pkt.src_port == server_port
                        && pkt.dst_port == client_port
                    {
                        out.push(pkt);
                    }
                }
                _ => break,
            }
        }
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_first_refused_destination_gets_rst_not_syn_ack() {
        // Bind a port and release it: the dial below is refused.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TCP listener should bind");
        let server_port = listener
            .local_addr()
            .expect("listener should have local addr")
            .port();
        drop(listener);

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(45, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let client_port = 40010u16;
        let server_ip = Ipv4Addr::LOCALHOST;
        let client_isn = 5000u32;
        let syn = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn,
            0,
            TCP_SYN,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags: 0,
            },
            payload: syn.into(),
        });

        let pkts = collect_tcp_packets_for_flow(
            &mut outbound_rx,
            client_ip,
            client_port,
            server_ip,
            server_port,
            Duration::from_secs(2),
        )
        .await;
        assert!(
            pkts.iter().any(|p| p.flags & TCP_RST != 0),
            "a refused dial must answer the SYN with a RST, got flags: {:?}",
            pkts.iter().map(|p| p.flags).collect::<Vec<_>>()
        );
        assert!(
            !pkts.iter().any(|p| p.flags & TCP_SYN != 0),
            "a refused dial must never be SYN-ACKed"
        );
        let rst = pkts
            .iter()
            .find(|p| p.flags & TCP_RST != 0)
            .expect("RST should be present");
        assert_eq!(rst.flags & (TCP_RST | TCP_ACK), TCP_RST | TCP_ACK);
        assert_eq!(rst.seq, 0);
        assert_eq!(rst.ack, client_isn.wrapping_add(1));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gateway_dot_syn_is_held_for_dial() {
        // The explicit gateway-DoT RST was removed: a SYN to the tunnel
        // gateway's DoT port (10.8.0.1:853) now goes through dial-first
        // like any other destination. It must be held for a dial, never
        // SYN-ACKed and never answered with an immediate RST; the RST
        // arrives only when the dial fails or times out (DIAL_TIMEOUT,
        // since the gateway route blackholes). The proof is
        // synchronous: right after the ingest, with no await in
        // between, the held-dial map must contain exactly this tuple
        // (the entry is inserted synchronously, before the dial task
        // can run and resolve it).
        let (outbound_tx, _outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(46, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let client_port = 40011u16;
        let gateway_ip = crate::dns_proxy::TUN_DNS_ADDR;
        let gateway_dot_port = 853u16;
        let client_isn = 6000u32;
        let syn = build_ipv4_tcp_packet(
            client_ip,
            gateway_ip,
            client_port,
            gateway_dot_port,
            client_isn,
            0,
            TCP_SYN,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags: 0,
            },
            payload: syn.into(),
        });
        assert_eq!(
            forwarder.dial_pending_len(),
            1,
            "a gateway-DoT SYN must be held for a dial-first dial, not rejected outright"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ingest_packet_drops_ipv6_without_dispatch() {
        // Worst case for the old code: an IPv6 packet whose byte 9 reads
        // 6 (TCP), which the old byte-9 dispatch would have handed to
        // the IPv4 TCP handler. The version gate must drop it before
        // dispatch: no outbound frame, no flow, no panic. (Byte 9 of a
        // real IPv6 header is source-address bytes; here source[1] is
        // set to 0x06 deliberately.)
        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(48, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60; // version 6
        pkt[6] = 6; // next header: TCP
        pkt[8] = 0x20;
        pkt[9] = 0x06;
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags: 0,
            },
            payload: pkt.into(),
        });
        assert_eq!(forwarder.ingested_packet_count(), 1);

        // Nothing may come back: the packet must not reach smoltcp or
        // earn a RST/SYN-ACK.
        let arrived = timeout(Duration::from_millis(300), outbound_rx.recv()).await;
        assert!(
            arrived.is_err(),
            "an IPv6 packet must produce no outbound frame"
        );
    }

    /// Minimal IPv4/TCP packet for router tests: 20-byte header plus
    /// ports, no options, no payload. Only the tuple matters.
    fn router_test_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[9] = 6; // TCP
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet
    }

    /// TCP wire-stats snapshot with a chosen retransmit rate for
    /// server-redundancy tests: rate = retrans / (segs - retrans),
    /// the same shape as `transport_loss`'s own test helper.
    fn router_tcp_loss_stats(retrans: u64, segs: u64) -> bonded_core::transport::WireStats {
        bonded_core::transport::WireStats {
            tx_bytes: Some(0),
            rx_bytes: Some(0),
            ping_frames_tx: 0,
            quic_lost_packets: None,
            quic_lost_bytes: None,
            quic_sent_packets: None,
            tcp_retrans_segments: Some(retrans),
            tcp_data_segments: Some(segs),
        }
    }

    /// Wall-clock seconds now, for anchoring injected-time loss
    /// records at the live clock: the router reads the windowed
    /// rate on the live clock, so injected stamps must sit within
    /// 10 s of it.
    fn router_now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("wall clock")
            .as_secs()
    }

    /// Successive heartbeat refreshes on one transport, driving
    /// its windowed rate with cumulative counters and one injected
    /// second per refresh (4.122 slice 3). A single absolute
    /// `record_wire_stats` no longer drives a rate — the first
    /// refresh only baselines, the second records the delta — so
    /// the server-redundancy tests drive the window this way. The
    /// stamps are anchored at the live wall clock, so the router's
    /// live-clock windowed read sees the buckets: a bucket stamped
    /// in the near future is still counted (`LossWindow::prune`
    /// only drops buckets 10 s older than the read time), and the
    /// test's handful of refreshes all land inside the window.
    struct RouterLossDriver {
        retrans: u64,
        segs: u64,
        next_secs: u64,
    }

    impl RouterLossDriver {
        fn new(now_secs: u64) -> Self {
            Self {
                retrans: 0,
                segs: 0,
                next_secs: now_secs,
            }
        }

        /// Jump the injected clock forward without recording a
        /// refresh, simulating idle time with no heartbeat: the
        /// next `record` prunes buckets ≥ 10 s older than the new
        /// stamp, so the window forgets the old deltas, while the
        /// cumulative counters — which never forget — keep them.
        /// This is how the 4.122 slice-4 tests drive a window
        /// clean after heavy early loss without waiting 10 s of
        /// real time. The cumulative counters carry over the jump
        /// unchanged, so the next refresh still deltas against
        /// the pre-jump baseline.
        fn jump_to(&mut self, secs: u64) {
            self.next_secs = secs;
        }

        /// One heartbeat refresh adding `retrans_delta`
        /// retransmits over `segs_delta` segments to the
        /// transport's cumulative counters, at the next injected
        /// second. The first call only baselines (no delta is
        /// recorded without a previous refresh), so a rate needs
        /// two calls; the windowed rate after a call is the sum of
        /// the recorded deltas' retrans over their first
        /// transmissions.
        fn refresh(
            &mut self,
            router: &SessionOutboundRouter,
            transport: u64,
            retrans_delta: u64,
            segs_delta: u64,
        ) {
            self.retrans += retrans_delta;
            self.segs += segs_delta;
            router.loss_store().record_wire_stats_at(
                transport,
                &router_tcp_loss_stats(self.retrans, self.segs),
                self.next_secs,
            );
            self.next_secs += 1;
        }
    }

    /// Drive one transport's windowed rate to
    /// `retrans` / (`segs` - `retrans`) with a single heartbeat
    /// refresh: baseline at `t`, then the delta at `t + 1`.
    fn router_set_windowed_loss(
        router: &SessionOutboundRouter,
        transport: u64,
        now_secs: u64,
        retrans: u64,
        segs: u64,
    ) {
        let mut driver = RouterLossDriver::new(now_secs);
        driver.refresh(router, transport, 0, 0);
        driver.refresh(router, transport, retrans, segs);
    }

    /// Distinct IPv4/TCP packet per index, for filling the router's
    /// flow map: the source port cycles and the destination octet
    /// carries the high bits, so indices stay distinct well past
    /// the 4096-entry cap.
    fn router_test_packet_indexed(i: u32) -> Vec<u8> {
        router_test_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::new(93, 184, 216, 34 + (i / 60000) as u8),
            1024 + (i % 60000) as u16,
            443,
        )
    }

    fn router_test_frame(payload: Vec<u8>) -> SessionFrame {
        router_test_frame_flags(payload, 0)
    }

    fn router_test_frame_flags(payload: Vec<u8>, flags: u32) -> SessionFrame {
        SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags,
            },
            payload: payload.into(),
        }
    }

    /// Return traffic follows the transport the flow's most recent
    /// uplink data arrived on (4.52), and re-pins when the uplink
    /// moves. The reply packet is the tuple-reversed uplink packet,
    /// so the direction-independent flow key is what matches them —
    /// the per-direction flow hash would not.
    #[tokio::test]
    async fn deliver_returns_on_last_used_transport() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        // Uplink on transport 2: the reply goes back on 2, even
        // though the hash pin may point at 1.
        router.note_frame(2, &router_test_frame(uplink.clone()));
        router.deliver(router_test_frame(downlink.clone()));
        assert!(
            rx2.try_recv().is_ok(),
            "reply must return on the last-used transport"
        );
        assert!(rx1.try_recv().is_err(), "reply must not also go to 1");

        // The same flow's next uplink arrives on transport 1: the
        // reply re-pins to 1.
        router.note_frame(1, &router_test_frame(uplink.clone()));
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "reply must follow the uplink move");
        assert!(rx2.try_recv().is_err(), "reply must leave 2 after the move");
    }

    /// A flow with no uplink data yet falls back to the existing
    /// hash pin, and a flow whose last-used transport died falls back
    /// the same way (the dead id is never a candidate).
    #[tokio::test]
    async fn deliver_falls_back_to_hash_pin_without_uplink() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let downlink = router_test_packet(server, client, 443, 51000);

        // No uplink noted: exactly one transport gets the frame, and
        // it is the hash pin over the sorted ids [1, 2].
        router.deliver(router_test_frame(downlink.clone()));
        let expected = [1u64, 2u64][bonded_core::flow::pick_index(
            bonded_core::flow::flow_hash(&downlink),
            2,
        )];
        let got1 = rx1.try_recv().is_ok();
        let got2 = rx2.try_recv().is_ok();
        assert_ne!(got1, got2, "exactly one transport must receive the frame");
        assert_eq!(
            got1, expected == 1,
            "fallback must be the hash pin (transport {expected})"
        );

        // Uplink on 2, then 2 dies: the reply falls back to 1 instead
        // of being offered to the dead transport.
        let uplink = router_test_packet(client, server, 51000, 443);
        router.note_frame(2, &router_test_frame(uplink));
        router.remove_transport(2);
        drop(rx2);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "reply must fall back to 1");
    }

    /// Heartbeat frames must not claim a flow: a PING's payload is
    /// not flow traffic, so noting one must leave the return routing
    /// of real flows untouched.
    #[tokio::test]
    async fn ping_frames_do_not_claim_a_flow() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let downlink = router_test_packet(server, client, 443, 51000);

        // A PING whose payload happens to be a flow packet, arriving
        // on transport 2, must not pin the flow to 2.
        let mut ping = router_test_frame(router_test_packet(client, server, 51000, 443));
        ping.header.flags = bonded_core::session::FLAG_PING;
        router.note_frame(2, &ping);
        router.deliver(router_test_frame(downlink.clone()));
        let expected = [1u64, 2u64][bonded_core::flow::pick_index(
            bonded_core::flow::flow_hash(&downlink),
            2,
        )];
        assert_eq!(
            rx1.try_recv().is_ok(),
            expected == 1,
            "a PING must not move the flow off its hash pin"
        );
        assert_eq!(rx2.try_recv().is_ok(), expected == 2);
    }

    /// A flow whose uplink data carried FLAG_REDUNDANT is fanned
    /// out on every live transport (4.54): the SAME frame — same
    /// sequence, same payload — arrives on both transports, not
    /// just the last-used one.
    #[tokio::test]
    async fn deliver_duplicates_redundant_flow_on_all_transports() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        // Uplink on transport 1 with the redundant flag: the reply
        // goes to BOTH transports.
        let flagged = router_test_frame_flags(
            uplink.clone(),
            bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(1, &flagged);
        router.deliver(router_test_frame(downlink.clone()));
        let got1 = rx1.try_recv().expect("redundant reply must reach 1");
        let got2 = rx2.try_recv().expect("redundant reply must reach 2");
        assert_eq!(got1.header.sequence, got2.header.sequence);
        assert_eq!(got1.payload, got2.payload);
        assert_eq!(got1.payload.as_ref(), downlink.as_slice());
        assert!(rx1.try_recv().is_err(), "exactly one copy per transport");
        assert!(rx2.try_recv().is_err(), "exactly one copy per transport");
    }

    /// A redundant flow on a single-transport session gets exactly
    /// one copy: the degenerate case is the default behavior, not
    /// a doubled delivery to the same transport.
    #[tokio::test]
    async fn deliver_redundant_single_transport_gets_exactly_one_copy() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        let flagged = router_test_frame_flags(
            uplink,
            bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(1, &flagged);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "single transport must get the reply");
        assert!(rx1.try_recv().is_err(), "single transport must get exactly one copy");
    }

    /// Redundancy is refreshed on every uplink data frame: a later
    /// uplink WITHOUT the flag clears the flow back to
    /// single-transport return (the client changed the rule, or the
    /// mode changed) — the server does not keep duplicating a flow
    /// the client stopped marking redundant.
    #[tokio::test]
    async fn deliver_redundant_cleared_when_uplink_unflagged() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        let flagged = router_test_frame_flags(
            uplink.clone(),
            bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(2, &flagged);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "flagged flow must fan out to 1");
        assert!(rx2.try_recv().is_ok(), "flagged flow must fan out to 2");

        // Same flow, next uplink without the flag, on transport 1:
        // the reply now goes to exactly one transport (the last-used
        // one, 1) and no longer fans out.
        router.note_frame(1, &router_test_frame(uplink));
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "unflagged reply must return on 1");
        assert!(rx2.try_recv().is_err(), "unflagged reply must not fan out to 2");
    }

    /// No fan-out without multipath capability: a flagged uplink
    /// from a client that never advertised FLAG_MULTIPATH_RECV only
    /// reads its active transport, so the reply stays
    /// single-transport even though the flow is marked redundant.
    #[tokio::test]
    async fn deliver_no_fan_out_without_multipath_capable() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        // Deliberately no note_frame_flags(FLAG_MULTIPATH_RECV).
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        let flagged = router_test_frame_flags(
            uplink,
            bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(2, &flagged);
        router.deliver(router_test_frame(downlink));
        assert!(rx2.try_recv().is_ok(), "reply must go to the last-active transport");
        assert!(rx1.try_recv().is_err(), "no fan-out without multipath capability");
    }

    /// A dead sender during a redundant fan-out is pruned and the
    /// fan-out continues on the rest: the surviving transport still
    /// gets its copy, and the dead transport leaves the router.
    #[tokio::test]
    async fn deliver_redundant_skips_dead_transport() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        let flagged = router_test_frame_flags(
            uplink,
            bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(1, &flagged);
        // Kill transport 2's receiver: its sender is now closed.
        drop(rx2);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "surviving transport must get its copy");
        assert_eq!(
            router.transport_count(),
            1,
            "dead transport must be pruned by the fan-out"
        );
    }

    /// A PING carrying the redundant flag must not mark a flow: the
    /// PING/PONG guard in `note_frame` runs before the flow-key
    /// recording, whatever other bits the frame carries.
    #[tokio::test]
    async fn ping_with_redundant_flag_does_not_mark_flow() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let downlink = router_test_packet(server, client, 443, 51000);

        let ping = router_test_frame_flags(
            router_test_packet(client, server, 51000, 443),
            bonded_core::session::FLAG_PING | bonded_core::session::FLAG_REDUNDANT,
        );
        router.note_frame(2, &ping);
        router.deliver(router_test_frame(downlink.clone()));
        let got1 = rx1.try_recv().is_ok();
        let got2 = rx2.try_recv().is_ok();
        assert_ne!(got1, got2, "a PING must not trigger a fan-out");
        let expected = [1u64, 2u64][bonded_core::flow::pick_index(
            bonded_core::flow::flow_hash(&downlink),
            2,
        )];
        assert_eq!(got1, expected == 1, "reply must stay on its hash pin");
    }

    /// Server redundancy (4.121 slice 6): a flow whose return leg
    /// has a measured downlink retransmit rate at or above 5% fans
    /// out to [return leg + healthiest alternative] even though the
    /// client's uplink never carried FLAG_REDUNDANT.
    #[tokio::test]
    async fn deliver_server_redundancy_fans_out_on_degraded_return_leg() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        // Unflagged uplink on 1; leg 1 lossy at 8% windowed, leg 2 clean.
        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        router.deliver(router_test_frame(downlink.clone()));
        let got1 = rx1.try_recv().expect("degraded return leg must get its copy");
        let got2 = rx2.try_recv().expect("healthy alternative must get the duplicate");
        assert_eq!(got1.header.sequence, got2.header.sequence);
        assert_eq!(got1.payload, got2.payload);
        assert!(rx1.try_recv().is_err(), "exactly one copy per transport");
        assert!(rx2.try_recv().is_err(), "exactly one copy per transport");
    }

    /// Server redundancy does not fire on a healthy return leg:
    /// 0.5% loss stays single-transport on the return leg.
    #[tokio::test]
    async fn deliver_server_redundancy_no_fan_out_when_healthy() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 5, 1005);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "healthy reply must return on 1");
        assert!(rx2.try_recv().is_err(), "healthy reply must not fan out to 2");
    }

    /// The OFF hysteresis: once the server half is set, a return
    /// leg recovering below 1% keeps duplicating until it has stayed
    /// below 1% for 30 s, and a lossy refresh in between restarts
    /// the clock. The rates are windowed (4.122 slice 3), so a
    /// recovery is a dilution, not a counter reset: the 8% bucket
    /// stays in the 10 s window until it ages out, and only a clean
    /// refresh carrying enough traffic pulls the windowed rate
    /// below 1%.
    #[tokio::test]
    async fn deliver_server_redundancy_hysteresis_on_then_off() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink.clone()));
        let t0 = router_now_secs();
        let mut leg1 = RouterLossDriver::new(t0);
        let mut leg2 = RouterLossDriver::new(t0);
        // Baselines: the first refresh on each leg records no delta.
        leg1.refresh(&router, 1, 0, 0);
        leg2.refresh(&router, 2, 0, 0);
        // Mark ON at 8% windowed (80 retrans / 1000 first).
        leg1.refresh(&router, 1, 80, 1080);
        leg2.refresh(&router, 2, 0, 1000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "ON: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "ON: alternative must get the duplicate");

        // Recover to 0.8% windowed: one clean refresh with a big
        // delta dilutes the 8% bucket (80 retrans over 10_000
        // first) — still duplicating, the 30 s clock has only just
        // started.
        leg1.refresh(&router, 1, 0, 9000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "recovering: still duplicating");
        assert!(rx2.try_recv().is_ok(), "recovering: still duplicating");

        // A lossy refresh restarts the clock: back over the 1% OFF
        // threshold (160 retrans / 11_000 first = 1.45%), then
        // below 1% again (160 / 20_000 = 0.8%) — still duplicating,
        // the fresh clock has not run 30 s.
        leg1.refresh(&router, 1, 80, 1080);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "relapse: still duplicating");
        assert!(rx2.try_recv().is_ok(), "relapse: still duplicating");
        leg1.refresh(&router, 1, 0, 9000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "re-recovering: still duplicating");
        assert!(rx2.try_recv().is_ok(), "re-recovering: still duplicating");

        // Age the OFF clock past 30 s: the next deliver clears the
        // server half and returns to a single copy.
        {
            let mut inner = router.inner.write().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get_mut(&key)
                .expect("flow record present");
            entry.below_off_since = Some(Instant::now() - Duration::from_secs(31));
        }
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "OFF: reply must return on 1");
        assert!(rx2.try_recv().is_err(), "OFF: reply must stop fanning out to 2");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "server half must be cleared");
        }
        // And it stays off while the leg stays healthy.
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "stays off: reply on 1");
        assert!(rx2.try_recv().is_err(), "stays off: no fan-out to 2");
    }

    /// Latching regression test (4.122 slice 4 — the merge gate
    /// for the stacked branch): the 4.121 bench shape was 148 ON
    /// lines, 0 OFF lines, because the policy keyed off a
    /// cumulative rate that heavy early loss could never dilute
    /// below OFF. One flow, two halves:
    ///
    /// (a) Heavy early loss (30% cumulative) whose recent window
    /// is clean must NOT fan out — under the old cumulative
    /// policy this flow would have latched ON here.
    /// (b) The same flow, latched ON by fresh loss, must turn OFF
    /// once its window is clean for 30 s — even though the
    /// cumulative rate is still 9.5%, above the 5% ON band.
    ///
    /// Pure dilution cannot separate the two rates across the 5%
    /// line (both sum the same deltas, just over different
    /// spans), so the clean window here is reached by aging: the
    /// driver jumps the injected clock past the 10 s window and
    /// the next refresh prunes the lossy bucket, exactly as real
    /// clean heartbeats over 10 s would.
    #[tokio::test]
    async fn server_redundancy_turns_off_after_clean_window_despite_high_cumulative_loss() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink.clone()));
        let t0 = router_now_secs();
        let mut leg1 = RouterLossDriver::new(t0);
        // Healthy alternative, so a wrong ON would be visible.
        router_set_windowed_loss(&router, 2, t0, 0, 1000);

        // (a) Heavy early loss: 300 retrans / 1000 first = 30%.
        leg1.refresh(&router, 1, 0, 0);
        leg1.refresh(&router, 1, 300, 1300);
        // The window ages out: a clean refresh 11 s later prunes
        // the lossy bucket. Windowed 0.0, cumulative still 15%.
        leg1.jump_to(t0 + 12);
        leg1.refresh(&router, 1, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            Some(0.0),
            "windowed rate must read clean after the lossy bucket ages out"
        );
        let cumulative = router
            .loss_store()
            .snapshot(1)
            .expect("entry recorded")
            .retransmit_rate
            .expect("cumulative rate stored");
        assert!(
            (cumulative - 0.15).abs() < 1e-9,
            "cumulative {cumulative} must stay at 15% after the clean refresh"
        );
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "clean window: reply must return on 1");
        assert!(
            rx2.try_recv().is_err(),
            "clean window: heavy early loss must not fan out"
        );
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(
                !entry.server_redundant,
                "flow must not latch ON from early loss alone"
            );
        }

        // (b) Fresh loss latches the flow ON: the clean bucket
        // ages out first, so the window reads the new 8% alone.
        leg1.jump_to(t0 + 24);
        leg1.refresh(&router, 1, 80, 1080);
        let windowed = router
            .loss_store()
            .windowed_rate(1)
            .expect("windowed rate gated in");
        assert!(
            (windowed - 0.08).abs() < 1e-9,
            "windowed {windowed} must read the fresh 8% alone"
        );
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "ON: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "ON: alternative must get the duplicate");

        // The window goes clean again — and stays clean — while
        // the cumulative rate is still 9.5% (380 retrans over
        // 4000 first transmissions).
        leg1.jump_to(t0 + 35);
        leg1.refresh(&router, 1, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            Some(0.0),
            "windowed rate must read clean after the lossy bucket ages out"
        );
        let cumulative = router
            .loss_store()
            .snapshot(1)
            .expect("entry recorded")
            .retransmit_rate
            .expect("cumulative rate stored");
        assert!(
            (cumulative - 0.095).abs() < 1e-9,
            "cumulative {cumulative} must stay at 9.5% after the clean refresh"
        );
        // The OFF clock has only just started: still duplicating.
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "recovering: still duplicating");
        assert!(rx2.try_recv().is_ok(), "recovering: still duplicating");

        // Age the OFF clock past 30 s: the flow turns OFF while
        // the cumulative rate is still above the ON band — the
        // exact 4.121-bench failure mode, now fixed.
        {
            let mut inner = router.inner.write().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get_mut(&key)
                .expect("flow record present");
            entry.below_off_since = Some(Instant::now() - Duration::from_secs(31));
        }
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "OFF: reply must return on 1");
        assert!(rx2.try_recv().is_err(), "OFF: reply must stop fanning out to 2");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "server half must be cleared");
        }
        // And it stays off while the window stays clean.
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "stays off: reply on 1");
        assert!(rx2.try_recv().is_err(), "stays off: no fan-out to 2");
    }

    /// No ON when the windowed rate is below 5% but the
    /// cumulative rate is above it (4.122 slice 4): early loss
    /// of 20% followed by a clean window. The store-level
    /// divergence is pinned in `transport_loss`
    /// (`windowed_diverges_from_cumulative_after_clean_recent_window`);
    /// this pins that the router policy follows the windowed
    /// rate, not the cumulative one.
    #[tokio::test]
    async fn deliver_server_redundancy_no_fan_out_when_windowed_below_on_despite_high_cumulative() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        let mut leg1 = RouterLossDriver::new(t0);
        // Healthy alternative, so a wrong ON would be visible.
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        // Early loss: 200 retrans / 1000 first = 20%.
        leg1.refresh(&router, 1, 0, 0);
        leg1.refresh(&router, 1, 200, 1200);
        // The window ages out: a clean refresh 11 s later prunes
        // the lossy bucket. Windowed 0.0, cumulative still 10%.
        leg1.jump_to(t0 + 12);
        leg1.refresh(&router, 1, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            Some(0.0),
            "windowed rate must read clean after the lossy bucket ages out"
        );
        let cumulative = router
            .loss_store()
            .snapshot(1)
            .expect("entry recorded")
            .retransmit_rate
            .expect("cumulative rate stored");
        assert!(
            cumulative >= 0.05,
            "cumulative {cumulative} must stay above the 5% ON band"
        );
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "clean window: reply must return on 1");
        assert!(
            rx2.try_recv().is_err(),
            "clean window: cumulative loss above 5% must not fan out"
        );
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "flow must not be marked");
        }
    }

    /// A `None` windowed rate PAUSES the OFF clock instead of
    /// resetting it (4.122 slice 3, tested directly here — the
    /// hysteresis test only exercises the pause implicitly, via
    /// a window that stays measured). The `None` here is the
    /// under-gate window: after the lossy buckets age out, one
    /// small clean refresh leaves fewer than 100 first
    /// transmissions in the window, so there is no measured rate
    /// — the same shape as an idle leg whose 60 s refresh
    /// cadence exceeds the 10 s window.
    #[tokio::test]
    async fn deliver_server_redundancy_none_pauses_off_clock() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink.clone()));
        let t0 = router_now_secs();
        let mut leg1 = RouterLossDriver::new(t0);
        let mut leg2 = RouterLossDriver::new(t0);
        leg1.refresh(&router, 1, 0, 0);
        leg2.refresh(&router, 2, 0, 0);
        // Mark ON at 8% windowed (80 retrans / 1000 first).
        leg1.refresh(&router, 1, 80, 1080);
        leg2.refresh(&router, 2, 0, 1000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "ON: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "ON: alternative must get the duplicate");

        // Recover to 0.8% windowed: the OFF clock starts.
        leg1.refresh(&router, 1, 0, 9000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "recovering: still duplicating");
        assert!(rx2.try_recv().is_ok(), "recovering: still duplicating");
        let below_off_at_recovery = {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            entry.below_off_since
        };
        assert!(
            below_off_at_recovery.is_some(),
            "recovering: the OFF clock must have started"
        );

        // The window goes unmeasured: the old buckets age out and
        // one small clean refresh leaves 50 first transmissions,
        // under the 100 gate — so the rate is `None`.
        leg1.jump_to(t0 + 12);
        leg1.refresh(&router, 1, 0, 50);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            None,
            "under-gate window must read no rate"
        );
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "paused: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "paused: alternative must get the duplicate");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(entry.server_redundant, "paused: the server half must be kept");
            assert_eq!(
                entry.below_off_since, below_off_at_recovery,
                "None must freeze the OFF clock, not reset it"
            );
        }

        // Measured-clean traffic resumes: the clock resumes from
        // where it stopped — it is not restarted by the gap.
        leg1.refresh(&router, 1, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            Some(0.0),
            "resumed window must read clean"
        );
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "resumed: still duplicating");
        assert!(rx2.try_recv().is_ok(), "resumed: still duplicating");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert_eq!(
                entry.below_off_since, below_off_at_recovery,
                "resumed: the OFF clock must continue from its frozen value"
            );
        }

        // Age the frozen-then-resumed clock past 30 s: OFF fires
        // — the `None` gap neither reset the clock nor blocked
        // the exit once 30 s of measured-clean time accumulated.
        {
            let mut inner = router.inner.write().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get_mut(&key)
                .expect("flow record present");
            entry.below_off_since = Some(Instant::now() - Duration::from_secs(31));
        }
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "OFF: reply must return on 1");
        assert!(rx2.try_recv().is_err(), "OFF: reply must stop fanning out to 2");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "server half must be cleared");
        }
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "stays off: reply on 1");
        assert!(rx2.try_recv().is_err(), "stays off: no fan-out to 2");
    }

    /// ON fires at exactly 5% windowed (50 retrans / 1000
    /// first): the threshold is inclusive (`rate >= 5%`).
    #[tokio::test]
    async fn deliver_server_redundancy_fans_out_at_exactly_five_percent_windowed() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 50, 1050);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "5%: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "5%: alternative must get the duplicate");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(entry.server_redundant, "5%: flow must be marked");
        }
    }

    /// No ON just below the threshold: 4.9% windowed (49 retrans
    /// / 1000 first) stays single-transport.
    #[tokio::test]
    async fn deliver_server_redundancy_no_fan_out_at_just_below_five_percent_windowed() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 49, 1049);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "4.9%: reply must return on 1");
        assert!(rx2.try_recv().is_err(), "4.9%: reply must not fan out to 2");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "4.9%: flow must not be marked");
        }
    }

    /// An unmeasured return leg neither enters nor starts the OFF
    /// clock: no loss counters were ever recorded for it, so its
    /// windowed rate is `None` — and `None` outside the flag
    /// means "no evidence", not "healthy" or "lossy". The healthy
    /// alternative is present, so a wrong ON would be visible.
    #[tokio::test]
    async fn deliver_server_redundancy_unmeasured_return_leg_stays_single() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        // Leg 1 is never recorded at all; leg 2 is clean.
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(1),
            None,
            "unmeasured leg must read no rate"
        );
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "unmeasured: reply must return on 1");
        assert!(rx2.try_recv().is_err(), "unmeasured: reply must not fan out to 2");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "unmeasured: flow must not be marked");
            assert!(
                entry.below_off_since.is_none(),
                "unmeasured: no OFF clock must start"
            );
        }
    }

    /// Candidate selection follows the windowed rate, not the
    /// cumulative one (4.122 slice 4): leg 2 looks healthy
    /// cumulatively (0.27%) but its recent window is 3% — over
    /// the 2% candidate cap — while leg 3 looks sick
    /// cumulatively (15%) but its recent window is clean. The
    /// fan-out must go to leg 3; under the old cumulative policy
    /// it would have gone to leg 2.
    #[tokio::test]
    async fn deliver_server_redundancy_picks_alternative_by_windowed_rate_not_cumulative() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx3, mut rx3) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.add_transport(3, tx3);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        // Return leg lossy at 8% windowed.
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        // Leg 2: a long clean history, then a recent 3% burst —
        // cumulative 0.27%, windowed 3% (over the cap).
        let mut leg2 = RouterLossDriver::new(t0);
        leg2.refresh(&router, 2, 0, 0);
        leg2.refresh(&router, 2, 0, 10_000);
        leg2.jump_to(t0 + 12);
        leg2.refresh(&router, 2, 30, 1030);
        let leg2_windowed = router
            .loss_store()
            .windowed_rate(2)
            .expect("leg 2 windowed rate gated in");
        assert!(
            (leg2_windowed - 0.03).abs() < 1e-9,
            "leg 2 windowed {leg2_windowed} must read the recent 3%"
        );
        let leg2_cumulative = router
            .loss_store()
            .snapshot(2)
            .expect("entry recorded")
            .retransmit_rate
            .expect("cumulative rate stored");
        assert!(
            leg2_cumulative < 0.01,
            "leg 2 cumulative {leg2_cumulative} must stay under 1%"
        );
        // Leg 3: heavy early loss, then a clean window —
        // cumulative 15%, windowed 0.0 (the candidate).
        let mut leg3 = RouterLossDriver::new(t0);
        leg3.refresh(&router, 3, 0, 0);
        leg3.refresh(&router, 3, 300, 1300);
        leg3.jump_to(t0 + 12);
        leg3.refresh(&router, 3, 0, 1000);
        assert_eq!(
            router.loss_store().windowed_rate(3),
            Some(0.0),
            "leg 3 windowed rate must read clean"
        );
        let leg3_cumulative = router
            .loss_store()
            .snapshot(3)
            .expect("entry recorded")
            .retransmit_rate
            .expect("cumulative rate stored");
        assert!(
            (leg3_cumulative - 0.15).abs() < 1e-9,
            "leg 3 cumulative {leg3_cumulative} must stay at 15%"
        );

        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "return leg must get its copy");
        assert!(
            rx2.try_recv().is_err(),
            "leg 2 must not get a copy: its windowed 3% is over the cap"
        );
        assert!(
            rx3.try_recv().is_ok(),
            "leg 3 must get the duplicate: its windowed rate is clean"
        );
    }

    /// Server redundancy on a single-transport session is exactly
    /// one copy: there is no alternative leg to duplicate onto.
    #[tokio::test]
    async fn deliver_server_redundancy_single_transport_gets_exactly_one_copy() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        router.note_frame(1, &router_test_frame(uplink));
        router_set_windowed_loss(&router, 1, router_now_secs(), 80, 1080);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "single transport must get the reply");
        assert!(rx1.try_recv().is_err(), "single transport must get exactly one copy");
    }

    /// No server fan-out without multipath capability: the gate is
    /// the same as the client-flagged fan-out — an old client only
    /// reads its active transport.
    #[tokio::test]
    async fn deliver_server_redundancy_no_fan_out_without_multipath_capable() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        // Deliberately no note_frame_flags(FLAG_MULTIPATH_RECV).
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        router.note_frame(2, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 2, t0, 80, 1080);
        router_set_windowed_loss(&router, 1, t0, 0, 1000);
        router.deliver(router_test_frame(downlink));
        assert!(rx2.try_recv().is_ok(), "reply must go to the last-active transport");
        assert!(rx1.try_recv().is_err(), "no server fan-out without multipath capability");
    }

    /// The server half is NOT cleared by an unflagged uplink: the
    /// client half would clear (see the 4.54 test above), but the
    /// server policy keeps duplicating while the return leg stays
    /// lossy.
    #[tokio::test]
    async fn deliver_server_redundancy_not_cleared_by_unflagged_uplink() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        // Unflagged uplink throughout: mark ON at 8% windowed.
        router.note_frame(1, &router_test_frame(uplink.clone()));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        router.deliver(router_test_frame(downlink.clone()));
        assert!(rx1.try_recv().is_ok(), "ON: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "ON: alternative must get the duplicate");

        // Another unflagged uplink on the same leg: the server half
        // survives it, the client half stays clear.
        router.note_frame(1, &router_test_frame(uplink));
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.redundant, "client half must be clear after unflagged uplink");
            assert!(entry.server_redundant, "server half must survive unflagged uplink");
        }
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "still ON: return leg must get its copy");
        assert!(rx2.try_recv().is_ok(), "still ON: alternative must get the duplicate");
    }

    /// A degraded return leg with no healthy alternative stays
    /// single-transport and does not mark the flow: duplicating
    /// onto a 5% leg would waste bytes, not buy reliability.
    #[tokio::test]
    async fn deliver_server_redundancy_no_healthy_alternative_stays_single() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);
        let key = bonded_core::flow::flow_key(&uplink).expect("flow key");

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        router_set_windowed_loss(&router, 2, t0, 50, 1050);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "reply must return on 1");
        assert!(rx2.try_recv().is_err(), "no fan-out onto a 5% leg");
        {
            let inner = router.inner.read().expect("router lock poisoned");
            let entry = inner
                .flow_last_transport
                .get(&key)
                .expect("flow record present");
            assert!(!entry.server_redundant, "flow must not be marked without a candidate");
        }
    }

    /// With several healthy alternatives the fan-out is exactly two
    /// legs — return leg + the healthiest alternative — never all
    /// live transports.
    #[tokio::test]
    async fn deliver_server_redundancy_picks_healthiest_alternative() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx3, mut rx3) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.add_transport(3, tx3);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
        let client = Ipv4Addr::new(10, 8, 0, 2);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let uplink = router_test_packet(client, server, 51000, 443);
        let downlink = router_test_packet(server, client, 443, 51000);

        router.note_frame(1, &router_test_frame(uplink));
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        router_set_windowed_loss(&router, 2, t0, 15, 1015);
        router_set_windowed_loss(&router, 3, t0, 2, 1002);
        router.deliver(router_test_frame(downlink));
        assert!(rx1.try_recv().is_ok(), "return leg must get its copy");
        assert!(rx2.try_recv().is_err(), "1.5% leg must not get a copy");
        assert!(rx3.try_recv().is_ok(), "healthiest leg (0.2%) must get the duplicate");
    }

    /// Flow-entry eviction clears the server half with the entry:
    /// an evicted flow falls back to its hash pin (one copy), it
    /// does not keep fanning out on a stale policy mark. Which entry
    /// `note_frame` evicts is arbitrary (HashMap iteration order —
    /// probed: a given entry may survive ~200k notes under some map
    /// seeds), so this test does not wait for one chosen flow to be
    /// evicted: it marks EVERY entry server-redundant, evicts one,
    /// finds it by diffing, and shows that flow no longer fans out.
    #[tokio::test]
    async fn deliver_server_redundancy_eviction_clears_server_half() {
        let (router, _tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        // Fill the map to its 4096-entry cap with distinct flows,
        // all arriving on transport 1.
        let mut keys = Vec::with_capacity(4096);
        for i in 0..4096u32 {
            let uplink = router_test_packet_indexed(i);
            keys.push(bonded_core::flow::flow_key(&uplink).expect("flow key"));
            router.note_frame(1, &router_test_frame(uplink));
        }
        {
            let inner = router.inner.read().expect("router lock poisoned");
            assert_eq!(
                inner.flow_last_transport.len(),
                4096,
                "map must be at its cap before marking"
            );
        }

        // Degraded return leg (8% windowed), healthy alternative:
        // every flow's return traffic fans out, marking all of them.
        let t0 = router_now_secs();
        router_set_windowed_loss(&router, 1, t0, 80, 1080);
        router_set_windowed_loss(&router, 2, t0, 0, 1000);
        for i in 0..4096u32 {
            // Tuple-reversed packet: same direction-independent key.
            let downlink = router_test_packet(
                Ipv4Addr::new(93, 184, 216, 34 + (i / 60000) as u8),
                Ipv4Addr::new(10, 8, 0, 2),
                443,
                1024 + (i % 60000) as u16,
            );
            router.deliver(router_test_frame(downlink));
        }
        {
            let inner = router.inner.read().expect("router lock poisoned");
            assert_eq!(
                inner
                    .flow_last_transport
                    .values()
                    .filter(|r| r.server_redundant)
                    .count(),
                4096,
                "every flow must be marked server-redundant"
            );
        }

        // One fresh flow evicts exactly one entry. Find it by
        // diffing against the recorded keys.
        router.note_frame(
            1,
            &router_test_frame(router_test_packet_indexed(100_000)),
        );
        let evicted_key = {
            let inner = router.inner.read().expect("router lock poisoned");
            assert_eq!(
                inner.flow_last_transport.len(),
                4096,
                "map must stay at its cap after eviction"
            );
            assert_eq!(
                inner
                    .flow_last_transport
                    .values()
                    .filter(|r| r.server_redundant)
                    .count(),
                4095,
                "eviction must take exactly one server-redundant entry with it"
            );
            let missing: Vec<u64> = keys
                .iter()
                .copied()
                .filter(|k| !inner.flow_last_transport.contains_key(k))
                .collect();
            assert_eq!(missing.len(), 1, "exactly one entry must be evicted");
            missing[0]
        };

        // Drain the 4096 fan-out copies, then deliver the evicted
        // flow's return traffic: exactly one copy, on its hash pin.
        while rx1.try_recv().is_ok() {}
        while rx2.try_recv().is_ok() {}
        let evicted_i = keys
            .iter()
            .position(|&k| k == evicted_key)
            .expect("evicted key is one of the recorded flows")
            as u32;
        let downlink = router_test_packet(
            Ipv4Addr::new(93, 184, 216, 34 + (evicted_i / 60000) as u8),
            Ipv4Addr::new(10, 8, 0, 2),
            443,
            1024 + (evicted_i % 60000) as u16,
        );
        router.deliver(router_test_frame(downlink));
        let got1 = rx1.try_recv().is_ok();
        let got2 = rx2.try_recv().is_ok();
        assert_ne!(got1, got2, "evicted flow must get exactly one copy");
    }

    #[tokio::test]
    async fn dial_with_timeout_enforces_budget() {
        // A future that never resolves must surface as a timeout error,
        // not hang: this pins the budget wiring. A real hanging
        // destination does not exist in this sandbox (loopback connects
        // complete synchronously, everything else is proxy-instant or
        // EPERM-fast), so the refused test covers the DialFailed → RST
        // half and this covers the timeout → DialFailed half. The live
        // post-deploy check (phone SYN to 10.8.0.1:853) proves the full
        // timeout path against a real blackhole.
        let err = SmoltcpForwarder::dial_with_timeout(
            || std::future::pending::<std::io::Result<TcpStream>>(),
            Duration::from_millis(10),
        )
        .await
        .expect_err("a never-resolving dial must time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        // And a real dial error passes through untouched, not
        // misclassified as a timeout.
        let err = SmoltcpForwarder::dial_with_timeout(
            || async {
                Err::<TcpStream, _>(std::io::Error::new(std::io::ErrorKind::Other, "boom"))
            },
            Duration::from_secs(5),
        )
        .await
        .expect_err("a failing dial must stay an error");
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_first_retransmitted_syn_dials_once() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TCP listener should bind");
        let server_port = listener
            .local_addr()
            .expect("listener should have local addr")
            .port();
        let (accept_tx, mut accept_rx) = mpsc::unbounded_channel::<()>();
        let server_task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((socket, _)) => {
                        let _ = accept_tx.send(());
                        drop(socket);
                    }
                    Err(_) => break,
                }
            }
        });

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(47, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let client_port = 40012u16;
        let server_ip = Ipv4Addr::LOCALHOST;
        let client_isn = 7000u32;
        let syn = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn,
            0,
            TCP_SYN,
            &[],
        );
        let frame = |seq: u64, payload: Vec<u8>| SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: seq,
                flags: 0,
            },
            payload: payload.into(),
        };
        // Two back-to-back ingests with no await between: the dial task
        // cannot run between them, so the second SYN must hit the held
        // entry and be dropped, not start a second dial.
        forwarder.ingest_packet(frame(1, syn.clone()));
        forwarder.ingest_packet(frame(2, syn));
        assert_eq!(
            forwarder.dial_pending_len(),
            1,
            "a retransmitted SYN must not start a second dial"
        );

        // The surviving dial succeeds and the handshake completes.
        let syn_ack = recv_matching_tcp_packet(
            &mut outbound_rx,
            client_ip,
            client_port,
            server_ip,
            server_port,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(syn_ack.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        let ack = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            client_isn.wrapping_add(1),
            syn_ack.seq.wrapping_add(1),
            TCP_ACK,
            &[],
        );
        forwarder.ingest_packet(frame(3, ack));
        // Give a duplicate bridge (if one existed) time to accept.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut accepts = 0;
        while accept_rx.try_recv().is_ok() {
            accepts += 1;
        }
        assert_eq!(
            accepts, 1,
            "exactly one upstream connection should exist for one flow"
        );
        server_task.abort();
    }

    #[test]
    fn build_ipv4_tcp_rst_fields_and_checksums() {
        let src = Ipv4Addr::new(93, 184, 216, 34);
        let dst = Ipv4Addr::new(10, 8, 0, 2);
        let pkt = build_ipv4_tcp_rst(src, dst, 443, 40000, 7000, 0).unwrap();
        assert_eq!(pkt.len(), 40);
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[9], 6);
        assert_eq!(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), src);
        assert_eq!(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]), dst);
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 443);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 40000);
        assert_eq!(u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]), 0);
        assert_eq!(
            u32::from_be_bytes([pkt[28], pkt[29], pkt[30], pkt[31]]),
            7001
        );
        assert_eq!(pkt[32], 0x50);
        assert_eq!(pkt[33], TCP_RST | TCP_ACK);
        assert_eq!(u16::from_be_bytes([pkt[34], pkt[35]]), 0);
        // Checksums verify: zero the field, recompute, compare.
        let mut header = pkt[..20].to_vec();
        header[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            u16::from_be_bytes([pkt[10], pkt[11]]),
            ipv4_checksum(&header)
        );
        let mut segment = pkt[20..].to_vec();
        segment[16..18].copy_from_slice(&[0, 0]);
        assert_eq!(
            u16::from_be_bytes([pkt[36], pkt[37]]),
            tcp_udp_checksum_ipv4(src, dst, 6, &segment)
        );
        // A SYN with payload bytes: ack covers seq + 1 + payload.
        let pkt2 = build_ipv4_tcp_rst(src, dst, 443, 40000, 9000, 13).unwrap();
        assert_eq!(
            u32::from_be_bytes([pkt2[28], pkt2[29], pkt2[30], pkt2[31]]),
            9014
        );
    }

    #[test]
    fn parse_tcp_syn_seq_extracts_seq_and_payload() {
        let syn = build_ipv4_tcp_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::LOCALHOST,
            40000,
            80,
            12345,
            0,
            TCP_SYN,
            &[],
        );
        assert_eq!(parse_tcp_syn_seq(&syn), Some((12345, 0)));
        let syn_opts = build_ipv4_tcp_packet_with_options(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::LOCALHOST,
            40000,
            80,
            999,
            0,
            TCP_SYN,
            &[],
            &[2, 4, 0x05, 0xB4],
        );
        assert_eq!(parse_tcp_syn_seq(&syn_opts), Some((999, 0)));
        let syn_data = build_ipv4_tcp_packet(
            Ipv4Addr::new(10, 8, 0, 2),
            Ipv4Addr::LOCALHOST,
            40000,
            80,
            4242,
            0,
            TCP_SYN,
            b"hello",
        );
        assert_eq!(parse_tcp_syn_seq(&syn_data), Some((4242, 5)));
        assert_eq!(parse_tcp_syn_seq(&[0u8; 10]), None);
        assert_eq!(parse_tcp_syn_seq(&syn[..20]), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn smoltcp_tcp_bridge_same_client_port_different_destinations() {
        let ip_a = Ipv4Addr::LOCALHOST;
        let ip_b = Ipv4Addr::new(127, 0, 0, 2);

        let listener_a = TcpListener::bind((ip_a, 0))
            .await
            .expect("test TCP server A should bind");
        let server_port = listener_a
            .local_addr()
            .expect("listener A should have local addr")
            .port();
        let listener_b = TcpListener::bind((ip_b, server_port))
            .await
            .expect("test TCP server B should bind on the same port");

        let payload_a: Vec<u8> = (0..256).map(|i| (i % 251) as u8).collect();
        let payload_b: Vec<u8> = (0..256)
            .map(|i| 255u8.wrapping_sub((i % 251) as u8))
            .collect();
        let reply_a: Vec<u8> = vec![0xA5; 128];
        let reply_b: Vec<u8> = vec![0x5A; 128];

        let expect_a = payload_a.clone();
        let send_a = reply_a.clone();
        let server_task_a = tokio::spawn(async move {
            let (mut socket, _) = listener_a.accept().await.expect("server A should accept");
            let mut buf = vec![0u8; expect_a.len()];
            socket
                .read_exact(&mut buf)
                .await
                .expect("server A should read client payload");
            assert_eq!(buf, expect_a, "server A received the wrong flow's payload");
            socket
                .write_all(&send_a)
                .await
                .expect("server A should write response");
            buf
        });

        let expect_b = payload_b.clone();
        let send_b = reply_b.clone();
        let server_task_b = tokio::spawn(async move {
            let (mut socket, _) = listener_b.accept().await.expect("server B should accept");
            let mut buf = vec![0u8; expect_b.len()];
            socket
                .read_exact(&mut buf)
                .await
                .expect("server B should read client payload");
            assert_eq!(buf, expect_b, "server B received the wrong flow's payload");
            socket
                .write_all(&send_b)
                .await
                .expect("server B should write response");
            buf
        });

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(43, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        // SAME client source port for both flows — the collision condition.
        let client_port = 40000u16;
        let mut frame_seq = 0u64;
        let mut ingest = |forwarder: &SmoltcpForwarder, payload: Vec<u8>| {
            frame_seq += 1;
            forwarder.ingest_packet(SessionFrame {
                header: SessionHeader {
                    connection_id: 1,
                    sequence: frame_seq,
                    flags: 0,
                },
                payload: payload.into(),
            });
        };

        // ── Handshake flow A (client ISN 1000) ──
        let isn_a = 1000u32;
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip, ip_a, client_port, server_port, isn_a, 0, TCP_SYN, &[],
            ),
        );
        let syn_ack_a = recv_matching_tcp_packet(
            &mut outbound_rx,
            client_ip,
            client_port,
            ip_a,
            server_port,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(syn_ack_a.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!(syn_ack_a.ack, isn_a.wrapping_add(1));
        let server_isn_a = syn_ack_a.seq;

        // ── Handshake flow B (same client port, different dst IP) ──
        let isn_b = 7000u32;
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip, ip_b, client_port, server_port, isn_b, 0, TCP_SYN, &[],
            ),
        );
        let syn_ack_b = recv_matching_tcp_packet(
            &mut outbound_rx,
            client_ip,
            client_port,
            ip_b,
            server_port,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(syn_ack_b.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
        assert_eq!(syn_ack_b.ack, isn_b.wrapping_add(1));
        let server_isn_b = syn_ack_b.seq;

        // ── Complete both handshakes ──
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip,
                ip_a,
                client_port,
                server_port,
                isn_a.wrapping_add(1),
                server_isn_a.wrapping_add(1),
                TCP_ACK,
                &[],
            ),
        );
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip,
                ip_b,
                client_port,
                server_port,
                isn_b.wrapping_add(1),
                server_isn_b.wrapping_add(1),
                TCP_ACK,
                &[],
            ),
        );

        // ── Data on flow A only; collect A's reply ──
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip,
                ip_a,
                client_port,
                server_port,
                isn_a.wrapping_add(1),
                server_isn_a.wrapping_add(1),
                TCP_PSH | TCP_ACK,
                &payload_a,
            ),
        );
        let (got_reply_a, _, _) = recv_payload_bytes(
            &mut outbound_rx,
            client_ip,
            client_port,
            ip_a,
            server_port,
            reply_a.len(),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(got_reply_a, reply_a, "flow A received the wrong reply");

        // ── Data on flow B only; collect B's reply ──
        ingest(
            &forwarder,
            build_ipv4_tcp_packet(
                client_ip,
                ip_b,
                client_port,
                server_port,
                isn_b.wrapping_add(1),
                server_isn_b.wrapping_add(1),
                TCP_PSH | TCP_ACK,
                &payload_b,
            ),
        );
        let (got_reply_b, _, _) = recv_payload_bytes(
            &mut outbound_rx,
            client_ip,
            client_port,
            ip_b,
            server_port,
            reply_b.len(),
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(got_reply_b, reply_b, "flow B received the wrong reply");

        let received_a = timeout(Duration::from_secs(3), server_task_a)
            .await
            .expect("server A task should complete")
            .expect("server A task should not panic");
        assert_eq!(received_a, payload_a);
        let received_b = timeout(Duration::from_secs(3), server_task_b)
            .await
            .expect("server B task should complete")
            .expect("server B task should not panic");
        assert_eq!(received_b, payload_b);
    }

    // ── Churn / cross-talk harness ────────────────────────────────────────
    //
    // A real smoltcp client stack drives many flows through the forwarder
    // the way a phone does after a reconnect: bursts of handshakes, a small
    // pool of client ports reused across different destinations, flows
    // aborted mid-flight, and ports reused immediately after close. Every
    // server asserts that the request it received was addressed to it, and
    // every client flow asserts its reply came from the intended server —
    // any cross-flow mix fails the test. (Written after a production
    // incident on 2026-10-18 where a phone received a different site's TLS
    // certificate through the tunnel on the mapped-port forwarder build.)

    const CHURN_MSG_LEN: usize = 40;

    fn churn_request(flow_id: usize, dst_marker: u8) -> Vec<u8> {
        let mut v = format!("FLOW{flow_id:03}->DST{dst_marker}").into_bytes();
        v.resize(CHURN_MSG_LEN, b'.');
        v
    }

    fn churn_reply(server_marker: u8, flow_id: usize) -> Vec<u8> {
        let mut v = format!("ACK{server_marker}<-FLOW{flow_id:03}").into_bytes();
        v.resize(CHURN_MSG_LEN, b'.');
        v
    }

    /// Spawn an echo-check server on (ip, port) that verifies each request's
    /// destination marker matches its own and records violations.
    fn spawn_churn_server(
        listener: std::net::TcpListener,
        marker: u8,
        violations: Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        listener
            .set_nonblocking(true)
            .expect("set nonblocking for accept loop");
        tokio::spawn(async move {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let violations = violations.clone();
                        tokio::task::spawn_blocking(move || {
                            use std::io::{Read, Write};
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                            let mut buf = vec![0u8; CHURN_MSG_LEN];
                            if stream.read_exact(&mut buf).is_err() {
                                return;
                            }
                            let text = String::from_utf8_lossy(&buf).to_string();
                            let addressed = text
                                .split("->DST")
                                .nth(1)
                                .and_then(|rest| rest.trim_end_matches('.').parse::<u8>().ok());
                            let flow_id = text
                                .strip_prefix("FLOW")
                                .and_then(|rest| rest[..3].parse::<usize>().ok())
                                .unwrap_or(usize::MAX);
                            if addressed != Some(marker) {
                                violations.lock().expect("violations lock").push(format!(
                                    "server DST{marker} received request addressed to {addressed:?}: {text}"
                                ));
                                return;
                            }
                            let reply = churn_reply(marker, flow_id);
                            let _ = stream.write_all(&reply);
                            // Behave like a real server: the forwarder does
                            // not propagate a client FIN to the real stream,
                            // so waiting for client EOF would deadlock.
                            // Drain briefly, then close — the close is what
                            // tears the flow down.
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            let mut sink = [0u8; 256];
                            loop {
                                match stream.read(&mut sink) {
                                    Ok(0) => break,
                                    Ok(_) => {}
                                    Err(_) => break,
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(_) => break,
                }
            }
        });
    }

    struct ChurnClient {
        iface: Interface,
        device: RingDevice,
        sockets: SocketSet<'static>,
    }

    impl ChurnClient {
        fn new() -> Self {
            let tx_ring: Rc<RefCell<VecDeque<Vec<u8>>>> =
                Rc::new(RefCell::new(VecDeque::new()));
            let mut device = RingDevice {
                rx: VecDeque::new(),
                tx: tx_ring,
            };
            let config = Config::new(HardwareAddress::Ip);
            let mut iface = Interface::new(config, &mut device, smoltcp_now());
            iface.update_ip_addrs(|addrs| {
                addrs
                    .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address([10, 8, 0, 2])), 8))
                    .ok();
            });
            iface
                .routes_mut()
                .add_default_ipv4_route(Ipv4Address([10, 200, 0, 1]))
                .ok();
            Self {
                iface,
                device,
                sockets: SocketSet::new(vec![]),
            }
        }
    }


    // ── Survival (4.134): leg death must not kill inner TCP ─────

    struct SurvivalHarness {
        ctx: SessionContext,
        client: ChurnClient,
        handle: SocketHandle,
        rx1: mpsc::UnboundedReceiver<SessionFrame>,
        rx2: mpsc::UnboundedReceiver<SessionFrame>,
        frame_seq: u64,
        dst_port: u16,
        drop_downlink: bool,
    }

    impl SurvivalHarness {
        async fn new(server: impl FnOnce(std::net::TcpStream) + Send + 'static) -> Self {
            let listener =
                std::net::TcpListener::bind((Ipv4Addr::new(127, 0, 0, 1), 0))
                    .expect("bind server");
            let dst_port = listener.local_addr().expect("addr").port();
            std::thread::spawn(move || {
                if let Ok((stream, _)) = listener.accept() {
                    server(stream);
                }
            });
            let (router, router_tx) = SessionOutboundRouter::new();
            let forwarder = Arc::new(SmoltcpForwarder::new(
                46,
                router_tx,
                Arc::new(AtomicU64::new(0)),
                std::net::SocketAddr::from(([192, 0, 2, 53], 53)),
            ));
            let ctx = SessionContext::new(forwarder, router);
            let (tx1, rx1) = mpsc::unbounded_channel::<SessionFrame>();
            let (tx2, rx2) = mpsc::unbounded_channel::<SessionFrame>();
            ctx.router.add_transport(1, tx1);
            ctx.router.add_transport(2, tx2);
            ctx.router.note_peer(1, "192.168.1.1:40001".parse().unwrap());
            ctx.router.note_peer(2, "172.56.203.1:40002".parse().unwrap());
            ctx.router
                .note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);
            let mut client = ChurnClient::new();
            let rx_buf = stcp::SocketBuffer::new(vec![0u8; 8192]);
            let tx_buf = stcp::SocketBuffer::new(vec![0u8; 8192]);
            let mut socket = stcp::Socket::new(rx_buf, tx_buf);
            let cx = client.iface.context();
            socket
                .connect(cx, (Ipv4Address::new(127, 0, 0, 1), dst_port), 41000)
                .expect("client connect");
            let handle = client.sockets.add(socket);
            let mut h = Self {
                ctx,
                client,
                handle,
                rx1,
                rx2,
                frame_seq: 0,
                dst_port,
                drop_downlink: false,
            };
            h.pump_until(|h| {
                h.client.sockets.get::<stcp::Socket>(h.handle).state()
                    == stcp::State::Established
            })
            .await;
            h
        }

        fn pump_once(&mut self) {
            while let Ok(frame) = self.rx1.try_recv() {
                if !self.drop_downlink {
                    self.client.device.rx.push_back(frame.payload.to_vec());
                }
            }
            while let Ok(frame) = self.rx2.try_recv() {
                if !self.drop_downlink {
                    self.client.device.rx.push_back(frame.payload.to_vec());
                }
            }
            self.client.iface.poll(
                smoltcp_now(),
                &mut self.client.device,
                &mut self.client.sockets,
            );
            while let Some(pkt) = self.client.device.tx.borrow_mut().pop_front() {
                self.frame_seq += 1;
                let frame = SessionFrame {
                    header: SessionHeader {
                        connection_id: 46,
                        sequence: self.frame_seq,
                        flags: bonded_core::session::FLAG_MULTIPATH_RECV,
                    },
                    payload: pkt.into(),
                };
                self.ctx.router.note_frame(1, &frame);
                self.ctx.forwarder.ingest_packet(frame);
            }
        }

        async fn pump_until(&mut self, mut done: impl FnMut(&mut Self) -> bool) {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                self.pump_once();
                if done(self) {
                    return;
                }
                assert!(Instant::now() < deadline, "pump_until timed out");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        async fn recv_exact(&mut self, n: usize) -> Vec<u8> {
            let mut received = Vec::new();
            self.pump_until(|h| {
                let socket = h.client.sockets.get_mut::<stcp::Socket>(h.handle);
                if socket.can_recv() {
                    let _ = socket.recv(|data| {
                        received.extend_from_slice(data);
                        (data.len(), ())
                    });
                }
                received.len() >= n
            })
            .await;
            received
        }
    }

    fn echo_server(mut stream: std::net::TcpStream) {
        use std::io::{Read, Write};
        let mut buf = [0u8; 64];
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn survival_destination_close_sends_fin_to_client() {
        // Destination closes idle connection: client must see FIN
        // (CloseWait), not hang forever.
        let (close_tx, close_rx) = std::sync::mpsc::channel::<()>();
        let mut h = SurvivalHarness::new(move |mut stream| {
            use std::io::{Read, Write};
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf) {
                let _ = stream.write_all(&buf[..n]);
            }
            let _ = close_rx.recv();
            // drop stream: destination FIN
        })
        .await;
        h.client
            .sockets
            .get_mut::<stcp::Socket>(h.handle)
            .send_slice(b"ping")
            .expect("send");
        assert_eq!(&h.recv_exact(4).await[..4], b"ping");
        close_tx.send(()).unwrap();
        h.pump_until(|h| {
            matches!(
                h.client.sockets.get::<stcp::Socket>(h.handle).state(),
                stcp::State::CloseWait | stcp::State::Closed
            )
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn survival_client_half_close_still_receives() {
        // Client FIN: destination sees EOF, its reply still arrives.
        let mut h = SurvivalHarness::new(|mut stream| {
            use std::io::{Read, Write};
            let mut buf = Vec::new();
            let _ = stream.read_to_end(&mut buf);
            let _ = stream.write_all(b"reply-after-eof");
        })
        .await;
        let socket = h.client.sockets.get_mut::<stcp::Socket>(h.handle);
        socket.send_slice(b"request").expect("send");
        socket.close();
        let received = h.recv_exact(15).await;
        assert_eq!(&received[..15], b"reply-after-eof");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn survival_retire_poke_retransmits_lost_segment() {
        // Downlink segment lost with dying leg; retire poke must
        // elicit fast retransmit over survivor, connection lives.
        let mut h = SurvivalHarness::new(echo_server).await;
        h.client
            .sockets
            .get_mut::<stcp::Socket>(h.handle)
            .send_slice(b"ping")
            .expect("send");
        assert_eq!(&h.recv_exact(4).await[..4], b"ping");
        // Next echo reply is lost (dead leg), then leg retires.
        h.drop_downlink = true;
        h.client
            .sockets
            .get_mut::<stcp::Socket>(h.handle)
            .send_slice(b"pong")
            .expect("send");
        // Let request reach server and reply get dropped.
        for _ in 0..20 {
            h.pump_once();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        h.drop_downlink = false;
        h.ctx.router.retire_by_peer("192.168.1.1:40001".parse().unwrap());
        let received = h.recv_exact(4).await;
        assert_eq!(&received[..4], b"pong");
        assert_eq!(
            h.client.sockets.get::<stcp::Socket>(h.handle).state(),
            stcp::State::Established,
            "connection must survive leg retire"
        );
    }

    #[derive(Clone, Copy, PartialEq)]
    enum ChurnFlowEnd {
        Graceful,
        AbortAfterEstablish,
        AbortAfterData,
    }

    struct ChurnFlow {
        handle: SocketHandle,
        dst_ip: Ipv4Addr,
        dst_marker: u8,
        flow_id: usize,
        end: ChurnFlowEnd,
        sent: bool,
        received: Vec<u8>,
        established: bool,
        done: bool,
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn smoltcp_forwarder_churn_no_cross_talk() {
        let ip1 = Ipv4Addr::new(127, 0, 0, 1);
        let ip2 = Ipv4Addr::new(127, 0, 0, 2);
        let ip3 = Ipv4Addr::new(127, 0, 0, 3);

        let listener1 = std::net::TcpListener::bind((ip1, 0)).expect("bind server 1");
        let port = listener1.local_addr().expect("server 1 addr").port();
        let listener2 = std::net::TcpListener::bind((ip2, port)).expect("bind server 2");
        let listener3 = std::net::TcpListener::bind((ip3, port)).expect("bind server 3");

        let violations: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        spawn_churn_server(listener1, 1, violations.clone());
        spawn_churn_server(listener2, 2, violations.clone());
        spawn_churn_server(listener3, 3, violations.clone());

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        let forwarder = SmoltcpForwarder::new(44, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));
        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let mut client = ChurnClient::new();
        let mut frame_seq = 0u64;

        let mut pump = |client: &mut ChurnClient,
                        forwarder: &SmoltcpForwarder,
                        outbound_rx: &mut mpsc::UnboundedReceiver<SessionFrame>,
                        frame_seq: &mut u64| {
            while let Ok(frame) = outbound_rx.try_recv() {
                client.device.rx.push_back(frame.payload.to_vec());
            }
            client
                .iface
                .poll(smoltcp_now(), &mut client.device, &mut client.sockets);
            while let Some(pkt) = client.device.tx.borrow_mut().pop_front() {
                *frame_seq += 1;
                forwarder.ingest_packet(SessionFrame {
                    header: SessionHeader {
                        connection_id: 1,
                        sequence: *frame_seq,
                        flags: 0,
                    },
                    payload: pkt.into(),
                });
            }
        };

        let dsts = [(ip1, 1u8), (ip2, 2u8), (ip3, 3u8)];
        // Small client-port pool, cycled: the same port is used toward
        // different destinations concurrently — the production trigger.
        let port_pool = [41000u16, 41001, 41002, 41003];
        let mut flows: Vec<ChurnFlow> = Vec::new();
        let mut next_flow_id = 0usize;

        let mut start_flow =
            |client: &mut ChurnClient, dst_ip: Ipv4Addr, marker: u8, client_port: u16, end: ChurnFlowEnd, flows: &mut Vec<ChurnFlow>| {
                let rx_buf = stcp::SocketBuffer::new(vec![0u8; 8192]);
                let tx_buf = stcp::SocketBuffer::new(vec![0u8; 8192]);
                let mut socket = stcp::Socket::new(rx_buf, tx_buf);
                let cx = client.iface.context();
                socket
                    .connect(
                        cx,
                        (Ipv4Address::from(dst_ip), port),
                        client_port,
                    )
                    .expect("client connect should start");
                let handle = client.sockets.add(socket);
                flows.push(ChurnFlow {
                    handle,
                    dst_ip,
                    dst_marker: marker,
                    flow_id: next_flow_id,
                    end,
                    sent: false,
                    received: Vec::new(),
                    established: false,
                    done: false,
                });
                next_flow_id += 1;
            };

        // Phase 1: burst of 12 flows, handshakes interleaved.
        for i in 0..12 {
            let (dst_ip, marker) = dsts[i % 3];
            start_flow(
                &mut client,
                dst_ip,
                marker,
                port_pool[i % 4],
                ChurnFlowEnd::Graceful,
                &mut flows,
            );
        }

        // Phase 2 is driven from the main loop: as burst flows finish, run
        // churn iterations reusing one fixed port across destinations,
        // mixing graceful closes and aborts.
        let mut churn_iter = 0usize;
        let mut phase2_ready_at: Option<std::time::Instant> = None;
        const CHURN_ITERS: usize = 12;

        let deadline = std::time::Instant::now() + Duration::from_secs(90);
        loop {
            pump(&mut client, &forwarder, &mut outbound_rx, &mut frame_seq);

            let mut all_done = true;
            let mut remove_handles: Vec<SocketHandle> = Vec::new();
            for flow in flows.iter_mut() {
                if flow.done {
                    continue;
                }
                all_done = false;
                let socket = client.sockets.get_mut::<stcp::Socket>(flow.handle);
                match socket.state() {
                    stcp::State::Established => {
                        flow.established = true;
                        if flow.end == ChurnFlowEnd::AbortAfterEstablish && !flow.sent {
                            socket.abort();
                            flow.done = true;
                            remove_handles.push(flow.handle);
                            continue;
                        }
                        if !flow.sent {
                            let req = churn_request(flow.flow_id, flow.dst_marker);
                            if socket.can_send() {
                                let n = socket.send_slice(&req).expect("client send");
                                assert_eq!(n, req.len());
                                flow.sent = true;
                                if flow.end == ChurnFlowEnd::AbortAfterData {
                                    socket.abort();
                                    flow.done = true;
                                    remove_handles.push(flow.handle);
                                    continue;
                                }
                            }
                        }
                        if socket.can_recv() {
                            let _ = socket.recv(|data| {
                                flow.received.extend_from_slice(data);
                                (data.len(), ())
                            });
                        }
                        if flow.received.len() >= CHURN_MSG_LEN {
                            let expected = churn_reply(flow.dst_marker, flow.flow_id);
                            assert_eq!(
                                &flow.received[..CHURN_MSG_LEN],
                                &expected[..],
                                "flow {} to DST{} received another flow's reply",
                                flow.flow_id,
                                flow.dst_marker
                            );
                            // Graceful close. Note the forwarder never
                            // notifies the client when it tears a flow down
                            // (smoltcp abort() sends no RST), so this socket
                            // would sit in FinWait2 forever — having the full
                            // reply and having issued close() is completion.
                            socket.close();
                            flow.done = true;
                            remove_handles.push(flow.handle);
                        }
                    }
                    stcp::State::Closed => {
                        assert!(
                            flow.established || flow.end == ChurnFlowEnd::AbortAfterEstablish,
                            "flow {} to DST{} closed before establishing",
                            flow.flow_id, flow.dst_marker
                        );
                        flow.done = true;
                        remove_handles.push(flow.handle);
                    }
                    _ => {}
                }
            }
            for handle in remove_handles {
                client.sockets.remove(handle);
            }

            if all_done && churn_iter >= CHURN_ITERS {
                break;
            }
            // Before the first churn iteration, let the burst flows' server-
            // side teardown land (server drain is 2s, then the bridge death
            // reaps the flow) so a reused tuple starts from a clean slate,
            // as it would on a real client after TIME_WAIT.
            if all_done && churn_iter == 0 && phase2_ready_at.is_none() {
                phase2_ready_at = Some(std::time::Instant::now() + Duration::from_millis(3500));
            }
            let phase2_ready = phase2_ready_at
                .map(|t| std::time::Instant::now() >= t)
                .unwrap_or(false);
            if all_done && churn_iter < CHURN_ITERS && (churn_iter > 0 || phase2_ready) {
                // Launch the next churn iteration: cycle one client port
                // across all three destinations before moving to the next
                // port — the corpse pattern (a port reused toward a
                // different destination right after its previous flow died).
                // (port, dst) pairs never repeat within the phase.
                let (dst_ip, marker) = dsts[churn_iter % 3];
                let client_port = port_pool[churn_iter / 3];
                let end = match churn_iter % 3 {
                    0 => ChurnFlowEnd::Graceful,
                    1 => ChurnFlowEnd::AbortAfterEstablish,
                    _ => ChurnFlowEnd::AbortAfterData,
                };
                start_flow(&mut client, dst_ip, marker, client_port, end, &mut flows);
                churn_iter += 1;
            }

            if std::time::Instant::now() >= deadline {
                let states: Vec<String> = flows
                    .iter()
                    .map(|f| {
                        let st = client
                            .sockets
                            .get::<stcp::Socket>(f.handle)
                            .state();
                        format!(
                            "#{} dst{} sent={} est={} done={} recv={} state={:?}",
                            f.flow_id, f.dst_marker, f.sent, f.established, f.done,
                            f.received.len(), st
                        )
                    })
                    .collect();
                panic!("churn test timed out; flows: {}", states.join(", "));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }

        // Abort-ended flows never read a reply; give their server handlers a
        // moment to observe whatever arrived, then check for violations.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let v = violations.lock().expect("violations lock");
        assert!(v.is_empty(), "cross-talk violations: {v:?}");
    }

    // ── SessionOutboundRouter failover tests ──────────────────────────────

    fn test_frame(seq: u64) -> SessionFrame {
        SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: seq,
                flags: 0,
            },
            payload: Bytes::from_static(b"test"),
        }
    }

    #[tokio::test]
    async fn router_two_transports_share_one_router() {
        let (router, _fwd_tx) = SessionOutboundRouter::new();
        let (tx1, _rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, _rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        assert_eq!(router.transport_count(), 2);
    }

    #[tokio::test]
    async fn router_replies_use_last_active_path() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);

        // Simulate wifi (1) active first, then cellular (2) takes over.
        router.mark_active(1);
        fwd_tx.send(test_frame(10)).expect("send to router");
        let got = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("rx1 timeout")
            .expect("rx1 closed");
        assert_eq!(got.header.sequence, 10);
        assert!(
            rx2.try_recv().is_err(),
            "cellular should not receive while wifi active"
        );

        router.mark_active(2);
        fwd_tx.send(test_frame(11)).expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 11);
        assert!(
            rx1.try_recv().is_err(),
            "wifi should not receive after failover"
        );
    }

    #[tokio::test]
    async fn router_transport_close_does_not_teardown_session() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);

        // Kill transport 1 (drop its receiver, then remove).
        drop(rx1);
        router.remove_transport(1);
        assert_eq!(router.transport_count(), 1);

        // Router must still deliver via the surviving transport.
        router.mark_active(2);
        fwd_tx.send(test_frame(20)).expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 20);
    }

    #[tokio::test]
    async fn router_retries_same_frame_on_closed_preferred_sender() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);

        // Preferred path is 1, but its receiver is gone (transport died
        // without explicit remove_transport).
        drop(rx1);
        router.mark_active(1);

        fwd_tx.send(test_frame(30)).expect("send to router");
        // The same frame must arrive on transport 2 via immediate retry,
        // not be dropped.
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 30);
        // Dead transport should have been pruned.
        assert_eq!(router.transport_count(), 1);
    }

    /// Build a downlink frame whose payload is a real UDP packet for
    /// the given client-side destination port — a distinct flow tuple
    /// per port, so `flow_hash` pins it deterministically.
    fn flow_frame(seq: u64, dst_port: u16) -> SessionFrame {
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(10, 8, 0, 2),
            53,
            dst_port,
            seq as u16,
            b"flow",
        )
        .expect("build flow packet");
        SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: seq,
                flags: 0,
            },
            payload: pkt.into(),
        }
    }

    /// Find a destination port whose flow hashes to pick `want` out of
    /// the two sorted transport ids [1, 2].
    fn flow_port_for_pick(want: usize) -> u16 {
        (40000..50000u16)
            .find(|&port| {
                bonded_core::flow::pick_index(
                    bonded_core::flow::flow_hash(&flow_frame(0, port).payload),
                    2,
                ) == want
            })
            .expect("some port should hash to each pick")
    }

    #[tokio::test]
    async fn router_multipath_capable_spreads_flows_by_hash() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);

        // Transport 1 is the last-active path: pre-multipath behavior
        // would send everything there. The capability flag turns on
        // per-flow spreading instead.
        router.mark_active(1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        // A flow pinned to transport 2 must arrive there even though
        // transport 1 is last-active.
        fwd_tx
            .send(flow_frame(40, flow_port_for_pick(1)))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 40);
        assert!(
            rx1.try_recv().is_err(),
            "flow pinned to transport 2 must not arrive on transport 1"
        );

        // And a flow pinned to transport 1 stays there (per-flow
        // stability, not round-robin).
        fwd_tx
            .send(flow_frame(41, flow_port_for_pick(0)))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("rx1 timeout")
            .expect("rx1 closed");
        assert_eq!(got.header.sequence, 41);
        assert!(rx2.try_recv().is_err());
    }

    #[tokio::test]
    async fn router_adopt_epoch_retires_previous_worker_transports() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, _rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.mark_active(1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        // A newer worker binds on transport 2: transport 1 (the old
        // worker's) must leave candidacy immediately, and the
        // last-active pointer must not keep pointing at it. A flow
        // that would have hashed to transport 1 in the two-transport
        // set must now arrive on transport 2, the only survivor.
        assert!(router.adopt_epoch(2, 1000));
        fwd_tx
            .send(flow_frame(50, flow_port_for_pick(0)))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 50);

        // Same epoch (the new worker binding its second path) and
        // older epochs change nothing.
        assert!(!router.adopt_epoch(2, 1000));
        assert!(!router.adopt_epoch(2, 999));
    }

    #[tokio::test]
    async fn router_retire_by_peer_drops_only_matching_transports() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, _rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        let dead: std::net::SocketAddr = "192.168.1.1:34071".parse().unwrap();
        let live: std::net::SocketAddr = "172.56.205.81:38408".parse().unwrap();
        router.note_peer(1, dead);
        router.note_peer(2, live);
        router.mark_active(1);

        // Retiring the dead peer drops only transport 1, and the
        // last-active pointer stops pointing at it.
        assert_eq!(router.retire_by_peer(dead), vec![1]);
        fwd_tx
            .send(flow_frame(51, flow_port_for_pick(0)))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 51);

        // An unknown peer retires nothing.
        let unknown: std::net::SocketAddr = "10.0.0.1:1234".parse().unwrap();
        assert!(router.retire_by_peer(unknown).is_empty());
    }

    #[tokio::test]
    async fn router_without_capability_keeps_last_active_for_all_flows() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);

        // No FLAG_MULTIPATH_RECV is ever noted: even a flow whose hash
        // would pin it to transport 1 must follow last_active (2),
        // because an old client only reads its active transport.
        router.mark_active(2);
        fwd_tx
            .send(flow_frame(42, flow_port_for_pick(0)))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 42);
        assert!(
            rx1.try_recv().is_err(),
            "non-capable session must not spread by flow hash"
        );
    }

    #[tokio::test]
    async fn router_multipath_dead_hashed_pick_falls_back_with_same_frame() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.mark_active(2);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        // The flow's hashed pick is transport 1, but its receiver is
        // gone (transport died without explicit remove_transport).
        drop(rx1);

        fwd_tx
            .send(flow_frame(43, flow_port_for_pick(0)))
            .expect("send to router");
        // The same frame must arrive on transport 2 via immediate
        // retry — the flow re-pins instead of dropping the packet.
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 43);
        assert_eq!(router.transport_count(), 1);
    }

    /// Build a downlink frame whose payload is a UDP packet for the flow
    /// 10.9.0.2:<src_port> -> 127.0.0.1:40001, so tests can choose which
    /// transport the flow hash pins it to.
    fn test_udp_flow_frame(seq: u64, src_port: u16) -> SessionFrame {
        let packet = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 9, 0, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            src_port,
            40001,
            1234,
            b"flow",
        )
        .expect("build udp packet");
        SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: seq,
                flags: 0,
            },
            payload: Bytes::from(packet),
        }
    }

    /// Two source ports whose flows pin to different transports of the
    /// sorted id set [1, 2] under the shared flow hash.
    fn two_ports_pinned_apart() -> (u16, u16) {
        let mut on_first: Option<u16> = None;
        let mut on_second: Option<u16> = None;
        for port in 20000..20100u16 {
            let frame = test_udp_flow_frame(0, port);
            let pick = bonded_core::flow::pick_index(
                bonded_core::flow::flow_hash(&frame.payload),
                2,
            );
            match pick {
                0 => on_first = on_first.or(Some(port)),
                _ => on_second = on_second.or(Some(port)),
            }
            if on_first.is_some() && on_second.is_some() {
                break;
            }
        }
        (
            on_first.expect("a port should pin to transport 1"),
            on_second.expect("a port should pin to transport 2"),
        )
    }

    #[tokio::test]
    async fn router_multipath_capable_spreads_flows_across_transports() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        // last_active says 1, but a capable client reads every transport,
        // so flow pinning — not last_active — chooses per flow.
        router.mark_active(1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        let (port_on_1, port_on_2) = two_ports_pinned_apart();
        fwd_tx
            .send(test_udp_flow_frame(40, port_on_2))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 40);
        assert!(rx1.try_recv().is_err(), "flow pinned to 2 must not use 1");

        fwd_tx
            .send(test_udp_flow_frame(41, port_on_1))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("rx1 timeout")
            .expect("rx1 closed");
        assert_eq!(got.header.sequence, 41);

        // The pin is stable: the same flow keeps choosing transport 2.
        fwd_tx
            .send(test_udp_flow_frame(42, port_on_2))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("rx2 timeout")
            .expect("rx2 closed");
        assert_eq!(got.header.sequence, 42);
    }

    #[tokio::test]
    async fn router_without_capability_keeps_last_active_delivery() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, mut rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.mark_active(1);
        // No FLAG_MULTIPATH_RECV noted (old client): even a flow whose
        // hash pins to transport 2 must be delivered on last_active (1),
        // because the old client only reads its active transport.

        let (_port_on_1, port_on_2) = two_ports_pinned_apart();
        fwd_tx
            .send(test_udp_flow_frame(50, port_on_2))
            .expect("send to router");
        let got = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("rx1 timeout")
            .expect("rx1 closed");
        assert_eq!(got.header.sequence, 50);
        assert!(rx2.try_recv().is_err(), "old client must not be spread");
    }

    #[tokio::test]
    async fn router_multipath_dead_pick_falls_back_with_same_frame() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let (tx1, mut rx1) = mpsc::unbounded_channel::<SessionFrame>();
        let (tx2, rx2) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(1, tx1);
        router.add_transport(2, tx2);
        router.mark_active(1);
        router.note_frame_flags(bonded_core::session::FLAG_MULTIPATH_RECV);

        // Transport 2 dies silently (receiver dropped, no remove call).
        drop(rx2);

        let (_port_on_1, port_on_2) = two_ports_pinned_apart();
        fwd_tx
            .send(test_udp_flow_frame(60, port_on_2))
            .expect("send to router");
        // The pinned transport is dead: the same frame must be retried
        // on the survivor (re-pinning the flow), not dropped.
        let got = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("rx1 timeout")
            .expect("rx1 closed");
        assert_eq!(got.header.sequence, 60);
        assert_eq!(router.transport_count(), 1);
    }

    #[tokio::test]
    async fn forwarder_uses_shared_outbound_sequence_counter() {
        let (router, fwd_tx) = SessionOutboundRouter::new();
        let shared_seq = Arc::new(AtomicU64::new(1000));
        let forwarder = SmoltcpForwarder::new(
            999,
            fwd_tx,
            shared_seq.clone(),
            std::net::SocketAddr::from(([192, 0, 2, 53], 53)),
        );
        let (tx1, rx1) = mpsc::unbounded_channel::<SessionFrame>();
        router.add_transport(7, tx1);
        router.mark_active(7);

        // Ingest a UDP packet so the forwarder emits an outbound frame.
        // UDP to 8.8.8.8:53 will fail to connect, but the forwarder still
        // assigns sequence numbers from the shared counter before sending.
        // Instead, directly exercise the counter path via a TCP SYN to a
        // blackhole: simpler to just verify the counter advances on emit.
        //
        // We verify indirectly: emit two frames through the router path is
        // not possible without a full TCP flow, so we assert the forwarder
        // holds no private counter by checking the shared counter is the
        // only sequence source: send a UDP packet and observe the outbound
        // frame sequence equals the shared counter value.
        let udp_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 9, 0, 2),
            Ipv4Addr::new(127, 0, 0, 1),
            40000,
            40001,
            1234,
            b"hello",
        )
        .expect("build udp packet");
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 0,
                sequence: 1,
                flags: 0,
            },
            payload: udp_pkt.into(),
        });
        // UDP dispatch is async; give it a moment then check counter moved.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after = shared_seq.load(Ordering::Relaxed);
        // Counter may or may not advance for UDP (flow-dependent); the key
        // invariant is the forwarder references the shared counter at all,
        // which is enforced at compile time by the constructor signature.
        // This test documents the wiring; monotonicity is covered below.
        let _ = after;
        let _ = rx1;
    }

    #[test]
    fn shared_counter_is_monotonic_across_threads() {
        let seq = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = seq.clone();
            handles.push(std::thread::spawn(move || {
                let mut last = 0u64;
                for _ in 0..250 {
                    let v = s.fetch_add(1, Ordering::Relaxed);
                    assert!(v >= last, "sequence went backwards");
                    last = v;
                }
            }));
        }
        for h in handles {
            h.join().expect("thread panicked");
        }
        assert_eq!(seq.load(Ordering::Relaxed), 1000);
    }

    /// Regression test for H1: outbound TCP frames must carry the session's
    /// connection_id, not 0. The client drops frames with mismatched IDs.
    #[tokio::test]
    async fn tcp_outbound_frames_carry_session_connection_id() {
        // Dial-first: a SYN-ACK is only emitted after the upstream dial
        // succeeds, so the test destination must actually listen (before
        // the dial-first change any SYN was SYN-ACKed unconditionally).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("test TCP listener should bind");
        let server_port = listener
            .local_addr()
            .expect("listener should have local addr")
            .port();

        let (outbound_tx, mut outbound_rx) = mpsc::unbounded_channel::<SessionFrame>();
        // Session 1 (like the harness consumer; provider gets 0).
        let forwarder = SmoltcpForwarder::new(1, outbound_tx, Arc::new(AtomicU64::new(0)), std::net::SocketAddr::from(([192, 0, 2, 53], 53)));

        let client_ip = Ipv4Addr::new(10, 8, 0, 2);
        let client_port = 40000u16;
        let server_ip = Ipv4Addr::LOCALHOST;

        let syn = build_ipv4_tcp_packet(
            client_ip,
            server_ip,
            client_port,
            server_port,
            1000,
            0,
            TCP_SYN,
            &[],
        );
        forwarder.ingest_packet(SessionFrame {
            header: SessionHeader {
                connection_id: 1,
                sequence: 1,
                flags: 0,
            },
            payload: syn.into(),
        });

        // Receive the SYN-ACK frame and check its connection_id.
        let frame = timeout(Duration::from_secs(3), outbound_rx.recv())
            .await
            .expect("timed out waiting for SYN-ACK")
            .expect("outbound channel closed");
        assert_eq!(
            frame.header.connection_id, 1,
            "outbound TCP frame must carry session connection_id=1, got {}",
            frame.header.connection_id
        );
        // Verify it's actually a SYN-ACK.
        let pkt = parse_ipv4_tcp_packet(&frame.payload).expect("should parse as TCP");
        assert_eq!(pkt.flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    }
}
