use bonded_core::auth::verify_signature;
use bonded_core::peer_share::{PeerRelayRegistration, SignedPeerShareIntroduction};
use bonded_core::transport::{QuicTransport, Transport};
use futures_util::stream::{FuturesUnordered, StreamExt};
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::select;

use crate::cert_proof;
use crate::platform::PlatformHooks;
use crate::{connect_quic_client_with_bind, extract_quic_peer_certificate};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerListenerIdentity {
    pub provider_device_public_key: String,
    pub instance_nonce: String,
    pub listener_transport: String,
    pub listener_cert_fingerprint: String,
}

#[derive(Debug, Deserialize)]
struct PeerRelayAcceptResponse {
    status: String,
}

pub struct AcceptedPeerRelay {
    pub transport: QuicTransport,
    pub introduction: SignedPeerShareIntroduction,
}

/// The provider's verdict on a dialed leg, parsed from its
/// accept-response text. Pure, so the dial loop's stop signal is
/// unit-testable without a QUIC connection.
#[derive(Debug, PartialEq, Eq)]
enum RelayAcceptVerdict {
    Ok,
    NoPath,
    Rejected,
}

fn parse_relay_accept_response(text: &str) -> anyhow::Result<RelayAcceptVerdict> {
    let response: PeerRelayAcceptResponse = serde_json::from_str(text)?;
    Ok(match response.status.as_str() {
        "ok" => RelayAcceptVerdict::Ok,
        "no_path" => RelayAcceptVerdict::NoPath,
        _ => RelayAcceptVerdict::Rejected,
    })
}

pub fn verify_consumer_introduction(
    server_public_key: &str,
    expected_provider_device_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
) -> anyhow::Result<()> {
    verify_server_signature(server_public_key, introduction)?;

    let claims = &introduction.introduction;
    // A reversed introduction must never verify as a forward one:
    // the provider presenting it is not being dialed by this
    // consumer, so it cannot authorize a consumer-initiated leg.
    if claims.is_reverse() {
        anyhow::bail!("peer introduction is reversed, not forward");
    }
    if claims.provider_device_public_key != expected_provider_device_public_key {
        anyhow::bail!("peer introduction provider key mismatch");
    }
    ensure_not_expired(claims.expires_at)?;
    Ok(())
}

pub fn verify_provider_introduction(
    server_public_key: &str,
    listener: &PeerListenerIdentity,
    introduction: &SignedPeerShareIntroduction,
) -> anyhow::Result<()> {
    verify_server_signature(server_public_key, introduction)?;

    let claims = &introduction.introduction;
    // Same replay guard as the consumer side: a reversed
    // introduction names the consumer as listener, so it must never
    // authorize a leg dialed to this provider.
    if claims.is_reverse() {
        anyhow::bail!("peer introduction is reversed, not forward");
    }
    if claims.provider_device_public_key != listener.provider_device_public_key {
        anyhow::bail!("peer introduction was not issued for this provider device");
    }
    if claims.provider_instance_nonce != listener.instance_nonce {
        anyhow::bail!("peer introduction instance nonce mismatch");
    }
    if claims.listener_transport != listener.listener_transport {
        anyhow::bail!("peer introduction listener transport mismatch");
    }
    if claims.listener_cert_fingerprint != listener.listener_cert_fingerprint {
        anyhow::bail!("peer introduction listener cert fingerprint mismatch");
    }
    ensure_not_expired(claims.expires_at)?;
    Ok(())
}

/// Verify a reversed introduction on the PROVIDER side, before
/// dialing back (4.56; the dial itself is 4.57). The provider is
/// the dialer here, so it checks the introduction names it as the
/// provider, names a consumer, carries at least one consumer
/// endpoint to dial, and is a genuine reversed introduction — a
/// forward introduction must never authorize a dial-back.
pub fn verify_reversed_introduction_for_dialer(
    server_public_key: &str,
    expected_provider_device_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
) -> anyhow::Result<()> {
    verify_server_signature(server_public_key, introduction)?;

    let claims = &introduction.introduction;
    if !claims.is_reverse() {
        anyhow::bail!("peer introduction is not reversed");
    }
    if claims.provider_device_public_key != expected_provider_device_public_key {
        anyhow::bail!("peer introduction provider key mismatch");
    }
    if claims.consumer_device_public_key.is_empty() {
        anyhow::bail!("reversed peer introduction names no consumer");
    }
    if claims.consumer_endpoints.is_empty() {
        anyhow::bail!("reversed peer introduction names no consumer endpoint");
    }
    if claims.listener_cert_fingerprint.is_empty() {
        anyhow::bail!("reversed peer introduction names no listener cert fingerprint");
    }
    ensure_not_expired(claims.expires_at)?;
    Ok(())
}

/// Verify a reversed introduction on the CONSUMER side, when the
/// provider presents it while dialing back (4.56; the accept path
/// is 4.57). The consumer is the listener here, so `listener` is
/// the consumer's OWN listener identity: the introduction must name
/// this device as the consumer, the expected provider as the
/// provider, and this listener's cert fingerprint.
pub fn verify_reversed_introduction_for_listener(
    server_public_key: &str,
    listener: &PeerListenerIdentity,
    expected_provider_device_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
) -> anyhow::Result<()> {
    verify_server_signature(server_public_key, introduction)?;

    let claims = &introduction.introduction;
    if !claims.is_reverse() {
        anyhow::bail!("peer introduction is not reversed");
    }
    if claims.consumer_device_public_key != listener.provider_device_public_key {
        anyhow::bail!("peer introduction was not issued for this consumer device");
    }
    if claims.provider_device_public_key != expected_provider_device_public_key {
        anyhow::bail!("peer introduction provider key mismatch");
    }
    if claims.listener_cert_fingerprint != listener.listener_cert_fingerprint {
        anyhow::bail!("peer introduction listener cert fingerprint mismatch");
    }
    ensure_not_expired(claims.expires_at)?;
    Ok(())
}

/// Stagger between starting successive candidate dials in the peer
/// dial race (4.124). A reachable LAN listener completes the QUIC
/// handshake in milliseconds, so 400 ms gives the preferred
/// candidate a fair head start without letting a dead address hold
/// the leg hostage: with three advertised endpoints every candidate
/// is in flight within 800 ms.
const PEER_DIAL_STAGGER: Duration = Duration::from_millis(400);

/// Per-candidate cap on one peer dial attempt (4.124). The cap
/// exists so dead addresses die fast — a live peer listener on a
/// shared link answers in milliseconds, and even a lossy cellular
/// path handshakes well inside 2.5 s. Stagger plus cap bounds a
/// three-endpoint dial to ~3.3 s, well inside a ~10 s doze
/// maintenance window (the sequential full-handshake-timeout dial
/// this replaces could burn the whole window on the first dead
/// address and never reach the reachable one).
const PEER_DIAL_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(2500);

/// Order advertised peer endpoints for dialing (4.124): candidates
/// sharing a subnet with one of the dialer's own addresses come
/// first — those are on a link this device is actually attached to,
/// so the peer listener there is directly reachable. Advertised
/// order is interface-enumeration order on the peer, which put a
/// carrier-private cellular address (unroutable from the dialer)
/// ahead of the shared-subnet address in the 2026-12-13 outage.
/// Subnet granularity is /24 for IPv4 (the same convention
/// `prefer_path_subnet_candidate` uses for advertise selection;
/// interface prefix lengths are not plumbed through) and /64 for
/// IPv6. Relative order is otherwise stable, and with no own
/// addresses the advertised order is returned unchanged.
/// Advertisement itself is untouched: private cellular addresses
/// remain advertisable, they just stop being dialed first.
fn order_peer_dial_candidates(
    candidates: &[SocketAddr],
    own_addresses: &[IpAddr],
) -> Vec<SocketAddr> {
    fn same_subnet(candidate: IpAddr, own: IpAddr) -> bool {
        match (candidate, own) {
            (IpAddr::V4(candidate), IpAddr::V4(own)) => {
                candidate.octets()[..3] == own.octets()[..3]
            }
            (IpAddr::V6(candidate), IpAddr::V6(own)) => {
                candidate.segments()[..4] == own.segments()[..4]
            }
            _ => false,
        }
    }
    let mut ordered: Vec<SocketAddr> = candidates.to_vec();
    // Stable sort: same-subnet candidates first, advertised order
    // preserved within each group.
    ordered.sort_by_key(|candidate| {
        !own_addresses
            .iter()
            .any(|own| same_subnet(candidate.ip(), *own))
    });
    ordered
}

/// Race candidate dials happy-eyeballs style (4.124): start the
/// first candidate immediately, start each next one after `stagger`
/// if no candidate has connected yet (or immediately when an
/// attempt fails and nothing else is in flight), cap each attempt
/// at `attempt_timeout`, and return the first success, cancelling
/// the rest by dropping them. Only dial failures fall through —
/// this helper races connection establishment only; everything
/// after a leg connects (cert check, introduction, verdict) stays
/// final in the caller.
async fn race_peer_dials<'a, T, F, Fut>(
    candidates: Vec<SocketAddr>,
    stagger: Duration,
    attempt_timeout: Duration,
    dial: F,
) -> anyhow::Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = anyhow::Result<T>> + Send + 'a,
{
    type Attempt<'a, T> =
        Pin<Box<dyn Future<Output = (SocketAddr, anyhow::Result<T>)> + Send + 'a>>;
    fn start<'a, T, F, Fut>(
        endpoint: SocketAddr,
        attempt_timeout: Duration,
        dial: &'a F,
    ) -> Attempt<'a, T>
    where
        F: Fn(SocketAddr) -> Fut,
        Fut: Future<Output = anyhow::Result<T>> + Send + 'a,
    {
        let fut = dial(endpoint);
        Box::pin(async move {
            let result = match tokio::time::timeout(attempt_timeout, fut).await {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!(
                    "peer dial to {endpoint} timed out after {} ms",
                    attempt_timeout.as_millis()
                )),
            };
            (endpoint, result)
        })
    }

    let mut next_index = 0usize;
    let mut in_flight: FuturesUnordered<Attempt<'_, T>> = FuturesUnordered::new();
    let mut last_error: Option<anyhow::Error> = None;

    // Start the first candidate now; each later candidate starts on
    // the stagger timer or as soon as the field empties.
    if let Some(first) = candidates.get(next_index).copied() {
        next_index += 1;
        in_flight.push(start(first, attempt_timeout, &dial));
    }

    while !in_flight.is_empty() {
        let has_more = next_index < candidates.len();
        let outcome = if has_more {
            tokio::select! {
                biased;
                outcome = in_flight.next() => outcome,
                _ = tokio::time::sleep(stagger) => {
                    let candidate = candidates[next_index];
                    next_index += 1;
                    in_flight.push(start(candidate, attempt_timeout, &dial));
                    continue;
                }
            }
        } else {
            in_flight.next().await
        };
        let Some((endpoint, result)) = outcome else {
            break;
        };
        match result {
            Ok(winner) => return Ok(winner),
            Err(err) => {
                tracing::debug!(
                    peer_endpoint = %endpoint,
                    error = %err,
                    "peer relay dial failed, racing remaining advertised addresses"
                );
                last_error = Some(err);
                // Field empty but candidates remain: start the next
                // one immediately instead of waiting out a stagger
                // with nothing in flight.
                if in_flight.is_empty() && next_index < candidates.len() {
                    let candidate = candidates[next_index];
                    next_index += 1;
                    in_flight.push(start(candidate, attempt_timeout, &dial));
                }
            }
        }
    }

    let err = last_error
        .expect("at least one dial attempt always runs")
        .context("peer relay dial failed on every advertised address");
    Err(err)
}

/// Dial a peer relay. `endpoints` is every address the provider
/// advertised; the dial orders them same-subnet-first against
/// `own_addresses` and races them with a stagger (4.124). Only a
/// failed QUIC dial falls through to another address: a dead
/// address is not a failed peer. Once a leg is connected, the
/// certificate check, introduction send, and accept-response
/// verdict are final for that leg (NoPath stops the leg loop,
/// Rejected is an error). An empty list falls back to the
/// introduction's single endpoint (old single-endpoint advertisements).
pub async fn connect_peer_relay(
    server_public_key: &str,
    expected_provider_device_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
    hooks: &dyn PlatformHooks,
    bind_ip: Option<IpAddr>,
    endpoints: &[SocketAddr],
    own_addresses: &[IpAddr],
) -> anyhow::Result<PeerRelayDial> {
    verify_consumer_introduction(
        server_public_key,
        expected_provider_device_public_key,
        introduction,
    )?;

    let claims = &introduction.introduction;
    let candidates = if endpoints.is_empty() {
        vec![parse_peer_endpoint(&claims.provider_endpoint)?]
    } else {
        endpoints.to_vec()
    };

    dial_peer_relay(introduction, hooks, bind_ip, &candidates, own_addresses).await
}

/// Dial a peer relay back (4.57): the provider dials the consumer's
/// listener with a server-signed reversed introduction. `endpoints`
/// are the consumer's advertised addresses — there is NO
/// fallback to the introduction's `provider_endpoint`, which names
/// the provider's own listener and must never be dialed here.
pub async fn connect_peer_relay_reversed(
    server_public_key: &str,
    expected_provider_device_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
    hooks: &dyn PlatformHooks,
    bind_ip: Option<IpAddr>,
    endpoints: &[SocketAddr],
    own_addresses: &[IpAddr],
) -> anyhow::Result<PeerRelayDial> {
    verify_reversed_introduction_for_dialer(
        server_public_key,
        expected_provider_device_public_key,
        introduction,
    )?;
    if endpoints.is_empty() {
        anyhow::bail!("reversed peer introduction names no consumer endpoint to dial");
    }
    dial_peer_relay(introduction, hooks, bind_ip, endpoints, own_addresses).await
}

/// Shared dial core for both leg directions (4.57): the introduction
/// is already verified by the caller. Orders candidates
/// same-subnet-first against the dialer's own addresses and races
/// them staggered (4.124) until a QUIC handshake succeeds, pins the listener cert
/// fingerprint from the claims (the provider's cert on a forward leg,
/// the consumer's on a reversed leg), presents the introduction, and
/// maps the accept-response verdict. Only a failed QUIC dial falls
/// through to the next address: once connected, the cert check,
/// introduction send, and verdict are final for that leg.
async fn dial_peer_relay(
    introduction: &SignedPeerShareIntroduction,
    hooks: &dyn PlatformHooks,
    bind_ip: Option<IpAddr>,
    candidates: &[SocketAddr],
    own_addresses: &[IpAddr],
) -> anyhow::Result<PeerRelayDial> {
    let claims = &introduction.introduction;
    if !claims.listener_transport.eq_ignore_ascii_case("quic") {
        anyhow::bail!(
            "unsupported peer listener transport: {}",
            claims.listener_transport
        );
    }

    let rustls_config =
        (*cert_proof::make_pinned_tls_config(&claims.listener_cert_fingerprint)).clone();
    // The introduction binds the listener (key/nonce/cert), not the
    // address: the same introduction authorizes a leg on any
    // advertised address. Race the addresses (same-subnet first,
    // staggered, capped per attempt — 4.124) until a QUIC handshake
    // succeeds; an attempt's error is only kept if every address
    // fails. No allow-list filter here: the list
    // governs what may be ADVERTISED (enforced at advertisement
    // build and at mDNS parse), not what may be dialed — loopback
    // listeners are legitimate dial targets for local setups and
    // tests, and every production address reaching this point has
    // already passed the advertisement filter.
    let ordered = order_peer_dial_candidates(candidates, own_addresses);
    let connection = race_peer_dials(
        ordered,
        PEER_DIAL_STAGGER,
        PEER_DIAL_ATTEMPT_TIMEOUT,
        |endpoint| {
            let rustls_config = rustls_config.clone();
            async move {
                let (_endpoint, conn) = connect_quic_client_with_bind(
                    &endpoint.ip().to_string(),
                    endpoint.port(),
                    rustls_config,
                    b"bonded-peer",
                    hooks,
                    bind_ip,
                    None,
                )
                .await?;
                Ok(conn)
            }
        },
    )
    .await?;

    let presented_cert = extract_quic_peer_certificate(&connection)?;
    let presented_fingerprint = cert_proof::compute_fingerprint(&presented_cert);
    if presented_fingerprint != claims.listener_cert_fingerprint {
        anyhow::bail!(
            "peer listener cert fingerprint mismatch: expected {}, got {}",
            claims.listener_cert_fingerprint,
            presented_fingerprint
        );
    }

    let mut transport = QuicTransport::from_client_connection(connection).await?;
    transport
        .send_text(&serde_json::to_string(introduction)?)
        .await?;
    match parse_relay_accept_response(&transport.recv_text().await?)? {
        RelayAcceptVerdict::Ok => Ok(PeerRelayDial::Accepted(transport)),
        RelayAcceptVerdict::NoPath => Ok(PeerRelayDial::NoPath),
        RelayAcceptVerdict::Rejected => {
            anyhow::bail!("peer relay listener rejected introduction")
        }
    }
}

/// Per-consumer relay byte counters for one peer this device serves
/// as provider for. One entry per consumer device key, shared by all
/// legs that consumer holds (one per provider path). The pump bumps
/// these alongside the aggregate [`PeerShareRelayStats`] counters so
/// the app can show one row per served peer with its traffic, instead
/// of only the aggregate "Relayed for others" totals.
#[derive(Debug, Default)]
pub struct RelayedPeerCounters {
    /// Bytes forwarded peer -> upstream (consumer -> server).
    pub up_bytes: AtomicU64,
    /// Bytes forwarded upstream -> peer (server -> consumer).
    pub down_bytes: AtomicU64,
}

/// Aggregate bytes relayed for other consumers while this phone acts
/// as a peer-share provider. One shared instance covers all relay legs
/// (a consumer with several provider paths holds several legs); the
/// FFI snapshot reads it live when serializing, so no periodic copy
/// is needed. Counts session-frame payload bytes — the unit the pump
/// throttles on — not wire bytes. The task counters below are the
/// wakeup accounting for the battery profiler: one relay task is
/// spawned per accepted leg, and it ends when the leg's pump returns
/// (a task dropped mid-flight by runtime shutdown may never record
/// its end, so `ended` is a lower bound).
#[derive(Debug, Default)]
pub struct PeerShareRelayStats {
    /// Bytes forwarded peer -> upstream (consumer -> server).
    pub relayed_up_bytes: AtomicU64,
    /// Bytes forwarded upstream -> peer (server -> consumer).
    pub relayed_down_bytes: AtomicU64,
    /// Relay pump tasks started (one per accepted leg).
    pub relay_tasks_started: AtomicU64,
    /// Relay pump tasks ended (pump returned normally or on error).
    pub relay_tasks_ended: AtomicU64,
    /// Per-consumer relay counters, keyed by consumer device key.
    /// One entry per peer this device is currently providing for;
    /// the count is the live leg count for that consumer (one per
    /// provider path the consumer holds a leg on). `run_relay_task`
    /// registers its consumer on start and releases it on end, so
    /// the map holds exactly the active provider legs. The pump
    /// bumps the entry's counters alongside the aggregates above.
    /// The third element is the consumer's friendly device name
    /// (4.106) from its introduction, `None` when the server's
    /// charter holds none — the UI falls back to the short id.
    pub relayed_peers: Mutex<HashMap<String, (Arc<RelayedPeerCounters>, usize, Option<String>)>>,
}

impl PeerShareRelayStats {
    /// Counters for `consumer_key`, creating the entry when absent
    /// and counting one more live leg for that consumer. Called by
    /// `run_relay_task` on start; all legs that consumer holds share
    /// the one entry, so a consumer with several provider paths gets
    /// a single row with its combined traffic. The entry keeps the
    /// consumer's friendly device name (4.106) when one is known:
    /// a later leg carrying a name fills an entry that has none, and
    /// a name already held is never overwritten by an absent one.
    pub fn counters_for_consumer(
        &self,
        consumer_key: &str,
        device_name: Option<String>,
    ) -> Arc<RelayedPeerCounters> {
        let mut peers = self.relayed_peers.lock().expect("relayed peers lock poisoned");
        let entry = peers
            .entry(consumer_key.to_owned())
            .or_insert_with(|| (Arc::new(RelayedPeerCounters::default()), 0, None));
        entry.1 += 1;
        if entry.2.is_none() {
            entry.2 = device_name;
        }
        Arc::clone(&entry.0)
    }

    /// Release one live leg for `consumer_key`. Called by
    /// `run_relay_task` when the task ends (next to the path-claim
    /// release). The entry is removed only when the last leg for
    /// that consumer ends, so a second leg keeps the peer visible.
    pub fn release_consumer(&self, consumer_key: &str) {
        let mut peers = self.relayed_peers.lock().expect("relayed peers lock poisoned");
        if let Some((_, legs, _)) = peers.get_mut(consumer_key) {
            *legs = legs.saturating_sub(1);
            if *legs == 0 {
                peers.remove(consumer_key);
            }
        }
    }

    /// Snapshot of the peers this device is currently providing for:
    /// `(consumer key, device name, up bytes, down bytes)`, sorted
    /// by key for a stable snapshot order. The device name is `None`
    /// when the charter holds none for that consumer. Read live at
    /// snapshot serialization.
    pub fn relayed_peers_snapshot(&self) -> Vec<(String, Option<String>, u64, u64)> {
        let peers = self.relayed_peers.lock().expect("relayed peers lock poisoned");
        let mut out: Vec<(String, Option<String>, u64, u64)> = peers
            .iter()
            .map(|(key, (counters, _, device_name))| {
                (
                    key.clone(),
                    device_name.clone(),
                    counters.up_bytes.load(Ordering::Relaxed),
                    counters.down_bytes.load(Ordering::Relaxed),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Outcome of dialing a peer relay: either the provider accepted the
/// leg, or it has no free provider path left for this consumer (the
/// dial-until-reject stop signal: the consumer already holds a leg for
/// every provider path).
pub enum PeerRelayDial {
    Accepted(QuicTransport),
    NoPath,
}

/// Read the introduction off a newly accepted relay connection
/// without verifying it, so the accept loop can branch on its
/// direction first (forward introductions verify as provider,
/// reversed ones as consumer). The accept-response text is NOT sent
/// here: the caller sends it only after its own cap/path/dedup
/// checks, so a rejected leg never looks accepted to the dialer.
async fn read_peer_relay_introduction(
    connection: quinn::Connection,
) -> anyhow::Result<(QuicTransport, SignedPeerShareIntroduction)> {
    let mut transport = QuicTransport::from_server_connection(connection).await?;
    let introduction: SignedPeerShareIntroduction =
        serde_json::from_str(&transport.recv_text().await?)?;
    Ok((transport, introduction))
}

/// Verify a dialed leg's introduction against the listener identity.
/// Unlike the old accept path, this does NOT send the accept response:
/// the accept task sends it only after the consumer-cap and path-claim
/// checks, so a rejected leg never looks accepted to the consumer.
pub async fn accept_peer_relay(
    server_public_key: &str,
    listener: &PeerListenerIdentity,
    connection: quinn::Connection,
) -> anyhow::Result<AcceptedPeerRelay> {
    let (transport, introduction) = read_peer_relay_introduction(connection).await?;
    verify_provider_introduction(server_public_key, listener, &introduction)?;
    Ok(AcceptedPeerRelay {
        transport,
        introduction,
    })
}

/// Verify a reversed introduction on the consumer side, when the
/// provider presents it while dialing back (4.57). The consumer is
/// the listener here: the introduction must name this device as the
/// consumer and this listener's cert fingerprint. The expected
/// provider is the one the server signed into the claims — the server
/// signature is the trust root for which provider the consumer asked
/// to be dialed back by, and the server only mints a reversed
/// introduction for a provider this consumer requested dial-back for.
pub async fn accept_peer_relay_reversed(
    server_public_key: &str,
    listener: &PeerListenerIdentity,
    connection: quinn::Connection,
) -> anyhow::Result<AcceptedPeerRelay> {
    let (transport, introduction) = read_peer_relay_introduction(connection).await?;
    let expected_provider = introduction
        .introduction
        .provider_device_public_key
        .clone();
    verify_reversed_introduction_for_listener(
        server_public_key,
        listener,
        &expected_provider,
        &introduction,
    )?;
    Ok(AcceptedPeerRelay {
        transport,
        introduction,
    })
}

/// Read a relay introduction of either direction and verify it for
/// this listener: forward introductions verify as provider (the old
/// path), reversed ones as consumer (4.57). The caller branches on
/// `introduction.introduction.is_reverse()` for the different
/// accept handling each direction needs.
pub async fn accept_peer_relay_any(
    server_public_key: &str,
    listener: &PeerListenerIdentity,
    connection: quinn::Connection,
) -> anyhow::Result<AcceptedPeerRelay> {
    let (transport, introduction) = read_peer_relay_introduction(connection).await?;
    if introduction.introduction.is_reverse() {
        let expected_provider = introduction
            .introduction
            .provider_device_public_key
            .clone();
        verify_reversed_introduction_for_listener(
            server_public_key,
            listener,
            &expected_provider,
            &introduction,
        )?;
    } else {
        verify_provider_introduction(server_public_key, listener, &introduction)?;
    }
    Ok(AcceptedPeerRelay {
        transport,
        introduction,
    })
}

pub async fn relay_peer_frames<A, B>(
    peer: &mut A,
    upstream: &mut B,
    stats: &PeerShareRelayStats,
    per_peer: Option<&RelayedPeerCounters>,
) -> anyhow::Result<()>
where
    A: Transport,
    B: Transport,
{
    use tracing::{debug, warn};
    loop {
        select! {
            peer_frame = peer.recv() => {
                let frame = match peer_frame {
                    Ok(f) => f,
                    Err(e) => {
                        warn!(error = %e, "relay: peer recv failed, terminating relay");
                        return Err(e.into());
                    }
                };
                let len = frame.payload.len() as u64;
                debug!(flags = frame.header.flags, payload_len = frame.payload.len(), seq = frame.header.sequence, "relay: peer->upstream forwarding frame");
                if let Err(e) = upstream.send(frame).await {
                    warn!(error = %e, "relay: upstream send failed");
                    return Err(e.into());
                }
                stats.relayed_up_bytes.fetch_add(len, Ordering::Relaxed);
                if let Some(counters) = per_peer {
                    counters.up_bytes.fetch_add(len, Ordering::Relaxed);
                }
            }
            upstream_frame = upstream.recv() => {
                let frame = match upstream_frame {
                    Ok(f) => f,
                    Err(e) => {
                        warn!(error = %e, "relay: upstream recv failed, terminating relay");
                        return Err(e.into());
                    }
                };
                let len = frame.payload.len() as u64;
                debug!(flags = frame.header.flags, payload_len = frame.payload.len(), seq = frame.header.sequence, "relay: upstream->peer forwarding frame");
                if let Err(e) = peer.send(frame).await {
                    warn!(error = %e, "relay: peer send failed");
                    return Err(e.into());
                }
                stats.relayed_down_bytes.fetch_add(len, Ordering::Relaxed);
                if let Some(counters) = per_peer {
                    counters.down_bytes.fetch_add(len, Ordering::Relaxed);
                }
            }
        }
    }
}

/// Simple pacing rate limiter for peer relay bandwidth caps.
/// `kbps == 0` means unlimited. Sends are paced so the long-term average
/// does not exceed the cap; the first send is never delayed.
pub struct PeerRelayRateLimiter {
    kbps: u64,
    next_allowed: std::time::Instant,
}

impl PeerRelayRateLimiter {
    pub fn new(kbps: u64) -> Self {
        Self {
            kbps,
            next_allowed: std::time::Instant::now(),
        }
    }

    pub fn unlimited() -> Self {
        Self::new(0)
    }

    /// Pace `bytes` under the configured cap. Returns immediately when
    /// unlimited or when still within the allowed budget.
    pub async fn throttle(&mut self, bytes: usize) {
        if self.kbps == 0 {
            return;
        }
        let bytes_per_sec = self.kbps as f64 * 125.0;
        let now = std::time::Instant::now();
        let start = self.next_allowed.max(now);
        let send_duration = std::time::Duration::from_secs_f64(bytes as f64 / bytes_per_sec);
        self.next_allowed = start + send_duration;
        if start > now {
            tokio::time::sleep(start - now).await;
        }
    }
}

/// Relay frames between peer and upstream with an optional bandwidth cap
/// applied in both directions. Successfully forwarded payload bytes are
/// counted into `stats` (up = consumer -> server, down = server ->
/// consumer) so the app can show what others used through this phone.
/// When `per_peer` is set, the same bytes are also counted into that
/// consumer's entry, so the app can show one row per served peer.
pub async fn relay_peer_frames_rate_limited<A, B>(
    peer: &mut A,
    upstream: &mut B,
    limiter: &mut PeerRelayRateLimiter,
    stats: &PeerShareRelayStats,
    per_peer: Option<&RelayedPeerCounters>,
) -> anyhow::Result<()>
where
    A: Transport,
    B: Transport,
{
    use tokio::select;
    use tracing::warn;
    loop {
        select! {
            peer_frame = peer.recv() => {
                let frame = match peer_frame {
                    Ok(f) => f,
                    Err(e) => {
                        warn!(error = %e, "relay: peer recv failed, terminating relay");
                        return Err(e.into());
                    }
                };
                let len = frame.payload.len();
                limiter.throttle(len).await;
                if let Err(e) = upstream.send(frame).await {
                    warn!(error = %e, "relay: upstream send failed");
                    return Err(e.into());
                }
                stats.relayed_up_bytes.fetch_add(len as u64, Ordering::Relaxed);
                if let Some(counters) = per_peer {
                    counters.up_bytes.fetch_add(len as u64, Ordering::Relaxed);
                }
            }
            upstream_frame = upstream.recv() => {
                let frame = match upstream_frame {
                    Ok(f) => f,
                    Err(e) => {
                        warn!(error = %e, "relay: upstream recv failed, terminating relay");
                        return Err(e.into());
                    }
                };
                let len = frame.payload.len();
                limiter.throttle(len).await;
                if let Err(e) = peer.send(frame).await {
                    warn!(error = %e, "relay: peer send failed");
                    return Err(e.into());
                }
                stats.relayed_down_bytes.fetch_add(len as u64, Ordering::Relaxed);
                if let Some(counters) = per_peer {
                    counters.down_bytes.fetch_add(len as u64, Ordering::Relaxed);
                }
            }
        }
    }
}

pub async fn register_peer_relay_upstream<T>(
    upstream: &mut T,
    introduction: SignedPeerShareIntroduction,
) -> anyhow::Result<()>
where
    T: Transport,
{
    upstream
        .send(PeerRelayRegistration { introduction }.into_control_frame()?)
        .await
}

fn verify_server_signature(
    server_public_key: &str,
    introduction: &SignedPeerShareIntroduction,
) -> anyhow::Result<()> {
    verify_signature(
        server_public_key,
        &introduction.introduction.signing_payload()?,
        &introduction.server_signature,
    )?;
    Ok(())
}

fn ensure_not_expired(expires_at: u64) -> anyhow::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if expires_at <= now {
        anyhow::bail!("peer introduction has expired");
    }
    Ok(())
}

fn parse_peer_endpoint(endpoint: &str) -> anyhow::Result<SocketAddr> {
    endpoint
        .parse()
        .map_err(|error| anyhow::anyhow!("invalid peer endpoint {endpoint}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{
        accept_peer_relay, accept_peer_relay_any, connect_peer_relay, connect_peer_relay_reversed,
        order_peer_dial_candidates, parse_relay_accept_response, race_peer_dials,
        register_peer_relay_upstream, relay_peer_frames, relay_peer_frames_rate_limited,
        verify_consumer_introduction, verify_provider_introduction,
        verify_reversed_introduction_for_dialer, verify_reversed_introduction_for_listener,
        AcceptedPeerRelay, PeerListenerIdentity, PeerRelayDial, PeerRelayRateLimiter,
        PeerShareRelayStats, RelayAcceptVerdict, RelayedPeerCounters,
    };
    use bonded_core::auth::{sign_bytes, verify_signature, DeviceKeypair};
    use bonded_core::peer_share::{
        PeerRelayRegistration, PeerShareIntroductionClaims, SignedPeerShareIntroduction,
    };
    use bonded_core::session::{SessionFrame, SessionHeader};
    use bonded_core::transport::{Transport, TransportKind};
    use bytes::Bytes;
    use quinn::ServerConfig as QuicServerConfig;
    use rcgen::generate_simple_self_signed;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::Ordering;
    use std::time::{SystemTime, UNIX_EPOCH};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::mpsc;
    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use crate::cert_proof;
    use crate::platform::CallbackPlatformHooks;

    fn sock(ip: &str) -> SocketAddr {
        format!("{ip}:54443").parse().expect("socket addr parses")
    }

    #[test]
    fn dial_candidates_same_subnet_first_stable_otherwise() {
        // The 2026-12-13 outage shape: carrier-private first in
        // advertised order, shared-subnet second. Own bind is
        // 10.65.190.98, so 10.65.190.210 must dial first; the rest
        // keep advertised order.
        let candidates = vec![
            sock("10.42.128.211"),
            sock("10.65.190.210"),
            sock("10.120.155.124"),
        ];
        let own = vec!["10.65.190.98".parse::<IpAddr>().unwrap()];
        assert_eq!(
            order_peer_dial_candidates(&candidates, &own),
            vec![
                sock("10.65.190.210"),
                sock("10.42.128.211"),
                sock("10.120.155.124"),
            ]
        );
    }

    #[test]
    fn dial_candidates_no_own_addresses_keeps_advertised_order() {
        let candidates = vec![sock("10.42.128.211"), sock("10.65.190.210")];
        assert_eq!(order_peer_dial_candidates(&candidates, &[]), candidates);
    }

    #[test]
    fn dial_candidates_multiple_same_subnet_keep_relative_order() {
        let candidates = vec![
            sock("192.168.1.20"),
            sock("10.42.128.211"),
            sock("192.168.1.30"),
            sock("10.120.155.124"),
        ];
        let own = vec![
            "10.65.190.98".parse::<IpAddr>().unwrap(),
            "192.168.1.10".parse::<IpAddr>().unwrap(),
        ];
        assert_eq!(
            order_peer_dial_candidates(&candidates, &own),
            vec![
                sock("192.168.1.20"),
                sock("192.168.1.30"),
                sock("10.42.128.211"),
                sock("10.120.155.124"),
            ]
        );
    }

    #[tokio::test]
    async fn dial_race_first_success_wins_over_slow_first_candidate() {
        // First candidate hangs (dead address), second answers
        // quickly once started after the stagger: the race must
        // return the second without waiting for the first's cap.
        let candidates = vec![sock("10.42.128.211"), sock("10.65.190.210")];
        let start = std::time::Instant::now();
        let winner = race_peer_dials(
            candidates,
            Duration::from_millis(50),
            Duration::from_secs(5),
            |endpoint| async move {
                if endpoint.ip().to_string() == "10.42.128.211" {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(endpoint)
                } else {
                    Ok(endpoint)
                }
            },
        )
        .await
        .expect("race should produce a winner");
        assert_eq!(winner, sock("10.65.190.210"));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "winner should not wait for the dead candidate: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn dial_race_respects_stagger_before_starting_next() {
        // A fast first candidate wins alone: the second candidate
        // must never start.
        let started = Arc::new(std::sync::Mutex::new(Vec::new()));
        let started_in_dial = Arc::clone(&started);
        let candidates = vec![sock("10.65.190.210"), sock("10.42.128.211")];
        let winner = race_peer_dials(
            candidates,
            Duration::from_millis(500),
            Duration::from_secs(5),
            move |endpoint| {
                let started = Arc::clone(&started_in_dial);
                async move {
                    started.lock().unwrap().push(endpoint);
                    Ok(endpoint)
                }
            },
        )
        .await
        .expect("race should produce a winner");
        assert_eq!(winner, sock("10.65.190.210"));
        assert_eq!(*started.lock().unwrap(), vec![sock("10.65.190.210")]);
    }

    #[tokio::test]
    async fn dial_race_attempt_timeout_bounds_dead_candidates() {
        // Every candidate hangs: each is capped, total time stays
        // bounded, and the error names the all-addresses failure.
        let candidates = vec![
            sock("10.42.128.211"),
            sock("10.120.155.124"),
            sock("10.65.190.210"),
        ];
        let start = std::time::Instant::now();
        let result = race_peer_dials(
            candidates,
            Duration::from_millis(50),
            Duration::from_millis(200),
            |endpoint| async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok::<SocketAddr, anyhow::Error>(endpoint)
            },
        )
        .await;
        let err = result.expect_err("all candidates hang, race must fail");
        assert!(
            format!("{err:#}").contains("failed on every advertised address"),
            "error should carry the all-addresses context: {err:#}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "capped attempts must bound the dial: {:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn dial_race_failure_starts_next_candidate_immediately() {
        // First candidate fails fast, second succeeds: no stagger
        // wait with an empty field.
        let candidates = vec![sock("10.42.128.211"), sock("10.65.190.210")];
        let start = std::time::Instant::now();
        let winner = race_peer_dials(
            candidates,
            Duration::from_secs(10),
            Duration::from_secs(5),
            |endpoint| async move {
                if endpoint.ip().to_string() == "10.42.128.211" {
                    Err(anyhow::anyhow!("connection refused"))
                } else {
                    Ok(endpoint)
                }
            },
        )
        .await
        .expect("race should produce a winner");
        assert_eq!(winner, sock("10.65.190.210"));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "failure should start the next candidate at once: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn provider_verification_accepts_matching_signed_introduction() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server, claims.clone());
        let listener = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64,
            instance_nonce: claims.provider_instance_nonce,
            listener_transport: claims.listener_transport,
            listener_cert_fingerprint: claims.listener_cert_fingerprint,
        };

        verify_provider_introduction(&server.public_key_b64, &listener, &introduction)
            .expect("matching introduction should verify");
    }

    #[tokio::test]
    async fn rate_limiter_unlimited_returns_immediately() {
        let mut limiter = PeerRelayRateLimiter::unlimited();
        let start = std::time::Instant::now();
        limiter.throttle(10 * 1024 * 1024).await;
        assert!(start.elapsed() < std::time::Duration::from_millis(100));
    }

    #[tokio::test]
    async fn rate_limiter_throttles_to_configured_bandwidth() {
        // 800 kbps = 100 KB/s; pacing two 100 KB sends must take ~1s.
        let mut limiter = PeerRelayRateLimiter::new(800);
        let start = std::time::Instant::now();
        limiter.throttle(100 * 1024).await;
        limiter.throttle(100 * 1024).await;
        let elapsed = start.elapsed();
        assert!(
            elapsed >= std::time::Duration::from_millis(900),
            "expected ~1s pacing, got {elapsed:?}"
        );
        // Upper bound is generous: on a heavily loaded CI box tokio timer
        // wakeups can be delayed well past the ~1s pacing target.
        assert!(
            elapsed < std::time::Duration::from_secs(30),
            "pacing took too long: {elapsed:?}"
        );
    }

    #[test]
    fn provider_verification_rejects_expired_introduction() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
            expires_at: now_plus(0).saturating_sub(1),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server, claims.clone());
        let listener = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64,
            instance_nonce: claims.provider_instance_nonce,
            listener_transport: claims.listener_transport,
            listener_cert_fingerprint: claims.listener_cert_fingerprint,
        };

        let error = verify_provider_introduction(&server.public_key_b64, &listener, &introduction)
            .expect_err("expired introduction should fail");
        assert!(error.to_string().contains("expired"));
    }

    #[test]
    fn consumer_verification_rejects_wrong_provider() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64,
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server, claims);

        let error = verify_consumer_introduction(
            &server.public_key_b64,
            "some-other-provider",
            &introduction,
        )
        .expect_err("wrong provider should fail");
        assert!(error.to_string().contains("provider key mismatch"));
    }

    /// Serialize claims the way a pre-4.106 server/client does: the
    /// thirteen fields the 4.112 server minted, in struct field
    /// order, with no device-name fields. Each value is JSON-encoded
    /// individually so the field order — the signed bytes — is
    /// exactly the old server's.
    fn pre_4_106_claims_json(claims: &PeerShareIntroductionClaims) -> String {
        let string = |value: &str| {
            serde_json::to_string(value).expect("string should serialize")
        };
        let option = |value: &Option<String>| {
            serde_json::to_string(value).expect("option should serialize")
        };
        format!(
            "{{\"consumer_device_public_key\":{},\"provider_device_public_key\":{},\"provider_instance_nonce\":{},\"provider_endpoint\":{},\"listener_transport\":{},\"listener_cert_fingerprint\":{},\"expires_at\":{},\"direction\":{},\"consumer_endpoints\":{},\"provider_network_asn_org\":{},\"provider_network_ptr\":{},\"consumer_network_asn_org\":{},\"consumer_network_ptr\":{}}}",
            string(&claims.consumer_device_public_key),
            string(&claims.provider_device_public_key),
            string(&claims.provider_instance_nonce),
            string(&claims.provider_endpoint),
            string(&claims.listener_transport),
            string(&claims.listener_cert_fingerprint),
            claims.expires_at,
            string(&claims.direction),
            serde_json::to_string(&claims.consumer_endpoints)
                .expect("endpoints should serialize"),
            option(&claims.provider_network_asn_org),
            option(&claims.provider_network_ptr),
            option(&claims.consumer_network_asn_org),
            option(&claims.consumer_network_ptr),
        )
    }

    #[test]
    fn consumer_verification_accepts_introduction_signed_by_pre_4_106_server() {
        // Regression pin (v419): the deployed 4.112 server signs the
        // thirteen-field claims shape — no device-name fields — so
        // the client must verify the signature over exactly those
        // bytes. The old server's bytes are reproduced here in struct
        // field order and signed with a test server key; on v419 code
        // the client re-serializes with
        // `"provider_device_name":null` appended and verification
        // fails. The network names ARE in the old server's claims
        // (4.107), so they ride the signed bytes here.
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: Some("GOOGLE - Google LLC".to_owned()),
            provider_network_ptr: Some("dns.google".to_owned()),
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let old_json = pre_4_106_claims_json(&claims);
        // Parse what the old server minted: no name fields at all.
        let parsed: PeerShareIntroductionClaims =
            serde_json::from_str(&old_json).expect("old claims should parse");
        assert_eq!(parsed.provider_device_name, None);
        assert_eq!(parsed.consumer_device_name, None);
        let server_signature =
            sign_bytes(&server, old_json.as_bytes()).expect("old bytes should sign");
        let introduction = SignedPeerShareIntroduction {
            introduction: parsed,
            server_signature,
        };

        verify_consumer_introduction(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect("pre-4.106 introduction should verify");
    }

    #[test]
    fn dial_back_verification_accepts_introduction_signed_by_pre_4_106_server() {
        // Same regression, dial-back path: the provider verifies the
        // reversed introduction the old server pushed before dialing
        // the consumer back.
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:consumer-listener".to_owned(),
            expires_at: now_plus(300),
            direction: "reverse".to_owned(),
            consumer_endpoints: vec!["192.168.43.10:54443".to_owned()],
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let old_json = pre_4_106_claims_json(&claims);
        let parsed: PeerShareIntroductionClaims =
            serde_json::from_str(&old_json).expect("old claims should parse");
        let server_signature =
            sign_bytes(&server, old_json.as_bytes()).expect("old bytes should sign");
        let introduction = SignedPeerShareIntroduction {
            introduction: parsed,
            server_signature,
        };

        verify_reversed_introduction_for_dialer(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect("pre-4.106 reversed introduction should verify");
    }

    #[test]
    fn new_named_introduction_verifies_for_a_pre_4_106_client() {
        // The other direction: a new server signs claims carrying
        // the 4.106 device names; a pre-4.106 client drops the
        // unknown name fields on parse and verifies over its own
        // thirteen-field re-serialization. The signature must verify
        // over those old bytes, or the fixed client breaks relay for
        // every phone still on a pre-4.106 build.
        let server = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: "provider".to_owned(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:abcd".to_owned(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: Some("Pixel 7a".to_owned()),
            consumer_device_name: Some("Pixel 6a".to_owned()),
        };
        let introduction = sign_introduction(&server, claims.clone());
        let old_bytes = pre_4_106_claims_json(&claims);
        verify_signature(
            &server.public_key_b64,
            old_bytes.as_bytes(),
            &introduction.server_signature,
        )
        .expect("named introduction should verify over the old thirteen-field bytes");
    }

    /// Build a signed reversed introduction: the provider dials the
    /// consumer's listener, so the listener cert is the consumer's.
    fn reversed_introduction(
        server: &DeviceKeypair,
        consumer_key: &str,
        provider_key: &str,
    ) -> SignedPeerShareIntroduction {
        sign_introduction(
            server,
            PeerShareIntroductionClaims {
                consumer_device_public_key: consumer_key.to_owned(),
                provider_device_public_key: provider_key.to_owned(),
                provider_instance_nonce: "nonce-1".to_owned(),
                provider_endpoint: "192.168.1.20:54443".to_owned(),
                listener_transport: "quic".to_owned(),
                listener_cert_fingerprint: "sha256:consumer-listener".to_owned(),
                expires_at: now_plus(300),
                direction: "reverse".to_owned(),
                consumer_endpoints: vec!["192.168.43.10:54443".to_owned()],
                provider_network_asn_org: None,
                provider_network_ptr: None,
                consumer_network_asn_org: None,
                consumer_network_ptr: None,
                provider_device_name: None,
                consumer_device_name: None,
            },
        )
    }

    #[test]
    fn forward_verifiers_reject_reversed_introduction() {
        // Replay guard (4.56): a reversed introduction must never
        // authorize a consumer-initiated leg in either direction.
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let introduction = reversed_introduction(&server, "consumer", &provider.public_key_b64);
        let listener = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64.clone(),
            instance_nonce: "nonce-1".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
        };

        let error = verify_provider_introduction(&server.public_key_b64, &listener, &introduction)
            .expect_err("reversed introduction should fail provider verification");
        assert!(error.to_string().contains("reversed"));
        let error = verify_consumer_introduction(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect_err("reversed introduction should fail consumer verification");
        assert!(error.to_string().contains("reversed"));
    }

    #[test]
    fn reversed_verifiers_accept_matching_reversed_introduction() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let consumer = DeviceKeypair::generate();
        let introduction =
            reversed_introduction(&server, &consumer.public_key_b64, &provider.public_key_b64);

        verify_reversed_introduction_for_dialer(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect("dialer should accept a matching reversed introduction");

        // The consumer-as-listener verifies against its OWN listener
        // identity: its device key is the consumer key, and the
        // listener cert is its own listener's fingerprint.
        let consumer_listener = PeerListenerIdentity {
            provider_device_public_key: consumer.public_key_b64.clone(),
            instance_nonce: "nonce-1".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:consumer-listener".to_owned(),
        };
        verify_reversed_introduction_for_listener(
            &server.public_key_b64,
            &consumer_listener,
            &provider.public_key_b64,
            &introduction,
        )
        .expect("listener should accept a matching reversed introduction");
    }

    #[test]
    fn reversed_verifiers_reject_forward_introduction() {
        // The mirror replay guard: a forward introduction must never
        // authorize a provider-initiated dial-back.
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let introduction = sign_introduction(
            &server,
            PeerShareIntroductionClaims {
                consumer_device_public_key: "consumer".to_owned(),
                provider_device_public_key: provider.public_key_b64.clone(),
                provider_instance_nonce: "nonce-1".to_owned(),
                provider_endpoint: "192.168.1.20:54443".to_owned(),
                listener_transport: "quic".to_owned(),
                listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
                expires_at: now_plus(300),
                direction: "forward".to_owned(),
                consumer_endpoints: Vec::new(),
                provider_network_asn_org: None,
                provider_network_ptr: None,
                consumer_network_asn_org: None,
                consumer_network_ptr: None,
                provider_device_name: None,
                consumer_device_name: None,
            },
        );

        let error = verify_reversed_introduction_for_dialer(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect_err("forward introduction should fail dialer verification");
        assert!(error.to_string().contains("not reversed"));
    }

    #[test]
    fn reversed_listener_verification_rejects_wrong_listener_fingerprint() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let consumer = DeviceKeypair::generate();
        let introduction =
            reversed_introduction(&server, &consumer.public_key_b64, &provider.public_key_b64);
        let wrong_listener = PeerListenerIdentity {
            provider_device_public_key: consumer.public_key_b64.clone(),
            instance_nonce: "nonce-1".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:someone-else".to_owned(),
        };

        let error = verify_reversed_introduction_for_listener(
            &server.public_key_b64,
            &wrong_listener,
            &provider.public_key_b64,
            &introduction,
        )
        .expect_err("wrong listener fingerprint should fail");
        assert!(error.to_string().contains("fingerprint mismatch"));
    }

    #[test]
    fn reversed_dialer_verification_rejects_empty_endpoints() {
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let introduction = sign_introduction(
            &server,
            PeerShareIntroductionClaims {
                consumer_device_public_key: "consumer".to_owned(),
                provider_device_public_key: provider.public_key_b64.clone(),
                provider_instance_nonce: "nonce-1".to_owned(),
                provider_endpoint: "192.168.1.20:54443".to_owned(),
                listener_transport: "quic".to_owned(),
                listener_cert_fingerprint: "sha256:consumer-listener".to_owned(),
                expires_at: now_plus(300),
                direction: "reverse".to_owned(),
                consumer_endpoints: Vec::new(),
                provider_network_asn_org: None,
                provider_network_ptr: None,
                consumer_network_asn_org: None,
                consumer_network_ptr: None,
                provider_device_name: None,
                consumer_device_name: None,
            },
        );

        let error = verify_reversed_introduction_for_dialer(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
        )
        .expect_err("reversed introduction without endpoints should fail");
        assert!(error.to_string().contains("no consumer endpoint"));
    }

    #[tokio::test]
    async fn signed_introduction_establishes_peer_relay_quic_transport() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server_identity = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self-signed cert should build");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fingerprint = cert_proof::compute_fingerprint(&cert_der);

        let server_config = build_peer_server_config(cert_der.clone(), key_der);
        let endpoint = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse().expect("bind address should parse"),
        )
        .expect("peer server endpoint should bind");
        let listen_addr = endpoint.local_addr().expect("local addr should resolve");
        let listener_identity = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64.clone(),
            instance_nonce: "nonce-1".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: fingerprint.clone(),
        };

        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: listener_identity.instance_nonce.clone(),
            provider_endpoint: listen_addr.to_string(),
            listener_transport: listener_identity.listener_transport.clone(),
            listener_cert_fingerprint: listener_identity.listener_cert_fingerprint.clone(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server_identity, claims);

        let provider_key = provider.public_key_b64.clone();
        let server_public_key = server_identity.public_key_b64.clone();
        let provider_endpoint = endpoint.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let provider_task = tokio::spawn(async move {
            let incoming = provider_endpoint
                .accept()
                .await
                .expect("incoming peer relay connection");
            let connection = incoming
                .await
                .expect("peer relay connection should complete");
            let AcceptedPeerRelay { mut transport, .. } =
                accept_peer_relay(&server_public_key, &listener_identity, connection)
                    .await
                    .expect("provider should accept peer relay introduction");
            transport
                .send_text(r#"{"status":"ok"}"#)
                .await
                .expect("provider should send accept response");
            let frame = transport
                .recv()
                .await
                .expect("provider should receive frame");
            assert_eq!(frame.payload, Bytes::from_static(b"hello-peer"));

            transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: frame.header.connection_id,
                        sequence: 0,
                        flags: 0,
                    },
                    payload: Bytes::from_static(b"hello-consumer"),
                })
                .await
                .expect("provider should send reply frame");
            // Do NOT close here: quinn's Connection::close sends
            // CONNECTION_CLOSE immediately and discards stream data
            // the peer has not read yet, so closing right after the
            // reply loses the reply (the consumer sees "closed by
            // peer: 0" — the failure this test showed on Linux,
            // Windows, and macOS CI alike, and on a host with
            // working UDP). Wait for the test to signal shutdown,
            // which it sends after reading the reply, then close.
            let _ = shutdown_rx.await;
            transport
                .close()
                .await
                .expect("provider should gracefully finish relay stream");
        });

        let PeerRelayDial::Accepted(mut consumer) = connect_peer_relay(
            &server_identity.public_key_b64,
            &provider_key,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &[listen_addr],
            &[],
        )
        .await
        .expect("consumer should connect peer relay") else {
            panic!("provider should accept the relay leg");
        };
        consumer
            .send(SessionFrame {
                header: SessionHeader {
                    connection_id: 7,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"hello-peer"),
            })
            .await
            .expect("consumer should send frame");
        let response = timeout(Duration::from_secs(5), consumer.recv())
            .await
            .expect("consumer recv should not time out")
            .expect("consumer should receive reply frame");
        assert_eq!(response.payload, Bytes::from_static(b"hello-consumer"));

        let _ = shutdown_tx.send(());
        provider_task.await.expect("provider task should join");
    }

    #[tokio::test]
    async fn consumer_dial_falls_through_dead_address_to_live_one() {
        // The multi-address consumer path: the provider's first
        // advertised address is dead (port 1, connection refused) and
        // the second is the live listener. The dial must fall through
        // to the live address and the leg must be accepted — a dead
        // address is not a failed peer. (Skipped by the sandbox's UDP
        // block along with the other QUIC relay tests; runs on a host
        // where UDP sockets can send.)
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server_identity = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self-signed cert should build");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fingerprint = cert_proof::compute_fingerprint(&cert_der);

        let server_config = build_peer_server_config(cert_der.clone(), key_der);
        let endpoint = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse().expect("bind address should parse"),
        )
        .expect("peer server endpoint should bind");
        let listen_addr = endpoint.local_addr().expect("local addr should resolve");
        let listener_identity = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64.clone(),
            instance_nonce: "nonce-fallthrough".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: fingerprint.clone(),
        };

        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: listener_identity.instance_nonce.clone(),
            provider_endpoint: listen_addr.to_string(),
            listener_transport: listener_identity.listener_transport.clone(),
            listener_cert_fingerprint: listener_identity.listener_cert_fingerprint.clone(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server_identity, claims);

        let provider_key = provider.public_key_b64.clone();
        let server_public_key = server_identity.public_key_b64.clone();
        let provider_endpoint = endpoint.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let provider_task = tokio::spawn(async move {
            let incoming = provider_endpoint
                .accept()
                .await
                .expect("incoming peer relay connection");
            let connection = incoming
                .await
                .expect("peer relay connection should complete");
            let AcceptedPeerRelay { mut transport, .. } =
                accept_peer_relay(&server_public_key, &listener_identity, connection)
                    .await
                    .expect("provider should accept peer relay introduction");
            transport
                .send_text(r#"{"status":"ok"}"#)
                .await
                .expect("provider should send accept response");
            let _ = shutdown_rx.await;
        });

        // The dead address first: 127.0.0.1:1 refuses the handshake,
        // the live listener second. The dial must reach the live one.
        let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        let endpoints = vec![dead, listen_addr];
        let PeerRelayDial::Accepted(mut consumer) = connect_peer_relay(
            &server_identity.public_key_b64,
            &provider_key,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &endpoints,
            &[],
        )
        .await
        .expect("consumer should connect via the live address") else {
            panic!("provider should accept the relay leg");
        };
        consumer.close().await.expect("consumer should close cleanly");

        let _ = shutdown_tx.send(());
        provider_task.await.expect("provider task should join");
    }

    #[tokio::test]
    async fn reversed_introduction_establishes_consumer_accepted_relay() {
        // The 4.57 consumer accept path: the provider dials the
        // consumer's listener with a reversed introduction, the
        // consumer verifies it as listener (accept_peer_relay_any)
        // and accepts, and both sides exchange SessionFrames over
        // the leg. (Skipped by the sandbox's UDP block along with
        // the other QUIC relay tests; runs on a host where UDP
        // sockets can send.)
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server_identity = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let consumer = DeviceKeypair::generate();
        // The CONSUMER is the listener here: the cert is its
        // listener's, and its device key is the consumer key.
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self-signed cert should build");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fingerprint = cert_proof::compute_fingerprint(&cert_der);

        let server_config = build_peer_server_config(cert_der.clone(), key_der);
        let endpoint = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse().expect("bind address should parse"),
        )
        .expect("peer server endpoint should bind");
        let listen_addr = endpoint.local_addr().expect("local addr should resolve");
        let listener_identity = PeerListenerIdentity {
            provider_device_public_key: consumer.public_key_b64.clone(),
            instance_nonce: "nonce-rev".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: fingerprint.clone(),
        };

        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: consumer.public_key_b64.clone(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: listener_identity.instance_nonce.clone(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: listener_identity.listener_transport.clone(),
            listener_cert_fingerprint: listener_identity.listener_cert_fingerprint.clone(),
            expires_at: now_plus(300),
            direction: "reverse".to_owned(),
            consumer_endpoints: vec![listen_addr.to_string()],
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server_identity, claims);

        let provider_key = provider.public_key_b64.clone();
        let server_public_key = server_identity.public_key_b64.clone();
        let consumer_endpoint = endpoint.clone();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let consumer_task = tokio::spawn(async move {
            let incoming = consumer_endpoint
                .accept()
                .await
                .expect("incoming reversed relay connection");
            let connection = incoming
                .await
                .expect("reversed relay connection should complete");
            let AcceptedPeerRelay {
                mut transport,
                introduction,
            } = accept_peer_relay_any(&server_public_key, &listener_identity, connection)
                .await
                .expect("consumer should accept reversed relay introduction");
            assert!(introduction.introduction.is_reverse());
            transport
                .send_text(r#"{"status":"ok"}"#)
                .await
                .expect("consumer should send accept response");
            let frame = transport
                .recv()
                .await
                .expect("consumer should receive frame");
            assert_eq!(frame.payload, Bytes::from_static(b"hello-consumer"));

            transport
                .send(SessionFrame {
                    header: SessionHeader {
                        connection_id: frame.header.connection_id,
                        sequence: 0,
                        flags: 0,
                    },
                    payload: Bytes::from_static(b"hello-provider"),
                })
                .await
                .expect("consumer should send reply frame");
            // Do NOT close here: see the signed-introduction test
            // above — closing right after the reply discards it
            // before the provider reads it ("closed by peer: 0").
            // The test signals shutdown after reading the reply.
            let _ = shutdown_rx.await;
            transport
                .close()
                .await
                .expect("consumer should gracefully finish relay stream");
        });

        let PeerRelayDial::Accepted(mut provider_transport) = connect_peer_relay_reversed(
            &server_identity.public_key_b64,
            &provider_key,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &[listen_addr],
            &[],
        )
        .await
        .expect("provider should dial back") else {
            panic!("consumer should accept the reversed relay leg");
        };
        provider_transport
            .send(SessionFrame {
                header: SessionHeader {
                    connection_id: 7,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"hello-consumer"),
            })
            .await
            .expect("provider should send frame");
        let response = timeout(Duration::from_secs(5), provider_transport.recv())
            .await
            .expect("provider recv should not time out")
            .expect("provider should receive reply frame");
        assert_eq!(response.payload, Bytes::from_static(b"hello-provider"));

        let _ = shutdown_tx.send(());
        consumer_task.await.expect("consumer task should join");
    }

    #[tokio::test]
    async fn reversed_dial_rejects_forward_introduction_without_dialing() {
        // The dial-back verifier runs before any socket work: a
        // forward introduction can never authorize a dial-back, and
        // no address is dialed for it.
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let claims = PeerShareIntroductionClaims {
            consumer_device_public_key: "consumer".to_owned(),
            provider_device_public_key: provider.public_key_b64.clone(),
            provider_instance_nonce: "nonce-1".to_owned(),
            provider_endpoint: "192.168.1.20:54443".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: "sha256:listener".to_owned(),
            expires_at: now_plus(300),
            direction: "forward".to_owned(),
            consumer_endpoints: Vec::new(),
            provider_network_asn_org: None,
            provider_network_ptr: None,
            consumer_network_asn_org: None,
            consumer_network_ptr: None,
            provider_device_name: None,
            consumer_device_name: None,
        };
        let introduction = sign_introduction(&server, claims);
        let result = connect_peer_relay_reversed(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &[SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)],
            &[],
        )
        .await;
        assert!(result.is_err(), "forward introduction should fail reversed dial");
        let error = match result {
            Ok(_) => panic!("forward introduction should fail reversed dial"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("not reversed"));
    }

    #[tokio::test]
    async fn reversed_dial_never_falls_back_to_provider_endpoint() {
        // The introduction's provider_endpoint names the provider's
        // OWN listener: with no consumer endpoints to dial, the
        // reversed dial must fail rather than dial the provider
        // itself (which would loop back to its own listener).
        let server = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let consumer = DeviceKeypair::generate();
        let introduction =
            reversed_introduction(&server, &consumer.public_key_b64, &provider.public_key_b64);
        let result = connect_peer_relay_reversed(
            &server.public_key_b64,
            &provider.public_key_b64,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &[],
            &[],
        )
        .await;
        assert!(result.is_err(), "reversed dial with no endpoints should fail");
        let error = match result {
            Ok(_) => panic!("reversed dial with no endpoints should fail"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("no consumer endpoint"));
    }

    #[tokio::test]
    async fn relay_peer_frames_forwards_between_peer_and_upstream() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server_identity = DeviceKeypair::generate();
        let provider = DeviceKeypair::generate();
        let cert = generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
            .expect("self-signed cert should build");
        let cert_der = cert.cert.der().to_vec();
        let key_der = cert.key_pair.serialize_der();
        let fingerprint = cert_proof::compute_fingerprint(&cert_der);

        let server_config = build_peer_server_config(cert_der, key_der);
        let endpoint = quinn::Endpoint::server(
            server_config,
            "127.0.0.1:0".parse().expect("bind address should parse"),
        )
        .expect("peer server endpoint should bind");
        let listen_addr = endpoint.local_addr().expect("local addr should resolve");
        let listener_identity = PeerListenerIdentity {
            provider_device_public_key: provider.public_key_b64.clone(),
            instance_nonce: "nonce-2".to_owned(),
            listener_transport: "quic".to_owned(),
            listener_cert_fingerprint: fingerprint.clone(),
        };

        let introduction = sign_introduction(
            &server_identity,
            PeerShareIntroductionClaims {
                consumer_device_public_key: "consumer".to_owned(),
                provider_device_public_key: provider.public_key_b64.clone(),
                provider_instance_nonce: listener_identity.instance_nonce.clone(),
                provider_endpoint: listen_addr.to_string(),
                listener_transport: listener_identity.listener_transport.clone(),
                listener_cert_fingerprint: listener_identity.listener_cert_fingerprint.clone(),
                expires_at: now_plus(300),
                direction: "forward".to_owned(),
                consumer_endpoints: Vec::new(),
                provider_network_asn_org: None,
                provider_network_ptr: None,
                consumer_network_asn_org: None,
                consumer_network_ptr: None,
                provider_device_name: None,
                consumer_device_name: None,
            },
        );

        let (provider_upstream, mut upstream_control) = MockTransport::new(TransportKind::NaiveTcp);
        let provider_key = provider.public_key_b64.clone();
        let server_public_key = server_identity.public_key_b64.clone();
        let provider_endpoint = endpoint.clone();
        let provider_task = tokio::spawn(async move {
            let incoming = provider_endpoint
                .accept()
                .await
                .expect("incoming peer relay connection");
            let connection = incoming
                .await
                .expect("peer relay connection should complete");
            let AcceptedPeerRelay {
                transport: mut peer,
                ..
            } = accept_peer_relay(&server_public_key, &listener_identity, connection)
                .await
                .expect("provider should accept peer relay introduction");
            peer.send_text(r#"{"status":"ok"}"#)
                .await
                .expect("provider should send accept response");
            let mut upstream = provider_upstream;
            let relay_stats = PeerShareRelayStats::default();
            let relay_result = timeout(
                Duration::from_secs(5),
                relay_peer_frames(&mut peer, &mut upstream, &relay_stats, None),
            )
            .await
            .expect("relay loop should stay active during exchange");
            relay_result.expect_err("relay loop should stop once test channels close");
        });

        let PeerRelayDial::Accepted(mut consumer) = connect_peer_relay(
            &server_identity.public_key_b64,
            &provider_key,
            &introduction,
            &CallbackPlatformHooks::default(),
            None,
            &[],
            &[],
        )
        .await
        .expect("consumer should connect peer relay") else {
            panic!("provider should accept the relay leg");
        };
        consumer
            .send(SessionFrame {
                header: SessionHeader {
                    connection_id: 9,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"forward-to-upstream"),
            })
            .await
            .expect("consumer should send frame");

        let forwarded = timeout(Duration::from_secs(5), upstream_control.recv_sent())
            .await
            .expect("upstream recv should not time out")
            .expect("upstream should receive forwarded frame");
        assert_eq!(
            forwarded.payload,
            Bytes::from_static(b"forward-to-upstream")
        );

        upstream_control
            .send_inbound(SessionFrame {
                header: SessionHeader {
                    connection_id: 9,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"return-to-consumer"),
            })
            .expect("upstream should accept injected reply frame");

        let response = timeout(Duration::from_secs(5), consumer.recv())
            .await
            .expect("consumer recv should not time out")
            .expect("consumer should receive relayed reply frame");
        assert_eq!(response.payload, Bytes::from_static(b"return-to-consumer"));

        drop(consumer);
        drop(upstream_control);
        provider_task
            .await
            .expect("provider relay task should join");
    }

    #[tokio::test]
    async fn relay_pump_counts_forwarded_bytes_both_directions() {
        let (mut peer, mut peer_control) = MockTransport::new(TransportKind::Quic);
        let (mut upstream, mut upstream_control) =
            MockTransport::new(TransportKind::NaiveTcp);
        let stats = Arc::new(PeerShareRelayStats::default());
        let pump_stats = Arc::clone(&stats);
        let mut limiter = PeerRelayRateLimiter::unlimited();
        let pump = tokio::spawn(async move {
            relay_peer_frames_rate_limited(&mut peer, &mut upstream, &mut limiter, &pump_stats, None)
                .await
        });

        // Consumer -> server: 19 payload bytes.
        peer_control
            .send_inbound(SessionFrame {
                header: SessionHeader {
                    connection_id: 1,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"forward-to-upstream"),
            })
            .expect("peer should accept injected frame");
        let forwarded = timeout(Duration::from_secs(5), upstream_control.recv_sent())
            .await
            .expect("upstream recv should not time out")
            .expect("upstream should receive forwarded frame");
        assert_eq!(
            forwarded.payload,
            Bytes::from_static(b"forward-to-upstream")
        );

        // Server -> consumer: 18 payload bytes.
        upstream_control
            .send_inbound(SessionFrame {
                header: SessionHeader {
                    connection_id: 1,
                    sequence: 1,
                    flags: 0,
                },
                payload: Bytes::from_static(b"return-to-consumer"),
            })
            .expect("upstream should accept injected reply frame");
        let response = timeout(Duration::from_secs(5), peer_control.recv_sent())
            .await
            .expect("peer recv should not time out")
            .expect("peer should receive relayed reply frame");
        assert_eq!(response.payload, Bytes::from_static(b"return-to-consumer"));

        assert_eq!(stats.relayed_up_bytes.load(Ordering::Relaxed), 19);
        assert_eq!(stats.relayed_down_bytes.load(Ordering::Relaxed), 18);

        // Closing both channels ends the pump; the counters hold their
        // final values afterwards.
        drop(peer_control);
        drop(upstream_control);
        let pump_result = timeout(Duration::from_secs(5), pump)
            .await
            .expect("pump should stop")
            .expect("pump task should join");
        assert!(pump_result.is_err(), "pump should end once channels close");
        assert_eq!(stats.relayed_up_bytes.load(Ordering::Relaxed), 19);
        assert_eq!(stats.relayed_down_bytes.load(Ordering::Relaxed), 18);
    }

    #[tokio::test]
    async fn relay_pump_counts_per_consumer_bytes_and_snapshot() {
        // Two consumers registered; only the first one's leg pumps.
        // The pump must count the same bytes into the aggregate AND
        // into that consumer's entry, leave the other consumer at
        // zero, and the snapshot must list both (sorted) until each
        // leg is released. This is the provider-side visibility data
        // for the Paths card: one row per served peer.
        let stats = Arc::new(PeerShareRelayStats::default());
        // 4.106: consumer-a registers with a charter name, consumer-b
        // without one — the snapshot carries the name for a and an
        // explicit absent value for b.
        let counters_a =
            stats.counters_for_consumer("consumer-a", Some("Pixel 6a".to_owned()));
        let counters_b = stats.counters_for_consumer("consumer-b", None);
        // A second leg for the same consumer shares the entry.
        let counters_a2 = stats.counters_for_consumer("consumer-a", None);
        assert!(Arc::ptr_eq(&counters_a, &counters_a2));

        let (mut peer, mut peer_control) = MockTransport::new(TransportKind::Quic);
        let (mut upstream, mut upstream_control) =
            MockTransport::new(TransportKind::NaiveTcp);
        let pump_stats = Arc::clone(&stats);
        let pump_counters = Arc::clone(&counters_a);
        let mut limiter = PeerRelayRateLimiter::unlimited();
        let pump = tokio::spawn(async move {
            relay_peer_frames_rate_limited(
                &mut peer,
                &mut upstream,
                &mut limiter,
                &pump_stats,
                Some(&pump_counters),
            )
            .await
        });

        peer_control
            .send_inbound(SessionFrame {
                header: SessionHeader {
                    connection_id: 1,
                    sequence: 0,
                    flags: 0,
                },
                payload: Bytes::from_static(b"forward-to-upstream"),
            })
            .expect("peer should accept injected frame");
        let forwarded = timeout(Duration::from_secs(5), upstream_control.recv_sent())
            .await
            .expect("upstream recv should not time out")
            .expect("upstream should receive forwarded frame");
        assert_eq!(
            forwarded.payload,
            Bytes::from_static(b"forward-to-upstream")
        );

        upstream_control
            .send_inbound(SessionFrame {
                header: SessionHeader {
                    connection_id: 1,
                    sequence: 1,
                    flags: 0,
                },
                payload: Bytes::from_static(b"return-to-consumer"),
            })
            .expect("upstream should accept injected reply frame");
        let response = timeout(Duration::from_secs(5), peer_control.recv_sent())
            .await
            .expect("peer recv should not time out")
            .expect("peer should receive relayed reply frame");
        assert_eq!(response.payload, Bytes::from_static(b"return-to-consumer"));

        assert_eq!(stats.relayed_up_bytes.load(Ordering::Relaxed), 19);
        assert_eq!(stats.relayed_down_bytes.load(Ordering::Relaxed), 18);
        assert_eq!(counters_a.up_bytes.load(Ordering::Relaxed), 19);
        assert_eq!(counters_a.down_bytes.load(Ordering::Relaxed), 18);
        assert_eq!(counters_b.up_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(counters_b.down_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            stats.relayed_peers_snapshot(),
            vec![
                (
                    "consumer-a".to_owned(),
                    Some("Pixel 6a".to_owned()),
                    19,
                    18
                ),
                ("consumer-b".to_owned(), None, 0, 0),
            ]
        );

        // Releasing one of consumer-a's two legs keeps the entry
        // (the second leg still holds it); releasing the last leg
        // removes it. Releasing a consumer with no legs is a no-op.
        stats.release_consumer("consumer-a");
        assert_eq!(stats.relayed_peers_snapshot().len(), 2);
        stats.release_consumer("consumer-a");
        assert_eq!(
            stats.relayed_peers_snapshot(),
            vec![("consumer-b".to_owned(), None, 0, 0)]
        );
        stats.release_consumer("consumer-b");
        assert!(stats.relayed_peers_snapshot().is_empty());
        stats.release_consumer("consumer-b");

        drop(peer_control);
        drop(upstream_control);
        let pump_result = timeout(Duration::from_secs(5), pump)
            .await
            .expect("pump should stop")
            .expect("pump task should join");
        assert!(pump_result.is_err(), "pump should end once channels close");
    }

    #[test]
    fn relayed_peer_name_fills_in_late_and_is_never_cleared_by_absent() {
        // 4.106: a consumer whose first leg carried no name gets
        // one when a later leg carries it, and a later nameless leg
        // never clears a name already held.
        let stats = PeerShareRelayStats::default();
        stats.counters_for_consumer("consumer-a", None);
        assert_eq!(
            stats.relayed_peers_snapshot(),
            vec![("consumer-a".to_owned(), None, 0, 0)]
        );
        stats.counters_for_consumer("consumer-a", Some("Pixel 6a".to_owned()));
        assert_eq!(
            stats.relayed_peers_snapshot(),
            vec![("consumer-a".to_owned(), Some("Pixel 6a".to_owned()), 0, 0)]
        );
        stats.counters_for_consumer("consumer-a", None);
        assert_eq!(
            stats.relayed_peers_snapshot(),
            vec![("consumer-a".to_owned(), Some("Pixel 6a".to_owned()), 0, 0)]
        );
    }

    #[test]
    fn relay_task_counters_default_to_zero_and_increment() {
        // The accept loop (peer_runtime) increments these at spawn
        // and at task end; the pump test above never touches them, so
        // this pins the fields' defaults and shape instead of the
        // spawn-site wiring (covered by a live relay session, not a
        // unit test).
        let stats = PeerShareRelayStats::default();
        assert_eq!(stats.relay_tasks_started.load(Ordering::Relaxed), 0);
        assert_eq!(stats.relay_tasks_ended.load(Ordering::Relaxed), 0);
        stats.relay_tasks_started.fetch_add(1, Ordering::Relaxed);
        stats.relay_tasks_ended.fetch_add(1, Ordering::Relaxed);
        assert_eq!(stats.relay_tasks_started.load(Ordering::Relaxed), 1);
        assert_eq!(stats.relay_tasks_ended.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn peer_relay_registration_is_sent_as_control_frame() {
        let introduction = SignedPeerShareIntroduction {
            introduction: PeerShareIntroductionClaims {
                consumer_device_public_key: "consumer".to_owned(),
                provider_device_public_key: "provider".to_owned(),
                provider_instance_nonce: "nonce-1".to_owned(),
                provider_endpoint: "192.168.1.20:54443".to_owned(),
                listener_transport: "quic".to_owned(),
                listener_cert_fingerprint: "sha256:listener-fingerprint".to_owned(),
                expires_at: now_plus(300),
                direction: "forward".to_owned(),
                consumer_endpoints: Vec::new(),
                provider_network_asn_org: None,
                provider_network_ptr: None,
                consumer_network_asn_org: None,
                consumer_network_ptr: None,
                provider_device_name: None,
                consumer_device_name: None,
            },
            server_signature: "sig".to_owned(),
        };
        let (mut upstream, mut control) = MockTransport::new(TransportKind::Quic);

        register_peer_relay_upstream(&mut upstream, introduction.clone())
            .await
            .expect("relay registration should send");

        let frame = control
            .recv_sent()
            .await
            .expect("mock upstream should receive the control frame");
        let registration = PeerRelayRegistration::from_control_frame(&frame)
            .expect("control frame should parse as relay registration");
        assert_eq!(registration.introduction, introduction);
    }

    fn sign_introduction(
        server: &DeviceKeypair,
        claims: PeerShareIntroductionClaims,
    ) -> SignedPeerShareIntroduction {
        let server_signature = sign_bytes(
            server,
            &claims.signing_payload().expect("claims should serialize"),
        )
        .expect("server should sign claims");
        SignedPeerShareIntroduction {
            introduction: claims,
            server_signature,
        }
    }

    fn now_plus(offset_secs: u64) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("current time should be after unix epoch")
            .as_secs()
            .saturating_add(offset_secs)
    }

    fn build_peer_server_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> QuicServerConfig {
        let cert = CertificateDer::from(cert_der);
        let key = PrivateKeyDer::try_from(key_der).expect("valid private key DER");
        let mut tls_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server TLS config should build");
        tls_config.alpn_protocols = vec![b"bonded-peer".to_vec()];

        let mut server_config = QuicServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
                .expect("QUIC crypto config should build"),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(4u32.into());
        server_config.transport_config(Arc::new(transport));
        server_config
    }

    struct MockTransport {
        kind: TransportKind,
        inbound_rx: mpsc::UnboundedReceiver<SessionFrame>,
        outbound_tx: mpsc::UnboundedSender<SessionFrame>,
    }

    struct MockTransportControl {
        inbound_tx: mpsc::UnboundedSender<SessionFrame>,
        outbound_rx: mpsc::UnboundedReceiver<SessionFrame>,
    }

    impl MockTransport {
        fn new(kind: TransportKind) -> (Self, MockTransportControl) {
            let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
            let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
            (
                Self {
                    kind,
                    inbound_rx,
                    outbound_tx,
                },
                MockTransportControl {
                    inbound_tx,
                    outbound_rx,
                },
            )
        }
    }

    impl MockTransportControl {
        async fn recv_sent(&mut self) -> anyhow::Result<SessionFrame> {
            self.outbound_rx
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("mock transport outbound channel closed"))
        }

        fn send_inbound(&self, frame: SessionFrame) -> anyhow::Result<()> {
            self.inbound_tx
                .send(frame)
                .map_err(|_| anyhow::anyhow!("mock transport inbound channel closed"))
        }
    }

    #[async_trait::async_trait]
    impl Transport for MockTransport {
        async fn send(&mut self, frame: SessionFrame) -> anyhow::Result<()> {
            self.outbound_tx
                .send(frame)
                .map_err(|_| anyhow::anyhow!("mock transport outbound channel closed"))
        }

        async fn recv(&mut self) -> anyhow::Result<SessionFrame> {
            self.inbound_rx
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("mock transport inbound channel closed"))
        }

        fn kind(&self) -> TransportKind {
            self.kind
        }
    }

    #[test]
    fn accept_response_parsing_maps_statuses() {
        assert_eq!(
            parse_relay_accept_response(r#"{"status":"ok"}"#).unwrap(),
            RelayAcceptVerdict::Ok
        );
        assert_eq!(
            parse_relay_accept_response(r#"{"status":"no_path"}"#).unwrap(),
            RelayAcceptVerdict::NoPath
        );
        assert_eq!(
            parse_relay_accept_response(r#"{"status":"rejected"}"#).unwrap(),
            RelayAcceptVerdict::Rejected
        );
        assert_eq!(
            parse_relay_accept_response(r#"{"status":"weird"}"#).unwrap(),
            RelayAcceptVerdict::Rejected
        );
        assert!(parse_relay_accept_response("not json").is_err());
    }
}
