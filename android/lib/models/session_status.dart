import 'transport_grade.dart';

/// Parsed view of the native session snapshot map
/// (BondedVpnService.getSessionSnapshot), shared by the main screen and
/// the read-only details page.
//
// NOTE (4.117 slice 7): the slice-2 import cycle is resolved —
// `transport_grade.dart` no longer imports this file (the Dart
// grade tracker that needed `PathStat` is deleted); this file
// imports it only for `TransportGrade`, the snapshot's per-path
// grade.
/// Display form of a path's send share (4.120): "82% sent (10s)"
/// for a measured share, "— sent (10s)" when the session window is
/// idle (null share). The single source both screens use, so the
/// string can never drift between them.
String formatSendShare(int? share) {
  if (share == null) return '— sent (10s)';
  return '$share% sent (10s)';
}

/// Display form of a path's windowed retransmit/loss rate (4.121
/// slice 3): "2.3% lost (10s)" for a measured rate, "— lost (10s)"
/// when the window holds no first transmissions (idle, or a leg
/// that cannot observe retransmits). The rate is a fraction 0–1,
/// rendered with one decimal like [PathStat.lossDisplay]. The
/// single source both screens use, so the string can never drift
/// between them.
String formatLossRate(double? rate) {
  if (rate == null) return '— lost (10s)';
  return '${(rate * 100).toStringAsFixed(1)}% lost (10s)';
}

/// Display form of the aggregate inner-TCP rates (4.132):
/// "1.2% retrans · 3.0% dup-ACK (10s)", each side the worse of
/// the two directions (the direction split lives in the graph
/// legend and the session summary). A side with no measurement
/// either direction reads "—". Rates are fractions 0–1.
String formatInnerTcp(SessionStatus status) {
  String side(double? a, double? b, String label) {
    final rates = [a, b].whereType<double>();
    if (rates.isEmpty) return '— $label';
    final worse = rates.reduce((x, y) => x > y ? x : y);
    return '${(worse * 100).toStringAsFixed(1)}% $label';
  }

  return '${side(status.innerOutRetransRate10s, status.innerInRetransRate10s, 'retrans')}'
      ' · ${side(status.innerOutDupAckRate10s, status.innerInDupAckRate10s, 'dup-ACK')} (10s)';
}

class PathStat {
  /// Supervisor path index; null for peer-relay transports.
  final int? pathIndex;
  final String kind;
  final bool paused;
  final int outboundBytes;
  final int inboundBytes;

  /// Socket bytes for the transport overhead diagnostic (see
  /// `TransportOverheadResult`): bytes actually written to / read from
  /// the transport socket, including framing/encryption, excluding
  /// IP/UDP headers below the socket. Null when the transport cannot
  /// observe them (WebSocketTls today). Null is also possible when the
  /// native snapshot predates the wire counters (old app build).
  final int? wireTxBytes;
  final int? wireRxBytes;
  final int lastRttMs;

  /// QUIC PING frames sent on this path's connection (quinn
  /// `frame_tx.ping`, cumulative): the 25 s keepalive PINGs are the
  /// transport's steady wakeup source. Null when the transport cannot
  /// observe them (WebSocketTls) or the native snapshot predates the
  /// counter; a re-dialed path restarts from zero.
  final int? quicPingFrames;

  /// QUIC packets lost / bytes lost / packets sent on this path's
  /// connection (quinn `path.lost_packets` / `path.lost_bytes` /
  /// `path.sent_packets`, cumulative). Null when the transport cannot
  /// observe loss — only QUIC counts it (a lost QUIC packet is
  /// retransmitted by quinn, so `lost_packets` is effectively the
  /// retransmit count). A re-dialed path restarts from zero.
  final int? quicLostPackets;
  final int? quicLostBytes;
  final int? quicSentPackets;

  /// "IP:port" source address the server sees for this path's
  /// connection, reported in its heartbeat pongs; null until reported
  /// (older servers never report one).
  final String? serverSeenAddress;

  /// Desired local bind address for this path, from the native
  /// snapshot (regression 3): the row's own label key. The UI
  /// joins the row to its network by this address, never by vec
  /// position. Null for peer relays (no path index) and unbound
  /// paths (default-network dials), and for snapshots from builds
  /// that predate the field — the UI falls back to the index join
  /// there.
  final String? bindAddress;

  /// ASN org name the server resolved for this path's public egress
  /// address (4.107), e.g. "GOOGLE - Google LLC"; null when the
  /// server holds no ASN name for the address, or until the first
  /// extended pong arrives (peer-relay legs are seeded from the
  /// introduction's provider name instead).
  final String? networkAsnOrg;

  /// PTR hostname the server resolved for this path's public egress
  /// address (4.107); null when there is none.
  final String? networkPtr;

  /// Provider device key for peer-relay transports; null for direct
  /// transports. Several legs share one peer id when the provider has
  /// several paths.
  final String? peerId;

  /// Friendly device name of the provider for peer-relay transports
  /// (4.106), from the server-signed introduction; null for direct
  /// transports and when the server's charter holds no name.
  final String? deviceName;

  /// Stable per-leg identity for a peer relay (4.114 in Rust,
  /// exported to the snapshot in 4.131); null for direct transports
  /// and snapshots from older builds. A renewed peer leg gets a new
  /// id, so history keyed by it never attributes the old leg's
  /// samples to its replacement (the 4.127 index-shift lesson).
  final int? peerLegId;

  /// This path's grade (4.117 slice 2), computed by the Rust core
  /// from the snapshot stream and carried in the snapshot itself;
  /// null until the path has samples. The single source the UI
  /// reads — no Dart-side grading anymore.
  final TransportGrade? grade;

  /// This path's share of outbound bytes over the rolling 10 s
  /// window (4.120), as an integer percent 0–100. Null while the
  /// session window is idle (no traffic to share) and for snapshots
  /// from builds that predate the field — never a fabricated 0.
  /// The denominator counts each packet once, so a redundant leg
  /// reads ~100 and shares sum to ~100 in non-redundant modes.
  final int? sentShare10s;

  /// TCP retransmitted / data segments sent on this path's
  /// connection (TCP_INFO `tcpi_total_retrans` /
  /// `tcpi_data_segs_out`, cumulative). Null when the transport
  /// has no TCP socket to read (QUIC, WireGuard) or the kernel
  /// does not expose the counters; a re-dialed path restarts from
  /// zero. Null also for snapshots from builds that predate the
  /// field.
  final int? tcpRetransSegments;
  final int? tcpDataSegments;

  /// This path's retransmit/loss rate over the rolling 10 s window
  /// (4.121 slice 3 for TCP, 4.131 for QUIC), as a fraction 0–1 —
  /// NOT an integer percent: the grade/adaptive thresholds live at
  /// 0.1%/2%/5%/10%. QUIC legs feed quinn lost/sent counter deltas
  /// into the same window (rate = lost / (sent - lost), the
  /// first-transmissions equivalent); TCP legs feed retransmitted /
  /// first transmissions. Null while the window holds no first
  /// transmissions for this path (idle, or WireGuard, which cannot
  /// observe loss).
  final double? retransRate10s;

  const PathStat({
    required this.pathIndex,
    required this.kind,
    this.paused = false,
    required this.outboundBytes,
    required this.inboundBytes,
    this.wireTxBytes,
    this.wireRxBytes,
    required this.lastRttMs,
    required this.serverSeenAddress,
    this.bindAddress,
    this.networkAsnOrg,
    this.networkPtr,
    this.peerId,
    this.deviceName,
    this.peerLegId,
    this.quicPingFrames,
    this.quicLostPackets,
    this.quicLostBytes,
    this.quicSentPackets,
    this.grade,
    this.sentShare10s,
    this.tcpRetransSegments,
    this.tcpDataSegments,
    this.retransRate10s,
  });

  factory PathStat.fromMap(Map<dynamic, dynamic> map) {
    return PathStat(
      pathIndex: (map['pathIndex'] as num?)?.toInt(),
      kind: map['kind'] as String? ?? 'Unknown',
      paused: map['paused'] == true,
      outboundBytes: (map['outboundBytes'] as num?)?.toInt() ?? 0,
      inboundBytes: (map['inboundBytes'] as num?)?.toInt() ?? 0,
      wireTxBytes: (map['wireTxBytes'] as num?)?.toInt(),
      wireRxBytes: (map['wireRxBytes'] as num?)?.toInt(),
      lastRttMs: (map['lastRttMs'] as num?)?.toInt() ?? 0,
      quicPingFrames: (map['quicPingFrames'] as num?)?.toInt(),
      quicLostPackets: (map['quicLostPackets'] as num?)?.toInt(),
      quicLostBytes: (map['quicLostBytes'] as num?)?.toInt(),
      quicSentPackets: (map['quicSentPackets'] as num?)?.toInt(),
      serverSeenAddress:
          (map['serverSeenAddress'] as String?)?.trim().isNotEmpty == true
          ? map['serverSeenAddress'] as String
          : null,
      bindAddress: (map['bindAddress'] as String?)?.trim().isNotEmpty == true
          ? map['bindAddress'] as String
          : null,
      networkAsnOrg:
          (map['networkAsnOrg'] as String?)?.trim().isNotEmpty == true
          ? map['networkAsnOrg'] as String
          : null,
      networkPtr: (map['networkPtr'] as String?)?.trim().isNotEmpty == true
          ? map['networkPtr'] as String
          : null,
      peerId: (map['peerId'] as String?)?.trim().isNotEmpty == true
          ? map['peerId'] as String
          : null,
      peerLegId: (map['peerLegId'] as num?)?.toInt(),
      deviceName: (map['deviceName'] as String?)?.trim().isNotEmpty == true
          ? map['deviceName'] as String
          : null,
      grade: TransportGrade.fromMap(map['grade'] as Map<dynamic, dynamic>?),
      sentShare10s: (map['sentShare10s'] as num?)?.toInt(),
      tcpRetransSegments: (map['tcpRetransSegments'] as num?)?.toInt(),
      tcpDataSegments: (map['tcpDataSegments'] as num?)?.toInt(),
      retransRate10s: (map['retransRate10s'] as num?)?.toDouble(),
    );
  }

  /// What a peer-relay row calls this peer (4.106): the friendly
  /// device name when the server knows one, else the short peer id
  /// (`Peer <first 8 chars>` in code) as before. Never a fabricated name.
  String get displayName {
    final name = deviceName;
    if (name != null) return name;
    final id = peerId;
    if (id == null || id.isEmpty) return 'Unknown peer';
    return 'Peer ${id.length > 8 ? id.substring(0, 8) : id}';
  }

  bool get isDirect => pathIndex != null;

  /// Packet-loss rate for this path (lost / sent), or null when the
  /// transport cannot observe loss (non-QUIC) or nothing has been
  /// sent yet.
  double? get lossRate {
    final lost = quicLostPackets;
    final sent = quicSentPackets;
    if (lost == null || sent == null || sent <= 0) return null;
    return lost / sent;
  }

  /// Display form of [lossRate]: "0.5%" with one decimal, or "—"
  /// when no rate exists. Never a fabricated number.
  String get lossDisplay {
    final rate = lossRate;
    if (rate == null) return '—';
    return '${(rate * 100).toStringAsFixed(1)}%';
  }

  /// True for peer-relay transports. Relays are full transports for
  /// spreading and failover; they are only listed separately in the
  /// UI, not ranked below direct paths.
  bool get isPeerRelay => peerId != null;

  /// Stable identity for per-leg history (4.131 loss graph): never
  /// the snapshot vec position, which shifts when a leg is removed
  /// (4.127). Peer legs key by their stable leg id; direct legs by
  /// bind address (unique per path, regression 3), falling back to
  /// the supervisor path index for unbound paths. A leg that
  /// changes key (bind address appears, peer leg renews) starts a
  /// fresh series and the old one gaps out — samples are never
  /// attributed to a different leg.
  String get lossHistoryKey {
    final legId = peerLegId;
    if (legId != null) return 'peer-leg:$legId';
    final peer = peerId;
    if (peer != null) {
      return 'peer:$peer:$kind:${serverSeenAddress ?? ''}';
    }
    final bind = bindAddress;
    if (bind != null) return 'direct:$bind';
    return 'direct-path:${pathIndex ?? '?'}';
  }

  /// Just the IP of [serverSeenAddress] (the public egress address for
  /// this path), without the ephemeral source port.
  String? get publicIp {
    final address = serverSeenAddress;
    if (address == null) return null;
    if (address.startsWith('[')) {
      final close = address.indexOf(']');
      return close > 0 ? address.substring(1, close) : address;
    }
    final split = address.lastIndexOf(':');
    return split > 0 ? address.substring(0, split) : address;
  }

  /// Detail lines naming this path's egress network (4.107), in
  /// display order: the ASN org name first, the PTR hostname second
  /// when it differs from the ASN org and [showPtr] is true (the
  /// PTR is hidden by default — see the showPtrHostname setting),
  /// else the public IP when neither name resolved. Empty when
  /// nothing is known yet.
  List<String> networkNameLines({bool showPtr = false}) {
    final asnOrg = networkAsnOrg;
    final ptr = showPtr ? networkPtr : null;
    if (asnOrg != null) {
      if (ptr != null && ptr != asnOrg) return [asnOrg, ptr];
      return [asnOrg];
    }
    if (ptr != null) return [ptr];
    final ip = publicIp;
    if (ip != null) return ['Public IP $ip'];
    return const [];
  }
}

/// A server-identity verification failure (possible interception),
/// attributed to the connection that presented the bad credentials.
class InterceptionInfo {
  /// Path index of the offending connection; null when the failure came
  /// from the pre-session identity gate (before any path existed).
  final int? pathIndex;
  final String detail;
  final int atMs;

  const InterceptionInfo({
    required this.pathIndex,
    required this.detail,
    required this.atMs,
  });

  factory InterceptionInfo.fromMap(Map<dynamic, dynamic> map) {
    return InterceptionInfo(
      pathIndex: (map['pathIndex'] as num?)?.toInt(),
      detail: map['detail'] as String? ?? '',
      atMs: (map['atMs'] as num?)?.toInt() ?? 0,
    );
  }
}

/// One peer this device is serving as a peer-share provider for
/// (4.91): consumer device key + relayed byte totals (up = consumer
/// -> server, down = server -> consumer). One entry per served peer;
/// a consumer with several provider paths holds one entry with its
/// combined traffic. The provider side of a leg is never a transport,
/// so these peers never appear in [SessionStatus.peerTransports] —
/// this list is how they show on the Paths card.
class RelayedPeer {
  /// Consumer device key (base64).
  final String peerId;

  /// Friendly device name of the consumer (4.106), from the
  /// server's device charter via the introduction; null when the
  /// server holds no name.
  final String? deviceName;
  final int upBytes;
  final int downBytes;

  const RelayedPeer({
    required this.peerId,
    this.deviceName,
    required this.upBytes,
    required this.downBytes,
  });

  factory RelayedPeer.fromMap(Map<dynamic, dynamic> map) {
    return RelayedPeer(
      peerId: map['peerId'] as String? ?? '',
      deviceName: (map['deviceName'] as String?)?.trim().isNotEmpty == true
          ? map['deviceName'] as String
          : null,
      upBytes: (map['upBytes'] as num?)?.toInt() ?? 0,
      downBytes: (map['downBytes'] as num?)?.toInt() ?? 0,
    );
  }

  /// What a Relayed row calls this peer (4.106): the friendly
  /// device name when the server knows one, else the short peer id
  /// (`Peer <first 8 chars>` in code) as before. Never a fabricated name.
  String get displayName {
    final name = deviceName;
    if (name != null) return name;
    return 'Peer ${peerId.length > 8 ? peerId.substring(0, 8) : peerId}';
  }
}

class SessionStatus {
  final String state; // connecting | connected | error | stopped | …
  final String serverAddress;
  final String activeTransport;
  final int transportCount;
  final int peerRelayCount;
  final int outboundBytes;
  final int inboundBytes;

  /// Bytes relayed for others by this session's provider legs:
  /// up = consumer -> server, down = server -> consumer.
  final int relayedUpBytes;
  final int relayedDownBytes;

  /// Peers this device is currently providing for (4.91): one
  /// entry per served consumer. Empty when peer-share never
  /// provided.
  final List<RelayedPeer> relayedPeers;

  /// Session heartbeat PINGs sent by the native worker (all paths,
  /// all ticks). Wakeup accounting for the battery profiler.
  final int heartbeatPingsSent;

  /// Relay pump tasks started / ended (one per accepted leg).
  /// Wakeup accounting for the battery profiler.
  final int relayTasksStarted;
  final int relayTasksEnded;
  final int connectedAtMs;
  final String? lastError;
  final String? peerShareError;
  final int networkPathCount;
  final List<String> networkBindAddresses;
  final List<String> networkPathSummaries;
  final List<PathStat> paths;
  final InterceptionInfo? interception;

  /// Aggregate inner-TCP retransmit / dup-ACK rates over the
  /// rolling 10 s window (4.132), fractions 0–1, per direction.
  /// Outbound retransmits are this device's stack resending;
  /// inbound are the server's. Dup-ACK direction is the ACK's
  /// direction. Null while the window holds no data segments /
  /// pure ACKs that direction, and for snapshots from builds
  /// that predate the fields. Aggregate only — no per-flow data
  /// exists in the snapshot.
  final double? innerOutRetransRate10s;
  final double? innerInRetransRate10s;
  final double? innerOutDupAckRate10s;
  final double? innerInDupAckRate10s;

  const SessionStatus({
    required this.state,
    required this.serverAddress,
    required this.activeTransport,
    required this.transportCount,
    required this.peerRelayCount,
    required this.outboundBytes,
    required this.inboundBytes,
    required this.relayedUpBytes,
    required this.relayedDownBytes,
    required this.relayedPeers,
    required this.heartbeatPingsSent,
    required this.relayTasksStarted,
    required this.relayTasksEnded,
    required this.connectedAtMs,
    required this.lastError,
    required this.peerShareError,
    required this.networkPathCount,
    required this.networkBindAddresses,
    required this.networkPathSummaries,
    required this.paths,
    required this.interception,
    this.innerOutRetransRate10s,
    this.innerInRetransRate10s,
    this.innerOutDupAckRate10s,
    this.innerInDupAckRate10s,
  });

  static const empty = SessionStatus(
    state: '',
    serverAddress: '',
    activeTransport: 'Unknown',
    transportCount: 0,
    peerRelayCount: 0,
    outboundBytes: 0,
    inboundBytes: 0,
    relayedUpBytes: 0,
    relayedDownBytes: 0,
    relayedPeers: [],
    heartbeatPingsSent: 0,
    relayTasksStarted: 0,
    relayTasksEnded: 0,
    connectedAtMs: 0,
    lastError: null,
    peerShareError: null,
    networkPathCount: 0,
    networkBindAddresses: [],
    networkPathSummaries: [],
    paths: [],
    interception: null,
  );

  factory SessionStatus.fromMap(Map<dynamic, dynamic>? map) {
    if (map == null) return empty;
    String? nonEmpty(dynamic value) {
      final text = (value as String?)?.trim();
      return (text == null || text.isEmpty) ? null : text;
    }

    return SessionStatus(
      state: map['state'] as String? ?? '',
      serverAddress: map['serverAddress'] as String? ?? '',
      activeTransport: map['activeTransport'] as String? ?? 'Unknown',
      transportCount: (map['transportCount'] as num?)?.toInt() ?? 0,
      peerRelayCount: (map['peerRelayCount'] as num?)?.toInt() ?? 0,
      outboundBytes: (map['outboundBytes'] as num?)?.toInt() ?? 0,
      inboundBytes: (map['inboundBytes'] as num?)?.toInt() ?? 0,
      relayedUpBytes: (map['relayedUpBytes'] as num?)?.toInt() ?? 0,
      relayedDownBytes: (map['relayedDownBytes'] as num?)?.toInt() ?? 0,
      relayedPeers: (map['relayedPeers'] as List? ?? const [])
          .map((e) => RelayedPeer.fromMap(Map<dynamic, dynamic>.from(e as Map)))
          .where((peer) => peer.peerId.isNotEmpty)
          .toList(),
      heartbeatPingsSent: (map['heartbeatPingsSent'] as num?)?.toInt() ?? 0,
      relayTasksStarted: (map['relayTasksStarted'] as num?)?.toInt() ?? 0,
      relayTasksEnded: (map['relayTasksEnded'] as num?)?.toInt() ?? 0,
      connectedAtMs: (map['connectedAtMs'] as num?)?.toInt() ?? 0,
      lastError: nonEmpty(map['lastError']),
      peerShareError: nonEmpty(map['peerShareError']),
      networkPathCount: (map['networkPathCount'] as num?)?.toInt() ?? 0,
      networkBindAddresses: List<String>.from(
        map['networkBindAddresses'] as List? ?? const [],
      ),
      networkPathSummaries: List<String>.from(
        map['networkPathSummaries'] as List? ?? const [],
      ),
      paths: (map['paths'] as List? ?? const [])
          .map((e) => PathStat.fromMap(Map<dynamic, dynamic>.from(e as Map)))
          .toList(),
      innerOutRetransRate10s: (map['innerOutRetransRate10s'] as num?)
          ?.toDouble(),
      innerInRetransRate10s: (map['innerInRetransRate10s'] as num?)?.toDouble(),
      innerOutDupAckRate10s: (map['innerOutDupAckRate10s'] as num?)?.toDouble(),
      innerInDupAckRate10s: (map['innerInDupAckRate10s'] as num?)?.toDouble(),
      interception: map['interception'] == null
          ? null
          : InterceptionInfo.fromMap(
              Map<dynamic, dynamic>.from(map['interception'] as Map),
            ),
    );
  }

  bool get isConnected => state == 'connected';
  bool get isConnecting => state == 'connecting';
  bool get isError => state == 'error';

  /// Direct paths only; peer relays live in [peerTransports] and get
  /// their own list in the UI.
  List<PathStat> get directPaths => paths.where((p) => p.isDirect).toList();

  /// Peer-relay transports (one per provider path), listed separately
  /// from direct paths in the UI.
  List<PathStat> get peerTransports =>
      paths.where((p) => p.isPeerRelay).toList();

  /// The path carrying the largest share of outbound bytes over
  /// the rolling 10 s window (4.120) — the leg the latency row and
  /// sparkline sample. First in snapshot order wins a tie. Null
  /// when no path has a measured share (idle session, or snapshots
  /// from builds that predate the field).
  PathStat? get topSharePath {
    PathStat? top;
    for (final path in paths) {
      final share = path.sentShare10s;
      if (share == null) continue;
      if (top == null || share > top.sentShare10s!) {
        top = path;
      }
    }
    return top;
  }

  /// Session-wide packet-loss rate: total lost / total sent over
  /// the paths that observe loss, or null when none do or nothing
  /// has been sent yet. QUIC legs contribute lost/sent; TCP legs
  /// (4.121 slice 3) contribute retransmitted segments over first
  /// transmissions (`data - retrans`, because `tcpi_data_segs_out`
  /// includes retransmissions). A path is one transport kind, so
  /// at most one pair is set; when both are, QUIC wins (the same
  /// preference as the core grade tracker — mixing the two would
  /// double-count).
  double? get lossRate {
    var lost = 0;
    var sent = 0;
    var any = false;
    for (final path in paths) {
      final l = path.quicLostPackets;
      final s = path.quicSentPackets;
      if (l != null && s != null) {
        lost += l;
        sent += s;
        any = true;
      } else {
        final retrans = path.tcpRetransSegments;
        final data = path.tcpDataSegments;
        if (retrans != null && data != null) {
          final first = data - retrans;
          if (first > 0) {
            lost += retrans;
            sent += first;
            any = true;
          }
        }
      }
    }
    if (!any || sent <= 0) return null;
    return lost / sent;
  }

  /// Display form of [lossRate], same shape as [PathStat.lossDisplay].
  String get lossDisplay {
    final rate = lossRate;
    if (rate == null) return '—';
    return '${(rate * 100).toStringAsFixed(1)}%';
  }

  /// Human (label, address) for a path's network, keyed by the
  /// row's own bind address — NOT by path index (regression 3).
  /// The platform's summary list is sorted by transport
  /// priority, so `networkPathSummaries[pathIndex]` describes a
  /// different path whenever session-start bind order differs
  /// from priority order (cellular-only start, Wi-Fi added late:
  /// path 1 is Wi-Fi, summaries[0] is Wi-Fi). The bind address
  /// is unique per path, so joining on it cannot cross the
  /// labels. Falls back to the index join when the row has no
  /// bind address (peer relay, unbound path, old snapshot), then
  /// to "Path N".
  (String, String?) describePathFor(PathStat path) {
    final summary =
        summaryForAddress(path.bindAddress) ?? summaryFor(path.pathIndex);
    return _describeSummary(summary, path.pathIndex);
  }

  /// Human (label, address) for a path's network from its summary,
  /// e.g. ("Wi-Fi", "192.168.1.140"). Falls back to "Path N".
  /// Index-keyed: only for callers with no row (interception
  /// warnings carry a bare path index) — every row-backed caller
  /// uses [describePathFor] instead.
  (String, String?) describePath(int? pathIndex) {
    return _describeSummary(summaryFor(pathIndex), pathIndex);
  }

  /// (label, address) parsed from one "kind:address"-style
  /// summary, e.g. ("Wi-Fi", "192.168.1.140"). The address part
  /// may carry the platform's state marks ("(suspended)",
  /// "(unvalidated)") — they are stripped from the displayed
  /// address.
  (String, String?) _describeSummary(String? summary, int? pathIndex) {
    if (summary != null) {
      final split = summary.indexOf(':');
      if (split > 0) {
        final kind = summary.substring(0, split);
        final label = switch (kind.toLowerCase()) {
          'wifi' => 'Wi-Fi',
          'cellular' => 'Cellular',
          'ethernet' => 'Ethernet',
          _ => kind,
        };
        var address = summary.substring(split + 1);
        final mark = address.indexOf('(');
        if (mark >= 0) address = address.substring(0, mark);
        return (label, address.isEmpty ? null : address);
      }
    }
    return ('Path ${pathIndex ?? '?'}', null);
  }

  /// The "wifi:192.168.1.140"-style summary for a path index, if known.
  /// Index-keyed fallback only — see [describePathFor].
  String? summaryFor(int? pathIndex) {
    if (pathIndex == null || pathIndex >= networkPathSummaries.length) {
      return null;
    }
    return networkPathSummaries[pathIndex];
  }

  /// The "wifi:192.168.1.140"-style summary whose address matches
  /// [bindAddress], if any. Address-keyed: the join
  /// [describePathFor] uses, since the summary list's order
  /// (transport priority) is independent of path-index
  /// assignment.
  String? summaryForAddress(String? bindAddress) {
    if (bindAddress == null || bindAddress.isEmpty) return null;
    for (final summary in networkPathSummaries) {
      final split = summary.indexOf(':');
      if (split <= 0) continue;
      var address = summary.substring(split + 1);
      final mark = address.indexOf('(');
      if (mark >= 0) address = address.substring(0, mark);
      if (address == bindAddress) return summary;
    }
    return null;
  }
}
