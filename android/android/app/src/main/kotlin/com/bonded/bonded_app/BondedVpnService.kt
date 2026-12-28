package com.bonded.bonded_app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.annotation.Keep
import androidx.core.app.NotificationCompat
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.ArrayDeque
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.json.JSONArray
import org.json.JSONObject

data class SessionSnapshot(
        val state: String,
        val serverAddress: String,
    val activeTransport: String,
    val transportCount: Int,
    val peerRelayCount: Int,
        val outboundPackets: Long,
        val inboundPackets: Long,
        val outboundBytes: Long,
        val inboundBytes: Long,
        /** Bytes relayed for others, consumer -> server. */
        val relayedUpBytes: Long,
        /** Bytes relayed for others, server -> consumer. */
        val relayedDownBytes: Long,
        /** Peers this device is currently providing for (4.91):
         * one entry per served consumer with its relayed totals.
         * Empty when peer-share never provided. */
        val relayedPeers: List<RelayedPeerStat> = emptyList(),
        /** Session heartbeat PINGs sent by the native worker (all
         * paths, all ticks). Wakeup accounting for the profiler. */
        val heartbeatPingsSent: Long = 0,
        /** Path-supervisor re-dial attempts (one per due path per
         * supervisor wakeup). Wakeup accounting for the profiler. */
        val supervisorRedialAttempts: Long = 0,
        /** Relay pump tasks started / ended (one per accepted leg).
         * Wakeup accounting for the profiler. */
        val relayTasksStarted: Long = 0,
        val relayTasksEnded: Long = 0,
        val connectedAtMs: Long,
        val lastError: String?,
        val peerShareError: String? = null,
        val paths: List<SessionPathStat> = emptyList(),
        val interception: InterceptionWarning? = null,
)

/** A server-identity failure (possible interception) from the native
 * snapshot, attributed to the connection that presented bad credentials. */
data class InterceptionWarning(
        /** Path index of the offending connection; null when the failure
         * came from the pre-session identity gate. */
        val pathIndex: Int?,
        val detail: String,
        val atMs: Long,
)

/** One peer this device is serving as a peer-share provider for
 * (4.91): consumer device key + relayed byte totals (up = consumer
 * -> server, down = server -> consumer). One entry per served peer;
 * a consumer with several provider paths holds one entry with its
 * combined traffic. */
data class RelayedPeerStat(
        /** Consumer device key (base64). */
        val peerId: String,
        /** Friendly device name of the consumer (4.106), from the
         * server's device charter via the introduction; null when
         * the server holds no name — the UI falls back to the
         * short peer id. */
        val deviceName: String? = null,
        val upBytes: Long,
        val downBytes: Long,
)

/** Per-path grade from the Rust core (4.117 slice 2), as emitted by
 * `grade_json()` in bonded-ffi: the 0–100 total, the letter, the
 * optional sub-scores (null when the component has no data yet —
 * never a fabricated 0), and the measurements behind them, so the
 * UI's grade detail view stays explainable. Mirrors the producer
 * field-for-field; [TransportGrade.fromMap] in Dart reads exactly
 * these keys. Null as a whole when the path has no samples yet. */
data class SessionPathGrade(
        /** Rounded 0–100 total over the components that have data,
         * or 99 when the total is the 4.86 exploration prior. */
        val total: Int,
        /** A, B, C, D, or F. */
        val letter: String,
        /** Sub-scores 0–100, null when the component has no data yet. */
        val latencyScore: Double? = null,
        val stabilityScore: Double? = null,
        val lossScore: Double? = null,
        val bandwidthScore: Double? = null,
        /** True when the total is the 99 exploration prior (4.86),
         * not a measured grade. */
        val isPrior: Boolean = false,
        /** Sampled time the grade covers for this path, in ms, and
         * how many snapshot intervals contributed. */
        val sampledMs: Long = 0,
        val sampleCount: Long = 0,
        /** Median-RTT histogram bucket, null before any RTT sample. */
        val rttBucket: Int? = null,
        /** Measurements behind the sub-scores, for the detail view. */
        val flapEvents: Long = 0,
        val lostPackets: Long = 0,
        val sentPackets: Long = 0,
        val activeWindows: Long = 0,
        val saturatedWindows: Long = 0,
)

/** Per-path stats from the native snapshot (transport-vec order). */
data class SessionPathStat(
        /** Supervisor path index; null for peer-relay transports. */
        val pathIndex: Int?,
        val kind: String,
        /** Which leg the scheduler currently prefers. Retained for
         * [BatteryProfiler.activeNetworkKind]; no longer displayed
         * (4.120 replaces the "active" tag with the per-path send
         * share — see [sentShare10s]). */
        val active: Boolean,
        /** Debug-paused via long-press: still connected, but outbound
         * assignment treats the path as last resort. */
        val paused: Boolean = false,
        val outboundBytes: Long,
        val inboundBytes: Long,
        /** Socket-level bytes for this path (wire counters from the
         * transport, incl. QUIC/TLS framing overhead). Null when the
         * transport cannot observe them. Read by the 4.41 overhead
         * diagnostic's wire rows. */
        val wireTxBytes: Long? = null,
        val wireRxBytes: Long? = null,
        val lastRttMs: Long,
        /** "IP:port" source address the server sees for this path, or null. */
        val serverSeenAddress: String?,
        /** Desired local bind address for this path (regression 3):
         * the row's own label key, from the native snapshot. The
         * Dart side joins the row to its network by this address,
         * never by vec position — the platform's summary list is
         * sorted by transport priority, so a late-added path's
         * summary sits at a different position than its path
         * index. Null for peer relays and unbound paths. */
        val bindAddress: String? = null,
        /** ASN org name the server resolved for this path's public
         * egress address (4.107), e.g. "GOOGLE - Google LLC", or
         * null when the server holds no name for the address. */
        val networkAsnOrg: String? = null,
        /** PTR hostname the server resolved for this path's public
         * egress address (4.107), or null when there is none. */
        val networkPtr: String? = null,
        /** Provider device key for peer-relay transports; null for direct transports. */
        val peerId: String? = null,
        /** Friendly device name of the provider for peer-relay
         * transports (4.106), from the server-signed introduction;
         * null for direct transports and when the server's charter
         * holds no name — the UI falls back to the short peer id. */
        val deviceName: String? = null,
        /** Stable per-leg identity for a peer relay (4.114 in Rust,
         * exported in 4.131); null for direct transports. The Dart
         * loss-history graph keys peer series by it, so a renewed
         * leg never inherits its predecessor's samples. */
        val peerLegId: Long? = null,
        /** QUIC PING frames sent on this path's connection (quinn
         * frame_tx.ping, cumulative). Null when the transport cannot
         * observe them (WebSocketTls); a re-dialed path restarts
         * from zero. Wakeup accounting for the profiler. */
        val quicPingFrames: Long? = null,
        /** QUIC packets lost / bytes lost / packets sent on this
         * path's connection (quinn `path.lost_packets` /
         * `path.lost_bytes` / `path.sent_packets`, cumulative). Null
         * when the transport cannot observe loss — only QUIC counts
         * it (a lost QUIC packet is retransmitted by quinn, so
         * `lost_packets` is effectively the retransmit count). Loss
         * rate = lost / sent; no rate while sent is zero. A
         * re-dialed path restarts from zero. */
        val quicLostPackets: Long? = null,
        val quicLostBytes: Long? = null,
        val quicSentPackets: Long? = null,
        /** The core-computed grade for this path (4.117 slice 2).
         * Null when the path has no samples yet — the UI shows no
         * grade chip for an ungraded path. */
        val grade: SessionPathGrade? = null,
        /** This path's share of outbound bytes over the rolling
         * 10 s window (4.120), as an integer percent 0–100. Null
         * while the session window is idle (no traffic to share),
         * never a fabricated 0. The denominator counts each packet
         * once, so a redundant leg reads ~100 and shares sum to
         * ~100 in non-redundant modes. */
        val sentShare10s: Int? = null,
        /** TCP retransmitted / data segments sent on this path's
         * connection (TCP_INFO `tcpi_total_retrans` /
         * `tcpi_data_segs_out`, cumulative). Null when the
         * transport has no TCP socket to read (QUIC, WireGuard)
         * or the kernel does not expose the counters; a re-dialed
         * path restarts from zero. */
        val tcpRetransSegments: Long? = null,
        val tcpDataSegments: Long? = null,
        /** This path's retransmit/loss rate over the rolling 10 s
         * window (4.121 slice 3 for TCP, 4.131 for QUIC), as a
         * fraction 0–1 — NOT an integer percent: the
         * grade/adaptive thresholds live at 0.1%/2%/5%/10%, so an
         * int percent cannot show them. Null while the window
         * holds no first transmissions for this path (idle, or
         * WireGuard, which cannot observe loss). */
        val retransRate10s: Double? = null,
)

/** Parse one path's grade object (4.117 slice 2). Null when the
 * object is absent — the path has no samples yet. Null JSON
 * sub-scores stay null, never a fabricated 0. Top-level alongside
 * [parseSessionPaths] so the parse is unit-testable. */
internal fun parseSessionPathGrade(obj: JSONObject?): SessionPathGrade? {
    if (obj == null) return null
    return SessionPathGrade(
            total = obj.optInt("total", 0),
            letter = obj.optString("letter").takeIf { it.isNotEmpty() } ?: "F",
            latencyScore =
                    if (obj.isNull("latencyScore")) null else obj.optDouble("latencyScore"),
            stabilityScore =
                    if (obj.isNull("stabilityScore")) null else obj.optDouble("stabilityScore"),
            lossScore = if (obj.isNull("lossScore")) null else obj.optDouble("lossScore"),
            bandwidthScore =
                    if (obj.isNull("bandwidthScore")) null else obj.optDouble("bandwidthScore"),
            isPrior = obj.optBoolean("isPrior", false),
            sampledMs = obj.optLong("sampledMs", 0),
            sampleCount = obj.optLong("sampleCount", 0),
            rttBucket = if (obj.isNull("rttBucket")) null else obj.optInt("rttBucket"),
            flapEvents = obj.optLong("flapEvents", 0),
            lostPackets = obj.optLong("lostPackets", 0),
            sentPackets = obj.optLong("sentPackets", 0),
            activeWindows = obj.optLong("activeWindows", 0),
            saturatedWindows = obj.optLong("saturatedWindows", 0),
    )
}

/** Parse the native snapshot's per-path stats (transport-vec order).
 * Top-level (not a [BondedVpnService] member) so the parse is
 * unit-testable (plan 4.48): the service class cannot be instantiated
 * in a local unit test, and this function only touches org.json.
 * Null JSON values become null fields; missing keys default the
 * same way (see [SessionPathStat]). */
internal fun parseSessionPaths(array: JSONArray?): List<SessionPathStat> {
    if (array == null) return emptyList()
    val paths = ArrayList<SessionPathStat>(array.length())
    for (i in 0 until array.length()) {
        val item = array.optJSONObject(i) ?: continue
        paths.add(
                SessionPathStat(
                        pathIndex =
                                if (item.isNull("pathIndex")) null
                                else item.optInt("pathIndex", -1).takeIf { it >= 0 },
                        kind = item.optString("kind", "Unknown"),
                        active = item.optBoolean("active", false),
                        paused = item.optBoolean("paused", false),
                        outboundBytes = item.optLong("outboundBytes", 0),
                        inboundBytes = item.optLong("inboundBytes", 0),
                        wireTxBytes =
                                if (item.isNull("wireTxBytes")) null
                                else item.optLong("wireTxBytes", 0),
                        wireRxBytes =
                                if (item.isNull("wireRxBytes")) null
                                else item.optLong("wireRxBytes", 0),
                        lastRttMs = item.optLong("lastRttMs", 0),
                        serverSeenAddress =
                                if (item.isNull("serverSeenAddress")) null
                                else item.optString("serverSeenAddress").takeIf { it.isNotEmpty() },
                        bindAddress =
                                if (item.isNull("bindAddress")) null
                                else item.optString("bindAddress").takeIf { it.isNotEmpty() },
                        networkAsnOrg =
                                if (item.isNull("networkAsnOrg")) null
                                else item.optString("networkAsnOrg").takeIf { it.isNotEmpty() },
                        networkPtr =
                                if (item.isNull("networkPtr")) null
                                else item.optString("networkPtr").takeIf { it.isNotEmpty() },
                        peerId =
                                if (item.isNull("peerId")) null
                                else item.optString("peerId").takeIf { it.isNotEmpty() },
                        // 4.117: the native snapshot keys the provider name
                        // "peerDeviceName" on paths (relayedPeers use
                        // "deviceName"); reading "deviceName" here always
                        // parsed null, so every peer leg rendered as
                        // "Peer <id> · leg N". The model field and the
                        // Dart-side key stay "deviceName".
                        deviceName =
                                if (item.isNull("peerDeviceName")) null
                                else item.optString("peerDeviceName").takeIf { it.isNotEmpty() },
                        peerLegId =
                                if (item.isNull("peerLegId")) null
                                else item.optLong("peerLegId", 0),
                        quicPingFrames =
                                if (item.isNull("quicPingFrames")) null
                                else item.optLong("quicPingFrames", 0),
                        quicLostPackets =
                                if (item.isNull("quicLostPackets")) null
                                else item.optLong("quicLostPackets", 0),
                        quicLostBytes =
                                if (item.isNull("quicLostBytes")) null
                                else item.optLong("quicLostBytes", 0),
                        quicSentPackets =
                                if (item.isNull("quicSentPackets")) null
                                else item.optLong("quicSentPackets", 0),
                        grade = parseSessionPathGrade(item.optJSONObject("grade")),
                        sentShare10s =
                                if (item.isNull("sentShare10s")) null
                                else item.optInt("sentShare10s", 0),
                        tcpRetransSegments =
                                if (item.isNull("tcpRetransSegments")) null
                                else item.optLong("tcpRetransSegments", 0),
                        tcpDataSegments =
                                if (item.isNull("tcpDataSegments")) null
                                else item.optLong("tcpDataSegments", 0),
                        retransRate10s =
                                if (item.isNull("retransRate10s")) null
                                else item.optDouble("retransRate10s", 0.0),
                )
        )
    }
    return paths
}

/** Parse the native snapshot's per-served-peer stats (4.91).
 * Top-level alongside [parseSessionPaths] so the parse is
 * unit-testable. Entries without a peer id are skipped; missing
 * keys default to zero. */
internal fun parseRelayedPeers(array: JSONArray?): List<RelayedPeerStat> {
    if (array == null) return emptyList()
    val peers = ArrayList<RelayedPeerStat>(array.length())
    for (i in 0 until array.length()) {
        val item = array.optJSONObject(i) ?: continue
        val peerId = item.optString("peerId").takeIf { it.isNotEmpty() } ?: continue
        peers.add(
                RelayedPeerStat(
                        peerId = peerId,
                        deviceName =
                                if (item.isNull("deviceName")) null
                                else item.optString("deviceName").takeIf { it.isNotEmpty() },
                        upBytes = item.optLong("upBytes", 0),
                        downBytes = item.optLong("downBytes", 0),
                )
        )
    }
    return peers
}

/** Serialize one path's grade for the Dart side
 * ([BondedVpnService.getSessionSnapshot]). Emits exactly the keys
 * [TransportGrade.fromMap] reads, so the grade survives the Kotlin
 * hop; null when the path is ungraded. Top-level alongside
 * [sessionPathStatToMap] so the forward is unit-testable. */
internal fun sessionPathGradeToMap(grade: SessionPathGrade): Map<String, Any?> =
        mapOf(
                "total" to grade.total,
                "letter" to grade.letter,
                "latencyScore" to grade.latencyScore,
                "stabilityScore" to grade.stabilityScore,
                "lossScore" to grade.lossScore,
                "bandwidthScore" to grade.bandwidthScore,
                "isPrior" to grade.isPrior,
                "sampledMs" to grade.sampledMs,
                "sampleCount" to grade.sampleCount,
                "rttBucket" to grade.rttBucket,
                "flapEvents" to grade.flapEvents,
                "lostPackets" to grade.lostPackets,
                "sentPackets" to grade.sentPackets,
                "activeWindows" to grade.activeWindows,
                "saturatedWindows" to grade.saturatedWindows,
        )

/** Serialize one per-path stat for the Dart side
 * ([BondedVpnService.getSessionSnapshot]). Top-level alongside
 * [parseSessionPaths] so the forward is unit-testable. */
internal fun sessionPathStatToMap(path: SessionPathStat): Map<String, Any?> =
        mapOf(
                "pathIndex" to path.pathIndex,
                "kind" to path.kind,
                "active" to path.active,
                "paused" to path.paused,
                "outboundBytes" to path.outboundBytes,
                "inboundBytes" to path.inboundBytes,
                "wireTxBytes" to path.wireTxBytes,
                "wireRxBytes" to path.wireRxBytes,
                "lastRttMs" to path.lastRttMs,
                "serverSeenAddress" to path.serverSeenAddress,
                "bindAddress" to path.bindAddress,
                "networkAsnOrg" to path.networkAsnOrg,
                "networkPtr" to path.networkPtr,
                "peerId" to path.peerId,
                "deviceName" to path.deviceName,
                "peerLegId" to path.peerLegId,
                "quicPingFrames" to path.quicPingFrames,
                "quicLostPackets" to path.quicLostPackets,
                "quicLostBytes" to path.quicLostBytes,
                "quicSentPackets" to path.quicSentPackets,
                "grade" to path.grade?.let(::sessionPathGradeToMap),
                "sentShare10s" to path.sentShare10s,
                "tcpRetransSegments" to path.tcpRetransSegments,
                "tcpDataSegments" to path.tcpDataSegments,
                "retransRate10s" to path.retransRate10s,
        )

/** Serialize one per-served-peer stat for the Dart side (4.91).
 * Top-level alongside [sessionPathStatToMap] so the forward is
 * unit-testable. */
internal fun relayedPeerStatToMap(peer: RelayedPeerStat): Map<String, Any?> =
        mapOf(
                "peerId" to peer.peerId,
                "deviceName" to peer.deviceName,
                "upBytes" to peer.upBytes,
                "downBytes" to peer.downBytes,
        )

class BondedVpnService : VpnService() {
    @Volatile private var vpnInterface: ParcelFileDescriptor? = null
    @Volatile private var packetIoThread: Thread? = null
    @Volatile private var inboundDrainThread: Thread? = null
    private var sessionMonitorThread: Thread? = null
    private var networkPathManager: AndroidNetworkPathManager? = null

    /** Captive-portal auto-accept (plan 4.128 slice 1): single
     * executor for attempts/retries/notification cancels, per-network
     * attempt budget, in-flight/scheduled dedupe keys. Created
     * lazily on first captive event; torn down on shutdown. */
    private var captiveExecutor: ScheduledExecutorService? = null
    private val captiveBudget = CaptiveAttemptBudget()
    private val captiveInFlight = mutableSetOf<String>()
    private val captiveRetryScheduled = mutableSetOf<String>()
    private var captiveNotificationCancel: ScheduledFuture<*>? = null

    /** TUN re-establish on local-subnet change (plan 4.135):
     * decider + single-thread scheduler for debounced route
     * checks. [tunSwapLock] serializes interface swaps against
     * shutdown; [tunGeneration] retires packet-IO threads bound
     * to a superseded interface (they drain, then close it). */
    private val tunReestablishDecider = TunReestablishDecider()
    private val tunSwapLock = Any()
    @Volatile private var tunGeneration = 0L
    private var tunRouteExecutor: ScheduledExecutorService? = null
    private var tunRouteCheckFuture: ScheduledFuture<*>? = null
    @Volatile private var inboundDrainGeneration = -1L
    @Volatile private var outboundGeneration = -1L
    @Volatile private var lastTunRouteMonitorCheckMs = 0L
    private var multicastLock: WifiManager.MulticastLock? = null
    private var peerDiscoveryWindow: PeerDiscoveryWindowScheduler? = null
    private var activeDeviceId: String? = null

    /** Battery profiler (plan 4.46): samples on the session
     * monitor's existing tick. Created in onCreate so the history
     * survives session restarts within one service lifetime. */
    private var batteryProfiler: BatteryProfiler? = null

    /** Whether peer sharing is enabled for the current session's
     * server record — the profiler's peer-sharing tag. Set at
     * session start; false when no session is running. */
    private var peerShareEnabledForSession: Boolean = false

    @Volatile private var packetIoRunning = false

    @Volatile private var nativeTunFdWriteAvailable = false

    @Volatile private var nativeProcessingAvailable = nativeLoaded

    @Volatile private var nativeAvailabilityReported = false

    @Volatile private var sessionMonitorRunning = false

    @Volatile private var sessionStartupInProgress = false

    @Volatile private var networkRebindInProgress = false

    @Volatile private var sessionRecoveryInProgress = false

    @Volatile private var lastRecoveryAttemptMs = 0L

    private val pendingOutboundLock = Any()
    private val pendingOutboundPackets = ArrayDeque<ByteArray>()

    // Serializes network path-set updates: the flag check + pending
    // set (callback side) and the pending take (startup side) share
    // this lock so a change arriving during session startup is never
    // lost between the flag clear and the drain.
    private val pathUpdateLock = Any()
    @Volatile private var pendingPathUpdate: List<String>? = null

    private var lastEmittedSessionState: String? = null
    private var lastNetworkBindingSignature: String = ""
    // Server address with hostname pre-resolved to IP before VPN captures DNS traffic.
    // Cached across recovery attempts so native code never needs in-tunnel DNS resolution.
    // @Volatile: read on the recovery thread and the session-monitor thread, written on
    // the start thread and the DNS-refresh thread (4.116).
    @Volatile private var cachedServerAddress: String? = null

    // DNS refresh outside a dead tunnel (4.116): the resolved dial
    // target the live session was started with. The monitor thread
    // compares it against fresh lookups; a refresh rewrites it
    // (and the cached + persisted copies) so the next re-dial and
    // the next session (re)start both target the new IP.
    private var lastResolvedServerAddr: String? = null
    private val dnsRefreshDecider = DnsRefreshDecider()
    @Volatile private var dnsRefreshInFlight = false

    // DNS refresh outside a dead tunnel (4.116): whether this
    // service lifetime has EVER had a connected session. Latched
    // from any snapshot reporting connected, cleared only on full
    // shutdown. It must be sticky, not the snapshot's
    // `connectedAtMs`: the error/recovery path restarts the native
    // session every ~66 s while the tunnel is dead, and every
    // restart zeroes the snapshot's connectedAtMs — gating the
    // refresh on the instantaneous value blocks it forever in
    // exactly the case it exists for (found live on the 6a,
    // 2026-11-27).
    private var hasEverConnected = false

    @Volatile private var shutdownInProgress = false

    // Display interactivity for native idle pacing (4.58): the
    // peer-share browse/advertise loops slow down while the session
    // is idle with the screen off. ACTION_SCREEN_ON/OFF are not
    // delivered to manifest receivers, so this is registered on the
    // running service; the current state is pushed at every session
    // start from PowerManager. A missed push only costs pacing
    // precision, never connectivity.
    private val displayReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_ON -> pushDisplayInteractive(true)
                Intent.ACTION_SCREEN_OFF -> pushDisplayInteractive(false)
            }
        }
    }

    private fun pushDisplayInteractive(interactive: Boolean) {
        try {
            nativeSetDisplayInteractive(interactive)
        } catch (_: UnsatisfiedLinkError) {
        }
    }

    // Device idle mode (Doze) for native idle behavior (4.77):
    // the worker forces the heartbeat idle cadence, defers
    // diagnostics uploads, and pauses peer-share advertising and
    // relay attempts while dozing. ACTION_DEVICE_IDLE_MODE_CHANGED
    // fires on Doze entry/exit; the current state is pushed at
    // every session start from PowerManager, like the display
    // state above. A missed push only costs idle precision, never
    // connectivity.
    private val dozeReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED) {
                val powerManager =
                        context?.getSystemService(Context.POWER_SERVICE) as? PowerManager
                pushDeviceIdleMode(powerManager?.isDeviceIdleMode ?: false)
            }
        }
    }

    private fun pushDeviceIdleMode(idle: Boolean) {
        try {
            nativeSetDeviceIdleMode(idle)
        } catch (_: UnsatisfiedLinkError) {
        }
    }

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
        if (batteryProfiler == null) {
            batteryProfiler = BatteryProfiler(applicationContext)
        }
        val displayFilter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
        }
        // API 33+ requires the export flag on a dynamic receiver;
        // the screen broadcasts are system-only, so not-exported.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(displayReceiver, displayFilter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(displayReceiver, displayFilter)
        }
        // Doze changes are system-only too, so not-exported.
        val dozeFilter = IntentFilter().apply {
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(dozeReceiver, dozeFilter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(dozeReceiver, dozeFilter)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            android.util.Log.i("BondedVPN", "Received ACTION_STOP; shutting down VPN now")
            shutdownVpnNow()
            stopSelf()
            return START_NOT_STICKY
        }

        val runInBackground = intent?.getBooleanExtra(EXTRA_RUN_IN_BACKGROUND, false) == true
        activeDeviceId = intent?.getStringExtra(EXTRA_DEVICE_ID)

        if (activeDeviceId.isNullOrBlank()) {
            emitEvent("error", "Missing paired device ID for VPN startup")
            stopSelf()
            return START_NOT_STICKY
        }

        val pairedServer = PairedServerStore.findById(this, activeDeviceId!!)
        if (pairedServer == null) {
            emitEvent("error", "No paired server found for device $activeDeviceId")
            stopSelf()
            return START_NOT_STICKY
        }

        backgroundRunning = runInBackground
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            ensureNotificationChannel()
            val notification = buildForegroundNotification()
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    startForeground(
                            NOTIFICATION_ID,
                            notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }
            } catch (e: Exception) {
                android.util.Log.e("BondedVPN", "startForeground failed: ${e.message}", e)
                emitEvent("error", "Foreground startup warning: ${e.message}")
            }
        }

        // Pre-resolve the server hostname to an IP address while DNS is still unaffected
        // by the VPN. Once VPN is active, all DNS queries route through the TUN interface
        // which creates a bootstrapping deadlock (VPN not connected → can't forward DNS →
        // can't connect to VPN server). Caching the resolved IP here breaks that cycle.
        cachedServerAddress = resolveServerAddressEarly(pairedServer.publicAddress)
        android.util.Log.i("BondedVPN", "Cached server address: $cachedServerAddress")
        // Persist only genuine resolutions (an IP-literal result), never the
        // hostname fallback, so TUN-up restarts can fall back to a dialable
        // address via the record (see startNativeSession's precedence).
        val freshResolution = cachedServerAddress
        if (!freshResolution.isNullOrBlank() && freshResolution != pairedServer.publicAddress) {
            PairedServerStore.updateLastResolvedAddress(this, pairedServer.id, freshResolution)
        }

        sessionStartupInProgress = true
        val pathManager = ensureNetworkPathManager()
        val networkPathCount = pathManager.start()
        val bindAddresses = pathManager.activeBindAddresses()
        setActiveNetworkBindings(bindAddresses, pathManager.activePathSummaries())
        // Battery: the multicast lock keeps the Wi-Fi driver awake for
        // every multicast frame on the LAN, not just Bonded's. Hold it
        // only when peer sharing is actually enabled for this server —
        // peer discovery is the only thing that needs it, and the peer
        // runtime only starts when the flag is on. With peer sharing
        // off, no lock is held for the whole session. When on, the lock
        // follows the windowed schedule (10s per UTC minute + bursts +
        // sweeps) instead of being held continuously.
        if (pairedServer.peerShareEnabled) {
            startPeerDiscoveryWindow()
        }
        peerShareEnabledForSession = pairedServer.peerShareEnabled

        if (vpnInterface == null) {
            try {
                val routeState = currentLocalRouteState()
                android.util.Log.d(
                        "BondedVPN",
                        "Establishing VPN interface: address=10.8.0.2/32 + fd00:10:8::2/128, mtu=1420, allowLocalTraffic=${routeState.allowLocalTraffic}, excludedV4=${routeState.subnets.ipv4.size}, excludedV6=${routeState.subnets.ipv6.size}"
                )
                vpnInterface = buildVpnBuilder(routeState).establish()
                if (vpnInterface == null) {
                    throw IllegalStateException(
                            "VpnService.Builder.establish() returned null (VPN permission missing or revoked)",
                    )
                }
                tunReestablishDecider.onEstablished(routeState)
                android.util.Log.d("BondedVPN", "VPN interface established successfully")
                // Mark service running as soon as TUN exists so status checks reflect
                // VPN establishment even if later session/foreground steps degrade.
                running = vpnInterface != null
            } catch (e: Exception) {
                android.util.Log.e("BondedVPN", "Failed to establish VPN: ${e.message}", e)
                emitEvent("error", "Failed to establish VPN: ${e.message}")
                stopSelf()
                return START_NOT_STICKY
            }
        }

        if (!startNativeSession(pairedServer, networkPathCount, bindAddresses)) {
            sessionStartupInProgress = false
            emitEvent("error", "Failed to start native VPN session")
            stopSelf()
            return START_NOT_STICKY
        }
        sessionStartupInProgress = false
        drainPendingPathUpdate()

        running = running || (vpnInterface != null)
        startPacketIoLoopIfNeeded()
        startSessionMonitorIfNeeded()
        // A path may already be captive (the flip fired before the
        // session was up and was gated out): re-scan now that the
        // session wants its paths (4.128).
        rescanCaptivePortals()
        emitEvent(
                "started",
                if (backgroundRunning) {
                    "VPN started in background"
                } else {
                    "VPN started"
                },
        )
        // Update-restart restore (4.130): the receiver's attempt note
        // lands in the diagnostics ring now that the native session
        // (and its log ring) exists.
        intent?.getStringExtra(EXTRA_RESTORE_NOTE)?.let { note ->
            diagLogInfo("$note; session started")
        }
        // Local-traffic state in the diagnostics ring (4.135):
        // whether the bypass is on and how much it excludes was
        // invisible in field logs during the 2026-12-27 episode.
        tunReestablishDecider.establishedState()?.let { state ->
            diagLogInfo(
                    "local-traffic: session started allowLocal=${state.allowLocalTraffic} " +
                            "excludedV4=${state.subnets.ipv4.size} " +
                            "excludedV6=${state.subnets.ipv6.size}"
            )
        }
        // Networks may have changed during startup; the debounced
        // check re-establishes only if routes actually went stale.
        scheduleTunRouteCheck()
        return START_STICKY
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            activeInstance = null
        }
        try {
            unregisterReceiver(displayReceiver)
        } catch (_: IllegalArgumentException) {
        }
        shutdownVpnNow()
        super.onDestroy()
    }

    private fun shutdownVpnNow() {
        if (shutdownInProgress) {
            return
        }
        shutdownInProgress = true

        // Serialize with a TUN re-establish in flight (4.135):
        // either the swap completes first (and this teardown
        // closes the new interface) or shutdown wins and the
        // swap's post-establish check aborts it.
        synchronized(tunSwapLock) {
            tunRouteCheckFuture?.cancel(false)
            tunRouteCheckFuture = null
            tunRouteExecutor?.shutdownNow()
            tunRouteExecutor = null
            tunReestablishDecider.reset()
        }
        stopPacketIoLoop()
        stopSessionMonitor()
        // Battery profiler: flush the open hour's aggregates so the
        // history survives the shutdown (raw samples are not kept).
        batteryProfiler?.persistAggregates()
        peerShareEnabledForSession = false
        networkPathManager?.stop()
        networkPathManager = null
        captiveExecutor?.shutdownNow()
        captiveExecutor = null
        synchronized(captiveInFlight) {
            captiveInFlight.clear()
            captiveRetryScheduled.clear()
        }
        cancelCaptiveNotification()
        lastNetworkBindingSignature = ""
        sessionStartupInProgress = false
        networkRebindInProgress = false
        sessionRecoveryInProgress = false
        lastRecoveryAttemptMs = 0L
        synchronized(pendingOutboundLock) { pendingOutboundPackets.clear() }
        cachedServerAddress = null
        hasEverConnected = false
        stopPeerDiscoveryWindow()
        releaseMulticastLock()
        stopNativeSession()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        activeDeviceId = null
        if (backgroundRunning) {
            stopForeground(true)
        }
        running = false
        backgroundRunning = false
        emitEvent("stopped", "VPN stopped")

        shutdownInProgress = false
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            return
        }

        val manager = getSystemService(NotificationManager::class.java)
        val channel =
                NotificationChannel(
                        NOTIFICATION_CHANNEL_ID,
                        "Bonded VPN",
                        NotificationManager.IMPORTANCE_LOW,
                )
        channel.description = "Background VPN status"
        manager.createNotificationChannel(channel)
    }

    private fun buildForegroundNotification(): Notification {
        return NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
                .setContentTitle("Bonded VPN")
                .setContentText("VPN is running in the background")
                .setSmallIcon(R.drawable.ic_notification)
                .setOngoing(true)
                .build()
    }

    /** Current local-traffic route state from settings + attached
     * local subnets (plan 4.135). */
    private fun currentLocalRouteState(): LocalRouteState =
            LocalRouteState.of(
                    AppSettingsStore.allowLocalTraffic(this),
                    connectedIpv4Subnets(),
                    connectedIpv6Subnets(),
            )

    /**
     * Build the VpnService.Builder for [routeState]. Shared by the
     * initial establish and by TUN re-establish on local-subnet
     * change (plan 4.135) so a swap can never drift from the
     * original interface parameters — only the routes change.
     */
    private fun buildVpnBuilder(routeState: LocalRouteState): Builder {
        val builder =
                Builder()
                        .setSession("Bonded")
                        .setMtu(1420)
                        .addAddress("10.8.0.2", 32)
                        // IPv6 capture, fail-closed: an IPv6
                        // address on the TUN plus IPv6 routes, so
                        // IPv6 traffic enters the tunnel instead
                        // of bypassing the VPN on the physical
                        // network. The server does not forward
                        // IPv6 today — captured v6 packets are
                        // dropped at the server ingest gate — so
                        // captured v6 fails rather than leaks, and
                        // dual-stack clients fall back to IPv4
                        // through the tunnel. The ULA mirrors the
                        // IPv4 numbering: gateway fd00:10:8::1,
                        // this client fd00:10:8::2.
                        .addAddress("fd00:10:8::2", 128)
        if (routeState.allowLocalTraffic) {
            // Local traffic mode: route everything EXCEPT the
            // subnets this device is directly attached to. The
            // physical interfaces keep their own connected routes,
            // which win by longest-prefix match, so LAN traffic
            // never enters the TUN. Builder has no exclusion API,
            // hence the complement CIDR set. Routes are fixed at
            // establish time; when the attached subnet set changes
            // the TUN is re-established with fresh routes (4.135).
            for (route in excludeSubnets(routeState.subnets.ipv4.toList())) {
                builder.addRoute(route.toAddressString(), route.prefix)
            }
            // Same complement for IPv6: attached v6 subnets stay
            // local, everything else is captured into the TUN
            // (and dropped at the server gate, fail-closed).
            for (route in excludeIpv6Subnets(routeState.subnets.ipv6.toList())) {
                builder.addRoute(route.toAddressString(), route.prefix)
            }
        } else {
            builder.addRoute("0.0.0.0", 0)
            builder.addRoute("::", 0)
        }
        // DNS goes through the tunnel to the bonded server itself,
        // which resolves with its own resolvers. No public fallback
        // is added on purpose: a fallback would leak queries around
        // the server whenever tunnel DNS is slow or down.
        builder.addDnsServer("10.8.0.1")

        // User-chosen app exclusions: these apps bypass the VPN
        // entirely. Our own package is never in this list (the
        // channel filters it out), so control-plane traffic stays
        // routable. Uninstalled packages are skipped silently.
        for (pkg in AppSettingsStore.excludedAppPackages(this)) {
            if (pkg == packageName) continue
            try {
                builder.addDisallowedApplication(pkg)
            } catch (e: PackageManager.NameNotFoundException) {
                android.util.Log.w(
                        "BondedVPN",
                        "Skipping excluded app that is not installed: $pkg",
                )
            }
        }
        return builder
    }

    private fun tunRouteExecutor(): ScheduledExecutorService =
            tunRouteExecutor
                    ?: Executors.newSingleThreadScheduledExecutor { runnable ->
                                Thread(runnable, "bonded-tun-routes").apply {
                                    isDaemon = true
                                }
                            }
                            .also { tunRouteExecutor = it }

    /**
     * Schedule a debounced local-route check (plan 4.135). Called
     * on network topology changes, path-set changes, settings
     * toggles, and as a session-monitor backstop. Coalesced: a
     * pending check is replaced, and the decider's debounce clock
     * only restarts when the observed state actually changes.
     * Cheap no-op when local traffic is off and was off at
     * establish (routes cannot be stale then).
     */
    fun scheduleTunRouteCheck(delayMs: Long = 0L) {
        if (shutdownInProgress || vpnInterface == null) return
        if (!AppSettingsStore.allowLocalTraffic(this) &&
                        tunReestablishDecider.establishedState()?.allowLocalTraffic != true
        ) {
            return
        }
        synchronized(tunSwapLock) {
            tunRouteCheckFuture?.cancel(false)
            tunRouteCheckFuture =
                    try {
                        tunRouteExecutor().schedule(
                                { checkTunRoutes() },
                                delayMs,
                                TimeUnit.MILLISECONDS,
                        )
                    } catch (_: Exception) {
                        null
                    }
        }
    }

    private fun checkTunRoutes() {
        synchronized(tunSwapLock) {
            if (shutdownInProgress || vpnInterface == null || !running) return
            val current = currentLocalRouteState()
            when (val decision =
                            tunReestablishDecider.observe(
                                    current,
                                    SystemClock.elapsedRealtime(),
                            )) {
                is TunReestablishDecision.Schedule ->
                    scheduleTunRouteCheck(decision.delayMs)
                is TunReestablishDecision.Reestablish ->
                    reestablishTun(decision.state)
                TunReestablishDecision.None -> {}
            }
        }
    }

    /**
     * Re-establish the TUN with routes for [state], swapping the
     * fd under the running session (plan 4.135). Caller holds
     * [tunSwapLock]. Android seamless-handover semantics: the new
     * interface deactivates the old on success, both fds stay
     * valid, outgoing packets route to the new interface, and a
     * failed establish leaves the old interface untouched — so
     * establish first, swap readers/writers, and let the retired
     * outbound thread drain and close the old fd. The native
     * session, transports, and flow state are never touched; the
     * only cost is brief packet loss, which TCP retransmits.
     */
    private fun reestablishTun(state: LocalRouteState) {
        val oldPfd = vpnInterface ?: return
        val oldState = tunReestablishDecider.establishedState()
        val newPfd =
                try {
                    buildVpnBuilder(state).establish()
                } catch (e: Exception) {
                    android.util.Log.e(
                            "BondedVPN",
                            "TUN re-establish failed, keeping current interface: ${e.message}",
                            e,
                    )
                    null
                }
        if (newPfd == null) {
            // Consent revoked or system refusal: old TUN untouched.
            diagLogInfo(
                    "local-traffic: TUN re-establish failed, keeping current routes " +
                            "allowLocal=${state.allowLocalTraffic} " +
                            "excludedV4=${state.subnets.ipv4.size} " +
                            "excludedV6=${state.subnets.ipv6.size}"
            )
            when (val retry =
                            tunReestablishDecider.onReestablishFailed(
                                    SystemClock.elapsedRealtime()
                            )) {
                is TunReestablishDecision.Schedule -> scheduleTunRouteCheck(retry.delayMs)
                else -> {}
            }
            return
        }
        if (shutdownInProgress) {
            // Shutdown raced the swap and owns teardown; the new
            // interface must not resurrect a stopping VPN.
            try {
                newPfd.close()
            } catch (_: Exception) {}
            return
        }
        val oldOutboundThread = packetIoThread
        vpnInterface = newPfd
        val generation = ++tunGeneration
        tunReestablishDecider.onReestablishSucceeded(state)
        // Inbound: native writer swap is atomic under its mutex
        // (dup + replace); on failure the drain thread takes over
        // on the new fd.
        nativeTunFdWriteAvailable = configureNativeTunFd(newPfd)
        if (packetIoRunning) {
            startOutboundThread(newPfd, generation)
            if (!nativeTunFdWriteAvailable) {
                startInboundDrainThreadIfNeeded(newPfd, generation)
            }
        }
        if (oldOutboundThread?.isAlive != true) {
            // No retired reader to drain/close the old interface.
            try {
                oldPfd.close()
            } catch (_: Exception) {}
        }
        diagLogInfo(
                "local-traffic: TUN re-established " +
                        "allowLocal=${oldState?.allowLocalTraffic}->${state.allowLocalTraffic} " +
                        "excludedV4=${oldState?.subnets?.ipv4?.size}->${state.subnets.ipv4.size} " +
                        "excludedV6=${oldState?.subnets?.ipv6?.size}->${state.subnets.ipv6.size} " +
                        "nativeTunFd=$nativeTunFdWriteAvailable"
        )
    }

    /**
     * Whether [network] is a local network whose subnets local-traffic
     * mode excludes (plan 4.135). VPN networks never count — at
     * re-establish time our own TUN is in allNetworks, and excluding
     * 10.8.0.2/32 / fd00:10:8::2/128 would punch the tunnel's own
     * addresses out of its routes. Cellular never counts either: the
     * carrier range holds no local devices, and its address churn
     * would otherwise trigger pointless re-establishes (and a stale
     * carrier exclusion after churn). Wi-Fi, ethernet, and other
     * attached transports (tethering etc.) are local.
     */
    private fun isLocalNetwork(manager: ConnectivityManager, network: Network): Boolean {
        val caps =
                try {
                    manager.getNetworkCapabilities(network)
                } catch (_: Exception) {
                    null
                }
                        ?: return false
        return !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
    }

    /**
     * Connected IPv4 subnets of the local networks, for local-traffic
     * mode. See [isLocalNetwork] for what counts as local.
     */
    private fun connectedIpv4Subnets(): List<Ipv4Cidr> {
        val manager =
                getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                        ?: return emptyList()
        val subnets = mutableListOf<Ipv4Cidr>()
        for (network in manager.allNetworks) {
            if (!isLocalNetwork(manager, network)) continue
            val props =
                    try {
                        manager.getLinkProperties(network)
                    } catch (_: Exception) {
                        null
                    }
                            ?: continue
            for (linkAddress in props.linkAddresses) {
                val inet = linkAddress.address
                if (inet is Inet4Address && !inet.isLoopbackAddress) {
                    subnets.add(Ipv4Cidr.fromBytes(inet.address, linkAddress.prefixLength))
                }
            }
        }
        return subnets
    }

    /**
     * IPv6 mirror of [connectedIpv4Subnets]: every attached local
     * non-loopback IPv6 prefix, so local-traffic mode can exclude it
     * from the IPv6 capture.
     */
    private fun connectedIpv6Subnets(): List<Ipv6Cidr> {
        val manager =
                getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
                        ?: return emptyList()
        val subnets = mutableListOf<Ipv6Cidr>()
        for (network in manager.allNetworks) {
            if (!isLocalNetwork(manager, network)) continue
            val props =
                    try {
                        manager.getLinkProperties(network)
                    } catch (_: Exception) {
                        null
                    }
                            ?: continue
            for (linkAddress in props.linkAddresses) {
                val inet = linkAddress.address
                if (inet is Inet6Address && !inet.isLoopbackAddress) {
                    subnets.add(Ipv6Cidr.fromBytes(inet.address, linkAddress.prefixLength))
                }
            }
        }
        return subnets
    }

    private fun acquireMulticastLockIfNeeded() {
        if (multicastLock?.isHeld == true) {
            return
        }

        try {
            val wifiManager = applicationContext.getSystemService(WIFI_SERVICE) as? WifiManager
            val lock = wifiManager?.createMulticastLock("bonded:peer-share") ?: return
            lock.setReferenceCounted(false)
            lock.acquire()
            multicastLock = lock
            android.util.Log.i("BondedVPN", "Acquired Wi-Fi multicast lock for peer discovery")
        } catch (e: Exception) {
            android.util.Log.w("BondedVPN", "Failed to acquire multicast lock: ${e.message}")
        }
    }

    private fun startPeerDiscoveryWindow() {
        val scheduler =
            peerDiscoveryWindow
                ?: PeerDiscoveryWindowScheduler(
                        acquire = { acquireMulticastLockIfNeeded() },
                        release = { releaseMulticastLock() },
                    )
                    .also { peerDiscoveryWindow = it }
        scheduler.start()
    }

    private fun stopPeerDiscoveryWindow() {
        peerDiscoveryWindow?.stop()
        peerDiscoveryWindow = null
    }

    private fun releaseMulticastLock() {
        val lock = multicastLock ?: return
        try {
            if (lock.isHeld) {
                lock.release()
                android.util.Log.i("BondedVPN", "Released Wi-Fi multicast lock")
            }
        } catch (e: Exception) {
            android.util.Log.w("BondedVPN", "Failed to release multicast lock: ${e.message}")
        }
        multicastLock = null
    }

    private fun startPacketIoLoopIfNeeded() {
        val pfd = vpnInterface ?: return
        if (packetIoThread?.isAlive == true && outboundGeneration == tunGeneration) {
            return
        }

        packetIoRunning = true
        nativeTunFdWriteAvailable = configureNativeTunFd(pfd)
        if (nativeTunFdWriteAvailable) {
            android.util.Log.i(
                "BondedVPN",
                "Native TUN fd handoff enabled; inbound packets will be written directly by Rust"
            )
        } else {
            android.util.Log.w(
                "BondedVPN",
                "Native TUN fd handoff unavailable; using legacy inbound JNI polling"
            )
        }

        startOutboundThread(pfd, tunGeneration)

        if (!nativeTunFdWriteAvailable) {
            // Fallback path: keep legacy inbound polling if native fd handoff fails.
            startInboundDrainThreadIfNeeded(pfd, tunGeneration)
        }
    }

    /**
     * Outbound reader for one TUN interface generation (plan
     * 4.135). When a re-establish supersedes this interface, the
     * thread drains packets already queued on the old fd (Android
     * routes new packets to the new interface, but the old queue
     * is still valid), then closes the old interface — the retired
     * reader is the only closer, so the fd cannot be closed under
     * its own poll. The FileInputStream is never closed: it wraps
     * the ParcelFileDescriptor's fd, and closing the stream would
     * close that fd under the native writer and drain thread.
     */
    private fun startOutboundThread(pfd: ParcelFileDescriptor, generation: Long) {
        outboundGeneration = generation
        packetIoThread =
                thread(name = "bonded-vpn-outbound", start = true) {
                    val input = FileInputStream(pfd.fileDescriptor)
                    val buffer = ByteArray(32767)
                    // Poll the TUN fd before each read. The fd is
                    // non-blocking, so a bare read() returns at once
                    // when no packet is queued and this loop spins at
                    // a full core — the 2026-11-17 thread sampler
                    // caught bonded-vpn-outb at 92–93% of the app's
                    // CPU while the VPN carried ~20 MB in 11 h.
                    // Os.poll() parks the thread in the kernel until
                    // a packet is readable; the 1 s timeout bounds
                    // the shutdown latency in case the fd stays open
                    // after packetIoRunning flips. This is correct
                    // whether the fd is non-blocking or read()
                    // returns 0 spuriously: a spurious POLLIN just
                    // costs one more poll, and a read after POLLIN
                    // on a blocking fd cannot spin.
                    val pollFd = StructPollfd()
                    pollFd.fd = pfd.fileDescriptor
                    pollFd.events = OsConstants.POLLIN.toShort()
                    var drainDeadlineMs = 0L
                    try {
                        while (packetIoRunning) {
                            val retired = generation != tunGeneration
                            if (retired) {
                                if (drainDeadlineMs == 0L) {
                                    drainDeadlineMs =
                                            SystemClock.elapsedRealtime() +
                                                    TUN_DRAIN_TIMEOUT_MS
                                } else if (SystemClock.elapsedRealtime() >
                                                drainDeadlineMs
                                ) {
                                    break
                                }
                            }
                            val ready =
                                    try {
                                        Os.poll(
                                                arrayOf(pollFd),
                                                if (retired) TUN_DRAIN_POLL_TIMEOUT_MS
                                                else OUTBOUND_POLL_TIMEOUT_MS
                                        )
                                    } catch (e: ErrnoException) {
                                        if (e.errno == OsConstants.EINTR) {
                                            continue
                                        }
                                        if (!retired) {
                                            android.util.Log.e(
                                                    "BondedVPN",
                                                    "VPN outbound poll failed: ${e.message}",
                                                    e
                                            )
                                        }
                                        break
                                    }
                            if (ready <= 0) {
                                // Timeout: a retired interface with
                                // nothing queued is drained; the live
                                // one re-checks packetIoRunning.
                                if (retired) break
                                continue
                            }
                            if (isTunFdDead(pollFd.revents)) {
                                if (!retired) {
                                    android.util.Log.w(
                                            "BondedVPN",
                                            "VPN outbound poll: TUN fd closed (revents=${pollFd.revents})"
                                    )
                                }
                                break
                            }
                            if ((pollFd.revents.toInt() and OsConstants.POLLIN) == 0) {
                                if (retired) break
                                continue
                            }
                            val readBytes = input.read(buffer)
                            if (readBytes <= 0) {
                                if (retired) break
                                continue
                            }

                            processOutboundPacket(buffer, readBytes)
                        }
                    } catch (e: Exception) {
                        if (generation == tunGeneration) {
                            android.util.Log.e(
                                    "BondedVPN",
                                    "VPN outbound loop exception: ${e.message}",
                                    e
                            )
                            if (packetIoRunning) {
                                emitEvent("error", "VPN outbound loop stopped: ${e.message}")
                            }
                        }
                    } finally {
                        if (generation != tunGeneration) {
                            // Retired interface, drained: close it.
                            // (On shutdown stopPacketIoLoop bumps
                            // the generation, so this also closes
                            // the final interface; the service's
                            // own close is then a no-op.)
                            try {
                                pfd.close()
                            } catch (_: Exception) {}
                        }
                    }
                }
    }

    private fun startInboundDrainThreadIfNeeded(
            pfd: ParcelFileDescriptor,
            generation: Long = tunGeneration,
    ) {
        if (inboundDrainThread?.isAlive == true && inboundDrainGeneration == generation) {
            return
        }
        // A drain thread for a retired interface exits on its
        // generation check; wake it from its idle sleep.
        inboundDrainThread?.interrupt()
        inboundDrainGeneration = generation
        inboundDrainThread =
                thread(name = "bonded-vpn-inbound", start = true) {
                    val output = FileOutputStream(pfd.fileDescriptor)
                    try {
                        while (packetIoRunning && generation == tunGeneration) {
                            val inbound = pollInboundPacket()
                            if (inbound == null || inbound.isEmpty()) {
                                // Queue empty. If the native fd handoff
                                // has since succeeded, new packets go
                                // straight to the TUN fd and this queue
                                // will stay empty — exit instead of
                                // spinning on the 1ms poll forever
                                // after a successful re-handoff. A
                                // later handoff failure restarts this
                                // thread via
                                // startInboundDrainThreadIfNeeded.
                                if (nativeTunFdWriteAvailable) {
                                    android.util.Log.i(
                                        "BondedVPN",
                                        "Inbound drain exiting: native TUN fd handoff active, queue drained"
                                    )
                                    break
                                }
                                // If nothing was available, sleep briefly to avoid busy-spinning.
                                Thread.sleep(INBOUND_IDLE_SLEEP_MS)
                                continue
                            }

                            // No flush() here: FileOutputStream is
                            // unbuffered, so every write already goes
                            // straight to the fd and flush() is a
                            // no-op. Writes also cannot be batched:
                            // TUN writes are packet-atomic, so each
                            // packet needs its own write syscall.
                            output.write(inbound)
                        }
                    } catch (_: InterruptedException) {
                        // Normal shutdown / generation-retire signal.
                    } catch (e: Exception) {
                        if (generation == tunGeneration) {
                            android.util.Log.e(
                                    "BondedVPN",
                                    "VPN inbound drain exception: ${e.message}",
                                    e
                            )
                            if (packetIoRunning) {
                                emitEvent("error", "VPN inbound drain stopped: ${e.message}")
                            }
                        }
                    }
                    // Never close the stream: it wraps the
                    // ParcelFileDescriptor's fd, owned by the
                    // service / retired outbound reader (4.135).
                }
    }

    // Re-run the TUN-fd handoff after a native session restart (session
    // recovery or network rebind). The TUN belongs to this service and
    // outlives individual native sessions; unless the fd is handed over
    // again, a restarted worker cannot write inbound packets directly and
    // they queue natively with nobody draining them — the recovered
    // session then looks connected but passes no downlink traffic
    // (2026-10-18). If the handoff fails, fall back to the drain thread.
    private fun rehandoffTunFdAfterSessionRestart() {
        val pfd = vpnInterface ?: return
        nativeTunFdWriteAvailable = configureNativeTunFd(pfd)
        if (!nativeTunFdWriteAvailable) {
            startInboundDrainThreadIfNeeded(pfd)
        }
    }

    private fun stopPacketIoLoop() {
        packetIoRunning = false
        // Retire packet-IO threads bound to the current interface;
        // the outbound reader closes it after draining (4.135).
        tunGeneration++
        inboundDrainGeneration = -1L
        outboundGeneration = -1L
        packetIoThread?.interrupt()
        packetIoThread = null
        inboundDrainThread?.interrupt()
        inboundDrainThread = null
        try {
            nativeSetTunFd(-1)
        } catch (_: UnsatisfiedLinkError) {}
        nativeTunFdWriteAvailable = false
    }

    private fun startSessionMonitorIfNeeded() {
        if (sessionMonitorThread?.isAlive == true) {
            return
        }

        sessionMonitorRunning = true
        // Fast cadence for the first minute after start even with no
        // UI poll yet (auto-connect on boot, tile/widget refresh),
        // then follow actual UI demand (see below).
        val monitorStartedAtMs = SystemClock.elapsedRealtime()
        sessionMonitorThread =
                thread(name = "bonded-session-monitor", start = true) {
                    var monitorTick = 0L
                    // Idle detection for the background cadence
                    // (4.58): traffic is the snapshot's inbound +
                    // outbound bytes; the screen state comes from
                    // PowerManager, read once here (the service
                    // outlives the monitor thread). While idle with
                    // the screen off the monitor sleeps 60 s instead
                    // of 30 s — the battery profiler samples on this
                    // tick, so its sample rate halves in that state
                    // (accepted: the profiler's idle segmentation
                    // already treats 60 s as the idle threshold).
                    val powerManager =
                            getSystemService(Context.POWER_SERVICE) as? PowerManager
                    var lastTrafficBytes = -1L
                    var lastTrafficAtMs = monitorStartedAtMs
                    while (sessionMonitorRunning) {
                        val snapshot = getNativeSessionSnapshot()
                        if (snapshot != null) {
                            updateSessionSnapshot(snapshot)
                            // Battery profiler (plan 4.46): sample on
                            // this existing tick — no new timers or
                            // wakeups. The profiler reads BatteryManager
                            // / PowerManager / /proc and tags the sample
                            // with the session context; a failure inside
                            // sample() degrades that sample, never this
                            // loop.
                            sampleBatteryProfile(snapshot)
                            // DNS refresh outside a dead tunnel
                            // (4.116): when every transport has been
                            // down for 3 minutes the frozen dial
                            // target is stale DNS until proven
                            // otherwise. Runs on this existing tick;
                            // the lookup itself is a background thread.
                            maybeRefreshServerDns(snapshot)
                            // Local-route backstop (4.135): topology
                            // callbacks are the primary trigger; this
                            // existing tick catches a missed callback
                            // or a settings toggle within one monitor
                            // period. No-op when local traffic is off;
                            // throttled so the 1 s UI cadence does not
                            // scan subnets every tick.
                            val routeCheckNowMs = SystemClock.elapsedRealtime()
                            if (routeCheckNowMs - lastTunRouteMonitorCheckMs >= 15_000L) {
                                lastTunRouteMonitorCheckMs = routeCheckNowMs
                                scheduleTunRouteCheck()
                            }
                            monitorTick += 1
                            if (monitorTick % 5L == 0L) {
                                android.util.Log.i(
                                        "BondedVPN",
                                        "Native snapshot: state=${snapshot.state}, outbound=${snapshot.outboundPackets}/${snapshot.outboundBytes}B, inbound=${snapshot.inboundPackets}/${snapshot.inboundBytes}B, lastError=${snapshot.lastError}",
                                )
                            }
                            val trafficBytes =
                                    snapshot.inboundBytes + snapshot.outboundBytes
                            if (trafficBytes != lastTrafficBytes) {
                                lastTrafficBytes = trafficBytes
                                lastTrafficAtMs = SystemClock.elapsedRealtime()
                            }
                        }

                        // Adaptive poll (battery): the snapshot is only
                        // serialized when the UI is actually asking for
                        // it. The UI polls getVpnSessionStatus every
                        // second while visible, which refreshes
                        // lastUiStatusRequestMs; with no UI demand for
                        // 5 s, back off to 30 s between serializations.
                        // State-change events (tile/widget refresh,
                        // error recovery) still fire on the next poll —
                        // up to 30 s late in the background, which is
                        // acceptable when nobody is watching. The
                        // data plane is independent of this thread.
                        // Idle with the screen off (4.58): 60 s —
                        // the first minute after start is still fast
                        // (uiActive covers it), and a screen-on or
                        // traffic restores the faster cadence on the
                        // next tick.
                        val nowMs = SystemClock.elapsedRealtime()
                        val uiActive = nowMs - lastUiStatusRequestMs < 5_000 ||
                                nowMs - monitorStartedAtMs < 60_000
                        val screenOn = powerManager?.isInteractive ?: true
                        val idle = !screenOn && nowMs - lastTrafficAtMs >= 60_000
                        try {
                            Thread.sleep(
                                    if (uiActive) 1_000
                                    else if (idle) 60_000
                                    else 30_000
                            )
                        } catch (_: InterruptedException) {
                            return@thread
                        }
                    }
                }
    }

    private fun stopSessionMonitor() {
        sessionMonitorRunning = false
        sessionMonitorThread?.interrupt()
        sessionMonitorThread = null
        updateSessionSnapshot(null)
        lastEmittedSessionState = null
    }

    /** One battery-profiler sample from a fresh native snapshot.
     * Runs on the session-monitor thread, on its existing tick. */
    private fun sampleBatteryProfile(snapshot: SessionSnapshot) {
        val profiler = batteryProfiler ?: return
        try {
            profiler.sample(
                    snapshot = snapshot,
                    peerSharing = peerShareEnabledForSession,
                    batterySaver = AppSettingsStore.batterySaver(this),
                    networkSummaries = activeNetworkPathSummaries,
                    networkCallbacks =
                            networkPathManager?.callbackInvocationCount() ?: 0,
                    mdnsWindows = peerDiscoveryWindow?.windowsOpenedCount() ?: 0,
            )
        } catch (e: Exception) {
            android.util.Log.w("BondedVPN", "battery profile sample failed: ${e.message}")
        }
    }

    private fun getNativeSessionSnapshot(): SessionSnapshot? {
        return try {
            nativeGetSessionSnapshot()?.let(::parseSessionSnapshot)
        } catch (_: UnsatisfiedLinkError) {
            null
        } catch (e: Exception) {
            emitEvent("error", "Failed to read native session status: ${e.message}")
            null
        }
    }

    private fun parseSessionSnapshot(raw: String): SessionSnapshot? {
        return try {
            val json = JSONObject(raw)
            SessionSnapshot(
                    state = json.optString("state", "unknown"),
                    serverAddress = json.optString("serverAddress", ""),
                    activeTransport = json.optString("activeTransport", "Unknown"),
                    transportCount = json.optInt("transportCount", 0),
                    peerRelayCount = json.optInt("peerRelayCount", 0),
                    outboundPackets = json.optLong("outboundPackets", 0),
                    inboundPackets = json.optLong("inboundPackets", 0),
                    outboundBytes = json.optLong("outboundBytes", 0),
                    inboundBytes = json.optLong("inboundBytes", 0),
                    relayedUpBytes = json.optLong("relayedUpBytes", 0),
                    relayedDownBytes = json.optLong("relayedDownBytes", 0),
                    relayedPeers = parseRelayedPeers(json.optJSONArray("relayedPeers")),
                    heartbeatPingsSent = json.optLong("heartbeatPingsSent", 0),
                    supervisorRedialAttempts = json.optLong("supervisorRedialAttempts", 0),
                    relayTasksStarted = json.optLong("relayTasksStarted", 0),
                    relayTasksEnded = json.optLong("relayTasksEnded", 0),
                    connectedAtMs = json.optLong("connectedAtMs", 0),
                    lastError =
                            json.optString("lastError").takeIf { it.isNotBlank() && it != "null" },
                    peerShareError =
                            json.optString("peerShareError")
                                    .takeIf { it.isNotBlank() && it != "null" },
                    paths = parseSessionPaths(json.optJSONArray("paths")),
                    interception =
                            json.optJSONObject("interception")?.let { warning ->
                                InterceptionWarning(
                                        pathIndex =
                                                if (warning.isNull("pathIndex")) null
                                                else warning.optInt("pathIndex", -1)
                                                        .takeIf { it >= 0 },
                                        detail = warning.optString("detail", ""),
                                        atMs = warning.optLong("atMs", 0),
                                )
                            },
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun updateSessionSnapshot(snapshot: SessionSnapshot?) {
        setSessionSnapshot(snapshot)
        val state = snapshot?.state ?: return

        // Emit state-change events only on transitions to avoid spam.
        if (state != lastEmittedSessionState) {
            // Keep the Quick Settings tile and the home-screen widget in
            // step with the session without either polling.
            try {
                BondedTileService.requestRefresh(this)
                BondedWidgetProvider.refreshAll(this)
            } catch (_: Exception) {}
            lastEmittedSessionState = state
            when (state) {
                "connected" -> {
                    sessionRecoveryInProgress = false
                    emitEvent("session_status", "Session connected")
                }
                "connecting" -> emitEvent("session_status", "Connecting to server")
                "error" -> emitEvent("error", snapshot.lastError ?: "Native session error")
                "stopped" -> emitEvent("session_status", "Session stopped")
            }
        }

        // Attempt recovery every poll cycle while in error, not just on first transition.
        // Without this, a fast-failing recovery (state stays at "error") silently stops
        // retrying because the subsequent identical state is ignored by the transition check.
        if (state == "error") {
            attemptSessionRecovery(snapshot.lastError)
        }
    }

    private fun attemptSessionRecovery(lastError: String?) {
        if (shutdownInProgress) {
            return
        }

        // A server-identity failure cannot be fixed by reconnecting: the
        // paired record's server key no longer matches the server that
        // answers. Retrying would loop forever and flap the error banner;
        // the user must re-pair. The prefix is the canonical message set by
        // the native client (server_identity_failure in bonded-client).
        if (lastError?.contains("Server identity verification failed") == true) {
            android.util.Log.e(
                    "BondedVPN",
                    "Session recovery skipped: server identity verification failed; re-pairing is required",
            )
            return
        }

        if (sessionStartupInProgress || networkRebindInProgress || sessionRecoveryInProgress) {
            return
        }

        val nowMs = System.currentTimeMillis()
        if ((nowMs - lastRecoveryAttemptMs) < RECOVERY_COOLDOWN_MS) {
            return
        }

        val deviceId = activeDeviceId ?: return
        val server = PairedServerStore.findById(this, deviceId) ?: return
        val manager = networkPathManager ?: return
        val pathCount = manager.activePathCount()
        val bindAddresses = manager.activeBindAddresses()

        sessionRecoveryInProgress = true
        lastRecoveryAttemptMs = nowMs
        thread(name = "bonded-session-recovery", start = true) {
            if (shutdownInProgress) {
                sessionRecoveryInProgress = false
                return@thread
            }

            android.util.Log.w(
                    "BondedVPN",
                    "Attempting native session recovery after error: ${lastError ?: "unknown"}",
            )

            stopNativeSession()
            val restarted = startNativeSession(server, pathCount, bindAddresses)
            if (restarted) {
                rehandoffTunFdAfterSessionRestart()
                emitEvent("session_status", "Native session recovered")
                android.util.Log.i("BondedVPN", "Native session recovery succeeded")
            } else {
                emitEvent("error", "Native session recovery failed")
                android.util.Log.e("BondedVPN", "Native session recovery failed")
            }

            sessionRecoveryInProgress = false
        }
    }

    private fun processOutboundPacket(buffer: ByteArray, length: Int) {
        if (!nativeProcessingAvailable) {
            if (!nativeAvailabilityReported) {
                emitEvent("packet_io", "Native packet processing unavailable; packets are dropped")
                nativeAvailabilityReported = true
            }
            return
        }

        try {
            flushPendingOutboundPackets(MAX_PENDING_FLUSH_PER_CYCLE)
            // Fast path: hand the shared read buffer straight to
            // native with its length — native copies synchronously
            // during the call, so no JVM copy is needed. Only the
            // pending queue needs its own copy, because it holds the
            // packet past this call while the buffer is reused for
            // the next read.
            val queued = tryQueueOutboundPacket(buffer, length)
            if (!queued) {
                val packet = buffer.copyOf(length)
                enqueuePendingOutboundPacket(packet)
                android.util.Log.w(
                        "BondedVPN",
                        "Native queue unavailable; buffered outbound packet (packet type: ${describePacket(packet)}, pending=${pendingOutboundSize()})",
                )
            }
        } catch (_: UnsatisfiedLinkError) {
            nativeProcessingAvailable = false
            android.util.Log.e(
                    "BondedVPN",
                    "Native packet symbols unavailable; packets are dropped"
            )
            emitEvent("packet_io", "Native packet symbols unavailable; packets are dropped")
        } catch (e: Exception) {
            android.util.Log.e("BondedVPN", "Native packet processing failed: ${e.message}", e)
            emitEvent("error", "Native packet processing failed: ${e.message}")
        }
    }

    private fun pollInboundPacket(): ByteArray? {
        if (!nativeProcessingAvailable) {
            return null
        }

        return try {
            val packet = nativePollTunInbound()
            packet
        } catch (_: UnsatisfiedLinkError) {
            nativeProcessingAvailable = false
            android.util.Log.e("BondedVPN", "Native inbound polling unavailable")
            emitEvent("packet_io", "Native inbound polling unavailable")
            null
        } catch (e: Exception) {
            android.util.Log.e("BondedVPN", "Native inbound polling failed: ${e.message}", e)
            emitEvent("error", "Native inbound polling failed: ${e.message}")
            null
        }
    }

    private fun configureNativeTunFd(pfd: ParcelFileDescriptor): Boolean {
        return try {
            val result = nativeSetTunFd(pfd.fd)
            if (!result) {
                emitEvent("packet_io", "Native TUN fd handoff failed; using polling fallback")
            }
            result
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (e: Exception) {
            android.util.Log.e("BondedVPN", "Native TUN fd handoff failed: ${e.message}", e)
            emitEvent("packet_io", "Native TUN fd handoff failed: ${e.message}")
            false
        }
    }

    private fun describePacket(packet: ByteArray): String {
        if (packet.isEmpty()) return "empty"
        if (packet.size < 1) return "too-short"

        val version = (packet[0].toInt() shr 4) and 0x0F
        if (version == 4 && packet.size >= 20) {
            val protocol = packet[9].toInt() and 0xFF
            val src =
                    "${packet[12].toInt() and 0xFF}.${packet[13].toInt() and 0xFF}.${packet[14].toInt() and 0xFF}.${packet[15].toInt() and 0xFF}"
            val dst =
                    "${packet[16].toInt() and 0xFF}.${packet[17].toInt() and 0xFF}.${packet[18].toInt() and 0xFF}.${packet[19].toInt() and 0xFF}"
            return "IPv4(proto=$protocol,$src->$dst)"
        } else if (version == 6) {
            return "IPv6"
        }

        return "unknown(v=$version)"
    }

    // JNI surface (4.117 slice 6): these declarations are thin
    // fronts for the shared client entry point — one
    // `SessionHandle` + one `PathControl` enum in `bonded-client`.
    // The native side does no session logic of its own; it only
    // translates between these calls and that entry point. The
    // names and signatures are unchanged by the slice, so no
    // Kotlin call site had to move. The DNS refresh *trigger*
    // (re-resolving the hostname and calling
    // `nativeRefreshServerAddress`) stays here in Kotlin — it is
    // platform plumbing, not runtime logic; only the application
    // of the refreshed address goes through the entry point.
    private external fun nativeHandleTunOutbound(packet: ByteArray, length: Int): Boolean

    private external fun nativeSetTunFd(fd: Int): Boolean

    private external fun nativePollTunInbound(): ByteArray?

    private external fun nativeGetSessionSnapshot(): String?

    private external fun nativeStartSession(
            serverAddress: String,
            resolvedServerAddress: String,
            serverIdentityPublicKey: String,
            protocolCsv: String,
            pathCount: Int,
            bindAddressesJson: String,
            peerShareEnabled: Boolean,
            peerShareBindAddress: String,
            peerShareAdvertiseIp: String,
            peerShareMaxConsumers: Int,
            peerShareRelayBandwidthKbps: Long,
            storageDir: String,
            diagnosticsUploadEnabled: Boolean,
            diagnosticsUploadPeriodSecs: Long,
            appVersionCode: Long,
            batterySaver: Boolean,
            cellularBindAddressesJson: String,
            trafficRulesJson: String,
            deviceModel: String,
    ): Boolean

    private external fun nativeUpdateTrafficRules(trafficRulesJson: String): Boolean

    /** INFO line into the native log/diagnostics ring (4.128:
     * captive-portal attempt record). */
    private external fun nativeLogInfo(message: String)

    /** Delimited block into the diagnostics ring ONLY, never
     * logcat (4.128 slice 2: redacted captive-portal capture). */
    private external fun nativeLogDiagnosticsBlock(message: String)

    private external fun nativeStopSession()

    private external fun nativePausePath(pathIndex: Int, paused: Boolean): Boolean

    private external fun nativeResetPath(pathIndex: Int): Boolean

    private external fun nativeRefreshServerAddress(resolvedServerAddress: String): Boolean

    private external fun nativeSetDisplayInteractive(interactive: Boolean): Boolean

    /** Manual diagnostics upload (4.137): BLOCKS until the
     * uploader reports (30 s bound). Call off the platform
     * thread. Returns a DIAG_UPLOAD_* code: 0 uploaded,
     * 1 nothing to upload, 2 unavailable, 3 failed, 4 timeout. */
    private external fun nativeUploadDiagnosticsNow(): Int
    private external fun nativeSetDeviceIdleMode(idle: Boolean): Boolean

    private external fun nativeUpdatePaths(
            bindAddressesJson: String,
            cellularBindAddressesJson: String,
    ): Boolean

    // Resolve a "host:port" address to "ip:port" using system DNS, before the VPN is
    // active. Returns the original string unchanged on any error or if already an IP.
    private fun appVersionCode(): Long {
        return try {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(packageName, 0).versionCode.toLong()
        } catch (_: Exception) {
            0
        }
    }

    // Device model reported in the auth hello (4.119 slice 2):
    // the user-visible device name when the user set one, else
    // the hardware model. Read fresh at every session start —
    // the name can change (rename in Settings) between starts.
    // Parameter order in nativeStartSession must match the Rust
    // JNI signature exactly (position, not name).
    private fun deviceModel(): String {
        val named =
                try {
                    Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME)
                } catch (_: Exception) {
                    null
                }
        return if (!named.isNullOrBlank()) named else Build.MODEL
    }

    private fun resolveServerAddressEarly(rawAddress: String): String {
        android.util.Log.i("BondedVPN", "resolveServerAddressEarly() called with: $rawAddress")
        val lastColon = rawAddress.lastIndexOf(':')
        if (lastColon < 0) {
            android.util.Log.w("BondedVPN", "No colon found in address, returning as-is")
            return rawAddress
        }
        val host = rawAddress.substring(0, lastColon)
        val port = rawAddress.substring(lastColon + 1)
        android.util.Log.d("BondedVPN", "Extracted host=$host, port=$port")
        // Already an IPv4 literal — no resolution needed.
        if (host.matches(Regex("^\\d{1,3}(\\.\\d{1,3}){3}$"))) {
            android.util.Log.d("BondedVPN", "Host is already IPv4 literal, no resolution needed")
            return rawAddress
        }
        // IPv6 literal in brackets (e.g. "[::1]") — no resolution needed.
        if (host.startsWith('[')) {
            android.util.Log.d("BondedVPN", "Host is IPv6 literal, no resolution needed")
            return rawAddress
        }
        return try {
            android.util.Log.d(
                    "BondedVPN",
                    "Attempting DNS resolution for host: $host (this may take a moment)"
            )
            // Run DNS lookup on a background thread to avoid ANR and ensure it completes
            // even if the main thread has other work. Use a timeout to fail gracefully.
            var result = rawAddress
            val resolved =
                    try {
                        // Try to resolve with a short timeout
                        val futureHost =
                                java.util.concurrent.FutureTask {
                                    try {
                                        android.util.Log.d(
                                                "BondedVPN",
                                                "FutureTask: calling InetAddress.getAllByName($host)"
                                        )
                                        InetAddress.getAllByName(host)
                                    } catch (e: Exception) {
                                        android.util.Log.w(
                                                "BondedVPN",
                                                "FutureTask: InetAddress.getAllByName failed: ${e.message}"
                                        )
                                        throw e
                                    }
                                }
                        val thread = Thread(futureHost, "bonded-dns-resolve")
                        thread.start()
                        try {
                            // Wait up to 5 seconds for DNS resolution
                            val addresses = futureHost.get(5, java.util.concurrent.TimeUnit.SECONDS)
                            android.util.Log.d(
                                    "BondedVPN",
                                    "Resolved to ${addresses.size} address(es)"
                            )
                            addresses.forEach { addr ->
                                android.util.Log.d(
                                        "BondedVPN",
                                        "  - ${addr.javaClass.simpleName}: ${addr.hostAddress}"
                                )
                            }
                            addresses.filterIsInstance<Inet4Address>().firstOrNull()
                                    ?: addresses.firstOrNull()
                        } catch (e: java.util.concurrent.TimeoutException) {
                            android.util.Log.w(
                                    "BondedVPN",
                                    "DNS resolution timed out after 5 seconds for $host"
                            )
                            null
                        }
                    } catch (e: Exception) {
                        android.util.Log.w("BondedVPN", "Failed to resolve $host: ${e.message}", e)
                        null
                    }

            if (resolved != null && resolved.hostAddress != null) {
                result = "${resolved.hostAddress}:$port"
                android.util.Log.i("BondedVPN", "Pre-resolved $host -> $result")
            } else {
                android.util.Log.w(
                        "BondedVPN",
                        "Could not resolve $host, using original: $rawAddress"
                )
            }
            result
        } catch (e: Exception) {
            android.util.Log.e(
                    "BondedVPN",
                    "Unexpected error in resolveServerAddressEarly: ${e.message}",
                    e
            )
            rawAddress
        }
    }

    /** DNS refresh outside a dead tunnel (4.116). Called on the
     * session-monitor thread's existing tick; the lookup itself
     * runs on a background thread so this never blocks the tick.
     *
     * The trigger lives in [DnsRefreshDecider]: a session that
     * previously connected, with zero transports up for 3 minutes,
     * whose server address is a hostname. On a refresh decision the
     * hostname is re-resolved over a `protect()`ed socket (see
     * [lookupServerAddressOutsideTunnel]) and, when the answer
     * differs from the frozen dial target:
     * - the cached + persisted + in-memory dial targets are
     *   rewritten FIRST, so any concurrent or later session
     *   (re)start uses the fresh IP even if the live session is
     *   already gone (the worker may have exited and Kotlin's
     *   recovery loop may restart it at any moment);
     * - the live worker is handed the fresh address via
     *   [nativeRefreshServerAddress], which swaps its config and
     *   makes the path supervisor re-dial at once (multi-path
     *   sessions). A `false` return only means no session is
     *   running — the persisted address covers the next start.
     * A lookup that returns the frozen address, or fails outright,
     * changes nothing: the client keeps dialing the frozen IP. */
    private fun maybeRefreshServerDns(snapshot: SessionSnapshot) {
        // Latch ever-connected here, on the monitor tick: any
        // snapshot reporting a connected session (or a non-zero
        // connectedAtMs from the session that reached it) arms the
        // refresh for the rest of this service lifetime, across the
        // native session restarts that zero connectedAtMs.
        if (snapshot.state == "connected" || snapshot.connectedAtMs > 0L) {
            hasEverConnected = true
        }
        val decision =
                dnsRefreshDecider.evaluate(
                        transportCount = snapshot.transportCount,
                        everConnected = hasEverConnected,
                        serverAddress = snapshot.serverAddress,
                        frozenAddress = lastResolvedServerAddr,
                        nowMs = SystemClock.elapsedRealtime(),
                )
        val frozen = (decision as? DnsRefreshDecision.Refresh)?.frozenAddress ?: return
        if (dnsRefreshInFlight) {
            return
        }
        val deviceId = activeDeviceId ?: return
        dnsRefreshInFlight = true
        thread(name = "bonded-dns-refresh", start = true) {
            try {
                val fresh = lookupServerAddressOutsideTunnel(snapshot.serverAddress)
                when {
                    fresh == null -> {
                        android.util.Log.w(
                                "BondedVPN",
                                "DNS refresh: lookup failed for ${snapshot.serverAddress}; keeping frozen $frozen",
                        )
                        // The decider's cooldown already covers the
                        // next attempt; nothing else to do.
                    }
                    fresh == frozen -> {
                        android.util.Log.i(
                                "BondedVPN",
                                "DNS refresh: address unchanged ($fresh); backing off",
                        )
                        dnsRefreshDecider.noteSameAddress(SystemClock.elapsedRealtime())
                    }
                    else -> applyRefreshedAddress(fresh, frozen, deviceId)
                }
            } catch (e: Exception) {
                android.util.Log.w("BondedVPN", "DNS refresh failed: ${e.message}")
            } finally {
                dnsRefreshInFlight = false
            }
        }
    }

    /** Apply a fresh server address: rewrite the cached +
     * persisted + in-memory dial targets FIRST (so any concurrent
     * or later session (re)start uses the fresh IP even if the live
     * session is already gone), then hand it to the live worker
     * for an immediate re-dial. Shared by the monitor trigger and
     * the diagnostic forced refresh — a forced refresh is
     * indistinguishable downstream. */
    private fun applyRefreshedAddress(fresh: String, frozen: String, deviceId: String) {
        android.util.Log.i(
                "BondedVPN",
                "DNS refresh: server address $frozen -> $fresh",
        )
        cachedServerAddress = fresh
        lastResolvedServerAddr = fresh
        PairedServerStore.updateLastResolvedAddress(this, deviceId, fresh)
        val pushed =
                try {
                    nativeRefreshServerAddress(fresh)
                } catch (_: UnsatisfiedLinkError) {
                    false
                }
        android.util.Log.i(
                "BondedVPN",
                "DNS refresh: nativeRefreshServerAddress($fresh) = $pushed",
        )
        dnsRefreshDecider.noteRefreshed(SystemClock.elapsedRealtime())
        emitEvent(
                "session_status",
                "Server address refreshed to $fresh",
        )
    }

    /** Diagnostic forced refresh (4.116, adb only — see
     * `VpnControlReceiver.TEST_DNS_REFRESH`): run the refresh path
     * outside the decider, so the lookup and the mutation can be
     * exercised live without staging a dead tunnel. With [address]
     * ("ip:port") the address is pushed straight into the live
     * session (mutation test); without it the active server is
     * re-resolved over the protected socket and the answer applied
     * (lookup test). Returns false when there is no active device,
     * no frozen address to compare against, a refresh is already
     * in flight, or a supplied address is malformed (it is
     * validated here because [applyRefreshedAddress] persists
     * before the worker re-validates). */
    private fun runTestDnsRefresh(address: String?): Boolean {
        val deviceId = activeDeviceId ?: return false
        val frozen = lastResolvedServerAddr ?: return false
        if (address != null && !isValidRefreshAddress(address)) {
            android.util.Log.w(
                    "BondedVPN",
                    "DNS refresh (test): rejecting malformed address $address",
            )
            return false
        }
        if (dnsRefreshInFlight) {
            return false
        }
        dnsRefreshInFlight = true
        thread(name = "bonded-dns-refresh", start = true) {
            try {
                val fresh: String? =
                        if (address != null) {
                            address
                        } else {
                            val server =
                                    PairedServerStore.findById(this, deviceId)
                            if (server == null) {
                                android.util.Log.w(
                                        "BondedVPN",
                                        "DNS refresh (test): no paired server for $deviceId",
                                )
                                null
                            } else {
                                lookupServerAddressOutsideTunnel(server.publicAddress)
                            }
                        }
                when {
                    fresh == null -> {
                        android.util.Log.w(
                                "BondedVPN",
                                "DNS refresh (test): lookup failed; keeping frozen $frozen",
                        )
                    }
                    fresh == frozen -> {
                        android.util.Log.i(
                                "BondedVPN",
                                "DNS refresh (test): address unchanged ($fresh); backing off",
                        )
                        dnsRefreshDecider.noteSameAddress(SystemClock.elapsedRealtime())
                    }
                    else -> applyRefreshedAddress(fresh, frozen, deviceId)
                }
            } catch (e: Exception) {
                android.util.Log.w("BondedVPN", "DNS refresh (test) failed: ${e.message}")
            } finally {
                dnsRefreshInFlight = false
            }
        }
        return true
    }

    /** Re-resolve a "host:port" server address to "ip:port" using
     * DNS queries sent OUTSIDE the tunnel. Returns null on any
     * failure (nothing to resolve, no resolver answered, malformed
     * response) — the caller keeps the frozen address.
     *
     * The queries go over a `DatagramSocket` passed through
     * `VpnService.protect()` first: after the TUN comes up Android
     * routes DNS through it, and an unprotected query would hang
     * in the dead tunnel. If `protect()` refuses the socket the
     * lookup aborts outright — it never sends unprotected. Each
     * resolver gets one attempt with a 2 s timeout, at most 3
     * resolvers, so one lookup costs ~6 s worst case on its
     * background thread.
     *
     * Resolver order: the non-VPN networks' own DNS servers first
     * (from `ConnectivityManager` link properties — on home Wi-Fi
     * that is the router, which knows the LAN and the ISP's view;
     * on cellular it is the carrier's resolver), then the public
     * fallbacks 8.8.8.8 and 1.1.1.1, which answer from any network.
     * The VPN network itself is excluded: its link properties
     * carry the in-tunnel DNS (10.8.0.1), which is dead by
     * definition here. */
    private fun lookupServerAddressOutsideTunnel(rawAddress: String): String? {
        val lastColon = rawAddress.lastIndexOf(':')
        if (lastColon < 0) {
            return null
        }
        val host = rawAddress.substring(0, lastColon)
        val port = rawAddress.substring(lastColon + 1)
        if (host.isBlank() || isIpLiteralAddress(rawAddress)) {
            return null
        }
        val queryId = (SystemClock.elapsedRealtimeNanos() and 0xFFFF).toInt()
        val query = buildDnsQuery(host, queryId) ?: return null
        for (resolver in dnsResolverAddresses()) {
            val response = queryDnsOverProtectedUdp(query, resolver) ?: continue
            val address = parseDnsResponse(response, queryId) ?: continue
            val ip = address.hostAddress ?: continue
            return "$ip:$port"
        }
        return null
    }

    /** Resolver addresses for the outside-tunnel lookup, in try
     * order, capped at [DNS_REFRESH_MAX_RESOLVERS]: the
     * non-VPN networks' DNS servers (at most 2), then 8.8.8.8 and
     * 1.1.1.1. An IP literal never needs a lookup, so `getByName`
     * on the fallbacks cannot do DNS itself. */
    private fun dnsResolverAddresses(): List<InetAddress> {
        val system =
                try {
                    val manager =
                            getSystemService(Context.CONNECTIVITY_SERVICE)
                                    as? ConnectivityManager
                    manager?.allNetworks
                            ?.flatMap { network ->
                                val capabilities =
                                        manager.getNetworkCapabilities(network)
                                if (capabilities?.hasTransport(
                                                NetworkCapabilities.TRANSPORT_VPN
                                        ) == true
                                ) {
                                    emptyList()
                                } else {
                                    manager.getLinkProperties(network)
                                            ?.dnsServers
                                            .orEmpty()
                                }
                            }
                            ?.distinct()
                            ?.take(2)
                } catch (_: Exception) {
                    null
                }
                        .orEmpty()
        val fallbacks =
                listOf("8.8.8.8", "1.1.1.1").mapNotNull { literal ->
                    runCatching { InetAddress.getByName(literal) }.getOrNull()
                }
        return (system + fallbacks).distinct().take(DNS_REFRESH_MAX_RESOLVERS)
    }

    /** One DNS query over a protected UDP socket: `protect()` the
     * socket before sending (abort and return null if it refuses),
     * send the query, wait at most [DNS_REFRESH_ATTEMPT_TIMEOUT_MS]
     * for the reply. Returns the raw response bytes, or null on any
     * failure (protect refused, send failed, timeout, truncated). */
    private fun queryDnsOverProtectedUdp(
            query: ByteArray,
            resolver: InetAddress,
    ): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            socket.soTimeout = DNS_REFRESH_ATTEMPT_TIMEOUT_MS
            if (!protect(socket)) {
                android.util.Log.w(
                        "BondedVPN",
                        "DNS refresh: protect() refused the DNS socket; aborting lookup",
                )
                return null
            }
            socket.send(DatagramPacket(query, query.size, resolver, 53))
            val buffer = ByteArray(512)
            val reply = DatagramPacket(buffer, buffer.size)
            socket.receive(reply)
            reply.data.copyOf(reply.length)
        } catch (e: Exception) {
            android.util.Log.d(
                    "BondedVPN",
                    "DNS refresh: query to $resolver failed: ${e.message}",
            )
            null
        } finally {
            socket?.close()
        }
    }

    private fun startNativeSession(
            server: PairedServerRecord,
            pathCount: Int,
            bindAddresses: List<String>,
    ): Boolean {
        if (shutdownInProgress || vpnInterface == null) {
            android.util.Log.i(
                    "BondedVPN",
                    "Skipping native session start because VPN shutdown is in progress",
            )
            return false
        }

        return try {
            // Use a pre-resolved IP address if available so native code never needs to
            // perform DNS resolution inside an active VPN (which would route through TUN).
            // Precedence: this start's fresh early resolution; then the record's
            // persisted last-good resolution (the only source available to restarts
            // that run while the TUN is up — recovery, network rebind, debug starts —
            // where DNS is unreachable); then the raw configured address.
            // (2026-10-17: restarts that skipped early resolution handed the native
            // worker the bare hostname with the TUN up; every protocol attempt then
            // timed out and the session could never recover on its own.)
            val freshCachedAddress = cachedServerAddress
            val resolvedServerAddr =
                    when {
                        !freshCachedAddress.isNullOrBlank() &&
                                freshCachedAddress != server.publicAddress -> freshCachedAddress
                        server.lastResolvedAddress.isNotBlank() -> server.lastResolvedAddress
                        else -> freshCachedAddress ?: server.publicAddress
                    }
            // DNS refresh (4.116): remember the dial target this
            // start uses, so the monitor thread can compare it
            // against fresh lookups and spot a moved record.
            lastResolvedServerAddr = resolvedServerAddr
            val protocolCsv = server.supportedProtocols.joinToString(",")
            val bindAddressesJson = JSONArray(bindAddresses).toString()
            android.util.Log.i(
                    "BondedVPN",
                    "Starting native session: server=${server.publicAddress}, id=${server.id}, peerShareEnabled=${server.peerShareEnabled}, diagnosticsUploadEnabled=${server.diagnosticsUploadEnabled}, diagnosticsUploadPeriodSecs=${server.diagnosticsUploadPeriodSecs}, resolved=$resolvedServerAddr, protocols=$protocolCsv, pathCount=$pathCount, bindAddresses=$bindAddressesJson",
            )
            val started =
                    nativeStartSession(
                            server.publicAddress,
                            resolvedServerAddr,
                            server.serverIdentityPublicKey,
                            protocolCsv,
                            pathCount,
                            bindAddressesJson,
                            server.peerShareEnabled,
                            server.peerShareBindAddress,
                            server.peerShareAdvertiseIp,
                            server.peerShareMaxConsumers,
                            server.peerShareRelayBandwidthKbps,
                            filesDir.absolutePath,
                            server.diagnosticsUploadEnabled,
                            server.diagnosticsUploadPeriodSecs,
                            appVersionCode(),
                            AppSettingsStore.batterySaver(this),
                            JSONArray(
                                    networkPathManager?.cellularBindAddresses()
                                            .orEmpty()
                            ).toString(),
                            AppSettingsStore.trafficRulesJson(this),
                            deviceModel(),
                    )
            android.util.Log.i("BondedVPN", "nativeStartSession returned: $started")
            if (started) {
                lastNetworkBindingSignature = bindAddressesJson
                // Idle pacing (4.58): the screen receiver only fires
                // on changes, so push the current state now — a
                // session (re)started with the screen already off
                // must pace from the first tick.
                val powerManager =
                        getSystemService(Context.POWER_SERVICE) as? PowerManager
                pushDisplayInteractive(powerManager?.isInteractive ?: true)
                // Doze (4.77): the receiver only fires on changes,
                // so push the current state now — a session
                // (re)started while already dozing must idle from
                // the first tick. isDeviceIdleMode is API 23+; below
                // that the device never dozes, so there is nothing
                // to push (the receiver's broadcast does not exist
                // there either).
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    pushDeviceIdleMode(powerManager?.isDeviceIdleMode ?: false)
                }
                flushPendingOutboundPackets(MAX_PENDING_FLUSH_ON_SESSION_START)
            }
            started
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }

    private fun tryQueueOutboundPacket(packet: ByteArray, length: Int): Boolean {
        return nativeHandleTunOutbound(packet, length)
    }

    private fun enqueuePendingOutboundPacket(packet: ByteArray) {
        synchronized(pendingOutboundLock) {
            if (pendingOutboundPackets.size >= MAX_PENDING_OUTBOUND_PACKETS) {
                pendingOutboundPackets.removeFirst()
            }
            pendingOutboundPackets.addLast(packet)
        }
    }

    private fun pendingOutboundSize(): Int {
        synchronized(pendingOutboundLock) {
            return pendingOutboundPackets.size
        }
    }

    private fun flushPendingOutboundPackets(maxPackets: Int) {
        var flushed = 0
        while (flushed < maxPackets) {
            val next =
                    synchronized(pendingOutboundLock) {
                        if (pendingOutboundPackets.isEmpty()) {
                            null
                        } else {
                            pendingOutboundPackets.removeFirst()
                        }
                    }
                            ?: return

            if (!tryQueueOutboundPacket(next, next.size)) {
                synchronized(pendingOutboundLock) { pendingOutboundPackets.addFirst(next) }
                return
            }

            flushed++
        }
    }

    private fun ensureNetworkPathManager(): AndroidNetworkPathManager {
        return networkPathManager
                ?: AndroidNetworkPathManager(
                                this,
                                onPathCountChanged = { count ->
                                    val manager = networkPathManager
                                    val bindAddresses =
                                            manager?.activeBindAddresses().orEmpty()
                                    val summaries =
                                            manager?.activePathSummaries().orEmpty()
                                    setActiveNetworkPathCount(count)
                                    setActiveNetworkBindings(bindAddresses, summaries)
                                    emitEvent(
                                            "network_paths",
                                            "Active network paths: $count, " +
                                                    "bindAddresses=${JSONArray(bindAddresses)}" +
                                                    ", summaries=${JSONArray(summaries)}"
                                    )
                                    handleNetworkPathChange(count)
                                },
                                onCaptivePortal = { network, binding ->
                                    dispatchCaptivePortal(network, binding)
                                },
                                onTopologyChanged = {
                                    scheduleTunRouteCheck()
                                },
                        )
                        .also { manager -> networkPathManager = manager }
    }

    // ── Captive-portal auto-accept (plan 4.128 slice 1) ──────────

    private fun captiveExecutor(): ScheduledExecutorService =
            captiveExecutor
                    ?: Executors.newSingleThreadScheduledExecutor { runnable ->
                                Thread(runnable, "bonded-captive-portal").apply {
                                    isDaemon = true
                                }
                            }
                            .also { captiveExecutor = it }

    private fun captiveKey(binding: NetworkPathBinding): String {
        val transportName =
                when (binding.transport) {
                    NetworkCapabilities.TRANSPORT_WIFI -> "wifi"
                    NetworkCapabilities.TRANSPORT_ETHERNET -> "ethernet"
                    NetworkCapabilities.TRANSPORT_CELLULAR -> "cellular"
                    else -> "other"
                }
        return "$transportName:${binding.bindAddress ?: "?"}"
    }

    /** Re-check every currently-captive tracked network (session
     * just came up, or the opt-in toggle just turned on). */
    fun rescanCaptivePortals() {
        val manager = networkPathManager ?: return
        for ((network, binding) in manager.captiveNetworks()) {
            dispatchCaptivePortal(network, binding)
        }
    }

    private fun dispatchCaptivePortal(network: Network, binding: NetworkPathBinding) {
        if (shutdownInProgress) return
        val key = captiveKey(binding)
        synchronized(captiveInFlight) {
            if (!captiveInFlight.add(key)) return
        }
        try {
            captiveExecutor().execute {
                try {
                    runCaptiveAttempt(network, key)
                } finally {
                    synchronized(captiveInFlight) { captiveInFlight.remove(key) }
                }
            }
        } catch (_: Exception) {
            synchronized(captiveInFlight) { captiveInFlight.remove(key) }
        }
    }

    private fun runCaptiveAttempt(network: Network, key: String) {
        val manager = networkPathManager ?: return
        val binding = manager.bindingFor(network) ?: return
        val transport =
                when (binding.transport) {
                    NetworkCapabilities.TRANSPORT_WIFI -> CaptiveTransport.WIFI
                    NetworkCapabilities.TRANSPORT_ETHERNET -> CaptiveTransport.ETHERNET
                    NetworkCapabilities.TRANSPORT_CELLULAR -> CaptiveTransport.CELLULAR
                    else -> CaptiveTransport.OTHER
                }
        val eligible =
                captiveEligible(
                        toggleOn = AppSettingsStore.captivePortalAutoAccept(this),
                        sessionUp = running && vpnInterface != null && !shutdownInProgress,
                        transport = transport,
                        captive = binding.captivePortal,
                        validated = binding.validated,
                        wantedPath =
                                binding.bindAddress != null &&
                                        binding.bindAddress in manager.activeBindAddresses(),
                        suspended = binding.suspended,
                )
        // Fetcher for this attempt, kept so the capture path can
        // fetch external scripts over the same network/cookies
        // after the capture gates pass (plan 4.136).
        var attemptFetcher: CaptivePortalFetcher? = null
        val handler =
                CaptivePortalHandler(
                        budget = captiveBudget,
                        clockMs = { System.currentTimeMillis() },
                        sleepMs = { Thread.sleep(it) },
                        isValidated = { manager.isValidated(it) },
                        fetchAndSubmit = { net: Network ->
                            // Budget acquired and gates passed: we are
                            // acting — post the transient notification.
                            postCaptiveNotification(
                                    "Accepting Wi-Fi sign-in\u2026",
                                    timeoutAfterMs = CAPTIVE_ACTING_TIMEOUT_MS,
                            )
                            CaptivePortalFetcher(
                                            net,
                                            isValidated = { manager.isValidated(net) },
                                            isNetworkAlive = {
                                                manager.bindingFor(net) != null
                                            },
                                            logInfo = { message -> diagLogInfo(message) },
                                            onWaiting = {
                                                // Countdown portal: same
                                                // transient notification,
                                                // updated once; the
                                                // outcome/cancel rules
                                                // below are unchanged.
                                                postCaptiveNotification(
                                                        "Waiting for Wi-Fi sign-in\u2026",
                                                        timeoutAfterMs =
                                                                CAPTIVE_ACTING_TIMEOUT_MS,
                                                )
                                            },
                                    )
                                    .also { attemptFetcher = it }
                                    .run()
                        },
                        logInfo = { message -> diagLogInfo(message) },
                        notifyAccepted = { /* outcome notification posted below */ },
                        captureConsent = {
                            // Gates (b)+(c), read fresh: diagnostics
                            // upload enabled for the exact active
                            // record (no preferred-record fallback)
                            // AND the separate capture opt-in.
                            CaptiveCaptureConsent(
                                    diagnosticsUploadEnabled =
                                            activeDeviceId?.let { id ->
                                                PairedServerStore.loadAll(this)
                                                        .firstOrNull { it.id == id }
                                                        ?.diagnosticsUploadEnabled
                                            } ?: false,
                                    captureToggleOn =
                                            AppSettingsStore.captivePortalCapture(this),
                            )
                        },
                        captureSink = { reason, block ->
                            captiveCaptureLog(reason, block)
                        },
                        captureScripts = { page ->
                            attemptFetcher?.fetchCaptureScripts(page) ?: emptyList()
                        },
                )
        val result = handler.onCaptive(network, key, eligible)
        when (result) {
            CaptiveHandlerResult.VALIDATED -> {
                postCaptiveNotification(
                        "Wi-Fi sign-in accepted",
                        timeoutAfterMs = CAPTIVE_VALIDATED_LINGER_MS + 5_000L,
                )
                scheduleCaptiveNotificationCancel(CAPTIVE_VALIDATED_LINGER_MS)
            }
            CaptiveHandlerResult.BAILED,
            CaptiveHandlerResult.SUBMITTED_NOT_VALIDATED -> {
                postCaptiveNotification(
                        "Wi-Fi sign-in needs you \u2014 Bonded didn't accept it",
                        timeoutAfterMs = CAPTIVE_BAIL_LINGER_MS + 5_000L,
                )
                scheduleCaptiveNotificationCancel(CAPTIVE_BAIL_LINGER_MS)
                scheduleCaptiveRetry(network, key)
            }
            CaptiveHandlerResult.BUDGET_DENIED -> {
                // Spacing denial with budget left: the scheduled
                // retry (if any) still owns the next attempt. If
                // none is pending and budget remains, schedule one.
                if (!captiveBudget.exhausted(key)) {
                    scheduleCaptiveRetry(network, key)
                }
            }
            CaptiveHandlerResult.NOT_ELIGIBLE -> {}
        }
    }

    /** Next attempt in ~5 minutes if the network is still captive
     * and budget remains (the handler re-checks every gate). */
    private fun scheduleCaptiveRetry(network: Network, key: String) {
        if (captiveBudget.exhausted(key) || shutdownInProgress) return
        synchronized(captiveInFlight) {
            if (!captiveRetryScheduled.add(key)) return
        }
        try {
            captiveExecutor().schedule(
                    {
                        synchronized(captiveInFlight) { captiveRetryScheduled.remove(key) }
                        val manager = networkPathManager
                        val binding = manager?.bindingFor(network)
                        if (manager != null && binding != null && binding.captivePortal) {
                            dispatchCaptivePortal(network, binding)
                        }
                    },
                    CAPTIVE_RETRY_DELAY_MS,
                    TimeUnit.MILLISECONDS,
            )
        } catch (_: Exception) {
            synchronized(captiveInFlight) { captiveRetryScheduled.remove(key) }
        }
    }

    /** INFO log: logcat plus the native diagnostics ring (via
     * [nativeLogInfo]) so field uploads carry the attempt record.
     * Never page content — host, action label, reason only. */
    private fun diagLogInfo(message: String) {
        android.util.Log.i("BondedVPN", message)
        try {
            nativeLogInfo(message)
        } catch (_: UnsatisfiedLinkError) {}
    }

    /** Redacted bail capture (4.128 slice 2): the full delimited
     * block goes to the diagnostics ring only; logcat (and the
     * ring's INFO line) gets a one-line summary, never the page. */
    private fun captiveCaptureLog(reason: String, block: String) {
        try {
            nativeLogDiagnosticsBlock(block)
        } catch (_: UnsatisfiedLinkError) {}
        diagLogInfo(
                "captive-portal: redacted capture stored in diagnostics " +
                        "reason=$reason bytes=${block.toByteArray(Charsets.UTF_8).size}"
        )
    }

    /**
     * Transient captive-portal notification (fixed ID, updated in
     * place, always cancelled programmatically after a short
     * linger; setTimeoutAfter is the crash-stranding backstop).
     * The INFO log is the durable record. Silently log-only when
     * POST_NOTIFICATIONS is not granted — no permission prompt.
     */
    private fun postCaptiveNotification(text: String, timeoutAfterMs: Long) {
        if (Build.VERSION.SDK_INT >= 33 &&
                        checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
                                PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        try {
            ensureNotificationChannel()
            val tapIntent =
                    PendingIntent.getActivity(
                            this,
                            0,
                            Intent(this, MainActivity::class.java),
                            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                    )
            val notification =
                    NotificationCompat.Builder(this, NOTIFICATION_CHANNEL_ID)
                            .setContentTitle("Bonded")
                            .setContentText(text)
                            .setSmallIcon(R.drawable.ic_notification)
                            .setOngoing(false)
                            .setAutoCancel(true)
                            .setContentIntent(tapIntent)
                            .setTimeoutAfter(timeoutAfterMs)
                            .build()
            getSystemService(NotificationManager::class.java)
                    ?.notify(CAPTIVE_NOTIFICATION_ID, notification)
        } catch (e: Exception) {
            android.util.Log.w("BondedVPN", "captive notification failed: ${e.message}")
        }
    }

    private fun scheduleCaptiveNotificationCancel(delayMs: Long) {
        captiveNotificationCancel?.cancel(false)
        captiveNotificationCancel =
                try {
                    captiveExecutor().schedule(
                            { cancelCaptiveNotification() },
                            delayMs,
                            TimeUnit.MILLISECONDS,
                    )
                } catch (_: Exception) {
                    null
                }
    }

    private fun cancelCaptiveNotification() {
        captiveNotificationCancel?.cancel(false)
        captiveNotificationCancel = null
        try {
            getSystemService(NotificationManager::class.java)
                    ?.cancel(CAPTIVE_NOTIFICATION_ID)
        } catch (_: Exception) {}
    }

    private fun handleNetworkPathChange(count: Int) {
        if (shutdownInProgress) {
            return
        }

        val deviceId = activeDeviceId ?: return
        val manager = networkPathManager ?: return
        // A path change is a new LAN: give peer discovery a 30s
        // continuous burst so a peer on the new network is found
        // without waiting for the next window. No-op when the window
        // scheduler is not running (peer sharing off).
        peerDiscoveryWindow?.burst()
        // Attached subnets may have changed with the path set:
        // refresh local-traffic routes if they went stale (4.135).
        scheduleTunRouteCheck()
        // Re-read the current list inside the lock (never the
        // callback's snapshot): rapid callbacks serialize here, and
        // the last one to run always sends the freshest list, so the
        // worker's final state matches reality even if callbacks
        // arrived out of order.
        synchronized(pathUpdateLock) {
            val bindAddresses = manager.activeBindAddresses()
            val pathSummaries = manager.activePathSummaries()
            setActiveNetworkBindings(bindAddresses, pathSummaries)
            val bindingSignature = JSONArray(bindAddresses).toString()
            if (bindingSignature == lastNetworkBindingSignature) {
                return
            }
            if (sessionStartupInProgress) {
                // The worker isn't listening yet; park the change
                // for the drain that runs when startup completes.
                pendingPathUpdate = bindAddresses
                return
            }
            // Surgical update first: the live worker adds/removes
            // only the changed paths, keeping surviving transports
            // (e.g. the cellular QUIC connection when Wi-Fi dies)
            // exactly as they are — no session restart, no TUN
            // re-handoff.
            if (updatePaths(bindAddresses)) {
                lastNetworkBindingSignature = bindingSignature
                emitEvent(
                        "network_paths",
                        "Updated VPN paths; bindAddresses=${JSONArray(bindAddresses).toString()}, summaries=${JSONArray(pathSummaries).toString()}"
                )
                return
            }
            // No live worker to update (or its channel is closed):
            // fall back to the full stop/start rebind.
            if (networkRebindInProgress) {
                return
            }
            val server = PairedServerStore.findById(this, deviceId) ?: return
            networkRebindInProgress = true
            thread(name = "bonded-network-path-restart", start = true) {
                if (shutdownInProgress) {
                    networkRebindInProgress = false
                    return@thread
                }

                stopNativeSession()
                if (startNativeSession(server, count, bindAddresses)) {
                    rehandoffTunFdAfterSessionRestart()
                    emitEvent(
                            "network_paths",
                            "Rebound VPN session across ${bindAddresses.size.coerceAtLeast(count)} network path(s); bindAddresses=${JSONArray(bindAddresses).toString()}, summaries=${JSONArray(pathSummaries).toString()}"
                    )
                } else {
                    emitEvent("error", "Failed to rebind VPN session after network change")
                }
                networkRebindInProgress = false
            }
        }
    }

    /** Applies a path-set change parked during session startup, if
     * it still differs from what startup just bound. Called right
     * after `sessionStartupInProgress` clears, so a callback racing
     * the drain either parked its change (found here) or took the
     * normal update path (flag already clear). */
    private fun drainPendingPathUpdate() {
        val pending = synchronized(pathUpdateLock) {
            pendingPathUpdate.also { pendingPathUpdate = null }
        } ?: return
        val signature = JSONArray(pending).toString()
        if (signature == lastNetworkBindingSignature) {
            return
        }
        if (updatePaths(pending)) {
            lastNetworkBindingSignature = signature
            emitEvent(
                    "network_paths",
                    "Updated VPN paths after startup; bindAddresses=$signature"
            )
        }
    }

    private fun stopNativeSession() {
        try {
            nativeStopSession()
        } catch (_: UnsatisfiedLinkError) {}
    }

    // Called from Rust/JNI to protect socket FDs from VPN capture.
    @Keep
    fun protectSocketForNative(fd: Int): Boolean {
        return try {
            val protected = protect(fd)
            android.util.Log.i("BondedVPN", "protect(fd=$fd) returned $protected")
            protected
        } catch (e: Exception) {
            android.util.Log.e("BondedVPN", "protect(fd=$fd) threw ${e.message}", e)
            false
        }
    }

    @Keep
    fun bindSocketToNetworkForNative(fd: Int, bindAddress: String): Boolean {
        val manager = networkPathManager ?: return false
        return try {
            val bound = manager.bindSocketToTrackedNetwork(fd, bindAddress)
            android.util.Log.i(
                "BondedVPN",
                "bindSocketToNetworkForNative(fd=$fd, bindAddress=$bindAddress) returned $bound"
            )
            bound
        } catch (e: Exception) {
            android.util.Log.e(
                "BondedVPN",
                "bindSocketToNetworkForNative(fd=$fd, bindAddress=$bindAddress) threw ${e.message}",
                e
            )
            false
        }
    }

    companion object {
        private const val ACTION_START = "com.bonded.bonded_app.vpn.START"
        private const val ACTION_STOP = "com.bonded.bonded_app.vpn.STOP"
        private const val EXTRA_DEVICE_ID = "device_id"
        private const val EXTRA_RUN_IN_BACKGROUND = "run_in_background"
        private const val EXTRA_RESTORE_NOTE = "restore_note"
        private const val NOTIFICATION_CHANNEL_ID = "bonded_vpn_background"
        private const val NOTIFICATION_ID = 1001
        private const val CAPTIVE_NOTIFICATION_ID = 1002
        private const val CAPTIVE_RETRY_DELAY_MS = 5 * 60_000L
        // Covers the 90 s countdown wait + 30 s validation poll +
        // fetch slack; setTimeoutAfter is only the crash backstop,
        // the outcome path cancels programmatically.
        private const val CAPTIVE_ACTING_TIMEOUT_MS = 180_000L
        private const val CAPTIVE_VALIDATED_LINGER_MS = 5_000L
        private const val CAPTIVE_BAIL_LINGER_MS = 20_000L
        private const val INBOUND_IDLE_SLEEP_MS = 1L
        private const val OUTBOUND_POLL_TIMEOUT_MS = 1000
        // Retired-interface drain (4.135): short polls until the
        // old queue is empty, bounded so a busy old fd cannot keep
        // the thread (and interface) alive indefinitely.
        private const val TUN_DRAIN_POLL_TIMEOUT_MS = 50
        private const val TUN_DRAIN_TIMEOUT_MS = 2_000L
        private const val MAX_PENDING_OUTBOUND_PACKETS = 256
        private const val MAX_PENDING_FLUSH_PER_CYCLE = 16
        private const val MAX_PENDING_FLUSH_ON_SESSION_START = 128
        private const val RECOVERY_COOLDOWN_MS = 5000L

        private var nativeLoaded = false

        init {
            try {
                System.loadLibrary("bonded_ffi")
                nativeLoaded = true
            } catch (_: UnsatisfiedLinkError) {
                nativeLoaded = false
            }
        }

        @Volatile private var running = false

        @Volatile private var backgroundRunning = false

        @Volatile private var activeInstance: BondedVpnService? = null

        @Volatile private var statusListener: ((String, String?) -> Unit)? = null

        @Volatile private var lastSessionSnapshot: SessionSnapshot? = null

        // Monotonic timestamp (ms) of the last time the Flutter UI asked
        // for the session snapshot via getSessionSnapshot(). The session
        // monitor thread reads this as its foreground signal: it polls
        // the native snapshot every second while the UI is asking, and
        // backs off to 30 s when the UI has been quiet for 5 s.
        @Volatile private var lastUiStatusRequestMs: Long = 0

        @Volatile private var activeNetworkPathCount: Int = 1

        @Volatile private var activeNetworkBindAddresses: List<String> = emptyList()

        @Volatile private var activeNetworkPathSummaries: List<String> = emptyList()

        /**
         * Start a session. By default this is a user-initiated connect
         * and records desired intent for update-restart restore
         * (4.130, [SessionDesired]) before issuing the start, so the
         * intent survives even if the start then fails. The network
         * test harness passes [markDesired]=false: a test session must
         * not create intent the user never expressed. [restoreNote]
         * is INFO-logged into the diagnostics ring once the session
         * is up.
         */
        fun start(
                context: Context,
                deviceId: String,
                runInBackground: Boolean = false,
                markDesired: Boolean = true,
                restoreNote: String? = null,
        ) {
            if (markDesired) {
                SessionDesired.markDesired(context, deviceId)
            }
            val intent =
                    Intent(context, BondedVpnService::class.java)
                            .setAction(ACTION_START)
                            .putExtra(EXTRA_DEVICE_ID, deviceId)
                            .putExtra(EXTRA_RUN_IN_BACKGROUND, runInBackground)
                            .putExtra(EXTRA_RESTORE_NOTE, restoreNote)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        /**
         * Stop the session. By default this is a user disconnect and
         * clears desired intent (4.130) — including the battery
         * guard's VPN_STOP policy stop, so an update never resurrects
         * a guard-stopped session. The test harness passes
         * [clearDesired]=false so ending a test session does not
         * destroy intent the user expressed earlier. Internal
         * shutdowns (watchdog, error recovery, failed start) never
         * come through here and leave intent untouched.
         */
        fun stop(context: Context, clearDesired: Boolean = true) {
            if (clearDesired) {
                SessionDesired.clearDesired(context)
            }
            val intent = Intent(context, BondedVpnService::class.java).setAction(ACTION_STOP)
            try {
                context.startService(intent)
            } catch (_: Exception) {}
            try {
                context.stopService(Intent(context, BondedVpnService::class.java))
            } catch (_: Exception) {}
        }

        fun isRunning(): Boolean = running

        /** Debug path control (long-press on a path row). False when
         * no service instance or no session is running. */
        fun pausePath(pathIndex: Int, paused: Boolean): Boolean {
            val service = activeInstance ?: return false
            return try {
                service.nativePausePath(pathIndex, paused)
            } catch (_: Exception) {
                false
            }
        }

        /** Manual diagnostics upload (4.137). BLOCKS up to 30 s —
         * call on a spawned thread. 2 (unavailable) when no
         * service instance/session/uploader. */
        fun uploadDiagnosticsNow(): Int {
            val service = activeInstance ?: return 2
            if (!running) return 2
            return try {
                service.nativeUploadDiagnosticsNow()
            } catch (_: Exception) {
                3
            }
        }

        fun resetPath(pathIndex: Int): Boolean {
            val service = activeInstance ?: return false
            return try {
                service.nativeResetPath(pathIndex)
            } catch (_: Exception) {
                false
            }
        }

        /** Diagnostic forced DNS refresh (4.116, adb only): push
         * [address] ("ip:port") straight into the live session, or
         * re-resolve the active server over the protected socket
         * when null. False when no service instance or session is
         * running, a refresh is already in flight, or a supplied
         * address is malformed. */
        fun testDnsRefresh(address: String?): Boolean {
            val service = activeInstance ?: return false
            return try {
                service.runTestDnsRefresh(address)
            } catch (_: Exception) {
                false
            }
        }

        /** Surgical path-set update (an interface appeared or
         * vanished). False when no service instance or no session
         * is running — the caller falls back to a full restart. */
        fun updatePaths(bindAddresses: List<String>): Boolean {
            val service = activeInstance ?: return false
            return try {
                service.nativeUpdatePaths(
                        JSONArray(bindAddresses).toString(),
                        JSONArray(
                                service.networkPathManager?.cellularBindAddresses()
                                        .orEmpty()
                        ).toString(),
                )
            } catch (_: Exception) {
                false
            }
        }

        /** Live traffic-rules update (4.51): hands the running Rust
         * session a new rule table without restarting it. False when
         * no service instance is running — the stored table applies
         * on next connect. */
        fun updateTrafficRules(trafficRulesJson: String): Boolean {
            val service = activeInstance ?: return false
            return try {
                service.nativeUpdateTrafficRules(trafficRulesJson)
            } catch (_: Exception) {
                false
            }
        }

        fun isBackgroundRunning(): Boolean = running && backgroundRunning

        /** Captive-portal re-scan (4.128): the opt-in toggle just
         * turned on and a network may already be sitting captive.
         * No-op when no session is running. */
        fun rescanCaptivePortals() {
            activeInstance?.rescanCaptivePortals()
        }

        /** Local-traffic toggle changed (plan 4.135): apply live
         * via TUN re-establish when a session is running; no-op
         * otherwise (the stored setting applies on next connect). */
        fun refreshLocalTrafficRoutes() {
            activeInstance?.scheduleTunRouteCheck()
        }

        fun protectDatagramSocketForDebug(socket: DatagramSocket): Boolean {
            val service = activeInstance ?: return false
            return try {
                val protected = service.protect(socket)
                android.util.Log.i("BondedVPN", "protect(datagramSocket) returned $protected")
                protected
            } catch (e: Exception) {
                android.util.Log.e("BondedVPN", "protect(datagramSocket) threw ${e.message}", e)
                false
            }
        }

        fun getSessionSnapshot(): Map<String, Any?>? {
            // Record the demand even when no snapshot exists yet: the
            // UI is asking, so the monitor must stay on fast cadence.
            lastUiStatusRequestMs = SystemClock.elapsedRealtime()
            val snapshot = lastSessionSnapshot ?: return null
            return mapOf(
                    "state" to snapshot.state,
                    "serverAddress" to snapshot.serverAddress,
                    "activeTransport" to snapshot.activeTransport,
                    "transportCount" to snapshot.transportCount,
                    "peerRelayCount" to snapshot.peerRelayCount,
                    "outboundPackets" to snapshot.outboundPackets,
                    "inboundPackets" to snapshot.inboundPackets,
                    "outboundBytes" to snapshot.outboundBytes,
                    "inboundBytes" to snapshot.inboundBytes,
                    "relayedUpBytes" to snapshot.relayedUpBytes,
                    "relayedDownBytes" to snapshot.relayedDownBytes,
                    "relayedPeers" to snapshot.relayedPeers.map(::relayedPeerStatToMap),
                    "heartbeatPingsSent" to snapshot.heartbeatPingsSent,
                    "relayTasksStarted" to snapshot.relayTasksStarted,
                    "relayTasksEnded" to snapshot.relayTasksEnded,
                    "connectedAtMs" to snapshot.connectedAtMs,
                    "lastError" to snapshot.lastError,
                    "peerShareError" to snapshot.peerShareError,
                    "interception" to
                            snapshot.interception?.let { warning ->
                                mapOf<String, Any?>(
                                        "pathIndex" to warning.pathIndex,
                                        "detail" to warning.detail,
                                        "atMs" to warning.atMs,
                                )
                            },
                    "networkPathCount" to activeNetworkPathCount,
                    "networkBindAddresses" to activeNetworkBindAddresses,
                    "networkPathSummaries" to activeNetworkPathSummaries,
                    "paths" to snapshot.paths.map(::sessionPathStatToMap),
            )
        }

        /** Battery profile for the Diagnostics screen (plan 4.46).
         * Live rates + persisted aggregates while the service runs;
         * aggregates only (from the persisted file) when it does not.
         * Null only when there is no data at all yet. */
        fun getBatteryProfile(context: Context): Map<String, Any?>? {
            val service = activeInstance
            if (service != null) {
                return service.batteryProfiler?.profileForUi()
            }
            val aggregates = BatteryProfiler.loadPersistedAggregates(context)
            if (aggregates.isEmpty()) return null
            return mapOf(
                    "live" to false,
                    "chargeCounterAvailable" to null,
                    "windowMs" to BatteryProfileMath.HOUR_MS,
                    "windowSamples" to 0,
                    "windowStartMs" to null,
                    "mahPerHour" to null,
                    "cpuMsPerHour" to null,
                    "wakeupsPerHour" to null,
                    "currentUa" to null,
                    "capacityPct" to null,
                    "segments" to emptyMap<String, Double?>(),
                    "segmentSamples" to emptyMap<String, Int>(),
                    "totalSamples" to 0,
                    "aggregates" to
                            aggregates.map { agg ->
                                mapOf<String, Any?>(
                                        "hourStartMs" to agg.hourStartMs,
                                        "samples" to agg.sampleCount,
                                        "mahPerHour" to agg.mahPerHour,
                                        "cpuMsPerHour" to agg.cpuMsPerHour,
                                        "wakeupsPerHour" to agg.wakeupsPerHour,
                                        "segments" to agg.segments,
                                )
                            },
            )
        }

        fun setStatusListener(listener: ((String, String?) -> Unit)?) {
            statusListener = listener
        }

        private fun setSessionSnapshot(snapshot: SessionSnapshot?) {
            lastSessionSnapshot = snapshot
        }

        private fun setActiveNetworkPathCount(count: Int) {
            activeNetworkPathCount = count
        }

        private fun setActiveNetworkBindings(bindAddresses: List<String>, summaries: List<String>) {
            activeNetworkBindAddresses = bindAddresses
            activeNetworkPathSummaries = summaries
        }

        private fun emitEvent(type: String, message: String?) {
            statusListener?.invoke(type, message)
        }
    }
}

// Poll revents classification for the outbound TUN loop (4.78):
// POLLERR / POLLHUP / POLLNVAL mean the TUN fd is dead and the
// loop must exit; anything else (POLLIN, or 0 on a spurious wake)
// means the fd is still alive. The dead mask is a parameter
// because the unit-test android.jar stubs OsConstants fields to 0 —
// production passes the default (real OsConstants on device) and
// the test passes the literal Linux poll(2) mask.
internal fun isTunFdDead(
        revents: Short,
        deadMask: Int = OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL
): Boolean {
    return (revents.toInt() and deadMask) != 0
}
