import 'grade_scoring.dart';

/// Per-transport grading (plan 4.50).
///
/// 4.117 slice 2: the Rust core (`bonded_core::grade`) is now the
/// single producer — grades arrive per path in the snapshot JSON
/// and are parsed here ([TransportGrade.fromMap]); nothing records
/// grades in Dart anymore, and nothing pushes grades to Rust.
/// 4.117 slice 7: the Dart tracker ([TransportGradeTracker],
/// deleted with this note) is gone, and with it the
/// `session_status.dart` import — the import cycle between the two
/// files is resolved. The scoring rules below describe the grade
/// this parses; the core port mirrors them exactly, including the
/// 4.86 prior, and the core's unit tests pin them.
///
/// The user corrected 4.47: grades belong on the TRANSPORTS
/// (per path), not the session. The session-grade card was removed
/// (2026-11-17); each path gets its own grade from its OWN
/// metrics, accumulated from the same snapshot stream the home
/// screen already polls — no new timers, wakeups, permissions,
/// or server changes, and no Rust/Kotlin changes: every input
/// (RTT, QUIC loss, PING counters, byte counters) already arrives
/// per path in the snapshot.
///
/// Rubric (weights sum to 100):
///
/// * Latency (30): this path's median RTT. 100 at ≤ 50 ms,
///   0 at ≥ 500 ms, linear — the shared scoring function, reused.
/// * Stability (30): this path's flaps per hour — its QUIC PING
///   counter dropping (a re-dial restarts it from zero) or the
///   path rejoining after being inactive. Max 1 event per sample.
///   100 at 0/h, 0 at ≥ 12/h, linear — the shared scoring
///   function, reused.
///   Only scored after ≥ 60 s of sampled time for that path.
/// * Loss (20): this path's QUIC loss rate (lost / sent, from
///   the 4.49 counters). 100 at ≤ 0.1%, 0 at ≥ 10%, linear.
///   Only scored after ≥ 100 packets sent: a smaller denominator
///   is not a measurement. Non-QUIC paths never observe loss and
///   never get a loss score — never a fabricated 0.
/// * Bandwidth (20): 100 UNLESS saturation is observed — the
///   user-directed rule. Absolute throughput is NOT scored: a
///   lightly-used path is not a slow path. A window counts as
///   active when bytes moved in it; it counts as saturated when,
///   under that load, RTT inflates against the path's own
///   low-water mark (≥ 1.5× and ≥ +100 ms) or the interval loss
///   rate spikes (≥ 5% over ≥ 20 packets sent). Score =
///   100 × (1 − saturated / active). Only scored after ≥ 10
///   active windows: before that there is nothing to judge, so
///   the component is excluded (not assumed 100 with no data).
///   NOT implemented: throughput plateauing while demand exists —
///   there is no demand signal in the snapshot (no per-path queue
///   depth), so a plateau cannot be distinguished from light use.
///   RTT inflation and loss spikes under load are the observable
///   saturation signals we have.
///
/// Every component is optional at runtime: no data yet →
/// excluded, total rebalances proportionally over the components
/// that do have data (total = Σ w·s / Σ w). The detail view shows
/// each sub-score and its measurement, so the grade is explainable.
/// Letters: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F, no
/// plus/minus — reused from the shared scoring primitives.
///
/// Exploration prior (4.86): a transport with insufficient data
/// — not enough traffic to measure loss or bandwidth — grades 99,
/// not its thin measured total. An idle leg would otherwise grade
/// low on RTT alone (a peer relay at 300 ms scores ~44) and never
/// win traffic in BestTransport, so it never gathers the data
/// that would raise it: the feedback loop. 99 is just below a
/// known-perfect 100 and above most known-worse, so the leg gets
/// tried, gathers data, and then earns a real grade. The prior is
/// marked on the grade ([TransportGrade.isPrior]) and explained
/// in the detail view; it ends as soon as the transport meets
/// either traffic threshold (≥ 100 packets sent for loss, or
/// ≥ 10 active windows for bandwidth).
///
/// Sampling limits: the grade only sees what the snapshot stream
/// backgrounded, home screen left) are skipped as unknown time;
/// flaps and saturation between samples are missed at that
/// cadence. Medians come from the shared RTT histogram buckets;
/// the detail view shows the band, never a fake-precise number.
class TransportGrade {
  /// Rounded 0–100 total over the components that have data.
  final int total;

  /// A, B, C, D, or F: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F.
  final String letter;

  /// Sub-scores 0–100, null when the component has no data yet.
  final double? latencyScore;
  final double? stabilityScore;
  final double? lossScore;
  final double? bandwidthScore;

  /// The measurement behind each sub-score, for the detail view.
  /// Null alongside a null score.
  final String? latencyDetail;
  final String? stabilityDetail;
  final String? lossDetail;
  final String? bandwidthDetail;

  /// Sampled time the grade covers for this path, and how many
  /// snapshot intervals contributed.
  final Duration sampledFor;
  final int sampleCount;

  /// True when the total is the 99 exploration prior (plan 4.86),
  /// not a measured grade: the transport has not yet carried
  /// enough traffic to measure loss or bandwidth, so it is graded
  /// 99 — just below a known-perfect 100, above most known-worse —
  /// so BestTransport tries it and it gathers data. The sub-scores
  /// are still the honest measurements (they may show what little
  /// data exists); only the total is the prior. Once the transport
  /// carries enough traffic the grade becomes measured.
  final bool isPrior;

  const TransportGrade({
    required this.total,
    required this.letter,
    required this.latencyScore,
    required this.stabilityScore,
    required this.lossScore,
    required this.bandwidthScore,
    required this.latencyDetail,
    required this.stabilityDetail,
    required this.lossDetail,
    required this.bandwidthDetail,
    required this.sampledFor,
    required this.sampleCount,
    this.isPrior = false,
  });

  /// Parse a grade from the snapshot's per-path `grade` object
  /// (4.117 slice 2): the core producer's total, letter,
  /// sub-scores, and the measurements behind them. The detail
  /// strings are formatted here from the measurements, exactly as
  /// before — the detail view is unchanged.
  /// Returns null when the map is null (the path has no samples
  /// yet — a leg that just appeared, a renewal included).
  static TransportGrade? fromMap(Map<dynamic, dynamic>? map) {
    if (map == null) return null;
    final total = (map['total'] as num?)?.toInt() ?? 0;
    final latencyScore = (map['latencyScore'] as num?)?.toDouble();
    final stabilityScore = (map['stabilityScore'] as num?)?.toDouble();
    final lossScore = (map['lossScore'] as num?)?.toDouble();
    final bandwidthScore = (map['bandwidthScore'] as num?)?.toDouble();
    final sampledMs = (map['sampledMs'] as num?)?.toInt() ?? 0;
    final sampleCount = (map['sampleCount'] as num?)?.toInt() ?? 0;
    final rttBucket = (map['rttBucket'] as num?)?.toInt();
    final flapEvents = (map['flapEvents'] as num?)?.toInt() ?? 0;
    final lostPackets = (map['lostPackets'] as num?)?.toInt() ?? 0;
    final sentPackets = (map['sentPackets'] as num?)?.toInt() ?? 0;
    final activeWindows = (map['activeWindows'] as num?)?.toInt() ?? 0;
    final saturatedWindows =
        (map['saturatedWindows'] as num?)?.toInt() ?? 0;

    final latencyDetail =
        rttBucket == null ? null : rttBandLabel(rttBucket);
    String? stabilityDetail;
    if (stabilityScore != null) {
      final hours = sampledMs / 3600000;
      final rate = hours > 0 ? flapEvents / hours : 0.0;
      stabilityDetail =
          '$flapEvents flap${flapEvents == 1 ? '' : 's'} · '
          '${rate.toStringAsFixed(1)}/h';
    }
    String? lossDetail;
    if (lossScore != null) {
      final rate = sentPackets > 0 ? lostPackets / sentPackets : 0.0;
      lossDetail =
          '${(rate * 100).toStringAsFixed(1)}% lost · '
          '$lostPackets/$sentPackets packets';
    }
    String? bandwidthDetail;
    if (bandwidthScore != null) {
      bandwidthDetail = saturatedWindows > 0
          ? '$saturatedWindows of $activeWindows '
              'active windows saturated'
          : 'no saturation in $activeWindows active windows';
    }

    return TransportGrade(
      total: total,
      letter: (map['letter'] as String?) ?? letterForScore(total),
      latencyScore: latencyScore,
      stabilityScore: stabilityScore,
      lossScore: lossScore,
      bandwidthScore: bandwidthScore,
      latencyDetail: latencyDetail,
      stabilityDetail: stabilityDetail,
      lossDetail: lossDetail,
      bandwidthDetail: bandwidthDetail,
      sampledFor: Duration(milliseconds: sampledMs),
      sampleCount: sampleCount,
      isPrior: map['isPrior'] == true,
    );
  }
}

