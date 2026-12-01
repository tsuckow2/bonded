/// Display formatting for per-transport grades (plan 4.50).
///
/// 4.117 slice 7: this file is now a thin display formatter over
/// the snapshot's grades ONLY. The grade computation used to live
/// here (the scoring functions) and in `transport_grade.dart`
/// (the tracker); since slice 2 the Rust core
/// (`crates/bonded-core/src/grade.rs`) is the single producer and
/// grades arrive per path in the snapshot JSON, parsed by
/// `TransportGrade.fromMap`. The scoring functions, the weighted
/// total, the histogram helpers, and the Dart tracker are deleted —
/// the core's unit tests pin the rules now, so there is no second
/// copy left to drift. What remains here is what the detail view
/// needs to render a grade it did not compute: the letter bands,
/// the RTT band label, and the duration format.
///
/// These were originally written for the 4.47 session-grade card,
/// which Tom removed (2026-11-17): grades belong on the transports,
/// not the session.
library;

/// Letter bands: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F.
String letterForScore(int total) {
  if (total >= 90) return 'A';
  if (total >= 80) return 'B';
  if (total >= 70) return 'C';
  if (total >= 60) return 'D';
  return 'F';
}

/// RTT histogram buckets (ms). Upper bounds [50, 100, 200, 350,
/// 500, ∞]; the band label names the bucket the core's median
/// falls in — the grade shows the band, never a fake-precise number.
const rttBounds = [50, 100, 200, 350, 500];

String rttBandLabel(int bucket) {
  if (bucket == 0) return 'median ≤ 50 ms';
  if (bucket >= rttBounds.length) return 'median > 500 ms';
  return 'median ${rttBounds[bucket - 1]}–${rttBounds[bucket]} ms';
}

/// "3m 12s" style duration for the grade's sample line.
String formatSampledFor(Duration duration) {
  final totalSeconds = duration.inSeconds;
  final hours = totalSeconds ~/ 3600;
  final minutes = (totalSeconds % 3600) ~/ 60;
  final seconds = totalSeconds % 60;
  if (hours > 0) return '${hours}h ${minutes}m';
  if (minutes > 0) return '${minutes}m ${seconds}s';
  return '${seconds}s';
}
