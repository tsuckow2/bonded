import 'package:bonded_app/models/grade_scoring.dart';
import 'package:flutter_test/flutter_test.dart';

/// Display formatting for per-transport grades (plan 4.50).
///
/// 4.117 slice 7: `grade_scoring.dart` is a thin display formatter
/// only — the scoring functions (latency/stability/loss/bandwidth,
/// the rebalanced total) and the histogram helpers are deleted with
/// the Dart tracker; the Rust core (`bonded-core/src/grade.rs`)
/// is the single producer and its unit tests pin the rules. What
/// remains pinned here is what the detail view renders: the letter
/// bands and the duration formatter. The letter-band tests also
/// cover the fallback `TransportGrade.fromMap` uses when the
/// snapshot's grade carries no letter.
void main() {
  group('letter bands', () {
    test('letter bands: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F', () {
      expect(letterForScore(100), 'A');
      expect(letterForScore(90), 'A');
      expect(letterForScore(89), 'B');
      expect(letterForScore(80), 'B');
      expect(letterForScore(79), 'C');
      expect(letterForScore(70), 'C');
      expect(letterForScore(69), 'D');
      expect(letterForScore(60), 'D');
      expect(letterForScore(59), 'F');
      expect(letterForScore(0), 'F');
    });
  });

  group('formatters', () {
    test('formatSampledFor', () {
      expect(formatSampledFor(const Duration(seconds: 5)), '5s');
      expect(formatSampledFor(const Duration(minutes: 3, seconds: 12)), '3m 12s');
      expect(formatSampledFor(const Duration(hours: 2, minutes: 5)), '2h 5m');
    });
  });
}
