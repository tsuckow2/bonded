import 'package:bonded_app/models/session_status.dart';
import 'package:bonded_app/widgets/session_charts.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('LossHistory (4.131)', () {
    test('samples align on one time axis, absent legs gap', () {
      final history = LossHistory();
      history.sample({
        'direct:10.0.0.2': (label: 'Wi-Fi', rate: 0.01),
        'direct:10.0.0.3': (label: 'Cellular', rate: 0.06),
      });
      // Wi-Fi leg removed: its series gaps, never compresses, and
      // cellular samples stay attributed to cellular.
      history.sample({'direct:10.0.0.3': (label: 'Cellular', rate: 0.02)});
      // Wi-Fi returns (same bind address): same series resumes.
      history.sample({
        'direct:10.0.0.2': (label: 'Wi-Fi', rate: 0.0),
        'direct:10.0.0.3': (label: 'Cellular', rate: null),
      });
      final series = {for (final s in history.series) s.key: s};
      expect(series['direct:10.0.0.2']!.samples, [0.01, null, 0.0]);
      expect(series['direct:10.0.0.3']!.samples, [0.06, 0.02, null]);
      expect(series['direct:10.0.0.2']!.current, 0.0);
      expect(series['direct:10.0.0.3']!.current, isNull);
    });

    test('a leg first seen mid-history backfills with gaps', () {
      final history = LossHistory();
      history.sample({'a': (label: 'A', rate: 0.01)});
      history.sample({'a': (label: 'A', rate: 0.01)});
      history.sample({
        'a': (label: 'A', rate: 0.01),
        'b': (label: 'B', rate: 0.05),
      });
      final series = {for (final s in history.series) s.key: s};
      expect(series['b']!.samples, [null, null, 0.05]);
    });

    test('capacity caps retention at ~5 min of 2 s polls', () {
      final history = LossHistory();
      for (var i = 0; i < LossHistory.capacity + 50; i++) {
        history.sample({'a': (label: 'A', rate: i / 1000)});
      }
      final samples = history.series.single.samples;
      expect(samples.length, LossHistory.capacity);
      expect(samples.last, (LossHistory.capacity + 49) / 1000);
    });

    test('absent all-gap series is dropped, present unmeasured kept', () {
      final history = LossHistory();
      history.sample({'wg': (label: 'WireGuard', rate: null)});
      // Present but unmeasured (WireGuard): kept, reads as gap.
      expect(history.series.single.samples, [null]);
      for (var i = 0; i < LossHistory.capacity; i++) {
        history.sample({'other': (label: 'Other', rate: 0.0)});
      }
      expect(
        history.series.map((s) => s.key),
        isNot(contains('wg')),
        reason: 'aged-out absent series must not accumulate',
      );
    });

    test('clear resets for a new session', () {
      final history = LossHistory();
      history.sample({'a': (label: 'A', rate: 0.01)});
      history.clear();
      expect(history.isEmpty, isTrue);
      history.sample({'b': (label: 'B', rate: 0.02)});
      expect(history.series.single.samples, [0.02]);
    });
  });

  group('PathStat.lossHistoryKey (4.131)', () {
    PathStat path(Map<String, dynamic> map) => PathStat.fromMap({
      'outboundBytes': 0,
      'inboundBytes': 0,
      'lastRttMs': 0,
      ...map,
    });

    test('direct legs key by bind address, not position', () {
      final wifi = path({
        'pathIndex': 1,
        'kind': 'QUIC',
        'bindAddress': '192.168.1.140',
      });
      expect(wifi.lossHistoryKey, 'direct:192.168.1.140');
      // Same network re-dialed as another kind keeps its series.
      final wifiWss = path({
        'pathIndex': 0,
        'kind': 'WebSocketTls',
        'bindAddress': '192.168.1.140',
      });
      expect(wifiWss.lossHistoryKey, wifi.lossHistoryKey);
    });

    test('unbound direct legs fall back to path index', () {
      final unbound = path({'pathIndex': 2, 'kind': 'QUIC'});
      expect(unbound.lossHistoryKey, 'direct-path:2');
    });

    test('peer legs key by stable leg id; renewal is a new series', () {
      final leg = path({'kind': 'QUIC', 'peerId': 'peerkey', 'peerLegId': 7});
      expect(leg.peerLegId, 7);
      expect(leg.lossHistoryKey, 'peer-leg:7');
      final renewed = path({
        'kind': 'QUIC',
        'peerId': 'peerkey',
        'peerLegId': 8,
      });
      expect(renewed.lossHistoryKey, isNot(leg.lossHistoryKey));
      // Old snapshot without the field: peer+kind+seen fallback.
      final legacy = path({'kind': 'QUIC', 'peerId': 'peerkey'});
      expect(legacy.peerLegId, isNull);
      expect(legacy.lossHistoryKey, 'peer:peerkey:QUIC:');
    });
  });

  testWidgets('LossChart renders series, legend and threshold labels', (
    tester,
  ) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: LossChart(
            series: [
              LossSeries(
                key: 'a',
                label: 'Wi-Fi · QUIC',
                samples: [0.0, 0.06, null, 0.02],
              ),
              LossSeries(
                key: 'b',
                label: 'Cellular · QUIC',
                samples: [null, null, null, null],
              ),
            ],
          ),
        ),
      ),
    );
    expect(find.text('Wi-Fi · QUIC'), findsOneWidget);
    expect(find.text('Cellular · QUIC'), findsOneWidget);
    // Current values: measured leg shows its rate, unmeasured
    // shows the em-dash token, never a fabricated 0.
    expect(find.text('2.0% lost (10s)'), findsOneWidget);
    expect(find.text('— lost (10s)'), findsOneWidget);
    // Sustained-duplication threshold reference labels.
    expect(find.text('5%'), findsOneWidget);
    expect(find.text('1%'), findsOneWidget);
    expect(lossDupOnRate, 0.05);
    expect(lossDupOffRate, 0.01);
  });
}
