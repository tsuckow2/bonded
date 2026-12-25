import 'package:flutter/material.dart';

import '../models/session_status.dart' show formatLossRate;

/// One throughput sample: bytes/sec in each direction at a point in time.
class RateSample {
  final double downBps;
  final double upBps;
  const RateSample(this.downBps, this.upBps);
}

/// Rolling throughput chart (download teal, upload orange) drawn with a
/// plain CustomPaint — no chart dependency, values are simple polylines
/// over the sampled window.
class ThroughputChart extends StatelessWidget {
  final List<RateSample> samples;
  final double height;

  const ThroughputChart({super.key, required this.samples, this.height = 96});

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(
        painter: _ThroughputPainter(
          samples,
          downColor: Colors.teal,
          upColor: Colors.orange,
          gridColor: Colors.grey.withAlpha(60),
        ),
      ),
    );
  }
}

class _ThroughputPainter extends CustomPainter {
  final List<RateSample> samples;
  final Color downColor;
  final Color upColor;
  final Color gridColor;

  _ThroughputPainter(
    this.samples, {
    required this.downColor,
    required this.upColor,
    required this.gridColor,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 1;
    for (var i = 1; i <= 3; i++) {
      final y = size.height * i / 4;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }
    if (samples.length < 2) return;

    var maxValue = 1.0;
    for (final sample in samples) {
      if (sample.downBps > maxValue) maxValue = sample.downBps;
      if (sample.upBps > maxValue) maxValue = sample.upBps;
    }

    void drawSeries(double Function(RateSample) pick, Color color) {
      final path = Path();
      for (var i = 0; i < samples.length; i++) {
        final x = size.width * i / (samples.length - 1);
        final y = size.height - (pick(samples[i]) / maxValue) * size.height;
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      final line = Paint()
        ..color = color
        ..strokeWidth = 1.8
        ..style = PaintingStyle.stroke;
      canvas.drawPath(path, line);

      // Soft fill under the line.
      final fill = Path.from(path)
        ..lineTo(size.width, size.height)
        ..lineTo(0, size.height)
        ..close();
      canvas.drawPath(fill, Paint()..color = color.withAlpha(36));
    }

    drawSeries((s) => s.downBps, downColor);
    drawSeries((s) => s.upBps, upColor);
  }

  @override
  bool shouldRepaint(covariant _ThroughputPainter oldDelegate) => true;
}

/// Rolling single-series line chart for the active path's RTT (ms).
class RttChart extends StatelessWidget {
  final List<double> samplesMs;
  final double height;

  const RttChart({super.key, required this.samplesMs, this.height = 64});

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      width: double.infinity,
      child: CustomPaint(
        painter: _RttPainter(
          samplesMs,
          color: Colors.indigo,
          gridColor: Colors.grey.withAlpha(60),
        ),
      ),
    );
  }
}

class _RttPainter extends CustomPainter {
  final List<double> samples;
  final Color color;
  final Color gridColor;

  _RttPainter(this.samples, {required this.color, required this.gridColor});

  @override
  void paint(Canvas canvas, Size size) {
    final gridPaint = Paint()
      ..color = gridColor
      ..strokeWidth = 1;
    for (var i = 1; i <= 2; i++) {
      final y = size.height * i / 3;
      canvas.drawLine(Offset(0, y), Offset(size.width, y), gridPaint);
    }
    // Only plot real measurements (0 = none yet).
    final points = samples.where((v) => v > 0).toList();
    if (points.length < 2) return;

    var maxValue = 50.0;
    for (final value in points) {
      if (value > maxValue) maxValue = value;
    }

    final path = Path();
    for (var i = 0; i < points.length; i++) {
      final x = size.width * i / (points.length - 1);
      final y = size.height - (points[i] / maxValue) * (size.height - 4) - 2;
      if (i == 0) {
        path.moveTo(x, y);
      } else {
        path.lineTo(x, y);
      }
    }
    canvas.drawPath(
      path,
      Paint()
        ..color = color
        ..strokeWidth = 1.8
        ..style = PaintingStyle.stroke,
    );
  }

  @override
  bool shouldRepaint(covariant _RttPainter oldDelegate) => true;
}

/// Sustained-duplication thresholds from the Rust adaptive policy
/// (`crates/bonded-core/src/adaptive.rs`, 4.121 slice 5):
/// `SUSTAINED_DUP_ON_RATE` (5%) and `SUSTAINED_DUP_OFF_RATE` (1%).
/// The loss graph draws reference lines at exactly these rates so
/// the picture reads against the policy that consumes the same
/// windowed rate. Keep in sync with the core constants.
const double lossDupOnRate = 0.05;
const double lossDupOffRate = 0.01;

/// One leg's windowed loss history: [samples] are `retransRate10s`
/// fractions (0–1) in poll order, null where the leg had no
/// measurement (idle / unmeasured / absent) — a gap in the line,
/// never a fabricated 0.
class LossSeries {
  final String key;
  final String label;
  final List<double?> samples;
  const LossSeries({
    required this.key,
    required this.label,
    required this.samples,
  });

  /// The latest sample (may be null = currently unmeasured).
  double? get current => samples.isEmpty ? null : samples.last;
}

/// Per-leg loss history buffer (4.131), the loss counterpart of the
/// home screen's latency samples: sampled once per Details poll
/// (2 s), [capacity] samples ≈ 5 minutes. Series are keyed by
/// stable leg identity (`PathStat.lossHistoryKey`), never by list
/// position, so a leg removal/reorder cannot misattribute samples
/// (4.127). Every poll appends one slot to every known series —
/// the leg's rate, or null when it is absent/unmeasured — so all
/// series share one time axis and an absent leg gaps instead of
/// compressing. A series that has aged to all-null while absent is
/// dropped, bounding the map over a long session.
class LossHistory {
  /// 150 samples at the Details screen's 2 s poll ≈ 5 minutes.
  static const int capacity = 150;

  final Map<String, List<double?>> _samples = {};
  final Map<String, String> _labels = {};
  int _ticks = 0;

  bool get isEmpty => _samples.isEmpty;

  /// Series in first-seen order, labels as of the latest poll.
  List<LossSeries> get series => [
    for (final entry in _samples.entries)
      LossSeries(
        key: entry.key,
        label: _labels[entry.key] ?? entry.key,
        samples: List.unmodifiable(entry.value),
      ),
  ];

  /// Record one poll: [legs] maps stable leg key to its label and
  /// current windowed rate (null = unmeasured this poll).
  void sample(Map<String, ({String label, double? rate})> legs) {
    for (final entry in legs.entries) {
      _labels[entry.key] = entry.value.label;
      // A leg first seen mid-history backfills with gaps so its
      // samples line up on the shared time axis.
      _samples.putIfAbsent(
        entry.key,
        () => List<double?>.filled(_ticks, null, growable: true),
      );
    }
    for (final entry in _samples.entries) {
      entry.value.add(legs[entry.key]?.rate);
      if (entry.value.length > capacity) entry.value.removeAt(0);
    }
    _ticks = _ticks < capacity ? _ticks + 1 : capacity;
    // Drop absent series that have aged out to all gaps.
    final agedOut = [
      for (final entry in _samples.entries)
        if (!legs.containsKey(entry.key) &&
            entry.value.every((sample) => sample == null))
          entry.key,
    ];
    for (final key in agedOut) {
      _samples.remove(key);
      _labels.remove(key);
    }
  }

  void clear() {
    _samples.clear();
    _labels.clear();
    _ticks = 0;
  }
}

/// Series colours, shared by the chart lines and the legend dots.
/// Index is first-seen order within one history.
Color lossSeriesColor(int index) {
  const palette = <Color>[
    Colors.teal,
    Colors.orange,
    Colors.indigo,
    Colors.pink,
    Colors.green,
    Colors.brown,
    Colors.cyan,
    Colors.deepPurple,
  ];
  return palette[index % palette.length];
}

/// Per-leg windowed loss chart (4.131): one line per leg over the
/// sampled history, gaps where a leg was unmeasured, with dashed
/// reference lines at the sustained-duplication thresholds
/// ([lossDupOnRate] red, [lossDupOffRate] grey). The y scale starts
/// at 6% so both thresholds are always visible and only grows when
/// a leg exceeds it.
class LossChart extends StatelessWidget {
  final List<LossSeries> series;
  final double height;

  /// Draw the sustained-duplication threshold lines (leg loss
  /// only; inner-TCP rates have no policy thresholds yet, 4.132,
  /// so their chart draws none rather than inventing some).
  final bool showThresholds;

  /// Y-axis floor. Leg loss floors at 6% so both thresholds stay
  /// visible; inner-TCP rates typically live under 1%, so their
  /// chart floors lower.
  final double floorRate;

  /// Legend value formatter; leg loss uses the "x% lost (10s)"
  /// token, inner-TCP series pass a plain percent.
  final String Function(double?) formatValue;

  const LossChart({
    super.key,
    required this.series,
    this.height = 96,
    this.showThresholds = true,
    this.floorRate = 0.06,
    this.formatValue = formatLossRate,
  });

  /// Y-axis top: at least [floorRate], else the largest sample.
  double get _maxRate {
    var maxRate = floorRate;
    for (final leg in series) {
      for (final sample in leg.samples) {
        if (sample != null && sample > maxRate) maxRate = sample;
      }
    }
    return maxRate;
  }

  @override
  Widget build(BuildContext context) {
    final maxRate = _maxRate;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        SizedBox(
          height: height,
          width: double.infinity,
          child: Stack(
            children: [
              Positioned.fill(
                child: CustomPaint(
                  painter: _LossPainter(
                    series,
                    maxRate: maxRate,
                    showThresholds: showThresholds,
                  ),
                ),
              ),
              if (showThresholds) ...[
                _thresholdLabel(lossDupOnRate, maxRate, Colors.red),
                _thresholdLabel(lossDupOffRate, maxRate, Colors.grey),
              ],
            ],
          ),
        ),
        const SizedBox(height: 6),
        for (var i = 0; i < series.length; i++)
          Padding(
            padding: const EdgeInsets.only(top: 2),
            child: Row(
              children: [
                Container(
                  width: 10,
                  height: 10,
                  decoration: BoxDecoration(
                    color: lossSeriesColor(i),
                    shape: BoxShape.circle,
                  ),
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    series[i].label,
                    style: const TextStyle(fontSize: 13),
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                Text(
                  formatValue(series[i].current),
                  style: const TextStyle(
                    fontSize: 13,
                    fontWeight: FontWeight.bold,
                  ),
                ),
              ],
            ),
          ),
      ],
    );
  }

  Widget _thresholdLabel(double rate, double maxRate, Color color) {
    // Fraction of the chart height above the baseline, matching
    // the painter's y mapping.
    final fraction = rate / maxRate;
    return Positioned(
      right: 0,
      bottom: height * fraction,
      child: Text(
        '${(rate * 100).toStringAsFixed(0)}%',
        style: TextStyle(fontSize: 10, color: color),
      ),
    );
  }
}

class _LossPainter extends CustomPainter {
  final List<LossSeries> series;
  final double maxRate;
  final bool showThresholds;

  _LossPainter(
    this.series, {
    required this.maxRate,
    this.showThresholds = true,
  });

  double _y(double rate, Size size) =>
      size.height - (rate / maxRate) * size.height;

  void _dashedLine(Canvas canvas, Size size, double rate, Color color) {
    final paint = Paint()
      ..color = color.withAlpha(160)
      ..strokeWidth = 1;
    final y = _y(rate, size);
    const dash = 6.0;
    const gap = 4.0;
    for (var x = 0.0; x < size.width; x += dash + gap) {
      canvas.drawLine(Offset(x, y), Offset(x + dash, y), paint);
    }
  }

  @override
  void paint(Canvas canvas, Size size) {
    if (showThresholds) {
      _dashedLine(canvas, size, lossDupOnRate, Colors.red);
      _dashedLine(canvas, size, lossDupOffRate, Colors.grey);
    }
    for (var i = 0; i < series.length; i++) {
      final samples = series[i].samples;
      if (samples.isEmpty) continue;
      final paint = Paint()
        ..color = lossSeriesColor(i)
        ..strokeWidth = 1.8
        ..style = PaintingStyle.stroke;
      // Segments break at null samples: unmeasured is a gap,
      // never a line through a fabricated 0.
      Path? path;
      var segmentPoints = 0;
      Offset? lonePoint;
      void flush() {
        if (path == null) return;
        if (segmentPoints >= 2) {
          canvas.drawPath(path!, paint);
        } else if (lonePoint != null) {
          canvas.drawCircle(lonePoint!, 2, Paint()..color = lossSeriesColor(i));
        }
        path = null;
        segmentPoints = 0;
        lonePoint = null;
      }

      for (var j = 0; j < samples.length; j++) {
        final sample = samples[j];
        if (sample == null) {
          flush();
          continue;
        }
        final x = samples.length == 1
            ? size.width
            : size.width * j / (samples.length - 1);
        final point = Offset(x, _y(sample, size));
        if (path == null) {
          path = Path()..moveTo(point.dx, point.dy);
          lonePoint = point;
        } else {
          path!.lineTo(point.dx, point.dy);
        }
        segmentPoints++;
      }
      flush();
    }
  }

  @override
  bool shouldRepaint(covariant _LossPainter oldDelegate) => true;
}
