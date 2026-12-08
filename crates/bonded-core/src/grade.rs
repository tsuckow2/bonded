//! Per-transport grading (plan 4.50, moved to core in 4.117 slice 1).
//!
//! The grade computation used to live only in Dart
//! (`android/lib/models/grade_scoring.dart` and the tracker in
//! `android/lib/models/transport_grade.dart`); this module is an
//! exact port of their rules. Since slice 2 the core function is
//! the single producer (grades arrive per path in the snapshot
//! JSON); the Dart scoring functions and tracker were deleted in
//! slice 7, and Dart keeps only display formatting for the grades
//! (`letterForScore`, `rttBandLabel`, `formatSampledFor`). The
//! slice-1 dual-run comparison harness is gone with the push path —
//! this module's unit tests are now the pin for the rules.
//!
//! Rubric (weights sum to 100):
//!
//! * Latency (30): the path's median RTT, from the shared histogram
//!   buckets. 100 at ≤ 50 ms, 0 at ≥ 500 ms, linear. The median is
//!   the bucket midpoint (a documented Dart convention), so the
//!   grade shows the band, never a fake-precise number.
//! * Stability (30): flaps per hour — the QUIC PING counter dropping
//!   (a re-dial restarts it from zero) or the path rejoining after
//!   being inactive. Max 1 event per sample. 100 at 0/h, 0 at
//!   ≥ 12/h, linear. Only scored after ≥ 60 s of sampled time.
//! * Loss (20): the transport loss rate — QUIC lost / sent, or
//!   TCP retransmissions over first transmissions
//!   (`tcp_retrans_segments / (tcp_data_segments -
//!   tcp_retrans_segments)`; `tcpi_data_segs_out` includes
//!   retransmissions, so the denominator subtracts them out).
//!   100 at ≤ 0.1%, 0 at ≥ 10%, linear. Only scored after
//!   ≥ 100 packets sent. A transport that cannot observe loss
//!   (no QUIC counters, no TCP socket) never gets a loss score
//!   — never a fabricated 0.
//! * Bandwidth (20): 100 UNLESS saturation is observed. Absolute
//!   throughput is NOT scored: a lightly-used path is not a slow
//!   path. A window counts as active when bytes moved in it; it
//!   counts as saturated when, under that load, RTT inflates
//!   against the path's own low-water mark (≥ 1.5× and ≥ +100 ms)
//!   or the interval loss rate spikes (≥ 5% over ≥ 20 packets
//!   sent). Score = 100 × (1 − saturated / active). Only scored
//!   after ≥ 10 active windows.
//!
//! Every component is optional: no data yet → excluded, and the
//! total rebalances proportionally over the components that do have
//! data (total = Σ w·s / Σ w).
//!
//! Exploration prior (plan 4.86, Tom 2026-11-23 — NON-NEGOTIABLE):
//! a transport with insufficient data — not enough traffic to
//! measure loss (< 100 packets sent) AND not enough active windows
//! to measure bandwidth (< 10) — grades 99, not its thin measured
//! total. 99 is just below a known-perfect 100 and above most
//! known-worse, so BestTransport tries the leg and it gathers data.
//! The sub-scores stay the honest measurements; only the total is
//! the prior. The prior ends as soon as either traffic threshold
//! is met.
//!
//! Sampling limits (ported verbatim): intervals longer than 35 s
//! are unknown time (app backgrounded) and re-baseline every path
//! instead of counting; a path absent from a sample loses its
//! baseline, so its deltas never span the gap when it returns.
//! Counter drops (re-dial restarts a cumulative counter from zero)
//! count as a zero delta, not negative loss.

/// Weight of the latency component (median RTT).
pub const LATENCY_WEIGHT: f64 = 30.0;
/// Weight of the stability component (flaps per hour).
pub const STABILITY_WEIGHT: f64 = 30.0;
/// Weight of the loss component (transport loss rate).
pub const LOSS_WEIGHT: f64 = 20.0;
/// Weight of the bandwidth component (saturated-share).
pub const BANDWIDTH_WEIGHT: f64 = 20.0;

/// Stability is scored only after this much sampled time (ms).
pub const MIN_STABILITY_MS: u64 = 60_000;
/// Loss is scored only after this many packets sent.
pub const MIN_LOSS_SENT_PACKETS: u64 = 100;
/// Bandwidth is scored only after this many active windows.
pub const MIN_BANDWIDTH_ACTIVE_INTERVALS: u64 = 10;
/// Intervals longer than this (ms) are unknown time: re-baseline.
pub const MAX_INTERVAL_MS: u64 = 35_000;
/// Flaps per hour at which stability hits zero.
pub const MAX_FLAPS_PER_HOUR: f64 = 12.0;
/// Saturation signal: RTT must inflate by at least this many ms...
pub const MIN_RTT_INFLATION_MS: u64 = 100;
/// ...and by at least this factor over the low-water mark.
pub const MIN_RTT_INFLATION_FACTOR: f64 = 1.5;
/// Saturation signal: a loss spike needs at least this many packets sent.
pub const MIN_LOSS_SPIKE_PACKETS: u64 = 20;
/// Saturation signal: interval loss rate at or above this is a spike.
pub const LOSS_SPIKE_RATE: f64 = 0.05;

/// Exploration prior (4.86): the total for a transport with
/// insufficient data.
pub const PRIOR_GRADE_TOTAL: u8 = 99;

/// RTT histogram bucket upper bounds (ms); the open top bucket is
/// `RTT_BOUNDS.len()`.
pub const RTT_BOUNDS: [u64; 5] = [50, 100, 200, 350, 500];
/// Bucket midpoints (ms) used for the score interpolation; the open
/// top bucket counts as 750 ms.
pub const RTT_MIDPOINTS: [f64; 6] = [25.0, 75.0, 150.0, 275.0, 425.0, 750.0];

fn clamp01(value: f64) -> f64 {
    value.clamp(0.0, 1.0)
}

/// Median RTT in ms: 100 at ≤ 50 ms, 0 at ≥ 500 ms, linear.
pub fn latency_score_from_median_rtt(median_ms: f64) -> f64 {
    clamp01((500.0 - median_ms) / 450.0) * 100.0
}

/// Flaps per hour: 100 at 0, 0 at ≥ 12, linear.
pub fn stability_score_from_flaps_per_hour(flaps_per_hour: f64) -> f64 {
    clamp01((MAX_FLAPS_PER_HOUR - flaps_per_hour) / MAX_FLAPS_PER_HOUR) * 100.0
}

/// Transport loss rate, 0–1: 100 at ≤ 0.1%, 0 at ≥ 10%, linear.
pub fn loss_score_from_rate(rate: f64) -> f64 {
    clamp01((0.10 - rate) / 0.099) * 100.0
}

/// Share of active windows that were saturated, 0–1: 100 when none
/// saturated, 0 when all were.
pub fn bandwidth_score_from_saturated_share(share: f64) -> f64 {
    (1.0 - share.clamp(0.0, 1.0)) * 100.0
}

/// Letter bands: 90+ A, 80+ B, 70+ C, 60+ D, below 60 F.
pub fn letter_for_score(total: u8) -> char {
    if total >= 90 {
        'A'
    } else if total >= 80 {
        'B'
    } else if total >= 70 {
        'C'
    } else if total >= 60 {
        'D'
    } else {
        'F'
    }
}

/// Median bucket of a histogram: the bucket holding the 50th
/// percentile. `counts` has one counter per bucket (6 for RTT).
/// Empty histograms report bucket 0, matching the Dart reference.
pub fn median_bucket_index(counts: &[u64]) -> usize {
    let total: u64 = counts.iter().sum();
    if total == 0 || counts.is_empty() {
        return 0;
    }
    let mut seen: u64 = 0;
    let target = (total + 1) / 2;
    for (i, count) in counts.iter().enumerate() {
        seen += *count;
        if seen >= target {
            return i;
        }
    }
    counts.len() - 1
}

/// Bucket index for `value` against ascending `bounds`; the open
/// top bucket is `bounds.len()`.
pub fn bucket_index(value: u64, bounds: &[u64]) -> usize {
    for (i, bound) in bounds.iter().enumerate() {
        if value <= *bound {
            return i;
        }
    }
    bounds.len()
}

/// Weighted total over the components that have data, rebalanced
/// proportionally: (Σ w·s / Σ w), rounded half away from zero
/// (Dart `.round()`). `None` when no component has data yet.
/// Each entry is (weight, score-or-None).
pub fn total_score(components: &[(f64, Option<f64>)]) -> Option<u8> {
    let mut weight_sum = 0.0;
    let mut score_sum = 0.0;
    for (weight, score) in components {
        if let Some(score) = score {
            weight_sum += *weight;
            score_sum += *weight * *score;
        }
    }
    if weight_sum == 0.0 {
        return None;
    }
    Some((score_sum / weight_sum).round().clamp(0.0, 100.0) as u8)
}

/// One snapshot sample for one path, as the Dart tracker sees it:
/// the path's cumulative counters at this tick, plus the time since
/// the previous tick for this path.
///
/// `dt_ms` is the interval since the previous sample for this path
/// (the snapshot-stream cadence, ~1 s on the home-screen poll tick).
/// The first sample for a path carries `dt_ms == 0` and only
/// re-baselines the counters — it counts nothing, exactly like the
/// Dart tracker's first-sample branch. A `dt_ms` of 0 mid-stream,
/// or one over [`MAX_INTERVAL_MS`], likewise re-baselines: the
/// stream did not observe that time (clock oddity, app
/// backgrounded).
///
/// Counters are cumulative and may be `None` when the transport
/// cannot observe them (a path reports QUIC counters, TCP
/// retransmit counters, or neither — never both in practice).
/// `rtt_ms` is 0 when no RTT has been measured yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathSample {
    pub dt_ms: u64,
    pub rtt_ms: u64,
    pub active: bool,
    pub quic_ping_frames: Option<u64>,
    pub quic_lost_packets: Option<u64>,
    pub quic_sent_packets: Option<u64>,
    /// TCP retransmitted data segments / data segments sent
    /// (TCP_INFO `tcpi_total_retrans` / `tcpi_data_segs_out`),
    /// cumulative. The loss denominator is first transmissions:
    /// `tcpi_data_segs_out` INCLUDES retransmissions, so the
    /// tracker subtracts `tcp_retrans_segments` from
    /// `tcp_data_segments` (see the `WireStats` doc comment in
    /// `crate::transport`).
    pub tcp_retrans_segments: Option<u64>,
    pub tcp_data_segments: Option<u64>,
    pub inbound_bytes: u64,
    pub outbound_bytes: u64,
}

impl PathSample {
    /// A sample with no measurements: only re-baselines.
    pub fn baseline() -> Self {
        PathSample {
            dt_ms: 0,
            rtt_ms: 0,
            active: true,
            quic_ping_frames: None,
            quic_lost_packets: None,
            quic_sent_packets: None,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
            inbound_bytes: 0,
            outbound_bytes: 0,
        }
    }
}

/// The grade for one path: the rounded 0–100 total over the
/// components that have data, the letter band, and the sub-score
/// breakdown for the explainable grade card (`None` per component
/// with no data yet — never a fabricated 0).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Grade {
    /// Rounded 0–100 total ([`PRIOR_GRADE_TOTAL`] when [`Grade::is_prior`]).
    pub total: u8,
    /// A, B, C, D, or F (90+ A, 80+ B, 70+ C, 60+ D, below 60 F).
    pub letter: char,
    /// Sub-scores 0–100, `None` when the component has no data yet.
    pub latency_score: Option<f64>,
    pub stability_score: Option<f64>,
    pub loss_score: Option<f64>,
    pub bandwidth_score: Option<f64>,
    /// True when the total is the 99 exploration prior (4.86), not
    /// a measured grade: the transport has not yet carried enough
    /// traffic to measure loss or bandwidth.
    pub is_prior: bool,
    /// Sampled time the grade covers for this path (ms).
    pub sampled_ms: u64,
    /// How many snapshot intervals contributed.
    pub sample_count: u64,
    /// Measurements behind the sub-scores, for the explainable
    /// grade card (4.117 slice 2: the snapshot carries them so the
    /// UI can show the detail without computing grades itself):
    /// the median RTT bucket index behind `latency_score`
    /// (`None` when no RTT sample yet).
    pub rtt_bucket: Option<usize>,
    /// Flap events counted (the stability measurement): QUIC PING
    /// counter drops and rejoins after inactivity.
    pub flap_events: u64,
    /// Accumulated transport loss deltas (the loss measurement):
    /// QUIC lost packets, or TCP retransmitted segments.
    pub lost_total: u64,
    pub sent_total: u64,
    /// Active windows and how many showed saturation (the
    /// bandwidth measurement).
    pub active_intervals: u64,
    pub saturated_intervals: u64,
}

/// Accumulation state for one path — the Rust port of Dart's
/// `_PathGradeState` plus the `record` half of
/// `TransportGradeTracker`. Pure state: no I/O, no clock; the
/// caller supplies each sample (with its `dt_ms`) and reads the
/// grade with [`PathGradeTracker::grade`].
#[derive(Debug, Clone, Default)]
pub struct PathGradeTracker {
    rtt_buckets: [u64; 6],
    rtt_samples: u64,
    /// Lowest RTT seen on this path so far (ms); the baseline the
    /// saturation check inflates against. `None` until the first
    /// RTT sample. Updated from earlier samples only — the current
    /// sample cannot inflate against itself.
    low_water_rtt_ms: Option<u64>,
    flap_events: u64,
    sampled_ms: u64,
    samples: u64,
    lost_total: u64,
    sent_total: u64,
    active_intervals: u64,
    saturated_intervals: u64,
    prev_active: Option<bool>,
    prev_ping_frames: Option<u64>,
    prev_in_bytes: Option<u64>,
    prev_out_bytes: Option<u64>,
    prev_lost_packets: Option<u64>,
    prev_sent_packets: Option<u64>,
    prev_tcp_retrans_segments: Option<u64>,
    prev_tcp_data_segments: Option<u64>,
    has_baseline: bool,
    /// True once any sample has been recorded (even a re-baseline
    /// only). A path with no samples has no grade at all — unlike
    /// a path with samples, which grades at least the 99 prior.
    has_samples: bool,
}

impl PathGradeTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reset all per-path accumulation (a new session: path keys
    /// and counters do not carry across sessions).
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// The grade for this path, or `None` when no sample has been
    /// recorded yet.
    pub fn grade(&self) -> Option<Grade> {
        if !self.has_samples {
            return None;
        }

        let (latency_score, rtt_bucket) = if self.rtt_samples > 0 {
            let bucket = median_bucket_index(&self.rtt_buckets);
            (
                Some(latency_score_from_median_rtt(RTT_MIDPOINTS[bucket])),
                Some(bucket),
            )
        } else {
            (None, None)
        };

        let stability_score = if self.sampled_ms >= MIN_STABILITY_MS {
            let hours = self.sampled_ms as f64 / 3_600_000.0;
            let rate = self.flap_events as f64 / hours;
            Some(stability_score_from_flaps_per_hour(rate))
        } else {
            None
        };

        let loss_score = if self.sent_total >= MIN_LOSS_SENT_PACKETS {
            let rate = self.lost_total as f64 / self.sent_total as f64;
            Some(loss_score_from_rate(rate))
        } else {
            None
        };

        let bandwidth_score = if self.active_intervals >= MIN_BANDWIDTH_ACTIVE_INTERVALS {
            let share = self.saturated_intervals as f64 / self.active_intervals as f64;
            Some(bandwidth_score_from_saturated_share(share))
        } else {
            None
        };

        // Exploration prior (4.86): insufficient data — not enough
        // traffic to measure loss or bandwidth — grades 99 so this
        // transport gets tried and gathers data. The sub-scores
        // stay the honest measurements; only the total is the prior.
        let insufficient_data = self.sent_total < MIN_LOSS_SENT_PACKETS
            && self.active_intervals < MIN_BANDWIDTH_ACTIVE_INTERVALS;
        if insufficient_data {
            return Some(Grade {
                total: PRIOR_GRADE_TOTAL,
                letter: letter_for_score(PRIOR_GRADE_TOTAL),
                latency_score,
                stability_score,
                loss_score,
                bandwidth_score,
                is_prior: true,
                sampled_ms: self.sampled_ms,
                sample_count: self.samples,
                rtt_bucket,
                flap_events: self.flap_events,
                lost_total: self.lost_total,
                sent_total: self.sent_total,
                active_intervals: self.active_intervals,
                saturated_intervals: self.saturated_intervals,
            });
        }

        let total = total_score(&[
            (LATENCY_WEIGHT, latency_score),
            (STABILITY_WEIGHT, stability_score),
            (LOSS_WEIGHT, loss_score),
            (BANDWIDTH_WEIGHT, bandwidth_score),
        ])?;
        Some(Grade {
            total,
            letter: letter_for_score(total),
            latency_score,
            stability_score,
            loss_score,
            bandwidth_score,
            is_prior: false,
            sampled_ms: self.sampled_ms,
            sample_count: self.samples,
            rtt_bucket,
            flap_events: self.flap_events,
            lost_total: self.lost_total,
            sent_total: self.sent_total,
            active_intervals: self.active_intervals,
            saturated_intervals: self.saturated_intervals,
        })
    }

    /// One snapshot sample for this path. A first sample, a
    /// zero/negative interval, or a gap over [`MAX_INTERVAL_MS`]
    /// re-baselines the counters and counts nothing; a path that
    /// was absent (see [`PathGradeTracker::mark_absent`]) likewise
    /// re-baselines on its next sample.
    pub fn record(&mut self, sample: &PathSample) {
        self.has_samples = true;
        if !self.has_baseline || sample.dt_ms == 0 || sample.dt_ms > MAX_INTERVAL_MS {
            self.rebaseline(sample);
            return;
        }

        self.sampled_ms += sample.dt_ms;
        self.samples += 1;

        if sample.rtt_ms > 0 {
            let bucket = bucket_index(sample.rtt_ms, &RTT_BOUNDS);
            self.rtt_buckets[bucket] += 1;
            self.rtt_samples += 1;
        }

        // Stability: a re-dial (PING counter restarts from zero)
        // or a rejoin after being inactive. At most one flap per
        // sample per path.
        let mut flapped = false;
        if let (Some(prev_ping), Some(ping)) = (self.prev_ping_frames, sample.quic_ping_frames) {
            if ping < prev_ping {
                flapped = true;
            }
        }
        if self.prev_active == Some(false) && sample.active {
            flapped = true;
        }
        if flapped {
            self.flap_events += 1;
        }

        // Loss deltas from the cumulative counters. A negative
        // delta is a counter reset (re-dial), not negative loss.
        // A path is one transport kind, so at most one counter
        // pair is `Some`; if both are `Some`, QUIC wins — its
        // lost/sent counters are the direct measurement, and
        // mixing the two would double-count. TCP's denominator
        // is first transmissions: `tcpi_data_segs_out` includes
        // retransmissions, so the retransmit delta is subtracted
        // from the data delta (saturating: a reset zeroes both).
        let (lost_delta, sent_delta) = match (
            delta(sample.quic_lost_packets, self.prev_lost_packets),
            delta(sample.quic_sent_packets, self.prev_sent_packets),
        ) {
            (Some(lost), Some(sent)) => (Some(lost), Some(sent)),
            _ => {
                let retrans_delta =
                    delta(sample.tcp_retrans_segments, self.prev_tcp_retrans_segments);
                let data_delta = delta(sample.tcp_data_segments, self.prev_tcp_data_segments);
                match (retrans_delta, data_delta) {
                    (Some(retrans), Some(data)) => {
                        (Some(retrans), Some(data.saturating_sub(retrans)))
                    }
                    _ => (None, None),
                }
            }
        };
        if let (Some(lost), Some(sent)) = (lost_delta, sent_delta) {
            self.lost_total += lost;
            self.sent_total += sent;
        }

        // Bandwidth: an active window moved bytes. It is saturated
        // when RTT inflates against this path's low-water mark
        // under that load, or the interval loss rate spikes. The
        // low-water mark is from earlier samples only — the current
        // sample cannot inflate against itself.
        let in_delta = delta(Some(sample.inbound_bytes), self.prev_in_bytes).unwrap_or(0);
        let out_delta = delta(Some(sample.outbound_bytes), self.prev_out_bytes).unwrap_or(0);
        let moved = in_delta + out_delta;
        if moved > 0 {
            self.active_intervals += 1;
            let rtt_inflated = match self.low_water_rtt_ms {
                Some(low_water) => {
                    sample.rtt_ms > 0
                        && (sample.rtt_ms as f64) >= (low_water as f64) * MIN_RTT_INFLATION_FACTOR
                        && sample.rtt_ms.saturating_sub(low_water) >= MIN_RTT_INFLATION_MS
                }
                None => false,
            };
            let loss_spike = match (sent_delta, lost_delta) {
                (Some(sent), Some(lost)) => {
                    sent >= MIN_LOSS_SPIKE_PACKETS
                        && (lost as f64) / (sent as f64) >= LOSS_SPIKE_RATE
                }
                _ => false,
            };
            if rtt_inflated || loss_spike {
                self.saturated_intervals += 1;
            }
        }

        if sample.rtt_ms > 0 {
            self.low_water_rtt_ms = Some(match self.low_water_rtt_ms {
                None => sample.rtt_ms,
                Some(low_water) => low_water.min(sample.rtt_ms),
            });
        }

        self.prev_active = Some(sample.active);
        self.prev_ping_frames = sample.quic_ping_frames;
        self.prev_in_bytes = Some(sample.inbound_bytes);
        self.prev_out_bytes = Some(sample.outbound_bytes);
        self.prev_lost_packets = sample.quic_lost_packets;
        self.prev_sent_packets = sample.quic_sent_packets;
        self.prev_tcp_retrans_segments = sample.tcp_retrans_segments;
        self.prev_tcp_data_segments = sample.tcp_data_segments;
        self.has_baseline = true;
    }

    /// The path was absent from a snapshot: drop its baseline so
    /// its deltas never span the gap when it returns.
    pub fn mark_absent(&mut self) {
        self.has_baseline = false;
    }

    fn rebaseline(&mut self, sample: &PathSample) {
        self.prev_active = Some(sample.active);
        self.prev_ping_frames = sample.quic_ping_frames;
        self.prev_in_bytes = Some(sample.inbound_bytes);
        self.prev_out_bytes = Some(sample.outbound_bytes);
        self.prev_lost_packets = sample.quic_lost_packets;
        self.prev_sent_packets = sample.quic_sent_packets;
        self.prev_tcp_retrans_segments = sample.tcp_retrans_segments;
        self.prev_tcp_data_segments = sample.tcp_data_segments;
        self.has_baseline = true;
    }
}

/// Non-negative delta between cumulative counters, or `None` when
/// either side is unmeasured. A drop (counter reset) counts as
/// zero and re-baselines on the next sample via the stored prev.
fn delta(current: Option<u64>, prev: Option<u64>) -> Option<u64> {
    match (current, prev) {
        (Some(current), Some(prev)) => Some(current.saturating_sub(prev)),
        _ => None,
    }
}

/// The grade total (0–100) for one path over its recorded snapshot
/// samples, or `None` when the path has no samples yet. A pure fold
/// over a fresh tracker: the differential-test entry point, and the
/// shape slice 2's per-session producer will call.
///
/// The first sample must carry `dt_ms == 0` (it only re-baselines,
/// like the Dart tracker's first-sample branch); later samples
/// carry the interval since the previous sample for this path.
pub fn grade_path(samples: &[PathSample]) -> Option<u8> {
    grade_path_detailed(samples).map(|grade| grade.total)
}

/// The full grade (total + sub-score breakdown) for one path over
/// its recorded snapshot samples, or `None` when the path has no
/// samples yet. See [`grade_path`].
pub fn grade_path_detailed(samples: &[PathSample]) -> Option<Grade> {
    let mut tracker = PathGradeTracker::new();
    for sample in samples {
        tracker.record(sample);
    }
    tracker.grade()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(actual: f64, expected: f64, epsilon: f64) -> bool {
        (actual - expected).abs() <= epsilon
    }

    fn sample(
        dt_ms: u64,
        rtt_ms: u64,
        ping: Option<u64>,
        lost: Option<u64>,
        sent: Option<u64>,
        in_bytes: u64,
        out_bytes: u64,
        active: bool,
    ) -> PathSample {
        PathSample {
            dt_ms,
            rtt_ms,
            active,
            quic_ping_frames: ping,
            quic_lost_packets: lost,
            quic_sent_packets: sent,
            tcp_retrans_segments: None,
            tcp_data_segments: None,
            inbound_bytes: in_bytes,
            outbound_bytes: out_bytes,
        }
    }

    /// A sample from a TCP path: no QUIC counters, cumulative
    /// `tcpi_total_retrans` / `tcpi_data_segs_out` instead.
    fn tcp_sample(
        dt_ms: u64,
        rtt_ms: u64,
        retrans: Option<u64>,
        data: Option<u64>,
        in_bytes: u64,
        out_bytes: u64,
        active: bool,
    ) -> PathSample {
        PathSample {
            dt_ms,
            rtt_ms,
            active,
            quic_ping_frames: None,
            quic_lost_packets: None,
            quic_sent_packets: None,
            tcp_retrans_segments: retrans,
            tcp_data_segments: data,
            inbound_bytes: in_bytes,
            outbound_bytes: out_bytes,
        }
    }

    /// N samples at a 1 s cadence: sample 0 re-baselines, the rest
    /// count. Mirrors the Dart tests' `for i in 0..N` loop with
    /// `t0.add(Duration(seconds: i))`.
    fn one_second_series(n: usize, mut make: impl FnMut(usize) -> PathSample) -> Vec<PathSample> {
        (0..n)
            .map(|i| {
                let mut s = make(i);
                s.dt_ms = if i == 0 { 0 } else { 1_000 };
                s
            })
            .collect()
    }

    #[test]
    fn latency_score_edges() {
        assert_eq!(latency_score_from_median_rtt(50.0), 100.0);
        assert_eq!(latency_score_from_median_rtt(20.0), 100.0);
        assert_eq!(latency_score_from_median_rtt(500.0), 0.0);
        assert_eq!(latency_score_from_median_rtt(900.0), 0.0);
        assert!(approx_eq(latency_score_from_median_rtt(275.0), 50.0, 0.001));
        // Bucket midpoints: 25 ms -> 100, 425 ms -> ~16.7.
        assert_eq!(latency_score_from_median_rtt(25.0), 100.0);
        assert!(approx_eq(
            latency_score_from_median_rtt(425.0),
            16.666,
            0.01
        ));
    }

    #[test]
    fn stability_score_edges() {
        assert_eq!(stability_score_from_flaps_per_hour(0.0), 100.0);
        assert!(approx_eq(
            stability_score_from_flaps_per_hour(6.0),
            50.0,
            0.001
        ));
        assert_eq!(stability_score_from_flaps_per_hour(12.0), 0.0);
        assert_eq!(stability_score_from_flaps_per_hour(100.0), 0.0);
    }

    #[test]
    fn loss_score_edges() {
        assert_eq!(loss_score_from_rate(0.0), 100.0);
        assert_eq!(loss_score_from_rate(0.001), 100.0);
        assert_eq!(loss_score_from_rate(0.10), 0.0);
        assert_eq!(loss_score_from_rate(0.5), 0.0);
        assert!(approx_eq(loss_score_from_rate(0.0505), 50.0, 0.01));
    }

    #[test]
    fn bandwidth_score_edges() {
        assert_eq!(bandwidth_score_from_saturated_share(0.0), 100.0);
        assert_eq!(bandwidth_score_from_saturated_share(0.5), 50.0);
        assert_eq!(bandwidth_score_from_saturated_share(1.0), 0.0);
        // Out-of-range shares clamp, like the Dart `.clamp(0, 1)`.
        assert_eq!(bandwidth_score_from_saturated_share(1.5), 0.0);
        assert_eq!(bandwidth_score_from_saturated_share(-0.5), 100.0);
    }

    #[test]
    fn letter_bands() {
        assert_eq!(letter_for_score(100), 'A');
        assert_eq!(letter_for_score(90), 'A');
        assert_eq!(letter_for_score(89), 'B');
        assert_eq!(letter_for_score(80), 'B');
        assert_eq!(letter_for_score(79), 'C');
        assert_eq!(letter_for_score(70), 'C');
        assert_eq!(letter_for_score(69), 'D');
        assert_eq!(letter_for_score(60), 'D');
        assert_eq!(letter_for_score(59), 'F');
        assert_eq!(letter_for_score(0), 'F');
    }

    #[test]
    fn total_score_rebalances_over_scored_components() {
        // All present: plain weighted total.
        assert_eq!(
            total_score(&[
                (30.0, Some(100.0)),
                (30.0, Some(100.0)),
                (20.0, Some(100.0)),
                (20.0, Some(100.0)),
            ]),
            Some(100)
        );
        // Bandwidth missing: (30*100 + 30*50 + 20*100) / 80 = 81.25 -> 81.
        assert_eq!(
            total_score(&[
                (30.0, Some(100.0)),
                (30.0, Some(50.0)),
                (20.0, Some(100.0)),
                (20.0, None),
            ]),
            Some(81)
        );
        // No components: no total.
        assert_eq!(
            total_score(&[(30.0, None), (30.0, None), (20.0, None), (20.0, None),]),
            None
        );
    }

    #[test]
    fn median_bucket_matches_dart_convention() {
        // Empty histogram -> bucket 0.
        assert_eq!(median_bucket_index(&[0, 0, 0, 0, 0, 0]), 0);
        // 6 at 40 ms (bucket 0), 6 at 200 ms (bucket 2): total 12,
        // target (12+1)/2 = 6 -> bucket 0 holds the 50th percentile.
        assert_eq!(median_bucket_index(&[6, 0, 6, 0, 0, 0]), 0);
        // 5 at 40 ms, 7 at 200 ms: target 6 -> bucket 2.
        assert_eq!(median_bucket_index(&[5, 0, 7, 0, 0, 0]), 2);
        // Single sample lands in its own bucket.
        assert_eq!(median_bucket_index(&[0, 0, 0, 1, 0, 0]), 3);
    }

    #[test]
    fn bucket_index_edges() {
        assert_eq!(bucket_index(50, &RTT_BOUNDS), 0);
        assert_eq!(bucket_index(51, &RTT_BOUNDS), 1);
        assert_eq!(bucket_index(500, &RTT_BOUNDS), 4);
        assert_eq!(bucket_index(501, &RTT_BOUNDS), 5);
    }

    // --- Differential fixtures, hand-computed from the Dart rules
    // (android/test/transport_grade_test.dart). Each asserts the
    // Rust function returns the grade the Dart implementation
    // produces for the same recorded snapshot samples. ---

    #[test]
    fn differential_zero_samples_no_grade() {
        assert_eq!(grade_path(&[]), None);
        assert_eq!(grade_path_detailed(&[]), None);
    }

    #[test]
    fn differential_one_sample_gets_the_prior() {
        // Dart: 'a path that just appeared, with no samples, gets
        // the prior' — one sample only re-baselines, nothing
        // accumulated, total 99, all sub-scores null.
        let samples = vec![sample(0, 40, None, None, None, 0, 0, true)];
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.total, 99);
        assert_eq!(grade.letter, 'A');
        assert!(grade.is_prior);
        assert_eq!(grade.latency_score, None);
        assert_eq!(grade.stability_score, None);
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.bandwidth_score, None);
        assert_eq!(grade.sample_count, 0);
        assert_eq!(grade.sampled_ms, 0);
        // No measurements yet behind any sub-score.
        assert_eq!(grade.rtt_bucket, None);
        assert_eq!(grade.flap_events, 0);
        assert_eq!(grade.lost_total, 0);
        assert_eq!(grade.sent_total, 0);
        assert_eq!(grade.active_intervals, 0);
        assert_eq!(grade.saturated_intervals, 0);
    }

    #[test]
    fn differential_idle_leg_grades_99_not_its_thin_total() {
        // Dart: 'latency grades this path median RTT; non-QUIC has
        // no loss' — 12 samples at 40 ms, no counters, no bytes.
        // Latency alone would be 100; the prior is still 99.
        let samples = one_second_series(12, |_| sample(0, 40, None, None, None, 0, 0, true));
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.latency_score, Some(100.0));
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.stability_score, None);
        assert_eq!(grade.bandwidth_score, None);
        assert_eq!(grade.total, 99);
        assert_eq!(grade.letter, 'A');
        assert!(grade.is_prior);
        assert_eq!(grade.sample_count, 11);
        // 40 ms RTT lands in bucket 0; no counters, no bytes, no
        // flaps — the measurements behind the (null) sub-scores.
        assert_eq!(grade.rtt_bucket, Some(0));
        assert_eq!(grade.flap_events, 0);
        assert_eq!(grade.lost_total, 0);
        assert_eq!(grade.sent_total, 0);
        assert_eq!(grade.active_intervals, 0);
        assert_eq!(grade.saturated_intervals, 0);
    }

    #[test]
    fn differential_idle_high_rtt_peer_leg_grades_99() {
        // Dart: 'idle peer leg with high RTT grades 99, not its
        // thin total' — RTT 300 ms alone scores 50 (D); the prior
        // is 99.
        let samples = one_second_series(12, |_| sample(0, 300, None, None, None, 0, 0, true));
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.latency_score, Some(50.0));
        assert_eq!(grade.total, 99);
        assert_eq!(grade.letter, 'A');
        assert!(grade.is_prior);
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.bandwidth_score, None);
    }

    #[test]
    fn differential_high_latency_leg() {
        // Two paths graded independently: RTT 400 ms -> median in
        // the <=500 bucket (midpoint 425 ms) -> ~16.7. Still the
        // 99 prior: no traffic to measure loss or bandwidth.
        let samples = one_second_series(12, |_| sample(0, 400, None, None, None, 0, 0, true));
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.latency_score.unwrap(), 16.7, 0.1));
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
    }

    #[test]
    fn differential_one_percent_loss_scores_96() {
        // Dart: 'loss: 1% over enough packets scores ~91 and
        // rebalances' — cumulative counters grow 1000 sent / 10
        // lost per interval: 11000 sent, 110 lost -> 1.0% -> ~90.9.
        // Total over latency (30) + loss (20): (30*100 + 20*90.9)
        // / 50 ~ 96 -> A.
        let samples = one_second_series(12, |i| {
            sample(
                0,
                40,
                None,
                Some(10 * i as u64),
                Some(1000 * i as u64),
                0,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.loss_score.unwrap(), 90.9, 0.1));
        assert_eq!(grade.total, 96);
        assert_eq!(grade.letter, 'A');
        assert!(!grade.is_prior);
        // 11 counted intervals × (10 lost / 1000 sent) each.
        assert_eq!(grade.lost_total, 110);
        assert_eq!(grade.sent_total, 11_000);
    }

    #[test]
    fn differential_fewer_than_100_packets_no_loss_score() {
        // 55 sent total < 100: not a measurement; loss stays null
        // and the prior still applies.
        let samples = one_second_series(12, |i| {
            sample(0, 40, None, Some(i as u64), Some(5 * i as u64), 0, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
    }

    #[test]
    fn tcp_retransmit_rate_scores_loss() {
        // 4.121 slice 2: a TCP leg's retransmit rate is a loss
        // measurement. `data_segs_out` grows 1000 per interval and
        // includes the 10 retransmissions, so first transmissions
        // are 990 per interval: 11 counted intervals -> 110 lost /
        // 10890 sent = 1.01% -> ~90.8. Total over latency (30) +
        // loss (20): (30*100 + 20*90.8) / 50 ~ 96 -> A.
        let samples = one_second_series(12, |i| {
            tcp_sample(
                0,
                40,
                Some(10 * i as u64),
                Some(1000 * i as u64),
                0,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.loss_score.unwrap(), 90.8, 0.1));
        assert_eq!(grade.total, 96);
        assert_eq!(grade.letter, 'A');
        assert!(!grade.is_prior);
        assert_eq!(grade.lost_total, 110);
        assert_eq!(grade.sent_total, 10_890);
    }

    #[test]
    fn tcp_counters_absent_means_no_loss_score() {
        // A TCP leg that reports no retransmit counters (or a
        // transport with no TCP socket at all) never gets a loss
        // score — the prior still applies, never a fabricated 0.
        let samples = one_second_series(12, |_| tcp_sample(0, 40, None, None, 0, 0, true));
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
        assert_eq!(grade.lost_total, 0);
        assert_eq!(grade.sent_total, 0);
    }

    #[test]
    fn tcp_counter_reset_is_not_negative_loss() {
        // Same shape as the QUIC reset test, on TCP counters:
        // data [0,1000,2000,100,1100], retrans [0,10,20,0,10]:
        // data deltas 1000+1000+0+1000, retrans deltas
        // 10+10+0+10 -> first transmissions 990+990+0+990 =
        // 2970, lost 30 -> 1.01% -> ~90.8.
        let data = [0u64, 1000, 2000, 100, 1100];
        let retrans = [0u64, 10, 20, 0, 10];
        let samples = one_second_series(5, |i| {
            tcp_sample(0, 40, Some(retrans[i]), Some(data[i]), 0, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.loss_score.unwrap(), 90.8, 0.1));
        assert_eq!(grade.lost_total, 30);
        assert_eq!(grade.sent_total, 2_970);
    }

    #[test]
    fn tcp_loss_spike_saturates_windows() {
        // Mirror of the QUIC loss-spike test, on TCP counters:
        // traffic every interval, 10% of data segments
        // retransmitted (100 retrans / 1000 data per interval ->
        // 100 lost / 900 first-sent = 11.1% interval loss, over
        // >= 20 packets). Every active window saturates:
        // bandwidth 0, loss 0.
        let samples = one_second_series(12, |i| {
            tcp_sample(
                0,
                40,
                Some(100 * i as u64),
                Some(1000 * i as u64),
                1_250_000 * i as u64,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, Some(0.0));
        assert_eq!(grade.loss_score, Some(0.0));
    }

    #[test]
    fn quic_counters_win_when_both_present() {
        // A path is one transport kind, so both counter pairs
        // should never be `Some` together — but if they are, QUIC
        // wins: QUIC at 1% loss (~90.9) while the TCP counters
        // would read 50% (500 retrans / 500 first-sent).
        let samples = one_second_series(12, |i| {
            let mut s = sample(
                0,
                40,
                None,
                Some(10 * i as u64),
                Some(1000 * i as u64),
                0,
                0,
                true,
            );
            s.tcp_retrans_segments = Some(500 * i as u64);
            s.tcp_data_segments = Some(1000 * i as u64);
            s
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.loss_score.unwrap(), 90.9, 0.1));
        assert_eq!(grade.lost_total, 110);
        assert_eq!(grade.sent_total, 11_000);
    }

    #[test]
    fn differential_counter_reset_is_not_negative_loss() {
        // Dart: 'loss: a counter reset (re-dial) is not negative
        // loss' — sent [0,1000,2000,100,1100], lost [0,10,20,0,10]:
        // deltas sent 1000+1000+0+1000 = 3000, lost 10+10+0+10 =
        // 30 -> 1.0% -> ~90.9.
        let sent = [0u64, 1000, 2000, 100, 1100];
        let lost = [0u64, 10, 20, 0, 10];
        let samples = one_second_series(5, |i| {
            sample(0, 40, None, Some(lost[i]), Some(sent[i]), 0, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(approx_eq(grade.loss_score.unwrap(), 90.9, 0.1));
    }

    #[test]
    fn differential_stability_ping_drop_counts_one_flap() {
        // Dart: 'stability: a QUIC PING counter drop counts one
        // flap' — 62 samples, re-dial at sample 31 restarts the
        // PING counter at 0. 61 s sampled -> 1 flap / (61/3600 h)
        // ~ 59/h -> stability 0. No traffic, so the total is still
        // the 99 prior.
        let samples = one_second_series(62, |i| {
            let ping = if i < 31 {
                100 + i as u64
            } else {
                (i - 31) as u64
            };
            sample(0, 40, Some(ping), None, None, 0, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.stability_score, Some(0.0));
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
        // Exactly one flap event: the PING counter drop at the
        // re-dial.
        assert_eq!(grade.flap_events, 1);
    }

    #[test]
    fn differential_stability_rejoin_counts_one_flap() {
        // Dart: 'stability: rejoining after being inactive counts
        // one flap' — path down for samples 20-30, back at 31.
        let samples = one_second_series(62, |i| {
            let active = i < 20 || i >= 31;
            sample(0, 40, None, None, None, 0, 0, active)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.stability_score, Some(0.0));
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
        // Exactly one flap event: the rejoin at sample 31.
        assert_eq!(grade.flap_events, 1);
    }

    #[test]
    fn differential_stability_needs_60s() {
        // 12 samples = 11 s sampled: stability not scored yet.
        let samples = one_second_series(12, |_| sample(0, 40, None, None, None, 0, 0, true));
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.stability_score, None);
        assert_eq!(grade.sampled_ms, 11_000);
    }

    #[test]
    fn differential_bandwidth_no_saturation_scores_100() {
        // Dart: 'bandwidth: active windows with no saturation
        // score 100' — 10 Mbps every interval, RTT steady at 40
        // ms: 11 active windows, none saturated. Latency 100 +
        // bandwidth 100 -> measured total 100.
        let samples = one_second_series(12, |i| {
            sample(0, 40, None, None, None, 1_250_000 * i as u64, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, Some(100.0));
        assert_eq!(grade.total, 100);
        assert_eq!(grade.letter, 'A');
        assert!(!grade.is_prior);
    }

    #[test]
    fn differential_bandwidth_rtt_inflation_scores_50_total_80() {
        // Dart: 'bandwidth: RTT inflation under load counts
        // saturated windows' — traffic every interval; RTT jumps
        // 40 -> 200 ms at sample 7. 12 active windows, 6 saturated
        // (200 ms is >= 1.5x the 40 ms low-water mark and +160 ms)
        // -> 100*(1-6/12) = 50. Latency median still the <=50 ms
        // bucket -> 100; total (30*100 + 20*50)/50 = 80 -> B.
        let samples = one_second_series(13, |i| {
            let rtt = if i < 7 { 40 } else { 200 };
            sample(0, rtt, None, None, None, 1_250_000 * i as u64, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, Some(50.0));
        assert_eq!(grade.latency_score, Some(100.0));
        assert_eq!(grade.total, 80);
        assert_eq!(grade.letter, 'B');
        assert!(!grade.is_prior);
        // 12 active windows, 6 saturated (the 200 ms intervals).
        assert_eq!(grade.active_intervals, 12);
        assert_eq!(grade.saturated_intervals, 6);
    }

    #[test]
    fn differential_bandwidth_loss_spike_saturates_every_window() {
        // Dart: 'bandwidth: a loss spike under load counts
        // saturated windows' — traffic every interval, 10%
        // interval loss throughout: every active window has a >=5%
        // loss spike over >=20 packets. Bandwidth 0, loss 0.
        let samples = one_second_series(12, |i| {
            sample(
                0,
                40,
                None,
                Some(100 * i as u64),
                Some(1000 * i as u64),
                1_250_000 * i as u64,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, Some(0.0));
        assert_eq!(grade.loss_score, Some(0.0));
    }

    #[test]
    fn differential_bandwidth_fewer_than_10_windows_no_score() {
        // 5 samples = 4 active windows < 10: bandwidth unscored,
        // prior still applies.
        let samples = one_second_series(5, |i| {
            sample(0, 40, None, None, None, 1_250_000 * i as u64, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, None);
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
    }

    #[test]
    fn differential_idle_windows_never_count_as_saturated() {
        // Dart: 'bandwidth: idle windows never count as saturated'
        // — traffic only on even intervals, RTT 200 ms throughout:
        // 5 active windows, below the 10-window minimum, so
        // bandwidth is unscored rather than dragged down.
        let samples = one_second_series(12, |i| {
            sample(
                0,
                200,
                None,
                None,
                None,
                ((i / 2) as u64) * 1_250_000,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.bandwidth_score, None);
        assert_eq!(grade.total, 99);
        assert!(grade.is_prior);
    }

    #[test]
    fn differential_prior_ends_once_traffic_flows() {
        // Dart: 'prior ends once the transport carries enough
        // traffic' — 12 idle samples at 300 ms (prior 99), then 3
        // traffic samples: 1000 packets sent per interval, no
        // loss, bytes moving. The first traffic sample only
        // re-baselines the counters (previous sent was null); the
        // next two add 1000 sent each, so sentTotal reaches 2000.
        // Latency 50 (300 ms), loss 100 (0%): (30*50 + 20*100)/50
        // = 70 -> C.
        let mut samples = one_second_series(12, |_| sample(0, 300, None, None, None, 0, 0, true));
        for i in 0..3 {
            samples.push(sample(
                1_000,
                300,
                None,
                Some(0),
                Some(1000 * (i + 1) as u64),
                1_250_000 * (i + 1) as u64,
                0,
                true,
            ));
        }
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(!grade.is_prior);
        assert_eq!(grade.loss_score, Some(100.0));
        assert_eq!(grade.latency_score, Some(50.0));
        assert_eq!(grade.total, 70);
        assert_eq!(grade.letter, 'C');
    }

    #[test]
    fn differential_bandwidth_data_alone_ends_the_prior() {
        // Dart: 'bandwidth data alone ends the prior' — bytes
        // moving every interval, no loss counters at all (non-QUIC):
        // 11 active windows, bandwidth 100, latency 100 -> 100.
        let samples = one_second_series(12, |i| {
            sample(0, 40, None, None, None, 1_250_000 * i as u64, 0, true)
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert!(!grade.is_prior);
        assert_eq!(grade.bandwidth_score, Some(100.0));
        assert_eq!(grade.loss_score, None);
        assert_eq!(grade.total, 100);
    }

    #[test]
    fn differential_gap_over_35s_rebaselines() {
        // Dart: 'gaps over 35 s are skipped as unknown time' —
        // sample, 10-minute gap (re-baselines, counts nothing),
        // then a 1 s interval. Only the last interval counted:
        // stability needs 60 s (null), sampledFor 1 s, and the
        // 5000 -> 6000 jump across the gap never counted as loss
        // denominator: sent total is just the last interval's 1000.
        let samples = vec![
            sample(0, 40, None, Some(0), Some(5000), 0, 0, true),
            sample(600_000, 40, None, Some(0), Some(6000), 0, 0, true),
            sample(1_000, 40, None, Some(0), Some(7000), 0, 0, true),
        ];
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.stability_score, None);
        assert_eq!(grade.sampled_ms, 1_000);
        assert_eq!(grade.sample_count, 1);
        assert_eq!(grade.loss_score, Some(100.0));
    }

    #[test]
    fn differential_mixed_loss_latency_bandwidth() {
        // Mixed case, hand-computed from the Dart rules: RTT 300
        // ms (latency 50), 1% loss over 11000 sent (~90.9), and
        // bytes moving every interval with no saturation (bandwidth
        // 100). Total (30*50 + 20*90.9 + 20*100) / 70 = 75.97 ->
        // 76 -> C. (Stability unscored: 11 s < 60 s.)
        let samples = one_second_series(12, |i| {
            sample(
                0,
                300,
                None,
                Some(10 * i as u64),
                Some(1000 * i as u64),
                1_250_000 * i as u64,
                0,
                true,
            )
        });
        let grade = grade_path_detailed(&samples).unwrap();
        assert_eq!(grade.latency_score, Some(50.0));
        assert!(approx_eq(grade.loss_score.unwrap(), 90.9, 0.1));
        assert_eq!(grade.bandwidth_score, Some(100.0));
        assert_eq!(grade.stability_score, None);
        assert_eq!(grade.total, 76);
        assert_eq!(grade.letter, 'C');
        assert!(!grade.is_prior);
    }

    #[test]
    fn tracker_reset_starts_a_new_session() {
        // beginSession equivalent: a reset clears every counter,
        // and the next samples grade from scratch.
        let mut tracker = PathGradeTracker::new();
        for s in one_second_series(12, |i| {
            sample(0, 40, None, None, None, 1_250_000 * i as u64, 0, true)
        }) {
            tracker.record(&s);
        }
        assert_eq!(tracker.grade().unwrap().total, 100);
        tracker.reset();
        assert_eq!(tracker.grade(), None);
        tracker.record(&PathSample::baseline());
        assert_eq!(tracker.grade().unwrap().total, 99);
        assert!(tracker.grade().unwrap().is_prior);
    }

    #[test]
    fn tracker_mark_absent_drops_the_baseline() {
        // A path absent from a snapshot must not have its deltas
        // span the gap: after mark_absent, the next sample only
        // re-baselines (the 1000-packet jump is never counted).
        let mut tracker = PathGradeTracker::new();
        tracker.record(&sample(0, 40, None, Some(0), Some(0), 0, 0, true));
        tracker.record(&sample(1_000, 40, None, Some(0), Some(1000), 0, 0, true));
        assert_eq!(tracker.grade().unwrap().loss_score, Some(100.0));
        tracker.mark_absent();
        tracker.record(&sample(1_000, 40, None, Some(0), Some(9000), 0, 0, true));
        // sentTotal is still 1000 (the 8000 jump spanned the
        // absence and was re-baselined, not counted).
        assert_eq!(tracker.grade().unwrap().loss_score, Some(100.0));
        assert_eq!(tracker.grade().unwrap().sample_count, 1);
    }
}
