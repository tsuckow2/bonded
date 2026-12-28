//! Repeat-line aggregation for session log observers (4.138).
//!
//! A captive-portal Wi-Fi leg re-dialing for an hour produced ~97
//! copies of the same failure lines in one diagnostics upload,
//! evicting the events that mattered from the 512 KiB tail. The
//! aggregator keeps the first occurrence of a message at full
//! detail, suppresses identical repeats (numbers normalized, so
//! "next attempt in 10s" and "next attempt in 20s" are the same
//! line), and surfaces the count: every [`REPEAT_REPORT_EVERY`]-th
//! repeat re-emits with a `(repeated ×N)` suffix, and a different
//! message flushes pending counts first so a recovery line is
//! preceded by how many failures it recovered from.

use std::collections::HashMap;

/// Re-emit a suppressed repeat (with its count) every this many
/// repeats, so a long failure run still shows progress in the log
/// instead of going silent after the first line.
pub const REPEAT_REPORT_EVERY: u64 = 25;

#[derive(Default)]
pub struct LogAggregator {
    /// Normalized failure key -> (total occurrences, last full
    /// message). Entries live until a non-failure message flushes
    /// them, so interleaved repeats (attempt-failed /
    /// identity-mismatch / re-dial-failed, three lines per dial)
    /// aggregate per line kind, not just consecutively.
    pending: HashMap<String, (u64, String)>,
}

impl LogAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one message; returns the lines to actually emit.
    /// Failure-like messages (see [`is_failure_like`]) emit on
    /// first occurrence, then only every [`REPEAT_REPORT_EVERY`]
    /// repeats with a count. Any other message first flushes
    /// pending repeat counts (so a recovery line is preceded by
    /// how many failures it recovered from), then emits itself.
    pub fn push(&mut self, message: String) -> Vec<String> {
        if is_failure_like(&message) {
            let key = normalize(&message);
            let entry = self
                .pending
                .entry(key)
                .or_insert_with(|| (0, message.clone()));
            entry.0 += 1;
            entry.1 = message;
            if entry.0 == 1 {
                return vec![entry.1.clone()];
            }
            if (entry.0 - 1) % REPEAT_REPORT_EVERY == 0 {
                return vec![format!("{} (repeated ×{})", entry.1, entry.0)];
            }
            return Vec::new();
        }
        let mut out = self.flush();
        out.push(message);
        out
    }

    /// Emit count lines for suppressed runs whose repeats have
    /// not all been reported, and reset. Safe at session end.
    pub fn flush(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        for (_, (total, last)) in self.pending.drain() {
            if total > 1 && (total - 1) % REPEAT_REPORT_EVERY != 0 {
                out.push(format!("{last} (repeated ×{total})"));
            }
        }
        out
    }
}

/// Messages that repeat identically while a path is broken.
/// Deliberately narrow: successes, lifecycle, and one-off events
/// always emit (and flush pending counts).
fn is_failure_like(message: &str) -> bool {
    message.contains("failed")
        || message.contains("mismatch")
        || message.contains("Channel closed")
        || message.contains("timed out")
}

/// Normalization for repeat detection: digit runs collapse to `#`
/// (backoff seconds, ports, path indexes, fd numbers), and long
/// hex runs (fingerprints, flow hashes) collapse too. Letters and
/// structure stay, so genuinely different failures never merge.
fn normalize(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            // Consume the digit run; a following hex-letter run
            // makes it a hex token (fingerprint/flow hash).
            while chars.peek().is_some_and(|n| n.is_ascii_hexdigit()) {
                chars.next();
            }
            out.push('#');
        } else {
            out.push(c);
        }
    }
    out
}

/// Shorten `sha256:<64 hex>` fingerprints in log/error text to
/// 12 hex chars (4.138): enough to correlate, a quarter of the
/// bytes. Comparison/security paths never see the shortened form —
/// this is display text only.
pub fn shorten_fingerprints(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find("sha256:") {
        let (head, tail) = rest.split_at(pos + "sha256:".len());
        out.push_str(head);
        let hex_len = tail
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .map(|c| c.len_utf8())
            .sum::<usize>();
        if hex_len > 12 {
            out.push_str(&tail[..12]);
            out.push('…');
            rest = &tail[hex_len..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out
}

/// Compact an error chain for one log line (4.138): shorten
/// fingerprints and collapse the duplicated identity-mismatch
/// segment that TLS layering produces ("…unexpected error:
/// server-identity-mismatch: … got sha256:…, expected sha256:…"
/// appearing twice in one chain).
pub fn compact_error_for_log(text: &str) -> String {
    let shortened = shorten_fingerprints(text);
    const MARKER: &str = "server-identity-mismatch:";
    let mut parts = shortened.split(MARKER);
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    if rest.len() <= 1 {
        return shortened;
    }
    // Keep the first full segment; later segments repeat it.
    format!("{first}{MARKER}{}", rest[0].trim_end_matches(|c| c == ':' || c == ' '))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_occurrence_emits_repeats_suppressed() {
        let mut agg = LogAggregator::new();
        assert_eq!(agg.push("dial failed".into()).len(), 1);
        assert!(agg.push("dial failed".into()).is_empty());
        assert!(agg.push("dial failed".into()).is_empty());
    }

    #[test]
    fn numbers_normalize_so_backoff_variants_aggregate() {
        let mut agg = LogAggregator::new();
        assert_eq!(
            agg.push("re-dial failed; next attempt in 10s".into()).len(),
            1
        );
        assert!(agg
            .push("re-dial failed; next attempt in 20s".into())
            .is_empty());
        assert!(agg
            .push("re-dial failed; next attempt in 40s".into())
            .is_empty());
    }

    #[test]
    fn different_message_flushes_repeat_count_first() {
        let mut agg = LogAggregator::new();
        agg.push("dial failed".into());
        agg.push("dial failed".into());
        agg.push("dial failed".into());
        let out = agg.push("transport established".into());
        assert_eq!(out.len(), 2);
        assert_eq!(out[0], "dial failed (repeated ×3)");
        assert_eq!(out[1], "transport established");
    }

    #[test]
    fn long_run_reports_every_25th_repeat() {
        let mut agg = LogAggregator::new();
        agg.push("dial failed".into());
        let mut emitted = Vec::new();
        for _ in 0..25 {
            emitted.extend(agg.push("dial failed".into()));
        }
        assert_eq!(emitted, vec!["dial failed (repeated ×26)".to_owned()]);
        // Exactly at a reported multiple: flush adds nothing.
        assert!(agg.flush().is_empty());
    }

    #[test]
    fn interleaved_failure_kinds_aggregate_per_kind() {
        // One dial = three failure lines; 86 dials must not emit
        // 258 lines.
        let mut agg = LogAggregator::new();
        let mut emitted = Vec::new();
        for i in 0..86 {
            emitted.extend(agg.push(format!("transport attempt failed error=mismatch {i}")));
            emitted.extend(agg.push("server-identity-mismatch detail=x".into()));
            emitted.extend(agg.push(format!("path 0 re-dial failed (mismatch); next attempt in {}s", 10 + i)));
        }
        // 3 firsts + 3 reports at repeat 26/51/76 per kind = 12.
        assert_eq!(emitted.len(), 12, "{emitted:?}");
        let flushed = agg.flush();
        assert_eq!(flushed.len(), 3);
        assert!(flushed.iter().all(|l| l.contains("repeated ×86")));
    }

    #[test]
    fn distinct_failures_never_merge() {
        let mut agg = LogAggregator::new();
        assert_eq!(agg.push("dial failed: timeout".into()).len(), 1);
        let out = agg.push("dial failed: refused".into());
        assert_eq!(out, vec!["dial failed: refused".to_owned()]);
    }

    #[test]
    fn fingerprints_shortened_to_12_hex() {
        let fp = "a".repeat(64);
        let text = format!("got sha256:{fp}, expected sha256:{fp}");
        let out = shorten_fingerprints(&text);
        assert_eq!(
            out,
            "got sha256:aaaaaaaaaaaa…, expected sha256:aaaaaaaaaaaa…"
        );
    }

    #[test]
    fn compact_collapses_duplicated_identity_segment() {
        let fp = "b".repeat(64);
        let seg = format!(
            "server-identity-mismatch: TLS certificate fingerprint mismatch: got sha256:{fp}, expected sha256:{fp}"
        );
        let text = format!(
            "websocket TLS/upgrade failed: IO error: unexpected error: {seg}: unexpected error: {seg}"
        );
        let out = compact_error_for_log(&text);
        assert_eq!(out.matches("server-identity-mismatch").count(), 1);
        assert!(!out.contains(&fp));
        assert!(out.contains("sha256:bbbbbbbbbbbb…"));
    }

    #[test]
    fn compact_leaves_ordinary_errors_alone() {
        assert_eq!(
            compact_error_for_log("dial timed out after 15s"),
            "dial timed out after 15s"
        );
    }
}
