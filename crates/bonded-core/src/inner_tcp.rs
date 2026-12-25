//! Inner-TCP retransmit / dup-ACK tracking (4.132).
//!
//! Leg counters measure the transports; they cannot see what the
//! inner TCP connections experience. Multipath latency skew (or
//! duplication) can reorder packets inside a flow while every leg
//! reads 0% loss, and the inner endpoints answer with dup-ACKs,
//! fast retransmits, and congestion-window cuts. This tracker
//! parses TCP headers on the inner packets crossing the TUN in
//! both directions and aggregates retransmit and dup-ACK rates —
//! the end-to-end verdict on whether bonding helps or hurts the
//! traffic it carries, and on whether duplication earns its bytes.
//!
//! Interpretation: the server terminates inner TCP in its smoltcp
//! stack, so these rates measure phone<->server tunnel behavior —
//! the segment Bonded controls — not the path beyond the server.
//!
//! Aggregate-only by design: per-flow state exists only to classify
//! segments, is never logged or exported, and only the four rates
//! leave this module. (Per-flow 5-tuples in diagnostics would be a
//! destination history.)
//!
//! Definitions:
//! - A data segment (payload > 0) is a retransmit when its sequence
//!   number is serially below the highest sequence end already seen
//!   for that flow direction — fully or partially overlapping
//!   already-seen range. With max-end-only state a gap-filling
//!   segment after reordering is indistinguishable from a true
//!   retransmit and counts in the same class; that is deliberate,
//!   since both are the reorder/loss damage this metric exists to
//!   surface. Rate = retransmits / first-transmission data
//!   segments, mirroring the leg loss windows' denominator.
//! - Keep-alive / window probes are excluded from both numerator
//!   and denominator: a 1-byte segment ending exactly at the
//!   highest seen end (`seq == max_end - 1`) is a probe, not data.
//! - SYN/FIN consume one sequence number each and advance the
//!   tracked end, but SYN/FIN-only segments are not data segments
//!   and enter neither side of the rate. A bare SYN (no ACK)
//!   resets the flow's state (new incarnation of the tuple); RST
//!   drops it.
//! - A dup-ACK is a pure ACK (ACK set, no payload, no SYN/FIN/RST)
//!   repeating the previous ACK number for that flow direction
//!   with an unchanged window. Window updates (same ACK, new
//!   window) are excluded. Rate = dup-ACKs / pure ACKs. Direction
//!   is the ACK's direction: outbound dup-ACKs are the phone
//!   ACKing server data repeatedly (inbound damage), inbound
//!   dup-ACKs are the server ACKing phone data (outbound damage).
//!
//! Hostile-input discipline follows `dns_observed`: every length
//! is bounds-checked, IPv4 IHL and total length are honored,
//! fragments are refused (no L4 header to trust), IPv6 extension
//! headers are not walked (next-header must be TCP directly, like
//! `flow`), and malformed packets are ignored, never panicking.
//! Only headers are read; payload bytes are never touched.
//!
//! Bounds: at most [`InnerTcpTracker::MAX_FLOWS`] flows, idle
//! expiry [`InnerTcpTracker::IDLE_EXPIRY_SECS`], oldest-first
//! eviction at the cap. Per-flow state is a few dozen bytes, so
//! the table stays well under 128 KiB. Rates use the same 10 s
//! rolling window discipline as `LossWindow` (per-second buckets,
//! explicit timestamps, `None` while the window holds no
//! denominator events — never a fabricated 0).

use std::collections::{HashMap, VecDeque};

/// Which way an inner packet crossed the TUN, from the client's
/// point of view. Outbound retransmits are the phone's TCP stack
/// resending; inbound retransmits are the server's smoltcp stack
/// resending. Dup-ACK direction is the ACK's direction (see the
/// module doc for the damage attribution).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InnerDirection {
    Outbound,
    Inbound,
}

/// The four aggregate rates over the rolling 10 s window, as
/// fractions. `None` while the window holds no denominator events
/// for that rate (no data segments / no pure ACKs that direction).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct InnerTcpRates {
    pub outbound_retransmit: Option<f64>,
    pub inbound_retransmit: Option<f64>,
    pub outbound_dup_ack: Option<f64>,
    pub inbound_dup_ack: Option<f64>,
}

/// Per-second (numerator, denominator) event buckets over a
/// rolling 10 s window — the `LossWindow` shape with a plain
/// ratio (dup-ACK rate is dup/pure-ACKs, not dup/firsts, so the
/// loss window's `x / (y - x)` does not fit; retransmit events
/// record denominator only for first transmissions, which makes
/// the plain ratio equal retransmits/firsts).
#[derive(Clone, Debug, Default)]
struct RatioWindow {
    buckets: VecDeque<(u64, u64, u64)>, // (second, numerator, denominator)
}

impl RatioWindow {
    const WINDOW_SECS: u64 = 10;

    fn record(&mut self, now_secs: u64, numerator: u64, denominator: u64) {
        if numerator == 0 && denominator == 0 {
            return;
        }
        self.prune(now_secs);
        let needs_new = match self.buckets.back() {
            Some((second, _, _)) => *second != now_secs,
            None => true,
        };
        if needs_new {
            self.buckets.push_back((now_secs, 0, 0));
        }
        let bucket = self.buckets.back_mut().expect("bucket just pushed");
        bucket.1 = bucket.1.saturating_add(numerator);
        bucket.2 = bucket.2.saturating_add(denominator);
    }

    fn rate(&mut self, now_secs: u64) -> Option<f64> {
        self.prune(now_secs);
        let (mut numerator, mut denominator) = (0u64, 0u64);
        for (_, n, d) in &self.buckets {
            numerator = numerator.saturating_add(*n);
            denominator = denominator.saturating_add(*d);
        }
        if denominator > 0 {
            Some(numerator as f64 / denominator as f64)
        } else {
            None
        }
    }

    fn prune(&mut self, now_secs: u64) {
        while let Some((second, _, _)) = self.buckets.front() {
            if now_secs.saturating_sub(*second) < Self::WINDOW_SECS {
                break;
            }
            self.buckets.pop_front();
        }
    }
}

/// One flow direction's classification state. `max_seq_end` is the
/// highest sequence end (seq + payload + SYN/FIN consumption)
/// seen; comparisons are serial (wrapping i32 difference), so a
/// flow crossing the 2^32 boundary classifies correctly.
#[derive(Clone, Copy, Debug, Default)]
struct DirectionState {
    max_seq_end: Option<u32>,
    last_ack: Option<u32>,
    last_window: u16,
}

#[derive(Clone, Copy, Debug)]
struct FlowState {
    /// Indexed by canonical endpoint side (the endpoint pair is
    /// ordered before hashing, like `flow_key`, so both packet
    /// directions land on the same flow and opposite sides).
    sides: [DirectionState; 2],
    last_seen_secs: u64,
}

/// Aggregate inner-TCP tracker. Feed every inner packet crossing
/// the TUN with its direction; read [`Self::rates`] on a tick.
/// One tracker per session; dropping it resets everything.
#[derive(Default)]
pub struct InnerTcpTracker {
    flows: HashMap<u64, FlowState>,
    outbound_retransmit: RatioWindow,
    inbound_retransmit: RatioWindow,
    outbound_dup_ack: RatioWindow,
    inbound_dup_ack: RatioWindow,
}

impl InnerTcpTracker {
    /// Flow table cap. A phone rarely holds more concurrent TCP
    /// flows than this; at the cap the least-recently-seen flow
    /// is evicted (its next segment re-baselines, at worst
    /// missing one retransmit classification).
    pub const MAX_FLOWS: usize = 1024;
    /// Flows idle longer than this are dropped on the next
    /// insert-at-cap or rates read.
    pub const IDLE_EXPIRY_SECS: u64 = 120;

    pub fn new() -> Self {
        Self::default()
    }

    /// Observe one inner IP packet. Non-TCP, fragmented, and
    /// malformed packets are ignored.
    pub fn observe(&mut self, packet: &[u8], direction: InnerDirection, now_secs: u64) {
        let Some(parsed) = parse_tcp(packet) else {
            return;
        };
        if parsed.flags & FLAG_RST != 0 {
            self.flows.remove(&parsed.key);
            return;
        }
        let is_bare_syn = parsed.flags & FLAG_SYN != 0 && parsed.flags & FLAG_ACK == 0;
        if is_bare_syn {
            // New incarnation of the tuple: prior state (possibly
            // a dead flow with the same ports) must not classify
            // this connection's segments.
            self.flows.remove(&parsed.key);
        }
        if !self.flows.contains_key(&parsed.key) {
            self.make_room(now_secs);
            self.flows.insert(
                parsed.key,
                FlowState {
                    sides: [DirectionState::default(); 2],
                    last_seen_secs: now_secs,
                },
            );
        }
        let flow = self.flows.get_mut(&parsed.key).expect("flow just ensured");
        flow.last_seen_secs = now_secs;
        let state = &mut flow.sides[parsed.side];

        let syn_fin = u32::from(parsed.flags & (FLAG_SYN | FLAG_FIN) != 0);
        let seq_end = parsed
            .seq
            .wrapping_add(parsed.payload_len as u32)
            .wrapping_add(syn_fin);

        if parsed.payload_len > 0 {
            let is_probe = parsed.payload_len == 1
                && state
                    .max_seq_end
                    .is_some_and(|max| serial_diff(parsed.seq, max) == -1);
            if !is_probe {
                let is_retransmit = state
                    .max_seq_end
                    .is_some_and(|max| serial_diff(parsed.seq, max) < 0);
                let window = match direction {
                    InnerDirection::Outbound => &mut self.outbound_retransmit,
                    InnerDirection::Inbound => &mut self.inbound_retransmit,
                };
                // Denominator counts first transmissions only, so
                // the plain ratio is retransmits/firsts — the leg
                // loss windows' denominator semantics.
                window.record(
                    now_secs,
                    u64::from(is_retransmit),
                    u64::from(!is_retransmit),
                );
            }
        }
        if state
            .max_seq_end
            .is_none_or(|max| serial_diff(seq_end, max) > 0)
        {
            state.max_seq_end = Some(seq_end);
        }

        if parsed.flags & FLAG_ACK != 0 {
            let is_pure_ack = parsed.payload_len == 0 && parsed.flags & (FLAG_SYN | FLAG_FIN) == 0;
            if is_pure_ack {
                let is_dup =
                    state.last_ack == Some(parsed.ack) && state.last_window == parsed.window;
                let window = match direction {
                    InnerDirection::Outbound => &mut self.outbound_dup_ack,
                    InnerDirection::Inbound => &mut self.inbound_dup_ack,
                };
                window.record(now_secs, u64::from(is_dup), 1);
            }
            state.last_ack = Some(parsed.ack);
            state.last_window = parsed.window;
        }
    }

    /// The four rates over the rolling window at `now_secs`.
    /// Also prunes idle flows, so a tick-rate caller keeps the
    /// table bounded without a separate sweep.
    pub fn rates(&mut self, now_secs: u64) -> InnerTcpRates {
        self.flows.retain(|_, flow| {
            now_secs.saturating_sub(flow.last_seen_secs) < Self::IDLE_EXPIRY_SECS
        });
        InnerTcpRates {
            outbound_retransmit: self.outbound_retransmit.rate(now_secs),
            inbound_retransmit: self.inbound_retransmit.rate(now_secs),
            outbound_dup_ack: self.outbound_dup_ack.rate(now_secs),
            inbound_dup_ack: self.inbound_dup_ack.rate(now_secs),
        }
    }

    /// Number of flows currently tracked (tests / bound checks).
    pub fn flow_count(&self) -> usize {
        self.flows.len()
    }

    fn make_room(&mut self, now_secs: u64) {
        if self.flows.len() < Self::MAX_FLOWS {
            return;
        }
        self.flows.retain(|_, flow| {
            now_secs.saturating_sub(flow.last_seen_secs) < Self::IDLE_EXPIRY_SECS
        });
        while self.flows.len() >= Self::MAX_FLOWS {
            let oldest = self
                .flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_seen_secs)
                .map(|(key, _)| *key);
            match oldest {
                Some(key) => {
                    self.flows.remove(&key);
                }
                None => break,
            }
        }
    }
}

/// Serial-number difference `a - b` in TCP sequence space:
/// positive when `a` is ahead of `b`, wrapping-aware.
fn serial_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

const FLAG_FIN: u8 = 0x01;
const FLAG_SYN: u8 = 0x02;
const FLAG_RST: u8 = 0x04;
const FLAG_ACK: u8 = 0x10;

struct ParsedTcp {
    /// Direction-independent flow key (canonical endpoint order,
    /// same construction as `flow_key`).
    key: u64,
    /// 0 when the source endpoint is the canonically-first one,
    /// 1 otherwise — so the two packet directions of one flow
    /// address opposite `DirectionState`s.
    side: usize,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload_len: usize,
}

/// Parse an inner IP packet's TCP header. `None` for non-IP,
/// non-TCP, fragmented, extension-header IPv6, or any truncated /
/// inconsistent length — the packet is simply not tracked.
fn parse_tcp(packet: &[u8]) -> Option<ParsedTcp> {
    let first = *packet.first()?;
    let (src, dst, l4_offset, ip_payload_len) = match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            if packet[9] != 6 {
                return None; // not TCP
            }
            // Fragments carry no trustworthy L4 header (only the
            // first fragment has one, and its payload length is
            // not the segment's): refuse MF and any offset.
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x2000 != 0 || frag & 0x1fff != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < ihl {
                return None;
            }
            // Total length 0 is invalid for a real packet here
            // (no TSO on the TUN path); a total beyond the buffer
            // is truncated capture — clamp to what we hold.
            let ip_end = total_len.min(packet.len());
            (
                packet[12..16].to_vec(),
                packet[16..20].to_vec(),
                ihl,
                ip_end.checked_sub(ihl)?,
            )
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            if packet[6] != 6 {
                return None; // next header not TCP; no ext walking
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            // Payload length 0 = jumbogram option, which the TUN
            // path does not produce; fall back to the buffer.
            let available = packet.len() - 40;
            let ip_payload_len = if payload_len == 0 {
                available
            } else {
                payload_len.min(available)
            };
            (
                packet[8..24].to_vec(),
                packet[24..40].to_vec(),
                40,
                ip_payload_len,
            )
        }
        _ => return None,
    };
    if ip_payload_len < 20 {
        return None;
    }
    let tcp = packet.get(l4_offset..l4_offset + ip_payload_len)?;
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || data_offset > ip_payload_len {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let mut src_ep = src;
    src_ep.extend_from_slice(&src_port.to_be_bytes());
    let mut dst_ep = dst;
    dst_ep.extend_from_slice(&dst_port.to_be_bytes());
    let (first_ep, second_ep, side) = if src_ep <= dst_ep {
        (src_ep, dst_ep, 0)
    } else {
        (dst_ep, src_ep, 1)
    };
    // Same FNV-1a construction as flow_key (protocol byte 6), so
    // the key matches the server's return-path key for the flow.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in first_ep.iter().chain(second_ep.iter()).chain([6u8].iter()) {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Some(ParsedTcp {
        key: hash,
        side,
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        ack: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
        window: u16::from_be_bytes([tcp[14], tcp[15]]),
        payload_len: ip_payload_len - data_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::{InnerDirection, InnerTcpTracker};

    const OUT: InnerDirection = InnerDirection::Outbound;
    const IN: InnerDirection = InnerDirection::Inbound;
    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;
    const FIN: u8 = 0x01;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;

    /// Build an IPv4 TCP packet phone->server (10.8.0.2:51000 ->
    /// 93.184.216.34:443); swap endpoints for the reply direction.
    fn pkt(seq: u32, ack: u32, flags: u8, window: u16, payload: usize) -> Vec<u8> {
        pkt_ep(
            [10, 8, 0, 2],
            51000,
            [93, 184, 216, 34],
            443,
            seq,
            ack,
            flags,
            window,
            payload,
        )
    }

    fn reply(seq: u32, ack: u32, flags: u8, window: u16, payload: usize) -> Vec<u8> {
        pkt_ep(
            [93, 184, 216, 34],
            443,
            [10, 8, 0, 2],
            51000,
            seq,
            ack,
            flags,
            window,
            payload,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pkt_ep(
        src: [u8; 4],
        src_port: u16,
        dst: [u8; 4],
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: usize,
    ) -> Vec<u8> {
        let total = 20 + 20 + payload;
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&src);
        packet[16..20].copy_from_slice(&dst);
        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[24..28].copy_from_slice(&seq.to_be_bytes());
        packet[28..32].copy_from_slice(&ack.to_be_bytes());
        packet[32] = 0x50; // data offset 20
        packet[33] = flags;
        packet[34..36].copy_from_slice(&window.to_be_bytes());
        packet
    }

    #[test]
    fn clean_flow_reads_zero_retransmit() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&reply(500, 101, SYN | ACK, 65535, 0), IN, 1000);
        tracker.observe(&pkt(101, 501, ACK | PSH, 65535, 100), OUT, 1000);
        tracker.observe(&pkt(201, 501, ACK | PSH, 65535, 100), OUT, 1000);
        tracker.observe(&reply(501, 301, ACK | PSH, 65535, 200), IN, 1000);
        let rates = tracker.rates(1000);
        assert_eq!(rates.outbound_retransmit, Some(0.0));
        assert_eq!(rates.inbound_retransmit, Some(0.0));
    }

    #[test]
    fn retransmit_full_and_partial_overlap_count() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 100), OUT, 1000);
        tracker.observe(&pkt(201, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // Full overlap resend of the second segment.
        tracker.observe(&pkt(201, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // Partial overlap: starts below max end (301), extends past.
        tracker.observe(&pkt(251, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // 2 retransmits over 2 first transmissions.
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(1.0));
    }

    #[test]
    fn keepalive_probe_is_not_data() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // Keep-alive: 1 byte at max_end - 1 (201 - 1).
        tracker.observe(&pkt(200, 1, ACK, 65535, 1), OUT, 1000);
        tracker.observe(&pkt(200, 1, ACK, 65535, 1), OUT, 1000);
        // Only the one real segment counts: 0 retrans / 1 first.
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(0.0));
    }

    #[test]
    fn syn_fin_consume_sequence_but_are_not_data() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 10), OUT, 1000);
        tracker.observe(&pkt(111, 1, ACK | FIN, 65535, 0), OUT, 1000);
        // FIN retransmit (same seq) is not a data retransmit.
        tracker.observe(&pkt(111, 1, ACK | FIN, 65535, 0), OUT, 1000);
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(0.0));
    }

    #[test]
    fn dup_ack_counts_and_window_update_excluded() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&reply(500, 0, SYN | ACK, 65535, 0), IN, 1000);
        // Phone pure-ACKs server data: first ACK advances, then
        // two repeats with the same window are dup-ACKs, a repeat
        // with a new window is a window update, not a dup.
        tracker.observe(&pkt(101, 501, ACK, 1000, 0), OUT, 1000);
        tracker.observe(&pkt(101, 501, ACK, 1000, 0), OUT, 1000);
        tracker.observe(&pkt(101, 501, ACK, 1000, 0), OUT, 1000);
        tracker.observe(&pkt(101, 501, ACK, 2000, 0), OUT, 1000);
        // 2 dup over 4 pure ACKs.
        assert_eq!(tracker.rates(1000).outbound_dup_ack, Some(0.5));
    }

    #[test]
    fn ack_advance_and_piggyback_are_not_dup() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(101, 501, ACK, 1000, 0), OUT, 1000);
        tracker.observe(&pkt(101, 601, ACK, 1000, 0), OUT, 1000);
        // Piggybacked ACK on data: not a pure ACK at all.
        tracker.observe(&pkt(101, 601, ACK | PSH, 1000, 50), OUT, 1000);
        tracker.observe(&pkt(151, 601, ACK, 1000, 0), OUT, 1000);
        // Pure ACKs: 501, 601, 601 — the last repeats the
        // piggybacked ACK number with the same window, so it is
        // a dup by the definition (1 dup / 3 pure).
        let rate = tracker.rates(1000).outbound_dup_ack.unwrap();
        assert!((rate - 1.0 / 3.0).abs() < 1e-9, "rate {rate}");
    }

    #[test]
    fn sequence_wrap_classifies_correctly() {
        let mut tracker = InnerTcpTracker::new();
        let isn = u32::MAX - 50;
        tracker.observe(&pkt(isn, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&pkt(isn + 1, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // Next segment starts past the wrap: seq 50.
        tracker.observe(&pkt(50, 1, ACK | PSH, 65535, 100), OUT, 1000);
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(0.0));
        // Resend of the wrapped segment is a retransmit.
        tracker.observe(&pkt(50, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // 1 retrans / 2 firsts.
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(0.5));
    }

    #[test]
    fn directions_are_tracked_separately() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&reply(500, 101, SYN | ACK, 65535, 0), IN, 1000);
        tracker.observe(&reply(501, 101, ACK | PSH, 65535, 100), IN, 1000);
        tracker.observe(&reply(501, 101, ACK | PSH, 65535, 100), IN, 1000);
        let rates = tracker.rates(1000);
        assert_eq!(rates.inbound_retransmit, Some(1.0));
        assert_eq!(rates.outbound_retransmit, None);
    }

    #[test]
    fn bare_syn_resets_and_rst_drops_flow() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(100, 0, SYN, 65535, 0), OUT, 1000);
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 100), OUT, 1000);
        // Same tuple, new incarnation with a lower ISN: its first
        // data segment must not read as a retransmit of the old.
        tracker.observe(&pkt(10, 0, SYN, 65535, 0), OUT, 1001);
        tracker.observe(&pkt(11, 1, ACK | PSH, 65535, 100), OUT, 1001);
        assert_eq!(tracker.rates(1001).outbound_retransmit, Some(0.0));
        tracker.observe(&pkt(111, 1, RST, 0, 0), OUT, 1001);
        assert_eq!(tracker.flow_count(), 0);
    }

    #[test]
    fn hostile_packets_are_ignored() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&[], OUT, 1000);
        tracker.observe(b"not an ip packet at all....", OUT, 1000);
        tracker.observe(&[0x45, 0x00], OUT, 1000);
        // UDP packet.
        let mut udp = pkt(100, 0, SYN, 65535, 0);
        udp[9] = 17;
        tracker.observe(&udp, OUT, 1000);
        // Fragment (MF set).
        let mut frag = pkt(100, 0, SYN, 65535, 10);
        frag[6] = 0x20;
        tracker.observe(&frag, OUT, 1000);
        // Fragment offset.
        let mut frag2 = pkt(100, 0, SYN, 65535, 10);
        frag2[7] = 0x01;
        tracker.observe(&frag2, OUT, 1000);
        // Total length smaller than headers.
        let mut short = pkt(100, 0, SYN, 65535, 10);
        short[2..4].copy_from_slice(&10u16.to_be_bytes());
        tracker.observe(&short, OUT, 1000);
        // TCP data offset beyond packet.
        let mut badoff = pkt(100, 0, SYN, 65535, 10);
        badoff[32] = 0xf0;
        tracker.observe(&badoff, OUT, 1000);
        // IHL beyond packet.
        let mut badihl = pkt(100, 0, SYN, 65535, 10);
        badihl[0] = 0x4f;
        tracker.observe(&badihl, OUT, 1000);
        assert_eq!(tracker.flow_count(), 0);
        assert_eq!(tracker.rates(1000).outbound_retransmit, None);
    }

    #[test]
    fn ipv6_tcp_tracked_and_ext_headers_refused() {
        let mut tracker = InnerTcpTracker::new();
        let mut packet = vec![0u8; 40 + 20 + 10];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&30u16.to_be_bytes());
        packet[6] = 6;
        packet[8] = 0x26;
        packet[23] = 2;
        packet[24] = 0x26;
        packet[39] = 9;
        packet[40..42].copy_from_slice(&51000u16.to_be_bytes());
        packet[42..44].copy_from_slice(&443u16.to_be_bytes());
        packet[44..48].copy_from_slice(&100u32.to_be_bytes());
        packet[52] = 0x50;
        packet[53] = ACK | PSH;
        tracker.observe(&packet, OUT, 1000);
        tracker.observe(&packet, OUT, 1000);
        assert_eq!(tracker.rates(1000).outbound_retransmit, Some(1.0));
        // Hop-by-hop next header: not walked, not tracked.
        let mut ext = packet.clone();
        ext[6] = 0;
        ext[42..44].copy_from_slice(&444u16.to_be_bytes());
        tracker.observe(&ext, OUT, 1000);
        assert_eq!(tracker.flow_count(), 1);
    }

    #[test]
    fn table_cap_evicts_oldest_and_idle_expires() {
        let mut tracker = InnerTcpTracker::new();
        for i in 0..(InnerTcpTracker::MAX_FLOWS + 10) {
            let port = 20000 + (i % 40000) as u16;
            let packet = pkt_ep(
                [10, 8, 0, 2],
                port,
                [93, 184, 216, 34],
                443,
                100,
                0,
                SYN,
                65535,
                0,
            );
            // Distinct ports: MAX_FLOWS+10 distinct flows, all
            // at the same second so idle expiry cannot mask the
            // cap eviction.
            tracker.observe(&packet, OUT, 1000);
        }
        assert_eq!(tracker.flow_count(), InnerTcpTracker::MAX_FLOWS);
        // Idle expiry on rates read: everything is >120 s old.
        let _ = tracker.rates(1000 + InnerTcpTracker::IDLE_EXPIRY_SECS);
        assert_eq!(tracker.flow_count(), 0);
    }

    #[test]
    fn window_ages_out() {
        let mut tracker = InnerTcpTracker::new();
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 100), OUT, 1000);
        tracker.observe(&pkt(101, 1, ACK | PSH, 65535, 100), OUT, 1000);
        assert_eq!(tracker.rates(1009).outbound_retransmit, Some(1.0));
        assert_eq!(tracker.rates(1010).outbound_retransmit, None);
    }
}
