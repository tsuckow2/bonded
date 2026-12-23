//! Traffic modes + per-destination rules (4.51).
//!
//! A mode picks how a flow's packets are spread over the session's
//! transports. The default mode is today's behavior: pin each flow to
//! one transport by flow hash. `best_transport` and `lowest_latency`
//! landed in 4.52, `bandwidth_boost` in 4.53, `redundant` in 4.54,
//! and `adaptive` in 4.100 — all six modes now have behavior, and no
//! mode falls back to default any more.
//!
//! Rules resolve a mode per flow from the destination IP only. A rule
//! matches an exact IP, a subnet (CIDR), or a domain's IPs: the ones
//! pre-resolved by the UI when the rule was saved / on VPN start,
//! union the ones observed for that exact domain in DNS responses
//! already flowing through the tunnel (4.125 — a rotating CDN
//! answer made the stored list a stale subset). Observation is
//! narrow: responses are parsed only to learn IPs for
//! user-configured domain rules, non-matching names are never
//! retained or logged, and matching here stays IP-based — see
//! [`crate::dns_observed`] for the parser, the privacy posture, and
//! the expiry/cap discipline. Most specific wins: exact IP > subnet
//! (longer prefix first) > domain IPs; ties go to the earliest rule
//! in the list.
//!
//! The engine is deliberately data-only: it knows nothing about
//! transports, sessions, or the UI. Both flow-pin points (the Linux
//! client loop and the Android worker) consult it the same way, so
//! 4.54 only adds one more ordering arm in
//! [`TrafficModeEngine::order_candidates`], plus the fan-out at the
//! two pin points and the server return half — the engine itself
//! stays data-only.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::dns_observed::{
    normalize_domain, parse_dns_response_packet, DnsAnswerKind, DnsObservedIps,
    ObservedAddition,
};
use crate::flow::{dst_ip, flow_hash, pick_index};

/// How one flow's traffic is placed on the session's transports.
/// Serializes to its wire name; deserializing an unknown name yields
/// [`TrafficMode::Default`] rather than failing the whole rule set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficMode {
    /// Current behavior: flow-hash spreading across transports.
    Default,
    /// Send on the transport the most recent data came on (4.52).
    BestTransport,
    /// Send on the lowest-latency transport (4.52).
    LowestLatency,
    /// Flow-level spreading weighted by grade/loss (4.53).
    BandwidthBoost,
    /// Duplicate on all transports, both ways (4.54).
    Redundant,
    /// Per-flow policy composing the other modes (4.100): a flow
    /// starts on the best-graded leg, promotes to a bandwidth-boost
    /// spread if it proves bulk, and duplicates briefly through a
    /// degradation handover. Stateful — see
    /// [`crate::adaptive::AdaptiveFlowTable`]; the stateless
    /// [`TrafficModeEngine::order_candidates`] arm below is only the
    /// flow's initial placement (the best-transport ranking).
    Adaptive,
}

impl TrafficMode {
    /// Wire name shared with the Dart UI (`default`, `best_transport`, …).
    pub fn wire_name(self) -> &'static str {
        match self {
            TrafficMode::Default => "default",
            TrafficMode::BestTransport => "best_transport",
            TrafficMode::LowestLatency => "lowest_latency",
            TrafficMode::BandwidthBoost => "bandwidth_boost",
            TrafficMode::Redundant => "redundant",
            TrafficMode::Adaptive => "adaptive",
        }
    }

    /// Parse a wire name; unknown names fall back to [`TrafficMode::Default`]
    /// rather than failing the whole rule set.
    pub fn from_wire_name(name: &str) -> TrafficMode {
        match name {
            "best_transport" => TrafficMode::BestTransport,
            "lowest_latency" => TrafficMode::LowestLatency,
            "bandwidth_boost" => TrafficMode::BandwidthBoost,
            "redundant" => TrafficMode::Redundant,
            "adaptive" => TrafficMode::Adaptive,
            _ => TrafficMode::Default,
        }
    }

    /// All six modes have behavior (4.51–4.54, 4.100). `is_implemented`
    /// stays as the UI's source of truth for the fallback note — it
    /// is now true for every mode, so no mode shows the note any
    /// more — and `effective` is the identity for every mode.
    pub fn is_implemented(self) -> bool {
        matches!(
            self,
            TrafficMode::Default
                | TrafficMode::BestTransport
                | TrafficMode::LowestLatency
                | TrafficMode::BandwidthBoost
                | TrafficMode::Redundant
                | TrafficMode::Adaptive
        )
    }

    /// The mode that actually governs behavior: an unimplemented mode
    /// resolves to [`TrafficMode::Default`].
    pub fn effective(self) -> TrafficMode {
        if self.is_implemented() {
            self
        } else {
            TrafficMode::Default
        }
    }
}

impl Default for TrafficMode {
    fn default() -> Self {
        TrafficMode::Default
    }
}

impl<'de> Deserialize<'de> for TrafficMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        Ok(TrafficMode::from_wire_name(&name))
    }
}

/// What a rule matches on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficRuleKind {
    /// One exact IP address.
    Ip,
    /// A CIDR subnet (`192.0.2.0/24`, `2001:db8::/32`).
    Subnet,
    /// A domain; matches the IPs it resolved to when saved / on VPN
    /// start, plus IPs observed for it in live DNS responses (4.125).
    Domain,
}

/// One row of the rule table. The `target` is what the user typed
/// (domain, IP, or CIDR) and is kept for display; `resolved_ips` is
/// the stored half of what matching uses for domain rules (empty =
/// the domain never resolved, so only live observed IPs — 4.125,
/// held in the engine's [`DnsObservedIps`] — can match it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficRule {
    pub id: String,
    pub kind: TrafficRuleKind,
    pub target: String,
    #[serde(default)]
    pub resolved_ips: Vec<IpAddr>,
    pub mode: TrafficMode,
}

impl TrafficRule {
    /// Specificity rank for "most specific wins": lower is more
    /// specific. Exact IP (0) > subnet (1) > domain-resolved IPs (2).
    /// Within subnets the longer prefix wins; that is decided by the
    /// caller comparing prefix lengths, not by this rank.
    fn specificity_rank(&self) -> u8 {
        match self.kind {
            TrafficRuleKind::Ip => 0,
            TrafficRuleKind::Subnet => 1,
            TrafficRuleKind::Domain => 2,
        }
    }

    /// The subnet prefix length for subnet rules; 0 otherwise. Used
    /// only to break ties between two matching subnets.
    fn prefix_len(&self) -> u8 {
        match self.kind {
            TrafficRuleKind::Subnet => parse_cidr(&self.target)
                .map(|(_, prefix)| prefix)
                .unwrap_or(0),
            _ => 0,
        }
    }

    /// Does this rule match `dst`? A malformed target or an empty
    /// `resolved_ips` on a domain rule matches nothing, never
    /// everything.
    pub fn matches(&self, dst: IpAddr) -> bool {
        match self.kind {
            TrafficRuleKind::Ip => self
                .target
                .parse::<IpAddr>()
                .map(|ip| ip == dst)
                .unwrap_or(false),
            TrafficRuleKind::Subnet => parse_cidr(&self.target)
                .map(|(network, prefix)| ip_in_prefix(dst, network, prefix))
                .unwrap_or(false),
            TrafficRuleKind::Domain => self.resolved_ips.contains(&dst),
        }
    }
}

/// Per-path signals the future modes need (4.52–4.54). Defined now so
/// those slices only add ordering arms instead of changing the
/// [`TrafficModeEngine::order_candidates`] signature. All fields are
/// optional: a mode must treat a missing signal as "unknown", never
/// as a fabricated 0 (the same discipline as the 4.49 loss counters).
#[derive(Clone, Copy, Debug, Default)]
pub struct PathSignal {
    /// Latest round-trip time for this path, if observed.
    pub rtt_ms: Option<u64>,
    /// Transport loss rate for this path, if observed: QUIC
    /// lost / sent, or TCP retransmissions over first
    /// transmissions. The builders unify the two sources, so the
    /// ranking never knows which transport a rate came from.
    pub loss_rate: Option<f64>,
    /// Per-transport grade total (0–100) from 4.50, if computed.
    pub grade: Option<u8>,
    /// Windowed (last 10 s) transport loss rate, if observed
    /// (4.121 slice 5; QUIC legs since 4.131): the recent loss
    /// the sustained-duplication policy
    /// ([`crate::adaptive::AdaptiveFlow::decide`]) reads, as a
    /// fraction 0–1. The FFI feeds it from the snapshot's
    /// `retransRate10s` window; the CLI from per-tick counter
    /// deltas over the same 10 s window. Both windows take QUIC
    /// lost/sent and TCP retrans/sent deltas (shared selection in
    /// `crate::loss_window`), so sustained duplication can trigger
    /// on QUIC legs — the common case, previously blind. Only
    /// WireGuard legs (no loss counters) always read `None`.
    /// `None` is unknown, never a fabricated 0: an idle leg reads
    /// `None`, not clean.
    pub recent_loss_rate: Option<f64>,
    /// Whether this transport is paused (debug pause or
    /// battery-saver auto-pause). The policy never picks a paused
    /// leg as a duplicate target; the send loop's
    /// `redundant_fan_out_targets` exclusion is the backstop.
    /// `false` when the builder does not know (the CLI has no
    /// pause mechanism, so its legs are never paused).
    pub paused: bool,
}

/// The rule table: a default mode plus per-destination overrides.
/// JSON shape (shared with the Dart UI): `{"defaultMode": "default",
/// "rules": [...]}`. Unknown modes in JSON fall back to `default`
/// (see [`TrafficMode::from_wire_name`]); malformed JSON as a whole
/// falls back to an empty default engine — a bad rule set must never
/// break the session, it just means "spread like today".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficModeEngine {
    #[serde(default)]
    pub default_mode: TrafficMode,
    #[serde(default)]
    pub rules: Vec<TrafficRule>,
    /// Live DNS-observed IPs per domain rule (4.125), beside the
    /// rules' stored `resolved_ips`. Session state only: never
    /// serialized, relearned from live answers, and carried across
    /// a live rule update for rules that survive it unchanged (see
    /// [`TrafficModeEngine::carry_observed_from`]).
    #[serde(skip)]
    pub observed: DnsObservedIps,
}

impl TrafficModeEngine {
    /// Parse the JSON the UI hands over (session start / live update).
    /// `Err` on malformed JSON; the caller falls back to
    /// [`TrafficModeEngine::default`].
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Parse, falling back to the empty default engine on any error.
    pub fn from_json_or_default(json: &str) -> Self {
        Self::from_json(json).unwrap_or_default()
    }

    /// Does the rule table contain a domain rule? The DNS
    /// observation gate (4.125): with no domain rule, inbound
    /// packets are never parsed for DNS at all.
    pub fn has_domain_rules(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.kind == TrafficRuleKind::Domain)
    }

    /// Observe one inbound packet for DNS-learned domain-rule IPs
    /// (4.125). A no-op returning no additions unless the table
    /// has a domain rule AND the packet is a UDP-from-port-53 DNS
    /// response (see [`crate::dns_observed`]). Retention is narrow:
    /// a response feeds a rule only when its question name is the
    /// rule's exact target (case-insensitive; subdomains do not
    /// match) or a CNAME alias previously learned from that rule's
    /// own answers; the CNAME chain inside the response is then
    /// followed and its A/AAAA addresses retained with TTL expiry
    /// (grace floor + ceiling) in the rule's observed set. Answers
    /// for any other name are dropped unretained and unlogged.
    /// Returns the newly retained addresses so the caller can log
    /// them (domain, IP, TTL); refreshes of live entries are not
    /// returned. `now_ms` is the caller's monotonic session clock —
    /// the matcher never reads a wall clock.
    pub fn observe_dns_packet(
        &mut self,
        packet: &[u8],
        now_ms: u64,
    ) -> Vec<ObservedAddition> {
        if !self.has_domain_rules() {
            return Vec::new();
        }
        let Some(response) = parse_dns_response_packet(packet) else {
            return Vec::new();
        };
        let domain_rules: Vec<(String, String)> = self
            .rules
            .iter()
            .filter(|rule| rule.kind == TrafficRuleKind::Domain)
            .map(|rule| (rule.id.clone(), normalize_domain(&rule.target)))
            .filter(|(_, target)| !target.is_empty())
            .collect();
        let mut additions = Vec::new();
        for (rule_id, target) in domain_rules {
            // Roots: question names that are this rule's target or
            // a live alias learned from its own answers. Anything
            // else in the response — however it is shaped — cannot
            // feed this rule.
            let roots: Vec<String> = response
                .questions
                .iter()
                .filter(|name| {
                    **name == target
                        || self
                            .observed
                            .for_rule(&rule_id)
                            .map(|rule| rule.has_alias(name, now_ms))
                            .unwrap_or(false)
                })
                .cloned()
                .collect();
            if roots.is_empty() {
                continue;
            }
            // Follow the answer graph from the roots: A/AAAA
            // addresses are retained, CNAME edges are learned as
            // aliases and followed within this same response.
            let mut visited: Vec<String> = Vec::new();
            let mut queue: Vec<String> = roots;
            while let Some(name) = queue.pop() {
                if visited.contains(&name) || visited.len() >= 32 {
                    continue;
                }
                visited.push(name.clone());
                for answer in &response.answers {
                    if answer.name != name {
                        continue;
                    }
                    match &answer.kind {
                        DnsAnswerKind::Address(ip) => {
                            let is_new = self
                                .observed
                                .for_rule_mut(&rule_id)
                                .ips
                                .add(*ip, answer.ttl_secs, now_ms);
                            if is_new {
                                additions.push(ObservedAddition {
                                    rule_id: rule_id.clone(),
                                    domain: target.clone(),
                                    ip: *ip,
                                    ttl_secs: answer.ttl_secs,
                                });
                            }
                        }
                        DnsAnswerKind::Cname(alias) => {
                            self.observed
                                .for_rule_mut(&rule_id)
                                .add_alias(alias.clone(), answer.ttl_secs, now_ms);
                            if !visited.contains(alias) {
                                queue.push(alias.clone());
                            }
                        }
                    }
                }
            }
        }
        additions
    }

    /// Carry live observed state across a rule-table replacement
    /// (live update): entries survive only for domain rules still
    /// present with the same id AND the same normalized target —
    /// a removed or retargeted rule's learned IPs and aliases are
    /// dropped, never transferred to a different domain.
    pub fn carry_observed_from(&mut self, old: &TrafficModeEngine) {
        self.observed = old.observed.clone();
        let surviving: Vec<String> = self
            .rules
            .iter()
            .filter(|rule| rule.kind == TrafficRuleKind::Domain)
            .filter(|rule| {
                old.rules.iter().any(|old_rule| {
                    old_rule.kind == TrafficRuleKind::Domain
                        && old_rule.id == rule.id
                        && normalize_domain(&old_rule.target)
                            == normalize_domain(&rule.target)
                })
            })
            .map(|rule| rule.id.clone())
            .collect();
        self.observed
            .retain_rules(|id| surviving.iter().any(|keep| keep == id));
    }

    /// The mode governing one flow, from its destination IP, at
    /// monotonic time `now_ms`: the most specific matching rule
    /// wins, else the default mode. A domain rule matches its
    /// stored `resolved_ips` union its live DNS-observed IPs
    /// (4.125, unexpired at `now_ms`). All six modes have behavior
    /// since 4.100, so the returned mode is the one that governs
    /// the flow — there is no fallback left to apply in
    /// [`TrafficModeEngine::order_candidates`].
    pub fn mode_for_at(&self, dst: IpAddr, now_ms: u64) -> TrafficMode {
        let mut best: Option<&TrafficRule> = None;
        for rule in &self.rules {
            let matches = rule.matches(dst)
                || (rule.kind == TrafficRuleKind::Domain
                    && self.observed.rule_contains(&rule.id, dst, now_ms));
            if !matches {
                continue;
            }

            let replace = match best {
                None => true,
                Some(current) => {
                    let rank = rule.specificity_rank();
                    let current_rank = current.specificity_rank();
                    rank < current_rank
                        || (rank == current_rank
                            && rule.prefix_len() > current.prefix_len())
                }
            };
            if replace {
                best = Some(rule);
            }
        }
        best.map(|rule| rule.mode).unwrap_or(self.default_mode)
    }

    /// [`TrafficModeEngine::mode_for_at`] without a clock: stored
    /// `resolved_ips` only, exactly the pre-4.125 semantics.
    /// Observed entries all read as expired at `u64::MAX`, so a
    /// caller with no session clock can never match on learned
    /// state it cannot age. Pin points use `mode_for_at`.
    pub fn mode_for(&self, dst: IpAddr) -> TrafficMode {
        self.mode_for_at(dst, u64::MAX)
    }

    /// Order the transport indices for one packet's try-list, given the
    /// mode resolved by [`TrafficModeEngine::mode_for`]. The first
    /// entry is tried first; on send failure the caller tries the next
    /// one (the existing failover discipline is unchanged).
    ///
    /// `default` hash-spreads the flow over all transports, active
    /// transport last as the final fallback (it is already in the
    /// rotation when transports exist, so the append only fires for
    /// the empty-transport case). `best_transport` (4.52) ranks by the
    /// 4.50 per-transport grade first, then RTT, then loss; a missing
    /// signal sorts after any measured one, so an unmeasured path is
    /// never preferred over a measured one and never treated as
    /// perfect. `lowest_latency` (4.52) ranks on RTT alone — one
    /// metric, no grade or loss tiebreak. Both are deterministic in
    /// the signals, so a flow stays pinned to its first candidate
    /// while the transport set and the signals are stable (the same
    /// pinning discipline as the hash rotation, without per-packet
    /// re-pinning). `bandwidth_boost` (4.53) is the loss-weighted
    /// refinement of the default spreading: each transport gets a
    /// weight from its grade and loss rate (see [`bandwidth_weight`]),
    /// and the flow hash picks one transport with probability
    /// proportional to its weight — flows still stay pinned to one
    /// transport, there is no per-packet striping, and the remaining
    /// transports follow in weight order as the failover try-list.
    /// `redundant` (4.54) is NOT a pinning at all: the order is
    /// every transport in index order, and the caller fans the
    /// packet out to all of them instead of trying them in turn —
    /// duplication replaces pinning for that flow. The flow hash
    /// and the signals are ignored, so the fan-out set is the same
    /// for every packet of the flow; the pin points filter it to
    /// the live (non-paused) transports before sending. With one
    /// transport the fan-out is exactly one copy, i.e. the
    /// degenerate case is the default behavior. `adaptive` (4.100)
    /// is stateful and this arm is NOT its behavior: it is only the
    /// flow's initial placement — the best-transport ranking, the
    /// leg a new adaptive flow starts on. The real decisions
    /// (stay / move / spread / duplicate) live in
    /// [`crate::adaptive::AdaptiveFlowTable::pin_for_packet`], which
    /// the pin points call instead of this function when the
    /// resolved mode is adaptive; a caller that reaches this arm
    /// gets a sane order (the best leg first) but no promotion,
    /// handover, or duplication.
    pub fn order_candidates(
        &self,
        mode: TrafficMode,
        flow_hash: u64,
        count: usize,
        active_index: usize,
        signals: &[PathSignal],
    ) -> Vec<usize> {
        match mode {
            TrafficMode::Default => default_order(flow_hash, count, active_index),
            TrafficMode::BestTransport => {
                ranked_order(count, active_index, signals, best_transport_cmp)
            }
            TrafficMode::LowestLatency => {
                ranked_order(count, active_index, signals, lowest_latency_cmp)
            }
            TrafficMode::BandwidthBoost => {
                bandwidth_boost_order(flow_hash, count, active_index, signals)
            }
            TrafficMode::Redundant => redundant_order(count, active_index),
            TrafficMode::Adaptive => {
                ranked_order(count, active_index, signals, best_transport_cmp)
            }
        }
    }

    /// The mode governing one packet, from its destination IP:
    /// [`TrafficModeEngine::mode_for`] when the packet parses as IP,
    /// else the default mode. The pin points use this to decide
    /// whether the packet is a redundant fan-out (and to flag the
    /// frame for the server) before [`order_for_packet`] orders the
    /// candidates.
    pub fn mode_for_packet(&self, packet: &[u8]) -> TrafficMode {
        dst_ip(packet).map(|dst| self.mode_for(dst)).unwrap_or_default()
    }

    /// [`TrafficModeEngine::mode_for_packet`] at monotonic time
    /// `now_ms`, so live DNS-observed IPs match (4.125). The pin
    /// points use this; the clockless variant keeps stored-IP-only
    /// semantics.
    pub fn mode_for_packet_at(&self, packet: &[u8], now_ms: u64) -> TrafficMode {
        dst_ip(packet)
            .map(|dst| self.mode_for_at(dst, now_ms))
            .unwrap_or_default()
    }

    /// Convenience for the pin points: hash the packet, resolve its
    /// mode from the destination IP, and order the candidates in one
    /// call. Packets without a parseable destination IP (non-IP, or
    /// truncated) use the default mode — they still spread by hash.
    pub fn order_for_packet(
        &self,
        packet: &[u8],
        count: usize,
        active_index: usize,
        signals: &[PathSignal],
    ) -> Vec<usize> {
        self.order_for_packet_at(packet, count, active_index, signals, u64::MAX)
    }

    /// [`TrafficModeEngine::order_for_packet`] at monotonic time
    /// `now_ms`: the mode resolution sees live DNS-observed IPs
    /// (4.125), so a redundant rule matched only by an observed IP
    /// still orders the full fan-out set.
    pub fn order_for_packet_at(
        &self,
        packet: &[u8],
        count: usize,
        active_index: usize,
        signals: &[PathSignal],
        now_ms: u64,
    ) -> Vec<usize> {
        let flow = flow_hash(packet);
        let mode = self.mode_for_packet_at(packet, now_ms);
        self.order_candidates(mode, flow, count, active_index, signals)
    }
}

/// Redundant order (4.54): every transport in index order — the
/// fan-out set, not a try-list. The caller sends to all of them;
/// the pin points filter out paused paths first, so a paused path
/// never receives a duplicate. With no transports the active
/// transport is the only candidate, the same empty-set shape as
/// [`default_order`]; with one transport the list is just it, so
/// the single-transport degenerate case sends exactly one copy.
fn redundant_order(count: usize, active_index: usize) -> Vec<usize> {
    let mut candidates: Vec<usize> = (0..count).collect();
    if candidates.is_empty() {
        candidates.push(active_index);
    } else if !candidates.contains(&active_index) {
        candidates.push(active_index);
    }
    candidates
}

/// Today's spreading, extracted so both pin points share it: rotate
/// `0..count` by the flow hash, active transport appended last only
/// when it is not already in the list (empty transport set).
fn default_order(flow_hash: u64, count: usize, active_index: usize) -> Vec<usize> {
    let mut candidates: Vec<usize> = (0..count).collect();
    if candidates.is_empty() {
        candidates.push(active_index);
    } else {
        let pick = pick_index(flow_hash, candidates.len());
        candidates.rotate_left(pick);
        if !candidates.contains(&active_index) {
            candidates.push(active_index);
        }
    }
    candidates
}

/// Compare two optional measurements so a measured value always beats
/// an unknown one (the 4.49 discipline: missing is unknown, never a
/// fabricated 0). `higher_better` flips the measured order — grade
/// ranks higher-first, RTT and loss rank lower-first — without moving
/// the unknowns ahead of measured values.
fn cmp_measured<T: Ord>(
    a: Option<T>,
    b: Option<T>,
    higher_better: bool,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Some(x), Some(y)) => {
            if higher_better {
                y.cmp(&x)
            } else {
                x.cmp(&y)
            }
        }
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Same as [`cmp_measured`] for the loss rate, which is an `f64` and
/// has no `Ord`. A NaN rate (which the signal builders never produce
/// — loss is lost/sent over real counters) compares equal.
fn cmp_loss_rate(a: Option<f64>, b: Option<f64>) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (a, b) {
        (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

/// Best-transport ranking (4.52): the 4.50 grade first (higher wins),
/// then RTT (lower wins), then loss rate (lower wins). A missing
/// signal at any step sorts after any measured one, so the ranking
/// degrades gracefully as signals arrive: no grades yet → RTT
/// decides; no RTT yet either → loss decides; nothing measured →
/// index order (there is nothing to rank on, so every flow starts on
/// transport 0 until the first heartbeat pong or grade push).
fn best_transport_cmp(a: &PathSignal, b: &PathSignal) -> std::cmp::Ordering {
    cmp_measured(a.grade, b.grade, true)
        .then(cmp_measured(a.rtt_ms, b.rtt_ms, false))
        .then(cmp_loss_rate(a.loss_rate, b.loss_rate))
}

/// Lowest-latency ranking (4.52): a single metric — RTT, lower wins.
/// Deliberately NOT a re-skin of best transport: grade and loss never
/// enter the comparison, so a high-grade path with a slow RTT loses
/// to a low-grade path with a fast one. Missing RTT sorts after any
/// measured RTT; with nothing measured the order is index order.
fn lowest_latency_cmp(a: &PathSignal, b: &PathSignal) -> std::cmp::Ordering {
    cmp_measured(a.rtt_ms, b.rtt_ms, false)
}

/// Neutral grade for a transport with no grade yet (4.53): the
/// midpoint of the 0–100 scale. Unknown is neither perfect (100) nor
/// worthless (0) — an ungraded path gets a middling share of new
/// flows until its first grade push arrives.
const UNKNOWN_GRADE: f64 = 50.0;

/// Neutral loss rate for a transport with no loss observation yet
/// (4.53): 5%. Unknown loss is neither perfect (0 — a path that has
/// never been measured must not look lossless) nor dead (100%).
/// A non-finite rate (which the signal builders never produce) is
/// treated as unknown too.
const UNKNOWN_LOSS_RATE: f64 = 0.05;

/// Bandwidth-boost weight (4.53) for one transport:
///
/// `weight = (grade / 100) * (1 - loss_rate)`
///
/// Grade is the 4.50 per-transport total (higher = healthier);
/// loss is the 4.49 QUIC loss rate (lower = healthier), clamped to
/// [0, 1]. A fully lossy transport (loss >= 1) or a zero-grade one
/// weighs exactly 0: it never leads a new flow, but it stays in the
/// try-list last as a failover candidate — a dead-looking path is
/// still better than dropping the flow when every other send fails.
/// Unknown signals take the neutral values above, so with nothing
/// measured anywhere every transport weighs 0.5 * 0.95 = 0.475 and
/// the spread is uniform — bandwidth boost with no data IS the
/// default spreading, and it sharpens into a weighted spread only
/// as grades and loss observations arrive. RTT deliberately does
/// not enter the weight: latency is what `lowest_latency` is for;
/// boost is about how much traffic a path can carry, not how fast
/// it answers.
fn bandwidth_weight(signal: &PathSignal) -> f64 {
    let grade = signal.grade.map(|g| (g.min(100) as f64) / 100.0).unwrap_or(UNKNOWN_GRADE / 100.0);
    let loss = match signal.loss_rate {
        Some(rate) if rate.is_finite() => rate.clamp(0.0, 1.0),
        _ => UNKNOWN_LOSS_RATE,
    };
    grade * (1.0 - loss)
}

/// Bandwidth-boost ordering (4.53): the flow hash picks one
/// transport with probability proportional to its weight, and the
/// rest follow in weight order (ties by index) as the failover
/// try-list. The pick is a deterministic function of
/// (flow_hash, weights) — a flow stays pinned to its first
/// candidate while the transport set and the signals are stable,
/// with no per-packet re-pinning and no per-flow state in the
/// engine, the same pinning discipline as 4.52's ranked modes.
///
/// The hash is reduced modulo 1_000_000 and scaled into
/// [0, total_weight): integer arithmetic keeps the bucket
/// boundaries exact, and a well-distributed flow hash (FNV-1a over
/// the 5-tuple) lands uniformly in the buckets, so over many flows
/// each transport carries a share of new flows equal to its weight
/// fraction. When every weight is 0 (all paths fully lossy or
/// zero-graded) there is nothing to weight on, so the order falls
/// back to the default hash spread — traffic still flows. With no
/// transports the active transport is the only candidate, the same
/// empty-set shape as [`default_order`]. Signals are looked up by
/// transport index; a short slice pads with the default
/// (all-unknown) signal.
fn bandwidth_boost_order(
    flow_hash: u64,
    count: usize,
    active_index: usize,
    signals: &[PathSignal],
) -> Vec<usize> {
    if count == 0 {
        return vec![active_index];
    }
    let weights: Vec<f64> = (0..count)
        .map(|i| bandwidth_weight(&signals.get(i).copied().unwrap_or_default()))
        .collect();
    let total: f64 = weights.iter().sum();
    if !(total > 0.0) {
        // Nothing to weight on (all weights 0, or all NaN somehow):
        // spread by hash like the default mode.
        return default_order(flow_hash, count, active_index);
    }
    // Weighted pick: the hash lands uniformly in [0, total) and the
    // first transport whose cumulative weight passes it wins. The
    // final `unwrap_or` is float-safety only — the slot is strictly
    // below the total, so the walk always finds a positive-weight
    // transport.
    const WEIGHT_SCALE: u64 = 1_000_000;
    let slot = (flow_hash % WEIGHT_SCALE) as f64 / WEIGHT_SCALE as f64 * total;
    let mut cumulative = 0.0;
    let mut pick = weights
        .iter()
        .position(|w| {
            cumulative += *w;
            slot < cumulative
        })
        .unwrap_or_else(|| {
            weights
                .iter()
                .rposition(|w| *w > 0.0)
                .unwrap_or(0)
        });
    // A zero-weight transport has a zero-width bucket and can never
    // be picked by the walk above; guard anyway so a float edge
    // cannot hand a flow to a fully-lossy path first.
    if weights[pick] <= 0.0 {
        pick = weights
            .iter()
            .position(|w| *w > 0.0)
            .unwrap_or(0);
    }
    let mut rest: Vec<usize> = (0..count).filter(|&i| i != pick).collect();
    rest.sort_by(|&a, &b| {
        weights[b]
            .partial_cmp(&weights[a])
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.cmp(&b))
    });
    let mut ordered = vec![pick];
    ordered.extend(rest);
    if !ordered.contains(&active_index) {
        ordered.push(active_index);
    }
    ordered
}

/// Order `0..count` by a signal comparator. The transport index
/// breaks remaining ties so the order is deterministic for a given
/// signal set — that determinism is what pins a flow while the set
/// is stable. With no transports the active transport is the only
/// candidate (the same empty-set shape as [`default_order`]).
/// Signals are looked up by transport index; a short slice pads with
/// the default (all-unknown) signal, so a caller whose snapshot lags
/// the transport set still gets a full order.
fn ranked_order(
    count: usize,
    active_index: usize,
    signals: &[PathSignal],
    compare: fn(&PathSignal, &PathSignal) -> std::cmp::Ordering,
) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..count).collect();
    if indices.is_empty() {
        indices.push(active_index);
        return indices;
    }
    indices.sort_by(|&a, &b| {
        let sa = signals.get(a).copied().unwrap_or_default();
        let sb = signals.get(b).copied().unwrap_or_default();
        compare(&sa, &sb).then(a.cmp(&b))
    });
    if !indices.contains(&active_index) {
        indices.push(active_index);
    }
    indices
}

/// Parse `address/prefix` into (network address, prefix length).
/// Returns `None` on any malformed input, including a prefix that is
/// out of range for the address family.
pub fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (addr_str, prefix_str) = cidr.split_once('/')?;
    let addr: IpAddr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    let max = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return None;
    }
    Some((addr, prefix))
}

/// Is `addr` inside `network/prefix`? Families must match; a /0
/// prefix matches the whole family.
fn ip_in_prefix(addr: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (addr, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn ip_rule(id: &str, target: &str, mode: TrafficMode) -> TrafficRule {
        TrafficRule {
            id: id.to_string(),
            kind: TrafficRuleKind::Ip,
            target: target.to_string(),
            resolved_ips: vec![],
            mode,
        }
    }

    fn subnet_rule(id: &str, target: &str, mode: TrafficMode) -> TrafficRule {
        TrafficRule {
            id: id.to_string(),
            kind: TrafficRuleKind::Subnet,
            target: target.to_string(),
            resolved_ips: vec![],
            mode,
        }
    }

    fn domain_rule(id: &str, target: &str, ips: Vec<IpAddr>, mode: TrafficMode) -> TrafficRule {
        TrafficRule {
            id: id.to_string(),
            kind: TrafficRuleKind::Domain,
            target: target.to_string(),
            resolved_ips: ips,
            mode,
        }
    }

    #[test]
    fn wire_names_round_trip() {
        for mode in [
            TrafficMode::Default,
            TrafficMode::BestTransport,
            TrafficMode::LowestLatency,
            TrafficMode::BandwidthBoost,
            TrafficMode::Redundant,
            TrafficMode::Adaptive,
        ] {
            assert_eq!(TrafficMode::from_wire_name(mode.wire_name()), mode);
        }
        assert_eq!(TrafficMode::from_wire_name("nonsense"), TrafficMode::Default);
        assert_eq!(TrafficMode::from_wire_name(""), TrafficMode::Default);
    }

    #[test]
    fn all_six_modes_are_implemented() {
        assert!(TrafficMode::Default.is_implemented());
        assert!(TrafficMode::BestTransport.is_implemented());
        assert!(TrafficMode::LowestLatency.is_implemented());
        assert!(TrafficMode::BandwidthBoost.is_implemented());
        assert!(TrafficMode::Redundant.is_implemented());
        assert!(TrafficMode::Adaptive.is_implemented());
        assert_eq!(
            TrafficMode::Adaptive.effective(),
            TrafficMode::Adaptive
        );
        assert_eq!(
            TrafficMode::BestTransport.effective(),
            TrafficMode::BestTransport
        );
        assert_eq!(
            TrafficMode::LowestLatency.effective(),
            TrafficMode::LowestLatency
        );
        assert_eq!(
            TrafficMode::BandwidthBoost.effective(),
            TrafficMode::BandwidthBoost
        );
        assert_eq!(
            TrafficMode::Redundant.effective(),
            TrafficMode::Redundant
        );
    }

    #[test]
    fn no_rules_uses_default_mode() {
        let engine = TrafficModeEngine::default();
        assert_eq!(engine.mode_for(v4(1, 2, 3, 4)), TrafficMode::Default);
    }

    #[test]
    fn exact_ip_beats_subnet_beats_domain() {
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![
                domain_rule(
                    "d",
                    "example.com",
                    vec![v4(93, 184, 216, 34)],
                    TrafficMode::LowestLatency,
                ),
                subnet_rule("s", "93.184.216.0/24", TrafficMode::BandwidthBoost),
                ip_rule("i", "93.184.216.34", TrafficMode::BestTransport),
            ],
            ..Default::default()
        };
        // All three match; the exact-IP rule wins.
        assert_eq!(
            engine.mode_for(v4(93, 184, 216, 34)),
            TrafficMode::BestTransport
        );
        // Drop the IP rule: the subnet wins over the domain rule.
        let mut engine2 = engine.clone();
        engine2.rules.retain(|r| r.id != "i");
        assert_eq!(
            engine2.mode_for(v4(93, 184, 216, 34)),
            TrafficMode::BandwidthBoost
        );
        // Drop the subnet too: only the domain rule matches.
        engine2.rules.retain(|r| r.id != "s");
        assert_eq!(
            engine2.mode_for(v4(93, 184, 216, 34)),
            TrafficMode::LowestLatency
        );
        // A neighbour in the same /24 matches the subnet but not the
        // domain IPs or the exact IP.
        assert_eq!(
            engine.mode_for(v4(93, 184, 216, 99)),
            TrafficMode::BandwidthBoost
        );
    }

    #[test]
    fn longest_prefix_wins_between_subnets() {
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![
                subnet_rule("wide", "10.0.0.0/8", TrafficMode::BestTransport),
                subnet_rule("narrow", "10.1.2.0/24", TrafficMode::LowestLatency),
            ],
            ..Default::default()
        };
        let dst = v4(10, 1, 2, 3);
        assert!(engine.rules[0].matches(dst));
        assert!(engine.rules[1].matches(dst));
        // The narrower /24 wins over the /8.
        assert_eq!(engine.mode_for(dst), TrafficMode::LowestLatency);
        // Order independence: narrow first still wins — specificity
        // beats list order.
        let mut reversed = engine.clone();
        reversed.rules.reverse();
        assert_eq!(reversed.mode_for(dst), TrafficMode::LowestLatency);
    }

    #[test]
    fn first_rule_wins_on_equal_specificity() {
        // Two identical /8 subnets with different modes: the earliest
        // rule wins.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![
                subnet_rule("a", "10.0.0.0/8", TrafficMode::BestTransport),
                subnet_rule("b", "10.0.0.0/8", TrafficMode::LowestLatency),
            ],
            ..Default::default()
        };
        assert_eq!(
            engine.mode_for(v4(10, 9, 9, 9)),
            TrafficMode::BestTransport
        );
        // Reversing the list flips the winner — the tie-break is list
        // order, not mode.
        let mut reversed = engine.clone();
        reversed.rules.reverse();
        assert_eq!(
            reversed.mode_for(v4(10, 9, 9, 9)),
            TrafficMode::LowestLatency
        );
    }

    #[test]
    fn unresolved_domain_rule_matches_nothing() {
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![domain_rule("d", "unresolved.example", vec![], TrafficMode::Redundant)],
            ..Default::default()
        };
        assert_eq!(engine.mode_for(v4(1, 2, 3, 4)), TrafficMode::Default);
        assert!(!engine.rules[0].matches(v4(1, 2, 3, 4)));
    }

    #[test]
    fn malformed_rules_match_nothing() {
        assert!(!ip_rule("x", "not-an-ip", TrafficMode::Default).matches(v4(1, 2, 3, 4)));
        assert!(!subnet_rule("x", "10.0.0.0/33", TrafficMode::Default).matches(v4(10, 0, 0, 1)));
        assert!(!subnet_rule("x", "10.0.0.0", TrafficMode::Default).matches(v4(10, 0, 0, 1)));
        assert!(!subnet_rule("x", "10.0.0.0/abc", TrafficMode::Default).matches(v4(10, 0, 0, 1)));
        // Family mismatch: an IPv4 subnet never matches an IPv6 dst.
        assert!(!subnet_rule("x", "10.0.0.0/8", TrafficMode::Default)
            .matches(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn subnet_matching_edges() {
        let rule = subnet_rule("s", "192.0.2.0/24", TrafficMode::Default);
        assert!(rule.matches(v4(192, 0, 2, 0)));
        assert!(rule.matches(v4(192, 0, 2, 255)));
        assert!(!rule.matches(v4(192, 0, 3, 0)));
        let any = subnet_rule("any", "0.0.0.0/0", TrafficMode::Default);
        assert!(any.matches(v4(203, 0, 113, 7)));
        let v6 = TrafficRule {
            id: "v6".to_string(),
            kind: TrafficRuleKind::Subnet,
            target: "2001:db8::/32".to_string(),
            resolved_ips: vec![],
            mode: TrafficMode::Default,
        };
        assert!(v6.matches("2001:db8::1".parse().unwrap()));
        assert!(!v6.matches("2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn json_round_trip_and_bad_json_falls_back() {
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::BestTransport,
            rules: vec![
                domain_rule(
                    "r1",
                    "example.com",
                    vec![v4(93, 184, 216, 34)],
                    TrafficMode::LowestLatency,
                ),
                subnet_rule("r2", "10.0.0.0/8", TrafficMode::Redundant),
            ],
            ..Default::default()
        };
        let json = serde_json::to_string(&engine).expect("serialize");
        assert!(json.contains("\"defaultMode\":\"best_transport\""));
        assert!(json.contains("\"resolvedIps\":[\"93.184.216.34\"]"));
        let back = TrafficModeEngine::from_json(&json).expect("parse");
        assert_eq!(back, engine);
        // Unknown mode string in JSON falls back to default for that field.
        let unknown = r#"{"defaultMode":"nope","rules":[]}"#;
        assert_eq!(
            TrafficModeEngine::from_json(unknown).expect("parse").default_mode,
            TrafficMode::Default
        );
        // Malformed JSON as a whole falls back to the empty engine.
        assert_eq!(
            TrafficModeEngine::from_json_or_default("{not json"),
            TrafficModeEngine::default()
        );
        assert_eq!(
            TrafficModeEngine::from_json_or_default(""),
            TrafficModeEngine::default()
        );
    }

    #[test]
    fn default_order_spreads_by_hash_and_keeps_active() {
        let engine = TrafficModeEngine::default();
        // Two transports: the hash pick is first, the other second.
        for flow in 0..64u64 {
            let ordered = engine.order_candidates(TrafficMode::Default, flow, 2, 0, &[]);
            let pick = (flow % 2) as usize;
            assert_eq!(ordered, vec![pick, 1 - pick], "flow {flow}");
        }
        // Single transport reduces to just it.
        assert_eq!(
            engine.order_candidates(TrafficMode::Default, 7, 1, 0, &[]),
            vec![0]
        );
        // Empty transport set: active transport is the only candidate.
        assert_eq!(
            engine.order_candidates(TrafficMode::Default, 7, 0, 3, &[]),
            vec![3]
        );
    }

    #[test]
    fn redundant_order_covers_all_transports_regardless_of_hash() {
        let engine = TrafficModeEngine::default();
        // Every transport, in index order, for every flow hash — the
        // fan-out set, not a try-list. The hash must not move it.
        for flow in 0..64u64 {
            assert_eq!(
                engine.order_candidates(TrafficMode::Redundant, flow, 3, 0, &[]),
                vec![0, 1, 2],
                "flow {flow}: redundant must cover all transports"
            );
        }
        // Signals must not move it either: redundant ignores grade,
        // RTT, and loss alike.
        let signals = [
            signal(Some(99), Some(5), Some(0.0)),
            signal(Some(10), Some(500), Some(0.9)),
            signal(None, None, None),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::Redundant, 7, 3, 0, &signals),
            vec![0, 1, 2]
        );
        // Single transport: exactly one copy — the degenerate case
        // is the default behavior.
        assert_eq!(
            engine.order_candidates(TrafficMode::Redundant, 7, 1, 0, &[]),
            vec![0]
        );
        // Empty transport set: active transport is the only candidate.
        assert_eq!(
            engine.order_candidates(TrafficMode::Redundant, 7, 0, 3, &[]),
            vec![3]
        );
    }

    #[test]
    fn adaptive_stateless_order_is_the_best_transport_ranking() {
        // The Adaptive arm of order_candidates is only the flow's
        // initial placement (4.100): the best-transport ranking —
        // the leg a new adaptive flow starts on. The promotion /
        // handover / duplication decisions live in
        // AdaptiveFlowTable::pin_for_packet, not here.
        let engine = TrafficModeEngine::default();
        let signals = [
            signal(Some(80), Some(20), Some(0.01)),
            signal(Some(95), Some(200), Some(0.09)),
            signal(Some(70), Some(10), Some(0.0)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::Adaptive, 7, 3, 0, &signals),
            vec![1, 0, 2]
        );
        // No signals: index order, same as best transport with
        // nothing measured.
        assert_eq!(
            engine.order_candidates(TrafficMode::Adaptive, 7, 3, 0, &[]),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn mode_for_packet_resolves_redundant_rules() {
        // IPv4 UDP packet to 10.1.2.3 with a redundant rule for
        // 10.0.0.0/8: the packet's mode is redundant, and its
        // candidate list is the full fan-out set.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::Redundant)],
            ..Default::default()
        };
        let mut packet = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 1]); // src
        packet.extend_from_slice(&[10, 1, 2, 3]); // dst
        packet.extend_from_slice(&[1234u16.to_be_bytes(), 53u16.to_be_bytes()].concat());
        assert_eq!(engine.mode_for_packet(&packet), TrafficMode::Redundant);
        assert_eq!(engine.order_for_packet(&packet, 3, 0, &[]), vec![0, 1, 2]);
        // Same packet shape to an unmatched destination: default mode,
        // hash-spread order, not a fan-out.
        let mut other = packet.clone();
        other[16] = 203;
        assert_eq!(engine.mode_for_packet(&other), TrafficMode::Default);
        assert_eq!(
            engine.order_for_packet(&other, 3, 0, &[]),
            engine.order_candidates(
                TrafficMode::Default,
                flow_hash(&other),
                3,
                0,
                &[]
            )
        );
        // A non-IP packet has no destination to resolve: default.
        assert_eq!(engine.mode_for_packet(&[0x00, 0x01, 0x02]), TrafficMode::Default);
    }

    fn signal(grade: Option<u8>, rtt_ms: Option<u64>, loss_rate: Option<f64>) -> PathSignal {
        PathSignal {
            grade,
            rtt_ms,
            loss_rate,
            recent_loss_rate: None,
            paused: false,
        }
    }

    #[test]
    fn best_transport_ranks_grade_first() {
        let engine = TrafficModeEngine::default();
        // Grades 80 / 95 / 70: the 95-grade transport leads even
        // though its RTT is the worst of the three.
        let signals = [
            signal(Some(80), Some(20), Some(0.01)),
            signal(Some(95), Some(200), Some(0.09)),
            signal(Some(70), Some(10), Some(0.0)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &signals),
            vec![1, 0, 2]
        );
        // The flow hash must not move the pick: every flow of this
        // mode goes to the best-graded transport first.
        for flow in 0..16u64 {
            let ordered =
                engine.order_candidates(TrafficMode::BestTransport, flow, 3, 0, &signals);
            assert_eq!(ordered[0], 1, "flow {flow} must start on the best grade");
        }
    }

    #[test]
    fn best_transport_tiebreaks_rtt_then_loss() {
        let engine = TrafficModeEngine::default();
        // Equal grades: RTT decides (30 beats 50); the two 30 ms
        // paths are split by loss (1% beats 5%).
        let signals = [
            signal(Some(80), Some(50), Some(0.0)),
            signal(Some(80), Some(30), Some(0.05)),
            signal(Some(80), Some(30), Some(0.01)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &signals),
            vec![2, 1, 0]
        );
        // Equal grades and RTT: loss alone decides.
        let signals = [
            signal(Some(80), Some(30), Some(0.04)),
            signal(Some(80), Some(30), Some(0.02)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 2, 0, &signals),
            vec![1, 0]
        );
    }

    #[test]
    fn best_transport_tcp_loss_tiebreak() {
        // 4.121 slice 2: the loss tie-break is transport-agnostic
        // — a rate derived from TCP retransmits ranks exactly like
        // one from QUIC counters. Equal grades and RTT: the clean
        // TCP leg (0% retransmits) outranks the lossy QUIC leg
        // (9% lost), and a mildly lossy TCP leg (2%) still beats
        // the 9% QUIC one.
        let engine = TrafficModeEngine::default();
        let signals = [
            signal(Some(80), Some(30), Some(0.09)),
            signal(Some(80), Some(30), Some(0.0)),
            signal(Some(80), Some(30), Some(0.02)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &signals),
            vec![1, 2, 0]
        );
    }

    #[test]
    fn best_transport_unknown_signals_sort_last() {
        let engine = TrafficModeEngine::default();
        // An ungraded path never outranks a graded one, even with a
        // perfect-looking RTT: unknown is not good.
        let signals = [
            signal(None, Some(5), Some(0.0)),
            signal(Some(60), Some(500), Some(0.09)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 2, 0, &signals),
            vec![1, 0]
        );
        // No grades at all: RTT decides, unmeasured RTT last.
        let signals = [
            signal(None, None, Some(0.0)),
            signal(None, Some(40), None),
            signal(None, Some(20), None),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &signals),
            vec![2, 1, 0]
        );
        // Nothing measured anywhere: index order — deterministic, and
        // every flow starts on transport 0 until signals arrive.
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &[]),
            vec![0, 1, 2]
        );
        // A short signals slice pads with unknown: the missing path
        // sorts last behind measured ones.
        let signals = [signal(Some(90), Some(10), Some(0.0))];
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 3, 0, &signals),
            vec![0, 1, 2]
        );
        // Empty transport set: the active transport is the only
        // candidate, same shape as the default order.
        assert_eq!(
            engine.order_candidates(TrafficMode::BestTransport, 7, 0, 3, &signals),
            vec![3]
        );
    }

    #[test]
    fn lowest_latency_ranks_rtt_only() {
        let engine = TrafficModeEngine::default();
        // RTT 100 / 20 / 50: the 20 ms transport leads.
        let signals = [
            signal(Some(99), Some(100), Some(0.0)),
            signal(Some(10), Some(20), Some(0.09)),
            signal(Some(50), Some(50), Some(0.01)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 3, 0, &signals),
            vec![1, 2, 0],
            "grade and loss must not enter a lowest-latency ranking"
        );
        // A high-grade path with a slow RTT loses to a low-grade path
        // with a fast one — this is what makes lowest-latency its own
        // mode, not a re-skin of best transport.
        let signals = [
            signal(Some(99), Some(300), Some(0.0)),
            signal(Some(40), Some(25), Some(0.09)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 2, 0, &signals),
            vec![1, 0]
        );
        // The flow hash must not move the pick either.
        for flow in 0..16u64 {
            let ordered =
                engine.order_candidates(TrafficMode::LowestLatency, flow, 2, 0, &signals);
            assert_eq!(ordered[0], 1, "flow {flow} must start on the lowest RTT");
        }
    }

    #[test]
    fn lowest_latency_unknown_rtt_sorts_last() {
        let engine = TrafficModeEngine::default();
        let signals = [signal(None, None, None), signal(None, Some(40), None)];
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 2, 0, &signals),
            vec![1, 0]
        );
        // Nothing measured: index order.
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 3, 0, &[]),
            vec![0, 1, 2]
        );
        // Equal RTTs: index order (deterministic, no second metric).
        let signals = [signal(None, Some(30), None), signal(None, Some(30), None)];
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 2, 0, &signals),
            vec![0, 1]
        );
        // Empty transport set: active transport only.
        assert_eq!(
            engine.order_candidates(TrafficMode::LowestLatency, 7, 0, 2, &[]),
            vec![2]
        );
    }

    #[test]
    fn bandwidth_boost_weight_formula() {
        // weight = (grade / 100) * (1 - loss): grade 90, lossless.
        assert!((bandwidth_weight(&signal(Some(90), None, Some(0.0))) - 0.9).abs() < 1e-9);
        // Loss discounts the weight: grade 90 at 50% loss -> 0.45,
        // below a clean grade-50 path (0.5) — loss can demote a
        // high-grade path, which is the point of the mode.
        assert!((bandwidth_weight(&signal(Some(90), None, Some(0.5))) - 0.45).abs() < 1e-9);
        // Fully lossy weighs 0, whatever the grade.
        assert_eq!(bandwidth_weight(&signal(Some(100), None, Some(1.0))), 0.0);
        // Zero grade weighs 0, whatever the loss.
        assert_eq!(bandwidth_weight(&signal(Some(0), None, Some(0.0))), 0.0);
        // A loss rate above 1 clamps: still just fully lossy.
        assert_eq!(bandwidth_weight(&signal(Some(100), None, Some(2.0))), 0.0);
        // Unknown grade -> neutral 50, unknown loss -> neutral 5%:
        // 0.5 * 0.95 = 0.475 — neither perfect nor zero.
        assert!((bandwidth_weight(&signal(None, None, None)) - 0.475).abs() < 1e-9);
        // Unknown grade with a measured loss still uses that loss.
        assert!((bandwidth_weight(&signal(None, None, Some(0.0))) - 0.5).abs() < 1e-9);
        // A NaN loss rate is treated as unknown, not as 0 or 1.
        assert!((bandwidth_weight(&signal(Some(80), None, Some(f64::NAN))) - 0.76).abs() < 1e-9);
        // RTT never enters the weight: latency is lowest_latency's
        // job, boost is about how much traffic a path can carry.
        assert_eq!(
            bandwidth_weight(&signal(Some(80), Some(5), Some(0.0))),
            bandwidth_weight(&signal(Some(80), Some(5000), Some(0.0)))
        );
    }

    #[test]
    fn bandwidth_boost_weight_tcp_loss_rate() {
        // 4.121 slice 2: a loss rate derived from TCP retransmits
        // discounts the weight exactly like a QUIC one — the
        // weight never knows which transport the rate came from.
        // Grade 80 at a 10% TCP retransmit rate -> 0.8 * 0.9.
        assert!((bandwidth_weight(&signal(Some(80), None, Some(0.10))) - 0.72).abs() < 1e-9);
        // The same grade with a clean TCP leg keeps its full
        // weight: 0.8 * 1.0.
        assert!((bandwidth_weight(&signal(Some(80), None, Some(0.0))) - 0.8).abs() < 1e-9);
    }

    /// Count first-picks over 1000 spread-out flow hashes. The step
    /// 9973 is coprime to the 1_000_000 weight scale, so the residues
    /// cover the buckets near-uniformly (verified by hand: 2:1
    /// weights give 669/331, equal weights 502/498).
    fn boost_first_pick_counts(signals: &[PathSignal], count: usize) -> Vec<usize> {
        let engine = TrafficModeEngine::default();
        let mut counts = vec![0usize; count];
        for i in 0..1000u64 {
            let ordered = engine.order_candidates(
                TrafficMode::BandwidthBoost,
                i.wrapping_mul(9973),
                count,
                0,
                signals,
            );
            counts[ordered[0]] += 1;
        }
        counts
    }

    #[test]
    fn bandwidth_boost_spreads_flows_by_weight() {
        let engine = TrafficModeEngine::default();
        // Grades 90 vs 45, both lossless: weights 0.9 vs 0.45, a 2:1
        // spread — about two thirds of new flows on transport 0.
        let signals = [signal(Some(90), None, Some(0.0)), signal(Some(45), None, Some(0.0))];
        let counts = boost_first_pick_counts(&signals, 2);
        assert!(
            (630..=710).contains(&counts[0]),
            "2:1 weights must give transport 0 ~2/3 of flows, got {counts:?}"
        );
        assert_eq!(counts[0] + counts[1], 1000);
        // Three-way: weights 0.9 / 0.45 / 0.225 (4:2:1) — the best
        // path carries just over half the new flows.
        let signals = [
            signal(Some(90), None, Some(0.0)),
            signal(Some(45), None, Some(0.0)),
            signal(Some(90), None, Some(0.75)),
        ];
        let counts = boost_first_pick_counts(&signals, 3);
        assert!(
            (530..=615).contains(&counts[0]),
            "4:2:1 weights must give transport 0 ~4/7 of flows, got {counts:?}"
        );
        assert!(
            (250..=325).contains(&counts[1]),
            "transport 1 must get ~2/7 of flows, got {counts:?}"
        );
        // The pick is deterministic in (flow, signals): the same
        // flow always lands on the same transport while the signals
        // are stable — that determinism IS the pinning.
        for flow in [0u64, 1, 42, 700_000, 999_999] {
            let a = engine.order_candidates(TrafficMode::BandwidthBoost, flow, 3, 0, &signals);
            let b = engine.order_candidates(TrafficMode::BandwidthBoost, flow, 3, 0, &signals);
            assert_eq!(a, b, "flow {flow} must pin deterministically");
        }
    }

    #[test]
    fn bandwidth_boost_failover_follows_weight_order() {
        let engine = TrafficModeEngine::default();
        // Weights 0.3 / 0.9 / 0.6 (grades 30 / 90 / 60, lossless):
        // cumulative buckets in index order are [0, 0.3), [0.3, 1.2),
        // [1.2, 1.8) of total 1.8, i.e. hash%1_000_000 below 166667
        // picks transport 0, 166667..666666 picks 1, above picks 2.
        let signals = [
            signal(Some(30), None, Some(0.0)),
            signal(Some(90), None, Some(0.0)),
            signal(Some(60), None, Some(0.0)),
        ];
        assert_eq!(
            engine.order_candidates(TrafficMode::BandwidthBoost, 0, 3, 0, &signals),
            vec![0, 1, 2],
            "flow 0 lands in transport 0's bucket; the rest follow by weight"
        );
        assert_eq!(
            engine.order_candidates(TrafficMode::BandwidthBoost, 300_000, 3, 0, &signals),
            vec![1, 2, 0],
            "flow 300000 lands in transport 1's bucket"
        );
        assert_eq!(
            engine.order_candidates(TrafficMode::BandwidthBoost, 700_000, 3, 0, &signals),
            vec![2, 1, 0],
            "flow 700000 lands in transport 2's bucket"
        );
    }

    #[test]
    fn bandwidth_boost_loss_discounts_a_high_grade_path() {
        let engine = TrafficModeEngine::default();
        // Grade 90 at 50% loss (weight 0.45) vs grade 50 lossless
        // (weight 0.5): the lossy high-grade path carries slightly
        // FEWER new flows than the clean mid-grade one.
        let signals = [signal(Some(90), None, Some(0.5)), signal(Some(50), None, Some(0.0))];
        let counts = boost_first_pick_counts(&signals, 2);
        assert!(
            (430..=520).contains(&counts[0]),
            "lossy grade-90 must get ~47% of flows, got {counts:?}"
        );
        assert_eq!(counts[0] + counts[1], 1000);
        let _ = engine;
    }

    #[test]
    fn bandwidth_boost_unknown_signals_are_neutral() {
        // Nothing measured anywhere: every weight is 0.475, so the
        // spread is uniform — boost with no data IS the default
        // spreading, and it sharpens only as signals arrive.
        let counts = boost_first_pick_counts(&[], 2);
        assert!(
            (450..=550).contains(&counts[0]) && (450..=550).contains(&counts[1]),
            "all-unknown signals must spread flows ~evenly, got {counts:?}"
        );
        // One known-good path vs one unknown: the known path leads
        // (~65%), but the unknown path still gets a real share
        // (~35%) — unknown is neither zero nor perfect.
        let signals = [signal(Some(90), None, Some(0.0)), signal(None, None, None)];
        let counts = boost_first_pick_counts(&signals, 2);
        assert!(
            (615..=695).contains(&counts[0]),
            "known-good must lead the unknown path, got {counts:?}"
        );
        assert!(
            (305..=385).contains(&counts[1]),
            "unknown path must still carry a real share, got {counts:?}"
        );
        // A short signals slice pads with unknown: the missing path
        // is neutral, not dead and not preferred.
        let signals = [signal(Some(90), None, Some(0.0))];
        let counts = boost_first_pick_counts(&signals, 3);
        assert_eq!(counts[0] + counts[1] + counts[2], 1000);
        assert!(
            counts[1] > 0 && counts[2] > 0,
            "padded-unknown paths must still receive flows, got {counts:?}"
        );
    }

    #[test]
    fn bandwidth_boost_fully_lossy_never_leads_but_stays_in_try_list() {
        let engine = TrafficModeEngine::default();
        // Transport 0 is fully lossy (weight 0) despite a perfect
        // grade; transport 1 is mid-grade and clean.
        let signals = [signal(Some(100), None, Some(1.0)), signal(Some(60), None, Some(0.0))];
        for flow in 0..1000u64 {
            let ordered =
                engine.order_candidates(TrafficMode::BandwidthBoost, flow.wrapping_mul(9973), 2, 0, &signals);
            assert_eq!(ordered[0], 1, "flow {flow} must never lead on a fully-lossy path");
            assert_eq!(ordered, vec![1, 0], "the lossy path stays last as failover");
        }
        // Same for a zero-grade path: never first, still listed.
        let signals = [signal(Some(0), None, Some(0.0)), signal(Some(60), None, Some(0.0))];
        let ordered = engine.order_candidates(TrafficMode::BandwidthBoost, 0, 2, 0, &signals);
        assert_eq!(ordered, vec![1, 0]);
    }

    #[test]
    fn bandwidth_boost_all_zero_weights_fall_back_to_hash_spread() {
        let engine = TrafficModeEngine::default();
        // Every weight is 0 (zero grade + fully lossy): nothing to
        // weight on, so the order is exactly the default hash spread
        // and traffic still flows.
        let signals = [signal(Some(0), None, Some(0.0)), signal(Some(100), None, Some(1.0))];
        for flow in 0..64u64 {
            assert_eq!(
                engine.order_candidates(TrafficMode::BandwidthBoost, flow, 2, 0, &signals),
                engine.order_candidates(TrafficMode::Default, flow, 2, 0, &signals),
                "flow {flow}: all-zero weights must equal the default order"
            );
        }
    }

    #[test]
    fn bandwidth_boost_empty_set_and_single_transport() {
        let engine = TrafficModeEngine::default();
        assert_eq!(
            engine.order_candidates(TrafficMode::BandwidthBoost, 7, 0, 3, &[]),
            vec![3]
        );
        assert_eq!(
            engine.order_candidates(TrafficMode::BandwidthBoost, 7, 1, 0, &[]),
            vec![0]
        );
    }

    #[test]
    fn order_for_packet_modes_use_signals() {
        // IPv4 UDP packet to 10.1.2.3 with a best-transport rule for
        // 10.0.0.0/8: the best-graded transport leads the try-list.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::BestTransport)],
            ..Default::default()
        };
        let mut packet = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 1]); // src
        packet.extend_from_slice(&[10, 1, 2, 3]); // dst
        packet.extend_from_slice(&[1234u16.to_be_bytes(), 53u16.to_be_bytes()].concat());
        let signals = [
            signal(Some(70), Some(10), Some(0.0)),
            signal(Some(90), Some(80), Some(0.0)),
        ];
        let ordered = engine.order_for_packet(&packet, 2, 0, &signals);
        assert_eq!(ordered, vec![1, 0]);
        // Same packet, lowest-latency rule: the fast-RTT transport
        // leads even though its grade is worse.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::LowestLatency)],
            ..Default::default()
        };
        let ordered = engine.order_for_packet(&packet, 2, 0, &signals);
        assert_eq!(ordered, vec![0, 1]);
    }

    #[test]
    fn order_for_packet_bandwidth_boost_rule_uses_weights() {
        // IPv4 UDP packet to 10.1.2.3 with a bandwidth-boost rule for
        // 10.0.0.0/8: transport 0 is fully lossy (weight 0), so the
        // packet must lead on transport 1 whatever its flow hash is
        // — the rule's mode, not the hash, decides the pick.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::BandwidthBoost)],
            ..Default::default()
        };
        let mut packet = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 1]); // src
        packet.extend_from_slice(&[10, 1, 2, 3]); // dst
        packet.extend_from_slice(&[1234u16.to_be_bytes(), 53u16.to_be_bytes()].concat());
        let signals = [
            signal(Some(100), Some(10), Some(1.0)),
            signal(Some(10), Some(500), Some(0.0)),
        ];
        let ordered = engine.order_for_packet(&packet, 2, 0, &signals);
        assert_eq!(ordered, vec![1, 0]);
    }

    #[test]
    fn listen_mixlr_rule_matches_user_observed_ip() {
        // Tonight's redundant test target (user-corrected 2026-11-06:
        // listen.mixlr.com hosts the actual Winterhawks stream;
        // winterhawks.codingwell.net is just the player page).
        //
        // RESOLVER DEPENDENCE (proven 2026-11-06): the same name yields
        // different IPs on different networks — the user observes
        // 15.235.46.15 on their network, this VM's resolver returns
        // 198.18.232.237. Neither IP is baked into the app: the rule is
        // always resolved on-device with the device's own resolver, at
        // save time and again on VPN start, and matches ALL returned
        // IPs. Here 15.235.46.15 is test INPUT data only (the user's
        // observed reading, passed in as the rule's resolved set), not
        // a claim about what the domain resolves to.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![domain_rule(
                "mixlr",
                "listen.mixlr.com",
                vec![v4(15, 235, 46, 15)],
                TrafficMode::Redundant,
            )],
            ..Default::default()
        };
        assert_eq!(
            engine.mode_for(v4(15, 235, 46, 15)),
            TrafficMode::Redundant,
            "traffic to the user's observed stream IP must take the rule's mode"
        );
        // A destination NOT in the resolved set falls back to the
        // default mode — a rule never captures traffic it was not
        // resolved to. (That includes an address another network's
        // resolver would return for the same name: the rule matches
        // only what THIS device resolved.)
        assert_eq!(
            engine.mode_for(v4(203, 0, 113, 9)),
            TrafficMode::Default,
            "an IP outside the resolved set must fall back to default"
        );
        assert_eq!(
            engine.mode_for(v4(93, 184, 216, 34)),
            TrafficMode::Default
        );
    }

    #[test]
    fn domain_rule_matches_every_resolved_ip() {
        // A resolver may return several IPs for one domain (round-robin
        // / geo-DNS); the rule must match ALL of them, not just the first.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![domain_rule(
                "multi",
                "multi.example",
                vec![v4(203, 0, 113, 1), v4(203, 0, 113, 2), v4(203, 0, 113, 3)],
                TrafficMode::LowestLatency,
            )],
            ..Default::default()
        };
        for ip in [v4(203, 0, 113, 1), v4(203, 0, 113, 2), v4(203, 0, 113, 3)] {
            assert_eq!(engine.mode_for(ip), TrafficMode::LowestLatency);
        }
        assert_eq!(
            engine.mode_for(v4(203, 0, 113, 4)),
            TrafficMode::Default,
            "an unlisted IP in the same /24 still falls back to default"
        );
    }

    #[test]
    fn order_for_packet_uses_dst_ip() {
        // IPv4 UDP packet to 10.1.2.3 with a subnet rule for 10.0.0.0/8.
        let engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::Redundant)],
            ..Default::default()
        };
        let mut packet = vec![0x45u8, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        packet.extend_from_slice(&[192, 0, 2, 1]); // src
        packet.extend_from_slice(&[10, 1, 2, 3]); // dst
        packet.extend_from_slice(&[1234u16.to_be_bytes(), 53u16.to_be_bytes()].concat());
        let ordered = engine.order_for_packet(&packet, 2, 0, &[]);
        let expected =
            engine.order_candidates(TrafficMode::Default, flow_hash(&packet), 2, 0, &[]);
        assert_eq!(ordered, expected);
        // Non-IP packet: default mode, still hash-spread.
        let ordered = engine.order_for_packet(&[0x00, 0x01, 0x02], 2, 0, &[]);
        assert_eq!(ordered.len(), 2);
    }

    // ---- DNS-observed IPs (4.125) ----

    fn dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// Inbound IPv4/UDP packet from port 53 carrying a DNS response
    /// for `question` with the given answers: (owner, type, ttl,
    /// rdata) where owner None means a compression pointer to the
    /// question name.
    fn dns_response_packet(
        question: &str,
        answers: &[(Option<&str>, u16, u32, Vec<u8>)],
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&0x1234u16.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend(dns_name(question));
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for (owner, rtype, ttl, rdata) in answers {
            match owner {
                Some(name) => msg.extend(dns_name(name)),
                None => msg.extend_from_slice(&[0xc0, 0x0c]),
            }
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&ttl.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        let udp_len = 8 + msg.len();
        let mut packet = vec![0x45u8, 0];
        packet.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        packet.extend_from_slice(&[8, 8, 8, 8]);
        packet.extend_from_slice(&[10, 8, 0, 2]);
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.extend_from_slice(&51000u16.to_be_bytes());
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&msg);
        packet
    }

    fn mixlr_engine() -> TrafficModeEngine {
        TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![domain_rule(
                "mixlr",
                "listen.mixlr.com",
                vec![v4(203, 0, 113, 1)],
                TrafficMode::Redundant,
            )],
            ..Default::default()
        }
    }

    #[test]
    fn observed_ip_matches_until_expiry() {
        let mut engine = mixlr_engine();
        // Stored IP matches with or without a clock.
        assert_eq!(engine.mode_for(v4(203, 0, 113, 1)), TrafficMode::Redundant);
        // A freshly rotated IP does not match yet.
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 7), 1_000),
            TrafficMode::Default
        );
        let packet = dns_response_packet(
            "listen.mixlr.com",
            &[(None, 1, 30, vec![203, 0, 113, 7])],
        );
        let additions = engine.observe_dns_packet(&packet, 1_000);
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].domain, "listen.mixlr.com");
        assert_eq!(additions[0].ip, v4(203, 0, 113, 7));
        assert_eq!(additions[0].ttl_secs, 30);
        // Now it matches — at pin time, with the session clock.
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 7), 2_000),
            TrafficMode::Redundant
        );
        // The clockless legacy lookup stays stored-only.
        assert_eq!(engine.mode_for(v4(203, 0, 113, 7)), TrafficMode::Default);
        // TTL 30 s but the grace floor holds it to 120 s...
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 7), 1_000 + 119_999),
            TrafficMode::Redundant
        );
        // ...and past that it expires back to default.
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 7), 1_000 + 120_000),
            TrafficMode::Default
        );
        // Re-observing the same live entry is a refresh, not an
        // addition (no duplicate log line).
        assert!(engine.observe_dns_packet(&packet, 2_000).is_empty());
    }

    #[test]
    fn non_rule_domains_are_never_retained() {
        let mut engine = mixlr_engine();
        // A response for another name entirely.
        let other = dns_response_packet(
            "example.com",
            &[(None, 1, 300, vec![203, 0, 113, 50])],
        );
        assert!(engine.observe_dns_packet(&other, 1_000).is_empty());
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 50), 2_000),
            TrafficMode::Default
        );
        assert!(engine.observed.is_empty());
        // A subdomain of the rule target does not match either:
        // exact-name only, the same semantics pre-resolution had.
        let sub = dns_response_packet(
            "www.listen.mixlr.com",
            &[(None, 1, 300, vec![203, 0, 113, 51])],
        );
        assert!(engine.observe_dns_packet(&sub, 1_000).is_empty());
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 51), 2_000),
            TrafficMode::Default
        );
        // An answer naming the rule domain inside a response whose
        // QUESTION is another name cannot feed the rule.
        let smuggled = dns_response_packet(
            "example.com",
            &[(Some("listen.mixlr.com"), 1, 300, vec![203, 0, 113, 52])],
        );
        assert!(engine.observe_dns_packet(&smuggled, 1_000).is_empty());
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 52), 2_000),
            TrafficMode::Default
        );
        // Case does not matter: resolvers echo 0x20-randomized case.
        let cased = dns_response_packet(
            "LiStEn.MiXlR.CoM",
            &[(None, 1, 300, vec![203, 0, 113, 53])],
        );
        assert_eq!(engine.observe_dns_packet(&cased, 1_000).len(), 1);
        assert_eq!(
            engine.mode_for_at(v4(203, 0, 113, 53), 2_000),
            TrafficMode::Redundant
        );
    }

    #[test]
    fn cname_chain_and_alias_tracking() {
        let mut engine = mixlr_engine();
        // listen.mixlr.com CNAME edge.cdn.example, A on the alias,
        // all in one response: the chain is followed.
        let chained = dns_response_packet(
            "listen.mixlr.com",
            &[
                (None, 5, 300, dns_name("edge.cdn.example")),
                (Some("edge.cdn.example"), 1, 60, vec![198, 51, 100, 9]),
            ],
        );
        let additions = engine.observe_dns_packet(&chained, 1_000);
        assert_eq!(additions.len(), 1);
        assert_eq!(additions[0].ip, v4(198, 51, 100, 9));
        assert_eq!(
            engine.mode_for_at(v4(198, 51, 100, 9), 2_000),
            TrafficMode::Redundant
        );
        // A later SEPARATE query for the alias alone (resolver
        // cached the CNAME) still feeds the rule, because the
        // alias was learned from the rule name's own answer.
        let alias_only = dns_response_packet(
            "edge.cdn.example",
            &[(None, 1, 60, vec![198, 51, 100, 10])],
        );
        assert_eq!(engine.observe_dns_packet(&alias_only, 3_000).len(), 1);
        assert_eq!(
            engine.mode_for_at(v4(198, 51, 100, 10), 4_000),
            TrafficMode::Redundant
        );
        // But an alias never learned from this rule feeds nothing.
        let stranger = dns_response_packet(
            "other.cdn.example",
            &[(None, 1, 60, vec![198, 51, 100, 11])],
        );
        assert!(engine.observe_dns_packet(&stranger, 3_000).is_empty());
        assert_eq!(
            engine.mode_for_at(v4(198, 51, 100, 11), 4_000),
            TrafficMode::Default
        );
        // After the alias expires (TTL 300 s from t=1000), the
        // alias alone no longer feeds the rule.
        let late = dns_response_packet(
            "edge.cdn.example",
            &[(None, 1, 60, vec![198, 51, 100, 12])],
        );
        assert!(engine.observe_dns_packet(&late, 1_000 + 300_000).is_empty());
    }

    #[test]
    fn no_domain_rules_means_no_observation() {
        let mut engine = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![subnet_rule("s", "10.0.0.0/8", TrafficMode::Redundant)],
            ..Default::default()
        };
        let packet = dns_response_packet(
            "listen.mixlr.com",
            &[(None, 1, 300, vec![203, 0, 113, 7])],
        );
        assert!(engine.observe_dns_packet(&packet, 1_000).is_empty());
        assert!(engine.observed.is_empty());
        // Garbage and non-DNS packets are ignored, never panics.
        let mut engine = mixlr_engine();
        assert!(engine.observe_dns_packet(&[0xff; 64], 1_000).is_empty());
        assert!(engine.observe_dns_packet(&[], 1_000).is_empty());
        assert!(engine.observed.is_empty());
    }

    #[test]
    fn observed_state_survives_rule_update_only_for_same_rule() {
        let mut engine = mixlr_engine();
        let packet = dns_response_packet(
            "listen.mixlr.com",
            &[(None, 1, 300, vec![203, 0, 113, 7])],
        );
        engine.observe_dns_packet(&packet, 1_000);
        // Same rule (id + target) in the new table: observed IPs
        // carry over, so a live rule push does not un-match flows.
        let mut updated = mixlr_engine();
        updated.carry_observed_from(&engine);
        assert_eq!(
            updated.mode_for_at(v4(203, 0, 113, 7), 2_000),
            TrafficMode::Redundant
        );
        // Retargeted rule: learned state is dropped, not
        // transferred to the new domain.
        let mut retargeted = TrafficModeEngine {
            default_mode: TrafficMode::Default,
            rules: vec![domain_rule(
                "mixlr",
                "other.example.com",
                vec![],
                TrafficMode::Redundant,
            )],
            ..Default::default()
        };
        retargeted.carry_observed_from(&engine);
        assert!(retargeted.observed.is_empty());
        // Removed rule: dropped too.
        let mut emptied = TrafficModeEngine::default();
        emptied.carry_observed_from(&engine);
        assert!(emptied.observed.is_empty());
    }

    #[test]
    fn observed_ips_are_never_serialized() {
        let mut engine = mixlr_engine();
        let packet = dns_response_packet(
            "listen.mixlr.com",
            &[(None, 1, 300, vec![203, 0, 113, 7])],
        );
        engine.observe_dns_packet(&packet, 1_000);
        let json = serde_json::to_string(&engine).expect("serialize");
        assert!(!json.contains("203.0.113.7"), "json: {json}");
        assert!(json.contains("203.0.113.1"), "stored IP stays: {json}");
        // And a table parsed from JSON starts with no observed state.
        let back = TrafficModeEngine::from_json(&json).expect("parse");
        assert!(back.observed.is_empty());
        assert_eq!(
            back.mode_for_at(v4(203, 0, 113, 7), 2_000),
            TrafficMode::Default
        );
    }

}
