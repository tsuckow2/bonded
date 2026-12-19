//! DNS-observed IPs for domain rules (4.125).
//!
//! Domain rules used to match only the IPs pre-resolved when the
//! rule was saved / on VPN start. A rotating CDN answer (the
//! motivating case: `listen.mixlr.com` returns a different IP on
//! nearly every lookup) made that stored list a stale subset, so
//! flows to freshly returned IPs never matched the rule.
//!
//! The fix observes DNS *responses* already flowing through the
//! tunnel and adds the addresses they carry to the matching domain
//! rule's live match set, beside the stored `resolved_ips`.
//! Matching stays IP-based at flow-pin time; what changed is only
//! how the IP set is learned.
//!
//! Privacy posture (Tom consciously approved reversing the old
//! "never snooped" rule for exactly this, 2026-12-18): responses
//! are parsed ONLY to learn IPs for user-configured domain rules.
//! Addresses are retained only for names matching a domain rule
//! target (exact name, case-insensitive — subdomains of the target
//! do NOT match; add a rule for the subdomain if that is what is
//! wanted, the same semantics pre-resolution always had) or a
//! CNAME alias learned from that rule name's own answers. The
//! CNAME chain inside one response is followed, and aliases are
//! remembered (bounded, expiring) so a later separate query for
//! the alias name still retains its addresses. Non-matching query
//! names are never retained and never logged. Parsing only happens
//! when at least one domain rule exists, and only for inbound UDP
//! packets with source port 53 — zero cost and zero behavior
//! change otherwise. TCP/53 is not parsed (stream reassembly is
//! out of scope; recorded as a follow-up in plan row 4.125), and
//! DoH / Private DNS (DoT) answers bypass plaintext observation
//! entirely — pre-resolution remains the fallback for those.
//!
//! Everything here is pure: the parser takes bytes, the sets take
//! an injected monotonic `now_ms`, and nothing reads a wall clock.
//! The session runtime owns the mutable state (inside its
//! [`crate::traffic_mode::TrafficModeEngine`]) and feeds inbound
//! packets in.
//!
//! The input is untrusted — any host can send UDP from port 53 —
//! so the parser is hand-rolled with every length checked,
//! compression pointers constrained to point strictly backwards
//! (no loops), and hard caps on questions, answers, name length,
//! and pointer jumps. Malformed, truncated, or hostile input is
//! ignored, never panics.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Grace floor for an observed entry's lifetime: an entry lives at
/// least this long even when the DNS TTL is shorter. Apps resolve
/// and then connect, and a rotating answer may carry a TTL of a
/// few seconds; the entry must outlive the resolve→connect gap
/// (and the app's own caching of the answer) or the flow it was
/// learned for still misses the rule. 120 s covers that gap with
/// margin while bounding how long a shared CDN address can
/// over-match other hostnames.
pub const OBSERVED_TTL_FLOOR_SECS: u32 = 120;

/// Ceiling for an observed entry's lifetime, whatever TTL the
/// response claims. A huge or hostile TTL must not pin an address
/// to a rule effectively forever: rotating answers are re-observed
/// on re-query long before an hour passes, so capping at 3600 s
/// loses nothing real and bounds stale/poisoned retention.
pub const OBSERVED_TTL_CEILING_SECS: u32 = 3600;

/// Maximum observed IPs retained per domain rule. A rotating CDN
/// answer carries a handful of addresses per lookup; 64 covers
/// many rotations inside the grace window, keeps the per-packet
/// match scan trivial, and bounds memory. Past the cap the
/// oldest-observed entry is evicted (a refresh moves an entry to
/// newest, so live addresses are not the ones evicted).
pub const OBSERVED_MAX_IPS_PER_RULE: usize = 64;

/// Maximum CNAME aliases remembered per domain rule. Real chains
/// are one or two hops; 8 is headroom for chained CDNs while
/// bounding how many names can feed a rule. Oldest evicted first,
/// same discipline as the IP set.
pub const OBSERVED_MAX_ALIASES_PER_RULE: usize = 8;

/// Effective lifetime of an observed entry for a DNS TTL:
/// `max(TTL, floor)` capped at the ceiling.
pub fn observed_lifetime_secs(ttl_secs: u32) -> u32 {
    ttl_secs
        .max(OBSERVED_TTL_FLOOR_SECS)
        .min(OBSERVED_TTL_CEILING_SECS)
}

/// Normalize a domain name for comparison: lowercase, one trailing
/// dot stripped. Rule targets are user-typed; DNS names arrive in
/// whatever case the resolver echoes (0x20 randomization included).
pub fn normalize_domain(name: &str) -> String {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    trimmed.to_ascii_lowercase()
}

/// One answer record the parser keeps: an A/AAAA address or a
/// CNAME target, with the record's owner name (normalized) and TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAnswerKind {
    Address(IpAddr),
    Cname(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub ttl_secs: u32,
    pub kind: DnsAnswerKind,
}

/// A parsed DNS response: the question names (normalized) and the
/// A/AAAA/CNAME answers. Authority/additional sections are not
/// parsed — nothing there may feed a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponse {
    pub questions: Vec<String>,
    pub answers: Vec<DnsAnswer>,
}

/// Extract the UDP payload of an inbound IP packet when it is a
/// UDP packet from source port 53, else `None`. IPv4 options are
/// honored via IHL; fragmented IPv4 is refused (the payload of a
/// fragment is not a DNS message). IPv6 extension headers are not
/// walked — the same discipline as [`crate::flow`]: a DNS response
/// behind an extension chain is simply not observed, and
/// pre-resolution still covers the rule. Length fields bound the
/// payload when they are sane; a lying length never extends the
/// slice past the packet actually received.
fn udp_dns_payload(packet: &[u8]) -> Option<&[u8]> {
    let first = *packet.first()?;
    let (l4_offset, ip_payload_len) = match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            if packet[9] != 17 {
                return None; // not UDP (TCP/53 is out of scope)
            }
            // Fragmented (MF set or nonzero offset): refuse.
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if frag & 0x2000 != 0 || frag & 0x1fff != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            let end = if total_len >= ihl && total_len <= packet.len() {
                total_len
            } else if total_len == 0 {
                // Some senders leave total length 0 (TSO capture
                // artifact); the received bytes are the bound.
                packet.len()
            } else {
                return None;
            };
            (ihl, end - ihl)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            if packet[6] != 17 {
                return None; // not UDP directly (no extension walk)
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let available = packet.len() - 40;
            let bounded = if payload_len == 0 {
                available // jumbogram / unset: received bytes bound it
            } else {
                payload_len.min(available)
            };
            (40, bounded)
        }
        _ => return None,
    };
    let udp = packet.get(l4_offset..l4_offset + ip_payload_len)?;
    if udp.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    if src_port != 53 {
        return None;
    }
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 {
        return None;
    }
    let end = udp_len.min(udp.len());
    Some(&udp[8..end])
}

/// Read a (possibly compressed) DNS name at `offset`, returning the
/// normalized name and the offset just past the name *at its
/// original location* (past the first pointer, if one was used).
///
/// Hostile-input discipline: labels are at most 63 bytes, the
/// reserved label types (01/10) are rejected, the assembled name
/// is at most 255 bytes, compression pointers must target a
/// strictly earlier offset than the pointer itself (which makes
/// loops impossible), and at most 16 jumps are followed. Label
/// bytes must be printable ASCII — a name that is not can never
/// equal a user-typed rule target, so it is rejected rather than
/// retained in any form.
fn read_name(msg: &[u8], offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut next: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0xc0 => {
                // Compression pointer.
                let second = *msg.get(pos + 1)? as usize;
                let target = ((len & 0x3f) << 8) | second;
                if target >= pos {
                    return None; // must point strictly backwards
                }
                if next.is_none() {
                    next = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 16 {
                    return None;
                }
                pos = target;
            }
            0x00 => {
                if len == 0 {
                    // Root label: end of name.
                    let end = next.unwrap_or(pos + 1);
                    return Some((labels.join(".").to_ascii_lowercase(), end));
                }
                if len > 63 {
                    return None;
                }
                let start = pos + 1;
                let label = msg.get(start..start + len)?;
                if !label.iter().all(|b| (0x21..=0x7e).contains(b)) {
                    return None;
                }
                total_len += len + 1;
                if total_len > 255 {
                    return None;
                }
                labels.push(String::from_utf8(label.to_vec()).ok()?);
                pos = start + len;
            }
            _ => return None, // reserved label types
        }
    }
}

/// Parse a DNS response message (the UDP payload). `None` for
/// anything that is not a well-formed standard response: queries
/// (QR clear), non-zero opcode, truncated (TC) responses, error
/// RCODEs, no question, or a malformed question section. In the
/// answer section a malformed record stops parsing and the
/// records already read stand — one bad record must not discard
/// the good answers before it, and nothing past it is trusted.
pub fn parse_dns_response(msg: &[u8]) -> Option<DnsResponse> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    if flags & 0x8000 == 0 {
        return None; // QR clear: a query, not a response
    }
    if flags & 0x7800 != 0 {
        return None; // opcode != 0 (not a standard query response)
    }
    if flags & 0x0200 != 0 {
        return None; // TC: truncated; the TCP retry is not parsed
    }
    if flags & 0x000f != 0 {
        return None; // RCODE != 0: no usable answers
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qdcount == 0 || qdcount > 16 {
        return None;
    }
    let mut pos = 12usize;
    let mut questions = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (name, next) = read_name(msg, pos)?;
        // QTYPE + QCLASS must be present.
        msg.get(next..next + 4)?;
        questions.push(name);
        pos = next + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..ancount.min(128) {
        let Some((name, next)) = read_name(msg, pos) else {
            break;
        };
        let Some(fixed) = msg.get(next..next + 10) else {
            break;
        };
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ttl_secs = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let rdata_start = next + 10;
        let Some(rdata) = msg.get(rdata_start..rdata_start + rdlen) else {
            break;
        };
        // Only class IN A/AAAA/CNAME records are kept; everything
        // else is skipped by length.
        if class == 1 {
            match rtype {
                1 if rdlen == 4 => answers.push(DnsAnswer {
                    name,
                    ttl_secs,
                    kind: DnsAnswerKind::Address(IpAddr::V4(Ipv4Addr::new(
                        rdata[0], rdata[1], rdata[2], rdata[3],
                    ))),
                }),
                28 if rdlen == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(rdata);
                    answers.push(DnsAnswer {
                        name,
                        ttl_secs,
                        kind: DnsAnswerKind::Address(IpAddr::V6(Ipv6Addr::from(octets))),
                    });
                }
                5 => {
                    // CNAME target; compression may point anywhere
                    // earlier in the message, so parse from the
                    // message, not the rdata slice. A malformed
                    // target drops just this record.
                    if let Some((target, _)) = read_name(msg, rdata_start) {
                        if !target.is_empty() {
                            answers.push(DnsAnswer {
                                name,
                                ttl_secs,
                                kind: DnsAnswerKind::Cname(target),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        pos = rdata_start + rdlen;
    }
    Some(DnsResponse { questions, answers })
}

/// Parse an inbound IP packet as a DNS response, or `None` when it
/// is not UDP-from-port-53 carrying a well-formed response. This
/// is the only entry point the session runtime feeds packets to.
pub fn parse_dns_response_packet(packet: &[u8]) -> Option<DnsResponse> {
    parse_dns_response(udp_dns_payload(packet)?)
}

/// One retained observed address and when it stops matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ObservedEntry {
    ip: IpAddr,
    expires_at_ms: u64,
}

/// The observed-IP set for one domain rule: insertion-ordered,
/// expiring, capped with oldest-first eviction. Pure — every
/// method takes the caller's monotonic `now_ms`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObservedIpSet {
    entries: Vec<ObservedEntry>,
}

impl ObservedIpSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add or refresh `ip` with the entry lifetime derived from
    /// the DNS TTL (grace floor + ceiling, see
    /// [`observed_lifetime_secs`]). Returns true when the address
    /// is newly retained (the caller logs those); a refresh of a
    /// live entry extends its expiry, moves it to newest for
    /// eviction order, and returns false.
    pub fn add(&mut self, ip: IpAddr, ttl_secs: u32, now_ms: u64) -> bool {
        self.prune(now_ms);
        let expires_at_ms =
            now_ms.saturating_add(u64::from(observed_lifetime_secs(ttl_secs)) * 1000);
        if let Some(index) = self.entries.iter().position(|e| e.ip == ip) {
            self.entries.remove(index);
            self.entries.push(ObservedEntry { ip, expires_at_ms });
            return false;
        }
        self.entries.push(ObservedEntry { ip, expires_at_ms });
        while self.entries.len() > OBSERVED_MAX_IPS_PER_RULE {
            self.entries.remove(0);
        }
        true
    }

    /// Does the set currently retain `ip` at `now_ms`?
    pub fn contains(&self, ip: IpAddr, now_ms: u64) -> bool {
        self.entries
            .iter()
            .any(|e| e.ip == ip && now_ms < e.expires_at_ms)
    }

    /// Drop expired entries.
    pub fn prune(&mut self, now_ms: u64) {
        self.entries.retain(|e| now_ms < e.expires_at_ms);
    }

    /// Live entries at `now_ms`.
    pub fn len_at(&self, now_ms: u64) -> usize {
        self.entries
            .iter()
            .filter(|e| now_ms < e.expires_at_ms)
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One remembered CNAME alias for a rule and when it stops
/// feeding the rule.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedAlias {
    name: String,
    expires_at_ms: u64,
}

/// Everything observed for one domain rule: its IP set plus the
/// CNAME aliases learned from its own answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleObserved {
    pub ips: ObservedIpSet,
    aliases: Vec<ObservedAlias>,
}

impl RuleObserved {
    /// Remember (or refresh) a CNAME alias learned from this
    /// rule's answers, with the same lifetime discipline as IPs.
    pub fn add_alias(&mut self, name: String, ttl_secs: u32, now_ms: u64) {
        self.aliases.retain(|a| now_ms < a.expires_at_ms);
        let expires_at_ms =
            now_ms.saturating_add(u64::from(observed_lifetime_secs(ttl_secs)) * 1000);
        if let Some(index) = self.aliases.iter().position(|a| a.name == name) {
            self.aliases.remove(index);
        }
        self.aliases.push(ObservedAlias {
            name,
            expires_at_ms,
        });
        while self.aliases.len() > OBSERVED_MAX_ALIASES_PER_RULE {
            self.aliases.remove(0);
        }
    }

    /// Is `name` (already normalized) a live alias for this rule?
    pub fn has_alias(&self, name: &str, now_ms: u64) -> bool {
        self.aliases
            .iter()
            .any(|a| a.name == name && now_ms < a.expires_at_ms)
    }
}

/// Observed state for every domain rule, keyed by rule id. Lives
/// inside the [`crate::traffic_mode::TrafficModeEngine`] beside
/// the rules' stored `resolved_ips`; never serialized (it is
/// session state, relearned from live answers).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsObservedIps {
    by_rule: HashMap<String, RuleObserved>,
}

impl DnsObservedIps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.by_rule.is_empty()
    }

    /// The observed state for one rule, if any has been learned.
    pub fn for_rule(&self, rule_id: &str) -> Option<&RuleObserved> {
        self.by_rule.get(rule_id)
    }

    /// Mutable observed state for one rule, created on first use.
    pub fn for_rule_mut(&mut self, rule_id: &str) -> &mut RuleObserved {
        self.by_rule.entry(rule_id.to_string()).or_default()
    }

    /// Does rule `rule_id` currently retain `ip` at `now_ms`?
    pub fn rule_contains(&self, rule_id: &str, ip: IpAddr, now_ms: u64) -> bool {
        self.by_rule
            .get(rule_id)
            .map(|rule| rule.ips.contains(ip, now_ms))
            .unwrap_or(false)
    }

    /// Drop observed state for rule ids not in `keep` (a live rule
    /// update removed or retargeted them — the caller passes the
    /// surviving domain-rule ids).
    pub fn retain_rules(&mut self, keep: impl Fn(&str) -> bool) {
        self.by_rule.retain(|id, _| keep(id));
    }
}

/// One newly retained observed address, returned to the caller for
/// logging (domain, IP, TTL) so the learning is verifiable from
/// diagnostics. Only rule targets ever appear here — non-matching
/// names are never surfaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedAddition {
    pub rule_id: String,
    pub domain: String,
    pub ip: IpAddr,
    pub ttl_secs: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- DNS message builders (test fixtures) ----

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn header(flags: u16, qd: u16, an: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x1234u16.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&qd.to_be_bytes());
        out.extend_from_slice(&an.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out
    }

    const RESPONSE: u16 = 0x8180; // QR + RD + RA, RCODE 0

    fn question(name: &str, qtype: u16) -> Vec<u8> {
        let mut out = encode_name(name);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    /// Answer record with a compression pointer to the question
    /// name at offset 12 (the shape real resolvers emit).
    fn answer_ptr(rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = vec![0xc0, 0x0c];
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    fn answer_named(name: &str, rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
        let mut out = encode_name(name);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
        out
    }

    fn a_response() -> Vec<u8> {
        let mut msg = header(RESPONSE, 1, 2);
        msg.extend(question("listen.mixlr.com", 1));
        msg.extend(answer_ptr(1, 60, &[203, 0, 113, 7]));
        msg.extend(answer_ptr(1, 60, &[203, 0, 113, 8]));
        msg
    }

    #[test]
    fn parses_a_records_with_compression() {
        let parsed = parse_dns_response(&a_response()).expect("parse");
        assert_eq!(parsed.questions, vec!["listen.mixlr.com"]);
        assert_eq!(parsed.answers.len(), 2);
        assert_eq!(
            parsed.answers[0],
            DnsAnswer {
                name: "listen.mixlr.com".to_string(),
                ttl_secs: 60,
                kind: DnsAnswerKind::Address(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
            }
        );
        assert_eq!(parsed.answers[1].ttl_secs, 60);
    }

    #[test]
    fn parses_aaaa_and_cname_chain() {
        let mut msg = header(RESPONSE, 1, 3);
        msg.extend(question("listen.mixlr.com", 28));
        // CNAME listen.mixlr.com -> edge.cdn.example (uncompressed)
        msg.extend(answer_ptr(5, 300, &encode_name("edge.cdn.example")));
        // AAAA edge.cdn.example -> 2001:db8::1 (named owner)
        let mut v6 = [0u8; 16];
        v6[0] = 0x20;
        v6[1] = 0x01;
        v6[2] = 0x0d;
        v6[3] = 0xb8;
        v6[15] = 1;
        msg.extend(answer_named("edge.cdn.example", 28, 30, &v6));
        // A edge.cdn.example, owner via pointer to the CNAME rdata
        // name. The CNAME answer starts right after the question;
        // its rdata name offset is where "edge..." was written.
        let cname_rdata_offset = 12 + question("listen.mixlr.com", 28).len() + 12;
        let mut a = vec![
            0xc0 | ((cname_rdata_offset >> 8) as u8 & 0x3f),
            (cname_rdata_offset & 0xff) as u8,
        ];
        a.extend_from_slice(&1u16.to_be_bytes());
        a.extend_from_slice(&1u16.to_be_bytes());
        a.extend_from_slice(&30u32.to_be_bytes());
        a.extend_from_slice(&4u16.to_be_bytes());
        a.extend_from_slice(&[198, 51, 100, 9]);
        msg.extend(a);

        let parsed = parse_dns_response(&msg).expect("parse");
        assert_eq!(parsed.answers.len(), 3);
        assert_eq!(
            parsed.answers[0].kind,
            DnsAnswerKind::Cname("edge.cdn.example".to_string())
        );
        assert_eq!(parsed.answers[0].ttl_secs, 300);
        assert_eq!(
            parsed.answers[1],
            DnsAnswer {
                name: "edge.cdn.example".to_string(),
                ttl_secs: 30,
                kind: DnsAnswerKind::Address("2001:db8::1".parse().unwrap()),
            }
        );
        assert_eq!(parsed.answers[2].name, "edge.cdn.example");
        assert_eq!(
            parsed.answers[2].kind,
            DnsAnswerKind::Address(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)))
        );
    }

    #[test]
    fn names_are_case_normalized() {
        // 0x20-style mixed case in question and answer owner.
        let mut msg = header(RESPONSE, 1, 1);
        msg.extend(question("LiStEn.MiXlR.CoM", 1));
        msg.extend(answer_ptr(1, 60, &[203, 0, 113, 7]));
        let parsed = parse_dns_response(&msg).expect("parse");
        assert_eq!(parsed.questions, vec!["listen.mixlr.com"]);
        assert_eq!(parsed.answers[0].name, "listen.mixlr.com");
        assert_eq!(normalize_domain("Listen.Mixlr.COM."), "listen.mixlr.com");
    }

    #[test]
    fn non_responses_and_errors_are_ignored() {
        // Query (QR clear).
        let mut msg = header(0x0100, 1, 0);
        msg.extend(question("listen.mixlr.com", 1));
        assert_eq!(parse_dns_response(&msg), None);
        // NXDOMAIN (RCODE 3).
        let mut msg = header(0x8183, 1, 0);
        msg.extend(question("listen.mixlr.com", 1));
        assert_eq!(parse_dns_response(&msg), None);
        // Truncated flag.
        let mut msg = header(0x8380, 1, 0);
        msg.extend(question("listen.mixlr.com", 1));
        assert_eq!(parse_dns_response(&msg), None);
        // No question.
        assert_eq!(parse_dns_response(&header(RESPONSE, 0, 0)), None);
        // Absurd question count.
        assert_eq!(parse_dns_response(&header(RESPONSE, 500, 0)), None);
        // Empty / short garbage.
        assert_eq!(parse_dns_response(&[]), None);
        assert_eq!(parse_dns_response(&[0xff; 11]), None);
        assert_eq!(parse_dns_response(&[0x00; 64]), None);
    }

    #[test]
    fn hostile_inputs_never_panic_and_are_ignored() {
        // Compression pointer loop: question name points at itself.
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&msg), None);
        // Forward pointer (target after the pointer).
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[0xc0, 0x20, 0, 1, 0, 1]);
        msg.extend_from_slice(&[0u8; 32]);
        assert_eq!(parse_dns_response(&msg), None);
        // Pointer past the end of the message.
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[0xc3, 0xff, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&msg), None);
        // Reserved label type.
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[0x40, b'a', 0, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&msg), None);
        // Label length overruns the message.
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[63, b'a', b'b']);
        assert_eq!(parse_dns_response(&msg), None);
        // Non-printable label bytes.
        let mut msg = header(RESPONSE, 1, 0);
        msg.extend_from_slice(&[3, 0x00, 0x01, 0x02, 0, 0, 1, 0, 1]);
        assert_eq!(parse_dns_response(&msg), None);
        // Every truncation of a valid response: parse or None,
        // never a panic, and never more answers than the whole.
        let whole = a_response();
        for cut in 0..whole.len() {
            if let Some(parsed) = parse_dns_response(&whole[..cut]) {
                assert!(parsed.answers.len() <= 2, "cut {cut}");
            }
        }
        // Random-ish garbage of many lengths (deterministic LCG).
        let mut state = 0x2545_f491u32;
        for len in 0..512usize {
            let mut buf = vec![0u8; len];
            for byte in buf.iter_mut() {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (state >> 24) as u8;
            }
            let _ = parse_dns_response(&buf);
            let _ = parse_dns_response_packet(&buf);
        }
    }

    #[test]
    fn malformed_answer_stops_parsing_but_keeps_prior() {
        let mut msg = header(RESPONSE, 1, 3);
        msg.extend(question("listen.mixlr.com", 1));
        msg.extend(answer_ptr(1, 60, &[203, 0, 113, 7]));
        // Second answer claims rdlen 4 but only 2 bytes follow,
        // and a third answer is promised that never arrives.
        let mut bad = vec![0xc0, 0x0c];
        bad.extend_from_slice(&1u16.to_be_bytes());
        bad.extend_from_slice(&1u16.to_be_bytes());
        bad.extend_from_slice(&60u32.to_be_bytes());
        bad.extend_from_slice(&4u16.to_be_bytes());
        bad.extend_from_slice(&[203, 0]);
        msg.extend(bad);
        let parsed = parse_dns_response(&msg).expect("parse");
        assert_eq!(parsed.answers.len(), 1);
        // Wrong rdlen for A / non-IN class / other types are
        // skipped, not retained.
        let mut msg = header(RESPONSE, 1, 3);
        msg.extend(question("listen.mixlr.com", 1));
        msg.extend(answer_ptr(1, 60, &[203, 0, 113])); // rdlen 3
        let mut ch = vec![0xc0, 0x0c];
        ch.extend_from_slice(&1u16.to_be_bytes());
        ch.extend_from_slice(&3u16.to_be_bytes()); // class CH
        ch.extend_from_slice(&60u32.to_be_bytes());
        ch.extend_from_slice(&4u16.to_be_bytes());
        ch.extend_from_slice(&[203, 0, 113, 9]);
        msg.extend(ch);
        msg.extend(answer_ptr(16, 60, b"\x05hello")); // TXT
        let parsed = parse_dns_response(&msg).expect("parse");
        assert!(parsed.answers.is_empty());
    }

    fn ipv4_udp(src_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut packet = vec![0x45u8, 0];
        packet.extend_from_slice(&(total_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]); // id + frag
        packet.push(64);
        packet.push(17);
        packet.extend_from_slice(&[0, 0]); // checksum (not verified)
        packet.extend_from_slice(&[8, 8, 8, 8]); // src
        packet.extend_from_slice(&[10, 8, 0, 2]); // dst
        packet.extend_from_slice(&src_port.to_be_bytes());
        packet.extend_from_slice(&51000u16.to_be_bytes());
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload);
        packet
    }

    fn ipv6_udp(src_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut packet = vec![0x60u8, 0, 0, 0];
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.push(17);
        packet.push(64);
        packet.extend_from_slice(&[
            0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88,
        ]);
        packet.extend_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        packet.extend_from_slice(&src_port.to_be_bytes());
        packet.extend_from_slice(&51000u16.to_be_bytes());
        packet.extend_from_slice(&(udp_len as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(payload);
        packet
    }

    #[test]
    fn packet_entry_requires_udp_source_port_53() {
        let msg = a_response();
        assert!(parse_dns_response_packet(&ipv4_udp(53, &msg)).is_some());
        assert!(parse_dns_response_packet(&ipv6_udp(53, &msg)).is_some());
        // Same payload from another port: not DNS, ignored.
        assert_eq!(parse_dns_response_packet(&ipv4_udp(5353, &msg)), None);
        assert_eq!(parse_dns_response_packet(&ipv6_udp(443, &msg)), None);
        // TCP from port 53: out of scope, ignored.
        let mut tcp = ipv4_udp(53, &msg);
        tcp[9] = 6;
        assert_eq!(parse_dns_response_packet(&tcp), None);
        // Fragmented IPv4: refused.
        let mut frag = ipv4_udp(53, &msg);
        frag[6] = 0x20; // MF
        assert_eq!(parse_dns_response_packet(&frag), None);
        // Lying UDP length (shorter than header): refused.
        let mut lying = ipv4_udp(53, &msg);
        lying[24] = 0;
        lying[25] = 4;
        assert_eq!(parse_dns_response_packet(&lying), None);
        // Truncated packet.
        assert_eq!(parse_dns_response_packet(&ipv4_udp(53, &msg)[..24]), None);
        assert_eq!(parse_dns_response_packet(&[]), None);
    }

    #[test]
    fn lifetime_floor_and_ceiling() {
        assert_eq!(observed_lifetime_secs(0), OBSERVED_TTL_FLOOR_SECS);
        assert_eq!(observed_lifetime_secs(30), OBSERVED_TTL_FLOOR_SECS);
        assert_eq!(observed_lifetime_secs(300), 300);
        assert_eq!(observed_lifetime_secs(u32::MAX), OBSERVED_TTL_CEILING_SECS);
    }

    #[test]
    fn set_add_expiry_grace_floor_and_refresh() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let mut set = ObservedIpSet::new();
        // TTL 5 s, but the grace floor keeps it 120 s: the
        // resolve→connect gap outlives the raw TTL.
        assert!(set.add(ip, 5, 1_000));
        assert!(set.contains(ip, 1_000));
        assert!(set.contains(ip, 1_000 + 119_999));
        assert!(!set.contains(ip, 1_000 + 120_000));
        // Refresh before expiry extends and is not "new".
        assert!(!set.add(ip, 300, 60_000));
        assert!(set.contains(ip, 60_000 + 299_999));
        assert!(!set.contains(ip, 60_000 + 300_000));
        // Re-adding after expiry is new again.
        assert!(set.add(ip, 300, 400_000));
        assert_eq!(set.len_at(400_000), 1);
        set.prune(400_000 + 300_000);
        assert!(set.is_empty());
    }

    #[test]
    fn set_cap_evicts_oldest_first() {
        let mut set = ObservedIpSet::new();
        for i in 0..(OBSERVED_MAX_IPS_PER_RULE as u32 + 5) {
            let ip = IpAddr::V4(Ipv4Addr::from(0xcb00_7100 + i));
            assert!(set.add(ip, 600, u64::from(i)));
        }
        assert_eq!(set.len_at(1_000), OBSERVED_MAX_IPS_PER_RULE);
        // The five oldest are gone; the newest remain.
        for i in 0..5u32 {
            assert!(!set.contains(IpAddr::V4(Ipv4Addr::from(0xcb00_7100 + i)), 1_000));
        }
        assert!(set.contains(
            IpAddr::V4(Ipv4Addr::from(
                0xcb00_7100 + OBSERVED_MAX_IPS_PER_RULE as u32 + 4
            )),
            1_000
        ));
        // Refreshing the oldest survivor moves it to newest, so
        // the next eviction takes a different entry.
        let oldest_survivor = IpAddr::V4(Ipv4Addr::from(0xcb00_7105));
        assert!(!set.add(oldest_survivor, 600, 2_000));
        assert!(set.add("203.0.113.250".parse().unwrap(), 600, 2_001));
        assert!(set.contains(oldest_survivor, 2_001));
        assert!(!set.contains(IpAddr::V4(Ipv4Addr::from(0xcb00_7106)), 2_001));
    }

    #[test]
    fn alias_cap_and_expiry() {
        let mut rule = RuleObserved::default();
        for i in 0..(OBSERVED_MAX_ALIASES_PER_RULE + 2) {
            rule.add_alias(format!("edge{i}.cdn.example"), 60, i as u64);
        }
        assert!(!rule.has_alias("edge0.cdn.example", 100));
        assert!(!rule.has_alias("edge1.cdn.example", 100));
        assert!(rule.has_alias("edge2.cdn.example", 100));
        // Grace floor applies to aliases too (TTL 60 -> 120 s).
        assert!(rule.has_alias("edge2.cdn.example", 2 + 119_999));
        assert!(!rule.has_alias("edge2.cdn.example", 2 + 120_000));
    }
}
