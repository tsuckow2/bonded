# Peer connections don't show up bidirectional — investigation

Repo: `~/workspace/bonded-six-fixes`, HEAD `c845884` (count 182). Read-only; nothing
edited, built, installed, or committed. Checklist item 20 (Bugs): "Peer connections
don't show up bidirectional" — "They seem to be one sided and not always every leg
is used."

Four parallel read-only investigations fed this report: leg lifecycle
(`peer_runtime.rs`, `peer_discovery.rs`, `peer_listener.rs`, `lib.rs`), transport/path
selection and multipath (`traffic_mode.rs`, `flow.rs`, `lib.rs` worker loop), the Paths
card / peer-leg UI (`home_screen.dart`, `session_status.dart`, `transport_grade.dart`),
and the known 8 Pro ↔ 7a asymmetry (plan rows 4.55–4.57, MEMORY.md, bench logs).

## 1. What "bidirectional" means here

There are two different things the phrase could mean, and the code treats them
very differently. Keeping them apart matters for the verdict.

**A leg is one QUIC connection between two devices plus the provider-side relay
to the server.** It is not a one-way pipe and it is not per-direction: it is one
leg per provider path, and once established it is **inherently bidirectional**.
Both directions use the same pump and the same session-path treatment:

- Provider side: `run_relay_task` (`crates/bonded-client/src/peer_runtime.rs:590-728`)
  is shared by the forward accept loop and the dial-back handler, and
  `relay_peer_frames_rate_limited` (`peer_listener.rs:532`) is a symmetric `select!`
  pumping `peer→upstream` and `upstream→peer`, counting `relayed_up_bytes` /
  `relayed_down_bytes` separately.
- Consumer side: either kind of leg is wrapped identically as
  `ClientTransport::PeerRelay` (`crates/bonded-ffi/src/lib.rs:79-97`) and appended
  to the session's ordinary transport list (`lib.rs:3096-3102`). `ClientTransport::send`
  / `recv` treat it as a normal bidirectional path.

**"Forward" vs "reverse" only describes who dialed whom at establishment:**

- **Forward leg** — the consumer dials the provider's listener:
  `connect_peer_relay` (`peer_listener.rs:175`), driven by the browse loop's
  dial-until-`NoPath` loop (`peer_runtime.rs:1956-2030`).
- **Reversed / dial-back leg** — the provider dials the consumer's listener:
  `connect_peer_relay_reversed` (`peer_listener.rs:204`), driven by
  `run_dial_back_handler` (`peer_runtime.rs:807-960`).
- **There is no "direct leg" as a separate kind in code.** Both forward and reversed
  legs are QUIC dials to advertised private/link-local LAN endpoints. "Direct" just
  describes a forward leg that succeeds because both devices are on the same LAN;
  the hotspot case is a forward leg that *cannot* succeed, which is what the
  reversed leg exists for.

The `direction` field (`"forward"` / `"reverse"`, `crates/bonded-core/src/peer_share.rs:94-122`)
only controls who initiates the QUIC handshake, whose listener cert is pinned, and
which verifier runs — it is enforced as an anti-replay guard (forward verifiers reject
reversed introductions and vice versa, `peer_listener.rs:109`, `peer_listener.rs:417`).

**So "bidirectional" in the transport sense is a property a leg has by
construction.** A leg that exists but only carries traffic one way is not a
designed state — it is either a leg whose upstream is dead (see §4.5), a leg the
traffic selector never picks (see §4.2), or a leg that only exists on one side's
books (see §4.4). "Bidirectional" in the *display* sense is a different matter:
the UI has no direction concept at all (see §4.1), so what Tom sees on screen
cannot show direction — it can only show presence vs absence, and presence is
asymmetric by design.

## 2. The leg lifecycle: how each direction is established

### 2.1 Discovery and introduction

1. **Advertise/browse.** The provider registers `_bonded-peer._udp.local.`
   (`peer_discovery.rs:16`) via `PeerShareAdvertiser::start`
   (`peer_discovery.rs:70-89`), advertising device key, server key, instance nonce,
   endpoint list, and listener-cert fingerprint. The consumer's `PeerShareBrowser`
   (`peer_discovery.rs:288-321`) resolves it; the browse loop only accepts
   advertisements for the same server and not from itself
   (`should_accept_discovered_peer`, `peer_runtime.rs:2801-2810`). The provider
   re-announces every UTC minute (`peer_runtime.rs:1278-1290`) and the consumer
   re-queries each minute (`peer_runtime.rs:1367-1391`).
2. **Introduction request.** The consumer POSTs to
   `/v1/bootstrap/peer-share/introduction` (`request_peer_share_introduction`,
   `peer_runtime.rs:2708-2758`). The request always asks for a **forward**
   introduction. It additionally sets `dial_back: true` and includes its own
   endpoints + listener-cert fingerprint **only when the consumer also runs a peer
   listener** — i.e. `PeerShareMode::Both` (`DialBackParams`,
   `peer_runtime.rs:2758-2767`). A consumer-only runtime requests no dial-back and
   behaves exactly as before.
3. **Server mints two introductions from one request**
   (`crates/bonded-server/src/bootstrap.rs:956` forward, `:976-1025` reversed; both
   300 s expiry). The HTTP response carries **only the forward** introduction. The
   reversed introduction is pushed as a `FLAG_PEER_DIAL_BACK` control frame on the
   **provider's live session** — best-effort, rate-limited to 1 push / 30 s per pair,
   silently dropped if the provider has no live session, and never fails the
   introduction.
4. **The two dials race for the same legs.** The consumer dials forward with the
   returned introduction, repeatedly, until the provider answers `no_path` (every
   path claimed) or a dial fails (`peer_runtime.rs:1956-2030`). In parallel, the
   provider's session workers intercept the dial-back frame (`forward_dial_back_frame`,
   `peer_runtime.rs:295-318`), forward it to `run_dial_back_handler`, which verifies
   the reversed introduction, claims a path via `plan_dial_back`
   (`peer_runtime.rs:757-795`), dials the consumer's endpoints in order, and on
   `Accepted` spawns the same `run_relay_task`. Both dials claim from the **single
   shared** `RelayPathClaims` (`peer_runtime.rs:1499-1501`), so a forward and a
   reversed leg for the same consumer can never hold the same provider path — they
   are two initiation routes to the *same* leg set, not two legs of a pair.
5. **Reversed-leg acceptance on the consumer.** The consumer's accept loop verifies
   the reversed introduction as listener (`accept_peer_relay_any`,
   `peer_listener.rs:417`), sends `{"status":"ok"}`, and hands the transport to the
   browse loop via the `reversed_leg_tx` channel (`peer_runtime.rs:1026-1076`). The
   browse loop books it exactly like a forward leg it dialed itself
   (`note_reversed_leg`, `peer_runtime.rs:557-572`).

### 2.2 The unit of multiplexing is the provider path

`RelayPathClaims` (`peer_runtime.rs:141-211`) holds one claim per `(consumer,
provider path index)`; a leg claims the lowest free path index. A consumer with N
provider paths holds up to N legs for one peer. The two pair directions are fully
independent: A-as-consumer→B and B-as-consumer→A are separate discoveries,
introductions, and dials, with nothing pairing them or reporting a missing reverse
leg to the other side.

### 2.3 Renewal, expiry, and failure handling

- Renewal is **consumer-driven only**; the provider never renews —
  `run_relay_task` abandons the relay at expiry so the consumer can re-introduce
  (`peer_runtime.rs:620-633`). Both introductions share the same 300 s expiry.
- **Reverse-only renewal (4.67) has no forward fallback.** `PeerLegTracker` records
  only the *newest* leg's direction (`peer_runtime.rs:381-383`, `:398-411`). At
  renewal, if the newest leg is reversed, the browse loop requests a fresh
  introduction with dial-back and **discards the forward introduction it just
  received** — it never dials forward (`peer_runtime.rs:1803-1850`). If the
  dial-back never arrives (provider dozing, no live session, rate-limited, stale
  consumer endpoints), the only backstop is one renewal retry after 30 s
  (`schedule_renewal_retry`, `peer_runtime.rs:445-479`, only while >35 s of life
  remain), which re-requests dial-back again. Only after the leg expires and closes
  does the closed-peer redial re-drive a forward dial.
- `run_dial_back_handler` has **no retries** ("No retries here: the push is the
  retry mechanism", `peer_runtime.rs:796-806`). The only recovery is the consumer's
  next introduction request re-pushing.
- **Doze silently suppresses dial-back.** While dozing, the handler drops
  notifications without claiming or dialing (`peer_runtime.rs:827-844`), and the
  browse loop drops discoveries/renewals/redials while dozing. Existing legs are
  never disturbed — so a dozing device silently stops providing *new or
  replacement* legs.
- First-leg dial failure: log, sleep 2 s, wait for the next discovery event — no
  immediate re-dial timer, and a failed *initial* discovery is not even enqueued for
  redial (redial queue is only fed on path close, `peer_runtime.rs:200-275`, max 3
  attempts, 10 s spacing). Recovery depends on the next minute's mDNS
  re-announce/re-query.

### 2.4 How the two sides record a leg — differently

- **Consumer: peer-level, direction of newest leg only.** `PeerLegTracker`
  (`peer_runtime.rs:376-437`) is keyed by `peer_id = provider_key:instance_nonce`
  (`peer_runtime.rs:213-222`); it counts legs and stores one `reversed: bool` that
  `note_dial` overwrites with the newest leg's direction. The consumer **does not
  know which provider path a leg is pinned to** (stated explicitly in the
  `note_reversed_leg` comment, `peer_runtime.rs:541-548`).
- **Provider: (consumer, path)-level, direction-blind.** `RelayPathClaims` is keyed
  by consumer key → path index → expiry. Forward and reversed legs share the claim
  map, so the provider cannot tell from a claim which direction a leg arrived by.
- **No shared leg identity.** The two sides correlate a leg only by peer/consumer
  key + introduction expiry. Renewal generations live only on the consumer.
- Server side, `relayed_via_provider` (`crates/bonded-server/src/peer_relay.rs:12`,
  set `true` at `:64`) only records that the session was bound via a
  provider-presented introduction; `verify_relay_registration`
  (`peer_relay.rs:102-141`) accepts direction `"forward"` or `"reverse"` and the
  comment at lines 107-111 states the direction "does NOT change the server-side
  binding" — accounting is identical for reverse legs.

## 3. The known one-way asymmetry (8 Pro ↔ 7a)

### 3.1 Precisely

- **Pair:** Tom's Pixel 8 Pro (new 2026-11-07) and his daily-driver Pixel 7a. The 8 Pro
  is a Wi-Fi hotspot; the 7a is connected to that hotspot's Wi-Fi.
- **Direction that works — 8 Pro uses 7a as transport.** The 8 Pro dials the 7a's
  peer-share listener (a normal forward leg) and its traffic is relayed via the 7a.
- **Direction that doesn't — 7a does NOT use 8 Pro as transport.** Root cause,
  recorded in `docs/design/implementation-plan.md:368` (row 4.55): a hotspot phone
  advertises only its **cellular IP** — the old single-endpoint selection preferred
  a /24 match with a server-path bind, and on a hotspot the only server path is
  cellular — so a peer on the hotspot LAN cannot dial it (carrier NAT). Server
  evidence at the time: "a device authenticates via the 7a as provider; the 7a
  never authenticates via the other phone."
- **4.55 did not fix it by itself.** 4.55 (v261, Play internal 2026-11-07) made
  providers advertise **ALL non-cellular addresses** and consumers try each in
  order. But the 4.55 row itself records the limitation: "the 7a still cannot dial
  it — e.g. the hotspot LAN isolates clients or the 8 Pro's listener is not
  reachable from the LAN." That is why 4.56/4.57 (reverse establishment) were built
  the same evening as the follow-up.

### 3.2 The live picture is more nuanced than "one way works, the other doesn't"

Per `~/MEMORY.md` (8 Pro entry): "LIVE DIAGNOSIS: 7a DID authenticate relayed via
8 Pro 6 times, but 8 Pro NEVER showed on 7a's Paths card; 8 Pro's direction is
down. Open: live retest with both VPNs on + 7a Diagnostics peer-share events and
Paths card; why 8 Pro's leg via 7a is not re-establishing."

So server-side, legs carrying the 7a's traffic via the 8 Pro **did** establish (6
relayed authentications), yet the 7a's UI never displayed the 8 Pro as a peer
transport. That is two different symptoms layered together: (a) the original NAT
reachability failure, and (b) legs that authenticate server-side but never appear
/ are not usable on the consumer. Candidate mechanisms already in the record:
reversed legs dying at the 300 s introduction expiry with renewal re-dialing forward
(which fails in the hotspot case) — 4.67, `implementation-plan.md:380`; and
reversed-leg flapping on listener-cert mismatch, 37 QUIC accept failures in one
morning window, legs dying every ~30 s — 4.68, `implementation-plan.md:381`. The
retest is still open — no record of it having been run.

### 3.3 Status of the reverse leg (4.56/4.57)

Shipped, deployed, but **never verified working live end-to-end on the 7a/8 Pro
pair. Still open.**

- 4.56 (server: signaling + reversed introduction) — deployed to Dell as
  `localhost/bonded-server:reversed` 2026-11-07, client v264. Pushes
  `PeerShareDialBackNotification` to the provider's live session
  (`crates/bonded-server/src/dial_back.rs`); no queueing — provider with no live
  session means the push is dropped and the consumer's next introduction request
  re-pushes.
- 4.57 (client: consumer accept path + provider dial-back + leg-tracker dedup) —
  uploaded Play internal v264 2026-11-07. Both rows end with the same Open item:
  "live device check on the 7a/8 Pro hotspot pair (does the reverse leg establish
  and carry the 7a's traffic via the 8 Pro?)."
- **Partial live proof exists, but from the bench pair, not 7a/8 Pro:** reverse dial
  (4.56/4.57) was proven live on 2026-11-08 — the 6a authenticated relayed via the
  OnePlus, the first live proof.
- Follow-up fixes shipped 2026-11-11 as v282 / server `sixfixes` because reversed
  legs were observed misbehaving live: 4.67 reverse-aware renewal, 4.68 persisted
  listener cert. Both rows still list their live device checks as Open.

What would prove the reverse leg works: (a) Dell server log: `"QUIC client
authenticated"` / `"client authenticated"` with `relayed_via_provider=true`,
`public_key` = 7a, `authenticated_public_key` = 8 Pro
(`crates/bonded-server/src/main.rs:637`, `quic.rs:288`); (b) on the 7a: the 8 Pro
appearing as a peer-relay row on the Paths card and 7a Diagnostics peer-share
events showing the leg; (c) the leg surviving past the 300 s introduction expiry
with no gap (the 4.67 check) and across a VPN restart with no fingerprint-mismatch
accept failure (the 4.68 check). None of these three is recorded as observed for
the 7a/8 Pro pair.

### 3.4 Other known one-way cases

- **OnePlus ↔ 6a bench, 2026-11-08 evening (vc265):** reverse dial WORKED — 6a
  authenticated relayed via OnePlus (first live proof of 4.56/4.57). But the
  opposite direction produced NO leg: "OnePlus → 6a produced NO leg (never
  discovered 6a)". Different cause: **mDNS discovery failure**, not NAT. By the
  2026-11-15 bench (v289), legs established **in both directions** between 6a and
  OnePlus with no fingerprint-mismatch errors.
- **Related but distinct:** the WG peer-cleanup lag (investigation §5, 2026-11-17) —
  a stale server-side WireGuard runtime pins the old source address/key after a
  client restart, so new handshakes are dropped for ~9 min; and the missing client
  discovery-PING fallback — a WG race win can kill a path's wss/QUIC attempts and
  the path is then just dropped, not re-dialed. Both are one-way-ish failure modes
  (server↔client), not peer-relay directionality.

### 3.5 Does the known asymmetry explain Tom's report?

**Only if the report is about the 7a/8 Pro pair specifically. It does not explain
a general report.** Three reasons:

1. It is one pair with one specific cause (hotspot + carrier NAT + apparent
   hotspot-LAN isolation). Other pairs do not share that topology.
2. The server-side evidence contradicts a simple "leg never forms" story even for
   that pair — 6 relayed authentications of the 7a via the 8 Pro happened. If the
   report is "the 8 Pro never shows on the 7a's Paths card," that matches the
   record, but the mechanism is not "no leg exists" — it is "legs authenticate but
   don't surface / don't stay up on the consumer."
3. **Other pairs have shown bidirectional legs.** The 6a↔OnePlus bench established
   legs in both directions on 2026-11-15. A report of *all* peer connections being
   one-way would point at something broader — the Paths-card display path, the
   renewal defect, or the consumer-side leg handoff — not at the 8 Pro hotspot NAT
   cause.

## 4. Code-level suspects for one-sidedness or unused legs

Ranked by how well each explains the two halves of the report ("one sided" and
"not always every leg is used"). Suspects 4.1 and 4.2 are the strongest match for
what Tom most likely saw; 4.3–4.6 are real defects that would produce the same
symptoms in narrower circumstances.

### 4.1 STRONGEST (display): the provider side of a leg is invisible as a leg

There is no direction indicator anywhere in the UI — no field, icon, or label for
who initiated a leg, inbound vs outbound, or dial-back vs forward dial. Worse, the
two ends of one leg are not symmetric in the data model:

- On the **consumer**, a relay leg is a `ClientTransport::PeerRelay` in the
  session's transport vec, so `publish_path_stats`
  (`crates/bonded-ffi/src/lib.rs:1401-1460`) emits it and the UI shows a
  `Peer … · leg N` row (`android/lib/screens/home_screen.dart:856-882`,
  `_buildPeerCard`; rows at `:1166-1260`).
- On the **provider**, the same leg is never a transport. An accepted dial-back
  spawns `run_relay_task` (`peer_runtime.rs:902-923`, also `:1160`) — a relay task,
  not a transport — so it never enters `path_stats`. The provider sees only
  aggregate counters (`relayTasksStarted` / `relayTasksEnded`,
  `relayedUpBytes` / `relayedDownBytes`) in the **"Relayed for others"** card
  (`home_screen.dart:767-847`: totals + live rates, "To peers" / "To server", no
  peer identity, no per-leg rows).

So the same physical leg **shows as a named row on the consumer and is invisible
as a leg on the provider**. If anyone checks the provider's Paths/Peer cards for
the leg (e.g. the 8 Pro's dial-back leg to the 7a), it looks absent — the leg
looks one-sided even though it is bidirectional. The UI only ever shows legs
**this device consumes**; legs this device **provides** are aggregated away.

Supporting details, all confirmed in code:

- **Count vs list mismatch:** `peer_relay_count` is `max(distinct consumer peer
  relays, accepted_peer_relay_count)` (`lib.rs:1190-1208`, accepted-side bump at
  `lib.rs:1837-1845`). The Details screen shows it as `Active peer relays`
  (`android/lib/screens/details_screen.dart:179`), but the home Peer card lists
  only consumer legs. A provider with one accepted leg shows **count 1 and zero
  peer rows** (the card returns `SizedBox.shrink` when empty,
  `home_screen.dart:855-857`).
- **No direction, initiator, relayed, or protocol-beyond-kind field exists at any
  layer.** `PathStat` (`android/lib/models/session_status.dart:7-130`) has exactly:
  `pathIndex` (null for relays), `kind`, `active`, `paused`, byte counters, wire
  Tx/Rx, `lastRttMs`, `serverSeenAddress`, `peerId`, QUIC PING/loss counters. The
  Rust `AndroidPathStat` JSON is hand-built with the same field set
  (`lib.rs:829`), and `client_transport_kind` (`lib.rs:905-913`) maps every peer
  relay to the single string `"PeerRelay"` regardless of how it was established. A
  consumer-dialed leg and a provider-dial-back leg are rendered identically; the UI
  cannot tell them apart because the data to do so is never produced.
- **`relayed_via_provider` never reaches the UI at all.** It is a server-side flag
  (`crates/bonded-server/src/peer_relay.rs:12`, set `true` at `:64`, `false` at
  `:46`). No Dart or Kotlin file references it.
- **The UI learns about legs by polling, not push** (1 s `Timer.periodic` →
  `_refreshStatus()` → `getVpnSessionStatus`, `home_screen.dart:81-86, 139-152`).
  A leg established before the UI subscribed is not missed — the next poll reads
  the full snapshot — but the poll is skipped when the app is backgrounded and the
  native monitor backs off to a 30 s cadence (`home_screen.dart:95-104`), so legs
  can be ~30 s stale in the background. Grades only accumulate while the home
  screen is visible (`home_screen.dart:185-192`).
- **The UI does *not* filter to locally-initiated legs** — it shows every
  `PeerRelay` transport in the vec, including dial-back-accepted ones on the
  consumer. And a leg with no grade still renders its row (only the chip is
  missing). So "the leg is missing from the list" is not explained by an
  initiation filter; it is explained by the provider-side aggregation above, or
  by the leg genuinely not existing on that side.

### 4.2 STRONGEST (traffic): idle legs are the designed outcome in most modes

There is no central "choose a leg" scheduler. `crates/bonded-core/src/scheduler.rs`
(`RoundRobinScheduler`, `ActiveStandbyScheduler`, `choose_path`) is **dead code —
nothing outside that file calls it**. Selection is emergent from the FFI worker
loop (per-packet ordering + first-success try-list) and the shared
`TrafficModeEngine::order_candidates`
(`crates/bonded-core/src/traffic_mode.rs:306`).

- **Per-flow pinning, not per-packet (except redundant).** `flow_hash()` is FNV-1a
  over the 5-tuple (`crates/bonded-core/src/flow.rs:26`); `pick_index()` is
  `hash % count` (`flow.rs:57`). There is no stored per-flow table — pinning is
  emergent determinism while the transport set and signals are stable
  (`traffic_mode.rs:264-283`).
- **First-success try-list.** The worker orders candidates (`lib.rs:2793-2825`),
  demotes paused paths to the end (`demote_paused_paths`, `lib.rs:1019-1025`), and
  the send loop (`lib.rs:2860-2940`) tries candidates in order and `break`s on the
  first `Ok(())`. Only a send *failure* (which removes that transport from the vec)
  ever reaches candidate #2. So in every non-redundant mode, **all non-first legs
  are failover-only for that flow**. Direct and peer-relay transports are in the
  same vec and treated equally (`lib.rs:2754`).
- **Mode decides the order** (`traffic_mode.rs:306-332`), resolved per packet from
  destination IP only:

  | Mode | Who carries traffic |
  |---|---|
  | `Default` | Each flow lands on one transport by hash; over many flows ≈ uniform. **With few flows, most legs get zero flows by chance.** |
  | `BestTransport` (4.52) | **Every flow's first candidate is the same leg** (grade desc, then RTT asc, then loss asc; hash ignored). All other legs are failover-only. |
  | `LowestLatency` (4.52) | Same: every flow pins to the single lowest-RTT leg. |
  | `BandwidthBoost` (4.53) | Flows spread ∝ weight `(grade/100)·(1−loss)`. A **zero-weight leg (grade 0 or loss ≥ 1) can never be picked first** — failover only. |
  | `Redundant` (4.54) | **Only mode where every leg carries every packet.** Signals/grade/hash ignored. Paused legs excluded from the fan-out. |

- **Server return follows the uplink leg** (`crates/bonded-server/src/smoltcp_forwarder.rs:737-778`):
  the first return candidate is the transport the flow's most recent uplink arrived
  on. An uplink-idle leg is downlink-idle too — not an independent server-side bug.
- **Standby legs are kept alive, not used.** Active path pinged on the fast tick;
  standbys only every 60 s (`STANDBY_PING_INTERVAL`,
  `crates/bonded-core/src/heartbeat.rs:156-167`). A standby's only traffic is its
  own PING/PONG plus failover.
- **Paused / auto-paused legs idle by design.** `compute_auto_paused`
  (`lib.rs:1084-1100`) parks cellular paths while battery saver is on AND the
  session is idle AND a non-cellular path is live. Note: "Relays never report
  paused: pause is per path index and relays have none" (`lib.rs:2801-2805`) — a
  relay leg cannot be parked this way, but a direct cellular leg can.

**In short: only in `Default` with many concurrent flows, in `BandwidthBoost`
with all weights > 0, or in `Redundant`, is every leg expected to carry traffic.
In `BestTransport` / `LowestLatency`, or with 1–2 flows, an idle leg is the
designed outcome, not a symptom.** The single most discriminating check: what is
`defaultMode` in the live settings (`android/lib/models/traffic_mode.dart:129`,
default `default`) and how many concurrent flows exist. If the mode is
`best_transport` or `lowest_latency`, or the traffic is 1–2 flows, stop — the idle
leg is the designed outcome.

### 4.3 REAL BUG (traffic): the idle-leg grade feedback loop

Grades are computed only in Dart, never in Rust (`android/lib/models/transport_grade.dart:17-49`
rubric: Latency 30 / Stability 30 / Loss 20 / Bandwidth 20, rebalanced over
components that have data). Thresholds: Latency needs any RTT sample; Stability ≥
60 s sampled; Loss ≥ 100 packets sent; Bandwidth ≥ 10 active windows (windows
where bytes moved).

An idle leg moves no bytes, so it **never accumulates loss or bandwidth data**;
its grade is latency-only (or `null` if it has no RTT sample yet). Consequences
in Rust:

- In **BestTransport**, `None` grade sorts *after* any graded leg, even one with a
  terrible RTT (`traffic_mode.rs:410-418`; test `best_transport_unknown_signals_sort_last`,
  `traffic_mode.rs:1022-1030`: "An ungraded path never outranks a graded one, even
  with a perfect-looking RTT"). So a leg that has never carried traffic and has no
  RTT yet can never *win* traffic in BestTransport — a self-reinforcing idle
  state, broken only by RTT arriving via heartbeat pongs (standbys get one every
  60 s) or by failover.
- In **BandwidthBoost**, unknown is neutral (grade 50, loss 5% → weight 0.475,
  `traffic_mode.rs:432-469`), so an ungraded leg is *not* excluded there — but a
  leg whose computed grade is genuinely **0** weighs exactly 0 and never leads.
- **Grade-key collision:** `PathStat.gradeKey` is `'r${peerId}:$kind'`
  (`session_status.dart:116-117`), and `kind` is always `"PeerRelay"`, so **all
  legs from one peer share one grade**. `TransportGradeTracker`
  (`transport_grade.dart`) merges RTT/loss/flap samples from every leg of that
  peer into a single `_PathGradeState`, and every leg row shows the **same** chip.
  Two legs are not collapsed into one row, but their grades are collapsed into
  one — per-leg grading is not independent.

Grades are pushed by vec index (Dart 1 s poll tick, `home_screen.dart:183-192`;
Rust `PATH_GRADES`, `lib.rs:110-136`), so a leg cannot be stuck *forever* on a
stale grade from the push mechanism alone — but it **can** be stuck in the
idle→no-data→low/null-grade→no-traffic loop in `BestTransport`. The durable fix
direction is in making the Dart grader produce a grade for an idle-but-live leg
(RTT-only grades already do this once a pong arrives) and in keying grades by a
per-leg stable identity instead of vec index / shared peer `gradeKey`.

Related transient defect: **grade/index misalignment after transport-set churn.**
A peer transport is appended (`lib.rs:2619-2631`) or a direct path is re-dialled /
removed, shifting vec indices, between the Dart snapshot read and the next grade
push. For up to one poll tick the grade array is stale/misaligned. Worse,
`publish_path_stats` (`lib.rs:1396-1440`) matches **direct paths by supervisor
path index, but peer relays by vec position** (`previous.get(index)`). After a
removal/insertion, a relay's counters/RTT/`serverSeenAddress` can be attributed to
the *wrong* relay leg and persist until the next structural republish. And
**positional leg numbering** in the UI (`home_screen.dart:871-876`) means a
surviving leg renumbers when a leg drops (leg 2 becomes leg 1) — a row can
appear/disappear or change identity without the leg itself changing.

### 4.4 REAL DEFECTS (lifecycle): legs that exist on one side only, or die silently

- **Peer-level dedup blocks the second direction.** The consumer refuses an
  inbound reversed leg whenever it already holds *any* leg for that peer
  (`peer_runtime.rs:1044-1056`, `no_path`; second layer `note_reversed_leg`,
  `peer_runtime.rs:557-572`), even though the provider's dedup is per-`(peer,
  path)` and a different path is free. So a reversed leg can only ever be the
  **first** leg for a peer (or a renewal replacement); it can never be an
  *additional* leg alongside forward legs. The forward dial loop has no such
  restriction — it dials all paths itself. If Tom's "not every leg is used" means
  "the second leg for a peer never appears," this is a candidate: the reversed leg
  is refused as a duplicate while the forward leg is the only one that shows.
- **Handoff-drop asymmetry.** If the accept loop has sent `ok` but the
  `reversed_leg_tx` handoff fails ("reversed relay handoff channel closed; leg
  dropped", `peer_runtime.rs:1073`), the consumer drops the leg while the
  provider's dial-back handler has already received `Accepted` and spawned
  `run_relay_task` — the provider pumps into a QUIC peer nobody reads until the
  connection closes or the introduction expires. The mirror image exists forward:
  if the browse loop's `peer_transport_tx.send` fails (session worker gone), the
  browse loop forgets the leg while the provider's relay task is already running.
- **Reverse-only renewal can let a reversed leg die silently** (§2.3): no forward
  fallback at any point in the renewal path, even if forward dialing would now
  work (e.g. the provider joined the same LAN). Only after the leg expires and
  closes does the closed-peer redial re-drive a forward dial.
- **Discovery dedup can leave a peer with one leg when two were expected.**
  Consumer browse loop (`peer_runtime.rs:1893-1900`): `if !is_renewal &&
  legs.is_connected(&peer_id) { continue; }` — `PeerLegTracker::is_connected` is a
  per-peer *count > 0* (`peer_runtime.rs:387-395`). A second discovery event for an
  already-connected peer is dropped; the second leg only arrives via the
  dial-until-`NoPath` loop in the *same* introduction, or via renewal. If that
  loop stops early (first dial fails after `legs_dialed > 0`,
  `peer_runtime.rs:2010+`; provider answers `NoPath` because all its paths are
  claimed by other consumers/same generation, `RelayPathClaims::claim`,
  `peer_runtime.rs:158-181`), the consumer ends up with fewer legs than the
  provider has paths — and the missing leg is "never established," not
  "established but unused." Distinguish the two cases by checking whether the leg
  appears in the Paths list at all.
- **Provider-only runtime rejects reversed legs outright** with
  `{"status":"rejected"}` (`peer_runtime.rs:1036-1043`) — no consumer side exists
  to take the leg.

### 4.5 REAL BUG (traffic): upstream-dead leg counted as connected

In `run_relay_task` (`peer_runtime.rs:590-700`), if the provider→server upstream
fails, the task retries upstream re-establishment indefinitely (backoff to 30 s)
while keeping the peer QUIC connection alive, until the introduction expires. The
consumer still counts the leg as connected, and `ClientTransport::send` can keep
succeeding into QUIC buffers (noted in `lib.rs:108-111` — sends succeed into a
closed connection's buffers while the provider's upstreams starve). So a leg can
be "up" with **zero traffic flowing in either direction**, indefinitely, while both
sides report it healthy. This is the one mechanism found where a leg is
established, both sides believe it is live, and no traffic flows — a genuine
one-sided-in-effect bug, distinct from the by-design idle legs of §4.2.

### 4.6 WEAKER / RULED-OUT SUSPECTS (checked, no evidence)

- **4.75 sticky selection cannot pin consumer traffic.** `RelayUpstreamSticky`
  (`peer_runtime.rs:2092-2190`) remembers only the winning upstream protocol (h3 vs
  wss) per claimed provider path on the *provider* side, for establishing a relay's
  upstream to the server. It never influences which consumer transport a user
  packet takes. A consumer-only runtime never even populates it
  (`peer_runtime.rs:1490-1496`).
- **A leg registered but never advertised to the selector:** no such path exists. A
  peer transport is pushed straight into the `transports` vec (`lib.rs:2619-2631`)
  and is in `count` for the very next packet. There is no separate registration
  step to miss.
- **A leg that wins the race but is dropped from the usable set:** the only drops
  are (a) re-dial duplicate/stale close (`lib.rs:2645-2680`), (b) send/recv failure
  removing the transport (`lib.rs:2895-2901`, `3207-3224`), and (c) standby
  retirement after expiry / closed connection / **2 consecutive standby-ping
  failures = 120 s** (`lib.rs:3508-3560`). (c) is deliberate corpse-eviction; if
  the 60 s standby ping itself is failing (e.g. Doze suppressing it), a *live*
  standby can be retired as dead — but that removes it from the list rather than
  leaving it idle.
- **WG race-win / discovery-PING fallback missing** (prior investigation §5,
  2026-11-17): WG "succeeds" in the protocol race without ever handshaking (lazy
  handshake on first `send()`), so it can win the race, kill the path's wss/QUIC
  attempts, then fail at discovery where the path is just dropped. This is a
  one-way-ish failure mode (server↔client path), not peer-relay directionality,
  but it produces the same user-visible symptom ("a leg/path exists but carries
  nothing") on the direct-path side.

## 5. Verdict

**The report is three different symptoms sharing one sentence, and the code
supports all three — but with very different likelihoods and very different
fixes. It is not one bug.**

| Reading of the report | Verdict | Confidence |
|---|---|---|
| "I look at phone A's Peer card and phone B's Peer card and the leg is on one but not the other" | **Expected behavior of the UI, i.e. a display gap, not a transport bug.** The provider side of a leg is never a transport and is aggregated into "Relayed for others" (§4.1). The leg is bidirectional; the *display* is one-sided by design. | High — the asymmetry is structural in the data model, not a race. |
| "Legs show in the list but carry no bytes / not every leg is used" | **Mostly expected behavior given the traffic mode** (§4.2): in `BestTransport` / `LowestLatency` all non-winning legs idle by design; in `Default` with few flows, idle by hash luck. **Except** the idle-leg grade feedback loop (§4.3) and the upstream-dead leg (§4.5), which are real defects that make an idle leg permanent or invisible. | High for the by-design part; medium that the feedback loop / upstream-dead leg is what Tom hit — needs the mode + flow count to tell. |
| "The 7a doesn't use the 8 Pro" (the 7a/8 Pro pair specifically) | **Known asymmetry, still unverified** (§3). 4.55 didn't fix it; 4.56/4.57 reverse establishment was built for it and never proven live on that pair; the last record says legs authenticate server-side (6×) but never appear on the 7a's Paths card. | High that the pair is still broken; the mechanism (NAT vs leg lifetime vs display) is unresolved. |

**Most probable overall:** a mix of (a) the UI asymmetry and (b) idle legs by
design in `BestTransport` / `Default` — i.e. Tom is looking at two phones'
Peer cards and at byte counters, and the system is behaving as coded, but the
coding makes a healthy bidirectional leg *look* one-sided and *look* unused. The
genuine bugs underneath (grade feedback loop, upstream-dead leg, reverse-only
renewal, peer-level dedup, grade-key collision, vec-position counter attribution)
are real but narrower, and none of them alone explains a report phrased as
generally as "peer connections don't show up bidirectional."

**What would change the verdict:** if Tom's report is specifically "the 7a's Paths
card never shows the 8 Pro even though the server says the 7a authenticated
relayed via the 8 Pro" — that is the §3 case, and the next step is the open 7a/8
Pro retest, not a code fix. If it is "a leg shows on both phones but only one
direction's byte counter moves" — that is *not* explained by §4.1/§4.2 (the pump
is symmetric) and would point at §4.5 (upstream-dead) or a genuinely new bug in
the relay pump, and the next step is packet-level evidence, not a UI fix.

## 6. Concrete next step

**First, disambiguate which symptom Tom saw — one question, three answers:**

1. Which two devices, and on which phone's screen did he look? (If it is the 7a/8
   Pro pair, it is §3; if it is any pair, it is §4.1/§4.2.)
2. Was the leg missing from a card, or present with zero bytes? (Missing =
   §4.1 display or §4.4 lifecycle; present-but-zero = §4.2 mode or §4.3/§4.5
   defect.)
3. What is the live `defaultMode` (traffic mode) on the consuming phone, and
   roughly how many concurrent flows were active? (BestTransport/LowestLatency or
   1–2 flows ⇒ idle is by design; Redundant with an idle healthy leg ⇒ real bug.)

**Then measure on device (no code change needed to gather this):**

- **Server log (Dell):** for the pair in question, look for `"client
  authenticated"` / `"QUIC client authenticated"` with `relayed_via_provider=true`
  (`crates/bonded-server/src/main.rs:637`, `quic.rs:288`) — this establishes
  whether the leg exists server-side at all, and in which direction
  (`public_key` = consumer, `authenticated_public_key` = provider).
- **Both phones' screens at the same moment:** the consumer's Peer card (named
  `Peer … · leg N` rows with byte counters) vs the provider's "Relayed for
  others" card (aggregate bytes only). If the leg shows on the consumer and only
  as aggregate bytes on the provider, that is §4.1 confirmed — the display gap.
- **Details screen "Active peer relays" count vs Peer card rows:** count 1 with
  zero rows on the provider confirms the count/list mismatch (§4.1).
- **Traffic mode + flow count:** read `defaultMode` from settings; if it is
  `best_transport` or `lowest_latency`, switch the mode to `redundant` for one
  test session — in Redundant every healthy leg must carry every packet, so an
  idle leg there is a real bug, not a design outcome. If it is `default`, count
  concurrent flows: 1–2 flows ⇒ idle is expected.
- **Byte counters over 60 s on both ends of one leg:** if the consumer's row shows
  `↓/↑` moving but the provider's "Relayed for others" shows nothing (or vice
  versa), that is §4.5 (upstream-dead) or a pump bug, and the next step is the
  relay-task log (`run_relay_task` upstream re-establishment retries) on the
  provider.

**Fixes to consider, once the symptom is pinned (do not implement without Tom's
word — this investigation is read-only):**

- **If §4.1 (display):** surface provider-side relay legs as per-peer rows (the
  provider's `run_relay_task` set needs to reach `publish_path_stats`, or a
  separate "Relaying for" list fed by `accepted_peer_relay_count` with peer
  identity); add a direction/initiator field to `PathStat` so forward vs dial-back
  legs are distinguishable; fix the count/list mismatch so "Active peer relays"
  and the Peer card agree.
- **If §4.3 (grade feedback loop):** key grades by a per-leg stable identity
  instead of vec index / shared peer `gradeKey`, and make the Dart grader emit a
  grade for an idle-but-live leg once a heartbeat RTT exists (latency-only grade),
  so an ungraded leg can win in BestTransport.
- **If §4.5 (upstream-dead leg):** surface upstream health on the leg (fail the
  leg / mark it degraded when the provider's upstream cannot be established,
  instead of retrying indefinitely while the consumer counts it as connected).
- **If §4.4 (dedup/renewal):** allow a reversed leg as an *additional* leg
  alongside forward legs (per-path dedup on the consumer, matching the provider);
  add a forward fallback to reverse-only renewal.
- **If §3 (7a/8 Pro):** run the open live retest (both VPNs on, 7a Diagnostics
  peer-share events + Paths card, server log for relayed authentications, leg
  survival past 300 s) before writing any more code — the mechanism is still
  unresolved between NAT, leg lifetime, and display.

## 7. What could NOT be determined from code alone

- **Which symptom Tom actually saw.** The report is one sentence with no device
  pair, no screen, and no byte counts. The three readings in §5 have different
  verdicts; the code cannot pick between them.
- **Whether the 7a/8 Pro reverse leg works right now.** The last record is
  2026-11-17 ~23:14 PST (legs authenticate, UI never shows them); the retest was
  never run. Nothing in code settles whether the current failure is NAT, the
  300 s renewal, cert flapping, or the display gap.
- **Whether an idle leg on a live phone is the feedback loop (§4.3) or by-design
  mode behavior (§4.2).** That needs the live `defaultMode`, the flow count, and
  the leg's grade state — none of which exist in the repo.
- **Whether the upstream-dead leg (§4.5) occurs in practice.** The retry-forever
  path is in the code, but no log or counter in the record shows it happening on a
  live pair; it needs the provider-side relay-task log during a zero-traffic leg.
- **Whether the handoff-drop asymmetry (§4.4) has ever fired.** It is a real code
  path, but there is no counter or log line in the record attributing a missing
  leg to it.
- **The actual thread/transport state on Tom's phones at the moment he wrote the
  item.** No Diagnostics dump, screenshot, or server-log excerpt accompanied the
  report, so every mechanism above is a candidate, not a confirmed cause.
