package com.bonded.bonded_app

import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Snapshot JSON parse + forward (plan 4.48): the wire-byte fields
 * must survive the Kotlin layer that dropped them before 4.48, and
 * missing keys must read as null, never crash. Needs the real
 * org.json on the test classpath (see build.gradle.kts): the
 * android.jar stubs throw in local unit tests. */
class SessionSnapshotTest {
    @Test
    fun parseSessionPaths_readsWireBytes() {
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "QUIC", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90,
                                     "wireTxBytes": 120, "wireRxBytes": 110,
                                     "quicPingFrames": 7,
                                     "quicLostPackets": 3, "quicLostBytes": 3600,
                                     "quicSentPackets": 100, "lastRttMs": 12},
                                    {"pathIndex": 1, "kind": "WebSocketTls", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0}
                                ]"""
                        )
                )
        assertEquals(2, paths.size)
        assertEquals(120L, paths[0].wireTxBytes)
        assertEquals(110L, paths[0].wireRxBytes)
        assertEquals(7L, paths[0].quicPingFrames)
        assertEquals(3L, paths[0].quicLostPackets)
        assertEquals(3600L, paths[0].quicLostBytes)
        assertEquals(100L, paths[0].quicSentPackets)
        assertNull(paths[1].wireTxBytes)
        assertNull(paths[1].wireRxBytes)
        assertNull(paths[1].quicPingFrames)
        assertNull(paths[1].quicLostPackets)
        assertNull(paths[1].quicLostBytes)
        assertNull(paths[1].quicSentPackets)
    }

    @Test
    fun parseSessionPaths_explicitNull_readsNull() {
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "QUIC", "wireTxBytes": null,
                                     "wireRxBytes": null, "quicPingFrames": null,
                                     "quicLostPackets": null, "quicLostBytes": null,
                                     "quicSentPackets": null}
                                ]"""
                        )
                )
        assertEquals(1, paths.size)
        assertNull(paths[0].wireTxBytes)
        assertNull(paths[0].wireRxBytes)
        assertNull(paths[0].quicPingFrames)
        assertNull(paths[0].quicLostPackets)
        assertNull(paths[0].quicLostBytes)
        assertNull(paths[0].quicSentPackets)
    }

    @Test
    fun parseSessionPaths_nullArray_returnsEmpty() {
        assertTrue(parseSessionPaths(null).isEmpty())
    }

    @Test
    fun parseSessionPaths_nonObjectEntry_isSkipped() {
        val paths = parseSessionPaths(JSONArray("""[42, {"kind": "QUIC"}]"""))
        assertEquals(1, paths.size)
        assertEquals("QUIC", paths[0].kind)
    }

    @Test
    fun sessionPathStatToMap_forwardsWireBytes() {
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 0,
                                kind = "QUIC",
                                active = true,
                                outboundBytes = 100,
                                inboundBytes = 90,
                                wireTxBytes = 120,
                                wireRxBytes = 110,
                                lastRttMs = 12,
                                serverSeenAddress = null,
                                quicPingFrames = 7,
                                quicLostPackets = 3,
                                quicLostBytes = 3600,
                                quicSentPackets = 100,
                        )
                )
        assertEquals(120L, map["wireTxBytes"])
        assertEquals(110L, map["wireRxBytes"])
        assertEquals(7L, map["quicPingFrames"])
        assertEquals(3L, map["quicLostPackets"])
        assertEquals(3600L, map["quicLostBytes"])
        assertEquals(100L, map["quicSentPackets"])
        assertEquals(100L, map["outboundBytes"])
    }

    @Test
    fun sessionPathStatToMap_nullWireBytes_forwardNull() {
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = null,
                                kind = "WebSocketTls",
                                active = false,
                                outboundBytes = 0,
                                inboundBytes = 0,
                                lastRttMs = 0,
                                serverSeenAddress = null,
                        )
                )
        assertNull(map["wireTxBytes"])
        assertNull(map["wireRxBytes"])
        assertNull(map["quicPingFrames"])
        assertNull(map["quicLostPackets"])
        assertNull(map["quicLostBytes"])
        assertNull(map["quicSentPackets"])
    }

    @Test
    fun parseSessionPaths_readsNetworkNames() {
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "QUIC", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90,
                                     "lastRttMs": 12,
                                     "serverSeenAddress": "75.164.76.151:54321",
                                     "networkAsnOrg": "GOOGLE - Google LLC",
                                     "networkPtr": "c-75-164-76-151.hsd1.example.net"},
                                    {"pathIndex": 1, "kind": "WebSocketTls", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0,
                                     "networkAsnOrg": null, "networkPtr": null}
                                ]"""
                        )
                )
        assertEquals(2, paths.size)
        assertEquals("GOOGLE - Google LLC", paths[0].networkAsnOrg)
        assertEquals("c-75-164-76-151.hsd1.example.net", paths[0].networkPtr)
        assertNull(paths[1].networkAsnOrg)
        assertNull(paths[1].networkPtr)
    }

    @Test
    fun parseSessionPaths_networkNames_missingKeys_readNull() {
        val paths = parseSessionPaths(JSONArray("""[{"kind": "QUIC"}]"""))
        assertEquals(1, paths.size)
        assertNull(paths[0].networkAsnOrg)
        assertNull(paths[0].networkPtr)
    }

    @Test
    fun sessionPathStatToMap_forwardsNetworkNames() {
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 0,
                                kind = "QUIC",
                                active = true,
                                outboundBytes = 100,
                                inboundBytes = 90,
                                lastRttMs = 12,
                                serverSeenAddress = "75.164.76.151:54321",
                                networkAsnOrg = "GOOGLE - Google LLC",
                                networkPtr = "c-75-164-76-151.hsd1.example.net",
                        )
                )
        assertEquals("GOOGLE - Google LLC", map["networkAsnOrg"])
        assertEquals("c-75-164-76-151.hsd1.example.net", map["networkPtr"])
        assertEquals("75.164.76.151:54321", map["serverSeenAddress"])
    }

    @Test
    fun sessionPathStatToMap_nullNetworkNames_forwardNull() {
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = null,
                                kind = "WebSocketTls",
                                active = false,
                                outboundBytes = 0,
                                inboundBytes = 0,
                                lastRttMs = 0,
                                serverSeenAddress = null,
                        )
                )
        assertNull(map["networkAsnOrg"])
        assertNull(map["networkPtr"])
    }

    @Test
    fun parseSessionPaths_readsBindAddress() {
        // Regression 3 (v419): the row's own bind address must
        // survive the Kotlin hop — Dart joins the row to its
        // network by this address, and Kotlin dropping it (as it
        // once dropped the wire bytes) would silently unfix the
        // label swap.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "QUIC", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90,
                                     "lastRttMs": 12,
                                     "bindAddress": "192.0.0.4"},
                                    {"pathIndex": 1, "kind": "QUIC", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0,
                                     "bindAddress": "192.168.1.140"},
                                    {"pathIndex": null, "kind": "PeerRelay", "active": true,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0}
                                ]"""
                        )
                )
        assertEquals(3, paths.size)
        assertEquals("192.0.0.4", paths[0].bindAddress)
        assertEquals("192.168.1.140", paths[1].bindAddress)
        assertNull(paths[2].bindAddress)
    }

    @Test
    fun parseSessionPaths_bindAddress_missingKey_readsNull() {
        val paths = parseSessionPaths(JSONArray("""[{"kind": "QUIC"}]"""))
        assertEquals(1, paths.size)
        assertNull(paths[0].bindAddress)
    }

    @Test
    fun sessionPathStatToMap_forwardsBindAddress() {
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 1,
                                kind = "QUIC",
                                active = true,
                                outboundBytes = 100,
                                inboundBytes = 90,
                                lastRttMs = 12,
                                serverSeenAddress = null,
                                bindAddress = "192.168.1.140",
                        )
                )
        assertEquals("192.168.1.140", map["bindAddress"])
        val nullMap =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = null,
                                kind = "PeerRelay",
                                active = false,
                                outboundBytes = 0,
                                inboundBytes = 0,
                                lastRttMs = 0,
                                serverSeenAddress = null,
                        )
                )
        assertNull(nullMap["bindAddress"])
    }

    @Test
    fun parseSessionPathsAndForward_roundTripsSendShare10s() {
        // 4.120: the per-path send share (rolling 10 s window,
        // integer percent, null while idle) must survive the
        // Kotlin hop to Dart — parse reads it, the forward emits
        // it under the same key. A missing key or an explicit null
        // both read as null, never a fabricated 0.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "QUIC", "active": false,
                                     "outboundBytes": 700, "inboundBytes": 90,
                                     "lastRttMs": 12, "sentShare10s": 70},
                                    {"pathIndex": 1, "kind": "WebSocketTls", "active": false,
                                     "outboundBytes": 300, "inboundBytes": 0,
                                     "lastRttMs": 0, "sentShare10s": 30},
                                    {"pathIndex": 2, "kind": "QUIC", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0, "sentShare10s": null},
                                    {"pathIndex": 3, "kind": "QUIC", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0}
                                ]"""
                        )
                )
        assertEquals(4, paths.size)
        assertEquals(70, paths[0].sentShare10s)
        assertEquals(30, paths[1].sentShare10s)
        assertNull(paths[2].sentShare10s)
        assertNull(paths[3].sentShare10s)

        assertEquals(70, sessionPathStatToMap(paths[0])["sentShare10s"])
        assertEquals(30, sessionPathStatToMap(paths[1])["sentShare10s"])
        assertNull(sessionPathStatToMap(paths[2])["sentShare10s"])
        assertNull(sessionPathStatToMap(paths[3])["sentShare10s"])
    }

    @Test
    fun sessionPathStatToMap_nullSendShare10s_forwardsNull() {
        // An idle session (no traffic in the window) forwards
        // "sentShare10s" as null, so Dart shows the em-dash token
        // — never an invented 0%.
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 0,
                                kind = "QUIC",
                                active = false,
                                outboundBytes = 0,
                                inboundBytes = 0,
                                lastRttMs = 0,
                                serverSeenAddress = null,
                        )
                )
        assertNull(map["sentShare10s"])
    }

    @Test
    fun parseSessionPathsAndForward_roundTripsTcpRetransFields() {
        // 4.121 slice 3: the cumulative TCP counters and the
        // windowed retransmit rate (a fraction 0–1, NOT an integer
        // percent) must survive the Kotlin hop to Dart — parse
        // reads them, the forward emits them under the same keys.
        // A missing key or an explicit null both read as null,
        // never a fabricated 0.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "WebSocketTls", "active": true,
                                     "outboundBytes": 110, "inboundBytes": 90,
                                     "lastRttMs": 12,
                                     "tcpRetransSegments": 110, "tcpDataSegments": 11010,
                                     "retransRate10s": 0.01},
                                    {"pathIndex": 1, "kind": "QUIC", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0,
                                     "tcpRetransSegments": null, "tcpDataSegments": null,
                                     "retransRate10s": null},
                                    {"pathIndex": 2, "kind": "WebSocketTls", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0}
                                ]"""
                        )
                )
        assertEquals(3, paths.size)
        assertEquals(110L, paths[0].tcpRetransSegments)
        assertEquals(11010L, paths[0].tcpDataSegments)
        assertEquals(0.01, paths[0].retransRate10s!!, 1e-9)
        assertNull(paths[1].tcpRetransSegments)
        assertNull(paths[1].tcpDataSegments)
        assertNull(paths[1].retransRate10s)
        assertNull(paths[2].tcpRetransSegments)
        assertNull(paths[2].tcpDataSegments)
        assertNull(paths[2].retransRate10s)

        val map0 = sessionPathStatToMap(paths[0])
        assertEquals(110L, map0["tcpRetransSegments"])
        assertEquals(11010L, map0["tcpDataSegments"])
        assertEquals(0.01, map0["retransRate10s"] as Double, 1e-9)
        assertNull(sessionPathStatToMap(paths[1])["tcpRetransSegments"])
        assertNull(sessionPathStatToMap(paths[1])["tcpDataSegments"])
        assertNull(sessionPathStatToMap(paths[1])["retransRate10s"])
        assertNull(sessionPathStatToMap(paths[2])["tcpRetransSegments"])
        assertNull(sessionPathStatToMap(paths[2])["tcpDataSegments"])
        assertNull(sessionPathStatToMap(paths[2])["retransRate10s"])
    }

    @Test
    fun sessionPathStatToMap_nullTcpRetransFields_forwardNull() {
        // An unmeasured path (QUIC leg, or a snapshot that
        // predates the counters) forwards all three fields as
        // null, so Dart shows the em-dash token — never an
        // invented 0% loss.
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 0,
                                kind = "QUIC",
                                active = false,
                                outboundBytes = 0,
                                inboundBytes = 0,
                                lastRttMs = 0,
                                serverSeenAddress = null,
                        )
                )
        assertNull(map["tcpRetransSegments"])
        assertNull(map["tcpDataSegments"])
        assertNull(map["retransRate10s"])
    }

    @Test
    fun parseSessionPaths_ignoresStaleSentShareKey() {
        // Pinning test: the field is "sentShare10s" on the wire —
        // a fixture using any other key must NOT populate the
        // model, or a masking fixture hides a key drift again.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "QUIC", "sendShare": 70,
                                     "sentShare": 70, "share10s": 70}
                                ]"""
                        )
                )
        assertEquals(1, paths.size)
        assertNull(paths[0].sentShare10s)
    }

    @Test
    fun parseRelayedPeers_readsEntries() {
        val peers =
                parseRelayedPeers(
                        JSONArray(
                                """[
                                    {"peerId": "eNaeK60nAAA", "upBytes": 1900, "downBytes": 1800},
                                    {"peerId": "YeZMPfbcBBB", "upBytes": 0, "downBytes": 0}
                                ]"""
                        )
                )
        assertEquals(2, peers.size)
        assertEquals("eNaeK60nAAA", peers[0].peerId)
        assertEquals(1900L, peers[0].upBytes)
        assertEquals(1800L, peers[0].downBytes)
        assertEquals("YeZMPfbcBBB", peers[1].peerId)
        assertEquals(0L, peers[1].upBytes)
        assertEquals(0L, peers[1].downBytes)
    }

    @Test
    fun parseRelayedPeers_missingId_isSkipped() {
        val peers =
                parseRelayedPeers(
                        JSONArray("""[{"upBytes": 5}, {"peerId": "", "upBytes": 5}, {"peerId": "ok"}]""")
                )
        assertEquals(1, peers.size)
        assertEquals("ok", peers[0].peerId)
        assertEquals(0L, peers[0].upBytes)
        assertEquals(0L, peers[0].downBytes)
    }

    @Test
    fun parseRelayedPeers_nullArray_returnsEmpty() {
        assertTrue(parseRelayedPeers(null).isEmpty())
    }

    @Test
    fun parseRelayedPeers_readsDeviceName_andNullWhenAbsent() {
        // 4.106: a served peer with a charter name parses it; one
        // without parses as null, never an invented name.
        val peers =
                parseRelayedPeers(
                        JSONArray(
                                """[
                                    {"peerId": "eNaeK60nAAA", "deviceName": "Pixel 6a", "upBytes": 1900, "downBytes": 1800},
                                    {"peerId": "YeZMPfbcBBB", "upBytes": 0, "downBytes": 0}
                                ]"""
                        )
                )
        assertEquals(2, peers.size)
        assertEquals("Pixel 6a", peers[0].deviceName)
        assertNull(peers[1].deviceName)
    }

    @Test
    fun parseSessionPaths_readsPeerDeviceName_andNullWhenAbsent() {
        // 4.106: a peer-relay path with a provider name parses it;
        // one without parses as null.
        // 4.117: the fixture MUST use the real native key
        // "peerDeviceName" — the previous fixture fed "deviceName",
        // the key this parse used to read, so the test passed while
        // production parsed every path name as null.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "PeerRelay", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90, "lastRttMs": 12,
                                     "peerId": "providerKey12345678", "peerDeviceName": "Pixel 7a"},
                                    {"kind": "PeerRelay", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0, "lastRttMs": 0,
                                     "peerId": "providerKey87654321"}
                                ]"""
                        )
                )
        assertEquals(2, paths.size)
        assertEquals("Pixel 7a", paths[0].deviceName)
        assertNull(paths[1].deviceName)
    }

    @Test
    fun parseSessionPaths_peerDeviceName_roundTripsToDartKey() {
        // 4.117 pinning test: the name Rust emits under
        // "peerDeviceName" must reach the parsed model AND the
        // Dart-side map under "deviceName" — the drop this fix
        // repairs sat between those two points, so asserting only
        // the model or only the forward cannot catch it.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "PeerRelay", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90, "lastRttMs": 12,
                                     "peerId": "providerKey12345678", "peerDeviceName": "Pixel 7a"}
                                ]"""
                        )
                )
        assertEquals(1, paths.size)
        assertEquals("Pixel 7a", paths[0].deviceName)
        assertEquals("Pixel 7a", sessionPathStatToMap(paths[0])["deviceName"])
    }

    @Test
    fun parseSessionPaths_peerLegId_roundTripsToDartKey() {
        // 4.131: the stable peer-leg id Rust emits under
        // "peerLegId" must reach the parsed model AND the
        // Dart-side map under the same key — the Dart loss-history
        // graph keys peer series by it. Direct legs and old
        // snapshots read null, never a fabricated id.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "PeerRelay", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90, "lastRttMs": 12,
                                     "peerId": "providerKey12345678", "peerLegId": 7,
                                     "retransRate10s": 0.023},
                                    {"pathIndex": 0, "kind": "QUIC", "active": true,
                                     "outboundBytes": 0, "inboundBytes": 0, "lastRttMs": 0,
                                     "peerLegId": null, "retransRate10s": 0.01}
                                ]"""
                        )
                )
        assertEquals(2, paths.size)
        assertEquals(7L, paths[0].peerLegId)
        assertEquals(7L, sessionPathStatToMap(paths[0])["peerLegId"])
        assertNull(paths[1].peerLegId)
        assertNull(sessionPathStatToMap(paths[1])["peerLegId"])
        // 4.131: a QUIC leg's windowed rate is a real value now,
        // forwarded like any other leg's.
        assertEquals(0.01, paths[1].retransRate10s!!, 1e-9)
        assertEquals(0.01, sessionPathStatToMap(paths[1])["retransRate10s"] as Double, 1e-9)
    }

    @Test
    fun parseSessionPaths_ignoresStaleDeviceNameKey() {
        // 4.117 pinning test: paths never carry "deviceName" on the
        // wire — a fixture using it must NOT populate the model, or
        // the masking fixture that hid this bug comes back.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "PeerRelay", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90, "lastRttMs": 12,
                                     "peerId": "providerKey12345678", "deviceName": "Pixel 7a"}
                                ]"""
                        )
                )
        assertEquals(1, paths.size)
        assertNull(paths[0].deviceName)
    }

    @Test
    fun parseRelayedPeers_deviceName_roundTripsToDartKey() {
        // 4.117: the relayed-peers path was intact (Rust emits
        // "deviceName", the parse reads it) — pin the round-trip so
        // a future key drift on either side is caught here, not on
        // the Relayed-peers card.
        val peers =
                parseRelayedPeers(
                        JSONArray(
                                """[
                                    {"peerId": "eNaeK60nAAA", "deviceName": "Pixel 6a", "upBytes": 1900, "downBytes": 1800}
                                ]"""
                        )
                )
        assertEquals(1, peers.size)
        assertEquals("Pixel 6a", peers[0].deviceName)
        assertEquals("Pixel 6a", relayedPeerStatToMap(peers[0])["deviceName"])
    }

    @Test
    fun relayedPeerStatToMap_forwardsFields() {
        val map =
                relayedPeerStatToMap(
                        RelayedPeerStat(peerId = "eNaeK60nAAA", upBytes = 1900, downBytes = 1800)
                )
        assertEquals("eNaeK60nAAA", map["peerId"])
        assertEquals(1900L, map["upBytes"])
        assertEquals(1800L, map["downBytes"])
    }

    @Test
    fun relayedPeerStatToMap_forwardsDeviceName() {
        // 4.106: the name survives the forward to Dart, and an
        // absent name forwards as null.
        val named =
                relayedPeerStatToMap(
                        RelayedPeerStat(
                                peerId = "eNaeK60nAAA",
                                deviceName = "Pixel 6a",
                                upBytes = 1900,
                                downBytes = 1800,
                        )
                )
        assertEquals("Pixel 6a", named["deviceName"])
        val unnamed =
                relayedPeerStatToMap(
                        RelayedPeerStat(peerId = "YeZMPfbcBBB", upBytes = 0, downBytes = 0)
                )
        assertNull(unnamed["deviceName"])
    }

    @Test
    fun sessionPathStatToMap_forwardsPeerDeviceName() {
        // 4.106: the provider name survives the forward to Dart.
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = null,
                                kind = "PeerRelay",
                                active = true,
                                outboundBytes = 100,
                                inboundBytes = 90,
                                lastRttMs = 12,
                                serverSeenAddress = null,
                                peerId = "providerKey12345678",
                                deviceName = "Pixel 7a",
                        )
                )
        assertEquals("Pixel 7a", map["deviceName"])
    }

    @Test
    fun parseSessionPathsAndForward_roundTripsGrade() {
        // 4.117 fix: the core-computed grade must survive the
        // Kotlin hop to Dart — before this fix parseSessionPaths
        // never read it and sessionPathStatToMap never emitted it,
        // so Dart always saw map['grade'] == null and no grade
        // chip ever rendered. The 99/A/isPrior shape is the 4.86
        // exploration prior; the null sub-scores are components
        // with no data yet, never a fabricated 0.
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"pathIndex": 0, "kind": "QUIC", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90,
                                     "lastRttMs": 12,
                                     "grade": {"total": 99, "letter": "A",
                                               "latencyScore": 80.0, "stabilityScore": null,
                                               "lossScore": null, "bandwidthScore": null,
                                               "isPrior": true, "sampledMs": 60000,
                                               "sampleCount": 10, "rttBucket": 1,
                                               "flapEvents": 2, "lostPackets": 5,
                                               "sentPackets": 1000, "activeWindows": 8,
                                               "saturatedWindows": 1}},
                                    {"pathIndex": 1, "kind": "WebSocketTls", "active": false,
                                     "outboundBytes": 0, "inboundBytes": 0,
                                     "lastRttMs": 0, "grade": null}
                                ]"""
                        )
                )
        assertEquals(2, paths.size)
        val grade = paths[0].grade
        assertEquals(99, grade?.total)
        assertEquals("A", grade?.letter)
        assertEquals(80.0, grade?.latencyScore)
        assertNull(grade?.stabilityScore)
        assertNull(grade?.lossScore)
        assertNull(grade?.bandwidthScore)
        assertTrue(grade?.isPrior == true)
        assertEquals(60000L, grade?.sampledMs)
        assertEquals(10L, grade?.sampleCount)
        assertEquals(1, grade?.rttBucket)
        assertEquals(2L, grade?.flapEvents)
        assertEquals(5L, grade?.lostPackets)
        assertEquals(1000L, grade?.sentPackets)
        assertEquals(8L, grade?.activeWindows)
        assertEquals(1L, grade?.saturatedWindows)
        assertNull(paths[1].grade)

        val map = sessionPathStatToMap(paths[0])
        @Suppress("UNCHECKED_CAST")
        val gradeMap = map["grade"] as Map<String, Any?>
        assertEquals(99, gradeMap["total"])
        assertEquals("A", gradeMap["letter"])
        assertEquals(80.0, gradeMap["latencyScore"])
        assertNull(gradeMap["stabilityScore"])
        assertNull(gradeMap["lossScore"])
        assertNull(gradeMap["bandwidthScore"])
        assertEquals(true, gradeMap["isPrior"])
        assertEquals(60000L, gradeMap["sampledMs"])
        assertEquals(10L, gradeMap["sampleCount"])
        assertEquals(1, gradeMap["rttBucket"])
        assertEquals(2L, gradeMap["flapEvents"])
        assertEquals(5L, gradeMap["lostPackets"])
        assertEquals(1000L, gradeMap["sentPackets"])
        assertEquals(8L, gradeMap["activeWindows"])
        assertEquals(1L, gradeMap["saturatedWindows"])
    }

    @Test
    fun sessionPathStatToMap_nullGrade_forwardsNull() {
        // An ungraded path (no samples yet) forwards "grade" as
        // null, so Dart shows no grade chip — never an invented one.
        val map =
                sessionPathStatToMap(
                        SessionPathStat(
                                pathIndex = 0,
                                kind = "QUIC",
                                active = true,
                                outboundBytes = 100,
                                inboundBytes = 90,
                                lastRttMs = 12,
                                serverSeenAddress = null,
                        )
                )
        assertNull(map["grade"])
        val parsed = parseSessionPaths(JSONArray("""[{"kind": "QUIC"}]"""))
        assertEquals(1, parsed.size)
        assertNull(parsed[0].grade)
    }

    @Test
    fun sessionPathGradeToMap_coversTransportGradeFromMapKeys() {
        // Contract guard: every key TransportGrade.fromMap reads
        // (android/lib/models/transport_grade.dart) must be emitted
        // by sessionPathGradeToMap, so a Dart-side read can never
        // silently go missing in the Kotlin hop again.
        val dartKeys =
                setOf(
                        "total",
                        "letter",
                        "latencyScore",
                        "stabilityScore",
                        "lossScore",
                        "bandwidthScore",
                        "sampledMs",
                        "sampleCount",
                        "rttBucket",
                        "flapEvents",
                        "lostPackets",
                        "sentPackets",
                        "activeWindows",
                        "saturatedWindows",
                        "isPrior",
                )
        val emitted =
                sessionPathGradeToMap(
                        SessionPathGrade(
                                total = 99,
                                letter = "A",
                                latencyScore = 80.0,
                                isPrior = true,
                                sampledMs = 60000,
                                sampleCount = 10,
                                rttBucket = 1,
                                flapEvents = 2,
                                lostPackets = 5,
                                sentPackets = 1000,
                                activeWindows = 8,
                                saturatedWindows = 1,
                        )
                )
        assertTrue(emitted.keys.containsAll(dartKeys))
    }
}
