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
        val paths =
                parseSessionPaths(
                        JSONArray(
                                """[
                                    {"kind": "PeerRelay", "active": true,
                                     "outboundBytes": 100, "inboundBytes": 90, "lastRttMs": 12,
                                     "peerId": "providerKey12345678", "deviceName": "Pixel 7a"},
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
}
