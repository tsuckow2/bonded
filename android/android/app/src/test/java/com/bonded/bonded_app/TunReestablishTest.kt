package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TunReestablishTest {
    private val homeV4 = listOf(Ipv4Cidr.fromAddressString("192.168.1.50", 24))
    private val cafeV4 = listOf(Ipv4Cidr.fromAddressString("10.42.0.54", 24))

    private fun state(allow: Boolean, v4: List<Ipv4Cidr> = emptyList()) =
            LocalRouteState.of(allow, v4, emptyList())

    @Test
    fun subnetSet_normalizesHostBits() {
        val a = LocalSubnetSet.of(homeV4, emptyList())
        val b =
                LocalSubnetSet.of(
                        listOf(Ipv4Cidr.fromAddressString("192.168.1.99", 24)),
                        emptyList(),
                )
        assertEquals(a, b)
        assertEquals(setOf(Ipv4Cidr.fromAddressString("192.168.1.0", 24)), a.ipv4)
    }

    @Test
    fun modeOff_emptiesSubnetSet() {
        assertEquals(state(false), state(false, homeV4))
    }

    @Test
    fun noTunUp_neverReestablishes() {
        val decider = TunReestablishDecider()
        assertEquals(
                TunReestablishDecision.None,
                decider.observe(state(true, homeV4), nowMs = 0L),
        )
    }

    @Test
    fun sameSubnets_noReestablish() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        // Same LAN, different host address (DHCP renewal).
        val renewed = state(true, listOf(Ipv4Cidr.fromAddressString("192.168.1.77", 24)))
        assertEquals(TunReestablishDecision.None, decider.observe(renewed, nowMs = 60_000L))
    }

    @Test
    fun leavingLan_debouncesThenReestablishes() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        // Wi-Fi lost: cellular-only, no LAN subnets.
        val away = state(true)
        val first = decider.observe(away, nowMs = 1_000L)
        assertTrue(first is TunReestablishDecision.Schedule)
        assertEquals(
                TunReestablishDecision.Schedule(500L),
                decider.observe(away, nowMs = 2_500L),
        )
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 3_000L),
        )
    }

    @Test
    fun joiningLan_reestablishesWithNewExclusion() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true))
        val cafe = state(true, cafeV4)
        decider.observe(cafe, nowMs = 0L)
        assertEquals(
                TunReestablishDecision.Reestablish(cafe),
                decider.observe(cafe, nowMs = 2_000L),
        )
    }

    @Test
    fun churnWithinDebounce_restartsClock() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        decider.observe(state(true), nowMs = 0L)
        // A different LAN appears 1 s later (association churn):
        // the debounce restarts for the new target.
        val cafe = state(true, cafeV4)
        assertEquals(
                TunReestablishDecision.Schedule(2_000L),
                decider.observe(cafe, nowMs = 1_000L),
        )
        assertEquals(
                TunReestablishDecision.Reestablish(cafe),
                decider.observe(cafe, nowMs = 3_000L),
        )
    }

    @Test
    fun returningToEstablishedState_cancelsPending() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        decider.observe(state(true), nowMs = 0L)
        assertEquals(
                TunReestablishDecision.None,
                decider.observe(state(true, homeV4), nowMs = 1_000L),
        )
        // And a later departure starts a fresh debounce.
        assertEquals(
                TunReestablishDecision.Schedule(2_000L),
                decider.observe(state(true), nowMs = 5_000L),
        )
    }

    @Test
    fun toggleMode_isAStateChange() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(false, homeV4))
        val on = state(true, homeV4)
        decider.observe(on, nowMs = 0L)
        assertEquals(
                TunReestablishDecision.Reestablish(on),
                decider.observe(on, nowMs = 2_000L),
        )
        decider.onReestablishSucceeded(on)
        val off = state(false, homeV4)
        decider.observe(off, nowMs = 20_000L)
        assertEquals(
                TunReestablishDecision.Reestablish(off),
                decider.observe(off, nowMs = 22_000L),
        )
    }

    @Test
    fun rateLimit_spacesAttempts() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        val away = state(true)
        decider.observe(away, nowMs = 0L)
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 2_000L),
        )
        decider.onReestablishSucceeded(away)
        // Flap back 1 s later: debounce would allow 5 s, the
        // 10 s rate limit pushes the attempt to 12 s.
        val home = state(true, homeV4)
        decider.observe(home, nowMs = 3_000L)
        assertEquals(
                TunReestablishDecision.Schedule(7_000L),
                decider.observe(home, nowMs = 5_000L),
        )
        assertEquals(
                TunReestablishDecision.Reestablish(home),
                decider.observe(home, nowMs = 12_000L),
        )
    }

    @Test
    fun failure_retriesWithBackoffThenGivesUp() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        val away = state(true)
        decider.observe(away, nowMs = 0L)
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 2_000L),
        )
        assertEquals(
                TunReestablishDecision.Schedule(5_000L),
                decider.onReestablishFailed(nowMs = 2_000L),
        )
        // Not before the retry time (rate limit also applies).
        assertTrue(decider.observe(away, nowMs = 7_000L) is TunReestablishDecision.Schedule)
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 12_000L),
        )
        assertEquals(
                TunReestablishDecision.Schedule(15_000L),
                decider.onReestablishFailed(nowMs = 12_000L),
        )
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 27_000L),
        )
        assertEquals(
                TunReestablishDecision.Schedule(45_000L),
                decider.onReestablishFailed(nowMs = 27_000L),
        )
        assertEquals(
                TunReestablishDecision.Reestablish(away),
                decider.observe(away, nowMs = 72_000L),
        )
        // Budget spent: no more retries for this target state.
        assertEquals(
                TunReestablishDecision.None,
                decider.onReestablishFailed(nowMs = 72_000L),
        )
        assertEquals(TunReestablishDecision.None, decider.observe(away, nowMs = 600_000L))
        // A new target state gets a fresh budget.
        val cafe = state(true, cafeV4)
        assertTrue(decider.observe(cafe, nowMs = 600_000L) is TunReestablishDecision.Schedule)
    }

    @Test
    fun reset_clearsEstablished() {
        val decider = TunReestablishDecider()
        decider.onEstablished(state(true, homeV4))
        decider.reset()
        assertEquals(null, decider.establishedState())
        assertEquals(
                TunReestablishDecision.None,
                decider.observe(state(true), nowMs = 0L),
        )
    }
}
