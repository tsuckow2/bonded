package com.bonded.bonded_app

/**
 * Local-traffic route state (plan 4.135): whether "allow local
 * traffic" is on, plus the attached LAN subnet set the TUN routes
 * currently exclude. Pure Kotlin, unit-testable on the JVM.
 *
 * The subnet set is normalized to network addresses: the same LAN
 * seen from a different host address (DHCP renewal, IPv6 privacy
 * address rotation) is the same subnet and must not trigger a TUN
 * re-establish. When the mode is off the set is emptied — routes
 * are 0.0.0.0/0 + ::/0 and subnet churn changes nothing.
 */
data class LocalSubnetSet(
        val ipv4: Set<Ipv4Cidr> = emptySet(),
        val ipv6: Set<Ipv6Cidr> = emptySet(),
) {
    companion object {
        fun of(ipv4: List<Ipv4Cidr>, ipv6: List<Ipv6Cidr>): LocalSubnetSet =
                LocalSubnetSet(
                        ipv4.map { Ipv4Cidr(it.network, it.prefix) }.toSet(),
                        ipv6.map { Ipv6Cidr(it.network, it.prefix) }.toSet(),
                )
    }
}

data class LocalRouteState(
        val allowLocalTraffic: Boolean,
        val subnets: LocalSubnetSet,
) {
    companion object {
        fun of(
                allowLocalTraffic: Boolean,
                ipv4: List<Ipv4Cidr>,
                ipv6: List<Ipv6Cidr>,
        ): LocalRouteState =
                LocalRouteState(
                        allowLocalTraffic,
                        if (allowLocalTraffic) LocalSubnetSet.of(ipv4, ipv6)
                        else LocalSubnetSet(),
                )
    }
}

sealed interface TunReestablishDecision {
    /** Routes already match reality (or no TUN is up). */
    data object None : TunReestablishDecision

    /** Re-check after [delayMs] (debounce / rate limit / retry). */
    data class Schedule(val delayMs: Long) : TunReestablishDecision

    /** Re-establish the TUN now with routes for [state]. */
    data class Reestablish(val state: LocalRouteState) : TunReestablishDecision
}

/**
 * Decides when a local-subnet change warrants re-establishing the
 * TUN (plan 4.135). Android VpnService routes are fixed at
 * establish() time, so the complement-route exclusion computed
 * then goes stale when the device roams: leaving home Wi-Fi kept
 * 192.168.1.0/24 bypassing the tunnel over cellular (unroutable),
 * and joining a new LAN never excluded its subnet.
 *
 * Policy:
 * - Compare subnet SETS, not network identity: the same subnets
 *   via a different network need no re-establish.
 * - Debounce [debounceMs]: association/link-properties churn
 *   during a join settles before we swap interfaces. A roam's
 *   stale exclusion lasts the debounce, not forever.
 * - Rate-limit attempts to one per [minIntervalMs] so flapping
 *   Wi-Fi cannot thrash the interface.
 * - A failed establish() (null/throw — consent revoked, system
 *   refusal) leaves the old TUN untouched per Android semantics;
 *   retry on [retryDelaysMs] backoff, then give up until the
 *   observed state changes again. Never loop forever, and never
 *   leave the user with no VPN because a route refresh failed.
 *
 * All times are caller-supplied monotonic milliseconds.
 */
class TunReestablishDecider(
        private val debounceMs: Long = DEFAULT_DEBOUNCE_MS,
        private val minIntervalMs: Long = DEFAULT_MIN_INTERVAL_MS,
        private val retryDelaysMs: List<Long> = DEFAULT_RETRY_DELAYS_MS,
) {
    private var established: LocalRouteState? = null
    private var pending: LocalRouteState? = null
    private var pendingSinceMs: Long = 0L
    private var lastAttemptMs: Long? = null
    private var failureCount: Int = 0
    private var nextRetryAtMs: Long = 0L
    private var retryExhaustedFor: LocalRouteState? = null

    /** The state the live TUN was established with, if any. */
    @Synchronized
    fun establishedState(): LocalRouteState? = established

    @Synchronized
    fun onEstablished(state: LocalRouteState) {
        established = state
        pending = null
        failureCount = 0
        nextRetryAtMs = 0L
        retryExhaustedFor = null
    }

    @Synchronized
    fun reset() {
        established = null
        pending = null
        lastAttemptMs = null
        failureCount = 0
        nextRetryAtMs = 0L
        retryExhaustedFor = null
    }

    @Synchronized
    fun observe(current: LocalRouteState, nowMs: Long): TunReestablishDecision {
        val live = established ?: return TunReestablishDecision.None
        if (current == live) {
            pending = null
            failureCount = 0
            nextRetryAtMs = 0L
            retryExhaustedFor = null
            return TunReestablishDecision.None
        }
        if (pending != current) {
            // A new target state: restart the debounce and the
            // failure budget (the rate limit below still applies).
            pending = current
            pendingSinceMs = nowMs
            failureCount = 0
            nextRetryAtMs = 0L
            retryExhaustedFor = null
        }
        if (retryExhaustedFor == current) {
            return TunReestablishDecision.None
        }
        var earliestMs = pendingSinceMs + debounceMs
        lastAttemptMs?.let { earliestMs = maxOf(earliestMs, it + minIntervalMs) }
        earliestMs = maxOf(earliestMs, nextRetryAtMs)
        if (nowMs < earliestMs) {
            return TunReestablishDecision.Schedule(earliestMs - nowMs)
        }
        lastAttemptMs = nowMs
        return TunReestablishDecision.Reestablish(current)
    }

    @Synchronized
    fun onReestablishSucceeded(state: LocalRouteState) {
        onEstablished(state)
    }

    /** Record a failed attempt; returns the retry schedule, or
     * [TunReestablishDecision.None] when the budget is spent. */
    @Synchronized
    fun onReestablishFailed(nowMs: Long): TunReestablishDecision {
        failureCount++
        val target = pending
        if (failureCount > retryDelaysMs.size) {
            retryExhaustedFor = target
            return TunReestablishDecision.None
        }
        val delayMs = retryDelaysMs[failureCount - 1]
        nextRetryAtMs = nowMs + delayMs
        return TunReestablishDecision.Schedule(delayMs)
    }

    companion object {
        // 2 s: long enough for join-time link-properties churn to
        // settle, short enough that a roam's stale exclusion is a
        // hiccup rather than an outage.
        const val DEFAULT_DEBOUNCE_MS = 2_000L

        // At most one interface swap per 10 s under flapping.
        const val DEFAULT_MIN_INTERVAL_MS = 10_000L

        val DEFAULT_RETRY_DELAYS_MS = listOf(5_000L, 15_000L, 45_000L)
    }
}
