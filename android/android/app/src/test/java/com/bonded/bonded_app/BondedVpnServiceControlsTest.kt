package com.bonded.bonded_app

import org.junit.Assert.assertFalse
import org.junit.Test

/**
 * Session-control companions (4.117 slice 6): the Kotlin wrappers
 * over the JNI surface are thin fronts for the shared client entry
 * point (one `SessionHandle` + one `PathControl` in
 * `bonded-client`) — they carry no session logic of their own, so
 * the only behavior ownable in a local unit test is the
 * fail-closed no-service contract: with no `BondedVpnService`
 * instance running every control reports false and `isRunning()`
 * is false, before any Android API or JNI call is reached. The
 * live path (instance present → JNI → same runtime effect as the
 * C-ABI) is covered by the Rust-side C-ABI control test
 * (`c_abi_path_controls_drive_the_same_runtime_effects`), which
 * drives the identical `PathControl` messages through the other
 * surface. `getSessionSnapshot` is deliberately NOT tested here:
 * it reads `SystemClock.elapsedRealtime()`, which throws "Stub!"
 * on a plain JVM.
 */
class BondedVpnServiceControlsTest {
    @Test
    fun controlsReportFalseWithNoServiceInstance() {
        assertFalse(BondedVpnService.isRunning())
        assertFalse(BondedVpnService.isBackgroundRunning())
        assertFalse(BondedVpnService.pausePath(0, true))
        assertFalse(BondedVpnService.pausePath(0, false))
        assertFalse(BondedVpnService.resetPath(0))
        assertFalse(BondedVpnService.updatePaths(listOf("127.0.0.2")))
        assertFalse(BondedVpnService.updatePaths(emptyList()))
        assertFalse(BondedVpnService.testDnsRefresh("192.0.2.1:8443"))
        assertFalse(BondedVpnService.testDnsRefresh(null))
    }
}
