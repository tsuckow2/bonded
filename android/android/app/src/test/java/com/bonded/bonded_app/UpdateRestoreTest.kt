package com.bonded.bonded_app

import org.junit.Assert.assertEquals
import org.junit.Test

/** Plan 4.130: desired-intent transitions and the MY_PACKAGE_REPLACED
 * receiver gating matrix (flag x consent, record selection). */
class UpdateRestoreTest {
    private val off = SessionDesired.State(desired = false, recordId = null)
    private val on = SessionDesired.State(desired = true, recordId = "record-a")

    // --- Flag transitions ---

    @Test
    fun userConnect_setsDesiredWithRecord() {
        val s =
                SessionDesired.transition(
                        off,
                        SessionDesired.Event.USER_CONNECT,
                        "record-a",
                )
        assertEquals(SessionDesired.State(true, "record-a"), s)
    }

    @Test
    fun userConnect_switchingRecord_updatesPersistedId() {
        val s =
                SessionDesired.transition(
                        on,
                        SessionDesired.Event.USER_CONNECT,
                        "record-b",
                )
        assertEquals(SessionDesired.State(true, "record-b"), s)
    }

    @Test
    fun userDisconnect_clearsDesiredAndRecord() {
        // Covers UI/tile/widget/broadcast disconnect and the battery
        // guard's VPN_STOP policy stop: an update must not resurrect
        // a session the user (or policy) turned off.
        val s = SessionDesired.transition(on, SessionDesired.Event.USER_DISCONNECT)
        assertEquals(off, s)
    }

    @Test
    fun internalRestart_keepsDesired() {
        // Watchdog (4.126) restart, error recovery, failed start:
        // intent unchanged in both directions.
        assertEquals(on, SessionDesired.transition(on, SessionDesired.Event.INTERNAL))
        assertEquals(off, SessionDesired.transition(off, SessionDesired.Event.INTERNAL))
    }

    @Test
    fun testHarness_neitherCreatesNorDestroysIntent() {
        assertEquals(
                off,
                SessionDesired.transition(
                        off,
                        SessionDesired.Event.TEST_HARNESS,
                        "record-a",
                ),
        )
        assertEquals(on, SessionDesired.transition(on, SessionDesired.Event.TEST_HARNESS))
    }

    // --- Receiver gating matrix ---

    private fun decide(
            desired: SessionDesired.State = on,
            persistedExists: Boolean = true,
            selectedId: String? = "record-a",
            consent: Boolean = true,
            running: Boolean = false,
    ) =
            decideRestore(
                    desired = desired,
                    persistedRecordExists = persistedExists,
                    selectedRecordId = selectedId,
                    hasConsent = consent,
                    isRunning = running,
            )

    @Test
    fun desiredAndConsent_startsPersistedRecord() {
        assertEquals(RestoreDecision.START_PERSISTED_RECORD, decide())
    }

    @Test
    fun notDesired_skipsEvenWithConsent() {
        assertEquals(RestoreDecision.SKIP_NOT_DESIRED, decide(desired = off))
    }

    @Test
    fun desiredWithoutConsent_skips() {
        // Consent revoked, or another VPN took over: prepare() is
        // non-null and the restore must not fight it.
        assertEquals(RestoreDecision.SKIP_NO_CONSENT, decide(consent = false))
    }

    @Test
    fun notDesiredWithoutConsent_skipsNotDesired() {
        assertEquals(
                RestoreDecision.SKIP_NOT_DESIRED,
                decide(desired = off, consent = false),
        )
    }

    @Test
    fun alreadyRunning_skips_noDoubleStart() {
        // onStartCommand is not idempotent; boot auto-connect and
        // update-restore must never stack a second start.
        assertEquals(RestoreDecision.SKIP_ALREADY_RUNNING, decide(running = true))
    }

    @Test
    fun persistedRecordGone_fallsBackToSelected() {
        assertEquals(
                RestoreDecision.START_SELECTED_RECORD,
                decide(persistedExists = false, selectedId = "record-b"),
        )
    }

    @Test
    fun desiredWithoutPersistedId_usesSelected() {
        assertEquals(
                RestoreDecision.START_SELECTED_RECORD,
                decide(
                        desired = SessionDesired.State(true, null),
                        persistedExists = false,
                ),
        )
    }

    @Test
    fun noRecordAtAll_skips() {
        assertEquals(
                RestoreDecision.SKIP_NO_RECORD,
                decide(persistedExists = false, selectedId = null),
        )
    }

    @Test
    fun persistedRecordWinsOverDifferentSelection() {
        // The session the user had beats the UI dropdown selection.
        assertEquals(
                RestoreDecision.START_PERSISTED_RECORD,
                decide(selectedId = "record-b"),
        )
    }
}
