package com.bonded.bonded_app

import android.content.Context

/**
 * Update-restart restore (plan 4.130): if the VPN session was desired
 * before an app update, restart it after. Android kills the process on
 * update and delivers MY_PACKAGE_REPLACED to the new version; the only
 * thing that survives is what we persisted beforehand.
 *
 * The persisted state is desired intent, not "was running": set on every
 * user-initiated connect (app UI, QS tile, widget, VPN_START broadcast,
 * boot auto-connect), cleared on every user disconnect (same surfaces,
 * including the battery guard's VPN_STOP policy stop). Internal restarts
 * — the 4.126 blackhole watchdog, error recovery, network rebind — never
 * touch it, so a session that was erroring or mid-recovery at update
 * time still restores. A failed start (consent missing, establish()
 * null, native start failure) also leaves it set: the user asked for a
 * session and never withdrew the ask.
 *
 * The record id is persisted alongside the flag (cheap, and it is the
 * session the user actually had, which may differ from the UI-selected
 * record). At restore time a persisted id that no longer resolves falls
 * back to the selected/preferred record.
 */
object SessionDesired {
    private const val PREFS = "bonded_app_settings"
    private const val KEY_DESIRED = "session_desired"
    private const val KEY_DESIRED_RECORD_ID = "session_desired_record_id"

    /** One desired-intent transition. Pure so the semantics are unit
     * testable without SharedPreferences. */
    enum class Event {
        /** User-initiated connect (any surface). */
        USER_CONNECT,
        /** User-initiated disconnect, incl. battery-guard policy stop. */
        USER_DISCONNECT,
        /** Test-harness connect/disconnect: must not create or destroy
         * the user's intent. */
        TEST_HARNESS,
        /** Watchdog restart, error recovery, failed start: intent is
         * unchanged either way. */
        INTERNAL,
    }

    data class State(val desired: Boolean, val recordId: String?)

    fun transition(state: State, event: Event, recordId: String? = null): State =
            when (event) {
                Event.USER_CONNECT -> State(true, recordId ?: state.recordId)
                Event.USER_DISCONNECT -> State(false, null)
                Event.TEST_HARNESS, Event.INTERNAL -> state
            }

    private fun prefs(context: Context) =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun state(context: Context): State {
        val p = prefs(context)
        val desired = p.getBoolean(KEY_DESIRED, false)
        val recordId =
                p.getString(KEY_DESIRED_RECORD_ID, null)?.takeIf { it.isNotBlank() }
        return State(desired, if (desired) recordId else null)
    }

    private fun save(context: Context, state: State) {
        // commit(), not apply(): the whole point is surviving a process
        // kill (the update), and apply()'s async disk write can lose
        // that race if the update lands right after connect/disconnect.
        val editor = prefs(context).edit().putBoolean(KEY_DESIRED, state.desired)
        if (state.recordId.isNullOrBlank()) {
            editor.remove(KEY_DESIRED_RECORD_ID)
        } else {
            editor.putString(KEY_DESIRED_RECORD_ID, state.recordId)
        }
        editor.commit()
    }

    fun markDesired(context: Context, recordId: String) {
        save(context, transition(state(context), Event.USER_CONNECT, recordId))
    }

    fun clearDesired(context: Context) {
        save(context, transition(state(context), Event.USER_DISCONNECT))
    }
}

/** What the MY_PACKAGE_REPLACED receiver should do. Pure gating matrix:
 * desired flag x consent, plus already-running and record resolution. */
enum class RestoreDecision {
    START_PERSISTED_RECORD,
    START_SELECTED_RECORD,
    SKIP_NOT_DESIRED,
    SKIP_NO_CONSENT,
    SKIP_ALREADY_RUNNING,
    SKIP_NO_RECORD,
}

fun decideRestore(
        desired: SessionDesired.State,
        persistedRecordExists: Boolean,
        selectedRecordId: String?,
        hasConsent: Boolean,
        isRunning: Boolean,
): RestoreDecision {
    if (!desired.desired) return RestoreDecision.SKIP_NOT_DESIRED
    if (isRunning) return RestoreDecision.SKIP_ALREADY_RUNNING
    if (!hasConsent) return RestoreDecision.SKIP_NO_CONSENT
    if (desired.recordId != null && persistedRecordExists) {
        return RestoreDecision.START_PERSISTED_RECORD
    }
    if (selectedRecordId != null) return RestoreDecision.START_SELECTED_RECORD
    return RestoreDecision.SKIP_NO_RECORD
}
