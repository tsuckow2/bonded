package com.bonded.bonded_app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/**
 * Update-restart restore (plan 4.130): an app update kills the VPN
 * process; MY_PACKAGE_REPLACED is delivered to the new version (never
 * on first install, no permission needed, protected broadcast — only
 * the system can send it). If a session was desired before the update
 * (see [SessionDesired]) and VPN consent still holds, restart it.
 * No user toggle: restoring what the user already asked for is not a
 * new behavior to opt into. A force-stopped app receives no broadcast,
 * so a force-stop before the update also suppresses the restore.
 *
 * Starting the foreground service from here is legal: MY_PACKAGE_REPLACED
 * is on Android 12+'s background FGS-start exemption list, same bullet
 * as BOOT_COMPLETED (which BootReceiver already relies on), and the
 * service's specialUse type is not among the types Android 15 blocks
 * from boot-time starts. Any failure is logged and dropped, like boot;
 * auto-connect on app open covers the retry. The attempt and outcome
 * are INFO-logged, and a started restore carries a note into the
 * diagnostics ring via the service start intent.
 */
class PackageReplacedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        try {
            val desired = SessionDesired.state(context)
            val selected = AppSettingsStore.selectedRecord(context)
            val decision =
                    decideRestore(
                            desired = desired,
                            persistedRecordExists =
                                    desired.recordId != null &&
                                            PairedServerStore.findById(
                                                    context,
                                                    desired.recordId,
                                            ) != null,
                            selectedRecordId = selected?.id,
                            hasConsent = VpnStarter.hasConsent(context),
                            isRunning = BondedVpnService.isRunning(),
                    )
            val started =
                    when (decision) {
                        RestoreDecision.START_PERSISTED_RECORD ->
                                VpnStarter.startRecord(
                                        context,
                                        desired.recordId!!,
                                        restoreNote =
                                                "update-restore: session desired " +
                                                        "before update, restarting " +
                                                        "persisted record",
                                )
                        RestoreDecision.START_SELECTED_RECORD ->
                                VpnStarter.startRecord(
                                        context,
                                        selected!!.id,
                                        restoreNote =
                                                "update-restore: session desired " +
                                                        "before update, persisted record " +
                                                        "gone, restarting selected record",
                                )
                        else -> false
                    }
            android.util.Log.i(
                    "PackageReplacedReceiver",
                    "update-restore: decision=$decision start issued=$started",
            )
        } catch (e: Exception) {
            android.util.Log.w(
                    "PackageReplacedReceiver",
                    "update-restore failed, dropping: ${e.message}",
            )
        }
    }
}
