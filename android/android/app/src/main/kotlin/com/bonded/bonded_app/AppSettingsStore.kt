package com.bonded.bonded_app

import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * App-level settings shared by the Flutter UI (via the MainActivity method
 * channel), the Quick Settings tile, the home-screen widget, and the boot
 * receiver. Stored in plain SharedPreferences so every surface reads the
 * same truth without the Flutter engine running.
 */
object AppSettingsStore {
    private const val PREFS = "bonded_app_settings"
    private const val KEY_AUTO_CONNECT_ON_OPEN = "auto_connect_on_open"
    private const val KEY_AUTO_CONNECT_ON_BOOT = "auto_connect_on_boot"
    private const val KEY_SELECTED_SERVER_ID = "selected_server_id"
    private const val KEY_ALLOW_LOCAL_TRAFFIC = "allow_local_traffic"
    private const val KEY_EXCLUDED_APP_PACKAGES = "excluded_app_packages"
    private const val KEY_BATTERY_SAVER = "battery_saver"
    private const val KEY_TRAFFIC_RULES_JSON = "traffic_rules_json"
    private const val KEY_SHOW_PTR_HOSTNAME = "show_ptr_hostname"
    private const val KEY_CAPTIVE_PORTAL_AUTO_ACCEPT = "captive_portal_auto_accept"
    private const val KEY_CAPTIVE_PORTAL_CAPTURE = "captive_portal_capture"

    private fun prefs(context: Context) =
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun autoConnectOnOpen(context: Context): Boolean =
            prefs(context).getBoolean(KEY_AUTO_CONNECT_ON_OPEN, false)

    fun autoConnectOnBoot(context: Context): Boolean =
            prefs(context).getBoolean(KEY_AUTO_CONNECT_ON_BOOT, false)

    fun selectedServerId(context: Context): String? =
            prefs(context).getString(KEY_SELECTED_SERVER_ID, null)?.takeIf { it.isNotBlank() }

    fun setAutoConnectOnOpen(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_AUTO_CONNECT_ON_OPEN, value).apply()
    }

    fun setAutoConnectOnBoot(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_AUTO_CONNECT_ON_BOOT, value).apply()
    }

    fun setSelectedServerId(context: Context, value: String?) {
        val editor = prefs(context).edit()
        if (value.isNullOrBlank()) {
            editor.remove(KEY_SELECTED_SERVER_ID)
        } else {
            editor.putString(KEY_SELECTED_SERVER_ID, value)
        }
        editor.apply()
    }

    /**
     * Battery saver: park the cellular path while a non-cellular path
     * is healthy and the session is idle, and prefer WireGuard first.
     * Default OFF. Applies on next connect.
     */
    fun batterySaver(context: Context): Boolean =
            prefs(context).getBoolean(KEY_BATTERY_SAVER, false)

    fun setBatterySaver(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_BATTERY_SAVER, value).apply()
    }

    /** Local traffic mode: LAN subnets bypass the VPN; the bypass
     * follows network changes live via TUN re-establish (4.135). */
    fun allowLocalTraffic(context: Context): Boolean =
            prefs(context).getBoolean(KEY_ALLOW_LOCAL_TRAFFIC, false)

    fun setAllowLocalTraffic(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_ALLOW_LOCAL_TRAFFIC, value).apply()
    }

    /** Packages whose traffic bypasses the VPN entirely. Never contains our own package. */
    fun excludedAppPackages(context: Context): Set<String> =
            prefs(context).getStringSet(KEY_EXCLUDED_APP_PACKAGES, emptySet()) ?: emptySet()

    fun setExcludedAppPackages(context: Context, value: Set<String>) {
        prefs(context)
                .edit()
                .putStringSet(KEY_EXCLUDED_APP_PACKAGES, value.toSet())
                .apply()
    }

    /**
     * Traffic-mode rule table (4.51) as one JSON blob:
     * `{"defaultMode": "default", "rules": [...]}`. Stored opaquely —
     * Kotlin never parses it; the Dart UI owns the shape and the Rust
     * engine owns matching. The default `"{}"` parses to the empty
     * default engine on the Rust side.
     */
    fun trafficRulesJson(context: Context): String =
            prefs(context).getString(KEY_TRAFFIC_RULES_JSON, "{}") ?: "{}"

    fun setTrafficRulesJson(context: Context, value: String) {
        prefs(context).edit().putString(KEY_TRAFFIC_RULES_JSON, value).apply()
    }

    /**
     * Show the PTR hostname as a second network-name line on Paths
     * rows (4.107 item 2). Default OFF: the PTR is usually an ugly
     * raw hostname, and the ASN org name already identifies the
     * network. Display-only — the server keeps sending the PTR.
     */
    fun showPtrHostname(context: Context): Boolean =
            prefs(context).getBoolean(KEY_SHOW_PTR_HOSTNAME, false)

    fun setShowPtrHostname(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_SHOW_PTR_HOSTNAME, value).apply()
    }

    /**
     * Captive-portal auto-accept (plan 4.128 slice 1): when ON,
     * simple Wi-Fi sign-in pages on a wanted path are accepted
     * automatically (one-click terms only; pages asking for a
     * password, room number, or payment are never submitted).
     * Blanket opt-in, default OFF.
     */
    fun captivePortalAutoAccept(context: Context): Boolean =
            prefs(context).getBoolean(KEY_CAPTIVE_PORTAL_AUTO_ACCEPT, false)

    fun setCaptivePortalAutoAccept(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_CAPTIVE_PORTAL_AUTO_ACCEPT, value).apply()
    }

    /**
     * Captive-portal bail capture (plan 4.128 slice 2): when ON, a
     * sign-in page that could not be accepted automatically is
     * included, redacted, in diagnostic logs to improve detection.
     * Separate opt-in from auto-accept and from diagnostics upload,
     * default OFF; capture additionally requires diagnostics upload
     * enabled for the active record.
     */
    fun captivePortalCapture(context: Context): Boolean =
            prefs(context).getBoolean(KEY_CAPTIVE_PORTAL_CAPTURE, false)

    fun setCaptivePortalCapture(context: Context, value: Boolean) {
        prefs(context).edit().putBoolean(KEY_CAPTIVE_PORTAL_CAPTURE, value).apply()
    }

    /** The record the main screen's dropdown has selected, falling back to
     * the store's preferred record when the selection is unset or stale. */
    fun selectedRecord(context: Context): PairedServerRecord? {
        val records = PairedServerStore.loadAll(context)
        val selectedId = selectedServerId(context)
        return records.firstOrNull { it.id == selectedId }
                ?: PairedServerStore.selectPreferredRecord(records)
    }
}

/**
 * Start/stop glue shared by the tile, the widget, and the boot receiver:
 * every surface toggles the same selected server the same way.
 */
object VpnStarter {
    private const val TAG = "VpnStarter"

    /** True when VPN consent has been granted and a background start is
     * allowed to proceed without UI. */
    fun hasConsent(context: Context): Boolean =
            try {
                VpnService.prepare(context) == null
            } catch (_: Exception) {
                false
            }

    fun openApp(context: Context) {
        val intent =
                Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(intent)
        } catch (e: Exception) {
            android.util.Log.w(TAG, "openApp failed: ${e.message}")
        }
    }

    /** Start the selected server's session. Returns false when there is
     * nothing paired or the start could not be issued. */
    fun startSelected(context: Context): Boolean {
        val record = AppSettingsStore.selectedRecord(context) ?: return false
        return startRecord(context, record.id)
    }

    /** Start a specific record's session in the background. Returns
     * false when the start could not be issued. [restoreNote] is
     * carried into the diagnostics ring by the service (4.130). */
    fun startRecord(
            context: Context,
            recordId: String,
            restoreNote: String? = null,
    ): Boolean {
        return try {
            BondedVpnService.start(
                    context,
                    recordId,
                    runInBackground = true,
                    restoreNote = restoreNote,
            )
            true
        } catch (e: Exception) {
            android.util.Log.w(TAG, "startRecord failed: ${e.message}")
            false
        }
    }

    /**
     * The one toggle behavior for tile and widget: stop when running;
     * when stopped, start the selected server if consent exists, else
     * bring up the app so the user can grant it / pick a server.
     */
    fun toggle(context: Context) {
        if (BondedVpnService.isRunning()) {
            BondedVpnService.stop(context)
            return
        }
        if (!hasConsent(context) || AppSettingsStore.selectedRecord(context) == null) {
            openApp(context)
            return
        }
        startSelected(context)
    }
}
