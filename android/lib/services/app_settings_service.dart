import 'dart:convert';

import 'package:flutter/services.dart';

import '../models/traffic_mode.dart';

/// App-level settings backed by the native AppSettingsStore (SharedPreferences),
/// shared with the Quick Settings tile, the home-screen widget, and the
/// boot receiver — so every surface agrees on the selected server and the
/// auto-connect preferences even when the Flutter engine isn't running.
class AppSettings {
  final bool autoConnectOnOpen;
  final bool autoConnectOnBoot;
  final String? selectedServerId;
  final bool allowLocalTraffic;
  final List<String> excludedAppPackages;
  final bool batterySaver;

  /// Show the PTR hostname as a second network-name line on Paths
  /// rows (4.107 item 2). Default OFF — the PTR is usually an ugly
  /// raw hostname, and the ASN org name already identifies the
  /// network. Display-only: the server keeps sending the PTR.
  final bool showPtrHostname;

  /// Captive-portal auto-accept (4.128 slice 1): automatically
  /// accept simple Wi-Fi sign-in pages on a wanted path. Blanket
  /// opt-in, default OFF. Pages asking for a password, room
  /// number, or payment are never submitted.
  final bool captivePortalAutoAccept;

  /// Captive-portal bail capture (4.128 slice 2): when a sign-in
  /// page can't be accepted automatically, include a redacted copy
  /// of the page in diagnostic logs to improve detection. Separate
  /// opt-in from auto-accept and from diagnostics upload, default
  /// OFF; capture also requires diagnostics upload enabled for the
  /// active record.
  final bool captivePortalCapture;

  /// Traffic-mode rule table (4.51): default mode + per-domain/IP
  /// overrides. Serialized as one JSON blob in the same
  /// SharedPreferences store as the other settings — no second store.
  final TrafficModeSettings trafficModeSettings;

  const AppSettings({
    this.autoConnectOnOpen = false,
    this.autoConnectOnBoot = false,
    this.selectedServerId,
    this.allowLocalTraffic = false,
    this.excludedAppPackages = const [],
    this.batterySaver = false,
    this.showPtrHostname = false,
    this.captivePortalAutoAccept = false,
    this.captivePortalCapture = false,
    this.trafficModeSettings = const TrafficModeSettings(),
  });

  AppSettings copyWith({
    bool? autoConnectOnOpen,
    bool? autoConnectOnBoot,
    String? selectedServerId,
    bool clearSelectedServerId = false,
    bool? allowLocalTraffic,
    List<String>? excludedAppPackages,
    bool? batterySaver,
    bool? showPtrHostname,
    bool? captivePortalAutoAccept,
    bool? captivePortalCapture,
    TrafficModeSettings? trafficModeSettings,
  }) {
    return AppSettings(
      autoConnectOnOpen: autoConnectOnOpen ?? this.autoConnectOnOpen,
      autoConnectOnBoot: autoConnectOnBoot ?? this.autoConnectOnBoot,
      selectedServerId: clearSelectedServerId
          ? null
          : (selectedServerId ?? this.selectedServerId),
      allowLocalTraffic: allowLocalTraffic ?? this.allowLocalTraffic,
      excludedAppPackages: excludedAppPackages ?? this.excludedAppPackages,
      batterySaver: batterySaver ?? this.batterySaver,
      showPtrHostname: showPtrHostname ?? this.showPtrHostname,
      captivePortalAutoAccept:
          captivePortalAutoAccept ?? this.captivePortalAutoAccept,
      captivePortalCapture: captivePortalCapture ?? this.captivePortalCapture,
      trafficModeSettings: trafficModeSettings ?? this.trafficModeSettings,
    );
  }
}

class AppSettingsService {
  static const MethodChannel _channel = MethodChannel('bonded/native');

  static Future<AppSettings> load() async {
    try {
      final map = await _channel.invokeMethod<Map<dynamic, dynamic>>(
        'getAppSettings',
      );
      return AppSettings(
        autoConnectOnOpen: map?['autoConnectOnOpen'] == true,
        autoConnectOnBoot: map?['autoConnectOnBoot'] == true,
        selectedServerId:
            (map?['selectedServerId'] as String?)?.isNotEmpty == true
            ? map!['selectedServerId'] as String
            : null,
        allowLocalTraffic: map?['allowLocalTraffic'] == true,
        excludedAppPackages:
            (map?['excludedAppPackages'] as List?)
                ?.map((e) => e.toString())
                .toList() ??
            const [],
        batterySaver: map?['batterySaver'] == true,
        showPtrHostname: map?['showPtrHostname'] == true,
        captivePortalAutoAccept: map?['captivePortalAutoAccept'] == true,
        captivePortalCapture: map?['captivePortalCapture'] == true,
        trafficModeSettings: _parseTrafficModeSettings(
          map?['trafficRulesJson'] as String?,
        ),
      );
    } catch (_) {
      return const AppSettings();
    }
  }

  static Future<void> update(AppSettings settings) async {
    try {
      await _channel.invokeMethod<void>('updateAppSettings', {
        'autoConnectOnOpen': settings.autoConnectOnOpen,
        'autoConnectOnBoot': settings.autoConnectOnBoot,
        'selectedServerId': settings.selectedServerId,
        'allowLocalTraffic': settings.allowLocalTraffic,
        'excludedAppPackages': settings.excludedAppPackages,
        'batterySaver': settings.batterySaver,
        'showPtrHostname': settings.showPtrHostname,
        'captivePortalAutoAccept': settings.captivePortalAutoAccept,
        'captivePortalCapture': settings.captivePortalCapture,
        'trafficRulesJson': jsonEncode(settings.trafficModeSettings.toJson()),
      });
    } catch (_) {
      // Settings are best-effort; the native surfaces fall back to the
      // preferred record when no selection is stored.
    }
  }

  /// A malformed stored rule table must never break settings load —
  /// fall back to the empty default table.
  static TrafficModeSettings _parseTrafficModeSettings(String? json) {
    if (json == null || json.isEmpty) {
      return const TrafficModeSettings();
    }
    try {
      final decoded = jsonDecode(json);
      if (decoded is Map<String, dynamic>) {
        return TrafficModeSettings.fromJson(decoded);
      }
      if (decoded is Map) {
        return TrafficModeSettings.fromJson(Map<String, dynamic>.from(decoded));
      }
    } catch (_) {
      // Fall through to the default table.
    }
    return const TrafficModeSettings();
  }
}
