import 'package:flutter/material.dart';
import 'package:package_info_plus/package_info_plus.dart';

import '../services/app_settings_service.dart';

/// One-line summary for the Settings row: default mode + rule count,
/// with the fallback called out when the default is not implemented yet.
String _trafficModeSummary(AppSettings settings) {
  final table = settings.trafficModeSettings;
  final mode = table.defaultMode.label;
  final rules = table.rules.isEmpty
      ? 'no rules'
      : table.rules.length == 1
      ? '1 rule'
      : '${table.rules.length} rules';
  final fallback = table.defaultMode.isImplemented
      ? ''
      : ' (falls back to Default)';
  return '$mode$fallback · $rules';
}

class SettingsScreen extends StatefulWidget {
  const SettingsScreen({super.key});

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  String _versionLabel = '';
  AppSettings _settings = const AppSettings();
  bool _settingsLoaded = false;

  @override
  void initState() {
    super.initState();
    _loadVersion();
    _loadSettings();
  }

  Future<void> _loadVersion() async {
    try {
      final info = await PackageInfo.fromPlatform();
      if (!mounted) return;
      setState(() {
        // Android's system UI only surfaces the version name; show the
        // build number (Play version code) here so testers can identify
        // exactly which build is installed.
        _versionLabel = '${info.version} (build ${info.buildNumber})';
      });
    } catch (_) {
      // Leave the label empty; dialogs fall back to the bare name.
    }
  }

  Future<void> _loadSettings() async {
    final settings = await AppSettingsService.load();
    if (!mounted) return;
    setState(() {
      _settings = settings;
      _settingsLoaded = true;
    });
  }

  Future<void> _save(AppSettings settings) async {
    setState(() => _settings = settings);
    await AppSettingsService.update(settings);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Settings')),
      body: ListView(
        children: [
          const ListTile(
            title: Text(
              'Auto-connect',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
          SwitchListTile(
            title: const Text('Connect when the app opens'),
            subtitle: const Text(
              'Start the selected server\'s VPN as soon as Bonded opens',
            ),
            value: _settings.autoConnectOnOpen,
            onChanged: _settingsLoaded
                ? (value) => _save(_settings.copyWith(autoConnectOnOpen: value))
                : null,
          ),
          SwitchListTile(
            title: const Text('Connect after boot'),
            subtitle: const Text(
              'Start the selected server\'s VPN after the phone restarts '
              '(once it has been unlocked). Android\'s Always-on VPN '
              'setting is the system-level alternative.',
            ),
            value: _settings.autoConnectOnBoot,
            onChanged: _settingsLoaded
                ? (value) => _save(_settings.copyWith(autoConnectOnBoot: value))
                : null,
          ),
          const Divider(),
          const ListTile(
            title: Text(
              'Traffic routing',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
          SwitchListTile(
            title: const Text('Allow local traffic'),
            subtitle: const Text(
              'Devices on your local network (printers, TVs, file shares) '
              'bypass the VPN, and the bypass follows you as networks '
              'change. DNS still goes through the tunnel, so local '
              'names may not resolve.',
            ),
            value: _settings.allowLocalTraffic,
            onChanged: _settingsLoaded
                ? (value) => _save(_settings.copyWith(allowLocalTraffic: value))
                : null,
          ),
          SwitchListTile(
            title: const Text('Battery saver'),
            subtitle: const Text(
              'While idle on Wi-Fi, park the cellular path (it carries no '
              'data until traffic resumes or Wi-Fi drops) and prefer the '
              'WireGuard transport. Failover still works, but resuming '
              'cellular takes a moment instead of being instant. '
              'Applies when you next connect.',
            ),
            value: _settings.batterySaver,
            onChanged: _settingsLoaded
                ? (value) => _save(_settings.copyWith(batterySaver: value))
                : null,
          ),
          ListTile(
            title: const Text('Excluded apps'),
            subtitle: Text(
              _settings.excludedAppPackages.isEmpty
                  ? 'No apps bypass the VPN'
                  : '${_settings.excludedAppPackages.length} app(s) bypass the VPN',
            ),
            trailing: const Icon(Icons.arrow_forward),
            onTap: _settingsLoaded
                ? () async {
                    await Navigator.of(context).pushNamed('/excluded-apps');
                    if (mounted) _loadSettings();
                  }
                : null,
          ),
          ListTile(
            title: const Text('Traffic modes & rules'),
            subtitle: Text(_trafficModeSummary(_settings)),
            trailing: const Icon(Icons.arrow_forward),
            onTap: _settingsLoaded
                ? () async {
                    await Navigator.of(context).pushNamed('/traffic-rules');
                    if (mounted) _loadSettings();
                  }
                : null,
          ),
          const Divider(),
          const ListTile(
            title: Text(
              'Wi-Fi sign-in pages',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
          SwitchListTile(
            title: const Text('Accept simple sign-in pages automatically'),
            subtitle: const Text(
              'When a Wi-Fi network shows a simple sign-in page, '
              'Bonded accepts it for you so the connection can be '
              'used. If the page shows a countdown first, Bonded '
              'waits for it (up to about 90 seconds). This accepts '
              'the network\'s terms on your '
              'behalf. Pages asking for a password, room number, '
              'or payment are never submitted — those still need '
              'you. Off unless you turn it on.',
            ),
            value: _settings.captivePortalAutoAccept,
            onChanged: _settingsLoaded
                ? (value) =>
                      _save(_settings.copyWith(captivePortalAutoAccept: value))
                : null,
          ),
          SwitchListTile(
            title: const Text(
              'Include redacted sign-in pages in diagnostic logs',
            ),
            subtitle: const Text(
              'When a sign-in page can\'t be accepted automatically, '
              'include a redacted copy of the page, its scripts, '
              'and its button handlers '
              'in diagnostic logs '
              'to improve detection. Passwords, form entries, and '
              'tokens are removed first. This only happens if '
              'diagnostic log uploads are also turned on for your '
              'server. Off unless you turn it on.',
            ),
            value: _settings.captivePortalCapture,
            onChanged: _settingsLoaded
                ? (value) =>
                      _save(_settings.copyWith(captivePortalCapture: value))
                : null,
          ),
          const Divider(),
          const ListTile(
            title: Text(
              'Display',
              style: TextStyle(fontWeight: FontWeight.w700),
            ),
          ),
          SwitchListTile(
            title: const Text('Show PTR hostname on Paths rows'),
            subtitle: const Text(
              'Also show the reverse-DNS hostname under each path\'s '
              'network name when one resolved. The PTR is usually a '
              'raw hostname, so this stays off unless you want it.',
            ),
            value: _settings.showPtrHostname,
            onChanged: _settingsLoaded
                ? (value) => _save(_settings.copyWith(showPtrHostname: value))
                : null,
          ),
          const Divider(),
          ListTile(
            title: const Text('About Bonded'),
            subtitle: Text(
              _versionLabel.isEmpty
                  ? 'App information and licenses'
                  : 'Version $_versionLabel',
            ),
            trailing: const Icon(Icons.arrow_forward),
            onTap: () {
              showAboutDialog(
                context: context,
                applicationName: 'Bonded VPN',
                applicationVersion: _versionLabel.isEmpty
                    ? null
                    : _versionLabel,
                children: [
                  const Text(
                    'Bonded is a secure VPN solution with multi-path support.',
                  ),
                ],
              );
            },
          ),
          const Divider(),
          ListTile(
            title: const Text('Debug Info'),
            subtitle: const Text('View technical details'),
            trailing: const Icon(Icons.arrow_forward),
            onTap: () => _showDebugInfo(context),
          ),
        ],
      ),
    );
  }

  void _showDebugInfo(BuildContext context) {
    showDialog(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Debug Information'),
        content: SingleChildScrollView(
          child: Text(
            'Bonded VPN Android Client\n'
            'Version: ${_versionLabel.isEmpty ? 'unknown' : _versionLabel}\n'
            'Platform: Flutter 3.x\n'
            'Rust FFI: Enabled\n'
            '\n'
            'Features:\n'
            '- QR code pairing\n'
            '- Multi-path VPN\n'
            '- WebSocket + TLS support\n',
          ),
        ),
        actions: [
          TextButton(
            onPressed: Navigator.of(context).pop,
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }
}
