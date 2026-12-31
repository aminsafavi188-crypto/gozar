part of 'main.dart';

// ---------------------------------------------------------------------------
// Lantern engine page — Owner engine (radiance TUN): saved profiles, live
// status, server list, settings, throughput/usage stats, account, logs.
// ---------------------------------------------------------------------------

String _lanternFlag(String cc) {
  final code = cc.trim().toUpperCase();
  if (code.length != 2) return '🌐';
  final a = code.codeUnitAt(0);
  final b = code.codeUnitAt(1);
  if (a < 65 || a > 90 || b < 65 || b > 90) return '🌐';
  return String.fromCharCodes([0x1F1E6 + (a - 65), 0x1F1E6 + (b - 65)]);
}

String _lanternRate(num v) {
  final n = v.toInt();
  if (n < 1024) return '$n B/s';
  if (n < 1024 * 1024) return '${(n / 1024).toStringAsFixed(1)} KB/s';
  return '${(n / (1024 * 1024)).toStringAsFixed(2)} MB/s';
}

String _lanternServerName(Map<String, dynamic> s) {
  final city = (s['city'] as String? ?? '').trim();
  final country = (s['country'] as String? ?? '').trim();
  if (city.isNotEmpty && country.isNotEmpty) return '$city · $country';
  if (country.isNotEmpty) return country;
  if (city.isNotEmpty) return city;
  final tag = s['tag'] as String? ?? '';
  return tag.length > 28 ? '${tag.substring(0, 28)}…' : tag;
}

String _lanternStatusLabel(String status) => switch (status) {
  'connected' => tr('متصل', 'Connected'),
  'connecting' => tr('در حال اتصال', 'Connecting'),
  'restarting' => tr('در حال اتصال مجدد', 'Restarting'),
  'disconnecting' => tr('در حال قطع', 'Disconnecting'),
  'error' => tr('خطا', 'Error'),
  _ => tr('قطع', 'Disconnected'),
};

class _LanternPage extends StatefulWidget {
  const _LanternPage({
    required this.core,
    this.onConnected,
    this.onDisconnected,
  });

  final VpnCoreService core;
  final VoidCallback? onConnected;
  final VoidCallback? onDisconnected;

  @override
  State<_LanternPage> createState() => _LanternPageState();
}

class _LanternPageState extends State<_LanternPage> {
  List<LanternProfileInfo> _profiles = const [];
  Map<String, dynamic> _info = const {};
  List<Map<String, dynamic>> _servers = const [];
  Map<String, dynamic> _settings = const {};
  Map<String, dynamic> _stats = const {};
  String _logs = '';

  bool _loading = true;
  bool _serversLoading = true;
  bool _settingsLoading = true;
  bool _busy = false;
  int _seq = 0;
  bool _settingBusy = false;
  bool _testingServers = false;
  bool _polling = false;
  bool _wasConnected = false;
  String? _error;
  String _query = '';
  String _serverQuery = '';
  int _lanternTab = 0; // mobile tabs: profiles / servers / settings / logs
  Timer? _timer;

  String get _status => _info['status'] as String? ?? 'disconnected';
  bool get _connected => _status == 'connected';
  bool get _starting => _status == 'connecting' || _status == 'restarting';
  String get _activeProfileId => _info['active_profile'] as String? ?? '';
  String get _selectedTag {
    final sel = _info['selected'];
    if (sel is Map) return (sel['tag'] as String? ?? '');
    return '';
  }

  Map<String, dynamic>? get _selectedServer {
    final sel = _info['selected'];
    return sel is Map ? Map<String, dynamic>.from(sel) : null;
  }

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _poll());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  String _cleanError(Object e) {
    final s = e.toString();
    return s.startsWith('Bad state: ') ? s.substring(11) : s;
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _serversLoading = true;
      _settingsLoading = true;
      _error = null;
    });
    try {
      final profiles = await widget.core.listLanternProfiles();
      if (!mounted) return;
      setState(() {
        _profiles = profiles;
        _loading = false;
      });
      final info = await widget.core.lanternInfo();
      if (!mounted) return;
      setState(() => _info = info);
      // Booting lanternd on first open may take a few seconds.
      try {
        final servers = await widget.core.lanternServers();
        if (!mounted) return;
        setState(() {
          _servers = servers;
          _serversLoading = false;
        });
        final settings = await widget.core.lanternSettings();
        if (!mounted) return;
        setState(() {
          _settings = settings;
          _settingsLoading = false;
        });
        final logs = await widget.core.lanternLogs();
        if (!mounted) return;
        setState(() => _logs = logs);
      } catch (e) {
        if (!mounted) return;
        setState(() {
          _error = _cleanError(e);
          _serversLoading = false;
          _settingsLoading = false;
        });
      }
      final info2 = await widget.core.lanternInfo();
      if (mounted) setState(() => _info = info2);
      await _pollStats();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = _cleanError(e);
        _loading = false;
        _serversLoading = false;
        _settingsLoading = false;
      });
    }
  }

  Future<void> _refreshAll() async {
    if (_loading || _busy) return;
    setState(() {
      _serversLoading = true;
      _settingsLoading = true;
      _error = null;
    });
    try {
      final profiles = await widget.core.listLanternProfiles();
      final info = await widget.core.lanternInfo();
      final servers = await widget.core.lanternServers();
      final settings = await widget.core.lanternSettings();
      final logs = await widget.core.lanternLogs();
      if (!mounted) return;
      setState(() {
        _profiles = profiles;
        _info = info;
        _servers = servers;
        _settings = settings;
        _logs = logs;
        _serversLoading = false;
        _settingsLoading = false;
        _error = null;
      });
      await _pollStats();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = _cleanError(e);
        _serversLoading = false;
        _settingsLoading = false;
      });
    }
  }

  Future<void> _refreshLive() async {
    final info = await widget.core.lanternInfo();
    if (!mounted) return;
    setState(() => _info = info);
    await _pollStats();
    final logs = await widget.core.lanternLogs();
    if (!mounted) return;
    setState(() => _logs = logs);
  }

  Future<void> _poll() async {
    if (!mounted || _polling || _loading || _busy) return;
    // Skip IPC polling when Lantern is idle/stopped.
    if (!_connected && !_starting) return;
    _polling = true;
    try {
      final info = await widget.core.lanternInfo();
      if (!mounted) return;
      final changed = '$info' != '$_info';
      if (changed) {
        setState(() => _info = info);
      }
      final connected = info['status'] == 'connected';
      if (_wasConnected && !connected) {
        widget.onDisconnected?.call();
      }
      _wasConnected = connected;
      if (connected) {
        await _pollStats();
      }
    } catch (_) {
      // Polling is best effort.
    } finally {
      _polling = false;
    }
  }

  Future<void> _pollStats() async {
    try {
      final stats = await widget.core.lanternStats();
      if (!mounted) return;
      if ('$stats' != '$_stats') setState(() => _stats = stats);
    } catch (_) {}
  }

  void _showSnack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(text),
        behavior: SnackBarBehavior.floating,
        backgroundColor: _panel2,
      ),
    );
  }

  Future<void> _showErrorDialog(String title, String body) async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text(title),
        content: SingleChildScrollView(child: Text(body)),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(tr('باشه', 'OK')),
          ),
        ],
      ),
    );
  }

  LanternProfileInfo? _profileById(String id) {
    for (final p in _profiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  String _profileServerLabel(String tag) {
    if (tag.trim().isEmpty) return tr('هوشمند (خودکار)', 'Smart (auto)');
    for (final s in _servers) {
      if (s['tag'] == tag) {
        return '${_lanternFlag(s['country_code'] as String? ?? '')} ${_lanternServerName(s)}';
      }
    }
    return tag.length > 24 ? '${tag.substring(0, 24)}…' : tag;
  }

  Future<void> _cancelConnect() async {
    _seq++;
    setState(() => _busy = false);
    try {
      await widget.core.disconnect();
    } catch (_) {}
    if (!mounted) return;
    _wasConnected = false;
    widget.onDisconnected?.call();
    _showSnack(tr('اتصال لغو شد', 'Connection cancelled'));
    await _refreshLive();
  }

  Future<void> _runConnect(Future<ConnectResult> Function() action) async {
    if (_busy) return;
    final seq = ++_seq;
    setState(() {
      _busy = true;
      _error = null;
    });
    ConnectResult res;
    try {
      res = await action();
    } catch (e) {
      res = ConnectResult(ok: false, error: _cleanError(e));
    }
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (res.ok) {
      widget.onConnected?.call();
      _wasConnected = true;
      _showSnack(tr('اتصال لنترن برقرار شد', 'Lantern connected'));
    } else if ((res.error ?? '').contains('cancelled')) {
      _showSnack(tr('اتصال لغو شد', 'Connection cancelled'));
    } else {
      await _showErrorDialog(
        tr('اتصال ناموفق بود', 'Connection failed'),
        res.error ?? 'unknown error',
      );
    }
    await _refreshLive();
  }

  Future<void> _connectProfile(LanternProfileInfo p) =>
      _runConnect(() => widget.core.connectLantern(p.id));

  Future<void> _connectTag(String tag) {
    final base =
        _profileById(_activeProfileId) ??
        (_profiles.isEmpty ? null : _profiles.first);
    return _runConnect(
      () => widget.core.connectLanternTag(
        tag,
        environment: base?.str('environment') ?? 'prod',
        logLevel: base?.str('log_level') ?? 'info',
      ),
    );
  }

  Future<void> _disconnectLantern() async {
    if (_busy) return;
    setState(() => _busy = true);
    try {
      await widget.core.disconnect();
    } catch (_) {}
    if (!mounted) return;
    setState(() {
      _busy = false;
      _wasConnected = false;
    });
    widget.onDisconnected?.call();
    _showSnack(tr('اتصال قطع شد', 'Disconnected'));
    await _refreshLive();
  }

  Future<void> _restartLantern() async {
    if (_busy) return;
    final seq = ++_seq;
    setState(() => _busy = true);
    ConnectResult res;
    try {
      res = await widget.core.lanternRestart();
    } catch (e) {
      res = ConnectResult(ok: false, error: _cleanError(e));
    }
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (res.ok) {
      _showSnack(tr('اتصال مجدد انجام شد', 'Reconnected'));
    } else if ((res.error ?? '').contains('cancelled')) {
      _showSnack(tr('اتصال لغو شد', 'Connection cancelled'));
    } else {
      await _showErrorDialog(
        tr('اتصال مجدد ناموفق بود', 'Restart failed'),
        res.error ?? '',
      );
    }
    await _refreshLive();
  }

  Future<void> _selectServer(String tag) async {
    if (_busy) return;
    if (!_connected) {
      await _connectTag(tag);
      return;
    }
    final seq = ++_seq;
    setState(() => _busy = true);
    String? err;
    try {
      await widget.core.lanternSelectServer(tag);
    } catch (e) {
      err = _cleanError(e);
    }
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (err != null) {
      await _showErrorDialog(
        tr('تغییر سرور ناموفق بود', 'Server switch failed'),
        err,
      );
    } else {
      _showSnack(tr('سرور عوض شد', 'Server switched'));
    }
    final info = await widget.core.lanternInfo();
    if (!mounted) return;
    setState(() => _info = info);
  }

  Future<void> _patchSetting(String key, dynamic value) async {
    if (_settingBusy) return;
    setState(() => _settingBusy = true);
    try {
      final settings = await widget.core.lanternPatchSettings({key: value});
      if (!mounted) return;
      setState(() => _settings = settings);
    } catch (e) {
      if (mounted) {
        _showSnack(
          '${tr('تغییر تنظیم ناموفق بود', 'Setting failed')}: ${_cleanError(e)}',
        );
      }
    } finally {
      if (mounted) setState(() => _settingBusy = false);
    }
  }

  Future<void> _editProfile(LanternProfileInfo? existing) async {
    final saved = await showDialog<LanternProfileInfo>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _LanternFormDialog(
        core: widget.core,
        existing: existing,
        servers: _servers,
      ),
    );
    if (saved == null || !mounted) return;
    final profiles = await widget.core.listLanternProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  Future<void> _deleteProfile(LanternProfileInfo p) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text(tr('حذف پروفایل', 'Delete profile')),
        content: Text(tr('«${p.name}» حذف شود؟', 'Delete “${p.name}”?')),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: Text(tr('انصراف', 'Cancel')),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: _red),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: Text(tr('حذف', 'Delete')),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    await widget.core.deleteLanternProfile(p.id);
    final profiles = await widget.core.listLanternProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  Future<void> _refreshLogs() async {
    final logs = await widget.core.lanternLogs();
    if (!mounted) return;
    setState(() => _logs = logs);
    _showSnack(tr('لاگ به‌روز شد', 'Log refreshed'));
  }

  Future<void> _testServers() async {
    if (_testingServers || _busy) return;
    if (_connected || _starting) {
      _showSnack(
        tr(
          'برای تست آفلاین سرورها اول اتصال را قطع کن',
          'Disconnect first to run the offline server test',
        ),
      );
      return;
    }
    setState(() => _testingServers = true);
    try {
      final servers = await widget.core.lanternTestServers();
      if (!mounted) return;
      setState(() => _servers = servers);
      final okCount = servers.where((s) => s['latency_ms'] != null).length;
      _showSnack(
        tr(
          'تست سرورها انجام شد · $okCount سرور جواب داد',
          'Server test done · $okCount responded',
        ),
      );
    } catch (e) {
      if (mounted) {
        _showSnack(
          '${tr('تست سرورها ناموفق بود', 'Server test failed')}: ${_cleanError(e)}',
        );
      }
    } finally {
      if (mounted) setState(() => _testingServers = false);
    }
  }

  // ---- UI ------------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final compact = width < 600;
    final wide = width >= 900;
    final blue = _engineColor('lantern');
    final logs = _logsSection();
    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 16 : 24, 8, compact ? 16 : 24, 32),
      children: [
        _EngineHeroBanner(
          kind: 'lantern',
          title: 'Lantern · radiance',
          subtitle: tr(
            'تونل کامل با انتخاب سرور هوشمند، مسیریابی، مسدودسازی تبلیغات و آمار مصرف.',
            'Full tunnel with smart server selection, routing, ad blocking and usage stats.',
          ),
          statusState: _connected
              ? 'connected'
              : (_starting ? 'starting' : 'stopped'),
          available: true,
          actions: [
            if (_busy) ...[
              const SizedBox(
                width: 16,
                height: 16,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
              TextButton(
                onPressed: _cancelConnect,
                child: Text(tr('لغو اتصال', 'Cancel connect')),
              ),
            ],
            IconButton(
              icon: const Icon(Icons.refresh_rounded, size: 18),
              tooltip: tr('به‌روزرسانی', 'Refresh'),
              onPressed: (_busy || _loading) ? null : _refreshAll,
              style: IconButton.styleFrom(
                backgroundColor: _panel2.withValues(alpha: 0.5),
                foregroundColor: _textDim,
                minimumSize: const Size(36, 36),
                maximumSize: const Size(36, 36),
                padding: EdgeInsets.zero,
              ),
            ),
          ],
        ),
        if (_error != null) ...[
          const SizedBox(height: 10),
          _errorBanner(_error!),
        ],
        const SizedBox(height: 12),
        _statusCard(),
        const SizedBox(height: 12),
        if (wide) ...[
          _profilesSection(),
          const SizedBox(height: 16),
          _serversSection(),
          const SizedBox(height: 16),
          LayoutBuilder(
            builder: (context, c) {
              if (c.maxWidth < 920) {
                return Column(
                  children: [
                    _settingsSection(),
                    const SizedBox(height: 16),
                    _statsSection(),
                    const SizedBox(height: 16),
                    _accountSection(),
                  ],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(flex: 6, child: _settingsSection()),
                  const SizedBox(width: 16),
                  Expanded(
                    flex: 5,
                    child: Column(
                      children: [
                        _statsSection(),
                        const SizedBox(height: 16),
                        _accountSection(),
                      ],
                    ),
                  ),
                ],
              );
            },
          ),
          const SizedBox(height: 16),
          logs,
        ] else ...[
          _EngineTabs(
            tabs: [
              (
                label: tr('پروفایل‌ها', 'Profiles'),
                icon: Icons.vpn_key_outlined,
              ),
              (label: tr('سرورها', 'Servers'), icon: Icons.dns_outlined),
              (label: tr('تنظیمات', 'Settings'), icon: Icons.tune_rounded),
              (label: tr('لاگ‌ها', 'Logs'), icon: Icons.terminal_rounded),
            ],
            selected: _lanternTab,
            onChanged: (i) => setState(() => _lanternTab = i),
            color: blue,
          ),
          const SizedBox(height: 14),
          switch (_lanternTab) {
            0 => _profilesSection(),
            1 => _serversSection(),
            2 => Column(
              children: [
                _settingsSection(),
                const SizedBox(height: 16),
                _statsSection(),
                const SizedBox(height: 16),
                _accountSection(),
              ],
            ),
            _ => logs,
          },
        ],
      ],
    );
  }

  Widget _errorBanner(String text) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _red.withValues(alpha: 0.1),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: _red.withValues(alpha: 0.38)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.error_outline_rounded, color: _red, size: 19),
          const SizedBox(width: 10),
          Expanded(
            child: SelectableText(
              text,
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _red,
                fontSize: 11.5,
                height: 1.5,
              ),
            ),
          ),
          TextButton(
            onPressed: _refreshAll,
            child: Text(tr('تلاش مجدد', 'Retry')),
          ),
        ],
      ),
    );
  }

  Widget _statusCard() {
    final blue = _engineColor('lantern');
    final tint = _connected ? _green : (_starting ? _amber : blue);
    final sel = _selectedServer;
    final active = _profileById(_activeProfileId);
    final subtitle = _connected
        ? (sel != null
              ? '${_lanternFlag(sel['country_code'] as String? ?? '')} ${_lanternServerName(sel)} · ${(sel['type'] as String? ?? '').toUpperCase()}'
              : tr('سرور: انتخاب هوشمند', 'Server: smart selection'))
        : tr(
            'برای اتصال یک پروفایل یا سرور را انتخاب کن.',
            'Connect a profile or pick a server.',
          );
    return _EngineStatusCard(
      tint: tint,
      icon: _connected ? Icons.shield_rounded : Icons.shield_outlined,
      connected: _connected,
      busy: _starting,
      title: _lanternStatusLabel(_status),
      subtitle: subtitle,
      badges: [
        if (active != null)
          _PillTag(
            '${tr('پروفایل فعال', 'Active profile')}: ${active.name}',
            color: blue,
          ),
      ],
      actions: [
        if (_connected) ...[
          OutlinedButton.icon(
            onPressed: _busy ? null : _restartLantern,
            style: _engineOutlineButtonStyle(
              Colors.white.withValues(alpha: 0.82),
              foreground: Colors.white.withValues(alpha: 0.9),
              height: 36,
            ),
            icon: const Icon(Icons.refresh_rounded, size: 16),
            label: Text(tr('اتصال مجدد', 'Restart')),
          ),
          OutlinedButton.icon(
            onPressed: _busy ? null : _disconnectLantern,
            style: _engineOutlineButtonStyle(
              _red,
              foreground: _red,
              height: 36,
            ),
            icon: const Icon(Icons.link_off_rounded, size: 16),
            label: Text(tr('قطع اتصال', 'Disconnect')),
          ),
        ] else if (_profiles.isNotEmpty)
          FilledButton.icon(
            onPressed: _busy ? null : () => _connectProfile(_profiles.first),
            style: _enginePrimaryButtonStyle(blue, height: 36),
            icon: const Icon(Icons.power_settings_new_rounded, size: 17),
            label: Text(tr('اتصال سریع', 'Quick connect')),
          ),
      ],
    );
  }

  Widget _profilesSection() {
    final blue = _engineColor('lantern');
    final mine = _profiles.where((p) {
      final q = _query.trim().toLowerCase();
      if (q.isEmpty) return true;
      return p.name.toLowerCase().contains(q) ||
          p.str('tag').toLowerCase().contains(q) ||
          p.str('environment').toLowerCase().contains(q);
    }).toList();
    return _SectionCard(
      icon: Icons.lightbulb_outline_rounded,
      accentColor: blue,
      title: tr('پروفایل‌های لنترن', 'Lantern profiles'),
      subtitle: tr(
        'ترکیب سرور و تنظیمات daemon',
        'Server and daemon options bundled together',
      ),
      trailing: _PillTag('${_profiles.length}'),
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                decoration: _engineSearchDecoration(
                  tr('جستجو در پروفایل‌ها…', 'Search profiles…'),
                ),
                onChanged: (v) => setState(() => _query = v),
              ),
            ),
            const SizedBox(width: 8),
            FilledButton.icon(
              onPressed: () => _editProfile(null),
              style: _enginePrimaryButtonStyle(blue, height: 42),
              icon: const Icon(Icons.add_rounded, size: 16),
              label: Text(tr('پروفایل جدید', 'New profile')),
            ),
          ],
        ),
        const SizedBox(height: 10),
        if (_loading)
          const Padding(
            padding: EdgeInsets.all(20),
            child: Center(child: CircularProgressIndicator()),
          )
        else if (mine.isEmpty)
          _EmptyState(
            icon: Icons.cloud_off_outlined,
            color: blue,
            title: _profiles.isEmpty
                ? tr('هنوز پروفایلی نساخته‌اید', 'No profile yet')
                : tr('پروفایلی با این جستجو پیدا نشد', 'No matching profiles'),
            subtitle: _profiles.isEmpty
                ? tr(
                    'یک پروفایل بسازید و سرور و گزینه‌های daemon را انتخاب کنید.',
                    'Create a profile with a server and daemon options.',
                  )
                : tr('عبارت جستجو را عوض کن.', 'Try another search query.'),
          )
        else
          ...mine.map(_profileTile),
      ],
    );
  }

  Widget _profileTile(LanternProfileInfo p) {
    final active = _connected && _activeProfileId == p.id;
    final env = p.str('environment').isEmpty ? 'prod' : p.str('environment');
    final level = p.str('log_level').isEmpty ? 'info' : p.str('log_level');
    final tag = p.str('tag');
    final blue = _engineColor('lantern');
    final tint = active ? _green : blue;
    final tight = MediaQuery.sizeOf(context).width < 600;
    final serverLabel = tag.isEmpty
        ? tr('انتخاب سرور هوشمند', 'Smart server selection')
        : _profileServerLabel(tag);

    Widget connectButton(bool compact) {
      if (compact) {
        return IconButton(
          onPressed: _busy ? null : () => _connectProfile(p),
          tooltip: active
              ? tr('اتصال مجدد', 'Reconnect')
              : tr('اتصال', 'Connect'),
          icon: const Icon(Icons.play_arrow_rounded, size: 19),
          style: IconButton.styleFrom(
            backgroundColor: tint,
            foregroundColor: const Color(0xFF0B1628),
            disabledBackgroundColor: tint.withValues(alpha: 0.3),
            minimumSize: const Size(36, 36),
            maximumSize: const Size(36, 36),
            padding: EdgeInsets.zero,
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          ),
        );
      }
      return FilledButton.icon(
        onPressed: _busy ? null : () => _connectProfile(p),
        style: _enginePrimaryButtonStyle(tint, height: 36),
        icon: const Icon(Icons.play_arrow_rounded, size: 17),
        label: Text(
          active ? tr('اتصال مجدد', 'Reconnect') : tr('اتصال', 'Connect'),
        ),
      );
    }

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.fromLTRB(12, 10, 12, 8),
      decoration: BoxDecoration(
        color: active
            ? Color.lerp(_panel2, _green, 0.08)
            : _panel2.withValues(alpha: 0.38),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: active ? _green.withValues(alpha: 0.42) : _strokeSoft,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  color: tint.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: tint.withValues(alpha: 0.25)),
                ),
                child: Icon(
                  Icons.lightbulb_outline_rounded,
                  size: 18,
                  color: tint,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Flexible(
                          child: Text(
                            p.name,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontSize: 13.5,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                        if (active) ...[
                          const SizedBox(width: 6),
                          _PillTag(tr('فعال', 'Active'), color: _green),
                        ],
                      ],
                    ),
                    const SizedBox(height: 2),
                    Text(
                      serverLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10.5,
                        color: _textDim,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              connectButton(tight),
            ],
          ),
          const SizedBox(height: 6),
          Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: 5,
                  runSpacing: 5,
                  children: [_miniChip('env: $env'), _miniChip('log: $level')],
                ),
              ),
              _CompactIconAction(
                icon: Icons.edit_outlined,
                tooltip: tr('ویرایش', 'Edit'),
                onTap: () => _editProfile(p),
              ),
              _CompactIconAction(
                icon: Icons.delete_outline_rounded,
                tooltip: tr('حذف', 'Delete'),
                color: _red,
                onTap: () => _deleteProfile(p),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _miniChip(String text, {Color? color}) => _PillTag(text, color: color);

  Widget _serversSection() {
    final blue = _engineColor('lantern');
    final q = _serverQuery.trim().toLowerCase();
    final filtered = _servers.where((s) {
      if (q.isEmpty) return true;
      final hay =
          '${_lanternServerName(s)} ${s['type'] ?? ''} ${s['tag'] ?? ''} ${s['country_code'] ?? ''}'
              .toLowerCase();
      return hay.contains(q);
    }).toList();

    return _SectionCard(
      icon: Icons.dns_outlined,
      accentColor: blue,
      title: tr('سرورهای لنترن', 'Lantern servers'),
      subtitle: _connected
          ? tr(
              'برای عوض‌کردن تونل زنده، سرور را انتخاب کن.',
              'Pick a server to swap the live tunnel.',
            )
          : tr(
              'برای اتصال مستقیم، سرور را انتخاب کن.',
              'Pick a server to connect directly.',
            ),
      trailing: _serversLoading
          ? const SizedBox(
              width: 16,
              height: 16,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : _PillTag('${_servers.length}'),
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                decoration: _engineSearchDecoration(
                  tr(
                    'جستجوی شهر، کشور یا پروتکل…',
                    'Search city, country or protocol…',
                  ),
                ),
                onChanged: (v) => setState(() => _serverQuery = v),
              ),
            ),
            const SizedBox(width: 6),
            if (_testingServers)
              const SizedBox(
                width: 38,
                height: 38,
                child: Center(
                  child: SizedBox(
                    width: 16,
                    height: 16,
                    child: CircularProgressIndicator(strokeWidth: 2),
                  ),
                ),
              )
            else
              IconButton(
                tooltip: tr('تست سرورها', 'Test servers'),
                onPressed: (_busy || _serversLoading) ? null : _testServers,
                icon: const Icon(Icons.speed_rounded, size: 18),
                style: IconButton.styleFrom(
                  backgroundColor: _panel2.withValues(alpha: 0.5),
                  foregroundColor: _textDim,
                  minimumSize: const Size(38, 38),
                  maximumSize: const Size(38, 38),
                  padding: EdgeInsets.zero,
                ),
              ),
            const SizedBox(width: 4),
            IconButton(
              tooltip: tr('به‌روزرسانی سرورها', 'Refresh servers'),
              icon: const Icon(Icons.refresh_rounded, size: 18),
              onPressed: (_busy || _serversLoading) ? null : _refreshAll,
              style: IconButton.styleFrom(
                backgroundColor: _panel2.withValues(alpha: 0.5),
                foregroundColor: _textDim,
                minimumSize: const Size(38, 38),
                maximumSize: const Size(38, 38),
                padding: EdgeInsets.zero,
              ),
            ),
          ],
        ),
        const SizedBox(height: 10),
        if (_serversLoading)
          const Padding(
            padding: EdgeInsets.all(20),
            child: Center(child: CircularProgressIndicator()),
          )
        else if (_servers.isEmpty)
          Text(
            tr('لیست سرورها در دسترس نیست.', 'Server list is not available.'),
            style: const TextStyle(
              fontFamily: 'Peyda',
              color: _textDim,
              fontSize: 11.5,
            ),
          )
        else ...[
          _serverRow(
            flag: '✨',
            title: tr('هوشمند (انتخاب خودکار)', 'Smart (auto-select)'),
            type: 'auto',
            latencyMs: null,
            selected: _connected && _selectedTag.isEmpty,
            tag: '',
          ),
          if (filtered.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 14),
              child: Text(
                tr('سروری با این جستجو پیدا نشد.', 'No server matches.'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  color: _textDim,
                  fontSize: 11.5,
                ),
              ),
            )
          else
            for (final s in filtered)
              _serverRow(
                flag: _lanternFlag(s['country_code'] as String? ?? ''),
                title: _lanternServerName(s),
                type: (s['type'] as String? ?? '').toUpperCase(),
                latencyMs: (s['latency_ms'] as num?)?.toInt(),
                failures: (s['failures'] as num?)?.toInt() ?? 0,
                selected:
                    _connected && _selectedTag == (s['tag'] as String? ?? ''),
                tag: s['tag'] as String? ?? '',
              ),
        ],
      ],
    );
  }

  Widget _serverRow({
    required String flag,
    required String title,
    required String type,
    required int? latencyMs,
    required bool selected,
    required String tag,
    int failures = 0,
  }) {
    final lat = latencyMs;
    final latColor = lat == null
        ? _textDim
        : lat < 500
        ? _green
        : lat < 1000
        ? _amber
        : _red;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: selected
            ? _green.withValues(alpha: 0.08)
            : _panel2.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: selected ? _green.withValues(alpha: 0.42) : _strokeSoft,
        ),
      ),
      child: Row(
        children: [
          Container(
            width: 30,
            height: 30,
            alignment: Alignment.center,
            decoration: BoxDecoration(
              color: _panel.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(9),
            ),
            child: Text(flag, style: const TextStyle(fontFamily: 'Arad', fontSize: 16)),
          ),
          const SizedBox(width: 9),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                const SizedBox(height: 3),
                Wrap(
                  spacing: 5,
                  runSpacing: 3,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    _miniChip(type),
                    if (lat != null)
                      _PillTag('${lat}ms', color: latColor)
                    else
                      _miniChip(tr('تست نشده', 'untested')),
                    if (failures > 0)
                      _PillTag(
                        tr('$failures خطا', '$failures failed'),
                        color: _red,
                      ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(width: 4),
          if (selected)
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 4),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Icon(
                    Icons.check_circle_rounded,
                    color: _green,
                    size: 15,
                  ),
                  const SizedBox(width: 4),
                  Text(
                    tr('متصل', 'Selected'),
                    style: const TextStyle(
                      fontFamily: 'Peyda',
                      color: _green,
                      fontSize: 10.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ],
              ),
            )
          else
            TextButton(
              onPressed: _busy ? null : () => _selectServer(tag),
              style: TextButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 8),
                minimumSize: const Size(0, 32),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                visualDensity: VisualDensity.compact,
              ),
              child: Text(
                _connected ? tr('انتخاب', 'Select') : tr('اتصال', 'Connect'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _settingsSection() {
    final blue = _engineColor('lantern');
    final features = _settings['features'] is Map
        ? Map<String, dynamic>.from(_settings['features'] as Map)
        : const <String, dynamic>{};
    final proxylessSupported = features['proxyless'] == true;
    final adBlock = _settings['ad_block'] == true;
    final smart = _settings['smart_routing'] == true;
    final proxyless = _settings['proxyless'] != false;
    final split = _settings['split_tunnel'] == true;
    final policy = _settings['split_tunnel_policy'] as String? ?? 'exclude';
    final peer = _settings['peer_share_enabled'] == true;

    return _SectionCard(
      icon: Icons.tune_rounded,
      accentColor: blue,
      title: tr('تنظیمات لنترن', 'Lantern settings'),
      subtitle: tr(
        'مسیریابی، تبلیغات و تونل تفکیک‌شده',
        'Routing, ad blocking and split tunnel',
      ),
      children: [
        if (_settingsLoading)
          const Padding(
            padding: EdgeInsets.all(12),
            child: Center(child: CircularProgressIndicator()),
          )
        else ...[
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            visualDensity: VisualDensity.compact,
            title: Text(tr('مسدودسازی تبلیغات', 'Ad blocking')),
            value: adBlock,
            onChanged: _settingBusy
                ? null
                : (v) => _patchSetting('ad_block', v),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            visualDensity: VisualDensity.compact,
            title: Text(tr('مسیریابی هوشمند', 'Smart routing')),
            subtitle: Text(
              tr(
                'سایت‌های داخلی مستقیم، بقیه از تونل',
                'Domestic sites direct, rest via tunnel',
              ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _textDim,
                fontSize: 11,
              ),
            ),
            value: smart,
            onChanged: _settingBusy
                ? null
                : (v) => _patchSetting('smart_routing', v),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            visualDensity: VisualDensity.compact,
            title: Text(tr('Proxyless (اتصال مستقیم هوشمند)', 'Proxyless')),
            subtitle: Text(
              proxylessSupported
                  ? tr(
                      'اجازهٔ اتصال مستقیم برای سایت‌های سازگار',
                      'Allow direct connections for compatible sites',
                    )
                  : tr(
                      'در سرویس فعلی لنترن فعال نیست',
                      'Not supported by the current Lantern service',
                    ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _textDim,
                fontSize: 11,
              ),
            ),
            value: proxyless,
            onChanged: (!proxylessSupported || _settingBusy)
                ? null
                : (v) => _patchSetting('proxyless', v),
          ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            visualDensity: VisualDensity.compact,
            title: Text(tr('تونل تفکیک‌شده (Split Tunnel)', 'Split tunnel')),
            subtitle: Text(
              tr(
                'فیلتر کردن ترافیک برنامه‌ها/آی‌پی‌ها',
                'Include/exclude specific traffic',
              ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _textDim,
                fontSize: 11,
              ),
            ),
            value: split,
            onChanged: _settingBusy
                ? null
                : (v) => _patchSetting('split_tunnel', v),
          ),
          if (split)
            Padding(
              padding: const EdgeInsets.only(top: 4, bottom: 8),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      tr('سیاست تونل تفکیک‌شده', 'Split tunnel policy'),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 11.5,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  DropdownButtonFormField<String>(
                    key: ValueKey('st-policy-$policy'),
                    initialValue: policy == 'include' ? 'include' : 'exclude',
                    decoration: const InputDecoration(
                      isDense: true,
                      contentPadding: EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                    ),
                    items: [
                      DropdownMenuItem(
                        value: 'exclude',
                        child: Text(tr('حذف (exclude)', 'Exclude')),
                      ),
                      DropdownMenuItem(
                        value: 'include',
                        child: Text(tr('شمول (include)', 'Include')),
                      ),
                    ],
                    onChanged: _settingBusy
                        ? null
                        : (v) {
                            if (v != null) {
                              _patchSetting('split_tunnel_policy', v);
                            }
                          },
                  ),
                ],
              ),
            ),
          SwitchListTile(
            contentPadding: EdgeInsets.zero,
            dense: true,
            visualDensity: VisualDensity.compact,
            title: Text(tr('اشتراک‌گذاری اتصال (Peer)', 'Peer sharing')),
            subtitle: Text(
              tr(
                'کمک به کاربران دیگر با اشتراک اینترنت',
                'Help others by sharing this connection',
              ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _textDim,
                fontSize: 11,
              ),
            ),
            value: peer,
            onChanged: _settingBusy
                ? null
                : (v) => _patchSetting('peer_share_enabled', v),
          ),
        ],
      ],
    );
  }

  Widget _statsSection() {
    final blue = _engineColor('lantern');
    final up = (_stats['up_rate'] as num?)?.toInt() ?? 0;
    final down = (_stats['down_rate'] as num?)?.toInt() ?? 0;
    final active = (_stats['active_connections'] as num?)?.toInt() ?? 0;
    final uptime = (_stats['uptime_secs'] as num?)?.toInt() ?? 0;
    final monthUp = (_stats['month_up'] as num?)?.toInt() ?? 0;
    final monthDown = (_stats['month_down'] as num?)?.toInt() ?? 0;
    final lifeUp = (_stats['life_up'] as num?)?.toInt() ?? 0;
    final lifeDown = (_stats['life_down'] as num?)?.toInt() ?? 0;

    return _SectionCard(
      icon: Icons.bar_chart_rounded,
      accentColor: blue,
      title: tr('آمار زنده', 'Live stats'),
      children: [
        LayoutBuilder(
          builder: (context, c) {
            final cols = c.maxWidth >= 480 ? 3 : 2;
            const gap = 8.0;
            final w = (c.maxWidth - gap * (cols - 1)) / cols;
            return Wrap(
              spacing: gap,
              runSpacing: gap,
              children: [
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('دانلود لحظه‌ای', 'Download'),
                    _lanternRate(down),
                    Icons.south_rounded,
                    _green,
                  ),
                ),
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('آپلود لحظه‌ای', 'Upload'),
                    _lanternRate(up),
                    Icons.north_rounded,
                    blue,
                  ),
                ),
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('اتصال‌های فعال', 'Active connections'),
                    '$active',
                    Icons.hub_outlined,
                    blue,
                  ),
                ),
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('مدت اتصال', 'Uptime'),
                    _fmtDuration(uptime),
                    Icons.timer_outlined,
                    _textDim,
                  ),
                ),
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('مصرف این ماه', 'This month'),
                    '↓ ${_fmtBytes(monthDown)} · ↑ ${_fmtBytes(monthUp)}',
                    Icons.calendar_month_outlined,
                    blue,
                  ),
                ),
                SizedBox(
                  width: w,
                  child: _statTile(
                    tr('مصرف کل', 'Lifetime'),
                    '↓ ${_fmtBytes(lifeDown)} · ↑ ${_fmtBytes(lifeUp)}',
                    Icons.all_inclusive_rounded,
                    _textDim,
                  ),
                ),
              ],
            );
          },
        ),
      ],
    );
  }

  Widget _statTile(String title, String value, IconData icon, Color color) {
    return Container(
      padding: const EdgeInsets.all(11),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.5),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: _strokeSoft),
      ),
      child: Row(
        children: [
          Icon(icon, size: 17, color: color),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 10,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  value,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _accountSection() {
    final blue = _engineColor('lantern');
    final acc = _settings['account'] is Map
        ? Map<String, dynamic>.from(_settings['account'] as Map)
        : const <String, dynamic>{};
    final level = (acc['user_level'] as String? ?? 'free');
    final userId = acc['user_id']?.toString() ?? '—';
    final email = (acc['email'] as String? ?? '').trim();
    final country = (acc['country_code'] as String? ?? '').trim();
    final referral = (acc['referral'] as String? ?? '').trim();
    final device = (acc['device_id'] as String? ?? '');
    final shortDevice = device.length > 8
        ? '${device.substring(0, 8)}…'
        : device;

    Widget infoRow(
      IconData icon,
      String label,
      String value, {
      bool ltr = false,
    }) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Row(
          children: [
            Icon(icon, size: 14, color: blue),
            const SizedBox(width: 7),
            SizedBox(
              width: 78,
              child: Text(
                label,
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10,
                  color: _textDim,
                ),
              ),
            ),
            Expanded(
              child: Text(
                value,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                textDirection: ltr ? TextDirection.ltr : null,
                textAlign: ltr ? TextAlign.right : TextAlign.start,
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11,
                  fontWeight: FontWeight.w600,
                  color: Colors.white,
                ),
              ),
            ),
          ],
        ),
      );
    }

    final hasDetails =
        email.isNotEmpty || referral.isNotEmpty || shortDevice.isNotEmpty;
    return _SectionCard(
      icon: Icons.badge_outlined,
      accentColor: blue,
      title: tr('حساب لنترن', 'Lantern account'),
      children: [
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            _miniChip(
              '${tr('سطح', 'Level')}: ${level == 'pro' ? 'Pro' : 'Free'}',
            ),
            _miniChip(
              '${tr('شناسه', 'User ID')}: ${userId.isEmpty ? '—' : userId}',
            ),
            if (country.isNotEmpty)
              _miniChip('${tr('کشور', 'Country')}: $country'),
          ],
        ),
        if (hasDetails) ...[
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              color: _panel2.withValues(alpha: 0.36),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: _strokeSoft),
            ),
            child: Column(
              children: [
                if (email.isNotEmpty)
                  infoRow(
                    Icons.mail_outline_rounded,
                    tr('ایمیل', 'Email'),
                    email,
                    ltr: true,
                  ),
                if (referral.isNotEmpty)
                  infoRow(
                    Icons.card_giftcard_rounded,
                    tr('کد معرف', 'Referral'),
                    referral,
                  ),
                if (shortDevice.isNotEmpty)
                  infoRow(
                    Icons.phone_android_rounded,
                    tr('دستگاه', 'Device'),
                    shortDevice,
                  ),
              ],
            ),
          ),
        ],
        const SizedBox(height: 8),
        Text(
          tr(
            'حساب رایگان ناشناس به‌صورت خودکار توسط daemon ساخته می‌شود.',
            'An anonymous free account is created automatically by the daemon.',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            color: _textDim,
            fontSize: 10,
            height: 1.4,
          ),
        ),
      ],
    );
  }

  String _trimLogs(String raw) {
    final lines = raw.split('\n');
    final tail = lines.length > 90 ? lines.sublist(lines.length - 90) : lines;
    return tail.join('\n').trim();
  }

  Widget _logsSection() {
    final blue = _engineColor('lantern');
    final shown = _trimLogs(_logs);
    return _SectionCard(
      icon: Icons.terminal_rounded,
      accentColor: blue,
      title: tr('لاگ لنترن', 'Lantern logs'),
      subtitle: tr('آخرین خطوط لاگ lanternd', 'Latest lanternd log lines'),
      trailing: TextButton.icon(
        onPressed: _refreshLogs,
        icon: const Icon(Icons.refresh_rounded, size: 15),
        label: Text(tr('به‌روزرسانی', 'Refresh')),
        style: TextButton.styleFrom(
          visualDensity: VisualDensity.compact,
          padding: const EdgeInsets.symmetric(horizontal: 8),
        ),
      ),
      children: [
        Container(
          height: 180,
          width: double.infinity,
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: _panel2.withValues(alpha: 0.45),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _strokeSoft),
          ),
          child: SingleChildScrollView(
            child: Text(
              shown.isEmpty ? tr('لاگی موجود نیست', 'No log available') : shown,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.left,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                height: 1.4,
                color: _textDim,
              ),
            ),
          ),
        ),
      ],
    );
  }
}

// ---------------------------------------------------------------------------
// Lantern profile editor dialog
// ---------------------------------------------------------------------------

class _LanternFormDialog extends StatefulWidget {
  const _LanternFormDialog({
    required this.core,
    this.existing,
    required this.servers,
  });

  final VpnCoreService core;
  final LanternProfileInfo? existing;
  final List<Map<String, dynamic>> servers;

  @override
  State<_LanternFormDialog> createState() => _LanternFormDialogState();
}

class _LanternFormDialogState extends State<_LanternFormDialog> {
  late final TextEditingController _name;
  late final TextEditingController _tagCtrl;
  String _tag = '';
  String _env = 'prod';
  String _level = 'info';
  bool _saving = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    final ex = widget.existing;
    _name = TextEditingController(text: ex?.name ?? '');
    _tag = ex?.str('tag') ?? '';
    _tagCtrl = TextEditingController(text: _tag);
    _env = ex?.str('environment') == 'staging' ? 'staging' : 'prod';
    final lvl = ex?.str('log_level') ?? 'info';
    _level = const ['error', 'warn', 'info', 'debug', 'trace'].contains(lvl)
        ? lvl
        : 'info';
  }

  @override
  void dispose() {
    _name.dispose();
    _tagCtrl.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      setState(
        () => _error = tr('نام پروفایل را وارد کنید', 'Enter a profile name'),
      );
      return;
    }
    final tag = widget.servers.isEmpty ? _tagCtrl.text.trim() : _tag.trim();
    setState(() {
      _saving = true;
      _error = null;
    });
    final profile = LanternProfileInfo(
      id: widget.existing?.id ?? '',
      name: name,
      data: {
        'id': widget.existing?.id ?? '',
        'name': name,
        'tag': tag,
        'environment': _env,
        'log_level': _level,
      },
    );
    final saved = await widget.core.saveLanternProfile(profile);
    if (!mounted) return;
    if (saved == null) {
      setState(() {
        _saving = false;
        _error = tr('ذخیره ناموفق بود', 'Could not save');
      });
      return;
    }
    Navigator.of(context).pop(saved);
  }

  @override
  Widget build(BuildContext context) {
    final exTag = widget.existing?.str('tag') ?? '';
    final hasTagInList = widget.servers.any((s) => (s['tag'] ?? '') == exTag);
    final validTag = _tag.isEmpty || hasTagInList ? _tag : '';

    return AlertDialog(
      backgroundColor: _panel,
      title: Text(
        widget.existing == null
            ? tr('پروفایل لنترن جدید', 'New Lantern profile')
            : tr('ویرایش پروفایل لنترن', 'Edit Lantern profile'),
      ),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _name,
                decoration: InputDecoration(
                  labelText: tr('نام پروفایل', 'Profile name'),
                  hintText: tr(
                    'مثلاً: استکهلم مستقیم',
                    'e.g. Stockholm direct',
                  ),
                ),
              ),
              const SizedBox(height: 14),
              Text(
                tr('سرور', 'Server'),
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  fontSize: 12,
                ),
              ),
              const SizedBox(height: 8),
              if (widget.servers.isEmpty)
                TextField(
                  controller: _tagCtrl,
                  textDirection: TextDirection.ltr,
                  textAlign: TextAlign.left,
                  decoration: InputDecoration(
                    labelText: tr(
                      'تگ سرور (خالی = هوشمند)',
                      'Server tag (empty = smart)',
                    ),
                    hintText: 'tag',
                  ),
                )
              else
                DropdownButtonFormField<String>(
                  key: ValueKey(
                    'lantern-tag-$validTag-${widget.servers.length}',
                  ),
                  initialValue: validTag,
                  isExpanded: true,
                  decoration: InputDecoration(
                    isDense: true,
                    contentPadding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 12,
                    ),
                  ),
                  items: [
                    DropdownMenuItem(
                      value: '',
                      child: Text(
                        tr('هوشمند (انتخاب خودکار)', 'Smart (auto-select)'),
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                    if (exTag.isNotEmpty && !hasTagInList)
                      DropdownMenuItem(
                        value: exTag,
                        child: Text(
                          exTag,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ...widget.servers.map(
                      (s) => DropdownMenuItem(
                        value: s['tag'] as String? ?? '',
                        child: Text(
                          '${_lanternFlag(s['country_code'] as String? ?? '')} ${_lanternServerName(s)} · ${(s['type'] as String? ?? '').toUpperCase()}',
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ),
                  ],
                  onChanged: (v) => setState(() => _tag = v ?? ''),
                ),
              const SizedBox(height: 14),
              Text(
                tr('محیط اجرا', 'Environment'),
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  fontSize: 12,
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                children: [
                  ChoiceChip(
                    label: const Text('prod'),
                    selected: _env == 'prod',
                    onSelected: (_) => setState(() => _env = 'prod'),
                  ),
                  ChoiceChip(
                    label: const Text('staging'),
                    selected: _env == 'staging',
                    onSelected: (_) => setState(() => _env = 'staging'),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              Text(
                tr('سطح لاگ', 'Log level'),
                style: const TextStyle(
                  fontWeight: FontWeight.w600,
                  fontSize: 12,
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final lvl in const [
                    'error',
                    'warn',
                    'info',
                    'debug',
                    'trace',
                  ])
                    ChoiceChip(
                      label: Text(lvl),
                      selected: _level == lvl,
                      onSelected: (_) => setState(() => _level = lvl),
                    ),
                ],
              ),
              const SizedBox(height: 10),
              Text(
                tr(
                  'تغییر محیط یا سطح لاگ باعث راه‌اندازی مجدد lanternd می‌شود.',
                  'Changing environment or log level restarts lanternd.',
                ),
                style: const TextStyle(color: _textDim, fontSize: 10.5),
              ),
              if (_error != null) ...[
                const SizedBox(height: 10),
                Text(
                  _error!,
                  style: const TextStyle(color: _red, fontSize: 11.5),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.of(context).pop(),
          child: Text(tr('انصراف', 'Cancel')),
        ),
        FilledButton(
          onPressed: _saving ? null : _save,
          style: FilledButton.styleFrom(
            backgroundColor: _accent,
            foregroundColor: const Color(0xFF1A1025),
          ),
          child: _saving
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(tr('ذخیره', 'Save')),
        ),
      ],
    );
  }
}
