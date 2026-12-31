part of 'main.dart';

// ---------------------------------------------------------------------------
// Psiphon engine page — saved configurations (egress region, split tunnel,
// local proxy ports, upstream proxy, tunnel protocol limits, connection
// tuning), live status from the core notice log, regions and logs.
// ---------------------------------------------------------------------------

const Map<String, dynamic> _psiphonDefaults = {
  'egress_region': '',
  'split_tunnel_own_region': false,
  'split_tunnel_regions': '',
  'socks_port': 1080,
  'http_port': 0,
  'upstream_proxy_url': '',
  'tunnel_protocols': '',
  'tunnel_pool_size': 0,
  'connection_worker_pool_size': 0,
  'establish_timeout_secs': 0,
  'establish_pause_secs': 0,
  'network_latency_multiplier': 0.0,
  'limit_cpu_threads': false,
};

const List<String> _psiphonRegionCodes = [
  '',
  'US',
  'DE',
  'NL',
  'GB',
  'FR',
  'CH',
  'SE',
  'AT',
  'BE',
  'CA',
  'CZ',
  'DK',
  'ES',
  'FI',
  'HU',
  'IE',
  'IT',
  'JP',
  'KR',
  'NO',
  'PL',
  'RO',
  'SG',
  'SK',
  'TR',
  'UA',
  'AU',
  'BR',
  'IN',
  'ZA',
  'RU',
  'HR',
  'LT',
  'LV',
  'BG',
];

final List<_ASection> _psiphonSections = [
  _ASection('منطقهٔ خروجی', 'Egress region', Icons.public, [
    _AF(
      'egress_region',
      'کشور خروجی',
      'Egress country',
      _AK.choice,
      _psiphonRegionCodes,
    ),
  ]),
  _ASection('تونل تفکیک‌شده', 'Split tunnel', Icons.alt_route, [
    _AF(
      'split_tunnel_own_region',
      'مستقیم برای کشور خودم',
      'Direct for my own country',
      _AK.flag,
    ),
    _AF(
      'split_tunnel_regions',
      'کشورهای مستقیم (CSV)',
      'Direct countries (CSV)',
      _AK.text,
      [],
      'IR,CN',
    ),
  ]),
  _ASection('پروکسی محلی', 'Local proxy', Icons.lan_outlined, [
    _AF('socks_port', 'پورت SOCKS (۰=۱۰۸۰)', 'SOCKS port (0=1080)', _AK.number),
    _AF('http_port', 'پورت HTTP (۰=غیرفعال)', 'HTTP port (0=off)', _AK.number),
    _AF(
      'upstream_proxy_url',
      'پروکسی بالادست',
      'Upstream proxy',
      _AK.text,
      [],
      'socks5://127.0.0.1:1080',
    ),
  ]),
  _ASection('پروتکل‌ها و عملکرد', 'Protocols & performance', Icons.tune, [
    _AF(
      'tunnel_protocols',
      'پروتکل‌های تونل (CSV)',
      'Tunnel protocols (CSV)',
      _AK.text,
      [],
      'OSSH,TLS-OSSH',
    ),
    _AF(
      'tunnel_pool_size',
      'تعداد تونل موازی (۰=پیش‌فرض)',
      'Parallel tunnels (0=default)',
      _AK.number,
    ),
    _AF(
      'connection_worker_pool_size',
      'تلاش اتصال موازی (۰=پیش‌فرض)',
      'Connection workers (0=default)',
      _AK.number,
    ),
    _AF(
      'limit_cpu_threads',
      'محدودکردن نخ‌های CPU',
      'Limit CPU threads',
      _AK.flag,
    ),
  ]),
  _ASection('زمان‌بندی اتصال', 'Connection timing', Icons.timer_outlined, [
    _AF(
      'establish_timeout_secs',
      'مهلت برقراری تونل (ثانیه، ۰=پیش‌فرض)',
      'Establish timeout (secs, 0=default)',
      _AK.number,
    ),
    _AF(
      'establish_pause_secs',
      'توقف بین تلاش‌ها (ثانیه، ۰=پیش‌فرض)',
      'Pause between attempts (secs, 0=default)',
      _AK.number,
    ),
    _AF(
      'network_latency_multiplier',
      'ضریب تأخیر شبکه (≥۱)',
      'Latency multiplier (≥1)',
      _AK.text,
      [],
      '1.5',
    ),
  ]),
];

const Map<String, Map<String, dynamic>> _psiphonPresets = {
  'Auto': {'egress_region': ''},
  'Germany (DE)': {'egress_region': 'DE'},
  'United States (US)': {'egress_region': 'US'},
  'Netherlands (NL)': {'egress_region': 'NL'},
  'Split · own region': {'split_tunnel_own_region': true},
};

String _psiphonStatusLabel(String status) => switch (status) {
  'connected' => tr('متصل', 'Connected'),
  'connecting' => tr('در حال اتصال', 'Connecting'),
  _ => tr('قطع', 'Disconnected'),
};

class _PsiphonPage extends StatefulWidget {
  const _PsiphonPage({
    required this.core,
    this.onConnected,
    this.onDisconnected,
  });

  final VpnCoreService core;
  final VoidCallback? onConnected;
  final VoidCallback? onDisconnected;

  @override
  State<_PsiphonPage> createState() => _PsiphonPageState();
}

class _PsiphonPageState extends State<_PsiphonPage> {
  List<PsiphonProfileInfo> _profiles = const [];
  Map<String, dynamic> _info = const {};
  String _logs = '';
  List<Map<String, dynamic>> _servers = const [];
  bool _serversLoading = true;
  String? _serversError;
  String _serverRegionFilter = '';
  final Map<String, Map<String, dynamic>> _testResults = {};
  String _testingTag = '';
  bool _testingRegion = false;

  bool _loading = true;
  bool _busy = false;
  int _seq = 0;
  bool _polling = false;
  bool _wasConnected = false;
  String? _error;
  String _query = '';
  int _psiphonTab = 0; // mobile tabs: profiles / regions / servers / logs
  Timer? _timer;

  String get _status => _info['status'] as String? ?? 'disconnected';
  bool get _connected => _status == 'connected';
  String get _activeProfileId => _info['active_profile'] as String? ?? '';
  String get _region => _info['region'] as String? ?? '';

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
      _error = null;
    });
    try {
      final profiles = await widget.core.listPsiphonProfiles();
      final info = await widget.core.psiphonInfo();
      String logs = '';
      try {
        logs = await widget.core.psiphonLogs();
      } catch (_) {}
      if (!mounted) return;
      setState(() {
        _profiles = profiles;
        _info = info;
        _logs = logs;
        _loading = false;
        _wasConnected = info['status'] == 'connected';
      });
      await _loadServers();
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = _cleanError(e);
        _loading = false;
      });
    }
  }

  Future<void> _refreshLive() async {
    try {
      final profiles = await widget.core.listPsiphonProfiles();
      final info = await widget.core.psiphonInfo();
      final logs = await widget.core.psiphonLogs();
      if (!mounted) return;
      setState(() {
        _profiles = profiles;
        _info = info;
        _logs = logs;
        _error = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _error = _cleanError(e));
    }
  }

  Future<void> _poll() async {
    if (!mounted || _polling || _loading || _busy) return;
    // Skip FFI/log polling while Psiphon is completely disconnected.
    if (!_connected && _status != 'connecting') return;
    _polling = true;
    try {
      final info = await widget.core.psiphonInfo();
      if (!mounted) return;
      if ('$info' != '$_info') setState(() => _info = info);
      final connected = info['status'] == 'connected';
      if (connected && !_wasConnected) widget.onConnected?.call();
      if (_wasConnected && !connected) widget.onDisconnected?.call();
      _wasConnected = connected;
    } catch (_) {
      // Polling is best effort.
    } finally {
      _polling = false;
    }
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

  PsiphonProfileInfo? _profileById(String id) {
    for (final p in _profiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  String _regionLabel(String code) {
    if (code.trim().isEmpty) return tr('خودکار', 'Auto');
    return '${_lanternFlag(code)} ${code.toUpperCase()}';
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

  Future<void> _connectProfile(PsiphonProfileInfo p) async {
    if (_busy) return;
    final seq = ++_seq;
    setState(() {
      _busy = true;
      _error = null;
    });
    ConnectResult res;
    try {
      res = await widget.core.connectPsiphon(p.id);
    } catch (e) {
      res = ConnectResult(ok: false, error: _cleanError(e));
    }
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (res.ok) {
      widget.onConnected?.call();
      _wasConnected = true;
      _showSnack(tr('اتصال سایفون برقرار شد', 'Psiphon connected'));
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

  Future<void> _disconnectPsiphon() async {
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

  Future<void> _editProfile(
    PsiphonProfileInfo? existing, {
    String? presetRegion,
  }) async {
    final saved = await showDialog<PsiphonProfileInfo>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _PsiphonFormDialog(
        core: widget.core,
        existing: existing,
        presetRegion: presetRegion,
      ),
    );
    if (saved == null || !mounted) return;
    final profiles = await widget.core.listPsiphonProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  Future<void> _deleteProfile(PsiphonProfileInfo p) async {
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
    await widget.core.deletePsiphonProfile(p.id);
    final profiles = await widget.core.listPsiphonProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  Future<void> _loadServers() async {
    try {
      final servers = await widget.core.psiphonServers();
      if (!mounted) return;
      setState(() {
        _servers = servers;
        _serversLoading = false;
        _serversError = null;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _serversError = _cleanError(e);
        _serversLoading = false;
      });
    }
  }

  bool get _anyTesting => _testingTag.isNotEmpty || _testingRegion;

  Future<void> _testServer(String tag) async {
    if (_anyTesting || _busy) return;
    if (_connected) {
      _showSnack(
        tr(
          'برای تست سرور اول اتصال را قطع کن',
          'Disconnect first to test a server',
        ),
      );
      return;
    }
    setState(() => _testingTag = tag);
    try {
      final res = await widget.core.psiphonTestServer(tag, timeoutSecs: 10);
      if (!mounted) return;
      setState(() => _testResults[tag] = res);
    } catch (e) {
      if (!mounted) return;
      setState(
        () => _testResults[tag] = {'connected': false, 'error': _cleanError(e)},
      );
    } finally {
      if (mounted) setState(() => _testingTag = '');
    }
  }

  Future<void> _testRegion(String region) async {
    if (_anyTesting || _busy) return;
    if (_connected) {
      _showSnack(
        tr(
          'برای تست سرورها اول اتصال را قطع کن',
          'Disconnect first to test servers',
        ),
      );
      return;
    }
    final targets = _servers
        .where(
          (s) => region.isEmpty || (s['region'] as String? ?? '') == region,
        )
        .toList();
    final tags = targets
        .map((s) => s['tag'] as String? ?? '')
        .where((t) => t.isNotEmpty)
        .toList();
    if (tags.isEmpty) return;
    setState(() => _testingRegion = true);
    try {
      final results = await widget.core.psiphonTestServers(
        tags,
        timeoutSecs: 10,
      );
      if (!mounted) return;
      setState(() {
        for (final r in results) {
          final tag = r['tag'] as String? ?? '';
          if (tag.isNotEmpty) _testResults[tag] = r;
        }
      });
      final ok = results.where((r) => r['connected'] == true).length;
      final cancelled = results
          .where((r) => '${r['error'] ?? ''}'.contains('cancelled'))
          .length;
      _showSnack(
        tr(
          'تست تمام شد · $ok سرور وصل شد${cancelled > 0 ? ' · $cancelled لغو شد' : ''}',
          'Test done · $ok connected${cancelled > 0 ? ' · $cancelled cancelled' : ''}',
        ),
      );
    } catch (e) {
      if (mounted) {
        _showSnack(
          '${tr('تست سرورها ناموفق بود', 'Server test failed')}: ${_cleanError(e)}',
        );
      }
    } finally {
      if (mounted) setState(() => _testingRegion = false);
    }
  }

  Future<void> _refreshLogs() async {
    final logs = await widget.core.psiphonLogs();
    if (!mounted) return;
    setState(() => _logs = logs);
    _showSnack(tr('لاگ به‌روز شد', 'Log refreshed'));
  }

  // ---- UI ------------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final compact = width < 600;
    final wide = width >= 900;
    final green = _engineColor('psiphon');
    final logs = _logsSection();
    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 16 : 24, 8, compact ? 16 : 24, 32),
      children: [
        _EngineHeroBanner(
          kind: 'psiphon',
          title: 'Psiphon',
          subtitle: tr(
            'اتصال خودکار یا خروجی کشور دلخواه، آماده برای استفاده در زنجیره.',
            'Auto server or chosen egress country, ready for chains.',
          ),
          statusState: _connected
              ? 'connected'
              : (_status == 'connecting' ? 'starting' : 'stopped'),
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
              onPressed: (_busy || _loading) ? null : _refreshLive,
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
          _regionsSection(),
          const SizedBox(height: 16),
          _serversSection(),
          const SizedBox(height: 16),
          logs,
        ] else ...[
          _EngineTabs(
            tabs: [
              (
                label: tr('پروفایل‌ها', 'Profiles'),
                icon: Icons.vpn_key_outlined,
              ),
              (label: tr('مناطق خروجی', 'Regions'), icon: Icons.public_rounded),
              (label: tr('سرورها', 'Servers'), icon: Icons.dns_outlined),
              (label: tr('لاگ‌ها', 'Logs'), icon: Icons.terminal_rounded),
            ],
            selected: _psiphonTab,
            onChanged: (i) => setState(() => _psiphonTab = i),
            color: green,
          ),
          const SizedBox(height: 14),
          switch (_psiphonTab) {
            0 => _profilesSection(),
            1 => _regionsSection(),
            2 => _serversSection(),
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
            onPressed: _refreshLive,
            child: Text(tr('تلاش مجدد', 'Retry')),
          ),
        ],
      ),
    );
  }

  Widget _statusCard() {
    final green = _engineColor('psiphon');
    final tint = _connected
        ? _green
        : (_status == 'connecting' ? _amber : green);
    final active = _profileById(_activeProfileId);
    final protocol = _info['protocol'] as String? ?? '';
    final sent = (_info['sent_bytes'] as num?)?.toInt() ?? 0;
    final received = (_info['received_bytes'] as num?)?.toInt() ?? 0;
    final uptime = (_info['uptime_secs'] as num?)?.toInt() ?? 0;
    final showStats = _connected || sent > 0 || received > 0 || uptime > 0;
    return _EngineStatusCard(
      tint: tint,
      icon: _connected ? Icons.shield_rounded : Icons.shield_outlined,
      connected: _connected,
      busy: _status == 'connecting',
      title: _psiphonStatusLabel(_status),
      subtitle: _connected
          ? '${tr('خروجی', 'Egress')}: ${_regionLabel(_region)}'
                '${protocol.isEmpty ? '' : ' · $protocol'}'
          : tr(
              'برای اتصال یک پروفایل را انتخاب کن.',
              'Pick a profile to connect.',
            ),
      badges: [
        if (showStats) ...[
          _psiChip('${tr('ارسال‌شده', 'Sent')}: ${_fmtBytes(sent)}'),
          _psiChip('${tr('دریافت‌شده', 'Received')}: ${_fmtBytes(received)}'),
          _psiChip('${tr('مدت اتصال', 'Uptime')}: ${_fmtDuration(uptime)}'),
        ],
        if (active != null) _psiChip(active.name, color: green),
      ],
      actions: [
        if (_connected)
          OutlinedButton.icon(
            onPressed: _busy ? null : _disconnectPsiphon,
            icon: const Icon(Icons.link_off_rounded, size: 16),
            label: Text(tr('قطع اتصال', 'Disconnect')),
            style: _engineOutlineButtonStyle(
              _red,
              foreground: _red,
              height: 36,
            ),
          )
        else if (_profiles.isNotEmpty)
          FilledButton.icon(
            onPressed: _busy ? null : () => _connectProfile(_profiles.first),
            style: _enginePrimaryButtonStyle(green, height: 36),
            icon: const Icon(Icons.power_settings_new_rounded, size: 17),
            label: Text(tr('اتصال سریع', 'Quick connect')),
          ),
      ],
    );
  }

  Widget _profilesSection() {
    final green = _engineColor('psiphon');
    final mine = _profiles.where((p) {
      final q = _query.trim().toLowerCase();
      if (q.isEmpty) return true;
      return p.name.toLowerCase().contains(q) ||
          p.str('egress_region').toLowerCase().contains(q);
    }).toList();
    return _SectionCard(
      icon: Icons.hub_outlined,
      accentColor: green,
      title: tr('پروفایل‌های سایفون', 'Psiphon profiles'),
      subtitle: tr(
        'ترکیب منطقهٔ خروجی، تونل تفکیک‌شده و پروکسی محلی',
        'Egress region, split tunnel and local proxy bundled together',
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
              style: _enginePrimaryButtonStyle(green, height: 42),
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
            color: green,
            title: _profiles.isEmpty
                ? tr('هنوز پروفایلی نساخته‌اید', 'No profile yet')
                : tr('پروفایلی با این جستجو پیدا نشد', 'No matching profiles'),
            subtitle: _profiles.isEmpty
                ? tr(
                    'یک پروفایل بسازید و منطقهٔ خروجی را انتخاب کنید.',
                    'Create a profile and pick an egress country.',
                  )
                : tr('عبارت جستجو را عوض کن.', 'Try another search query.'),
          )
        else
          ...mine.map(_profileTile),
      ],
    );
  }

  Widget _profileTile(PsiphonProfileInfo p) {
    final active = _connected && _activeProfileId == p.id;
    final region = p.str('egress_region');
    final socks = p.num_('socks_port') == 0 ? 1080 : p.num_('socks_port');
    final green = _engineColor('psiphon');
    final tint = active ? _green : green;
    final tight = MediaQuery.sizeOf(context).width < 600;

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
            foregroundColor: const Color(0xFF06140B),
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
                child: Icon(Icons.hub_outlined, size: 18, color: tint),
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
                      '${tr('خروجی', 'Egress')}: ${_regionLabel(region)}',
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
                  children: [
                    _psiChip('SOCKS:$socks'),
                    if (p.num_('http_port') > 0)
                      _psiChip('HTTP:${p.num_('http_port')}'),
                    if (p.flag('split_tunnel_own_region'))
                      _psiChip(tr('Split: own', 'Split: own')),
                    if (p.str('split_tunnel_regions').trim().isNotEmpty)
                      _psiChip(
                        'Split: ${p.str('split_tunnel_regions').trim()}',
                      ),
                    if (p.str('upstream_proxy_url').trim().isNotEmpty)
                      _psiChip(tr('بالادست دارد', 'has upstream')),
                  ],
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

  Widget _psiChip(String text, {Color? color}) => _PillTag(text, color: color);

  Widget _regionsSection() {
    final green = _engineColor('psiphon');
    final raw = _info['regions'];
    final regions = raw is List
        ? raw.map((e) => e.toString()).where((e) => e.isNotEmpty).toList()
        : <String>[];
    return _SectionCard(
      icon: Icons.public_rounded,
      accentColor: green,
      title: tr('مناطق خروجی در دسترس', 'Available egress regions'),
      trailing: regions.isEmpty ? null : _PillTag('${regions.length}'),
      children: [
        if (regions.isEmpty)
          Text(
            tr(
              'بعد از اولین اتصال، لیست کشورهای فعال شبکه اینجا نمایش داده می‌شود.',
              'After the first connection, the network\'s active countries appear here.',
            ),
            style: const TextStyle(
              fontFamily: 'Peyda',
              color: _textDim,
              fontSize: 11.5,
              height: 1.45,
            ),
          )
        else
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              for (final code in regions)
                _EngineFilterPill(
                  label: '${_lanternFlag(code)} $code',
                  color: green,
                  selected: false,
                  onTap: () => _editProfile(null, presetRegion: code),
                ),
            ],
          ),
        const SizedBox(height: 9),
        Text(
          tr(
            'با لمس هر کشور، پروفایل جدید با همان خروجی ساخته می‌شود.',
            'Tap a country to create a profile with that egress.',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            color: _textDim,
            fontSize: 10,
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

  Widget _serversSection() {
    final green = _engineColor('psiphon');
    final regionCounts = <String, int>{};
    for (final s in _servers) {
      final r = s['region'] as String? ?? '';
      if (r.isNotEmpty) regionCounts[r] = (regionCounts[r] ?? 0) + 1;
    }
    final regionKeys = regionCounts.keys.toList()
      ..sort((a, b) => regionCounts[b]!.compareTo(regionCounts[a]!));
    final filtered = _servers
        .where(
          (s) =>
              _serverRegionFilter.isEmpty ||
              (s['region'] as String? ?? '') == _serverRegionFilter,
        )
        .toList();
    final tested = _testResults.length;
    final okCount = _testResults.values
        .where((r) => r['connected'] == true)
        .length;

    String capsShort(Map<String, dynamic> s) {
      final caps =
          (s['capabilities'] as List?)?.map((e) => e.toString()).toList() ??
          const <String>[];
      final parts = <String>[];
      if (caps.contains('SSH')) parts.add('SSH');
      if (caps.any((c) => c.contains('MEEK'))) parts.add('MEEK');
      if (caps.contains('QUIC')) parts.add('QUIC');
      return parts.isEmpty ? '—' : parts.join(' · ');
    }

    Widget serverRow(Map<String, dynamic> s) {
      final tag = s['tag'] as String? ?? '';
      final region = s['region'] as String? ?? '';
      final result = _testResults[tag];
      final testing = _testingTag == tag && tag.isNotEmpty;
      return Container(
        margin: const EdgeInsets.only(bottom: 6),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
        decoration: BoxDecoration(
          color: _panel2.withValues(alpha: 0.42),
          borderRadius: BorderRadius.circular(13),
          border: Border.all(color: _strokeSoft),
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
              child: Text(
                _lanternFlag(region),
                style: const TextStyle(fontFamily: 'Arad', fontSize: 16),
              ),
            ),
            const SizedBox(width: 9),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${s['diagnostic_id'] ?? ''} · ${s['ip_address'] ?? ''}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontFamily: 'Peyda',
                      fontSize: 11.5,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                  const SizedBox(height: 2),
                  Text(
                    '$region · ${capsShort(s)}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontFamily: 'Peyda',
                      color: _textDim,
                      fontSize: 10,
                    ),
                  ),
                ],
              ),
            ),
            const SizedBox(width: 6),
            if (testing)
              const SizedBox(
                width: 16,
                height: 16,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            else if (result != null)
              result['connected'] == true
                  ? _PillTag(
                      '${result['ms']}ms${result['protocol'] != null && '${result['protocol']}'.isNotEmpty ? ' · ${result['protocol']}' : ''}',
                      color: _green,
                    )
                  : _PillTag(tr('ناموفق', 'Failed'), color: _red)
            else
              _psiChip(tr('تست‌نشده', 'Untested')),
            IconButton(
              tooltip: tr('تست این سرور', 'Test this server'),
              icon: const Icon(Icons.play_arrow_rounded, size: 18),
              onPressed: (_anyTesting || _busy || _connected)
                  ? null
                  : () => _testServer(tag),
              style: IconButton.styleFrom(
                minimumSize: const Size(32, 32),
                maximumSize: const Size(32, 32),
                padding: EdgeInsets.zero,
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
            ),
          ],
        ),
      );
    }

    return _SectionCard(
      icon: Icons.dns_outlined,
      accentColor: green,
      title: tr('همهٔ سرورها', 'All servers'),
      subtitle: _serversLoading
          ? tr('در حال دریافت لیست سرورها…', 'Loading server list…')
          : tr(
              '${_servers.length} سرور · تست‌شده: $tested · موفق: $okCount',
              '${_servers.length} servers · tested: $tested · ok: $okCount',
            ),
      trailing: IconButton(
        tooltip: tr('به‌روزرسانی لیست', 'Refresh list'),
        icon: const Icon(Icons.refresh_rounded, size: 18),
        onPressed: (_anyTesting || _serversLoading)
            ? null
            : () {
                setState(() => _serversLoading = true);
                _loadServers();
              },
        style: IconButton.styleFrom(
          backgroundColor: _panel2.withValues(alpha: 0.5),
          foregroundColor: _textDim,
          minimumSize: const Size(36, 36),
          maximumSize: const Size(36, 36),
          padding: EdgeInsets.zero,
        ),
      ),
      children: [
        if (_serversError != null)
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Text(
              _serversError!,
              style: const TextStyle(
                fontFamily: 'Peyda',
                color: _red,
                fontSize: 11.5,
              ),
            ),
          ),
        if (!_serversLoading && _servers.isNotEmpty) ...[
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              _EngineFilterPill(
                label: tr(
                  'همه (${_servers.length})',
                  'All (${_servers.length})',
                ),
                color: green,
                selected: _serverRegionFilter.isEmpty,
                onTap: () => setState(() => _serverRegionFilter = ''),
              ),
              for (final r in regionKeys)
                _EngineFilterPill(
                  label: '${_lanternFlag(r)} $r (${regionCounts[r]})',
                  color: green,
                  selected: _serverRegionFilter == r,
                  onTap: () => setState(() => _serverRegionFilter = r),
                ),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            children: [
              Expanded(
                child: Text(
                  _connected
                      ? tr(
                          'برای تست سرورها اول اتصال را قطع کن.',
                          'Disconnect first to test servers.',
                        )
                      : tr(
                          'هر سرور با یک تونل واقعی تست می‌شود (حدود ۵ تا ۲۰ ثانیه).',
                          'Each server is tested with a real tunnel (~5-20s each).',
                        ),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 10,
                    height: 1.4,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              if (_testingRegion)
                OutlinedButton.icon(
                  onPressed: () => widget.core.disconnect(),
                  icon: const Icon(Icons.stop_rounded, size: 15),
                  label: Text(tr('توقف تست', 'Stop test')),
                  style: _engineOutlineButtonStyle(
                    _red,
                    foreground: _red,
                    height: 36,
                  ),
                )
              else
                FilledButton.icon(
                  onPressed: (_busy || _connected || _anyTesting)
                      ? null
                      : () => _testRegion(_serverRegionFilter),
                  icon: const Icon(Icons.speed_rounded, size: 15),
                  label: Text(
                    _serverRegionFilter.isEmpty
                        ? tr('تست همه', 'Test all')
                        : tr(
                            'تست منطقه ($_serverRegionFilter)',
                            'Test $_serverRegionFilter',
                          ),
                  ),
                  style: _enginePrimaryButtonStyle(green, height: 36),
                ),
            ],
          ),
          const SizedBox(height: 10),
          if (filtered.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Text(
                tr('سروری نیست', 'No servers'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  color: _textDim,
                  fontSize: 11.5,
                ),
              ),
            )
          else
            for (final s in filtered) serverRow(s),
        ] else if (_serversLoading)
          const Padding(
            padding: EdgeInsets.all(20),
            child: Center(child: CircularProgressIndicator()),
          ),
      ],
    );
  }

  Widget _logsSection() {
    final green = _engineColor('psiphon');
    final shown = _trimLogs(_logs);
    return _SectionCard(
      icon: Icons.terminal_rounded,
      accentColor: green,
      title: tr('لاگ سایفون', 'Psiphon logs'),
      subtitle: tr('آخرین خطوط لاگ هسته‌ی سایفون', 'Latest core log lines'),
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
// Psiphon profile editor dialog
// ---------------------------------------------------------------------------

class _PsiphonFormDialog extends StatefulWidget {
  const _PsiphonFormDialog({
    required this.core,
    this.existing,
    this.presetRegion,
  });

  final VpnCoreService core;
  final PsiphonProfileInfo? existing;
  final String? presetRegion;

  @override
  State<_PsiphonFormDialog> createState() => _PsiphonFormDialogState();
}

class _PsiphonFormDialogState extends State<_PsiphonFormDialog> {
  late final TextEditingController _name;
  final Map<String, TextEditingController> _ctrls = {};
  final Map<String, bool> _flags = {};
  final Map<String, String> _choices = {};
  bool _saving = false;
  String? _error;

  Map<String, dynamic> get _data => widget.existing?.data ?? const {};

  dynamic _value(String key) {
    final v = _data[key];
    if (v != null) return v;
    if (widget.existing == null &&
        key == 'egress_region' &&
        widget.presetRegion != null) {
      return widget.presetRegion;
    }
    return _psiphonDefaults[key];
  }

  @override
  void initState() {
    super.initState();
    _name = TextEditingController(
      text:
          widget.existing?.name ??
          (widget.presetRegion != null && widget.presetRegion!.isNotEmpty
              ? 'Psiphon · ${widget.presetRegion}'
              : ''),
    );
    for (final section in _psiphonSections) {
      for (final f in section.fields) {
        switch (f.kind) {
          case _AK.flag:
            _flags[f.key] = (_value(f.key) as bool?) ?? false;
            break;
          case _AK.choice:
            final v = '${_value(f.key) ?? ''}';
            _choices[f.key] = f.options.contains(v)
                ? v
                : (f.options.isEmpty ? '' : f.options.first);
            break;
          case _AK.text:
          case _AK.number:
            _ctrls[f.key] = TextEditingController(
              text: '${_value(f.key) ?? ''}',
            );
            break;
        }
      }
    }
  }

  @override
  void dispose() {
    _name.dispose();
    for (final c in _ctrls.values) {
      c.dispose();
    }
    super.dispose();
  }

  void _applyPreset(String name) {
    final preset = _psiphonPresets[name];
    if (preset == null) return;
    setState(() {
      preset.forEach((key, value) {
        if (_ctrls.containsKey(key)) {
          _ctrls[key]!.text = '$value';
        } else if (_flags.containsKey(key)) {
          _flags[key] = value == true;
        } else if (_choices.containsKey(key)) {
          _choices[key] = '$value';
        }
      });
      if (_name.text.trim().isEmpty) _name.text = name;
    });
  }

  String _choiceLabel(_AF f, String o) {
    if (f.key == 'egress_region') {
      return o.isEmpty
          ? tr('خودکار (بهترین سرور)', 'Auto (best server)')
          : '${_lanternFlag(o)} $o';
    }
    return o;
  }

  Widget _fieldWidget(_AF f) {
    final label = _uiFa ? f.fa : f.en;
    switch (f.kind) {
      case _AK.flag:
        return SwitchListTile(
          contentPadding: EdgeInsets.zero,
          title: Text(label),
          value: _flags[f.key] ?? false,
          onChanged: (v) => setState(() => _flags[f.key] = v),
        );
      case _AK.choice:
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Row(
            children: [
              SizedBox(
                width: 170,
                child: Text(
                  label,
                  style: const TextStyle(fontSize: 12, color: _textDim),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: DropdownButtonFormField<String>(
                  key: ValueKey('psi-choice-${f.key}-${_choices[f.key]}'),
                  initialValue: _choices[f.key],
                  isExpanded: true,
                  decoration: const InputDecoration(
                    contentPadding: EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 12,
                    ),
                  ),
                  items: f.options
                      .map(
                        (o) => DropdownMenuItem(
                          value: o,
                          child: Text(
                            _choiceLabel(f, o),
                            style: const TextStyle(fontSize: 12),
                          ),
                        ),
                      )
                      .toList(),
                  onChanged: (v) => setState(() => _choices[f.key] = v ?? ''),
                ),
              ),
            ],
          ),
        );
      case _AK.text:
      case _AK.number:
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: TextField(
            controller: _ctrls[f.key],
            keyboardType: f.kind == _AK.number
                ? TextInputType.number
                : TextInputType.text,
            decoration: InputDecoration(
              labelText: label,
              hintText: f.hint.isEmpty ? null : f.hint,
            ),
          ),
        );
    }
  }

  Future<void> _save() async {
    final name = _name.text.trim();
    if (name.isEmpty) {
      setState(() => _error = tr('نام پروفایل را وارد کنید', 'Enter a name'));
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    final data = <String, dynamic>{
      'id': widget.existing?.id ?? '',
      'name': name,
    };
    for (final section in _psiphonSections) {
      for (final f in section.fields) {
        switch (f.kind) {
          case _AK.flag:
            data[f.key] = _flags[f.key] ?? false;
            break;
          case _AK.choice:
            data[f.key] = _choices[f.key] ?? '';
            break;
          case _AK.number:
            data[f.key] = int.tryParse(_ctrls[f.key]?.text.trim() ?? '') ?? 0;
            break;
          case _AK.text:
            if (f.key == 'network_latency_multiplier') {
              data[f.key] =
                  double.tryParse(_ctrls[f.key]?.text.trim() ?? '') ?? 0.0;
            } else {
              data[f.key] = _ctrls[f.key]?.text.trim() ?? '';
            }
            break;
        }
      }
    }
    final profile = PsiphonProfileInfo(
      id: widget.existing?.id ?? '',
      name: name,
      data: data,
    );
    final saved = await widget.core.savePsiphonProfile(profile);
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
    return AlertDialog(
      backgroundColor: _panel,
      title: Text(
        widget.existing == null
            ? tr('پروفایل سایفون جدید', 'New Psiphon profile')
            : tr('ویرایش پروفایل سایفون', 'Edit Psiphon profile'),
      ),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _name,
                decoration: InputDecoration(
                  labelText: tr('نام پروفایل', 'Profile name'),
                  hintText: tr('مثلاً: آلمان سریع', 'e.g. Fast Germany'),
                ),
              ),
              const SizedBox(height: 12),
              Wrap(
                spacing: 8,
                runSpacing: 8,
                children: [
                  for (final preset in _psiphonPresets.keys)
                    ActionChip(
                      label: Text(preset),
                      onPressed: () => _applyPreset(preset),
                    ),
                ],
              ),
              const SizedBox(height: 8),
              for (final section in _psiphonSections)
                Padding(
                  padding: const EdgeInsets.only(top: 14),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Icon(section.icon, size: 18, color: _accent),
                          const SizedBox(width: 8),
                          Text(
                            _uiFa ? section.fa : section.en,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontWeight: FontWeight.w600,
                              fontSize: 14,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: 6),
                      for (final f in section.fields) _fieldWidget(f),
                    ],
                  ),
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
