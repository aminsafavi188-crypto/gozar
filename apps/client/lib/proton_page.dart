part of 'main.dart';

// ---------------------------------------------------------------------------
// Proton VPN engine page — account management (guest / Proton login with TOTP
// + human verification WebView), saved profiles, logical server catalog and
// live tunnel status/logs. Mirrors `crates/proton-core` and the Android
// ProtonSidecar / MultiVpnService integration.
// ---------------------------------------------------------------------------

const Map<String, dynamic> _protonDefaults = {
  'account_id': '',
  'server_id': '',
  'socks_port': 18190,
  'upstream_proxy_url': '',
  'transport': 'auto',
  'mtu': 1280,
};

String _protonStatusLabel(String status) => switch (status) {
  'connected' => tr('متصل', 'Connected'),
  'connecting' || 'starting' => tr('در حال اتصال', 'Connecting'),
  'failed' => tr('ناموفق', 'Failed'),
  _ => tr('قطع', 'Disconnected'),
};

String _protonAccountLabel(ProtonAccountInfo a) => a.name.trim().isEmpty
    ? (a.isGuest ? 'Proton Guest' : 'Proton Account')
    : a.name.trim();

String _protonProfileAccountLabel(
  ProtonProfileInfo p,
  List<ProtonAccountInfo> accounts,
) {
  final id = p.str('account_id').trim();
  if (id.isEmpty) {
    return accounts.isEmpty
        ? tr('حساب خودکار (اولین حساب)', 'Auto (first account)')
        : tr('حساب: اولین حساب', 'Account: first account');
  }
  final match = accounts.where((a) => a.id == id).firstOrNull;
  return match == null ? 'حساب: $id' : 'حساب: ${_protonAccountLabel(match)}';
}

String _protonProfileSummary(
  ProtonProfileInfo p,
  List<ProtonAccountInfo> accounts,
) {
  final parts = <String>[];
  parts.add(_protonProfileAccountLabel(p, accounts));
  final server = p.str('server_id').trim();
  parts.add(
    server.isEmpty ? tr('سرور: خودکار', 'Server: auto') : 'سرور: $server',
  );
  final port = p.num_('socks_port');
  parts.add('SOCKS ${port <= 0 ? 18190 : port}');
  final upstream = p.str('upstream_proxy_url').trim();
  final transport = p.str('transport').trim().toLowerCase();
  if (upstream.isNotEmpty) {
    parts.add(tr('حامل TCP', 'TCP underlay'));
  } else if (transport == 'tcp') {
    parts.add(tr('TCP مستقیم', 'Direct TCP'));
  }
  return parts.join(' · ');
}

class _ProtonPage extends StatefulWidget {
  const _ProtonPage({
    required this.core,
    this.onConnected,
    this.onDisconnected,
  });

  final VpnCoreService core;
  final VoidCallback? onConnected;
  final VoidCallback? onDisconnected;

  @override
  State<_ProtonPage> createState() => _ProtonPageState();
}

class _ProtonPageState extends State<_ProtonPage> {
  List<ProtonProfileInfo> _profiles = const [];
  List<ProtonAccountInfo> _accounts = const [];
  List<ProtonServerInfo> _servers = const [];
  Map<String, dynamic> _info = const {};
  String _logs = '';
  String _serverAccountId = '';
  String _serverQuery = '';
  String? _serversError;
  bool _serversLoading = false;
  bool _loading = true;
  bool _busy = false;
  bool _accountBusy = false;
  bool _polling = false;
  bool _wasConnected = false;
  String? _error;
  String? _accountsError;
  int _tab = 0;
  int _accountAuthMode = 0; // 0 guest, 1 Proton login
  int _serverLimit = 40;
  int _seq = 0;
  Timer? _timer;

  // TCP ping & sort state for direct WireGuardTCP servers.
  final Map<String, int> _tcpPings = {}; // id -> ms, -1 = timeout/unreachable
  bool _pinging = false;
  int _pingDone = 0;
  int _pingTotal = 0;
  int _pingRunId = 0;
  bool _onlyReachable = false;

  final _guestNameCtrl = TextEditingController();
  final _usernameCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  final _serverSearchCtrl = TextEditingController();

  String get _status => _info['status'] as String? ?? 'disconnected';
  bool get _connected => _status == 'connected';
  String get _activeProfileId => _info['active_profile'] as String? ?? '';
  ProtonAccountInfo? get _serverAccount =>
      _accounts.where((a) => a.id == _serverAccountId).firstOrNull;

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _poll());
  }

  @override
  void dispose() {
    _pingRunId++;
    _timer?.cancel();
    _guestNameCtrl.dispose();
    _usernameCtrl.dispose();
    _passwordCtrl.dispose();
    _serverSearchCtrl.dispose();
    super.dispose();
  }

  Future<int> _probeTcp(String host, int port) async {
    final sw = Stopwatch()..start();
    try {
      final sock = await Socket.connect(
        host,
        port,
        timeout: const Duration(milliseconds: 1600),
      );
      sw.stop();
      sock.destroy();
      return sw.elapsedMilliseconds.clamp(1, 9999);
    } catch (_) {
      return -1;
    }
  }

  void _stopPing() {
    if (!_pinging) return;
    _pingRunId++;
    setState(() => _pinging = false);
  }

  Future<void> _pingOneServer(ProtonServerInfo s) async {
    if (!s.hasTcp) return;
    final ms = await _probeTcp(s.tcpHost, s.tcpPort);
    if (!mounted) return;
    setState(() => _tcpPings[s.id] = ms);
  }

  Future<void> _pingAllServers(List<ProtonServerInfo> servers) async {
    final targets = servers.where((s) => s.hasTcp).toList();
    if (targets.isEmpty) {
      _showSnack(
        tr(
          'آدرس TCP سرورها هنوز بارگذاری نشده؛ دایرکتوری را به‌روزرسانی کن.',
          'No TCP endpoints loaded yet; refresh the directory.',
        ),
      );
      return;
    }
    final runId = ++_pingRunId;
    setState(() {
      _pinging = true;
      _pingDone = 0;
      _pingTotal = targets.length;
    });
    var nextIndex = 0;
    const concurrency = 24;
    final pendingUpdates = <String, int>{};
    Timer? flushTimer = Timer.periodic(const Duration(milliseconds: 150), (_) {
      if (!mounted || runId != _pingRunId || pendingUpdates.isEmpty) return;
      final batch = Map<String, int>.from(pendingUpdates);
      pendingUpdates.clear();
      setState(() => _tcpPings.addAll(batch));
    });

    Future<void> worker() async {
      while (mounted && runId == _pingRunId) {
        final idx = nextIndex++;
        if (idx >= targets.length) break;
        final s = targets[idx];
        final ms = await _probeTcp(s.tcpHost, s.tcpPort);
        if (!mounted || runId != _pingRunId) break;
        pendingUpdates[s.id] = ms;
        _pingDone++;
      }
    }

    try {
      await Future.wait(
        List.generate(
          targets.length < concurrency ? targets.length : concurrency,
          (_) => worker(),
        ),
      );
    } finally {
      flushTimer.cancel();
    }
    if (!mounted || runId != _pingRunId) return;
    setState(() {
      if (pendingUpdates.isNotEmpty) _tcpPings.addAll(pendingUpdates);
      _pinging = false;
    });
    final okCount = targets.where((s) => (_tcpPings[s.id] ?? 0) > 0).length;
    _showSnack(
      tr(
        'پینگ تمام شد: $okCount وصل از ${targets.length} سرور TCP',
        'Ping done: $okCount reachable of ${targets.length} TCP servers',
      ),
    );
  }

  Future<void> _connectDirectTcp(ProtonServerInfo s) async {
    if (_busy) return;
    if (_serverAccountId.isEmpty) {
      _showSnack(
        tr('اول یک حساب Proton انتخاب کن', 'Select a Proton account first'),
      );
      return;
    }
    final existing = _profiles
        .where(
          (p) =>
              p.name == 'Proton TCP Direct' ||
              (p.str('transport') == 'tcp' &&
                  p.str('upstream_proxy_url').trim().isEmpty),
        )
        .firstOrNull;
    final profile = ProtonProfileInfo(
      id: existing?.id ?? '',
      name: 'Proton TCP Direct',
      data: <String, dynamic>{
        ...?existing?.data,
        ..._protonDefaults,
        'account_id': _serverAccountId,
        'server_id': s.id,
        'socks_port': existing != null && existing.num_('socks_port') > 0
            ? existing.num_('socks_port')
            : 18190,
        'upstream_proxy_url': '',
        'transport': 'tcp',
        'mtu': existing != null && existing.num_('mtu') >= 576
            ? existing.num_('mtu')
            : 1280,
      },
    );
    final saved = await widget.core.saveProtonProfile(profile);
    if (!mounted) return;
    if (saved == null) {
      _showSnack(
        tr('ذخیره پروفایل TCP ناموفق بود', 'Could not save TCP profile'),
      );
      return;
    }
    await _refreshLive();
    if (!mounted) return;
    await _connectProfile(saved);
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
      final profiles = await widget.core.listProtonProfiles();
      final info = await widget.core.protonInfo();
      String logs = '';
      try {
        logs = await widget.core.protonLogs();
      } catch (_) {}
      List<ProtonAccountInfo> accounts = const [];
      String? accountsError;
      try {
        accounts = await widget.core.protonAccountList();
      } catch (e) {
        accountsError = _cleanError(e);
      }
      if (!mounted) return;
      setState(() {
        _profiles = profiles;
        _info = info;
        _logs = logs;
        _accounts = accounts;
        _accountsError = accountsError;
        _loading = false;
        _wasConnected = info['status'] == 'connected';
      });
      if (accounts.isNotEmpty) {
        final preferred =
            _serverAccountId.isNotEmpty &&
                accounts.any((a) => a.id == _serverAccountId)
            ? _serverAccountId
            : accounts.first.id;
        await _loadServers(preferred, _serverQuery);
      } else {
        if (mounted) {
          setState(() {
            _servers = const [];
            _serversLoading = false;
          });
        }
      }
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
      final profiles = await widget.core.listProtonProfiles();
      final info = await widget.core.protonInfo();
      String logs = '';
      try {
        logs = await widget.core.protonLogs();
      } catch (_) {}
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

  Future<void> _refreshAccounts() async {
    try {
      final accounts = await widget.core.protonAccountList();
      if (!mounted) return;
      setState(() {
        _accounts = accounts;
        _accountsError = null;
      });
      if (accounts.isNotEmpty && _serverAccountId.isEmpty) {
        await _loadServers(accounts.first.id, _serverQuery);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() => _accountsError = _cleanError(e));
    }
  }

  Future<void> _loadServers(String accountId, String query) async {
    if (accountId.trim().isEmpty) {
      if (mounted) {
        setState(() {
          _servers = const [];
          _serversLoading = false;
          _serversError = null;
        });
      }
      return;
    }
    setState(() {
      _serverAccountId = accountId;
      _serversLoading = true;
      _serversError = null;
      _serverLimit = 40;
    });
    try {
      final servers = await widget.core.protonAccountServers(
        accountId,
        query: query.trim(),
      );
      if (!mounted || _serverAccountId != accountId) return;
      setState(() {
        _servers = servers;
        _serversLoading = false;
      });
    } catch (e) {
      if (!mounted || _serverAccountId != accountId) return;
      setState(() {
        _serversError = _cleanError(e);
        _serversLoading = false;
      });
    }
  }

  Future<void> _poll() async {
    if (!mounted || _polling || _loading || _busy) return;
    if (!_connected && _status != 'connecting') return;
    _polling = true;
    try {
      final info = await widget.core.protonInfo();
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
        content: SingleChildScrollView(child: SelectableText(body)),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(tr('باشه', 'OK')),
          ),
        ],
      ),
    );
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

  Future<void> _connectProfile(ProtonProfileInfo p) async {
    if (_busy) return;
    final seq = ++_seq;
    setState(() {
      _busy = true;
      _error = null;
    });
    ConnectResult res;
    try {
      res = await widget.core.connectProton(p.id);
    } catch (e) {
      res = ConnectResult(ok: false, error: _cleanError(e));
    }
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (res.ok) {
      widget.onConnected?.call();
      _wasConnected = true;
      _showSnack(tr('اتصال Proton برقرار شد', 'Proton VPN connected'));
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

  Future<void> _disconnectProton() async {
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

  Future<void> _editProfile(ProtonProfileInfo? existing) async {
    final saved = await showDialog<ProtonProfileInfo>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _ProtonProfileDialog(
        core: widget.core,
        existing: existing,
        accounts: _accounts,
      ),
    );
    if (saved == null || !mounted) return;
    final profiles = await widget.core.listProtonProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
    _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
  }

  Future<void> _deleteProfile(ProtonProfileInfo p) async {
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
    await widget.core.deleteProtonProfile(p.id);
    final profiles = await widget.core.listProtonProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  void _showMessage(String text) => _showSnack(text);

  Future<String?> _askTotp() async {
    final ctrl = TextEditingController();
    final res = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text(tr('کد تأیید دومرحله‌ای', 'Two-factor code')),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              tr(
                'کد ۶ رقمی برنامهٔ احراز هویت Proton را وارد کن.',
                'Enter the 6-digit code from your Proton authenticator app.',
              ),
              style: const TextStyle(
                fontSize: 11.5,
                color: _textDim,
                height: 1.5,
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: ctrl,
              autofocus: true,
              keyboardType: TextInputType.number,
              maxLength: 6,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.center,
              decoration: const InputDecoration(hintText: '123456'),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(tr('انصراف', 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(ctrl.text.trim()),
            child: Text(tr('تأیید', 'Confirm')),
          ),
        ],
      ),
    );
    ctrl.dispose();
    return res;
  }

  Future<void> _handleAccountResult(
    Map<String, dynamic> initial, {
    String? successMessage,
  }) async {
    var current = initial;
    while (current['ok'] != true && current['state'] == 'waiting_totp') {
      final code = await _askTotp();
      if (code == null || code.isEmpty) {
        try {
          await widget.core.protonAccountCancel();
        } catch (_) {}
        _showSnack(
          tr('ورود دومرحله‌ای لغو شد', 'Two-factor sign-in cancelled'),
        );
        return;
      }
      if (!mounted) return;
      setState(() => _accountBusy = true);
      try {
        current = await widget.core.protonAccountTotp(code);
      } catch (e) {
        current = {'ok': false, 'error': _cleanError(e)};
      }
      if (!mounted) return;
      setState(() => _accountBusy = false);
    }
    if (!mounted) return;
    if (current['ok'] == true) {
      _showSnack(
        successMessage ?? tr('حساب Proton آماده شد', 'Proton account ready'),
      );
      _passwordCtrl.clear();
      await _refreshAccounts();
      await _refreshLive();
    } else {
      final err = current['error']?.toString() ?? 'unknown error';
      if (err.contains('cancelled')) {
        _showSnack(tr('عملیات لغو شد', 'Cancelled'));
      } else {
        await _showErrorDialog(
          tr('عملیات Proton ناموفق بود', 'Proton operation failed'),
          err,
        );
      }
    }
  }

  Future<void> _runAccountAction(
    Future<Map<String, dynamic>> Function() action, {
    String? successMessage,
  }) async {
    if (_accountBusy) return;
    setState(() => _accountBusy = true);
    Map<String, dynamic> res;
    try {
      res = await action();
    } catch (e) {
      res = {'ok': false, 'error': _cleanError(e)};
    }
    if (!mounted) return;
    setState(() => _accountBusy = false);
    await _handleAccountResult(res, successMessage: successMessage);
  }

  Future<void> _guestSignIn() async {
    final name = _guestNameCtrl.text.trim();
    await _runAccountAction(
      () => widget.core.protonAccountGuest(name: name),
      successMessage: tr(
        'حساب مهمان Proton ساخته شد',
        'Proton guest account created',
      ),
    );
    _guestNameCtrl.clear();
  }

  Future<void> _login() async {
    final username = _usernameCtrl.text.trim();
    final password = _passwordCtrl.text;
    if (username.isEmpty || password.isEmpty) {
      _showSnack(
        tr(
          'نام کاربری و رمز عبور Proton را وارد کن',
          'Enter your Proton username and password',
        ),
      );
      return;
    }
    await _runAccountAction(
      () => widget.core.protonAccountLogin(
        username: username,
        password: password,
      ),
      successMessage: tr('ورود به حساب Proton انجام شد', 'Signed in to Proton'),
    );
  }

  Future<void> _refreshAccount(ProtonAccountInfo a) async {
    await _runAccountAction(
      () => widget.core.protonAccountRefresh(a.id),
      successMessage: tr('اطلاعات حساب به‌روز شد', 'Account refreshed'),
    );
    if (!mounted) return;
    if (_serverAccountId == a.id) {
      await _loadServers(a.id, _serverQuery);
    }
  }

  Future<void> _logoutAccount(ProtonAccountInfo a) async {
    final choice = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text(tr('خروج از حساب', 'Sign out')),
        content: Text(
          tr(
            '«${_protonAccountLabel(a)}» را از Proton خارج کنم؟ خروج، نشست را در سرور باطل می‌کند؛ حذف محلی بدون اینترنت هم کار می‌کند.',
            'Sign out “${_protonAccountLabel(a)}” from Proton? Sign out revokes the session remotely; Remove local also works offline.',
          ),
          style: const TextStyle(height: 1.5),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(tr('انصراف', 'Cancel')),
          ),
          TextButton(
            onPressed: () => Navigator.of(ctx).pop('forget'),
            child: Text(tr('حذف محلی', 'Remove local')),
          ),
          FilledButton(
            style: FilledButton.styleFrom(backgroundColor: _red),
            onPressed: () => Navigator.of(ctx).pop('logout'),
            child: Text(tr('خروج', 'Sign out')),
          ),
        ],
      ),
    );
    if (choice == null || !mounted) return;
    setState(() => _accountBusy = true);
    Map<String, dynamic> res;
    try {
      res = await widget.core.protonAccountLogout(
        a.id,
        forget: choice == 'forget',
      );
    } catch (e) {
      res = {'ok': false, 'error': _cleanError(e)};
    }
    if (!mounted) return;
    setState(() => _accountBusy = false);
    if (res['ok'] == true) {
      _showSnack(tr('حساب حذف شد', 'Account removed'));
      if (_serverAccountId == a.id) {
        _serverAccountId = '';
        _servers = const [];
      }
      await _refreshAccounts();
    } else {
      await _showErrorDialog(
        tr('خروج ناموفق بود', 'Sign out failed'),
        res['error']?.toString() ?? 'unknown error',
      );
    }
  }

  Future<void> _chooseServer(String? nodeId) async {
    if (_serverAccountId.isEmpty || _accountBusy) return;
    setState(() => _accountBusy = true);
    Map<String, dynamic> res;
    try {
      res = await widget.core.protonAccountChoose(
        _serverAccountId,
        nodeId: nodeId,
      );
    } catch (e) {
      res = {'ok': false, 'error': _cleanError(e)};
    }
    if (!mounted) return;
    setState(() => _accountBusy = false);
    if (res['ok'] == true) {
      _showSnack(
        nodeId == null
            ? tr(
                'انتخاب سرور روی خودکار تنظیم شد',
                'Server selection set to auto',
              )
            : tr('سرور برای حساب انتخاب شد', 'Server selected for account'),
      );
      await _refreshAccounts();
    } else {
      await _showErrorDialog(
        tr('انتخاب سرور ناموفق بود', 'Server selection failed'),
        res['error']?.toString() ?? 'unknown error',
      );
    }
  }

  // ---- UI ------------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final compact = width < 600;
    final wide = width >= 900;
    final protonColor = _engineColor('proton');
    final logs = _logsSection(protonColor);
    final profiles = _profilesSection(protonColor);
    final accounts = _accountsSection(protonColor);
    final servers = _serversSection(protonColor);

    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 16 : 24, 8, compact ? 16 : 24, 32),
      children: [
        _EngineHeroBanner(
          kind: 'proton',
          title: 'Proton VPN',
          subtitle: tr(
            'خروجی WireGuard با حساب مهمان یا Proton، همراه حامل TCP برای شبکه‌های محدود.',
            'WireGuard exit via guest or Proton account, with TCP underlay.',
          ),
          statusState: _connected
              ? 'connected'
              : (_status == 'connecting' || _status == 'starting'
                    ? 'starting'
                    : (_status == 'failed' ? 'failed' : 'stopped')),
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
              onPressed: (_busy || _loading) ? null : _load,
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
        _statusCard(protonColor),
        const SizedBox(height: 12),
        if (wide) ...[
          profiles,
          const SizedBox(height: 16),
          accounts,
          const SizedBox(height: 16),
          servers,
          const SizedBox(height: 16),
          logs,
        ] else ...[
          _EngineTabs(
            tabs: [
              (
                label: tr('پروفایل‌ها', 'Profiles'),
                icon: Icons.vpn_key_outlined,
              ),
              (
                label: tr('حساب‌ها', 'Accounts'),
                icon: Icons.person_outline_rounded,
              ),
              (label: tr('سرورها', 'Servers'), icon: Icons.dns_outlined),
              (label: tr('لاگ‌ها', 'Logs'), icon: Icons.terminal_rounded),
            ],
            selected: _tab,
            onChanged: (i) => setState(() => _tab = i),
            color: protonColor,
          ),
          const SizedBox(height: 14),
          switch (_tab) {
            0 => profiles,
            1 => accounts,
            2 => servers,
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
          TextButton(onPressed: _load, child: Text(tr('تلاش مجدد', 'Retry'))),
        ],
      ),
    );
  }

  Widget _statusCard(Color protonColor) {
    final tint = _connected
        ? _green
        : (_status == 'connecting' || _status == 'starting'
              ? _amber
              : protonColor);
    final nodeName = _info['node_name'] as String? ?? '';
    final country = _info['country'] as String? ?? '';
    final city = _info['city'] as String? ?? '';
    final strategy = _info['strategy'] as String? ?? '';
    final port = (_info['port'] as num?)?.toInt() ?? 18190;
    final uptime = (_info['uptime_secs'] as num?)?.toInt() ?? 0;
    final err = _info['error'] as String?;
    final active = _profiles.where((p) => p.id == _activeProfileId).firstOrNull;
    final location = [
      city,
      country,
    ].where((s) => s.trim().isNotEmpty).join(' · ');
    final meta = [
      if (location.isNotEmpty) location,
      if (nodeName.isNotEmpty && active != null) nodeName,
      if (strategy.isNotEmpty) strategy,
      'SOCKS 127.0.0.1:$port',
    ].join(' · ');
    final title = active != null && active.name.isNotEmpty
        ? '${_protonStatusLabel(_status)} · ${active.name}'
        : _protonStatusLabel(_status);

    return _EngineStatusCard(
      tint: tint,
      icon: _connected ? Icons.shield_rounded : Icons.shield_outlined,
      connected: _connected,
      busy: _status == 'connecting' || _status == 'starting',
      title: title,
      subtitle: _connected
          ? (meta.isEmpty
                ? tr('تونل Proton فعال است', 'Proton tunnel active')
                : meta)
          : (nodeName.isEmpty
                ? tr('هیچ تونل Proton فعالی نیست', 'No active Proton tunnel')
                : nodeName),
      badges: [
        if (uptime > 0)
          _PillTag('${tr('مدت اتصال', 'Uptime')}: ${_fmtDuration(uptime)}'),
      ],
      footer: err != null && err.trim().isNotEmpty
          ? Text(
              err,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                color: _red,
                height: 1.4,
              ),
            )
          : null,
      actions: [
        if (_connected)
          OutlinedButton.icon(
            onPressed: _busy ? null : _disconnectProton,
            style: _engineOutlineButtonStyle(
              _red,
              foreground: _red,
              height: 36,
            ),
            icon: const Icon(Icons.power_settings_new_rounded, size: 16),
            label: Text(tr('قطع اتصال', 'Disconnect')),
          ),
        FilledButton.icon(
          onPressed: (_busy || _profiles.isEmpty)
              ? null
              : () => _connectProfile(_profiles.first),
          style: _enginePrimaryButtonStyle(protonColor, height: 36),
          icon: const Icon(Icons.play_arrow_rounded, size: 17),
          label: Text(tr('اتصال سریع', 'Quick connect')),
        ),
      ],
    );
  }

  Widget _profileTile(ProtonProfileInfo p, Color protonColor) {
    final active = _activeProfileId == p.id && _connected;
    final tint = active ? _green : protonColor;
    final tight = MediaQuery.sizeOf(context).width < 600;
    final connectBtn = tight
        ? IconButton(
            onPressed: _busy
                ? null
                : (active ? _disconnectProton : () => _connectProfile(p)),
            tooltip: active
                ? tr('قطع اتصال', 'Disconnect')
                : tr('اتصال', 'Connect'),
            icon: Icon(
              active
                  ? Icons.power_settings_new_rounded
                  : Icons.play_arrow_rounded,
              size: 18,
            ),
            style: IconButton.styleFrom(
              backgroundColor: tint,
              foregroundColor: const Color(0xFF0D1016),
              disabledBackgroundColor: tint.withValues(alpha: 0.3),
              minimumSize: const Size(36, 36),
              maximumSize: const Size(36, 36),
              padding: EdgeInsets.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
          )
        : FilledButton.icon(
            onPressed: _busy
                ? null
                : (active ? _disconnectProton : () => _connectProfile(p)),
            style: _enginePrimaryButtonStyle(tint, height: 36),
            icon: Icon(
              active
                  ? Icons.power_settings_new_rounded
                  : Icons.play_arrow_rounded,
              size: 16,
            ),
            label: Text(
              active ? tr('قطع', 'Disconnect') : tr('اتصال', 'Connect'),
            ),
          );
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
                child: Icon(Icons.shield_outlined, size: 18, color: tint),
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
                      _protonProfileSummary(p, _accounts),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10.5,
                        color: _textDim,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 6),
              _CompactIconAction(
                icon: Icons.edit_outlined,
                tooltip: tr('ویرایش', 'Edit'),
                onTap: _busy ? null : () => _editProfile(p),
              ),
              _CompactIconAction(
                icon: Icons.delete_outline_rounded,
                tooltip: tr('حذف', 'Delete'),
                color: _red,
                onTap: _busy ? null : () => _deleteProfile(p),
              ),
              const SizedBox(width: 4),
              connectBtn,
            ],
          ),
        ],
      ),
    );
  }

  Widget _profilesSection(Color protonColor) {
    return _SectionCard(
      icon: Icons.vpn_key_outlined,
      accentColor: protonColor,
      title: tr('پروفایل‌های Proton VPN', 'Proton VPN profiles'),
      subtitle: tr(
        'حساب، سرور و پورت SOCKS محلی در یک پروفایل',
        'Account, server and local SOCKS port in one profile',
      ),
      trailing: _PillTag('${_profiles.length}'),
      children: [
        Align(
          alignment: AlignmentDirectional.centerStart,
          child: FilledButton.tonalIcon(
            onPressed: () => _editProfile(null),
            style: _engineTonalButtonStyle(protonColor, height: 36),
            icon: const Icon(Icons.add_rounded, size: 16),
            label: Text(tr('پروفایل جدید', 'New profile')),
          ),
        ),
        const SizedBox(height: 10),
        if (_loading && _profiles.isEmpty)
          const Padding(
            padding: EdgeInsets.all(20),
            child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
          )
        else if (_profiles.isEmpty)
          _EmptyState(
            icon: Icons.vpn_key_off_outlined,
            color: protonColor,
            title: tr('هنوز پروفایل Proton نساخته‌ای', 'No Proton profile yet'),
            subtitle: tr(
              'برای شروع یک پروفایل جدید بساز.',
              'Create a new profile to get started.',
            ),
          )
        else
          for (final p in _profiles) _profileTile(p, protonColor),
      ],
    );
  }

  Widget _accountTile(ProtonAccountInfo a, Color protonColor) {
    final meta = [
      if (a.nodeName.isNotEmpty) a.nodeName,
      if (a.country.isNotEmpty)
        [a.city, a.country].where((s) => s.isNotEmpty).join(' · '),
      a.serverId?.isNotEmpty == true
          ? tr('سرور انتخابی', 'Pinned server')
          : tr('سرور خودکار', 'Auto server'),
      '${a.serverCount} ${tr('سرور', 'servers')}',
    ].join(' · ');
    final compactActionStyle = TextButton.styleFrom(
      foregroundColor: _textDim,
      visualDensity: VisualDensity.compact,
      padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
      minimumSize: const Size(0, 30),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      textStyle: const TextStyle(
        fontFamily: 'Peyda',
        fontSize: 10,
        fontWeight: FontWeight.w600,
      ),
    );
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.fromLTRB(12, 10, 12, 8),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.38),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                a.isGuest
                    ? Icons.person_outline_rounded
                    : Icons.verified_user_outlined,
                size: 17,
                color: protonColor,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  _protonAccountLabel(a),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              const SizedBox(width: 6),
              _PillTag(
                a.isGuest ? tr('مهمان', 'Guest') : 'Proton',
                color: protonColor,
              ),
            ],
          ),
          const SizedBox(height: 4),
          Text(
            meta,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontFamily: 'Peyda',
              fontSize: 10,
              color: _textDim,
              height: 1.4,
            ),
          ),
          const SizedBox(height: 4),
          Wrap(
            spacing: 2,
            runSpacing: 2,
            children: [
              TextButton.icon(
                onPressed: _accountBusy ? null : () => _refreshAccount(a),
                style: compactActionStyle,
                icon: const Icon(Icons.refresh_rounded, size: 14),
                label: Text(tr('به‌روزرسانی', 'Refresh')),
              ),
              TextButton.icon(
                onPressed: _accountBusy
                    ? null
                    : () {
                        setState(() => _tab = 2);
                        _loadServers(a.id, _serverQuery);
                      },
                style: compactActionStyle,
                icon: const Icon(Icons.dns_outlined, size: 14),
                label: Text(tr('انتخاب سرور', 'Choose server')),
              ),
              TextButton.icon(
                onPressed: _accountBusy ? null : () => _logoutAccount(a),
                style: compactActionStyle.copyWith(
                  foregroundColor: const WidgetStatePropertyAll(_red),
                ),
                icon: const Icon(Icons.logout_rounded, size: 14),
                label: Text(tr('خروج / حذف', 'Sign out / remove')),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _accountsSection(Color protonColor) {
    final noAccounts = _accounts.isEmpty;
    return _SectionCard(
      icon: Icons.person_outline_rounded,
      accentColor: protonColor,
      title: tr('حساب‌های Proton', 'Proton accounts'),
      subtitle: tr(
        'ورود مهمان یا ورود با حساب Proton',
        'Guest access or Proton Account sign-in',
      ),
      trailing: _PillTag('${_accounts.length}'),
      children: [
        Container(
          padding: const EdgeInsets.all(10),
          decoration: BoxDecoration(
            color: _amber.withValues(alpha: 0.08),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: _amber.withValues(alpha: 0.24)),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Icon(Icons.info_outline_rounded, size: 15, color: _amber),
              const SizedBox(width: 7),
              Expanded(
                child: Text(
                  tr(
                    'حساب مهمان بدون ثبت‌نام ساخته می‌شود؛ اگر Proton تأیید انسانی خواست، پازل verify.proton.me را کامل کن. ورود با حساب ممکن است کد TOTP بخواهد.',
                    'Guest needs no signup. If Proton asks for human verification, complete verify.proton.me yourself. Account sign-in may ask for a TOTP code.',
                  ),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    color: _textDim,
                    height: 1.45,
                  ),
                ),
              ),
            ],
          ),
        ),
        if (_accountsError != null) ...[
          const SizedBox(height: 8),
          Text(
            _accountsError!,
            style: const TextStyle(
              fontFamily: 'Peyda',
              fontSize: 10.5,
              color: _red,
              height: 1.4,
            ),
          ),
        ],
        const SizedBox(height: 10),
        if (noAccounts)
          _EmptyState(
            icon: Icons.person_off_outlined,
            color: protonColor,
            title: tr('هنوز حساب Proton نداری', 'No Proton account yet'),
            subtitle: tr(
              'از پایین یک حساب مهمان بساز یا وارد حساب Proton شو.',
              'Create a guest account or sign in below.',
            ),
          )
        else
          for (final a in _accounts) _accountTile(a, protonColor),
        const SizedBox(height: 12),
        _EngineTabs(
          tabs: [
            (label: tr('ورود مهمان', 'Guest'), icon: Icons.bolt_rounded),
            (
              label: tr('ورود با حساب Proton', 'Proton Account'),
              icon: Icons.login_rounded,
            ),
          ],
          selected: _accountAuthMode,
          onChanged: (i) => setState(() => _accountAuthMode = i),
          color: protonColor,
        ),
        const SizedBox(height: 10),
        if (_accountAuthMode == 0) ...[
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _guestNameCtrl,
                  decoration: InputDecoration(
                    isDense: true,
                    contentPadding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 11,
                    ),
                    prefixIcon: const Icon(Icons.badge_outlined, size: 17),
                    prefixIconConstraints: const BoxConstraints(
                      minWidth: 36,
                      minHeight: 36,
                    ),
                    hintText: tr(
                      'نام حساب (اختیاری)',
                      'Account name (optional)',
                    ),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton.icon(
                onPressed: _accountBusy ? null : _guestSignIn,
                style: _enginePrimaryButtonStyle(protonColor, height: 42),
                icon: _accountBusy
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.flash_on_rounded, size: 16),
                label: Text(tr('ساخت مهمان', 'Create guest')),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            tr(
              'بدون ثبت‌نام ساخته می‌شود و برای شروع سریع مناسب است.',
              'Created without signup — best for a quick start.',
            ),
            style: const TextStyle(
              fontFamily: 'Peyda',
              fontSize: 10,
              color: _textDim,
            ),
          ),
        ] else ...[
          TextField(
            controller: _usernameCtrl,
            textDirection: TextDirection.ltr,
            textAlign: TextAlign.left,
            decoration: InputDecoration(
              isDense: true,
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 11,
              ),
              prefixIcon: const Icon(Icons.alternate_email_rounded, size: 17),
              prefixIconConstraints: const BoxConstraints(
                minWidth: 36,
                minHeight: 36,
              ),
              hintText: tr(
                'نام کاربری یا ایمیل Proton',
                'Proton username or email',
              ),
            ),
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _passwordCtrl,
            obscureText: true,
            textDirection: TextDirection.ltr,
            textAlign: TextAlign.left,
            decoration: InputDecoration(
              isDense: true,
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 12,
                vertical: 11,
              ),
              prefixIcon: const Icon(Icons.lock_outline_rounded, size: 17),
              prefixIconConstraints: const BoxConstraints(
                minWidth: 36,
                minHeight: 36,
              ),
              hintText: tr('رمز عبور Proton', 'Proton password'),
            ),
          ),
          const SizedBox(height: 8),
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: FilledButton.icon(
              onPressed: _accountBusy ? null : _login,
              style: _enginePrimaryButtonStyle(protonColor, height: 38),
              icon: _accountBusy
                  ? const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.login_rounded, size: 16),
              label: Text(tr('ورود', 'Sign in')),
            ),
          ),
        ],
      ],
    );
  }

  Widget _serverTile(
    ProtonServerInfo s,
    ProtonAccountInfo? account,
    Color protonColor,
  ) {
    final ping = _tcpPings[s.id];
    final isOk = ping != null && ping > 0;
    final isFail = ping != null && ping < 0;
    final selected = account?.serverId == s.id;
    final pingColor = isOk
        ? (ping < 120
              ? _green
              : (ping < 280 ? _amber : const Color(0xFFFF8A65)))
        : (isFail ? _red : _textDim);
    final pingText = ping == null
        ? tr('پینگ', 'Ping')
        : (isOk ? '${ping}ms' : tr('قطع', 'Fail'));
    final compactSelectStyle = TextButton.styleFrom(
      foregroundColor: _textDim,
      padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 3),
      minimumSize: Size.zero,
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      textStyle: const TextStyle(
        fontFamily: 'Peyda',
        fontSize: 10,
        fontWeight: FontWeight.w700,
      ),
    );
    final connectStyle = FilledButton.styleFrom(
      backgroundColor: protonColor.withValues(alpha: 0.16),
      foregroundColor: protonColor,
      disabledBackgroundColor: protonColor.withValues(alpha: 0.08),
      disabledForegroundColor: protonColor.withValues(alpha: 0.45),
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 3),
      minimumSize: const Size(0, 30),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(9)),
      textStyle: const TextStyle(
        fontFamily: 'Peyda',
        fontSize: 10,
        fontWeight: FontWeight.w700,
      ),
    );
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.fromLTRB(10, 8, 10, 8),
      decoration: BoxDecoration(
        color: isOk
            ? Color.lerp(_panel2, _green, 0.05)
            : _panel2.withValues(alpha: 0.40),
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: selected
              ? protonColor.withValues(alpha: 0.50)
              : (isOk ? _green.withValues(alpha: 0.28) : _strokeSoft),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Container(
                width: 28,
                height: 28,
                decoration: BoxDecoration(
                  color: protonColor.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(9),
                ),
                child: Center(
                  child: Text(
                    _lanternFlag(s.country),
                    style: const TextStyle(fontFamily: 'Arad', fontSize: 15),
                  ),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      s.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    Text(
                      '${[s.city, s.country].where((x) => x.trim().isNotEmpty).join(' · ')} · ${tr('بار', 'load')} ${s.load}%',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10,
                        color: _textDim,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 6),
              InkWell(
                borderRadius: BorderRadius.circular(999),
                onTap: s.hasTcp ? () => _pingOneServer(s) : null,
                child: Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 3,
                  ),
                  decoration: BoxDecoration(
                    color: pingColor.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(
                      color: pingColor.withValues(alpha: 0.35),
                    ),
                  ),
                  child: Text(
                    pingText,
                    textDirection: TextDirection.ltr,
                    style: TextStyle(
                      fontFamily: 'Peyda',
                      fontSize: 10,
                      fontWeight: FontWeight.w700,
                      color: pingColor,
                    ),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Row(
            children: [
              Expanded(
                child: Text(
                  s.hasTcp
                      ? 'TCP ${s.tcpEndpointLabel}'
                      : tr('TCP نامشخص', 'TCP unknown'),
                  textDirection: TextDirection.ltr,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 10,
                    color: _textDim,
                  ),
                ),
              ),
              const SizedBox(width: 4),
              TextButton(
                style: compactSelectStyle,
                onPressed: _accountBusy || selected
                    ? null
                    : () => _chooseServer(s.id),
                child: Text(
                  selected
                      ? tr('انتخاب‌شده', 'Selected')
                      : tr('انتخاب', 'Select'),
                ),
              ),
              const SizedBox(width: 2),
              FilledButton.tonalIcon(
                style: connectStyle,
                onPressed: _busy || !s.hasTcp
                    ? null
                    : () => _connectDirectTcp(s),
                icon: const Icon(Icons.play_arrow_rounded, size: 14),
                label: Text(tr('اتصال TCP', 'Connect TCP')),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _serversSection(Color protonColor) {
    final q = _serverQuery.trim().toLowerCase();
    final matched = q.isEmpty
        ? _servers
        : _servers
              .where(
                (s) =>
                    s.name.toLowerCase().contains(q) ||
                    s.country.toLowerCase().contains(q) ||
                    s.city.toLowerCase().contains(q) ||
                    s.id.toLowerCase().contains(q) ||
                    s.tcpHost.toLowerCase().contains(q),
              )
              .toList();
    final reachableCount = matched
        .where((s) => (_tcpPings[s.id] ?? 0) > 0)
        .length;
    final testedCount = matched
        .where((s) => _tcpPings.containsKey(s.id))
        .length;
    final tcpCount = matched.where((s) => s.hasTcp).length;
    final filtered = _onlyReachable
        ? matched.where((s) => (_tcpPings[s.id] ?? 0) > 0).toList()
        : List<ProtonServerInfo>.from(matched);
    // Sort reachable servers to the top by latency (ascending), untested in middle, failed at bottom.
    filtered.sort((a, b) {
      final pa = _tcpPings[a.id];
      final pb = _tcpPings[b.id];
      final ra = pa == null ? 1 : (pa > 0 ? 0 : 2);
      final rb = pb == null ? 1 : (pb > 0 ? 0 : 2);
      if (ra != rb) return ra.compareTo(rb);
      if (ra == 0 && pa != pb) return pa!.compareTo(pb!);
      final loadCmp = a.load.compareTo(b.load);
      if (loadCmp != 0) return loadCmp;
      return a.name.compareTo(b.name);
    });
    final account = _serverAccount;
    final shown = filtered.take(_serverLimit).toList();
    final subtitle = _accounts.isEmpty
        ? tr(
            'اول یک حساب Proton بساز یا وارد شو.',
            'Create or sign in to a Proton account first.',
          )
        : tr(
            '${matched.length} سرور · دارای TCP: $tcpCount${testedCount > 0 ? ' · وصل: $reachableCount/$testedCount' : ''}',
            '${matched.length} servers · TCP: $tcpCount${testedCount > 0 ? ' · Reachable: $reachableCount/$testedCount' : ''}',
          );
    return _SectionCard(
      icon: Icons.dns_outlined,
      accentColor: protonColor,
      title: tr(
        'سرورهای TCP پروتون (اتصال مستقیم)',
        'Proton TCP servers (Direct)',
      ),
      subtitle: subtitle,
      trailing: IconButton(
        tooltip: tr('به‌روزرسانی فهرست', 'Refresh list'),
        onPressed: _serversLoading || _serverAccountId.isEmpty
            ? null
            : () => _loadServers(_serverAccountId, _serverQuery),
        icon: const Icon(Icons.refresh_rounded, size: 18),
        style: IconButton.styleFrom(
          backgroundColor: _panel2.withValues(alpha: 0.5),
          foregroundColor: _textDim,
          minimumSize: const Size(36, 36),
          maximumSize: const Size(36, 36),
          padding: EdgeInsets.zero,
        ),
      ),
      children: [
        if (_accounts.isEmpty)
          _EmptyState(
            icon: Icons.dns_outlined,
            color: protonColor,
            title: tr(
              'حسابی برای دریافت سرورها نیست',
              'No account to load servers',
            ),
            subtitle: tr(
              'از بخش حساب‌ها یک حساب مهمان بساز یا وارد شو.',
              'Create a guest account or sign in from the Accounts tab.',
            ),
          )
        else ...[
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              for (final a in _accounts)
                _EngineFilterPill(
                  label: _protonAccountLabel(a),
                  color: protonColor,
                  selected: _serverAccountId == a.id,
                  onTap: () => _loadServers(a.id, _serverQuery),
                ),
            ],
          ),
          const SizedBox(height: 8),
          TextField(
            controller: _serverSearchCtrl,
            decoration: _engineSearchDecoration(
              tr(
                'جستجوی کشور، شهر، نام یا IP…',
                'Search country, city, name or IP…',
              ),
              suffixIcon: _serverQuery.isEmpty
                  ? null
                  : IconButton(
                      tooltip: tr('پاک کردن جستجو', 'Clear search'),
                      icon: const Icon(Icons.close_rounded, size: 16),
                      padding: EdgeInsets.zero,
                      constraints: const BoxConstraints(
                        minWidth: 30,
                        minHeight: 30,
                      ),
                      onPressed: () {
                        _serverSearchCtrl.clear();
                        setState(() {
                          _serverQuery = '';
                          _serverLimit = 40;
                        });
                      },
                    ),
            ),
            onChanged: (v) => setState(() {
              _serverQuery = v;
              _serverLimit = 40;
            }),
            onSubmitted: (v) {
              if (_serverAccountId.isNotEmpty) {
                _loadServers(_serverAccountId, v);
              }
            },
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              FilledButton.tonalIcon(
                onPressed: _serversLoading || matched.isEmpty
                    ? null
                    : (_pinging ? _stopPing : () => _pingAllServers(matched)),
                style: _engineTonalButtonStyle(protonColor, height: 34),
                icon: Icon(
                  _pinging ? Icons.stop_rounded : Icons.bolt_rounded,
                  size: 15,
                ),
                label: Text(
                  _pinging
                      ? tr(
                          'توقف ($_pingDone/$_pingTotal)',
                          'Stop ($_pingDone/$_pingTotal)',
                        )
                      : tr('پینگ سریع همه', 'Fast ping all'),
                ),
              ),
              _EngineFilterPill(
                label: tr(
                  'فقط وصل‌ها ($reachableCount)',
                  'Reachable ($reachableCount)',
                ),
                color: _green,
                selected: _onlyReachable,
                onTap: () => setState(() => _onlyReachable = !_onlyReachable),
              ),
              _EngineFilterPill(
                label: tr('خودکار', 'Auto'),
                color: protonColor,
                selected: account?.serverId?.isNotEmpty != true,
                onTap: _accountBusy || _serverAccountId.isEmpty
                    ? null
                    : () => _chooseServer(null),
              ),
            ],
          ),
          if (_pinging && _pingTotal > 0) ...[
            const SizedBox(height: 8),
            ClipRRect(
              borderRadius: BorderRadius.circular(999),
              child: LinearProgressIndicator(
                minHeight: 3,
                value: (_pingDone / _pingTotal).clamp(0.0, 1.0),
                color: _green,
                backgroundColor: _strokeSoft,
              ),
            ),
          ],
          if (_serversError != null) ...[
            const SizedBox(height: 8),
            Text(
              _serversError!,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                color: _red,
                height: 1.4,
              ),
            ),
          ],
          const SizedBox(height: 8),
          if (_serversLoading)
            const Padding(
              padding: EdgeInsets.all(16),
              child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
            )
          else if (filtered.isEmpty)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 10),
              child: Text(
                _onlyReachable
                    ? tr(
                        'هنوز سرور وصلی پیدا نشده؛ اول «پینگ سریع همه» را بزن.',
                        'No reachable servers yet; run Fast ping all first.',
                      )
                    : tr('سروری پیدا نشد.', 'No server found.'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11.5,
                  color: _textDim,
                ),
              ),
            )
          else ...[
            for (final s in shown) _serverTile(s, account, protonColor),
            if (filtered.length > shown.length)
              Center(
                child: TextButton(
                  onPressed: () => setState(() => _serverLimit += 40),
                  child: Text(
                    tr(
                      'نمایش بیشتر (${filtered.length - shown.length})',
                      'Show more (${filtered.length - shown.length})',
                    ),
                  ),
                ),
              ),
          ],
        ],
      ],
    );
  }

  Widget _logsSection(Color protonColor) {
    return _SectionCard(
      icon: Icons.terminal_rounded,
      accentColor: protonColor,
      title: tr('لاگ‌های Proton', 'Proton logs'),
      subtitle: tr('خروجی زندهٔ سایدکار Proton', 'Live Proton sidecar output'),
      trailing: TextButton.icon(
        onPressed: _refreshLive,
        icon: const Icon(Icons.refresh_rounded, size: 15),
        label: Text(tr('به‌روزرسانی', 'Refresh')),
        style: TextButton.styleFrom(
          visualDensity: VisualDensity.compact,
          padding: const EdgeInsets.symmetric(horizontal: 8),
        ),
      ),
      children: [
        Container(
          width: double.infinity,
          constraints: const BoxConstraints(maxHeight: 300),
          padding: const EdgeInsets.all(11),
          decoration: BoxDecoration(
            color: const Color(0xFF07090F).withValues(alpha: 0.85),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _strokeSoft),
          ),
          child: SingleChildScrollView(
            child: SelectableText(
              _logs.trim().isEmpty
                  ? tr('لاگی موجود نیست', 'No log available')
                  : _logs,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.left,
              style: const TextStyle(
                fontFamily: 'monospace',
                fontSize: 10.5,
                height: 1.45,
                color: Color(0xFFB8C4D9),
              ),
            ),
          ),
        ),
      ],
    );
  }
}

class _ProtonProfileDialog extends StatefulWidget {
  const _ProtonProfileDialog({
    required this.core,
    required this.existing,
    required this.accounts,
  });

  final VpnCoreService core;
  final ProtonProfileInfo? existing;
  final List<ProtonAccountInfo> accounts;

  @override
  State<_ProtonProfileDialog> createState() => _ProtonProfileDialogState();
}

class _ProtonProfileDialogState extends State<_ProtonProfileDialog> {
  final _nameCtrl = TextEditingController();
  final _portCtrl = TextEditingController();
  final _upstreamCtrl = TextEditingController();
  final _mtuCtrl = TextEditingController();
  List<ProtonAccountInfo> _accounts = const [];
  List<ProtonServerInfo> _servers = const [];
  String _accountId = '';
  String _serverId = '';
  bool _loadingAccounts = true;
  bool _loadingServers = false;
  String? _error;
  bool _saving = false;

  @override
  void initState() {
    super.initState();
    final e = widget.existing;
    _nameCtrl.text = e?.name ?? '';
    final data = e?.data ?? _protonDefaults;
    _accountId = (data['account_id'] as String? ?? '').trim();
    _serverId = (data['server_id'] as String? ?? '').trim();
    final port = (data['socks_port'] as num?)?.toInt() ?? 18190;
    _portCtrl.text = '${port <= 0 ? 18190 : port}';
    _upstreamCtrl.text = (data['upstream_proxy_url'] as String? ?? '').trim();
    final mtu = (data['mtu'] as num?)?.toInt() ?? 1280;
    _mtuCtrl.text = '${(mtu >= 576 && mtu <= 1500) ? mtu : 1280}';
    _loadAccounts();
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _portCtrl.dispose();
    _upstreamCtrl.dispose();
    _mtuCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadAccounts() async {
    List<ProtonAccountInfo> accounts;
    try {
      accounts = await widget.core.protonAccountList();
    } catch (_) {
      accounts = widget.accounts;
    }
    if (!mounted) return;
    setState(() {
      _accounts = accounts;
      _loadingAccounts = false;
      if (_accountId.isNotEmpty && !accounts.any((a) => a.id == _accountId)) {
        _accountId = '';
      }
    });
    if (_accountId.isNotEmpty) {
      await _loadServers(_accountId);
    }
  }

  Future<void> _loadServers(String accountId) async {
    if (accountId.trim().isEmpty) {
      if (mounted) {
        setState(() {
          _servers = const [];
          _loadingServers = false;
        });
      }
      return;
    }
    setState(() {
      _loadingServers = true;
      _error = null;
    });
    try {
      final servers = await widget.core.protonAccountServers(accountId);
      if (!mounted || _accountId != accountId) return;
      setState(() {
        _servers = servers;
        _loadingServers = false;
        if (_serverId.isNotEmpty && !servers.any((s) => s.id == _serverId)) {
          // Keep the saved value visible even if the directory changed; the
          // backend will report selected_server_unavailable on connect.
        }
      });
    } catch (e) {
      if (!mounted || _accountId != accountId) return;
      setState(() {
        _servers = const [];
        _loadingServers = false;
        _error = e.toString().replaceFirst('Bad state: ', '');
      });
    }
  }

  Future<void> _save() async {
    if (_saving) return;
    final name = _nameCtrl.text.trim();
    final port = int.tryParse(_portCtrl.text.trim()) ?? 18190;
    if (port < 1 || port > 65535) {
      setState(
        () => _error = tr(
          'پورت باید بین ۱ تا ۶۵۵۳۵ باشد',
          'Port must be 1..65535',
        ),
      );
      return;
    }
    final mtuRaw = int.tryParse(_mtuCtrl.text.trim()) ?? 1280;
    final mtu = (mtuRaw >= 576 && mtuRaw <= 1500) ? mtuRaw : 1280;
    final upstream = _upstreamCtrl.text.trim();
    if (upstream.isNotEmpty &&
        !upstream.startsWith('socks5://') &&
        !upstream.startsWith('socks5h://')) {
      setState(
        () => _error = tr(
          'حامل بالادست باید socks5://host:port باشد',
          'Upstream must be socks5://host:port',
        ),
      );
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    final data = <String, dynamic>{
      ...?widget.existing?.data,
      if (widget.existing == null) ..._protonDefaults,
      'account_id': _accountId.trim(),
      'server_id': _serverId.trim(),
      'socks_port': port,
      'upstream_proxy_url': upstream,
      'mtu': mtu,
    };
    final profile = ProtonProfileInfo(
      id: widget.existing?.id ?? '',
      name: name.isEmpty ? 'Proton VPN' : name,
      data: data,
    );
    final saved = await widget.core.saveProtonProfile(profile);
    if (!mounted) return;
    setState(() => _saving = false);
    if (saved == null) {
      setState(
        () =>
            _error = tr('ذخیرهٔ پروفایل ناموفق بود', 'Could not save profile'),
      );
    } else {
      Navigator.of(context).pop(saved);
    }
  }

  @override
  Widget build(BuildContext context) {
    final accountValid =
        _accountId.isEmpty || _accounts.any((a) => a.id == _accountId)
        ? _accountId
        : '';
    final serverValid =
        _serverId.isEmpty || _servers.any((s) => s.id == _serverId)
        ? _serverId
        : '';
    return AlertDialog(
      backgroundColor: _panel,
      title: Text(
        tr(
          widget.existing == null
              ? 'پروفایل Proton جدید'
              : 'ویرایش پروفایل Proton',
          widget.existing == null
              ? 'New Proton profile'
              : 'Edit Proton profile',
        ),
      ),
      content: SizedBox(
        width: 460,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _nameCtrl,
                decoration: InputDecoration(
                  labelText: tr('نام پروفایل', 'Profile name'),
                  isDense: true,
                ),
              ),
              const SizedBox(height: 12),
              if (_loadingAccounts)
                const LinearProgressIndicator(minHeight: 2)
              else
                DropdownButtonFormField<String>(
                  key: ValueKey(
                    'proton-account-${_accounts.length}-$_accountId',
                  ),
                  initialValue: accountValid,
                  isExpanded: true,
                  decoration: InputDecoration(
                    labelText: tr('حساب Proton', 'Proton account'),
                    isDense: true,
                  ),
                  items: [
                    DropdownMenuItem(
                      value: '',
                      child: Text(
                        _accounts.isEmpty
                            ? tr('اولین حساب ذخیره‌شده', 'First saved account')
                            : tr(
                                'اولین حساب ذخیره‌شده (خودکار)',
                                'First saved account (auto)',
                              ),
                        style: const TextStyle(fontSize: 12),
                      ),
                    ),
                    for (final a in _accounts)
                      DropdownMenuItem(
                        value: a.id,
                        child: Text(
                          '${_protonAccountLabel(a)}${a.isGuest ? ' · ${tr('مهمان', 'guest')}' : ''}',
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                  ],
                  onChanged: (v) {
                    setState(() {
                      _accountId = v ?? '';
                      _serverId = '';
                      _servers = const [];
                    });
                    if (_accountId.isNotEmpty) _loadServers(_accountId);
                  },
                ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: DropdownButtonFormField<String>(
                      key: ValueKey(
                        'proton-server-${_servers.length}-$_serverId',
                      ),
                      initialValue: serverValid,
                      isExpanded: true,
                      decoration: InputDecoration(
                        labelText: tr('سرور منطقی', 'Logical server'),
                        isDense: true,
                      ),
                      items: [
                        DropdownMenuItem(
                          value: '',
                          child: Text(
                            tr(
                              'خودکار (کمترین بار)',
                              'Automatic (lowest load)',
                            ),
                            style: const TextStyle(fontSize: 12),
                          ),
                        ),
                        for (final s in _servers)
                          DropdownMenuItem(
                            value: s.id,
                            child: Text(
                              s.label,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(fontSize: 12),
                            ),
                          ),
                      ],
                      onChanged: (v) => setState(() => _serverId = v ?? ''),
                    ),
                  ),
                  if (_loadingServers)
                    const Padding(
                      padding: EdgeInsets.only(left: 8),
                      child: SizedBox(
                        width: 16,
                        height: 16,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      ),
                    ),
                ],
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _portCtrl,
                      keyboardType: TextInputType.number,
                      textDirection: TextDirection.ltr,
                      decoration: InputDecoration(
                        labelText: tr('پورت SOCKS محلی', 'Local SOCKS port'),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: TextField(
                      controller: _mtuCtrl,
                      keyboardType: TextInputType.number,
                      textDirection: TextDirection.ltr,
                      decoration: InputDecoration(
                        labelText: 'MTU (576..1500)',
                        isDense: true,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _upstreamCtrl,
                textDirection: TextDirection.ltr,
                textAlign: TextAlign.left,
                decoration: InputDecoration(
                  labelText: tr(
                    'حامل TCP بالادست (اختیاری)',
                    'Upstream TCP carrier (optional)',
                  ),
                  hintText: 'socks5://127.0.0.1:1819',
                  isDense: true,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                tr(
                  'در زنجیره (مثلاً Aether → Proton VPN یا VLESS → Proton VPN) این مقدار به‌صورت خودکار از hop قبلی گرفته می‌شود؛ این فیلد برای اتصال مستقیم/تک‌هاپ است. اگر خالی بماند، WireGuard روی UDP مستقیم کار می‌کند که در شبکه‌های ایران معمولاً مختل است.',
                  'In a chain (e.g. Aether → Proton VPN or VLESS → Proton VPN) this is supplied automatically by the previous hop; this field is for single-hop connections. If empty, WireGuard uses direct UDP, which is usually disrupted on Iranian networks.',
                ),
                style: const TextStyle(
                  fontSize: 10.5,
                  color: _textDim,
                  height: 1.45,
                ),
              ),
              if (_error != null) ...[
                const SizedBox(height: 10),
                Text(
                  _error!,
                  style: const TextStyle(
                    color: _red,
                    fontSize: 11.5,
                    height: 1.4,
                  ),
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
          child: Text(tr('ذخیره', 'Save')),
        ),
      ],
    );
  }
}
