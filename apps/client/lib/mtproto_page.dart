part of 'main.dart';

// ---------------------------------------------------------------------------
// Telegram MTProto Proxy finder & direct-ISP tester powered by
// `https://github.com/SoliSpirit/mtproto` (`verified.txt` / `all_proxies.txt`).
// Tests proxies directly on the underlying physical (non-VPN) Android network
// so results reflect real ISP reachability even while a VPN tunnel is active.
// ---------------------------------------------------------------------------

const String _mtprotoVerifiedUrl =
    'https://raw.githubusercontent.com/SoliSpirit/mtproto/master/verified.txt';
const String _mtprotoAllUrl =
    'https://raw.githubusercontent.com/SoliSpirit/mtproto/master/all_proxies.txt';
const MethodChannel _mtprotoChannel = MethodChannel('multivpn/vpn');

const Color _tgBlue = Color(0xFF2AABEE);
const Color _tgSky = Color(0xFF7DD3FC);
const Color _tgButtonFg = Color(0xFF061A26);

Color _mtprotoLatencyColor(int ms) =>
    ms < 120 ? _green : (ms < 280 ? _amber : const Color(0xFFFF8A65));

String _mtprotoClock(DateTime dt) =>
    '${dt.hour.toString().padLeft(2, '0')}:${dt.minute.toString().padLeft(2, '0')}';

ButtonStyle _mtprotoPrimaryButtonStyle() => FilledButton.styleFrom(
  backgroundColor: _tgBlue,
  foregroundColor: _tgButtonFg,
  disabledBackgroundColor: _tgBlue.withValues(alpha: 0.78),
  disabledForegroundColor: _tgButtonFg.withValues(alpha: 0.92),
  minimumSize: const Size(0, 50),
  padding: const EdgeInsets.symmetric(horizontal: 14),
  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
  textStyle: const TextStyle(
    fontFamily: 'Peyda',
    fontSize: 12,
    fontWeight: FontWeight.w800,
  ),
);

class _MtprotoPage extends StatefulWidget {
  const _MtprotoPage({required this.mixedPort, required this.proxyAvailable});

  final int mixedPort;
  final bool proxyAvailable;

  @override
  State<_MtprotoPage> createState() => _MtprotoPageState();
}

class _MtprotoPageState extends State<_MtprotoPage> {
  bool _useAll = false;
  bool? _loadedUseAll;
  bool _loading = false;
  bool _testing = false;
  bool _usedDirectNet = false;
  bool _onlyReachable = false;
  String? _error;
  String _query = '';
  DateTime? _lastUpdated;
  List<MtprotoProxy> _proxies = const [];
  final _searchCtrl = TextEditingController();

  @override
  void dispose() {
    _searchCtrl.dispose();
    super.dispose();
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(msg),
        behavior: SnackBarBehavior.floating,
        backgroundColor: _panel2,
      ),
    );
  }

  Future<String> _fetchText(String url) async {
    Future<String> attempt({required bool useProxy}) async {
      final client = HttpClient()
        ..connectionTimeout = const Duration(seconds: 10);
      if (useProxy && widget.proxyAvailable && widget.mixedPort > 0) {
        client.findProxy = (_) => 'PROXY 127.0.0.1:${widget.mixedPort}';
      } else {
        client.findProxy = (_) => 'DIRECT';
      }
      try {
        final req = await client
            .getUrl(Uri.parse(url))
            .timeout(const Duration(seconds: 12));
        final resp = await req.close().timeout(const Duration(seconds: 12));
        if (resp.statusCode != 200) {
          throw StateError('HTTP ${resp.statusCode}');
        }
        return await resp
            .transform(utf8.decoder)
            .join()
            .timeout(const Duration(seconds: 15));
      } finally {
        client.close(force: true);
      }
    }

    try {
      return await attempt(useProxy: widget.proxyAvailable);
    } catch (_) {
      return await attempt(useProxy: !widget.proxyAvailable);
    }
  }

  Future<void> _fetchAndTest() async {
    if (_loading || _testing) return;
    final requestedUseAll = _useAll;
    setState(() {
      _loading = true;
      _error = null;
    });
    final url = requestedUseAll ? _mtprotoAllUrl : _mtprotoVerifiedUrl;
    try {
      final raw = await _fetchText(url);
      final parsed = parseMtprotoProxyList(raw);
      if (parsed.isEmpty) {
        throw StateError(
          tr('هیچ پروکسی معتبری پیدا نشد', 'No valid proxies found'),
        );
      }
      if (!mounted) return;
      setState(() {
        _proxies = parsed;
        _loadedUseAll = requestedUseAll;
        _lastUpdated = DateTime.now();
        _loading = false;
      });
      await _testDirect(parsed);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = e.toString().replaceFirst('Bad state: ', '');
      });
    }
  }

  Future<void> _testDirect([List<MtprotoProxy>? override]) async {
    final source = override ?? _proxies;
    if (source.isEmpty || _testing || _loading) return;
    setState(() {
      _testing = true;
      _error = null;
    });
    try {
      final targets = source
          .map((p) => {'key': p.key, 'host': p.server, 'port': p.port})
          .toList();
      final res = await _mtprotoChannel.invokeMethod<dynamic>(
        'probe_direct_tcp_batch',
        {'targets': targets, 'timeout_ms': 1600},
      );
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      if (map['ok'] != true) {
        throw StateError(map['error']?.toString() ?? 'probe_failed');
      }
      final rawResults = map['results'] is Map
          ? Map<String, dynamic>.from(map['results'] as Map)
          : const {};
      final usedDirect = map['direct_network'] == true;
      final updated =
          source.map((p) {
            final v = rawResults[p.key];
            final ms = v is num ? v.toInt() : -1;
            return p.withLatency(ms);
          }).toList()..sort((a, b) {
            final ra = a.isReachable ? 0 : (a.latencyMs == null ? 1 : 2);
            final rb = b.isReachable ? 0 : (b.latencyMs == null ? 1 : 2);
            if (ra != rb) return ra.compareTo(rb);
            if (ra == 0) {
              return (a.latencyMs ?? 9999).compareTo(b.latencyMs ?? 9999);
            }
            return a.server.compareTo(b.server);
          });
      if (!mounted) return;
      setState(() {
        _proxies = updated;
        _usedDirectNet = usedDirect;
        _testing = false;
      });
      final okCount = updated.where((p) => p.isReachable).length;
      _snack(
        tr(
          'تست تمام شد: $okCount از ${updated.length} پروکسی در دسترس${usedDirect ? ' (شبکهٔ فیزیکی)' : ''}',
          'Done: $okCount of ${updated.length} proxies reachable${usedDirect ? ' (direct network)' : ''}',
        ),
      );
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _testing = false;
        _error = e.toString().replaceFirst('Bad state: ', '');
      });
    }
  }

  Future<void> _sendToTelegram(MtprotoProxy p) async {
    try {
      final res = await _mtprotoChannel.invokeMethod<dynamic>(
        'open_external_url',
        {'url': p.tgUrl, 'fallback': p.httpsUrl},
      );
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      if (map['ok'] != true) {
        await Clipboard.setData(ClipboardData(text: p.httpsUrl));
        _snack(
          tr(
            'تلگرام باز نشد؛ لینک کپی شد.',
            'Could not open Telegram; link copied.',
          ),
        );
      }
    } catch (_) {
      await Clipboard.setData(ClipboardData(text: p.httpsUrl));
      _snack(tr('لینک پروکسی کپی شد.', 'Proxy link copied.'));
    }
  }

  Future<void> _copyText(String text, String okMsg) async {
    await Clipboard.setData(ClipboardData(text: text));
    _snack(okMsg);
  }

  @override
  Widget build(BuildContext context) {
    final reachable = _proxies.where((p) => p.isReachable).toList();
    final top5 = reachable.take(5).toList();
    final rankByKey = <String, int>{
      for (var i = 0; i < top5.length; i++) top5[i].key: i + 1,
    };
    final bestMs = top5.isEmpty ? null : top5.first.latencyMs;
    final q = _query.trim().toLowerCase();
    final busy = _loading || _testing;
    final sourceChanged = _proxies.isNotEmpty && _loadedUseAll != _useAll;
    final hasResults = _proxies.isNotEmpty && !sourceChanged;
    final filtered = _proxies.where((p) {
      if (_onlyReachable && !_testing && !p.isReachable) return false;
      if (q.isEmpty) return true;
      return p.server.toLowerCase().contains(q) ||
          '${p.port}'.contains(q) ||
          p.kindBadge.toLowerCase().contains(q);
    }).toList();

    return LayoutBuilder(
      builder: (context, constraints) {
        final compact = constraints.maxWidth < 600;
        final wide = constraints.maxWidth >= 980;
        final hPad = compact ? 16.0 : 24.0;

        final hero = _buildHeroCard(
          busy: busy,
          sourceChanged: sourceChanged,
          hasResults: hasResults,
          reachableCount: reachable.length,
        );

        final summary = _proxies.isEmpty
            ? const SizedBox.shrink()
            : Padding(
                padding: const EdgeInsets.only(top: 14),
                child: _MtprotoSummaryCard(
                  total: _proxies.length,
                  reachable: reachable.length,
                  bestMs: bestMs,
                  directNetwork: _usedDirectNet,
                  updatedLabel: _lastUpdated == null
                      ? null
                      : tr(
                          'آخرین دریافت ${_mtprotoClock(_lastUpdated!)}',
                          'Updated ${_mtprotoClock(_lastUpdated!)}',
                        ),
                ),
              );

        final results = _proxies.isNotEmpty
            ? _buildListPanel(
                reachableCount: reachable.length,
                top5: top5,
                rankByKey: rankByKey,
                filtered: filtered,
                busy: busy,
              )
            : _MtprotoEmptyState(active: busy);

        final content = wide
            ? Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  SizedBox(
                    width: 360,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [hero, summary],
                    ),
                  ),
                  const SizedBox(width: 16),
                  Expanded(child: results),
                ],
              )
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [hero, summary, const SizedBox(height: 14), results],
              );

        return ListView(
          padding: EdgeInsets.fromLTRB(hPad, 8, hPad, 32),
          physics: const BouncingScrollPhysics(
            parent: AlwaysScrollableScrollPhysics(),
          ),
          children: [content],
        );
      },
    );
  }

  Widget _buildHeroCard({
    required bool busy,
    required bool sourceChanged,
    required bool hasResults,
    required int reachableCount,
  }) {
    final loadedCurrent = _proxies.isNotEmpty && _loadedUseAll == _useAll;
    final statusColor = busy
        ? _amber
        : sourceChanged
        ? _amber
        : loadedCurrent
        ? (reachableCount > 0 ? _green : _red)
        : _tgBlue;
    final statusLabel = _loading
        ? tr('در حال دریافت', 'Fetching')
        : _testing
        ? tr('در حال تست', 'Testing')
        : sourceChanged
        ? tr('نیاز به دریافت', 'Fetch needed')
        : loadedCurrent
        ? (reachableCount > 0
              ? tr('$reachableCount در دسترس', '$reachableCount reachable')
              : tr('بدون اتصال', 'None reachable'))
        : tr('آماده', 'Ready');

    final Widget primaryButton;
    if (busy) {
      primaryButton = SizedBox(
        width: double.infinity,
        child: FilledButton.icon(
          onPressed: null,
          style: _mtprotoPrimaryButtonStyle(),
          icon: SizedBox(
            width: 17,
            height: 17,
            child: CircularProgressIndicator(
              strokeWidth: 2.2,
              color: _tgButtonFg.withValues(alpha: 0.9),
            ),
          ),
          label: Text(
            _loading
                ? tr('در حال دریافت لیست…', 'Fetching list…')
                : tr('در حال تست روی نت واقعی…', 'Testing on real network…'),
          ),
        ),
      );
    } else if (hasResults) {
      primaryButton = Expanded(
        child: FilledButton.icon(
          onPressed: _testDirect,
          style: _mtprotoPrimaryButtonStyle(),
          icon: const Icon(Icons.radar_rounded, size: 18),
          label: Text(tr('تست مجدد', 'Retest')),
        ),
      );
    } else {
      primaryButton = Expanded(
        child: FilledButton.icon(
          onPressed: _fetchAndTest,
          style: _mtprotoPrimaryButtonStyle(),
          icon: const Icon(Icons.bolt_rounded, size: 19),
          label: Text(
            sourceChanged
                ? tr('دریافت لیست جدید و تست', 'Fetch new list & test')
                : tr('دریافت و تست با نت واقعی', 'Fetch & test direct'),
          ),
        ),
      );
    }

    final Widget actions;
    if (busy) {
      actions = primaryButton;
    } else {
      actions = Row(
        children: [
          primaryButton,
          if (hasResults) ...[
            const SizedBox(width: 8),
            SizedBox(
              height: 50,
              child: OutlinedButton.icon(
                onPressed: _fetchAndTest,
                style: OutlinedButton.styleFrom(
                  foregroundColor: Colors.white.withValues(alpha: 0.92),
                  backgroundColor: _panel2.withValues(alpha: 0.5),
                  side: const BorderSide(color: _stroke),
                  minimumSize: const Size(0, 50),
                  padding: const EdgeInsets.symmetric(horizontal: 12),
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(16),
                  ),
                  textStyle: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                icon: const Icon(Icons.sync_rounded, size: 16),
                label: Text(tr('لیست تازه', 'Fresh list')),
              ),
            ),
          ],
        ],
      );
    }

    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, _tgBlue, 0.14)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.22)!,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _tgBlue.withValues(alpha: 0.24)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.24),
            blurRadius: 24,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 46,
                height: 46,
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      _tgBlue.withValues(alpha: 0.30),
                      _tgBlue.withValues(alpha: 0.10),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(15),
                  border: Border.all(color: _tgBlue.withValues(alpha: 0.38)),
                ),
                child: const Icon(Icons.send_rounded, color: _tgSky, size: 22),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(
                          tr('پروکسی سریع تلگرام', 'Fast Telegram proxies'),
                          style: const TextStyle(
                            fontFamily: 'Arad',
                            fontSize: 17.5,
                            fontWeight: FontWeight.w800,
                            letterSpacing: -0.2,
                          ),
                        ),
                        _StatusPill(label: statusLabel, color: statusColor),
                      ],
                    ),
                    const SizedBox(height: 6),
                    Text(
                      tr(
                        'تست مستقیم روی شبکهٔ واقعی، حتی وقتی VPN روشن است',
                        'Direct test on your real network — even while VPN is on',
                      ),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        color: _textDim,
                        fontSize: 11.5,
                        height: 1.45,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 16),
          Text(
            tr('منبع لیست', 'List source'),
            style: const TextStyle(
              fontFamily: 'Peyda',
              fontSize: 10.5,
              fontWeight: FontWeight.w600,
              color: _textDim,
            ),
          ),
          const SizedBox(height: 8),
          Opacity(
            opacity: busy ? 0.55 : 1,
            child: IgnorePointer(
              ignoring: busy,
              child: _MtprotoSegmented(
                useAll: _useAll,
                onChanged: (v) => setState(() {
                  _useAll = v;
                  _error = null;
                }),
              ),
            ),
          ),
          if (sourceChanged && !busy) ...[
            const SizedBox(height: 8),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Icon(Icons.info_outline_rounded, size: 13, color: _amber),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    tr(
                      'برای اعمال منبع جدید، لیست را دوباره دریافت کن.',
                      'Fetch again to apply the new source.',
                    ),
                    style: TextStyle(
                      fontFamily: 'Peyda',
                      fontSize: 10,
                      height: 1.4,
                      color: _amber.withValues(alpha: 0.92),
                    ),
                  ),
                ),
              ],
            ),
          ],
          const SizedBox(height: 14),
          actions,
          if (busy) ...[
            const SizedBox(height: 12),
            ClipRRect(
              borderRadius: BorderRadius.circular(999),
              child: const LinearProgressIndicator(
                minHeight: 4,
                backgroundColor: _strokeSoft,
                valueColor: AlwaysStoppedAnimation<Color>(_tgBlue),
              ),
            ),
          ],
          if (_error != null) ...[
            const SizedBox(height: 12),
            _MtprotoErrorBanner(message: _error!, onRetry: _fetchAndTest),
          ],
        ],
      ),
    );
  }

  Widget _buildListPanel({
    required int reachableCount,
    required List<MtprotoProxy> top5,
    required Map<String, int> rankByKey,
    required List<MtprotoProxy> filtered,
    required bool busy,
  }) {
    final filterActive = _query.trim().isNotEmpty || _onlyReachable;
    final subtitle = filterActive
        ? tr(
            '${filtered.length} از ${_proxies.length} مورد',
            '${filtered.length} of ${_proxies.length} shown',
          )
        : tr('مرتب‌شده از سریع‌ترین', 'Sorted fastest first');

    return _SectionCard(
      icon: Icons.list_alt_rounded,
      accentColor: _tgBlue,
      title: tr('لیست پروکسی‌ها', 'Proxy list'),
      subtitle: subtitle,
      trailing: top5.isEmpty
          ? _PillTag('${_proxies.length}')
          : TextButton.icon(
              onPressed: () => _copyText(
                top5.map((p) => p.httpsUrl).join('\n'),
                tr('لینک ۵ پروکسی برتر کپی شد', 'Top 5 proxy links copied'),
              ),
              style: TextButton.styleFrom(
                foregroundColor: _tgSky,
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
                minimumSize: Size.zero,
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                visualDensity: VisualDensity.compact,
              ),
              icon: const Icon(Icons.copy_all_rounded, size: 15),
              label: Text(
                tr('کپی ۵ برتر', 'Copy top 5'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ),
      children: [
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: _searchCtrl,
                enabled: !busy,
                style: const TextStyle(fontFamily: 'Peyda', fontSize: 11.5),
                decoration: InputDecoration(
                  isDense: true,
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 11,
                  ),
                  prefixIcon: const Icon(Icons.search_rounded, size: 18),
                  prefixIconConstraints: const BoxConstraints(
                    minWidth: 36,
                    minHeight: 36,
                  ),
                  suffixIcon: _query.trim().isEmpty
                      ? null
                      : IconButton(
                          tooltip: tr('پاک کردن جستجو', 'Clear search'),
                          padding: EdgeInsets.zero,
                          iconSize: 16,
                          constraints: const BoxConstraints(
                            minWidth: 32,
                            minHeight: 32,
                          ),
                          onPressed: () {
                            _searchCtrl.clear();
                            setState(() => _query = '');
                          },
                          icon: const Icon(Icons.close_rounded),
                        ),
                  hintText: tr('جستجوی IP یا پورت…', 'Search IP or port…'),
                ),
                onChanged: (v) => setState(() => _query = v),
              ),
            ),
            const SizedBox(width: 8),
            _MtprotoReachableFilter(
              count: reachableCount,
              selected: _onlyReachable,
              enabled: !busy,
              onTap: () => setState(() => _onlyReachable = !_onlyReachable),
            ),
          ],
        ),
        const SizedBox(height: 12),
        if (filtered.isEmpty)
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 18),
            child: Column(
              children: [
                const Icon(Icons.search_off_rounded, size: 28, color: _textDim),
                const SizedBox(height: 8),
                Text(
                  tr(
                    'پروکسی‌ای با این فیلتر پیدا نشد',
                    'No proxies match this filter',
                  ),
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11.5,
                    color: _textDim,
                  ),
                ),
                const SizedBox(height: 4),
                TextButton(
                  onPressed: () {
                    _searchCtrl.clear();
                    setState(() {
                      _query = '';
                      _onlyReachable = false;
                    });
                  },
                  child: Text(tr('پاک کردن فیلتر', 'Clear filter')),
                ),
              ],
            ),
          )
        else
          for (var i = 0; i < filtered.length; i++)
            Padding(
              padding: EdgeInsets.only(top: i == 0 ? 0 : 8),
              child: _MtprotoProxyTile(
                proxy: filtered[i],
                rank: rankByKey[filtered[i].key],
                testing: _testing,
                onCopy: () => _copyText(
                  filtered[i].httpsUrl,
                  tr('لینک پروکسی کپی شد', 'Proxy link copied'),
                ),
                onTelegram: () => _sendToTelegram(filtered[i]),
              ),
            ),
      ],
    );
  }
}

class _MtprotoSegmented extends StatelessWidget {
  const _MtprotoSegmented({required this.useAll, required this.onChanged});

  final bool useAll;
  final ValueChanged<bool> onChanged;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(4),
      decoration: BoxDecoration(
        color: _bgDeep.withValues(alpha: 0.55),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _strokeSoft),
      ),
      child: Row(
        children: [
          Expanded(
            child: _MtprotoSegmentOption(
              label: tr('تأییدشده', 'Verified'),
              icon: Icons.verified_rounded,
              selected: !useAll,
              onTap: () => onChanged(false),
            ),
          ),
          const SizedBox(width: 4),
          Expanded(
            child: _MtprotoSegmentOption(
              label: tr('همهٔ پروکسی‌ها', 'All proxies'),
              icon: Icons.public_rounded,
              selected: useAll,
              onTap: () => onChanged(true),
            ),
          ),
        ],
      ),
    );
  }
}

class _MtprotoSegmentOption extends StatelessWidget {
  const _MtprotoSegmentOption({
    required this.label,
    required this.icon,
    required this.selected,
    required this.onTap,
  });

  final String label;
  final IconData icon;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = selected ? _tgSky : _textDim;
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(10),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 9),
          decoration: BoxDecoration(
            color: selected
                ? _tgBlue.withValues(alpha: 0.20)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(
              color: selected
                  ? _tgBlue.withValues(alpha: 0.48)
                  : Colors.transparent,
            ),
          ),
          child: Row(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              Icon(icon, size: 14, color: color),
              const SizedBox(width: 6),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11,
                    fontWeight: selected ? FontWeight.w700 : FontWeight.w600,
                    color: selected ? Colors.white : _textDim,
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _MtprotoSummaryCard extends StatelessWidget {
  const _MtprotoSummaryCard({
    required this.total,
    required this.reachable,
    required this.bestMs,
    required this.directNetwork,
    required this.updatedLabel,
  });

  final int total;
  final int reachable;
  final int? bestMs;
  final bool directNetwork;
  final String? updatedLabel;

  @override
  Widget build(BuildContext context) {
    final bestColor = bestMs == null ? _textDim : _mtprotoLatencyColor(bestMs!);
    final hasMeta = directNetwork || updatedLabel != null;
    return Container(
      padding: const EdgeInsets.fromLTRB(14, 14, 14, 12),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, _tgBlue, 0.06)!,
            _panel.withValues(alpha: 0.9),
          ],
        ),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        children: [
          IntrinsicHeight(
            child: Row(
              children: [
                Expanded(
                  child: _MtprotoStatCell(
                    icon: Icons.dns_rounded,
                    color: _tgSky,
                    label: tr('کل', 'Total'),
                    value: '$total',
                  ),
                ),
                const _MtprotoVerticalDivider(),
                Expanded(
                  child: _MtprotoStatCell(
                    icon: Icons.check_circle_rounded,
                    color: reachable > 0 ? _green : _textDim,
                    label: tr('در دسترس', 'Reachable'),
                    value: '$reachable',
                    valueColor: reachable > 0 ? _green : _textDim,
                  ),
                ),
                const _MtprotoVerticalDivider(),
                Expanded(
                  child: _MtprotoStatCell(
                    icon: Icons.speed_rounded,
                    color: bestColor,
                    label: tr('بهترین پینگ', 'Best ping'),
                    value: bestMs == null ? '—' : '$bestMs',
                    unit: bestMs == null ? null : 'ms',
                    valueColor: bestMs == null ? _textDim : bestColor,
                  ),
                ),
              ],
            ),
          ),
          if (hasMeta) ...[
            const SizedBox(height: 12),
            Container(height: 1, color: _strokeSoft),
            const SizedBox(height: 9),
            Wrap(
              spacing: 12,
              runSpacing: 6,
              children: [
                if (directNetwork)
                  Tooltip(
                    message: tr('خارج از تونل VPN', 'Outside the VPN tunnel'),
                    child: _MtprotoMetaTag(
                      icon: Icons.wifi_tethering_rounded,
                      label: tr('شبکهٔ فیزیکی', 'Physical network'),
                      color: _green,
                    ),
                  ),
                if (updatedLabel != null)
                  _MtprotoMetaTag(
                    icon: Icons.schedule_rounded,
                    label: updatedLabel!,
                    color: _textDim,
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _MtprotoVerticalDivider extends StatelessWidget {
  const _MtprotoVerticalDivider();

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 1,
      margin: const EdgeInsets.symmetric(horizontal: 8),
      color: _strokeSoft,
    );
  }
}

class _MtprotoStatCell extends StatelessWidget {
  const _MtprotoStatCell({
    required this.icon,
    required this.color,
    required this.label,
    required this.value,
    this.unit,
    this.valueColor,
  });

  final IconData icon;
  final Color color;
  final String label;
  final String value;
  final String? unit;
  final Color? valueColor;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Icon(icon, size: 13, color: color),
            const SizedBox(width: 5),
            Flexible(
              child: Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10,
                  fontWeight: FontWeight.w600,
                  color: _textDim,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 7),
        Text.rich(
          TextSpan(
            children: [
              TextSpan(
                text: value,
                style: TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 17,
                  fontWeight: FontWeight.w800,
                  height: 1.1,
                  color: valueColor ?? Colors.white.withValues(alpha: 0.95),
                ),
              ),
              if (unit != null)
                TextSpan(
                  text: ' $unit',
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    fontWeight: FontWeight.w600,
                    color: color,
                  ),
                ),
            ],
          ),
          textDirection: unit != null ? TextDirection.ltr : null,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
      ],
    );
  }
}

class _MtprotoMetaTag extends StatelessWidget {
  const _MtprotoMetaTag({
    required this.icon,
    required this.label,
    required this.color,
  });

  final IconData icon;
  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 13, color: color),
        const SizedBox(width: 5),
        Flexible(
          child: Text(
            label,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontFamily: 'Peyda',
              fontSize: 10,
              fontWeight: FontWeight.w600,
              color: color,
            ),
          ),
        ),
      ],
    );
  }
}

class _MtprotoErrorBanner extends StatelessWidget {
  const _MtprotoErrorBanner({required this.message, required this.onRetry});

  final String message;
  final VoidCallback onRetry;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 10, 8, 10),
      decoration: BoxDecoration(
        color: _red.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _red.withValues(alpha: 0.34)),
      ),
      child: Row(
        children: [
          const Icon(Icons.error_outline_rounded, size: 17, color: _red),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              message,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 11,
                color: _red,
                height: 1.45,
              ),
            ),
          ),
          const SizedBox(width: 4),
          TextButton(
            onPressed: onRetry,
            style: TextButton.styleFrom(
              foregroundColor: _red,
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
              minimumSize: Size.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
            ),
            child: Text(
              tr('تلاش مجدد', 'Retry'),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MtprotoEmptyState extends StatelessWidget {
  const _MtprotoEmptyState({this.active = false});

  final bool active;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 30),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            _panel.withValues(alpha: 0.88),
            Color.lerp(_panel, _bgDeep, 0.22)!,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 58,
            height: 58,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  _tgBlue.withValues(alpha: active ? 0.26 : 0.18),
                  _tgBlue.withValues(alpha: 0.06),
                ],
              ),
              borderRadius: BorderRadius.circular(18),
              border: Border.all(color: _tgBlue.withValues(alpha: 0.26)),
            ),
            child: Icon(
              active ? Icons.radar_rounded : Icons.send_rounded,
              color: _tgSky,
              size: 26,
            ),
          ),
          const SizedBox(height: 14),
          Text(
            tr('هنوز لیستی دریافت نشده', 'No list loaded yet'),
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 15,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 6),
          ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 360),
            child: Text(
              tr(
                'لیست را بگیر، روی شبکهٔ مستقیم دستگاه تست کن و سریع‌ترین‌ها را با یک لمس به تلگرام بفرست.',
                'Fetch the list, test directly on your device network, and send the fastest proxies to Telegram in one tap.',
              ),
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 11,
                color: _textDim,
                height: 1.55,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _MtprotoReachableFilter extends StatelessWidget {
  const _MtprotoReachableFilter({
    required this.count,
    required this.selected,
    required this.enabled,
    required this.onTap,
  });

  final int count;
  final bool selected;
  final bool enabled;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = selected ? _green : _textDim;
    return Opacity(
      opacity: enabled ? 1 : 0.55,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: enabled ? onTap : null,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            curve: Curves.easeOutCubic,
            height: 44,
            padding: const EdgeInsets.symmetric(horizontal: 10),
            decoration: BoxDecoration(
              color: selected
                  ? _green.withValues(alpha: 0.14)
                  : _panel2.withValues(alpha: 0.5),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(
                color: selected ? _green.withValues(alpha: 0.5) : _strokeSoft,
              ),
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(
                  selected
                      ? Icons.check_circle_rounded
                      : Icons.radio_button_unchecked_rounded,
                  size: 14,
                  color: color,
                ),
                const SizedBox(width: 5),
                Text(
                  tr('فقط وصل ($count)', 'OK ($count)'),
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    fontWeight: FontWeight.w700,
                    color: selected ? _green : _textDim,
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _MtprotoProxyTile extends StatelessWidget {
  const _MtprotoProxyTile({
    required this.proxy,
    required this.rank,
    required this.testing,
    required this.onCopy,
    required this.onTelegram,
  });

  final MtprotoProxy proxy;
  final int? rank;
  final bool testing;
  final VoidCallback onCopy;
  final VoidCallback onTelegram;

  @override
  Widget build(BuildContext context) {
    final ms = proxy.latencyMs;
    final reachable = proxy.isReachable;
    final failed = proxy.isFailed;
    final statusColor = reachable
        ? _mtprotoLatencyColor(ms!)
        : failed
        ? _red
        : testing
        ? _amber
        : _textDim;
    final statusLabel = reachable
        ? '$ms ms'
        : failed
        ? tr('قطع', 'Fail')
        : testing
        ? tr('در حال تست…', 'Testing…')
        : tr('تست‌نشده', 'Untested');
    final highlighted = rank != null;

    return Container(
      padding: const EdgeInsets.fromLTRB(10, 10, 6, 10),
      decoration: BoxDecoration(
        gradient: highlighted
            ? LinearGradient(
                begin: AlignmentDirectional.centerStart,
                end: AlignmentDirectional.centerEnd,
                colors: [
                  Color.lerp(_panel2, _green, 0.10)!,
                  _panel2.withValues(alpha: 0.38),
                ],
              )
            : null,
        color: highlighted ? null : _panel2.withValues(alpha: 0.36),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: highlighted ? _green.withValues(alpha: 0.32) : _strokeSoft,
        ),
      ),
      child: Row(
        children: [
          _MtprotoLeadingBadge(
            rank: rank,
            reachable: reachable,
            failed: failed,
            testing: testing,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: Text(
                    proxy.endpointLabel,
                    textDirection: TextDirection.ltr,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 12.5,
                      fontWeight: FontWeight.w700,
                      color: failed
                          ? Colors.white.withValues(alpha: 0.68)
                          : Colors.white.withValues(alpha: 0.96),
                    ),
                  ),
                ),
                const SizedBox(height: 4),
                Row(
                  children: [
                    Flexible(
                      child: Text(
                        proxy.kindBadge,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Peyda',
                          fontSize: 10,
                          fontWeight: FontWeight.w600,
                          color: _textDim,
                        ),
                      ),
                    ),
                    const SizedBox(width: 6),
                    Container(
                      width: 4,
                      height: 4,
                      decoration: BoxDecoration(
                        color: statusColor,
                        shape: BoxShape.circle,
                      ),
                    ),
                    const SizedBox(width: 5),
                    Flexible(
                      flex: 2,
                      child: Text(
                        statusLabel,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        textDirection: reachable ? TextDirection.ltr : null,
                        style: TextStyle(
                          fontFamily: 'Peyda',
                          fontSize: 10,
                          fontWeight: FontWeight.w700,
                          color: statusColor,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
          const SizedBox(width: 4),
          IconButton(
            tooltip: tr('کپی لینک', 'Copy link'),
            onPressed: onCopy,
            style: IconButton.styleFrom(
              foregroundColor: _textDim,
              minimumSize: const Size(34, 34),
              maximumSize: const Size(34, 34),
              padding: EdgeInsets.zero,
              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              visualDensity: VisualDensity.compact,
            ),
            icon: const Icon(Icons.copy_rounded, size: 16),
          ),
          const SizedBox(width: 4),
          _MtprotoTelegramButton(onTap: onTelegram),
        ],
      ),
    );
  }
}

class _MtprotoLeadingBadge extends StatelessWidget {
  const _MtprotoLeadingBadge({
    required this.rank,
    required this.reachable,
    required this.failed,
    required this.testing,
  });

  final int? rank;
  final bool reachable;
  final bool failed;
  final bool testing;

  @override
  Widget build(BuildContext context) {
    if (rank != null) {
      return Container(
        width: 30,
        height: 30,
        alignment: Alignment.center,
        decoration: BoxDecoration(
          color: _green.withValues(alpha: 0.16),
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: _green.withValues(alpha: 0.34)),
        ),
        child: Text(
          '#$rank',
          textDirection: TextDirection.ltr,
          style: const TextStyle(
            fontFamily: 'Peyda',
            fontSize: 10.5,
            fontWeight: FontWeight.w800,
            color: _green,
          ),
        ),
      );
    }
    final Color color;
    final IconData icon;
    if (reachable) {
      color = _green;
      icon = Icons.check_rounded;
    } else if (failed) {
      color = _red;
      icon = Icons.close_rounded;
    } else if (testing) {
      color = _amber;
      icon = Icons.more_horiz_rounded;
    } else {
      color = _textDim;
      icon = Icons.remove_rounded;
    }
    return Container(
      width: 30,
      height: 30,
      alignment: Alignment.center,
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withValues(alpha: 0.24)),
      ),
      child: Icon(icon, size: 16, color: color),
    );
  }
}

class _MtprotoTelegramButton extends StatelessWidget {
  const _MtprotoTelegramButton({required this.onTap});

  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(12),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: Container(
          height: 34,
          padding: const EdgeInsets.symmetric(horizontal: 10),
          decoration: BoxDecoration(
            color: _tgBlue.withValues(alpha: 0.15),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: _tgBlue.withValues(alpha: 0.34)),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(Icons.send_rounded, size: 13, color: _tgSky),
              const SizedBox(width: 5),
              Text(
                tr('تلگرام', 'Telegram'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                  color: _tgSky,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
