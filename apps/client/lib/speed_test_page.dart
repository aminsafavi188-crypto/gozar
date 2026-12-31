part of 'main.dart';

// ---------------------------------------------------------------------------
// Speed test page — real ping / jitter / download / upload measurement with
// live gauge, sparklines, server metadata, tunnel vs. direct route selection
// and persisted history. Uses `lib/core/speed_test.dart`.
// ---------------------------------------------------------------------------

const Color _stTeal = Color(0xFF2DD4BF);
const Color _stBlue = Color(0xFF60A5FA);
const Color _stViolet = Color(0xFFC084FC);

String _stSpeed(double? mbps) {
  if (mbps == null) return '—';
  if (mbps >= 1000) return mbps.toStringAsFixed(0);
  if (mbps >= 100) return mbps.toStringAsFixed(0);
  if (mbps >= 10) return mbps.toStringAsFixed(1);
  return mbps.toStringAsFixed(2);
}

String _stMs(double? ms) {
  if (ms == null) return '—';
  if (ms >= 100) return ms.toStringAsFixed(0);
  return ms.toStringAsFixed(0);
}

String _stTick(double value) {
  if (value == 0) return '0';
  if (value >= 100) return value.round().toString();
  if (value >= 10) return value.toStringAsFixed(0);
  return value.toStringAsFixed(1);
}

String _stPhaseLabel(SpeedTestPhase phase) => switch (phase) {
  SpeedTestPhase.idle => tr('آماده', 'Ready'),
  SpeedTestPhase.latency => tr('پینگ', 'Ping'),
  SpeedTestPhase.download => tr('دانلود', 'Download'),
  SpeedTestPhase.upload => tr('آپلود', 'Upload'),
  SpeedTestPhase.done => tr('نتیجه', 'Result'),
  SpeedTestPhase.cancelled => tr('لغو شد', 'Cancelled'),
  SpeedTestPhase.failed => tr('خطا', 'Failed'),
};

class _SpeedTestPage extends StatefulWidget {
  const _SpeedTestPage({
    required this.connected,
    required this.proxyAvailable,
    required this.connectionLabel,
    required this.mixedPort,
  });

  final bool connected;
  final bool proxyAvailable;
  final String connectionLabel;
  final int mixedPort;

  @override
  State<_SpeedTestPage> createState() => _SpeedTestPageState();
}

class _SpeedTestPageState extends State<_SpeedTestPage> {
  SpeedTestEngine? _engine;
  SpeedTestHistoryStore? _store;

  SpeedTestRoute _route = SpeedTestRoute.direct;
  bool _userPickedRoute = false;
  int _durationSecs = 10;
  int _streams = 6;

  bool _running = false;
  SpeedTestPhase _phase = SpeedTestPhase.idle;
  double _phaseFraction = 0;
  double _currentMbps = 0;
  double _peakMbps = 0;
  double? _pingMs;
  double? _jitterMs;
  double? _downMbps;
  double? _upMbps;
  List<double> _samples = const <double>[];
  String _status = '';
  String? _error;
  SpeedTestResult? _result;
  bool _fromHistory = false;
  List<SpeedTestResult> _history = const <SpeedTestResult>[];

  @override
  void initState() {
    super.initState();
    _route = widget.proxyAvailable
        ? SpeedTestRoute.tunnel
        : SpeedTestRoute.direct;
    _loadHistory();
  }

  @override
  void didUpdateWidget(covariant _SpeedTestPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (_running) return;
    if (!widget.proxyAvailable && _route == SpeedTestRoute.tunnel) {
      _route = SpeedTestRoute.direct;
    } else if (widget.proxyAvailable &&
        !_userPickedRoute &&
        _route == SpeedTestRoute.direct) {
      _route = SpeedTestRoute.tunnel;
    }
  }

  @override
  void dispose() {
    _engine?.cancel();
    super.dispose();
  }

  Future<void> _loadHistory() async {
    final store = await openSpeedTestHistoryStore(
      () => const MethodChannel('multivpn/vpn').invokeMethod<String>(
        'getDataDir',
      ),
    );
    final items = await store.load();
    if (!mounted) return;
    setState(() {
      _store = store;
      _history = items;
    });
  }

  Future<void> _toggleTest() async {
    if (_running) {
      _engine?.cancel();
      return;
    }
    final engine = SpeedTestEngine();
    _engine = engine;
    final route = widget.proxyAvailable ? _route : SpeedTestRoute.direct;
    setState(() {
      _running = true;
      _error = null;
      _result = null;
      _fromHistory = false;
      _phase = SpeedTestPhase.latency;
      _phaseFraction = 0;
      _currentMbps = 0;
      _peakMbps = 0;
      _pingMs = null;
      _jitterMs = null;
      _downMbps = null;
      _upMbps = null;
      _samples = const <double>[];
      _status = tr('اتصال به سرور تست…', 'Connecting to test server…');
    });

    final options = SpeedTestOptions(
      route: route,
      proxyPort: widget.mixedPort,
      durationSeconds: _durationSecs,
      streams: _streams,
      pingSamples: 6,
      connectionLabel: widget.connectionLabel,
    );

    try {
      final result = await engine.run(
        options,
        onProgress: (p) {
          if (!mounted || _engine != engine) return;
          setState(() {
            _phase = p.phase;
            _phaseFraction = p.phaseFraction;
            _status = p.status;
            if (p.pingMs != null) _pingMs = p.pingMs;
            if (p.jitterMs != null) _jitterMs = p.jitterMs;
            switch (p.phase) {
              case SpeedTestPhase.latency:
                if (p.samples.isNotEmpty) {
                  _samples = const <double>[];
                }
                break;
              case SpeedTestPhase.download:
                _currentMbps = p.currentMbps;
                _peakMbps = p.peakMbps;
                _samples = p.samples;
                break;
              case SpeedTestPhase.upload:
                _currentMbps = p.currentMbps;
                _peakMbps = p.peakMbps;
                _samples = p.samples;
                break;
              case SpeedTestPhase.done:
                _currentMbps = p.currentMbps;
                _peakMbps = p.peakMbps;
                _samples = p.samples;
                break;
              default:
                break;
            }
          });
        },
      );
      if (!mounted || _engine != engine) return;
      if (result == null) {
        setState(() {
          _running = false;
          _phase = SpeedTestPhase.idle;
          _status = tr('تست لغو شد', 'Test cancelled');
          _samples = const <double>[];
        });
        return;
      }
      final nextHistory = <SpeedTestResult>[
        result,
        ..._history.where(
          (e) => !(e.timestamp == result.timestamp &&
              e.downloadMbps == result.downloadMbps &&
              e.uploadMbps == result.uploadMbps),
        ),
      ].take(12).toList();
      setState(() {
        _running = false;
        _phase = SpeedTestPhase.done;
        _phaseFraction = 1;
        _result = result;
        _fromHistory = false;
        _currentMbps = result.downloadMbps;
        _peakMbps = result.downloadPeakMbps;
        _pingMs = result.pingMs;
        _jitterMs = result.jitterMs;
        _downMbps = result.downloadMbps;
        _upMbps = result.uploadError == null ? result.uploadMbps : null;
        _samples = result.downloadSamples;
        _status = result.uploadError == null
            ? tr('تست کامل شد', 'Test completed')
            : tr(
                'تست کامل شد (آپلود ناموفق)',
                'Completed (upload failed)',
              );
        _history = nextHistory;
      });
      await _store?.save(nextHistory);
    } on SpeedTestException catch (e) {
      if (!mounted || _engine != engine) return;
      setState(() {
        _running = false;
        _phase = SpeedTestPhase.failed;
        _error = e.message;
        _status = tr('تست ناموفق بود', 'Test failed');
        _samples = const <double>[];
      });
    } catch (e) {
      if (!mounted || _engine != engine) return;
      setState(() {
        _running = false;
        _phase = SpeedTestPhase.failed;
        _error = tr('خطای غیرمنتظره: $e', 'Unexpected error: $e');
        _status = tr('تست ناموفق بود', 'Test failed');
        _samples = const <double>[];
      });
    } finally {
      if (_engine == engine) _engine = null;
    }
  }

  void _selectHistory(SpeedTestResult item) {
    if (_running) return;
    setState(() {
      _result = item;
      _fromHistory = true;
      _error = null;
      _phase = SpeedTestPhase.done;
      _phaseFraction = 1;
      _pingMs = item.pingMs;
      _jitterMs = item.jitterMs;
      _downMbps = item.downloadMbps;
      _upMbps = item.uploadError == null ? item.uploadMbps : null;
      _currentMbps = item.downloadMbps;
      _peakMbps = item.downloadPeakMbps;
      _samples = item.downloadSamples;
      _status = tr('از تاریخچه', 'From history');
    });
  }

  Future<void> _clearHistory() async {
    if (_running || _history.isEmpty) return;
    setState(() {
      _history = const <SpeedTestResult>[];
      _fromHistory = false;
    });
    await _store?.save(const <SpeedTestResult>[]);
  }

  Future<void> _copyResult(SpeedTestResult r) async {
    await Clipboard.setData(ClipboardData(text: r.toSummaryText()));
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(
      SnackBar(
        behavior: SnackBarBehavior.floating,
        duration: const Duration(seconds: 2),
        content: Text(
          tr('نتیجه‌ی تست کپی شد', 'Test result copied'),
          style: const TextStyle(fontFamily: 'Arad', fontSize: 12.5),
        ),
      ),
    );
  }

  double get _gaugeValue {
    if (_running) {
      if (_phase == SpeedTestPhase.latency) return _pingMs ?? 0;
      return _currentMbps;
    }
    return _result?.downloadMbps ?? 0;
  }

  bool get _gaugeLatencyMode => _running && _phase == SpeedTestPhase.latency;

  double get _gaugeMax {
    if (_gaugeLatencyMode) return 200;
    var m = 0.0;
    for (final v in <double>[
      _gaugeValue,
      if (_running) _currentMbps,
      if (_running) _peakMbps,
      ...?_result?.downloadSamples,
      ...?_result?.uploadSamples,
    ]) {
      if (v > m) m = v;
    }
    if (m < 10) m = 10;
    for (final step in const <double>[
      10,
      25,
      50,
      100,
      250,
      500,
      1000,
      2500,
      5000,
      10000,
    ]) {
      if (m * 1.12 <= step) return step;
    }
    return (m * 1.12 / 1000).ceil() * 1000.0;
  }

  double get _gaugeFraction {
    final max = _gaugeMax;
    if (max <= 0) return 0;
    return (_gaugeValue / max).clamp(0.0, 1.0);
  }

  double get _overallProgress {
    if (!_running) {
      return _phase == SpeedTestPhase.done ? 1 : 0;
    }
    return switch (_phase) {
      SpeedTestPhase.latency => 0.08 * _phaseFraction,
      SpeedTestPhase.download => 0.08 + 0.46 * _phaseFraction,
      SpeedTestPhase.upload => 0.54 + 0.46 * _phaseFraction,
      _ => _phaseFraction,
    };
  }

  SpeedTestServerInfo? get _shownServer => _result?.server;

  @override
  Widget build(BuildContext context) {
    final routeColor = _stTeal;
    final hPad = MediaQuery.sizeOf(context).width < 600 ? 16.0 : 24.0;
    return ListView(
      padding: EdgeInsets.fromLTRB(hPad, 8, hPad, 32),
      physics: const BouncingScrollPhysics(
        parent: AlwaysScrollableScrollPhysics(),
      ),
      children: [
        _buildHeroCard(),
        const SizedBox(height: 14),
        _buildGaugeCard(),
        const SizedBox(height: 14),
        _buildMetricsGrid(),
        if (_error != null) ...[const SizedBox(height: 12), _buildErrorCard()],
        const SizedBox(height: 14),
        _buildCharts(),
        const SizedBox(height: 14),
        _buildOptionsCard(),
        const SizedBox(height: 14),
        _buildServerCard(routeColor),
        const SizedBox(height: 14),
        _buildHistoryCard(),
      ],
    );
  }

  Widget _buildHeroCard() {
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, _accent, 0.16)!,
            _panel,
            _bgDeep,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _accent.withValues(alpha: 0.26)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.24),
            blurRadius: 24,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 46,
                height: 46,
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      _accent.withValues(alpha: 0.32),
                      _stTeal.withValues(alpha: 0.16),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(15),
                  border: Border.all(
                    color: _accent.withValues(alpha: 0.35),
                  ),
                ),
                child: Icon(
                  Icons.speed_rounded,
                  color: _accent,
                  size: 24,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      tr('تست سرعت واقعی', 'Real speed test'),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 17,
                        fontWeight: FontWeight.w800,
                        letterSpacing: -0.2,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      tr(
                        'پینگ، جیتر، دانلود و آپلود با نمایش زنده و گزارش کامل',
                        'Ping, jitter, download & upload with live graph and full report',
                      ),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 11.5,
                        color: _textDim,
                        height: 1.45,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          Text(
            tr('مسیر تست', 'Test route'),
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: _textDim,
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: _SpeedRoutePill(
                  icon: Icons.shield_rounded,
                  label: tr('از طریق تونل', 'Through tunnel'),
                  subtitle: widget.proxyAvailable
                      ? (widget.connectionLabel.isEmpty
                            ? tr('اتصال فعال', 'Active connection')
                            : widget.connectionLabel)
                      : tr(
                          'برای این حالت اول VPN را وصل کن',
                          'Connect VPN to use this mode',
                        ),
                  selected: _route == SpeedTestRoute.tunnel,
                  enabled: widget.proxyAvailable && !_running,
                  color: _stTeal,
                  onTap: () {
                    if (!widget.proxyAvailable || _running) return;
                    setState(() {
                      _route = SpeedTestRoute.tunnel;
                      _userPickedRoute = true;
                    });
                  },
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: _SpeedRoutePill(
                  icon: Icons.language_rounded,
                  label: tr('مستقیم', 'Direct'),
                  subtitle: tr(
                    'بدون تونل و پراکسی',
                    'No tunnel or proxy',
                  ),
                  selected: _route == SpeedTestRoute.direct,
                  enabled: !_running,
                  color: _stBlue,
                  onTap: () {
                    if (_running) return;
                    setState(() {
                      _route = SpeedTestRoute.direct;
                      _userPickedRoute = true;
                    });
                  },
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildGaugeCard() {
    final isLatency = _gaugeLatencyMode;
    final color = switch (_phase) {
      SpeedTestPhase.upload => _stBlue,
      SpeedTestPhase.done => _green,
      SpeedTestPhase.failed => _red,
      _ => _stTeal,
    };
    final color2 = switch (_phase) {
      SpeedTestPhase.upload => _stViolet,
      _ => _green,
    };
    final valueText = isLatency
        ? (_pingMs == null ? '—' : _stMs(_pingMs))
        : (_phase == SpeedTestPhase.idle && _result == null)
        ? '—'
        : _stSpeed(_gaugeValue);
    final unitText = isLatency
        ? 'ms'
        : (_phase == SpeedTestPhase.upload ? 'Mbps ↑' : 'Mbps ↓');
    return Container(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 14),
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        children: [
          SizedBox(
            height: 226,
            child: Stack(
              alignment: Alignment.center,
              children: [
                Positioned.fill(
                  child: TweenAnimationBuilder<double>(
                    tween: Tween<double>(begin: 0, end: _gaugeFraction),
                    duration: const Duration(milliseconds: 240),
                    curve: Curves.easeOutCubic,
                    builder: (context, value, _) => CustomPaint(
                      painter: _SpeedGaugePainter(
                        fraction: value,
                        color: color,
                        color2: color2,
                        maxValue: _gaugeMax,
                        showTicks: !isLatency,
                      ),
                    ),
                  ),
                ),
                Padding(
                  padding: const EdgeInsets.only(top: 34),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        valueText,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 46,
                          fontWeight: FontWeight.w900,
                          letterSpacing: -1.2,
                          height: 1.0,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        unitText,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 12,
                          color: _textDim,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 8),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 11,
                          vertical: 4,
                        ),
                        decoration: BoxDecoration(
                          color: color.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(999),
                          border: Border.all(
                            color: color.withValues(alpha: 0.34),
                          ),
                        ),
                        child: Text(
                          _stPhaseLabel(_phase),
                          style: TextStyle(
                            fontFamily: 'Arad',
                            fontSize: 10.5,
                            fontWeight: FontWeight.w700,
                            color: color,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 6),
          Row(
            children: [
              for (final step in const <SpeedTestPhase>[
                SpeedTestPhase.latency,
                SpeedTestPhase.download,
                SpeedTestPhase.upload,
              ])
                Expanded(
                  child: _SpeedStepPill(
                    label: _stPhaseLabel(step),
                    icon: switch (step) {
                      SpeedTestPhase.latency => Icons.network_ping_rounded,
                      SpeedTestPhase.download => Icons.download_rounded,
                      _ => Icons.upload_rounded,
                    },
                    active: _phase == step ||
                        (_phase == SpeedTestPhase.done &&
                            step == SpeedTestPhase.download),
                    done: _phase == SpeedTestPhase.done ||
                        (_phase == SpeedTestPhase.download &&
                            step == SpeedTestPhase.latency) ||
                        (_phase == SpeedTestPhase.upload &&
                            step != SpeedTestPhase.upload),
                    color: step == SpeedTestPhase.upload
                        ? _stBlue
                        : step == SpeedTestPhase.download
                        ? _stTeal
                        : _accent,
                  ),
                ),
            ],
          ),
          const SizedBox(height: 12),
          ClipRRect(
            borderRadius: BorderRadius.circular(999),
            child: TweenAnimationBuilder<double>(
              tween: Tween<double>(begin: 0, end: _overallProgress),
              duration: const Duration(milliseconds: 220),
              builder: (context, value, _) => LinearProgressIndicator(
                value: value,
                minHeight: 6,
                backgroundColor: _strokeSoft,
                valueColor: AlwaysStoppedAnimation<Color>(color),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: [
              Expanded(
                child: Text(
                  _status.isEmpty
                      ? tr(
                          'برای شروع، دکمه‌ی زیر را بزن',
                          'Tap below to start the test',
                        )
                      : _status,
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 11.5,
                    color: _textDim,
                  ),
                ),
              ),
              if (_running)
                Text(
                  '${(_phaseFraction * 100).clamp(0, 100).toStringAsFixed(0)}%',
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 11.5,
                    fontWeight: FontWeight.w700,
                    color: _textDim,
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildMetricsGrid() {
    final r = _result;
    final ping = _pingMs;
    final jitter = _jitterMs;
    final down = _downMbps;
    final up = _upMbps;
    final downPeak = r != null
        ? r.downloadPeakMbps
        : (_phase == SpeedTestPhase.download ? _peakMbps : null);
    final upPeak = r != null
        ? r.uploadPeakMbps
        : (_phase == SpeedTestPhase.upload ? _peakMbps : null);
    final cards = <Widget>[
      _SpeedMetricCard(
        icon: Icons.network_ping_rounded,
        color: _accent,
        label: tr('پینگ', 'Ping'),
        value: _stMs(ping),
        unit: ping == null ? '' : 'ms',
        detail: ping == null
            ? tr('در انتظار', 'Waiting')
            : tr(
                'کمینه ${_stMs(r?.pingMinMs ?? ping)} · بیشینه ${_stMs(r?.pingMaxMs ?? ping)}',
                'min ${_stMs(r?.pingMinMs ?? ping)} · max ${_stMs(r?.pingMaxMs ?? ping)}',
              ),
      ),
      _SpeedMetricCard(
        icon: Icons.swap_vert_rounded,
        color: _amber,
        label: tr('جیتر', 'Jitter'),
        value: _stMs(jitter),
        unit: jitter == null ? '' : 'ms',
        detail: tr('نوسان تأخیر', 'Latency variance'),
      ),
      _SpeedMetricCard(
        icon: Icons.download_rounded,
        color: _stTeal,
        label: tr('دانلود', 'Download'),
        value: _stSpeed(down),
        unit: down == null ? '' : 'Mbps',
        detail: down == null
            ? tr('در انتظار', 'Waiting')
            : tr(
                '${(down / 8).toStringAsFixed(1)} MB/s'
                    '${downPeak != null && downPeak > 0 ? ' · اوج ${_stSpeed(downPeak)}' : ''}',
                '${(down / 8).toStringAsFixed(1)} MB/s'
                    '${downPeak != null && downPeak > 0 ? ' · peak ${_stSpeed(downPeak)}' : ''}',
              ),
      ),
      _SpeedMetricCard(
        icon: Icons.upload_rounded,
        color: _stBlue,
        label: tr('آپلود', 'Upload'),
        value: _stSpeed(up),
        unit: up == null ? '' : 'Mbps',
        detail: up == null
            ? (r?.uploadError != null
                  ? tr('ناموفق', 'Failed')
                  : tr('در انتظار', 'Waiting'))
            : tr(
                '${(up / 8).toStringAsFixed(1)} MB/s'
                    '${upPeak != null && upPeak > 0 ? ' · اوج ${_stSpeed(upPeak)}' : ''}',
                '${(up / 8).toStringAsFixed(1)} MB/s'
                    '${upPeak != null && upPeak > 0 ? ' · peak ${_stSpeed(upPeak)}' : ''}',
              ),
      ),
    ];
    return LayoutBuilder(
      builder: (context, c) {
        final cols = c.maxWidth >= 760 ? 4 : 2;
        const gap = 10.0;
        final w = (c.maxWidth - gap * (cols - 1)) / cols;
        return Wrap(
          spacing: gap,
          runSpacing: gap,
          children: [
            for (final card in cards) SizedBox(width: w, child: card),
          ],
        );
      },
    );
  }

  Widget _buildErrorCard() {
    return Container(
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: _red.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: _red.withValues(alpha: 0.34)),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.error_outline_rounded, color: _red, size: 19),
          const SizedBox(width: 9),
          Expanded(
            child: Text(
              _error ?? '',
              style: const TextStyle(
                fontFamily: 'Arad',
                fontSize: 12,
                color: _red,
                height: 1.5,
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildCharts() {
    final r = _result;
    if (_running) {
      final isUpload = _phase == SpeedTestPhase.upload;
      return _SpeedSparkCard(
        title: isUpload
            ? tr('نمودار آپلود زنده', 'Live upload graph')
            : tr('نمودار دانلود زنده', 'Live download graph'),
        values: _samples,
        color: isUpload ? _stBlue : _stTeal,
        valueLabel: _stSpeed(_currentMbps),
        peakLabel: _stSpeed(_peakMbps),
        live: true,
      );
    }
    if (r != null && (r.downloadSamples.isNotEmpty || r.uploadSamples.isNotEmpty)) {
      return LayoutBuilder(
        builder: (context, c) {
          final down = _SpeedSparkCard(
            title: tr('دانلود', 'Download'),
            values: r.downloadSamples,
            color: _stTeal,
            valueLabel: _stSpeed(r.downloadMbps),
            peakLabel: _stSpeed(r.downloadPeakMbps),
          );
          final up = _SpeedSparkCard(
            title: tr('آپلود', 'Upload'),
            values: r.uploadSamples,
            color: _stBlue,
            valueLabel: r.uploadError == null ? _stSpeed(r.uploadMbps) : '—',
            peakLabel: r.uploadError == null
                ? _stSpeed(r.uploadPeakMbps)
                : '—',
          );
          if (c.maxWidth >= 760) {
            return Row(
              children: [
                Expanded(child: down),
                const SizedBox(width: 12),
                Expanded(child: up),
              ],
            );
          }
          return Column(
            children: [down, const SizedBox(height: 12), up],
          );
        },
      );
    }
    return const SizedBox.shrink();
  }

  Widget _buildOptionsCard() {
    final hasResult = _result != null && !_running;
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.tune_rounded, size: 17, color: _textDim),
              const SizedBox(width: 7),
              Text(
                tr('تنظیمات تست', 'Test options'),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 12.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            tr('مدت هر مرحله (دانلود / آپلود)', 'Duration per phase (download / upload)'),
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 11,
              color: _textDim,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final secs in const [5, 10, 15])
                _SpeedChoiceChip(
                  label: tr('$secs ثانیه', '${secs}s'),
                  selected: _durationSecs == secs,
                  enabled: !_running,
                  onTap: () => setState(() => _durationSecs = secs),
                ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            tr('تعداد اتصال‌های هم‌زمان', 'Parallel connections'),
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 11,
              color: _textDim,
            ),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final n in const [4, 6, 8])
                _SpeedChoiceChip(
                  label: tr('$n اتصال', '$n streams'),
                  selected: _streams == n,
                  enabled: !_running,
                  onTap: () => setState(() => _streams = n),
                ),
            ],
          ),
          const SizedBox(height: 12),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: _panel2.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: _strokeSoft),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Icon(
                  Icons.info_outline_rounded,
                  size: 15,
                  color: _textDim,
                ),
                const SizedBox(width: 7),
                Expanded(
                  child: Text(
                    _route == SpeedTestRoute.tunnel
                        ? tr(
                            'ترافیک تست از داخل تونل VPN رد می‌شود و در مصرف ترافیک شما حساب می‌شود.',
                            'Test traffic goes through the active VPN tunnel and counts toward your data usage.',
                          )
                        : tr(
                            'ترافیک تست مستقیم و بدون تونل رد می‌شود؛ نتیجه سرعت واقعی اینترنت شماست.',
                            'Test traffic bypasses the tunnel; the result reflects your raw internet speed.',
                          ),
                    style: const TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 10.5,
                      color: _textDim,
                      height: 1.45,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              onPressed: _toggleTest,
              icon: Icon(
                _running ? Icons.stop_rounded : Icons.play_arrow_rounded,
                size: 22,
              ),
              label: Text(
                _running
                    ? tr('توقف تست', 'Stop test')
                    : (hasResult || _phase == SpeedTestPhase.failed
                          ? tr('تست مجدد', 'Run again')
                          : tr('شروع تست سرعت', 'Start speed test')),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 14,
                  fontWeight: FontWeight.w800,
                ),
              ),
              style: FilledButton.styleFrom(
                backgroundColor: _running ? _red : _accent,
                foregroundColor: _running ? Colors.white : const Color(0xFF16101F),
                minimumSize: const Size(0, 52),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(16),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildServerCard(Color routeColor) {
    final r = _result;
    final server = _shownServer;
    final isTunnel = r != null
        ? r.route == SpeedTestRoute.tunnel
        : (widget.proxyAvailable && _route == SpeedTestRoute.tunnel);
    final routeText = r != null
        ? (r.route == SpeedTestRoute.tunnel
              ? tr('تونل', 'Tunnel') +
                    (r.connectionLabel.isEmpty ? '' : ' · ${r.connectionLabel}')
              : tr('مستقیم', 'Direct'))
        : (isTunnel
              ? tr('تونل', 'Tunnel') +
                    (widget.connectionLabel.isEmpty
                        ? ''
                        : ' · ${widget.connectionLabel}')
              : tr('مستقیم', 'Direct'));
    final hasServer = server != null && !server.isEmpty;
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.dns_rounded, size: 17, color: _textDim),
              const SizedBox(width: 7),
              Expanded(
                child: Text(
                  tr('مشخصات مسیر و سرور', 'Route & server info'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              if (r != null)
                TextButton.icon(
                  onPressed: () => _copyResult(r),
                  icon: const Icon(Icons.copy_rounded, size: 14),
                  label: Text(
                    tr('کپی نتیجه', 'Copy'),
                    style: const TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  style: TextButton.styleFrom(
                    visualDensity: VisualDensity.compact,
                    padding: const EdgeInsets.symmetric(horizontal: 8),
                  ),
                ),
            ],
          ),
          const SizedBox(height: 10),
          _SpeedInfoRow(
            icon: Icons.route_rounded,
            label: tr('مسیر', 'Route'),
            value: routeText,
            color: isTunnel ? routeColor : _stBlue,
          ),
          _SpeedInfoRow(
            icon: Icons.cloud_rounded,
            label: tr('سرور تست', 'Test server'),
            value: hasServer
                ? [
                    'Cloudflare',
                    if (server.locationLine.isNotEmpty) server.locationLine,
                  ].join(' · ')
                : tr('Cloudflare — نامشخص', 'Cloudflare — unknown'),
          ),
          if (hasServer && server.clientIp.isNotEmpty)
            _SpeedInfoRow(
              icon: Icons.public_rounded,
              label: tr('IP عمومی', 'Public IP'),
              value: server.clientIp,
              ltr: true,
            ),
          if (hasServer && server.providerLine.isNotEmpty)
            _SpeedInfoRow(
              icon: Icons.business_rounded,
              label: tr('ارائه‌دهنده', 'Provider'),
              value: server.providerLine,
            ),
          if (hasServer && server.protocol.isNotEmpty)
            _SpeedInfoRow(
              icon: Icons.bolt_rounded,
              label: tr('پروتکل', 'Protocol'),
              value: server.protocol,
              ltr: true,
            ),
          if (r != null)
            _SpeedInfoRow(
              icon: Icons.swap_vert_rounded,
              label: tr('حجم داده', 'Data used'),
              value:
                  '↓ ${formatBytes(r.downloadBytes)} · ↑ ${formatBytes(r.uploadBytes)}',
            ),
          if (r?.uploadError != null)
            _SpeedInfoRow(
              icon: Icons.warning_amber_rounded,
              label: tr('خطای آپلود', 'Upload error'),
              value: r!.uploadError!,
              color: _amber,
            ),
          if (r != null && _fromHistory)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Text(
                tr(
                  'نتیجه‌ی انتخاب‌شده از تاریخچه · ${formatTimestamp(r.timestamp)}',
                  'Selected from history · ${formatTimestamp(r.timestamp)}',
                ),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 10.5,
                  color: _textDim,
                ),
              ),
            ),
        ],
      ),
    );
  }

  Widget _buildHistoryCard() {
    if (_history.isEmpty) return const SizedBox.shrink();
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.history_rounded, size: 17, color: _textDim),
              const SizedBox(width: 7),
              Expanded(
                child: Text(
                  tr('تاریخچه‌ی تست‌ها', 'Test history'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 12.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              TextButton.icon(
                onPressed: _running ? null : _clearHistory,
                icon: const Icon(Icons.delete_sweep_outlined, size: 15),
                label: Text(
                  tr('پاک‌کردن', 'Clear'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                style: TextButton.styleFrom(
                  foregroundColor: _textDim,
                  visualDensity: VisualDensity.compact,
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),
          for (var i = 0; i < _history.length; i++)
            _SpeedHistoryTile(
              item: _history[i],
              selected: _result != null &&
                  _result!.timestamp == _history[i].timestamp &&
                  _result!.downloadMbps == _history[i].downloadMbps &&
                  _result!.uploadMbps == _history[i].uploadMbps,
              onTap: () => _selectHistory(_history[i]),
            ),
        ],
      ),
    );
  }
}

class _SpeedRoutePill extends StatelessWidget {
  const _SpeedRoutePill({
    required this.icon,
    required this.label,
    required this.subtitle,
    required this.selected,
    required this.enabled,
    required this.color,
    required this.onTap,
  });

  final IconData icon;
  final String label;
  final String subtitle;
  final bool selected;
  final bool enabled;
  final Color color;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final effColor = enabled ? color : _textDim;
    return Opacity(
      opacity: enabled ? 1 : 0.55,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: enabled ? onTap : null,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 180),
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 10),
            decoration: BoxDecoration(
              color: selected
                  ? effColor.withValues(alpha: 0.14)
                  : _panel2.withValues(alpha: 0.55),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(
                color: selected
                    ? effColor.withValues(alpha: 0.55)
                    : _strokeSoft,
                width: selected ? 1.3 : 1,
              ),
            ),
            child: Row(
              children: [
                Icon(icon, size: 17, color: selected ? effColor : _textDim),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        label,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                          color: selected ? effColor : Colors.white,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        subtitle,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 10,
                          color: _textDim,
                        ),
                      ),
                    ],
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

class _SpeedStepPill extends StatelessWidget {
  const _SpeedStepPill({
    required this.label,
    required this.icon,
    required this.active,
    required this.done,
    required this.color,
  });

  final String label;
  final IconData icon;
  final bool active;
  final bool done;
  final Color color;

  @override
  Widget build(BuildContext context) {
    final effective = done && !active ? _green : (active ? color : _textDim);
    return Container(
      margin: const EdgeInsets.symmetric(horizontal: 3),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 7),
      decoration: BoxDecoration(
        color: effective.withValues(alpha: active ? 0.14 : 0.06),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: effective.withValues(alpha: active ? 0.42 : 0.16),
        ),
      ),
      child: Row(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          Icon(
            done && !active ? Icons.check_circle_rounded : icon,
            size: 14,
            color: effective,
          ),
          const SizedBox(width: 5),
          Flexible(
            child: Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontFamily: 'Arad',
                fontSize: 10.5,
                fontWeight: FontWeight.w700,
                color: effective,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SpeedMetricCard extends StatelessWidget {
  const _SpeedMetricCard({
    required this.icon,
    required this.color,
    required this.label,
    required this.value,
    required this.unit,
    required this.detail,
  });

  final IconData icon;
  final Color color;
  final String label;
  final String value;
  final String unit;
  final String detail;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, color, 0.10)!,
            _panel.withValues(alpha: 0.78),
          ],
        ),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 28,
                height: 28,
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.16),
                  borderRadius: BorderRadius.circular(9),
                ),
                child: Icon(icon, size: 15, color: color),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 11.5,
                    color: _textDim,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Row(
            crossAxisAlignment: CrossAxisAlignment.baseline,
            textBaseline: TextBaseline.alphabetic,
            children: [
              Flexible(
                child: Text(
                  value,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 24,
                    fontWeight: FontWeight.w800,
                    letterSpacing: -0.5,
                  ),
                ),
              ),
              if (unit.isNotEmpty) ...[
                const SizedBox(width: 4),
                Text(
                  unit,
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 10.5,
                    color: _textDim,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 4),
          Text(
            detail,
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 10,
              color: _textDim,
              height: 1.4,
            ),
          ),
        ],
      ),
    );
  }
}

class _SpeedSparkCard extends StatelessWidget {
  const _SpeedSparkCard({
    required this.title,
    required this.values,
    required this.color,
    required this.valueLabel,
    required this.peakLabel,
    this.live = false,
  });

  final String title;
  final List<double> values;
  final Color color;
  final String valueLabel;
  final String peakLabel;
  final bool live;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.72),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        children: [
          Row(
            children: [
              Container(
                width: 8,
                height: 8,
                decoration: BoxDecoration(
                  color: color,
                  shape: BoxShape.circle,
                ),
              ),
              const SizedBox(width: 7),
              Expanded(
                child: Text(
                  title,
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
              Text(
                '$valueLabel Mbps',
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 13,
                  fontWeight: FontWeight.w800,
                  color: _green,
                ),
              ),
              const SizedBox(width: 8),
              Text(
                tr('اوج $peakLabel', 'peak $peakLabel'),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 10,
                  color: _textDim,
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          SizedBox(
            height: 106,
            child: values.length < 2
                ? Center(
                    child: Text(
                      live
                          ? tr('در حال جمع‌آوری نمونه‌ها…', 'Collecting samples…')
                          : tr('نمونه‌ای ثبت نشد', 'No samples recorded'),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 11,
                        color: _textDim,
                      ),
                    ),
                  )
                : CustomPaint(
                    painter: _SpeedSparklinePainter(values: values, color: color),
                    child: const SizedBox.expand(),
                  ),
          ),
        ],
      ),
    );
  }
}

class _SpeedInfoRow extends StatelessWidget {
  const _SpeedInfoRow({
    required this.icon,
    required this.label,
    required this.value,
    this.color,
    this.ltr = false,
  });

  final IconData icon;
  final String label;
  final String value;
  final Color? color;
  final bool ltr;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, size: 15, color: color ?? _textDim),
          const SizedBox(width: 8),
          SizedBox(
            width: 86,
            child: Text(
              label,
              style: const TextStyle(
                fontFamily: 'Arad',
                fontSize: 11,
                color: _textDim,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value,
              textDirection: ltr ? TextDirection.ltr : null,
              textAlign: ltr ? TextAlign.right : TextAlign.start,
              style: TextStyle(
                fontFamily: 'Arad',
                fontSize: 11.5,
                fontWeight: FontWeight.w600,
                color: color ?? Colors.white.withValues(alpha: 0.9),
                height: 1.4,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SpeedHistoryTile extends StatelessWidget {
  const _SpeedHistoryTile({
    required this.item,
    required this.selected,
    required this.onTap,
  });

  final SpeedTestResult item;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final colors = [
      _accent,
      Color.lerp(_panel, _accent, 0.14)!,
      Color.lerp(_panel, _green, 0.10)!,
    ];
    final s = item.server;
    return Padding(
      padding: const EdgeInsets.only(top: 7),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 9),
            decoration: BoxDecoration(
              gradient: selected
                  ? LinearGradient(colors: [colors[0], colors[1]])
                  : null,
              color: selected ? null : _panel2.withValues(alpha: 0.42),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(
                color: selected
                    ? _accent.withValues(alpha: 0.45)
                    : _strokeSoft,
              ),
            ),
            child: Row(
              children: [
                Icon(
                  item.route == SpeedTestRoute.tunnel
                      ? Icons.shield_rounded
                      : Icons.language_rounded,
                  size: 16,
                  color: item.route == SpeedTestRoute.tunnel
                      ? _stTeal
                      : _stBlue,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '↓ ${_stSpeed(item.downloadMbps)} · ↑ ${item.uploadError == null ? _stSpeed(item.uploadMbps) : '—'} Mbps',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 12,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        '${item.pingMs.round()} ms · ${formatTimestamp(item.timestamp)}'
                        '${s != null && s.locationLine.isNotEmpty ? ' · ${s.locationLine}' : ''}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 10,
                          color: _textDim,
                        ),
                      ),
                    ],
                  ),
                ),
                const SizedBox(width: 6),
                Text(
                  item.route == SpeedTestRoute.tunnel
                      ? tr('تونل', 'Tunnel')
                      : tr('مستقیم', 'Direct'),
                  style: TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 9.5,
                    fontWeight: FontWeight.w700,
                    color: item.route == SpeedTestRoute.tunnel
                        ? _stTeal
                        : _stBlue,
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

class _SpeedChoiceChip extends StatelessWidget {
  const _SpeedChoiceChip({
    required this.label,
    required this.selected,
    required this.enabled,
    required this.onTap,
  });

  final String label;
  final bool selected;
  final bool enabled;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Opacity(
      opacity: enabled ? 1 : 0.55,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: enabled ? onTap : null,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
            decoration: BoxDecoration(
              color: selected
                  ? _accent.withValues(alpha: 0.16)
                  : _panel2.withValues(alpha: 0.5),
              borderRadius: BorderRadius.circular(999),
              border: Border.all(
                color: selected
                    ? _accent.withValues(alpha: 0.55)
                    : _strokeSoft,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontFamily: 'Arad',
                fontSize: 11,
                fontWeight: FontWeight.w700,
                color: selected ? _accent : Colors.white.withValues(alpha: 0.86),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// Painters
// ---------------------------------------------------------------------------

class _SpeedGaugePainter extends CustomPainter {
  _SpeedGaugePainter({
    required this.fraction,
    required this.color,
    required this.color2,
    required this.maxValue,
    required this.showTicks,
  });

  final double fraction;
  final Color color;
  final Color color2;
  final double maxValue;
  final bool showTicks;

  static const double _startAngle = math.pi * 0.75;
  static const double _sweepAngle = math.pi * 1.5;

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2 + 8);
    final radius = math.min(size.width / 2 - 24, size.height / 2 - 22);
    if (radius <= 0) return;
    final rect = Rect.fromCircle(center: center, radius: radius);

    final track = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 13
      ..strokeCap = StrokeCap.round
      ..color = Colors.white.withValues(alpha: 0.07);
    canvas.drawArc(rect, _startAngle, _sweepAngle, false, track);

    // subtle inner guide ring
    final guide = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1
      ..color = Colors.white.withValues(alpha: 0.05);
    canvas.drawCircle(center, radius - 22, guide);

    final f = fraction.clamp(0.0, 1.0);
    if (f > 0.0005) {
      final fg = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 13
        ..strokeCap = StrokeCap.round
        ..shader = LinearGradient(
          begin: Alignment.centerLeft,
          end: Alignment.centerRight,
          colors: [color2, color],
        ).createShader(rect);
      canvas.drawArc(rect, _startAngle, _sweepAngle * f, false, fg);

      final endAngle = _startAngle + _sweepAngle * f;
      final tip = Offset(
        center.dx + radius * math.cos(endAngle),
        center.dy + radius * math.sin(endAngle),
      );
      canvas.drawCircle(
        tip,
        10,
        Paint()..color = color.withValues(alpha: 0.22),
      );
      canvas.drawCircle(tip, 4.5, Paint()..color = Colors.white);
    }

    if (showTicks && maxValue > 0) {
      const tickCount = 5;
      final tp = TextPainter(textDirection: TextDirection.ltr);
      for (var i = 0; i < tickCount; i++) {
        final t = i / (tickCount - 1);
        final angle = _startAngle + _sweepAngle * t;
        final pos = Offset(
          center.dx + (radius + 19) * math.cos(angle),
          center.dy + (radius + 19) * math.sin(angle),
        );
        final label = _stTick(maxValue * t);
        tp.text = TextSpan(
          text: label,
          style: TextStyle(
            fontFamily: 'Arad',
            fontSize: 9,
            color: _textDim.withValues(alpha: 0.85),
          ),
        );
        tp.layout();
        tp.paint(canvas, pos - Offset(tp.width / 2, tp.height / 2));
      }
    }
  }

  @override
  bool shouldRepaint(covariant _SpeedGaugePainter oldDelegate) =>
      oldDelegate.fraction != fraction ||
      oldDelegate.color != color ||
      oldDelegate.color2 != color2 ||
      oldDelegate.maxValue != maxValue ||
      oldDelegate.showTicks != showTicks;
}

class _SpeedSparklinePainter extends CustomPainter {
  _SpeedSparklinePainter({required this.values, required this.color});

  final List<double> values;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    if (values.length < 2) return;
    const padL = 4.0;
    const padR = 4.0;
    const padT = 10.0;
    const padB = 8.0;
    final w = size.width - padL - padR;
    final h = size.height - padT - padB;
    if (w <= 0 || h <= 0) return;

    var maxV = 0.0;
    for (final v in values) {
      if (v > maxV) maxV = v;
    }
    if (maxV < 1) maxV = 1;

    // horizontal guides
    final grid = Paint()
      ..color = Colors.white.withValues(alpha: 0.06)
      ..strokeWidth = 1;
    for (var i = 0; i <= 3; i++) {
      final y = padT + h * i / 3;
      canvas.drawLine(Offset(padL, y), Offset(padL + w, y), grid);
    }

    final pts = <Offset>[];
    for (var i = 0; i < values.length; i++) {
      final x = padL + w * (i / (values.length - 1));
      final norm = (values[i] / maxV).clamp(0.0, 1.0);
      final y = padT + h * (1 - norm);
      pts.add(Offset(x, y));
    }

    final line = Path()..moveTo(pts.first.dx, pts.first.dy);
    for (var i = 1; i < pts.length; i++) {
      final prev = pts[i - 1];
      final cur = pts[i];
      final midX = (prev.dx + cur.dx) / 2;
      line.quadraticBezierTo(prev.dx, prev.dy, midX, (prev.dy + cur.dy) / 2);
    }
    line.lineTo(pts.last.dx, pts.last.dy);

    final fill = Path.from(line)
      ..lineTo(pts.last.dx, padT + h)
      ..lineTo(pts.first.dx, padT + h)
      ..close();
    final fillPaint = Paint()
      ..shader = LinearGradient(
        begin: Alignment.topCenter,
        end: Alignment.bottomCenter,
        colors: [
          color.withValues(alpha: 0.28),
          color.withValues(alpha: 0.02),
        ],
      ).createShader(Rect.fromLTWH(padL, padT, w, h));
    canvas.drawPath(fill, fillPaint);

    final stroke = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2.2
      ..strokeCap = StrokeCap.round
      ..strokeJoin = StrokeJoin.round
      ..color = color;
    canvas.drawPath(line, stroke);

    final tip = pts.last;
    canvas.drawCircle(tip, 6.5, Paint()..color = color.withValues(alpha: 0.22));
    canvas.drawCircle(tip, 3, Paint()..color = Colors.white);
  }

  @override
  bool shouldRepaint(covariant _SpeedSparklinePainter oldDelegate) =>
      oldDelegate.values != values || oldDelegate.color != color;
}
