part of 'main.dart';

// ---------------------------------------------------------------------------
// Smart App Routing page — optional per-app multi-engine routing alongside
// the regular full-system tunnel. Apps assigned to `direct` (including the
// one-tap Iranian banking/super-app bypass) are excluded from the Android VPN
// TUN via `addDisallowedApplication` so they remain 100% outside the VPN.
// ---------------------------------------------------------------------------

class _AppIcon extends StatelessWidget {
  const _AppIcon({required this.app, this.size = 38});
  final InstalledAppInfo app;
  final double size;

  @override
  Widget build(BuildContext context) {
    final b64 = app.iconB64;
    final fallback = Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        color: _panel2,
        borderRadius: BorderRadius.circular(size * 0.28),
      ),
      child: Icon(Icons.android_rounded, size: size * 0.55, color: _textDim),
    );
    if (b64 == null || b64.isEmpty) return fallback;
    return ClipRRect(
      borderRadius: BorderRadius.circular(size * 0.28),
      child: Image.memory(
        base64Decode(b64),
        width: size,
        height: size,
        gaplessPlayback: true,
        errorBuilder: (_, _, _) => fallback,
      ),
    );
  }
}

class _SmartRoutingPage extends StatefulWidget {
  const _SmartRoutingPage({
    required this.core,
    required this.connected,
    this.onConnected,
    this.onDisconnected,
    this.onBack,
  });

  final VpnCoreService core;
  final bool connected;
  final VoidCallback? onConnected;
  final VoidCallback? onDisconnected;
  final VoidCallback? onBack;

  @override
  State<_SmartRoutingPage> createState() => _SmartRoutingPageState();
}

class _SmartRoutingPageState extends State<_SmartRoutingPage> {
  SmartRoutingConfig _config = const SmartRoutingConfig();
  List<InstalledAppInfo> _apps = const [];
  List<SmartRouteTarget> _targets = const [];
  bool _loading = true;
  bool _busy = false;
  int _connectSeq = 0;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final config = await widget.core.loadSmartRouting();
      final apps = await widget.core.listInstalledApps();
      final targets = await _loadAllTargets();
      if (!mounted) return;
      setState(() {
        _config = config;
        _apps = apps;
        _targets = targets;
        _loading = false;
      });
      if (!config.presetsSeeded) {
        // One-time built-in operator presets (empty rules; fill per preset).
        await _updateConfig(
          config.copyWith(
            presets: [
              SmartRoutingPreset(
                id: 'preset-irancell',
                name: tr('ایرانسل', 'Irancell'),
                config: const SmartRoutingConfig(iranianBypass: true),
              ),
              SmartRoutingPreset(
                id: 'preset-mci',
                name: tr('همراه اول', 'MCI'),
                config: const SmartRoutingConfig(iranianBypass: true),
              ),
            ],
            presetsSeeded: true,
          ),
        );
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Future<List<SmartRouteTarget>> _loadAllTargets() async {
    final out = <SmartRouteTarget>[SmartRouteTarget.direct];
    try {
      final chains = await widget.core.listChains();
      for (final c in chains) {
        out.add(SmartRouteTarget(kind: 'chain', id: c.id, label: 'چین · ${c.name}'));
      }
    } catch (_) {}
    try {
      final aethers = await widget.core.listAetherProfiles();
      for (final p in aethers) {
        out.add(SmartRouteTarget(kind: 'aether', id: p.id, label: 'Aether · ${p.name}'));
      }
    } catch (_) {}
    try {
      final protons = await widget.core.listProtonProfiles();
      for (final p in protons) {
        out.add(SmartRouteTarget(kind: 'proton', id: p.id, label: 'Proton · ${p.name}'));
      }
    } catch (_) {}
    try {
      final lanterns = await widget.core.listLanternProfiles();
      for (final p in lanterns) {
        out.add(SmartRouteTarget(kind: 'lantern', id: p.id, label: 'Lantern · ${p.name}'));
      }
    } catch (_) {}
    try {
      final psiphons = await widget.core.listPsiphonProfiles();
      for (final p in psiphons) {
        out.add(SmartRouteTarget(kind: 'psiphon', id: p.id, label: 'Psiphon · ${p.name}'));
      }
    } catch (_) {}
    try {
      final profiles = await widget.core.listProfiles();
      for (final p in profiles) {
        final uri = p.uri.trim().toLowerCase();
        // Provider entries already appear above with their real kind.
        if (uri.startsWith('aether://') ||
            uri.startsWith('lantern://') ||
            uri.startsWith('psiphon://') ||
            uri.startsWith('proton://')) {
          continue;
        }
        out.add(SmartRouteTarget(kind: 'profile', id: p.id, label: p.name));
      }
    } catch (_) {}
    return out;
  }

  Future<void> _updateConfig(SmartRoutingConfig next) async {
    setState(() => _config = next);
    await widget.core.saveSmartRouting(next);
  }

  Future<void> _switchPreset(String? id) async {
    if (id == _config.activePresetId) return;
    var cfg = _config.withCurrentSavedToActive();
    if (id == null) {
      cfg = cfg.copyWith(clearActivePreset: true);
    } else {
      final preset = cfg.presets.where((p) => p.id == id).firstOrNull;
      if (preset == null) return;
      cfg = cfg.applyPreset(preset);
    }
    await _updateConfig(cfg);
    _snack(
      id == null
          ? tr('پریست فعلی غیرفعال شد', 'Preset deactivated')
          : tr('پریست فعال شد', 'Preset activated'),
    );
  }

  Future<void> _createPreset() async {
    final nameCtrl = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: _panel,
        title: Text(tr('پریست جدید', 'New preset')),
        content: TextField(
          controller: nameCtrl,
          autofocus: true,
          decoration: InputDecoration(
            isDense: true,
            labelText: tr('نام پریست (مثلاً ایرانسل)', 'Preset name (e.g. Irancell)'),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: Text(tr('لغو', 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop(nameCtrl.text),
            child: Text(tr('ساخت از وضعیت فعلی', 'Create from current')),
          ),
        ],
      ),
    );
    nameCtrl.dispose();
    if (name == null || name.trim().isEmpty || !mounted) return;
    final saved = _config.withCurrentSavedToActive();
    final preset = SmartRoutingPreset(
      id: 'preset-${DateTime.now().millisecondsSinceEpoch}',
      name: name.trim(),
      config: saved.snapshotCore(),
    );
    await _updateConfig(
      saved.copyWith(
        presets: [...saved.presets, preset],
        activePresetId: preset.id,
      ),
    );
    _snack(tr('پریست «${preset.name}» ساخته شد', 'Preset created'));
  }

  Future<void> _presetMenu(SmartRoutingPreset preset) async {
    final action = await showModalBottomSheet<String>(
      context: context,
      backgroundColor: _panel,
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              leading: const Icon(Icons.edit_outlined),
              title: Text(tr('تغییر نام', 'Rename')),
              onTap: () => Navigator.of(ctx).pop('rename'),
            ),
            ListTile(
              leading: const Icon(Icons.delete_outline_rounded, color: _red),
              title: Text(tr('حذف پریست', 'Delete preset'), style: const TextStyle(color: _red)),
              onTap: () => Navigator.of(ctx).pop('delete'),
            ),
          ],
        ),
      ),
    );
    if (!mounted || action == null) return;
    if (action == 'rename') {
      final nameCtrl = TextEditingController(text: preset.name);
      final name = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: _panel,
          title: Text(tr('تغییر نام پریست', 'Rename preset')),
          content: TextField(
            controller: nameCtrl,
            autofocus: true,
            decoration: const InputDecoration(isDense: true),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(tr('لغو', 'Cancel')),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(nameCtrl.text),
              child: Text(tr('ذخیره', 'Save')),
            ),
          ],
        ),
      );
      nameCtrl.dispose();
      if (name == null || name.trim().isEmpty || !mounted) return;
      await _updateConfig(
        _config.withCurrentSavedToActive().copyWith(
          presets: [
            for (final p in _config.presets)
              p.id == preset.id ? p.copyWith(name: name.trim()) : p,
          ],
        ),
      );
    } else if (action == 'delete') {
      final confirm = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: _panel,
          title: Text(tr('حذف پریست؟', 'Delete preset?')),
          content: Text(tr('پریست «${preset.name}» حذف می‌شود.', 'Preset will be deleted.')),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(false),
              child: Text(tr('لغو', 'Cancel')),
            ),
            FilledButton(
              onPressed: () => Navigator.of(ctx).pop(true),
              child: Text(tr('حذف', 'Delete')),
            ),
          ],
        ),
      );
      if (confirm != true || !mounted) return;
      final cfg = _config.withCurrentSavedToActive();
      await _updateConfig(
        cfg.copyWith(
          presets: cfg.presets.where((p) => p.id != preset.id).toList(),
          clearActivePreset: cfg.activePresetId == preset.id,
        ),
      );
    }
  }

  void _snack(String msg) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(
      content: Text(msg),
      behavior: SnackBarBehavior.floating,
      backgroundColor: _panel2,
    ));
  }

  String _appLabel(String pkg) =>
      _apps.where((a) => a.packageName == pkg).firstOrNull?.label ?? pkg;

  String _targetLabel(SmartRouteTarget t) {
    if (t.isDirect) return tr('مستقیم (خارج از VPN)', 'Direct (outside VPN)');
    return _targets.where((x) => x.key == t.key).firstOrNull?.label ?? t.label;
  }

  Future<void> _addIranianBypassRule() async {
    final irApps = _apps.where((a) => a.isIranian).map((a) => a.packageName).toList();
    if (irApps.isEmpty) {
      _snack(tr('اپ ایرانی جدیدی شناسایی نشد؛ می‌توانی دستی از لیست انتخاب کنی.',
          'No Iranian apps auto-detected; you can add them manually.'));
      return;
    }
    final existingIdx = _config.rules.indexWhere((r) => r.id == 'iranian-bypass');
    final rule = SmartRouteRule(
      id: 'iranian-bypass',
      name: tr('اپ‌های ایرانی (بای‌پس کامل)', 'Iranian apps (full bypass)'),
      packages: irApps,
      target: SmartRouteTarget.direct,
      enabled: true,
    );
    final rules = List<SmartRouteRule>.from(_config.rules);
    if (existingIdx >= 0) {
      rules[existingIdx] = rule;
    } else {
      rules.insert(0, rule);
    }
    await _updateConfig(_config.copyWith(iranianBypass: true, rules: rules));
    _snack(tr('${irApps.length} اپ ایرانی در بای‌پس کامل (خارج از VPN) قرار گرفتند.',
        '${irApps.length} Iranian apps added to full VPN bypass.'));
  }

  Future<void> _editRule(SmartRouteRule? existing) async {
    final saved = await showDialog<SmartRouteRule>(
      context: context,
      builder: (_) => _SmartRuleDialog(
        existing: existing,
        apps: _apps,
        targets: _targets,
      ),
    );
    if (saved == null) return;
    final rules = List<SmartRouteRule>.from(_config.rules);
    final idx = rules.indexWhere((r) => r.id == saved.id);
    if (idx >= 0) {
      rules[idx] = saved;
    } else {
      rules.add(saved);
    }
    await _updateConfig(_config.copyWith(rules: rules));
  }

  Future<void> _deleteRule(SmartRouteRule rule) async {
    final rules = _config.rules.where((r) => r.id != rule.id).toList();
    await _updateConfig(_config.copyWith(rules: rules));
  }

  Future<void> _connectSmart() async {
    if (_busy) return;
    final seq = ++_connectSeq;
    setState(() {
      _busy = true;
      _error = null;
    });
    final nextCfg = _config.copyWith(enabled: true);
    await widget.core.saveSmartRouting(nextCfg);
    final res = await widget.core.connectSmart(nextCfg);
    if (!mounted || seq != _connectSeq) return;
    setState(() {
      _busy = false;
      _config = nextCfg;
    });
    if (res.ok) {
      _snack(tr('اتصال هوشمند فعال شد', 'Smart Routing connected'));
      widget.onConnected?.call();
    } else {
      setState(() => _error = res.error ?? 'Smart Routing failed');
      _snack(res.error ?? tr('اتصال هوشمند ناموفق بود', 'Smart Routing failed'));
    }
  }

  Future<void> _disconnect() async {
    _connectSeq++;
    if (mounted) {
      setState(() {
        _busy = false;
        _error = null;
      });
    }
    try {
      await widget.core.disconnect();
    } finally {
      widget.onDisconnected?.call();
    }
  }

  @override
  Widget build(BuildContext context) {
    final irCount = _apps.where((a) => a.isIranian).length;
    final appByPkg = {for (final a in _apps) a.packageName: a};
    final targetItems = _targets.isEmpty ? [SmartRouteTarget.direct] : _targets;
    final selectedDefault = targetItems
            .where((t) => t.key == _config.defaultTarget.key)
            .firstOrNull ??
        SmartRouteTarget.direct;

    return SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(16, 6, 16, 36),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          // Operator/custom presets bar
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
            decoration: BoxDecoration(
              color: _panel,
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: _strokeSoft),
            ),
            child: Row(
              children: [
                Icon(Icons.layers_rounded, size: 18, color: _accent),
                const SizedBox(width: 8),
                Expanded(
                  child: SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(
                      children: [
                        ChoiceChip(
                          showCheckmark: false,
                          selected: _config.activePresetId == null,
                          label: Text(tr('فعلی', 'Current')),
                          onSelected: (_) => _switchPreset(null),
                        ),
                        const SizedBox(width: 8),
                        for (final p in _config.presets) ...[
                          GestureDetector(
                            onLongPress: () => _presetMenu(p),
                            child: ChoiceChip(
                              showCheckmark: false,
                              selected: _config.activePresetId == p.id,
                              label: Text(p.name),
                              onSelected: (_) => _switchPreset(p.id),
                            ),
                          ),
                          const SizedBox(width: 8),
                        ],
                      ],
                    ),
                  ),
                ),
                IconButton(
                  tooltip: tr('پریست جدید', 'New preset'),
                  onPressed: _createPreset,
                  icon: const Icon(Icons.add_circle_outline_rounded, size: 22),
                ),
              ],
            ),
          ),
          const SizedBox(height: 10),

          // Mode switch card (Full Tunnel vs Smart Routing)
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: _panel,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: _config.enabled ? _accent.withValues(alpha: 0.45) : _strokeSoft,
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  tr('حالت اتصال', 'Connection mode'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 6),
                Row(
                  children: [
                    Expanded(
                      child: ChoiceChip(
                        showCheckmark: false,
                        selected: !_config.enabled,
                        label: Center(
                          child: Text(tr('تانل کل سیستم', 'Full tunnel')),
                        ),
                        onSelected: (_) => _updateConfig(_config.copyWith(enabled: false)),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: ChoiceChip(
                        showCheckmark: false,
                        selected: _config.enabled,
                        label: Center(
                          child: Text(tr('اتصال هوشمند', 'Smart routing')),
                        ),
                        onSelected: (_) => _updateConfig(_config.copyWith(enabled: true)),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Row(
                  children: [
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _busy ? null : _connectSmart,
                        icon: _busy
                            ? const SizedBox(
                                width: 16,
                                height: 16,
                                child: CircularProgressIndicator(strokeWidth: 2),
                              )
                            : const Icon(Icons.alt_route_rounded, size: 18),
                        label: Text(
                          _busy
                              ? tr('در حال اتصال…', 'Connecting…')
                              : tr('اتصال هوشمند الان', 'Connect Smart now'),
                        ),
                      ),
                    ),
                    if (_busy || widget.connected) ...[
                      const SizedBox(width: 8),
                      OutlinedButton.icon(
                        style: OutlinedButton.styleFrom(foregroundColor: _red),
                        onPressed: _disconnect,
                        icon: const Icon(Icons.power_settings_new_rounded, size: 17),
                        label: Text(_busy ? tr('لغو', 'Cancel') : tr('قطع', 'Stop')),
                      ),
                    ],
                  ],
                ),
                if (_error != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    _error!,
                    style: const TextStyle(fontSize: 11, color: _red),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(height: 12),

          // Iranian apps full bypass card
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: _panel,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(
                color: _config.iranianBypass ? _green.withValues(alpha: 0.35) : _strokeSoft,
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  dense: true,
                  value: _config.iranianBypass,
                  onChanged: (v) => _updateConfig(_config.copyWith(iranianBypass: v)),
                  title: Text(
                    tr('بای‌پس کامل اپ‌های ایرانی', 'Full bypass for Iranian apps'),
                    style: const TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 13.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  subtitle: Text(
                    tr(
                      'اپ‌های بانکی، پرداختی و ایرانی اصلاً وارد TUN نمی‌شوند (addDisallowedApplication) تا VPN را تشخیص ندهند.',
                      'Iranian & banking apps stay 100% outside the VPN TUN so they cannot detect VPN usage.',
                    ),
                    style: const TextStyle(fontSize: 10.5, color: _textDim, height: 1.4),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
                const SizedBox(height: 4),
                FilledButton.tonalIcon(
                  onPressed: _apps.isEmpty ? null : _addIranianBypassRule,
                  icon: const Icon(Icons.shield_outlined, size: 16),
                  label: Text(
                    tr(
                      'شناسایی و افزودن اپ‌های ایرانی ($irCount اپ)',
                      'Detect & add Iranian apps ($irCount)',
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),

          // Default route card
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: _panel,
              borderRadius: BorderRadius.circular(20),
              border: Border.all(color: _strokeSoft),
            ),
            child: DropdownButtonFormField<String>(
              key: ValueKey('smart-default-${selectedDefault.key}-${targetItems.length}'),
              initialValue: selectedDefault.key,
              isExpanded: true,
              decoration: InputDecoration(
                labelText: tr('مسیر پیش‌فرض (بقیهٔ اپ‌ها)', 'Default route (all other apps)'),
                isDense: true,
                contentPadding: const EdgeInsets.symmetric(vertical: 4, horizontal: 10),
              ),
              items: [
                for (final t in targetItems)
                  DropdownMenuItem(
                    value: t.key,
                    child: Text(t.label, overflow: TextOverflow.ellipsis),
                  ),
              ],
              onChanged: (key) {
                final picked = targetItems.where((t) => t.key == key).firstOrNull;
                if (picked != null) {
                  _updateConfig(_config.copyWith(defaultTarget: picked));
                }
              },
            ),
          ),
          const SizedBox(height: 14),

          // Rules header
          Row(
            children: [
              Expanded(
                child: Text(
                  tr('قوانین مسیریابی (${_config.rules.length})',
                      'Routing rules (${_config.rules.length})'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 14.5,
                    fontWeight: FontWeight.w800,
                  ),
                ),
              ),
              IconButton(
                tooltip: tr('به‌روزرسانی لیست اپ‌ها', 'Refresh apps'),
                onPressed: _load,
                icon: const Icon(Icons.refresh_rounded, size: 20),
              ),
              FilledButton.tonalIcon(
                onPressed: () => _editRule(null),
                icon: const Icon(Icons.add_rounded, size: 17),
                label: Text(tr('قانون جدید', 'New rule')),
              ),
            ],
          ),
          const SizedBox(height: 8),

          if (_loading)
            const Padding(
              padding: EdgeInsets.all(24),
              child: Center(child: CircularProgressIndicator(strokeWidth: 2)),
            )
          else if (_config.rules.isEmpty)
            Container(
              padding: const EdgeInsets.all(18),
              decoration: BoxDecoration(
                color: _panel,
                borderRadius: BorderRadius.circular(18),
                border: Border.all(color: _strokeSoft),
              ),
              child: Text(
                tr(
                  'هنوز قانونی نساخته‌ای. مثلاً:\n• یوتیوب و تلگرام → Aether\n• هوش مصنوعی → چین Aether → Proton\n• اپ‌های بانکی و ایرانی → مستقیم (خارج از VPN)',
                  'No rules yet. Example:\n• YouTube & Telegram → Aether\n• AI apps → Chain\n• Iranian/banking apps → Direct (outside VPN)',
                ),
                style: const TextStyle(fontSize: 11.5, color: _textDim, height: 1.6),
              ),
            )
          else
            for (final rule in _config.rules)
              Container(
                margin: const EdgeInsets.only(bottom: 10),
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: _panel,
                  borderRadius: BorderRadius.circular(18),
                  border: Border.all(
                    color: rule.target.isDirect
                        ? _green.withValues(alpha: 0.35)
                        : _strokeSoft,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Icon(
                          rule.target.isDirect
                              ? Icons.verified_user_outlined
                              : Icons.alt_route_rounded,
                          size: 18,
                          color: rule.target.isDirect ? _green : _accent,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            rule.name.isEmpty ? tr('قانون بدون نام', 'Untitled rule') : rule.name,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontSize: 13.5,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                        ),
                        Switch(
                          value: rule.enabled,
                          onChanged: (v) {
                            final rules = _config.rules
                                .map((r) => r.id == rule.id ? r.copyWith(enabled: v) : r)
                                .toList();
                            _updateConfig(_config.copyWith(rules: rules));
                          },
                        ),
                      ],
                    ),
                    Text(
                      '${_targetLabel(rule.target)} · ${rule.packages.length} ${tr('اپ', 'apps')}',
                      style: TextStyle(
                        fontSize: 11,
                        color: rule.target.isDirect ? _green : _textDim,
                      ),
                    ),
                    if (rule.packages.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Wrap(
                        spacing: 6,
                        runSpacing: 4,
                        children: [
                          for (final pkg in rule.packages.take(6))
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                              decoration: BoxDecoration(
                                color: _panel2,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Row(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  if (appByPkg[pkg]?.iconB64 != null) ...[
                                    _AppIcon(app: appByPkg[pkg]!, size: 16),
                                    const SizedBox(width: 5),
                                  ],
                                  Text(
                                    _appLabel(pkg),
                                    style: const TextStyle(fontSize: 10, color: _textDim),
                                  ),
                                ],
                              ),
                            ),
                          if (rule.packages.length > 6)
                            Container(
                              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                              decoration: BoxDecoration(
                                color: _panel2,
                                borderRadius: BorderRadius.circular(999),
                              ),
                              child: Text(
                                '+${rule.packages.length - 6}',
                                style: const TextStyle(fontSize: 10, color: _textDim),
                              ),
                            ),
                        ],
                      ),
                    ],
                    const SizedBox(height: 4),
                    Row(
                      mainAxisAlignment: MainAxisAlignment.end,
                      children: [
                        TextButton.icon(
                          onPressed: () => _editRule(rule),
                          icon: const Icon(Icons.edit_outlined, size: 15),
                          label: Text(tr('ویرایش', 'Edit')),
                        ),
                        TextButton.icon(
                          style: TextButton.styleFrom(foregroundColor: _red),
                          onPressed: () => _deleteRule(rule),
                          icon: const Icon(Icons.delete_outline_rounded, size: 15),
                          label: Text(tr('حذف', 'Delete')),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
        ],
      ),
    );
  }
}

class _SmartRuleDialog extends StatefulWidget {
  const _SmartRuleDialog({
    required this.existing,
    required this.apps,
    required this.targets,
  });

  final SmartRouteRule? existing;
  final List<InstalledAppInfo> apps;
  final List<SmartRouteTarget> targets;

  @override
  State<_SmartRuleDialog> createState() => _SmartRuleDialogState();
}

class _SmartRuleDialogState extends State<_SmartRuleDialog> {
  final _nameCtrl = TextEditingController();
  final _searchCtrl = TextEditingController();
  late SmartRouteTarget _target;
  late Set<String> _selected;
  String _query = '';
  int _filter = 0; // 0=all, 1=iranian, 2=selected

  @override
  void initState() {
    super.initState();
    _nameCtrl.text = widget.existing?.name ?? '';
    _target = widget.existing?.target ?? SmartRouteTarget.direct;
    _selected = Set<String>.from(widget.existing?.packages ?? const []);
  }

  @override
  void dispose() {
    _nameCtrl.dispose();
    _searchCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final targetItems = widget.targets.isEmpty ? [SmartRouteTarget.direct] : widget.targets;
    final selectedTarget =
        targetItems.where((t) => t.key == _target.key).firstOrNull ?? SmartRouteTarget.direct;
    final q = _query.trim().toLowerCase();
    final filtered = widget.apps.where((a) {
      if (_filter == 1 && !a.isIranian) return false;
      if (_filter == 2 && !_selected.contains(a.packageName)) return false;
      if (q.isEmpty) return true;
      return a.label.toLowerCase().contains(q) || a.packageName.toLowerCase().contains(q);
    }).toList();

    return AlertDialog(
      backgroundColor: _panel,
      title: Text(widget.existing == null
          ? tr('قانون مسیریابی جدید', 'New routing rule')
          : tr('ویرایش قانون', 'Edit rule')),
      content: SizedBox(
        width: 480,
        height: 520,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            TextField(
              controller: _nameCtrl,
              decoration: InputDecoration(
                isDense: true,
                labelText: tr('نام گروه (مثلاً هوش مصنوعی)', 'Group name'),
              ),
            ),
            const SizedBox(height: 10),
            DropdownButtonFormField<String>(
              initialValue: selectedTarget.key,
              isExpanded: true,
              decoration: InputDecoration(
                isDense: true,
                labelText: tr('مقصد این گروه', 'Route target'),
              ),
              items: [
                for (final t in targetItems)
                  DropdownMenuItem(
                    value: t.key,
                    child: Text(t.label, overflow: TextOverflow.ellipsis),
                  ),
              ],
              onChanged: (key) {
                final picked = targetItems.where((t) => t.key == key).firstOrNull;
                if (picked != null) setState(() => _target = picked);
              },
            ),
            const SizedBox(height: 10),
            TextField(
              controller: _searchCtrl,
              decoration: InputDecoration(
                isDense: true,
                prefixIcon: const Icon(Icons.search_rounded, size: 18),
                hintText: tr('جستجوی نام اپ یا پکیج…', 'Search app or package…'),
              ),
              onChanged: (v) => setState(() => _query = v),
            ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 6,
              children: [
                ChoiceChip(
                  showCheckmark: false,
                  selected: _filter == 0,
                  label: Text(tr('همه', 'All')),
                  onSelected: (_) => setState(() => _filter = 0),
                ),
                ChoiceChip(
                  showCheckmark: false,
                  selected: _filter == 1,
                  label: Text(tr('اپ‌های ایرانی', 'Iranian')),
                  onSelected: (_) => setState(() => _filter = 1),
                ),
                ChoiceChip(
                  showCheckmark: false,
                  selected: _filter == 2,
                  label: Text(tr('انتخاب‌شده (${_selected.length})', 'Selected (${_selected.length})')),
                  onSelected: (_) => setState(() => _filter = 2),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Expanded(
              child: filtered.isEmpty
                  ? Center(
                      child: Text(
                        tr('اپی پیدا نشد', 'No app found'),
                        style: const TextStyle(color: _textDim, fontSize: 11.5),
                      ),
                    )
                  : ListView.builder(
                      itemCount: filtered.length,
                      itemBuilder: (ctx, i) {
                        final app = filtered[i];
                        final checked = _selected.contains(app.packageName);
                        void toggle() => setState(() {
                              if (checked) {
                                _selected.remove(app.packageName);
                              } else {
                                _selected.add(app.packageName);
                              }
                            });
                        return ListTile(
                          dense: true,
                          leading: _AppIcon(app: app),
                          title: Text(
                            app.label,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(fontSize: 11.5, fontWeight: FontWeight.w600),
                          ),
                          subtitle: Text(
                            app.packageName,
                            textDirection: TextDirection.ltr,
                            textAlign: TextAlign.left,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(fontSize: 9.5, color: _textDim),
                          ),
                          trailing: Checkbox(
                            value: checked,
                            onChanged: (_) => toggle(),
                          ),
                          onTap: toggle,
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: Text(tr('لغو', 'Cancel')),
        ),
        FilledButton(
          onPressed: _selected.isEmpty
              ? null
              : () {
                  final id = widget.existing?.id ??
                      'rule-${DateTime.now().millisecondsSinceEpoch}';
                  Navigator.of(context).pop(
                    SmartRouteRule(
                      id: id,
                      name: _nameCtrl.text.trim().isEmpty
                          ? selectedTarget.label
                          : _nameCtrl.text.trim(),
                      packages: _selected.toList(),
                      target: selectedTarget,
                      enabled: widget.existing?.enabled ?? true,
                    ),
                  );
                },
          child: Text(tr('ذخیره', 'Save')),
        ),
      ],
    );
  }
}
