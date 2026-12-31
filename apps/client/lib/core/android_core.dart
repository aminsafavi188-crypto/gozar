part of 'vpn_core_service.dart';

/// Complete Android implementation of [VpnCoreService]:
/// - Persistent JSON stores under Android `filesDir/multivpn/`
/// - Pure-Dart TCP latency pinger & Aether SNI/Endpoint prober (TLS + Fragment + UDP)
/// - Live MethodChannel (`multivpn/vpn`) control for `libbox` (`sing-box`),
///   `libaether.so` (`AetherSidecar`), `libpsiphon.so` (`PsiphonSidecar`),
///   multi-hop `detour` chains, and `liblantern.aar` (`LanternService`).
class AndroidChannelVpnCoreService implements VpnCoreService {
  AndroidChannelVpnCoreService([MethodChannel? channel])
      : _channel = channel ?? const MethodChannel('multivpn/vpn');

  final MethodChannel _channel;
  Directory? _storeDir;
  Future<Directory>? _dirFuture;
  bool _seeded = false;

  static const _version = '0.1.0-android';

  @override
  String get sourceLabel => 'Android Native (libbox · Aether · Psiphon · Lantern)';

  @override
  void dispose() {}

  Future<Directory> _dir() {
    final existing = _dirFuture;
    if (existing != null) return existing;
    final future = _initDir();
    _dirFuture = future;
    return future;
  }

  Future<Directory> _initDir() async {
    String? base;
    try {
      base = await _channel.invokeMethod<String>('getDataDir');
    } catch (_) {}
    final root = Directory(
      base != null && base.isNotEmpty
          ? '$base/multivpn'
          : '${Directory.systemTemp.path}/multivpn-android',
    );
    if (!root.existsSync()) root.createSync(recursive: true);
    _storeDir = root;
    await _ensureSeeded();
    return root;
  }

  Future<String?> _secureRead(String name) async {
    try {
      return await _channel.invokeMethod<String>('secure_read', {'name': name});
    } on MissingPluginException {
      final f = File('${_storeDir!.path}/$name');
      if (!f.existsSync()) return null;
      return f.readAsString();
    }
  }

  Future<bool> _secureWrite(String name, String content) async {
    try {
      final ok = await _channel.invokeMethod<bool>('secure_write', {
        'name': name,
        'value': content,
      });
      return ok ?? false;
    } on MissingPluginException {
      await File('${_storeDir!.path}/$name').writeAsString(content);
      return true;
    }
  }

  Future<bool> _secureExists(String name) async {
    try {
      return await _channel.invokeMethod<bool>('secure_exists', {'name': name}) ?? false;
    } on MissingPluginException {
      return File('${_storeDir!.path}/$name').existsSync();
    }
  }

  Future<void> _ensureSeeded() async {
    if (_seeded) return;
    _seeded = true;
    if (!await _secureExists('aether-profiles.json')) {
      await _secureWrite('aether-profiles.json', jsonEncode(_defaultAetherProfiles()));
    }
    if (!await _secureExists('lantern-profiles.json')) {
      await _secureWrite('lantern-profiles.json', jsonEncode([
        {'id': 'smart', 'name': 'Lantern · Smart', 'tag': '', 'environment': 'prod', 'log_level': 'info'},
      ]));
    }
    if (!await _secureExists('psiphon-profiles.json')) {
      await _secureWrite('psiphon-profiles.json', jsonEncode([
        {
          'id': 'auto',
          'name': 'Psiphon · Auto',
          'egress_region': '',
          'socks_port': 1080,
          'http_port': 0,
          'split_tunnel_own_region': false,
          'split_tunnel_regions': '',
          'upstream_proxy_url': '',
          'disable_local_socks': false,
        },
      ]));
    }
    if (!await _secureExists('proton-profiles.json')) {
      await _secureWrite('proton-profiles.json', jsonEncode([
        {
          'id': 'proton-auto',
          'name': 'Proton VPN · Auto',
          'account_id': '',
          'server_id': '',
          'socks_port': 18190,
          'upstream_proxy_url': '',
          'mtu': 1280,
        },
      ]));
    }
    if (!await _secureExists('settings.json')) {
      await _secureWrite(
        'settings.json',
        jsonEncode(const AppSettings(mode: 'tun', tunStack: 'mixed').toJson()),
      );
      await _secureWrite('.android-tun-stack-v2', '1');
    } else if (!await _secureExists('.android-tun-stack-v2')) {
      // One-time upgrade from early auto-seeded `gvisor` (no GSO on Android,
      // capped around ~18 Mbps) to `mixed` (kernel TCP + gVisor UDP).
      try {
        final raw = await _secureRead('settings.json');
        if (raw != null && raw.isNotEmpty) {
          final decoded = jsonDecode(raw);
          if (decoded is Map && decoded['tun_stack'] == 'gvisor') {
            decoded['tun_stack'] = 'mixed';
            await _secureWrite('settings.json', jsonEncode(decoded));
          }
        }
      } catch (_) {}
      await _secureWrite('.android-tun-stack-v2', '1');
    }
    if (!await _secureExists('profiles.json')) {
      await _secureWrite('profiles.json', jsonEncode([
        {
          'id': 'aether-smart',
          'name': 'Smart · هوشمند (Aether Auto)',
          'engine': 'aether',
          'server': 'Cloudflare WARP',
          'uri': 'aether://smart-auto',
        },
        {
          'id': 'psiphon-auto',
          'name': 'Psiphon · Auto',
          'engine': 'psiphon',
          'server': 'Psiphon Network',
          'uri': 'psiphon://auto',
        },
        {
          'id': 'lantern-smart',
          'name': 'Lantern · Smart',
          'engine': 'lantern',
          'server': 'Lantern Radiance',
          'uri': 'lantern://auto',
        },
        {
          'id': 'proton-auto',
          'name': 'Proton VPN · Auto',
          'engine': 'proton',
          'server': 'Proton VPN',
          'uri': 'proton://auto',
        },
      ]));
    }
  }

  List<Map<String, dynamic>> _defaultAetherProfiles() => [
        {
          'id': 'smart-auto',
          'name': 'Smart · هوشمند (Auto)',
          'protocol': 'masque',
          'transport': 'h3',
          'scan': 'smart',
          'smart_fallback': true,
          'noize': 'firewall',
          'ip': 'v4',
          'quick_reconnect': false,
          'bind': '127.0.0.1:1819',
          'masque_sni': 'chatgpt.com,cdnjs.cloudflare.com,speed.cloudflare.com,www.cloudflare.com',
        },
        {
          'id': 'masque-h2',
          'name': 'MASQUE · HTTP/2 (ضدفیلتر)',
          'protocol': 'masque',
          'transport': 'h2',
          'scan': 'balanced',
          'smart_fallback': true,
          'noize': 'firewall',
          'fragment': true,
          'ip': 'v4',
          'quick_reconnect': true,
          'bind': '127.0.0.1:1819',
          'masque_sni': 'chatgpt.com,openai.com,npmjs.com,cdnjs.cloudflare.com,speed.cloudflare.com',
        },
        {
          'id': 'masque-h3',
          'name': 'MASQUE · HTTP/3',
          'protocol': 'masque',
          'transport': 'h3',
          'scan': 'balanced',
          'smart_fallback': false,
          'ip': 'v4',
          'quick_reconnect': true,
          'bind': '127.0.0.1:1819',
        },
        {
          'id': 'wg-gfw',
          'name': 'WireGuard · GFW',
          'protocol': 'wg',
          'transport': 'h3',
          'scan': 'thorough',
          'smart_fallback': false,
          'noize': 'gfw',
          'ip': 'v4',
          'quick_reconnect': true,
          'bind': '127.0.0.1:1819',
        },
      ];

  Future<List<Map<String, dynamic>>> _readList(String filename) async {
    await _dir();
    final raw = await _secureRead(filename);
    if (raw == null || raw.isEmpty) return [];
    try {
      final decoded = jsonDecode(raw);
      if (decoded is List) {
        return decoded.whereType<Map>().map((e) => Map<String, dynamic>.from(e)).toList();
      }
    } catch (_) {}
    return [];
  }

  Future<void> _writeList(String filename, List<Map<String, dynamic>> items) async {
    await _dir();
    await _secureWrite(filename, jsonEncode(items));
  }

  String _slug(String s, String fallback) {
    final clean = s
        .toLowerCase()
        .replaceAll(RegExp(r'[^a-z0-9]+'), '-')
        .replaceAll(RegExp(r'^-+|-+$'), '');
    return clean.isEmpty ? '$fallback-${DateTime.now().millisecondsSinceEpoch % 10000}' : clean;
  }

  Future<Map<String, dynamic>> _nativeStatus() async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('status');
      return res ?? const {};
    } catch (_) {
      return const {};
    }
  }

  @override
  Future<String?> pingVersion() async => _version;

  @override
  Future<List<EngineInfo>> engineStatuses() async {
    final st = await _nativeStatus();
    final sbState = st['sing_box_state'] as String? ?? 'stopped';
    final activeEng = st['active_engine'] as String?;
    final lanternState = st['lantern_state'] as String? ?? 'stopped';
    final psiphonState = st['psiphon_state'] as String? ?? 'disconnected';
    final aetherRunning = st['aether_running'] == true;
    final aetherAvail = st['aether_available'] == true;
    final psiphonAvail = st['psiphon_available'] == true;
    final protonState = st['proton_state'] as String? ?? 'disconnected';
    final protonRunning = st['proton_running'] == true;
    final protonAvail = st['proton_available'] == true;
    final xrayAvail = st['xray_available'] == true;

    return [
      EngineInfo(
        kind: 'sing_box',
        label: 'sing-box',
        coreBinary: 'libbox.so',
        statusState: (sbState == 'connected' || activeEng == 'sing_box' || activeEng == 'chain')
            ? sbState
            : 'stopped',
        available: true,
      ),
      EngineInfo(
        kind: 'xray',
        label: 'Xray-core',
        coreBinary: 'libxray.so',
        statusState: 'stopped',
        available: xrayAvail,
      ),
      EngineInfo(
        kind: 'psiphon',
        label: 'Psiphon',
        coreBinary: 'libpsiphon.so',
        statusState: (psiphonState == 'connected' && sbState == 'connected')
            ? 'connected'
            : (psiphonState == 'connecting' || (activeEng == 'psiphon' && sbState == 'starting'))
                ? 'starting'
                : 'stopped',
        available: psiphonAvail,
      ),
      EngineInfo(
        kind: 'aether',
        label: 'Aether',
        coreBinary: 'libaether.so',
        statusState: (sbState == 'connected' && activeEng == 'aether' && aetherRunning)
            ? 'connected'
            : (activeEng == 'aether' && (sbState == 'starting' || aetherRunning))
                ? 'starting'
                : 'stopped',
        available: aetherAvail,
      ),
      EngineInfo(
        kind: 'lantern',
        label: 'Lantern',
        coreBinary: 'libgojni.so',
        statusState: lanternState,
        available: true,
      ),
      EngineInfo(
        kind: 'proton',
        label: 'Proton VPN',
        coreBinary: 'libproton.so',
        statusState: (sbState == 'connected' && protonRunning && protonState == 'connected')
            ? 'connected'
            : ((activeEng == 'proton' || activeEng == 'chain') &&
                    (protonState == 'connecting' || protonRunning || sbState == 'starting'))
                ? 'starting'
                : 'stopped',
        available: protonAvail,
      ),
    ];
  }

  @override
  Future<List<ProfileInfo>> listProfiles() async {
    final raw = await _readList('profiles.json');
    var changed = false;
    for (final p in raw) {
      if ((p['engine'] as String? ?? '') == 'sing_box' &&
          uriNeedsXrayFork(p['uri'] as String? ?? '')) {
        p['engine'] = 'xray';
        changed = true;
      }
    }
    if (changed) await _writeList('profiles.json', raw);
    return raw.map(ProfileInfo.fromJson).toList();
  }

  static String? _engineForScheme(String scheme) => switch (scheme.toLowerCase()) {
        'vless' ||
        'vmess' ||
        'trojan' ||
        'ss' ||
        'hysteria2' ||
        'hy2' ||
        'tuic' ||
        'wireguard' ||
        'wg' ||
        'socks' ||
        'socks5' =>
          'sing_box',
        'aether' => 'aether',
        'psiphon' => 'psiphon',
        'lantern' => 'lantern',
        'proton' => 'proton',
        _ => null,
      };

  static String _serverFromUri(String uri) {
    final scheme = uri.split('://').first.toLowerCase();
    if (scheme == 'vmess') {
      try {
        final raw = uri.substring('vmess://'.length).split('#').first;
        final j = jsonDecode(utf8.decode(base64Decode(raw)));
        if (j is Map) return '${j['add'] ?? ''}:${j['port'] ?? 443}';
      } catch (_) {}
    }
    try {
      final parsed = Uri.parse(uri);
      if (parsed.host.isNotEmpty) {
        return parsed.hasPort ? '${parsed.host}:${parsed.port}' : parsed.host;
      }
    } catch (_) {}
    return '';
  }

  @override
  Future<Map<String, dynamic>> importUris({
    String text = '',
    List<String> uris = const [],
  }) async => const {
    'ok': false,
    'added': 0,
    'skipped': 0,
    'profiles': <dynamic>[],
  };

  @override
  Future<AetherProfileInfo?> parseAetherUri(String uri) async => null;

  Future<Map<String, dynamic>> _readJsonMap(String filename) async {
    await _dir();
    final raw = await _secureRead(filename);
    if (raw == null || raw.isEmpty) return <String, dynamic>{};
    try {
      final decoded = jsonDecode(raw);
      if (decoded is Map) return Map<String, dynamic>.from(decoded);
    } catch (_) {}
    return <String, dynamic>{};
  }

  Future<void> _writeJsonMap(String filename, Map<String, dynamic> map) async {
    await _dir();
    await _secureWrite(filename, jsonEncode(map));
  }

  String _uriKey(String uri) => uri.split('#').first.trim();

  List<String> _decodeTextLines(String text) {
    final t = text.trim();
    if (t.isEmpty) return const [];
    if (!t.contains('://')) {
      final norm = t.replaceAll(RegExp(r'\s+'), '').replaceAll(RegExp(r'=+$'), '');
      final padded = norm.length % 4 == 0
          ? norm
          : norm + ('=' * (4 - norm.length % 4));
      String? decoded;
      try {
        decoded = utf8.decode(base64Decode(padded));
      } catch (_) {
        try {
          decoded = utf8.decode(base64Decode(base64Url.normalize(norm)));
        } catch (_) {}
      }
      if (decoded != null && decoded.contains('://')) {
        return decoded
            .split(RegExp(r'\r?\n'))
            .map((l) => l.trim())
            .toList();
      }
    }
    return t.split(RegExp(r'\r?\n')).map((l) => l.trim()).toList();
  }

  Map<String, dynamic>? _parseShareUri(String trimmed) {
    final idx = trimmed.indexOf('://');
    if (idx <= 0) return null;
    final scheme = trimmed.substring(0, idx).toLowerCase();
    var engine = _engineForScheme(scheme);
    if (engine == null) return null;
    if (engine == 'sing_box' && uriNeedsXrayFork(trimmed)) engine = 'xray';
    final server = _serverFromUri(trimmed);
    final hashIdx = trimmed.indexOf('#');
    String name;
    if (hashIdx >= 0 && hashIdx + 1 < trimmed.length) {
      try {
        name = Uri.decodeComponent(trimmed.substring(hashIdx + 1)).trim();
      } catch (_) {
        name = trimmed.substring(hashIdx + 1).trim();
      }
    } else {
      name = server.isNotEmpty
          ? '${scheme.toUpperCase()} · $server'
          : scheme.toUpperCase();
    }
    if (name.isEmpty) {
      name = server.isNotEmpty
          ? '${scheme.toUpperCase()} · $server'
          : scheme.toUpperCase();
    }
    final id = _slug(name, scheme);
    return <String, dynamic>{
      'id': id,
      'name': name,
      'engine': engine,
      'server': server,
      'uri': trimmed,
      'source': '',
      'latency_ms': null,
    };
  }

  String _uniqueIdAgainst(String base, Set<String> used) {
    if (!used.contains(base)) return base;
    for (var n = 2; n < 1000; n++) {
      final candidate = '$base-$n';
      if (!used.contains(candidate)) return candidate;
    }
    return '$base-${DateTime.now().millisecondsSinceEpoch ~/ 1000}';
  }

  @override
  Future<Map<String, dynamic>> syncSubscription({
    required String source,
    required List<String> texts,
    bool full = true,
  }) async {
    final src = source.trim();
    if (src.isEmpty) return {'ok': false, 'error': 'source is required'};
    final profiles = await _readList('profiles.json');
    final kept = <Map<String, dynamic>>[];
    final oldSame = <String, Map<String, dynamic>>{};
    for (final p in profiles) {
      if ((p['source'] as String? ?? '') == src) {
        oldSame[_uriKey(p['uri'] as String? ?? '')] =
            Map<String, dynamic>.from(p);
      } else {
        kept.add(Map<String, dynamic>.from(p));
      }
    }
    final usedIds = <String>{
      for (final p in kept) (p['id'] as String? ?? '').trim(),
    };
    final newSame = <Map<String, dynamic>>[];
    final seen = <String>{};
    var added = 0;
    var updated = 0;
    var skipped = 0;
    for (final text in texts) {
      for (final raw in _decodeTextLines(text)) {
        final l = raw.trim();
        if (l.isEmpty || l.startsWith('#') || l.startsWith('//')) continue;
        if (!l.contains('://') ||
            l.startsWith('http://') ||
            l.startsWith('https://')) {
          skipped++;
          continue;
        }
        final key = _uriKey(l);
        if (!seen.add(key)) {
          skipped++;
          continue;
        }
        final parsed = _parseShareUri(l);
        if (parsed == null) {
          skipped++;
          continue;
        }
        // Adopt a manual profile with the same URI into this subscription;
        // links owned by another subscription are left untouched.
        final adoptIdx = kept.indexWhere(
          (p) =>
              (p['source'] as String? ?? '').isEmpty &&
              _uriKey(p['uri'] as String? ?? '') == key,
        );
        if (adoptIdx >= 0) {
          oldSame[key] = kept.removeAt(adoptIdx);
        }
        final old = oldSame.remove(key);
        if (old != null) {
          final changed =
              old['name'] != parsed['name'] ||
              old['engine'] != parsed['engine'] ||
              old['server'] != parsed['server'] ||
              old['uri'] != l ||
              (old['source'] as String? ?? '') != src;
          old['name'] = parsed['name'];
          old['engine'] = parsed['engine'];
          old['server'] = parsed['server'];
          old['uri'] = l;
          old['source'] = src;
          newSame.add(old);
          if (changed) updated++;
        } else {
          final p = Map<String, dynamic>.from(parsed);
          final id = _uniqueIdAgainst(p['id'] as String? ?? '', usedIds);
          p['id'] = id;
          usedIds.add(id);
          p['source'] = src;
          p['latency_ms'] = null;
          newSame.add(p);
          added++;
        }
      }
    }
    if (newSame.isEmpty) {
      return {'ok': false, 'error': 'no valid configs found'};
    }
    var removed = 0;
    if (full) {
      removed = oldSame.length;
    } else {
      final present = newSame
          .map((p) => _uriKey(p['uri'] as String? ?? ''))
          .toSet();
      for (final e in oldSame.entries) {
        if (!present.contains(e.key)) newSame.add(e.value);
      }
    }
    kept.addAll(newSame);
    await _writeList('profiles.json', kept);
    final count = kept.where((p) => p['source'] == src).length;
    final states = await _readJsonMap('subscriptions.json');
    states[src] = <String, dynamic>{
      'last_updated': DateTime.now().millisecondsSinceEpoch ~/ 1000,
      'count': count,
    };
    await _writeJsonMap('subscriptions.json', states);
    return <String, dynamic>{
      'ok': true,
      'added': added,
      'updated': updated,
      'removed': removed,
      'total': count,
      'skipped': skipped,
      'states': states,
    };
  }

  @override
  Future<Map<String, dynamic>> subscriptionStates() async {
    final states = await _readJsonMap('subscriptions.json');
    return Map<String, dynamic>.from(states);
  }

  @override
  Future<Map<String, dynamic>> loadAppPrefs() => _readJsonMap('app_prefs.json');

  @override
  Future<bool> saveAppPrefs(Map<String, dynamic> prefs) async {
    await _writeJsonMap('app_prefs.json', prefs);
    return true;
  }

  @override
  Future<Map<String, int?>> pingProfiles(List<String> ids) async {
    if (ids.isEmpty) return const {};
    final list = await _readList('profiles.json');
    final indexById = <String, int>{};
    for (var i = 0; i < list.length; i++) {
      final id = list[i]['id'] as String? ?? '';
      if (ids.contains(id)) indexById[id] = i;
    }
    Future<MapEntry<String, int?>> pingOne(String id) async {
      final idx = indexById[id];
      if (idx == null) return MapEntry(id, null);
      final uri = list[idx]['uri'] as String? ?? '';
      final server = _serverFromUri(uri);
      final hostPort = server.isNotEmpty
          ? server
          : (list[idx]['server'] as String? ?? '');
      if (hostPort.isEmpty) return MapEntry(id, null);
      var host = hostPort;
      var port = 443;
      final cIdx = hostPort.lastIndexOf(':');
      if (cIdx > 0 && !hostPort.endsWith(']')) {
        host = hostPort.substring(0, cIdx).replaceAll('[', '').replaceAll(']', '');
        port = int.tryParse(hostPort.substring(cIdx + 1)) ?? 443;
      }
      final sw = Stopwatch()..start();
      try {
        final sock = await Socket.connect(
          host,
          port,
          timeout: const Duration(seconds: 4),
        );
        sw.stop();
        sock.destroy();
        return MapEntry(id, sw.elapsedMilliseconds);
      } catch (_) {
        return MapEntry(id, null);
      }
    }

    final entries = await Future.wait(indexById.keys.map(pingOne));
    final out = <String, int?>{};
    var dirty = false;
    for (final e in entries) {
      out[e.key] = e.value;
      if (e.value != null) {
        list[indexById[e.key]!]['latency_ms'] = e.value;
        dirty = true;
      }
    }
    if (dirty) await _writeList('profiles.json', list);
    return out;
  }

  @override
  Future<ProfileInfo?> addProfile(String uri) async {
    final trimmed = uri.trim();
    final idx = trimmed.indexOf('://');
    if (idx <= 0) return null;
    final scheme = trimmed.substring(0, idx).toLowerCase();
    var engine = _engineForScheme(scheme);
    if (engine == null) return null;
    if (engine == 'sing_box' && uriNeedsXrayFork(trimmed)) engine = 'xray';

    final server = _serverFromUri(trimmed);
    final hashIdx = trimmed.indexOf('#');
    final name = hashIdx >= 0 && hashIdx + 1 < trimmed.length
        ? Uri.decodeComponent(trimmed.substring(hashIdx + 1)).trim()
        : (server.isNotEmpty ? '${scheme.toUpperCase()} · $server' : scheme.toUpperCase());
    final id = _slug(name, scheme);

    final entry = <String, dynamic>{
      'id': id,
      'name': name,
      'engine': engine,
      'server': server,
      'uri': trimmed,
    };
    final list = await _readList('profiles.json');
    list.removeWhere((p) => p['id'] == id);
    list.add(entry);
    await _writeList('profiles.json', list);
    return ProfileInfo.fromJson(entry);
  }

  @override
  Future<bool> deleteProfile(String id) async {
    final list = await _readList('profiles.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('profiles.json', list);
    return true;
  }

  @override
  Future<int?> pingProfile(String id) async {
    final list = await _readList('profiles.json');
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx < 0) return null;
    final uri = list[idx]['uri'] as String? ?? '';
    final server = _serverFromUri(uri);
    final hostPort = server.isNotEmpty ? server : (list[idx]['server'] as String? ?? '');
    if (hostPort.isEmpty) return null;

    var host = hostPort;
    var port = 443;
    final cIdx = hostPort.lastIndexOf(':');
    if (cIdx > 0 && !hostPort.endsWith(']')) {
      host = hostPort.substring(0, cIdx).replaceAll('[', '').replaceAll(']', '');
      port = int.tryParse(hostPort.substring(cIdx + 1)) ?? 443;
    }

    final sw = Stopwatch()..start();
    try {
      final sock = await Socket.connect(host, port, timeout: const Duration(seconds: 4));
      sw.stop();
      sock.destroy();
      final ms = sw.elapsedMilliseconds;
      list[idx]['latency_ms'] = ms;
      await _writeList('profiles.json', list);
      return ms;
    } catch (_) {
      return null;
    }
  }

  @override
  Future<ProfileInfo?> upsertProfile(
      String? id, String protocol, Map<String, String> fields) async {
    final name = (fields['name'] ?? '').trim();
    // Accept both 'host' (from _ProfileFormDialog) and 'server' (legacy).
    final rawServer = (fields['host'] ?? fields['server'] ?? '').trim();
    final server = rawServer.replaceAll('[', '').replaceAll(']', '');
    final port = (fields['port'] ?? '').trim().isNotEmpty
        ? fields['port']!.trim()
        : '443';
    if (server.isEmpty) return null;

    final hostForUri = server.contains(':') ? '[$server]' : server;
    final proto = protocol.trim().toLowerCase();
    final frag = name.isNotEmpty ? '#${Uri.encodeComponent(name)}' : '';
    final String uri;

    if (proto == 'vmess') {
      final vmess = <String, dynamic>{
        'v': '2',
        'ps': name.isEmpty ? 'VMess · $server' : name,
        'add': server,
        'port': port,
        'id': (fields['uuid'] ?? '').trim(),
        'aid': (fields['alter_id'] ?? '0').trim().isEmpty
            ? '0'
            : fields['alter_id']!.trim(),
        'scy': 'auto',
        'net': (fields['transport'] ?? fields['type'] ?? 'tcp').trim(),
        'type': 'none',
        'host': (fields['ws_host'] ?? '').trim(),
        'path': (fields['path'] ?? '').trim(),
        'tls': (fields['tls'] == '1' || fields['tls'] == 'true') ? 'tls' : '',
        'sni': (fields['sni'] ?? '').trim(),
      };
      final encoded = base64Encode(utf8.encode(jsonEncode(vmess)));
      uri = 'vmess://$encoded';
    } else if (proto == 'ss') {
      final method = (fields['method'] ?? 'aes-256-gcm').trim();
      final pass = (fields['password'] ?? '').trim();
      final userInfo = base64Encode(utf8.encode('$method:$pass'));
      uri = 'ss://$userInfo@$hostForUri:$port$frag';
    } else {
      final uuid = (fields['uuid'] ?? '').trim();
      final password = (fields['password'] ?? '').trim();
      final user = proto == 'tuic'
          ? '${Uri.encodeComponent(uuid)}:${Uri.encodeComponent(password)}'
          : Uri.encodeComponent(uuid.isNotEmpty ? uuid : password);
      final query = <String, String>{};
      void putQ(String k, String? v) {
        final t = (v ?? '').trim();
        if (t.isNotEmpty) query[k] = t;
      }

      putQ('security', fields['security']);
      putQ('sni', fields['sni']);
      putQ('fp', fields['fp']);
      putQ('pbk', fields['pbk']);
      putQ('sid', fields['sid']);
      putQ('flow', fields['flow']);
      putQ('type', fields['transport'] ?? fields['type']);
      putQ('host', fields['ws_host']);
      putQ('path', fields['path']);
      putQ('obfs-password', fields['obfs_password']);
      putQ('congestion_control', fields['congestion']);
      if (fields['allow_insecure'] == '1' || fields['allowInsecure'] == '1') {
        query['allowInsecure'] = '1';
      }
      if (fields['insecure'] == '1') {
        query['insecure'] = '1';
      }
      final qStr = query.isEmpty
          ? ''
          : '?${query.entries.map((e) => '${e.key}=${Uri.encodeComponent(e.value)}').join('&')}';
      uri = '$proto://$user@$hostForUri:$port$qStr$frag';
    }

    final finalId = (id != null && id.isNotEmpty)
        ? id
        : _slug(name.isEmpty ? server : name, proto);

    final entry = <String, dynamic>{
      'id': finalId,
      'name': name.isEmpty ? '$proto · $server' : name,
      'engine': (proto == 'vless' && uriNeedsXrayFork(uri))
          ? 'xray'
          : 'sing_box',
      'server': '$server:$port',
      'uri': uri,
    };
    final list = await _readList('profiles.json');
    final idx = list.indexWhere((p) => p['id'] == finalId);
    if (idx >= 0) {
      list[idx] = entry;
    } else {
      list.add(entry);
    }
    await _writeList('profiles.json', list);
    return ProfileInfo.fromJson(entry);
  }

  @override
  Future<AppSettings> getSettings() async {
    await _dir();
    final raw = await _secureRead('settings.json');
    if (raw != null && raw.isNotEmpty) {
      try {
        final j = jsonDecode(raw);
        if (j is Map) return AppSettings.fromJson(Map<String, dynamic>.from(j));
      } catch (_) {}
    }
    return const AppSettings(mode: 'tun', tunStack: 'mixed');
  }

  @override
  Future<bool> setSettings(AppSettings settings) async {
    await _dir();
    return _secureWrite('settings.json', jsonEncode(settings.toJson()));
  }

  @override
  Future<StatsInfo> getStats() async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('stats');
      if (res != null) return StatsInfo.fromJson(res);
    } catch (_) {}
    return const StatsInfo();
  }

  @override
  Future<List<ChainInfo>> listChains() async {
    final list = await _readList('chains.json');
    return list.map(ChainInfo.fromJson).toList();
  }

  @override
  Future<ChainInfo?> saveChain(ChainInfo chain) async {
    final list = await _readList('chains.json');
    var id = chain.id.trim();
    if (id.isEmpty) {
      final base = _slug(chain.name, 'chain');
      id = base;
      var n = 2;
      while (list.any((p) => p['id'] == id)) {
        id = '$base-$n';
        n++;
      }
    }
    final saved = chain.copyWith(id: id);
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx >= 0) {
      list[idx] = saved.toJson();
    } else {
      list.add(saved.toJson());
    }
    await _writeList('chains.json', list);
    return saved;
  }

  @override
  Future<bool> deleteChain(String id) async {
    final list = await _readList('chains.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('chains.json', list);
    return true;
  }

  @override
  Future<ConnectResult> connect(ProfileInfo profile) async {
    final s = await getSettings();
    final uri = profile.uri.trim();
    if (uri.startsWith('aether://')) {
      var id = uri.substring('aether://'.length).split('#').first.split('?').first.trim();
      if (id.isEmpty) id = 'smart-auto';
      return connectAether(id);
    }
    if (uri.startsWith('psiphon://')) {
      var id = uri.substring('psiphon://'.length).split('#').first.split('?').first.trim();
      if (id.isEmpty) id = 'auto';
      return connectPsiphon(id);
    }
    if (uri.startsWith('proton://')) {
      var id = uri.substring('proton://'.length).split('#').first.split('?').first.trim();
      if (id.isEmpty || id == 'auto') id = 'proton-auto';
      return connectProton(id);
    }
    if (uri.startsWith('lantern://')) {
      var id = uri.substring('lantern://'.length).split('#').first.split('?').first.trim();
      if (id.isEmpty) id = 'smart';
      return connectLantern(id);
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect', {
        'uri': uri,
        'profile_id': profile.id,
        'settings': s.toJson(),
      });
      return ConnectResult(
        ok: res?['ok'] == true,
        error: res?['error'] as String?,
        strategy: res?['strategy'] as String?,
      );
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<ConnectResult> connectChain(ChainInfo chain) async {
    if (chain.uris.isEmpty) {
      return const ConnectResult(ok: false, error: 'Empty chain');
    }
    final s = await getSettings();
    final aethers = await listAetherProfiles();
    final psiphons = await listPsiphonProfiles();
    final lanterns = await listLanternProfiles();
    final protons = await listProtonProfiles();

    // If Lantern is sole hop, launch LanternService standalone.
    if (chain.uris.length == 1 && chain.uris.first.startsWith('lantern://')) {
      final id = chain.uris.first
          .substring('lantern://'.length)
          .split('#')
          .first
          .split('?')
          .first
          .trim();
      return connectLantern(id.isEmpty ? 'smart' : id);
    }

    final hops = <Map<String, dynamic>>[];
    for (final rawUri in chain.uris) {
      final uri = rawUri.trim();
      if (uri.startsWith('aether://')) {
        final id = uri.substring('aether://'.length).split('#').first.split('?').first;
        final prof = aethers.where((p) => p.id == id).firstOrNull ?? aethers.firstOrNull;
        hops.add({
          'kind': 'aether',
          'uri': uri,
          'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'default' : id},
        });
      } else if (uri.startsWith('psiphon://')) {
        final id = uri.substring('psiphon://'.length).split('#').first.split('?').first;
        final prof = psiphons.where((p) => p.id == id).firstOrNull ?? psiphons.firstOrNull;
        hops.add({
          'kind': 'psiphon',
          'uri': uri,
          'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'auto' : id},
        });
      } else if (uri.startsWith('proton://')) {
        final rawId = uri.substring('proton://'.length).split('#').first.split('?').first.trim();
        final id = (rawId.isEmpty || rawId == 'auto') ? 'proton-auto' : rawId;
        final prof = protons.where((p) => p.id == id).firstOrNull ??
            protons.where((p) => p.id == rawId).firstOrNull ??
            protons.firstOrNull;
        hops.add({
          'kind': 'proton',
          'uri': uri,
          'profile': prof?.toJson() ?? {'id': id},
        });
      } else if (uri.startsWith('lantern://')) {
        if (hops.isNotEmpty) {
          return const ConnectResult(
            ok: false,
            error: 'Lantern can only be the first hop (entry) in a chain',
          );
        }
        final id = uri
            .substring('lantern://'.length)
            .split('#')
            .first
            .split('?')
            .first
            .trim();
        final prof = lanterns.where((p) => p.id == id).firstOrNull ??
            lanterns.firstOrNull;
        hops.add({
          'kind': 'lantern',
          'uri': uri,
          'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'smart' : id},
        });
      } else {
        hops.add({'kind': 'sing_box', 'uri': uri});
      }
    }

    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_chain', {
        'hops': hops,
        'label': chain.name,
        'settings': s.toJson(),
      });
      return ConnectResult(
        ok: res?['ok'] == true,
        error: res?['error'] as String?,
        strategy: res?['strategy'] as String?,
      );
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<void> disconnect() async {
    try {
      await _channel.invokeMethod('disconnect');
    } catch (_) {}
  }

  // ---- Aether --------------------------------------------------------------

  @override
  Future<List<AetherProfileInfo>> listAetherProfiles() async {
    final list = await _readList('aether-profiles.json');
    return list.map(AetherProfileInfo.fromJson).toList();
  }

  @override
  Future<AetherProfileInfo?> saveAetherProfile(AetherProfileInfo profile) async {
    final list = await _readList('aether-profiles.json');
    final id = profile.id.isNotEmpty ? profile.id : _slug(profile.name, 'aether');
    final payload = Map<String, dynamic>.from(profile.data)
      ..['id'] = id
      ..['name'] = profile.name;
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx >= 0) {
      list[idx] = payload;
    } else {
      list.add(payload);
    }
    await _writeList('aether-profiles.json', list);
    return AetherProfileInfo.fromJson(payload);
  }

  @override
  Future<bool> deleteAetherProfile(String id) async {
    final list = await _readList('aether-profiles.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('aether-profiles.json', list);
    return true;
  }

  @override
  Future<ConnectResult> connectAether(String id) async {
    final s = await getSettings();
    final profiles = await listAetherProfiles();
    final prof = profiles.where((p) => p.id == id).firstOrNull;
    if (prof == null) {
      return ConnectResult(ok: false, error: 'Unknown Aether profile: $id');
    }
    Map<String, dynamic>? hints;
    final isSmart = prof.flag('smart_fallback') || prof.str('scan') == 'smart';
    if (isSmart) {
      hints = await _AndroidAetherProber.buildSmartHints(prof.str('masque_sni'));
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_aether', {
        'profile': prof.toJson(),
        'hints': ?hints,
        'settings': s.toJson(),
      });
      return ConnectResult(
        ok: res?['ok'] == true,
        error: res?['error'] as String?,
        strategy: res?['strategy'] as String?,
      );
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<AetherSniReport> scanAetherSni(
          {String snis = '', String? edge, int timeoutMs = 1400}) =>
      _AndroidAetherProber.scanSnis(snis: snis, edge: edge, timeoutMs: timeoutMs);

  @override
  Future<AetherEndpointReport> scanAetherEndpoints({
    String mode = 'all',
    String customIps = '',
    String sni = '',
    int maxProbes = 48,
    int timeoutMs = 1200,
  }) =>
      _AndroidAetherProber.scanEndpoints(
        mode: mode,
        customIps: customIps,
        sni: sni,
        maxProbes: maxProbes,
        timeoutMs: timeoutMs,
      );

  // ---- Lantern -------------------------------------------------------------

  @override
  Future<List<LanternProfileInfo>> listLanternProfiles() async {
    final list = await _readList('lantern-profiles.json');
    return list.map(LanternProfileInfo.fromJson).toList();
  }

  @override
  Future<LanternProfileInfo?> saveLanternProfile(LanternProfileInfo profile) async {
    final list = await _readList('lantern-profiles.json');
    final id = profile.id.isNotEmpty ? profile.id : _slug(profile.name, 'lantern');
    final payload = Map<String, dynamic>.from(profile.data)
      ..['id'] = id
      ..['name'] = profile.name;
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx >= 0) {
      list[idx] = payload;
    } else {
      list.add(payload);
    }
    await _writeList('lantern-profiles.json', list);
    return LanternProfileInfo.fromJson(payload);
  }

  @override
  Future<bool> deleteLanternProfile(String id) async {
    final list = await _readList('lantern-profiles.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('lantern-profiles.json', list);
    return true;
  }

  @override
  Future<ConnectResult> connectLantern(String id) async {
    final profiles = await listLanternProfiles();
    final prof = profiles.where((p) => p.id == id).firstOrNull;
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_lantern', {
        'profile_id': id,
        'tag': prof?.str('tag') ?? '',
        'environment': prof?.str('environment').isNotEmpty == true
            ? prof!.str('environment')
            : 'prod',
        'log_level': prof?.str('log_level').isNotEmpty == true
            ? prof!.str('log_level')
            : 'info',
      });
      return ConnectResult(ok: res?['ok'] == true, error: res?['error'] as String?);
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<ConnectResult> connectLanternTag(String tag,
      {String environment = 'prod', String logLevel = 'info'}) async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_lantern', {
        'tag': tag,
        'environment': environment,
        'log_level': logLevel,
      });
      return ConnectResult(ok: res?['ok'] == true, error: res?['error'] as String?);
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<Map<String, dynamic>> lanternInfo() async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('lantern_info');
      return res ?? const {'status': 'disconnected'};
    } catch (_) {
      return const {'status': 'disconnected'};
    }
  }

  @override
  Future<List<Map<String, dynamic>>> lanternServers() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_servers');
    if (res?['ok'] != true) {
      throw StateError(res?['error']?.toString() ?? 'failed to load servers');
    }
    final list = res?['servers'] as List<dynamic>? ?? const [];
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  @override
  Future<List<Map<String, dynamic>>> lanternTestServers() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_test_servers');
    if (res?['ok'] != true) {
      throw StateError(res?['error']?.toString() ?? 'failed to test servers');
    }
    final list = res?['servers'] as List<dynamic>? ?? const [];
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  @override
  Future<Map<String, dynamic>> lanternSettings() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_settings');
    if (res?['ok'] != true) return {};
    final s = res?['settings'];
    return s is Map ? Map<String, dynamic>.from(s) : {};
  }

  @override
  Future<Map<String, dynamic>> lanternPatchSettings(Map<String, dynamic> updates) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_patch_settings', {
      'updates': updates,
    });
    final s = res?['settings'];
    return s is Map ? Map<String, dynamic>.from(s) : {};
  }

  @override
  Future<void> lanternSelectServer(String tag) async {
    await _channel.invokeMethod('lantern_select_server', {'tag': tag});
  }

  @override
  Future<ConnectResult> lanternRestart() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_restart');
    return ConnectResult(ok: res?['ok'] == true, error: res?['error'] as String?);
  }

  @override
  Future<Map<String, dynamic>> lanternStats() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('lantern_stats');
    return res ?? const {'month_up': 0, 'month_down': 0, 'uptime_secs': 0};
  }

  @override
  Future<String> lanternLogs() async =>
      await _channel.invokeMethod<String>('lantern_logs') ?? '';

  // ---- Proton VPN ----------------------------------------------------------

  @override
  Future<List<ProtonProfileInfo>> listProtonProfiles() async {
    final list = await _readList('proton-profiles.json');
    return list.map(ProtonProfileInfo.fromJson).toList();
  }

  @override
  Future<ProtonProfileInfo?> saveProtonProfile(ProtonProfileInfo profile) async {
    final list = await _readList('proton-profiles.json');
    final id = profile.id.isNotEmpty ? profile.id : _slug(profile.name, 'proton');
    final payload = Map<String, dynamic>.from(profile.data)
      ..['id'] = id
      ..['name'] = profile.name.trim().isEmpty ? 'Proton VPN' : profile.name.trim();
    final port = (payload['socks_port'] as num?)?.toInt() ?? 0;
    payload['socks_port'] = port == 0 ? 18190 : port;
    final mtu = (payload['mtu'] as num?)?.toInt() ?? 0;
    payload['mtu'] = (mtu >= 576 && mtu <= 1500) ? mtu : 1280;
    payload['account_id'] = (payload['account_id'] as String? ?? '').trim();
    payload['server_id'] = (payload['server_id'] as String? ?? '').trim();
    payload['upstream_proxy_url'] =
        (payload['upstream_proxy_url'] as String? ?? '').trim();
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx >= 0) {
      list[idx] = payload;
    } else {
      list.add(payload);
    }
    await _writeList('proton-profiles.json', list);
    return ProtonProfileInfo.fromJson(payload);
  }

  @override
  Future<bool> deleteProtonProfile(String id) async {
    final list = await _readList('proton-profiles.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('proton-profiles.json', list);
    return true;
  }

  @override
  Future<ConnectResult> connectProton(String id) async {
    final s = await getSettings();
    final profiles = await listProtonProfiles();
    final prof = profiles.where((p) => p.id == id).firstOrNull;
    if (prof == null) {
      return ConnectResult(ok: false, error: 'Unknown Proton profile: $id');
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_proton', {
        'profile': prof.toJson(),
        'settings': s.toJson(),
      });
      return ConnectResult(
        ok: res?['ok'] == true,
        error: res?['error'] as String?,
        strategy: res?['strategy'] as String?,
      );
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<Map<String, dynamic>> protonInfo() async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('proton_info');
      return res ?? const {'status': 'disconnected'};
    } catch (_) {
      return const {'status': 'disconnected'};
    }
  }

  @override
  Future<String> protonLogs() async =>
      await _channel.invokeMethod<String>('proton_logs') ?? '';

  Future<Map<String, dynamic>> _protonMapCall(
    String method, [
    Map<String, dynamic>? args,
  ]) async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>(
        method,
        args ?? const <String, dynamic>{},
      );
      return res ?? const {'ok': false, 'error': 'empty response'};
    } on PlatformException catch (e) {
      return {'ok': false, 'error': e.message ?? e.code};
    }
  }

  @override
  Future<Map<String, dynamic>> protonAccountGuest(
          {String name = '', String upstream = ''}) =>
      _protonMapCall('proton_account_guest', {
        'name': name,
        'upstream': upstream,
      });

  @override
  Future<Map<String, dynamic>> protonAccountLogin({
    required String username,
    required String password,
    String name = '',
    String upstream = '',
  }) =>
      _protonMapCall('proton_account_login', {
        'username': username,
        'password': password,
        'name': name,
        'upstream': upstream,
      });

  @override
  Future<Map<String, dynamic>> protonAccountTotp(String code) =>
      _protonMapCall('proton_account_totp', {'code': code});

  @override
  Future<Map<String, dynamic>> protonAccountCancel() =>
      _protonMapCall('proton_account_cancel');

  @override
  Future<List<ProtonAccountInfo>> protonAccountList() async {
    final res = await _protonMapCall('proton_account_list');
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to list Proton accounts');
    }
    final list = res['accounts'] as List<dynamic>? ?? const [];
    return list
        .map((a) => ProtonAccountInfo.fromJson(Map<String, dynamic>.from(a as Map)))
        .toList();
  }

  @override
  Future<List<ProtonServerInfo>> protonAccountServers(String accountId,
      {String query = ''}) async {
    final res = await _protonMapCall('proton_account_servers', {
      'account_id': accountId,
      'query': query,
    });
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to list Proton servers');
    }
    final list = res['servers'] as List<dynamic>? ?? const [];
    return list
        .map((v) => ProtonServerInfo.fromJson(Map<String, dynamic>.from(v as Map)))
        .toList();
  }

  @override
  Future<Map<String, dynamic>> protonAccountChoose(String accountId,
          {String? nodeId}) =>
      _protonMapCall('proton_account_choose', {
        'account_id': accountId,
        'node_id': nodeId ?? '',
      });

  @override
  Future<Map<String, dynamic>> protonAccountRefresh(String accountId,
          {String upstream = ''}) =>
      _protonMapCall('proton_account_refresh', {
        'account_id': accountId,
        'upstream': upstream,
      });

  @override
  Future<Map<String, dynamic>> protonAccountLogout(String accountId,
          {bool forget = false}) =>
      _protonMapCall('proton_account_logout', {
        'account_id': accountId,
        'forget': forget,
      });

  @override
  Future<void> protonAccountClose() async {
    try {
      await _channel.invokeMethod('proton_account_close');
    } catch (_) {}
  }

  // ---- Smart App Routing ---------------------------------------------------

  @override
  Future<List<InstalledAppInfo>> listInstalledApps() async {
    try {
      final res = await _channel.invokeMethod<dynamic>('list_installed_apps');
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      if (map['ok'] != true) return const [];
      final raw = map['apps'] as List<dynamic>? ?? const [];
      return raw
          .whereType<Map>()
          .map((m) => InstalledAppInfo.fromJson(Map<String, dynamic>.from(m)))
          .where((a) => a.packageName.isNotEmpty)
          .toList();
    } catch (_) {
      return const [];
    }
  }

  @override
  Future<SmartRoutingConfig> loadSmartRouting() async {
    try {
      final res = await _channel.invokeMethod<dynamic>('load_smart_routing');
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      final raw = map['json'] as String? ?? '';
      return SmartRoutingConfig.decode(raw);
    } catch (_) {
      return const SmartRoutingConfig();
    }
  }

  @override
  Future<bool> saveSmartRouting(SmartRoutingConfig config) async {
    try {
      final res = await _channel.invokeMethod<dynamic>(
        'save_smart_routing',
        {'json': config.encode()},
      );
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      return map['ok'] == true;
    } catch (_) {
      return false;
    }
  }

  @override
  Future<ConnectResult> connectSmart(SmartRoutingConfig config) async {
    try {
      final settings = await getSettings();
      final profiles = await listProfiles();
      final chains = await listChains();
      final aethers = await listAetherProfiles();
      final psiphons = await listPsiphonProfiles();
      final lanterns = await listLanternProfiles();
      final protons = await listProtonProfiles();

      Map<String, dynamic> resolveHop(String rawUri) {
        final uri = rawUri.trim();
        if (uri.startsWith('aether://')) {
          final id = uri.substring('aether://'.length).split('#').first.split('?').first;
          final prof = aethers.where((p) => p.id == id).firstOrNull ?? aethers.firstOrNull;
          return {
            'kind': 'aether',
            'uri': uri,
            'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'default' : id},
          };
        }
        if (uri.startsWith('psiphon://')) {
          final id = uri.substring('psiphon://'.length).split('#').first.split('?').first;
          final prof = psiphons.where((p) => p.id == id).firstOrNull ?? psiphons.firstOrNull;
          return {
            'kind': 'psiphon',
            'uri': uri,
            'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'auto' : id},
          };
        }
        if (uri.startsWith('proton://')) {
          final rawId = uri.substring('proton://'.length).split('#').first.split('?').first.trim();
          final id = (rawId.isEmpty || rawId == 'auto') ? 'proton-auto' : rawId;
          final prof = protons.where((p) => p.id == id).firstOrNull ??
              protons.where((p) => p.id == rawId).firstOrNull ??
              protons.firstOrNull;
          return {
            'kind': 'proton',
            'uri': uri,
            'profile': prof?.toJson() ?? {'id': id},
          };
        }
        if (uri.startsWith('lantern://')) {
          final id = uri.substring('lantern://'.length).split('#').first.split('?').first.trim();
          final prof = lanterns.where((p) => p.id == id).firstOrNull;
          return {
            'kind': 'lantern',
            'uri': uri,
            'profile': prof?.toJson() ?? {'id': id.isEmpty ? 'smart' : id, 'tag': id.isEmpty ? 'smart' : id},
          };
        }
        return {'kind': 'sing_box', 'uri': uri};
      }

      Map<String, dynamic> resolveTarget(SmartRouteTarget t) {
        switch (t.kind) {
          case 'direct':
            return {'kind': 'direct', 'id': 'direct', 'label': t.label};
          case 'aether':
            final p = aethers.where((x) => x.id == t.id).firstOrNull ?? aethers.firstOrNull;
            return {
              'kind': 'aether',
              'id': p?.id ?? t.id,
              'label': p?.name ?? t.label,
              'profile': p?.toJson() ?? {'id': t.id},
            };
          case 'lantern':
            final p = lanterns.where((x) => x.id == t.id).firstOrNull;
            return {
              'kind': 'lantern',
              'id': p?.id ?? t.id,
              'label': p?.name ?? t.label,
              'profile': p?.toJson() ?? {'id': t.id, 'tag': t.id.isEmpty ? 'smart' : t.id},
            };
          case 'psiphon':
            final p = psiphons.where((x) => x.id == t.id).firstOrNull ?? psiphons.firstOrNull;
            return {
              'kind': 'psiphon',
              'id': p?.id ?? t.id,
              'label': p?.name ?? t.label,
              'profile': p?.toJson() ?? {'id': t.id},
            };
          case 'proton':
            final p = protons.where((x) => x.id == t.id).firstOrNull ?? protons.firstOrNull;
            return {
              'kind': 'proton',
              'id': p?.id ?? t.id,
              'label': p?.name ?? t.label,
              'profile': p?.toJson() ?? {'id': t.id},
            };
          case 'chain':
            final c = chains.where((x) => x.id == t.id).firstOrNull;
            return {
              'kind': 'chain',
              'id': c?.id ?? t.id,
              'label': c?.name ?? t.label,
              'hops': (c?.uris ?? const []).map(resolveHop).toList(),
            };
          default:
            final p = profiles.where((x) => x.id == t.id).firstOrNull;
            final uri = (p?.uri ?? '').trim();
            if (uri.startsWith('aether://')) {
              final id = uri.substring('aether://'.length).split('#').first.split('?').first.trim();
              final ap = aethers.where((x) => x.id == id).firstOrNull ?? aethers.firstOrNull;
              return {
                'kind': 'aether',
                'id': ap?.id ?? id,
                'label': ap?.name ?? p?.name ?? t.label,
                'profile': ap?.toJson() ?? {'id': id.isEmpty ? 'default' : id},
              };
            }
            if (uri.startsWith('lantern://')) {
              final id = uri.substring('lantern://'.length).split('#').first.split('?').first.trim();
              final lp = lanterns.where((x) => x.id == id).firstOrNull;
              return {
                'kind': 'lantern',
                'id': lp?.id ?? id,
                'label': lp?.name ?? p?.name ?? t.label,
                'profile': lp?.toJson() ?? {'id': id.isEmpty ? 'smart' : id, 'tag': id.isEmpty ? 'smart' : id},
              };
            }
            if (uri.startsWith('psiphon://')) {
              final id = uri.substring('psiphon://'.length).split('#').first.split('?').first.trim();
              final pp = psiphons.where((x) => x.id == id).firstOrNull ?? psiphons.firstOrNull;
              return {
                'kind': 'psiphon',
                'id': pp?.id ?? id,
                'label': pp?.name ?? p?.name ?? t.label,
                'profile': pp?.toJson() ?? {'id': id.isEmpty ? 'auto' : id},
              };
            }
            if (uri.startsWith('proton://')) {
              final rawId = uri.substring('proton://'.length).split('#').first.split('?').first.trim();
              final id = (rawId.isEmpty || rawId == 'auto') ? 'proton-auto' : rawId;
              final pr = protons.where((x) => x.id == id).firstOrNull ??
                  protons.where((x) => x.id == rawId).firstOrNull ??
                  protons.firstOrNull;
              return {
                'kind': 'proton',
                'id': pr?.id ?? id,
                'label': pr?.name ?? p?.name ?? t.label,
                'profile': pr?.toJson() ?? {'id': id},
              };
            }
            return {
              'kind': 'profile',
              'id': p?.id ?? t.id,
              'label': p?.name ?? t.label,
              'uri': uri,
            };
        }
      }

      final excludePkgs = <String>{};
      if (config.iranianBypass) {
        final apps = await listInstalledApps();
        for (final a in apps) {
          if (a.isIranian) excludePkgs.add(a.packageName);
        }
      }
      final rulesPayload = <Map<String, dynamic>>[];
      for (final r in config.rules) {
        if (!r.enabled || r.packages.isEmpty) continue;
        if (r.target.isDirect) {
          excludePkgs.addAll(r.packages);
        } else {
          rulesPayload.add({
            'id': r.id,
            'name': r.name,
            'enabled': true,
            'packages': r.packages,
            'target': resolveTarget(r.target),
          });
        }
      }

      final payload = {
        'default_target': resolveTarget(config.defaultTarget),
        'exclude_packages': excludePkgs.toList(),
        'rules': rulesPayload,
      };
      final res = await _channel.invokeMethod<dynamic>('connect_smart', {
        'label': 'Smart Routing',
        'smart_json': jsonEncode(payload),
        'settings': settings.toJson(),
      });
      final map = res is Map ? Map<String, dynamic>.from(res) : const {};
      return ConnectResult(
        ok: map['ok'] == true,
        error: map['error']?.toString(),
      );
    } catch (e) {
      return ConnectResult(ok: false, error: e.toString());
    }
  }

  // ---- Psiphon -------------------------------------------------------------

  @override
  Future<List<PsiphonProfileInfo>> listPsiphonProfiles() async {
    final list = await _readList('psiphon-profiles.json');
    return list.map(PsiphonProfileInfo.fromJson).toList();
  }

  @override
  Future<PsiphonProfileInfo?> savePsiphonProfile(PsiphonProfileInfo profile) async {
    final list = await _readList('psiphon-profiles.json');
    final id = profile.id.isNotEmpty ? profile.id : _slug(profile.name, 'psiphon');
    final payload = Map<String, dynamic>.from(profile.data)
      ..['id'] = id
      ..['name'] = profile.name;
    final idx = list.indexWhere((p) => p['id'] == id);
    if (idx >= 0) {
      list[idx] = payload;
    } else {
      list.add(payload);
    }
    await _writeList('psiphon-profiles.json', list);
    return PsiphonProfileInfo.fromJson(payload);
  }

  @override
  Future<bool> deletePsiphonProfile(String id) async {
    final list = await _readList('psiphon-profiles.json');
    final before = list.length;
    list.removeWhere((p) => p['id'] == id);
    if (list.length == before) return false;
    await _writeList('psiphon-profiles.json', list);
    return true;
  }

  @override
  Future<ConnectResult> connectPsiphon(String id) async {
    final s = await getSettings();
    final profiles = await listPsiphonProfiles();
    final prof = profiles.where((p) => p.id == id).firstOrNull;
    if (prof == null) {
      return ConnectResult(ok: false, error: 'Unknown Psiphon profile: $id');
    }
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('connect_psiphon', {
        'profile': prof.toJson(),
        'settings': s.toJson(),
      });
      return ConnectResult(ok: res?['ok'] == true, error: res?['error'] as String?);
    } on PlatformException catch (e) {
      return ConnectResult(ok: false, error: e.message ?? e.code);
    }
  }

  @override
  Future<Map<String, dynamic>> psiphonInfo() async {
    try {
      final res = await _channel.invokeMapMethod<String, dynamic>('psiphon_info');
      return res ?? const {'status': 'disconnected'};
    } catch (_) {
      return const {'status': 'disconnected'};
    }
  }

  @override
  Future<String> psiphonLogs() async =>
      await _channel.invokeMethod<String>('psiphon_logs') ?? '';

  @override
  Future<List<Map<String, dynamic>>> psiphonServers() async {
    final res = await _channel.invokeMapMethod<String, dynamic>('psiphon_servers');
    final list = res?['servers'] as List<dynamic>? ?? const [];
    return list.map((e) => Map<String, dynamic>.from(e as Map)).toList();
  }

  @override
  Future<Map<String, dynamic>> psiphonTestServer(String tag, {int timeoutSecs = 15}) async {
    final ip = tag.split(':').first;
    final sw = Stopwatch()..start();
    try {
      final s = await Socket.connect(ip, 443, timeout: Duration(seconds: timeoutSecs.clamp(2, 6)));
      sw.stop();
      s.destroy();
      return {'tag': tag, 'connected': true, 'ms': sw.elapsedMilliseconds, 'protocol': 'TCP'};
    } catch (e) {
      return {'tag': tag, 'connected': false, 'error': '$e'};
    }
  }

  @override
  Future<List<Map<String, dynamic>>> psiphonTestServers(List<String> tags,
      {int timeoutSecs = 10}) async {
    final out = <Map<String, dynamic>>[];
    for (final t in tags) {
      out.add(await psiphonTestServer(t, timeoutSecs: timeoutSecs));
    }
    return out;
  }
}

/// Pure-Dart Aether Smart SNI & Endpoint Prober for Android.
class _AndroidAetherProber {
  static const List<int> _masque198Octets = [
    54, 2, 1, 4, 31, 33, 35, 36, 37, 48, 49, 53, 58, 60, 63, 64, 65, 69, 71, 72,
    74, 75, 77, 79, 80, 82, 86, 89, 109, 114, 116, 120, 123, 124, 125, 127, 131,
    135, 137, 141, 145, 147, 169, 172, 175, 176, 178, 183, 184, 186, 192, 195,
    197, 198, 202, 203, 204, 205, 206, 207, 213, 216, 219, 226, 227, 230, 231,
    232, 233, 234, 239, 240, 241, 244, 245, 250,
  ];
  static const List<int> _masque199Octets = [
    1, 2, 34, 38, 42, 46, 50, 54, 58, 62, 66, 70, 74, 78, 82, 86, 90, 94, 98,
    102, 106, 110, 114, 118, 122, 126, 130, 134, 138, 142, 146, 150, 154, 158,
    162, 166, 170, 174, 178, 182, 186, 190, 194, 198, 202, 206, 210, 214, 218,
  ];
  static const List<List<int>> _wgPrefixes = [
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [162, 159, 196],
    [162, 159, 197],
    [162, 159, 204],
    [162, 159, 36],
    [162, 159, 46],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
    [172, 65, 251],
  ];
  static const List<int> _sampleHosts = [1, 2, 10, 27, 43, 54, 88, 105, 130, 186, 216, 251];
  static const List<int> _masqueH2Ports = [443, 4443, 8443, 8095];
  static const List<int> _masqueH3Ports = [443, 1701, 500, 4500];
  static const List<int> _wgPorts = [2408, 500, 1701, 4500, 854, 894, 903, 908, 934, 946, 955];
  static const List<String> _defaultSnis = [
    'chatgpt.com',
    'openai.com',
    'claude.ai',
    'canva.com',
    'udemy.com',
    'notion.so',
    'shopify.com',
    'npmjs.com',
    'www.speedtest.net',
    'cdnjs.cloudflare.com',
    'speed.cloudflare.com',
    'workers.dev',
    'pages.dev',
    'one.one.one.one',
    'radar.cloudflare.com',
    'cloudflare.tv',
    'imagedelivery.net',
    'developers.cloudflare.com',
    'blog.cloudflare.com',
    'dash.cloudflare.com',
    'www.cloudflare.com',
    'discord.com',
  ];

  /// Full Chrome-like TLS 1.3 ClientHello mirroring `aether_probe::build_tls_client_hello`.
  static Uint8List _buildClientHello(String sni) {
    final sniBytes = utf8.encode(sni);
    final rng = math.Random();
    final random32 = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));

    final ext = BytesBuilder();
    if (sniBytes.isNotEmpty) {
      final listLen = 3 + sniBytes.length;
      final extLen = 2 + listLen;
      ext.add([0x00, 0x00, (extLen >> 8) & 0xff, extLen & 0xff]);
      ext.add([(listLen >> 8) & 0xff, listLen & 0xff, 0x00, (sniBytes.length >> 8) & 0xff, sniBytes.length & 0xff]);
      ext.add(sniBytes);
    }
    // extended_master_secret (0x0017) & renegotiation_info (0xff01)
    ext.add([0x00, 0x17, 0x00, 0x00]);
    ext.add([0xff, 0x01, 0x00, 0x01, 0x00]);
    // supported_groups (0x000a): x25519, secp256r1, secp384r1
    ext.add([0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats (0x000b)
    ext.add([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // alpn (0x0010): h2, http/1.1
    final alpn = [2, ...'h2'.codeUnits, 8, ...'http/1.1'.codeUnits];
    ext.add([0x00, 0x10, 0x00, alpn.length + 2, 0x00, alpn.length, ...alpn]);
    // signature_algorithms (0x000d)
    ext.add([0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05]);
    // supported_versions (0x002b): TLS 1.3 + TLS 1.2
    ext.add([0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // psk_key_exchange_modes (0x002d)
    ext.add([0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // key_share (0x0033): x25519
    ext.add([0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    ext.add(random32);

    final extBytes = ext.toBytes();
    final suites = [
      0x13, 0x01, 0x13, 0x02, 0x13, 0x03,
      0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c, 0xc0, 0x30,
      0xcc, 0xa9, 0xcc, 0xa8,
    ];
    final body = BytesBuilder();
    body.add([0x03, 0x03]); // TLS 1.2 legacy version
    body.add(random32);
    body.add([32]); // legacy session_id length
    body.add(random32);
    body.add([(suites.length >> 8) & 0xff, suites.length & 0xff, ...suites]);
    body.add([0x01, 0x00]); // null compression
    body.add([(extBytes.length >> 8) & 0xff, extBytes.length & 0xff]);
    body.add(extBytes);

    final bodyBytes = body.toBytes();
    final hsLen = bodyBytes.length;
    final rec = BytesBuilder();
    final recLen = 4 + hsLen;
    rec.add([0x16, 0x03, 0x01, (recLen >> 8) & 0xff, recLen & 0xff]);
    rec.add([0x01, (hsLen >> 16) & 0xff, (hsLen >> 8) & 0xff, hsLen & 0xff]);
    rec.add(bodyBytes);
    return rec.toBytes();
  }

  static Future<(bool, int?, String)> _probeTls(
      String host, int port, String sni, int timeoutMs,
      {required bool fragment}) async {
    final sw = Stopwatch()..start();
    try {
      final socket = await Socket.connect(host, port, timeout: Duration(milliseconds: timeoutMs));
      try {
        socket.setOption(SocketOption.tcpNoDelay, true);
        final hello = _buildClientHello(sni);
        if (!fragment) {
          socket.add(hello);
          await socket.flush();
        } else {
          // 5-byte TLS record header first, then 12-byte fragmented handshake chunks.
          socket.add(hello.sublist(0, 5));
          await socket.flush();
          var offset = 5;
          while (offset < hello.length) {
            final end = (offset + 12).clamp(0, hello.length);
            socket.add(hello.sublist(offset, end));
            await socket.flush();
            offset = end;
            if (offset < hello.length) {
              await Future<void>.delayed(const Duration(milliseconds: 3));
            }
          }
        }
        final firstChunk = await socket.first.timeout(Duration(milliseconds: timeoutMs));
        sw.stop();
        if (firstChunk.isNotEmpty) {
          if (firstChunk[0] == 0x16) {
            return (true, sw.elapsedMilliseconds, 'server_hello');
          }
          if (firstChunk[0] == 0x15) {
            final desc = firstChunk.length >= 7 ? 'tls_alert_${firstChunk[5]}_${firstChunk[6]}' : 'tls_alert';
            return (false, sw.elapsedMilliseconds, desc);
          }
          return (false, sw.elapsedMilliseconds, 'unexpected_${firstChunk[0]}');
        }
        return (false, null, 'eof_closed');
      } finally {
        socket.destroy();
      }
    } catch (e) {
      final msg = e.toString().toLowerCase();
      if (msg.contains('reset')) return (false, null, 'dpi_reset');
      if (msg.contains('timeout') || msg.contains('timed out')) return (false, null, 'tls_timeout');
      return (false, null, 'tcp_err');
    }
  }

  static Future<(bool, int?, String)> _probeUdp(String host, int port, int timeoutMs) async {
    RawDatagramSocket? sock;
    try {
      sock = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      final target = InternetAddress(host);

      // 1. Minimal 1200-byte QUIC Long Header (reserved version 0x0a0a0a0a -> triggers Version Negotiation).
      final quic = Uint8List(1200);
      quic[0] = 0xc0;
      quic.setRange(1, 5, [0x0a, 0x0a, 0x0a, 0x0a]);
      quic[5] = 8;
      quic.setRange(6, 14, [0x41, 0x45, 0x54, 0x48, 0x45, 0x52, 0x30, 0x31]);
      quic[14] = 8;
      quic.setRange(15, 23, [0x50, 0x52, 0x4f, 0x42, 0x45, 0x30, 0x30, 0x31]);

      var completer = Completer<bool>();
      sock.listen((ev) {
        if (ev == RawSocketEvent.read && sock?.receive() != null) {
          if (!completer.isCompleted) completer.complete(true);
        }
      });

      final sw = Stopwatch()..start();
      sock.send(quic, target, port);
      final quicOk = await completer.future
          .timeout(Duration(milliseconds: timeoutMs), onTimeout: () => false);
      if (quicOk) {
        sw.stop();
        return (true, sw.elapsedMilliseconds, 'quic_reply');
      }

      // 2. Fallback: 20-byte STUN Binding Request.
      completer = Completer<bool>();
      final stun = Uint8List.fromList([
        0x00, 0x01, 0x00, 0x00,
        0x21, 0x12, 0xa4, 0x42,
        0x41, 0x45, 0x54, 0x48, 0x45, 0x52, 0x53, 0x54, 0x55, 0x4e, 0x30, 0x31,
      ]);
      final stSw = Stopwatch()..start();
      sock.send(stun, target, port);
      final stunOk = await completer.future
          .timeout(Duration(milliseconds: (timeoutMs * 2 ~/ 3).clamp(350, 1200)), onTimeout: () => false);
      if (stunOk) {
        stSw.stop();
        return (true, stSw.elapsedMilliseconds, 'stun_reply');
      }
      return (false, null, 'udp_timeout');
    } catch (_) {
      return (false, null, 'udp_err');
    } finally {
      sock?.close();
    }
  }

  static Future<String> _findReferenceEdge(int timeoutMs) async {
    final cands = _endpointTargets('', [443], masquePool: true, maxTargets: 14);
    final res = await Future.wait(cands.map((ep) async {
      final sw = Stopwatch()..start();
      try {
        final s = await Socket.connect(ep.$1, ep.$2, timeout: Duration(milliseconds: timeoutMs));
        sw.stop();
        s.destroy();
        return (ep.$1, sw.elapsedMilliseconds);
      } catch (_) {
        return null;
      }
    }));
    final ok = res.whereType<(String, int)>().toList()..sort((a, b) => a.$2.compareTo(b.$2));
    return ok.firstOrNull?.$1 ?? '162.159.198.54';
  }

  static List<(String, int)> _endpointTargets(
    String customRaw,
    List<int> ports, {
    required bool masquePool,
    required int maxTargets,
  }) {
    final out = <(String, int)>[];
    final seen = <String>{};
    void addTarget(String ip, int p) {
      final k = '$ip:$p';
      if (seen.add(k) && out.length < maxTargets) out.add((ip, p));
    }

    for (final token in customRaw.split(RegExp(r'[\s,;]+')).where((e) => e.isNotEmpty)) {
      if (token.contains(':')) {
        final idx = token.lastIndexOf(':');
        final port = int.tryParse(token.substring(idx + 1));
        final ip = token.substring(0, idx);
        if (port != null && port > 0 && port <= 65535) {
          addTarget(ip, port);
        }
      } else if (token.contains('/')) {
        final parts = token.split('/');
        final mask = int.tryParse(parts.last);
        final parsed = InternetAddress.tryParse(parts.first);
        if (parsed != null && parsed.type == InternetAddressType.IPv4 && mask != null && mask >= 24 && mask <= 32) {
          final b = parsed.rawAddress;
          final base = (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
          final hostCount = 1 << (32 - mask);
          final netMask = mask == 32 ? 0xffffffff : (~((1 << (32 - mask)) - 1)) & 0xffffffff;
          final net = base & netMask;
          final step = hostCount <= 32 ? 1 : (hostCount ~/ 24).clamp(1, 255);
          for (var off = 1; off < hostCount - 1 && out.length < maxTargets; off += step) {
            final val = net + off;
            final ip = '${(val >> 24) & 0xff}.${(val >> 16) & 0xff}.${(val >> 8) & 0xff}.${val & 0xff}';
            for (final p in ports) {
              addTarget(ip, p);
            }
          }
        }
      } else {
        for (final p in ports) {
          addTarget(token, p);
        }
      }
      if (out.length >= maxTargets) return out;
    }

    if (masquePool) {
      final maxLen = math.max(_masque198Octets.length, _masque199Octets.length);
      for (final p in ports) {
        for (var i = 0; i < maxLen; i++) {
          if (i < _masque198Octets.length) addTarget('162.159.198.${_masque198Octets[i]}', p);
          if (i < _masque199Octets.length) addTarget('162.159.199.${_masque199Octets[i]}', p);
          if (out.length >= maxTargets) return out;
        }
      }
    } else {
      for (final p in ports) {
        for (final host in _sampleHosts) {
          for (final pfx in _wgPrefixes) {
            addTarget('${pfx[0]}.${pfx[1]}.${pfx[2]}.$host', p);
            if (out.length >= maxTargets) return out;
          }
        }
      }
    }
    return out;
  }

  static Future<AetherSniReport> scanSnis({
    String snis = '',
    String? edge,
    int timeoutMs = 1400,
  }) async {
    final targetEdge = (edge != null && edge.trim().isNotEmpty)
        ? edge.trim()
        : await _findReferenceEdge(timeoutMs.clamp(600, 1200));
    final custom = snis
        .split(RegExp(r'[,;\n]+'))
        .map((e) => e.trim())
        .where((e) => e.isNotEmpty)
        .toList();
    final pool = <String>{...custom, ..._defaultSnis}.toList();

    final results = <AetherSniProbe>[];
    const batchSize = 6;
    for (var i = 0; i < pool.length; i += batchSize) {
      final batch = pool.skip(i).take(batchSize);
      final batchRes = await Future.wait(batch.map((domain) async {
        final (dOk, dMs, dMsg) = await _probeTls(targetEdge, 443, domain, timeoutMs, fragment: false);
        var fOk = false;
        int? fMs;
        var fMsg = 'not_needed';
        if (!dOk) {
          final (ok2, ms2, msg2) = await _probeTls(targetEdge, 443, domain, timeoutMs, fragment: true);
          fOk = ok2;
          fMs = ms2;
          fMsg = msg2;
        }
        return AetherSniProbe(
          sni: domain,
          edge: '$targetEdge:443',
          directOk: dOk,
          directMs: dMs,
          directStatus: dMsg,
          fragmentOk: fOk,
          fragmentMs: fMs,
          fragmentStatus: fMsg,
          needsFragment: !dOk && fOk,
          recommended: dOk || fOk,
        );
      }));
      results.addAll(batchRes);
    }

    final working = results.where((r) => r.recommended).toList()
      ..sort((a, b) => (a.directMs ?? a.fragmentMs ?? 9999).compareTo(b.directMs ?? b.fragmentMs ?? 9999));
    final needsFrag = working.isNotEmpty && working.every((r) => !r.directOk && r.fragmentOk);
    return AetherSniReport(
      edge: '$targetEdge:443',
      results: results,
      bestSni: working.firstOrNull?.sni,
      needsFragment: needsFrag,
      recommendedSnis: working.take(6).map((e) => e.sni).toList(),
    );
  }

  static Future<AetherEndpointReport> scanEndpoints({
    String mode = 'all',
    String customIps = '',
    String sni = '',
    int maxProbes = 48,
    int timeoutMs = 1200,
  }) async {
    final normMode = switch (mode.trim().toLowerCase()) {
      'h2' || 'tcp' => 'h2',
      'h3' || 'quic' || 'udp' => 'h3',
      'wg' || 'wireguard' => 'wg',
      _ => 'all',
    };
    final chosenSni = sni.trim().isNotEmpty
        ? sni.split(',').first.trim()
        : 'chatgpt.com';
    final cap = maxProbes.clamp(8, 96);

    final tasks = <((String, int), String)>[];
    if (normMode == 'h2' || normMode == 'all') {
      final h2Cap = normMode == 'all' ? cap ~/ 2 : cap;
      for (final t in _endpointTargets(customIps, _masqueH2Ports, masquePool: true, maxTargets: h2Cap)) {
        tasks.add((t, 'h2'));
      }
    }
    if (normMode == 'h3' || normMode == 'all') {
      final h3Cap = normMode == 'all' ? math.max(8, (cap - tasks.length) ~/ 2) : cap;
      for (final t in _endpointTargets(customIps, _masqueH3Ports, masquePool: true, maxTargets: h3Cap)) {
        tasks.add((t, 'h3'));
      }
    }
    if (normMode == 'wg' || normMode == 'all') {
      final wgCap = normMode == 'all' ? math.max(8, cap - tasks.length) : cap;
      for (final t in _endpointTargets(customIps, _wgPorts, masquePool: false, maxTargets: wgCap)) {
        tasks.add((t, 'wg'));
      }
    }

    final results = <AetherEndpointProbe>[];
    const batchSize = 12;
    for (var i = 0; i < tasks.length; i += batchSize) {
      final batch = tasks.skip(i).take(batchSize);
      final batchRes = await Future.wait(batch.map((entry) async {
        final ((ip, port), tr) = entry;
        if (tr == 'h2') {
          var (ok, ms, detail) = await _probeTls(ip, port, chosenSni, timeoutMs, fragment: false);
          var frag = false;
          if (!ok) {
            final (fOk, fMs, fDetail) = await _probeTls(ip, port, chosenSni, timeoutMs, fragment: true);
            if (fOk) {
              ok = true;
              ms = fMs;
              detail = 'TLS+Frag';
              frag = true;
            } else {
              detail = fDetail;
            }
          }
          return AetherEndpointProbe(
            endpoint: '$ip:$port',
            transport: 'h2',
            latencyMs: ms ?? timeoutMs,
            ok: ok,
            fragmentNeeded: frag,
            sniUsed: chosenSni,
            detail: detail,
          );
        }
        final (ok, ms, detail) = await _probeUdp(ip, port, timeoutMs);
        return AetherEndpointProbe(
          endpoint: '$ip:$port',
          transport: tr,
          latencyMs: ms ?? timeoutMs,
          ok: ok,
          fragmentNeeded: false,
          sniUsed: '',
          detail: detail,
        );
      }));
      results.addAll(batchRes);
    }

    results.sort((a, b) {
      if (a.ok != b.ok) return a.ok ? -1 : 1;
      return a.latencyMs.compareTo(b.latencyMs);
    });
    final working = results.where((r) => r.ok).toList();
    final bestH2 = working.where((r) => r.transport == 'h2').firstOrNull?.endpoint;
    final bestUdp = working.where((r) => r.transport == 'h3' || r.transport == 'wg').firstOrNull?.endpoint;
    final fragRec = working.any((r) => r.fragmentNeeded);
    return AetherEndpointReport(
      mode: normMode,
      testedCount: results.length,
      workingCount: working.length,
      results: results,
      recommendedH2: bestH2,
      recommendedUdp: bestUdp,
      recommendedSni: chosenSni,
      fragmentRecommended: fragRec,
    );
  }

  static Future<Map<String, dynamic>> buildSmartHints(String userSnis) async {
    final sniFut = scanSnis(
      snis: userSnis.isNotEmpty ? userSnis : _defaultSnis.take(6).join(','),
      timeoutMs: 900,
    );
    final epFut = scanEndpoints(
      mode: 'h2',
      sni: 'chatgpt.com',
      maxProbes: 12,
      timeoutMs: 900,
    );
    final (sniRep, epRep) = await (sniFut, epFut).wait;
    return {
      'sni_csv': sniRep.recommendedSnis.join(','),
      'needs_fragment': sniRep.needsFragment || epRep.fragmentRecommended,
      'best_h2_peer': epRep.recommendedH2 ?? '',
      'best_udp_peer': epRep.recommendedUdp ?? '',
    };
  }
}
