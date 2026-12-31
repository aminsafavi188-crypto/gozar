// Dart side of the `vpn-core` bridge (Phase 0 scaffold).
// The Rust core exposes a tiny C ABI (`vpn_core_handle`, JSON in/out —
// see `crates/vpn-core/src/ffi.rs`). This service calls it through
// `dart:ffi` on Linux during development. If the native library cannot
// be loaded (e.g. Android before Phase 1 packages it), a pure-Dart stub
// with the same shapes is used instead so the UI still runs.

import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';
import 'package:flutter/services.dart';

import 'smart_routing.dart';
export 'smart_routing.dart';

part 'android_core.dart';

/// App settings persisted by the Rust core (settings.json).
class AppSettings {
  const AppSettings({
    this.language = 'fa',
    this.mode = 'proxy',
    this.mixedPort = 18080,
    this.clashPort = 9090,
    this.killSwitch = false,
    this.accent = 'purple',
    this.dnsServer = '',
    this.tunMtu = 0,
    this.tunStack = 'gvisor',
    this.sniffing = false,
    this.dialMode = '',
  });

  final String language; // fa | en
  final String mode; // proxy | tun
  final int mixedPort;
  final int clashPort;
  final bool killSwitch;
  final String accent; // purple | blue | green | teal | pink
  final String dnsServer; // DoH endpoint, empty = default
  final int tunMtu; // 0 = default
  final String tunStack; // system | gvisor | mixed
  final bool sniffing;
  final String
  dialMode; // PattNG Xray dialMode (e.g. Decoy222.auto.chatgpt.com)

  AppSettings copyWith({
    String? language,
    String? mode,
    int? mixedPort,
    int? clashPort,
    bool? killSwitch,
    String? accent,
    String? dnsServer,
    int? tunMtu,
    String? tunStack,
    bool? sniffing,
    String? dialMode,
  }) => AppSettings(
    language: language ?? this.language,
    mode: mode ?? this.mode,
    mixedPort: mixedPort ?? this.mixedPort,
    clashPort: clashPort ?? this.clashPort,
    killSwitch: killSwitch ?? this.killSwitch,
    accent: accent ?? this.accent,
    dnsServer: dnsServer ?? this.dnsServer,
    tunMtu: tunMtu ?? this.tunMtu,
    tunStack: tunStack ?? this.tunStack,
    sniffing: sniffing ?? this.sniffing,
    dialMode: dialMode ?? this.dialMode,
  );

  Map<String, dynamic> toJson() => {
    'language': language,
    'mode': mode,
    'mixed_port': mixedPort,
    'clash_port': clashPort,
    'kill_switch': killSwitch,
    'accent': accent,
    'dns_server': dnsServer,
    'tun_mtu': tunMtu,
    'tun_stack': tunStack,
    'sniffing': sniffing,
    'dial_mode': dialMode,
  };

  factory AppSettings.fromJson(Map<String, dynamic> j) => AppSettings(
    language: j['language'] as String? ?? 'fa',
    mode: j['mode'] as String? ?? 'proxy',
    mixedPort: (j['mixed_port'] as num?)?.toInt() ?? 18080,
    clashPort: (j['clash_port'] as num?)?.toInt() ?? 9090,
    killSwitch: j['kill_switch'] as bool? ?? false,
    accent: j['accent'] as String? ?? 'purple',
    dnsServer: j['dns_server'] as String? ?? '',
    tunMtu: (j['tun_mtu'] as num?)?.toInt() ?? 0,
    tunStack: j['tun_stack'] as String? ?? 'gvisor',
    sniffing: j['sniffing'] as bool? ?? false,
    dialMode: j['dial_mode'] as String? ?? '',
  );
}

/// Live traffic stats from the sing-box Clash API.
class StatsInfo {
  const StatsInfo({this.upBytes = 0, this.downBytes = 0, this.uptimeSecs = 0});
  final int upBytes;
  final int downBytes;
  final int uptimeSecs;

  factory StatsInfo.fromJson(Map<String, dynamic> j) => StatsInfo(
    upBytes: (j['up_bytes'] as num?)?.toInt() ?? 0,
    downBytes: (j['down_bytes'] as num?)?.toInt() ?? 0,
    uptimeSecs: (j['uptime_secs'] as num?)?.toInt() ?? 0,
  );
}

/// A bundled engine (sing-box / Xray / Psiphon / Aether).
class EngineInfo {
  const EngineInfo({
    required this.kind,
    required this.label,
    required this.coreBinary,
    required this.statusState,
    this.available = true,
  });

  final String kind; // snake_case EngineKind from Rust
  final String label;
  final String coreBinary;
  final String statusState; // stopped | starting | connected | failed
  final bool available;

  factory EngineInfo.fromJson(Map<String, dynamic> j) => EngineInfo(
    kind: j['kind'] as String? ?? 'unknown',
    label: j['label'] as String? ?? 'unknown',
    coreBinary: j['core_binary'] as String? ?? '',
    statusState:
        (j['status'] as Map<String, dynamic>?)?['state'] as String? ??
        'stopped',
    available: j['available'] as bool? ?? true,
  );
}

/// A user profile (share link / config imported by the user).
class ProfileInfo {
  const ProfileInfo({
    required this.id,
    required this.name,
    required this.engine,
    required this.server,
    this.uri = '',
    this.source = '',
    this.latencyMs,
  });

  final String id;
  final String name;
  final String engine; // snake_case EngineKind from Rust
  final String server;
  final String uri;
  /// Built-in subscription id that owns this profile ('' for manual profiles).
  final String source;
  final int? latencyMs;

  factory ProfileInfo.fromJson(Map<String, dynamic> j) => ProfileInfo(
    id: j['id'] as String? ?? '',
    name: j['name'] as String? ?? 'Unnamed',
    engine: j['engine'] as String? ?? 'sing_box',
    server: j['server'] as String? ?? '',
    uri: j['uri'] as String? ?? '',
    source: j['source'] as String? ?? '',
    latencyMs: (j['latency_ms'] as num?)?.toInt(),
  );
}

/// A chain of hops (see ARCHITECTURE.md §4.8).
class ChainInfo {
  const ChainInfo({
    this.id = '',
    required this.name,
    required this.hopLabels,
    required this.uris,
  });

  final String id;
  final String name;
  final List<String> hopLabels;
  final List<String> uris;

  ChainInfo copyWith({
    String? id,
    String? name,
    List<String>? hopLabels,
    List<String>? uris,
  }) => ChainInfo(
    id: id ?? this.id,
    name: name ?? this.name,
    hopLabels: hopLabels ?? this.hopLabels,
    uris: uris ?? this.uris,
  );

  Map<String, dynamic> toJson() => {
    'id': id,
    'name': name,
    'hops': [
      for (var i = 0; i < uris.length; i++)
        {'label': i < hopLabels.length ? hopLabels[i] : '', 'uri': uris[i]},
    ],
  };

  factory ChainInfo.fromJson(Map<String, dynamic> j) {
    final hops = (j['hops'] as List<dynamic>? ?? const [])
        .whereType<Map>()
        .map((h) => Map<String, dynamic>.from(h))
        .toList();
    return ChainInfo(
      id: j['id'] as String? ?? '',
      name: j['name'] as String? ?? 'Chain',
      hopLabels: hops.map((h) {
        final label = h['label'] as String? ?? '';
        return label.isEmpty ? (h['uri'] as String? ?? '?') : label;
      }).toList(),
      uris: hops.map((h) => h['uri'] as String? ?? '').toList(),
    );
  }
}

/// A saved Aether configuration: every CLI option of the `aether` core.
///
/// The payload is kept as a JSON map so new core flags can be surfaced
/// without changing this class; `id` and `name` are promoted fields.
class AetherProfileInfo {
  const AetherProfileInfo({this.id = '', this.name = '', this.data = const {}});

  final String id;
  final String name;
  final Map<String, dynamic> data;

  String str(String key) => (data[key] as String?) ?? '';
  bool flag(String key) => (data[key] as bool?) ?? false;
  int num_(String key) => (data[key] as num?)?.toInt() ?? 0;

  AetherProfileInfo copyWith({
    String? id,
    String? name,
    Map<String, dynamic>? data,
  }) => AetherProfileInfo(
    id: id ?? this.id,
    name: name ?? this.name,
    data: data ?? this.data,
  );

  factory AetherProfileInfo.fromJson(Map<String, dynamic> j) =>
      AetherProfileInfo(
        id: j['id'] as String? ?? '',
        name: j['name'] as String? ?? '',
        data: Map<String, dynamic>.from(j),
      );

  Map<String, dynamic> toJson() => {...data, 'id': id, 'name': name};
}

/// A saved Lantern connection profile: server tag (empty = smart auto),
/// launch environment and log level. Kept as a JSON map like Aether so new
/// fields can be added without breaking the UI.
class LanternProfileInfo {
  const LanternProfileInfo({
    this.id = '',
    this.name = '',
    this.data = const {},
  });

  final String id;
  final String name;
  final Map<String, dynamic> data;

  String str(String key) => (data[key] as String?) ?? '';

  LanternProfileInfo copyWith({
    String? id,
    String? name,
    Map<String, dynamic>? data,
  }) => LanternProfileInfo(
    id: id ?? this.id,
    name: name ?? this.name,
    data: data ?? this.data,
  );

  factory LanternProfileInfo.fromJson(Map<String, dynamic> j) =>
      LanternProfileInfo(
        id: j['id'] as String? ?? '',
        name: j['name'] as String? ?? '',
        data: Map<String, dynamic>.from(j),
      );

  Map<String, dynamic> toJson() => {...data, 'id': id, 'name': name};
}

/// A saved Psiphon configuration: egress region, split tunnel, local proxy
/// ports, upstream proxy, tunnel protocol limits and connection tuning.
/// Kept as a JSON map like Aether/Lantern.
class PsiphonProfileInfo {
  const PsiphonProfileInfo({
    this.id = '',
    this.name = '',
    this.data = const {},
  });

  final String id;
  final String name;
  final Map<String, dynamic> data;

  String str(String key) => (data[key] as String?) ?? '';
  bool flag(String key) => (data[key] as bool?) ?? false;
  int num_(String key) => (data[key] as num?)?.toInt() ?? 0;

  PsiphonProfileInfo copyWith({
    String? id,
    String? name,
    Map<String, dynamic>? data,
  }) => PsiphonProfileInfo(
    id: id ?? this.id,
    name: name ?? this.name,
    data: data ?? this.data,
  );

  factory PsiphonProfileInfo.fromJson(Map<String, dynamic> j) =>
      PsiphonProfileInfo(
        id: j['id'] as String? ?? '',
        name: j['name'] as String? ?? '',
        data: Map<String, dynamic>.from(j),
      );

  Map<String, dynamic> toJson() => {...data, 'id': id, 'name': name};
}

/// A saved Proton VPN configuration: account reference, optional logical
/// server id, local SOCKS5 port, optional upstream SOCKS5 proxy (TCP underlay
/// for networks where raw UDP is disrupted) and WireGuard MTU.
class ProtonProfileInfo {
  const ProtonProfileInfo({this.id = '', this.name = '', this.data = const {}});

  final String id;
  final String name;
  final Map<String, dynamic> data;

  String str(String key) => (data[key] as String?) ?? '';
  bool flag(String key) => (data[key] as bool?) ?? false;
  int num_(String key) => (data[key] as num?)?.toInt() ?? 0;

  ProtonProfileInfo copyWith({
    String? id,
    String? name,
    Map<String, dynamic>? data,
  }) => ProtonProfileInfo(
    id: id ?? this.id,
    name: name ?? this.name,
    data: data ?? this.data,
  );

  factory ProtonProfileInfo.fromJson(Map<String, dynamic> j) =>
      ProtonProfileInfo(
        id: j['id'] as String? ?? '',
        name: j['name'] as String? ?? '',
        data: Map<String, dynamic>.from(j),
      );

  Map<String, dynamic> toJson() => {...data, 'id': id, 'name': name};
}

/// A saved Proton account (guest or logged-in Proton Account).
class ProtonAccountInfo {
  const ProtonAccountInfo({
    this.id = '',
    this.name = '',
    this.identity = '',
    this.nodeName = '',
    this.nodeId = '',
    this.country = '',
    this.city = '',
    this.expiresAt = 0,
    this.serverId,
    this.serverCount = 0,
    this.maxTier = 0,
  });

  final String id;
  final String name;
  final String identity; // guest | login
  final String nodeName;
  final String nodeId;
  final String country;
  final String city;
  final int expiresAt;
  final String? serverId;
  final int serverCount;
  final int maxTier;

  bool get isGuest => identity == 'guest';

  factory ProtonAccountInfo.fromJson(Map<String, dynamic> j) =>
      ProtonAccountInfo(
        id: j['id'] as String? ?? '',
        name: j['name'] as String? ?? '',
        identity: j['identity'] as String? ?? '',
        nodeName: j['node_name'] as String? ?? '',
        nodeId: j['node_id'] as String? ?? '',
        country: j['country'] as String? ?? '',
        city: j['city'] as String? ?? '',
        expiresAt: (j['expires_at'] as num?)?.toInt() ?? 0,
        serverId: j['server_id'] as String?,
        serverCount: (j['server_count'] as num?)?.toInt() ?? 0,
        maxTier: (j['max_tier'] as num?)?.toInt() ?? 0,
      );
}

/// One Proton logical server from the saved directory catalog.
class ProtonServerInfo {
  const ProtonServerInfo({
    this.id = '',
    this.name = '',
    this.country = '',
    this.city = '',
    this.load = 100,
    this.tcpHost = '',
    this.tcpPort = 0,
  });

  final String id;
  final String name;
  final String country;
  final String city;
  final int load;
  final String tcpHost;
  final int tcpPort;

  bool get hasTcp => tcpHost.isNotEmpty && tcpPort > 0;
  String get tcpEndpointLabel => hasTcp ? '$tcpHost:$tcpPort' : '';

  String get label =>
      city.isNotEmpty ? '$name · $city ($country)' : '$name ($country)';

  factory ProtonServerInfo.fromJson(Map<String, dynamic> j) {
    final tcp = j['tcp_endpoint'];
    String tcpHost = '';
    int tcpPort = 0;
    if (tcp is Map) {
      tcpHost = (tcp['host'] as String? ?? '').trim();
      tcpPort = (tcp['port'] as num?)?.toInt() ?? 0;
    }
    return ProtonServerInfo(
      id: j['id'] as String? ?? '',
      name: j['name'] as String? ?? '',
      country: j['country'] as String? ?? '',
      city: j['city'] as String? ?? '',
      load: (j['load'] as num?)?.toInt() ?? 100,
      tcpHost: tcpHost,
      tcpPort: tcpPort,
    );
  }
}

class AetherSniProbe {
  const AetherSniProbe({
    required this.sni,
    required this.edge,
    required this.directOk,
    this.directMs,
    required this.directStatus,
    required this.fragmentOk,
    this.fragmentMs,
    required this.fragmentStatus,
    required this.needsFragment,
    required this.recommended,
  });
  final String sni;
  final String edge;
  final bool directOk;
  final int? directMs;
  final String directStatus;
  final bool fragmentOk;
  final int? fragmentMs;
  final String fragmentStatus;
  final bool needsFragment;
  final bool recommended;

  factory AetherSniProbe.fromJson(Map<String, dynamic> j) => AetherSniProbe(
    sni: j['sni'] as String? ?? '',
    edge: j['edge'] as String? ?? '',
    directOk: j['direct_ok'] == true,
    directMs: (j['direct_ms'] as num?)?.toInt(),
    directStatus: j['direct_status'] as String? ?? '',
    fragmentOk: j['fragment_ok'] == true,
    fragmentMs: (j['fragment_ms'] as num?)?.toInt(),
    fragmentStatus: j['fragment_status'] as String? ?? '',
    needsFragment: j['needs_fragment'] == true,
    recommended: j['recommended'] == true,
  );
}

class AetherSniReport {
  const AetherSniReport({
    required this.edge,
    required this.results,
    this.bestSni,
    required this.needsFragment,
    required this.recommendedSnis,
  });
  final String edge;
  final List<AetherSniProbe> results;
  final String? bestSni;
  final bool needsFragment;
  final List<String> recommendedSnis;

  factory AetherSniReport.fromJson(Map<String, dynamic> j) => AetherSniReport(
    edge: j['edge'] as String? ?? '',
    results: (j['results'] as List<dynamic>? ?? const [])
        .map((e) => AetherSniProbe.fromJson(e as Map<String, dynamic>))
        .toList(),
    bestSni: j['best_sni'] as String?,
    needsFragment: j['needs_fragment'] == true,
    recommendedSnis: (j['recommended_snis'] as List<dynamic>? ?? const [])
        .map((e) => '$e')
        .toList(),
  );
}

class AetherEndpointProbe {
  const AetherEndpointProbe({
    required this.endpoint,
    required this.transport,
    required this.latencyMs,
    required this.ok,
    required this.fragmentNeeded,
    required this.sniUsed,
    required this.detail,
  });
  final String endpoint;
  final String transport;
  final int latencyMs;
  final bool ok;
  final bool fragmentNeeded;
  final String sniUsed;
  final String detail;

  factory AetherEndpointProbe.fromJson(Map<String, dynamic> j) =>
      AetherEndpointProbe(
        endpoint: j['endpoint'] as String? ?? '',
        transport: j['transport'] as String? ?? '',
        latencyMs: (j['latency_ms'] as num?)?.toInt() ?? 0,
        ok: j['ok'] == true,
        fragmentNeeded: j['fragment_needed'] == true,
        sniUsed: j['sni_used'] as String? ?? '',
        detail: j['detail'] as String? ?? '',
      );
}

class AetherEndpointReport {
  const AetherEndpointReport({
    required this.mode,
    required this.testedCount,
    required this.workingCount,
    required this.results,
    this.recommendedH2,
    this.recommendedUdp,
    this.recommendedSni,
    required this.fragmentRecommended,
  });
  final String mode;
  final int testedCount;
  final int workingCount;
  final List<AetherEndpointProbe> results;
  final String? recommendedH2;
  final String? recommendedUdp;
  final String? recommendedSni;
  final bool fragmentRecommended;

  factory AetherEndpointReport.fromJson(Map<String, dynamic> j) =>
      AetherEndpointReport(
        mode: j['mode'] as String? ?? 'all',
        testedCount: (j['tested_count'] as num?)?.toInt() ?? 0,
        workingCount: (j['working_count'] as num?)?.toInt() ?? 0,
        results: (j['results'] as List<dynamic>? ?? const [])
            .map((e) => AetherEndpointProbe.fromJson(e as Map<String, dynamic>))
            .toList(),
        recommendedH2: j['recommended_h2'] as String?,
        recommendedUdp: j['recommended_udp'] as String?,
        recommendedSni: j['recommended_sni'] as String?,
        fragmentRecommended: j['fragment_recommended'] == true,
      );
}

/// Result of a connect attempt.
class ConnectResult {
  const ConnectResult({
    required this.ok,
    this.error,
    this.fallback,
    this.strategy,
  });
  final bool ok;
  final String? error;

  /// Set when a TUN request fell back to Proxy mode (daemon unreachable).
  final String? fallback;

  /// Optional description of the strategy/transport selected by smart engines.
  final String? strategy;
}

/// True when a VLESS link uses patched Xray-fork features that sing-box cannot
/// express (dialMode, finalmask/fm, xhttp, fp=unsafe, TLS cipher suites `cs`,
/// or non-none TCP `headerType`). These run through the Xray sidecar, so they
/// are classified under the Xray engine rather than sing-box.
bool uriNeedsXrayFork(String uri) {
  final u = uri.trim();
  if (!u.toLowerCase().startsWith('vless://')) return false;
  final noFrag = u.split('#').first;
  final qIdx = noFrag.indexOf('?');
  if (qIdx < 0) return false;
  final query = <String, String>{};
  for (final pair in noFrag.substring(qIdx + 1).split('&')) {
    final eq = pair.indexOf('=');
    if (eq <= 0) continue;
    final k = pair.substring(0, eq).toLowerCase();
    var v = pair.substring(eq + 1);
    try {
      v = Uri.decodeComponent(v.replaceAll('+', '%2B'));
    } catch (_) {}
    query[k] = v;
  }
  if ((query['dialmode'] ?? '').isNotEmpty) return true;
  if ((query['fm'] ?? '').isNotEmpty) return true;
  if ((query['type'] ?? '').toLowerCase() == 'xhttp') return true;
  if ((query['fp'] ?? '').toLowerCase() == 'unsafe') return true;
  if ((query['cs'] ?? '').isNotEmpty) return true;
  final ht = (query['headertype'] ?? '').toLowerCase();
  if (ht.isNotEmpty && ht != 'none') return true;
  return false;
}

/// Test hook: force the pure-Dart service so widget tests never touch the
/// native library or worker isolates.
bool forceStubCore = false;

/// Test helper: make the stub report a live connection and non-zero stats.
bool forceStubConnected = false;

/// Test hook: when set, [StubVpnCoreService] instances share this app-prefs
/// backing store so tests can simulate a previous app session.
Map<String, dynamic>? stubAppPrefsStore;

/// Common interface used by the UI, whether backed by Rust FFI or the stub.
abstract class VpnCoreService {
  /// Human-readable label, e.g. `Rust FFI (libvpn_core.so)` or the stub note.
  String get sourceLabel;

  Future<String?> pingVersion();
  Future<List<EngineInfo>> engineStatuses();
  Future<List<ProfileInfo>> listProfiles();
  Future<ProfileInfo?> addProfile(String uri);
  Future<ConnectResult> connect(ProfileInfo profile);
  Future<void> disconnect();
  Future<List<ChainInfo>> listChains();
  Future<ChainInfo?> saveChain(ChainInfo chain);
  Future<bool> deleteChain(String id);
  Future<ConnectResult> connectChain(ChainInfo chain);
  Future<bool> deleteProfile(String id);
  Future<int?> pingProfile(String id);
  Future<ProfileInfo?> upsertProfile(
    String? id,
    String protocol,
    Map<String, String> fields,
  );
  Future<AppSettings> getSettings();
  Future<bool> setSettings(AppSettings settings);
  Future<StatsInfo> getStats();
  Future<List<AetherProfileInfo>> listAetherProfiles();
  Future<AetherProfileInfo?> saveAetherProfile(AetherProfileInfo profile);
  Future<Map<String, dynamic>> importUris({
    String text = '',
    List<String> uris = const [],
  }) async => const {
    'ok': false,
    'added': 0,
    'skipped': 0,
    'profiles': <dynamic>[],
  };
  Future<AetherProfileInfo?> parseAetherUri(String uri) async => null;
  Future<Map<String, dynamic>> syncSubscription({
    required String source,
    required List<String> texts,
    bool full = true,
  }) async => const {'ok': false, 'error': 'subscriptions_unsupported'};
  Future<Map<String, dynamic>> subscriptionStates() async =>
      const <String, dynamic>{};
  Future<Map<String, int?>> pingProfiles(List<String> ids) async => const {};
  /// Small UI-side preferences (starred targets, ordering, ...).
  Future<Map<String, dynamic>> loadAppPrefs() async => <String, dynamic>{};
  Future<bool> saveAppPrefs(Map<String, dynamic> prefs) async => true;
  Future<bool> deleteAetherProfile(String id);
  Future<ConnectResult> connectAether(String id);
  Future<AetherSniReport> scanAetherSni({
    String snis = '',
    String? edge,
    int timeoutMs = 1400,
  });
  Future<AetherEndpointReport> scanAetherEndpoints({
    String mode = 'all',
    String customIps = '',
    String sni = '',
    int maxProbes = 48,
    int timeoutMs = 1200,
  });
  Future<List<LanternProfileInfo>> listLanternProfiles();
  Future<LanternProfileInfo?> saveLanternProfile(LanternProfileInfo profile);
  Future<bool> deleteLanternProfile(String id);
  Future<ConnectResult> connectLantern(String id);
  Future<ConnectResult> connectLanternTag(
    String tag, {
    String environment = 'prod',
    String logLevel = 'info',
  });
  Future<Map<String, dynamic>> lanternInfo();
  Future<List<Map<String, dynamic>>> lanternServers();
  Future<List<Map<String, dynamic>>> lanternTestServers();
  Future<Map<String, dynamic>> lanternSettings();
  Future<Map<String, dynamic>> lanternPatchSettings(
    Map<String, dynamic> updates,
  );
  Future<void> lanternSelectServer(String tag);
  Future<ConnectResult> lanternRestart();
  Future<Map<String, dynamic>> lanternStats();
  Future<String> lanternLogs();
  Future<List<PsiphonProfileInfo>> listPsiphonProfiles();
  Future<PsiphonProfileInfo?> savePsiphonProfile(PsiphonProfileInfo profile);
  Future<bool> deletePsiphonProfile(String id);
  Future<ConnectResult> connectPsiphon(String id);
  Future<Map<String, dynamic>> psiphonInfo();
  Future<String> psiphonLogs();
  Future<List<Map<String, dynamic>>> psiphonServers();
  Future<Map<String, dynamic>> psiphonTestServer(
    String tag, {
    int timeoutSecs = 15,
  });
  Future<List<Map<String, dynamic>>> psiphonTestServers(
    List<String> tags, {
    int timeoutSecs = 10,
  });

  // ---- Proton VPN (Android sidecar / proton-core) ----
  Future<List<ProtonProfileInfo>> listProtonProfiles();
  Future<ProtonProfileInfo?> saveProtonProfile(ProtonProfileInfo profile);
  Future<bool> deleteProtonProfile(String id);
  Future<ConnectResult> connectProton(String id);
  Future<Map<String, dynamic>> protonInfo();
  Future<String> protonLogs();
  Future<Map<String, dynamic>> protonAccountGuest({
    String name = '',
    String upstream = '',
  });
  Future<Map<String, dynamic>> protonAccountLogin({
    required String username,
    required String password,
    String name = '',
    String upstream = '',
  });
  Future<Map<String, dynamic>> protonAccountTotp(String code);
  Future<Map<String, dynamic>> protonAccountCancel();
  Future<List<ProtonAccountInfo>> protonAccountList();
  Future<List<ProtonServerInfo>> protonAccountServers(
    String accountId, {
    String query = '',
  });
  Future<Map<String, dynamic>> protonAccountChoose(
    String accountId, {
    String? nodeId,
  });
  Future<Map<String, dynamic>> protonAccountRefresh(
    String accountId, {
    String upstream = '',
  });
  Future<Map<String, dynamic>> protonAccountLogout(
    String accountId, {
    bool forget = false,
  });
  Future<void> protonAccountClose();
  Future<List<InstalledAppInfo>> listInstalledApps() async => const [];
  Future<SmartRoutingConfig> loadSmartRouting() async =>
      const SmartRoutingConfig();
  Future<bool> saveSmartRouting(SmartRoutingConfig config) async => false;
  Future<ConnectResult> connectSmart(SmartRoutingConfig config) async =>
      const ConnectResult(ok: false, error: 'smart_routing_android_only');
  void dispose() {}

  /// Picks the FFI implementation when the native library is loadable,
  /// otherwise falls back to the Dart stub.
  factory VpnCoreService.create() {
    if (forceStubCore) return StubVpnCoreService();
    if (Platform.isAndroid) return AndroidChannelVpnCoreService();
    try {
      return FfiVpnCoreService.load();
    } catch (_) {
      return StubVpnCoreService();
    }
  }
}

typedef _HandleFn = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _HandleDart = Pointer<Utf8> Function(Pointer<Utf8>);
typedef _FreeFn = Void Function(Pointer<Utf8>);
typedef _FreeDart = void Function(Pointer<Utf8>);

/// Persistent background worker isolate that opens `libvpn_core` once and
/// processes JSON requests sequentially without spawning a new OS isolate on
/// every poll/command. Automatically releases resources when idle or disposed.
class _FfiWorker {
  _FfiWorker(this._libPath);

  final String _libPath;
  Isolate? _isolate;
  SendPort? _sendPort;
  ReceivePort? _receivePort;
  Future<SendPort>? _starting;
  int _nextId = 1;
  bool _disposed = false;
  final Map<int, Completer<String>> _pending = {};
  Timer? _idleTimer;

  static const _idleTimeout = Duration(seconds: 15);

  void _touchIdle() {
    _idleTimer?.cancel();
    if (_pending.isEmpty && !_disposed) {
      _idleTimer = Timer(_idleTimeout, () {
        if (_pending.isEmpty) {
          _teardown();
        }
      });
    }
  }

  Future<SendPort> _ensureStarted() {
    if (_disposed) {
      return Future.error(StateError('FfiVpnCoreService disposed'));
    }
    if (_sendPort != null) return Future.value(_sendPort!);
    if (_starting != null) return _starting!;

    final starter = Completer<SendPort>();
    _starting = starter.future;
    final recv = ReceivePort();
    _receivePort = recv;

    recv.listen((msg) {
      if (msg is SendPort) {
        _sendPort = msg;
        if (!starter.isCompleted) starter.complete(msg);
      } else if (msg is List && msg.length == 2) {
        final id = msg[0] as int;
        final body = msg[1] as String;
        final c = _pending.remove(id);
        if (c != null && !c.isCompleted) c.complete(body);
        _touchIdle();
      }
    });

    Isolate.spawn(_workerMain, [recv.sendPort, _libPath])
        .then((iso) {
          if (_disposed) {
            iso.kill(priority: Isolate.immediate);
            return;
          }
          _isolate = iso;
        })
        .catchError((Object e, StackTrace st) {
          _teardown();
          if (!starter.isCompleted) starter.completeError(e, st);
        });

    return _starting!;
  }

  Future<String> call(String payload) async {
    _idleTimer?.cancel();
    final port = await _ensureStarted();
    if (_disposed) {
      throw StateError('FfiVpnCoreService disposed');
    }
    final id = _nextId++;
    final completer = Completer<String>();
    _pending[id] = completer;
    port.send([id, payload]);
    return completer.future;
  }

  void _teardown() {
    _idleTimer?.cancel();
    _idleTimer = null;
    final err = StateError('FFI worker shut down');
    for (final c in _pending.values) {
      if (!c.isCompleted) c.completeError(err);
    }
    _pending.clear();
    _sendPort?.send(null);
    _sendPort = null;
    _starting = null;
    _receivePort?.close();
    _receivePort = null;
    _isolate?.kill(priority: Isolate.immediate);
    _isolate = null;
  }

  void dispose() {
    _disposed = true;
    _teardown();
  }

  static void _workerMain(List<dynamic> init) {
    final replyTo = init[0] as SendPort;
    final libPath = init[1] as String;
    final lib = DynamicLibrary.open(libPath);
    final handle = lib.lookupFunction<_HandleFn, _HandleDart>(
      'vpn_core_handle',
    );
    final free = lib.lookupFunction<_FreeFn, _FreeDart>('vpn_core_free_string');
    final inbox = ReceivePort();
    replyTo.send(inbox.sendPort);

    inbox.listen((msg) {
      if (msg == null) {
        inbox.close();
        return;
      }
      final req = msg as List;
      final id = req[0] as int;
      final payload = req[1] as String;
      final reqPtr = payload.toNativeUtf8();
      final resPtr = handle(reqPtr);
      late final String out;
      try {
        out = resPtr.toDartString();
      } finally {
        free(resPtr);
        malloc.free(reqPtr);
      }
      replyTo.send([id, out]);
    });
  }
}

/// Calls the Rust `vpn-core` cdylib through `dart:ffi` using two persistent
/// worker isolates: one for fast status/list/stats calls and one for slow
/// blocking operations (connect, scan, ping) so slow work never stalls polling.
class FfiVpnCoreService implements VpnCoreService {
  FfiVpnCoreService._(this._libPath)
    : _fastWorker = _FfiWorker(_libPath),
      _opsWorker = _FfiWorker(_libPath);

  final String _libPath;
  final _FfiWorker _fastWorker;
  final _FfiWorker _opsWorker;
  final Map<String, dynamic> _appPrefs = <String, dynamic>{};

  @override
  Future<Map<String, dynamic>> loadAppPrefs() async =>
      Map<String, dynamic>.from(_appPrefs);

  @override
  Future<bool> saveAppPrefs(Map<String, dynamic> prefs) async {
    _appPrefs
      ..clear()
      ..addAll(prefs);
    return true;
  }

  static const Set<String> _blockingCmds = {
    'connect',
    'connect_chain',
    'connect_aether',
    'connect_lantern',
    'connect_lantern_tag',
    'connect_psiphon',
    'connect_proton',
    'proton_account_guest',
    'proton_account_login',
    'proton_account_refresh',
    'proton_account_logout',
    'disconnect',
    'ping_profile',
    'check_chain',
    'import_uris',
    'sync_subscription',
    'ping_many',
    'scan_aether_sni',
    'scan_aether_endpoints',
    'lantern_test_servers',
    'lantern_restart',
    'psiphon_test_server',
    'psiphon_test_servers',
  };

  factory FfiVpnCoreService.load() {
    final exeDir = File(Platform.resolvedExecutable).parent.path;
    final candidates = <String>[
      if (Platform.environment['VPN_CORE_LIB'] != null)
        Platform.environment['VPN_CORE_LIB']!,
      // Release bundle layout: libvpn_core.so sits beside libflutter.
      '$exeDir/lib/libvpn_core.so',
      '$exeDir/libvpn_core.so',
      // Dev layout: run from apps/client, core built at workspace root.
      '../../target/release/libvpn_core.so',
      '../../target/debug/libvpn_core.so',
      'libvpn_core.so',
    ];
    Object? lastError;
    for (final path in candidates) {
      try {
        DynamicLibrary.open(path);
        return FfiVpnCoreService._(path);
      } catch (e) {
        lastError = e;
      }
    }
    throw StateError('libvpn_core.so not loadable: $lastError');
  }

  @override
  void dispose() {
    _fastWorker.dispose();
    _opsWorker.dispose();
  }

  @override
  String get sourceLabel => 'Rust FFI ($_libPath)';

  /// Sends [request] to either the fast query isolate or the blocking-ops
  /// isolate so UI polls remain responsive during scans and connections.
  Future<Map<String, dynamic>> _call(Map<String, dynamic> request) async {
    final cmd = request['cmd'] as String? ?? '';
    final payload = jsonEncode(request);
    final worker = _blockingCmds.contains(cmd) ? _opsWorker : _fastWorker;
    final text = await worker.call(payload);
    return jsonDecode(text) as Map<String, dynamic>;
  }

  @override
  Future<String?> pingVersion() async {
    final res = await _call({'cmd': 'ping'});
    final v = res['version'];
    return v is String ? v : null;
  }

  @override
  Future<List<EngineInfo>> engineStatuses() async {
    final res = await _call({'cmd': 'engine_statuses'});
    final list = res['engines'] as List<dynamic>? ?? const [];
    return list
        .map((e) => EngineInfo.fromJson(e as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<List<ProfileInfo>> listProfiles() async {
    final res = await _call({'cmd': 'list_profiles'});
    final list = res['profiles'] as List<dynamic>? ?? const [];
    return list
        .map((p) => ProfileInfo.fromJson(p as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<ProfileInfo?> addProfile(String uri) async {
    final res = await _call({'cmd': 'add_profile', 'uri': uri});
    if (res['ok'] != true) return null;
    return ProfileInfo.fromJson(res['profile'] as Map<String, dynamic>);
  }

  @override
  Future<ConnectResult> connect(ProfileInfo profile) async {
    final res = await _call({
      'cmd': 'connect',
      'uri': profile.uri,
      'profile_id': profile.id,
    });
    return ConnectResult(
      ok: res['ok'] == true,
      error: res['error'] as String?,
      fallback: res['fallback'] as String?,
    );
  }

  @override
  Future<void> disconnect() async {
    await _call({'cmd': 'disconnect'});
  }

  @override
  Future<AppSettings> getSettings() async {
    final res = await _call({'cmd': 'get_settings'});
    final j = res['settings'] as Map<String, dynamic>?;
    return j == null ? const AppSettings() : AppSettings.fromJson(j);
  }

  @override
  Future<bool> setSettings(AppSettings settings) async {
    final res = await _call({
      'cmd': 'set_settings',
      'settings': settings.toJson(),
    });
    return res['ok'] == true;
  }

  @override
  Future<StatsInfo> getStats() async {
    final res = await _call({'cmd': 'stats'});
    final j = res['stats'] as Map<String, dynamic>?;
    return j == null ? const StatsInfo() : StatsInfo.fromJson(j);
  }

  @override
  Future<List<ChainInfo>> listChains() async {
    final res = await _call({'cmd': 'list_chains'});
    final list = res['chains'] as List<dynamic>? ?? const [];
    return list
        .map((c) => ChainInfo.fromJson(c as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<ChainInfo?> saveChain(ChainInfo chain) async {
    final res = await _call({
      'cmd': 'save_chain',
      'id': chain.id,
      'name': chain.name,
      'uris': chain.uris,
    });
    if (res['ok'] != true) return null;
    final raw = res['chain'] as Map<String, dynamic>?;
    return raw == null ? null : ChainInfo.fromJson(raw);
  }

  @override
  Future<bool> deleteChain(String id) async {
    final res = await _call({'cmd': 'delete_chain', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<ConnectResult> connectChain(ChainInfo chain) async {
    final res = await _call({'cmd': 'connect_chain', 'uris': chain.uris});
    return ConnectResult(ok: res['ok'] == true, error: res['error'] as String?);
  }

  @override
  Future<bool> deleteProfile(String id) async {
    final res = await _call({'cmd': 'delete_profile', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<int?> pingProfile(String id) async {
    final res = await _call({'cmd': 'ping_profile', 'id': id});
    if (res['ok'] != true) return null;
    return (res['latency_ms'] as num?)?.toInt();
  }

  @override
  Future<Map<String, int?>> pingProfiles(List<String> ids) async {
    if (ids.isEmpty) return const {};
    final res = await _call({'cmd': 'ping_many', 'ids': ids});
    final raw = res['results'];
    if (raw is! Map) return const {};
    return {
      for (final e in raw.entries)
        e.key.toString(): (e.value as num?)?.toInt(),
    };
  }

  @override
  Future<Map<String, dynamic>> syncSubscription({
    required String source,
    required List<String> texts,
    bool full = true,
  }) async {
    final res = await _call({
      'cmd': 'sync_subscription',
      'source': source,
      'texts': texts,
      'full': full,
    });
    if (res['ok'] != true) {
      return {'ok': false, 'error': res['error'] ?? 'sync failed'};
    }
    return res;
  }

  @override
  Future<Map<String, dynamic>> subscriptionStates() async {
    final res = await _call({'cmd': 'subscription_states'});
    final states = res['states'];
    return states is Map<String, dynamic> ? states : <String, dynamic>{};
  }

  @override
  Future<ProfileInfo?> upsertProfile(
    String? id,
    String protocol,
    Map<String, String> fields,
  ) async {
    final res = await _call({
      'cmd': 'upsert_profile',
      'id': id,
      'protocol': protocol,
      'fields': fields,
    });
    if (res['ok'] != true) return null;
    return ProfileInfo.fromJson(res['profile'] as Map<String, dynamic>);
  }

  @override
  Future<List<AetherProfileInfo>> listAetherProfiles() async {
    final res = await _call({'cmd': 'list_aether_profiles'});
    final list = res['profiles'] as List<dynamic>? ?? const [];
    return list
        .map((p) => AetherProfileInfo.fromJson(p as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<AetherProfileInfo?> saveAetherProfile(
    AetherProfileInfo profile,
  ) async {
    final res = await _call({
      'cmd': 'upsert_aether_profile',
      'profile': profile.toJson(),
    });
    if (res['ok'] != true) return null;
    return AetherProfileInfo.fromJson(res['profile'] as Map<String, dynamic>);
  }

  @override
  Future<Map<String, dynamic>> importUris({
    String text = '',
    List<String> uris = const [],
  }) async {
    final res = await _call({
      'cmd': 'import_uris',
      'text': text,
      'uris': uris,
    });
    if (res['ok'] != true) {
      return {
        'ok': false,
        'added': 0,
        'skipped': 0,
        'profiles': <dynamic>[],
        'error': res['error'],
      };
    }
    return res;
  }

  @override
  Future<AetherProfileInfo?> parseAetherUri(String uri) async {
    final res = await _call({'cmd': 'aether_parse_uri', 'uri': uri});
    if (res['ok'] != true) return null;
    final raw = res['profile'] as Map<String, dynamic>?;
    return raw == null ? null : AetherProfileInfo.fromJson(raw);
  }

  @override
  Future<bool> deleteAetherProfile(String id) async {
    final res = await _call({'cmd': 'delete_aether_profile', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<ConnectResult> connectAether(String id) async {
    final res = await _call({'cmd': 'connect_aether', 'id': id});
    return ConnectResult(
      ok: res['ok'] == true,
      error: res['error'] as String?,
      fallback: res['fallback'] as String?,
      strategy: res['strategy'] as String?,
    );
  }

  @override
  Future<AetherSniReport> scanAetherSni({
    String snis = '',
    String? edge,
    int timeoutMs = 1400,
  }) async {
    final res = await _call({
      'cmd': 'scan_aether_sni',
      'snis': snis,
      if (edge != null && edge.trim().isNotEmpty) 'edge': edge.trim(),
      'timeout_ms': timeoutMs,
    });
    final r = res['report'] as Map<String, dynamic>?;
    return r == null
        ? const AetherSniReport(
            edge: '',
            results: [],
            needsFragment: false,
            recommendedSnis: [],
          )
        : AetherSniReport.fromJson(r);
  }

  @override
  Future<AetherEndpointReport> scanAetherEndpoints({
    String mode = 'all',
    String customIps = '',
    String sni = '',
    int maxProbes = 48,
    int timeoutMs = 1200,
  }) async {
    final res = await _call({
      'cmd': 'scan_aether_endpoints',
      'mode': mode,
      'custom_ips': customIps,
      'sni': sni,
      'max_probes': maxProbes,
      'timeout_ms': timeoutMs,
    });
    final r = res['report'] as Map<String, dynamic>?;
    return r == null
        ? AetherEndpointReport(
            mode: mode,
            testedCount: 0,
            workingCount: 0,
            results: const [],
            fragmentRecommended: false,
          )
        : AetherEndpointReport.fromJson(r);
  }

  @override
  Future<List<LanternProfileInfo>> listLanternProfiles() async {
    final res = await _call({'cmd': 'list_lantern_profiles'});
    final list = res['profiles'] as List<dynamic>? ?? const [];
    return list
        .map((p) => LanternProfileInfo.fromJson(p as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<LanternProfileInfo?> saveLanternProfile(
    LanternProfileInfo profile,
  ) async {
    final res = await _call({
      'cmd': 'upsert_lantern_profile',
      'profile': profile.toJson(),
    });
    if (res['ok'] != true) return null;
    return LanternProfileInfo.fromJson(res['profile'] as Map<String, dynamic>);
  }

  @override
  Future<bool> deleteLanternProfile(String id) async {
    final res = await _call({'cmd': 'delete_lantern_profile', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<ConnectResult> connectLantern(String id) async {
    final res = await _call({'cmd': 'connect_lantern', 'id': id});
    return ConnectResult(ok: res['ok'] == true, error: res['error'] as String?);
  }

  @override
  Future<ConnectResult> connectLanternTag(
    String tag, {
    String environment = 'prod',
    String logLevel = 'info',
  }) async {
    final res = await _call({
      'cmd': 'connect_lantern_tag',
      'tag': tag,
      'environment': environment,
      'log_level': logLevel,
    });
    return ConnectResult(ok: res['ok'] == true, error: res['error'] as String?);
  }

  @override
  Future<Map<String, dynamic>> lanternInfo() async {
    final res = await _call({'cmd': 'lantern_info'});
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<List<Map<String, dynamic>>> lanternServers() async {
    final res = await _call({'cmd': 'lantern_servers'});
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to load servers');
    }
    final list = res['servers'] as List<dynamic>? ?? const [];
    return list.map((s) => Map<String, dynamic>.from(s as Map)).toList();
  }

  @override
  Future<List<Map<String, dynamic>>> lanternTestServers() async {
    final res = await _call({'cmd': 'lantern_test_servers'});
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to test servers');
    }
    final list = res['servers'] as List<dynamic>? ?? const [];
    return list.map((s) => Map<String, dynamic>.from(s as Map)).toList();
  }

  @override
  Future<Map<String, dynamic>> lanternSettings() async {
    final res = await _call({'cmd': 'lantern_settings'});
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to load settings');
    }
    return Map<String, dynamic>.from(
      res['settings'] as Map<String, dynamic>? ?? const {},
    );
  }

  @override
  Future<Map<String, dynamic>> lanternPatchSettings(
    Map<String, dynamic> updates,
  ) async {
    final res = await _call({
      'cmd': 'lantern_patch_settings',
      'updates': updates,
    });
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to update settings');
    }
    return Map<String, dynamic>.from(
      res['settings'] as Map<String, dynamic>? ?? const {},
    );
  }

  @override
  Future<void> lanternSelectServer(String tag) async {
    final res = await _call({'cmd': 'lantern_select_server', 'tag': tag});
    if (res['ok'] != true) {
      throw StateError(res['error']?.toString() ?? 'failed to select server');
    }
  }

  @override
  Future<ConnectResult> lanternRestart() async {
    final res = await _call({'cmd': 'lantern_restart'});
    return ConnectResult(ok: res['ok'] == true, error: res['error'] as String?);
  }

  @override
  Future<Map<String, dynamic>> lanternStats() async {
    final res = await _call({'cmd': 'lantern_stats'});
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<String> lanternLogs() async {
    final res = await _call({'cmd': 'lantern_logs'});
    return res['logs']?.toString() ?? '';
  }

  @override
  Future<List<PsiphonProfileInfo>> listPsiphonProfiles() async {
    final res = await _call({'cmd': 'list_psiphon_profiles'});
    final list = res['profiles'] as List<dynamic>? ?? const [];
    return list
        .map((p) => PsiphonProfileInfo.fromJson(p as Map<String, dynamic>))
        .toList();
  }

  @override
  Future<PsiphonProfileInfo?> savePsiphonProfile(
    PsiphonProfileInfo profile,
  ) async {
    final res = await _call({
      'cmd': 'upsert_psiphon_profile',
      'profile': profile.toJson(),
    });
    if (res['ok'] != true) return null;
    return PsiphonProfileInfo.fromJson(res['profile'] as Map<String, dynamic>);
  }

  @override
  Future<bool> deletePsiphonProfile(String id) async {
    final res = await _call({'cmd': 'delete_psiphon_profile', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<ConnectResult> connectPsiphon(String id) async {
    final res = await _call({'cmd': 'connect_psiphon', 'id': id});
    return ConnectResult(
      ok: res['ok'] == true,
      error: res['error'] as String?,
      fallback: res['fallback'] as String?,
    );
  }

  @override
  Future<Map<String, dynamic>> psiphonInfo() async {
    final res = await _call({'cmd': 'psiphon_info'});
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<String> psiphonLogs() async {
    final res = await _call({'cmd': 'psiphon_logs'});
    return res['logs']?.toString() ?? '';
  }

  @override
  Future<List<Map<String, dynamic>>> psiphonServers() async {
    final res = await _call({'cmd': 'psiphon_servers'});
    if (res['ok'] != true) {
      throw StateError(
        res['error']?.toString() ?? 'failed to load psiphon servers',
      );
    }
    final list = res['servers'] as List<dynamic>? ?? const [];
    return list.map((s) => Map<String, dynamic>.from(s as Map)).toList();
  }

  @override
  Future<Map<String, dynamic>> psiphonTestServer(
    String tag, {
    int timeoutSecs = 15,
  }) async {
    final res = await _call({
      'cmd': 'psiphon_test_server',
      'tag': tag,
      'timeout_secs': timeoutSecs,
    });
    if (res['ok'] != true) {
      throw StateError(
        res['error']?.toString() ?? 'failed to test psiphon server',
      );
    }
    return Map<String, dynamic>.from(
      res['result'] as Map<String, dynamic>? ?? const {},
    );
  }

  @override
  Future<List<Map<String, dynamic>>> psiphonTestServers(
    List<String> tags, {
    int timeoutSecs = 10,
  }) async {
    final res = await _call({
      'cmd': 'psiphon_test_servers',
      'tags': tags,
      'timeout_secs': timeoutSecs,
    });
    if (res['ok'] != true) {
      throw StateError(
        res['error']?.toString() ?? 'failed to test psiphon servers',
      );
    }
    final list = res['results'] as List<dynamic>? ?? const [];
    return list.map((s) => Map<String, dynamic>.from(s as Map)).toList();
  }

  // ---- Proton VPN (FFI) ----
  @override
  Future<List<ProtonProfileInfo>> listProtonProfiles() async {
    final res = await _call({'cmd': 'list_proton_profiles'});
    final list = res['profiles'] as List<dynamic>? ?? const [];
    return list
        .map(
          (p) =>
              ProtonProfileInfo.fromJson(Map<String, dynamic>.from(p as Map)),
        )
        .toList();
  }

  @override
  Future<ProtonProfileInfo?> saveProtonProfile(
    ProtonProfileInfo profile,
  ) async {
    final res = await _call({
      'cmd': 'upsert_proton_profile',
      'profile': profile.toJson(),
    });
    if (res['ok'] != true) return null;
    return ProtonProfileInfo.fromJson(
      Map<String, dynamic>.from(res['profile'] as Map),
    );
  }

  @override
  Future<bool> deleteProtonProfile(String id) async {
    final res = await _call({'cmd': 'delete_proton_profile', 'id': id});
    return res['ok'] == true;
  }

  @override
  Future<ConnectResult> connectProton(String id) async {
    final res = await _call({'cmd': 'connect_proton', 'id': id});
    return ConnectResult(
      ok: res['ok'] == true,
      error: res['error'] as String?,
      fallback: res['fallback'] as String?,
      strategy: res['strategy'] as String?,
    );
  }

  @override
  Future<Map<String, dynamic>> protonInfo() async {
    final res = await _call({'cmd': 'proton_info'});
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<String> protonLogs() async {
    final res = await _call({'cmd': 'proton_logs'});
    return res['logs']?.toString() ?? '';
  }

  @override
  Future<Map<String, dynamic>> protonAccountGuest({
    String name = '',
    String upstream = '',
  }) async {
    final res = await _call({
      'cmd': 'proton_account_guest',
      'name': name,
      'upstream': upstream,
    });
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<Map<String, dynamic>> protonAccountLogin({
    required String username,
    required String password,
    String name = '',
    String upstream = '',
  }) async {
    final res = await _call({
      'cmd': 'proton_account_login',
      'username': username,
      'password': password,
      'name': name,
      'upstream': upstream,
    });
    final out = Map<String, dynamic>.from(res);
    if (out['ok'] != true && out['state'] == 'waiting_totp') {
      _pendingProtonUsername = username;
      _pendingProtonPassword = password;
      _pendingProtonName = name;
      _pendingProtonUpstream = upstream;
    }
    return out;
  }

  // Desktop FFI login is one-shot CLI, so remember the credentials between
  // the initial `totp_required` reply and the follow-up TOTP submission.
  String? _pendingProtonUsername;
  String? _pendingProtonPassword;
  String _pendingProtonName = '';
  String _pendingProtonUpstream = '';

  @override
  Future<Map<String, dynamic>> protonAccountTotp(String code) async {
    final username = _pendingProtonUsername;
    final password = _pendingProtonPassword;
    if (username == null || password == null) {
      return {'ok': false, 'error': 'no_pending_proton_login'};
    }
    final res = await _call({
      'cmd': 'proton_account_login',
      'username': username,
      'password': password,
      'name': _pendingProtonName,
      'upstream': _pendingProtonUpstream,
      'totp': code,
    });
    final out = Map<String, dynamic>.from(res);
    if (out['ok'] == true || out['state'] != 'waiting_totp') {
      _pendingProtonUsername = null;
      _pendingProtonPassword = null;
    }
    return out;
  }

  @override
  Future<Map<String, dynamic>> protonAccountCancel() async {
    _pendingProtonUsername = null;
    _pendingProtonPassword = null;
    return {'ok': true};
  }

  @override
  Future<List<ProtonAccountInfo>> protonAccountList() async {
    final res = await _call({'cmd': 'proton_account_list'});
    if (res['ok'] != true) {
      throw StateError(
        res['error']?.toString() ?? 'failed to list Proton accounts',
      );
    }
    final list = res['accounts'] as List<dynamic>? ?? const [];
    return list
        .map(
          (a) =>
              ProtonAccountInfo.fromJson(Map<String, dynamic>.from(a as Map)),
        )
        .toList();
  }

  @override
  Future<List<ProtonServerInfo>> protonAccountServers(
    String accountId, {
    String query = '',
  }) async {
    final res = await _call({
      'cmd': 'proton_account_servers',
      'account_id': accountId,
      'query': query,
    });
    if (res['ok'] != true) {
      throw StateError(
        res['error']?.toString() ?? 'failed to list Proton servers',
      );
    }
    final list = res['servers'] as List<dynamic>? ?? const [];
    return list
        .map(
          (v) => ProtonServerInfo.fromJson(Map<String, dynamic>.from(v as Map)),
        )
        .toList();
  }

  @override
  Future<Map<String, dynamic>> protonAccountChoose(
    String accountId, {
    String? nodeId,
  }) async {
    final res = await _call({
      'cmd': 'proton_account_choose',
      'account_id': accountId,
      'node_id': nodeId ?? '',
    });
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<Map<String, dynamic>> protonAccountRefresh(
    String accountId, {
    String upstream = '',
  }) async {
    final res = await _call({
      'cmd': 'proton_account_refresh',
      'account_id': accountId,
      'upstream': upstream,
    });
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<Map<String, dynamic>> protonAccountLogout(
    String accountId, {
    bool forget = false,
  }) async {
    final res = await _call({
      'cmd': forget ? 'proton_account_forget' : 'proton_account_logout',
      'account_id': accountId,
      'forget': forget,
    });
    return Map<String, dynamic>.from(res);
  }

  @override
  Future<void> protonAccountClose() async {}

  @override
  Future<List<InstalledAppInfo>> listInstalledApps() async => const [];

  @override
  Future<SmartRoutingConfig> loadSmartRouting() async =>
      const SmartRoutingConfig();

  @override
  Future<bool> saveSmartRouting(SmartRoutingConfig config) async => false;

  @override
  Future<ConnectResult> connectSmart(SmartRoutingConfig config) async =>
      const ConnectResult(ok: false, error: 'smart_routing_android_only');
}

/// Pure-Dart fallback mirroring the Rust stub shapes (used on Android in
/// Phase 0 and whenever `libvpn_core.so` is missing).
class StubVpnCoreService implements VpnCoreService {
  final Map<String, dynamic> _appPrefs =
      stubAppPrefsStore ?? <String, dynamic>{};

  @override
  Future<Map<String, dynamic>> loadAppPrefs() async =>
      Map<String, dynamic>.from(_appPrefs);

  @override
  Future<bool> saveAppPrefs(Map<String, dynamic> prefs) async {
    _appPrefs
      ..clear()
      ..addAll(prefs);
    return true;
  }

  @override
  void dispose() {}

  static const _engines = [
    EngineInfo(
      kind: 'sing_box',
      label: 'sing-box',
      coreBinary: 'sing-box',
      statusState: 'stopped',
    ),
    EngineInfo(
      kind: 'xray',
      label: 'Xray-core',
      coreBinary: 'xray',
      statusState: 'stopped',
    ),
    EngineInfo(
      kind: 'psiphon',
      label: 'Psiphon',
      coreBinary: 'psiphon-tunnel-core',
      statusState: 'stopped',
    ),
    EngineInfo(
      kind: 'aether',
      label: 'Aether',
      coreBinary: 'aether',
      statusState: 'stopped',
    ),
    EngineInfo(
      kind: 'lantern',
      label: 'Lantern',
      coreBinary: 'lantern-core',
      statusState: 'stopped',
    ),
    EngineInfo(
      kind: 'proton',
      label: 'Proton VPN',
      coreBinary: 'proton',
      statusState: 'stopped',
    ),
  ];

  final List<ProfileInfo> _mutableProfiles = [
    ProfileInfo(
      id: 'vless-example.com',
      name: 'Netherlands · VLESS',
      engine: 'sing_box',
      server: 'example.com',
      uri: 'vless://00000000-0000-0000-0000-000000000000@example.com:443?security=reality&pbk=examplepublickey&sid=ab&fp=chrome#Netherlands',
    ),
    ProfileInfo(
      id: 'aether-',
      name: 'Cloudflare WARP · Aether',
      engine: 'aether',
      server: '',
    ),
    ProfileInfo(
      id: 'psiphon-',
      name: 'Psiphon · Auto',
      engine: 'psiphon',
      server: '',
      uri: 'psiphon://auto',
    ),
    ProfileInfo(
      id: 'lantern-',
      name: 'Lantern · Auto',
      engine: 'lantern',
      server: '',
      uri: 'lantern://auto',
    ),
  ];

  @override
  String get sourceLabel => 'Dart stub (libvpn_core.so not loaded)';

  @override
  Future<String?> pingVersion() async => 'stub';

  @override
  Future<List<EngineInfo>> engineStatuses() async => forceStubConnected
      ? _engines
            .map(
              (e) => e.kind == 'sing_box'
                  ? EngineInfo(
                      kind: e.kind,
                      label: e.label,
                      coreBinary: e.coreBinary,
                      statusState: 'connected',
                    )
                  : e,
            )
            .toList()
      : _engines;

  @override
  Future<List<ProfileInfo>> listProfiles() async =>
      List.unmodifiable(_mutableProfiles);

  @override
  Future<Map<String, dynamic>> importUris({
    String text = '',
    List<String> uris = const [],
  }) async {
    final lines = <String>[
      ...text.split('\n'),
      for (final u in uris) ...u.split('\n'),
    ];
    final added = <ProfileInfo>[];
    var skipped = 0;
    for (final raw in lines) {
      final line = raw.trim();
      if (line.isEmpty) continue;
      if (!line.contains('://')) {
        skipped++;
        continue;
      }
      final p = await addProfile(line);
      if (p == null) {
        skipped++;
      } else {
        added.add(p);
      }
    }
    return {
      'ok': true,
      'added': added.length,
      'skipped': skipped,
      'profiles': [
        for (final p in added)
          {
            'id': p.id,
            'name': p.name,
            'engine': p.engine,
            'server': p.server,
            'uri': p.uri,
          },
      ],
    };
  }

  @override
  Future<ProfileInfo?> addProfile(String uri) async {
    // Minimal mirror of the Rust parser, for the Android/Phase 0 stub path.
    final match = RegExp(r'^([a-z0-9]+)://').firstMatch(uri);
    if (match == null) return null;
    final scheme = match.group(1)!;
    const engines = {
      'vless': 'sing_box',
      'vmess': 'sing_box',
      'trojan': 'sing_box',
      'ss': 'sing_box',
      'hysteria2': 'sing_box',
      'tuic': 'sing_box',
      'psiphon': 'psiphon',
      'aether': 'aether',
      'proton': 'proton',
    };
    final engine = engines[scheme];
    if (engine == null) return null;
    final name = uri.contains('#')
        ? Uri.decodeComponent(uri.split('#').last)
        : scheme;
    return ProfileInfo(
      id: '$scheme-added',
      name: name,
      engine: engine,
      server: '',
      uri: uri,
    );
  }

  static final List<ChainInfo> _chains = [
    const ChainInfo(
      id: 'aether-only',
      name: 'Aether only',
      hopLabels: ['Aether'],
      uris: ['aether://masque?scan=turbo'],
    ),
  ];

  @override
  Future<List<ChainInfo>> listChains() async => List.unmodifiable(_chains);

  @override
  Future<ChainInfo?> saveChain(ChainInfo chain) async {
    final saved = chain.id.isEmpty
        ? chain.copyWith(id: 'chain-${_chains.length + 1}')
        : chain;
    final idx = _chains.indexWhere((c) => c.id == saved.id);
    if (idx >= 0) {
      _chains[idx] = saved;
    } else {
      _chains.add(saved);
    }
    return saved;
  }

  @override
  Future<bool> deleteChain(String id) async {
    final before = _chains.length;
    _chains.removeWhere((c) => c.id == id);
    return _chains.length != before;
  }

  @override
  Future<ConnectResult> connectChain(ChainInfo chain) async =>
      forceStubConnected
      ? const ConnectResult(ok: true)
      : const ConnectResult(
          ok: false,
          error: 'Chains need the Rust core (build libvpn_core.so)',
        );

  @override
  Future<bool> deleteProfile(String id) async {
    final before = _mutableProfiles.length;
    _mutableProfiles.removeWhere((p) => p.id == id);
    return _mutableProfiles.length != before;
  }

  @override
  Future<int?> pingProfile(String id) async => 42;

  @override
  Future<Map<String, int?>> pingProfiles(List<String> ids) async => {
    for (final id in ids) id: 42,
  };

  @override
  Future<Map<String, dynamic>> syncSubscription({
    required String source,
    required List<String> texts,
    bool full = true,
  }) async {
    final res = await importUris(text: texts.join('\n'));
    final added = (res['added'] as num?)?.toInt() ?? 0;
    return {
      'ok': res['ok'] == true,
      'added': added,
      'updated': 0,
      'removed': 0,
      'total': added,
      'skipped': res['skipped'] ?? 0,
      'states': <String, dynamic>{},
    };
  }

  @override
  Future<Map<String, dynamic>> subscriptionStates() async =>
      const <String, dynamic>{};

  @override
  Future<ProfileInfo?> upsertProfile(
    String? id,
    String protocol,
    Map<String, String> fields,
  ) async {
    final name = fields['name']?.isNotEmpty == true
        ? fields['name']!
        : protocol;
    final host = fields['host'] ?? '';
    final engine = switch (protocol) {
      'aether' => 'aether',
      'psiphon' => 'psiphon',
      _ => 'sing_box',
    };
    final uri =
        '${fields['uuid'] ?? fields['password'] ?? 'x'}@$host#${Uri.encodeComponent(name)}';
    final profile = ProfileInfo(
      id: id ?? '$protocol-$host',
      name: name,
      engine: engine,
      server: host,
      uri: '$protocol://$uri',
    );
    if (id != null) {
      final i = _mutableProfiles.indexWhere((p) => p.id == id);
      if (i >= 0) {
        _mutableProfiles[i] = profile;
        return profile;
      }
    }
    _mutableProfiles.add(profile);
    return profile;
  }

  @override
  Future<ConnectResult> connect(ProfileInfo profile) async => forceStubConnected
      ? const ConnectResult(ok: true)
      : const ConnectResult(
          ok: false,
          error: 'Engine not wired in yet (Phase 0 stub)',
        );

  AppSettings _settings = const AppSettings();

  @override
  Future<AppSettings> getSettings() async => _settings;

  @override
  Future<bool> setSettings(AppSettings settings) async {
    _settings = settings;
    return true;
  }

  @override
  Future<StatsInfo> getStats() async => forceStubConnected
      ? const StatsInfo(upBytes: 3145728, downBytes: 14680064, uptimeSecs: 834)
      : const StatsInfo();

  final List<AetherProfileInfo> _aether = [
    const AetherProfileInfo(
      id: 'masque-h3',
      name: 'MASQUE · HTTP/3',
      data: {'protocol': 'masque', 'transport': 'h3', 'scan': 'balanced'},
    ),
    const AetherProfileInfo(
      id: 'masque-h2',
      name: 'MASQUE · HTTP/2',
      data: {'protocol': 'masque', 'transport': 'h2', 'scan': 'balanced'},
    ),
  ];

  @override
  Future<List<AetherProfileInfo>> listAetherProfiles() async =>
      List.unmodifiable(_aether);

  @override
  Future<AetherProfileInfo?> parseAetherUri(String uri) async => null;

  @override
  Future<AetherProfileInfo?> saveAetherProfile(AetherProfileInfo p) async {
    final saved = p.id.isEmpty
        ? p.copyWith(id: 'aether-${_aether.length + 1}')
        : p;
    final i = _aether.indexWhere((x) => x.id == saved.id);
    if (i >= 0) {
      _aether[i] = saved;
    } else {
      _aether.add(saved);
    }
    return saved;
  }

  @override
  Future<bool> deleteAetherProfile(String id) async {
    final before = _aether.length;
    _aether.removeWhere((p) => p.id == id);
    return _aether.length != before;
  }

  @override
  Future<ConnectResult> connectAether(String id) async => const ConnectResult(
    ok: false,
    error: 'Aether profiles need the Rust core (Linux)',
  );

  @override
  Future<AetherSniReport> scanAetherSni({
    String snis = '',
    String? edge,
    int timeoutMs = 1400,
  }) async => const AetherSniReport(
    edge: '162.159.198.54:443',
    bestSni: 'chatgpt.com',
    needsFragment: false,
    recommendedSnis: ['chatgpt.com', 'cdnjs.cloudflare.com'],
    results: [
      AetherSniProbe(
        sni: 'chatgpt.com',
        edge: '162.159.198.54:443',
        directOk: true,
        directMs: 112,
        directStatus: 'server_hello',
        fragmentOk: true,
        fragmentMs: 112,
        fragmentStatus: 'not_needed',
        needsFragment: false,
        recommended: true,
      ),
    ],
  );

  @override
  Future<AetherEndpointReport> scanAetherEndpoints({
    String mode = 'all',
    String customIps = '',
    String sni = '',
    int maxProbes = 48,
    int timeoutMs = 1200,
  }) async => AetherEndpointReport(
    mode: mode,
    testedCount: 24,
    workingCount: 2,
    recommendedH2: '162.159.198.54:443',
    recommendedUdp: '162.159.198.2:1701',
    recommendedSni: sni.isEmpty ? 'chatgpt.com' : sni,
    fragmentRecommended: false,
    results: const [
      AetherEndpointProbe(
        endpoint: '162.159.198.54:443',
        transport: 'h2',
        latencyMs: 95,
        ok: true,
        fragmentNeeded: false,
        sniUsed: 'chatgpt.com',
        detail: 'server_hello',
      ),
      AetherEndpointProbe(
        endpoint: '162.159.198.2:1701',
        transport: 'udp',
        latencyMs: 84,
        ok: true,
        fragmentNeeded: false,
        sniUsed: '',
        detail: 'quic_reply',
      ),
    ],
  );

  final List<LanternProfileInfo> _lanternProfiles = [
    const LanternProfileInfo(
      id: 'lantern-auto',
      name: 'Lantern · Smart (Auto)',
      data: {'tag': '', 'environment': 'prod', 'log_level': 'info'},
    ),
  ];
  Map<String, dynamic> _lanternSettings = {
    'ad_block': false,
    'smart_routing': false,
    'proxyless': true,
    'split_tunnel': false,
    'split_tunnel_policy': 'exclude',
    'peer_share_enabled': false,
    'features': {'proxyless': false, 'direct_exit': false},
    'account': {
      'user_level': 'free',
      'user_id': 0,
      'email': '',
      'country_code': 'IR',
      'referral': 'STUB',
      'device_id': 'stub-device',
    },
  };
  bool _lanternConnected = false;

  @override
  Future<List<LanternProfileInfo>> listLanternProfiles() async =>
      List.unmodifiable(_lanternProfiles);

  @override
  Future<LanternProfileInfo?> saveLanternProfile(
    LanternProfileInfo profile,
  ) async {
    final saved = profile.id.isEmpty
        ? profile.copyWith(id: 'lantern-${_lanternProfiles.length + 1}')
        : profile;
    final i = _lanternProfiles.indexWhere((x) => x.id == saved.id);
    if (i >= 0) {
      _lanternProfiles[i] = saved;
    } else {
      _lanternProfiles.add(saved);
    }
    return saved;
  }

  @override
  Future<bool> deleteLanternProfile(String id) async {
    final before = _lanternProfiles.length;
    _lanternProfiles.removeWhere((p) => p.id == id);
    return _lanternProfiles.length != before;
  }

  @override
  Future<ConnectResult> connectLantern(String id) async => const ConnectResult(
    ok: false,
    error: 'Lantern needs the Rust core (Linux)',
  );

  @override
  Future<ConnectResult> connectLanternTag(
    String tag, {
    String environment = 'prod',
    String logLevel = 'info',
  }) async => const ConnectResult(
    ok: false,
    error: 'Lantern needs the Rust core (Linux)',
  );

  @override
  Future<Map<String, dynamic>> lanternInfo() async => {
    'ok': true,
    'status': _lanternConnected ? 'connected' : 'disconnected',
    'selected': null,
    'active_profile': null,
    'uptime_secs': 0,
  };

  @override
  Future<List<Map<String, dynamic>>> lanternServers() async => [
    {
      'tag': 'stub-stockholm',
      'type': 'hysteria2x',
      'is_lantern': true,
      'city': 'Stockholm',
      'country': 'Sweden',
      'country_code': 'SE',
      'latency_ms': 908,
      'failures': 0,
    },
    {
      'tag': 'stub-frankfurt',
      'type': 'samizdat',
      'is_lantern': true,
      'city': 'Frankfurt',
      'country': 'Germany',
      'country_code': 'DE',
      'latency_ms': 542,
      'failures': 0,
    },
  ];

  @override
  Future<List<Map<String, dynamic>>> lanternTestServers() => lanternServers();

  @override
  Future<Map<String, dynamic>> lanternSettings() async =>
      Map<String, dynamic>.from(_lanternSettings);

  @override
  Future<Map<String, dynamic>> lanternPatchSettings(
    Map<String, dynamic> updates,
  ) async {
    for (final e in updates.entries) {
      _lanternSettings[e.key] = e.value;
    }
    return Map<String, dynamic>.from(_lanternSettings);
  }

  @override
  Future<void> lanternSelectServer(String tag) async {}

  @override
  Future<ConnectResult> lanternRestart() async => const ConnectResult(
    ok: false,
    error: 'Lantern needs the Rust core (Linux)',
  );

  @override
  Future<Map<String, dynamic>> lanternStats() async => {
    'ok': true,
    'up_rate': 0,
    'down_rate': 0,
    'active_connections': 0,
    'uptime_secs': 0,
    'month_up': 0,
    'month_down': 0,
    'life_up': 0,
    'life_down': 0,
  };

  @override
  Future<String> lanternLogs() async => 'stub: no lanternd log';

  final List<PsiphonProfileInfo> _psiphonProfiles = [
    const PsiphonProfileInfo(
      id: 'psiphon-auto',
      name: 'Psiphon · Auto',
      data: {'egress_region': '', 'socks_port': 1080, 'http_port': 0},
    ),
    const PsiphonProfileInfo(
      id: 'psiphon-de',
      name: 'Psiphon · Germany',
      data: {'egress_region': 'DE', 'socks_port': 1080, 'http_port': 0},
    ),
    const PsiphonProfileInfo(
      id: 'psiphon-us',
      name: 'Psiphon · United States',
      data: {'egress_region': 'US', 'socks_port': 1080, 'http_port': 0},
    ),
  ];

  @override
  Future<List<PsiphonProfileInfo>> listPsiphonProfiles() async =>
      List.unmodifiable(_psiphonProfiles);

  @override
  Future<PsiphonProfileInfo?> savePsiphonProfile(
    PsiphonProfileInfo profile,
  ) async {
    final saved = profile.id.isEmpty
        ? profile.copyWith(id: 'psiphon-${_psiphonProfiles.length + 1}')
        : profile;
    final i = _psiphonProfiles.indexWhere((x) => x.id == saved.id);
    if (i >= 0) {
      _psiphonProfiles[i] = saved;
    } else {
      _psiphonProfiles.add(saved);
    }
    return saved;
  }

  @override
  Future<bool> deletePsiphonProfile(String id) async {
    final before = _psiphonProfiles.length;
    _psiphonProfiles.removeWhere((p) => p.id == id);
    return _psiphonProfiles.length != before;
  }

  @override
  Future<ConnectResult> connectPsiphon(String id) async => const ConnectResult(
    ok: false,
    error: 'Psiphon needs the Rust core (Linux)',
  );

  @override
  Future<Map<String, dynamic>> psiphonInfo() async => {
    'ok': true,
    'status': 'disconnected',
    'region': '',
    'protocol': '',
    'regions': ['US', 'DE', 'NL', 'GB', 'FR', 'CH', 'SE'],
    'sent_bytes': 0,
    'received_bytes': 0,
    'active_profile': null,
    'uptime_secs': 0,
  };

  @override
  Future<String> psiphonLogs() async => 'stub: no psiphon log';

  @override
  Future<List<Map<String, dynamic>>> psiphonServers() async => [
    {
      'tag': 'stubDEtag0001',
      'diagnostic_id': 'stubDEta',
      'region': 'DE',
      'ip_address': '203.0.113.10',
      'capabilities': ['SSH', 'OSSH', 'QUIC'],
    },
    {
      'tag': 'stubUStag0002',
      'diagnostic_id': 'stubUSta',
      'region': 'US',
      'ip_address': '203.0.113.20',
      'capabilities': ['SSH', 'UNFRONTED-MEEK'],
    },
  ];

  @override
  Future<Map<String, dynamic>> psiphonTestServer(
    String tag, {
    int timeoutSecs = 15,
  }) async => {
    'tag': tag,
    'connected': true,
    'ms': 123,
    'protocol': 'SSH',
    'error': null,
  };

  @override
  Future<List<Map<String, dynamic>>> psiphonTestServers(
    List<String> tags, {
    int timeoutSecs = 10,
  }) async => [
    for (final t in tags)
      {
        'tag': t,
        'connected': true,
        'ms': 123,
        'protocol': 'SSH',
        'error': null,
      },
  ];

  final List<ProtonProfileInfo> _protonProfiles = [
    const ProtonProfileInfo(
      id: 'proton-auto',
      name: 'Proton VPN · Auto',
      data: {
        'account_id': '',
        'server_id': '',
        'socks_port': 18190,
        'upstream_proxy_url': '',
        'mtu': 1280,
      },
    ),
  ];

  @override
  Future<List<ProtonProfileInfo>> listProtonProfiles() async =>
      List.unmodifiable(_protonProfiles);

  @override
  Future<ProtonProfileInfo?> saveProtonProfile(
    ProtonProfileInfo profile,
  ) async {
    final saved = profile.id.isEmpty
        ? profile.copyWith(id: 'proton-${_protonProfiles.length + 1}')
        : profile;
    final i = _protonProfiles.indexWhere((x) => x.id == saved.id);
    if (i >= 0) {
      _protonProfiles[i] = saved;
    } else {
      _protonProfiles.add(saved);
    }
    return saved;
  }

  @override
  Future<bool> deleteProtonProfile(String id) async {
    final before = _protonProfiles.length;
    _protonProfiles.removeWhere((p) => p.id == id);
    return _protonProfiles.length != before;
  }

  @override
  Future<ConnectResult> connectProton(String id) async => const ConnectResult(
    ok: false,
    error: 'Proton VPN needs the Android sidecar or proton-core',
  );

  @override
  Future<Map<String, dynamic>> protonInfo() async => {
    'ok': true,
    'status': 'disconnected',
    'running': false,
    'port': 18190,
    'active_profile': null,
    'node_name': '',
    'country': '',
    'city': '',
    'strategy': null,
    'uptime_secs': 0,
    'error': null,
  };

  @override
  Future<String> protonLogs() async => 'stub: no proton log';

  @override
  Future<Map<String, dynamic>> protonAccountGuest({
    String name = '',
    String upstream = '',
  }) async => {'ok': false, 'error': 'proton_not_available_in_stub'};

  @override
  Future<Map<String, dynamic>> protonAccountLogin({
    required String username,
    required String password,
    String name = '',
    String upstream = '',
  }) async => {'ok': false, 'error': 'proton_not_available_in_stub'};

  @override
  Future<Map<String, dynamic>> protonAccountTotp(String code) async => {
    'ok': false,
    'error': 'proton_not_available_in_stub',
  };

  @override
  Future<Map<String, dynamic>> protonAccountCancel() async => {'ok': true};

  @override
  Future<List<ProtonAccountInfo>> protonAccountList() async => const [];

  @override
  Future<List<ProtonServerInfo>> protonAccountServers(
    String accountId, {
    String query = '',
  }) async => const [];

  @override
  Future<Map<String, dynamic>> protonAccountChoose(
    String accountId, {
    String? nodeId,
  }) async => {'ok': false, 'error': 'proton_not_available_in_stub'};

  @override
  Future<Map<String, dynamic>> protonAccountRefresh(
    String accountId, {
    String upstream = '',
  }) async => {'ok': false, 'error': 'proton_not_available_in_stub'};

  @override
  Future<Map<String, dynamic>> protonAccountLogout(
    String accountId, {
    bool forget = false,
  }) async => {'ok': false, 'error': 'proton_not_available_in_stub'};

  @override
  Future<void> protonAccountClose() async {}

  @override
  Future<List<InstalledAppInfo>> listInstalledApps() async => const [];

  @override
  Future<SmartRoutingConfig> loadSmartRouting() async =>
      const SmartRoutingConfig();

  @override
  Future<bool> saveSmartRouting(SmartRoutingConfig config) async => false;

  @override
  Future<ConnectResult> connectSmart(SmartRoutingConfig config) async =>
      forceStubConnected
      ? const ConnectResult(ok: true)
      : const ConnectResult(ok: false, error: 'smart_routing_android_only');

  @override
  Future<void> disconnect() async {}
}
