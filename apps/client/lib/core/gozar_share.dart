import 'dart:convert';
import 'dart:io' show zlib;

import 'vpn_core_service.dart';

/// Supported top-level Gozar share bundle kinds.
enum GozarShareKind {
  profile,
  aether,
  lantern,
  psiphon,
  proton,
  chain;

  String get wire => name;

  static GozarShareKind fromWire(String value) {
    for (final k in GozarShareKind.values) {
      if (k.name == value) return k;
    }
    throw FormatException('Unsupported Gozar share kind: $value');
  }
}

/// Lossless, compressed, versioned transfer bundle for any Gozar profile or
/// multi-hop chain (with all referenced engine profiles embedded inside `deps`).
///
/// Wire format:
/// `gozar://v1/<base64url-no-padding(zlib.encode(utf8.encode(json)))>`
class GozarShareBundle {
  const GozarShareBundle({
    this.version = currentVersion,
    required this.kind,
    required this.name,
    required this.data,
    this.deps = const {},
  });

  static const int currentVersion = 1;
  static const String prefix = 'gozar://v1/';
  /// Conservative QR capacity warning threshold (QR v40-L holds ~2953 bytes).
  static const int qrMaxChars = 2400;

  final int version;
  final GozarShareKind kind;
  final String name;
  final Map<String, dynamic> data;
  /// Embedded dependency profiles for chains, keyed by `"<engine>:<id>"`.
  final Map<String, Map<String, dynamic>> deps;

  static bool isGozarLink(String raw) =>
      raw.trim().toLowerCase().startsWith('gozar://');

  static Map<String, dynamic> _sanitizeProtonMap(Map<String, dynamic> map) {
    final copy = Map<String, dynamic>.from(map);
    // Do not leak or hard-bind the sender's local Proton account ID.
    copy['account_id'] = '';
    return copy;
  }

  static Map<String, dynamic> _deepCopyMap(Map<String, dynamic> map) =>
      Map<String, dynamic>.from(jsonDecode(jsonEncode(map)) as Map);

  factory GozarShareBundle.fromProfile(ProfileInfo p) => GozarShareBundle(
        kind: GozarShareKind.profile,
        name: p.name,
        data: {
          'id': p.id,
          'name': p.name,
          'engine': p.engine,
          'server': p.server,
          'uri': p.uri,
        },
      );

  factory GozarShareBundle.fromAether(AetherProfileInfo p) => GozarShareBundle(
        kind: GozarShareKind.aether,
        name: p.name,
        data: _deepCopyMap(p.toJson()),
      );

  factory GozarShareBundle.fromLantern(LanternProfileInfo p) => GozarShareBundle(
        kind: GozarShareKind.lantern,
        name: p.name,
        data: _deepCopyMap(p.toJson()),
      );

  factory GozarShareBundle.fromPsiphon(PsiphonProfileInfo p) => GozarShareBundle(
        kind: GozarShareKind.psiphon,
        name: p.name,
        data: _deepCopyMap(p.toJson()),
      );

  factory GozarShareBundle.fromProton(ProtonProfileInfo p) => GozarShareBundle(
        kind: GozarShareKind.proton,
        name: p.name,
        data: _sanitizeProtonMap(_deepCopyMap(p.toJson())),
      );

  /// Export a chain along with the full JSON of every referenced non-URI hop
  /// profile so the receiving phone has zero missing dependencies.
  factory GozarShareBundle.fromChain(
    ChainInfo chain, {
    List<AetherProfileInfo> aetherProfiles = const [],
    List<LanternProfileInfo> lanternProfiles = const [],
    List<PsiphonProfileInfo> psiphonProfiles = const [],
    List<ProtonProfileInfo> protonProfiles = const [],
  }) {
    final deps = <String, Map<String, dynamic>>{};
    for (final rawUri in chain.uris) {
      final parsed = parseHopRef(rawUri);
      if (parsed == null) continue;
      final engine = parsed.$1;
      final id = parsed.$2;
      switch (engine) {
        case 'aether':
          final match = aetherProfiles.where((p) => p.id == id).firstOrNull;
          if (match != null) {
            deps['aether:$id'] = _deepCopyMap(match.toJson());
          }
          break;
        case 'lantern':
          final match = lanternProfiles.where((p) => p.id == id).firstOrNull;
          if (match != null) {
            deps['lantern:$id'] = _deepCopyMap(match.toJson());
          }
          break;
        case 'psiphon':
          final match = psiphonProfiles.where((p) => p.id == id).firstOrNull;
          if (match != null) {
            deps['psiphon:$id'] = _deepCopyMap(match.toJson());
          }
          break;
        case 'proton':
          final match = protonProfiles.where((p) => p.id == id).firstOrNull;
          if (match != null) {
            deps['proton:$id'] = _sanitizeProtonMap(_deepCopyMap(match.toJson()));
          }
          break;
      }
    }
    return GozarShareBundle(
      kind: GozarShareKind.chain,
      name: chain.name,
      data: _deepCopyMap(chain.toJson()),
      deps: deps,
    );
  }

  /// Parse `aether://<id>`, `lantern://<id>`, `psiphon://<id>`, `proton://<id>`.
  static (String, String)? parseHopRef(String rawUri) {
    final trimmed = rawUri.trim();
    final idx = trimmed.indexOf('://');
    if (idx <= 0) return null;
    final scheme = trimmed.substring(0, idx).toLowerCase();
    if (scheme != 'aether' &&
        scheme != 'lantern' &&
        scheme != 'psiphon' &&
        scheme != 'proton') {
      return null;
    }
    final rest = trimmed.substring(idx + 3);
    final id = rest.split('#').first.split('?').first.trim();
    if (id.isEmpty) return null;
    return (scheme, id);
  }

  Map<String, dynamic> toJson() => {
        'v': version,
        'kind': kind.wire,
        'name': name,
        'data': data,
        if (deps.isNotEmpty) 'deps': deps,
      };

  factory GozarShareBundle.fromJson(Map<String, dynamic> json) {
    final v = (json['v'] as num?)?.toInt() ?? 0;
    if (v != currentVersion) {
      throw FormatException('Unsupported Gozar link version: $v');
    }
    final kindRaw = json['kind'] as String? ?? '';
    final kind = GozarShareKind.fromWire(kindRaw);
    final name = (json['name'] as String? ?? '').trim();
    final dataRaw = json['data'];
    if (dataRaw is! Map) {
      throw const FormatException('Missing bundle data payload');
    }
    final data = Map<String, dynamic>.from(dataRaw);
    final deps = <String, Map<String, dynamic>>{};
    final depsRaw = json['deps'];
    if (depsRaw is Map) {
      depsRaw.forEach((key, value) {
        if (key is String && value is Map) {
          deps[key] = Map<String, dynamic>.from(value);
        }
      });
    }
    return GozarShareBundle(
      version: v,
      kind: kind,
      name: name.isEmpty ? kind.wire : name,
      data: data,
      deps: deps,
    );
  }

  /// Encode this bundle as a compact URL-safe `gozar://v1/...` string.
  String encode() {
    final jsonBytes = utf8.encode(jsonEncode(toJson()));
    final compressed = zlib.encode(jsonBytes);
    final b64 = base64Url.encode(compressed).replaceAll('=', '');
    return '$prefix$b64';
  }

  /// Decode a `gozar://v1/...` string back into a [GozarShareBundle].
  static GozarShareBundle decode(String raw) {
    final trimmed = raw.trim();
    if (!trimmed.startsWith(prefix)) {
      throw const FormatException('Invalid Gozar link prefix (expected gozar://v1/)');
    }
    var payload = trimmed.substring(prefix.length).trim();
    if (payload.isEmpty) {
      throw const FormatException('Empty Gozar link payload');
    }
    final mod = payload.length % 4;
    if (mod != 0) {
      payload = payload.padRight(payload.length + (4 - mod), '=');
    }
    final List<int> compressed;
    try {
      compressed = base64Url.decode(payload);
    } catch (_) {
      throw const FormatException('Corrupted base64 payload in Gozar link');
    }
    final List<int> jsonBytes;
    try {
      jsonBytes = zlib.decode(compressed);
    } catch (_) {
      throw const FormatException('Corrupted compressed payload in Gozar link');
    }
    final Object? parsed;
    try {
      parsed = jsonDecode(utf8.decode(jsonBytes));
    } catch (_) {
      throw const FormatException('Invalid JSON inside Gozar link');
    }
    if (parsed is! Map) {
      throw const FormatException('Invalid bundle structure in Gozar link');
    }
    return GozarShareBundle.fromJson(Map<String, dynamic>.from(parsed));
  }
}
