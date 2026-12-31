import 'dart:convert';

/// An installed launchable Android app returned by the native bridge.
class InstalledAppInfo {
  const InstalledAppInfo({
    required this.packageName,
    required this.label,
    this.isSystem = false,
    this.iconB64,
  });

  final String packageName;
  final String label;
  final bool isSystem;

  /// 72px PNG icon, base64-encoded by the native bridge (null if missing).
  final String? iconB64;

  bool get isIranian => isIranianPackage(packageName);

  factory InstalledAppInfo.fromJson(Map<String, dynamic> j) => InstalledAppInfo(
        packageName: (j['package'] as String? ?? '').trim(),
        label: (j['label'] as String? ?? '').trim(),
        isSystem: j['system'] == true,
        iconB64: (j['icon'] is String && (j['icon'] as String).isNotEmpty)
            ? j['icon'] as String
            : null,
      );
}

/// Destination for a Smart Routing rule or default fallback.
/// Supported kinds: `direct`, `profile`, `aether`, `lantern`, `psiphon`,
/// `proton`, `chain`.
class SmartRouteTarget {
  const SmartRouteTarget({
    required this.kind,
    required this.id,
    required this.label,
  });

  final String kind;
  final String id;
  final String label;

  static const direct = SmartRouteTarget(
    kind: 'direct',
    id: 'direct',
    label: 'مستقیم (خارج از VPN)',
  );

  bool get isDirect => kind == 'direct';
  String get key => '$kind:$id';

  Map<String, dynamic> toJson() => {
        'kind': kind,
        'id': id,
        'label': label,
      };

  factory SmartRouteTarget.fromJson(Map<String, dynamic> j) {
    final kind = (j['kind'] as String? ?? 'direct').trim().toLowerCase();
    return SmartRouteTarget(
      kind: kind.isEmpty ? 'direct' : kind,
      id: (j['id'] as String? ?? 'direct').trim(),
      label: (j['label'] as String? ?? '').trim(),
    );
  }
}

/// One per-app routing group mapping a list of package names to a target.
class SmartRouteRule {
  const SmartRouteRule({
    required this.id,
    required this.name,
    required this.packages,
    required this.target,
    this.enabled = true,
  });

  final String id;
  final String name;
  final List<String> packages;
  final SmartRouteTarget target;
  final bool enabled;

  SmartRouteRule copyWith({
    String? id,
    String? name,
    List<String>? packages,
    SmartRouteTarget? target,
    bool? enabled,
  }) =>
      SmartRouteRule(
        id: id ?? this.id,
        name: name ?? this.name,
        packages: packages ?? this.packages,
        target: target ?? this.target,
        enabled: enabled ?? this.enabled,
      );

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'enabled': enabled,
        'packages': packages,
        'target': target.toJson(),
      };

  factory SmartRouteRule.fromJson(Map<String, dynamic> j) {
    final rawPkgs = j['packages'] as List<dynamic>? ?? const [];
    final rawTarget = j['target'];
    return SmartRouteRule(
      id: (j['id'] as String? ?? '').trim(),
      name: (j['name'] as String? ?? '').trim(),
      enabled: j['enabled'] != false,
      packages: rawPkgs
          .map((e) => e.toString().trim())
          .where((e) => e.isNotEmpty)
          .toSet()
          .toList(),
      target: rawTarget is Map
          ? SmartRouteTarget.fromJson(Map<String, dynamic>.from(rawTarget))
          : SmartRouteTarget.direct,
    );
  }
}

/// Persistent Smart App Routing configuration.
class SmartRoutingConfig {
  const SmartRoutingConfig({
    this.enabled = false,
    this.iranianBypass = true,
    this.defaultTarget = SmartRouteTarget.direct,
    this.rules = const [],
  });

  final bool enabled;
  final bool iranianBypass;
  final SmartRouteTarget defaultTarget;
  final List<SmartRouteRule> rules;

  SmartRoutingConfig copyWith({
    bool? enabled,
    bool? iranianBypass,
    SmartRouteTarget? defaultTarget,
    List<SmartRouteRule>? rules,
  }) =>
      SmartRoutingConfig(
        enabled: enabled ?? this.enabled,
        iranianBypass: iranianBypass ?? this.iranianBypass,
        defaultTarget: defaultTarget ?? this.defaultTarget,
        rules: rules ?? this.rules,
      );

  Map<String, dynamic> toJson() => {
        'enabled': enabled,
        'iranian_bypass': iranianBypass,
        'default_target': defaultTarget.toJson(),
        'rules': rules.map((r) => r.toJson()).toList(),
      };

  String encode() => jsonEncode(toJson());

  factory SmartRoutingConfig.decode(String raw) {
    final trimmed = raw.trim();
    if (trimmed.isEmpty) return const SmartRoutingConfig();
    try {
      final map = jsonDecode(trimmed);
      if (map is! Map) return const SmartRoutingConfig();
      return SmartRoutingConfig.fromJson(Map<String, dynamic>.from(map));
    } catch (_) {
      return const SmartRoutingConfig();
    }
  }

  factory SmartRoutingConfig.fromJson(Map<String, dynamic> j) {
    final rawRules = j['rules'] as List<dynamic>? ?? const [];
    final rawDefault = j['default_target'];
    return SmartRoutingConfig(
      enabled: j['enabled'] == true,
      iranianBypass: j['iranian_bypass'] != false,
      defaultTarget: rawDefault is Map
          ? SmartRouteTarget.fromJson(Map<String, dynamic>.from(rawDefault))
          : SmartRouteTarget.direct,
      rules: rawRules
          .whereType<Map>()
          .map((m) => SmartRouteRule.fromJson(Map<String, dynamic>.from(m)))
          .toList(),
    );
  }
}

/// Curated prefixes/package IDs for popular Iranian banking, payment,
/// transport, delivery, marketplace, messenger, operator, and gov apps so
/// they can be kept 100% outside the VPN TUN (`addDisallowedApplication`).
const List<String> kIranianAppExactPackages = [
  // Ride-hailing / maps / delivery
  'cab.snapp.passenger',
  'cab.snapp.driver',
  'com.snappfood.app',
  'com.snapp.market',
  'ir.snappbox.customer',
  'taxi.tap30.passenger',
  'taxi.tap30.driver',
  'ir.balad',
  'org.neshan.android',
  'com.alopeyk.user',
  'com.miare.rider',
  'com.alibaba.ir',
  'com.flytoday.app',
  'com.jabama.app',
  'com.otaghak.app',
  // Marketplaces & classifieds
  'com.digikala',
  'com.digikala.digipay',
  'com.digikala.jet',
  'ir.divar',
  'com.sheypoor.mobile',
  'ir.torob',
  'com.basalam.app',
  'com.technolife.app',
  'com.banimode.app',
  'com.okala.app',
  // Banks & neobanks
  'ir.bluebank.android',
  'com.saman.blu',
  'ir.nasim.melli',
  'com.tosan.bpm',
  'com.pmb.mobile',
  'com.sepah.mobilebank',
  'com.tejaratbank.mobilebank',
  'com.refahbank.mobile',
  'com.parsian.mobilebank',
  'com.bpi.mobilebank',
  'com.samanbank.mobile',
  'com.ayandeh.mobilebank',
  'com.keshavarzi.mobile',
  'com.shahr.mobilebank',
  'com.karafarin.mobilebank',
  'com.resalat.mobilebank',
  'com.mehriran.mobilebank',
  'com.sb24.mob',
  'ir.bsi.mobile',
  'com.enbank.mobile',
  'com.sinabank.mobile',
  'com.daybank.mobile',
  'ir.wepod.app',
  'ir.bankino.app',
  'ir.toobank.app',
  // Payments
  'com.asanpardakht.android',
  'ir.sep.shaparak',
  'com.sadadpsp.eva',
  'com.bpm.sekeh',
  'com.dotin.pod',
  'com.zarinpal.android',
  'com.top.android',
  'ir.ap.android',
  'com.tomanpay.app',
  'com.snapp.pay',
  'com.azkivam.app',
  // Media & messengers
  'ir.aparat.android',
  'com.aparat.filimo',
  'com.shatelland.namava',
  'ir.telewebion',
  'ir.nasim',
  'ir.eitaa.messenger',
  'app.rbmain.a',
  'mobi.mmdt.ott',
  'net.igap.android',
  'ir.shad.app',
  // Telecom & gov
  'ir.mci.ecareapp',
  'com.myirancell',
  'ir.rightel.my',
  'ir.shatel.mobile',
  'ir.gov.my',
  'ir.sana.app',
  'ir.tamin.my',
  'ir.naj.police',
];

const List<String> kIranianAppPrefixes = [
  'ir.bluebank',
  'cab.snapp',
  'taxi.tap30',
  'ir.eitaa',
  'ir.nasim',
  'ir.divar',
  'ir.torob',
  'ir.balad',
  'org.neshan',
  'ir.aparat',
  'ir.telewebion',
  'ir.mci.',
  'ir.rightel',
  'ir.gov.',
  'ir.shaparak',
  'ir.bank',
  'com.digikala',
  'com.asanpardakht',
  'com.sadadpsp',
  'com.tosan.',
  'com.saman',
  'com.parsian',
  'com.tejaratbank',
  'com.sepah',
  'com.ayandeh',
  'com.keshavarzi',
  'com.refahbank',
  'com.resalat',
  'com.mehriran',
  'com.shahr',
  'com.karafarin',
  'com.sb24.',
  'ir.bsi.',
  'ir.wepod',
  'ir.toobank',
  'ir.bankino',
];

bool isIranianPackage(String packageName) {
  final p = packageName.trim().toLowerCase();
  if (p.isEmpty) return false;
  if (p.endsWith('.ir') || p.startsWith('ir.')) return true;
  if (kIranianAppExactPackages.contains(p)) return true;
  for (final prefix in kIranianAppPrefixes) {
    if (p.startsWith(prefix)) return true;
  }
  return false;
}
