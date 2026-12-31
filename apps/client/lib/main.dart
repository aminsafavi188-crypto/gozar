import 'dart:async';
import 'dart:convert';
import 'dart:io' show HttpHeaders, HttpClient, Platform, Socket;
import 'dart:math' as math;
import 'dart:ui' show AppExitResponse, FontFeature;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:qr_flutter/qr_flutter.dart';

import 'core/gozar_share.dart';
import 'core/mtproto.dart';
import 'core/vpn_core_service.dart';
import 'core/subscriptions.dart';

part 'aether_page.dart';
part 'lantern_page.dart';
part 'psiphon_page.dart';
part 'proton_page.dart';
part 'smart_routing_page.dart';
part 'mtproto_page.dart';
part 'share_sheet.dart';

// ---------------------------------------------------------------------------
// MultiVPN — رابط کاربری فارسی/انگلیسی، راست‌چین/چپ‌چین، فونت آراد.
// سبک: پنل تیره‌ی شناور، گوشه‌های گرد بزرگ، بوردر ظریف، اکسنت رنگی.
// صفحات: خانه (داشبورد) · پروفایل‌ها (شامل مدیریت زنجیره‌ها) · ساخت زنجیره ·
// موتورها (نمای کلی + صفحه‌ی اختصاصی هر موتور) · تنظیمات
// ریسپانسیو: موبایل <600 · تبلت 600-1023 (ریل آیکونی) · دسکتاپ ≥1024 (سایدبار)
// ---------------------------------------------------------------------------

const _bg = Color(0xFF101014);
const _panel = Color(0xFF1C1C22);
const _panel2 = Color(0xFF26262E);
const _stroke = Color(0xFF34343F);
const _textDim = Color(0xFF9C9CA8);
const _stTeal = Color(0xFF2DD4BF);
const _starGold = Color(0xFFFBBF24);
const _green = Color(0xFF3DDC84);
const _red = Color(0xFFFF5C6C);
const _amber = Color(0xFFFFB020);
const _panelHi = Color(0xFF2B2B36);
const _bgDeep = Color(0xFF0B0B0F);
const _strokeSoft = Color(0x1FFFFFFF);

const Map<String, Color> _accents = {
  'purple': Color(0xFFC084FC),
  'blue': Color(0xFF60A5FA),
  'green': Color(0xFF4ADE80),
  'teal': Color(0xFF2DD4BF),
  'pink': Color(0xFFF472B6),
};

Color _accent = _accents['purple']!;

/// Subtle layered card depth: a soft drop shadow is always present, plus a
/// colored glow when the card is selected. Paired with the light top-start
/// gradient on each card, this reads as gentle 3D without looking heavy.
List<BoxShadow> _cardShadows({required bool selected, Color? glow}) => [
  BoxShadow(
    color: Colors.black.withValues(alpha: selected ? 0.30 : 0.20),
    blurRadius: selected ? 20 : 14,
    offset: Offset(0, selected ? 8 : 6),
    spreadRadius: -4,
  ),
  if (selected && glow != null)
    BoxShadow(
      color: glow.withValues(alpha: 0.12),
      blurRadius: 22,
      offset: const Offset(0, 8),
    ),
];
bool _uiFa = true;
String tr(String fa, String en) => _uiFa ? fa : en;

final ValueNotifier<AppSettings> settingsNotifier = ValueNotifier<AppSettings>(
  const AppSettings(),
);

String _faStatus(String state) => _uiFa
    ? switch (state) {
        'connected' => 'متصل',
        'starting' => 'در حال اتصال',
        'failed' => 'خطا',
        _ => 'قطع',
      }
    : switch (state) {
        'connected' => 'Connected',
        'starting' => 'Starting',
        'failed' => 'Failed',
        _ => 'Stopped',
      };

String _engineLabel(String kind) => switch (kind) {
  'sing_box' => 'sing-box',
  'xray' => 'Xray-core',
  'psiphon' => 'Psiphon',
  'aether' => 'Aether',
  'lantern' => 'Lantern',
  'proton' => 'Proton VPN',
  _ => kind,
};

String _fmtBytes(int b) {
  if (b < 1024) return '$b B';
  if (b < 1024 * 1024) return '${(b / 1024).toStringAsFixed(1)} KB';
  if (b < 1024 * 1024 * 1024) {
    return '${(b / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(b / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

String _protocolShort(String uri) {
  final scheme = uri.split('://').first.toUpperCase();
  return scheme.isEmpty ? '' : scheme;
}

String _fmtDuration(int secs) {
  final h = secs ~/ 3600;
  final m = (secs % 3600) ~/ 60;
  final s = secs % 60;
  String two(int n) => n.toString().padLeft(2, '0');
  return h > 0 ? '${two(h)}:${two(m)}:${two(s)}' : '${two(m)}:${two(s)}';
}

String _kindForUri(String uri) {
  final scheme = uri.split('://').first.toLowerCase();
  return switch (scheme) {
    'vless' ||
    'vmess' ||
    'trojan' ||
    'ss' ||
    'hysteria2' ||
    'hy2' ||
    'tuic' ||
    'wireguard' ||
    'wg' => 'sing_box',
    'xray' => 'xray',
    'psiphon' => 'psiphon',
    'aether' => 'aether',
    'lantern' => 'lantern',
    'proton' => 'proton',
    _ => scheme,
  };
}

const Map<String, ({String fa, String en})> _engineDesc = {
  'sing_box': (
    fa: 'موتور اصلی زنجیره برای VLESS، VMess، Trojan، Shadowsocks، Hysteria2 و WireGuard.',
    en: 'Main chain engine for VLESS, VMess, Trojan, Shadowsocks, Hysteria2 & WireGuard.',
  ),
  'xray': (
    fa: 'موتور دوم برای پروتکل‌های خاص Xray مثل XHTTP، VLESS Encryption، finalmask و dialMode.',
    en: 'Second engine for Xray-specific protocols like XHTTP, VLESS Encryption, finalmask & dialMode.',
  ),
  'psiphon': (
    fa: 'شبکه Psiphon با انتخاب خودکار سرور یا خروجی کشور دلخواه، آماده در زنجیره.',
    en: 'Psiphon network with auto servers or chosen egress country, chain-ready.',
  ),
  'aether': (
    fa: 'پروفایل‌های WARP هوشمند روی MASQUE (HTTP/3 و HTTP/2) و WireGuard.',
    en: 'Smart WARP profiles over MASQUE (HTTP/3 & HTTP/2) and WireGuard.',
  ),
  'lantern': (
    fa: 'تونل کامل با انتخاب سرور هوشمند، مسیریابی، مسدودسازی تبلیغات و آمار مصرف.',
    en: 'Full tunnel with smart server selection, routing, ad blocking and usage stats.',
  ),
  'proton': (
    fa: 'خروجی WireGuard با حساب مهمان یا Proton، همراه حامل TCP برای شبکه‌های محدود.',
    en: 'WireGuard exit with guest or Proton account, plus TCP underlay for restricted networks.',
  ),
};

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  // Cap the decoded-image cache: full-screen animated layers plus QR/logo
  // images otherwise grow GPU memory unchecked on low-RAM devices.
  PaintingBinding.instance.imageCache.maximumSize = 200;
  PaintingBinding.instance.imageCache.maximumSizeBytes = 32 << 20;
  SystemChrome.setSystemUIOverlayStyle(
    const SystemUiOverlayStyle(
      statusBarColor: Colors.transparent,
      statusBarIconBrightness: Brightness.light,
      statusBarBrightness: Brightness.dark,
      systemNavigationBarColor: Colors.transparent,
      systemNavigationBarDividerColor: Colors.transparent,
      systemNavigationBarContrastEnforced: false,
      systemNavigationBarIconBrightness: Brightness.light,
    ),
  );
  runApp(const MultiVpnApp());
}

class MultiVpnApp extends StatefulWidget {
  const MultiVpnApp({super.key});

  @override
  State<MultiVpnApp> createState() => _MultiVpnAppState();
}

class _MultiVpnAppState extends State<MultiVpnApp> {
  late final VpnCoreService _bootstrap = VpnCoreService.create();

  @override
  void initState() {
    super.initState();
    _bootstrap
        .getSettings()
        .then((s) {
          settingsNotifier.value = s;
          _accent = _accents[s.accent] ?? _accents['purple']!;
          _uiFa = s.language != 'en';
        })
        .whenComplete(_bootstrap.dispose);
  }

  @override
  void dispose() {
    _bootstrap.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<AppSettings>(
      valueListenable: settingsNotifier,
      builder: (context, settings, _) {
        _accent = _accents[settings.accent] ?? _accents['purple']!;
        _uiFa = settings.language != 'en';
        final scheme = ColorScheme.fromSeed(
          seedColor: _accent,
          brightness: Brightness.dark,
          surface: _panel,
        );
        return MaterialApp(
          title: 'Gozar',
          debugShowCheckedModeBanner: false,
          locale: Locale(settings.language),
          supportedLocales: const [Locale('fa'), Locale('en')],
          localizationsDelegates: const [
            GlobalMaterialLocalizations.delegate,
            GlobalWidgetsLocalizations.delegate,
            GlobalCupertinoLocalizations.delegate,
          ],
          builder: (context, child) => Directionality(
            textDirection: settings.language == 'fa'
                ? TextDirection.rtl
                : TextDirection.ltr,
            child: child!,
          ),
          theme: ThemeData(
            colorScheme: scheme.copyWith(
              surface: _panel,
              surfaceContainerHighest: _panel2,
              outline: _stroke,
              primary: _accent,
            ),
            scaffoldBackgroundColor: _bg,
            useMaterial3: true,
            fontFamily: 'Peyda',
            splashFactory: InkRipple.splashFactory,
            hoverColor: Colors.white.withValues(alpha: 0.04),
            focusColor: _accent.withValues(alpha: 0.12),
            textSelectionTheme: TextSelectionThemeData(
              cursorColor: _accent,
              selectionColor: _accent.withValues(alpha: 0.28),
              selectionHandleColor: _accent,
            ),
            cardTheme: CardThemeData(
              color: _panel,
              elevation: 0,
              margin: EdgeInsets.zero,
              surfaceTintColor: Colors.transparent,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(22),
                side: const BorderSide(color: _stroke),
              ),
            ),
            inputDecorationTheme: InputDecorationTheme(
              filled: true,
              fillColor: _panel2.withValues(alpha: 0.72),
              hintStyle: const TextStyle(
                color: _textDim,
                fontSize: 12,
                fontFamily: 'Peyda',
              ),
              labelStyle: const TextStyle(color: _textDim, fontFamily: 'Peyda'),
              prefixIconColor: _textDim,
              suffixIconColor: _textDim,
              border: OutlineInputBorder(
                borderRadius: BorderRadius.circular(18),
                borderSide: const BorderSide(color: _stroke),
              ),
              enabledBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(18),
                borderSide: const BorderSide(color: _stroke),
              ),
              focusedBorder: OutlineInputBorder(
                borderRadius: BorderRadius.circular(18),
                borderSide: BorderSide(color: _accent, width: 1.4),
              ),
              contentPadding: const EdgeInsets.symmetric(
                horizontal: 18,
                vertical: 15,
              ),
            ),
            chipTheme: ChipThemeData(
              shape: const RoundedRectangleBorder(
                borderRadius: BorderRadius.all(Radius.circular(999)),
              ),
              side: const BorderSide(color: _stroke),
              backgroundColor: _panel2.withValues(alpha: 0.6),
              labelStyle: const TextStyle(
                fontSize: 11.5,
                color: Colors.white,
                fontFamily: 'Peyda',
              ),
              secondaryLabelStyle: const TextStyle(
                fontSize: 11.5,
                color: _textDim,
                fontFamily: 'Peyda',
              ),
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
            ),
            filledButtonTheme: FilledButtonThemeData(
              style: FilledButton.styleFrom(
                backgroundColor: _accent,
                foregroundColor: const Color(0xFF16101F),
                textStyle: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w700,
                  fontFamily: 'Peyda',
                ),
                minimumSize: const Size(0, 42),
                padding: const EdgeInsets.symmetric(
                  horizontal: 20,
                  vertical: 12,
                ),
                shape: const StadiumBorder(),
              ),
            ),
            outlinedButtonTheme: OutlinedButtonThemeData(
              style: OutlinedButton.styleFrom(
                foregroundColor: Colors.white,
                side: const BorderSide(color: _stroke),
                textStyle: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  fontFamily: 'Peyda',
                ),
                minimumSize: const Size(0, 42),
                padding: const EdgeInsets.symmetric(
                  horizontal: 18,
                  vertical: 12,
                ),
                shape: const StadiumBorder(),
              ),
            ),
            textButtonTheme: TextButtonThemeData(
              style: TextButton.styleFrom(
                foregroundColor: _accent,
                textStyle: const TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  fontFamily: 'Peyda',
                ),
                shape: const StadiumBorder(),
              ),
            ),
            snackBarTheme: SnackBarThemeData(
              behavior: SnackBarBehavior.floating,
              backgroundColor: _panelHi,
              elevation: 0,
              insetPadding: const EdgeInsets.all(18),
              contentTextStyle: const TextStyle(
                color: Colors.white,
                fontSize: 12,
                fontFamily: 'Peyda',
              ),
              actionTextColor: _accent,
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(16),
                side: const BorderSide(color: _stroke),
              ),
            ),
            dialogTheme: DialogThemeData(
              backgroundColor: _panel,
              surfaceTintColor: Colors.transparent,
              elevation: 24,
              shadowColor: Colors.black.withValues(alpha: 0.6),
              insetPadding: const EdgeInsets.all(24),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(26),
                side: const BorderSide(color: _stroke),
              ),
              titleTextStyle: const TextStyle(
                fontSize: 18,
                fontWeight: FontWeight.w700,
                fontFamily: 'Arad',
              ),
              contentTextStyle: const TextStyle(
                fontSize: 12,
                color: _textDim,
                height: 1.5,
                fontFamily: 'Peyda',
              ),
            ),
            dividerTheme: DividerThemeData(
              color: _stroke.withValues(alpha: 0.65),
              thickness: 1,
              space: 1,
            ),
            progressIndicatorTheme: ProgressIndicatorThemeData(
              color: _accent,
              circularTrackColor: _panel2,
              linearTrackColor: _panel2,
            ),
            switchTheme: SwitchThemeData(
              thumbColor: WidgetStateProperty.resolveWith(
                (s) => s.contains(WidgetState.selected) ? _accent : _textDim,
              ),
              trackColor: WidgetStateProperty.resolveWith(
                (s) => s.contains(WidgetState.selected)
                    ? _accent.withValues(alpha: 0.32)
                    : _panel2,
              ),
              trackOutlineColor: const WidgetStatePropertyAll(
                Color(0x00000000),
              ),
            ),
            segmentedButtonTheme: SegmentedButtonThemeData(
              style: ButtonStyle(
                backgroundColor: WidgetStateProperty.resolveWith(
                  (s) => s.contains(WidgetState.selected)
                      ? _accent.withValues(alpha: 0.18)
                      : Colors.transparent,
                ),
                foregroundColor: WidgetStateProperty.resolveWith(
                  (s) => s.contains(WidgetState.selected) ? _accent : _textDim,
                ),
                side: const WidgetStatePropertyAll(BorderSide(color: _stroke)),
                textStyle: const WidgetStatePropertyAll(
                  TextStyle(
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                    fontFamily: 'Peyda',
                  ),
                ),
                shape: WidgetStatePropertyAll(
                  RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
              ),
            ),
            tooltipTheme: TooltipThemeData(
              waitDuration: const Duration(milliseconds: 500),
              decoration: BoxDecoration(
                color: _panelHi,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: _stroke),
              ),
              textStyle: const TextStyle(
                color: Colors.white,
                fontSize: 11.5,
                fontFamily: 'Peyda',
              ),
            ),
            scrollbarTheme: ScrollbarThemeData(
              thumbColor: const WidgetStatePropertyAll(_stroke),
              trackColor: const WidgetStatePropertyAll(Color(0x00000000)),
              radius: const Radius.circular(999),
              thickness: const WidgetStatePropertyAll(6),
            ),
          ),
          home: const HomePage(),
        );
      },
    );
  }
}

enum _Page {
  home,
  profiles,
  builder,
  engines,
  settings,
  smartRouting,
  mtproto,
  engineDetail,
}

enum _ChainHopSource { aether, lantern, psiphon, proton, singbox, manual }

/// One hop being composed in the chain builder: either a saved Aether
/// profile, a saved Lantern profile, a saved Psiphon profile, a saved
/// sing-box config, or a raw URI.
class _ChainHopDraft {
  _ChainHopDraft({this.source = _ChainHopSource.aether});

  _ChainHopSource source;
  String aetherId = '';
  String lanternId = '';
  String psiphonId = '';
  String protonId = '';
  String profileId = '';
  final TextEditingController manual = TextEditingController();

  void dispose() => manual.dispose();
}

/// Unified representation of any saved profile across all engines
/// (sing-box, Aether, Lantern, Psiphon) for the Profiles tab.
class _UnifiedProfile {
  const _UnifiedProfile({
    required this.engine,
    required this.id,
    required this.name,
    required this.subtitle,
    required this.protocol,
    required this.target,
    this.latencyMs,
    this.singBox,
    this.aether,
    this.lantern,
    this.psiphon,
    this.proton,
  });

  final String engine;
  final String id;
  final String name;
  final String subtitle;
  final String protocol;
  final ProfileInfo target;
  final int? latencyMs;
  final ProfileInfo? singBox;
  final AetherProfileInfo? aether;
  final LanternProfileInfo? lantern;
  final PsiphonProfileInfo? psiphon;
  final ProtonProfileInfo? proton;

  String get key => '$engine:$id';
}

class HomePage extends StatefulWidget {
  const HomePage({super.key});

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  late final VpnCoreService _core = VpnCoreService.create();
  final _uriController = TextEditingController();
  Timer? _pollTimer;
  AppLifecycleListener? _lifecycleListener;

  _Page _page = _Page.home;
  // Directional page-transition bookkeeping: index order for slide direction.
  static const List<_Page> _pageOrder = <_Page>[
    _Page.home,
    _Page.profiles,
    _Page.builder,
    _Page.engines,
    _Page.settings,
    _Page.smartRouting,
    _Page.mtproto,
    _Page.engineDetail,
  ];
  _Page _lastBuiltPage = _Page.home;
  int _lastNavIndex = 0;
  double _pageNavDir = 1;
  String? _engineKind; // for engineDetail page
  bool _loading = true;
  String? _loadError;
  bool _busy = false;
  int _connectSeq = 0;
  bool _disconnecting = false;
  String? _coreVersion;
  List<EngineInfo> _engines = const [];
  List<ProfileInfo> _profiles = const [];
  List<ChainInfo> _chains = const [];
  ProfileInfo? _selected;
  ChainInfo? _selectedChain;
  bool _powerUsesChain = false;
  String _status = 'disconnected';
  String? _statusDetail;
  String? _activeLabel;
  StatsInfo _stats = const StatsInfo();
  String? _publicIp;
  String? _ipCountry;
  bool _ipLoading = false;
  bool _testingSites = false;
  List<_SiteCheck> _siteChecks = _initialSiteChecks();

  static List<_SiteCheck> _initialSiteChecks() => const [
    _SiteCheck(
      id: 'google',
      labelFa: 'گوگل',
      labelEn: 'Google',
      url: 'https://www.google.com/generate_204',
      icon: Icons.public_rounded,
    ),
    _SiteCheck(
      id: 'telegram',
      labelFa: 'تلگرام',
      labelEn: 'Telegram',
      url: 'https://t.me',
      icon: Icons.send_rounded,
    ),
    _SiteCheck(
      id: 'gemini',
      labelFa: 'جمنای',
      labelEn: 'Gemini',
      url: 'https://gemini.google.com',
      icon: Icons.auto_awesome_rounded,
    ),
  ];

  // Profiles filter & search state
  final _profilesSearchCtrl = TextEditingController();
  // Starred connection targets for the home picker ('p:<id>' / 'c:<id>').
  final List<String> _favoriteOrder = <String>[];
  // Last target that actually connected ('p:<targetId>' / 'c:<chainId>'),
  // restored on the home page after restart even when it is not starred.
  String? _lastConnectedKey;
  String _profilesQuery = '';
  String _profilesEngineFilter = 'all';
  String _profilesSourceFilter = '';
  bool _subscriptionsExpanded = false;
  final Set<String> _collapsedProfileGroups = <String>{};

  // Built-in subscription state (Patterniha / Mahsa)
  Map<String, dynamic> _subscriptionStates = const {};
  final Set<String> _subscriptionBusy = {};
  final Set<String> _subscriptionPinging = {};
  Timer? _subscriptionTimer;
  static const int _subscriptionRefreshIntervalSecs = 6 * 3600;

  // Chain builder state
  final _builderNameCtrl = TextEditingController();
  final List<_ChainHopDraft> _builderHops = [];
  List<AetherProfileInfo> _aetherProfiles = const [];
  List<LanternProfileInfo> _lanternProfiles = const [];
  List<PsiphonProfileInfo> _psiphonProfiles = const [];
  List<ProtonProfileInfo> _protonProfiles = const [];
  bool _builderSeeded = false;
  int _builderEpoch = 0;
  String? _builderEditingChainId;
  bool _smartMode = false;
  SmartRoutingConfig _smartConfig = const SmartRoutingConfig();

  bool get _connected => _status == 'connected';

  /// Standalone Lantern uses its own service/TUN without the local mixed proxy,
  /// so proxy/tunnel-only tools (e.g. Telegram MTProto) are only offered for
  /// MultiVpnService connections.
  bool get _tunnelProxyAvailable =>
      _connected &&
      !_engines.any((e) => e.kind == 'lantern' && e.statusState == 'connected');

  EdgeInsets get _pagePad {
    final w = MediaQuery.sizeOf(context).width;
    final h = w < 600 ? 16.0 : 24.0;
    return EdgeInsets.fromLTRB(h, 8, h, 32);
  }

  @override
  void initState() {
    super.initState();
    _lifecycleListener = AppLifecycleListener(
      onExitRequested: _onExitRequested,
      // Stats polling exists only for the visible UI. Pause it while the app
      // is backgrounded/screen-off (the VPN service keeps tunneling), and
      // resume on return. This avoids waking the Dart isolate every 2s for
      // rebuilds nobody can see.
      onResume: () {
        if (_connected || _status == 'connecting') _startPolling();
      },
      onPause: () => _pollTimer?.cancel(),
    );
    _load();
    _loadSmartMode();
    _subscriptionTimer = Timer.periodic(
      const Duration(minutes: 30),
      (_) => _autoUpdateSubscriptions(),
    );
  }

  Future<void> _loadSmartMode() async {
    try {
      final cfg = await _core.loadSmartRouting();
      if (!mounted) return;
      setState(() {
        _smartConfig = cfg;
        _smartMode = cfg.enabled;
      });
    } catch (_) {}
  }

  Future<AppExitResponse> _onExitRequested() async {
    _pollTimer?.cancel();
    if (_connected || _busy) {
      try {
        await _core.disconnect().timeout(const Duration(seconds: 3));
      } catch (_) {}
    }
    return AppExitResponse.exit;
  }

  @override
  void dispose() {
    _lifecycleListener?.dispose();
    _pollTimer?.cancel();
    _subscriptionTimer?.cancel();
    _core.dispose();
    _uriController.dispose();
    _profilesSearchCtrl.dispose();
    _builderNameCtrl.dispose();
    for (final h in _builderHops) {
      h.dispose();
    }
    super.dispose();
  }

  String _profileFavKey(ProfileInfo p) => 'p:${p.id}';
  String _chainFavId(ChainInfo c) => c.id.isNotEmpty ? c.id : c.name;
  String _chainFavKey(ChainInfo c) => 'c:${_chainFavId(c)}';
  bool _isProfileFavorite(ProfileInfo p) => _favoriteOrder.contains(_profileFavKey(p));
  bool _isChainFavorite(ChainInfo c) => _favoriteOrder.contains(_chainFavKey(c));

  void _toggleFavoriteKey(String key) {
    setState(() {
      if (!_favoriteOrder.remove(key)) _favoriteOrder.add(key);
    });
    unawaited(_saveAppPrefs());
  }

  void _rememberLastConnected(String key) {
    if (_lastConnectedKey == key) return;
    _lastConnectedKey = key;
    unawaited(_saveAppPrefs());
  }

  /// Resolve a 'p:<targetId>' / 'c:<chainId>' key against the currently
  /// loaded profiles/chains and select it. Returns true when applied.
  bool _applyTargetKey(String key) {
    if (key.startsWith('p:')) {
      final id = key.substring(2);
      for (final u in _unifiedProfiles()) {
        if (u.target.id == id) {
          _selected = u.target;
          _powerUsesChain = false;
          return true;
        }
      }
    } else if (key.startsWith('c:')) {
      final id = key.substring(2);
      for (final c in _chains) {
        if (_chainFavId(c) == id) {
          _selectedChain = c;
          _powerUsesChain = true;
          return true;
        }
      }
    }
    return false;
  }

  Future<void> _saveAppPrefs() async {
    try {
      final prefs = await _core.loadAppPrefs();
      prefs['favorite_targets'] = List<String>.from(_favoriteOrder);
      if (_lastConnectedKey != null) {
        prefs['last_connected_target'] = _lastConnectedKey;
      }
      await _core.saveAppPrefs(prefs);
    } catch (_) {}
  }

  Future<void> _load() async {
    try {
      final version = await _core.pingVersion();
      final engines = await _core.engineStatuses();
      final profiles = await _core.listProfiles();
      final aetherProfiles = await _core.listAetherProfiles();
      final lanternProfiles = await _core.listLanternProfiles();
      final psiphonProfiles = await _core.listPsiphonProfiles();
      final protonProfiles = await _core.listProtonProfiles();
      final chains = await _core.listChains();
      Map<String, dynamic> subscriptionStates = const {};
      try {
        subscriptionStates = await _core.subscriptionStates();
      } catch (_) {}
      Map<String, dynamic> appPrefs = const {};
      try {
        appPrefs = await _core.loadAppPrefs();
      } catch (_) {}
      final favRaw = appPrefs['favorite_targets'];
      final favList = favRaw is List
          ? favRaw.map((e) => e.toString()).where((e) => e.isNotEmpty).toList()
          : <String>[];
      final lastRaw = appPrefs['last_connected_target'];
      final lastKey = lastRaw is String && lastRaw.isNotEmpty ? lastRaw : null;
      if (!mounted) return;
      setState(() {
        _favoriteOrder
          ..clear()
          ..addAll(favList);
        _coreVersion = version;
        _engines = engines;
        _profiles = profiles;
        _aetherProfiles = aetherProfiles;
        _lanternProfiles = lanternProfiles;
        _psiphonProfiles = psiphonProfiles;
        _protonProfiles = protonProfiles;
        _chains = chains;
        _subscriptionStates = subscriptionStates;
        _lastConnectedKey ??= lastKey;
        if (_selected == null &&
            _selectedChain == null &&
            _lastConnectedKey != null) {
          _applyTargetKey(_lastConnectedKey!);
        }
        _selected ??= profiles.isEmpty ? null : profiles.first;
        _selectedChain ??= chains.isEmpty ? null : chains.first;
        _loading = false;
        _loadError = null;
      });
      _syncStatusFromEngines();
      unawaited(_autoUpdateSubscriptions());
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _loadError = '$e';
      });
    }
  }

  Future<void> _retryLoad() async {
    setState(() {
      _loading = true;
      _loadError = null;
    });
    await _load();
  }

  void _resetNetworkInfo() {
    _publicIp = null;
    _ipCountry = null;
    _ipLoading = false;
    _testingSites = false;
    _siteChecks = _initialSiteChecks();
  }

  void _syncStatusFromEngines() {
    final anyConnected = _engines.any((e) => e.statusState == 'connected');
    if (anyConnected && !_connected) {
      setState(() => _status = 'connected');
      _startPolling();
      if (!_smartMode) _refreshPublicIp();
    }
  }

  String _lastPollSig = '';
  bool _pollInFlight = false;

  void _startPolling() {
    _pollTimer?.cancel();
    _pollTimer = Timer.periodic(const Duration(seconds: 2), (_) async {
      if (_pollInFlight) return;
      _pollInFlight = true;
      try {
        final engines = await _core.engineStatuses();
        final anyConnected = engines.any((e) => e.statusState == 'connected');
        final stats = anyConnected ? await _core.getStats() : const StatsInfo();
        if (!mounted) return;
        final sig =
            '${engines.map((e) => '${e.kind}:${e.statusState}').join(',')}|'
            '${stats.downBytes}|${stats.upBytes}|${stats.uptimeSecs ~/ 5}';
        if (sig == _lastPollSig) {
          return; // nothing changed: skip rebuild (no jank)
        }
        _lastPollSig = sig;
        setState(() {
          _engines = engines;
          _stats = stats;
        });
        if (anyConnected && _status == 'connecting') {
          setState(() {
            _status = 'connected';
            _busy = false;
          });
          if (!_smartMode) _refreshPublicIp();
        } else if (!anyConnected && _status == 'connected') {
          setState(() {
            _status = 'disconnected';
            _resetNetworkInfo();
          });
          _pollTimer?.cancel();
        }
      } finally {
        _pollInFlight = false;
      }
    });
  }

  Future<void> _onPowerPressed() async {
    if (_busy) {
      // While a connect attempt is in flight, the power button cancels it.
      if (!_disconnecting && _status == 'connecting') {
        await _cancelConnect();
      }
      return;
    }
    if (_connected) {
      await _disconnect();
    } else {
      await _connectSelected();
    }
  }

  Future<void> _cancelConnect() async {
    _connectSeq++;
    setState(() {
      _busy = false;
      _status = 'disconnected';
      _statusDetail = null;
      _activeLabel = null;
    });
    _showMessage(tr('اتصال لغو شد', 'Connection cancelled'));
    try {
      await _core.disconnect();
    } catch (_) {}
    _pollTimer?.cancel();
    _refreshEngines();
  }

  Future<void> _connectSelected() async {
    if (_smartMode) {
      final seq = ++_connectSeq;
      final cfg = await _core.loadSmartRouting();
      if (!mounted || seq != _connectSeq) return;
      setState(() {
        _smartConfig = cfg;
        _busy = true;
        _status = 'connecting';
        _statusDetail = null;
        _activeLabel = tr('اتصال هوشمند', 'Smart Routing');
      });
      final result = await _core.connectSmart(cfg.copyWith(enabled: true));
      if (!mounted || seq != _connectSeq) return;
      if (result.ok) {
        setState(() {
          _status = 'connected';
          _busy = false;
          _resetNetworkInfo();
        });
        _startPolling();
        _refreshEngines();
      } else if ((result.error ?? '').contains('cancelled')) {
        setState(() {
          _status = 'disconnected';
          _busy = false;
          _statusDetail = null;
          _activeLabel = null;
        });
        _showMessage(tr('اتصال لغو شد', 'Connection cancelled'));
      } else {
        setState(() {
          _status = 'error';
          _busy = false;
          _statusDetail =
              result.error ??
              tr('اتصال هوشمند ناموفق بود', 'Smart Routing failed');
        });
        _showMessage(
          result.error ?? tr('اتصال هوشمند ناموفق بود', 'Smart Routing failed'),
        );
      }
      return;
    }
    final chain = _powerUsesChain ? _selectedChain : null;
    final profile = _powerUsesChain ? null : _selected;
    if (chain == null && profile == null) return;
    final seq = ++_connectSeq;

    setState(() {
      _busy = true;
      _status = 'connecting';
      _statusDetail = null;
      _activeLabel = chain?.name ?? profile!.name;
    });

    final result = chain != null
        ? await _core.connectChain(chain)
        : await _core.connect(profile!);

    if (!mounted || seq != _connectSeq) return;
    if (result.ok) {
      setState(() {
        _status = 'connected';
        _busy = false;
        _resetNetworkInfo();
      });
      _rememberLastConnected(
        chain != null ? _chainFavKey(chain) : _profileFavKey(profile!),
      );
      if (result.fallback == 'tun-daemon-unreachable') {
        _showMessage(
          tr(
            'حالت تونل نیازمند دیمن روت است؛ به حالت پراکسی وصل شد (18080)',
            'Tunnel needs the root daemon; connected via Proxy (18080)',
          ),
        );
      }
      _startPolling();
      _refreshEngines();
      if (!_smartMode) _refreshPublicIp();
    } else if ((result.error ?? '').contains('cancelled')) {
      setState(() {
        _status = 'disconnected';
        _busy = false;
        _statusDetail = null;
        _activeLabel = null;
      });
      _showMessage(tr('اتصال لغو شد', 'Connection cancelled'));
    } else {
      setState(() {
        _status = 'failed';
        _busy = false;
        _statusDetail = result.error;
      });
      _showMessage(
        '${tr('اتصال ناموفق بود', 'Connection failed')}: ${result.error ?? ''}',
      );
    }
  }

  Future<void> _disconnect() async {
    _connectSeq++;
    _disconnecting = true;
    setState(() {
      _busy = true;
      _status = 'connecting';
      _statusDetail = tr('در حال قطع اتصال…', 'Disconnecting…');
    });
    await _core.disconnect();
    if (!mounted) return;
    setState(() {
      _busy = false;
      _disconnecting = false;
      _status = 'disconnected';
      _statusDetail = null;
      _activeLabel = null;
      _stats = const StatsInfo();
      _resetNetworkInfo();
    });
    _pollTimer?.cancel();
    _refreshEngines();
  }

  Future<void> _refreshEngines() async {
    final engines = await _core.engineStatuses();
    if (!mounted) return;
    setState(() => _engines = engines);
  }

  Future<void> _addProfile() async {
    final uri = _uriController.text.trim();
    if (uri.isEmpty) {
      _showMessage(tr('لینک پروفایل را وارد کن', 'Enter a profile link'));
      return;
    }
    final lower = uri.toLowerCase();
    if (GozarShareBundle.isGozarLink(uri)) {
      await _importGozarBundle(uri);
      return;
    }
    final hashless = uri.split('#').first;
    if (lower.startsWith('aether://') && hashless.contains('?')) {
      // Hiddify-style Aether query link: aether://?protocol=masque&...
      final parsed = await _core.parseAetherUri(uri);
      if (!mounted) return;
      if (parsed == null) {
        _showMessage(
          tr('لینک ایتر پشتیبانی نمی‌شه', 'Unsupported Aether link'),
        );
        return;
      }
      final saved = await _core.saveAetherProfile(parsed);
      if (!mounted) return;
      if (saved == null) {
        _showMessage(
          tr(
            'ذخیره پروفایل ایتر ناموفق بود',
            'Could not save Aether profile',
          ),
        );
        return;
      }
      _uriController.clear();
      await _reloadAllProfiles();
      if (!mounted) return;
      setState(() {
        _selected = ProfileInfo(
          id: 'aether:${saved.id}',
          name: saved.name,
          engine: 'aether',
          server: '',
          uri: 'aether://${saved.id}',
        );
        _powerUsesChain = false;
        _page = _Page.profiles;
      });
      _showMessage('${tr('افزوده شد', 'Added')}: ${saved.name}');
      return;
    }
    if (uri.contains('\n') || !uri.contains('://')) {
      // Bulk import: multi-line config lists (Patterniha) or base64
      // subscription blobs (Mahsa).
      await _importBulkText(uri);
      return;
    }
    if (lower.startsWith('http://') || lower.startsWith('https://')) {
      // Subscription URL: fetch the body, then feed it to the bulk importer.
      _showMessage(tr('در حال دریافت سابسکریپشن…', 'Fetching subscription…'));
      final fetched = await _fetchSubscription(uri);
      if (!mounted) return;
      if (fetched == null || fetched.trim().isEmpty) {
        _showMessage(
          tr('دریافت سابسکریپشن ناموفق بود', 'Could not fetch subscription'),
        );
        return;
      }
      await _importBulkText(fetched.trim());
      return;
    }
    if (lower.startsWith('aether://') ||
        lower.startsWith('lantern://') ||
        lower.startsWith('psiphon://') ||
        lower.startsWith('proton://')) {
      final engine = lower.split('://').first;
      final wantedId = lower
          .substring(engine.length + 3)
          .split('#')
          .first
          .split('?')
          .first
          .trim();
      final match = _unifiedProfiles().where((u) {
        if (u.engine != engine) return false;
        if (u.id == wantedId) return true;
        if (engine == 'lantern' &&
            (wantedId == 'auto' || wantedId == 'smart' || wantedId.isEmpty) &&
            (u.id == 'smart' || u.id == 'auto')) {
          return true;
        }
        if (engine == 'proton' &&
            (wantedId == 'auto' || wantedId.isEmpty) &&
            u.id == 'proton-auto') {
          return true;
        }
        return false;
      }).firstOrNull;
      if (match != null) {
        _uriController.clear();
        setState(() {
          _selected = match.target;
          _powerUsesChain = false;
        });
        _showMessage('${tr('انتخاب شد', 'Selected')}: ${match.name}');
        return;
      }
      _showMessage(
        tr(
          'برای ساخت پروفایل $engine از «افزودن ← $engine جدید» استفاده کن',
          'Use “Add → New $engine” to create $engine profiles',
        ),
      );
      return;
    }
    final profile = await _core.addProfile(uri);
    if (!mounted) return;
    if (profile == null) {
      _showMessage(
        tr('لینک پشتیبانی نمی‌شه یا نامعتبره', 'Unsupported or invalid link'),
      );
      return;
    }
    _uriController.clear();
    await _reloadAllProfiles();
    if (!mounted) return;
    setState(() {
      _selected = profile;
      _powerUsesChain = false;
      _page = _Page.profiles;
    });
    _showMessage('${tr('افزوده شد', 'Added')}: ${profile.name}');
  }

  Future<void> _importBulkText(String text) async {
    final res = await _core.importUris(text: text);
    final added = (res['added'] as num?)?.toInt() ?? 0;
    final skipped = (res['skipped'] as num?)?.toInt() ?? 0;
    if (!mounted) return;
    if (added == 0) {
      _showMessage(tr('کانفیگ معتبری پیدا نشد', 'No valid configs found'));
      return;
    }
    _uriController.clear();
    await _reloadAllProfiles();
    if (!mounted) return;
    setState(() => _page = _Page.profiles);
    _showMessage(
      skipped > 0
          ? '${tr('اضافه شد', 'Added')}: $added (${tr('رد شد', 'skipped')}: $skipped)'
          : '${tr('اضافه شد', 'Added')}: $added',
    );
  }

  Future<String?> _fetchSubscription(String url) async {
    // Subscription updates must work before connecting, when connected via
    // TUN/proxy, and through a third-party VPN. Try a direct request and a
    // local mixed-proxy request in the most useful order and keep whichever
    // succeeds first.
    final s = settingsNotifier.value;
    final lanternActive = _engines.any(
      (e) => e.kind == 'lantern' && e.statusState == 'connected',
    );
    HttpClient directClient() =>
        HttpClient()..connectionTimeout = const Duration(seconds: 5);
    HttpClient proxyClient() {
      final client = HttpClient()
        ..connectionTimeout = const Duration(seconds: 5);
      client.findProxy = (_) => 'PROXY 127.0.0.1:${s.mixedPort}';
      return client;
    }

    Future<String?> attempt(HttpClient client) async {
      try {
        final req = await client
            .getUrl(Uri.parse(url))
            .timeout(const Duration(seconds: 6));
        req.headers.set(HttpHeaders.userAgentHeader, 'v2rayN/6.0');
        final resp = await req.close().timeout(const Duration(seconds: 6));
        if (resp.statusCode != 200) {
          await resp.drain<void>().catchError((_) {});
          return null;
        }
        final body = await resp
            .transform(utf8.decoder)
            .join()
            .timeout(const Duration(seconds: 10));
        return body.trim().isEmpty ? null : body;
      } catch (_) {
        return null;
      } finally {
        client.close(force: true);
      }
    }

    // Connected through Gozar's own MultiVpnService (TUN) excludes this app
    // from the VPN, so the local mixed inbound is the route that goes through
    // the tunnel. Lantern has no mixed inbound; direct is the only option.
    final proxyFirst =
        _connected &&
        !lanternActive &&
        (Platform.isAndroid || s.mode == 'proxy');
    final clients = <HttpClient>[
      if (proxyFirst) proxyClient() else directClient(),
      if (!lanternActive) proxyFirst ? directClient() : proxyClient(),
    ];
    for (final client in clients) {
      final body = await attempt(client);
      if (body != null) return body;
    }
    return null;
  }

  String _sourceTitle(String source) {
    for (final s in builtInSubscriptions) {
      if (s.id == source) return s.title;
    }
    return source;
  }

  String _agoLabel(int unixSecs) {
    if (unixSecs <= 0) return tr('هنوز به‌روزرسانی نشده', 'Never updated');
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final diff = now - unixSecs;
    if (diff < 60) return tr('همین الان', 'just now');
    final m = diff ~/ 60;
    if (m < 60) return tr('$m دقیقه پیش', '$m min ago');
    final h = m ~/ 60;
    if (h < 24) return tr('$h ساعت پیش', '$h h ago');
    final d = h ~/ 24;
    return tr('$d روز پیش', '$d d ago');
  }

  Future<String?> _fetchFirstAvailable(List<String> urls) async {
    for (final url in urls) {
      final body = await _fetchSubscription(url);
      if (body != null && body.trim().isNotEmpty) return body;
    }
    return null;
  }

  Future<void> _reloadSubscriptionStates() async {
    try {
      final states = await _core.subscriptionStates();
      if (!mounted) return;
      setState(() => _subscriptionStates = states);
    } catch (_) {}
  }

  Future<void> _refreshSubscription(String source, {bool silent = false}) async {
    final sub = builtInSubscriptions.where((s) => s.id == source).firstOrNull;
    if (sub == null || _subscriptionBusy.contains(source)) return;
    if (mounted) setState(() => _subscriptionBusy.add(source));
    try {
      final fetched = await Future.wait(sub.urlGroups.map(_fetchFirstAvailable));
      final texts = fetched.whereType<String>().toList();
      if (texts.isEmpty) {
        if (!silent && mounted) {
          _showMessage(
            tr(
              'دریافت ${sub.title} ناموفق بود — اینترنت یا VPN را بررسی کن',
              'Could not fetch ${sub.title} — check network or VPN',
            ),
          );
        }
        return;
      }
      final complete = texts.length == sub.urlGroups.length;
      final res = await _core.syncSubscription(
        source: source,
        texts: texts,
        full: complete,
      );
      if (!mounted) return;
      if (res['ok'] != true) {
        if (!silent) {
          _showMessage(
            tr(
              'به‌روزرسانی ${sub.title} ناموفق بود',
              '${sub.title} update failed',
            ),
          );
        }
        return;
      }
      await _reloadAllProfiles();
      await _reloadSubscriptionStates();
      if (!mounted) return;
      if (!silent) {
        final total = (res['total'] as num?)?.toInt() ?? 0;
        final added = (res['added'] as num?)?.toInt() ?? 0;
        final updated = (res['updated'] as num?)?.toInt() ?? 0;
        final removed = (res['removed'] as num?)?.toInt() ?? 0;
        if (added == 0 && updated == 0 && removed == 0) {
          _showMessage(
            tr(
              '${sub.title} به‌روز است ($total کانفیگ)',
              '${sub.title} is up to date ($total profiles)',
            ),
          );
        } else {
          _showMessage(
            tr(
              '${sub.title} به‌روز شد: $total کانفیگ (+$added جدید · $updated تغییر · $removed حذف)',
              '${sub.title} updated: $total profiles (+$added new · $updated changed · $removed removed)',
            ),
          );
        }
      }
    } finally {
      if (mounted) setState(() => _subscriptionBusy.remove(source));
    }
  }

  Future<void> _autoUpdateSubscriptions() async {
    if (forceStubCore || _core.sourceLabel.startsWith('Dart stub')) return;
    if (!mounted) return;
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    for (final sub in builtInSubscriptions) {
      if (!mounted) return;
      if (_subscriptionBusy.contains(sub.id)) continue;
      final raw = _subscriptionStates[sub.id];
      final st = raw is Map ? raw : const {};
      final last = (st['last_updated'] as num?)?.toInt() ?? 0;
      final count = (st['count'] as num?)?.toInt() ?? 0;
      final due =
          last == 0 ||
          count == 0 ||
          now - last >= _subscriptionRefreshIntervalSecs;
      if (due) {
        await _refreshSubscription(sub.id, silent: true);
      }
    }
  }

  Future<void> _pingSubscriptionProfiles(String source) async {
    if (_subscriptionPinging.contains(source)) return;
    final ids = _profiles
        .where((p) => p.source == source)
        .map((p) => p.id)
        .toList();
    if (ids.isEmpty) {
      _showMessage(
        tr(
          'برای این سابسکریپشن کانفیگی نیست — اول به‌روزرسانی کن',
          'No profiles in this subscription yet — update it first',
        ),
      );
      return;
    }
    setState(() => _subscriptionPinging.add(source));
    try {
      final results = await _core.pingProfiles(ids);
      if (!mounted) return;
      await _reloadProfiles();
      if (!mounted) return;
      final okCount = results.values.where((v) => v != null).length;
      final title = _sourceTitle(source);
      _showMessage(
        tr(
          'پینگ $title: $okCount از ${ids.length} پاسخ داد',
          '$title ping: $okCount of ${ids.length} reachable',
        ),
      );
    } finally {
      if (mounted) setState(() => _subscriptionPinging.remove(source));
    }
  }

  void _showMessage(String text) {
    final messenger = ScaffoldMessenger.of(context);
    messenger.clearSnackBars();
    messenger.showSnackBar(
      SnackBar(
        duration: const Duration(seconds: 4),
        content: Row(
          children: [
            Icon(Icons.info_outline_rounded, size: 18, color: _accent),
            const SizedBox(width: 10),
            Expanded(child: Text(text)),
          ],
        ),
      ),
    );
  }

  Future<void> _pasteFromClipboard() async {
    try {
      final data = await Clipboard.getData('text/plain');
      final text = data?.text?.trim() ?? '';
      if (text.isEmpty) {
        _showMessage(tr('کلیپ‌بورد خالی است', 'Clipboard is empty'));
        return;
      }
      _uriController.text = text;
      await _addProfile();
    } catch (_) {
      _showMessage(tr('خواندن کلیپ‌بورد ممکن نشد', 'Could not read clipboard'));
    }
  }

  Future<void> _scanQrAndImport() async {
    final scanned = await _showGozarQrScanner(context);
    if (!mounted || scanned == null || scanned.trim().isEmpty) return;
    _uriController.text = scanned.trim();
    await _addProfile();
  }

  String _uniqueImportId(String baseId, Iterable<String> existingIds) {
    final cleaned = baseId.trim().toLowerCase().replaceAll(
      RegExp(r'[^a-z0-9_-]'),
      '-',
    );
    final seed = cleaned.isEmpty ? 'imp' : cleaned;
    final used = existingIds.toSet();
    if (!used.contains(seed)) return seed;
    final stamp = DateTime.now().millisecondsSinceEpoch % 1000000;
    var candidate = '$seed-$stamp';
    var n = 2;
    while (used.contains(candidate)) {
      candidate = '$seed-$stamp-$n';
      n++;
    }
    return candidate;
  }

  Future<String> _saveImportedDep(String key, Map<String, dynamic> raw) async {
    final parts = key.split(':');
    final engine = parts.first.toLowerCase();
    final origId = parts.length > 1 ? parts.sublist(1).join(':') : '';
    final json = Map<String, dynamic>.from(raw);
    if (origId.isNotEmpty && (json['id'] as String? ?? '').isEmpty) {
      json['id'] = origId;
    }
    switch (engine) {
      case 'aether':
        final existing = _aetherProfiles;
        final same = existing.where((p) => p.id == json['id']).firstOrNull;
        if (same != null && jsonEncode(same.toJson()) == jsonEncode(json)) {
          return same.id;
        }
        final newId = _uniqueImportId(
          (json['id'] as String? ?? 'aether'),
          existing.map((p) => p.id),
        );
        json['id'] = newId;
        final saved = await _core.saveAetherProfile(
          AetherProfileInfo.fromJson(json),
        );
        return saved?.id ?? newId;
      case 'lantern':
        final existing = _lanternProfiles;
        final same = existing.where((p) => p.id == json['id']).firstOrNull;
        if (same != null && jsonEncode(same.toJson()) == jsonEncode(json)) {
          return same.id;
        }
        final newId = _uniqueImportId(
          (json['id'] as String? ?? 'lantern'),
          existing.map((p) => p.id),
        );
        json['id'] = newId;
        final saved = await _core.saveLanternProfile(
          LanternProfileInfo.fromJson(json),
        );
        return saved?.id ?? newId;
      case 'psiphon':
        final existing = _psiphonProfiles;
        final same = existing.where((p) => p.id == json['id']).firstOrNull;
        if (same != null && jsonEncode(same.toJson()) == jsonEncode(json)) {
          return same.id;
        }
        final newId = _uniqueImportId(
          (json['id'] as String? ?? 'psiphon'),
          existing.map((p) => p.id),
        );
        json['id'] = newId;
        final saved = await _core.savePsiphonProfile(
          PsiphonProfileInfo.fromJson(json),
        );
        return saved?.id ?? newId;
      case 'proton':
        final existing = _protonProfiles;
        final sanitized = Map<String, dynamic>.from(json)..['account_id'] = '';
        final same = existing.where((p) => p.id == sanitized['id']).firstOrNull;
        if (same != null) {
          final sameNoAcc = Map<String, dynamic>.from(same.toJson())
            ..['account_id'] = '';
          if (jsonEncode(sameNoAcc) == jsonEncode(sanitized)) {
            return same.id;
          }
        }
        final newId = _uniqueImportId(
          (sanitized['id'] as String? ?? 'proton'),
          existing.map((p) => p.id),
        );
        sanitized['id'] = newId;
        final saved = await _core.saveProtonProfile(
          ProtonProfileInfo.fromJson(sanitized),
        );
        return saved?.id ?? newId;
      default:
        return origId;
    }
  }

  Future<void> _importGozarBundle(String link) async {
    final GozarShareBundle bundle;
    try {
      bundle = GozarShareBundle.decode(link);
    } catch (_) {
      _showMessage(
        tr(
          'لینک انتقال Gozar نامعتبر یا ناقص است',
          'Invalid or corrupted Gozar transfer link',
        ),
      );
      return;
    }
    _uriController.clear();
    await _reloadAllProfiles();
    if (!mounted) return;
    switch (bundle.kind) {
      case GozarShareKind.profile:
        final rawUri = (bundle.data['uri'] as String? ?? '').trim();
        if (rawUri.isEmpty) {
          _showMessage(tr('لینک پروفایل خالی است', 'Profile URI is empty'));
          return;
        }
        final saved = await _core.addProfile(rawUri);
        if (!mounted) return;
        if (saved == null) {
          _showMessage(
            tr('افزودن پروفایل ناموفق بود', 'Failed to add profile'),
          );
          return;
        }
        await _reloadAllProfiles();
        if (!mounted) return;
        setState(() {
          _selected = saved;
          _powerUsesChain = false;
          _page = _Page.profiles;
        });
        _showMessage('${tr('وارد شد', 'Imported')}: ${saved.name}');
        break;
      case GozarShareKind.aether:
        final id = await _saveImportedDep(
          'aether:${bundle.data['id'] ?? 'aether'}',
          bundle.data,
        );
        await _reloadAllProfiles();
        if (!mounted) return;
        final match = _unifiedProfiles()
            .where((u) => u.engine == 'aether' && u.id == id)
            .firstOrNull;
        if (match != null) {
          setState(() {
            _selected = match.target;
            _powerUsesChain = false;
            _page = _Page.profiles;
          });
        }
        _showMessage(
          '${tr('پروفایل Aether وارد شد', 'Imported Aether')}: ${bundle.name}',
        );
        break;
      case GozarShareKind.lantern:
        final id = await _saveImportedDep(
          'lantern:${bundle.data['id'] ?? 'lantern'}',
          bundle.data,
        );
        await _reloadAllProfiles();
        if (!mounted) return;
        final match = _unifiedProfiles()
            .where((u) => u.engine == 'lantern' && u.id == id)
            .firstOrNull;
        if (match != null) {
          setState(() {
            _selected = match.target;
            _powerUsesChain = false;
            _page = _Page.profiles;
          });
        }
        _showMessage(
          '${tr('پروفایل Lantern وارد شد', 'Imported Lantern')}: ${bundle.name}',
        );
        break;
      case GozarShareKind.psiphon:
        final id = await _saveImportedDep(
          'psiphon:${bundle.data['id'] ?? 'psiphon'}',
          bundle.data,
        );
        await _reloadAllProfiles();
        if (!mounted) return;
        final match = _unifiedProfiles()
            .where((u) => u.engine == 'psiphon' && u.id == id)
            .firstOrNull;
        if (match != null) {
          setState(() {
            _selected = match.target;
            _powerUsesChain = false;
            _page = _Page.profiles;
          });
        }
        _showMessage(
          '${tr('پروفایل Psiphon وارد شد', 'Imported Psiphon')}: ${bundle.name}',
        );
        break;
      case GozarShareKind.proton:
        final id = await _saveImportedDep(
          'proton:${bundle.data['id'] ?? 'proton'}',
          bundle.data,
        );
        await _reloadAllProfiles();
        if (!mounted) return;
        final match = _unifiedProfiles()
            .where((u) => u.engine == 'proton' && u.id == id)
            .firstOrNull;
        if (match != null) {
          setState(() {
            _selected = match.target;
            _powerUsesChain = false;
            _page = _Page.profiles;
          });
        }
        _showMessage(
          tr(
            'پروفایل Proton وارد شد (از حساب این گوشی استفاده می‌کند): ${bundle.name}',
            'Imported Proton (uses this device account): ${bundle.name}',
          ),
        );
        break;
      case GozarShareKind.chain:
        final idMap = <String, String>{};
        for (final entry in bundle.deps.entries) {
          final newId = await _saveImportedDep(entry.key, entry.value);
          idMap[entry.key] = newId;
        }
        final origChain = ChainInfo.fromJson(bundle.data);
        final rewrittenUris = <String>[];
        for (final rawUri in origChain.uris) {
          final ref = GozarShareBundle.parseHopRef(rawUri);
          if (ref != null) {
            final key = '${ref.$1}:${ref.$2}';
            final mappedId = idMap[key] ?? ref.$2;
            final hashIdx = rawUri.indexOf('#');
            final frag = hashIdx >= 0 ? rawUri.substring(hashIdx) : '';
            rewrittenUris.add('${ref.$1}://$mappedId$frag');
          } else {
            rewrittenUris.add(rawUri);
          }
        }
        final chainToSave = ChainInfo(
          id: '',
          name: origChain.name,
          hopLabels: origChain.hopLabels,
          uris: rewrittenUris,
        );
        final saved = await _core.saveChain(chainToSave);
        await _reloadAllProfiles();
        if (!mounted) return;
        if (saved != null) {
          setState(() {
            _selectedChain = saved;
            _powerUsesChain = true;
            _page = _Page.profiles;
          });
        }
        _showMessage(
          tr(
            'زنجیره وارد شد: ${origChain.name} (${rewrittenUris.length} هاپ${bundle.deps.isNotEmpty ? ' + ${bundle.deps.length} پروفایل' : ''})',
            'Imported chain: ${origChain.name} (${rewrittenUris.length} hops${bundle.deps.isNotEmpty ? ' + ${bundle.deps.length} profile(s)' : ''})',
          ),
        );
        break;
    }
  }

  void _shareUnifiedProfile(_UnifiedProfile u) {
    final GozarShareBundle bundle;
    String? rawUri;
    if (u.singBox != null) {
      bundle = GozarShareBundle.fromProfile(u.singBox!);
      rawUri = u.singBox!.uri;
    } else if (u.aether != null) {
      bundle = GozarShareBundle.fromAether(u.aether!);
    } else if (u.lantern != null) {
      bundle = GozarShareBundle.fromLantern(u.lantern!);
    } else if (u.psiphon != null) {
      bundle = GozarShareBundle.fromPsiphon(u.psiphon!);
    } else if (u.proton != null) {
      bundle = GozarShareBundle.fromProton(u.proton!);
    } else {
      return;
    }
    _showGozarShareSheet(context, bundle: bundle, rawUri: rawUri);
  }

  void _shareProfile(ProfileInfo p) {
    _showGozarShareSheet(
      context,
      bundle: GozarShareBundle.fromProfile(p),
      rawUri: p.uri,
    );
  }

  Future<void> _shareChain(ChainInfo chain) async {
    final aether = await _core.listAetherProfiles();
    final lantern = await _core.listLanternProfiles();
    final psiphon = await _core.listPsiphonProfiles();
    final proton = await _core.listProtonProfiles();
    if (!mounted) return;
    final bundle = GozarShareBundle.fromChain(
      chain,
      aetherProfiles: aether,
      lanternProfiles: lantern,
      psiphonProfiles: psiphon,
      protonProfiles: proton,
    );
    await _showGozarShareSheet(context, bundle: bundle);
  }

  Future<void> _copyProfileUri(ProfileInfo p) async {
    if (p.uri.trim().isEmpty) return;
    await Clipboard.setData(ClipboardData(text: p.uri.trim()));
    if (!mounted) return;
    _showMessage(tr('لینک پروفایل کپی شد', 'Profile URI copied'));
  }

  Future<void> _openTargetPickerSheet() async {
    if (_profiles.isEmpty && _chains.isEmpty) {
      _go(_Page.profiles);
      return;
    }
    await showModalBottomSheet<void>(
      context: context,
      backgroundColor: _panel,
      isScrollControlled: true,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(26)),
        side: BorderSide(color: _stroke),
      ),
      builder: (ctx) {
        return StatefulBuilder(
          builder: (ctx, setSheetState) {
            void refresh(VoidCallback fn) {
              setState(fn);
              setSheetState(() {});
            }

            final unified = _unifiedProfiles();
            final unifiedById = <String, _UnifiedProfile>{
              for (final u in unified) u.target.id: u,
            };
            final chainById = <String, ChainInfo>{
              for (final c in _chains) _chainFavId(c): c,
            };
            final orderedKeys = <String>[
              for (final k in _favoriteOrder)
                if ((k.startsWith('p:') &&
                        unifiedById.containsKey(k.substring(2))) ||
                    (k.startsWith('c:') &&
                        chainById.containsKey(k.substring(2))))
                  k,
            ];

            void selectProfile(ProfileInfo p) {
              Navigator.pop(ctx);
              setState(() {
                _selected = p;
                _powerUsesChain = false;
              });
              if (_connected) _connectSelected();
            }

            void selectChain(ChainInfo c) {
              Navigator.pop(ctx);
              setState(() {
                _selectedChain = c;
                _powerUsesChain = true;
              });
              if (_connected) _connectSelected();
            }

            Widget dragHandle(int index) => ReorderableDragStartListener(
              index: index,
              child: const Padding(
                padding: EdgeInsetsDirectional.only(start: 4),
                child: Icon(
                  Icons.drag_handle_rounded,
                  size: 20,
                  color: _textDim,
                ),
              ),
            );

            Widget profileTile(
              _UnifiedProfile u, {
              required int reorderIndex,
              String? badge,
              bool showDragHandle = true,
            }) {
              return _TargetSheetTile(
                icon: _engineIcon(u.engine),
                title: u.name,
                subtitle: u.subtitle,
                badge: badge ??
                    (u.latencyMs != null ? '${u.latencyMs}ms' : u.protocol),
                selected: !_powerUsesChain && _selected?.id == u.target.id,
                onTap: () => selectProfile(u.target),
                trailing: showDragHandle ? dragHandle(reorderIndex) : null,
              );
            }

            Widget chainTile(
              ChainInfo c, {
              required int reorderIndex,
              String? badge,
              bool showDragHandle = true,
            }) {
              return _TargetSheetTile(
                icon: Icons.link_rounded,
                title: c.name,
                subtitle: c.hopLabels.join(' → '),
                badge: badge ?? '${c.hopLabels.length} hop',
                selected: _isChainSelected(c),
                onTap: () => selectChain(c),
                trailing: showDragHandle ? dragHandle(reorderIndex) : null,
              );
            }

            final favWidgets = <Widget>[
              for (var i = 0; i < orderedKeys.length; i++)
                KeyedSubtree(
                  key: ValueKey('fav-${orderedKeys[i]}'),
                  child: orderedKeys[i].startsWith('p:')
                      ? profileTile(
                          unifiedById[orderedKeys[i].substring(2)]!,
                          reorderIndex: i,
                        )
                      : chainTile(
                          chainById[orderedKeys[i].substring(2)]!,
                          reorderIndex: i,
                        ),
                ),
            ];
            final canManage = _profiles.isNotEmpty || _chains.isNotEmpty;

            // Last connected target pinned on top, even when not starred.
            Widget? lastTile;
            final lastKey = _lastConnectedKey;
            if (lastKey != null && !orderedKeys.contains(lastKey)) {
              final lastBadge = tr('آخرین اتصال', 'Last connected');
              if (lastKey.startsWith('p:')) {
                final u = unifiedById[lastKey.substring(2)];
                if (u != null) {
                  lastTile = profileTile(
                    u,
                    reorderIndex: 0,
                    badge: lastBadge,
                    showDragHandle: false,
                  );
                }
              } else if (lastKey.startsWith('c:')) {
                final c = chainById[lastKey.substring(2)];
                if (c != null) {
                  lastTile = chainTile(
                    c,
                    reorderIndex: 0,
                    badge: lastBadge,
                    showDragHandle: false,
                  );
                }
              }
            }

            return SafeArea(
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  maxHeight: MediaQuery.sizeOf(ctx).height * 0.72,
                ),
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(20, 14, 20, 20),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Center(
                        child: Container(
                          width: 38,
                          height: 4,
                          decoration: BoxDecoration(
                            color: _stroke,
                            borderRadius: BorderRadius.circular(999),
                          ),
                        ),
                      ),
                      const SizedBox(height: 14),
                      Row(
                        children: [
                          const Icon(
                            Icons.star_rounded,
                            color: _starGold,
                            size: 20,
                          ),
                          const SizedBox(width: 10),
                          Expanded(
                            child: Text(
                              tr('هدف‌های صفحه اصلی', 'Home targets'),
                              style: const TextStyle(
                                fontFamily: 'Arad',
                                fontSize: 16,
                                fontWeight: FontWeight.w700,
                              ),
                            ),
                          ),
                          TextButton.icon(
                            onPressed: () {
                              Navigator.pop(ctx);
                              _go(_Page.profiles);
                            },
                            icon: const Icon(Icons.tune_rounded, size: 16),
                            label: Text(tr('مدیریت', 'Manage')),
                          ),
                        ],
                      ),
                      const SizedBox(height: 2),
                      Text(
                        favWidgets.isEmpty && lastTile == null
                            ? tr(
                                'در تب پروفایل‌ها کنار هر پروفایل یا زنجیره‌ای که می‌خواهی اینجا باشد ستاره بزن.',
                                'Star any profile or chain in the Profiles tab to pin it here.',
                              )
                            : tr(
                                'هدف‌های ستاره‌دار اینجا هستند؛ آخرین اتصال هم بالای لیست می‌ماند. با ⋮⋮ ترتیب ستاره‌دارها را عوض کن.',
                                'Starred targets live here; your last connection stays pinned on top. Drag ⋮⋮ to reorder starred targets.',
                              ),
                        style: const TextStyle(
                          fontFamily: 'Peyda',
                          color: _textDim,
                          fontSize: 10.5,
                        ),
                      ),
                      const SizedBox(height: 10),
                      if (lastTile != null) ...[
                        Row(
                          children: [
                            const Icon(
                              Icons.history_rounded,
                              size: 14,
                              color: _textDim,
                            ),
                            const SizedBox(width: 6),
                            Text(
                              tr('آخرین اتصال', 'Last connected'),
                              style: const TextStyle(
                                fontFamily: 'Peyda',
                                color: _textDim,
                                fontSize: 10.5,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                          ],
                        ),
                        const SizedBox(height: 6),
                        lastTile,
                        const SizedBox(height: 4),
                      ],
                      Flexible(
                        child: favWidgets.isEmpty && lastTile == null
                            ? Center(
                                child: Padding(
                                  padding: const EdgeInsets.symmetric(
                                    vertical: 24,
                                  ),
                                  child: Column(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      const Icon(
                                        Icons.star_border_rounded,
                                        size: 40,
                                        color: _textDim,
                                      ),
                                      const SizedBox(height: 8),
                                      Text(
                                        tr(
                                          'هنوز هدفی به صفحه اصلی اضافه نکردی',
                                          'No home targets yet',
                                        ),
                                        textAlign: TextAlign.center,
                                        style: const TextStyle(
                                          fontFamily: 'Arad',
                                          fontWeight: FontWeight.w700,
                                          fontSize: 14,
                                        ),
                                      ),
                                      const SizedBox(height: 4),
                                      Text(
                                        tr(
                                          'از تب پروفایل‌ها، کنار پروفایل یا زنجیره‌ی دلخواه ستاره را بزن.',
                                          'Tap the star beside a profile or chain in the Profiles tab.',
                                        ),
                                        textAlign: TextAlign.center,
                                        style: const TextStyle(
                                          color: _textDim,
                                          fontSize: 10.5,
                                        ),
                                      ),
                                      if (canManage) ...[
                                        const SizedBox(height: 12),
                                        FilledButton.icon(
                                          onPressed: () {
                                            Navigator.pop(ctx);
                                            _go(_Page.profiles);
                                          },
                                          icon: const Icon(
                                            Icons.vpn_key_rounded,
                                            size: 17,
                                          ),
                                          label: Text(
                                            tr(
                                              'رفتن به پروفایل‌ها',
                                              'Open Profiles',
                                            ),
                                          ),
                                        ),
                                      ],
                                    ],
                                  ),
                                ),
                              )
                            : favWidgets.isEmpty
                                ? const SizedBox.shrink()
                                : ReorderableListView.builder(
                                padding: EdgeInsets.zero,
                                buildDefaultDragHandles: false,
                                itemCount: favWidgets.length,
                                onReorder: (oldIndex, newIndex) {
                                  if (newIndex > oldIndex) newIndex -= 1;
                                  if (oldIndex == newIndex) return;
                                  final reordered = List<String>.from(
                                    orderedKeys,
                                  );
                                  final moved = reordered.removeAt(oldIndex);
                                  reordered.insert(newIndex, moved);
                                  final stale = _favoriteOrder
                                      .where((k) => !orderedKeys.contains(k))
                                      .toList();
                                  refresh(() {
                                    _favoriteOrder
                                      ..clear()
                                      ..addAll(reordered)
                                      ..addAll(stale);
                                  });
                                  unawaited(_saveAppPrefs());
                                },
                                itemBuilder: (_, i) => favWidgets[i],
                              ),
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        );
      },
    );
  }

  Future<void> _showMobileMoreSheet() async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      barrierColor: Colors.black.withValues(alpha: 0.55),
      builder: (ctx) => _MoreSheet(
        page: _page,
        engineKind: _engineKind,
        engines: _engines,
        chainCount: _chains.length,
        onOpenBuilder: () {
          Navigator.pop(ctx);
          _go(_Page.builder);
        },
        onOpenEngines: () {
          Navigator.pop(ctx);
          _go(_Page.engines);
        },
        onOpenSmartRouting: () {
          Navigator.pop(ctx);
          _go(_Page.smartRouting);
        },
        onOpenMtproto: () {
          Navigator.pop(ctx);
          _go(_Page.mtproto);
        },
        onOpenEngine: (kind) {
          Navigator.pop(ctx);
          _openEngine(kind);
        },
      ),
    );
  }

  void _openEngine(String kind) {
    setState(() {
      _engineKind = kind;
      _page = _Page.engineDetail;
    });
  }

  void _go(_Page page) {
    setState(() => _page = page);
    if (page == _Page.builder) {
      _builderEditingChainId = null;
      _builderNameCtrl.clear();
      for (final h in _builderHops) {
        h.dispose();
      }
      _builderHops.clear();
      _builderSeeded = false;
      _prepareBuilder();
    }
    if (page == _Page.profiles) _reloadAllProfiles();
  }

  Future<void> _openBuilderForEdit(ChainInfo chain) async {
    final aether = await _core.listAetherProfiles();
    final lantern = await _core.listLanternProfiles();
    final psiphon = await _core.listPsiphonProfiles();
    final proton = await _core.listProtonProfiles();
    final profiles = await _core.listProfiles();
    if (!mounted) return;
    setState(() {
      _aetherProfiles = aether;
      _lanternProfiles = lantern;
      _psiphonProfiles = psiphon;
      _protonProfiles = proton;
      _profiles = profiles;
      _page = _Page.builder;
      _engineKind = null;
      _builderEditingChainId = chain.id;
      _builderSeeded = true;
      _builderNameCtrl.text = chain.name;
      for (final h in _builderHops) {
        h.dispose();
      }
      _builderHops.clear();
      for (final raw in chain.uris) {
        final uri = raw.trim();
        final lower = uri.toLowerCase();
        final h = _ChainHopDraft();
        if (lower.startsWith('aether://')) {
          h.source = _ChainHopSource.aether;
          h.aetherId = uri
              .substring('aether://'.length)
              .split('#')
              .first
              .split('?')
              .first
              .trim();
        } else if (lower.startsWith('lantern://')) {
          h.source = _ChainHopSource.lantern;
          h.lanternId = uri
              .substring('lantern://'.length)
              .split('#')
              .first
              .split('?')
              .first
              .trim();
        } else if (lower.startsWith('psiphon://')) {
          h.source = _ChainHopSource.psiphon;
          h.psiphonId = uri
              .substring('psiphon://'.length)
              .split('#')
              .first
              .split('?')
              .first
              .trim();
        } else if (lower.startsWith('proton://')) {
          h.source = _ChainHopSource.proton;
          var pid = uri
              .substring('proton://'.length)
              .split('#')
              .first
              .split('?')
              .first
              .trim();
          if (pid.isEmpty || pid == 'auto') pid = 'proton-auto';
          h.protonId = pid;
        } else {
          final sb = profiles
              .where((p) => p.engine == 'sing_box' && p.uri.trim() == uri)
              .firstOrNull;
          if (sb != null) {
            h.source = _ChainHopSource.singbox;
            h.profileId = sb.id;
          } else {
            h.source = _ChainHopSource.manual;
            h.manual.text = uri;
          }
        }
        _builderHops.add(h);
      }
      _builderEpoch++;
    });
  }

  bool _isChainSelected(ChainInfo ch) {
    if (!_powerUsesChain) return false;
    final sel = _selectedChain;
    if (sel == null) return false;
    if (sel.id.isNotEmpty && ch.id.isNotEmpty) return sel.id == ch.id;
    return sel.name == ch.name && sel.uris.join('|') == ch.uris.join('|');
  }

  Future<void> _deleteChain(ChainInfo chain) async {
    final hopsText = chain.hopLabels.join(' → ');
    final detail = chain.name.trim() == hopsText
        ? hopsText
        : '${chain.name}\n$hopsText';
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(tr('حذف زنجیره؟', 'Delete chain?')),
        content: Text(detail, style: const TextStyle(height: 1.5)),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(tr('لغو', 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: FilledButton.styleFrom(backgroundColor: _red),
            child: Text(tr('حذف', 'Delete')),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    final wasSelected = _isChainSelected(chain);
    final done = await _core.deleteChain(chain.id);
    if (!mounted) return;
    if (done) {
      if (_favoriteOrder.remove(_chainFavKey(chain))) {
        unawaited(_saveAppPrefs());
      }
      if (wasSelected) {
        _selectedChain = null;
        _powerUsesChain = false;
      }
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage(tr('زنجیره حذف شد', 'Chain deleted'));
    } else {
      _showMessage(tr('حذف ناموفق بود', 'Could not delete chain'));
    }
  }

  String _pageTitle() => switch (_page) {
    _Page.home => tr('خانه', 'Home'),
    _Page.profiles => tr('پروفایل‌ها', 'Profiles'),
    _Page.builder => tr('ساخت زنجیره', 'Chain builder'),
    _Page.engines => tr('موتورها', 'Engines'),
    _Page.settings => tr('تنظیمات', 'Settings'),
    _Page.smartRouting => tr('مسیریابی هوشمند', 'Smart routing'),
    _Page.mtproto => tr('پروکسی تلگرام', 'Telegram proxy'),
    _Page.engineDetail => _engineLabel(_engineKind ?? ''),
  };

  String? _pageParentTitle() => switch (_page) {
    _Page.engineDetail => tr('موتورها', 'Engines'),
    _Page.builder => tr('پروفایل‌ها', 'Profiles'),
    _Page.smartRouting => tr('خانه', 'Home'),
    _Page.mtproto => tr('خانه', 'Home'),
    _ => null,
  };

  VoidCallback? _pageParentBack() => switch (_page) {
    _Page.engineDetail => () => _go(_Page.engines),
    _Page.builder => () => _go(_Page.profiles),
    _Page.smartRouting => () => _go(_Page.home),
    _Page.mtproto => () => _go(_Page.home),
    _ => null,
  };

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return _SplashView(onRetry: _retryLoad);
    }
    if (_loadError != null && _coreVersion == null) {
      return _SplashView(error: _loadError, onRetry: _retryLoad);
    }

    final width = MediaQuery.of(context).size.width;
    final layout = width < 600
        ? _Layout.mobile
        : width < 1024
        ? _Layout.tablet
        : _Layout.desktop;

    // Update the slide direction only when the page actually changed, so
    // periodic rebuilds (stats polling) cannot flip an in-flight transition.
    final navIndex = _pageOrder.indexOf(_page);
    if (_page != _lastBuiltPage) {
      _pageNavDir = navIndex >= _lastNavIndex ? 1 : -1;
      _lastNavIndex = navIndex;
      _lastBuiltPage = _page;
    }

    return DecoratedBox(
      decoration: BoxDecoration(
        gradient: RadialGradient(
          center: const Alignment(-0.65, -0.9),
          radius: 1.45,
          colors: [_accent.withValues(alpha: 0.11), _bg, _bgDeep],
          stops: const [0, 0.55, 1],
        ),
      ),
      child: Stack(
        children: [
          // Slow drifting aurora behind the whole app (very subtle; the hero
          // panel layers its own stronger aurora on top on the home page).
          Positioned.fill(
            child: IgnorePointer(
              child: _AmbientAurora(
                primary: _accent,
                secondary: _stTeal,
                intensity: 0.4,
                animating: _page == _Page.home,
              ),
            ),
          ),
          Scaffold(
        backgroundColor: Colors.transparent,
        body: SafeArea(
          bottom: false,
          child: Row(
            children: [
              if (layout == _Layout.desktop)
                _Sidebar(
                  page: _page,
                  engineKind: _engineKind,
                  onGo: _go,
                  onEngine: _openEngine,
                  connected: _connected,
                  coreVersion: _coreVersion,
                  profileCount: _profiles.length,
                  engines: _engines,
                )
              else if (layout == _Layout.tablet)
                _IconRail(page: _page, onGo: _go, connected: _connected),
              Expanded(
                child: Column(
                  children: [
                    _TopBar(
                      title: _pageTitle(),
                      parentTitle: _pageParentTitle(),
                      onBack: _pageParentBack(),
                      coreVersion: _coreVersion,
                      sourceLabel: _core.sourceLabel,
                      connected: _connected,
                      activeLabel: _powerTargetName,
                      onStatusTap: () => _go(_Page.home),
                      onModeTap: () => _switchMode(
                        settingsNotifier.value.mode == 'tun' ? 'proxy' : 'tun',
                      ),
                    ),
                    Expanded(
                      child: AnimatedSwitcher(
                        duration: const Duration(milliseconds: 300),
                        switchInCurve: Curves.easeOutCubic,
                        switchOutCurve: Curves.easeInCubic,
                        transitionBuilder: (child, animation) {
                          final rtl =
                              Directionality.of(context) == TextDirection.rtl;
                          final dx = _pageNavDir * (rtl ? -1 : 1);
                          final curved = CurvedAnimation(
                            parent: animation,
                            curve: Curves.easeOutCubic,
                          );
                          return FadeTransition(
                            opacity: animation,
                            child: SlideTransition(
                              position: Tween<Offset>(
                                begin: Offset(dx * 0.045, 0.012),
                                end: Offset.zero,
                              ).animate(curved),
                              child: ScaleTransition(
                                scale: Tween<double>(
                                  begin: 0.985,
                                  end: 1,
                                ).animate(curved),
                                child: child,
                              ),
                            ),
                          );
                        },
                        child: KeyedSubtree(
                          key: ValueKey('${_page.name}-${_engineKind ?? ''}'),
                          child: _buildBody(),
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        bottomNavigationBar: layout == _Layout.mobile
            ? _BottomBar(page: _page, onGo: _go, onMore: _showMobileMoreSheet)
            : null,
          ),
        ],
      ),
    );
  }

  Widget _buildBody() {
    final page = switch (_page) {
      _Page.home => _homePage(),
      _Page.profiles => _profilesPage(),
      _Page.builder => _builderPage(),
      _Page.engines => _enginesPage(),
      _Page.settings => _SettingsPage(core: _core),
      _Page.mtproto => _MtprotoPage(
        mixedPort: settingsNotifier.value.mixedPort,
        proxyAvailable: _tunnelProxyAvailable,
      ),
      _Page.smartRouting => _SmartRoutingPage(
        core: _core,
        connected: _connected,
        onConnected: () {
          if (!mounted) return;
          setState(() {
            _smartMode = true;
            _status = 'connected';
            _activeLabel = tr('اتصال هوشمند', 'Smart routing');
            _resetNetworkInfo();
          });
          _loadSmartMode();
          _startPolling();
        },
        onDisconnected: () {
          if (!mounted) return;
          setState(() {
            _status = 'disconnected';
            _resetNetworkInfo();
          });
          _loadSmartMode();
        },
        onBack: () {
          _loadSmartMode();
          _go(_Page.home);
        },
      ),
      _Page.engineDetail => switch (_engineKind ?? 'sing_box') {
        'sing_box' => _singBoxPage(),
        'aether' => _AetherPage(
          core: _core,
          onConnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'connected';
              _activeLabel = tr('Aether', 'Aether');
            });
            _startPolling();
          },
        ),
        'lantern' => _LanternPage(
          core: _core,
          onConnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'connected';
              _activeLabel = tr('Lantern', 'Lantern');
            });
            _startPolling();
          },
          onDisconnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'disconnected';
              _activeLabel = null;
              _stats = const StatsInfo();
            });
            _pollTimer?.cancel();
          },
        ),
        'psiphon' => _PsiphonPage(
          core: _core,
          onConnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'connected';
              _activeLabel = tr('Psiphon', 'Psiphon');
            });
            _startPolling();
          },
          onDisconnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'disconnected';
              _activeLabel = null;
              _stats = const StatsInfo();
            });
            _pollTimer?.cancel();
          },
        ),
        'proton' => _ProtonPage(
          core: _core,
          onConnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'connected';
              _activeLabel = tr('Proton VPN', 'Proton VPN');
            });
            _startPolling();
          },
          onDisconnected: () {
            if (!mounted) return;
            setState(() {
              _status = 'disconnected';
              _activeLabel = null;
              _stats = const StatsInfo();
            });
            _pollTimer?.cancel();
          },
        ),
        final kind => _engineDetailPage(kind),
      },
    };
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 1260),
        child: page,
      ),
    );
  }

  String get _powerTargetName {
    if (_busy || _connected) return _activeLabel ?? '';
    if (_smartMode) return tr('اتصال هوشمند', 'Smart Routing');
    if (_powerUsesChain) {
      return _selectedChain?.name ??
          tr('زنجیره‌ای انتخاب نشده', 'No chain selected');
    }
    return _selected?.name ?? tr('پروفایلی انتخاب نشده', 'No profile selected');
  }

  HttpClient _buildHttpClient() {
    final client = HttpClient()..connectionTimeout = const Duration(seconds: 6);
    final s = settingsNotifier.value;
    final lanternActive = _engines.any(
      (e) => e.kind == 'lantern' && e.statusState == 'connected',
    );
    if (s.mode == 'proxy' || (Platform.isAndroid && !lanternActive)) {
      client.findProxy = (_) => 'PROXY 127.0.0.1:${s.mixedPort}';
    } else {
      client.findProxy = (_) => 'DIRECT';
    }
    return client;
  }

  Future<void> _switchMode(String newMode) async {
    if (_busy) return;
    if (newMode == 'smart') {
      if (_smartMode) return;
      final cfg = await _core.loadSmartRouting();
      final nextCfg = cfg.copyWith(enabled: true);
      await _core.saveSmartRouting(nextCfg);
      if (!mounted) return;
      setState(() {
        _smartConfig = nextCfg;
        _smartMode = true;
        _resetNetworkInfo();
      });
      if (_connected) {
        await _connectSelected();
      }
      return;
    }
    final wasSmart = _smartMode;
    if (wasSmart) {
      final nextCfg = _smartConfig.copyWith(enabled: false);
      await _core.saveSmartRouting(nextCfg);
      if (!mounted) return;
      setState(() {
        _smartConfig = nextCfg;
        _smartMode = false;
      });
    }
    final current = settingsNotifier.value;
    if (current.mode == newMode) {
      if (wasSmart && _connected) {
        await _connectSelected();
      }
      return;
    }
    final next = current.copyWith(mode: newMode);
    final ok = await _core.setSettings(next);
    if (!mounted) return;
    if (!ok) {
      _showMessage(
        tr('تغییر حالت ناموفق بود', 'Could not switch connection mode'),
      );
      return;
    }
    settingsNotifier.value = next;
    setState(() {});
    if (_connected) {
      await _connectSelected();
    }
  }

  Future<void> _refreshPublicIp() async {
    if (!_connected || _ipLoading || _smartMode) return;
    final seq = _connectSeq;
    setState(() => _ipLoading = true);
    final client = _buildHttpClient();
    String? ip;
    String? loc;
    try {
      final req = await client
          .getUrl(Uri.parse('https://cloudflare.com/cdn-cgi/trace'))
          .timeout(const Duration(seconds: 6));
      final resp = await req.close().timeout(const Duration(seconds: 6));
      if (resp.statusCode == 200) {
        final body = await resp
            .transform(utf8.decoder)
            .join()
            .timeout(const Duration(seconds: 4));
        for (final line in body.split('\n')) {
          if (line.startsWith('ip=')) {
            ip = line.substring(3).trim();
          } else if (line.startsWith('loc=')) {
            loc = line.substring(4).trim();
          }
        }
      } else {
        await resp.drain<void>();
      }
    } catch (_) {}
    if (ip == null || ip.isEmpty) {
      try {
        final req = await client
            .getUrl(Uri.parse('https://api.ipify.org'))
            .timeout(const Duration(seconds: 6));
        final resp = await req.close().timeout(const Duration(seconds: 6));
        if (resp.statusCode == 200) {
          final body = await resp
              .transform(utf8.decoder)
              .join()
              .timeout(const Duration(seconds: 4));
          final candidate = body.trim();
          if (candidate.isNotEmpty && candidate.length <= 64) {
            ip = candidate;
          }
        } else {
          await resp.drain<void>();
        }
      } catch (_) {}
    }
    client.close(force: true);
    if (!mounted || seq != _connectSeq || !_connected || _smartMode) return;
    setState(() {
      _ipLoading = false;
      if (ip != null && ip.isNotEmpty) {
        _publicIp = ip;
        _ipCountry = (loc != null && loc.isNotEmpty) ? loc : null;
      }
    });
  }

  Future<void> _testSites() async {
    if (!_connected || _testingSites || _smartMode) return;
    final seq = _connectSeq;
    setState(() {
      _testingSites = true;
      _siteChecks = _siteChecks
          .map(
            (s) => s.copyWith(
              state: _SiteCheckState.checking,
              clearLatency: true,
              clearError: true,
            ),
          )
          .toList();
    });

    await Future.wait(
      List.generate(_siteChecks.length, (index) async {
        final site = _siteChecks[index];
        final client = _buildHttpClient();
        final sw = Stopwatch()..start();
        _SiteCheckState nextState = _SiteCheckState.fail;
        int? latency;
        String? err;
        try {
          final req = await client
              .getUrl(Uri.parse(site.url))
              .timeout(const Duration(seconds: 7));
          req.followRedirects = false;
          final resp = await req.close().timeout(const Duration(seconds: 7));
          sw.stop();
          await resp.drain<void>().catchError((_) {});
          if (resp.statusCode >= 200 && resp.statusCode < 400) {
            nextState = _SiteCheckState.ok;
            latency = sw.elapsedMilliseconds;
          } else {
            err = 'HTTP ${resp.statusCode}';
          }
        } on TimeoutException {
          err = tr('تایم‌اوت', 'Timeout');
        } catch (_) {
          err = tr('خطا', 'Failed');
        } finally {
          client.close(force: true);
        }
        if (!mounted || seq != _connectSeq || !_connected || _smartMode) {
          return;
        }
        setState(() {
          final copy = [..._siteChecks];
          copy[index] = copy[index].copyWith(
            state: nextState,
            latencyMs: latency,
            error: err,
          );
          _siteChecks = copy;
        });
      }),
    );

    if (!mounted || seq != _connectSeq || _smartMode) return;
    setState(() => _testingSites = false);
  }

  Widget _hero() {
    final activeRuleCount = _smartConfig.rules.where((r) => r.enabled).length;
    final routeTags = _smartMode
        ? <String>[
            tr('$activeRuleCount قانون فعال', '$activeRuleCount rules'),
            if (_smartConfig.iranianBypass) tr('بای‌پس ایرانی', 'Iran bypass'),
          ]
        : _powerUsesChain
        ? (_selectedChain?.hopLabels ?? const <String>[])
        : _selected == null
        ? const <String>[]
        : <String>[
            _engineLabel(_selected!.engine),
            if (_protocolShort(_selected!.uri).isNotEmpty)
              _protocolShort(_selected!.uri),
          ];
    return _HeroPanel(
      status: _status,
      busy: _busy,
      targetName: _powerTargetName,
      isChain: !_smartMode && _powerUsesChain,
      routeTags: routeTags,
      onPickTarget: _smartMode
          ? () => _go(_Page.smartRouting)
          : _openTargetPickerSheet,
      detail: _statusDetail,
      mode: _smartMode ? 'smart' : settingsNotifier.value.mode,
      onPower: _onPowerPressed,
      onModeChange: _switchMode,
    );
  }

  // -- خانه (داشبورد) --------------------------------------------------------

  Widget _homePage() {
    final mode = _smartMode ? 'smart' : settingsNotifier.value.mode;
    final fallbackTarget = _powerUsesChain
        ? (_selectedChain?.name ?? '')
        : (_selected?.name ?? '');
    final sessionLabel = (_activeLabel ?? '').trim().isNotEmpty
        ? _activeLabel!.trim()
        : (fallbackTarget.isNotEmpty ? fallbackTarget : _powerTargetName);
    return ListView(
      padding: _pagePad,
      physics: const BouncingScrollPhysics(
        parent: AlwaysScrollableScrollPhysics(),
      ),
      children: [
        _Reveal(child: RepaintBoundary(child: _hero())),
        AnimatedSize(
          duration: const Duration(milliseconds: 360),
          curve: Curves.easeOutCubic,
          alignment: Alignment.topCenter,
          child: _connected
              ? Padding(
                  padding: const EdgeInsets.only(top: 14),
                  child: _Reveal(
                    delay: const Duration(milliseconds: 50),
                    child: RepaintBoundary(
                      child: _ConnectedPanel(
                        stats: _stats,
                        sessionLabel: sessionLabel,
                        mode: mode,
                        publicIp: _publicIp,
                        ipCountry: _ipCountry,
                        ipLoading: _ipLoading,
                        onRefreshIp: _refreshPublicIp,
                        showNetworkChecks: !_smartMode,
                        siteChecks: _siteChecks,
                        testingSites: _testingSites,
                        onTestSites: _testSites,
                      ),
                    ),
                  ),
                )
              : const SizedBox(width: double.infinity),
        ),
        const SizedBox(height: 16),
        _Reveal(
          delay: const Duration(milliseconds: 110),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _SectionHeader(
                title: tr('دسترسی سریع', 'Quick access'),
                trailing: _PillTag(
                  '${_profiles.length} ${tr('پروفایل', 'profiles')}',
                ),
              ),
              const SizedBox(height: 10),
              _QuickActionsBar(
                onAddProfile: () => _go(_Page.profiles),
                onNewChain: () => _go(_Page.builder),
                onSmartRouting: () => _go(_Page.smartRouting),
                onAetherLab: () => _openEngine('aether'),
                onSettings: () => _go(_Page.settings),
              ),
            ],
          ),
        ),
      ],
    );
  }

  // -- پروفایل‌ها --------------------------------------------------------------

  Future<void> _reloadAllProfiles() async {
    final profiles = await _core.listProfiles();
    final aether = await _core.listAetherProfiles();
    final lantern = await _core.listLanternProfiles();
    final psiphon = await _core.listPsiphonProfiles();
    final proton = await _core.listProtonProfiles();
    final chains = await _core.listChains();
    if (!mounted) return;
    setState(() {
      _profiles = profiles;
      _aetherProfiles = aether;
      _lanternProfiles = lantern;
      _psiphonProfiles = psiphon;
      _protonProfiles = proton;
      _chains = chains;
    });
  }

  List<_UnifiedProfile> _unifiedProfiles() {
    final out = <_UnifiedProfile>[];
    for (final p in _profiles) {
      if (p.engine == 'aether' ||
          p.engine == 'lantern' ||
          p.engine == 'psiphon' ||
          p.engine == 'proton') {
        continue;
      }
      out.add(
        _UnifiedProfile(
          engine: p.engine,
          id: p.id,
          name: p.name,
          subtitle: [
            _engineLabel(p.engine),
            if (p.server.isNotEmpty) p.server,
            if (p.source.isNotEmpty) _sourceTitle(p.source),
          ].join(' · '),
          protocol: _protocolShort(p.uri),
          target: p,
          latencyMs: p.latencyMs,
          singBox: p,
        ),
      );
    }
    for (final a in _aetherProfiles) {
      final proto = a.str('protocol').trim().isEmpty
          ? 'masque'
          : a.str('protocol').trim();
      final trans = a.str('transport').trim().isEmpty
          ? 'h3'
          : a.str('transport').trim();
      final scan = a.str('scan').trim().isEmpty
          ? 'balanced'
          : a.str('scan').trim();
      final smart = a.flag('smart_fallback') || scan == 'smart';
      final protoLabel = proto == 'wg'
          ? 'WG'
          : '${proto.toUpperCase()}·${trans.toUpperCase()}';
      final sniRaw = a.str('masque_sni').trim();
      final sni = sniRaw.isEmpty ? '' : sniRaw.split(',').first.trim();
      final parts = <String>['Aether · $protoLabel'];
      if (smart) {
        parts.add(tr('هوشمند', 'Smart'));
      } else if (scan != 'balanced') {
        parts.add(scan);
      }
      if (sni.isNotEmpty) parts.add(sni);
      final name = a.name.trim().isEmpty ? 'Aether' : a.name.trim();
      final target = ProfileInfo(
        id: 'aether:${a.id}',
        name: name,
        engine: 'aether',
        server: smart ? tr('هوشمند', 'Smart') : protoLabel,
        uri: 'aether://${a.id}',
      );
      out.add(
        _UnifiedProfile(
          engine: 'aether',
          id: a.id,
          name: name,
          subtitle: parts.join(' · '),
          protocol: smart ? 'SMART' : proto.toUpperCase(),
          target: target,
          aether: a,
        ),
      );
    }
    for (final l in _lanternProfiles) {
      final tag = l.str('tag').trim();
      final smart = tag.isEmpty || tag == 'auto' || tag == 'smart';
      final name = l.name.trim().isEmpty ? 'Lantern' : l.name.trim();
      final target = ProfileInfo(
        id: 'lantern:${l.id}',
        name: name,
        engine: 'lantern',
        server: smart ? tr('هوشمند', 'Smart') : tag,
        uri: 'lantern://${l.id}',
      );
      out.add(
        _UnifiedProfile(
          engine: 'lantern',
          id: l.id,
          name: name,
          subtitle: smart
              ? tr('Lantern · مسیریابی هوشمند', 'Lantern · Smart routing')
              : 'Lantern · $tag',
          protocol: smart ? 'SMART' : 'SERVER',
          target: target,
          lantern: l,
        ),
      );
    }
    for (final p in _psiphonProfiles) {
      final region = p.str('egress_region').trim().toUpperCase();
      final isAuto = region.isEmpty || region == 'AUTO';
      final name = p.name.trim().isEmpty ? 'Psiphon' : p.name.trim();
      final target = ProfileInfo(
        id: 'psiphon:${p.id}',
        name: name,
        engine: 'psiphon',
        server: isAuto ? tr('انتخاب خودکار', 'Auto') : region,
        uri: 'psiphon://${p.id}',
      );
      out.add(
        _UnifiedProfile(
          engine: 'psiphon',
          id: p.id,
          name: name,
          subtitle: isAuto
              ? tr('Psiphon · انتخاب خودکار', 'Psiphon · Auto')
              : 'Psiphon · ${tr('خروجی', 'Egress')} $region',
          protocol: isAuto ? 'AUTO' : 'PSIPHON',
          target: target,
          psiphon: p,
        ),
      );
    }
    for (final p in _protonProfiles) {
      final serverId = p.str('server_id').trim();
      final accountId = p.str('account_id').trim();
      final name = p.name.trim().isEmpty ? 'Proton VPN' : p.name.trim();
      final target = ProfileInfo(
        id: 'proton:${p.id}',
        name: name,
        engine: 'proton',
        server: serverId.isNotEmpty ? serverId : tr('انتخاب خودکار', 'Auto'),
        uri: 'proton://${p.id}',
      );
      final details = <String>['Proton VPN · WG'];
      if (serverId.isNotEmpty) details.add(serverId);
      if (accountId.isNotEmpty)
        details.add(tr('حساب اختصاصی', 'pinned account'));
      final upstream = p.str('upstream_proxy_url').trim();
      if (upstream.isNotEmpty) details.add(tr('حامل TCP', 'TCP underlay'));
      out.add(
        _UnifiedProfile(
          engine: 'proton',
          id: p.id,
          name: name,
          subtitle: details.join(' · '),
          protocol: 'WG',
          target: target,
          proton: p,
        ),
      );
    }
    return out;
  }

  bool _isUnifiedSelected(_UnifiedProfile u) {
    if (_powerUsesChain || _selected == null) return false;
    final sel = _selected!;
    if (sel.id == u.target.id) return true;
    if (sel.uri.isNotEmpty && sel.uri == u.target.uri) return true;
    if (sel.engine == u.engine && sel.uri.isNotEmpty) {
      final lower = sel.uri.toLowerCase();
      final prefix = '${u.engine}://';
      if (lower.startsWith(prefix)) {
        final id = lower
            .substring(prefix.length)
            .split('#')
            .first
            .split('?')
            .first
            .trim();
        if (id == u.id) return true;
        if (u.engine == 'lantern' &&
            (id == 'auto' || id == 'smart' || id.isEmpty) &&
            (u.id == 'smart' || u.id == 'auto')) {
          return true;
        }
      }
    }
    return false;
  }

  Future<void> _showAddProfileSheet() async {
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: _panel,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(26)),
        side: BorderSide(color: _stroke),
      ),
      builder: (ctx) {
        return Padding(
          padding: EdgeInsets.only(bottom: MediaQuery.viewInsetsOf(ctx).bottom),
          child: SafeArea(
            top: false,
            child: SingleChildScrollView(
              padding: const EdgeInsets.fromLTRB(18, 12, 18, 20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Center(
                    child: Container(
                      width: 38,
                      height: 4,
                      decoration: BoxDecoration(
                        color: _stroke,
                        borderRadius: BorderRadius.circular(999),
                      ),
                    ),
                  ),
                  const SizedBox(height: 14),
                  Row(
                    children: [
                      Container(
                        width: 36,
                        height: 36,
                        decoration: BoxDecoration(
                          color: _accent.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(11),
                          border: Border.all(
                            color: _accent.withValues(alpha: 0.25),
                          ),
                        ),
                        child: Icon(
                          Icons.add_rounded,
                          color: _accent,
                          size: 20,
                        ),
                      ),
                      const SizedBox(width: 11),
                      Expanded(
                        child: Text(
                          tr('افزودن پروفایل جدید', 'Add new profile'),
                          style: const TextStyle(
                            fontFamily: 'Arad',
                            fontSize: 15.5,
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 14),
                  TextField(
                    controller: _uriController,
                    textDirection: TextDirection.ltr,
                    textAlign: TextAlign.left,
                    decoration: InputDecoration(
                      hintText:
                          'gozar://…  ·  vless://…  ·  xray://…  ·  چند لینک/سابسکریپشن',
                      prefixIcon: const Icon(Icons.link_rounded, size: 18),
                      suffixIcon: IconButton(
                        tooltip: tr('چسباندن و افزودن', 'Paste & add'),
                        icon: const Icon(Icons.content_paste_rounded, size: 18),
                        onPressed: () {
                          Navigator.pop(ctx);
                          _pasteFromClipboard();
                        },
                      ),
                    ),
                    onSubmitted: (_) {
                      Navigator.pop(ctx);
                      _addProfile();
                    },
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      Expanded(
                        child: FilledButton.icon(
                          onPressed: () {
                            Navigator.pop(ctx);
                            _addProfile();
                          },
                          icon: const Icon(Icons.add_rounded, size: 18),
                          label: Text(tr('افزودن از لینک', 'Add from link')),
                        ),
                      ),
                      const SizedBox(width: 8),
                      OutlinedButton.icon(
                        onPressed: () {
                          Navigator.pop(ctx);
                          _scanQrAndImport();
                        },
                        icon: const Icon(
                          Icons.qr_code_scanner_rounded,
                          size: 18,
                        ),
                        label: Text(tr('اسکن QR', 'Scan QR')),
                      ),
                    ],
                  ),
                  const SizedBox(height: 18),
                  Text(
                    tr(
                      'یا ساخت پروفایل برای هسته‌ی دیگر',
                      'Or create a profile for another engine',
                    ),
                    style: const TextStyle(
                      color: _textDim,
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 10),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      for (final item in const [
                        ('sing_box', 'sing-box'),
                        ('aether', 'Aether'),
                        ('lantern', 'Lantern'),
                        ('psiphon', 'Psiphon'),
                        ('proton', 'Proton VPN'),
                      ])
                        _QuickChip(
                          icon: _engineIcon(item.$1),
                          label: tr('${item.$2} جدید', 'New ${item.$2}'),
                          selected: false,
                          onTap: () {
                            Navigator.pop(ctx);
                            _createProfileForEngine(item.$1);
                          },
                        ),
                      _QuickChip(
                        icon: Icons.add_link_rounded,
                        label: tr('زنجیره جدید', 'New chain'),
                        selected: false,
                        onTap: () {
                          Navigator.pop(ctx);
                          _go(_Page.builder);
                        },
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }

  Future<void> _createProfileForEngine(String engine) async {
    if (engine == 'sing_box') {
      await _openProfileForm(null);
      return;
    }
    if (engine == 'aether') {
      final saved = await showDialog<AetherProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _AetherFormDialog(core: _core, existing: null),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      setState(() {
        _selected = ProfileInfo(
          id: 'aether:${saved.id}',
          name: saved.name,
          engine: 'aether',
          server: '',
          uri: 'aether://${saved.id}',
        );
        _powerUsesChain = false;
      });
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (engine == 'lantern') {
      final saved = await showDialog<LanternProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) =>
            _LanternFormDialog(core: _core, existing: null, servers: const []),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      setState(() {
        _selected = ProfileInfo(
          id: 'lantern:${saved.id}',
          name: saved.name,
          engine: 'lantern',
          server: '',
          uri: 'lantern://${saved.id}',
        );
        _powerUsesChain = false;
      });
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (engine == 'psiphon') {
      final saved = await showDialog<PsiphonProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _PsiphonFormDialog(core: _core, existing: null),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      setState(() {
        _selected = ProfileInfo(
          id: 'psiphon:${saved.id}',
          name: saved.name,
          engine: 'psiphon',
          server: '',
          uri: 'psiphon://${saved.id}',
        );
        _powerUsesChain = false;
      });
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (engine == 'proton') {
      List<ProtonAccountInfo> accounts = const [];
      try {
        accounts = await _core.protonAccountList();
      } catch (_) {}
      if (!mounted) return;
      final saved = await showDialog<ProtonProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _ProtonProfileDialog(
          core: _core,
          existing: null,
          accounts: accounts,
        ),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      setState(() {
        _selected = ProfileInfo(
          id: 'proton:${saved.id}',
          name: saved.name,
          engine: 'proton',
          server: '',
          uri: 'proton://${saved.id}',
        );
        _powerUsesChain = false;
      });
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
    }
  }

  Future<void> _editUnifiedProfile(_UnifiedProfile u) async {
    if (u.singBox != null) {
      await _openProfileForm(u.singBox);
      return;
    }
    if (u.aether != null) {
      final saved = await showDialog<AetherProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _AetherFormDialog(core: _core, existing: u.aether),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (u.lantern != null) {
      final saved = await showDialog<LanternProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _LanternFormDialog(
          core: _core,
          existing: u.lantern,
          servers: const [],
        ),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (u.psiphon != null) {
      final saved = await showDialog<PsiphonProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _PsiphonFormDialog(core: _core, existing: u.psiphon),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
      return;
    }
    if (u.proton != null) {
      List<ProtonAccountInfo> accounts = const [];
      try {
        accounts = await _core.protonAccountList();
      } catch (_) {}
      if (!mounted) return;
      final saved = await showDialog<ProtonProfileInfo>(
        context: context,
        barrierDismissible: false,
        builder: (_) => _ProtonProfileDialog(
          core: _core,
          existing: u.proton,
          accounts: accounts,
        ),
      );
      if (saved == null || !mounted) return;
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage('${tr('ذخیره شد', 'Saved')}: ${saved.name}');
    }
  }

  Future<void> _deleteUnifiedProfile(_UnifiedProfile u) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(tr('حذف پروفایل؟', 'Delete profile?')),
        content: Text(
          '${u.name}\n${_engineLabel(u.engine)}',
          style: const TextStyle(height: 1.5),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(tr('لغو', 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: FilledButton.styleFrom(backgroundColor: _red),
            child: Text(tr('حذف', 'Delete')),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    bool done = false;
    if (u.singBox != null) {
      done = await _core.deleteProfile(u.id);
    } else if (u.aether != null) {
      done = await _core.deleteAetherProfile(u.id);
    } else if (u.lantern != null) {
      done = await _core.deleteLanternProfile(u.id);
    } else if (u.psiphon != null) {
      done = await _core.deletePsiphonProfile(u.id);
    } else if (u.proton != null) {
      done = await _core.deleteProtonProfile(u.id);
    }
    if (!mounted) return;
    if (done) {
      if (_favoriteOrder.remove('p:${u.id}')) {
        unawaited(_saveAppPrefs());
      }
      if (_isUnifiedSelected(u)) {
        _selected = null;
      }
      await _reloadAllProfiles();
      if (!mounted) return;
      _showMessage(tr('پروفایل حذف شد', 'Profile deleted'));
    } else {
      _showMessage(tr('حذف ناموفق بود', 'Could not delete profile'));
    }
  }

  Widget _subscriptionsSection() {
    final compact = MediaQuery.sizeOf(context).width < 600;
    var totalSubProfiles = 0;
    for (final sub in builtInSubscriptions) {
      final raw = _subscriptionStates[sub.id];
      final st = raw is Map ? raw : const {};
      final stored = (st['count'] as num?)?.toInt() ?? 0;
      final actual = _profiles.where((p) => p.source == sub.id).length;
      totalSubProfiles += actual > 0 ? actual : stored;
    }
    final busyCount = _subscriptionBusy.length;
    final subtitle = busyCount > 0
        ? tr('در حال به‌روزرسانی…', 'Updating…')
        : tr(
            '$totalSubProfiles کانفیگ آماده · به‌روزرسانی خودکار هر ۶ ساعت',
            '$totalSubProfiles profiles ready · auto-updates every 6 hours',
          );
    return Container(
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.55),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: _strokeSoft),
      ),
      child: Column(
        children: [
          Material(
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(18),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: () => setState(
                () => _subscriptionsExpanded = !_subscriptionsExpanded,
              ),
              child: Padding(
                padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
                child: Row(
                  children: [
                    Container(
                      width: 34,
                      height: 34,
                      decoration: BoxDecoration(
                        color: _accent.withValues(alpha: 0.14),
                        borderRadius: BorderRadius.circular(11),
                        border: Border.all(
                          color: _accent.withValues(alpha: 0.26),
                        ),
                      ),
                      child: busyCount > 0
                          ? const Padding(
                              padding: EdgeInsets.all(9),
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : Icon(
                              Icons.cloud_sync_rounded,
                              color: _accent,
                              size: 18,
                            ),
                    ),
                    const SizedBox(width: 11),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            tr('سابسکریپشن‌ها', 'Subscriptions'),
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontWeight: FontWeight.w700,
                              fontSize: 13.5,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            subtitle,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              color: _textDim,
                              fontSize: 10.5,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    Text(
                      _subscriptionsExpanded
                          ? tr('بستن', 'Close')
                          : tr('مدیریت', 'Manage'),
                      style: TextStyle(
                        fontFamily: 'Peyda',
                        color: _accent,
                        fontSize: 11,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    const SizedBox(width: 2),
                    Icon(
                      _subscriptionsExpanded
                          ? Icons.expand_less_rounded
                          : Icons.expand_more_rounded,
                      size: 20,
                      color: _accent,
                    ),
                  ],
                ),
              ),
            ),
          ),
          if (_subscriptionsExpanded)
            Padding(
              padding: EdgeInsets.fromLTRB(
                compact ? 10 : 12,
                2,
                compact ? 10 : 12,
                compact ? 10 : 12,
              ),
              child: Column(
                children: [
                  for (var i = 0; i < builtInSubscriptions.length; i++) ...[
                    _subscriptionCard(builtInSubscriptions[i], compact),
                    if (i != builtInSubscriptions.length - 1)
                      const SizedBox(height: 10),
                  ],
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _subscriptionCard(BuiltInSubscription sub, bool compact) {
    final busy = _subscriptionBusy.contains(sub.id);
    final pinging = _subscriptionPinging.contains(sub.id);
    final raw = _subscriptionStates[sub.id];
    final st = raw is Map ? raw : const {};
    final lastUpdated = (st['last_updated'] as num?)?.toInt() ?? 0;
    final storedCount = (st['count'] as num?)?.toInt() ?? 0;
    final actualCount = _profiles.where((p) => p.source == sub.id).length;
    final count = actualCount > 0 ? actualCount : storedCount;
    final filtering = _profilesSourceFilter == sub.id;
    final accent = sub.id == 'patterniha'
        ? const Color(0xFFF472B6)
        : const Color(0xFF34D399);
    final status = busy
        ? tr('در حال دریافت و به‌روزرسانی…', 'Fetching & updating…')
        : '${tr('$count کانفیگ', '$count profiles')} · ${_agoLabel(lastUpdated)}';
    return Container(
      padding: EdgeInsets.all(compact ? 12 : 14),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: filtering ? accent.withValues(alpha: 0.55) : _strokeSoft,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Container(
                width: 36,
                height: 36,
                decoration: BoxDecoration(
                  color: accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: accent.withValues(alpha: 0.3)),
                ),
                child: Icon(
                  sub.id == 'patterniha'
                      ? Icons.bolt_rounded
                      : Icons.auto_awesome_motion_rounded,
                  color: accent,
                  size: 19,
                ),
              ),
              const SizedBox(width: 11),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      sub.title,
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontWeight: FontWeight.w700,
                        fontSize: 14,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      status,
                      style: const TextStyle(
                        color: _textDim,
                        fontSize: 11,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Text(
            _uiFa ? sub.subtitleFa : sub.subtitleEn,
            style: const TextStyle(color: _textDim, fontSize: 10.5, height: 1.35),
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              FilledButton.icon(
                onPressed: busy ? null : () => _refreshSubscription(sub.id),
                style: FilledButton.styleFrom(
                  minimumSize: const Size(0, 38),
                  padding: const EdgeInsets.symmetric(horizontal: 13),
                ),
                icon: busy
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.refresh_rounded, size: 17),
                label: Text(
                  busy
                      ? tr('به‌روزرسانی…', 'Updating…')
                      : tr('به‌روزرسانی', 'Update'),
                ),
              ),
              OutlinedButton.icon(
                onPressed: (count == 0 || pinging || busy)
                    ? null
                    : () => _pingSubscriptionProfiles(sub.id),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(0, 38),
                  padding: const EdgeInsets.symmetric(horizontal: 13),
                ),
                icon: pinging
                    ? const SizedBox(
                        width: 14,
                        height: 14,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.network_ping_rounded, size: 17),
                label: Text(
                  pinging
                      ? tr('در حال پینگ…', 'Pinging…')
                      : tr('پینگ همه', 'Ping all'),
                ),
              ),
              if (count > 0)
                TextButton.icon(
                  onPressed: () => setState(() {
                    _profilesSourceFilter = filtering ? '' : sub.id;
                    if (!filtering) _profilesEngineFilter = 'all';
                  }),
                  icon: Icon(
                    filtering
                        ? Icons.filter_alt_off_rounded
                        : Icons.filter_alt_rounded,
                    size: 17,
                  ),
                  label: Text(
                    filtering
                        ? tr('نمایش همه', 'Show all')
                        : tr('نمایش کانفیگ‌ها', 'Show profiles'),
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _profilesPage() {
    final all = _unifiedProfiles();
    final q = _profilesQuery.trim().toLowerCase();
    final counts = <String, int>{
      'all': all.length + _chains.length,
      'chains': _chains.length,
      'sing_box': all.where((u) => u.engine == 'sing_box').length,
      'xray': all.where((u) => u.engine == 'xray').length,
      'aether': all.where((u) => u.engine == 'aether').length,
      'lantern': all.where((u) => u.engine == 'lantern').length,
      'psiphon': all.where((u) => u.engine == 'psiphon').length,
      'proton': all.where((u) => u.engine == 'proton').length,
    };
    final showChains =
        _profilesEngineFilter == 'all' || _profilesEngineFilter == 'chains';
    final showProfiles = _profilesEngineFilter != 'chains';
    final filtered = showProfiles
        ? all.where((u) {
            if (_profilesEngineFilter != 'all' &&
                u.engine != _profilesEngineFilter) {
              return false;
            }
            if (_profilesSourceFilter.isNotEmpty &&
                u.singBox?.source != _profilesSourceFilter) {
              return false;
            }
            if (q.isEmpty) return true;
            return u.name.toLowerCase().contains(q) ||
                u.subtitle.toLowerCase().contains(q) ||
                u.protocol.toLowerCase().contains(q) ||
                _engineLabel(u.engine).toLowerCase().contains(q);
          }).toList()
        : <_UnifiedProfile>[];
    final filteredChains = showChains
        ? _chains.where((c) {
            if (q.isEmpty) return true;
            return c.name.toLowerCase().contains(q) ||
                c.hopLabels.join(' ').toLowerCase().contains(q) ||
                c.uris.join(' ').toLowerCase().contains(q);
          }).toList()
        : <ChainInfo>[];
    final compact = MediaQuery.sizeOf(context).width < 600;
    final nothingAtAll = all.isEmpty && _chains.isEmpty;
    final hasVisible =
        filtered.isNotEmpty || (showChains && filteredChains.isNotEmpty);

    // Keep Patterniha / Mahsa / manual profiles in separate sections.
    String groupOf(_UnifiedProfile u) => u.singBox?.source ?? '';
    final grouped = <String, List<_UnifiedProfile>>{};
    for (final u in filtered) {
      (grouped[groupOf(u)] ??= <_UnifiedProfile>[]).add(u);
    }
    // Patterniha / Mahsa: bring the lowest-latency profiles to the top
    // automatically after ping tests; unpinged profiles stay below in their
    // original order.
    final originalRank = <String, int>{
      for (var i = 0; i < filtered.length; i++) filtered[i].key: i,
    };
    for (final entry in grouped.entries) {
      if (entry.key != 'patterniha' && entry.key != 'mahsa') continue;
      entry.value.sort((a, b) {
        final la = a.latencyMs;
        final lb = b.latencyMs;
        if (la != null && lb != null) {
          final c = la.compareTo(lb);
          if (c != 0) return c;
        } else if (la != null) {
          return -1;
        } else if (lb != null) {
          return 1;
        }
        return (originalRank[a.key] ?? 0).compareTo(originalRank[b.key] ?? 0);
      });
    }
    const groupOrderBase = ['patterniha', 'mahsa', ''];
    final groupOrder = <String>[
      for (final g in groupOrderBase)
        if (grouped.containsKey(g)) g,
      for (final g in grouped.keys)
        if (!groupOrderBase.contains(g)) g,
    ];
    String groupTitle(String g) => switch (g) {
      'patterniha' => 'Patterniha',
      'mahsa' => 'Mahsa',
      '' => tr('دستی و سایر هسته‌ها', 'Manual & other engines'),
      _ => _sourceTitle(g),
    };
    final availWidth = MediaQuery.sizeOf(context).width - _pagePad.horizontal;
    final cols = availWidth >= 940 ? 2 : 1;
    // Flatten groups into lazy rows: a header row plus card rows.
    final rows = <(String?, List<_UnifiedProfile>?)>[];
    for (final g in groupOrder) {
      rows.add((g, null));
      if (q.isEmpty && _collapsedProfileGroups.contains(g)) continue;
      final items = grouped[g]!;
      for (var i = 0; i < items.length; i += cols) {
        rows.add((null, items.sublist(i, (i + cols).clamp(0, items.length))));
      }
    }

    Widget countBadge(int n) => Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.7),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: _strokeSoft),
      ),
      child: Text(
        '$n',
        style: const TextStyle(
          color: _textDim,
          fontSize: 10.5,
          fontWeight: FontWeight.w700,
        ),
      ),
    );

    Widget buildCard(_UnifiedProfile u) => KeyedSubtree(
      key: ValueKey(u.key),
      child: _UnifiedProfileCard(
        profile: u,
        selected: _isUnifiedSelected(u),
        connected: _connected && _isUnifiedSelected(u),
        starred: _isProfileFavorite(u.target),
        onToggleStar: () => _toggleFavoriteKey(_profileFavKey(u.target)),
        pinging: u.singBox != null && _pinging.contains(u.id),
        onSelect: () => setState(() {
          _selected = u.target;
          _powerUsesChain = false;
        }),
        onConnect: () {
          setState(() {
            _selected = u.target;
            _powerUsesChain = false;
            _page = _Page.home;
          });
          _connectSelected();
        },
        onPing: u.singBox == null ? null : () => _ping(0, u.singBox!),
        onCopy: u.singBox == null || u.singBox!.uri.isEmpty
            ? null
            : () => _copyProfileUri(u.singBox!),
        onShare: () => _shareUnifiedProfile(u),
        onEdit: () => _editUnifiedProfile(u),
        onDelete: () => _deleteUnifiedProfile(u),
        onOpenEngine: () => _openEngine(u.engine),
      ),
    );

    Widget buildChainCard(ChainInfo c) => _ChainCard(
      chain: c,
      selected: _isChainSelected(c),
      starred: _isChainFavorite(c),
      onToggleStar: () => _toggleFavoriteKey(_chainFavKey(c)),
      onSelect: () => setState(() {
        _selectedChain = c;
        _powerUsesChain = true;
      }),
      onConnect: () {
        setState(() {
          _selectedChain = c;
          _powerUsesChain = true;
          _page = _Page.home;
        });
        _connectSelected();
      },
      onShare: () => _shareChain(c),
      onEdit: () => _openBuilderForEdit(c),
      onDelete: () => _deleteChain(c),
    );

    Widget filterChip(String id, String label, IconData icon) {
      final selected = _profilesEngineFilter == id;
      final tint = (id == 'all' || id == 'chains')
          ? _accent
          : _engineColor(id);
      return Padding(
        padding: const EdgeInsetsDirectional.only(end: 8),
        child: Material(
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(13),
          clipBehavior: Clip.antiAlias,
          child: InkWell(
            borderRadius: BorderRadius.circular(13),
            onTap: () => setState(() => _profilesEngineFilter = id),
            child: AnimatedContainer(
              duration: const Duration(milliseconds: 150),
              padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 8),
              decoration: BoxDecoration(
                color: selected
                    ? tint.withValues(alpha: 0.18)
                    : _panel.withValues(alpha: 0.6),
                borderRadius: BorderRadius.circular(13),
                border: Border.all(
                  color: selected
                      ? tint.withValues(alpha: 0.5)
                      : _strokeSoft,
                ),
              ),
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Icon(icon, size: 15, color: selected ? tint : _textDim),
                  const SizedBox(width: 6),
                  Text(
                    label,
                    style: TextStyle(
                      fontFamily: 'Peyda',
                      fontSize: 11.5,
                      fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                      color: selected ? Colors.white : _textDim,
                    ),
                  ),
                  const SizedBox(width: 6),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 5,
                      vertical: 1,
                    ),
                    decoration: BoxDecoration(
                      color: selected
                          ? tint.withValues(alpha: 0.24)
                          : _panel2.withValues(alpha: 0.75),
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      '${counts[id] ?? 0}',
                      style: TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 9.5,
                        fontWeight: FontWeight.w700,
                        color: selected ? tint : _textDim,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      );
    }

    Widget buildGroupHeader(String g) {
      final collapsed =
          q.isEmpty && _collapsedProfileGroups.contains(g);
      final canPingGroup = g == 'patterniha' || g == 'mahsa';
      final groupBusy =
          _subscriptionBusy.contains(g) || _subscriptionPinging.contains(g);
      final groupPinging = _subscriptionPinging.contains(g);
      final dotColor = g == 'patterniha'
          ? const Color(0xFFF472B6)
          : g == 'mahsa'
          ? const Color(0xFF34D399)
          : _accent;
      return Padding(
        padding: const EdgeInsets.only(top: 8, bottom: 10),
        child: Row(
          children: [
            Expanded(
              child: Material(
                color: Colors.transparent,
                borderRadius: BorderRadius.circular(12),
                clipBehavior: Clip.antiAlias,
                child: InkWell(
                  borderRadius: BorderRadius.circular(12),
                  onTap: () => setState(() {
                    if (q.isNotEmpty) return;
                    if (!_collapsedProfileGroups.remove(g)) {
                      _collapsedProfileGroups.add(g);
                    }
                  }),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(vertical: 5),
                    child: Row(
                      children: [
                        AnimatedRotation(
                          turns: collapsed ? -0.25 : 0,
                          duration: const Duration(milliseconds: 150),
                          child: Icon(
                            Icons.expand_more_rounded,
                            size: 20,
                            color: _textDim,
                          ),
                        ),
                        const SizedBox(width: 4),
                        Container(
                          width: 3,
                          height: 16,
                          decoration: BoxDecoration(
                            color: dotColor,
                            borderRadius: BorderRadius.circular(999),
                          ),
                        ),
                        const SizedBox(width: 9),
                        Expanded(
                          child: Text(
                            groupTitle(g),
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontWeight: FontWeight.w700,
                              fontSize: 14.5,
                              letterSpacing: -0.1,
                            ),
                          ),
                        ),
                        const SizedBox(width: 8),
                        countBadge(grouped[g]!.length),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            if (canPingGroup) ...[
              const SizedBox(width: 6),
              TextButton.icon(
                onPressed: groupBusy
                    ? null
                    : () => _pingSubscriptionProfiles(g),
                style: TextButton.styleFrom(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 8,
                    vertical: 4,
                  ),
                  minimumSize: const Size(0, 34),
                  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  textStyle: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                icon: groupPinging
                    ? const SizedBox(
                        width: 13,
                        height: 13,
                        child: CircularProgressIndicator(strokeWidth: 2),
                      )
                    : const Icon(Icons.network_ping_rounded, size: 15),
                label: Text(
                  groupPinging
                      ? tr('در حال پینگ…', 'Pinging…')
                      : tr('پینگ همه', 'Ping all'),
                ),
              ),
            ],
          ],
        ),
      );
    }

    return CustomScrollView(
      slivers: [
        SliverPadding(
          padding: EdgeInsets.fromLTRB(_pagePad.left, _pagePad.top, _pagePad.right, 0),
          sliver: SliverList.list(
            children: [
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _profilesSearchCtrl,
                      textInputAction: TextInputAction.search,
                      decoration: InputDecoration(
                        isDense: true,
                        hintText: tr(
                          'جستجو در پروفایل‌ها و زنجیره‌ها…',
                          'Search profiles & chains…',
                        ),
                        prefixIcon: const Icon(Icons.search_rounded, size: 19),
                        suffixIcon: _profilesQuery.isEmpty
                            ? null
                            : IconButton(
                                tooltip: tr('پاک کردن', 'Clear'),
                                icon: const Icon(Icons.close_rounded, size: 17),
                                onPressed: () {
                                  _profilesSearchCtrl.clear();
                                  setState(() => _profilesQuery = '');
                                },
                              ),
                      ),
                      onChanged: (v) => setState(() => _profilesQuery = v),
                    ),
                  ),
                  const SizedBox(width: 10),
                  FilledButton.icon(
                    onPressed: _showAddProfileSheet,
                    style: FilledButton.styleFrom(
                      minimumSize: const Size(0, 46),
                      padding: EdgeInsets.symmetric(horizontal: compact ? 13 : 17),
                    ),
                    icon: const Icon(Icons.add_rounded, size: 19),
                    label: Text(
                      compact
                          ? tr('افزودن', 'Add')
                          : tr('پروفایل جدید', 'New profile'),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              _subscriptionsSection(),
              const SizedBox(height: 10),
              SizedBox(
                height: 36,
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  clipBehavior: Clip.none,
                  child: Row(
                    children: [
                      filterChip('all', tr('همه', 'All'), Icons.grid_view_rounded),
                      filterChip('chains', tr('زنجیره‌ها', 'Chains'), Icons.link_rounded),
                      filterChip('sing_box', 'sing-box', _engineIcon('sing_box')),
                      filterChip('xray', 'Xray', _engineIcon('xray')),
                      filterChip('aether', 'Aether', _engineIcon('aether')),
                      filterChip('lantern', 'Lantern', _engineIcon('lantern')),
                      filterChip('psiphon', 'Psiphon', _engineIcon('psiphon')),
                      filterChip('proton', 'Proton', _engineIcon('proton')),
                      if (_profilesSourceFilter.isNotEmpty)
                        Padding(
                          padding: const EdgeInsetsDirectional.only(end: 8),
                          child: Material(
                            color: Colors.transparent,
                            borderRadius: BorderRadius.circular(13),
                            clipBehavior: Clip.antiAlias,
                            child: InkWell(
                              borderRadius: BorderRadius.circular(13),
                              onTap: () => setState(
                                () => _profilesSourceFilter = '',
                              ),
                              child: Container(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 10,
                                  vertical: 8,
                                ),
                                decoration: BoxDecoration(
                                  color: _accent.withValues(alpha: 0.18),
                                  borderRadius: BorderRadius.circular(13),
                                  border: Border.all(
                                    color: _accent.withValues(alpha: 0.5),
                                  ),
                                ),
                                child: Row(
                                  mainAxisSize: MainAxisSize.min,
                                  children: [
                                    Icon(
                                      Icons.filter_alt_rounded,
                                      size: 14,
                                      color: _accent,
                                    ),
                                    const SizedBox(width: 5),
                                    Text(
                                      _sourceTitle(_profilesSourceFilter),
                                      style: const TextStyle(
                                        fontFamily: 'Peyda',
                                        fontSize: 11.5,
                                        fontWeight: FontWeight.w600,
                                        color: Colors.white,
                                      ),
                                    ),
                                    const SizedBox(width: 4),
                                    Icon(
                                      Icons.close_rounded,
                                      size: 14,
                                      color: _accent,
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 6),
            ],
          ),
        ),
        if (nothingAtAll)
          SliverToBoxAdapter(
            child: Padding(
              padding: EdgeInsets.fromLTRB(_pagePad.left, 0, _pagePad.right, 0),
              child: _EmptyState(
                icon: Icons.vpn_key_off_outlined,
                title: tr(
                  'هنوز پروفایل یا زنجیره‌ای نیست',
                  'No profiles or chains yet',
                ),
                subtitle: tr(
                  'با دکمه‌ی «افزودن» یک لینک وارد کن یا برای هر هسته پروفایل یا زنجیره بساز.',
                  'Use “Add” to import a link or create a profile or chain for any engine.',
                ),
              ),
            ),
          )
        else if (!hasVisible)
          SliverToBoxAdapter(
            child: Padding(
              padding: EdgeInsets.fromLTRB(_pagePad.left, 0, _pagePad.right, 0),
              child:
                  _profilesEngineFilter == 'chains' && _chains.isEmpty
                  ? _EmptyState(
                      icon: Icons.link_off_rounded,
                      title: tr('هنوز زنجیره‌ای نساختی', 'No chains yet'),
                      subtitle: tr(
                        'از دکمه‌ی «ساخت زنجیره» اولین زنجیره‌ات را بساز.',
                        'Use “Build chain” to create your first chain.',
                      ),
                    )
                  : _profilesEngineFilter == 'chains'
                  ? _EmptyState(
                      icon: Icons.search_off_rounded,
                      title: tr(
                        'زنجیره‌ای با این جستجو پیدا نشد',
                        'No matching chains',
                      ),
                      subtitle: tr(
                        'عبارت جستجو را عوض کن یا فیلتر را روی «همه» بگذار.',
                        'Try another search query or switch the filter to All.',
                      ),
                    )
                  : all.isEmpty
                  ? _EmptyState(
                      icon: Icons.vpn_key_off_outlined,
                      title: tr('هنوز پروفایلی نیست', 'No profiles yet'),
                      subtitle: tr(
                        'با دکمه‌ی «افزودن» یک لینک وارد کن یا برای هر هسته پروفایل بساز.',
                        'Use “Add” to import a link or create a profile for any engine.',
                      ),
                    )
                  : _EmptyState(
                      icon: Icons.search_off_rounded,
                      title: tr('پروفایل یا زنجیره‌ای پیدا نشد', 'Nothing matches'),
                      subtitle: tr(
                        'عبارت جستجو یا فیلتر موتور را عوض کن.',
                        'Try clearing the search query or switching the filter.',
                      ),
                    ),
            ),
          )
        else ...[
          if (showChains && filteredChains.isNotEmpty)
            SliverToBoxAdapter(
              child: Padding(
                padding: EdgeInsets.fromLTRB(_pagePad.left, 0, _pagePad.right, 0),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    _SectionHeader(
                      title: tr('زنجیره‌ها', 'Chains'),
                      trailing: Row(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          countBadge(filteredChains.length),
                          const SizedBox(width: 6),
                          TextButton.icon(
                            onPressed: () => _go(_Page.builder),
                            style: TextButton.styleFrom(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 6,
                              ),
                              minimumSize: const Size(0, 34),
                              tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                            ),
                            icon: const Icon(Icons.add_link_rounded, size: 17),
                            label: Text(tr('ساخت زنجیره', 'Build chain')),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 10),
                    LayoutBuilder(
                      builder: (context, c) {
                        if (c.maxWidth < 940) {
                          return Column(
                            children: [
                              for (final chain in filteredChains)
                                buildChainCard(chain),
                            ],
                          );
                        }
                        const gap = 12.0;
                        final w = (c.maxWidth - gap) / 2;
                        return Wrap(
                          spacing: gap,
                          runSpacing: 0,
                          children: [
                            for (final chain in filteredChains)
                              SizedBox(width: w, child: buildChainCard(chain)),
                          ],
                        );
                      },
                    ),
                    const SizedBox(height: 18),
                  ],
                ),
              ),
            ),
          if (showProfiles && filtered.isNotEmpty)
            SliverPadding(
              padding: EdgeInsets.fromLTRB(_pagePad.left, 0, _pagePad.right, 0),
              // Lazy rows: only visible cards are built, so ~180 subscription
              // profiles no longer make the page heavy.
              sliver: SliverList.builder(
                itemCount: rows.length,
                itemBuilder: (context, i) {
                  final (group, items) = rows[i];
                  if (group != null) return buildGroupHeader(group);
                  final rowItems = items!;
                  if (cols == 1) return buildCard(rowItems.first);
                  return Padding(
                    padding: const EdgeInsets.only(bottom: 2),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Expanded(child: buildCard(rowItems[0])),
                        const SizedBox(width: 12),
                        Expanded(
                          child: rowItems.length > 1
                              ? buildCard(rowItems[1])
                              : const SizedBox(),
                        ),
                      ],
                    ),
                  );
                },
              ),
            ),
        ],
        SliverToBoxAdapter(
          child: Padding(
            padding: EdgeInsets.fromLTRB(
              _pagePad.left,
              8,
              _pagePad.right,
              _pagePad.bottom,
            ),
            child: Text(
              tr(
                'مدیریت یکجا برای همه‌ی هسته‌ها و زنجیره‌ها: sing-box · Xray · Aether · Lantern · Psiphon',
                'Unified management for profiles & chains: sing-box · Xray · Aether · Lantern · Psiphon',
              ),
              style: const TextStyle(color: _textDim, fontSize: 11),
            ),
          ),
        ),
      ],
    );
  }

  // -- سازنده‌ی زنجیره ------------------------------------------------------------

  Future<void> _prepareBuilder() async {
    final aether = await _core.listAetherProfiles();
    final lantern = await _core.listLanternProfiles();
    final psiphon = await _core.listPsiphonProfiles();
    final proton = await _core.listProtonProfiles();
    final profiles = await _core.listProfiles();
    if (!mounted || _page != _Page.builder) return;
    setState(() {
      _aetherProfiles = aether;
      _lanternProfiles = lantern;
      _psiphonProfiles = psiphon;
      _protonProfiles = proton;
      _profiles = profiles;
      _builderEpoch++;
      if (!_builderSeeded) {
        _builderSeeded = true;
        _seedBuilderDrafts();
      }
    });
  }

  List<ProfileInfo> get _singboxProfiles =>
      _profiles.where((p) => p.engine == 'sing_box').toList();

  String _aetherHopSummary(AetherProfileInfo p) {
    final proto = p.str('protocol').isEmpty ? 'masque' : p.str('protocol');
    final t = p.str('transport');
    return t.isEmpty ? proto : '$proto · $t';
  }

  String? _defaultAetherId() {
    if (_aetherProfiles.isEmpty) return null;
    final used = _builderHops
        .where((h) => h.source == _ChainHopSource.aether)
        .map((h) => h.aetherId)
        .toSet();
    final pool = _aetherProfiles.where((p) => !used.contains(p.id)).toList();
    final scan = pool.isEmpty ? _aetherProfiles : pool;
    for (final p in scan) {
      if (p.id == 'masque-h2' || p.str('transport') == 'h2') return p.id;
    }
    return scan.first.id;
  }

  String? _defaultSingboxId() {
    final list = _singboxProfiles;
    if (list.isEmpty) return null;
    final used = _builderHops
        .where((h) => h.source == _ChainHopSource.singbox)
        .map((h) => h.profileId)
        .toSet();
    final pool = list.where((p) => !used.contains(p.id)).toList();
    final scan = pool.isEmpty ? list : pool;
    for (final p in scan) {
      final scheme = p.uri.split('://').first.toLowerCase();
      if (scheme == 'hysteria2' || scheme == 'hy2') return p.id;
    }
    return scan.first.id;
  }

  String? _defaultLanternId() {
    if (_lanternProfiles.isEmpty) return null;
    final used = _builderHops
        .where((h) => h.source == _ChainHopSource.lantern)
        .map((h) => h.lanternId)
        .toSet();
    for (final p in _lanternProfiles) {
      if (!used.contains(p.id)) return p.id;
    }
    return _lanternProfiles.first.id;
  }

  String? _defaultPsiphonId() {
    if (_psiphonProfiles.isEmpty) return null;
    final used = _builderHops
        .where((h) => h.source == _ChainHopSource.psiphon)
        .map((h) => h.psiphonId)
        .toSet();
    for (final p in _psiphonProfiles) {
      if (!used.contains(p.id)) return p.id;
    }
    return _psiphonProfiles.first.id;
  }

  String? _defaultProtonId() {
    if (_protonProfiles.isEmpty) return null;
    final used = _builderHops
        .where((h) => h.source == _ChainHopSource.proton)
        .map((h) => h.protonId)
        .toSet();
    for (final p in _protonProfiles) {
      if (!used.contains(p.id)) return p.id;
    }
    return _protonProfiles.first.id;
  }

  void _seedBuilderDrafts() {
    // Default to the usual scenario: Aether MASQUE h2 entry + Hysteria2 exit.
    _builderHops.add(
      _ChainHopDraft(source: _ChainHopSource.aether)
        ..aetherId = _defaultAetherId() ?? '',
    );
    _builderHops.add(
      _ChainHopDraft(source: _ChainHopSource.singbox)
        ..profileId = _defaultSingboxId() ?? '',
    );
  }

  void _builderAddHop(_ChainHopSource source) {
    setState(() {
      final h = _ChainHopDraft(source: source);
      if (source == _ChainHopSource.aether) {
        h.aetherId = _defaultAetherId() ?? '';
      } else if (source == _ChainHopSource.lantern) {
        h.lanternId = _defaultLanternId() ?? '';
      } else if (source == _ChainHopSource.psiphon) {
        h.psiphonId = _defaultPsiphonId() ?? '';
      } else if (source == _ChainHopSource.proton) {
        h.protonId = _defaultProtonId() ?? '';
      } else if (source == _ChainHopSource.singbox) {
        h.profileId = _defaultSingboxId() ?? '';
      }
      if (source == _ChainHopSource.lantern) {
        // Lantern is always the entry hop; prepend it.
        _builderHops.insert(0, h);
      } else {
        _builderHops.add(h);
      }
    });
  }

  void _builderRemoveHop(int i) {
    setState(() {
      _builderHops.removeAt(i).dispose();
    });
  }

  void _builderMoveHop(int i, int delta) {
    final j = i + delta;
    if (j < 0 || j >= _builderHops.length) return;
    setState(() {
      final h = _builderHops.removeAt(i);
      _builderHops.insert(j, h);
    });
  }

  AetherProfileInfo? _findAether(String id) {
    for (final p in _aetherProfiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  LanternProfileInfo? _findLantern(String id) {
    for (final p in _lanternProfiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  PsiphonProfileInfo? _findPsiphon(String id) {
    for (final p in _psiphonProfiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  ProtonProfileInfo? _findProton(String id) {
    for (final p in _protonProfiles) {
      if (p.id == id) return p;
    }
    return null;
  }

  ProfileInfo? _findSingbox(String id) {
    for (final p in _profiles) {
      if (p.id == id && p.engine == 'sing_box') return p;
    }
    return null;
  }

  ({String name, List<String> hopLabels, List<String> uris})?
  _resolveBuilderDraft() {
    final uris = <String>[];
    final labels = <String>[];
    for (var i = 0; i < _builderHops.length; i++) {
      final h = _builderHops[i];
      switch (h.source) {
        case _ChainHopSource.aether:
          final prof = _findAether(h.aetherId);
          if (prof == null) {
            _showMessage(
              tr(
                'hop ${i + 1}: پروفایل Aether را انتخاب کن',
                'Hop ${i + 1}: pick an Aether profile',
              ),
            );
            return null;
          }
          uris.add('aether://${h.aetherId}');
          labels.add('Aether · ${prof.name}');
        case _ChainHopSource.lantern:
          final prof = _findLantern(h.lanternId);
          if (prof == null) {
            _showMessage(
              tr(
                'hop ${i + 1}: پروفایل Lantern را انتخاب کن',
                'Hop ${i + 1}: pick a Lantern profile',
              ),
            );
            return null;
          }
          if (i > 0) {
            _showMessage(
              tr(
                'Lantern فقط می‌تواند hop اول (ورودی) باشد',
                'Lantern can only be the first hop (entry)',
              ),
            );
            return null;
          }
          uris.add('lantern://${h.lanternId}');
          labels.add('Lantern · ${prof.name}');
        case _ChainHopSource.psiphon:
          final prof = _findPsiphon(h.psiphonId);
          if (prof == null) {
            _showMessage(
              tr(
                'hop ${i + 1}: پروفایل Psiphon را انتخاب کن',
                'Hop ${i + 1}: pick a Psiphon profile',
              ),
            );
            return null;
          }
          uris.add('psiphon://${h.psiphonId}');
          labels.add('Psiphon · ${prof.name}');
        case _ChainHopSource.proton:
          final prof = _findProton(h.protonId);
          if (prof == null) {
            _showMessage(
              tr(
                'hop ${i + 1}: پروفایل Proton VPN را انتخاب کن',
                'Hop ${i + 1}: pick a Proton VPN profile',
              ),
            );
            return null;
          }
          uris.add('proton://${h.protonId}');
          labels.add('Proton VPN · ${prof.name}');
        case _ChainHopSource.singbox:
          final prof = _findSingbox(h.profileId);
          if (prof == null || prof.uri.trim().isEmpty) {
            _showMessage(
              tr(
                'hop ${i + 1}: کانفیگ sing-box را انتخاب کن',
                'Hop ${i + 1}: pick a sing-box config',
              ),
            );
            return null;
          }
          uris.add(prof.uri.trim());
          labels.add(prof.name);
        case _ChainHopSource.manual:
          final uri = h.manual.text.trim();
          if (uri.isEmpty) {
            _showMessage(
              tr('hop ${i + 1}: URI را وارد کن', 'Hop ${i + 1}: enter a URI'),
            );
            return null;
          }
          uris.add(uri);
          labels.add(_engineLabel(_kindForUri(uri)));
      }
    }
    if (uris.isEmpty) {
      _showMessage(tr('حداقل یک hop لازم است', 'At least one hop is required'));
      return null;
    }
    final name = _builderNameCtrl.text.trim().isEmpty
        ? labels.join(' → ')
        : _builderNameCtrl.text.trim();
    return (name: name, hopLabels: labels, uris: uris);
  }

  Future<ChainInfo?> _builderPersist() async {
    final draft = _resolveBuilderDraft();
    if (draft == null) return null;
    final saved = await _core.saveChain(
      ChainInfo(
        id: _builderEditingChainId ?? '',
        name: draft.name,
        hopLabels: draft.hopLabels,
        uris: draft.uris,
      ),
    );
    if (!mounted) return null;
    if (saved == null) {
      _showMessage(tr('ذخیره‌ی زنجیره ناموفق بود', 'Could not save chain'));
      return null;
    }
    final list = [..._chains];
    final idx = list.indexWhere((c) => c.id.isNotEmpty && c.id == saved.id);
    if (idx >= 0) {
      list[idx] = saved;
    } else {
      list.add(saved);
    }
    setState(() {
      _chains = list;
      _builderEditingChainId = saved.id;
      _selectedChain = saved;
      _powerUsesChain = true;
    });
    return saved;
  }

  Future<void> _builderConnect() async {
    final saved = await _builderPersist();
    if (saved == null || !mounted) return;
    setState(() => _page = _Page.home);
    await _connectSelected();
  }

  Future<void> _builderSaveOnly() async {
    final saved = await _builderPersist();
    if (saved == null || !mounted) return;
    _showMessage('${tr('زنجیره ذخیره شد', 'Chain saved')}: ${saved.name}');
    _go(_Page.profiles);
  }

  InputDecoration _hopFieldDecoration(String label, {IconData? icon}) =>
      InputDecoration(
        labelText: label,
        isDense: true,
        prefixIcon: icon == null ? null : Icon(icon, size: 18, color: _textDim),
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 14,
          vertical: 13,
        ),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: _stroke),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: const BorderSide(color: _strokeSoft),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(14),
          borderSide: BorderSide(color: _accent, width: 1.4),
        ),
      );

  Widget _builderHopPicker(_ChainHopDraft h, int i) {
    switch (h.source) {
      case _ChainHopSource.aether:
        if (_aetherProfiles.isEmpty) {
          return Row(
            children: [
              Expanded(
                child: Text(
                  tr(
                    'هنوز پروفایل Aether نساخته‌ای.',
                    'No saved Aether profile yet.',
                  ),
                  style: const TextStyle(color: _textDim, fontSize: 11.5),
                ),
              ),
              TextButton(
                onPressed: () => _openEngine('aether'),
                child: Text(tr('ساخت پروفایل', 'Create one')),
              ),
            ],
          );
        }
        final valid = _aetherProfiles.any((p) => p.id == h.aetherId)
            ? h.aetherId
            : null;
        return DropdownButtonFormField<String>(
          key: ValueKey('aether-$_builderEpoch-${identityHashCode(h)}'),
          initialValue: valid,
          isExpanded: true,
          decoration: _hopFieldDecoration(
            tr('پروفایل Aether', 'Aether profile'),
            icon: Icons.auto_awesome_rounded,
          ),
          hint: Text(
            tr('انتخاب پروفایل…', 'Choose profile…'),
            style: const TextStyle(fontSize: 12, color: _textDim),
          ),
          items: _aetherProfiles
              .map(
                (p) => DropdownMenuItem(
                  value: p.id,
                  child: Text(
                    '${p.name} · ${_aetherHopSummary(p)}',
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) => setState(() => h.aetherId = v ?? ''),
        );
      case _ChainHopSource.lantern:
        if (_lanternProfiles.isEmpty) {
          return Row(
            children: [
              Expanded(
                child: Text(
                  tr(
                    'هنوز پروفایل Lantern نساخته‌ای.',
                    'No saved Lantern profile yet.',
                  ),
                  style: const TextStyle(color: _textDim, fontSize: 11.5),
                ),
              ),
              TextButton(
                onPressed: () => _openEngine('lantern'),
                child: Text(tr('ساخت پروفایل', 'Create one')),
              ),
            ],
          );
        }
        final valid = _lanternProfiles.any((p) => p.id == h.lanternId)
            ? h.lanternId
            : null;
        return DropdownButtonFormField<String>(
          key: ValueKey('lantern-$_builderEpoch-${identityHashCode(h)}'),
          initialValue: valid,
          isExpanded: true,
          decoration: _hopFieldDecoration(
            tr('پروفایل Lantern', 'Lantern profile'),
            icon: Icons.lightbulb_outline_rounded,
          ),
          hint: Text(
            tr('انتخاب پروفایل…', 'Choose profile…'),
            style: const TextStyle(fontSize: 12, color: _textDim),
          ),
          items: _lanternProfiles
              .map(
                (p) => DropdownMenuItem(
                  value: p.id,
                  child: Text(
                    '${p.name} · ${p.str('tag').isEmpty ? tr('هوشمند', 'smart') : p.str('tag')}',
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) => setState(() => h.lanternId = v ?? ''),
        );
      case _ChainHopSource.psiphon:
        if (_psiphonProfiles.isEmpty) {
          return Row(
            children: [
              Expanded(
                child: Text(
                  tr(
                    'هنوز پروفایل Psiphon نساخته‌ای.',
                    'No saved Psiphon profile yet.',
                  ),
                  style: const TextStyle(color: _textDim, fontSize: 11.5),
                ),
              ),
              TextButton(
                onPressed: () => _openEngine('psiphon'),
                child: Text(tr('ساخت پروفایل', 'Create one')),
              ),
            ],
          );
        }
        final valid = _psiphonProfiles.any((p) => p.id == h.psiphonId)
            ? h.psiphonId
            : null;
        return DropdownButtonFormField<String>(
          key: ValueKey('psiphon-$_builderEpoch-${identityHashCode(h)}'),
          initialValue: valid,
          isExpanded: true,
          decoration: _hopFieldDecoration(
            tr('پروفایل Psiphon', 'Psiphon profile'),
            icon: Icons.hub_outlined,
          ),
          hint: Text(
            tr('انتخاب پروفایل…', 'Choose profile…'),
            style: const TextStyle(fontSize: 12, color: _textDim),
          ),
          items: _psiphonProfiles
              .map(
                (p) => DropdownMenuItem(
                  value: p.id,
                  child: Text(
                    '${p.name} · ${p.str('egress_region').isEmpty ? tr('خودکار', 'auto') : p.str('egress_region')}',
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) => setState(() => h.psiphonId = v ?? ''),
        );
      case _ChainHopSource.proton:
        if (_protonProfiles.isEmpty) {
          return Row(
            children: [
              Expanded(
                child: Text(
                  tr(
                    'هنوز پروفایل Proton VPN نساخته‌ای.',
                    'No saved Proton VPN profile yet.',
                  ),
                  style: const TextStyle(color: _textDim, fontSize: 11.5),
                ),
              ),
              TextButton(
                onPressed: () => _openEngine('proton'),
                child: Text(tr('ساخت پروفایل', 'Create one')),
              ),
            ],
          );
        }
        final valid = _protonProfiles.any((p) => p.id == h.protonId)
            ? h.protonId
            : null;
        return DropdownButtonFormField<String>(
          key: ValueKey('proton-$_builderEpoch-${identityHashCode(h)}'),
          initialValue: valid,
          isExpanded: true,
          decoration: _hopFieldDecoration(
            tr('پروفایل Proton VPN', 'Proton VPN profile'),
            icon: Icons.shield_outlined,
          ),
          hint: Text(
            tr('انتخاب پروفایل…', 'Choose profile…'),
            style: const TextStyle(fontSize: 12, color: _textDim),
          ),
          items: _protonProfiles
              .map(
                (p) => DropdownMenuItem(
                  value: p.id,
                  child: Text(
                    '${p.name} · ${p.str('server_id').isEmpty ? tr('سرور خودکار', 'auto server') : p.str('server_id')}',
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) => setState(() => h.protonId = v ?? ''),
        );
      case _ChainHopSource.singbox:
        final list = _singboxProfiles;
        if (list.isEmpty) {
          return Row(
            children: [
              Expanded(
                child: Text(
                  tr(
                    'هنوز کانفیگ sing-box ذخیره نشده.',
                    'No saved sing-box config yet.',
                  ),
                  style: const TextStyle(color: _textDim, fontSize: 11.5),
                ),
              ),
              TextButton(
                onPressed: () => _go(_Page.profiles),
                child: Text(tr('افزودن کانفیگ', 'Add one')),
              ),
            ],
          );
        }
        final valid = list.any((p) => p.id == h.profileId) ? h.profileId : null;
        return DropdownButtonFormField<String>(
          key: ValueKey('sb-$_builderEpoch-${identityHashCode(h)}'),
          initialValue: valid,
          isExpanded: true,
          decoration: _hopFieldDecoration(
            tr('کانفیگ sing-box', 'sing-box config'),
            icon: Icons.blur_on_rounded,
          ),
          hint: Text(
            tr('انتخاب کانفیگ…', 'Choose config…'),
            style: const TextStyle(fontSize: 12, color: _textDim),
          ),
          items: list
              .map(
                (p) => DropdownMenuItem(
                  value: p.id,
                  child: Text(
                    '${p.name} · ${_protocolOf(p)}${p.server.isEmpty ? '' : ' · ${p.server}'}',
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              )
              .toList(),
          onChanged: (v) => setState(() => h.profileId = v ?? ''),
        );
      case _ChainHopSource.manual:
        return TextField(
          controller: h.manual,
          textDirection: TextDirection.ltr,
          textAlign: TextAlign.left,
          decoration: _hopFieldDecoration(
            tr('URI دستی', 'Manual URI'),
            icon: Icons.link_rounded,
          ).copyWith(hintText: 'hysteria2://… / vless://… / psiphon://auto'),
          onChanged: (_) => setState(() {}),
        );
    }
  }

  IconData _hopSourceIcon(_ChainHopSource s) => switch (s) {
    _ChainHopSource.aether => Icons.auto_awesome_rounded,
    _ChainHopSource.lantern => Icons.lightbulb_outline_rounded,
    _ChainHopSource.psiphon => Icons.hub_outlined,
    _ChainHopSource.proton => Icons.shield_outlined,
    _ChainHopSource.singbox => Icons.blur_on_rounded,
    _ChainHopSource.manual => Icons.link_rounded,
  };

  Color _hopSourceColor(_ChainHopSource s) => switch (s) {
    _ChainHopSource.aether => _engineColor('aether'),
    _ChainHopSource.lantern => _engineColor('lantern'),
    _ChainHopSource.psiphon => _engineColor('psiphon'),
    _ChainHopSource.proton => _engineColor('proton'),
    _ChainHopSource.singbox => _engineColor('sing_box'),
    _ChainHopSource.manual => const Color(0xFF94A3B8),
  };

  String _hopTitle(_ChainHopDraft h) => switch (h.source) {
    _ChainHopSource.aether =>
      _aetherProfiles.where((p) => p.id == h.aetherId).firstOrNull?.name ??
          (h.aetherId.isEmpty ? 'Aether' : h.aetherId),
    _ChainHopSource.lantern =>
      _lanternProfiles.where((p) => p.id == h.lanternId).firstOrNull?.name ??
          (h.lanternId.isEmpty ? 'Lantern' : h.lanternId),
    _ChainHopSource.psiphon =>
      _psiphonProfiles.where((p) => p.id == h.psiphonId).firstOrNull?.name ??
          (h.psiphonId.isEmpty ? 'Psiphon' : h.psiphonId),
    _ChainHopSource.proton =>
      _protonProfiles.where((p) => p.id == h.protonId).firstOrNull?.name ??
          (h.protonId.isEmpty ? 'Proton VPN' : h.protonId),
    _ChainHopSource.singbox => _findSingbox(h.profileId)?.name ?? 'sing-box',
    _ChainHopSource.manual =>
      h.manual.text.trim().isEmpty
          ? tr('URI دستی', 'Manual')
          : _engineLabel(_kindForUri(h.manual.text.trim())),
  };

  String _hopSubtitle(_ChainHopDraft h) {
    switch (h.source) {
      case _ChainHopSource.aether:
        final p = _findAether(h.aetherId);
        return p == null
            ? tr('پروفایل انتخاب نشده', 'No profile selected')
            : _aetherHopSummary(p);
      case _ChainHopSource.lantern:
        final p = _findLantern(h.lanternId);
        if (p == null) return tr('پروفایل انتخاب نشده', 'No profile selected');
        final tag = p.str('tag');
        return tag.isEmpty
            ? tr('سرور هوشمند', 'Smart server')
            : '${tr('سرور', 'Server')}: $tag';
      case _ChainHopSource.psiphon:
        final p = _findPsiphon(h.psiphonId);
        if (p == null) return tr('پروفایل انتخاب نشده', 'No profile selected');
        final r = p.str('egress_region');
        return r.isEmpty
            ? tr('خروجی خودکار', 'Auto egress')
            : tr('خروجی: $r', 'Egress: $r');
      case _ChainHopSource.proton:
        final p = _findProton(h.protonId);
        if (p == null) return tr('پروفایل انتخاب نشده', 'No profile selected');
        final s = p.str('server_id').trim();
        return s.isEmpty
            ? tr('سرور خودکار · WireGuard', 'Auto server · WireGuard')
            : tr('سرور: $s', 'Server: $s');
      case _ChainHopSource.singbox:
        final p = _findSingbox(h.profileId);
        if (p == null) return tr('کانفیگ انتخاب نشده', 'No config selected');
        return '${_protocolOf(p)}${p.server.isEmpty ? '' : ' · ${p.server}'}';
      case _ChainHopSource.manual:
        final uri = h.manual.text.trim();
        return uri.isEmpty ? tr('لینک را وارد کن', 'Enter a URI') : uri;
    }
  }

  String _hopDisplayLabel(_ChainHopDraft h, int i) =>
      '${i + 1}. ${_hopTitle(h)}';

  Widget _builderAddHopButton(_ChainHopSource source) {
    final color = _hopSourceColor(source);
    final label = switch (source) {
      _ChainHopSource.aether => tr('افزودن Aether', 'Add Aether'),
      _ChainHopSource.lantern => tr('افزودن Lantern', 'Add Lantern'),
      _ChainHopSource.psiphon => tr('افزودن Psiphon', 'Add Psiphon'),
      _ChainHopSource.proton => tr('افزودن Proton VPN', 'Add Proton VPN'),
      _ChainHopSource.singbox => tr('افزودن sing-box', 'Add sing-box'),
      _ChainHopSource.manual => tr('افزودن URI دستی', 'Add manual URI'),
    };
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(14),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: () => _builderAddHop(source),
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          decoration: BoxDecoration(
            color: color.withValues(alpha: 0.10),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: color.withValues(alpha: 0.24)),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Container(
                width: 24,
                height: 24,
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.16),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Icon(_hopSourceIcon(source), size: 14, color: color),
              ),
              const SizedBox(width: 7),
              Text(
                label,
                style: TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11,
                  fontWeight: FontWeight.w600,
                  color: Colors.white.withValues(alpha: 0.92),
                ),
              ),
              const SizedBox(width: 5),
              Icon(Icons.add_rounded, size: 15, color: color),
            ],
          ),
        ),
      ),
    );
  }

  Widget _builderSourcePill(_ChainHopDraft h, _ChainHopSource s) {
    final selected = h.source == s;
    final color = _hopSourceColor(s);
    final label = switch (s) {
      _ChainHopSource.aether => 'Aether',
      _ChainHopSource.lantern => 'Lantern',
      _ChainHopSource.psiphon => 'Psiphon',
      _ChainHopSource.proton => 'Proton VPN',
      _ChainHopSource.singbox => 'sing-box',
      _ChainHopSource.manual => tr('URI دستی', 'Manual'),
    };
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(999),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        borderRadius: BorderRadius.circular(999),
        onTap: () => setState(() {
          h.source = s;
          if (s == _ChainHopSource.aether && h.aetherId.isEmpty) {
            h.aetherId = _defaultAetherId() ?? '';
          } else if (s == _ChainHopSource.lantern && h.lanternId.isEmpty) {
            h.lanternId = _defaultLanternId() ?? '';
          } else if (s == _ChainHopSource.psiphon && h.psiphonId.isEmpty) {
            h.psiphonId = _defaultPsiphonId() ?? '';
          } else if (s == _ChainHopSource.proton && h.protonId.isEmpty) {
            h.protonId = _defaultProtonId() ?? '';
          } else if (s == _ChainHopSource.singbox && h.profileId.isEmpty) {
            h.profileId = _defaultSingboxId() ?? '';
          }
        }),
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 180),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
          decoration: BoxDecoration(
            color: selected
                ? color.withValues(alpha: 0.16)
                : _panel2.withValues(alpha: 0.45),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(
              color: selected ? color.withValues(alpha: 0.52) : _strokeSoft,
            ),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                _hopSourceIcon(s),
                size: 14,
                color: selected ? color : _textDim,
              ),
              const SizedBox(width: 6),
              Text(
                label,
                style: TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10.5,
                  fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                  color: selected ? Colors.white : _textDim,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _builderFlowConnector() {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Column(
        children: [
          Container(
            width: 2,
            height: 9,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: [_stroke, _accent.withValues(alpha: 0.65)],
              ),
            ),
          ),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 5),
            decoration: BoxDecoration(
              color: _panel,
              borderRadius: BorderRadius.circular(999),
              border: Border.all(color: _accent.withValues(alpha: 0.28)),
              boxShadow: [
                BoxShadow(
                  color: _accent.withValues(alpha: 0.12),
                  blurRadius: 12,
                ),
              ],
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Container(
                  width: 18,
                  height: 18,
                  decoration: BoxDecoration(
                    color: _accent.withValues(alpha: 0.16),
                    shape: BoxShape.circle,
                  ),
                  child: Icon(Icons.south_rounded, size: 11, color: _accent),
                ),
                const SizedBox(width: 6),
                Text(
                  tr('detour · از داخل hop قبلی', 'detour · via previous hop'),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 9.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ),
          Container(
            width: 2,
            height: 9,
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topCenter,
                end: Alignment.bottomCenter,
                colors: [_accent.withValues(alpha: 0.65), _stroke],
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _builderHopCard(int i) {
    final h = _builderHops[i];
    final total = _builderHops.length;
    final isFirst = i == 0;
    final isLast = i == total - 1;
    final roleFa = total == 1
        ? 'تنها hop'
        : isFirst
        ? 'ورودی · از دستگاه'
        : isLast
        ? 'خروجی · به اینترنت'
        : 'واسط';
    final roleEn = total == 1
        ? 'Only hop'
        : isFirst
        ? 'Entry · from device'
        : isLast
        ? 'Exit · to internet'
        : 'Relay';
    final roleColor = isFirst ? _accent : (isLast ? _green : _textDim);
    final srcColor = _hopSourceColor(h.source);
    final title = _hopTitle(h);
    final meta = _hopSubtitle(h);

    return Column(
      children: [
        Container(
          decoration: BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: [
                Color.lerp(_panel, srcColor, 0.10)!,
                _panel,
                Color.lerp(_panel, _bgDeep, 0.18)!,
              ],
            ),
            borderRadius: BorderRadius.circular(24),
            border: Border.all(color: srcColor.withValues(alpha: 0.30)),
            boxShadow: [
              BoxShadow(
                color: srcColor.withValues(alpha: 0.07),
                blurRadius: 22,
                offset: const Offset(0, 10),
              ),
            ],
          ),
          child: Padding(
            padding: const EdgeInsets.all(15),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      width: 42,
                      height: 42,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            srcColor.withValues(alpha: 0.30),
                            srcColor.withValues(alpha: 0.08),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(
                          color: srcColor.withValues(alpha: 0.35),
                        ),
                      ),
                      child: Center(
                        child: Text(
                          '${i + 1}',
                          style: TextStyle(
                            fontFamily: 'Arad',
                            fontSize: 16,
                            fontWeight: FontWeight.w800,
                            color: srcColor,
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 8,
                              vertical: 3,
                            ),
                            decoration: BoxDecoration(
                              color: roleColor.withValues(alpha: 0.12),
                              borderRadius: BorderRadius.circular(999),
                              border: Border.all(
                                color: roleColor.withValues(alpha: 0.26),
                              ),
                            ),
                            child: Text(
                              tr(roleFa, roleEn),
                              style: TextStyle(
                                fontFamily: 'Peyda',
                                color: roleColor == _textDim
                                    ? Colors.white
                                    : roleColor,
                                fontWeight: FontWeight.w700,
                                fontSize: 10,
                              ),
                            ),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            title,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontSize: 14,
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          if (meta.isNotEmpty) ...[
                            const SizedBox(height: 2),
                            Text(
                              meta,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              textDirection: h.source == _ChainHopSource.manual
                                  ? TextDirection.ltr
                                  : null,
                              textAlign: h.source == _ChainHopSource.manual
                                  ? TextAlign.left
                                  : null,
                              style: const TextStyle(
                                fontFamily: 'Peyda',
                                fontSize: 10.5,
                                color: _textDim,
                              ),
                            ),
                          ],
                        ],
                      ),
                    ),
                    const SizedBox(width: 4),
                    _CompactIconAction(
                      icon: Icons.arrow_upward_rounded,
                      tooltip: tr('انتقال به بالا', 'Move up'),
                      onTap: i > 0 ? () => _builderMoveHop(i, -1) : null,
                    ),
                    _CompactIconAction(
                      icon: Icons.arrow_downward_rounded,
                      tooltip: tr('انتقال به پایین', 'Move down'),
                      onTap: i < total - 1 ? () => _builderMoveHop(i, 1) : null,
                    ),
                    _CompactIconAction(
                      icon: Icons.delete_outline_rounded,
                      tooltip: tr('حذف hop', 'Remove hop'),
                      color: _red,
                      onTap: () => _builderRemoveHop(i),
                    ),
                  ],
                ),
                const SizedBox(height: 12),
                Container(height: 1, color: _strokeSoft),
                const SizedBox(height: 11),
                Text(
                  tr('نوع hop', 'Hop type'),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    fontWeight: FontWeight.w600,
                    color: _textDim,
                  ),
                ),
                const SizedBox(height: 7),
                Wrap(
                  spacing: 7,
                  runSpacing: 7,
                  children: [
                    for (final s in const [
                      _ChainHopSource.aether,
                      _ChainHopSource.lantern,
                      _ChainHopSource.psiphon,
                      _ChainHopSource.proton,
                      _ChainHopSource.singbox,
                      _ChainHopSource.manual,
                    ])
                      _builderSourcePill(h, s),
                  ],
                ),
                const SizedBox(height: 12),
                _builderHopPicker(h, i),
                if (h.source == _ChainHopSource.lantern && i > 0) ...[
                  const SizedBox(height: 10),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 11,
                      vertical: 9,
                    ),
                    decoration: BoxDecoration(
                      color: _red.withValues(alpha: 0.10),
                      borderRadius: BorderRadius.circular(13),
                      border: Border.all(color: _red.withValues(alpha: 0.32)),
                    ),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Icon(
                          Icons.warning_amber_rounded,
                          color: _red,
                          size: 17,
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            tr(
                              'Lantern باید hop اول (ورودی) باشد؛ آن را به بالا منتقل کن.',
                              'Lantern must be the first hop (entry); move it up.',
                            ),
                            style: const TextStyle(
                              fontFamily: 'Peyda',
                              color: _red,
                              fontSize: 11,
                              height: 1.4,
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ],
            ),
          ),
        ),
        if (!isLast) _builderFlowConnector() else const SizedBox(height: 12),
      ],
    );
  }

  Widget _builderPage() {
    final editing = (_builderEditingChainId ?? '').isNotEmpty;
    final hopCount = _builderHops.length;
    final mode = settingsNotifier.value.mode;
    final mixedPort = settingsNotifier.value.mixedPort;
    final accent = _accent;
    final steps = <({String label, IconData icon, Color color})>[
      for (var i = 0; i < _builderHops.length; i++)
        (
          label: _hopDisplayLabel(_builderHops[i], i),
          icon: _hopSourceIcon(_builderHops[i].source),
          color: _hopSourceColor(_builderHops[i].source),
        ),
    ];

    final hero = Container(
      padding: const EdgeInsets.all(18),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, accent, 0.16)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.22)!,
          ],
        ),
        borderRadius: BorderRadius.circular(26),
        border: Border.all(color: accent.withValues(alpha: 0.28)),
        boxShadow: [
          BoxShadow(
            color: accent.withValues(alpha: 0.10),
            blurRadius: 30,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          final narrow = c.maxWidth < 560;
          final leading = Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 50,
                height: 50,
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      accent.withValues(alpha: 0.30),
                      accent.withValues(alpha: 0.08),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(color: accent.withValues(alpha: 0.34)),
                ),
                child: Icon(Icons.alt_route_rounded, color: accent, size: 24),
              ),
              const SizedBox(width: 13),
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
                          tr('سازنده زنجیره', 'Chain builder'),
                          style: const TextStyle(
                            fontFamily: 'Arad',
                            fontSize: 18,
                            fontWeight: FontWeight.w800,
                            letterSpacing: -0.2,
                          ),
                        ),
                        if (editing)
                          _PillTag(
                            tr('در حال ویرایش', 'Editing'),
                            color: _amber,
                          ),
                      ],
                    ),
                    const SizedBox(height: 5),
                    Text(
                      tr(
                        'چند تونل را پشت سر هم بچین؛ ترافیک از دستگاه وارد اولین hop می‌شود و از آخرین hop به اینترنت می‌رسد.',
                        'Stack tunnels together — traffic enters the first hop from your device and reaches the internet through the last one.',
                      ),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        color: _textDim,
                        fontSize: 11,
                        height: 1.5,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          );
          final stats = Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              _PillTag(tr('$hopCount hop', '$hopCount hop'), color: accent),
              _PillTag(
                mode == 'tun'
                    ? tr('تونل · TUN', 'Tunnel · TUN')
                    : tr('پراکسی · :$mixedPort', 'Proxy · :$mixedPort'),
              ),
            ],
          );
          if (narrow) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [leading, const SizedBox(height: 12), stats],
            );
          }
          return Row(
            children: [
              Expanded(child: leading),
              const SizedBox(width: 14),
              stats,
            ],
          );
        },
      ),
    );

    final controls = _SectionCard(
      icon: Icons.tune_rounded,
      accentColor: accent,
      title: tr('تنظیمات زنجیره', 'Chain settings'),
      subtitle: tr(
        'نام زنجیره، افزودن مرحله و ذخیره‌ی نهایی',
        'Name it, add hops and save',
      ),
      children: [
        if (editing) ...[
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: accent.withValues(alpha: 0.10),
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: accent.withValues(alpha: 0.28)),
            ),
            child: Row(
              children: [
                Icon(Icons.edit_outlined, size: 17, color: accent),
                const SizedBox(width: 9),
                Expanded(
                  child: Text(
                    tr(
                      'در حال ویرایش زنجیره‌ی ذخیره‌شده',
                      'Editing a saved chain',
                    ),
                    style: TextStyle(
                      fontFamily: 'Peyda',
                      color: accent,
                      fontSize: 11.5,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
        ],
        TextField(
          controller: _builderNameCtrl,
          decoration: InputDecoration(
            labelText: tr('نام زنجیره (اختیاری)', 'Chain name (optional)'),
            hintText: tr(
              'مثلاً: Aether h2 + Hysteria2',
              'e.g. Aether h2 + Hysteria2',
            ),
            prefixIcon: const Icon(Icons.label_outline_rounded, size: 18),
          ),
        ),
        const SizedBox(height: 20),
        Row(
          children: [
            Container(
              width: 3,
              height: 15,
              decoration: BoxDecoration(
                color: accent,
                borderRadius: BorderRadius.circular(999),
              ),
            ),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                tr('افزودن hop', 'Add hop'),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontWeight: FontWeight.w700,
                  fontSize: 13.5,
                ),
              ),
            ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          tr(
            'روی هر هسته بزن تا hop جدید به انتهای زنجیره اضافه شود.',
            'Tap an engine to append a new hop.',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            color: _textDim,
            fontSize: 11,
            height: 1.4,
          ),
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: [
            for (final s in const [
              _ChainHopSource.aether,
              _ChainHopSource.lantern,
              _ChainHopSource.psiphon,
              _ChainHopSource.proton,
              _ChainHopSource.singbox,
              _ChainHopSource.manual,
            ])
              _builderAddHopButton(s),
          ],
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: _panel2.withValues(alpha: 0.45),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _strokeSoft),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Padding(
                padding: EdgeInsets.only(top: 1),
                child: Icon(
                  Icons.info_outline_rounded,
                  size: 16,
                  color: _textDim,
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  tr(
                    'Lantern فقط می‌تواند hop اول (ورودی) زنجیره باشد؛ بعد از Lantern می‌توانی hopهای sing-box مثل Hysteria2 یا VLESS بگذاری. '
                        'Lantern به‌تنهایی هم از صفحه‌ی خودش وصل می‌شود.',
                    'Lantern can only be the first hop (entry); after it you can add sing-box hops such as Hysteria2 or VLESS. '
                        'Lantern can also be connected alone from its own page.',
                  ),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 10.5,
                    height: 1.5,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 18),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            onPressed: _builderConnect,
            icon: const Icon(Icons.bolt_rounded, size: 20),
            label: Text(
              editing
                  ? tr('ذخیره و اتصال', 'Save & connect')
                  : tr('ساخت و اتصال', 'Build & connect'),
            ),
            style: FilledButton.styleFrom(
              backgroundColor: accent,
              foregroundColor: const Color(0xFF16101F),
              minimumSize: const Size(0, 52),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(16),
              ),
              textStyle: const TextStyle(
                fontFamily: 'Arad',
                fontSize: 14,
                fontWeight: FontWeight.w700,
              ),
            ),
          ),
        ),
        const SizedBox(height: 10),
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            onPressed: _builderSaveOnly,
            icon: const Icon(Icons.save_outlined, size: 19),
            label: Text(tr('فقط ذخیره', 'Save only')),
            style: OutlinedButton.styleFrom(
              foregroundColor: Colors.white,
              backgroundColor: accent.withValues(alpha: 0.06),
              minimumSize: const Size(0, 50),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(16),
              ),
              side: BorderSide(color: accent.withValues(alpha: 0.42)),
              textStyle: const TextStyle(
                fontFamily: 'Arad',
                fontSize: 13.5,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ),
      ],
    );

    final timeline = Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Row(
          children: [
            Expanded(
              child: _SectionHeader(
                title: tr(
                  'hopها به ترتیب اتصال (از دستگاه به سمت اینترنت)',
                  'Hops in order (device → internet)',
                ),
              ),
            ),
            _PillTag('$hopCount'),
          ],
        ),
        const SizedBox(height: 6),
        Text(
          tr(
            'hop اول ورودی است و ترافیک از داخل آن رد می‌شود؛ hop آخر خروجی نهایی به اینترنت است.',
            'First hop is entry; last hop is final exit.',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            color: _textDim,
            fontSize: 11,
            height: 1.4,
          ),
        ),
        const SizedBox(height: 14),
        if (_builderHops.isEmpty)
          _EmptyState(
            icon: Icons.link_off,
            title: tr('هنوز hopی اضافه نکردی', 'No hops yet'),
            subtitle: tr(
              'با دکمه‌های «افزودن hop» اولین مرحله را بساز.',
              'Add your first hop using the controls.',
            ),
          )
        else
          for (var i = 0; i < _builderHops.length; i++) _builderHopCard(i),
      ],
    );

    return ListView(
      padding: _pagePad,
      children: [
        hero,
        const SizedBox(height: 14),
        _RouteTopologyBox(
          mode: mode,
          mixedPort: mixedPort,
          steps: steps,
          connected: false,
        ),
        const SizedBox(height: 18),
        LayoutBuilder(
          builder: (context, c) {
            if (c.maxWidth < 960) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [timeline, const SizedBox(height: 16), controls],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 7, child: timeline),
                const SizedBox(width: 18),
                Expanded(flex: 5, child: controls),
              ],
            );
          },
        ),
      ],
    );
  }

  // -- صفحه‌ی اختصاصی sing-box: مدیریت پروفایل + تنظیمات موتور ----------------

  final Set<String> _pinging = {};
  String _sbQuery = '';
  int _sbTab = 0;
  bool _sbShowAllProfiles = false;
  final _sbDnsCtrl = TextEditingController();
  final _sbMtuCtrl = TextEditingController();
  final _sbDialModeCtrl = TextEditingController();
  bool _sbSettingsLoaded = false;

  String _protocolOf(ProfileInfo p) {
    final scheme = p.uri.split('://').first.toUpperCase();
    return scheme.isEmpty || p.uri.isEmpty ? _engineLabel(p.engine) : scheme;
  }

  Future<void> _reloadProfiles() async {
    final profiles = await _core.listProfiles();
    if (!mounted) return;
    setState(() => _profiles = profiles);
  }

  Future<void> _ping(int index, ProfileInfo p) async {
    setState(() => _pinging.add(p.id));
    final ms = await _core.pingProfile(p.id);
    if (!mounted) return;
    setState(() => _pinging.remove(p.id));
    if (ms == null) {
      _showMessage(
        tr(
          'پینگ ناموفق بود — سرور در دسترس نیست',
          'Ping failed — server unreachable',
        ),
      );
      await _reloadProfiles();
      return;
    }
    await _reloadProfiles();
  }

  Future<void> _deleteProfile(ProfileInfo p) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(tr('حذف پروفایل؟', 'Delete profile?')),
        content: Text(p.name),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: Text(tr('لغو', 'Cancel')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            style: FilledButton.styleFrom(backgroundColor: _red),
            child: Text(tr('حذف', 'Delete')),
          ),
        ],
      ),
    );
    if (ok != true) return;
    final done = await _core.deleteProfile(p.id);
    if (!mounted) return;
    if (done) {
      if (_selected?.id == p.id) _selected = null;
      await _reloadProfiles();
      _showMessage(tr('پروفایل حذف شد', 'Profile deleted'));
    } else {
      _showMessage(tr('حذف ناموفق بود', 'Could not delete profile'));
    }
  }

  Future<void> _openProfileForm(ProfileInfo? existing) async {
    final result = await showDialog<ProfileInfo>(
      context: context,
      builder: (_) => _ProfileFormDialog(core: _core, existing: existing),
    );
    if (result == null || !mounted) return;
    await _reloadProfiles();
    setState(() {
      _selected = result;
      _powerUsesChain = false;
    });
    _showMessage('${tr('ذخیره شد', 'Saved')}: ${result.name}');
  }

  Future<void> _saveEngineSettings(AppSettings draft) async {
    final ok = await _core.setSettings(draft);
    if (!mounted) return;
    if (ok) {
      settingsNotifier.value = draft;
      _showMessage(tr('تنظیمات موتور ذخیره شد', 'Engine settings saved'));
    } else {
      _showMessage(tr('ذخیره ناموفق بود', 'Could not save'));
    }
  }

  Widget _singBoxPage() {
    if (!_sbSettingsLoaded) {
      final s = settingsNotifier.value;
      _sbDnsCtrl.text = s.dnsServer;
      _sbMtuCtrl.text = s.tunMtu == 0 ? '' : '${s.tunMtu}';
      _sbDialModeCtrl.text = s.dialMode;
      _sbSettingsLoaded = true;
    }
    final info = _engines.where((e) => e.kind == 'sing_box').firstOrNull;
    final mine = _profiles
        .where((p) => p.engine == 'sing_box')
        .where(
          (p) =>
              _sbQuery.isEmpty ||
              p.name.toLowerCase().contains(_sbQuery.toLowerCase()) ||
              p.server.toLowerCase().contains(_sbQuery.toLowerCase()),
        )
        .toList();
    // With subscription profiles loaded this list can exceed 100 cards;
    // only build the first 50 until the user asks for the rest.
    final capped = _sbQuery.isEmpty && !_sbShowAllProfiles && mine.length > 50;
    final visibleMine = capped ? mine.take(50).toList() : mine;
    final engineColor = _engineColor('sing_box');
    final compact = MediaQuery.sizeOf(context).width < 640;

    final profilesPanel = _SectionCard(
      icon: Icons.vpn_key_outlined,
      accentColor: engineColor,
      title: tr('پروفایل‌های sing-box', 'sing-box profiles'),
      subtitle: tr(
        'VLESS، VMess، Trojan، Shadowsocks، Hysteria2 و WireGuard',
        'VLESS, VMess, Trojan, Shadowsocks, Hysteria2 and WireGuard',
      ),
      trailing: _PillTag('${mine.length}'),
      children: [
        TextField(
          decoration: _engineSearchDecoration(
            tr('جستجو در پروفایل‌ها…', 'Search profiles…'),
          ),
          onChanged: (v) => setState(() {
            _sbQuery = v;
            _sbShowAllProfiles = false;
          }),
        ),
        const SizedBox(height: 10),
        if (mine.isEmpty)
          _EmptyState(
            icon: Icons.vpn_key_off_outlined,
            title: _profiles.isEmpty
                ? tr('پروفایل sing-box نداری', 'No sing-box profiles')
                : tr('پروفایلی با این جستجو پیدا نشد', 'No matching profiles'),
            subtitle: _profiles.isEmpty
                ? tr(
                    'با «افزودن پروفایل» لینک بده یا دستی بساز.',
                    'Add via link or build manually.',
                  )
                : tr('عبارت جستجو را عوض کن.', 'Try another search query.'),
          )
        else ...[
          for (final p in visibleMine)
            _ProfileCard(
              profile: p,
              selected: !_powerUsesChain && _selected?.id == p.id,
              pinging: _pinging.contains(p.id),
              onPing: () => _ping(0, p),
              onCopy: p.uri.isEmpty ? null : () => _copyProfileUri(p),
              onShare: () => _shareProfile(p),
              onEdit: () => _openProfileForm(p),
              onDelete: () => _deleteProfile(p),
              onSelect: () => setState(() {
                _selected = p;
                _powerUsesChain = false;
              }),
              onConnect: () {
                setState(() {
                  _selected = p;
                  _powerUsesChain = false;
                  _page = _Page.home;
                });
                _connectSelected();
              },
            ),
          if (capped)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: OutlinedButton.icon(
                onPressed: () => setState(() => _sbShowAllProfiles = true),
                icon: const Icon(Icons.expand_more_rounded, size: 18),
                label: Text(
                  tr(
                    'نمایش همه‌ی ${mine.length} پروفایل',
                    'Show all ${mine.length} profiles',
                  ),
                ),
              ),
            ),
        ],
      ],
    );

    final settingsPanel = _engineSettingsCard();

    return ListView(
      padding: _pagePad,
      children: [
        _EngineHeroBanner(
          kind: 'sing_box',
          title: 'sing-box',
          subtitle: _uiFa
              ? _engineDesc['sing_box']!.fa
              : _engineDesc['sing_box']!.en,
          statusState: info?.statusState ?? 'stopped',
          available: info?.available ?? true,
          actions: [
            FilledButton.icon(
              onPressed: () => _openProfileForm(null),
              icon: const Icon(Icons.add_rounded, size: 18),
              label: Text(tr('افزودن پروفایل', 'Add profile')),
              style: _enginePrimaryButtonStyle(engineColor),
            ),
          ],
        ),
        const SizedBox(height: 16),
        if (compact) ...[
          _EngineTabs(
            tabs: [
              (
                label: tr('پروفایل‌ها', 'Profiles'),
                icon: Icons.vpn_key_outlined,
              ),
              (label: tr('تنظیمات', 'Settings'), icon: Icons.tune_rounded),
            ],
            selected: _sbTab,
            onChanged: (i) => setState(() => _sbTab = i),
            color: engineColor,
          ),
          const SizedBox(height: 14),
          if (_sbTab == 0) profilesPanel else settingsPanel,
        ] else
          LayoutBuilder(
            builder: (context, c) {
              if (c.maxWidth < 940) {
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    profilesPanel,
                    const SizedBox(height: 16),
                    settingsPanel,
                  ],
                );
              }
              return Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(flex: 6, child: profilesPanel),
                  const SizedBox(width: 16),
                  Expanded(flex: 5, child: settingsPanel),
                ],
              );
            },
          ),
      ],
    );
  }

  Widget _engineSettingsCard() {
    final s = settingsNotifier.value;
    final engineColor = _engineColor('sing_box');
    final dnsField = TextField(
      controller: _sbDnsCtrl,
      textDirection: TextDirection.ltr,
      textAlign: TextAlign.left,
      decoration: InputDecoration(
        labelText: tr('سرور DNS ‏(DoH)', 'DNS server (DoH)'),
        hintText: 'https://8.8.8.8/dns-query',
        prefixIcon: const Icon(Icons.dns_outlined, size: 18),
      ),
    );
    final mtuField = TextField(
      controller: _sbMtuCtrl,
      keyboardType: TextInputType.number,
      textDirection: TextDirection.ltr,
      textAlign: TextAlign.left,
      decoration: InputDecoration(
        labelText: tr('‏MTU تونل (۰ = پیش‌فرض)', 'TUN MTU (0 = default)'),
      ),
    );
    final stackField = DropdownButtonFormField<String>(
      initialValue: s.tunStack,
      decoration: InputDecoration(labelText: tr('استک TUN', 'TUN stack')),
      items: const [
        DropdownMenuItem(value: 'system', child: Text('system')),
        DropdownMenuItem(value: 'gvisor', child: Text('gvisor')),
        DropdownMenuItem(value: 'mixed', child: Text('mixed')),
      ],
      onChanged: (v) {
        if (v == null) return;
        settingsNotifier.value = settingsNotifier.value.copyWith(tunStack: v);
        setState(() {});
      },
    );
    return _SectionCard(
      icon: Icons.tune_rounded,
      accentColor: engineColor,
      title: tr('تنظیمات موتور sing-box', 'sing-box engine settings'),
      subtitle: tr(
        'این تنظیمات روی همه‌ی پروفایل‌های sing-box اعمال می‌شود.',
        'These apply to every sing-box profile.',
      ),
      children: [
        dnsField,
        const SizedBox(height: 12),
        LayoutBuilder(
          builder: (context, c) {
            if (c.maxWidth < 420) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [mtuField, const SizedBox(height: 12), stackField],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: mtuField),
                const SizedBox(width: 12),
                Expanded(child: stackField),
              ],
            );
          },
        ),
        const SizedBox(height: 6),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          dense: true,
          visualDensity: VisualDensity.compact,
          title: Text(
            tr('Sniffing ترافیک', 'Traffic sniffing'),
            style: const TextStyle(fontFamily: 'Arad', fontSize: 13.5),
          ),
          subtitle: Text(
            tr(
              'تشخیص نوع ترافیک برای مسیریابی بهتر (مصرف CPU کمی بیشتر).',
              'Detect traffic type for better routing (slightly more CPU).',
            ),
            style: const TextStyle(
              fontFamily: 'Peyda',
              color: _textDim,
              fontSize: 11,
            ),
          ),
          value: s.sniffing,
          onChanged: (v) {
            settingsNotifier.value = settingsNotifier.value.copyWith(
              sniffing: v,
            );
            setState(() {});
          },
        ),
        const SizedBox(height: 10),
        Text(
          tr(
            'SNI Spoof / Dial Mode (Xray · مثل PattNG)',
            'SNI Spoof / Dial Mode (Xray · PattNG)',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
          ),
        ),
        const SizedBox(height: 6),
        TextField(
          controller: _sbDialModeCtrl,
          style: const TextStyle(fontSize: 12),
          decoration: InputDecoration(
            labelText: tr(
              'مقدار dialMode (فقط sing-box)',
              'dialMode (sing-box only)',
            ),
            hintText: 'Decoy222.auto.chatgpt.com',
            isDense: true,
            suffixIcon: _sbDialModeCtrl.text.trim().isNotEmpty
                ? IconButton(
                    icon: const Icon(Icons.clear_rounded, size: 18),
                    onPressed: () => setState(() => _sbDialModeCtrl.clear()),
                  )
                : null,
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 6),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final preset in const [
              (value: '', label: 'خاموش'),
              (
                value: 'Decoy222.auto.chatgpt.com',
                label: 'Decoy222 · chatgpt.com',
              ),
              (value: 'oob.0', label: 'oob.0'),
              (value: 'oob.0,0', label: 'oob.0,0'),
              (value: 'ttl.10', label: 'ttl.10'),
            ])
              _EngineFilterPill(
                label: preset.value.isEmpty ? tr('خاموش', 'Off') : preset.label,
                color: engineColor,
                selected: _sbDialModeCtrl.text.trim() == preset.value,
                onTap: () => setState(() {
                  _sbDialModeCtrl.text = preset.value;
                }),
              ),
          ],
        ),
        const SizedBox(height: 4),
        Text(
          tr(
            'از طریق libxray داخلی روی خروجی‌های sing-box و زنجیره اعمال می‌شود.',
            'Applied via bundled libxray to sing-box outbounds and chains.',
          ),
          style: const TextStyle(
            fontFamily: 'Peyda',
            color: _textDim,
            fontSize: 10.5,
            height: 1.35,
          ),
        ),
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            onPressed: () => _saveEngineSettings(
              settingsNotifier.value.copyWith(
                dnsServer: _sbDnsCtrl.text.trim(),
                tunMtu: int.tryParse(_sbMtuCtrl.text.trim()) ?? 0,
                dialMode: _sbDialModeCtrl.text.trim(),
              ),
            ),
            icon: const Icon(Icons.save_outlined, size: 17),
            label: Text(tr('ذخیره‌ی تنظیمات موتور', 'Save engine settings')),
            style: _enginePrimaryButtonStyle(engineColor, height: 44),
          ),
        ),
      ],
    );
  }

  // -- موتورها --------------------------------------------------------------------

  Widget _enginesPage() {
    return ListView(
      padding: _pagePad,
      children: [
        LayoutBuilder(
          builder: (context, c) {
            final cols = c.maxWidth >= 780 ? 2 : 1;
            const gap = 12.0;
            final w = cols == 1 ? c.maxWidth : (c.maxWidth - gap) / 2;
            return Wrap(
              spacing: gap,
              runSpacing: 2,
              children: [
                for (final e in _engines)
                  SizedBox(
                    width: w,
                    child: _EngineCard(
                      engine: e,
                      description: _engineDesc[e.kind] == null
                          ? null
                          : (_uiFa
                                ? _engineDesc[e.kind]!.fa
                                : _engineDesc[e.kind]!.en),
                      profileCount: e.kind == 'sing_box'
                          ? _profiles
                                .where((p) => p.engine == 'sing_box')
                                .length
                          : e.kind == 'xray'
                          ? _profiles
                                .where((p) => p.engine == 'xray')
                                .length
                          : null,
                      onTap: () => _openEngine(e.kind),
                    ),
                  ),
              ],
            );
          },
        ),
        const SizedBox(height: 10),
        Text(
          '${tr('پل ارتباطی هسته', 'Core bridge')}: ${_core.sourceLabel}',
          style: const TextStyle(color: _textDim, fontSize: 11.5),
        ),
      ],
    );
  }

  Widget _engineDetailPage(String kind) {
    final info = _engines.where((e) => e.kind == kind).firstOrNull;
    final desc = _engineDesc[kind];
    final profiles = _profiles.where((p) => p.engine == kind).toList();
    final chains = _chains
        .where((c) => c.uris.any((u) => _kindForUri(u) == kind))
        .toList();
    final color = _engineColor(kind);

    return ListView(
      padding: _pagePad,
      children: [
        _EngineHeroBanner(
          kind: kind,
          title: _engineLabel(kind),
          subtitle: desc == null ? '' : (_uiFa ? desc.fa : desc.en),
          statusState: info?.statusState ?? 'stopped',
          available: info?.available ?? false,
        ),
        const SizedBox(height: 16),
        _SectionCard(
          icon: Icons.vpn_key_outlined,
          accentColor: color,
          title: tr('پروفایل‌های این موتور', 'Profiles on this engine'),
          trailing: _PillTag('${profiles.length}'),
          children: [
            if (profiles.isEmpty)
              _EmptyState(
                icon: Icons.vpn_key_off_outlined,
                title: tr(
                  'پروفایلی برای این موتور نیست',
                  'No profiles for this engine',
                ),
                subtitle: tr(
                  'از بخش پروفایل‌ها با لینک مناسب اضافه‌اش کن.',
                  'Import one from the Profiles page with a matching link.',
                ),
              )
            else
              for (final p in profiles)
                _ProfileCard(
                  profile: p,
                  selected: !_powerUsesChain && _selected?.id == p.id,
                  pinging: _pinging.contains(p.id),
                  onPing: () => _ping(0, p),
                  onSelect: () => setState(() {
                    _selected = p;
                    _powerUsesChain = false;
                  }),
                  onConnect: () {
                    setState(() {
                      _selected = p;
                      _powerUsesChain = false;
                      _page = _Page.home;
                    });
                    _connectSelected();
                  },
                ),
          ],
        ),
        const SizedBox(height: 16),
        _SectionCard(
          icon: Icons.link_rounded,
          accentColor: color,
          title: tr('زنجیره‌های شامل این موتور', 'Chains using this engine'),
          trailing: _PillTag('${chains.length}'),
          children: [
            if (chains.isEmpty)
              _EmptyState(
                icon: Icons.link_off,
                title: tr(
                  'زنجیره‌ای با این موتور نیست',
                  'No chains with this engine',
                ),
                subtitle: tr(
                  'از سازنده‌ی زنجیره یکی بساز.',
                  'Build one in the chain builder.',
                ),
              )
            else
              for (final c in chains)
                _ChainCard(
                  chain: c,
                  selected: _isChainSelected(c),
                  onSelect: () => setState(() {
                    _selectedChain = c;
                    _powerUsesChain = true;
                  }),
                  onConnect: () {
                    setState(() {
                      _selectedChain = c;
                      _powerUsesChain = true;
                      _page = _Page.home;
                    });
                    _connectSelected();
                  },
                  onShare: () => _shareChain(c),
                  onEdit: () => _openBuilderForEdit(c),
                  onDelete: () => _deleteChain(c),
                ),
            const SizedBox(height: 6),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton.icon(
                onPressed: () => _go(_Page.builder),
                style: OutlinedButton.styleFrom(
                  minimumSize: const Size(0, 46),
                  side: BorderSide(color: color.withValues(alpha: 0.4)),
                ),
                icon: const Icon(Icons.add_link_rounded, size: 18),
                label: Text(
                  tr(
                    'ساخت زنجیره با این موتور',
                    'Build chain with this engine',
                  ),
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }
}

enum _Layout { mobile, tablet, desktop }

// ---------------------------------------------------------------------------
// تنظیمات
// ---------------------------------------------------------------------------

class _SettingsPage extends StatefulWidget {
  const _SettingsPage({required this.core});
  final VpnCoreService core;

  @override
  State<_SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<_SettingsPage> {
  late AppSettings _draft;
  bool _loaded = false;
  final _mixedCtrl = TextEditingController();
  final _clashCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _draft = settingsNotifier.value;
    _mixedCtrl.text = '${_draft.mixedPort}';
    _clashCtrl.text = '${_draft.clashPort}';
    _loaded = true;
  }

  @override
  void dispose() {
    _mixedCtrl.dispose();
    _clashCtrl.dispose();
    super.dispose();
  }

  String? _portError(String raw) {
    final text = raw.trim();
    if (text.isEmpty) {
      return tr('پورت را وارد کن', 'Enter a port number');
    }
    final value = int.tryParse(text);
    if (value == null || value < 1 || value > 65535) {
      return tr(
        'عدد پورت باید بین ۱ تا ۶۵۵۳۵ باشد',
        'Port must be between 1 and 65535',
      );
    }
    return null;
  }

  String? get _mixedError => _portError(_mixedCtrl.text);
  String? get _clashError => _portError(_clashCtrl.text);

  int get _mixedPort =>
      int.tryParse(_mixedCtrl.text.trim()) ?? _draft.mixedPort;
  int get _clashPort =>
      int.tryParse(_clashCtrl.text.trim()) ?? _draft.clashPort;

  bool get _hasChanges {
    final saved = settingsNotifier.value;
    return _draft.language != saved.language ||
        _draft.accent != saved.accent ||
        _draft.mode != saved.mode ||
        _draft.killSwitch != saved.killSwitch ||
        _mixedCtrl.text.trim() != '${saved.mixedPort}' ||
        _clashCtrl.text.trim() != '${saved.clashPort}';
  }

  bool get _canSave =>
      _hasChanges && _mixedError == null && _clashError == null;

  void _resetDraft() {
    final saved = settingsNotifier.value;
    setState(() {
      _draft = saved;
      _mixedCtrl.text = '${saved.mixedPort}';
      _clashCtrl.text = '${saved.clashPort}';
    });
  }

  Future<void> _save() async {
    if (!_canSave) return;
    final next = _draft.copyWith(mixedPort: _mixedPort, clashPort: _clashPort);
    final ok = await widget.core.setSettings(next);
    if (!mounted) return;
    if (ok) {
      settingsNotifier.value = next;
      setState(() => _draft = next);
      ScaffoldMessenger.of(context)
        ..clearSnackBars()
        ..showSnackBar(
          SnackBar(
            content: Row(
              children: [
                const Icon(Icons.check_circle_rounded, size: 18, color: _green),
                const SizedBox(width: 10),
                Expanded(child: Text(tr('تنظیمات ذخیره شد', 'Settings saved'))),
              ],
            ),
          ),
        );
    } else {
      ScaffoldMessenger.of(context)
        ..clearSnackBars()
        ..showSnackBar(
          SnackBar(
            content: Text(
              tr('ذخیره‌ی تنظیمات ناموفق بود', 'Could not save settings'),
            ),
          ),
        );
    }
  }

  Widget _settingBlock({
    required String title,
    required String subtitle,
    required Widget trailing,
  }) {
    return Wrap(
      spacing: 12,
      runSpacing: 10,
      alignment: WrapAlignment.spaceBetween,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 280),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                title,
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 13.5,
                  fontWeight: FontWeight.w600,
                ),
              ),
              const SizedBox(height: 2),
              Text(
                subtitle,
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  color: _textDim,
                  fontSize: 11,
                  height: 1.35,
                ),
              ),
            ],
          ),
        ),
        trailing,
      ],
    );
  }

  Widget _buildSaveBar(bool compact) {
    final invalid = _mixedError != null || _clashError != null;
    final accentColor = _accents[_draft.accent] ?? _accent;
    return Container(
      margin: EdgeInsets.fromLTRB(compact ? 16 : 24, 0, compact ? 16 : 24, 12),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: Color.lerp(_panel, accentColor, 0.09),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: accentColor.withValues(alpha: 0.36)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.32),
            blurRadius: 18,
            offset: const Offset(0, 8),
          ),
        ],
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          final narrow = c.maxWidth < 440;
          final label = Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                invalid ? Icons.error_outline_rounded : Icons.edit_rounded,
                size: 18,
                color: invalid ? _amber : accentColor,
              ),
              const SizedBox(width: 9),
              Flexible(
                child: Text(
                  invalid
                      ? tr('مقدار پورت‌ها را اصلاح کن', 'Fix the port values')
                      : tr(
                          'تغییرات ذخیره نشده داری',
                          'You have unsaved changes',
                        ),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 11.5,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          );
          if (narrow) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                label,
                const SizedBox(height: 10),
                Row(
                  children: [
                    Expanded(
                      child: OutlinedButton.icon(
                        onPressed: _resetDraft,
                        icon: const Icon(Icons.undo_rounded, size: 17),
                        label: Text(tr('بازگردانی', 'Reset')),
                      ),
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: FilledButton.icon(
                        onPressed: _canSave ? _save : null,
                        icon: const Icon(Icons.check_rounded, size: 17),
                        label: Text(tr('ذخیره تغییرات', 'Save changes')),
                      ),
                    ),
                  ],
                ),
              ],
            );
          }
          return Row(
            children: [
              Expanded(child: label),
              const SizedBox(width: 10),
              TextButton.icon(
                onPressed: _resetDraft,
                icon: const Icon(Icons.undo_rounded, size: 17),
                label: Text(tr('بازگردانی', 'Reset')),
              ),
              const SizedBox(width: 6),
              FilledButton.icon(
                onPressed: _canSave ? _save : null,
                icon: const Icon(Icons.check_rounded, size: 17),
                label: Text(tr('ذخیره', 'Save')),
              ),
            ],
          );
        },
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (!_loaded) return const SizedBox.shrink();
    final compact = MediaQuery.sizeOf(context).width < 600;
    final draftAccent = _accents[_draft.accent] ?? _accent;

    final appearanceCard = _SectionCard(
      icon: Icons.palette_outlined,
      title: tr('زبان و ظاهر', 'Language & appearance'),
      subtitle: tr(
        'زبان برنامه و رنگ اصلی رابط کاربری',
        'App language and primary accent color',
      ),
      children: [
        _settingBlock(
          title: tr('زبان رابط کاربری', 'Interface language'),
          subtitle: tr(
            'زبان منوها و متن‌های برنامه',
            'Language for menus and labels',
          ),
          trailing: SegmentedButton<String>(
            showSelectedIcon: false,
            segments: const [
              ButtonSegment(value: 'fa', label: Text('فارسی')),
              ButtonSegment(value: 'en', label: Text('English')),
            ],
            selected: {_draft.language},
            onSelectionChanged: (s) =>
                setState(() => _draft = _draft.copyWith(language: s.first)),
          ),
        ),
        const Divider(height: 30),
        _settingBlock(
          title: tr('رنگ اکسنت', 'Accent color'),
          subtitle: tr(
            'رنگ دکمه‌ها و بخش‌های فعال',
            'Color used for buttons and active states',
          ),
          trailing: Text(
            _accentName(_draft.accent),
            style: TextStyle(
              fontFamily: 'Peyda',
              fontSize: 11.5,
              fontWeight: FontWeight.w700,
              color: draftAccent,
            ),
          ),
        ),
        const SizedBox(height: 14),
        Wrap(
          spacing: 12,
          runSpacing: 12,
          children: [
            for (final entry in _accents.entries)
              Tooltip(
                message: _accentName(entry.key),
                child: Semantics(
                  button: true,
                  selected: _draft.accent == entry.key,
                  label: _accentName(entry.key),
                  child: GestureDetector(
                    onTap: () => setState(
                      () => _draft = _draft.copyWith(accent: entry.key),
                    ),
                    child: AnimatedContainer(
                      duration: const Duration(milliseconds: 200),
                      curve: Curves.easeOutCubic,
                      width: 42,
                      height: 42,
                      decoration: BoxDecoration(
                        color: entry.value,
                        shape: BoxShape.circle,
                        border: Border.all(
                          color: _draft.accent == entry.key
                              ? Colors.white
                              : Colors.white.withValues(alpha: 0.12),
                          width: _draft.accent == entry.key ? 3 : 1,
                        ),
                        boxShadow: _draft.accent == entry.key
                            ? [
                                BoxShadow(
                                  color: entry.value.withValues(alpha: 0.48),
                                  blurRadius: 16,
                                  spreadRadius: 1,
                                ),
                              ]
                            : null,
                      ),
                      child: AnimatedScale(
                        scale: _draft.accent == entry.key ? 1 : 0,
                        duration: const Duration(milliseconds: 180),
                        curve: Curves.easeOutBack,
                        child: const Icon(
                          Icons.check_rounded,
                          color: Colors.black87,
                          size: 19,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ],
    );

    final connectionCard = _SectionCard(
      icon: Icons.tune_rounded,
      title: tr('اتصال', 'Connection'),
      subtitle: tr(
        'نحوه‌ی عبور ترافیک از دستگاه',
        'How traffic leaves this device',
      ),
      children: [
        _settingBlock(
          title: tr('حالت اتصال', 'Connection mode'),
          subtitle: Platform.isAndroid
              ? tr(
                  'حالت تونل از VpnService اندروید استفاده می‌کند',
                  'Tunnel mode uses Android VpnService',
                )
              : tr(
                  'حالت تونل نیازمند سرویس privileged است',
                  'Tunnel mode requires the privileged service',
                ),
          trailing: SegmentedButton<String>(
            showSelectedIcon: false,
            segments: [
              ButtonSegment(
                value: 'proxy',
                icon: const Icon(Icons.swap_horiz_rounded, size: 16),
                label: Text(tr('پراکسی', 'Proxy')),
              ),
              ButtonSegment(
                value: 'tun',
                icon: const Icon(Icons.shield_rounded, size: 16),
                label: Text(tr('تونل (TUN)', 'Tunnel (TUN)')),
              ),
            ],
            selected: {_draft.mode},
            onSelectionChanged: (s) =>
                setState(() => _draft = _draft.copyWith(mode: s.first)),
          ),
        ),
        const SizedBox(height: 14),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
          decoration: BoxDecoration(
            color: _panel2.withValues(alpha: 0.52),
            borderRadius: BorderRadius.circular(14),
            border: Border.all(color: _strokeSoft),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Padding(
                padding: const EdgeInsets.only(top: 1),
                child: Icon(
                  _draft.mode == 'tun'
                      ? Icons.shield_rounded
                      : Icons.swap_horiz_rounded,
                  size: 16,
                  color: draftAccent,
                ),
              ),
              const SizedBox(width: 9),
              Expanded(
                child: Text(
                  _draft.mode == 'tun'
                      ? tr(
                          'همه‌ی ترافیک دستگاه از داخل تونل عبور می‌کند.',
                          'All device traffic is routed through the tunnel.',
                        )
                      : tr(
                          'فقط برنامه‌هایی که پراکسی محلی را تنظیم کرده‌اند از تونل استفاده می‌کنند.',
                          'Only apps configured with the local proxy use the tunnel.',
                        ),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 11.5,
                    height: 1.45,
                  ),
                ),
              ),
            ],
          ),
        ),
        const SizedBox(height: 8),
        SwitchListTile(
          contentPadding: EdgeInsets.zero,
          dense: true,
          secondary: Container(
            width: 36,
            height: 36,
            decoration: BoxDecoration(
              color: draftAccent.withValues(alpha: 0.12),
              borderRadius: BorderRadius.circular(11),
              border: Border.all(color: draftAccent.withValues(alpha: 0.18)),
            ),
            child: Icon(Icons.security_rounded, color: draftAccent, size: 18),
          ),
          title: Text(
            tr('Kill-switch', 'Kill-switch'),
            style: const TextStyle(
              fontFamily: 'Arad',
              fontSize: 13.5,
              fontWeight: FontWeight.w600,
            ),
          ),
          subtitle: Text(
            tr(
              'با قطع اتصال تونل، جلوی نشت ترافیک گرفته می‌شود.',
              'Block traffic if the tunnel drops.',
            ),
            style: const TextStyle(
              fontFamily: 'Peyda',
              color: _textDim,
              fontSize: 11,
              height: 1.35,
            ),
          ),
          value: _draft.killSwitch,
          onChanged: (v) =>
              setState(() => _draft = _draft.copyWith(killSwitch: v)),
        ),
      ],
    );

    final portsCard = _SectionCard(
      icon: Icons.settings_ethernet_rounded,
      title: tr('پورت‌ها', 'Ports'),
      subtitle: tr(
        'پورت‌های محلی پراکسی و Clash API',
        'Local proxy and Clash API ports',
      ),
      children: [
        LayoutBuilder(
          builder: (context, c) {
            final wide = c.maxWidth >= 420;
            final mixedField = TextField(
              controller: _mixedCtrl,
              keyboardType: TextInputType.number,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.left,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: tr('پورت SOCKS/HTTP ورودی', 'Mixed inbound port'),
                hintText: '18080',
                prefixIcon: const Icon(Icons.swap_horiz_rounded, size: 18),
                errorText: _mixedError,
                errorMaxLines: 2,
                helperText: wide
                    ? null
                    : tr('پیش‌فرض: 18080', 'Default: 18080'),
              ),
            );
            final clashField = TextField(
              controller: _clashCtrl,
              keyboardType: TextInputType.number,
              textDirection: TextDirection.ltr,
              textAlign: TextAlign.left,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: tr('پورت Clash API', 'Clash API port'),
                hintText: '9090',
                prefixIcon: const Icon(Icons.api_rounded, size: 18),
                errorText: _clashError,
                errorMaxLines: 2,
                helperText: wide ? null : tr('پیش‌فرض: 9090', 'Default: 9090'),
              ),
            );
            if (!wide) {
              return Column(
                children: [mixedField, const SizedBox(height: 12), clashField],
              );
            }
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(child: mixedField),
                const SizedBox(width: 12),
                Expanded(child: clashField),
              ],
            );
          },
        ),
        const SizedBox(height: 12),
        Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Padding(
              padding: EdgeInsets.only(top: 1),
              child: Icon(
                Icons.info_outline_rounded,
                size: 15,
                color: _textDim,
              ),
            ),
            const SizedBox(width: 7),
            Expanded(
              child: Text(
                tr(
                  'تغییر پورت‌ها از اتصال بعدی اعمال می‌شود.',
                  'Port changes apply from the next connection.',
                ),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  color: _textDim,
                  fontSize: 11,
                  height: 1.4,
                ),
              ),
            ),
          ],
        ),
      ],
    );

    return Column(
      children: [
        Expanded(
          child: ListView(
            padding: EdgeInsets.fromLTRB(
              compact ? 16 : 24,
              compact ? 6 : 10,
              compact ? 16 : 24,
              24,
            ),
            children: [
              LayoutBuilder(
                builder: (context, c) {
                  if (c.maxWidth < 900) {
                    return Column(
                      children: [
                        appearanceCard,
                        const SizedBox(height: 16),
                        connectionCard,
                        const SizedBox(height: 16),
                        portsCard,
                      ],
                    );
                  }
                  return Row(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Expanded(
                        child: Column(
                          children: [
                            appearanceCard,
                            const SizedBox(height: 16),
                            portsCard,
                          ],
                        ),
                      ),
                      const SizedBox(width: 16),
                      Expanded(child: connectionCard),
                    ],
                  );
                },
              ),
            ],
          ),
        ),
        AnimatedSwitcher(
          duration: const Duration(milliseconds: 200),
          child: _hasChanges
              ? KeyedSubtree(
                  key: const ValueKey('dirty'),
                  child: _buildSaveBar(compact),
                )
              : const SizedBox.shrink(key: ValueKey('clean')),
        ),
      ],
    );
  }

  String _accentName(String key) => switch (key) {
    'purple' => tr('بنفش', 'Purple'),
    'blue' => tr('آبی', 'Blue'),
    'green' => tr('سبز', 'Green'),
    'teal' => tr('فیروزه‌ای', 'Teal'),
    'pink' => tr('صورتی', 'Pink'),
    _ => key,
  };
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.children,
    this.icon,
    this.subtitle,
    this.accentColor,
    this.trailing,
  });
  final String title;
  final String? subtitle;
  final IconData? icon;
  final Color? accentColor;
  final Widget? trailing;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final compact = MediaQuery.sizeOf(context).width < 600;
    final accent = accentColor ?? _accent;
    return Container(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, Colors.white, 0.04)!,
            Color.lerp(_panel, _bgDeep, 0.22)!,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _strokeSoft),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.22),
            blurRadius: 22,
            offset: const Offset(0, 10),
          ),
        ],
      ),
      child: Material(
        type: MaterialType.transparency,
        child: Padding(
          padding: EdgeInsets.all(compact ? 16 : 20),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  if (icon != null) ...[
                    Container(
                      width: 40,
                      height: 40,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            accent.withValues(alpha: 0.22),
                            accent.withValues(alpha: 0.08),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(13),
                        border: Border.all(
                          color: accent.withValues(alpha: 0.25),
                        ),
                      ),
                      child: Icon(icon, color: accent, size: 19),
                    ),
                    const SizedBox(width: 12),
                  ],
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          title,
                          style: const TextStyle(
                            fontFamily: 'Arad',
                            fontWeight: FontWeight.w700,
                            fontSize: 15.5,
                          ),
                        ),
                        if (subtitle != null) ...[
                          const SizedBox(height: 3),
                          Text(
                            subtitle!,
                            style: const TextStyle(
                              fontFamily: 'Peyda',
                              color: _textDim,
                              fontSize: 11,
                              height: 1.4,
                            ),
                          ),
                        ],
                      ],
                    ),
                  ),
                  if (trailing != null) ...[
                    const SizedBox(width: 10),
                    trailing!,
                  ],
                ],
              ),
              const SizedBox(height: 16),
              ...children,
            ],
          ),
        ),
      ),
    );
  }
}

class _PillTag extends StatelessWidget {
  const _PillTag(this.text, {this.color});
  final String text;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final c = color ?? _textDim;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
      decoration: BoxDecoration(
        color: color == null
            ? _panel2.withValues(alpha: 0.55)
            : c.withValues(alpha: 0.13),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(
          color: color == null ? _strokeSoft : c.withValues(alpha: 0.28),
        ),
      ),
      child: Text(
        text,
        style: TextStyle(
          fontFamily: 'Peyda',
          fontSize: 10,
          fontWeight: FontWeight.w500,
          color: color == null
              ? _textDim
              : Colors.white.withValues(alpha: 0.92),
        ),
      ),
    );
  }
}

class _EngineTabs extends StatelessWidget {
  const _EngineTabs({
    required this.tabs,
    required this.selected,
    required this.onChanged,
    required this.color,
  });
  final List<({String label, IconData icon})> tabs;
  final int selected;
  final ValueChanged<int> onChanged;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(4),
      decoration: BoxDecoration(
        color: _bgDeep.withValues(alpha: 0.5),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _strokeSoft),
      ),
      child: Row(
        children: [
          for (var i = 0; i < tabs.length; i++) ...[
            if (i > 0) const SizedBox(width: 4),
            Expanded(
              child: Material(
                color: Colors.transparent,
                borderRadius: BorderRadius.circular(10),
                clipBehavior: Clip.antiAlias,
                child: InkWell(
                  onTap: () => onChanged(i),
                  child: AnimatedContainer(
                    duration: const Duration(milliseconds: 180),
                    curve: Curves.easeOutCubic,
                    height: 36,
                    alignment: Alignment.center,
                    padding: const EdgeInsets.symmetric(horizontal: 6),
                    decoration: BoxDecoration(
                      color: selected == i
                          ? color.withValues(alpha: 0.18)
                          : Colors.transparent,
                      borderRadius: BorderRadius.circular(10),
                      border: Border.all(
                        color: selected == i
                            ? color.withValues(alpha: 0.46)
                            : Colors.transparent,
                      ),
                    ),
                    child: Text(
                      tabs[i].label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      textAlign: TextAlign.center,
                      style: TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 11,
                        fontWeight: selected == i
                            ? FontWeight.w700
                            : FontWeight.w600,
                        color: selected == i ? Colors.white : _textDim,
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

// ---------------------------------------------------------------------------
// ویجت‌ها
// ---------------------------------------------------------------------------

class _SplashView extends StatefulWidget {
  const _SplashView({this.error, required this.onRetry});
  final String? error;
  final VoidCallback onRetry;

  @override
  State<_SplashView> createState() => _SplashViewState();
}

class _SplashViewState extends State<_SplashView>
    with SingleTickerProviderStateMixin {
  late final AnimationController _c;
  bool _reduceMotion = false;

  @override
  void initState() {
    super.initState();
    _c = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2200),
    )..repeat();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final reduce = MediaQuery.disableAnimationsOf(context);
    if (reduce == _reduceMotion) return;
    _reduceMotion = reduce;
    if (reduce) {
      _c
        ..stop()
        ..value = 0;
    } else {
      _c.repeat();
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final failed = widget.error != null;
    return Scaffold(
      body: DecoratedBox(
        decoration: BoxDecoration(
          gradient: RadialGradient(
            center: const Alignment(0, -0.2),
            radius: 1.15,
            colors: [_accent.withValues(alpha: 0.16), _bg, _bgDeep],
            stops: const [0, 0.5, 1],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  SizedBox(
                    width: 152,
                    height: 152,
                    child: AnimatedBuilder(
                      animation: _c,
                      builder: (context, _) => Stack(
                        alignment: Alignment.center,
                        children: [
                          CustomPaint(
                            size: const Size.square(152),
                            painter: _SplashRingPainter(t: _c.value),
                          ),
                          Transform.scale(
                            scale: 1 + 0.035 * math.sin(_c.value * math.pi * 2),
                            child: const _LogoMark(size: 72),
                          ),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 26),
                  const Text(
                    'Gozar',
                    style: TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 30,
                      fontWeight: FontWeight.w800,
                      letterSpacing: -0.6,
                    ),
                  ),
                  const SizedBox(height: 8),
                  Text(
                    tr('کلاینت چندموتوره‌ی VPN', 'Multi-engine VPN client'),
                    style: const TextStyle(color: _textDim, fontSize: 12),
                  ),
                  const SizedBox(height: 28),
                  if (failed) ...[
                    Container(
                      constraints: const BoxConstraints(maxWidth: 420),
                      padding: const EdgeInsets.all(16),
                      decoration: BoxDecoration(
                        color: _red.withValues(alpha: 0.10),
                        borderRadius: BorderRadius.circular(18),
                        border: Border.all(color: _red.withValues(alpha: 0.30)),
                      ),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          const Icon(
                            Icons.error_outline_rounded,
                            color: _red,
                            size: 26,
                          ),
                          const SizedBox(height: 10),
                          Text(
                            tr(
                              'راه‌اندازی هسته ناموفق بود',
                              'Core failed to start',
                            ),
                            style: const TextStyle(fontFamily: 'Arad', fontWeight: FontWeight.w700),
                          ),
                          const SizedBox(height: 6),
                          Text(
                            widget.error!,
                            maxLines: 4,
                            overflow: TextOverflow.ellipsis,
                            textAlign: TextAlign.center,
                            style: const TextStyle(
                              color: _textDim,
                              fontSize: 11.5,
                              height: 1.5,
                            ),
                          ),
                          const SizedBox(height: 14),
                          FilledButton.icon(
                            onPressed: widget.onRetry,
                            icon: const Icon(Icons.refresh_rounded, size: 18),
                            label: Text(tr('تلاش دوباره', 'Retry')),
                          ),
                        ],
                      ),
                    ),
                  ] else ...[
                    SizedBox(
                      width: 220,
                      child: ClipRRect(
                        borderRadius: BorderRadius.circular(999),
                        child: LinearProgressIndicator(
                          minHeight: 3,
                          backgroundColor: _panel2,
                          valueColor: AlwaysStoppedAnimation<Color>(_accent),
                        ),
                      ),
                    ),
                    const SizedBox(height: 16),
                    Text(
                      tr(
                        'در حال راه‌اندازی هسته‌ی Gozar…',
                        'Starting the Gozar core…',
                      ),
                      style: const TextStyle(color: _textDim, fontSize: 11.5),
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _SplashRingPainter extends CustomPainter {
  _SplashRingPainter({required this.t});
  final double t;

  @override
  void paint(Canvas canvas, Size size) {
    final c = size.center(Offset.zero);
    final r = size.shortestSide / 2;
    canvas.drawCircle(
      c,
      r,
      Paint()
        ..shader = RadialGradient(
          colors: [
            _accent.withValues(alpha: 0.22),
            _accent.withValues(alpha: 0),
          ],
        ).createShader(Rect.fromCircle(center: c, radius: r)),
    );
    final ringR = r * 0.78;
    canvas.drawCircle(
      c,
      ringR,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.4
        ..color = _accent.withValues(alpha: 0.16),
    );
    final rect = Rect.fromCircle(center: c, radius: ringR);
    for (var i = 0; i < 2; i++) {
      final start = t * math.pi * 2 + i * math.pi;
      canvas.drawArc(
        rect,
        start,
        1.3,
        false,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.6
          ..strokeCap = StrokeCap.round
          ..color = _accent.withValues(alpha: i == 0 ? 0.9 : 0.35),
      );
    }
    for (var i = 0; i < 3; i++) {
      final a = -t * math.pi * 2 + i * math.pi * 2 / 3;
      final p = c + Offset(math.cos(a), math.sin(a)) * r * 0.9;
      canvas.drawCircle(
        p,
        2.4,
        Paint()..color = _accent.withValues(alpha: 0.5),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _SplashRingPainter old) => old.t != t;
}

IconData _engineIcon(String kind) => switch (kind) {
  'sing_box' => Icons.blur_on_rounded,
  'xray' => Icons.bolt_rounded,
  'psiphon' => Icons.public_rounded,
  'aether' => Icons.auto_awesome_rounded,
  'lantern' => Icons.lightbulb_outline_rounded,
  'proton' => Icons.shield_outlined,
  _ => Icons.memory_rounded,
};

Color _engineColor(String kind) => switch (kind) {
  'aether' => const Color(0xFFFFB020),
  'lantern' => const Color(0xFF60A5FA),
  'psiphon' => const Color(0xFF3DDC84),
  'proton' => const Color(0xFF8B7BFF),
  'xray' => const Color(0xFFF472B6),
  _ => _accent,
};

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.page,
    required this.engineKind,
    required this.onGo,
    required this.onEngine,
    required this.connected,
    required this.coreVersion,
    this.profileCount = 0,
    this.engines = const [],
  });
  final _Page page;
  final String? engineKind;
  final ValueChanged<_Page> onGo;
  final ValueChanged<String> onEngine;
  final bool connected;
  final String? coreVersion;
  final int profileCount;
  final List<EngineInfo> engines;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: 244,
      margin: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [Color(0xFF1A1A22), _panel],
        ),
        borderRadius: BorderRadius.circular(28),
        border: Border.all(color: _stroke),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.35),
            blurRadius: 28,
            offset: const Offset(0, 12),
          ),
        ],
      ),
      child: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 20, 18, 16),
            child: Row(
              children: [
                const _LogoMark(size: 40),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Gozar',
                        style: TextStyle(
                          fontFamily: 'Arad',
                          fontSize: 18,
                          fontWeight: FontWeight.w800,
                          letterSpacing: -0.3,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        tr('کلاینت چندموتوره‌ی VPN', 'Multi-engine VPN'),
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(color: _textDim, fontSize: 10),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          Expanded(
            child: ListView(
              padding: const EdgeInsets.fromLTRB(10, 0, 10, 8),
              children: [
                _groupLabel(tr('فضای کاری', 'WORKSPACE')),
                _navItem(
                  icon: Icons.space_dashboard_outlined,
                  label: tr('خانه', 'Home'),
                  selected: page == _Page.home,
                  onTap: () => onGo(_Page.home),
                ),
                _navItem(
                  icon: Icons.vpn_key_outlined,
                  label: tr('پروفایل‌ها', 'Profiles'),
                  selected: page == _Page.profiles,
                  badge: profileCount > 0 ? '$profileCount' : null,
                  onTap: () => onGo(_Page.profiles),
                ),
                _navItem(
                  icon: Icons.add_link_rounded,
                  label: tr('ساخت زنجیره', 'Chain builder'),
                  selected: page == _Page.builder,
                  onTap: () => onGo(_Page.builder),
                ),
                _navItem(
                  icon: Icons.alt_route_rounded,
                  label: tr('مسیریابی هوشمند', 'Smart routing'),
                  selected: page == _Page.smartRouting,
                  onTap: () => onGo(_Page.smartRouting),
                ),
                _navItem(
                  icon: Icons.send_rounded,
                  label: tr('پروکسی تلگرام', 'Telegram proxy'),
                  selected: page == _Page.mtproto,
                  onTap: () => onGo(_Page.mtproto),
                ),
                const SizedBox(height: 8),
                _groupLabel(tr('موتورها', 'ENGINES')),
                _navItem(
                  icon: Icons.apps_rounded,
                  label: tr('همه‌ی موتورها', 'All engines'),
                  selected: page == _Page.engines,
                  onTap: () => onGo(_Page.engines),
                ),
                for (final kind in const [
                  'sing_box',
                  'xray',
                  'psiphon',
                  'aether',
                  'lantern',
                ])
                  _navItem(
                    icon: _engineIcon(kind),
                    label: _engineLabel(kind),
                    selected: page == _Page.engineDetail && engineKind == kind,
                    liveDot: engines.any(
                      (e) => e.kind == kind && e.statusState == 'connected',
                    ),
                    onTap: () => onEngine(kind),
                  ),
                const SizedBox(height: 8),
                _groupLabel(tr('سیستم', 'SYSTEM')),
                _navItem(
                  icon: Icons.settings_outlined,
                  label: tr('تنظیمات', 'Settings'),
                  selected: page == _Page.settings,
                  onTap: () => onGo(_Page.settings),
                ),
              ],
            ),
          ),
          Container(
            margin: const EdgeInsets.fromLTRB(12, 4, 12, 12),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            decoration: BoxDecoration(
              color: _panel2.withValues(alpha: 0.5),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: _strokeSoft),
            ),
            child: Row(
              children: [
                Container(
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(
                    color: connected ? _green : _textDim,
                    shape: BoxShape.circle,
                    boxShadow: connected
                        ? [
                            BoxShadow(
                              color: _green.withValues(alpha: 0.6),
                              blurRadius: 8,
                              spreadRadius: 1,
                            ),
                          ]
                        : null,
                  ),
                ),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        connected
                            ? tr('اتصال فعال', 'Connection active')
                            : tr('قطع', 'Disconnected'),
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: connected ? Colors.white : _textDim,
                        ),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        coreVersion == null
                            ? 'Gozar'
                            : 'vpn-core v$coreVersion',
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 9.5, color: _textDim),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _groupLabel(String text) => Padding(
    padding: const EdgeInsets.fromLTRB(12, 12, 12, 6),
    child: Text(
      text,
      style: const TextStyle(
        color: _textDim,
        fontSize: 9.5,
        fontWeight: FontWeight.w700,
        letterSpacing: 0.6,
      ),
    ),
  );

  Widget _navItem({
    required IconData icon,
    required String label,
    required bool selected,
    required VoidCallback onTap,
    String? badge,
    bool liveDot = false,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 2),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(14),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 200),
            curve: Curves.easeOutCubic,
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 10),
            decoration: BoxDecoration(
              color: selected
                  ? _accent.withValues(alpha: 0.14)
                  : Colors.transparent,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(
                color: selected
                    ? _accent.withValues(alpha: 0.26)
                    : Colors.transparent,
              ),
            ),
            child: Row(
              children: [
                AnimatedContainer(
                  duration: const Duration(milliseconds: 200),
                  width: 3,
                  height: selected ? 18 : 8,
                  decoration: BoxDecoration(
                    color: selected ? _accent : Colors.transparent,
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
                const SizedBox(width: 9),
                Icon(icon, size: 19, color: selected ? _accent : _textDim),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    label,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: selected ? Colors.white : _textDim,
                      fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                      fontSize: 12,
                    ),
                  ),
                ),
                if (liveDot)
                  Container(
                    width: 7,
                    height: 7,
                    decoration: BoxDecoration(
                      color: _green,
                      shape: BoxShape.circle,
                      boxShadow: [
                        BoxShadow(
                          color: _green.withValues(alpha: 0.65),
                          blurRadius: 6,
                        ),
                      ],
                    ),
                  )
                else if (badge != null)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 7,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: selected
                          ? _accent.withValues(alpha: 0.22)
                          : _panel2,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      badge,
                      style: TextStyle(
                        fontSize: 9.5,
                        fontWeight: FontWeight.w700,
                        color: selected ? _accent : _textDim,
                      ),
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

class _IconRail extends StatelessWidget {
  const _IconRail({
    required this.page,
    required this.onGo,
    required this.connected,
  });
  final _Page page;
  final ValueChanged<_Page> onGo;
  final bool connected;

  @override
  Widget build(BuildContext context) {
    Widget item(_Page p, IconData icon, String tip) {
      final sel = page == p;
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 3),
        child: Tooltip(
          message: tip,
          child: Material(
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(15),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: () => onGo(p),
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 200),
                width: 46,
                height: 44,
                decoration: BoxDecoration(
                  color: sel
                      ? _accent.withValues(alpha: 0.16)
                      : Colors.transparent,
                  borderRadius: BorderRadius.circular(15),
                  border: Border.all(
                    color: sel
                        ? _accent.withValues(alpha: 0.28)
                        : Colors.transparent,
                  ),
                ),
                child: Icon(icon, size: 21, color: sel ? _accent : _textDim),
              ),
            ),
          ),
        ),
      );
    }

    return Container(
      width: 76,
      margin: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [Color(0xFF1A1A22), _panel],
        ),
        borderRadius: BorderRadius.circular(28),
        border: Border.all(color: _stroke),
      ),
      child: Column(
        children: [
          const Padding(
            padding: EdgeInsets.only(top: 18, bottom: 12),
            child: _LogoMark(size: 38),
          ),
          Expanded(
            child: ListView(
              padding: const EdgeInsets.symmetric(horizontal: 14),
              children: [
                Center(
                  child: item(
                    _Page.home,
                    Icons.space_dashboard_outlined,
                    tr('خانه', 'Home'),
                  ),
                ),
                Center(
                  child: item(
                    _Page.profiles,
                    Icons.vpn_key_outlined,
                    tr('پروفایل‌ها', 'Profiles'),
                  ),
                ),
                Center(
                  child: item(
                    _Page.builder,
                    Icons.add_link_rounded,
                    tr('ساخت زنجیره', 'Builder'),
                  ),
                ),
                Center(
                  child: item(
                    _Page.smartRouting,
                    Icons.alt_route_rounded,
                    tr('هوشمند', 'Smart'),
                  ),
                ),
                Center(
                  child: item(
                    _Page.engines,
                    Icons.apps_rounded,
                    tr('موتورها', 'Engines'),
                  ),
                ),
                Center(
                  child: item(
                    _Page.settings,
                    Icons.settings_outlined,
                    tr('تنظیمات', 'Settings'),
                  ),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.only(bottom: 16, top: 6),
            child: Container(
              width: 9,
              height: 9,
              decoration: BoxDecoration(
                color: connected ? _green : _textDim,
                shape: BoxShape.circle,
                boxShadow: connected
                    ? [
                        BoxShadow(
                          color: _green.withValues(alpha: 0.6),
                          blurRadius: 8,
                          spreadRadius: 1,
                        ),
                      ]
                    : null,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _BottomBar extends StatelessWidget {
  const _BottomBar({required this.page, required this.onGo, this.onMore});
  final _Page page;
  final ValueChanged<_Page> onGo;
  final VoidCallback? onMore;

  @override
  Widget build(BuildContext context) {
    final items =
        <({_Page? page, IconData icon, IconData activeIcon, String label})>[
          (
            page: _Page.home,
            icon: Icons.space_dashboard_outlined,
            activeIcon: Icons.space_dashboard_rounded,
            label: tr('خانه', 'Home'),
          ),
          (
            page: _Page.profiles,
            icon: Icons.vpn_key_outlined,
            activeIcon: Icons.vpn_key_rounded,
            label: tr('پروفایل‌ها', 'Profiles'),
          ),
          (
            page: _Page.settings,
            icon: Icons.settings_outlined,
            activeIcon: Icons.settings_rounded,
            label: tr('تنظیمات', 'Settings'),
          ),
          (
            page: null,
            icon: Icons.grid_view_rounded,
            activeIcon: Icons.grid_view_rounded,
            label: tr('بیشتر', 'More'),
          ),
        ];
    final selectedIndex = switch (page) {
      _Page.home => 0,
      _Page.profiles => 1,
      _Page.settings => 2,
      _ => 3,
    };
    return SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(14, 4, 14, 10),
        child: Container(
          decoration: BoxDecoration(
            color: _panel.withValues(alpha: 0.78),
            borderRadius: BorderRadius.circular(26),
            border: Border.all(color: _strokeSoft),
            boxShadow: [
              BoxShadow(
                color: Colors.black.withValues(alpha: 0.38),
                blurRadius: 20,
                offset: const Offset(0, 8),
                spreadRadius: -6,
              ),
              BoxShadow(
                color: _accent.withValues(alpha: 0.08),
                blurRadius: 24,
                offset: const Offset(0, 4),
                spreadRadius: -8,
              ),
            ],
          ),
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          child: Row(
          children: [
            for (var i = 0; i < items.length; i++)
              Expanded(
                child: _BottomItem(
                  icon: items[i].icon,
                  activeIcon: items[i].activeIcon,
                  label: items[i].label,
                  selected: i == selectedIndex,
                  onTap: () {
                    final target = items[i].page;
                    if (target == null) {
                      onMore?.call();
                    } else {
                      onGo(target);
                    }
                  },
                ),
              ),
          ],
        ),
        ),
      ),
    );
  }
}

class _BottomItem extends StatelessWidget {
  const _BottomItem({
    required this.icon,
    required this.activeIcon,
    required this.label,
    required this.selected,
    required this.onTap,
  });
  final IconData icon;
  final IconData activeIcon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(18),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(18),
        splashColor: _accent.withValues(alpha: 0.14),
        highlightColor: _accent.withValues(alpha: 0.07),
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 220),
          curve: Curves.easeOutCubic,
          margin: const EdgeInsets.symmetric(horizontal: 2),
          padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 4),
          decoration: BoxDecoration(
            color: selected
                ? _accent.withValues(alpha: 0.13)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(18),
            border: Border.all(
              color: selected
                  ? _accent.withValues(alpha: 0.28)
                  : Colors.transparent,
            ),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              AnimatedScale(
                scale: selected ? 1.08 : 1,
                duration: const Duration(milliseconds: 200),
                curve: Curves.easeOutCubic,
                child: Icon(
                  selected ? activeIcon : icon,
                  size: 22,
                  color: selected ? _accent : _textDim,
                ),
              ),
              const SizedBox(height: 3),
              Text(
                label,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10.5,
                  fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
                  color: selected ? _accent : _textDim,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _LogoMark extends StatelessWidget {
  const _LogoMark({this.size = 38});
  final double size;

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: BoxDecoration(
        borderRadius: BorderRadius.circular(size * 0.28),
        boxShadow: [
          BoxShadow(
            color: _accent.withValues(alpha: 0.32),
            blurRadius: size * 0.5,
            offset: Offset(0, size * 0.16),
          ),
        ],
      ),
      clipBehavior: Clip.antiAlias,
      child: Image.asset(
        'assets/images/gozar_logo.png',
        fit: BoxFit.cover,
        filterQuality: FilterQuality.medium,
      ),
    );
  }
}

class _HeaderChip extends StatelessWidget {
  const _HeaderChip({
    required this.label,
    this.icon,
    this.dotColor,
    this.active = false,
    this.tooltip,
    this.onTap,
  });
  final String label;
  final IconData? icon;
  final Color? dotColor;
  final bool active;
  final String? tooltip;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final fg = active ? Colors.white : _textDim;
    final body = Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
      decoration: BoxDecoration(
        color: active
            ? _accent.withValues(alpha: 0.14)
            : _panel.withValues(alpha: 0.78),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(
          color: active ? _accent.withValues(alpha: 0.34) : _strokeSoft,
        ),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          if (dotColor != null)
            _LiveDot(color: dotColor!, size: 7, pulsing: active),
          if (icon != null)
            Icon(icon, size: 14, color: active ? _accent : _textDim),
          if (dotColor != null || icon != null) const SizedBox(width: 7),
          Text(
            label,
            style: TextStyle(
              color: fg,
              fontSize: 11,
              fontWeight: FontWeight.w600,
            ),
          ),
        ],
      ),
    );
    final chip = onTap == null
        ? body
        : Material(
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(999),
            clipBehavior: Clip.antiAlias,
            child: InkWell(onTap: onTap, child: body),
          );
    return tooltip == null ? chip : Tooltip(message: tooltip!, child: chip);
  }
}

class _TopBar extends StatelessWidget {
  const _TopBar({
    required this.title,
    required this.coreVersion,
    required this.sourceLabel,
    required this.connected,
    this.parentTitle,
    this.onBack,
    this.activeLabel,
    this.onStatusTap,
    this.onModeTap,
  });
  final String title;
  final String? coreVersion;
  final String sourceLabel;
  final bool connected;
  final String? parentTitle;
  final VoidCallback? onBack;
  final String? activeLabel;
  final VoidCallback? onStatusTap;
  final VoidCallback? onModeTap;

  @override
  Widget build(BuildContext context) {
    final mode = settingsNotifier.value.mode;
    return LayoutBuilder(
      builder: (context, c) {
        final compact = c.maxWidth < 700;
        final showMode = c.maxWidth >= 640;
        final showCore = c.maxWidth >= 920;
        final versionText = coreVersion == null
            ? sourceLabel
            : 'vpn-core v$coreVersion';
        return Padding(
          padding: EdgeInsets.fromLTRB(
            compact ? 18 : 28,
            compact ? 16 : 18,
            compact ? 18 : 28,
            compact ? 6 : 8,
          ),
          child: Row(
            children: [
              if (onBack != null) ...[
                Material(
                  color: _panel.withValues(alpha: 0.78),
                  borderRadius: BorderRadius.circular(12),
                  clipBehavior: Clip.antiAlias,
                  child: InkWell(
                    onTap: onBack,
                    child: Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(color: _strokeSoft),
                      ),
                      child: const Icon(Icons.arrow_back_rounded, size: 18),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
              ],
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (parentTitle != null)
                      Text(
                        parentTitle!,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          color: _textDim,
                          fontSize: 10.5,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    AnimatedSwitcher(
                      duration: const Duration(milliseconds: 220),
                      transitionBuilder: (child, anim) => FadeTransition(
                        opacity: anim,
                        child: SlideTransition(
                          position:
                              Tween<Offset>(
                                begin: const Offset(0.03, 0),
                                end: Offset.zero,
                              ).animate(
                                CurvedAnimation(
                                  parent: anim,
                                  curve: Curves.easeOutCubic,
                                ),
                              ),
                          child: child,
                        ),
                      ),
                      child: Text(
                        title,
                        key: ValueKey(title),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontFamily: 'Arad',
                          fontSize: compact ? 21 : 24,
                          fontWeight: FontWeight.w800,
                          letterSpacing: -0.5,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 12),
              if (showMode) ...[
                _HeaderChip(
                  icon: mode == 'tun'
                      ? Icons.tune_rounded
                      : Icons.swap_horiz_rounded,
                  label: mode == 'tun'
                      ? tr('حالت تونل', 'TUN mode')
                      : tr('حالت پراکسی', 'Proxy mode'),
                  tooltip: tr('تغییر سریع حالت اتصال', 'Quick toggle mode'),
                  onTap: onModeTap,
                ),
                const SizedBox(width: 8),
              ],
              _HeaderChip(
                dotColor: connected ? _green : _textDim,
                label: connected
                    ? (activeLabel != null &&
                              activeLabel!.isNotEmpty &&
                              c.maxWidth >= 760
                          ? '${tr('متصل', 'Online')} · ${activeLabel!}'
                          : tr('متصل', 'Online'))
                    : tr('قطع', 'Offline'),
                active: connected,
                onTap: onStatusTap,
              ),
              if (showCore) ...[
                const SizedBox(width: 8),
                _HeaderChip(
                  icon: Icons.memory_rounded,
                  label: versionText,
                  tooltip: sourceLabel,
                ),
              ],
            ],
          ),
        );
      },
    );
  }
}

enum _SiteCheckState { idle, checking, ok, fail }

class _SiteCheck {
  const _SiteCheck({
    required this.id,
    required this.labelFa,
    required this.labelEn,
    required this.url,
    required this.icon,
    this.state = _SiteCheckState.idle,
    this.latencyMs,
    this.error,
  });

  final String id;
  final String labelFa;
  final String labelEn;
  final String url;
  final IconData icon;
  final _SiteCheckState state;
  final int? latencyMs;
  final String? error;

  _SiteCheck copyWith({
    _SiteCheckState? state,
    int? latencyMs,
    bool clearLatency = false,
    String? error,
    bool clearError = false,
  }) => _SiteCheck(
    id: id,
    labelFa: labelFa,
    labelEn: labelEn,
    url: url,
    icon: icon,
    state: state ?? this.state,
    latencyMs: clearLatency ? null : (latencyMs ?? this.latencyMs),
    error: clearError ? null : (error ?? this.error),
  );
}

// ---------------------------------------------------------------------------
// Home page polish helpers (shared by the hero, stats and quick actions).
// ---------------------------------------------------------------------------

/// One-shot staggered entrance (fade + subtle rise). Uses a single controller
/// with an interval instead of delayed timers, so it is safe in widget tests.
class _Reveal extends StatefulWidget {
  const _Reveal({required this.child, this.delay = Duration.zero});
  final Widget child;
  final Duration delay;

  @override
  State<_Reveal> createState() => _RevealState();
}

class _RevealState extends State<_Reveal> with SingleTickerProviderStateMixin {
  static const _fadeMs = 460;
  late final AnimationController _c;
  late final Animation<double> _opacity;
  late final Animation<Offset> _offset;
  late final Animation<double> _scale;
  bool _started = false;

  @override
  void initState() {
    super.initState();
    final delayMs = widget.delay.inMilliseconds;
    final totalMs = _fadeMs + delayMs;
    _c = AnimationController(
      vsync: this,
      duration: Duration(milliseconds: totalMs),
    );
    final curve = CurvedAnimation(
      parent: _c,
      curve: Interval(delayMs / totalMs, 1.0, curve: Curves.easeOutCubic),
    );
    _opacity = curve;
    _offset = Tween<Offset>(
      begin: const Offset(0, 0.035),
      end: Offset.zero,
    ).animate(curve);
    _scale = Tween<double>(begin: 0.985, end: 1).animate(curve);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_started) return;
    _started = true;
    if (MediaQuery.disableAnimationsOf(context)) {
      _c.value = 1;
    } else {
      _c.forward();
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return FadeTransition(
      opacity: _opacity,
      child: SlideTransition(
        position: _offset,
        child: ScaleTransition(scale: _scale, child: widget.child),
      ),
    );
  }
}

/// A softly pulsing status dot (stops animating when [pulsing] is false or
/// the platform asks for reduced motion).
class _LiveDot extends StatefulWidget {
  const _LiveDot({required this.color, this.size = 7, this.pulsing = true});
  final Color color;
  final double size;
  final bool pulsing;

  @override
  State<_LiveDot> createState() => _LiveDotState();
}

class _LiveDotState extends State<_LiveDot> {
  // Timer-stepped pulse instead of an AnimationController: a vsync ticker
  // forces a full frame render 60x/s for the entire page even when only this
  // 7px dot changes. Stepping at 4fps limits repaint to the dot's own
  // RepaintBoundary a few times per second.
  static const int _steps = 6;
  Timer? _timer;
  int _step = 0;
  bool _up = true;
  bool _configured = false;

  void _configure() {
    _timer?.cancel();
    _timer = null;
    final reduce = MediaQuery.disableAnimationsOf(context);
    if (reduce || !widget.pulsing) return;
    _timer = Timer.periodic(const Duration(milliseconds: 250), (_) {
      if (!mounted) return;
      setState(() {
        _step += _up ? 1 : -1;
        if (_step >= _steps) {
          _step = _steps;
          _up = false;
        } else if (_step <= 0) {
          _step = 0;
          _up = true;
        }
      });
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (!_configured) {
      _configured = true;
      _configure();
    }
  }

  @override
  void didUpdateWidget(covariant _LiveDot oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.pulsing != widget.pulsing) {
      _step = 0;
      _up = true;
      _configure();
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final pulse = widget.pulsing
        ? Curves.easeInOut.transform(_step / _steps)
        : 0.0;
    return RepaintBoundary(
      child: Container(
          width: widget.size,
          height: widget.size,
          decoration: BoxDecoration(
            color: widget.color,
            shape: BoxShape.circle,
            boxShadow: [
              BoxShadow(
                color: widget.color.withValues(alpha: 0.35 + 0.35 * pulse),
                blurRadius: widget.size * (0.7 + 0.9 * pulse),
                spreadRadius: 0.2 + 0.8 * pulse,
              ),
            ],
          ),
        ),
    );
  }
}

/// Slow drifting aurora blobs painted behind the hero card content.
class _AmbientAurora extends StatefulWidget {
  const _AmbientAurora({
    required this.primary,
    required this.secondary,
    this.intensity = 1,
    this.animating = true,
  });
  final Color primary;
  final Color secondary;
  final double intensity;

  /// When false the blobs freeze in place (still painted, no ticker). Used
  /// for the app-wide background so only the home page keeps it alive.
  final bool animating;

  @override
  State<_AmbientAurora> createState() => _AmbientAuroraState();
}

class _AmbientAuroraState extends State<_AmbientAurora> {
  // Timer-stepped at 5fps (90 steps x 200ms = 18s loop) instead of a vsync
  // AnimationController. A ticking controller forces Flutter to render a
  // frame 60x/s for the whole page even though the blobs barely move; the
  // timer only schedules frames when the picture actually changes.
  static const double _stepDt = 1 / 90;
  Timer? _timer;
  double _t = 0;
  bool _configured = false;

  void _configure() {
    _timer?.cancel();
    _timer = null;
    final reduce = MediaQuery.disableAnimationsOf(context);
    if (reduce) {
      _t = 0.25;
      return;
    }
    if (!widget.animating) return;
    _timer = Timer.periodic(const Duration(milliseconds: 200), (_) {
      if (!mounted) return;
      setState(() => _t = (_t + _stepDt) % 1.0);
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_configured) return;
    _configured = true;
    _configure();
  }

  @override
  void didUpdateWidget(covariant _AmbientAurora oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.animating != widget.animating) _configure();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return RepaintBoundary(
      child: CustomPaint(
        painter: _AmbientAuroraPainter(
          t: _t,
          primary: widget.primary,
          secondary: widget.secondary,
          intensity: widget.intensity,
        ),
        size: Size.infinite,
      ),
    );
  }
}

class _AmbientAuroraPainter extends CustomPainter {
  _AmbientAuroraPainter({
    required this.t,
    required this.primary,
    required this.secondary,
    required this.intensity,
  });
  final double t;
  final Color primary;
  final Color secondary;
  final double intensity;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    final a1 = t * math.pi * 2;
    final a2 = a1 + math.pi * 0.9;
    _blob(
      canvas,
      Offset(
        size.width * (0.84 + 0.05 * math.cos(a1)),
        size.height * (0.02 + 0.05 * math.sin(a1)),
      ),
      size.width * 0.72,
      primary.withValues(alpha: 0.20 * intensity),
    );
    _blob(
      canvas,
      Offset(
        size.width * (0.08 + 0.05 * math.cos(a2)),
        size.height * (0.98 + 0.06 * math.sin(a2)),
      ),
      size.width * 0.66,
      secondary.withValues(alpha: 0.14 * intensity),
    );
    _blob(
      canvas,
      Offset(size.width * (0.45 + 0.08 * math.sin(a1)), -size.height * 0.20),
      size.width * 0.55,
      Colors.white.withValues(alpha: 0.035 * intensity),
    );
    // Subtle drifting star-like sparkles.
    final spark = Paint();
    for (var i = 0; i < 7; i++) {
      final ang = a1 * (0.6 + (i % 3) * 0.2) + i * 1.9;
      final rx = size.width * (0.14 + (i % 4) * 0.09);
      final ry = size.height * (0.16 + (i % 3) * 0.10);
      final cx = size.width * 0.5 + math.cos(ang) * rx;
      final cy = size.height * 0.5 + math.sin(ang * 1.2) * ry;
      final twinkle = 0.45 + 0.55 * math.sin(a1 * 1.7 + i * 1.3).abs();
      spark.color = Colors.white.withValues(
        alpha: (0.11 * twinkle * intensity).clamp(0.0, 1.0),
      );
      canvas.drawCircle(Offset(cx, cy), i.isEven ? 1.7 : 1.1, spark);
    }
  }

  void _blob(Canvas canvas, Offset center, double radius, Color color) {
    final paint = Paint()
      ..shader = RadialGradient(colors: [color, color.withValues(alpha: 0)])
          .createShader(Rect.fromCircle(center: center, radius: radius));
    canvas.drawCircle(center, radius, paint);
  }

  @override
  bool shouldRepaint(covariant _AmbientAuroraPainter old) =>
      old.t != t ||
      old.primary != primary ||
      old.secondary != secondary ||
      old.intensity != intensity;
}

/// Ink ripple + subtle press-down scale for cards.
class _PressScale extends StatefulWidget {
  const _PressScale({
    required this.child,
    this.onTap,
    this.borderRadius = const BorderRadius.all(Radius.circular(18)),
  });
  final Widget child;
  final VoidCallback? onTap;
  final BorderRadius borderRadius;

  @override
  State<_PressScale> createState() => _PressScaleState();
}

class _PressScaleState extends State<_PressScale> {
  bool _down = false;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: Colors.transparent,
      borderRadius: widget.borderRadius,
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: widget.onTap,
        borderRadius: widget.borderRadius,
        splashColor: _accent.withValues(alpha: 0.10),
        highlightColor: _accent.withValues(alpha: 0.04),
        onHighlightChanged: (v) {
          if (_down != v) setState(() => _down = v);
        },
        child: AnimatedScale(
          scale: _down ? 0.97 : 1,
          duration: const Duration(milliseconds: 120),
          curve: Curves.easeOut,
          child: widget.child,
        ),
      ),
    );
  }
}

/// Text that cross-fades/slides when its value changes (stats, timers, IPs).
class _AnimatedText extends StatelessWidget {
  const _AnimatedText(this.text, {this.style});
  final String text;
  final TextStyle? style;

  @override
  Widget build(BuildContext context) {
    return AnimatedSwitcher(
      duration: const Duration(milliseconds: 260),
      switchInCurve: Curves.easeOutCubic,
      switchOutCurve: Curves.easeInCubic,
      layoutBuilder: (current, previous) => Stack(
        alignment: AlignmentDirectional.centerStart,
        children: [...previous, ?current],
      ),
      transitionBuilder: (child, animation) => FadeTransition(
        opacity: animation,
        child: SlideTransition(
          position: Tween<Offset>(
            begin: const Offset(0, 0.22),
            end: Offset.zero,
          ).animate(animation),
          child: child,
        ),
      ),
      child: Text(
        text,
        key: ValueKey<String>(text),
        style: style,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
      ),
    );
  }
}

class _HeroPanel extends StatelessWidget {
  const _HeroPanel({
    required this.status,
    required this.busy,
    required this.targetName,
    required this.detail,
    required this.mode,
    required this.onPower,
    required this.onModeChange,
    this.isChain = false,
    this.routeTags = const [],
    this.onPickTarget,
  });
  final String status;
  final bool busy;
  final String targetName;
  final String? detail;
  final String mode;
  final VoidCallback onPower;
  final ValueChanged<String> onModeChange;
  final bool isChain;
  final List<String> routeTags;
  final VoidCallback? onPickTarget;

  Color get _statusColor => switch (status) {
    'connected' => _green,
    'connecting' => _amber,
    'failed' => _red,
    _ => _textDim,
  };

  String get _statusText => _uiFa
      ? switch (status) {
          'connected' => 'متصل شدی',
          'connecting' => 'در حال اتصال…',
          'failed' => 'اتصال ناموفق بود',
          _ => 'قطع هستی',
        }
      : switch (status) {
          'connected' => 'Connected',
          'connecting' => 'Connecting…',
          'failed' => 'Connection failed',
          _ => 'Disconnected',
        };

  String get _pillText => switch (status) {
    'connected' => tr('اتصال فعال', 'Connection active'),
    'connecting' => tr('در حال برقراری', 'Establishing'),
    'failed' => tr('خطا در اتصال', 'Connection error'),
    _ => tr('آماده برای اتصال', 'Ready to connect'),
  };

  @override
  Widget build(BuildContext context) {
    final color = _statusColor;
    final connected = status == 'connected';
    final connecting = status == 'connecting';
    final failed = status == 'failed';
    final centered = MediaQuery.sizeOf(context).width < 700;
    final textDirection = Directionality.of(context);
    final shadowColor = failed
        ? _red
        : (connecting ? _amber : (connected ? _green : _accent));

    final statusPill = AnimatedContainer(
      duration: const Duration(milliseconds: 320),
      curve: Curves.easeOutCubic,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          colors: [
            color.withValues(alpha: 0.17),
            color.withValues(alpha: 0.05),
          ],
        ),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.40)),
        boxShadow: [
          BoxShadow(
            color: color.withValues(alpha: 0.14),
            blurRadius: 14,
            spreadRadius: -3,
          ),
        ],
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          _LiveDot(
            color: color == _textDim ? _accent : color,
            size: 7,
            pulsing: connected || connecting,
          ),
          const SizedBox(width: 8),
          Text(
            _pillText,
            style: TextStyle(
              color: Color.lerp(color, Colors.white, 0.22),
              fontSize: 10.5,
              fontWeight: FontWeight.w700,
              letterSpacing: 0.1,
            ),
          ),
        ],
      ),
    );

    final modeSwitch = _ModeSwitchPill(
      mode: mode,
      busy: busy,
      onChanged: onModeChange,
    );

    final targetCard = ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 520),
      child: Align(
        alignment: centered
            ? Alignment.center
            : AlignmentDirectional.centerStart,
        child: SizedBox(
          width: double.infinity,
          child: Material(
            color: Colors.transparent,
            borderRadius: BorderRadius.circular(18),
            clipBehavior: Clip.antiAlias,
            child: InkWell(
              onTap: busy ? null : onPickTarget,
              child: AnimatedContainer(
                duration: const Duration(milliseconds: 300),
                curve: Curves.easeOutCubic,
                padding: const EdgeInsetsDirectional.fromSTEB(10, 10, 12, 10),
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    begin: AlignmentDirectional.topStart,
                    end: AlignmentDirectional.bottomEnd,
                    colors: [
                      Color.lerp(_panel2, color, connected ? 0.16 : 0.07)!,
                      _panel2.withValues(alpha: 0.66),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(18),
                  border: Border.all(
                    color: connected
                        ? color.withValues(alpha: 0.42)
                        : _strokeSoft,
                  ),
                  boxShadow: [
                    if (connected)
                      BoxShadow(
                        color: color.withValues(alpha: 0.12),
                        blurRadius: 18,
                        spreadRadius: -5,
                      ),
                  ],
                ),
                child: Row(
                  children: [
                    Container(
                      width: 38,
                      height: 38,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            color.withValues(alpha: 0.26),
                            color.withValues(alpha: 0.07),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(
                          color: color.withValues(alpha: 0.28),
                        ),
                      ),
                      child: Icon(
                        isChain
                            ? Icons.link_rounded
                            : (connected
                                  ? Icons.shield_rounded
                                  : Icons.vpn_key_rounded),
                        size: 18,
                        color: connected ? color : _accent,
                      ),
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Text(
                            tr('هدف اتصال', 'Connection target'),
                            style: const TextStyle(
                              color: _textDim,
                              fontSize: 9.5,
                              fontWeight: FontWeight.w600,
                              letterSpacing: 0.2,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            targetName.isEmpty
                                ? tr(
                                    'یک پروفایل انتخاب کن تا وصل بشی',
                                    'Select a profile to connect',
                                  )
                                : targetName,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              color: Colors.white,
                              fontWeight: FontWeight.w700,
                              fontSize: 13.5,
                            ),
                          ),
                          if (routeTags.isNotEmpty) ...[
                            const SizedBox(height: 6),
                            Wrap(
                              spacing: 5,
                              runSpacing: 5,
                              children: [
                                for (final tag in routeTags.take(4))
                                  Container(
                                    padding: const EdgeInsets.symmetric(
                                      horizontal: 7,
                                      vertical: 2,
                                    ),
                                    decoration: BoxDecoration(
                                      color: color.withValues(alpha: 0.13),
                                      borderRadius: BorderRadius.circular(999),
                                      border: Border.all(
                                        color: color.withValues(alpha: 0.22),
                                      ),
                                    ),
                                    child: Text(
                                      tag,
                                      style: TextStyle(
                                        color: Color.lerp(
                                          color,
                                          Colors.white,
                                          0.25,
                                        ),
                                        fontSize: 9.5,
                                        fontWeight: FontWeight.w700,
                                      ),
                                    ),
                                  ),
                              ],
                            ),
                          ],
                        ],
                      ),
                    ),
                    if (onPickTarget != null && !busy) ...[
                      const SizedBox(width: 8),
                      const Icon(
                        Icons.unfold_more_rounded,
                        size: 17,
                        color: _textDim,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );

    final detailBox = detail == null
        ? const SizedBox(width: double.infinity)
        : Padding(
            padding: const EdgeInsets.only(top: 12),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 520),
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 10,
                ),
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    colors: [
                      shadowColor.withValues(alpha: 0.14),
                      shadowColor.withValues(alpha: 0.06),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(14),
                  border: Border.all(
                    color: shadowColor.withValues(alpha: 0.30),
                  ),
                ),
                child: Row(
                  children: [
                    Icon(
                      failed
                          ? Icons.error_outline_rounded
                          : Icons.info_outline_rounded,
                      size: 16,
                      color: shadowColor,
                    ),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        detail!,
                        textAlign: centered
                            ? TextAlign.center
                            : TextAlign.start,
                        style: TextStyle(
                          color: failed ? const Color(0xFFFF9AA4) : _textDim,
                          fontSize: 11.5,
                          height: 1.5,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          );

    final info = Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: centered
          ? CrossAxisAlignment.center
          : CrossAxisAlignment.start,
      children: [
        Wrap(
          alignment: centered ? WrapAlignment.center : WrapAlignment.start,
          crossAxisAlignment: WrapCrossAlignment.center,
          spacing: 8,
          runSpacing: 8,
          children: [statusPill, modeSwitch],
        ),
        const SizedBox(height: 16),
        AnimatedSwitcher(
          duration: const Duration(milliseconds: 320),
          switchInCurve: Curves.easeOutCubic,
          switchOutCurve: Curves.easeInCubic,
          transitionBuilder: (child, animation) => FadeTransition(
            opacity: animation,
            child: SlideTransition(
              position: Tween<Offset>(
                begin: const Offset(0, 0.16),
                end: Offset.zero,
              ).animate(animation),
              child: ScaleTransition(
                scale: Tween<double>(begin: 0.97, end: 1).animate(animation),
                child: child,
              ),
            ),
          ),
          child: ShaderMask(
            key: ValueKey(status),
            blendMode: BlendMode.srcIn,
            shaderCallback: (bounds) => LinearGradient(
              begin: AlignmentDirectional.topStart,
              end: AlignmentDirectional.bottomEnd,
              colors: [
                Color.lerp(color, Colors.white, 0.38)!,
                color,
                color.withValues(alpha: 0.86),
              ],
            ).createShader(bounds, textDirection: textDirection),
            child: Text(
              _statusText,
              textAlign: centered ? TextAlign.center : TextAlign.start,
              style: TextStyle(
                fontFamily: 'Arad',
                fontSize: centered ? 27 : 31,
                height: 1.15,
                fontWeight: FontWeight.w800,
                letterSpacing: -0.6,
                color: Colors.white,
              ),
            ),
          ),
        ),
        const SizedBox(height: 12),
        targetCard,
        AnimatedSize(
          duration: const Duration(milliseconds: 280),
          curve: Curves.easeOutCubic,
          alignment: Alignment.topCenter,
          child: detailBox,
        ),
      ],
    );

    final orb = _PowerButton(status: status, busy: busy, onPressed: onPower);

    return AnimatedContainer(
      duration: const Duration(milliseconds: 520),
      curve: Curves.easeOutCubic,
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, color, connected ? 0.13 : 0.08)!,
            Color.lerp(_panel, _bgDeep, 0.12)!,
            Color.lerp(_panel, _accent, 0.06)!,
          ],
        ),
        borderRadius: BorderRadius.circular(32),
        border: Border.all(
          color: color.withValues(alpha: connected ? 0.32 : 0.16),
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.38),
            blurRadius: 36,
            offset: const Offset(0, 18),
          ),
          BoxShadow(
            color: color.withValues(alpha: connected ? 0.15 : 0.06),
            blurRadius: 72,
            spreadRadius: -14,
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(31),
        child: Stack(
          children: [
            Positioned.fill(
              child: _AmbientAurora(
                primary: color,
                secondary: _accent,
                intensity: connected ? 1.0 : 0.72,
              ),
            ),
            Positioned(
              top: 0,
              left: 26,
              right: 26,
              child: Container(
                height: 1,
                decoration: BoxDecoration(
                  gradient: LinearGradient(
                    colors: [
                      Colors.transparent,
                      Colors.white.withValues(alpha: 0.16),
                      Colors.transparent,
                    ],
                  ),
                ),
              ),
            ),
            Padding(
              padding: EdgeInsets.all(centered ? 20 : 28),
              child: LayoutBuilder(
                builder: (context, constraints) {
                  final wide = constraints.maxWidth >= 620;
                  if (wide) {
                    return Row(
                      children: [
                        orb,
                        const SizedBox(width: 34),
                        Expanded(child: info),
                      ],
                    );
                  }
                  return Column(
                    children: [orb, const SizedBox(height: 20), info],
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ConnectedPanel extends StatelessWidget {
  const _ConnectedPanel({
    required this.stats,
    required this.sessionLabel,
    required this.mode,
    required this.publicIp,
    required this.ipCountry,
    required this.ipLoading,
    required this.onRefreshIp,
    required this.showNetworkChecks,
    required this.siteChecks,
    required this.testingSites,
    required this.onTestSites,
  });

  final StatsInfo stats;
  final String sessionLabel;
  final String mode;
  final String? publicIp;
  final String? ipCountry;
  final bool ipLoading;
  final VoidCallback onRefreshIp;
  final bool showNetworkChecks;
  final List<_SiteCheck> siteChecks;
  final bool testingSites;
  final VoidCallback onTestSites;

  @override
  Widget build(BuildContext context) {
    final compact = MediaQuery.sizeOf(context).width < 600;
    final modeLabel = switch (mode) {
      'smart' => tr('هوشمند', 'Smart'),
      'tun' => tr('تونل', 'TUN'),
      _ => tr('پراکسی', 'Proxy'),
    };
    final modeColor = switch (mode) {
      'smart' => _accent,
      'tun' => _amber,
      _ => _stTeal,
    };
    return Container(
      padding: EdgeInsets.all(compact ? 14 : 16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, _green, 0.08)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.18)!,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(color: _green.withValues(alpha: 0.24)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.26),
            blurRadius: 26,
            offset: const Offset(0, 12),
          ),
          BoxShadow(
            color: _green.withValues(alpha: 0.08),
            blurRadius: 40,
            spreadRadius: -14,
          ),
        ],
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
                  gradient: LinearGradient(
                    begin: Alignment.topLeft,
                    end: Alignment.bottomRight,
                    colors: [
                      _green.withValues(alpha: 0.24),
                      _green.withValues(alpha: 0.07),
                    ],
                  ),
                  borderRadius: BorderRadius.circular(12),
                  border: Border.all(color: _green.withValues(alpha: 0.30)),
                ),
                child: const Icon(
                  Icons.shield_rounded,
                  size: 18,
                  color: _green,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const _LiveDot(color: _green, size: 7),
                        const SizedBox(width: 6),
                        Flexible(
                          child: Text(
                            tr('جلسه فعال', 'Active session'),
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontSize: 14,
                              fontWeight: FontWeight.w800,
                              letterSpacing: -0.1,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 2),
                    Text(
                      sessionLabel.isEmpty
                          ? tr('اتصال برقرار است', 'Connected')
                          : sessionLabel,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10.5,
                        color: _textDim,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              _PillTag(modeLabel, color: modeColor),
            ],
          ),
          const SizedBox(height: 12),
          Container(
            decoration: BoxDecoration(
              color: _bgDeep.withValues(alpha: 0.32),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(color: _strokeSoft),
            ),
            child: Row(
              children: [
                Expanded(
                  child: _SessionMetric(
                    icon: Icons.timer_outlined,
                    label: tr('زمان اتصال', 'Uptime'),
                    value: _fmtDuration(stats.uptimeSecs),
                    color: _amber,
                  ),
                ),
                Container(width: 1, height: 42, color: _strokeSoft),
                Expanded(
                  child: _SessionMetric(
                    icon: Icons.south_rounded,
                    label: tr('دریافت', 'Download'),
                    value: _fmtBytes(stats.downBytes),
                    color: _green,
                  ),
                ),
                Container(width: 1, height: 42, color: _strokeSoft),
                Expanded(
                  child: _SessionMetric(
                    icon: Icons.north_rounded,
                    label: tr('ارسال', 'Upload'),
                    value: _fmtBytes(stats.upBytes),
                    color: _stTeal,
                  ),
                ),
              ],
            ),
          ),
          if (showNetworkChecks) ...[
            const SizedBox(height: 10),
            _IpMetricChip(
              ip: publicIp,
              country: ipCountry,
              loading: ipLoading,
              onRefresh: onRefreshIp,
            ),
            const SizedBox(height: 10),
            _SiteTestBar(
              sites: siteChecks,
              testing: testingSites,
              onTest: onTestSites,
            ),
          ],
        ],
      ),
    );
  }
}

class _SessionMetric extends StatelessWidget {
  const _SessionMetric({
    required this.icon,
    required this.label,
    required this.value,
    required this.color,
  });
  final IconData icon;
  final String label;
  final String value;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 11),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(icon, size: 14, color: color),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 9.5,
                    color: _textDim,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 6),
          Align(
            alignment: AlignmentDirectional.centerStart,
            child: FittedBox(
              fit: BoxFit.scaleDown,
              alignment: AlignmentDirectional.centerStart,
              child: _AnimatedText(
                value,
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 15.5,
                  fontWeight: FontWeight.w800,
                  letterSpacing: -0.2,
                  fontFeatures: [FontFeature.tabularFigures()],
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _ModeSwitchPill extends StatelessWidget {
  const _ModeSwitchPill({
    required this.mode,
    required this.busy,
    required this.onChanged,
  });
  final String mode;
  final bool busy;
  final ValueChanged<String> onChanged;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.all(3),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.78),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: _stroke),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.25),
            blurRadius: 10,
            offset: const Offset(0, 3),
          ),
        ],
      ),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            _segment(
              id: 'proxy',
              icon: Icons.swap_horiz_rounded,
              label: tr('پراکسی', 'Proxy'),
            ),
            const SizedBox(width: 2),
            _segment(
              id: 'tun',
              icon: Icons.tune_rounded,
              label: tr('تونل', 'TUN'),
            ),
            const SizedBox(width: 2),
            _segment(
              id: 'smart',
              icon: Icons.alt_route_rounded,
              label: tr('هوشمند', 'Smart'),
            ),
          ],
        ),
      ),
    );
  }

  Widget _segment({
    required String id,
    required IconData icon,
    required String label,
  }) {
    final active = mode == id;
    return Tooltip(
      message: busy
          ? tr('در حال انجام عملیات…', 'Busy…')
          : tr('تغییر حالت به $label', 'Switch to $label'),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: busy || active ? null : () => onChanged(id),
          borderRadius: BorderRadius.circular(999),
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 240),
            curve: Curves.easeOutCubic,
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 6),
            decoration: BoxDecoration(
              gradient: LinearGradient(
                colors: active
                    ? [
                        Color.lerp(
                          _accent,
                          Colors.white,
                          0.18,
                        )!.withValues(alpha: 0.30),
                        _accent.withValues(alpha: 0.12),
                      ]
                    : [Colors.transparent, Colors.transparent],
              ),
              borderRadius: BorderRadius.circular(999),
              border: Border.all(
                color: active
                    ? _accent.withValues(alpha: 0.55)
                    : Colors.transparent,
              ),
              boxShadow: active
                  ? [
                      BoxShadow(
                        color: _accent.withValues(alpha: 0.18),
                        blurRadius: 10,
                        spreadRadius: -2,
                      ),
                    ]
                  : null,
            ),
            child: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(icon, size: 13, color: active ? Colors.white : _textDim),
                const SizedBox(width: 5),
                Text(
                  label,
                  style: TextStyle(
                    fontSize: 10.5,
                    fontWeight: active ? FontWeight.w700 : FontWeight.w600,
                    color: active ? Colors.white : _textDim,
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

class _IpMetricChip extends StatelessWidget {
  const _IpMetricChip({
    required this.ip,
    required this.country,
    required this.loading,
    required this.onRefresh,
  });
  final String? ip;
  final String? country;
  final bool loading;
  final VoidCallback onRefresh;

  @override
  Widget build(BuildContext context) {
    final displayIp = loading
        ? tr('در حال دریافت…', 'Checking…')
        : (ip ?? tr('نامشخص', 'Unknown'));
    final hasCountry = country != null && country!.isNotEmpty && !loading;
    return Container(
      padding: const EdgeInsets.fromLTRB(10, 8, 6, 8),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.36),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: _strokeSoft),
      ),
      child: Row(
        children: [
          Container(
            width: 30,
            height: 30,
            decoration: BoxDecoration(
              color: _accent.withValues(alpha: 0.14),
              borderRadius: BorderRadius.circular(9),
            ),
            child: Icon(Icons.public_rounded, size: 16, color: _accent),
          ),
          const SizedBox(width: 9),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                Row(
                  children: [
                    Text(
                      tr('آیپی عمومی', 'Public IP'),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 9.5,
                        color: _textDim,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    if (hasCountry) ...[
                      const SizedBox(width: 5),
                      Container(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 5,
                          vertical: 1,
                        ),
                        decoration: BoxDecoration(
                          color: _accent.withValues(alpha: 0.16),
                          borderRadius: BorderRadius.circular(5),
                        ),
                        child: Text(
                          country!,
                          style: TextStyle(
                            fontFamily: 'Peyda',
                            fontSize: 8.5,
                            fontWeight: FontWeight.w700,
                            color: _accent,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
                const SizedBox(height: 2),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: InkWell(
                    onTap: ip == null
                        ? null
                        : () {
                            Clipboard.setData(ClipboardData(text: ip!));
                            ScaffoldMessenger.of(context).showSnackBar(
                              SnackBar(
                                content: Text(
                                  tr('آیپی کپی شد: $ip', 'Copied IP: $ip'),
                                ),
                                behavior: SnackBarBehavior.floating,
                              ),
                            );
                          },
                    borderRadius: BorderRadius.circular(6),
                    child: _AnimatedText(
                      displayIp,
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                        fontFeatures: [FontFeature.tabularFigures()],
                      ),
                    ),
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(width: 6),
          IconButton(
            onPressed: loading ? null : onRefresh,
            tooltip: tr('به‌روزرسانی آیپی', 'Refresh IP'),
            style: IconButton.styleFrom(
              backgroundColor: _panel.withValues(alpha: 0.5),
              foregroundColor: _textDim,
              minimumSize: const Size(30, 30),
              maximumSize: const Size(30, 30),
              padding: EdgeInsets.zero,
            ),
            icon: loading
                ? const SizedBox(
                    width: 13,
                    height: 13,
                    child: CircularProgressIndicator(strokeWidth: 1.8),
                  )
                : const Icon(Icons.refresh_rounded, size: 15, color: _textDim),
          ),
        ],
      ),
    );
  }
}

class _SiteTestBar extends StatelessWidget {
  const _SiteTestBar({
    required this.sites,
    required this.testing,
    required this.onTest,
  });
  final List<_SiteCheck> sites;
  final bool testing;
  final VoidCallback onTest;

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Row(
          children: [
            const Icon(Icons.network_check_rounded, size: 15, color: _textDim),
            const SizedBox(width: 6),
            Expanded(
              child: Text(
                tr('دسترسی سایت‌ها', 'Site reachability'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11,
                  fontWeight: FontWeight.w700,
                  color: Colors.white,
                ),
              ),
            ),
            TextButton.icon(
              onPressed: testing ? null : onTest,
              style: TextButton.styleFrom(
                foregroundColor: _accent,
                backgroundColor: _accent.withValues(alpha: 0.12),
                padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 4),
                minimumSize: const Size(0, 30),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                shape: const StadiumBorder(),
                textStyle: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                ),
              ),
              icon: testing
                  ? const SizedBox(
                      width: 12,
                      height: 12,
                      child: CircularProgressIndicator(strokeWidth: 1.8),
                    )
                  : const Icon(Icons.speed_rounded, size: 14),
              label: Text(
                testing
                    ? tr('در حال تست…', 'Testing…')
                    : tr('تست دسترسی', 'Test'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 8),
        Row(
          children: [
            for (var i = 0; i < sites.length; i++) ...[
              if (i > 0) const SizedBox(width: 6),
              Expanded(child: _siteTile(sites[i])),
            ],
          ],
        ),
      ],
    );
  }

  Widget _siteTile(_SiteCheck s) {
    final accent = switch (s.state) {
      _SiteCheckState.ok => _green,
      _SiteCheckState.fail => _red,
      _SiteCheckState.checking => _amber,
      _SiteCheckState.idle => _textDim,
    };
    final statusText = switch (s.state) {
      _SiteCheckState.ok => '${s.latencyMs ?? 0} ms',
      _SiteCheckState.fail => s.error ?? tr('قطع', 'Failed'),
      _SiteCheckState.checking => tr('بررسی…', 'Checking…'),
      _SiteCheckState.idle => tr('تست‌نشده', 'Untested'),
    };
    final label = _uiFa ? s.labelFa : s.labelEn;
    return AnimatedContainer(
      duration: const Duration(milliseconds: 260),
      curve: Curves.easeOutCubic,
      padding: const EdgeInsets.symmetric(horizontal: 9, vertical: 7),
      decoration: BoxDecoration(
        color: s.state == _SiteCheckState.idle
            ? _panel2.withValues(alpha: 0.36)
            : accent.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(
          color: s.state == _SiteCheckState.idle
              ? _strokeSoft
              : accent.withValues(alpha: 0.32),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              if (s.state == _SiteCheckState.checking)
                const SizedBox(
                  width: 12,
                  height: 12,
                  child: CircularProgressIndicator(strokeWidth: 1.8),
                )
              else
                Icon(
                  s.state == _SiteCheckState.ok
                      ? Icons.check_circle_rounded
                      : (s.state == _SiteCheckState.fail
                            ? Icons.cancel_rounded
                            : s.icon),
                  size: 13,
                  color: s.state == _SiteCheckState.idle ? _textDim : accent,
                ),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 9.5,
                    fontWeight: FontWeight.w700,
                    color: s.state == _SiteCheckState.idle
                        ? _textDim
                        : Colors.white,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 3),
          Text(
            statusText,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontFamily: 'Peyda',
              fontSize: 9.5,
              fontWeight: FontWeight.w700,
              color: accent,
            ),
          ),
        ],
      ),
    );
  }
}

class _PowerButton extends StatefulWidget {
  const _PowerButton({
    required this.status,
    required this.busy,
    required this.onPressed,
  });
  final String status;
  final bool busy;
  final VoidCallback onPressed;

  @override
  State<_PowerButton> createState() => _PowerButtonState();
}

class _PowerButtonState extends State<_PowerButton> {
  // Timer-stepped halo/breathe instead of vsync AnimationControllers: a
  // repeating ticker forced a hero repaint 60x/s for the whole session.
  // Steps at 5-10fps are visually identical for these slow pulses.
  Timer? _timer;
  double _haloT = 0;
  double _breatheT = 0;
  bool _breatheUp = true;
  bool _pressed = false;
  bool _reduceMotion = false;

  bool get _connected => widget.status == 'connected';
  bool get _connecting => widget.status == 'connecting';

  @override
  void initState() {
    super.initState();
    _syncMotion();
  }

  void _syncMotion() {
    _timer?.cancel();
    _timer = null;
    if (_reduceMotion) {
      _haloT = 0;
      _breatheT = 0.5;
      return;
    }
    if (_connecting) {
      _haloT = 0;
      _breatheT = 0;
      _timer = Timer.periodic(const Duration(milliseconds: 100), (_) {
        if (!mounted) return;
        setState(() => _haloT = (_haloT + 1 / 14) % 1.0);
      });
    } else if (_connected) {
      // One crisp arrival ripple (1.2s), then a calm breathing halo.
      _haloT = 0;
      _breatheT = 0;
      _breatheUp = true;
      _timer = Timer.periodic(const Duration(milliseconds: 200), (_) {
        if (!mounted) return;
        setState(() {
          if (_haloT < 1) {
            _haloT = (_haloT + 1 / 6).clamp(0.0, 1.0);
          }
          _breatheT += (_breatheUp ? 1 : -1) / 13;
          if (_breatheT >= 1) {
            _breatheT = 1;
            _breatheUp = false;
          } else if (_breatheT <= 0) {
            _breatheT = 0;
            _breatheUp = true;
          }
        });
      });
    } else {
      _haloT = 0;
      _breatheT = 0;
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final reduce = MediaQuery.disableAnimationsOf(context);
    if (reduce == _reduceMotion) return;
    _reduceMotion = reduce;
    _syncMotion();
  }

  @override
  void didUpdateWidget(covariant _PowerButton oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.status != widget.status) _syncMotion();
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Color get _color => switch (widget.status) {
    'connected' => _green,
    'connecting' => _amber,
    'failed' => _red,
    _ => _accent,
  };

  void _tap() {
    HapticFeedback.mediumImpact();
    widget.onPressed();
  }

  @override
  Widget build(BuildContext context) {
    final color = _color;
    final compact = MediaQuery.sizeOf(context).width < 600;
    final size = compact ? 176.0 : 204.0;
    final inner = size * 0.54;
    return Semantics(
      button: true,
      label: _connected
          ? tr('قطع اتصال', 'Disconnect')
          : (widget.busy
                ? tr('لغو اتصال', 'Cancel connection')
                : tr('اتصال', 'Connect')),
      child: SizedBox(
        width: size,
        height: size,
        child: Stack(
          alignment: Alignment.center,
          children: [
            Positioned.fill(
              child: RepaintBoundary(
                child: CustomPaint(
                  painter: _PowerHaloPainter(
                    t: _haloT,
                    breathe: _breatheT,
                    color: color,
                    status: widget.status,
                  ),
                ),
              ),
            ),
            AnimatedScale(
              scale: _pressed ? 0.94 : 1,
              duration: const Duration(milliseconds: 150),
              curve: Curves.easeOut,
              child: Material(
                color: Colors.transparent,
                shape: const CircleBorder(),
                clipBehavior: Clip.antiAlias,
                child: InkWell(
                  customBorder: const CircleBorder(),
                  splashColor: color.withValues(alpha: 0.16),
                  highlightColor: color.withValues(alpha: 0.08),
                  onTap: _tap,
                  onHighlightChanged: (v) {
                    if (_pressed != v) setState(() => _pressed = v);
                  },
                  child: AnimatedContainer(
                    duration: const Duration(milliseconds: 420),
                    curve: Curves.easeOutCubic,
                    width: inner,
                    height: inner,
                    decoration: BoxDecoration(
                      shape: BoxShape.circle,
                      gradient: RadialGradient(
                        center: const Alignment(-0.32, -0.42),
                        radius: 1.15,
                        colors: [
                          Color.lerp(
                            Colors.white,
                            color,
                            _connected ? 0.55 : 0.35,
                          )!,
                          Color.lerp(
                            _panelHi,
                            color,
                            _connected ? 0.55 : 0.30,
                          )!,
                          Color.lerp(_panel, _bgDeep, 0.30)!,
                        ],
                        stops: const [0.0, 0.42, 1.0],
                      ),
                      border: Border.all(
                        color: color.withValues(
                          alpha: _connected ? 0.92 : 0.55,
                        ),
                        width: 1.8,
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: color.withValues(
                            alpha: _connected ? 0.50 : 0.22,
                          ),
                          blurRadius: _connected ? 46 : 28,
                          spreadRadius: _connected ? 3 : 0,
                        ),
                        BoxShadow(
                          color: Colors.black.withValues(alpha: 0.45),
                          blurRadius: 22,
                          offset: const Offset(0, 12),
                        ),
                      ],
                    ),
                    child: Stack(
                      alignment: Alignment.center,
                      children: [
                        Positioned(
                          top: inner * 0.10,
                          left: inner * 0.18,
                          child: Container(
                            width: inner * 0.42,
                            height: inner * 0.16,
                            decoration: BoxDecoration(
                              borderRadius: BorderRadius.circular(999),
                              gradient: LinearGradient(
                                colors: [
                                  Colors.white.withValues(alpha: 0.28),
                                  Colors.white.withValues(alpha: 0),
                                ],
                              ),
                            ),
                          ),
                        ),
                        AnimatedSwitcher(
                          duration: const Duration(milliseconds: 260),
                          switchInCurve: Curves.easeOutBack,
                          switchOutCurve: Curves.easeIn,
                          transitionBuilder: (child, anim) => ScaleTransition(
                            scale: Tween<double>(
                              begin: 0.55,
                              end: 1,
                            ).animate(anim),
                            child: RotationTransition(
                              turns: Tween<double>(
                                begin: -0.12,
                                end: 0,
                              ).animate(anim),
                              child: FadeTransition(
                                opacity: anim,
                                child: child,
                              ),
                            ),
                          ),
                          child: widget.busy
                              ? const Icon(
                                  Icons.stop_rounded,
                                  key: ValueKey('stop'),
                                  size: 40,
                                  color: Colors.white,
                                )
                              : Icon(
                                  Icons.power_settings_new_rounded,
                                  key: ValueKey(_connected ? 'on' : 'off'),
                                  size: 46,
                                  color: _connected
                                      ? const Color(0xFF072313)
                                      : Colors.white,
                                ),
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _PowerHaloPainter extends CustomPainter {
  _PowerHaloPainter({
    required this.t,
    required this.breathe,
    required this.color,
    required this.status,
  });
  final double t;
  final double breathe;
  final Color color;
  final String status;

  @override
  void paint(Canvas canvas, Size size) {
    if (size.isEmpty) return;
    final center = size.center(Offset.zero);
    final r = size.shortestSide / 2;
    final connected = status == 'connected';
    final connecting = status == 'connecting';
    final failed = status == 'failed';

    // Soft ambient glow.
    canvas.drawCircle(
      center,
      r,
      Paint()
        ..shader = RadialGradient(
          colors: [
            color.withValues(alpha: connected ? 0.20 + 0.14 * breathe : 0.15),
            color.withValues(alpha: 0),
          ],
        ).createShader(Rect.fromCircle(center: center, radius: r)),
    );

    // Fine orbit ticks (single path keeps the per-frame cost tiny).
    final tickPath = Path();
    const tickCount = 40;
    final phase = connecting ? t * math.pi * 2 : 0.0;
    for (var i = 0; i < tickCount; i++) {
      final a = phase + (i / tickCount) * math.pi * 2;
      final len = i % 5 == 0 ? 5.5 : 2.6;
      final p1 = center + Offset(math.cos(a), math.sin(a)) * (r * 0.935);
      final p2 = center + Offset(math.cos(a), math.sin(a)) * (r * 0.935 - len);
      tickPath
        ..moveTo(p1.dx, p1.dy)
        ..lineTo(p2.dx, p2.dy);
    }
    canvas.drawPath(
      tickPath,
      Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.2
        ..strokeCap = StrokeCap.round
        ..color = color.withValues(
          alpha: connected ? 0.22 + 0.12 * breathe : 0.12,
        ),
    );

    // Static faint orbit rings.
    for (var i = 0; i < 2; i++) {
      final rr = r * (0.72 + i * 0.11);
      canvas.drawCircle(
        center,
        rr,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1
          ..color = color.withValues(alpha: 0.10 - i * 0.03),
      );
    }

    if (connecting) {
      final sweep = 1.35 + 0.25 * math.sin(t * math.pi * 2);
      final start = t * math.pi * 2 - math.pi / 2;
      final rect = Rect.fromCircle(center: center, radius: r * 0.84);
      final glow = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 7
        ..strokeCap = StrokeCap.round
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 6)
        ..shader = SweepGradient(
          startAngle: 0,
          endAngle: sweep,
          colors: [color.withValues(alpha: 0), color.withValues(alpha: 0.55)],
          transform: GradientRotation(start),
        ).createShader(rect);
      canvas.drawArc(rect, start, sweep, false, glow);
      final paint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = 3.2
        ..strokeCap = StrokeCap.round
        ..shader = SweepGradient(
          startAngle: 0,
          endAngle: sweep,
          colors: [color.withValues(alpha: 0), color, Colors.white],
          stops: const [0, 0.65, 1],
          transform: GradientRotation(start),
        ).createShader(rect);
      canvas.drawArc(rect, start, sweep, false, paint);
      for (var i = 0; i < 3; i++) {
        final a = start - 0.35 - i * 0.28;
        final p = center + Offset(math.cos(a), math.sin(a)) * r * 0.84;
        canvas.drawCircle(
          p,
          2.2 - i * 0.4,
          Paint()..color = color.withValues(alpha: 0.5 - i * 0.13),
        );
      }
    }

    if (connected) {
      if (t < 1.0) {
        // Entrance expanding pulse rings on connection established.
        for (var i = 0; i < 3; i++) {
          final phaseT = (t + i * 0.28).clamp(0.0, 1.0);
          final rr = r * (0.56 + 0.40 * phaseT);
          final a = (1 - phaseT) * 0.38;
          canvas.drawCircle(
            center,
            rr,
            Paint()
              ..style = PaintingStyle.stroke
              ..strokeWidth = 2.4
              ..color = color.withValues(alpha: a),
          );
        }
      }
      canvas.drawCircle(
        center,
        r * (0.80 + 0.025 * breathe),
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 2.0
          ..color = color.withValues(alpha: 0.34 + 0.22 * breathe),
      );
      canvas.drawCircle(
        center,
        r * 0.90,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.2
          ..color = color.withValues(alpha: 0.16 + 0.10 * breathe),
      );
    }

    if (!connected && !connecting) {
      // Static calm halo ring — zero idle ticks.
      canvas.drawCircle(
        center,
        r * 0.76,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.5
          ..color = color.withValues(alpha: failed ? 0.45 : 0.22),
      );
    }

    if (failed) {
      canvas.drawCircle(
        center,
        r * 0.84,
        Paint()
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.6
          ..color = color.withValues(alpha: 0.32),
      );
    }
  }

  @override
  bool shouldRepaint(covariant _PowerHaloPainter old) =>
      old.t != t ||
      old.breathe != breathe ||
      old.color != color ||
      old.status != status;
}

class _QuickActionsBar extends StatelessWidget {
  const _QuickActionsBar({
    required this.onAddProfile,
    required this.onNewChain,
    required this.onSmartRouting,
    required this.onAetherLab,
    required this.onSettings,
  });
  final VoidCallback onAddProfile;
  final VoidCallback onNewChain;
  final VoidCallback onSmartRouting;
  final VoidCallback onAetherLab;
  final VoidCallback onSettings;

  @override
  Widget build(BuildContext context) {
    final actions =
        <
          ({
            IconData icon,
            String label,
            String subtitle,
            Color color,
            VoidCallback onTap,
          })
        >[
          (
            icon: Icons.add_circle_outline_rounded,
            label: tr('افزودن لینک', 'Import URI'),
            subtitle: tr('ثبت سریع پروفایل', 'Quick profile import'),
            color: _accent,
            onTap: onAddProfile,
          ),
          (
            icon: Icons.add_link_rounded,
            label: tr('ساخت زنجیره', 'Build chain'),
            subtitle: tr('چند موتور پشت سر هم', 'Chain multiple engines'),
            color: _green,
            onTap: onNewChain,
          ),
          (
            icon: Icons.alt_route_rounded,
            label: tr('مسیریابی هوشمند', 'Smart routing'),
            subtitle: tr('تفکیک اپ و بای‌پس', 'Per-app & bypass'),
            color: const Color(0xFF60A5FA),
            onTap: onSmartRouting,
          ),
          (
            icon: Icons.radar_rounded,
            label: tr('اسکن هوشمند Aether', 'Aether SNI Lab'),
            subtitle: tr('تست SNI و اندپوینت', 'SNI & endpoint scan'),
            color: _amber,
            onTap: onAetherLab,
          ),
          (
            icon: Icons.tune_rounded,
            label: tr('تنظیمات اتصال', 'Settings'),
            subtitle: tr('DNS، پورت و تونل', 'DNS, port & tunnel'),
            color: _textDim,
            onTap: onSettings,
          ),
        ];
    return LayoutBuilder(
      builder: (context, c) {
        final cols = c.maxWidth >= 920
            ? 5
            : c.maxWidth >= 520
            ? 3
            : 2;
        const gap = 10.0;
        final itemW = (c.maxWidth - gap * (cols - 1)) / cols;
        return Wrap(
          spacing: gap,
          runSpacing: gap,
          children: [
            for (final a in actions)
              SizedBox(
                width: itemW,
                child: _QuickActionTile(
                  icon: a.icon,
                  label: a.label,
                  subtitle: a.subtitle,
                  color: a.color,
                  onTap: a.onTap,
                ),
              ),
          ],
        );
      },
    );
  }
}

class _QuickActionTile extends StatelessWidget {
  const _QuickActionTile({
    required this.icon,
    required this.label,
    required this.subtitle,
    required this.color,
    required this.onTap,
  });
  final IconData icon;
  final String label;
  final String subtitle;
  final Color color;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final accent = color == _textDim ? _accent : color;
    final iconColor = color == _textDim ? Colors.white : color;
    return Container(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, accent, 0.06)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.14)!,
          ],
        ),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(color: _strokeSoft),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.22),
            blurRadius: 16,
            offset: const Offset(0, 8),
          ),
        ],
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(18),
        child: Stack(
          children: [
            Positioned(
              top: -26,
              right: -26,
              child: IgnorePointer(
                child: Container(
                  width: 78,
                  height: 78,
                  decoration: BoxDecoration(
                    shape: BoxShape.circle,
                    gradient: RadialGradient(
                      colors: [
                        accent.withValues(alpha: 0.16),
                        accent.withValues(alpha: 0),
                      ],
                    ),
                  ),
                ),
              ),
            ),
            _PressScale(
              borderRadius: BorderRadius.circular(18),
              onTap: onTap,
              child: Padding(
                padding: const EdgeInsets.all(11),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Row(
                      children: [
                        Container(
                          width: 32,
                          height: 32,
                          decoration: BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.topLeft,
                              end: Alignment.bottomRight,
                              colors: [
                                accent.withValues(alpha: 0.26),
                                accent.withValues(alpha: 0.07),
                              ],
                            ),
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(
                              color: accent.withValues(alpha: 0.26),
                            ),
                          ),
                          child: Icon(icon, size: 16, color: iconColor),
                        ),
                        const Spacer(),
                        Icon(
                          Icons.arrow_forward_rounded,
                          size: 13,
                          color: _textDim.withValues(alpha: 0.75),
                        ),
                      ],
                    ),
                    const SizedBox(height: 9),
                    Text(
                      label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      subtitle,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 9.5,
                        color: _textDim,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _RouteTopologyBox extends StatelessWidget {
  const _RouteTopologyBox({
    required this.mode,
    required this.mixedPort,
    required this.steps,
    required this.connected,
  });
  final String mode;
  final int mixedPort;
  final List<({String label, IconData icon, Color color})> steps;
  final bool connected;

  @override
  Widget build(BuildContext context) {
    // arrow_forward_rounded is mirrored by Material in RTL, matching Wrap's
    // right-to-left child order. Do not swap it manually (doubles mirroring).
    const flowArrow = Icons.arrow_forward_rounded;
    final entryNode = mode == 'tun'
        ? tr('دستگاه · TUN', 'Device · TUN')
        : '${tr('دستگاه', 'Device')} · :$mixedPort';

    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, _accent, 0.07)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.18)!,
          ],
        ),
        borderRadius: BorderRadius.circular(24),
        border: Border.all(
          color: connected ? _green.withValues(alpha: 0.35) : _strokeSoft,
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.20),
            blurRadius: 20,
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
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: _accent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: _accent.withValues(alpha: 0.24)),
                ),
                child: Icon(Icons.alt_route_rounded, size: 17, color: _accent),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      tr('مسیر نهایی', 'Final route'),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 13.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      tr(
                        'ترتیب جریان ترافیک از دستگاه تا اینترنت',
                        'Traffic flow from device to internet',
                      ),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10,
                        color: _textDim,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              _PillTag(
                mode == 'tun'
                    ? tr('تونل · TUN', 'TUN')
                    : tr('پراکسی · :$mixedPort', 'Proxy · :$mixedPort'),
                color: _accent,
              ),
            ],
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _nodeChip(Icons.devices_rounded, entryNode, _textDim),
              const Icon(flowArrow, size: 15, color: _textDim),
              if (steps.isEmpty)
                _nodeChip(
                  Icons.help_outline_rounded,
                  tr('هدفی انتخاب نشده', 'No target'),
                  _textDim,
                )
              else
                for (var i = 0; i < steps.length; i++) ...[
                  if (i > 0)
                    Icon(
                      flowArrow,
                      size: 15,
                      color: steps[i].color.withValues(alpha: 0.85),
                    ),
                  _nodeChip(steps[i].icon, steps[i].label, steps[i].color),
                ],
              const Icon(flowArrow, size: 15, color: _green),
              _nodeChip(
                Icons.public_rounded,
                tr('اینترنت آزاد', 'Free internet'),
                _green,
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _nodeChip(IconData icon, String label, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(999),
      border: Border.all(color: color.withValues(alpha: 0.30)),
    ),
    child: Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(icon, size: 14, color: color),
        const SizedBox(width: 6),
        Text(
          label,
          style: TextStyle(
            fontFamily: 'Peyda',
            color: color == _textDim ? Colors.white : color,
            fontSize: 11,
            fontWeight: FontWeight.w600,
          ),
        ),
      ],
    ),
  );
}

ButtonStyle _enginePrimaryButtonStyle(Color color, {double height = 38}) =>
    FilledButton.styleFrom(
      backgroundColor: color,
      foregroundColor: const Color(0xFF0D1016),
      disabledBackgroundColor: color.withValues(alpha: 0.32),
      disabledForegroundColor: const Color(0xFF0D1016).withValues(alpha: 0.7),
      minimumSize: Size(0, height),
      padding: const EdgeInsets.symmetric(horizontal: 13),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      textStyle: const TextStyle(
        fontFamily: 'Peyda',
        fontSize: 11.5,
        fontWeight: FontWeight.w700,
      ),
    );

ButtonStyle _engineTonalButtonStyle(Color color, {double height = 38}) =>
    FilledButton.styleFrom(
      backgroundColor: color.withValues(alpha: 0.16),
      foregroundColor: color,
      disabledBackgroundColor: color.withValues(alpha: 0.08),
      disabledForegroundColor: color.withValues(alpha: 0.45),
      minimumSize: Size(0, height),
      padding: const EdgeInsets.symmetric(horizontal: 12),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      textStyle: const TextStyle(
        fontFamily: 'Peyda',
        fontSize: 11.5,
        fontWeight: FontWeight.w700,
      ),
    );

ButtonStyle _engineOutlineButtonStyle(
  Color color, {
  Color? foreground,
  double height = 38,
}) => OutlinedButton.styleFrom(
  foregroundColor: foreground ?? color,
  disabledForegroundColor: _textDim.withValues(alpha: 0.5),
  side: BorderSide(color: color.withValues(alpha: 0.38)),
  backgroundColor: _panel2.withValues(alpha: 0.35),
  minimumSize: Size(0, height),
  padding: const EdgeInsets.symmetric(horizontal: 12),
  tapTargetSize: MaterialTapTargetSize.shrinkWrap,
  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
  textStyle: const TextStyle(
    fontFamily: 'Peyda',
    fontSize: 11.5,
    fontWeight: FontWeight.w700,
  ),
);

InputDecoration _engineSearchDecoration(String hint, {Widget? suffixIcon}) =>
    InputDecoration(
      isDense: true,
      contentPadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
      prefixIcon: const Icon(Icons.search_rounded, size: 18),
      prefixIconConstraints: const BoxConstraints(minWidth: 36, minHeight: 36),
      suffixIcon: suffixIcon,
      hintText: hint,
    );

class _EngineHeroBanner extends StatelessWidget {
  const _EngineHeroBanner({
    required this.kind,
    required this.title,
    required this.subtitle,
    required this.statusState,
    required this.available,
    this.actions = const [],
  });
  final String kind;
  final String title;
  final String subtitle;
  final String statusState;
  final bool available;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) {
    final connected = statusState == 'connected';
    final starting = statusState == 'starting' || statusState == 'connecting';
    final engineColor = _engineColor(kind);
    final tint = connected ? _green : (starting ? _amber : engineColor);
    final statusColor = !available
        ? _red
        : connected
        ? _green
        : starting
        ? _amber
        : _textDim;
    final compact = MediaQuery.sizeOf(context).width < 600;
    final summary = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Container(
          width: 40,
          height: 40,
          decoration: BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: [
                tint.withValues(alpha: 0.24),
                tint.withValues(alpha: 0.08),
              ],
            ),
            borderRadius: BorderRadius.circular(13),
            border: Border.all(color: tint.withValues(alpha: 0.30)),
          ),
          child: Icon(_engineIcon(kind), color: tint, size: 20),
        ),
        const SizedBox(width: 11),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Wrap(
                spacing: 8,
                runSpacing: 5,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    title,
                    style: const TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 16.5,
                      fontWeight: FontWeight.w800,
                      letterSpacing: -0.2,
                    ),
                  ),
                  _StatusPill(
                    label: available
                        ? _faStatus(statusState)
                        : tr('نصب نیست', 'Not installed'),
                    color: statusColor,
                  ),
                ],
              ),
              if (subtitle.isNotEmpty) ...[
                const SizedBox(height: 4),
                Text(
                  subtitle,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 11,
                    height: 1.45,
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    );
    final actionsWrap = Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: actions,
    );
    return Container(
      padding: EdgeInsets.all(compact ? 14 : 16),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, tint, connected ? 0.10 : 0.07)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.18)!,
          ],
        ),
        borderRadius: BorderRadius.circular(22),
        border: Border.all(
          color: connected
              ? _green.withValues(alpha: 0.30)
              : tint.withValues(alpha: 0.22),
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.22),
            blurRadius: 22,
            offset: const Offset(0, 9),
          ),
        ],
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          if (actions.isNotEmpty && c.maxWidth >= 620) {
            return Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: summary),
                const SizedBox(width: 12),
                actionsWrap,
              ],
            );
          }
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              summary,
              if (actions.isNotEmpty) ...[
                const SizedBox(height: 12),
                actionsWrap,
              ],
            ],
          );
        },
      ),
    );
  }
}

class _EngineStatusCard extends StatelessWidget {
  const _EngineStatusCard({
    required this.tint,
    required this.title,
    required this.subtitle,
    this.icon = Icons.shield_rounded,
    this.connected = false,
    this.busy = false,
    this.badges = const [],
    this.actions = const [],
    this.footer,
  });

  final Color tint;
  final String title;
  final String subtitle;
  final IconData icon;
  final bool connected;
  final bool busy;
  final List<Widget> badges;
  final List<Widget> actions;
  final Widget? footer;

  @override
  Widget build(BuildContext context) {
    final info = Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Container(
          width: 38,
          height: 38,
          decoration: BoxDecoration(
            color: tint.withValues(alpha: 0.14),
            borderRadius: BorderRadius.circular(12),
            border: Border.all(color: tint.withValues(alpha: 0.26)),
          ),
          child: Icon(icon, color: tint, size: 19),
        ),
        const SizedBox(width: 11),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Flexible(
                    child: Text(
                      title,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 14.5,
                        fontWeight: FontWeight.w800,
                        color: connected ? _green : Colors.white,
                      ),
                    ),
                  ),
                  if (busy) ...[
                    const SizedBox(width: 8),
                    const SizedBox(
                      width: 13,
                      height: 13,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                  ],
                ],
              ),
              if (subtitle.isNotEmpty) ...[
                const SizedBox(height: 3),
                Text(
                  subtitle,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    color: _textDim,
                    fontSize: 11,
                    height: 1.4,
                  ),
                ),
              ],
              if (badges.isNotEmpty) ...[
                const SizedBox(height: 7),
                Wrap(spacing: 6, runSpacing: 6, children: badges),
              ],
              if (footer != null) ...[const SizedBox(height: 7), footer!],
            ],
          ),
        ),
      ],
    );
    final actionsWrap = Wrap(
      spacing: 8,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: actions,
    );
    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, tint, connected ? 0.09 : 0.06)!,
            _panel,
            Color.lerp(_panel, _bgDeep, 0.14)!,
          ],
        ),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: connected
              ? _green.withValues(alpha: 0.30)
              : tint.withValues(alpha: 0.18),
        ),
      ),
      child: LayoutBuilder(
        builder: (context, c) {
          if (actions.isEmpty) return info;
          if (c.maxWidth >= 560) {
            return Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: info),
                const SizedBox(width: 12),
                actionsWrap,
              ],
            );
          }
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [info, const SizedBox(height: 11), actionsWrap],
          );
        },
      ),
    );
  }
}

class _EngineFilterPill extends StatelessWidget {
  const _EngineFilterPill({
    required this.label,
    required this.selected,
    this.onTap,
    this.color,
  });

  final String label;
  final bool selected;
  final VoidCallback? onTap;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final c = color ?? _accent;
    final enabled = onTap != null;
    return Opacity(
      opacity: enabled ? 1 : 0.55,
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(999),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: AnimatedContainer(
            duration: const Duration(milliseconds: 160),
            curve: Curves.easeOutCubic,
            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
            decoration: BoxDecoration(
              color: selected
                  ? c.withValues(alpha: 0.16)
                  : _panel2.withValues(alpha: 0.42),
              borderRadius: BorderRadius.circular(999),
              border: Border.all(
                color: selected ? c.withValues(alpha: 0.48) : _strokeSoft,
              ),
            ),
            child: Text(
              label,
              style: TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10,
                fontWeight: selected ? FontWeight.w700 : FontWeight.w600,
                color: selected ? Colors.white : _textDim,
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _TargetSheetTile extends StatelessWidget {
  const _TargetSheetTile({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.badge,
    required this.selected,
    required this.onTap,
    this.trailing,
  });
  final IconData icon;
  final String title;
  final String subtitle;
  final String badge;
  final bool selected;
  final VoidCallback onTap;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      decoration: BoxDecoration(
        color: selected ? _accent.withValues(alpha: 0.12) : _panel2,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: selected ? _accent.withValues(alpha: 0.45) : _strokeSoft,
        ),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsetsDirectional.fromSTEB(12, 9, 8, 9),
            child: Row(
              children: [
                Icon(icon, size: 19, color: selected ? _accent : _textDim),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        title,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Arad',
                          fontWeight: FontWeight.w700,
                          fontSize: 13.5,
                        ),
                      ),
                      if (subtitle.isNotEmpty)
                        Text(
                          subtitle,
                          overflow: TextOverflow.ellipsis,
                          style: const TextStyle(color: _textDim, fontSize: 10.5),
                        ),
                    ],
                  ),
                ),
                if (badge.isNotEmpty) ...[
                  const SizedBox(width: 8),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: _panel,
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      badge,
                      style: const TextStyle(color: _textDim, fontSize: 10),
                    ),
                  ),
                ],
                if (selected) ...[
                  const SizedBox(width: 6),
                  Icon(Icons.check_circle_rounded, color: _accent, size: 18),
                ],
                if (trailing != null) ...[
                  const SizedBox(width: 2),
                  trailing!,
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _StarButton extends StatelessWidget {
  const _StarButton({required this.starred, required this.onTap});
  final bool starred;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Tooltip(
      message: starred
          ? tr('حذف از ستاره‌دارهای صفحه اصلی', 'Remove from home favorites')
          : tr('ستاره‌دار کردن برای صفحه اصلی', 'Star for home picker'),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(9),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          borderRadius: BorderRadius.circular(9),
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(6),
            child: Icon(
              starred ? Icons.star_rounded : Icons.star_border_rounded,
              size: 19,
              color: starred ? _starGold : _textDim,
            ),
          ),
        ),
      ),
    );
  }
}

class _MoreSheet extends StatelessWidget {
  const _MoreSheet({
    required this.page,
    required this.engineKind,
    required this.engines,
    required this.chainCount,
    required this.onOpenBuilder,
    required this.onOpenEngines,
    required this.onOpenSmartRouting,
    required this.onOpenMtproto,
    required this.onOpenEngine,
  });

  final _Page page;
  final String? engineKind;
  final List<EngineInfo> engines;
  final int chainCount;
  final VoidCallback onOpenBuilder;
  final VoidCallback onOpenEngines;
  final VoidCallback onOpenSmartRouting;
  final VoidCallback onOpenMtproto;
  final ValueChanged<String> onOpenEngine;

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final cols = width >= 430 ? 3 : 2;
    const gap = 10.0;
    const kinds = [
      'sing_box',
      'aether',
      'lantern',
      'psiphon',
      'proton',
      'xray',
    ];
    return Container(
      decoration: BoxDecoration(
        gradient: const LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [Color(0xFF24242E), _panel, Color(0xFF14141A)],
        ),
        borderRadius: const BorderRadius.vertical(top: Radius.circular(30)),
        border: const Border(top: BorderSide(color: _stroke)),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.5),
            blurRadius: 36,
            offset: const Offset(0, -10),
          ),
        ],
      ),
      child: SafeArea(
        top: false,
        child: SingleChildScrollView(
          padding: const EdgeInsets.fromLTRB(18, 10, 18, 20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Center(
                child: Container(
                  width: 42,
                  height: 4,
                  decoration: BoxDecoration(
                    color: _stroke,
                    borderRadius: BorderRadius.circular(999),
                  ),
                ),
              ),
              const SizedBox(height: 16),
              Row(
                children: [
                  Container(
                    width: 42,
                    height: 42,
                    decoration: BoxDecoration(
                      gradient: LinearGradient(
                        begin: Alignment.topLeft,
                        end: Alignment.bottomRight,
                        colors: [
                          _accent.withValues(alpha: 0.28),
                          _accent.withValues(alpha: 0.08),
                        ],
                      ),
                      borderRadius: BorderRadius.circular(14),
                      border: Border.all(
                        color: _accent.withValues(alpha: 0.30),
                      ),
                    ),
                    child: Icon(
                      Icons.grid_view_rounded,
                      color: _accent,
                      size: 21,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          tr('بیشتر', 'More'),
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
                            'ابزارها، زنجیره و موتورها',
                            'Tools, chains & engines',
                          ),
                          style: const TextStyle(
                            fontFamily: 'Peyda',
                            fontSize: 11,
                            color: _textDim,
                          ),
                        ),
                      ],
                    ),
                  ),
                  IconButton(
                    tooltip: tr('بستن', 'Close'),
                    onPressed: () => Navigator.pop(context),
                    style: IconButton.styleFrom(
                      backgroundColor: _panel2.withValues(alpha: 0.65),
                      foregroundColor: _textDim,
                      minimumSize: const Size(38, 38),
                      padding: EdgeInsets.zero,
                    ),
                    icon: const Icon(Icons.close_rounded, size: 19),
                  ),
                ],
              ),
              const SizedBox(height: 14),
              _MoreSectionLabel(tr('ابزارها', 'TOOLS')),
              const SizedBox(height: 8),
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Expanded(
                      child: _MoreActionTile(
                        icon: Icons.add_link_rounded,
                        color: _accent,
                        title: tr('ساخت زنجیره', 'Chain builder'),
                        subtitle: chainCount > 0
                            ? tr('$chainCount ذخیره', '$chainCount saved')
                            : tr('چندمرحله‌ای', 'Multi-hop'),
                        selected: page == _Page.builder,
                        onTap: onOpenBuilder,
                      ),
                    ),
                    const SizedBox(width: gap),
                    Expanded(
                      child: _MoreActionTile(
                        icon: Icons.apps_rounded,
                        color: const Color(0xFF60A5FA),
                        title: tr('همه‌ی موتورها', 'All engines'),
                        subtitle: tr('وضعیت هسته‌ها', 'Core status'),
                        selected: page == _Page.engines,
                        onTap: onOpenEngines,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: gap),
              IntrinsicHeight(
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Expanded(
                      child: _MoreActionTile(
                        icon: Icons.alt_route_rounded,
                        color: _accent,
                        title: tr('مسیریابی هوشمند', 'Smart routing'),
                        subtitle: tr('تفکیک اپ و بای‌پس', 'Per-app & bypass'),
                        selected: page == _Page.smartRouting,
                        onTap: onOpenSmartRouting,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: gap),
              _MoreActionTile(
                icon: Icons.send_rounded,
                color: const Color(0xFF2AABEE),
                title: tr('پروکسی تلگرام (MTProto)', 'Telegram MTProto'),
                subtitle: tr('تست مستقیم و ۵ تای برتر', 'Direct test & top 5'),
                selected: page == _Page.mtproto,
                onTap: onOpenMtproto,
              ),
              const SizedBox(height: 14),
              _MoreSectionLabel(tr('موتورها', 'ENGINES')),
              const SizedBox(height: 8),
              LayoutBuilder(
                builder: (context, c) {
                  final tileW = (c.maxWidth - gap * (cols - 1)) / cols;
                  return Wrap(
                    spacing: gap,
                    runSpacing: gap,
                    children: [
                      for (final kind in kinds)
                        SizedBox(
                          width: tileW,
                          child: _MoreEngineTile(
                            kind: kind,
                            info: engines
                                .where((e) => e.kind == kind)
                                .firstOrNull,
                            selected:
                                page == _Page.engineDetail &&
                                engineKind == kind,
                            onTap: () => onOpenEngine(kind),
                          ),
                        ),
                    ],
                  );
                },
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _MoreSectionLabel extends StatelessWidget {
  const _MoreSectionLabel(this.text);
  final String text;

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Text(
          text,
          style: const TextStyle(
            fontFamily: 'Peyda',
            fontSize: 10,
            fontWeight: FontWeight.w700,
            color: _textDim,
            letterSpacing: 0.5,
          ),
        ),
        const SizedBox(width: 10),
        Expanded(child: Container(height: 1, color: _strokeSoft)),
      ],
    );
  }
}

class _MoreActionTile extends StatelessWidget {
  const _MoreActionTile({
    required this.icon,
    required this.color,
    required this.title,
    required this.subtitle,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final Color color;
  final String title;
  final String subtitle;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    const arrow = Icons.chevron_right_rounded;
    return Container(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, color, selected ? 0.20 : 0.13)!,
            _panel2.withValues(alpha: 0.55),
          ],
        ),
        borderRadius: BorderRadius.circular(18),
        border: Border.all(
          color: selected ? color.withValues(alpha: 0.65) : _strokeSoft,
          width: selected ? 1.4 : 1,
        ),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(18),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      width: 36,
                      height: 36,
                      decoration: BoxDecoration(
                        color: color.withValues(alpha: 0.16),
                        borderRadius: BorderRadius.circular(12),
                        border: Border.all(
                          color: color.withValues(alpha: 0.28),
                        ),
                      ),
                      child: Icon(icon, color: color, size: 18),
                    ),
                    const Spacer(),
                    Icon(arrow, size: 18, color: _textDim),
                  ],
                ),
                const SizedBox(height: 11),
                Text(
                  title,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 3),
                Text(
                  subtitle,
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
        ),
      ),
    );
  }
}

class _MoreEngineTile extends StatelessWidget {
  const _MoreEngineTile({
    required this.kind,
    required this.info,
    required this.selected,
    required this.onTap,
  });

  final String kind;
  final EngineInfo? info;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = _engineColor(kind);
    final available = info?.available ?? false;
    final state = info?.statusState ?? 'stopped';
    final Color statusColor;
    final String status;
    if (!available) {
      statusColor = _red;
      status = tr('نصب نیست', 'Not installed');
    } else if (state == 'connected') {
      statusColor = _green;
      status = tr('متصل', 'Connected');
    } else if (state == 'starting') {
      statusColor = _amber;
      status = _faStatus('starting');
    } else if (state == 'failed') {
      statusColor = _red;
      status = _faStatus('failed');
    } else {
      statusColor = _textDim;
      status = _faStatus('stopped');
    }
    return Container(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            Color.lerp(_panel, color, selected ? 0.16 : 0.07)!,
            _panel2.withValues(alpha: 0.5),
          ],
        ),
        borderRadius: BorderRadius.circular(17),
        border: Border.all(
          color: selected ? color.withValues(alpha: 0.65) : _strokeSoft,
          width: selected ? 1.4 : 1,
        ),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(17),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 11, vertical: 11),
            child: Row(
              children: [
                Container(
                  width: 34,
                  height: 34,
                  decoration: BoxDecoration(
                    color: color.withValues(alpha: 0.14),
                    borderRadius: BorderRadius.circular(11),
                    border: Border.all(color: color.withValues(alpha: 0.24)),
                  ),
                  child: Icon(_engineIcon(kind), color: color, size: 17),
                ),
                const SizedBox(width: 9),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        _engineLabel(kind),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontFamily: 'Peyda',
                          fontSize: 11.5,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      const SizedBox(height: 4),
                      Row(
                        children: [
                          Container(
                            width: 6,
                            height: 6,
                            decoration: BoxDecoration(
                              color: statusColor,
                              shape: BoxShape.circle,
                            ),
                          ),
                          const SizedBox(width: 5),
                          Expanded(
                            child: Text(
                              status,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(
                                fontFamily: 'Peyda',
                                fontSize: 10,
                                fontWeight: FontWeight.w500,
                                color: statusColor,
                              ),
                            ),
                          ),
                        ],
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

class _QuickChip extends StatelessWidget {
  const _QuickChip({
    required this.icon,
    required this.label,
    required this.selected,
    required this.onTap,
  });
  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(999),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        onTap: onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 200),
          curve: Curves.easeOutCubic,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
          decoration: BoxDecoration(
            color: selected
                ? _accent.withValues(alpha: 0.16)
                : _panel2.withValues(alpha: 0.72),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(
              color: selected ? _accent.withValues(alpha: 0.65) : _strokeSoft,
            ),
            boxShadow: selected
                ? [
                    BoxShadow(
                      color: _accent.withValues(alpha: 0.16),
                      blurRadius: 16,
                    ),
                  ]
                : null,
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                selected ? Icons.check_circle_rounded : icon,
                size: 16,
                color: selected ? _accent : _textDim,
              ),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontSize: 11.5,
                    fontWeight: selected ? FontWeight.w700 : FontWeight.w500,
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

class _UnifiedProfileCard extends StatelessWidget {
  const _UnifiedProfileCard({
    required this.profile,
    required this.selected,
    required this.pinging,
    required this.onSelect,
    required this.onConnect,
    required this.onEdit,
    required this.onDelete,
    required this.onOpenEngine,
    this.connected = false,
    this.starred = false,
    this.onToggleStar,
    this.onPing,
    this.onCopy,
    this.onShare,
  });

  final _UnifiedProfile profile;
  final bool selected;
  final bool connected;
  final bool starred;
  final VoidCallback? onToggleStar;
  final bool pinging;
  final VoidCallback onSelect;
  final VoidCallback onConnect;
  final VoidCallback onEdit;
  final VoidCallback onDelete;
  final VoidCallback onOpenEngine;
  final VoidCallback? onPing;
  final VoidCallback? onCopy;
  final VoidCallback? onShare;

  Widget _tag(String label, Color color) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2.5),
    decoration: BoxDecoration(
      color: color.withValues(alpha: 0.12),
      borderRadius: BorderRadius.circular(999),
      border: Border.all(color: color.withValues(alpha: 0.22)),
    ),
    child: Text(
      label,
      style: TextStyle(
        fontFamily: 'Peyda',
        color: color,
        fontSize: 9.5,
        fontWeight: FontWeight.w700,
      ),
    ),
  );

  PopupMenuItem<String> _menuItem(
    String value,
    IconData icon,
    String label, {
    Color? color,
    bool enabled = true,
  }) => PopupMenuItem<String>(
    value: value,
    enabled: enabled,
    height: 42,
    child: Row(
      children: [
        Icon(icon, size: 17, color: color ?? _textDim),
        const SizedBox(width: 10),
        Text(
          label,
          style: TextStyle(
            fontFamily: 'Peyda',
            fontSize: 11.5,
            fontWeight: FontWeight.w600,
            color: color ?? Colors.white,
          ),
        ),
      ],
    ),
  );

  @override
  Widget build(BuildContext context) {
    final tint = _engineColor(profile.engine);
    final selColor = connected ? _green : _accent;
    return AnimatedContainer(
      duration: const Duration(milliseconds: 160),
      curve: Curves.easeOut,
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: selected
              ? [Color.lerp(_panel, selColor, 0.12)!, _panel]
              : [
                  Color.lerp(_panel, Colors.white, 0.05)!,
                  Color.lerp(_panel, _bgDeep, 0.18)!,
                ],
        ),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: selected
              ? selColor.withValues(alpha: 0.55)
              : _strokeSoft,
          width: selected ? 1.4 : 1,
        ),
        boxShadow: _cardShadows(selected: selected, glow: selColor),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(20),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onSelect,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(14, 12, 12, 10),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Container(
                      width: 44,
                      height: 44,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            tint.withValues(alpha: 0.26),
                            tint.withValues(alpha: 0.08),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(color: tint.withValues(alpha: 0.28)),
                      ),
                      child: Icon(
                        _engineIcon(profile.engine),
                        color: tint,
                        size: 21,
                      ),
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Row(
                            children: [
                              Flexible(
                                child: Text(
                                  profile.name,
                                  maxLines: 1,
                                  overflow: TextOverflow.ellipsis,
                                  style: const TextStyle(
                                    fontFamily: 'Arad',
                                    fontWeight: FontWeight.w700,
                                    fontSize: 14.5,
                                  ),
                                ),
                              ),
                              if (connected) ...[
                                const SizedBox(width: 7),
                                Container(
                                  width: 8,
                                  height: 8,
                                  decoration: const BoxDecoration(
                                    color: _green,
                                    shape: BoxShape.circle,
                                  ),
                                ),
                              ],
                            ],
                          ),
                          const SizedBox(height: 5),
                          Wrap(
                            spacing: 6,
                            runSpacing: 4,
                            crossAxisAlignment: WrapCrossAlignment.center,
                            children: [
                              _tag(_engineLabel(profile.engine), tint),
                              if (profile.protocol.isNotEmpty)
                                _tag(profile.protocol, _accent),
                            ],
                          ),
                          const SizedBox(height: 6),
                          Tooltip(
                            message: profile.subtitle,
                            child: Text(
                              profile.subtitle,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontFamily: 'Peyda',
                                color: _textDim,
                                fontSize: 10.5,
                                height: 1.35,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 6),
                    Row(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        if (pinging)
                          const SizedBox(
                            width: 16,
                            height: 16,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          )
                        else if (profile.latencyMs != null)
                          _LatencyPill(ms: profile.latencyMs!),
                        if (onToggleStar != null) ...[
                          const SizedBox(width: 2),
                          _StarButton(starred: starred, onTap: onToggleStar!),
                        ],
                      ],
                    ),
                  ],
                ),
                const SizedBox(height: 10),
                Container(
                  height: 1,
                  color: _strokeSoft.withValues(alpha: 0.55),
                ),
                const SizedBox(height: 9),
                Row(
                  children: [
                    Flexible(
                      child: _SelectPill(
                        selected: selected,
                        connected: connected,
                        color: selColor,
                        onTap: onSelect,
                      ),
                    ),
                    const SizedBox(width: 4),
                    if (onPing != null)
                      _CompactIconAction(
                        icon: Icons.network_ping_rounded,
                        tooltip: tr('تست پینگ', 'Ping test'),
                        color: tint,
                        onTap: pinging ? null : onPing,
                      ),
                    const Spacer(),
                    _ConnectButton(compact: false, onPressed: onConnect),
                    const SizedBox(width: 4),
                    PopupMenuButton<String>(
                      tooltip: tr('گزینه‌های بیشتر', 'More options'),
                      padding: EdgeInsets.zero,
                      elevation: 12,
                      color: _panel2,
                      position: PopupMenuPosition.under,
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(14),
                        side: BorderSide(color: _stroke),
                      ),
                      onSelected: (value) {
                        switch (value) {
                          case 'ping':
                            if (!pinging) onPing?.call();
                          case 'copy':
                            onCopy?.call();
                          case 'share':
                            onShare?.call();
                          case 'engine':
                            onOpenEngine();
                          case 'edit':
                            onEdit();
                          case 'delete':
                            onDelete();
                        }
                      },
                      itemBuilder: (_) => [
                        if (onPing != null)
                          _menuItem(
                            'ping',
                            Icons.network_ping_rounded,
                            tr('تست پینگ', 'Ping test'),
                            enabled: !pinging,
                          ),
                        if (onCopy != null)
                          _menuItem(
                            'copy',
                            Icons.content_copy_rounded,
                            tr('کپی لینک', 'Copy URI'),
                          ),
                        if (onShare != null)
                          _menuItem(
                            'share',
                            Icons.qr_code_2_rounded,
                            tr('اشتراک / QR', 'Share / QR'),
                          ),
                        _menuItem(
                          'engine',
                          Icons.tune_rounded,
                          tr('صفحه‌ی هسته', 'Engine page'),
                        ),
                        _menuItem(
                          'edit',
                          Icons.edit_outlined,
                          tr('ویرایش', 'Edit'),
                        ),
                        _menuItem(
                          'delete',
                          Icons.delete_outline_rounded,
                          tr('حذف', 'Delete'),
                          color: _red,
                        ),
                      ],
                      child: Container(
                        width: 34,
                        height: 34,
                        decoration: BoxDecoration(
                          color: _panel2.withValues(alpha: 0.6),
                          borderRadius: BorderRadius.circular(11),
                          border: Border.all(color: _strokeSoft),
                        ),
                        child: const Icon(
                          Icons.more_vert_rounded,
                          size: 18,
                          color: _textDim,
                        ),
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _SelectPill extends StatelessWidget {
  const _SelectPill({
    required this.selected,
    required this.connected,
    required this.color,
    required this.onTap,
  });

  final bool selected;
  final bool connected;
  final Color color;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final label = selected
        ? (connected ? tr('متصل', 'Connected') : tr('انتخاب شده', 'Selected'))
        : tr('انتخاب', 'Select');
    return Material(
      color: Colors.transparent,
      borderRadius: BorderRadius.circular(999),
      clipBehavior: Clip.antiAlias,
      child: InkWell(
        borderRadius: BorderRadius.circular(999),
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
          decoration: BoxDecoration(
            color: selected
                ? color.withValues(alpha: 0.16)
                : _panel2.withValues(alpha: 0.5),
            borderRadius: BorderRadius.circular(999),
            border: Border.all(
              color: selected
                  ? color.withValues(alpha: 0.45)
                  : _strokeSoft,
            ),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(
                selected
                    ? Icons.check_circle_rounded
                    : Icons.radio_button_unchecked_rounded,
                size: 15,
                color: selected ? color : _textDim,
              ),
              const SizedBox(width: 5),
              Flexible(
                child: Text(
                  label,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10.5,
                    fontWeight: FontWeight.w700,
                    color: selected ? color : _textDim,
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

class _ProfileCard extends StatelessWidget {
  const _ProfileCard({
    required this.profile,
    required this.selected,
    required this.onSelect,
    required this.onConnect,
    this.pinging = false,
    this.onPing,
    this.onCopy,
    this.onShare,
    this.onEdit,
    this.onDelete,
  });
  final ProfileInfo profile;
  final bool selected;
  final VoidCallback onSelect;
  final VoidCallback onConnect;
  final bool pinging;
  final VoidCallback? onPing;
  final VoidCallback? onCopy;
  final VoidCallback? onShare;
  final VoidCallback? onEdit;
  final VoidCallback? onDelete;

  @override
  Widget build(BuildContext context) {
    final protocol = _protocolShort(profile.uri);
    final hasExtra =
        onPing != null ||
        onCopy != null ||
        onShare != null ||
        onEdit != null ||
        onDelete != null;
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      decoration: BoxDecoration(
        color: selected
            ? Color.lerp(_panel2, _accent, 0.08)
            : _panel2.withValues(alpha: 0.38),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: selected ? _accent.withValues(alpha: 0.48) : _strokeSoft,
        ),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(16),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onSelect,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
            child: LayoutBuilder(
              builder: (context, c) {
                final tight = c.maxWidth < 430;
                return Column(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Row(
                      children: [
                        Container(
                          width: 36,
                          height: 36,
                          decoration: BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.topLeft,
                              end: Alignment.bottomRight,
                              colors: [
                                _accent.withValues(alpha: 0.20),
                                _accent.withValues(alpha: 0.06),
                              ],
                            ),
                            borderRadius: BorderRadius.circular(11),
                            border: Border.all(
                              color: _accent.withValues(alpha: 0.24),
                            ),
                          ),
                          child: Icon(
                            _engineIcon(profile.engine),
                            color: _accent,
                            size: 18,
                          ),
                        ),
                        const SizedBox(width: 11),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Flexible(
                                    child: Text(
                                      profile.name,
                                      maxLines: 1,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(
                                        fontFamily: 'Arad',
                                        fontWeight: FontWeight.w700,
                                        fontSize: 13.5,
                                      ),
                                    ),
                                  ),
                                  if (protocol.isNotEmpty) ...[
                                    const SizedBox(width: 6),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 6,
                                        vertical: 1.5,
                                      ),
                                      decoration: BoxDecoration(
                                        color: _accent.withValues(alpha: 0.10),
                                        borderRadius: BorderRadius.circular(
                                          999,
                                        ),
                                      ),
                                      child: Text(
                                        protocol,
                                        style: TextStyle(
                                          color: _accent,
                                          fontSize: 9,
                                          fontWeight: FontWeight.w700,
                                        ),
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                              const SizedBox(height: 2),
                              Text(
                                '${_engineLabel(profile.engine)}${profile.server.isEmpty ? '' : ' · ${profile.server}'}',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  color: _textDim,
                                  fontSize: 10.5,
                                ),
                              ),
                            ],
                          ),
                        ),
                        if (pinging) ...[
                          const SizedBox(width: 8),
                          const SizedBox(
                            width: 15,
                            height: 15,
                            child: CircularProgressIndicator(strokeWidth: 2),
                          ),
                        ] else if (profile.latencyMs != null && !tight) ...[
                          const SizedBox(width: 8),
                          _LatencyPill(ms: profile.latencyMs!),
                        ],
                        const SizedBox(width: 8),
                        _ConnectButton(compact: tight, onPressed: onConnect),
                      ],
                    ),
                    if (hasExtra) ...[
                      const SizedBox(height: 4),
                      Row(
                        children: [
                          if (profile.latencyMs != null && tight) ...[
                            _LatencyPill(ms: profile.latencyMs!),
                          ],
                          const Spacer(),
                          if (onPing != null)
                            _CompactIconAction(
                              icon: Icons.network_ping_rounded,
                              tooltip: tr('تست پینگ', 'Ping test'),
                              onTap: pinging ? null : onPing,
                            ),
                          if (onCopy != null)
                            _CompactIconAction(
                              icon: Icons.content_copy_rounded,
                              tooltip: tr('کپی لینک', 'Copy URI'),
                              onTap: onCopy,
                            ),
                          if (onShare != null)
                            _CompactIconAction(
                              icon: Icons.qr_code_2_rounded,
                              tooltip: tr('اشتراک / QR', 'Share / QR'),
                              onTap: onShare,
                            ),
                          if (onEdit != null)
                            _CompactIconAction(
                              icon: Icons.edit_outlined,
                              tooltip: tr('ویرایش', 'Edit'),
                              onTap: onEdit,
                            ),
                          if (onDelete != null)
                            _CompactIconAction(
                              icon: Icons.delete_outline_rounded,
                              tooltip: tr('حذف', 'Delete'),
                              color: _red,
                              onTap: onDelete,
                            ),
                        ],
                      ),
                    ],
                  ],
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}

class _CompactIconAction extends StatelessWidget {
  const _CompactIconAction({
    required this.icon,
    required this.tooltip,
    required this.onTap,
    this.color,
  });
  final IconData icon;
  final String tooltip;
  final VoidCallback? onTap;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsetsDirectional.only(start: 3),
      child: Tooltip(
        message: tooltip,
        child: Material(
          color: Colors.transparent,
          borderRadius: BorderRadius.circular(9),
          clipBehavior: Clip.antiAlias,
          child: InkWell(
            borderRadius: BorderRadius.circular(9),
            onTap: onTap,
            child: Padding(
              padding: const EdgeInsets.all(7),
              child: Icon(
                icon,
                size: 16,
                color: onTap == null
                    ? _textDim.withValues(alpha: 0.4)
                    : (color ?? _textDim),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _LatencyPill extends StatelessWidget {
  const _LatencyPill({required this.ms});
  final int ms;

  @override
  Widget build(BuildContext context) {
    final color = ms < 150
        ? _green
        : ms < 400
        ? _amber
        : _red;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.12),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.25)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.speed_rounded, size: 12, color: color),
          const SizedBox(width: 4),
          Text(
            '${ms}ms',
            style: TextStyle(
              color: color,
              fontSize: 10,
              fontWeight: FontWeight.w700,
            ),
          ),
        ],
      ),
    );
  }
}

class _ConnectButton extends StatelessWidget {
  const _ConnectButton({required this.compact, required this.onPressed});
  final bool compact;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    if (compact) {
      return IconButton(
        onPressed: onPressed,
        tooltip: tr('اتصال', 'Connect'),
        icon: const Icon(Icons.play_arrow_rounded, size: 19),
        style: IconButton.styleFrom(
          backgroundColor: _accent,
          foregroundColor: const Color(0xFF16101F),
          minimumSize: const Size(36, 36),
          maximumSize: const Size(36, 36),
          padding: EdgeInsets.zero,
          tapTargetSize: MaterialTapTargetSize.shrinkWrap,
        ),
      );
    }
    return FilledButton.icon(
      onPressed: onPressed,
      icon: const Icon(Icons.play_arrow_rounded, size: 17),
      label: Text(tr('اتصال', 'Connect')),
      style: FilledButton.styleFrom(
        minimumSize: const Size(0, 36),
        padding: const EdgeInsets.symmetric(horizontal: 13),
        tapTargetSize: MaterialTapTargetSize.shrinkWrap,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
        textStyle: const TextStyle(
          fontFamily: 'Peyda',
          fontSize: 11.5,
          fontWeight: FontWeight.w700,
        ),
      ),
    );
  }
}

class _ChainCard extends StatelessWidget {
  const _ChainCard({
    required this.chain,
    required this.selected,
    required this.onSelect,
    required this.onConnect,
    this.starred = false,
    this.onToggleStar,
    this.onShare,
    this.onEdit,
    this.onDelete,
  });
  final ChainInfo chain;
  final bool selected;
  final bool starred;
  final VoidCallback? onToggleStar;
  final VoidCallback onSelect;
  final VoidCallback onConnect;
  final VoidCallback? onShare;
  final VoidCallback? onEdit;
  final VoidCallback? onDelete;

  @override
  Widget build(BuildContext context) {
    final hasActions = onShare != null || onEdit != null || onDelete != null;
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: selected
              ? [
                  Color.lerp(_panel, _accent, 0.11)!,
                  Color.lerp(_panel, _bgDeep, 0.16)!,
                ]
              : [
                  Color.lerp(_panel, Colors.white, 0.05)!,
                  Color.lerp(_panel, _bgDeep, 0.16)!,
                ],
        ),
        borderRadius: BorderRadius.circular(22),
        border: Border.all(
          color: selected ? _accent.withValues(alpha: 0.55) : _strokeSoft,
          width: selected ? 1.4 : 1,
        ),
        boxShadow: _cardShadows(selected: selected, glow: _accent),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(22),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onSelect,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(15, 13, 15, 12),
            child: LayoutBuilder(
              builder: (context, c) {
                final tight = c.maxWidth < 410;
                return Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        Container(
                          width: 44,
                          height: 44,
                          decoration: BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.topLeft,
                              end: Alignment.bottomRight,
                              colors: [
                                _accent.withValues(alpha: 0.22),
                                _accent.withValues(alpha: 0.07),
                              ],
                            ),
                            borderRadius: BorderRadius.circular(14),
                            border: Border.all(
                              color: _accent.withValues(alpha: 0.24),
                            ),
                          ),
                          child: Icon(
                            Icons.link_rounded,
                            color: _accent,
                            size: 21,
                          ),
                        ),
                        const SizedBox(width: 12),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                chain.name,
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: const TextStyle(
                                  fontFamily: 'Arad',
                                  fontWeight: FontWeight.w700,
                                  fontSize: 14.5,
                                ),
                              ),
                              const SizedBox(height: 8),
                              Wrap(
                                spacing: 6,
                                runSpacing: 6,
                                crossAxisAlignment: WrapCrossAlignment.center,
                                children: [
                                  for (
                                    var i = 0;
                                    i < chain.hopLabels.length;
                                    i++
                                  ) ...[
                                    if (i > 0)
                                      const Icon(
                                        Icons.arrow_forward_rounded,
                                        size: 13,
                                        color: _textDim,
                                      ),
                                    Container(
                                      padding: const EdgeInsets.symmetric(
                                        horizontal: 8,
                                        vertical: 4,
                                      ),
                                      decoration: BoxDecoration(
                                        color: _panel2.withValues(alpha: 0.7),
                                        borderRadius: BorderRadius.circular(
                                          999,
                                        ),
                                        border: Border.all(color: _strokeSoft),
                                      ),
                                      child: Text(
                                        chain.hopLabels[i],
                                        style: const TextStyle(
                                          fontSize: 10,
                                          color: _textDim,
                                        ),
                                      ),
                                    ),
                                  ],
                                ],
                              ),
                            ],
                          ),
                        ),
                        if (onToggleStar != null) ...[
                          const SizedBox(width: 4),
                          _StarButton(starred: starred, onTap: onToggleStar!),
                        ],
                        const SizedBox(width: 6),
                        _ConnectButton(compact: tight, onPressed: onConnect),
                      ],
                    ),
                    if (hasActions) ...[
                      const SizedBox(height: 10),
                      Container(height: 1, color: _strokeSoft),
                      const SizedBox(height: 8),
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              tr(
                                '${chain.hopLabels.length} hop',
                                '${chain.hopLabels.length} hop',
                              ),
                              style: const TextStyle(
                                color: _textDim,
                                fontSize: 10.5,
                                fontWeight: FontWeight.w500,
                              ),
                            ),
                          ),
                          if (onShare != null)
                            _CompactIconAction(
                              icon: Icons.qr_code_2_rounded,
                              tooltip: tr('اشتراک / QR', 'Share / QR'),
                              onTap: onShare,
                            ),
                          if (onEdit != null)
                            _CompactIconAction(
                              icon: Icons.edit_outlined,
                              tooltip: tr('ویرایش', 'Edit'),
                              onTap: onEdit,
                            ),
                          if (onDelete != null)
                            _CompactIconAction(
                              icon: Icons.delete_outline_rounded,
                              tooltip: tr('حذف', 'Delete'),
                              color: _red,
                              onTap: onDelete,
                            ),
                        ],
                      ),
                    ],
                  ],
                );
              },
            ),
          ),
        ),
      ),
    );
  }
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({required this.label, required this.color});
  final String label;
  final Color color;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.10),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withValues(alpha: 0.24)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 6,
            height: 6,
            decoration: BoxDecoration(color: color, shape: BoxShape.circle),
          ),
          const SizedBox(width: 6),
          Text(
            label,
            style: TextStyle(
              color: color,
              fontSize: 10,
              fontWeight: FontWeight.w700,
            ),
          ),
        ],
      ),
    );
  }
}

class _EngineCard extends StatelessWidget {
  const _EngineCard({
    required this.engine,
    required this.onTap,
    this.description,
    this.profileCount,
  });
  final EngineInfo engine;
  final VoidCallback onTap;
  final String? description;
  final int? profileCount;

  @override
  Widget build(BuildContext context) {
    final connected = engine.statusState == 'connected';
    final tint = connected ? _green : _engineColor(engine.kind);
    final statusColor = connected
        ? _green
        : engine.available
        ? _textDim
        : _red;
    const chevron = Icons.chevron_right_rounded;
    return Container(
      margin: const EdgeInsets.only(bottom: 10),
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: [
            connected
                ? Color.lerp(_panel, _green, 0.08)!
                : Color.lerp(_panel, tint, 0.05)!,
            Color.lerp(_panel, _bgDeep, 0.20)!,
          ],
        ),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: connected
              ? _green.withValues(alpha: 0.35)
              : tint.withValues(alpha: 0.18),
        ),
      ),
      child: Material(
        color: Colors.transparent,
        borderRadius: BorderRadius.circular(20),
        clipBehavior: Clip.antiAlias,
        child: InkWell(
          onTap: onTap,
          child: Padding(
            padding: const EdgeInsets.all(14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Container(
                      width: 40,
                      height: 40,
                      decoration: BoxDecoration(
                        gradient: LinearGradient(
                          begin: Alignment.topLeft,
                          end: Alignment.bottomRight,
                          colors: [
                            tint.withValues(alpha: 0.22),
                            tint.withValues(alpha: 0.07),
                          ],
                        ),
                        borderRadius: BorderRadius.circular(13),
                        border: Border.all(color: tint.withValues(alpha: 0.26)),
                      ),
                      child: Icon(
                        _engineIcon(engine.kind),
                        color: tint,
                        size: 19,
                      ),
                    ),
                    const SizedBox(width: 11),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            engine.label,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              fontFamily: 'Arad',
                              fontWeight: FontWeight.w700,
                              fontSize: 14.5,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            engine.coreBinary.isEmpty
                                ? engine.kind
                                : '${tr('هسته', 'core')}: ${engine.coreBinary}',
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(
                              color: _textDim,
                              fontSize: 10.5,
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 8),
                    _StatusPill(
                      label: engine.available
                          ? _faStatus(engine.statusState)
                          : tr('نصب نیست', 'Not installed'),
                      color: statusColor,
                    ),
                    const SizedBox(width: 2),
                    Icon(chevron, color: _textDim, size: 19),
                  ],
                ),
                if (description != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    description!,
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      color: _textDim,
                      fontSize: 11,
                      height: 1.45,
                    ),
                  ),
                ],
                if (profileCount != null) ...[
                  const SizedBox(height: 8),
                  _PillTag('$profileCount ${tr('پروفایل', 'profiles')}'),
                ],
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({
    required this.icon,
    required this.title,
    required this.subtitle,
    this.color,
  });
  final IconData icon;
  final String title;
  final String subtitle;
  final Color? color;

  @override
  Widget build(BuildContext context) {
    final c = color ?? _accent;
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 24, horizontal: 12),
      child: Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Container(
              width: 54,
              height: 54,
              decoration: BoxDecoration(
                borderRadius: BorderRadius.circular(17),
                gradient: LinearGradient(
                  begin: Alignment.topLeft,
                  end: Alignment.bottomRight,
                  colors: [
                    c.withValues(alpha: 0.18),
                    c.withValues(alpha: 0.05),
                  ],
                ),
                border: Border.all(color: c.withValues(alpha: 0.24)),
              ),
              child: Icon(icon, size: 24, color: c),
            ),
            const SizedBox(height: 12),
            Text(
              title,
              textAlign: TextAlign.center,
              style: const TextStyle(
                fontFamily: 'Arad',
                fontWeight: FontWeight.w700,
                fontSize: 14,
              ),
            ),
            const SizedBox(height: 5),
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 320),
              child: Text(
                subtitle,
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  color: _textDim,
                  fontSize: 11,
                  height: 1.5,
                ),
                textAlign: TextAlign.center,
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _SectionHeader extends StatelessWidget {
  const _SectionHeader({required this.title, this.trailing});
  final String title;
  final Widget? trailing;

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 2),
      child: Row(
        children: [
          Container(
            width: 3,
            height: 16,
            decoration: BoxDecoration(
              color: _accent,
              borderRadius: BorderRadius.circular(999),
              boxShadow: [
                BoxShadow(color: _accent.withValues(alpha: 0.5), blurRadius: 8),
              ],
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              title,
              style: const TextStyle(
                fontFamily: 'Arad',
                fontWeight: FontWeight.w700,
                fontSize: 15,
                letterSpacing: -0.1,
              ),
            ),
          ),
          if (trailing != null) ...[const SizedBox(width: 12), trailing!],
        ],
      ),
    );
  }
}

class _ProfileFormDialog extends StatefulWidget {
  const _ProfileFormDialog({required this.core, this.existing});
  final VpnCoreService core;
  final ProfileInfo? existing;

  @override
  State<_ProfileFormDialog> createState() => _ProfileFormDialogState();
}

class _ProfileFormDialogState extends State<_ProfileFormDialog> {
  int _mode = 0; // 0 = لینک اشتراک، 1 = فرم دستی
  String _protocol = 'vless';
  bool _saving = false;
  String? _error;
  final _linkCtrl = TextEditingController();
  final Map<String, TextEditingController> _f = {};

  TextEditingController _c(String key, [String initial = '']) =>
      _f.putIfAbsent(key, () => TextEditingController(text: initial));

  String _security = 'tls';
  String _transport = 'tcp';
  String _congestion = 'bbr';
  String _ssMethod = 'aes-256-gcm';
  bool _allowInsecure = false;
  bool _insecure = false;
  bool _tlsOn = true;

  bool get _editing => widget.existing != null;
  bool get _isReality => _security == 'reality';
  bool get _isTlsLike => _security == 'tls' || _security == 'reality';
  bool get _isWs => _transport == 'ws';

  @override
  void initState() {
    super.initState();
    final ex = widget.existing;
    if (ex != null) {
      _mode = 1;
      _linkCtrl.text = ex.uri;
      _c('name', ex.name);
      _protocol = switch (ex.engine) {
        'aether' => 'aether',
        'psiphon' => 'psiphon',
        _ => _protocolFromUri(ex.uri),
      };
      _prefillFromUri(ex.uri, ex.server);
    }
  }

  void _prefillFromUri(String rawUri, String fallbackServer) {
    final trimmed = rawUri.trim();
    if (_protocol == 'vmess' && trimmed.toLowerCase().startsWith('vmess://')) {
      try {
        final payload = trimmed
            .substring('vmess://'.length)
            .split('#')
            .first
            .trim();
        final norm = payload.replaceAll('-', '+').replaceAll('_', '/');
        final padded = norm + '=' * ((4 - norm.length % 4) % 4);
        final decoded = jsonDecode(utf8.decode(base64Decode(padded)));
        if (decoded is Map) {
          _c('host', '${decoded['add'] ?? ''}');
          _c('port', '${decoded['port'] ?? ''}');
          _c('uuid', '${decoded['id'] ?? ''}');
          _c('alter_id', '${decoded['aid'] ?? '0'}');
          final net = '${decoded['net'] ?? 'tcp'}'.toLowerCase();
          _transport = net == 'ws' ? 'ws' : 'tcp';
          _c('path', '${decoded['path'] ?? ''}');
          _c('ws_host', '${decoded['host'] ?? ''}');
          _tlsOn = '${decoded['tls'] ?? ''}'.toLowerCase() == 'tls';
          _c('sni', '${decoded['sni'] ?? ''}');
          return;
        }
      } catch (_) {}
    }

    Uri? parsed;
    try {
      parsed = Uri.parse(trimmed);
    } catch (_) {}

    if (parsed != null && parsed.host.isNotEmpty) {
      _c('host', parsed.host);
      _c('port', parsed.hasPort ? '${parsed.port}' : '');
    } else if (fallbackServer.isNotEmpty) {
      final cIdx = fallbackServer.lastIndexOf(':');
      if (cIdx > 0 && !fallbackServer.endsWith(']')) {
        _c(
          'host',
          fallbackServer
              .substring(0, cIdx)
              .replaceAll('[', '')
              .replaceAll(']', ''),
        );
        _c('port', fallbackServer.substring(cIdx + 1));
      } else {
        _c('host', fallbackServer);
      }
    }

    if (parsed == null) return;
    final qp = parsed.queryParameters;
    final userInfo = parsed.userInfo.isNotEmpty
        ? Uri.decodeComponent(parsed.userInfo)
        : '';

    String q(String k, [String alt = '']) => qp[k]?.trim().isNotEmpty == true
        ? qp[k]!.trim()
        : (alt.isNotEmpty ? (qp[alt]?.trim() ?? '') : '');

    switch (_protocol) {
      case 'vless':
        _c('uuid', userInfo);
        final sec = q('security').toLowerCase();
        if (sec == 'none' || sec == 'tls' || sec == 'reality') {
          _security = sec;
        } else {
          _security = 'none';
        }
        _c('sni', q('sni'));
        _c('fp', q('fp'));
        _c('pbk', q('pbk'));
        _c('sid', q('sid'));
        _c('flow', q('flow'));
        final net = q('type', 'network').toLowerCase();
        _transport = net == 'ws' ? 'ws' : 'tcp';
        _c('path', q('path'));
        _c('ws_host', q('host'));
        _allowInsecure = q('allowInsecure') == '1' || q('insecure') == '1';
        break;
      case 'trojan':
        _c(
          'password',
          userInfo.contains(':') ? userInfo.split(':').last : userInfo,
        );
        final sec = q('security').toLowerCase();
        _security = sec == 'reality' ? 'reality' : 'tls';
        _c('sni', q('sni'));
        _c('fp', q('fp'));
        _c('pbk', q('pbk'));
        _c('sid', q('sid'));
        final net = q('type', 'network').toLowerCase();
        _transport = net == 'ws' ? 'ws' : 'tcp';
        _c('path', q('path'));
        _c('ws_host', q('host'));
        _allowInsecure = q('allowInsecure') == '1' || q('insecure') == '1';
        break;
      case 'hysteria2':
        _c(
          'password',
          userInfo.contains(':') ? userInfo.split(':').last : userInfo,
        );
        _c('sni', q('sni'));
        _c('obfs_password', q('obfs-password'));
        _insecure = q('insecure') == '1' || q('allowInsecure') == '1';
        break;
      case 'ss':
        if (userInfo.contains(':')) {
          final idx = userInfo.indexOf(':');
          final method = userInfo.substring(0, idx);
          if ([
            'aes-128-gcm',
            'aes-256-gcm',
            'chacha20-ietf-poly1305',
            '2022-blake3-aes-128-gcm',
            '2022-blake3-aes-256-gcm',
          ].contains(method)) {
            _ssMethod = method;
          }
          _c('password', userInfo.substring(idx + 1));
        } else if (userInfo.isNotEmpty) {
          try {
            final norm = userInfo.replaceAll('-', '+').replaceAll('_', '/');
            final padded = norm + '=' * ((4 - norm.length % 4) % 4);
            final dec = utf8.decode(base64Decode(padded));
            final idx = dec.indexOf(':');
            if (idx > 0) {
              final method = dec.substring(0, idx);
              if ([
                'aes-128-gcm',
                'aes-256-gcm',
                'chacha20-ietf-poly1305',
                '2022-blake3-aes-128-gcm',
                '2022-blake3-aes-256-gcm',
              ].contains(method)) {
                _ssMethod = method;
              }
              _c('password', dec.substring(idx + 1));
            } else {
              _c('password', userInfo);
            }
          } catch (_) {
            _c('password', userInfo);
          }
        }
        break;
      case 'tuic':
        if (userInfo.contains(':')) {
          final idx = userInfo.indexOf(':');
          _c('uuid', userInfo.substring(0, idx));
          _c('password', userInfo.substring(idx + 1));
        } else {
          _c('uuid', userInfo);
        }
        _c('sni', q('sni'));
        final cc = q('congestion_control').toLowerCase();
        if (cc == 'bbr' || cc == 'cubic' || cc == 'new_reno') {
          _congestion = cc;
        }
        break;
    }
  }

  String _protocolFromUri(String uri) {
    final scheme = uri.split('://').first.toLowerCase();
    return switch (scheme) {
      'trojan' => 'trojan',
      'hysteria2' || 'hy2' => 'hysteria2',
      'vmess' => 'vmess',
      'ss' => 'ss',
      'tuic' => 'tuic',
      _ => 'vless',
    };
  }

  @override
  void dispose() {
    _linkCtrl.dispose();
    for (final c in _f.values) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _saveFromLink() async {
    final uri = _linkCtrl.text.trim();
    if (uri.isEmpty) {
      setState(() => _error = tr('لینک را وارد کن', 'Paste a link first'));
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    final lower = uri.toLowerCase();
    final hashless = uri.split('#').first;
    if (lower.startsWith('aether://') && hashless.contains('?')) {
      final parsed = await widget.core.parseAetherUri(uri);
      if (!mounted) return;
      if (parsed == null) {
        setState(() {
          _saving = false;
          _error = tr('لینک ایتر پشتیبانی نمی‌شه', 'Unsupported Aether link');
        });
        return;
      }
      final saved = await widget.core.saveAetherProfile(parsed);
      if (!mounted) return;
      if (saved == null) {
        setState(() {
          _saving = false;
          _error = tr(
            'ذخیره پروفایل ایتر ناموفق بود',
            'Could not save Aether profile',
          );
        });
        return;
      }
      Navigator.pop(
        context,
        ProfileInfo(
          id: 'aether:${saved.id}',
          name: saved.name,
          engine: 'aether',
          server: '',
          uri: 'aether://${saved.id}',
        ),
      );
      return;
    }
    if (uri.contains('\n') || !uri.contains('://')) {
      final res = await widget.core.importUris(text: uri);
      if (!mounted) return;
      final added = (res['added'] as num?)?.toInt() ?? 0;
      final list = res['profiles'] as List<dynamic>? ?? const [];
      if (added == 0 || list.isEmpty) {
        setState(() {
          _saving = false;
          _error = tr('کانفیگ معتبری پیدا نشد', 'No valid configs found');
        });
        return;
      }
      final first = ProfileInfo.fromJson(
        Map<String, dynamic>.from(list.first as Map),
      );
      Navigator.pop(context, first);
      return;
    }
    final profile = await widget.core.addProfile(uri);
    if (!mounted) return;
    if (profile == null) {
      setState(() {
        _saving = false;
        _error = tr(
          'لینک نامعتبر یا پشتیبانی‌نشده است',
          'Invalid or unsupported link',
        );
      });
      return;
    }
    Navigator.pop(context, profile);
  }

  Future<void> _saveFromForm() async {
    final fields = <String, String>{
      'name': _c('name').text.trim(),
      'host': _c('host').text.trim(),
      'port': _c('port').text.trim(),
    };
    void put(String k, String v) {
      if (v.isNotEmpty) fields[k] = v;
    }

    put('uuid', _c('uuid').text.trim());
    put('password', _c('password').text.trim());
    put('sni', _c('sni').text.trim());
    put('fp', _c('fp').text.trim());
    if (_protocol == 'vless' || _protocol == 'trojan') {
      fields['security'] = _security;
      put('flow', _protocol == 'vless' ? _c('flow').text.trim() : '');
      put('pbk', _c('pbk').text.trim());
      put('sid', _c('sid').text.trim());
      fields['transport'] = _transport;
      put('path', _c('path').text.trim());
      put('ws_host', _c('ws_host').text.trim());
      if (_allowInsecure) fields['allow_insecure'] = '1';
    }
    if (_protocol == 'hysteria2') {
      put('sni', _c('sni').text.trim());
      put('obfs_password', _c('obfs_password').text.trim());
      if (_insecure) fields['insecure'] = '1';
    }
    if (_protocol == 'vmess') {
      fields['transport'] = _transport;
      put('path', _c('path').text.trim());
      put('ws_host', _c('ws_host').text.trim());
      put('alter_id', _c('alter_id').text.trim());
      fields['tls'] = _tlsOn ? '1' : '0';
      put('sni', _c('sni').text.trim());
    }
    if (_protocol == 'ss') {
      fields['method'] = _ssMethod;
    }
    if (_protocol == 'tuic') {
      fields['congestion'] = _congestion;
      put('sni', _c('sni').text.trim());
    }

    setState(() {
      _saving = true;
      _error = null;
    });
    final profile = await widget.core.upsertProfile(
      widget.existing?.id,
      _protocol,
      fields,
    );
    if (!mounted) return;
    if (profile == null) {
      setState(() {
        _saving = false;
        _error = tr(
          'ذخیره ناموفق بود؛ فیلدهای لازم را چک کن',
          'Save failed; check required fields',
        );
      });
      return;
    }
    Navigator.pop(context, profile);
  }

  Widget _field(String key, String label, {bool ltr = true, String? hint}) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: TextField(
        controller: _c(key),
        textDirection: ltr ? TextDirection.ltr : TextDirection.rtl,
        textAlign: ltr ? TextAlign.left : TextAlign.start,
        decoration: InputDecoration(labelText: label, hintText: hint),
      ),
    );
  }

  Widget _dropdown(
    String label,
    String value,
    List<String> options,
    ValueChanged<String> onChanged,
  ) {
    return Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: DropdownButtonFormField<String>(
        initialValue: value,
        decoration: InputDecoration(labelText: label),
        items: options
            .map((o) => DropdownMenuItem(value: o, child: Text(o)))
            .toList(),
        onChanged: (v) {
          if (v != null) setState(() => onChanged(v));
        },
      ),
    );
  }

  Widget _switchRow(String label, bool value, ValueChanged<bool> onChanged) {
    return SwitchListTile(
      contentPadding: EdgeInsets.zero,
      title: Text(label),
      value: value,
      onChanged: onChanged,
    );
  }

  List<Widget> _formBody() {
    final out = <Widget>[
      _field('name', tr('نام پروفایل', 'Profile name'), ltr: false),
      Row(
        children: [
          Expanded(
            flex: 3,
            child: _field(
              'host',
              tr('آدرس سرور', 'Server'),
              hint: 'example.com',
            ),
          ),
          const SizedBox(width: 12),
          Expanded(child: _field('port', tr('پورت', 'Port'))),
        ],
      ),
    ];

    switch (_protocol) {
      case 'vless':
        out.addAll([
          _field('uuid', 'UUID'),
          _dropdown(tr('امنیت', 'Security'), _security, [
            'none',
            'tls',
            'reality',
          ], (v) => _security = v),
          if (_isTlsLike) _field('sni', 'SNI'),
          if (_isTlsLike)
            _field(
              'fp',
              tr('فینگرپرینت uTLS', 'uTLS fingerprint'),
              hint: 'chrome',
            ),
          if (_isReality)
            _field('pbk', tr('کلید عمومی Reality', 'Reality public key')),
          if (_isReality) _field('sid', tr('Short ID', 'Short ID')),
          _field('flow', 'Flow', hint: 'xtls-rprx-vision'),
          _dropdown(tr('ترانسپورت', 'Transport'), _transport, [
            'tcp',
            'ws',
          ], (v) => _transport = v),
          if (_isWs)
            _field('path', tr('مسیر WebSocket', 'WS path'), hint: '/ray'),
          if (_isWs) _field('ws_host', tr('هاست WebSocket', 'WS host')),
          if (_isTlsLike)
            _switchRow(
              tr('اجازه‌ی گواهی نامعتبر (allowInsecure)', 'Allow insecure'),
              _allowInsecure,
              (v) => _allowInsecure = v,
            ),
        ]);
        break;
      case 'trojan':
        out.addAll([
          _field('password', tr('رمز عبور', 'Password')),
          _dropdown(tr('امنیت', 'Security'), _security, [
            'tls',
            'reality',
          ], (v) => _security = v),
          _field('sni', 'SNI'),
          _field(
            'fp',
            tr('فینگرپرینت uTLS', 'uTLS fingerprint'),
            hint: 'chrome',
          ),
          _dropdown(tr('ترانسپورت', 'Transport'), _transport, [
            'tcp',
            'ws',
          ], (v) => _transport = v),
          if (_isWs) _field('path', tr('مسیر WebSocket', 'WS path'), hint: '/'),
          if (_isWs) _field('ws_host', tr('هاست WebSocket', 'WS host')),
        ]);
        break;
      case 'hysteria2':
        out.addAll([
          _field('password', tr('رمز عبور', 'Password')),
          _field('sni', 'SNI'),
          _field(
            'obfs_password',
            tr('رمز Obfs (اختیاری)', 'Obfs password (optional)'),
          ),
          _switchRow(
            tr('گواهی نامعتبر (insecure)', 'Insecure certificate'),
            _insecure,
            (v) => _insecure = v,
          ),
        ]);
        break;
      case 'vmess':
        out.addAll([
          _field('uuid', 'UUID'),
          _field('alter_id', 'Alter ID', hint: '0'),
          _dropdown(tr('ترانسپورت', 'Transport'), _transport, [
            'tcp',
            'ws',
          ], (v) => _transport = v),
          if (_isWs)
            _field('path', tr('مسیر WebSocket', 'WS path'), hint: '/ray'),
          if (_isWs) _field('ws_host', tr('هاست WebSocket', 'WS host')),
          _switchRow('TLS', _tlsOn, (v) => _tlsOn = v),
          if (_tlsOn) _field('sni', 'SNI'),
        ]);
        break;
      case 'ss':
        out.addAll([
          _dropdown(tr('روش رمزنگاری', 'Cipher method'), _ssMethod, [
            'aes-128-gcm',
            'aes-256-gcm',
            'chacha20-ietf-poly1305',
            '2022-blake3-aes-128-gcm',
            '2022-blake3-aes-256-gcm',
          ], (v) => _ssMethod = v),
          _field('password', tr('رمز عبور', 'Password')),
        ]);
        break;
      case 'tuic':
        out.addAll([
          _field('uuid', 'UUID'),
          _field('password', tr('رمز عبور', 'Password')),
          _field('sni', 'SNI'),
          _dropdown(tr('کنترل ازدحام', 'Congestion control'), _congestion, [
            'bbr',
            'cubic',
            'new_reno',
          ], (v) => _congestion = v),
        ]);
        break;
    }
    return out;
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(28)),
      title: Text(
        _editing
            ? tr('ویرایش پروفایل', 'Edit profile')
            : tr('پروفایل جدید', 'New profile'),
      ),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              SegmentedButton<int>(
                segments: [
                  ButtonSegment(
                    value: 0,
                    icon: const Icon(Icons.link, size: 16),
                    label: Text(tr('لینک اشتراک', 'Share link')),
                  ),
                  ButtonSegment(
                    value: 1,
                    icon: const Icon(Icons.tune, size: 16),
                    label: Text(tr('فرم دستی', 'Manual form')),
                  ),
                ],
                selected: {_mode},
                onSelectionChanged: (s) => setState(() => _mode = s.first),
              ),
              const SizedBox(height: 16),
              if (_mode == 0)
                TextField(
                  controller: _linkCtrl,
                  textDirection: TextDirection.ltr,
                  textAlign: TextAlign.left,
                  maxLines: 3,
                  decoration: InputDecoration(
                    labelText: tr('لینک اشتراک', 'Share link'),
                    hintText: 'vless://… or hysteria2://…',
                  ),
                )
              else ...[
                SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Row(
                    children: [
                      for (final p in [
                        'vless',
                        'trojan',
                        'hysteria2',
                        'vmess',
                        'ss',
                        'tuic',
                      ])
                        Padding(
                          padding: const EdgeInsets.only(left: 8),
                          child: ChoiceChip(
                            label: Text(p.toUpperCase()),
                            selected: _protocol == p,
                            onSelected: (_) => setState(() => _protocol = p),
                          ),
                        ),
                    ],
                  ),
                ),
                const SizedBox(height: 14),
                ..._formBody(),
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: const TextStyle(color: _red, fontSize: 12),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.pop(context),
          child: Text(tr('لغو', 'Cancel')),
        ),
        FilledButton(
          onPressed: _saving
              ? null
              : () => _mode == 0 ? _saveFromLink() : _saveFromForm(),
          style: FilledButton.styleFrom(
            backgroundColor: _accent,
            foregroundColor: const Color(0xFF1A1025),
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(999),
            ),
          ),
          child: _saving
              ? const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : Text(tr('ذخیره', 'Save')),
        ),
      ],
    );
  }
}
