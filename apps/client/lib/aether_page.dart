part of 'main.dart';

// ---------------------------------------------------------------------------
// Aether engine page — saved configurations + full option editor.
// Every flag the `aether` core accepts is exposed through `_aetherSections`.
// ---------------------------------------------------------------------------

enum _AK { text, number, flag, choice }

class _AF {
  const _AF(
    this.key,
    this.fa,
    this.en, [
    this.kind = _AK.text,
    this.options = const [],
    this.hint = '',
  ]);
  final String key;
  final String fa;
  final String en;
  final _AK kind;
  final List<String> options;
  final String hint;
}

class _ASection {
  const _ASection(this.fa, this.en, this.icon, this.fields);
  final String fa;
  final String en;
  final IconData icon;
  final List<_AF> fields;
}

const Map<String, dynamic> _aetherDefaults = {
  'protocol': 'masque',
  'transport': 'h3',
  'scan': 'balanced',
  'smart_fallback': false,
  'noize': '',
  'ip': 'v4',
  'quick_reconnect': true,
  'bind': '127.0.0.1:1819',
  'dial_mode': '',
  'exit_loc_secs': 60,
  'stats': false,
  'stats_secs': 60,
  'keepalive': 5,
  'no_profile_retry': false,
  'opener': 'auto',
  'no_quic_v2': false,
  'no_data_check': false,
  'validate_secs': 10,
  'startup_secs': 30,
  'reconnect_secs': 2,
  'fragment': false,
  'tls_verify': false,
  'insecure': false,
  'disable_grease': false,
  'enable_grease_sigalgs': false,
  'tls_alps': '',
  'enable_ech_grease': false,
  'disable_ocsp_stapling': false,
  'disable_sct': false,
  'disable_session_ticket': false,
  'disable_extension_permutation': false,
  'gateway': false,
  'psiphon': '',
  'tor': '',
  'psiphon_mode': '',
  'perf': '',
  'log_level': '',
};

final List<_ASection> _aetherSections = [
  _ASection('پروتکل و انتقال', 'Protocol & transport', Icons.swap_horiz, const [
    _AF('protocol', 'پروتکل', 'Protocol', _AK.choice, [
      'masque',
      'wg',
      'gool',
      'gool-classic',
      'mim',
    ]),
    _AF('transport', 'ترنسپورت MASQUE', 'MASQUE transport', _AK.choice, [
      'h3',
      'h2',
    ]),
    _AF('scan', 'حالت اسکن', 'Scan mode', _AK.choice, [
      'smart',
      'turbo',
      'balanced',
      'thorough',
      'verified',
      'ironclad',
    ]),
    _AF(
      'smart_fallback',
      'تغییر خودکار هوشمند (Smart Cascade)',
      'Smart auto fallback',
      _AK.flag,
    ),
    _AF('noize', 'مبهم‌سازی (noize)', 'Obfuscation', _AK.choice, [
      '',
      'off',
      'light',
      'firewall',
      'balanced',
      'gfw',
      'aggressive',
    ]),
    _AF('ip', 'نسخهٔ IP', 'IP family', _AK.choice, ['v4', 'v6', 'both']),
    _AF('quick_reconnect', 'اتصال سریع مجدد', 'Quick reconnect', _AK.flag),
  ]),
  _ASection('همتایان (Peers)', 'Peers', Icons.dns_outlined, const [
    _AF(
      'peer',
      'پیر (ip:port)',
      'Peer (ip:port)',
      _AK.text,
      [],
      '162.159.192.1:2408',
    ),
    _AF(
      'wg_peer',
      'پیر WireGuard',
      'WireGuard peer',
      _AK.text,
      [],
      '162.159.192.1:2408',
    ),
    _AF('h2_peer', 'پیر HTTP/2', 'HTTP/2 peer', _AK.text, [], 'ip:port'),
    _AF('gool_peer', 'پیر gool', 'gool peer', _AK.text, [], 'ip:port'),
    _AF(
      'nat64',
      'NAT64 (auto/کشور)',
      'NAT64',
      _AK.text,
      [],
      'auto | NL,GB | off',
    ),
    _AF(
      'wiw_outer',
      'gool کلاسیک · بیرونی',
      'gool-classic outer',
      _AK.text,
      [],
      'ip:port',
    ),
    _AF(
      'wiw_inner',
      'gool کلاسیک · درونی',
      'gool-classic inner',
      _AK.text,
      [],
      'ip:port',
    ),
    _AF('mim_outer', 'MIM · بیرونی', 'MIM outer', _AK.text, [], 'ip:port'),
    _AF('mim_inner', 'MIM · درونی', 'MIM inner', _AK.text, [], 'ip:port'),
  ]),
  _ASection(
    'پروکسی محلی و اتصال',
    'Local proxy & connection',
    Icons.lan_outlined,
    const [
      _AF('bind', 'آدرس SOCKS5', 'SOCKS5 bind', _AK.text, [], '127.0.0.1:1819'),
      _AF(
        'http_proxy',
        'پروکسی HTTP',
        'HTTP proxy',
        _AK.text,
        [],
        '127.0.0.1:1820',
      ),
      _AF(
        'upstream',
        'پروکسی بالادست',
        'Upstream',
        _AK.text,
        [],
        'socks5://127.0.0.1:1080',
      ),
      _AF(
        'dial_mode',
        'SNI Spoof / Dial Mode (Xray)',
        'SNI Spoof / Dial Mode (Xray)',
        _AK.text,
        [],
        'Decoy222.auto.chatgpt.com',
      ),
      _AF('mark', 'فایروال مارک', 'Firewall mark', _AK.text, [], '0xff'),
      _AF(
        'exit_loc',
        'محدودیت کشور خروجی',
        'Exit location',
        _AK.text,
        [],
        '!IR,AZ,RU یا DE,SE',
      ),
      _AF(
        'exit_loc_secs',
        'بازهٔ بررسی کشور (ثانیه)',
        'Exit-loc interval',
        _AK.number,
      ),
      _AF('stats', 'ثبت آمار دورهای', 'Periodic stats', _AK.flag),
      _AF('stats_secs', 'بازهٔ آمار (ثانیه)', 'Stats interval', _AK.number),
      _AF(
        'keepalive',
        'Keepalive وایرگارد (ثانیه)',
        'WireGuard keepalive',
        _AK.number,
      ),
      _AF(
        'no_profile_retry',
        'بدون تلاش مجدد پروفایل',
        'No profile retry',
        _AK.flag,
      ),
    ],
  ),
  _ASection('هستهٔ MASQUE', 'MASQUE internals', Icons.tune, const [
    _AF(
      'handshake_via',
      'هندشیک از طریق',
      'Handshake via',
      _AK.text,
      [],
      'DE یا socks5://host:port',
    ),
    _AF('opener', 'بازکنندهٔ هندشیک', 'Handshake opener', _AK.choice, [
      'auto',
      'stun',
      'quic-v2',
      'off',
    ]),
    _AF('no_quic_v2', 'حذف بستهٔ QUIC v2', 'No QUIC v2', _AK.flag),
    _AF('no_data_check', 'بدون اعتبارسنجی داده', 'No data check', _AK.flag),
    _AF(
      'validate_secs',
      'زمان اعتبارسنجی (ثانیه)',
      'Validate secs',
      _AK.number,
    ),
    _AF('startup_secs', 'مهلت راه‌اندازی (ثانیه)', 'Startup secs', _AK.number),
    _AF(
      'reconnect_secs',
      'تأخیر اتصال مجدد (ثانیه)',
      'Reconnect secs',
      _AK.number,
    ),
    _AF('dns', 'DNS داخل تونل', 'Tunnel DNS', _AK.text, [], '1.1.1.1,1.0.0.1'),
    _AF('fragment', 'تکه‌تکه‌کردن ClientHello', 'Fragment TLS hello', _AK.flag),
    _AF(
      'fragment_size',
      'اندازهٔ تکه (n یا a-b)',
      'Fragment size',
      _AK.text,
      [],
      '8-16',
    ),
    _AF(
      'fragment_delay',
      'تأخیر تکه (ms)',
      'Fragment delay',
      _AK.text,
      [],
      '2-10',
    ),
    _AF(
      'masque_sni',
      'نام سرور MASQUE',
      'MASQUE SNI',
      _AK.text,
      [],
      'auto یا name1,name2',
    ),
  ]),
  _ASection('اثر انگشت TLS', 'TLS fingerprint', Icons.fingerprint, const [
    _AF('tls_verify', 'بررسی گواهی', 'TLS verify', _AK.flag),
    _AF('insecure', 'نادیده‌گرفتن ریشه‌ها', 'Insecure', _AK.flag),
    _AF('ech', 'ECH (auto/base64)', 'ECH', _AK.text, [], 'auto'),
    _AF('ech_dns', 'DNS برای ECH', 'ECH DNS', _AK.text, [], 'udp://1.1.1.1'),
    _AF(
      'ech_domain',
      'دامنهٔ ECH',
      'ECH domain',
      _AK.text,
      [],
      'cloudflare-ech.com',
    ),
    _AF('tls_ciphers', 'TLS 1.2 ciphers', 'TLS 1.2 ciphers', _AK.text),
    _AF('tls13_ciphers', 'TLS 1.3 ciphers', 'TLS 1.3 ciphers', _AK.text),
    _AF('tls_groups', 'گروه‌ها', 'Groups', _AK.text),
    _AF('tls_key_shares', 'Key shares', 'Key shares', _AK.text),
    _AF('disable_grease', 'حذف GREASE', 'Disable GREASE', _AK.flag),
    _AF(
      'enable_grease_sigalgs',
      'GREASE در sigalgs',
      'GREASE sigalgs',
      _AK.flag,
    ),
    _AF('tls_sigalgs', 'الگوریتم‌های امضا', 'Signature algorithms', _AK.text),
    _AF(
      'tls_cert_compression',
      'فشرده‌سازی گواهی',
      'Cert compression',
      _AK.text,
      [],
      'brotli',
    ),
    _AF('tls_alps', 'ALPS', 'ALPS', _AK.choice, ['', 'new', 'old']),
    _AF('tls_trust_anchors', 'Trust anchors', 'Trust anchors', _AK.text),
    _AF(
      'tls_server_padding',
      'پدینگ سرور (بایت)',
      'Server padding',
      _AK.text,
      [],
      '6000',
    ),
    _AF('enable_ech_grease', 'GREASE برای ECH', 'ECH GREASE', _AK.flag),
    _AF('disable_ocsp_stapling', 'حذف OCSP', 'Disable OCSP', _AK.flag),
    _AF('disable_sct', 'حذف SCT', 'Disable SCT', _AK.flag),
    _AF(
      'disable_session_ticket',
      'حذف session ticket',
      'Disable session ticket',
      _AK.flag,
    ),
    _AF(
      'disable_extension_permutation',
      'ترتیب ثابت افزونه‌ها',
      'Fixed extension order',
      _AK.flag,
    ),
  ]),
  _ASection('Zero Trust', 'Zero Trust', Icons.business_outlined, const [
    _AF('team', 'نام تیم', 'Team', _AK.text),
    _AF('access_id', 'Access client id', 'Access client id', _AK.text),
    _AF(
      'access_secret',
      'Access client secret',
      'Access client secret',
      _AK.text,
    ),
    _AF('access_email', 'ایمیل ورود', 'Access email', _AK.text),
    _AF('access_token', 'Enrolment token', 'Access token', _AK.text),
    _AF('gateway', 'عبور از Gateway سازمان', 'Organization gateway', _AK.flag),
  ]),
  _ASection('مسیریابی', 'Routing', Icons.alt_route, const [
    _AF(
      'route_block',
      'مسدود (block)',
      'Block list',
      _AK.text,
      [],
      'private, port:25',
    ),
    _AF(
      'route_direct',
      'مستقیم (direct)',
      'Direct list',
      _AK.text,
      [],
      'ir, *.ir',
    ),
    _AF(
      'routes_file',
      'فایل قواعد ([block]/[direct])',
      'Routes file',
      _AK.text,
      [],
      '/path/routes.toml',
    ),
  ]),
  _ASection(
    'حامل‌ها (Tor / Psiphon)',
    'Carriers (Tor / Psiphon)',
    Icons.hub_outlined,
    const [
      _AF('psiphon', 'Psiphon', 'Psiphon', _AK.choice, [
        '',
        'on',
        'reverse',
        'only',
      ]),
      _AF('tor', 'Tor', 'Tor', _AK.choice, ['', 'on', 'reverse', 'only']),
      _AF('psiphon_mode', 'حالت Psiphon', 'Psiphon mode', _AK.choice, [
        '',
        'auto',
        'cdn',
        'direct',
      ]),
      _AF(
        'psiphon_region',
        'کشور Psiphon',
        'Psiphon region',
        _AK.text,
        [],
        'DE',
      ),
    ],
  ),
  _ASection(
    'Tor / Psiphon پیشرفته',
    'Tor / Psiphon advanced',
    Icons.extension_outlined,
    const [
      _AF(
        'psiphon_config',
        'کانفیگ Psiphon',
        'Psiphon config',
        _AK.text,
        [],
        '/path/psiphon.json',
      ),
      _AF('psiphon_cdn_ips', 'CDN edge ها', 'Psiphon CDN IPs', _AK.text),
      _AF('psiphon_cdn_sni', 'CDN SNI ها', 'Psiphon CDN SNIs', _AK.text),
      _AF(
        'psiphon_cdn_sets',
        'CDN set ها',
        'Psiphon CDN sets',
        _AK.text,
        [],
        'cloudflare,vercel',
      ),
      _AF(
        'psiphon_bind',
        'آدرس پروکسی Psiphon',
        'Psiphon bind',
        _AK.text,
        [],
        '127.0.0.1:1821',
      ),
      _AF('psiphon_bin', 'باینری Psiphon', 'Psiphon binary', _AK.text),
      _AF(
        'psiphon_server_entries',
        'فایل server entries',
        'Psiphon server entries',
        _AK.text,
      ),
      _AF(
        'tor_bridge',
        'خط‌های bridge (با ; جدا کنید)',
        'Tor bridges',
        _AK.text,
        [],
        'obfs4 1.2.3.4:443 …',
      ),
      _AF('tor_pt', 'پلاگ‌ابل‌ترنسپورت', 'Tor pluggable transport', _AK.text),
      _AF('tor_pt_dir', 'پوشهٔ PT', 'Tor PT dir', _AK.text),
      _AF('tor_bridge_file', 'فایل bridge ها', 'Tor bridge file', _AK.text),
      _AF(
        'tor_relays',
        'relay ها (auto/off/تعداد)',
        'Tor relays',
        _AK.text,
        [],
        'auto',
      ),
      _AF('tor_relay_ports', 'پورت relay ها', 'Tor relay ports', _AK.choice, [
        '',
        'web',
        'any',
      ]),
      _AF('tor_dir', 'پوشهٔ Tor', 'Tor dir', _AK.text),
    ],
  ),
  _ASection('پیشرفته', 'Advanced', Icons.settings_suggest_outlined, const [
    _AF('perf', 'پروفایل منابع', 'Resource profile', _AK.choice, [
      '',
      'low',
      'medium',
      'high',
    ]),
    _AF('log_level', 'سطح لاگ', 'Log level', _AK.choice, [
      '',
      'error',
      'warn',
      'info',
      'debug',
      'trace',
    ]),
    _AF('api_address', 'آدرس API', 'API address', _AK.text),
    _AF('api_sni', 'API SNI', 'API SNI', _AK.text),
    _AF('api_host', 'API host', 'API host', _AK.text),
    _AF(
      'native_lib_dir',
      'پوشهٔ کتابخانه‌های نیتیو',
      'Native lib dir',
      _AK.text,
    ),
  ]),
];

const List<String> _aetherH2Ports = [
  '443',
  '4443',
  '8443',
  '8095',
  '2053',
  '2083',
  '2096',
];

const List<({String value, String label})> _aetherDialModePresets = [
  (value: '', label: 'خاموش'),
  (value: 'Decoy222.auto.chatgpt.com', label: 'Decoy222 · chatgpt.com'),
  (value: 'oob.0', label: 'oob.0'),
  (value: 'oob.0,0', label: 'oob.0,0'),
  (value: 'ttl.10', label: 'ttl.10'),
];

const List<({String value, String fa, String en, String hintFa, String hintEn})>
_aetherOpeners = [
  (
    value: 'auto',
    fa: 'خودکار',
    en: 'Auto',
    hintFa: 'خود هسته بهترین روش باز کردن هندشیک HTTP/3 را انتخاب می‌کند.',
    hintEn: 'Let Aether choose the best HTTP/3 handshake opener automatically.',
  ),
  (
    value: 'stun',
    fa: 'STUN',
    en: 'STUN',
    hintFa: 'قبل از QUIC یک بستهٔ STUN می‌فرستد (مناسب شبکه‌های دارای محدودیت UDP).',
    hintEn:
        'Sends a STUN packet before QUIC (helps on UDP-restricted networks).',
  ),
  (
    value: 'quic-v2',
    fa: 'QUIC v2',
    en: 'QUIC v2',
    hintFa: 'شروع هندشیک با بستهٔ QUIC نسخهٔ ۲ برای عبور از فیلترهای QUIC v1.',
    hintEn: 'Opens with a QUIC v2 packet to bypass basic QUIC v1 filters.',
  ),
  (
    value: 'off',
    fa: 'خاموش',
    en: 'Off',
    hintFa: 'بدون بستهٔ مقدماتی؛ مستقیم هندشیک HTTP/3 را آغاز می‌کند.',
    hintEn: 'No preamble packet; starts the HTTP/3 handshake directly.',
  ),
];

({String host, String port}) _splitHostPort(String raw) {
  final t = raw.trim();
  if (t.isEmpty) return (host: '', port: '');
  if (t.startsWith('[')) {
    final close = t.indexOf(']');
    if (close > 0) {
      final h = t.substring(1, close);
      final p = (close + 2 <= t.length && t[close + 1] == ':')
          ? t.substring(close + 2)
          : '';
      return (host: h, port: p);
    }
  }
  final colon = t.lastIndexOf(':');
  if (colon <= 0) return (host: t, port: '');
  return (host: t.substring(0, colon), port: t.substring(colon + 1));
}

String _joinHostPort(String host, String port) {
  final h = host.trim();
  final p = port.trim();
  if (h.isEmpty) return '';
  final formattedHost = (h.contains(':') && !h.startsWith('[')) ? '[$h]' : h;
  return p.isEmpty ? formattedHost : '$formattedHost:$p';
}

const Map<String, ({String fa, String en, String snis})> _aetherSniPacks = {
  'smart': (
    fa: 'لیست پیشنهادی چندتایی',
    en: 'Smart multi-SNI mix',
    snis: 'chatgpt.com,openai.com,canva.com,udemy.com,npmjs.com,www.speedtest.net,cdnjs.cloudflare.com,speed.cloudflare.com',
  ),
  'ai_work': (
    fa: 'هوش مصنوعی و کار',
    en: 'AI & Productivity',
    snis: 'chatgpt.com,openai.com,claude.ai,canva.com,notion.so,udemy.com,shopify.com',
  ),
  'dev_cdn': (
    fa: 'توسعه و CDN',
    en: 'Dev & CDN',
    snis: 'cdnjs.cloudflare.com,speed.cloudflare.com,npmjs.com,workers.dev,pages.dev,www.speedtest.net,one.one.one.one',
  ),
  'cf_infra': (
    fa: 'زیرساخت کلودفلر',
    en: 'Cloudflare Infra',
    snis: 'radar.cloudflare.com,cloudflare.tv,imagedelivery.net,developers.cloudflare.com,blog.cloudflare.com,dash.cloudflare.com,www.cloudflare.com',
  ),
};

/// Ready-made starting points shown in the editor header.
const Map<String, Map<String, dynamic>> _aetherPresets = {
  'Smart · هوشمند (Auto)': {
    'protocol': 'masque',
    'transport': 'h3',
    'scan': 'smart',
    'smart_fallback': true,
    'noize': 'firewall',
    'masque_sni': 'chatgpt.com,openai.com,canva.com,udemy.com,npmjs.com,www.speedtest.net,cdnjs.cloudflare.com,speed.cloudflare.com',
    'startup_secs': 20,
    'validate_secs': 8,
  },
  'MASQUE · HTTP/3': {
    'protocol': 'masque',
    'transport': 'h3',
    'scan': 'balanced',
    'smart_fallback': true,
    'noize': '',
  },
  'MASQUE · HTTP/2': {
    'protocol': 'masque',
    'transport': 'h2',
    'scan': 'balanced',
    'noize': '',
  },
  'MASQUE · HTTP/2 (peer)': {
    'protocol': 'masque',
    'transport': 'h2',
    'scan': 'balanced',
    'ip': 'both',
    'masque_sni': 'chatgpt.com',
    'peer': '162.159.198.54:443',
  },
  'MASQUE · fragment (Iran)': {
    'protocol': 'masque',
    'transport': 'h2',
    'scan': 'verified',
    'fragment': true,
    'fragment_size': '8-16',
    'masque_sni': 'www.cloudflare.com',
  },
  'WireGuard · gfw': {'protocol': 'wg', 'noize': 'gfw', 'scan': 'balanced'},
  'gool (WARP in WARP)': {
    'protocol': 'gool',
    'scan': 'verified',
    'nat64': 'auto',
  },
  'MASQUE in MASQUE': {'protocol': 'mim', 'scan': 'verified'},
  'Tor فقط': {'protocol': 'masque', 'tor': 'only'},
  'Psiphon فقط': {'protocol': 'masque', 'psiphon': 'only'},
};

class _AetherPage extends StatefulWidget {
  const _AetherPage({required this.core, this.onConnected});
  final VpnCoreService core;
  final VoidCallback? onConnected;

  @override
  State<_AetherPage> createState() => _AetherPageState();
}

class _AetherPageState extends State<_AetherPage> {
  List<AetherProfileInfo> _items = const [];
  bool _loading = true;
  bool _busy = false;
  int _seq = 0;
  String _query = '';
  String _filter = 'all'; // all | smart | h3 | h2 | wg | fragment
  int _aetherTab = 0; // 0 = profiles, 1 = scanner (compact layout)

  // Endpoint & SNI scanner state
  bool _scannerExpanded = false;
  int _scannerTab = 0; // 0 = Endpoint scanner, 1 = SNI tester
  String _epScanMode = 'all'; // all | h2 | h3 | wg
  bool _scanningEp = false;
  bool _scanningSni = false;
  bool _smartScanning = false;
  int _scanSeq = 0;
  String _smartScanStep = '';
  bool _onlyWorkingEp = false;
  AetherEndpointReport? _epReport;
  AetherSniReport? _sniReport;
  final _customIpsCtrl = TextEditingController();
  final _scanSniCtrl = TextEditingController();
  final _customSnisCtrl = TextEditingController();
  final _edgeCtrl = TextEditingController();

  @override
  void initState() {
    super.initState();
    _refresh();
  }

  @override
  void dispose() {
    _customIpsCtrl.dispose();
    _scanSniCtrl.dispose();
    _customSnisCtrl.dispose();
    _edgeCtrl.dispose();
    super.dispose();
  }

  Future<void> _refresh() async {
    final list = await widget.core.listAetherProfiles();
    if (!mounted) return;
    setState(() {
      _items = list;
      _loading = false;
    });
  }

  Future<void> _cancelConnect() async {
    _seq++;
    setState(() => _busy = false);
    try {
      await widget.core.disconnect();
    } catch (_) {}
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(tr('اتصال لغو شد', 'Connection cancelled')),
        backgroundColor: _panel2,
      ),
    );
    await _refresh();
  }

  Future<void> _connect(AetherProfileInfo p) async {
    final seq = ++_seq;
    setState(() => _busy = true);
    final res = await widget.core.connectAether(p.id);
    if (!mounted || seq != _seq) return;
    setState(() => _busy = false);
    if (res.ok) {
      widget.onConnected?.call();
      final strat = res.strategy != null ? ' · ${res.strategy}' : '';
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            tr(
              'اتصال به ${p.name} برقرار شد$strat',
              'Connected to ${p.name}$strat',
            ),
          ),
          backgroundColor: _panel2,
        ),
      );
    } else if ((res.error ?? '').contains('cancelled')) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(tr('اتصال لغو شد', 'Connection cancelled')),
          backgroundColor: _panel2,
        ),
      );
    } else {
      showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: _panel,
          title: Text(tr('اتصال ناموفق بود', 'Connection failed')),
          content: Text(res.error ?? 'unknown error'),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(ctx).pop(),
              child: Text(tr('باشه', 'OK')),
            ),
          ],
        ),
      );
    }
  }

  Future<void> _duplicate(AetherProfileInfo p) async {
    final copy = AetherProfileInfo(
      id: '',
      name: '${p.name} (${tr('کپی', 'Copy')})',
      data: Map<String, dynamic>.from(p.data),
    );
    final saved = await widget.core.saveAetherProfile(copy);
    if (!mounted) return;
    if (saved != null) {
      await _refresh();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            tr('پروفایل «${saved.name}» کپی شد', 'Duplicated "${saved.name}"'),
          ),
        ),
      );
    }
  }

  Future<void> _edit(AetherProfileInfo? existing) async {
    final saved = await showDialog<AetherProfileInfo>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _AetherFormDialog(core: widget.core, existing: existing),
    );
    if (saved != null) await _refresh();
  }

  Future<void> _delete(AetherProfileInfo p) async {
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
    if (ok != true) return;
    await widget.core.deleteAetherProfile(p.id);
    await _refresh();
  }

  void _cancelScanner() {
    _scanSeq++;
    setState(() {
      _scanningEp = false;
      _scanningSni = false;
      _smartScanning = false;
      _smartScanStep = '';
    });
  }

  String get _recommendedOpener {
    final rep = _epReport;
    if (rep == null) return 'auto';
    final h3Working = rep.results
        .where((r) => r.ok && r.transport == 'h3')
        .toList();
    if (h3Working.isEmpty) return 'auto';
    final hasQuic = h3Working.any((r) => r.detail.contains('quic'));
    final hasStun = h3Working.any((r) => r.detail.contains('stun'));
    if (hasStun && !hasQuic) return 'stun';
    return 'auto';
  }

  Future<void> _runSmartAutoScan() async {
    if (_smartScanning || _scanningEp || _scanningSni) return;
    final seq = ++_scanSeq;
    final mode = _epScanMode;
    final needsSni = mode != 'wg';
    String bestSni = _scanSniCtrl.text.trim();

    if (needsSni) {
      setState(() {
        _smartScanning = true;
        _scanningSni = true;
        _scanningEp = false;
        _smartScanStep = tr(
          '۱/۲ در حال تست SNI و تشخیص نیاز به Fragment…',
          '1/2 Probing SNIs & detecting Fragment need…',
        );
      });
      final sniReport = await widget.core.scanAetherSni(
        snis: _customSnisCtrl.text.trim(),
        edge: _edgeCtrl.text.trim().isEmpty ? null : _edgeCtrl.text.trim(),
      );
      if (!mounted || seq != _scanSeq) return;
      bestSni = sniReport.bestSni ?? bestSni;
      setState(() {
        _sniReport = sniReport;
        _scanningSni = false;
        _scanningEp = true;
        if (bestSni.isNotEmpty) _scanSniCtrl.text = bestSni;
        final label = switch (mode) {
          'h2' => 'MASQUE H2',
          'h3' => 'MASQUE H3',
          _ => 'H2 / H3 / WG',
        };
        _smartScanStep = tr(
          '۲/۲ در حال اسکن اندپوینت‌های $label با SNI منتخب…',
          '2/2 Scanning $label endpoints with best SNI…',
        );
      });
    } else {
      setState(() {
        _smartScanning = true;
        _scanningSni = false;
        _scanningEp = true;
        _smartScanStep = tr(
          'در حال اسکن اندپوینت‌های WireGuard (بدون نیاز به SNI)…',
          'Scanning WireGuard endpoints (no SNI needed)…',
        );
      });
    }
    final epReport = await widget.core.scanAetherEndpoints(
      mode: mode,
      customIps: _customIpsCtrl.text.trim(),
      sni: needsSni ? bestSni : '',
    );
    if (!mounted || seq != _scanSeq) return;
    setState(() {
      _epReport = epReport;
      _scanningEp = false;
      _smartScanning = false;
      _smartScanStep = '';
      if (epReport.workingCount > 0) _onlyWorkingEp = true;
    });
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          tr(
            'اسکن اولیه تمام شد · ${epReport.workingCount} پاسخ اولیه (تأیید تونل هنگام اتصال انجام می‌شود)',
            'Reachability scan done · ${epReport.workingCount} responded (tunnel verified on connect)',
          ),
        ),
        backgroundColor: _panel2,
      ),
    );
  }

  Future<void> _runSniScan() async {
    if (_scanningSni || _smartScanning) return;
    final seq = ++_scanSeq;
    setState(() => _scanningSni = true);
    final report = await widget.core.scanAetherSni(
      snis: _customSnisCtrl.text.trim(),
      edge: _edgeCtrl.text.trim().isEmpty ? null : _edgeCtrl.text.trim(),
    );
    if (!mounted || seq != _scanSeq) return;
    setState(() {
      _scanningSni = false;
      _sniReport = report;
      if (report.bestSni != null && _scanSniCtrl.text.trim().isEmpty) {
        _scanSniCtrl.text = report.bestSni!;
      }
    });
  }

  Future<void> _runEndpointScan() async {
    if (_scanningEp || _smartScanning) return;
    final seq = ++_scanSeq;
    setState(() => _scanningEp = true);
    final chosenSni = _scanSniCtrl.text.trim().isNotEmpty
        ? _scanSniCtrl.text.trim()
        : (_sniReport?.bestSni ?? '');
    final report = await widget.core.scanAetherEndpoints(
      mode: _epScanMode,
      customIps: _customIpsCtrl.text.trim(),
      sni: chosenSni,
    );
    if (!mounted || seq != _scanSeq) return;
    setState(() {
      _scanningEp = false;
      _epReport = report;
    });
  }

  Future<void> _applyToProfileDialog({
    String? protocol,
    String? transport,
    String? peer,
    String? h2Peer,
    String? sni,
    bool? fragment,
    String? opener,
  }) async {
    if (_items.isEmpty) {
      await _saveDiscoveredProfile(
        name: 'Smart · هوشمند (Auto)',
        protocol: protocol ?? 'masque',
        transport: transport ?? 'h3',
        peer: peer ?? h2Peer ?? '',
        h2Peer: h2Peer ?? '',
        sni: sni ?? 'chatgpt.com,cdnjs.cloudflare.com',
        fragment: fragment ?? false,
        opener: opener ?? 'auto',
      );
      return;
    }
    final picked = await showModalBottomSheet<AetherProfileInfo>(
      context: context,
      backgroundColor: _panel,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
      ),
      builder: (ctx) => SafeArea(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 16, 16, 20),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                tr(
                  'انتخاب پروفایل برای اعمال نتایج',
                  'Apply results to profile',
                ),
                style: const TextStyle(
                  fontFamily: 'Arad',
                  fontSize: 15.5,
                  fontWeight: FontWeight.w700,
                ),
              ),
              const SizedBox(height: 6),
              Text(
                tr(
                  'مقادیر کشف‌شده روی پروفایل انتخابی ذخیره می‌شوند.',
                  'Discovered settings will be saved to the selected profile.',
                ),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 11.5,
                  color: _textDim,
                ),
              ),
              const SizedBox(height: 12),
              Flexible(
                child: ListView(
                  shrinkWrap: true,
                  children: [
                    for (final item in _items)
                      ListTile(
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(14),
                        ),
                        leading: Icon(
                          Icons.swap_horiz_rounded,
                          color: _engineColor('aether'),
                        ),
                        title: Text(
                          item.name,
                          style: const TextStyle(
                            fontFamily: 'Peyda',
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        subtitle: Text(
                          '${item.str('protocol').isEmpty ? 'masque' : item.str('protocol').toUpperCase()} · '
                          '${item.str('transport') == 'h2' ? 'H2' : 'H3'}'
                          '${item.str('masque_sni').isNotEmpty ? ' · ${item.str('masque_sni').split(',').first}' : ''}',
                          style: const TextStyle(
                            fontFamily: 'Peyda',
                            fontSize: 11,
                            color: _textDim,
                          ),
                        ),
                        onTap: () => Navigator.of(ctx).pop(item),
                      ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
    if (picked == null || !mounted) return;
    final updatedData = Map<String, dynamic>.from(picked.data);
    if (protocol != null) updatedData['protocol'] = protocol;
    if (transport != null) updatedData['transport'] = transport;
    if (peer != null) updatedData['peer'] = peer;
    if (h2Peer != null) updatedData['h2_peer'] = h2Peer;
    if (sni != null && sni.isNotEmpty) updatedData['masque_sni'] = sni;
    if (fragment != null) updatedData['fragment'] = fragment;
    if (opener != null && opener.isNotEmpty) updatedData['opener'] = opener;
    final saved = await widget.core.saveAetherProfile(
      picked.copyWith(data: updatedData),
    );
    if (!mounted || saved == null) return;
    await _refresh();
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(
          tr('تنظیمات روی «${saved.name}» اعمال شد', 'Updated "${saved.name}"'),
        ),
        backgroundColor: _panel2,
      ),
    );
  }

  Future<void> _saveDiscoveredProfile({
    required String name,
    required String protocol,
    required String transport,
    required String peer,
    String h2Peer = '',
    required String sni,
    required bool fragment,
    String opener = 'auto',
    bool smartFallback = true,
  }) async {
    final data = Map<String, dynamic>.from(_aetherDefaults)
      ..addAll({
        'protocol': protocol,
        'transport': transport,
        'scan': 'verified',
        'smart_fallback': smartFallback,
        'noize': protocol == 'wg' ? 'gfw' : 'firewall',
        'peer': peer,
        if (h2Peer.isNotEmpty) 'h2_peer': h2Peer,
        'masque_sni': sni,
        'fragment': fragment,
        'opener': opener,
        'startup_secs': 20,
        'validate_secs': 8,
      });
    final saved = await widget.core.saveAetherProfile(
      AetherProfileInfo(name: name, data: data),
    );
    if (!mounted) return;
    if (saved != null) {
      await _refresh();
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            tr(
              'پروفایل «${saved.name}» ذخیره شد',
              'Saved profile "${saved.name}"',
            ),
          ),
          backgroundColor: _panel2,
        ),
      );
    }
  }

  Future<void> _createSmartProfile() async {
    // Do NOT force an unverified peer IP from raw TLS/QUIC probes into a
    // Smart profile: regular Cloudflare edges answer initial probes yet reject
    // MASQUE CONNECT-IP (HTTP 400 / H3 0x102). Leave peer empty so Aether's own
    // verified gateway scanner selects a real working MASQUE endpoint.
    final mode = _epScanMode;
    final isWg = mode == 'wg';
    final preferH2 =
        mode == 'h2' ||
        (mode == 'all' &&
            (_epReport?.recommendedH2 != null) &&
            (_sniReport?.bestSni != null));
    final proto = isWg ? 'wg' : 'masque';
    final transport = preferH2 ? 'h2' : 'h3';
    final label = switch (mode) {
      'h2' => 'Smart · MASQUE H2',
      'h3' => 'Smart · MASQUE H3',
      'wg' => 'Smart · WireGuard',
      _ => 'Smart · هوشمند (Auto)',
    };
    await _saveDiscoveredProfile(
      name: label,
      protocol: proto,
      transport: transport,
      peer: '',
      h2Peer: '',
      sni: isWg
          ? ''
          : (_sniReport?.recommendedSnis.isNotEmpty == true
                ? _sniReport!.recommendedSnis.join(',')
                : 'chatgpt.com,cdnjs.cloudflare.com,speed.cloudflare.com,www.cloudflare.com'),
      fragment: isWg ? false : (_sniReport?.needsFragment ?? false),
      opener: (!isWg && !preferH2) ? _recommendedOpener : 'auto',
      smartFallback: true,
    );
  }

  @override
  Widget build(BuildContext context) {
    final mine = _items.where((p) {
      final proto = p.str('protocol').isEmpty ? 'masque' : p.str('protocol');
      final transport = p.str('transport') == 'h2' ? 'h2' : 'h3';
      switch (_filter) {
        case 'smart':
          if (!p.flag('smart_fallback')) return false;
        case 'h3':
          if (proto == 'wg' || transport != 'h3') return false;
        case 'h2':
          if (proto == 'wg' || transport != 'h2') return false;
        case 'wg':
          if (proto != 'wg') return false;
        case 'fragment':
          if (!p.flag('fragment')) return false;
      }
      final q = _query.trim().toLowerCase();
      if (q.isEmpty) return true;
      return p.name.toLowerCase().contains(q) ||
          proto.toLowerCase().contains(q) ||
          transport.toLowerCase().contains(q) ||
          p.str('masque_sni').toLowerCase().contains(q) ||
          p.str('peer').toLowerCase().contains(q) ||
          p.str('h2_peer').toLowerCase().contains(q);
    }).toList();

    final compact = MediaQuery.sizeOf(context).width < 680;
    final color = _engineColor('aether');
    final profiles = _profilesPanel(mine);

    return ListView(
      padding: EdgeInsets.fromLTRB(compact ? 16 : 24, 8, compact ? 16 : 24, 32),
      children: [
        _EngineHeroBanner(
          kind: 'aether',
          title: 'Aether · Cloudflare WARP',
          subtitle: tr(
            'پروفایل‌های WARP هوشمند روی MASQUE (HTTP/3 و HTTP/2) و WireGuard.',
            'Smart WARP profiles over MASQUE (HTTP/3 & HTTP/2) and WireGuard.',
          ),
          statusState: _busy ? 'starting' : 'stopped',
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
            if (!_items.any((p) => p.flag('smart_fallback')))
              OutlinedButton.icon(
                onPressed: _createSmartProfile,
                style: _engineOutlineButtonStyle(color),
                icon: const Icon(Icons.auto_awesome_rounded, size: 16),
                label: Text(tr('پروفایل هوشمند', 'Smart profile')),
              ),
            FilledButton.icon(
              onPressed: () => _edit(null),
              style: _enginePrimaryButtonStyle(color),
              icon: const Icon(Icons.add_rounded, size: 17),
              label: Text(tr('پروفایل جدید', 'New profile')),
            ),
          ],
        ),
        const SizedBox(height: 14),
        if (compact) ...[
          _EngineTabs(
            tabs: [
              (
                label: tr('پروفایل‌ها', 'Profiles'),
                icon: Icons.vpn_key_outlined,
              ),
              (
                label: tr('اسکنر هوشمند', 'Smart scanner'),
                icon: Icons.radar_rounded,
              ),
            ],
            selected: _aetherTab,
            onChanged: (i) => setState(() => _aetherTab = i),
            color: color,
          ),
          const SizedBox(height: 12),
          if (_aetherTab == 0) profiles else _scannerCard(forceExpanded: true),
        ] else ...[
          profiles,
          const SizedBox(height: 14),
          _scannerCard(),
        ],
      ],
    );
  }

  Widget _profilesPanel(List<AetherProfileInfo> mine) {
    final color = _engineColor('aether');
    return _SectionCard(
      icon: Icons.vpn_key_outlined,
      accentColor: color,
      title: tr('پروفایل‌های Aether', 'Aether profiles'),
      subtitle: tr(
        'کانفیگ‌های WARP با تنظیمات کامل هسته',
        'Saved WARP profiles with full core options',
      ),
      trailing: _PillTag('${mine.length}/${_items.length}'),
      children: [
        TextField(
          decoration: _engineSearchDecoration(
            tr('جستجو در پروفایل یا SNI…', 'Search profile or SNI…'),
          ),
          onChanged: (v) => setState(() => _query = v),
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          children: [
            for (final f in [
              ('all', tr('همه', 'All')),
              ('smart', 'Smart'),
              ('h3', 'H3'),
              ('h2', 'H2'),
              ('wg', 'WG'),
              ('fragment', 'Fragment'),
            ])
              _EngineFilterPill(
                label: f.$2,
                color: color,
                selected: _filter == f.$1,
                onTap: () => setState(() => _filter = f.$1),
              ),
          ],
        ),
        const SizedBox(height: 10),
        if (_loading)
          const Padding(
            padding: EdgeInsets.all(20),
            child: Center(child: CircularProgressIndicator()),
          )
        else if (_items.isEmpty)
          _EmptyState(
            icon: Icons.cloud_off_outlined,
            color: color,
            title: tr('هنوز کانفیگی نساخته‌اید', 'No configuration yet'),
            subtitle: tr(
              'یک پروفایل بسازید یا از نتایج اسکنر با یک کلیک پروفایل بسازید.',
              'Create a profile or generate one directly from the scanner.',
            ),
          )
        else if (mine.isEmpty)
          _EmptyState(
            icon: Icons.search_off_rounded,
            color: color,
            title: tr('کانفیگی با این فیلتر پیدا نشد', 'No matching profiles'),
            subtitle: tr(
              'عبارت جستجو یا فیلتر را عوض کن.',
              'Try another search query or filter.',
            ),
          )
        else
          LayoutBuilder(
            builder: (context, c) {
              if (c.maxWidth < 820) {
                return Column(
                  children: [for (final p in mine) _profileTile(p)],
                );
              }
              const gap = 12.0;
              final w = (c.maxWidth - gap) / 2;
              return Wrap(
                spacing: gap,
                runSpacing: 0,
                children: [
                  for (final p in mine)
                    SizedBox(width: w, child: _profileTile(p)),
                ],
              );
            },
          ),
      ],
    );
  }

  Widget _profileTile(AetherProfileInfo p) {
    final proto = p.str('protocol').isEmpty ? 'masque' : p.str('protocol');
    final transport = p.str('transport') == 'h2' ? 'h2' : 'h3';
    final isSmart = p.flag('smart_fallback');
    final hasFrag = p.flag('fragment');
    final sni = p.str('masque_sni').trim();
    final h2Peer = p.str('h2_peer').trim();
    final peer = p.str('peer').trim();
    final activePeer = transport == 'h2' && h2Peer.isNotEmpty ? h2Peer : peer;
    final color = _engineColor('aether');
    final tight = MediaQuery.sizeOf(context).width < 600;
    final parts = <String>[];
    if (sni.isNotEmpty) {
      final firstSni = sni.split(',').first.trim();
      final extra = sni.split(',').where((e) => e.trim().isNotEmpty).length - 1;
      parts.add(extra > 0 ? 'SNI: $firstSni (+$extra)' : 'SNI: $firstSni');
    }
    if (activePeer.isNotEmpty) {
      parts.add(activePeer);
    }
    final subtitle = parts.isNotEmpty
        ? parts.join(' · ')
        : (p.str('bind').isEmpty ? '127.0.0.1:1819' : p.str('bind'));

    Widget connectButton(bool compact) {
      if (compact) {
        return IconButton(
          onPressed: _busy ? null : () => _connect(p),
          tooltip: tr('اتصال', 'Connect'),
          icon: const Icon(Icons.play_arrow_rounded, size: 19),
          style: IconButton.styleFrom(
            backgroundColor: color,
            foregroundColor: const Color(0xFF1A1305),
            disabledBackgroundColor: color.withValues(alpha: 0.3),
            minimumSize: const Size(36, 36),
            maximumSize: const Size(36, 36),
            padding: EdgeInsets.zero,
            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
          ),
        );
      }
      return FilledButton.icon(
        onPressed: _busy ? null : () => _connect(p),
        style: _enginePrimaryButtonStyle(color, height: 36),
        icon: const Icon(Icons.play_arrow_rounded, size: 17),
        label: Text(tr('اتصال', 'Connect')),
      );
    }

    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.fromLTRB(12, 10, 12, 8),
      decoration: BoxDecoration(
        color: isSmart
            ? Color.lerp(_panel2, color, 0.08)
            : _panel2.withValues(alpha: 0.38),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(
          color: isSmart ? color.withValues(alpha: 0.32) : _strokeSoft,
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
                  color: color.withValues(alpha: 0.13),
                  borderRadius: BorderRadius.circular(11),
                  border: Border.all(color: color.withValues(alpha: 0.25)),
                ),
                child: Icon(
                  isSmart
                      ? Icons.auto_awesome_rounded
                      : Icons.swap_horiz_rounded,
                  size: 18,
                  color: color,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      p.name,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 13.5,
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
          const SizedBox(height: 7),
          Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: 5,
                  runSpacing: 5,
                  children: [
                    _miniChip(proto.toUpperCase()),
                    if (proto == 'masque' || proto == 'mim' || proto == 'gool')
                      _miniChip(transport.toUpperCase()),
                    if (isSmart) _miniChip(tr('هوشمند', 'Smart'), color: color),
                    if (hasFrag) _miniChip('Fragment', color: _amber),
                  ],
                ),
              ),
              _CompactIconAction(
                icon: Icons.qr_code_2_rounded,
                tooltip: tr('اشتراک / QR', 'Share / QR'),
                onTap: () => _showGozarShareSheet(
                  context,
                  bundle: GozarShareBundle.fromAether(p),
                ),
              ),
              _CompactIconAction(
                icon: Icons.copy_all_rounded,
                tooltip: tr('کپی پروفایل', 'Duplicate'),
                onTap: () => _duplicate(p),
              ),
              _CompactIconAction(
                icon: Icons.edit_outlined,
                tooltip: tr('ویرایش', 'Edit'),
                onTap: () => _edit(p),
              ),
              _CompactIconAction(
                icon: Icons.delete_outline_rounded,
                tooltip: tr('حذف', 'Delete'),
                color: _red,
                onTap: () => _delete(p),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _miniChip(String text, {Color? color}) => _PillTag(text, color: color);

  Widget _scannerCard({bool forceExpanded = false}) {
    final color = _engineColor('aether');
    final expanded = forceExpanded || _scannerExpanded;
    final header = Padding(
      padding: const EdgeInsets.fromLTRB(14, 12, 14, 12),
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
                  color.withValues(alpha: 0.20),
                  color.withValues(alpha: 0.07),
                ],
              ),
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: color.withValues(alpha: 0.25)),
            ),
            child: Icon(Icons.radar_rounded, size: 18, color: color),
          ),
          const SizedBox(width: 11),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  tr('اسکنر هوشمند اندپوینت و SNI', 'Smart Endpoint & SNI Lab'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 14.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  tr(
                    'کشف اندپوینت سالم و تست واقعی SNI و Fragment',
                    'Live SNI / Fragment probing & Cloudflare endpoint discovery',
                  ),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10.5,
                    color: _textDim,
                    height: 1.4,
                  ),
                ),
              ],
            ),
          ),
          if (!forceExpanded) ...[
            const SizedBox(width: 8),
            Container(
              width: 28,
              height: 28,
              decoration: BoxDecoration(
                color: _panel2.withValues(alpha: 0.55),
                borderRadius: BorderRadius.circular(9),
              ),
              child: Icon(
                expanded
                    ? Icons.keyboard_arrow_up_rounded
                    : Icons.keyboard_arrow_down_rounded,
                size: 19,
                color: _textDim,
              ),
            ),
          ],
        ],
      ),
    );
    return Container(
      decoration: BoxDecoration(
        color: _panel.withValues(alpha: 0.82),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(
          color: expanded ? color.withValues(alpha: 0.26) : _strokeSoft,
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (forceExpanded)
            header
          else
            Material(
              color: Colors.transparent,
              borderRadius: BorderRadius.circular(20),
              clipBehavior: Clip.antiAlias,
              child: InkWell(
                onTap: () =>
                    setState(() => _scannerExpanded = !_scannerExpanded),
                child: header,
              ),
            ),
          if (expanded) ...[
            Container(height: 1, color: _strokeSoft),
            Padding(
              padding: const EdgeInsets.fromLTRB(14, 12, 14, 14),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  _smartScanHero(color),
                  const SizedBox(height: 12),
                  _EngineTabs(
                    tabs: [
                      (
                        label: tr('اسکن اندپوینت', 'Endpoints'),
                        icon: Icons.dns_outlined,
                      ),
                      (
                        label: tr('تست SNI و Fragment', 'SNI & Fragment'),
                        icon: Icons.verified_user_outlined,
                      ),
                    ],
                    selected: _scannerTab,
                    onChanged: (i) => setState(() => _scannerTab = i),
                    color: color,
                  ),
                  const SizedBox(height: 12),
                  if (_scannerTab == 0) _endpointTab() else _sniTab(),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _smartScanHero(Color color) {
    final busy = _smartScanning || _scanningEp || _scanningSni;
    final hasSummary = _sniReport != null || _epReport != null;
    final recOpener = _recommendedOpener;
    return Container(
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: Color.lerp(_panel2, color, 0.07),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: color.withValues(alpha: 0.24)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Icon(Icons.auto_awesome_rounded, color: color, size: 17),
              const SizedBox(width: 7),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      tr('تست و بهینه‌سازی یک‌کلیکی', 'One-tap Smart Scan'),
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 11.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      _smartScanStep.isNotEmpty
                          ? _smartScanStep
                          : tr(
                              'بهترین SNI، نیاز به Fragment و نوع اتصال را خودکار پیدا می‌کند.',
                              'Finds the best SNI, Fragment need and transport automatically.',
                            ),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontFamily: 'Peyda',
                        fontSize: 10,
                        color: _textDim,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              if (busy)
                OutlinedButton(
                  onPressed: _cancelScanner,
                  style: _engineOutlineButtonStyle(
                    _red,
                    foreground: _red,
                    height: 36,
                  ),
                  child: Text(tr('لغو', 'Cancel')),
                )
              else
                FilledButton.icon(
                  onPressed: _runSmartAutoScan,
                  style: _enginePrimaryButtonStyle(color, height: 36),
                  icon: const Icon(Icons.bolt_rounded, size: 16),
                  label: Text(tr('اسکن هوشمند', 'Auto scan')),
                ),
            ],
          ),
          const SizedBox(height: 9),
          Wrap(
            spacing: 5,
            runSpacing: 5,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              Text(
                tr('هدف اسکن:', 'Target:'),
                style: const TextStyle(
                  fontFamily: 'Peyda',
                  fontSize: 10,
                  color: _textDim,
                ),
              ),
              for (final m in [
                ('all', tr('همه', 'All')),
                ('h2', tr('فقط H2', 'H2 only')),
                ('h3', tr('فقط H3', 'H3 only')),
                ('wg', tr('فقط WG', 'WG only')),
              ])
                _EngineFilterPill(
                  label: m.$2,
                  color: color,
                  selected: _epScanMode == m.$1,
                  onTap: busy ? null : () => setState(() => _epScanMode = m.$1),
                ),
            ],
          ),
          if (hasSummary && !busy) ...[
            const SizedBox(height: 9),
            Container(height: 1, color: _strokeSoft),
            const SizedBox(height: 9),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                if (_sniReport?.bestSni != null)
                  _miniChip('SNI: ${_sniReport!.bestSni}', color: _green),
                if (_sniReport?.needsFragment == true ||
                    _epReport?.fragmentRecommended == true)
                  _miniChip(
                    tr('Fragment لازم', 'Fragment needed'),
                    color: _amber,
                  ),
                if (_epReport?.recommendedH2 != null)
                  _miniChip('H2: ${_epReport!.recommendedH2}'),
                if (_epReport?.recommendedUdp != null)
                  _miniChip('UDP: ${_epReport!.recommendedUdp}'),
                if (recOpener != 'auto')
                  _miniChip('opener: $recOpener', color: color),
              ],
            ),
            const SizedBox(height: 9),
            Wrap(
              spacing: 7,
              runSpacing: 7,
              children: [
                FilledButton.tonalIcon(
                  onPressed: () {
                    final mode = _epScanMode;
                    final isWg = mode == 'wg';
                    _applyToProfileDialog(
                      protocol: isWg ? 'wg' : (mode == 'all' ? null : 'masque'),
                      transport: (mode == 'h2' || mode == 'h3') ? mode : null,
                      // Apply verified SNI / Fragment / opener hints and clear
                      // forced peers so Aether picks a real CONNECT-IP gateway.
                      peer: '',
                      h2Peer: '',
                      sni: isWg
                          ? null
                          : (_sniReport?.recommendedSnis.isNotEmpty == true
                                ? _sniReport!.recommendedSnis.join(',')
                                : _sniReport?.bestSni),
                      fragment: isWg
                          ? null
                          : ((_sniReport?.needsFragment == true) ||
                                (_epReport?.fragmentRecommended == true)),
                      opener: isWg ? null : recOpener,
                    );
                  },
                  icon: const Icon(Icons.tune_rounded, size: 15),
                  label: Text(tr('اعمال روی پروفایل…', 'Apply to profile…')),
                  style: _engineTonalButtonStyle(color, height: 34),
                ),
                OutlinedButton.icon(
                  onPressed: _createSmartProfile,
                  icon: const Icon(Icons.add_circle_outline_rounded, size: 15),
                  label: Text(tr('ساخت پروفایل هوشمند', 'Save Smart profile')),
                  style: _engineOutlineButtonStyle(color, height: 34),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _endpointTab() {
    final report = _epReport;
    final color = _engineColor('aether');
    final shownResults = report == null
        ? const <AetherEndpointProbe>[]
        : (_onlyWorkingEp
              ? report.results.where((e) => e.ok).toList()
              : report.results);
    final ipField = TextField(
      controller: _customIpsCtrl,
      decoration: InputDecoration(
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 11,
        ),
        labelText: tr(
          'IP یا رنج دلخواه (اختیاری)',
          'Custom IP / CIDR (optional)',
        ),
        hintText: '162.159.198.54:443, 188.114.96.0/24',
      ),
    );
    final sniField = TextField(
      controller: _scanSniCtrl,
      decoration: InputDecoration(
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 11,
        ),
        labelText: tr('SNI تست (اختیاری)', 'Test SNI (optional)'),
        hintText: 'chatgpt.com',
      ),
    );
    final scanBtn = FilledButton.icon(
      onPressed: _scanningEp ? null : _runEndpointScan,
      icon: _scanningEp
          ? const SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.search_rounded, size: 17),
      label: Text(
        _scanningEp
            ? tr('در حال اسکن…', 'Scanning…')
            : tr('اسکن اندپوینت‌ها', 'Scan endpoints'),
      ),
      style: _enginePrimaryButtonStyle(color, height: 42),
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        LayoutBuilder(
          builder: (context, c) {
            if (c.maxWidth < 560) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  ipField,
                  const SizedBox(height: 10),
                  sniField,
                  const SizedBox(height: 10),
                  scanBtn,
                ],
              );
            }
            return Wrap(
              spacing: 10,
              runSpacing: 10,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                SizedBox(width: 280, child: ipField),
                SizedBox(width: 210, child: sniField),
                scanBtn,
              ],
            );
          },
        ),
        if (report != null) ...[
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              _miniChip(
                tr(
                  'تست‌شده: ${report.testedCount} · سالم: ${report.workingCount}',
                  'Tested: ${report.testedCount} · Working: ${report.workingCount}',
                ),
              ),
              if (report.recommendedH2 != null)
                _miniChip('H2: ${report.recommendedH2}'),
              if (report.recommendedUdp != null)
                _miniChip('UDP: ${report.recommendedUdp}'),
              if (report.fragmentRecommended)
                _miniChip(
                  tr('نیاز به Fragment', 'Fragment needed'),
                  color: _amber,
                ),
              _EngineFilterPill(
                label: tr('فقط سالم', 'Working only'),
                color: color,
                selected: _onlyWorkingEp,
                onTap: () => setState(() => _onlyWorkingEp = !_onlyWorkingEp),
              ),
            ],
          ),
          const SizedBox(height: 8),
          if (shownResults.isEmpty)
            Text(
              _onlyWorkingEp && report.results.isNotEmpty
                  ? tr('اندپوینت سالمی یافت نشد', 'No working endpoints found')
                  : tr('نتیجه‌ای یافت نشد', 'No endpoints responded'),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 11.5,
                color: _textDim,
              ),
            )
          else
            for (final ep in shownResults.take(12)) _endpointRow(ep),
        ],
      ],
    );
  }

  Widget _endpointRow(AetherEndpointProbe ep) {
    final color = _engineColor('aether');
    final metaParts = <String>[
      ep.transport.toUpperCase(),
      if (ep.ok) '${ep.latencyMs} ms' else ep.detail,
      if (ep.fragmentNeeded) 'Fragment',
      if (ep.ok && ep.transport == 'h3' && ep.detail.contains('stun')) 'STUN',
    ];
    final statusColor = ep.ok ? (ep.fragmentNeeded ? _amber : _green) : _red;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.fromLTRB(10, 8, 6, 8),
      decoration: BoxDecoration(
        color: ep.ok
            ? Color.lerp(_panel2, _green, 0.05)
            : _panel2.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: ep.ok ? _green.withValues(alpha: 0.24) : _strokeSoft,
        ),
      ),
      child: Row(
        children: [
          Icon(
            ep.ok ? Icons.check_circle_rounded : Icons.cancel_outlined,
            size: 16,
            color: statusColor,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  ep.endpoint,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  textDirection: TextDirection.ltr,
                  style: const TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                const SizedBox(height: 2),
                Text(
                  metaParts.join(' · '),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    color: statusColor,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ),
          if (ep.ok) ...[
            _CompactIconAction(
              icon: Icons.copy_rounded,
              tooltip: tr('کپی اندپوینت', 'Copy endpoint'),
              onTap: () {
                Clipboard.setData(ClipboardData(text: ep.endpoint));
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(
                    content: Text(
                      tr('کپی شد: ${ep.endpoint}', 'Copied: ${ep.endpoint}'),
                    ),
                    backgroundColor: _panel2,
                  ),
                );
              },
            ),
            _CompactIconAction(
              icon: Icons.tune_rounded,
              tooltip: tr('اعمال روی پروفایل', 'Apply to profile'),
              onTap: () {
                final sniVal = ep.transport == 'wg'
                    ? ''
                    : (ep.sniUsed.isNotEmpty
                          ? ep.sniUsed
                          : (_sniReport?.bestSni ??
                                'chatgpt.com,cdnjs.cloudflare.com'));
                final recOp =
                    (ep.transport == 'h3' && ep.detail.contains('stun'))
                    ? 'stun'
                    : 'auto';
                _applyToProfileDialog(
                  protocol: ep.transport == 'wg' ? 'wg' : 'masque',
                  transport: ep.transport == 'h2' ? 'h2' : 'h3',
                  peer: ep.transport == 'h2' ? null : ep.endpoint,
                  h2Peer: ep.transport == 'h2' ? ep.endpoint : null,
                  sni: sniVal,
                  fragment: ep.fragmentNeeded,
                  opener: recOp,
                );
              },
            ),
            _CompactIconAction(
              icon: Icons.add_circle_outline_rounded,
              tooltip: tr('ساخت پروفایل', 'Save profile'),
              color: color,
              onTap: () => _saveDiscoveredProfile(
                name:
                    'Aether ${ep.transport.toUpperCase()} (${ep.endpoint.split(':').first})',
                protocol: ep.transport == 'wg' ? 'wg' : 'masque',
                transport: ep.transport == 'h2' ? 'h2' : 'h3',
                peer: ep.endpoint,
                h2Peer: ep.transport == 'h2' ? ep.endpoint : '',
                sni: ep.transport == 'wg'
                    ? ''
                    : (ep.sniUsed.isNotEmpty
                          ? ep.sniUsed
                          : (_sniReport?.bestSni ??
                                'chatgpt.com,cdnjs.cloudflare.com')),
                fragment: ep.fragmentNeeded,
                opener: (ep.transport == 'h3' && ep.detail.contains('stun'))
                    ? 'stun'
                    : 'auto',
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _sniTab() {
    final report = _sniReport;
    final color = _engineColor('aether');
    final snisField = TextField(
      controller: _customSnisCtrl,
      decoration: InputDecoration(
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 11,
        ),
        labelText: tr(
          'SNI های دلخواه (با کاما جدا کنید)',
          'Custom SNIs (comma-separated)',
        ),
        hintText: 'chatgpt.com, cdnjs.cloudflare.com, discord.com',
      ),
    );
    final edgeField = TextField(
      controller: _edgeCtrl,
      decoration: InputDecoration(
        isDense: true,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 12,
          vertical: 11,
        ),
        labelText: tr('IP سرور تست (اختیاری)', 'Edge IP (auto if blank)'),
        hintText: '162.159.198.54:443',
      ),
    );
    final testBtn = FilledButton.icon(
      onPressed: _scanningSni ? null : _runSniScan,
      icon: _scanningSni
          ? const SizedBox(
              width: 14,
              height: 14,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.verified_user_outlined, size: 17),
      label: Text(
        _scanningSni
            ? tr('در حال بررسی…', 'Probing…')
            : tr('تست SNI ها', 'Test SNIs'),
      ),
      style: _enginePrimaryButtonStyle(color, height: 42),
    );

    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        LayoutBuilder(
          builder: (context, c) {
            if (c.maxWidth < 560) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  snisField,
                  const SizedBox(height: 10),
                  edgeField,
                  const SizedBox(height: 10),
                  testBtn,
                ],
              );
            }
            return Wrap(
              spacing: 10,
              runSpacing: 10,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                SizedBox(width: 320, child: snisField),
                SizedBox(width: 190, child: edgeField),
                testBtn,
              ],
            );
          },
        ),
        const SizedBox(height: 10),
        Wrap(
          spacing: 6,
          runSpacing: 6,
          crossAxisAlignment: WrapCrossAlignment.center,
          children: [
            Text(
              tr('بسته‌های آماده:', 'Quick packs:'),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                color: _textDim,
              ),
            ),
            for (final entry in _aetherSniPacks.entries)
              _EngineFilterPill(
                label: _uiFa ? entry.value.fa : entry.value.en,
                color: color,
                selected: _customSnisCtrl.text == entry.value.snis,
                onTap: _scanningSni
                    ? null
                    : () => setState(
                        () => _customSnisCtrl.text = entry.value.snis,
                      ),
              ),
          ],
        ),
        if (report != null) ...[
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              _miniChip('Edge: ${report.edge}'),
              if (report.bestSni != null)
                _miniChip(
                  tr(
                    'بهترین SNI: ${report.bestSni}',
                    'Best SNI: ${report.bestSni}',
                  ),
                  color: _green,
                ),
              if (report.needsFragment)
                _miniChip(
                  tr(
                    'Fragment برای عبور از DPI لازم است',
                    'TLS Fragment required',
                  ),
                  color: _amber,
                ),
              if (report.bestSni != null) ...[
                FilledButton.icon(
                  onPressed: () => _applyToProfileDialog(
                    sni: report.recommendedSnis.isNotEmpty
                        ? report.recommendedSnis.join(',')
                        : report.bestSni!,
                    fragment: report.needsFragment,
                  ),
                  icon: const Icon(Icons.tune_rounded, size: 15),
                  label: Text(tr('اعمال روی پروفایل…', 'Apply to profile…')),
                  style: _engineTonalButtonStyle(color, height: 34),
                ),
                OutlinedButton.icon(
                  onPressed: () => _saveDiscoveredProfile(
                    name: 'MASQUE H2 (${report.bestSni})',
                    protocol: 'masque',
                    transport: 'h2',
                    peer:
                        report.edge.startsWith('162.159.198.') ||
                            report.edge.startsWith('162.159.199.')
                        ? report.edge
                        : '',
                    h2Peer:
                        report.edge.startsWith('162.159.198.') ||
                            report.edge.startsWith('162.159.199.')
                        ? report.edge
                        : '',
                    sni: report.recommendedSnis.isNotEmpty
                        ? report.recommendedSnis.join(',')
                        : report.bestSni!,
                    fragment: report.needsFragment,
                  ),
                  style: _engineOutlineButtonStyle(color, height: 34),
                  icon: const Icon(Icons.add_circle_outline_rounded, size: 15),
                  label: Text(
                    tr('ساخت پروفایل با بهترین SNI', 'Save best SNI profile'),
                  ),
                ),
              ],
            ],
          ),
          const SizedBox(height: 10),
          for (final item in report.results) _sniResultRow(item),
        ],
      ],
    );
  }

  Widget _sniResultRow(AetherSniProbe item) {
    final okColor = item.directOk
        ? _green
        : item.fragmentOk
        ? _amber
        : _red;
    final statusText = item.directOk
        ? tr(
            'مستقیم · ${item.directMs ?? 0} ms',
            'Direct · ${item.directMs ?? 0} ms',
          )
        : item.fragmentOk
        ? tr(
            'با Fragment · ${item.fragmentMs ?? 0} ms (${item.directStatus})',
            'Via Fragment · ${item.fragmentMs ?? 0} ms (${item.directStatus})',
          )
        : item.directStatus;
    return Container(
      margin: const EdgeInsets.only(bottom: 6),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        color: _panel2.withValues(alpha: 0.42),
        borderRadius: BorderRadius.circular(13),
        border: Border.all(
          color: item.recommended
              ? _green.withValues(alpha: 0.30)
              : item.directOk || item.fragmentOk
              ? _strokeSoft
              : _red.withValues(alpha: 0.22),
        ),
      ),
      child: Row(
        children: [
          Icon(
            item.directOk
                ? Icons.check_circle_rounded
                : item.fragmentOk
                ? Icons.cut_rounded
                : Icons.block_rounded,
            size: 16,
            color: okColor,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  item.sni,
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
                  statusText,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10,
                    color: okColor,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ),
          if (item.directOk || item.fragmentOk) ...[
            _CompactIconAction(
              icon: Icons.radar_rounded,
              tooltip: tr('استفاده در اسکن اندپوینت', 'Use in endpoint scan'),
              onTap: () {
                setState(() {
                  _scanSniCtrl.text = item.sni;
                  _scannerTab = 0;
                });
              },
            ),
          ],
          if (item.recommended) ...[
            const SizedBox(width: 4),
            _miniChip(tr('پیشنهاد', 'Best'), color: _green),
          ],
        ],
      ),
    );
  }
}

class _AetherFormDialog extends StatefulWidget {
  const _AetherFormDialog({required this.core, this.existing});
  final VpnCoreService core;
  final AetherProfileInfo? existing;

  @override
  State<_AetherFormDialog> createState() => _AetherFormDialogState();
}

class _AetherFormDialogState extends State<_AetherFormDialog> {
  late final TextEditingController _name;
  late final TextEditingController _h2HostCtrl;
  late final TextEditingController _h2PortCtrl;
  final Map<String, TextEditingController> _ctrls = {};
  final Map<String, bool> _flags = {};
  final Map<String, String> _choices = {};
  bool _saving = false;
  String? _error;

  Map<String, dynamic> get _data => widget.existing?.data ?? const {};

  dynamic _value(String key) {
    final v = _data[key];
    if (v != null) return v;
    return _aetherDefaults[key];
  }

  void _syncH2FromPeerControllers() {
    final h2Raw = _ctrls['h2_peer']?.text.trim() ?? '';
    final peerRaw = _ctrls['peer']?.text.trim() ?? '';
    final source = h2Raw.isNotEmpty ? h2Raw : peerRaw;
    final parsed = _splitHostPort(source);
    if (_h2HostCtrl.text != parsed.host) _h2HostCtrl.text = parsed.host;
    if (_h2PortCtrl.text != parsed.port) _h2PortCtrl.text = parsed.port;
  }

  void _pushH2ToPeerControllers() {
    final joined = _joinHostPort(_h2HostCtrl.text, _h2PortCtrl.text);
    _ctrls['h2_peer']?.text = joined;
  }

  @override
  void initState() {
    super.initState();
    _name = TextEditingController(text: widget.existing?.name ?? '');
    for (final section in _aetherSections) {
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
    _h2HostCtrl = TextEditingController();
    _h2PortCtrl = TextEditingController();
    _syncH2FromPeerControllers();
  }

  @override
  void dispose() {
    _name.dispose();
    _h2HostCtrl.dispose();
    _h2PortCtrl.dispose();
    for (final c in _ctrls.values) {
      c.dispose();
    }
    super.dispose();
  }

  void _applyPreset(String name) {
    final preset = _aetherPresets[name];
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
      _syncH2FromPeerControllers();
      if (_name.text.trim().isEmpty) _name.text = name;
    });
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
    final data = Map<String, dynamic>.from(widget.existing?.data ?? const {});
    for (final section in _aetherSections) {
      for (final f in section.fields) {
        switch (f.kind) {
          case _AK.flag:
            data[f.key] = _flags[f.key] ?? false;
            break;
          case _AK.choice:
            data[f.key] = _choices[f.key] ?? '';
            break;
          case _AK.text:
            data[f.key] = _ctrls[f.key]?.text.trim() ?? '';
            break;
          case _AK.number:
            final raw = _ctrls[f.key]?.text.trim() ?? '';
            final parsed = int.tryParse(raw);
            data[f.key] = (parsed != null && parsed >= 0)
                ? parsed
                : (_aetherDefaults[f.key] as int? ?? 0);
            break;
        }
      }
    }
    final payload = AetherProfileInfo(
      id: widget.existing?.id ?? '',
      name: name,
      data: data,
    );
    final saved = await widget.core.saveAetherProfile(payload);
    if (!mounted) return;
    if (saved == null) {
      setState(() {
        _saving = false;
        _error = tr('ذخیره نشد', 'Could not save');
      });
      return;
    }
    Navigator.of(context).pop(saved);
  }

  @override
  Widget build(BuildContext context) {
    final size = MediaQuery.of(context).size;
    return Dialog(
      backgroundColor: _panel,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(28),
        side: const BorderSide(color: _stroke),
      ),
      insetPadding: const EdgeInsets.symmetric(horizontal: 20, vertical: 24),
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: 780,
          maxHeight: size.height * 0.88,
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 20, 16, 8),
              child: Row(
                children: [
                  Icon(Icons.swap_horiz, color: _accent, size: 20),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Text(
                      widget.existing == null
                          ? tr('کانفیگ جدید Aether', 'New Aether configuration')
                          : tr('ویرایش کانفیگ', 'Edit configuration'),
                      style: const TextStyle(
                        fontFamily: 'Arad',
                        fontSize: 17,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close, size: 20),
                    onPressed: () => Navigator.of(context).pop(),
                  ),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 24),
              child: Column(
                children: [
                  TextField(
                    controller: _name,
                    decoration: InputDecoration(
                      labelText: tr('نام پروفایل', 'Profile name'),
                      prefixIcon: const Icon(Icons.label_outline, size: 18),
                    ),
                  ),
                  const SizedBox(height: 10),
                  Row(
                    children: [
                      Icon(Icons.auto_awesome, size: 16, color: _accent),
                      const SizedBox(width: 8),
                      Text(
                        tr('قالب آماده:', 'Preset:'),
                        style: const TextStyle(fontSize: 11.5, color: _textDim),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: DropdownButtonHideUnderline(
                          child: DropdownButton<String>(
                            isExpanded: true,
                            hint: Text(
                              tr('انتخاب قالب', 'Choose a preset'),
                              style: const TextStyle(fontSize: 12),
                            ),
                            items: _aetherPresets.keys
                                .map(
                                  (k) => DropdownMenuItem(
                                    value: k,
                                    child: Text(
                                      k,
                                      style: const TextStyle(fontSize: 12),
                                    ),
                                  ),
                                )
                                .toList(),
                            onChanged: (v) {
                              if (v != null) _applyPreset(v);
                            },
                          ),
                        ),
                      ),
                    ],
                  ),
                ],
              ),
            ),
            const SizedBox(height: 6),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.symmetric(horizontal: 24),
                child: Align(
                  alignment: Alignment.centerRight,
                  child: Text(
                    _error!,
                    style: const TextStyle(color: _red, fontSize: 11.5),
                  ),
                ),
              ),
            Flexible(
              child: ListView(
                padding: const EdgeInsets.fromLTRB(20, 8, 20, 8),
                children: [
                  _quickSetupCard(),
                  for (var i = 0; i < _aetherSections.length; i++)
                    _sectionCard(_aetherSections[i], initiallyOpen: false),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 8, 24, 20),
              child: Row(
                children: [
                  TextButton(
                    onPressed: () => Navigator.of(context).pop(),
                    child: Text(tr('انصراف', 'Cancel')),
                  ),
                  const Spacer(),
                  FilledButton(
                    onPressed: _saving ? null : _save,
                    style: FilledButton.styleFrom(
                      backgroundColor: _accent,
                      foregroundColor: const Color(0xFF1A1025),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(999),
                      ),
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
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _quickSetupCard() {
    final proto = _choices['protocol'] ?? 'masque';
    final transport = _choices['transport'] ?? 'h3';
    final isWg = proto == 'wg';
    final isH2 = !isWg && transport == 'h2';
    final isH3 = !isWg && !isH2;
    final currentOpener = _choices['opener'] ?? 'auto';
    final openerInfo = _aetherOpeners.firstWhere(
      (e) => e.value == currentOpener,
      orElse: () => _aetherOpeners.first,
    );
    final sniCtrl = _ctrls['masque_sni'];
    final color = _engineColor('aether');

    return Container(
      margin: const EdgeInsets.only(bottom: 12),
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: Color.lerp(_panel2, color, 0.08),
        borderRadius: BorderRadius.circular(20),
        border: Border.all(color: color.withValues(alpha: 0.30)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Icon(Icons.bolt_rounded, size: 18, color: color),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  tr('تنظیمات سریع و پرکاربرد', 'Quick setup'),
                  style: const TextStyle(
                    fontFamily: 'Arad',
                    fontSize: 13.5,
                    fontWeight: FontWeight.w700,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 10),
          Wrap(
            spacing: 6,
            runSpacing: 6,
            children: [
              ChoiceChip(
                showCheckmark: false,
                visualDensity: VisualDensity.compact,
                label: const Text('MASQUE H3'),
                selected: isH3 && proto == 'masque',
                onSelected: (_) => setState(() {
                  _choices['protocol'] = 'masque';
                  _choices['transport'] = 'h3';
                }),
              ),
              ChoiceChip(
                showCheckmark: false,
                visualDensity: VisualDensity.compact,
                label: const Text('MASQUE H2'),
                selected: isH2 && proto == 'masque',
                onSelected: (_) => setState(() {
                  _choices['protocol'] = 'masque';
                  _choices['transport'] = 'h2';
                  _syncH2FromPeerControllers();
                }),
              ),
              ChoiceChip(
                showCheckmark: false,
                visualDensity: VisualDensity.compact,
                label: const Text('WireGuard'),
                selected: isWg,
                onSelected: (_) => setState(() {
                  _choices['protocol'] = 'wg';
                }),
              ),
            ],
          ),
          if (isH3) ...[
            const SizedBox(height: 12),
            Text(
              tr('بازکنندهٔ هندشیک (H3 Opener)', 'H3 Handshake Opener'),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 11.5,
                color: _textDim,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              children: [
                for (final op in _aetherOpeners)
                  ChoiceChip(
                    showCheckmark: false,
                    visualDensity: VisualDensity.compact,
                    label: Text(_uiFa ? op.fa : op.en),
                    selected: currentOpener == op.value,
                    selectedColor: color.withValues(alpha: 0.25),
                    onSelected: (_) => setState(() {
                      _choices['opener'] = op.value;
                    }),
                  ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              _uiFa ? openerInfo.hintFa : openerInfo.hintEn,
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10.5,
                color: _textDim,
                height: 1.35,
              ),
            ),
            const SizedBox(height: 6),
            Row(
              children: [
                Expanded(
                  child: Text(
                    tr('حذف بستهٔ QUIC v2', 'Disable QUIC v2'),
                    style: const TextStyle(
                      fontFamily: 'Peyda',
                      fontSize: 11.5,
                      color: _textDim,
                    ),
                  ),
                ),
                Switch(
                  value: _flags['no_quic_v2'] ?? false,
                  activeTrackColor: color.withValues(alpha: 0.5),
                  activeThumbColor: color,
                  onChanged: (v) => setState(() => _flags['no_quic_v2'] = v),
                ),
              ],
            ),
            if (sniCtrl != null) ...[
              const SizedBox(height: 4),
              TextField(
                controller: sniCtrl,
                style: const TextStyle(fontSize: 12),
                decoration: InputDecoration(
                  labelText: tr(
                    'دامنه / SNI (اختیاری)',
                    'Domain / SNI (optional)',
                  ),
                  hintText: 'chatgpt.com,cdnjs.cloudflare.com',
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                ),
              ),
            ],
          ] else if (isH2) ...[
            const SizedBox(height: 12),
            if (sniCtrl != null) ...[
              TextField(
                controller: sniCtrl,
                style: const TextStyle(fontSize: 12),
                decoration: InputDecoration(
                  labelText: tr(
                    'دامنه / SNI (MASQUE H2)',
                    'Domain / SNI (MASQUE H2)',
                  ),
                  hintText: 'chatgpt.com',
                  prefixIcon: const Icon(Icons.public_rounded, size: 18),
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                ),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final entry in _aetherSniPacks.entries)
                    ActionChip(
                      label: Text(
                        _uiFa ? entry.value.fa : entry.value.en,
                        style: const TextStyle(fontSize: 10),
                      ),
                      visualDensity: VisualDensity.compact,
                      onPressed: () => setState(() {
                        sniCtrl.text = entry.value.snis;
                      }),
                    ),
                ],
              ),
            ],
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  flex: 3,
                  child: TextField(
                    controller: _h2HostCtrl,
                    style: const TextStyle(fontSize: 12),
                    decoration: InputDecoration(
                      labelText: tr(
                        'IP / پیر H2 (اختیاری)',
                        'H2 Peer IP (optional)',
                      ),
                      hintText: '162.159.198.54',
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                    ),
                    onChanged: (_) => _pushH2ToPeerControllers(),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  flex: 2,
                  child: TextField(
                    controller: _h2PortCtrl,
                    keyboardType: TextInputType.number,
                    style: const TextStyle(fontSize: 12),
                    decoration: InputDecoration(
                      labelText: tr('پورت H2', 'H2 Port'),
                      hintText: '443',
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 14,
                        vertical: 10,
                      ),
                    ),
                    onChanged: (_) => _pushH2ToPeerControllers(),
                  ),
                ),
                if (_h2HostCtrl.text.isNotEmpty || _h2PortCtrl.text.isNotEmpty)
                  IconButton(
                    icon: const Icon(Icons.clear_rounded, size: 18),
                    tooltip: tr(
                      'پاک‌کردن پیر (اسکن خودکار)',
                      'Clear peer (auto scan)',
                    ),
                    onPressed: () => setState(() {
                      _h2HostCtrl.clear();
                      _h2PortCtrl.clear();
                      _ctrls['h2_peer']?.clear();
                    }),
                  ),
              ],
            ),
            const SizedBox(height: 6),
            Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Text(
                  tr('پورت سریع:', 'Port:'),
                  style: const TextStyle(
                    fontFamily: 'Peyda',
                    fontSize: 10.5,
                    color: _textDim,
                  ),
                ),
                for (final port in _aetherH2Ports)
                  ChoiceChip(
                    showCheckmark: false,
                    visualDensity: VisualDensity.compact,
                    label: Text(port, style: const TextStyle(fontSize: 10.5)),
                    selected: _h2PortCtrl.text.trim() == port,
                    onSelected: (_) => setState(() {
                      _h2PortCtrl.text = port;
                      if (_h2HostCtrl.text.trim().isEmpty) {
                        _h2HostCtrl.text = '162.159.198.54';
                      }
                      _pushH2ToPeerControllers();
                    }),
                  ),
              ],
            ),
          ] else ...[
            const SizedBox(height: 12),
            if (_ctrls['wg_peer'] != null)
              TextField(
                controller: _ctrls['wg_peer'],
                style: const TextStyle(fontSize: 12),
                decoration: InputDecoration(
                  labelText: tr(
                    'پیر WireGuard (اختیاری)',
                    'WireGuard peer (optional)',
                  ),
                  hintText: '162.159.192.1:2408',
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 14,
                    vertical: 10,
                  ),
                ),
              ),
          ],
          if (!isWg && _ctrls['dial_mode'] != null) ...[
            const SizedBox(height: 12),
            Container(height: 1, color: _strokeSoft),
            const SizedBox(height: 10),
            Text(
              tr(
                'SNI Spoof / Dial Mode (Xray · مثل PattNG)',
                'SNI Spoof / Dial Mode (Xray · PattNG)',
              ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 11.5,
                color: _textDim,
                fontWeight: FontWeight.w600,
              ),
            ),
            const SizedBox(height: 6),
            TextField(
              controller: _ctrls['dial_mode'],
              style: const TextStyle(fontSize: 12),
              decoration: InputDecoration(
                labelText: tr(
                  'مقدار dialMode (خالی = خاموش)',
                  'dialMode value (empty = off)',
                ),
                hintText: 'Decoy222.auto.chatgpt.com',
                contentPadding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 10,
                ),
                suffixIcon: (_ctrls['dial_mode']!.text.trim().isNotEmpty)
                    ? IconButton(
                        icon: const Icon(Icons.clear_rounded, size: 18),
                        onPressed: () => setState(() {
                          _ctrls['dial_mode']!.clear();
                        }),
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
                for (final preset in _aetherDialModePresets)
                  ChoiceChip(
                    showCheckmark: false,
                    visualDensity: VisualDensity.compact,
                    label: Text(
                      preset.value.isEmpty ? tr('خاموش', 'Off') : preset.label,
                      style: const TextStyle(fontSize: 10),
                    ),
                    selected: _ctrls['dial_mode']!.text.trim() == preset.value,
                    selectedColor: color.withValues(alpha: 0.25),
                    onSelected: (_) => setState(() {
                      _ctrls['dial_mode']!.text = preset.value;
                    }),
                  ),
              ],
            ),
            const SizedBox(height: 4),
            Text(
              tr(
                'با Xray داخلی (libxray.so · arm64-v8a) به‌عنوان upstream اجرا می‌شود؛ بیشترین اثر را روی MASQUE H2 (TCP) دارد. اگر خالی باشد، مقدار «SNI Spoof / Dial Mode» تنظیمات کلی اعمال می‌شود.',
                'Runs via bundled libxray.so (arm64-v8a) as upstream; most effective on MASQUE H2 (TCP). When empty, the global “SNI Spoof / Dial Mode” setting applies.',
              ),
              style: const TextStyle(
                fontFamily: 'Peyda',
                fontSize: 10,
                color: _textDim,
                height: 1.35,
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _sectionCard(_ASection section, {bool initiallyOpen = false}) {
    var activeCount = 0;
    for (final f in section.fields) {
      switch (f.kind) {
        case _AK.flag:
          if ((_flags[f.key] ?? false) != (_aetherDefaults[f.key] == true)) {
            activeCount++;
          }
          break;
        case _AK.choice:
          final def =
              '${_aetherDefaults[f.key] ?? (f.options.isEmpty ? '' : f.options.first)}';
          if ((_choices[f.key] ?? '') != def) activeCount++;
          break;
        case _AK.text:
          final cur = _ctrls[f.key]?.text.trim() ?? '';
          final def = '${_aetherDefaults[f.key] ?? ''}';
          if (cur != def) activeCount++;
          break;
        case _AK.number:
          final cur = _ctrls[f.key]?.text.trim() ?? '';
          final def = '${_aetherDefaults[f.key] ?? ''}';
          if (cur != def) activeCount++;
          break;
      }
    }
    return Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: Material(
        color: _panel2.withValues(alpha: 0.5),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: BorderSide(
            color: activeCount > 0 ? _accent.withValues(alpha: 0.30) : _stroke,
          ),
        ),
        clipBehavior: Clip.antiAlias,
        child: Theme(
          data: Theme.of(context).copyWith(dividerColor: Colors.transparent),
          child: ExpansionTile(
            initiallyExpanded: initiallyOpen,
            tilePadding: const EdgeInsets.symmetric(horizontal: 16),
            childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 14),
            iconColor: _accent,
            collapsedIconColor: _textDim,
            leading: Icon(section.icon, size: 18, color: _accent),
            title: Row(
              children: [
                Expanded(
                  child: Text(
                    _uiFa ? section.fa : section.en,
                    style: const TextStyle(
                      fontFamily: 'Arad',
                      fontSize: 14,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (activeCount > 0)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: _accent.withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(999),
                    ),
                    child: Text(
                      '$activeCount',
                      style: TextStyle(
                        color: _accent,
                        fontSize: 10.5,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                  ),
              ],
            ),
            children: [for (final f in section.fields) _fieldRow(f)],
          ),
        ),
      ),
    );
  }

  Widget _fieldRow(_AF f) {
    final label = _uiFa ? f.fa : f.en;
    switch (f.kind) {
      case _AK.flag:
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 2),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  label,
                  style: const TextStyle(fontSize: 12, color: _textDim),
                ),
              ),
              Switch(
                value: _flags[f.key] ?? false,
                activeTrackColor: _accent.withValues(alpha: 0.5),
                activeThumbColor: _accent,
                onChanged: (v) => setState(() => _flags[f.key] = v),
              ),
            ],
          ),
        );
      case _AK.choice:
        return Padding(
          padding: const EdgeInsets.symmetric(vertical: 6),
          child: Row(
            children: [
              SizedBox(
                width: 150,
                child: Text(
                  label,
                  style: const TextStyle(fontSize: 12, color: _textDim),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: DropdownButtonFormField<String>(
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
                            o.isEmpty
                                ? tr('پیش‌فرض', 'default')
                                : _aetherChoiceLabel(f.key, o),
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
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _ctrls[f.key],
                keyboardType: f.kind == _AK.number
                    ? TextInputType.number
                    : TextInputType.text,
                style: const TextStyle(fontSize: 12),
                decoration: InputDecoration(
                  labelText: label,
                  hintText: f.hint.isEmpty ? null : f.hint,
                  contentPadding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 12,
                  ),
                ),
              ),
              if (f.key == 'masque_sni') ...[
                const SizedBox(height: 6),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: [
                    for (final entry in _aetherSniPacks.entries)
                      ActionChip(
                        label: Text(
                          _uiFa ? entry.value.fa : entry.value.en,
                          style: const TextStyle(fontSize: 10.5),
                        ),
                        visualDensity: VisualDensity.compact,
                        onPressed: () => setState(() {
                          _ctrls[f.key]?.text = entry.value.snis;
                        }),
                      ),
                  ],
                ),
              ],
            ],
          ),
        );
    }
  }
}

String _aetherChoiceLabel(String key, String value) {
  switch (key) {
    case 'protocol':
      return switch (value) {
        'masque' => 'masque — MASQUE/QUIC',
        'wg' => 'wg — WireGuard',
        'gool' => 'gool — WARP in WARP',
        'gool-classic' => 'gool-classic',
        'mim' => 'mim — MASQUE in MASQUE',
        _ => value,
      };
    case 'transport':
      return value == 'h2' ? 'h2 — HTTP/2 (TCP)' : 'h3 — HTTP/3 (QUIC)';
    case 'scan':
      return switch (value) {
        'turbo' => 'turbo — سریع‌ترین',
        'balanced' => 'balanced — متعادل',
        'thorough' => 'thorough — کامل',
        'verified' => 'verified — فقط تأییدشده',
        'ironclad' => 'ironclad — تونل واقعی',
        _ => value,
      };
    case 'noize':
      return switch (value) {
        'off' => 'off',
        'light' => 'light',
        'firewall' => 'firewall',
        'balanced' => 'balanced',
        'gfw' => 'gfw',
        'aggressive' => 'aggressive',
        _ => value,
      };
    case 'ip':
      return switch (value) {
        'v4' => 'IPv4',
        'v6' => 'IPv6',
        'both' => 'IPv4 + IPv6',
        _ => value,
      };
    case 'psiphon':
    case 'tor':
      return switch (value) {
        'on' => 'داخل تونل (on)',
        'reverse' => 'از طریق (reverse)',
        'only' => 'فقط این (only)',
        _ => value,
      };
    default:
      return value;
  }
}

// The page navigates through the host state's router.
