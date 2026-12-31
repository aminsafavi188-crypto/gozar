// Real network speed test engine (ping / jitter / download / upload).
//
// Measures against Cloudflare's speed test endpoints:
//   GET  https://speed.cloudflare.com/meta
//   GET  https://speed.cloudflare.com/__down?bytes=N
//   POST https://speed.cloudflare.com/__up
//
// Can run directly or through the app's local mixed proxy
// (`PROXY 127.0.0.1:<mixedPort>`) so the test traffic travels through the
// active VPN tunnel / chain. Pure dart:io — no native dependencies — and
// exposes an injectable `baseUrl` + `HttpClient` factory for tests.

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

enum SpeedTestRoute { tunnel, direct }

enum SpeedTestPhase { idle, latency, download, upload, done, cancelled, failed }

class SpeedTestException implements Exception {
  SpeedTestException(this.message, {this.cause});

  final String message;
  final Object? cause;

  @override
  String toString() => message;
}

class SpeedTestCancelled implements Exception {
  const SpeedTestCancelled();

  @override
  String toString() => 'cancelled';
}

class SpeedTestOptions {
  const SpeedTestOptions({
    this.route = SpeedTestRoute.direct,
    this.proxyHost = '127.0.0.1',
    this.proxyPort,
    this.durationSeconds = 10,
    this.streams = 6,
    this.pingSamples = 8,
    this.connectionLabel = '',
  });

  final SpeedTestRoute route;
  final String proxyHost;
  final int? proxyPort;
  final int durationSeconds;
  final int streams;
  final int pingSamples;
  final String connectionLabel;

  int get clampedDuration => durationSeconds.clamp(1, 60);
  int get clampedStreams => streams.clamp(1, 16);
  int get clampedPingSamples => pingSamples.clamp(3, 20);
}

class SpeedTestServerInfo {
  const SpeedTestServerInfo({
    this.clientIp = '',
    this.asn = '',
    this.asOrganization = '',
    this.country = '',
    this.city = '',
    this.region = '',
    this.colo = '',
    this.coloCity = '',
    this.protocol = '',
  });

  final String clientIp;
  final String asn;
  final String asOrganization;
  final String country;
  final String city;
  final String region;
  final String colo;
  final String coloCity;
  final String protocol;

  bool get isEmpty =>
      clientIp.isEmpty &&
      asOrganization.isEmpty &&
      country.isEmpty &&
      city.isEmpty &&
      colo.isEmpty;

  String get locationLine {
    final parts = <String>[];
    if (colo.isNotEmpty) parts.add(colo);
    if (coloCity.isNotEmpty && coloCity != colo) parts.add(coloCity);
    if (city.isNotEmpty && city != coloCity) parts.add(city);
    if (country.isNotEmpty) parts.add(country);
    return parts.join(' · ');
  }

  String get providerLine {
    if (asOrganization.isEmpty && asn.isEmpty) return '';
    if (asn.isEmpty) return asOrganization;
    if (asOrganization.isEmpty) return 'AS$asn';
    return 'AS$asn · $asOrganization';
  }

  factory SpeedTestServerInfo.fromMetaJson(Map<String, dynamic> j) {
    String str(Object? v) => v == null ? '' : v.toString().trim();
    var colo = '';
    var coloCity = '';
    final rawColo = j['colo'];
    if (rawColo is Map) {
      colo = str(rawColo['iata']).toUpperCase();
      coloCity = str(rawColo['city']);
    } else if (rawColo != null) {
      colo = str(rawColo).toUpperCase();
    }
    return SpeedTestServerInfo(
      clientIp: str(j['clientIp'] ?? j['ip']),
      asn: str(j['asn']),
      asOrganization: str(j['asOrganization'] ?? j['org']),
      country: str(j['country']),
      city: str(j['city']),
      region: str(j['region']),
      colo: colo,
      coloCity: coloCity,
      protocol: str(j['httpProtocol']),
    );
  }

  SpeedTestServerInfo mergeFallback({
    String? clientIp,
    String? colo,
    String? protocol,
  }) {
    return SpeedTestServerInfo(
      clientIp: this.clientIp.isNotEmpty ? this.clientIp : (clientIp ?? ''),
      asn: asn,
      asOrganization: asOrganization,
      country: country,
      city: city,
      region: region,
      colo: this.colo.isNotEmpty ? this.colo : (colo ?? ''),
      coloCity: coloCity,
      protocol: this.protocol.isNotEmpty ? this.protocol : (protocol ?? ''),
    );
  }

  Map<String, dynamic> toJson() => {
    if (clientIp.isNotEmpty) 'clientIp': clientIp,
    if (asn.isNotEmpty) 'asn': asn,
    if (asOrganization.isNotEmpty) 'asOrganization': asOrganization,
    if (country.isNotEmpty) 'country': country,
    if (city.isNotEmpty) 'city': city,
    if (region.isNotEmpty) 'region': region,
    if (colo.isNotEmpty) 'colo': colo,
    if (coloCity.isNotEmpty) 'coloCity': coloCity,
    if (protocol.isNotEmpty) 'protocol': protocol,
  };

  factory SpeedTestServerInfo.fromJson(Map<String, dynamic> j) =>
      SpeedTestServerInfo(
        clientIp: (j['clientIp'] as String?) ?? '',
        asn: (j['asn'] as String?) ?? '',
        asOrganization: (j['asOrganization'] as String?) ?? '',
        country: (j['country'] as String?) ?? '',
        city: (j['city'] as String?) ?? '',
        region: (j['region'] as String?) ?? '',
        colo: (j['colo'] as String?) ?? '',
        coloCity: (j['coloCity'] as String?) ?? '',
        protocol: (j['protocol'] as String?) ?? '',
      );
}

class SpeedTestProgress {
  const SpeedTestProgress({
    required this.phase,
    required this.phaseFraction,
    this.currentMbps = 0,
    this.peakMbps = 0,
    this.pingMs,
    this.jitterMs,
    this.samples = const <double>[],
    this.elapsedMs = 0,
    this.status = '',
  });

  final SpeedTestPhase phase;
  final double phaseFraction;
  final double currentMbps;
  final double peakMbps;
  final double? pingMs;
  final double? jitterMs;
  final List<double> samples;
  final int elapsedMs;
  final String status;
}

class SpeedTestResult {
  const SpeedTestResult({
    required this.timestamp,
    required this.route,
    required this.connectionLabel,
    required this.pingMs,
    required this.jitterMs,
    required this.pingMinMs,
    required this.pingMaxMs,
    required this.downloadMbps,
    required this.downloadPeakMbps,
    required this.uploadMbps,
    required this.uploadPeakMbps,
    required this.downloadBytes,
    required this.uploadBytes,
    required this.durationSeconds,
    required this.streams,
    required this.server,
    this.downloadSamples = const <double>[],
    this.uploadSamples = const <double>[],
    this.uploadError,
  });

  final DateTime timestamp;
  final SpeedTestRoute route;
  final String connectionLabel;
  final double pingMs;
  final double jitterMs;
  final double pingMinMs;
  final double pingMaxMs;
  final double downloadMbps;
  final double downloadPeakMbps;
  final double uploadMbps;
  final double uploadPeakMbps;
  final int downloadBytes;
  final int uploadBytes;
  final int durationSeconds;
  final int streams;
  final SpeedTestServerInfo? server;
  final List<double> downloadSamples;
  final List<double> uploadSamples;
  final String? uploadError;

  bool get isTunnel => route == SpeedTestRoute.tunnel;

  double get downloadMBps => downloadMbps / 8;
  double get uploadMBps => uploadMbps / 8;

  String toSummaryText() {
    String mbps(double v) => v >= 100
        ? v.toStringAsFixed(0)
        : v >= 10
        ? v.toStringAsFixed(1)
        : v.toStringAsFixed(2);
    final routeLine = isTunnel
        ? 'تونل${connectionLabel.isEmpty ? '' : ' · $connectionLabel'}'
        : 'مستقیم (بدون تونل)';
    final buf = StringBuffer()
      ..writeln('Gozar — نتیجه تست سرعت')
      ..writeln('مسیر: $routeLine')
      ..writeln('پینگ: ${pingMs.toStringAsFixed(0)} ms'
          ' (جیتر ${jitterMs.toStringAsFixed(0)} ms)')
      ..writeln('دانلود: ${mbps(downloadMbps)} Mbps '
          '(${downloadMBps.toStringAsFixed(1)} MB/s)')
      ..writeln('آپلود: ${mbps(uploadMbps)} Mbps '
          '(${uploadMBps.toStringAsFixed(1)} MB/s)');
    final s = server;
    if (s != null && !s.isEmpty) {
      if (s.clientIp.isNotEmpty) buf.writeln('IP: ${s.clientIp}');
      if (s.locationLine.isNotEmpty) buf.writeln('سرور: ${s.locationLine}');
      if (s.providerLine.isNotEmpty) buf.writeln('ارائه‌دهنده: ${s.providerLine}');
    }
    buf.writeln('حجم دانلود: ${formatBytes(downloadBytes)}'
        ' · آپلود: ${formatBytes(uploadBytes)}');
    buf.write('زمان: ${formatTimestamp(timestamp)}');
    return buf.toString();
  }

  Map<String, dynamic> toJson() => {
    'timestamp': timestamp.toIso8601String(),
    'route': route.name,
    'connectionLabel': connectionLabel,
    'pingMs': pingMs,
    'jitterMs': jitterMs,
    'pingMinMs': pingMinMs,
    'pingMaxMs': pingMaxMs,
    'downloadMbps': downloadMbps,
    'downloadPeakMbps': downloadPeakMbps,
    'uploadMbps': uploadMbps,
    'uploadPeakMbps': uploadPeakMbps,
    'downloadBytes': downloadBytes,
    'uploadBytes': uploadBytes,
    'durationSeconds': durationSeconds,
    'streams': streams,
    'server': server?.toJson(),
    'downloadSamples': downloadSamples,
    'uploadSamples': uploadSamples,
    if (uploadError != null) 'uploadError': uploadError,
  };

  factory SpeedTestResult.fromJson(Map<String, dynamic> j) {
    double num_(Object? v) => v is num ? v.toDouble() : 0;
    int int_(Object? v) => v is num ? v.toInt() : 0;
    List<double> samples(Object? v) => v is List
        ? v.whereType<num>().map((e) => e.toDouble()).toList()
        : const <double>[];
    final routeStr = (j['route'] as String?) ?? 'direct';
    final rawServer = j['server'];
    return SpeedTestResult(
      timestamp:
          DateTime.tryParse((j['timestamp'] as String?) ?? '') ??
          DateTime.fromMillisecondsSinceEpoch(0),
      route: routeStr == 'tunnel'
          ? SpeedTestRoute.tunnel
          : SpeedTestRoute.direct,
      connectionLabel: (j['connectionLabel'] as String?) ?? '',
      pingMs: num_(j['pingMs']),
      jitterMs: num_(j['jitterMs']),
      pingMinMs: num_(j['pingMinMs']),
      pingMaxMs: num_(j['pingMaxMs']),
      downloadMbps: num_(j['downloadMbps']),
      downloadPeakMbps: num_(j['downloadPeakMbps']),
      uploadMbps: num_(j['uploadMbps']),
      uploadPeakMbps: num_(j['uploadPeakMbps']),
      downloadBytes: int_(j['downloadBytes']),
      uploadBytes: int_(j['uploadBytes']),
      durationSeconds: int_(j['durationSeconds']),
      streams: int_(j['streams']),
      server: rawServer is Map
          ? SpeedTestServerInfo.fromJson(
              Map<String, dynamic>.from(rawServer),
            )
          : null,
      downloadSamples: samples(j['downloadSamples']),
      uploadSamples: samples(j['uploadSamples']),
      uploadError: j['uploadError'] as String?,
    );
  }
}

String formatBytes(num bytes) {
  final b = bytes.toDouble();
  if (b < 1024) return '${b.round()} B';
  if (b < 1024 * 1024) return '${(b / 1024).toStringAsFixed(1)} KB';
  if (b < 1024 * 1024 * 1024) {
    return '${(b / (1024 * 1024)).toStringAsFixed(1)} MB';
  }
  return '${(b / (1024 * 1024 * 1024)).toStringAsFixed(2)} GB';
}

String formatTimestamp(DateTime dt) {
  String two(int n) => n.toString().padLeft(2, '0');
  return '${dt.year}/${two(dt.month)}/${two(dt.day)} '
      '${two(dt.hour)}:${two(dt.minute)}';
}

/// Persists the recent speed test results as JSON in the app's data folder.
class SpeedTestHistoryStore {
  SpeedTestHistoryStore({this.file, this.maxItems = 12});

  final File? file;
  final int maxItems;

  Future<List<SpeedTestResult>> load() async {
    final f = file;
    if (f == null || !f.existsSync()) return const <SpeedTestResult>[];
    try {
      final raw = await f.readAsString();
      final decoded = jsonDecode(raw);
      if (decoded is! List) return const <SpeedTestResult>[];
      final items = <SpeedTestResult>[];
      for (final entry in decoded) {
        if (entry is Map) {
          try {
            items.add(
              SpeedTestResult.fromJson(Map<String, dynamic>.from(entry)),
            );
          } catch (_) {}
        }
      }
      return items;
    } catch (_) {
      return const <SpeedTestResult>[];
    }
  }

  Future<void> save(List<SpeedTestResult> items) async {
    final f = file;
    if (f == null) return;
    try {
      await f.parent.create(recursive: true);
      final trimmed = items.take(maxItems).toList();
      final tmp = File('${f.path}.tmp');
      await tmp.writeAsString(
        jsonEncode(trimmed.map((e) => e.toJson()).toList()),
        flush: true,
      );
      await tmp.rename(f.path);
    } catch (_) {}
  }
}

/// Opens the history store inside the app's private data directory when
/// available (Android), otherwise returns an in-memory-only store.
Future<SpeedTestHistoryStore> openSpeedTestHistoryStore(
  Future<String?> Function() resolveDataDir, {
  int maxItems = 12,
}) async {
  try {
    final base = await resolveDataDir();
    if (base != null && base.isNotEmpty) {
      return SpeedTestHistoryStore(
        file: File('$base/speedtest/history.json'),
        maxItems: maxItems,
      );
    }
  } catch (_) {}
  return SpeedTestHistoryStore(maxItems: maxItems);
}

// ---------------------------------------------------------------------------
// Engine internals
// ---------------------------------------------------------------------------

class _ByteCounter {
  int bytes = 0;
  int errors = 0;
  Object? firstError;
}

class _StopSignal {
  bool value = false;
}

class _TimelineSample {
  const _TimelineSample(this.ms, this.bytes);
  final int ms;
  final int bytes;
}

class _Timeline {
  final List<_TimelineSample> samples = <_TimelineSample>[];
  final List<double> speeds = <double>[];
  int _bytes = 0;

  void reset(int startMs) {
    samples
      ..clear()
      ..add(_TimelineSample(startMs, _bytes));
    speeds.clear();
  }

  void record(int ms, int totalBytes) {
    if (totalBytes < _bytes) totalBytes = _bytes;
    _bytes = totalBytes;
    samples.add(_TimelineSample(ms, totalBytes));
  }

  int bytesAt(int ms) {
    if (samples.isEmpty) return 0;
    if (ms <= samples.first.ms) return samples.first.bytes;
    if (ms >= samples.last.ms) return samples.last.bytes;
    for (var i = 1; i < samples.length; i++) {
      final a = samples[i - 1];
      final b = samples[i];
      if (ms <= b.ms) {
        final span = b.ms - a.ms;
        if (span <= 0) return b.bytes;
        final f = (ms - a.ms) / span;
        return (a.bytes + (b.bytes - a.bytes) * f).round();
      }
    }
    return samples.last.bytes;
  }

  double rollingMbps({int windowMs = 700}) {
    if (samples.length < 2) return 0;
    final last = samples.last;
    final targetMs = last.ms - windowMs;
    final baseBytes = bytesAt(targetMs);
    final dtMs = last.ms - math.max(targetMs, samples.first.ms);
    if (dtMs <= 0) return 0;
    final delta = last.bytes - baseBytes;
    if (delta <= 0) return 0;
    return delta * 8 / (dtMs / 1000) / 1e6;
  }

  /// Average Mbps after skipping [warmupMs] of ramp-up, up to the last sample.
  double steadyMbps(int warmupMs) {
    if (samples.length < 2) return 0;
    final end = samples.last;
    final effectiveWarmup = math.min(warmupMs, (end.ms * 0.35).round());
    final startMs = effectiveWarmup;
    final startBytes = bytesAt(startMs);
    final dtMs = end.ms - startMs;
    if (dtMs <= 0) return 0;
    final delta = end.bytes - startBytes;
    if (delta <= 0) return 0;
    return delta * 8 / (dtMs / 1000) / 1e6;
  }

  double peakMbps({int windowMs = 500}) {
    if (samples.length < 2) return 0;
    var peak = 0.0;
    for (final s in samples) {
      if (s.ms < windowMs) continue;
      final base = bytesAt(s.ms - windowMs);
      final delta = s.bytes - base;
      if (delta <= 0) continue;
      final mbps = delta * 8 / (windowMs / 1000) / 1e6;
      if (mbps > peak) peak = mbps;
    }
    return peak;
  }
}

class _PhaseOutcome {
  const _PhaseOutcome({
    required this.mbps,
    required this.peakMbps,
    required this.bytes,
    required this.samples,
    this.error,
  });

  final double mbps;
  final double peakMbps;
  final int bytes;
  final List<double> samples;
  final String? error;
}

class SpeedTestEngine {
  SpeedTestEngine({
    String baseUrl = 'https://speed.cloudflare.com',
    this.clientFactory,
    this.tickInterval = const Duration(milliseconds: 200),
    this.warmupMs = 1000,
    this.requestTimeout = const Duration(seconds: 10),
    this.stallTimeout = const Duration(seconds: 18),
    String? userAgent,
  }) : baseUrl = baseUrl.replaceAll(RegExp(r'/+$'), ''),
       userAgent =
           userAgent ??
           'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 '
               '(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36';

  final String baseUrl;
  final HttpClient Function()? clientFactory;
  final Duration tickInterval;
  final int warmupMs;
  final Duration requestTimeout;
  final Duration stallTimeout;
  final String userAgent;

  bool _cancelled = false;
  HttpClient? _activeClient;

  bool get isCancelled => _cancelled;

  void cancel() {
    _cancelled = true;
    final c = _activeClient;
    _activeClient = null;
    try {
      c?.close(force: true);
    } catch (_) {}
  }

  HttpClient _newClient(SpeedTestOptions options, int streams) {
    final client = clientFactory != null ? clientFactory!() : HttpClient();
    client.connectionTimeout = requestTimeout;
    client.idleTimeout = const Duration(seconds: 20);
    client.maxConnectionsPerHost = streams + 4;
    // Download responses are raw random bytes; avoid content-decoding surprises.
    client.autoUncompress = true;
    if (options.route == SpeedTestRoute.tunnel) {
      final port = options.proxyPort;
      if (port == null || port <= 0) {
        throw SpeedTestException('پورت پراکسی محلی تونل مشخص نیست');
      }
      client.findProxy = (_) => 'PROXY ${options.proxyHost}:$port';
    } else {
      client.findProxy = (_) => 'DIRECT';
    }
    _activeClient = client;
    return client;
  }

  void _closeClient(HttpClient client) {
    if (identical(_activeClient, client)) _activeClient = null;
    try {
      client.close(force: true);
    } catch (_) {}
  }

  void _applyHeaders(HttpClientRequest req, {String accept = '*/*'}) {
    req.headers.set(HttpHeaders.userAgentHeader, userAgent);
    req.headers.set(HttpHeaders.acceptHeader, accept);
    req.headers.set('referer', 'https://speed.cloudflare.com/');
    req.headers.set('origin', 'https://speed.cloudflare.com');
    req.headers.set(HttpHeaders.cacheControlHeader, 'no-cache');
  }

  Future<SpeedTestResult?> run(
    SpeedTestOptions options, {
    void Function(SpeedTestProgress progress)? onProgress,
  }) async {
    _cancelled = false;
    final durationSecs = options.clampedDuration;
    final streams = options.clampedStreams;
    final pingSamples = options.clampedPingSamples;
    final durationMs = durationSecs * 1000;
    final connectionLabel = options.connectionLabel.trim();

    void emit(
      SpeedTestPhase phase,
      double fraction, {
      double currentMbps = 0,
      double peakMbps = 0,
      double? pingMs,
      double? jitterMs,
      List<double> samples = const <double>[],
      int elapsedMs = 0,
      String status = '',
    }) {
      onProgress?.call(
        SpeedTestProgress(
          phase: phase,
          phaseFraction: fraction.clamp(0.0, 1.0),
          currentMbps: currentMbps,
          peakMbps: peakMbps,
          pingMs: pingMs,
          jitterMs: jitterMs,
          samples: List<double>.unmodifiable(samples),
          elapsedMs: elapsedMs,
          status: status,
        ),
      );
    }

    emit(SpeedTestPhase.latency, 0.0, status: 'اتصال به سرور تست…');
    HttpClient? client;
    final overall = Stopwatch()..start();

    try {
      // ---- 1) Latency / jitter + server metadata -------------------------
      client = _newClient(options, math.max(2, pingSamples));
      SpeedTestServerInfo meta = const SpeedTestServerInfo();
      String? headerIp;
      String? headerColo;
      String? headerProtocol;

      final metaFuture = _fetchMeta(client);
      final pingFuture = _measurePing(
        client,
        pingSamples,
        onSample: (samples, ping, jitter) {
          if (_cancelled) return;
          emit(
            SpeedTestPhase.latency,
            samples.length / (pingSamples + 1),
            pingMs: ping,
            jitterMs: jitter,
            samples: samples,
            elapsedMs: overall.elapsedMilliseconds,
            status: 'سنجش پینگ (${samples.length}/$pingSamples)…',
          );
        },
        onHeaders: (ip, colo, proto) {
          headerIp ??= ip;
          headerColo ??= colo;
          headerProtocol ??= proto;
        },
      );

      try {
        meta = await metaFuture;
      } catch (_) {}
      final pingOutcome = await pingFuture;
      if (_cancelled) throw const SpeedTestCancelled();

      meta = meta.mergeFallback(
        clientIp: headerIp,
        colo: headerColo,
        protocol: headerProtocol,
      );
      _closeClient(client);
      client = null;

      emit(
        SpeedTestPhase.latency,
        1.0,
        pingMs: pingOutcome.avgMs,
        jitterMs: pingOutcome.jitterMs,
        elapsedMs: overall.elapsedMilliseconds,
        status: 'پینگ ${pingOutcome.avgMs.toStringAsFixed(0)} ms',
      );

      // ---- 2) Download ---------------------------------------------------
      client = _newClient(options, math.max(2, streams));
      final down = await _measureDownload(
        client: client,
        streams: streams,
        durationMs: durationMs,
        onTick: (mbps, peak, fraction, samples) {
          if (_cancelled) return;
          emit(
            SpeedTestPhase.download,
            fraction,
            currentMbps: mbps,
            peakMbps: peak,
            pingMs: pingOutcome.avgMs,
            jitterMs: pingOutcome.jitterMs,
            samples: samples,
            elapsedMs: overall.elapsedMilliseconds,
            status: 'تست دانلود با $streams اتصال…',
          );
        },
      );
      _closeClient(client);
      client = null;
      if (_cancelled) throw const SpeedTestCancelled();
      if (down.bytes <= 0) {
        throw SpeedTestException(
          options.route == SpeedTestRoute.tunnel
              ? 'دریافت داده از طریق تونل ناموفق بود؛ اتصال VPN و پراکسی محلی را بررسی کنید'
              : 'اتصال به سرور تست برقرار نشد؛ شبکه‌ی خود را بررسی کنید',
          cause: down.error,
        );
      }

      // ---- 3) Upload -----------------------------------------------------
      client = _newClient(options, math.max(2, streams));
      emit(
        SpeedTestPhase.upload,
        0.0,
        pingMs: pingOutcome.avgMs,
        jitterMs: pingOutcome.jitterMs,
        elapsedMs: overall.elapsedMilliseconds,
        status: 'آماده‌سازی اتصال آپلود…',
      );
      final up = await _measureUpload(
        client: client,
        streams: streams,
        durationMs: durationMs,
        downloadMbps: down.mbps,
        fallbackRttMs: pingOutcome.avgMs,
        onTick: (mbps, peak, fraction, samples) {
          if (_cancelled) return;
          emit(
            SpeedTestPhase.upload,
            fraction,
            currentMbps: mbps,
            peakMbps: peak,
            pingMs: pingOutcome.avgMs,
            jitterMs: pingOutcome.jitterMs,
            samples: samples,
            elapsedMs: overall.elapsedMilliseconds,
            status: 'تست آپلود با $streams اتصال…',
          );
        },
      );
      _closeClient(client);
      client = null;
      if (_cancelled) throw const SpeedTestCancelled();

      final result = SpeedTestResult(
        timestamp: DateTime.now(),
        route: options.route,
        connectionLabel: connectionLabel,
        pingMs: pingOutcome.avgMs,
        jitterMs: pingOutcome.jitterMs,
        pingMinMs: pingOutcome.minMs,
        pingMaxMs: pingOutcome.maxMs,
        downloadMbps: down.mbps,
        downloadPeakMbps: down.peakMbps,
        uploadMbps: up.bytes > 0 ? up.mbps : 0,
        uploadPeakMbps: up.bytes > 0 ? up.peakMbps : 0,
        downloadBytes: down.bytes,
        uploadBytes: up.bytes,
        durationSeconds: durationSecs,
        streams: streams,
        server: meta.isEmpty ? null : meta,
        downloadSamples: down.samples,
        uploadSamples: up.samples,
        uploadError: up.bytes > 0
            ? null
            : (up.error == null ? 'آپلود ناموفق بود' : 'آپلود ناموفق بود: ${up.error}'),
      );

      emit(
        SpeedTestPhase.done,
        1.0,
        currentMbps: result.downloadMbps,
        peakMbps: result.downloadPeakMbps,
        pingMs: result.pingMs,
        jitterMs: result.jitterMs,
        samples: result.downloadSamples,
        elapsedMs: overall.elapsedMilliseconds,
        status: 'تست کامل شد',
      );
      return result;
    } on SpeedTestCancelled {
      emit(SpeedTestPhase.cancelled, 0.0, status: 'تست لغو شد');
      return null;
    } on SpeedTestException {
      if (_cancelled) {
        emit(SpeedTestPhase.cancelled, 0.0, status: 'تست لغو شد');
        return null;
      }
      rethrow;
    } catch (e) {
      if (_cancelled) {
        emit(SpeedTestPhase.cancelled, 0.0, status: 'تست لغو شد');
        return null;
      }
      throw SpeedTestException(
        options.route == SpeedTestRoute.tunnel
            ? 'خطا در تست از طریق تونل: $e'
            : 'خطا در تست سرعت: $e',
        cause: e,
      );
    } finally {
      final c = client;
      if (c != null) _closeClient(c);
    }
  }

  Future<SpeedTestServerInfo> _fetchMeta(HttpClient client) async {
    try {
      final req = await client
          .getUrl(Uri.parse('$baseUrl/meta'))
          .timeout(const Duration(seconds: 5));
      _applyHeaders(req, accept: 'application/json');
      final resp = await req.close().timeout(const Duration(seconds: 5));
      final text = await utf8
          .decodeStream(resp)
          .timeout(const Duration(seconds: 5));
      if (resp.statusCode != 200) return const SpeedTestServerInfo();
      final decoded = jsonDecode(text);
      if (decoded is Map) {
        return SpeedTestServerInfo.fromMetaJson(
          Map<String, dynamic>.from(decoded),
        );
      }
    } catch (_) {}
    return const SpeedTestServerInfo();
  }

  Future<_PingOutcome> _measurePing(
    HttpClient client,
    int samples, {
    required void Function(List<double> samples, double ping, double jitter)
    onSample,
    required void Function(String? ip, String? colo, String? protocol)
    onHeaders,
  }) async {
    final times = <double>[];
    final uri = Uri.parse('$baseUrl/__down?bytes=0');

    Future<double> once({
      required bool captureHeaders,
      required bool record,
    }) async {
      final sw = Stopwatch()..start();
      final req = await client.getUrl(uri).timeout(requestTimeout);
      _applyHeaders(req);
      final resp = await req.close().timeout(requestTimeout);
      if (captureHeaders) {
        final ip = resp.headers.value('cf-meta-ip');
        final ray = resp.headers.value('cf-ray') ?? '';
        final dash = ray.lastIndexOf('-');
        final colo = dash >= 0 && dash + 1 < ray.length
            ? ray.substring(dash + 1).toUpperCase()
            : null;
        onHeaders(ip, colo, null);
      }
      await resp.drain<void>().timeout(requestTimeout);
      sw.stop();
      if (resp.statusCode != 200) {
        throw SpeedTestException('سرور تست پاسخ HTTP ${resp.statusCode} داد');
      }
      final ms = sw.elapsedMicroseconds / 1000.0;
      if (record) times.add(ms);
      return ms;
    }

    Object? firstError;
    var consecutiveFailures = 0;
    // Warm-up request (TLS/DNS/proxy setup) — not counted.
    try {
      await once(captureHeaders: true, record: false);
    } catch (e) {
      firstError = e;
      consecutiveFailures++;
    }
    if (_cancelled) throw const SpeedTestCancelled();

    var capturedWarmup = false;
    while (times.length < samples) {
      if (_cancelled) throw const SpeedTestCancelled();
      try {
        await once(
          captureHeaders: !capturedWarmup,
          record: true,
        );
        if (!capturedWarmup) capturedWarmup = true;
        consecutiveFailures = 0;
        final stats = _pingStats(times);
        onSample(List<double>.of(times), stats.$1, stats.$2);
      } catch (e) {
        firstError ??= e;
        consecutiveFailures++;
        if (consecutiveFailures >= 2 && times.isEmpty) {
          throw SpeedTestException(
            'اتصال به سرور تست برقرار نشد: ${_shortError(e)}',
            cause: e,
          );
        }
        if (consecutiveFailures >= 3) break;
      }
    }
    if (times.isEmpty) {
      throw SpeedTestException(
        'اتصال به سرور تست برقرار نشد: ${_shortError(firstError)}',
        cause: firstError,
      );
    }
    final stats = _pingStats(times);
    return _PingOutcome(
      avgMs: stats.$1,
      jitterMs: stats.$2,
      minMs: times.reduce(math.min),
      maxMs: times.reduce(math.max),
    );
  }

  (double avg, double jitter) _pingStats(List<double> times) {
    if (times.isEmpty) return (0, 0);
    final avg = times.reduce((a, b) => a + b) / times.length;
    var jitter = 0.0;
    if (times.length >= 2) {
      for (var i = 1; i < times.length; i++) {
        jitter += (times[i] - times[i - 1]).abs();
      }
      jitter /= (times.length - 1);
    }
    return (avg, jitter);
  }

  String _shortError(Object? error) {
    if (error == null) return 'خطای نامشخص';
    final s = error.toString();
    if (s.contains('Connection refused')) return 'اتصال رد شد';
    if (s.contains('Failed host lookup')) return 'نام سرور پیدا نشد';
    if (s.contains('timed out') || error is TimeoutException) return 'تایم‌اوت';
    return s.length > 80 ? '${s.substring(0, 80)}…' : s;
  }

  Future<_PhaseOutcome> _measureDownload({
    required HttpClient client,
    required int streams,
    required int durationMs,
    required void Function(
      double mbps,
      double peak,
      double fraction,
      List<double> samples,
    )
    onTick,
  }) async {
    final counter = _ByteCounter();
    final stop = _StopSignal();
    final sw = Stopwatch()..start();
    final timeline = _Timeline();
    final samples = <double>[];
    final tickerWindow = math.max(400, tickInterval.inMilliseconds * 3);
    final warmup = math.min(warmupMs, (durationMs * 0.3).round());

    void snapshot({required bool force}) {
      final elapsed = sw.elapsedMilliseconds;
      timeline.record(elapsed, counter.bytes);
      final mbps = timeline.rollingMbps(windowMs: tickerWindow);
      if (force || samples.isEmpty || (samples.last - mbps).abs() > 0.01) {
        samples.add(mbps);
      }
      onTick(
        mbps,
        timeline.peakMbps(windowMs: math.max(300, tickerWindow)),
        (elapsed / durationMs).clamp(0.0, 1.0),
        List<double>.of(samples),
      );
    }

    timeline.reset(0);
    final ticker = Timer.periodic(tickInterval, (_) {
      if (_cancelled) {
        stop.value = true;
        _closeClient(client);
        return;
      }
      final elapsed = sw.elapsedMilliseconds;
      if (elapsed >= durationMs) {
        stop.value = true;
        return;
      }
      // Fail fast if no byte has moved and every worker is erroring.
      if (counter.bytes == 0 &&
          elapsed >= 3500 &&
          counter.errors >= streams * 2) {
        stop.value = true;
        _closeClient(client);
        return;
      }
      snapshot(force: false);
    });

    final deadlineTimer = Timer(Duration(milliseconds: durationMs), () {
      stop.value = true;
      // Abort in-flight requests (blocked reads/uploads) right at the deadline.
      _closeClient(client);
    });

    final stallTimer = Timer(stallTimeout, () {
      if (counter.bytes == 0) {
        stop.value = true;
        _closeClient(client);
      }
    });

    try {
      final workers = List.generate(
        streams,
        (id) => _downloadWorker(
          client: client,
          counter: counter,
          stop: stop,
          sw: sw,
          deadlineMs: durationMs,
        ),
      );
      await Future.wait(workers);
    } finally {
      ticker.cancel();
      deadlineTimer.cancel();
      stallTimer.cancel();
      stop.value = true;
      sw.stop();
    }

    if (_cancelled) throw const SpeedTestCancelled();

    // Final snapshot with the complete byte total.
    final elapsed = math.min(sw.elapsedMilliseconds, durationMs + 200);
    timeline.record(elapsed, counter.bytes);
    final mbps = timeline.steadyMbps(warmup);
    final peak = math.max(
      timeline.peakMbps(windowMs: math.max(300, tickerWindow)),
      mbps,
    );
    final finalMbps = timeline.rollingMbps(windowMs: tickerWindow);
    if (samples.isEmpty || (samples.last - finalMbps).abs() > 0.01) {
      samples.add(finalMbps);
    }
    onTick(finalMbps, peak, 1.0, List<double>.of(samples));

    return _PhaseOutcome(
      mbps: mbps,
      peakMbps: peak,
      bytes: counter.bytes,
      samples: samples,
      error: counter.firstError == null ? null : _shortError(counter.firstError),
    );
  }

  Future<void> _downloadWorker({
    required HttpClient client,
    required _ByteCounter counter,
    required _StopSignal stop,
    required Stopwatch sw,
    required int deadlineMs,
  }) async {
    final uri = Uri.parse('$baseUrl/__down?bytes=25000000');
    var consecutiveErrors = 0;
    while (!stop.value && sw.elapsedMilliseconds < deadlineMs && !_cancelled) {
      try {
        final req = await client.getUrl(uri).timeout(requestTimeout);
        _applyHeaders(req);
        final resp = await req.close().timeout(requestTimeout);
        if (resp.statusCode != 200) {
          await resp.drain<void>().catchError((_) {});
          counter.errors++;
          if (++consecutiveErrors > 10) return;
          await Future<void>.delayed(const Duration(milliseconds: 120));
          continue;
        }
        consecutiveErrors = 0;
        await for (final chunk in resp) {
          if (stop.value || _cancelled) break;
          counter.bytes += chunk.length;
          if (sw.elapsedMilliseconds >= deadlineMs) {
            stop.value = true;
            break;
          }
        }
      } catch (e) {
        if (stop.value || _cancelled) return;
        counter.errors++;
        counter.firstError ??= e;
        if (++consecutiveErrors > 10) return;
        await Future<void>.delayed(const Duration(milliseconds: 120));
      }
    }
  }

  /// Upload measurement counts only bytes acknowledged by completed HTTP POSTs
  /// (never local socket-buffer writes, which are meaningless through a proxy
  /// chain). Each worker estimates its own wire time by subtracting the measured
  /// round-trip latency and adapts the POST payload to keep requests between
  /// ~0.35s and ~2.2s on the wire so even slow, high-latency chains produce
  /// several clean samples.
  Future<_PhaseOutcome> _measureUpload({
    required HttpClient client,
    required int streams,
    required int durationMs,
    required double downloadMbps,
    required double fallbackRttMs,
    required void Function(
      double mbps,
      double peak,
      double fraction,
      List<double> samples,
    )
    onTick,
  }) async {
    final uri = Uri.parse('$baseUrl/__up');
    final chunk = _randomBytes(64 * 1024);
    final fallbackRttSec = (fallbackRttMs / 1000.0).clamp(0.005, 3.0).toDouble();
    var ackedBytes = 0;
    Object? firstError;
    final workerRates = List<double?>.filled(streams, null);
    final workerRtt = List<double?>.filled(streams, null);

    // Warm up one keep-alive connection per stream with a tiny POST, then time
    // a second tiny POST on that same connection to get each stream's real
    // request/response round-trip (RTT varies noticeably across tunnels).
    final warmupStop = _StopSignal();
    final warmupTimer = Timer(const Duration(seconds: 18), () {
      warmupStop.value = true;
      _closeClient(client);
    });

    Future<double?> tinyPost() async {
      final sw = Stopwatch()..start();
      final req = await client.postUrl(uri).timeout(requestTimeout);
      _applyHeaders(req);
      req.headers.contentType = ContentType.binary;
      const bytes = 1024;
      req.contentLength = bytes;
      req.add(Uint8List.sublistView(chunk, 0, bytes));
      final resp = await req.close().timeout(requestTimeout);
      await resp.drain<void>().timeout(requestTimeout);
      sw.stop();
      return sw.elapsedMicroseconds / 1000000.0;
    }

    Future<void> warmWorker(int id) async {
      try {
        await tinyPost(); // connect / TLS / proxy tunnel
        final rtt = await tinyPost(); // pure round-trip on keep-alive
        if (rtt != null) {
          workerRtt[id] = rtt.clamp(0.005, 3.0).toDouble();
        }
      } catch (e) {
        if (!_cancelled) firstError ??= e;
      }
    }

    try {
      await Future.wait(
        List.generate(streams, warmWorker),
      ).timeout(
        const Duration(seconds: 19),
        onTimeout: () => const <void>[],
      );
    } finally {
      warmupTimer.cancel();
    }
    if (_cancelled) throw const SpeedTestCancelled();
    if (warmupStop.value) {
      return const _PhaseOutcome(
        mbps: 0,
        peakMbps: 0,
        bytes: 0,
        samples: <double>[],
        error: 'اتصال آپلود برقرار نشد',
      );
    }

    // Seed the request size from download bandwidth: target roughly 0.6s on
    // the wire assuming upload ≈ half of download throughput. It stays safely
    // completable inside short tests and adapts quickly if upload is faster.
    final initialPayload = ((downloadMbps * 0.4e6 * 0.5) / (8 * streams))
        .round()
        .clamp(4 * 1024, 1024 * 1024)
        .toInt();

    final stop = _StopSignal();
    final sw = Stopwatch()..start();
    final samples = <double>[];
    var peakMbps = 0.0;

    double aggregate() {
      var sum = 0.0;
      var count = 0;
      for (final r in workerRates) {
        if (r != null) {
          sum += r;
          count++;
        }
      }
      if (count == 0) return 0;
      // Workers are symmetric; scale by the configured stream count so a
      // slow-to-complete worker doesn't bias the estimate low.
      return (sum / count) * streams;
    }

    final ticker = Timer.periodic(tickInterval, (_) {
      if (_cancelled) {
        stop.value = true;
        _closeClient(client);
        return;
      }
      final elapsed = sw.elapsedMilliseconds;
      if (elapsed >= durationMs) {
        stop.value = true;
        return;
      }
      final agg = aggregate();
      if (agg > 0) {
        samples.add(agg);
        if (agg > peakMbps) peakMbps = agg;
      }
      onTick(
        agg,
        peakMbps,
        (elapsed / durationMs).clamp(0.0, 1.0),
        List<double>.of(samples),
      );
    });

    final deadlineTimer = Timer(Duration(milliseconds: durationMs), () {
      stop.value = true;
      // Abort the in-flight POSTs right at the deadline.
      _closeClient(client);
    });
    final stallTimer = Timer(stallTimeout, () {
      if (ackedBytes == 0 && aggregate() <= 0) {
        stop.value = true;
        _closeClient(client);
      }
    });

    Future<void> worker(int id) async {
      var payload = initialPayload;
      final workerRttSec = workerRtt[id] ?? fallbackRttSec;
      var prevEndMs = 0;
      var consecutiveErrors = 0;
      while (!stop.value && sw.elapsedMilliseconds < durationMs && !_cancelled) {
        final startMs = sw.elapsedMilliseconds;
        try {
          final req = await client.postUrl(uri).timeout(requestTimeout);
          _applyHeaders(req);
          req.headers.contentType = ContentType.binary;
          req.contentLength = payload;
          var sent = 0;
          while (sent < payload) {
            if (stop.value || _cancelled) return;
            final n = math.min(chunk.length, payload - sent);
            req.add(
              n == chunk.length
                  ? chunk
                  : Uint8List.sublistView(chunk, 0, n),
            );
            sent += n;
          }
          final resp = await req.close().timeout(requestTimeout);
          await resp.drain<void>().timeout(requestTimeout);
          if (resp.statusCode < 200 || resp.statusCode >= 300) {
            throw SpeedTestException(
              'سرور آپلود پاسخ HTTP ${resp.statusCode} داد',
            );
          }
          final endMs = sw.elapsedMilliseconds;
          if (stop.value || _cancelled) return;
          ackedBytes += payload;
          consecutiveErrors = 0;
          // Wire time of this request: total cycle minus the measured RTT on
          // this worker's own keep-alive connection. For the first request
          // after warmup, elapsed is start→response; afterwards the cycle
          // between completions already includes the turnaround.
          final baseSec = prevEndMs > 0
              ? (endMs - prevEndMs) / 1000.0
              : (endMs - startMs) / 1000.0;
          final transferSec = baseSec - workerRttSec;
          prevEndMs = endMs;
          if (transferSec < 0.02) {
            // RTT jitter dominates this small request — don't report a bogus
            // speed; grow the payload so the next request has real transfer time.
            payload = math.min((payload * 1.8).round(), 4 * 1024 * 1024);
          } else {
            final rate = payload * 8 / transferSec / 1e6;
            final prev = workerRates[id];
            workerRates[id] = prev == null ? rate : prev * 0.45 + rate * 0.55;
            // Keep each request roughly 0.35–2.2s on the wire.
            if (transferSec < 0.35) {
              payload = math.min((payload * 1.8).round(), 4 * 1024 * 1024);
            } else if (transferSec > 2.2) {
              payload = math.max((payload * 0.55).round(), 2 * 1024);
            }
          }
        } catch (e) {
          if (stop.value || _cancelled) return;
          firstError ??= e;
          if (++consecutiveErrors > 8) return;
          await Future<void>.delayed(const Duration(milliseconds: 150));
        }
      }
    }

    try {
      await Future.wait(List.generate(streams, worker));
    } finally {
      ticker.cancel();
      deadlineTimer.cancel();
      stallTimer.cancel();
      stop.value = true;
      sw.stop();
    }

    if (_cancelled) throw const SpeedTestCancelled();

    final finalMbps = aggregate();
    final peak = math.max(peakMbps, finalMbps);
    if (finalMbps > 0 &&
        (samples.isEmpty || (samples.last - finalMbps).abs() > 0.01)) {
      samples.add(finalMbps);
    }
    onTick(finalMbps, peak, 1.0, List<double>.of(samples));

    return _PhaseOutcome(
      mbps: finalMbps,
      peakMbps: peak,
      bytes: ackedBytes,
      samples: samples,
      error: ackedBytes == 0
          ? (firstError == null ? 'آپلود ناموفق بود' : _shortError(firstError))
          : null,
    );
  }
}

class _PingOutcome {
  const _PingOutcome({
    required this.avgMs,
    required this.jitterMs,
    required this.minMs,
    required this.maxMs,
  });

  final double avgMs;
  final double jitterMs;
  final double minMs;
  final double maxMs;
}

Uint8List _randomBytes(int length) {
  final rnd = math.Random(0x5eed1234);
  final data = Uint8List(length);
  for (var i = 0; i < length; i++) {
    data[i] = rnd.nextInt(256);
  }
  return data;
}
