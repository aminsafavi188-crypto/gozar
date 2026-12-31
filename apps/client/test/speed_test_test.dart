import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/speed_test.dart';

class _MockSpeedServer {
  late HttpServer _server;
  int upBytesReceived = 0;
  int downRequests = 0;
  int pingRequests = 0;

  int get port => _server.port;
  String get baseUrl => 'http://127.0.0.1:$port';

  Future<void> start() async {
    _server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    _server.listen(_handle);
  }

  Future<void> _handle(HttpRequest req) async {
    try {
      await _handleInner(req);
    } catch (_) {
      // Client aborted a streaming upload / download at the phase deadline.
      try {
        await req.response.close();
      } catch (_) {}
    }
  }

  Future<void> _handleInner(HttpRequest req) async {
    final path = req.uri.path;
    if (path == '/meta') {
      req.response.headers.contentType = ContentType.json;
      req.response.write(
        jsonEncode({
          'clientIp': '203.0.113.7',
          'asn': 13335,
          'asOrganization': 'Test Cloudflare',
          'country': 'DE',
          'city': 'Frankfurt',
          'httpProtocol': 'HTTP/2',
          'colo': {'iata': 'FRA', 'city': 'Frankfurt'},
        }),
      );
      await req.response.close();
      return;
    }
    if (path == '/__down') {
      final bytes = int.tryParse(req.uri.queryParameters['bytes'] ?? '0') ?? 0;
      if (bytes == 0) {
        pingRequests++;
        req.response.headers.set('cf-meta-ip', '203.0.113.7');
        req.response.headers.set('cf-ray', 'abcdef123456-FRA');
        req.response.headers.contentLength = 0;
        await req.response.close();
        return;
      }
      downRequests++;
      // Cap each response so the test server never allocates unbounded memory.
      final total = bytes > 4 * 1024 * 1024 ? 4 * 1024 * 1024 : bytes;
      req.response.headers.contentType = ContentType.binary;
      req.response.headers.contentLength = total;
      final chunk = Uint8List(32 * 1024);
      for (var i = 0; i < chunk.length; i++) {
        chunk[i] = i & 0xff;
      }
      var sent = 0;
      try {
        while (sent < total) {
          final n = (total - sent) < chunk.length ? total - sent : chunk.length;
          req.response.add(Uint8List.sublistView(chunk, 0, n));
          sent += n;
          // Yield occasionally so timers can tick and deadlines can fire.
          if ((sent ~/ (32 * 1024)) % 8 == 0) {
            await req.response.flush();
          }
        }
        await req.response.close();
      } catch (_) {
        // Client aborted at the phase deadline.
      }
      return;
    }
    if (path == '/__up' && req.method == 'POST') {
      await for (final chunk in req) {
        upBytesReceived += chunk.length;
      }
      req.response.statusCode = 200;
      await req.response.close();
      return;
    }
    req.response.statusCode = 404;
    await req.response.close();
  }

  Future<void> stop() async {
    await _server.close(force: true);
  }
}

/// Minimal HTTP proxy supporting both CONNECT (HTTPS) and absolute-form GET/POST
/// (plain HTTP) so the engine's tunnel route can be exercised in tests.
class _MiniHttpProxy {
  late ServerSocket _server;
  int accepted = 0;

  int get port => _server.port;

  Future<void> start() async {
    _server = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    _server.listen(_handle);
  }

  Future<void> _handle(Socket client) async {
    accepted++;
    final it = StreamIterator<Uint8List>(client);
    final buf = BytesBuilder(copy: false);
    try {
      while (!_hasHeaderEnd(buf.toBytes())) {
        if (!await it.moveNext()) {
          await client.close();
          return;
        }
        buf.add(it.current);
      }
      final data = buf.takeBytes();
      final headEnd = _headerEndIndex(data);
      final headerText = utf8.decode(data.sublist(0, headEnd));
      final leftover = data.sublist(headEnd + 4);
      final firstLine = headerText.split('\r\n').first;
      final parts = firstLine.split(' ');
      final method = parts[0];
      final target = parts[1];
      final headerLines = headerText.split('\r\n').skip(1).toList();

      if (method == 'CONNECT') {
        final idx = target.lastIndexOf(':');
        final host = target.substring(0, idx);
        final port = int.parse(target.substring(idx + 1));
        final upstream = await Socket.connect(host, port);
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        _pipe(it, leftover, client, upstream);
      } else {
        final uri = Uri.parse(target);
        final upstream = await Socket.connect(uri.host, uri.port);
        final originTarget = uri.hasQuery
            ? '${uri.path}?${uri.query}'
            : uri.path;
        final rewritten = StringBuffer('$method $originTarget HTTP/1.1\r\n');
        for (final line in headerLines) {
          final lower = line.toLowerCase();
          if (lower.startsWith('proxy-connection:') ||
              lower.startsWith('proxy-authorization:') ||
              lower.startsWith('connection:')) {
            continue;
          }
          rewritten.write('$line\r\n');
        }
        rewritten.write('Connection: close\r\n\r\n');
        upstream.add(utf8.encode(rewritten.toString()));
        if (leftover.isNotEmpty) upstream.add(leftover);
        _pipe(it, Uint8List(0), client, upstream);
      }
    } catch (_) {
      try {
        await client.close();
      } catch (_) {}
    }
  }

  void _pipe(
    StreamIterator<Uint8List> clientIt,
    Uint8List leftover,
    Socket client,
    Socket upstream,
  ) {
    // IOSink errors are delivered on `done`; keep them from surfacing as
    // unhandled async errors when one side aborts.
    unawaited(client.done.catchError((_) {}));
    unawaited(upstream.done.catchError((_) {}));
    unawaited(() async {
      try {
        if (leftover.isNotEmpty) upstream.add(leftover);
        while (await clientIt.moveNext()) {
          upstream.add(clientIt.current);
        }
        await upstream.flush();
      } catch (_) {
      } finally {
        try {
          await upstream.close();
        } catch (_) {}
      }
    }());

    unawaited(() async {
      try {
        await for (final chunk in upstream) {
          client.add(chunk);
        }
        await client.flush();
      } catch (_) {
      } finally {
        try {
          await client.close();
        } catch (_) {}
      }
    }());
  }

  bool _hasHeaderEnd(Uint8List bytes) => _headerEndIndex(bytes) >= 0;

  int _headerEndIndex(Uint8List bytes) {
    for (var i = 0; i + 3 < bytes.length; i++) {
      if (bytes[i] == 13 &&
          bytes[i + 1] == 10 &&
          bytes[i + 2] == 13 &&
          bytes[i + 3] == 10) {
        return i;
      }
    }
    return -1;
  }

  Future<void> stop() async {
    await _server.close();
  }
}

void main() {
  group('Speed test models', () {
    test('meta parsing handles object and string colo', () {
      final info = SpeedTestServerInfo.fromMetaJson({
        'clientIp': '198.51.100.5',
        'asn': 13335,
        'asOrganization': 'Cloudflare',
        'country': 'US',
        'city': 'San Jose',
        'httpProtocol': 'HTTP/2',
        'colo': {'iata': 'sjc', 'city': 'San Jose'},
      });
      expect(info.clientIp, '198.51.100.5');
      expect(info.colo, 'SJC');
      expect(info.coloCity, 'San Jose');
      expect(info.providerLine, 'AS13335 · Cloudflare');
      expect(info.locationLine, contains('SJC'));

      final fallback = info.mergeFallback(clientIp: 'other', colo: 'FRA');
      expect(fallback.clientIp, '198.51.100.5');
      expect(fallback.colo, 'SJC');

      final empty = const SpeedTestServerInfo().mergeFallback(
        clientIp: '192.0.2.1',
        colo: 'fra',
      );
      expect(empty.clientIp, '192.0.2.1');
      expect(empty.colo, 'fra');
    });

    test('result JSON roundtrip and summary text', () {
      final r = SpeedTestResult(
        timestamp: DateTime(2026, 12, 27, 22, 15),
        route: SpeedTestRoute.tunnel,
        connectionLabel: 'Dev.Cop → Proton',
        pingMs: 42.4,
        jitterMs: 3.1,
        pingMinMs: 39,
        pingMaxMs: 48,
        downloadMbps: 64.25,
        downloadPeakMbps: 71.5,
        uploadMbps: 12.5,
        uploadPeakMbps: 14.1,
        downloadBytes: 123456789,
        uploadBytes: 2345678,
        durationSeconds: 10,
        streams: 6,
        server: const SpeedTestServerInfo(
          clientIp: '198.51.100.5',
          asn: '13335',
          asOrganization: 'Cloudflare',
          country: 'DE',
          city: 'Frankfurt',
          colo: 'FRA',
          protocol: 'HTTP/2',
        ),
        downloadSamples: const [10, 42.5, 64.25],
        uploadSamples: const [5, 12.5],
      );
      final json = r.toJson();
      final back = SpeedTestResult.fromJson(json);
      expect(back.route, SpeedTestRoute.tunnel);
      expect(back.connectionLabel, r.connectionLabel);
      expect(back.pingMs, closeTo(42.4, 0.001));
      expect(back.downloadMbps, closeTo(64.25, 0.001));
      expect(back.uploadMbps, closeTo(12.5, 0.001));
      expect(back.server?.colo, 'FRA');
      expect(back.downloadSamples.length, 3);
      final summary = back.toSummaryText();
      expect(summary, contains('تونل'));
      expect(summary, contains('64.3'));
      expect(summary, contains('198.51.100.5'));
    });
  });

  group('SpeedTestEngine', () {
    late _MockSpeedServer server;

    setUp(() async {
      server = _MockSpeedServer();
      await server.start();
    });

    tearDown(() async {
      await server.stop();
    });

    test('measures ping, download and upload directly', () async {
      final engine = SpeedTestEngine(
        baseUrl: server.baseUrl,
        tickInterval: const Duration(milliseconds: 40),
        warmupMs: 200,
        requestTimeout: const Duration(seconds: 5),
        stallTimeout: const Duration(seconds: 5),
      );
      final phases = <SpeedTestPhase>[];
      final progress = <SpeedTestProgress>[];
      final result = await engine.run(
        const SpeedTestOptions(
          route: SpeedTestRoute.direct,
          durationSeconds: 1,
          streams: 3,
          pingSamples: 4,
        ),
        onProgress: (p) {
          progress.add(p);
          if (phases.isEmpty || phases.last != p.phase) phases.add(p.phase);
        },
      );
      expect(result, isNotNull);
      final r = result!;
      expect(r.route, SpeedTestRoute.direct);
      expect(r.pingMs, greaterThan(0));
      expect(r.jitterMs, greaterThanOrEqualTo(0));
      expect(r.downloadMbps, greaterThan(0));
      expect(r.downloadBytes, greaterThan(0));
      expect(r.downloadSamples, isNotEmpty);
      expect(r.uploadMbps, greaterThan(0));
      expect(r.uploadBytes, greaterThan(0));
      expect(r.uploadError, isNull);
      expect(r.server?.clientIp, '203.0.113.7');
      expect(r.server?.colo, 'FRA');
      expect(r.server?.asOrganization, 'Test Cloudflare');
      expect(phases, contains(SpeedTestPhase.latency));
      expect(phases, contains(SpeedTestPhase.download));
      expect(phases, contains(SpeedTestPhase.upload));
      expect(phases.last, SpeedTestPhase.done);
      expect(server.pingRequests, greaterThan(0));
      expect(server.downRequests, greaterThan(0));
      expect(server.upBytesReceived, greaterThan(0));
      // Live progress carries ping samples and download/upload samples.
      expect(progress.any((p) => p.pingMs != null), isTrue);
      expect(
        progress.any(
          (p) => p.phase == SpeedTestPhase.download && p.samples.isNotEmpty,
        ),
        isTrue,
      );
    });

    test('tunnel route uses the configured proxy port', () async {
      final proxy = _MiniHttpProxy();
      await proxy.start();
      addTearDown(proxy.stop);
      final engine = SpeedTestEngine(
        baseUrl: server.baseUrl,
        tickInterval: const Duration(milliseconds: 40),
        warmupMs: 200,
        requestTimeout: const Duration(seconds: 5),
        stallTimeout: const Duration(seconds: 5),
      );
      final result = await engine.run(
        SpeedTestOptions(
          route: SpeedTestRoute.tunnel,
          proxyHost: '127.0.0.1',
          proxyPort: proxy.port,
          durationSeconds: 1,
          streams: 2,
          pingSamples: 3,
          connectionLabel: 'تست',
        ),
      );
      expect(result, isNotNull);
      expect(result!.route, SpeedTestRoute.tunnel);
      expect(result.downloadMbps, greaterThan(0));
      expect(result.uploadMbps, greaterThan(0));
      expect(proxy.accepted, greaterThan(0));
    });

    test('cancel stops a running test promptly', () async {
      final engine = SpeedTestEngine(
        baseUrl: server.baseUrl,
        tickInterval: const Duration(milliseconds: 50),
        warmupMs: 200,
        requestTimeout: const Duration(seconds: 5),
        stallTimeout: const Duration(seconds: 5),
      );
      final sw = Stopwatch()..start();
      final future = engine.run(
        const SpeedTestOptions(
          route: SpeedTestRoute.direct,
          durationSeconds: 10,
          streams: 2,
          pingSamples: 6,
        ),
      );
      Timer(const Duration(milliseconds: 250), engine.cancel);
      final result = await future.timeout(const Duration(seconds: 4));
      sw.stop();
      expect(result, isNull);
      expect(sw.elapsedMilliseconds, lessThan(3500));
    });

    test('unreachable tunnel proxy fails with a clear error', () async {
      // Bind then immediately close to obtain a very likely-closed port.
      final tmp = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      final closedPort = tmp.port;
      await tmp.close();
      final engine = SpeedTestEngine(
        baseUrl: server.baseUrl,
        requestTimeout: const Duration(seconds: 2),
        stallTimeout: const Duration(seconds: 2),
      );
      expect(
        () => engine.run(
          SpeedTestOptions(
            route: SpeedTestRoute.tunnel,
            proxyPort: closedPort,
            durationSeconds: 1,
            streams: 2,
            pingSamples: 3,
          ),
        ),
        throwsA(isA<SpeedTestException>()),
      );
    });
  });
}
