import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/vpn_core_service.dart';
import 'package:vpn_client/main.dart';

const _sampleList = '''
https://t.me/proxy?server=185.12.44.10&port=443&secret=ee00112233445566778899aabbccddeeff
https://t.me/proxy?server=91.107.22.5&port=8443&secret=dd00112233445566778899aabbccddeeff
https://t.me/proxy?server=proxy-eu.example.net&port=3128&secret=00112233445566778899aabbccddeeff
https://t.me/proxy?server=45.76.98.120&port=443&secret=ee11223344556677889900aabbccddeeff
https://t.me/proxy?server=172.104.180.33&port=8888&secret=dd11223344556677889900aabbccddeeff
https://t.me/proxy?server=139.162.44.9&port=443&secret=ee22334455667788990011aabbccddeeff
https://t.me/proxy?server=198.51.100.24&port=443&secret=dd22334455667788990011aabbccddeeff
https://t.me/proxy?server=203.0.113.77&port=8443&secret=ee33445566778899001122aabbccddeeff
https://t.me/proxy?server=192.0.2.55&port=443&secret=dd33445566778899001122aabbccddeeff
https://t.me/proxy?server=tg-node-9.example.org&port=5228&secret=ee44556677889900112233aabbccddeeff
''';

const _latencies = [84, 132, 210, 315, 480, 620, -1, -1, -1, -1];

class _FakeResponse extends Stream<List<int>> implements HttpClientResponse {
  _FakeResponse(this.body);
  final String body;

  @override
  int get statusCode => 200;

  @override
  StreamSubscription<List<int>> listen(
    void Function(List<int> event)? onData, {
    Function? onError,
    void Function()? onDone,
    bool? cancelOnError,
  }) {
    return Stream<List<int>>.value(utf8.encode(body)).listen(
      onData,
      onError: onError,
      onDone: onDone,
      cancelOnError: cancelOnError,
    );
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

class _FakeRequest implements HttpClientRequest {
  _FakeRequest(this.body);
  final String body;

  @override
  Future<HttpClientResponse> close() async => _FakeResponse(body);

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

class _FakeHttpClient implements HttpClient {
  _FakeHttpClient(this.body);
  final String body;

  @override
  Duration? connectionTimeout;

  @override
  String Function(Uri url)? findProxy;

  @override
  Future<HttpClientRequest> getUrl(Uri url) async => _FakeRequest(body);

  @override
  void close({bool force = false}) {}

  @override
  dynamic noSuchMethod(Invocation invocation) => null;
}

class _FakeHttpOverrides extends HttpOverrides {
  _FakeHttpOverrides(this.body);
  final String body;

  @override
  HttpClient createHttpClient(SecurityContext? context) =>
      _FakeHttpClient(body);
}

Future<void> _boot(WidgetTester tester) async {
  await tester.pumpWidget(const MultiVpnApp());
  for (var i = 0; i < 6; i++) {
    await tester.pump(const Duration(milliseconds: 120));
  }
}

Future<void> _turn(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
}

Future<void> _openMtprotoMobile(WidgetTester tester) async {
  await tester.tap(find.text('بیشتر'));
  await _turn(tester);
  final tile = find.text('پروکسی تلگرام (MTProto)');
  await tester.ensureVisible(tile);
  await _turn(tester);
  await tester.tap(tile);
  await _turn(tester);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('telegram proxy page has no duplicate back button or title', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _openMtprotoMobile(tester);

    expect(tester.takeException(), isNull);
    // Only the shared top bar renders a back button.
    expect(find.byIcon(Icons.arrow_back_rounded), findsOneWidget);
    expect(find.text('پروکسی تلگرام (MTProto)'), findsNothing);
    expect(find.text('هنوز لیستی دریافت نشده'), findsOneWidget);
    expect(find.text('دریافت و تست با نت واقعی'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('fetches, tests, ranks and filters proxies without duplicates', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    HttpOverrides.global = _FakeHttpOverrides(_sampleList);
    addTearDown(() => HttpOverrides.global = null);

    const channel = MethodChannel('multivpn/vpn');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    final openedUrls = <String>[];
    String? copiedText;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'probe_direct_tcp_batch') {
        final args = Map<String, dynamic>.from(call.arguments as Map);
        final targets = (args['targets'] as List).cast<Map>();
        final results = <String, int>{};
        for (var i = 0; i < targets.length; i++) {
          results[targets[i]['key'] as String] = i < _latencies.length
              ? _latencies[i]
              : -1;
        }
        return {'ok': true, 'direct_network': true, 'results': results};
      }
      if (call.method == 'open_external_url') {
        openedUrls.add((call.arguments as Map)['url'] as String);
        return {'ok': true};
      }
      return null;
    });
    messenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copiedText = (call.arguments as Map)['text'] as String?;
      }
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    addTearDown(
      () => messenger.setMockMethodCallHandler(SystemChannels.platform, null),
    );

    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _openMtprotoMobile(tester);

    await tester.tap(find.text('دریافت و تست با نت واقعی'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 600));
    expect(tester.takeException(), isNull);
    // Let the completion snackbar auto-dismiss before interacting with the list.
    await tester.pump(const Duration(seconds: 5));
    await _turn(tester);

    expect(find.text('6 در دسترس'), findsOneWidget);
    expect(find.text('تست مجدد'), findsOneWidget);
    expect(find.text('لیست تازه'), findsOneWidget);

    // Every proxy appears exactly once (top 5 are highlighted in place).
    expect(find.text('185.12.44.10:443'), findsOneWidget);
    expect(find.text('tg-node-9.example.org:5228'), findsOneWidget);
    expect(find.text('#1'), findsOneWidget);
    expect(find.text('#5'), findsOneWidget);
    expect(find.text('#6'), findsNothing);
    expect(find.text('84 ms'), findsWidgets);

    // Copy top 5 link pack.
    await tester.tap(find.text('کپی ۵ برتر'));
    await tester.pump();
    expect(copiedText, isNotNull);
    expect('\n'.allMatches(copiedText!).length, 4);
    expect(copiedText, contains('185.12.44.10'));
    await tester.pump(const Duration(seconds: 5));
    await _turn(tester);

    // Search narrows the list and clear restores it.
    final search = find.byType(TextField);
    await tester.ensureVisible(search);
    await _turn(tester);
    await tester.enterText(search, 'example');
    await _turn(tester);
    expect(find.text('tg-node-9.example.org:5228'), findsOneWidget);
    expect(find.text('185.12.44.10:443'), findsNothing);
    await tester.tap(find.byTooltip('پاک کردن جستجو'));
    await _turn(tester);
    expect(find.text('185.12.44.10:443'), findsOneWidget);

    // Only reachable filter hides failed rows (6 of 10 have positive latency).
    await tester.tap(find.text('فقط وصل (6)'));
    await _turn(tester);
    expect(find.text('192.0.2.55:443'), findsNothing);
    expect(find.text('185.12.44.10:443'), findsOneWidget);
    await tester.tap(find.text('فقط وصل (6)'));
    await _turn(tester);
    expect(find.text('192.0.2.55:443'), findsOneWidget);

    // Sending to Telegram invokes the native bridge with the tg:// URL.
    await tester.ensureVisible(find.text('تلگرام').first);
    await _turn(tester);
    await tester.tap(find.text('تلگرام').first);
    await tester.pump();
    expect(openedUrls, isNotEmpty);
    expect(openedUrls.first, startsWith('tg://proxy?server=185.12.44.10'));

    // Switching source marks the current list stale and asks for a new fetch.
    await tester.drag(find.byType(ListView).first, const Offset(0, 900));
    await _turn(tester);
    await tester.ensureVisible(find.text('همهٔ پروکسی‌ها'));
    await _turn(tester);
    await tester.tap(find.text('همهٔ پروکسی‌ها'));
    await _turn(tester);
    expect(
      find.text('برای اعمال منبع جدید، لیست را دوباره دریافت کن.'),
      findsOneWidget,
    );
    expect(find.text('دریافت لیست جدید و تست'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('wide desktop layout renders controls beside results cleanly', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    HttpOverrides.global = _FakeHttpOverrides(_sampleList);
    addTearDown(() => HttpOverrides.global = null);

    const channel = MethodChannel('multivpn/vpn');
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'probe_direct_tcp_batch') {
        final args = Map<String, dynamic>.from(call.arguments as Map);
        final targets = (args['targets'] as List).cast<Map>();
        final results = <String, int>{};
        for (var i = 0; i < targets.length; i++) {
          results[targets[i]['key'] as String] = i < _latencies.length
              ? _latencies[i]
              : -1;
        }
        return {'ok': true, 'direct_network': true, 'results': results};
      }
      if (call.method == 'open_external_url') return {'ok': true};
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    tester.view.physicalSize = const ui.Size(1400, 950);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await tester.tap(find.text('پروکسی تلگرام').first);
    await _turn(tester);

    await tester.tap(find.text('دریافت و تست با نت واقعی'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 600));
    await tester.pump(const Duration(seconds: 5));
    await _turn(tester);

    expect(tester.takeException(), isNull);
    expect(find.text('لیست پروکسی‌ها'), findsOneWidget);
    expect(find.text('185.12.44.10:443'), findsOneWidget);
    expect(find.text('84 ms'), findsWidgets);
    expect(find.text('کپی ۵ برتر'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
  });
}
