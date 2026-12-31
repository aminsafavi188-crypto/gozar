import 'dart:ui' as ui;

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/vpn_core_service.dart';
import 'package:vpn_client/main.dart';

Future<void> _boot(WidgetTester tester) async {
  await tester.pumpWidget(const MultiVpnApp());
  for (var i = 0; i < 6; i++) {
    await tester.pump(const Duration(milliseconds: 120));
  }
}

Future<void> _settleHome(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
  await tester.pump(const Duration(milliseconds: 600));
}

void main() {
  testWidgets('home keeps only the focused hero and quick actions on mobile', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    expect(tester.takeException(), isNull);
    expect(find.text('قطع هستی'), findsOneWidget);
    expect(find.text('موتورها'), findsNothing);
    expect(find.text('پروفایل‌های اخیر'), findsNothing);
    expect(find.text('جلسه فعال'), findsNothing);

    expect(find.text('دسترسی سریع'), findsOneWidget);
    await tester.drag(find.byType(ListView).first, const Offset(0, -260));
    await _settleHome(tester);
    expect(tester.takeException(), isNull);

    for (final label in const [
      'افزودن لینک',
      'ساخت زنجیره',
      'مسیریابی هوشمند',
      'اسکن هوشمند Aether',
      'تنظیمات اتصال',
    ]) {
      expect(find.text(label), findsOneWidget, reason: label);
    }

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'connected home shows one clean session panel and hides on stop',
    (tester) async {
      forceStubCore = true;
      forceStubConnected = true;
      addTearDown(() {
        forceStubCore = false;
        forceStubConnected = false;
      });
      tester.view.physicalSize = const ui.Size(390, 844);
      tester.view.devicePixelRatio = 1.0;
      addTearDown(tester.view.reset);

      await _boot(tester);
      await _settleHome(tester);

      expect(tester.takeException(), isNull);
      expect(find.text('جلسه فعال'), findsOneWidget);
      expect(find.text('زمان اتصال'), findsOneWidget);
      expect(find.text('دریافت'), findsOneWidget);
      expect(find.text('ارسال'), findsOneWidget);
      expect(find.text('آیپی عمومی'), findsOneWidget);
      expect(find.text('دسترسی سایت‌ها'), findsOneWidget);
      // Old duplicated summary tiles are gone.
      expect(find.text('موتور فعال'), findsNothing);
      expect(find.text('ترافیک'), findsNothing);

      await tester.drag(find.byType(ListView).first, const Offset(0, -220));
      await tester.pump(const Duration(milliseconds: 300));
      expect(tester.takeException(), isNull);

      // Disconnect from the hero orb collapses the session panel.
      await tester.drag(find.byType(ListView).first, const Offset(0, 400));
      await tester.pump(const Duration(milliseconds: 300));
      await tester.tap(find.byIcon(Icons.power_settings_new_rounded).first);
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 500));
      expect(find.text('جلسه فعال'), findsNothing);
      expect(find.text('قطع هستی'), findsOneWidget);
      expect(tester.takeException(), isNull);

      await tester.pumpWidget(const SizedBox());
    },
  );

  testWidgets('smart mode connected panel skips IP and site tests', (
    tester,
  ) async {
    forceStubCore = true;
    forceStubConnected = true;
    addTearDown(() {
      forceStubCore = false;
      forceStubConnected = false;
    });
    tester.view.physicalSize = const ui.Size(1400, 950);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _settleHome(tester);

    // Switch to Smart mode while connected.
    await tester.tap(find.text('هوشمند').first);
    await _settleHome(tester);

    expect(tester.takeException(), isNull);
    expect(find.text('جلسه فعال'), findsOneWidget);
    expect(find.text('زمان اتصال'), findsOneWidget);
    expect(find.text('دریافت'), findsOneWidget);
    expect(find.text('ارسال'), findsOneWidget);
    // IP card and site reachability test are intentionally hidden in Smart mode.
    expect(find.text('آیپی عمومی'), findsNothing);
    expect(find.text('دسترسی سایت‌ها'), findsNothing);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('home restores the last connected target after restart', (
    tester,
  ) async {
    forceStubCore = true;
    // Simulate a previous session whose last connection was the stub chain
    // 'Aether only' (c:aether-only). It is not starred, so it is not in the
    // favorites list, but the home page must still show it as selected.
    stubAppPrefsStore = <String, dynamic>{
      'favorite_targets': <String>[],
      'last_connected_target': 'c:aether-only',
    };
    addTearDown(() {
      forceStubCore = false;
      stubAppPrefsStore = null;
    });
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _settleHome(tester);

    expect(tester.takeException(), isNull);
    // Hero target is the restored chain, not the first profile.
    expect(find.text('Aether only'), findsWidgets);
    expect(find.text('Netherlands · VLESS'), findsNothing);

    // The picker pins the last connection on top even though it is unstarred.
    await tester.tap(find.text('Aether only').first);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));

    expect(tester.takeException(), isNull);
    expect(find.text('آخرین اتصال'), findsWidgets);
    expect(find.text('Aether only'), findsWidgets);

    await tester.pumpWidget(const SizedBox());
  });
}
