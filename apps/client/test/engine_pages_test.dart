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

Future<void> _turn(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
}

Future<void> _openEngineDesktop(WidgetTester tester, String label) async {
  await tester.tap(find.text('همه‌ی موتورها').first);
  await _turn(tester);
  await tester.ensureVisible(find.text(label).first);
  await _turn(tester);
  await tester.tap(find.text(label).first);
  await _turn(tester);
}

Future<void> _openEngineMobile(WidgetTester tester, String label) async {
  await tester.tap(find.text('بیشتر'));
  await _turn(tester);
  final tile = find.text(label).last;
  await tester.ensureVisible(tile);
  await _turn(tester);
  await tester.tap(tile);
  await _turn(tester);
}

void main() {
  testWidgets('engine pages have a single top-bar back button', (tester) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1100);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    for (final label in const [
      'sing-box',
      'Aether',
      'Lantern',
      'Psiphon',
      'Proton VPN',
    ]) {
      await _openEngineDesktop(tester, label);
      expect(tester.takeException(), isNull, reason: 'opening $label');
      expect(
        find.byIcon(Icons.arrow_back_rounded),
        findsOneWidget,
        reason: '$label should rely on the shared top-bar back button',
      );
      await tester.tap(find.byIcon(Icons.arrow_back_rounded));
      await _turn(tester);
      expect(tester.takeException(), isNull);
    }

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Aether puts profiles first and keeps scanner collapsed', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1100);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _openEngineDesktop(tester, 'Aether');

    expect(find.text('پروفایل‌های Aether'), findsOneWidget);
    expect(find.text('اسکنر هوشمند اندپوینت و SNI'), findsOneWidget);
    expect(find.text('اسکن اندپوینت‌ها'), findsNothing);

    final profilesY = tester.getTopLeft(find.text('پروفایل‌های Aether')).dy;
    final scannerY = tester
        .getTopLeft(find.text('اسکنر هوشمند اندپوینت و SNI'))
        .dy;
    expect(profilesY, lessThan(scannerY));

    await tester.ensureVisible(find.text('اسکنر هوشمند اندپوینت و SNI'));
    await _turn(tester);
    await tester.tap(find.text('اسکنر هوشمند اندپوینت و SNI'));
    await _turn(tester);
    expect(find.text('اسکن اندپوینت‌ها'), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('Proton accounts switch cleanly between guest and login forms', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);
    await _openEngineDesktop(tester, 'Proton VPN');

    expect(find.text('حساب‌های Proton'), findsOneWidget);
    expect(find.text('ساخت مهمان'), findsOneWidget);
    expect(find.byIcon(Icons.lock_outline_rounded), findsNothing);

    await tester.ensureVisible(find.text('ورود با حساب Proton'));
    await _turn(tester);
    await tester.tap(find.text('ورود با حساب Proton'));
    await _turn(tester);

    expect(find.text('ساخت مهمان'), findsNothing);
    expect(find.byIcon(Icons.lock_outline_rounded), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.tap(find.text('ورود مهمان'));
    await _turn(tester);
    expect(find.text('ساخت مهمان'), findsOneWidget);
    expect(tester.takeException(), isNull);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('engine pages render cleanly on compact mobile screens', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await _openEngineMobile(tester, 'sing-box');
    expect(tester.takeException(), isNull);

    await _openEngineMobile(tester, 'Aether');
    expect(tester.takeException(), isNull);
    await tester.tap(find.text('اسکنر هوشمند'));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    expect(find.text('اسکن اندپوینت‌ها'), findsOneWidget);

    await _openEngineMobile(tester, 'Lantern');
    for (final tab in const ['سرورها', 'تنظیمات', 'لاگ‌ها']) {
      await tester.tap(find.text(tab).first);
      await _turn(tester);
      expect(tester.takeException(), isNull, reason: 'Lantern $tab');
    }

    await _openEngineMobile(tester, 'Psiphon');
    for (final tab in const ['مناطق خروجی', 'سرورها', 'لاگ‌ها']) {
      await tester.tap(find.text(tab));
      await _turn(tester);
      expect(tester.takeException(), isNull, reason: 'Psiphon $tab');
    }

    await _openEngineMobile(tester, 'Proton VPN');
    await tester.ensureVisible(find.text('حساب‌ها'));
    await _turn(tester);
    await tester.tap(find.text('حساب‌ها'));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    await tester.ensureVisible(find.text('ورود با حساب Proton'));
    await _turn(tester);
    await tester.tap(find.text('ورود با حساب Proton'));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    expect(find.byIcon(Icons.lock_outline_rounded), findsOneWidget);

    for (final tab in const ['سرورها', 'لاگ‌ها']) {
      await tester.drag(find.byType(ListView).first, const Offset(0, 900));
      await _turn(tester);
      await tester.tap(find.text(tab));
      await _turn(tester);
      expect(tester.takeException(), isNull, reason: 'Proton $tab');
    }

    await tester.pumpWidget(const SizedBox());
  });
}
