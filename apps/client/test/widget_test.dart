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
  await tester.pump(const Duration(milliseconds: 360));
}

void main() {
  testWidgets('shows Persian RTL shell with sidebar and connect hero', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 900);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    expect(find.text('Gozar'), findsWidgets);
    expect(find.text('قطع هستی'), findsOneWidget);
    expect(find.text('پراکسی'), findsWidgets);
    expect(find.text('تونل'), findsWidgets);

    await tester.tap(find.text('تونل').first);
    await _turn(tester);
    expect(settingsNotifier.value.mode, 'tun');

    await tester.tap(find.text('پراکسی').first);
    await _turn(tester);
    expect(settingsNotifier.value.mode, 'proxy');
  });

  testWidgets('chain builder seeds entry Aether h2 and exit sing-box hops', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1200);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('ساخت زنجیره').first);
    await _turn(tester);

    expect(find.text('ورودی · از دستگاه'), findsOneWidget);
    expect(find.text('خروجی · به اینترنت'), findsOneWidget);
    expect(find.textContaining('MASQUE · HTTP/2'), findsWidgets);
  });

  testWidgets('lantern page shows its dedicated sections', (tester) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('موتورها').first);
    await _turn(tester);
    await tester.tap(find.text('Lantern').first);
    await _turn(tester);

    expect(find.text('پروفایل‌های لنترن'), findsOneWidget);
    expect(find.text('سرورهای لنترن'), findsOneWidget);
    expect(find.textContaining('Lantern · Smart'), findsWidgets);

    // Unmount so the periodic poll timer is cancelled before test teardown.
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('psiphon page shows its dedicated sections', (tester) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('موتورها').first);
    await _turn(tester);
    await tester.tap(find.text('Psiphon').first);
    await _turn(tester);

    expect(find.text('پروفایل‌های سایفون'), findsOneWidget);
    expect(find.text('مناطق خروجی در دسترس'), findsOneWidget);
    expect(find.text('همهٔ سرورها'), findsOneWidget);
    expect(find.textContaining('Psiphon · Auto'), findsWidgets);

    // Unmount so the periodic poll timer is cancelled before test teardown.
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('proton page shows its dedicated sections', (tester) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('همه‌ی موتورها').first);
    await _turn(tester);
    await tester.tap(find.text('Proton VPN').first);
    await _turn(tester);

    expect(find.text('پروفایل‌های Proton VPN'), findsOneWidget);
    expect(find.text('حساب‌های Proton'), findsOneWidget);
    expect(find.text('سرورهای TCP پروتون (اتصال مستقیم)'), findsOneWidget);
    expect(find.textContaining('Proton VPN · Auto'), findsWidgets);

    // Unmount so the periodic poll timer is cancelled before test teardown.
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('aether page shows smart endpoint and SNI scanner lab', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('موتورها').first);
    await _turn(tester);
    await tester.tap(find.text('Aether').first);
    await _turn(tester);

    expect(find.text('اسکنر هوشمند اندپوینت و SNI'), findsOneWidget);
    expect(find.text('اسکن اندپوینت‌ها'), findsNothing);

    await tester.ensureVisible(find.text('اسکنر هوشمند اندپوینت و SNI'));
    await _turn(tester);
    await tester.tap(find.text('اسکنر هوشمند اندپوینت و SNI'));
    await _turn(tester);
    expect(find.text('اسکن اندپوینت‌ها'), findsOneWidget);

    await tester.ensureVisible(find.text('اسکن اندپوینت‌ها'));
    await _turn(tester);
    await tester.tap(find.text('اسکن اندپوینت‌ها'));
    await _turn(tester);
    expect(find.text('162.159.198.54:443'), findsOneWidget);
    expect(find.text('162.159.198.2:1701'), findsOneWidget);

    await tester.tap(find.text('تست SNI و Fragment'));
    await _turn(tester);
    await tester.tap(find.text('تست SNI ها'));
    await _turn(tester);
    expect(find.text('chatgpt.com'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('aether edit dialog saves cleanly without type mismatch', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('Aether').first);
    await _turn(tester);

    final editIcons = find.byIcon(Icons.edit_outlined);
    expect(editIcons, findsWidgets);
    await tester.tap(editIcons.first);
    await _turn(tester);

    expect(find.text('ویرایش کانفیگ'), findsOneWidget);
    await tester.tap(find.text('ذخیره'));
    await _turn(tester);

    expect(find.text('ویرایش کانفیگ'), findsNothing);
    expect(find.text('ذخیره نشد'), findsNothing);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets(
    'redesigned shell and pages render without overflow across sizes',
    (tester) async {
      forceStubCore = true;
      addTearDown(() => forceStubCore = false);
      addTearDown(tester.view.reset);

      for (final size in const [
        ui.Size(1400, 900),
        ui.Size(820, 900),
        ui.Size(390, 844),
      ]) {
        tester.view.physicalSize = size;
        tester.view.devicePixelRatio = 1.0;

        await _boot(tester);
        expect(tester.takeException(), isNull);

        final isTablet = size.width >= 600 && size.width < 1024;
        for (final label in const ['پروفایل‌ها', 'تنظیمات', 'خانه']) {
          final finder = isTablet
              ? find.byTooltip(label).first
              : find.text(label).last;
          await tester.tap(finder);
          await _turn(tester);
          expect(tester.takeException(), isNull);
        }

        if (size.width >= 1024) {
          for (final label in const [
            'ساخت زنجیره',
            'موتورها',
            'sing-box',
            'Aether',
            'Lantern',
            'Psiphon',
          ]) {
            await tester.tap(find.text(label).first);
            await _turn(tester);
            expect(tester.takeException(), isNull);
          }
        } else if (size.width < 600) {
          await tester.tap(find.text('بیشتر'));
          await _turn(tester);
          expect(tester.takeException(), isNull);
          await tester.tap(find.text('ساخت زنجیره').last);
          await _turn(tester);
          expect(tester.takeException(), isNull);
        }

        await tester.pumpWidget(const SizedBox());
      }
    },
  );

  testWidgets('speed test page renders gauge, options and route picker', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(1400, 1400);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('تست سرعت').first);
    await _turn(tester);
    expect(tester.takeException(), isNull);

    expect(find.text('تست سرعت واقعی'), findsOneWidget);
    expect(find.text('مسیر تست'), findsOneWidget);
    expect(find.text('مستقیم'), findsWidgets);
    expect(find.text('از طریق تونل'), findsOneWidget);

    await tester.drag(find.byType(ListView).last, const Offset(0, -700));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    expect(find.text('شروع تست سرعت'), findsOneWidget);
    expect(find.text('تنظیمات تست'), findsOneWidget);
    expect(find.text('10 ثانیه'), findsOneWidget);

    await tester.tap(find.text('15 ثانیه'));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    await tester.tap(find.text('8 اتصال'));
    await _turn(tester);
    expect(tester.takeException(), isNull);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('speed test page opens from the mobile More sheet', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    await _boot(tester);

    await tester.tap(find.text('بیشتر'));
    await _turn(tester);
    final tile = find.text('تست سرعت واقعی');
    await tester.ensureVisible(tile);
    await _turn(tester);
    await tester.tap(tile);
    await _turn(tester);
    expect(tester.takeException(), isNull);

    expect(find.text('تست سرعت واقعی'), findsOneWidget);
    await tester.drag(find.byType(ListView).last, const Offset(0, -700));
    await _turn(tester);
    expect(tester.takeException(), isNull);
    expect(find.text('شروع تست سرعت'), findsOneWidget);

    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('engine pages render cleanly on compact screens with tabs', (
    tester,
  ) async {
    forceStubCore = true;
    addTearDown(() => forceStubCore = false);
    tester.view.physicalSize = const ui.Size(390, 844);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);

    Future<void> openEngine(String label) async {
      await tester.tap(find.text('بیشتر'));
      await _turn(tester);
      await tester.tap(find.text(label).last);
      await _turn(tester);
      expect(tester.takeException(), isNull);
    }

    await _boot(tester);

    await openEngine('sing-box');

    await openEngine('Aether');
    await tester.tap(find.text('اسکنر هوشمند'));
    await _turn(tester);
    expect(tester.takeException(), isNull);

    await openEngine('Lantern');
    for (final tab in const ['سرورها', 'لاگ‌ها']) {
      await tester.tap(find.text(tab));
      await _turn(tester);
      expect(tester.takeException(), isNull);
    }

    await openEngine('Psiphon');
    for (final tab in const ['مناطق خروجی', 'سرورها', 'لاگ‌ها']) {
      await tester.tap(find.text(tab));
      await _turn(tester);
      expect(tester.takeException(), isNull);
    }

    await tester.pumpWidget(const SizedBox());
  });
}
