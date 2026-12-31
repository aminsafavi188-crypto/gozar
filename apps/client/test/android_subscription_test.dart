import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/vpn_core_service.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('multivpn/vpn');
  final store = <String, String>{};

  setUp(() {
    store.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final args = (call.arguments as Map?)?.cast<String, dynamic>();
          switch (call.method) {
            case 'getDataDir':
              return '${Directory.systemTemp.path}/gozar-sub-test';
            case 'secure_exists':
              return store.containsKey(args?['name']);
            case 'secure_read':
              return store[args?['name']];
            case 'secure_write':
              store[args?['name'] as String] = args?['value'] as String;
              return true;
            default:
              return null;
          }
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  test('Android syncSubscription adds, updates, adopts and removes profiles', () async {
    final core = AndroidChannelVpnCoreService(channel);
    await core.addProfile('trojan://pw@manual.example.com:443#Manual');

    final r1 = await core.syncSubscription(
      source: 'patterniha',
      texts: const [
        '# comment\nhttps://example.com/not-a-config\n'
            'vless://u@a.example.com:443?security=tls#A\n'
            'trojan://pw@b.example.com:443#B\n',
      ],
      full: true,
    );
    expect(r1['ok'], isTrue);
    expect(r1['added'], 2);
    expect(r1['total'], 2);

    final list1 = await core.listProfiles();
    final a = list1.firstWhere((p) => p.uri.contains('a.example.com'));
    expect(a.source, 'patterniha');

    final r2 = await core.syncSubscription(
      source: 'patterniha',
      texts: const [
        'vless://u@a.example.com:443?security=tls#A2\n'
            'trojan://pw@manual.example.com:443#Manual\n'
            'ss://YWVzLTI1Ni1nY206cGFzcw==@c.example.com:8388#C\n',
      ],
      full: true,
    );
    expect(r2['ok'], isTrue);
    expect(r2['added'], 1); // C
    expect(r2['updated'], 2); // A renamed + adopted manual
    expect(r2['removed'], 1); // B
    expect(r2['total'], 3);

    final r3 = await core.syncSubscription(
      source: 'patterniha',
      texts: const ['vless://u@a.example.com:443?security=tls#A2'],
      full: false,
    );
    expect(r3['ok'], isTrue);
    expect(r3['removed'], 0);
    expect(r3['total'], 3);

    final states = await core.subscriptionStates();
    expect(states['patterniha'], isA<Map>());
    expect(states['patterniha']['count'], 3);

    // Base64 subscription blob (Mahsa style)
    final blob = base64Encode(
      utf8.encode('ss://YWVzLTI1Ni1nY206cGFzcw==@m.example.com:19999#M\n'),
    );
    final r4 = await core.syncSubscription(
      source: 'mahsa',
      texts: [blob],
      full: true,
    );
    expect(r4['ok'], isTrue);
    expect(r4['added'], 1);
    expect(r4['total'], 1);

    // Empty/failed sync never wipes existing profiles
    final r5 = await core.syncSubscription(
      source: 'patterniha',
      texts: const [],
      full: true,
    );
    expect(r5['ok'], isFalse);
    expect((await core.subscriptionStates())['patterniha']['count'], 3);
  });
}
