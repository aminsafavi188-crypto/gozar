import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/vpn_core_service.dart';

void main() {
  test('FFI bridge answers from a worker isolate', () async {
    // The lib only exists on a built desktop checkout; skip elsewhere.
    final hasLib = File('../../target/release/libvpn_core.so').existsSync() ||
        File('../../target/debug/libvpn_core.so').existsSync();
    if (!hasLib) {
      return;
    }
    final core = FfiVpnCoreService.load();
    addTearDown(core.dispose);
    final version = await core.pingVersion();
    expect(version, isNotNull);

    // A few calls in a row: proves repeated isolate round-trips work.
    final engines = await core.engineStatuses();
    expect(engines, isNotEmpty);
    final profiles = await core.listAetherProfiles();
    expect(profiles.map((p) => p.id), contains('masque-h2'));
  });
}
