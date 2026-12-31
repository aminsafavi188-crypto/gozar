import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/gozar_share.dart';
import 'package:vpn_client/core/vpn_core_service.dart';

void main() {
  test('roundtrips sing-box profile link with full details', () {
    const profile = ProfileInfo(
      id: 'p1',
      name: 'DE · Reality',
      engine: 'sing_box',
      server: '1.2.3.4:443',
      uri: 'vless://uuid@1.2.3.4:443?security=reality&sni=example.com#DE',
    );
    final link = GozarShareBundle.fromProfile(profile).encode();
    expect(link.startsWith('gozar://v1/'), isTrue);
    expect(GozarShareBundle.isGozarLink(link), isTrue);

    final decoded = GozarShareBundle.decode(link);
    expect(decoded.kind, GozarShareKind.profile);
    expect(decoded.name, 'DE · Reality');
    expect(decoded.data['uri'], profile.uri);
  });

  test('roundtrips Aether profile preserving dial_mode, opener, and SNI', () {
    const aether = AetherProfileInfo(
      id: 'smart-auto',
      name: 'Smart · هوشمند',
      data: {
        'protocol': 'masque',
        'transport': 'h3',
        'scan': 'smart',
        'opener': 'stun',
        'noize': 'firewall',
        'masque_sni': 'www.cloudflare.com,chatgpt.com',
        'dial_mode': 'Decoy222.auto.chatgpt.com',
        'fragment': true,
      },
    );
    final link = GozarShareBundle.fromAether(aether).encode();
    final decoded = GozarShareBundle.decode(link);
    expect(decoded.kind, GozarShareKind.aether);
    final restored = AetherProfileInfo.fromJson(decoded.data);
    expect(restored.name, 'Smart · هوشمند');
    expect(restored.data['opener'], 'stun');
    expect(restored.data['dial_mode'], 'Decoy222.auto.chatgpt.com');
    expect(restored.data['masque_sni'], 'www.cloudflare.com,chatgpt.com');
    expect(restored.data['fragment'], isTrue);
  });

  test('strips personal account_id from Proton exports', () {
    const proton = ProtonProfileInfo(
      id: 'proton-nl',
      name: 'Proton NL',
      data: {
        'account_id': 'proton-secret-local-id',
        'server_id': 'nl-free-1',
        'mtu': 1280,
      },
    );
    final decoded =
        GozarShareBundle.decode(GozarShareBundle.fromProton(proton).encode());
    expect(decoded.kind, GozarShareKind.proton);
    expect(decoded.data['account_id'], '');
    expect(decoded.data['server_id'], 'nl-free-1');
    expect(decoded.data['mtu'], 1280);
  });

  test('roundtrips multi-hop chain with embedded dependency profiles', () {
    const aether = AetherProfileInfo(
      id: 'my-h3',
      name: 'Aether H3',
      data: {
        'protocol': 'masque',
        'transport': 'h3',
        'opener': 'stun',
        'noize': 'firewall',
      },
    );
    const proton = ProtonProfileInfo(
      id: 'my-proton',
      name: 'Proton Exit',
      data: {
        'account_id': 'local-acc-123',
        'server_id': 'de-1',
        'mtu': 1280,
      },
    );
    const chain = ChainInfo(
      id: 'c1',
      name: 'Aether → Proton',
      hopLabels: ['Aether H3', 'Proton Exit'],
      uris: ['aether://my-h3#Aether', 'proton://my-proton#Proton'],
    );
    final bundle = GozarShareBundle.fromChain(
      chain,
      aetherProfiles: const [aether],
      protonProfiles: const [proton],
    );
    final link = bundle.encode();
    expect(link.length, lessThan(GozarShareBundle.qrMaxChars));

    final decoded = GozarShareBundle.decode(link);
    expect(decoded.kind, GozarShareKind.chain);
    expect(decoded.deps.containsKey('aether:my-h3'), isTrue);
    expect(decoded.deps.containsKey('proton:my-proton'), isTrue);
    expect(decoded.deps['aether:my-h3']?['opener'], 'stun');
    expect(decoded.deps['proton:my-proton']?['account_id'], '');
    expect(decoded.deps['proton:my-proton']?['server_id'], 'de-1');
  });

  test('rejects invalid or corrupted gozar links', () {
    expect(() => GozarShareBundle.decode('vless://foo'), throwsFormatException);
    expect(() => GozarShareBundle.decode('gozar://v1/'), throwsFormatException);
    expect(
      () => GozarShareBundle.decode('gozar://v1/!!!notbase64!!!'),
      throwsFormatException,
    );
  });
}
