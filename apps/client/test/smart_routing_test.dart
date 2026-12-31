import 'package:flutter_test/flutter_test.dart';
import 'package:vpn_client/core/smart_routing.dart';

SmartRouteRule _rule(String id) => SmartRouteRule(
      id: id,
      name: id,
      packages: const ['com.example.app'],
      target: SmartRouteTarget.direct,
    );

void main() {
  group('SmartRoutingConfig presets', () {
    test('old JSON without presets still decodes', () {
      const old = '{"enabled":true,"iranian_bypass":false,'
          '"default_target":{"kind":"direct","id":"direct","label":"x"},'
          '"rules":[]}';
      final cfg = SmartRoutingConfig.decode(old);
      expect(cfg.enabled, isTrue);
      expect(cfg.iranianBypass, isFalse);
      expect(cfg.presets, isEmpty);
      expect(cfg.activePresetId, isNull);
      expect(cfg.presetsSeeded, isFalse);
    });

    test('preset round-trips through encode/decode', () {
      final cfg = SmartRoutingConfig(
        enabled: true,
        presetsSeeded: true,
        activePresetId: 'preset-irancell',
        presets: [
          SmartRoutingPreset(
            id: 'preset-irancell',
            name: 'ایرانسل',
            config: SmartRoutingConfig(
              enabled: true,
              rules: [_rule('r1')],
            ),
          ),
        ],
      );
      final decoded = SmartRoutingConfig.decode(cfg.encode());
      expect(decoded.activePresetId, 'preset-irancell');
      expect(decoded.presetsSeeded, isTrue);
      expect(decoded.presets.single.name, 'ایرانسل');
      expect(decoded.presets.single.config.enabled, isTrue);
      expect(decoded.presets.single.config.rules.single.id, 'r1');
    });

    test('switching saves current into the old slot then applies new', () {
      const irancell = SmartRoutingPreset(
        id: 'preset-irancell',
        name: 'ایرانسل',
        config: SmartRoutingConfig(enabled: true),
      );
      const mci = SmartRoutingPreset(
        id: 'preset-mci',
        name: 'همراه اول',
        config: SmartRoutingConfig(enabled: false),
      );
      var cfg = SmartRoutingConfig(
        presets: const [irancell, mci],
        activePresetId: 'preset-irancell',
        rules: [_rule('working')],
        presetsSeeded: true,
      );
      cfg = cfg.withCurrentSavedToActive();
      cfg = cfg.applyPreset(mci);
      // Working fields now come from MCI (disabled, no rules).
      expect(cfg.activePresetId, 'preset-mci');
      expect(cfg.enabled, isFalse);
      expect(cfg.rules, isEmpty);
      // Irancell slot kept the edited working rule.
      final savedIrancell =
          cfg.presets.firstWhere((p) => p.id == 'preset-irancell');
      expect(savedIrancell.config.rules.single.id, 'working');
    });

    test('clearActivePreset via copyWith', () {
      const cfg = SmartRoutingConfig(activePresetId: 'preset-irancell');
      expect(cfg.copyWith(clearActivePreset: true).activePresetId, isNull);
    });
  });
}
