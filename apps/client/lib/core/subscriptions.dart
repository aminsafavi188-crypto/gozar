// Built-in remote subscriptions shipped with Gozar.
//
// Each subscription is a group of fetched bodies (one per `urlGroups` entry,
// tried in order as mirrors). Bodies may be plain-text share links or base64
// subscription blobs; the Rust core extracts, dedupes and tags the profiles.

class BuiltInSubscription {
  const BuiltInSubscription({
    required this.id,
    required this.title,
    required this.subtitleFa,
    required this.subtitleEn,
    required this.urlGroups,
  });

  final String id;
  final String title;
  final String subtitleFa;
  final String subtitleEn;

  /// Logical files that make up the subscription; each entry lists mirror URLs
  /// tried in order until one succeeds.
  final List<List<String>> urlGroups;
}

String _rawGh(String repo, String path) =>
    'https://raw.githubusercontent.com/$repo/refs/heads/main/$path';

String _jsdelivr(String repo, String path) =>
    'https://cdn.jsdelivr.net/gh/$repo@main/$path';

List<String> _ghWithMirror(String repo, String path) => [
  _rawGh(repo, path),
  _jsdelivr(repo, path),
];

const _patternihaRepo = 'patterniha/Free-Configs';
const _mahsaRepo = 'mahsanet/MahsaFreeConfig';

final builtInSubscriptions = <BuiltInSubscription>[
  BuiltInSubscription(
    id: 'patterniha',
    title: 'Patterniha',
    subtitleFa: 'کانفیگ‌های رایگان Patterniha (VLESS/Trojan · Xray)',
    subtitleEn: 'Patterniha free configs (VLESS/Trojan · Xray)',
    urlGroups: [
      _ghWithMirror(_patternihaRepo, 'configs.txt'),
    ],
  ),
  BuiltInSubscription(
    id: 'mahsa',
    title: 'Mahsa',
    subtitleFa: 'سابسکریپشن‌های Mahsa (MCI و MTN · SS/VMess/VLESS/Hysteria2)',
    subtitleEn: 'Mahsa subscriptions (MCI & MTN · SS/VMess/VLESS/Hysteria2)',
    urlGroups: [
      for (final net in ['mci', 'mtn'])
        for (var i = 1; i <= 4; i++) _ghWithMirror(_mahsaRepo, '$net/sub_$i.txt'),
    ],
  ),
];
