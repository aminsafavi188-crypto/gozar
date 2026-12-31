/// Pure-Dart model & parser for Telegram MTProto proxy links
/// (`https://t.me/proxy?server=...&port=...&secret=...` and `tg://proxy?...`).
class MtprotoProxy {
  const MtprotoProxy({
    required this.server,
    required this.port,
    required this.secret,
    this.latencyMs,
  });

  final String server;
  final int port;
  final String secret;

  /// `null` = untested, `-1` = unreachable, `> 0` = direct TCP RTT in ms.
  final int? latencyMs;

  String get key => '$server:$port:$secret';
  String get endpointLabel => '$server:$port';

  bool get isFakeTls => secret.toLowerCase().startsWith('ee');
  bool get isDd => secret.toLowerCase().startsWith('dd');

  String get kindBadge => isFakeTls
      ? 'FakeTLS'
      : isDd
          ? 'Secure (dd)'
          : 'Classic';

  bool get isReachable => latencyMs != null && latencyMs! > 0;
  bool get isFailed => latencyMs != null && latencyMs! < 0;

  String get httpsUrl =>
      'https://t.me/proxy?server=${Uri.encodeQueryComponent(server)}&port=$port&secret=${Uri.encodeQueryComponent(secret)}';

  String get tgUrl =>
      'tg://proxy?server=${Uri.encodeQueryComponent(server)}&port=$port&secret=${Uri.encodeQueryComponent(secret)}';

  MtprotoProxy withLatency(int? ms) => MtprotoProxy(
        server: server,
        port: port,
        secret: secret,
        latencyMs: ms,
      );
}

List<MtprotoProxy> parseMtprotoProxyList(String raw) {
  final out = <MtprotoProxy>[];
  final seen = <String>{};
  for (final rawLine in raw.split(RegExp(r'\r?\n'))) {
    final line = rawLine.trim();
    if (line.isEmpty) continue;
    final uri = Uri.tryParse(line);
    if (uri == null) continue;
    final isHttpsTme = (uri.scheme == 'https' || uri.scheme == 'http') &&
        (uri.host.toLowerCase() == 't.me' ||
            uri.host.toLowerCase() == 'telegram.me') &&
        uri.path.toLowerCase().startsWith('/proxy');
    final isTg =
        uri.scheme.toLowerCase() == 'tg' && uri.host.toLowerCase() == 'proxy';
    if (!isHttpsTme && !isTg) continue;
    final server = (uri.queryParameters['server'] ?? '').trim();
    final port = int.tryParse((uri.queryParameters['port'] ?? '').trim()) ?? 0;
    final secret = (uri.queryParameters['secret'] ?? '').trim();
    if (server.isEmpty || port < 1 || port > 65535 || secret.length < 16) {
      continue;
    }
    final key = '$server:$port:$secret';
    if (!seen.add(key)) continue;
    out.add(MtprotoProxy(server: server, port: port, secret: secret));
  }
  return out;
}
