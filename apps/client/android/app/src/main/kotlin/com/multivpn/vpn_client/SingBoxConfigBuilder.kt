package com.multivpn.vpn_client

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject

/**
 * Full-parity Android sing-box config builder mirroring
 * `crates/vpn-core/src/singbox.rs` & `chain.rs`.
 *
 * Supports: VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard,
 * SOCKS5 hops, multi-hop `detour` chaining, custom DoH DNS, sniffing, and MTU.
 */
object SingBoxConfigBuilder {

    fun fromUri(
        uri: String,
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "mixed",
        sniffing: Boolean = false,
    ): String {
        val outbound = outboundFromUri(uri, "proxy")
        return assembleConfig(
            outbounds = listOf(outbound),
            finalTag = "proxy",
            mixedPort = mixedPort,
            clashPort = clashPort,
            dnsServer = dnsServer,
            tunMtu = tunMtu,
            tunStack = tunStack,
            sniffing = sniffing,
        )
    }

    fun socksOutbound(
        tag: String,
        host: String,
        port: Int,
        username: String = "",
        password: String = "",
    ): JSONObject =
        JSONObject()
            .put("type", "socks")
            .put("tag", tag)
            .put("server", host)
            .put("server_port", port)
            .put("version", "5")
            .apply {
                if (username.isNotEmpty()) put("username", username)
                if (password.isNotEmpty()) put("password", password)
            }

    /**
     * Injects a local SOCKS5 upstream (`dial-upstream`) into a sing-box config
     * and sets `detour: "dial-upstream"` on the entry outbound so outbound TCP
     * connections pass through `XrayDialModeSidecar` (`dialMode` / SNI spoof).
     * Also forces `stack: "gvisor"` on any TUN inbound because sidecars bypass
     * the TUN via `addDisallowedApplication(packageName)`.
     */
    fun withUpstreamSocks(configJson: String, port: Int): String {
        val root = JSONObject(configJson)
        val outbounds = root.optJSONArray("outbounds") ?: return configJson
        var wired = false
        for (i in 0 until outbounds.length()) {
            val ob = outbounds.optJSONObject(i) ?: continue
            val type = ob.optString("type")
            val tag = ob.optString("tag")
            if (type in setOf("direct", "block", "dns", "selector", "urltest") ||
                tag == "dial-upstream" ||
                ob.optString("detour").isNotEmpty()
            ) {
                continue
            }
            ob.put("detour", "dial-upstream")
            wired = true
            break
        }
        if (!wired) return configJson
        outbounds.put(socksOutbound("dial-upstream", "127.0.0.1", port))
        root.optJSONArray("inbounds")?.let { inbounds ->
            for (i in 0 until inbounds.length()) {
                val ib = inbounds.optJSONObject(i) ?: continue
                if (ib.optString("type") == "tun") {
                    ib.put("stack", "gvisor")
                }
            }
        }
        return root.toString()
    }

    fun buildChainConfig(
        hopOutbounds: List<JSONObject>,
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "mixed",
        sniffing: Boolean = false,
        detourlessIndices: Set<Int> = emptySet(),
        helperRoutes: List<Pair<Int, String>> = emptyList(),
    ): String {
        require(hopOutbounds.isNotEmpty()) { "chain cannot be empty" }
        val wired = mutableListOf<JSONObject>()
        var prevTag: String? = null
        for ((idx, ob) in hopOutbounds.withIndex()) {
            val copy = JSONObject(ob.toString())
            val tag = copy.optString("tag").ifBlank { "hop${idx + 1}" }
            copy.put("tag", tag)
            // Provider hops that tunnel through an upstream proxy (e.g. Psiphon
            // behind Aether) dial 127.0.0.1 locally: they must not be dialed
            // through the previous outbound via ``detour``.
            if (prevTag != null && idx !in detourlessIndices) {
                copy.put("detour", prevTag)
            }
            wired.add(copy)
            prevTag = tag
        }
        return assembleConfig(
            outbounds = wired,
            finalTag = prevTag!!,
            mixedPort = mixedPort,
            clashPort = clashPort,
            dnsServer = dnsServer,
            tunMtu = tunMtu,
            tunStack = tunStack,
            sniffing = sniffing,
            helperRoutes = helperRoutes,
        )
    }

    /**
     * Minimal sing-box config exposing the prefix hops as a local SOCKS5
     * listener, with no TUN inbound. Used as an upstream proxy for a later
     * provider hop (e.g. Aether -> VLESS -> Psiphon): Psiphon dials its server
     * connections through this listener, which relays them over the prefix.
     */
    fun prefixHelperConfig(
        hopOutbounds: List<JSONObject>,
        port: Int,
        detourlessIndices: Set<Int> = emptySet(),
    ): String {
        require(hopOutbounds.isNotEmpty()) { "prefix cannot be empty" }
        val wired = mutableListOf<JSONObject>()
        var prevTag: String? = null
        for ((idx, ob) in hopOutbounds.withIndex()) {
            val copy = JSONObject(ob.toString())
            val tag = copy.optString("tag").ifBlank { "hop${idx + 1}" }
            copy.put("tag", tag)
            if (prevTag != null && idx !in detourlessIndices) copy.put("detour", prevTag)
            wired.add(copy)
            prevTag = tag
        }
        val finalTag = prevTag!!
        val allOutbounds = JSONArray()
        for (o in wired) allOutbounds.put(o)
        allOutbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))
        val inbound = JSONObject()
            .put("type", "socks")
            .put("tag", "entry-in")
            .put("listen", "127.0.0.1")
            .put("listen_port", port)
        return JSONObject()
            .put("log", JSONObject().put("level", "warn"))
            .put("inbounds", JSONArray().put(inbound))
            .put("outbounds", allOutbounds)
            .put(
                "route",
                JSONObject()
                    .put("final", finalTag)
                    .put("auto_detect_interface", true),
            )
            .toString()
    }

    fun psiphonComposerConfig(
        port: Int,
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "mixed",
        sniffing: Boolean = false,
    ): String = assembleConfig(
        outbounds = listOf(socksOutbound("proxy", "127.0.0.1", port)),
        finalTag = "proxy",
        mixedPort = mixedPort,
        clashPort = clashPort,
        dnsServer = dnsServer,
        tunMtu = tunMtu,
        tunStack = tunStack,
        sniffing = sniffing,
    )

    fun aetherComposerConfig(
        port: Int,
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "mixed",
        sniffing: Boolean = false,
    ): String = assembleConfig(
        outbounds = listOf(socksOutbound("proxy", "127.0.0.1", port)),
        finalTag = "proxy",
        mixedPort = mixedPort,
        clashPort = clashPort,
        dnsServer = dnsServer,
        tunMtu = tunMtu,
        tunStack = tunStack,
        sniffing = sniffing,
    )

    fun buildSmartConfig(
        outbounds: List<JSONObject>,
        finalTag: String,
        appRoutes: List<Pair<List<String>, String>> = emptyList(),
        excludePackages: List<String> = emptyList(),
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "gvisor",
        sniffing: Boolean = false,
        helperRoutes: List<Pair<Int, String>> = emptyList(),
    ): String = assembleConfig(
        outbounds = outbounds,
        finalTag = finalTag,
        mixedPort = mixedPort,
        clashPort = clashPort,
        dnsServer = dnsServer,
        tunMtu = tunMtu,
        tunStack = tunStack,
        sniffing = sniffing,
        helperRoutes = helperRoutes,
        appRoutes = appRoutes,
        excludePackages = excludePackages,
    )

    fun assembleConfig(
        outbounds: List<JSONObject>,
        finalTag: String,
        mixedPort: Int = 18080,
        clashPort: Int = 9090,
        dnsServer: String = "",
        tunMtu: Int = 0,
        tunStack: String = "mixed",
        sniffing: Boolean = false,
        helperRoutes: List<Pair<Int, String>> = emptyList(),
        appRoutes: List<Pair<List<String>, String>> = emptyList(),
        excludePackages: List<String> = emptyList(),
    ): String {
        val tunInbound = JSONObject()
            .put("type", "tun")
            .put("tag", "tun-in")
            .put("interface_name", "singtun0")
            .put("address", JSONArray().put("172.19.0.1/30"))
            .put("auto_route", true)
            .put("strict_route", false)
            .put("stack", if (tunStack in listOf("system", "gvisor", "mixed")) tunStack else "mixed")
        if (tunMtu > 0) {
            tunInbound.put("mtu", tunMtu)
        }
        val cleanExcludes = excludePackages.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (cleanExcludes.isNotEmpty()) {
            tunInbound.put("exclude_package", JSONArray(cleanExcludes))
        }

        val mixedInbound = JSONObject()
            .put("type", "mixed")
            .put("tag", "mixed-in")
            .put("listen", "127.0.0.1")
            .put("listen_port", mixedPort)

        val dnsServers = JSONArray()
        val dnsRules = JSONArray()
        val remoteDetour = when {
            finalTag.isNotEmpty() && finalTag != "direct" -> finalTag
            appRoutes.isNotEmpty() -> appRoutes.first().second
            else -> ""
        }
        if (remoteDetour.isNotEmpty()) {
            dnsServers.put(remoteDohServer(dnsServer, remoteDetour, "remote"))
        }
        dnsServers.put(JSONObject().put("type", "local").put("tag", "local"))

        // Per-app DNS routing: each app group resolves DNS through its own
        // assigned outbound tunnel (prevents ISP DNS poisoning when default is
        // `direct` and keeps Telegram/YouTube/AI DNS aligned with their exit).
        val dnsTagByOutbound = HashMap<String, String>()
        for ((packages, targetTag) in appRoutes) {
            val cleanPkgs = packages.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (cleanPkgs.isEmpty() || targetTag.isBlank() || targetTag == "direct") continue
            val dnsTag = dnsTagByOutbound.getOrPut(targetTag) {
                if (targetTag == remoteDetour) {
                    "remote"
                } else {
                    val created = "dns_$targetTag"
                    dnsServers.put(remoteDohServer(dnsServer, targetTag, created))
                    created
                }
            }
            dnsRules.put(
                JSONObject()
                    .put("package_name", JSONArray(cleanPkgs))
                    .put("server", dnsTag),
            )
        }

        val dnsObj = JSONObject()
            .put("servers", dnsServers)
            .put("final", if (remoteDetour.isNotEmpty()) "remote" else "local")
            .put("strategy", "prefer_ipv4")
            .apply {
                if (dnsRules.length() > 0) put("rules", dnsRules)
            }

        val allOutbounds = JSONArray()
        for (o in outbounds) allOutbounds.put(o)
        allOutbounds.put(JSONObject().put("type", "direct").put("tag", "direct"))

        val finalIsSocks = outbounds.any {
            it.optString("tag") == finalTag && it.optString("type") == "socks"
        }
        val rules = JSONArray()
        // Embedded prefix helper inbounds (e.g. Proton's WireGuard UDP over a
        // VLESS prefix): traffic arriving on the helper SOCKS5 port is routed
        // to the prefix's final outbound, while all other traffic follows the
        // normal chain final outbound.
        val inbounds = JSONArray().put(tunInbound).put(mixedInbound)
        for ((port, targetTag) in helperRoutes) {
            val tag = "helper-in-$port"
            inbounds.put(
                JSONObject()
                    .put("type", "socks")
                    .put("tag", tag)
                    .put("listen", "127.0.0.1")
                    .put("listen_port", port),
            )
            rules.put(
                JSONObject()
                    .put("inbound", JSONArray().put(tag))
                    .put("outbound", targetTag),
            )
        }
        // A blanket "sniff" rule rewrites the upstream destination from IP to
        // the sniffed hostname, which breaks SOCKS-based final outbounds
        // (Aether / Psiphon) and their internal DNS handling. Keep full
        // sniffing opt-in, skip it for SOCKS finals, and sniff only DNS on
        // port 53 so hijack-dns still catches system resolver queries
        // (Telegram, YouTube, ...) when sniffing is off.
        if (sniffing && !finalIsSocks) {
            rules.put(JSONObject().put("action", "sniff"))
        }
        rules.put(JSONObject().put("port", 53).put("action", "sniff"))
        rules.put(JSONObject().put("protocol", "dns").put("action", "hijack-dns"))
        for ((packages, targetTag) in appRoutes) {
            val cleanPkgs = packages.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
            if (cleanPkgs.isEmpty() || targetTag.isBlank()) continue
            rules.put(
                JSONObject()
                    .put("package_name", JSONArray(cleanPkgs))
                    .put("outbound", targetTag),
            )
        }

        val config = JSONObject()
            .put("log", JSONObject().put("level", "info").put("timestamp", true))
            .put("dns", dnsObj)
            .put("inbounds", inbounds)
            .put("outbounds", allOutbounds)
            .put(
                "route",
                JSONObject()
                    .put("final", finalTag)
                    .put("auto_detect_interface", true)
                    .put("default_domain_resolver", "local")
                    .put("rules", rules),
            )
            .put(
                "experimental",
                JSONObject().put(
                    "clash_api",
                    JSONObject().put("external_controller", "127.0.0.1:$clashPort"),
                ),
            )
        return config.toString()
    }

    private fun remoteDohServer(dnsUrl: String, finalTag: String, tag: String = "remote"): JSONObject {
        val raw = dnsUrl.trim().ifEmpty { "https://1.1.1.1/dns-query" }
        val withoutScheme = raw.removePrefix("https://").removePrefix("http://")
        val slashIdx = withoutScheme.indexOf('/')
        val authority = if (slashIdx >= 0) withoutScheme.substring(0, slashIdx) else withoutScheme
        val path = if (slashIdx >= 0) withoutScheme.substring(slashIdx) else "/dns-query"
        val colonIdx = authority.lastIndexOf(':')
        val host = if (colonIdx > 0 && !authority.startsWith("[")) authority.substring(0, colonIdx) else authority
        val port = if (colonIdx > 0 && !authority.startsWith("[")) {
            authority.substring(colonIdx + 1).toIntOrNull() ?: 443
        } else 443
        val bare = host.trim('[', ']')
        val isIp = bare.all { it.isDigit() || it == '.' } || bare.contains(':')
        val sni = if (bare == "1.1.1.1") "cloudflare-dns.com" else bare
        return JSONObject()
            .put("type", "https")
            .put("tag", tag)
            .put("server", bare)
            .put("server_port", port)
            .put("path", path)
            .apply {
                if (finalTag.isNotEmpty() && finalTag != "direct") {
                    put("detour", finalTag)
                }
            }
            .put("tls", JSONObject().put("enabled", true).put("server_name", sni))
            .apply {
                if (!isIp) put("domain_resolver", "local")
            }
    }

    fun outboundFromUri(uri: String, tag: String = "proxy"): JSONObject = when {
        uri.startsWith("vless://") -> vlessOutbound(uri, tag)
        uri.startsWith("trojan://") -> trojanOutbound(uri, tag)
        uri.startsWith("hysteria2://") || uri.startsWith("hy2://") -> hysteria2Outbound(uri, tag)
        uri.startsWith("tuic://") -> tuicOutbound(uri, tag)
        uri.startsWith("wireguard://") || uri.startsWith("wg://") -> wireguardOutbound(uri, tag)
        uri.startsWith("vmess://") -> vmessOutbound(uri, tag)
        uri.startsWith("ss://") -> shadowsocksOutbound(uri, tag)
        uri.startsWith("socks://") || uri.startsWith("socks5://") -> {
            val p = parse(uri)
            socksOutbound(tag, p.host, p.port, p.userinfo, p.password)
        }
        else -> throw IllegalArgumentException("unsupported scheme in link: ${uri.take(16)}…")
    }

    private data class Parsed(
        val userinfo: String,
        val password: String,
        val host: String,
        val port: Int,
        val query: Map<String, String>,
    )

    private fun parse(uri: String): Parsed {
        val afterScheme = uri.substringAfter("://")
        val noFragment = afterScheme.substringBefore("#")
        val authority = noFragment.substringBefore("?")
        val queryString = noFragment.substringAfter("?", "")
        val query = queryString.split("&").mapNotNull { pair ->
            val kv = pair.split("=", limit = 2)
            if (kv.size == 2) kv[0] to decode(kv[1]) else null
        }.toMap()

        val at = authority.lastIndexOf("@")
        val userinfoRaw = if (at >= 0) authority.substring(0, at) else ""
        val hostPort = if (at >= 0) authority.substring(at + 1) else authority
        val (host, port) = if (hostPort.startsWith("[")) {
            val close = hostPort.indexOf(']')
            val h = if (close > 0) hostPort.substring(1, close) else hostPort
            val pStr = if (close > 0 && close + 2 <= hostPort.length && hostPort[close + 1] == ':') {
                hostPort.substring(close + 2)
            } else ""
            h to (pStr.toIntOrNull() ?: 443)
        } else {
            val colon = hostPort.lastIndexOf(":")
            val h = if (colon >= 0) hostPort.substring(0, colon) else hostPort
            val p = if (colon >= 0) hostPort.substring(colon + 1).toIntOrNull() ?: 443 else 443
            h to p
        }

        val userinfoDecoded = decode(userinfoRaw)
        val (user, pass) = if (userinfoDecoded.contains(":")) {
            val parts = userinfoDecoded.split(":", limit = 2)
            parts[0] to parts[1]
        } else {
            userinfoDecoded to ""
        }
        return Parsed(user, pass, host, port, query)
    }

    private fun decode(s: String): String = runCatching {
        // URLDecoder treats '+' as a space (form encoding); URI components use
        // '+' literally (base64, passwords, etc.), so escape it first.
        java.net.URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
    }.getOrDefault(s)

    /** Decodes standard or URL-safe base64, tolerating missing '=' padding. */
    private fun decodeBase64(raw: String): ByteArray {
        val cleaned = raw.trim().replace("\n", "").replace("\r", "")
        val normalized = cleaned.replace('-', '+').replace('_', '/')
        val pad = (4 - normalized.length % 4) % 4
        return Base64.decode(normalized + "=".repeat(pad), Base64.NO_WRAP)
    }

    private fun baseOutbound(type: String, tag: String, p: Parsed): JSONObject = JSONObject()
        .put("type", type)
        .put("tag", tag)
        .put("server", p.host)
        .put("server_port", p.port)

    private fun tlsBlock(p: Parsed, security: String): JSONObject? {
        if (security.isEmpty() || security == "none") return null
        val tls = JSONObject()
            .put("enabled", true)
            .put("server_name", p.query["sni"]?.takeIf { it.isNotEmpty() } ?: p.host)
        val fp = p.query["fp"]
        if (!fp.isNullOrEmpty()) {
            tls.put("utls", JSONObject().put("enabled", true).put("fingerprint", fp))
        }
        val alpn = p.query["alpn"]
        if (!alpn.isNullOrEmpty()) {
            tls.put("alpn", JSONArray(alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }))
        }
        if (security == "reality") {
            tls.put(
                "reality",
                JSONObject()
                    .put("enabled", true)
                    .put("public_key", p.query["pbk"] ?: "")
                    .put("short_id", p.query["sid"] ?: ""),
            )
        }
        if (p.query["allowInsecure"] == "1" || p.query["insecure"] == "1") {
            tls.put("insecure", true)
        }
        return tls
    }

    private fun transportBlock(p: Parsed): JSONObject? {
        val type = p.query["type"] ?: p.query["network"] ?: "tcp"
        return when (type) {
            "ws" -> JSONObject()
                .put("type", "ws")
                .put("path", p.query["path"]?.ifEmpty { "/" } ?: "/")
                .apply {
                    p.query["host"]?.takeIf { it.isNotEmpty() }?.let {
                        put("headers", JSONObject().put("Host", it))
                    }
                }
            "grpc" -> JSONObject()
                .put("type", "grpc")
                .put("service_name", p.query["serviceName"] ?: p.query["sn"] ?: "")
            "http", "h2" -> JSONObject()
                .put("type", "http")
                .put("path", p.query["path"]?.ifEmpty { "/" } ?: "/")
                .apply {
                    p.query["host"]?.takeIf { it.isNotEmpty() }?.let {
                        put("host", JSONArray(it.split(",").map { h -> h.trim() }.filter { h -> h.isNotEmpty() }))
                    }
                }
            else -> null
        }
    }

    private fun vlessOutbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("vless", tag, p).put("uuid", p.userinfo)
        p.query["flow"]?.takeIf { it.isNotEmpty() && it != "none" }?.let { out.put("flow", it) }
        tlsBlock(p, p.query["security"] ?: "none")?.let { out.put("tls", it) }
        transportBlock(p)?.let { out.put("transport", it) }
        return out
    }

    private fun trojanOutbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("trojan", tag, p)
            .put("password", if (p.password.isNotEmpty()) p.password else p.userinfo)
        tlsBlock(p, p.query["security"] ?: "tls")?.let { out.put("tls", it) }
        transportBlock(p)?.let { out.put("transport", it) }
        return out
    }

    private fun hysteria2Outbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("hysteria2", tag, p)
            .put("password", if (p.password.isNotEmpty()) p.password else p.userinfo)
        val tls = tlsBlock(p, "tls") ?: JSONObject().put("enabled", true).put("server_name", p.host)
        if (p.query["insecure"] == "1") tls.put("insecure", true)
        out.put("tls", tls)
        p.query["obfs-password"]?.takeIf { it.isNotEmpty() }?.let {
            out.put("obfs", JSONObject().put("type", "salamander").put("password", it))
        }
        return out
    }

    private fun tuicOutbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("tuic", tag, p)
            .put("uuid", p.userinfo)
            .put("password", p.password)
            .put("congestion_control", p.query["congestion_control"] ?: "bbr")
        val tls = tlsBlock(p, "tls") ?: JSONObject().put("enabled", true).put("server_name", p.host)
        out.put("tls", tls)
        return out
    }

    private fun wireguardOutbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("wireguard", tag, p)
            .put("private_key", p.userinfo)
            .put("peer_public_key", p.query["publickey"] ?: p.query["pbk"] ?: "")
        val addr = p.query["address"]?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
            ?: listOf("172.16.0.2/32")
        out.put("local_address", JSONArray(addr))
        p.query["mtu"]?.toIntOrNull()?.let { out.put("mtu", it) }
        p.query["reserved"]?.takeIf { it.isNotEmpty() }?.let { r ->
            val ints = r.split(",").mapNotNull { it.trim().toIntOrNull() }
            if (ints.isNotEmpty()) out.put("reserved", JSONArray(ints))
        }
        return out
    }

    private fun vmessOutbound(uri: String, tag: String): JSONObject {
        val payload = uri.substringAfter("://").substringBefore("#")
        val json = String(decodeBase64(payload), Charsets.UTF_8)
        val v = JSONObject(json)
        val out = JSONObject()
            .put("type", "vmess")
            .put("tag", tag)
            .put("server", v.optString("add"))
            .put("server_port", v.optString("port").toIntOrNull() ?: 443)
            .put("uuid", v.optString("id"))
            .put("alter_id", v.optString("aid").toIntOrNull() ?: 0)
            .put("security", v.optString("scy").ifEmpty { "auto" })
        if (v.optString("tls") == "tls") {
            val tls = JSONObject()
                .put("enabled", true)
                .put("server_name", v.optString("sni").ifEmpty { v.optString("add") })
            val alpn = v.optString("alpn").split(",").map { it.trim() }.filter { it.isNotEmpty() }
            if (alpn.isNotEmpty()) tls.put("alpn", JSONArray(alpn))
            out.put("tls", tls)
        }
        when (v.optString("net")) {
            "ws" -> {
                val t = JSONObject().put("type", "ws").put("path", v.optString("path").ifEmpty { "/" })
                v.optString("host").takeIf { it.isNotEmpty() }?.let {
                    t.put("headers", JSONObject().put("Host", it))
                }
                out.put("transport", t)
            }
            "grpc" -> {
                out.put(
                    "transport",
                    JSONObject()
                        .put("type", "grpc")
                        .put("service_name", v.optString("path")),
                )
            }
            "h2", "http" -> {
                val t = JSONObject().put("type", "http").put("path", v.optString("path").ifEmpty { "/" })
                val host = v.optString("host").split(",").map { it.trim() }.filter { it.isNotEmpty() }
                if (host.isNotEmpty()) t.put("host", JSONArray(host))
                out.put("transport", t)
            }
        }
        return out
    }

    private fun shadowsocksOutbound(uri: String, tag: String): JSONObject {
        val p = parse(uri)
        val out = baseOutbound("shadowsocks", tag, p)
        val (method, password) = if (p.password.isNotEmpty()) {
            p.userinfo to p.password
        } else {
            val decoded = runCatching {
                String(decodeBase64(p.userinfo), Charsets.UTF_8)
            }.getOrDefault(p.userinfo)
            val parts = decoded.split(":", limit = 2)
            require(parts.size == 2) { "shadowsocks userinfo must be method:password" }
            parts[0] to parts[1]
        }
        return out.put("method", method).put("password", password)
    }
}
