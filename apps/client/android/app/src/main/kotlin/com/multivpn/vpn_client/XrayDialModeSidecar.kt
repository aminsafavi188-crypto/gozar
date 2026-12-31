package com.multivpn.vpn_client

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLDecoder
import java.util.concurrent.TimeUnit

/**
 * Lightweight Xray-core sidecar (patterniha/Xray-core fork) with two modes:
 *
 * 1. [start] — applies PattNG's `streamSettings.sockopt.dialMode`
 *    (e.g. `Decoy222.auto.chatgpt.com`, `oob.0`, `ttl.10`) to a freedom
 *    outbound, used as a local SOCKS5 upstream for Aether/Proton/chains.
 * 2. [startUri] — runs a complete VLESS profile (including fork-only
 *    features used by Patterniha configs: `dialMode`, `finalmask`/`fm`
 *    fragmentation, `xhttp` transport, `fp=unsafe`, TLS `cs` cipher suites)
 *    as a local SOCKS5 proxy that sing-box's TUN then routes through.
 *
 * Runs `libxray.so` (patched `patterniha/Xray-core` arm64 binary) as a
 * standalone child process so it never conflicts with `liblantern.aar`'s
 * bundled `go.Seq` / `libgojni.so`.
 */
class XrayDialModeSidecar(private val context: Context) {

    private val appContext = context.applicationContext
    @Volatile private var process: Process? = null
    @Volatile var activePort: Int = DEFAULT_PORT
        private set
    @Volatile var activeDialMode: String? = null
        private set
    @Volatile private var cancelled = false

    private val dataDir: File = File(appContext.filesDir, "xray").apply { mkdirs() }
    @Volatile private var currentLogFile: File? = null

    fun binaryFile(): File =
        File(appContext.applicationInfo.nativeLibraryDir, "libxray.so")

    fun binaryAvailable(): Boolean = binaryFile().exists()

    fun running(): Boolean = process?.isAlive == true

    fun cancel() {
        cancelled = true
        stop()
    }

    fun start(dialMode: String, port: Int = DEFAULT_PORT): Int {
        val mode = dialMode.trim()
        require(mode.isNotEmpty()) { "dialMode cannot be empty" }
        val started = launch(
            config = buildConfig(mode, port),
            port = port,
            configFileName = "dialmode-$port.json",
            logFileName = "xray-$port.log",
        )
        activeDialMode = mode
        return started
    }

    fun startUri(uri: String, port: Int = DEFAULT_PORT): Int {
        val trimmed = uri.trim()
        require(trimmed.isNotEmpty()) { "profile URI cannot be empty" }
        return launch(
            config = buildProfileConfig(trimmed, port),
            port = port,
            configFileName = "profile-$port.json",
            logFileName = "xray-profile-$port.log",
        )
    }

    private fun launch(
        config: JSONObject,
        port: Int,
        configFileName: String,
        logFileName: String,
    ): Int {
        cancelled = false
        stop()

        val binary = binaryFile()
        if (!binary.exists()) {
            throw IllegalStateException("Xray binary missing on Android (${binary.path})")
        }

        activePort = port
        // Per-port files let several dialMode sidecars coexist (e.g. two
        // spoofed hops or a spoofed Aether entry alongside a spoofed chain).
        val configFile = File(dataDir, configFileName)
        val logFile = File(dataDir, logFileName)
        currentLogFile = logFile
        configFile.writeText(config.toString())
        runCatching { if (logFile.exists()) logFile.delete() }

        val pb = ProcessBuilder(
            binary.absolutePath,
            "run",
            "-c",
            configFile.absolutePath,
        )
            .directory(dataDir)
            .redirectErrorStream(true)
        pb.environment()["XRAY_LOCATION_ASSET"] = dataDir.absolutePath

        val proc = pb.start()
        process = proc
        Thread {
            runCatching {
                java.io.FileOutputStream(logFile, false).bufferedWriter().use { out ->
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            out.write(line)
                            out.newLine()
                            out.flush()
                            Log.i("XrayProc", line)
                        }
                    }
                }
            }
        }.apply { isDaemon = true }.start()

        val deadline = System.currentTimeMillis() + READY_TIMEOUT_MS
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) {
                stop()
                throw IllegalStateException("connection cancelled")
            }
            if (!proc.isAlive) {
                val tail = logTail()
                stop()
                throw IllegalStateException("xray exited (${proc.exitValue()}): $tail")
            }
            if (probeSocks5(port)) {
                Log.i(TAG, "Xray sidecar ready on 127.0.0.1:$port (${activeDialMode ?: "profile"})")
                return port
            }
            Thread.sleep(200)
        }
        val tail = logTail()
        stop()
        throw IllegalStateException("xray sidecar timeout after ${READY_TIMEOUT_MS / 1000}s: $tail")
    }

    fun stop() {
        val p = process ?: return
        process = null
        activeDialMode = null
        runCatching { p.destroy() }
        runCatching { p.waitFor(2, TimeUnit.SECONDS) }
        runCatching { if (p.isAlive) p.destroyForcibly() }
    }

    fun logTail(): String {
        val f = currentLogFile ?: return "no log"
        return runCatching {
            if (!f.exists()) "no log"
            else f.readLines().takeLast(4).joinToString(" | ")
        }.getOrDefault("no log")
    }

    private fun probeSocks5(port: Int): Boolean = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 350)
            s.soTimeout = 350
            s.getOutputStream().apply {
                write(byteArrayOf(5, 1, 0))
                flush()
            }
            val buf = ByteArray(2)
            val inp = s.getInputStream()
            var off = 0
            while (off < buf.size) {
                val n = inp.read(buf, off, buf.size - off)
                if (n < 0) break
                off += n
            }
            off == 2 && (buf[0].toInt() and 0xff) == 5 && (buf[1].toInt() and 0xff) == 0
        }
    }.getOrDefault(false)

    companion object {
        private const val TAG = "XrayDialModeSidecar"
        const val DEFAULT_PORT = 18195
        private const val READY_TIMEOUT_MS = 10_000L

        fun buildConfig(dialMode: String, port: Int): JSONObject {
            val sockopt = JSONObject().put("dialMode", dialMode.trim())
            val inbound = JSONObject()
                .put("tag", "socks-in")
                .put("listen", "127.0.0.1")
                .put("port", port)
                .put("protocol", "socks")
                .put(
                    "settings",
                    JSONObject()
                        .put("auth", "noauth")
                        .put("udp", true),
                )
            val outbound = JSONObject()
                .put("tag", "direct")
                .put("protocol", "freedom")
                .put("settings", JSONObject())
                .put("streamSettings", JSONObject().put("sockopt", sockopt))
            val rule = JSONObject()
                .put("type", "field")
                .put("outboundTag", "direct")
                .put("network", "tcp,udp")
            return JSONObject()
                .put("log", JSONObject().put("loglevel", "warning"))
                .put("inbounds", JSONArray().put(inbound))
                .put("outbounds", JSONArray().put(outbound))
                .put(
                    "routing",
                    JSONObject()
                        .put("domainStrategy", "AsIs")
                        .put("rules", JSONArray().put(rule)),
                )
        }

        /**
         * True when the link relies on patched-Xray features sing-box cannot
         * express: `dialMode`, `fm` (finalmask F&F), `xhttp` transport,
         * `fp=unsafe`, TLS cipher-suite list (`cs`), or TCP `headerType`.
         */
        fun uriNeedsXrayProfile(uri: String): Boolean {
            val u = uri.trim()
            if (!u.startsWith("vless://", ignoreCase = true)) return false
            val q = queryOf(u)
            if (!q["dialMode"].isNullOrBlank()) return true
            if (!q["fm"].isNullOrBlank()) return true
            if (q["type"]?.lowercase() == "xhttp") return true
            if (q["fp"]?.lowercase() == "unsafe") return true
            if (!q["cs"].isNullOrBlank()) return true
            val ht = q["headerType"]
            if (!ht.isNullOrBlank() && ht.lowercase() != "none") return true
            return false
        }

        private fun decodeQueryValue(s: String): String = runCatching {
            URLDecoder.decode(s.replace("+", "%2B"), "UTF-8")
        }.getOrDefault(s)

        private fun queryOf(uri: String): Map<String, String> {
            val noFragment = uri.substringBefore("#")
            val query = noFragment.substringAfter("?", "")
            if (query.isEmpty()) return emptyMap()
            val out = LinkedHashMap<String, String>()
            for (pair in query.split("&")) {
                val kv = pair.split("=", limit = 2)
                if (kv.size == 2) out[kv[0]] = decodeQueryValue(kv[1])
            }
            return out
        }

        private data class ProfileUri(
            val host: String,
            val port: Int,
            val uuid: String,
            val query: Map<String, String>,
        )

        private fun parseProfileUri(uri: String): ProfileUri {
            val afterScheme = uri.substringAfter("://")
            val noFragment = afterScheme.substringBefore("#")
            val authority = noFragment.substringBefore("?")
            val at = authority.lastIndexOf("@")
            val userinfoRaw = if (at >= 0) authority.substring(0, at) else ""
            val hostPort = if (at >= 0) authority.substring(at + 1) else authority
            val (host, port) = if (hostPort.startsWith("[")) {
                val close = hostPort.indexOf(']')
                val h = if (close > 0) hostPort.substring(1, close) else hostPort.trim('[', ']')
                val pStr = if (close > 0 && hostPort.getOrNull(close + 1) == ':') {
                    hostPort.substring(close + 2)
                } else {
                    ""
                }
                h to (pStr.toIntOrNull() ?: 443)
            } else {
                val colon = hostPort.lastIndexOf(':')
                if (colon > 0) {
                    hostPort.substring(0, colon) to (hostPort.substring(colon + 1).toIntOrNull() ?: 443)
                } else {
                    hostPort to 443
                }
            }
            return ProfileUri(
                host = host,
                port = port,
                uuid = decodeQueryValue(userinfoRaw),
                query = queryOf(uri),
            )
        }

        fun buildProfileConfig(uri: String, port: Int): JSONObject {
            val p = parseProfileUri(uri)
            val q = p.query
            val network = (q["type"] ?: q["network"] ?: "tcp").lowercase()
            val securityRaw = (q["security"] ?: "none").lowercase()
            val security = if (securityRaw == "tls" || securityRaw == "reality") securityRaw else "none"

            val settings = JSONObject()
                .put("address", p.host)
                .put("port", p.port)
                .put("id", p.uuid)
                .put("encryption", q["encryption"]?.takeIf { it.isNotEmpty() } ?: "none")
            q["flow"]?.takeIf { it.isNotEmpty() && it != "none" }?.let {
                settings.put("flow", it)
            }

            val stream = JSONObject().put("network", network)
            if (security != "none") stream.put("security", security)

            val sni = q["sni"]?.takeIf { it.isNotEmpty() }
                ?: q["host"]?.takeIf { it.isNotEmpty() }
                ?: p.host
            val tls = JSONObject().put("serverName", sni)
            q["fp"]?.takeIf { it.isNotEmpty() }?.let { tls.put("fingerprint", it) }
            q["alpn"]?.takeIf { it.isNotEmpty() }?.let { alpn ->
                tls.put(
                    "alpn",
                    JSONArray(alpn.split(",").map { it.trim() }.filter { it.isNotEmpty() }),
                )
            }
            q["cs"]?.takeIf { it.isNotEmpty() }?.let { tls.put("cipherSuites", it) }
            if (q["allowInsecure"] == "1" || q["insecure"] == "1" || q["allow_insecure"] == "1") {
                tls.put("allowInsecure", true)
            }
            when (security) {
                "tls" -> stream.put("tlsSettings", tls)
                "reality" -> {
                    q["pbk"]?.takeIf { it.isNotEmpty() }?.let { tls.put("publicKey", it) }
                    q["sid"]?.takeIf { it.isNotEmpty() }?.let { tls.put("shortId", it) }
                    (q["spx"] ?: q["spiderX"])?.let { tls.put("spiderX", it) }
                    stream.put("realitySettings", tls)
                }
            }

            when (network) {
                "ws" -> {
                    val ws = JSONObject().put(
                        "path",
                        q["path"]?.takeIf { it.isNotEmpty() } ?: "/",
                    )
                    q["host"]?.takeIf { it.isNotEmpty() }?.let { ws.put("host", it) }
                    stream.put("wsSettings", ws)
                }
                "xhttp", "splithttp" -> {
                    val xhttp = JSONObject().put(
                        "path",
                        q["path"]?.takeIf { it.isNotEmpty() } ?: "/",
                    )
                    q["host"]?.takeIf { it.isNotEmpty() }?.let { xhttp.put("host", it) }
                    q["mode"]?.takeIf { it.isNotEmpty() }?.let { xhttp.put("mode", it) }
                    q["extra"]?.takeIf { it.isNotEmpty() }?.let { raw ->
                        runCatching { xhttp.put("extra", JSONObject(raw)) }
                    }
                    stream.put("xhttpSettings", xhttp)
                }
                "grpc" -> {
                    stream.put(
                        "grpcSettings",
                        JSONObject().put("serviceName", q["serviceName"] ?: q["path"] ?: ""),
                    )
                }
                "http", "h2" -> {
                    val http = JSONObject().put(
                        "path",
                        q["path"]?.takeIf { it.isNotEmpty() } ?: "/",
                    )
                    q["host"]?.takeIf { it.isNotEmpty() }?.let { host ->
                        http.put(
                            "host",
                            JSONArray(host.split(",").map { it.trim() }.filter { it.isNotEmpty() }),
                        )
                    }
                    stream.put("httpSettings", http)
                }
                "tcp" -> {
                    if (q["headerType"] == "http") {
                        val host = q["host"]?.takeIf { it.isNotEmpty() } ?: sni
                        val path = q["path"]?.takeIf { it.isNotEmpty() } ?: "/"
                        val request = JSONObject()
                            .put("version", JSONObject().put("value", "1.1"))
                            .put("method", JSONObject().put("value", "GET"))
                            .put("path", JSONArray().put(path))
                            .put(
                                "headers",
                                JSONObject()
                                    .put("Host", JSONArray().put(host))
                                    .put(
                                        "User-Agent",
                                        JSONArray().put(
                                            "Mozilla/5.0 (Linux; Android 10) AppleWebKit/537.36 " +
                                                "(KHTML, like Gecko) Chrome/126.0 Mobile Safari/537.36",
                                        ),
                                    )
                                    .put("Accept-Encoding", JSONArray().put("gzip, deflate"))
                                    .put("Connection", JSONArray().put("keep-alive"))
                                    .put("Pragma", JSONArray().put("no-cache")),
                            )
                        stream.put(
                            "tcpSettings",
                            JSONObject().put(
                                "header",
                                JSONObject()
                                    .put("type", "http")
                                    .put("request", request),
                            ),
                        )
                    }
                }
            }

            // PattNG fork extensions
            q["dialMode"]?.takeIf { it.isNotEmpty() }?.let { mode ->
                stream.put("sockopt", JSONObject().put("dialMode", mode))
            }
            q["fm"]?.takeIf { it.isNotEmpty() }?.let { raw ->
                runCatching { stream.put("finalmask", JSONObject(raw)) }
                    .onFailure { Log.w(TAG, "Invalid fm JSON ignored", it) }
            }

            val outbound = JSONObject()
                .put("tag", "proxy")
                .put("protocol", "vless")
                .put("settings", settings)
                .put("streamSettings", stream)

            val inbound = JSONObject()
                .put("tag", "socks-in")
                .put("listen", "127.0.0.1")
                .put("port", port)
                .put("protocol", "socks")
                .put("settings", JSONObject().put("auth", "noauth").put("udp", true))

            val rule = JSONObject()
                .put("type", "field")
                .put("inboundTag", JSONArray().put("socks-in"))
                .put("outboundTag", "proxy")

            return JSONObject()
                .put("log", JSONObject().put("loglevel", "warning"))
                .put("inbounds", JSONArray().put(inbound))
                .put("outbounds", JSONArray().put(outbound))
                .put(
                    "routing",
                    JSONObject()
                        .put("domainStrategy", "AsIs")
                        .put("rules", JSONArray().put(rule)),
                )
        }
    }
}
