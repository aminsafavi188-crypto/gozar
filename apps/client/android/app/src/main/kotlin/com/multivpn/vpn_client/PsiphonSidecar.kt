package com.multivpn.vpn_client

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Full-featured Psiphon sidecar for Android, mirroring `crates/vpn-core/src/psiphon.rs`.
 *
 * Uses `libpsiphon.so` from `nativeLibraryDir`, supports saved profile options
 * (egress region, custom ports, split tunnel, upstream proxy), parses diagnostic
 * notices for live region/protocol/byte-stats, and exposes logs/server listing.
 */
class PsiphonSidecar(context: Context, port: Int = DEFAULT_PORT) {

    private val appContext = context.applicationContext
    private val dataDir: File = File(appContext.filesDir, "psiphon").apply { mkdirs() }
    @Volatile private var logFile: File = File(dataDir, "psiphon.log")
    @Volatile private var process: Process? = null
    @Volatile var activePort: Int = port
        private set
    @Volatile private var activeProfileId: String? = null
    @Volatile private var startedAtMs: Long = 0L
    @Volatile private var cancelled = false

    /** Human-readable reason for the last failed start(), captured before stop(). */
    @Volatile var lastFailure: String? = null
        private set

    fun binaryFile(): File =
        File(appContext.applicationInfo.nativeLibraryDir, "libpsiphon.so")

    fun binaryAvailable(): Boolean = binaryFile().exists()

    fun running(): Boolean = process?.isAlive == true

    fun cancel() {
        cancelled = true
        stop()
    }

    fun start(
        profileJson: JSONObject? = null,
        overridePort: Int? = null,
        upstreamProxyUrl: String? = null,
    ): Boolean {
        cancelled = false
        lastFailure = null
        stop()
        val binary = binaryFile()
        if (!binary.exists()) {
            val msg = "psiphon binary missing at ${binary.path}"
            lastFailure = msg
            Log.e(TAG, msg)
            return false
        }
        val port = overridePort
            ?: profileJson?.optInt("socks_port", 0)?.takeIf { it > 0 }
            ?: DEFAULT_PORT
        activePort = port
        activeProfileId = profileJson?.optString("id")?.takeIf { it.isNotEmpty() }

        // Chain hops can run multiple Psiphon sidecars; give overridden ports
        // their own config/log files so they don't clobber each other or the
        // standalone instance's psiphon.log that the UI reads.
        val suffix = if (overridePort != null) "-$port" else ""
        logFile = File(dataDir, "psiphon$suffix.log")
        val configFile = File(dataDir, "psiphon$suffix.config.json")
        configFile.writeText(buildConfig(profileJson, port, upstreamProxyUrl).toString())
        val logOut = logFile.apply { if (exists()) delete() }
        val pb = ProcessBuilder(
            binary.absolutePath,
            "-config", configFile.absolutePath,
            "-dataRootDirectory", dataDir.absolutePath,
        )
            .redirectErrorStream(true)
            .redirectOutput(logOut)
        // libpsiphon.so is a static Linux-ABI Go binary, so crypto/x509 needs
        // Android's CA cert directories explicitly via SSL_CERT_DIR.
        val certDirs = listOf(
            "/apex/com.android.conscrypt/cacerts",
            "/system/etc/security/cacerts",
        ).filter { File(it).isDirectory }
        if (certDirs.isNotEmpty()) {
            pb.environment()["SSL_CERT_DIR"] = certDirs.joinToString(":")
        }
        process = pb.start()
        val ok = waitReady(READY_TIMEOUT_MS, port)
        if (ok) {
            startedAtMs = System.currentTimeMillis()
        } else {
            if (lastFailure == null) lastFailure = logTail()
            stop()
        }
        return ok
    }

    fun stop() {
        val p = process ?: return
        process = null
        startedAtMs = 0L
        runCatching { p.destroy() }
        runCatching { p.waitFor(2, TimeUnit.SECONDS) }
        runCatching { if (p.isAlive) p.destroyForcibly() }
    }

    private fun waitReady(timeoutMs: Long, port: Int): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) return false
            val p = process ?: return false
            if (!p.isAlive) {
                val tail = logTail()
                val msg = "psiphon exited early: $tail"
                lastFailure = msg
                Log.e(TAG, msg)
                return false
            }
            if (probeConnect(port)) return true
            Thread.sleep(900)
        }
        val tail = logTail()
        val msg = "psiphon not ready within ${timeoutMs / 1000}s: $tail"
        lastFailure = msg
        Log.e(TAG, msg)
        return false
    }

    private fun probeConnect(port: Int): Boolean = runCatching {
        Socket().use { socket ->
            socket.connect(InetSocketAddress("127.0.0.1", port), 3000)
            socket.soTimeout = 3000
            val out = socket.getOutputStream()
            val input = socket.getInputStream()
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val greeting = ByteArray(2)
            if (readFully(input, greeting) < 2) return false
            if (greeting[0].toInt() != 5 || greeting[1].toInt() != 0) return false
            val host = "www.cloudflare.com".toByteArray(Charsets.US_ASCII)
            val req = ByteArray(5 + host.size + 2)
            req[0] = 5; req[1] = 1; req[2] = 0; req[3] = 3; req[4] = host.size.toByte()
            System.arraycopy(host, 0, req, 5, host.size)
            req[req.size - 2] = 1
            req[req.size - 1] = -69
            out.write(req)
            out.flush()
            val reply = ByteArray(2)
            if (readFully(input, reply) < 2) return false
            (reply[0].toInt() and 0xff) == 5 && (reply[1].toInt() and 0xff) == 0
        }
    }.getOrDefault(false)

    private fun readFully(input: java.io.InputStream, buf: ByteArray): Int {
        var total = 0
        while (total < buf.size) {
            val n = input.read(buf, total, buf.size - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    fun logTail(): String = runCatching {
        if (!logFile.exists()) return "no log"
        logFile.readLines().takeLast(4).joinToString(" | ")
    }.getOrDefault("no log")

    fun logsText(): String = runCatching {
        if (!logFile.exists()) return ""
        val text = logFile.readText()
        if (text.length > 64_000) text.takeLast(64_000) else text
    }.getOrDefault("")

    fun infoMap(): Map<String, Any?> {
        val alive = running()
        var connected = false
        var region = ""
        var protocol = ""
        var deltaSent = 0L
        var deltaRecv = 0L
        var totalSent = -1L
        var totalRecv = -1L
        val regions = linkedSetOf<String>()

        if (logFile.exists()) {
            val tail = runCatching { logFile.readLines().takeLast(800) }.getOrDefault(emptyList())
            for (line in tail) {
                val obj = runCatching { JSONObject(line) }.getOrNull() ?: continue
                val nType = obj.optString("noticeType")
                val data = obj.optJSONObject("data") ?: continue
                when (nType) {
                    "ActiveTunnel" -> {
                        connected = true
                        val p = data.optString("protocol")
                        if (p.isNotEmpty()) protocol = p
                    }
                    "Tunnels" -> {
                        val count = data.optInt("count", -1)
                        if (count == 0) connected = false else if (count > 0) connected = true
                    }
                    "ConnectedServerRegion" -> {
                        val r = data.optString("serverRegion").ifEmpty { data.optString("region") }
                        if (r.isNotEmpty()) region = r
                    }
                    "AvailableEgressRegions" -> {
                        val arr = data.optJSONArray("regions")
                        if (arr != null) {
                            for (i in 0 until arr.length()) {
                                val r = arr.optString(i)
                                if (r.isNotEmpty()) regions.add(r)
                            }
                        }
                    }
                    "BytesTransferred" -> {
                        deltaSent += data.optLong("sent", 0L)
                        deltaRecv += data.optLong("received", 0L)
                    }
                    "TotalBytesTransferred" -> {
                        totalSent = data.optLong("sent", totalSent)
                        totalRecv = data.optLong("received", totalRecv)
                    }
                }
            }
        }
        val sentBytes = if (totalSent >= 0L) totalSent else deltaSent
        val recvBytes = if (totalRecv >= 0L) totalRecv else deltaRecv
        val status = when {
            alive && connected -> "connected"
            alive -> "connecting"
            else -> "disconnected"
        }
        val uptime = if (alive && startedAtMs > 0L) {
            ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
        } else 0L

        return mapOf(
            "ok" to true,
            "status" to status,
            "active_profile" to activeProfileId,
            "region" to region,
            "protocol" to protocol,
            "sent_bytes" to sentBytes,
            "received_bytes" to recvBytes,
            "uptime_secs" to uptime,
            "regions" to regions.toList(),
        )
    }

    fun serversList(): List<Map<String, Any?>> {
        val remoteList = File(dataDir, "psiphon.remote_server_list")
        val fallbackList = File(dataDir, "remote_server_list")
        val src = when {
            remoteList.exists() -> remoteList
            fallbackList.exists() -> fallbackList
            else -> return emptyList()
        }
        val text = runCatching { src.readText() }.getOrDefault("")
        val out = mutableListOf<Map<String, Any?>>()
        var idx = 0
        for (line in text.lines()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            runCatching {
                val decoded = String(Base64.decode(trimmed, Base64.DEFAULT), Charsets.UTF_8)
                val obj = JSONObject(decoded)
                out.add(
                    mapOf(
                        "tag" to obj.optString("ipAddress").ifEmpty { "srv-$idx" },
                        "region" to obj.optString("region"),
                        "capabilities" to obj.optJSONArray("capabilities")?.let { arr ->
                            List(arr.length()) { i -> arr.optString(i) }
                        }.orEmpty(),
                    ),
                )
                idx++
            }
            if (out.size >= 250) break
        }
        return out
    }

    /**
     * The Go binary is built for Linux and cannot read Android's DNS config
     * (`/etc/resolv.conf` does not exist). Query Android's real per-network DNS
     * servers through ConnectivityManager instead, skipping any VPN network so
     * a third-party VPN's fake-IP DNS cannot poison Psiphon's bootstrap.
     */
    private fun systemDnsServers(): List<String> {
        val cm = appContext.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        val ipv4 = LinkedHashSet<String>()
        val ipv6 = LinkedHashSet<String>()

        fun addFrom(lp: LinkProperties?) {
            lp?.dnsServers?.forEach { addr ->
                if (addr.isLoopbackAddress || addr.isAnyLocalAddress || addr.isMulticastAddress) return@forEach
                if (addr is Inet6Address && addr.isLinkLocalAddress) return@forEach
                val clean = (addr.hostAddress ?: return@forEach).substringBefore('%')
                if (clean.isEmpty()) return@forEach
                if (addr is Inet4Address) ipv4.add(clean) else ipv6.add(clean)
            }
        }

        val networks = runCatching { cm.allNetworks }.getOrNull() ?: emptyArray()
        val active = cm.activeNetwork
        val ordered = networks.sortedBy { if (it == active) 0 else 1 }
        for (net in ordered) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            addFrom(runCatching { cm.getLinkProperties(net) }.getOrNull())
        }
        if (ipv4.isEmpty() && ipv6.isEmpty()) {
            // Fall back to the active network even if it is a VPN or lacks the
            // INTERNET capability in the snapshot.
            addFrom(runCatching { cm.getLinkProperties(active) }.getOrNull())
        }
        return (ipv4 + ipv6).toList()
    }

    private fun buildConfig(
        p: JSONObject?,
        socksPort: Int,
        upstreamProxyUrl: String? = null,
    ): JSONObject {
        val encodedUrl = Base64.encodeToString(
            SERVER_LIST_URL.toByteArray(Charsets.UTF_8),
            Base64.NO_WRAP,
        )
        val dnsServers = systemDnsServers().ifEmpty { PUBLIC_DNS_SERVERS }
        val cfg = JSONObject()
            .put("PropagationChannelId", PROPAGATION_CHANNEL_ID)
            .put("SponsorId", SPONSOR_ID)
            .put("ClientPlatform", "Android_multivpn")
            .put("ClientVersion", "1")
            .put(
                "RemoteServerListURLs",
                JSONArray().put(JSONObject().put("URL", encodedUrl)),
            )
            .put("RemoteServerListSignaturePublicKey", SERVER_LIST_SIGNATURE_KEY)
            .put("DataRootDirectory", dataDir.absolutePath)
            .put("EmitDiagnosticNotices", true)
            .put("EmitBytesTransferred", true)
            .put("EmitServerAlerts", true)
            .put("InproxyTunnelProtocolPreferProbability", 0.0)
            .put("InproxyTunnelProtocolSelectionProbability", 0.0)
            // Static Go binaries on Android lack /etc/resolv.conf (Go defaults
            // to 127.0.0.1:53). Feed Android's system DNS servers as the
            // preferred alternate resolver so bootstrap and tactics lookups
            // succeed without relying on often-blocked public UDP DNS.
            .put("DNSResolverAlternateServers", JSONArray(dnsServers))
            .put("DNSResolverPreferredAlternateServers", JSONArray(dnsServers))
            .put("DNSResolverPreferAlternateServerProbability", 1.0)

        if (p?.optBoolean("disable_local_socks", false) != true) {
            cfg.put("LocalSocksProxyPort", socksPort)
        }
        val httpPort = p?.optInt("http_port", 0) ?: 0
        if (httpPort > 0) {
            cfg.put("LocalHttpProxyPort", httpPort)
        } else {
            cfg.put("DisableLocalHTTPProxy", true)
        }
        p?.optString("egress_region")?.trim()?.takeIf { it.isNotEmpty() }?.let {
            cfg.put("EgressRegion", it.uppercase())
        }
        if (p?.optBoolean("split_tunnel_own_region", false) == true) {
            cfg.put("SplitTunnelOwnRegion", true)
        }
        p?.optString("split_tunnel_regions")?.trim()?.takeIf { it.isNotEmpty() }?.let { list ->
            val arr = JSONArray(list.split(",").map { it.trim().uppercase() }.filter { it.isNotEmpty() })
            if (arr.length() > 0) cfg.put("SplitTunnelRegions", arr)
        }
        val upstream = upstreamProxyUrl?.trim()?.takeIf { it.isNotEmpty() }
            ?: p?.optString("upstream_proxy_url")?.trim()?.takeIf { it.isNotEmpty() }
        if (upstream != null) {
            cfg.put("UpstreamProxyURL", upstream)
        }
        p?.optString("tunnel_protocols")?.trim()?.takeIf { it.isNotEmpty() }?.let { list ->
            val arr = JSONArray(list.split(",").map { it.trim() }.filter { it.isNotEmpty() })
            if (arr.length() > 0) cfg.put("LimitTunnelProtocols", arr)
        }
        p?.optInt("tunnel_pool_size", 0)?.takeIf { it > 0 }?.let {
            cfg.put("TunnelPoolSize", it)
        }
        p?.optInt("connection_worker_pool_size", 0)?.takeIf { it > 0 }?.let {
            cfg.put("ConnectionWorkerPoolSize", it)
        }
        p?.optInt("establish_timeout_secs", 0)?.takeIf { it > 0 }?.let {
            cfg.put("EstablishTunnelTimeoutSeconds", it)
        }
        p?.optInt("establish_pause_secs", 0)?.takeIf { it > 0 }?.let {
            cfg.put("EstablishTunnelPausePeriodSeconds", it)
        }
        p?.optDouble("network_latency_multiplier", 0.0)?.takeIf { it >= 1.0 }?.let {
            cfg.put("NetworkLatencyMultiplier", it)
        }
        if (p?.optBoolean("limit_cpu_threads", false) == true) {
            cfg.put("LimitCPUThreads", true)
        }
        return cfg
    }

    companion object {
        private const val TAG = "PsiphonSidecar"
        const val DEFAULT_PORT = 1080
        private const val READY_TIMEOUT_MS = 180_000L

        private val PUBLIC_DNS_SERVERS = listOf("1.1.1.1", "8.8.8.8", "9.9.9.9")

        private const val PROPAGATION_CHANNEL_ID = "FFFFFFFFFFFFFFFF"
        private const val SPONSOR_ID = "FFFFFFFFFFFFFFFF"
        private const val SERVER_LIST_URL =
            "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed"
        private const val SERVER_LIST_SIGNATURE_KEY =
            "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH" +
                "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5" +
                "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot" +
                "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6" +
                "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G" +
                "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O" +
                "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8" +
                "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz" +
                "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal" +
                "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
    }
}
