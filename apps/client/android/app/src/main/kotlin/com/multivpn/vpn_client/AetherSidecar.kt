package com.multivpn.vpn_client

import android.content.Context
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Aether (Cloudflare WARP / MASQUE / WireGuard) sidecar runner for Android.
 *
 * Uses `libaether.so` packed in `jniLibs/<abi>/` and executed from
 * `nativeLibraryDir` (mirroring `crates/vpn-core/src/aether.rs` &
 * `aether_profile.rs`), persisting per-profile WARP identity files under
 * `filesDir/aether/<profileId>/`.
 */
class AetherSidecar(private val context: Context) {

    private val appContext = context.applicationContext
    @Volatile private var process: Process? = null
    @Volatile var activePort: Int = DEFAULT_PORT
        private set
    @Volatile var lastStrategy: String? = null
        private set
    @Volatile private var currentLogFile: File? = null
    @Volatile private var cancelled = false

    /** True while Aether reports an established, validated tunnel (and before it logs a drop). */
    @Volatile var tunnelUp: Boolean = false
        private set
    @Volatile var lastTunnelUpAtMs: Long = 0L
        private set
    @Volatile var lastTunnelDownAtMs: Long = 0L
        private set
    @Volatile var tunnelEndCount: Int = 0
        private set
    @Volatile var lastGateway: String? = null
        private set
    /** True while restarting Aether in-place so the process watchdog won't tear down TUN. */
    @Volatile var restarting: Boolean = false
        private set
    @Volatile private var runGeneration = 0
    @Volatile private var lastActiveProfile: JSONObject? = null
    @Volatile private var lastIdentityDir: File? = null
    @Volatile private var lastLogFileRef: File? = null
    @Volatile private var lastChainedUpstream: String? = null
    @Volatile private var lastStrategyLabel: String? = null

    fun binaryFile(): File =
        File(appContext.applicationInfo.nativeLibraryDir, "libaether.so")

    fun binaryAvailable(): Boolean = binaryFile().exists()

    fun running(): Boolean = process?.isAlive == true

    fun cancel() {
        cancelled = true
        stop()
    }

    fun startProfile(
        profileJson: JSONObject,
        overridePort: Int? = null,
        hintSniCsv: String? = null,
        hintNeedsFragment: Boolean = false,
        hintH2Peer: String? = null,
        hintUdpPeer: String? = null,
        dialModeUpstream: String? = null,
        upstreamProxyUrl: String? = null,
    ): Int {
        cancelled = false
        stop()
        tunnelUp = false
        lastTunnelUpAtMs = 0L
        lastTunnelDownAtMs = 0L
        tunnelEndCount = 0
        lastGateway = null
        val effectiveProfile = when {
            !upstreamProxyUrl.isNullOrBlank() ->
                JSONObject(profileJson.toString()).put("upstream", upstreamProxyUrl.trim())
            !dialModeUpstream.isNullOrBlank() &&
                profileJson.optString("upstream").isBlank() ->
                JSONObject(profileJson.toString()).put("upstream", dialModeUpstream)
            else -> profileJson
        }
        val binary = binaryFile()
        if (!binary.exists()) {
            throw IllegalStateException("Aether binary missing on Android (${binary.path})")
        }
        val profileId = effectiveProfile.optString("id").ifBlank { "default" }
        val identityDir = File(appContext.filesDir, "aether/$profileId").apply { mkdirs() }
        val logFile = File(identityDir, "aether.log")
        currentLogFile = logFile
        lastIdentityDir = identityDir
        lastLogFileRef = logFile
        lastChainedUpstream = upstreamProxyUrl?.trim()?.takeIf { it.isNotEmpty() }

        val bind = effectiveProfile.optString("bind")
        val port = overridePort ?: parseBindPort(bind) ?: DEFAULT_PORT
        activePort = port

        val scan = effectiveProfile.optString("scan").ifBlank { "balanced" }
        val smartFallback = effectiveProfile.optBoolean("smart_fallback", false) || scan == "smart"

        // Chained Aether (e.g. sing-box CF worker -> Aether H2 -> Proton): every
        // gateway probe goes through the prefix SOCKS5 tunnel, which is much
        // slower than a direct probe. Run a single forgiving H2 candidate
        // (noize firewall, turbo scan, cached gateway first) with a longer
        // ready window instead of the tight smart-strategy ladder.
        if (!upstreamProxyUrl.isNullOrBlank()) {
            val chained = JSONObject(effectiveProfile.toString()).apply {
                put("protocol", "masque")
                put("transport", "h2")
                if (optString("noize").isBlank()) put("noize", "firewall")
                put("scan", "turbo")
                put("quick_reconnect", true)
                put("startup_secs", 55)
                put("validate_secs", 10)
            }
            val args = buildArgs(chained, port, identityDir)
            Log.i("AetherSidecar", "Starting [Chained MASQUE/h2] on :$port timeout=${CHAINED_READY_TIMEOUT_MS}ms")
            launchAndWait(binary, args, port, identityDir, logFile, CHAINED_READY_TIMEOUT_MS)
            lastActiveProfile = chained
            lastStrategyLabel = "MASQUE (h2) · via prefix"
            lastStrategy = lastStrategyLabel
            Log.i("AetherSidecar", "Succeeded [Chained MASQUE/h2] on :$port")
            return port
        }

        if (!smartFallback) {
            val args = buildArgs(effectiveProfile, port, identityDir)
            launchAndWait(binary, args, port, identityDir, logFile, READY_TIMEOUT_MS)
            lastActiveProfile = JSONObject(effectiveProfile.toString())
            val proto = effectiveProfile.optString("protocol").ifBlank { "masque" }.uppercase()
            val transport = effectiveProfile.optString("transport").ifBlank { "h3" }
            val opener = effectiveProfile.optString("opener").trim()
            val openerSuffix = if (transport == "h3" && opener.isNotEmpty() && opener != "auto") {
                " · opener: $opener"
            } else ""
            val h2Peer = effectiveProfile.optString("h2_peer").trim()
            val peer = effectiveProfile.optString("peer").trim()
            val portSuffix = if (transport == "h2") {
                val target = h2Peer.ifEmpty { peer }
                val portPart = target.substringAfterLast(':', "").takeIf { it.isNotEmpty() && it != target }
                if (portPart != null) " :$portPart" else ""
            } else ""
            val dialMode = effectiveProfile.optString("dial_mode").trim()
            val dmSuffix = if (dialMode.isNotEmpty() && !dialModeUpstream.isNullOrBlank()) {
                " · $dialMode"
            } else ""
            lastStrategy = "$proto ($transport$portSuffix$openerSuffix$dmSuffix)"
            return port
        }

        val userSni = effectiveProfile.optString("masque_sni").trim()
        val combinedSni = when {
            userSni.isNotEmpty() && !hintSniCsv.isNullOrBlank() -> "$userSni,$hintSniCsv"
            userSni.isNotEmpty() -> userSni
            else -> hintSniCsv?.trim().orEmpty()
        }

        val candidates = mutableListOf<Triple<String, JSONObject, Long>>()

        // 1. Primary strategy enriched with probed SNI / fragment hints.
        // Never force a TLS-only probed peer here: Cloudflare edges answer TLS
        // with ServerHello even when they reject CONNECT-IP with HTTP 400, so
        // Aether's own verified MASQUE/WG scan must pick the gateway.
        val userProto = effectiveProfile.optString("protocol").ifBlank { "masque" }
        val userTransport = effectiveProfile.optString("transport").ifBlank { "h3" }
        val primary = JSONObject(effectiveProfile.toString()).apply {
            if (optString("masque_sni").isBlank() && combinedSni.isNotEmpty()) {
                put("masque_sni", combinedSni)
            }
            if (hintNeedsFragment) put("fragment", true)
            if (optString("noize").isBlank()) {
                put("noize", if (userProto == "wg") "gfw" else "firewall")
            }
            if (userProto == "wg" && optInt("startup_secs", 0) < 44) {
                put("startup_secs", 44)
            }
        }
        candidates.add(
            Triple(
                "Primary ${userProto.uppercase()}/$userTransport",
                primary,
                if (userProto == "wg") 55_000L else if (userTransport == "h3") 35_000L else 18_000L,
            ),
        )

        // 1b. If primary had a forced peer/h2_peer, retry the same transport
        // with auto-scan before switching transports (an unverified probed IP
        // can answer TLS/QUIC yet reject MASQUE CONNECT-IP with 400 / 0x102).
        val hadForced = effectiveProfile.optString("peer").isNotBlank() ||
            effectiveProfile.optString("h2_peer").isNotBlank()
        if (hadForced && userProto == "masque") {
            candidates.add(
                Triple(
                    "Auto-scan ${userProto.uppercase()}/$userTransport",
                    JSONObject(primary.toString()).apply {
                        put("peer", "")
                        put("h2_peer", "")
                        put("scan", "turbo")
                        put("quick_reconnect", false)
                    },
                    22_000L,
                ),
            )
        }

        // 2. Fallback: MASQUE H2 + Fragment (Aether verifies real connect-ip gateways itself).
        if (!(userProto == "masque" && userTransport == "h2")) {
            val hasProbedH2 = !hintH2Peer.isNullOrBlank()
            candidates.add(
                Triple(
                    "Fallback MASQUE H2 + Fragment",
                    JSONObject(effectiveProfile.toString()).apply {
                        put("protocol", "masque")
                        put("transport", "h2")
                        put("scan", if (hasProbedH2) "verified" else "turbo")
                        put("noize", "firewall")
                        put("fragment", true)
                        if (combinedSni.isNotEmpty()) put("masque_sni", combinedSni)
                        put("peer", "")
                        put("h2_peer", "")
                        put("startup_secs", 18)
                        put("validate_secs", 8)
                    },
                    24_000L,
                ),
            )
        }

        // 3. Fallback: WireGuard + GFW noize (full 55s budget so 5-endpoint scan + handshake completes cleanly).
        if (userProto != "wg") {
            candidates.add(
                Triple(
                    "Fallback WireGuard (gfw noize)",
                    JSONObject(effectiveProfile.toString()).apply {
                        put("protocol", "wg")
                        put("noize", "gfw")
                        put("scan", "balanced")
                        put("peer", "")
                        put("quick_reconnect", false)
                        put("startup_secs", 46)
                        put("validate_secs", 8)
                    },
                    55_000L,
                ),
            )
        }

        // 4. Final fallback: MASQUE H2 ECH auto + turbo for deep TLS/SNI inspection networks.
        candidates.add(
            Triple(
                "Fallback MASQUE H2 (ECH/turbo)",
                JSONObject(effectiveProfile.toString()).apply {
                    put("protocol", "masque")
                    put("transport", "h2")
                    put("scan", "turbo")
                    put("noize", "firewall")
                    put("fragment", true)
                    put("quick_reconnect", false)
                    put("peer", "")
                    put("ech", "auto")
                    if (combinedSni.isNotEmpty()) put("masque_sni", combinedSni)
                    put("startup_secs", 24)
                },
                26_000L,
            ),
        )

        val errors = mutableListOf<String>()
        for ((label, cand, timeoutMs) in candidates) {
            if (cancelled) throw IllegalStateException("connection cancelled")
            try {
                val args = buildArgs(cand, port, identityDir)
                Log.i("AetherSidecar", "Starting [$label] on :$port timeout=${timeoutMs}ms")
                launchAndWait(binary, args, port, identityDir, logFile, timeoutMs)
                lastActiveProfile = JSONObject(cand.toString())
                lastStrategyLabel = "$label (${cand.optString("masque_sni").ifBlank { "default SNI" }})"
                lastStrategy = lastStrategyLabel
                Log.i("AetherSidecar", "Succeeded [$label] on :$port")
                return port
            } catch (e: Exception) {
                Log.w("AetherSidecar", "Strategy [$label] failed: ${e.message}")
                errors.add("$label: ${e.message}")
                stop()
            }
        }
        throw IllegalStateException("all Aether smart strategies failed: ${errors.joinToString(" | ")}")
    }

    private fun launchAndWait(
        binary: File,
        args: List<String>,
        port: Int,
        workDir: File,
        logFile: File,
        timeoutMs: Long,
    ) {
        val gen = ++runGeneration
        stop()
        runCatching { if (logFile.exists()) logFile.delete() }
        val proc = ProcessBuilder(listOf(binary.absolutePath) + args)
            .directory(workDir)
            .redirectErrorStream(true)
            .start()
        process = proc
        Thread {
            runCatching {
                java.io.FileOutputStream(logFile, false).bufferedWriter().use { out ->
                    proc.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            out.write(line)
                            out.newLine()
                            out.flush()
                            Log.i("AetherProc", line)
                            if (gen == runGeneration) observeLine(line)
                        }
                    }
                }
            }
        }.apply { isDaemon = true }.start()

        val hasForcedPeer = args.contains("--peer") || args.contains("--h2-peer")
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (cancelled) {
                stop()
                throw IllegalStateException("connection cancelled")
            }
            if (!proc.isAlive) {
                val tail = logTail()
                throw IllegalStateException("aether exited (${proc.exitValue()}): $tail")
            }
            if (probeSocks5(port)) {
                if (gen == runGeneration) {
                    tunnelUp = true
                    lastTunnelUpAtMs = System.currentTimeMillis()
                    lastTunnelDownAtMs = 0L
                }
                return
            }
            // Fail fast when a forced peer repeatedly rejects MASQUE connect-ip
            // (HTTP 400/403 on H2, or H3 0x102 / exit before validation on H3)
            // instead of burning the entire strategy timeout.
            if (hasForcedPeer) {
                val recent = logRecentText()
                val badH2 = Regex("connect-ip status: 40[03]").findAll(recent).count() >= 2
                val badH3 = Regex("code=0x102|tunnel exited before validation")
                    .findAll(recent).count() >= 2
                if (badH2 || badH3) {
                    val tail = logTail()
                    stop()
                    val reason = if (badH2) {
                        "peer rejected MASQUE connect-ip (HTTP 400/403)"
                    } else {
                        "peer rejected MASQUE H3 connect-ip (0x102)"
                    }
                    throw IllegalStateException("$reason: $tail")
                }
            }
            Thread.sleep(300)
        }
        val tail = logTail()
        stop()
        throw IllegalStateException("aether timeout after ${timeoutMs / 1000}s: $tail")
    }

    fun stop() {
        val p = process ?: return
        process = null
        tunnelUp = false
        runCatching { p.destroy() }
        runCatching { p.waitFor(2, TimeUnit.SECONDS) }
        runCatching { if (p.isAlive) p.destroyForcibly() }
    }

    /** Track tunnel lifecycle lines emitted by libaether (H2 and H3 paths). */
    private fun observeLine(line: String) {
        when {
            line.contains("MASQUE tunnel ended") || line.contains("MASQUE tunnel closed") -> {
                val now = System.currentTimeMillis()
                if (now - lastTunnelDownAtMs > 1000L) {
                    tunnelEndCount += 1
                    Log.w("AetherSidecar", "tunnel down (#$tunnelEndCount): ${line.takeLast(160)}")
                }
                tunnelUp = false
                lastTunnelDownAtMs = now
            }
            line.contains("no PING response") || line.contains("connection is stalled") -> {
                if (tunnelUp) {
                    tunnelUp = false
                    lastTunnelDownAtMs = System.currentTimeMillis()
                }
            }
            line.contains("tunnel validated") || line.contains("socks5 server listening") -> {
                val wasDown = !tunnelUp
                val now = System.currentTimeMillis()
                tunnelUp = true
                lastTunnelUpAtMs = now
                if (wasDown && lastTunnelDownAtMs > 0L) {
                    Log.i("AetherSidecar", "tunnel back after ${now - lastTunnelDownAtMs}ms")
                }
            }
            line.contains("selected MASQUE gateway") -> {
                lastGateway = line.substringAfter("selected MASQUE gateway")
                    .trim()
                    .substringBefore(" (")
                    .substringBefore(" ")
            }
            line.contains("using cloudflare edge") -> {
                lastGateway = line.substringAfter("using cloudflare edge")
                    .trim()
                    .substringBefore(" ")
            }
        }
    }

    /**
     * Restart this Aether sidecar in-place on the same local SOCKS5 port without closing
     * Android's TUN. Clears `identity-lastconn.toml` and disables `--quick-reconnect` on
     * direct profiles so Aether scans for a fresh, healthier gateway instead of clinging
     * to a stalling cached endpoint (and re-applies the profile's own SNI/opener).
     */
    fun restartFresh(): Boolean {
        val baseProfile = lastActiveProfile ?: return false
        val identityDir = lastIdentityDir ?: return false
        val logFile = lastLogFileRef ?: File(identityDir, "aether.log")
        val binary = binaryFile()
        if (!binary.exists() || cancelled) return false
        val port = activePort
        val isChained = !lastChainedUpstream.isNullOrBlank()
        val prevGw = lastGateway ?: "?"
        restarting = true
        return try {
            stop()
            tunnelUp = false
            lastTunnelDownAtMs = System.currentTimeMillis()
            lastGateway = null
            if (!isChained) {
                // Removing lastconn prevents masque.rs from re-adopting a stale gateway/sni/opener.
                runCatching { File(identityDir, "identity-lastconn.toml").delete() }
            }
            val freshProfile = JSONObject(baseProfile.toString()).apply {
                if (!isChained) {
                    put("quick_reconnect", false)
                    put("peer", "")
                    put("h2_peer", "")
                    put("scan", "verified")
                    put("startup_secs", 30)
                    put("validate_secs", 8)
                }
            }
            val timeoutMs = if (isChained) CHAINED_READY_TIMEOUT_MS else 40_000L
            val args = buildArgs(freshProfile, port, identityDir)
            Log.i("AetherSidecar", "Auto-healing in-place (fresh scan, prevGw=$prevGw) on :$port")
            launchAndWait(binary, args, port, identityDir, logFile, timeoutMs)
            Log.i("AetherSidecar", "Auto-heal succeeded on :$port (gw=${lastGateway ?: "?"})")
            true
        } catch (e: Exception) {
            Log.w("AetherSidecar", "Auto-heal restart failed: ${e.message}")
            false
        } finally {
            restarting = false
        }
    }

    /** Mark tunnel healthy after a successful end-to-end probe. */
    fun markHealthy() {
        val wasDown = !tunnelUp
        val now = System.currentTimeMillis()
        tunnelUp = true
        lastTunnelUpAtMs = now
        if (wasDown && lastTunnelDownAtMs > 0L) {
            Log.i("AetherSidecar", "tunnel probe confirmed recovery after ${now - lastTunnelDownAtMs}ms")
        }
    }

    /**
     * End-to-end liveness probe through Aether's local SOCKS5 listener: completes a SOCKS5
     * handshake to 1.1.1.1:80 and sends a tiny HTTP HEAD. Returns false if the tunnel or the
     * listener is blackholed/silent. Doubles as periodic traffic that keeps UDP NAT mappings
     * alive on aggressive carrier gateways.
     */
    fun probeTunnel(timeoutMs: Int = 6000): Boolean {
        if (!running()) return false
        val port = activePort
        if (port <= 0) return false
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", port), 700)
                s.soTimeout = timeoutMs
                s.tcpNoDelay = true
                val out = s.getOutputStream()
                val inp = s.getInputStream()

                out.write(byteArrayOf(5, 1, 0))
                out.flush()
                val greet = ByteArray(2)
                if (!readFully(inp, greet) || greet[0].toInt() != 5 || greet[1].toInt() != 0) {
                    return@use false
                }
                // SOCKS5 CONNECT to 1.1.1.1:80
                out.write(byteArrayOf(5, 1, 0, 1, 1, 1, 1, 1, 0, 80))
                out.flush()
                val hdr = ByteArray(4)
                if (!readFully(inp, hdr) || hdr[0].toInt() != 5 || hdr[1].toInt() != 0) {
                    return@use false
                }
                val extra = when (hdr[3].toInt() and 0xff) {
                    1 -> 6
                    4 -> 18
                    3 -> {
                        val len = inp.read()
                        if (len < 0) return@use false
                        len + 2
                    }
                    else -> return@use false
                }
                if (!readFully(inp, ByteArray(extra))) return@use false
                out.write(
                    "HEAD / HTTP/1.0\r\nHost: one.one.one.one\r\nUser-Agent: gozar-probe\r\n\r\n"
                        .toByteArray()
                )
                out.flush()
                inp.read() >= 0
            }
        }.getOrDefault(false)
    }

    private fun readFully(inp: java.io.InputStream, buf: ByteArray): Boolean {
        var off = 0
        while (off < buf.size) {
            val n = inp.read(buf, off, buf.size - off)
            if (n <= 0) return false
            off += n
        }
        return true
    }

    fun logTail(): String {
        val f = currentLogFile ?: return "no log"
        return runCatching {
            if (!f.exists()) "no log"
            else f.readLines().takeLast(4).joinToString(" | ")
        }.getOrDefault("no log")
    }

    private fun logRecentText(maxBytes: Long = 4096L): String {
        val f = currentLogFile ?: return ""
        return runCatching {
            if (!f.exists()) return@runCatching ""
            val len = f.length()
            val start = (len - maxBytes).coerceAtLeast(0L)
            java.io.RandomAccessFile(f, "r").use { raf ->
                raf.seek(start)
                val buf = ByteArray((len - start).toInt())
                raf.readFully(buf)
                String(buf)
            }
        }.getOrDefault("")
    }

    private fun probeSocks5(port: Int): Boolean = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 450)
            s.soTimeout = 450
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

    private fun parseBindPort(bind: String): Int? {
        val idx = bind.lastIndexOf(':')
        if (idx < 0) return null
        return bind.substring(idx + 1).trim().toIntOrNull()?.takeIf { it in 1..65535 }
    }

    private fun buildArgs(p: JSONObject, port: Int, identityDir: File): List<String> {
        val args = mutableListOf<String>()
        fun addOpt(flag: String, key: String) {
            val v = p.optString(key).trim()
            if (v.isNotEmpty()) args.addAll(listOf(flag, v))
        }

        val proto = p.optString("protocol").ifBlank { "masque" }
        when (proto) {
            "wg" -> args.add("--wg")
            "gool" -> args.add("--gool")
            "gool-classic" -> args.add("--gool-classic")
            "mim" -> args.add("--mim")
            else -> args.add("--masque")
        }
        val transport = p.optString("transport")
        if (transport == "h2") args.add("--h2") else args.add("--h3")

        when (p.optString("scan").ifBlank { "balanced" }) {
            "turbo" -> args.add("--turbo")
            "thorough" -> args.add("--thorough")
            "verified", "smart" -> args.add("--verified")
            "ironclad" -> args.add("--ironclad")
            else -> args.add("--balanced")
        }

        when (p.optString("ip")) {
            "v6" -> args.add("-6")
            "both" -> args.add("--dual")
            else -> args.add("-4")
        }
        if (p.optBoolean("quick_reconnect", true)) {
            args.add("--quick-reconnect")
        } else {
            args.add("--no-quick-reconnect")
        }
        val noize = p.optString("noize").trim()
        if (noize.isNotEmpty() && noize != "off") {
            args.addAll(listOf("--noize", noize))
        }

        addOpt("--peer", "peer")
        addOpt("--wg-peer", "wg_peer")
        addOpt("--h2-peer", "h2_peer")
        addOpt("--gool-peer", "gool_peer")
        addOpt("--nat64", "nat64")
        addOpt("--wiw-outer", "wiw_outer")
        addOpt("--wiw-inner", "wiw_inner")
        addOpt("--mim-outer", "mim_outer")
        addOpt("--mim-inner", "mim_inner")

        args.addAll(listOf("--bind", "127.0.0.1:$port"))
        addOpt("--http-proxy", "http_proxy")
        addOpt("--upstream", "upstream")
        addOpt("--exit-loc", "exit_loc")
        val exitLoc = p.optString("exit_loc").trim()
        val exitSecs = p.optInt("exit_loc_secs", 60)
        if (exitLoc.isNotEmpty() && exitSecs > 0) {
            args.addAll(listOf("--exit-loc-secs", "$exitSecs"))
        }
        if (p.optBoolean("stats", false)) {
            args.add("--stats")
            val statsSecs = p.optInt("stats_secs", 60)
            if (statsSecs > 0) args.addAll(listOf("--stats-secs", "$statsSecs"))
        }
        if (proto == "wg" || proto == "gool" || proto == "gool-classic") {
            val ka = p.optInt("keepalive", 5)
            if (ka > 0) args.addAll(listOf("--keepalive", "$ka"))
            if (p.optBoolean("no_profile_retry", false)) args.add("--no-profile-retry")
        }

        addOpt("--handshake-via", "handshake_via")
        val opener = p.optString("opener").trim()
        if (opener.isNotEmpty() && opener != "auto") args.addAll(listOf("--opener", opener))
        if (p.optBoolean("no_quic_v2", false)) args.add("--no-quic-v2")
        if (p.optBoolean("no_data_check", false)) {
            args.add("--no-data-check")
        } else {
            val valSecs = p.optInt("validate_secs", 10)
            if (valSecs > 0) args.addAll(listOf("--validate-secs", "$valSecs"))
        }
        val startupSecs = p.optInt("startup_secs", 30)
        if (startupSecs > 0) args.addAll(listOf("--startup-secs", "$startupSecs"))
        val reconnectSecs = p.optInt("reconnect_secs", 2)
        if (reconnectSecs > 0) args.addAll(listOf("--reconnect-secs", "$reconnectSecs"))

        addOpt("--dns", "dns")
        if (p.optBoolean("fragment", false)) {
            args.add("--fragment")
            addOpt("--fragment-size", "fragment_size")
            addOpt("--fragment-delay", "fragment_delay")
        }
        addOpt("--masque-sni", "masque_sni")

        if (p.optBoolean("tls_verify", false)) args.add("--tls-verify")
        if (p.optBoolean("insecure", false)) args.add("--insecure")
        addOpt("--ech", "ech")
        addOpt("--ech-dns", "ech_dns")
        addOpt("--ech-domain", "ech_domain")
        addOpt("--tls-ciphers", "tls_ciphers")
        addOpt("--tls13-ciphers", "tls13_ciphers")
        addOpt("--tls-groups", "tls_groups")
        addOpt("--tls-key-shares", "tls_key_shares")
        if (p.optBoolean("disable_grease", false)) args.add("--disable-grease")
        if (p.optBoolean("enable_grease_sigalgs", false)) args.add("--enable-grease-sigalgs")
        addOpt("--tls-sigalgs", "tls_sigalgs")
        addOpt("--tls-cert-compression", "tls_cert_compression")
        addOpt("--tls-alps", "tls_alps")
        addOpt("--tls-trust-anchors", "tls_trust_anchors")
        addOpt("--tls-server-padding", "tls_server_padding")
        if (p.optBoolean("enable_ech_grease", false)) args.add("--enable-ech-grease")
        if (p.optBoolean("disable_ocsp_stapling", false)) args.add("--disable-ocsp-stapling")
        if (p.optBoolean("disable_sct", false)) args.add("--disable-sct")
        if (p.optBoolean("disable_session_ticket", false)) args.add("--disable-session-ticket")
        if (p.optBoolean("disable_extension_permutation", false)) {
            args.add("--disable-extension-permutation")
        }

        addOpt("--team", "team")
        addOpt("--access-id", "access_id")
        addOpt("--access-secret", "access_secret")
        addOpt("--access-email", "access_email")
        addOpt("--access-token", "access_token")
        if (p.optBoolean("gateway", false)) args.add("--gateway")
        addOpt("--route-block", "route_block")
        addOpt("--route-direct", "route_direct")
        addOpt("--routes", "routes_file")
        addOpt("--native-lib-dir", "native_lib_dir")
        addOpt("--perf", "perf")
        addOpt("--log-level", "log_level")
        addOpt("--api-address", "api_address")
        addOpt("--api-sni", "api_sni")
        addOpt("--api-host", "api_host")

        args.addAll(listOf("--config", File(identityDir, "identity.toml").absolutePath))
        args.addAll(listOf("--masque-config", File(identityDir, "identity-masque.toml").absolutePath))
        args.addAll(listOf("--wg-config", File(identityDir, "identity-wg.toml").absolutePath))
        return args
    }

    companion object {
        const val DEFAULT_PORT = 1819
        private const val READY_TIMEOUT_MS = 55_000L
        private const val CHAINED_READY_TIMEOUT_MS = 75_000L
    }
}
