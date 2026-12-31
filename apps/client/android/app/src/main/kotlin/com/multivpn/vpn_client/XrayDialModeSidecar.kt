package com.multivpn.vpn_client

import android.content.Context
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit

/**
 * Lightweight Xray-core sidecar used to apply PattNG's `streamSettings.sockopt.dialMode`
 * (e.g. `Decoy222.auto.chatgpt.com`, `oob.0`, `oob.0,0`, `ttl.10`) as a local
 * SOCKS5 upstream proxy for Aether (matching PattNG's `AetherExit` architecture).
 *
 * Runs `libxray.so` (from `patterniha/Xray-core` `arm64-v8a`) as a standalone
 * child process so it never conflicts with `liblantern.aar`'s bundled `go.Seq`
 * / `libgojni.so`.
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
        cancelled = false
        stop()

        val binary = binaryFile()
        if (!binary.exists()) {
            throw IllegalStateException("Xray binary missing on Android (${binary.path})")
        }

        activePort = port
        activeDialMode = mode
        // Per-port files let several dialMode sidecars coexist (e.g. two
        // spoofed hops or a spoofed Aether entry alongside a spoofed chain).
        val configFile = File(dataDir, "dialmode-$port.json")
        val logFile = File(dataDir, "xray-$port.log")
        currentLogFile = logFile
        configFile.writeText(buildConfig(mode, port).toString())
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
                Log.i(TAG, "Xray dialMode='$mode' ready on 127.0.0.1:$port")
                return port
            }
            Thread.sleep(200)
        }
        val tail = logTail()
        stop()
        throw IllegalStateException("xray dialMode timeout after ${READY_TIMEOUT_MS / 1000}s: $tail")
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
    }
}
