package com.multivpn.vpn_client

import android.content.Context
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import org.json.JSONTokener
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.TimeUnit

/**
 * Lantern (Radiance) sidecar for Android chaining.
 *
 * Mirrors the Linux `lanternd-novpn` hop provider: spawns `liblanternd.so`
 * (Radiance built with `-tags novpn`), which exposes a local mixed
 * SOCKS5/HTTP proxy on `127.0.0.1:<port>` instead of owning a TUN. The daemon
 * is controlled over its Unix-socket IPC API (`/vpn/connect`, `/vpn/status`,
 * `/vpn/disconnect`) using a minimal HTTP/2 (h2c) client over LocalSocket.
 */
class LanternHopSidecar(private val context: Context) {

    private val appContext = context.applicationContext
    @Volatile private var process: Process? = null
    @Volatile private var logFile: File? = null
    @Volatile var activePort: Int = DEFAULT_PORT
        private set

    fun binaryFile(): File =
        File(appContext.applicationInfo.nativeLibraryDir, "liblanternd.so")

    fun binaryAvailable(): Boolean = binaryFile().exists()

    fun running(): Boolean = process?.isAlive == true

    private fun hopDir(): File = File(appContext.filesDir, "lantern-hop").apply { mkdirs() }
    // Reuse the same Radiance data directory as the standalone Lantern page
    // (`LanternService`) so cached settings/account/config/servers/device_id are
    // shared and the novpn hop can bootstrap without refetching everything.
    private fun dataDir(): File = File(appContext.filesDir, "lantern").apply { mkdirs() }
    private fun logDir(): File = dataDir()
    private fun sockFile(): File = File(hopDir(), "lantern-hop.sock")

    fun logTail(): String {
        val f = logFile ?: File(logDir(), "lanternd.out")
        if (!f.exists()) return "no log output"
        return runCatching {
            val len = f.length()
            val start = (len - 2000L).coerceAtLeast(0L)
            RandomAccessFile(f, "r").use { raf ->
                raf.seek(start)
                val buf = ByteArray((len - start).toInt())
                raf.readFully(buf)
                String(buf, StandardCharsets.UTF_8)
            }
        }.getOrDefault("")
            .trim()
            .lineSequence()
            .filter { it.isNotBlank() }
            .toList()
            .takeLast(3)
            .joinToString(" | ")
            .ifEmpty { "no log output" }
    }

    /**
     * Starts lanternd in novpn mode, waits for its IPC server, connects the
     * tunnel (tag = "" or "auto" selects Smart auto), waits for the local
     * SOCKS listener and returns its port.
     */
    fun start(
        tag: String = "",
        environment: String = "prod",
        logLevel: String = "info",
        port: Int = DEFAULT_PORT,
    ): Int {
        stop()
        val binary = binaryFile()
        if (!binary.exists()) {
            throw IllegalStateException("Lantern sidecar binary missing on Android (${binary.path})")
        }
        val env = if (environment.trim().equals("staging", ignoreCase = true)) "staging" else "prod"
        val level = logLevel.trim().lowercase().let {
            if (it in setOf("trace", "debug", "info", "warn", "error")) it else "info"
        }
        val normalizedTag = tag.trim().let {
            when {
                it.isEmpty() -> ""
                it.equals("smart", ignoreCase = true) -> ""
                it.equals("auto", ignoreCase = true) -> ""
                else -> it
            }
        }

        val data = dataDir()
        val logs = logDir()
        val sock = sockFile()
        runCatching { sock.delete() }
        val log = File(logs, "lanternd.out")
        logFile = log

        val pb = ProcessBuilder(
            binary.path,
            "run",
            "--data-path", data.path,
            "--log-path", logs.path,
            "--log-level", level,
            "--environment", env,
        )
        pb.directory(hopDir())
        pb.redirectErrorStream(true)
        pb.redirectOutput(ProcessBuilder.Redirect.appendTo(log))
        val procEnv = pb.environment()
        procEnv["LANTERN_IPC_SOCK"] = sock.path
        procEnv["RADIANCE_SOCKS_ADDRESS"] = "127.0.0.1:$port"
        procEnv["RADIANCE_VERSION"] = "dev"
        // Run runDaemon directly in one process; stdin stays open (default PIPE)
        // so its stdin-close shutdown trigger does not fire until stop().
        procEnv["_LANTERND_CHILD"] = "1"

        if (LanternService.stopping) {
            // Standalone Lantern and the novpn chain hop share filesDir/lantern;
            // wait briefly for a radiance shutdown to finish before launching.
            val waitUntil = System.currentTimeMillis() + 5_000L
            while (LanternService.stopping && System.currentTimeMillis() < waitUntil) {
                Thread.sleep(100)
            }
        }
        val proc = pb.start()
        process = proc
        activePort = port
        Log.i(
            TAG,
            "lanternd sidecar started tag=${normalizedTag.ifEmpty { "smart" }} port=$port",
        )

        try {
            waitIpcReady()
            val connectBody = JSONObject().put("tag", normalizedTag).toString()
            // ConnectVPN is synchronous and returns once the tunnel is up (or failed).
            val raw = ipcRaw("POST", "/vpn/connect", connectBody, CONNECT_TIMEOUT_MS)
            decodeIpc(raw)
            val deadline = System.currentTimeMillis() + CONNECT_TIMEOUT_MS
            while (true) {
                when (hopStatus()) {
                    "connected" -> break
                    "error", "failed" -> throw IllegalStateException(
                        "lantern hop reports VPN error: ${logTail()}"
                    )
                    else -> {}
                }
                if (!running()) {
                    throw IllegalStateException("lanternd exited: ${logTail()}")
                }
                if (System.currentTimeMillis() > deadline) {
                    throw IllegalStateException(
                        "lantern hop connect timed out (status=${hopStatus() ?: "unknown"})"
                    )
                }
                Thread.sleep(350)
            }
            val socksDeadline = System.currentTimeMillis() + SOCKS_READY_TIMEOUT_MS
            while (!socksReady(port)) {
                if (!running()) {
                    throw IllegalStateException("lanternd exited before SOCKS was ready: ${logTail()}")
                }
                if (System.currentTimeMillis() > socksDeadline) {
                    throw IllegalStateException(
                        "lantern hop proxy did not start on 127.0.0.1:$port: ${logTail()}"
                    )
                }
                Thread.sleep(200)
            }
            Log.i(TAG, "lantern hop ready on SOCKS 127.0.0.1:$port (tag=${normalizedTag.ifEmpty { "smart" }})")
            return port
        } catch (e: Exception) {
            val tail = logTail()
            stop()
            throw IllegalStateException("${e.message ?: "lantern hop failed"} | $tail", e)
        }
    }

    fun stop() {
        val p = process
        process = null
        if (p != null) {
            if (p.isAlive) {
                runCatching { ipcRaw("POST", "/vpn/disconnect", null, 1200) }
                runCatching { p.outputStream.close() }
                runCatching { p.destroy() }
                val exited = runCatching { p.waitFor(3, TimeUnit.SECONDS) }.getOrDefault(false)
                if (!exited) {
                    runCatching { p.destroyForcibly() }
                    runCatching { p.waitFor(2, TimeUnit.SECONDS) }
                }
            } else {
                runCatching { p.outputStream.close() }
            }
            runCatching { p.inputStream.close() }
            runCatching { p.errorStream?.close() }
        }
        runCatching { sockFile().delete() }
    }

    fun cancel() = stop()

    // -- IPC ------------------------------------------------------------------

    private fun waitIpcReady() {
        val deadline = System.currentTimeMillis() + IPC_READY_TIMEOUT_MS
        var attempt = 0
        var lastLog = 0L
        while (true) {
            val status = hopStatus(1500)
            if (status != null) {
                Log.i(TAG, "lantern IPC ready (status=$status)")
                return
            }
            attempt++
            val now = System.currentTimeMillis()
            if (attempt == 1 || now - lastLog >= 3000) {
                lastLog = now
                Log.d(
                    TAG,
                    "IPC not ready yet attempt=$attempt err=${lastIpcError ?: "none"} " +
                        "sock=${sockFile().path} exists=${sockFile().exists()} " +
                        "dir=${hopDir().list()?.joinToString()}",
                )
            }
            val p = process
            if (p == null || !p.isAlive) {
                val code = runCatching { p?.exitValue() }.getOrNull()
                throw IllegalStateException("lanternd exited during startup (code=$code): ${logTail()}")
            }
            if (System.currentTimeMillis() > deadline) {
                throw IllegalStateException(
                    "lantern hop IPC did not become ready (${lastIpcError ?: "no error"}): ${logTail()}",
                )
            }
            Thread.sleep(350)
        }
    }

    @Volatile private var lastIpcError: String? = null

    private fun hopStatus(timeoutMs: Long = 4000): String? = try {
        decodeIpc(ipcRaw("GET", "/vpn/status", null, timeoutMs))
    } catch (e: Exception) {
        lastIpcError = "${e.javaClass.simpleName}: ${e.message}"
        null
    }

    private fun decodeIpc(raw: String): String? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        if (t.startsWith("\"")) {
            return runCatching { JSONTokener(t).nextValue() as? String }.getOrNull()
        }
        // Status values can also be valid JSON scalars/objects; plain text is an
        // HTTP error body from lanternd (e.g. "login required").
        val parsed = runCatching { JSONTokener(t).nextValue() }.getOrNull()
        return when (parsed) {
            is JSONObject, is JSONArray, is Number, is Boolean -> parsed.toString()
            is String -> throw IllegalStateException("lanternd: $t")
            else -> {
                if (t == "permission denied") {
                    throw IllegalStateException("lanternd denied IPC access (permission denied)")
                }
                throw IllegalStateException("lanternd: $t")
            }
        }
    }

    /** Performs one h2c request over the lanternd Unix socket and returns the body. */
    private fun ipcRaw(method: String, path: String, body: String?, timeoutMs: Long): String {
        val sock = LocalSocket()
        // LocalSocket does not implement SO_TIMEOUT / timed connect on Android;
        // enforce the read deadline by shutting the socket down from a watchdog.
        val finished = java.util.concurrent.atomic.AtomicBoolean(false)
        val watchdog = Thread {
            try {
                Thread.sleep(timeoutMs.coerceAtLeast(500))
            } catch (_: InterruptedException) {
                return@Thread
            }
            if (!finished.get()) {
                runCatching { sock.shutdownInput() }
                runCatching { sock.shutdownOutput() }
                runCatching { sock.close() }
            }
        }.apply {
            isDaemon = true
            start()
        }
        try {
            val addr = LocalSocketAddress(sockFile().path, LocalSocketAddress.Namespace.FILESYSTEM)
            sock.connect(addr)
            val out = sock.outputStream
            val inp = sock.inputStream

            out.write(PREFACE)
            // SETTINGS: INITIAL_WINDOW_SIZE = 8 MiB
            writeFrame(
                out,
                FRAME_SETTINGS,
                0,
                0,
                byteArrayOf(0x00, 0x04, 0x00, 0x80.toByte(), 0x00, 0x00),
            )
            // WINDOW_UPDATE on stream 0: connection window is 65535 by default.
            writeFrame(
                out,
                FRAME_WINDOW_UPDATE,
                0,
                0,
                byteArrayOf(0x00, 0x80.toByte(), 0x00, 0x00),
            )

            val headers = ByteArrayOutputStream()
            putLiteralHeader(headers, ":method", method)
            putLiteralHeader(headers, ":scheme", "http")
            putLiteralHeader(headers, ":authority", "localhost")
            putLiteralHeader(headers, ":path", path)
            if (body != null) putLiteralHeader(headers, "content-type", "application/json")

            val headerFlags = if (body == null) {
                FLAG_END_HEADERS or FLAG_END_STREAM
            } else {
                FLAG_END_HEADERS
            }
            writeFrame(out, FRAME_HEADERS, headerFlags, 1, headers.toByteArray())
            if (body != null) {
                val bytes = body.toByteArray(StandardCharsets.UTF_8)
                if (bytes.isEmpty()) {
                    writeFrame(out, FRAME_DATA, FLAG_END_STREAM, 1, ByteArray(0))
                } else {
                    var offset = 0
                    while (offset < bytes.size) {
                        val end = minOf(offset + MAX_FRAME, bytes.size)
                        val last = end == bytes.size
                        writeFrame(
                            out,
                            FRAME_DATA,
                            if (last) FLAG_END_STREAM else 0,
                            1,
                            bytes.copyOfRange(offset, end),
                        )
                        offset = end
                    }
                }
            }
            out.flush()

            val response = ByteArrayOutputStream()
            val hdr = ByteArray(9)
            while (true) {
                readExact(inp, hdr)
                val len = ((hdr[0].toInt() and 0xff) shl 16) or
                    ((hdr[1].toInt() and 0xff) shl 8) or
                    (hdr[2].toInt() and 0xff)
                val type = hdr[3].toInt() and 0xff
                val flags = hdr[4].toInt() and 0xff
                val sid = ((hdr[5].toInt() and 0x7f) shl 24) or
                    ((hdr[6].toInt() and 0xff) shl 16) or
                    ((hdr[7].toInt() and 0xff) shl 8) or
                    (hdr[8].toInt() and 0xff)
                val payload = ByteArray(len)
                if (len > 0) readExact(inp, payload)
                when (type) {
                    FRAME_SETTINGS -> {
                        if (sid == 0 && (flags and FLAG_ACK) == 0) {
                            runCatching { writeFrame(out, FRAME_SETTINGS, FLAG_ACK, 0, ByteArray(0)); out.flush() }
                        }
                    }
                    FRAME_PING -> {
                        if ((flags and FLAG_ACK) == 0) {
                            runCatching { writeFrame(out, FRAME_PING, FLAG_ACK, 0, payload); out.flush() }
                        }
                    }
                    FRAME_HEADERS -> {
                        if (sid == 1 && (flags and FLAG_END_STREAM) != 0) break
                    }
                    FRAME_CONTINUATION -> {
                        if (sid == 1 && (flags and FLAG_END_STREAM) != 0) break
                    }
                    FRAME_DATA -> {
                        if (sid == 1) {
                            if (payload.isNotEmpty()) response.write(payload)
                            if ((flags and FLAG_END_STREAM) != 0) break
                        }
                    }
                    FRAME_RST_STREAM -> {
                        if (sid == 1) {
                            throw IllegalStateException("h2 stream reset by lanternd")
                        }
                    }
                    FRAME_GOAWAY -> {
                        if (response.size() == 0) {
                            val debug = if (payload.size > 8) {
                                String(payload, 8, payload.size - 8, StandardCharsets.UTF_8)
                            } else {
                                ""
                            }
                            throw IllegalStateException("h2 goaway from lanternd: $debug")
                        }
                        break
                    }
                    else -> {}
                }
            }
            return String(response.toByteArray(), StandardCharsets.UTF_8)
        } finally {
            finished.set(true)
            watchdog.interrupt()
            runCatching { sock.close() }
        }
    }

    private fun socksReady(port: Int): Boolean = runCatching {
        Socket().use { s ->
            s.connect(InetSocketAddress("127.0.0.1", port), 600)
            s.soTimeout = 600
            val out = s.getOutputStream()
            val inp = s.getInputStream()
            out.write(byteArrayOf(5, 1, 0))
            out.flush()
            val buf = ByteArray(2)
            readExact(inp, buf)
            buf[0].toInt() == 5 && buf[1].toInt() == 0
        }
    }.getOrDefault(false)

    companion object {
        private const val TAG = "LanternHop"
        const val DEFAULT_PORT = 18121
        private const val IPC_READY_TIMEOUT_MS = 50_000L
        private const val CONNECT_TIMEOUT_MS = 130_000L
        private const val SOCKS_READY_TIMEOUT_MS = 15_000L

        private val PREFACE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray(StandardCharsets.US_ASCII)
        private const val FRAME_DATA = 0x00
        private const val FRAME_HEADERS = 0x01
        private const val FRAME_RST_STREAM = 0x03
        private const val FRAME_SETTINGS = 0x04
        private const val FRAME_PING = 0x06
        private const val FRAME_GOAWAY = 0x07
        private const val FRAME_WINDOW_UPDATE = 0x08
        private const val FRAME_CONTINUATION = 0x09
        private const val FLAG_END_STREAM = 0x01
        private const val FLAG_ACK = 0x01
        private const val FLAG_END_HEADERS = 0x04
        private const val MAX_FRAME = 16 * 1024

        private fun writeFrame(out: OutputStream, type: Int, flags: Int, sid: Int, payload: ByteArray) {
            val len = payload.size
            val hdr = byteArrayOf(
                ((len shr 16) and 0xff).toByte(),
                ((len shr 8) and 0xff).toByte(),
                (len and 0xff).toByte(),
                type.toByte(),
                flags.toByte(),
                ((sid shr 24) and 0x7f).toByte(),
                ((sid shr 16) and 0xff).toByte(),
                ((sid shr 8) and 0xff).toByte(),
                (sid and 0xff).toByte(),
            )
            out.write(hdr)
            if (len > 0) out.write(payload)
        }

        private fun readExact(inp: InputStream, buf: ByteArray) {
            var off = 0
            while (off < buf.size) {
                val n = inp.read(buf, off, buf.size - off)
                if (n < 0) throw EOFException("unexpected EOF")
                off += n
            }
        }

        private fun putVarint(out: ByteArrayOutputStream, value: Int) {
            val max = 127
            if (value < max) {
                out.write(value)
                return
            }
            out.write(max)
            var v = value - max
            while (v >= 128) {
                out.write((v and 0x7f) or 0x80)
                v = v shr 7
            }
            out.write(v)
        }

        private fun putString(out: ByteArrayOutputStream, s: String) {
            val bytes = s.toByteArray(StandardCharsets.UTF_8)
            putVarint(out, bytes.size)
            out.write(bytes)
        }

        private fun putLiteralHeader(out: ByteArrayOutputStream, name: String, value: String) {
            // Literal header field without indexing, new name (0000 0000).
            out.write(0x00)
            putString(out, name)
            putString(out, value)
        }
    }
}
