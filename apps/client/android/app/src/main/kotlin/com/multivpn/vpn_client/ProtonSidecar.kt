package com.multivpn.vpn_client

import android.content.Context
import android.content.pm.ApplicationInfo
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedWriter
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStreamWriter
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong

internal fun JSONObject.toChannelMap(): Map<String, Any?> {
    val out = LinkedHashMap<String, Any?>()
    val keys = keys()
    while (keys.hasNext()) {
        val key = keys.next()
        out[key] = jsonToChannelValue(opt(key))
    }
    return out
}

internal fun JSONArray.toChannelList(): List<Any?> =
    (0 until length()).map { jsonToChannelValue(opt(it)) }

private fun jsonToChannelValue(value: Any?): Any? = when (value) {
    null, JSONObject.NULL -> null
    is JSONObject -> value.toChannelMap()
    is JSONArray -> value.toChannelList()
    else -> value
}

/**
 * Android runner for the Proton VPN sidecar (`libproton.so` in `jniLibs`).
 *
 * The sidecar runs as a persistent JSON-lines IPC process (`serve`) over
 * stdin/stdout and exposes both account management and tunnel control
 * (`connect`). Its stdout JSON events feed `infoMap()`/watchdog state while
 * stderr logs are appended to `filesDir/proton/proton*.log`.
 */
class ProtonSidecar(
    context: Context,
    private val role: String = "tunnel",
) {
    private val appContext = context.applicationContext
    private val dataDir: File = File(appContext.filesDir, "proton").apply { mkdirs() }
    private val lifecycleLock = Any()
    private val writeLock = Any()
    private val nextId = AtomicLong(1)
    private val pending = ConcurrentHashMap<Long, CompletableFuture<JSONObject>>()

    @Volatile private var process: Process? = null
    @Volatile private var writer: BufferedWriter? = null
    @Volatile private var logFileName: String = if (role == "account") "proton-account.log" else "proton.log"

    @Volatile var activePort: Int = DEFAULT_PORT
        private set
    @Volatile var lastFailure: String? = null
        private set
    @Volatile var lastStrategy: String? = null
        private set
    @Volatile var snapshot: JSONObject? = null
        private set
    @Volatile private var activeProfileId: String? = null
    @Volatile private var tunnelState: String = "stopped"
    @Volatile private var startedAtMs: Long = 0L
    @Volatile private var cancelled = false

    fun binaryFile(): File =
        File(appContext.applicationInfo.nativeLibraryDir, "libproton.so")

    fun binaryAvailable(): Boolean = binaryFile().exists()

    fun running(): Boolean = process?.isAlive == true

    fun cancel() {
        cancelled = true
        stop()
    }

    fun stop() {
        val p: Process?
        synchronized(lifecycleLock) {
            p = process
            process = null
            runCatching { writer?.close() }
            writer = null
        }
        val entries = pending.entries.toList()
        for ((id, future) in entries) {
            pending.remove(id)
            future.complete(
                JSONObject()
                    .put("id", id)
                    .put("ok", false)
                    .put("error", "proton_stopped"),
            )
        }
        if (p != null) {
            runCatching { p.destroy() }
            runCatching { p.waitFor(1500, TimeUnit.MILLISECONDS) }
            runCatching { if (p.isAlive) p.destroyForcibly() }
        }
        startedAtMs = 0L
        tunnelState = "stopped"
        activeProfileId = null
        snapshot = null
    }

    private fun ensureStarted() {
        synchronized(lifecycleLock) {
            val existing = process
            if (existing != null && existing.isAlive && writer != null) return
            stop()
            val binary = binaryFile()
            if (!binary.exists()) {
                throw IllegalStateException("Proton binary missing on Android (${binary.path})")
            }
            dataDir.mkdirs()
            val logFile = File(dataDir, logFileName)
            runCatching { if (logFile.exists()) logFile.delete() }
            val pb = ProcessBuilder(
                binary.absolutePath,
                "serve",
                "--data-dir",
                dataDir.absolutePath,
            )
            if ((appContext.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                pb.environment()["PROTON_DEBUG"] = "1"
            }
            val proc = pb.start()
            process = proc
            writer = BufferedWriter(OutputStreamWriter(proc.outputStream, Charsets.UTF_8))
            lastFailure = null
            startedAtMs = System.currentTimeMillis()
            tunnelState = "starting"
            Thread { stderrLoop(proc, logFile) }.apply {
                isDaemon = true
                name = "proton-stderr-$role"
                start()
            }
            Thread { readerLoop(proc) }.apply {
                isDaemon = true
                name = "proton-reader-$role"
                start()
            }
        }
    }

    /** Tee the sidecar's stderr to both the on-disk log and Android logcat. */
    private fun stderrLoop(proc: Process, logFile: File) {
        try {
            proc.errorStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                FileOutputStream(logFile, true).bufferedWriter().use { out ->
                    for (line in lines) {
                        Log.i(TAG, "[$role] $line")
                        runCatching {
                            out.append(line)
                            out.newLine()
                            out.flush()
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun readerLoop(proc: Process) {
        try {
            proc.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                for (line in lines) {
                    val trimmed = line.trim()
                    if (trimmed.isEmpty()) continue
                    val obj = runCatching { JSONObject(trimmed) }.getOrNull() ?: continue
                    if (obj.has("event")) {
                        handleEvent(obj)
                    } else {
                        handleResponse(obj)
                    }
                }
            }
        } catch (_: Exception) {
        }
        synchronized(lifecycleLock) {
            if (process === proc) {
                process = null
                runCatching { writer?.close() }
                writer = null
            }
        }
        val entries = pending.entries.toList()
        for ((id, future) in entries) {
            pending.remove(id)
            future.complete(
                JSONObject()
                    .put("id", id)
                    .put("ok", false)
                    .put("error", "proton_process_exited"),
            )
        }
        if (tunnelState != "stopped" && !cancelled) {
            tunnelState = "stopped"
            if (lastFailure == null) lastFailure = "proton process exited"
        }
    }

    private fun handleResponse(obj: JSONObject) {
        val id = obj.optLong("id", -1L)
        if (id < 0L) return
        val future = pending.remove(id) ?: return
        future.complete(obj)
    }

    private fun handleEvent(obj: JSONObject) {
        val event = obj.optString("event")
        if (event == "error") Log.e(TAG, "[$role event] $obj")
        else Log.i(TAG, "[$role event] $obj")
        when (event) {
            "hello" -> {}
            "ready" -> {
                snapshot = obj
                activePort = obj.optInt("port", activePort)
                val nodeName = obj.optString("node_name")
                val country = obj.optString("country")
                lastStrategy = when {
                    nodeName.isNotEmpty() && country.isNotEmpty() -> "WireGuard · $nodeName ($country)"
                    nodeName.isNotEmpty() -> "WireGuard · $nodeName"
                    else -> "Proton VPN · WireGuard"
                }
                tunnelState = "connected"
                startedAtMs = System.currentTimeMillis()
                appendEventLog(obj)
            }
            "phase" -> {
                val phase = obj.optString("phase")
                tunnelState = when (phase) {
                    "restarting" -> "connecting"
                    else -> "connecting"
                }
                appendEventLog(obj)
            }
            "wireguard" -> {
                if (!obj.optBoolean("connected", false)) tunnelState = "connecting"
                appendEventLog(obj)
            }
            "agent" -> {
                val state = obj.optString("state")
                if (state == "connected") {
                    tunnelState = "connected"
                } else if (state == "connecting") {
                    tunnelState = "connecting"
                }
                appendEventLog(obj)
            }
            "key_rotated" -> appendEventLog(obj)
            "error" -> {
                val reason = obj.optString("error").ifEmpty { "proton_tunnel_error" }
                lastFailure = reason
                tunnelState = "failed"
                appendEventLog(obj)
            }
            "stopped" -> {
                tunnelState = "stopped"
                appendEventLog(obj)
            }
        }
    }

    private fun appendEventLog(obj: JSONObject) {
        runCatching {
            FileOutputStream(File(dataDir, logFileName), true).bufferedWriter().use {
                it.append("[event] ${obj.toString()}")
                it.newLine()
            }
        }
    }

    private fun sendLine(payload: JSONObject, id: Long) {
        val line = JSONObject(payload.toString()).put("id", id).toString()
        synchronized(writeLock) {
            val w = writer ?: throw IllegalStateException("proton process not running")
            w.write(line)
            w.newLine()
            w.flush()
        }
    }

    private fun errorJson(reason: String): JSONObject =
        JSONObject().put("ok", false).put("error", reason)

    private fun awaitFuture(
        id: Long,
        future: CompletableFuture<JSONObject>,
        timeoutMs: Long,
    ): JSONObject = try {
        future.get(timeoutMs, TimeUnit.MILLISECONDS)
    } catch (_: TimeoutException) {
        pending.remove(id)
        errorJson("proton_timeout")
    } catch (_: Exception) {
        pending.remove(id)
        errorJson("proton_interrupted")
    }

    /** Send one command and wait for its response. */
    fun requestSimple(
        cmd: String,
        fields: JSONObject = JSONObject(),
        timeoutMs: Long = DEFAULT_COMMAND_TIMEOUT_MS,
    ): JSONObject {
        try {
            ensureStarted()
        } catch (e: Exception) {
            return errorJson(e.message ?: "proton_start_failed")
        }
        val id = nextId.getAndIncrement()
        val future = CompletableFuture<JSONObject>()
        pending[id] = future
        val payload = JSONObject(fields.toString()).put("cmd", cmd)
        try {
            sendLine(payload, id)
        } catch (e: Exception) {
            pending.remove(id)
            return errorJson(e.message ?: "proton_write_failed")
        }
        return awaitFuture(id, future, timeoutMs)
    }

    /**
     * Start an interactive job (`guest` / `login` / `refresh_account`). The
     * first response may be `waiting_totp` or `waiting_verification`; callers
     * re-arm the same job id (`rearmJob`) before sending `totp`/`verify`, then
     * wait with `awaitJob` for the next response carrying that original id.
     */
    class Job(val id: Long, val response: JSONObject)

    fun startJob(
        cmd: String,
        fields: JSONObject,
        timeoutMs: Long = JOB_TIMEOUT_MS,
    ): Job {
        try {
            ensureStarted()
        } catch (e: Exception) {
            return Job(-1L, errorJson(e.message ?: "proton_start_failed"))
        }
        val id = nextId.getAndIncrement()
        val future = CompletableFuture<JSONObject>()
        pending[id] = future
        val payload = JSONObject(fields.toString()).put("cmd", cmd)
        try {
            sendLine(payload, id)
        } catch (e: Exception) {
            pending.remove(id)
            return Job(id, errorJson(e.message ?: "proton_write_failed").put("id", id))
        }
        val response = awaitFuture(id, future, timeoutMs)
        return Job(id, response)
    }

    fun rearmJob(jobId: Long): Boolean {
        if (!running()) return false
        pending[jobId] = CompletableFuture()
        return true
    }

    fun awaitJob(jobId: Long, timeoutMs: Long = JOB_TIMEOUT_MS): JSONObject {
        val future = pending[jobId] ?: return errorJson("job_not_armed")
        return awaitFuture(jobId, future, timeoutMs)
    }

    fun finishJob(jobId: Long) {
        pending.remove(jobId)
    }

    private fun firstAccountId(): String? {
        val response = requestSimple("list_accounts", JSONObject(), 30_000L)
        if (!response.optBoolean("ok", false)) return null
        val accounts = response.optJSONArray("accounts") ?: return null
        if (accounts.length() == 0) return null
        return accounts.optJSONObject(0)?.optString("id")?.takeIf { it.isNotEmpty() }
    }

    fun connect(
        profileJson: JSONObject,
        overridePort: Int? = null,
        upstreamProxyUrl: String? = null,
    ): Boolean {
        cancelled = false
        lastFailure = null
        val port = overridePort
            ?: profileJson.optInt("socks_port", 0).takeIf { it in 1..65535 }
            ?: DEFAULT_PORT
        logFileName = if (role == "account") {
            "proton-account.log"
        } else if (overridePort != null) {
            "proton-$port.log"
        } else {
            "proton.log"
        }
        stop()
        activePort = port
        try {
            ensureStarted()
        } catch (e: Exception) {
            lastFailure = e.message ?: "proton_start_failed"
            return false
        }
        activeProfileId = profileJson.optString("id").takeIf { it.isNotEmpty() }
        val profileAccount = profileJson.optString("account_id").trim()
        val accountId = if (profileAccount.isNotEmpty()) profileAccount else (firstAccountId() ?: run {
            lastFailure = "No Proton account configured. Sign in or continue as guest first."
            return false
        })
        val serverId = profileJson.optString("server_id").trim()
        val upstream = upstreamProxyUrl?.trim()?.takeIf { it.isNotEmpty() }
            ?: profileJson.optString("upstream_proxy_url").trim().takeIf { it.isNotEmpty() }
        val mtu = profileJson.optInt("mtu", 0).takeIf { it in 576..1500 } ?: 1280
        val transport = profileJson.optString("transport").trim().lowercase()
        val fields = JSONObject()
            .put("account_id", accountId)
            .put("bind", "127.0.0.1:$port")
            .put("mtu", mtu)
        if (serverId.isNotEmpty()) fields.put("server_id", serverId)
        if (upstream != null) fields.put("upstream", upstream)
        if (transport.isNotEmpty()) fields.put("transport", transport)
        Log.i(TAG, "[$role] connect port=$port account=$accountId upstream=${upstream ?: "direct"} transport=${transport.ifEmpty { "auto" }} mtu=$mtu")
        val response = requestSimple("connect", fields, CONNECT_TIMEOUT_MS)
        if (response.optBoolean("ok", false)) {
            val tunnel = response.optJSONObject("tunnel")
            if (tunnel != null) {
                snapshot = tunnel
                activePort = tunnel.optInt("port", port)
            }
            val nodeName = snapshot?.optString("node_name").orEmpty()
            val country = snapshot?.optString("country").orEmpty()
            lastStrategy = when {
                nodeName.isNotEmpty() && country.isNotEmpty() -> "WireGuard · $nodeName ($country)"
                nodeName.isNotEmpty() -> "WireGuard · $nodeName"
                else -> "Proton VPN · WireGuard"
            }
            tunnelState = "connected"
            startedAtMs = System.currentTimeMillis()
            return true
        }
        lastFailure = response.optString("error").ifEmpty { "Proton connect failed" }
        tunnelState = "failed"
        return false
    }

    fun logTail(): String = runCatching {
        val f = File(dataDir, logFileName)
        if (!f.exists()) "no log" else f.readLines().takeLast(4).joinToString(" | ")
    }.getOrDefault("no log")

    fun logsText(): String = runCatching {
        val f = File(dataDir, logFileName)
        if (!f.exists()) "" else {
            val text = f.readText()
            if (text.length > 64_000) text.takeLast(64_000) else text
        }
    }.getOrDefault("")

    fun infoMap(): Map<String, Any?> {
        val alive = running()
        val snap = snapshot
        val state = when {
            alive && tunnelState == "connected" -> "connected"
            alive && tunnelState == "failed" -> "failed"
            alive -> "connecting"
            else -> "disconnected"
        }
        val uptime = if (alive && startedAtMs > 0L) {
            ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
        } else 0L
        return mapOf(
            "ok" to true,
            "status" to state,
            "running" to alive,
            "port" to activePort,
            "active_profile" to activeProfileId,
            "node_name" to (snap?.optString("node_name") ?: ""),
            "node_id" to (snap?.optString("node_id") ?: ""),
            "country" to (snap?.optString("country") ?: ""),
            "city" to (snap?.optString("city") ?: ""),
            "strategy" to lastStrategy,
            "uptime_secs" to uptime,
            "error" to lastFailure,
        )
    }

    companion object {
        private const val TAG = "ProtonSidecar"
        const val DEFAULT_PORT = 18190
        const val DEFAULT_COMMAND_TIMEOUT_MS = 180_000L
        const val JOB_TIMEOUT_MS = 180_000L
        const val CONNECT_TIMEOUT_MS = 240_000L
    }
}
