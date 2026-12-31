package com.multivpn.vpn_client

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.util.Base64
import android.util.Log
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Full-featured Android MethodChannel bridge (`multivpn/vpn`).
 *
 * Manages VpnService preparation, Foreground Service launch for `sing-box`
 * (`libbox`), `Aether` (`libaether.so`), `Psiphon` (`libpsiphon.so`), multi-hop
 * chains, and `Lantern` (`liblantern.aar`), plus live status, stats, servers,
 * settings, and logs.
 */
class MainActivity : FlutterActivity() {

    private val channelName = "multivpn/vpn"
    private var pendingAction: (() -> Unit)? = null
    private var pendingResult: MethodChannel.Result? = null

    // Proton interactive account flow state (TOTP + human verification).
    private var protonAccountSidecar: ProtonSidecar? = null
    private val protonAccountLock = Any()
    @Volatile private var protonJobActive = false
    @Volatile private var protonAwaitingTotp = false
    @Volatile private var protonJobId: Long? = null
    private var protonVerificationWindow: ProtonVerificationWindow? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            // Let the Flutter gradient extend seamlessly behind the system
            // gesture navigation bar without an opaque contrast scrim.
            window.isNavigationBarContrastEnforced = false
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIF_PERM)
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, channelName)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "getDataDir" -> result.success(filesDir.absolutePath)

                    // -- Keystore-encrypted storage (profiles/settings) --
                    "secure_read" -> {
                        val name = call.argument<String>("name") ?: ""
                        Thread {
                            val value = runCatching { SecureStore.read(this, name) }.getOrNull()
                            runOnUiThread { result.success(value) }
                        }.start()
                    }

                    "secure_write" -> {
                        val name = call.argument<String>("name") ?: ""
                        val value = call.argument<String>("value") ?: ""
                        Thread {
                            val ok = runCatching { SecureStore.write(this, name, value) }
                                .onFailure { Log.e("MainActivity", "secure_write failed for $name", it) }
                                .isSuccess
                            runOnUiThread { result.success(ok) }
                        }.start()
                    }

                    "secure_exists" -> {
                        val name = call.argument<String>("name") ?: ""
                        Thread {
                            val exists = runCatching { SecureStore.exists(this, name) }.getOrDefault(false)
                            runOnUiThread { result.success(exists) }
                        }.start()
                    }

                    "status" -> Thread {
                        val sbState = MultiVpnService.statusState
                        val sbEng = MultiVpnService.activeEngine
                        val svcLanternState = LanternService.statusState()
                        val lanternState = if (svcLanternState == "connected") {
                            svcLanternState
                        } else if (sbEng == "chain" && sbState == "connected" &&
                            MultiVpnService.lanternHopSidecar?.running() == true
                        ) {
                            "connected"
                        } else {
                            svcLanternState
                        }
                        val psiphonInfo = MultiVpnService.psiphonSidecar?.infoMap()
                        val aetherRunning = MultiVpnService.aetherSidecar?.running() == true
                        val protonSidecar = MultiVpnService.protonSidecar
                        val protonInfo = protonSidecar?.infoMap()
                        val payload = mapOf(
                            "ok" to true,
                            "sing_box_state" to sbState,
                            "active_engine" to sbEng,
                            "last_error" to MultiVpnService.lastError,
                            "strategy" to MultiVpnService.lastStrategy,
                            "lantern_state" to lanternState,
                            "psiphon_state" to (psiphonInfo?.get("status") ?: "disconnected"),
                            "aether_running" to aetherRunning,
                            "aether_available" to AetherSidecar(this).binaryAvailable(),
                            "psiphon_available" to PsiphonSidecar(this).binaryAvailable(),
                            "proton_state" to (protonInfo?.get("status") ?: "disconnected"),
                            "proton_running" to (protonSidecar?.running() == true),
                            "proton_available" to ProtonSidecar(this).binaryAvailable(),
                            "xray_available" to XrayDialModeSidecar(this).binaryAvailable(),
                            "lantern_available" to true,
                        )
                        runOnUiThread { result.success(payload) }
                    }.start()

                    "stats" -> Thread {
                        val stats = if (LanternService.isConnected()) {
                            val s = LanternService.statsMap()
                            mapOf(
                                "up_bytes" to (s["month_up"] ?: 0L),
                                "down_bytes" to (s["month_down"] ?: 0L),
                                "uptime_secs" to (s["uptime_secs"] ?: 0L),
                            )
                        } else {
                            MultiVpnService.clashStats()
                        }
                        runOnUiThread { result.success(stats) }
                    }.start()

                    "connect" -> {
                        val uri = call.argument<String>("uri")
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        if (uri.isNullOrBlank()) {
                            result.success(mapOf("ok" to false, "error" to "missing uri"))
                            return@setMethodCallHandler
                        }
                        ensureVpnPermission(result) {
                            startUri(uri, settings, result)
                        }
                    }

                    "open_external_url" -> {
                        val url = call.argument<String>("url")?.trim().orEmpty()
                        val fallback = call.argument<String>("fallback")?.trim().orEmpty()
                        if (url.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "empty_url"))
                        } else {
                            val opened = runCatching {
                                startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                })
                                true
                            }.getOrElse {
                                if (fallback.isNotEmpty()) {
                                    runCatching {
                                        startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(fallback)).apply {
                                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                        })
                                        true
                                    }.getOrDefault(false)
                                } else {
                                    false
                                }
                            }
                            result.success(mapOf("ok" to opened))
                        }
                    }

                    "probe_direct_tcp_batch" -> {
                        val targets = call.argument<List<Map<String, Any?>>>("targets") ?: emptyList()
                        val timeoutMs = (call.argument<Int>("timeout_ms") ?: 1600).coerceIn(400, 5000)
                        Thread {
                            try {
                                val cm = getSystemService(android.content.Context.CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
                                val directNetwork = @Suppress("DEPRECATION") cm.allNetworks.firstOrNull { net ->
                                    val caps = cm.getNetworkCapabilities(net)
                                    caps != null &&
                                        !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN) &&
                                        caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                                }
                                val results = java.util.concurrent.ConcurrentHashMap<String, Int>()
                                val pool = java.util.concurrent.Executors.newFixedThreadPool(20)
                                val latch = java.util.concurrent.CountDownLatch(targets.size)
                                for (item in targets) {
                                    val key = (item["key"] as? String).orEmpty()
                                    val host = (item["host"] as? String)?.trim().orEmpty()
                                    val port = (item["port"] as? Number)?.toInt() ?: 0
                                    pool.execute {
                                        var ms = -1
                                        if (host.isNotEmpty() && port in 1..65535) {
                                            val sock = try {
                                                directNetwork?.socketFactory?.createSocket() ?: java.net.Socket()
                                            } catch (_: Exception) {
                                                java.net.Socket()
                                            }
                                            try {
                                                val t0 = System.nanoTime()
                                                sock.connect(java.net.InetSocketAddress(host, port), timeoutMs)
                                                ms = (((System.nanoTime() - t0) / 1_000_000L).toInt()).coerceIn(1, 9999)
                                            } catch (_: Exception) {
                                                ms = -1
                                            } finally {
                                                runCatching { sock.close() }
                                            }
                                        }
                                        if (key.isNotEmpty()) results[key] = ms
                                        latch.countDown()
                                    }
                                }
                                latch.await(45, java.util.concurrent.TimeUnit.SECONDS)
                                pool.shutdownNow()
                                val out = HashMap<String, Int>(results)
                                runOnUiThread {
                                    result.success(
                                        mapOf(
                                            "ok" to true,
                                            "direct_network" to (directNetwork != null),
                                            "results" to out,
                                        ),
                                    )
                                }
                            } catch (e: Exception) {
                                runOnUiThread {
                                    result.success(mapOf("ok" to false, "error" to (e.message ?: "probe_failed")))
                                }
                            }
                        }.start()
                    }

                    "list_installed_apps" -> Thread {
                        try {
                            val pm = packageManager
                            // Every installed package (not only launcher-visible
                            // ones) so split-tunnel pickers never miss apps.
                            // Requires QUERY_ALL_PACKAGES (see manifest).
                            @Suppress("DEPRECATION")
                            val all = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
                            } else {
                                pm.getInstalledApplications(0)
                            }
                            val list = mutableListOf<Map<String, Any?>>()
                            for (info in all) {
                                val pkg = info.packageName ?: continue
                                if (pkg == packageName) continue
                                val label = runCatching { info.loadLabel(pm).toString() }.getOrDefault(pkg)
                                val isSystem = (info.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0 &&
                                    (info.flags and android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
                                val iconB64 = runCatching {
                                    val d = info.loadIcon(pm) ?: return@runCatching null
                                    val size = 72
                                    val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
                                    val canvas = Canvas(bmp)
                                    d.setBounds(0, 0, size, size)
                                    d.draw(canvas)
                                    val baos = ByteArrayOutputStream()
                                    bmp.compress(Bitmap.CompressFormat.PNG, 60, baos)
                                    bmp.recycle()
                                    Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
                                }.getOrNull()
                                list.add(
                                    mapOf(
                                        "package" to pkg,
                                        "label" to label.ifBlank { pkg },
                                        "system" to isSystem,
                                        "icon" to iconB64,
                                    ),
                                )
                            }
                            list.sortWith(compareBy({ it["system"] as Boolean }, { (it["label"] as String).lowercase() }))
                            runOnUiThread { result.success(mapOf("ok" to true, "apps" to list)) }
                        } catch (e: Exception) {
                            runOnUiThread { result.success(mapOf("ok" to false, "error" to (e.message ?: "failed to list apps"))) }
                        }
                    }.start()

                    "load_smart_routing" -> {
                        val file = java.io.File(filesDir, "smart_routing.json")
                        val raw = runCatching { if (file.exists()) file.readText() else "" }.getOrDefault("")
                        result.success(mapOf("ok" to true, "json" to raw))
                    }

                    "save_smart_routing" -> {
                        val raw = call.argument<String>("json") ?: "{}"
                        try {
                            java.io.File(filesDir, "smart_routing.json").writeText(raw)
                            result.success(mapOf("ok" to true))
                        } catch (e: Exception) {
                            result.success(mapOf("ok" to false, "error" to (e.message ?: "save failed")))
                        }
                    }

                    "connect_smart" -> {
                        val smartJson = call.argument<String>("smart_json") ?: "{}"
                        val label = call.argument<String>("label") ?: "Smart Routing"
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        ensureVpnPermission(result) {
                            LanternService.activeService?.stopNow()
                            LanternService.clearError()
                            stopService(Intent(this, LanternService::class.java))
                            val gen = MultiVpnService.prepareConnect("smart")
                            val intent = baseServiceIntent(settings).apply {
                                putExtra(MultiVpnService.EXTRA_KIND, "smart")
                                putExtra(MultiVpnService.EXTRA_LABEL, label)
                                putExtra(MultiVpnService.EXTRA_SMART_JSON, smartJson)
                                putExtra(MultiVpnService.EXTRA_GEN, gen)
                            }
                            startForegroundServiceCompat(intent)
                            awaitMultiVpnReady(result, gen)
                        }
                    }

                    "connect_chain" -> {
                        val hops = call.argument<List<Map<String, Any?>>>("hops") ?: emptyList()
                        val label = call.argument<String>("label") ?: "Chain"
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        if (hops.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "empty chain"))
                            return@setMethodCallHandler
                        }
                        ensureVpnPermission(result) {
                            LanternService.activeService?.stopNow()
                            LanternService.clearError()
                            stopService(Intent(this, LanternService::class.java))
                            val chainArr = JSONArray()
                            hops.forEach { chainArr.put(JSONObject(it)) }
                            val gen = MultiVpnService.prepareConnect("chain")
                            val intent = baseServiceIntent(settings).apply {
                                putExtra(MultiVpnService.EXTRA_KIND, "chain")
                                putExtra(MultiVpnService.EXTRA_LABEL, label)
                                putExtra(MultiVpnService.EXTRA_CHAIN_JSON, chainArr.toString())
                                putExtra(MultiVpnService.EXTRA_GEN, gen)
                            }
                            startForegroundServiceCompat(intent)
                            awaitMultiVpnReady(result, gen)
                        }
                    }

                    "connect_aether" -> {
                        val profile = call.argument<Map<String, Any?>>("profile") ?: emptyMap()
                        val hints = call.argument<Map<String, Any?>>("hints")
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        val label = (profile["name"] as? String)?.ifBlank { "Aether" } ?: "Aether"
                        ensureVpnPermission(result) {
                            LanternService.activeService?.stopNow()
                            LanternService.clearError()
                            stopService(Intent(this, LanternService::class.java))
                            val gen = MultiVpnService.prepareConnect("aether")
                            val intent = baseServiceIntent(settings).apply {
                                putExtra(MultiVpnService.EXTRA_KIND, "aether")
                                putExtra(MultiVpnService.EXTRA_LABEL, label)
                                putExtra(MultiVpnService.EXTRA_PROFILE_JSON, JSONObject(profile).toString())
                                if (hints != null) {
                                    putExtra(MultiVpnService.EXTRA_HINTS_JSON, JSONObject(hints).toString())
                                }
                                putExtra(MultiVpnService.EXTRA_GEN, gen)
                            }
                            startForegroundServiceCompat(intent)
                            awaitMultiVpnReady(result, gen)
                        }
                    }

                    "connect_psiphon" -> {
                        val profile = call.argument<Map<String, Any?>>("profile") ?: emptyMap()
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        val label = (profile["name"] as? String)?.ifBlank { "Psiphon" } ?: "Psiphon"
                        ensureVpnPermission(result) {
                            LanternService.activeService?.stopNow()
                            LanternService.clearError()
                            stopService(Intent(this, LanternService::class.java))
                            val gen = MultiVpnService.prepareConnect("psiphon")
                            val intent = baseServiceIntent(settings).apply {
                                putExtra(MultiVpnService.EXTRA_KIND, "psiphon")
                                putExtra(MultiVpnService.EXTRA_LABEL, label)
                                putExtra(MultiVpnService.EXTRA_PROFILE_JSON, JSONObject(profile).toString())
                                putExtra(MultiVpnService.EXTRA_GEN, gen)
                            }
                            startForegroundServiceCompat(intent)
                            awaitMultiVpnReady(result, gen)
                        }
                    }

                    "connect_proton" -> {
                        val profile = call.argument<Map<String, Any?>>("profile") ?: emptyMap()
                        val settings = call.argument<Map<String, Any?>>("settings") ?: emptyMap()
                        val label = (profile["name"] as? String)?.ifBlank { "Proton VPN" } ?: "Proton VPN"
                        ensureVpnPermission(result) {
                            LanternService.activeService?.stopNow()
                            LanternService.clearError()
                            stopService(Intent(this, LanternService::class.java))
                            val gen = MultiVpnService.prepareConnect("proton")
                            val intent = baseServiceIntent(settings).apply {
                                putExtra(MultiVpnService.EXTRA_KIND, "proton")
                                putExtra(MultiVpnService.EXTRA_LABEL, label)
                                putExtra(MultiVpnService.EXTRA_PROFILE_JSON, JSONObject(profile).toString())
                                putExtra(MultiVpnService.EXTRA_GEN, gen)
                            }
                            startForegroundServiceCompat(intent)
                            awaitMultiVpnReady(result, gen)
                        }
                    }

                    "connect_lantern" -> {
                        val tag = call.argument<String>("tag") ?: ""
                        val env = call.argument<String>("environment") ?: "prod"
                        val level = call.argument<String>("log_level") ?: "info"
                        val pid = call.argument<String>("profile_id") ?: ""
                        ensureVpnPermission(result) {
                            launchLantern(tag, env, level, pid, result)
                        }
                    }

                    "disconnect" -> {
                        runCatching { MultiVpnService.cancelPendingConnect() }
                        runCatching { MultiVpnService.activeService?.stopNow() }
                        runCatching { stopService(Intent(this, MultiVpnService::class.java)) }
                        runCatching { LanternService.activeService?.stopNow() }
                        runCatching { LanternService.clearError() }
                        runCatching { stopService(Intent(this, LanternService::class.java)) }
                        Log.i("MainActivity", "disconnect handled (sing_box/aether/lantern/psiphon torn down)")
                        result.success(mapOf("ok" to true))
                    }

                    // -- Lantern management --
                    "lantern_info" -> Thread {
                        val info = LanternService.infoMap(this)
                        runOnUiThread { result.success(info) }
                    }.start()

                    "lantern_servers" -> Thread {
                        val res = runCatching {
                            mapOf("ok" to true, "servers" to LanternService.serversList(this))
                        }.getOrElse { e ->
                            mapOf("ok" to false, "error" to (e.message ?: "failed"))
                        }
                        runOnUiThread { result.success(res) }
                    }.start()

                    "lantern_test_servers" -> Thread {
                        val res = runCatching {
                            mapOf("ok" to true, "servers" to LanternService.testServers(this))
                        }.getOrElse { e ->
                            mapOf("ok" to false, "error" to (e.message ?: "failed"))
                        }
                        runOnUiThread { result.success(res) }
                    }.start()

                    "lantern_settings" -> Thread {
                        val res = runCatching {
                            mapOf("ok" to true, "settings" to LanternService.settingsMap(this))
                        }.getOrElse { e ->
                            mapOf("ok" to false, "error" to (e.message ?: "failed"))
                        }
                        runOnUiThread { result.success(res) }
                    }.start()

                    "lantern_patch_settings" -> {
                        val updates = call.argument<Map<String, Any?>>("updates") ?: emptyMap()
                        Thread {
                            val res = runCatching {
                                mapOf("ok" to true, "settings" to LanternService.patchSettings(updates, this))
                            }.getOrElse { e ->
                                mapOf("ok" to false, "error" to (e.message ?: "failed"))
                            }
                            runOnUiThread { result.success(res) }
                        }.start()
                    }

                    "lantern_select_server" -> {
                        val tag = call.argument<String>("tag") ?: ""
                        Thread {
                            val res = runCatching {
                                LanternService.selectServer(tag, this)
                                mapOf("ok" to true)
                            }.getOrElse { e ->
                                mapOf("ok" to false, "error" to (e.message ?: "failed"))
                            }
                            runOnUiThread { result.success(res) }
                        }.start()
                    }

                    "lantern_restart" -> Thread {
                        val res = runCatching {
                            LanternService.restart()
                            mapOf("ok" to true)
                        }.getOrElse { e ->
                            mapOf("ok" to false, "error" to (e.message ?: "failed"))
                        }
                        runOnUiThread { result.success(res) }
                    }.start()

                    "lantern_stats" -> Thread {
                        val stats = LanternService.statsMap(this)
                        runOnUiThread { result.success(stats) }
                    }.start()

                    "lantern_logs" -> Thread {
                        val logs = LanternService.logsText(this)
                        runOnUiThread { result.success(logs) }
                    }.start()

                    // -- Proton VPN management --
                    "proton_info" -> Thread {
                        val sidecar = MultiVpnService.protonSidecar ?: ProtonSidecar(this)
                        runOnUiThread { result.success(sidecar.infoMap()) }
                    }.start()

                    "proton_logs" -> Thread {
                        val logs = MultiVpnService.protonSidecar?.logsText()?.takeIf { it.isNotBlank() }
                            ?: protonAccountSidecar?.logsText().orEmpty()
                        runOnUiThread { result.success(logs) }
                    }.start()

                    "proton_account_guest" -> {
                        val fields = JSONObject()
                        call.argument<String>("name")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("name", it) }
                        call.argument<String>("upstream")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("upstream", it) }
                        startProtonJob("guest", fields, result)
                    }

                    "proton_account_login" -> {
                        val username = call.argument<String>("username")?.trim().orEmpty()
                        val password = call.argument<String>("password").orEmpty()
                        if (username.isEmpty() || password.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "unsupported_credentials"))
                        } else {
                            val fields = JSONObject().put("username", username).put("password", password)
                            call.argument<String>("name")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("name", it) }
                            call.argument<String>("upstream")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("upstream", it) }
                            startProtonJob("login", fields, result)
                        }
                    }

                    "proton_account_totp" -> {
                        val code = (call.argument<Any>("code")?.toString() ?: "").trim()
                        val jobId: Long? = synchronized(protonAccountLock) {
                            if (!protonJobActive || !protonAwaitingTotp || protonJobId == null) {
                                result.success(mapOf("ok" to false, "error" to "not_waiting_for_totp"))
                                null
                            } else if (code.length != 6 || code.any { !it.isDigit() }) {
                                result.success(mapOf("ok" to false, "error" to "invalid_totp", "state" to "waiting_totp"))
                                null
                            } else {
                                val id = protonJobId!!
                                protonAwaitingTotp = false
                                id
                            }
                        }
                        if (jobId == null) {
                            return@setMethodCallHandler
                        }
                        Thread {
                            val sidecar = accountSidecar()
                            if (!sidecar.rearmJob(jobId)) {
                                cleanupProtonJob(sidecar)
                                runOnUiThread { result.success(mapOf("ok" to false, "error" to "proton_process_exited")) }
                                return@Thread
                            }
                            val ack = sidecar.requestSimple("totp", JSONObject().put("code", code), 20_000L)
                            if (!ack.optBoolean("ok", false)) {
                                sidecar.finishJob(jobId)
                                runCatching { sidecar.requestSimple("cancel_interaction", JSONObject(), 10_000L) }
                                cleanupProtonJob(sidecar)
                                runOnUiThread { result.success(ack.toChannelMap()) }
                                return@Thread
                            }
                            val next = sidecar.awaitJob(jobId, ProtonSidecar.JOB_TIMEOUT_MS)
                            continueProtonJob(sidecar, jobId, next, result)
                        }.start()
                    }

                    "proton_account_list" -> Thread {
                        val response = accountSidecar().requestSimple("list_accounts", JSONObject(), 30_000L)
                        runOnUiThread { result.success(response.toChannelMap()) }
                    }.start()

                    "proton_account_servers" -> {
                        val accountId = call.argument<String>("account_id")?.trim().orEmpty()
                        if (accountId.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "missing_account_id"))
                        } else {
                            val fields = JSONObject().put("account_id", accountId)
                            call.argument<String>("query")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("query", it) }
                            Thread {
                                val response = accountSidecar().requestSimple("list_servers", fields, 30_000L)
                                runOnUiThread { result.success(response.toChannelMap()) }
                            }.start()
                        }
                    }

                    "proton_account_choose" -> {
                        val accountId = call.argument<String>("account_id")?.trim().orEmpty()
                        if (accountId.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "missing_account_id"))
                        } else {
                            val fields = JSONObject().put("account_id", accountId)
                            val nodeId = call.argument<String>("node_id")?.trim().orEmpty()
                            if (nodeId.isNotEmpty()) fields.put("node_id", nodeId)
                            Thread {
                                val response = accountSidecar().requestSimple("choose_server", fields, 30_000L)
                                runOnUiThread { result.success(response.toChannelMap()) }
                            }.start()
                        }
                    }

                    "proton_account_refresh" -> {
                        val accountId = call.argument<String>("account_id")?.trim().orEmpty()
                        if (accountId.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "missing_account_id"))
                        } else {
                            val fields = JSONObject().put("account_id", accountId)
                            call.argument<String>("upstream")?.trim()?.takeIf { it.isNotEmpty() }?.let { fields.put("upstream", it) }
                            startProtonJob("refresh_account", fields, result)
                        }
                    }

                    "proton_account_logout" -> {
                        val accountId = call.argument<String>("account_id")?.trim().orEmpty()
                        if (accountId.isEmpty()) {
                            result.success(mapOf("ok" to false, "error" to "missing_account_id"))
                        } else {
                            val fields = JSONObject().put("account_id", accountId)
                            if (call.argument<Boolean>("forget") == true) fields.put("forget", true)
                            Thread {
                                val response = accountSidecar().requestSimple("logout_account", fields, 60_000L)
                                runOnUiThread { result.success(response.toChannelMap()) }
                            }.start()
                        }
                    }

                    "proton_account_cancel" -> {
                        val sidecar = protonAccountSidecar
                        val jobId = synchronized(protonAccountLock) {
                            val id = protonJobId
                            protonJobActive = false
                            protonAwaitingTotp = false
                            protonJobId = null
                            id
                        }
                        if (jobId != null) sidecar?.finishJob(jobId)
                        Thread {
                            runCatching { sidecar?.requestSimple("cancel_interaction", JSONObject(), 10_000L) }
                            runOnUiThread { result.success(mapOf("ok" to true)) }
                        }.start()
                    }

                    "proton_account_close" -> {
                        Thread {
                            runCatching { protonAccountSidecar?.stop() }
                            protonAccountSidecar = null
                            cleanupProtonJob(null)
                            runOnUiThread { result.success(mapOf("ok" to true)) }
                        }.start()
                    }

                    // -- Psiphon management --
                    "psiphon_info" -> Thread {
                        val info = MultiVpnService.psiphonSidecar?.infoMap()
                            ?: mapOf(
                                "ok" to true,
                                "status" to "disconnected",
                                "active_profile" to null,
                                "region" to "",
                                "protocol" to "",
                                "sent_bytes" to 0L,
                                "received_bytes" to 0L,
                                "uptime_secs" to 0L,
                                "regions" to emptyList<String>(),
                            )
                        runOnUiThread { result.success(info) }
                    }.start()

                    "psiphon_logs" -> Thread {
                        val logs = MultiVpnService.psiphonSidecar?.logsText()
                            ?: PsiphonSidecar(this).logsText()
                        runOnUiThread { result.success(logs) }
                    }.start()

                    "psiphon_servers" -> Thread {
                        val servers = (MultiVpnService.psiphonSidecar ?: PsiphonSidecar(this)).serversList()
                        runOnUiThread { result.success(mapOf("ok" to true, "servers" to servers)) }
                    }.start()

                    else -> result.notImplemented()
                }
            }
    }

    private fun accountSidecar(): ProtonSidecar =
        protonAccountSidecar ?: ProtonSidecar(this, role = "account").also { protonAccountSidecar = it }

    private fun cleanupProtonJob(sidecar: ProtonSidecar? = null) {
        synchronized(protonAccountLock) {
            val id = protonJobId
            if (sidecar != null && id != null) sidecar.finishJob(id)
            protonJobActive = false
            protonAwaitingTotp = false
            protonJobId = null
        }
    }

    private fun startProtonJob(cmd: String, fields: JSONObject, result: MethodChannel.Result) {
        synchronized(protonAccountLock) {
            if (protonJobActive) {
                result.success(mapOf("ok" to false, "error" to "proton_job_busy", "state" to "busy"))
                return
            }
            protonJobActive = true
            protonAwaitingTotp = false
            protonJobId = null
        }
        Thread {
            val sidecar = accountSidecar()
            val job = sidecar.startJob(cmd, fields, ProtonSidecar.JOB_TIMEOUT_MS)
            if (job.id < 0L) {
                cleanupProtonJob(sidecar)
                runOnUiThread { result.success(job.response.toChannelMap()) }
                return@Thread
            }
            synchronized(protonAccountLock) { protonJobId = job.id }
            continueProtonJob(sidecar, job.id, job.response, result)
        }.start()
    }

    private fun continueProtonJob(
        sidecar: ProtonSidecar,
        jobId: Long,
        initial: JSONObject,
        result: MethodChannel.Result,
    ) {
        var response = initial
        while (true) {
            val state = response.optString("state")
            when (state) {
                "waiting_verification" -> {
                    val handoff = response.optJSONObject("handoff")
                    val outcome = if (handoff != null) {
                        awaitProtonVerification(handoff)
                    } else {
                        ProtonVerificationWindow.Outcome.Failed("invalid")
                    }
                    when (outcome) {
                        is ProtonVerificationWindow.Outcome.Success -> {
                            if (!sidecar.rearmJob(jobId)) {
                                cleanupProtonJob(sidecar)
                                runOnUiThread { result.success(mapOf("ok" to false, "error" to "proton_process_exited")) }
                                return
                            }
                            val ack = sidecar.requestSimple(
                                "verify",
                                JSONObject().put("token", outcome.token).put("type", outcome.type),
                                20_000L,
                            )
                            if (!ack.optBoolean("ok", false)) {
                                sidecar.finishJob(jobId)
                                runCatching { sidecar.requestSimple("cancel_interaction", JSONObject(), 10_000L) }
                                cleanupProtonJob(sidecar)
                                runOnUiThread { result.success(ack.toChannelMap()) }
                                return
                            }
                            response = sidecar.awaitJob(jobId, ProtonSidecar.JOB_TIMEOUT_MS)
                        }
                        is ProtonVerificationWindow.Outcome.Failed -> {
                            if (outcome.reason == "cancelled") {
                                runCatching { sidecar.requestSimple("cancel_interaction", JSONObject(), 10_000L) }
                            }
                            cleanupProtonJob(sidecar)
                            val error = if (outcome.reason == "cancelled") {
                                "verification_cancelled"
                            } else {
                                "verification_failed:${outcome.reason}"
                            }
                            runOnUiThread {
                                result.success(mapOf("ok" to false, "error" to error, "state" to "cancelled"))
                            }
                            return
                        }
                    }
                }
                "waiting_totp" -> {
                    synchronized(protonAccountLock) {
                        protonJobId = jobId
                        protonAwaitingTotp = true
                        protonJobActive = true
                    }
                    runOnUiThread { result.success(response.toChannelMap()) }
                    return
                }
                else -> {
                    cleanupProtonJob(sidecar)
                    runOnUiThread { result.success(response.toChannelMap()) }
                    return
                }
            }
        }
    }

    private fun awaitProtonVerification(handoff: JSONObject): ProtonVerificationWindow.Outcome {
        val latch = CountDownLatch(1)
        val holder = AtomicReference<ProtonVerificationWindow.Outcome?>(null)
        runOnUiThread {
            if (isFinishing || isDestroyed) {
                holder.set(ProtonVerificationWindow.Outcome.Failed("activity_closed"))
                latch.countDown()
                return@runOnUiThread
            }
            protonVerificationWindow?.cancel()
            val window = ProtonVerificationWindow(this)
            protonVerificationWindow = window
            window.open(handoff) { outcome ->
                holder.set(outcome)
                if (protonVerificationWindow === window) protonVerificationWindow = null
                latch.countDown()
            }
        }
        val finished = runCatching { latch.await(330, TimeUnit.SECONDS) }.getOrDefault(false)
        if (!finished) {
            runOnUiThread { protonVerificationWindow?.cancel() }
            return ProtonVerificationWindow.Outcome.Failed("timeout")
        }
        return holder.get() ?: ProtonVerificationWindow.Outcome.Failed("cancelled")
    }

    override fun onDestroy() {
        runCatching { protonVerificationWindow?.cancel() }
        protonVerificationWindow = null
        cleanupProtonJob(protonAccountSidecar)
        runCatching { protonAccountSidecar?.stop() }
        protonAccountSidecar = null
        super.onDestroy()
    }

    private fun ensureVpnPermission(result: MethodChannel.Result, action: () -> Unit) {
        val prepare = VpnService.prepare(this)
        if (prepare != null) {
            pendingResult?.let { prev ->
                runCatching { prev.success(mapOf("ok" to false, "error" to "connection cancelled")) }
            }
            pendingAction = action
            pendingResult = result
            startActivityForResult(prepare, REQUEST_VPN_PREPARE)
            return
        }
        action()
    }

    private fun launchLantern(
        tag: String,
        env: String,
        level: String,
        profileId: String,
        result: MethodChannel.Result,
    ) {
        MultiVpnService.cancelPendingConnect()
        MultiVpnService.activeService?.stopNow()
        stopService(Intent(this, MultiVpnService::class.java))
        LanternService.lastError = null
        LanternService.starting = true
        val intent = Intent(this, LanternService::class.java).apply {
            putExtra(LanternService.EXTRA_TAG, tag)
            putExtra(LanternService.EXTRA_ENV, env)
            putExtra(LanternService.EXTRA_LOG_LEVEL, level)
            putExtra(LanternService.EXTRA_PROFILE_ID, profileId)
        }
        try {
            startForegroundServiceCompat(intent)
        } catch (e: Exception) {
            LanternService.starting = false
            LanternService.lastError = e.message ?: "failed to start Lantern service"
            result.success(mapOf("ok" to false, "error" to LanternService.lastError))
            return
        }
        Thread {
            val deadline = System.currentTimeMillis() + 60_000L
            while (System.currentTimeMillis() < deadline) {
                if (LanternService.isConnected()) {
                    runOnUiThread { result.success(mapOf("ok" to true, "status" to "connected")) }
                    return@Thread
                }
                val err = LanternService.lastError
                if (!LanternService.starting && !err.isNullOrBlank()) {
                    runOnUiThread { result.success(mapOf("ok" to false, "error" to err)) }
                    return@Thread
                }
                Thread.sleep(300)
            }
            runOnUiThread {
                result.success(
                    mapOf(
                        "ok" to LanternService.isConnected(),
                        "error" to (LanternService.lastError ?: "Lantern connection timed out"),
                    ),
                )
            }
        }.start()
    }

    private fun startUri(uri: String, settings: Map<String, Any?>, result: MethodChannel.Result) {
        if (uri.startsWith("proton://")) {
            LanternService.activeService?.stopNow()
            LanternService.clearError()
            stopService(Intent(this, LanternService::class.java))
            val rawId = uri.removePrefix("proton://").substringBefore('#').substringBefore('?').trim()
            val profileId = if (rawId.isEmpty() || rawId == "auto") "proton-auto" else rawId
            val profile = JSONObject().put("id", profileId).put("name", "Proton VPN")
            val gen = MultiVpnService.prepareConnect("proton")
            val intent = baseServiceIntent(settings).apply {
                putExtra(MultiVpnService.EXTRA_KIND, "proton")
                putExtra(MultiVpnService.EXTRA_LABEL, "Proton VPN")
                putExtra(MultiVpnService.EXTRA_PROFILE_JSON, profile.toString())
                putExtra(MultiVpnService.EXTRA_GEN, gen)
            }
            startForegroundServiceCompat(intent)
            awaitMultiVpnReady(result, gen)
            return
        }
        if (uri.startsWith("lantern://")) {
            launchLantern(uri.removePrefix("lantern://"), "prod", "info", "", result)
            return
        }
        if (uri.startsWith("psiphon://")) {
            LanternService.activeService?.stopNow()
            LanternService.clearError()
            stopService(Intent(this, LanternService::class.java))
            val gen = MultiVpnService.prepareConnect("psiphon")
            val intent = baseServiceIntent(settings).apply {
                putExtra(MultiVpnService.EXTRA_KIND, "psiphon")
                putExtra(MultiVpnService.EXTRA_LABEL, "Psiphon")
                putExtra(MultiVpnService.EXTRA_GEN, gen)
            }
            startForegroundServiceCompat(intent)
            awaitMultiVpnReady(result, gen)
            return
        }
        val config = try {
            val mixed = (settings["mixed_port"] as? Number)?.toInt() ?: 18080
            val clash = (settings["clash_port"] as? Number)?.toInt() ?: 9090
            val dns = settings["dns_server"] as? String ?: ""
            val mtu = (settings["tun_mtu"] as? Number)?.toInt() ?: 0
            val stack = settings["tun_stack"] as? String ?: "mixed"
            val sniffing = settings["sniffing"] as? Boolean ?: false
            SingBoxConfigBuilder.fromUri(
                uri = uri,
                mixedPort = mixed,
                clashPort = clash,
                dnsServer = dns,
                tunMtu = mtu,
                tunStack = stack,
                sniffing = sniffing,
            )
        } catch (e: Exception) {
            result.success(mapOf("ok" to false, "error" to (e.message ?: "invalid link")))
            return
        }
        LanternService.activeService?.stopNow()
        LanternService.clearError()
        stopService(Intent(this, LanternService::class.java))
        val gen = MultiVpnService.prepareConnect("sing_box")
        val intent = baseServiceIntent(settings).apply {
            putExtra(MultiVpnService.EXTRA_KIND, "sing_box")
            putExtra(MultiVpnService.EXTRA_LABEL, "sing-box")
            putExtra(MultiVpnService.EXTRA_URI, uri)
            putExtra(MultiVpnService.EXTRA_CONFIG, config)
            putExtra(MultiVpnService.EXTRA_GEN, gen)
        }
        startForegroundServiceCompat(intent)
        awaitMultiVpnReady(result, gen)
    }

    private fun baseServiceIntent(settings: Map<String, Any?>): Intent =
        Intent(this, MultiVpnService::class.java).apply {
            putExtra(MultiVpnService.EXTRA_MIXED_PORT, (settings["mixed_port"] as? Number)?.toInt() ?: 18080)
            putExtra(MultiVpnService.EXTRA_CLASH_PORT, (settings["clash_port"] as? Number)?.toInt() ?: 9090)
            putExtra(MultiVpnService.EXTRA_DNS_SERVER, settings["dns_server"] as? String ?: "")
            putExtra(MultiVpnService.EXTRA_TUN_MTU, (settings["tun_mtu"] as? Number)?.toInt() ?: 0)
            putExtra(MultiVpnService.EXTRA_TUN_STACK, settings["tun_stack"] as? String ?: "mixed")
            putExtra(MultiVpnService.EXTRA_SNIFFING, settings["sniffing"] as? Boolean ?: false)
            putExtra(MultiVpnService.EXTRA_DIAL_MODE, settings["dial_mode"] as? String ?: "")
        }

    private fun awaitMultiVpnReady(result: MethodChannel.Result, expectedGen: Long) {
        Thread {
            // Longest legitimate path: a chain with a Lantern entry (~195s) or
            // Aether smart fallback (~125s) + Psiphon (~180s). Wait long enough
            // that the UI never reports timeout while a sidecar is still working.
            val deadline = System.currentTimeMillis() + 330_000L
            while (System.currentTimeMillis() < deadline) {
                val state = MultiVpnService.statusState
                val gen = MultiVpnService.connectGeneration
                // Check terminal states before the generation: failConnection bumps
                // connectGeneration, so a generation check first would mask the real
                // error and misreport every failure as "connection cancelled".
                when (state) {
                    "failed" -> {
                        val err = MultiVpnService.lastError ?: "connection failed"
                        runOnUiThread { result.success(mapOf("ok" to false, "error" to err)) }
                        return@Thread
                    }
                    "connected" -> {
                        if (gen == expectedGen) {
                            runOnUiThread {
                                result.success(
                                    mapOf(
                                        "ok" to true,
                                        "status" to "connected",
                                        "strategy" to MultiVpnService.lastStrategy,
                                    ),
                                )
                            }
                        } else {
                            runOnUiThread {
                                result.success(mapOf("ok" to false, "error" to "connection cancelled"))
                            }
                        }
                        return@Thread
                    }
                    "stopped" -> {
                        val err = MultiVpnService.lastError ?: "connection cancelled"
                        runOnUiThread { result.success(mapOf("ok" to false, "error" to err)) }
                        return@Thread
                    }
                }
                if (gen != expectedGen) {
                    // Re-check failure before reporting cancellation: failConnection
                    // bumps the generation too, and the poller may have read a stale
                    // state right before it transitioned to "failed".
                    val latest = MultiVpnService.statusState
                    if (latest == "failed") {
                        val err = MultiVpnService.lastError ?: "connection failed"
                        runOnUiThread { result.success(mapOf("ok" to false, "error" to err)) }
                    } else {
                        runOnUiThread {
                            result.success(mapOf("ok" to false, "error" to "connection cancelled"))
                        }
                    }
                    return@Thread
                }
                Thread.sleep(250)
            }
            runOnUiThread {
                result.success(mapOf("ok" to false, "error" to "connection timed out"))
            }
        }.start()
    }

    private fun startForegroundServiceCompat(intent: Intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_VPN_PREPARE) return
        val result = pendingResult ?: return
        val action = pendingAction
        pendingResult = null
        pendingAction = null
        if (resultCode == RESULT_OK && action != null) {
            action()
        } else {
            result.success(mapOf("ok" to false, "error" to "VPN permission denied"))
        }
    }

    private companion object {
        const val REQUEST_VPN_PREPARE = 1001
        const val REQUEST_NOTIF_PERM = 1002
    }
}
