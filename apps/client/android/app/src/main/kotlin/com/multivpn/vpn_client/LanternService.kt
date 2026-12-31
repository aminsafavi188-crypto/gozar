package com.multivpn.vpn_client

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import android.util.Log
import lantern.io.libbox.BridgeOptions
import lantern.io.libbox.BridgeSession
import lantern.io.libbox.ConnectionOwner
import lantern.io.libbox.InterfaceUpdateListener
import lantern.io.libbox.Libbox
import lantern.io.libbox.LocalDNSTransport
import lantern.io.libbox.NeighborUpdateListener
import lantern.io.libbox.NetworkInterface as LibboxNetworkInterface
import lantern.io.libbox.NetworkInterfaceIterator
import lantern.io.libbox.Notification
import lantern.io.libbox.PlatformUser
import lantern.io.libbox.RoutePrefix
import lantern.io.libbox.ShellSession
import lantern.io.libbox.StringIterator
import lantern.io.libbox.TunOptions
import lantern.io.libbox.WIFIState
import lantern.io.mobile.Mobile
import lantern.io.utils.FlutterEvent
import lantern.io.utils.FlutterEventEmitter
import lantern.io.utils.Opts
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.util.Locale
import java.util.TimeZone
import java.util.UUID

/**
 * Lantern Owner engine service powered by `liblantern.aar` (`Mobile` + `Libbox`).
 * Exposes status, available servers, URL speed test, settings, usage stats,
 * server switching, and logs to Flutter via static facade methods.
 */
class LanternService : VpnService() {

    private var tunFd: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeService = this
        val seq = bumpRun()
        if (intent?.action == VpnNotificationHelper.ACTION_DISCONNECT) {
            closeTun()
            stopVpnAsync()
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent == null) {
            // Restarted by the system with no request; stop instead of silently
            // auto-connecting to Smart mode.
            stopSelf()
            return START_NOT_STICKY
        }

        val tag = intent.getStringExtra(EXTRA_TAG)?.trim().orEmpty()
        val env = intent.getStringExtra(EXTRA_ENV)?.trim()?.ifEmpty { "prod" } ?: "prod"
        val logLevel = intent.getStringExtra(EXTRA_LOG_LEVEL)?.trim().orEmpty()
        val profileId = intent.getStringExtra(EXTRA_PROFILE_ID)?.trim().orEmpty()

        VpnNotificationHelper.startForegroundCompat(
            this,
            "Gozar · Lantern",
            if (tag.isEmpty()) "در حال اتصال هوشمند…" else "سرور $tag",
        )

        lastError = null
        activeProfileId = profileId.ifEmpty { null }
        starting = true

        Thread {
            runCatching {
                ensureRadianceReady(this, env, logLevel)
                if (seq != runSeq || !starting) return@runCatching
                // Give config_handler time to populate servers before calling startVPN().
                waitForServers(timeoutMs = 15_000L)
                if (seq != runSeq || !starting) return@runCatching
                if (tag.isNotEmpty() && !tag.equals("auto", ignoreCase = true) && !tag.equals("smart", ignoreCase = true)) {
                    Mobile.connectToServer(tag)
                } else {
                    Mobile.startVPN()
                }
                val deadline = System.currentTimeMillis() + 25_000L
                while (System.currentTimeMillis() < deadline && !Mobile.isVPNConnected() && seq == runSeq) {
                    Thread.sleep(300)
                }
                if (seq != runSeq || !starting) {
                    // Cancelled (disconnect or a newer run) while connecting: tear
                    // down anything that came up so a stale run can't hijack the VPN.
                    if (Mobile.isVPNConnected()) stopVpnAsync()
                    return@runCatching
                }
                if (Mobile.isVPNConnected()) {
                    startedAtMs = System.currentTimeMillis()
                    VpnNotificationHelper.startForegroundCompat(
                        this,
                        "Gozar · Lantern متصل",
                        if (tag.isEmpty()) "Smart Routing" else tag,
                    )
                } else {
                    val serversCount = runCatching { serversList(this).size }.getOrDefault(0)
                    lastError = if (serversCount == 0) {
                        "No Lantern servers fetched yet (check direct internet / DNS)"
                    } else {
                        "Lantern VPN did not connect within timeout ($serversCount servers available)"
                    }
                }
                Log.i(TAG, "lantern connected=${Mobile.isVPNConnected()} err=$lastError")
            }.onFailure { e ->
                if (seq != runSeq) return@onFailure
                Log.e(TAG, "lantern start failed", e)
                lastError = e.message ?: "lantern failed"
            }
            if (seq != runSeq) return@Thread
            starting = false
            if (!lastError.isNullOrBlank() && !isConnected()) {
                // Don't leave a dead foreground service + "Lantern" notification
                // behind when startup failed; lastError stays readable by the UI.
                runCatching { stopSelf() }
            }
        }.start()
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    override fun onDestroy() {
        if (activeService === this) activeService = null
        bumpRun()
        starting = false
        startedAtMs = 0L
        activeProfileId = null
        closeTun()
        stopVpnAsync()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopSelf()
    }

    /** Teardown requested from the Flutter UI disconnect button. */
    fun stopNow() {
        if (activeService === this) activeService = null
        bumpRun()
        starting = false
        startedAtMs = 0L
        activeProfileId = null
        lastError = null
        closeTun()
        stopVpnAsync()
        runCatching { stopSelf() }
    }

    fun closeTun() {
        runCatching { tunFd?.close() }
        tunFd = null
    }

    fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) error("android: missing vpn permission")

        val builder = Builder()
            .setSession("Gozar · Lantern")
            .setMtu(if (options.mtu > 0) options.mtu else 1500)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val inet4Address = options.inet4Address.toList()
        for (address in inet4Address) builder.addAddress(address.address(), address.prefix())

        val inet6Address = options.inet6Address.toList()
        for (address in inet6Address) builder.addAddress(address.address(), address.prefix())

        if (options.autoRoute) {
            if (options.dnsMode?.value != Libbox.DNSModeDisabled) {
                for (dnsServer in options.dnsServerAddress.toList()) builder.addDnsServer(dnsServer)
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val inet4RouteAddress = options.inet4RouteAddress.toList()
                if (inet4RouteAddress.isNotEmpty()) {
                    for (address in inet4RouteAddress) builder.addRoute(address.toIpPrefix())
                } else if (inet4Address.isNotEmpty()) {
                    builder.addRoute("0.0.0.0", 0)
                }

                val inet6RouteAddress = options.inet6RouteAddress.toList()
                if (inet6RouteAddress.isNotEmpty()) {
                    for (address in inet6RouteAddress) builder.addRoute(address.toIpPrefix())
                } else if (inet6Address.isNotEmpty()) {
                    builder.addRoute("::", 0)
                }

                for (address in options.inet4RouteExcludeAddress.toList()) {
                    builder.excludeRoute(address.toIpPrefix())
                }
                for (address in options.inet6RouteExcludeAddress.toList()) {
                    builder.excludeRoute(address.toIpPrefix())
                }
            } else {
                for (address in options.inet4RouteRange.toList()) {
                    builder.addRoute(address.address(), address.prefix())
                }
                for (address in options.inet6RouteRange.toList()) {
                    builder.addRoute(address.address(), address.prefix())
                }
            }

            for (pkg in options.includePackage.toList()) {
                runCatching { builder.addAllowedApplication(pkg) }
            }
            for (pkg in options.excludePackage.toList()) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        val pfd = builder.establish()
            ?: error("android: the application is not prepared or is revoked")
        tunFd = pfd
        return pfd.fd
    }

    private fun RoutePrefix.toIpPrefix(): IpPrefix =
        IpPrefix(InetAddress.getByName(address()), prefix())

    private class BridgePlatform(context: Context) : lantern.io.utils.PlatformInterface {
        private val appContext = context.applicationContext
        private var networkCallback: ConnectivityManager.NetworkCallback? = null
        @Volatile private var defaultListener: InterfaceUpdateListener? = null

        override fun restartService() {
            Mobile.restartVPN()
        }

        override fun postServiceClose() {
            activeService?.closeTun()
        }

        override fun localDNSTransport(): LocalDNSTransport? = null
        override fun usePlatformAutoDetectInterfaceControl(): Boolean = true
        override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
        override fun autoDetectInterfaceControl(fd: Int) {
            activeService?.protect(fd)
        }

        override fun openTun(options: TunOptions): Int {
            val svc = activeService ?: error("LanternService not active")
            return svc.openTun(options)
        }

        override fun findConnectionOwner(
            ipProtocol: Int,
            sourceAddress: String,
            sourcePort: Int,
            destinationAddress: String,
            destinationPort: Int,
        ): ConnectionOwner {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                error("android: findConnectionOwner requires API 29+")
            }
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            val uid = cm.getConnectionOwnerUid(
                ipProtocol,
                InetSocketAddress(sourceAddress, sourcePort),
                InetSocketAddress(destinationAddress, destinationPort),
            )
            if (uid == Process.INVALID_UID) error("android: connection owner not found")
            val packages = appContext.packageManager.getPackagesForUid(uid)?.toList() ?: emptyList()
            return ConnectionOwner().apply {
                userId = uid
                userName = packages.firstOrNull() ?: ""
                processPath = ""
                setAndroidPackageNames(ListStringIterator(packages))
            }
        }

        override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            defaultListener = listener
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            val callback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) = notifyDefault(network)
                override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                    notifyDefault(network)
                }
                override fun onLost(network: Network) {
                    val active = cm.activeNetwork
                    val activeCaps = active?.let { cm.getNetworkCapabilities(it) }
                    if (active != null && activeCaps != null &&
                        !activeCaps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    ) {
                        notifyDefault(active)
                    } else {
                        defaultListener?.updateDefaultInterface("", -1, false, false)
                    }
                }
            }
            networkCallback = callback
            runCatching { cm.registerDefaultNetworkCallback(callback) }
            cm.activeNetwork?.let { notifyDefault(it) }
        }

        override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            networkCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
            networkCallback = null
            defaultListener = null
        }

        private fun notifyDefault(network: Network) {
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            val caps = cm.getNetworkCapabilities(network) ?: return
            // Never report our own VPN tun0 as the default interface: that would
            // make radiance dial its outbounds through itself (routing loop).
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
            val name = cm.getLinkProperties(network)?.interfaceName ?: return
            val index = runCatching { NetworkInterface.getByName(name)?.index ?: -1 }.getOrDefault(-1)
            val expensive = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            val constrained = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED)
            defaultListener?.updateDefaultInterface(name, index, expensive, constrained)
        }

        override fun getInterfaces(): NetworkInterfaceIterator {
            val cm = appContext.getSystemService(ConnectivityManager::class.java)
            val javaInterfaces = NetworkInterface.getNetworkInterfaces().toList()
            val result = mutableListOf<LibboxNetworkInterface>()
            for (network in cm.allNetworks) {
                val linkProperties = cm.getLinkProperties(network) ?: continue
                val caps = cm.getNetworkCapabilities(network) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val name = linkProperties.interfaceName ?: continue
                val iface = javaInterfaces.find { it.name == name } ?: continue
                val dnsServer = linkProperties.dnsServers.mapNotNull { it.plainHostAddress() }
                val gateway = linkProperties.routes
                    .filter { it.destination.prefixLength == 0 }
                    .mapNotNull { it.gateway }
                    .filterNot { it.isAnyLocalAddress }
                    .mapNotNull { it.plainHostAddress() }
                val type = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                val mtu = runCatching { iface.mtu }.getOrDefault(0)
                val addresses = iface.interfaceAddresses.mapNotNull { addr ->
                    // Strip IPv6 zone id ("%wlan0"): Go netip.MustParsePrefix panics on zones.
                    val host = addr.address?.plainHostAddress() ?: return@mapNotNull null
                    "$host/${addr.networkPrefixLength}"
                }
                var flags = 0
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    flags = flags or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                }
                if (iface.isLoopback) flags = flags or OsConstants.IFF_LOOPBACK
                if (iface.isPointToPoint) flags = flags or OsConstants.IFF_POINTOPOINT
                if (iface.supportsMulticast()) flags = flags or OsConstants.IFF_MULTICAST
                val metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                result.add(
                    LibboxNetworkInterface().apply {
                        index = iface.index
                        this.mtu = mtu
                        this.name = name
                        this.addresses = ListStringIterator(addresses)
                        this.flags = flags
                        this.type = type
                        this.dnsServer = ListStringIterator(dnsServer)
                        this.gateway = ListStringIterator(gateway)
                        this.metered = metered
                    },
                )
            }
            val iter = result.iterator()
            return object : NetworkInterfaceIterator {
                override fun hasNext(): Boolean = iter.hasNext()
                override fun next(): LibboxNetworkInterface = iter.next()
            }
        }

        override fun underNetworkExtension(): Boolean = false
        override fun includeAllNetworks(): Boolean = false
        override fun readWIFIState(): WIFIState = WIFIState("", "")
        override fun clearDNSCache() {}
        override fun sendNotification(notification: Notification?) {}
        override fun cancelNotification(identifier: String?, typeID: Int) {}
        override fun startNeighborMonitor(listener: NeighborUpdateListener?) {}
        override fun closeNeighborMonitor(listener: NeighborUpdateListener?) {}
        override fun registerMyInterface(name: String?) {}
        override fun usePlatformShell(): Boolean = false
        override fun checkPlatformShell() { error("platform shell is not available") }
        override fun openShellSession(
            user: PlatformUser?,
            command: String?,
            environ: StringIterator?,
            term: String?,
            rows: Int,
            cols: Int,
        ): ShellSession = throw UnsupportedOperationException("platform shell is not available")
        override fun lookupUser(username: String?): PlatformUser =
            throw UnsupportedOperationException("platform shell is not available")
        override fun lookupSFTPServer(): String = error("sftp is not available")
        override fun readSystemSSHHostKey(): String = error("not supported")
        override fun tailscaleHostname(): String = "multivpn"
        override fun usePlatformBridge(): Boolean = false
        override fun createBridge(options: BridgeOptions?): BridgeSession =
            throw UnsupportedOperationException("platform bridge is not available")
    }

    companion object {
        private const val TAG = "LanternService"
        const val EXTRA_TAG = "com.multivpn.vpn_client.LANTERN_TAG"
        const val EXTRA_ENV = "com.multivpn.vpn_client.LANTERN_ENV"
        const val EXTRA_LOG_LEVEL = "com.multivpn.vpn_client.LANTERN_LOG_LEVEL"
        const val EXTRA_PROFILE_ID = "com.multivpn.vpn_client.LANTERN_PROFILE_ID"

        @Volatile var activeService: LanternService? = null
        @Volatile private var bridgePlatform: BridgePlatform? = null
        private val initLock = Any()
        private val eventEmitter = object : FlutterEventEmitter {
            override fun sendEvent(event: FlutterEvent) {
                Log.d(TAG, "lantern event ${event.type}: ${event.message}")
            }
        }

        @Volatile var starting: Boolean = false
        @Volatile var radianceReady: Boolean = false
        @Volatile var activeProfileId: String? = null
        @Volatile var lastError: String? = null
        @Volatile var startedAtMs: Long = 0L
        @Volatile var stopping: Boolean = false
        @Volatile private var runSeq: Long = 0L

        @Synchronized
        fun bumpRun(): Long = ++runSeq

        fun clearError() {
            lastError = null
        }

        /** Stops Radiance's VPN once, tracking completion so chain hops sharing the
         *  same data directory can wait for the shutdown to finish first. */
        private fun stopVpnAsync() {
            if (stopping) return
            stopping = true
            Thread {
                runCatching {
                    if (Mobile.isRadianceConnected() || Mobile.isVPNConnected()) Mobile.stopVPN()
                }.onFailure { Log.e(TAG, "lantern stop failed", it) }
                stopping = false
            }.start()
        }

        private fun lanternDataDir(ctx: Context): File =
            File(ctx.filesDir, "lantern").apply { mkdirs() }

        private fun persistentDeviceId(ctx: Context): String {
            val file = File(lanternDataDir(ctx), "deviceid.txt")
            return runCatching {
                if (file.exists()) {
                    file.readText().trim().takeIf { it.isNotEmpty() }
                        ?: UUID.randomUUID().toString().also { file.writeText(it) }
                } else {
                    UUID.randomUUID().toString().also { file.writeText(it) }
                }
            }.getOrDefault("multivpn-device")
        }

        private fun buildOpts(ctx: Context, dataDir: File, env: String, level: String): Opts {
            val platform = bridgePlatform ?: BridgePlatform(ctx.applicationContext).also { bridgePlatform = it }
            return Opts().apply {
                this.dataDir = dataDir.path
                logDir = dataDir.path
                logLevel = level
                deviceid = persistentDeviceId(ctx)
                appVersion = "dev"
                locale = Locale.getDefault().language
                timeZone = TimeZone.getDefault().id
                this.env = env
                this.platform = platform
            }
        }

        fun ensureRadianceReady(ctx: Context, env: String = "prod", level: String = "info") {
            synchronized(initLock) {
                val app = ctx.applicationContext
                val dataDir = lanternDataDir(app)
                if (!radianceReady || !runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                    Mobile.initLogging(dataDir.path, dataDir.path, level)
                    val o = buildOpts(app, dataDir, env, level)
                    runCatching { Mobile.startIPCServer(o.platform, o) }
                    Mobile.setupRadiance(o, eventEmitter)
                    // Mobile.setupRadiance calls libbox.Setup(FixAndroidStack=true) with
                    // empty BasePath; immediately restore writable paths for MultiVpnService.
                    runCatching { LibboxInit.ensureSetup(app) }
                    radianceReady = true
                    Log.i(TAG, "radiance initialized (dataDir=${dataDir.path})")
                }
            }
        }

        private fun rawServersJson(): String =
            runCatching { Mobile.getAvailableServers() }.getOrDefault("")

        private fun parseServersRaw(raw: String): List<Map<String, Any?>> {
            val trimmed = raw.trim()
            if (trimmed.isEmpty() || trimmed == "null") return emptyList()
            val arr = if (trimmed.startsWith("[")) {
                JSONArray(trimmed)
            } else {
                val obj = JSONObject(trimmed)
                obj.optJSONArray("servers") ?: JSONArray()
            }
            val out = mutableListOf<Map<String, Any?>>()
            for (i in 0 until arr.length()) {
                val item = arr.optJSONObject(i) ?: continue
                out.add(slimServer(item))
            }
            return out
        }

        fun waitForServers(timeoutMs: Long = 8_000L): List<Map<String, Any?>> {
            val deadline = System.currentTimeMillis() + timeoutMs
            while (System.currentTimeMillis() < deadline) {
                val parsed = parseServersRaw(rawServersJson())
                if (parsed.isNotEmpty()) return parsed
                runCatching { Thread.sleep(350) }
            }
            return parseServersRaw(rawServersJson())
        }

        fun isConnected(): Boolean =
            runCatching { Mobile.isVPNConnected() }.getOrDefault(false)

        fun statusState(): String = when {
            isConnected() -> "connected"
            starting -> "starting"
            !lastError.isNullOrBlank() -> "failed"
            else -> "stopped"
        }

        fun infoMap(ctx: Context? = null): Map<String, Any?> {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            val connected = isConnected()
            val selJson = if (radianceReady) {
                runCatching { Mobile.getSelectedServerJSON() }.getOrNull()
            } else null
            val selected = selJson?.let { raw ->
                runCatching {
                    val obj = JSONObject(raw)
                    slimServer(obj)
                }.getOrNull()
            }
            return mapOf(
                "ok" to true,
                "status" to if (connected) "connected" else if (starting) "connecting" else "disconnected",
                "active_profile" to activeProfileId,
                "selected" to selected,
                "error" to lastError,
            )
        }

        private fun slimServer(s: JSONObject): Map<String, Any?> {
            val loc = s.optJSONObject("location")
            val hist = s.optJSONObject("selection_history")
            val latency: Int? = when {
                s.has("latency_ms") && !s.isNull("latency_ms") ->
                    s.optLong("latency_ms").toInt()
                hist != null && hist.has("last_success_delay_ms") && !hist.isNull("last_success_delay_ms") ->
                    hist.optLong("last_success_delay_ms").toInt()
                else -> null
            }
            val failures: Int = when {
                s.has("failures") && !s.isNull("failures") -> s.optInt("failures", 0)
                hist != null && hist.has("consecutive_failures") && !hist.isNull("consecutive_failures") ->
                    hist.optLong("consecutive_failures", 0L).toInt()
                else -> 0
            }
            return linkedMapOf(
                "tag" to s.optString("tag"),
                "type" to s.optString("type"),
                "is_lantern" to s.optBoolean("isLantern", false),
                "city" to (loc?.optString("city")?.takeIf { it.isNotEmpty() } ?: s.optString("city")),
                "country" to (loc?.optString("country")?.takeIf { it.isNotEmpty() } ?: s.optString("country")),
                "country_code" to (loc?.optString("country_code")?.takeIf { it.isNotEmpty() } ?: s.optString("country_code")),
                "latency_ms" to latency,
                "failures" to failures,
            )
        }

        fun serversList(ctx: Context? = null): List<Map<String, Any?>> {
            if (ctx != null) {
                runCatching { ensureRadianceReady(ctx) }
                val immediate = parseServersRaw(rawServersJson())
                if (immediate.isNotEmpty()) return immediate
                runCatching { Mobile.sendConfigRequest() }
                return waitForServers(timeoutMs = 7_000L)
            }
            if (!radianceReady && !runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                return emptyList()
            }
            return parseServersRaw(rawServersJson())
        }

        fun testServers(ctx: Context? = null): List<Map<String, Any?>> {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            if (radianceReady || runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                runCatching { Mobile.runURLTests() }
                    .onFailure { Log.w(TAG, "runURLTests failed: ${it.message}") }
            }
            return serversList(ctx)
        }

        fun settingsMap(ctx: Context? = null): Map<String, Any?> {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            if (!radianceReady && !runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                return emptyMap()
            }
            val raw = Mobile.getSettings()
            return jsonToMap(JSONObject(raw))
        }

        fun patchSettings(updates: Map<String, Any?>, ctx: Context? = null): Map<String, Any?> {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            if (radianceReady || runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                Mobile.patchSettings(JSONObject(updates).toString())
            }
            return settingsMap(ctx)
        }

        fun selectServer(tag: String, ctx: Context? = null) {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            Mobile.connectToServer(tag)
        }

        fun restart() {
            Mobile.restartVPN()
        }

        fun statsMap(ctx: Context? = null): Map<String, Any?> {
            if (ctx != null) runCatching { ensureRadianceReady(ctx) }
            val uptime = if (isConnected() && startedAtMs > 0L) {
                ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
            } else 0L
            var monthUp = 0L
            var monthDown = 0L
            if (radianceReady || runCatching { Mobile.isRadianceConnected() }.getOrDefault(false)) {
                runCatching {
                    val j = JSONObject(Mobile.getUsageStats())
                    monthUp = j.optLong("month_up", j.optLong("upload", 0L))
                    monthDown = j.optLong("month_down", j.optLong("download", 0L))
                }
            }
            return mapOf(
                "ok" to true,
                "month_up" to monthUp,
                "month_down" to monthDown,
                "uptime_secs" to uptime,
            )
        }

        fun logsText(ctx: Context): String = runCatching {
            val dir = lanternDataDir(ctx)
            val logs = dir.listFiles { _, name -> name.endsWith(".log") || name.contains("lantern") }
                ?.sortedByDescending { it.lastModified() }
                ?: emptyList()
            val f = logs.firstOrNull { it.isFile } ?: return ""
            val txt = f.readText()
            if (txt.length > 48_000) txt.takeLast(48_000) else txt
        }.getOrDefault("")

        fun jsonToMap(obj: JSONObject): Map<String, Any?> {
            val out = linkedMapOf<String, Any?>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                out[k] = unwrapJson(obj.opt(k))
            }
            return out
        }

        private fun unwrapJson(v: Any?): Any? = when (v) {
            null, JSONObject.NULL -> null
            is JSONObject -> jsonToMap(v)
            is JSONArray -> List(v.length()) { i -> unwrapJson(v.opt(i)) }
            else -> v
        }
    }
}
