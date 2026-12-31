package com.multivpn.vpn_client

import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.util.Log
import lantern.io.libbox.BridgeOptions
import lantern.io.libbox.BridgeSession
import lantern.io.libbox.CommandServer
import lantern.io.libbox.CommandServerHandler
import lantern.io.libbox.ConnectionOwner
import lantern.io.libbox.InterfaceUpdateListener
import lantern.io.libbox.Libbox
import lantern.io.libbox.LocalDNSTransport
import lantern.io.libbox.NeighborUpdateListener
import lantern.io.libbox.NetworkInterface as LibboxNetworkInterface
import lantern.io.libbox.NetworkInterfaceIterator
import lantern.io.libbox.Notification
import lantern.io.libbox.OverrideOptions
import lantern.io.libbox.PlatformInterface
import lantern.io.libbox.PlatformUser
import lantern.io.libbox.RoutePrefix
import lantern.io.libbox.RoutePrefixIterator
import lantern.io.libbox.ShellSession
import lantern.io.libbox.StringIterator
import lantern.io.libbox.SystemProxyStatus
import lantern.io.libbox.TunOptions
import lantern.io.libbox.WIFIState
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket

internal class ListStringIterator(private val items: List<String>) : StringIterator {
    private var index = 0
    override fun hasNext(): Boolean = index < items.size
    override fun next(): String = items[index++]
    override fun len(): Int = items.size
}

internal fun RoutePrefixIterator.toList(): List<RoutePrefix> {
    val result = mutableListOf<RoutePrefix>()
    while (hasNext()) result.add(next())
    return result
}

internal fun StringIterator.toList(): List<String> {
    val result = mutableListOf<String>()
    while (hasNext()) result.add(next())
    return result
}

internal fun java.net.InetAddress.plainHostAddress(): String? =
    hostAddress?.substringBefore('%')?.takeIf { it.isNotEmpty() }

/**
 * Unified Android VpnService backed by sing-box `libbox` plus sidecar
 * providers (`libaether.so` & `libpsiphon.so`). Supports single-hop profiles
 * and multi-hop `detour` chains.
 */
class MultiVpnService : VpnService(), PlatformInterface, CommandServerHandler {

    private var tunFd: ParcelFileDescriptor? = null
    private var commandServer: CommandServer? = null
    @Volatile private var lastConfig: String? = null
    @Volatile private var sidecarsActive = false
    private val sidecarLock = Any()
    private val aetherSidecars = mutableListOf<AetherSidecar>()
    private val psiphonSidecars = mutableListOf<PsiphonSidecar>()
    private val lanternSidecars = mutableListOf<LanternHopSidecar>()
    private val xraySidecars = mutableListOf<XrayDialModeSidecar>()
    private val protonSidecars = mutableListOf<ProtonSidecar>()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var defaultListener: InterfaceUpdateListener? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == VpnNotificationHelper.ACTION_DISCONNECT) {
            stopAll()
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent == null) {
            // System restarted the service after a kill with no config; the TUN
            // cannot be restored, so stop cleanly instead of entering a zombie state.
            stopAll()
            stopSelf()
            return START_NOT_STICKY
        }

        val kind = intent.getStringExtra(EXTRA_KIND) ?: "sing_box"
        val label = intent.getStringExtra(EXTRA_LABEL)?.ifBlank { "Gozar" } ?: "Gozar"
        val clashPort = intent.getIntExtra(EXTRA_CLASH_PORT, 9090)
        val mixedPort = intent.getIntExtra(EXTRA_MIXED_PORT, 18080)
        val dnsServer = intent.getStringExtra(EXTRA_DNS_SERVER) ?: ""
        val tunMtu = intent.getIntExtra(EXTRA_TUN_MTU, 0)
        val tunStack = intent.getStringExtra(EXTRA_TUN_STACK) ?: "mixed"
        val sniffing = intent.getBooleanExtra(EXTRA_SNIFFING, false)
        val globalDialMode = intent.getStringExtra(EXTRA_DIAL_MODE)?.trim().orEmpty()

        VpnNotificationHelper.startForegroundCompat(
            this,
            "Gozar · $label",
            "در حال برقراری تونل…",
        )
        activeService = this

        var seq = 0L
        var stale = false
        synchronized(runtimeLock) {
            val intentGen = intent.getLongExtra(EXTRA_GEN, 0L)
            if (intentGen > 0L && intentGen < connectGeneration) {
                stale = true
            } else {
                if (intentGen <= 0L) {
                    connectGeneration++
                }
                seq = connectGeneration
                statusState = "starting"
                activeEngine = kind
                lastError = null
                lastStrategy = null
                currentClashPort = clashPort
                currentMixedPort = mixedPort
            }
        }
        if (stale) {
            // A newer connect (or a cancel that bumped the generation) superseded
            // this intent. If nothing is active any more, don't leave the freshly
            // started service stuck with the "starting" foreground notification.
            val idle = synchronized(runtimeLock) {
                statusState != "starting" && statusState != "connected"
            }
            if (idle) {
                stopAll()
                runCatching { stopSelf() }
            }
            return START_NOT_STICKY
        }
        Thread {
            val attemptAether = mutableListOf<AetherSidecar>()
            val attemptPsiphon = mutableListOf<PsiphonSidecar>()
            val attemptLantern = mutableListOf<LanternHopSidecar>()
            val attemptXray = mutableListOf<XrayDialModeSidecar>()
            val attemptProton = mutableListOf<ProtonSidecar>()

            /** Attaches a sidecar to this attempt only if this generation is still
             *  current, so a stale start thread can never leak into a newer session. */
            fun <T> claimSidecar(local: MutableList<T>, item: T, register: () -> Unit) {
                local.add(item)
                synchronized(sidecarLock) {
                    if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                    register()
                }
            }

            /** Cancels and removes only the sidecars created by this attempt. */
            fun releaseAttempt() {
                synchronized(sidecarLock) {
                    attemptAether.forEach { aetherSidecars.remove(it) }
                    attemptPsiphon.forEach { psiphonSidecars.remove(it) }
                    attemptLantern.forEach { lanternSidecars.remove(it) }
                    attemptXray.forEach { xraySidecars.remove(it) }
                    attemptProton.forEach { protonSidecars.remove(it) }
                    if (aetherSidecar?.let { ref -> attemptAether.any { it === ref } } == true) aetherSidecar = null
                    if (psiphonSidecar?.let { ref -> attemptPsiphon.any { it === ref } } == true) psiphonSidecar = null
                    if (lanternHopSidecar?.let { ref -> attemptLantern.any { it === ref } } == true) lanternHopSidecar = null
                    if (xraySidecar?.let { ref -> attemptXray.any { it === ref } } == true) xraySidecar = null
                    if (protonSidecar?.let { ref -> attemptProton.any { it === ref } } == true) protonSidecar = null
                }
                attemptAether.forEach { runCatching { it.cancel() } }
                attemptPsiphon.forEach { runCatching { it.cancel() } }
                attemptLantern.forEach { runCatching { it.cancel() } }
                attemptXray.forEach { runCatching { it.cancel() } }
                attemptProton.forEach { runCatching { it.cancel() } }
            }

            try {
                if (!stopSidecarsForGen(seq)) return@Thread
                if (seq != connectGeneration) return@Thread
                // A previous Gozar tunnel (e.g. a single sing-box profile) must
                // be closed before new sidecars start, otherwise its TUN
                // captures their bootstrap sockets and handshakes loop/fail.
                closeActiveTunnelForRestart()
                // A third-party VPN (e.g. another proxy app) captures our app's
                // traffic before this service has its own TUN up. That breaks
                // Psiphon's bootstrap DNS / server connections (fake-IP DNS or
                // blocked path). Taking over the VPN slot with a route-less
                // bootstrap TUN revokes it while keeping normal traffic on the
                // underlying network.
                if (kind == "psiphon" || kind == "proton" || kind == "chain") {
                    takeoverForeignVpn(seq)
                }
                val deferredStarts = mutableListOf<() -> Unit>()
                var prefixNeedsMainConfig = false
                val configJson = when (kind) {
                    "aether" -> {
                        val pJson = JSONObject(intent.getStringExtra(EXTRA_PROFILE_JSON) ?: "{}")
                        val hints = intent.getStringExtra(EXTRA_HINTS_JSON)?.let {
                            runCatching { JSONObject(it) }.getOrNull()
                        }
                        val dialMode = pJson.optString("dial_mode").trim()
                        var dialModeUpstream: String? = null
                        val effectiveProfile = pJson
                        if (dialMode.isNotEmpty() && pJson.optString("upstream").isBlank()) {
                            val xray = XrayDialModeSidecar(this)
                            claimSidecar(attemptXray, xray) {
                                xraySidecars.add(xray)
                                xraySidecar = xray
                            }
                            val xPort = xray.start(dialMode, XrayDialModeSidecar.DEFAULT_PORT)
                            dialModeUpstream = "socks5://127.0.0.1:$xPort"
                        }
                        val aether = AetherSidecar(this)
                        claimSidecar(attemptAether, aether) {
                            aetherSidecars.add(aether)
                            aetherSidecar = aether
                        }
                        val port = aether.startProfile(
                            effectiveProfile,
                            hintSniCsv = hints?.optString("sni_csv"),
                            hintNeedsFragment = hints?.optBoolean("needs_fragment", false) ?: false,
                            hintH2Peer = hints?.optString("best_h2_peer"),
                            hintUdpPeer = hints?.optString("best_udp_peer"),
                            dialModeUpstream = dialModeUpstream,
                        )
                        sidecarsActive = true
                        synchronized(runtimeLock) { lastStrategy = aether.lastStrategy }
                        // Sidecars run in our UID with addDisallowedApplication(packageName),
                        // which excludes our UID from tun0 policy routing and breaks
                        // sing-box's `mixed`/`system` TCP socket redirect. Use `gvisor`
                        // userspace netstack when any sidecar is active.
                        SingBoxConfigBuilder.aetherComposerConfig(
                            port = port,
                            mixedPort = mixedPort,
                            clashPort = clashPort,
                            dnsServer = dnsServer,
                            tunMtu = tunMtu,
                            tunStack = "gvisor",
                            sniffing = sniffing,
                        )
                    }
                    "psiphon" -> {
                        val pJson = intent.getStringExtra(EXTRA_PROFILE_JSON)?.let {
                            runCatching { JSONObject(it) }.getOrNull()
                        }
                        val psiphon = PsiphonSidecar(this)
                        claimSidecar(attemptPsiphon, psiphon) {
                            psiphonSidecars.add(psiphon)
                            psiphonSidecar = psiphon
                        }
                        if (!psiphon.start(pJson)) {
                            throw IllegalStateException(
                                "Psiphon failed to connect: ${psiphon.lastFailure ?: psiphon.logTail()}",
                            )
                        }
                        sidecarsActive = true
                        SingBoxConfigBuilder.psiphonComposerConfig(
                            port = psiphon.activePort,
                            mixedPort = mixedPort,
                            clashPort = clashPort,
                            dnsServer = dnsServer,
                            tunMtu = tunMtu,
                            tunStack = "gvisor",
                            sniffing = sniffing,
                        )
                    }
                    "proton" -> {
                        val pJson = intent.getStringExtra(EXTRA_PROFILE_JSON)?.let {
                            runCatching { JSONObject(it) }.getOrNull()
                        } ?: JSONObject()
                        val dialMode = pJson.optString("dial_mode").trim()
                        var dialModeUpstream: String? = null
                        if (dialMode.isNotEmpty() &&
                            pJson.optString("upstream").isBlank() &&
                            pJson.optString("upstream_proxy_url").isBlank()
                        ) {
                            val xray = XrayDialModeSidecar(this)
                            claimSidecar(attemptXray, xray) {
                                xraySidecars.add(xray)
                                xraySidecar = xray
                            }
                            val xPort = xray.start(dialMode, XrayDialModeSidecar.DEFAULT_PORT)
                            dialModeUpstream = "socks5://127.0.0.1:$xPort"
                        }
                        val proton = ProtonSidecar(this)
                        claimSidecar(attemptProton, proton) {
                            protonSidecars.add(proton)
                            protonSidecar = proton
                        }
                        if (!proton.connect(pJson, upstreamProxyUrl = dialModeUpstream)) {
                            throw IllegalStateException(
                                "Proton VPN failed to connect: ${proton.lastFailure ?: proton.logTail()}",
                            )
                        }
                        sidecarsActive = true
                        synchronized(runtimeLock) { lastStrategy = proton.lastStrategy }
                        SingBoxConfigBuilder.psiphonComposerConfig(
                            port = proton.activePort,
                            mixedPort = mixedPort,
                            clashPort = clashPort,
                            dnsServer = dnsServer,
                            tunMtu = tunMtu,
                            tunStack = "gvisor",
                            sniffing = sniffing,
                        )
                    }
                    "chain" -> {
                        val chainJson = JSONArray(intent.getStringExtra(EXTRA_CHAIN_JSON) ?: "[]")
                        val hops = mutableListOf<JSONObject>()
                        val detourlessHops = mutableSetOf<Int>()
                        val protonHelperRoutes = mutableListOf<Pair<Int, String>>()
                        var nextLocalPort = 18190
                        var usedSidecar = false
                        for (i in 0 until chainJson.length()) {
                            if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                            val hopObj = chainJson.getJSONObject(i)
                            val uri = hopObj.optString("uri")
                            val hopKind = hopObj.optString("kind")
                            when {
                                hopKind == "aether" || uri.startsWith("aether://") -> {
                                    val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                    val profileDialMode = pJson.optString("dial_mode").trim()
                                    var dialModeUpstream: String? = null
                                    var prefixUpstream: String? = null
                                    var needHelper = false
                                    var effectiveProfile = pJson
                                    if (hops.isNotEmpty()) {
                                        // Non-entry Aether: dial its MASQUE connection
                                        // through the prefix chain so a TCP-only prefix
                                        // gains a UDP-capable tunnel (e.g. CF worker ->
                                        // Aether H2 -> Proton WireGuard). Aether only has
                                        // one --upstream slot (taken by the prefix), so
                                        // dial_mode applies when Aether is standalone or
                                        // the entry hop, not behind another hop.
                                        val last = hops.last()
                                        val localSocks = last.optString("type") == "socks" &&
                                            last.optString("server") == "127.0.0.1" &&
                                            last.optInt("server_port") > 0
                                        if (localSocks) {
                                            prefixUpstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                        } else {
                                            val helperPort = nextLocalPort++
                                            val prefixTag = last.optString("tag")
                                            protonHelperRoutes.add(helperPort to prefixTag)
                                            prefixUpstream = "socks5://127.0.0.1:$helperPort"
                                            needHelper = true
                                        }
                                    } else {
                                        // Entry Aether: SNI Spoof / Dial Mode via bundled
                                        // libxray.so — strictly per-profile (never inherits
                                        // sing-box's global dialMode setting).
                                        val dialMode = profileDialMode
                                        if (dialMode.isNotEmpty() && pJson.optString("upstream").isBlank()) {
                                            val xray = XrayDialModeSidecar(this)
                                            claimSidecar(attemptXray, xray) {
                                                xraySidecars.add(xray)
                                                xraySidecar = xray
                                            }
                                            val xPort = xray.start(dialMode, nextLocalPort++)
                                            dialModeUpstream = "socks5://127.0.0.1:$xPort"
                                        }
                                    }
                                    val port = nextLocalPort++
                                    val aether = AetherSidecar(this)
                                    claimSidecar(attemptAether, aether) {
                                        aetherSidecars.add(aether)
                                        aetherSidecar = aether
                                    }
                                    val deferStart = needHelper || (prefixUpstream != null && prefixNeedsMainConfig)
                                    if (deferStart) {
                                        prefixNeedsMainConfig = true
                                        deferredStarts.add {
                                            if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                            aether.startProfile(
                                                effectiveProfile,
                                                overridePort = port,
                                                dialModeUpstream = dialModeUpstream,
                                                upstreamProxyUrl = prefixUpstream,
                                            )
                                            synchronized(runtimeLock) { lastStrategy = aether.lastStrategy }
                                        }
                                    } else {
                                        aether.startProfile(
                                            effectiveProfile,
                                            overridePort = port,
                                            dialModeUpstream = dialModeUpstream,
                                            upstreamProxyUrl = prefixUpstream,
                                        )
                                        synchronized(runtimeLock) { lastStrategy = aether.lastStrategy }
                                    }
                                    usedSidecar = true
                                    if (prefixUpstream != null) detourlessHops.add(i)
                                    hops.add(SingBoxConfigBuilder.socksOutbound("hop${i + 1}-aether", "127.0.0.1", port))
                                }
                                hopKind == "psiphon" || uri.startsWith("psiphon://") -> {
                                    val pJson = hopObj.optJSONObject("profile")
                                    val psiphon = PsiphonSidecar(this)
                                    claimSidecar(attemptPsiphon, psiphon) {
                                        psiphonSidecars.add(psiphon)
                                        psiphonSidecar = psiphon
                                    }
                                    val port = nextLocalPort++
                                    // A non-entry Psiphon hop must dial its own
                                    // connections through the prefix chain: a local
                                    // SOCKS provider directly, otherwise an embedded
                                    // helper inbound in the main sing-box config.
                                    var upstream: String? = null
                                    var needHelper = false
                                    if (hops.isNotEmpty()) {
                                        val last = hops.last()
                                        val localSocks = last.optString("type") == "socks" &&
                                            last.optString("server") == "127.0.0.1" &&
                                            last.optInt("server_port") > 0
                                        if (localSocks) {
                                            upstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                        } else {
                                            val helperPort = nextLocalPort++
                                            val prefixTag = last.optString("tag")
                                            protonHelperRoutes.add(helperPort to prefixTag)
                                            upstream = "socks5://127.0.0.1:$helperPort"
                                            needHelper = true
                                        }
                                    }
                                    val deferStart = needHelper || (upstream != null && prefixNeedsMainConfig)
                                    val startHop = {
                                        if (!psiphon.start(
                                                pJson,
                                                overridePort = port,
                                                upstreamProxyUrl = upstream,
                                            )
                                        ) {
                                            throw IllegalStateException(
                                                "Psiphon hop failed: ${psiphon.lastFailure ?: psiphon.logTail()}",
                                            )
                                        }
                                    }
                                    if (deferStart) {
                                        prefixNeedsMainConfig = true
                                        deferredStarts.add {
                                            if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                            startHop()
                                        }
                                    } else {
                                        startHop()
                                    }
                                    if (upstream != null) detourlessHops.add(i)
                                    usedSidecar = true
                                    hops.add(SingBoxConfigBuilder.socksOutbound("hop${i + 1}-psiphon", "127.0.0.1", port))
                                }
                                hopKind == "proton" || uri.startsWith("proton://") -> {
                                    val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                    val proton = ProtonSidecar(this)
                                    claimSidecar(attemptProton, proton) {
                                        protonSidecars.add(proton)
                                        protonSidecar = proton
                                    }
                                    val port = nextLocalPort++
                                    // A non-entry Proton hop carries its inner WireGuard UDP
                                    // through the prefix chain: a local SOCKS provider
                                    // directly, otherwise a SOCKS5 helper inbound embedded
                                    // in the main sing-box config (a separate libbox service
                                    // would be replaced when the main chain config starts).
                                    var upstream: String? = null
                                    var needHelper = false
                                    if (hops.isNotEmpty()) {
                                        val last = hops.last()
                                        val localSocks = last.optString("type") == "socks" &&
                                            last.optString("server") == "127.0.0.1" &&
                                            last.optInt("server_port") > 0
                                        if (localSocks) {
                                            upstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                        } else {
                                            val helperPort = nextLocalPort++
                                            val prefixTag = last.optString("tag")
                                            protonHelperRoutes.add(helperPort to prefixTag)
                                            upstream = "socks5://127.0.0.1:$helperPort"
                                            needHelper = true
                                        }
                                    }
                                    val deferConnect = needHelper || (upstream != null && prefixNeedsMainConfig)
                                    val connectHop = {
                                        if (!proton.connect(
                                                pJson,
                                                overridePort = port,
                                                upstreamProxyUrl = upstream,
                                            )
                                        ) {
                                            throw IllegalStateException(
                                                "Proton VPN hop failed: ${proton.lastFailure ?: proton.logTail()}",
                                            )
                                        }
                                        synchronized(runtimeLock) { lastStrategy = proton.lastStrategy }
                                    }
                                    if (deferConnect) {
                                        prefixNeedsMainConfig = true
                                        deferredStarts.add {
                                            if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                            connectHop()
                                        }
                                    } else {
                                        connectHop()
                                    }
                                    if (upstream != null) detourlessHops.add(i)
                                    usedSidecar = true
                                    hops.add(SingBoxConfigBuilder.socksOutbound("hop${i + 1}-proton", "127.0.0.1", port))
                                }
                                hopKind == "lantern" || uri.startsWith("lantern://") -> {
                                    if (i > 0) {
                                        throw IllegalStateException("Lantern can only be the first hop (entry) in a chain")
                                    }
                                    val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                    val tag = pJson.optString("tag").trim()
                                    val env = pJson.optString("environment").trim().ifEmpty { "prod" }
                                    val level = pJson.optString("log_level").trim().ifEmpty { "info" }
                                    val lantern = LanternHopSidecar(this)
                                    claimSidecar(attemptLantern, lantern) {
                                        lanternSidecars.add(lantern)
                                        lanternHopSidecar = lantern
                                    }
                                    val port = lantern.start(
                                        tag = tag,
                                        environment = env,
                                        logLevel = level,
                                        port = LanternHopSidecar.DEFAULT_PORT,
                                    )
                                    usedSidecar = true
                                    synchronized(runtimeLock) {
                                        lastStrategy = if (tag.isEmpty() || tag.equals("smart", true) || tag.equals("auto", true)) {
                                            "Lantern · Smart"
                                        } else {
                                            "Lantern · $tag"
                                        }
                                    }
                                    hops.add(SingBoxConfigBuilder.socksOutbound("hop${i + 1}-lantern", "127.0.0.1", port))
                                }
                                else -> {
                                    hops.add(SingBoxConfigBuilder.outboundFromUri(uri, "hop${i + 1}-${hopKind.ifBlank { "node" }}"))
                                }
                            }
                        }
                        var chainConfig = SingBoxConfigBuilder.buildChainConfig(
                            hopOutbounds = hops,
                            detourlessIndices = detourlessHops,
                            mixedPort = mixedPort,
                            clashPort = clashPort,
                            dnsServer = dnsServer,
                            tunMtu = tunMtu,
                            tunStack = if (usedSidecar) "gvisor" else tunStack,
                            sniffing = sniffing,
                            helperRoutes = protonHelperRoutes,
                        )
                        val firstIsNative = hops.firstOrNull()?.optString("type") != "socks"
                        if (globalDialMode.isNotEmpty() && firstIsNative) {
                            val xray = XrayDialModeSidecar(this)
                            claimSidecar(attemptXray, xray) {
                                xraySidecars.add(xray)
                                xraySidecar = xray
                            }
                            val xPort = xray.start(globalDialMode, nextLocalPort++)
                            usedSidecar = true
                            chainConfig = SingBoxConfigBuilder.withUpstreamSocks(chainConfig, xPort)
                            synchronized(runtimeLock) { lastStrategy = "sing-box · $globalDialMode" }
                        }
                        sidecarsActive = usedSidecar
                        if ((applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) {
                            Log.i(TAG, "chain config: $chainConfig")
                        }
                        chainConfig
                    }
                    "smart" -> {
                        val rawSmart = intent.getStringExtra(EXTRA_SMART_JSON)
                            ?: throw IllegalStateException("missing smart routing config")
                        val smartJson = JSONObject(rawSmart)
                        val excludeSet = LinkedHashSet<String>()
                        smartJson.optJSONArray("exclude_packages")?.let { arr ->
                            for (i in 0 until arr.length()) {
                                val pkg = arr.optString(i).trim()
                                if (pkg.isNotEmpty()) excludeSet.add(pkg)
                            }
                        }

                        var nextLocalPort = 18200
                        var usedSidecar = false
                        val allOutbounds = mutableListOf<JSONObject>()
                        val helperRoutes = mutableListOf<Pair<Int, String>>()
                        val targetTags = HashMap<String, String>()
                        var targetSeq = 0

                        fun targetKey(t: JSONObject): String =
                            "${t.optString("kind")}:${t.optString("id")}:${t.optString("uri")}"

                        fun startHopList(
                            hopArray: JSONArray,
                            prefix: String,
                        ): String {
                            val hops = mutableListOf<JSONObject>()
                            val detourless = mutableSetOf<Int>()
                            var prefixNeedsMain = false
                            for (hi in 0 until hopArray.length()) {
                                val hopObj = hopArray.getJSONObject(hi)
                                val uri = hopObj.optString("uri")
                                val hopKind = hopObj.optString("kind")
                                val hopTag = "${prefix}_h${hi + 1}"
                                when {
                                    hopKind == "aether" || uri.startsWith("aether://") -> {
                                        val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                        val profileDialMode = pJson.optString("dial_mode").trim()
                                        var dialModeUpstream: String? = null
                                        var prefixUpstream: String? = null
                                        var needHelper = false
                                        if (hops.isNotEmpty()) {
                                            val last = hops.last()
                                            val localSocks = last.optString("type") == "socks" &&
                                                last.optString("server") == "127.0.0.1" &&
                                                last.optInt("server_port") > 0
                                            if (localSocks) {
                                                prefixUpstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                            } else {
                                                val helperPort = nextLocalPort++
                                                helperRoutes.add(helperPort to last.optString("tag"))
                                                prefixUpstream = "socks5://127.0.0.1:$helperPort"
                                                needHelper = true
                                            }
                                        } else if (profileDialMode.isNotEmpty() && pJson.optString("upstream").isBlank()) {
                                            val xray = XrayDialModeSidecar(this)
                                            claimSidecar(attemptXray, xray) {
                                                xraySidecars.add(xray)
                                                xraySidecar = xray
                                            }
                                            val xPort = xray.start(profileDialMode, nextLocalPort++)
                                            dialModeUpstream = "socks5://127.0.0.1:$xPort"
                                        }
                                        val port = nextLocalPort++
                                        val aether = AetherSidecar(this)
                                        claimSidecar(attemptAether, aether) {
                                            aetherSidecars.add(aether)
                                            aetherSidecar = aether
                                        }
                                        if (needHelper || (prefixUpstream != null && prefixNeedsMain)) {
                                            prefixNeedsMain = true
                                            deferredStarts.add {
                                                if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                                aether.startProfile(
                                                    pJson,
                                                    overridePort = port,
                                                    dialModeUpstream = dialModeUpstream,
                                                    upstreamProxyUrl = prefixUpstream,
                                                )
                                            }
                                        } else {
                                            aether.startProfile(
                                                pJson,
                                                overridePort = port,
                                                dialModeUpstream = dialModeUpstream,
                                                upstreamProxyUrl = prefixUpstream,
                                            )
                                        }
                                        usedSidecar = true
                                        if (prefixUpstream != null) detourless.add(hi)
                                        hops.add(SingBoxConfigBuilder.socksOutbound(hopTag, "127.0.0.1", port))
                                    }
                                    hopKind == "psiphon" || uri.startsWith("psiphon://") -> {
                                        val pJson = hopObj.optJSONObject("profile")
                                        val psiphon = PsiphonSidecar(this)
                                        claimSidecar(attemptPsiphon, psiphon) {
                                            psiphonSidecars.add(psiphon)
                                            psiphonSidecar = psiphon
                                        }
                                        val port = nextLocalPort++
                                        var upstream: String? = null
                                        var needHelper = false
                                        if (hops.isNotEmpty()) {
                                            val last = hops.last()
                                            val localSocks = last.optString("type") == "socks" &&
                                                last.optString("server") == "127.0.0.1" &&
                                                last.optInt("server_port") > 0
                                            if (localSocks) {
                                                upstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                            } else {
                                                val helperPort = nextLocalPort++
                                                helperRoutes.add(helperPort to last.optString("tag"))
                                                upstream = "socks5://127.0.0.1:$helperPort"
                                                needHelper = true
                                            }
                                        }
                                        val okOrDefer: () -> Unit = {
                                            if (!psiphon.start(pJson, overridePort = port, upstreamProxyUrl = upstream)) {
                                                throw IllegalStateException("Psiphon hop failed: ${psiphon.lastFailure ?: psiphon.logTail()}")
                                            }
                                        }
                                        if (needHelper || (upstream != null && prefixNeedsMain)) {
                                            prefixNeedsMain = true
                                            deferredStarts.add {
                                                if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                                okOrDefer()
                                            }
                                        } else {
                                            okOrDefer()
                                        }
                                        usedSidecar = true
                                        if (upstream != null) detourless.add(hi)
                                        hops.add(SingBoxConfigBuilder.socksOutbound(hopTag, "127.0.0.1", port))
                                    }
                                    hopKind == "lantern" || uri.startsWith("lantern://") -> {
                                        val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                        val lantern = LanternHopSidecar(this)
                                        claimSidecar(attemptLantern, lantern) {
                                            lanternSidecars.add(lantern)
                                            lanternHopSidecar = lantern
                                        }
                                        val port = nextLocalPort++
                                        var upstream: String? = null
                                        var needHelper = false
                                        if (hops.isNotEmpty()) {
                                            val last = hops.last()
                                            val localSocks = last.optString("type") == "socks" &&
                                                last.optString("server") == "127.0.0.1" &&
                                                last.optInt("server_port") > 0
                                            if (localSocks) {
                                                upstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                            } else {
                                                val helperPort = nextLocalPort++
                                                helperRoutes.add(helperPort to last.optString("tag"))
                                                upstream = "socks5://127.0.0.1:$helperPort"
                                                needHelper = true
                                            }
                                        }
                                        val startLantern: () -> Unit = {
                                            val tag = pJson.optString("tag").trim()
                                            val env = pJson.optString("environment").trim().ifEmpty { "prod" }
                                            val level = pJson.optString("log_level").trim().ifEmpty { "info" }
                                            lantern.start(
                                                tag = tag,
                                                environment = env,
                                                logLevel = level,
                                                port = port,
                                            )
                                        }
                                        if (needHelper || (upstream != null && prefixNeedsMain)) {
                                            prefixNeedsMain = true
                                            deferredStarts.add {
                                                if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                                startLantern()
                                            }
                                        } else {
                                            startLantern()
                                        }
                                        usedSidecar = true
                                        if (upstream != null) detourless.add(hi)
                                        hops.add(SingBoxConfigBuilder.socksOutbound(hopTag, "127.0.0.1", port))
                                    }
                                    hopKind == "proton" || uri.startsWith("proton://") -> {
                                        val pJson = hopObj.optJSONObject("profile") ?: JSONObject()
                                        val proton = ProtonSidecar(this)
                                        claimSidecar(attemptProton, proton) {
                                            protonSidecars.add(proton)
                                            protonSidecar = proton
                                        }
                                        val port = nextLocalPort++
                                        var upstream: String? = null
                                        var needHelper = false
                                        if (hops.isNotEmpty()) {
                                            val last = hops.last()
                                            val localSocks = last.optString("type") == "socks" &&
                                                last.optString("server") == "127.0.0.1" &&
                                                last.optInt("server_port") > 0
                                            if (localSocks) {
                                                upstream = "socks5://127.0.0.1:${last.optInt("server_port")}"
                                            } else {
                                                val helperPort = nextLocalPort++
                                                helperRoutes.add(helperPort to last.optString("tag"))
                                                upstream = "socks5://127.0.0.1:$helperPort"
                                                needHelper = true
                                            }
                                        }
                                        val startProton: () -> Unit = {
                                            if (!proton.connect(pJson, overridePort = port, upstreamProxyUrl = upstream)) {
                                                throw IllegalStateException(proton.lastFailure ?: "Proton hop failed")
                                            }
                                        }
                                        if (needHelper || (upstream != null && prefixNeedsMain)) {
                                            prefixNeedsMain = true
                                            deferredStarts.add {
                                                if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                                                startProton()
                                            }
                                        } else {
                                            startProton()
                                        }
                                        usedSidecar = true
                                        if (upstream != null) detourless.add(hi)
                                        hops.add(SingBoxConfigBuilder.socksOutbound(hopTag, "127.0.0.1", port))
                                    }
                                    else -> {
                                        val ob = SingBoxConfigBuilder.outboundFromUri(uri, hopTag)
                                        hops.add(ob)
                                    }
                                }
                            }
                            var prevTag: String? = null
                            for ((hi, ob) in hops.withIndex()) {
                                val copy = JSONObject(ob.toString())
                                val tag = copy.optString("tag")
                                if (prevTag != null && hi !in detourless) {
                                    copy.put("detour", prevTag)
                                }
                                allOutbounds.add(copy)
                                prevTag = tag
                            }
                            return prevTag ?: "direct"
                        }

                        fun ensureTargetTag(target: JSONObject?): String {
                            if (target == null) return "direct"
                            val tKind = target.optString("kind").trim().lowercase()
                            if (tKind.isEmpty() || tKind == "direct") return "direct"
                            val key = targetKey(target)
                            targetTags[key]?.let { return it }
                            val tag = "sr_${targetSeq++}"
                            val finalTag = when (tKind) {
                                "aether" -> {
                                    val pJson = target.optJSONObject("profile") ?: JSONObject()
                                    val profileDialMode = pJson.optString("dial_mode").trim()
                                    var dialModeUpstream: String? = null
                                    if (profileDialMode.isNotEmpty() && pJson.optString("upstream").isBlank()) {
                                        val xray = XrayDialModeSidecar(this)
                                        claimSidecar(attemptXray, xray) {
                                            xraySidecars.add(xray)
                                            xraySidecar = xray
                                        }
                                        val xPort = xray.start(profileDialMode, nextLocalPort++)
                                        dialModeUpstream = "socks5://127.0.0.1:$xPort"
                                    }
                                    val port = nextLocalPort++
                                    val aether = AetherSidecar(this)
                                    claimSidecar(attemptAether, aether) {
                                        aetherSidecars.add(aether)
                                        aetherSidecar = aether
                                    }
                                    aether.startProfile(pJson, overridePort = port, dialModeUpstream = dialModeUpstream)
                                    usedSidecar = true
                                    allOutbounds.add(SingBoxConfigBuilder.socksOutbound(tag, "127.0.0.1", port))
                                    tag
                                }
                                "lantern" -> {
                                    val pJson = target.optJSONObject("profile") ?: JSONObject()
                                    val port = nextLocalPort++
                                    val lantern = LanternHopSidecar(this)
                                    claimSidecar(attemptLantern, lantern) {
                                        lanternSidecars.add(lantern)
                                        lanternHopSidecar = lantern
                                    }
                                    val lTag = pJson.optString("tag").trim()
                                    val lEnv = pJson.optString("environment").trim().ifEmpty { "prod" }
                                    val lLevel = pJson.optString("log_level").trim().ifEmpty { "info" }
                                    val boundPort = lantern.start(
                                        tag = lTag,
                                        environment = lEnv,
                                        logLevel = lLevel,
                                        port = port,
                                    )
                                    usedSidecar = true
                                    allOutbounds.add(SingBoxConfigBuilder.socksOutbound(tag, "127.0.0.1", boundPort))
                                    tag
                                }
                                "psiphon" -> {
                                    val pJson = target.optJSONObject("profile")
                                    val port = nextLocalPort++
                                    val psiphon = PsiphonSidecar(this)
                                    claimSidecar(attemptPsiphon, psiphon) {
                                        psiphonSidecars.add(psiphon)
                                        psiphonSidecar = psiphon
                                    }
                                    if (!psiphon.start(pJson, overridePort = port)) {
                                        throw IllegalStateException("Psiphon route failed: ${psiphon.lastFailure ?: psiphon.logTail()}")
                                    }
                                    usedSidecar = true
                                    allOutbounds.add(SingBoxConfigBuilder.socksOutbound(tag, "127.0.0.1", port))
                                    tag
                                }
                                "proton" -> {
                                    val pJson = target.optJSONObject("profile") ?: JSONObject()
                                    val port = nextLocalPort++
                                    val proton = ProtonSidecar(this)
                                    claimSidecar(attemptProton, proton) {
                                        protonSidecars.add(proton)
                                        protonSidecar = proton
                                    }
                                    if (!proton.connect(pJson, overridePort = port)) {
                                        throw IllegalStateException(proton.lastFailure ?: "Proton route failed")
                                    }
                                    usedSidecar = true
                                    allOutbounds.add(SingBoxConfigBuilder.socksOutbound(tag, "127.0.0.1", port))
                                    tag
                                }
                                "chain" -> {
                                    val hopsArr = target.optJSONArray("hops")
                                        ?: throw IllegalStateException("smart chain rule has no hops")
                                    startHopList(hopsArr, tag)
                                }
                                else -> {
                                    val uri = target.optString("uri").trim()
                                    if (uri.isEmpty()) throw IllegalStateException("smart profile rule has empty URI")
                                    if (uri.startsWith("aether://") ||
                                        uri.startsWith("lantern://") ||
                                        uri.startsWith("psiphon://") ||
                                        uri.startsWith("proton://")
                                    ) {
                                        startHopList(JSONArray().put(target), tag)
                                    } else if (XrayDialModeSidecar.uriNeedsXrayProfile(uri)) {
                                        val xray = XrayDialModeSidecar(this)
                                        claimSidecar(attemptXray, xray) {
                                            xraySidecars.add(xray)
                                            xraySidecar = xray
                                        }
                                        val xPort = xray.startUri(uri, nextLocalPort++)
                                        usedSidecar = true
                                        allOutbounds.add(SingBoxConfigBuilder.socksOutbound(tag, "127.0.0.1", xPort))
                                        tag
                                    } else {
                                        val ob = SingBoxConfigBuilder.outboundFromUri(uri, tag)
                                        if (globalDialMode.isNotEmpty()) {
                                            val xray = XrayDialModeSidecar(this)
                                            claimSidecar(attemptXray, xray) {
                                                xraySidecars.add(xray)
                                                xraySidecar = xray
                                            }
                                            val xPort = xray.start(globalDialMode, nextLocalPort++)
                                            val dTag = "${tag}_dial"
                                            allOutbounds.add(SingBoxConfigBuilder.socksOutbound(dTag, "127.0.0.1", xPort))
                                            ob.put("detour", dTag)
                                            usedSidecar = true
                                        }
                                        allOutbounds.add(ob)
                                        tag
                                    }
                                }
                            }
                            targetTags[key] = finalTag
                            return finalTag
                        }

                        val appRoutes = mutableListOf<Pair<List<String>, String>>()
                        val rulesArr = smartJson.optJSONArray("rules") ?: JSONArray()
                        var activeRuleCount = 0
                        for (ri in 0 until rulesArr.length()) {
                            val r = rulesArr.optJSONObject(ri) ?: continue
                            if (!r.optBoolean("enabled", true)) continue
                            val pkgsArr = r.optJSONArray("packages") ?: continue
                            val pkgs = (0 until pkgsArr.length())
                                .map { pkgsArr.optString(it).trim() }
                                .filter { it.isNotEmpty() }
                            if (pkgs.isEmpty()) continue
                            val target = r.optJSONObject("target") ?: continue
                            val tKind = target.optString("kind").trim().lowercase()
                            if (tKind == "direct") {
                                // Direct / Iranian apps stay 100% outside the VPN TUN.
                                excludeSet.addAll(pkgs)
                            } else {
                                val outTag = ensureTargetTag(target)
                                appRoutes.add(pkgs to outTag)
                            }
                            activeRuleCount++
                        }

                        val finalTag = ensureTargetTag(smartJson.optJSONObject("default_target"))
                        val effectiveStack = if (usedSidecar) "gvisor" else tunStack
                        sidecarsActive = usedSidecar
                        synchronized(runtimeLock) {
                            lastStrategy = "Smart · $activeRuleCount rules · ${excludeSet.size} bypass"
                        }
                        SingBoxConfigBuilder.buildSmartConfig(
                            outbounds = allOutbounds,
                            finalTag = finalTag,
                            appRoutes = appRoutes,
                            excludePackages = excludeSet.toList(),
                            mixedPort = mixedPort,
                            clashPort = clashPort,
                            dnsServer = dnsServer,
                            tunMtu = tunMtu,
                            tunStack = effectiveStack,
                            sniffing = sniffing,
                            helperRoutes = helperRoutes,
                        )
                    }
                    else -> {
                        val uri = intent.getStringExtra(EXTRA_URI)?.trim().orEmpty()
                        val rawConfig = intent.getStringExtra(EXTRA_CONFIG)
                            ?: throw IllegalStateException("missing sing-box config")
                        if (XrayDialModeSidecar.uriNeedsXrayProfile(uri)) {
                            // Patterniha-style links need the patched Xray fork
                            // (dialMode, finalmask/F&F, xhttp, fp=unsafe, cs).
                            // Run the full profile in an Xray SOCKS sidecar and
                            // let sing-box provide TUN/mixed/DNS around it.
                            val xray = XrayDialModeSidecar(this)
                            claimSidecar(attemptXray, xray) {
                                xraySidecars.add(xray)
                                xraySidecar = xray
                            }
                            val xPort = xray.startUri(uri, XrayDialModeSidecar.DEFAULT_PORT)
                            sidecarsActive = true
                            synchronized(runtimeLock) { lastStrategy = "sing-box + Xray profile" }
                            SingBoxConfigBuilder.psiphonComposerConfig(
                                port = xPort,
                                mixedPort = mixedPort,
                                clashPort = clashPort,
                                dnsServer = dnsServer,
                                tunMtu = tunMtu,
                                tunStack = "gvisor",
                                sniffing = sniffing,
                            )
                        } else if (globalDialMode.isNotEmpty()) {
                            val xray = XrayDialModeSidecar(this)
                            claimSidecar(attemptXray, xray) {
                                xraySidecars.add(xray)
                                xraySidecar = xray
                            }
                            val xPort = xray.start(globalDialMode, XrayDialModeSidecar.DEFAULT_PORT)
                            sidecarsActive = true
                            synchronized(runtimeLock) { lastStrategy = "sing-box · $globalDialMode" }
                            SingBoxConfigBuilder.withUpstreamSocks(rawConfig, xPort)
                        } else {
                            sidecarsActive = false
                            rawConfig
                        }
                    }
                }

                if (seq != connectGeneration) {
                    releaseAttempt()
                    return@Thread
                }
                lastConfig = configJson
                startLibbox(configJson)
                if (deferredStarts.isNotEmpty()) {
                    Log.i(TAG, "starting ${deferredStarts.size} deferred hop(s)")
                }
                // Hops behind a native prefix (or behind another deferred sidecar)
                // start now that the embedded helper SOCKS5 inbounds are listening.
                for (start in deferredStarts) {
                    if (seq != connectGeneration) throw IllegalStateException("connection cancelled")
                    start()
                }

                synchronized(runtimeLock) {
                    statusState = "connected"
                    startedAtMs = System.currentTimeMillis()
                    lastError = null
                }
                VpnNotificationHelper.startForegroundCompat(
                    this,
                    "Gozar · متصل",
                    label,
                )
                // Watchdog: if a sidecar (libaether.so / libpsiphon.so) exits while we
                // are connected, close the sing-box TUN instead of blackholing traffic.
                Thread {
                    while (true) {
                        Thread.sleep(5000)
                        if (connectGeneration != seq || statusState != "connected") return@Thread
                        val deadAether = synchronized(sidecarLock) {
                            aetherSidecars.any { !it.running() && !it.restarting }
                        }
                        val deadPsiphon = synchronized(sidecarLock) {
                            psiphonSidecars.any { !it.running() }
                        }
                        val deadLantern = synchronized(sidecarLock) {
                            lanternSidecars.any { !it.running() }
                        }
                        val deadXray = synchronized(sidecarLock) {
                            xraySidecars.any { !it.running() }
                        }
                        val deadProton = synchronized(sidecarLock) {
                            protonSidecars.any { !it.running() }
                        }
                        if (deadAether || deadPsiphon || deadLantern || deadXray || deadProton) {
                            val which = when {
                                deadAether -> "Aether"
                                deadPsiphon -> "Psiphon"
                                deadProton -> "Proton VPN"
                                deadXray -> "Xray (dialMode)"
                                else -> "Lantern"
                            }
                            Log.e(TAG, "$which sidecar exited while connected; tearing down tunnel")
                            failConnection(seq, "$which tunnel process stopped unexpectedly")
                            return@Thread
                        }
                    }
                }.start()
                // Aether keepalive + data-plane health monitor: sends a tiny HTTP HEAD
                // to 1.1.1.1:80 every 7s when healthy (3s while suspicious) through
                // each running Aether SOCKS5 listener.
                // This keeps aggressive carrier UDP/CGNAT mappings continuously warm
                // (well inside Aether's 15s STUN idle / 20s QUIC keepalive window) and
                // detects silent stalls. libaether itself tracks the real tunnel state
                // (h2 keepalive + periodic data-plane validation) and auto-reconnects;
                // we only force an in-place rescan when the sidecar reports the tunnel
                // down for >=20s, or probes keep failing for >=90s while it claims up.
                // The TUN is never torn down just because a heal budget was spent.
                val initialAethers = synchronized(sidecarLock) { aetherSidecars.toList() }
                if (initialAethers.isNotEmpty()) {
                    Thread {
                        val failSince = mutableMapOf<AetherSidecar, Long>()
                        val failCount = mutableMapOf<AetherSidecar, Int>()
                        val healHistory = mutableMapOf<AetherSidecar, MutableList<Long>>()
                        var sleepMs = 7_000L
                        while (true) {
                            Thread.sleep(sleepMs)
                            if (connectGeneration != seq || statusState != "connected") return@Thread
                            val liveAethers = synchronized(sidecarLock) {
                                aetherSidecars.filter { it.running() || it.restarting }
                            }
                            if (liveAethers.isEmpty()) return@Thread
                            var anyFailed = false
                            for (aether in liveAethers) {
                                if (connectGeneration != seq || statusState != "connected") return@Thread
                                if (aether.restarting) {
                                    anyFailed = true
                                    continue
                                }
                                val ok = aether.probeTunnel(6000)
                                val now = System.currentTimeMillis()
                                if (ok) {
                                    val prevFails = failCount.remove(aether) ?: 0
                                    val prevSince = failSince.remove(aether) ?: 0L
                                    if (prevFails > 0) {
                                        Log.i(
                                            TAG,
                                            "Aether tunnel probe recovered after ${now - prevSince}ms (fails=$prevFails, gw=${aether.lastGateway ?: "?"})",
                                        )
                                    }
                                    aether.markHealthy()
                                } else {
                                    anyFailed = true
                                    val since = failSince.getOrPut(aether) { now }
                                    val count = (failCount[aether] ?: 0) + 1
                                    failCount[aether] = count
                                    val downMs = now - since
                                    val libUp = aether.tunnelUp
                                    Log.w(
                                        TAG,
                                        "Aether tunnel probe failed (#$count, down=${downMs / 1000}s, tunnelUp=$libUp, ends=${aether.tunnelEndCount}, gw=${aether.lastGateway ?: "?"})",
                                    )
                                    // libaether tracks the real tunnel state (h2 keepalive,
                                    // periodic data-plane validation) and reconnects by
                                    // itself. A slow probe under load is NOT a dead tunnel:
                                    // only step in when the sidecar itself reports the
                                    // tunnel down for a while, or when probes have been
                                    // failing for a long time while it still claims up.
                                    val stalled = if (!libUp) {
                                        downMs >= 20_000L && count >= 3
                                    } else {
                                        downMs >= 90_000L && count >= 8
                                    }
                                    if (stalled) {
                                        val hist = healHistory.getOrPut(aether) { mutableListOf() }
                                        hist.removeAll { now - it > 600_000L }
                                        // Budget: 2 fast in-place heals per 10 min; after
                                        // that retry at most once per 2 min and NEVER tear
                                        // down the TUN just because the budget is spent —
                                        // libaether keeps retrying on its own, and killing
                                        // the whole VPN mid-use is far worse than a stall.
                                        val allowHeal = hist.size < 2 ||
                                            now - hist.last() >= 120_000L
                                        if (allowHeal) {
                                            hist.add(now)
                                            Log.w(
                                                TAG,
                                                "Aether stalled ${downMs / 1000}s on gw=${aether.lastGateway ?: "?"} (libUp=$libUp); auto-healing in-place (${hist.size} in 10m)",
                                            )
                                            val healed = aether.restartFresh()
                                            if (connectGeneration != seq || statusState != "connected") return@Thread
                                            if (healed) {
                                                failCount.remove(aether)
                                                failSince.remove(aether)
                                                continue
                                            }
                                            Log.e(TAG, "Aether in-place auto-heal failed; tearing down tunnel")
                                            failConnection(
                                                seq,
                                                "Aether tunnel stalled and auto-heal failed",
                                            )
                                            return@Thread
                                        }
                                        Log.w(
                                            TAG,
                                            "Aether still stalled ${downMs / 1000}s on gw=${aether.lastGateway ?: "?"} (libUp=$libUp); waiting before next in-place heal (keeping tunnel up)",
                                        )
                                    }
                                }
                            }
                            sleepMs = if (anyFailed) 3_000L else 7_000L
                        }
                    }.apply { isDaemon = true }.start()
                }
            } catch (e: Exception) {
                if (seq != connectGeneration) {
                    Log.i(TAG, "Ignoring stale failure ($kind seq=$seq < gen=$connectGeneration): ${e.message}")
                    releaseAttempt()
                    return@Thread
                }
                Log.e(TAG, "VPN start failed ($kind)", e)
                val cancelled = e.message?.contains("cancelled") == true
                if (cancelled) {
                    synchronized(runtimeLock) {
                        connectGeneration++
                        statusState = "stopped"
                        lastError = e.message ?: "connection cancelled"
                        activeEngine = null
                        startedAtMs = 0L
                    }
                    releaseAttempt()
                    runCatching { commandServer?.closeService() }
                    runCatching { commandServer?.close() }
                    commandServer = null
                    runCatching { tunFd?.close() }
                    tunFd = null
                    stopSelf()
                } else {
                    failConnection(seq, e.message ?: "connection failed")
                }
            }
        }.start()
        // A killed TUN cannot be restored without its config, so don't ask
        // Android to restart the service with an empty intent.
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    override fun onDestroy() {
        if (activeService === this) activeService = null
        stopAll()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopAll()
        stopSelf()
    }

    /** Synchronous teardown requested from the Flutter UI disconnect button. */
    fun stopNow() {
        stopAll()
        runCatching { stopSelf() }
    }

    private fun failConnection(seq: Long, message: String) {
        val aes: List<AetherSidecar>
        val psi: List<PsiphonSidecar>
        val lts: List<LanternHopSidecar>
        val xrs: List<XrayDialModeSidecar>
        val prt: List<ProtonSidecar>
        synchronized(sidecarLock) {
            synchronized(runtimeLock) {
                if (seq != connectGeneration) return
                statusState = "failed"
                lastError = message
                activeEngine = null
                startedAtMs = 0L
                connectGeneration++
            }
            // Snapshot under the same lock as the generation bump so a concurrent
            // new connection's sidecars can never be torn down here.
            aes = aetherSidecars.toList()
            psi = psiphonSidecars.toList()
            lts = lanternSidecars.toList()
            xrs = xraySidecars.toList()
            prt = protonSidecars.toList()
            aetherSidecars.clear()
            psiphonSidecars.clear()
            lanternSidecars.clear()
            xraySidecars.clear()
            protonSidecars.clear()
            aetherSidecar = null
            psiphonSidecar = null
            lanternHopSidecar = null
            xraySidecar = null
            protonSidecar = null
            sidecarsActive = false
        }
        Log.e(TAG, "VPN connection failed: $message")
        aes.forEach { runCatching { it.cancel() } }
        psi.forEach { runCatching { it.cancel() } }
        lts.forEach { runCatching { it.cancel() } }
        xrs.forEach { runCatching { it.cancel() } }
        prt.forEach { runCatching { it.cancel() } }
        runCatching { commandServer?.closeService() }
        runCatching { commandServer?.close() }
        commandServer = null
        runCatching { tunFd?.close() }
        tunFd = null
        runCatching { stopSelf() }
    }

    private fun closeActiveTunnelForRestart() {
        runCatching { commandServer?.closeService() }
        runCatching { commandServer?.close() }
        commandServer = null
        val old = tunFd
        tunFd = null
        if (old != null) runCatching { old.close() }
    }

    /** True when another app owns the active VPN interface. */
    private fun hasForeignVpn(): Boolean {
        if (tunFd != null) return false
        val cm = getSystemService(ConnectivityManager::class.java) ?: return false
        return runCatching {
            val networks = buildList {
                cm.activeNetwork?.let { add(it) }
                cm.allNetworks?.let { addAll(it) }
            }
            networks.any { net ->
                val caps = cm.getNetworkCapabilities(net) ?: return@any false
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return@any false
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    caps.ownerUid != Process.myUid()
                } else {
                    true
                }
            }
        }.getOrDefault(false)
    }

    /**
     * Establishes a route-less bootstrap TUN so Android revokes any foreign VPN
     * before Psiphon resolves DNS / dials its bootstrap servers. Our package is
     * excluded so the sidecar process keeps using the underlying network; all
     * other traffic also falls back to the underlying network because the
     * bootstrap interface has no default route.
     */
    private fun takeoverForeignVpn(seq: Long) {
        if (!hasForeignVpn()) return
        try {
            val builder = Builder()
                .setSession("Gozar")
                .setMtu(1500)
                .addAddress("10.11.12.1", 30)
                .addRoute("192.0.2.0", 32)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            runCatching { builder.addDisallowedApplication(packageName) }
            val pfd = builder.establish() ?: return
            if (seq != connectGeneration) {
                runCatching { pfd.close() }
                return
            }
            val previous = tunFd
            tunFd = pfd
            if (previous != null && previous !== pfd) {
                runCatching { previous.close() }
            }
            Log.i(TAG, "Foreign VPN detected; bootstrap TUN established to take over VPN slot")
        } catch (e: Exception) {
            Log.w(TAG, "Bootstrap VPN takeover failed", e)
        }
    }

    private fun startLibbox(config: String) {
        // Restore libbox's global sBasePath/sWorkingPath/sTempPath before binding
        // command.sock (Lantern/radiance's setupRadiance overwrites sBasePath with "").
        LibboxInit.ensureSetup(this)
        val cwd = runCatching { Os.readlink("/proc/self/cwd") }.getOrNull()
        Log.i(TAG, "Starting libbox (cwd=$cwd base=${filesDir.path})")
        val server = commandServer ?: Libbox.newCommandServer(this, this).also {
            try {
                it.start()
            } catch (e: Exception) {
                if (e.message?.contains("read-only file system") == true ||
                    e.message?.contains("command.sock") == true
                ) {
                    Log.w(TAG, "command.sock bind failed; re-applying LibboxInit and retrying", e)
                    LibboxInit.ensureSetup(this)
                    it.start()
                } else {
                    throw e
                }
            }
            commandServer = it
        }
        server.startOrReloadService(config, OverrideOptions())
    }

    /** Stops sidecars from a previous session only if [seq] is still the current
     *  connect generation. Generation check and list snapshot share one lock, so
     *  a stale start thread can never tear down a newer connection's sidecars. */
    private fun stopSidecarsForGen(seq: Long): Boolean {
        val aes: List<AetherSidecar>
        val psi: List<PsiphonSidecar>
        val lts: List<LanternHopSidecar>
        val xrs: List<XrayDialModeSidecar>
        val prt: List<ProtonSidecar>
        synchronized(sidecarLock) {
            if (seq != connectGeneration) return false
            aes = aetherSidecars.toList()
            psi = psiphonSidecars.toList()
            lts = lanternSidecars.toList()
            xrs = xraySidecars.toList()
            prt = protonSidecars.toList()
            aetherSidecars.clear()
            psiphonSidecars.clear()
            lanternSidecars.clear()
            xraySidecars.clear()
            protonSidecars.clear()
            aetherSidecar = null
            psiphonSidecar = null
            lanternHopSidecar = null
            xraySidecar = null
            protonSidecar = null
            sidecarsActive = false
        }
        aes.forEach { runCatching { it.cancel() } }
        psi.forEach { runCatching { it.cancel() } }
        lts.forEach { runCatching { it.cancel() } }
        xrs.forEach { runCatching { it.cancel() } }
        prt.forEach { runCatching { it.cancel() } }
        return true
    }

    private fun stopSidecarsOnly() {
        val aes: List<AetherSidecar>
        val psi: List<PsiphonSidecar>
        val lts: List<LanternHopSidecar>
        val xrs: List<XrayDialModeSidecar>
        val prt: List<ProtonSidecar>
        synchronized(sidecarLock) {
            aes = aetherSidecars.toList()
            psi = psiphonSidecars.toList()
            lts = lanternSidecars.toList()
            xrs = xraySidecars.toList()
            prt = protonSidecars.toList()
            aetherSidecars.clear()
            psiphonSidecars.clear()
            lanternSidecars.clear()
            xraySidecars.clear()
            protonSidecars.clear()
            aetherSidecar = null
            psiphonSidecar = null
            lanternHopSidecar = null
            xraySidecar = null
            protonSidecar = null
            sidecarsActive = false
        }
        aes.forEach { runCatching { it.cancel() } }
        psi.forEach { runCatching { it.cancel() } }
        lts.forEach { runCatching { it.cancel() } }
        xrs.forEach { runCatching { it.cancel() } }
        prt.forEach { runCatching { it.cancel() } }
    }

    private fun stopAll() {
        synchronized(runtimeLock) {
            connectGeneration++
        }
        stopSidecarsOnly()
        runCatching { commandServer?.closeService() }
        runCatching { commandServer?.close() }
        commandServer = null
        runCatching { tunFd?.close() }
        tunFd = null
        synchronized(runtimeLock) {
            if (statusState != "failed") statusState = "stopped"
            activeEngine = null
            startedAtMs = 0L
        }
        Log.i(TAG, "stopAll complete")
    }

    // -- CommandServerHandler -------------------------------------------------

    override fun serviceStop() {
        stopAll()
        stopSelf()
    }

    override fun serviceReload() {
        val config = lastConfig ?: return
        Thread { runCatching { startLibbox(config) } }.start()
    }

    override fun getSystemProxyStatus(): SystemProxyStatus =
        SystemProxyStatus().apply {
            available = false
            enabled = false
        }

    override fun setSystemProxyEnabled(enabled: Boolean) {}

    override fun triggerNativeCrash() {
        throw RuntimeException("triggerNativeCrash called by libbox handler")
    }

    override fun writeDebugMessage(message: String?) {
        Log.d(TAG, message ?: "")
    }

    override fun connectSSHAgent(): Int = -1

    // -- PlatformInterface ----------------------------------------------------

    override fun localDNSTransport(): LocalDNSTransport? = null

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun autoDetectInterfaceControl(fd: Int) {
        protect(fd)
    }

    override fun openTun(options: TunOptions): Int {
        if (prepare(this) != null) error("android: missing vpn permission")

        val builder = Builder()
            .setSession("Gozar")
            .setMtu(if (options.mtu > 0) options.mtu else 1500)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val inet4Address = options.inet4Address.toList()
        for (address in inet4Address) {
            builder.addAddress(address.address(), address.prefix())
        }

        val inet6Address = options.inet6Address.toList()
        for (address in inet6Address) {
            builder.addAddress(address.address(), address.prefix())
        }

        if (options.autoRoute) {
            if (options.dnsMode?.value != Libbox.DNSModeDisabled) {
                for (dnsServer in options.dnsServerAddress.toList()) {
                    builder.addDnsServer(dnsServer)
                }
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
                try {
                    builder.addAllowedApplication(pkg)
                } catch (e: PackageManager.NameNotFoundException) {
                    Log.e(TAG, "addAllowedApplication failed: $pkg", e)
                }
            }
            for (pkg in options.excludePackage.toList()) {
                try {
                    builder.addDisallowedApplication(pkg)
                } catch (e: PackageManager.NameNotFoundException) {
                    Log.e(TAG, "addDisallowedApplication failed: $pkg", e)
                }
            }
        }

        // Prevent routing loops when external child processes (libaether.so /
        // libpsiphon.so) run in our UID without VpnService.protect(fd).
        if (sidecarsActive) {
            runCatching { builder.addDisallowedApplication(packageName) }
        }

        val pfd = builder.establish()
            ?: error("android: the application is not prepared or is revoked")
        val previous = tunFd
        tunFd = pfd
        if (previous != null && previous !== pfd) {
            // Close the previous session's TUN when libbox reloads the service.
            runCatching { previous.close() }
        }
        return pfd.fd
    }

    private fun RoutePrefix.toIpPrefix(): IpPrefix =
        IpPrefix(InetAddress.getByName(address()), prefix())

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
        val cm = getSystemService(ConnectivityManager::class.java)
        val uid = cm.getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        if (uid == Process.INVALID_UID) error("android: connection owner not found")
        val packages = packageManager.getPackagesForUid(uid)?.toList() ?: emptyList()
        return ConnectionOwner().apply {
            userId = uid
            userName = packages.firstOrNull() ?: ""
            processPath = ""
            setAndroidPackageNames(ListStringIterator(packages))
        }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        defaultListener = listener
        val cm = getSystemService(ConnectivityManager::class.java)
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
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                cm.registerDefaultNetworkCallback(callback)
            } else {
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerNetworkCallback(req, callback)
            }
        }
        cm.activeNetwork?.let { notifyDefault(it) }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val cm = getSystemService(ConnectivityManager::class.java)
        networkCallback?.let { runCatching { cm.unregisterNetworkCallback(it) } }
        networkCallback = null
        defaultListener = null
    }

    private fun notifyDefault(network: Network) {
        val cm = getSystemService(ConnectivityManager::class.java)
        val caps = cm.getNetworkCapabilities(network) ?: return
        // Ignore our own VPN tun0 so default interface tracks the real physical link.
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
        val name = cm.getLinkProperties(network)?.interfaceName ?: return
        val index = runCatching { NetworkInterface.getByName(name)?.index ?: -1 }
            .getOrDefault(-1)
        val expensive = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
        val constrained = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_CONGESTED)
        defaultListener?.updateDefaultInterface(name, index, expensive, constrained)
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val cm = getSystemService(ConnectivityManager::class.java)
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
                // Stripping the IPv6 scope/zone (e.g. "%wlan0") is mandatory:
                // Go netip.MustParsePrefix panics if a zone is present.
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
    override fun startNeighborMonitor(listener: NeighborUpdateListener) {}
    override fun closeNeighborMonitor(listener: NeighborUpdateListener) {}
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

    companion object {
        private const val TAG = "MultiVpnService"
        const val EXTRA_CONFIG = "com.multivpn.vpn_client.EXTRA_CONFIG"
        const val EXTRA_URI = "com.multivpn.vpn_client.EXTRA_URI"
        const val EXTRA_KIND = "com.multivpn.vpn_client.EXTRA_KIND"
        const val EXTRA_LABEL = "com.multivpn.vpn_client.EXTRA_LABEL"
        const val EXTRA_PROFILE_JSON = "com.multivpn.vpn_client.EXTRA_PROFILE_JSON"
        const val EXTRA_HINTS_JSON = "com.multivpn.vpn_client.EXTRA_HINTS_JSON"
        const val EXTRA_CHAIN_JSON = "com.multivpn.vpn_client.EXTRA_CHAIN_JSON"
        const val EXTRA_SMART_JSON = "com.multivpn.vpn_client.EXTRA_SMART_JSON"
        const val EXTRA_CLASH_PORT = "com.multivpn.vpn_client.EXTRA_CLASH_PORT"
        const val EXTRA_MIXED_PORT = "com.multivpn.vpn_client.EXTRA_MIXED_PORT"
        const val EXTRA_DNS_SERVER = "com.multivpn.vpn_client.EXTRA_DNS_SERVER"
        const val EXTRA_TUN_MTU = "com.multivpn.vpn_client.EXTRA_TUN_MTU"
        const val EXTRA_TUN_STACK = "com.multivpn.vpn_client.EXTRA_TUN_STACK"
        const val EXTRA_SNIFFING = "com.multivpn.vpn_client.EXTRA_SNIFFING"
        const val EXTRA_DIAL_MODE = "com.multivpn.vpn_client.EXTRA_DIAL_MODE"
        const val EXTRA_PSIPHON = "com.multivpn.vpn_client.EXTRA_PSIPHON"
        const val EXTRA_GEN = "com.multivpn.vpn_client.EXTRA_GEN"

        private val runtimeLock = Any()
        @Volatile var connectGeneration: Long = 1L
        @Volatile var statusState: String = "stopped"
        @Volatile var activeEngine: String? = null
        @Volatile var lastError: String? = null
        @Volatile var lastStrategy: String? = null
        @Volatile var startedAtMs: Long = 0L
        @Volatile var currentClashPort: Int = 9090
        @Volatile var currentMixedPort: Int = 18080
        @Volatile var psiphonSidecar: PsiphonSidecar? = null
        @Volatile var aetherSidecar: AetherSidecar? = null
        @Volatile var lanternHopSidecar: LanternHopSidecar? = null
        @Volatile var xraySidecar: XrayDialModeSidecar? = null
        @Volatile var protonSidecar: ProtonSidecar? = null
        @Volatile var activeService: MultiVpnService? = null

        fun prepareConnect(kind: String): Long {
            val gen = synchronized(runtimeLock) {
                val g = ++connectGeneration
                statusState = "starting"
                activeEngine = kind
                lastError = null
                lastStrategy = null
                g
            }
            runCatching { aetherSidecar?.cancel() }
            runCatching { psiphonSidecar?.cancel() }
            runCatching { lanternHopSidecar?.cancel() }
            runCatching { xraySidecar?.cancel() }
            runCatching { protonSidecar?.cancel() }
            return gen
        }

        fun cancelPendingConnect() {
            synchronized(runtimeLock) {
                connectGeneration++
                statusState = "stopped"
                lastError = "connection cancelled"
                activeEngine = null
                startedAtMs = 0L
            }
            runCatching { aetherSidecar?.cancel() }
            runCatching { psiphonSidecar?.cancel() }
            runCatching { lanternHopSidecar?.cancel() }
            runCatching { xraySidecar?.cancel() }
            runCatching { protonSidecar?.cancel() }
        }

        fun clashStats(): Map<String, Any?> {
            val uptime = if (statusState == "connected" && startedAtMs > 0L) {
                ((System.currentTimeMillis() - startedAtMs) / 1000L).coerceAtLeast(0L)
            } else 0L
            var up = 0L
            var down = 0L
            if (statusState == "connected") {
                runCatching {
                    Socket().use { s ->
                        s.connect(InetSocketAddress("127.0.0.1", currentClashPort), 250)
                        s.soTimeout = 400
                        s.getOutputStream().apply {
                            write("GET /connections HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".toByteArray())
                            flush()
                        }
                        val raw = s.getInputStream().bufferedReader().readText()
                        val body = raw.substringAfter("\r\n\r\n", "")
                        if (body.isNotEmpty()) {
                            val j = JSONObject(body)
                            up = j.optLong("uploadTotal", 0L)
                            down = j.optLong("downloadTotal", 0L)
                        }
                    }
                }
            }
            return mapOf(
                "up_bytes" to up,
                "down_bytes" to down,
                "uptime_secs" to uptime,
                "latency_ms" to null,
            )
        }
    }
}
