package com.multivpn.vpn_client

import android.content.Context
import lantern.io.libbox.Libbox
import lantern.io.libbox.SetupOptions

/**
 * Libbox (sing-box) setup helper.
 *
 * Always re-applies SetupOptions on demand because Lantern's `Mobile.setupRadiance`
 * invokes `libbox.Setup(&libbox.SetupOptions{FixAndroidStack: true})` inside Go,
 * which resets libbox's global `sBasePath` to `""` and causes `CommandServer.Start()`
 * to try binding `command.sock` in `/` (EROFS).
 */
object LibboxInit {
    fun buildOptions(context: Context): SetupOptions =
        SetupOptions().apply {
            basePath = context.filesDir.path
            workingPath = context.filesDir.path
            tempPath = context.cacheDir.path
            fixAndroidStack = true
            commandServerListenPort = 0
            commandServerSecret = ""
            logMaxLines = 1000L
            debug = false
            crashReportSource = "Gozar"
            appVersion = "dev"
            appMarketingVersion = "0.1.0"
            oomKillerEnabled = false
            oomKillerDisabled = true
            oomMemoryLimit = 0
            powerReportEnabled = false
        }

    @Synchronized
    fun ensureSetup(context: Context) {
        Libbox.setup(buildOptions(context))
    }
}
