package com.multivpn.vpn_client

import android.annotation.SuppressLint
import android.app.Activity
import android.app.Dialog
import android.graphics.Color
import android.net.Uri
import android.net.http.SslError
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.View
import android.view.ViewGroup
import android.webkit.ConsoleMessage
import android.webkit.CookieManager
import android.webkit.GeolocationPermissions
import android.webkit.HttpAuthHandler
import android.webkit.PermissionRequest
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebMessage
import android.webkit.WebMessagePort
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebStorage
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.LinearLayout
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Android WebView dialog for the official Proton human-verification puzzle.
 * Mirrors the usque-app policy without AndroidX dependencies: only the three
 * official HTTPS hosts are reachable, no JS interface is exposed, and the
 * success token is returned through a private WebMessagePort after digest and
 * origin checks.
 */
internal class ProtonVerificationWindow(private val activity: Activity) {

    sealed class Outcome {
        data class Success(val token: String, val type: String) : Outcome()
        data class Failed(val reason: String) : Outcome()
    }

    private val handler = Handler(Looper.getMainLooper())
    private var dialog: Dialog? = null
    @Volatile private var webView: WebView? = null
    @Volatile private var callback: ((Outcome) -> Unit)? = null
    private var closing = false
    private var session: ProtonVerificationSession? = null
    private var nativePort: WebMessagePort? = null
    private var installedGeneration = -1
    private var generation = 0
    private var loaded = false
    private var loadDeadline = 0L

    @Volatile private var deadlineElapsed = 0L
    @Volatile private var deadlineWall = 0L

    private val timeout = object : Runnable {
        override fun run() {
            if (callback == null) return
            if (!loaded && loadDeadline != 0L && SystemClock.elapsedRealtime() >= loadDeadline) {
                fail("load")
            } else if (!active()) {
                fail("expired")
            } else {
                handler.postDelayed(this, 250)
            }
        }
    }

    private fun active(): Boolean =
        callback != null &&
            SystemClock.elapsedRealtime() < deadlineElapsed &&
            System.currentTimeMillis() < deadlineWall

    @SuppressLint("SetJavaScriptEnabled")
    fun open(handoff: JSONObject, onDone: (Outcome) -> Unit) {
        if (callback != null || closing) {
            onDone(Outcome.Failed("busy"))
            return
        }
        val session = ProtonVerificationSession.parse(handoff)
        if (session == null) {
            onDone(Outcome.Failed("invalid"))
            return
        }
        val remaining = (session.expiresAt - System.currentTimeMillis()).coerceIn(0, 300_000)
        if (remaining == 0L) {
            onDone(Outcome.Failed("expired"))
            return
        }
        this.session = session
        loaded = false
        deadlineElapsed = SystemClock.elapsedRealtime() + remaining
        deadlineWall = session.expiresAt
        callback = onDone
        generation++
        val opening = generation
        try {
            WebView.setWebContentsDebuggingEnabled(false)
            val browser = WebView(activity)
            webView = browser
            fun currentWindow(): Boolean = callback === onDone && webView === browser

            browser.isSaveEnabled = false
            browser.isSaveFromParentEnabled = false
            browser.settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                allowFileAccess = false
                allowContentAccess = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                cacheMode = WebSettings.LOAD_NO_CACHE
                mediaPlaybackRequiresUserGesture = true
                setGeolocationEnabled(false)
                setSupportMultipleWindows(false)
            }
            CookieManager.getInstance().setAcceptThirdPartyCookies(browser, false)
            browser.setDownloadListener { _, _, _, _, _ -> if (currentWindow()) fail("download") }
            browser.webChromeClient = object : WebChromeClient() {
                override fun onConsoleMessage(consoleMessage: ConsoleMessage?): Boolean = true
                override fun onPermissionRequest(request: PermissionRequest) {
                    request.deny()
                }
                override fun onGeolocationPermissionsShowPrompt(
                    origin: String?,
                    callback: GeolocationPermissions.Callback,
                ) {
                    callback.invoke(origin, false, false)
                }
                override fun onShowFileChooser(
                    view: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>,
                    fileChooserParams: FileChooserParams?,
                ): Boolean {
                    filePathCallback.onReceiveValue(null)
                    return true
                }
            }
            browser.webViewClient = object : WebViewClient() {
                override fun onRenderProcessGone(
                    view: WebView,
                    detail: RenderProcessGoneDetail,
                ): Boolean {
                    if (currentWindow()) fail("load")
                    return true
                }

                override fun shouldOverrideUrlLoading(
                    view: WebView,
                    request: WebResourceRequest,
                ): Boolean {
                    if (!currentWindow()) return true
                    if (!active()) {
                        fail("expired")
                        return true
                    }
                    val url = request.url
                    if (request.isForMainFrame && !session.matches(url.toString())) return true
                    if (url.scheme != "https" || url.host !in ALLOWED_HOSTS) return true
                    return false
                }

                override fun shouldInterceptRequest(
                    view: WebView?,
                    request: WebResourceRequest,
                ): WebResourceResponse? {
                    val url = request.url
                    return if (!currentWindow() || !active() || url.scheme != "https" || url.host !in ALLOWED_HOSTS) {
                        WebResourceResponse(
                            "text/plain",
                            "UTF-8",
                            ByteArrayInputStream(ByteArray(0)),
                        )
                    } else {
                        null
                    }
                }

                override fun onReceivedHttpAuthRequest(
                    view: WebView?,
                    handler: HttpAuthHandler,
                    host: String?,
                    realm: String?,
                ) {
                    handler.cancel()
                }

                override fun onReceivedError(
                    view: WebView,
                    request: WebResourceRequest,
                    error: WebResourceError,
                ) {
                    if (!currentWindow()) return
                    if (request.isForMainFrame &&
                        error.errorCode in setOf(
                            ERROR_HOST_LOOKUP,
                            ERROR_CONNECT,
                            ERROR_TIMEOUT,
                            ERROR_FAILED_SSL_HANDSHAKE,
                            ERROR_IO,
                        )
                    ) {
                        fail("load")
                    }
                }

                override fun onReceivedSslError(
                    view: WebView?,
                    handler: SslErrorHandler,
                    error: SslError?,
                ) {
                    handler.cancel()
                    if (currentWindow()) fail("tls")
                }

                override fun onPageStarted(
                    view: WebView?,
                    url: String?,
                    favicon: android.graphics.Bitmap?,
                ) {
                    if (!currentWindow()) return
                    generation++
                    closeNativePort()
                    installedGeneration = -1
                    if (!active()) {
                        fail("expired")
                    } else if (!session.matches(url)) {
                        fail("navigation")
                    }
                }

                override fun onPageFinished(view: WebView, url: String?) {
                    if (!currentWindow()) return
                    if (!active()) {
                        fail("expired")
                        return
                    }
                    if (!session.matches(url)) return
                    loaded = true
                    if (installedGeneration == generation) return
                    installedGeneration = generation
                    val current = generation
                    try {
                        closeNativePort()
                        val channel = view.createWebMessageChannel()
                        nativePort = channel[0]
                        channel[0].setWebMessageCallback(
                            object : WebMessagePort.WebMessageCallback() {
                                override fun onMessage(
                                    port: WebMessagePort?,
                                    message: WebMessage?,
                                ) {
                                    if (generation != current || callback == null || nativePort !== channel[0]) return
                                    if (!active()) {
                                        fail("expired")
                                        return
                                    }
                                    try {
                                        val text = message?.data ?: return
                                        val accepted = session.accept(view.url, text) ?: return
                                        finish(Outcome.Success(accepted.first, accepted.second))
                                    } catch (_: Exception) {
                                        fail("bridge")
                                    }
                                }
                            },
                        )
                        val nonce = ByteArray(32)
                            .also { SecureRandom().nextBytes(it) }
                            .joinToString("") { "%02x".format(it.toInt() and 255) }
                        view.evaluateJavascript(session.script(nonce)) {
                            if (callback == null || generation != current || nativePort !== channel[0]) {
                                runCatching { channel[1].close() }
                                return@evaluateJavascript
                            }
                            try {
                                if (!active() || !session.matches(view.url)) {
                                    channel[1].close()
                                    fail(if (!active()) "expired" else "navigation")
                                } else {
                                    view.postWebMessage(
                                        WebMessage(nonce, arrayOf(channel[1])),
                                        Uri.parse("https://verify.proton.me"),
                                    )
                                }
                            } catch (_: Exception) {
                                runCatching { channel[1].close() }
                                fail("bridge")
                            }
                        }
                    } catch (_: Exception) {
                        fail("bridge")
                    }
                }
            }

            val root = LinearLayout(activity).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(Color.WHITE)
            }
            val topBar = LinearLayout(activity).apply {
                orientation = LinearLayout.HORIZONTAL
                setPadding(32, 32, 32, 32)
            }
            val cancelButton = Button(activity).apply {
                text = activity.getString(android.R.string.cancel)
                setOnClickListener { if (currentWindow()) cancel() }
            }
            topBar.addView(
                cancelButton,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
            root.addView(
                topBar,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                ),
            )
            val container = FrameLayout(activity)
            container.addView(
                browser,
                FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                ),
            )
            root.addView(
                container,
                LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    0,
                    1f,
                ),
            )

            val modal = Dialog(activity, android.R.style.Theme_DeviceDefault_Light_NoActionBar_Fullscreen)
            dialog = modal
            modal.setContentView(root)
            modal.setCanceledOnTouchOutside(false)
            modal.setOnCancelListener { if (currentWindow()) cancel() }
            modal.show()
            modal.window?.setLayout(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            handler.postDelayed(timeout, remaining.coerceAtMost(250))
            CookieManager.getInstance().removeAllCookies {
                if (callback === onDone && webView === browser && generation == opening) {
                    if (!active() || session.expired()) {
                        fail("expired")
                        return@removeAllCookies
                    }
                    try {
                        loadDeadline = SystemClock.elapsedRealtime() + 20_000
                        browser.loadUrl(session.url)
                    } catch (_: Exception) {
                        fail("load")
                    }
                }
            }
        } catch (_: Exception) {
            fail("load")
        }
    }

    private fun closeNativePort() {
        val port = nativePort
        nativePort = null
        runCatching { port?.close() }
    }

    fun cancel() = finish(Outcome.Failed("cancelled"))

    private fun fail(reason: String) = finish(Outcome.Failed(reason))

    private fun finish(outcome: Outcome) {
        val cb = callback ?: return
        callback = null
        closing = true
        session = null
        deadlineElapsed = 0L
        deadlineWall = 0L
        generation++
        handler.removeCallbacks(timeout)
        closeNativePort()
        installedGeneration = -1
        val modal = dialog
        dialog = null
        val browser = webView
        webView = null
        val cleanup = Runnable {
            runCatching { modal?.dismiss() }
            runCatching { browser?.stopLoading() }
            runCatching { browser?.clearHistory() }
            runCatching { browser?.clearCache(true) }
            runCatching { (browser?.parent as? ViewGroup)?.removeView(browser) }
            runCatching { browser?.removeAllViews() }
            runCatching { browser?.destroy() }
            runCatching { CookieManager.getInstance().removeAllCookies(null) }
            runCatching { WebStorage.getInstance().deleteAllData() }
            closing = false
            val delivered = AtomicBoolean(false)
            if (delivered.compareAndSet(false, true)) {
                runCatching { cb(outcome) }
            }
        }
        if (!runCatching { handler.post(cleanup) }.getOrDefault(false)) cleanup.run()
    }

    companion object {
        private val ALLOWED_HOSTS = setOf("verify.proton.me", "verify-api.proton.me", "account.proton.me")
    }
}
