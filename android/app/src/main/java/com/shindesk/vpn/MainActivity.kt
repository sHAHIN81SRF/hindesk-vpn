package com.shindesk.vpn

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.WindowInsetsControllerCompat
import java.io.File
import java.io.FileOutputStream

class MainActivity : AppCompatActivity(), NativeCore.Callback {

    private lateinit var webView: WebView
    private var pendingVpnParamsJson: String? = null
    private var filePathCallback: ValueCallback<Array<Uri>>? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val params = pendingVpnParamsJson
        pendingVpnParamsJson = null
        if (result.resultCode == Activity.RESULT_OK && params != null) {
            launchVpnService(params)
        } else {
            Toast.makeText(this, "مجوز VPN تایید نشد", Toast.LENGTH_SHORT).show()
            NativeCore.nativeOnVpnRevoked()
        }
    }

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val cb = filePathCallback
        filePathCallback = null
        if (cb == null) return@registerForActivityResult
        val uri = if (result.resultCode == Activity.RESULT_OK) result.data?.data else null
        cb.onReceiveValue(if (uri != null) arrayOf(uri) else null)
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        requestNotificationPermissionIfNeeded()
        copyBundledGeoAssetsIfMissing()

        val port = NativeCore.nativeStartServer(
            filesDir.absolutePath,
            cacheDir.absolutePath,
            applicationInfo.nativeLibraryDir,
            this
        )

        webView = WebView(this).apply {
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.databaseEnabled = true
            settings.allowFileAccess = false
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

            addJavascriptInterface(AndroidJsBridge(this@MainActivity), "AndroidBridge")

            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(
                    view: WebView?,
                    request: WebResourceRequest?
                ): Boolean {
                    val host = request?.url?.host ?: return true
                    return host != "127.0.0.1" && host != "localhost"
                }
            }

            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    webView: WebView?,
                    callback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?
                ): Boolean {
                    filePathCallback?.onReceiveValue(null)
                    filePathCallback = callback
                    val intent = Intent(Intent.ACTION_GET_CONTENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "*/*"
                    }
                    fileChooserLauncher.launch(intent)
                    return true
                }
            }
        }

        setContentView(webView)
        webView.loadUrl("http://127.0.0.1:$port")

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                moveTaskToBack(true)
            }
        })
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun copyBundledGeoAssetsIfMissing() {
        val geoDir = File(filesDir, "geo").apply { mkdirs() }
        for (name in listOf("geoip.dat", "geosite.dat")) {
            val dest = File(geoDir, name)
            if (dest.exists() && dest.length() > 10_000) continue
            try {
                assets.open("geo/$name").use { input ->
                    FileOutputStream(dest).use { output ->
                        input.copyTo(output)
                    }
                }
            } catch (_: Exception) {
            }
        }
    }

    override fun onRequestStartVpn(paramsJson: String) {
        runOnUiThread {
            try {
                val prepareIntent = VpnService.prepare(this)
                if (prepareIntent != null) {
                    pendingVpnParamsJson = paramsJson
                    vpnPermissionLauncher.launch(prepareIntent)
                } else {
                    launchVpnService(paramsJson)
                }
            } catch (e: Exception) {
                Toast.makeText(this, "VPN start error: ${e.message}", Toast.LENGTH_LONG).show()
                NativeCore.nativeOnVpnRevoked()
            }
        }
    }

    override fun onRequestStopVpn() {
        runOnUiThread {
            try {
                val intent = Intent(this, ShindeskVpnService::class.java).apply {
                    action = ShindeskVpnService.ACTION_STOP
                    putExtra("notify_rust", false)
                }
                startService(intent)
            } catch (_: Exception) {
            }
        }
    }

    override fun onThemeChanged(dark: Boolean) {
        runOnUiThread {
            val bg = if (dark) Color.parseColor("#0F172A") else Color.parseColor("#FFFFFF")
            window.statusBarColor = bg
            window.navigationBarColor = bg
            val controller = WindowInsetsControllerCompat(window, window.decorView)
            controller.isAppearanceLightStatusBars = !dark
            controller.isAppearanceLightNavigationBars = !dark
        }
    }

    private fun launchVpnService(paramsJson: String) {
        try {
            val intent = Intent(this, ShindeskVpnService::class.java).apply {
                action = ShindeskVpnService.ACTION_START
                putExtra(ShindeskVpnService.EXTRA_PARAMS_JSON, paramsJson)
            }
            ContextCompat.startForegroundService(this, intent)
        } catch (e: Exception) {
            Toast.makeText(this, "خطا در اجرای سرویس VPN: ${e.message}", Toast.LENGTH_LONG).show()
            NativeCore.nativeOnVpnRevoked()
        }
    }

    override fun onDestroy() {
        if (isFinishing) {
            NativeCore.nativeShutdown()
        }
        super.onDestroy()
    }

    private class AndroidJsBridge(private val activity: MainActivity) {
        @JavascriptInterface
        fun startVpn(paramsJson: String) {
            activity.onRequestStartVpn(paramsJson)
        }

        @JavascriptInterface
        fun stopVpn() {
            activity.onRequestStopVpn()
        }

        @JavascriptInterface
        fun copyToClipboard(text: String) {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("SHINDESK VPN", text))
        }

        @JavascriptInterface
        fun readClipboard(): String {
            val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = cm.primaryClip ?: return ""
            if (clip.itemCount <= 0) return ""
            return clip.getItemAt(0).coerceToText(activity)?.toString() ?: ""
        }

        @JavascriptInterface
        fun saveBackupJson(filename: String, content: String): Boolean {
            return try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val values = ContentValues().apply {
                        put(MediaStore.Downloads.DISPLAY_NAME, filename)
                        put(MediaStore.Downloads.MIME_TYPE, "application/json")
                        put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                    }
                    val uri = activity.contentResolver.insert(
                        MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                        values
                    ) ?: return false
                    activity.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(content.toByteArray(Charsets.UTF_8))
                    }
                    true
                } else {
                    val dir = activity.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
                        ?: activity.filesDir
                    File(dir, filename).writeText(content, Charsets.UTF_8)
                    true
                }
            } catch (_: Exception) {
                false
            }
        }
    }
}
