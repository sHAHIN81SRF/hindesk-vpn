package com.shindesk.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import android.widget.Toast
import androidx.core.app.NotificationCompat
import hev.htproxy.TProxyService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class ShindeskVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.shindesk.vpn.ACTION_START"
        const val ACTION_STOP = "com.shindesk.vpn.ACTION_STOP"
        const val EXTRA_PARAMS_JSON = "params_json"

        private const val TAG = "ShindeskVpnService"
        private const val CHANNEL_ID = "shindesk_vpn_channel"
        private const val NOTIFICATION_ID = 1001
    }

    private var vpnInterface: ParcelFileDescriptor? = null
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    private var statsTask: ScheduledFuture<*>? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    private fun showToast(msg: String) {
        mainHandler.post {
            Toast.makeText(applicationContext, msg, Toast.LENGTH_LONG).show()
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel(notifyRust = intent.getBooleanExtra("notify_rust", false))
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val paramsJson = intent.getStringExtra(EXTRA_PARAMS_JSON) ?: "{}"
                startTunnel(paramsJson)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startTunnel(paramsJson: String) {
        stopTunnel(notifyRust = false)

        val json = try {
            JSONObject(paramsJson)
        } catch (_: Exception) {
            JSONObject()
        }

        val socksPort = json.optInt("socks_port", 10828)
        val mtu = json.optInt("mtu", 1500).coerceIn(1280, 9000)
        val enableIpv6 = json.optBoolean("enable_ipv6", false)
        val remoteDnsRaw = json.optString("remote_dns", "1.1.1.1")
        val splitMode = json.optString("split_mode", "off")
        val splitApps = json.optJSONArray("split_apps") ?: JSONArray()
        val serverName = json.optString("server_name", "SHINDESK VPN")

        val notification = buildNotification(serverName)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (e: Throwable) {
            Log.w(TAG, "Fallback startForeground", e)
            try {
                startForeground(NOTIFICATION_ID, notification)
            } catch (_: Throwable) {
            }
        }

        val builder = Builder()
            .setSession("SHINDESK VPN")
            .setMtu(mtu)
            .addAddress("198.18.0.1", 30)
            .addRoute("0.0.0.0", 0)

        if (enableIpv6) {
            builder.addAddress("fc00::1", 126)
            builder.addRoute("::", 0)
        }

        val dnsIp = extractDnsIp(remoteDnsRaw)
        try {
            builder.addDnsServer(dnsIp)
        } catch (_: Exception) {
            builder.addDnsServer("1.1.1.1")
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Per-App Split Tunneling (always exclude our own package to prevent routing loops)
        if (splitMode == "only" && splitApps.length() > 0) {
            for (i in 0 until splitApps.length()) {
                val pkg = splitApps.optString(i).trim()
                if (pkg.isNotEmpty() && pkg != packageName) {
                    try {
                        builder.addAllowedApplication(pkg)
                    } catch (_: Exception) {
                    }
                }
            }
        } else {
            try {
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }
            if (splitMode == "bypass") {
                for (i in 0 until splitApps.length()) {
                    val pkg = splitApps.optString(i).trim()
                    if (pkg.isNotEmpty() && pkg != packageName) {
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: Exception) {
                        }
                    }
                }
            }
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "Failed to establish VPN interface", e)
            showToast("VPN establish error: ${e.message}")
            null
        }

        if (pfd == null) {
            Log.e(TAG, "VpnService.Builder.establish() returned null")
            showToast("سیستم اجازه ساخت تونل VPN را نداد")
            NativeCore.nativeOnVpnRevoked()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        vpnInterface = pfd

        val cfgFile = File(cacheDir, "tproxy.yml")
        val yaml = buildString {
            appendLine("tunnel:")
            appendLine("  mtu: $mtu")
            appendLine("  ipv4: 198.18.0.1")
            if (enableIpv6) {
                appendLine("  ipv6: 'fc00::1'")
            }
            appendLine("socks5:")
            appendLine("  port: $socksPort")
            appendLine("  address: 127.0.0.1")
            appendLine("  udp: 'udp'")
            appendLine("misc:")
            appendLine("  task-stack-size: 81920")
            appendLine("  connect-timeout: 5000")
            appendLine("  read-write-timeout: 60000")
            appendLine("  log-level: warn")
        }
        cfgFile.writeText(yaml)

        try {
            TProxyService.TProxyStartService(cfgFile.absolutePath, pfd.fd)
        } catch (e: Throwable) {
            Log.e(TAG, "TProxyStartService failed", e)
            showToast("خطا در راه‌اندازی تونل: ${e.message}")
            stopTunnel(notifyRust = true)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }

        statsTask = scheduler.scheduleAtFixedRate({
            try {
                val stats = TProxyService.TProxyGetStats()
                if (stats != null && stats.size >= 4) {
                    val txBytes = stats[1]
                    val rxBytes = stats[3]
                    NativeCore.nativeUpdateTraffic(rxBytes, txBytes)
                }
            } catch (_: Throwable) {
            }
        }, 1, 1, TimeUnit.SECONDS)
    }

    private fun stopTunnel(notifyRust: Boolean) {
        statsTask?.cancel(true)
        statsTask = null

        try {
            TProxyService.TProxyStopService()
        } catch (_: Throwable) {
        }

        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null

        if (notifyRust) {
            NativeCore.nativeOnVpnRevoked()
        }
    }

    override fun onRevoke() {
        stopTunnel(notifyRust = true)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel(notifyRust = false)
        scheduler.shutdownNow()
        super.onDestroy()
    }

    private fun extractDnsIp(raw: String): String {
        val clean = raw.trim()
            .removePrefix("tcp://")
            .removePrefix("udp://")
        if (clean.startsWith("https://")) return "1.1.1.1"
        val ip = clean.substringBefore(":")
        return if (ip.matches(Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+$"))) ip else "1.1.1.1"
    }

    private fun buildNotification(serverName: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
            }
            nm.createNotificationChannel(channel)
        }

        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, ShindeskVpnService::class.java).apply {
            action = ACTION_STOP
            putExtra("notify_rust", true)
        }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_vpn_shield)
            .setContentTitle(getString(R.string.vpn_connected_title))
            .setContentText(serverName)
            .setOngoing(true)
            .setContentIntent(openPending)
            .addAction(0, getString(R.string.vpn_disconnect), stopPending)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
    }
}
