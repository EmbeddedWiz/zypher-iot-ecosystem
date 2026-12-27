/**
 * @file ControlService.kt
 * @brief Foreground service that keeps the control session alive in the background.
 *
 * Android evicts cached apps and power-gates the CPU/Wi-Fi after a while, which
 * silently kills an Activity-hosted network engine: TLS pings stop, the ESP
 * watchdog resets the master, and the UI looks "disconnected" when restored.
 *
 * While at least one device is connected, this service:
 *  - shows an ongoing notification (foregroundServiceType=connectedDevice),
 *  - holds a PARTIAL_WAKE_LOCK so the CPU keeps running coroutines,
 *  - holds a high-performance WifiLock only while an IP session is active;
 *    a BLE-only session needs no Wi-Fi lock.
 *
 * It owns no sockets itself: the network engine stays in the process and the
 * service merely keeps that process alive and prioritized.
 */

package com.embeddedwiz.mcunix

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.util.Log

class ControlService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val text = intent?.getStringExtra(EXTRA_TEXT) ?: getString(R.string.app_name)
        val wifiSession = intent?.getBooleanExtra(EXTRA_WIFI_SESSION, false) ?: false
        startForeground(NOTIFICATION_ID, buildNotification(text))
        acquireLocks(wifiSession)
        // START_STICKY: if the OS ever kills the process, restart this service
        // so the network engine resumes discovery on its own.
        return START_STICKY
    }

    override fun onDestroy() {
        releaseLocks()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun acquireLocks(wifiSession: Boolean) {
        if (wakeLock == null) {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "zypher:control").apply {
                setReferenceCounted(false)
                acquire()
            }
            Log.i(AppConfig.LOG_TAG, "foreground service: PARTIAL_WAKE_LOCK held")
        }
        if (wifiSession) {
            val lock = wifiLock
            if (lock == null) {
                val wm = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
                wifiLock = wm.createWifiLock(WifiManager.WIFI_MODE_FULL_HIGH_PERF, "zypher:wifi").apply {
                    setReferenceCounted(false)
                    acquire()
                }
                Log.i(AppConfig.LOG_TAG, "foreground service: high-performance WifiLock held")
            } else if (!lock.isHeld) {
                lock.acquire()
                Log.i(AppConfig.LOG_TAG, "foreground service: high-performance WifiLock held")
            }
        } else {
            wifiLock?.let {
                if (it.isHeld) it.release()
            }
            wifiLock = null
        }
    }

    private fun releaseLocks() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        wifiLock?.let { if (it.isHeld) it.release() }
        wifiLock = null
        Log.i(AppConfig.LOG_TAG, "foreground service: locks released")
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Zypher control",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps the device control session alive"
                setShowBadge(false)
            }
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            nm.createNotificationChannel(channel)
        }
    }

    private fun buildNotification(text: String): Notification {
        val launch = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_zypher)
            .setOngoing(true)
            .setContentIntent(launch)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "zypher_control"
        private const val NOTIFICATION_ID = 0x2A11
        private const val EXTRA_TEXT = "text"
        private const val EXTRA_WIFI_SESSION = "wifi_session"

        /**
         * @brief Start (or refresh) the foreground service. Idempotent.
         * @param wifiSession true while at least one IP session is connected.
         */
        fun start(context: Context, statusText: String, wifiSession: Boolean) {
            val intent = Intent(context, ControlService::class.java)
                .putExtra(EXTRA_TEXT, statusText)
                .putExtra(EXTRA_WIFI_SESSION, wifiSession)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        /** @brief Stop the service once the last device is disconnected. */
        fun stop(context: Context) {
            context.stopService(Intent(context, ControlService::class.java))
        }
    }
}
