package com.example.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.NetWallApp
import com.example.R
import com.example.data.model.VpnStats
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.net.Inet4Address

class FirewallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tunInterface: ParcelFileDescriptor? = null
    private var sessionEngine: TunSessionEngine? = null
    private var statsCollectorJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn(userRequested = true)
            return START_NOT_STICKY
        }

        val isExplicitStart = intent?.getBooleanExtra(EXTRA_EXPLICIT_START, false) == true
        val isAlwaysOn = !isExplicitStart

        startForegroundNotification()
        startVpn(isAlwaysOn = isAlwaysOn)
        return START_STICKY
    }

    private fun startVpn(isAlwaysOn: Boolean) {
        val app = application as NetWallApp
        val container = app.container
        val connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

        // Provide protected socket hook to NetworkDetector so NetFree/Etrog probes bypass TUN
        container.networkDetector.setSocketProtector { socket -> protect(socket) }
        container.networkDetector.start()

        // Restart cleanly if already running
        tearDownEngine()

        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(1500)
            .addAddress("10.1.10.1", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128)
            .addRoute("::", 0)
            .setBlocking(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val dnsServers = container.networkDetector.getUpstreamDnsServers()
        val ipv4Dns = dnsServers.filterIsInstance<Inet4Address>()
        if (ipv4Dns.isNotEmpty()) {
            ipv4Dns.forEach { builder.addDnsServer(it) }
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("8.8.8.8")
        }

        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        builder.setConfigureIntent(openIntent)

        // IMPORTANT: No addDisallowedApplication() and no allowBypass()!
        // All device traffic traverses our TUN so "Block connections without VPN" works reliably.
        val fd = try {
            builder.establish()
        } catch (e: Exception) {
            _vpnStats.value = VpnStats(isRunning = false, lastError = e.message)
            stopSelf()
            return
        }

        if (fd == null) {
            _vpnStats.value = VpnStats(isRunning = false, lastError = "לא אושרה הרשאת VPN")
            stopSelf()
            return
        }

        tunInterface = fd
        val engine = TunSessionEngine(
            vpnService = this,
            tunFd = fd,
            connectivityManager = connectivityManager,
            repository = container.repository,
            networkDetector = container.networkDetector,
            isAlwaysOn = isAlwaysOn
        )
        sessionEngine = engine
        engine.start()

        serviceScope.launch {
            container.settingsRepository.setVpnDesiredEnabled(true)
        }

        statsCollectorJob?.cancel()
        statsCollectorJob = serviceScope.launch {
            engine.stats.collect { st ->
                _vpnStats.value = st
            }
        }
    }

    private fun stopVpn(userRequested: Boolean) {
        val app = application as NetWallApp
        app.container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        if (userRequested) {
            serviceScope.launch {
                app.container.settingsRepository.setVpnDesiredEnabled(false)
            }
        }
        _vpnStats.value = VpnStats(isRunning = false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun tearDownEngine() {
        statsCollectorJob?.cancel()
        statsCollectorJob = null
        sessionEngine?.stop()
        sessionEngine = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onRevoke() {
        stopVpn(userRequested = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        val app = application as NetWallApp
        app.container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val openPending = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPending = PendingIntent.getService(
            this,
            2,
            Intent(this, FirewallVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification: Notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText("כל התעבורה עוברת דרך חומת הרשת המקומית")
            .setOngoing(true)
            .setSilent(true)
            .setContentIntent(openPending)
            .addAction(0, getString(R.string.vpn_notification_stop), stopPending)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel_name),
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = getString(R.string.vpn_notification_channel_desc)
                setShowBadge(false)
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(channel)
        }
    }

    companion object {
        const val ACTION_START = "com.example.vpn.ACTION_START"
        const val ACTION_STOP = "com.example.vpn.ACTION_STOP"
        const val EXTRA_EXPLICIT_START = "extra_explicit_start"
        private const val CHANNEL_ID = "netwall_vpn_channel"
        private const val NOTIFICATION_ID = 1001

        private val _vpnStats = MutableStateFlow(VpnStats())
        val vpnStats: StateFlow<VpnStats> = _vpnStats.asStateFlow()

        fun startService(context: Context) {
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_EXPLICIT_START, true)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? NetWallApp ?: return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                runCatching {
                    val desired = app.container.settingsRepository.settingsFlow.first().vpnDesiredEnabled
                    if (desired && VpnService.prepare(context) == null) {
                        FirewallVpnService.startService(context)
                    }
                }
            } finally {
                pending.finish()
            }
        }
    }
}
