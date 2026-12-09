package com.example.vpn

import android.app.AlarmManager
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
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.NetWallApp
import com.example.R
import com.example.data.model.VpnStats
import com.example.ipc.FirewallIpcContract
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

        startForegroundNotification()
        cancelReviveAlarm(this)

        val action = intent?.action
        val isReviveOrSticky = intent == null || action == ACTION_REVIVE

        // Never tear down an already-healthy TUN session on sticky/revive/duplicate intents
        if (tunInterface != null && sessionEngine != null) {
            isEngineRunningFlag = true
            return START_STICKY
        }

        if (isReviveOrSticky) {
            serviceScope.launch {
                val desired = runCatching {
                    (application as NetWallApp).container.settingsRepository.settingsFlow.first().vpnDesiredEnabled
                }.getOrDefault(false)
                if (desired) {
                    if (tunInterface == null || sessionEngine == null) {
                        startVpn(isAlwaysOn = true)
                    }
                } else {
                    stopVpn(userRequested = false)
                }
            }
            return START_STICKY
        }

        val isExplicitStart = intent?.getBooleanExtra(EXTRA_EXPLICIT_START, false) == true
        val isAlwaysOn = !isExplicitStart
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
            isEngineRunningFlag = false
            _vpnStats.value = VpnStats(isRunning = false, lastError = e.message)
            notifyStatusChanged()
            stopSelf()
            return
        }

        if (fd == null) {
            isEngineRunningFlag = false
            _vpnStats.value = VpnStats(isRunning = false, lastError = "לא אושרה הרשאת VPN")
            notifyStatusChanged()
            stopSelf()
            return
        }

        tunInterface = fd
        isEngineRunningFlag = true
        val engine = TunSessionEngine(
            vpnService = this,
            tunFd = fd,
            connectivityManager = connectivityManager,
            repository = container.repository,
            networkDetector = container.networkDetector,
            localCaManager = container.localCaManager,
            isAlwaysOn = isAlwaysOn
        )
        sessionEngine = engine
        _vpnStats.value = VpnStats(isRunning = true, isAlwaysOnDetected = isAlwaysOn)
        notifyStatusChanged()
        engine.start()

        // Automatic probes are skipped while the engine is off; identify the network now that it is filtering.
        if (container.ruleEvaluator.getCurrentSettings().autoProbeOnNetworkChange) {
            container.networkDetector.triggerManualProbe()
        }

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
        isEngineRunningFlag = false
        cancelReviveAlarm(this)
        val app = application as NetWallApp
        app.container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        if (userRequested) {
            serviceScope.launch {
                app.container.settingsRepository.setVpnDesiredEnabled(false)
            }
        }
        _vpnStats.value = VpnStats(isRunning = false)
        notifyStatusChanged()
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
        isEngineRunningFlag = false
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Keep VPN alive across recent-apps swipe. Refresh foreground state and arm
        // a short revival watchdog in case an OEM task killer terminates the process.
        if (sessionEngine != null && tunInterface != null) {
            startForegroundNotification()
            scheduleReviveAlarm(this, delayMs = 800L)
        }
    }

    override fun onRevoke() {
        stopVpn(userRequested = true)
        super.onRevoke()
    }

    override fun onDestroy() {
        val wasActive = sessionEngine != null
        val app = application as NetWallApp
        app.container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        _vpnStats.value = VpnStats(isRunning = false)
        notifyStatusChanged()
        if (wasActive) {
            // Unexpected teardown while active (e.g. aggressive OEM kill): schedule watchdog check
            scheduleReviveAlarm(this, delayMs = 1_000L)
        }
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun notifyStatusChanged() {
        runCatching {
            contentResolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
        }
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
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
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
        const val ACTION_REVIVE = "com.example.vpn.ACTION_REVIVE"
        const val EXTRA_EXPLICIT_START = "extra_explicit_start"
        private const val CHANNEL_ID = "netwall_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val REVIVE_REQUEST_CODE = 4401

        @Volatile
        private var isEngineRunningFlag: Boolean = false

        private val _vpnStats = MutableStateFlow(VpnStats())
        val vpnStats: StateFlow<VpnStats> = _vpnStats.asStateFlow()

        fun isEngineActive(): Boolean = isEngineRunningFlag

        fun startService(context: Context, action: String = ACTION_START) {
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                this.action = action
                putExtra(EXTRA_EXPLICIT_START, action == ACTION_START)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stopService(context: Context) {
            cancelReviveAlarm(context)
            val intent = Intent(context, FirewallVpnService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        fun scheduleReviveAlarm(context: Context, delayMs: Long) {
            runCatching {
                val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
                val pending = revivePendingIntent(context)
                alarmManager.set(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + delayMs,
                    pending
                )
            }
        }

        fun cancelReviveAlarm(context: Context) {
            runCatching {
                val alarmManager = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
                alarmManager.cancel(revivePendingIntent(context))
            }
        }

        private fun revivePendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, VpnReviveReceiver::class.java).apply {
                action = ACTION_REVIVE
            }
            return PendingIntent.getBroadcast(
                context,
                REVIVE_REQUEST_CODE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        }
    }
}

class VpnReviveReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (FirewallVpnService.isEngineActive()) return
        val app = context.applicationContext as? NetWallApp ?: return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                runCatching {
                    val desired = app.container.settingsRepository.settingsFlow.first().vpnDesiredEnabled
                    if (desired && !FirewallVpnService.isEngineActive() && VpnService.prepare(context) == null) {
                        FirewallVpnService.startService(context, FirewallVpnService.ACTION_REVIVE)
                    }
                }
            } finally {
                pending.finish()
            }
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
