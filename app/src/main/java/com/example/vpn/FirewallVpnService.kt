package com.example.vpn

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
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
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.net.Inet4Address

/**
 * Owns the TUN interface and the packet engine. Runs in the main process, survives removal from recents
 * (foreground service, sticky, revive alarm) and supports Always-On VPN: the TUN has no disallowed apps and
 * no bypass, so "Block connections without VPN" stays airtight.
 */
class FirewallVpnService : VpnService() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var tunInterface: ParcelFileDescriptor? = null
    private var sessionEngine: TunSessionEngine? = null
    private var statsCollectorJob: Job? = null
    private var establishError: String? = null

    private val container get() = (application as NetWallApp).container
    private val engineIsUp get() = tunInterface != null && sessionEngine != null

    override fun onCreate() {
        super.onCreate()
        VpnNotification.createChannel(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val kind = classifyStart(
            action = intent?.action,
            hasIntent = intent != null,
            explicitExtra = intent?.getBooleanExtra(EXTRA_EXPLICIT_START, false) == true
        )
        if (kind == StartKind.STOP) {
            stopVpn(userRequested = true)
            return START_NOT_STICKY
        }

        VpnNotification.startForeground(this)
        VpnRevival.cancel(this)

        // Never tear down a healthy TUN session on sticky/revive/duplicate intents.
        if (engineIsUp) {
            isEngineRunningFlag = true
            return START_STICKY
        }

        if (kind == StartKind.RECOVER) {
            serviceScope.launch {
                // A failed read right after a process restart must never be taken as "the user turned it off".
                val desired = readDesiredWithRetry()
                when {
                    !desired -> stopVpn(userRequested = false)
                    !engineIsUp -> startVpn(inferredAlwaysOn = true)
                }
            }
            return START_STICKY
        }

        // SYSTEM: started by the system (Always-On) rather than by our own button. Nothing is read from the
        // intent: the settings come from persistent storage and the managed configuration.
        startVpn(inferredAlwaysOn = kind == StartKind.SYSTEM)
        return START_STICKY
    }

    /** True when Android itself runs us as the Always-On VPN (API 29+); older versions rely on the inference. */
    private fun systemAlwaysOn(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && runCatching { isAlwaysOn }.getOrDefault(false)

    private fun startVpn(inferredAlwaysOn: Boolean) {
        val isAlwaysOn = inferredAlwaysOn || systemAlwaysOn()
        val container = container

        // Probes must bypass the TUN, so hand the detector our protect() hook.
        container.networkDetector.setSocketProtector { socket -> protect(socket) }
        container.networkDetector.start()

        tearDownEngine()

        val fd = establishTun(container.networkDetector.getUpstreamDnsServers())
        if (fd == null) {
            isEngineRunningFlag = false
            publish(VpnStats(isRunning = false, lastError = establishError ?: "לא אושרה הרשאת VPN"))
            // Often transient right after a process kill (old TUN still closing): retry before giving up.
            if (establishAttempts++ < MAX_ESTABLISH_RETRIES) {
                VpnRevival.schedule(this, delayMs = 3_000L * establishAttempts)
                serviceScope.launch {
                    delay(2_000L * establishAttempts)
                    if (!engineIsUp && readDesiredWithRetry()) startVpn(inferredAlwaysOn)
                }
                return
            }
            establishAttempts = 0
            stopSelf()
            return
        }

        establishAttempts = 0
        tunInterface = fd
        isEngineRunningFlag = true
        val engine = TunSessionEngine(
            vpnService = this,
            tunFd = fd,
            connectivityManager = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager,
            repository = container.repository,
            networkDetector = container.networkDetector,
            localCaManager = container.localCaManager,
            isAlwaysOn = isAlwaysOn
        )
        sessionEngine = engine
        publish(VpnStats(isRunning = true, isAlwaysOnDetected = isAlwaysOn))
        engine.start()

        // Automatic probes are skipped while the engine is off; identify the network now that it filters.
        if (container.ruleEvaluator.getCurrentSettings().autoProbeOnNetworkChange) {
            container.networkDetector.triggerManualProbe()
        }

        serviceScope.launch { container.settingsRepository.setVpnDesiredEnabled(true) }

        statsCollectorJob?.cancel()
        statsCollectorJob = serviceScope.launch { engine.stats.collect { publish(it) } }
    }

    /** Null when the user did not grant VPN permission or the system refused. */
    private fun establishTun(dnsServers: List<java.net.InetAddress>): ParcelFileDescriptor? {
        val builder = Builder()
            .setSession(getString(R.string.app_name))
            .setMtu(TUN_MTU)
            .addAddress("10.1.10.1", 32)
            .addRoute("0.0.0.0", 0)
            .addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128)
            .addRoute("::", 0)
            .setBlocking(true)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        val ipv4Dns = dnsServers.filterIsInstance<Inet4Address>()
        if (ipv4Dns.isNotEmpty()) {
            ipv4Dns.forEach { builder.addDnsServer(it) }
        } else {
            builder.addDnsServer("1.1.1.1")
            builder.addDnsServer("8.8.8.8")
        }
        builder.setConfigureIntent(
            PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
        )
        // No addDisallowedApplication() and no allowBypass(): all device traffic must traverse the TUN.
        establishError = null
        return try {
            builder.establish()
        } catch (e: Exception) {
            establishError = e.message
            null
        }
    }

    private var establishAttempts = 0

    /** Reads the "user wants the VPN on" flag; on repeated failure assumes true so the VPN stays up. */
    private suspend fun readDesiredWithRetry(): Boolean {
        repeat(3) {
            runCatching { container.settingsRepository.settingsFlow.first().vpnDesiredEnabled }
                .onSuccess { return it }
            delay(500L)
        }
        return true
    }

    private fun stopVpn(userRequested: Boolean) {
        isEngineRunningFlag = false
        VpnRevival.cancel(this)
        container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        if (userRequested) {
            serviceScope.launch { container.settingsRepository.setVpnDesiredEnabled(false) }
        }
        publish(VpnStats(isRunning = false))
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
        // Survive a swipe from recents: refresh the foreground state and arm a short watchdog in case an
        // OEM task killer terminates the process anyway.
        if (engineIsUp) {
            VpnNotification.startForeground(this)
            VpnRevival.schedule(this, delayMs = 800L)
            VpnRevival.scheduleBackup(this, delayMs = 15_000L)
        }
    }

    override fun onRevoke() {
        // Under a managed Always-On VPN the system starts us again, so a revoke must not record "the user
        // turned it off"; for a manual VPN it does.
        stopVpn(userRequested = !systemAlwaysOn())
        super.onRevoke()
    }

    override fun onDestroy() {
        val wasActive = sessionEngine != null
        container.networkDetector.setSocketProtector(null)
        tearDownEngine()
        publish(VpnStats(isRunning = false))
        // Unexpected teardown while active (aggressive OEM kill): schedule a watchdog check.
        if (wasActive) VpnRevival.schedule(this, delayMs = 1_000L)
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun publish(stats: VpnStats) {
        _vpnStats.value = stats
        runCatching { contentResolver.notifyChange(FirewallIpcContract.URI_STATUS, null) }
    }

    companion object {
        const val ACTION_START = "com.example.vpn.ACTION_START"
        const val ACTION_STOP = "com.example.vpn.ACTION_STOP"
        const val ACTION_REVIVE = "com.example.vpn.ACTION_REVIVE"
        const val EXTRA_EXPLICIT_START = "extra_explicit_start"
        private const val TUN_MTU = 1500
        private const val MAX_ESTABLISH_RETRIES = 4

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
            VpnRevival.cancel(context)
            context.startService(Intent(context, FirewallVpnService::class.java).apply { action = ACTION_STOP })
        }

        fun scheduleReviveAlarm(context: Context, delayMs: Long) = VpnRevival.schedule(context, delayMs)

        fun cancelReviveAlarm(context: Context) = VpnRevival.cancel(context)
    }
}
