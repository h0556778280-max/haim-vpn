package com.example

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import com.example.data.db.AppDatabase
import com.example.data.managed.ManagedConfigNotifier
import com.example.data.managed.ManagedConfigStore
import com.example.data.preferences.SettingsRepository
import com.example.data.repository.FirewallRepository
import com.example.domain.RuleEvaluator
import com.example.vpn.LocalCaManager
import com.example.vpn.NetworkDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import androidx.core.content.ContextCompat
import java.io.File

/** Wires the long-lived singletons of the engine process. */
class AppContainer(application: Application) {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val database: AppDatabase = AppDatabase.getInstance(application)
    val managedConfigStore = ManagedConfigStore(application)
    val settingsRepository = SettingsRepository(application, managedConfigStore.config)
    val ruleEvaluator = RuleEvaluator(application.packageName)
    val localCaManager = LocalCaManager(application)
    val networkDetector = NetworkDetector(application, localCaManager)
    val repository = FirewallRepository(
        context = application,
        dao = database.firewallDao(),
        settingsRepository = settingsRepository,
        ruleEvaluator = ruleEvaluator
    )

    init {
        // The admin can change managed configuration at any time; the broadcast is only delivered to a
        // dynamically registered receiver. Read once at startup too (it may have changed while we were dead).
        ContextCompat.registerReceiver(
            application,
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) {
                    managedConfigStore.refresh()
                }
            },
            IntentFilter(Intent.ACTION_APPLICATION_RESTRICTIONS_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        managedConfigStore.refresh()
        appScope.launch {
            managedConfigStore.config.map { it.invalidKeys }.distinctUntilChanged()
                .collect { ManagedConfigNotifier.update(application, it) }
        }
        networkDetector.onConnectionSeen = { connection ->
            appScope.launch { runCatching { settingsRepository.rememberConnection(connection) } }
        }
        appScope.launch {
            runCatching { networkDetector.start() }
            settingsRepository.settingsFlow.collect(networkDetector::updateSettings)
        }
    }
}

class NetWallApp : Application() {

    val container: AppContainer by lazy(LazyThreadSafetyMode.SYNCHRONIZED) { AppContainer(this) }

    override fun onCreate() {
        super.onCreate()
        // Room, DataStore and the network detector belong to the engine process only; the
        // lightweight :ui process must not open them (multi-process DataStore locking).
        if (isMainEngineProcess(this)) container
    }

    companion object {
        fun isMainEngineProcess(context: Context): Boolean {
            val name = currentProcessName()
            return name.isNullOrBlank() || name == context.packageName
        }

        private fun currentProcessName(): String? =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                getProcessName()
            } else {
                runCatching {
                    File("/proc/self/cmdline").inputStream().use { input ->
                        val buffer = ByteArray(256)
                        val read = input.read(buffer)
                        if (read <= 0) null
                        else String(buffer, 0, buffer.indexOf(0).let { if (it in 0 until read) it else read }, Charsets.UTF_8).trim()
                    }
                }.getOrNull()
            }
    }
}
