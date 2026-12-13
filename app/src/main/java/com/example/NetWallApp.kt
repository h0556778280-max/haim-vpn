package com.example

import android.app.Application
import android.content.Context
import android.os.Build
import com.example.data.db.AppDatabase
import com.example.data.preferences.SettingsRepository
import com.example.data.repository.FirewallRepository
import com.example.domain.RuleEvaluator
import com.example.vpn.LocalCaManager
import com.example.vpn.NetworkDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.io.FileInputStream

class AppContainer(application: Application) {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val database: AppDatabase = AppDatabase.getInstance(application)
    val settingsRepository: SettingsRepository = SettingsRepository(application)
    val ruleEvaluator: RuleEvaluator = RuleEvaluator(application.packageName)
    val localCaManager: LocalCaManager = LocalCaManager(application)
    val networkDetector: NetworkDetector = NetworkDetector(application, localCaManager)
    val repository: FirewallRepository = FirewallRepository(
        context = application,
        dao = database.firewallDao(),
        settingsRepository = settingsRepository,
        ruleEvaluator = ruleEvaluator
    )

    init {
        networkDetector.onConnectionSeen = { connection ->
            appScope.launch { runCatching { settingsRepository.rememberConnection(connection) } }
        }
        appScope.launch {
            runCatching { networkDetector.start() }
            settingsRepository.settingsFlow.collect { settings ->
                networkDetector.updateSettings(settings)
            }
        }
    }
}

class NetWallApp : Application() {
    val container: AppContainer by lazy(LazyThreadSafetyMode.SYNCHRONIZED) {
        AppContainer(this)
    }

    override fun onCreate() {
        super.onCreate()
        // Only initialize Room / DataStore / NetworkDetector in the main engine process,
        // avoiding multi-process DataStore locks in the lightweight :ui process.
        if (isMainEngineProcess(this)) {
            container
        }
    }

    companion object {
        fun isMainEngineProcess(context: Context): Boolean {
            val processName = currentProcessName()
            return processName.isNullOrBlank() || processName == context.packageName
        }

        private fun currentProcessName(): String? {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                return getProcessName()
            }
            return runCatching {
                FileInputStream("/proc/self/cmdline").use { fis ->
                    val buf = ByteArray(256)
                    val len = fis.read(buf)
                    if (len <= 0) return@runCatching null
                    var end = 0
                    while (end < len && buf[end] != 0.toByte()) end++
                    String(buf, 0, end, Charsets.UTF_8).trim()
                }
            }.getOrNull()
        }
    }
}
