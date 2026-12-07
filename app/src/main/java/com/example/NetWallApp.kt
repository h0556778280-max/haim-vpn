package com.example

import android.app.Application
import com.example.data.db.AppDatabase
import com.example.data.preferences.SettingsRepository
import com.example.data.repository.FirewallRepository
import com.example.domain.RuleEvaluator
import com.example.vpn.NetworkDetector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class AppContainer(application: Application) {
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    val database: AppDatabase = AppDatabase.getInstance(application)
    val settingsRepository: SettingsRepository = SettingsRepository(application)
    val ruleEvaluator: RuleEvaluator = RuleEvaluator(application.packageName)
    val networkDetector: NetworkDetector = NetworkDetector(application)
    val repository: FirewallRepository = FirewallRepository(
        context = application,
        dao = database.firewallDao(),
        settingsRepository = settingsRepository,
        ruleEvaluator = ruleEvaluator
    )

    init {
        networkDetector.start()
        appScope.launch {
            settingsRepository.settingsFlow.collect { settings ->
                networkDetector.updateSettings(settings)
            }
        }
    }
}

class NetWallApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}
