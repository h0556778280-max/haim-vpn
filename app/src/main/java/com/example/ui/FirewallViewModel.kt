package com.example.ui

import android.app.Application
import android.graphics.drawable.Drawable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.NetWallApp
import com.example.data.db.AppRuleEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.FilterProvider
import com.example.data.model.InstalledAppInfo
import com.example.data.model.NetworkContext
import com.example.data.model.VpnStats
import com.example.data.preferences.FirewallSettings
import com.example.vpn.FirewallVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class AppWithRule(
    val app: InstalledAppInfo,
    val rule: AppRuleEntity?,
    val effectiveActionNow: AppRuleAction,
    val effectiveDomainMode: DomainFilterMode
)

data class FirewallUiState(
    val vpnStats: VpnStats = VpnStats(),
    val networkContext: NetworkContext = NetworkContext(),
    val settings: FirewallSettings = FirewallSettings(),
    val apps: List<AppWithRule> = emptyList(),
    val domainRules: List<DomainRuleEntity> = emptyList(),
    val logs: List<ConnectionLogEntity> = emptyList(),
    val isRefreshingApps: Boolean = false
)

class FirewallViewModel(application: Application) : AndroidViewModel(application) {
    private val container = (application as NetWallApp).container
    private val repository = container.repository
    private val settingsRepo = container.settingsRepository
    private val networkDetector = container.networkDetector
    private val evaluator = container.ruleEvaluator

    private val _isRefreshingApps = MutableStateFlow(false)

    val uiState: StateFlow<FirewallUiState> = combine(
        FirewallVpnService.vpnStats,
        networkDetector.networkContext,
        repository.settingsFlow,
        repository.installedApps,
        repository.appRulesFlow,
        repository.domainRulesFlow,
        repository.recentLogsFlow,
        _isRefreshingApps
    ) { values ->
        @Suppress("UNCHECKED_CAST")
        val vpnStats = values[0] as VpnStats
        val netCtx = values[1] as NetworkContext
        val settings = values[2] as FirewallSettings
        @Suppress("UNCHECKED_CAST")
        val installed = values[3] as List<InstalledAppInfo>
        @Suppress("UNCHECKED_CAST")
        val appRules = values[4] as List<AppRuleEntity>
        @Suppress("UNCHECKED_CAST")
        val domainRules = values[5] as List<DomainRuleEntity>
        @Suppress("UNCHECKED_CAST")
        val logs = values[6] as List<ConnectionLogEntity>
        val refreshing = values[7] as Boolean

        val rulesMap = appRules.associateBy { it.packageName }
        val combinedApps = installed.map { info ->
            val rule = rulesMap[info.packageName]
            val (effectiveAction, effectiveMode) = evaluator.resolveEffectiveAppAction(
                info.packageName,
                netCtx
            )
            AppWithRule(
                app = info,
                rule = rule,
                effectiveActionNow = effectiveAction,
                effectiveDomainMode = effectiveMode
            )
        }

        FirewallUiState(
            vpnStats = vpnStats,
            networkContext = netCtx,
            settings = settings,
            apps = combinedApps,
            domainRules = domainRules,
            logs = logs,
            isRefreshingApps = refreshing
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = FirewallUiState()
    )

    fun getAppIcon(packageName: String): Drawable? = repository.getAppIcon(packageName)

    fun refreshApps() {
        viewModelScope.launch {
            _isRefreshingApps.value = true
            repository.refreshInstalledApps()
            _isRefreshingApps.value = false
        }
    }

    fun triggerNetworkProbe() {
        networkDetector.triggerManualProbe()
    }

    fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        viewModelScope.launch {
            repository.setAppDefaultAction(packageName, action)
        }
    }

    fun updateAppRuleFields(
        packageName: String,
        defaultAction: AppRuleAction? = null,
        wifiAction: AppRuleAction? = null,
        cellularAction: AppRuleAction? = null,
        netfreeAction: AppRuleAction? = null,
        etrogAction: AppRuleAction? = null,
        domainFilterMode: DomainFilterMode? = null
    ) {
        viewModelScope.launch {
            repository.updateAppRuleFields(
                packageName = packageName,
                defaultAction = defaultAction,
                wifiAction = wifiAction,
                cellularAction = cellularAction,
                netfreeAction = netfreeAction,
                etrogAction = etrogAction,
                domainFilterMode = domainFilterMode
            )
        }
    }

    fun addDomainRule(
        pattern: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        packageName: String? = null
    ) {
        viewModelScope.launch {
            repository.addDomainRule(pattern, listType, scope, packageName)
        }
    }

    fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        packageName: String? = null
    ) {
        viewModelScope.launch {
            repository.addDomainRulesBulk(rawLines, listType, scope, packageName)
        }
    }

    fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        viewModelScope.launch {
            repository.setDomainRuleEnabled(id, enabled)
        }
    }

    fun deleteDomainRule(id: Long) {
        viewModelScope.launch {
            repository.deleteDomainRule(id)
        }
    }

    fun clearLogs() {
        viewModelScope.launch {
            repository.clearLogs()
        }
    }

    fun setDefaultNewAppAction(action: AppRuleAction) {
        viewModelScope.launch {
            settingsRepo.setDefaultNewAppAction(action)
        }
    }

    fun setDefaultSystemAppAction(action: AppRuleAction) {
        viewModelScope.launch {
            settingsRepo.setDefaultSystemAppAction(action)
        }
    }

    fun applyActionToAllSystemApps(action: AppRuleAction) {
        viewModelScope.launch {
            repository.applyActionToAllSystemApps(action)
        }
    }

    fun resetSystemAppsToDefault(defaultAction: AppRuleAction) {
        viewModelScope.launch {
            repository.resetSystemAppsToDefault(defaultAction)
        }
    }

    fun setGlobalDomainMode(mode: DomainFilterMode) {
        viewModelScope.launch {
            settingsRepo.setGlobalDomainMode(mode)
        }
    }

    fun setLoggingEnabled(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setLoggingEnabled(enabled)
        }
    }

    fun setShowSystemApps(show: Boolean) {
        viewModelScope.launch {
            settingsRepo.setShowSystemApps(show)
        }
    }

    fun setAutoProbe(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepo.setAutoProbeOnNetworkChange(enabled)
        }
    }

    fun setManualProviderOverride(provider: FilterProvider?) {
        viewModelScope.launch {
            settingsRepo.setManualProviderOverride(provider)
        }
    }

    fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) {
        viewModelScope.launch {
            settingsRepo.updateProbeConfig(netfreeUrl, etrogHost, etrogKeywords)
        }
    }
}
