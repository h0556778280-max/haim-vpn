package com.example.settings.ui

import android.app.Application
import android.graphics.drawable.Drawable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.settings.ipc.RemoteFirewallClient
import com.example.settings.model.AppRuleAction
import com.example.settings.model.AppRuleEntity
import com.example.settings.model.ConditionScope
import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.ConnectionState
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.FirewallSettings
import com.example.settings.model.InstalledAppInfo
import com.example.settings.model.LogGroupingMode
import com.example.settings.model.NetworkContext
import com.example.settings.model.VpnStats
import com.example.settings.model.resolveEffectiveAppAction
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
    val connectionState: ConnectionState = ConnectionState.CONNECTING,
    val connectionError: String? = null,
    val vpnStats: VpnStats = VpnStats(),
    val networkContext: NetworkContext = NetworkContext(),
    val settings: FirewallSettings = FirewallSettings(),
    val apps: List<AppWithRule> = emptyList(),
    val domainRules: List<DomainRuleEntity> = emptyList(),
    val logs: List<ConnectionLogEntity> = emptyList(),
    val isRefreshingApps: Boolean = false
)

class SettingsViewModel(application: Application) : AndroidViewModel(application) {
    private val client = RemoteFirewallClient(application)
    private val _isRefreshingApps = MutableStateFlow(false)

    val uiState: StateFlow<FirewallUiState> = combine(
        client.connectionState,
        client.connectionError,
        client.vpnStats,
        client.networkContext,
        client.settings,
        client.installedApps,
        client.appRules,
        client.domainRules,
        client.logs,
        _isRefreshingApps
    ) { values ->
        val connState = values[0] as ConnectionState
        val connErr = values[1] as String?
        val vpnStats = values[2] as VpnStats
        val netCtx = values[3] as NetworkContext
        val settings = values[4] as FirewallSettings
        @Suppress("UNCHECKED_CAST")
        val installed = values[5] as List<InstalledAppInfo>
        @Suppress("UNCHECKED_CAST")
        val appRules = values[6] as List<AppRuleEntity>
        @Suppress("UNCHECKED_CAST")
        val domainRules = values[7] as List<DomainRuleEntity>
        @Suppress("UNCHECKED_CAST")
        val logs = values[8] as List<ConnectionLogEntity>
        val refreshing = values[9] as Boolean

        val rulesMap = appRules.associateBy { it.packageName }
        val combinedApps = installed.map { info ->
            val rule = rulesMap[info.packageName]
            val (effectiveAction, effectiveMode) = resolveEffectiveAppAction(
                app = info,
                rule = rule,
                settings = settings,
                networkContext = netCtx
            )
            AppWithRule(
                app = info,
                rule = rule,
                effectiveActionNow = effectiveAction,
                effectiveDomainMode = effectiveMode
            )
        }

        FirewallUiState(
            connectionState = connState,
            connectionError = connErr,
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

    fun getAppIcon(packageName: String): Drawable? = client.getAppIcon(packageName)

    fun retryConnection() {
        viewModelScope.launch {
            client.refreshAll()
        }
    }

    fun refreshApps() {
        viewModelScope.launch {
            _isRefreshingApps.value = true
            client.refreshApps()
            _isRefreshingApps.value = false
        }
    }

    fun triggerNetworkProbe() {
        viewModelScope.launch {
            client.triggerProbe()
        }
    }

    fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        viewModelScope.launch {
            client.setAppDefaultAction(packageName, action)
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
            client.updateAppRuleFields(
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
            client.addDomainRule(pattern, listType, scope, packageName)
        }
    }

    fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        packageName: String? = null
    ) {
        viewModelScope.launch {
            client.addDomainRulesBulk(rawLines, listType, scope, packageName)
        }
    }

    fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        viewModelScope.launch {
            client.setDomainRuleEnabled(id, enabled)
        }
    }

    fun deleteDomainRule(id: Long) {
        viewModelScope.launch {
            client.deleteDomainRule(id)
        }
    }

    fun clearLogs() {
        viewModelScope.launch {
            client.clearLogs()
        }
    }

    fun setDefaultNewAppAction(action: AppRuleAction) {
        viewModelScope.launch {
            client.setDefaultNewAppAction(action)
        }
    }

    fun setDefaultSystemAppAction(action: AppRuleAction) {
        viewModelScope.launch {
            client.setDefaultSystemAppAction(action)
        }
    }

    fun applyActionToAllSystemApps(action: AppRuleAction) {
        viewModelScope.launch {
            client.applyActionToAllSystemApps(action)
        }
    }

    fun resetSystemAppsToDefault(defaultAction: AppRuleAction) {
        viewModelScope.launch {
            client.resetSystemAppsToDefault(defaultAction)
        }
    }

    fun setGlobalDomainMode(mode: DomainFilterMode) {
        viewModelScope.launch {
            client.setGlobalDomainMode(mode)
        }
    }

    fun setDomainMatchMode(mode: DomainMatchMode) {
        viewModelScope.launch {
            client.setDomainMatchMode(mode)
        }
    }

    fun setLogGroupingMode(mode: LogGroupingMode) {
        viewModelScope.launch {
            client.setLogGroupingMode(mode)
        }
    }

    fun setLoggingEnabled(enabled: Boolean) {
        viewModelScope.launch {
            client.setLoggingEnabled(enabled)
        }
    }

    fun setShowSystemApps(show: Boolean) {
        viewModelScope.launch {
            client.setShowSystemApps(show)
        }
    }

    fun setAutoProbe(enabled: Boolean) {
        viewModelScope.launch {
            client.setAutoProbe(enabled)
        }
    }

    fun setManualProviderOverride(provider: FilterProvider?) {
        viewModelScope.launch {
            client.setManualProviderOverride(provider)
        }
    }

    fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) {
        viewModelScope.launch {
            client.updateProbeConfig(netfreeUrl, etrogHost, etrogKeywords)
        }
    }
}
