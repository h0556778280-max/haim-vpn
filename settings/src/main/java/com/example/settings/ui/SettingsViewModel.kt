package com.example.settings.ui

import android.app.Application
import android.graphics.drawable.Drawable
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.settings.ipc.RemoteFirewallClient
import com.example.settings.model.AppRuleAction
import com.example.settings.model.AppRuleEntity
import com.example.settings.model.AppSignatureInfo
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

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
    val protectedSignaturePackages: Set<String> = emptySet(),
    val isRefreshingApps: Boolean = false
)

data class BackupFeedback(
    val isSuccess: Boolean,
    val message: String
)

data class PendingBackupImport(
    val rawJson: String,
    val appRulesCount: Int,
    val domainRulesCount: Int
)

class SettingsViewModel(application: Application) : AndroidViewModel(application) {
    private val client = RemoteFirewallClient(application)
    private val _isRefreshingApps = MutableStateFlow(false)

    private val _backupFeedback = MutableStateFlow<BackupFeedback?>(null)
    val backupFeedback: StateFlow<BackupFeedback?> = _backupFeedback.asStateFlow()

    private val _pendingImport = MutableStateFlow<PendingBackupImport?>(null)
    val pendingImport: StateFlow<PendingBackupImport?> = _pendingImport.asStateFlow()

    val saveErrorEvents: SharedFlow<String> = client.saveErrorEvents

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
        client.appSignatures,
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
        @Suppress("UNCHECKED_CAST")
        val signatures = values[9] as List<AppSignatureInfo>
        val refreshing = values[10] as Boolean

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
            protectedSignaturePackages = signatures.mapTo(HashSet(signatures.size)) { it.packageName },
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
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ) {
        viewModelScope.launch {
            client.addDomainRule(pattern, listType, scope, matchMode, packageName, includeSubpaths)
        }
    }

    fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ) {
        viewModelScope.launch {
            client.addDomainRulesBulk(rawLines, listType, scope, matchMode, packageName, includeSubpaths)
        }
    }

    fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        viewModelScope.launch {
            client.setDomainRuleEnabled(id, enabled)
        }
    }

    fun setDomainRuleMatchMode(id: Long, matchMode: DomainMatchMode) {
        viewModelScope.launch {
            client.setDomainRuleMatchMode(id, matchMode)
        }
    }

    fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean) {
        viewModelScope.launch {
            client.setDomainRuleIncludeSubpaths(id, includeSubpaths)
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

    fun setAdvancedSignatureProtection(enabled: Boolean) {
        viewModelScope.launch {
            client.setAdvancedSignatureProtection(enabled)
        }
    }

    fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) {
        viewModelScope.launch {
            client.updateProbeConfig(netfreeUrl, etrogHost, etrogKeywords)
        }
    }

    fun exportBackupToUri(uri: Uri) {
        viewModelScope.launch {
            val exportRes = client.exportBackupJson()
            exportRes.fold(
                onSuccess = { json ->
                    val writeRes = withContext(Dispatchers.IO) {
                        runCatching {
                            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                                out.write(json.toByteArray(Charsets.UTF_8))
                                out.flush()
                            } ?: error("לא ניתן לפתוח את הקובץ לכתיבה")
                        }
                    }
                    writeRes.fold(
                        onSuccess = {
                            val stateNow = uiState.value
                            _backupFeedback.value = BackupFeedback(
                                isSuccess = true,
                                message = "הגיבוי נשמר בהצלחה (${stateNow.apps.count { it.rule != null }} חוקי אפליקציות, ${stateNow.domainRules.size} כתובות)."
                            )
                        },
                        onFailure = { err ->
                            _backupFeedback.value = BackupFeedback(
                                isSuccess = false,
                                message = err.message ?: "שגיאה בשמירת קובץ הגיבוי"
                            )
                        }
                    )
                },
                onFailure = { err ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = false,
                        message = err.message ?: "שגיאה בייצוא ההגדרות"
                    )
                }
            )
        }
    }

    fun prepareImportFromUri(uri: Uri) {
        viewModelScope.launch {
            val readRes = withContext(Dispatchers.IO) {
                runCatching {
                    val raw = getApplication<Application>().contentResolver.openInputStream(uri)?.use { input ->
                        input.bufferedReader(Charsets.UTF_8).readText()
                    } ?: error("לא ניתן לקרוא את הקובץ הנבחר")
                    val root = JSONObject(raw)
                    if (root.optString("format", "") != "netwall_backup") {
                        error("קובץ זה אינו קובץ גיבוי תקין של חומת רשת")
                    }
                    val appCount = root.optJSONArray("appRules")?.length() ?: 0
                    val domainCount = root.optJSONArray("domainRules")?.length() ?: 0
                    PendingBackupImport(
                        rawJson = raw,
                        appRulesCount = appCount,
                        domainRulesCount = domainCount
                    )
                }
            }
            readRes.fold(
                onSuccess = { pending ->
                    _pendingImport.value = pending
                },
                onFailure = { err ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = false,
                        message = err.message ?: "קובץ הגיבוי אינו תקין"
                    )
                }
            )
        }
    }

    fun confirmImportBackup() {
        val pending = _pendingImport.value ?: return
        _pendingImport.value = null
        viewModelScope.launch {
            val res = client.importBackupJson(pending.rawJson)
            res.fold(
                onSuccess = { (appCount, domainCount) ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = true,
                        message = "הגדרות שוחזרו בהצלחה ($appCount חוקי אפליקציות, $domainCount כתובות)."
                    )
                },
                onFailure = { err ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = false,
                        message = err.message ?: "שגיאה בייבוא ההגדרות"
                    )
                }
            )
        }
    }

    fun dismissPendingImport() {
        _pendingImport.value = null
    }

    fun dismissBackupFeedback() {
        _backupFeedback.value = null
    }

    fun fetchCaCertForInstall(onResult: (ByteArray) -> Unit) {
        viewModelScope.launch {
            client.fetchCaCertDer().fold(
                onSuccess = { bytes -> onResult(bytes) },
                onFailure = { err ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = false,
                        message = err.message ?: "שגיאה בטעינת תעודת האבטחה"
                    )
                }
            )
        }
    }

    fun exportCaCertToUri(uri: Uri) {
        viewModelScope.launch {
            client.fetchCaCertDer().fold(
                onSuccess = { bytes ->
                    val writeRes = withContext(Dispatchers.IO) {
                        runCatching {
                            getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                                out.write(bytes)
                                out.flush()
                            } ?: error("לא ניתן לשמור את קובץ התעודה")
                        }
                    }
                    writeRes.fold(
                        onSuccess = {
                            _backupFeedback.value = BackupFeedback(
                                isSuccess = true,
                                message = "קובץ התעודה נשמר! בהגדרות אנדרואיד > אבטחה > הצפנה ואישורים > התקן תעודה > אישור CA בחר את הקובץ שנשמר."
                            )
                        },
                        onFailure = { err ->
                            _backupFeedback.value = BackupFeedback(
                                isSuccess = false,
                                message = err.message ?: "שגיאה בשמירת התעודה"
                            )
                        }
                    )
                },
                onFailure = { err ->
                    _backupFeedback.value = BackupFeedback(
                        isSuccess = false,
                        message = err.message ?: "שגיאה ביצירת התעודה"
                    )
                }
            )
        }
    }
}
