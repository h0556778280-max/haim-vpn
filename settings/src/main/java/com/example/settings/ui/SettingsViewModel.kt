package com.example.settings.ui

import android.app.Application
import android.graphics.drawable.Drawable
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.settings.ipc.RemoteFirewallClient
import com.example.settings.model.ConnectionIdentity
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

/** Builds what the screens show from the raw tables read from the VPN app. Pure, so it is unit-testable. */
internal object UiStateAssembler {
    fun build(
        connectionState: ConnectionState,
        connectionError: String?,
        vpnStats: VpnStats,
        networkContext: NetworkContext,
        settings: FirewallSettings,
        installed: List<InstalledAppInfo>,
        appRules: List<AppRuleEntity>,
        domainRules: List<DomainRuleEntity>,
        logs: List<ConnectionLogEntity>,
        signatures: List<AppSignatureInfo>,
        isRefreshingApps: Boolean
    ): FirewallUiState {
        val rulesByPackage = appRules.associateBy { it.packageName }
        val apps = installed.map { info ->
            val rule = rulesByPackage[info.packageName]
            val (action, mode) = resolveEffectiveAppAction(info, rule, settings, networkContext)
            AppWithRule(info, rule, action, mode)
        }
        return FirewallUiState(
            connectionState = connectionState,
            connectionError = connectionError,
            vpnStats = vpnStats,
            networkContext = networkContext,
            settings = settings,
            apps = apps,
            domainRules = domainRules,
            logs = logs,
            protectedSignaturePackages = signatures.mapTo(HashSet(signatures.size)) { it.packageName },
            isRefreshingApps = isRefreshingApps
        )
    }
}

/**
 * Screen state holder. Stores nothing itself: every change is a command to the VPN app, and every screen
 * value is read back from it (see RemoteFirewallClient).
 */
class SettingsViewModel(application: Application) : AndroidViewModel(application) {
    private val client = RemoteFirewallClient(application)
    private val _isRefreshingSignatures = MutableStateFlow(false)
    val isRefreshingSignatures: StateFlow<Boolean> = _isRefreshingSignatures.asStateFlow()

    private val _isRefreshingApps = MutableStateFlow(false)

    private val _backupFeedback = MutableStateFlow<BackupFeedback?>(null)
    val backupFeedback: StateFlow<BackupFeedback?> = _backupFeedback.asStateFlow()

    private val _pendingImport = MutableStateFlow<PendingBackupImport?>(null)
    val pendingImport: StateFlow<PendingBackupImport?> = _pendingImport.asStateFlow()

    val saveErrorEvents: SharedFlow<String> = client.saveErrorEvents

    @Suppress("UNCHECKED_CAST")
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
    ) { v ->
        UiStateAssembler.build(
            connectionState = v[0] as ConnectionState,
            connectionError = v[1] as String?,
            vpnStats = v[2] as VpnStats,
            networkContext = v[3] as NetworkContext,
            settings = v[4] as FirewallSettings,
            installed = v[5] as List<InstalledAppInfo>,
            appRules = v[6] as List<AppRuleEntity>,
            domainRules = v[7] as List<DomainRuleEntity>,
            logs = v[8] as List<ConnectionLogEntity>,
            signatures = v[9] as List<AppSignatureInfo>,
            isRefreshingApps = v[10] as Boolean
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = FirewallUiState()
    )

    fun getAppIcon(packageName: String): Drawable? = client.getAppIcon(packageName)

    /** Fire-and-forget command to the VPN app. Failures surface through [saveErrorEvents]. */
    private fun command(block: suspend (RemoteFirewallClient) -> Unit) {
        viewModelScope.launch { block(client) }
    }

    private fun feedback(success: Boolean, message: String) {
        _backupFeedback.value = BackupFeedback(success, message)
    }

    // --- Connection and inventory -------------------------------------------------------------

    fun retryConnection() = command { it.refreshAll() }

    fun refreshApps() {
        viewModelScope.launch {
            _isRefreshingApps.value = true
            try {
                client.refreshApps()
            } finally {
                _isRefreshingApps.value = false
            }
        }
    }

    fun triggerNetworkProbe() = command { it.triggerProbe() }

    // --- App rules ------------------------------------------------------------------------------

    fun setAppDefaultAction(packageName: String, action: AppRuleAction) =
        command { it.setAppDefaultAction(packageName, action) }

    fun updateAppRuleFields(
        packageName: String,
        defaultAction: AppRuleAction? = null,
        wifiAction: AppRuleAction? = null,
        cellularAction: AppRuleAction? = null,
        netfreeAction: AppRuleAction? = null,
        etrogAction: AppRuleAction? = null,
        domainFilterMode: DomainFilterMode? = null
    ) = command {
        it.updateAppRuleFields(
            packageName = packageName,
            defaultAction = defaultAction,
            wifiAction = wifiAction,
            cellularAction = cellularAction,
            netfreeAction = netfreeAction,
            etrogAction = etrogAction,
            domainFilterMode = domainFilterMode
        )
    }

    fun applyActionToAllSystemApps(action: AppRuleAction) = command { it.applyActionToAllSystemApps(action) }

    // --- "Browse only through these connections" ---------------------------------------------------------
    fun setAllowedConnections(keys: Set<String>) = command { it.setAllowedConnections(keys) }

    fun setAppAllowedConnections(packageName: String, keys: Set<String>) =
        command { it.setAppAllowedConnections(packageName, keys) }

    /** Adds a Wi-Fi network by name to the choices and selects it in the list that asked. */
    fun addWifiConnection(name: String): String? {
        val key = ConnectionIdentity.wifiKey(name) ?: return null
        command { it.addKnownConnection(key, ConnectionIdentity.fallbackLabel(key)) }
        return key
    }

    fun forgetConnection(key: String) = command { it.forgetConnection(key) }

    fun resetAppToDefault(packageName: String) =
        command { it.resetAppToDefault(packageName) }

    fun resetSystemAppsToDefault(defaultAction: AppRuleAction) =
        command { it.resetSystemAppsToDefault(defaultAction) }

    // --- Domain rules ---------------------------------------------------------------------------

    fun addDomainRule(
        pattern: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ) = command { it.addDomainRule(pattern, listType, scope, matchMode, packageName, includeSubpaths) }

    fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ) = command { it.addDomainRulesBulk(rawLines, listType, scope, matchMode, packageName, includeSubpaths) }

    fun setDomainRuleEnabled(id: Long, enabled: Boolean) = command { it.setDomainRuleEnabled(id, enabled) }

    fun setDomainRuleMatchMode(id: Long, matchMode: DomainMatchMode) =
        command { it.setDomainRuleMatchMode(id, matchMode) }

    fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean) =
        command { it.setDomainRuleIncludeSubpaths(id, includeSubpaths) }

    fun deleteDomainRule(id: Long) = command { it.deleteDomainRule(id) }

    // --- Settings -------------------------------------------------------------------------------

    fun clearLogs() = command { it.clearLogs() }

    fun setDefaultNewAppAction(action: AppRuleAction) = command { it.setDefaultNewAppAction(action) }

    fun setDefaultSystemAppAction(action: AppRuleAction) = command { it.setDefaultSystemAppAction(action) }

    fun setGlobalDomainMode(mode: DomainFilterMode) = command { it.setGlobalDomainMode(mode) }

    fun setDomainMatchMode(mode: DomainMatchMode) = command { it.setDomainMatchMode(mode) }

    fun setLogGroupingMode(mode: LogGroupingMode) = command { it.setLogGroupingMode(mode) }

    fun setLoggingEnabled(enabled: Boolean) = command { it.setLoggingEnabled(enabled) }

    fun setShowSystemApps(show: Boolean) = command { it.setShowSystemApps(show) }

    fun setAutoProbe(enabled: Boolean) = command { it.setAutoProbe(enabled) }

    fun setManualProviderOverride(provider: FilterProvider?) = command { it.setManualProviderOverride(provider) }

    /** Manual re-verification of every recorded signature (the automatic checks are event driven). */
    fun refreshSignatures() {
        if (_isRefreshingSignatures.value) return
        viewModelScope.launch {
            _isRefreshingSignatures.value = true
            try {
                client.refreshAllSignatures()
            } finally {
                _isRefreshingSignatures.value = false
            }
        }
    }

    fun setAdvancedSignatureProtection(enabled: Boolean) = command { it.setAdvancedSignatureProtection(enabled) }

    fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) =
        command { it.updateProbeConfig(netfreeUrl, etrogHost, etrogKeywords) }

    // --- Backup ---------------------------------------------------------------------------------

    fun exportBackupToUri(uri: Uri) {
        viewModelScope.launch {
            client.exportBackupJson().fold(
                onSuccess = { json ->
                    writeToUri(uri, json.toByteArray(Charsets.UTF_8), "לא ניתן לפתוח את הקובץ לכתיבה").fold(
                        onSuccess = {
                            val now = uiState.value
                            feedback(
                                true,
                                "הגיבוי נשמר בהצלחה (${now.apps.count { it.rule != null }} חוקי אפליקציות, ${now.domainRules.size} כתובות)."
                            )
                        },
                        onFailure = { feedback(false, it.message ?: "שגיאה בשמירת קובץ הגיבוי") }
                    )
                },
                onFailure = { feedback(false, it.message ?: "שגיאה בייצוא ההגדרות") }
            )
        }
    }

    /** Reads the chosen file and shows a preview (counts only); nothing is applied until the user confirms. */
    fun prepareImportFromUri(uri: Uri) {
        viewModelScope.launch {
            val read = withContext(Dispatchers.IO) {
                runCatching {
                    val raw = getApplication<Application>().contentResolver.openInputStream(uri)?.use { input ->
                        input.bufferedReader(Charsets.UTF_8).readText()
                    } ?: error("לא ניתן לקרוא את הקובץ הנבחר")
                    val root = JSONObject(raw)
                    if (root.optString("format", "") != "netwall_backup") {
                        error("קובץ זה אינו קובץ גיבוי תקין של חומת רשת")
                    }
                    PendingBackupImport(
                        rawJson = raw,
                        appRulesCount = root.optJSONArray("appRules")?.length() ?: 0,
                        domainRulesCount = root.optJSONArray("domainRules")?.length() ?: 0
                    )
                }
            }
            read.fold(
                onSuccess = { _pendingImport.value = it },
                onFailure = { feedback(false, it.message ?: "קובץ הגיבוי אינו תקין") }
            )
        }
    }

    fun confirmImportBackup() {
        val pending = _pendingImport.value ?: return
        _pendingImport.value = null
        viewModelScope.launch {
            client.importBackupJson(pending.rawJson).fold(
                onSuccess = { (appCount, domainCount) ->
                    feedback(true, "הגדרות שוחזרו בהצלחה ($appCount חוקי אפליקציות, $domainCount כתובות).")
                },
                onFailure = { feedback(false, it.message ?: "שגיאה בייבוא ההגדרות") }
            )
        }
    }

    fun dismissPendingImport() {
        _pendingImport.value = null
    }

    fun dismissBackupFeedback() {
        _backupFeedback.value = null
    }

    // --- Local CA certificate -------------------------------------------------------------------

    fun fetchCaCertForInstall(onResult: (ByteArray) -> Unit) {
        viewModelScope.launch {
            client.fetchCaCertDer().fold(
                onSuccess = onResult,
                onFailure = { feedback(false, it.message ?: "שגיאה בטעינת תעודת האבטחה") }
            )
        }
    }

    fun exportCaCertToUri(uri: Uri) {
        viewModelScope.launch {
            client.fetchCaCertDer().fold(
                onSuccess = { bytes ->
                    writeToUri(uri, bytes, "לא ניתן לשמור את קובץ התעודה").fold(
                        onSuccess = {
                            feedback(
                                true,
                                "קובץ התעודה נשמר! בהגדרות אנדרואיד > אבטחה > הצפנה ואישורים > התקן תעודה > אישור CA בחר את הקובץ שנשמר."
                            )
                        },
                        onFailure = { feedback(false, it.message ?: "שגיאה בשמירת התעודה") }
                    )
                },
                onFailure = { feedback(false, it.message ?: "שגיאה ביצירת התעודה") }
            )
        }
    }

    private suspend fun writeToUri(uri: Uri, bytes: ByteArray, openError: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                getApplication<Application>().contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(bytes)
                    out.flush()
                } ?: error(openError)
            }
        }
}
