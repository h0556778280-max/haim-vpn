package com.example.settings.ipc

import android.content.Context
import android.database.ContentObserver
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

/**
 * Settings-side mirror of the firewall that lives in the VPN app.
 *
 * Reads: every table is fetched through [IpcTransport] into a StateFlow; provider change notifications trigger
 * a targeted refetch. Writes: each command is a provider `call`, followed by a refetch of the tables it affects.
 * Nothing is stored locally, and every failure is surfaced as a connection state plus a "not saved" event.
 */
class RemoteFirewallClient(private val context: Context) {

    private enum class Table { STATUS, APPS, APP_RULES, DOMAIN_RULES, LOGS, SIGNATURES }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val transport = IpcTransport(context)
    private val iconCache = ConcurrentHashMap<String, Drawable>()

    private val _connectionState = MutableStateFlow(ConnectionState.CONNECTING)
    val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _connectionError = MutableStateFlow<String?>(null)
    val connectionError: StateFlow<String?> = _connectionError.asStateFlow()

    private val _vpnStats = MutableStateFlow(VpnStats())
    val vpnStats: StateFlow<VpnStats> = _vpnStats.asStateFlow()

    private val _networkContext = MutableStateFlow(NetworkContext())
    val networkContext: StateFlow<NetworkContext> = _networkContext.asStateFlow()

    private val _settings = MutableStateFlow(FirewallSettings())
    val settings: StateFlow<FirewallSettings> = _settings.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _appRules = MutableStateFlow<List<AppRuleEntity>>(emptyList())
    val appRules: StateFlow<List<AppRuleEntity>> = _appRules.asStateFlow()

    private val _domainRules = MutableStateFlow<List<DomainRuleEntity>>(emptyList())
    val domainRules: StateFlow<List<DomainRuleEntity>> = _domainRules.asStateFlow()

    private val _logs = MutableStateFlow<List<ConnectionLogEntity>>(emptyList())
    val logs: StateFlow<List<ConnectionLogEntity>> = _logs.asStateFlow()

    private val _appSignatures = MutableStateFlow<List<AppSignatureInfo>>(emptyList())
    val appSignatures: StateFlow<List<AppSignatureInfo>> = _appSignatures.asStateFlow()

    private val _saveErrorEvents = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val saveErrorEvents: SharedFlow<String> = _saveErrorEvents.asSharedFlow()

    // Notifications arrive in bursts (signatures, then status, ...). Every distinct one must be remembered: a
    // conflated "latest only" channel used to drop all but the last, so a table could miss its refetch.
    private val pendingChanges = ChangeBatcher<Uri>()
    private val changeSignal = Channel<Unit>(Channel.CONFLATED)

    private val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
        override fun onChange(selfChange: Boolean, uri: Uri?) {
            pendingChanges.add(uri)
            changeSignal.trySend(Unit)
        }
    }

    init {
        runCatching {
            context.contentResolver.registerContentObserver(FirewallIpcContract.BASE_URI, true, observer)
        }
        scope.launch {
            refreshAll()
            for (signal in changeSignal) {
                delay(80L) // let the rest of a burst arrive, then handle everything once
                val batch = pendingChanges.drain()
                if (batch.refreshAll) {
                    refreshAll()
                    continue
                }
                for (uri in batch.items) {
                    when (uri) {
                        FirewallIpcContract.URI_STATUS -> fetch(Table.STATUS)
                        FirewallIpcContract.URI_APPS -> fetch(Table.APPS)
                        FirewallIpcContract.URI_APP_RULES -> fetch(Table.APP_RULES)
                        FirewallIpcContract.URI_DOMAIN_RULES -> fetch(Table.DOMAIN_RULES)
                        FirewallIpcContract.URI_LOGS -> fetch(Table.LOGS)
                        FirewallIpcContract.URI_SIGNATURES -> fetch(Table.SIGNATURES)
                        else -> { refreshAll(); break }
                    }
                }
            }
        }
    }

    // ---- App metadata ------------------------------------------------------------------------

    fun getAppIcon(packageName: String): Drawable? {
        if (packageName.startsWith("uid:")) return null
        iconCache[packageName]?.let { return it }
        return runCatching { context.packageManager.getApplicationIcon(packageName) }
            .getOrNull()
            ?.also { iconCache[packageName] = it }
    }

    fun isVpnAppInstalled(): Boolean = transport.isVpnAppInstalled()

    // ---- Reading -----------------------------------------------------------------------------

    suspend fun refreshAll() = withContext(Dispatchers.IO) {
        if (!transport.isVpnAppInstalled()) {
            _connectionState.value = ConnectionState.VPN_APP_MISSING
            _connectionError.value = "אפליקציית ה-VPN (חומת רשת) אינה מותקנת במכשיר."
            return@withContext
        }
        // Status first: if the provider is unreachable there is no point querying the other tables.
        if (!fetch(Table.STATUS)) return@withContext
        Table.entries.filter { it != Table.STATUS }.forEach { fetch(it) }
    }

    /** Fetches one table into its StateFlow. Returns false (and records the problem) on failure. */
    private fun fetch(table: Table): Boolean {
        val failure: IpcOutcome.Failed? = when (table) {
            Table.STATUS -> when (val out = transport.query(FirewallIpcContract.URI_STATUS) { c ->
                if (!c.moveToFirst()) {
                    emptyList()
                } else {
                    val row = RowReader(c)
                    listOf(Triple(FirewallRows.vpnStats(row), FirewallRows.networkContext(row), FirewallRows.settings(row)))
                }
            }) {
                is IpcOutcome.Failed -> out
                is IpcOutcome.Ok -> {
                    out.value.firstOrNull()?.let { (stats, net, settings) ->
                        _vpnStats.value = stats
                        _networkContext.value = net
                        _settings.value = settings
                    }
                    _connectionState.value = ConnectionState.CONNECTED
                    _connectionError.value = null
                    null
                }
            }
            Table.APPS -> load(FirewallIpcContract.URI_APPS, FirewallRows::installedApp, _installedApps)
            Table.APP_RULES -> load(FirewallIpcContract.URI_APP_RULES, FirewallRows::appRule, _appRules)
            Table.DOMAIN_RULES -> load(FirewallIpcContract.URI_DOMAIN_RULES, FirewallRows::domainRule, _domainRules)
            Table.SIGNATURES -> load(FirewallIpcContract.URI_SIGNATURES, FirewallRows::signature, _appSignatures)
            Table.LOGS -> when (val out = transport.query(FirewallIpcContract.URI_LOGS) { c ->
                RowReader(c).rows(FirewallRows::log)
            }) {
                is IpcOutcome.Failed -> out
                is IpcOutcome.Ok -> { _logs.value = out.value; null }
            }
        }
        failure?.let(::recordProblem)
        return failure == null
    }

    private fun <T : Any> load(
        uri: Uri,
        map: (RowReader) -> T,
        target: MutableStateFlow<List<T>>
    ): IpcOutcome.Failed? = when (val out = transport.queryAll(uri) { c -> RowReader(c).rows(map) }) {
        is IpcOutcome.Failed -> out
        is IpcOutcome.Ok -> { target.value = out.value; null }
    }

    private fun recordProblem(failure: IpcOutcome.Failed) {
        _connectionState.value = failure.state
        _connectionError.value = failure.banner
    }

    // ---- Writing -----------------------------------------------------------------------------

    /**
     * Sends one command to the VPN app, then refetches [refresh]. Failures update the connection state and, if
     * [reportFailure] is set, emit a "not saved" event. Returns the reply bundle, or null if unreachable.
     */
    private suspend fun command(
        method: String,
        vararg refresh: Table,
        reportFailure: Boolean = true,
        build: Bundle.() -> Unit = {}
    ): Bundle? = withContext(Dispatchers.IO) {
        val reply = when (val out = transport.call(method, Bundle().apply(build))) {
            is IpcOutcome.Failed -> {
                recordProblem(out)
                if (reportFailure) _saveErrorEvents.tryEmit(out.saveMessage)
                null
            }
            is IpcOutcome.Ok -> out.value.also { bundle ->
                if (reportFailure && !bundle.getBoolean(FirewallIpcContract.KEY_OK, true)) {
                    val err = bundle.getString(FirewallIpcContract.KEY_ERROR)
                    _saveErrorEvents.tryEmit(
                        if (!err.isNullOrBlank()) "שגיאה בשמירה: $err" else "חלה שגיאת תקשורת — ההגדרה לא נשמרה."
                    )
                }
            }
        }
        refresh.forEach { fetch(it) }
        reply
    }

    private fun unreachable(): IllegalStateException =
        IllegalStateException(_connectionError.value ?: "חלה שגיאת תקשורת מול חומת הרשת")

    suspend fun triggerProbe() { command(FirewallIpcContract.METHOD_TRIGGER_PROBE, Table.STATUS) }

    suspend fun refreshApps() { command(FirewallIpcContract.METHOD_REFRESH_APPS, Table.APPS) }

    // Global settings -------------------------------------------------------------------------

    suspend fun setDefaultNewAppAction(action: AppRuleAction) {
        command(FirewallIpcContract.METHOD_SET_DEFAULT_NEW_APP_ACTION, Table.STATUS) {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        }
    }

    suspend fun setDefaultSystemAppAction(action: AppRuleAction) {
        command(FirewallIpcContract.METHOD_SET_DEFAULT_SYSTEM_APP_ACTION, Table.STATUS) {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        }
    }

    suspend fun setGlobalDomainMode(mode: DomainFilterMode) {
        command(FirewallIpcContract.METHOD_SET_GLOBAL_DOMAIN_MODE, Table.STATUS) {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        }
    }

    suspend fun setDomainMatchMode(mode: DomainMatchMode) {
        command(FirewallIpcContract.METHOD_SET_DOMAIN_MATCH_MODE, Table.STATUS) {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        }
    }

    suspend fun setLogGroupingMode(mode: LogGroupingMode) {
        command(FirewallIpcContract.METHOD_SET_LOG_GROUPING_MODE, Table.STATUS) {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        }
    }

    suspend fun setLoggingEnabled(enabled: Boolean) = setFlag(FirewallIpcContract.METHOD_SET_LOGGING_ENABLED, enabled)

    suspend fun setShowSystemApps(show: Boolean) = setFlag(FirewallIpcContract.METHOD_SET_SHOW_SYSTEM_APPS, show)

    suspend fun setAutoProbe(enabled: Boolean) = setFlag(FirewallIpcContract.METHOD_SET_AUTO_PROBE, enabled)

    private suspend fun setFlag(method: String, value: Boolean) {
        command(method, Table.STATUS) { putBoolean(FirewallIpcContract.KEY_ENABLED, value) }
    }

    suspend fun setManualProviderOverride(provider: FilterProvider?) {
        command(FirewallIpcContract.METHOD_SET_MANUAL_PROVIDER, Table.STATUS) {
            if (provider != null) putString(FirewallIpcContract.KEY_PROVIDER, provider.name)
        }
    }

    suspend fun setAdvancedSignatureProtection(enabled: Boolean) {
        command(
            FirewallIpcContract.METHOD_SET_ADVANCED_SIGNATURE_PROTECTION,
            Table.STATUS, Table.SIGNATURES, Table.APP_RULES, Table.DOMAIN_RULES
        ) { putBoolean(FirewallIpcContract.KEY_ENABLED, enabled) }
    }

    suspend fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) {
        command(FirewallIpcContract.METHOD_UPDATE_PROBE_CONFIG, Table.STATUS) {
            putString(FirewallIpcContract.KEY_NETFREE_URL, netfreeUrl)
            putString(FirewallIpcContract.KEY_ETROG_HOST, etrogHost)
            putString(FirewallIpcContract.KEY_ETROG_KEYWORDS, etrogKeywords)
        }
    }

    // App rules --------------------------------------------------------------------------------

    suspend fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        command(FirewallIpcContract.METHOD_SET_APP_DEFAULT_ACTION, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        }
    }

    suspend fun updateAppRuleFields(
        packageName: String,
        defaultAction: AppRuleAction?,
        wifiAction: AppRuleAction?,
        cellularAction: AppRuleAction?,
        netfreeAction: AppRuleAction?,
        etrogAction: AppRuleAction?,
        domainFilterMode: DomainFilterMode?
    ) {
        command(FirewallIpcContract.METHOD_UPDATE_APP_RULE_FIELDS, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
            defaultAction?.let { putString(FirewallIpcContract.KEY_DEFAULT_ACTION, it.name) }
            wifiAction?.let { putString(FirewallIpcContract.KEY_WIFI_ACTION, it.name) }
            cellularAction?.let { putString(FirewallIpcContract.KEY_CELLULAR_ACTION, it.name) }
            netfreeAction?.let { putString(FirewallIpcContract.KEY_NETFREE_ACTION, it.name) }
            etrogAction?.let { putString(FirewallIpcContract.KEY_ETROG_ACTION, it.name) }
            domainFilterMode?.let { putString(FirewallIpcContract.KEY_DOMAIN_FILTER_MODE, it.name) }
        }
    }

    suspend fun setAllowedConnections(keys: Set<String>) {
        command(FirewallIpcContract.METHOD_SET_ALLOWED_CONNECTIONS, Table.STATUS) {
            putString(FirewallIpcContract.KEY_CONNECTIONS, ConnectionIdentity.encodeSet(keys))
        }
    }

    suspend fun setAppAllowedConnections(packageName: String, keys: Set<String>) {
        command(FirewallIpcContract.METHOD_SET_APP_ALLOWED_CONNECTIONS, Table.STATUS) {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
            putString(FirewallIpcContract.KEY_CONNECTIONS, ConnectionIdentity.encodeSet(keys))
        }
    }

    suspend fun addKnownConnection(key: String, label: String) {
        command(FirewallIpcContract.METHOD_ADD_KNOWN_CONNECTION, Table.STATUS) {
            putString(FirewallIpcContract.KEY_CONNECTION_KEY, key)
            putString(FirewallIpcContract.KEY_CONNECTION_LABEL, label)
        }
    }

    suspend fun forgetConnection(key: String) {
        command(FirewallIpcContract.METHOD_FORGET_CONNECTION, Table.STATUS) {
            putString(FirewallIpcContract.KEY_CONNECTION_KEY, key)
        }
    }

    suspend fun refreshAllSignatures() {
        command(FirewallIpcContract.METHOD_REFRESH_SIGNATURES, Table.APP_RULES, Table.DOMAIN_RULES, Table.SIGNATURES, Table.LOGS) {}
    }

    suspend fun resetAppToDefault(packageName: String) {
        command(FirewallIpcContract.METHOD_RESET_APP_RULE, Table.APP_RULES, Table.DOMAIN_RULES, Table.SIGNATURES) {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
        }
    }

    suspend fun applyActionToAllSystemApps(action: AppRuleAction) {
        command(FirewallIpcContract.METHOD_APPLY_ALL_SYSTEM_APPS, Table.STATUS, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        }
    }

    suspend fun resetSystemAppsToDefault(defaultAction: AppRuleAction) {
        command(FirewallIpcContract.METHOD_RESET_SYSTEM_APPS, Table.STATUS, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_ACTION, defaultAction.name)
        }
    }

    // Domain rules -----------------------------------------------------------------------------

    suspend fun addDomainRule(
        pattern: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean = true
    ) {
        command(FirewallIpcContract.METHOD_ADD_DOMAIN_RULE, Table.DOMAIN_RULES, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_PATTERN, pattern)
            putRuleOptions(listType, scope, matchMode, packageName, includeSubpaths)
        }
    }

    suspend fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean = true
    ) {
        command(FirewallIpcContract.METHOD_ADD_DOMAIN_RULES_BULK, Table.DOMAIN_RULES, Table.APP_RULES) {
            putString(FirewallIpcContract.KEY_RAW_LINES, rawLines)
            putRuleOptions(listType, scope, matchMode, packageName, includeSubpaths)
        }
    }

    private fun Bundle.putRuleOptions(
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean
    ) {
        putString(FirewallIpcContract.KEY_LIST_TYPE, listType.name)
        putString(FirewallIpcContract.KEY_SCOPE, scope.name)
        putString(FirewallIpcContract.KEY_MATCH_MODE, matchMode.name)
        putBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, includeSubpaths)
        if (packageName != null) putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
    }

    suspend fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        command(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_ENABLED, Table.DOMAIN_RULES) {
            putLong(FirewallIpcContract.KEY_ID, id)
            putBoolean(FirewallIpcContract.KEY_ENABLED, enabled)
        }
    }

    suspend fun setDomainRuleMatchMode(id: Long, matchMode: DomainMatchMode) {
        command(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_MATCH_MODE, Table.DOMAIN_RULES) {
            putLong(FirewallIpcContract.KEY_ID, id)
            putString(FirewallIpcContract.KEY_MATCH_MODE, matchMode.name)
        }
    }

    suspend fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean) {
        command(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_INCLUDE_SUBPATHS, Table.DOMAIN_RULES) {
            putLong(FirewallIpcContract.KEY_ID, id)
            putBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, includeSubpaths)
        }
    }

    suspend fun deleteDomainRule(id: Long) {
        command(FirewallIpcContract.METHOD_DELETE_DOMAIN_RULE, Table.DOMAIN_RULES) {
            putLong(FirewallIpcContract.KEY_ID, id)
        }
    }

    // Logs, certificate, backup ------------------------------------------------------------------

    suspend fun clearLogs() { command(FirewallIpcContract.METHOD_CLEAR_LOGS, Table.LOGS) }

    suspend fun fetchCaCertDer(): Result<ByteArray> {
        val reply = command(FirewallIpcContract.METHOD_GET_CA_CERT, Table.STATUS)
            ?: return Result.failure(unreachable())
        val bytes = reply.getByteArray(FirewallIpcContract.KEY_CERT_BYTES)
        return if (bytes != null && bytes.isNotEmpty()) {
            Result.success(bytes)
        } else {
            Result.failure(IllegalStateException(reply.getString(FirewallIpcContract.KEY_ERROR) ?: "יצירת תעודת האבטחה נכשלה"))
        }
    }

    suspend fun exportBackupJson(): Result<String> {
        val reply = command(FirewallIpcContract.METHOD_EXPORT_BACKUP, reportFailure = false)
            ?: return Result.failure(unreachable())
        val json = reply.getString(FirewallIpcContract.KEY_BACKUP_JSON)
        return if (reply.getBoolean(FirewallIpcContract.KEY_OK, false) && !json.isNullOrBlank()) {
            Result.success(json)
        } else {
            Result.failure(IllegalStateException(reply.getString(FirewallIpcContract.KEY_ERROR) ?: "ייצוא ההגדרות נכשל"))
        }
    }

    suspend fun importBackupJson(json: String): Result<Pair<Int, Int>> {
        val reply = command(
            FirewallIpcContract.METHOD_IMPORT_BACKUP,
            Table.STATUS, Table.APP_RULES, Table.DOMAIN_RULES,
            reportFailure = false
        ) { putString(FirewallIpcContract.KEY_BACKUP_JSON, json) } ?: return Result.failure(unreachable())

        return if (reply.getBoolean(FirewallIpcContract.KEY_OK, false)) {
            Result.success(
                reply.getInt(FirewallIpcContract.KEY_APP_RULES_COUNT, 0) to
                    reply.getInt(FirewallIpcContract.KEY_DOMAIN_RULES_COUNT, 0)
            )
        } else {
            Result.failure(IllegalStateException(reply.getString(FirewallIpcContract.KEY_ERROR) ?: "ייבוא ההגדרות נכשל"))
        }
    }
}
