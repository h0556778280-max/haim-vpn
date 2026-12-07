package com.example.settings.ipc

import android.content.Context
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.database.Cursor
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Bundle
import android.os.Handler
import android.os.Looper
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
import com.example.settings.model.NetworkTransport
import com.example.settings.model.VpnStats
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

class RemoteFirewallClient(private val context: Context) {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val resolver = context.contentResolver
    private val packageManager = context.packageManager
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

    private val refreshRequests = Channel<Uri?>(Channel.CONFLATED)

    private val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
        override fun onChange(selfChange: Boolean, uri: Uri?) {
            refreshRequests.trySend(uri)
        }
    }

    init {
        runCatching {
            resolver.registerContentObserver(FirewallIpcContract.BASE_URI, true, observer)
        }
        scope.launch {
            refreshAll()
            for (uri in refreshRequests) {
                delay(80L)
                when (uri) {
                    FirewallIpcContract.URI_STATUS -> fetchStatus()
                    FirewallIpcContract.URI_APPS -> fetchApps()
                    FirewallIpcContract.URI_APP_RULES -> fetchAppRules()
                    FirewallIpcContract.URI_DOMAIN_RULES -> fetchDomainRules()
                    FirewallIpcContract.URI_LOGS -> fetchLogs()
                    else -> refreshAll()
                }
            }
        }
    }

    fun getAppIcon(packageName: String): Drawable? {
        if (packageName.startsWith("uid:")) return null
        iconCache[packageName]?.let { return it }
        return runCatching {
            packageManager.getApplicationIcon(packageName).also {
                iconCache[packageName] = it
            }
        }.getOrNull()
    }

    fun isVpnAppInstalled(): Boolean {
        return runCatching {
            packageManager.getPackageInfo(FirewallIpcContract.VPN_APP_PACKAGE, 0)
            true
        }.getOrDefault(false)
    }

    suspend fun refreshAll() = withContext(Dispatchers.IO) {
        if (!isVpnAppInstalled()) {
            _connectionState.value = ConnectionState.VPN_APP_MISSING
            _connectionError.value = "אפליקציית ה-VPN (חומת רשת) אינה מותקנת במכשיר."
            return@withContext
        }
        val okStatus = fetchStatus()
        if (!okStatus) return@withContext
        fetchApps()
        fetchAppRules()
        fetchDomainRules()
        fetchLogs()
    }

    private fun handleIpcException(t: Throwable) {
        when (t) {
            is SecurityException -> {
                _connectionState.value = ConnectionState.SIGNATURE_MISMATCH
                _connectionError.value = "חוסר תאימות בחתימה בין אפליקציית ה-VPN להגדרות. התקן את שתי האפליקציות מאותה חתימה."
            }
            else -> {
                if (!isVpnAppInstalled()) {
                    _connectionState.value = ConnectionState.VPN_APP_MISSING
                    _connectionError.value = "אפליקציית ה-VPN אינה מותקנת במכשיר."
                } else {
                    _connectionState.value = ConnectionState.ERROR
                    _connectionError.value = t.message ?: "שגיאה בחיבור לאפליקציית ה-VPN"
                }
            }
        }
    }

    private fun fetchStatus(): Boolean {
        return try {
            val cursor = resolver.query(FirewallIpcContract.URI_STATUS, null, null, null, null)
            if (cursor == null) {
                if (!isVpnAppInstalled()) {
                    _connectionState.value = ConnectionState.VPN_APP_MISSING
                } else {
                    _connectionState.value = ConnectionState.ERROR
                    _connectionError.value = "מנוע ה-VPN לא החזיר תשובה"
                }
                return false
            }
            cursor.use { c ->
                if (c.moveToFirst()) {
                    _vpnStats.value = VpnStats(
                        isRunning = c.getInt(c.getColumnIndexOrThrow("vpn_running")) == 1,
                        isAlwaysOnDetected = c.getInt(c.getColumnIndexOrThrow("vpn_always_on")) == 1,
                        activeTcpSessions = c.getInt(c.getColumnIndexOrThrow("active_tcp")),
                        activeUdpSessions = c.getInt(c.getColumnIndexOrThrow("active_udp")),
                        allowedPackets = c.getLong(c.getColumnIndexOrThrow("allowed_packets")),
                        blockedPackets = c.getLong(c.getColumnIndexOrThrow("blocked_packets")),
                        bytesForwarded = c.getLong(c.getColumnIndexOrThrow("bytes_forwarded")),
                        lastError = c.getString(c.getColumnIndexOrThrow("last_error"))
                    )
                    val dnsRaw = c.getString(c.getColumnIndexOrThrow("net_dns")).orEmpty()
                    _networkContext.value = NetworkContext(
                        transport = parseEnum(c.getString(c.getColumnIndexOrThrow("net_transport")), NetworkTransport.UNKNOWN),
                        provider = parseEnum(c.getString(c.getColumnIndexOrThrow("net_provider")), FilterProvider.UNKNOWN),
                        isConnected = c.getInt(c.getColumnIndexOrThrow("net_connected")) == 1,
                        carrierOrNetworkName = c.getString(c.getColumnIndexOrThrow("net_carrier")).orEmpty(),
                        interfaceName = c.getString(c.getColumnIndexOrThrow("net_iface")).orEmpty(),
                        dnsServers = dnsRaw.split(',').filter { it.isNotBlank() },
                        probeSummary = c.getString(c.getColumnIndexOrThrow("net_probe_summary")).orEmpty(),
                        lastProbeTimestampMs = c.getLong(c.getColumnIndexOrThrow("net_probe_ts")),
                        isManualProviderOverride = c.getInt(c.getColumnIndexOrThrow("net_manual_override")) == 1,
                        netfreeCertInstalled = c.getInt(c.getColumnIndexOrThrow("net_nf_cert")) == 1,
                        etrogCertInstalled = c.getInt(c.getColumnIndexOrThrow("net_etrog_cert")) == 1
                    )
                    val manualRaw = c.getString(c.getColumnIndexOrThrow("set_manual_provider"))
                    _settings.value = FirewallSettings(
                        vpnDesiredEnabled = c.getInt(c.getColumnIndexOrThrow("set_vpn_desired")) == 1,
                        defaultNewAppAction = parseEnum(c.getString(c.getColumnIndexOrThrow("set_default_new_app")), AppRuleAction.BLOCK),
                        defaultSystemAppAction = parseEnum(c.getString(c.getColumnIndexOrThrow("set_default_system_app")), AppRuleAction.BLOCK),
                        globalDomainMode = parseEnum(c.getString(c.getColumnIndexOrThrow("set_global_domain_mode")), DomainFilterMode.WHITELIST_ONLY),
                        domainMatchMode = parseEnum(c.getString(c.getColumnIndexOrThrow("set_domain_match_mode")), DomainMatchMode.FLEXIBLE),
                        logGroupingMode = parseEnum(c.getString(c.getColumnIndexOrThrow("set_log_grouping_mode")), LogGroupingMode.EXACT),
                        loggingEnabled = c.getInt(c.getColumnIndexOrThrow("set_logging_enabled")) == 1,
                        showSystemApps = c.getInt(c.getColumnIndexOrThrow("set_show_system_apps")) == 1,
                        autoProbeOnNetworkChange = c.getInt(c.getColumnIndexOrThrow("set_auto_probe")) == 1,
                        netfreeProbeUrl = c.getString(c.getColumnIndexOrThrow("set_nf_url")).orEmpty(),
                        etrogProbeHost = c.getString(c.getColumnIndexOrThrow("set_etrog_host")).orEmpty(),
                        etrogKeywords = c.getString(c.getColumnIndexOrThrow("set_etrog_keywords")).orEmpty(),
                        manualProviderOverride = manualRaw?.takeIf { it.isNotBlank() }?.let { parseEnum(it, FilterProvider.UNKNOWN) }
                    )
                }
            }
            _connectionState.value = ConnectionState.CONNECTED
            _connectionError.value = null
            true
        } catch (t: Throwable) {
            handleIpcException(t)
            false
        }
    }

    private fun fetchApps() {
        runQuery(FirewallIpcContract.URI_APPS) { c ->
            val list = ArrayList<InstalledAppInfo>(c.count)
            val idxPkg = c.getColumnIndexOrThrow("package_name")
            val idxUid = c.getColumnIndexOrThrow("uid")
            val idxLbl = c.getColumnIndexOrThrow("label")
            val idxSys = c.getColumnIndexOrThrow("is_system")
            while (c.moveToNext()) {
                list.add(
                    InstalledAppInfo(
                        packageName = c.getString(idxPkg),
                        uid = c.getInt(idxUid),
                        label = c.getString(idxLbl),
                        isSystemApp = c.getInt(idxSys) == 1
                    )
                )
            }
            _installedApps.value = list
        }
    }

    private fun fetchAppRules() {
        runQuery(FirewallIpcContract.URI_APP_RULES) { c ->
            val list = ArrayList<AppRuleEntity>(c.count)
            val idxPkg = c.getColumnIndexOrThrow("package_name")
            val idxDef = c.getColumnIndexOrThrow("default_action")
            val idxWifi = c.getColumnIndexOrThrow("wifi_action")
            val idxCell = c.getColumnIndexOrThrow("cellular_action")
            val idxNf = c.getColumnIndexOrThrow("netfree_action")
            val idxEt = c.getColumnIndexOrThrow("etrog_action")
            val idxMode = c.getColumnIndexOrThrow("domain_filter_mode")
            val idxUpd = c.getColumnIndexOrThrow("updated_at")
            while (c.moveToNext()) {
                list.add(
                    AppRuleEntity(
                        packageName = c.getString(idxPkg),
                        defaultAction = parseEnum(c.getString(idxDef), AppRuleAction.ALLOW),
                        wifiAction = parseEnum(c.getString(idxWifi), AppRuleAction.INHERIT),
                        cellularAction = parseEnum(c.getString(idxCell), AppRuleAction.INHERIT),
                        netfreeAction = parseEnum(c.getString(idxNf), AppRuleAction.INHERIT),
                        etrogAction = parseEnum(c.getString(idxEt), AppRuleAction.INHERIT),
                        domainFilterMode = parseEnum(c.getString(idxMode), DomainFilterMode.USE_GLOBAL),
                        updatedAt = c.getLong(idxUpd)
                    )
                )
            }
            _appRules.value = list
        }
    }

    private fun fetchDomainRules() {
        runQuery(FirewallIpcContract.URI_DOMAIN_RULES) { c ->
            val list = ArrayList<DomainRuleEntity>(c.count)
            val idxId = c.getColumnIndexOrThrow("id")
            val idxPat = c.getColumnIndexOrThrow("pattern")
            val idxType = c.getColumnIndexOrThrow("list_type")
            val idxScope = c.getColumnIndexOrThrow("scope")
            val idxPkg = c.getColumnIndexOrThrow("package_name")
            val idxEn = c.getColumnIndexOrThrow("enabled")
            val idxCreated = c.getColumnIndexOrThrow("created_at")
            while (c.moveToNext()) {
                list.add(
                    DomainRuleEntity(
                        id = c.getLong(idxId),
                        pattern = c.getString(idxPat),
                        listType = parseEnum(c.getString(idxType), DomainListType.BLACKLIST),
                        scope = parseEnum(c.getString(idxScope), ConditionScope.ALWAYS),
                        packageName = c.getString(idxPkg),
                        enabled = c.getInt(idxEn) == 1,
                        createdAt = c.getLong(idxCreated)
                    )
                )
            }
            _domainRules.value = list
        }
    }

    private fun fetchLogs() {
        runQuery(FirewallIpcContract.URI_LOGS) { c ->
            val list = ArrayList<ConnectionLogEntity>(c.count)
            val idxId = c.getColumnIndexOrThrow("id")
            val idxTs = c.getColumnIndexOrThrow("timestamp")
            val idxUid = c.getColumnIndexOrThrow("uid")
            val idxPkg = c.getColumnIndexOrThrow("package_name")
            val idxLbl = c.getColumnIndexOrThrow("app_label")
            val idxIp = c.getColumnIndexOrThrow("dst_ip")
            val idxPort = c.getColumnIndexOrThrow("dst_port")
            val idxProto = c.getColumnIndexOrThrow("protocol")
            val idxDom = c.getColumnIndexOrThrow("domain")
            val idxAll = c.getColumnIndexOrThrow("allowed")
            val idxReas = c.getColumnIndexOrThrow("reason")
            val idxTr = c.getColumnIndexOrThrow("transport")
            val idxPr = c.getColumnIndexOrThrow("provider")
            while (c.moveToNext()) {
                list.add(
                    ConnectionLogEntity(
                        id = c.getLong(idxId),
                        timestamp = c.getLong(idxTs),
                        uid = c.getInt(idxUid),
                        packageName = c.getString(idxPkg),
                        appLabel = c.getString(idxLbl),
                        destinationIp = c.getString(idxIp),
                        destinationPort = c.getInt(idxPort),
                        protocol = c.getString(idxProto),
                        domain = c.getString(idxDom),
                        allowed = c.getInt(idxAll) == 1,
                        reason = c.getString(idxReas),
                        transport = parseEnum(c.getString(idxTr), NetworkTransport.UNKNOWN),
                        provider = parseEnum(c.getString(idxPr), FilterProvider.UNKNOWN)
                    )
                )
            }
            _logs.value = list
        }
    }

    private inline fun runQuery(uri: Uri, block: (Cursor) -> Unit) {
        try {
            resolver.query(uri, null, null, null, null)?.use(block)
        } catch (t: Throwable) {
            handleIpcException(t)
        }
    }

    private suspend fun callMethod(method: String, extras: Bundle = Bundle()): Bundle? = withContext(Dispatchers.IO) {
        try {
            resolver.call(FirewallIpcContract.BASE_URI, method, null, extras)
        } catch (t: Throwable) {
            handleIpcException(t)
            null
        }
    }

    suspend fun triggerProbe() {
        callMethod(FirewallIpcContract.METHOD_TRIGGER_PROBE)
        fetchStatus()
    }

    suspend fun refreshApps() {
        callMethod(FirewallIpcContract.METHOD_REFRESH_APPS)
        fetchApps()
    }

    suspend fun setDefaultNewAppAction(action: AppRuleAction) {
        callMethod(FirewallIpcContract.METHOD_SET_DEFAULT_NEW_APP_ACTION, Bundle().apply {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        })
        fetchStatus()
    }

    suspend fun setDefaultSystemAppAction(action: AppRuleAction) {
        callMethod(FirewallIpcContract.METHOD_SET_DEFAULT_SYSTEM_APP_ACTION, Bundle().apply {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        })
        fetchStatus()
    }

    suspend fun setGlobalDomainMode(mode: DomainFilterMode) {
        callMethod(FirewallIpcContract.METHOD_SET_GLOBAL_DOMAIN_MODE, Bundle().apply {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        })
        fetchStatus()
    }

    suspend fun setDomainMatchMode(mode: DomainMatchMode) {
        callMethod(FirewallIpcContract.METHOD_SET_DOMAIN_MATCH_MODE, Bundle().apply {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        })
        fetchStatus()
    }

    suspend fun setLogGroupingMode(mode: LogGroupingMode) {
        callMethod(FirewallIpcContract.METHOD_SET_LOG_GROUPING_MODE, Bundle().apply {
            putString(FirewallIpcContract.KEY_MODE, mode.name)
        })
        fetchStatus()
    }

    suspend fun setLoggingEnabled(enabled: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_LOGGING_ENABLED, Bundle().apply {
            putBoolean(FirewallIpcContract.KEY_ENABLED, enabled)
        })
        fetchStatus()
    }

    suspend fun setShowSystemApps(show: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_SHOW_SYSTEM_APPS, Bundle().apply {
            putBoolean(FirewallIpcContract.KEY_ENABLED, show)
        })
        fetchStatus()
    }

    suspend fun setAutoProbe(enabled: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_AUTO_PROBE, Bundle().apply {
            putBoolean(FirewallIpcContract.KEY_ENABLED, enabled)
        })
        fetchStatus()
    }

    suspend fun setManualProviderOverride(provider: FilterProvider?) {
        callMethod(FirewallIpcContract.METHOD_SET_MANUAL_PROVIDER, Bundle().apply {
            if (provider != null) putString(FirewallIpcContract.KEY_PROVIDER, provider.name)
        })
        fetchStatus()
    }

    suspend fun updateProbeConfig(netfreeUrl: String, etrogHost: String, etrogKeywords: String) {
        callMethod(FirewallIpcContract.METHOD_UPDATE_PROBE_CONFIG, Bundle().apply {
            putString(FirewallIpcContract.KEY_NETFREE_URL, netfreeUrl)
            putString(FirewallIpcContract.KEY_ETROG_HOST, etrogHost)
            putString(FirewallIpcContract.KEY_ETROG_KEYWORDS, etrogKeywords)
        })
        fetchStatus()
    }

    suspend fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        callMethod(FirewallIpcContract.METHOD_SET_APP_DEFAULT_ACTION, Bundle().apply {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        })
        fetchAppRules()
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
        callMethod(FirewallIpcContract.METHOD_UPDATE_APP_RULE_FIELDS, Bundle().apply {
            putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
            defaultAction?.let { putString(FirewallIpcContract.KEY_DEFAULT_ACTION, it.name) }
            wifiAction?.let { putString(FirewallIpcContract.KEY_WIFI_ACTION, it.name) }
            cellularAction?.let { putString(FirewallIpcContract.KEY_CELLULAR_ACTION, it.name) }
            netfreeAction?.let { putString(FirewallIpcContract.KEY_NETFREE_ACTION, it.name) }
            etrogAction?.let { putString(FirewallIpcContract.KEY_ETROG_ACTION, it.name) }
            domainFilterMode?.let { putString(FirewallIpcContract.KEY_DOMAIN_FILTER_MODE, it.name) }
        })
        fetchAppRules()
    }

    suspend fun applyActionToAllSystemApps(action: AppRuleAction) {
        callMethod(FirewallIpcContract.METHOD_APPLY_ALL_SYSTEM_APPS, Bundle().apply {
            putString(FirewallIpcContract.KEY_ACTION, action.name)
        })
        fetchStatus()
        fetchAppRules()
    }

    suspend fun resetSystemAppsToDefault(defaultAction: AppRuleAction) {
        callMethod(FirewallIpcContract.METHOD_RESET_SYSTEM_APPS, Bundle().apply {
            putString(FirewallIpcContract.KEY_ACTION, defaultAction.name)
        })
        fetchStatus()
        fetchAppRules()
    }

    suspend fun addDomainRule(
        pattern: String,
        listType: DomainListType,
        scope: ConditionScope,
        packageName: String?
    ) {
        callMethod(FirewallIpcContract.METHOD_ADD_DOMAIN_RULE, Bundle().apply {
            putString(FirewallIpcContract.KEY_PATTERN, pattern)
            putString(FirewallIpcContract.KEY_LIST_TYPE, listType.name)
            putString(FirewallIpcContract.KEY_SCOPE, scope.name)
            if (packageName != null) putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
        })
        fetchDomainRules()
        fetchAppRules()
    }

    suspend fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope,
        packageName: String?
    ) {
        callMethod(FirewallIpcContract.METHOD_ADD_DOMAIN_RULES_BULK, Bundle().apply {
            putString(FirewallIpcContract.KEY_RAW_LINES, rawLines)
            putString(FirewallIpcContract.KEY_LIST_TYPE, listType.name)
            putString(FirewallIpcContract.KEY_SCOPE, scope.name)
            if (packageName != null) putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
        })
        fetchDomainRules()
        fetchAppRules()
    }

    suspend fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_ENABLED, Bundle().apply {
            putLong(FirewallIpcContract.KEY_ID, id)
            putBoolean(FirewallIpcContract.KEY_ENABLED, enabled)
        })
        fetchDomainRules()
    }

    suspend fun deleteDomainRule(id: Long) {
        callMethod(FirewallIpcContract.METHOD_DELETE_DOMAIN_RULE, Bundle().apply {
            putLong(FirewallIpcContract.KEY_ID, id)
        })
        fetchDomainRules()
    }

    suspend fun clearLogs() {
        callMethod(FirewallIpcContract.METHOD_CLEAR_LOGS)
        fetchLogs()
    }

    suspend fun exportBackupJson(): Result<String> {
        val bundle = callMethod(FirewallIpcContract.METHOD_EXPORT_BACKUP)
            ?: return Result.failure(IllegalStateException(_connectionError.value ?: "אין חיבור לאפליקציית ה-VPN"))
        val ok = bundle.getBoolean(FirewallIpcContract.KEY_OK, false)
        val json = bundle.getString(FirewallIpcContract.KEY_BACKUP_JSON)
        return if (ok && !json.isNullOrBlank()) {
            Result.success(json)
        } else {
            Result.failure(IllegalStateException(bundle.getString(FirewallIpcContract.KEY_ERROR) ?: "ייצוא ההגדרות נכשל"))
        }
    }

    suspend fun importBackupJson(json: String): Result<Pair<Int, Int>> {
        val bundle = callMethod(FirewallIpcContract.METHOD_IMPORT_BACKUP, Bundle().apply {
            putString(FirewallIpcContract.KEY_BACKUP_JSON, json)
        }) ?: return Result.failure(IllegalStateException(_connectionError.value ?: "אין חיבור לאפליקציית ה-VPN"))

        val ok = bundle.getBoolean(FirewallIpcContract.KEY_OK, false)
        return if (ok) {
            fetchStatus()
            fetchAppRules()
            fetchDomainRules()
            val appCount = bundle.getInt(FirewallIpcContract.KEY_APP_RULES_COUNT, 0)
            val domainCount = bundle.getInt(FirewallIpcContract.KEY_DOMAIN_RULES_COUNT, 0)
            Result.success(appCount to domainCount)
        } else {
            Result.failure(IllegalStateException(bundle.getString(FirewallIpcContract.KEY_ERROR) ?: "ייבוא ההגדרות נכשל"))
        }
    }

    private inline fun <reified T : Enum<T>> parseEnum(raw: String?, fallback: T): T {
        if (raw.isNullOrBlank()) return fallback
        return runCatching { enumValueOf<T>(raw) }.getOrDefault(fallback)
    }
}
