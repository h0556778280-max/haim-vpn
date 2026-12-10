package com.example.settings.ipc

import android.content.ContentProviderClient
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
import com.example.settings.model.NetworkTransport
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

    private val _appSignatures = MutableStateFlow<List<AppSignatureInfo>>(emptyList())
    val appSignatures: StateFlow<List<AppSignatureInfo>> = _appSignatures.asStateFlow()

    private val _saveErrorEvents = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val saveErrorEvents: SharedFlow<String> = _saveErrorEvents.asSharedFlow()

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
                    FirewallIpcContract.URI_SIGNATURES -> fetchSignatures()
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
        fetchSignatures()
    }

    private fun handleIpcException(t: Throwable): String {
        return when (t) {
            is SecurityException -> {
                _connectionState.value = ConnectionState.SIGNATURE_MISMATCH
                val msg = "אי התאמת חתימה מול אפליקציית ה-VPN — ההגדרה לא נשמרה."
                _connectionError.value = "חוסר תאימות בחתימה בין אפליקציית ה-VPN להגדרות. התקן את שתי האפליקציות מאותה חתימה."
                msg
            }
            else -> {
                if (!isVpnAppInstalled()) {
                    _connectionState.value = ConnectionState.VPN_APP_MISSING
                    _connectionError.value = "אפליקציית ה-VPN אינה מותקנת במכשיר."
                    "אפליקציית חומת הרשת אינה מותקנת — ההגדרה לא נשמרה."
                } else {
                    _connectionState.value = ConnectionState.ERROR
                    _connectionError.value = "חלה שגיאת תקשורת מול אפליקציית ה-VPN (${t.javaClass.simpleName})"
                    "חלה שגיאת תקשורת — ההגדרה לא נשמרה."
                }
            }
        }
    }

    private fun handleProviderUnavailable(): String {
        return if (!isVpnAppInstalled()) {
            _connectionState.value = ConnectionState.VPN_APP_MISSING
            _connectionError.value = "אפליקציית ה-VPN אינה מותקנת במכשיר."
            "אפליקציית חומת הרשת אינה מותקנת — ההגדרה לא נשמרה."
        } else {
            _connectionState.value = ConnectionState.ERROR
            _connectionError.value = "מנוע ה-VPN אינו זמין כרגע או לא החזיר תשובה."
            "חלה שגיאת תקשורת — ההגדרה לא נשמרה."
        }
    }

    private inline fun <T> withUnstableClient(
        onFailureMessage: (String) -> Unit = {},
        block: (ContentProviderClient) -> T
    ): T? {
        var client: ContentProviderClient? = null
        return try {
            client = resolver.acquireUnstableContentProviderClient(FirewallIpcContract.AUTHORITY)
            if (client == null) {
                onFailureMessage(handleProviderUnavailable())
                null
            } else {
                block(client)
            }
        } catch (t: Throwable) {
            onFailureMessage(handleIpcException(t))
            null
        } finally {
            runCatching { client?.close() }
        }
    }

    private fun fetchStatus(): Boolean {
        return withUnstableClient { client ->
            val cursor = client.query(FirewallIpcContract.URI_STATUS, null, null, null, null)
            if (cursor == null) {
                handleProviderUnavailable()
                return@withUnstableClient false
            }
            cursor.use { c ->
                if (c.moveToFirst()) {
                    _vpnStats.value = VpnStats(
                        isRunning = c.getIntSafe("vpn_running") == 1,
                        isAlwaysOnDetected = c.getIntSafe("vpn_always_on") == 1,
                        activeTcpSessions = c.getIntSafe("active_tcp"),
                        activeUdpSessions = c.getIntSafe("active_udp"),
                        allowedPackets = c.getLongSafe("allowed_packets"),
                        blockedPackets = c.getLongSafe("blocked_packets"),
                        bytesForwarded = c.getLongSafe("bytes_forwarded"),
                        lastError = c.getStringSafe("last_error")
                    )
                    val dnsRaw = c.getStringSafe("net_dns").orEmpty()
                    _networkContext.value = NetworkContext(
                        transport = parseEnum(c.getStringSafe("net_transport"), NetworkTransport.UNKNOWN),
                        provider = parseEnum(c.getStringSafe("net_provider"), FilterProvider.UNKNOWN),
                        isConnected = c.getIntSafe("net_connected") == 1,
                        carrierOrNetworkName = c.getStringSafe("net_carrier").orEmpty(),
                        interfaceName = c.getStringSafe("net_iface").orEmpty(),
                        dnsServers = dnsRaw.split(',').filter { it.isNotBlank() },
                        probeSummary = c.getStringSafe("net_probe_summary").orEmpty(),
                        lastProbeTimestampMs = c.getLongSafe("net_probe_ts"),
                        isManualProviderOverride = c.getIntSafe("net_manual_override") == 1,
                        netfreeCertInstalled = c.getIntSafe("net_nf_cert") == 1,
                        etrogCertInstalled = c.getIntSafe("net_etrog_cert") == 1,
                        localCaInstalled = c.getIntSafe("net_local_ca_installed") == 1
                    )
                    val manualRaw = c.getStringSafe("set_manual_provider")
                    _settings.value = FirewallSettings(
                        vpnDesiredEnabled = c.getIntSafe("set_vpn_desired") == 1,
                        defaultNewAppAction = parseEnum(c.getStringSafe("set_default_new_app"), AppRuleAction.BLOCK),
                        defaultSystemAppAction = parseEnum(c.getStringSafe("set_default_system_app"), AppRuleAction.BLOCK),
                        globalDomainMode = parseEnum(c.getStringSafe("set_global_domain_mode"), DomainFilterMode.WHITELIST_ONLY),
                        domainMatchMode = parseEnum(c.getStringSafe("set_domain_match_mode"), DomainMatchMode.FLEXIBLE),
                        logGroupingMode = parseEnum(c.getStringSafe("set_log_grouping_mode"), LogGroupingMode.EXACT),
                        loggingEnabled = c.getIntSafe("set_logging_enabled", 1) == 1,
                        showSystemApps = c.getIntSafe("set_show_system_apps") == 1,
                        autoProbeOnNetworkChange = c.getIntSafe("set_auto_probe", 1) == 1,
                        netfreeProbeUrl = c.getStringSafe("set_nf_url").orEmpty(),
                        etrogProbeHost = c.getStringSafe("set_etrog_host").orEmpty(),
                        etrogKeywords = c.getStringSafe("set_etrog_keywords").orEmpty(),
                        manualProviderOverride = manualRaw?.takeIf { it.isNotBlank() }?.let { parseEnum(it, FilterProvider.UNKNOWN) },
                        advancedSignatureProtection = c.getIntSafe("set_advanced_sig_protection") == 1
                    )
                }
            }
            _connectionState.value = ConnectionState.CONNECTED
            _connectionError.value = null
            true
        } ?: false
    }

    private fun fetchApps() {
        val list = ArrayList<InstalledAppInfo>()
        val complete = runPagedQuery(FirewallIpcContract.URI_APPS) { c ->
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
        }
        if (complete) _installedApps.value = list
    }

    private fun fetchAppRules() {
        val list = ArrayList<AppRuleEntity>()
        val complete = runPagedQuery(FirewallIpcContract.URI_APP_RULES) { c ->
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
        }
        if (complete) _appRules.value = list
    }

    private fun fetchDomainRules() {
        val list = ArrayList<DomainRuleEntity>()
        val complete = runPagedQuery(FirewallIpcContract.URI_DOMAIN_RULES) { c ->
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
                        pathPattern = c.getStringSafe("path_pattern"),
                        includeSubpaths = c.getIntSafe("include_subpaths", 1) == 1,
                        listType = parseEnum(c.getString(idxType), DomainListType.BLACKLIST),
                        scope = parseEnum(c.getString(idxScope), ConditionScope.ALWAYS),
                        matchMode = parseEnum(c.getStringSafe("match_mode"), DomainMatchMode.FLEXIBLE),
                        packageName = c.getString(idxPkg),
                        enabled = c.getInt(idxEn) == 1,
                        createdAt = c.getLong(idxCreated)
                    )
                )
            }
        }
        if (complete) _domainRules.value = list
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

    private fun fetchSignatures() {
        val list = ArrayList<AppSignatureInfo>()
        val complete = runPagedQuery(FirewallIpcContract.URI_SIGNATURES) { c ->
            val idxPkg = c.getColumnIndexOrThrow("package_name")
            val idxSha = c.getColumnIndexOrThrow("signature_sha256")
            val idxRec = c.getColumnIndexOrThrow("recorded_at")
            while (c.moveToNext()) {
                list.add(
                    AppSignatureInfo(
                        packageName = c.getString(idxPkg),
                        signatureSha256 = c.getString(idxSha),
                        recordedAt = c.getLong(idxRec)
                    )
                )
            }
        }
        if (complete) _appSignatures.value = list
    }

    /**
     * Reads a large table in pages (offset/limit query params) so a single Cursor never exceeds the
     * binder/CursorWindow size limit. Returns true only if every page was read successfully.
     */
    private fun runPagedQuery(uri: Uri, pageSize: Int = 300, onPage: (Cursor) -> Unit): Boolean {
        var offset = 0
        repeat(1000) {
            val pageUri = uri.buildUpon()
                .appendQueryParameter("offset", offset.toString())
                .appendQueryParameter("limit", pageSize.toString())
                .build()
            var count = -1
            withUnstableClient { client ->
                client.query(pageUri, null, null, null, null)?.use { c ->
                    count = c.count
                    onPage(c)
                }
            }
            if (count < 0) return false
            // Fewer rows than requested = last page; more rows = provider without paging support returned everything.
            if (count != pageSize) return true
            offset += pageSize
        }
        return false
    }

    private inline fun runQuery(uri: Uri, crossinline block: (Cursor) -> Unit) {
        withUnstableClient { client ->
            client.query(uri, null, null, null, null)?.use(block)
        }
    }

    private suspend fun callMethod(
        method: String,
        extras: Bundle = Bundle(),
        emitSaveErrorOnFailure: Boolean = true
    ): Bundle? = withContext(Dispatchers.IO) {
        withUnstableClient(
            onFailureMessage = { msg ->
                if (emitSaveErrorOnFailure) _saveErrorEvents.tryEmit(msg)
            }
        ) { client ->
            val bundle = client.call(method, null, extras)
            if (bundle == null) {
                if (emitSaveErrorOnFailure) {
                    _saveErrorEvents.tryEmit("חלה שגיאת תקשורת — ההגדרה לא נשמרה.")
                }
            } else if (!bundle.getBoolean(FirewallIpcContract.KEY_OK, true) && emitSaveErrorOnFailure) {
                val err = bundle.getString(FirewallIpcContract.KEY_ERROR)
                _saveErrorEvents.tryEmit(
                    if (!err.isNullOrBlank()) "שגיאה בשמירה: $err"
                    else "חלה שגיאת תקשורת — ההגדרה לא נשמרה."
                )
            }
            bundle
        }
    }

    private fun Cursor.getIntSafe(column: String, default: Int = 0): Int {
        val idx = getColumnIndex(column)
        return if (idx >= 0 && !isNull(idx)) getInt(idx) else default
    }

    private fun Cursor.getLongSafe(column: String, default: Long = 0L): Long {
        val idx = getColumnIndex(column)
        return if (idx >= 0 && !isNull(idx)) getLong(idx) else default
    }

    private fun Cursor.getStringSafe(column: String): String? {
        val idx = getColumnIndex(column)
        return if (idx >= 0 && !isNull(idx)) getString(idx) else null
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

    suspend fun setAdvancedSignatureProtection(enabled: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_ADVANCED_SIGNATURE_PROTECTION, Bundle().apply {
            putBoolean(FirewallIpcContract.KEY_ENABLED, enabled)
        })
        fetchStatus()
        fetchSignatures()
        fetchAppRules()
        fetchDomainRules()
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
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean = true
    ) {
        callMethod(FirewallIpcContract.METHOD_ADD_DOMAIN_RULE, Bundle().apply {
            putString(FirewallIpcContract.KEY_PATTERN, pattern)
            putString(FirewallIpcContract.KEY_LIST_TYPE, listType.name)
            putString(FirewallIpcContract.KEY_SCOPE, scope.name)
            putString(FirewallIpcContract.KEY_MATCH_MODE, matchMode.name)
            putBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, includeSubpaths)
            if (packageName != null) putString(FirewallIpcContract.KEY_PACKAGE_NAME, packageName)
        })
        fetchDomainRules()
        fetchAppRules()
    }

    suspend fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean = true
    ) {
        callMethod(FirewallIpcContract.METHOD_ADD_DOMAIN_RULES_BULK, Bundle().apply {
            putString(FirewallIpcContract.KEY_RAW_LINES, rawLines)
            putString(FirewallIpcContract.KEY_LIST_TYPE, listType.name)
            putString(FirewallIpcContract.KEY_SCOPE, scope.name)
            putString(FirewallIpcContract.KEY_MATCH_MODE, matchMode.name)
            putBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, includeSubpaths)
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

    suspend fun setDomainRuleMatchMode(id: Long, matchMode: DomainMatchMode) {
        callMethod(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_MATCH_MODE, Bundle().apply {
            putLong(FirewallIpcContract.KEY_ID, id)
            putString(FirewallIpcContract.KEY_MATCH_MODE, matchMode.name)
        })
        fetchDomainRules()
    }

    suspend fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean) {
        callMethod(FirewallIpcContract.METHOD_SET_DOMAIN_RULE_INCLUDE_SUBPATHS, Bundle().apply {
            putLong(FirewallIpcContract.KEY_ID, id)
            putBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, includeSubpaths)
        })
        fetchDomainRules()
    }

    suspend fun deleteDomainRule(id: Long) {
        callMethod(FirewallIpcContract.METHOD_DELETE_DOMAIN_RULE, Bundle().apply {
            putLong(FirewallIpcContract.KEY_ID, id)
        })
        fetchDomainRules()
    }

    suspend fun fetchCaCertDer(): Result<ByteArray> {
        val bundle = callMethod(FirewallIpcContract.METHOD_GET_CA_CERT, emitSaveErrorOnFailure = true)
            ?: return Result.failure(IllegalStateException(_connectionError.value ?: "חלה שגיאת תקשורת מול חומת הרשת"))
        val bytes = bundle.getByteArray(FirewallIpcContract.KEY_CERT_BYTES)
        fetchStatus()
        return if (bytes != null && bytes.isNotEmpty()) {
            Result.success(bytes)
        } else {
            Result.failure(IllegalStateException(bundle.getString(FirewallIpcContract.KEY_ERROR) ?: "יצירת תעודת האבטחה נכשלה"))
        }
    }

    suspend fun clearLogs() {
        callMethod(FirewallIpcContract.METHOD_CLEAR_LOGS)
        fetchLogs()
    }

    suspend fun exportBackupJson(): Result<String> {
        val bundle = callMethod(FirewallIpcContract.METHOD_EXPORT_BACKUP, emitSaveErrorOnFailure = false)
            ?: return Result.failure(IllegalStateException(_connectionError.value ?: "חלה שגיאת תקשורת מול חומת הרשת"))
        val ok = bundle.getBoolean(FirewallIpcContract.KEY_OK, false)
        val json = bundle.getString(FirewallIpcContract.KEY_BACKUP_JSON)
        return if (ok && !json.isNullOrBlank()) {
            Result.success(json)
        } else {
            Result.failure(IllegalStateException(bundle.getString(FirewallIpcContract.KEY_ERROR) ?: "ייצוא ההגדרות נכשל"))
        }
    }

    suspend fun importBackupJson(json: String): Result<Pair<Int, Int>> {
        val bundle = callMethod(
            FirewallIpcContract.METHOD_IMPORT_BACKUP,
            Bundle().apply { putString(FirewallIpcContract.KEY_BACKUP_JSON, json) },
            emitSaveErrorOnFailure = false
        ) ?: return Result.failure(IllegalStateException(_connectionError.value ?: "חלה שגיאת תקשורת מול חומת הרשת"))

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
