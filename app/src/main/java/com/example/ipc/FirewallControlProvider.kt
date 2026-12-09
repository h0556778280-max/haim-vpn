package com.example.ipc

import android.content.ContentProvider
import android.content.ContentValues
import android.content.UriMatcher
import android.database.Cursor
import android.database.MatrixCursor
import android.net.Uri
import android.os.Bundle
import com.example.NetWallApp
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode
import com.example.vpn.FirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

class FirewallControlProvider : ContentProvider() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val uriMatcher = UriMatcher(UriMatcher.NO_MATCH).apply {
        addURI(FirewallIpcContract.AUTHORITY, "status", CODE_STATUS)
        addURI(FirewallIpcContract.AUTHORITY, "apps", CODE_APPS)
        addURI(FirewallIpcContract.AUTHORITY, "app_rules", CODE_APP_RULES)
        addURI(FirewallIpcContract.AUTHORITY, "domain_rules", CODE_DOMAIN_RULES)
        addURI(FirewallIpcContract.AUTHORITY, "logs", CODE_LOGS)
        addURI(FirewallIpcContract.AUTHORITY, "signatures", CODE_SIGNATURES)
    }

    override fun onCreate(): Boolean {
        val app = context?.applicationContext as? NetWallApp ?: return true
        val resolver = context?.contentResolver ?: return true

        scope.launch {
            runCatching {
                val c = app.container
                launch {
                    FirewallVpnService.vpnStats.collect {
                        resolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
                        delay(1000L)
                    }
                }
                launch {
                    c.networkDetector.networkContext.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                }
                launch {
                    c.repository.settingsFlow.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                }
                launch {
                    c.repository.installedApps.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_APPS, null)
                    }
                }
                launch {
                    c.repository.appRulesFlow.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                    }
                }
                launch {
                    c.repository.domainRulesFlow.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                    }
                }
                launch {
                    c.repository.recentLogsFlow.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_LOGS, null)
                        delay(400L)
                    }
                }
                launch {
                    c.repository.appSignaturesFlow.drop(1).conflate().collect {
                        resolver.notifyChange(FirewallIpcContract.URI_SIGNATURES, null)
                        resolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                }
            }
        }
        return true
    }

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? {
        val app = context?.applicationContext as? NetWallApp ?: return null
        val c = app.container

        return when (uriMatcher.match(uri)) {
            CODE_STATUS -> {
                val stats = FirewallVpnService.vpnStats.value
                c.networkDetector.refreshCaCertStatus()
                val net = c.networkDetector.networkContext.value
                val set = c.ruleEvaluator.getCurrentSettings()
                val cursor = MatrixCursor(STATUS_COLUMNS, 1)
                cursor.addRow(
                    arrayOf<Any?>(
                        if (stats.isRunning) 1 else 0,
                        if (stats.isAlwaysOnDetected) 1 else 0,
                        stats.activeTcpSessions,
                        stats.activeUdpSessions,
                        stats.allowedPackets,
                        stats.blockedPackets,
                        stats.bytesForwarded,
                        stats.lastError,
                        net.transport.name,
                        net.provider.name,
                        if (net.isConnected) 1 else 0,
                        net.carrierOrNetworkName,
                        net.interfaceName,
                        net.dnsServers.joinToString(","),
                        net.probeSummary,
                        net.lastProbeTimestampMs,
                        if (net.isManualProviderOverride) 1 else 0,
                        if (net.netfreeCertInstalled) 1 else 0,
                        if (net.etrogCertInstalled) 1 else 0,
                        if (net.localCaInstalled) 1 else 0,
                        if (set.vpnDesiredEnabled) 1 else 0,
                        set.defaultNewAppAction.name,
                        set.defaultSystemAppAction.name,
                        set.globalDomainMode.name,
                        if (set.loggingEnabled) 1 else 0,
                        if (set.showSystemApps) 1 else 0,
                        if (set.autoProbeOnNetworkChange) 1 else 0,
                        set.netfreeProbeUrl,
                        set.etrogProbeHost,
                        set.etrogKeywords,
                        set.manualProviderOverride?.name,
                        set.domainMatchMode.name,
                        set.logGroupingMode.name,
                        if (set.advancedSignatureProtection) 1 else 0,
                        c.repository.countAppSignaturesSync()
                    )
                )
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            CODE_APPS -> {
                val apps = c.repository.installedApps.value.page(uri)
                val cursor = MatrixCursor(APPS_COLUMNS, apps.size)
                apps.forEach { info ->
                    cursor.addRow(
                        arrayOf<Any?>(
                            info.packageName,
                            info.uid,
                            info.label,
                            if (info.isSystemApp) 1 else 0
                        )
                    )
                }
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            CODE_APP_RULES -> {
                val rules = c.repository.getAllAppRulesSync().page(uri)
                val cursor = MatrixCursor(APP_RULES_COLUMNS, rules.size)
                rules.forEach { r ->
                    cursor.addRow(
                        arrayOf<Any?>(
                            r.packageName,
                            r.defaultAction.name,
                            r.wifiAction.name,
                            r.cellularAction.name,
                            r.netfreeAction.name,
                            r.etrogAction.name,
                            r.domainFilterMode.name,
                            r.updatedAt
                        )
                    )
                }
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            CODE_DOMAIN_RULES -> {
                val rules = c.repository.getAllDomainRulesSync().page(uri)
                val cursor = MatrixCursor(DOMAIN_RULES_COLUMNS, rules.size)
                rules.forEach { d ->
                    cursor.addRow(
                        arrayOf<Any?>(
                            d.id,
                            d.pattern,
                            d.pathPattern,
                            if (d.includeSubpaths) 1 else 0,
                            d.listType.name,
                            d.scope.name,
                            d.matchMode.name,
                            d.packageName,
                            if (d.enabled) 1 else 0,
                            d.createdAt
                        )
                    )
                }
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            CODE_LOGS -> {
                val logs = c.repository.getRecentLogsSync(250)
                val cursor = MatrixCursor(LOGS_COLUMNS, logs.size)
                logs.forEach { l ->
                    cursor.addRow(
                        arrayOf<Any?>(
                            l.id,
                            l.timestamp,
                            l.uid,
                            l.packageName,
                            l.appLabel,
                            l.destinationIp,
                            l.destinationPort,
                            l.protocol,
                            l.domain,
                            if (l.allowed) 1 else 0,
                            l.reason,
                            l.transport.name,
                            l.provider.name
                        )
                    )
                }
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            CODE_SIGNATURES -> {
                val sigs = c.repository.getAllAppSignaturesSync().page(uri)
                val cursor = MatrixCursor(SIGNATURES_COLUMNS, sigs.size)
                sigs.forEach { s ->
                    cursor.addRow(
                        arrayOf<Any?>(
                            s.packageName,
                            s.signatureSha256,
                            s.recordedAt
                        )
                    )
                }
                cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
                cursor
            }
            else -> null
        }
    }

    /** Optional paging (offset/limit query params); without them the full list is returned (backward compatible). */
    private fun <T> List<T>.page(uri: Uri): List<T> {
        val offset = uri.getQueryParameter(FirewallIpcContract.QUERY_OFFSET)?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val limit = uri.getQueryParameter(FirewallIpcContract.QUERY_LIMIT)?.toIntOrNull()?.coerceIn(1, 2000)
        if (offset == 0 && limit == null) return this
        return drop(offset).let { if (limit != null) it.take(limit) else it }
    }

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val app = context?.applicationContext as? NetWallApp
            ?: return Bundle().apply {
                putBoolean(FirewallIpcContract.KEY_OK, false)
                putString(FirewallIpcContract.KEY_ERROR, "Application not ready")
            }
        val c = app.container
        val repo = c.repository
        val settingsRepo = c.settingsRepository
        val resolver = context?.contentResolver
        val result = Bundle()

        try {
            runBlocking(Dispatchers.IO) {
                when (method) {
                    FirewallIpcContract.METHOD_TRIGGER_PROBE -> {
                        c.networkDetector.triggerManualProbe()
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_REFRESH_APPS -> {
                        repo.refreshInstalledApps()
                        resolver?.notifyChange(FirewallIpcContract.URI_APPS, null)
                    }
                    FirewallIpcContract.METHOD_SET_DEFAULT_NEW_APP_ACTION -> {
                        val action = enumArg<AppRuleAction>(extras, FirewallIpcContract.KEY_ACTION)
                        if (action != null) settingsRepo.setDefaultNewAppAction(action)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_DEFAULT_SYSTEM_APP_ACTION -> {
                        val action = enumArg<AppRuleAction>(extras, FirewallIpcContract.KEY_ACTION)
                        if (action != null) settingsRepo.setDefaultSystemAppAction(action)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_GLOBAL_DOMAIN_MODE -> {
                        val mode = enumArg<DomainFilterMode>(extras, FirewallIpcContract.KEY_MODE)
                        if (mode != null) settingsRepo.setGlobalDomainMode(mode)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_DOMAIN_MATCH_MODE -> {
                        val mode = enumArg<DomainMatchMode>(extras, FirewallIpcContract.KEY_MODE)
                        if (mode != null) settingsRepo.setDomainMatchMode(mode)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_LOG_GROUPING_MODE -> {
                        val mode = enumArg<LogGroupingMode>(extras, FirewallIpcContract.KEY_MODE)
                        if (mode != null) settingsRepo.setLogGroupingMode(mode)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_LOGGING_ENABLED -> {
                        settingsRepo.setLoggingEnabled(extras?.getBoolean(FirewallIpcContract.KEY_ENABLED, true) ?: true)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_SHOW_SYSTEM_APPS -> {
                        settingsRepo.setShowSystemApps(extras?.getBoolean(FirewallIpcContract.KEY_ENABLED, false) ?: false)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_AUTO_PROBE -> {
                        settingsRepo.setAutoProbeOnNetworkChange(extras?.getBoolean(FirewallIpcContract.KEY_ENABLED, true) ?: true)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_MANUAL_PROVIDER -> {
                        val provider = enumArg<FilterProvider>(extras, FirewallIpcContract.KEY_PROVIDER)
                        settingsRepo.setManualProviderOverride(provider)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_UPDATE_PROBE_CONFIG -> {
                        val nf = extras?.getString(FirewallIpcContract.KEY_NETFREE_URL).orEmpty()
                        val et = extras?.getString(FirewallIpcContract.KEY_ETROG_HOST).orEmpty()
                        val kw = extras?.getString(FirewallIpcContract.KEY_ETROG_KEYWORDS).orEmpty()
                        settingsRepo.updateProbeConfig(nf, et, kw)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_APP_DEFAULT_ACTION -> {
                        val pkg = extras?.getString(FirewallIpcContract.KEY_PACKAGE_NAME)
                        val action = enumArg<AppRuleAction>(extras, FirewallIpcContract.KEY_ACTION)
                        if (!pkg.isNullOrBlank() && action != null) {
                            repo.setAppDefaultAction(pkg, action)
                            resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_UPDATE_APP_RULE_FIELDS -> {
                        val pkg = extras?.getString(FirewallIpcContract.KEY_PACKAGE_NAME)
                        if (!pkg.isNullOrBlank()) {
                            repo.updateAppRuleFields(
                                packageName = pkg,
                                defaultAction = enumArg(extras, FirewallIpcContract.KEY_DEFAULT_ACTION),
                                wifiAction = enumArg(extras, FirewallIpcContract.KEY_WIFI_ACTION),
                                cellularAction = enumArg(extras, FirewallIpcContract.KEY_CELLULAR_ACTION),
                                netfreeAction = enumArg(extras, FirewallIpcContract.KEY_NETFREE_ACTION),
                                etrogAction = enumArg(extras, FirewallIpcContract.KEY_ETROG_ACTION),
                                domainFilterMode = enumArg(extras, FirewallIpcContract.KEY_DOMAIN_FILTER_MODE)
                            )
                            resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_APPLY_ALL_SYSTEM_APPS -> {
                        val action = enumArg<AppRuleAction>(extras, FirewallIpcContract.KEY_ACTION)
                        if (action != null) {
                            repo.applyActionToAllSystemApps(action)
                            resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                            resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                        }
                    }
                    FirewallIpcContract.METHOD_RESET_SYSTEM_APPS -> {
                        val action = enumArg<AppRuleAction>(extras, FirewallIpcContract.KEY_ACTION) ?: AppRuleAction.BLOCK
                        repo.resetSystemAppsToDefault(action)
                        resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_ADD_DOMAIN_RULE -> {
                        val pattern = extras?.getString(FirewallIpcContract.KEY_PATTERN).orEmpty()
                        val listType = enumArg<DomainListType>(extras, FirewallIpcContract.KEY_LIST_TYPE) ?: DomainListType.BLACKLIST
                        val scope = enumArg<ConditionScope>(extras, FirewallIpcContract.KEY_SCOPE) ?: ConditionScope.ALWAYS
                        val matchMode = enumArg<DomainMatchMode>(extras, FirewallIpcContract.KEY_MATCH_MODE) ?: DomainMatchMode.FLEXIBLE
                        val pkg = extras?.getString(FirewallIpcContract.KEY_PACKAGE_NAME)
                        val includeSubpaths = extras?.getBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true) ?: true
                        val added = repo.addDomainRule(pattern, listType, scope, matchMode, pkg, includeSubpaths)
                        result.putBoolean(FirewallIpcContract.KEY_OK, added)
                        resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        return@runBlocking
                    }
                    FirewallIpcContract.METHOD_ADD_DOMAIN_RULES_BULK -> {
                        val raw = extras?.getString(FirewallIpcContract.KEY_RAW_LINES).orEmpty()
                        val listType = enumArg<DomainListType>(extras, FirewallIpcContract.KEY_LIST_TYPE) ?: DomainListType.BLACKLIST
                        val scope = enumArg<ConditionScope>(extras, FirewallIpcContract.KEY_SCOPE) ?: ConditionScope.ALWAYS
                        val matchMode = enumArg<DomainMatchMode>(extras, FirewallIpcContract.KEY_MATCH_MODE) ?: DomainMatchMode.FLEXIBLE
                        val pkg = extras?.getString(FirewallIpcContract.KEY_PACKAGE_NAME)
                        val includeSubpaths = extras?.getBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true) ?: true
                        val count = repo.addDomainRulesBulk(raw, listType, scope, matchMode, pkg, includeSubpaths)
                        result.putInt(FirewallIpcContract.KEY_ADDED_COUNT, count)
                        resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                    }
                    FirewallIpcContract.METHOD_SET_DOMAIN_RULE_ENABLED -> {
                        val id = extras?.getLong(FirewallIpcContract.KEY_ID, -1L) ?: -1L
                        val enabled = extras?.getBoolean(FirewallIpcContract.KEY_ENABLED, true) ?: true
                        if (id >= 0L) {
                            repo.setDomainRuleEnabled(id, enabled)
                            resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_SET_DOMAIN_RULE_MATCH_MODE -> {
                        val id = extras?.getLong(FirewallIpcContract.KEY_ID, -1L) ?: -1L
                        val matchMode = enumArg<DomainMatchMode>(extras, FirewallIpcContract.KEY_MATCH_MODE)
                        if (id >= 0L && matchMode != null) {
                            repo.setDomainRuleMatchMode(id, matchMode)
                            resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_SET_DOMAIN_RULE_INCLUDE_SUBPATHS -> {
                        val id = extras?.getLong(FirewallIpcContract.KEY_ID, -1L) ?: -1L
                        val includeSubpaths = extras?.getBoolean(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true) ?: true
                        if (id >= 0L) {
                            repo.setDomainRuleIncludeSubpaths(id, includeSubpaths)
                            resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_DELETE_DOMAIN_RULE -> {
                        val id = extras?.getLong(FirewallIpcContract.KEY_ID, -1L) ?: -1L
                        if (id >= 0L) {
                            repo.deleteDomainRule(id)
                            resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                        }
                    }
                    FirewallIpcContract.METHOD_CLEAR_LOGS -> {
                        repo.clearLogs()
                        resolver?.notifyChange(FirewallIpcContract.URI_LOGS, null)
                    }
                    FirewallIpcContract.METHOD_EXPORT_BACKUP -> {
                        val json = repo.exportBackupJson()
                        result.putString(FirewallIpcContract.KEY_BACKUP_JSON, json)
                    }
                    FirewallIpcContract.METHOD_IMPORT_BACKUP -> {
                        val json = extras?.getString(FirewallIpcContract.KEY_BACKUP_JSON).orEmpty()
                        if (json.isBlank()) {
                            throw IllegalArgumentException("קובץ הגיבוי ריק")
                        }
                        val imported = repo.importBackupJson(json)
                        result.putInt(FirewallIpcContract.KEY_APP_RULES_COUNT, imported.appRulesCount)
                        result.putInt(FirewallIpcContract.KEY_DOMAIN_RULES_COUNT, imported.domainRulesCount)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                    }
                    FirewallIpcContract.METHOD_GET_CA_CERT -> {
                        val certDer = c.localCaManager.exportCaCertificateDer()
                        val installed = c.networkDetector.refreshCaCertStatus()
                        result.putByteArray(FirewallIpcContract.KEY_CERT_BYTES, certDer)
                        result.putBoolean(FirewallIpcContract.KEY_CA_INSTALLED, installed)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                    }
                    FirewallIpcContract.METHOD_SET_ADVANCED_SIGNATURE_PROTECTION -> {
                        val enabled = extras?.getBoolean(FirewallIpcContract.KEY_ENABLED, false) ?: false
                        repo.setAdvancedSignatureProtection(enabled)
                        resolver?.notifyChange(FirewallIpcContract.URI_STATUS, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_SIGNATURES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                        resolver?.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                    }
                }
            }
            if (!result.containsKey(FirewallIpcContract.KEY_OK)) {
                result.putBoolean(FirewallIpcContract.KEY_OK, true)
            }
        } catch (e: Exception) {
            result.putBoolean(FirewallIpcContract.KEY_OK, false)
            result.putString(FirewallIpcContract.KEY_ERROR, e.message)
        }
        return result
    }

    private inline fun <reified T : Enum<T>> enumArg(extras: Bundle?, key: String): T? {
        val raw = extras?.getString(key)?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { enumValueOf<T>(raw) }.getOrNull()
    }

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0

    companion object {
        private const val CODE_STATUS = 1
        private const val CODE_APPS = 2
        private const val CODE_APP_RULES = 3
        private const val CODE_DOMAIN_RULES = 4
        private const val CODE_LOGS = 5
        private const val CODE_SIGNATURES = 6

        val STATUS_COLUMNS = arrayOf(
            "vpn_running", "vpn_always_on", "active_tcp", "active_udp",
            "allowed_packets", "blocked_packets", "bytes_forwarded", "last_error",
            "net_transport", "net_provider", "net_connected", "net_carrier", "net_iface",
            "net_dns", "net_probe_summary", "net_probe_ts", "net_manual_override",
            "net_nf_cert", "net_etrog_cert", "net_local_ca_installed",
            "set_vpn_desired", "set_default_new_app", "set_default_system_app",
            "set_global_domain_mode", "set_logging_enabled", "set_show_system_apps",
            "set_auto_probe", "set_nf_url", "set_etrog_host", "set_etrog_keywords",
            "set_manual_provider", "set_domain_match_mode", "set_log_grouping_mode",
            "set_advanced_sig_protection", "protected_sig_count"
        )

        val APPS_COLUMNS = arrayOf("package_name", "uid", "label", "is_system")

        val APP_RULES_COLUMNS = arrayOf(
            "package_name", "default_action", "wifi_action", "cellular_action",
            "netfree_action", "etrog_action", "domain_filter_mode", "updated_at"
        )

        val DOMAIN_RULES_COLUMNS = arrayOf(
            "id", "pattern", "path_pattern", "include_subpaths", "list_type", "scope",
            "match_mode", "package_name", "enabled", "created_at"
        )

        val LOGS_COLUMNS = arrayOf(
            "id", "timestamp", "uid", "package_name", "app_label", "dst_ip", "dst_port",
            "protocol", "domain", "allowed", "reason", "transport", "provider"
        )

        val SIGNATURES_COLUMNS = arrayOf("package_name", "signature_sha256", "recorded_at")
    }
}
