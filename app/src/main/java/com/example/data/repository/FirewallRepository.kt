package com.example.data.repository

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import com.example.data.backup.FirewallBackupCodec
import com.example.data.db.AppRuleEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.InstalledAppInfo
import com.example.data.preferences.FirewallSettings
import com.example.data.preferences.SettingsRepository
import com.example.domain.RuleEvaluator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

class FirewallRepository(
    private val context: Context,
    private val dao: FirewallDao,
    val settingsRepository: SettingsRepository,
    val ruleEvaluator: RuleEvaluator
) {
    private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val packageManager: PackageManager = context.packageManager

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val uidLabelCache = ConcurrentHashMap<Int, String>()
    private val uidPackagesCache = ConcurrentHashMap<Int, List<String>>()
    private val iconCache = ConcurrentHashMap<String, Drawable>()

    val appRulesFlow: Flow<List<AppRuleEntity>> = dao.observeAllAppRules()
    val domainRulesFlow: Flow<List<DomainRuleEntity>> = dao.observeAllDomainRules()
    val recentLogsFlow: Flow<List<ConnectionLogEntity>> = dao.observeRecentLogs(250)
    val settingsFlow: Flow<FirewallSettings> = settingsRepository.settingsFlow

    init {
        repoScope.launch {
            combine(
                settingsRepository.settingsFlow,
                dao.observeAllAppRules(),
                dao.observeAllDomainRules(),
                _installedApps
            ) { settings, appRules, domainRules, apps ->
                val systemPkgs = apps.asSequence()
                    .filter { it.isSystemApp }
                    .map { it.packageName }
                    .toSet()
                Quad(settings, appRules, domainRules, systemPkgs)
            }.collect { (settings, appRules, domainRules, systemPkgs) ->
                ruleEvaluator.updateSnapshot(settings, appRules, domainRules, systemPkgs)
            }
        }
        repoScope.launch {
            refreshInstalledApps()
        }
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    suspend fun refreshInstalledApps() = withContext(Dispatchers.IO) {
        val flags = PackageManager.GET_META_DATA
        val packages = packageManager.getInstalledPackages(flags)
        val ownPkg = context.packageName
        val result = ArrayList<InstalledAppInfo>(packages.size + 4)

        // Special OS / System UIDs so system-level traffic can always be controlled individually
        val specialSystemEntries = listOf(
            InstalledAppInfo("uid:1000", 1000, "מערכת אנדרואיד (UID 1000)", isSystemApp = true),
            InstalledAppInfo("uid:0", 0, "ליבה ו-Root (UID 0)", isSystemApp = true),
            InstalledAppInfo("uid:1051", 1051, "שירות DNS מערכתי (Netd)", isSystemApp = true)
        )
        result.addAll(specialSystemEntries)
        specialSystemEntries.forEach {
            uidLabelCache[it.uid] = it.label
            uidPackagesCache[it.uid] = listOf(it.packageName)
        }

        val seenPackages = HashSet<String>(packages.size)
        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            if (pkgInfo.packageName == ownPkg) continue
            // Skip packages sharing UID 1000 since Android identifies them collectively as uid:1000 at socket level
            if (appInfo.uid == 1000) continue
            if (!seenPackages.add(pkgInfo.packageName)) continue

            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 &&
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0
            val label = runCatching { appInfo.loadLabel(packageManager).toString() }
                .getOrDefault(pkgInfo.packageName)
            result.add(
                InstalledAppInfo(
                    packageName = pkgInfo.packageName,
                    uid = appInfo.uid,
                    label = label,
                    isSystemApp = isSystem
                )
            )
            uidLabelCache[appInfo.uid] = label
            uidPackagesCache[appInfo.uid] = listOf(pkgInfo.packageName)
        }

        result.sortWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.label.lowercase() })
        _installedApps.value = result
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

    fun resolvePackageForUid(uid: Int): String? {
        if (uid < 0) return null
        if (uid == 0) return "uid:0"
        if (uid == 1000) return "uid:1000"
        if (uid == 1051) return "uid:1051"
        if (uid == android.os.Process.myUid()) return context.packageName
        uidPackagesCache[uid]?.firstOrNull()?.let { return it }
        val pkgs = runCatching { packageManager.getPackagesForUid(uid)?.toList() }.getOrNull().orEmpty()
        if (pkgs.isNotEmpty()) {
            val pkg = pkgs.first()
            uidPackagesCache[uid] = pkgs
            ensureRuntimePackageKnown(pkg, uid)
            return pkg
        }
        val fallback = "uid:$uid"
        uidPackagesCache[uid] = listOf(fallback)
        ensureRuntimePackageKnown(fallback, uid)
        return fallback
    }

    private fun ensureRuntimePackageKnown(packageName: String, uid: Int) {
        if (packageName == context.packageName) return
        val current = _installedApps.value
        if (current.any { it.packageName == packageName }) return
        val isSystem = packageName.startsWith("uid:") || uid < 10000
        val label = if (packageName.startsWith("uid:")) {
            "רכיב מערכת ($packageName)"
        } else {
            runCatching {
                packageManager.getApplicationInfo(packageName, 0).loadLabel(packageManager).toString()
            }.getOrDefault(packageName)
        }
        uidLabelCache[uid] = label
        _installedApps.value = (current + InstalledAppInfo(packageName, uid, label, isSystem))
            .sortedWith(compareBy<InstalledAppInfo> { it.isSystemApp }.thenBy { it.label.lowercase() })
    }

    fun resolveLabelForUid(uid: Int, packageName: String?): String {
        if (uid == 0) return "ליבה ו-Root (UID 0)"
        if (uid == 1000) return "מערכת אנדרואיד (UID 1000)"
        if (uid == 1051) return "שירות DNS מערכתי (Netd)"
        uidLabelCache[uid]?.let { return it }
        val pkg = packageName ?: resolvePackageForUid(uid) ?: return "UID $uid"
        if (pkg.startsWith("uid:")) return "רכיב מערכת ($pkg)"
        val label = runCatching {
            val info = packageManager.getApplicationInfo(pkg, 0)
            info.loadLabel(packageManager).toString()
        }.getOrDefault(pkg)
        uidLabelCache[uid] = label
        return label
    }

    suspend fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        val current = dao.observeAppRule(packageName)
        // Use atomic update via read-modify-write on IO
        withContext(Dispatchers.IO) {
            val existing = _installedApps.value.firstOrNull { it.packageName == packageName }
            val currentRule = getOrCreateRule(packageName)
            dao.upsertAppRule(
                currentRule.copy(
                    defaultAction = action,
                    updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun upsertAppRule(rule: AppRuleEntity) {
        dao.upsertAppRule(rule.copy(updatedAt = System.currentTimeMillis()))
    }

    suspend fun updateAppRuleFields(
        packageName: String,
        defaultAction: AppRuleAction? = null,
        wifiAction: AppRuleAction? = null,
        cellularAction: AppRuleAction? = null,
        netfreeAction: AppRuleAction? = null,
        etrogAction: AppRuleAction? = null,
        domainFilterMode: DomainFilterMode? = null
    ) {
        withContext(Dispatchers.IO) {
            val current = getOrCreateRule(packageName)
            dao.upsertAppRule(
                current.copy(
                    defaultAction = defaultAction ?: current.defaultAction,
                    wifiAction = wifiAction ?: current.wifiAction,
                    cellularAction = cellularAction ?: current.cellularAction,
                    netfreeAction = netfreeAction ?: current.netfreeAction,
                    etrogAction = etrogAction ?: current.etrogAction,
                    domainFilterMode = domainFilterMode ?: current.domainFilterMode,
                    updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    private val latestAppRulesMap = ConcurrentHashMap<String, AppRuleEntity>()

    init {
        repoScope.launch {
            dao.observeAllAppRules().collect { list ->
                latestAppRulesMap.clear()
                list.forEach { latestAppRulesMap[it.packageName] = it }
            }
        }
    }

    suspend fun applyActionToAllSystemApps(action: AppRuleAction) = withContext(Dispatchers.IO) {
        val safe = if (action == AppRuleAction.INHERIT) AppRuleAction.BLOCK else action
        settingsRepository.setDefaultSystemAppAction(safe)
        val systemApps = _installedApps.value.filter { it.isSystemApp }
        for (app in systemApps) {
            val current = getOrCreateRule(app.packageName)
            dao.upsertAppRule(
                current.copy(
                    defaultAction = safe,
                    updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun resetSystemAppsToDefault(defaultAction: AppRuleAction) = withContext(Dispatchers.IO) {
        val safe = if (defaultAction == AppRuleAction.INHERIT) AppRuleAction.BLOCK else defaultAction
        settingsRepository.setDefaultSystemAppAction(safe)
        val systemApps = _installedApps.value.filter { it.isSystemApp }
        for (app in systemApps) {
            dao.deleteAppRule(app.packageName)
        }
    }

    private fun getOrCreateRule(packageName: String): AppRuleEntity {
        val existing = latestAppRulesMap[packageName]
        if (existing != null) return existing
        val isSystem = _installedApps.value.firstOrNull { it.packageName == packageName }?.isSystemApp == true ||
            packageName.startsWith("uid:")
        val settings = ruleEvaluator.getCurrentSettings()
        return AppRuleEntity(
            packageName = packageName,
            defaultAction = if (isSystem) settings.defaultSystemAppAction else settings.defaultNewAppAction
        )
    }

    suspend fun addDomainRule(
        rawPattern: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ): Boolean {
        val (host, path) = RuleEvaluator.parseDomainAndPath(rawPattern) ?: return false
        val targetPkg = packageName?.takeIf { it.isNotBlank() }
        dao.insertDomainRule(
            DomainRuleEntity(
                pattern = host,
                pathPattern = path,
                includeSubpaths = includeSubpaths,
                listType = listType,
                scope = scope,
                matchMode = matchMode,
                packageName = targetPkg,
                enabled = true
            )
        )
        if (targetPkg != null) {
            ensureAppReadyForPersonalDomainFilter(targetPkg, listType)
        }
        return true
    }

    suspend fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
        packageName: String? = null,
        includeSubpaths: Boolean = true
    ): Int {
        val targetPkg = packageName?.takeIf { it.isNotBlank() }
        val rules = rawLines.lines()
            .mapNotNull { RuleEvaluator.parseDomainAndPath(it) }
            .distinctBy { it.first to it.second }
            .map { (host, path) ->
                DomainRuleEntity(
                    pattern = host,
                    pathPattern = path,
                    includeSubpaths = includeSubpaths,
                    listType = listType,
                    scope = scope,
                    matchMode = matchMode,
                    packageName = targetPkg,
                    enabled = true
                )
            }
        if (rules.isNotEmpty()) {
            dao.insertDomainRules(rules)
            if (targetPkg != null) {
                ensureAppReadyForPersonalDomainFilter(targetPkg, listType)
            }
        }
        return rules.size
    }

    private suspend fun ensureAppReadyForPersonalDomainFilter(
        packageName: String,
        addedListType: DomainListType
    ) = withContext(Dispatchers.IO) {
        val current = getOrCreateRule(packageName)
        val globalMode = ruleEvaluator.getCurrentSettings().globalDomainMode
        val desiredMode = when {
            current.domainFilterMode != DomainFilterMode.USE_GLOBAL -> current.domainFilterMode
            addedListType == DomainListType.BLACKLIST && globalMode == DomainFilterMode.WHITELIST_ONLY ->
                DomainFilterMode.BLACKLIST_ONLY
            addedListType == DomainListType.WHITELIST && globalMode == DomainFilterMode.BLACKLIST_ONLY ->
                DomainFilterMode.WHITELIST_ONLY
            else -> current.domainFilterMode
        }
        val desiredDefaultAction = AppRuleAction.DOMAIN_FILTER
        if (current !in latestAppRulesMap.values ||
            desiredDefaultAction != current.defaultAction ||
            desiredMode != current.domainFilterMode
        ) {
            dao.upsertAppRule(
                current.copy(
                    defaultAction = desiredDefaultAction,
                    domainFilterMode = desiredMode,
                    updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        dao.setDomainRuleEnabled(id, enabled)
    }

    suspend fun setDomainRuleMatchMode(id: Long, matchMode: DomainMatchMode) {
        dao.setDomainRuleMatchMode(id, matchMode)
    }

    suspend fun setDomainRuleIncludeSubpaths(id: Long, includeSubpaths: Boolean) {
        dao.setDomainRuleIncludeSubpaths(id, includeSubpaths)
    }

    suspend fun deleteDomainRule(id: Long) {
        dao.deleteDomainRule(id)
    }

    fun getAllAppRulesSync(): List<AppRuleEntity> = dao.getAllAppRulesSync()

    fun getAllDomainRulesSync(): List<DomainRuleEntity> = dao.getAllDomainRulesSync()

    fun getRecentLogsSync(limit: Int = 250): List<ConnectionLogEntity> = dao.getRecentLogsSync(limit)

    suspend fun insertLogs(logs: List<ConnectionLogEntity>) {
        if (logs.isEmpty()) return
        dao.insertLogs(logs)
        dao.pruneOldLogs(500)
    }

    suspend fun clearLogs() {
        dao.clearLogs()
    }

    data class ImportBackupResult(
        val appRulesCount: Int,
        val domainRulesCount: Int
    )

    suspend fun exportBackupJson(): String = withContext(Dispatchers.IO) {
        val currentSettings = settingsRepository.settingsFlow.first()
        val appRules = dao.getAllAppRulesSync()
        val domainRules = dao.getAllDomainRulesSync()
        FirewallBackupCodec.encode(currentSettings, appRules, domainRules)
    }

    suspend fun importBackupJson(jsonString: String): ImportBackupResult = withContext(Dispatchers.IO) {
        val payload = FirewallBackupCodec.decode(jsonString)
        settingsRepository.applyImportedSettings(payload.settings)
        dao.replaceAllRules(payload.appRules, payload.domainRules)
        ImportBackupResult(
            appRulesCount = payload.appRules.size,
            domainRulesCount = payload.domainRules.size
        )
    }
}
