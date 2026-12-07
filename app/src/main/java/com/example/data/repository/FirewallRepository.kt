package com.example.data.repository

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import com.example.data.db.AppRuleEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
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
                dao.observeAllDomainRules()
            ) { settings, appRules, domainRules ->
                Triple(settings, appRules, domainRules)
            }.collect { (settings, appRules, domainRules) ->
                ruleEvaluator.updateSnapshot(settings, appRules, domainRules)
            }
        }
        repoScope.launch {
            refreshInstalledApps()
        }
    }

    suspend fun refreshInstalledApps() = withContext(Dispatchers.IO) {
        val flags = PackageManager.GET_META_DATA
        val packages = packageManager.getInstalledPackages(flags)
        val ownPkg = context.packageName
        val result = ArrayList<InstalledAppInfo>(packages.size)

        for (pkgInfo in packages) {
            val appInfo = pkgInfo.applicationInfo ?: continue
            if (pkgInfo.packageName == ownPkg) continue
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
        iconCache[packageName]?.let { return it }
        return runCatching {
            packageManager.getApplicationIcon(packageName).also {
                iconCache[packageName] = it
            }
        }.getOrNull()
    }

    fun resolvePackageForUid(uid: Int): String? {
        if (uid <= 0) return null
        if (uid == android.os.Process.myUid()) return context.packageName
        uidPackagesCache[uid]?.firstOrNull()?.let { return it }
        val pkgs = runCatching { packageManager.getPackagesForUid(uid)?.toList() }.getOrNull().orEmpty()
        if (pkgs.isNotEmpty()) {
            uidPackagesCache[uid] = pkgs
            return pkgs.first()
        }
        return null
    }

    fun resolveLabelForUid(uid: Int, packageName: String?): String {
        if (uid == 0) return "מערכת (Root)"
        if (uid == 1000) return "מערכת אנדרואיד"
        uidLabelCache[uid]?.let { return it }
        val pkg = packageName ?: resolvePackageForUid(uid) ?: return "UID $uid"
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

    private fun getOrCreateRule(packageName: String): AppRuleEntity {
        return latestAppRulesMap[packageName] ?: AppRuleEntity(
            packageName = packageName,
            defaultAction = ruleEvaluator.getCurrentSettings().defaultNewAppAction
        )
    }

    suspend fun addDomainRule(
        rawPattern: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        packageName: String? = null
    ): Boolean {
        val normalized = RuleEvaluator.normalizeDomain(rawPattern)
        if (normalized.isEmpty()) return false
        dao.insertDomainRule(
            DomainRuleEntity(
                pattern = normalized,
                listType = listType,
                scope = scope,
                packageName = packageName?.takeIf { it.isNotBlank() },
                enabled = true
            )
        )
        return true
    }

    suspend fun addDomainRulesBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope = ConditionScope.ALWAYS,
        packageName: String? = null
    ): Int {
        val rules = rawLines.lines()
            .map { RuleEvaluator.normalizeDomain(it) }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .distinct()
            .map { pattern ->
                DomainRuleEntity(
                    pattern = pattern,
                    listType = listType,
                    scope = scope,
                    packageName = packageName?.takeIf { it.isNotBlank() },
                    enabled = true
                )
            }
        if (rules.isNotEmpty()) {
            dao.insertDomainRules(rules)
        }
        return rules.size
    }

    suspend fun setDomainRuleEnabled(id: Long, enabled: Boolean) {
        dao.setDomainRuleEnabled(id, enabled)
    }

    suspend fun deleteDomainRule(id: Long) {
        dao.deleteDomainRule(id)
    }

    suspend fun insertLogs(logs: List<ConnectionLogEntity>) {
        if (logs.isEmpty()) return
        dao.insertLogs(logs)
        dao.pruneOldLogs(500)
    }

    suspend fun clearLogs() {
        dao.clearLogs()
    }
}
