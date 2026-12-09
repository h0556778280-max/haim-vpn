package com.example.data.repository

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import com.example.data.backup.FirewallBackupCodec
import com.example.data.db.AppRuleEntity
import com.example.data.db.AppSignatureEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.InstalledAppInfo
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import com.example.data.preferences.SettingsRepository
import com.example.domain.AppSignatureVerifier
import com.example.domain.RuleEvaluator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

enum class SignatureCheckOutcome {
    SKIPPED,
    RECORDED,
    MATCHED,
    MISMATCH_RESET
}

class FirewallRepository(
    private val context: Context,
    private val dao: FirewallDao,
    val settingsRepository: SettingsRepository,
    val ruleEvaluator: RuleEvaluator
) {
    private val repoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val packageManager: PackageManager = context.packageManager
    private val signatureMutex = Mutex()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val uidLabelCache = ConcurrentHashMap<Int, String>()
    private val uidPackagesCache = ConcurrentHashMap<Int, List<String>>()
    private val iconCache = ConcurrentHashMap<String, Drawable>()
    private val latestAppRulesMap = ConcurrentHashMap<String, AppRuleEntity>()
    private val recordedSignaturesMap = ConcurrentHashMap<String, AppSignatureEntity>()

    val appRulesFlow: Flow<List<AppRuleEntity>> = dao.observeAllAppRules()
    val domainRulesFlow: Flow<List<DomainRuleEntity>> = dao.observeAllDomainRules()
    val appSignaturesFlow: Flow<List<AppSignatureEntity>> = dao.observeAllAppSignatures()
    val recentLogsFlow: Flow<List<ConnectionLogEntity>> = dao.observeRecentLogs(250)
    val settingsFlow: Flow<FirewallSettings> = settingsRepository.settingsFlow

    init {
        repoScope.launch {
            dao.observeAllAppRules().collect { list ->
                // Update in place (no clear()) so readers never observe an empty map mid-refresh.
                val fresh = list.associateBy { it.packageName }
                latestAppRulesMap.keys.retainAll(fresh.keys)
                latestAppRulesMap.putAll(fresh)
            }
        }
        repoScope.launch {
            dao.observeAllAppSignatures().collect { list ->
                val fresh = list.associateBy { it.packageName }
                recordedSignaturesMap.keys.retainAll(fresh.keys)
                recordedSignaturesMap.putAll(fresh)
            }
        }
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

    /**
     * @param reconcileSignatures set to false for package-event driven refreshes: the affected
     * package was already reconciled individually, so a full signature sweep is wasted work.
     */
    suspend fun refreshInstalledApps(reconcileSignatures: Boolean = true): Unit = withContext(Dispatchers.IO) {
        val flags = PackageManager.GET_META_DATA
        val packages = packageManager.getInstalledPackages(flags)
        val ownPkg = context.packageName
        val result = ArrayList<InstalledAppInfo>(packages.size + 4)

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

        // Verify or record configured app signatures whenever app inventory refreshes
        if (reconcileSignatures) {
            reconcileAllConfiguredAppSignatures(recordMissing = true)
        }
    }

    private var scheduledRefreshJob: Job? = null
    private val scheduledRefreshLock = Any()

    /** Coalesces bursts of package events (e.g. Play auto-updates) into a single inventory refresh. */
    private fun scheduleInstalledAppsRefresh() {
        synchronized(scheduledRefreshLock) {
            scheduledRefreshJob?.cancel()
            scheduledRefreshJob = repoScope.launch {
                delay(1_500L)
                runCatching { refreshInstalledApps(reconcileSignatures = false) }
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

    fun resolvePackageForUid(uid: Int): String? {
        if (uid < 0) return null
        if (uid == 0) return "uid:0"
        if (uid == 1000) return "uid:1000"
        if (uid == 1051) return "uid:1051"
        if (uid == android.os.Process.myUid()) return context.packageName
        uidPackagesCache[uid]?.firstOrNull()?.let { return it }
        val pkgs = runCatching { packageManager.getPackagesForUid(uid)?.toList() }.getOrNull().orEmpty()
        if (pkgs.isNotEmpty()) {
            // Fast synchronous zero-race guard if a reinstalled app sends a packet before broadcast finishes
            if (ruleEvaluator.getCurrentSettings().advancedSignatureProtection) {
                for (candidate in pkgs) {
                    val recorded = recordedSignaturesMap[candidate] ?: continue
                    val current = AppSignatureVerifier.readPackageSignatureInfo(packageManager, candidate)
                    if (current != null && !AppSignatureVerifier.matchesRecordedSignature(recorded.signatureSha256, current)) {
                        // This runs on the packet-processing thread: never block it on the DB.
                        // Block the package instantly (in memory) and reconcile in the background.
                        ruleEvaluator.quarantinePackage(candidate)
                        repoScope.launch {
                            try {
                                reconcilePackageSignature(candidate, recordMissing = false)
                            } finally {
                                ruleEvaluator.releaseQuarantine(candidate)
                            }
                        }
                    }
                }
            }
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

    suspend fun setAdvancedSignatureProtection(enabled: Boolean) = withContext(Dispatchers.IO) {
        settingsRepository.setAdvancedSignatureProtection(enabled)
        if (enabled) {
            reconcileAllConfiguredAppSignatures(recordMissing = true)
        }
    }

    suspend fun onPackageUninstalled(packageName: String) = withContext(Dispatchers.IO) {
        // Keep AppRuleEntity, per-app DomainRuleEntity, and AppSignatureEntity untouched!
        // When reinstalled later, same signature keeps rules and different signature resets them.
        clearRuntimeCachesForPackage(packageName)
        scheduleInstalledAppsRefresh()
    }

    suspend fun onPackageInstalledOrReplaced(packageName: String) = withContext(Dispatchers.IO) {
        clearRuntimeCachesForPackage(packageName)
        reconcilePackageSignature(packageName, recordMissing = true)
        scheduleInstalledAppsRefresh()
    }

    suspend fun reconcileAllConfiguredAppSignatures(recordMissing: Boolean = true) = withContext(Dispatchers.IO) {
        signatureMutex.withLock {
            val settings = settingsRepository.settingsFlow.first()
            if (!settings.advancedSignatureProtection) return@withLock

            val appRules = dao.getAllAppRulesSync()
            val domainRules = dao.getAllDomainRulesSync()
            val configuredPackages = HashSet<String>()
            for (r in appRules) configuredPackages.add(r.packageName)
            for (d in domainRules) {
                val p = d.packageName
                if (!p.isNullOrBlank()) configuredPackages.add(p)
            }

            // Clean up orphan signatures for packages that no longer have any rules
            val allSigs = dao.getAllAppSignaturesSync()
            for (sig in allSigs) {
                if (sig.packageName !in configuredPackages) {
                    dao.deleteAppSignature(sig.packageName)
                    recordedSignaturesMap.remove(sig.packageName)
                }
            }

            for (pkg in configuredPackages) {
                reconcilePackageSignatureLocked(pkg, recordMissing, appRules, domainRules, settings)
            }
        }
    }

    suspend fun reconcilePackageSignature(
        packageName: String,
        recordMissing: Boolean = true
    ): SignatureCheckOutcome = withContext(Dispatchers.IO) {
        signatureMutex.withLock {
            val settings = settingsRepository.settingsFlow.first()
            if (!settings.advancedSignatureProtection) return@withLock SignatureCheckOutcome.SKIPPED
            val appRules = dao.getAllAppRulesSync()
            val domainRules = dao.getAllDomainRulesSync()
            reconcilePackageSignatureLocked(packageName, recordMissing, appRules, domainRules, settings)
        }
    }

    private suspend fun reconcilePackageSignatureLocked(
        packageName: String,
        recordMissing: Boolean,
        allAppRules: List<AppRuleEntity>,
        allDomainRules: List<DomainRuleEntity>,
        settings: FirewallSettings
    ): SignatureCheckOutcome {
        if (packageName == context.packageName || packageName.startsWith("uid:")) {
            return SignatureCheckOutcome.SKIPPED
        }
        val hasRules = allAppRules.any { it.packageName == packageName } ||
            allDomainRules.any { it.packageName == packageName }
        if (!hasRules) {
            dao.deleteAppSignature(packageName)
            recordedSignaturesMap.remove(packageName)
            return SignatureCheckOutcome.SKIPPED
        }

        val currentSig = AppSignatureVerifier.readPackageSignatureInfo(packageManager, packageName)
            ?: return SignatureCheckOutcome.SKIPPED // Not installed right now -> preserve stored rules + signature!

        val recorded = dao.getAppSignatureSync(packageName)
        if (recorded == null) {
            if (recordMissing) {
                val entity = AppSignatureEntity(packageName, currentSig.primarySha256)
                dao.upsertAppSignature(entity)
                recordedSignaturesMap[packageName] = entity
                return SignatureCheckOutcome.RECORDED
            }
            return SignatureCheckOutcome.SKIPPED
        }

        if (AppSignatureVerifier.matchesRecordedSignature(recorded.signatureSha256, currentSig)) {
            if (recorded.signatureSha256 != currentSig.primarySha256) {
                val updated = AppSignatureEntity(packageName, currentSig.primarySha256)
                dao.upsertAppSignature(updated)
                recordedSignaturesMap[packageName] = updated
            }
            return SignatureCheckOutcome.MATCHED
        }

        // Signature mismatch detected! Reset all rules for this app back to default (blocked).
        dao.resetPackageRulesToDefault(packageName)
        latestAppRulesMap.remove(packageName)
        recordedSignaturesMap.remove(packageName)
        clearRuntimeCachesForPackage(packageName)

        // Immediately update RuleEvaluator snapshot without waiting for Flow debounce
        val freshAppRules = dao.getAllAppRulesSync()
        val freshDomainRules = dao.getAllDomainRulesSync()
        val systemPkgs = _installedApps.value.asSequence()
            .filter { it.isSystemApp }
            .map { it.packageName }
            .toSet()
        ruleEvaluator.updateSnapshot(settings, freshAppRules, freshDomainRules, systemPkgs)

        // Write audit event into connection_logs so the user has clear visibility
        val uid = runCatching { packageManager.getApplicationInfo(packageName, 0).uid }.getOrDefault(-1)
        val appLabel = runCatching {
            val info = packageManager.getApplicationInfo(packageName, 0)
            info.loadLabel(packageManager).toString()
        }.getOrDefault(packageName)
        dao.insertLogs(
            listOf(
                ConnectionLogEntity(
                    uid = uid,
                    packageName = packageName,
                    appLabel = appLabel,
                    destinationIp = "אימות חתימה",
                    destinationPort = 0,
                    protocol = "SEC",
                    domain = null,
                    allowed = false,
                    reason = "חתימת האפליקציה השתנתה — ההגדרות אופסו לברירת מחדל (הכל חסום)",
                    transport = NetworkTransport.UNKNOWN,
                    provider = FilterProvider.UNKNOWN
                )
            )
        )
        return SignatureCheckOutcome.MISMATCH_RESET
    }

    private suspend fun recordSignatureForConfiguredAppIfEnabled(packageName: String) {
        if (packageName == context.packageName || packageName.startsWith("uid:")) return
        val enabled = settingsRepository.settingsFlow.first().advancedSignatureProtection
        if (!enabled) return
        // Already recorded: never overwrite here (that would "launder" a replaced app's signature
        // and let it inherit old rules), and skip the expensive PackageManager lookup entirely.
        if (recordedSignaturesMap.containsKey(packageName)) return
        val info = AppSignatureVerifier.readPackageSignatureInfo(packageManager, packageName) ?: return
        signatureMutex.withLock {
            if (dao.getAppSignatureSync(packageName) != null) return@withLock
            val entity = AppSignatureEntity(packageName, info.primarySha256)
            dao.upsertAppSignature(entity)
            recordedSignaturesMap[packageName] = entity
        }
    }

    private suspend fun cleanupSignatureIfNoRulesLeft(packageName: String) {
        if (packageName.startsWith("uid:")) return
        val hasAppRule = dao.getAllAppRulesSync().any { it.packageName == packageName }
        val hasDomainRule = dao.getAllDomainRulesSync().any { it.packageName == packageName }
        if (!hasAppRule && !hasDomainRule) {
            dao.deleteAppSignature(packageName)
            recordedSignaturesMap.remove(packageName)
        }
    }

    private fun clearRuntimeCachesForPackage(packageName: String) {
        iconCache.remove(packageName)
        val uidsToClear = ArrayList<Int>()
        for ((uid, pkgs) in uidPackagesCache) {
            if (packageName in pkgs) {
                uidsToClear.add(uid)
            }
        }
        for (uid in uidsToClear) {
            uidPackagesCache.remove(uid)
            uidLabelCache.remove(uid)
        }
    }

    suspend fun setAppDefaultAction(packageName: String, action: AppRuleAction) {
        withContext(Dispatchers.IO) {
            val currentRule = getOrCreateRule(packageName)
            dao.upsertAppRule(
                currentRule.copy(
                    defaultAction = action,
                    updatedAt = System.currentTimeMillis()
                )
            )
            recordSignatureForConfiguredAppIfEnabled(packageName)
        }
    }

    suspend fun upsertAppRule(rule: AppRuleEntity) {
        withContext(Dispatchers.IO) {
            dao.upsertAppRule(rule.copy(updatedAt = System.currentTimeMillis()))
            recordSignatureForConfiguredAppIfEnabled(rule.packageName)
        }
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
            recordSignatureForConfiguredAppIfEnabled(packageName)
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
            recordSignatureForConfiguredAppIfEnabled(app.packageName)
        }
    }

    suspend fun resetSystemAppsToDefault(defaultAction: AppRuleAction) = withContext(Dispatchers.IO) {
        val safe = if (defaultAction == AppRuleAction.INHERIT) AppRuleAction.BLOCK else defaultAction
        settingsRepository.setDefaultSystemAppAction(safe)
        val systemApps = _installedApps.value.filter { it.isSystemApp }
        for (app in systemApps) {
            dao.deleteAppRule(app.packageName)
            cleanupSignatureIfNoRulesLeft(app.packageName)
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
            recordSignatureForConfiguredAppIfEnabled(targetPkg)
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
                recordSignatureForConfiguredAppIfEnabled(targetPkg)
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
        val affectedPkg = dao.getAllDomainRulesSync().firstOrNull { it.id == id }?.packageName
        dao.deleteDomainRule(id)
        if (!affectedPkg.isNullOrBlank()) {
            cleanupSignatureIfNoRulesLeft(affectedPkg)
        }
    }

    fun getAllAppRulesSync(): List<AppRuleEntity> = dao.getAllAppRulesSync()

    fun getAllDomainRulesSync(): List<DomainRuleEntity> = dao.getAllDomainRulesSync()

    fun getAllAppSignaturesSync(): List<AppSignatureEntity> = dao.getAllAppSignaturesSync()

    fun countAppSignaturesSync(): Int = dao.countAppSignaturesSync()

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
        val signatures = dao.getAllAppSignaturesSync()
        FirewallBackupCodec.encode(currentSettings, appRules, domainRules, signatures)
    }

    suspend fun importBackupJson(jsonString: String): ImportBackupResult = withContext(Dispatchers.IO) {
        val payload = FirewallBackupCodec.decode(jsonString)
        settingsRepository.applyImportedSettings(payload.settings)
        dao.replaceAllRules(payload.appRules, payload.domainRules, payload.appSignatures)
        if (payload.settings.advancedSignatureProtection) {
            reconcileAllConfiguredAppSignatures(recordMissing = true)
        }
        ImportBackupResult(
            appRulesCount = payload.appRules.size,
            domainRulesCount = payload.domainRules.size
        )
    }
}
