package com.example.data.repository

import android.content.Context
import android.content.pm.PackageManager
import com.example.data.db.AppRuleEntity
import com.example.data.db.AppSignatureEntity
import com.example.data.db.ConnectionLogEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import com.example.data.preferences.SettingsRepository
import com.example.domain.AppSignatureVerifier
import com.example.domain.RuleEvaluator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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

/**
 * Advanced signature protection: remembers the signing certificate of every app that has rules.
 * Same signature keeps its rules; a different signature resets the app to BLOCK and logs a security event.
 */
class SignatureGuard(
    private val context: Context,
    private val dao: FirewallDao,
    private val settingsRepository: SettingsRepository,
    private val ruleEvaluator: RuleEvaluator,
    private val inventory: AppInventory,
    private val scope: CoroutineScope,
    private val onRulesReset: (String) -> Unit
) {
    private val packageManager: PackageManager = context.packageManager
    private val stamps = VerifiedStamps(context)
    private val signatureMutex = Mutex()
    private val recordedSignaturesMap = ConcurrentHashMap<String, AppSignatureEntity>()

    private fun lastUpdateOf(packageName: String): Long? =
        runCatching { packageManager.getPackageInfo(packageName, 0).lastUpdateTime }.getOrNull()

    /** Keeps the in-memory copy in sync with the table (updates in place, never empty mid-refresh). */
    fun replaceRecorded(list: List<AppSignatureEntity>) {
        val fresh = list.associateBy { it.packageName }
        recordedSignaturesMap.keys.retainAll(fresh.keys)
        recordedSignaturesMap.putAll(fresh)
    }

    /**
     * Zero-race guard: a reinstalled app may send packets before the package broadcast is handled.
     * Runs on the packet thread, so it never blocks on the DB: quarantine in memory, reconcile in background.
     */
    fun guardNewUidPackages(pkgs: List<String>) {
        if (!ruleEvaluator.getCurrentSettings().advancedSignatureProtection) return
        for (candidate in pkgs) {
            val recorded = recordedSignaturesMap[candidate] ?: continue
            // Not updated since it was last verified: its signature cannot have changed.
            if (!SignatureCheckGate.needsCheck(stamps.get(candidate), lastUpdateOf(candidate))) continue
            val current = AppSignatureVerifier.readPackageSignatureInfo(packageManager, candidate) ?: continue
            if (AppSignatureVerifier.matchesRecordedSignature(recorded.signatureSha256, current)) continue
            ruleEvaluator.quarantinePackage(candidate)
            scope.launch {
                try {
                    reconcilePackage(candidate, recordMissing = false)
                } finally {
                    ruleEvaluator.releaseQuarantine(candidate)
                }
            }
        }
    }

    /** [force] re-reads every signature, ignoring the "not updated since last check" shortcut (manual refresh). */
    suspend fun reconcileAll(recordMissing: Boolean = true, force: Boolean = false) = withContext(Dispatchers.IO) {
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
                    stamps.remove(sig.packageName)
                }
            }

            // A reinstall can happen while this process is not running (install event missed). Every rule owner whose
            // package changed since its last verification is blocked until the check below has judged it, so old rules
            // can never apply to a replaced app, not even for the seconds this sweep takes.
            val suspects = configuredPackages.filter { pkg ->
                pkg != context.packageName && !pkg.startsWith("uid:") &&
                    recordedSignaturesMap.containsKey(pkg) &&
                    SignatureCheckGate.needsCheck(stamps.get(pkg), lastUpdateOf(pkg))
            }
            suspects.forEach(ruleEvaluator::quarantinePackage)
            try {
                for (pkg in configuredPackages) {
                    // Unchanged packages are skipped by their update-time stamp; changed ones are fully verified.
                    reconcilePackageSignatureLocked(pkg, recordMissing, appRules, domainRules, settings, useStamp = !force)
                }
            } finally {
                suspects.forEach(ruleEvaluator::releaseQuarantine)
            }
        }
    }

    suspend fun reconcilePackage(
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
        settings: FirewallSettings,
        useStamp: Boolean = false
    ): SignatureCheckOutcome {
        if (packageName == context.packageName || packageName.startsWith("uid:")) {
            return SignatureCheckOutcome.SKIPPED
        }
        val hasRules = allAppRules.any { it.packageName == packageName } ||
            allDomainRules.any { it.packageName == packageName }
        if (!hasRules) {
            dao.deleteAppSignature(packageName)
            recordedSignaturesMap.remove(packageName)
            stamps.remove(packageName)
            return SignatureCheckOutcome.SKIPPED
        }

        val lastUpdate = lastUpdateOf(packageName)
        if (useStamp && recordedSignaturesMap.containsKey(packageName) &&
            !SignatureCheckGate.needsCheck(stamps.get(packageName), lastUpdate)
        ) {
            return SignatureCheckOutcome.MATCHED
        }

        val currentSig = AppSignatureVerifier.readPackageSignatureInfo(packageManager, packageName)
            ?: return SignatureCheckOutcome.SKIPPED // Not installed right now -> preserve stored rules + signature!

        val recorded = dao.getAppSignatureSync(packageName)
        if (recorded == null) {
            if (recordMissing) {
                val entity = AppSignatureEntity(packageName, currentSig.primarySha256)
                dao.upsertAppSignature(entity)
                recordedSignaturesMap[packageName] = entity
                lastUpdate?.let { stamps.put(packageName, it) }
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
            lastUpdate?.let { stamps.put(packageName, it) }
            return SignatureCheckOutcome.MATCHED
        }

        // Signature mismatch detected! Reset all rules for this app back to default (blocked).
        dao.resetPackageRulesToDefault(packageName)
        onRulesReset(packageName)
        recordedSignaturesMap.remove(packageName)
        stamps.remove(packageName)
        inventory.forget(packageName)

        // Immediately update RuleEvaluator snapshot without waiting for Flow debounce
        val freshAppRules = dao.getAllAppRulesSync()
        val freshDomainRules = dao.getAllDomainRulesSync()
        val systemPkgs = inventory.systemPackages()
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

    suspend fun recordIfEnabled(packageName: String) {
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
            lastUpdateOf(packageName)?.let { stamps.put(packageName, it) }
        }
    }

    suspend fun cleanupIfNoRulesLeft(packageName: String) {
        if (packageName.startsWith("uid:")) return
        val hasAppRule = dao.getAllAppRulesSync().any { it.packageName == packageName }
        val hasDomainRule = dao.getAllDomainRulesSync().any { it.packageName == packageName }
        if (!hasAppRule && !hasDomainRule) {
            dao.deleteAppSignature(packageName)
            recordedSignaturesMap.remove(packageName)
            stamps.remove(packageName)
        }
    }

    /** Package removed from the device: its stamp is meaningless; rules and recorded signature are kept on purpose. */
    fun forgetStamp(packageName: String) = stamps.remove(packageName)
}
