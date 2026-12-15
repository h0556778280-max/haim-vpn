package com.example.data.repository

import com.example.data.db.AppRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.preferences.SettingsRepository
import com.example.domain.RuleEvaluator
import java.util.concurrent.ConcurrentHashMap

/** Per-app rule writes. Every change to an app's rules is recorded for signature protection afterwards. */
internal class AppRuleStore(
    private val dao: FirewallDao,
    private val settings: SettingsRepository,
    private val evaluator: RuleEvaluator,
    private val inventory: AppInventory,
    private val signatures: SignatureGuard
) {
    /** Latest known rule per package, kept in sync by the repository (updated in place, never cleared). */
    val latest = ConcurrentHashMap<String, AppRuleEntity>()

    /** Normalizes a bulk/default action: INHERIT is meaningless for an app's own default, so it blocks. */
    private fun concrete(action: AppRuleAction) =
        if (action == AppRuleAction.INHERIT) AppRuleAction.BLOCK else action

    /** The stored rule, or a fresh one carrying the default for new user / system apps. */
    fun getOrCreate(packageName: String): AppRuleEntity {
        latest[packageName]?.let { return it }
        val s = evaluator.getCurrentSettings()
        val default = if (inventory.isSystem(packageName)) s.defaultSystemAppAction else s.defaultNewAppAction
        return AppRuleEntity(packageName = packageName, defaultAction = default)
    }

    fun isStored(rule: AppRuleEntity) = rule in latest.values

    private suspend fun save(rule: AppRuleEntity) {
        dao.upsertAppRule(rule.copy(updatedAt = System.currentTimeMillis()))
        signatures.recordIfEnabled(rule.packageName)
    }

    suspend fun setDefaultAction(packageName: String, action: AppRuleAction) =
        save(getOrCreate(packageName).copy(defaultAction = action))

    suspend fun upsert(rule: AppRuleEntity) = save(rule)

    suspend fun updateFields(
        packageName: String,
        defaultAction: AppRuleAction?,
        wifiAction: AppRuleAction?,
        cellularAction: AppRuleAction?,
        netfreeAction: AppRuleAction?,
        etrogAction: AppRuleAction?,
        domainFilterMode: DomainFilterMode?
    ) {
        val c = getOrCreate(packageName)
        save(
            c.copy(
                defaultAction = defaultAction ?: c.defaultAction,
                wifiAction = wifiAction ?: c.wifiAction,
                cellularAction = cellularAction ?: c.cellularAction,
                netfreeAction = netfreeAction ?: c.netfreeAction,
                etrogAction = etrogAction ?: c.etrogAction,
                domainFilterMode = domainFilterMode ?: c.domainFilterMode
            )
        )
    }

    suspend fun applyToAllSystemApps(action: AppRuleAction) {
        val safe = concrete(action)
        settings.setDefaultSystemAppAction(safe)
        for (app in inventory.apps.value.filter { it.isSystemApp }) {
            save(getOrCreate(app.packageName).copy(defaultAction = safe))
        }
    }

    suspend fun resetSystemApps(defaultAction: AppRuleAction) {
        settings.setDefaultSystemAppAction(concrete(defaultAction))
        for (app in inventory.apps.value.filter { it.isSystemApp }) {
            dao.deleteAppRule(app.packageName)
            signatures.cleanupIfNoRulesLeft(app.packageName)
        }
    }
}
