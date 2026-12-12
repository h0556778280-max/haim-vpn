package com.example.data.repository

import com.example.data.db.FirewallDao
import com.example.data.preferences.SettingsRepository
import com.example.domain.RuleEvaluator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

/** Keeps the in-memory copies (rule cache, recorded signatures, evaluator snapshot) in step with the database. */
internal class RuleSync(
    private val dao: FirewallDao,
    private val settings: SettingsRepository,
    private val evaluator: RuleEvaluator,
    private val inventory: AppInventory,
    private val apps: AppRuleStore,
    private val signatures: SignatureGuard
) {
    private class Inputs(
        val settings: com.example.data.preferences.FirewallSettings,
        val appRules: List<com.example.data.db.AppRuleEntity>,
        val domainRules: List<com.example.data.db.DomainRuleEntity>,
        val systemPackages: Set<String>
    )

    fun start(scope: CoroutineScope) {
        scope.launch {
            dao.observeAllAppRules().collect { list ->
                // Updated in place (never cleared) so readers never observe an empty map mid-refresh.
                val fresh = list.associateBy { it.packageName }
                apps.latest.keys.retainAll(fresh.keys)
                apps.latest.putAll(fresh)
            }
        }
        scope.launch {
            dao.observeAllAppSignatures().collect { signatures.replaceRecorded(it) }
        }
        scope.launch {
            combine(
                settings.settingsFlow,
                dao.observeAllAppRules(),
                dao.observeAllDomainRules(),
                inventory.apps
            ) { s, appRules, domainRules, installed ->
                Inputs(s, appRules, domainRules, installed.filter { it.isSystemApp }.map { it.packageName }.toSet())
            }.collect { evaluator.updateSnapshot(it.settings, it.appRules, it.domainRules, it.systemPackages) }
        }
    }
}
