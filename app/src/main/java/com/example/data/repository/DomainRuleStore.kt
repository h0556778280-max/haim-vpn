package com.example.data.repository

import com.example.data.db.DomainRuleEntity
import com.example.data.db.FirewallDao
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.domain.RuleEvaluator

/** Domain rule writes (global or per-app). A per-app rule also prepares that app to actually use domain filtering. */
internal class DomainRuleStore(
    private val dao: FirewallDao,
    private val evaluator: RuleEvaluator,
    private val apps: AppRuleStore,
    private val signatures: SignatureGuard
) {
    private fun build(
        rawPattern: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean
    ): DomainRuleEntity? {
        val (host, path) = RuleEvaluator.parseDomainAndPath(rawPattern) ?: return null
        return DomainRuleEntity(
            pattern = host,
            pathPattern = path,
            includeSubpaths = includeSubpaths,
            listType = listType,
            scope = scope,
            matchMode = matchMode,
            packageName = packageName,
            enabled = true
        )
    }

    suspend fun add(
        rawPattern: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean
    ): Boolean {
        val target = packageName?.takeIf { it.isNotBlank() }
        val rule = build(rawPattern, listType, scope, matchMode, target, includeSubpaths) ?: return false
        dao.insertDomainRule(rule)
        afterAdd(target, listType)
        return true
    }

    /** Adds one rule per distinct (host, path) line; returns how many were added. */
    suspend fun addBulk(
        rawLines: String,
        listType: DomainListType,
        scope: ConditionScope,
        matchMode: DomainMatchMode,
        packageName: String?,
        includeSubpaths: Boolean
    ): Int {
        val target = packageName?.takeIf { it.isNotBlank() }
        val rules = rawLines.lines()
            .mapNotNull { build(it, listType, scope, matchMode, target, includeSubpaths) }
            .distinctBy { it.pattern to it.pathPattern }
        if (rules.isNotEmpty()) {
            dao.insertDomainRules(rules)
            afterAdd(target, listType)
        }
        return rules.size
    }

    private suspend fun afterAdd(packageName: String?, listType: DomainListType) {
        if (packageName == null) return
        prepareAppForPersonalFilter(packageName, listType)
        signatures.recordIfEnabled(packageName)
    }

    /**
     * An app with its own domain rule must run in DOMAIN_FILTER; and a blacklist rule under a global
     * whitelist-only mode (or the reverse) needs the app's own matching mode to have any effect.
     */
    private suspend fun prepareAppForPersonalFilter(packageName: String, added: DomainListType) {
        val current = apps.getOrCreate(packageName)
        val global = evaluator.getCurrentSettings().globalDomainMode
        val mode = when {
            current.domainFilterMode != DomainFilterMode.USE_GLOBAL -> current.domainFilterMode
            added == DomainListType.BLACKLIST && global == DomainFilterMode.WHITELIST_ONLY ->
                DomainFilterMode.BLACKLIST_ONLY
            added == DomainListType.WHITELIST && global == DomainFilterMode.BLACKLIST_ONLY ->
                DomainFilterMode.WHITELIST_ONLY
            else -> current.domainFilterMode
        }
        if (!apps.isStored(current) || current.defaultAction != AppRuleAction.DOMAIN_FILTER ||
            current.domainFilterMode != mode
        ) {
            dao.upsertAppRule(
                current.copy(
                    defaultAction = AppRuleAction.DOMAIN_FILTER,
                    domainFilterMode = mode,
                    updatedAt = System.currentTimeMillis()
                )
            )
        }
    }

    suspend fun delete(id: Long) {
        val owner = dao.getAllDomainRulesSync().firstOrNull { it.id == id }?.packageName
        dao.deleteDomainRule(id)
        if (!owner.isNullOrBlank()) signatures.cleanupIfNoRulesLeft(owner)
    }
}
