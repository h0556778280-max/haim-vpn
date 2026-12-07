package com.example.domain

import com.example.data.db.AppRuleEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkContext
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import java.util.concurrent.atomic.AtomicReference

enum class FlowVerdict {
    ALLOW,
    BLOCK,
    DEFER_FOR_SNI
}

data class EvaluationResult(
    val verdict: FlowVerdict,
    val effectiveAppAction: AppRuleAction,
    val reason: String
)

data class RuleSnapshot(
    val ownPackageName: String,
    val settings: FirewallSettings = FirewallSettings(),
    val appRules: Map<String, AppRuleEntity> = emptyMap(),
    val systemPackages: Set<String> = emptySet(),
    val globalDomainRules: List<DomainRuleEntity> = emptyList(),
    val perAppDomainRules: Map<String, List<DomainRuleEntity>> = emptyMap()
)

class RuleEvaluator(private val ownPackageName: String) {

    private val snapshotRef = AtomicReference(RuleSnapshot(ownPackageName = ownPackageName))

    fun updateSnapshot(
        settings: FirewallSettings,
        appRules: List<AppRuleEntity>,
        domainRules: List<DomainRuleEntity>,
        systemPackages: Set<String> = emptySet()
    ) {
        val appMap = HashMap<String, AppRuleEntity>(appRules.size)
        for (rule in appRules) {
            appMap[rule.packageName] = rule
        }

        val globalDomains = ArrayList<DomainRuleEntity>()
        val perAppDomains = HashMap<String, MutableList<DomainRuleEntity>>()
        for (rule in domainRules) {
            if (!rule.enabled) continue
            val pkg = rule.packageName
            if (pkg.isNullOrBlank()) {
                globalDomains.add(rule)
            } else {
                perAppDomains.getOrPut(pkg) { ArrayList() }.add(rule)
            }
        }

        snapshotRef.set(
            RuleSnapshot(
                ownPackageName = ownPackageName,
                settings = settings,
                appRules = appMap,
                systemPackages = systemPackages,
                globalDomainRules = globalDomains,
                perAppDomainRules = perAppDomains
            )
        )
    }

    fun getCurrentSettings(): FirewallSettings = snapshotRef.get().settings

    fun resolveEffectiveAppAction(
        packageName: String?,
        networkContext: NetworkContext
    ): Pair<AppRuleAction, DomainFilterMode> {
        val snap = snapshotRef.get()
        if (packageName == snap.ownPackageName) {
            return AppRuleAction.ALLOW to DomainFilterMode.BLACKLIST_ONLY
        }

        val isSystem = packageName != null && (
            packageName in snap.systemPackages || packageName.startsWith("uid:")
        )
        val fallbackAction = if (isSystem) {
            snap.settings.defaultSystemAppAction
        } else {
            snap.settings.defaultNewAppAction
        }
        val resolvedFallback = if (fallbackAction == AppRuleAction.INHERIT) AppRuleAction.BLOCK else fallbackAction

        val rule = if (packageName != null) snap.appRules[packageName] else null
        if (rule == null) {
            return resolvedFallback to snap.settings.globalDomainMode
        }

        val effectiveMode = if (rule.domainFilterMode == DomainFilterMode.USE_GLOBAL) {
            snap.settings.globalDomainMode
        } else {
            rule.domainFilterMode
        }

        // Priority 1: Detected filter provider (NetFree / Etrog)
        val providerOverride = when (networkContext.provider) {
            FilterProvider.NETFREE -> rule.netfreeAction
            FilterProvider.ETROG -> rule.etrogAction
            else -> AppRuleAction.INHERIT
        }
        if (providerOverride != AppRuleAction.INHERIT) {
            return providerOverride to effectiveMode
        }

        // Priority 2: Network transport (Wi-Fi / Cellular)
        val transportOverride = when (networkContext.transport) {
            NetworkTransport.WIFI -> rule.wifiAction
            NetworkTransport.CELLULAR -> rule.cellularAction
            else -> AppRuleAction.INHERIT
        }
        if (transportOverride != AppRuleAction.INHERIT) {
            return transportOverride to effectiveMode
        }

        // Priority 3: App default -> Global/System fallback
        val baseAction = if (rule.defaultAction != AppRuleAction.INHERIT) {
            rule.defaultAction
        } else {
            resolvedFallback
        }
        return baseAction to effectiveMode
    }

    fun evaluate(
        packageName: String?,
        domain: String?,
        destinationPort: Int,
        isTcpSynPhase: Boolean,
        networkContext: NetworkContext
    ): EvaluationResult {
        val snap = snapshotRef.get()
        val (effectiveAction, domainMode) = resolveEffectiveAppAction(packageName, networkContext)

        when (effectiveAction) {
            AppRuleAction.ALLOW, AppRuleAction.INHERIT -> {
                return EvaluationResult(
                    verdict = FlowVerdict.ALLOW,
                    effectiveAppAction = AppRuleAction.ALLOW,
                    reason = buildContextReason("מורשה", networkContext)
                )
            }
            AppRuleAction.BLOCK -> {
                return EvaluationResult(
                    verdict = FlowVerdict.BLOCK,
                    effectiveAppAction = AppRuleAction.BLOCK,
                    reason = buildContextReason("אפליקציה חסומה", networkContext)
                )
            }
            AppRuleAction.DOMAIN_FILTER -> {
                val normalizedDomain = domain?.let { normalizeDomain(it) }?.takeIf { it.isNotEmpty() }

                if (normalizedDomain == null) {
                    if (isTcpSynPhase) {
                        return EvaluationResult(
                            verdict = FlowVerdict.DEFER_FOR_SNI,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "ממתין לזיהוי כתובת (SNI/Host)"
                        )
                    }
                    return if (domainMode == DomainFilterMode.WHITELIST_ONLY) {
                        EvaluationResult(
                            verdict = FlowVerdict.BLOCK,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "נחסם: כתובת לא מזוהה ברשימה לבנה"
                        )
                    } else {
                        EvaluationResult(
                            verdict = FlowVerdict.ALLOW,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "מותר (לא ברשימה שחורה)"
                        )
                    }
                }

                // Evaluate applicable domain rules (per-app + global) matching current network scope
                val appSpecific = if (packageName != null) snap.perAppDomainRules[packageName].orEmpty() else emptyList()
                val allApplicable = (appSpecific + snap.globalDomainRules).filter {
                    scopeMatches(it.scope, networkContext)
                }

                val matchMode = snap.settings.domainMatchMode
                val matchedBlacklist = allApplicable.firstOrNull {
                    it.listType == DomainListType.BLACKLIST && domainMatches(normalizedDomain, it.pattern, matchMode)
                }
                if (matchedBlacklist != null) {
                    return EvaluationResult(
                        verdict = FlowVerdict.BLOCK,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "רשימה שחורה (${matchedBlacklist.pattern})"
                    )
                }

                if (domainMode == DomainFilterMode.WHITELIST_ONLY) {
                    val matchedWhitelist = allApplicable.firstOrNull {
                        it.listType == DomainListType.WHITELIST && domainMatches(normalizedDomain, it.pattern, matchMode)
                    }
                    return if (matchedWhitelist != null) {
                        EvaluationResult(
                            verdict = FlowVerdict.ALLOW,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "רשימה לבנה (${matchedWhitelist.pattern})"
                        )
                    } else {
                        EvaluationResult(
                            verdict = FlowVerdict.BLOCK,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "לא ברשימה הלבנה ($normalizedDomain)"
                        )
                    }
                }

                // BLACKLIST_ONLY mode and not blacklisted
                return EvaluationResult(
                    verdict = FlowVerdict.ALLOW,
                    effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                    reason = "מותר ($normalizedDomain)"
                )
            }
        }
    }

    private fun buildContextReason(prefix: String, context: NetworkContext): String {
        val tag = when (context.provider) {
            FilterProvider.NETFREE -> "נטפרי"
            FilterProvider.ETROG -> "אתרוג"
            else -> when (context.transport) {
                NetworkTransport.WIFI -> "Wi-Fi"
                NetworkTransport.CELLULAR -> "סלולר"
                NetworkTransport.ETHERNET -> "רשת קווית"
                NetworkTransport.UNKNOWN -> "רשת"
            }
        }
        return "$prefix ($tag)"
    }

    companion object {
        fun scopeMatches(scope: ConditionScope, context: NetworkContext): Boolean = when (scope) {
            ConditionScope.ALWAYS -> true
            ConditionScope.WIFI_ONLY -> context.transport == NetworkTransport.WIFI
            ConditionScope.CELLULAR_ONLY -> context.transport == NetworkTransport.CELLULAR
            ConditionScope.NETFREE_ONLY -> context.provider == FilterProvider.NETFREE
            ConditionScope.ETROG_ONLY -> context.provider == FilterProvider.ETROG
        }

        fun normalizeDomain(raw: String): String {
            var s = raw.trim().lowercase()
            val schemeIdx = s.indexOf("://")
            if (schemeIdx >= 0) {
                s = s.substring(schemeIdx + 3)
            }
            val slashIdx = s.indexOf('/')
            if (slashIdx >= 0) {
                s = s.substring(0, slashIdx)
            }
            val colonIdx = s.indexOf(':')
            if (colonIdx >= 0) {
                s = s.substring(0, colonIdx)
            }
            return s.trimEnd('.')
        }

        fun domainMatches(
            host: String,
            rawPattern: String,
            matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE
        ): Boolean {
            val pattern = normalizeDomain(rawPattern)
            if (pattern.isEmpty() || host.isEmpty()) return false
            return if (pattern.startsWith("*.")) {
                val base = pattern.removePrefix("*.")
                host == base || host.endsWith(".$base")
            } else {
                when (matchMode) {
                    DomainMatchMode.FLEXIBLE -> host == pattern || host.endsWith(".$pattern")
                    DomainMatchMode.EXACT -> host == pattern
                }
            }
        }
    }
}
