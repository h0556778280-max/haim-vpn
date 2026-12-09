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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicReference

enum class FlowVerdict {
    ALLOW,
    BLOCK,
    DEFER_FOR_SNI,
    INSPECT_HTTPS_PATH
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

    // Packages whose signature check is still in flight: blocked immediately (lock-free) so the
    // packet-processing thread never has to wait on the database.
    private val quarantinedPackages: MutableSet<String> = ConcurrentHashMap.newKeySet()

    fun quarantinePackage(packageName: String) {
        quarantinedPackages.add(packageName)
    }

    fun releaseQuarantine(packageName: String) {
        quarantinedPackages.remove(packageName)
    }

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
        if (packageName != null && quarantinedPackages.contains(packageName)) {
            return AppRuleAction.BLOCK to DomainFilterMode.WHITELIST_ONLY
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

    /**
     * True when the host has at least one enabled path rule for this app (so its traffic may need content inspection).
     * Hosts with only host-level rules, or no rules, never need decryption.
     */
    fun hostHasPathRule(packageName: String?, domain: String?, networkContext: NetworkContext): Boolean {
        val normalized = domain?.let { normalizeDomain(it) }?.takeIf { it.isNotEmpty() } ?: return false
        val snap = snapshotRef.get()
        val appSpecific = if (packageName != null) snap.perAppDomainRules[packageName].orEmpty() else emptyList()
        return (appSpecific + snap.globalDomainRules).any {
            !it.pathPattern.isNullOrBlank() &&
                scopeMatches(it.scope, networkContext) &&
                domainMatches(normalized, it.pattern, it.matchMode)
        }
    }

    fun evaluate(
        packageName: String?,
        domain: String?,
        destinationPort: Int,
        isTcpSynPhase: Boolean,
        networkContext: NetworkContext,
        path: String? = null,
        /**
         * Payload kind seen on a TCP flow at the content-inspection stage:
         * true = TLS ClientHello, false = neither TLS nor an HTTP request with a path, null = not a content stage
         * (DNS / SYN / re-evaluation) where only port 443 is assumed to be TLS.
         */
        isTlsTraffic: Boolean? = null
    ): EvaluationResult {
        val snap = snapshotRef.get()
        val tlsInspectable = isTlsTraffic ?: (destinationPort == 443)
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

                val hostBlacklist = allApplicable.filter {
                    it.listType == DomainListType.BLACKLIST && it.pathPattern.isNullOrBlank()
                }
                val matchedHostBlacklist = hostBlacklist.firstOrNull {
                    domainMatches(normalizedDomain, it.pattern, it.matchMode)
                }
                if (matchedHostBlacklist != null) {
                    return EvaluationResult(
                        verdict = FlowVerdict.BLOCK,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "רשימה שחורה (${matchedHostBlacklist.pattern})"
                    )
                }

                val pathBlacklist = allApplicable.filter {
                    it.listType == DomainListType.BLACKLIST && !it.pathPattern.isNullOrBlank()
                }
                val hostWhitelist = allApplicable.filter {
                    it.listType == DomainListType.WHITELIST && it.pathPattern.isNullOrBlank()
                }
                val pathWhitelist = allApplicable.filter {
                    it.listType == DomainListType.WHITELIST && !it.pathPattern.isNullOrBlank()
                }

                // When the exact HTTP request path is already known (decrypted HTTPS or plaintext HTTP):
                if (path != null) {
                    val matchedPathBlacklist = pathBlacklist.firstOrNull {
                        domainMatches(normalizedDomain, it.pattern, it.matchMode) &&
                            pathMatches(path, it.pathPattern!!, it.includeSubpaths)
                    }
                    if (matchedPathBlacklist != null) {
                        return EvaluationResult(
                            verdict = FlowVerdict.BLOCK,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "רשימה שחורה (${formatRulePattern(matchedPathBlacklist)})"
                        )
                    }

                    if (domainMode == DomainFilterMode.WHITELIST_ONLY) {
                        val matchedPathWhitelist = pathWhitelist.firstOrNull {
                            domainMatches(normalizedDomain, it.pattern, it.matchMode) &&
                                pathMatches(path, it.pathPattern!!, it.includeSubpaths)
                        }
                        val matchedHostWhitelist = if (matchedPathWhitelist == null) {
                            hostWhitelist.firstOrNull { domainMatches(normalizedDomain, it.pattern, it.matchMode) }
                        } else null

                        val allowedRule = matchedPathWhitelist ?: matchedHostWhitelist
                        return if (allowedRule != null) {
                            EvaluationResult(
                                verdict = FlowVerdict.ALLOW,
                                effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                                reason = "רשימה לבנה (${formatRulePattern(allowedRule)})"
                            )
                        } else {
                            EvaluationResult(
                                verdict = FlowVerdict.BLOCK,
                                effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                                reason = "לא ברשימה הלבנה ($normalizedDomain${normalizeRequestPath(path)})"
                            )
                        }
                    }

                    return EvaluationResult(
                        verdict = FlowVerdict.ALLOW,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "מותר ($normalizedDomain${normalizeRequestPath(path)})"
                    )
                }

                // Path is NOT yet known (DNS or TLS SNI stage).
                // Trigger selective HTTPS decryption ONLY when a path rule makes this host ambiguous!
                val anyMatchingPathBlacklist = pathBlacklist.any {
                    domainMatches(normalizedDomain, it.pattern, it.matchMode)
                }

                if (domainMode == DomainFilterMode.WHITELIST_ONLY) {
                    val matchedHostWhitelist = hostWhitelist.firstOrNull {
                        domainMatches(normalizedDomain, it.pattern, it.matchMode)
                    }
                    val anyMatchingPathWhitelist = pathWhitelist.any {
                        domainMatches(normalizedDomain, it.pattern, it.matchMode)
                    }

                    if (matchedHostWhitelist == null && !anyMatchingPathWhitelist) {
                        return EvaluationResult(
                            verdict = FlowVerdict.BLOCK,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "לא ברשימה הלבנה ($normalizedDomain)"
                        )
                    }

                    val needsPathCheck = anyMatchingPathBlacklist ||
                        (matchedHostWhitelist == null && anyMatchingPathWhitelist)

                    // Path rule applies but the payload is neither decryptable TLS nor a parsed HTTP request:
                    // the path can never be verified, so the whole host is blocked (never fail-open).
                    if (needsPathCheck && !isTcpSynPhase && isTlsTraffic == false) {
                        return EvaluationResult(
                            verdict = FlowVerdict.BLOCK,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "נחסם: לא ניתן לפענח לבדיקת נתיב ($normalizedDomain)"
                        )
                    }

                    val needsTlsPathInspection = !isTcpSynPhase && tlsInspectable && needsPathCheck

                    if (needsTlsPathInspection) {
                        return EvaluationResult(
                            verdict = FlowVerdict.INSPECT_HTTPS_PATH,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "פענוח ממוקד לבדיקת נתיב ($normalizedDomain)"
                        )
                    }

                    if (matchedHostWhitelist != null && !anyMatchingPathBlacklist) {
                        return EvaluationResult(
                            verdict = FlowVerdict.ALLOW,
                            effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                            reason = "רשימה לבנה (${matchedHostWhitelist.pattern})"
                        )
                    }

                    // Allow DNS/HTTP resolution for a host with path whitelist so TLS/HTTP path stage can decide
                    return EvaluationResult(
                        verdict = FlowVerdict.ALLOW,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "רשימה לבנה לפי נתיב ($normalizedDomain)"
                    )
                }

                // BLACKLIST_ONLY mode: only decrypt TLS on 443 if this specific host has a path blacklist rule
                if (anyMatchingPathBlacklist && !isTcpSynPhase && isTlsTraffic == false) {
                    return EvaluationResult(
                        verdict = FlowVerdict.BLOCK,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "נחסם: לא ניתן לפענח לבדיקת נתיב ($normalizedDomain)"
                    )
                }
                if (!isTcpSynPhase && tlsInspectable && anyMatchingPathBlacklist) {
                    return EvaluationResult(
                        verdict = FlowVerdict.INSPECT_HTTPS_PATH,
                        effectiveAppAction = AppRuleAction.DOMAIN_FILTER,
                        reason = "פענוח ממוקד לבדיקת נתיב ($normalizedDomain)"
                    )
                }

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
            val queryIdx = s.indexOf('?')
            if (queryIdx >= 0) {
                s = s.substring(0, queryIdx)
            }
            val colonIdx = s.indexOf(':')
            if (colonIdx >= 0) {
                s = s.substring(0, colonIdx)
            }
            return s.trimEnd('.')
        }

        fun normalizePathPattern(rawPath: String?): String? {
            if (rawPath.isNullOrBlank()) return null
            var p = rawPath.trim()
            val hashIdx = p.indexOf('#')
            if (hashIdx >= 0) p = p.substring(0, hashIdx)
            val queryIdx = p.indexOf('?')
            if (queryIdx >= 0) p = p.substring(0, queryIdx)
            p = p.trim()
            if (p.isEmpty() || p == "/") return null
            if (!p.startsWith('/')) p = "/$p"
            while (p.length > 1 && p.endsWith('/')) {
                p = p.dropLast(1)
            }
            return p
        }

        fun parseDomainAndPath(rawInput: String): Pair<String, String?>? {
            var trimmed = rawInput.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) return null
            val schemeIdx = trimmed.indexOf("://")
            if (schemeIdx >= 0) {
                trimmed = trimmed.substring(schemeIdx + 3)
            }
            val slashIdx = trimmed.indexOf('/')
            val hostPart = if (slashIdx >= 0) trimmed.substring(0, slashIdx) else trimmed
            val rawPathPart = if (slashIdx >= 0) trimmed.substring(slashIdx) else null
            val host = normalizeDomain(hostPart)
            if (host.isEmpty()) return null
            val path = normalizePathPattern(rawPathPart)
            return host to path
        }

        fun normalizeRequestPath(rawRequestPath: String): String {
            var p = rawRequestPath.trim()
            val hashIdx = p.indexOf('#')
            if (hashIdx >= 0) p = p.substring(0, hashIdx)
            val queryIdx = p.indexOf('?')
            if (queryIdx >= 0) p = p.substring(0, queryIdx)
            if (p.isEmpty()) return "/"
            if (!p.startsWith('/')) p = "/$p"
            while (p.length > 1 && p.endsWith('/')) {
                p = p.dropLast(1)
            }
            return p
        }

        fun pathMatches(
            rawRequestPath: String,
            rawRulePath: String,
            includeSubpaths: Boolean
        ): Boolean {
            val cleanRule = normalizePathPattern(rawRulePath) ?: return true
            val cleanReq = normalizeRequestPath(rawRequestPath)
            if (cleanReq.equals(cleanRule, ignoreCase = true)) return true
            if (includeSubpaths) {
                return cleanReq.startsWith("$cleanRule/", ignoreCase = true)
            }
            return false
        }

        fun formatRulePattern(rule: DomainRuleEntity): String {
            return if (!rule.pathPattern.isNullOrBlank()) {
                "${rule.pattern}${rule.pathPattern}"
            } else {
                rule.pattern
            }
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
