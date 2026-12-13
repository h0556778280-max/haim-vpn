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

/**
 * Enabled domain rules of one owner (one app, or the global list), pre-sorted by kind once per snapshot so
 * the per-flow decision does no filtering.
 */
class DomainRuleBuckets(rules: List<DomainRuleEntity>) {
    val hostBlacklist = ArrayList<DomainRuleEntity>()
    val pathBlacklist = ArrayList<DomainRuleEntity>()
    val hostWhitelist = ArrayList<DomainRuleEntity>()
    val pathWhitelist = ArrayList<DomainRuleEntity>()

    init {
        for (r in rules) {
            val isPath = !r.pathPattern.isNullOrBlank()
            when {
                r.listType == DomainListType.BLACKLIST && !isPath -> hostBlacklist.add(r)
                r.listType == DomainListType.BLACKLIST -> pathBlacklist.add(r)
                !isPath -> hostWhitelist.add(r)
                else -> pathWhitelist.add(r)
            }
        }
    }

    companion object {
        val EMPTY = DomainRuleBuckets(emptyList())
    }
}

data class RuleSnapshot(
    val ownPackageName: String,
    val settings: FirewallSettings = FirewallSettings(),
    val appRules: Map<String, AppRuleEntity> = emptyMap(),
    val systemPackages: Set<String> = emptySet(),
    val globalDomainRules: DomainRuleBuckets = DomainRuleBuckets.EMPTY,
    val perAppDomainRules: Map<String, DomainRuleBuckets> = emptyMap()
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
        for (rule in appRules) appMap[rule.packageName] = rule

        val (perApp, global) = domainRules.filter { it.enabled }.partition { !it.packageName.isNullOrBlank() }

        snapshotRef.set(
            RuleSnapshot(
                ownPackageName = ownPackageName,
                settings = settings,
                appRules = appMap,
                systemPackages = systemPackages,
                globalDomainRules = DomainRuleBuckets(global),
                perAppDomainRules = perApp.groupBy { it.packageName!! }.mapValues { DomainRuleBuckets(it.value) }
            )
        )
    }

    fun getCurrentSettings(): FirewallSettings = snapshotRef.get().settings

    /**
     * "Browse only through these connections": the app's own list when it has one, otherwise the global list.
     * Returns the reason to block when a list applies and the current connection is not in it (an unidentifiable
     * connection never matches, so a restricted app fails closed), or null when traffic may proceed.
     */
    fun connectionRestriction(packageName: String?, net: NetworkContext): String? {
        val snap = snapshotRef.get()
        if (packageName == snap.ownPackageName) return null
        val allowed = packageName?.let { snap.settings.appAllowedConnections[it] }?.takeIf { it.isNotEmpty() }
            ?: snap.settings.allowedConnections
        return connectionBlockReason(allowed, net)
    }

    // ------------------------------------------------------------------------------------------
    // App-level decision
    // ------------------------------------------------------------------------------------------

    /** Priority: provider (NetFree/Etrog) > transport (Wi-Fi/Cellular) > app default > global fallback. */
    fun resolveEffectiveAppAction(
        packageName: String?,
        networkContext: NetworkContext
    ): Pair<AppRuleAction, DomainFilterMode> {
        val snap = snapshotRef.get()
        if (packageName == snap.ownPackageName) {
            return AppRuleAction.ALLOW to DomainFilterMode.BLACKLIST_ONLY
        }
        if (packageName != null && packageName in quarantinedPackages) {
            return AppRuleAction.BLOCK to DomainFilterMode.WHITELIST_ONLY
        }

        val isSystem = packageName != null && (packageName in snap.systemPackages || packageName.startsWith("uid:"))
        val fallback = (if (isSystem) snap.settings.defaultSystemAppAction else snap.settings.defaultNewAppAction)
            .concrete()

        val rule = packageName?.let { snap.appRules[it] }
            ?: return fallback to snap.settings.globalDomainMode

        val mode = if (rule.domainFilterMode == DomainFilterMode.USE_GLOBAL) {
            snap.settings.globalDomainMode
        } else {
            rule.domainFilterMode
        }

        val providerAction = when (networkContext.provider) {
            FilterProvider.NETFREE -> rule.netfreeAction
            FilterProvider.ETROG -> rule.etrogAction
            else -> AppRuleAction.INHERIT
        }
        if (providerAction != AppRuleAction.INHERIT) return providerAction to mode

        val transportAction = when (networkContext.transport) {
            NetworkTransport.WIFI -> rule.wifiAction
            NetworkTransport.CELLULAR -> rule.cellularAction
            else -> AppRuleAction.INHERIT
        }
        if (transportAction != AppRuleAction.INHERIT) return transportAction to mode

        val base = if (rule.defaultAction != AppRuleAction.INHERIT) rule.defaultAction else fallback
        return base to mode
    }

    private fun AppRuleAction.concrete() = if (this == AppRuleAction.INHERIT) AppRuleAction.BLOCK else this

    // ------------------------------------------------------------------------------------------
    // Domain-level decision
    // ------------------------------------------------------------------------------------------

    /**
     * True when the host has at least one enabled path rule for this app (so its traffic may need content inspection).
     * Hosts with only host-level rules, or no rules, never need decryption.
     */
    fun hostHasPathRule(packageName: String?, domain: String?, networkContext: NetworkContext): Boolean {
        val host = domain?.let { normalizeDomain(it) }?.takeIf { it.isNotEmpty() } ?: return false
        val view = RuleView(snapshotRef.get(), packageName, networkContext)
        return view.anyHostMatch(host) { it.pathBlacklist } || view.anyHostMatch(host) { it.pathWhitelist }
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
        connectionRestriction(packageName, networkContext)?.let {
            return EvaluationResult(FlowVerdict.BLOCK, AppRuleAction.BLOCK, it)
        }
        val (action, mode) = resolveEffectiveAppAction(packageName, networkContext)
        return when (action) {
            AppRuleAction.ALLOW, AppRuleAction.INHERIT -> EvaluationResult(
                FlowVerdict.ALLOW, AppRuleAction.ALLOW, contextReason("מורשה", networkContext)
            )
            AppRuleAction.BLOCK -> EvaluationResult(
                FlowVerdict.BLOCK, AppRuleAction.BLOCK, contextReason("אפליקציה חסומה", networkContext)
            )
            AppRuleAction.DOMAIN_FILTER -> evaluateDomainFilter(
                view = RuleView(snapshotRef.get(), packageName, networkContext),
                whitelistOnly = mode == DomainFilterMode.WHITELIST_ONLY,
                domain = domain?.let { normalizeDomain(it) }?.takeIf { it.isNotEmpty() },
                isTcpSynPhase = isTcpSynPhase,
                path = path,
                isTlsTraffic = isTlsTraffic,
                tlsInspectable = isTlsTraffic ?: (destinationPort == 443)
            )
        }
    }

    /** The app's own rules followed by the global ones, restricted to the current network scope. */
    private class RuleView(snap: RuleSnapshot, packageName: String?, private val net: NetworkContext) {
        private val own: DomainRuleBuckets =
            packageName?.let { snap.perAppDomainRules[it] } ?: DomainRuleBuckets.EMPTY
        private val global: DomainRuleBuckets = snap.globalDomainRules

        private fun first(
            pick: (DomainRuleBuckets) -> List<DomainRuleEntity>,
            test: (DomainRuleEntity) -> Boolean
        ): DomainRuleEntity? {
            for (r in pick(own)) if (scopeMatches(r.scope, net) && test(r)) return r
            for (r in pick(global)) if (scopeMatches(r.scope, net) && test(r)) return r
            return null
        }

        fun firstHostMatch(host: String, pick: (DomainRuleBuckets) -> List<DomainRuleEntity>) =
            first(pick) { domainMatches(host, it.pattern, it.matchMode) }

        fun anyHostMatch(host: String, pick: (DomainRuleBuckets) -> List<DomainRuleEntity>) =
            firstHostMatch(host, pick) != null

        fun firstPathMatch(host: String, path: String, pick: (DomainRuleBuckets) -> List<DomainRuleEntity>) =
            first(pick) {
                domainMatches(host, it.pattern, it.matchMode) &&
                    pathMatches(path, it.pathPattern!!, it.includeSubpaths)
            }
    }

    private fun filterResult(verdict: FlowVerdict, reason: String) =
        EvaluationResult(verdict, AppRuleAction.DOMAIN_FILTER, reason)

    private fun evaluateDomainFilter(
        view: RuleView,
        whitelistOnly: Boolean,
        domain: String?,
        isTcpSynPhase: Boolean,
        path: String?,
        isTlsTraffic: Boolean?,
        tlsInspectable: Boolean
    ): EvaluationResult {
        // No host known yet.
        if (domain == null) {
            if (isTcpSynPhase) return filterResult(FlowVerdict.DEFER_FOR_SNI, "ממתין לזיהוי כתובת (SNI/Host)")
            return if (whitelistOnly) {
                filterResult(FlowVerdict.BLOCK, "נחסם: כתובת לא מזוהה ברשימה לבנה")
            } else {
                filterResult(FlowVerdict.ALLOW, "מותר (לא ברשימה שחורה)")
            }
        }

        // A host-level blacklist entry always wins.
        view.firstHostMatch(domain) { it.hostBlacklist }?.let {
            return filterResult(FlowVerdict.BLOCK, "רשימה שחורה (${it.pattern})")
        }

        // The exact request path is known (decrypted HTTPS or plaintext HTTP).
        if (path != null) {
            view.firstPathMatch(domain, path) { it.pathBlacklist }?.let {
                return filterResult(FlowVerdict.BLOCK, "רשימה שחורה (${formatRulePattern(it)})")
            }
            val shownPath = normalizeRequestPath(path)
            if (!whitelistOnly) return filterResult(FlowVerdict.ALLOW, "מותר ($domain$shownPath)")

            val allowed = view.firstPathMatch(domain, path) { it.pathWhitelist }
                ?: view.firstHostMatch(domain) { it.hostWhitelist }
            return if (allowed != null) {
                filterResult(FlowVerdict.ALLOW, "רשימה לבנה (${formatRulePattern(allowed)})")
            } else {
                filterResult(FlowVerdict.BLOCK, "לא ברשימה הלבנה ($domain$shownPath)")
            }
        }

        // Path unknown (DNS or TLS SNI stage). Decrypt only when a path rule makes this host ambiguous.
        val pathBlacklisted = view.anyHostMatch(domain) { it.pathBlacklist }
        val cannotVerifyPath = !isTcpSynPhase && isTlsTraffic == false
        val unverifiable = "נחסם: לא ניתן לפענח לבדיקת נתיב ($domain)"
        val inspect = "פענוח ממוקד לבדיקת נתיב ($domain)"

        if (!whitelistOnly) {
            if (pathBlacklisted && cannotVerifyPath) return filterResult(FlowVerdict.BLOCK, unverifiable)
            if (pathBlacklisted && !isTcpSynPhase && tlsInspectable) {
                return filterResult(FlowVerdict.INSPECT_HTTPS_PATH, inspect)
            }
            return filterResult(FlowVerdict.ALLOW, "מותר ($domain)")
        }

        val hostWhitelisted = view.firstHostMatch(domain) { it.hostWhitelist }
        val pathWhitelisted = view.anyHostMatch(domain) { it.pathWhitelist }
        if (hostWhitelisted == null && !pathWhitelisted) {
            return filterResult(FlowVerdict.BLOCK, "לא ברשימה הלבנה ($domain)")
        }

        // A path rule applies but the payload can never be verified: block the whole host (never fail-open).
        val needsPathCheck = pathBlacklisted || (hostWhitelisted == null && pathWhitelisted)
        if (needsPathCheck && cannotVerifyPath) return filterResult(FlowVerdict.BLOCK, unverifiable)
        if (needsPathCheck && !isTcpSynPhase && tlsInspectable) {
            return filterResult(FlowVerdict.INSPECT_HTTPS_PATH, inspect)
        }

        if (hostWhitelisted != null && !pathBlacklisted) {
            return filterResult(FlowVerdict.ALLOW, "רשימה לבנה (${hostWhitelisted.pattern})")
        }
        // Let DNS/HTTP resolution through for a path-whitelisted host so the path stage can decide.
        return filterResult(FlowVerdict.ALLOW, "רשימה לבנה לפי נתיב ($domain)")
    }

    private fun contextReason(prefix: String, context: NetworkContext): String {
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
        /** Pure core of [connectionRestriction]: null when [allowed] is empty or contains the current connection. */
        fun connectionBlockReason(allowed: Set<String>, net: NetworkContext): String? {
            if (allowed.isEmpty()) return null
            if (net.connectionKey.isNotEmpty() && net.connectionKey in allowed) return null
            val where = net.connectionLabel.ifBlank { if (net.connectionKey.isEmpty()) "חיבור לא מזוהה" else net.connectionKey }
            return "נחסם: גלישה מותרת רק דרך חיבורים מסוימים ($where)"
        }

        fun scopeMatches(scope: ConditionScope, context: NetworkContext) =
            DomainMatching.scopeMatches(scope, context)

        fun normalizeDomain(raw: String) = DomainMatching.normalizeDomain(raw)

        fun normalizePathPattern(rawPath: String?) = DomainMatching.normalizePathPattern(rawPath)

        fun parseDomainAndPath(rawInput: String) = DomainMatching.parseDomainAndPath(rawInput)

        fun normalizeRequestPath(rawRequestPath: String) = DomainMatching.normalizeRequestPath(rawRequestPath)

        fun pathMatches(rawRequestPath: String, rawRulePath: String, includeSubpaths: Boolean) =
            DomainMatching.pathMatches(rawRequestPath, rawRulePath, includeSubpaths)

        fun formatRulePattern(rule: DomainRuleEntity) = DomainMatching.formatRulePattern(rule)

        fun domainMatches(
            host: String,
            rawPattern: String,
            matchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE
        ) = DomainMatching.domainMatches(host, rawPattern, matchMode)
    }
}
