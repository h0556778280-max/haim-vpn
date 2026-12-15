package com.example.domain

import com.example.data.db.DomainRuleEntity
import com.example.data.model.ConditionScope
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkContext
import com.example.data.model.NetworkTransport

/** Pure text matching for domains and URL paths. No state, safe from any thread. */
object DomainMatching {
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
