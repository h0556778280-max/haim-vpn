package com.example.domain

import com.example.data.db.DomainRuleEntity
import com.example.data.model.DomainMatchMode

/**
 * Hash index over a list of domain rules, so a lookup costs a few hash probes (one per label of the host)
 * instead of a scan of every rule. This is how DNS-level blockers handle lists of thousands of entries.
 *
 * Semantics are identical to scanning the list in order with [DomainMatching.domainMatches]:
 * `*.base` and FLEXIBLE patterns match the host itself and any subdomain, EXACT patterns match only the
 * host itself, and among several matching rules the one that came first in the input list wins.
 */
class DomainRuleIndex(rules: List<DomainRuleEntity>) {

    private class Entry(val order: Int, val rule: DomainRuleEntity)

    private val exact = HashMap<String, MutableList<Entry>>()
    private val withSubdomains = HashMap<String, MutableList<Entry>>()

    val size: Int = rules.size

    init {
        rules.forEachIndexed { order, rule ->
            val pattern = DomainMatching.normalizeDomain(rule.pattern)
            if (pattern.isEmpty()) return@forEachIndexed
            val entry = Entry(order, rule)
            when {
                pattern.startsWith("*.") -> add(withSubdomains, pattern.removePrefix("*."), entry)
                rule.matchMode == DomainMatchMode.EXACT -> add(exact, pattern, entry)
                else -> add(withSubdomains, pattern, entry)
            }
        }
    }

    /**
     * The first rule (in original order) that matches [host] (already normalized) and is accepted by [accept]
     * (network scope, path check). Null when none does.
     */
    fun firstMatch(host: String, accept: (DomainRuleEntity) -> Boolean): DomainRuleEntity? {
        if (host.isEmpty() || (exact.isEmpty() && withSubdomains.isEmpty())) return null
        var best: Entry? = null

        fun consider(candidates: List<Entry>?) {
            if (candidates == null) return
            for (entry in candidates) {
                val current = best
                if (current != null && entry.order > current.order) return
                if (accept(entry.rule)) {
                    best = entry
                    return
                }
            }
        }

        consider(exact[host])
        // The host itself, then every parent domain: a.b.com -> a.b.com, b.com, com.
        var start = 0
        while (true) {
            consider(withSubdomains[if (start == 0) host else host.substring(start)])
            val dot = host.indexOf('.', start)
            if (dot < 0 || dot + 1 >= host.length) break
            start = dot + 1
        }
        return best?.rule
    }

    companion object {
        val EMPTY = DomainRuleIndex(emptyList())

        private fun add(map: HashMap<String, MutableList<Entry>>, key: String, entry: Entry) {
            map.getOrPut(key) { ArrayList(1) }.add(entry)
        }
    }
}
