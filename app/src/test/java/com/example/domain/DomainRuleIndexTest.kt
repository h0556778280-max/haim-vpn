package com.example.domain

import com.example.data.db.DomainRuleEntity
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import kotlin.random.Random

class DomainRuleIndexTest {

    private fun rule(pattern: String, mode: DomainMatchMode = DomainMatchMode.FLEXIBLE) = DomainRuleEntity(
        pattern = pattern, listType = DomainListType.BLACKLIST, matchMode = mode
    )

    /** The reference behaviour: scan in order with the plain matcher. */
    private fun scan(rules: List<DomainRuleEntity>, host: String) =
        rules.firstOrNull { DomainMatching.domainMatches(host, it.pattern, it.matchMode) }

    @Test
    fun flexibleMatchesHostAndSubdomainsButNotLookalikes() {
        val index = DomainRuleIndex(listOf(rule("example.com")))
        assertEquals("example.com", index.firstMatch("example.com") { true }?.pattern)
        assertEquals("example.com", index.firstMatch("a.b.example.com") { true }?.pattern)
        assertNull(index.firstMatch("badexample.com") { true })
        assertNull(index.firstMatch("example.com.evil.org") { true })
    }

    @Test
    fun exactMatchesOnlyTheHost() {
        val index = DomainRuleIndex(listOf(rule("example.com", DomainMatchMode.EXACT)))
        assertEquals("example.com", index.firstMatch("example.com") { true }?.pattern)
        assertNull(index.firstMatch("www.example.com") { true })
    }

    @Test
    fun wildcardIgnoresMatchModeAndMatchesApexToo() {
        val index = DomainRuleIndex(listOf(rule("*.example.com", DomainMatchMode.EXACT)))
        assertEquals("*.example.com", index.firstMatch("example.com") { true }?.pattern)
        assertEquals("*.example.com", index.firstMatch("x.example.com") { true }?.pattern)
    }

    @Test
    fun earliestRuleWinsAndRejectedRulesAreSkipped() {
        val rules = listOf(rule("example.com", DomainMatchMode.EXACT), rule("com"), rule("www.example.com"))
        val index = DomainRuleIndex(rules)
        assertEquals("example.com", index.firstMatch("example.com") { true }?.pattern)
        assertEquals("com", index.firstMatch("example.com") { it.pattern != "example.com" }?.pattern)
        assertEquals("com", index.firstMatch("www.example.com") { true }?.pattern)
        assertEquals("www.example.com", index.firstMatch("www.example.com") { it.pattern != "com" }?.pattern)
    }

    @Test
    fun blankPatternsAndHostsNeverMatch() {
        val index = DomainRuleIndex(listOf(rule(""), rule("  "), rule("*.")))
        assertNull(index.firstMatch("example.com") { true })
        assertNull(DomainRuleIndex(listOf(rule("a.com"))).firstMatch("") { true })
    }

    @Test
    fun agreesWithLinearScanOnRandomInput() {
        val random = Random(42)
        val labels = listOf("a", "b", "cc", "example", "com", "org", "x1")
        fun randomName(max: Int) = (1..random.nextInt(1, max)).joinToString(".") { labels.random(random) }
        repeat(300) {
            val rules = (1..random.nextInt(1, 12)).map {
                val base = randomName(4)
                val pattern = if (random.nextInt(4) == 0) "*.$base" else base
                rule(pattern, if (random.nextBoolean()) DomainMatchMode.FLEXIBLE else DomainMatchMode.EXACT)
            }
            val index = DomainRuleIndex(rules)
            repeat(40) {
                val host = randomName(6)
                assertEquals("host=$host rules=${rules.map { it.pattern }}", scan(rules, host), index.firstMatch(host) { true })
            }
        }
    }
}
