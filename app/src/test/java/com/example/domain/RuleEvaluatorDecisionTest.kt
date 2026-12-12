package com.example.domain

import com.example.data.db.AppRuleEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.NetworkContext
import com.example.data.preferences.FirewallSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleEvaluatorDecisionTest {

    private val own = "com.aistudio.netwall.jstarx"
    private val net = NetworkContext()

    private fun evaluator(
        rules: List<DomainRuleEntity>,
        global: DomainFilterMode = DomainFilterMode.WHITELIST_ONLY
    ) = RuleEvaluator(own).also {
        it.updateSnapshot(
            settings = FirewallSettings(globalDomainMode = global),
            appRules = listOf(AppRuleEntity(packageName = "app.x", defaultAction = AppRuleAction.DOMAIN_FILTER)),
            domainRules = rules
        )
    }

    private fun rule(
        host: String,
        path: String? = null,
        type: DomainListType = DomainListType.WHITELIST,
        pkg: String? = null,
        enabled: Boolean = true
    ) = DomainRuleEntity(
        pattern = host,
        pathPattern = path,
        listType = type,
        packageName = pkg,
        enabled = enabled
    )

    @Test
    fun unknownAndOwnPackages() {
        val e = evaluator(emptyList())
        assertEquals(FlowVerdict.ALLOW, e.evaluate(own, "anything.com", 443, false, net).verdict)
        assertEquals(FlowVerdict.BLOCK, e.evaluate("never.seen", "a.com", 443, false, net).verdict)
        assertEquals(FlowVerdict.BLOCK, e.evaluate("uid:1234", "a.com", 443, false, net).verdict)
    }

    @Test
    fun quarantineBlocksUntilReleased() {
        val e = evaluator(listOf(rule("a.com")))
        assertEquals(FlowVerdict.ALLOW, e.evaluate("app.x", "a.com", 443, false, net).verdict)
        e.quarantinePackage("app.x")
        assertEquals(FlowVerdict.BLOCK, e.evaluate("app.x", "a.com", 443, false, net).verdict)
        e.releaseQuarantine("app.x")
        assertEquals(FlowVerdict.ALLOW, e.evaluate("app.x", "a.com", 443, false, net).verdict)
    }

    @Test
    fun disabledRulesAreIgnored() {
        val e = evaluator(listOf(rule("a.com", enabled = false)))
        assertEquals(FlowVerdict.BLOCK, e.evaluate("app.x", "a.com", 443, false, net).verdict)
    }

    @Test
    fun hostBlacklistBeatsHostWhitelist() {
        val e = evaluator(listOf(rule("a.com"), rule("a.com", type = DomainListType.BLACKLIST)))
        assertEquals(FlowVerdict.BLOCK, e.evaluate("app.x", "a.com", 443, false, net).verdict)
    }

    @Test
    fun undecryptablePathHostIsBlockedNotFailedOpen() {
        val e = evaluator(listOf(rule("a.com", "/ok")))
        val r = e.evaluate("app.x", "a.com", 8443, false, net, isTlsTraffic = false)
        assertEquals(FlowVerdict.BLOCK, r.verdict)
        // The same flow before content is seen is let through so DNS/SYN can proceed.
        assertEquals(FlowVerdict.ALLOW, e.evaluate("app.x", "a.com", 8443, true, net).verdict)
        // TLS payload on any port gets inspected.
        assertEquals(
            FlowVerdict.INSPECT_HTTPS_PATH,
            e.evaluate("app.x", "a.com", 8443, false, net, isTlsTraffic = true).verdict
        )
    }

    @Test
    fun pathWhitelistHonoursSegmentBoundary() {
        val e = evaluator(listOf(rule("a.com", "/news")))
        assertEquals(FlowVerdict.ALLOW, e.evaluate("app.x", "a.com", 443, false, net, path = "/news/today").verdict)
        assertEquals(FlowVerdict.BLOCK, e.evaluate("app.x", "a.com", 443, false, net, path = "/newsletter").verdict)
    }

    @Test
    fun hostHasPathRuleOnlyForMatchingHosts() {
        val e = evaluator(listOf(rule("a.com", "/p"), rule("b.com")))
        assertTrue(e.hostHasPathRule("app.x", "www.a.com", net))
        assertFalse(e.hostHasPathRule("app.x", "b.com", net))
        assertFalse(e.hostHasPathRule("app.x", null, net))
    }

    @Test
    fun perAppRulesDoNotLeakToOtherApps() {
        val e = RuleEvaluator(own).also {
            it.updateSnapshot(
                FirewallSettings(),
                listOf(
                    AppRuleEntity(packageName = "app.x", defaultAction = AppRuleAction.DOMAIN_FILTER),
                    AppRuleEntity(packageName = "app.y", defaultAction = AppRuleAction.DOMAIN_FILTER)
                ),
                listOf(rule("a.com", pkg = "app.x"))
            )
        }
        assertEquals(FlowVerdict.ALLOW, e.evaluate("app.x", "a.com", 443, false, net).verdict)
        assertEquals(FlowVerdict.BLOCK, e.evaluate("app.y", "a.com", 443, false, net).verdict)
    }

    @Test fun trafficWithoutAppUsesItsOwnPseudoAppRule() {
        val pseudo = "uid:-1"
        val ev = RuleEvaluator(own).also {
            it.updateSnapshot(
                settings = FirewallSettings(),
                appRules = listOf(AppRuleEntity(packageName = pseudo, defaultAction = AppRuleAction.ALLOW)),
                domainRules = emptyList()
            )
        }
        assertEquals(AppRuleAction.ALLOW, ev.resolveEffectiveAppAction(pseudo, net).first)
        // Without a rule it stays default-deny like any system component.
        val none = RuleEvaluator(own).also {
            it.updateSnapshot(FirewallSettings(), emptyList(), emptyList())
        }
        assertEquals(AppRuleAction.BLOCK, none.resolveEffectiveAppAction(pseudo, net).first)
    }
}
