package com.example

import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport
import org.junit.Assert.assertEquals
import org.junit.Test

class ReadOnlyLabelsTest {
    private val settings = UiSettings(defaultNewApp = AppRuleAction.BLOCK, defaultSystemApp = AppRuleAction.ALLOW)

    private fun rule(
        default: AppRuleAction = AppRuleAction.ALLOW,
        wifi: AppRuleAction = AppRuleAction.INHERIT,
        cell: AppRuleAction = AppRuleAction.INHERIT,
        nf: AppRuleAction = AppRuleAction.INHERIT,
        et: AppRuleAction = AppRuleAction.INHERIT
    ) = UiAppRule(default, wifi, cell, nf, et, DomainFilterMode.USE_GLOBAL)

    private fun app(pkg: String = "a", system: Boolean = false, rule: UiAppRule? = null) =
        UiApp(pkg, pkg, system, rule, 0, false)

    private fun eff(a: UiApp, p: FilterProvider = FilterProvider.STANDARD, t: NetworkTransport = NetworkTransport.WIFI) =
        ReadOnlyLabels.effectiveAction(a, p, t, settings)

    @Test fun unconfiguredAppsFollowTheGlobalDefaults() {
        assertEquals(AppRuleAction.BLOCK, eff(app()))
        assertEquals(AppRuleAction.ALLOW, eff(app(system = true)))
    }

    @Test fun providerBeatsTransportBeatsDefault() {
        val r = rule(default = AppRuleAction.ALLOW, wifi = AppRuleAction.BLOCK, nf = AppRuleAction.DOMAIN_FILTER)
        assertEquals(AppRuleAction.DOMAIN_FILTER, eff(app(rule = r), FilterProvider.NETFREE, NetworkTransport.WIFI))
        assertEquals(AppRuleAction.BLOCK, eff(app(rule = r), FilterProvider.STANDARD, NetworkTransport.WIFI))
        assertEquals(AppRuleAction.ALLOW, eff(app(rule = r), FilterProvider.STANDARD, NetworkTransport.CELLULAR))
    }

    @Test fun inheritedDefaultBlocks() =
        assertEquals(AppRuleAction.BLOCK, eff(app(rule = rule(default = AppRuleAction.INHERIT))))

    @Test fun tabsFilterByEffectiveAction() {
        val apps = listOf(
            app("open", rule = rule(AppRuleAction.ALLOW)),
            app("blocked", rule = rule(AppRuleAction.BLOCK)),
            app("default"),
            app("sys", system = true)
        )
        val f = { t: AppListTab, sys: Boolean -> AppListTab.filter(apps, t, "", sys) { eff(it) }.map { it.packageName } }
        assertEquals(listOf("open"), f(AppListTab.OPEN, false))
        assertEquals(listOf("blocked", "default"), f(AppListTab.BLOCKED, false))
        assertEquals(listOf("default"), f(AppListTab.DEFAULT, false))
        assertEquals(listOf("sys"), f(AppListTab.SYSTEM, false))
        assertEquals(4, f(AppListTab.ALL, true).size)
    }

    @Test fun searchMatchesLabelOrPackageAndPseudoAppAlwaysShown() {
        val apps = listOf(app("com.waze"), app("com.x"), app(AppListTab.UNATTRIBUTED, system = true))
        val r = AppListTab.filter(apps, AppListTab.ALL, "WAZE", false) { AppRuleAction.BLOCK }
        assertEquals(listOf("com.waze"), r.map { it.packageName })
        assertEquals(AppListTab.UNATTRIBUTED, AppListTab.filter(apps, AppListTab.ALL, "", false) { AppRuleAction.BLOCK }.first().packageName)
    }

    @Test fun patternAndBytes() {
        assertEquals("s.h/gg/rr", ReadOnlyLabels.pattern("s.h", "/gg/rr"))
        assertEquals("a.com", ReadOnlyLabels.pattern("a.com", null))
        assertEquals("512B", ReadOnlyLabels.bytes(512))
        assertEquals("1.5KB", ReadOnlyLabels.bytes(1536))
    }

    @Test fun connectionNamesUseKnownLabelsAndFallBack() {
        val known = listOf(com.example.data.model.KnownConnection("wifi:Home", "Wi-Fi: Home", NetworkTransport.WIFI))
        assertEquals("ללא הגבלה", ReadOnlyLabels.connectionNames(emptySet(), known))
        assertEquals("SIM 7, Wi-Fi: Home", ReadOnlyLabels.connectionNames(setOf("wifi:Home", "sim:7"), known))
    }
}
