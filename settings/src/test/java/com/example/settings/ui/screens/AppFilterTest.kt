package com.example.settings.ui.screens

import com.example.settings.model.AppRuleAction
import com.example.settings.model.AppRuleEntity
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.InstalledAppInfo
import com.example.settings.ui.AppWithRule
import org.junit.Assert.assertEquals
import org.junit.Test

class AppFilterTest {

    private fun app(
        pkg: String,
        label: String = pkg,
        system: Boolean = false,
        action: AppRuleAction = AppRuleAction.BLOCK,
        rule: AppRuleEntity? = null
    ) = AppWithRule(InstalledAppInfo(pkg, 1, label, system), rule, action, DomainFilterMode.USE_GLOBAL)

    private val apps = listOf(
        app("com.user.chat", "Chat", action = AppRuleAction.ALLOW),
        app("com.user.browser", "Browser", action = AppRuleAction.DOMAIN_FILTER),
        app("com.sys.dialer", "Dialer", system = true),
        app("com.user.blocked", "Games")
    )

    private fun pkgs(tab: AppFilterTab, q: String = "", system: Boolean = false) =
        AppFilter.apply(apps, q, tab, system).map { it.app.packageName }

    @Test fun systemAppsHiddenUnlessAskedFor() {
        assertEquals(listOf("com.user.chat", "com.user.browser", "com.user.blocked"), pkgs(AppFilterTab.ALL))
        assertEquals(4, pkgs(AppFilterTab.ALL, system = true).size)
    }

    @Test fun systemTabShowsOnlySystemApps() {
        assertEquals(listOf("com.sys.dialer"), pkgs(AppFilterTab.SYSTEM))
    }

    @Test fun searchMatchesLabelAndPackageIgnoringCase() {
        assertEquals(listOf("com.user.browser"), pkgs(AppFilterTab.ALL, "  BROW "))
        assertEquals(listOf("com.user.chat"), pkgs(AppFilterTab.ALL, "user.chat"))
    }

    @Test fun blockedAndDomainFilterTabsUseEffectiveAction() {
        assertEquals(listOf("com.user.blocked"), pkgs(AppFilterTab.BLOCKED))
        assertEquals(listOf("com.user.browser"), pkgs(AppFilterTab.DOMAIN_FILTER))
    }

    @Test fun customTabNeedsATransportOverride() {
        val custom = app("com.user.wifi", rule = AppRuleEntity("com.user.wifi", wifiAction = AppRuleAction.ALLOW))
        val plain = app("com.user.plain", rule = AppRuleEntity("com.user.plain"))
        val result = AppFilter.apply(listOf(custom, plain, app("com.user.none")), "", AppFilterTab.CUSTOM, false)
        assertEquals(listOf("com.user.wifi"), result.map { it.app.packageName })
    }

    @Test fun defaultTabListsOnlyAppsWithoutAnyRule() {
        val configured = app("com.user.cfg", rule = AppRuleEntity("com.user.cfg"))
        val result = AppFilter.apply(listOf(configured, app("com.user.fresh")), "", AppFilterTab.DEFAULT, false)
        assertEquals(listOf("com.user.fresh"), result.map { it.app.packageName })
    }

    @Test fun unattributedTrafficIsAlwaysVisibleAndPinnedFirst() {
        val noApp = app(UNATTRIBUTED_PACKAGE, "תעבורה ללא אפליקציה", system = true)
        val list = listOf(apps[0], noApp)
        assertEquals(
            listOf(UNATTRIBUTED_PACKAGE, "com.user.chat"),
            AppFilter.apply(list, "", AppFilterTab.ALL, showSystemApps = false).map { it.app.packageName }
        )
    }
}
