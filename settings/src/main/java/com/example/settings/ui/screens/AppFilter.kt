package com.example.settings.ui.screens

import com.example.settings.model.AppRuleAction
import com.example.settings.ui.AppWithRule

internal enum class AppFilterTab(val label: String) {
    ALL("הכל"),
    DEFAULT("ברירת מחדל"),
    SYSTEM("אפליקציות מערכת"),
    BLOCKED("חסומות"),
    DOMAIN_FILTER("סינון כתובות"),
    CUSTOM("תנאים מיוחדים")
}

/** Pseudo package of traffic that belongs to no app (same value as the VPN app's contract). */
internal const val UNATTRIBUTED_PACKAGE = "uid:-1"

/** Pure list filtering of the apps screen: visibility of system apps, text search and the selected tab. */
internal object AppFilter {

    fun apply(
        apps: List<AppWithRule>,
        query: String,
        tab: AppFilterTab,
        showSystemApps: Boolean
    ): List<AppWithRule> {
        val q = query.trim().lowercase()
        return apps
            .filter { item -> visible(item, tab, showSystemApps) && matchesText(item, q) && matchesTab(item, tab) }
            // The "no app" entry behaves like another app but is pinned to the top so it is easy to find.
            .sortedByDescending { it.app.packageName == UNATTRIBUTED_PACKAGE }
    }

    private fun visible(item: AppWithRule, tab: AppFilterTab, showSystemApps: Boolean) = when {
        item.app.packageName == UNATTRIBUTED_PACKAGE -> true
        tab == AppFilterTab.SYSTEM -> item.app.isSystemApp
        else -> showSystemApps || !item.app.isSystemApp
    }

    private fun matchesText(item: AppWithRule, lowerQuery: String) =
        lowerQuery.isEmpty() ||
            item.app.label.lowercase().contains(lowerQuery) ||
            item.app.packageName.lowercase().contains(lowerQuery)

    private fun matchesTab(item: AppWithRule, tab: AppFilterTab) = when (tab) {
        AppFilterTab.ALL, AppFilterTab.SYSTEM -> true
        // Never configured: no rule of its own, so only the global defaults apply.
        AppFilterTab.DEFAULT -> item.rule == null
        AppFilterTab.BLOCKED -> item.effectiveActionNow == AppRuleAction.BLOCK
        AppFilterTab.DOMAIN_FILTER -> item.effectiveActionNow == AppRuleAction.DOMAIN_FILTER
        AppFilterTab.CUSTOM -> item.rule?.hasTransportOverride() == true
    }

    private fun com.example.settings.model.AppRuleEntity.hasTransportOverride() =
        wifiAction != AppRuleAction.INHERIT || cellularAction != AppRuleAction.INHERIT ||
            netfreeAction != AppRuleAction.INHERIT || etrogAction != AppRuleAction.INHERIT
}
