package com.example.settings.ui.screens

import com.example.settings.model.AppRuleAction
import com.example.settings.ui.AppWithRule

internal enum class AppFilterTab(val label: String) {
    ALL("הכל"),
    SYSTEM("אפליקציות מערכת"),
    BLOCKED("חסומות"),
    DOMAIN_FILTER("סינון כתובות"),
    CUSTOM("תנאים מיוחדים")
}

/** Pure list filtering of the apps screen: visibility of system apps, text search and the selected tab. */
internal object AppFilter {

    fun apply(
        apps: List<AppWithRule>,
        query: String,
        tab: AppFilterTab,
        showSystemApps: Boolean
    ): List<AppWithRule> {
        val q = query.trim().lowercase()
        return apps.filter { item ->
            visible(item, tab, showSystemApps) && matchesText(item, q) && matchesTab(item, tab)
        }
    }

    private fun visible(item: AppWithRule, tab: AppFilterTab, showSystemApps: Boolean) = when {
        tab == AppFilterTab.SYSTEM -> item.app.isSystemApp
        else -> showSystemApps || !item.app.isSystemApp
    }

    private fun matchesText(item: AppWithRule, lowerQuery: String) =
        lowerQuery.isEmpty() ||
            item.app.label.lowercase().contains(lowerQuery) ||
            item.app.packageName.lowercase().contains(lowerQuery)

    private fun matchesTab(item: AppWithRule, tab: AppFilterTab) = when (tab) {
        AppFilterTab.ALL, AppFilterTab.SYSTEM -> true
        AppFilterTab.BLOCKED -> item.effectiveActionNow == AppRuleAction.BLOCK
        AppFilterTab.DOMAIN_FILTER -> item.effectiveActionNow == AppRuleAction.DOMAIN_FILTER
        AppFilterTab.CUSTOM -> item.rule?.hasTransportOverride() == true
    }

    private fun com.example.settings.model.AppRuleEntity.hasTransportOverride() =
        wifiAction != AppRuleAction.INHERIT || cellularAction != AppRuleAction.INHERIT ||
            netfreeAction != AppRuleAction.INHERIT || etrogAction != AppRuleAction.INHERIT
}
