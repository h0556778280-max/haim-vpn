package com.example

import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode
import com.example.data.model.NetworkTransport
import java.util.Locale

/** Pure Hebrew texts and small calculations behind the read-only views (no Android, unit tested). */
object ReadOnlyLabels {

    fun action(a: AppRuleAction) = when (a) {
        AppRuleAction.INHERIT -> "לפי ברירת מחדל"
        AppRuleAction.ALLOW -> "פתוח"
        AppRuleAction.BLOCK -> "חסום"
        AppRuleAction.DOMAIN_FILTER -> "סינון כתובות"
    }

    fun filterMode(m: DomainFilterMode) = when (m) {
        DomainFilterMode.USE_GLOBAL -> "לפי הגדרה גלובלית"
        DomainFilterMode.WHITELIST_ONLY -> "רשימה לבנה בלבד"
        DomainFilterMode.BLACKLIST_ONLY -> "רשימה שחורה בלבד"
    }

    fun scope(s: ConditionScope) = when (s) {
        ConditionScope.ALWAYS -> "תמיד"
        ConditionScope.WIFI_ONLY -> "Wi-Fi בלבד"
        ConditionScope.CELLULAR_ONLY -> "סלולר בלבד"
        ConditionScope.NETFREE_ONLY -> "נטפרי בלבד"
        ConditionScope.ETROG_ONLY -> "אתרוג בלבד"
    }

    fun listType(t: DomainListType) = if (t == DomainListType.WHITELIST) "מותר (לבנה)" else "חסום (שחורה)"

    fun match(m: DomainMatchMode) = if (m == DomainMatchMode.FLEXIBLE) "גמיש" else "מדויק"

    fun grouping(g: LogGroupingMode) = when (g) {
        LogGroupingMode.FLEXIBLE -> "קיבוץ גמיש"
        LogGroupingMode.EXACT -> "קיבוץ מדויק"
        LogGroupingMode.NONE -> "ללא קיבוץ"
    }

    fun onOff(on: Boolean) = if (on) "פעיל" else "כבוי"

    /** Names of the selected connections, using the known labels where available. */
    fun connectionNames(keys: Set<String>, known: List<com.example.data.model.KnownConnection>): String {
        if (keys.isEmpty()) return "ללא הגבלה"
        val labels = known.associate { it.key to it.label }
        return keys.map { labels[it] ?: com.example.data.model.ConnectionIdentity.fallbackLabel(it) }.sorted().joinToString(", ")
    }

    fun yesNo(yes: Boolean) = if (yes) "כן" else "לא"

    /** Rule pattern with its path, as typed by the user. */
    fun pattern(pattern: String, path: String?) = if (!path.isNullOrBlank()) "$pattern$path" else pattern

    /** "12% (שיא 40%)"; a peak near 100% means the engine thread is saturated. */
    fun engineLoad(percent: Int, peakPercent: Int): String {
        val base = "$percent% (שיא $peakPercent%)"
        return if (peakPercent >= 90) "$base - עמוס" else base
    }

    fun bytes(bytes: Long): String = when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1fMB", bytes / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2fGB", bytes / (1024.0 * 1024.0 * 1024.0))
    }

    /**
     * The action that applies to [app] right now. Priority: network provider (NetFree / Etrog) > transport
     * (Wi-Fi / cellular) > the app's own default > the global default for new / system apps.
     */
    fun effectiveAction(
        app: UiApp,
        provider: FilterProvider,
        transport: NetworkTransport,
        settings: UiSettings
    ): AppRuleAction {
        val rule = app.rule
            ?: return if (app.isSystem) settings.defaultSystemApp else settings.defaultNewApp
        val byProvider = when (provider) {
            FilterProvider.NETFREE -> rule.netfree
            FilterProvider.ETROG -> rule.etrog
            else -> AppRuleAction.INHERIT
        }
        if (byProvider != AppRuleAction.INHERIT) return byProvider
        val byTransport = when (transport) {
            NetworkTransport.WIFI -> rule.wifi
            NetworkTransport.CELLULAR -> rule.cellular
            else -> AppRuleAction.INHERIT
        }
        if (byTransport != AppRuleAction.INHERIT) return byTransport
        return if (rule.default == AppRuleAction.INHERIT) AppRuleAction.BLOCK else rule.default
    }

    fun hasNetworkOverrides(rule: UiAppRule?): Boolean = rule != null &&
        (rule.wifi != AppRuleAction.INHERIT || rule.cellular != AppRuleAction.INHERIT ||
            rule.netfree != AppRuleAction.INHERIT || rule.etrog != AppRuleAction.INHERIT)
}

/** Tabs of the read-only app list. */
enum class AppListTab(val label: String) {
    ALL("הכל"), DEFAULT("ברירת מחדל"), BLOCKED("חסומות"), OPEN("פתוחות"), DOMAIN_FILTER("סינון כתובות"), SYSTEM("מערכת");

    companion object {
        /** Apps to show for [tab] and a search [query]; system apps appear only in their own tab unless [showSystem]. */
        fun filter(
            apps: List<UiApp>,
            tab: AppListTab,
            query: String,
            showSystem: Boolean,
            effective: (UiApp) -> AppRuleAction
        ): List<UiApp> {
            val q = query.trim().lowercase()
            return apps.filter { app ->
                val visible = when {
                    app.packageName == UNATTRIBUTED -> true
                    tab == SYSTEM -> app.isSystem
                    else -> showSystem || !app.isSystem
                }
                val text = q.isEmpty() || app.label.lowercase().contains(q) || app.packageName.lowercase().contains(q)
                val inTab = when (tab) {
                    ALL, SYSTEM -> true
                    DEFAULT -> app.rule == null
                    BLOCKED -> effective(app) == AppRuleAction.BLOCK
                    OPEN -> effective(app) == AppRuleAction.ALLOW
                    DOMAIN_FILTER -> effective(app) == AppRuleAction.DOMAIN_FILTER
                }
                visible && text && inTab
            }.sortedByDescending { it.packageName == UNATTRIBUTED }
        }

        const val UNATTRIBUTED = "uid:-1"
    }
}
