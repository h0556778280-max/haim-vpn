package com.example.settings.ui.components

import com.example.settings.model.AppRuleAction
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkTransport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun AppRuleAction.hebrewLabel(): String = when (this) {
    AppRuleAction.INHERIT -> "לפי ברירה"
    AppRuleAction.ALLOW -> "פתוח (VPN)"
    AppRuleAction.BLOCK -> "חסום"
    AppRuleAction.DOMAIN_FILTER -> "סינון כתובות"
}

fun AppRuleAction.shortHebrewLabel(): String = when (this) {
    AppRuleAction.INHERIT -> "ברירה"
    AppRuleAction.ALLOW -> "פתוח"
    AppRuleAction.BLOCK -> "חסום"
    AppRuleAction.DOMAIN_FILTER -> "כתובות"
}

fun DomainFilterMode.hebrewLabel(): String = when (this) {
    DomainFilterMode.USE_GLOBAL -> "לפי הגדרה גלובלית"
    DomainFilterMode.WHITELIST_ONLY -> "רשימה לבנה בלבד"
    DomainFilterMode.BLACKLIST_ONLY -> "רשימה שחורה בלבד"
}

fun ConditionScope.hebrewLabel(): String = when (this) {
    ConditionScope.ALWAYS -> "תמיד"
    ConditionScope.WIFI_ONLY -> "Wi-Fi בלבד"
    ConditionScope.CELLULAR_ONLY -> "סלולר (SIM) בלבד"
    ConditionScope.NETFREE_ONLY -> "נטפרי בלבד"
    ConditionScope.ETROG_ONLY -> "אתרוג בלבד"
}

fun DomainMatchMode.shortHebrewLabel(): String = when (this) {
    DomainMatchMode.FLEXIBLE -> "גמיש"
    DomainMatchMode.EXACT -> "מדויק"
}

fun DomainMatchMode.hebrewDescription(): String = when (this) {
    DomainMatchMode.FLEXIBLE -> "גמיש: H.S כולל גם A.H.S"
    DomainMatchMode.EXACT -> "מדויק: H.S בלבד (ללא A.H.S)"
}

fun NetworkTransport.hebrewLabel(): String = when (this) {
    NetworkTransport.WIFI -> "Wi-Fi"
    NetworkTransport.CELLULAR -> "סלולר (SIM)"
    NetworkTransport.ETHERNET -> "חיבור קווי"
    NetworkTransport.UNKNOWN -> "מנותק"
}

fun FilterProvider.hebrewLabel(): String = when (this) {
    FilterProvider.NETFREE -> "נטפרי (NetFree)"
    FilterProvider.ETROG -> "אתרוג (Etrog)"
    FilterProvider.STANDARD -> "רשת רגילה"
    FilterProvider.UNKNOWN -> "לא זוהה"
}

fun inputContainsUrlPath(raw: String): Boolean {
    var trimmed = raw.trim()
    if (trimmed.isEmpty()) return false
    val schemeIdx = trimmed.indexOf("://")
    if (schemeIdx >= 0) trimmed = trimmed.substring(schemeIdx + 3)
    val slashIdx = trimmed.indexOf('/')
    if (slashIdx < 0) return false
    val pathPart = trimmed.substring(slashIdx + 1).substringBefore('?').substringBefore('#').trim()
    return pathPart.isNotEmpty()
}

fun DomainRuleEntity.fullRuleDisplay(): String {
    return if (!pathPattern.isNullOrBlank()) "$pattern$pathPattern" else pattern
}

fun formatBytesCompact(bytes: Long): String {
    return when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1fMB", bytes / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2fGB", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}

fun formatTimeOnly(timestampMs: Long): String {
    if (timestampMs <= 0L) return ""
    return SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(timestampMs))
}
