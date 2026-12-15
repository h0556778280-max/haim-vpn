package com.example

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.model.AppRuleAction
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** The read-only views of this app. Everything shown here is configured in the settings app. */
enum class ViewTab(val label: String) {
    OVERVIEW("סקירה"), APPS("אפליקציות"), DOMAINS("כתובות"), LOGS("יומן"), SETTINGS("הגדרות")
}

@Composable
fun ViewTabsRow(selected: ViewTab, onSelect: (ViewTab) -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ViewTab.entries.forEach { tab ->
                FilterChip(
                    selected = tab == selected,
                    onClick = { onSelect(tab) },
                    label = { Text(tab.label) },
                    modifier = Modifier.testTag("view_tab_${tab.name.lowercase()}")
                )
            }
        }
        Text(
            text = "תצוגה בלבד. את ההגדרות משנים באפליקציית ההגדרות.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun InfoCard(title: String, modifier: Modifier = Modifier, content: @Composable () -> Unit) {
    Card(
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(if (isCompactScreen()) 10.dp else 14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
            content()
        }
    }
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(1f))
        Text(value, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, maxLines = 3, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1.2f))
    }
}

private fun timeOf(ms: Long): String =
    if (ms <= 0L) "—" else SimpleDateFormat("dd/MM HH:mm:ss", Locale.getDefault()).format(Date(ms))

// ---- Overview -------------------------------------------------------------------------------------------------

fun LazyListScope.overviewSection(status: VpnUiStatus) {
    val s = status.stats
    val set = status.settings
    val d = status.details
    item(key = "ov_stats") {
        InfoCard("סטטיסטיקה", Modifier.testTag("overview_stats")) {
            InfoRow("מצב", if (status.isRunning) "פעיל" else "כבוי")
            InfoRow("Always-On של המערכת", ReadOnlyLabels.yesNo(s.alwaysOn))
            InfoRow("חיבורי TCP / UDP פעילים", "${s.activeTcp} / ${s.activeUdp}")
            InfoRow("מנות שהותרו", s.allowedPackets.toString())
            InfoRow("מנות שנחסמו", s.blockedPackets.toString())
            InfoRow("נפח שהועבר", ReadOnlyLabels.bytes(s.bytesForwarded))
            InfoRow("עומס על חוט המנוע", ReadOnlyLabels.engineLoad(s.engineLoad, s.engineLoadPeak))
        }
    }
    item(key = "ov_policy") {
        InfoCard("מדיניות כללית", Modifier.testTag("overview_policy")) {
            InfoRow("אפליקציה חדשה", ReadOnlyLabels.action(set.defaultNewApp))
            InfoRow("אפליקציית מערכת", ReadOnlyLabels.action(set.defaultSystemApp))
            InfoRow("סינון כתובות גלובלי", ReadOnlyLabels.filterMode(set.globalDomainMode))
        }
    }
    item(key = "ov_connections") {
        InfoCard("גלישה רק דרך חיבור מסוים", Modifier.testTag("overview_connections")) {
            InfoRow("רשימה גלובלית", ReadOnlyLabels.connectionNames(set.allowedConnections, set.knownConnections))
            InfoRow("אפליקציות עם רשימה משלהן", set.appAllowedConnections.size.toString())
            if (set.allowedConnections.isNotEmpty() && d.connectionKey.isEmpty()) {
                Text(
                    "החיבור הנוכחי אינו מזוהה, ולכן הגלישה חסומה. לזיהוי שם Wi-Fi יש לאשר הרשאת מיקום (בלשונית הגדרות).",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
    item(key = "ov_signature") {
        InfoCard("הגנת חתימה מתקדמת", Modifier.testTag("overview_signature")) {
            InfoRow("מצב", ReadOnlyLabels.onOff(set.advancedSignatureProtection))
            InfoRow("אפליקציות שמורות", set.protectedSignatureCount.toString())
        }
    }
    item(key = "ov_network") {
        InfoCard("פרטי רשת", Modifier.testTag("overview_network_details")) {
            InfoRow("ממשק", d.interfaceName.ifBlank { "—" })
            InfoRow("חיבור נוכחי", d.connectionLabel.ifBlank { "לא מזוהה" })
            InfoRow("שרתי DNS", d.dnsServers.joinToString(", ").ifBlank { "—" })
            InfoRow("בדיקת זיהוי אחרונה", timeOf(d.lastProbeMs))
            InfoRow("תעודת נטפרי", ReadOnlyLabels.yesNo(d.netfreeCert))
            InfoRow("תעודת אתרוג", ReadOnlyLabels.yesNo(d.etrogCert))
            InfoRow("תעודת הפענוח המקומית", ReadOnlyLabels.yesNo(d.localCa))
        }
    }
}

// ---- Apps -----------------------------------------------------------------------------------------------------

fun LazyListScope.appsSection(
    apps: List<UiApp>,
    status: VpnUiStatus,
    tab: AppListTab,
    onTab: (AppListTab) -> Unit,
    query: String,
    onQuery: (String) -> Unit,
    showSystem: Boolean,
    onShowSystem: (Boolean) -> Unit
) {
    item(key = "apps_filters") {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            OutlinedTextField(
                value = query,
                onValueChange = onQuery,
                placeholder = { Text("חיפוש אפליקציה...") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth().testTag("readonly_apps_search")
            )
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                AppListTab.entries.forEach { t ->
                    FilterChip(
                        selected = tab == t,
                        onClick = { onTab(t) },
                        label = { Text(t.label) },
                        modifier = Modifier.testTag("readonly_apps_tab_${t.name.lowercase()}")
                    )
                }
                if (tab != AppListTab.SYSTEM) {
                    FilterChip(selected = showSystem, onClick = { onShowSystem(!showSystem) }, label = { Text("הצג מערכת") })
                }
            }
        }
    }
    val net = status.network
    val effective = { app: UiApp -> ReadOnlyLabels.effectiveAction(app, net.provider, net.transport, status.settings) }
    val visible = AppListTab.filter(apps, tab, query, showSystem, effective)
    if (visible.isEmpty()) {
        item(key = "apps_empty") {
            Text("אין אפליקציות להצגה.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    } else {
        items(visible, key = { it.packageName }) { AppInfoCard(it, effective(it)) }
    }
}

@Composable
private fun AppInfoCard(app: UiApp, effective: AppRuleAction) {
    val color = when (effective) {
        AppRuleAction.ALLOW -> MaterialTheme.colorScheme.primary
        AppRuleAction.BLOCK -> MaterialTheme.colorScheme.error
        AppRuleAction.DOMAIN_FILTER -> MaterialTheme.colorScheme.tertiary
        AppRuleAction.INHERIT -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    InfoCard(app.label, Modifier.testTag("readonly_app_${app.packageName}")) {
        Text(app.packageName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
        Text("כעת: ${ReadOnlyLabels.action(effective)}", style = MaterialTheme.typography.labelLarge, color = color, fontWeight = FontWeight.Bold)
        val rule = app.rule
        if (rule == null) {
            Text("על ברירת מחדל (לא הוגדרו הגדרות אישיות)", style = MaterialTheme.typography.bodySmall)
        } else {
            InfoRow("ברירת מחדל של האפליקציה", ReadOnlyLabels.action(rule.default))
            if (ReadOnlyLabels.hasNetworkOverrides(rule)) {
                if (rule.wifi != AppRuleAction.INHERIT) InfoRow("ב-Wi-Fi", ReadOnlyLabels.action(rule.wifi))
                if (rule.cellular != AppRuleAction.INHERIT) InfoRow("בסלולר", ReadOnlyLabels.action(rule.cellular))
                if (rule.netfree != AppRuleAction.INHERIT) InfoRow("ברשת נטפרי", ReadOnlyLabels.action(rule.netfree))
                if (rule.etrog != AppRuleAction.INHERIT) InfoRow("ברשת אתרוג", ReadOnlyLabels.action(rule.etrog))
            }
            InfoRow("סינון כתובות לאפליקציה", ReadOnlyLabels.filterMode(rule.domainFilterMode))
        }
        if (app.domainRuleCount > 0) InfoRow("כתובות אישיות", app.domainRuleCount.toString())
        if (app.allowedConnections.isNotEmpty()) InfoRow("רק דרך", app.allowedConnections)
        if (app.signatureProtected) InfoRow("הגנת חתימה", "שמורה")
    }
}

// ---- Domains --------------------------------------------------------------------------------------------------

fun LazyListScope.domainsSection(rules: List<UiDomainRule>, apps: List<UiApp>) {
    if (rules.isEmpty()) {
        item(key = "dom_empty") {
            Text("לא הוגדרו כתובות.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        return
    }
    val labels = apps.associate { it.packageName to it.label }
    items(rules, key = { it.id }) { r ->
        val accent = if (r.listType == com.example.data.model.DomainListType.WHITELIST) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
        InfoCard(ReadOnlyLabels.pattern(r.pattern, r.path), Modifier.testTag("readonly_domain_${r.id}")) {
            Text(ReadOnlyLabels.listType(r.listType), style = MaterialTheme.typography.labelLarge, color = accent, fontWeight = FontWeight.Bold)
            InfoRow("תנאי", ReadOnlyLabels.scope(r.scope))
            InfoRow("התאמה", ReadOnlyLabels.match(r.matchMode))
            if (!r.path.isNullOrBlank()) InfoRow("כולל כתובות מתחת", ReadOnlyLabels.yesNo(r.includeSubpaths))
            InfoRow("שיוך", r.packageName?.let { labels[it] ?: it } ?: "גלובלי")
            InfoRow("מצב", if (r.enabled) "פעיל" else "מושבת")
        }
    }
}

// ---- Settings -------------------------------------------------------------------------------------------------

fun LazyListScope.settingsSection(status: VpnUiStatus, locationGranted: Boolean, onRequestLocation: () -> Unit) {
    val s = status.settings
    item(key = "set_all") {
        InfoCard("הגדרות", Modifier.testTag("readonly_settings")) {
            InfoRow("רישום יומן חיבורים", ReadOnlyLabels.onOff(s.loggingEnabled))
            InfoRow("קיבוץ ביומן", ReadOnlyLabels.grouping(s.logGrouping))
            InfoRow("התאמת כתובות כברירת מחדל", ReadOnlyLabels.match(s.domainMatchMode))
            InfoRow("זיהוי רשת אוטומטי בשינוי רשת", ReadOnlyLabels.onOff(s.autoProbe))
            InfoRow("זיהוי ידני", s.manualProvider?.let { NetworkLabels.providerLabel(it) } ?: "אוטומטי")
            InfoRow("כתובת בדיקת נטפרי", s.netfreeUrl.ifBlank { "—" })
            InfoRow("מארח בדיקת אתרוג", s.etrogHost.ifBlank { "—" })
            InfoRow("מילות מפתח לאתרוג", s.etrogKeywords.ifBlank { "—" })
            InfoRow("הגנת חתימה מתקדמת", ReadOnlyLabels.onOff(s.advancedSignatureProtection))
        }
    }
    item(key = "set_location") {
        InfoCard("זיהוי שם רשת Wi-Fi", Modifier.testTag("readonly_location")) {
            Text(
                "אנדרואיד מסתיר את שם רשת ה-Wi-Fi בלי הרשאת מיקום. ההרשאה משמשת רק לקריאת שם הרשת, לצורך 'גלישה רק דרך חיבור מסוים'.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            InfoRow("הרשאת מיקום", if (locationGranted) "אושרה" else "לא אושרה")
            if (!locationGranted) {
                androidx.compose.material3.OutlinedButton(
                    onClick = onRequestLocation,
                    modifier = Modifier.fillMaxWidth().testTag("request_location_btn")
                ) { Text("אשר הרשאת מיקום") }
            }
        }
    }
}
