package com.example.settings.ui.screens

import androidx.compose.foundation.horizontalScroll
import com.example.settings.ui.components.formatTimeOnly
import com.example.settings.ui.components.StatusPill
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Card
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ReceiptLong
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.settings.model.ConditionScope
import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.LogGroupingMode
import com.example.settings.ui.PendingBackupImport
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel
import com.example.settings.ui.components.inputContainsUrlPath
import com.example.settings.ui.logs.GroupedLogEntry

internal enum class LogFilter {
    ALL, BLOCKED, ALLOWED;

    fun apply(logs: List<ConnectionLogEntity>): List<ConnectionLogEntity> = when (this) {
        ALL -> logs
        BLOCKED -> logs.filter { !it.allowed }
        ALLOWED -> logs.filter { it.allowed }
    }
}

/** An app that appears in the log, for the per-app filter. */
internal data class LogApp(val packageName: String, val label: String)

/** Distinct apps present in [this], most frequent first, so the busiest ones are on top of the picker. */
internal fun List<ConnectionLogEntity>.distinctApps(): List<LogApp> {
    val counts = HashMap<String, Int>()
    val labels = HashMap<String, String>()
    for (log in this) {
        counts[log.packageName] = (counts[log.packageName] ?: 0) + 1
        if (log.packageName !in labels) labels[log.packageName] = log.appLabel.ifBlank { log.packageName }
    }
    return counts.entries
        .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { labels[it.key]!!.lowercase() })
        .map { LogApp(it.key, labels[it.key]!!) }
}

/** Keeps only [packageName]'s rows; null means every app. */
internal fun List<ConnectionLogEntity>.forApp(packageName: String?): List<ConnectionLogEntity> =
    if (packageName == null) this else filter { it.packageName == packageName }

/** Human description of what each grouping mode does, shown under the mode chips. */
internal fun LogGroupingMode.hebrewDescription(): String = when (this) {
    LogGroupingMode.FLEXIBLE -> "קיבוץ גמיש: מאחד תתי־דומיינים תחת דומיין בסיס אחד (למשל A.H.S תחת H.S)"
    LogGroupingMode.EXACT -> "קיבוץ מדויק: מאחד בקשות זהות בלבד לפי כתובת מדויקת, פורט ופרוטוקול"
    LogGroupingMode.NONE -> "ללא קיבוץ: מציג כל חיבור בנפרד בלי איחוד כפילויות"
}

@Composable
internal fun LogsSubTabs(showSettings: Boolean, onSelect: (settings: Boolean) -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        SubTab("יומן חיבורים", "subtab_logs", active = !showSettings) { onSelect(false) }
        SubTab("הגדרות וזיהוי", "subtab_settings", active = showSettings) { onSelect(true) }
    }
}

@Composable
private fun RowScope.SubTab(text: String, tag: String, active: Boolean, onClick: () -> Unit) {
    FilledTonalButton(
        onClick = onClick,
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = if (active) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
            contentColor = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
        ),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .weight(1f)
            .defaultMinSize(minHeight = 48.dp)
            .testTag(tag)
    ) {
        Text(text, fontWeight = if (active) FontWeight.Bold else FontWeight.Normal)
    }
}

@Composable
internal fun AppLogFilterButton(
    apps: List<LogApp>,
    selectedPackage: String?,
    onSelect: (String?) -> Unit
) {
    var open by remember { mutableStateOf(false) }
    val selected = apps.firstOrNull { it.packageName == selectedPackage }
    Box {
        FilterChip(
            selected = selectedPackage != null,
            onClick = { open = true },
            label = {
                Text(
                    text = selected?.label ?: selectedPackage ?: "כל האפליקציות",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.widthIn(max = 200.dp)
                )
            },
            modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag("log_app_filter")
        )
        DropdownMenu(expanded = open, onDismissRequest = { open = false }, modifier = Modifier.heightIn(max = 420.dp)) {
            DropdownMenuItem(
                text = { Text("כל האפליקציות", fontWeight = FontWeight.Bold) },
                onClick = { open = false; onSelect(null) },
                modifier = Modifier.testTag("log_app_filter_all")
            )
            apps.forEach { app ->
                DropdownMenuItem(
                    text = { Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    onClick = { open = false; onSelect(app.packageName) },
                    modifier = Modifier.testTag("log_app_filter_${app.packageName}")
                )
            }
        }
    }
}

@OptIn(androidx.compose.foundation.layout.ExperimentalLayoutApi::class)
@Composable
internal fun LogToolbar(filter: LogFilter, onFilter: (LogFilter) -> Unit, onClear: () -> Unit) {
    // FlowRow: on a very narrow screen the chips wrap to a second line instead of overflowing.
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
        itemVerticalAlignment = Alignment.CenterVertically
    ) {
        FilterChip(filter == LogFilter.ALL, { onFilter(LogFilter.ALL) }, { Text("הכל") })
        FilterChip(filter == LogFilter.BLOCKED, { onFilter(LogFilter.BLOCKED) }, { Text("חסום") })
        FilterChip(filter == LogFilter.ALLOWED, { onFilter(LogFilter.ALLOWED) }, { Text("מותר") })
        IconButton(onClick = onClear, modifier = Modifier.size(48.dp).testTag("clear_logs_button")) {
            Icon(
                imageVector = Icons.Default.DeleteSweep,
                contentDescription = "נקה יומן",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
internal fun LogGroupingSelector(mode: LogGroupingMode, onSelect: (LogGroupingMode) -> Unit) {
    val chips = listOf(
        Triple(LogGroupingMode.FLEXIBLE, "קיבוץ גמיש", "log_grouping_flexible"),
        Triple(LogGroupingMode.EXACT, "קיבוץ מדויק", "log_grouping_exact"),
        Triple(LogGroupingMode.NONE, "ללא קיבוץ", "log_grouping_none")
    )
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            chips.forEach { (m, label, tag) ->
                FilterChip(
                    selected = mode == m,
                    onClick = { onSelect(m) },
                    label = { Text(label) },
                    modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag(tag)
                )
            }
        }
        Text(
            text = mode.hebrewDescription(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
internal fun EmptyLogs() {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(
                imageVector = Icons.AutoMirrored.Outlined.ReceiptLong,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(44.dp)
            )
            Text(text = "עדיין לא נרשמה תעבורה", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "כשה-VPN פעיל באפליקציית ה-VPN, בקשות רשת יופיעו כאן ותוכל לאשר או לחסום כתובות בלחיצה.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
internal fun ImportConfirmDialog(pending: PendingBackupImport, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("שחזור הגדרות מגיבוי") },
        text = {
            Text(
                text = "בקובץ הגיבוי נמצאו ${pending.appRulesCount} חוקי אפליקציות ו־${pending.domainRulesCount} חוקי כתובות.\n" +
                    "שחזור הגיבוי יחליף את ההגדרות והחוקים הנוכחיים.",
                style = MaterialTheme.typography.bodyMedium
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag("confirm_import_backup_button")
            ) { Text("שחזר והחלף") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, modifier = Modifier.defaultMinSize(minHeight = 48.dp)) { Text("ביטול") }
        }
    )
}

/** Details of one log entry plus quick actions that turn it into a block / allow rule (per app or global). */
@Composable
internal fun LogEntryDialog(
    entry: GroupedLogEntry,
    onAddDomainRule: (String, DomainListType, ConditionScope, DomainMatchMode, String?, Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    val log = entry.representative
    val host = log.domain ?: log.destinationIp
    val baseOption = entry.groupedBaseDomain?.takeIf { !log.domain.isNullOrBlank() && it != log.domain.lowercase() }
    var useBaseDomain by remember(entry.key) { mutableStateOf(baseOption != null) }
    var matchMode by remember(entry.key) { mutableStateOf(DomainMatchMode.FLEXIBLE) }
    var includeSubpaths by remember(entry.key) { mutableStateOf(true) }
    val ruleTarget = if (useBaseDomain && baseOption != null) baseOption else log.domain
    val hasPathTarget = remember(ruleTarget) { ruleTarget != null && inputContainsUrlPath(ruleTarget) }

    fun add(listType: DomainListType, pkg: String?) {
        if (ruleTarget == null) return
        onAddDomainRule(ruleTarget, listType, ConditionScope.ALWAYS, matchMode, pkg, includeSubpaths)
        onDismiss()
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(log.appLabel) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "יעד: $host:${log.destinationPort}",
                    style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr)
                )
                if (entry.count > 1) {
                    Text("מופעים מקובצים: ${entry.count} (${entry.displayTarget})", style = MaterialTheme.typography.bodySmall)
                }
                Text(
                    "פרוטוקול: ${log.protocol} · ${log.transport.hebrewLabel()} · ${log.provider.hebrewLabel()}",
                    style = MaterialTheme.typography.bodySmall
                )
                Text("סיבה: ${log.reason}", style = MaterialTheme.typography.bodySmall)
                if (!ruleTarget.isNullOrBlank()) {
                    if (baseOption != null && !log.domain.isNullOrBlank()) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            FilterChip(
                                selected = useBaseDomain,
                                onClick = { useBaseDomain = true },
                                label = { Text(baseOption, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            )
                            FilterChip(
                                selected = !useBaseDomain,
                                onClick = { useBaseDomain = false },
                                label = { Text(log.domain, maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            )
                        }
                    }
                    DomainMatchModeToggle(
                        selected = matchMode,
                        onSelect = { matchMode = it },
                        modifier = Modifier.fillMaxWidth(),
                        testTagPrefix = "log_dialog_match_mode"
                    )
                    Text(
                        text = matchMode.hebrewDescription(),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (hasPathTarget) {
                        SubpathMatchToggle(
                            includeSubpaths = includeSubpaths,
                            onSelect = { includeSubpaths = it },
                            modifier = Modifier.fillMaxWidth(),
                            testTagPrefix = "log_dialog_subpath_mode"
                        )
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Button(
                            onClick = { add(DomainListType.BLACKLIST, log.packageName) },
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                            modifier = Modifier.weight(1f)
                        ) { Text("חסום לאפליקציה", maxLines = 1) }
                        Button(
                            onClick = { add(DomainListType.WHITELIST, log.packageName) },
                            modifier = Modifier.weight(1f)
                        ) { Text("התר לאפליקציה", maxLines = 1) }
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = { add(DomainListType.BLACKLIST, null) },
                            modifier = Modifier.weight(1f)
                        ) { Text("חסום גלובלית", maxLines = 1) }
                        OutlinedButton(
                            onClick = { add(DomainListType.WHITELIST, null) },
                            modifier = Modifier.weight(1f)
                        ) { Text("התר גלובלית", maxLines = 1) }
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("סגור") } }
    )
}

@Composable
internal fun LogRowCard(
    entry: GroupedLogEntry,
    onClick: () -> Unit
) {
    val log = entry.representative
    val statusColor = if (log.allowed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = log.appLabel,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (entry.count > 1) {
                        StatusPill(
                            text = "×${entry.count}",
                            color = MaterialTheme.colorScheme.secondary
                        )
                    }
                    StatusPill(
                        text = if (log.allowed) "מותר" else "חסום",
                        color = statusColor
                    )
                }
            }
            Text(
                text = entry.displayTarget,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.secondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = log.reason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Text(
                    text = formatTimeOnly(log.timestamp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
