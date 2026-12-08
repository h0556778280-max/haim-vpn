package com.example.settings.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ReceiptLong
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.material.icons.filled.Security
import androidx.compose.ui.text.style.TextDirection
import com.example.settings.model.ConditionScope
import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.LogGroupingMode
import com.example.settings.ui.BackupFeedback
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.PendingBackupImport
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.formatTimeOnly
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel
import com.example.settings.ui.components.inputContainsUrlPath
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class LogFilter { ALL, BLOCKED, ALLOWED }

private data class GroupedLogEntry(
    val key: String,
    val representative: ConnectionLogEntity,
    val displayTarget: String,
    val count: Int,
    val groupedBaseDomain: String?
)

private val MULTI_PART_SLDS = setOf(
    "co", "com", "org", "net", "gov", "ac", "edu", "muni", "k12", "idf"
)

private fun extractBaseDomainOrIp(domain: String?, ip: String): String {
    val hostOnly = domain?.trim()?.substringBefore('/')?.lowercase()?.trimEnd('.')?.takeIf { it.isNotEmpty() } ?: return ip
    if (':' in hostOnly) return hostOnly // IPv6
    val parts = hostOnly.split('.').filter { it.isNotEmpty() }
    if (parts.all { part -> part.all { it.isDigit() } }) return hostOnly // IPv4
    if (parts.size <= 2) return hostOnly
    val tld = parts.last()
    val sld = parts[parts.size - 2]
    return if (tld.length == 2 && sld in MULTI_PART_SLDS && parts.size >= 3) {
        parts.takeLast(3).joinToString(".")
    } else {
        parts.takeLast(2).joinToString(".")
    }
}

@Composable
fun LogsAndSettingsScreen(
    state: FirewallUiState,
    backupFeedback: BackupFeedback?,
    pendingImport: PendingBackupImport?,
    onAddDomainRule: (String, DomainListType, ConditionScope, DomainMatchMode, String?, Boolean) -> Unit,
    onClearLogs: () -> Unit,
    onSetLogGroupingMode: (LogGroupingMode) -> Unit,
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit,
    onSetAdvancedSignatureProtection: (Boolean) -> Unit,
    onUpdateProbeConfig: (String, String, String) -> Unit,
    onExportBackup: (Uri) -> Unit,
    onImportBackupUri: (Uri) -> Unit,
    onConfirmImportBackup: () -> Unit,
    onDismissPendingImport: () -> Unit,
    onDismissBackupFeedback: () -> Unit,
    onInstallCaCert: () -> Unit,
    onExportCaCert: (Uri) -> Unit,
    onOpenVpnSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showSettings by remember { mutableStateOf(false) }
    var logFilter by remember { mutableStateOf(LogFilter.ALL) }
    var selectedEntry by remember { mutableStateOf<GroupedLogEntry?>(null) }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri != null) onExportBackup(uri)
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) onImportBackupUri(uri)
    }

    val saveCaCertLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri ->
        if (uri != null) onExportCaCert(uri)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 600.dp)
                .fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilledTonalButton(
                    onClick = { showSettings = false },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (!showSettings) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (!showSettings) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("subtab_logs")
                ) {
                    Text("יומן חיבורים", fontWeight = if (!showSettings) FontWeight.Bold else FontWeight.Normal)
                }
                FilledTonalButton(
                    onClick = { showSettings = true },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (showSettings) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (showSettings) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("subtab_settings")
                ) {
                    Text("הגדרות וזיהוי", fontWeight = if (showSettings) FontWeight.Bold else FontWeight.Normal)
                }
            }

            if (!showSettings) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        FilterChip(
                            selected = logFilter == LogFilter.ALL,
                            onClick = { logFilter = LogFilter.ALL },
                            label = { Text("הכל") }
                        )
                        FilterChip(
                            selected = logFilter == LogFilter.BLOCKED,
                            onClick = { logFilter = LogFilter.BLOCKED },
                            label = { Text("חסום") }
                        )
                        FilterChip(
                            selected = logFilter == LogFilter.ALLOWED,
                            onClick = { logFilter = LogFilter.ALLOWED },
                            label = { Text("מותר") }
                        )
                    }
                    IconButton(
                        onClick = onClearLogs,
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("clear_logs_button")
                    ) {
                        Icon(
                            imageVector = Icons.Default.DeleteSweep,
                            contentDescription = "נקה יומן",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }

                val groupingMode = state.settings.logGroupingMode
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilterChip(
                            selected = groupingMode == LogGroupingMode.FLEXIBLE,
                            onClick = { onSetLogGroupingMode(LogGroupingMode.FLEXIBLE) },
                            label = { Text("קיבוץ גמיש") },
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag("log_grouping_flexible")
                        )
                        FilterChip(
                            selected = groupingMode == LogGroupingMode.EXACT,
                            onClick = { onSetLogGroupingMode(LogGroupingMode.EXACT) },
                            label = { Text("קיבוץ מדויק") },
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag("log_grouping_exact")
                        )
                        FilterChip(
                            selected = groupingMode == LogGroupingMode.NONE,
                            onClick = { onSetLogGroupingMode(LogGroupingMode.NONE) },
                            label = { Text("ללא קיבוץ") },
                            modifier = Modifier.defaultMinSize(minHeight = 48.dp).testTag("log_grouping_none")
                        )
                    }
                    Text(
                        text = when (groupingMode) {
                            LogGroupingMode.FLEXIBLE -> "קיבוץ גמיש: מאחד תתי־דומיינים תחת דומיין בסיס אחד (למשל A.H.S תחת H.S)"
                            LogGroupingMode.EXACT -> "קיבוץ מדויק: מאחד בקשות זהות בלבד לפי כתובת מדויקת, פורט ופרוטוקול"
                            LogGroupingMode.NONE -> "ללא קיבוץ: מציג כל חיבור בנפרד בלי איחוד כפילויות"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                val filteredLogs = remember(state.logs, logFilter) {
                    when (logFilter) {
                        LogFilter.ALL -> state.logs
                        LogFilter.BLOCKED -> state.logs.filter { !it.allowed }
                        LogFilter.ALLOWED -> state.logs.filter { it.allowed }
                    }
                }

                val displayEntries = remember(filteredLogs, groupingMode) {
                    when (groupingMode) {
                        LogGroupingMode.NONE -> filteredLogs.map { log ->
                            GroupedLogEntry(
                                key = "raw_${log.id}",
                                representative = log,
                                displayTarget = "${log.domain ?: log.destinationIp}:${log.destinationPort} (${log.protocol})",
                                count = 1,
                                groupedBaseDomain = null
                            )
                        }
                        LogGroupingMode.EXACT -> {
                            filteredLogs
                                .groupBy { log ->
                                    val hostKey = log.domain?.lowercase() ?: log.destinationIp
                                    "${log.packageName}|$hostKey|${log.destinationPort}|${log.protocol}|${log.allowed}"
                                }
                                .map { (groupKey, items) ->
                                    val rep = items.first()
                                    GroupedLogEntry(
                                        key = "exact_${rep.id}_${groupKey.hashCode()}",
                                        representative = rep,
                                        displayTarget = "${rep.domain ?: rep.destinationIp}:${rep.destinationPort} (${rep.protocol})",
                                        count = items.size,
                                        groupedBaseDomain = null
                                    )
                                }
                        }
                        LogGroupingMode.FLEXIBLE -> {
                            filteredLogs
                                .groupBy { log ->
                                    val base = extractBaseDomainOrIp(log.domain, log.destinationIp)
                                    "${log.packageName}|$base|${log.allowed}"
                                }
                                .map { (groupKey, items) ->
                                    val rep = items.first()
                                    val baseTarget = extractBaseDomainOrIp(rep.domain, rep.destinationIp)
                                    val distinctHosts = items.map { (it.domain ?: it.destinationIp).lowercase() }.distinct()
                                    val summaryTarget = when {
                                        distinctHosts.size > 1 -> "$baseTarget (${distinctHosts.size} כתובות שונות)"
                                        rep.domain != null && rep.domain.lowercase() != baseTarget -> "$baseTarget · ${rep.domain}"
                                        else -> "${rep.domain ?: rep.destinationIp}:${rep.destinationPort} (${rep.protocol})"
                                    }
                                    GroupedLogEntry(
                                        key = "flex_${rep.id}_${groupKey.hashCode()}",
                                        representative = rep,
                                        displayTarget = summaryTarget,
                                        count = items.size,
                                        groupedBaseDomain = if (!rep.domain.isNullOrBlank()) baseTarget else null
                                    )
                                }
                        }
                    }
                }

                if (displayEntries.isEmpty()) {
                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.ReceiptLong,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(44.dp)
                            )
                            Text(
                                text = "עדיין לא נרשמה תעבורה",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "כשה-VPN פעיל באפליקציית ה-VPN, בקשות רשת יופיעו כאן ותוכל לאשר או לחסום כתובות בלחיצה.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                        contentPadding = PaddingValues(bottom = 16.dp),
                        modifier = Modifier.fillMaxSize()
                    ) {
                        items(displayEntries, key = { it.key }) { entry ->
                            LogRowCard(entry = entry, onClick = { selectedEntry = entry })
                        }
                    }
                }
            } else {
                SettingsContent(
                    state = state,
                    backupFeedback = backupFeedback,
                    onSetLoggingEnabled = onSetLoggingEnabled,
                    onSetAutoProbe = onSetAutoProbe,
                    onSetAdvancedSignatureProtection = onSetAdvancedSignatureProtection,
                    onUpdateProbeConfig = onUpdateProbeConfig,
                    onRequestExport = {
                        val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
                        exportLauncher.launch("netwall-backup-$stamp.json")
                    },
                    onRequestImport = {
                        importLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
                    },
                    onDismissBackupFeedback = onDismissBackupFeedback,
                    onInstallCaCert = onInstallCaCert,
                    onSaveCaCert = { saveCaCertLauncher.launch("netwall-ca.crt") },
                    onOpenVpnSettings = onOpenVpnSettings,
                    onOpenBatterySettings = onOpenBatterySettings
                )
            }
        }
    }

    pendingImport?.let { pending ->
        AlertDialog(
            onDismissRequest = onDismissPendingImport,
            title = { Text("שחזור הגדרות מגיבוי") },
            text = {
                Text(
                    text = "בקובץ הגיבוי נמצאו ${pending.appRulesCount} חוקי אפליקציות ו־${pending.domainRulesCount} חוקי כתובות.\nשחזור הגיבוי יחליף את ההגדרות והחוקים הנוכחיים.",
                    style = MaterialTheme.typography.bodyMedium
                )
            },
            confirmButton = {
                Button(
                    onClick = onConfirmImportBackup,
                    modifier = Modifier
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("confirm_import_backup_button")
                ) {
                    Text("שחזר והחלף")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = onDismissPendingImport,
                    modifier = Modifier.defaultMinSize(minHeight = 48.dp)
                ) {
                    Text("ביטול")
                }
            }
        )
    }

    selectedEntry?.let { entry ->
        val log = entry.representative
        val host = log.domain ?: log.destinationIp
        val baseOption = entry.groupedBaseDomain?.takeIf { !log.domain.isNullOrBlank() && it != log.domain.lowercase() }
        var useBaseDomain by remember(entry.key) { mutableStateOf(baseOption != null) }
        var selectedRuleMatchMode by remember(entry.key) { mutableStateOf(DomainMatchMode.FLEXIBLE) }
        var selectedIncludeSubpaths by remember(entry.key) { mutableStateOf(true) }
        val targetDomainForRule = if (useBaseDomain && baseOption != null) baseOption else log.domain
        val hasPathTarget = remember(targetDomainForRule) {
            targetDomainForRule != null && inputContainsUrlPath(targetDomainForRule)
        }

        AlertDialog(
            onDismissRequest = { selectedEntry = null },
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
                    Text("פרוטוקול: ${log.protocol} · ${log.transport.hebrewLabel()} · ${log.provider.hebrewLabel()}", style = MaterialTheme.typography.bodySmall)
                    Text("סיבה: ${log.reason}", style = MaterialTheme.typography.bodySmall)
                    if (!targetDomainForRule.isNullOrBlank()) {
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
                            selected = selectedRuleMatchMode,
                            onSelect = { selectedRuleMatchMode = it },
                            modifier = Modifier.fillMaxWidth(),
                            testTagPrefix = "log_dialog_match_mode"
                        )
                        Text(
                            text = selectedRuleMatchMode.hebrewDescription(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (hasPathTarget) {
                            SubpathMatchToggle(
                                includeSubpaths = selectedIncludeSubpaths,
                                onSelect = { selectedIncludeSubpaths = it },
                                modifier = Modifier.fillMaxWidth(),
                                testTagPrefix = "log_dialog_subpath_mode"
                            )
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Button(
                                onClick = {
                                    onAddDomainRule(
                                        targetDomainForRule,
                                        DomainListType.BLACKLIST,
                                        ConditionScope.ALWAYS,
                                        selectedRuleMatchMode,
                                        log.packageName,
                                        selectedIncludeSubpaths
                                    )
                                    selectedEntry = null
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("חסום לאפליקציה", maxLines = 1)
                            }
                            Button(
                                onClick = {
                                    onAddDomainRule(
                                        targetDomainForRule,
                                        DomainListType.WHITELIST,
                                        ConditionScope.ALWAYS,
                                        selectedRuleMatchMode,
                                        log.packageName,
                                        selectedIncludeSubpaths
                                    )
                                    selectedEntry = null
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("התר לאפליקציה", maxLines = 1)
                            }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            OutlinedButton(
                                onClick = {
                                    onAddDomainRule(
                                        targetDomainForRule,
                                        DomainListType.BLACKLIST,
                                        ConditionScope.ALWAYS,
                                        selectedRuleMatchMode,
                                        null,
                                        selectedIncludeSubpaths
                                    )
                                    selectedEntry = null
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("חסום גלובלית", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = {
                                    onAddDomainRule(
                                        targetDomainForRule,
                                        DomainListType.WHITELIST,
                                        ConditionScope.ALWAYS,
                                        selectedRuleMatchMode,
                                        null,
                                        selectedIncludeSubpaths
                                    )
                                    selectedEntry = null
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("התר גלובלית", maxLines = 1)
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { selectedEntry = null }) { Text("סגור") }
            }
        )
    }
}

@Composable
private fun LogRowCard(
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

@Composable
private fun SettingsContent(
    state: FirewallUiState,
    backupFeedback: BackupFeedback?,
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit,
    onSetAdvancedSignatureProtection: (Boolean) -> Unit,
    onUpdateProbeConfig: (String, String, String) -> Unit,
    onRequestExport: () -> Unit,
    onRequestImport: () -> Unit,
    onDismissBackupFeedback: () -> Unit,
    onInstallCaCert: () -> Unit,
    onSaveCaCert: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit
) {
    var netfreeUrl by remember(state.settings.netfreeProbeUrl) { mutableStateOf(state.settings.netfreeProbeUrl) }
    var etrogHost by remember(state.settings.etrogProbeHost) { mutableStateOf(state.settings.etrogProbeHost) }
    var etrogKeywords by remember(state.settings.etrogKeywords) { mutableStateOf(state.settings.etrogKeywords) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("גיבוי ושחזור הגדרות", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "שמור את כל ההגדרות, חוקי האפליקציות ורשימות הכתובות לקובץ JSON, או שחזר מקובץ קיים.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (backupFeedback != null) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(
                                if (backupFeedback.isSuccess) MaterialTheme.colorScheme.primaryContainer
                                else MaterialTheme.colorScheme.errorContainer
                            )
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = backupFeedback.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (backupFeedback.isSuccess) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(
                            onClick = onDismissBackupFeedback,
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "סגור הודעה",
                                tint = if (backupFeedback.isSuccess) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onRequestExport,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("export_backup_button")
                    ) {
                        Icon(Icons.Default.UploadFile, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("ייצוא לקובץ", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = onRequestImport,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("import_backup_button")
                    ) {
                        Icon(Icons.Default.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("ייבוא מקובץ", maxLines = 1)
                    }
                }
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Security,
                            contentDescription = null,
                            tint = if (state.networkContext.localCaInstalled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(18.dp)
                        )
                        Text("תעודת אבטחה לסינון נתיב (URL)", style = MaterialTheme.typography.titleMedium)
                    }
                    StatusPill(
                        text = if (state.networkContext.localCaInstalled) "מותקנת ✓" else "לא מותקנת",
                        color = if (state.networkContext.localCaInstalled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary
                    )
                }
                Text(
                    text = "נדרשת אך ורק כאשר מוגדר כלל לפי נתיב מדויק ב-HTTPS (למשל S.H/GG/RR). שאר האתרים אינם מפוענחים כלל.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Button(
                        onClick = onInstallCaCert,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("install_ca_cert_settings_btn")
                    ) {
                        Text("התקן תעודה", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = onSaveCaCert,
                        modifier = Modifier
                            .weight(1f)
                            .defaultMinSize(minHeight = 48.dp)
                            .testTag("save_ca_cert_settings_btn")
                    ) {
                        Text("שמור קובץ .crt", maxLines = 1)
                    }
                }
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("הגדרות מערכת אנדרואיד 16", style = MaterialTheme.typography.titleMedium)
                OutlinedButton(
                    onClick = onOpenVpnSettings,
                    modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp)
                ) {
                    Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(8.dp))
                    Text("VPN תמידי + חסימת חיבורים ללא VPN")
                }
                OutlinedButton(
                    onClick = onOpenBatterySettings,
                    modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp)
                ) {
                    Icon(Icons.Default.BatteryChargingFull, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(8.dp))
                    Text("החרגה מחיסכון בסוללה ליציבות VPN")
                }
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("רישום תעבורה ליומן", style = MaterialTheme.typography.bodyLarge)
                    Switch(checked = state.settings.loggingEnabled, onCheckedChange = onSetLoggingEnabled)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("בדיקת נטפרי/אתרוג אוטומטית במעבר רשת", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                    Switch(checked = state.settings.autoProbeOnNetworkChange, onCheckedChange = onSetAutoProbe)
                }
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("הגנה מתקדמת — אימות חתימת אפליקציות", style = MaterialTheme.typography.titleMedium)
                        if (state.settings.advancedSignatureProtection) {
                            StatusPill(
                                text = "פעיל • ${state.protectedSignaturePackages.size} אפליקציות שמורות",
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                    Switch(
                        checked = state.settings.advancedSignatureProtection,
                        onCheckedChange = onSetAdvancedSignatureProtection,
                        modifier = Modifier.testTag("advanced_signature_protection_switch")
                    )
                }
                Text(
                    text = "רושם את החתימה הקריפטוגרפית (SHA-256) של כל אפליקציה עם הגדרות. בהתקנה מחדש עם אותה חתימה ההגדרות נשמרות; אם החתימה שונה — ההגדרות של האפליקציה מתאפסות לברירת מחדל (הכל חסום).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("התאמת בדיקות זיהוי נטפרי / אתרוג", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = netfreeUrl,
                    onValueChange = { netfreeUrl = it },
                    label = { Text("כתובת בדיקת נטפרי") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = etrogHost,
                    onValueChange = { etrogHost = it },
                    label = { Text("שרת בדיקת אתרוג/רימון") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = etrogKeywords,
                    onValueChange = { etrogKeywords = it },
                    label = { Text("מילות מפתח בתעודה/DNS לאתרוג") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = { onUpdateProbeConfig(netfreeUrl, etrogHost, etrogKeywords) },
                    modifier = Modifier.fillMaxWidth().defaultMinSize(minHeight = 48.dp)
                ) {
                    Text("שמור הגדרות זיהוי")
                }
            }
        }
        Spacer(Modifier.size(12.dp))
    }
}
