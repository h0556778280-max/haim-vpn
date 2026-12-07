package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BatteryChargingFull
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.outlined.ReceiptLong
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.db.ConnectionLogEntity
import com.example.data.model.ConditionScope
import com.example.data.model.DomainListType
import com.example.ui.FirewallUiState
import com.example.ui.components.StatusPill
import com.example.ui.components.formatTimeOnly
import com.example.ui.components.hebrewLabel

private enum class LogFilter { ALL, BLOCKED, ALLOWED }

@Composable
fun LogsAndSettingsScreen(
    state: FirewallUiState,
    onAddDomainRule: (String, DomainListType, ConditionScope, String?) -> Unit,
    onClearLogs: () -> Unit,
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit,
    onUpdateProbeConfig: (String, String, String) -> Unit,
    onOpenVpnSettings: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    var showSettings by remember { mutableStateOf(false) }
    var logFilter by remember { mutableStateOf(LogFilter.ALL) }
    var selectedLog by remember { mutableStateOf<ConnectionLogEntity?>(null) }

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

                val filteredLogs = remember(state.logs, logFilter) {
                    when (logFilter) {
                        LogFilter.ALL -> state.logs
                        LogFilter.BLOCKED -> state.logs.filter { !it.allowed }
                        LogFilter.ALLOWED -> state.logs.filter { it.allowed }
                    }
                }

                if (filteredLogs.isEmpty()) {
                    Box(
                        modifier = Modifier.fillMaxSize(),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.ReceiptLong,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.size(44.dp)
                            )
                            Text(
                                text = "עדיין לא נרשמה תעבורה",
                                style = MaterialTheme.typography.titleMedium
                            )
                            Text(
                                text = "כשה-VPN פעיל, בקשות רשת יופיעו כאן ותוכל לאשר או לחסום כתובות בלחיצה.",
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
                        items(filteredLogs, key = { it.id }) { log ->
                            LogRowCard(log = log, onClick = { selectedLog = log })
                        }
                    }
                }
            } else {
                SettingsContent(
                    state = state,
                    onSetLoggingEnabled = onSetLoggingEnabled,
                    onSetAutoProbe = onSetAutoProbe,
                    onUpdateProbeConfig = onUpdateProbeConfig,
                    onOpenVpnSettings = onOpenVpnSettings,
                    onOpenBatterySettings = onOpenBatterySettings
                )
            }
        }
    }

    selectedLog?.let { log ->
        val host = log.domain ?: log.destinationIp
        AlertDialog(
            onDismissRequest = { selectedLog = null },
            title = { Text(log.appLabel) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("יעד: $host:${log.destinationPort}", style = MaterialTheme.typography.labelSmall)
                    Text("פרוטוקול: ${log.protocol} · ${log.transport.hebrewLabel()} · ${log.provider.hebrewLabel()}", style = MaterialTheme.typography.bodySmall)
                    Text("סיבה: ${log.reason}", style = MaterialTheme.typography.bodySmall)
                    if (!log.domain.isNullOrBlank()) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Button(
                                onClick = {
                                    onAddDomainRule(log.domain, DomainListType.BLACKLIST, ConditionScope.ALWAYS, log.packageName)
                                    selectedLog = null
                                },
                                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("חסום לאפליקציה", maxLines = 1)
                            }
                            Button(
                                onClick = {
                                    onAddDomainRule(log.domain, DomainListType.WHITELIST, ConditionScope.ALWAYS, log.packageName)
                                    selectedLog = null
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
                                    onAddDomainRule(log.domain, DomainListType.BLACKLIST, ConditionScope.ALWAYS, null)
                                    selectedLog = null
                                },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("חסום גלובלית", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = {
                                    onAddDomainRule(log.domain, DomainListType.WHITELIST, ConditionScope.ALWAYS, null)
                                    selectedLog = null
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
                TextButton(onClick = { selectedLog = null }) { Text("סגור") }
            }
        )
    }
}

@Composable
private fun LogRowCard(
    log: ConnectionLogEntity,
    onClick: () -> Unit
) {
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
                StatusPill(
                    text = if (log.allowed) "מותר" else "חסום",
                    color = statusColor
                )
            }
            Text(
                text = "${log.domain ?: log.destinationIp}:${log.destinationPort} (${log.protocol})",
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
    onSetLoggingEnabled: (Boolean) -> Unit,
    onSetAutoProbe: (Boolean) -> Unit,
    onUpdateProbeConfig: (String, String, String) -> Unit,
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
        Spacer(Modifier.height(12.dp))
    }
}
