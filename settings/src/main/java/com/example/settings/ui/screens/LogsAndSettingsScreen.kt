package com.example.settings.ui.screens

import android.net.Uri
import com.example.settings.ui.components.screenPadding
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.LogGroupingMode
import com.example.settings.ui.logs.GroupedLogEntry
import com.example.settings.ui.logs.LogGrouping
import com.example.settings.ui.BackupFeedback
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.PendingBackupImport
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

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
    var appFilter by remember { mutableStateOf<String?>(null) }
    var selectedEntry by remember { mutableStateOf<GroupedLogEntry?>(null) }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json")
    ) { uri -> if (uri != null) onExportBackup(uri) }
    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri -> if (uri != null) onImportBackupUri(uri) }
    val saveCaCertLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri -> if (uri != null) onExportCaCert(uri) }

    val groupingMode = state.settings.logGroupingMode
    val logApps = remember(state.logs) { state.logs.distinctApps() }
    val displayEntries = remember(state.logs, logFilter, appFilter, groupingMode) {
        LogGrouping.group(logFilter.apply(state.logs.forApp(appFilter)), groupingMode)
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = screenPadding(), vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 600.dp)
                .fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            LogsSubTabs(showSettings) { showSettings = it }

            if (showSettings) {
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
                    onRequestImport = { importLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    onDismissBackupFeedback = onDismissBackupFeedback,
                    onInstallCaCert = onInstallCaCert,
                    onSaveCaCert = { saveCaCertLauncher.launch("netwall-ca.crt") },
                    onOpenVpnSettings = onOpenVpnSettings,
                    onOpenBatterySettings = onOpenBatterySettings
                )
            } else {
                LogToolbar(logFilter, { logFilter = it }, onClearLogs)
                AppLogFilterButton(logApps, appFilter) { appFilter = it }
                LogGroupingSelector(groupingMode, onSetLogGroupingMode)
                if (displayEntries.isEmpty()) {
                    EmptyLogs()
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
            }
        }
    }

    pendingImport?.let { ImportConfirmDialog(it, onConfirmImportBackup, onDismissPendingImport) }
    selectedEntry?.let { entry ->
        LogEntryDialog(entry, onAddDomainRule) { selectedEntry = null }
    }
}
