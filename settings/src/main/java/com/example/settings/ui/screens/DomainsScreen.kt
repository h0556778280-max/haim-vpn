package com.example.settings.ui.screens

import androidx.compose.foundation.layout.Arrangement
import com.example.settings.ui.components.screenPadding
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
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.inputContainsUrlPath

@Composable
fun DomainsScreen(
    state: FirewallUiState,
    onAddDomainRule: (String, DomainListType, ConditionScope, DomainMatchMode, String?, Boolean) -> Unit,
    onAddDomainsBulk: (String, DomainListType, ConditionScope, DomainMatchMode, String?, Boolean) -> Unit,
    onToggleDomainRule: (Long, Boolean) -> Unit,
    onSetDomainRuleMatchMode: (Long, DomainMatchMode) -> Unit,
    onSetDomainRuleIncludeSubpaths: (Long, Boolean) -> Unit,
    onDeleteDomainRule: (Long) -> Unit,
    onInstallCaCert: () -> Unit,
    onExportCaCert: (Uri) -> Unit,
    modifier: Modifier = Modifier
) {
    var listType by remember { mutableStateOf(DomainListType.BLACKLIST) }
    var scope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var matchMode by remember { mutableStateOf(DomainMatchMode.FLEXIBLE) }
    var includeSubpaths by remember { mutableStateOf(true) }
    var targetPkg by remember { mutableStateOf<String?>(null) }
    var showAppPicker by remember { mutableStateOf(false) }
    var showBulkDialog by remember { mutableStateOf(false) }
    var input by remember { mutableStateOf("") }

    val hasPathInput = remember(input) { inputContainsUrlPath(input) }
    val hasActivePathRules = remember(state.domainRules) {
        state.domainRules.any { it.enabled && !it.pathPattern.isNullOrBlank() }
    }
    val saveCaCert = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri -> if (uri != null) onExportCaCert(uri) }

    val labelsByPkg = remember(state.apps) { state.apps.associate { it.app.packageName to it.app.label } }
    val visibleRules = remember(state.domainRules, listType, targetPkg) {
        state.domainRules.filter { it.listType == listType && (targetPkg == null || it.packageName == targetPkg) }
    }
    val targetLabel = targetPkg?.let { labelsByPkg[it] ?: it } ?: "גלובלי (כל האפליקציות)"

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
            ListTypeTabs(
                selected = listType,
                blackCount = state.domainRules.count { it.listType == DomainListType.BLACKLIST },
                whiteCount = state.domainRules.count { it.listType == DomainListType.WHITELIST },
                onSelect = { listType = it }
            )
            TargetAppButton(targetLabel) { showAppPicker = true }
            DomainInputRow(
                input = input,
                onInputChange = { input = it },
                onAdd = {
                    if (input.isNotBlank()) {
                        onAddDomainRule(input, listType, scope, matchMode, targetPkg, includeSubpaths)
                        input = ""
                    }
                },
                onBulk = { showBulkDialog = true }
            )
            NewRuleOptions(
                matchMode = matchMode,
                onMatchMode = { matchMode = it },
                showSubpathOption = hasPathInput,
                includeSubpaths = includeSubpaths,
                onIncludeSubpaths = { includeSubpaths = it },
                scope = scope,
                onScope = { scope = it }
            )
            if (hasActivePathRules && !state.networkContext.localCaInstalled) {
                CaCertBanner(onInstall = onInstallCaCert, onSaveFile = { saveCaCert.launch("netwall-ca.crt") })
            }

            if (visibleRules.isEmpty()) {
                EmptyDomainList(listType)
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(visibleRules, key = { it.id }) { rule ->
                        DomainRuleCard(
                            rule = rule,
                            appLabel = rule.packageName?.let { labelsByPkg[it] ?: it.substringAfterLast('.') },
                            onToggle = { enabled -> onToggleDomainRule(rule.id, enabled) },
                            onChangeMatchMode = { mode -> onSetDomainRuleMatchMode(rule.id, mode) },
                            onChangeIncludeSubpaths = { inc -> onSetDomainRuleIncludeSubpaths(rule.id, inc) },
                            onDelete = { onDeleteDomainRule(rule.id) }
                        )
                    }
                }
            }
        }
    }

    if (showBulkDialog) {
        BulkDomainDialog(
            listType = listType,
            scope = scope,
            initialMatchMode = matchMode,
            initialIncludeSubpaths = includeSubpaths,
            targetLabel = targetLabel,
            onDismiss = { showBulkDialog = false },
            onConfirm = { text, mode, inc ->
                onAddDomainsBulk(text, listType, scope, mode, targetPkg, inc)
                showBulkDialog = false
            }
        )
    }
    if (showAppPicker) {
        AppTargetPickerDialog(
            apps = state.apps.map { it.app },
            selectedPkg = targetPkg,
            onSelect = { pkg ->
                targetPkg = pkg
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false }
        )
    }
}
