package com.example.settings.ui.screens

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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.PlaylistAdd
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.outlined.Language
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
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.filled.Security
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.InstalledAppInfo
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.fullRuleDisplay
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel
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
    var selectedListType by remember { mutableStateOf(DomainListType.BLACKLIST) }
    var selectedScope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var selectedMatchMode by remember { mutableStateOf(DomainMatchMode.FLEXIBLE) }
    var selectedIncludeSubpaths by remember { mutableStateOf(true) }
    var selectedTargetPkg by remember { mutableStateOf<String?>(null) }
    var showAppPicker by remember { mutableStateOf(false) }
    var domainInput by remember { mutableStateOf("") }
    var showBulkDialog by remember { mutableStateOf(false) }
    val hasPathInput = remember(domainInput) { inputContainsUrlPath(domainInput) }
    val hasActivePathRules = remember(state.domainRules) {
        state.domainRules.any { it.enabled && !it.pathPattern.isNullOrBlank() }
    }
    val saveCaCertLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-x509-ca-cert")
    ) { uri ->
        if (uri != null) onExportCaCert(uri)
    }

    val appLabelsByPkg = remember(state.apps) {
        state.apps.associate { it.app.packageName to it.app.label }
    }

    val filteredRules = remember(state.domainRules, selectedListType, selectedTargetPkg) {
        state.domainRules.filter { rule ->
            rule.listType == selectedListType &&
                (selectedTargetPkg == null || rule.packageName == selectedTargetPkg)
        }
    }

    val selectedTargetLabel = selectedTargetPkg?.let { pkg ->
        appLabelsByPkg[pkg] ?: pkg
    } ?: "גלובלי (כל האפליקציות)"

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
                val isBlack = selectedListType == DomainListType.BLACKLIST
                FilledTonalButton(
                    onClick = { selectedListType = DomainListType.BLACKLIST },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (isBlack) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (isBlack) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("tab_blacklist")
                ) {
                    Text(
                        text = "רשימה שחורה (${state.domainRules.count { it.listType == DomainListType.BLACKLIST }})",
                        fontWeight = if (isBlack) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1
                    )
                }
                FilledTonalButton(
                    onClick = { selectedListType = DomainListType.WHITELIST },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (!isBlack) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (!isBlack) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("tab_whitelist")
                ) {
                    Text(
                        text = "רשימה לבנה (${state.domainRules.count { it.listType == DomainListType.WHITELIST }})",
                        fontWeight = if (!isBlack) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1
                    )
                }
            }

            OutlinedButton(
                onClick = { showAppPicker = true },
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 46.dp)
                    .testTag("domain_target_app_btn")
            ) {
                Icon(Icons.Default.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text(
                    text = "שיוך: $selectedTargetLabel",
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    placeholder = { Text("דוגמה: *.whatsapp.net או s.h/gg/rr") },
                    textStyle = TextStyle(textDirection = TextDirection.Ltr),
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("domain_input_field")
                )
                IconButton(
                    onClick = {
                        if (domainInput.isNotBlank()) {
                            onAddDomainRule(
                                domainInput,
                                selectedListType,
                                selectedScope,
                                selectedMatchMode,
                                selectedTargetPkg,
                                selectedIncludeSubpaths
                            )
                            domainInput = ""
                        }
                    },
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary)
                        .testTag("add_domain_button")
                ) {
                    Icon(
                        imageVector = Icons.Default.Add,
                        contentDescription = "הוסף כתובת",
                        tint = MaterialTheme.colorScheme.onPrimary
                    )
                }
                IconButton(
                    onClick = { showBulkDialog = true },
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant)
                        .testTag("bulk_import_button")
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.PlaylistAdd,
                        contentDescription = "ייבוא רשימת כתובות",
                        tint = MaterialTheme.colorScheme.onSurface
                    )
                }
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                DomainMatchModeToggle(
                    selected = selectedMatchMode,
                    onSelect = { selectedMatchMode = it },
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "new_domain_match_mode"
                )
                Text(
                    text = selectedMatchMode.hebrewDescription(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (hasPathInput) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    SubpathMatchToggle(
                        includeSubpaths = selectedIncludeSubpaths,
                        onSelect = { selectedIncludeSubpaths = it },
                        modifier = Modifier.fillMaxWidth(),
                        testTagPrefix = "new_domain_subpath_mode"
                    )
                    Text(
                        text = if (selectedIncludeSubpaths) {
                            "סינון נתיב (URL): יחול על הנתיב המדויק וגם על כל הכתובות שמתחתיו (למשל /GG/RR/...)"
                        } else {
                            "סינון נתיב (URL): יחול על הנתיב המדויק בלבד ללא כתובות המשך מתחתיו"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                    Text(
                        text = "שים לב: כדי לאכוף כלל נתיב הדומיין מפוענח בכל פורט. אם לא ניתן לפענח " +
                            "(אפליקציה שדוחה את התעודה, תעודה לא מותקנת או פרוטוקול שאינו HTTP/HTTPS) " +
                            "ייחסם כל הדומיין, כולל כתובות אחרות שלו.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.error,
                        modifier = Modifier.testTag("path_rule_block_warning")
                    )
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ConditionScope.entries.forEach { scope ->
                    FilterChip(
                        selected = selectedScope == scope,
                        onClick = { selectedScope = scope },
                        label = { Text(scope.hebrewLabel()) },
                        modifier = Modifier.testTag("scope_chip_${scope.name.lowercase()}")
                    )
                }
            }

            if (hasActivePathRules && !state.networkContext.localCaInstalled) {
                Card(
                    shape = RoundedCornerShape(14.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Default.Security,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = "נדרשת תעודת אבטחה לבדיקת נתיב ב-HTTPS",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                fontWeight = FontWeight.Bold
                            )
                        }
                        Text(
                            text = "הסינון מפענח רק את הדומיינים עם כלל נתיב (לא דומיינים אחרים). יש להתקין את תעודת NetWall במכשיר.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSecondaryContainer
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
                                    .testTag("install_ca_cert_banner_btn")
                            ) {
                                Text("התקן תעודה", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = { saveCaCertLauncher.launch("netwall-ca.crt") },
                                modifier = Modifier
                                    .weight(1f)
                                    .defaultMinSize(minHeight = 48.dp)
                                    .testTag("save_ca_cert_banner_btn")
                            ) {
                                Text("שמור .crt", maxLines = 1)
                            }
                        }
                    }
                }
            }

            if (filteredRules.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(24.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Language,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(44.dp)
                        )
                        Text(
                            text = if (selectedListType == DomainListType.WHITELIST) {
                                "אין כתובות ברשימה הלבנה"
                            } else {
                                "אין כתובות ברשימה השחורה"
                            },
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = "בחר 'גלובלי' או אפליקציה מסוימת למעלה, והוסף כתובת לחסימה או התרה.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(filteredRules, key = { it.id }) { rule ->
                        val appLabel = rule.packageName?.let { appLabelsByPkg[it] ?: it.substringAfterLast('.') }
                        DomainRuleCard(
                            rule = rule,
                            appLabel = appLabel,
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
            listType = selectedListType,
            scope = selectedScope,
            initialMatchMode = selectedMatchMode,
            initialIncludeSubpaths = selectedIncludeSubpaths,
            targetLabel = selectedTargetLabel,
            onDismiss = { showBulkDialog = false },
            onConfirm = { text, mode, inc ->
                onAddDomainsBulk(text, selectedListType, selectedScope, mode, selectedTargetPkg, inc)
                showBulkDialog = false
            }
        )
    }

    if (showAppPicker) {
        AppTargetPickerDialog(
            apps = state.apps.map { it.app },
            selectedPkg = selectedTargetPkg,
            onSelect = { pkg ->
                selectedTargetPkg = pkg
                showAppPicker = false
            },
            onDismiss = { showAppPicker = false }
        )
    }
}
