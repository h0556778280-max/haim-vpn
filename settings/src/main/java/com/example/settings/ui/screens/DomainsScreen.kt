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
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.InstalledAppInfo
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.hebrewLabel

@Composable
fun DomainsScreen(
    state: FirewallUiState,
    onAddDomainRule: (String, DomainListType, ConditionScope, String?) -> Unit,
    onAddDomainsBulk: (String, DomainListType, ConditionScope, String?) -> Unit,
    onToggleDomainRule: (Long, Boolean) -> Unit,
    onDeleteDomainRule: (Long) -> Unit,
    onSetDomainMatchMode: (DomainMatchMode) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedListType by remember { mutableStateOf(DomainListType.BLACKLIST) }
    var selectedScope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var selectedTargetPkg by remember { mutableStateOf<String?>(null) }
    var showAppPicker by remember { mutableStateOf(false) }
    var domainInput by remember { mutableStateOf("") }
    var showBulkDialog by remember { mutableStateOf(false) }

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

            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    val isFlex = state.settings.domainMatchMode == DomainMatchMode.FLEXIBLE
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { onSetDomainMatchMode(DomainMatchMode.FLEXIBLE) },
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = if (isFlex) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                contentColor = if (isFlex) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                            ),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                            modifier = Modifier
                                .weight(1f)
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("domain_match_flexible")
                        ) {
                            Text(
                                text = "סינון דומיין גמיש",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = if (isFlex) FontWeight.Bold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        FilledTonalButton(
                            onClick = { onSetDomainMatchMode(DomainMatchMode.EXACT) },
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = if (!isFlex) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                                contentColor = if (!isFlex) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                            ),
                            shape = RoundedCornerShape(10.dp),
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                            modifier = Modifier
                                .weight(1f)
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("domain_match_exact")
                        ) {
                            Text(
                                text = "סינון דומיין מדויק",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = if (!isFlex) FontWeight.Bold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }
                    Text(
                        text = if (isFlex) {
                            "מצב גמיש: כלל על H.S כולל אוטומטית גם תתי־דומיינים כמו A.H.S"
                        } else {
                            "מצב מדויק: כלל על H.S חל על H.S בלבד ואינו כולל את A.H.S"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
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
                    placeholder = { Text("דוגמה: *.whatsapp.net") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("domain_input_field")
                )
                IconButton(
                    onClick = {
                        if (domainInput.isNotBlank()) {
                            onAddDomainRule(domainInput, selectedListType, selectedScope, selectedTargetPkg)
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
            targetLabel = selectedTargetLabel,
            onDismiss = { showBulkDialog = false },
            onConfirm = { text ->
                onAddDomainsBulk(text, selectedListType, selectedScope, selectedTargetPkg)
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

@Composable
private fun DomainRuleCard(
    rule: DomainRuleEntity,
    appLabel: String?,
    onToggle: (Boolean) -> Unit,
    onDelete: () -> Unit
) {
    val accent = if (rule.listType == DomainListType.WHITELIST) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.error
    }

    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = rule.pattern,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    StatusPill(text = rule.scope.hebrewLabel(), color = accent)
                    if (appLabel != null) {
                        StatusPill(text = appLabel, color = MaterialTheme.colorScheme.secondary)
                    } else {
                        StatusPill(text = "גלובלי", color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            Switch(
                checked = rule.enabled,
                onCheckedChange = onToggle
            )
            IconButton(
                onClick = onDelete,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Default.Delete,
                    contentDescription = "מחק ${rule.pattern}",
                    tint = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}

@Composable
private fun AppTargetPickerDialog(
    apps: List<InstalledAppInfo>,
    selectedPkg: String?,
    onSelect: (String?) -> Unit,
    onDismiss: () -> Unit
) {
    var query by remember { mutableStateOf("") }
    val filtered = remember(apps, query) {
        if (query.isBlank()) apps
        else {
            val q = query.trim().lowercase()
            apps.filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("בחר אפליקציה לשיוך") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("חיפוש אפליקציה...") },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 280.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    item {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(
                                    if (selectedPkg == null) MaterialTheme.colorScheme.primaryContainer
                                    else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
                                )
                                .clickable { onSelect(null) }
                                .padding(horizontal = 12.dp, vertical = 10.dp)
                        ) {
                            Text("גלובלי (כל האפליקציות)", fontWeight = FontWeight.Bold)
                        }
                    }
                    items(filtered, key = { it.packageName }) { app ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .background(
                                    if (selectedPkg == app.packageName) MaterialTheme.colorScheme.primaryContainer
                                    else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
                                )
                                .clickable { onSelect(app.packageName) }
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, maxLines = 1, overflow = TextOverflow.Ellipsis, fontWeight = FontWeight.Medium)
                                Text(
                                    app.packageName,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("סגור") }
        }
    )
}

@Composable
private fun BulkDomainDialog(
    listType: DomainListType,
    scope: ConditionScope,
    targetLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var bulkText by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (listType == DomainListType.WHITELIST) "ייבוא לרשימה לבנה" else "ייבוא לרשימה שחורה"
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "שיוך: $targetLabel · תנאי: ${scope.hebrewLabel()}",
                    style = MaterialTheme.typography.bodySmall
                )
                OutlinedTextField(
                    value = bulkText,
                    onValueChange = { bulkText = it },
                    placeholder = { Text("example.com\n*.gov.il\napi.mybank.co.il") },
                    minLines = 5,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(bulkText) },
                enabled = bulkText.isNotBlank()
            ) {
                Text("ייבא")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("ביטול")
            }
        }
    )
}
