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

// Rule card and dialogs used by the domains screen.

@Composable
internal fun DomainRuleCard(
    rule: DomainRuleEntity,
    appLabel: String?,
    onToggle: (Boolean) -> Unit,
    onChangeMatchMode: (DomainMatchMode) -> Unit,
    onChangeIncludeSubpaths: (Boolean) -> Unit,
    onDelete: () -> Unit
) {
    val accent = if (rule.listType == DomainListType.WHITELIST) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.error
    }
    val hasPath = !rule.pathPattern.isNullOrBlank()
    val fullDisplay = rule.fullRuleDisplay()

    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = fullDisplay,
                        style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.Bold,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill(text = rule.scope.hebrewLabel(), color = accent)
                        if (hasPath) {
                            StatusPill(text = "נתיב מדויק (URL)", color = MaterialTheme.colorScheme.tertiary)
                        }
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
                        contentDescription = "מחק $fullDisplay",
                        tint = MaterialTheme.colorScheme.error
                    )
                }
            }
            DomainMatchModeToggle(
                selected = rule.matchMode,
                onSelect = onChangeMatchMode,
                modifier = Modifier.fillMaxWidth(),
                testTagPrefix = "rule_match_mode_${rule.id}"
            )
            if (hasPath) {
                SubpathMatchToggle(
                    includeSubpaths = rule.includeSubpaths,
                    onSelect = onChangeIncludeSubpaths,
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "rule_subpath_mode_${rule.id}"
                )
            }
        }
    }
}

@Composable
internal fun AppTargetPickerDialog(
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
internal fun BulkDomainDialog(
    listType: DomainListType,
    scope: ConditionScope,
    initialMatchMode: DomainMatchMode,
    initialIncludeSubpaths: Boolean,
    targetLabel: String,
    onDismiss: () -> Unit,
    onConfirm: (String, DomainMatchMode, Boolean) -> Unit
) {
    var bulkText by remember { mutableStateOf("") }
    var bulkMatchMode by remember(initialMatchMode) { mutableStateOf(initialMatchMode) }
    var bulkIncludeSubpaths by remember(initialIncludeSubpaths) { mutableStateOf(initialIncludeSubpaths) }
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
                DomainMatchModeToggle(
                    selected = bulkMatchMode,
                    onSelect = { bulkMatchMode = it },
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "bulk_match_mode"
                )
                Text(
                    text = bulkMatchMode.hebrewDescription(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (inputContainsUrlPath(bulkText)) {
                    SubpathMatchToggle(
                        includeSubpaths = bulkIncludeSubpaths,
                        onSelect = { bulkIncludeSubpaths = it },
                        modifier = Modifier.fillMaxWidth(),
                        testTagPrefix = "bulk_subpath_mode"
                    )
                }
                OutlinedTextField(
                    value = bulkText,
                    onValueChange = { bulkText = it },
                    placeholder = { Text("example.com\n*.gov.il\ns.h/gg/rr") },
                    textStyle = TextStyle(textDirection = TextDirection.Ltr),
                    minLines = 5,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onConfirm(bulkText, bulkMatchMode, bulkIncludeSubpaths) },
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
