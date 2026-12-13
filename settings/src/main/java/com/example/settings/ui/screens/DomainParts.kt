package com.example.settings.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.InstalledAppInfo
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.fullRuleDisplay
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel
import com.example.settings.ui.components.inputContainsUrlPath

import com.example.settings.ui.components.SectionCard
import com.example.settings.ui.components.HintText
import androidx.compose.foundation.layout.RowScope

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
    val hasPath = !rule.pathPattern.isNullOrBlank()
    val fullDisplay = rule.fullRuleDisplay()

    SectionCard(corner = 14.dp, spacing = 8.dp, padding = 12.dp) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = fullDisplay,
                    style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                    fontWeight = FontWeight.Bold,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                RulePills(rule, hasPath, appLabel)
            }
            Switch(checked = rule.enabled, onCheckedChange = onToggle)
            IconButton(onClick = onDelete, modifier = Modifier.size(48.dp)) {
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

@Composable
private fun RulePills(rule: DomainRuleEntity, hasPath: Boolean, appLabel: String?) {
    val accent = if (rule.listType == DomainListType.WHITELIST) {
        MaterialTheme.colorScheme.primary
    } else {
        MaterialTheme.colorScheme.error
    }
    Row(
        modifier = Modifier.horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        StatusPill(text = rule.scope.hebrewLabel(), color = accent)
        if (hasPath) StatusPill(text = "נתיב מדויק (URL)", color = MaterialTheme.colorScheme.tertiary)
        if (appLabel != null) {
            StatusPill(text = appLabel, color = MaterialTheme.colorScheme.secondary)
        } else {
            StatusPill(text = "גלובלי", color = MaterialTheme.colorScheme.onSurfaceVariant)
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
    val filtered = remember(apps, query) { apps.matching(query) }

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
                    modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    item {
                        PickerRow(selected = selectedPkg == null, vertical = 10.dp, onClick = { onSelect(null) }) {
                            Text("גלובלי (כל האפליקציות)", fontWeight = FontWeight.Bold)
                        }
                    }
                    items(filtered, key = { it.packageName }) { app ->
                        PickerRow(
                            selected = selectedPkg == app.packageName,
                            vertical = 8.dp,
                            onClick = { onSelect(app.packageName) }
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
        confirmButton = { TextButton(onClick = onDismiss) { Text("סגור") } }
    )
}

/** Case-insensitive match on label or package name; a blank query keeps everything. */
internal fun List<InstalledAppInfo>.matching(query: String): List<InstalledAppInfo> {
    val q = query.trim().lowercase()
    if (q.isEmpty()) return this
    return filter { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
}

@Composable
private fun PickerRow(
    selected: Boolean,
    vertical: androidx.compose.ui.unit.Dp,
    onClick: () -> Unit,
    content: @Composable androidx.compose.foundation.layout.RowScope.() -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(
                if (selected) MaterialTheme.colorScheme.primaryContainer
                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f)
            )
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = vertical),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
        content = content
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
    var text by remember { mutableStateOf("") }
    var matchMode by remember(initialMatchMode) { mutableStateOf(initialMatchMode) }
    var includeSubpaths by remember(initialIncludeSubpaths) { mutableStateOf(initialIncludeSubpaths) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (listType == DomainListType.WHITELIST) "ייבוא לרשימה לבנה" else "ייבוא לרשימה שחורה") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("שיוך: $targetLabel · תנאי: ${scope.hebrewLabel()}", style = MaterialTheme.typography.bodySmall)
                DomainMatchModeToggle(
                    selected = matchMode,
                    onSelect = { matchMode = it },
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "bulk_match_mode"
                )
                HintText(matchMode.hebrewDescription(), style = MaterialTheme.typography.labelSmall)
                if (inputContainsUrlPath(text)) {
                    SubpathMatchToggle(
                        includeSubpaths = includeSubpaths,
                        onSelect = { includeSubpaths = it },
                        modifier = Modifier.fillMaxWidth(),
                        testTagPrefix = "bulk_subpath_mode"
                    )
                }
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    placeholder = { Text("example.com\n*.gov.il\ns.h/gg/rr") },
                    textStyle = TextStyle(textDirection = TextDirection.Ltr),
                    minLines = 5,
                    maxLines = 8,
                    modifier = Modifier.fillMaxWidth()
                )
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(text, matchMode, includeSubpaths) }, enabled = text.isNotBlank()) {
                Text("ייבא")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("ביטול") } }
    )
}
