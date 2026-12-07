package com.example.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PlaylistAdd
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
import com.example.data.db.DomainRuleEntity
import com.example.data.model.ConditionScope
import com.example.data.model.DomainListType
import com.example.ui.FirewallUiState
import com.example.ui.components.StatusPill
import com.example.ui.components.hebrewLabel

@Composable
fun DomainsScreen(
    state: FirewallUiState,
    onAddDomainRule: (String, DomainListType, ConditionScope, String?) -> Unit,
    onAddDomainsBulk: (String, DomainListType, ConditionScope) -> Unit,
    onToggleDomainRule: (Long, Boolean) -> Unit,
    onDeleteDomainRule: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    var selectedListType by remember { mutableStateOf(DomainListType.WHITELIST) }
    var selectedScope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var domainInput by remember { mutableStateOf("") }
    var showBulkDialog by remember { mutableStateOf(false) }

    val filteredRules = remember(state.domainRules, selectedListType) {
        state.domainRules.filter { it.listType == selectedListType }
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
            // Whitelist vs Blacklist Switcher
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val isWhite = selectedListType == DomainListType.WHITELIST
                FilledTonalButton(
                    onClick = { selectedListType = DomainListType.WHITELIST },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (isWhite) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (isWhite) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("tab_whitelist")
                ) {
                    Text(
                        text = "רשימה לבנה (${state.domainRules.count { it.listType == DomainListType.WHITELIST }})",
                        fontWeight = if (isWhite) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1
                    )
                }
                FilledTonalButton(
                    onClick = { selectedListType = DomainListType.BLACKLIST },
                    colors = ButtonDefaults.filledTonalButtonColors(
                        containerColor = if (!isWhite) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.surface,
                        contentColor = if (!isWhite) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                    ),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("tab_blacklist")
                ) {
                    Text(
                        text = "רשימה שחורה (${state.domainRules.count { it.listType == DomainListType.BLACKLIST }})",
                        fontWeight = if (!isWhite) FontWeight.Bold else FontWeight.Normal,
                        maxLines = 1
                    )
                }
            }

            // Add domain input + bulk button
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
                            onAddDomainRule(domainInput, selectedListType, selectedScope, null)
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
                        imageVector = Icons.Default.PlaylistAdd,
                        contentDescription = "ייבוא רשימת כתובות",
                        tint = MaterialTheme.colorScheme.onSurface
                    )
                }
            }

            // Condition scope selector chips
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
                            text = "הוסף דומיין כמו example.com או *.google.com ובחר תנאי רשת (Wi-Fi / סלולר / נטפרי / אתרוג).",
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
                        DomainRuleCard(
                            rule = rule,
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
            onDismiss = { showBulkDialog = false },
            onConfirm = { text ->
                onAddDomainsBulk(text, selectedListType, selectedScope)
                showBulkDialog = false
            }
        )
    }
}

@Composable
private fun DomainRuleCard(
    rule: DomainRuleEntity,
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
                    rule.packageName?.let { pkg ->
                        StatusPill(text = pkg.substringAfterLast('.'), color = MaterialTheme.colorScheme.secondary)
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
private fun BulkDomainDialog(
    listType: DomainListType,
    scope: ConditionScope,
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
                    "הדבק כתובת בכל שורה (תנאי: ${scope.hebrewLabel()})",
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
