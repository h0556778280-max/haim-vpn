package com.example.settings.ui.screens

import com.example.settings.ui.components.isCompactWidth
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.settings.model.AppRuleAction

@Composable
internal fun AppSearchField(query: String, onQueryChange: (String) -> Unit) {
    OutlinedTextField(
        value = query,
        onValueChange = onQueryChange,
        placeholder = { Text("חיפוש אפליקציה...") },
        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
        trailingIcon = {
            if (query.isNotEmpty()) {
                IconButton(onClick = { onQueryChange("") }) {
                    Icon(Icons.Default.Close, contentDescription = "נקה חיפוש")
                }
            }
        },
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .testTag("apps_search_input")
    )
}

@Composable
internal fun AppFilterRow(
    selected: AppFilterTab,
    onSelect: (AppFilterTab) -> Unit,
    showSystemApps: Boolean,
    onToggleShowSystemApps: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        AppFilterTab.entries.forEach { tab ->
            FilterChip(
                selected = selected == tab,
                onClick = { onSelect(tab) },
                label = { Text(tab.label) },
                modifier = Modifier.testTag("app_filter_chip_${tab.name.lowercase()}")
            )
        }
        if (selected != AppFilterTab.SYSTEM) {
            FilterChip(
                selected = showSystemApps,
                onClick = { onToggleShowSystemApps(!showSystemApps) },
                label = { Text("הצג מערכת") },
                modifier = Modifier.testTag("app_filter_chip_system")
            )
        }
    }
}

/** Bulk controls shown on the system-apps tab. */
@Composable
internal fun SystemAppsQuickActions(
    defaultSystemAction: AppRuleAction,
    onApplyToAll: (AppRuleAction) -> Unit,
    onReset: (AppRuleAction) -> Unit
) {
    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = "שליטה מהירה בכל אפליקציות המערכת (או הגדר כל אפליקציה למטה בנפרד):",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            val compact = isCompactWidth()
            BulkButtonsLayout(compact) { m ->
                BulkButton(
                    "הכל פתוח", "system_allow_all_btn",
                    ButtonDefaults.filledTonalButtonColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.primary
                    ),
                    m
                ) { onApplyToAll(AppRuleAction.ALLOW) }
                BulkButton(
                    "הכל סגור", "system_block_all_btn",
                    ButtonDefaults.filledTonalButtonColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.error
                    ),
                    m
                ) { onApplyToAll(AppRuleAction.BLOCK) }
                BulkButton("אפס חריגים", "system_reset_all_btn", ButtonDefaults.filledTonalButtonColors(), m) {
                    onReset(defaultSystemAction)
                }
            }
        }
    }
}

/** Three bulk buttons side by side, or stacked when the screen is too narrow for their labels. */
@Composable
private fun BulkButtonsLayout(compact: Boolean, content: @Composable (Modifier) -> Unit) {
    if (compact) {
        Column(modifier = Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) { content(Modifier.fillMaxWidth()) }
    } else {
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) { content(Modifier.weight(1f)) }
    }
}

@Composable
private fun BulkButton(
    text: String,
    tag: String,
    colors: androidx.compose.material3.ButtonColors,
    modifier: Modifier,
    onClick: () -> Unit
) {
    FilledTonalButton(
        onClick = onClick,
        colors = colors,
        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
        modifier = modifier
            .defaultMinSize(minHeight = 44.dp)
            .testTag(tag)
    ) {
        Text(text, maxLines = 1, style = MaterialTheme.typography.labelMedium)
    }
}
