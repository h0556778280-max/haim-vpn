package com.example.settings.ui.screens

import android.graphics.drawable.Drawable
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
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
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
import com.example.settings.model.AppRuleAction
import com.example.settings.model.AppRuleEntity
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.ui.AppWithRule
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.AppIconImage
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import com.example.settings.ui.components.CompactActionSelector
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.actionColor
import com.example.settings.ui.components.fullRuleDisplay
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel
import com.example.settings.ui.components.inputContainsUrlPath

private enum class AppFilterTab(val label: String) {
    ALL("הכל"),
    SYSTEM("אפליקציות מערכת"),
    BLOCKED("חסומות"),
    DOMAIN_FILTER("סינון כתובות"),
    CUSTOM("תנאים מיוחדים")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AppsScreen(
    state: FirewallUiState,
    getAppIcon: (String) -> Drawable?,
    onSetAppDefaultAction: (String, AppRuleAction) -> Unit,
    onUpdateAppRuleFields: (
        packageName: String,
        defaultAction: AppRuleAction?,
        wifiAction: AppRuleAction?,
        cellularAction: AppRuleAction?,
        netfreeAction: AppRuleAction?,
        etrogAction: AppRuleAction?,
        domainFilterMode: DomainFilterMode?
    ) -> Unit,
    onAddAppDomainRule: (String, DomainListType, ConditionScope, DomainMatchMode, String, Boolean) -> Unit,
    onSetDomainRuleMatchMode: (Long, DomainMatchMode) -> Unit,
    onSetDomainRuleIncludeSubpaths: (Long, Boolean) -> Unit,
    onDeleteDomainRule: (Long) -> Unit,
    onToggleShowSystemApps: (Boolean) -> Unit,
    onApplyActionToAllSystemApps: (AppRuleAction) -> Unit,
    onResetSystemAppsToDefault: (AppRuleAction) -> Unit,
    modifier: Modifier = Modifier
) {
    var searchQuery by remember { mutableStateOf("") }
    var selectedTab by remember { mutableStateOf(AppFilterTab.ALL) }
    var editingAppPkg by remember { mutableStateOf<String?>(null) }

    val filteredApps = remember(state.apps, searchQuery, selectedTab, state.settings.showSystemApps) {
        state.apps.filter { item ->
            if (selectedTab == AppFilterTab.SYSTEM) {
                if (!item.app.isSystemApp) return@filter false
            } else if (!state.settings.showSystemApps && item.app.isSystemApp) {
                return@filter false
            }
            if (searchQuery.isNotBlank()) {
                val q = searchQuery.trim().lowercase()
                val matchesText = item.app.label.lowercase().contains(q) ||
                    item.app.packageName.lowercase().contains(q)
                if (!matchesText) return@filter false
            }
            when (selectedTab) {
                AppFilterTab.ALL, AppFilterTab.SYSTEM -> true
                AppFilterTab.BLOCKED -> item.effectiveActionNow == AppRuleAction.BLOCK
                AppFilterTab.DOMAIN_FILTER -> item.effectiveActionNow == AppRuleAction.DOMAIN_FILTER
                AppFilterTab.CUSTOM -> {
                    val r = item.rule
                    r != null && (
                        r.wifiAction != AppRuleAction.INHERIT ||
                            r.cellularAction != AppRuleAction.INHERIT ||
                            r.netfreeAction != AppRuleAction.INHERIT ||
                            r.etrogAction != AppRuleAction.INHERIT
                        )
                }
            }
        }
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
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("חיפוש אפליקציה...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { searchQuery = "" }) {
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

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                AppFilterTab.entries.forEach { tab ->
                    FilterChip(
                        selected = selectedTab == tab,
                        onClick = { selectedTab = tab },
                        label = { Text(tab.label) },
                        modifier = Modifier.testTag("app_filter_chip_${tab.name.lowercase()}")
                    )
                }
                if (selectedTab != AppFilterTab.SYSTEM) {
                    FilterChip(
                        selected = state.settings.showSystemApps,
                        onClick = { onToggleShowSystemApps(!state.settings.showSystemApps) },
                        label = { Text("הצג מערכת") },
                        modifier = Modifier.testTag("app_filter_chip_system")
                    )
                }
            }

            if (selectedTab == AppFilterTab.SYSTEM) {
                Card(
                    shape = RoundedCornerShape(12.dp),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "שליטה מהירה בכל אפליקציות המערכת (או הגדר כל אפליקציה למטה בנפרד):",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            FilledTonalButton(
                                onClick = { onApplyActionToAllSystemApps(AppRuleAction.ALLOW) },
                                colors = ButtonDefaults.filledTonalButtonColors(
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.primary
                                ),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .defaultMinSize(minHeight = 44.dp)
                                    .testTag("system_allow_all_btn")
                            ) {
                                Text("הכל פתוח", maxLines = 1, style = MaterialTheme.typography.labelMedium)
                            }
                            FilledTonalButton(
                                onClick = { onApplyActionToAllSystemApps(AppRuleAction.BLOCK) },
                                colors = ButtonDefaults.filledTonalButtonColors(
                                    containerColor = MaterialTheme.colorScheme.errorContainer,
                                    contentColor = MaterialTheme.colorScheme.error
                                ),
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .defaultMinSize(minHeight = 44.dp)
                                    .testTag("system_block_all_btn")
                            ) {
                                Text("הכל סגור", maxLines = 1, style = MaterialTheme.typography.labelMedium)
                            }
                            FilledTonalButton(
                                onClick = { onResetSystemAppsToDefault(state.settings.defaultSystemAppAction) },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .defaultMinSize(minHeight = 44.dp)
                                    .testTag("system_reset_all_btn")
                            ) {
                                Text("אפס חריגים", maxLines = 1, style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }

            if (filteredApps.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "לא נמצאו אפליקציות תואמות",
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    contentPadding = PaddingValues(bottom = 16.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(filteredApps, key = { it.app.packageName }) { item ->
                        val perAppCount = state.domainRules.count {
                            it.packageName == item.app.packageName && it.enabled
                        }
                        AppRuleRowCard(
                            item = item,
                            icon = getAppIcon(item.app.packageName),
                            perAppDomainsCount = perAppCount,
                            isSignatureProtected = state.settings.advancedSignatureProtection &&
                                item.app.packageName in state.protectedSignaturePackages,
                            onQuickAction = { action ->
                                onSetAppDefaultAction(item.app.packageName, action)
                            },
                            onOpenDetail = { editingAppPkg = item.app.packageName }
                        )
                    }
                }
            }
        }
    }

    val selectedApp = editingAppPkg?.let { pkg ->
        state.apps.firstOrNull { it.app.packageName == pkg }
    }
    if (selectedApp != null) {
        val appDomains = state.domainRules.filter { it.packageName == selectedApp.app.packageName }
        AppRuleDetailSheet(
            item = selectedApp,
            icon = getAppIcon(selectedApp.app.packageName),
            appDomainRules = appDomains,
            onDismiss = { editingAppPkg = null },
            onUpdateRule = { def, wifi, cell, nf, et, mode ->
                onUpdateAppRuleFields(selectedApp.app.packageName, def, wifi, cell, nf, et, mode)
            },
            onAddDomain = { pattern, listType, scope, matchMode, includeSubpaths ->
                onAddAppDomainRule(pattern, listType, scope, matchMode, selectedApp.app.packageName, includeSubpaths)
            },
            onSetDomainMatchMode = onSetDomainRuleMatchMode,
            onSetDomainIncludeSubpaths = onSetDomainRuleIncludeSubpaths,
            onDeleteDomain = onDeleteDomainRule
        )
    }
}
