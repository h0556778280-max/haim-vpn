package com.example.settings.ui.screens

import android.graphics.drawable.Drawable
import com.example.settings.ui.components.screenPadding
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.example.settings.model.AppRuleAction
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.ui.FirewallUiState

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
    onResetAppToDefault: (String) -> Unit,
    onAddAppDomainRule: (String, DomainListType, ConditionScope, DomainMatchMode, String, Boolean) -> Unit,
    onSetDomainRuleMatchMode: (Long, DomainMatchMode) -> Unit,
    onSetDomainRuleIncludeSubpaths: (Long, Boolean) -> Unit,
    onDeleteDomainRule: (Long) -> Unit,
    onToggleShowSystemApps: (Boolean) -> Unit,
    onApplyActionToAllSystemApps: (AppRuleAction) -> Unit,
    onResetSystemAppsToDefault: (AppRuleAction) -> Unit,
    connectionActions: ConnectionActions,
    modifier: Modifier = Modifier
) {
    var searchQuery by remember { mutableStateOf("") }
    var selectedTab by remember { mutableStateOf(AppFilterTab.ALL) }
    var editingAppPkg by remember { mutableStateOf<String?>(null) }

    val filteredApps = remember(state.apps, searchQuery, selectedTab, state.settings.showSystemApps) {
        AppFilter.apply(state.apps, searchQuery, selectedTab, state.settings.showSystemApps)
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
            AppSearchField(searchQuery) { searchQuery = it }
            AppFilterRow(selectedTab, { selectedTab = it }, state.settings.showSystemApps, onToggleShowSystemApps)
            if (selectedTab == AppFilterTab.SYSTEM) {
                SystemAppsQuickActions(
                    defaultSystemAction = state.settings.defaultSystemAppAction,
                    onApplyToAll = onApplyActionToAllSystemApps,
                    onReset = onResetSystemAppsToDefault
                )
            }

            if (filteredApps.isEmpty()) {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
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
                        val pkg = item.app.packageName
                        AppRuleRowCard(
                            item = item,
                            icon = getAppIcon(pkg),
                            perAppDomainsCount = state.domainRules.count { it.packageName == pkg && it.enabled },
                            isSignatureProtected = state.settings.advancedSignatureProtection &&
                                pkg in state.protectedSignaturePackages,
                            onQuickAction = { action -> onSetAppDefaultAction(pkg, action) },
                            onOpenDetail = { editingAppPkg = pkg }
                        )
                    }
                }
            }
        }
    }

    val selectedApp = editingAppPkg?.let { pkg -> state.apps.firstOrNull { it.app.packageName == pkg } }
    if (selectedApp != null) {
        val pkg = selectedApp.app.packageName
        AppRuleDetailSheet(
            item = selectedApp,
            icon = getAppIcon(pkg),
            appDomainRules = state.domainRules.filter { it.packageName == pkg },
            onDismiss = { editingAppPkg = null },
            onResetToDefault = { onResetAppToDefault(pkg) },
            connectionsContent = { AppAllowedConnections(pkg, state, connectionActions) },
            onUpdateRule = { def, wifi, cell, nf, et, mode ->
                onUpdateAppRuleFields(pkg, def, wifi, cell, nf, et, mode)
            },
            onAddDomain = { pattern, listType, scope, matchMode, includeSubpaths ->
                onAddAppDomainRule(pattern, listType, scope, matchMode, pkg, includeSubpaths)
            },
            onSetDomainMatchMode = onSetDomainRuleMatchMode,
            onSetDomainIncludeSubpaths = onSetDomainRuleIncludeSubpaths,
            onDeleteDomain = onDeleteDomainRule
        )
    }
}
