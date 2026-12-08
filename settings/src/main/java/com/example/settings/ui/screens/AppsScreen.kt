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

@Composable
private fun AppRuleRowCard(
    item: AppWithRule,
    icon: Drawable?,
    perAppDomainsCount: Int,
    isSignatureProtected: Boolean,
    onQuickAction: (AppRuleAction) -> Unit,
    onOpenDetail: () -> Unit
) {
    val hasOverrides = item.rule?.let {
        it.wifiAction != AppRuleAction.INHERIT ||
            it.cellularAction != AppRuleAction.INHERIT ||
            it.netfreeAction != AppRuleAction.INHERIT ||
            it.etrogAction != AppRuleAction.INHERIT
    } == true

    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onOpenDetail)
            .testTag("app_card_${item.app.packageName}")
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                AppIconImage(drawable = icon, contentDescription = item.app.label, size = 38.dp)
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = item.app.label,
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (item.app.isSystemApp) {
                            StatusPill(
                                text = "מערכת",
                                color = MaterialTheme.colorScheme.secondary
                            )
                        }
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = item.app.packageName,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false)
                        )
                        if (perAppDomainsCount > 0) {
                            StatusPill(
                                text = "$perAppDomainsCount כתובות",
                                color = MaterialTheme.colorScheme.tertiary
                            )
                        }
                        if (isSignatureProtected) {
                            StatusPill(
                                text = "חתימה ✓",
                                color = MaterialTheme.colorScheme.primary
                            )
                        }
                    }
                }
                StatusPill(
                    text = item.effectiveActionNow.hebrewLabel(),
                    color = actionColor(item.effectiveActionNow)
                )
                IconButton(
                    onClick = onOpenDetail,
                    modifier = Modifier.size(48.dp)
                ) {
                    Icon(
                        imageVector = Icons.Default.Tune,
                        contentDescription = "כללים לפי רשת עבור ${item.app.label}",
                        tint = if (hasOverrides || perAppDomainsCount > 0) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            CompactActionSelector(
                selected = item.rule?.defaultAction ?: item.effectiveActionNow,
                options = listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK),
                onSelect = onQuickAction,
                modifier = Modifier.fillMaxWidth()
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppRuleDetailSheet(
    item: AppWithRule,
    icon: Drawable?,
    appDomainRules: List<DomainRuleEntity>,
    onDismiss: () -> Unit,
    onUpdateRule: (
        defaultAction: AppRuleAction?,
        wifiAction: AppRuleAction?,
        cellularAction: AppRuleAction?,
        netfreeAction: AppRuleAction?,
        etrogAction: AppRuleAction?,
        domainFilterMode: DomainFilterMode?
    ) -> Unit,
    onAddDomain: (String, DomainListType, ConditionScope, DomainMatchMode, Boolean) -> Unit,
    onSetDomainMatchMode: (Long, DomainMatchMode) -> Unit,
    onSetDomainIncludeSubpaths: (Long, Boolean) -> Unit,
    onDeleteDomain: (Long) -> Unit
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val rule = item.rule ?: AppRuleEntity(packageName = item.app.packageName)
    var newDomainText by remember { mutableStateOf("") }
    var newListType by remember { mutableStateOf(DomainListType.BLACKLIST) }
    var newScope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var newMatchMode by remember { mutableStateOf(DomainMatchMode.FLEXIBLE) }
    var newIncludeSubpaths by remember { mutableStateOf(true) }
    val hasPathInput = remember(newDomainText) { inputContainsUrlPath(newDomainText) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                AppIconImage(drawable = icon, contentDescription = item.app.label, size = 44.dp)
                Column(modifier = Modifier.weight(1f)) {
                    Text(item.app.label, style = MaterialTheme.typography.titleLarge)
                    Text(
                        item.app.packageName,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Text(
                text = "עדיפות הכללים: נטפרי / אתרוג ← Wi-Fi / סלולר ← ברירת מחדל",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary
            )

            ConditionRow("ברירת מחדל", rule.defaultAction, listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK)) {
                onUpdateRule(it, null, null, null, null, null)
            }
            ConditionRow("בחיבור Wi-Fi", rule.wifiAction, AppRuleAction.entries) {
                onUpdateRule(null, it, null, null, null, null)
            }
            ConditionRow("בחיבור סלולר (SIM)", rule.cellularAction, AppRuleAction.entries) {
                onUpdateRule(null, null, it, null, null, null)
            }
            ConditionRow("ברשת נטפרי (NetFree)", rule.netfreeAction, AppRuleAction.entries) {
                onUpdateRule(null, null, null, it, null, null)
            }
            ConditionRow("ברשת אתרוג (Etrog)", rule.etrogAction, AppRuleAction.entries) {
                onUpdateRule(null, null, null, null, it, null)
            }

            HorizontalDivider()

            Text("מצב סינון כתובות לאפליקציה זו:", style = MaterialTheme.typography.titleMedium)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                DomainFilterMode.entries.forEach { mode ->
                    FilterChip(
                        selected = rule.domainFilterMode == mode,
                        onClick = { onUpdateRule(null, null, null, null, null, mode) },
                        label = {
                            Text(
                                when (mode) {
                                    DomainFilterMode.USE_GLOBAL -> "גלובלי"
                                    DomainFilterMode.WHITELIST_ONLY -> "לבנה בלבד"
                                    DomainFilterMode.BLACKLIST_ONLY -> "שחורה בלבד"
                                }
                            )
                        }
                    )
                }
            }

            Text("חסימת/התרת כתובות אישית לאפליקציה זו:", style = MaterialTheme.typography.titleMedium)
            Text(
                text = "כתובת שתוסיף כאן תחסם או תותר אך ורק עבור ${item.app.label}. הוספת כתובת תפעיל אוטומטית מצב 'סינון כתובות' לאפליקציה.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = newDomainText,
                    onValueChange = { newDomainText = it },
                    placeholder = { Text("למשל: ads.example.com או s.h/gg/rr") },
                    textStyle = TextStyle(textDirection = TextDirection.Ltr),
                    singleLine = true,
                    modifier = Modifier
                        .weight(1f)
                        .testTag("per_app_domain_input")
                )
                IconButton(
                    onClick = {
                        if (newDomainText.isNotBlank()) {
                            onAddDomain(newDomainText, newListType, newScope, newMatchMode, newIncludeSubpaths)
                            newDomainText = ""
                        }
                    },
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primaryContainer)
                        .testTag("per_app_domain_add_btn")
                ) {
                    Icon(
                        imageVector = Icons.Default.Add,
                        contentDescription = "הוסף כתובת לאפליקציה",
                        tint = MaterialTheme.colorScheme.primary
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(
                    selected = newListType == DomainListType.BLACKLIST,
                    onClick = { newListType = DomainListType.BLACKLIST },
                    label = { Text("חסום כתובת (שחורה)") }
                )
                FilterChip(
                    selected = newListType == DomainListType.WHITELIST,
                    onClick = { newListType = DomainListType.WHITELIST },
                    label = { Text("התר כתובת (לבנה)") }
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                DomainMatchModeToggle(
                    selected = newMatchMode,
                    onSelect = { newMatchMode = it },
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "per_app_new_match_mode"
                )
                Text(
                    text = newMatchMode.hebrewDescription(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            if (hasPathInput) {
                SubpathMatchToggle(
                    includeSubpaths = newIncludeSubpaths,
                    onSelect = { newIncludeSubpaths = it },
                    modifier = Modifier.fillMaxWidth(),
                    testTagPrefix = "per_app_new_subpath_mode"
                )
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                ConditionScope.entries.forEach { scope ->
                    FilterChip(
                        selected = newScope == scope,
                        onClick = { newScope = scope },
                        label = { Text(scope.hebrewLabel()) }
                    )
                }
            }

            appDomainRules.forEach { dr ->
                val fullDisplay = dr.fullRuleDisplay()
                val hasPath = !dr.pathPattern.isNullOrBlank()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                        .padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = fullDisplay,
                                style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                "${if (dr.listType == DomainListType.WHITELIST) "מותר (לבנה)" else "חסום (שחורה)"} · ${dr.scope.hebrewLabel()}",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (dr.listType == DomainListType.WHITELIST) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                            )
                        }
                        IconButton(
                            onClick = { onDeleteDomain(dr.id) },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(Icons.Default.Delete, contentDescription = "מחק כתובת", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                    DomainMatchModeToggle(
                        selected = dr.matchMode,
                        onSelect = { mode -> onSetDomainMatchMode(dr.id, mode) },
                        modifier = Modifier.fillMaxWidth(),
                        testTagPrefix = "per_app_rule_match_mode_${dr.id}"
                    )
                    if (hasPath) {
                        SubpathMatchToggle(
                            includeSubpaths = dr.includeSubpaths,
                            onSelect = { inc -> onSetDomainIncludeSubpaths(dr.id, inc) },
                            modifier = Modifier.fillMaxWidth(),
                            testTagPrefix = "per_app_rule_subpath_mode_${dr.id}"
                        )
                    }
                }
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun ConditionRow(
    title: String,
    selected: AppRuleAction,
    options: List<AppRuleAction>,
    onSelect: (AppRuleAction) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(title, style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold)
        CompactActionSelector(
            selected = selected,
            options = options,
            onSelect = onSelect,
            modifier = Modifier.fillMaxWidth()
        )
    }
}
