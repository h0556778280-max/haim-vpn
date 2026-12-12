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
import androidx.compose.material3.TextButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Button
import androidx.compose.material3.AlertDialog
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

// Row card and detail sheet used by the apps screen.

@Composable
internal fun AppRuleRowCard(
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
internal fun AppRuleDetailSheet(
    item: AppWithRule,
    icon: Drawable?,
    appDomainRules: List<DomainRuleEntity>,
    onDismiss: () -> Unit,
    onResetToDefault: () -> Unit,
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
    var confirmReset by remember { mutableStateOf(false) }
    val hasCustomSettings = item.rule != null || appDomainRules.isNotEmpty()

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("חזרה להגדרות ברירת מחדל") },
            text = {
                Text(
                    "כל ההגדרות האישיות של ${item.app.label} יימחקו: פעולות לפי רשת, מצב סינון כתובות וכתובות אישיות " +
                        "(${appDomainRules.size}). האפליקציה תחזור להתנהג לפי ברירות המחדל הכלליות."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirmReset = false
                        onResetToDefault()
                        onDismiss()
                    },
                    modifier = Modifier.testTag("confirm_reset_app_btn")
                ) { Text("אפס") }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("ביטול") } }
        )
    }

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

            if (hasCustomSettings) {
                OutlinedButton(
                    onClick = { confirmReset = true },
                    modifier = Modifier
                        .fillMaxWidth()
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("reset_app_to_default_btn")
                ) { Text("חזרה להגדרות ברירת מחדל") }
            } else {
                Text(
                    text = "האפליקציה על ברירת מחדל: לא הוגדרו לה הגדרות אישיות.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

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
internal fun ConditionRow(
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
