package com.example.settings.ui.screens

import android.graphics.drawable.Drawable
import com.example.settings.ui.components.isCompactWidth
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.ExperimentalMaterial3Api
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

import com.example.settings.ui.components.SectionCard
import com.example.settings.ui.components.HintText

// Row card and detail sheet used by the apps screen.

private val QUICK_ACTIONS = listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK)

@Composable
internal fun AppRuleRowCard(
    item: AppWithRule,
    icon: Drawable?,
    perAppDomainsCount: Int,
    isSignatureProtected: Boolean,
    onQuickAction: (AppRuleAction) -> Unit,
    onOpenDetail: () -> Unit
) {
    val hasOverrides = item.rule?.hasTransportOverride() == true
    SectionCard(
        corner = 14.dp,
        padding = 10.dp,
        modifier = Modifier
            .clickable(onClick = onOpenDetail)
            .testTag("app_card_${item.app.packageName}")
    ) {
        val compact = isCompactWidth()
        val statusPill: @Composable () -> Unit = {
            StatusPill(text = item.effectiveActionNow.hebrewLabel(), color = actionColor(item.effectiveActionNow))
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(if (compact) 6.dp else 10.dp)
        ) {
            AppIconImage(drawable = icon, contentDescription = item.app.label, size = if (compact) 30.dp else 38.dp)
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                AppTitleBlock(item, perAppDomainsCount, isSignatureProtected)
                // On a very narrow screen the status pill moves under the title instead of squeezing it.
                if (compact) statusPill()
            }
            if (!compact) statusPill()
            IconButton(onClick = onOpenDetail, modifier = Modifier.size(if (compact) 44.dp else 48.dp)) {
                Icon(
                    imageVector = Icons.Default.Tune,
                    contentDescription = "כללים לפי רשת עבור ${item.app.label}",
                    tint = if (hasOverrides || perAppDomainsCount > 0) {
                        MaterialTheme.colorScheme.secondary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    }
                )
            }
        }
        CompactActionSelector(
            selected = item.rule?.defaultAction ?: item.effectiveActionNow,
            options = QUICK_ACTIONS,
            onSelect = onQuickAction,
            modifier = Modifier.fillMaxWidth()
        )
    }
}

private fun AppRuleEntity.hasTransportOverride() =
    wifiAction != AppRuleAction.INHERIT || cellularAction != AppRuleAction.INHERIT ||
        netfreeAction != AppRuleAction.INHERIT || etrogAction != AppRuleAction.INHERIT

@Composable
private fun AppTitleBlock(
    item: AppWithRule,
    perAppDomainsCount: Int,
    isSignatureProtected: Boolean,
    modifier: Modifier = Modifier
) {
    Column(modifier = modifier) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = item.app.label,
                style = MaterialTheme.typography.titleMedium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
            if (item.app.isSystemApp) StatusPill(text = "מערכת", color = MaterialTheme.colorScheme.secondary)
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = item.app.packageName,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false)
            )
            if (perAppDomainsCount > 0) {
                StatusPill(text = "$perAppDomainsCount כתובות", color = MaterialTheme.colorScheme.tertiary)
            }
            if (isSignatureProtected) StatusPill(text = "חתימה ✓", color = MaterialTheme.colorScheme.primary)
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
    connectionsContent: @Composable () -> Unit,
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

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = MaterialTheme.colorScheme.surface
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = if (isCompactWidth()) 8.dp else 16.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            DetailHeader(item, icon)
            HintText(
                "עדיפות הכללים: נטפרי / אתרוג ← Wi-Fi / סלולר ← ברירת מחדל",
                color = MaterialTheme.colorScheme.secondary
            )
            ResetToDefaultSection(
                appLabel = item.app.label,
                customDomainsCount = appDomainRules.size,
                hasCustomSettings = item.rule != null || appDomainRules.isNotEmpty(),
                onReset = {
                    onResetToDefault()
                    onDismiss()
                }
            )
            TransportConditions(rule, onUpdateRule)
            HorizontalDivider()
            connectionsContent()
            HorizontalDivider()
            DomainFilterModeSelector(rule.domainFilterMode) { onUpdateRule(null, null, null, null, null, it) }
            PerAppDomainEditor(item.app.label, onAddDomain)
            appDomainRules.forEach { dr ->
                PerAppDomainRuleCard(dr, onSetDomainMatchMode, onSetDomainIncludeSubpaths, onDeleteDomain)
            }
            Spacer(Modifier.height(8.dp))
        }
    }
}

@Composable
private fun DetailHeader(item: AppWithRule, icon: Drawable?) {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        AppIconImage(drawable = icon, contentDescription = item.app.label, size = 44.dp)
        Column(modifier = Modifier.weight(1f)) {
            Text(item.app.label, style = MaterialTheme.typography.titleLarge)
            HintText(item.app.packageName, style = MaterialTheme.typography.labelSmall)
        }
    }
}

/** "Back to defaults": only offered when the app has something of its own; asks before deleting. */
@Composable
private fun ResetToDefaultSection(
    appLabel: String,
    customDomainsCount: Int,
    hasCustomSettings: Boolean,
    onReset: () -> Unit
) {
    var confirm by remember { mutableStateOf(false) }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = { Text("חזרה להגדרות ברירת מחדל") },
            text = {
                Text(
                    "כל ההגדרות האישיות של $appLabel יימחקו: פעולות לפי רשת, מצב סינון כתובות וכתובות אישיות " +
                        "($customDomainsCount). האפליקציה תחזור להתנהג לפי ברירות המחדל הכלליות."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        confirm = false
                        onReset()
                    },
                    modifier = Modifier.testTag("confirm_reset_app_btn")
                ) { Text("אפס") }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("ביטול") } }
        )
    }
    if (hasCustomSettings) {
        OutlinedButton(
            onClick = { confirm = true },
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 48.dp)
                .testTag("reset_app_to_default_btn")
        ) { Text("חזרה להגדרות ברירת מחדל") }
    } else {
        HintText("האפליקציה על ברירת מחדל: לא הוגדרו לה הגדרות אישיות.")
    }
}

@Composable
private fun TransportConditions(
    rule: AppRuleEntity,
    onUpdateRule: (AppRuleAction?, AppRuleAction?, AppRuleAction?, AppRuleAction?, AppRuleAction?, DomainFilterMode?) -> Unit
) {
    ConditionRow("ברירת מחדל", rule.defaultAction, QUICK_ACTIONS) { onUpdateRule(it, null, null, null, null, null) }
    ConditionRow("בחיבור Wi-Fi", rule.wifiAction, AppRuleAction.entries) { onUpdateRule(null, it, null, null, null, null) }
    ConditionRow("בחיבור סלולר (SIM)", rule.cellularAction, AppRuleAction.entries) { onUpdateRule(null, null, it, null, null, null) }
    ConditionRow("ברשת נטפרי (NetFree)", rule.netfreeAction, AppRuleAction.entries) { onUpdateRule(null, null, null, it, null, null) }
    ConditionRow("ברשת אתרוג (Etrog)", rule.etrogAction, AppRuleAction.entries) { onUpdateRule(null, null, null, null, it, null) }
}

@Composable
private fun DomainFilterModeSelector(selected: DomainFilterMode, onSelect: (DomainFilterMode) -> Unit) {
    Text("מצב סינון כתובות לאפליקציה זו:", style = MaterialTheme.typography.titleMedium)
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        DomainFilterMode.entries.forEach { mode ->
            FilterChip(
                selected = selected == mode,
                onClick = { onSelect(mode) },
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
}

/** Form that adds a domain rule scoped to this app; adding one also switches the app to domain filtering. */
@Composable
private fun PerAppDomainEditor(
    appLabel: String,
    onAddDomain: (String, DomainListType, ConditionScope, DomainMatchMode, Boolean) -> Unit
) {
    var text by remember { mutableStateOf("") }
    var listType by remember { mutableStateOf(DomainListType.BLACKLIST) }
    var scope by remember { mutableStateOf(ConditionScope.ALWAYS) }
    var matchMode by remember { mutableStateOf(DomainMatchMode.FLEXIBLE) }
    var includeSubpaths by remember { mutableStateOf(true) }
    val hasPathInput = remember(text) { inputContainsUrlPath(text) }

    Text("חסימת/התרת כתובות אישית לאפליקציה זו:", style = MaterialTheme.typography.titleMedium)
    HintText("כתובת שתוסיף כאן תחסם או תותר אך ורק עבור $appLabel. הוספת כתובת תפעיל אוטומטית מצב 'סינון כתובות' לאפליקציה.")
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            placeholder = { Text("למשל: ads.example.com או s.h/gg/rr") },
            textStyle = TextStyle(textDirection = TextDirection.Ltr),
            singleLine = true,
            modifier = Modifier.weight(1f).testTag("per_app_domain_input")
        )
        IconButton(
            onClick = {
                if (text.isNotBlank()) {
                    onAddDomain(text, listType, scope, matchMode, includeSubpaths)
                    text = ""
                }
            },
            modifier = Modifier
                .size(48.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.primaryContainer)
                .testTag("per_app_domain_add_btn")
        ) {
            Icon(Icons.Default.Add, contentDescription = "הוסף כתובת לאפליקציה", tint = MaterialTheme.colorScheme.primary)
        }
    }

    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilterChip(
            selected = listType == DomainListType.BLACKLIST,
            onClick = { listType = DomainListType.BLACKLIST },
            label = { Text("חסום כתובת (שחורה)") }
        )
        FilterChip(
            selected = listType == DomainListType.WHITELIST,
            onClick = { listType = DomainListType.WHITELIST },
            label = { Text("התר כתובת (לבנה)") }
        )
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        DomainMatchModeToggle(
            selected = matchMode,
            onSelect = { matchMode = it },
            modifier = Modifier.fillMaxWidth(),
            testTagPrefix = "per_app_new_match_mode"
        )
        HintText(matchMode.hebrewDescription(), style = MaterialTheme.typography.labelSmall)
    }
    if (hasPathInput) {
        SubpathMatchToggle(
            includeSubpaths = includeSubpaths,
            onSelect = { includeSubpaths = it },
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
        ConditionScope.entries.forEach { s ->
            FilterChip(selected = scope == s, onClick = { scope = s }, label = { Text(s.hebrewLabel()) })
        }
    }
}

@Composable
private fun PerAppDomainRuleCard(
    rule: DomainRuleEntity,
    onSetMatchMode: (Long, DomainMatchMode) -> Unit,
    onSetIncludeSubpaths: (Long, Boolean) -> Unit,
    onDelete: (Long) -> Unit
) {
    val whitelist = rule.listType == DomainListType.WHITELIST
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
                    text = rule.fullRuleDisplay(),
                    style = MaterialTheme.typography.labelSmall.copy(textDirection = TextDirection.Ltr),
                    fontWeight = FontWeight.Bold
                )
                HintText(
                    "${if (whitelist) "מותר (לבנה)" else "חסום (שחורה)"} · ${rule.scope.hebrewLabel()}",
                    color = if (whitelist) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
                )
            }
            IconButton(onClick = { onDelete(rule.id) }, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Default.Delete, contentDescription = "מחק כתובת", tint = MaterialTheme.colorScheme.error)
            }
        }
        DomainMatchModeToggle(
            selected = rule.matchMode,
            onSelect = { mode -> onSetMatchMode(rule.id, mode) },
            modifier = Modifier.fillMaxWidth(),
            testTagPrefix = "per_app_rule_match_mode_${rule.id}"
        )
        if (!rule.pathPattern.isNullOrBlank()) {
            SubpathMatchToggle(
                includeSubpaths = rule.includeSubpaths,
                onSelect = { inc -> onSetIncludeSubpaths(rule.id, inc) },
                modifier = Modifier.fillMaxWidth(),
                testTagPrefix = "per_app_rule_subpath_mode_${rule.id}"
            )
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
