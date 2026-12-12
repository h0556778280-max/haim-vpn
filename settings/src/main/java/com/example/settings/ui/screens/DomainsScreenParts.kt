package com.example.settings.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.PlaylistAdd
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.outlined.Language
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
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainListType
import com.example.settings.model.DomainMatchMode
import com.example.settings.ui.components.DomainMatchModeToggle
import com.example.settings.ui.components.SubpathMatchToggle
import com.example.settings.ui.components.hebrewDescription
import com.example.settings.ui.components.hebrewLabel

@Composable
internal fun ListTypeTabs(selected: DomainListType, blackCount: Int, whiteCount: Int, onSelect: (DomainListType) -> Unit) {
    val isBlack = selected == DomainListType.BLACKLIST
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        ListTab(
            text = "רשימה שחורה ($blackCount)", tag = "tab_blacklist", active = isBlack,
            activeContainer = MaterialTheme.colorScheme.errorContainer,
            activeContent = MaterialTheme.colorScheme.error
        ) { onSelect(DomainListType.BLACKLIST) }
        ListTab(
            text = "רשימה לבנה ($whiteCount)", tag = "tab_whitelist", active = !isBlack,
            activeContainer = MaterialTheme.colorScheme.primaryContainer,
            activeContent = MaterialTheme.colorScheme.primary
        ) { onSelect(DomainListType.WHITELIST) }
    }
}

@Composable
private fun androidx.compose.foundation.layout.RowScope.ListTab(
    text: String,
    tag: String,
    active: Boolean,
    activeContainer: androidx.compose.ui.graphics.Color,
    activeContent: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit
) {
    FilledTonalButton(
        onClick = onClick,
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = if (active) activeContainer else MaterialTheme.colorScheme.surface,
            contentColor = if (active) activeContent else MaterialTheme.colorScheme.onSurfaceVariant
        ),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .weight(1f)
            .defaultMinSize(minHeight = 48.dp)
            .testTag(tag)
    ) {
        Text(text, fontWeight = if (active) FontWeight.Bold else FontWeight.Normal, maxLines = 1)
    }
}

@Composable
internal fun TargetAppButton(targetLabel: String, onClick: () -> Unit) {
    OutlinedButton(
        onClick = onClick,
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 46.dp)
            .testTag("domain_target_app_btn")
    ) {
        Icon(Icons.Default.Apps, contentDescription = null, modifier = Modifier.size(18.dp))
        Spacer(Modifier.size(8.dp))
        Text(text = "שיוך: $targetLabel", maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
internal fun DomainInputRow(
    input: String,
    onInputChange: (String) -> Unit,
    onAdd: () -> Unit,
    onBulk: () -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        OutlinedTextField(
            value = input,
            onValueChange = onInputChange,
            placeholder = { Text("דוגמה: *.whatsapp.net או s.h/gg/rr") },
            textStyle = TextStyle(textDirection = TextDirection.Ltr),
            singleLine = true,
            shape = RoundedCornerShape(12.dp),
            modifier = Modifier
                .weight(1f)
                .testTag("domain_input_field")
        )
        SquareIconButton(
            Icons.Default.Add, "הוסף כתובת", "add_domain_button",
            MaterialTheme.colorScheme.primary, MaterialTheme.colorScheme.onPrimary, onAdd
        )
        SquareIconButton(
            Icons.AutoMirrored.Filled.PlaylistAdd, "ייבוא רשימת כתובות", "bulk_import_button",
            MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurface, onBulk
        )
    }
}

@Composable
private fun SquareIconButton(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    description: String,
    tag: String,
    background: androidx.compose.ui.graphics.Color,
    tint: androidx.compose.ui.graphics.Color,
    onClick: () -> Unit
) {
    IconButton(
        onClick = onClick,
        modifier = Modifier
            .size(48.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(background)
            .testTag(tag)
    ) {
        Icon(imageVector = icon, contentDescription = description, tint = tint)
    }
}

@Composable
internal fun NewRuleOptions(
    matchMode: DomainMatchMode,
    onMatchMode: (DomainMatchMode) -> Unit,
    showSubpathOption: Boolean,
    includeSubpaths: Boolean,
    onIncludeSubpaths: (Boolean) -> Unit,
    scope: ConditionScope,
    onScope: (ConditionScope) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        DomainMatchModeToggle(
            selected = matchMode,
            onSelect = onMatchMode,
            modifier = Modifier.fillMaxWidth(),
            testTagPrefix = "new_domain_match_mode"
        )
        Text(
            text = matchMode.hebrewDescription(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
    if (showSubpathOption) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            SubpathMatchToggle(
                includeSubpaths = includeSubpaths,
                onSelect = onIncludeSubpaths,
                modifier = Modifier.fillMaxWidth(),
                testTagPrefix = "new_domain_subpath_mode"
            )
            Text(
                text = if (includeSubpaths) {
                    "סינון נתיב (URL): יחול על הנתיב המדויק וגם על כל הכתובות שמתחתיו (למשל /GG/RR/...)"
                } else {
                    "סינון נתיב (URL): יחול על הנתיב המדויק בלבד ללא כתובות המשך מתחתיו"
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.tertiary
            )
            Text(
                text = "שים לב: כדי לאכוף כלל נתיב הדומיין מפוענח בכל פורט. אם לא ניתן לפענח " +
                    "(אפליקציה שדוחה את התעודה, תעודה לא מותקנת או פרוטוקול שאינו HTTP/HTTPS) " +
                    "ייחסם כל הדומיין, כולל כתובות אחרות שלו.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.testTag("path_rule_block_warning")
            )
        }
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        ConditionScope.entries.forEach { s ->
            FilterChip(
                selected = scope == s,
                onClick = { onScope(s) },
                label = { Text(s.hebrewLabel()) },
                modifier = Modifier.testTag("scope_chip_${s.name.lowercase()}")
            )
        }
    }
}

@Composable
internal fun CaCertBanner(onInstall: () -> Unit, onSaveFile: () -> Unit) {
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Icon(
                    imageVector = Icons.Default.Security,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onSecondaryContainer,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "נדרשת תעודת אבטחה לבדיקת נתיב ב-HTTPS",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSecondaryContainer,
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                text = "הסינון מפענח רק את הדומיינים עם כלל נתיב (לא דומיינים אחרים). יש להתקין את תעודת NetWall במכשיר.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onInstall,
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("install_ca_cert_banner_btn")
                ) { Text("התקן תעודה", maxLines = 1) }
                OutlinedButton(
                    onClick = onSaveFile,
                    modifier = Modifier
                        .weight(1f)
                        .defaultMinSize(minHeight = 48.dp)
                        .testTag("save_ca_cert_banner_btn")
                ) { Text("שמור .crt", maxLines = 1) }
            }
        }
    }
}

@Composable
internal fun EmptyDomainList(listType: DomainListType) {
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
                text = if (listType == DomainListType.WHITELIST) "אין כתובות ברשימה הלבנה" else "אין כתובות ברשימה השחורה",
                style = MaterialTheme.typography.titleMedium
            )
            Text(
                text = "בחר 'גלובלי' או אפליקציה מסוימת למעלה, והוסף כתובת לחסימה או התרה.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
