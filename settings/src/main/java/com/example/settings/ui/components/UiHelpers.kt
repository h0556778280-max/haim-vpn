package com.example.settings.ui.components

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.settings.model.AppRuleAction
import com.example.settings.model.ConditionScope
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.DomainMatchMode
import com.example.settings.model.DomainRuleEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkTransport
import androidx.compose.ui.platform.testTag
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

fun AppRuleAction.hebrewLabel(): String = when (this) {
    AppRuleAction.INHERIT -> "לפי ברירה"
    AppRuleAction.ALLOW -> "פתוח (VPN)"
    AppRuleAction.BLOCK -> "חסום"
    AppRuleAction.DOMAIN_FILTER -> "סינון כתובות"
}

fun AppRuleAction.shortHebrewLabel(): String = when (this) {
    AppRuleAction.INHERIT -> "ברירה"
    AppRuleAction.ALLOW -> "פתוח"
    AppRuleAction.BLOCK -> "חסום"
    AppRuleAction.DOMAIN_FILTER -> "כתובות"
}

fun DomainFilterMode.hebrewLabel(): String = when (this) {
    DomainFilterMode.USE_GLOBAL -> "לפי הגדרה גלובלית"
    DomainFilterMode.WHITELIST_ONLY -> "רשימה לבנה בלבד"
    DomainFilterMode.BLACKLIST_ONLY -> "רשימה שחורה בלבד"
}

fun ConditionScope.hebrewLabel(): String = when (this) {
    ConditionScope.ALWAYS -> "תמיד"
    ConditionScope.WIFI_ONLY -> "Wi-Fi בלבד"
    ConditionScope.CELLULAR_ONLY -> "סלולר (SIM) בלבד"
    ConditionScope.NETFREE_ONLY -> "נטפרי בלבד"
    ConditionScope.ETROG_ONLY -> "אתרוג בלבד"
}

fun DomainMatchMode.shortHebrewLabel(): String = when (this) {
    DomainMatchMode.FLEXIBLE -> "גמיש"
    DomainMatchMode.EXACT -> "מדויק"
}

fun DomainMatchMode.hebrewDescription(): String = when (this) {
    DomainMatchMode.FLEXIBLE -> "גמיש: H.S כולל גם A.H.S"
    DomainMatchMode.EXACT -> "מדויק: H.S בלבד (ללא A.H.S)"
}

fun NetworkTransport.hebrewLabel(): String = when (this) {
    NetworkTransport.WIFI -> "Wi-Fi"
    NetworkTransport.CELLULAR -> "סלולר (SIM)"
    NetworkTransport.ETHERNET -> "חיבור קווי"
    NetworkTransport.UNKNOWN -> "מנותק"
}

fun FilterProvider.hebrewLabel(): String = when (this) {
    FilterProvider.NETFREE -> "נטפרי (NetFree)"
    FilterProvider.ETROG -> "אתרוג (Etrog)"
    FilterProvider.STANDARD -> "רשת רגילה"
    FilterProvider.UNKNOWN -> "לא זוהה"
}

@Composable
fun actionColor(action: AppRuleAction): Color = when (action) {
    AppRuleAction.ALLOW -> MaterialTheme.colorScheme.primary
    AppRuleAction.BLOCK -> MaterialTheme.colorScheme.error
    AppRuleAction.DOMAIN_FILTER -> MaterialTheme.colorScheme.tertiary
    AppRuleAction.INHERIT -> MaterialTheme.colorScheme.onSurfaceVariant
}

@Composable
fun AppIconImage(
    drawable: Drawable?,
    contentDescription: String,
    size: Dp = 36.dp
) {
    val bitmap: ImageBitmap? = remember(drawable) {
        drawable?.let { d ->
            runCatching {
                val bmp = if (d is BitmapDrawable && d.bitmap != null) {
                    d.bitmap
                } else {
                    val w = d.intrinsicWidth.takeIf { it > 0 } ?: 72
                    val h = d.intrinsicHeight.takeIf { it > 0 } ?: 72
                    Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).also { b ->
                        val canvas = Canvas(b)
                        d.setBounds(0, 0, canvas.width, canvas.height)
                        d.draw(canvas)
                    }
                }
                bmp.asImageBitmap()
            }.getOrNull()
        }
    }

    if (bitmap != null) {
        Image(
            bitmap = bitmap,
            contentDescription = contentDescription,
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
        )
    } else {
        Box(
            modifier = Modifier
                .size(size)
                .clip(RoundedCornerShape(10.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.Android,
                contentDescription = contentDescription,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(size * 0.6f)
            )
        }
    }
}

@Composable
fun StatusPill(
    text: String,
    color: Color,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(50))
            .background(color.copy(alpha = 0.14f))
            .border(1.dp, color.copy(alpha = 0.35f), RoundedCornerShape(50))
            .padding(horizontal = 8.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box(
            modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .background(color)
        )
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            color = color,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun CompactActionSelector(
    selected: AppRuleAction,
    options: List<AppRuleAction>,
    onSelect: (AppRuleAction) -> Unit,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.background.copy(alpha = 0.65f))
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.6f), RoundedCornerShape(12.dp))
            .padding(2.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        options.forEach { option ->
            val isSelected = option == selected
            val tint = actionColor(option)
            Box(
                modifier = Modifier
                    .weight(1f)
                    .defaultMinSize(minHeight = 40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isSelected) tint.copy(alpha = 0.22f) else Color.Transparent)
                    .clickable(role = Role.RadioButton) { onSelect(option) }
                    .padding(horizontal = 4.dp, vertical = 6.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = option.shortHebrewLabel(),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isSelected) tint else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun DomainMatchModeToggle(
    selected: DomainMatchMode,
    onSelect: (DomainMatchMode) -> Unit,
    modifier: Modifier = Modifier,
    testTagPrefix: String = "match_mode"
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.background.copy(alpha = 0.65f))
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f), RoundedCornerShape(10.dp))
            .padding(2.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        DomainMatchMode.entries.forEach { mode ->
            val isSelected = mode == selected
            val tint = if (mode == DomainMatchMode.FLEXIBLE) {
                MaterialTheme.colorScheme.primary
            } else {
                MaterialTheme.colorScheme.secondary
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .defaultMinSize(minHeight = 48.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(if (isSelected) tint.copy(alpha = 0.22f) else Color.Transparent)
                    .clickable(role = Role.RadioButton) { onSelect(mode) }
                    .testTag("${testTagPrefix}_${mode.name.lowercase()}")
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = mode.shortHebrewLabel(),
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isSelected) tint else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

fun inputContainsUrlPath(raw: String): Boolean {
    var trimmed = raw.trim()
    if (trimmed.isEmpty()) return false
    val schemeIdx = trimmed.indexOf("://")
    if (schemeIdx >= 0) trimmed = trimmed.substring(schemeIdx + 3)
    val slashIdx = trimmed.indexOf('/')
    if (slashIdx < 0) return false
    val pathPart = trimmed.substring(slashIdx + 1).substringBefore('?').substringBefore('#').trim()
    return pathPart.isNotEmpty()
}

fun DomainRuleEntity.fullRuleDisplay(): String {
    return if (!pathPattern.isNullOrBlank()) "$pattern$pathPattern" else pattern
}

@Composable
fun SubpathMatchToggle(
    includeSubpaths: Boolean,
    onSelect: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    testTagPrefix: String = "subpath_mode"
) {
    val options = listOf(
        true to "כולל כתובות מתחת",
        false to "נתיב זה בלבד"
    )
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.background.copy(alpha = 0.65f))
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.55f), RoundedCornerShape(10.dp))
            .padding(2.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        options.forEach { (value, label) ->
            val isSelected = value == includeSubpaths
            val tint = if (value) {
                MaterialTheme.colorScheme.tertiary
            } else {
                MaterialTheme.colorScheme.secondary
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .defaultMinSize(minHeight = 48.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(if (isSelected) tint.copy(alpha = 0.22f) else Color.Transparent)
                    .clickable(role = Role.RadioButton) { onSelect(value) }
                    .testTag("${testTagPrefix}_${if (value) "subpaths" else "exact"}")
                    .padding(horizontal = 8.dp, vertical = 6.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isSelected) tint else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

fun formatBytesCompact(bytes: Long): String {
    return when {
        bytes < 1024L -> "${bytes}B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1fKB", bytes / 1024.0)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.1fMB", bytes / (1024.0 * 1024.0))
        else -> String.format(Locale.US, "%.2fGB", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}

fun formatTimeOnly(timestampMs: Long): String {
    if (timestampMs <= 0L) return ""
    return SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(timestampMs))
}
