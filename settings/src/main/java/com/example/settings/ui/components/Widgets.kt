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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.example.settings.model.AppRuleAction
import com.example.settings.model.DomainMatchMode
import androidx.compose.ui.platform.testTag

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

/** One option of a [SegmentedSelector]. */
private class Segment<T>(val value: T, val label: String, val tint: Color, val tag: String? = null)

/**
 * Shared pill-shaped single-choice row behind the action, match-mode and subpath selectors.
 * Each segment is a radio-style button; [tag] (when set) is exposed as a test tag.
 */
@Composable
private fun <T> SegmentedSelector(
    segments: List<Segment<T>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier,
    outerCorner: Dp,
    innerCorner: Dp,
    borderAlpha: Float,
    minHeight: Dp,
    horizontalPadding: Dp
) {
    val outer = RoundedCornerShape(outerCorner)
    Row(
        modifier = modifier
            .clip(outer)
            .background(MaterialTheme.colorScheme.background.copy(alpha = 0.65f))
            .border(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = borderAlpha), outer)
            .padding(2.dp),
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        segments.forEach { seg ->
            val isSelected = seg.value == selected
            var box = Modifier
                .weight(1f)
                .defaultMinSize(minHeight = minHeight)
                .clip(RoundedCornerShape(innerCorner))
                .background(if (isSelected) seg.tint.copy(alpha = 0.22f) else Color.Transparent)
                .clickable(role = Role.RadioButton) { onSelect(seg.value) }
            if (seg.tag != null) box = box.testTag(seg.tag)
            Box(
                modifier = box.padding(horizontal = horizontalPadding, vertical = 6.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = seg.label,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isSelected) seg.tint else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Normal,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
fun CompactActionSelector(
    selected: AppRuleAction,
    options: List<AppRuleAction>,
    onSelect: (AppRuleAction) -> Unit,
    modifier: Modifier = Modifier
) {
    val segments = options.map { Segment(it, it.shortHebrewLabel(), actionColor(it)) }
    SegmentedSelector(
        segments, selected, onSelect, modifier,
        outerCorner = 12.dp, innerCorner = 10.dp, borderAlpha = 0.6f, minHeight = 40.dp, horizontalPadding = 4.dp
    )
}

@Composable
fun DomainMatchModeToggle(
    selected: DomainMatchMode,
    onSelect: (DomainMatchMode) -> Unit,
    modifier: Modifier = Modifier,
    testTagPrefix: String = "match_mode"
) {
    val flexibleTint = MaterialTheme.colorScheme.primary
    val exactTint = MaterialTheme.colorScheme.secondary
    val segments = DomainMatchMode.entries.map {
        Segment(
            it,
            it.shortHebrewLabel(),
            if (it == DomainMatchMode.FLEXIBLE) flexibleTint else exactTint,
            "${testTagPrefix}_${it.name.lowercase()}"
        )
    }
    SegmentedSelector(
        segments, selected, onSelect, modifier,
        outerCorner = 10.dp, innerCorner = 8.dp, borderAlpha = 0.55f, minHeight = 48.dp, horizontalPadding = 8.dp
    )
}

@Composable
fun SubpathMatchToggle(
    includeSubpaths: Boolean,
    onSelect: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    testTagPrefix: String = "subpath_mode"
) {
    val segments = listOf(
        Segment(true, "כולל כתובות מתחת", MaterialTheme.colorScheme.tertiary, "${testTagPrefix}_subpaths"),
        Segment(false, "נתיב זה בלבד", MaterialTheme.colorScheme.secondary, "${testTagPrefix}_exact")
    )
    SegmentedSelector(
        segments, includeSubpaths, onSelect, modifier,
        outerCorner = 10.dp, innerCorner = 8.dp, borderAlpha = 0.55f, minHeight = 48.dp, horizontalPadding = 8.dp
    )
}
