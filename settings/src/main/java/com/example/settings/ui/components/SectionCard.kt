package com.example.settings.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** The padded rounded card every dashboard / settings section is built from. */
@Composable
internal fun SectionCard(
    modifier: Modifier = Modifier,
    container: Color = MaterialTheme.colorScheme.surface,
    corner: Dp = 16.dp,
    spacing: Dp = 8.dp,
    padding: Dp = Dp.Unspecified,
    content: @Composable ColumnScope.() -> Unit
) {
    Card(
        shape = RoundedCornerShape(corner),
        colors = CardDefaults.cardColors(containerColor = container),
        modifier = modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(if (padding == Dp.Unspecified) cardPadding() else cardPadding(padding)),
            verticalArrangement = Arrangement.spacedBy(spacing),
            content = content
        )
    }
}

/** Secondary explanatory text. */
@Composable
internal fun HintText(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    style: TextStyle = MaterialTheme.typography.bodySmall
) {
    Text(text = text, style = style, color = color, modifier = modifier)
}

/** One button of a row of mutually exclusive choices; the selected one is emphasised. */
@Composable
internal fun RowScope.ChoiceButton(
    text: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    corner: Dp = 10.dp,
    minHeight: Dp = 48.dp,
    unselectedContainer: Color = MaterialTheme.colorScheme.surfaceVariant,
    selectedContainer: Color = MaterialTheme.colorScheme.primaryContainer,
    selectedContent: Color = MaterialTheme.colorScheme.primary,
    tag: String? = null
) {
    FilledTonalButton(
        onClick = onClick,
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = if (selected) selectedContainer else unselectedContainer,
            contentColor = if (selected) selectedContent else MaterialTheme.colorScheme.onSurfaceVariant
        ),
        shape = RoundedCornerShape(corner),
        modifier = modifier
            .weight(1f)
            .defaultMinSize(minHeight = minHeight)
            .let { if (tag != null) it.testTag(tag) else it }
    ) {
        Text(text, fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal, maxLines = 1)
    }
}
