package com.example

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.model.FilterProvider
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class LogFilter(val label: String) {
    ALL("הכל"), BLOCKED("חסום"), ALLOWED("מותר");

    fun apply(rows: List<UiLogRow>): List<UiLogRow> = when (this) {
        ALL -> rows
        BLOCKED -> rows.filter { !it.allowed }
        ALLOWED -> rows.filter { it.allowed }
    }
}

/** Which kind of network the filter runs on (NetFree / Etrog / standard). Display only. */
@Composable
fun NetworkCard(network: UiNetwork, modifier: Modifier = Modifier) {
    val label = if (network.connected) NetworkLabels.providerLabel(network.provider) else "אין חיבור לרשת"
    val tint = when (network.provider) {
        FilterProvider.NETFREE, FilterProvider.ETROG -> MaterialTheme.colorScheme.primary
        FilterProvider.STANDARD -> MaterialTheme.colorScheme.onSurface
        FilterProvider.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Card(
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = modifier.fillMaxWidth().testTag("network_card")
    ) {
        Column(modifier = Modifier.padding(if (isCompactScreen()) 10.dp else 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("רשת נוכחית", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                text = label,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = tint,
                modifier = Modifier.testTag("network_provider_label")
            )
            if (network.connected) {
                val line = listOf(NetworkLabels.transportLabel(network.transport), network.carrier)
                    .filter { it.isNotBlank() }.distinct().joinToString(" · ")
                Text(line, style = MaterialTheme.typography.bodyMedium)
            }
            val detail = if (network.manualOverride) "נבחר ידנית בהגדרות" else network.summary
            if (detail.isNotBlank()) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/** Read-only connection log: no grouping and no way to create rules from here (that is the settings app's job). */
fun LazyListScope.connectionLogSection(
    rows: List<UiLogRow>,
    filter: LogFilter,
    onFilter: (LogFilter) -> Unit
) {
    item(key = "log_header") {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("יומן חיבורים", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                LogFilter.entries.forEach { f ->
                    FilterChip(
                        selected = filter == f,
                        onClick = { onFilter(f) },
                        label = { Text(f.label) },
                        modifier = Modifier.testTag("log_filter_${f.name.lowercase()}")
                    )
                }
            }
        }
    }
    val visible = filter.apply(rows)
    if (visible.isEmpty()) {
        item(key = "log_empty") {
            Text(
                text = "אין רשומות ביומן. כשה-VPN פעיל והרישום מופעל, חיבורים יופיעו כאן.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    } else {
        items(visible, key = { it.id }) { LogRowCard(it) }
    }
}

@Composable
private fun LogRowCard(row: UiLogRow) {
    val color = if (row.allowed) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
    Card(
        shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(row.appLabel, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                Text(if (row.allowed) "מותר" else "חסום", style = MaterialTheme.typography.labelMedium, color = color)
            }
            Text(row.target, style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(
                text = listOf(timeOf(row.timestamp), row.protocol, row.reason).filter { it.isNotBlank() }.joinToString(" · "),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

private fun timeOf(ms: Long): String =
    if (ms <= 0L) "" else SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(Date(ms))
