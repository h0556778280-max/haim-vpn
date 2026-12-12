package com.example.settings.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkContext
import com.example.settings.model.NetworkTransport
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.HintText
import com.example.settings.ui.components.SectionCard
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.hebrewLabel

/** Current network, what the detector decided about it, and the manual override. */
@Composable
internal fun NetworkDetectionCard(
    state: FirewallUiState,
    onProbeNetwork: () -> Unit,
    onSetManualProvider: (FilterProvider?) -> Unit
) {
    val net = state.networkContext
    val providerColor = when (net.provider) {
        FilterProvider.NETFREE -> MaterialTheme.colorScheme.primary
        FilterProvider.ETROG -> MaterialTheme.colorScheme.secondary
        FilterProvider.STANDARD -> MaterialTheme.colorScheme.tertiary
        FilterProvider.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(
                    imageVector = when (net.transport) {
                        NetworkTransport.WIFI -> Icons.Default.Wifi
                        NetworkTransport.CELLULAR -> Icons.Default.CellTower
                        else -> Icons.Default.Security
                    },
                    contentDescription = "סוג רשת",
                    tint = MaterialTheme.colorScheme.secondary
                )
                Text("רשת נוכחית וזיהוי סינון", style = MaterialTheme.typography.titleMedium)
            }
            IconButton(onClick = onProbeNetwork, modifier = Modifier.size(48.dp).testTag("probe_network_button")) {
                Icon(Icons.Default.Refresh, contentDescription = "בדוק זיהוי רשת עכשיו", tint = MaterialTheme.colorScheme.primary)
            }
        }

        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            StatusPill(text = net.transport.hebrewLabel(), color = MaterialTheme.colorScheme.secondary)
            StatusPill(text = net.provider.hebrewLabel(), color = providerColor)
        }

        NetworkDetails(net, providerColor)
        ProviderOverrideMenu(current = state.settings.manualProviderOverride, onSelect = onSetManualProvider)
    }
}

@Composable
private fun NetworkDetails(net: NetworkContext, providerColor: Color) {
    if (net.carrierOrNetworkName.isNotBlank()) {
        val iface = if (net.interfaceName.isNotBlank()) " (${net.interfaceName})" else ""
        HintText("ספק / ממשק: ${net.carrierOrNetworkName}$iface")
    }
    if (net.dnsServers.isNotEmpty()) {
        Text(
            text = "DNS: ${net.dnsServers.joinToString(", ")}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
    if (net.probeSummary.isNotBlank()) HintText(net.probeSummary, color = providerColor)

    val certsInstalled = net.netfreeCertInstalled || net.etrogCertInstalled
    HintText(
        text = when {
            net.netfreeCertInstalled && net.etrogCertInstalled -> "תעודות אבטחה במכשיר: נטפרי ואתרוג אמינות ✓"
            net.netfreeCertInstalled -> "תעודת נטפרי מותקנת ואמינה במנוע ה-VPN ✓"
            net.etrogCertInstalled -> "תעודת אתרוג/רימון מותקנת ואמינה במנוע ה-VPN ✓"
            else -> "תעודות סינון נטפרי/אתרוג: תמיכת תעודות משתמש פעילה (לא הותקנה תעודה במכשיר)"
        },
        color = if (certsInstalled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun ProviderOverrideMenu(current: FilterProvider?, onSelect: (FilterProvider?) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val options = listOf(
        null to "זיהוי אוטומטי (מומלץ)",
        FilterProvider.NETFREE to "כפה מצב: נטפרי (NetFree)",
        FilterProvider.ETROG to "כפה מצב: אתרוג (Etrog)",
        FilterProvider.STANDARD to "כפה מצב: רשת רגילה"
    )
    Box {
        OutlinedButton(
            onClick = { expanded = true },
            shape = RoundedCornerShape(10.dp),
            modifier = Modifier
                .fillMaxWidth()
                .defaultMinSize(minHeight = 44.dp)
                .testTag("manual_provider_button")
        ) {
            Icon(Icons.Default.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(Modifier.size(6.dp))
            val label = current?.hebrewLabel() ?: "זיהוי אוטומטי (נטפרי / אתרוג)"
            Text("מצב זיהוי: $label", maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { (provider, label) ->
                DropdownMenuItem(
                    text = { Text(label) },
                    onClick = {
                        expanded = false
                        onSelect(provider)
                    }
                )
            }
        }
    }
}
