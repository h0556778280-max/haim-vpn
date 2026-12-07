package com.example.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Wifi
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalButton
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport
import com.example.ui.FirewallUiState
import com.example.ui.components.CompactActionSelector
import com.example.ui.components.StatusPill
import com.example.ui.components.formatBytesCompact
import com.example.ui.components.hebrewLabel

@Composable
fun DashboardScreen(
    state: FirewallUiState,
    onToggleVpn: (Boolean) -> Unit,
    onProbeNetwork: () -> Unit,
    onOpenVpnSystemSettings: () -> Unit,
    onSetDefaultNewAppAction: (AppRuleAction) -> Unit,
    onSetDefaultSystemAppAction: (AppRuleAction) -> Unit,
    onSetGlobalDomainMode: (DomainFilterMode) -> Unit,
    onSetManualProvider: (FilterProvider?) -> Unit,
    modifier: Modifier = Modifier
) {
    val vpnActive = state.vpnStats.isRunning
    val accentColor by animateColorAsState(
        targetValue = if (vpnActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        label = "vpnAccent"
    )

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 12.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            // 1. Hero VPN Shield Card
            Card(
                shape = RoundedCornerShape(18.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        width = 1.dp,
                        color = accentColor.copy(alpha = 0.4f),
                        shape = RoundedCornerShape(18.dp)
                    )
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(
                            Brush.linearGradient(
                                colors = listOf(
                                    accentColor.copy(alpha = 0.14f),
                                    Color.Transparent
                                )
                            )
                        )
                        .padding(14.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(44.dp)
                                        .clip(CircleShape)
                                        .background(accentColor.copy(alpha = 0.18f)),
                                    contentAlignment = Alignment.Center
                                ) {
                                    Icon(
                                        imageVector = if (vpnActive) Icons.Default.VerifiedUser else Icons.Default.Shield,
                                        contentDescription = if (vpnActive) "VPN פעיל" else "VPN כבוי",
                                        tint = accentColor,
                                        modifier = Modifier.size(24.dp)
                                    )
                                }
                                Column {
                                    Text(
                                        text = if (vpnActive) "חומת האש פעילה" else "חומת האש כבויה",
                                        style = MaterialTheme.typography.titleLarge,
                                        fontWeight = FontWeight.Bold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    Text(
                                        text = if (vpnActive) "כל התעבורה עוברת דרך ה-VPN הבלעדי" else "הפעל כדי לסנן את כלל התעבורה",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 2
                                    )
                                }
                            }
                            if (state.vpnStats.isAlwaysOnDetected) {
                                StatusPill(text = "Always-On", color = MaterialTheme.colorScheme.secondary)
                            }
                        }

                        // Live Packet & Session Counters
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(MaterialTheme.colorScheme.background.copy(alpha = 0.55f))
                                .padding(horizontal = 10.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            MiniStat("חיבורים", "${state.vpnStats.activeTcpSessions + state.vpnStats.activeUdpSessions}")
                            MiniStat("הותר", "${state.vpnStats.allowedPackets}", MaterialTheme.colorScheme.primary)
                            MiniStat("נחסם", "${state.vpnStats.blockedPackets}", MaterialTheme.colorScheme.error)
                            MiniStat("נפח", formatBytesCompact(state.vpnStats.bytesForwarded))
                        }

                        state.vpnStats.lastError?.let { err ->
                            Text(
                                text = "שגיאה: $err",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error
                            )
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Button(
                                onClick = { onToggleVpn(!vpnActive) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (vpnActive) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primary,
                                    contentColor = if (vpnActive) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimary
                                ),
                                shape = RoundedCornerShape(12.dp),
                                contentPadding = PaddingValues(vertical = 12.dp),
                                modifier = Modifier
                                    .weight(1f)
                                    .defaultMinSize(minHeight = 48.dp)
                                    .testTag("vpn_toggle_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Default.PowerSettingsNew,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp)
                                )
                                Spacer(Modifier.size(6.dp))
                                Text(
                                    text = if (vpnActive) "כבה VPN" else "הפעל VPN",
                                    fontWeight = FontWeight.Bold
                                )
                            }

                            FilledTonalButton(
                                onClick = onOpenVpnSystemSettings,
                                shape = RoundedCornerShape(12.dp),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                                modifier = Modifier
                                    .defaultMinSize(minHeight = 48.dp)
                                    .testTag("open_vpn_settings_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Lock,
                                    contentDescription = "הגדרות VPN תמידי",
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }
            }

            // 2. Live Network & NetFree/Etrog Detector Card
            val netCtx = state.networkContext
            val providerColor = when (netCtx.provider) {
                FilterProvider.NETFREE -> MaterialTheme.colorScheme.primary
                FilterProvider.ETROG -> MaterialTheme.colorScheme.secondary
                FilterProvider.STANDARD -> MaterialTheme.colorScheme.tertiary
                FilterProvider.UNKNOWN -> MaterialTheme.colorScheme.onSurfaceVariant
            }

            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = when (netCtx.transport) {
                                    NetworkTransport.WIFI -> Icons.Default.Wifi
                                    NetworkTransport.CELLULAR -> Icons.Default.CellTower
                                    else -> Icons.Default.Security
                                },
                                contentDescription = "סוג רשת",
                                tint = MaterialTheme.colorScheme.secondary
                            )
                            Text(
                                text = "רשת נוכחית וזיהוי סינון",
                                style = MaterialTheme.typography.titleMedium
                            )
                        }

                        IconButton(
                            onClick = onProbeNetwork,
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("probe_network_button")
                        ) {
                            Icon(
                                imageVector = Icons.Default.Refresh,
                                contentDescription = "בדוק זיהוי רשת עכשיו",
                                tint = MaterialTheme.colorScheme.primary
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill(
                            text = netCtx.transport.hebrewLabel(),
                            color = MaterialTheme.colorScheme.secondary
                        )
                        StatusPill(
                            text = netCtx.provider.hebrewLabel(),
                            color = providerColor
                        )
                    }

                    if (netCtx.carrierOrNetworkName.isNotBlank()) {
                        Text(
                            text = "ספק / ממשק: ${netCtx.carrierOrNetworkName}${if (netCtx.interfaceName.isNotBlank()) " (${netCtx.interfaceName})" else ""}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (netCtx.dnsServers.isNotEmpty()) {
                        Text(
                            text = "DNS: ${netCtx.dnsServers.joinToString(", ")}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    if (netCtx.probeSummary.isNotBlank()) {
                        Text(
                            text = netCtx.probeSummary,
                            style = MaterialTheme.typography.bodySmall,
                            color = providerColor
                        )
                    }
                    val certStatusText = when {
                        netCtx.netfreeCertInstalled && netCtx.etrogCertInstalled ->
                            "תעודות אבטחה במכשיר: נטפרי ואתרוג אמינות ✓"
                        netCtx.netfreeCertInstalled ->
                            "תעודת נטפרי מותקנת ואמינה באפליקציה ✓"
                        netCtx.etrogCertInstalled ->
                            "תעודת אתרוג/רימון מותקנת ואמינה באפליקציה ✓"
                        else ->
                            "תעודות סינון נטפרי/אתרוג: תמיכת תעודות משתמש פעילה (לא הותקנה תעודה במכשיר)"
                    }
                    Text(
                        text = certStatusText,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (netCtx.netfreeCertInstalled || netCtx.etrogCertInstalled) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        }
                    )

                    // Manual Provider Override menu (helpful for quick testing or custom networks)
                    var menuExpanded by remember { mutableStateOf(false) }
                    Box {
                        OutlinedButton(
                            onClick = { menuExpanded = true },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .defaultMinSize(minHeight = 44.dp)
                                .testTag("manual_provider_button")
                        ) {
                            Icon(Icons.Default.Settings, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            val overrideText = state.settings.manualProviderOverride?.hebrewLabel() ?: "זיהוי אוטומטי (נטפרי / אתרוג)"
                            Text("מצב זיהוי: $overrideText", maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        DropdownMenu(
                            expanded = menuExpanded,
                            onDismissRequest = { menuExpanded = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("זיהוי אוטומטי (מומלץ)") },
                                onClick = {
                                    menuExpanded = false
                                    onSetManualProvider(null)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("כפה מצב: נטפרי (NetFree)") },
                                onClick = {
                                    menuExpanded = false
                                    onSetManualProvider(FilterProvider.NETFREE)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("כפה מצב: אתרוג (Etrog)") },
                                onClick = {
                                    menuExpanded = false
                                    onSetManualProvider(FilterProvider.ETROG)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("כפה מצב: רשת רגילה") },
                                onClick = {
                                    menuExpanded = false
                                    onSetManualProvider(FilterProvider.STANDARD)
                                }
                            )
                        }
                    }
                }
            }

            // 3. Global Policy Card
            Card(
                shape = RoundedCornerShape(16.dp),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = "מדיניות ברירת מחדל גלובלית",
                        style = MaterialTheme.typography.titleMedium
                    )

                    Text(
                        text = "אפליקציות רגילות (ברירת מחדל):",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    CompactActionSelector(
                        selected = state.settings.defaultNewAppAction,
                        options = listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK),
                        onSelect = onSetDefaultNewAppAction,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("global_default_action_selector")
                    )

                    Text(
                        text = "אפליקציות מערכת (ברירת מחדל):",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    CompactActionSelector(
                        selected = state.settings.defaultSystemAppAction,
                        options = listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK),
                        onSelect = onSetDefaultSystemAppAction,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("system_default_action_selector")
                    )

                    Text(
                        text = "מצב סינון כתובות גלובלי:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val isWhitelist = state.settings.globalDomainMode == DomainFilterMode.WHITELIST_ONLY
                        FilledTonalButton(
                            onClick = { onSetGlobalDomainMode(DomainFilterMode.WHITELIST_ONLY) },
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = if (isWhitelist) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                                contentColor = if (isWhitelist) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier
                                .weight(1f)
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("global_whitelist_mode_btn")
                        ) {
                            Text("רשימה לבנה", fontWeight = if (isWhitelist) FontWeight.Bold else FontWeight.Normal)
                        }
                        FilledTonalButton(
                            onClick = { onSetGlobalDomainMode(DomainFilterMode.BLACKLIST_ONLY) },
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = if (!isWhitelist) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceVariant,
                                contentColor = if (!isWhitelist) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier
                                .weight(1f)
                                .defaultMinSize(minHeight = 48.dp)
                                .testTag("global_blacklist_mode_btn")
                        ) {
                            Text("רשימה שחורה", fontWeight = if (!isWhitelist) FontWeight.Bold else FontWeight.Normal)
                        }
                    }

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f))
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.Info,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = "מצב VPN בלעדי פעיל: כל האפליקציות (גם הפתוחות) עוברות דרך המנהרה כדי שתוכל להפעיל 'חסימת חיבורים ללא VPN' בהגדרות המכשיר בלי לנתק אפליקציות מורשות.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            Spacer(Modifier.height(4.dp))
        }
    }
}

@Composable
private fun MiniStat(
    label: String,
    value: String,
    valueColor: Color = MaterialTheme.colorScheme.onSurface
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(
            text = value,
            style = MaterialTheme.typography.labelSmall,
            color = valueColor,
            fontWeight = FontWeight.Bold
        )
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
