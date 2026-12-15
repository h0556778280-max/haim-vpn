package com.example.settings.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.settings.model.AppRuleAction
import com.example.settings.model.ConnectionState
import com.example.settings.model.DomainFilterMode
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.ChoiceButton
import com.example.settings.ui.components.CompactActionSelector
import com.example.settings.ui.components.HintText
import com.example.settings.ui.components.SectionCard
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.formatBytesCompact

// Sections of the dashboard. Each takes only the state and callbacks it uses.

private val ACTION_CHOICES = listOf(AppRuleAction.ALLOW, AppRuleAction.DOMAIN_FILTER, AppRuleAction.BLOCK)

@Composable
internal fun ConnectionProblemCard(state: FirewallUiState, onRetryConnection: () -> Unit) {
    SectionCard(container = MaterialTheme.colorScheme.errorContainer) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Icon(Icons.Default.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error)
            Text(
                text = when (state.connectionState) {
                    ConnectionState.CONNECTING -> "מתחבר לאפליקציית ה-VPN..."
                    ConnectionState.VPN_APP_MISSING -> "אפליקציית ה-VPN אינה מותקנת"
                    ConnectionState.SIGNATURE_MISMATCH -> "אי התאמת חתימה מול אפליקציית ה-VPN"
                    else -> "שגיאה בחיבור למנוע ה-VPN"
                },
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onErrorContainer,
                fontWeight = FontWeight.Bold
            )
        }
        state.connectionError?.let {
            HintText(it, color = MaterialTheme.colorScheme.onErrorContainer)
        }
        Button(onClick = onRetryConnection, modifier = Modifier.defaultMinSize(minHeight = 48.dp)) {
            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.size(6.dp))
            Text("בדוק חיבור מחדש")
        }
    }
}

/** Live engine status. Starting / stopping the VPN is only possible in the VPN app. */
@Composable
internal fun VpnStatusCard(
    state: FirewallUiState,
    accentColor: Color,
    vpnActive: Boolean,
    onOpenVpnApp: () -> Unit,
    onOpenVpnSystemSettings: () -> Unit
) {
    val shape = RoundedCornerShape(18.dp)
    Card(
        shape = shape,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .border(width = 1.dp, color = accentColor.copy(alpha = 0.4f), shape = shape)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(Brush.linearGradient(listOf(accentColor.copy(alpha = 0.14f), Color.Transparent)))
                .padding(14.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                VpnStatusHeader(vpnActive, accentColor, alwaysOn = state.vpnStats.isAlwaysOnDetected)
                VpnStatsStrip(state)
                state.vpnStats.lastError?.let {
                    HintText("שגיאה במנוע ה-VPN: $it", color = MaterialTheme.colorScheme.error)
                }
                VpnStatusActions(onOpenVpnApp, onOpenVpnSystemSettings)
            }
        }
    }
}

@Composable
private fun VpnStatusHeader(vpnActive: Boolean, accentColor: Color, alwaysOn: Boolean) {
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
                    text = if (vpnActive) "מנוע ה-VPN פעיל" else "מנוע ה-VPN כבוי",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = if (vpnActive) "שינויים בכללים נאכפים מידית במנוע ה-VPN" else "להפעלת הסינון פתח את אפליקציית ה-VPN",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2
                )
            }
        }
        if (alwaysOn) StatusPill(text = "Always-On", color = MaterialTheme.colorScheme.secondary)
    }
}

@Composable
private fun VpnStatsStrip(state: FirewallUiState) {
    val stats = state.vpnStats
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(MaterialTheme.colorScheme.background.copy(alpha = 0.55f))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        MiniStat("חיבורים", "${stats.activeTcpSessions + stats.activeUdpSessions}")
        MiniStat("הותר", "${stats.allowedPackets}", MaterialTheme.colorScheme.primary)
        MiniStat("נחסם", "${stats.blockedPackets}", MaterialTheme.colorScheme.error)
        MiniStat("נפח", formatBytesCompact(stats.bytesForwarded))
    }
    Text(
        text = "עומס על חוט המנוע: ${stats.engineLoadPercent}% (שיא ${stats.engineLoadPeakPercent}%)",
        style = MaterialTheme.typography.labelMedium,
        color = if (stats.engineLoadPeakPercent >= 90) MaterialTheme.colorScheme.error
        else MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.testTag("engine_load_text")
    )
    }
}

@Composable
private fun VpnStatusActions(onOpenVpnApp: () -> Unit, onOpenVpnSystemSettings: () -> Unit) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        FilledTonalButton(
            onClick = onOpenVpnApp,
            shape = RoundedCornerShape(12.dp),
            contentPadding = PaddingValues(vertical = 12.dp, horizontal = 12.dp),
            modifier = Modifier
                .weight(1f)
                .defaultMinSize(minHeight = 48.dp)
                .testTag("open_vpn_app_button")
        ) {
            Icon(Icons.AutoMirrored.Filled.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.size(6.dp))
            Text("פתח אפליקציית VPN", fontWeight = FontWeight.Bold, maxLines = 1)
        }
        FilledTonalButton(
            onClick = onOpenVpnSystemSettings,
            shape = RoundedCornerShape(12.dp),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
            modifier = Modifier
                .defaultMinSize(minHeight = 48.dp)
                .testTag("open_vpn_settings_button")
        ) {
            Icon(Icons.Default.Lock, contentDescription = "הגדרות VPN תמידי", modifier = Modifier.size(18.dp))
        }
    }
}

@Composable
internal fun GlobalPolicyCard(
    state: FirewallUiState,
    onSetDefaultNewAppAction: (AppRuleAction) -> Unit,
    onSetDefaultSystemAppAction: (AppRuleAction) -> Unit,
    onSetGlobalDomainMode: (DomainFilterMode) -> Unit
) {
    SectionCard(spacing = 10.dp) {
        Text("מדיניות ברירת מחדל גלובלית", style = MaterialTheme.typography.titleMedium)

        HintText("אפליקציות רגילות (ברירת מחדל):")
        CompactActionSelector(
            selected = state.settings.defaultNewAppAction,
            options = ACTION_CHOICES,
            onSelect = onSetDefaultNewAppAction,
            modifier = Modifier.fillMaxWidth().testTag("global_default_action_selector")
        )

        HintText("אפליקציות מערכת (ברירת מחדל):")
        CompactActionSelector(
            selected = state.settings.defaultSystemAppAction,
            options = ACTION_CHOICES,
            onSelect = onSetDefaultSystemAppAction,
            modifier = Modifier.fillMaxWidth().testTag("system_default_action_selector")
        )

        HintText("מצב סינון כתובות גלובלי:")
        val isWhitelist = state.settings.globalDomainMode == DomainFilterMode.WHITELIST_ONLY
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ChoiceButton(
                text = "רשימה לבנה", selected = isWhitelist, tag = "global_whitelist_mode_btn",
                onClick = { onSetGlobalDomainMode(DomainFilterMode.WHITELIST_ONLY) }
            )
            ChoiceButton(
                text = "רשימה שחורה", selected = !isWhitelist, tag = "global_blacklist_mode_btn",
                onClick = { onSetGlobalDomainMode(DomainFilterMode.BLACKLIST_ONLY) }
            )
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
                Icons.Outlined.Info, contentDescription = null,
                tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(18.dp)
            )
            HintText("מצב מופרד: אפליקציה זו שולטת בכל הכללים והסינון, ומנוע ה-VPN רץ באפליקציה נפרדת ומוגן בחתימה דיגיטלית.")
        }
    }
}

@Composable
internal fun SignatureProtectionCard(
    state: FirewallUiState,
    onSetAdvancedSignatureProtection: (Boolean) -> Unit,
    isRefreshingSignatures: Boolean,
    onRefreshSignatures: () -> Unit
) {
    val enabled = state.settings.advancedSignatureProtection
    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = Icons.Default.VerifiedUser,
                    contentDescription = null,
                    tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Column {
                    Text("הגנה מתקדמת (חתימת אפליקציות)", style = MaterialTheme.typography.titleMedium)
                    if (enabled) {
                        HintText(
                            "${state.protectedSignaturePackages.size} אפליקציות מוגנות בחתימה",
                            color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.labelSmall
                        )
                    }
                }
            }
            Switch(
                checked = enabled,
                onCheckedChange = onSetAdvancedSignatureProtection,
                modifier = Modifier.testTag("dashboard_advanced_protection_switch")
            )
        }
        HintText(
            "שומר את החתימה הדיגיטלית של כל אפליקציה עם הגדרות. בהסרה והתקנה מחדש עם אותה חתימה ההגדרות נשמרות; " +
                "אם החתימה שונה — ההגדרות מתאפסות לברירת מחדל (הכל חסום)."
        )
        if (enabled) {
            OutlinedButton(
                onClick = onRefreshSignatures,
                enabled = !isRefreshingSignatures,
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = 48.dp)
                    .testTag("refresh_signatures_btn")
            ) {
                Text(if (isRefreshingSignatures) "מרענן חתימות..." else "רענן חתימות עכשיו")
            }
            HintText(
                "הבדיקה האוטומטית פועלת בעת התקנה, עדכון והסרה של אפליקציה. הרענון הידני בודק מחדש את החתימה של כל האפליקציות עם הגדרות.",
                style = MaterialTheme.typography.labelSmall
            )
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
        Text(text = value, style = MaterialTheme.typography.labelSmall, color = valueColor, fontWeight = FontWeight.Bold)
        Text(text = label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
