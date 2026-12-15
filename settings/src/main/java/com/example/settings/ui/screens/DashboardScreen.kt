package com.example.settings.ui.screens

import androidx.compose.animation.animateColorAsState
import com.example.settings.ui.components.screenPadding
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
import androidx.compose.material.icons.automirrored.filled.OpenInNew
import androidx.compose.material.icons.filled.CellTower
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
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
import androidx.compose.material3.Switch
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
import com.example.settings.model.AppRuleAction
import com.example.settings.model.ConnectionState
import com.example.settings.model.DomainFilterMode
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkTransport
import com.example.settings.ui.FirewallUiState
import com.example.settings.ui.components.CompactActionSelector
import com.example.settings.ui.components.StatusPill
import com.example.settings.ui.components.formatBytesCompact
import com.example.settings.ui.components.hebrewLabel

@Composable
fun DashboardScreen(
    state: FirewallUiState,
    onOpenVpnApp: () -> Unit,
    onRetryConnection: () -> Unit,
    onProbeNetwork: () -> Unit,
    onOpenVpnSystemSettings: () -> Unit,
    onSetDefaultNewAppAction: (AppRuleAction) -> Unit,
    onSetDefaultSystemAppAction: (AppRuleAction) -> Unit,
    onSetGlobalDomainMode: (DomainFilterMode) -> Unit,
    onSetManualProvider: (FilterProvider?) -> Unit,
    onSetAdvancedSignatureProtection: (Boolean) -> Unit,
    isRefreshingSignatures: Boolean,
    onRefreshSignatures: () -> Unit,
    connectionActions: ConnectionActions,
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
            .padding(horizontal = screenPadding(), vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier.widthIn(max = 600.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (state.connectionState != ConnectionState.CONNECTED) {
                ConnectionProblemCard(state, onRetryConnection)
            }
            VpnStatusCard(state, accentColor, vpnActive, onOpenVpnApp, onOpenVpnSystemSettings)
            NetworkDetectionCard(state, onProbeNetwork, onSetManualProvider)
            GlobalPolicyCard(state, onSetDefaultNewAppAction, onSetDefaultSystemAppAction, onSetGlobalDomainMode)
            AllowedConnectionsCard(state, connectionActions)
            SignatureProtectionCard(state, onSetAdvancedSignatureProtection, isRefreshingSignatures, onRefreshSignatures)
        }
    }
}
