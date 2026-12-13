package com.example

import androidx.compose.runtime.saveable.rememberSaveable
import android.Manifest
import android.app.Activity
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.ui.theme.NetWallTheme
import com.example.vpn.FirewallVpnService
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                NetWallTheme {
                    VpnActivatorScreen()
                }
            }
        }
    }
}

@Composable
private fun VpnActivatorScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val statusState = rememberVpnStatus()
    val vpnStatus by statusState.status
    val vpnActive = vpnStatus.isRunning

    val accentColor by animateColorAsState(
        targetValue = if (vpnActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        label = "vpnAccent"
    )

    // Right after a toggle the service needs a moment: a few quick re-reads make the button flip smoothly.
    val scheduleBurstRefresh: () -> Unit = {
        scope.launch {
            repeat(4) {
                delay(200L)
                statusState.refreshNow()
            }
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = { }
    )

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
        onResult = { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                FirewallVpnService.startService(context)
                scheduleBurstRefresh()
            }
        }
    )

    LaunchedEffect(Unit) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    // Only used to let Android reveal the Wi-Fi network's name; it changes no firewall setting.
    var locationGranted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.ACCESS_FINE_LOCATION) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val locationLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = { granted ->
            locationGranted = granted
            scheduleBurstRefresh()
        }
    )

    val toggleVpn: () -> Unit = {
        if (vpnActive) {
            FirewallVpnService.stopService(context)
            scheduleBurstRefresh()
        } else {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPrepareLauncher.launch(prepareIntent)
            } else {
                FirewallVpnService.startService(context)
                scheduleBurstRefresh()
            }
        }
    }

    var logFilter by remember { mutableStateOf(LogFilter.ALL) }
    val logs by statusState.logs
    val apps by statusState.apps
    val domainRules by statusState.domainRules
    var viewTab by rememberSaveable { mutableStateOf(ViewTab.OVERVIEW) }
    var appTab by rememberSaveable { mutableStateOf(AppListTab.ALL) }
    var appQuery by rememberSaveable { mutableStateOf("") }
    var showSystemApps by rememberSaveable { mutableStateOf(false) }

    Scaffold(contentWindowInsets = WindowInsets.safeDrawing) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentAlignment = Alignment.TopCenter
        ) {
            LazyColumn(
                modifier = Modifier.widthIn(max = 480.dp).fillMaxSize(),
                contentPadding = if (isCompactScreen()) PaddingValues(horizontal = 8.dp, vertical = 8.dp) else PaddingValues(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(if (isCompactScreen()) 6.dp else 10.dp)
            ) {
                item(key = "toggle") { VpnToggleCard(vpnActive, vpnStatus.lastError, accentColor, toggleVpn) }
                item(key = "network") { NetworkCard(vpnStatus.network) }
                item(key = "tabs") { ViewTabsRow(viewTab) { viewTab = it } }
                when (viewTab) {
                    ViewTab.OVERVIEW -> overviewSection(vpnStatus)
                    ViewTab.APPS -> appsSection(
                        apps, vpnStatus, appTab, { appTab = it }, appQuery, { appQuery = it }, showSystemApps, { showSystemApps = it }
                    )
                    ViewTab.DOMAINS -> domainsSection(domainRules, apps)
                    ViewTab.LOGS -> connectionLogSection(logs, logFilter) { logFilter = it }
                    ViewTab.SETTINGS -> settingsSection(vpnStatus, locationGranted) {
                        locationLauncher.launch(Manifest.permission.ACCESS_FINE_LOCATION)
                    }
                }
            }
        }
    }
}

@Composable
private fun VpnToggleCard(
    vpnActive: Boolean,
    lastError: String?,
    accentColor: Color,
    onToggle: () -> Unit
) {
    val compact = isCompactScreen()
    Card(
        shape = RoundedCornerShape(24.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        modifier = Modifier
            .fillMaxWidth()
            .fillMaxWidth()
            .border(
                width = 1.dp,
                color = accentColor.copy(alpha = 0.45f),
                shape = RoundedCornerShape(24.dp)
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    Brush.verticalGradient(
                        colors = listOf(
                            accentColor.copy(alpha = 0.16f),
                            Color.Transparent
                        )
                    )
                )
                .padding(horizontal = if (compact) 10.dp else 20.dp, vertical = if (compact) 12.dp else 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(if (compact) 6.dp else 14.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(if (compact) 44.dp else 72.dp)
                    .clip(CircleShape)
                    .background(accentColor.copy(alpha = 0.18f)),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (vpnActive) Icons.Default.VerifiedUser else Icons.Default.Shield,
                    contentDescription = if (vpnActive) "VPN פעיל" else "VPN כבוי",
                    tint = accentColor,
                    modifier = Modifier.size(if (compact) 24.dp else 38.dp)
                )
            }

            Text(
                text = if (vpnActive) "VPN פעיל" else "VPN כבוי",
                style = if (compact) MaterialTheme.typography.titleLarge else MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold,
                textAlign = TextAlign.Center
            )

            if (!compact) {
                Text(
                    text = if (vpnActive) {
                        "חומת הרשת מסננת כעת את כל התעבורה במכשיר."
                    } else {
                        "לחץ להפעלת סינון ה-VPN המקומי."
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center
                )
            }

            lastError?.let { err ->
                Text(
                    text = "שגיאה: $err",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                    textAlign = TextAlign.Center
                )
            }

            if (!compact) Spacer(Modifier.height(4.dp))

            Button(
                onClick = onToggle,
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (vpnActive) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        MaterialTheme.colorScheme.primary
                    },
                    contentColor = if (vpnActive) {
                        MaterialTheme.colorScheme.onErrorContainer
                    } else {
                        MaterialTheme.colorScheme.onPrimary
                    }
                ),
                shape = RoundedCornerShape(16.dp),
                contentPadding = PaddingValues(vertical = if (compact) 10.dp else 16.dp, horizontal = if (compact) 12.dp else 20.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .defaultMinSize(minHeight = if (compact) 48.dp else 56.dp)
                    .testTag("vpn_toggle_button")
            ) {
                Icon(
                    imageVector = Icons.Default.PowerSettingsNew,
                    contentDescription = null,
                    modifier = Modifier.size(22.dp)
                )
                Spacer(Modifier.size(8.dp))
                Text(
                    text = if (vpnActive) "כבה VPN" else "הפעל VPN",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}
