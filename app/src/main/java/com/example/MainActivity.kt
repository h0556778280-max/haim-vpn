package com.example

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.ReceiptLong
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.ReceiptLong
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.ui.FirewallViewModel
import com.example.ui.screens.AppsScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.DomainsScreen
import com.example.ui.screens.LogsAndSettingsScreen
import com.example.ui.theme.NetWallTheme
import com.example.vpn.FirewallVpnService

const val ROUTE_DASHBOARD = "dashboard"
const val ROUTE_APPS = "apps"
const val ROUTE_DOMAINS = "domains"
const val ROUTE_LOGS = "logs"

private data class NavDestination(
    val route: String,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
)

private val NAV_DESTINATIONS = listOf(
    NavDestination(ROUTE_DASHBOARD, R.string.nav_dashboard, Icons.Filled.Shield, Icons.Outlined.Shield),
    NavDestination(ROUTE_APPS, R.string.nav_apps, Icons.Filled.Apps, Icons.Outlined.Apps),
    NavDestination(ROUTE_DOMAINS, R.string.nav_domains, Icons.Filled.Language, Icons.Outlined.Language),
    NavDestination(ROUTE_LOGS, R.string.nav_logs, Icons.Filled.ReceiptLong, Icons.Outlined.ReceiptLong)
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                NetWallTheme {
                    NetWallRoot()
                }
            }
        }
    }
}

@Composable
fun NetWallRoot(viewModel: FirewallViewModel = viewModel()) {
    val context = LocalContext.current
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ROUTE_DASHBOARD

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = { /* Service still starts cleanly; notification shows if granted */ }
    )

    val vpnPrepareLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
        onResult = { result ->
            if (result.resultCode == Activity.RESULT_OK) {
                FirewallVpnService.startService(context)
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

    val toggleVpn: (Boolean) -> Unit = { enable ->
        if (enable) {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPrepareLauncher.launch(prepareIntent)
            } else {
                FirewallVpnService.startService(context)
            }
        } else {
            FirewallVpnService.stopService(context)
        }
    }

    val openVpnSettings: () -> Unit = {
        runCatching {
            context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        }
    }

    val openBatterySettings: () -> Unit = {
        runCatching {
            context.startActivity(
                Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            )
        }
    }

    val navigateTo: (String) -> Unit = { route ->
        navController.navigate(route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            bottomBar = {
                if (!useRail) {
                    NavigationBar {
                        NAV_DESTINATIONS.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationBarItem(
                                selected = selected,
                                onClick = { navigateTo(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes), maxLines = 1) },
                                modifier = Modifier.testTag("nav_${dest.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail {
                        NAV_DESTINATIONS.forEach { dest ->
                            val selected = currentRoute == dest.route
                            NavigationRailItem(
                                selected = selected,
                                onClick = { navigateTo(dest.route) },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = { Text(stringResource(dest.labelRes), maxLines = 1) },
                                modifier = Modifier.testTag("nav_rail_${dest.route}")
                            )
                        }
                    }
                }

                NavHost(
                    navController = navController,
                    startDestination = ROUTE_DASHBOARD,
                    modifier = Modifier.weight(1f)
                ) {
                    composable(ROUTE_DASHBOARD) {
                        DashboardScreen(
                            state = state,
                            onToggleVpn = toggleVpn,
                            onProbeNetwork = viewModel::triggerNetworkProbe,
                            onOpenVpnSystemSettings = openVpnSettings,
                            onSetDefaultNewAppAction = viewModel::setDefaultNewAppAction,
                            onSetDefaultSystemAppAction = viewModel::setDefaultSystemAppAction,
                            onSetGlobalDomainMode = viewModel::setGlobalDomainMode,
                            onSetManualProvider = viewModel::setManualProviderOverride
                        )
                    }
                    composable(ROUTE_APPS) {
                        AppsScreen(
                            state = state,
                            getAppIcon = viewModel::getAppIcon,
                            onSetAppDefaultAction = viewModel::setAppDefaultAction,
                            onUpdateAppRuleFields = viewModel::updateAppRuleFields,
                            onAddAppDomainRule = viewModel::addDomainRule,
                            onDeleteDomainRule = viewModel::deleteDomainRule,
                            onToggleShowSystemApps = viewModel::setShowSystemApps,
                            onApplyActionToAllSystemApps = viewModel::applyActionToAllSystemApps,
                            onResetSystemAppsToDefault = viewModel::resetSystemAppsToDefault
                        )
                    }
                    composable(ROUTE_DOMAINS) {
                        DomainsScreen(
                            state = state,
                            onAddDomainRule = viewModel::addDomainRule,
                            onAddDomainsBulk = viewModel::addDomainRulesBulk,
                            onToggleDomainRule = viewModel::setDomainRuleEnabled,
                            onDeleteDomainRule = viewModel::deleteDomainRule
                        )
                    }
                    composable(ROUTE_LOGS) {
                        LogsAndSettingsScreen(
                            state = state,
                            onAddDomainRule = viewModel::addDomainRule,
                            onClearLogs = viewModel::clearLogs,
                            onSetLoggingEnabled = viewModel::setLoggingEnabled,
                            onSetAutoProbe = viewModel::setAutoProbe,
                            onUpdateProbeConfig = viewModel::updateProbeConfig,
                            onOpenVpnSettings = openVpnSettings,
                            onOpenBatterySettings = openBatterySettings
                        )
                    }
                }
            }
        }
    }
}
