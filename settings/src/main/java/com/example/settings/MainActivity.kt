package com.example.settings

import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.security.KeyChain
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ReceiptLong
import androidx.compose.material.icons.automirrored.outlined.ReceiptLong
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.Apps
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.example.settings.ipc.FirewallIpcContract
import com.example.settings.ui.SettingsViewModel
import com.example.settings.ui.screens.AppsScreen
import com.example.settings.ui.screens.DashboardScreen
import com.example.settings.ui.screens.DomainsScreen
import com.example.settings.ui.screens.LogsAndSettingsScreen
import com.example.settings.ui.theme.NetWallTheme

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
    NavDestination(ROUTE_LOGS, R.string.nav_logs, Icons.AutoMirrored.Filled.ReceiptLong, Icons.AutoMirrored.Outlined.ReceiptLong)
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                NetWallTheme {
                    SettingsRoot()
                }
            }
        }
    }
}

@Composable
fun SettingsRoot(viewModel: SettingsViewModel = viewModel()) {
    val context = LocalContext.current
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val backupFeedback by viewModel.backupFeedback.collectAsStateWithLifecycle()
    val pendingImport by viewModel.pendingImport.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ROUTE_DASHBOARD

    LaunchedEffect(viewModel) {
        viewModel.saveErrorEvents.collect { msg ->
            snackbarHostState.currentSnackbarData?.dismiss()
            snackbarHostState.showSnackbar(
                message = msg,
                duration = SnackbarDuration.Short
            )
        }
    }

    val openVpnApp: () -> Unit = {
        runCatching {
            val launch = context.packageManager.getLaunchIntentForPackage(FirewallIpcContract.VPN_APP_PACKAGE)
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(launch)
            }
        }
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.retryConnection()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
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

    val installCaCert: () -> Unit = {
        viewModel.fetchCaCertForInstall { derBytes ->
            runCatching {
                val intent = KeyChain.createInstallIntent().apply {
                    putExtra(KeyChain.EXTRA_CERTIFICATE, derBytes)
                    putExtra(KeyChain.EXTRA_NAME, "NetWall Path Filter CA")
                }
                context.startActivity(intent)
            }.onFailure {
                runCatching {
                    context.startActivity(
                        Intent(Settings.ACTION_SECURITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            }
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
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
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
                            onOpenVpnApp = openVpnApp,
                            onRetryConnection = viewModel::retryConnection,
                            onProbeNetwork = viewModel::triggerNetworkProbe,
                            onOpenVpnSystemSettings = openVpnSettings,
                            onSetDefaultNewAppAction = viewModel::setDefaultNewAppAction,
                            onSetDefaultSystemAppAction = viewModel::setDefaultSystemAppAction,
                            onSetGlobalDomainMode = viewModel::setGlobalDomainMode,
                            onSetManualProvider = viewModel::setManualProviderOverride,
                            onSetAdvancedSignatureProtection = viewModel::setAdvancedSignatureProtection
                        )
                    }
                    composable(ROUTE_APPS) {
                        AppsScreen(
                            state = state,
                            getAppIcon = viewModel::getAppIcon,
                            onSetAppDefaultAction = viewModel::setAppDefaultAction,
                            onUpdateAppRuleFields = viewModel::updateAppRuleFields,
                            onAddAppDomainRule = { pattern, listType, scope, matchMode, pkg, inc ->
                                viewModel.addDomainRule(pattern, listType, scope, matchMode, pkg, inc)
                            },
                            onSetDomainRuleMatchMode = viewModel::setDomainRuleMatchMode,
                            onSetDomainRuleIncludeSubpaths = viewModel::setDomainRuleIncludeSubpaths,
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
                            onSetDomainRuleMatchMode = viewModel::setDomainRuleMatchMode,
                            onSetDomainRuleIncludeSubpaths = viewModel::setDomainRuleIncludeSubpaths,
                            onDeleteDomainRule = viewModel::deleteDomainRule,
                            onInstallCaCert = installCaCert,
                            onExportCaCert = viewModel::exportCaCertToUri
                        )
                    }
                    composable(ROUTE_LOGS) {
                        LogsAndSettingsScreen(
                            state = state,
                            backupFeedback = backupFeedback,
                            pendingImport = pendingImport,
                            onAddDomainRule = viewModel::addDomainRule,
                            onClearLogs = viewModel::clearLogs,
                            onSetLogGroupingMode = viewModel::setLogGroupingMode,
                            onSetLoggingEnabled = viewModel::setLoggingEnabled,
                            onSetAutoProbe = viewModel::setAutoProbe,
                            onSetAdvancedSignatureProtection = viewModel::setAdvancedSignatureProtection,
                            onUpdateProbeConfig = viewModel::updateProbeConfig,
                            onExportBackup = viewModel::exportBackupToUri,
                            onImportBackupUri = viewModel::prepareImportFromUri,
                            onConfirmImportBackup = viewModel::confirmImportBackup,
                            onDismissPendingImport = viewModel::dismissPendingImport,
                            onDismissBackupFeedback = viewModel::dismissBackupFeedback,
                            onInstallCaCert = installCaCert,
                            onExportCaCert = viewModel::exportCaCertToUri,
                            onOpenVpnSettings = openVpnSettings,
                            onOpenBatterySettings = openBatterySettings
                        )
                    }
                }
            }
        }
    }
}
