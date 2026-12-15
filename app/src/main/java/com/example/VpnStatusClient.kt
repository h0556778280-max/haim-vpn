package com.example

import android.content.Context
import android.database.ContentObserver
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.ConnectionIdentity
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.KnownConnection
import com.example.data.model.LogGroupingMode
import com.example.data.model.NetworkTransport
import com.example.ipc.FirewallIpcContract
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

/** What the UI shows about the network the filter currently runs on. */
data class UiNetwork(
    val connected: Boolean = false,
    val provider: FilterProvider = FilterProvider.UNKNOWN,
    val transport: NetworkTransport = NetworkTransport.UNKNOWN,
    val carrier: String = "",
    val summary: String = "",
    val manualOverride: Boolean = false
)

data class VpnUiStatus(
    val isRunning: Boolean = false,
    val lastError: String? = null,
    val network: UiNetwork = UiNetwork(),
    val stats: UiStats = UiStats(),
    val settings: UiSettings = UiSettings(),
    val details: UiNetworkDetails = UiNetworkDetails()
)

/** One read-only row of the connection log. */
data class UiLogRow(
    val id: Long,
    val timestamp: Long,
    val appLabel: String,
    val target: String,
    val protocol: String,
    val allowed: Boolean,
    val reason: String
)

/**
 * The UI runs in its own process, so it reads the engine's state through the provider
 * instead of touching the engine directly. Everything here is read-only.
 */
object VpnStatusClient {

    private inline fun <T> queryProvider(context: Context, uri: Uri, read: (Cursor) -> T): T? {
        val resolver = context.contentResolver
        val client = resolver.acquireUnstableContentProviderClient(FirewallIpcContract.AUTHORITY)
        val cursor = if (client != null) {
            try {
                client.query(uri, null, null, null, null)
            } finally {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    client.close()
                } else {
                    @Suppress("DEPRECATION")
                    client.release()
                }
            }
        } else {
            resolver.query(uri, null, null, null, null)
        }
        return cursor?.use { read(it) }
    }

    private fun Cursor.str(name: String): String? = getColumnIndex(name).let { if (it >= 0) getString(it) else null }
    private fun Cursor.int(name: String): Int = getColumnIndex(name).let { if (it >= 0) getInt(it) else 0 }
    private fun Cursor.long(name: String): Long = getColumnIndex(name).let { if (it >= 0) getLong(it) else 0L }

    private inline fun <reified E : Enum<E>> Cursor.enum(name: String, fallback: E): E =
        runCatching { enumValueOf<E>(str(name).orEmpty()) }.getOrDefault(fallback)

    suspend fun fetch(context: Context): VpnUiStatus = withContext(Dispatchers.IO) {
        runCatching {
            queryProvider(context, FirewallIpcContract.URI_STATUS) { c ->
                if (!c.moveToFirst()) return@queryProvider null
                VpnUiStatus(
                    isRunning = c.int("vpn_running") == 1,
                    lastError = c.str("last_error"),
                    network = UiNetwork(
                        connected = c.int("net_connected") == 1,
                        provider = NetworkLabels.provider(c.str("net_provider")),
                        transport = NetworkLabels.transport(c.str("net_transport")),
                        carrier = c.str("net_carrier").orEmpty(),
                        summary = c.str("net_probe_summary").orEmpty(),
                        manualOverride = c.int("net_manual_override") == 1
                    ),
                    stats = UiStats(
                        activeTcp = c.int("active_tcp"),
                        activeUdp = c.int("active_udp"),
                        allowedPackets = c.long("allowed_packets"),
                        blockedPackets = c.long("blocked_packets"),
                        bytesForwarded = c.long("bytes_forwarded"),
                        engineLoad = c.int("engine_load"),
                        engineLoadPeak = c.int("engine_load_peak"),
                        alwaysOn = c.int("vpn_always_on") == 1
                    ),
                    settings = UiSettings(
                        defaultNewApp = c.enum("set_default_new_app", AppRuleAction.BLOCK),
                        defaultSystemApp = c.enum("set_default_system_app", AppRuleAction.BLOCK),
                        globalDomainMode = c.enum("set_global_domain_mode", DomainFilterMode.WHITELIST_ONLY),
                        domainMatchMode = c.enum("set_domain_match_mode", DomainMatchMode.FLEXIBLE),
                        logGrouping = c.enum("set_log_grouping_mode", LogGroupingMode.EXACT),
                        loggingEnabled = c.int("set_logging_enabled") == 1,
                        autoProbe = c.int("set_auto_probe") == 1,
                        netfreeUrl = c.str("set_nf_url").orEmpty(),
                        etrogHost = c.str("set_etrog_host").orEmpty(),
                        etrogKeywords = c.str("set_etrog_keywords").orEmpty(),
                        manualProvider = c.str("set_manual_provider")?.let { n ->
                            runCatching { FilterProvider.valueOf(n) }.getOrNull()
                        },
                        advancedSignatureProtection = c.int("set_advanced_sig_protection") == 1,
                        protectedSignatureCount = c.int("protected_sig_count"),
                        allowedConnections = ConnectionIdentity.decodeSet(c.str("set_allowed_connections")),
                        appAllowedConnections = ConnectionIdentity.decodeAppMap(c.str("set_app_allowed_connections")),
                        knownConnections = ConnectionIdentity.decodeKnown(c.str("set_known_connections"))
                    ),
                    details = UiNetworkDetails(
                        interfaceName = c.str("net_iface").orEmpty(),
                        dnsServers = c.str("net_dns").orEmpty().split(',').filter { it.isNotBlank() },
                        lastProbeMs = c.long("net_probe_ts"),
                        netfreeCert = c.int("net_nf_cert") == 1,
                        etrogCert = c.int("net_etrog_cert") == 1,
                        localCa = c.int("net_local_ca_installed") == 1,
                        connectionKey = c.str("net_connection_key").orEmpty(),
                        connectionLabel = c.str("net_connection_label").orEmpty()
                    )
                )
            } ?: VpnUiStatus()
        }.getOrDefault(VpnUiStatus())
    }

    /** Installed apps joined with their rules, per-app rule counts and signature protection. */
    suspend fun fetchApps(context: Context): List<UiApp> = withContext(Dispatchers.IO) {
        runCatching {
            val rules = HashMap<String, UiAppRule>()
            queryProvider(context, FirewallIpcContract.URI_APP_RULES) { c ->
                while (c.moveToNext()) {
                    rules[c.str("package_name").orEmpty()] = UiAppRule(
                        default = c.enum("default_action", AppRuleAction.BLOCK),
                        wifi = c.enum("wifi_action", AppRuleAction.INHERIT),
                        cellular = c.enum("cellular_action", AppRuleAction.INHERIT),
                        netfree = c.enum("netfree_action", AppRuleAction.INHERIT),
                        etrog = c.enum("etrog_action", AppRuleAction.INHERIT),
                        domainFilterMode = c.enum("domain_filter_mode", DomainFilterMode.USE_GLOBAL)
                    )
                }
            }
            val domainCounts = HashMap<String, Int>()
            queryProvider(context, FirewallIpcContract.URI_DOMAIN_RULES) { c ->
                while (c.moveToNext()) {
                    val pkg = c.str("package_name")
                    if (!pkg.isNullOrBlank()) domainCounts[pkg] = (domainCounts[pkg] ?: 0) + 1
                }
            }
            var appConnections: Map<String, Set<String>> = emptyMap()
            var knownConnections: List<KnownConnection> = emptyList()
            queryProvider(context, FirewallIpcContract.URI_STATUS) { c ->
                if (c.moveToFirst()) {
                    appConnections = ConnectionIdentity.decodeAppMap(c.str("set_app_allowed_connections"))
                    knownConnections = ConnectionIdentity.decodeKnown(c.str("set_known_connections"))
                }
            }
            val signed = HashSet<String>()
            queryProvider(context, FirewallIpcContract.URI_SIGNATURES) { c ->
                while (c.moveToNext()) c.str("package_name")?.let(signed::add)
            }
            queryProvider(context, FirewallIpcContract.URI_APPS) { c ->
                buildList {
                    while (c.moveToNext()) {
                        val pkg = c.str("package_name").orEmpty()
                        add(
                            UiApp(
                                packageName = pkg,
                                label = c.str("label").orEmpty().ifBlank { pkg },
                                isSystem = c.int("is_system") == 1,
                                rule = rules[pkg],
                                domainRuleCount = domainCounts[pkg] ?: 0,
                                signatureProtected = pkg in signed,
                                allowedConnections = ReadOnlyLabels.connectionNames(
                                    appConnections[pkg].orEmpty(), knownConnections
                                ).takeIf { appConnections[pkg].orEmpty().isNotEmpty() }.orEmpty()
                            )
                        )
                    }
                }
            }.orEmpty().sortedWith(compareBy<UiApp> { it.isSystem }.thenBy { it.label.lowercase() })
        }.getOrDefault(emptyList())
    }

    suspend fun fetchDomainRules(context: Context): List<UiDomainRule> = withContext(Dispatchers.IO) {
        runCatching {
            queryProvider(context, FirewallIpcContract.URI_DOMAIN_RULES) { c ->
                buildList {
                    while (c.moveToNext()) {
                        add(
                            UiDomainRule(
                                id = c.long("id"),
                                pattern = c.str("pattern").orEmpty(),
                                path = c.str("path_pattern"),
                                includeSubpaths = c.int("include_subpaths") == 1,
                                listType = c.enum("list_type", DomainListType.BLACKLIST),
                                scope = c.enum("scope", ConditionScope.ALWAYS),
                                matchMode = c.enum("match_mode", DomainMatchMode.FLEXIBLE),
                                packageName = c.str("package_name")?.takeIf { it.isNotBlank() },
                                enabled = c.int("enabled") == 1
                            )
                        )
                    }
                }
            }.orEmpty()
        }.getOrDefault(emptyList())
    }

    suspend fun fetchLogs(context: Context): List<UiLogRow> = withContext(Dispatchers.IO) {
        runCatching {
            queryProvider(context, FirewallIpcContract.URI_LOGS) { c ->
                buildList {
                    while (c.moveToNext()) {
                        add(
                            UiLogRow(
                                id = c.long("id"),
                                timestamp = c.long("timestamp"),
                                appLabel = c.str("app_label").orEmpty(),
                                target = NetworkLabels.logTarget(c.str("domain"), c.str("dst_ip"), c.int("dst_port")),
                                protocol = c.str("protocol").orEmpty(),
                                allowed = c.int("allowed") == 1,
                                reason = c.str("reason").orEmpty()
                            )
                        )
                    }
                }
            }.orEmpty()
        }.getOrDefault(emptyList())
    }
}

/** Holds the latest status and a way to force quick refreshes (used right after the user toggles the VPN). */
class VpnStatusState internal constructor(
    val status: State<VpnUiStatus>,
    val logs: State<List<UiLogRow>>,
    val apps: State<List<UiApp>>,
    val domainRules: State<List<UiDomainRule>>,
    val refreshNow: suspend () -> Unit
)

/**
 * Keeps [VpnUiStatus] fresh: on provider change notifications, on resume, and with a slow fallback poll
 * for changes made from the notification bar.
 */
@Composable
fun rememberVpnStatus(): VpnStatusState {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val status = remember { mutableStateOf(VpnUiStatus()) }
    val logs = remember { mutableStateOf<List<UiLogRow>>(emptyList()) }
    val apps = remember { mutableStateOf<List<UiApp>>(emptyList()) }
    val domainRules = remember { mutableStateOf<List<UiDomainRule>>(emptyList()) }
    val ctx0 = context
    // Status and log are cheap and also polled; the app / rule tables are only re-read on a change notification.
    val refreshLight: suspend () -> Unit = {
        status.value = VpnStatusClient.fetch(ctx0)
        logs.value = VpnStatusClient.fetchLogs(ctx0)
    }
    val refresh: suspend () -> Unit = {
        refreshLight()
        apps.value = VpnStatusClient.fetchApps(ctx0)
        domainRules.value = VpnStatusClient.fetchDomainRules(ctx0)
    }
    var trigger by remember { mutableIntStateOf(0) }
    val ctx by rememberUpdatedState(context)

    DisposableEffect(context, lifecycleOwner) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                trigger++
            }
        }
        runCatching {
            context.contentResolver.registerContentObserver(FirewallIpcContract.BASE_URI, true, observer)
        }
        val lifecycleObserver = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) trigger++
        }
        lifecycleOwner.lifecycle.addObserver(lifecycleObserver)
        onDispose {
            runCatching { context.contentResolver.unregisterContentObserver(observer) }
            lifecycleOwner.lifecycle.removeObserver(lifecycleObserver)
        }
    }

    LaunchedEffect(trigger) { refresh() }

    LaunchedEffect(Unit) {
        while (isActive) {
            delay(POLL_MS)
            refreshLight()
        }
    }

    return remember { VpnStatusState(status, logs, apps, domainRules, refresh) }
}

private const val POLL_MS = 5000L
