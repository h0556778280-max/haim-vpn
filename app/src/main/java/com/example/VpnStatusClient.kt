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
import com.example.data.model.FilterProvider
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
    val network: UiNetwork = UiNetwork()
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
                    )
                )
            } ?: VpnUiStatus()
        }.getOrDefault(VpnUiStatus())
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
    val ctx0 = context
    val refresh: suspend () -> Unit = {
        status.value = VpnStatusClient.fetch(ctx0)
        logs.value = VpnStatusClient.fetchLogs(ctx0)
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
            refresh()
        }
    }

    return remember { VpnStatusState(status, logs, refresh) }
}

private const val POLL_MS = 5000L
