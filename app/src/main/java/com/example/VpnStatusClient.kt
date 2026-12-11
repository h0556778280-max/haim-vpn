package com.example

import android.content.Context
import android.database.ContentObserver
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
import com.example.ipc.FirewallIpcContract
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

data class VpnUiStatus(
    val isRunning: Boolean = false,
    val lastError: String? = null
)

/**
 * The UI runs in its own process, so it reads the engine's state through the status provider
 * instead of touching the engine directly.
 */
object VpnStatusClient {

    suspend fun fetch(context: Context): VpnUiStatus = withContext(Dispatchers.IO) {
        runCatching {
            val resolver = context.contentResolver
            val client = resolver.acquireUnstableContentProviderClient(FirewallIpcContract.AUTHORITY)
            val cursor = if (client != null) {
                try {
                    client.query(FirewallIpcContract.URI_STATUS, null, null, null, null)
                } finally {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                        client.close()
                    } else {
                        @Suppress("DEPRECATION")
                        client.release()
                    }
                }
            } else {
                resolver.query(FirewallIpcContract.URI_STATUS, null, null, null, null)
            }
            cursor?.use { c ->
                if (!c.moveToFirst()) return@use null
                val running = c.getColumnIndex("vpn_running").let { it >= 0 && c.getInt(it) == 1 }
                val error = c.getColumnIndex("last_error").let { if (it >= 0) c.getString(it) else null }
                VpnUiStatus(isRunning = running, lastError = error)
            } ?: VpnUiStatus()
        }.getOrDefault(VpnUiStatus())
    }
}

/** Holds the latest status and a way to force quick refreshes (used right after the user toggles the VPN). */
class VpnStatusState internal constructor(
    val status: State<VpnUiStatus>,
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
    var trigger by remember { mutableIntStateOf(0) }
    val ctx by rememberUpdatedState(context)

    DisposableEffect(context, lifecycleOwner) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                trigger++
            }
        }
        runCatching {
            context.contentResolver.registerContentObserver(FirewallIpcContract.URI_STATUS, true, observer)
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

    LaunchedEffect(trigger) {
        status.value = VpnStatusClient.fetch(ctx)
    }

    LaunchedEffect(Unit) {
        while (isActive) {
            delay(POLL_MS)
            status.value = VpnStatusClient.fetch(ctx)
        }
    }

    return remember {
        VpnStatusState(status) { status.value = VpnStatusClient.fetch(ctx) }
    }
}

private const val POLL_MS = 5000L
